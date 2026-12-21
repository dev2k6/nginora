//! Pure-Rust `#![forbid(unsafe_code)]`, bounds-checked MaxMind `.mmdb` v2 binary reader and
//! synthetic `.mmdb` v2 encoder for unit/integration testing.
//!
//! Supports `24`-bit, `28`-bit, and `32`-bit search tree records, IPv4 and IPv6 lookups,
//! data-section pointer resolution, and GeoIP2 / GeoLite2 Country + ASN schemas over an
//! immutable `Arc<[u8]>` buffer with zero per-lookup locks.

use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Read;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use ipnet::IpNet;

use crate::WafError;
use crate::ip_acl::{canonical_ip, canonical_net};

/// 14-byte metadata section marker defined by the MaxMind DB v2 specification.
const MMDB_METADATA_MARKER: &[u8; 14] = b"\xab\xcd\xefMaxMind.com";

/// Search window from the end of the file for the metadata marker (`128 KiB` per MMDB spec).
const MAX_METADATA_SEARCH_BYTES: usize = 128 * 1024;

/// Size of the null separator between the binary search tree and the data section.
const DATA_SECTION_SEPARATOR_BYTES: usize = 16;

/// Maximum pointer indirection hops while decoding an MMDB data value.
const MAX_POINTER_DEPTH: usize = 16;

/// Maximum `.mmdb` file size accepted from disk (`256 MiB`) to prevent OOM DoS.
const MAX_MMDB_FILE_BYTES: usize = 256 * 1024 * 1024;

/// Maximum nested container depth while decoding or skipping MMDB data values.
const MAX_DATA_DEPTH: usize = 32;

/// GeoIP & ASN attributes extracted from a MaxMind `.mmdb` v2 record.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MmdbLookupResult {
    /// Two-letter ISO 3166-1 alpha-2 country code (e.g., `"US"`).
    pub country_iso: Option<String>,
    /// English country name (e.g., `"United States"`).
    pub country_name: Option<String>,
    /// Autonomous System Number (e.g., `13335`).
    pub asn: Option<u32>,
    /// Autonomous System Organization (e.g., `"Cloudflare, Inc."`).
    pub as_org: Option<String>,
}

/// Parsed `.mmdb` v2 database header metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MmdbMetadata {
    /// Major binary format version (must be `2`).
    pub binary_format_major_version: u16,
    /// Minor binary format version.
    pub binary_format_minor_version: u16,
    /// Build Unix timestamp in seconds.
    pub build_epoch: u64,
    /// MaxMind database type identifier (e.g., `"GeoLite2-Country"`, `"GeoLite2-ASN"`).
    pub database_type: String,
    /// Address family (`4` or `6`).
    pub ip_version: u16,
    /// Total node count in the binary search tree.
    pub node_count: u32,
    /// Record bit width (`24`, `28`, or `32`).
    pub record_size: u16,
}

/// Lock-free, immutable `.mmdb` v2 reader backed by `Arc<[u8]>`.
#[derive(Debug, Clone)]
pub struct MmdbReader {
    data: Arc<[u8]>,
    metadata: MmdbMetadata,
    search_tree_size: usize,
    data_section_start: usize,
    data_section_end: usize,
    ipv4_start_node: u32,
    ipv4_start_terminal: Option<u32>,
}

impl MmdbReader {
    /// Parses and validates an `.mmdb` v2 database from an immutable `Arc<[u8]>`.
    pub fn from_bytes(data: Arc<[u8]>) -> Result<Self, WafError> {
        let marker_pos = find_metadata_marker(&data)?;
        let metadata_start = marker_pos.saturating_add(MMDB_METADATA_MARKER.len());
        let metadata_slice = data.get(metadata_start..).ok_or_else(|| {
            WafError::Compilation("MMDB metadata offset out of bounds".to_owned())
        })?;

        let metadata = decode_metadata(metadata_slice)?;
        validate_metadata(&metadata)?;

        let node_byte_size = match metadata.record_size {
            24 => 6_usize,
            28 => 7_usize,
            32 => 8_usize,
            other => {
                return Err(WafError::Compilation(format!(
                    "unsupported MMDB record_size {other}"
                )));
            }
        };

        let search_tree_size = (metadata.node_count as usize)
            .checked_mul(node_byte_size)
            .ok_or_else(|| WafError::Compilation("MMDB search tree size overflow".to_owned()))?;
        let data_section_start = search_tree_size
            .checked_add(DATA_SECTION_SEPARATOR_BYTES)
            .ok_or_else(|| WafError::Compilation("MMDB data section offset overflow".to_owned()))?;

        if data_section_start > marker_pos {
            return Err(WafError::Compilation(
                "MMDB search tree exceeds file size before metadata marker".to_owned(),
            ));
        }

        let mut reader = Self {
            data,
            metadata,
            search_tree_size,
            data_section_start,
            data_section_end: marker_pos,
            ipv4_start_node: 0,
            ipv4_start_terminal: None,
        };

        if reader.metadata.ip_version == 6 {
            let (start_node, terminal) = reader.compute_ipv4_start_node();
            reader.ipv4_start_node = start_node;
            reader.ipv4_start_terminal = terminal;
        }

        Ok(reader)
    }

    /// Reads an `.mmdb` v2 file from disk into an immutable `Arc<[u8]>` reader.
    pub fn from_file(path: &Path) -> Result<Self, WafError> {
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(nix::libc::O_NONBLOCK | nix::libc::O_CLOEXEC);
        }
        let file = options.open(path).map_err(|e| {
            WafError::Compilation(format!(
                "failed to open MMDB file '{}': {e}",
                path.display()
            ))
        })?;
        let meta = file.metadata().map_err(|e| {
            WafError::Compilation(format!(
                "failed to inspect MMDB file '{}': {e}",
                path.display()
            ))
        })?;
        if !meta.is_file() {
            return Err(WafError::Compilation(format!(
                "MMDB path '{}' must be a regular file",
                path.display()
            )));
        }
        if meta.len() > MAX_MMDB_FILE_BYTES as u64 {
            return Err(WafError::Compilation(format!(
                "MMDB file '{}' exceeds maximum size of {} bytes",
                path.display(),
                MAX_MMDB_FILE_BYTES
            )));
        }

        let mut bytes = Vec::new();
        let read_cap = (MAX_MMDB_FILE_BYTES as u64).saturating_add(1);
        file.take(read_cap).read_to_end(&mut bytes).map_err(|e| {
            WafError::Compilation(format!(
                "failed to read MMDB file '{}': {e}",
                path.display()
            ))
        })?;
        if bytes.len() > MAX_MMDB_FILE_BYTES {
            return Err(WafError::Compilation(format!(
                "MMDB file '{}' exceeds maximum size of {} bytes",
                path.display(),
                MAX_MMDB_FILE_BYTES
            )));
        }
        Self::from_bytes(Arc::from(bytes))
    }

    /// Returns parsed database metadata.
    #[must_use]
    pub const fn metadata(&self) -> &MmdbMetadata {
        &self.metadata
    }

    /// Looks up GeoIP/ASN attributes for `ip` (canonicalizing `::ffff:a.b.c.d` to IPv4).
    #[must_use]
    pub fn lookup(&self, ip: IpAddr) -> Option<MmdbLookupResult> {
        let record_val = match canonical_ip(ip) {
            IpAddr::V4(v4) => {
                let bits = u32::from(v4);
                if self.metadata.ip_version == 6 {
                    if let Some(term) = self.ipv4_start_terminal {
                        term
                    } else {
                        self.walk_bits(self.ipv4_start_node, u128::from(bits), 32)?
                    }
                } else {
                    self.walk_bits(0, u128::from(bits), 32)?
                }
            }
            IpAddr::V6(v6) => {
                if self.metadata.ip_version != 6 {
                    return None;
                }
                self.walk_bits(0, u128::from(v6), 128)?
            }
        };

        if record_val <= self.metadata.node_count {
            return None;
        }
        let sep_offset = record_val.checked_sub(self.metadata.node_count)?;
        let data_rel_offset = usize::try_from(sep_offset.checked_sub(16)?).ok()?;
        self.decode_record_at(data_rel_offset)
    }

    fn compute_ipv4_start_node(&self) -> (u32, Option<u32>) {
        if self.metadata.node_count == 0 {
            return (0, Some(0));
        }
        let mut node = 0_u32;
        let mut bit_idx = 0_u8;
        while bit_idx < 96 {
            let Some(next) = self.read_record(node, 0) else {
                return (0, Some(self.metadata.node_count));
            };
            if next >= self.metadata.node_count {
                return (0, Some(next));
            }
            node = next;
            bit_idx = bit_idx.saturating_add(1);
        }
        (node, None)
    }

    fn walk_bits(&self, start_node: u32, bits: u128, bit_count: u8) -> Option<u32> {
        if self.metadata.node_count == 0 {
            return None;
        }
        let mut node = start_node;
        let mut step = 0_u8;
        while step < bit_count {
            if node >= self.metadata.node_count {
                return Some(node);
            }
            let shift = bit_count.saturating_sub(1).saturating_sub(step);
            let bit = ((bits >> shift) & 1) as u8;
            let next = self.read_record(node, bit)?;
            if next >= self.metadata.node_count {
                return Some(next);
            }
            node = next;
            step = step.saturating_add(1);
        }
        None
    }

    #[inline]
    fn read_record(&self, node: u32, bit: u8) -> Option<u32> {
        let tree = self.data.get(..self.search_tree_size)?;
        match self.metadata.record_size {
            24 => {
                let offset = (node as usize).checked_mul(6)?;
                let rec_off = if bit == 0 {
                    offset
                } else {
                    offset.checked_add(3)?
                };
                let b0 = u32::from(*tree.get(rec_off)?);
                let b1 = u32::from(*tree.get(rec_off.checked_add(1)?)?);
                let b2 = u32::from(*tree.get(rec_off.checked_add(2)?)?);
                Some((b0 << 16) | (b1 << 8) | b2)
            }
            28 => {
                let offset = (node as usize).checked_mul(7)?;
                let middle = u32::from(*tree.get(offset.checked_add(3)?)?);
                if bit == 0 {
                    let b0 = u32::from(*tree.get(offset)?);
                    let b1 = u32::from(*tree.get(offset.checked_add(1)?)?);
                    let b2 = u32::from(*tree.get(offset.checked_add(2)?)?);
                    Some(((middle & 0xF0) << 20) | (b0 << 16) | (b1 << 8) | b2)
                } else {
                    let b4 = u32::from(*tree.get(offset.checked_add(4)?)?);
                    let b5 = u32::from(*tree.get(offset.checked_add(5)?)?);
                    let b6 = u32::from(*tree.get(offset.checked_add(6)?)?);
                    Some(((middle & 0x0F) << 24) | (b4 << 16) | (b5 << 8) | b6)
                }
            }
            32 => {
                let offset = (node as usize).checked_mul(8)?;
                let rec_off = if bit == 0 {
                    offset
                } else {
                    offset.checked_add(4)?
                };
                let b0 = u32::from(*tree.get(rec_off)?);
                let b1 = u32::from(*tree.get(rec_off.checked_add(1)?)?);
                let b2 = u32::from(*tree.get(rec_off.checked_add(2)?)?);
                let b3 = u32::from(*tree.get(rec_off.checked_add(3)?)?);
                Some((b0 << 24) | (b1 << 16) | (b2 << 8) | b3)
            }
            _ => None,
        }
    }

    fn data_section(&self) -> Option<&[u8]> {
        self.data
            .get(self.data_section_start..self.data_section_end)
    }

    fn decode_record_at(&self, rel_offset: usize) -> Option<MmdbLookupResult> {
        let section = self.data_section()?;
        let mut result = MmdbLookupResult::default();
        let (hdr, payload_start, _) = read_resolved_header(section, rel_offset, 0)?;
        if hdr.kind != DataKind::Map {
            return None;
        }

        let mut pos = payload_start;
        let mut idx = 0_usize;
        while idx < hdr.size {
            let (key_str, after_key) = read_utf8_string(section, pos, 0)?;
            pos = after_key;
            match key_str.as_str() {
                "country" => {
                    let (iso, name, after_val) = read_country_map(section, pos)?;
                    if iso.is_some() {
                        result.country_iso = iso;
                    }
                    if name.is_some() {
                        result.country_name = name;
                    }
                    pos = after_val;
                }
                "registered_country" => {
                    let (iso, name, after_val) = read_country_map(section, pos)?;
                    if result.country_iso.is_none() {
                        result.country_iso = iso;
                    }
                    if result.country_name.is_none() {
                        result.country_name = name;
                    }
                    pos = after_val;
                }
                "autonomous_system_number" => {
                    let (num, after_val) = read_uint_u32(section, pos, 0)?;
                    result.asn = num;
                    pos = after_val;
                }
                "autonomous_system_organization" => {
                    let (org, after_val) = read_utf8_string_opt(section, pos, 0)?;
                    result.as_org = org;
                    pos = after_val;
                }
                _ => {
                    pos = skip_value(section, pos, 0)?;
                }
            }
            idx = idx.saturating_add(1);
        }

        if result == MmdbLookupResult::default() {
            None
        } else {
            Some(result)
        }
    }
}

fn find_metadata_marker(data: &[u8]) -> Result<usize, WafError> {
    let search_start = data.len().saturating_sub(MAX_METADATA_SEARCH_BYTES);
    let tail = data
        .get(search_start..)
        .ok_or_else(|| WafError::Compilation("MMDB buffer slice failed".to_owned()))?;

    let marker_len = MMDB_METADATA_MARKER.len();
    if tail.len() < marker_len {
        return Err(WafError::Compilation(
            "invalid MMDB file: missing metadata marker".to_owned(),
        ));
    }

    let mut pos = tail.len().saturating_sub(marker_len);
    loop {
        if tail.get(pos..pos.saturating_add(marker_len)) == Some(MMDB_METADATA_MARKER.as_slice()) {
            return Ok(search_start.saturating_add(pos));
        }
        if pos == 0 {
            break;
        }
        pos = pos.saturating_sub(1);
    }

    Err(WafError::Compilation(
        "invalid MMDB file: metadata marker not found".to_owned(),
    ))
}

fn validate_metadata(meta: &MmdbMetadata) -> Result<(), WafError> {
    if meta.binary_format_major_version != 2 {
        return Err(WafError::Compilation(format!(
            "unsupported MMDB major version {} (expected 2)",
            meta.binary_format_major_version
        )));
    }
    if !matches!(meta.record_size, 24 | 28 | 32) {
        return Err(WafError::Compilation(format!(
            "unsupported MMDB record_size {} (expected 24, 28, or 32)",
            meta.record_size
        )));
    }
    if !matches!(meta.ip_version, 4 | 6) {
        return Err(WafError::Compilation(format!(
            "unsupported MMDB ip_version {} (expected 4 or 6)",
            meta.ip_version
        )));
    }
    Ok(())
}

// ============================================================================
// MMDB Data Section Decoding Primitives
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DataKind {
    Pointer,
    Utf8String,
    Double,
    Bytes,
    Uint16,
    Uint32,
    Map,
    Int32,
    Uint64,
    Uint128,
    Array,
    DataCacheContainer,
    EndMarker,
    Boolean,
    Float,
}

impl DataKind {
    const fn from_type_num(num: u8) -> Option<Self> {
        match num {
            1 => Some(Self::Pointer),
            2 => Some(Self::Utf8String),
            3 => Some(Self::Double),
            4 => Some(Self::Bytes),
            5 => Some(Self::Uint16),
            6 => Some(Self::Uint32),
            7 => Some(Self::Map),
            8 => Some(Self::Int32),
            9 => Some(Self::Uint64),
            10 => Some(Self::Uint128),
            11 => Some(Self::Array),
            12 => Some(Self::DataCacheContainer),
            13 => Some(Self::EndMarker),
            14 => Some(Self::Boolean),
            15 => Some(Self::Float),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct ValueHeader {
    kind: DataKind,
    /// For Pointer: pointer target offset. For Map/Array: element count. For Boolean: 0/1.
    /// For others: payload byte length.
    size: usize,
}

fn read_value_header(
    section: &[u8],
    offset: usize,
    pointer_depth: usize,
) -> Option<(ValueHeader, usize)> {
    if pointer_depth > MAX_POINTER_DEPTH {
        return None;
    }
    let ctrl = *section.get(offset)?;
    let mut cursor = offset.checked_add(1)?;
    let raw_type = (ctrl >> 5) & 0x07;

    if raw_type == 1 {
        let ptr_size = (ctrl >> 3) & 0x03;
        let top_bits = usize::from(ctrl & 0x07);
        let target = match ptr_size {
            0 => {
                let b0 = usize::from(*section.get(cursor)?);
                cursor = cursor.checked_add(1)?;
                (top_bits << 8) | b0
            }
            1 => {
                let b0 = usize::from(*section.get(cursor)?);
                let b1 = usize::from(*section.get(cursor.checked_add(1)?)?);
                cursor = cursor.checked_add(2)?;
                ((top_bits << 16) | (b0 << 8) | b1).checked_add(2048)?
            }
            2 => {
                let b0 = usize::from(*section.get(cursor)?);
                let b1 = usize::from(*section.get(cursor.checked_add(1)?)?);
                let b2 = usize::from(*section.get(cursor.checked_add(2)?)?);
                cursor = cursor.checked_add(3)?;
                ((top_bits << 24) | (b0 << 16) | (b1 << 8) | b2).checked_add(526_336)?
            }
            _ => {
                let b0 = usize::from(*section.get(cursor)?);
                let b1 = usize::from(*section.get(cursor.checked_add(1)?)?);
                let b2 = usize::from(*section.get(cursor.checked_add(2)?)?);
                let b3 = usize::from(*section.get(cursor.checked_add(3)?)?);
                cursor = cursor.checked_add(4)?;
                (b0 << 24) | (b1 << 16) | (b2 << 8) | b3
            }
        };
        let (resolved, _) = read_value_header(section, target, pointer_depth.saturating_add(1))?;
        return Some((
            ValueHeader {
                kind: resolved.kind,
                size: resolved.size,
            },
            // Wait: if caller reads payload directly from `next_pos`, pointers need to read
            // payload from `target`! We handle that in `read_resolved_header` below.
            cursor,
        ));
    }

    let type_num = if raw_type == 0 {
        let ext = *section.get(cursor)?;
        cursor = cursor.checked_add(1)?;
        ext.checked_add(7)?
    } else {
        raw_type
    };
    let kind = DataKind::from_type_num(type_num)?;
    let size_bits = usize::from(ctrl & 0x1F);

    let size = if kind == DataKind::Boolean || size_bits < 29 {
        size_bits
    } else if size_bits == 29 {
        let b0 = usize::from(*section.get(cursor)?);
        cursor = cursor.checked_add(1)?;
        29_usize.checked_add(b0)?
    } else if size_bits == 30 {
        let b0 = usize::from(*section.get(cursor)?);
        let b1 = usize::from(*section.get(cursor.checked_add(1)?)?);
        cursor = cursor.checked_add(2)?;
        285_usize.checked_add((b0 << 8) | b1)?
    } else {
        let b0 = usize::from(*section.get(cursor)?);
        let b1 = usize::from(*section.get(cursor.checked_add(1)?)?);
        let b2 = usize::from(*section.get(cursor.checked_add(2)?)?);
        cursor = cursor.checked_add(3)?;
        65_821_usize.checked_add((b0 << 16) | (b1 << 8) | b2)?
    };

    Some((ValueHeader { kind, size }, cursor))
}

/// Resolves a header at `offset`, returning `(header, payload_start_offset, caller_next_offset)`.
/// When `offset` is a Pointer, `payload_start_offset` points into the dereferenced target,
/// while `caller_next_offset` points right after the pointer bytes in the parent container.
fn read_resolved_header(
    section: &[u8],
    offset: usize,
    pointer_depth: usize,
) -> Option<(ValueHeader, usize, usize)> {
    if pointer_depth > MAX_POINTER_DEPTH {
        return None;
    }
    let ctrl = *section.get(offset)?;
    let raw_type = (ctrl >> 5) & 0x07;
    if raw_type == 1 {
        let mut cursor = offset.checked_add(1)?;
        let ptr_size = (ctrl >> 3) & 0x03;
        let top_bits = usize::from(ctrl & 0x07);
        let target = match ptr_size {
            0 => {
                let b0 = usize::from(*section.get(cursor)?);
                cursor = cursor.checked_add(1)?;
                (top_bits << 8) | b0
            }
            1 => {
                let b0 = usize::from(*section.get(cursor)?);
                let b1 = usize::from(*section.get(cursor.checked_add(1)?)?);
                cursor = cursor.checked_add(2)?;
                ((top_bits << 16) | (b0 << 8) | b1).checked_add(2048)?
            }
            2 => {
                let b0 = usize::from(*section.get(cursor)?);
                let b1 = usize::from(*section.get(cursor.checked_add(1)?)?);
                let b2 = usize::from(*section.get(cursor.checked_add(2)?)?);
                cursor = cursor.checked_add(3)?;
                ((top_bits << 24) | (b0 << 16) | (b1 << 8) | b2).checked_add(526_336)?
            }
            _ => {
                let b0 = usize::from(*section.get(cursor)?);
                let b1 = usize::from(*section.get(cursor.checked_add(1)?)?);
                let b2 = usize::from(*section.get(cursor.checked_add(2)?)?);
                let b3 = usize::from(*section.get(cursor.checked_add(3)?)?);
                cursor = cursor.checked_add(4)?;
                (b0 << 24) | (b1 << 16) | (b2 << 8) | b3
            }
        };
        let (hdr, payload_start, _) =
            read_resolved_header(section, target, pointer_depth.saturating_add(1))?;
        return Some((hdr, payload_start, cursor));
    }

    let (hdr, payload_start) = read_value_header(section, offset, pointer_depth)?;
    let payload_end = match hdr.kind {
        DataKind::Map | DataKind::Array | DataKind::Boolean | DataKind::EndMarker => payload_start,
        DataKind::Pointer | DataKind::DataCacheContainer => return None,
        _ => payload_start.checked_add(hdr.size)?,
    };
    Some((hdr, payload_start, payload_end))
}

fn read_utf8_string(section: &[u8], offset: usize, depth: usize) -> Option<(String, usize)> {
    if depth > MAX_DATA_DEPTH {
        return None;
    }
    let (hdr, payload_start, caller_next) = read_resolved_header(section, offset, 0)?;
    if hdr.kind != DataKind::Utf8String {
        return None;
    }
    let end = payload_start.checked_add(hdr.size)?;
    let bytes = section.get(payload_start..end)?;
    let s = std::str::from_utf8(bytes).ok()?.to_owned();
    Some((s, caller_next))
}

fn read_utf8_string_opt(
    section: &[u8],
    offset: usize,
    depth: usize,
) -> Option<(Option<String>, usize)> {
    if depth > MAX_DATA_DEPTH {
        return None;
    }
    let (hdr, payload_start, caller_next) = read_resolved_header(section, offset, 0)?;
    if hdr.kind != DataKind::Utf8String {
        let skipped = skip_value(section, offset, depth)?;
        return Some((None, skipped));
    }
    let end = payload_start.checked_add(hdr.size)?;
    let bytes = section.get(payload_start..end)?;
    let s = std::str::from_utf8(bytes).ok()?.to_owned();
    Some((Some(s), caller_next))
}

fn read_uint_u64(section: &[u8], offset: usize, depth: usize) -> Option<(Option<u64>, usize)> {
    if depth > MAX_DATA_DEPTH {
        return None;
    }
    let (hdr, payload_start, caller_next) = read_resolved_header(section, offset, 0)?;
    match hdr.kind {
        DataKind::Uint16 | DataKind::Uint32 | DataKind::Uint64 => {
            if hdr.size > 8 {
                return None;
            }
            let end = payload_start.checked_add(hdr.size)?;
            let bytes = section.get(payload_start..end)?;
            let mut val = 0_u64;
            for &b in bytes {
                val = (val << 8) | u64::from(b);
            }
            Some((Some(val), caller_next))
        }
        DataKind::Int32 => {
            if hdr.size > 4 {
                return None;
            }
            let end = payload_start.checked_add(hdr.size)?;
            let bytes = section.get(payload_start..end)?;
            let mut raw = 0_u32;
            for &b in bytes {
                raw = (raw << 8) | u32::from(b);
            }
            let signed = raw as i32;
            let val = u64::try_from(signed).ok();
            Some((val, caller_next))
        }
        _ => {
            let skipped = skip_value(section, offset, depth)?;
            Some((None, skipped))
        }
    }
}

fn read_uint_u32(section: &[u8], offset: usize, depth: usize) -> Option<(Option<u32>, usize)> {
    let (val_opt, next) = read_uint_u64(section, offset, depth)?;
    let u32_opt = val_opt.and_then(|v| u32::try_from(v).ok());
    Some((u32_opt, next))
}

fn read_country_map(
    section: &[u8],
    offset: usize,
) -> Option<(Option<String>, Option<String>, usize)> {
    let (hdr, payload_start, caller_next) = read_resolved_header(section, offset, 0)?;
    if hdr.kind != DataKind::Map {
        let skipped = skip_value(section, offset, 1)?;
        return Some((None, None, skipped));
    }

    let mut iso: Option<String> = None;
    let mut name: Option<String> = None;
    let mut pos = payload_start;
    let mut idx = 0_usize;
    while idx < hdr.size {
        let (key, after_key) = read_utf8_string(section, pos, 1)?;
        pos = after_key;
        if key == "iso_code" {
            let (v, after_val) = read_utf8_string_opt(section, pos, 1)?;
            iso = v;
            pos = after_val;
        } else if key == "names" {
            let (v, after_val) = read_names_en(section, pos)?;
            name = v;
            pos = after_val;
        } else {
            pos = skip_value(section, pos, 1)?;
        }
        idx = idx.saturating_add(1);
    }

    // If `country` was resolved via a pointer, `caller_next` advances past the pointer in the
    // outer map, whereas an inline map advances to `pos`.
    let ctrl = *section.get(offset)?;
    let is_pointer = ((ctrl >> 5) & 0x07) == 1;
    Some((iso, name, if is_pointer { caller_next } else { pos }))
}

fn read_names_en(section: &[u8], offset: usize) -> Option<(Option<String>, usize)> {
    let (hdr, payload_start, caller_next) = read_resolved_header(section, offset, 0)?;
    if hdr.kind != DataKind::Map {
        let skipped = skip_value(section, offset, 2)?;
        return Some((None, skipped));
    }
    let mut en_name: Option<String> = None;
    let mut fallback_name: Option<String> = None;
    let mut pos = payload_start;
    let mut idx = 0_usize;
    while idx < hdr.size {
        let (lang, after_key) = read_utf8_string(section, pos, 2)?;
        pos = after_key;
        let (val, after_val) = read_utf8_string_opt(section, pos, 2)?;
        if lang == "en" {
            en_name = val;
        } else if fallback_name.is_none() {
            fallback_name = val;
        }
        pos = after_val;
        idx = idx.saturating_add(1);
    }
    let ctrl = *section.get(offset)?;
    let is_pointer = ((ctrl >> 5) & 0x07) == 1;
    Some((
        en_name.or(fallback_name),
        if is_pointer { caller_next } else { pos },
    ))
}

fn skip_value(section: &[u8], offset: usize, depth: usize) -> Option<usize> {
    if depth > MAX_DATA_DEPTH {
        return None;
    }
    let ctrl = *section.get(offset)?;
    let raw_type = (ctrl >> 5) & 0x07;
    if raw_type == 1 {
        let (_, _, caller_next) = read_resolved_header(section, offset, 0)?;
        return Some(caller_next);
    }
    let (hdr, payload_start) = read_value_header(section, offset, 0)?;
    match hdr.kind {
        DataKind::Boolean | DataKind::EndMarker => Some(payload_start),
        DataKind::Map => {
            let mut pos = payload_start;
            let mut idx = 0_usize;
            while idx < hdr.size {
                pos = skip_value(section, pos, depth.saturating_add(1))?;
                pos = skip_value(section, pos, depth.saturating_add(1))?;
                idx = idx.saturating_add(1);
            }
            Some(pos)
        }
        DataKind::Array => {
            let mut pos = payload_start;
            let mut idx = 0_usize;
            while idx < hdr.size {
                pos = skip_value(section, pos, depth.saturating_add(1))?;
                idx = idx.saturating_add(1);
            }
            Some(pos)
        }
        DataKind::Pointer | DataKind::DataCacheContainer => None,
        _ => {
            let end = payload_start.checked_add(hdr.size)?;
            if end <= section.len() {
                Some(end)
            } else {
                None
            }
        }
    }
}

fn decode_metadata(section: &[u8]) -> Result<MmdbMetadata, WafError> {
    let (hdr, payload_start, _) = read_resolved_header(section, 0, 0)
        .ok_or_else(|| WafError::Compilation("invalid MMDB metadata header".to_owned()))?;
    if hdr.kind != DataKind::Map {
        return Err(WafError::Compilation(
            "invalid MMDB metadata: expected map".to_owned(),
        ));
    }

    let mut major: Option<u16> = None;
    let mut minor: u16 = 0;
    let mut build_epoch: u64 = 0;
    let mut database_type = String::new();
    let mut ip_version: Option<u16> = None;
    let mut node_count: Option<u32> = None;
    let mut record_size: Option<u16> = None;

    let mut pos = payload_start;
    let mut idx = 0_usize;
    while idx < hdr.size {
        let (key, after_key) = read_utf8_string(section, pos, 0).ok_or_else(|| {
            WafError::Compilation("invalid UTF-8 key in MMDB metadata".to_owned())
        })?;
        pos = after_key;
        match key.as_str() {
            "binary_format_major_version" => {
                let (v, next) = read_uint_u64(section, pos, 0).ok_or_else(|| {
                    WafError::Compilation("invalid binary_format_major_version".to_owned())
                })?;
                major = v.and_then(|n| u16::try_from(n).ok());
                pos = next;
            }
            "binary_format_minor_version" => {
                let (v, next) = read_uint_u64(section, pos, 0).ok_or_else(|| {
                    WafError::Compilation("invalid binary_format_minor_version".to_owned())
                })?;
                minor = v.and_then(|n| u16::try_from(n).ok()).unwrap_or(0);
                pos = next;
            }
            "build_epoch" => {
                let (v, next) = read_uint_u64(section, pos, 0)
                    .ok_or_else(|| WafError::Compilation("invalid build_epoch".to_owned()))?;
                build_epoch = v.unwrap_or(0);
                pos = next;
            }
            "database_type" => {
                let (v, next) = read_utf8_string_opt(section, pos, 0)
                    .ok_or_else(|| WafError::Compilation("invalid database_type".to_owned()))?;
                database_type = v.unwrap_or_default();
                pos = next;
            }
            "ip_version" => {
                let (v, next) = read_uint_u64(section, pos, 0)
                    .ok_or_else(|| WafError::Compilation("invalid ip_version".to_owned()))?;
                ip_version = v.and_then(|n| u16::try_from(n).ok());
                pos = next;
            }
            "node_count" => {
                let (v, next) = read_uint_u32(section, pos, 0)
                    .ok_or_else(|| WafError::Compilation("invalid node_count".to_owned()))?;
                node_count = v;
                pos = next;
            }
            "record_size" => {
                let (v, next) = read_uint_u64(section, pos, 0)
                    .ok_or_else(|| WafError::Compilation("invalid record_size".to_owned()))?;
                record_size = v.and_then(|n| u16::try_from(n).ok());
                pos = next;
            }
            _ => {
                pos = skip_value(section, pos, 0).ok_or_else(|| {
                    WafError::Compilation(format!("failed skipping MMDB metadata key '{key}'"))
                })?;
            }
        }
        idx = idx.saturating_add(1);
    }

    Ok(MmdbMetadata {
        binary_format_major_version: major.ok_or_else(|| {
            WafError::Compilation("MMDB metadata missing binary_format_major_version".to_owned())
        })?,
        binary_format_minor_version: minor,
        build_epoch,
        database_type,
        ip_version: ip_version
            .ok_or_else(|| WafError::Compilation("MMDB metadata missing ip_version".to_owned()))?,
        node_count: node_count
            .ok_or_else(|| WafError::Compilation("MMDB metadata missing node_count".to_owned()))?,
        record_size: record_size
            .ok_or_else(|| WafError::Compilation("MMDB metadata missing record_size".to_owned()))?,
    })
}

// ============================================================================
// Synthetic `.mmdb` v2 Binary Encoder (for tests and local DB generation)
// ============================================================================

/// Entry used by [`encode_synthetic_mmdb`] to synthesize valid `.mmdb` v2 databases in tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyntheticMmdbEntry {
    /// IPv4 or IPv6 network CIDR.
    pub cidr: IpNet,
    /// GeoIP / ASN record attached to `cidr`.
    pub record: MmdbLookupResult,
}

#[derive(Debug, Clone, Copy)]
enum SynthEdge {
    Empty,
    Node(u32),
    DataOffset(usize),
}

#[derive(Debug, Clone, Copy)]
struct SynthNode {
    left: SynthEdge,
    right: SynthEdge,
}

impl Default for SynthNode {
    fn default() -> Self {
        Self {
            left: SynthEdge::Empty,
            right: SynthEdge::Empty,
        }
    }
}

/// Encodes a valid MaxMind `.mmdb` v2 binary file in memory (`ip_version` = `4` or `6`,
/// `record_size` = `24`, `28`, or `32`).
pub fn encode_synthetic_mmdb(
    ip_version: u16,
    record_size: u16,
    entries: &[SyntheticMmdbEntry],
) -> Result<Vec<u8>, WafError> {
    if !matches!(ip_version, 4 | 6) {
        return Err(WafError::Compilation(format!(
            "invalid synthetic MMDB ip_version {ip_version}"
        )));
    }
    if !matches!(record_size, 24 | 28 | 32) {
        return Err(WafError::Compilation(format!(
            "invalid synthetic MMDB record_size {record_size}"
        )));
    }

    type SynthRecordKey = (Option<String>, Option<String>, Option<u32>, Option<String>);
    let mut nodes = vec![SynthNode::default()];
    let mut data_section = Vec::new();
    let mut record_cache: BTreeMap<SynthRecordKey, usize> = BTreeMap::new();

    let mut sorted_entries: Vec<(u8, &SyntheticMmdbEntry)> = entries
        .iter()
        .map(|entry| {
            let plen = match canonical_net(entry.cidr) {
                IpNet::V4(v4) => {
                    if ip_version == 6 {
                        96_u8.saturating_add(v4.prefix_len())
                    } else {
                        v4.prefix_len()
                    }
                }
                IpNet::V6(v6) => v6.prefix_len(),
            };
            (plen, entry)
        })
        .collect();
    sorted_entries.sort_by_key(|(plen, _)| *plen);

    for &(_, entry) in &sorted_entries {
        let key = (
            entry.record.country_iso.clone(),
            entry.record.country_name.clone(),
            entry.record.asn,
            entry.record.as_org.clone(),
        );
        let data_offset = if let Some(&existing_off) = record_cache.get(&key) {
            existing_off
        } else {
            let off = data_section.len();
            encode_mmdb_record_map(&mut data_section, &entry.record);
            record_cache.insert(key, off);
            off
        };

        let (bits, total_bits, prefix_len) = match canonical_net(entry.cidr) {
            IpNet::V4(v4) => {
                let raw = u128::from(u32::from(v4.addr()));
                if ip_version == 6 {
                    // IPv4 lives under the leading 96 zero bits `::/96` in IPv6 MMDBs.
                    (raw, 128_u8, 96_u8.saturating_add(v4.prefix_len()))
                } else {
                    (raw, 32_u8, v4.prefix_len())
                }
            }
            IpNet::V6(v6) => {
                if ip_version != 6 {
                    return Err(WafError::Compilation(
                        "cannot insert IPv6 CIDR into IPv4 synthetic MMDB".to_owned(),
                    ));
                }
                (u128::from(v6.addr()), 128_u8, v6.prefix_len())
            }
        };

        if prefix_len == 0 {
            if let Some(root) = nodes.first_mut() {
                root.left = SynthEdge::DataOffset(data_offset);
                root.right = SynthEdge::DataOffset(data_offset);
            }
            continue;
        }

        let mut curr = 0_usize;
        let mut step = 0_u8;
        while step < prefix_len {
            let shift = total_bits.saturating_sub(1).saturating_sub(step);
            let bit = ((bits >> shift) & 1) as u8;
            let is_last = step.saturating_add(1) == prefix_len;

            if is_last {
                if let Some(node) = nodes.get_mut(curr) {
                    if bit == 0 {
                        node.left = SynthEdge::DataOffset(data_offset);
                    } else {
                        node.right = SynthEdge::DataOffset(data_offset);
                    }
                }
            } else {
                let existing_edge = nodes
                    .get(curr)
                    .map(|n| if bit == 0 { n.left } else { n.right })
                    .unwrap_or(SynthEdge::Empty);

                let next_idx = match existing_edge {
                    SynthEdge::Node(idx) => idx as usize,
                    inherited @ (SynthEdge::Empty | SynthEdge::DataOffset(_)) => {
                        let new_idx = nodes.len();
                        let new_u32 = u32::try_from(new_idx).map_err(|_| {
                            WafError::Compilation("synthetic MMDB node count overflow".to_owned())
                        })?;
                        // Preserve any broader prefix DataOffset across both child branches when
                        // splitting a leaf into an internal node.
                        nodes.push(SynthNode {
                            left: inherited,
                            right: inherited,
                        });
                        if let Some(node) = nodes.get_mut(curr) {
                            if bit == 0 {
                                node.left = SynthEdge::Node(new_u32);
                            } else {
                                node.right = SynthEdge::Node(new_u32);
                            }
                        }
                        new_idx
                    }
                };
                curr = next_idx;
            }

            step = step.saturating_add(1);
        }
    }

    let node_count = u32::try_from(nodes.len())
        .map_err(|_| WafError::Compilation("synthetic MMDB node_count overflow".to_owned()))?;
    let max_record_val: u32 = match record_size {
        24 => (1_u32 << 24) - 1,
        28 => (1_u32 << 28) - 1,
        32 => u32::MAX,
        _ => return Err(WafError::Compilation("invalid record_size".to_owned())),
    };

    let mut out = Vec::new();
    for node in &nodes {
        let left = resolve_synth_edge(node.left, node_count, max_record_val)?;
        let right = resolve_synth_edge(node.right, node_count, max_record_val)?;
        write_synth_node(&mut out, record_size, left, right);
    }

    out.extend_from_slice(&[0_u8; DATA_SECTION_SEPARATOR_BYTES]);
    out.extend_from_slice(&data_section);
    out.extend_from_slice(MMDB_METADATA_MARKER);
    encode_synth_metadata(&mut out, ip_version, record_size, node_count);
    Ok(out)
}

fn resolve_synth_edge(
    edge: SynthEdge,
    node_count: u32,
    max_record_val: u32,
) -> Result<u32, WafError> {
    let val = match edge {
        SynthEdge::Empty => node_count,
        SynthEdge::Node(idx) => idx,
        SynthEdge::DataOffset(off) => {
            let off_u32 = u32::try_from(off)
                .map_err(|_| WafError::Compilation("MMDB data offset overflow".to_owned()))?;
            node_count
                .checked_add(16)
                .and_then(|v| v.checked_add(off_u32))
                .ok_or_else(|| WafError::Compilation("MMDB data record overflow".to_owned()))?
        }
    };
    if val > max_record_val {
        return Err(WafError::Compilation(
            "MMDB record value exceeds record_size capacity".to_owned(),
        ));
    }
    Ok(val)
}

fn write_synth_node(out: &mut Vec<u8>, record_size: u16, left: u32, right: u32) {
    match record_size {
        24 => {
            out.push(((left >> 16) & 0xFF) as u8);
            out.push(((left >> 8) & 0xFF) as u8);
            out.push((left & 0xFF) as u8);
            out.push(((right >> 16) & 0xFF) as u8);
            out.push(((right >> 8) & 0xFF) as u8);
            out.push((right & 0xFF) as u8);
        }
        28 => {
            out.push(((left >> 16) & 0xFF) as u8);
            out.push(((left >> 8) & 0xFF) as u8);
            out.push((left & 0xFF) as u8);
            let mid = ((((left >> 24) & 0x0F) << 4) | ((right >> 24) & 0x0F)) as u8;
            out.push(mid);
            out.push(((right >> 16) & 0xFF) as u8);
            out.push(((right >> 8) & 0xFF) as u8);
            out.push((right & 0xFF) as u8);
        }
        _ => {
            out.extend_from_slice(&left.to_be_bytes());
            out.extend_from_slice(&right.to_be_bytes());
        }
    }
}

fn encode_mmdb_record_map(buf: &mut Vec<u8>, rec: &MmdbLookupResult) {
    let has_country = rec.country_iso.is_some() || rec.country_name.is_some();
    let count = usize::from(has_country)
        .saturating_add(usize::from(rec.asn.is_some()))
        .saturating_add(usize::from(rec.as_org.is_some()));

    encode_type_and_size(buf, 7, count);
    if has_country {
        encode_utf8_str(buf, "country");
        let sub_count = usize::from(rec.country_iso.is_some())
            .saturating_add(usize::from(rec.country_name.is_some()));
        encode_type_and_size(buf, 7, sub_count);
        if let Some(ref iso) = rec.country_iso {
            encode_utf8_str(buf, "iso_code");
            encode_utf8_str(buf, iso);
        }
        if let Some(ref name) = rec.country_name {
            encode_utf8_str(buf, "names");
            encode_type_and_size(buf, 7, 1);
            encode_utf8_str(buf, "en");
            encode_utf8_str(buf, name);
        }
    }
    if let Some(asn) = rec.asn {
        encode_utf8_str(buf, "autonomous_system_number");
        encode_uint32(buf, asn);
    }
    if let Some(ref org) = rec.as_org {
        encode_utf8_str(buf, "autonomous_system_organization");
        encode_utf8_str(buf, org);
    }
}

fn encode_synth_metadata(buf: &mut Vec<u8>, ip_version: u16, record_size: u16, node_count: u32) {
    encode_type_and_size(buf, 7, 7);

    encode_utf8_str(buf, "binary_format_major_version");
    encode_uint16(buf, 2);

    encode_utf8_str(buf, "binary_format_minor_version");
    encode_uint16(buf, 0);

    encode_utf8_str(buf, "build_epoch");
    encode_uint64(buf, 1_700_000_000);

    encode_utf8_str(buf, "database_type");
    encode_utf8_str(buf, "Nginora-Synthetic-GeoIP");

    encode_utf8_str(buf, "ip_version");
    encode_uint16(buf, ip_version);

    encode_utf8_str(buf, "node_count");
    encode_uint32(buf, node_count);

    encode_utf8_str(buf, "record_size");
    encode_uint16(buf, record_size);
}

fn encode_type_and_size(buf: &mut Vec<u8>, type_num: u8, size: usize) {
    let top_type = if type_num <= 7 { type_num } else { 0 };
    if size < 29 {
        buf.push((top_type << 5) | (size as u8));
        if type_num > 7 {
            buf.push(type_num.saturating_sub(7));
        }
    } else if size < 285 {
        buf.push((top_type << 5) | 29);
        if type_num > 7 {
            buf.push(type_num.saturating_sub(7));
        }
        buf.push((size - 29) as u8);
    } else if size < 65_821 {
        let rem = size - 285;
        buf.push((top_type << 5) | 30);
        if type_num > 7 {
            buf.push(type_num.saturating_sub(7));
        }
        buf.push(((rem >> 8) & 0xFF) as u8);
        buf.push((rem & 0xFF) as u8);
    } else {
        let rem = size - 65_821;
        buf.push((top_type << 5) | 31);
        if type_num > 7 {
            buf.push(type_num.saturating_sub(7));
        }
        buf.push(((rem >> 16) & 0xFF) as u8);
        buf.push(((rem >> 8) & 0xFF) as u8);
        buf.push((rem & 0xFF) as u8);
    }
}

fn encode_utf8_str(buf: &mut Vec<u8>, s: &str) {
    encode_type_and_size(buf, 2, s.len());
    buf.extend_from_slice(s.as_bytes());
}

fn encode_uint16(buf: &mut Vec<u8>, val: u16) {
    encode_be_uint(buf, 5, u64::from(val));
}

fn encode_uint32(buf: &mut Vec<u8>, val: u32) {
    encode_be_uint(buf, 6, u64::from(val));
}

fn encode_uint64(buf: &mut Vec<u8>, val: u64) {
    encode_be_uint(buf, 9, val);
}

fn encode_be_uint(buf: &mut Vec<u8>, type_num: u8, val: u64) {
    if val == 0 {
        encode_type_and_size(buf, type_num, 0);
        return;
    }
    let bytes = val.to_be_bytes();
    let first_nonzero = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    let slice = bytes.get(first_nonzero..).unwrap_or(&[]);
    encode_type_and_size(buf, type_num, slice.len());
    buf.extend_from_slice(slice);
}
