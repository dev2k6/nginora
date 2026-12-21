//! HTTP response caching layer (`proxy_cache` / `cache_zone`) backed by `pingora-cache`
//! (`pingora_cache::eviction::lru::Manager` bounded L1 RAM + optional sharded L2 disk `Storage`,
//! `CacheLock` stampede coalescing, `use_stale` resilience, `proxy_cache_min_uses` admission,
//! and exact/prefix `/v1/cache/purge`).
//!
//! Enforces `NGN-SEC-003` shared-cache security invariants:
//! - RFC 9111 §3 response cacheability filtering (`Set-Cookie`, `Vary: *`, `Cache-Control: private`,
//!   `no-store`, `no-cache`, `max-age=0`, `s-maxage=0`, `Pragma: no-cache`, expired `Expires`).
//! - RFC 9111 §4.1 `Vary` secondary variance key hashing (`compute_vary_hash` via `VarianceBuilder`).
//! - Race-free `ArcSwap::rcu` per-key epoch invalidation (bounded to `65_536` keys with generation
//!   rollover) so purged keys immediately miss, underlying L1/L2 entries are deleted, AND
//!   subsequent upstream responses cleanly re-cache.

#[cfg(feature = "cache")]
use std::any::Any;
#[cfg(feature = "cache")]
use std::collections::HashMap;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
#[cfg(feature = "cache")]
use std::io::{Read, Seek, SeekFrom, Write};
#[cfg(feature = "cache")]
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(feature = "cache")]
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
#[cfg(feature = "cache")]
use async_trait::async_trait;
#[cfg(feature = "cache")]
use bytes::Bytes;
use http::header;
use nginora_config::{CacheZoneConfig, DurationSpec};
#[cfg(feature = "cache")]
use pingora_cache::admission::{AdmissionPolicy, Decision};
#[cfg(feature = "cache")]
use pingora_cache::eviction::{CacheEntryId, CacheEntryKeyRef, EvictionManager};
#[cfg(feature = "cache")]
use pingora_cache::key::{CacheHashKey, CompactCacheKey};
#[cfg(feature = "cache")]
use pingora_cache::storage::{
    HandleHit, HandleMiss, HitHandler, MissFinishType, MissHandler, PurgeOutcome, PurgeTarget,
    PurgeType, Storage,
};
#[cfg(feature = "cache")]
use pingora_cache::trace::SpanHandle;
#[cfg(feature = "cache")]
use pingora_cache::{CacheKey, CacheMeta, CachePhase, NoCacheReason};
use pingora_error::{Error, ErrorType};
#[cfg(feature = "cache")]
use pingora_error::{OrErr, Result as PingoraResult};
#[cfg(feature = "cache")]
use pingora_http::RequestHeader;
use pingora_http::ResponseHeader;
use sha2::{Digest as Sha2Digest, Sha256};

/// Maximum tracked raw keys / per-key purge epochs per cache zone before generation rollover.
pub const MAX_TRACKED_CACHE_KEYS: usize = 65_536;
/// Number of lock-free `ArcSwap` shards partitioning [`ZoneKeyShard`] (`65_536 / 512 = 128` keys/shard)
/// so RCU writes stay O(1) instead of cloning 65k entries per insert.
const KEY_INDEX_SHARDS: usize = 512;
const SHARD_MAX_TRACKED_KEYS: usize = MAX_TRACKED_CACHE_KEYS / KEY_INDEX_SHARDS;
const MAX_TRACKED_DISK_CACHE_ENTRIES: usize = 65_536;

/// Number of independent LRU shards in `pingora_cache::eviction::lru::Manager`.
pub const CACHE_LRU_SHARDS: usize = 16;

/// Magic header for L2 on-disk cache files (`<root>/ab/cd/<sha256>.cache`).
#[cfg(feature = "cache")]
const DISK_CACHE_MAGIC: &[u8; 8] = b"NGNC0001";
/// Fixed binary header size for L2 cache files:
/// `8 (magic) + 8 (entry_id) + 4 (internal_len) + 4 (header_len) + 8 (body_len) = 32 bytes`.
#[cfg(feature = "cache")]
const DISK_CACHE_HEADER_LEN: usize = 32;
/// Maximum small L2 hit payload eagerly promoted into L1 in one blocking hop (`256 KiB`).
#[cfg(feature = "cache")]
const DISK_L1_PROMOTE_MAX_BYTES: usize = 256 * 1024;
/// Streaming read chunk size for large L2 disk hits (`64 KiB`).
#[cfg(feature = "cache")]
const DISK_STREAM_CHUNK_BYTES: usize = 64 * 1024;
/// Fixed capacity of the lock-free `MinUsesAdmissionPolicy` observation table (`16_384` slots = `128 KiB`).
const MIN_USES_TABLE_SLOTS: usize = 16_384;
const MIN_USES_MAX_PROBES: usize = 16;

/// Outcome recorded into `$upstream_cache_status` and `X-Cache-Status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum CacheStatus {
    /// Caching not configured on this route.
    #[default]
    Disabled,
    /// Fresh cached response served directly (`HIT`).
    Hit,
    /// Cache miss forwarded to upstream (`MISS`).
    Miss,
    /// Explicitly bypassed via `proxy_cache_bypass`, `Authorization`, or uncacheable method (`BYPASS`).
    Bypass,
    /// Stale cached response served during upstream error (`STALE`).
    Stale,
    /// Stale cached response served while a background subrequest refreshes it (`UPDATING`).
    Updating,
    /// Expired cached entry refreshed from upstream (`EXPIRED`).
    Expired,
    /// Conditional `304` revalidated cached entry (`REVALIDATED`).
    Revalidated,
}

impl CacheStatus {
    /// Returns the canonical Nginx `$upstream_cache_status` string (`None` when disabled).
    #[must_use]
    pub const fn as_header_str(self) -> Option<&'static str> {
        match self {
            Self::Disabled => None,
            Self::Hit => Some("HIT"),
            Self::Miss => Some("MISS"),
            Self::Bypass => Some("BYPASS"),
            Self::Stale => Some("STALE"),
            Self::Updating => Some("UPDATING"),
            Self::Expired => Some("EXPIRED"),
            Self::Revalidated => Some("REVALIDATED"),
        }
    }
}

/// Classifies the final Nginx `$upstream_cache_status` from Pingora's `CachePhase`.
#[cfg(feature = "cache")]
#[must_use]
pub const fn classify_cache_status(phase: CachePhase, had_bypass: bool) -> CacheStatus {
    match phase {
        CachePhase::Hit => CacheStatus::Hit,
        CachePhase::Miss | CachePhase::Uninit | CachePhase::CacheKey => CacheStatus::Miss,
        CachePhase::Bypass => CacheStatus::Bypass,
        CachePhase::Stale => CacheStatus::Stale,
        CachePhase::StaleUpdating => CacheStatus::Updating,
        CachePhase::Expired | CachePhase::RevalidatedNoCache(_) => CacheStatus::Expired,
        CachePhase::Revalidated => CacheStatus::Revalidated,
        CachePhase::Disabled(NoCacheReason::NeverEnabled) => CacheStatus::Disabled,
        CachePhase::Disabled(NoCacheReason::Deferred) => CacheStatus::Bypass,
        CachePhase::Disabled(_) => {
            if had_bypass {
                CacheStatus::Bypass
            } else {
                CacheStatus::Miss
            }
        }
    }
}

/// Pre-parsed `proxy_cache_use_stale` policy flags compiled once per location/zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CacheUseStalePolicy {
    /// Serve stale when upstream connect/write fails (`error`).
    pub error: bool,
    /// Serve stale on upstream connect/read/write timeout (`timeout`).
    pub timeout: bool,
    /// Serve stale on malformed upstream response header (`invalid_header`).
    pub invalid_header: bool,
    /// Serve stale while another request is updating the expired entry (`updating`).
    pub updating: bool,
    /// Serve stale on HTTP `500` (`http_500`).
    pub http_500: bool,
    /// Serve stale on HTTP `502` (`http_502`).
    pub http_502: bool,
    /// Serve stale on HTTP `503` (`http_503`).
    pub http_503: bool,
    /// Serve stale on HTTP `504` (`http_504`).
    pub http_504: bool,
    /// Serve stale on HTTP `403` (`http_403`).
    pub http_403: bool,
    /// Serve stale on HTTP `404` (`http_404`).
    pub http_404: bool,
    /// Serve stale on HTTP `429` (`http_429`).
    pub http_429: bool,
}

impl CacheUseStalePolicy {
    /// Default grace window (in seconds) advertised to `CacheMeta` when `use_stale` is enabled.
    pub const DEFAULT_STALE_WINDOW_SECS: u32 = 300;

    /// Compiles a list of `proxy_cache_use_stale` condition tokens into [`CacheUseStalePolicy`].
    #[must_use]
    pub fn from_tokens(tokens: &[String]) -> Self {
        let mut pol = Self::default();
        for raw in tokens {
            let tok = raw.trim();
            if tok.eq_ignore_ascii_case("off") {
                return Self::default();
            } else if tok.eq_ignore_ascii_case("error") {
                pol.error = true;
            } else if tok.eq_ignore_ascii_case("timeout") {
                pol.timeout = true;
            } else if tok.eq_ignore_ascii_case("invalid_header") {
                pol.invalid_header = true;
            } else if tok.eq_ignore_ascii_case("updating") {
                pol.updating = true;
            } else if tok.eq_ignore_ascii_case("http_500") {
                pol.http_500 = true;
            } else if tok.eq_ignore_ascii_case("http_502") {
                pol.http_502 = true;
            } else if tok.eq_ignore_ascii_case("http_503") {
                pol.http_503 = true;
            } else if tok.eq_ignore_ascii_case("http_504") {
                pol.http_504 = true;
            } else if tok.eq_ignore_ascii_case("http_403") {
                pol.http_403 = true;
            } else if tok.eq_ignore_ascii_case("http_404") {
                pol.http_404 = true;
            } else if tok.eq_ignore_ascii_case("http_429") {
                pol.http_429 = true;
            }
        }
        pol
    }

    /// Returns `true` if any stale condition is enabled.
    #[must_use]
    pub const fn any_enabled(&self) -> bool {
        self.error
            || self.timeout
            || self.invalid_header
            || self.updating
            || self.http_500
            || self.http_502
            || self.http_503
            || self.http_504
            || self.http_403
            || self.http_404
            || self.http_429
    }

    /// Returns `true` if stale content may be served during a background update (`updating`).
    #[must_use]
    pub const fn allows_updating(&self) -> bool {
        self.updating
    }

    /// Returns the stale-while-revalidate window in seconds for `CacheMeta::new`.
    #[must_use]
    pub const fn stale_while_revalidate_secs(&self) -> u32 {
        if self.updating {
            Self::DEFAULT_STALE_WINDOW_SECS
        } else {
            0
        }
    }

    /// Returns the stale-if-error window in seconds for `CacheMeta::new`.
    #[must_use]
    pub const fn stale_if_error_secs(&self) -> u32 {
        if self.error
            || self.timeout
            || self.invalid_header
            || self.http_500
            || self.http_502
            || self.http_503
            || self.http_504
            || self.http_403
            || self.http_404
            || self.http_429
        {
            Self::DEFAULT_STALE_WINDOW_SECS
        } else {
            0
        }
    }

    /// Evaluates whether a Pingora upstream failure permits serving a stale cached entry.
    #[must_use]
    pub fn should_serve_stale_error(&self, err: Option<&Error>) -> bool {
        let Some(e) = err else {
            return self.updating;
        };
        match e.etype() {
            ErrorType::ConnectTimedout | ErrorType::ReadTimedout | ErrorType::WriteTimedout => {
                self.timeout
            }
            ErrorType::InvalidHTTPHeader | ErrorType::Custom("InvalidChunk") => self.invalid_header,
            ErrorType::HTTPStatus(500) => self.http_500,
            ErrorType::HTTPStatus(502) => self.http_502,
            ErrorType::HTTPStatus(503) => self.http_503,
            ErrorType::HTTPStatus(504) => self.http_504,
            ErrorType::HTTPStatus(403) => self.http_403,
            ErrorType::HTTPStatus(404) => self.http_404,
            ErrorType::HTTPStatus(429) => self.http_429,
            _ => self.error,
        }
    }
}

/// Lock-free fixed-capacity open-addressed `proxy_cache_min_uses` admission tracker.
///
/// Tracks per-key miss observation counts using atomic 64-bit `(tag32 << 32) | count32` slots
/// (`128 KiB` fixed ceiling, zero heap growth under flood, zero `Mutex` across `.await`).
pub struct MinUsesAdmissionPolicy {
    min_uses: u32,
    slots: Box<[AtomicU64]>,
}

impl std::fmt::Debug for MinUsesAdmissionPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MinUsesAdmissionPolicy")
            .field("min_uses", &self.min_uses)
            .finish()
    }
}

impl MinUsesAdmissionPolicy {
    /// Creates a new [`MinUsesAdmissionPolicy`] requiring `min_uses` hits/misses before admission.
    #[must_use]
    pub fn new(min_uses: u32) -> Self {
        let mut slots = Vec::with_capacity(MIN_USES_TABLE_SLOTS);
        slots.resize_with(MIN_USES_TABLE_SLOTS, || AtomicU64::new(0));
        Self {
            min_uses: min_uses.max(1),
            slots: slots.into_boxed_slice(),
        }
    }

    /// Configured minimum request threshold before caching.
    #[must_use]
    pub const fn min_uses(&self) -> u32 {
        self.min_uses
    }

    /// Records one observation for a 128-bit key digest and returns `(admit, observed_count)`.
    #[must_use]
    pub fn observe_bytes(&self, key_bytes: &[u8]) -> (bool, u32) {
        if self.min_uses <= 1 {
            return (true, 1);
        }
        let digest = Sha256::digest(key_bytes);
        let mut lo_bytes = [0_u8; 8];
        let mut hi_bytes = [0_u8; 4];
        if let Some(s) = digest.get(0..8) {
            lo_bytes.copy_from_slice(s);
        }
        if let Some(s) = digest.get(8..12) {
            hi_bytes.copy_from_slice(s);
        }
        let base = usize::try_from(u64::from_le_bytes(lo_bytes)).unwrap_or(0);
        let tag = u32::from_le_bytes(hi_bytes).max(1);
        let mask = MIN_USES_TABLE_SLOTS - 1;

        for probe in 0..MIN_USES_MAX_PROBES {
            let idx = base.wrapping_add(probe) & mask;
            let Some(slot) = self.slots.get(idx) else {
                break;
            };
            loop {
                let cur = slot.load(Ordering::Acquire);
                if cur == 0 {
                    let next = (u64::from(tag) << 32) | 1;
                    if slot
                        .compare_exchange_weak(0, next, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        return (1 >= self.min_uses, 1);
                    }
                    continue;
                }
                let slot_tag = (cur >> 32) as u32;
                let slot_count = cur as u32;
                if slot_tag == tag {
                    let new_count = slot_count.saturating_add(1).min(self.min_uses);
                    if new_count == slot_count {
                        return (new_count >= self.min_uses, new_count);
                    }
                    let next = (u64::from(tag) << 32) | u64::from(new_count);
                    if slot
                        .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        return (new_count >= self.min_uses, new_count);
                    }
                    continue;
                }
                break;
            }
        }

        // Probe window saturated: deterministically evict the primary probe slot so table never stalls.
        if let Some(slot) = self.slots.get(base & mask) {
            let next = (u64::from(tag) << 32) | 1;
            slot.store(next, Ordering::Release);
        }
        (1 >= self.min_uses, 1)
    }

    /// Convenience wrapper observing an arbitrary string key.
    #[must_use]
    pub fn observe_str(&self, raw_key: &str) -> (bool, u32) {
        self.observe_bytes(raw_key.as_bytes())
    }
}

#[cfg(feature = "cache")]
impl AdmissionPolicy for MinUsesAdmissionPolicy {
    fn observe(&self, key: &CacheKey) -> Decision {
        let (admit, observed) = self.observe_bytes(&key.combined_bin());
        if admit {
            Decision::Ready { observed }
        } else {
            Decision::Defer { observed }
        }
    }
}

/// Pre-compiled per-location caching policy (`proxy_cache_lock`, `proxy_cache_use_stale`,
/// `proxy_cache_valid`, `proxy_cache_methods`, `proxy_cache_min_uses`).
#[derive(Debug, Clone)]
pub struct CompiledCachePolicy {
    /// Location-level `proxy_cache_lock`.
    pub lock: bool,
    /// Pre-parsed `proxy_cache_use_stale` policy flags.
    pub use_stale: CacheUseStalePolicy,
    /// Per-status TTL rules (`proxy_cache_valid`).
    pub valid: Box<[(Vec<u16>, DurationSpec)]>,
    /// Minimum request count before caching (`proxy_cache_min_uses`).
    pub min_uses: u32,
    /// Cacheable HTTP methods (`proxy_cache_methods`, uppercase).
    pub methods: Box<[String]>,
    /// Optional lock-free `MinUsesAdmissionPolicy` when `min_uses > 1`.
    pub min_uses_tracker: Option<Arc<MinUsesAdmissionPolicy>>,
}

impl Default for CompiledCachePolicy {
    fn default() -> Self {
        Self {
            lock: false,
            use_stale: CacheUseStalePolicy::default(),
            valid: Box::new([]),
            min_uses: 1,
            methods: Box::new([String::from("GET"), String::from("HEAD")]),
            min_uses_tracker: None,
        }
    }
}

impl CompiledCachePolicy {
    /// Compiles per-location cache policy directives into [`CompiledCachePolicy`].
    #[must_use]
    pub fn compile(
        lock: bool,
        use_stale_tokens: &[String],
        valid_rules: &[(Vec<u16>, DurationSpec)],
        min_uses: u32,
        methods: &[String],
    ) -> Self {
        let norm_methods: Box<[String]> = if methods.is_empty() {
            Box::new([String::from("GET"), String::from("HEAD")])
        } else {
            methods
                .iter()
                .map(|m| m.trim().to_ascii_uppercase())
                .collect::<Vec<_>>()
                .into_boxed_slice()
        };
        let eff_min_uses = min_uses.max(1);
        let min_uses_tracker =
            (eff_min_uses > 1).then(|| Arc::new(MinUsesAdmissionPolicy::new(eff_min_uses)));
        Self {
            lock,
            use_stale: CacheUseStalePolicy::from_tokens(use_stale_tokens),
            valid: valid_rules.to_vec().into_boxed_slice(),
            min_uses: eff_min_uses,
            methods: norm_methods,
            min_uses_tracker,
        }
    }

    /// Returns `true` if `method` is permitted by `proxy_cache_methods`.
    #[must_use]
    pub fn is_method_cacheable(&self, method: &http::Method) -> bool {
        let m_str = method.as_str();
        self.methods
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(m_str))
    }

    /// Resolves the TTL duration for `status` from `proxy_cache_valid` rules.
    #[must_use]
    pub fn resolve_ttl(&self, status: u16) -> Option<Duration> {
        resolve_cache_ttl(status, &self.valid)
    }

    /// Evaluates whether a response with `raw_key` satisfies `proxy_cache_min_uses`.
    #[must_use]
    pub fn check_min_uses(&self, raw_key: &str) -> bool {
        match &self.min_uses_tracker {
            Some(tracker) => tracker.observe_str(raw_key).0,
            None => true,
        }
    }
}

// ============================================================================
// Hybrid L1 Memory + L2 Sharded Disk Cache Storage
// ============================================================================

#[cfg(feature = "cache")]
#[derive(Debug, Clone)]
struct L1Entry {
    entry_id: u64,
    meta: (Vec<u8>, Vec<u8>),
    body: Arc<Vec<u8>>,
    weight: usize,
    access_seq: u64,
}

#[cfg(feature = "cache")]
#[derive(Debug, Default)]
struct L1Store {
    entries: HashMap<String, L1Entry>,
    total_bytes: usize,
    seq: u64,
}

#[cfg(feature = "cache")]
impl L1Store {
    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.wrapping_add(1);
        self.seq
    }

    fn insert_bounded(&mut self, key: String, entry: L1Entry, memory_limit: usize) {
        if entry.weight > memory_limit {
            return;
        }
        if let Some(prev) = self.entries.remove(&key) {
            self.total_bytes = self.total_bytes.saturating_sub(prev.weight);
        }
        let incoming = entry.weight;
        while self.total_bytes.saturating_add(incoming) > memory_limit {
            let oldest = self
                .entries
                .iter()
                .min_by_key(|(_, v)| v.access_seq)
                .map(|(k, _)| k.clone());
            let Some(evict_k) = oldest else {
                break;
            };
            if let Some(evicted) = self.entries.remove(&evict_k) {
                self.total_bytes = self.total_bytes.saturating_sub(evicted.weight);
            }
        }
        self.total_bytes = self.total_bytes.saturating_add(incoming);
        self.entries.insert(key, entry);
    }

    fn remove_matching(&mut self, combined_key: &str, expected_id: Option<u64>) -> Option<u64> {
        let current_id = self.entries.get(combined_key)?.entry_id;
        if let Some(exp) = expected_id
            && current_id != exp
        {
            return None;
        }
        if let Some(removed) = self.entries.remove(combined_key) {
            self.total_bytes = self.total_bytes.saturating_sub(removed.weight);
            Some(removed.entry_id)
        } else {
            None
        }
    }
}

#[cfg(feature = "cache")]
#[derive(Debug, Clone)]
struct DiskEntryMeta {
    seq: u64,
    path: PathBuf,
    size_bytes: u64,
    entry_id: u64,
}

#[cfg(feature = "cache")]
#[derive(Debug, Default)]
struct DiskLruState {
    by_hash: HashMap<String, DiskEntryMeta>,
    order: BTreeMap<u64, String>,
    seq: u64,
}

#[cfg(feature = "cache")]
impl DiskLruState {
    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.saturating_add(1);
        self.seq
    }

    fn record_write(
        &mut self,
        sha_hex: String,
        path: PathBuf,
        size_bytes: u64,
        entry_id: u64,
        disk_bytes: &AtomicU64,
        max_disk_size: Option<u64>,
    ) -> Vec<PathBuf> {
        if let Some(prev) = self.by_hash.remove(&sha_hex) {
            self.order.remove(&prev.seq);
            disk_bytes.fetch_sub(prev.size_bytes, Ordering::AcqRel);
        }
        let seq = self.next_seq();
        self.order.insert(seq, sha_hex.clone());
        self.by_hash.insert(
            sha_hex,
            DiskEntryMeta {
                seq,
                path,
                size_bytes,
                entry_id,
            },
        );
        let mut previous = disk_bytes.load(Ordering::Acquire);
        let overflowed = loop {
            let next = previous.saturating_add(size_bytes);
            match disk_bytes.compare_exchange_weak(
                previous,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    break size_bytes > u64::MAX - previous;
                }
                Err(observed) => previous = observed,
            }
        };
        let mut total = if overflowed {
            let exact_saturated = self
                .by_hash
                .values()
                .fold(0_u64, |sum, entry| sum.saturating_add(entry.size_bytes));
            disk_bytes.store(exact_saturated, Ordering::Release);
            exact_saturated
        } else {
            previous.saturating_add(size_bytes)
        };
        let mut victims = Vec::new();
        loop {
            let over_byte_cap = max_disk_size.is_some_and(|cap| total > cap);
            let over_entry_cap = self.by_hash.len() > MAX_TRACKED_DISK_CACHE_ENTRIES;
            if !over_byte_cap && !over_entry_cap {
                break;
            }
            let Some((&oldest_seq, oldest_hash)) = self.order.iter().next() else {
                break;
            };
            let hash_owned = oldest_hash.clone();
            self.order.remove(&oldest_seq);
            if let Some(victim) = self.by_hash.remove(&hash_owned) {
                total = total.saturating_sub(victim.size_bytes);
                disk_bytes.fetch_sub(victim.size_bytes, Ordering::AcqRel);
                victims.push(victim.path);
            }
        }
        victims
    }

    fn touch(&mut self, sha_hex: &str) {
        if self.by_hash.contains_key(sha_hex) {
            let next_seq = self.next_seq();
            if let Some(meta) = self.by_hash.get_mut(sha_hex) {
                self.order.remove(&meta.seq);
                meta.seq = next_seq;
                self.order.insert(next_seq, sha_hex.to_owned());
            }
        }
    }

    fn remove_entry(
        &mut self,
        sha_hex: &str,
        expected_id: Option<u64>,
        disk_bytes: &AtomicU64,
    ) -> Option<DiskEntryMeta> {
        let current_id = self.by_hash.get(sha_hex)?.entry_id;
        if let Some(exp) = expected_id
            && current_id != exp
        {
            return None;
        }
        if let Some(removed) = self.by_hash.remove(sha_hex) {
            self.order.remove(&removed.seq);
            disk_bytes.fetch_sub(removed.size_bytes, Ordering::AcqRel);
            Some(removed)
        } else {
            None
        }
    }

    fn drain_all(&mut self, disk_bytes: &AtomicU64) -> Vec<PathBuf> {
        let paths: Vec<PathBuf> = self.by_hash.drain().map(|(_, v)| v.path).collect();
        self.order.clear();
        disk_bytes.store(0, Ordering::Release);
        paths
    }
}

/// Hybrid L1 Memory + optional sharded L2 Disk [`pingora_cache::Storage`] backend.
///
/// - **L1 Memory**: Strictly bounded to `memory_limit` bytes, cooperating with
///   `pingora_cache::eviction::lru::Manager`. `PurgeType::Eviction` removes entries from L1 RAM
///   only (preserving L2 disk if configured), while `PurgeType::Invalidation` deletes both L1 and L2.
/// - **L2 Disk**: When `disk_root` is `Some`, stores serialized `CacheMeta` + body in sharded
///   subdirectories (`<root>/ab/cd/<sha256>.cache`) via `tokio::task::spawn_blocking` atomic
///   write-temp-then-rename, enforcing `max_disk_size` via atomic byte tracking and LRU unlink.
#[cfg(feature = "cache")]
pub struct HybridCacheStorage {
    memory_limit: usize,
    disk_root: Option<PathBuf>,
    max_disk_size: Option<u64>,
    l1: Mutex<L1Store>,
    disk_lru: Mutex<DiskLruState>,
    disk_bytes: AtomicU64,
    next_entry_id: AtomicU64,
}

#[cfg(feature = "cache")]
impl std::fmt::Debug for HybridCacheStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HybridCacheStorage")
            .field("memory_limit", &self.memory_limit)
            .field("disk_root", &self.disk_root)
            .field("max_disk_size", &self.max_disk_size)
            .field("disk_bytes", &self.disk_bytes.load(Ordering::Relaxed))
            .finish()
    }
}

#[cfg(feature = "cache")]
impl HybridCacheStorage {
    /// Creates a new [`HybridCacheStorage`] with `memory_limit` L1 budget and optional L2 disk store.
    #[must_use]
    pub fn new(
        memory_limit: usize,
        disk_root: Option<PathBuf>,
        max_disk_size: Option<u64>,
    ) -> Self {
        let disk_root = disk_root.and_then(|root| match std::fs::symlink_metadata(&root) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
                tracing::warn!(path = %root.display(), "disabling cache disk root that is not a real directory");
                None
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Some(root),
            Ok(_) => Some(root),
            Err(err) => {
                tracing::warn!(path = %root.display(), error = %err, "disabling inaccessible cache disk root");
                None
            }
        });
        let storage = Self {
            memory_limit: memory_limit.max(1),
            disk_root,
            max_disk_size,
            l1: Mutex::new(L1Store::default()),
            disk_lru: Mutex::new(DiskLruState::default()),
            disk_bytes: AtomicU64::new(0),
            next_entry_id: AtomicU64::new(1),
        };
        if let Some(ref root) = storage.disk_root {
            storage.rehydrate_disk_index_sync(root);
        }
        storage
    }

    /// Current L1 in-memory weight in bytes.
    #[must_use]
    pub fn l1_bytes(&self) -> usize {
        self.l1.lock().map_or(0, |g| g.total_bytes)
    }

    /// Current number of items resident in L1 memory.
    #[must_use]
    pub fn l1_item_count(&self) -> usize {
        self.l1.lock().map_or(0, |g| g.entries.len())
    }

    /// Configured L1 memory limit in bytes.
    #[must_use]
    pub const fn memory_limit(&self) -> usize {
        self.memory_limit
    }

    /// Current L2 disk usage in bytes tracked atomically.
    #[must_use]
    pub fn disk_bytes(&self) -> u64 {
        self.disk_bytes.load(Ordering::Acquire)
    }

    /// Current number of entries tracked in L2 disk LRU.
    #[must_use]
    pub fn disk_item_count(&self) -> usize {
        self.disk_lru.lock().map_or(0, |g| g.by_hash.len())
    }

    /// Computes `<root>/ab/cd/<sha256>.cache` and `<sha256>` for a 128-bit `combined_bin` hash.
    #[must_use]
    pub fn disk_path_for_combined(&self, combined_bin: &[u8; 16]) -> Option<(String, PathBuf)> {
        let root = self.disk_root.as_ref()?;
        Some(sharded_cache_path(root, combined_bin))
    }

    fn rehydrate_disk_index_sync(&self, root: &Path) {
        if std::fs::symlink_metadata(root).is_ok_and(|meta| meta.file_type().is_symlink()) {
            tracing::warn!(path = %root.display(), "refusing symlink as cache disk root");
            return;
        }
        if let Err(err) = std::fs::create_dir_all(root) {
            tracing::warn!(path = %root.display(), error = %err, "failed to create cache disk directory");
            return;
        }
        set_private_dir_mode(root);
        let mut discovered: Vec<(SystemTime, String, PathBuf, u64, u64)> = Vec::new();
        scan_cache_dir_recursive(
            root,
            &mut discovered,
            Some(MAX_TRACKED_DISK_CACHE_ENTRIES),
            0,
        );
        discovered.sort_by_key(|(mtime, _, _, _, _)| *mtime);

        let mut evicted_paths = Vec::new();
        if let Ok(mut guard) = self.disk_lru.lock() {
            for (_mtime, sha_hex, path, size_bytes, entry_id) in discovered {
                let mut victims = guard.record_write(
                    sha_hex,
                    path,
                    size_bytes,
                    entry_id,
                    &self.disk_bytes,
                    self.max_disk_size,
                );
                evicted_paths.append(&mut victims);
            }
        }
        for victim in evicted_paths {
            let _ = std::fs::remove_file(victim);
        }
    }

    fn remove_l1_and_collect_disk_paths(
        &self,
        combined_keys: &[([u8; 16], String)],
    ) -> Vec<PathBuf> {
        if let Ok(mut l1) = self.l1.lock() {
            for (_, combined_hex) in combined_keys {
                let _ = l1.remove_matching(combined_hex, None);
            }
        }
        let mut to_unlink = Vec::new();
        if let Some(ref root) = self.disk_root
            && let Ok(mut disk) = self.disk_lru.lock()
        {
            for (bin, _) in combined_keys {
                let (sha_hex, path) = sharded_cache_path(root, bin);
                if let Some(removed) = disk.remove_entry(&sha_hex, None, &self.disk_bytes) {
                    to_unlink.push(removed.path);
                } else {
                    to_unlink.push(path);
                }
            }
        }
        to_unlink
    }

    fn flush_all_and_collect_disk_paths(&self) -> Vec<PathBuf> {
        if let Ok(mut l1) = self.l1.lock() {
            l1.entries.clear();
            l1.total_bytes = 0;
        }
        let mut paths = if let Ok(mut disk) = self.disk_lru.lock() {
            disk.drain_all(&self.disk_bytes)
        } else {
            Vec::new()
        };
        if let Some(ref root) = self.disk_root {
            let mut extra = Vec::new();
            scan_cache_dir_recursive(root, &mut extra, None, 0);
            for (_, _, p, _, _) in extra {
                if !paths.contains(&p) {
                    paths.push(p);
                }
            }
        }
        paths
    }
}

#[cfg(feature = "cache")]
fn sharded_cache_path(root: &Path, combined_bin: &[u8; 16]) -> (String, PathBuf) {
    let digest = Sha256::digest(combined_bin);
    let sha_hex = hex::encode(digest);
    let ab = sha_hex.get(0..2).unwrap_or("00");
    let cd = sha_hex.get(2..4).unwrap_or("00");
    let mut path = root.join(ab);
    path.push(cd);
    path.push(format!("{sha_hex}.cache"));
    (sha_hex, path)
}

#[cfg(feature = "cache")]
fn scan_cache_dir_recursive(
    dir: &Path,
    out: &mut Vec<(SystemTime, String, PathBuf, u64, u64)>,
    max_entries: Option<usize>,
    depth: usize,
) {
    if max_entries.is_some_and(|limit| out.len() >= limit) {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            if depth < 2 {
                scan_cache_dir_recursive(&path, out, max_entries, depth + 1);
            }
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if fname.ends_with(".tmp") && fname.starts_with('.') {
            let _ = std::fs::remove_file(&path);
            continue;
        }
        if let Some(sha_hex) = fname.strip_suffix(".cache")
            && sha_hex.len() == 64
        {
            if max_entries.is_some_and(|limit| out.len() >= limit) {
                return;
            }
            if let Some(entry_id) = read_disk_entry_id(&path) {
                let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
                out.push((mtime, sha_hex.to_owned(), path, meta.len(), entry_id));
            }
        }
    }
}

#[cfg(feature = "cache")]
fn read_disk_entry_id(path: &Path) -> Option<u64> {
    let mut file = open_regular_cache_file(path).ok()?;
    let mut hdr = [0_u8; DISK_CACHE_HEADER_LEN];
    file.read_exact(&mut hdr).ok()?;
    if hdr.get(0..8) != Some(DISK_CACHE_MAGIC.as_slice()) {
        return None;
    }
    let id_slice: [u8; 8] = hdr.get(8..16)?.try_into().ok()?;
    Some(u64::from_le_bytes(id_slice))
}

#[cfg(feature = "cache")]
fn encode_disk_cache_header(
    entry_id: u64,
    internal_len: usize,
    header_len: usize,
    body_len: usize,
) -> Option<[u8; DISK_CACHE_HEADER_LEN]> {
    let int_u32 = u32::try_from(internal_len).ok()?;
    let hdr_u32 = u32::try_from(header_len).ok()?;
    let body_u64 = u64::try_from(body_len).ok()?;
    let mut buf = [0_u8; DISK_CACHE_HEADER_LEN];
    buf.get_mut(0..8)?.copy_from_slice(DISK_CACHE_MAGIC);
    buf.get_mut(8..16)?.copy_from_slice(&entry_id.to_le_bytes());
    buf.get_mut(16..20)?.copy_from_slice(&int_u32.to_le_bytes());
    buf.get_mut(20..24)?.copy_from_slice(&hdr_u32.to_le_bytes());
    buf.get_mut(24..32)?
        .copy_from_slice(&body_u64.to_le_bytes());
    Some(buf)
}

#[cfg(feature = "cache")]
#[derive(Debug)]
struct ParsedDiskHeader {
    entry_id: u64,
    internal: Vec<u8>,
    header: Vec<u8>,
    body_offset: u64,
    body_len: usize,
    total_file_len: u64,
}

#[cfg(feature = "cache")]
fn read_disk_header_sync(path: &Path) -> Result<ParsedDiskHeader, ()> {
    let mut file = open_regular_cache_file(path).map_err(|_| ())?;
    let file_meta = file.metadata().map_err(|_| ())?;
    let total_file_len = file_meta.len();
    let mut hdr = [0_u8; DISK_CACHE_HEADER_LEN];
    file.read_exact(&mut hdr).map_err(|_| ())?;
    if hdr.get(0..8) != Some(DISK_CACHE_MAGIC.as_slice()) {
        return Err(());
    }
    let id_bytes: [u8; 8] = hdr.get(8..16).and_then(|s| s.try_into().ok()).ok_or(())?;
    let int_bytes: [u8; 4] = hdr.get(16..20).and_then(|s| s.try_into().ok()).ok_or(())?;
    let hdr_bytes: [u8; 4] = hdr.get(20..24).and_then(|s| s.try_into().ok()).ok_or(())?;
    let body_bytes: [u8; 8] = hdr.get(24..32).and_then(|s| s.try_into().ok()).ok_or(())?;

    let entry_id = u64::from_le_bytes(id_bytes);
    let internal_len = u32::from_le_bytes(int_bytes) as usize;
    let header_len = u32::from_le_bytes(hdr_bytes) as usize;
    let body_len_u64 = u64::from_le_bytes(body_bytes);
    let body_len = usize::try_from(body_len_u64).map_err(|_| ())?;

    let body_offset = (DISK_CACHE_HEADER_LEN as u64)
        .checked_add(internal_len as u64)
        .and_then(|v| v.checked_add(header_len as u64))
        .ok_or(())?;
    let expected_total = body_offset.checked_add(body_len_u64).ok_or(())?;
    if total_file_len != expected_total {
        return Err(());
    }
    // Sanity bound on metadata buffers (16 MiB).
    if internal_len > 16 * 1024 * 1024 || header_len > 16 * 1024 * 1024 {
        return Err(());
    }
    let mut internal = vec![0_u8; internal_len];
    let mut header = vec![0_u8; header_len];
    file.read_exact(&mut internal).map_err(|_| ())?;
    file.read_exact(&mut header).map_err(|_| ())?;

    Ok(ParsedDiskHeader {
        entry_id,
        internal,
        header,
        body_offset,
        body_len,
        total_file_len,
    })
}

#[cfg(feature = "cache")]
fn open_regular_cache_file(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK | nix::libc::O_CLOEXEC);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "cache entry is not a regular file",
        ));
    }
    Ok(file)
}

#[cfg(feature = "cache")]
static CACHE_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[cfg(feature = "cache")]
fn set_private_dir_mode(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    let _ = path;
}

#[cfg(feature = "cache")]
fn random_cache_nonce_u64() -> u64 {
    let mut bytes = [0_u8; 8];
    #[cfg(feature = "tls-openssl")]
    if openssl::rand::rand_bytes(&mut bytes).is_ok() {
        return u64::from_le_bytes(bytes);
    }
    #[cfg(unix)]
    {
        if let Ok(mut f) = std::fs::File::open("/dev/urandom")
            && f.read_exact(&mut bytes).is_ok()
        {
            return u64::from_le_bytes(bytes);
        }
    }
    CACHE_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
}

#[cfg(feature = "cache")]
fn atomic_write_disk_file_sync(
    final_path: &Path,
    entry_id: u64,
    internal: &[u8],
    header: &[u8],
    body: &[u8],
) -> std::io::Result<u64> {
    let parent = final_path.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "cache path has no parent")
    })?;
    std::fs::create_dir_all(parent)?;
    set_private_dir_mode(parent);
    if let Some(grand) = parent.parent() {
        set_private_dir_mode(grand);
    }
    let fname = final_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("entry.cache");
    let seq = CACHE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nonce = random_cache_nonce_u64();
    let tmp_path = parent.join(format!(
        ".{fname}.{entry_id}.{}.{seq}.{nonce:016x}.tmp",
        std::process::id()
    ));
    let hdr = encode_disk_cache_header(entry_id, internal.len(), header.len(), body.len())
        .ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "metadata exceeds u32")
        })?;

    let write_res: std::io::Result<u64> = (|| {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp_path)?;
        f.write_all(&hdr)?;
        f.write_all(internal)?;
        f.write_all(header)?;
        f.write_all(body)?;
        f.sync_data()?;
        drop(f);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600));
        }
        std::fs::rename(&tmp_path, final_path)?;
        Ok((DISK_CACHE_HEADER_LEN + internal.len() + header.len() + body.len()) as u64)
    })();

    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}

#[cfg(feature = "cache")]
struct L1HitHandler {
    entry_id: u64,
    weight: usize,
    body: Arc<Vec<u8>>,
    range_start: usize,
    range_end: usize,
    done: bool,
}

#[cfg(feature = "cache")]
#[async_trait]
impl HandleHit for L1HitHandler {
    async fn read_body(&mut self) -> PingoraResult<Option<Bytes>> {
        if self.done {
            return Ok(None);
        }
        self.done = true;
        let slice = self
            .body
            .get(self.range_start..self.range_end)
            .unwrap_or(&[]);
        Ok(Some(Bytes::copy_from_slice(slice)))
    }

    async fn finish(
        self: Box<Self>,
        _storage: &'static (dyn Storage + Sync),
        _key: &CacheKey,
        _trace: &SpanHandle,
    ) -> PingoraResult<()> {
        Ok(())
    }

    fn can_seek(&self) -> bool {
        true
    }

    fn seek(&mut self, start: usize, end: Option<usize>) -> PingoraResult<()> {
        if start >= self.body.len() {
            return Err(Error::explain(
                ErrorType::InternalError,
                format!("seek start out of range {start} >= {}", self.body.len()),
            ));
        }
        self.range_start = start;
        self.range_end = end.map_or(self.body.len(), |e| e.min(self.body.len()));
        self.done = false;
        Ok(())
    }

    fn get_eviction_weight(&self) -> usize {
        self.weight
    }

    fn entry_id(&self) -> Option<CacheEntryId> {
        Some(CacheEntryId::new(self.entry_id))
    }

    fn as_any(&self) -> &(dyn Any + Send + Sync) {
        self
    }

    fn as_any_mut(&mut self) -> &mut (dyn Any + Send + Sync) {
        self
    }
}

#[cfg(feature = "cache")]
struct DiskHitHandler {
    entry_id: u64,
    weight: usize,
    path: PathBuf,
    body_offset: u64,
    body_len: usize,
    cursor: usize,
    range_end: usize,
}

#[cfg(feature = "cache")]
#[async_trait]
impl HandleHit for DiskHitHandler {
    async fn read_body(&mut self) -> PingoraResult<Option<Bytes>> {
        if self.cursor >= self.range_end {
            return Ok(None);
        }
        let remaining = self.range_end.saturating_sub(self.cursor);
        let to_read = remaining.min(DISK_STREAM_CHUNK_BYTES);
        let read_pos = self.body_offset.saturating_add(self.cursor as u64);
        let path = self.path.clone();

        let chunk = tokio::task::spawn_blocking(move || -> std::io::Result<Vec<u8>> {
            let mut file = open_regular_cache_file(&path)?;
            file.seek(SeekFrom::Start(read_pos))?;
            let mut buf = vec![0_u8; to_read];
            let mut filled = 0;
            while filled < to_read {
                let target = buf.get_mut(filled..).unwrap_or(&mut []);
                let n = file.read(target)?;
                if n == 0 {
                    break;
                }
                filled += n;
            }
            buf.truncate(filled);
            Ok(buf)
        })
        .await
        .map_err(|e| Error::explain(ErrorType::InternalError, format!("disk cache join: {e}")))?
        .or_err(ErrorType::InternalError, "failed to read L2 cache body")?;

        if chunk.is_empty() {
            self.cursor = self.range_end;
            return Ok(None);
        }
        self.cursor = self.cursor.saturating_add(chunk.len());
        Ok(Some(Bytes::from(chunk)))
    }

    async fn finish(
        self: Box<Self>,
        _storage: &'static (dyn Storage + Sync),
        _key: &CacheKey,
        _trace: &SpanHandle,
    ) -> PingoraResult<()> {
        Ok(())
    }

    fn can_seek(&self) -> bool {
        true
    }

    fn seek(&mut self, start: usize, end: Option<usize>) -> PingoraResult<()> {
        if start >= self.body_len {
            return Err(Error::explain(
                ErrorType::InternalError,
                format!("seek start out of range {start} >= {}", self.body_len),
            ));
        }
        self.cursor = start;
        self.range_end = end.map_or(self.body_len, |e| e.min(self.body_len));
        Ok(())
    }

    fn get_eviction_weight(&self) -> usize {
        self.weight
    }

    fn entry_id(&self) -> Option<CacheEntryId> {
        Some(CacheEntryId::new(self.entry_id))
    }

    fn as_any(&self) -> &(dyn Any + Send + Sync) {
        self
    }

    fn as_any_mut(&mut self) -> &mut (dyn Any + Send + Sync) {
        self
    }
}

#[cfg(feature = "cache")]
struct HybridMissHandler {
    storage: &'static HybridCacheStorage,
    combined_hex: String,
    combined_bin: [u8; 16],
    entry_id: u64,
    meta_bytes: (Vec<u8>, Vec<u8>),
    body: Vec<u8>,
}

#[cfg(feature = "cache")]
const MAX_DEFAULT_DISK_CACHE_ENTRY_BYTES: usize = 256 * 1024 * 1024;

#[cfg(feature = "cache")]
#[async_trait]
impl HandleMiss for HybridMissHandler {
    async fn write_body(&mut self, data: Bytes, _eof: bool) -> PingoraResult<()> {
        let meta_len = self
            .meta_bytes
            .0
            .len()
            .saturating_add(self.meta_bytes.1.len());
        let max_entry_total = if self.storage.disk_root.is_some() {
            self.storage.max_disk_size.map_or_else(
                || {
                    self.storage
                        .memory_limit
                        .max(MAX_DEFAULT_DISK_CACHE_ENTRY_BYTES)
                },
                |cap| {
                    usize::try_from(cap)
                        .unwrap_or(usize::MAX)
                        .max(self.storage.memory_limit)
                        .min(MAX_DEFAULT_DISK_CACHE_ENTRY_BYTES)
                },
            )
        } else {
            self.storage.memory_limit
        };
        let total_with_chunk = meta_len
            .saturating_add(self.body.len())
            .saturating_add(data.len());
        if total_with_chunk > max_entry_total {
            return Err(Error::explain(
                ErrorType::Custom("CacheEntryTooLarge"),
                "cached response exceeded cache zone entry size ceiling",
            ));
        }
        self.body.extend_from_slice(&data);
        Ok(())
    }

    async fn finish(self: Box<Self>) -> PingoraResult<MissFinishType> {
        let weight = self
            .meta_bytes
            .0
            .len()
            .saturating_add(self.meta_bytes.1.len())
            .saturating_add(self.body.len());
        let body_arc = Arc::new(self.body);

        // 1. Insert into L1 if within memory_limit.
        if weight <= self.storage.memory_limit
            && let Ok(mut l1) = self.storage.l1.lock()
        {
            let seq = l1.next_seq();
            l1.insert_bounded(
                self.combined_hex.clone(),
                L1Entry {
                    entry_id: self.entry_id,
                    meta: self.meta_bytes.clone(),
                    body: Arc::clone(&body_arc),
                    weight,
                    access_seq: seq,
                },
                self.storage.memory_limit,
            );
        }

        // 2. Persist to L2 sharded disk (`ab/cd/<sha256>.cache`) via `spawn_blocking` if configured.
        if let Some((sha_hex, final_path)) = self.storage.disk_path_for_combined(&self.combined_bin)
        {
            let total_disk_file_bytes = (DISK_CACHE_HEADER_LEN
                + self.meta_bytes.0.len()
                + self.meta_bytes.1.len()
                + body_arc.len()) as u64;
            let fits_disk_cap = self
                .storage
                .max_disk_size
                .is_none_or(|cap| total_disk_file_bytes <= cap);
            if fits_disk_cap {
                let entry_id = self.entry_id;
                let meta_bytes = self.meta_bytes;
                let body_for_disk = Arc::clone(&body_arc);
                let path_for_write = final_path.clone();

                let written_bytes = tokio::task::spawn_blocking(move || {
                    atomic_write_disk_file_sync(
                        &path_for_write,
                        entry_id,
                        &meta_bytes.0,
                        &meta_bytes.1,
                        &body_for_disk,
                    )
                })
                .await
                .map_err(|e| {
                    Error::explain(
                        ErrorType::InternalError,
                        format!("disk cache write join: {e}"),
                    )
                })?
                .or_err(ErrorType::InternalError, "failed to persist L2 cache entry")?;

                let evicted_paths = if let Ok(mut disk) = self.storage.disk_lru.lock() {
                    disk.record_write(
                        sha_hex,
                        final_path,
                        written_bytes,
                        entry_id,
                        &self.storage.disk_bytes,
                        self.storage.max_disk_size,
                    )
                } else {
                    Vec::new()
                };

                if !evicted_paths.is_empty() {
                    tokio::task::spawn_blocking(move || {
                        for victim in evicted_paths {
                            let _ = std::fs::remove_file(victim);
                        }
                    })
                    .await
                    .map_err(|e| {
                        Error::explain(
                            ErrorType::InternalError,
                            format!("disk cache eviction join: {e}"),
                        )
                    })?;
                }
            }
        }

        Ok(MissFinishType::Created(weight))
    }

    fn entry_id(&self) -> Option<CacheEntryId> {
        Some(CacheEntryId::new(self.entry_id))
    }
}

#[cfg(feature = "cache")]
#[async_trait]
impl Storage for HybridCacheStorage {
    async fn lookup(
        &'static self,
        key: &CacheKey,
        _trace: &SpanHandle,
    ) -> PingoraResult<Option<(CacheMeta, HitHandler)>> {
        let combined_hex = key.combined();
        let combined_bin = key.combined_bin();

        // 1. Lock-free/short-lock L1 lookup.
        let l1_hit = if let Ok(mut l1) = self.l1.lock() {
            let next_seq = l1.next_seq();
            l1.entries.get_mut(&combined_hex).map(|e| {
                e.access_seq = next_seq;
                (e.entry_id, e.meta.clone(), Arc::clone(&e.body), e.weight)
            })
        } else {
            None
        };

        if let Some((entry_id, meta_bytes, body, weight)) = l1_hit {
            let meta = CacheMeta::deserialize(&meta_bytes.0, &meta_bytes.1)?;
            let handler = L1HitHandler {
                entry_id,
                weight,
                range_end: body.len(),
                body,
                range_start: 0,
                done: false,
            };
            return Ok(Some((meta, Box::new(handler))));
        }

        // 2. L2 disk lookup offloaded via `spawn_blocking`.
        let Some((sha_hex, disk_path)) = self.disk_path_for_combined(&combined_bin) else {
            return Ok(None);
        };

        let disk_path_for_read = disk_path.clone();
        let memory_limit = self.memory_limit;
        let disk_res = tokio::task::spawn_blocking(move || {
            let parsed = match read_disk_header_sync(&disk_path_for_read) {
                Ok(p) => p,
                Err(()) => {
                    let exists = disk_path_for_read.exists();
                    if exists {
                        let _ = std::fs::remove_file(&disk_path_for_read);
                    }
                    return Err(exists);
                }
            };
            let weight = parsed
                .internal
                .len()
                .saturating_add(parsed.header.len())
                .saturating_add(parsed.body_len);
            let small_body =
                if weight <= memory_limit && parsed.body_len <= DISK_L1_PROMOTE_MAX_BYTES {
                    let mut f = open_regular_cache_file(&disk_path_for_read).map_err(|_| true)?;
                    f.seek(SeekFrom::Start(parsed.body_offset))
                        .map_err(|_| true)?;
                    let mut body = vec![0_u8; parsed.body_len];
                    f.read_exact(&mut body).map_err(|_| true)?;
                    Some(body)
                } else {
                    None
                };
            Ok((parsed, weight, small_body))
        })
        .await
        .map_err(|e| Error::explain(ErrorType::InternalError, format!("disk lookup join: {e}")))?;

        let (parsed, weight, small_body) = match disk_res {
            Ok(tuple) => tuple,
            Err(was_corrupt) => {
                if was_corrupt && let Ok(mut disk) = self.disk_lru.lock() {
                    let _ = disk.remove_entry(&sha_hex, None, &self.disk_bytes);
                }
                return Ok(None);
            }
        };

        let meta = match CacheMeta::deserialize(&parsed.internal, &parsed.header) {
            Ok(m) => m,
            Err(_) => {
                if let Ok(mut disk) = self.disk_lru.lock() {
                    let _ = disk.remove_entry(&sha_hex, None, &self.disk_bytes);
                }
                let path_unlink = disk_path;
                let _ =
                    tokio::task::spawn_blocking(move || std::fs::remove_file(path_unlink)).await;
                return Ok(None);
            }
        };

        if let Ok(mut disk) = self.disk_lru.lock() {
            if !disk.by_hash.contains_key(&sha_hex) {
                let _ = disk.record_write(
                    sha_hex.clone(),
                    disk_path.clone(),
                    parsed.total_file_len,
                    parsed.entry_id,
                    &self.disk_bytes,
                    self.max_disk_size,
                );
            } else {
                disk.touch(&sha_hex);
            }
        }

        if let Some(body_vec) = small_body {
            let body_arc = Arc::new(body_vec);
            if let Ok(mut l1) = self.l1.lock() {
                let seq = l1.next_seq();
                l1.insert_bounded(
                    combined_hex,
                    L1Entry {
                        entry_id: parsed.entry_id,
                        meta: (parsed.internal, parsed.header),
                        body: Arc::clone(&body_arc),
                        weight,
                        access_seq: seq,
                    },
                    self.memory_limit,
                );
            }
            let handler = L1HitHandler {
                entry_id: parsed.entry_id,
                weight,
                range_end: body_arc.len(),
                body: body_arc,
                range_start: 0,
                done: false,
            };
            Ok(Some((meta, Box::new(handler))))
        } else {
            let handler = DiskHitHandler {
                entry_id: parsed.entry_id,
                weight,
                path: disk_path,
                body_offset: parsed.body_offset,
                body_len: parsed.body_len,
                cursor: 0,
                range_end: parsed.body_len,
            };
            Ok(Some((meta, Box::new(handler))))
        }
    }

    async fn get_miss_handler(
        &'static self,
        key: &CacheKey,
        meta: &CacheMeta,
        _trace: &SpanHandle,
    ) -> PingoraResult<MissHandler> {
        let meta_bytes = meta.serialize()?;
        let entry_id = self.next_entry_id.fetch_add(1, Ordering::Relaxed);
        Ok(Box::new(HybridMissHandler {
            storage: self,
            combined_hex: key.combined(),
            combined_bin: key.combined_bin(),
            entry_id,
            meta_bytes,
            body: Vec::new(),
        }))
    }

    async fn purge(
        &'static self,
        target: PurgeTarget<'_>,
        purge_type: PurgeType,
        _trace: &SpanHandle,
    ) -> PingoraResult<PurgeOutcome> {
        let expected_id = match target {
            PurgeTarget::Active(_) => None,
            PurgeTarget::Exact(entry) => match entry.entry_id() {
                Some(id) => Some(id.get()),
                // Exact key-only target does not match identified entries unless storage doesn't assign IDs.
                None => return Ok(PurgeOutcome::NotFound),
            },
        };
        let combined_hex = target.key().combined();
        let combined_bin = target.key().combined_bin();

        let l1_removed_id = self
            .l1
            .lock()
            .ok()
            .and_then(|mut l1| l1.remove_matching(&combined_hex, expected_id));

        if matches!(purge_type, PurgeType::Eviction) {
            return Ok(match l1_removed_id {
                Some(id) => PurgeOutcome::Purged(Some(CacheEntryId::new(id))),
                None => PurgeOutcome::NotFound,
            });
        }

        // `PurgeType::Invalidation`: delete from BOTH L1 and L2 disk.
        let mut disk_removed_id = None;
        let mut unlink_path = None;
        if let Some((sha_hex, disk_path)) = self.disk_path_for_combined(&combined_bin)
            && let Ok(mut disk) = self.disk_lru.lock()
        {
            if let Some(removed) = disk.remove_entry(&sha_hex, expected_id, &self.disk_bytes) {
                disk_removed_id = Some(removed.entry_id);
                unlink_path = Some(removed.path);
            } else if expected_id.is_none() {
                unlink_path = Some(disk_path);
            }
        }

        let mut deleted_on_disk = false;
        if let Some(path) = unlink_path {
            deleted_on_disk = tokio::task::spawn_blocking(move || {
                if path.exists() {
                    std::fs::remove_file(&path).is_ok()
                } else {
                    false
                }
            })
            .await
            .unwrap_or(false);
        }

        match l1_removed_id.or(disk_removed_id) {
            Some(id) => Ok(PurgeOutcome::Purged(Some(CacheEntryId::new(id)))),
            None if deleted_on_disk => Ok(PurgeOutcome::Purged(None)),
            None => Ok(PurgeOutcome::NotFound),
        }
    }

    async fn expire(
        &'static self,
        target: PurgeTarget<'_>,
        _trace: &SpanHandle,
    ) -> PingoraResult<PurgeOutcome> {
        let expected_id = match target {
            PurgeTarget::Active(_) => None,
            PurgeTarget::Exact(entry) => match entry.entry_id() {
                Some(id) => Some(id.get()),
                None => return Ok(PurgeOutcome::NotFound),
            },
        };
        let combined_hex = target.key().combined();
        let combined_bin = target.key().combined_bin();
        let now = SystemTime::now();

        let l1_meta_opt = if let Ok(l1) = self.l1.lock() {
            l1.entries.get(&combined_hex).and_then(|e| {
                if let Some(exp) = expected_id
                    && e.entry_id != exp
                {
                    return None;
                }
                Some((e.entry_id, e.meta.clone()))
            })
        } else {
            None
        };

        let mut expired_any = false;
        if let Some((_eid, (internal, header))) = l1_meta_opt {
            let mut meta = CacheMeta::deserialize(&internal, &header)?;
            meta.expire_at(now);
            let serialized = meta.serialize()?;
            if let Ok(mut l1) = self.l1.lock()
                && let Some(e) = l1.entries.get_mut(&combined_hex)
            {
                e.meta = serialized;
                expired_any = true;
            }
        }

        if let Some((_sha_hex, disk_path)) = self.disk_path_for_combined(&combined_bin) {
            let res = tokio::task::spawn_blocking(move || -> PingoraResult<bool> {
                let Ok(parsed) = read_disk_header_sync(&disk_path) else {
                    return Ok(false);
                };
                if let Some(exp) = expected_id
                    && parsed.entry_id != exp
                {
                    return Ok(false);
                }
                let mut meta = CacheMeta::deserialize(&parsed.internal, &parsed.header)?;
                meta.expire_at(now);
                let serialized = meta.serialize()?;
                let mut f = open_regular_cache_file(&disk_path)
                    .or_err(ErrorType::InternalError, "open cache file for expire")?;
                f.seek(SeekFrom::Start(parsed.body_offset))
                    .or_err(ErrorType::InternalError, "seek cache body for expire")?;
                let mut body = vec![0_u8; parsed.body_len];
                f.read_exact(&mut body)
                    .or_err(ErrorType::InternalError, "read cache body for expire")?;
                drop(f);
                let _ = atomic_write_disk_file_sync(
                    &disk_path,
                    parsed.entry_id,
                    &serialized.0,
                    &serialized.1,
                    &body,
                )
                .or_err(ErrorType::InternalError, "rewrite expired cache file")?;
                Ok(true)
            })
            .await
            .map_err(|e| Error::explain(ErrorType::InternalError, format!("expire join: {e}")))??;
            if res {
                expired_any = true;
            }
        }

        if expired_any {
            Ok(PurgeOutcome::Expired)
        } else {
            Ok(PurgeOutcome::NotFound)
        }
    }

    async fn update_meta(
        &'static self,
        key: &CacheKey,
        meta: &CacheMeta,
        _trace: &SpanHandle,
    ) -> PingoraResult<bool> {
        let combined_hex = key.combined();
        let combined_bin = key.combined_bin();
        let serialized = meta.serialize()?;
        let mut updated = false;

        if let Ok(mut l1) = self.l1.lock() {
            let delta = if let Some(e) = l1.entries.get_mut(&combined_hex) {
                let old_meta_len = e.meta.0.len().saturating_add(e.meta.1.len());
                let new_meta_len = serialized.0.len().saturating_add(serialized.1.len());
                e.meta = serialized.clone();
                e.weight = new_meta_len.saturating_add(e.body.len());
                Some((old_meta_len, new_meta_len))
            } else {
                None
            };
            if let Some((old_meta_len, new_meta_len)) = delta {
                l1.total_bytes = l1
                    .total_bytes
                    .saturating_sub(old_meta_len)
                    .saturating_add(new_meta_len);
                updated = true;
            }
        }

        if let Some((sha_hex, disk_path)) = self.disk_path_for_combined(&combined_bin) {
            let disk_path_clone = disk_path.clone();
            let serialized_clone = serialized;
            let disk_res =
                tokio::task::spawn_blocking(move || -> PingoraResult<Option<(u64, u64)>> {
                    let Ok(parsed) = read_disk_header_sync(&disk_path_clone) else {
                        return Ok(None);
                    };
                    let mut f = open_regular_cache_file(&disk_path_clone)
                        .or_err(ErrorType::InternalError, "open cache file for update_meta")?;
                    f.seek(SeekFrom::Start(parsed.body_offset))
                        .or_err(ErrorType::InternalError, "seek cache body for update_meta")?;
                    let mut body = vec![0_u8; parsed.body_len];
                    f.read_exact(&mut body)
                        .or_err(ErrorType::InternalError, "read cache body for update_meta")?;
                    drop(f);
                    let new_size = atomic_write_disk_file_sync(
                        &disk_path_clone,
                        parsed.entry_id,
                        &serialized_clone.0,
                        &serialized_clone.1,
                        &body,
                    )
                    .or_err(
                        ErrorType::InternalError,
                        "rewrite cache file for update_meta",
                    )?;
                    Ok(Some((parsed.entry_id, new_size)))
                })
                .await
                .map_err(|e| {
                    Error::explain(ErrorType::InternalError, format!("update_meta join: {e}"))
                })??;

            if let Some((entry_id, new_size)) = disk_res {
                if let Ok(mut disk) = self.disk_lru.lock() {
                    let _ = disk.record_write(
                        sha_hex,
                        disk_path,
                        new_size,
                        entry_id,
                        &self.disk_bytes,
                        self.max_disk_size,
                    );
                }
                updated = true;
            }
        }

        Ok(updated)
    }

    fn as_any(&self) -> &(dyn Any + Send + Sync + 'static) {
        self
    }
}

fn cache_key_shard_index(raw_key: &str) -> usize {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for &b in raw_key.as_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    ((hash ^ (hash >> 16)) as usize) & (KEY_INDEX_SHARDS - 1)
}

#[derive(Debug, Clone, Default)]
struct ZoneKeyShard {
    /// Currently admitted raw keys in this shard (for prefix purge enumeration).
    tracked_keys: BTreeSet<Arc<str>>,
    /// FIFO insertion order for bounded rotation at [`SHARD_MAX_TRACKED_KEYS`] (`NGN-AUDIT-047`).
    key_order: VecDeque<Arc<str>>,
    /// Monotonic per-key invalidation epochs (`raw_key -> epoch`) incremented on exact/prefix purge.
    key_epochs: BTreeMap<Arc<str>, u64>,
    /// Admitted `([u8; 16] combined_bin, String combined_hex)` per raw key for L1/L2 deletion.
    #[cfg(feature = "cache")]
    admitted_hashes: BTreeMap<Arc<str>, Vec<([u8; 16], String)>>,
    /// Recorded RFC 9111 `Vary` header names per raw key for buffered lookup (`NGN-AUDIT-020`).
    #[cfg(feature = "cache")]
    vary_headers: BTreeMap<Arc<str>, Vec<String>>,
}

impl ZoneKeyShard {
    fn evict_oldest_if_full(&mut self, incoming_key: &str) {
        if self.tracked_keys.contains(incoming_key) {
            return;
        }
        while self.tracked_keys.len() >= SHARD_MAX_TRACKED_KEYS {
            let Some(oldest) = self.key_order.pop_front() else {
                break;
            };
            if self.tracked_keys.remove(oldest.as_ref()) {
                #[cfg(feature = "cache")]
                {
                    self.admitted_hashes.remove(oldest.as_ref());
                    self.vary_headers.remove(oldest.as_ref());
                }
            }
        }
    }
}

/// Live runtime state of a single named `cache_zone` / `proxy_cache_path`.
pub struct CacheZoneRuntime {
    /// Zone identifier.
    pub name: String,
    /// Zone configuration.
    pub config: CacheZoneConfig,
    /// Generation epoch incremented on zone-wide purge (or epoch table rollover).
    generation: AtomicU64,
    /// Sharded lock-free RCU-updated key tracking & per-key invalidation epochs (`NGN-SEC-003`).
    key_shards: Box<[ArcSwap<ZoneKeyShard>]>,
    #[cfg(feature = "cache")]
    pub(crate) storage: &'static HybridCacheStorage,
    #[cfg(feature = "cache")]
    pub(crate) eviction: &'static pingora_cache::eviction::lru::Manager<CACHE_LRU_SHARDS>,
    #[cfg(feature = "cache")]
    pub(crate) cache_lock: Option<&'static pingora_cache::lock::CacheKeyLockImpl>,
}

impl std::fmt::Debug for CacheZoneRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CacheZoneRuntime")
            .field("name", &self.name)
            .field("generation", &self.generation.load(Ordering::Relaxed))
            .finish()
    }
}

impl CacheZoneRuntime {
    /// Constructs a new [`CacheZoneRuntime`] from `cfg`.
    ///
    /// Wires a bounded `pingora_cache::eviction::lru::Manager` initialized with `cfg.memory_size`
    /// bytes and [`HybridCacheStorage`] (L1 memory + optional L2 sharded disk when `cfg.path` is set).
    #[must_use]
    pub fn new(cfg: CacheZoneConfig) -> Self {
        #[cfg(feature = "cache")]
        #[cfg(feature = "cache")]
        let mem_limit = cfg.memory_size.as_usize().max(1);
        #[cfg(feature = "cache")]
        let est_per_shard = (mem_limit / (CACHE_LRU_SHARDS * 1024)).clamp(16, 4096);
        #[cfg(feature = "cache")]
        let eviction: &'static pingora_cache::eviction::lru::Manager<CACHE_LRU_SHARDS> =
            Box::leak(Box::new(pingora_cache::eviction::lru::Manager::<
                CACHE_LRU_SHARDS,
            >::with_capacity(
                mem_limit, est_per_shard
            )));
        #[cfg(feature = "cache")]
        let storage: &'static HybridCacheStorage = Box::leak(Box::new(HybridCacheStorage::new(
            mem_limit,
            cfg.path.as_deref().map(PathBuf::from),
            cfg.max_disk_size.map(|s| s.as_u64()),
        )));
        #[cfg(feature = "cache")]
        let cache_lock: Option<&'static pingora_cache::lock::CacheKeyLockImpl> = if cfg.lock {
            Some(Box::leak(Box::new(pingora_cache::lock::CacheLock::new(
                Duration::from_secs(10),
            ))))
        } else {
            None
        };

        let key_shards: Box<[ArcSwap<ZoneKeyShard>]> = (0..KEY_INDEX_SHARDS)
            .map(|_| ArcSwap::from_pointee(ZoneKeyShard::default()))
            .collect::<Vec<_>>()
            .into_boxed_slice();

        Self {
            name: cfg.name.clone(),
            config: cfg,
            generation: AtomicU64::new(1),
            key_shards,
            #[cfg(feature = "cache")]
            storage,
            #[cfg(feature = "cache")]
            eviction,
            #[cfg(feature = "cache")]
            cache_lock,
        }
    }

    /// Returns the underlying Pingora [`Storage`] backend for this zone.
    #[cfg(feature = "cache")]
    #[must_use]
    pub fn storage_backend(&self) -> &'static (dyn Storage + Sync) {
        self.storage
    }

    /// Returns the bounded Pingora [`EvictionManager`] (`pingora_cache::eviction::lru::Manager`) for this zone.
    #[cfg(feature = "cache")]
    #[must_use]
    pub fn eviction_manager(&self) -> &'static (dyn EvictionManager + Sync) {
        self.eviction
    }

    /// Returns current L1 memory bytes stored in [`HybridCacheStorage`].
    #[cfg(feature = "cache")]
    #[must_use]
    pub fn l1_bytes(&self) -> usize {
        self.storage.l1_bytes()
    }

    /// Returns current L2 disk bytes tracked for this zone.
    #[cfg(feature = "cache")]
    #[must_use]
    pub fn disk_bytes(&self) -> u64 {
        self.storage.disk_bytes()
    }

    /// Returns current L2 disk bytes tracked for this zone (`0` when `cache` feature is disabled).
    #[cfg(not(feature = "cache"))]
    #[must_use]
    pub const fn disk_bytes(&self) -> u64 {
        0
    }

    /// Enables caching on `session` wired with this zone's [`HybridCacheStorage`], bounded
    /// [`EvictionManager`] (NEVER `None`!), and optional `CacheLock` / `AdmissionPolicy`.
    #[cfg(feature = "cache")]
    pub fn enable_session_cache(
        &self,
        session: &mut pingora_proxy::Session,
        lock_override: Option<bool>,
        admission: Option<&'static dyn AdmissionPolicy>,
    ) {
        let lock = match lock_override {
            Some(true) => self.cache_lock,
            Some(false) => None,
            None => self.cache_lock,
        };
        session
            .cache
            .enable(self.storage, Some(self.eviction), None, lock, None);
        if let Some(adm) = admission {
            session.cache.set_admission_policy(adm);
        }
    }

    /// Looks up a fresh cached response and reads its buffered chunks (used by `fastcgi_cache`).
    #[cfg(feature = "cache")]
    pub async fn lookup_buffered(
        &self,
        raw_key: &str,
    ) -> Option<(pingora_http::ResponseHeader, Vec<Bytes>)> {
        let empty = http::HeaderMap::new();
        self.lookup_buffered_with_req(raw_key, &empty).await
    }

    /// Looks up a fresh cached response enforcing RFC 9111 `Authorization` isolation and `Vary`
    /// variance key matching (`NGN-AUDIT-020`).
    #[cfg(feature = "cache")]
    pub async fn lookup_buffered_with_req(
        &self,
        raw_key: &str,
        req_headers: &http::HeaderMap,
    ) -> Option<(pingora_http::ResponseHeader, Vec<Bytes>)> {
        if req_headers.contains_key(http::header::AUTHORIZATION) {
            return None;
        }
        if self.is_key_purged(raw_key) {
            return None;
        }
        let mut ck = self.build_cache_key(raw_key);
        if let Some(vary_names) = self
            .shard_for(raw_key)
            .and_then(|shard| shard.load().vary_headers.get(raw_key).cloned())
            && let Some(vh) = compute_vary_hash_from_names(&vary_names, req_headers)
        {
            ck.set_variance_key(vh);
        }
        let span = pingora_cache::trace::Span::inactive().handle();
        let (meta, mut hit) = self.storage.lookup(&ck, &span).await.ok()??;
        if meta.fresh_until() <= SystemTime::now() {
            return None;
        }
        let resp = meta.response_header().clone();
        if !is_rfc9111_response_cacheable(&resp) {
            return None;
        }
        let mut chunks = Vec::new();
        loop {
            match hit.read_body().await {
                Ok(Some(c)) => chunks.push(c),
                Ok(None) => break,
                Err(_) => return None,
            }
        }
        Some((resp, chunks))
    }

    /// Stores a buffered response in the cache zone and enforces bounded LRU eviction (`fastcgi_cache`).
    #[cfg(feature = "cache")]
    pub async fn store_buffered(
        &self,
        raw_key: &str,
        resp: &pingora_http::ResponseHeader,
        chunks: &[Bytes],
        ttl: Duration,
    ) {
        let empty = http::HeaderMap::new();
        self.store_buffered_with_req(raw_key, &empty, resp, chunks, ttl)
            .await;
    }

    /// Stores a buffered response enforcing RFC 9111 response cacheability, `Authorization`
    /// bypass unless `Cache-Control: public`, and `Vary` secondary key hashing (`NGN-AUDIT-020`).
    #[cfg(feature = "cache")]
    pub async fn store_buffered_with_req(
        &self,
        raw_key: &str,
        req_headers: &http::HeaderMap,
        resp: &pingora_http::ResponseHeader,
        chunks: &[Bytes],
        ttl: Duration,
    ) {
        if !is_rfc9111_response_cacheable(resp) {
            return;
        }
        if req_headers.contains_key(http::header::AUTHORIZATION)
            && !response_has_cache_control_public(resp)
        {
            return;
        }

        let mut ck = self.build_cache_key(raw_key);
        let vary_names = extract_vary_header_names(&resp.headers);
        if !vary_names.is_empty()
            && let Some(vh) = compute_vary_hash_from_names(&vary_names, req_headers)
        {
            ck.set_variance_key(vh);
        }

        let now = SystemTime::now();
        let meta = pingora_cache::CacheMeta::new(now + ttl, now, 0, 0, resp.clone());
        let span = pingora_cache::trace::Span::inactive().handle();
        let Ok(mut mh) = self.storage.get_miss_handler(&ck, &meta, &span).await else {
            return;
        };
        for c in chunks {
            if mh.write_body(c.clone(), false).await.is_err() {
                return;
            }
        }
        if mh.write_body(Bytes::new(), true).await.is_err() {
            return;
        }
        let entry_id = mh.entry_id();
        let Ok(finish) = mh.finish().await else {
            return;
        };
        let weight = match finish {
            MissFinishType::Created(w) | MissFinishType::Appended(w, _) => w,
        };
        let evicted = self.eviction.admit(
            pingora_cache::eviction::CacheEntryKey::from_entry_id(ck.to_compact(), entry_id),
            weight,
            meta.fresh_until(),
        );
        for ev in evicted {
            let _ = self
                .storage
                .purge(PurgeTarget::Exact(&ev), PurgeType::Eviction, &span)
                .await;
        }
        self.record_admitted_cache_key_with_vary(raw_key, &ck, &vary_names);
    }

    /// Current cache generation counter.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    fn shard_for(&self, raw_key: &str) -> Option<&ArcSwap<ZoneKeyShard>> {
        self.key_shards.get(cache_key_shard_index(raw_key))
    }

    fn reset_all_shards(&self) {
        for shard in &self.key_shards {
            shard.store(Arc::new(ZoneKeyShard::default()));
        }
    }

    /// Current per-key invalidation epoch for `raw_key` (`0` if never individually purged in this generation).
    #[must_use]
    pub fn key_epoch(&self, raw_key: &str) -> u64 {
        let Some(shard) = self.shard_for(raw_key) else {
            return 0;
        };
        let guard = shard.load();
        if guard.key_epochs.is_empty() {
            return 0;
        }
        guard.key_epochs.get(raw_key).copied().unwrap_or(0)
    }

    /// Returns `true` if `raw_key` was purged in the current generation and has not yet been re-admitted.
    #[must_use]
    pub fn is_key_purged(&self, raw_key: &str) -> bool {
        let Some(shard) = self.shard_for(raw_key) else {
            return false;
        };
        let guard = shard.load();
        guard.key_epochs.contains_key(raw_key) && !guard.tracked_keys.contains(raw_key)
    }

    /// Registers `raw_key` on admission (bounded to [`MAX_TRACKED_CACHE_KEYS`] total entries across
    /// sharded `ArcSwap::rcu` buckets to guarantee O(1) inserts and bounded RAM).
    pub fn record_admitted_key(&self, raw_key: &str) {
        let Some(shard) = self.shard_for(raw_key) else {
            return;
        };
        #[cfg(feature = "cache")]
        let default_pair = {
            let ck = self.build_cache_key(raw_key);
            (ck.combined_bin(), ck.combined())
        };
        {
            let cur = shard.load();
            #[cfg(feature = "cache")]
            let already_has_pair = cur
                .admitted_hashes
                .get(raw_key)
                .is_some_and(|v| v.contains(&default_pair));
            #[cfg(not(feature = "cache"))]
            let already_has_pair = true;
            if cur.tracked_keys.contains(raw_key) && already_has_pair {
                return;
            }
        }

        let key_arc: Arc<str> = Arc::from(raw_key);
        shard.rcu(|current| {
            #[cfg(feature = "cache")]
            let already_has_pair = current
                .admitted_hashes
                .get(raw_key)
                .is_some_and(|v| v.contains(&default_pair));
            #[cfg(not(feature = "cache"))]
            let already_has_pair = true;

            if current.tracked_keys.contains(raw_key) && already_has_pair {
                return Arc::clone(current);
            }
            let mut next = (**current).clone();
            next.evict_oldest_if_full(raw_key);
            if next.tracked_keys.insert(Arc::clone(&key_arc)) {
                next.key_order.push_back(Arc::clone(&key_arc));
            }
            #[cfg(feature = "cache")]
            {
                let list = next
                    .admitted_hashes
                    .entry(Arc::clone(&key_arc))
                    .or_default();
                if !list.contains(&default_pair) && list.len() < 32 {
                    list.push(default_pair.clone());
                }
            }
            Arc::new(next)
        });
    }

    /// Registers `raw_key` together with a specific admitted [`CacheKey`] (e.g. a `Vary` variant)
    /// so subsequent `purge` calls delete the underlying L1/L2 entries for all variants.
    #[cfg(feature = "cache")]
    pub fn record_admitted_cache_key(&self, raw_key: &str, cache_key: &CacheKey) {
        self.record_admitted_cache_key_with_vary(raw_key, cache_key, &[]);
    }

    #[cfg(feature = "cache")]
    fn record_admitted_cache_key_with_vary(
        &self,
        raw_key: &str,
        cache_key: &CacheKey,
        vary_names: &[String],
    ) {
        let Some(shard) = self.shard_for(raw_key) else {
            return;
        };
        let pair = (cache_key.combined_bin(), cache_key.combined());
        let default_ck = self.build_cache_key(raw_key);
        let default_pair = (default_ck.combined_bin(), default_ck.combined());

        {
            let cur = shard.load();
            let has_both = cur.tracked_keys.contains(raw_key)
                && cur
                    .admitted_hashes
                    .get(raw_key)
                    .is_some_and(|v| v.contains(&pair) && v.contains(&default_pair));
            let same_vary = vary_names.is_empty()
                || cur
                    .vary_headers
                    .get(raw_key)
                    .is_some_and(|existing| existing == vary_names);
            if has_both && same_vary {
                return;
            }
        }

        let key_arc: Arc<str> = Arc::from(raw_key);
        shard.rcu(|current| {
            let has_both = current.tracked_keys.contains(raw_key)
                && current
                    .admitted_hashes
                    .get(raw_key)
                    .is_some_and(|v| v.contains(&pair) && v.contains(&default_pair));
            let same_vary = vary_names.is_empty()
                || current
                    .vary_headers
                    .get(raw_key)
                    .is_some_and(|existing| existing == vary_names);
            if has_both && same_vary {
                return Arc::clone(current);
            }
            let mut next = (**current).clone();
            next.evict_oldest_if_full(raw_key);
            if next.tracked_keys.insert(Arc::clone(&key_arc)) {
                next.key_order.push_back(Arc::clone(&key_arc));
            }
            let list = next
                .admitted_hashes
                .entry(Arc::clone(&key_arc))
                .or_default();
            if !list.contains(&default_pair) && list.len() < 32 {
                list.push(default_pair.clone());
            }
            if !list.contains(&pair) && list.len() < 32 {
                list.push(pair.clone());
            }
            if !vary_names.is_empty() {
                next.vary_headers
                    .insert(Arc::clone(&key_arc), vary_names.to_vec());
            }
            Arc::new(next)
        });
    }

    #[cfg(feature = "cache")]
    fn prepare_purge_and_collect_disk_paths(
        &self,
        exact_key: Option<&str>,
        prefix: Option<&str>,
    ) -> (u64, Vec<PathBuf>) {
        if exact_key.is_none() && prefix.is_none() {
            let count: u64 = self
                .key_shards
                .iter()
                .map(|s| s.load().tracked_keys.len() as u64)
                .sum();
            self.generation.fetch_add(1, Ordering::AcqRel);
            self.reset_all_shards();
            let disk_paths = self.storage.flush_all_and_collect_disk_paths();
            return (count.max(1), disk_paths);
        }

        let mut purged_count = 0_u64;
        let mut overflow_flush = false;
        let mut pairs_to_delete: Vec<([u8; 16], String)> = Vec::new();
        let mut compacts_for_eviction: Vec<CompactCacheKey> = Vec::new();

        if let Some(k) = exact_key {
            let ck = self.build_cache_key(k);
            pairs_to_delete.push((ck.combined_bin(), ck.combined()));
            compacts_for_eviction.push(ck.to_compact());
            if let Some(shard) = self.shard_for(k) {
                let key_arc: Arc<str> = Arc::from(k);
                let mut shard_pairs = Vec::new();
                shard.rcu(|current| {
                    purged_count = 0;
                    overflow_flush = false;
                    shard_pairs.clear();
                    let mut next = (**current).clone();
                    if let Some(list) = next.admitted_hashes.remove(k) {
                        shard_pairs.extend(list);
                    }
                    if !next.key_epochs.contains_key(k)
                        && next.key_epochs.len() >= SHARD_MAX_TRACKED_KEYS
                    {
                        overflow_flush = true;
                        purged_count = 1;
                        return Arc::new(ZoneKeyShard::default());
                    }
                    next.tracked_keys.remove(k);
                    next.vary_headers.remove(k);
                    let entry = next.key_epochs.entry(Arc::clone(&key_arc)).or_insert(0);
                    *entry = entry.saturating_add(1);
                    purged_count = 1;
                    Arc::new(next)
                });
                for pair in shard_pairs {
                    if !pairs_to_delete.contains(&pair) {
                        pairs_to_delete.push(pair);
                    }
                }
            }
        } else if let Some(pfx) = prefix {
            for shard in &self.key_shards {
                if !shard
                    .load()
                    .tracked_keys
                    .iter()
                    .any(|k| k.as_ref().starts_with(pfx))
                {
                    continue;
                }
                let mut shard_matched = 0_u64;
                let mut shard_overflow = false;
                let mut shard_pairs: Vec<([u8; 16], String)> = Vec::new();
                let mut shard_compacts: Vec<CompactCacheKey> = Vec::new();
                shard.rcu(|current| {
                    shard_matched = 0;
                    shard_overflow = false;
                    shard_pairs.clear();
                    shard_compacts.clear();
                    let matched: Vec<Arc<str>> = current
                        .tracked_keys
                        .iter()
                        .filter(|k| k.as_ref().starts_with(pfx))
                        .cloned()
                        .collect();
                    if matched.is_empty() {
                        return Arc::clone(current);
                    }
                    let mut next = (**current).clone();
                    for k in &matched {
                        let ck = self.build_cache_key(k.as_ref());
                        shard_pairs.push((ck.combined_bin(), ck.combined()));
                        shard_compacts.push(ck.to_compact());
                        if let Some(list) = next.admitted_hashes.remove(k.as_ref()) {
                            shard_pairs.extend(list);
                        }
                    }
                    for k in &matched {
                        if !next.key_epochs.contains_key(k.as_ref())
                            && next.key_epochs.len() >= SHARD_MAX_TRACKED_KEYS
                        {
                            shard_overflow = true;
                            shard_matched = matched.len() as u64;
                            return Arc::new(ZoneKeyShard::default());
                        }
                        next.tracked_keys.remove(k.as_ref());
                        next.vary_headers.remove(k.as_ref());
                        let entry = next.key_epochs.entry(Arc::clone(k)).or_insert(0);
                        *entry = entry.saturating_add(1);
                    }
                    shard_matched = matched.len() as u64;
                    Arc::new(next)
                });
                purged_count = purged_count.saturating_add(shard_matched);
                for pair in shard_pairs {
                    if !pairs_to_delete.contains(&pair) {
                        pairs_to_delete.push(pair);
                    }
                }
                compacts_for_eviction.extend(shard_compacts);
                if shard_overflow {
                    overflow_flush = true;
                    break;
                }
            }
        }

        if overflow_flush {
            self.reset_all_shards();
        }
        for compact in compacts_for_eviction {
            self.eviction.remove(CacheEntryKeyRef::KeyOnly(&compact));
        }
        let disk_paths = if overflow_flush {
            self.generation.fetch_add(1, Ordering::AcqRel);
            self.storage.flush_all_and_collect_disk_paths()
        } else {
            self.storage
                .remove_l1_and_collect_disk_paths(&pairs_to_delete)
        };
        (purged_count, disk_paths)
    }

    #[cfg(not(feature = "cache"))]
    fn prepare_purge_only(&self, exact_key: Option<&str>, prefix: Option<&str>) -> u64 {
        if exact_key.is_none() && prefix.is_none() {
            let count: u64 = self
                .key_shards
                .iter()
                .map(|s| s.load().tracked_keys.len() as u64)
                .sum();
            self.generation.fetch_add(1, Ordering::AcqRel);
            self.reset_all_shards();
            return count.max(1);
        }

        let mut purged_count = 0_u64;
        let mut overflow_flush = false;

        if let Some(k) = exact_key {
            if let Some(shard) = self.shard_for(k) {
                let key_arc: Arc<str> = Arc::from(k);
                shard.rcu(|current| {
                    purged_count = 0;
                    overflow_flush = false;
                    let mut next = (**current).clone();
                    if !next.key_epochs.contains_key(k)
                        && next.key_epochs.len() >= SHARD_MAX_TRACKED_KEYS
                    {
                        overflow_flush = true;
                        purged_count = 1;
                        return Arc::new(ZoneKeyShard::default());
                    }
                    next.tracked_keys.remove(k);
                    let entry = next.key_epochs.entry(Arc::clone(&key_arc)).or_insert(0);
                    *entry = entry.saturating_add(1);
                    purged_count = 1;
                    Arc::new(next)
                });
            }
        } else if let Some(pfx) = prefix {
            for shard in &self.key_shards {
                if !shard
                    .load()
                    .tracked_keys
                    .iter()
                    .any(|k| k.as_ref().starts_with(pfx))
                {
                    continue;
                }
                let mut shard_matched = 0_u64;
                let mut shard_overflow = false;
                shard.rcu(|current| {
                    shard_matched = 0;
                    shard_overflow = false;
                    let matched: Vec<Arc<str>> = current
                        .tracked_keys
                        .iter()
                        .filter(|k| k.as_ref().starts_with(pfx))
                        .cloned()
                        .collect();
                    if matched.is_empty() {
                        return Arc::clone(current);
                    }
                    let mut next = (**current).clone();
                    for k in &matched {
                        if !next.key_epochs.contains_key(k.as_ref())
                            && next.key_epochs.len() >= SHARD_MAX_TRACKED_KEYS
                        {
                            shard_overflow = true;
                            shard_matched = matched.len() as u64;
                            return Arc::new(ZoneKeyShard::default());
                        }
                        next.tracked_keys.remove(k.as_ref());
                        let entry = next.key_epochs.entry(Arc::clone(k)).or_insert(0);
                        *entry = entry.saturating_add(1);
                    }
                    shard_matched = matched.len() as u64;
                    Arc::new(next)
                });
                purged_count = purged_count.saturating_add(shard_matched);
                if shard_overflow {
                    overflow_flush = true;
                    break;
                }
            }
        }

        if overflow_flush {
            self.reset_all_shards();
            self.generation.fetch_add(1, Ordering::AcqRel);
        }
        purged_count
    }

    /// Purges entries matching an exact `key` or `prefix` (or flushes the whole zone if neither is set),
    /// returning the count of invalidated entries (`POST /v1/cache/purge`).
    ///
    /// Uses per-key epoch increments (`NGN-SEC-003`) AND deletes matching underlying L1/L2 entries
    /// (offloading disk unlinks to `spawn_blocking` when inside a Tokio runtime).
    pub fn purge(&self, exact_key: Option<&str>, prefix: Option<&str>) -> u64 {
        #[cfg(feature = "cache")]
        {
            let (count, disk_paths) = self.prepare_purge_and_collect_disk_paths(exact_key, prefix);
            if !disk_paths.is_empty() {
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    std::mem::drop(handle.spawn_blocking(move || {
                        for p in disk_paths {
                            let _ = std::fs::remove_file(p);
                        }
                    }));
                } else {
                    for p in disk_paths {
                        let _ = std::fs::remove_file(p);
                    }
                }
            }
            count
        }
        #[cfg(not(feature = "cache"))]
        {
            self.prepare_purge_only(exact_key, prefix)
        }
    }

    /// Async counterpart to [`Self::purge`] that awaits `spawn_blocking` L2 disk unlinks before returning.
    pub async fn purge_async(&self, exact_key: Option<&str>, prefix: Option<&str>) -> u64 {
        #[cfg(feature = "cache")]
        {
            let (count, disk_paths) = self.prepare_purge_and_collect_disk_paths(exact_key, prefix);
            if !disk_paths.is_empty() {
                let _ = tokio::task::spawn_blocking(move || {
                    for p in disk_paths {
                        let _ = std::fs::remove_file(p);
                    }
                })
                .await;
            }
            count
        }
        #[cfg(not(feature = "cache"))]
        {
            self.prepare_purge_only(exact_key, prefix)
        }
    }

    /// Builds a Pingora [`pingora_cache::CacheKey`] incorporating the zone's active generation AND
    /// per-key purge epoch (`NGN-SEC-003`).
    #[cfg(feature = "cache")]
    #[must_use]
    pub fn build_cache_key(&self, raw_key: &str) -> CacheKey {
        let primary = format!(
            "{}:{}:{}:{}:{raw_key}",
            self.name.len(),
            self.name,
            self.generation(),
            self.key_epoch(raw_key),
        );
        CacheKey::new(primary, self.name.clone())
    }
}

/// Shared registry of active [`CacheZoneRuntime`]s reconciled across soft reloads.
#[derive(Debug, Default)]
pub struct CacheManager {
    zones: ArcSwap<BTreeMap<String, Arc<CacheZoneRuntime>>>,
}

impl CacheManager {
    /// Creates an empty [`CacheManager`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            zones: ArcSwap::from_pointee(BTreeMap::new()),
        }
    }

    /// Reconciles configured `cache_zones` against active zones, reusing unchanged zones so cached
    /// responses survive Tier-1 `ArcSwap` soft reloads!
    pub fn reconcile(
        &self,
        configured: &BTreeMap<String, CacheZoneConfig>,
    ) -> BTreeMap<String, Arc<CacheZoneRuntime>> {
        let prev = self.zones.load();
        let mut next = BTreeMap::new();
        for (name, cfg) in configured {
            let zone = if let Some(existing) = prev.get(name)
                && &existing.config == cfg
            {
                Arc::clone(existing)
            } else {
                Arc::new(CacheZoneRuntime::new(cfg.clone()))
            };
            next.insert(name.clone(), zone);
        }
        self.zones.store(Arc::new(next.clone()));
        next
    }

    /// Looks up a live cache zone by name.
    #[must_use]
    pub fn get_zone(&self, name: &str) -> Option<Arc<CacheZoneRuntime>> {
        self.zones.load().get(name).cloned()
    }

    /// Purges entries from `zone_name` (`POST /v1/cache/purge`). Returns `None` if zone does not exist.
    pub fn purge(
        &self,
        zone_name: &str,
        exact_key: Option<&str>,
        prefix: Option<&str>,
    ) -> Option<u64> {
        let zone = self.get_zone(zone_name)?;
        Some(zone.purge(exact_key, prefix))
    }

    /// Async purge awaiting L2 disk unlink completion. Returns `None` if zone does not exist.
    pub async fn purge_async(
        &self,
        zone_name: &str,
        exact_key: Option<&str>,
        prefix: Option<&str>,
    ) -> Option<u64> {
        let zone = self.get_zone(zone_name)?;
        Some(zone.purge_async(exact_key, prefix).await)
    }
}

/// Evaluates RFC 9111 §3 shared-cache response cacheability (`NGN-SEC-003`).
///
/// Rejects responses carrying:
/// - `Set-Cookie` (prevents cross-user session/cookie leakage),
/// - `Vary: *`,
/// - `Cache-Control: private`, `no-store`, `no-cache`, `max-age=0`, or `s-maxage=0`,
/// - `Pragma: no-cache` (when not overridden by positive `s-maxage` / `max-age`),
/// - `Expires: 0` / `-1` / past IMF-fixdate (when not overridden by positive `s-maxage` / `max-age`).
#[must_use]
pub fn is_rfc9111_response_cacheable(resp: &ResponseHeader) -> bool {
    if resp.headers.contains_key(header::SET_COOKIE) {
        return false;
    }

    if resp
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            ct.split(';')
                .next()
                .map(str::trim)
                .is_some_and(|mime| mime.eq_ignore_ascii_case("text/event-stream"))
        })
    {
        return false;
    }

    if resp
        .headers
        .get("x-accel-buffering")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("no"))
    {
        return false;
    }

    for vary_val in resp.headers.get_all(header::VARY) {
        let Ok(vary_str) = vary_val.to_str() else {
            return false;
        };
        for tok in vary_str.split(',') {
            let name = tok.trim();
            // RFC 9110 field names are tokens. Empty/invalid members cannot be safely
            // represented in the secondary cache key, so fail closed instead of storing
            // a response whose requested variance we may silently ignore.
            if name == "*" || http::header::HeaderName::from_bytes(name.as_bytes()).is_err() {
                return false;
            }
        }
    }

    let mut s_maxage: Option<u64> = None;
    let mut max_age: Option<u64> = None;

    for cc_val in resp.headers.get_all(header::CACHE_CONTROL) {
        let Ok(cc_str) = cc_val.to_str() else {
            return false;
        };
        for raw_dir in cc_str.split(',') {
            let dir = raw_dir.trim();
            if dir.is_empty() {
                continue;
            }
            let (name, opt_val) = match dir.split_once('=') {
                Some((n, v)) => (n.trim(), Some(v.trim().trim_matches('"'))),
                None => (dir, None),
            };
            if name.eq_ignore_ascii_case("private")
                || name.eq_ignore_ascii_case("no-store")
                || name.eq_ignore_ascii_case("no-cache")
            {
                return false;
            }
            if name.eq_ignore_ascii_case("s-maxage") {
                let Some(parsed) = opt_val.and_then(|v| v.parse::<u64>().ok()) else {
                    return false;
                };
                if parsed == 0 {
                    return false;
                }
                s_maxage = Some(parsed);
            } else if name.eq_ignore_ascii_case("max-age") {
                let Some(parsed) = opt_val.and_then(|v| v.parse::<u64>().ok()) else {
                    return false;
                };
                if parsed == 0 {
                    return false;
                }
                max_age = Some(parsed);
            }
        }
    }

    let has_explicit_positive_cc_ttl = s_maxage.is_some() || max_age.is_some();
    if !has_explicit_positive_cc_ttl {
        for pragma_val in resp.headers.get_all(header::PRAGMA) {
            let Ok(p_str) = pragma_val.to_str() else {
                return false;
            };
            if p_str
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("no-cache"))
            {
                return false;
            }
        }

        if let Some(exp_val) = resp.headers.get(header::EXPIRES) {
            let Ok(exp_str) = exp_val.to_str() else {
                return false;
            };
            let trimmed = exp_str.trim();
            if trimmed == "0" || trimmed.starts_with('-') {
                return false;
            }
            let now_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0_i64, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
            match parse_http_date_unix(trimmed) {
                Some(exp_unix) if exp_unix <= now_unix => return false,
                None => return false,
                Some(_) => {}
            }
        }
    }

    true
}

/// Computes a 128-bit `pingora-cache` secondary variance hash from the upstream response's `Vary`
/// header list and the incoming request's corresponding headers (`NGN-SEC-003`).
#[cfg(feature = "cache")]
#[must_use]
pub fn compute_vary_hash(
    resp_headers: &http::HeaderMap,
    req: &RequestHeader,
) -> Option<pingora_cache::key::HashBinary> {
    let mut vary_names: BTreeSet<String> = BTreeSet::new();
    for vary_val in resp_headers.get_all(header::VARY) {
        let Ok(vary_str) = vary_val.to_str() else {
            continue;
        };
        for tok in vary_str.split(',') {
            let trimmed = tok.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed == "*" {
                return None;
            }
            vary_names.insert(trimmed.to_ascii_lowercase());
        }
    }
    if vary_names.is_empty() {
        return None;
    }

    let mut builder = pingora_cache::VarianceBuilder::new();
    for hdr_name in vary_names {
        let mut combined = Vec::new();
        let mut first = true;
        for val in req.headers.get_all(hdr_name.as_str()) {
            if !first {
                combined.push(0x1f);
            }
            first = false;
            combined.extend_from_slice(val.as_bytes());
        }
        builder.add_owned_name_value(hdr_name, combined);
    }
    builder.finalize()
}

#[cfg(feature = "cache")]
fn response_has_cache_control_public(resp: &ResponseHeader) -> bool {
    resp.headers.get_all(header::CACHE_CONTROL).iter().any(|v| {
        v.to_str().is_ok_and(|s| {
            s.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("public"))
        })
    })
}

#[cfg(feature = "cache")]
fn extract_vary_header_names(resp_headers: &http::HeaderMap) -> Vec<String> {
    let mut vary_names = BTreeSet::new();
    for vary_val in resp_headers.get_all(header::VARY) {
        if let Ok(vary_str) = vary_val.to_str() {
            for tok in vary_str.split(',') {
                let trimmed = tok.trim();
                if !trimmed.is_empty()
                    && trimmed != "*"
                    && http::header::HeaderName::from_bytes(trimmed.as_bytes()).is_ok()
                {
                    vary_names.insert(trimmed.to_ascii_lowercase());
                }
            }
        }
    }
    vary_names.into_iter().collect()
}

#[cfg(feature = "cache")]
fn compute_vary_hash_from_names(
    vary_names: &[String],
    req_headers: &http::HeaderMap,
) -> Option<pingora_cache::key::HashBinary> {
    if vary_names.is_empty() {
        return None;
    }
    let mut builder = pingora_cache::VarianceBuilder::new();
    for hdr_name in vary_names {
        let mut combined = Vec::new();
        let values = req_headers.get_all(hdr_name.as_str());
        combined.extend_from_slice(&(values.iter().count() as u64).to_be_bytes());
        for val in values.iter() {
            combined.extend_from_slice(&(val.as_bytes().len() as u64).to_be_bytes());
            combined.extend_from_slice(val.as_bytes());
        }
        builder.add_owned_name_value(hdr_name.clone(), combined);
    }
    builder.finalize()
}

fn parse_http_date_unix(raw: &str) -> Option<i64> {
    // Standard RFC 9110 IMF-fixdate: `Sun, 06 Nov 1994 08:49:37 GMT`
    let (_, after_comma) = raw.split_once(',')?;
    let mut parts = after_comma.split_whitespace();
    let day: u8 = parts.next()?.parse().ok()?;
    let month_str = parts.next()?;
    let year: i32 = parts.next()?.parse().ok()?;
    let hms = parts.next()?;
    let tz = parts.next()?;
    if !tz.eq_ignore_ascii_case("GMT") && !tz.eq_ignore_ascii_case("UTC") {
        return None;
    }
    let month = match month_str {
        "Jan" => time::Month::January,
        "Feb" => time::Month::February,
        "Mar" => time::Month::March,
        "Apr" => time::Month::April,
        "May" => time::Month::May,
        "Jun" => time::Month::June,
        "Jul" => time::Month::July,
        "Aug" => time::Month::August,
        "Sep" => time::Month::September,
        "Oct" => time::Month::October,
        "Nov" => time::Month::November,
        "Dec" => time::Month::December,
        _ => return None,
    };
    let mut hms_parts = hms.split(':');
    let hour: u8 = hms_parts.next()?.parse().ok()?;
    let minute: u8 = hms_parts.next()?.parse().ok()?;
    let second: u8 = hms_parts.next()?.parse().ok()?;
    if hms_parts.next().is_some() {
        return None;
    }
    let date = time::Date::from_calendar_date(year, month, day).ok()?;
    let tm = time::Time::from_hms(hour, minute, second).ok()?;
    Some(date.with_time(tm).assume_utc().unix_timestamp())
}

/// Resolves the TTL duration for `status` from `proxy_cache_valid` rules (falling back to 60s on `200`/`301`/`302` if unspecified).
#[must_use]
pub fn resolve_cache_ttl(status: u16, rules: &[(Vec<u16>, DurationSpec)]) -> Option<Duration> {
    for (codes, dur) in rules {
        // An empty `codes` slice corresponds to `proxy_cache_valid any <time>;`
        if codes.is_empty() && matches!(status, 200 | 301 | 302) {
            return Some(dur.as_duration());
        }
        if codes.contains(&status) {
            return Some(dur.as_duration());
        }
    }
    if rules.is_empty() && matches!(status, 200 | 301 | 302) {
        Some(Duration::from_secs(60))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "cache")]
    use nginora_config::SizeBytes;
    #[cfg(feature = "cache")]
    use pingora_cache::eviction::CacheEntryKey;
    #[cfg(feature = "cache")]
    use std::sync::atomic::AtomicUsize;

    #[cfg(feature = "cache")]
    static TEST_DIR_SEQ: AtomicUsize = AtomicUsize::new(1);

    #[cfg(feature = "cache")]
    struct TestTempDir(PathBuf);

    #[cfg(feature = "cache")]
    impl TestTempDir {
        fn new(tag: &str) -> Result<Self, std::io::Error> {
            let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "nginora_cache_test_{tag}_{}_{}",
                std::process::id(),
                seq
            ));
            std::fs::create_dir_all(&dir)?;
            Ok(Self(dir))
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    #[cfg(feature = "cache")]
    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(all(feature = "cache", unix))]
    #[test]
    fn cache_disk_root_and_entries_reject_symlinks() -> Result<(), Box<dyn std::error::Error>> {
        let base = TestTempDir::new("symlink_root")?;
        let outside = TestTempDir::new("symlink_outside")?;
        let outside_file = outside.path().join("outside.cache");
        std::fs::write(&outside_file, b"outside")?;
        let entry_link = base.path().join("entry.cache");
        std::os::unix::fs::symlink(&outside_file, &entry_link)?;
        assert!(open_regular_cache_file(&entry_link).is_err());
        let scan_root = base.path().join("scan");
        std::fs::create_dir(&scan_root)?;
        std::os::unix::fs::symlink(outside.path(), scan_root.join("ab"))?;
        let mut discovered = Vec::new();
        scan_cache_dir_recursive(&scan_root, &mut discovered, None, 0);
        assert!(discovered.is_empty());

        let root_link = base.path().join("root-link");
        std::os::unix::fs::symlink(outside.path(), &root_link)?;
        let storage = HybridCacheStorage::new(1024, Some(root_link), Some(4096));
        assert!(storage.disk_root.is_none());
        Ok(())
    }

    #[cfg(feature = "cache")]
    #[test]
    fn disk_lru_tracking_is_bounded_and_byte_accounting_is_overflow_safe() {
        let mut lru = DiskLruState::default();
        let bytes = AtomicU64::new(0);
        let mut evicted = 0_usize;
        for index in 0..=MAX_TRACKED_DISK_CACHE_ENTRIES {
            let hash = format!("{index:064x}");
            evicted += lru
                .record_write(
                    hash.clone(),
                    PathBuf::from(hash),
                    1,
                    index as u64,
                    &bytes,
                    None,
                )
                .len();
        }
        assert_eq!(lru.by_hash.len(), MAX_TRACKED_DISK_CACHE_ENTRIES);
        assert_eq!(evicted, 1);
        assert_eq!(
            bytes.load(Ordering::Acquire),
            MAX_TRACKED_DISK_CACHE_ENTRIES as u64
        );

        let saturated = AtomicU64::new(u64::MAX - 2);
        let mut overflow_guard = DiskLruState::default();
        let _ = overflow_guard.record_write(
            "overflow".to_owned(),
            PathBuf::new(),
            10,
            1,
            &saturated,
            None,
        );
        assert_eq!(saturated.load(Ordering::Acquire), 10);
    }

    #[cfg(feature = "cache")]
    fn sample_meta(fresh_secs: u64) -> Result<CacheMeta, Box<dyn std::error::Error>> {
        let now = SystemTime::now();
        let mut resp = ResponseHeader::build(200, Some(2))?;
        resp.insert_header("content-type", "text/plain")?;
        Ok(CacheMeta::new(
            now + Duration::from_secs(fresh_secs),
            now,
            30,
            30,
            resp,
        ))
    }

    #[cfg(feature = "cache")]
    #[tokio::test]
    async fn l1_ram_weight_eviction_and_bounded_memory() -> Result<(), Box<dyn std::error::Error>> {
        let cfg = CacheZoneConfig {
            name: "l1_bound".to_owned(),
            path: None,
            memory_size: SizeBytes(256),
            max_disk_size: None,
            lock: true,
            use_stale: Vec::new(),
        };
        let zone = CacheZoneRuntime::new(cfg);
        let span = pingora_cache::trace::Span::inactive().handle();

        // Admit 10 entries of 128 bytes each (> 256 byte limit total); eviction manager + L1 must stay bounded.
        for i in 0..10_u32 {
            let raw_key = format!("http:80:example.com/item/{i}");
            let key = zone.build_cache_key(&raw_key);
            let meta = sample_meta(60)?;
            let mut mh = zone.storage.get_miss_handler(&key, &meta, &span).await?;
            mh.write_body(Bytes::from(vec![b'a'; 128]), true).await?;
            let entry_id = mh.entry_id();
            let finish = mh.finish().await?;
            let weight = match finish {
                MissFinishType::Created(w) => w,
                MissFinishType::Appended(w, _) => w,
            };
            let evicted = zone.eviction.admit(
                CacheEntryKey::from_entry_id(key.to_compact(), entry_id),
                weight,
                meta.fresh_until(),
            );
            for ev in evicted {
                let _ = zone
                    .storage
                    .purge(PurgeTarget::Exact(&ev), PurgeType::Eviction, &span)
                    .await?;
            }
        }

        assert!(zone.eviction.total_size() <= 256);
        assert!(zone.l1_bytes() <= 256);
        assert!(zone.eviction.evicted_items() > 0);
        Ok(())
    }

    #[cfg(feature = "cache")]
    #[tokio::test]
    async fn l2_disk_persistence_max_disk_size_eviction_and_purge()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TestTempDir::new("l2_disk")?;
        let cfg = CacheZoneConfig {
            name: "l2_zone".to_owned(),
            path: Some(tmp.path().display().to_string()),
            // Small L1 so entries also exercise L2 disk lookup after L1 eviction.
            memory_size: SizeBytes(200),
            max_disk_size: Some(SizeBytes(450)),
            lock: true,
            use_stale: Vec::new(),
        };
        let zone = CacheZoneRuntime::new(cfg);
        let span = pingora_cache::trace::Span::inactive().handle();

        let keys: Vec<String> = (0..4)
            .map(|i| format!("http:80:example.com/obj/{i}"))
            .collect();
        let mut disk_paths = Vec::new();
        for (idx, rk) in keys.iter().enumerate() {
            let ck = zone.build_cache_key(rk);
            zone.record_admitted_cache_key(rk, &ck);
            let meta = sample_meta(60)?;
            let mut mh = zone.storage.get_miss_handler(&ck, &meta, &span).await?;
            let payload = vec![b'0' + (idx as u8); 120];
            mh.write_body(Bytes::from(payload), true).await?;
            let _ = mh.finish().await?;
            if let Some((_, dp)) = zone.storage.disk_path_for_combined(&ck.combined_bin()) {
                disk_paths.push(dp);
            }
        }

        // Verify disk usage never exceeds `max_disk_size` (450 bytes) and oldest entries were unlinked!
        assert!(zone.disk_bytes() <= 450);
        assert!(zone.storage.disk_item_count() < 4);
        let first_path = disk_paths.first().ok_or("missing first path")?;
        assert!(!first_path.exists(), "oldest LRU disk file must be evicted");

        // Evict L1 on the latest item and verify lookup still succeeds from L2 disk!
        let latest_rk = keys.last().ok_or("missing last key")?;
        let latest_ck = zone.build_cache_key(latest_rk);
        let latest_path = disk_paths.last().ok_or("missing last path")?;
        assert!(latest_path.exists());
        // Verify sharded `ab/cd/<sha256>.cache` directory structure.
        let rel = latest_path.strip_prefix(tmp.path())?;
        let comps: Vec<_> = rel.components().collect();
        assert_eq!(comps.len(), 3);

        // Purging with `PurgeType::Eviction` removes L1 only (L2 file remains on disk!).
        let _ = zone
            .storage
            .purge(
                PurgeTarget::Active(&latest_ck.to_compact()),
                PurgeType::Eviction,
                &span,
            )
            .await?;
        assert!(latest_path.exists());

        // Lookup hits L2 disk and returns the exact persisted body!
        let (_hit_meta, mut hit) = zone
            .storage
            .lookup(&latest_ck, &span)
            .await?
            .ok_or("expected L2 disk hit")?;
        let body = hit.read_body().await?.ok_or("expected body bytes")?;
        assert_eq!(body.as_ref(), vec![b'3'; 120].as_slice());

        // Purge via `CacheZoneRuntime::purge_async` truly deletes L1/L2 entries and bumps epoch!
        let purged = zone.purge_async(Some(latest_rk), None).await;
        assert_eq!(purged, 1);
        assert!(!latest_path.exists(), "purge must unlink L2 disk file");
        assert!(zone.is_key_purged(latest_rk));

        // Direct `Storage::purge(..., PurgeType::Invalidation)` also removes L2 disk file.
        let third_rk = keys.get(2).ok_or("missing third key")?;
        let third_ck = zone.build_cache_key(third_rk);
        let third_path = disk_paths.get(2).ok_or("missing third path")?;
        if third_path.exists() {
            let outcome = zone
                .storage
                .purge(
                    PurgeTarget::Active(&third_ck.to_compact()),
                    PurgeType::Invalidation,
                    &span,
                )
                .await?;
            assert!(matches!(outcome, PurgeOutcome::Purged(_)));
            assert!(!third_path.exists());
        }

        Ok(())
    }

    #[test]
    fn cache_status_classification_and_location_policies() {
        assert_eq!(CacheStatus::Disabled.as_header_str(), None);
        assert_eq!(CacheStatus::Miss.as_header_str(), Some("MISS"));
        assert_eq!(CacheStatus::Bypass.as_header_str(), Some("BYPASS"));
        assert_eq!(CacheStatus::Expired.as_header_str(), Some("EXPIRED"));
        assert_eq!(CacheStatus::Stale.as_header_str(), Some("STALE"));
        assert_eq!(CacheStatus::Updating.as_header_str(), Some("UPDATING"));
        assert_eq!(
            CacheStatus::Revalidated.as_header_str(),
            Some("REVALIDATED")
        );
        assert_eq!(CacheStatus::Hit.as_header_str(), Some("HIT"));

        #[cfg(feature = "cache")]
        {
            assert_eq!(
                classify_cache_status(CachePhase::Hit, false),
                CacheStatus::Hit
            );
            assert_eq!(
                classify_cache_status(CachePhase::Miss, false),
                CacheStatus::Miss
            );
            assert_eq!(
                classify_cache_status(CachePhase::Bypass, false),
                CacheStatus::Bypass
            );
            assert_eq!(
                classify_cache_status(CachePhase::Stale, false),
                CacheStatus::Stale
            );
            assert_eq!(
                classify_cache_status(CachePhase::StaleUpdating, false),
                CacheStatus::Updating
            );
            assert_eq!(
                classify_cache_status(CachePhase::Expired, false),
                CacheStatus::Expired
            );
            assert_eq!(
                classify_cache_status(CachePhase::Revalidated, false),
                CacheStatus::Revalidated
            );
            assert_eq!(
                classify_cache_status(CachePhase::Disabled(NoCacheReason::NeverEnabled), false),
                CacheStatus::Disabled
            );
            assert_eq!(
                classify_cache_status(CachePhase::Disabled(NoCacheReason::Deferred), false),
                CacheStatus::Bypass
            );
        }

        let pol = CompiledCachePolicy::compile(
            true,
            &[
                "error".to_owned(),
                "timeout".to_owned(),
                "updating".to_owned(),
                "http_502".to_owned(),
                "http_503".to_owned(),
            ],
            &[
                (vec![200, 302], DurationSpec::from_secs(120)),
                (vec![404], DurationSpec::from_secs(15)),
            ],
            3,
            &["GET".to_owned(), "HEAD".to_owned(), "POST".to_owned()],
        );
        assert!(pol.lock);
        assert_eq!(pol.resolve_ttl(200), Some(Duration::from_secs(120)));
        assert_eq!(pol.resolve_ttl(404), Some(Duration::from_secs(15)));
        assert_eq!(pol.resolve_ttl(500), None);
        assert!(pol.is_method_cacheable(&http::Method::POST));
        assert!(!pol.is_method_cacheable(&http::Method::DELETE));
        assert!(pol.use_stale.allows_updating());
        assert_eq!(pol.use_stale.stale_while_revalidate_secs(), 300);
        assert_eq!(pol.use_stale.stale_if_error_secs(), 300);
        assert!(
            pol.use_stale
                .should_serve_stale_error(Some(&Error::explain(ErrorType::HTTPStatus(502), "502")))
        );
        assert!(
            !pol.use_stale
                .should_serve_stale_error(Some(&Error::explain(ErrorType::HTTPStatus(500), "500")))
        );
        assert!(
            pol.use_stale.should_serve_stale_error(Some(&Error::explain(
                ErrorType::ReadTimedout,
                "timeout"
            )))
        );

        // `proxy_cache_min_uses = 3` defers first 2 observations and admits on 3rd.
        assert!(!pol.check_min_uses("http:80:example.com/hot"));
        assert!(!pol.check_min_uses("http:80:example.com/hot"));
        assert!(pol.check_min_uses("http:80:example.com/hot"));
    }
}
