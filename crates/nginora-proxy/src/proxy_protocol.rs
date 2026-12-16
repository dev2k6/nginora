//! Wire-level HAProxy PROXY protocol v1 (text) and v2 (binary) parser and unified
//! pre-TLS connection hook (`listen ... [ssl] proxy_protocol;`).
//!
//! Enforces strict fail-closed parsing on `proxy_protocol` listeners:
//! - Rejects missing, malformed, oversized, or truncated PROXY protocol headers instead of falling
//!   back to raw HTTP/TLS parsing (`NGN-SEC-020`).
//! - Uses a single read buffer and a single `stream.rewind(...)` pass when combined with passive
//!   JA3/JA4 `ClientHello` fingerprinting so TLS backends (`tls-openssl` and `tls-rustls`) see an
//!   untouched `ClientHello` stream immediately after the stripped PROXY protocol header.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use nginora_waf::tls_fingerprint::{
    ClientHelloScanRef, MAX_CLIENT_HELLO_BYTES, TlsFingerprint, parse_client_hello,
    scan_client_hello_cow,
};
use pingora_core::listeners::PreTlsProcess;
use pingora_core::protocols::GetProxyDigest as _;
use pingora_core::protocols::l4::stream::Stream as L4Stream;
use pingora_core::protocols::raw_connect::ProxyDigest;
use pingora_error::{Error, ErrorType, Result as PingoraResult};
use tokio::io::AsyncReadExt as _;

use crate::proxy::ProxyProtocolClientMeta;
use crate::tls::PreTlsConnectionMeta;

/// PROXY protocol v1 ASCII line prefix (`PROXY `).
pub const PP_V1_PREFIX: &[u8; 6] = b"PROXY ";

/// Maximum PROXY protocol v1 header length in bytes, including trailing `\r\n` (HAProxy §2.1).
pub const PP_V1_MAX_LEN: usize = 107;

/// PROXY protocol v2 12-byte binary signature (`\r\n\r\n\0\r\nQUIT\n`).
pub const PP_V2_SIG: &[u8; 12] = b"\r\n\r\n\x00\r\nQUIT\n";

/// Fixed header length of a PROXY protocol v2 frame before variable addresses and TLVs.
pub const PP_V2_HEADER_LEN: usize = 16;

/// Maximum permitted PROXY protocol v2 payload length (`u16` length field cap for edge hardening).
pub const PP_V2_MAX_PAYLOAD_LEN: usize = 2048;

/// Incremental scan outcome for a leading HAProxy PROXY protocol v1 or v2 header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyProtocolScan {
    /// Need additional bytes from the wire to finish classifying or framing the header.
    NeedMore,
    /// Header violated HAProxy v1/v2 framing or was absent on a `proxy_protocol` listener.
    Invalid(&'static str),
    /// Complete v1 or v2 header of `header_len` bytes, with optional parsed client IP/port.
    Complete {
        /// Total byte length of the PROXY protocol header to strip before TLS/HTTP.
        header_len: usize,
        /// Extracted source address (`None` for `UNKNOWN`, `LOCAL`, `AF_UNSPEC`, or `AF_UNIX`).
        meta: Option<ProxyProtocolClientMeta>,
    },
}

/// Encodes an outbound HAProxy PROXY protocol v1 ASCII header line (`PROXY TCP4 ...`,
/// `PROXY TCP6 ...`, or `PROXY UNKNOWN\r\n`).
///
/// Mixed IPv4/IPv6 pairs are normalized to IPv4-mapped IPv6 (`TCP6`) so source identity is
/// preserved across dual-stack hops; `None` endpoints (e.g., Unix sockets or unknown peers) emit
/// `PROXY UNKNOWN\r\n`.
#[must_use]
pub fn encode_proxy_protocol_v1(src: Option<SocketAddr>, dst: Option<SocketAddr>) -> Vec<u8> {
    match (src, dst) {
        (Some(SocketAddr::V4(s)), Some(SocketAddr::V4(d))) => format!(
            "PROXY TCP4 {} {} {} {}\r\n",
            s.ip(),
            d.ip(),
            s.port(),
            d.port()
        )
        .into_bytes(),
        (Some(s), Some(d)) => {
            let s6 = match s.ip() {
                IpAddr::V6(v6) => v6,
                IpAddr::V4(v4) => v4.to_ipv6_mapped(),
            };
            let d6 = match d.ip() {
                IpAddr::V6(v6) => v6,
                IpAddr::V4(v4) => v4.to_ipv6_mapped(),
            };
            format!("PROXY TCP6 {s6} {d6} {} {}\r\n", s.port(), d.port()).into_bytes()
        }
        _ => b"PROXY UNKNOWN\r\n".to_vec(),
    }
}

/// Encodes an outbound HAProxy PROXY protocol v2 binary header (`AF_INET`, `AF_INET6`, or
/// `AF_UNSPEC` when either endpoint is absent).
///
/// Mixed IPv4/IPv6 pairs are normalized to IPv4-mapped IPv6 (`AF_INET6`) so source identity is
/// preserved across dual-stack hops.
#[must_use]
pub fn encode_proxy_protocol_v2(src: Option<SocketAddr>, dst: Option<SocketAddr>) -> Vec<u8> {
    match (src, dst) {
        (Some(SocketAddr::V4(s)), Some(SocketAddr::V4(d))) => {
            let mut out = Vec::with_capacity(PP_V2_HEADER_LEN + 12);
            out.extend_from_slice(PP_V2_SIG);
            out.push(0x21); // v2 + PROXY command
            out.push(0x11); // AF_INET + STREAM
            out.extend_from_slice(&12_u16.to_be_bytes());
            out.extend_from_slice(&s.ip().octets());
            out.extend_from_slice(&d.ip().octets());
            out.extend_from_slice(&s.port().to_be_bytes());
            out.extend_from_slice(&d.port().to_be_bytes());
            out
        }
        (Some(s), Some(d)) => {
            let s6 = match s.ip() {
                IpAddr::V6(v6) => v6,
                IpAddr::V4(v4) => v4.to_ipv6_mapped(),
            };
            let d6 = match d.ip() {
                IpAddr::V6(v6) => v6,
                IpAddr::V4(v4) => v4.to_ipv6_mapped(),
            };
            let mut out = Vec::with_capacity(PP_V2_HEADER_LEN + 36);
            out.extend_from_slice(PP_V2_SIG);
            out.push(0x21); // v2 + PROXY command
            out.push(0x21); // AF_INET6 + STREAM
            out.extend_from_slice(&36_u16.to_be_bytes());
            out.extend_from_slice(&s6.octets());
            out.extend_from_slice(&d6.octets());
            out.extend_from_slice(&s.port().to_be_bytes());
            out.extend_from_slice(&d.port().to_be_bytes());
            out
        }
        _ => {
            let mut out = Vec::with_capacity(PP_V2_HEADER_LEN);
            out.extend_from_slice(PP_V2_SIG);
            out.push(0x21); // v2 + PROXY command
            out.push(0x00); // AF_UNSPEC + UNSPEC
            out.extend_from_slice(&0_u16.to_be_bytes());
            out
        }
    }
}

/// Encodes an outbound HAProxy PROXY protocol v2 `AF_UNIX` (`0x31`) binary header with 108-byte
/// NUL-padded source and destination socket path slots.
#[must_use]
pub fn encode_proxy_protocol_v2_unix(src_path: Option<&[u8]>, dst_path: Option<&[u8]>) -> Vec<u8> {
    let mut out = Vec::with_capacity(PP_V2_HEADER_LEN + 216);
    out.extend_from_slice(PP_V2_SIG);
    out.push(0x21); // v2 + PROXY command
    out.push(0x31); // AF_UNIX + STREAM
    out.extend_from_slice(&216_u16.to_be_bytes());

    for slot_bytes in [src_path.unwrap_or(&[]), dst_path.unwrap_or(&[])] {
        let mut slot = [0_u8; 108];
        let copy_len = slot_bytes.len().min(107);
        if let (Some(dst_slice), Some(src_slice)) =
            (slot.get_mut(..copy_len), slot_bytes.get(..copy_len))
        {
            dst_slice.copy_from_slice(src_slice);
        }
        out.extend_from_slice(&slot);
    }
    out
}

/// Parses an incomplete or complete PROXY protocol v1 or v2 header from the beginning of `buf`.
#[must_use]
pub fn scan_proxy_protocol(buf: &[u8]) -> ProxyProtocolScan {
    let Some(&first) = buf.first() else {
        return ProxyProtocolScan::NeedMore;
    };

    if first == b'\r' {
        scan_proxy_protocol_v2(buf)
    } else if first == b'P' {
        scan_proxy_protocol_v1(buf)
    } else {
        ProxyProtocolScan::Invalid("missing required PROXY protocol header")
    }
}

fn scan_proxy_protocol_v2(buf: &[u8]) -> ProxyProtocolScan {
    let sig_check_len = buf.len().min(PP_V2_SIG.len());
    if buf.get(..sig_check_len) != PP_V2_SIG.get(..sig_check_len) {
        return ProxyProtocolScan::Invalid("invalid PROXY protocol v2 signature");
    }
    if buf.len() < PP_V2_HEADER_LEN {
        return ProxyProtocolScan::NeedMore;
    }

    let Some(&ver_cmd) = buf.get(12) else {
        return ProxyProtocolScan::NeedMore;
    };
    let Some(&fam_proto) = buf.get(13) else {
        return ProxyProtocolScan::NeedMore;
    };
    let (Some(&len_hi), Some(&len_lo)) = (buf.get(14), buf.get(15)) else {
        return ProxyProtocolScan::NeedMore;
    };

    if (ver_cmd & 0xF0) != 0x20 {
        return ProxyProtocolScan::Invalid("unsupported PROXY protocol v2 version");
    }
    let payload_len = usize::from(u16::from_be_bytes([len_hi, len_lo]));
    if payload_len > PP_V2_MAX_PAYLOAD_LEN {
        return ProxyProtocolScan::Invalid("PROXY protocol v2 payload exceeds 2048 bytes");
    }

    let total_len = PP_V2_HEADER_LEN + payload_len;
    let Some(payload) = buf.get(PP_V2_HEADER_LEN..total_len) else {
        return ProxyProtocolScan::NeedMore;
    };

    let cmd = ver_cmd & 0x0F;
    match cmd {
        // LOCAL command (e.g. health checks from LB itself)
        0x00 => ProxyProtocolScan::Complete {
            header_len: total_len,
            meta: None,
        },
        // PROXY command
        0x01 => match fam_proto {
            0x00 => {
                if let Err(msg) = validate_v2_tlvs(payload) {
                    return ProxyProtocolScan::Invalid(msg);
                }
                ProxyProtocolScan::Complete {
                    header_len: total_len,
                    meta: None,
                }
            }
            0x11 | 0x12 => {
                let Some(addrs) = payload.get(..12) else {
                    return ProxyProtocolScan::Invalid(
                        "truncated PROXY protocol v2 IPv4 address block",
                    );
                };
                if let Err(msg) = validate_v2_tlvs(payload.get(12..).unwrap_or(&[])) {
                    return ProxyProtocolScan::Invalid(msg);
                }
                let (Some(&a), Some(&b), Some(&c), Some(&d), Some(&p_hi), Some(&p_lo)) = (
                    addrs.first(),
                    addrs.get(1),
                    addrs.get(2),
                    addrs.get(3),
                    addrs.get(8),
                    addrs.get(9),
                ) else {
                    return ProxyProtocolScan::Invalid(
                        "truncated PROXY protocol v2 IPv4 address block",
                    );
                };
                let src_ip = Ipv4Addr::new(a, b, c, d);
                let src_port = u16::from_be_bytes([p_hi, p_lo]);
                ProxyProtocolScan::Complete {
                    header_len: total_len,
                    meta: Some(ProxyProtocolClientMeta {
                        client_addr: SocketAddr::new(IpAddr::V4(src_ip), src_port),
                    }),
                }
            }
            0x21 | 0x22 => {
                let Some(addrs) = payload.get(..36) else {
                    return ProxyProtocolScan::Invalid(
                        "truncated PROXY protocol v2 IPv6 address block",
                    );
                };
                if let Err(msg) = validate_v2_tlvs(payload.get(36..).unwrap_or(&[])) {
                    return ProxyProtocolScan::Invalid(msg);
                }
                let Some(ip_slice) = addrs.get(..16) else {
                    return ProxyProtocolScan::Invalid(
                        "truncated PROXY protocol v2 IPv6 address block",
                    );
                };
                let Ok(ip_octets) = <[u8; 16]>::try_from(ip_slice) else {
                    return ProxyProtocolScan::Invalid(
                        "truncated PROXY protocol v2 IPv6 address block",
                    );
                };
                let (Some(&p_hi), Some(&p_lo)) = (addrs.get(32), addrs.get(33)) else {
                    return ProxyProtocolScan::Invalid(
                        "truncated PROXY protocol v2 IPv6 address block",
                    );
                };
                let src_ip = Ipv6Addr::from(ip_octets);
                let src_port = u16::from_be_bytes([p_hi, p_lo]);
                ProxyProtocolScan::Complete {
                    header_len: total_len,
                    meta: Some(ProxyProtocolClientMeta {
                        client_addr: SocketAddr::new(IpAddr::V6(src_ip), src_port),
                    }),
                }
            }
            0x31 | 0x32 => {
                if payload.len() < 216 {
                    return ProxyProtocolScan::Invalid(
                        "truncated PROXY protocol v2 UNIX address block",
                    );
                }
                if let Err(msg) = validate_v2_tlvs(payload.get(216..).unwrap_or(&[])) {
                    return ProxyProtocolScan::Invalid(msg);
                }
                ProxyProtocolScan::Complete {
                    header_len: total_len,
                    meta: None,
                }
            }
            _ => ProxyProtocolScan::Invalid("unsupported PROXY protocol v2 family/protocol"),
        },
        _ => ProxyProtocolScan::Invalid("unsupported PROXY protocol v2 command"),
    }
}

fn validate_v2_tlvs(mut slice: &[u8]) -> Result<(), &'static str> {
    while !slice.is_empty() {
        let (Some(&len_hi), Some(&len_lo), Some(after_hdr)) =
            (slice.get(1), slice.get(2), slice.get(3..))
        else {
            return Err("truncated PROXY protocol v2 TLV header");
        };
        let tlv_len = usize::from(u16::from_be_bytes([len_hi, len_lo]));
        let Some(next) = after_hdr.get(tlv_len..) else {
            return Err("truncated PROXY protocol v2 TLV value");
        };
        slice = next;
    }
    Ok(())
}

fn scan_proxy_protocol_v1(buf: &[u8]) -> ProxyProtocolScan {
    let prefix_check_len = buf.len().min(PP_V1_PREFIX.len());
    if buf.get(..prefix_check_len) != PP_V1_PREFIX.get(..prefix_check_len) {
        return ProxyProtocolScan::Invalid("invalid PROXY protocol v1 prefix");
    }

    let window_len = buf.len().min(PP_V1_MAX_LEN);
    let Some(window) = buf.get(..window_len) else {
        return ProxyProtocolScan::NeedMore;
    };

    let Some(lf_idx) = window.iter().position(|&b| b == b'\n') else {
        return if buf.len() < PP_V1_MAX_LEN {
            ProxyProtocolScan::NeedMore
        } else {
            ProxyProtocolScan::Invalid("PROXY protocol v1 header exceeds 107 bytes")
        };
    };

    if lf_idx < 7 {
        return ProxyProtocolScan::Invalid("truncated PROXY protocol v1 header");
    }
    let cr_idx = lf_idx - 1;
    if buf.get(cr_idx) != Some(&b'\r') {
        return ProxyProtocolScan::Invalid("PROXY protocol v1 header must terminate with CRLF");
    }
    let header_len = lf_idx + 1;

    let Some(body_bytes) = buf.get(PP_V1_PREFIX.len()..cr_idx) else {
        return ProxyProtocolScan::Invalid("truncated PROXY protocol v1 header");
    };
    if body_bytes.contains(&b'\r') || body_bytes.contains(&b'\0') {
        return ProxyProtocolScan::Invalid("forbidden control character in PROXY protocol v1");
    }
    let Ok(body) = std::str::from_utf8(body_bytes) else {
        return ProxyProtocolScan::Invalid("non-UTF-8 PROXY protocol v1 header");
    };

    if body == "UNKNOWN" || body.starts_with("UNKNOWN ") {
        return ProxyProtocolScan::Complete {
            header_len,
            meta: None,
        };
    }

    let mut parts = body.split(' ');
    let (
        Some(proto),
        Some(src_ip_raw),
        Some(dst_ip_raw),
        Some(src_port_raw),
        Some(dst_port_raw),
        None,
    ) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    )
    else {
        return ProxyProtocolScan::Invalid("malformed PROXY protocol v1 field count");
    };

    let (Some(src_port), Some(_dst_port)) = (
        parse_strict_port(src_port_raw),
        parse_strict_port(dst_port_raw),
    ) else {
        return ProxyProtocolScan::Invalid("invalid PROXY protocol v1 port");
    };

    match proto {
        "TCP4" => {
            let (Ok(src_ip), Ok(_dst_ip)) = (
                src_ip_raw.parse::<Ipv4Addr>(),
                dst_ip_raw.parse::<Ipv4Addr>(),
            ) else {
                return ProxyProtocolScan::Invalid("invalid PROXY protocol v1 IPv4 address");
            };
            ProxyProtocolScan::Complete {
                header_len,
                meta: Some(ProxyProtocolClientMeta {
                    client_addr: SocketAddr::new(IpAddr::V4(src_ip), src_port),
                }),
            }
        }
        "TCP6" => {
            let (Ok(src_ip), Ok(_dst_ip)) = (
                src_ip_raw.parse::<Ipv6Addr>(),
                dst_ip_raw.parse::<Ipv6Addr>(),
            ) else {
                return ProxyProtocolScan::Invalid("invalid PROXY protocol v1 IPv6 address");
            };
            ProxyProtocolScan::Complete {
                header_len,
                meta: Some(ProxyProtocolClientMeta {
                    client_addr: SocketAddr::new(IpAddr::V6(src_ip), src_port),
                }),
            }
        }
        _ => ProxyProtocolScan::Invalid("unsupported PROXY protocol v1 transport"),
    }
}

fn parse_strict_port(raw: &str) -> Option<u16> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > 5 || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    if bytes.len() > 1 && bytes.first() == Some(&b'0') {
        return None;
    }
    raw.parse::<u16>().ok()
}

fn attach_proxy_digest(
    stream: &mut L4Stream,
    pp_meta: Option<ProxyProtocolClientMeta>,
    fingerprint: Option<TlsFingerprint>,
    exclusive_acme_tls_alpn: bool,
) {
    let existing_pp = stream.get_proxy_digest().and_then(|pd| {
        let ud = pd.user_data.as_deref()?;
        ud.downcast_ref::<PreTlsConnectionMeta>()
            .and_then(|meta| meta.proxy_protocol)
            .or_else(|| ud.downcast_ref::<ProxyProtocolClientMeta>().copied())
    });

    let effective_pp = pp_meta.or(existing_pp);
    let tls_fingerprint = fingerprint.map(Arc::new);
    if effective_pp.is_none() && tls_fingerprint.is_none() && !exclusive_acme_tls_alpn {
        return;
    }

    if let Ok(placeholder) = pingora_http::ResponseHeader::build(200, Some(0)) {
        let combined = PreTlsConnectionMeta {
            proxy_protocol: effective_pp,
            tls_fingerprint,
            exclusive_acme_tls_alpn,
        };
        stream.set_proxy_digest(ProxyDigest::new(
            Box::new(placeholder),
            Some(Box::new(combined)),
        ));
    }
}

/// Inspects the `ClientHello` ALPN extension (`0x0010`) and returns `true` iff the client offered
/// `acme-tls/1` as its single exclusive ALPN protocol (RFC 8737 §3).
fn extract_client_hello_exclusive_acme_alpn(msg: &[u8]) -> bool {
    let Some(hdr_type) = msg.first().copied() else {
        return false;
    };
    if hdr_type != 0x01 || msg.len() < 4 {
        return false;
    }
    let body = match msg.get(4..) {
        Some(b) => b,
        None => return false,
    };
    // legacy_version (2) + random (32)
    let Some(mut rest) = body.get(34..) else {
        return false;
    };
    // legacy_session_id (1-byte length prefix)
    let Some(&sid_len) = rest.first() else {
        return false;
    };
    let Some(after_sid) = rest.get(1 + usize::from(sid_len)..) else {
        return false;
    };
    rest = after_sid;
    // cipher_suites (2-byte length prefix)
    let Some(cs_hdr) = rest.get(..2) else {
        return false;
    };
    let [cs_hi, cs_lo] = *cs_hdr else {
        return false;
    };
    let cs_len = usize::from(u16::from_be_bytes([cs_hi, cs_lo]));
    let Some(after_cs) = rest.get(2 + cs_len..) else {
        return false;
    };
    rest = after_cs;
    // legacy_compression_methods (1-byte length prefix)
    let Some(&comp_len) = rest.first() else {
        return false;
    };
    let Some(after_comp) = rest.get(1 + usize::from(comp_len)..) else {
        return false;
    };
    // extensions (2-byte length prefix)
    let Some(ext_hdr) = after_comp.get(..2) else {
        return false;
    };
    let [ext_hi, ext_lo] = *ext_hdr else {
        return false;
    };
    let ext_len = usize::from(u16::from_be_bytes([ext_hi, ext_lo]));
    let Some(mut exts) = after_comp.get(2..2 + ext_len) else {
        return false;
    };

    while exts.len() >= 4 {
        let Some(hdr) = exts.get(..4) else {
            return false;
        };
        let [t_hi, t_lo, d_hi, d_lo] = *hdr else {
            return false;
        };
        let ext_type = u16::from_be_bytes([t_hi, t_lo]);
        let data_len = usize::from(u16::from_be_bytes([d_hi, d_lo]));
        let Some(data) = exts.get(4..4 + data_len) else {
            return false;
        };
        exts = exts.get(4 + data_len..).unwrap_or(&[]);
        if ext_type == 0x0010 {
            let Some(list_hdr) = data.get(..2) else {
                return false;
            };
            let [l_hi, l_lo] = *list_hdr else {
                return false;
            };
            let list_len = usize::from(u16::from_be_bytes([l_hi, l_lo]));
            let Some(mut list) = data.get(2..2 + list_len) else {
                return false;
            };
            let Some(&first_len) = list.first() else {
                return false;
            };
            let proto_len = usize::from(first_len);
            let Some(proto) = list.get(1..1 + proto_len) else {
                return false;
            };
            list = list.get(1 + proto_len..).unwrap_or(&[]);
            return list.is_empty() && proto == b"acme-tls/1";
        }
    }
    false
}

/// Reads and strips a mandatory PROXY protocol v1/v2 header from a cleartext L4 stream, rewinding
/// any HTTP bytes read past the header and recording parsed client address metadata onto the
/// stream's `ProxyDigest`.
pub async fn consume_proxy_protocol_l4(
    stream: &mut L4Stream,
) -> PingoraResult<Option<ProxyProtocolClientMeta>> {
    let mut buf = Vec::with_capacity(256);
    let (header_len, meta) = loop {
        match scan_proxy_protocol(&buf) {
            ProxyProtocolScan::Complete { header_len, meta } => break (header_len, meta),
            ProxyProtocolScan::Invalid(msg) => {
                return Err(Error::explain(
                    ErrorType::Custom("InvalidProxyProtocol"),
                    msg,
                ));
            }
            ProxyProtocolScan::NeedMore => {}
        }

        buf.reserve(256);
        match stream.read_buf(&mut buf).await {
            Ok(0) => {
                return Err(Error::explain(
                    ErrorType::Custom("InvalidProxyProtocol"),
                    "EOF before complete PROXY protocol header",
                ));
            }
            Ok(_) => {}
            Err(err) => {
                return Err(Error::because(
                    ErrorType::ReadError,
                    "failed to read PROXY protocol header",
                    err,
                ));
            }
        }
    };

    if let Some(rest) = buf.get(header_len..)
        && !rest.is_empty()
    {
        stream.rewind(rest);
    }
    attach_proxy_digest(stream, meta, None, false);
    Ok(meta)
}

/// Combined Pingora pre-TLS L4 hook supporting both HAProxy PROXY protocol v1/v2 (`proxy_protocol`)
/// and passive JA3/JA4 `ClientHello` fingerprinting in a single read/rewind pass.
#[derive(Debug, Default, Clone, Copy)]
pub struct PreTlsConnectionHook {
    /// When `true`, fail-closed require and strip a valid PROXY protocol v1/v2 header before
    /// inspecting `ClientHello` and handing the stream to TLS.
    pub expect_proxy_protocol: bool,
    /// Optional header read timeout (`client_header_timeout`) bounding slowloris pre-TLS reads.
    pub read_timeout: Option<std::time::Duration>,
}

#[async_trait::async_trait]
impl PreTlsProcess for PreTlsConnectionHook {
    async fn process(&self, stream: &mut L4Stream) -> PingoraResult<()> {
        let mut buf = Vec::with_capacity(2048);

        let (payload_start, pp_meta) = if self.expect_proxy_protocol {
            let pp_read_fut = async {
                loop {
                    match scan_proxy_protocol(&buf) {
                        ProxyProtocolScan::Complete { header_len, meta } => {
                            return Ok((header_len, meta));
                        }
                        ProxyProtocolScan::Invalid(msg) => {
                            return Err(Error::explain(
                                ErrorType::Custom("InvalidProxyProtocol"),
                                msg,
                            ));
                        }
                        ProxyProtocolScan::NeedMore => {}
                    }

                    buf.reserve(512);
                    match stream.read_buf(&mut buf).await {
                        Ok(0) => {
                            return Err(Error::explain(
                                ErrorType::Custom("InvalidProxyProtocol"),
                                "EOF before complete PROXY protocol header",
                            ));
                        }
                        Ok(_) => {}
                        Err(err) => {
                            return Err(Error::because(
                                ErrorType::ReadError,
                                "failed to read PROXY protocol header",
                                err,
                            ));
                        }
                    }
                }
            };
            if let Some(timeout_dur) = self.read_timeout.filter(|d| !d.is_zero()) {
                match tokio::time::timeout(timeout_dur, pp_read_fut).await {
                    Ok(res) => res?,
                    Err(_) => {
                        return Err(Error::explain(
                            ErrorType::ReadTimedout,
                            "timed out reading PROXY protocol header",
                        ));
                    }
                }
            } else {
                pp_read_fut.await?
            }
        } else {
            (0, None)
        };

        let hello_read_fut = async {
            loop {
                let tls_slice = buf.get(payload_start..).unwrap_or(&[]);
                match scan_client_hello_cow(tls_slice) {
                    ClientHelloScanRef::Complete(msg) => {
                        let exclusive_acme = extract_client_hello_exclusive_acme_alpn(&msg);
                        let fp = parse_client_hello(&msg)
                            .ok()
                            .map(|hello| TlsFingerprint::compute(&hello, 't'));
                        return (fp, exclusive_acme);
                    }
                    ClientHelloScanRef::Invalid => return (None, false),
                    ClientHelloScanRef::NeedMore
                        if tls_slice.len() > MAX_CLIENT_HELLO_BYTES + 1024 =>
                    {
                        return (None, false);
                    }
                    ClientHelloScanRef::NeedMore => {}
                }

                buf.reserve(4096);
                match stream.read_buf(&mut buf).await {
                    Ok(0) | Err(_) => return (None, false),
                    Ok(_) => {}
                }
            }
        };
        let (fingerprint, exclusive_acme_tls_alpn) =
            if let Some(timeout_dur) = self.read_timeout.filter(|d| !d.is_zero()) {
                tokio::time::timeout(timeout_dur, hello_read_fut)
                    .await
                    .unwrap_or((None, false))
            } else {
                hello_read_fut.await
            };

        if let Some(rest) = buf.get(payload_start..)
            && !rest.is_empty()
        {
            stream.rewind(rest);
        }

        attach_proxy_digest(stream, pp_meta, fingerprint, exclusive_acme_tls_alpn);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_pp2_frame(ver_cmd: u8, fam_proto: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(PP_V2_HEADER_LEN + payload.len());
        out.extend_from_slice(PP_V2_SIG);
        out.push(ver_cmd);
        out.push(fam_proto);
        let len_u16 = u16::try_from(payload.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&len_u16.to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn scans_v1_tcp4_tcp6_unknown_and_trailing_bytes() {
        let v4 = b"PROXY TCP4 203.0.113.42 198.51.100.7 54321 443\r\n\x16\x03\x01";
        assert_eq!(
            scan_proxy_protocol(v4),
            ProxyProtocolScan::Complete {
                header_len: v4.len() - 3,
                meta: Some(ProxyProtocolClientMeta {
                    client_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42)), 54321),
                }),
            }
        );

        let v6 = b"PROXY TCP6 2001:db8::1 2001:db8::2 44444 8443\r\nGET /";
        assert_eq!(
            scan_proxy_protocol(v6),
            ProxyProtocolScan::Complete {
                header_len: v6.len() - 5,
                meta: Some(ProxyProtocolClientMeta {
                    client_addr: SocketAddr::new(
                        IpAddr::V6("2001:db8::1".parse().unwrap_or(Ipv6Addr::UNSPECIFIED)),
                        44444
                    ),
                }),
            }
        );

        let unknown = b"PROXY UNKNOWN anything-ignored\r\nGET /";
        assert_eq!(
            scan_proxy_protocol(unknown),
            ProxyProtocolScan::Complete {
                header_len: unknown.len() - 5,
                meta: None,
            }
        );
    }

    #[test]
    fn rejects_malformed_or_missing_v1_headers() {
        assert_eq!(scan_proxy_protocol(b"PROX"), ProxyProtocolScan::NeedMore);
        assert_eq!(
            scan_proxy_protocol(b"GET / HTTP/1.1\r\n"),
            ProxyProtocolScan::Invalid("missing required PROXY protocol header")
        );
        assert_eq!(
            scan_proxy_protocol(b"\x16\x03\x01\x00\x20"),
            ProxyProtocolScan::Invalid("missing required PROXY protocol header")
        );
        assert_eq!(
            scan_proxy_protocol(b"PROXY TCP4 1.2.3.4 5.6.7.8 80 443\n"),
            ProxyProtocolScan::Invalid("PROXY protocol v1 header must terminate with CRLF")
        );
        assert_eq!(
            scan_proxy_protocol(b"PROXY TCP4 1.2.3.4 5.6.7.8 080 443\r\n"),
            ProxyProtocolScan::Invalid("invalid PROXY protocol v1 port")
        );

        let oversized = [b'P'; PP_V1_MAX_LEN];
        assert!(matches!(
            scan_proxy_protocol(&oversized),
            ProxyProtocolScan::Invalid(_)
        ));
    }

    #[test]
    fn scans_v2_ipv4_ipv6_tlvs_local_unspec_and_unix() {
        // IPv4 + 1 valid TLV (type=0x01, len=2, val=[0xaa, 0xbb])
        let mut p4 = Vec::new();
        p4.extend_from_slice(&[198, 51, 100, 88]);
        p4.extend_from_slice(&[10, 0, 0, 1]);
        p4.extend_from_slice(&60123_u16.to_be_bytes());
        p4.extend_from_slice(&443_u16.to_be_bytes());
        p4.extend_from_slice(&[0x01, 0x00, 0x02, 0xaa, 0xbb]);
        let mut f4 = build_pp2_frame(0x21, 0x11, &p4);
        f4.extend_from_slice(b"TLS_NEXT");
        assert_eq!(
            scan_proxy_protocol(&f4),
            ProxyProtocolScan::Complete {
                header_len: f4.len() - 8,
                meta: Some(ProxyProtocolClientMeta {
                    client_addr: SocketAddr::new(
                        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88)),
                        60123
                    ),
                }),
            }
        );

        // IPv6
        let mut p6 = Vec::new();
        let src6 = "2001:db8::42"
            .parse::<Ipv6Addr>()
            .unwrap_or(Ipv6Addr::UNSPECIFIED);
        p6.extend_from_slice(&src6.octets());
        p6.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        p6.extend_from_slice(&52222_u16.to_be_bytes());
        p6.extend_from_slice(&443_u16.to_be_bytes());
        let f6 = build_pp2_frame(0x21, 0x21, &p6);
        assert_eq!(
            scan_proxy_protocol(&f6),
            ProxyProtocolScan::Complete {
                header_len: f6.len(),
                meta: Some(ProxyProtocolClientMeta {
                    client_addr: SocketAddr::new(IpAddr::V6(src6), 52222),
                }),
            }
        );

        // LOCAL & AF_UNSPEC & AF_UNIX
        let f_local = build_pp2_frame(0x20, 0x00, &[]);
        assert_eq!(
            scan_proxy_protocol(&f_local),
            ProxyProtocolScan::Complete {
                header_len: PP_V2_HEADER_LEN,
                meta: None,
            }
        );

        let f_unspec = build_pp2_frame(0x21, 0x00, &[0x20, 0x00, 0x01, 0x01]);
        assert_eq!(
            scan_proxy_protocol(&f_unspec),
            ProxyProtocolScan::Complete {
                header_len: f_unspec.len(),
                meta: None,
            }
        );

        let f_unix = build_pp2_frame(0x21, 0x31, &[0u8; 216]);
        assert_eq!(
            scan_proxy_protocol(&f_unix),
            ProxyProtocolScan::Complete {
                header_len: f_unix.len(),
                meta: None,
            }
        );
    }

    #[test]
    fn rejects_invalid_and_truncated_v2_frames() {
        let partial = PP_V2_SIG.get(..8).unwrap_or(PP_V2_SIG);
        assert_eq!(scan_proxy_protocol(partial), ProxyProtocolScan::NeedMore);

        // Truncated TLV inside valid length payload
        let mut p4_bad_tlv = vec![1, 2, 3, 4, 5, 6, 7, 8, 0, 80, 1, 187];
        p4_bad_tlv.extend_from_slice(&[0x01, 0x00, 0x05, 0xaa, 0xbb]);
        let bad_tlv_frame = build_pp2_frame(0x21, 0x11, &p4_bad_tlv);
        assert_eq!(
            scan_proxy_protocol(&bad_tlv_frame),
            ProxyProtocolScan::Invalid("truncated PROXY protocol v2 TLV value")
        );

        // Oversized payload > 2048 bytes
        let mut oversized = Vec::from(PP_V2_SIG.as_slice());
        oversized.extend_from_slice(&[0x21, 0x11]);
        oversized.extend_from_slice(
            &(u16::try_from(PP_V2_MAX_PAYLOAD_LEN + 1).unwrap_or(u16::MAX)).to_be_bytes(),
        );
        assert_eq!(
            scan_proxy_protocol(&oversized),
            ProxyProtocolScan::Invalid("PROXY protocol v2 payload exceeds 2048 bytes")
        );
    }

    #[test]
    fn round_trips_outbound_v1_and_v2_ipv4_ipv6_unknown_and_unix() {
        let src4: SocketAddr = "203.0.113.9:51234"
            .parse()
            .unwrap_or_else(|_| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1));
        let dst4: SocketAddr = "198.51.100.2:443"
            .parse()
            .unwrap_or_else(|_| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443));

        let mut v1_v4 = encode_proxy_protocol_v1(Some(src4), Some(dst4));
        assert!(v1_v4.len() <= PP_V1_MAX_LEN);
        v1_v4.extend_from_slice(b"GET / HTTP/1.1\r\n");
        assert_eq!(
            scan_proxy_protocol(&v1_v4),
            ProxyProtocolScan::Complete {
                header_len: v1_v4.len() - 16,
                meta: Some(ProxyProtocolClientMeta { client_addr: src4 }),
            }
        );

        let v2_v4 = encode_proxy_protocol_v2(Some(src4), Some(dst4));
        assert_eq!(v2_v4.len(), PP_V2_HEADER_LEN + 12);
        assert_eq!(
            scan_proxy_protocol(&v2_v4),
            ProxyProtocolScan::Complete {
                header_len: v2_v4.len(),
                meta: Some(ProxyProtocolClientMeta { client_addr: src4 }),
            }
        );

        let src6: SocketAddr = "[2001:db8::99]:60001"
            .parse()
            .unwrap_or_else(|_| SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 1));
        let dst6: SocketAddr = "[2001:db8::1]:8443"
            .parse()
            .unwrap_or_else(|_| SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8443));

        let v1_v6 = encode_proxy_protocol_v1(Some(src6), Some(dst6));
        assert!(v1_v6.len() <= PP_V1_MAX_LEN);
        assert_eq!(
            scan_proxy_protocol(&v1_v6),
            ProxyProtocolScan::Complete {
                header_len: v1_v6.len(),
                meta: Some(ProxyProtocolClientMeta { client_addr: src6 }),
            }
        );

        let v2_v6 = encode_proxy_protocol_v2(Some(src6), Some(dst6));
        assert_eq!(v2_v6.len(), PP_V2_HEADER_LEN + 36);
        assert_eq!(
            scan_proxy_protocol(&v2_v6),
            ProxyProtocolScan::Complete {
                header_len: v2_v6.len(),
                meta: Some(ProxyProtocolClientMeta { client_addr: src6 }),
            }
        );

        // Mixed IPv4 + IPv6 maps v4 to IPv4-mapped IPv6 cleanly
        let v1_mixed = encode_proxy_protocol_v1(Some(src4), Some(dst6));
        let expected_mapped = SocketAddr::new(
            IpAddr::V6(match src4.ip() {
                IpAddr::V4(v4) => v4.to_ipv6_mapped(),
                IpAddr::V6(v6) => v6,
            }),
            src4.port(),
        );
        assert_eq!(
            scan_proxy_protocol(&v1_mixed),
            ProxyProtocolScan::Complete {
                header_len: v1_mixed.len(),
                meta: Some(ProxyProtocolClientMeta {
                    client_addr: expected_mapped
                }),
            }
        );
        let v2_mixed = encode_proxy_protocol_v2(Some(src4), Some(dst6));
        assert_eq!(
            scan_proxy_protocol(&v2_mixed),
            ProxyProtocolScan::Complete {
                header_len: v2_mixed.len(),
                meta: Some(ProxyProtocolClientMeta {
                    client_addr: expected_mapped
                }),
            }
        );

        // UNKNOWN / absent endpoints
        let v1_unk = encode_proxy_protocol_v1(None, Some(dst4));
        assert_eq!(v1_unk, b"PROXY UNKNOWN\r\n");
        assert_eq!(
            scan_proxy_protocol(&v1_unk),
            ProxyProtocolScan::Complete {
                header_len: v1_unk.len(),
                meta: None,
            }
        );

        let v2_unk = encode_proxy_protocol_v2(None, None);
        assert_eq!(v2_unk.len(), PP_V2_HEADER_LEN);
        assert_eq!(
            scan_proxy_protocol(&v2_unk),
            ProxyProtocolScan::Complete {
                header_len: PP_V2_HEADER_LEN,
                meta: None,
            }
        );

        // AF_UNIX v2
        let v2_unix =
            encode_proxy_protocol_v2_unix(Some(b"/run/client.sock"), Some(b"/run/nginora.sock"));
        assert_eq!(v2_unix.len(), PP_V2_HEADER_LEN + 216);
        assert_eq!(
            scan_proxy_protocol(&v2_unix),
            ProxyProtocolScan::Complete {
                header_len: v2_unix.len(),
                meta: None,
            }
        );
    }
}
