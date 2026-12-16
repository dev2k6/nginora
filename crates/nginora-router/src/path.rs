//! Request target splitting, Nginx-compatible URI normalization, RFC 3986 path/query
//! encoding, and path-traversal defense.
//!
//! Preserves raw `$request_uri` untouched while producing normalized `$uri` (percent-decoded,
//! optionally slash-collapsed, dot-segments resolved, traversal-above-root rejected with `400`).

use bytes::{BufMut, BytesMut};
use thiserror::Error;

/// Errors raised while parsing or normalizing an incoming HTTP request target.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum UriNormalizeError {
    /// Request target is empty or does not start with `/` (and is not `*`).
    #[error("invalid request URI: must start with '/' or be '*'")]
    InvalidStart,
    /// Malformed percent-encoding (`%ZZ`, truncated `%2`, etc.).
    #[error("malformed percent-encoding in request URI")]
    InvalidPercentEncoding,
    /// Embedded NUL byte (`\0` or `%00`) in URI path.
    #[error("embedded NUL byte in request URI")]
    EmbeddedNul,
    /// Path traversal attempting to escape root directory (`/../`, `/%2e%2e/`).
    #[error("path traversal above root rejected")]
    PathTraversal,
    /// Non-UTF-8 byte sequence after percent-decoding.
    #[error("non-UTF-8 byte sequence in request URI")]
    InvalidUtf8,
}

/// Split result of an incoming raw HTTP request target (`$request_uri`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplitRequestTarget<'a> {
    /// Raw untouched path component before `?` (e.g. `"/api/a%2Fb/c"`).
    pub raw_path: &'a str,
    /// Raw untouched query string after `?` without the `?` (e.g. `"a=1&b=2"`), if present.
    pub raw_query: Option<&'a str>,
}

/// Splits a raw `$request_uri` into `(raw_path, raw_query)` without allocating or decoding.
#[must_use]
pub fn split_request_target(request_uri: &str) -> SplitRequestTarget<'_> {
    match request_uri.split_once('?') {
        Some((path, query)) => SplitRequestTarget {
            raw_path: path,
            raw_query: Some(query),
        },
        None => SplitRequestTarget {
            raw_path: request_uri,
            raw_query: None,
        },
    }
}

/// Normalized request URI components.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedUri {
    /// Normalized `$uri` path (percent-decoded, slashes collapsed if configured, dot-segments resolved).
    pub uri: String,
    /// Raw untouched query string (`$args`), empty string if none.
    pub args: String,
    /// Whether `?` was present in the original request target.
    pub has_query: bool,
}

/// Normalizes a raw HTTP request target into Nginx `$uri` + `$args`.
///
/// Follows `docs/ROUTING_AND_PROXY_ENGINE.md` §1.3:
/// 1. Rejects embedded NUL bytes and malformed `%XX` sequences.
/// 2. Percent-decodes all valid `%XX` octets (including `%2F` -> `/` and `%2e` -> `.`).
/// 3. Collapses consecutive slashes (`//` -> `/`) when `merge_slashes` is `true`.
/// 4. Resolves `/./` and `/../` dot-segments and rejects traversal above `/`.
pub fn normalize_request_uri(
    request_uri: &str,
    merge_slashes: bool,
) -> Result<NormalizedUri, UriNormalizeError> {
    let split = split_request_target(request_uri);
    let uri = normalize_path(split.raw_path, merge_slashes)?;
    Ok(NormalizedUri {
        uri,
        args: split.raw_query.unwrap_or_default().to_owned(),
        has_query: split.raw_query.is_some(),
    })
}

/// Normalizes only the path portion of a request target into `$uri`.
pub fn normalize_path(raw_path: &str, merge_slashes: bool) -> Result<String, UriNormalizeError> {
    if raw_path.is_empty() {
        return Err(UriNormalizeError::InvalidStart);
    }
    if raw_path == "*" {
        return Ok("*".to_owned());
    }
    if !raw_path.starts_with('/') {
        return Err(UriNormalizeError::InvalidStart);
    }

    // Fast path: check if there are no NULs, no `%`, no `//` (if merge_slashes), and no `/..` or `/.`.
    if is_already_clean(raw_path, merge_slashes) {
        return Ok(raw_path.to_owned());
    }

    // Step 1 & 2: Percent-decode all `%XX` into bytes, rejecting NULs and invalid escapes.
    let decoded = percent_decode_path(raw_path.as_bytes())?;
    let decoded_str = std::str::from_utf8(&decoded).map_err(|_| UriNormalizeError::InvalidUtf8)?;

    // Step 3 & 4: Resolve dot segments and optional slash merging.
    resolve_dot_segments(decoded_str, merge_slashes)
}

/// Normalizes a post-rewrite `$uri` path without running a second percent-decode pass on
/// already-decoded captures (`NGN-AUDIT-043`).
///
/// Rejects missing leading `/`, raw NUL (`\0`) or literal `%00` sequences, and `..` traversal
/// above root, while resolving unencoded `/./` and `/../` dot-segments (and optional `//`
/// collapsing when `merge_slashes` is `true`) without decoding `%2e`, `%2f`, or `%25`.
pub fn normalize_rewritten_path(
    raw_path: &str,
    merge_slashes: bool,
) -> Result<String, UriNormalizeError> {
    if !raw_path.starts_with('/') {
        return Err(UriNormalizeError::InvalidStart);
    }
    let bytes = raw_path.as_bytes();
    if bytes.contains(&0) || bytes.windows(3).any(|w| w == b"%00") {
        return Err(UriNormalizeError::EmbeddedNul);
    }
    resolve_dot_segments(raw_path, merge_slashes)
}

/// Zero-allocation check whether `raw_path` needs any decoding, slash collapsing, or dot-segment work.
#[must_use]
pub fn is_already_clean(raw_path: &str, merge_slashes: bool) -> bool {
    let bytes = raw_path.as_bytes();
    if bytes.first() != Some(&b'/') {
        return false;
    }

    let mut prev = 0u8;
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b == 0 || b == b'%' {
            return false;
        }
        if merge_slashes && b == b'/' && prev == b'/' {
            return false;
        }
        if prev == b'/' && b == b'.' {
            // Check for `/.`, `/..`, `/./`, `/../`
            match bytes.get(i + 1) {
                None | Some(b'/') => return false,
                Some(b'.') => match bytes.get(i + 2) {
                    None | Some(b'/') => return false,
                    _ => {}
                },
                _ => {}
            }
        }
        prev = b;
        i += 1;
    }
    true
}

fn percent_decode_path(input: &[u8]) -> Result<Vec<u8>, UriNormalizeError> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0usize;
    while let Some(&b) = input.get(i) {
        if b == 0 {
            return Err(UriNormalizeError::EmbeddedNul);
        }
        if b == b'%' {
            let hi = input
                .get(i + 1)
                .copied()
                .and_then(hex_nibble)
                .ok_or(UriNormalizeError::InvalidPercentEncoding)?;
            let lo = input
                .get(i + 2)
                .copied()
                .and_then(hex_nibble)
                .ok_or(UriNormalizeError::InvalidPercentEncoding)?;
            let decoded = (hi << 4) | lo;
            if decoded == 0 {
                return Err(UriNormalizeError::EmbeddedNul);
            }
            out.push(decoded);
            i += 3;
        } else {
            out.push(b);
            i += 1;
        }
    }
    Ok(out)
}

pub(crate) const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn resolve_dot_segments(decoded: &str, merge_slashes: bool) -> Result<String, UriNormalizeError> {
    let ended_on_dot = decoded.ends_with("/.") || decoded.ends_with("/..");
    let trailing_slash = decoded.ends_with('/') || ended_on_dot;
    let mut segments: Vec<&str> = Vec::new();

    // Skip the guaranteed leading `/` so `split('/')` yields segments cleanly.
    let rest = decoded.strip_prefix('/').unwrap_or(decoded);
    for seg in rest.split('/') {
        match seg {
            "" => {
                if !merge_slashes {
                    segments.push("");
                }
            }
            "." => {
                // Current directory; no-op.
            }
            ".." => {
                // In `!merge_slashes` mode, skip over trailing empty segments from repeated
                // slashes so `..` always pops a real segment (and `//..` rejects as traversal).
                while segments.last().is_some_and(|s| s.is_empty()) {
                    segments.pop();
                }
                if segments.pop().is_none() {
                    return Err(UriNormalizeError::PathTraversal);
                }
            }
            other => {
                segments.push(other);
            }
        }
    }

    if !merge_slashes {
        if segments.is_empty() {
            return Ok("/".to_owned());
        }
        let mut out = String::with_capacity(decoded.len() + 1);
        out.push('/');
        for (idx, seg) in segments.iter().enumerate() {
            if idx > 0 {
                out.push('/');
            }
            out.push_str(seg);
        }
        if ended_on_dot && !out.ends_with('/') {
            out.push('/');
        }
        return Ok(out);
    }

    if segments.is_empty() {
        return Ok("/".to_owned());
    }

    let mut out = String::with_capacity(decoded.len());
    for seg in &segments {
        out.push('/');
        out.push_str(seg);
    }
    if trailing_slash {
        out.push('/');
    }
    Ok(out)
}

/// Appends `%XX` uppercase hex encoding of `b` into `out`.
pub(crate) fn push_percent_encoded(b: u8, out: &mut BytesMut) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.put_u8(b'%');
    let hi = usize::from(b >> 4);
    let lo = usize::from(b & 0x0F);
    out.put_u8(HEX.get(hi).copied().unwrap_or(b'0'));
    out.put_u8(HEX.get(lo).copied().unwrap_or(b'0'));
}

/// Re-encodes a normalized URI path for upstream transmission (preserving `/` and unreserved/sub-delim
/// RFC 3986 path bytes, while percent-encoding `?`, `#`, `\`, `%`, spaces, control bytes, and non-ASCII).
pub fn encode_uri_path_into(path: &str, out: &mut BytesMut) {
    encode_uri_path_bytes_into(path.as_bytes(), out);
}

/// Byte-slice variant of [`encode_uri_path_into`] for encoding dynamic variable bytes in URI paths.
pub fn encode_uri_path_bytes_into(bytes: &[u8], out: &mut BytesMut) {
    for &b in bytes {
        if is_uri_path_safe(b) {
            out.put_u8(b);
        } else {
            push_percent_encoded(b, out);
        }
    }
}

/// Sanitizes raw query string bytes (such as `$args` or static query templates) for upstream
/// HTTP transmission: preserves RFC 3986 query bytes and existing valid `%XX` escapes while
/// percent-encoding spaces, `#`, `\`, control bytes (`\r`, `\n`, `\0`), quotes, and non-ASCII.
pub fn sanitize_uri_query_bytes_into(bytes: &[u8], out: &mut BytesMut) {
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b == b'%' {
            let valid_hex = bytes.get(i + 1).copied().and_then(hex_nibble).is_some()
                && bytes.get(i + 2).copied().and_then(hex_nibble).is_some();
            if valid_hex {
                out.put_u8(b'%');
                if let Some(&h1) = bytes.get(i + 1) {
                    out.put_u8(h1);
                }
                if let Some(&h2) = bytes.get(i + 2) {
                    out.put_u8(h2);
                }
                i += 3;
                continue;
            }
            push_percent_encoded(b, out);
            i += 1;
        } else if is_uri_query_safe(b) {
            out.put_u8(b);
            i += 1;
        } else {
            push_percent_encoded(b, out);
            i += 1;
        }
    }
}

/// Percent-encodes an interpolated variable value placed inside a query parameter (e.g. `?k=$1`),
/// escaping `&`, `#`, `%`, `\`, spaces, control bytes (`\r`, `\n`, `\0`), and non-ASCII so
/// untrusted captures cannot smuggle additional query parameters or fragments.
pub fn encode_uri_query_param_bytes_into(bytes: &[u8], out: &mut BytesMut) {
    for &b in bytes {
        if is_uri_query_param_safe(b) {
            out.put_u8(b);
        } else {
            push_percent_encoded(b, out);
        }
    }
}

/// Returns `true` if `b` can appear unescaped in an HTTP request-target path sent upstream.
#[must_use]
const fn is_uri_path_safe(b: u8) -> bool {
    matches!(
        b,
        b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'.'
            | b'_'
            | b'~'
            | b'/'
            | b'!'
            | b'$'
            | b'&'
            | b'\''
            | b'('
            | b')'
            | b'*'
            | b'+'
            | b','
            | b';'
            | b'='
            | b':'
            | b'@'
    )
}

/// Returns `true` if `b` is safe in an RFC 3986 raw query string (excludes `#`, `\`, spaces, CTLs, non-ASCII).
#[must_use]
const fn is_uri_query_safe(b: u8) -> bool {
    is_uri_path_safe(b) || b == b'?'
}

/// Returns `true` if `b` is safe inside an individual interpolated query value (excludes `&`, `#`, `%`, `\`, CTLs).
#[must_use]
const fn is_uri_query_param_safe(b: u8) -> bool {
    matches!(
        b,
        b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'.'
            | b'_'
            | b'~'
            | b'/'
            | b':'
            | b'@'
            | b','
            | b';'
    )
}
