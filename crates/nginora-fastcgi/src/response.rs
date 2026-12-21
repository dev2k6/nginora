//! Incremental CGI/FastCGI response header parser (`Status:` and HTTP header framing).

use bytes::{Bytes, BytesMut};

use crate::error::FastCgiError;
use crate::protocol::ProtocolStatus;

/// Default maximum CGI response header block size (`64 KiB`).
pub const DEFAULT_MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_ACCEL_REDIRECT_DECODE_PASSES: usize = 8;

/// Parsed `X-Accel-Buffering` upstream control header (`yes` / `no`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccelBuffering {
    /// `X-Accel-Buffering: yes` (default buffered response delivery).
    Yes,
    /// `X-Accel-Buffering: no` (unbuffered immediate chunk flushing).
    No,
}

/// Parsed `X-Accel-Expires` upstream cache expiration control header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccelExpires {
    /// `X-Accel-Expires: off` (disables proxy caching of this response).
    Off,
    /// Relative cache TTL in seconds (`0` disables caching).
    Seconds(u64),
    /// Absolute Unix epoch expiration timestamp in seconds (`@<timestamp>`).
    AtEpoch(u64),
}

/// Parsed CGI response headers and upstream control directives extracted from the start of
/// `FCGI_STDOUT`.
///
/// Control headers (`Status`, `X-Accel-Redirect`, `X-Accel-Buffering`, `X-Accel-Expires`) are
/// parsed into typed fields and stripped from [`Self::headers`] so internal directives are not
/// leaked verbatim to downstream HTTP clients.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FastCgiResponseHeaders {
    /// HTTP status code (`200` by default, `302` if `Location:` is present without `Status:`, or
    /// parsed from the CGI `Status:` header).
    pub status: u16,
    /// Optional status reason phrase parsed from `Status: <code> <reason>`.
    pub reason: Option<String>,
    /// Optional internal redirect URI parsed from `X-Accel-Redirect`.
    pub x_accel_redirect: Option<String>,
    /// Optional response buffering control parsed from `X-Accel-Buffering` (`no` / `yes`).
    pub x_accel_buffering: Option<AccelBuffering>,
    /// Optional cache expiration directive parsed from `X-Accel-Expires`.
    pub x_accel_expires: Option<AccelExpires>,
    /// HTTP response headers with CGI/Nginx control headers stripped (order and multi-value
    /// headers such as `Set-Cookie` preserved).
    pub headers: Vec<(String, String)>,
}

/// Backwards-compatible alias for [`FastCgiResponseHeaders`].
pub type FastCgiResponseHead = FastCgiResponseHeaders;

/// Complete buffered FastCGI response (convenient for small responses and testing).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FastCgiResponse {
    /// Parsed HTTP status code.
    pub status: u16,
    /// Optional status reason phrase from `Status:`.
    pub reason: Option<String>,
    /// Optional internal redirect URI from `X-Accel-Redirect`.
    pub x_accel_redirect: Option<String>,
    /// Optional buffering control from `X-Accel-Buffering`.
    pub x_accel_buffering: Option<AccelBuffering>,
    /// Optional cache expiration directive from `X-Accel-Expires`.
    pub x_accel_expires: Option<AccelExpires>,
    /// Parsed HTTP response headers (`Status` and `X-Accel-*` control headers stripped).
    pub headers: Vec<(String, String)>,
    /// Response body bytes from `FCGI_STDOUT` after the header separator.
    pub body: Bytes,
    /// Diagnostic error bytes emitted by the backend on `FCGI_STDERR` (bounded).
    pub stderr: Bytes,
    /// Application exit status from `FCGI_END_REQUEST`.
    pub app_status: u32,
    /// Protocol status from `FCGI_END_REQUEST`.
    pub protocol_status: ProtocolStatus,
}

/// Result of feeding a chunk of `FCGI_STDOUT` into [`CgiHeaderParser`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeaderParseStep {
    /// Need more `FCGI_STDOUT` bytes before the header terminator (`\r\n\r\n` or `\n\n`) arrives.
    Incomplete,
    /// Headers parsed cleanly; `body_prefix` holds any trailing body bytes that arrived in the same
    /// `FCGI_STDOUT` record.
    Complete {
        /// Parsed HTTP status and headers.
        head: FastCgiResponseHead,
        /// Leading body bytes already received after the header separator.
        body_prefix: Bytes,
    },
}

/// Incremental, bounded-memory CGI header parser handling chunk boundaries split mid-line or
/// mid-terminator (`\r\n\r\n` / `\n\n`).
#[derive(Debug)]
pub struct CgiHeaderParser {
    buf: BytesMut,
    max_header_bytes: usize,
}

impl CgiHeaderParser {
    /// Creates a new incremental parser with the specified maximum header buffer limit.
    #[must_use]
    pub fn new(max_header_bytes: usize) -> Self {
        Self {
            buf: BytesMut::with_capacity(512),
            max_header_bytes,
        }
    }

    /// Feeds the next chunk of `FCGI_STDOUT` bytes into the parser.
    pub fn feed(&mut self, chunk: &[u8]) -> Result<HeaderParseStep, FastCgiError> {
        if !chunk.is_empty() {
            let new_len = self.buf.len().saturating_add(chunk.len());
            // Check if a separator already lies within the bounded prefix even if this chunk
            // carries trailing body bytes exceeding `max_header_bytes`.
            self.buf.extend_from_slice(chunk);

            if let Some((header_end, body_start)) = find_header_terminator(&self.buf) {
                if header_end > self.max_header_bytes {
                    return Err(FastCgiError::HeaderParse(format!(
                        "FastCGI response headers exceed limit of {} bytes",
                        self.max_header_bytes
                    )));
                }
                let raw_headers = self
                    .buf
                    .get(..header_end)
                    .ok_or_else(|| FastCgiError::HeaderParse("invalid header slice".to_owned()))?;
                let head = parse_cgi_headers(raw_headers)?;
                let body_prefix = self
                    .buf
                    .get(body_start..)
                    .map(Bytes::copy_from_slice)
                    .unwrap_or_default();
                self.buf.clear();
                return Ok(HeaderParseStep::Complete { head, body_prefix });
            }

            if new_len > self.max_header_bytes {
                return Err(FastCgiError::HeaderParse(format!(
                    "FastCGI response headers exceed limit of {} bytes without terminator",
                    self.max_header_bytes
                )));
            }
        }
        Ok(HeaderParseStep::Incomplete)
    }

    /// Called when `FCGI_STDOUT` reaches EOF before a header terminator was seen.
    pub fn finish_eof(&self) -> Result<FastCgiResponseHead, FastCgiError> {
        if self.buf.is_empty() {
            return Err(FastCgiError::HeaderParse(
                "FastCGI backend closed STDOUT without sending HTTP headers".to_owned(),
            ));
        }
        Err(FastCgiError::HeaderParse(
            "FastCGI STDOUT ended before header terminator (missing CRLFCRLF/LFLF)".to_owned(),
        ))
    }
}

/// Finds the earliest CGI header terminator (`\r\n\r\n` or `\n\n`) in `buf`.
///
/// Returns `(header_bytes_end, body_bytes_start)`.
fn find_header_terminator(buf: &[u8]) -> Option<(usize, usize)> {
    // Handle an empty header block starting immediately with CRLF or LF.
    if buf.starts_with(b"\r\n") {
        return Some((0, 2));
    }
    if buf.starts_with(b"\n") {
        return Some((0, 1));
    }

    let mut i = 0usize;
    while i < buf.len() {
        let Some(&b) = buf.get(i) else {
            break;
        };
        if b == b'\r' {
            if buf.get(i..i + 4) == Some(b"\r\n\r\n".as_slice()) {
                return Some((i, i + 4));
            }
        } else if b == b'\n' && buf.get(i..i + 2) == Some(b"\n\n".as_slice()) {
            return Some((i, i + 2));
        }
        i += 1;
    }
    None
}

/// Parses a raw CGI header block (without the trailing blank line) into a [`FastCgiResponseHead`].
///
/// Enforces RFC 9110 / RFC 9112 response header integrity (`NGN-SEC-022`):
/// - Rejects bare `\r`, `\n`, `\0`, and ASCII control characters (`0x00..=0x08`, `0x0a..=0x1f`,
///   `0x7f`) in header names, header values, and `Status:` reasons.
/// - Rejects whitespace before `:` (no `.trim()` on header names).
/// - Rejects duplicate `Status:` headers and conflicting/malformed `Content-Length` headers.
/// - Strips hop-by-hop framing headers (`Transfer-Encoding`, `Connection`, `Keep-Alive`,
///   `Upgrade`, `TE`, `Trailer`, `Proxy-Connection`, plus any header nominated by `Connection:`).
pub fn parse_cgi_headers(raw: &[u8]) -> Result<FastCgiResponseHead, FastCgiError> {
    if raw.contains(&0) {
        return Err(FastCgiError::HeaderParse(
            "NUL byte detected in FastCGI response headers".to_owned(),
        ));
    }

    let text = std::str::from_utf8(raw).map_err(|_| {
        FastCgiError::HeaderParse("non-UTF-8 bytes in FastCGI response headers".to_owned())
    })?;

    let mut explicit_status: Option<(u16, Option<String>)> = None;
    let mut x_accel_redirect: Option<String> = None;
    let mut x_accel_buffering: Option<AccelBuffering> = None;
    let mut x_accel_expires: Option<AccelExpires> = None;
    let mut seen_content_length: Option<u64> = None;
    let mut has_location = false;
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut connection_tokens: Vec<String> = Vec::new();

    for raw_line in text.split('\n') {
        // Strip at most a single line-ending `\r`; any remaining `\r` is rejected below.
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            continue;
        }
        if !is_valid_header_line_chars(line) {
            return Err(FastCgiError::HeaderParse(
                "control character or bare CR detected in FastCGI response header".to_owned(),
            ));
        }

        let Some((raw_name, raw_value)) = line.split_once(':') else {
            return Err(FastCgiError::HeaderParse(format!(
                "malformed CGI header line (missing ':'): {line}"
            )));
        };

        // RFC 9112 §5.1: reject any whitespace before `:` (do NOT trim `raw_name`).
        if raw_name.is_empty() || !is_valid_header_name(raw_name) {
            return Err(FastCgiError::HeaderParse(format!(
                "invalid CGI header name: '{raw_name}'"
            )));
        }

        // Trim only horizontal OWS (`SP` / `HTAB`), never control characters.
        let value = raw_value.trim_matches([' ', '\t']);

        if raw_name.eq_ignore_ascii_case("status") {
            if explicit_status.is_some() {
                return Err(FastCgiError::HeaderParse(
                    "duplicate CGI Status header from FastCGI backend".to_owned(),
                ));
            }
            let (code, reason) = parse_status_value(value)?;
            explicit_status = Some((code, reason));
            // CGI `Status:` is a pseudo-header and MUST NOT be forwarded verbatim to HTTP clients.
            continue;
        }

        if raw_name.eq_ignore_ascii_case("x-accel-redirect") {
            if x_accel_redirect.is_some() {
                return Err(FastCgiError::HeaderParse(
                    "duplicate X-Accel-Redirect header from FastCGI backend".to_owned(),
                ));
            }
            validate_x_accel_redirect(value)?;
            x_accel_redirect = Some(value.to_owned());
            continue;
        }

        if raw_name.eq_ignore_ascii_case("x-accel-buffering") {
            if let Some(parsed) = parse_accel_buffering(value) {
                x_accel_buffering = Some(parsed);
            }
            continue;
        }

        if raw_name.eq_ignore_ascii_case("x-accel-expires") {
            if let Some(parsed) = parse_accel_expires(value) {
                x_accel_expires = Some(parsed);
            }
            continue;
        }

        if raw_name.eq_ignore_ascii_case("connection") {
            for token in value.split(',') {
                let tok = token.trim_matches([' ', '\t']);
                if !tok.is_empty()
                    && !tok.eq_ignore_ascii_case("close")
                    && !tok.eq_ignore_ascii_case("keep-alive")
                {
                    connection_tokens.push(tok.to_owned());
                }
            }
            continue;
        }

        if is_hop_by_hop_header(raw_name) {
            continue;
        }

        if raw_name.eq_ignore_ascii_case("content-length") {
            let parsed_len = parse_strict_content_length(value)?;
            if let Some(prev) = seen_content_length {
                if prev != parsed_len {
                    return Err(FastCgiError::HeaderParse(format!(
                        "conflicting Content-Length headers from FastCGI backend ({prev} vs {parsed_len})"
                    )));
                }
                // Deduplicate identical Content-Length headers.
                continue;
            }
            seen_content_length = Some(parsed_len);
        }

        if raw_name.eq_ignore_ascii_case("location") && !value.is_empty() {
            has_location = true;
        }

        headers.push((raw_name.to_owned(), value.to_owned()));
    }

    // Strip any additional headers nominated in `Connection: <header-name>`.
    if !connection_tokens.is_empty() {
        headers.retain(|(name, _)| {
            !connection_tokens
                .iter()
                .any(|tok| name.eq_ignore_ascii_case(tok))
        });
    }

    let (status, reason) = match explicit_status {
        Some((code, reason)) => (code, reason),
        None if has_location => (302, Some("Found".to_owned())),
        None => (200, None),
    };

    Ok(FastCgiResponseHeaders {
        status,
        reason,
        x_accel_redirect,
        x_accel_buffering,
        x_accel_expires,
        headers,
    })
}

/// Parses an `X-Accel-Buffering` value (`no` or `yes`, ASCII case-insensitive).
fn parse_accel_buffering(value: &str) -> Option<AccelBuffering> {
    if value.eq_ignore_ascii_case("no") {
        Some(AccelBuffering::No)
    } else if value.eq_ignore_ascii_case("yes") {
        Some(AccelBuffering::Yes)
    } else {
        None
    }
}

/// Parses an `X-Accel-Expires` value (`off`, `@<epoch_seconds>`, or `<ttl_seconds>`).
fn parse_accel_expires(value: &str) -> Option<AccelExpires> {
    if value.is_empty() {
        return None;
    }
    if value.eq_ignore_ascii_case("off") {
        return Some(AccelExpires::Off);
    }
    if let Some(epoch_str) = value.strip_prefix('@') {
        if epoch_str.is_empty() || !epoch_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        return epoch_str.parse::<u64>().ok().map(AccelExpires::AtEpoch);
    }
    if !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse::<u64>().ok().map(AccelExpires::Seconds)
}

/// Parses a strict RFC 9110 `Content-Length` integer (ASCII digits only).
fn parse_strict_content_length(value: &str) -> Result<u64, FastCgiError> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(FastCgiError::HeaderParse(format!(
            "invalid Content-Length header from FastCGI backend: '{value}'"
        )));
    }
    value.parse::<u64>().map_err(|_| {
        FastCgiError::HeaderParse(format!(
            "Content-Length overflow from FastCGI backend: '{value}'"
        ))
    })
}

/// Returns `true` if every byte in `line` is allowed inside an HTTP header field line
/// (rejecting `\r`, `\n`, `\0`, C0 control chars except `HTAB`, and `DEL` `0x7f`).
fn is_valid_header_line_chars(line: &str) -> bool {
    line.bytes().all(|b| (b >= 0x20 && b != 0x7f) || b == b'\t')
}

/// Returns `true` for RFC 9110 hop-by-hop framing headers that MUST NOT be forwarded from a
/// FastCGI responder to downstream HTTP clients.
fn is_hop_by_hop_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("keep-alive")
        || name.eq_ignore_ascii_case("upgrade")
        || name.eq_ignore_ascii_case("te")
        || name.eq_ignore_ascii_case("trailer")
        || name.eq_ignore_ascii_case("proxy-connection")
}

fn validate_x_accel_redirect(value: &str) -> Result<(), FastCgiError> {
    if value.is_empty() {
        return Err(FastCgiError::HeaderParse(
            "empty X-Accel-Redirect header from FastCGI backend".to_owned(),
        ));
    }
    if value
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || b == b'\\' || b == b'#')
    {
        return Err(FastCgiError::HeaderParse(
            "X-Accel-Redirect header contains disallowed control, whitespace, '\\', or '#' character"
                .to_owned(),
        ));
    }

    if let Some(named) = value.strip_prefix('@') {
        if named.is_empty() || named.contains('/') || named.contains('?') {
            return Err(FastCgiError::HeaderParse(
                "invalid named location target in X-Accel-Redirect header".to_owned(),
            ));
        }
        return Ok(());
    }

    if !value.starts_with('/') || value.starts_with("//") || value.starts_with("/\\") {
        return Err(FastCgiError::HeaderParse(
            "X-Accel-Redirect target must be an internal path starting with single '/' or '@location'"
                .to_owned(),
        ));
    }

    let path_part = value.split('?').next().unwrap_or(value);
    if path_part.split(['/', '\\']).any(|seg| seg == "..") {
        return Err(FastCgiError::HeaderParse(
            "X-Accel-Redirect path contains disallowed '..' traversal segment".to_owned(),
        ));
    }

    // Decode repeatedly because URI normalization may see nested escapes (for example `%252e`).
    let mut decoded = path_part.as_bytes().to_vec();
    let mut decode_passes = 0_usize;
    loop {
        let decoded_str = std::str::from_utf8(&decoded).map_err(|_| {
            FastCgiError::HeaderParse("X-Accel-Redirect path is not valid UTF-8".to_owned())
        })?;
        if decoded_str.starts_with("//")
            || decoded_str
                .split(['/', '\\'])
                .any(|segment| segment == "..")
        {
            return Err(FastCgiError::HeaderParse(
                "X-Accel-Redirect decoded path contains disallowed traversal or scheme-relative prefix"
                    .to_owned(),
            ));
        }
        if !decoded.contains(&b'%') {
            break;
        }
        if decode_passes >= MAX_ACCEL_REDIRECT_DECODE_PASSES {
            return Err(FastCgiError::HeaderParse(
                "X-Accel-Redirect has excessive nested percent encoding".to_owned(),
            ));
        }
        decode_passes = decode_passes.saturating_add(1);

        let mut next = Vec::with_capacity(decoded.len());
        let mut i = 0_usize;
        let mut did_decode = false;
        while let Some(&byte) = decoded.get(i) {
            if byte == b'%' {
                let (Some(&h1), Some(&h2)) = (decoded.get(i + 1), decoded.get(i + 2)) else {
                    return Err(FastCgiError::HeaderParse(
                        "malformed percent escape in X-Accel-Redirect path".to_owned(),
                    ));
                };
                let (Some(n1), Some(n2)) = (hex_nibble(h1), hex_nibble(h2)) else {
                    return Err(FastCgiError::HeaderParse(
                        "malformed percent escape in X-Accel-Redirect path".to_owned(),
                    ));
                };
                let value = (n1 << 4) | n2;
                if value == 0 || value == b'\\' {
                    return Err(FastCgiError::HeaderParse(
                        "X-Accel-Redirect path contains disallowed encoded NUL or backslash"
                            .to_owned(),
                    ));
                }
                next.push(value);
                i += 3;
                did_decode = true;
            } else {
                next.push(byte);
                i += 1;
            }
        }
        if !did_decode {
            break;
        }
        decoded = next;
    }

    Ok(())
}

#[inline]
const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parses a CGI `Status:` header value such as `"404 Not Found"` or `"201"`.
fn parse_status_value(value: &str) -> Result<(u16, Option<String>), FastCgiError> {
    if !is_valid_header_line_chars(value) {
        return Err(FastCgiError::HeaderParse(
            "control character in CGI Status header".to_owned(),
        ));
    }
    let trimmed = value.trim_matches([' ', '\t']);
    let (code_str, reason) = match trimmed.split_once([' ', '\t']) {
        Some((code, rest)) => {
            let rest_trimmed = rest.trim_matches([' ', '\t']);
            let reason = if rest_trimmed.is_empty() {
                None
            } else {
                Some(rest_trimmed.to_owned())
            };
            (code, reason)
        }
        None => (trimmed, None),
    };

    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(FastCgiError::HeaderParse(format!(
            "invalid CGI Status code: '{value}'"
        )));
    }
    let code = code_str.parse::<u16>().map_err(|_| {
        FastCgiError::HeaderParse(format!("non-numeric CGI Status code: '{value}'"))
    })?;
    if !(100..=599).contains(&code) {
        return Err(FastCgiError::HeaderParse(format!(
            "out-of-range CGI Status code: {code}"
        )));
    }

    Ok((code, reason))
}

/// Checks RFC 9110 `tchar` validity for HTTP header field names.
fn is_valid_header_name(name: &str) -> bool {
    name.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            )
    })
}
