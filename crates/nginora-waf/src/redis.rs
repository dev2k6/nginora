//! Pure-Rust `#![forbid(unsafe_code)]` async Redis RESP2 distributed rate-limit client.
//!
//! Implements [`DistributedRateLimitClient`] over [`tokio::net::TcpStream`] with:
//! - `redis://[:password@]host:port[/db]` and ACL `redis://username:password@host:port[/db]` URL parsing
//! - Automatic `AUTH` (legacy password and ACL `username password`) and `SELECT <db>` handshakes
//! - Bounded connect and command timeouts with cancel-safe connection eviction on error/timeout
//! - Atomic GCRA execution via `EVALSHA` of [`REDIS_GCRA_LUA_SCRIPT`] with automatic `NOSCRIPT`
//!   fallback to `EVAL`

use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use nginora_config::{RateLimitBackendConfig, SecretString};
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use openssl::x509::X509;
use openssl::x509::store::X509StoreBuilder;
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf,
};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, Semaphore};

use crate::WafError;
use crate::rate_limit::{
    BoxRateLimitFuture, DistributedRateLimitClient, GcraDecision, REDIS_GCRA_LUA_SCRIPT,
};

/// Default Redis port when omitted from a `redis://` URL.
const DEFAULT_REDIS_PORT: u16 = 6379;

/// Maximum total bytes parsed across any single RESP2 reply (`64 KiB`).
const MAX_RESP_TOTAL_BYTES: usize = 64 * 1024;

/// Maximum RESP2 bulk string length (`64 KiB`) accepted from a Redis server.
const MAX_RESP_BULK_BYTES: usize = 64 * 1024;

/// Maximum incremental read chunk when draining a RESP2 bulk string (`4 KiB`).
const MAX_BULK_READ_CHUNK: usize = 4 * 1024;

/// Maximum RESP2 array length accepted from a Redis server.
const MAX_RESP_ARRAY_LEN: usize = 64;

/// Maximum RESP2 nested array depth accepted from a Redis server.
const MAX_RESP_DEPTH: usize = 4;

/// Maximum RESP2 status/error/integer line length (`16 KiB`).
const MAX_RESP_LINE_BYTES: usize = 16 * 1024;

/// Maximum concurrent in-flight Redis connections in the non-blocking pool.
const DEFAULT_MAX_POOL_CONNECTIONS: usize = 32;

/// Maximum idle Redis connections retained in the pool.
const DEFAULT_MAX_IDLE_CONNECTIONS: usize = 16;

/// Default TCP/TLS connect timeout floor (`50ms`).
const MIN_CONNECT_TIMEOUT: Duration = Duration::from_millis(50);

/// Parsed Redis connection endpoint (`redis[s]://[user:password@]host[:port][/db]`).
#[derive(Clone, PartialEq, Eq)]
pub struct RedisEndpoint {
    /// Target hostname or IP literal (without brackets for IPv6).
    pub host: String,
    /// Target TCP port (defaults to `6379`).
    pub port: u16,
    /// Optional Redis 6+ ACL username.
    pub username: Option<String>,
    /// Optional Redis password (redacted in [`fmt::Debug`]).
    pub password: Option<SecretString>,
    /// Logical database index (`SELECT <db>`, defaults to `0`).
    pub db: u32,
    /// Whether TLS (`rediss://`) is required.
    pub tls: bool,
}

impl fmt::Debug for RedisEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedisEndpoint")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("db", &self.db)
            .field("tls", &self.tls)
            .finish()
    }
}

impl RedisEndpoint {
    /// Parses a `redis[s]://[:password@]host[:port][/db]` or
    /// `redis[s]://username:password@host[:port][/db]` URL.
    pub fn parse(raw_url: &str) -> Result<Self, WafError> {
        let trimmed = raw_url.trim();
        let (tls, rest) = if let Some(after_scheme) = trimmed.strip_prefix("redis://") {
            (false, after_scheme)
        } else if let Some(after_scheme) = trimmed.strip_prefix("rediss://") {
            (true, after_scheme)
        } else {
            return Err(WafError::Compilation(
                "invalid Redis URL: expected 'redis://' or 'rediss://' scheme".to_owned(),
            ));
        };

        // Strip optional query string (e.g. `?timeout=...`) while separating authority and path.
        let before_query = rest.split('?').next().unwrap_or(rest);
        let (authority, path_part) = match before_query.find('/') {
            Some(idx) => {
                let auth = before_query.get(..idx).unwrap_or("");
                let path = before_query.get(idx + 1..).unwrap_or("");
                (auth, path)
            }
            None => (before_query, ""),
        };

        let db = if path_part.is_empty() {
            0
        } else {
            let db_str = path_part.split('/').next().unwrap_or("");
            if db_str.is_empty() {
                0
            } else {
                db_str.parse::<u32>().map_err(|_| {
                    WafError::Compilation(format!("invalid Redis database index '/{db_str}'"))
                })?
            }
        };

        // Split optional `userinfo@host_port` using `rsplit_once('@')` so `@` inside passwords
        // or URL-encoded credentials does not misparse the host.
        let (userinfo_opt, host_port) = match authority.rsplit_once('@') {
            Some((u, hp)) => (Some(u), hp),
            None => (None, authority),
        };

        let (username, password) = match userinfo_opt {
            None => (None, None),
            Some(userinfo) => {
                if let Some((raw_user, raw_pass)) = userinfo.split_once(':') {
                    let user_dec = percent_decode_str(raw_user);
                    let pass_dec = percent_decode_str(raw_pass);
                    let user_opt = (!user_dec.is_empty()).then_some(user_dec);
                    let pass_opt = (!pass_dec.is_empty()).then(|| SecretString::new(pass_dec));
                    (user_opt, pass_opt)
                } else {
                    let pass_dec = percent_decode_str(userinfo);
                    let pass_opt = (!pass_dec.is_empty()).then(|| SecretString::new(pass_dec));
                    (None, pass_opt)
                }
            }
        };

        let (host, port) = parse_host_port(host_port)?;

        Ok(Self {
            host,
            port,
            username,
            password,
            db,
            tls,
        })
    }
}

fn parse_host_port(host_port: &str) -> Result<(String, u16), WafError> {
    if host_port.is_empty() {
        return Err(WafError::Compilation(
            "invalid Redis URL: missing host".to_owned(),
        ));
    }

    if let Some(after_open) = host_port.strip_prefix('[') {
        let Some((ipv6_host, after_close)) = after_open.split_once(']') else {
            return Err(WafError::Compilation(
                "invalid Redis URL: unclosed IPv6 host bracket".to_owned(),
            ));
        };
        if ipv6_host.is_empty() {
            return Err(WafError::Compilation(
                "invalid Redis URL: empty IPv6 host".to_owned(),
            ));
        }
        let port = if after_close.is_empty() {
            DEFAULT_REDIS_PORT
        } else if let Some(port_str) = after_close.strip_prefix(':') {
            parse_port(port_str)?
        } else {
            return Err(WafError::Compilation(format!(
                "invalid Redis URL host/port '{host_port}'"
            )));
        };
        return Ok((ipv6_host.to_owned(), port));
    }

    if let Some((host, port_str)) = host_port.rsplit_once(':') {
        if host.contains(':') {
            return Err(WafError::Compilation(
                "invalid Redis URL: IPv6 literal must be wrapped in [...]".to_owned(),
            ));
        }
        if host.is_empty() {
            return Err(WafError::Compilation(
                "invalid Redis URL: empty host".to_owned(),
            ));
        }
        let port = if port_str.is_empty() {
            DEFAULT_REDIS_PORT
        } else {
            parse_port(port_str)?
        };
        return Ok((host.to_owned(), port));
    }

    Ok((host_port.to_owned(), DEFAULT_REDIS_PORT))
}

fn parse_port(port_str: &str) -> Result<u16, WafError> {
    let port = port_str
        .parse::<u16>()
        .map_err(|_| WafError::Compilation(format!("invalid Redis port '{port_str}'")))?;
    if port == 0 {
        return Err(WafError::Compilation(
            "invalid Redis port '0': must be 1..=65535".to_owned(),
        ));
    }
    Ok(port)
}

fn percent_decode_str(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0_usize;
    while i < bytes.len() {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if b == b'%'
            && let (Some(&h1), Some(&h2)) = (
                bytes.get(i.saturating_add(1)),
                bytes.get(i.saturating_add(2)),
            )
            && let (Some(n1), Some(n2)) = (hex_nibble(h1), hex_nibble(h2))
        {
            out.push((n1 << 4) | n2);
            i = i.saturating_add(3);
            continue;
        }
        out.push(b);
        i = i.saturating_add(1);
    }
    String::from_utf8_lossy(&out).into_owned()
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

// ============================================================================
// Pure-Rust RFC 3174 SHA-1 (for Redis EVALSHA script digest)
// ============================================================================

/// Computes the lowercase hex SHA-1 digest of `input` in pure safe Rust (RFC 3174),
/// matching Redis's `SCRIPT LOAD` / `EVALSHA` hash computation.
#[must_use]
pub fn sha1_hex(input: &[u8]) -> String {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (input.len() as u64).saturating_mul(8);
    let mut padded = Vec::with_capacity(input.len().saturating_add(72));
    padded.extend_from_slice(input);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut offset = 0_usize;
    while offset < padded.len() {
        let Some(block) = padded.get(offset..offset.saturating_add(64)) else {
            break;
        };
        let mut w = [0_u32; 80];
        let mut i = 0_usize;
        while i < 16 {
            let base = i.saturating_mul(4);
            let b0 = u32::from(block.get(base).copied().unwrap_or(0));
            let b1 = u32::from(block.get(base + 1).copied().unwrap_or(0));
            let b2 = u32::from(block.get(base + 2).copied().unwrap_or(0));
            let b3 = u32::from(block.get(base + 3).copied().unwrap_or(0));
            if let Some(slot) = w.get_mut(i) {
                *slot = (b0 << 24) | (b1 << 16) | (b2 << 8) | b3;
            }
            i = i.saturating_add(1);
        }

        let mut j = 16_usize;
        while j < 80 {
            let w3 = w.get(j - 3).copied().unwrap_or(0);
            let w8 = w.get(j - 8).copied().unwrap_or(0);
            let w14 = w.get(j - 14).copied().unwrap_or(0);
            let w16 = w.get(j - 16).copied().unwrap_or(0);
            let val = (w3 ^ w8 ^ w14 ^ w16).rotate_left(1);
            if let Some(slot) = w.get_mut(j) {
                *slot = val;
            }
            j = j.saturating_add(1);
        }

        let mut a = h0;
        let mut b = h1;
        let mut c = h2;
        let mut d = h3;
        let mut e = h4;

        let mut t = 0_usize;
        while t < 80 {
            let (f, k) = match t {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999_u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1_u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC_u32),
                _ => (b ^ c ^ d, 0xCA62_C1D6_u32),
            };
            let wt = w.get(t).copied().unwrap_or(0);
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wt);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
            t = t.saturating_add(1);
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);

        offset = offset.saturating_add(64);
    }

    let mut digest = [0_u8; 20];
    for (idx, word) in [h0, h1, h2, h3, h4].into_iter().enumerate() {
        let start = idx.saturating_mul(4);
        if let Some(slice) = digest.get_mut(start..start.saturating_add(4)) {
            slice.copy_from_slice(&word.to_be_bytes());
        }
    }
    hex::encode(digest)
}

// ============================================================================
// RESP2 Wire Codec
// ============================================================================

/// Decoded RESP2 protocol value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RespValue {
    /// `+OK\r\n`
    SimpleString(String),
    /// `-ERR ...\r\n` or `-NOSCRIPT ...\r\n`
    Error(String),
    /// `:123\r\n`
    Integer(i64),
    /// `$len\r\n<bytes>\r\n`
    BulkString(Vec<u8>),
    /// `*len\r\n<elements...>`
    Array(Vec<RespValue>),
    /// `$-1\r\n` or `*-1\r\n`
    Null,
}

/// Encodes a Redis command as a RESP2 array of bulk strings.
#[must_use]
pub fn encode_resp_command(args: &[&[u8]]) -> Vec<u8> {
    let mut total_hint = 16_usize;
    for arg in args {
        total_hint = total_hint.saturating_add(arg.len()).saturating_add(16);
    }
    let mut out = Vec::with_capacity(total_hint);
    out.extend_from_slice(format!("*{}\r\n", args.len()).as_bytes());
    for arg in args {
        out.extend_from_slice(format!("${}\r\n", arg.len()).as_bytes());
        out.extend_from_slice(arg);
        out.extend_from_slice(b"\r\n");
    }
    out
}

async fn read_crlf_line<S>(
    reader: &mut BufReader<S>,
    remaining_budget: &mut usize,
) -> Result<String, WafError>
where
    S: AsyncRead + Unpin,
{
    let mut buf = Vec::with_capacity(64);
    loop {
        let available = reader
            .fill_buf()
            .await
            .map_err(|e| WafError::Compilation(format!("Redis read error: {e}")))?;
        if available.is_empty() {
            return Err(WafError::Compilation(
                "Redis connection closed unexpectedly".to_owned(),
            ));
        }

        if let Some(lf_pos) = available.iter().position(|&b| b == b'\n') {
            let take = lf_pos.saturating_add(1);
            if buf.len().saturating_add(take) > MAX_RESP_LINE_BYTES {
                return Err(WafError::Compilation(
                    "RESP2 line exceeds maximum size".to_owned(),
                ));
            }
            if take > *remaining_budget {
                return Err(WafError::Compilation(
                    "RESP2 reply exceeds maximum total response budget".to_owned(),
                ));
            }
            *remaining_budget = remaining_budget.saturating_sub(take);
            if let Some(chunk) = available.get(..take) {
                buf.extend_from_slice(chunk);
            }
            reader.consume(take);
            break;
        }

        let avail_len = available.len();
        if buf.len().saturating_add(avail_len) > MAX_RESP_LINE_BYTES {
            return Err(WafError::Compilation(
                "RESP2 line exceeds maximum size".to_owned(),
            ));
        }
        if avail_len > *remaining_budget {
            return Err(WafError::Compilation(
                "RESP2 reply exceeds maximum total response budget".to_owned(),
            ));
        }
        *remaining_budget = remaining_budget.saturating_sub(avail_len);
        buf.extend_from_slice(available);
        reader.consume(avail_len);
    }

    if !buf.ends_with(b"\r\n") {
        return Err(WafError::Compilation(
            "invalid RESP2 line ending (missing CRLF)".to_owned(),
        ));
    }
    let trimmed_len = buf.len().saturating_sub(2);
    let line_bytes = buf.get(..trimmed_len).unwrap_or(&[]);
    Ok(String::from_utf8_lossy(line_bytes).into_owned())
}

fn read_resp_value_boxed<'a, S>(
    reader: &'a mut BufReader<S>,
    depth: usize,
    remaining_budget: &'a mut usize,
) -> Pin<Box<dyn std::future::Future<Output = Result<RespValue, WafError>> + Send + 'a>>
where
    S: AsyncRead + Unpin + Send,
{
    Box::pin(async move {
        if depth > MAX_RESP_DEPTH {
            return Err(WafError::Compilation(
                "RESP2 array nesting exceeds maximum depth".to_owned(),
            ));
        }

        let line = read_crlf_line(reader, remaining_budget).await?;
        let mut chars = line.chars();
        let Some(prefix) = chars.next() else {
            return Err(WafError::Compilation("empty RESP2 frame".to_owned()));
        };
        let payload = line.get(prefix.len_utf8()..).unwrap_or("");

        match prefix {
            '+' => Ok(RespValue::SimpleString(payload.to_owned())),
            '-' => Ok(RespValue::Error(payload.to_owned())),
            ':' => {
                let n = payload.parse::<i64>().map_err(|_| {
                    WafError::Compilation(format!("invalid RESP2 integer '{payload}'"))
                })?;
                Ok(RespValue::Integer(n))
            }
            '$' => {
                let len = payload.parse::<i64>().map_err(|_| {
                    WafError::Compilation(format!("invalid RESP2 bulk length '{payload}'"))
                })?;
                if len < 0 {
                    return Ok(RespValue::Null);
                }
                let ulen = usize::try_from(len).map_err(|_| {
                    WafError::Compilation("RESP2 bulk length out of range".to_owned())
                })?;
                if ulen > MAX_RESP_BULK_BYTES {
                    return Err(WafError::Compilation(
                        "RESP2 bulk string exceeds maximum size".to_owned(),
                    ));
                }
                let wire_bytes = ulen.saturating_add(2);
                if wire_bytes > *remaining_budget {
                    return Err(WafError::Compilation(
                        "RESP2 bulk string exceeds maximum total response budget".to_owned(),
                    ));
                }
                *remaining_budget = remaining_budget.saturating_sub(wire_bytes);

                let mut data = Vec::with_capacity(ulen.min(MAX_BULK_READ_CHUNK));
                let mut chunk = [0_u8; MAX_BULK_READ_CHUNK];
                while data.len() < ulen {
                    let to_read = ulen.saturating_sub(data.len()).min(MAX_BULK_READ_CHUNK);
                    let Some(slice) = chunk.get_mut(..to_read) else {
                        break;
                    };
                    reader.read_exact(slice).await.map_err(|e| {
                        WafError::Compilation(format!("Redis bulk read error: {e}"))
                    })?;
                    data.extend_from_slice(slice);
                }
                let mut crlf = [0_u8; 2];
                reader
                    .read_exact(&mut crlf)
                    .await
                    .map_err(|e| WafError::Compilation(format!("Redis CRLF read error: {e}")))?;
                if crlf != *b"\r\n" {
                    return Err(WafError::Compilation(
                        "invalid RESP2 bulk string terminator".to_owned(),
                    ));
                }
                Ok(RespValue::BulkString(data))
            }
            '*' => {
                let len = payload.parse::<i64>().map_err(|_| {
                    WafError::Compilation(format!("invalid RESP2 array length '{payload}'"))
                })?;
                if len < 0 {
                    return Ok(RespValue::Null);
                }
                let ulen = usize::try_from(len).map_err(|_| {
                    WafError::Compilation("RESP2 array length out of range".to_owned())
                })?;
                if ulen > MAX_RESP_ARRAY_LEN {
                    return Err(WafError::Compilation(
                        "RESP2 array exceeds maximum element count".to_owned(),
                    ));
                }
                let mut items = Vec::with_capacity(ulen);
                let mut idx = 0_usize;
                while idx < ulen {
                    let elem =
                        read_resp_value_boxed(reader, depth.saturating_add(1), remaining_budget)
                            .await?;
                    items.push(elem);
                    idx = idx.saturating_add(1);
                }
                Ok(RespValue::Array(items))
            }
            other => Err(WafError::Compilation(format!(
                "unsupported RESP2 prefix byte '{other}'"
            ))),
        }
    })
}

// ============================================================================
// Async Pooled/Reconnect-Safe RESP2 Redis Rate-Limit Client
// ============================================================================

enum RedisIo {
    Plain(TcpStream),
    Tls(Box<tokio_openssl::SslStream<TcpStream>>),
}

impl AsyncRead for RedisIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for RedisIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

struct RespConnection {
    reader: BufReader<RedisIo>,
}

impl RespConnection {
    async fn send_command(&mut self, args: &[&[u8]]) -> Result<RespValue, WafError> {
        let encoded = encode_resp_command(args);
        self.reader
            .get_mut()
            .write_all(&encoded)
            .await
            .map_err(|e| WafError::Compilation(format!("Redis write error: {e}")))?;
        self.reader
            .get_mut()
            .flush()
            .await
            .map_err(|e| WafError::Compilation(format!("Redis flush error: {e}")))?;
        let mut budget = MAX_RESP_TOTAL_BYTES;
        read_resp_value_boxed(&mut self.reader, 0, &mut budget).await
    }
}

fn build_default_tls_connector() -> Result<SslConnector, WafError> {
    let mut builder = SslConnector::builder(SslMethod::tls_client())
        .map_err(|e| WafError::Compilation(format!("failed to create Redis TLS connector: {e}")))?;
    builder.set_default_verify_paths().map_err(|e| {
        WafError::Compilation(format!(
            "failed to load system CA bundle for Redis TLS: {e}"
        ))
    })?;
    builder.set_verify(SslVerifyMode::PEER);
    Ok(builder.build())
}

/// Pure-Rust async Redis RESP2 client implementing [`DistributedRateLimitClient`] for distributed
/// atomic GCRA rate limiting (`rate_limit_backend`).
pub struct RedisRateLimitClient {
    endpoint: RedisEndpoint,
    connect_timeout: Duration,
    command_timeout: Duration,
    script_sha1: String,
    tls_connector: Option<SslConnector>,
    pool: Mutex<VecDeque<RespConnection>>,
    permits: Arc<Semaphore>,
    max_idle: usize,
}

impl fmt::Debug for RedisRateLimitClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedisRateLimitClient")
            .field("endpoint", &self.endpoint)
            .field("connect_timeout", &self.connect_timeout)
            .field("command_timeout", &self.command_timeout)
            .field("script_sha1", &self.script_sha1)
            .finish()
    }
}

impl RedisRateLimitClient {
    /// Creates a new [`RedisRateLimitClient`] targeting `url` with `command_timeout`.
    ///
    /// Connections are pooled non-blockingly and established lazily on first command. For
    /// `rediss://` endpoints, the TLS connector and system CA trust store are precompiled here.
    pub fn new(url: &str, command_timeout: Duration) -> Result<Self, WafError> {
        let endpoint = RedisEndpoint::parse(url)?;
        let cmd_timeout = command_timeout.max(Duration::from_millis(1));
        let connect_timeout = cmd_timeout.max(MIN_CONNECT_TIMEOUT);
        let script_sha1 = sha1_hex(REDIS_GCRA_LUA_SCRIPT.as_bytes());
        let tls_connector = if endpoint.tls {
            Some(build_default_tls_connector()?)
        } else {
            None
        };
        Ok(Self {
            endpoint,
            connect_timeout,
            command_timeout: cmd_timeout,
            script_sha1,
            tls_connector,
            pool: Mutex::new(VecDeque::with_capacity(DEFAULT_MAX_IDLE_CONNECTIONS)),
            permits: Arc::new(Semaphore::new(DEFAULT_MAX_POOL_CONNECTIONS)),
            max_idle: DEFAULT_MAX_IDLE_CONNECTIONS,
        })
    }

    /// Creates a [`RedisRateLimitClient`] from a [`RateLimitBackendConfig`].
    pub fn from_backend_config(cfg: &RateLimitBackendConfig) -> Result<Self, WafError> {
        Self::new(cfg.url.expose(), cfg.timeout.as_duration())
    }

    /// Overrides the TLS trust store with explicit PEM-encoded CA certificate(s).
    pub fn with_tls_ca_pem(mut self, ca_pem: &[u8]) -> Result<Self, WafError> {
        let certs = X509::stack_from_pem(ca_pem).map_err(|e| {
            WafError::Compilation(format!("invalid Redis TLS CA PEM certificate: {e}"))
        })?;
        if certs.is_empty() {
            return Err(WafError::Compilation(
                "Redis TLS CA PEM bundle contained no certificates".to_owned(),
            ));
        }
        let mut store = X509StoreBuilder::new().map_err(|e| {
            WafError::Compilation(format!("failed to create Redis X509 store: {e}"))
        })?;
        for cert in certs {
            store.add_cert(cert).map_err(|e| {
                WafError::Compilation(format!("failed to add Redis CA certificate: {e}"))
            })?;
        }
        let mut builder = SslConnector::builder(SslMethod::tls_client()).map_err(|e| {
            WafError::Compilation(format!("failed to create Redis TLS connector: {e}"))
        })?;
        builder
            .set_verify_cert_store(store.build())
            .map_err(|e| WafError::Compilation(format!("failed to attach Redis CA store: {e}")))?;
        builder.set_verify(SslVerifyMode::PEER);
        self.tls_connector = Some(builder.build());
        Ok(self)
    }

    /// Overrides the TCP connect timeout.
    #[must_use]
    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout.max(Duration::from_millis(1));
        self
    }

    /// Returns the parsed [`RedisEndpoint`] (with password redacted in `Debug`).
    #[must_use]
    pub const fn endpoint(&self) -> &RedisEndpoint {
        &self.endpoint
    }

    /// Returns the precomputed SHA-1 hex digest of [`REDIS_GCRA_LUA_SCRIPT`].
    #[must_use]
    pub fn script_sha1(&self) -> &str {
        &self.script_sha1
    }

    /// Sends a `PING` command to verify connectivity, authentication, and DB selection.
    pub async fn ping(&self) -> Result<(), WafError> {
        let resp = self.execute_with_reconnect(&[b"PING"]).await?;
        match resp {
            RespValue::SimpleString(s) if s.eq_ignore_ascii_case("PONG") => Ok(()),
            RespValue::BulkString(b) if b.eq_ignore_ascii_case(b"PONG") => Ok(()),
            RespValue::Error(e) => Err(WafError::Compilation(format!("Redis PING error: {e}"))),
            other => Err(WafError::Compilation(format!(
                "unexpected Redis PING response: {other:?}"
            ))),
        }
    }

    async fn connect_and_handshake(&self) -> Result<RespConnection, WafError> {
        let handshake = async {
            let tcp = TcpStream::connect((self.endpoint.host.as_str(), self.endpoint.port))
                .await
                .map_err(|e| WafError::Compilation(format!("Redis TCP connect failed: {e}")))?;

            let _ = tcp.set_nodelay(true);
            let io = if self.endpoint.tls {
                let connector = self.tls_connector.as_ref().ok_or_else(|| {
                    WafError::Compilation(
                        "Redis TLS connector not configured for rediss:// endpoint".to_owned(),
                    )
                })?;
                let mut ssl_cfg = connector.configure().map_err(|e| {
                    WafError::Compilation(format!("Redis TLS configure failed: {e}"))
                })?;
                ssl_cfg.set_verify_hostname(true);
                let ssl = ssl_cfg.into_ssl(&self.endpoint.host).map_err(|e| {
                    WafError::Compilation(format!("Redis TLS SSL initialization failed: {e}"))
                })?;
                let mut tls_stream = tokio_openssl::SslStream::new(ssl, tcp).map_err(|e| {
                    WafError::Compilation(format!("Redis TLS stream initialization failed: {e}"))
                })?;
                Pin::new(&mut tls_stream).connect().await.map_err(|e| {
                    WafError::Compilation(format!("Redis TLS handshake failed: {e}"))
                })?;
                RedisIo::Tls(Box::new(tls_stream))
            } else {
                RedisIo::Plain(tcp)
            };

            let mut conn = RespConnection {
                reader: BufReader::new(io),
            };

            if let Some(ref password) = self.endpoint.password {
                let auth_resp = match &self.endpoint.username {
                    Some(user) => {
                        conn.send_command(&[b"AUTH", user.as_bytes(), password.expose().as_bytes()])
                            .await?
                    }
                    None => {
                        conn.send_command(&[b"AUTH", password.expose().as_bytes()])
                            .await?
                    }
                };
                match auth_resp {
                    RespValue::SimpleString(s) if s.eq_ignore_ascii_case("OK") => {}
                    RespValue::Error(e) => {
                        return Err(WafError::Compilation(format!("Redis AUTH failed: {e}")));
                    }
                    other => {
                        return Err(WafError::Compilation(format!(
                            "unexpected Redis AUTH response: {other:?}"
                        )));
                    }
                }
            }

            if self.endpoint.db > 0 {
                let db_str = self.endpoint.db.to_string();
                let select_resp = conn.send_command(&[b"SELECT", db_str.as_bytes()]).await?;
                match select_resp {
                    RespValue::SimpleString(s) if s.eq_ignore_ascii_case("OK") => {}
                    RespValue::Error(e) => {
                        return Err(WafError::Compilation(format!(
                            "Redis SELECT {} failed: {e}",
                            self.endpoint.db
                        )));
                    }
                    other => {
                        return Err(WafError::Compilation(format!(
                            "unexpected Redis SELECT response: {other:?}"
                        )));
                    }
                }
            }

            Ok(conn)
        };

        tokio::time::timeout(self.connect_timeout, handshake)
            .await
            .map_err(|_| WafError::Compilation("Redis connect/handshake timed out".to_owned()))?
    }

    async fn pop_pooled_conn(&self) -> Option<RespConnection> {
        let mut pool = self.pool.lock().await;
        pool.pop_front()
    }

    async fn return_pooled_conn(&self, conn: RespConnection) {
        let mut pool = self.pool.lock().await;
        if pool.len() < self.max_idle {
            pool.push_back(conn);
        }
    }

    async fn execute_with_reconnect(&self, args: &[&[u8]]) -> Result<RespValue, WafError> {
        let fut = async {
            let _permit =
                self.permits.acquire().await.map_err(|_| {
                    WafError::Compilation("Redis connection pool closed".to_owned())
                })?;
            let existing = self.pop_pooled_conn().await;
            let had_existing = existing.is_some();

            let mut conn = match existing {
                Some(c) => c,
                None => self.connect_and_handshake().await?,
            };

            let resp = match conn.send_command(args).await {
                Ok(r) => r,
                Err(_) if had_existing => {
                    // Stale pooled connection closed by Redis idle timeout: try one fresh reconnect.
                    conn = self.connect_and_handshake().await?;
                    conn.send_command(args).await?
                }
                Err(err) => return Err(err),
            };
            self.return_pooled_conn(conn).await;
            Ok(resp)
        };

        tokio::time::timeout(self.command_timeout, fut)
            .await
            .map_err(|_| WafError::Compilation("Redis command timed out".to_owned()))?
    }

    async fn eval_gcra_inner(
        &self,
        namespaced_key: &str,
        emission_interval: Duration,
        directive: &nginora_config::LimitReqDirective,
        reject_status: u16,
    ) -> Result<GcraDecision, WafError> {
        let interval_us = emission_interval.as_micros().max(1);
        let burst_us = u128::from(directive.burst).saturating_mul(interval_us);
        let delay_thresh_str = if directive.nodelay {
            "-1".to_owned()
        } else if let Some(delay) = directive.delay {
            u128::from(delay).saturating_mul(interval_us).to_string()
        } else {
            "0".to_owned()
        };
        let interval_str = interval_us.to_string();
        let burst_str = burst_us.to_string();
        let dry_run_str = if directive.dry_run { "1" } else { "0" };

        let evalsha_args: [&[u8]; 9] = [
            b"EVALSHA",
            self.script_sha1.as_bytes(),
            b"1",
            namespaced_key.as_bytes(),
            b"0",
            interval_str.as_bytes(),
            burst_str.as_bytes(),
            delay_thresh_str.as_bytes(),
            dry_run_str.as_bytes(),
        ];

        let fut = async {
            let _permit =
                self.permits.acquire().await.map_err(|_| {
                    WafError::Compilation("Redis connection pool closed".to_owned())
                })?;
            let existing = self.pop_pooled_conn().await;
            let had_existing = existing.is_some();

            let mut conn = match existing {
                Some(c) => c,
                None => self.connect_and_handshake().await?,
            };

            let mut resp = match conn.send_command(&evalsha_args).await {
                Ok(r) => r,
                Err(_) if had_existing => {
                    conn = self.connect_and_handshake().await?;
                    conn.send_command(&evalsha_args).await?
                }
                Err(err) => return Err(err),
            };

            if let RespValue::Error(ref msg) = resp
                && is_noscript_error(msg)
            {
                let eval_args: [&[u8]; 9] = [
                    b"EVAL",
                    REDIS_GCRA_LUA_SCRIPT.as_bytes(),
                    b"1",
                    namespaced_key.as_bytes(),
                    b"0",
                    interval_str.as_bytes(),
                    burst_str.as_bytes(),
                    delay_thresh_str.as_bytes(),
                    dry_run_str.as_bytes(),
                ];
                resp = conn.send_command(&eval_args).await?;
            }

            self.return_pooled_conn(conn).await;
            Ok(resp)
        };

        let resp = tokio::time::timeout(self.command_timeout, fut)
            .await
            .map_err(|_| WafError::Compilation("Redis EVALSHA timed out".to_owned()))??;

        parse_gcra_lua_response(resp, directive.burst, reject_status)
    }
}

#[inline]
fn is_noscript_error(msg: &str) -> bool {
    msg.as_bytes()
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"NOSCRIPT"))
}

fn parse_gcra_lua_response(
    resp: RespValue,
    burst: u32,
    reject_status: u16,
) -> Result<GcraDecision, WafError> {
    let items = match resp {
        RespValue::Array(items) => items,
        RespValue::Error(err) => {
            return Err(WafError::Compilation(format!(
                "Redis GCRA script error: {err}"
            )));
        }
        other => {
            return Err(WafError::Compilation(format!(
                "unexpected Redis GCRA reply type: {other:?}"
            )));
        }
    };

    let allowed = resp_as_u64(items.first())?;
    let wait_or_retry_us = resp_as_u64(items.get(1))?;
    let dry_run_hit = resp_as_u64(items.get(2))?;

    if dry_run_hit == 1 {
        return Ok(GcraDecision::DryRunWouldReject {
            retry_after: Duration::from_micros(wait_or_retry_us.max(1)),
            status: reject_status,
        });
    }

    if allowed == 1 {
        Ok(GcraDecision::Allow {
            sleep: Duration::from_micros(wait_or_retry_us),
            remaining_burst: burst,
        })
    } else {
        Ok(GcraDecision::Rejected {
            retry_after: Duration::from_micros(wait_or_retry_us.max(1)),
            status: reject_status,
        })
    }
}

fn resp_as_u64(val: Option<&RespValue>) -> Result<u64, WafError> {
    match val {
        Some(RespValue::Integer(n)) => u64::try_from(*n)
            .map_err(|_| WafError::Compilation(format!("negative Redis GCRA value: {n}"))),
        Some(RespValue::BulkString(bytes)) => {
            let s = std::str::from_utf8(bytes).map_err(|_| {
                WafError::Compilation("non-UTF8 integer in Redis GCRA reply".to_owned())
            })?;
            s.trim()
                .parse::<u64>()
                .map_err(|_| WafError::Compilation(format!("invalid integer in Redis reply: {s}")))
        }
        Some(RespValue::SimpleString(s)) => s
            .trim()
            .parse::<u64>()
            .map_err(|_| WafError::Compilation(format!("invalid integer in Redis reply: {s}"))),
        other => Err(WafError::Compilation(format!(
            "missing or invalid integer element in Redis GCRA reply: {other:?}"
        ))),
    }
}

impl DistributedRateLimitClient for RedisRateLimitClient {
    fn eval_gcra<'a>(
        &'a self,
        namespaced_key: &'a str,
        emission_interval: Duration,
        directive: &'a nginora_config::LimitReqDirective,
        reject_status: u16,
    ) -> BoxRateLimitFuture<'a> {
        Box::pin(async move {
            self.eval_gcra_inner(namespaced_key, emission_interval, directive, reject_status)
                .await
        })
    }
}
