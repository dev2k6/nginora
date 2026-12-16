//! Lightweight pure-Rust client for communicating with `nginora-admin` over Unix Domain Socket
//! (`unix:/run/nginora/admin.sock`), loopback TCP (`127.0.0.1:<port>`), or TLS (`https://...`).

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use nginora_config::{NginoraConfig, SecretString};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UnixStream};
use zeroize::Zeroizing;

use crate::args::DEFAULT_ADMIN_SOCK;
use crate::lifecycle::resolve_prefix_path;

/// Maximum response body size accepted from the Control Plane (`16 MiB`).
const MAX_ADMIN_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Transport endpoint resolved for the Control Plane Admin API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminEndpoint {
    /// Local Unix Domain Socket path (`SO_PEERCRED` / `LOCAL_PEERCRED` authenticated).
    Unix(PathBuf),
    /// Loopback/plaintext HTTP TCP socket (`host:port`).
    Tcp(String),
    /// Encrypted HTTPS Control Plane endpoint (`https://host:port`).
    Https(String),
}

impl AdminEndpoint {
    /// Parses an endpoint string (`unix:/run/nginora/admin.sock`, `/path/to.sock`,
    /// `https://127.0.0.1:9443`, `http://127.0.0.1:9443`, or `127.0.0.1:9443`).
    #[must_use]
    pub fn parse(raw: &str, prefix: &Path) -> Self {
        let trimmed = raw.trim();
        if let Some(uds_raw) = trimmed.strip_prefix("unix:") {
            return Self::Unix(resolve_prefix_path(prefix, uds_raw));
        }
        if trimmed.starts_with("https://") {
            return Self::Https(trimmed.trim_end_matches('/').to_owned());
        }
        if let Some(tcp_raw) = trimmed.strip_prefix("http://") {
            return Self::Tcp(tcp_raw.trim_end_matches('/').to_owned());
        }
        if trimmed.starts_with('/') || trimmed.ends_with(".sock") {
            return Self::Unix(resolve_prefix_path(prefix, trimmed));
        }
        Self::Tcp(trimmed.to_owned())
    }

    /// Resolves the Admin API endpoint from CLI override or `cfg.admin_api`.
    #[must_use]
    pub fn from_config_or_override(
        override_addr: Option<&str>,
        cfg: Option<&NginoraConfig>,
        prefix: &Path,
    ) -> Option<Self> {
        if let Some(addr) = override_addr {
            return Some(Self::parse(addr, prefix));
        }
        if let Some(conf) = cfg {
            let admin = conf.admin_api.as_ref()?;
            if admin.ssl {
                if admin.ssl_verify_client {
                    // Client-certificate mTLS requires external TLS client credentials unless
                    // explicitly overridden via `--admin-endpoint`.
                    return None;
                }
                let listen = admin.listen.trim();
                if listen.starts_with("unix:") || listen.starts_with('/') {
                    return Some(Self::parse(listen, prefix));
                }
                let authority = listen
                    .trim_start_matches("https://")
                    .trim_start_matches("http://")
                    .trim_end_matches('/');
                return Some(Self::Https(format!("https://{authority}")));
            }
            return Some(Self::parse(&admin.listen, prefix));
        }
        let default_sock = PathBuf::from(DEFAULT_ADMIN_SOCK);
        if std::fs::symlink_metadata(&default_sock).is_ok() {
            Some(Self::Unix(default_sock))
        } else {
            None
        }
    }
}

/// Errors produced when communicating with the Control Plane Admin API.
#[derive(Debug, Error)]
pub enum AdminClientError {
    /// Failed to connect or perform I/O on the Admin API socket.
    #[error("admin API socket error: {0}")]
    Transport(#[from] std::io::Error),

    /// Request timed out waiting for Control Plane response.
    #[error("admin API request timed out after {0:?}")]
    Timeout(Duration),

    /// Malformed or security-rejected HTTP request/response framing.
    #[error("admin API protocol error: {0}")]
    Protocol(String),
}

/// Parsed HTTP response returned by [`AdminClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminHttpResponse {
    /// HTTP status code (`200`, `201`, `202`, `409`, `422`, etc.).
    pub status: u16,
    /// Optional `ETag` snapshot epoch header value.
    pub etag: Option<String>,
    /// UTF-8 response body payload.
    pub body: String,
}

impl AdminHttpResponse {
    /// Returns `true` for `2xx` HTTP status codes.
    #[must_use]
    pub const fn is_success(&self) -> bool {
        self.status >= 200 && self.status < 300
    }
}

/// Minimal async HTTP/1.1 & HTTPS client supporting Unix Domain Sockets, loopback TCP, and TLS,
/// with automatic [`SecretString`] Bearer token redaction (`NGN-SEC-051`).
#[derive(Debug, Clone)]
pub struct AdminClient {
    endpoint: AdminEndpoint,
    bearer_token: Option<SecretString>,
    timeout: Duration,
}

impl AdminClient {
    /// Constructs a new [`AdminClient`] targeting `endpoint`.
    #[must_use]
    pub fn new(endpoint: AdminEndpoint) -> Self {
        let bearer_token = std::env::var("NGINORA_ADMIN_TOKEN")
            .ok()
            .filter(|s| !s.is_empty())
            .map(SecretString::new);
        Self {
            endpoint,
            bearer_token,
            timeout: Duration::from_secs(15),
        }
    }

    /// Sets a custom per-request timeout.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sets an explicit Bearer token header value (stored redacted inside [`SecretString`]).
    #[must_use]
    pub fn with_bearer_token(mut self, token: Option<String>) -> Self {
        self.bearer_token = token.filter(|s| !s.is_empty()).map(SecretString::new);
        self
    }

    /// Sets an explicit [`SecretString`] Bearer token header value.
    #[must_use]
    pub fn with_bearer_secret(mut self, token: Option<SecretString>) -> Self {
        self.bearer_token = token.filter(|s| !s.is_empty());
        self
    }

    /// Returns the configured [`AdminEndpoint`].
    #[must_use]
    pub const fn endpoint(&self) -> &AdminEndpoint {
        &self.endpoint
    }

    /// Executes an HTTP `GET` request against `path_and_query` (e.g. `"/v1/status"`).
    pub async fn get(&self, path_and_query: &str) -> Result<AdminHttpResponse, AdminClientError> {
        self.request("GET", path_and_query, None).await
    }

    /// Queries `GET /v1/stats`, falling back gracefully to `GET /v1/status` when connecting to
    /// an older `v0.1.x` Admin API server that returns `404`, `405`, or `501`.
    ///
    /// Returns `(response, is_legacy_status)`.
    pub async fn get_stats_with_fallback(
        &self,
    ) -> Result<(AdminHttpResponse, bool), AdminClientError> {
        let stats_resp = self.get("/v1/stats").await?;
        if matches!(stats_resp.status, 404 | 405 | 501) {
            let status_resp = self.get("/v1/status").await?;
            return Ok((status_resp, true));
        }
        Ok((stats_resp, false))
    }

    /// Executes an HTTP `POST` request with an optional JSON body against `path_and_query`.
    pub async fn post_json(
        &self,
        path_and_query: &str,
        json_body: Option<&str>,
    ) -> Result<AdminHttpResponse, AdminClientError> {
        self.request("POST", path_and_query, json_body).await
    }

    /// Executes an HTTP/1.1 request over an arbitrary async read/write stream (such as a
    /// `UnixStream`, `TcpStream`, or in-memory `tokio::io::DuplexStream`).
    pub async fn request_over_io<S>(
        &self,
        stream: &mut S,
        method: &str,
        path_and_query: &str,
        json_body: Option<&str>,
    ) -> Result<AdminHttpResponse, AdminClientError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        if let AdminEndpoint::Tcp(addr) = &self.endpoint
            && self.bearer_token.is_some()
            && !is_loopback_tcp_authority(addr)
        {
            return Err(AdminClientError::Protocol(
                "refusing to transmit bearer token over cleartext TCP to non-loopback endpoint; use https:// or unix: socket"
                    .to_owned(),
            ));
        }
        let (req_headers, body_bytes) =
            self.build_raw_request(method, path_and_query, json_body)?;
        send_and_read(stream, req_headers.as_bytes(), body_bytes).await
    }

    fn build_raw_request<'a>(
        &self,
        method: &str,
        path_and_query: &str,
        json_body: Option<&'a str>,
    ) -> Result<(Zeroizing<String>, &'a [u8]), AdminClientError> {
        validate_http_method_token(method)?;
        validate_request_target(path_and_query)?;
        if let Some(secret) = &self.bearer_token {
            validate_header_token_value(secret.expose(), "bearer token")?;
        }

        let host_hdr = match &self.endpoint {
            AdminEndpoint::Tcp(addr) if is_loopback_tcp_authority(addr) => addr.as_str(),
            _ => "localhost",
        };
        validate_header_token_value(host_hdr, "Host header")?;

        let body_bytes = json_body.unwrap_or("").as_bytes();
        let mut req = Zeroizing::new(format!(
            "{method} {path_and_query} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: nginora-cli/{}\r\nX-Nginora-Admin: 1\r\nAccept: application/json, text/plain\r\nConnection: close\r\n",
            crate::NGINORA_VERSION
        ));
        if let Some(secret) = &self.bearer_token {
            req.push_str("Authorization: Bearer ");
            req.push_str(secret.expose());
            req.push_str("\r\n");
        }
        if json_body.is_some() || !method.eq_ignore_ascii_case("GET") {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
        }
        req.push_str("\r\n");
        Ok((req, body_bytes))
    }

    async fn request(
        &self,
        method: &str,
        path_and_query: &str,
        json_body: Option<&str>,
    ) -> Result<AdminHttpResponse, AdminClientError> {
        validate_http_method_token(method)?;
        validate_request_target(path_and_query)?;
        if let Some(secret) = &self.bearer_token {
            validate_header_token_value(secret.expose(), "bearer token")?;
        }

        if let AdminEndpoint::Https(base_url) = &self.endpoint {
            return self
                .request_https(base_url, method, path_and_query, json_body)
                .await;
        }

        if let AdminEndpoint::Tcp(addr) = &self.endpoint
            && self.bearer_token.is_some()
            && !is_loopback_tcp_authority(addr)
        {
            return Err(AdminClientError::Protocol(
                "refusing to transmit bearer token over cleartext TCP to non-loopback endpoint; use https:// or unix: socket"
                    .to_owned(),
            ));
        }

        let (req, body_bytes) = self.build_raw_request(method, path_and_query, json_body)?;

        let fut = async {
            match &self.endpoint {
                AdminEndpoint::Unix(path) => {
                    let mut stream = UnixStream::connect(path).await?;
                    send_and_read(&mut stream, req.as_bytes(), body_bytes).await
                }
                AdminEndpoint::Tcp(addr) => {
                    let mut stream = TcpStream::connect(addr).await?;
                    send_and_read(&mut stream, req.as_bytes(), body_bytes).await
                }
                AdminEndpoint::Https(_) => Err(AdminClientError::Protocol(
                    "unreachable HTTPS branch in raw socket transport".to_owned(),
                )),
            }
        };

        tokio::time::timeout(self.timeout, fut)
            .await
            .map_err(|_| AdminClientError::Timeout(self.timeout))?
    }

    async fn request_https(
        &self,
        base_url: &str,
        method: &str,
        path_and_query: &str,
        json_body: Option<&str>,
    ) -> Result<AdminHttpResponse, AdminClientError> {
        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(self.timeout);

        if let Some(ca_path) = std::env::var_os("NGINORA_ADMIN_CA_CERT") {
            let pem = std::fs::read(&ca_path)?;
            let cert = reqwest::Certificate::from_pem(&pem).map_err(|err| {
                AdminClientError::Protocol(format!("invalid NGINORA_ADMIN_CA_CERT PEM: {err}"))
            })?;
            builder = builder.add_root_certificate(cert);
        }

        let client = builder.build().map_err(|err| {
            AdminClientError::Protocol(format!("failed to initialize HTTPS client: {err}"))
        })?;

        let req_method = reqwest::Method::from_bytes(method.as_bytes())
            .map_err(|_| AdminClientError::Protocol(format!("invalid HTTP method '{method}'")))?;
        let url = format!("{}{}", base_url.trim_end_matches('/'), path_and_query);

        let mut req = client
            .request(req_method, &url)
            .header(
                "User-Agent",
                format!("nginora-cli/{}", crate::NGINORA_VERSION),
            )
            .header("X-Nginora-Admin", "1")
            .header("Accept", "application/json, text/plain");

        if let Some(secret) = &self.bearer_token {
            req = req.bearer_auth(secret.expose());
        }
        if json_body.is_some() || !method.eq_ignore_ascii_case("GET") {
            req = req
                .header("Content-Type", "application/json")
                .body(json_body.unwrap_or("").to_owned());
        }

        let mut resp = req.send().await.map_err(|err| {
            if err.is_timeout() {
                AdminClientError::Timeout(self.timeout)
            } else {
                AdminClientError::Transport(std::io::Error::other(err.to_string()))
            }
        })?;

        let status = resp.status().as_u16();
        let etag = resp
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);

        let mut raw_body = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|err| AdminClientError::Protocol(format!("HTTPS body read failed: {err}")))?
        {
            if raw_body.len().saturating_add(chunk.len()) > MAX_ADMIN_RESPONSE_BYTES {
                return Err(AdminClientError::Protocol(
                    "HTTPS response body exceeded 16 MiB limit".to_owned(),
                ));
            }
            raw_body.extend_from_slice(&chunk);
        }

        let body = String::from_utf8_lossy(&raw_body).into_owned();
        Ok(AdminHttpResponse { status, etag, body })
    }
}

fn validate_http_method_token(method: &str) -> Result<(), AdminClientError> {
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(AdminClientError::Protocol(
            "HTTP method contains invalid or control characters".to_owned(),
        ));
    }
    Ok(())
}

fn validate_request_target(path_and_query: &str) -> Result<(), AdminClientError> {
    if !path_and_query.starts_with('/') {
        return Err(AdminClientError::Protocol(
            "HTTP request path must start with '/'".to_owned(),
        ));
    }
    if path_and_query
        .bytes()
        .any(|b| b <= b' ' || b == 0x7f || b == b'\\')
    {
        return Err(AdminClientError::Protocol(
            "HTTP request target contains forbidden whitespace, backslash, or control characters"
                .to_owned(),
        ));
    }
    Ok(())
}

fn validate_header_token_value(val: &str, label: &str) -> Result<(), AdminClientError> {
    if val
        .bytes()
        .any(|b| (b < 0x20 && b != b'\t') || b == 0x7f || b == b'\r' || b == b'\n' || b == 0)
    {
        return Err(AdminClientError::Protocol(format!(
            "{label} contains forbidden CR/LF/NUL or control characters"
        )));
    }
    Ok(())
}

/// Returns `true` when `authority` targets a strictly local loopback TCP interface
/// (`127.0.0.0/8`, `[::1]`, or `localhost`).
#[must_use]
pub fn is_loopback_tcp_authority(authority: &str) -> bool {
    let trimmed = authority.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b <= b' ' || b == 0x7f || matches!(b, b'/' | b'?' | b'#' | b'@'))
    {
        return false;
    }

    let host_part = if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((ipv6_lit, after_bracket)) = rest.split_once(']') else {
            return false;
        };
        if !after_bracket.is_empty()
            && !after_bracket
                .strip_prefix(':')
                .is_some_and(|p| p.parse::<u16>().is_ok())
        {
            return false;
        }
        ipv6_lit
    } else if let Some((h, port)) = trimmed.rsplit_once(':') {
        if h.contains(':') || port.parse::<u16>().is_err() {
            return false;
        }
        h
    } else {
        trimmed
    };

    if host_part.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host_part.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

async fn send_and_read<S>(
    stream: &mut S,
    header_bytes: &[u8],
    body_bytes: &[u8],
) -> Result<AdminHttpResponse, AdminClientError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream.write_all(header_bytes).await?;
    if !body_bytes.is_empty() {
        stream.write_all(body_bytes).await?;
    }
    stream.flush().await?;

    let mut raw = Vec::with_capacity(4096);
    let max_u64 = u64::try_from(MAX_ADMIN_RESPONSE_BYTES).unwrap_or(16 * 1024 * 1024);
    stream
        .take(max_u64.saturating_add(1))
        .read_to_end(&mut raw)
        .await?;
    if raw.len() > MAX_ADMIN_RESPONSE_BYTES {
        return Err(AdminClientError::Protocol(format!(
            "HTTP response exceeded maximum size limit of {MAX_ADMIN_RESPONSE_BYTES} bytes"
        )));
    }
    parse_http1_response(&raw)
}

fn parse_http1_response(raw: &[u8]) -> Result<AdminHttpResponse, AdminClientError> {
    let Some(header_end) = find_double_crlf(raw) else {
        return Err(AdminClientError::Protocol(
            "missing HTTP header terminator".to_owned(),
        ));
    };
    let header_slice = raw.get(..header_end).unwrap_or(&[]);
    let body_slice = raw.get(header_end.saturating_add(4)..).unwrap_or(&[]);

    let header_str = std::str::from_utf8(header_slice)
        .map_err(|_| AdminClientError::Protocol("non-UTF8 HTTP response headers".to_owned()))?;
    let mut lines = header_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| AdminClientError::Protocol("empty HTTP status line".to_owned()))?;

    let mut parts = status_line.split_whitespace();
    let http_ver = parts
        .next()
        .ok_or_else(|| AdminClientError::Protocol("missing HTTP version".to_owned()))?;
    if !http_ver.starts_with("HTTP/1.") {
        return Err(AdminClientError::Protocol(format!(
            "unsupported HTTP response version '{http_ver}'"
        )));
    }
    let status_token = parts.next().ok_or_else(|| {
        AdminClientError::Protocol(format!("invalid status line '{status_line}'"))
    })?;
    let status = status_token.parse::<u16>().map_err(|_| {
        AdminClientError::Protocol(format!("invalid HTTP status code '{status_token}'"))
    })?;

    let mut etag = None;
    let mut has_transfer_encoding = false;
    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, val)) = line.split_once(':') else {
            return Err(AdminClientError::Protocol(
                "malformed HTTP response header line".to_owned(),
            ));
        };
        if name.is_empty() || name.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(AdminClientError::Protocol(
                "whitespace in HTTP response header name".to_owned(),
            ));
        }
        let key = name;
        let value = val.trim();
        if key.eq_ignore_ascii_case("etag") {
            etag = Some(value.to_owned());
        } else if key.eq_ignore_ascii_case("transfer-encoding") {
            has_transfer_encoding = true;
            if value.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            } else {
                return Err(AdminClientError::Protocol(format!(
                    "unsupported Transfer-Encoding '{value}'"
                )));
            }
        } else if key.eq_ignore_ascii_case("content-length") {
            let parsed_len = value.parse::<usize>().map_err(|_| {
                AdminClientError::Protocol(format!("invalid Content-Length '{value}'"))
            })?;
            if let Some(prev) = content_length
                && prev != parsed_len
            {
                return Err(AdminClientError::Protocol(
                    "conflicting duplicate Content-Length headers".to_owned(),
                ));
            }
            content_length = Some(parsed_len);
        }
    }

    // RFC 9112 §6.3: Reject responses carrying both Transfer-Encoding and Content-Length (`NGN-SEC-051`).
    if has_transfer_encoding && content_length.is_some() {
        return Err(AdminClientError::Protocol(
            "ambiguous HTTP response contains both Transfer-Encoding and Content-Length".to_owned(),
        ));
    }

    let decoded_bytes = if is_chunked {
        decode_chunked_body(body_slice)?
    } else if let Some(len) = content_length {
        let Some(exact) = body_slice.get(..len) else {
            return Err(AdminClientError::Protocol(format!(
                "truncated HTTP body (declared Content-Length {len}, received {})",
                body_slice.len()
            )));
        };
        exact.to_vec()
    } else {
        body_slice.to_vec()
    };

    let body = String::from_utf8_lossy(&decoded_bytes).into_owned();
    Ok(AdminHttpResponse { status, etag, body })
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn decode_chunked_body(mut buf: &[u8]) -> Result<Vec<u8>, AdminClientError> {
    let mut out = Vec::new();
    loop {
        let Some(crlf_pos) = buf.windows(2).position(|w| w == b"\r\n") else {
            return Err(AdminClientError::Protocol(
                "truncated chunked HTTP body (missing chunk size CRLF)".to_owned(),
            ));
        };
        let size_line = std::str::from_utf8(buf.get(..crlf_pos).unwrap_or(&[]))
            .map_err(|_| AdminClientError::Protocol("invalid chunk size line".to_owned()))?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        if hex_part.is_empty() {
            return Err(AdminClientError::Protocol(
                "empty chunk size in chunked HTTP body".to_owned(),
            ));
        }
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| AdminClientError::Protocol(format!("invalid chunk size '{hex_part}'")))?;
        buf = buf.get(crlf_pos.saturating_add(2)..).unwrap_or(&[]);

        if chunk_len == 0 {
            if buf.starts_with(b"\r\n") {
                return Ok(out);
            }
            if find_double_crlf(buf).is_some() {
                return Ok(out);
            }
            return Err(AdminClientError::Protocol(
                "truncated chunked HTTP body (missing terminal CRLF after zero chunk)".to_owned(),
            ));
        }

        if out.len().saturating_add(chunk_len) > MAX_ADMIN_RESPONSE_BYTES {
            return Err(AdminClientError::Protocol(
                "chunked response exceeded 16 MiB limit".to_owned(),
            ));
        }

        let Some(chunk_data) = buf.get(..chunk_len) else {
            return Err(AdminClientError::Protocol(
                "truncated chunked HTTP body (incomplete chunk payload)".to_owned(),
            ));
        };
        let Some(trailing_crlf) = buf.get(chunk_len..chunk_len.saturating_add(2)) else {
            return Err(AdminClientError::Protocol(
                "truncated chunked HTTP body (missing chunk trailer CRLF)".to_owned(),
            ));
        };
        if trailing_crlf != b"\r\n" {
            return Err(AdminClientError::Protocol(
                "malformed chunked HTTP body (expected CRLF after chunk payload)".to_owned(),
            ));
        }
        out.extend_from_slice(chunk_data);
        buf = buf.get(chunk_len.saturating_add(2)..).unwrap_or(&[]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn endpoint_parse_recognizes_uds_tcp_and_https() {
        let prefix = Path::new("/etc/nginora");
        assert_eq!(
            AdminEndpoint::parse("unix:run/admin.sock", prefix),
            AdminEndpoint::Unix(PathBuf::from("/etc/nginora/run/admin.sock"))
        );
        assert_eq!(
            AdminEndpoint::parse("/tmp/nginora-admin.sock", prefix),
            AdminEndpoint::Unix(PathBuf::from("/tmp/nginora-admin.sock"))
        );
        assert_eq!(
            AdminEndpoint::parse("http://127.0.0.1:9090/", prefix),
            AdminEndpoint::Tcp("127.0.0.1:9090".to_owned())
        );
        assert_eq!(
            AdminEndpoint::parse("https://127.0.0.1:9443/", prefix),
            AdminEndpoint::Https("https://127.0.0.1:9443".to_owned())
        );
    }

    async fn spawn_mock_http_server(
        responses: Vec<(&'static str, u16, &'static str)>,
    ) -> Result<(String, tokio::task::JoinHandle<()>), std::io::Error> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?.to_string();
        let handle = tokio::spawn(async move {
            for (expected_prefix, status, body) in responses {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0_u8; 2048];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                let (actual_status, actual_body) = if req.contains(expected_prefix) {
                    (status, body)
                } else {
                    (400, "{\"error\":\"unexpected request\"}")
                };
                let reason = match actual_status {
                    200 => "OK",
                    401 => "Unauthorized",
                    404 => "Not Found",
                    _ => "Error",
                };
                let wire = format!(
                    "HTTP/1.1 {actual_status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{actual_body}",
                    actual_body.len()
                );
                let _ = stream.write_all(wire.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
        Ok((addr, handle))
    }

    #[tokio::test]
    async fn get_stats_with_fallback_uses_stats_then_falls_back_to_status_on_404() -> TestResult {
        // Case 1: Modern server supports /v1/stats
        let (addr1, srv1) = match spawn_mock_http_server(vec![(
            "GET /v1/stats HTTP/1.1",
            200,
            "{\"epoch\":5,\"active_connections\":12}",
        )])
        .await
        {
            Ok(v) => v,
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => return Ok(()),
            Err(err) => return Err(err.into()),
        };

        let client1 = AdminClient::new(AdminEndpoint::Tcp(addr1)).with_bearer_token(None);
        let (resp1, is_legacy1) = client1.get_stats_with_fallback().await?;
        assert!(!is_legacy1);
        assert_eq!(resp1.status, 200);
        assert!(resp1.body.contains("\"epoch\":5"));
        srv1.await?;

        // Case 2: Older v0.1.x server returns 404 on /v1/stats -> falls back to /v1/status
        let (addr2, srv2) = spawn_mock_http_server(vec![
            ("GET /v1/stats HTTP/1.1", 404, "{\"error\":\"not found\"}"),
            (
                "GET /v1/status HTTP/1.1",
                200,
                "{\"pid\":4321,\"version\":\"0.1.0\",\"epoch\":2,\"active_connections\":3}",
            ),
        ])
        .await?;

        let client2 = AdminClient::new(AdminEndpoint::Tcp(addr2))
            .with_bearer_token(Some("tok-123".to_owned()));
        let (resp2, is_legacy2) = client2.get_stats_with_fallback().await?;
        assert!(is_legacy2);
        assert_eq!(resp2.status, 200);
        assert!(resp2.body.contains("\"pid\":4321"));
        srv2.await?;

        // Case 3: Auth failure (401) must NOT silently fall back
        let (addr3, srv3) = spawn_mock_http_server(vec![(
            "GET /v1/stats HTTP/1.1",
            401,
            "{\"error\":\"unauthorized\"}",
        )])
        .await?;

        let client3 = AdminClient::new(AdminEndpoint::Tcp(addr3)).with_bearer_token(None);
        let (resp3, is_legacy3) = client3.get_stats_with_fallback().await?;
        assert!(!is_legacy3);
        assert_eq!(resp3.status, 401);
        srv3.await?;

        Ok(())
    }
}
