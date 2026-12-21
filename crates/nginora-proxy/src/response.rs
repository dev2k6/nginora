//! Unified `LocalResponseWriter` (`ResponsePolicyEngine`), pre-classified static/dynamic header
//! templates, `gzip`/`brotli`/`zstd` content compression, and path-traversal-hardened static file
//! handler (`root`, `alias`, `try_files`, `index`, `ETag`, `Range`, `autoindex`).

use std::borrow::Cow;
use std::collections::{BTreeMap, VecDeque};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ahash::AHashMap;
use arc_swap::ArcSwap;
use bytes::Bytes;
use crossbeam_utils::CachePadded;
use flate2::Compression;
use flate2::write::GzEncoder;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use nginora_config::{
    AutoindexFormat, AutoindexOptions, CompressionConfig, CompressionExtConfig, DisableSymlinks,
    HeaderDirective, SsiConfig, StaticCompressionMode, StaticFileConfig, SubFilterRule,
};
use pingora_error::{Error, ErrorType, OrErr, Result as PingoraResult};
use pingora_http::ResponseHeader;
use pingora_proxy::Session;
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncSeekExt};

/// Server banner when `server_tokens off;` (default secure posture).
pub const SERVER_HEADER_SHORT: &str = "nginora";
/// Server banner when `server_tokens on;`.
pub const SERVER_HEADER_FULL: &str = concat!("nginora/", env!("CARGO_PKG_VERSION"));
static SERVER_HV_SHORT: HeaderValue = HeaderValue::from_static(SERVER_HEADER_SHORT);
static SERVER_HV_FULL: HeaderValue = HeaderValue::from_static(SERVER_HEADER_FULL);

/// Negotiated HTTP response compression encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ContentEncoding {
    /// Zstandard (`zstd`).
    Zstd,
    /// Brotli (`br`).
    Brotli,
    /// Gzip (`gzip`).
    Gzip,
}

impl ContentEncoding {
    /// Returns the HTTP `Content-Encoding` token.
    #[must_use]
    pub const fn as_header_value(self) -> HeaderValue {
        match self {
            Self::Zstd => HeaderValue::from_static("zstd"),
            Self::Brotli => HeaderValue::from_static("br"),
            Self::Gzip => HeaderValue::from_static("gzip"),
        }
    }

    /// Returns the pre-compressed sibling file extension (without leading dot).
    #[must_use]
    pub const fn file_extension(self) -> &'static str {
        match self {
            Self::Zstd => "zst",
            Self::Brotli => "br",
            Self::Gzip => "gz",
        }
    }
}

/// Pre-classified header template avoiding per-request `String` allocations on static headers.
#[derive(Debug, Clone)]
pub enum CompiledHeaderTemplate {
    /// Constant header value cloned in $O(1)$ via `Bytes` reference count (zero heap allocation).
    Static {
        /// Pre-parsed HTTP header name.
        name: HeaderName,
        /// Pre-parsed HTTP header value.
        value: HeaderValue,
        /// Apply on all response status codes (`always`).
        always: bool,
    },
    /// Template containing `$var` or `${var}` placeholders expanded into a reusable scratch buffer.
    Dynamic {
        /// Pre-parsed HTTP header name.
        name: HeaderName,
        /// Raw template string containing `$var` references.
        template: String,
        /// Apply on all response status codes (`always`).
        always: bool,
    },
}

impl CompiledHeaderTemplate {
    /// Returns the HTTP header name for this template.
    #[must_use]
    pub const fn name(&self) -> &HeaderName {
        match self {
            Self::Static { name, .. } | Self::Dynamic { name, .. } => name,
        }
    }

    /// Compiles a [`HeaderDirective`] into either [`Self::Static`] or [`Self::Dynamic`].
    pub fn compile(dir: &HeaderDirective) -> Option<Self> {
        let name = HeaderName::from_bytes(dir.name.trim().as_bytes()).ok()?;
        if contains_unescaped_var(&dir.value) {
            Some(Self::Dynamic {
                name,
                template: dir.value.clone(),
                always: dir.always,
            })
        } else {
            let unescaped = dir.value.replace("\\$", "$");
            let value = HeaderValue::from_str(&unescaped).ok()?;
            Some(Self::Static {
                name,
                value,
                always: dir.always,
            })
        }
    }
}

/// Returns `true` if `s` contains an unescaped `$` variable reference.
#[must_use]
pub fn contains_unescaped_var(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut idx = 0;
    while let Some(&b) = bytes.get(idx) {
        if b == b'\\' {
            idx += 2;
            continue;
        }
        if b == b'$'
            && let Some(&next) = bytes.get(idx + 1)
            && (next == b'{' || next.is_ascii_alphanumeric() || next == b'_')
        {
            return true;
        }
        idx += 1;
    }
    false
}

/// Extracts all `$var` / `${var}` names referenced in `template`.
pub fn collect_template_vars<'a>(template: &'a str, out: &mut Vec<&'a str>) {
    let bytes = template.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if b == b'\\' {
            i += 2;
            continue;
        }
        if b == b'$' {
            if bytes.get(i + 1) == Some(&b'{') {
                if let Some(rel_end) = template.get(i + 2..).and_then(|s| s.find('}')) {
                    if let Some(name) = template.get(i + 2..i + 2 + rel_end)
                        && !name.is_empty()
                        && !out.contains(&name)
                    {
                        out.push(name);
                    }
                    i += 3 + rel_end;
                    continue;
                }
            } else {
                let start = i + 1;
                let mut end = start;
                while let Some(&ch) = bytes.get(end) {
                    if end == start && ch.is_ascii_digit() {
                        end += 1;
                        break;
                    }
                    if ch.is_ascii_alphanumeric() || ch == b'_' {
                        end += 1;
                    } else {
                        break;
                    }
                }
                if end > start
                    && let Some(name) = template.get(start..end)
                    && !out.contains(&name)
                {
                    out.push(name);
                    i = end;
                    continue;
                }
            }
        }
        i += 1;
    }
}

/// Expands `$var` and `${var}` placeholders into `scratch` without intermediate `String` allocations.
pub fn expand_template_into<'a, F>(template: &str, scratch: &mut String, resolve_var: &F)
where
    F: Fn(&str) -> Option<Cow<'a, str>>,
{
    scratch.clear();
    let bytes = template.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if b == b'\\'
            && let Some(&escaped) = bytes.get(i + 1)
        {
            scratch.push(char::from(escaped));
            i += 2;
            continue;
        }
        if b == b'$' {
            if bytes.get(i + 1) == Some(&b'{') {
                if let Some(rel_end) = template.get(i + 2..).and_then(|s| s.find('}')) {
                    let var_name = template.get(i + 2..i + 2 + rel_end).unwrap_or("");
                    if let Some(val) = resolve_var(var_name) {
                        scratch.push_str(&val);
                    }
                    i += 3 + rel_end;
                    continue;
                }
            } else {
                let start = i + 1;
                let mut end = start;
                while let Some(&ch) = bytes.get(end) {
                    // Positional regex captures `$1`..`$9` are single-digit in Nginx!
                    if end == start && ch.is_ascii_digit() {
                        end += 1;
                        break;
                    }
                    if ch.is_ascii_alphanumeric() || ch == b'_' {
                        end += 1;
                    } else {
                        break;
                    }
                }
                if end > start {
                    let var_name = template.get(start..end).unwrap_or("");
                    if let Some(val) = resolve_var(var_name) {
                        scratch.push_str(&val);
                    }
                    i = end;
                    continue;
                }
            }
        }
        if let Some(rest) = template.get(i..)
            && let Some(ch) = rest.chars().next()
        {
            scratch.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
}

/// Resolves Nginx + Nginora `add_header` / `proxy_set_header` inheritance between parent and child:
/// - Empty child inherits parent.
/// - Any child entry marked `inherit: true` merges parent followed by child.
/// - Otherwise child replaces parent (standard Nginx semantics).
#[must_use]
pub fn resolve_inherited_headers(
    parent: &[HeaderDirective],
    child: &[HeaderDirective],
) -> Vec<HeaderDirective> {
    if child.is_empty() {
        return parent.to_vec();
    }
    if child.iter().any(|h| h.inherit) {
        let mut merged: Vec<HeaderDirective> = parent
            .iter()
            .filter(|ph| {
                if ph.name.eq_ignore_ascii_case("set-cookie") {
                    !child.contains(ph)
                } else {
                    !child
                        .iter()
                        .any(|ch| ch.name.eq_ignore_ascii_case(&ph.name))
                }
            })
            .cloned()
            .collect();
        merged.extend_from_slice(child);
        merged
    } else {
        child.to_vec()
    }
}

/// Pre-compiled `expires` policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompiledExpires {
    /// `expires off;`
    Off,
    /// `expires epoch;`
    Epoch,
    /// `expires max;`
    Max,
    /// `expires -1;` (`Cache-Control: no-cache`)
    NoCache,
    /// Positive relative TTL in seconds (`Cache-Control: max-age=N` + `Expires`).
    MaxAge(u64),
}

impl CompiledExpires {
    /// Parses an Nginx `expires` argument string (`"off"`, `"epoch"`, `"max"`, `"-1"`, `"1h"`, `"30d"`).
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        let s = raw.trim();
        match s {
            "" | "off" => Self::Off,
            "epoch" => Self::Epoch,
            "max" => Self::Max,
            _ if s.starts_with('-') => Self::NoCache,
            _ => parse_duration_secs(s).map_or(Self::Off, |secs| {
                if secs == 0 {
                    Self::NoCache
                } else {
                    Self::MaxAge(secs)
                }
            }),
        }
    }
}

fn parse_duration_secs(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if let Some(v) = s.strip_suffix("ms") {
        return v.parse::<u64>().ok().map(|ms| ms / 1000);
    }
    let (num_str, mult) = if let Some(v) = s.strip_suffix('s') {
        (v, 1_u64)
    } else if let Some(v) = s.strip_suffix('m') {
        (v, 60)
    } else if let Some(v) = s.strip_suffix('h') {
        (v, 3600)
    } else if let Some(v) = s.strip_suffix('d') {
        (v, 86_400)
    } else if let Some(v) = s.strip_suffix('w') {
        (v, 7 * 86_400)
    } else if let Some(v) = s.strip_suffix('M') {
        (v, 30 * 86_400)
    } else if let Some(v) = s.strip_suffix('y') {
        (v, 365 * 86_400)
    } else {
        (s, 1)
    };
    num_str
        .trim()
        .parse::<u64>()
        .ok()
        .map(|n| n.saturating_mul(mult))
}

/// Pre-compiled per-route response mutation policy shared by BOTH `LocalResponseWriter` (all
/// `request_filter -> Ok(true)` short-circuits) and `ProxyHttp::response_filter` (proxied traffic).
#[derive(Debug, Clone)]
pub struct CompiledResponsePolicy {
    /// Compiled `add_header` directives for this scope.
    pub add_headers: Box<[CompiledHeaderTemplate]>,
    /// Compiled `add_trailer` directives for this scope (`Trailer:` header + HTTP/2 trailing `HEADERS`).
    pub add_trailers: Box<[CompiledHeaderTemplate]>,
    /// Optional compiled `expires` rule.
    pub expires: Option<CompiledExpires>,
    /// Optional `charset` parameter (e.g. `"utf-8"`).
    pub charset: Option<String>,
    /// Emit full version in `Server` header (`server_tokens`).
    pub server_tokens: bool,
    /// Compression settings (`gzip`, `brotli`, `zstd`).
    pub compression: CompressionConfig,
    /// Per-request response bandwidth limit in bytes/sec (`0` = unlimited).
    pub limit_rate: u64,
    /// Initial unthrottled response bytes before `limit_rate` activates.
    pub limit_rate_after: u64,
    /// Permit HTTP/1.1 `Transfer-Encoding: chunked` framing (`chunked_transfer_encoding`, default `true`).
    pub chunked_transfer_encoding: bool,
}

impl Default for CompiledResponsePolicy {
    fn default() -> Self {
        Self {
            add_headers: Box::new([]),
            add_trailers: Box::new([]),
            expires: None,
            charset: None,
            server_tokens: false,
            compression: CompressionConfig::default(),
            limit_rate: 0,
            limit_rate_after: 0,
            chunked_transfer_encoding: true,
        }
    }
}

/// Computes optional pacing sleep to throttle downstream body delivery to `limit_rate` bytes/sec
/// after `limit_rate_after` initial bytes have been sent.
#[must_use]
pub fn compute_rate_limit_delay(
    bytes_sent_total: u64,
    limit_rate: u64,
    limit_rate_after: u64,
    elapsed: Duration,
) -> Option<Duration> {
    if limit_rate == 0 || bytes_sent_total <= limit_rate_after {
        return None;
    }
    let throttled_bytes = bytes_sent_total.saturating_sub(limit_rate_after);
    let target_secs = (throttled_bytes as f64) / (limit_rate as f64);
    let target = Duration::from_secs_f64(target_secs.max(0.0));
    target
        .checked_sub(elapsed)
        .filter(|d| !d.is_zero())
        .map(|d| d.min(Duration::from_secs(5)))
}

async fn write_paced_body(
    session: &mut Session,
    body: Bytes,
    limit_rate: u64,
    limit_rate_after: u64,
    end_of_stream: bool,
) -> PingoraResult<()> {
    if limit_rate == 0 || (body.len() as u64) <= limit_rate_after || body.is_empty() {
        return session.write_response_body(Some(body), end_of_stream).await;
    }

    let started = Instant::now();
    let mut offset = 0_usize;
    let total = body.len();
    let chunk_size = usize::try_from(limit_rate.clamp(4096, 32 * 1024)).unwrap_or(16 * 1024);

    if limit_rate_after > 0 {
        let burst = usize::try_from(limit_rate_after)
            .unwrap_or(total)
            .min(total);
        if burst > 0 {
            let eos = end_of_stream && burst == total;
            session
                .write_response_body(Some(body.slice(0..burst)), eos)
                .await?;
            offset = burst;
        }
    }

    while offset < total {
        let next_end = offset.saturating_add(chunk_size).min(total);
        let is_last = next_end == total;
        let slice = body.slice(offset..next_end);
        let projected_total = next_end as u64;
        if let Some(delay) = compute_rate_limit_delay(
            projected_total,
            limit_rate,
            limit_rate_after,
            started.elapsed(),
        ) {
            tokio::time::sleep(delay).await;
        }
        session
            .write_response_body(Some(slice), end_of_stream && is_last)
            .await?;
        offset = next_end;
    }
    Ok(())
}

impl CompiledResponsePolicy {
    /// Returns `true` if any `add_header` or `add_trailer` directive uses dynamic `$var` interpolation.
    #[must_use]
    pub fn has_dynamic_headers(&self) -> bool {
        self.add_headers
            .iter()
            .chain(self.add_trailers.iter())
            .any(|h| matches!(h, CompiledHeaderTemplate::Dynamic { .. }))
    }

    /// Collects all unique `$var` names referenced by dynamic `add_header` / `add_trailer` templates.
    pub fn collect_dynamic_vars<'a>(&'a self, out: &mut Vec<&'a str>) {
        for h in self.add_headers.iter().chain(self.add_trailers.iter()) {
            if let CompiledHeaderTemplate::Dynamic { template, .. } = h {
                collect_template_vars(template, out);
            }
        }
    }

    /// Resolves all applicable `add_trailer` pairs for HTTP response `status`.
    pub fn applicable_trailers<'a, F>(
        &self,
        status: u16,
        resolve_var: &F,
    ) -> Vec<(HeaderName, HeaderValue)>
    where
        F: Fn(&str) -> Option<Cow<'a, str>>,
    {
        if self.add_trailers.is_empty() {
            return Vec::new();
        }
        let mut scratch = String::new();
        let mut out = Vec::with_capacity(self.add_trailers.len());
        for tmpl in self.add_trailers.iter() {
            if is_forbidden_trailer_field(tmpl.name().as_str()) {
                continue;
            }
            match tmpl {
                CompiledHeaderTemplate::Static {
                    name,
                    value,
                    always,
                } => {
                    if (*always || is_nginx_positive_status(status)) && !value.is_empty() {
                        out.push((name.clone(), value.clone()));
                    }
                }
                CompiledHeaderTemplate::Dynamic {
                    name,
                    template,
                    always,
                } => {
                    if *always || is_nginx_positive_status(status) {
                        expand_template_into(template, &mut scratch, resolve_var);
                        if !scratch.is_empty()
                            && let Ok(hv) = HeaderValue::from_str(&scratch)
                        {
                            out.push((name.clone(), hv));
                        }
                    }
                }
            }
        }
        out
    }

    /// Declares compiled `add_trailer` names in the `Trailer` response header (filtering RFC 9110 §6.5.1 forbidden fields).
    pub fn insert_trailer_declaration_header(
        resp: &mut ResponseHeader,
        trailers: &[(HeaderName, HeaderValue)],
    ) {
        if trailers.is_empty() {
            return;
        }
        let mut names = String::new();
        for (hn, _) in trailers {
            if is_forbidden_trailer_field(hn.as_str()) {
                continue;
            }
            if !names.is_empty() {
                names.push_str(", ");
            }
            names.push_str(hn.as_str());
        }
        if !names.is_empty()
            && let Ok(hv) = HeaderValue::from_str(&names)
        {
            let _ = resp.insert_header(header::TRAILER, hv);
        }
    }

    /// Applies `Server`, `charset`, `expires`, `X-Cache-Status`, and `add_header` rules to `resp`.
    pub fn apply_headers<'a, F>(
        &self,
        resp: &mut ResponseHeader,
        cache_status_header: Option<&'static str>,
        scratch: &mut String,
        resolve_var: &F,
    ) where
        F: Fn(&str) -> Option<Cow<'a, str>>,
    {
        let status = resp.status.as_u16();

        // 1. Server banner (`server_tokens`)
        let banner = if self.server_tokens {
            SERVER_HV_FULL.clone()
        } else {
            SERVER_HV_SHORT.clone()
        };
        let _ = resp.insert_header(header::SERVER, banner);

        // 2. Charset suffix on eligible text Content-Types
        if let Some(ref cs) = self.charset
            && let Some(ct_val) = resp.headers.get(header::CONTENT_TYPE).cloned()
            && let Ok(ct_str) = ct_val.to_str()
            && !ct_str.to_ascii_lowercase().contains("charset=")
            && is_charset_eligible_mime(ct_str)
        {
            let updated = format!("{ct_str}; charset={cs}");
            let _ = resp.insert_header(header::CONTENT_TYPE, &updated);
        }

        // 3. `expires` (`Cache-Control` + `Expires`) on 200/201/204/206/301/302/303/304/307/308
        if is_nginx_positive_status(status)
            && let Some(ref exp) = self.expires
        {
            apply_expires(resp, exp);
        }

        // 4. Optional `X-Cache-Status`
        if let Some(cs) = cache_status_header {
            let _ = resp.insert_header("x-cache-status", cs);
        }

        // 5. `add_header` (respecting Nginx status eligibility + `always` + omitting empty dynamic values)
        for tmpl in self.add_headers.iter() {
            match tmpl {
                CompiledHeaderTemplate::Static {
                    name,
                    value,
                    always,
                } => {
                    if (*always || is_nginx_positive_status(status)) && !value.is_empty() {
                        let _ = resp.append_header(name.clone(), value.clone());
                    }
                }
                CompiledHeaderTemplate::Dynamic {
                    name,
                    template,
                    always,
                } => {
                    if *always || is_nginx_positive_status(status) {
                        expand_template_into(template, scratch, resolve_var);
                        if !scratch.is_empty()
                            && let Ok(hv) = HeaderValue::from_str(scratch)
                        {
                            let _ = resp.append_header(name.clone(), hv);
                        }
                    }
                }
            }
        }
    }

    /// Selects eligible response compression for `resp` without mutating headers yet.
    #[must_use]
    fn select_compression_without_mutating(
        &self,
        resp: &ResponseHeader,
        accept_encoding: Option<&str>,
        known_body_len: Option<usize>,
    ) -> Option<ContentEncoding> {
        let cfg = &self.compression;
        if !cfg.gzip && !cfg.brotli && !cfg.zstd {
            return None;
        }
        if !cfg.gzip_vary && accept_encoding.is_none() {
            return None;
        }
        let status = resp.status.as_u16();
        if status < 200 || status == 204 || status == 206 || status == 304 {
            return None;
        }
        if resp.headers.contains_key(header::CONTENT_ENCODING) {
            return None;
        }
        let ct = resp
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let base_mime = ct.split(';').next().unwrap_or("").trim();
        if base_mime.eq_ignore_ascii_case("text/event-stream") {
            return None;
        }
        if !mime_matches_gzip_types(base_mime, &cfg.gzip_types) {
            return None;
        }
        if let Some(len) = known_body_len
            && len < cfg.gzip_min_length
        {
            return None;
        }
        let ae = accept_encoding?;
        select_best_encoding(ae, cfg)
    }

    /// Negotiates response compression for `resp` given client `accept_encoding` and optional known body length.
    ///
    /// Mutates `resp` (`Content-Encoding`, `Vary: Accept-Encoding`, weakens `ETag`, strips `Content-Length`
    /// when streaming compressed chunks) if compression applies.
    #[must_use]
    pub fn negotiate_compression(
        &self,
        resp: &mut ResponseHeader,
        accept_encoding: Option<&str>,
        known_body_len: Option<usize>,
    ) -> Option<ContentEncoding> {
        let cfg = &self.compression;
        if !cfg.gzip && !cfg.brotli && !cfg.zstd {
            return None;
        }
        if !cfg.gzip_vary && accept_encoding.is_none() {
            return None;
        }
        let chosen =
            self.select_compression_without_mutating(resp, accept_encoding, known_body_len);
        if cfg.gzip_vary {
            let status = resp.status.as_u16();
            if status >= 200
                && status != 204
                && status != 206
                && status != 304
                && !resp.headers.contains_key(header::CONTENT_ENCODING)
            {
                let ct = resp
                    .headers
                    .get(header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                let base_mime = ct.split(';').next().unwrap_or("").trim();
                if !base_mime.eq_ignore_ascii_case("text/event-stream")
                    && mime_matches_gzip_types(base_mime, &cfg.gzip_types)
                    && known_body_len.is_none_or(|len| len >= cfg.gzip_min_length)
                {
                    ensure_vary_accept_encoding(resp);
                }
            }
        }
        let chosen = chosen?;
        ensure_vary_accept_encoding(resp);
        weaken_etag(resp);
        let _ = resp.insert_header(header::CONTENT_ENCODING, chosen.as_header_value());
        resp.remove_header(&header::CONTENT_LENGTH);
        Some(chosen)
    }

    /// Resolves the configured compression level for `enc` using `CompressionExtConfig` for Brotli/Zstd.
    #[must_use]
    pub const fn comp_level_for(&self, enc: ContentEncoding, ext: &CompressionExtConfig) -> u32 {
        match enc {
            ContentEncoding::Gzip => self.compression.gzip_comp_level,
            ContentEncoding::Brotli => ext.brotli_comp_level,
            ContentEncoding::Zstd => ext.zstd_comp_level,
        }
    }
}

const fn is_nginx_positive_status(status: u16) -> bool {
    matches!(
        status,
        200 | 201 | 204 | 206 | 301 | 302 | 303 | 304 | 307 | 308
    )
}

/// Returns `true` if `name` is an RFC 9110 §6.5.1 forbidden response trailer field.
#[must_use]
pub(crate) fn is_forbidden_trailer_field(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "host"
            | "content-length"
            | "transfer-encoding"
            | "trailer"
            | "connection"
            | "keep-alive"
            | "upgrade"
            | "proxy-connection"
            | "te"
            | "authorization"
            | "www-authenticate"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "content-encoding"
            | "content-type"
            | "content-range"
            | "set-cookie"
            | "location"
            | "content-location"
            | "cache-control"
            | "max-forwards"
            | "date"
            | "expires"
            | "age"
            | "etag"
            | "last-modified"
            | "vary"
            | "warning"
            | "retry-after"
    )
}

fn is_charset_eligible_mime(ct: &str) -> bool {
    let base = ct.split(';').next().unwrap_or("").trim();
    base.starts_with("text/")
        || base.eq_ignore_ascii_case("application/javascript")
        || base.eq_ignore_ascii_case("application/json")
        || base.eq_ignore_ascii_case("application/xml")
}

fn mime_matches_gzip_types(base_mime: &str, allowed: &[String]) -> bool {
    if base_mime.is_empty() {
        return false;
    }
    if base_mime.eq_ignore_ascii_case("text/html") {
        // In Nginx, `text/html` is ALWAYS eligible when gzip/brotli/zstd is enabled.
        return true;
    }
    for item in allowed {
        if item == "*" || item.eq_ignore_ascii_case(base_mime) {
            return true;
        }
    }
    false
}

fn select_best_encoding(accept_encoding: &str, cfg: &CompressionConfig) -> Option<ContentEncoding> {
    let mut q_zstd = 0.0_f32;
    let mut q_br = 0.0_f32;
    let mut q_gzip = 0.0_f32;

    for part in accept_encoding.split(',') {
        let mut segments = part.trim().split(';');
        let Some(alg) = segments.next().map(str::trim) else {
            continue;
        };
        let mut q = 1.0_f32;
        for param in segments {
            if let Some(q_str) = param.trim().strip_prefix("q=")
                && let Ok(parsed) = q_str.parse::<f32>()
            {
                q = parsed.clamp(0.0, 1.0);
            }
        }
        if q <= 0.0 {
            continue;
        }
        if alg.eq_ignore_ascii_case("zstd") {
            q_zstd = q_zstd.max(q);
        } else if alg.eq_ignore_ascii_case("br") {
            q_br = q_br.max(q);
        } else if alg.eq_ignore_ascii_case("gzip") {
            q_gzip = q_gzip.max(q);
        } else if alg == "*" {
            if q_zstd == 0.0 {
                q_zstd = q;
            }
            if q_br == 0.0 {
                q_br = q;
            }
            if q_gzip == 0.0 {
                q_gzip = q;
            }
        }
    }

    // Priority tie-break: zstd > br > gzip
    let mut candidates: [(Option<ContentEncoding>, f32); 3] = [
        (cfg.zstd.then_some(ContentEncoding::Zstd), q_zstd),
        (cfg.brotli.then_some(ContentEncoding::Brotli), q_br),
        (cfg.gzip.then_some(ContentEncoding::Gzip), q_gzip),
    ];
    candidates.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
    candidates
        .into_iter()
        .find(|(enc, q)| enc.is_some() && *q > 0.0)
        .and_then(|(enc, _)| enc)
}

fn ensure_vary_accept_encoding(resp: &mut ResponseHeader) {
    if let Some(existing) = resp.headers.get(header::VARY).cloned()
        && let Ok(s) = existing.to_str()
    {
        if s.split(',')
            .any(|tok| tok.trim().eq_ignore_ascii_case("accept-encoding") || tok.trim() == "*")
        {
            return;
        }
        let merged = format!("{s}, Accept-Encoding");
        let _ = resp.insert_header(header::VARY, &merged);
        return;
    }
    let _ = resp.insert_header(header::VARY, "Accept-Encoding");
}

fn weaken_etag(resp: &mut ResponseHeader) {
    if let Some(etag) = resp.headers.get(header::ETAG).cloned()
        && let Ok(s) = etag.to_str()
        && !s.starts_with("W/")
        && s.starts_with('"')
    {
        let weak = format!("W/{s}");
        let _ = resp.insert_header(header::ETAG, &weak);
    }
}

fn apply_expires(resp: &mut ResponseHeader, exp: &CompiledExpires) {
    match exp {
        CompiledExpires::Off => {}
        CompiledExpires::Epoch => {
            let _ = resp.insert_header(header::EXPIRES, "Thu, 01 Jan 1970 00:00:01 GMT");
            let _ = resp.insert_header(header::CACHE_CONTROL, "no-cache");
        }
        CompiledExpires::Max => {
            let _ = resp.insert_header(header::EXPIRES, "Thu, 31 Dec 2037 23:55:55 GMT");
            let _ = resp.insert_header(header::CACHE_CONTROL, "max-age=315360000");
        }
        CompiledExpires::NoCache => {
            let _ = resp.insert_header(header::CACHE_CONTROL, "no-cache");
        }
        CompiledExpires::MaxAge(secs) => {
            let cc = format!("max-age={secs}");
            let _ = resp.insert_header(header::CACHE_CONTROL, &cc);
            let target = SystemTime::now() + Duration::from_secs(*secs);
            if let Some(http_date) = format_http_date(target) {
                let _ = resp.insert_header(header::EXPIRES, &http_date);
            }
        }
    }
}

/// Formats a [`SystemTime`] as an RFC 7231 IMF-fixdate string (`Sun, 06 Nov 1994 08:49:37 GMT`).
#[must_use]
pub fn format_http_date(ts: SystemTime) -> Option<String> {
    let dur = ts.duration_since(UNIX_EPOCH).ok()?;
    let secs = i64::try_from(dur.as_secs()).ok()?;
    let dt = time::OffsetDateTime::from_unix_timestamp(secs).ok()?;
    let weekday = match dt.weekday() {
        time::Weekday::Monday => "Mon",
        time::Weekday::Tuesday => "Tue",
        time::Weekday::Wednesday => "Wed",
        time::Weekday::Thursday => "Thu",
        time::Weekday::Friday => "Fri",
        time::Weekday::Saturday => "Sat",
        time::Weekday::Sunday => "Sun",
    };
    let month = match dt.month() {
        time::Month::January => "Jan",
        time::Month::February => "Feb",
        time::Month::March => "Mar",
        time::Month::April => "Apr",
        time::Month::May => "May",
        time::Month::June => "Jun",
        time::Month::July => "Jul",
        time::Month::August => "Aug",
        time::Month::September => "Sep",
        time::Month::October => "Oct",
        time::Month::November => "Nov",
        time::Month::December => "Dec",
    };
    Some(format!(
        "{weekday}, {:02} {month} {:04} {:02}:{:02}:{:02} GMT",
        dt.day(),
        dt.year(),
        dt.hour(),
        dt.minute(),
        dt.second()
    ))
}

/// Compresses a complete response body buffer using the negotiated [`ContentEncoding`].
#[must_use]
pub fn compress_full_body(encoding: ContentEncoding, level: u32, raw: &[u8]) -> Option<Bytes> {
    match encoding {
        ContentEncoding::Gzip => {
            let mut enc = GzEncoder::new(Vec::new(), Compression::new(level.clamp(1, 9)));
            enc.write_all(raw).ok()?;
            let out = enc.finish().ok()?;
            Some(Bytes::from(out))
        }
        ContentEncoding::Brotli => {
            let mut out = Vec::new();
            {
                let mut writer =
                    brotli::CompressorWriter::new(&mut out, 4096, level.clamp(1, 11), 22);
                writer.write_all(raw).ok()?;
                writer.flush().ok()?;
            }
            Some(Bytes::from(out))
        }
        ContentEncoding::Zstd => {
            let lvl = i32::try_from(level.clamp(1, 21)).unwrap_or(3);
            let out = zstd::stream::encode_all(raw, lvl).ok()?;
            Some(Bytes::from(out))
        }
    }
}

/// Incremental streaming compressor used by `response_body_filter` and streaming local responses.
pub enum StreamCompressor {
    /// Incremental Gzip compressor.
    Gzip(GzEncoder<Vec<u8>>),
    /// Incremental Brotli compressor.
    Brotli(Box<brotli::CompressorWriter<Vec<u8>>>),
    /// Incremental Zstd compressor.
    Zstd(zstd::stream::write::Encoder<'static, Vec<u8>>),
}

impl std::fmt::Debug for StreamCompressor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Gzip(_) => f.write_str("StreamCompressor::Gzip"),
            Self::Brotli(_) => f.write_str("StreamCompressor::Brotli"),
            Self::Zstd(_) => f.write_str("StreamCompressor::Zstd"),
        }
    }
}

impl StreamCompressor {
    /// Creates a new [`StreamCompressor`] for `encoding`.
    pub fn new(encoding: ContentEncoding, level: u32) -> Option<Self> {
        match encoding {
            ContentEncoding::Gzip => Some(Self::Gzip(GzEncoder::new(
                Vec::new(),
                Compression::new(level.clamp(1, 9)),
            ))),
            ContentEncoding::Brotli => Some(Self::Brotli(Box::new(brotli::CompressorWriter::new(
                Vec::new(),
                4096,
                level.clamp(1, 11),
                22,
            )))),
            ContentEncoding::Zstd => {
                let lvl = i32::try_from(level.clamp(1, 21)).unwrap_or(3);
                let enc = zstd::stream::write::Encoder::new(Vec::new(), lvl).ok()?;
                Some(Self::Zstd(enc))
            }
        }
    }

    /// Feeds a chunk and returns any immediately produced compressed bytes.
    pub fn encode_chunk(&mut self, data: &[u8], end_of_stream: bool) -> Bytes {
        match self {
            Self::Gzip(enc) => {
                if !data.is_empty() {
                    let _ = enc.write_all(data);
                }
                if end_of_stream {
                    let _ = enc.try_finish();
                } else {
                    let _ = enc.flush();
                }
                let drained = std::mem::take(enc.get_mut());
                Bytes::from(drained)
            }
            Self::Brotli(enc) => {
                if !data.is_empty() {
                    let _ = enc.write_all(data);
                }
                let _ = enc.flush();
                let inner_buf = enc.get_mut();
                let drained = std::mem::take(inner_buf);
                Bytes::from(drained)
            }
            Self::Zstd(enc) => {
                if !data.is_empty() {
                    let _ = enc.write_all(data);
                }
                if end_of_stream {
                    let _ = enc.do_finish();
                } else {
                    let _ = enc.flush();
                }
                let drained = std::mem::take(enc.get_mut());
                Bytes::from(drained)
            }
        }
    }
}

// ============================================================================
// Unified `LocalResponseWriter`
// ============================================================================

/// Unified writer for ALL locally generated HTTP responses in `ProxyHttp::request_filter` (`Ok(true)`).
///
/// Guarantees that ACME HTTP-01, WAF `403`/`429`/Challenge, `return`, `error_page`, static files,
/// and `fastcgi_pass` execute the exact same `add_header`, `expires`, `charset`, `server_tokens`,
/// and content-compression pipeline as proxied responses.
pub struct LocalResponseWriter;

impl LocalResponseWriter {
    /// Emits a complete buffered local HTTP response (headers + optional compressed/raw body)
    /// and returns total payload bytes written.
    pub async fn write_buffered<'a, F>(
        session: &mut Session,
        status: u16,
        content_type: Option<&str>,
        extra_headers: &[(HeaderName, HeaderValue)],
        body: Bytes,
        policy: &CompiledResponsePolicy,
        resolve_var: &F,
    ) -> PingoraResult<usize>
    where
        F: Fn(&str) -> Option<Cow<'a, str>>,
    {
        Self::write_buffered_with_ext(
            session,
            status,
            content_type,
            extra_headers,
            body,
            (policy, &CompressionExtConfig::default()),
            resolve_var,
        )
        .await
    }

    /// Emits a complete buffered local HTTP response honoring per-codec `CompressionExtConfig`
    /// levels (`brotli_comp_level`, `zstd_comp_level`).
    pub async fn write_buffered_with_ext<'a, F>(
        session: &mut Session,
        status: u16,
        content_type: Option<&str>,
        extra_headers: &[(HeaderName, HeaderValue)],
        body: Bytes,
        policy_ext: (&CompiledResponsePolicy, &CompressionExtConfig),
        resolve_var: &F,
    ) -> PingoraResult<usize>
    where
        F: Fn(&str) -> Option<Cow<'a, str>>,
    {
        Self::write_buffered_with_htaccess(
            session,
            status,
            content_type,
            extra_headers,
            body,
            (policy_ext.0, policy_ext.1, &[]),
            resolve_var,
        )
        .await
    }

    /// Emits a complete buffered local HTTP response honoring `CompressionExtConfig`,
    /// `.htaccess` `Header` directives, `limit_rate`/`limit_rate_after`, and `add_trailer`.
    pub async fn write_buffered_with_htaccess<'a, F>(
        session: &mut Session,
        status: u16,
        content_type: Option<&str>,
        extra_headers: &[(HeaderName, HeaderValue)],
        body: Bytes,
        policy_ext: (
            &CompiledResponsePolicy,
            &CompressionExtConfig,
            &[crate::htaccess::HtaccessHeaderOp],
        ),
        resolve_var: &F,
    ) -> PingoraResult<usize>
    where
        F: Fn(&str) -> Option<Cow<'a, str>>,
    {
        let (policy, comp_ext, htaccess_headers) = policy_ext;
        let is_head_request = session.req_header().method == http::Method::HEAD;
        // Nginx special code `444`: close downstream connection immediately without sending headers.
        if status == 444 {
            session.as_downstream_mut().set_keepalive(None);
            session.as_downstream_mut().shutdown().await;
            return Ok(0);
        }

        let mut resp = ResponseHeader::build(status, Some(8 + extra_headers.len())).or_err(
            ErrorType::InternalError,
            "failed to build local ResponseHeader",
        )?;

        if let Some(ct) = content_type {
            let _ = resp.insert_header(header::CONTENT_TYPE, ct);
        }
        for (k, v) in extra_headers {
            let _ = resp.append_header(k.clone(), v.clone());
        }

        let mut scratch = String::new();
        policy.apply_headers(&mut resp, None, &mut scratch, resolve_var);
        if !htaccess_headers.is_empty() {
            crate::htaccess::apply_htaccess_header_ops(&mut resp, status, htaccess_headers);
        }

        let mut final_body = body;
        let compression_possible = !final_body.is_empty()
            && !is_head_request
            && (policy.compression.gzip || policy.compression.brotli || policy.compression.zstd)
            && final_body.len() >= policy.compression.gzip_min_length;
        if compression_possible {
            let accept_enc = session
                .req_header()
                .headers
                .get(header::ACCEPT_ENCODING)
                .and_then(|v| v.to_str().ok());
            if let Some(enc) = policy.select_compression_without_mutating(
                &resp,
                accept_enc,
                Some(final_body.len()),
            ) {
                let level = policy.comp_level_for(enc, comp_ext);
                if let Some(compressed) = compress_full_body(enc, level, &final_body) {
                    ensure_vary_accept_encoding(&mut resp);
                    weaken_etag(&mut resp);
                    let _ = resp.insert_header(header::CONTENT_ENCODING, enc.as_header_value());
                    final_body = compressed;
                } else if policy.compression.gzip_vary {
                    ensure_vary_accept_encoding(&mut resp);
                }
            } else if policy.compression.gzip_vary
                && !resp.headers.contains_key(header::CONTENT_ENCODING)
                && status >= 200
                && status != 204
                && status != 206
                && status != 304
            {
                let ct = resp
                    .headers
                    .get(header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                let base_mime = ct.split(';').next().unwrap_or("").trim();
                if !base_mime.eq_ignore_ascii_case("text/event-stream")
                    && mime_matches_gzip_types(base_mime, &policy.compression.gzip_types)
                {
                    ensure_vary_accept_encoding(&mut resp);
                }
            }
        }

        let send_no_body = is_head_request || status == 204 || status == 304 || status < 200;
        let trailers = if send_no_body {
            Vec::new()
        } else {
            policy.applicable_trailers(status, resolve_var)
        };
        let is_h2_with_trailers = session.is_http2() && !trailers.is_empty() && !send_no_body;
        let is_h11_chunked_with_trailers = !session.is_http2()
            && session.req_header().version == http::Version::HTTP_11
            && policy.chunked_transfer_encoding
            && !trailers.is_empty()
            && !send_no_body;
        if is_h2_with_trailers || is_h11_chunked_with_trailers {
            CompiledResponsePolicy::insert_trailer_declaration_header(&mut resp, &trailers);
        }

        if is_h11_chunked_with_trailers {
            resp.remove_header(&header::CONTENT_LENGTH);
            let _ = resp.insert_header("transfer-encoding", "chunked");
        } else if status != 204 && status != 304 && status >= 200 {
            let _ = resp.set_content_length(final_body.len());
        }

        let header_eos = send_no_body || (final_body.is_empty() && !is_h2_with_trailers);

        session
            .write_response_header(Box::new(resp), header_eos)
            .await?;

        if send_no_body || (final_body.is_empty() && !is_h2_with_trailers) {
            if !send_no_body {
                session
                    .write_response_body(Some(Bytes::new()), true)
                    .await?;
            }
            return Ok(0);
        }

        let len = final_body.len();
        if !final_body.is_empty() {
            write_paced_body(
                session,
                final_body,
                policy.limit_rate,
                policy.limit_rate_after,
                !is_h2_with_trailers,
            )
            .await?;
        }
        if is_h2_with_trailers {
            let mut trailer_map = HeaderMap::with_capacity(trailers.len());
            for (k, v) in trailers {
                trailer_map.append(k, v);
            }
            session
                .as_downstream_mut()
                .write_response_trailers(trailer_map)
                .await?;
        }
        Ok(len)
    }

    /// Emits an Nginx-compatible `stub_status` plain-text response (`200 OK` on `GET`/`HEAD`,
    /// `405 Method Not Allowed` otherwise) through [`LocalResponseWriter`].
    pub async fn write_stub_status<'a, F>(
        session: &mut Session,
        counters: &StubStatusCounters,
        policy: &CompiledResponsePolicy,
        resolve_var: &F,
    ) -> PingoraResult<(u16, usize)>
    where
        F: Fn(&str) -> Option<Cow<'a, str>>,
    {
        let method = &session.req_header().method;
        if method != http::Method::GET && method != http::Method::HEAD {
            let sent =
                Self::write_sanitized_error(session, 405, false, policy, resolve_var).await?;
            return Ok((405, sent));
        }
        let body = Bytes::from(counters.render());
        let sent = Self::write_buffered(
            session,
            200,
            Some("text/plain"),
            &[],
            body,
            policy,
            resolve_var,
        )
        .await?;
        Ok((200, sent))
    }

    /// Emits a sanitized standard error response (`400`, `403`, `404`, `413`, `415`, `421`, `429`, `502`, `503`, `504`)
    /// through [`LocalResponseWriter`] without ever leaking internal details.
    pub async fn write_sanitized_error<'a, F>(
        session: &mut Session,
        status: u16,
        _is_head_request: bool,
        policy: &CompiledResponsePolicy,
        resolve_var: &F,
    ) -> PingoraResult<usize>
    where
        F: Fn(&str) -> Option<Cow<'a, str>>,
    {
        let reason = http::StatusCode::from_u16(status)
            .ok()
            .and_then(|s| s.canonical_reason())
            .unwrap_or("Error");
        let body = Bytes::from(format!(
            "<html><head><title>{status} {reason}</title></head><body><center><h1>{status} {reason}</h1></center><hr><center>nginora</center></body></html>\n"
        ));
        Self::write_buffered(
            session,
            status,
            Some("text/html"),
            &[],
            body,
            policy,
            resolve_var,
        )
        .await
    }

    /// Begins a streaming local response (used for large static files and `fastcgi_pass` `FCGI_STDOUT` chunks),
    /// returning an optional [`StreamCompressor`] if chunked compression was negotiated.
    pub async fn begin_streaming<'a, F>(
        session: &mut Session,
        resp: ResponseHeader,
        known_body_len: Option<usize>,
        is_head_request: bool,
        policy: &CompiledResponsePolicy,
        resolve_var: &F,
    ) -> PingoraResult<Option<StreamCompressor>>
    where
        F: Fn(&str) -> Option<Cow<'a, str>>,
    {
        Self::begin_streaming_with_ext(
            session,
            resp,
            known_body_len,
            is_head_request,
            policy,
            &CompressionExtConfig::default(),
            resolve_var,
        )
        .await
    }

    /// Begins a streaming local response honoring per-codec `CompressionExtConfig` compression levels.
    pub async fn begin_streaming_with_ext<'a, F>(
        session: &mut Session,
        resp: ResponseHeader,
        known_body_len: Option<usize>,
        is_head_request: bool,
        policy: &CompiledResponsePolicy,
        comp_ext: &CompressionExtConfig,
        resolve_var: &F,
    ) -> PingoraResult<Option<StreamCompressor>>
    where
        F: Fn(&str) -> Option<Cow<'a, str>>,
    {
        Self::begin_streaming_with_htaccess(
            session,
            resp,
            known_body_len,
            is_head_request,
            (policy, comp_ext, &[]),
            resolve_var,
        )
        .await
    }

    async fn begin_streaming_with_htaccess<'a, F>(
        session: &mut Session,
        mut resp: ResponseHeader,
        known_body_len: Option<usize>,
        is_head_request: bool,
        policy_ext: (
            &CompiledResponsePolicy,
            &CompressionExtConfig,
            &[crate::htaccess::HtaccessHeaderOp],
        ),
        resolve_var: &F,
    ) -> PingoraResult<Option<StreamCompressor>>
    where
        F: Fn(&str) -> Option<Cow<'a, str>>,
    {
        let (policy, comp_ext, htaccess_headers) = policy_ext;
        let status = resp.status.as_u16();
        let mut scratch = String::new();
        policy.apply_headers(&mut resp, None, &mut scratch, resolve_var);
        if !htaccess_headers.is_empty() {
            crate::htaccess::apply_htaccess_header_ops(&mut resp, status, htaccess_headers);
        }

        let trailers = if is_head_request || status == 204 || status == 304 || status < 200 {
            Vec::new()
        } else {
            policy.applicable_trailers(status, resolve_var)
        };

        let accept_enc = session
            .req_header()
            .headers
            .get(header::ACCEPT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);

        let compressor = policy
            .negotiate_compression(&mut resp, accept_enc.as_deref(), known_body_len)
            .and_then(|enc| StreamCompressor::new(enc, policy.comp_level_for(enc, comp_ext)));

        let set_content_len = compressor.is_none() && known_body_len.is_some();
        if set_content_len && let Some(len) = known_body_len {
            let _ = resp.set_content_length(len);
        }
        if !policy.chunked_transfer_encoding && !session.is_http2() {
            resp.remove_header(&header::TRANSFER_ENCODING);
            if !set_content_len
                && !is_head_request
                && status >= 200
                && status != 204
                && status != 304
                && status != 101
            {
                session.as_downstream_mut().set_keepalive(None);
            }
        }
        let emit_trailer_decl = !trailers.is_empty()
            && !is_head_request
            && status >= 200
            && status != 204
            && status != 304
            && (session.is_http2()
                || (session.req_header().version == http::Version::HTTP_11
                    && !set_content_len
                    && policy.chunked_transfer_encoding));
        if emit_trailer_decl {
            CompiledResponsePolicy::insert_trailer_declaration_header(&mut resp, &trailers);
        }

        session
            .write_response_header(Box::new(resp), is_head_request)
            .await?;
        Ok(compressor)
    }

    /// Streams a body chunk through an optional [`StreamCompressor`] to `session`.
    pub async fn write_stream_chunk(
        session: &mut Session,
        compressor: &mut Option<StreamCompressor>,
        chunk: Bytes,
        end_of_stream: bool,
    ) -> PingoraResult<usize> {
        let out = if let Some(comp) = compressor.as_mut() {
            comp.encode_chunk(&chunk, end_of_stream)
        } else {
            chunk
        };
        let len = out.len();
        if !out.is_empty() || end_of_stream {
            session
                .write_response_body(Some(out), end_of_stream)
                .await?;
        }
        Ok(len)
    }
}

// ============================================================================
// Hardened Static File Handler (`root`, `alias`, `index`, `try_files`, `Range`)
// ============================================================================

/// Outcome of attempting to serve a static file or `try_files` rule.
#[derive(Debug)]
pub enum StaticOutcome {
    /// Response was completely written to downstream (`request_filter` returns `Ok(true)`).
    Served {
        /// HTTP status emitted.
        status: u16,
        /// Payload bytes sent.
        bytes_sent: usize,
    },
    /// `try_files` fell back to an internal URI or `@named` location redirect.
    InternalRedirect(String),
    /// Location has no static file root/alias configured.
    NotConfigured,
}

/// Maximum number of cached small static assets inside a [`StaticFileCache`] instance.
pub const STATIC_CACHE_MAX_ENTRIES: usize = 256;
/// Maximum size of a single static file cached in [`StaticFileCache`] (`256 KiB`).
pub const STATIC_CACHE_MAX_FILE_BYTES: usize = 256 * 1024;
/// Maximum total memory across raw + pre-compressed buffers in [`StaticFileCache`] (`16 MiB`).
pub const STATIC_CACHE_MAX_TOTAL_BYTES: usize = 16 * 1024 * 1024;
/// Freshness TTL for [`StaticFileCache`] entries (`2s`).
pub const STATIC_CACHE_TTL: Duration = Duration::from_secs(2);

static ACCEPT_RANGES_BYTES: HeaderValue = HeaderValue::from_static("bytes");

/// Lookup key isolating static assets by root/alias, location prefix, URI, symlink policy, and index list.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StaticCacheKey {
    /// Configured `alias` or `root` base directory.
    pub base_dir: String,
    /// Matched `location` pattern prefix.
    pub location_prefix: String,
    /// Normalized `$uri`.
    pub normalized_uri: String,
    /// `true` when `alias` was configured instead of `root`.
    pub is_alias: bool,
    /// Effective `disable_symlinks` policy (NEVER mix `on` and `off` results).
    pub disable_symlinks: DisableSymlinks,
    /// Effective directory `index` candidate list.
    pub index: Vec<String>,
    /// Deterministic hash of the effective `(default_type, mime_types_explicit, mime_types)` scope.
    pub mime_scope_hash: u64,
}

/// Immutable cached small static file entry stored in [`StaticFileCache`].
#[derive(Debug, Clone)]
pub struct CachedStaticAsset {
    /// Uncompressed file contents (`Bytes` O(1) ref-counted slice).
    pub body: Bytes,
    /// Optional pre-compressed gzip body + compression level when eligible.
    pub gzip_body: Option<(u32, Bytes)>,
    /// Pre-formatted Nginx ETag string (`"<mtime_hex>-<size_hex>"`).
    pub etag_str: String,
    /// Pre-validated ETag [`HeaderValue`].
    pub etag_hv: Option<HeaderValue>,
    /// Pre-formatted RFC 7231 `Last-Modified` [`HeaderValue`].
    pub last_modified_hv: Option<HeaderValue>,
    /// Resolved MIME type string.
    pub content_type: String,
    /// Last observed source modification time, for cache revalidation.
    source_mtime: Option<SystemTime>,
    #[cfg(unix)]
    source_dev: u64,
    #[cfg(unix)]
    source_ino: u64,
    #[cfg(unix)]
    source_ctime: (i64, i64),
    source_len: u64,
    /// Insertion timestamp for bounded TTL revalidation.
    pub inserted_at: Instant,
    total_bytes: usize,
}

#[derive(Debug, Clone, Default)]
struct StaticCacheState {
    entries: AHashMap<StaticCacheKey, Arc<CachedStaticAsset>>,
    total_bytes: usize,
}

/// Lock-free bounded L1 in-memory micro-cache for verified small static assets (`<= 256 KiB`).
///
/// Only populated *after* [`verify_walk_and_containment_sync`] confirms `disable_symlinks` and
/// canonical root containment (`NGN-SEC-004` / `NGN-SEC-035`). Fresh instances are created per
/// `RuntimeSnapshot` so Tier-1 config reloads invalidate cached entries immediately.
#[derive(Debug, Default)]
pub struct StaticFileCache {
    state: ArcSwap<StaticCacheState>,
}

impl StaticFileCache {
    /// Creates an empty [`StaticFileCache`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: ArcSwap::from_pointee(StaticCacheState::default()),
        }
    }

    /// Lock-free lookup returning a fresh cached asset if present and within [`STATIC_CACHE_TTL`].
    #[must_use]
    pub fn get(&self, key: &StaticCacheKey, now: Instant) -> Option<Arc<CachedStaticAsset>> {
        let guard = self.state.load();
        let asset = guard.entries.get(key)?;
        if now.saturating_duration_since(asset.inserted_at) >= STATIC_CACHE_TTL {
            return None;
        }
        Some(Arc::clone(asset))
    }

    /// Returns a cached entry only when the validated source inode and metadata still match.
    fn get_verified(
        &self,
        key: &StaticCacheKey,
        now: Instant,
        expected: &std::fs::Metadata,
    ) -> Option<Arc<CachedStaticAsset>> {
        let asset = self.get(key, now)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if asset.source_dev != expected.dev()
                || asset.source_ino != expected.ino()
                || asset.source_ctime != (expected.ctime(), expected.ctime_nsec())
            {
                return None;
            }
        }
        if asset.source_len != expected.len() || asset.source_mtime != expected.modified().ok() {
            return None;
        }
        Some(asset)
    }

    /// Inserts a verified small static asset into the bounded cache via lock-free RCU.
    pub fn insert(&self, key: StaticCacheKey, asset: CachedStaticAsset) {
        if asset.total_bytes > STATIC_CACHE_MAX_FILE_BYTES.saturating_mul(2) {
            return;
        }
        let now = asset.inserted_at;
        let incoming_bytes = asset.total_bytes;
        let asset_arc = Arc::new(asset);

        self.state.rcu(|current| {
            let mut next = (**current).clone();

            // 1. Prune expired entries first.
            next.entries.retain(|_, v| {
                let keep = now.saturating_duration_since(v.inserted_at) < STATIC_CACHE_TTL;
                if !keep {
                    next.total_bytes = next.total_bytes.saturating_sub(v.total_bytes);
                }
                keep
            });

            // 2. Replace existing entry byte accounting if key already present.
            if let Some(prev) = next.entries.remove(&key) {
                next.total_bytes = next.total_bytes.saturating_sub(prev.total_bytes);
            }

            // 3. Evict oldest entries if cardinality or byte budget would be exceeded.
            while next.entries.len() >= STATIC_CACHE_MAX_ENTRIES
                || next.total_bytes.saturating_add(incoming_bytes) > STATIC_CACHE_MAX_TOTAL_BYTES
            {
                let oldest_key = next
                    .entries
                    .iter()
                    .min_by_key(|(_, v)| v.inserted_at)
                    .map(|(k, _)| k.clone());
                let Some(evict_k) = oldest_key else {
                    break;
                };
                if let Some(evicted) = next.entries.remove(&evict_k) {
                    next.total_bytes = next.total_bytes.saturating_sub(evicted.total_bytes);
                }
            }

            next.total_bytes = next.total_bytes.saturating_add(incoming_bytes);
            next.entries.insert(key.clone(), Arc::clone(&asset_arc));
            Arc::new(next)
        });
    }
}

/// Input parameters for [`StaticFileHandler::serve`].
pub struct StaticServeParams<'a> {
    /// Normalized `$uri` path.
    pub normalized_uri: &'a str,
    /// Matched location prefix (used for `alias` replacement).
    pub location_prefix: &'a str,
    /// Static file configuration (`root`, `alias`, `index`, `try_files`, `etag`, `autoindex`).
    pub cfg: &'a StaticFileConfig,
    /// Custom MIME type mapping (`types {}`).
    pub mime_types: &'a BTreeMap<String, String>,
    /// Whether an explicit `types {}` block was configured for this scope (suppresses built-in defaults).
    pub mime_types_explicit: bool,
    /// Deterministic hash isolating [`StaticFileCache`] entries across MIME scopes.
    pub mime_scope_hash: u64,
    /// Fallback MIME type (`default_type`).
    pub default_type: &'a str,
    /// Pre-compiled response header & compression policy.
    pub policy: &'a CompiledResponsePolicy,
    /// Optional lock-free bounded L1 static file micro-cache.
    pub static_cache: Option<&'a StaticFileCache>,
}

/// Options controlling generated redirect `Location` headers (`absolute_redirect`,
/// `port_in_redirect`, `server_name_in_redirect`).
#[derive(Debug, Clone, Copy)]
pub struct RedirectUrlOptions<'a> {
    /// Emit absolute `scheme://host[:port]/path` URLs (`absolute_redirect`, default `true`).
    pub absolute_redirect: bool,
    /// Include non-default port in generated redirects (`port_in_redirect`, default `true`).
    pub port_in_redirect: bool,
    /// Prefer primary configured `server_name` over `Host` header (`server_name_in_redirect`).
    pub server_name_in_redirect: bool,
    /// URL scheme (`"http"` or `"https"`).
    pub scheme: &'a str,
    /// Normalized request `$host` (fallback: extracted from `Host` header).
    pub host: Option<&'a str>,
    /// Primary configured `server_name`.
    pub server_name: Option<&'a str>,
    /// Listening server port (`$server_port`).
    pub server_port: Option<u16>,
}

impl Default for RedirectUrlOptions<'_> {
    fn default() -> Self {
        Self {
            absolute_redirect: true,
            port_in_redirect: true,
            server_name_in_redirect: false,
            scheme: "http",
            host: None,
            server_name: None,
            server_port: None,
        }
    }
}

/// Policy authorizer predicate validating SSI `<!--#include virtual="..." -->` target URIs.
pub type SsiVirtualUriAuthorizer = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// Extended options for [`StaticFileHandler::serve_with_ext`].
#[derive(Clone, Default)]
pub struct StaticServeExtOptions<'a> {
    /// Pre-compressed static file lookup (`gzip_static`, `brotli_static`, `zstd_static`) & codec levels.
    pub compression_ext: CompressionExtConfig,
    /// Directory listing format, exact size, and timezone options (`autoindex_*`).
    pub autoindex_options: AutoindexOptions,
    /// Redirect URL construction options for directory trailing-slash `301` redirects.
    pub redirect: RedirectUrlOptions<'a>,
    /// Optional raw query string preserved on directory trailing-slash `301` redirects.
    pub query_args: Option<&'a str>,
    /// Optional Server-Side Includes configuration (`ssi`, `ssi_types`, `ssi_silent_errors`).
    pub ssi: Option<&'a SsiConfig>,
    /// Optional merged `.htaccess` response `Header` mutations.
    pub htaccess_headers: &'a [crate::htaccess::HtaccessHeaderOp],
    /// Optional policy authorizer for SSI `<!--#include virtual="..." -->` target URIs.
    pub ssi_allow_virtual_uri: Option<SsiVirtualUriAuthorizer>,
}

impl std::fmt::Debug for StaticServeExtOptions<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StaticServeExtOptions")
            .field("compression_ext", &self.compression_ext)
            .field("autoindex_options", &self.autoindex_options)
            .field("redirect", &self.redirect)
            .field("query_args", &self.query_args)
            .field("ssi", &self.ssi)
            .field("htaccess_headers_len", &self.htaccess_headers.len())
            .field(
                "has_ssi_allow_virtual_uri",
                &self.ssi_allow_virtual_uri.is_some(),
            )
            .finish()
    }
}

/// Path-traversal-hardened async static file server.
pub struct StaticFileHandler;

impl StaticFileHandler {
    /// Resolves and serves a static asset for `params.normalized_uri`, enforcing canonical root containment,
    /// `try_files`, `index`, `ETag`, `Last-Modified`, `If-Modified-Since`, `If-Range`, `304`,
    /// single/multi-range `206`, `*_static`, directory trailing-slash `301`, and `autoindex`.
    pub async fn serve<'a, F>(
        session: &mut Session,
        params: &StaticServeParams<'a>,
        resolve_var: &F,
    ) -> PingoraResult<StaticOutcome>
    where
        F: Fn(&str) -> Option<Cow<'a, str>>,
    {
        Self::serve_with_ext(
            session,
            params,
            &StaticServeExtOptions::default(),
            resolve_var,
        )
        .await
    }

    /// Extended static file handler honoring `gzip_static`/`brotli_static`/`zstd_static`,
    /// `autoindex_format`/`exact_size`/`localtime`, and `absolute_redirect`/`port_in_redirect`/`server_name_in_redirect`.
    pub async fn serve_with_ext<'a, F>(
        session: &mut Session,
        params: &StaticServeParams<'a>,
        ext: &StaticServeExtOptions<'a>,
        resolve_var: &F,
    ) -> PingoraResult<StaticOutcome>
    where
        F: Fn(&str) -> Option<Cow<'a, str>>,
    {
        let cfg = params.cfg;
        let normalized_uri = params.normalized_uri;
        let location_prefix = params.location_prefix;
        let policy = params.policy;
        let base_dir_str = match (&cfg.alias, &cfg.root) {
            (Some(alias), _) => alias.as_str(),
            (None, Some(root)) => root.as_str(),
            (None, None) => return Ok(StaticOutcome::NotConfigured),
        };
        let is_alias = cfg.alias.is_some();
        let method = &session.req_header().method;
        let is_head = method == http::Method::HEAD;
        if method != http::Method::GET && !is_head {
            let sent = LocalResponseWriter::write_sanitized_error(
                session,
                405,
                is_head,
                policy,
                resolve_var,
            )
            .await?;
            return Ok(StaticOutcome::Served {
                status: 405,
                bytes_sent: sent,
            });
        }

        // Reject NUL bytes immediately (`400 Bad Request`).
        if normalized_uri.contains('\0') {
            let sent = LocalResponseWriter::write_sanitized_error(
                session,
                400,
                is_head,
                policy,
                resolve_var,
            )
            .await?;
            return Ok(StaticOutcome::Served {
                status: 400,
                bytes_sent: sent,
            });
        }

        // NGN-AUDIT-005: Unconditionally block `.ht*` files (`.htaccess`, `.htpasswd`, etc.)
        // regardless of whether `htaccess` parsing is enabled!
        if crate::htaccess::is_hidden_ht_path(normalized_uri) {
            let sent = LocalResponseWriter::write_sanitized_error(
                session,
                403,
                is_head,
                policy,
                resolve_var,
            )
            .await?;
            return Ok(StaticOutcome::Served {
                status: 403,
                bytes_sent: sent,
            });
        }

        let has_range = session.req_header().headers.contains_key(header::RANGE);
        let static_comp_active = has_any_static_compression(&ext.compression_ext);
        let ssi_active = ext.ssi.is_some_and(|s| s.enabled) && !is_head;
        let accept_encoding_hdr = session
            .req_header()
            .headers
            .get(header::ACCEPT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);

        // The lock-free micro-cache is served only after a fresh contained path resolution so
        // symlink swaps and in-place replacement are detected before returning cached bytes.
        let cache_key = if cfg.try_files.is_empty()
            && !has_range
            && !static_comp_active
            && !ssi_active
            && params.static_cache.is_some()
        {
            let key = StaticCacheKey {
                base_dir: base_dir_str.to_owned(),
                location_prefix: location_prefix.to_owned(),
                normalized_uri: normalized_uri.to_owned(),
                is_alias,
                disable_symlinks: cfg.disable_symlinks.clone(),
                index: cfg.index.clone(),
                mime_scope_hash: params.mime_scope_hash,
            };
            Some(key)
        } else {
            None
        };

        // Evaluate `try_files` if configured.
        if !cfg.try_files.is_empty()
            && let Some((fallback, candidates)) = cfg.try_files.split_last()
        {
            let mut scratch = String::new();
            for cand_tmpl in candidates {
                expand_template_into(cand_tmpl, &mut scratch, resolve_var);
                let check_dir = scratch.ends_with('/');
                let cand_uri = scratch.trim_end_matches('/');
                let probe_uri = if cand_uri.is_empty() { "/" } else { cand_uri };
                if crate::htaccess::is_hidden_ht_path(probe_uri) {
                    continue;
                }
                if let ContainedPathResolution::Resolved(resolved) = resolve_contained_path(
                    base_dir_str,
                    location_prefix,
                    probe_uri,
                    is_alias,
                    &cfg.disable_symlinks,
                )
                .await
                    && let Ok(meta) = tokio::fs::metadata(&resolved).await
                {
                    if check_dir && meta.is_dir() {
                        return Self::serve_resolved_path(
                            session,
                            base_dir_str,
                            &resolved,
                            is_head,
                            params,
                            ext,
                            resolve_var,
                        )
                        .await;
                    } else if !check_dir && meta.is_file() {
                        return Self::serve_file(
                            session,
                            &resolved,
                            &meta,
                            None,
                            (is_head, params, ext),
                            resolve_var,
                        )
                        .await;
                    }
                }
            }
            expand_template_into(fallback, &mut scratch, resolve_var);
            if let Some(code_str) = scratch.strip_prefix('=')
                && let Ok(code) = code_str.parse::<u16>()
            {
                let sent = LocalResponseWriter::write_sanitized_error(
                    session,
                    code,
                    is_head,
                    policy,
                    resolve_var,
                )
                .await?;
                return Ok(StaticOutcome::Served {
                    status: code,
                    bytes_sent: sent,
                });
            }
            return Ok(StaticOutcome::InternalRedirect(scratch));
        }

        // Fast single-hop `spawn_blocking` miss path: resolves canonical path containment,
        // `disable_symlinks`, directory trailing-slash redirect, `index`, `*_static` siblings,
        // metadata, and small file read (`<= 256 KiB`) in 1 hop.
        let static_comp_candidates = if !has_range && static_comp_active && !ssi_active {
            select_static_compression_candidates(
                &ext.compression_ext,
                accept_encoding_hdr.as_deref(),
            )
        } else {
            Vec::new()
        };

        let resolved_bundle = resolve_and_read_single_hop(
            base_dir_str,
            location_prefix,
            normalized_uri,
            is_alias,
            SingleHopOptions {
                disable_symlinks: &cfg.disable_symlinks,
                indexes: &cfg.index,
                allow_small_read: !has_range && !static_comp_active,
                static_comp_candidates: &static_comp_candidates,
            },
        )
        .await;

        if let (Some(cache), Some(key)) = (params.static_cache, cache_key.as_ref())
            && let SingleHopStaticResult::File { meta, .. } = &resolved_bundle
            && let Some(asset) = cache.get_verified(key, Instant::now(), meta)
        {
            return Self::serve_cached_asset(session, &asset, is_head, params, ext, resolve_var)
                .await;
        }

        match resolved_bundle {
            SingleHopStaticResult::Forbidden => {
                let sent = LocalResponseWriter::write_sanitized_error(
                    session,
                    403,
                    is_head,
                    policy,
                    resolve_var,
                )
                .await?;
                Ok(StaticOutcome::Served {
                    status: 403,
                    bytes_sent: sent,
                })
            }
            SingleHopStaticResult::NotFound => {
                let sent = LocalResponseWriter::write_sanitized_error(
                    session,
                    404,
                    is_head,
                    policy,
                    resolve_var,
                )
                .await?;
                Ok(StaticOutcome::Served {
                    status: 404,
                    bytes_sent: sent,
                })
            }
            SingleHopStaticResult::DirectoryRedirect => {
                let redir_path = format!("{normalized_uri}/");
                let location = build_redirect_location_from_session(
                    session,
                    &ext.redirect,
                    &redir_path,
                    ext.query_args,
                );
                let mut extra = Vec::with_capacity(1);
                if let Ok(hv) = HeaderValue::from_str(&location) {
                    extra.push((header::LOCATION, hv));
                }
                let sent = LocalResponseWriter::write_buffered_with_ext(
                    session,
                    301,
                    Some("text/html"),
                    &extra,
                    Bytes::new(),
                    (policy, &ext.compression_ext),
                    resolve_var,
                )
                .await?;
                Ok(StaticOutcome::Served {
                    status: 301,
                    bytes_sent: sent,
                })
            }
            SingleHopStaticResult::InternalRedirect(redir) => {
                Ok(StaticOutcome::InternalRedirect(redir))
            }
            SingleHopStaticResult::DirWithoutIndex {
                dir_path,
                saw_forbidden_index,
            } => {
                if cfg.autoindex && !saw_forbidden_index {
                    return Self::serve_autoindex(
                        session,
                        &dir_path,
                        params.normalized_uri,
                        is_head,
                        policy,
                        ext,
                        resolve_var,
                    )
                    .await;
                }
                let sent = LocalResponseWriter::write_sanitized_error(
                    session,
                    403,
                    is_head,
                    policy,
                    resolve_var,
                )
                .await?;
                Ok(StaticOutcome::Served {
                    status: 403,
                    bytes_sent: sent,
                })
            }
            SingleHopStaticResult::PreCompressedFile {
                disk_path,
                virtual_path,
                meta,
                encoding,
                emit_vary,
            } => {
                let ct = detect_mime_type(
                    &virtual_path,
                    params.mime_types,
                    params.mime_types_explicit,
                    params.default_type,
                );
                Self::serve_file(
                    session,
                    &disk_path,
                    &meta,
                    Some((ct, encoding, emit_vary)),
                    (is_head, params, ext),
                    resolve_var,
                )
                .await
            }
            SingleHopStaticResult::File {
                path,
                meta,
                small_bytes: Some(raw_vec),
            } => {
                let content_type = detect_mime_type(
                    &path,
                    params.mime_types,
                    params.mime_types_explicit,
                    params.default_type,
                )
                .to_owned();
                if ssi_active
                    && ext.ssi.is_some_and(|s| {
                        crate::ssi::ssi_matches_content_type(&content_type, &s.types)
                    })
                {
                    return Self::serve_file(
                        session,
                        &path,
                        &meta,
                        None,
                        (is_head, params, ext),
                        resolve_var,
                    )
                    .await;
                }
                let file_len = meta.len();
                let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
                let mtime_secs = mtime
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or(Duration::ZERO)
                    .as_secs();
                let etag_str = format!("\"{mtime_secs:x}-{file_len:x}\"");
                let etag_hv = HeaderValue::from_str(&etag_str).ok();
                let last_modified_hv =
                    format_http_date(mtime).and_then(|s| HeaderValue::from_str(&s).ok());
                let raw_bytes = Bytes::from(raw_vec);

                let comp_cfg = &params.policy.compression;
                let base_mime = content_type.split(';').next().unwrap_or("").trim();
                let gzip_body = if comp_cfg.gzip
                    && raw_bytes.len() >= comp_cfg.gzip_min_length
                    && mime_matches_gzip_types(base_mime, &comp_cfg.gzip_types)
                {
                    compress_full_body(ContentEncoding::Gzip, comp_cfg.gzip_comp_level, &raw_bytes)
                        .map(|gz| (comp_cfg.gzip_comp_level, gz))
                } else {
                    None
                };

                let total_bytes =
                    raw_bytes.len() + gzip_body.as_ref().map_or(0, |(_, gz)| gz.len());
                let asset = CachedStaticAsset {
                    body: raw_bytes,
                    gzip_body,
                    etag_str,
                    etag_hv,
                    last_modified_hv,
                    content_type,
                    source_mtime: meta.modified().ok(),
                    #[cfg(unix)]
                    source_dev: {
                        use std::os::unix::fs::MetadataExt;
                        meta.dev()
                    },
                    #[cfg(unix)]
                    source_ino: {
                        use std::os::unix::fs::MetadataExt;
                        meta.ino()
                    },
                    #[cfg(unix)]
                    source_ctime: {
                        use std::os::unix::fs::MetadataExt;
                        (meta.ctime(), meta.ctime_nsec())
                    },
                    source_len: meta.len(),
                    inserted_at: Instant::now(),
                    total_bytes,
                };
                if let (Some(cache), Some(key)) = (params.static_cache, cache_key) {
                    cache.insert(key, asset.clone());
                }
                Self::serve_cached_asset(session, &asset, is_head, params, ext, resolve_var).await
            }
            SingleHopStaticResult::File {
                path,
                meta,
                small_bytes: None,
            } => {
                Self::serve_file(
                    session,
                    &path,
                    &meta,
                    None,
                    (is_head, params, ext),
                    resolve_var,
                )
                .await
            }
        }
    }

    async fn serve_cached_asset<'a, F>(
        session: &mut Session,
        asset: &CachedStaticAsset,
        is_head: bool,
        params: &StaticServeParams<'a>,
        ext: &StaticServeExtOptions<'a>,
        resolve_var: &F,
    ) -> PingoraResult<StaticOutcome>
    where
        F: Fn(&str) -> Option<Cow<'a, str>>,
    {
        let emit_etag = params.cfg.etag.unwrap_or(true);
        let policy = params.policy;
        let asset_mtime_secs = asset
            .last_modified_hv
            .as_ref()
            .and_then(|hv| hv.to_str().ok())
            .and_then(parse_http_date_unix_any)
            .and_then(|ts| u64::try_from(ts).ok());

        if evaluate_not_modified(
            &session.req_header().headers,
            emit_etag,
            &asset.etag_str,
            asset_mtime_secs,
        ) {
            let mut hdrs = Vec::with_capacity(2);
            if emit_etag && let Some(ref hv) = asset.etag_hv {
                hdrs.push((header::ETAG, hv.clone()));
            }
            if let Some(ref hv) = asset.last_modified_hv {
                hdrs.push((header::LAST_MODIFIED, hv.clone()));
            }
            LocalResponseWriter::write_buffered_with_ext(
                session,
                304,
                None,
                &hdrs,
                Bytes::new(),
                (policy, &ext.compression_ext),
                resolve_var,
            )
            .await?;
            return Ok(StaticOutcome::Served {
                status: 304,
                bytes_sent: 0,
            });
        }

        let mut resp = ResponseHeader::build(200, Some(8)).or_err(
            ErrorType::InternalError,
            "failed to build cached static ResponseHeader",
        )?;
        let _ = resp.insert_header(header::CONTENT_TYPE, asset.content_type.as_str());
        let _ = resp.insert_header(header::ACCEPT_RANGES, ACCEPT_RANGES_BYTES.clone());
        if emit_etag && let Some(ref hv) = asset.etag_hv {
            let _ = resp.insert_header(header::ETAG, hv.clone());
        }
        if let Some(ref hv) = asset.last_modified_hv {
            let _ = resp.insert_header(header::LAST_MODIFIED, hv.clone());
        }

        let mut scratch = String::new();
        policy.apply_headers(&mut resp, None, &mut scratch, resolve_var);
        if !ext.htaccess_headers.is_empty() {
            crate::htaccess::apply_htaccess_header_ops(&mut resp, 200, ext.htaccess_headers);
        }

        let mut final_body = asset.body.clone();
        let comp_cfg = &policy.compression;
        if !is_head
            && !final_body.is_empty()
            && (comp_cfg.gzip || comp_cfg.brotli || comp_cfg.zstd)
            && final_body.len() >= comp_cfg.gzip_min_length
        {
            let accept_enc = session
                .req_header()
                .headers
                .get(header::ACCEPT_ENCODING)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            if let Some(enc) = policy.select_compression_without_mutating(
                &resp,
                accept_enc.as_deref(),
                Some(final_body.len()),
            ) {
                let level = policy.comp_level_for(enc, &ext.compression_ext);
                if enc == ContentEncoding::Gzip
                    && let Some((cached_lvl, ref gz)) = asset.gzip_body
                    && cached_lvl == comp_cfg.gzip_comp_level
                {
                    ensure_vary_accept_encoding(&mut resp);
                    weaken_etag(&mut resp);
                    let _ = resp.insert_header(header::CONTENT_ENCODING, enc.as_header_value());
                    final_body = gz.clone();
                } else if let Some(compressed) = compress_full_body(enc, level, &final_body) {
                    ensure_vary_accept_encoding(&mut resp);
                    weaken_etag(&mut resp);
                    let _ = resp.insert_header(header::CONTENT_ENCODING, enc.as_header_value());
                    final_body = compressed;
                } else if comp_cfg.gzip_vary {
                    ensure_vary_accept_encoding(&mut resp);
                }
            } else if comp_cfg.gzip_vary && !resp.headers.contains_key(header::CONTENT_ENCODING) {
                let base_mime = asset.content_type.split(';').next().unwrap_or("").trim();
                if !base_mime.eq_ignore_ascii_case("text/event-stream")
                    && mime_matches_gzip_types(base_mime, &comp_cfg.gzip_types)
                {
                    ensure_vary_accept_encoding(&mut resp);
                }
            }
        }

        let trailers = if is_head {
            Vec::new()
        } else {
            policy.applicable_trailers(200, resolve_var)
        };
        let is_h2_with_trailers = session.is_http2() && !trailers.is_empty() && !is_head;
        let is_h11_chunked_with_trailers = !session.is_http2()
            && session.req_header().version == http::Version::HTTP_11
            && policy.chunked_transfer_encoding
            && !trailers.is_empty()
            && !is_head;
        if is_h2_with_trailers || is_h11_chunked_with_trailers {
            CompiledResponsePolicy::insert_trailer_declaration_header(&mut resp, &trailers);
        }

        if is_h11_chunked_with_trailers {
            resp.remove_header(&header::CONTENT_LENGTH);
            let _ = resp.insert_header("transfer-encoding", "chunked");
        } else {
            let _ = resp.set_content_length(final_body.len());
        }
        let no_body = is_head || (final_body.is_empty() && !is_h2_with_trailers);
        session
            .write_response_header(Box::new(resp), no_body)
            .await?;

        if no_body {
            if !is_head {
                session
                    .write_response_body(Some(Bytes::new()), true)
                    .await?;
            }
            return Ok(StaticOutcome::Served {
                status: 200,
                bytes_sent: 0,
            });
        }

        let len = final_body.len();
        if !final_body.is_empty() {
            write_paced_body(
                session,
                final_body,
                policy.limit_rate,
                policy.limit_rate_after,
                !is_h2_with_trailers,
            )
            .await?;
        }
        if is_h2_with_trailers {
            let mut trailer_map = HeaderMap::with_capacity(trailers.len());
            for (k, v) in trailers {
                trailer_map.append(k, v);
            }
            session
                .as_downstream_mut()
                .write_response_trailers(trailer_map)
                .await?;
        }
        Ok(StaticOutcome::Served {
            status: 200,
            bytes_sent: len,
        })
    }

    async fn serve_resolved_path<'a, F>(
        session: &mut Session,
        base_dir_str: &str,
        target_path: &Path,
        is_head: bool,
        params: &StaticServeParams<'a>,
        ext: &StaticServeExtOptions<'a>,
        resolve_var: &F,
    ) -> PingoraResult<StaticOutcome>
    where
        F: Fn(&str) -> Option<Cow<'a, str>>,
    {
        let cfg = params.cfg;
        let policy = params.policy;
        let Ok(meta) = tokio::fs::metadata(target_path).await else {
            let sent = LocalResponseWriter::write_sanitized_error(
                session,
                404,
                is_head,
                policy,
                resolve_var,
            )
            .await?;
            return Ok(StaticOutcome::Served {
                status: 404,
                bytes_sent: sent,
            });
        };

        if meta.is_dir() {
            let default_idx = [String::from("index.html")];
            let indexes: &[String] = if cfg.index.is_empty() {
                &default_idx
            } else {
                &cfg.index
            };
            let mut saw_forbidden_index = false;
            for idx_name in indexes {
                if idx_name.starts_with('/') {
                    return Ok(StaticOutcome::InternalRedirect(idx_name.clone()));
                }
                if idx_name.contains("..")
                    || idx_name.contains('\\')
                    || idx_name.contains('\0')
                    || crate::htaccess::is_hidden_ht_path(idx_name)
                {
                    saw_forbidden_index = true;
                    continue;
                }
                match resolve_contained_index_candidate(
                    base_dir_str,
                    target_path,
                    idx_name,
                    &cfg.disable_symlinks,
                )
                .await
                {
                    IndexResolution::ResolvedFile(canonical_idx, idx_meta) => {
                        return Self::serve_file(
                            session,
                            &canonical_idx,
                            &idx_meta,
                            None,
                            (is_head, params, ext),
                            resolve_var,
                        )
                        .await;
                    }
                    IndexResolution::Forbidden => {
                        saw_forbidden_index = true;
                    }
                    IndexResolution::NotFound => {}
                }
            }

            if cfg.autoindex && !saw_forbidden_index {
                return Self::serve_autoindex(
                    session,
                    target_path,
                    params.normalized_uri,
                    is_head,
                    policy,
                    ext,
                    resolve_var,
                )
                .await;
            }

            let sent = LocalResponseWriter::write_sanitized_error(
                session,
                403,
                is_head,
                policy,
                resolve_var,
            )
            .await?;
            return Ok(StaticOutcome::Served {
                status: 403,
                bytes_sent: sent,
            });
        }

        Self::serve_file(
            session,
            target_path,
            &meta,
            None,
            (is_head, params, ext),
            resolve_var,
        )
        .await
    }

    async fn serve_file<'a, F>(
        session: &mut Session,
        file_path: &Path,
        meta: &std::fs::Metadata,
        precompressed: Option<(&str, ContentEncoding, bool)>,
        serve_ctx: (bool, &StaticServeParams<'a>, &StaticServeExtOptions<'a>),
        resolve_var: &F,
    ) -> PingoraResult<StaticOutcome>
    where
        F: Fn(&str) -> Option<Cow<'a, str>>,
    {
        let (is_head, params, ext) = serve_ctx;
        let emit_etag = params.cfg.etag.unwrap_or(true);
        let mime_types = params.mime_types;
        let default_type = params.default_type;
        let policy = params.policy;
        let file_len = meta.len();
        let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
        let mtime_secs = mtime
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_secs();
        // Nginx ETag format: `"<mtime_hex>-<size_hex>"`
        let etag_val = format!("\"{mtime_secs:x}-{file_len:x}\"");
        let last_mod_str = format_http_date(mtime);
        let content_type = match precompressed {
            Some((ct, _, _)) => ct,
            None => detect_mime_type(
                file_path,
                mime_types,
                params.mime_types_explicit,
                default_type,
            ),
        };

        if precompressed.is_none()
            && !is_head
            && let Some(ssi_cfg) = ext.ssi
            && ssi_cfg.enabled
            && crate::ssi::ssi_matches_content_type(content_type, &ssi_cfg.types)
            && file_len <= crate::ssi::MAX_SSI_OUTPUT_BYTES as u64
            && let Ok(raw_bytes) = read_verified_static_file(file_path, meta).await
        {
            let doc_root_str = params
                .cfg
                .alias
                .as_deref()
                .or(params.cfg.root.as_deref())
                .unwrap_or(".");
            let doc_root_raw = Path::new(doc_root_str);
            let doc_root = tokio::fs::canonicalize(doc_root_raw)
                .await
                .unwrap_or_else(|_| doc_root_raw.to_path_buf());
            let cur_dir = file_path.parent().unwrap_or(&doc_root);
            let raw_text = String::from_utf8_lossy(&raw_bytes);
            let mut ssi_vars = BTreeMap::new();
            for key in [
                "uri",
                "args",
                "query_string",
                "is_args",
                "request_id",
                "host",
                "scheme",
                "remote_addr",
                "server_name",
                "request_uri",
            ] {
                if let Some(val) = resolve_var(key) {
                    ssi_vars.insert(key, val.into_owned());
                }
            }
            let disable_symlinks = !matches!(params.cfg.disable_symlinks, DisableSymlinks::Off);
            let allow_virtual = |uri: &str| {
                if crate::htaccess::is_hidden_ht_path(uri) {
                    return false;
                }
                ext.ssi_allow_virtual_uri
                    .as_ref()
                    .is_none_or(|auth| auth(uri))
            };
            let rendered = crate::ssi::process_ssi_async_hardened(
                &raw_text,
                &doc_root,
                cur_dir,
                ssi_cfg.silent_errors,
                disable_symlinks,
                &allow_virtual,
                &|k| ssi_vars.get(k).cloned(),
            )
            .await;
            let sent = LocalResponseWriter::write_buffered_with_htaccess(
                session,
                200,
                Some(content_type),
                &[],
                Bytes::from(rendered),
                (policy, &ext.compression_ext, ext.htaccess_headers),
                resolve_var,
            )
            .await?;
            return Ok(StaticOutcome::Served {
                status: 200,
                bytes_sent: sent,
            });
        }

        // Conditional `If-None-Match` / `If-Modified-Since` (`304 Not Modified`)
        if evaluate_not_modified(
            &session.req_header().headers,
            emit_etag,
            &etag_val,
            Some(mtime_secs),
        ) {
            let mut hdrs = Vec::with_capacity(2);
            if emit_etag && let Ok(hv) = HeaderValue::from_str(&etag_val) {
                hdrs.push((header::ETAG, hv));
            }
            if let Some(ref lm) = last_mod_str
                && let Ok(hv) = HeaderValue::from_str(lm)
            {
                hdrs.push((header::LAST_MODIFIED, hv));
            }
            LocalResponseWriter::write_buffered_with_ext(
                session,
                304,
                None,
                &hdrs,
                Bytes::new(),
                (policy, &ext.compression_ext),
                resolve_var,
            )
            .await?;
            return Ok(StaticOutcome::Served {
                status: 304,
                bytes_sent: 0,
            });
        }

        // Evaluate `Range` + `If-Range` (skipped for pre-compressed `*_static` assets).
        let range_hdr = if precompressed.is_some() {
            None
        } else {
            session
                .req_header()
                .headers
                .get(header::RANGE)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
        };
        let if_range_valid = evaluate_if_range(
            &session.req_header().headers,
            emit_etag,
            &etag_val,
            mtime_secs,
        );

        let range_plan = if if_range_valid
            && let Some(ref raw_range) = range_hdr
            && let Some(parsed) = parse_byte_ranges(raw_range, file_len)
        {
            match parsed {
                Ok(ranges) => Some(ranges),
                Err(()) => {
                    let cr = format!("bytes */{file_len}");
                    let mut extra = Vec::new();
                    if let Ok(hv) = HeaderValue::from_str(&cr) {
                        extra.push((header::CONTENT_RANGE, hv));
                    }
                    let sent = LocalResponseWriter::write_buffered_with_ext(
                        session,
                        416,
                        Some("text/plain"),
                        &extra,
                        Bytes::from_static(b"Range Not Satisfiable\n"),
                        (policy, &ext.compression_ext),
                        resolve_var,
                    )
                    .await?;
                    return Ok(StaticOutcome::Served {
                        status: 416,
                        bytes_sent: sent,
                    });
                }
            }
        } else {
            None
        };

        // Multi-range `206 Partial Content` (`Content-Type: multipart/byteranges; boundary=...`)
        if let Some(ref ranges) = range_plan
            && ranges.len() > 1
        {
            return Self::serve_multipart_ranges(
                session,
                &MultipartRangeSpec {
                    file_path,
                    file_meta: meta,
                    file_len,
                    mtime_secs,
                    emit_etag,
                    etag_val: &etag_val,
                    last_mod_str: last_mod_str.as_deref(),
                    content_type,
                    ranges,
                    is_head,
                },
                policy,
                &ext.compression_ext,
                resolve_var,
            )
            .await;
        }

        let (status, start_pos, send_len, content_range_hdr) = match range_plan {
            Some(ref single) if single.len() == 1 => {
                if let Some(&(start, end)) = single.first() {
                    let len = end.saturating_sub(start).saturating_add(1);
                    let cr = format!("bytes {start}-{end}/{file_len}");
                    (206_u16, start, len, Some(cr))
                } else {
                    (200_u16, 0_u64, file_len, None)
                }
            }
            _ => (200_u16, 0_u64, file_len, None),
        };

        let mut resp = ResponseHeader::build(status, Some(10)).or_err(
            ErrorType::InternalError,
            "failed to build static file ResponseHeader",
        )?;
        let _ = resp.insert_header(header::CONTENT_TYPE, content_type);
        let _ = resp.insert_header(header::ACCEPT_RANGES, "bytes");
        if emit_etag {
            let _ = resp.insert_header(header::ETAG, &etag_val);
        }
        if let Some(ref lm) = last_mod_str {
            let _ = resp.insert_header(header::LAST_MODIFIED, lm);
        }
        if let Some(ref cr) = content_range_hdr {
            let _ = resp.insert_header(header::CONTENT_RANGE, cr);
        }
        if let Some((_, enc, emit_vary)) = precompressed {
            let _ = resp.insert_header(header::CONTENT_ENCODING, enc.as_header_value());
            if emit_vary || policy.compression.gzip_vary {
                ensure_vary_accept_encoding(&mut resp);
            }
        }

        let known_usize = usize::try_from(send_len).ok();
        let stream_trailers = if is_head {
            Vec::new()
        } else {
            policy.applicable_trailers(status, resolve_var)
        };
        let emit_h2_trailers = session.is_http2() && !stream_trailers.is_empty() && !is_head;
        let mut compressor = LocalResponseWriter::begin_streaming_with_htaccess(
            session,
            resp,
            known_usize,
            is_head,
            (policy, &ext.compression_ext, ext.htaccess_headers),
            resolve_var,
        )
        .await?;

        if is_head || send_len == 0 {
            if !is_head {
                LocalResponseWriter::write_stream_chunk(
                    session,
                    &mut compressor,
                    Bytes::new(),
                    !emit_h2_trailers,
                )
                .await?;
                if emit_h2_trailers {
                    let mut trailer_map = HeaderMap::with_capacity(stream_trailers.len());
                    for (k, v) in stream_trailers {
                        trailer_map.append(k, v);
                    }
                    session
                        .as_downstream_mut()
                        .write_response_trailers(trailer_map)
                        .await?;
                }
            }
            return Ok(StaticOutcome::Served {
                status,
                bytes_sent: 0,
            });
        }

        let Ok(mut file) = open_verified_static_file(file_path, meta).await else {
            return Err(Error::explain(
                ErrorType::HTTPStatus(404),
                "static file disappeared before read",
            ));
        };
        if start_pos > 0 {
            file.seek(std::io::SeekFrom::Start(start_pos))
                .await
                .or_err(ErrorType::InternalError, "failed to seek static file")?;
        }

        let mut remaining = send_len;
        let mut total_sent = 0_usize;
        let rate_start = Instant::now();
        let stream_chunk_cap = if policy.limit_rate > 0 {
            usize::try_from(policy.limit_rate.clamp(4096, 32 * 1024)).unwrap_or(16 * 1024)
        } else {
            64 * 1024
        };

        while remaining > 0 {
            let to_read =
                usize::try_from(remaining.min(stream_chunk_cap as u64)).unwrap_or(stream_chunk_cap);
            let mut chunk = vec![0_u8; to_read];
            let n = file
                .read(&mut chunk)
                .await
                .or_err(ErrorType::InternalError, "failed reading static file chunk")?;
            if n == 0 {
                break;
            }
            chunk.truncate(n);
            remaining = remaining.saturating_sub(n as u64);
            let eos = remaining == 0 && !emit_h2_trailers;
            total_sent += LocalResponseWriter::write_stream_chunk(
                session,
                &mut compressor,
                Bytes::from(chunk),
                eos,
            )
            .await?;
            if let Some(delay) = compute_rate_limit_delay(
                total_sent as u64,
                policy.limit_rate,
                policy.limit_rate_after,
                rate_start.elapsed(),
            ) {
                tokio::time::sleep(delay).await;
            }
        }

        if remaining > 0 || emit_h2_trailers {
            total_sent += LocalResponseWriter::write_stream_chunk(
                session,
                &mut compressor,
                Bytes::new(),
                !emit_h2_trailers,
            )
            .await?;
            if emit_h2_trailers {
                let mut trailer_map = HeaderMap::with_capacity(stream_trailers.len());
                for (k, v) in stream_trailers {
                    trailer_map.append(k, v);
                }
                session
                    .as_downstream_mut()
                    .write_response_trailers(trailer_map)
                    .await?;
            }
        }

        Ok(StaticOutcome::Served {
            status,
            bytes_sent: total_sent,
        })
    }

    async fn serve_multipart_ranges<'a, F>(
        session: &mut Session,
        spec: &MultipartRangeSpec<'_>,
        policy: &CompiledResponsePolicy,
        comp_ext: &CompressionExtConfig,
        resolve_var: &F,
    ) -> PingoraResult<StaticOutcome>
    where
        F: Fn(&str) -> Option<Cow<'a, str>>,
    {
        let file_path = spec.file_path;
        let file_len = spec.file_len;
        let mtime_secs = spec.mtime_secs;
        let emit_etag = spec.emit_etag;
        let etag_val = spec.etag_val;
        let last_mod_str = spec.last_mod_str;
        let content_type = spec.content_type;
        let ranges = spec.ranges;
        let is_head = spec.is_head;
        static MULTIPART_BOUNDARY_SEQ: AtomicU64 = AtomicU64::new(1);
        let b_seq = MULTIPART_BOUNDARY_SEQ.fetch_add(1, Ordering::Relaxed);
        let boundary = format!("nginora{mtime_secs:x}{file_len:x}{b_seq:x}");
        let closing = format!("--{boundary}--\r\n");

        let mut part_headers = Vec::with_capacity(ranges.len());
        let mut total_len = closing.len() as u64;
        for &(start, end) in ranges {
            let part_hdr = format!(
                "--{boundary}\r\nContent-Type: {content_type}\r\nContent-Range: bytes {start}-{end}/{file_len}\r\n\r\n"
            );
            let payload_len = end.saturating_sub(start).saturating_add(1);
            total_len = total_len
                .saturating_add(part_hdr.len() as u64)
                .saturating_add(payload_len)
                .saturating_add(2);
            part_headers.push((part_hdr, start, payload_len));
        }

        let mut resp = ResponseHeader::build(206, Some(8)).or_err(
            ErrorType::InternalError,
            "failed to build multipart/byteranges ResponseHeader",
        )?;
        let multipart_ct = format!("multipart/byteranges; boundary={boundary}");
        let _ = resp.insert_header(header::CONTENT_TYPE, &multipart_ct);
        let _ = resp.insert_header(header::ACCEPT_RANGES, "bytes");
        if emit_etag {
            let _ = resp.insert_header(header::ETAG, etag_val);
        }
        if let Some(lm) = last_mod_str {
            let _ = resp.insert_header(header::LAST_MODIFIED, lm);
        }

        let known_usize = usize::try_from(total_len).ok();
        let mut compressor = LocalResponseWriter::begin_streaming_with_ext(
            session,
            resp,
            known_usize,
            is_head,
            policy,
            comp_ext,
            resolve_var,
        )
        .await?;

        if is_head {
            return Ok(StaticOutcome::Served {
                status: 206,
                bytes_sent: 0,
            });
        }

        let Ok(mut file) = open_verified_static_file(file_path, spec.file_meta).await else {
            return Err(Error::explain(
                ErrorType::HTTPStatus(404),
                "static file disappeared before multipart range read",
            ));
        };

        let mut total_sent = 0_usize;
        for (part_hdr, start_pos, mut remaining) in part_headers {
            total_sent += LocalResponseWriter::write_stream_chunk(
                session,
                &mut compressor,
                Bytes::from(part_hdr),
                false,
            )
            .await?;

            file.seek(std::io::SeekFrom::Start(start_pos))
                .await
                .or_err(ErrorType::InternalError, "failed to seek static file")?;

            while remaining > 0 {
                let to_read = usize::try_from(remaining.min(64 * 1024)).unwrap_or(64 * 1024);
                let mut chunk = vec![0_u8; to_read];
                let n = file
                    .read(&mut chunk)
                    .await
                    .or_err(ErrorType::InternalError, "failed reading range chunk")?;
                if n == 0 {
                    break;
                }
                chunk.truncate(n);
                remaining = remaining.saturating_sub(n as u64);
                total_sent += LocalResponseWriter::write_stream_chunk(
                    session,
                    &mut compressor,
                    Bytes::from(chunk),
                    false,
                )
                .await?;
            }

            total_sent += LocalResponseWriter::write_stream_chunk(
                session,
                &mut compressor,
                Bytes::from_static(b"\r\n"),
                false,
            )
            .await?;
        }

        total_sent += LocalResponseWriter::write_stream_chunk(
            session,
            &mut compressor,
            Bytes::from(closing),
            true,
        )
        .await?;

        Ok(StaticOutcome::Served {
            status: 206,
            bytes_sent: total_sent,
        })
    }

    async fn serve_autoindex<'a, F>(
        session: &mut Session,
        dir_path: &Path,
        normalized_uri: &str,
        is_head: bool,
        policy: &CompiledResponsePolicy,
        ext: &StaticServeExtOptions<'_>,
        resolve_var: &F,
    ) -> PingoraResult<StaticOutcome>
    where
        F: Fn(&str) -> Option<Cow<'a, str>>,
    {
        let opts = ext.autoindex_options;
        let comp_ext = &ext.compression_ext;
        let dir_owned = dir_path.to_path_buf();
        let need_localtime = opts.localtime;
        let Ok(Ok((entries, tz_offset))) = tokio::task::spawn_blocking(move || {
            let entries = collect_autoindex_entries_sync(&dir_owned)?;
            let offset = if need_localtime {
                detect_local_utc_offset()
            } else {
                time::UtcOffset::UTC
            };
            Ok::<_, std::io::Error>((entries, offset))
        })
        .await
        else {
            let sent = LocalResponseWriter::write_sanitized_error(
                session,
                403,
                is_head,
                policy,
                resolve_var,
            )
            .await?;
            return Ok(StaticOutcome::Served {
                status: 403,
                bytes_sent: sent,
            });
        };

        let (ct, body) = render_autoindex_listing(normalized_uri, &entries, opts, tz_offset);
        let sent = LocalResponseWriter::write_buffered_with_htaccess(
            session,
            200,
            Some(ct),
            &[],
            Bytes::from(body),
            (policy, comp_ext, ext.htaccess_headers),
            resolve_var,
        )
        .await?;
        Ok(StaticOutcome::Served {
            status: 200,
            bytes_sent: sent,
        })
    }
}

#[derive(Debug)]
enum ContainedPathResolution {
    Resolved(PathBuf),
    NotFound,
    Forbidden,
}

#[derive(Debug)]
enum IndexResolution {
    ResolvedFile(PathBuf, std::fs::Metadata),
    NotFound,
    Forbidden,
}

/// Checks a single filesystem entry against `disable_symlinks` (`NGN-SEC-004`).
fn check_component_symlink_policy(
    entry_path: &Path,
    canonical_from: Option<&Path>,
    policy: &DisableSymlinks,
) -> Result<std::fs::Metadata, ContainedPathResolution> {
    let lstat = std::fs::symlink_metadata(entry_path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            ContainedPathResolution::Forbidden
        } else {
            ContainedPathResolution::NotFound
        }
    })?;

    if !lstat.file_type().is_symlink() {
        return Ok(lstat);
    }

    // If `from=<prefix>` is configured and `entry_path` is strictly above `canonical_from`, allow.
    if let Some(from_dir) = canonical_from
        && !entry_path.starts_with(from_dir)
    {
        return std::fs::metadata(entry_path).map_err(|_| ContainedPathResolution::NotFound);
    }

    match policy {
        DisableSymlinks::Off => {
            std::fs::metadata(entry_path).map_err(|_| ContainedPathResolution::NotFound)
        }
        DisableSymlinks::On { .. } => Err(ContainedPathResolution::Forbidden),
        DisableSymlinks::IfNotOwner { .. } => {
            let target_meta =
                std::fs::metadata(entry_path).map_err(|_| ContainedPathResolution::Forbidden)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if lstat.uid() != target_meta.uid() {
                    return Err(ContainedPathResolution::Forbidden);
                }
            }
            Ok(target_meta)
        }
    }
}

fn open_verified_static_file_sync(
    path: &Path,
    expected: &std::fs::Metadata,
) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC);
    }
    let file = options.open(path)?;
    let opened = file.metadata()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened.dev() != expected.dev() || opened.ino() != expected.ino() {
            return Err(std::io::Error::other(
                "static file changed after containment validation",
            ));
        }
    }
    #[cfg(not(unix))]
    if !opened.is_file()
        || opened.len() != expected.len()
        || opened.modified()? != expected.modified()?
    {
        return Err(std::io::Error::other(
            "static file changed after containment validation",
        ));
    }
    if !opened.is_file() {
        return Err(std::io::Error::other(
            "static path is no longer a regular file",
        ));
    }
    Ok(file)
}

async fn open_verified_static_file(
    path: &Path,
    expected: &std::fs::Metadata,
) -> std::io::Result<tokio::fs::File> {
    let path = path.to_path_buf();
    let expected = expected.clone();
    tokio::task::spawn_blocking(move || open_verified_static_file_sync(&path, &expected))
        .await
        .map_err(|err| std::io::Error::other(format!("static file open task failed: {err}")))?
        .map(tokio::fs::File::from_std)
}

async fn read_verified_static_file(
    path: &Path,
    expected: &std::fs::Metadata,
) -> std::io::Result<Vec<u8>> {
    let file = open_verified_static_file(path, expected).await?;
    let mut bytes =
        Vec::with_capacity(usize::try_from(expected.len()).unwrap_or(STATIC_CACHE_MAX_FILE_BYTES));
    file.take(expected.len().saturating_add(1))
        .read_to_end(&mut bytes)
        .await?;
    if bytes.len() as u64 > expected.len() {
        return Err(std::io::Error::other(
            "static file grew after containment validation",
        ));
    }
    Ok(bytes)
}

fn verify_walk_and_containment_sync(
    base_owned: &Path,
    start_dir: &Path,
    rel_path: &Path,
    policy: &DisableSymlinks,
) -> ContainedPathResolution {
    let canonical_from: Option<PathBuf> = match policy {
        DisableSymlinks::Off => None,
        DisableSymlinks::On { from } | DisableSymlinks::IfNotOwner { from } => {
            from.as_deref().and_then(|p| std::fs::canonicalize(p).ok())
        }
    };

    // Check `base_owned` itself when symlink checking is enabled (unless `from` is deeper than `base_owned`).
    if !matches!(policy, DisableSymlinks::Off)
        && let Err(res) =
            check_component_symlink_policy(base_owned, canonical_from.as_deref(), policy)
    {
        return res;
    }

    let Ok(canonical_base) = std::fs::canonicalize(base_owned) else {
        return ContainedPathResolution::NotFound;
    };

    let mut cur = if start_dir == base_owned {
        canonical_base.clone()
    } else {
        match std::fs::canonicalize(start_dir) {
            Ok(c) if c.starts_with(&canonical_base) => c,
            Ok(_) => return ContainedPathResolution::Forbidden,
            Err(_) => return ContainedPathResolution::NotFound,
        }
    };

    for comp in rel_path.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => {
                cur.push(seg);
                if let Err(res) =
                    check_component_symlink_policy(&cur, canonical_from.as_deref(), policy)
                {
                    return res;
                }
            }
            _ => return ContainedPathResolution::Forbidden,
        }
    }

    let Ok(canonical_target) = std::fs::canonicalize(&cur) else {
        return ContainedPathResolution::NotFound;
    };
    if canonical_target.starts_with(&canonical_base) {
        ContainedPathResolution::Resolved(canonical_target)
    } else {
        ContainedPathResolution::Forbidden
    }
}

struct MultipartRangeSpec<'a> {
    file_path: &'a Path,
    file_meta: &'a std::fs::Metadata,
    file_len: u64,
    mtime_secs: u64,
    emit_etag: bool,
    etag_val: &'a str,
    last_mod_str: Option<&'a str>,
    content_type: &'a str,
    ranges: &'a [(u64, u64)],
    is_head: bool,
}

enum SingleHopStaticResult {
    File {
        path: PathBuf,
        meta: std::fs::Metadata,
        small_bytes: Option<Vec<u8>>,
    },
    PreCompressedFile {
        disk_path: PathBuf,
        virtual_path: PathBuf,
        meta: std::fs::Metadata,
        encoding: ContentEncoding,
        emit_vary: bool,
    },
    DirectoryRedirect,
    DirWithoutIndex {
        dir_path: PathBuf,
        saw_forbidden_index: bool,
    },
    InternalRedirect(String),
    NotFound,
    Forbidden,
}

#[derive(Clone, Copy)]
struct StaticCompCandidate {
    encoding: ContentEncoding,
    emit_vary: bool,
}

fn has_any_static_compression(ext: &CompressionExtConfig) -> bool {
    !matches!(ext.zstd_static, StaticCompressionMode::Off)
        || !matches!(ext.brotli_static, StaticCompressionMode::Off)
        || !matches!(ext.gzip_static, StaticCompressionMode::Off)
}

fn accept_encoding_allows(accept_encoding: Option<&str>, target: &str) -> bool {
    let Some(ae) = accept_encoding else {
        return false;
    };
    let mut matched_q: Option<f32> = None;
    let mut wildcard_q: Option<f32> = None;
    for part in ae.split(',') {
        let mut segments = part.trim().split(';');
        let Some(alg) = segments.next().map(str::trim) else {
            continue;
        };
        let mut q = 1.0_f32;
        for param in segments {
            if let Some(q_str) = param.trim().strip_prefix("q=")
                && let Ok(parsed) = q_str.parse::<f32>()
            {
                q = parsed.clamp(0.0, 1.0);
            }
        }
        if alg.eq_ignore_ascii_case(target) {
            matched_q = Some(q);
        } else if alg == "*" {
            wildcard_q = Some(q);
        }
    }
    matched_q.or(wildcard_q).is_some_and(|q| q > 0.0)
}

fn select_static_compression_candidates(
    ext: &CompressionExtConfig,
    accept_encoding: Option<&str>,
) -> Vec<StaticCompCandidate> {
    let mut out = Vec::with_capacity(3);
    let specs = [
        (ext.zstd_static, ContentEncoding::Zstd, "zstd"),
        (ext.brotli_static, ContentEncoding::Brotli, "br"),
        (ext.gzip_static, ContentEncoding::Gzip, "gzip"),
    ];
    for (mode, encoding, token) in specs {
        match mode {
            StaticCompressionMode::Off => {}
            StaticCompressionMode::On => {
                if accept_encoding_allows(accept_encoding, token) {
                    out.push(StaticCompCandidate {
                        encoding,
                        emit_vary: true,
                    });
                }
            }
            StaticCompressionMode::Always => {
                out.push(StaticCompCandidate {
                    encoding,
                    emit_vary: false,
                });
            }
        }
    }
    out
}

fn try_resolve_static_sibling_sync(
    base_owned: &Path,
    start_dir: &Path,
    rel_uncompressed: &Path,
    policy: &DisableSymlinks,
    candidates: &[StaticCompCandidate],
) -> Option<(PathBuf, std::fs::Metadata, StaticCompCandidate)> {
    if candidates.is_empty() {
        return None;
    }
    let rel_str = rel_uncompressed.to_str()?;
    if rel_str.is_empty() {
        return None;
    }
    for cand in candidates {
        let sib_rel_str = format!("{rel_str}.{}", cand.encoding.file_extension());
        let sib_rel = Path::new(&sib_rel_str);
        if let ContainedPathResolution::Resolved(canon_sib) =
            verify_walk_and_containment_sync(base_owned, start_dir, sib_rel, policy)
            && let Ok(meta) = std::fs::metadata(&canon_sib)
            && meta.is_file()
        {
            return Some((canon_sib, meta, *cand));
        }
    }
    None
}

struct SingleHopOptions<'a> {
    disable_symlinks: &'a DisableSymlinks,
    indexes: &'a [String],
    allow_small_read: bool,
    static_comp_candidates: &'a [StaticCompCandidate],
}

async fn resolve_and_read_single_hop(
    base_dir: &str,
    location_prefix: &str,
    normalized_uri: &str,
    is_alias: bool,
    opts: SingleHopOptions<'_>,
) -> SingleHopStaticResult {
    if crate::htaccess::is_hidden_ht_path(normalized_uri) {
        return SingleHopStaticResult::Forbidden;
    }
    let disable_symlinks = opts.disable_symlinks;
    let indexes = opts.indexes;
    let allow_small_read = opts.allow_small_read;
    let static_comp_candidates = opts.static_comp_candidates;
    let rel_raw = if is_alias {
        normalized_uri
            .strip_prefix(location_prefix)
            .unwrap_or(normalized_uri)
    } else {
        normalized_uri
    };
    let rel_trimmed = rel_raw.trim_start_matches('/');
    let rel_path_check = Path::new(rel_trimmed);
    for comp in rel_path_check.components() {
        if !matches!(comp, Component::Normal(_) | Component::CurDir) {
            return SingleHopStaticResult::Forbidden;
        }
    }

    let base_owned = PathBuf::from(base_dir);
    let rel_owned = PathBuf::from(rel_trimmed);
    let policy = disable_symlinks.clone();
    let idx_list: Vec<String> = if indexes.is_empty() {
        vec![String::from("index.html")]
    } else {
        indexes.to_vec()
    };
    let ends_with_slash = normalized_uri.ends_with('/');
    let comp_candidates = static_comp_candidates.to_vec();

    tokio::task::spawn_blocking(move || {
        let resolved =
            match verify_walk_and_containment_sync(&base_owned, &base_owned, &rel_owned, &policy) {
                ContainedPathResolution::Resolved(p) => p,
                ContainedPathResolution::Forbidden => return SingleHopStaticResult::Forbidden,
                ContainedPathResolution::NotFound => {
                    if !ends_with_slash
                        && let Some((sib_path, sib_meta, cand)) = try_resolve_static_sibling_sync(
                            &base_owned,
                            &base_owned,
                            &rel_owned,
                            &policy,
                            &comp_candidates,
                        )
                    {
                        return SingleHopStaticResult::PreCompressedFile {
                            disk_path: sib_path,
                            virtual_path: base_owned.join(&rel_owned),
                            meta: sib_meta,
                            encoding: cand.encoding,
                            emit_vary: cand.emit_vary,
                        };
                    }
                    return SingleHopStaticResult::NotFound;
                }
            };

        let Ok(meta) = std::fs::metadata(&resolved) else {
            return SingleHopStaticResult::NotFound;
        };

        if meta.is_dir() && !ends_with_slash {
            return SingleHopStaticResult::DirectoryRedirect;
        }

        let (file_path, file_meta) = if meta.is_dir() {
            let mut saw_forbidden = false;
            let mut chosen: Option<(PathBuf, std::fs::Metadata)> = None;
            for idx_name in &idx_list {
                if idx_name.starts_with('/') {
                    return SingleHopStaticResult::InternalRedirect(idx_name.clone());
                }
                if idx_name.contains("..")
                    || idx_name.contains('\\')
                    || idx_name.contains('\0')
                    || crate::htaccess::is_hidden_ht_path(idx_name)
                {
                    saw_forbidden = true;
                    continue;
                }
                let idx_rel = Path::new(idx_name);
                if idx_rel
                    .components()
                    .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
                {
                    saw_forbidden = true;
                    continue;
                }
                if let Some((sib_path, sib_meta, cand)) = try_resolve_static_sibling_sync(
                    &base_owned,
                    &resolved,
                    idx_rel,
                    &policy,
                    &comp_candidates,
                ) {
                    return SingleHopStaticResult::PreCompressedFile {
                        disk_path: sib_path,
                        virtual_path: resolved.join(idx_rel),
                        meta: sib_meta,
                        encoding: cand.encoding,
                        emit_vary: cand.emit_vary,
                    };
                }
                match verify_walk_and_containment_sync(&base_owned, &resolved, idx_rel, &policy) {
                    ContainedPathResolution::Resolved(canon_idx) => {
                        if let Ok(m) = std::fs::metadata(&canon_idx)
                            && m.is_file()
                        {
                            chosen = Some((canon_idx, m));
                            break;
                        }
                    }
                    ContainedPathResolution::Forbidden => saw_forbidden = true,
                    ContainedPathResolution::NotFound => {}
                }
            }
            match chosen {
                Some(pair) => pair,
                None => {
                    return SingleHopStaticResult::DirWithoutIndex {
                        dir_path: resolved,
                        saw_forbidden_index: saw_forbidden,
                    };
                }
            }
        } else {
            if let Some((sib_path, sib_meta, cand)) = try_resolve_static_sibling_sync(
                &base_owned,
                &base_owned,
                &rel_owned,
                &policy,
                &comp_candidates,
            ) {
                return SingleHopStaticResult::PreCompressedFile {
                    disk_path: sib_path,
                    virtual_path: resolved,
                    meta: sib_meta,
                    encoding: cand.encoding,
                    emit_vary: cand.emit_vary,
                };
            }
            (resolved, meta)
        };

        let small_bytes = if allow_small_read
            && file_meta.len() <= STATIC_CACHE_MAX_FILE_BYTES as u64
        {
            open_verified_static_file_sync(&file_path, &file_meta)
                .and_then(|file| {
                    let mut bytes = Vec::with_capacity(
                        usize::try_from(file_meta.len()).unwrap_or(STATIC_CACHE_MAX_FILE_BYTES),
                    );
                    let mut limited = std::io::Read::take(file, file_meta.len().saturating_add(1));
                    std::io::Read::read_to_end(&mut limited, &mut bytes)?;
                    if bytes.len() as u64 > file_meta.len() {
                        return Err(std::io::Error::other(
                            "static file grew after containment validation",
                        ));
                    }
                    Ok(bytes)
                })
                .ok()
        } else {
            None
        };

        SingleHopStaticResult::File {
            path: file_path,
            meta: file_meta,
            small_bytes,
        }
    })
    .await
    .unwrap_or(SingleHopStaticResult::NotFound)
}

/// Resolves `normalized_uri` against `base_dir` (`root` or `alias`) on `spawn_blocking`, enforcing
/// `disable_symlinks` (`NGN-SEC-004`) and canonical root containment (`canonical_target.starts_with(&canonical_base)`).
async fn resolve_contained_path(
    base_dir: &str,
    location_prefix: &str,
    normalized_uri: &str,
    is_alias: bool,
    disable_symlinks: &DisableSymlinks,
) -> ContainedPathResolution {
    let rel_raw = if is_alias {
        normalized_uri
            .strip_prefix(location_prefix)
            .unwrap_or(normalized_uri)
    } else {
        normalized_uri
    };
    let rel_trimmed = rel_raw.trim_start_matches('/');

    // Reject any `..` or root/prefix components before touching filesystem.
    let rel_path_check = Path::new(rel_trimmed);
    for comp in rel_path_check.components() {
        if !matches!(comp, Component::Normal(_) | Component::CurDir) {
            return ContainedPathResolution::Forbidden;
        }
    }

    let base_owned = PathBuf::from(base_dir);
    let rel_owned = PathBuf::from(rel_trimmed);
    let policy = disable_symlinks.clone();

    tokio::task::spawn_blocking(move || {
        verify_walk_and_containment_sync(&base_owned, &base_owned, &rel_owned, &policy)
    })
    .await
    .unwrap_or(ContainedPathResolution::NotFound)
}

/// Resolves a directory `index` candidate on `spawn_blocking`, enforcing `disable_symlinks` (`NGN-SEC-004`)
/// and canonical root containment (`NGN-SEC-035`) so symlinked `index.html` files cannot escape `root`/`alias`.
async fn resolve_contained_index_candidate(
    base_dir: &str,
    target_dir: &Path,
    idx_name: &str,
    disable_symlinks: &DisableSymlinks,
) -> IndexResolution {
    let idx_rel = Path::new(idx_name);
    for comp in idx_rel.components() {
        if !matches!(comp, Component::Normal(_) | Component::CurDir) {
            return IndexResolution::Forbidden;
        }
    }
    let base_owned = PathBuf::from(base_dir);
    let dir_owned = target_dir.to_path_buf();
    let idx_owned = PathBuf::from(idx_name);
    let policy = disable_symlinks.clone();

    tokio::task::spawn_blocking(move || {
        match verify_walk_and_containment_sync(&base_owned, &dir_owned, &idx_owned, &policy) {
            ContainedPathResolution::Resolved(canonical_idx) => {
                match std::fs::metadata(&canonical_idx) {
                    Ok(meta) if meta.is_file() => {
                        IndexResolution::ResolvedFile(canonical_idx, meta)
                    }
                    _ => IndexResolution::NotFound,
                }
            }
            ContainedPathResolution::Forbidden => IndexResolution::Forbidden,
            ContainedPathResolution::NotFound => IndexResolution::NotFound,
        }
    })
    .await
    .unwrap_or(IndexResolution::NotFound)
}

fn etag_matches(if_none_match: &str, current_etag: &str) -> bool {
    let stripped_cur = current_etag.strip_prefix("W/").unwrap_or(current_etag);
    for item in if_none_match.split(',') {
        let tok = item.trim();
        if tok == "*" {
            return true;
        }
        let stripped_tok = tok.strip_prefix("W/").unwrap_or(tok);
        if stripped_tok == stripped_cur {
            return true;
        }
    }
    false
}

/// Evaluates `If-None-Match` and `If-Modified-Since` per RFC 9110 §13.1.3 / §13.2.2.
///
/// When `If-None-Match` is present (and `emit_etag` is `true`), `If-Modified-Since` is ignored.
fn evaluate_not_modified(
    headers: &http::HeaderMap,
    emit_etag: bool,
    current_etag: &str,
    mtime_secs: Option<u64>,
) -> bool {
    if emit_etag
        && let Some(inm) = headers
            .get(header::IF_NONE_MATCH)
            .and_then(|v| v.to_str().ok())
    {
        return etag_matches(inm, current_etag);
    }
    if let Some(mtime) = mtime_secs
        && let Some(ims_raw) = headers
            .get(header::IF_MODIFIED_SINCE)
            .and_then(|v| v.to_str().ok())
        && let Some(ims_unix) = parse_http_date_unix_any(ims_raw)
        && ims_unix >= 0
    {
        return mtime <= ims_unix as u64;
    }
    false
}

/// Validates `If-Range` against the current strong ETag or HTTP-date `Last-Modified` timestamp.
/// Returns `true` if `Range` may be honored (`206`/`416`), or `false` to fall back to `200`.
fn evaluate_if_range(
    headers: &http::HeaderMap,
    emit_etag: bool,
    current_etag: &str,
    mtime_secs: u64,
) -> bool {
    let Some(raw) = headers.get(header::IF_RANGE).and_then(|v| v.to_str().ok()) else {
        return true;
    };
    let val = raw.trim();
    if val.is_empty() {
        return false;
    }
    if val.starts_with("W/") {
        return false;
    }
    if val.starts_with('"') {
        return emit_etag && !current_etag.starts_with("W/") && val == current_etag;
    }
    matches!(parse_http_date_unix_any(val), Some(ts) if ts >= 0 && (ts as u64) == mtime_secs)
}

/// Parses RFC 9110 HTTP-date formats:
/// - IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`)
/// - RFC 850 (`Sunday, 06-Nov-94 08:49:37 GMT`)
/// - ANSI C `asctime()` (`Sun Nov  6 08:49:37 1994`)
#[must_use]
pub fn parse_http_date_unix_any(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    if let Some((_, after_comma)) = trimmed.split_once(',') {
        let mut parts = after_comma.split_whitespace();
        let first = parts.next()?;
        if first.contains('-') {
            // RFC 850: `06-Nov-94 08:49:37 GMT`
            let mut dmy = first.split('-');
            let day: u8 = dmy.next()?.parse().ok()?;
            let month = parse_http_month(dmy.next()?)?;
            let yy: i32 = dmy.next()?.parse().ok()?;
            if dmy.next().is_some() {
                return None;
            }
            let year = if yy >= 70 { 1900 + yy } else { 2000 + yy };
            let hms = parts.next()?;
            let tz = parts.next()?;
            if (!tz.eq_ignore_ascii_case("GMT") && !tz.eq_ignore_ascii_case("UTC"))
                || parts.next().is_some()
            {
                return None;
            }
            return build_unix_ts(year, month, day, hms);
        }
        // IMF-fixdate: `06 Nov 1994 08:49:37 GMT`
        let day: u8 = first.parse().ok()?;
        let month = parse_http_month(parts.next()?)?;
        let year: i32 = parts.next()?.parse().ok()?;
        let hms = parts.next()?;
        let tz = parts.next()?;
        if (!tz.eq_ignore_ascii_case("GMT") && !tz.eq_ignore_ascii_case("UTC"))
            || parts.next().is_some()
        {
            return None;
        }
        return build_unix_ts(year, month, day, hms);
    }

    // ANSI C asctime(): `Sun Nov  6 08:49:37 1994`
    let mut parts = trimmed.split_whitespace();
    let _weekday = parts.next()?;
    let month = parse_http_month(parts.next()?)?;
    let day: u8 = parts.next()?.parse().ok()?;
    let hms = parts.next()?;
    let year: i32 = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    build_unix_ts(year, month, day, hms)
}

fn parse_http_month(month_str: &str) -> Option<time::Month> {
    match month_str {
        "Jan" => Some(time::Month::January),
        "Feb" => Some(time::Month::February),
        "Mar" => Some(time::Month::March),
        "Apr" => Some(time::Month::April),
        "May" => Some(time::Month::May),
        "Jun" => Some(time::Month::June),
        "Jul" => Some(time::Month::July),
        "Aug" => Some(time::Month::August),
        "Sep" => Some(time::Month::September),
        "Oct" => Some(time::Month::October),
        "Nov" => Some(time::Month::November),
        "Dec" => Some(time::Month::December),
        _ => None,
    }
}

fn build_unix_ts(year: i32, month: time::Month, day: u8, hms: &str) -> Option<i64> {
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

/// Maximum number of byte ranges permitted in a single `Range` header (Range-DoS defense).
pub const MAX_MULTI_BYTE_RANGES: usize = 32;

/// Parses single and multi-range `Range: bytes=0-9,20-29` headers against `file_len`.
///
/// Returns `None` if syntactically invalid or exceeding [`MAX_MULTI_BYTE_RANGES`] (falls back to `200 OK`),
/// `Some(Err(()))` if unsatisfiable (`416 Range Not Satisfiable`), or `Some(Ok(ranges))`.
fn parse_byte_ranges(raw: &str, file_len: u64) -> Option<Result<Vec<(u64, u64)>, ()>> {
    let spec = raw.trim().strip_prefix("bytes=")?.trim();
    if spec.is_empty() {
        return None;
    }
    let mut ranges = Vec::new();
    let mut saw_unsatisfiable = false;
    let mut total_bytes: u64 = 0;

    for part in spec.split(',') {
        let p = part.trim();
        let (start_s, end_s) = p.split_once('-')?;
        let start_s = start_s.trim();
        let end_s = end_s.trim();
        if start_s.is_empty() && end_s.is_empty() {
            return None;
        }
        let next_range = if start_s.is_empty() {
            let suffix = end_s.parse::<u64>().ok()?;
            if suffix == 0 || file_len == 0 {
                saw_unsatisfiable = true;
                continue;
            }
            let start = file_len.saturating_sub(suffix);
            (start, file_len - 1)
        } else {
            let start = start_s.parse::<u64>().ok()?;
            if end_s.is_empty() {
                if file_len == 0 || start >= file_len {
                    saw_unsatisfiable = true;
                    continue;
                }
                (start, file_len - 1)
            } else {
                let parsed_end = end_s.parse::<u64>().ok()?;
                if parsed_end < start {
                    return None;
                }
                if file_len == 0 || start >= file_len {
                    saw_unsatisfiable = true;
                    continue;
                }
                (start, parsed_end.min(file_len - 1))
            }
        };
        let span = next_range.1.saturating_sub(next_range.0).saturating_add(1);
        total_bytes = total_bytes.saturating_add(span);
        if total_bytes > file_len {
            // Reject overlapping/duplicate Range amplification by falling back to `200 OK` (Nginx parity).
            return None;
        }
        ranges.push(next_range);
        if ranges.len() > MAX_MULTI_BYTE_RANGES {
            return None;
        }
    }

    if ranges.is_empty() {
        if saw_unsatisfiable {
            return Some(Err(()));
        }
        return None;
    }
    Some(Ok(ranges))
}

/// Splits a raw HTTP `Host` header value into `(host_without_port, optional_port)`,
/// preserving IPv6 brackets (`"[::1]:8080"` -> `("[::1]", Some(8080))`).
fn split_host_header(raw: &str) -> (&str, Option<u16>) {
    let trimmed = raw.trim();
    if trimmed.starts_with('[') {
        if let Some(close_idx) = trimmed.find(']') {
            let host = trimmed.get(..=close_idx).unwrap_or(trimmed);
            let port = trimmed
                .get(close_idx + 1..)
                .and_then(|rest| rest.strip_prefix(':'))
                .and_then(|p| p.parse::<u16>().ok());
            return (host, port);
        }
        return (trimmed, None);
    }
    if let Some((h, p)) = trimmed.rsplit_once(':')
        && !h.contains(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return (h, Some(port));
    }
    (trimmed, None)
}

/// Builds a redirect `Location` string honoring `absolute_redirect`, `port_in_redirect`, and
/// `server_name_in_redirect`.
#[must_use]
pub fn build_redirect_location(
    opts: &RedirectUrlOptions<'_>,
    path: &str,
    query: Option<&str>,
) -> String {
    let clean_path = if path.starts_with('/') {
        Cow::Borrowed(path)
    } else {
        Cow::Owned(format!("/{path}"))
    };
    let mut suffix = clean_path.into_owned();
    if let Some(q) = query
        && !q.is_empty()
    {
        suffix.push('?');
        suffix.push_str(q);
    }

    if !opts.absolute_redirect {
        return suffix;
    }

    let scheme = if opts.scheme.eq_ignore_ascii_case("https") {
        "https"
    } else {
        "http"
    };
    let primary_srv = opts
        .server_name
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "_" && !s.contains('*') && !s.starts_with('~'));
    let host_from_req = opts.host.map(str::trim).filter(|s| !s.is_empty());

    let raw_host = if opts.server_name_in_redirect {
        primary_srv.or(host_from_req).unwrap_or("localhost")
    } else {
        host_from_req.or(primary_srv).unwrap_or("localhost")
    };

    let (bare_host, host_port) = split_host_header(raw_host);
    let formatted_host = if bare_host.contains(':') && !bare_host.starts_with('[') {
        Cow::Owned(format!("[{bare_host}]"))
    } else {
        Cow::Borrowed(bare_host)
    };

    let port = opts.server_port.or(host_port).unwrap_or(0);
    let is_default_port =
        port == 0 || (scheme == "http" && port == 80) || (scheme == "https" && port == 443);

    if opts.port_in_redirect && !is_default_port {
        format!("{scheme}://{formatted_host}:{port}{suffix}")
    } else {
        format!("{scheme}://{formatted_host}{suffix}")
    }
}

fn build_redirect_location_from_session(
    session: &Session,
    opts: &RedirectUrlOptions<'_>,
    path: &str,
    explicit_query: Option<&str>,
) -> String {
    let header_host = session
        .req_header()
        .headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok());
    let query = explicit_query.or_else(|| session.req_header().uri.query());
    let effective_host = opts.host.or(header_host);
    let eff_opts = RedirectUrlOptions {
        host: effective_host,
        ..*opts
    };
    build_redirect_location(&eff_opts, path, query)
}

// ============================================================================
// Autoindex Upgrades (Percent-Encoding, Exact/Human Size, UTC/Local, HTML/JSON/XML)
// ============================================================================

/// Single directory entry rendered by `autoindex`.
#[derive(Debug, Clone)]
pub struct AutoindexEntry {
    /// Entry file or subdirectory name (without trailing slash).
    pub name: String,
    /// `true` for directories.
    pub is_dir: bool,
    /// File size in bytes (`0` for directories).
    pub size: u64,
    /// Modification timestamp.
    pub mtime: SystemTime,
}

const MAX_AUTOINDEX_ENTRIES: usize = 4096;

fn collect_autoindex_entries_sync(dir_path: &Path) -> std::io::Result<Vec<AutoindexEntry>> {
    let mut entries = Vec::new();
    for entry_res in std::fs::read_dir(dir_path)? {
        let Ok(entry) = entry_res else {
            continue;
        };
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_symlink() || (!file_type.is_file() && !file_type.is_dir()) {
            continue;
        }
        if entries.len() >= MAX_AUTOINDEX_ENTRIES {
            return Err(std::io::Error::other("autoindex entry limit exceeded"));
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        entries.push(AutoindexEntry {
            name,
            is_dir: meta.is_dir(),
            size: if meta.is_dir() { 0 } else { meta.len() },
            mtime: meta.modified().unwrap_or(UNIX_EPOCH),
        });
    }
    entries.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.cmp(&b.name)));
    Ok(entries)
}

fn detect_local_utc_offset() -> time::UtcOffset {
    static LOCAL_OFFSET: OnceLock<time::UtcOffset> = OnceLock::new();
    *LOCAL_OFFSET.get_or_init(|| {
        if let Ok(tz) = std::env::var("TZ")
            && let Some(off) = parse_tz_env_offset(&tz)
        {
            return off;
        }
        if let Ok(output) = std::process::Command::new("date").arg("+%z").output()
            && output.status.success()
            && let Ok(s) = std::str::from_utf8(&output.stdout)
            && let Some(off) = parse_numeric_offset(s.trim())
        {
            return off;
        }
        time::UtcOffset::UTC
    })
}

fn parse_tz_env_offset(tz: &str) -> Option<time::UtcOffset> {
    let t = tz.trim();
    if t.eq_ignore_ascii_case("UTC") || t.eq_ignore_ascii_case("GMT") {
        return Some(time::UtcOffset::UTC);
    }
    if let Some(rest) = t.strip_prefix("UTC").or_else(|| t.strip_prefix("GMT")) {
        return parse_numeric_offset(rest);
    }
    None
}

fn parse_numeric_offset(raw: &str) -> Option<time::UtcOffset> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let (sign, digits) = if let Some(rest) = s.strip_prefix('+') {
        (1_i8, rest)
    } else {
        let rest = s.strip_prefix('-')?;
        (-1_i8, rest)
    };
    let clean: String = digits.chars().filter(|c| *c != ':').collect();
    let (hours, mins) = match clean.len() {
        1 | 2 => (clean.parse::<i8>().ok()?, 0_i8),
        4 => {
            let h = clean.get(0..2)?.parse::<i8>().ok()?;
            let m = clean.get(2..4)?.parse::<i8>().ok()?;
            (h, m)
        }
        _ => return None,
    };
    time::UtcOffset::from_hms(sign * hours, sign * mins, 0).ok()
}

/// Percent-encodes `#`, `?`, `%`, space, and unsafe URI characters inside an `autoindex` `<a href="...">`.
#[must_use]
pub fn percent_encode_href_component(name: &str, is_dir: bool) -> String {
    let mut out = String::with_capacity(name.len() + 8);
    for &b in name.as_bytes() {
        let safe = b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'_'
                    | b'.'
                    | b'~'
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
                    | b'@'
            );
        if safe {
            out.push(char::from(b));
        } else {
            let hi = char::from_digit(u32::from(b >> 4), 16)
                .unwrap_or('0')
                .to_ascii_uppercase();
            let lo = char::from_digit(u32::from(b & 0x0F), 16)
                .unwrap_or('0')
                .to_ascii_uppercase();
            out.push('%');
            out.push(hi);
            out.push(lo);
        }
    }
    if is_dir {
        out.push('/');
    }
    out
}

/// Formats a byte count either exactly (`autoindex_exact_size on`) or in human-readable Nginx units
/// (`autoindex_exact_size off`).
#[must_use]
pub fn format_autoindex_size(bytes: u64, exact: bool) -> String {
    if exact || bytes < 1024 {
        return bytes.to_string();
    }
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * 1024 * 1024;
    if bytes < MIB {
        format!("{}K", bytes.saturating_add(KIB / 2) / KIB)
    } else if bytes < GIB {
        format!("{}M", bytes.saturating_add(MIB / 2) / MIB)
    } else {
        format!("{}G", bytes.saturating_add(GIB / 2) / GIB)
    }
}

fn format_autoindex_html_time(ts: SystemTime, offset: time::UtcOffset) -> String {
    let secs = ts
        .duration_since(UNIX_EPOCH)
        .map_or(0_i64, |d| i64::try_from(d.as_secs()).unwrap_or(0));
    let dt = time::OffsetDateTime::from_unix_timestamp(secs)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH)
        .to_offset(offset);
    let month = month_short_name(dt.month());
    format!(
        "{:02}-{month}-{:04} {:02}:{:02}",
        dt.day(),
        dt.year(),
        dt.hour(),
        dt.minute()
    )
}

fn format_autoindex_rfc_time(ts: SystemTime, offset: time::UtcOffset) -> String {
    let secs = ts
        .duration_since(UNIX_EPOCH)
        .map_or(0_i64, |d| i64::try_from(d.as_secs()).unwrap_or(0));
    let dt = time::OffsetDateTime::from_unix_timestamp(secs)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH)
        .to_offset(offset);
    let weekday = weekday_short_name(dt.weekday());
    let month = month_short_name(dt.month());
    if offset == time::UtcOffset::UTC {
        format!(
            "{weekday}, {:02} {month} {:04} {:02}:{:02}:{:02} GMT",
            dt.day(),
            dt.year(),
            dt.hour(),
            dt.minute(),
            dt.second()
        )
    } else {
        let total_mins = offset.whole_minutes();
        let sign = if total_mins >= 0 { '+' } else { '-' };
        let abs_mins = total_mins.abs();
        format!(
            "{weekday}, {:02} {month} {:04} {:02}:{:02}:{:02} {sign}{:02}{:02}",
            dt.day(),
            dt.year(),
            dt.hour(),
            dt.minute(),
            dt.second(),
            abs_mins / 60,
            abs_mins % 60
        )
    }
}

const fn month_short_name(m: time::Month) -> &'static str {
    match m {
        time::Month::January => "Jan",
        time::Month::February => "Feb",
        time::Month::March => "Mar",
        time::Month::April => "Apr",
        time::Month::May => "May",
        time::Month::June => "Jun",
        time::Month::July => "Jul",
        time::Month::August => "Aug",
        time::Month::September => "Sep",
        time::Month::October => "Oct",
        time::Month::November => "Nov",
        time::Month::December => "Dec",
    }
}

const fn weekday_short_name(w: time::Weekday) -> &'static str {
    match w {
        time::Weekday::Monday => "Mon",
        time::Weekday::Tuesday => "Tue",
        time::Weekday::Wednesday => "Wed",
        time::Weekday::Thursday => "Thu",
        time::Weekday::Friday => "Fri",
        time::Weekday::Saturday => "Sat",
        time::Weekday::Sunday => "Sun",
    }
}

#[derive(Serialize)]
struct JsonAutoindexItem<'a> {
    name: &'a str,
    #[serde(rename = "type")]
    entry_type: &'static str,
    mtime: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    size: Option<u64>,
}

/// Renders an `autoindex` directory listing in `html`, `json`, or `xml` format, honoring
/// `autoindex_exact_size`, `autoindex_localtime` (`tz_offset`), and URI percent-encoding for `href`.
#[must_use]
pub fn render_autoindex_listing(
    normalized_uri: &str,
    entries: &[AutoindexEntry],
    opts: AutoindexOptions,
    tz_offset: time::UtcOffset,
) -> (&'static str, String) {
    let eff_offset = if opts.localtime {
        tz_offset
    } else {
        time::UtcOffset::UTC
    };

    match opts.format {
        AutoindexFormat::Html => {
            let escaped_title = escape_html(normalized_uri);
            let mut html = format!(
                "<html>\n<head><title>Index of {escaped_title}</title></head>\n<body>\n<h1>Index of {escaped_title}</h1><hr><pre><a href=\"../\">../</a>\n"
            );
            for entry in entries {
                let href = percent_encode_href_component(&entry.name, entry.is_dir);
                let mut display = entry.name.clone();
                if entry.is_dir {
                    display.push('/');
                }
                let esc_display = escape_html(&display);
                let mtime_str = format_autoindex_html_time(entry.mtime, eff_offset);
                let size_str = if entry.is_dir {
                    "-".to_owned()
                } else {
                    format_autoindex_size(entry.size, opts.exact_size)
                };
                html.push_str(&format!(
                    "<a href=\"./{href}\">{esc_display}</a>  {mtime_str}  {size_str}\n"
                ));
            }
            html.push_str("</pre><hr></body>\n</html>\n");
            ("text/html; charset=utf-8", html)
        }
        AutoindexFormat::Json => {
            let items: Vec<JsonAutoindexItem<'_>> = entries
                .iter()
                .map(|e| JsonAutoindexItem {
                    name: &e.name,
                    entry_type: if e.is_dir { "directory" } else { "file" },
                    mtime: format_autoindex_rfc_time(e.mtime, eff_offset),
                    size: (!e.is_dir).then_some(e.size),
                })
                .collect();
            let body = serde_json::to_string(&items).unwrap_or_else(|_| String::from("[]"));
            ("application/json; charset=utf-8", body)
        }
        AutoindexFormat::Xml => {
            let mut xml = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<list>\n");
            for entry in entries {
                let esc_name = escape_html(&entry.name);
                let mtime_str = escape_html(&format_autoindex_rfc_time(entry.mtime, eff_offset));
                if entry.is_dir {
                    xml.push_str(&format!(
                        "<directory mtime=\"{mtime_str}\">{esc_name}</directory>\n"
                    ));
                } else {
                    xml.push_str(&format!(
                        "<file mtime=\"{mtime_str}\" size=\"{}\">{esc_name}</file>\n",
                        entry.size
                    ));
                }
            }
            xml.push_str("</list>\n");
            ("text/xml; charset=utf-8", xml)
        }
    }
}

// ============================================================================
// Streaming Chunk-Boundary-Safe `sub_filter` (Pure-Rust Aho-Corasick)
// ============================================================================

#[derive(Debug, Clone)]
struct AcNode {
    transitions: Vec<(u8, usize)>,
    fail: usize,
    depth: usize,
    /// Longest pattern index (`pat_idx`, `pat_len`) matching at or via fail-output suffix of this state.
    outputs: Vec<(usize, usize)>,
}

/// Pure-Rust `#![forbid(unsafe_code)]` Aho-Corasick multi-pattern automaton supporting
/// case-sensitive and ASCII case-insensitive leftmost-longest matching without panic or indexing.
#[derive(Debug, Clone)]
struct AhoCorasickMatcher {
    nodes: Vec<AcNode>,
    case_insensitive: bool,
    max_pattern_len: usize,
}

impl AhoCorasickMatcher {
    fn compile(patterns: &[&[u8]], case_insensitive: bool) -> Option<Self> {
        let mut nodes = vec![AcNode {
            transitions: Vec::new(),
            fail: 0,
            depth: 0,
            outputs: Vec::new(),
        }];
        let mut max_pattern_len = 0_usize;

        for (pat_idx, pat) in patterns.iter().enumerate() {
            if pat.is_empty() {
                continue;
            }
            max_pattern_len = max_pattern_len.max(pat.len());
            let mut cur = 0_usize;
            for &raw_b in *pat {
                let b = if case_insensitive {
                    raw_b.to_ascii_lowercase()
                } else {
                    raw_b
                };
                let existing = nodes.get(cur).and_then(|n| {
                    n.transitions
                        .iter()
                        .find(|&&(ch, _)| ch == b)
                        .map(|&(_, s)| s)
                });
                cur = match existing {
                    Some(next_id) => next_id,
                    None => {
                        let next_id = nodes.len();
                        let next_depth = nodes.get(cur).map_or(1, |n| n.depth + 1);
                        nodes.push(AcNode {
                            transitions: Vec::new(),
                            fail: 0,
                            depth: next_depth,
                            outputs: Vec::new(),
                        });
                        if let Some(cur_node) = nodes.get_mut(cur) {
                            cur_node.transitions.push((b, next_id));
                        }
                        next_id
                    }
                };
            }
            if let Some(end_node) = nodes.get_mut(cur) {
                end_node.outputs.push((pat_idx, pat.len()));
            }
        }

        if max_pattern_len == 0 {
            return None;
        }

        // BFS failure link construction.
        let mut queue = VecDeque::new();
        let root_children: Vec<(u8, usize)> = nodes
            .first()
            .map(|r| r.transitions.clone())
            .unwrap_or_default();
        for (_, child) in root_children {
            if let Some(cnode) = nodes.get_mut(child) {
                cnode.fail = 0;
            }
            queue.push_back(child);
        }

        while let Some(state) = queue.pop_front() {
            let children = nodes
                .get(state)
                .map(|n| n.transitions.clone())
                .unwrap_or_default();
            let state_fail = nodes.get(state).map_or(0, |n| n.fail);

            for (ch, next_state) in children {
                let mut f = state_fail;
                loop {
                    let next_via_f = nodes.get(f).and_then(|n| {
                        n.transitions
                            .iter()
                            .find(|&&(c, _)| c == ch)
                            .map(|&(_, s)| s)
                    });
                    if let Some(target) = next_via_f {
                        f = target;
                        break;
                    }
                    if f == 0 {
                        break;
                    }
                    f = nodes.get(f).map_or(0, |n| n.fail);
                }
                let inherited_outputs = nodes.get(f).map(|n| n.outputs.clone()).unwrap_or_default();
                if let Some(ns) = nodes.get_mut(next_state) {
                    ns.fail = f;
                    for out in inherited_outputs {
                        if !ns.outputs.contains(&out) {
                            ns.outputs.push(out);
                        }
                    }
                }
                queue.push_back(next_state);
            }
        }

        Some(Self {
            nodes,
            case_insensitive,
            max_pattern_len,
        })
    }

    #[inline]
    fn step(&self, mut state: usize, raw_b: u8) -> usize {
        let b = if self.case_insensitive {
            raw_b.to_ascii_lowercase()
        } else {
            raw_b
        };
        loop {
            if let Some(node) = self.nodes.get(state) {
                if let Some(&(_, next_id)) = node.transitions.iter().find(|&&(ch, _)| ch == b) {
                    return next_id;
                }
                if state == 0 {
                    return 0;
                }
                state = node.fail;
            } else {
                return 0;
            }
        }
    }

    /// Finds the leftmost-longest match `(start, end, pat_idx)` in `haystack[from..]` whose start
    /// position is strictly `< start_limit`.
    fn find_leftmost_longest(
        &self,
        haystack: &[u8],
        from: usize,
        start_limit: usize,
    ) -> Option<(usize, usize, usize)> {
        let mut state = 0_usize;
        let mut best: Option<(usize, usize, usize)> = None;

        for idx in from..haystack.len() {
            let Some(&b) = haystack.get(idx) else {
                break;
            };
            state = self.step(state, b);
            let Some(node) = self.nodes.get(state) else {
                continue;
            };
            let end = idx + 1;
            for &(pat_idx, pat_len) in &node.outputs {
                let Some(start) = end.checked_sub(pat_len) else {
                    continue;
                };
                if start < from || start >= start_limit {
                    continue;
                }
                best = match best {
                    None => Some((start, end, pat_idx)),
                    Some((b_start, b_end, b_idx)) => {
                        if start < b_start
                            || (start == b_start
                                && (end > b_end || (end == b_end && pat_idx < b_idx)))
                        {
                            Some((start, end, pat_idx))
                        } else {
                            Some((b_start, b_end, b_idx))
                        }
                    }
                };
            }

            if let Some((b_start, _, _)) = best {
                // Earliest starting position still active in the trie at `idx`:
                let earliest_active = end.saturating_sub(node.depth);
                if earliest_active > b_start {
                    return best;
                }
            }
        }
        best
    }
}

/// Pre-compiled `sub_filter` runtime (`sub_filter`, `sub_filter_once`, `sub_filter_types`).
#[derive(Debug, Clone)]
pub struct SubFilterRuntime {
    matcher: AhoCorasickMatcher,
    replacements: Box<[Bytes]>,
    once: bool,
    types: Box<[String]>,
}

impl SubFilterRuntime {
    /// Compiles `sub_filter` rules using standard Nginx case-insensitive matching.
    #[must_use]
    pub fn compile(rules: &[SubFilterRule], once: bool, types: &[String]) -> Option<Self> {
        Self::compile_with_case(rules, once, types, true)
    }

    /// Compiles `sub_filter` rules with explicit `case_insensitive` control.
    #[must_use]
    pub fn compile_with_case(
        rules: &[SubFilterRule],
        once: bool,
        types: &[String],
        case_insensitive: bool,
    ) -> Option<Self> {
        let mut pats: Vec<&[u8]> = Vec::with_capacity(rules.len());
        let mut repls: Vec<Bytes> = Vec::with_capacity(rules.len());
        for rule in rules {
            if rule.pattern.is_empty() {
                continue;
            }
            pats.push(rule.pattern.as_bytes());
            repls.push(Bytes::copy_from_slice(rule.replacement.as_bytes()));
        }
        let matcher = AhoCorasickMatcher::compile(&pats, case_insensitive)?;
        let compiled_types: Box<[String]> = if types.is_empty() {
            Box::new([String::from("text/html")])
        } else {
            types
                .iter()
                .map(|t| t.trim().to_ascii_lowercase())
                .collect::<Vec<_>>()
                .into_boxed_slice()
        };
        Some(Self {
            matcher,
            replacements: repls.into_boxed_slice(),
            once,
            types: compiled_types,
        })
    }

    /// Returns the maximum pattern byte length (overlap tail bound is `max_pattern_len - 1`).
    #[must_use]
    pub const fn max_pattern_len(&self) -> usize {
        self.matcher.max_pattern_len
    }

    /// Returns `true` if `content_type` is eligible for `sub_filter` replacement.
    #[must_use]
    pub fn is_eligible_content_type(&self, content_type: Option<&str>) -> bool {
        let base_mime = content_type
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        if base_mime.is_empty() {
            return false;
        }
        if base_mime.eq_ignore_ascii_case("text/html") {
            return true;
        }
        self.types
            .iter()
            .any(|t| t == "*" || t.eq_ignore_ascii_case(base_mime))
    }

    /// Prepares response headers before body substitution (strips `Content-Length`,
    /// strips `Accept-Ranges`, and weakens strong `ETag`s per Nginx `ngx_http_sub_filter_module`).
    pub fn prepare_response_headers(&self, resp: &mut ResponseHeader) {
        resp.remove_header(&header::CONTENT_LENGTH);
        resp.remove_header(&header::ACCEPT_RANGES);
        weaken_etag(resp);
    }

    /// Creates a streaming chunk-boundary-safe [`SubFilterStream`] instance.
    #[must_use]
    pub fn new_stream(&self) -> SubFilterStream<'_> {
        let overlap_cap = self.matcher.max_pattern_len.saturating_sub(1);
        SubFilterStream {
            runtime: self,
            tail: Vec::with_capacity(overlap_cap),
            passthrough: false,
        }
    }

    /// Convenience helper applying `sub_filter` to a complete contiguous body buffer.
    #[must_use]
    pub fn apply_full(&self, body: &[u8]) -> Bytes {
        let mut stream = self.new_stream();
        stream.feed_chunk(body, true)
    }
}

/// Streaming chunk-boundary-safe `sub_filter` processor holding at most `max_pattern_len - 1`
/// trailing bytes between chunks so matches split across chunk boundaries are always replaced.
#[derive(Debug)]
pub struct SubFilterStream<'a> {
    runtime: &'a SubFilterRuntime,
    tail: Vec<u8>,
    passthrough: bool,
}

impl SubFilterStream<'_> {
    /// Current buffered overlap tail length (always `<= max_pattern_len - 1`).
    #[must_use]
    pub fn buffered_tail_len(&self) -> usize {
        self.tail.len()
    }

    /// Feeds one body chunk (`end_of_stream = true` on final chunk) and returns the transformed bytes.
    pub fn feed_chunk(&mut self, chunk: &[u8], end_of_stream: bool) -> Bytes {
        if self.passthrough {
            if self.tail.is_empty() {
                return Bytes::copy_from_slice(chunk);
            }
            let mut out = std::mem::take(&mut self.tail);
            out.extend_from_slice(chunk);
            return Bytes::from(out);
        }

        let mut work = std::mem::take(&mut self.tail);
        work.extend_from_slice(chunk);
        if work.is_empty() {
            return Bytes::new();
        }

        let overlap_cap = self.runtime.matcher.max_pattern_len.saturating_sub(1);
        let safe_limit = if end_of_stream {
            work.len()
        } else {
            work.len().saturating_sub(overlap_cap)
        };

        let mut out = Vec::with_capacity(work.len());
        let mut cursor = 0_usize;

        while cursor < safe_limit {
            let Some((start, end, pat_idx)) = self
                .runtime
                .matcher
                .find_leftmost_longest(&work, cursor, safe_limit)
            else {
                break;
            };
            if let Some(prefix) = work.get(cursor..start) {
                out.extend_from_slice(prefix);
            }
            if let Some(repl) = self.runtime.replacements.get(pat_idx) {
                out.extend_from_slice(repl);
            }
            cursor = end;

            if self.runtime.once {
                self.passthrough = true;
                if let Some(rest) = work.get(cursor..) {
                    out.extend_from_slice(rest);
                }
                return Bytes::from(out);
            }
        }

        let emit_until = if end_of_stream {
            work.len()
        } else {
            cursor.max(safe_limit)
        };
        if emit_until > cursor
            && let Some(plain) = work.get(cursor..emit_until)
        {
            out.extend_from_slice(plain);
        }
        if !end_of_stream
            && emit_until < work.len()
            && let Some(rem) = work.get(emit_until..)
        {
            self.tail.extend_from_slice(rem);
        }
        Bytes::from(out)
    }
}

/// Owned streaming chunk-boundary-safe `sub_filter` processor holding an `Arc<SubFilterRuntime>`
/// for `'static` contexts such as Pingora [`crate::proxy::NginoraCtx`].
#[derive(Debug, Clone)]
pub struct OwnedSubFilterStream {
    runtime: Arc<SubFilterRuntime>,
    tail: Vec<u8>,
    passthrough: bool,
}

impl OwnedSubFilterStream {
    /// Creates an owned streaming processor backed by `runtime`.
    #[must_use]
    pub const fn new(runtime: Arc<SubFilterRuntime>) -> Self {
        Self {
            runtime,
            tail: Vec::new(),
            passthrough: false,
        }
    }

    /// Feeds one body chunk (`end_of_stream = true` on final chunk) and returns transformed bytes.
    pub fn feed_chunk(&mut self, chunk: &[u8], end_of_stream: bool) -> Bytes {
        let mut inner = SubFilterStream {
            runtime: &self.runtime,
            tail: std::mem::take(&mut self.tail),
            passthrough: self.passthrough,
        };
        let out = inner.feed_chunk(chunk, end_of_stream);
        self.tail = inner.tail;
        self.passthrough = inner.passthrough;
        out
    }
}

// ============================================================================
// `stub_status` Atomic Counters & Exact Nginx Plain-Text Renderer
// ============================================================================

/// Cache-line-padded atomic connection and request counters for Nginx `stub_status`.
#[derive(Debug, Default)]
pub struct StubStatusCounters {
    /// Currently open client connections (`Active connections`).
    pub active_connections: CachePadded<AtomicU64>,
    /// Total accepted client connections (`accepts`).
    pub accepts: CachePadded<AtomicU64>,
    /// Total handled client connections (`handled`).
    pub handled: CachePadded<AtomicU64>,
    /// Total client requests processed (`requests`).
    pub requests: CachePadded<AtomicU64>,
    /// Connections currently reading request headers/body (`Reading`).
    pub reading: CachePadded<AtomicU64>,
    /// Connections currently writing responses (`Writing`).
    pub writing: CachePadded<AtomicU64>,
    /// Idle keepalive connections awaiting next request (`Waiting`).
    pub waiting: CachePadded<AtomicU64>,
}

/// Point-in-time snapshot of [`StubStatusCounters`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StubStatusSnapshot {
    /// Currently open client connections.
    pub active_connections: u64,
    /// Total accepted connections.
    pub accepts: u64,
    /// Total handled connections.
    pub handled: u64,
    /// Total HTTP requests.
    pub requests: u64,
    /// Connections currently reading.
    pub reading: u64,
    /// Connections currently writing.
    pub writing: u64,
    /// Idle keepalive connections waiting.
    pub waiting: u64,
}

impl StubStatusCounters {
    /// Creates zero-initialized [`StubStatusCounters`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Captures a consistent atomic snapshot of all `stub_status` counters.
    #[must_use]
    pub fn snapshot(&self) -> StubStatusSnapshot {
        StubStatusSnapshot {
            active_connections: self.active_connections.load(Ordering::Relaxed),
            accepts: self.accepts.load(Ordering::Relaxed),
            handled: self.handled.load(Ordering::Relaxed),
            requests: self.requests.load(Ordering::Relaxed),
            reading: self.reading.load(Ordering::Relaxed),
            writing: self.writing.load(Ordering::Relaxed),
            waiting: self.waiting.load(Ordering::Relaxed),
        }
    }

    /// Renders exact Nginx `stub_status` plain-text output from current atomic counters.
    #[must_use]
    pub fn render(&self) -> String {
        render_stub_status(&self.snapshot())
    }
}

/// Formats a [`StubStatusSnapshot`] into exact Nginx `ngx_http_stub_status_module` plain text.
#[must_use]
pub fn render_stub_status(snap: &StubStatusSnapshot) -> String {
    format!(
        "Active connections: {} \nserver accepts handled requests\n {} {} {} \nReading: {} Writing: {} Waiting: {} \n",
        snap.active_connections,
        snap.accepts,
        snap.handled,
        snap.requests,
        snap.reading,
        snap.writing,
        snap.waiting
    )
}

fn detect_mime_type<'a>(
    path: &Path,
    custom_types: &'a BTreeMap<String, String>,
    mime_types_explicit: bool,
    default_type: &'a str,
) -> &'a str {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return default_type;
    };
    let lower = ext.to_ascii_lowercase();
    if let Some(found) = custom_types.get(&lower) {
        return found.as_str();
    }
    if mime_types_explicit || !custom_types.is_empty() {
        return default_type;
    }
    match lower.as_str() {
        "html" | "htm" => "text/html",
        "css" => "text/css",
        "js" | "mjs" => "application/javascript",
        "json" => "application/json",
        "txt" => "text/plain",
        "xml" => "application/xml",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "wasm" => "application/wasm",
        "pdf" => "application/pdf",
        _ => default_type,
    }
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use pingora_core::protocols::Stream;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncWriteExt as _, DuplexStream};

    #[cfg(unix)]
    #[test]
    fn static_open_rejects_path_replaced_after_containment_validation()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TestTempDir::new("static_open_race")?;
        let public = dir.path().join("public.txt");
        let outside = dir.path().join("outside.txt");
        std::fs::write(&public, b"public")?;
        std::fs::write(&outside, b"secret")?;
        let expected = std::fs::metadata(&public)?;
        std::fs::remove_file(&public)?;
        std::os::unix::fs::symlink(&outside, &public)?;

        assert!(open_verified_static_file_sync(&public, &expected).is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn static_cache_revalidation_rejects_replaced_source_inode()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::MetadataExt;

        let dir = TestTempDir::new("static_cache_revalidate")?;
        let source = dir.path().join("asset.txt");
        std::fs::write(&source, b"first")?;
        let first_meta = std::fs::metadata(&source)?;
        let cache = StaticFileCache::new();
        let key = StaticCacheKey {
            base_dir: dir.path().display().to_string(),
            location_prefix: "/".to_owned(),
            normalized_uri: "/asset.txt".to_owned(),
            is_alias: false,
            disable_symlinks: DisableSymlinks::Off,
            index: Vec::new(),
            mime_scope_hash: 0,
        };
        let asset = CachedStaticAsset {
            body: Bytes::from_static(b"first"),
            gzip_body: None,
            etag_str: "\"1-5\"".to_owned(),
            etag_hv: None,
            last_modified_hv: None,
            content_type: "text/plain".to_owned(),
            source_mtime: first_meta.modified().ok(),
            source_dev: first_meta.dev(),
            source_ino: first_meta.ino(),
            source_ctime: (first_meta.ctime(), first_meta.ctime_nsec()),
            source_len: first_meta.len(),
            inserted_at: Instant::now(),
            total_bytes: 5,
        };
        cache.insert(key.clone(), asset);
        assert!(
            cache
                .get_verified(&key, Instant::now(), &first_meta)
                .is_some()
        );

        std::fs::write(&source, b"other")?;
        let changed_meta = std::fs::metadata(&source)?;
        assert_eq!(first_meta.ino(), changed_meta.ino());
        assert!(
            cache
                .get_verified(&key, Instant::now(), &changed_meta)
                .is_none()
        );

        let replacement = dir.path().join("replacement.txt");
        std::fs::write(&replacement, b"first")?;
        std::fs::remove_file(&source)?;
        std::fs::rename(&replacement, &source)?;
        let replacement_meta = std::fs::metadata(&source)?;
        assert_ne!(first_meta.ino(), replacement_meta.ino());
        assert!(
            cache
                .get_verified(&key, Instant::now(), &replacement_meta)
                .is_none()
        );
        Ok(())
    }

    #[test]
    fn autoindex_stops_at_bounded_entry_count() -> Result<(), Box<dyn std::error::Error>> {
        let dir = TestTempDir::new("autoindex_cap")?;
        for index in 0..=MAX_AUTOINDEX_ENTRIES {
            std::fs::write(dir.path().join(format!("entry-{index:04}")), b"x")?;
        }
        assert!(collect_autoindex_entries_sync(dir.path()).is_err());
        Ok(())
    }

    static TEST_DIR_SEQ: AtomicUsize = AtomicUsize::new(1);

    struct TestTempDir(PathBuf);

    impl TestTempDir {
        fn new(tag: &str) -> Result<Self, std::io::Error> {
            let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "nginora_resp_test_{tag}_{}_{}",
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

    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    async fn create_loopback_session(
        raw_req: &[u8],
    ) -> Result<(Session, DuplexStream), Box<dyn std::error::Error>> {
        let (mut client_sock, server_sock) = tokio::io::duplex(256 * 1024);
        client_sock.write_all(raw_req).await?;
        client_sock.flush().await?;

        let stream: Stream = Box::new(server_sock);
        let mut session = Session::new_h1(stream);
        let ok = session
            .as_downstream_mut()
            .read_request()
            .await
            .map_err(|e| format!("read_request failed: {e}"))?;
        assert!(ok);
        Ok((session, client_sock))
    }

    async fn read_raw_response(mut client: DuplexStream) -> Vec<u8> {
        let mut buf = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut buf)).await;
        buf
    }

    #[test]
    fn sub_filter_chunk_boundary_safe_and_longest_match() -> Result<(), Box<dyn std::error::Error>>
    {
        let rt = SubFilterRuntime::compile(
            &[
                SubFilterRule {
                    pattern: "http://a".to_owned(),
                    replacement: "https://short".to_owned(),
                },
                SubFilterRule {
                    pattern: "http://app.internal".to_owned(),
                    replacement: "https://public.example".to_owned(),
                },
            ],
            false,
            &["text/html".to_owned(), "application/json".to_owned()],
        )
        .ok_or("expected compiled SubFilterRuntime")?;

        assert!(rt.is_eligible_content_type(Some("text/html; charset=utf-8")));
        assert!(rt.is_eligible_content_type(Some("application/json")));
        assert!(!rt.is_eligible_content_type(Some("image/png")));

        // Feed input 1 byte at a time so every pattern crosses multiple chunk boundaries!
        let input = b"link1=HTTP://APP.INTERNAL/v1 link2=http://a/v2";
        let mut stream = rt.new_stream();
        let mut out = Vec::new();
        for (i, byte) in input.iter().enumerate() {
            let chunk = core::slice::from_ref(byte);
            let produced = stream.feed_chunk(chunk, i + 1 == input.len());
            assert!(stream.buffered_tail_len() <= rt.max_pattern_len().saturating_sub(1));
            out.extend_from_slice(&produced);
        }
        assert_eq!(
            String::from_utf8(out)?,
            "link1=https://public.example/v1 link2=https://short/v2"
        );

        // `sub_filter_once on` replaces ONLY first match, passing remainder straight through.
        let rt_once = SubFilterRuntime::compile_with_case(
            &[SubFilterRule {
                pattern: "Foo".to_owned(),
                replacement: "Bar".to_owned(),
            }],
            true,
            &["text/html".to_owned()],
            false,
        )
        .ok_or("expected case-sensitive runtime")?;
        assert_eq!(rt_once.apply_full(b"foo Foo Foo").as_ref(), b"foo Bar Foo");

        let mut resp = ResponseHeader::build(200, None)?;
        resp.insert_header(header::CONTENT_LENGTH, "123")?;
        resp.insert_header(header::ACCEPT_RANGES, "bytes")?;
        resp.insert_header(header::ETAG, "\"abc\"")?;
        rt_once.prepare_response_headers(&mut resp);
        assert!(!resp.headers.contains_key(header::CONTENT_LENGTH));
        assert!(!resp.headers.contains_key(header::ACCEPT_RANGES));
        assert_eq!(
            resp.headers.get(header::ETAG).and_then(|v| v.to_str().ok()),
            Some("W/\"abc\"")
        );
        Ok(())
    }

    #[test]
    fn compression_ext_levels_and_conditional_headers() {
        let policy = CompiledResponsePolicy {
            compression: CompressionConfig {
                gzip: true,
                gzip_comp_level: 2,
                brotli: true,
                zstd: true,
                ..CompressionConfig::default()
            },
            ..CompiledResponsePolicy::default()
        };
        let ext = CompressionExtConfig {
            brotli_comp_level: 9,
            zstd_comp_level: 15,
            ..CompressionExtConfig::default()
        };
        assert_eq!(policy.comp_level_for(ContentEncoding::Gzip, &ext), 2);
        assert_eq!(policy.comp_level_for(ContentEncoding::Brotli, &ext), 9);
        assert_eq!(policy.comp_level_for(ContentEncoding::Zstd, &ext), 15);
        let zst = compress_full_body(
            ContentEncoding::Zstd,
            20,
            b"hello zstd world".repeat(8).as_slice(),
        );
        assert!(zst.is_some());

        // HTTP-date parsing across IMF-fixdate, RFC 850, and asctime()
        assert_eq!(
            parse_http_date_unix_any("Sun, 06 Nov 1994 08:49:37 GMT"),
            Some(784_111_777)
        );
        assert_eq!(
            parse_http_date_unix_any("Sunday, 06-Nov-94 08:49:37 GMT"),
            Some(784_111_777)
        );
        assert_eq!(
            parse_http_date_unix_any("Sun Nov  6 08:49:37 1994"),
            Some(784_111_777)
        );

        // `If-Range` validation (strong ETag vs weak ETag vs HTTP-date)
        let mut hm = http::HeaderMap::new();
        hm.insert(header::IF_RANGE, HeaderValue::from_static("\"123-45\""));
        assert!(evaluate_if_range(&hm, true, "\"123-45\"", 100));
        assert!(!evaluate_if_range(&hm, true, "\"999-45\"", 100));

        hm.insert(header::IF_RANGE, HeaderValue::from_static("W/\"123-45\""));
        assert!(!evaluate_if_range(&hm, true, "\"123-45\"", 100));

        hm.insert(
            header::IF_RANGE,
            HeaderValue::from_static("Sun, 06 Nov 1994 08:49:37 GMT"),
        );
        assert!(evaluate_if_range(&hm, true, "\"123-45\"", 784_111_777));
        assert!(!evaluate_if_range(&hm, true, "\"123-45\"", 784_111_778));
    }

    #[test]
    fn redirect_location_and_autoindex_formats() -> Result<(), Box<dyn std::error::Error>> {
        let mut opts = RedirectUrlOptions {
            absolute_redirect: true,
            port_in_redirect: true,
            server_name_in_redirect: false,
            scheme: "https",
            host: Some("client.example.com:8443"),
            server_name: Some("canonical.example.com"),
            server_port: Some(8443),
        };
        assert_eq!(
            build_redirect_location(&opts, "/docs", Some("a=1")),
            "https://client.example.com:8443/docs?a=1"
        );
        opts.server_name_in_redirect = true;
        assert_eq!(
            build_redirect_location(&opts, "/docs", None),
            "https://canonical.example.com:8443/docs"
        );
        opts.port_in_redirect = false;
        assert_eq!(
            build_redirect_location(&opts, "/docs", None),
            "https://canonical.example.com/docs"
        );
        opts.absolute_redirect = false;
        assert_eq!(
            build_redirect_location(&opts, "/docs", Some("q=x")),
            "/docs?q=x"
        );

        let ts = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let entries = vec![
            AutoindexEntry {
                name: "sub dir".to_owned(),
                is_dir: true,
                size: 0,
                mtime: ts,
            },
            AutoindexEntry {
                name: "file #1?v=100%.txt".to_owned(),
                is_dir: false,
                size: 2048,
                mtime: ts,
            },
        ];

        // HTML with percent-encoded href, human size (`2K`), and local offset `+02:00`
        let plus_two = time::UtcOffset::from_hms(2, 0, 0)?;
        let (ct_html, body_html) = render_autoindex_listing(
            "/files/",
            &entries,
            AutoindexOptions {
                format: AutoindexFormat::Html,
                exact_size: false,
                localtime: true,
            },
            plus_two,
        );
        assert_eq!(ct_html, "text/html; charset=utf-8");
        assert!(body_html.contains("href=\"./sub%20dir/\""));
        assert!(body_html.contains("href=\"./file%20%231%3Fv=100%25.txt\""));
        assert!(body_html.contains("  2K\n"));
        assert!(body_html.contains("15-Nov-2023 00:13"));

        // JSON format
        let (ct_json, body_json) = render_autoindex_listing(
            "/files/",
            &entries,
            AutoindexOptions {
                format: AutoindexFormat::Json,
                exact_size: true,
                localtime: false,
            },
            plus_two,
        );
        assert_eq!(ct_json, "application/json; charset=utf-8");
        let parsed: serde_json::Value = serde_json::from_str(&body_json)?;
        assert_eq!(parsed.as_array().map(Vec::len), Some(2));
        assert_eq!(
            parsed
                .get(1)
                .and_then(|v| v.get("size"))
                .and_then(serde_json::Value::as_u64),
            Some(2048)
        );

        // XML format
        let (ct_xml, body_xml) = render_autoindex_listing(
            "/files/",
            &entries,
            AutoindexOptions {
                format: AutoindexFormat::Xml,
                exact_size: true,
                localtime: false,
            },
            plus_two,
        );
        assert_eq!(ct_xml, "text/xml; charset=utf-8");
        assert!(body_xml.contains("<directory mtime="));
        assert!(body_xml.contains("<file mtime="));
        assert!(body_xml.contains("size=\"2048\""));
        Ok(())
    }

    #[tokio::test]
    async fn stub_status_and_static_file_end_to_end() -> Result<(), Box<dyn std::error::Error>> {
        // 1. `stub_status` renderer & HTTP output
        let counters = StubStatusCounters::new();
        counters.active_connections.store(7, Ordering::Relaxed);
        counters.accepts.store(120, Ordering::Relaxed);
        counters.handled.store(120, Ordering::Relaxed);
        counters.requests.store(450, Ordering::Relaxed);
        counters.reading.store(1, Ordering::Relaxed);
        counters.writing.store(2, Ordering::Relaxed);
        counters.waiting.store(4, Ordering::Relaxed);
        assert_eq!(
            counters.render(),
            "Active connections: 7 \nserver accepts handled requests\n 120 120 450 \nReading: 1 Writing: 2 Waiting: 4 \n"
        );

        let policy = CompiledResponsePolicy::default();
        {
            let (mut sess, client) =
                create_loopback_session(b"GET /nginx_status HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    .await?;
            let (status, _) =
                LocalResponseWriter::write_stub_status(&mut sess, &counters, &policy, &|_| None)
                    .await?;
            assert_eq!(status, 200);
            drop(sess);
            let wire = String::from_utf8_lossy(&read_raw_response(client).await).into_owned();
            assert!(wire.starts_with("HTTP/1.1 200 OK"));
            assert!(wire.contains("Active connections: 7 "));
        }

        // 2. Static file features: trailing-slash 301, multi-range 206, If-Range, IMS 304, *_static
        let tmp = TestTempDir::new("static_e2e")?;
        let docs_dir = tmp.path().join("docs");
        std::fs::create_dir_all(&docs_dir)?;
        std::fs::write(docs_dir.join("index.html"), b"<h1>Docs</h1>")?;
        let data_path = tmp.path().join("data.txt");
        std::fs::write(&data_path, b"0123456789abcdefghijABCDEFGHIJ")?;
        let gz_bytes = compress_full_body(ContentEncoding::Gzip, 6, b"hello precompressed")
            .ok_or("gzip compress failed")?;
        std::fs::write(tmp.path().join("asset.js.gz"), &gz_bytes)?;

        let static_cfg = StaticFileConfig {
            root: Some(tmp.path().display().to_string()),
            index: vec!["index.html".to_owned()],
            etag: Some(true),
            autoindex: true,
            ..StaticFileConfig::default()
        };
        let mime_types = BTreeMap::new();

        // 2a. Directory trailing-slash 301 redirect (`/docs` -> `https://docs.example.com/docs/`)
        {
            let (mut sess, client) = create_loopback_session(
                b"GET /docs?page=2 HTTP/1.1\r\nHost: docs.example.com:8443\r\n\r\n",
            )
            .await?;
            let ext = StaticServeExtOptions {
                redirect: RedirectUrlOptions {
                    absolute_redirect: true,
                    port_in_redirect: false,
                    server_name_in_redirect: false,
                    scheme: "https",
                    host: None,
                    server_name: None,
                    server_port: Some(8443),
                },
                ..StaticServeExtOptions::default()
            };
            let outcome = StaticFileHandler::serve_with_ext(
                &mut sess,
                &StaticServeParams {
                    normalized_uri: "/docs",
                    location_prefix: "/",
                    cfg: &static_cfg,
                    mime_types: &mime_types,
                    mime_types_explicit: false,
                    mime_scope_hash: 0,
                    default_type: "text/plain",
                    policy: &policy,
                    static_cache: None,
                },
                &ext,
                &|_| None,
            )
            .await?;
            assert!(matches!(outcome, StaticOutcome::Served { status: 301, .. }));
            drop(sess);
            let wire = String::from_utf8_lossy(&read_raw_response(client).await).into_owned();
            assert!(wire.starts_with("HTTP/1.1 301 Moved Permanently"));
            assert!(wire.contains("https://docs.example.com/docs/?page=2"));
        }

        // 2b. Multi-range `Range: bytes=0-4,20-24` -> `206 Partial Content` + `multipart/byteranges`
        {
            let (mut sess, client) = create_loopback_session(
                b"GET /data.txt HTTP/1.1\r\nHost: localhost\r\nRange: bytes=0-4,20-24\r\n\r\n",
            )
            .await?;
            let outcome = StaticFileHandler::serve(
                &mut sess,
                &StaticServeParams {
                    normalized_uri: "/data.txt",
                    location_prefix: "/",
                    cfg: &static_cfg,
                    mime_types: &mime_types,
                    mime_types_explicit: false,
                    mime_scope_hash: 0,
                    default_type: "text/plain",
                    policy: &policy,
                    static_cache: None,
                },
                &|_| None,
            )
            .await?;
            assert!(matches!(outcome, StaticOutcome::Served { status: 206, .. }));
            drop(sess);
            let wire = String::from_utf8_lossy(&read_raw_response(client).await).into_owned();
            assert!(wire.starts_with("HTTP/1.1 206 Partial Content"));
            assert!(wire.contains("multipart/byteranges; boundary="));
            assert!(wire.contains("Content-Range: bytes 0-4/30"));
            assert!(wire.contains("Content-Range: bytes 20-24/30"));
            assert!(wire.contains("\r\n\r\n01234\r\n"));
            assert!(wire.contains("\r\n\r\nABCDE\r\n"));
        }

        // 2c. `If-Range` mismatch falls back to `200 OK` full body
        {
            let (mut sess, client) = create_loopback_session(
                b"GET /data.txt HTTP/1.1\r\nHost: localhost\r\nRange: bytes=0-4\r\nIf-Range: \"wrong-etag\"\r\n\r\n",
            )
            .await?;
            let outcome = StaticFileHandler::serve(
                &mut sess,
                &StaticServeParams {
                    normalized_uri: "/data.txt",
                    location_prefix: "/",
                    cfg: &static_cfg,
                    mime_types: &mime_types,
                    mime_types_explicit: false,
                    mime_scope_hash: 0,
                    default_type: "text/plain",
                    policy: &policy,
                    static_cache: None,
                },
                &|_| None,
            )
            .await?;
            assert!(matches!(outcome, StaticOutcome::Served { status: 200, .. }));
            drop(sess);
            let wire = String::from_utf8_lossy(&read_raw_response(client).await).into_owned();
            assert!(wire.starts_with("HTTP/1.1 200 OK"));
            assert!(wire.ends_with("0123456789abcdefghijABCDEFGHIJ"));
        }

        // 2d. `If-Modified-Since` returns `304 Not Modified` when unmodified
        {
            let future_ims = format_http_date(SystemTime::now() + Duration::from_secs(3600))
                .ok_or("format_http_date failed")?;
            let req = format!(
                "GET /data.txt HTTP/1.1\r\nHost: localhost\r\nIf-Modified-Since: {future_ims}\r\n\r\n"
            );
            let (mut sess, client) = create_loopback_session(req.as_bytes()).await?;
            let outcome = StaticFileHandler::serve(
                &mut sess,
                &StaticServeParams {
                    normalized_uri: "/data.txt",
                    location_prefix: "/",
                    cfg: &static_cfg,
                    mime_types: &mime_types,
                    mime_types_explicit: false,
                    mime_scope_hash: 0,
                    default_type: "text/plain",
                    policy: &policy,
                    static_cache: None,
                },
                &|_| None,
            )
            .await?;
            assert!(matches!(outcome, StaticOutcome::Served { status: 304, .. }));
            drop(sess);
            let wire = String::from_utf8_lossy(&read_raw_response(client).await).into_owned();
            assert!(wire.starts_with("HTTP/1.1 304 Not Modified"));
        }

        // 2e. `gzip_static always` serves `.js.gz` even when uncompressed `asset.js` is absent & no Accept-Encoding
        {
            let (mut sess, client) =
                create_loopback_session(b"GET /asset.js HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    .await?;
            let ext = StaticServeExtOptions {
                compression_ext: CompressionExtConfig {
                    gzip_static: StaticCompressionMode::Always,
                    ..CompressionExtConfig::default()
                },
                ..StaticServeExtOptions::default()
            };
            let outcome = StaticFileHandler::serve_with_ext(
                &mut sess,
                &StaticServeParams {
                    normalized_uri: "/asset.js",
                    location_prefix: "/",
                    cfg: &static_cfg,
                    mime_types: &mime_types,
                    mime_types_explicit: false,
                    mime_scope_hash: 0,
                    default_type: "text/plain",
                    policy: &policy,
                    static_cache: None,
                },
                &ext,
                &|_| None,
            )
            .await?;
            assert!(matches!(outcome, StaticOutcome::Served { status: 200, .. }));
            drop(sess);
            let raw = read_raw_response(client).await;
            let text = String::from_utf8_lossy(&raw);
            assert!(text.starts_with("HTTP/1.1 200 OK"));
            assert!(text.to_ascii_lowercase().contains("content-encoding: gzip"));
            assert!(text.to_ascii_lowercase().contains("application/javascript"));
            assert!(raw.ends_with(&gz_bytes));
        }

        Ok(())
    }

    #[test]
    fn detect_mime_type_explicit_empty_types_suppresses_builtin_defaults() {
        let empty = BTreeMap::new();
        let default_ct = "text/markdown; charset=utf-8";

        // Default (non-explicit, empty) uses built-in extension mappings.
        assert_eq!(
            detect_mime_type(Path::new("index.html"), &empty, false, default_ct),
            "text/html"
        );
        assert_eq!(
            detect_mime_type(Path::new("notes.txt"), &empty, false, default_ct),
            "text/plain"
        );

        // Explicit empty `types { }` suppresses built-in defaults and returns `default_type`.
        assert_eq!(
            detect_mime_type(Path::new("index.html"), &empty, true, default_ct),
            default_ct
        );
        assert_eq!(
            detect_mime_type(Path::new("notes.txt"), &empty, true, default_ct),
            default_ct
        );

        // Explicit map with one override matches only that override and falls back to `default_type`.
        let mut custom = BTreeMap::new();
        custom.insert("md".to_owned(), "text/x-markdown".to_owned());
        assert_eq!(
            detect_mime_type(Path::new("readme.md"), &custom, true, default_ct),
            "text/x-markdown"
        );
        assert_eq!(
            detect_mime_type(Path::new("index.html"), &custom, true, default_ct),
            default_ct
        );
    }
}
