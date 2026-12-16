//! FastCGI parameter resolution (`fastcgi_param`, `fastcgi_index`, `fastcgi_split_path_info`).

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use nginora_config::FastCgiConfig;
use regex::Regex;
use smallvec::SmallVec;

use crate::error::FastCgiError;
use crate::transport::FastCgiEndpoint;

/// Default connect timeout for FastCGI backends.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Default read timeout for FastCGI backends (`fastcgi_read_timeout`).
pub const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(60);
/// Default send timeout for FastCGI backends (`fastcgi_send_timeout`).
pub const DEFAULT_SEND_TIMEOUT: Duration = Duration::from_secs(60);

/// Pre-parsed template segment for zero-rescan `fastcgi_param` expansion.
#[derive(Debug, Clone, PartialEq, Eq)]
enum TemplateSegment {
    Literal(String),
    Var(String),
}

/// Pre-classified `fastcgi_param` value template (static vs. dynamic `$var` expansion).
#[derive(Debug, Clone, PartialEq, Eq)]
enum ParamTemplate {
    Static(String),
    Dynamic(SmallVec<[TemplateSegment; 4]>),
}

impl ParamTemplate {
    /// Parses a `fastcgi_param` value string into a static or dynamic template at config load time.
    fn parse(raw: &str) -> Self {
        if !raw.contains('$') {
            return Self::Static(raw.to_owned());
        }

        let mut segments: SmallVec<[TemplateSegment; 4]> = SmallVec::new();
        let mut literal = String::new();
        let bytes = raw.as_bytes();
        let mut i = 0usize;

        while i < bytes.len() {
            let Some(&b) = bytes.get(i) else {
                break;
            };

            // Escaped dollar `\$` emits a literal `$`.
            if b == b'\\' && bytes.get(i + 1) == Some(&b'$') {
                literal.push('$');
                i += 2;
                continue;
            }

            if b == b'$' {
                // Check `${var_name}` form.
                if bytes.get(i + 1) == Some(&b'{') {
                    let start = i + 2;
                    let mut end = start;
                    while let Some(&c) = bytes.get(end) {
                        if c == b'}' {
                            break;
                        }
                        end += 1;
                    }
                    if bytes.get(end) == Some(&b'}') && end > start {
                        if !literal.is_empty() {
                            segments.push(TemplateSegment::Literal(std::mem::take(&mut literal)));
                        }
                        if let Some(var_name) = raw.get(start..end) {
                            segments.push(TemplateSegment::Var(var_name.to_owned()));
                        }
                        i = end + 1;
                        continue;
                    }
                }

                // Check `$var_name` form (`[A-Za-z0-9_]+`).
                let start = i + 1;
                let mut end = start;
                while let Some(&c) = bytes.get(end) {
                    if c.is_ascii_alphanumeric() || c == b'_' {
                        end += 1;
                    } else {
                        break;
                    }
                }
                if end > start {
                    if !literal.is_empty() {
                        segments.push(TemplateSegment::Literal(std::mem::take(&mut literal)));
                    }
                    if let Some(var_name) = raw.get(start..end) {
                        segments.push(TemplateSegment::Var(var_name.to_owned()));
                    }
                    i = end;
                    continue;
                }
            }

            // Advance by one UTF-8 character safely.
            if let Some(ch) = raw.get(i..).and_then(|s| s.chars().next()) {
                literal.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
        }

        if !literal.is_empty() {
            segments.push(TemplateSegment::Literal(literal));
        }

        if segments.len() == 1
            && let Some(TemplateSegment::Literal(s)) = segments.first()
        {
            return Self::Static(s.clone());
        }

        Self::Dynamic(segments)
    }

    /// Expands this template using `resolve` for dynamic variable lookups.
    fn render<F>(&self, mut resolve: F) -> String
    where
        F: FnMut(&str) -> Option<String>,
    {
        match self {
            Self::Static(s) => s.clone(),
            Self::Dynamic(segments) => {
                let mut out = String::with_capacity(64);
                for seg in segments {
                    match seg {
                        TemplateSegment::Literal(lit) => out.push_str(lit),
                        TemplateSegment::Var(var) => {
                            if let Some(val) = resolve(var) {
                                out.push_str(&val);
                            }
                        }
                    }
                }
                out
            }
        }
    }
}

/// Result of resolving `fastcgi_index` and `fastcgi_split_path_info` on a request URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitPathInfo {
    /// Resolved `$fastcgi_script_name`.
    pub script_name: String,
    /// Resolved `$fastcgi_path_info` (empty if no split regex matched).
    pub path_info: String,
}

/// Immutable, pre-compiled FastCGI location configuration stored inside `RuntimeSnapshot`.
#[derive(Debug, Clone)]
pub struct CompiledFastCgiConfig {
    /// Parsed TCP or UDS endpoint (`fastcgi_pass`).
    pub endpoint: FastCgiEndpoint,
    /// Pre-parsed `fastcgi_param` templates in declaration order.
    params: Vec<(String, ParamTemplate)>,
    /// Optional default index script appended when `$uri` ends with `/` (`fastcgi_index`).
    pub index: Option<String>,
    /// Optional pre-compiled linear-time regex for `fastcgi_split_path_info`.
    split_path_info: Option<Regex>,
    /// Connect timeout.
    pub connect_timeout: Duration,
    /// Read timeout (`fastcgi_read_timeout`).
    pub read_timeout: Duration,
    /// Send timeout (`fastcgi_send_timeout`).
    pub send_timeout: Duration,
    /// Whether `FCGI_KEEP_CONN` and cross-thread connection pooling are enabled.
    pub keep_conn: bool,
}

impl CompiledFastCgiConfig {
    /// Compiles a [`FastCgiConfig`] IR block into an immutable runtime representation.
    pub fn compile(cfg: &FastCgiConfig) -> Result<Self, FastCgiError> {
        let endpoint = FastCgiEndpoint::parse(&cfg.pass)?;
        let split_path_info = match &cfg.split_path_info {
            Some(pattern) => {
                let re = Regex::new(pattern).map_err(|err| FastCgiError::InvalidSplitPathInfo {
                    pattern: pattern.clone(),
                    message: err.to_string(),
                })?;
                Some(re)
            }
            None => None,
        };

        let params = cfg
            .params
            .iter()
            .map(|(k, v)| (k.clone(), ParamTemplate::parse(v)))
            .collect();

        Ok(Self {
            endpoint,
            params,
            index: cfg.index.clone(),
            split_path_info,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            read_timeout: cfg
                .read_timeout
                .map_or(DEFAULT_READ_TIMEOUT, |d| d.as_duration()),
            send_timeout: cfg
                .send_timeout
                .map_or(DEFAULT_SEND_TIMEOUT, |d| d.as_duration()),
            keep_conn: cfg.keep_conn,
        })
    }

    /// Resolves `$fastcgi_script_name` and `$fastcgi_path_info` for `uri`, applying
    /// `fastcgi_split_path_info` (if configured) and `fastcgi_index` (when ending in `/`).
    #[must_use]
    pub fn resolve_script_and_path_info(&self, uri: &str) -> SplitPathInfo {
        if let Some(re) = &self.split_path_info
            && let Some(caps) = re.captures(uri)
        {
            let mut script_name = caps
                .get(1)
                .map_or_else(|| uri.to_owned(), |m| m.as_str().to_owned());
            let path_info = caps
                .get(2)
                .map_or_else(String::new, |m| m.as_str().to_owned());

            if script_name.ends_with('/')
                && let Some(idx) = &self.index
            {
                script_name.push_str(idx);
            }
            return SplitPathInfo {
                script_name,
                path_info,
            };
        }

        let mut script_name = uri.to_owned();
        if script_name.ends_with('/')
            && let Some(idx) = &self.index
        {
            script_name.push_str(idx);
        }
        SplitPathInfo {
            script_name,
            path_info: String::new(),
        }
    }

    /// Builds and validates the ordered FastCGI `FCGI_PARAMS` list for an HTTP request.
    ///
    /// Enforces security invariants before returning:
    /// - Rejects embedded NUL (`\0`) bytes in URI, document root, script path, or any parameter
    ///   name/value (`NGN-SEC-045`).
    /// - Rejects `..` path traversal segments in `uri` or resolved `script_name` (`NGN-SEC-045`).
    /// - Unconditionally strips client `Proxy` headers so untrusted requests can never populate
    ///   `HTTP_PROXY` (CVE-2016-5385 "httpoxy", `NGN-SEC-013`).
    pub fn try_build_params(
        &self,
        meta: &FastCgiRequestMeta,
        extra_vars: Option<&HashMap<String, String>>,
    ) -> Result<Vec<(String, String)>, FastCgiError> {
        let split = self.resolve_script_and_path_info(&meta.uri);

        if meta.uri.contains('\0')
            || meta.document_root.contains('\0')
            || split.script_name.contains('\0')
            || split.path_info.contains('\0')
        {
            return Err(FastCgiError::InvalidParam(
                "FastCGI request path or document_root contains NUL byte".to_owned(),
            ));
        }

        if has_parent_dir_segment(&meta.uri)
            || has_parent_dir_segment(&split.script_name)
            || has_parent_dir_segment(&split.path_info)
        {
            return Err(FastCgiError::InvalidParam(format!(
                "FastCGI script/path_info ('{}' / '{}') contains disallowed '..' traversal segment",
                split.script_name, split.path_info
            )));
        }

        let params = self.build_params_with_split(meta, &split, extra_vars);
        for (key, value) in &params {
            if key.contains('\0') || value.contains('\0') {
                return Err(FastCgiError::InvalidParam(format!(
                    "FastCGI parameter '{key}' contains NUL byte"
                )));
            }
        }
        Ok(params)
    }

    /// Builds the ordered FastCGI `FCGI_PARAMS` list for an HTTP request.
    ///
    /// 1. Evaluates all configured `fastcgi_param` templates against [`FastCgiRequestMeta`] and
    ///    optional `extra_vars`.
    /// 2. Fills any standard CGI/1.1 baseline parameters not explicitly overridden by
    ///    `fastcgi_param`.
    /// 3. Forwards incoming HTTP request headers as `HTTP_<UPPER_SNAKE>` (merging duplicate
    ///    headers per RFC 9110 / RFC 6265, unconditionally stripping `Proxy` / `HTTP_PROXY` for
    ///    CVE-2016-5385 httpoxy defense, and preserving explicit `fastcgi_param HTTP_*` overrides).
    ///
    /// Prefer [`Self::try_build_params`] for direct callers to reject `..` traversal and `\0`
    /// bytes cleanly.
    #[must_use]
    pub fn build_params(
        &self,
        meta: &FastCgiRequestMeta,
        extra_vars: Option<&HashMap<String, String>>,
    ) -> Vec<(String, String)> {
        let needs_sanitize = meta.uri.contains('\0')
            || meta.document_root.contains('\0')
            || meta.request_uri.contains('\0')
            || has_parent_dir_segment(&meta.uri)
            || meta
                .headers
                .iter()
                .any(|(k, v)| k.contains('\0') || v.contains('\0'));

        if !needs_sanitize {
            let split = self.resolve_script_and_path_info(&meta.uri);
            if !split.script_name.contains('\0')
                && !split.path_info.contains('\0')
                && !has_parent_dir_segment(&split.script_name)
                && !has_parent_dir_segment(&split.path_info)
            {
                return self.build_params_with_split(meta, &split, extra_vars);
            }
        }

        let mut safe_meta = meta.clone();
        safe_meta.uri = sanitize_fastcgi_path(&meta.uri);
        safe_meta.document_root = meta.document_root.replace('\0', "");
        safe_meta.request_uri = sanitize_request_uri(&meta.request_uri);
        safe_meta.headers = meta
            .headers
            .iter()
            .map(|(k, v)| (k.replace('\0', ""), v.replace('\0', "")))
            .collect();

        let mut split = self.resolve_script_and_path_info(&safe_meta.uri);
        split.script_name = sanitize_fastcgi_path(&split.script_name);
        split.path_info = sanitize_fastcgi_path(&split.path_info);

        let mut params = self.build_params_with_split(&safe_meta, &split, extra_vars);
        for (k, v) in &mut params {
            if k.contains('\0') {
                *k = k.replace('\0', "");
            }
            if v.contains('\0') {
                *v = v.replace('\0', "");
            }
        }
        params
    }

    fn build_params_with_split(
        &self,
        meta: &FastCgiRequestMeta,
        split: &SplitPathInfo,
        extra_vars: Option<&HashMap<String, String>>,
    ) -> Vec<(String, String)> {
        let mut out = Vec::with_capacity(self.params.len() + meta.headers.len() + 16);
        let mut explicit_keys: HashSet<String> = HashSet::with_capacity(self.params.len() + 16);

        for (key, template) in &self.params {
            let val = template.render(|var| meta.resolve_var(var, split, extra_vars));
            explicit_keys.insert(key.clone());
            out.push((key.clone(), val));
        }

        // Populate standard CGI/1.1 defaults when not already set by explicit `fastcgi_param`.
        let mut push_default = |key: &str, value: String| {
            if !explicit_keys.contains(key) {
                explicit_keys.insert(key.to_owned());
                out.push((key.to_owned(), value));
            }
        };

        let script_filename = join_doc_root(&meta.document_root, &split.script_name);
        push_default("GATEWAY_INTERFACE", "CGI/1.1".to_owned());
        push_default(
            "SERVER_SOFTWARE",
            concat!("nginora/", env!("CARGO_PKG_VERSION")).to_owned(),
        );
        push_default("REQUEST_METHOD", meta.method.clone());
        push_default("QUERY_STRING", meta.query_string.clone());
        push_default("SCRIPT_NAME", split.script_name.clone());
        push_default("SCRIPT_FILENAME", script_filename);
        if !split.path_info.is_empty() {
            push_default("PATH_INFO", split.path_info.clone());
        }
        push_default("REQUEST_URI", meta.request_uri.clone());
        push_default("DOCUMENT_URI", meta.uri.clone());
        push_default("DOCUMENT_ROOT", meta.document_root.clone());
        push_default("SERVER_PROTOCOL", meta.server_protocol.clone());
        push_default("REQUEST_SCHEME", meta.scheme.clone());
        if meta.scheme.eq_ignore_ascii_case("https") {
            push_default("HTTPS", "on".to_owned());
        }
        push_default(
            "CONTENT_TYPE",
            meta.content_type.clone().unwrap_or_default(),
        );
        push_default(
            "CONTENT_LENGTH",
            meta.content_length
                .map(|n| n.to_string())
                .unwrap_or_default(),
        );
        push_default("REMOTE_ADDR", meta.remote_addr.clone());
        push_default("REMOTE_PORT", meta.remote_port.to_string());
        push_default("SERVER_ADDR", meta.server_addr.clone());
        push_default("SERVER_PORT", meta.server_port.to_string());
        push_default("SERVER_NAME", meta.server_name.clone());

        // Forward HTTP request headers as `HTTP_<UPPER_SNAKE>` (merging repeated headers).
        let mut http_headers: Vec<(String, String)> = Vec::with_capacity(meta.headers.len());
        let mut header_index: HashMap<String, usize> = HashMap::with_capacity(meta.headers.len());

        for (raw_name, value) in &meta.headers {
            // CGI exposes Content-Type and Content-Length as dedicated top-level vars.
            // Unconditionally strip `Proxy` (CVE-2016-5385 "httpoxy", NGN-SEC-013) so untrusted
            // clients can never inject `HTTP_PROXY` into PHP-FPM/CGI backends.
            if raw_name.eq_ignore_ascii_case("content-type")
                || raw_name.eq_ignore_ascii_case("content-length")
                || raw_name.eq_ignore_ascii_case("proxy")
            {
                continue;
            }
            let cgi_name = http_header_to_cgi_name(raw_name);
            if cgi_name == "HTTP_PROXY" || explicit_keys.contains(&cgi_name) {
                continue;
            }
            if let Some(&idx) = header_index.get(&cgi_name) {
                if let Some((_, existing)) = http_headers.get_mut(idx) {
                    if cgi_name == "HTTP_COOKIE" {
                        existing.push_str("; ");
                    } else {
                        existing.push_str(", ");
                    }
                    existing.push_str(value);
                }
            } else {
                header_index.insert(cgi_name.clone(), http_headers.len());
                http_headers.push((cgi_name, value.clone()));
            }
        }

        out.extend(http_headers);
        out
    }
}

/// HTTP request metadata passed by the Data Plane (`nginora-proxy`) to [`CompiledFastCgiConfig`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FastCgiRequestMeta {
    /// HTTP method (`GET`, `POST`, etc.).
    pub method: String,
    /// Normalized request path (`$uri`, e.g., `"/index.php"`).
    pub uri: String,
    /// Raw request URI including query string (`$request_uri`, e.g., `"/index.php?a=1"`).
    pub request_uri: String,
    /// Query string without leading `?` (`$query_string`).
    pub query_string: String,
    /// Resolved document root (`$document_root`, e.g., `"/var/www/html"`).
    pub document_root: String,
    /// HTTP protocol string (`"HTTP/1.1"`, `"HTTP/2.0"`).
    pub server_protocol: String,
    /// Request scheme (`"http"` or `"https"`).
    pub scheme: String,
    /// Matched `server_name` (`$server_name`).
    pub server_name: String,
    /// Local listener IP address (`$server_addr`).
    pub server_addr: String,
    /// Local listener port (`$server_port`).
    pub server_port: u16,
    /// Client IP address (`$remote_addr`).
    pub remote_addr: String,
    /// Client TCP port (`$remote_port`).
    pub remote_port: u16,
    /// Request `Content-Type` header value, if present.
    pub content_type: Option<String>,
    /// Request `Content-Length` value, if present.
    pub content_length: Option<u64>,
    /// Incoming HTTP request headers `(name, value)`.
    pub headers: Vec<(String, String)>,
}

impl Default for FastCgiRequestMeta {
    fn default() -> Self {
        Self {
            method: "GET".to_owned(),
            uri: "/".to_owned(),
            request_uri: "/".to_owned(),
            query_string: String::new(),
            document_root: String::new(),
            server_protocol: "HTTP/1.1".to_owned(),
            scheme: "http".to_owned(),
            server_name: "localhost".to_owned(),
            server_addr: "127.0.0.1".to_owned(),
            server_port: 80,
            remote_addr: "127.0.0.1".to_owned(),
            remote_port: 0,
            content_type: None,
            content_length: None,
            headers: Vec::new(),
        }
    }
}

impl FastCgiRequestMeta {
    /// Resolves a single Nginx variable name (without leading `$`) for `fastcgi_param` expansion.
    fn resolve_var(
        &self,
        var: &str,
        split: &SplitPathInfo,
        extra_vars: Option<&HashMap<String, String>>,
    ) -> Option<String> {
        match var {
            "fastcgi_script_name" => Some(split.script_name.clone()),
            "fastcgi_path_info" => Some(split.path_info.clone()),
            "document_root" | "realpath_root" => Some(self.document_root.clone()),
            "uri" | "document_uri" => Some(self.uri.clone()),
            "request_uri" => Some(self.request_uri.clone()),
            "query_string" | "args" => Some(self.query_string.clone()),
            "is_args" => Some(if self.query_string.is_empty() {
                String::new()
            } else {
                "?".to_owned()
            }),
            "request_method" => Some(self.method.clone()),
            "content_type" => Some(self.content_type.clone().unwrap_or_default()),
            "content_length" => Some(
                self.content_length
                    .map(|n| n.to_string())
                    .unwrap_or_default(),
            ),
            "server_protocol" => Some(self.server_protocol.clone()),
            "scheme" => Some(self.scheme.clone()),
            "https" => Some(if self.scheme.eq_ignore_ascii_case("https") {
                "on".to_owned()
            } else {
                String::new()
            }),
            "server_name" => Some(self.server_name.clone()),
            "server_addr" => Some(self.server_addr.clone()),
            "server_port" => Some(self.server_port.to_string()),
            "remote_addr" => Some(self.remote_addr.clone()),
            "remote_port" => Some(self.remote_port.to_string()),
            "host" => {
                if let Some(h) = self.find_header("host") {
                    Some(strip_host_port(h).to_ascii_lowercase())
                } else {
                    Some(self.server_name.clone())
                }
            }
            "http_host" => Some(self.find_header("host").unwrap_or_default().to_owned()),
            other => {
                if let Some(header_key) = other.strip_prefix("http_") {
                    let normalized = header_key.replace('_', "-");
                    return Some(self.find_header(&normalized).unwrap_or_default().to_owned());
                }
                extra_vars.and_then(|map| map.get(other).cloned())
            }
        }
    }

    fn find_header(&self, target_lower: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(target_lower))
            .map(|(_, v)| v.as_str())
    }
}

/// Converts an HTTP header name (e.g. `"X-Forwarded-For"`) into its CGI variable name
/// (`"HTTP_X_FORWARDED_FOR"`).
#[must_use]
pub fn http_header_to_cgi_name(header_name: &str) -> String {
    let mut out = String::with_capacity(5 + header_name.len());
    out.push_str("HTTP_");
    for b in header_name.bytes() {
        if b == b'-' {
            out.push('_');
        } else {
            out.push(char::from(b.to_ascii_uppercase()));
        }
    }
    out
}

/// Concatenates `$document_root` and `$fastcgi_script_name` cleanly without double-slash drift
/// when `$document_root` has a trailing slash.
fn join_doc_root(doc_root: &str, script_name: &str) -> String {
    if doc_root.is_empty() {
        return script_name.to_owned();
    }
    let root_trimmed = doc_root.strip_suffix('/').unwrap_or(doc_root);
    let mut out = String::with_capacity(root_trimmed.len() + script_name.len() + 1);
    out.push_str(root_trimmed);
    if !script_name.starts_with('/') {
        out.push('/');
    }
    out.push_str(script_name);
    out
}

/// Bracket-aware IPv6/IPv4/hostname port stripping for `$host` (`NGN-SEC-045`).
///
/// Examples:
/// - `"[::1]:8080"` -> `"[::1]"`
/// - `"[2001:db8::1]"` -> `"[2001:db8::1]"`
/// - `"example.com:8443"` -> `"example.com"`
/// - `"::1"` -> `"::1"` (unbracketed IPv6 preserved without truncation)
fn strip_host_port(host: &str) -> &str {
    let trimmed = host.trim();
    if trimmed.starts_with('[') {
        if let Some(close_idx) = trimmed.find(']') {
            return trimmed.get(..=close_idx).unwrap_or(trimmed);
        }
        return trimmed;
    }
    // Strip `:port` only when there is a single colon (IPv4 or hostname).
    if let Some((name, rest)) = trimmed.split_once(':')
        && !rest.contains(':')
    {
        return name;
    }
    trimmed
}

/// Returns `true` if `path` contains a `..` parent-directory traversal segment (raw or
/// percent-decoded, separated by `/` or `\`).
fn has_parent_dir_segment(path: &str) -> bool {
    if path.split(['/', '\\']).any(|seg| seg == "..") {
        return true;
    }
    let decoded = percent_decode_path_lossy(path);
    decoded.split(['/', '\\']).any(|seg| seg == "..")
}

fn sanitize_request_uri(raw: &str) -> String {
    let no_nul = raw.replace('\0', "");
    match no_nul.split_once('?') {
        Some((path, query)) => format!("{}?{query}", sanitize_fastcgi_path(path)),
        None => sanitize_fastcgi_path(&no_nul),
    }
}

fn sanitize_fastcgi_path(raw: &str) -> String {
    let no_nul = raw.replace('\0', "");
    let decoded = percent_decode_path_lossy(&no_nul);
    let leading_slash = decoded.starts_with('/') || decoded.starts_with('\\');
    let mut stack: Vec<&str> = Vec::new();
    for seg in decoded.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            let _ = stack.pop();
            continue;
        }
        stack.push(seg);
    }
    if stack.is_empty() {
        return if leading_slash {
            "/".to_owned()
        } else {
            String::new()
        };
    }
    let mut out = String::with_capacity(decoded.len());
    if leading_slash {
        out.push('/');
    }
    out.push_str(&stack.join("/"));
    out
}

fn percent_decode_path_lossy(raw: &str) -> String {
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
            let decoded_byte = (n1 << 4) | n2;
            if decoded_byte != 0 {
                out.push(decoded_byte);
            }
            i = i.saturating_add(3);
            continue;
        }
        if b != 0 {
            out.push(b);
        }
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
