//! Immutable compiled `RuntimeSnapshot`, deterministic `RuntimeOverlay` merger, and non-blocking
//! `SnapshotCompiler` (offloaded to `tokio::task::spawn_blocking`) reconciling warm upstream pools,
//! cache zones, FastCGI pools, WAF rate-limit tables, and SNI `CertStore` across Tier-1 `ArcSwap` reloads.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use http::HeaderName;
use ipnet::IpNet;
use nginora_config::{
    AccessLogConfig, AddTrailerDirective, AuthRequestConfig, AutoindexOptions,
    CompressionExtConfig, DavConfig, DisableSymlinks, DurationSpec, ErrorPageDirective, GrpcConfig,
    HeaderDirective, HtaccessConfig, LimitReqDirective, LocationConfig, LocationModifier,
    MirrorConfig, NginoraConfig, ProxyCookieFlagRule, ProxyCookieRewriteRule, ProxyRedirectRule,
    ProxySslConfig, RuntimeOverlay, SatisfyMode, ServerConfig, SsiConfig, StaticFileConfig,
    SubFilterRule, ValidReferersConfig, WafLocationConfig, WasmFilterConfig,
};
use nginora_fastcgi::{
    CompiledFastCgiConfig, FastCgiClient, FastCgiEndpoint, FastCgiError, FastCgiNextUpstreamPolicy,
    FastCgiPool,
};
use nginora_router::{
    CompiledProxyPass, HeaderTemplate, HttpRouter, LocationId, ProxyPassRewriter, RouteExplanation,
    RouterError, ServerId, TemplateString,
};
use nginora_telemetry::RouteMetricsHandle;
use nginora_waf::{
    AsnAcl, CrsRuleSet, CustomRuleSpec, FloodDetectorConfig, MmdbReader, RateLimitZoneRegistry,
    WafEngine, WafError, load_custom_ruleset_file,
};
use regex::{Regex, RegexBuilder};
use sha2::{Digest as Sha2Digest, Sha256};
use thiserror::Error;
use tokio::sync::Semaphore;

use crate::auth::{
    ApiKeyAuthenticator, AuthError, HmacAuthenticator, HtpasswdVerifier, JwtAuthenticator,
};
use crate::cache::{CacheManager, CacheZoneRuntime, CompiledCachePolicy};
use crate::htaccess::HtaccessCache;
use crate::response::{
    CompiledExpires, CompiledHeaderTemplate, CompiledResponsePolicy, StaticFileCache,
    StubStatusCounters, SubFilterRuntime, resolve_inherited_headers,
};
use crate::tls::{
    CertSource, CertStore, CompiledCert, CompiledDownstreamSslPolicy, TlsCertError,
    read_private_key_zeroizing,
};
use crate::upstream::{AsyncDnsResolver, UpstreamPool, UpstreamRuntimeRegistry};
use crate::wasm::{WasmError, WasmFilterPlugin};

/// Dense upstream pool identifier indexing into `RuntimeSnapshot::upstreams` via `.get()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct UpstreamId(pub u32);

/// Errors emitted when compiling a [`RuntimeSnapshot`] on the Control Plane.
#[derive(Debug, Error)]
pub enum SnapshotCompileError {
    /// Router compilation error (invalid regex, duplicate `default_server`, invalid `proxy_pass`).
    #[error("router compilation failed: {0}")]
    Router(#[from] RouterError),
    /// WAF compilation error (invalid CIDR, CRS rule, or JS challenge secret).
    #[error("WAF compilation failed: {0}")]
    Waf(#[from] WafError),
    /// FastCGI location compilation error.
    #[error("FastCGI compilation failed: {0}")]
    FastCgi(#[from] FastCgiError),
    /// TLS PEM certificate or key error.
    #[error("TLS certificate compilation failed: {0}")]
    Tls(#[from] TlsCertError),
    /// Authentication plugin configuration or key file loading error.
    #[error("authentication configuration failed: {0}")]
    Auth(#[from] AuthError),
    /// WebAssembly filter plugin loading or compilation error.
    #[error("wasm filter compilation failed: {0}")]
    Wasm(#[from] WasmError),
    /// Invalid regex pattern in `proxy_redirect` or `proxy_cookie_*`.
    #[error("invalid regex in configuration: {0}")]
    Regex(#[from] regex::Error),
    /// Blocking task join error.
    #[error("snapshot compiler background task failed: {0}")]
    Join(String),
    /// Runtime upstream limits rejected the merged configuration before pool construction.
    #[error("invalid upstream runtime limits: {0}")]
    UpstreamLimits(String),
}

/// Pre-parsed upstream retry policy (`proxy_next_upstream*` / `grpc_next_upstream`).
#[derive(Debug, Clone)]
pub struct CompiledRetryPolicy {
    /// Maximum attempts (`0` = number of peers, capped at `16`).
    pub max_tries: u8,
    /// Maximum cumulative retry window (`proxy_next_upstream_timeout`).
    pub timeout: Option<Duration>,
    /// Retry on TCP/TLS connection or socket write error (`error`).
    pub on_error: bool,
    /// Retry on connect/read/write timeout (`timeout`).
    pub on_timeout: bool,
    /// Retry on malformed upstream response header (`invalid_header`).
    pub on_invalid_header: bool,
    /// Retry on upstream `500` (`http_500`).
    pub on_http_500: bool,
    /// Retry on upstream `502` (`http_502`).
    pub on_http_502: bool,
    /// Retry on upstream `503` (`http_503`).
    pub on_http_503: bool,
    /// Retry on upstream `504` (`http_504`).
    pub on_http_504: bool,
    /// Retry on upstream `429` (`http_429`).
    pub on_http_429: bool,
    /// Retry on upstream `403` (`http_403`).
    pub on_http_403: bool,
    /// Retry on upstream `404` (`http_404`).
    pub on_http_404: bool,
    /// Explicitly permit retrying non-idempotent methods (`POST`, `PATCH`, `LOCK`).
    pub non_idempotent: bool,
    /// Disabled completely (`proxy_next_upstream off;`).
    pub disabled: bool,
}

impl Default for CompiledRetryPolicy {
    fn default() -> Self {
        // Nginx default: `proxy_next_upstream error timeout;`
        Self {
            max_tries: 0,
            timeout: None,
            on_error: true,
            on_timeout: true,
            on_invalid_header: false,
            on_http_500: false,
            on_http_502: false,
            on_http_503: false,
            on_http_504: false,
            on_http_429: false,
            on_http_403: false,
            on_http_404: false,
            non_idempotent: false,
            disabled: false,
        }
    }
}

impl CompiledRetryPolicy {
    fn compile(tokens: &[String], tries: Option<u32>, timeout: Option<DurationSpec>) -> Self {
        let max_tries = tries
            .map(|t| u8::try_from(t.min(16)).unwrap_or(16))
            .unwrap_or(0);
        let timeout_dur = timeout.map(|d| d.as_duration()).filter(|d| !d.is_zero());

        if tokens.is_empty() {
            return Self {
                max_tries,
                timeout: timeout_dur,
                ..Self::default()
            };
        }

        let mut pol = Self {
            max_tries,
            timeout: timeout_dur,
            on_error: false,
            on_timeout: false,
            on_invalid_header: false,
            on_http_500: false,
            on_http_502: false,
            on_http_503: false,
            on_http_504: false,
            on_http_429: false,
            on_http_403: false,
            on_http_404: false,
            non_idempotent: false,
            disabled: false,
        };

        for tok in tokens {
            if tok.eq_ignore_ascii_case("off") {
                pol.disabled = true;
            } else if tok.eq_ignore_ascii_case("error") {
                pol.on_error = true;
            } else if tok.eq_ignore_ascii_case("timeout") {
                pol.on_timeout = true;
            } else if tok.eq_ignore_ascii_case("invalid_header") {
                pol.on_invalid_header = true;
            } else if tok.eq_ignore_ascii_case("http_500") {
                pol.on_http_500 = true;
            } else if tok.eq_ignore_ascii_case("http_502") {
                pol.on_http_502 = true;
            } else if tok.eq_ignore_ascii_case("http_503") {
                pol.on_http_503 = true;
            } else if tok.eq_ignore_ascii_case("http_504") {
                pol.on_http_504 = true;
            } else if tok.eq_ignore_ascii_case("http_429") {
                pol.on_http_429 = true;
            } else if tok.eq_ignore_ascii_case("http_403") {
                pol.on_http_403 = true;
            } else if tok.eq_ignore_ascii_case("http_404") {
                pol.on_http_404 = true;
            } else if tok.eq_ignore_ascii_case("non_idempotent") {
                pol.non_idempotent = true;
            }
        }
        pol
    }

    /// Returns `true` if `status` triggers upstream failover under this policy.
    #[must_use]
    pub const fn should_retry_status(&self, status: u16) -> bool {
        if self.disabled {
            return false;
        }
        match status {
            500 => self.on_http_500,
            502 => self.on_http_502,
            503 => self.on_http_503,
            504 => self.on_http_504,
            429 => self.on_http_429,
            403 => self.on_http_403,
            404 => self.on_http_404,
            _ => false,
        }
    }

    /// Returns `true` when `method` is permitted to retry under `non_idempotent`.
    #[must_use]
    pub fn can_retry_method(&self, method: &http::Method) -> bool {
        if self.non_idempotent {
            return true;
        }
        matches!(
            *method,
            http::Method::GET
                | http::Method::HEAD
                | http::Method::PUT
                | http::Method::DELETE
                | http::Method::OPTIONS
                | http::Method::TRACE
        )
    }
}

/// Pre-compiled `proxy_redirect` rewrite rule.
#[derive(Debug, Clone)]
pub enum CompiledProxyRedirect {
    /// Disable redirect rewriting (`proxy_redirect off;`).
    Off,
    /// Rewrite `proxy_pass` URL prefix to the matched `location` prefix (`proxy_redirect default;`).
    Default {
        /// Static `proxy_pass` URL prefix (e.g. `http://backend/v1/`).
        pass_prefix: Box<str>,
        /// Matched location prefix (e.g. `/api/`).
        location_prefix: Box<str>,
    },
    /// Exact/prefix replacement (`proxy_redirect <from> <to>;`).
    Exact {
        /// Prefix matched at the start of `Location` / `Refresh` URI.
        from: TemplateString,
        /// Replacement prefix.
        to: TemplateString,
    },
    /// Linear-time regular expression replacement (`proxy_redirect ~<pat> <repl>;`).
    Regex {
        /// Pre-compiled linear-time regex.
        regex: Regex,
        /// Replacement template supporting `$1`..`$9` and Nginora variables.
        replacement: TemplateString,
    },
}

/// Pre-compiled `proxy_cookie_domain` or `proxy_cookie_path` rewrite rule.
#[derive(Debug, Clone)]
pub enum CompiledCookieRewrite {
    /// Literal exact match (`off` disables rule or matches literal domain/path).
    Exact {
        /// Literal pattern to match.
        pattern: Box<str>,
        /// Replacement string supporting `$var` templates.
        replacement: TemplateString,
    },
    /// Linear-time regular expression match (`~` or `~*`).
    Regex {
        /// Pre-compiled linear-time regex.
        regex: Regex,
        /// Replacement template supporting `$1`..`$9` and `$var` variables.
        replacement: TemplateString,
    },
}

/// Pre-compiled `proxy_cookie_flags` rule modifying `Set-Cookie` attributes.
#[derive(Debug, Clone)]
pub enum CompiledCookieFlag {
    /// Exact cookie name match (or `"off"` to clear inherited flags).
    Exact {
        /// Cookie name (case-sensitive per RFC 6265) or `"off"`.
        cookie: Box<str>,
        /// Flags (`secure`, `nosecure`, `httponly`, `nohttponly`, `samesite=...`, `nosamesite`).
        flags: Box<[Box<str>]>,
    },
    /// Regex cookie name match (`~` or `~*`).
    Regex {
        /// Pre-compiled linear-time regex matching cookie name.
        regex: Regex,
        /// Flags to apply.
        flags: Box<[Box<str>]>,
    },
}

/// Pre-compiled HMAC request signature authenticator (`auth_hmac*`).
#[derive(Debug, Clone)]
pub struct CompiledHmacAuth {
    /// Verifier instance.
    pub authenticator: Arc<HmacAuthenticator>,
}

/// Pre-compiled extended FastCGI routing, caching, and failover configuration.
#[derive(Debug, Clone)]
pub struct CompiledFastCgiExt {
    /// Dynamic `fastcgi_pass` template when `$var` variables are present.
    pub pass_template: Option<TemplateString>,
    /// Resolved `upstream {}` pool ID when `fastcgi_pass <pool>` names an upstream cluster.
    pub upstream_id: Option<UpstreamId>,
    /// Failover policy compiled from `fastcgi_next_upstream*`.
    pub next_upstream: FastCgiNextUpstreamPolicy,
    /// Optional `fastcgi_cache` zone runtime.
    pub cache_zone: Option<Arc<CacheZoneRuntime>>,
    /// Pre-compiled `fastcgi_cache_key` template.
    pub cache_key_template: Option<TemplateString>,
    /// Per-status `fastcgi_cache_valid` TTLs.
    pub cache_valid: Box<[(Vec<u16>, DurationSpec)]>,
    /// Response buffering toggle (`fastcgi_buffering`, default `true`).
    pub buffering: bool,
    /// Intercept `>= 300` FastCGI responses via `error_page` (`fastcgi_intercept_errors`).
    pub intercept_errors: bool,
}

/// Pre-compiled `valid_referers` policy (`none`, `blocked`, `server_names`, domains, wildcards,
/// URL prefixes, and linear-time regexes).
#[derive(Debug, Clone)]
pub struct CompiledValidReferers {
    allow_none: bool,
    allow_blocked: bool,
    exact_hosts: Vec<String>,
    leading_wildcards: Vec<String>,
    trailing_wildcards: Vec<String>,
    url_prefixes: Vec<String>,
    regexes: Vec<Regex>,
}

impl CompiledValidReferers {
    /// Compiles [`ValidReferersConfig`] merged with enclosing `server_names`.
    pub fn compile(
        cfg: &ValidReferersConfig,
        server_names: &[String],
    ) -> Result<Self, SnapshotCompileError> {
        let mut exact_hosts = Vec::new();
        let mut leading_wildcards = Vec::new();
        let mut trailing_wildcards = Vec::new();
        let mut url_prefixes = Vec::new();
        let mut regexes = Vec::with_capacity(cfg.regexes.len());

        let mut push_domain_pattern = |raw: &str| {
            let clean = raw
                .trim()
                .strip_prefix("http://")
                .or_else(|| raw.trim().strip_prefix("https://"))
                .unwrap_or(raw.trim())
                .to_ascii_lowercase();
            if clean.is_empty() {
                return;
            }
            if clean.contains('/') {
                url_prefixes.push(clean);
            } else if let Some(rest) = clean.strip_prefix("*.") {
                leading_wildcards.push(format!(".{rest}"));
            } else if let Some(rest) = clean.strip_prefix('.') {
                exact_hosts.push(rest.to_owned());
                leading_wildcards.push(format!(".{rest}"));
            } else if let Some(prefix) = clean.strip_suffix(".*") {
                trailing_wildcards.push(format!("{prefix}."));
            } else {
                exact_hosts.push(clean);
            }
        };

        if cfg.allow_server_names {
            for sn in server_names {
                if let Some(pat) = sn.strip_prefix("~*") {
                    if let Ok(re) = RegexBuilder::new(pat).case_insensitive(true).build() {
                        regexes.push(re);
                    }
                } else if let Some(pat) = sn.strip_prefix('~') {
                    if let Ok(re) = Regex::new(pat) {
                        regexes.push(re);
                    }
                } else if sn != "_" {
                    push_domain_pattern(sn);
                }
            }
        }
        for d in &cfg.domains {
            push_domain_pattern(d);
        }
        for r in &cfg.regexes {
            let re = RegexBuilder::new(&r.pattern)
                .case_insensitive(r.case_insensitive)
                .build()?;
            regexes.push(re);
        }

        Ok(Self {
            allow_none: cfg.allow_none,
            allow_blocked: cfg.allow_blocked,
            exact_hosts,
            leading_wildcards,
            trailing_wildcards,
            url_prefixes,
            regexes,
        })
    }

    /// Returns `true` when `referer` matches one of the configured `valid_referers` rules.
    #[must_use]
    pub fn is_valid(&self, referer: Option<&str>) -> bool {
        let raw = referer.map(str::trim).unwrap_or("");
        if raw.is_empty() {
            return self.allow_none;
        }
        let after_scheme = if raw.len() >= 7
            && raw
                .get(..7)
                .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
        {
            raw.get(7..).unwrap_or("")
        } else if raw.len() >= 8
            && raw
                .get(..8)
                .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
        {
            raw.get(8..).unwrap_or("")
        } else {
            return self.allow_blocked;
        };

        let after_lower = after_scheme.to_ascii_lowercase();
        let authority = after_lower.split(['/', '?', '#']).next().unwrap_or("");
        let host = if authority.starts_with('[') {
            authority
                .find(']')
                .and_then(|end| authority.get(..=end))
                .unwrap_or(authority)
        } else {
            authority.split(':').next().unwrap_or(authority)
        };

        self.exact_hosts.iter().any(|h| h == host)
            || self.leading_wildcards.iter().any(|suf| host.ends_with(suf))
            || self
                .trailing_wildcards
                .iter()
                .any(|pfx| host.starts_with(pfx))
            || self.url_prefixes.iter().any(|p| after_lower.starts_with(p))
            || self.regexes.iter().any(|re| re.is_match(raw))
    }
}

/// Pre-compiled per-location execution metadata indexed by `LocationId(u32)`.
#[derive(Clone)]
pub struct CompiledRouteExt {
    /// Dense integer upstream index when static `proxy_pass` or `grpc_pass` targets a declared `upstream {}`.
    pub upstream_id: Option<UpstreamId>,
    /// Optional `limit_except` method-restricted `proxy_pass` override (`NGN-SEC-006` / `NGN-SEC-023`).
    pub limit_except_proxy_pass: Option<(CompiledProxyPass, Option<UpstreamId>)>,
    /// Pre-compiled response header & compression policy (`LocalResponseWriter` & `response_filter`).
    pub response_policy: CompiledResponsePolicy,
    /// Effective `client_max_body_size` in bytes (`0` = unlimited).
    pub client_max_body_size: u64,
    /// Effective `client_body_timeout` inherited from `http`/`server`/parent `location`.
    pub client_body_timeout: Duration,
    /// Effective `send_timeout` inherited from `http`/`server`/parent `location`.
    pub send_timeout: Duration,
    /// Effective `proxy_request_buffering` toggle (`true` by default).
    pub proxy_request_buffering: bool,
    /// Effective `default_type` MIME string.
    pub default_type: Box<str>,
    /// Effective `types {}` extension-to-MIME map.
    pub mime_types: Arc<BTreeMap<String, String>>,
    /// Whether `types {}` was explicitly declared in this scope or an ancestor scope.
    pub mime_types_explicit: bool,
    /// Deterministic hash isolating `StaticFileCache` entries across MIME scopes.
    pub mime_scope_hash: u64,
    /// Effective static file serving settings (`root`, `alias`, `index`, `try_files`, `etag`, `autoindex`, `disable_symlinks`).
    pub static_files: StaticFileConfig,
    /// Optional pre-compiled FastCGI backend configuration.
    pub fastcgi: Option<CompiledFastCgiConfig>,
    /// Extended FastCGI directives (`fastcgi_next_upstream`, `fastcgi_cache*`, `fastcgi_buffering`, `upstream {}` / `$var`).
    pub fastcgi_ext: CompiledFastCgiExt,
    /// Optional HTTP response cache zone runtime.
    pub cache_zone: Option<Arc<CacheZoneRuntime>>,
    /// Pre-compiled per-location cache policy (`proxy_cache_lock`, `use_stale`, `valid`, `methods`, `min_uses`).
    pub cache_policy: Option<Arc<CompiledCachePolicy>>,
    /// Pre-compiled `proxy_cache_key` template (default `"$scheme:$server_port:$host$request_uri"`, `NGN-SEC-003`).
    pub cache_key_template: Option<TemplateString>,
    /// Pre-compiled `proxy_cache_bypass` condition templates (`NGN-SEC-003`).
    pub cache_bypass: Box<[TemplateString]>,
    /// Pre-compiled `proxy_no_cache` condition templates (`NGN-SEC-003`).
    pub no_cache: Box<[TemplateString]>,
    /// Per-status cache validity durations (`proxy_cache_valid`).
    pub cache_valid: Vec<(Vec<u16>, DurationSpec)>,
    /// `proxy_cache_use_stale` conditions.
    pub cache_use_stale: Vec<String>,
    /// Force HTTP/2 to upstream (`proxy_http_version 2` or `grpc_pass`).
    pub upstream_h2: bool,
    /// Whether HTTP/1.1 `Upgrade` tunneling is permitted (`proxy_http_version 1.1` + `Upgrade` in `proxy_set_headers`).
    pub allow_h1_upgrade: bool,
    /// Upstream connect timeout (`proxy_connect_timeout` / `grpc_connect_timeout`).
    pub connect_timeout: Duration,
    /// Upstream read timeout (`proxy_read_timeout` / `grpc_read_timeout`).
    pub read_timeout: Duration,
    /// Upstream write/send timeout (`proxy_send_timeout` / `grpc_send_timeout`).
    pub write_timeout: Duration,
    /// Response buffering toggle (`false` for immediate SSE/streaming flush).
    pub proxy_buffering: bool,
    /// Forward request body upstream (`proxy_pass_request_body`).
    pub proxy_pass_request_body: bool,
    /// Forward request headers upstream (`proxy_pass_request_headers`).
    pub proxy_pass_request_headers: bool,
    /// Send outbound HAProxy PROXY protocol header on upstream connect (`proxy_protocol`).
    pub proxy_protocol: bool,
    /// Headers hidden from upstream responses (`proxy_hide_header`).
    pub hide_headers: Box<[HeaderName]>,
    /// Headers explicitly passed from upstream responses (`proxy_pass_header`).
    pub pass_headers: Box<[HeaderName]>,
    /// Legacy `proxy_redirect` prefix rewrites `(from, to)`.
    pub proxy_redirects: Box<[(String, String)]>,
    /// Full pre-compiled `proxy_redirect` rules (`Off`, `Default`, `Exact`, `Regex`).
    pub proxy_redirect_rules: Box<[CompiledProxyRedirect]>,
    /// `proxy_cookie_domain` rewrite rules.
    pub proxy_cookie_domains: Box<[CompiledCookieRewrite]>,
    /// `proxy_cookie_path` rewrite rules.
    pub proxy_cookie_paths: Box<[CompiledCookieRewrite]>,
    /// `proxy_cookie_flags` rewrite rules.
    pub proxy_cookie_flags: Box<[CompiledCookieFlag]>,
    /// Effective gRPC configuration (`grpc_*`).
    pub grpc: GrpcConfig,
    /// Pre-compiled `grpc_set_header` templates (`NGN-SEC-056`).
    pub grpc_set_headers: Box<[HeaderTemplate]>,
    /// Effective upstream TLS/SNI settings (`grpc_ssl_*` when `grpc_pass` is active, else `proxy_ssl_*`).
    pub proxy_ssl: ProxySslConfig,
    /// Pre-compiled `proxy_ssl_name` / `grpc_ssl_name` template for per-request SNI expansion.
    pub proxy_ssl_name_template: Option<TemplateString>,
    /// Pre-compiled upstream custom CA bundle (`proxy_ssl_trusted_certificate`, `NGN-SEC-030`).
    #[cfg(any(feature = "tls-openssl", feature = "tls-rustls"))]
    pub proxy_ssl_ca: Option<Arc<pingora_core::protocols::tls::CaType>>,
    /// Pre-compiled upstream mTLS client certificate & key (`proxy_ssl_certificate*`, `NGN-SEC-030`).
    #[cfg(any(feature = "tls-openssl", feature = "tls-rustls"))]
    pub proxy_ssl_client_cert_key: Option<Arc<pingora_core::utils::tls::CertKey>>,
    /// Pre-built redirect-disabled subrequest HTTP/HTTPS client honoring `proxy_ssl_*` (`NGN-SEC-007`).
    pub subrequest_tls_client: Option<reqwest::Client>,
    /// Compiled `proxy_next_upstream` / `grpc_next_upstream` retry policy.
    pub retry_policy: CompiledRetryPolicy,
    /// Whether `proxy_intercept_errors on;` remaps upstream `>= 300` statuses through `error_pages`.
    pub proxy_intercept_errors: bool,
    /// Effective `error_page` mappings.
    pub error_pages: Box<[ErrorPageDirective]>,
    /// Optional `auth_request` subrequest config.
    pub auth_request: Option<AuthRequestConfig>,
    /// Optional `mirror` traffic-shadowing config.
    pub mirror: Option<MirrorConfig>,
    /// Pre-compiled `auth_basic` verifier.
    pub auth_basic: Option<Arc<HtpasswdVerifier>>,
    /// Pre-compiled `auth_jwt` authenticator + whether `jwks_uri` is configured.
    pub auth_jwt: Option<(Arc<JwtAuthenticator>, bool)>,
    /// Pre-compiled `auth_apikey` authenticator.
    pub auth_apikey: Option<Arc<ApiKeyAuthenticator>>,
    /// Pre-compiled `auth_hmac` authenticator.
    pub auth_hmac: Option<CompiledHmacAuth>,
    /// Pre-compiled `wasm_filter` plugins executed in declaration order.
    pub wasm_filters: Box<[Arc<WasmFilterPlugin>]>,
    /// Pre-compiled static `sub_filter` runtime (when replacements have no `$var`).
    pub sub_filter: Option<Arc<SubFilterRuntime>>,
    /// Dynamic `sub_filter` rules when any replacement contains `$var` templates.
    pub dynamic_sub_filters: Box<[(Box<str>, TemplateString)]>,
    /// `sub_filter_once` flag for dynamic `sub_filter` expansion.
    pub sub_filter_once: bool,
    /// `sub_filter_types` list for dynamic `sub_filter` expansion.
    pub sub_filter_types: Box<[String]>,
    /// Extended compression settings (`gzip_static`, `brotli_static`, `zstd_static`, levels).
    pub compression_ext: CompressionExtConfig,
    /// Extended `autoindex_*` formatting options.
    pub autoindex_options: AutoindexOptions,
    /// Emit absolute URLs in generated redirects (`absolute_redirect`).
    pub absolute_redirect: bool,
    /// Include port in generated redirects (`port_in_redirect`).
    pub port_in_redirect: bool,
    /// Use primary `server_name` in generated redirects (`server_name_in_redirect`).
    pub server_name_in_redirect: bool,
    /// Serve Nginx-compatible `stub_status` metrics on this location (`stub_status`).
    pub stub_status: bool,
    /// Optional per-location CRS override when `paranoia_level != 2` or `custom_ruleset_path` is set.
    pub waf_paranoia_crs: Option<Arc<CrsRuleSet>>,
    /// Optional per-location Geo/ASN ACL override.
    pub waf_geo_acl: Option<Arc<AsnAcl>>,
    /// Effective `limit_req` directives for distributed Redis GCRA evaluation.
    pub limit_reqs: Box<[LimitReqDirective]>,
    /// Declaration index within the enclosing server's flattened locations (for `WafEngine::policy_for`).
    pub waf_location_index: usize,
    /// Whether access logging is active for requests landing on this location (`access_log off;` -> `false`).
    pub access_log_enabled: bool,
    /// `true` if `proxy_set_headers` or `proxy_pass` on this route requires `request_headers`.
    pub proxy_templates_need_req_headers: bool,
    /// `true` if cache key / bypass / `no_cache` templates require `request_headers`.
    pub cache_templates_need_req_headers: bool,
    /// `true` if effective `proxy_set_headers` explicitly overrides the outbound `Host` header.
    pub sets_host_header: bool,
    /// Lock-free cached Prometheus handle for `(server_label, location_pattern)`.
    pub metrics: Arc<RouteMetricsHandle>,
    /// Access/auth combination mode (`satisfy all | any;`).
    pub satisfy: SatisfyMode,
    /// Pre-compiled `valid_referers` policy for `$invalid_referer`.
    pub valid_referers: Option<CompiledValidReferers>,
    /// Effective Server-Side Includes configuration (`ssi`, `ssi_types`, `ssi_silent_errors`).
    pub ssi: SsiConfig,
    /// Opt-in Apache `.htaccess` configuration (`htaccess`, `allow_override`).
    pub htaccess: HtaccessConfig,
    /// WebDAV configuration (`dav_methods`, `create_full_put_path`, `dav_access`).
    pub dav: DavConfig,
}

impl std::fmt::Debug for CompiledRouteExt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledRouteExt")
            .field("upstream_id", &self.upstream_id)
            .field("client_max_body_size", &self.client_max_body_size)
            .field("waf_location_index", &self.waf_location_index)
            .finish()
    }
}

/// Pre-compiled per-server execution metadata indexed by `ServerId(u32)`.
#[derive(Debug, Clone)]
pub struct CompiledServerExt {
    /// Primary `server_name` label for bounded-cardinality Prometheus metrics.
    pub metrics_label: Arc<str>,
    /// Downstream `ssl_verify_client` policy (`"off"`, `"on"`, `"optional"`, `"optional_no_ca"`) for `421` check.
    pub verify_client_policy: Box<str>,
    /// SHA-256 fingerprint of `ssl_client_certificate` if configured (`NGN-SEC-036`).
    pub client_ca_fingerprint: Option<[u8; 32]>,
    /// Permit TLS 1.2 for this server (`ssl_protocols`).
    pub allow_tls12: bool,
    /// Permit TLS 1.3 for this server (`ssl_protocols`).
    pub allow_tls13: bool,
    /// Effective `underscores_in_headers` (`false` by default; strips underscore request headers when `false`, `NGN-SEC-047`).
    pub underscores_in_headers: bool,
    /// Effective `merge_slashes` (`srv_cfg.merge_slashes.unwrap_or(http.merge_slashes)`).
    pub merge_slashes: bool,
    /// Effective maximum request header bytes (`large_client_header_buffers`, default `32 KiB`, `NGN-SEC-019`).
    pub max_header_bytes: usize,
    /// Effective `http2_max_concurrent_streams` (`default 128`, `NGN-SEC-019`).
    pub http2_max_concurrent_streams: u32,
    /// Server-level response policy (used when server-level `return` or `404` fires before location match).
    pub response_policy: CompiledResponsePolicy,
    /// Effective server-level `client_max_body_size`.
    pub client_max_body_size: u64,
    /// Effective server-level `client_body_timeout`.
    pub client_body_timeout: Duration,
    /// Effective server-level `send_timeout`.
    pub send_timeout: Duration,
    /// Effective server-level `default_type` MIME string.
    pub default_type: Box<str>,
    /// Effective server-level `types {}` extension-to-MIME map.
    pub mime_types: Arc<BTreeMap<String, String>>,
    /// Whether `types {}` was explicitly declared at `http` or `server` scope.
    pub mime_types_explicit: bool,
    /// Deterministic hash isolating `StaticFileCache` entries across MIME scopes.
    pub mime_scope_hash: u64,
    /// Server-level `static_files` (including server-level `try_files`, `root`, `index`, `autoindex`).
    pub static_files: StaticFileConfig,
    /// Server-level `error_page` rules.
    pub error_pages: Box<[ErrorPageDirective]>,
    /// Whether access logging is active at server scope (`access_log off;` -> `false`).
    pub access_log_enabled: bool,
    /// Serve Nginx-compatible `stub_status` metrics directly at server scope (`stub_status`).
    pub stub_status: bool,
    /// Server-level extended compression settings (`gzip_static`, `brotli_static`, `zstd_static`, levels).
    pub compression_ext: CompressionExtConfig,
    /// Server-level `autoindex_*` options.
    pub autoindex_options: AutoindexOptions,
    /// Server-level `absolute_redirect`.
    pub absolute_redirect: bool,
    /// Server-level `port_in_redirect`.
    pub port_in_redirect: bool,
    /// Server-level `server_name_in_redirect`.
    pub server_name_in_redirect: bool,
    /// Pre-formatted `Alt-Svc` header when `http3 on;` is enabled and server has a QUIC listener.
    pub http3_alt_svc: Option<http::HeaderValue>,
    /// Server-level `auth_basic` verifier.
    pub auth_basic: Option<Arc<HtpasswdVerifier>>,
    /// Server-level `auth_jwt` authenticator + `has_jwks_uri`.
    pub auth_jwt: Option<(Arc<JwtAuthenticator>, bool)>,
    /// Server-level `auth_apikey` authenticator.
    pub auth_apikey: Option<Arc<ApiKeyAuthenticator>>,
    /// Server-level `auth_hmac` authenticator.
    pub auth_hmac: Option<CompiledHmacAuth>,
    /// Server-level `wasm_filter` plugins.
    pub wasm_filters: Box<[Arc<WasmFilterPlugin>]>,
    /// Optional server-level CRS override (`paranoia_level != 2` or `custom_ruleset_path`).
    pub waf_paranoia_crs: Option<Arc<CrsRuleSet>>,
    /// Optional server-level Geo/ASN ACL override.
    pub waf_geo_acl: Option<Arc<AsnAcl>>,
    /// Server-level `limit_req` directives for distributed Redis GCRA evaluation.
    pub limit_reqs: Box<[LimitReqDirective]>,
    /// Dense location metadata slice indexed by `LocationId(u32)`.
    pub locations: Box<[CompiledRouteExt]>,
    /// Access/auth combination mode (`satisfy all | any;`).
    pub satisfy: SatisfyMode,
    /// Pre-compiled `valid_referers` policy for `$invalid_referer`.
    pub valid_referers: Option<CompiledValidReferers>,
    /// Effective Server-Side Includes configuration (`ssi`, `ssi_types`, `ssi_silent_errors`).
    pub ssi: SsiConfig,
    /// Opt-in Apache `.htaccess` configuration (`htaccess`, `allow_override`).
    pub htaccess: HtaccessConfig,
    /// WebDAV configuration (`dav_methods`, `create_full_put_path`, `dav_access`).
    pub dav: DavConfig,
}

impl CompiledServerExt {
    /// Fetches a [`CompiledRouteExt`] by dense [`LocationId`] in $O(1)$.
    #[must_use]
    pub fn route(&self, id: LocationId) -> Option<&CompiledRouteExt> {
        self.locations.get(id.0 as usize)
    }
}

/// Immutable compiled Data Plane snapshot swapped atomically via [`ArcSwap`].
///
/// Pinned once per request in `ProxyHttp::early_request_filter` via `ArcSwap::load_full()` so the
/// entire request executes against a single consistent configuration epoch without holding any
/// lock or `arc_swap::Guard` across `.await` points.
#[derive(Debug, Clone)]
pub struct RuntimeSnapshot {
    /// Monotonic configuration epoch number.
    pub epoch: u64,
    /// Effective merged configuration IR for this epoch.
    pub config: Arc<NginoraConfig>,
    /// Active runtime overlay merged into this epoch.
    pub overlay: Arc<RuntimeOverlay>,
    /// Pre-compiled 5-tier virtual host & hybrid Nginx/Radix/`matchit` location router.
    pub router: Arc<HttpRouter>,
    /// Pre-compiled two-stage WAF, IP/CIDR ban trie, sharded GCRA rate limiter, and JS/PoW engine.
    pub waf: Arc<WafEngine>,
    /// Optional distributed Redis GCRA rate limiter registry when `rate_limit_backend` is configured.
    pub redis_rate_limit_zones: Option<Arc<RateLimitZoneRegistry>>,
    /// Dense slice of shared upstream connection/health pools indexed by [`UpstreamId`].
    pub upstreams: Box<[Arc<UpstreamPool>]>,
    /// Pre-compiled `LbAlgorithm::Hash { key, .. }` templates aligned by [`UpstreamId`].
    pub upstream_hash_keys: Box<[Option<TemplateString>]>,
    /// Name-to-ID map used ONLY when variable `proxy_pass http://$backend` targets a named cluster.
    pub upstream_ids_by_name: BTreeMap<String, UpstreamId>,
    /// Dense slice of server execution extensions indexed by [`ServerId`].
    pub servers_ext: Box<[CompiledServerExt]>,
    /// Pre-compiled custom non-IP `limit_req_zone` / `limit_conn_zone` key templates (`NGN-SEC-023`).
    pub custom_limit_zone_keys: Box<[(Box<str>, TemplateString)]>,
    /// Fallback `http`-level response policy (for pre-routing Stage-1 / Sub-phase 2a responses).
    pub global_response_policy: CompiledResponsePolicy,
    /// Shared cross-thread FastCGI client & keepalive pool.
    pub fastcgi_client: Arc<FastCgiClient>,
    /// Shared redirect-disabled HTTP subrequest client (`auth_request` & `mirror`, `NGN-SEC-007`, `NGN-SEC-055`).
    pub subrequest_http_client: reqwest::Client,
    /// Async TTL-aware DNS resolver for dynamic `proxy_pass` hosts.
    pub dns_resolver: Arc<AsyncDnsResolver>,
    /// SSRF deny CIDRs enforced on dynamic variable `proxy_pass` resolution.
    pub upstream_deny_cidrs: Arc<[IpNet]>,
    /// Lock-free bounded L1 micro-cache for verified small static assets (`<= 256 KiB`).
    pub static_cache: Arc<StaticFileCache>,
    /// Bounded mtime-validated cache for opt-in `.htaccess` & `AuthUserFile` rules.
    pub htaccess_cache: Arc<HtaccessCache>,
    /// Lock-free atomic `stub_status` connection and request counters shared across reloads.
    pub stub_status_counters: Arc<StubStatusCounters>,
    /// Non-blocking `events { worker_connections }` concurrency semaphore (`None` = unlimited).
    pub worker_conn_semaphore: Option<Arc<Semaphore>>,
    /// Effective `events { worker_connections }` limit (`0` = unlimited).
    pub worker_connections_limit: usize,
    /// Effective `http { client_header_timeout }`.
    pub client_header_timeout: Duration,
    /// Effective `http { client_body_timeout }`.
    pub client_body_timeout: Duration,
    /// Effective `http { send_timeout }`.
    pub send_timeout: Duration,
    /// Effective `http { keepalive_requests }`.
    pub keepalive_requests: usize,
}

fn build_subrequest_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .pool_max_idle_per_host(8)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

impl RuntimeSnapshot {
    /// Constructs a standalone compiled [`RuntimeSnapshot`] from `(epoch, config)` with default
    /// registries. Used for zero-config bootstrap, unit tests, and initial server startup.
    #[must_use]
    pub fn bootstrap(epoch: u64, config: NginoraConfig) -> Self {
        let compiler = SnapshotCompiler::new();
        match compiler.compile_sync(epoch, &config, &RuntimeOverlay::default(), None) {
            Ok(snap) => snap,
            Err(err) => {
                tracing::warn!(error = %err, "bootstrap config had invalid route/waf syntax; falling back to minimal empty router");
                let empty_cfg = NginoraConfig::default();
                let router = HttpRouter::compile(&empty_cfg.http)
                    .unwrap_or_else(|_| fallback_empty_router());
                let waf =
                    WafEngine::from_config(&empty_cfg).unwrap_or_else(|_| fallback_empty_waf());
                let default_deny: Arc<[IpNet]> = empty_cfg.http.upstream_deny_cidrs.into();
                Self {
                    epoch,
                    config: Arc::new(config),
                    overlay: Arc::new(RuntimeOverlay::default()),
                    router: Arc::new(router),
                    waf: Arc::new(waf),
                    redis_rate_limit_zones: None,
                    upstreams: Box::new([]),
                    upstream_hash_keys: Box::new([]),
                    upstream_ids_by_name: BTreeMap::new(),
                    servers_ext: Box::new([]),
                    custom_limit_zone_keys: Box::new([]),
                    global_response_policy: CompiledResponsePolicy::default(),
                    fastcgi_client: Arc::new(FastCgiClient::new(FastCgiPool::default())),
                    subrequest_http_client: compiler.subrequest_http_client,
                    dns_resolver: Arc::new(AsyncDnsResolver::from_config(None)),
                    upstream_deny_cidrs: default_deny,
                    static_cache: Arc::new(StaticFileCache::new()),
                    htaccess_cache: Arc::new(HtaccessCache::new()),
                    stub_status_counters: Arc::new(StubStatusCounters::new()),
                    worker_conn_semaphore: None,
                    worker_connections_limit: 0,
                    client_header_timeout: Duration::from_secs(60),
                    client_body_timeout: Duration::from_secs(60),
                    send_timeout: Duration::from_secs(60),
                    keepalive_requests: 1000,
                }
            }
        }
    }

    /// Creates a lock-free [`ArcSwap`] handle initialized with this snapshot.
    #[must_use]
    pub fn into_shared(self) -> Arc<ArcSwap<Self>> {
        Arc::new(ArcSwap::from_pointee(self))
    }

    /// Looks up an [`UpstreamPool`] by dense [`UpstreamId`] in $O(1)$.
    #[must_use]
    pub fn upstream(&self, id: UpstreamId) -> Option<&Arc<UpstreamPool>> {
        self.upstreams.get(id.0 as usize)
    }

    /// Looks up a [`CompiledServerExt`] by dense [`ServerId`] in $O(1)$.
    #[must_use]
    pub fn server_ext(&self, id: ServerId) -> Option<&CompiledServerExt> {
        self.servers_ext.get(id.0 as usize)
    }

    /// Dry-run route resolution against this snapshot (`nginora explain-route` & `POST /v1/routes/explain`).
    pub fn explain_route(
        &self,
        listener: &str,
        host: &str,
        request_uri: &str,
        method: &str,
    ) -> Result<RouteExplanation, RouterError> {
        self.router
            .explain_route(listener, host, request_uri, method)
    }
}

fn fallback_empty_router() -> HttpRouter {
    match HttpRouter::compile(&nginora_config::HttpConfig::default()) {
        Ok(r) => r,
        Err(_) => unreachable_infallible_router(),
    }
}

fn unreachable_infallible_router() -> HttpRouter {
    let cfg = nginora_config::HttpConfig::default();
    let Ok(r) = HttpRouter::compile(&cfg) else {
        loop {
            std::hint::spin_loop();
        }
    };
    r
}

fn fallback_empty_waf() -> WafEngine {
    let cfg = NginoraConfig::default();
    let Ok(w) = WafEngine::from_config(&cfg) else {
        loop {
            std::hint::spin_loop();
        }
    };
    w
}

/// Deterministic Control Plane merge of `RuntimeOverlay` onto `base` `NginoraConfig`.
#[must_use]
pub fn merge_config_with_overlay(base: &NginoraConfig, overlay: &RuntimeOverlay) -> NginoraConfig {
    if overlay.is_empty() {
        return base.clone();
    }
    let mut effective = base.clone();

    // Apply WAF mode overrides (`"http"`, `"server:<idx>"`, `"server:<name>"`)
    if let Some(&http_mode) = overlay.waf_mode_overrides.get("http") {
        let mut waf = effective.http.waf.unwrap_or_default();
        waf.mode = http_mode;
        effective.http.waf = Some(waf);
    }

    for (idx, srv) in effective.http.servers.iter_mut().enumerate() {
        let idx_key = format!("server:{idx}");
        let mut matched_mode = overlay.waf_mode_overrides.get(&idx_key).copied();
        if matched_mode.is_none() {
            for name in &srv.server_names {
                let key = format!("server:{name}");
                if let Some(&m) = overlay.waf_mode_overrides.get(&key) {
                    matched_mode = Some(m);
                    break;
                }
            }
        }
        if let Some(mode) = matched_mode {
            let mut waf = srv.waf.clone().unwrap_or_default();
            waf.mode = mode;
            srv.waf = Some(waf);
        }
    }

    // Apply upstream server overrides and dynamically added servers into effective IR view
    for (up_name, up_cfg) in &mut effective.http.upstreams {
        if let Some(ov_map) = overlay.server_overrides.get(up_name) {
            for srv in &mut up_cfg.servers {
                if let Some(ov) = ov_map.get(&srv.addr) {
                    if let Some(w) = ov.weight {
                        srv.weight = w.max(1);
                    }
                    if ov.state == nginora_config::ServerOverrideState::Down {
                        srv.down = true;
                    }
                }
            }
        }
        if let Some(dyn_list) = overlay.dynamic_servers.get(up_name) {
            for dyn_srv in dyn_list {
                if !up_cfg.servers.iter().any(|s| s.addr == dyn_srv.addr) {
                    up_cfg.servers.push(nginora_config::UpstreamServerConfig {
                        addr: dyn_srv.addr.clone(),
                        weight: dyn_srv.weight.max(1),
                        backup: dyn_srv.backup,
                        ..nginora_config::UpstreamServerConfig::default()
                    });
                }
            }
        }
    }

    effective
}

/// Control Plane compiler lowering `(NginoraConfig, RuntimeOverlay)` into immutable [`RuntimeSnapshot`]s
/// off Tokio worker threads (`spawn_blocking`) while reconciling warm upstream, cache, FastCGI, and WAF state.
#[derive(Clone)]
pub struct SnapshotCompiler {
    /// Global shared upstream pool registry across all listeners and epochs.
    pub upstream_registry: Arc<UpstreamRuntimeRegistry>,
    /// Global shared cache zone manager across all listeners and epochs.
    pub cache_manager: Arc<CacheManager>,
    /// Global shared FastCGI keepalive connection pool.
    pub fastcgi_client: Arc<FastCgiClient>,
    /// Global shared redirect-disabled HTTP client for `auth_request` and `mirror`.
    pub subrequest_http_client: reqwest::Client,
    /// Global shared async DNS resolver swapped on `dns_resolver` changes.
    pub dns_resolver: Arc<ArcSwap<AsyncDnsResolver>>,
    /// Global shared TLS SNI certificate store.
    pub cert_store: Arc<ArcSwap<CertStore>>,
    /// Last `--prefix` used when loading file-backed TLS/CA paths.
    cert_prefix: Arc<ArcSwap<Option<PathBuf>>>,
}

impl std::fmt::Debug for SnapshotCompiler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SnapshotCompiler").finish()
    }
}

impl Default for SnapshotCompiler {
    fn default() -> Self {
        Self::new()
    }
}

impl SnapshotCompiler {
    /// Creates a new [`SnapshotCompiler`] owning fresh shared runtime registries.
    #[must_use]
    pub fn new() -> Self {
        Self {
            upstream_registry: Arc::new(UpstreamRuntimeRegistry::new()),
            cache_manager: Arc::new(CacheManager::new()),
            fastcgi_client: Arc::new(FastCgiClient::new(FastCgiPool::default())),
            subrequest_http_client: build_subrequest_http_client(),
            dns_resolver: Arc::new(ArcSwap::from_pointee(AsyncDnsResolver::from_config(None))),
            cert_store: CertStore::new(false).into_shared(),
            cert_prefix: Arc::new(ArcSwap::from_pointee(None)),
        }
    }

    /// Creates a [`SnapshotCompiler`] wired to caller-supplied shared registries.
    #[must_use]
    pub fn with_shared(
        upstream_registry: Arc<UpstreamRuntimeRegistry>,
        cache_manager: Arc<CacheManager>,
        fastcgi_client: Arc<FastCgiClient>,
        dns_resolver: Arc<ArcSwap<AsyncDnsResolver>>,
        cert_store: Arc<ArcSwap<CertStore>>,
    ) -> Self {
        Self {
            upstream_registry,
            cache_manager,
            fastcgi_client,
            subrequest_http_client: build_subrequest_http_client(),
            dns_resolver,
            cert_store,
            cert_prefix: Arc::new(ArcSwap::from_pointee(None)),
        }
    }

    /// Compiles a new [`RuntimeSnapshot`] on a `tokio::task::spawn_blocking` thread so async Tokio
    /// workers NEVER block on regex DFA compilation, Aho-Corasick construction, or disk I/O.
    pub async fn compile_async(
        &self,
        epoch: u64,
        base_config: NginoraConfig,
        overlay: RuntimeOverlay,
        prev: Option<Arc<RuntimeSnapshot>>,
    ) -> Result<RuntimeSnapshot, SnapshotCompileError> {
        let compiler = self.clone();
        let snap = tokio::task::spawn_blocking(move || {
            compiler.compile_sync(epoch, &base_config, &overlay, prev.as_deref())
        })
        .await
        .map_err(|e| SnapshotCompileError::Join(e.to_string()))??;

        // Best-effort initial JWKS warm-up off the request hot path when `auth_jwt_jwks_uri` is set.
        for srv in snap.servers_ext.iter() {
            if let Some((ref jwt, true)) = srv.auth_jwt
                && jwt.jwks_key_count() == 0
            {
                let _ = jwt.refresh_jwks().await;
            }
            for loc in srv.locations.iter() {
                if let Some((ref jwt, true)) = loc.auth_jwt
                    && jwt.jwks_key_count() == 0
                {
                    let _ = jwt.refresh_jwks().await;
                }
            }
        }

        Ok(snap)
    }

    /// Synchronously loads and compiles all file-backed `ssl_certificate` / `ssl_certificate_key`
    /// pairs configured across `config.http.servers` (resolving relative paths against `prefix` when
    /// provided), enforces `0o077` private key permissions & `Zeroizing` key buffers (`NGN-SEC-054`),
    /// compiles downstream mTLS policies (`NGN-SEC-002`), scopes SNI per listener (`NGN-SEC-036`),
    /// preserves existing API/ACME certificates & active ALPN challenges (`NGN-SEC-037`), and
    /// atomically swaps `self.cert_store`.
    pub fn reload_certificates_with_prefix_sync(
        &self,
        config: &NginoraConfig,
        prefix: Option<&Path>,
    ) -> Result<usize, SnapshotCompileError> {
        self.cert_prefix
            .store(Arc::new(prefix.map(Path::to_path_buf)));
        let all_servers_reject = !config.http.servers.is_empty()
            && config.http.servers.iter().all(|s| s.ssl.reject_handshake);
        let mut next_store = CertStore::new(all_servers_reject);

        let current = self.cert_store.load_full();
        let mut loaded_count = 0_usize;

        for srv in &config.http.servers {
            if let (Some(cert_raw), Some(key_secret)) =
                (&srv.ssl.certificate, &srv.ssl.certificate_key)
            {
                let cert_path = resolve_optional_prefix(prefix, cert_raw);
                let key_path = resolve_optional_prefix(prefix, key_secret.expose());

                let cert_bytes = crate::tls::read_tls_file_bounded(&cert_path)?;
                // NGN-SEC-054: Validate `(mode & 0o077) == 0` (non-symlink), report `key_path` on error,
                // and scrub raw PEM key material on drop via `Zeroizing<Vec<u8>>`!
                let key_bytes = read_private_key_zeroizing(&key_path)?;

                let client_ca_bytes = if let Some(ref ca_raw) = srv.ssl.client_certificate {
                    let ca_path = resolve_optional_prefix(prefix, ca_raw);
                    Some(crate::tls::read_tls_file_bounded(&ca_path)?)
                } else {
                    None
                };

                let ssl_policy = CompiledDownstreamSslPolicy::from_ssl_config(
                    &srv.ssl,
                    client_ca_bytes.as_deref(),
                )?;

                let compiled = Arc::new(
                    CompiledCert::from_pem_bytes(
                        &cert_bytes,
                        &key_bytes,
                        CertSource::File,
                        &srv.server_names,
                        srv.ssl.verify_client.clone(),
                    )?
                    .with_ssl_policy(ssl_policy),
                );

                let listeners: Vec<(String, bool)> = if srv.listens.is_empty() {
                    vec![("0.0.0.0:443".to_owned(), false)]
                } else {
                    srv.listens
                        .iter()
                        .map(|l| (l.addr.clone(), l.default_server))
                        .collect()
                };
                next_store.insert_for_listeners(&listeners, compiled, srv.ssl.reject_handshake);
                loaded_count = loaded_count.saturating_add(1);
            } else if srv.ssl.certificate.is_some() != srv.ssl.certificate_key.is_some() {
                return Err(SnapshotCompileError::Tls(TlsCertError::InvalidSslPolicy(
                    "ssl_certificate and ssl_certificate_key must both be specified".to_owned(),
                )));
            } else if srv.ssl.reject_handshake {
                if srv.listens.is_empty() {
                    next_store.mark_listener_reject_unknown_sni("0.0.0.0:443");
                } else {
                    for l in srv.listens.iter().filter(|l| l.ssl) {
                        next_store.mark_listener_reject_unknown_sni(&l.addr);
                    }
                }
            }
        }

        // NGN-SEC-037: Preserve API-uploaded and ACME-issued certs + active `acme-tls/1` challenges!
        next_store.merge_dynamic_from(&current);
        self.cert_store.store(Arc::new(next_store));
        Ok(loaded_count)
    }

    /// Loads and compiles all file-backed `ssl_certificate` / `ssl_certificate_key` pairs configured
    /// across `config.http.servers` on a `spawn_blocking` thread and atomically swaps `self.cert_store`.
    pub async fn reload_certificates_async(
        &self,
        config: Arc<NginoraConfig>,
    ) -> Result<usize, SnapshotCompileError> {
        let compiler = self.clone();
        tokio::task::spawn_blocking(move || {
            compiler.reload_certificates_with_prefix_sync(&config, None)
        })
        .await
        .map_err(|e| SnapshotCompileError::Join(e.to_string()))?
    }

    /// Synchronously compiles `(epoch, base_config, overlay)` into an immutable [`RuntimeSnapshot`].
    ///
    /// When called from an async context, prefer [`Self::compile_async`].
    pub fn compile_sync(
        &self,
        epoch: u64,
        base_config: &NginoraConfig,
        overlay: &RuntimeOverlay,
        prev: Option<&RuntimeSnapshot>,
    ) -> Result<RuntimeSnapshot, SnapshotCompileError> {
        let effective = merge_config_with_overlay(base_config, overlay);
        nginora_config::validate_upstream_runtime_limits(&effective.http.upstreams)
            .map_err(SnapshotCompileError::UpstreamLimits)?;
        let router = Arc::new(HttpRouter::compile(&effective.http)?);

        // Compile distributed Redis GCRA registry if `rate_limit_backend` is configured.
        let redis_rate_limit_zones = if effective.http.rate_limit_backend.is_some() {
            let prev_reg = prev.and_then(|p| p.redis_rate_limit_zones.as_deref());
            let reg = RateLimitZoneRegistry::compile(
                &effective.http.limit_req_zones,
                effective.http.limit_req_status,
                effective.http.rate_limit_backend.clone(),
                prev_reg,
            )
            .with_redis_backend()?;
            Some(Arc::new(reg))
        } else {
            None
        };

        // Load GeoIP `.mmdb` databases and custom WAF rulesets once per unique path (on `spawn_blocking`).
        let mut waf_caches = WafCompileCaches::default();

        let global_asn_acl =
            build_asn_acl_for_waf_location(&effective.http.waf_location, &mut waf_caches.mmdb)?;
        let global_custom_loaded =
            if let Some(ref p) = effective.http.waf_location.custom_ruleset_path {
                Some(load_custom_rules_cached(p, &mut waf_caches.rulesets)?.clone())
            } else {
                None
            };
        let global_custom_rules: &[CustomRuleSpec] = global_custom_loaded
            .as_ref()
            .map_or(&[], |loaded| loaded.rules.as_slice());

        let effective_flood_rps = effective.http.waf_location.flood_threshold_rps.or_else(|| {
            effective
                .http
                .servers
                .iter()
                .filter_map(|s| s.waf_location.flood_threshold_rps)
                .min()
        });
        let flood_cfg = effective_flood_rps.map(|rps| FloodDetectorConfig {
            max_rps_per_ip: f64::from(rps.max(1)),
            ..FloodDetectorConfig::default()
        });

        let waf = if redis_rate_limit_zones.is_some() {
            // Clear `rate_limit_backend` and `limit_reqs` on the `WafEngine` copy because
            // distributed Redis GCRA is evaluated asynchronously via `redis_rate_limit_zones`
            // without tripping `WafEngine`'s synchronous fail-closed fallback check.
            let mut waf_cfg = base_config.clone();
            waf_cfg.http.rate_limit_backend = None;
            clear_limit_reqs_for_redis_delegation(&mut waf_cfg);
            Arc::new(WafEngine::compile_with_extensions(
                &waf_cfg,
                overlay,
                global_custom_rules,
                global_asn_acl,
                flood_cfg,
                prev.map(|p| p.waf.as_ref()),
            )?)
        } else {
            Arc::new(WafEngine::compile_with_extensions(
                base_config,
                overlay,
                global_custom_rules,
                global_asn_acl,
                flood_cfg,
                prev.map(|p| p.waf.as_ref()),
            )?)
        };

        // Reconcile DNS resolver if config changed
        let dns_changed =
            prev.is_none_or(|p| p.config.http.dns_resolver != effective.http.dns_resolver);
        let dns_arc = if dns_changed {
            let fresh = Arc::new(AsyncDnsResolver::from_config(
                effective.http.dns_resolver.as_ref(),
            ));
            self.dns_resolver.store(Arc::clone(&fresh));
            fresh
        } else {
            self.dns_resolver.load_full()
        };

        // Reconcile shared upstream pools (reusing unchanged pools across Tier-1 reloads!)
        let has_dns = effective.http.dns_resolver.is_some();
        let (dense_upstreams, raw_name_to_id) = self.upstream_registry.reconcile(
            &base_config.http.upstreams,
            prev.map(|p| p.overlay.as_ref()),
            overlay,
            has_dns,
        );
        let mut upstream_ids_by_name = BTreeMap::new();
        for (k, raw_id) in raw_name_to_id {
            upstream_ids_by_name.insert(k, UpstreamId(raw_id));
        }

        let mut upstream_hash_keys: Vec<Option<TemplateString>> = vec![None; dense_upstreams.len()];
        for (name, up_cfg) in &effective.http.upstreams {
            if let Some(&uid) = upstream_ids_by_name.get(name)
                && let nginora_config::LbAlgorithm::Hash { ref key, .. } = up_cfg.lb
                && let Some(slot) = upstream_hash_keys.get_mut(uid.0 as usize)
            {
                *slot = Some(TemplateString::compile(key));
            }
        }

        // Reconcile cache zones
        let active_caches = self.cache_manager.reconcile(&effective.http.cache_zones);

        let global_add_compiled = compile_header_list(&effective.http.add_headers);
        let global_trailers_compiled = compile_header_list(&effective.http.add_trailers);
        let global_response_policy = CompiledResponsePolicy {
            add_headers: global_add_compiled,
            add_trailers: global_trailers_compiled,
            expires: None,
            charset: effective.http.charset.clone(),
            server_tokens: effective.http.server_tokens,
            compression: effective.http.compression.clone(),
            limit_rate: effective.http.limit_rate.map_or(0, |s| s.as_u64()),
            limit_rate_after: effective.http.limit_rate_after.map_or(0, |s| s.as_u64()),
            chunked_transfer_encoding: effective.http.chunked_transfer_encoding,
        };

        let http_mime_types = Arc::new(effective.http.mime_types.clone());
        let http_mime_scope_hash = compute_mime_scope_hash(
            &effective.http.default_type,
            effective.http.mime_types_explicit,
            &http_mime_types,
        );

        let cert_prefix = self.cert_prefix.load_full();
        let cert_store = self.cert_store.load_full();
        let srv_env = ServerCompileEnv {
            effective: &effective,
            upstream_ids: &upstream_ids_by_name,
            caches: &active_caches,
            cert_prefix: cert_prefix.as_deref(),
            cert_store: &cert_store,
            http_mime_types: &http_mime_types,
            http_mime_scope_hash,
        };
        let mut servers_ext = Vec::with_capacity(effective.http.servers.len());
        for (srv_idx, srv_cfg) in effective.http.servers.iter().enumerate() {
            let compiled_srv_router = router.server(ServerId(u32::try_from(srv_idx).unwrap_or(0)));
            servers_ext.push(compile_server_ext(
                srv_idx,
                srv_cfg,
                compiled_srv_router,
                &srv_env,
                &mut waf_caches,
            )?);
        }

        // Pre-compile custom non-IP `limit_req_zone` / `limit_conn_zone` variable templates (`NGN-SEC-023`).
        let mut seen_zone_exprs = BTreeSet::new();
        let mut custom_limit_zone_keys = Vec::new();
        for expr in effective
            .http
            .limit_req_zones
            .values()
            .map(|z| z.key.as_str())
            .chain(
                effective
                    .http
                    .limit_conn_zones
                    .values()
                    .map(|z| z.key.as_str()),
            )
        {
            let trimmed = expr.trim();
            if !trimmed.is_empty()
                && trimmed != "$binary_remote_addr"
                && trimmed != "$remote_addr"
                && seen_zone_exprs.insert(trimmed.to_owned())
            {
                custom_limit_zone_keys.push((
                    trimmed.to_owned().into_boxed_str(),
                    TemplateString::compile(trimmed),
                ));
            }
        }

        let deny_cidrs: Arc<[IpNet]> = effective.http.upstream_deny_cidrs.clone().into();
        let stub_status_counters = prev.map_or_else(
            || Arc::new(StubStatusCounters::new()),
            |p| Arc::clone(&p.stub_status_counters),
        );
        let worker_connections_limit = effective.events.worker_connections;
        let worker_conn_semaphore = match prev {
            Some(p) if p.worker_connections_limit == worker_connections_limit => {
                p.worker_conn_semaphore.clone()
            }
            _ => (worker_connections_limit > 0)
                .then(|| Arc::new(Semaphore::new(worker_connections_limit))),
        };
        let client_header_timeout = effective.http.client_header_timeout.as_duration();
        let client_body_timeout = effective.http.client_body_timeout.as_duration();
        let send_timeout = effective.http.send_timeout.as_duration();
        let keepalive_requests = effective.http.keepalive_requests;

        let htaccess_cache = prev.map_or_else(
            || Arc::new(HtaccessCache::new()),
            |p| Arc::clone(&p.htaccess_cache),
        );

        Ok(RuntimeSnapshot {
            epoch,
            config: Arc::new(effective),
            overlay: Arc::new(overlay.clone()),
            router,
            waf,
            redis_rate_limit_zones,
            upstreams: dense_upstreams.into_boxed_slice(),
            upstream_hash_keys: upstream_hash_keys.into_boxed_slice(),
            upstream_ids_by_name,
            servers_ext: servers_ext.into_boxed_slice(),
            custom_limit_zone_keys: custom_limit_zone_keys.into_boxed_slice(),
            global_response_policy,
            fastcgi_client: Arc::clone(&self.fastcgi_client),
            subrequest_http_client: self.subrequest_http_client.clone(),
            dns_resolver: dns_arc,
            upstream_deny_cidrs: deny_cidrs,
            static_cache: Arc::new(StaticFileCache::new()),
            htaccess_cache,
            stub_status_counters,
            worker_conn_semaphore,
            worker_connections_limit,
            client_header_timeout,
            client_body_timeout,
            send_timeout,
            keepalive_requests,
        })
    }
}

fn compute_mime_scope_hash(
    default_type: &str,
    explicit: bool,
    types: &BTreeMap<String, String>,
) -> u64 {
    const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0100_0000_01b3;
    let mut hash = FNV_OFFSET;
    let mut mix = |bytes: &[u8]| {
        for &b in bytes {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(FNV_PRIME);
        }
    };
    mix(&[u8::from(explicit)]);
    mix(default_type.as_bytes());
    mix(&[0]);
    for (ext, mime) in types {
        mix(ext.as_bytes());
        mix(&[0xff]);
        mix(mime.as_bytes());
        mix(&[0]);
    }
    hash
}

fn resolve_optional_prefix(prefix: Option<&Path>, raw: &str) -> PathBuf {
    let p = Path::new(raw);
    if p.is_absolute() {
        p.to_path_buf()
    } else if let Some(pfx) = prefix {
        pfx.join(p)
    } else {
        p.to_path_buf()
    }
}

fn compile_header_list(dirs: &[HeaderDirective]) -> Box<[CompiledHeaderTemplate]> {
    dirs.iter()
        .filter_map(CompiledHeaderTemplate::compile)
        .collect::<Vec<_>>()
        .into_boxed_slice()
}

#[derive(Default)]
struct WafCompileCaches {
    mmdb: BTreeMap<PathBuf, Arc<MmdbReader>>,
    rulesets: BTreeMap<PathBuf, nginora_waf::LoadedCustomRuleset>,
}

#[derive(Clone, Copy)]
struct ServerCompileEnv<'a> {
    effective: &'a NginoraConfig,
    upstream_ids: &'a BTreeMap<String, UpstreamId>,
    caches: &'a BTreeMap<String, Arc<CacheZoneRuntime>>,
    cert_prefix: Option<&'a Path>,
    cert_store: &'a CertStore,
    http_mime_types: &'a Arc<BTreeMap<String, String>>,
    http_mime_scope_hash: u64,
}

fn compile_server_ext(
    srv_idx: usize,
    srv_cfg: &ServerConfig,
    compiled_srv: Option<&nginora_router::CompiledServer>,
    env: &ServerCompileEnv<'_>,
    waf_caches: &mut WafCompileCaches,
) -> Result<CompiledServerExt, SnapshotCompileError> {
    let ServerCompileEnv {
        effective,
        upstream_ids,
        caches,
        cert_prefix,
        cert_store,
        http_mime_types,
        http_mime_scope_hash,
    } = *env;
    let http = &effective.http;
    let metrics_label: Arc<str> = Arc::from(
        srv_cfg
            .server_names
            .first()
            .filter(|s| !s.is_empty())
            .cloned()
            .unwrap_or_else(|| format!("server_{srv_idx}")),
    );

    let verify_client_policy: Box<str> = srv_cfg
        .ssl
        .verify_client
        .as_deref()
        .unwrap_or("off")
        .trim()
        .to_ascii_lowercase()
        .into_boxed_str();

    let (allow_tls12, allow_tls13) =
        CompiledDownstreamSslPolicy::parse_protocols(&srv_cfg.ssl.protocols);

    let client_ca_fingerprint = srv_cfg
        .ssl
        .client_certificate
        .as_deref()
        .and_then(|ca_raw| {
            let ca_path = resolve_optional_prefix(cert_prefix, ca_raw);
            crate::tls::read_tls_file_bounded(&ca_path)
                .ok()
                .map(|bytes| {
                    let mut hasher = Sha256::new();
                    hasher.update(&bytes);
                    hasher.finalize().into()
                })
                .or_else(|| cert_store.lookup_client_ca_fingerprint(&srv_cfg.server_names))
        });

    let eff_server_tokens = srv_cfg.server_tokens.unwrap_or(http.server_tokens);
    let eff_underscores = srv_cfg.underscores_in_headers || http.underscores_in_headers;
    let eff_merge_slashes = srv_cfg.merge_slashes.unwrap_or(http.merge_slashes);
    let max_header_bytes = usize::try_from(
        srv_cfg
            .large_client_header_buffers
            .unwrap_or(http.large_client_header_buffers)
            .total_bytes(),
    )
    .unwrap_or(32 * 1024)
    .max(1024);
    let http2_max_concurrent_streams = srv_cfg
        .http2_max_concurrent_streams
        .unwrap_or(http.http2_max_concurrent_streams)
        .max(1);

    let srv_add_dirs = resolve_inherited_headers(&http.add_headers, &srv_cfg.add_headers);
    let srv_add_trailers = resolve_inherited_headers(&http.add_trailers, &srv_cfg.add_trailers);
    let srv_proxy_dirs =
        resolve_inherited_headers(&http.proxy_set_headers, &srv_cfg.proxy_set_headers);

    let srv_body_limit = srv_cfg
        .client_max_body_size
        .unwrap_or(http.client_max_body_size)
        .as_u64();
    let srv_limit_rate = srv_cfg
        .limit_rate
        .or(http.limit_rate)
        .map_or(0, |s| s.as_u64());
    let srv_limit_rate_after = srv_cfg
        .limit_rate_after
        .or(http.limit_rate_after)
        .map_or(0, |s| s.as_u64());

    let srv_client_body_timeout = srv_cfg
        .client_body_timeout
        .unwrap_or(http.client_body_timeout)
        .as_duration();
    let srv_send_timeout = srv_cfg
        .send_timeout
        .unwrap_or(http.send_timeout)
        .as_duration();
    let srv_default_type: Box<str> = srv_cfg
        .default_type
        .as_deref()
        .unwrap_or(&http.default_type)
        .into();
    let (srv_mime_types, srv_mime_types_explicit) = match srv_cfg.mime_types {
        Some(ref m) => (Arc::new(m.clone()), true),
        None => (Arc::clone(http_mime_types), http.mime_types_explicit),
    };
    let srv_mime_scope_hash = if srv_cfg.mime_types.is_some() || srv_cfg.default_type.is_some() {
        compute_mime_scope_hash(&srv_default_type, srv_mime_types_explicit, &srv_mime_types)
    } else {
        http_mime_scope_hash
    };
    let srv_compression = srv_cfg
        .compression
        .as_ref()
        .unwrap_or(&http.compression)
        .clone();
    let srv_charset = match &srv_cfg.charset {
        Some(cs) => cs.clone(),
        None => http.charset.clone(),
    };
    let srv_chunked_transfer_encoding = srv_cfg
        .chunked_transfer_encoding
        .unwrap_or(http.chunked_transfer_encoding);
    let srv_proxy_request_buffering = srv_cfg
        .proxy_request_buffering
        .unwrap_or(http.proxy_request_buffering);

    let srv_response_policy = CompiledResponsePolicy {
        add_headers: compile_header_list(&srv_add_dirs),
        add_trailers: compile_header_list(&srv_add_trailers),
        expires: None,
        charset: srv_charset.clone(),
        server_tokens: eff_server_tokens,
        compression: srv_compression.clone(),
        limit_rate: srv_limit_rate,
        limit_rate_after: srv_limit_rate_after,
        chunked_transfer_encoding: srv_chunked_transfer_encoding,
    };

    let srv_valid_referers = srv_cfg
        .valid_referers
        .as_ref()
        .or(http.valid_referers.as_ref())
        .map(|vr| CompiledValidReferers::compile(vr, &srv_cfg.server_names))
        .transpose()?;

    let http3_alt_svc = compile_http3_alt_svc(srv_cfg.http3 || http.http3, &srv_cfg.listens);

    let auth_basic = match &srv_cfg.auth_basic {
        Some(cfg) => HtpasswdVerifier::from_config_blocking(cfg)?.map(Arc::new),
        None => None,
    };
    let auth_jwt = match &srv_cfg.auth_jwt {
        Some(cfg) => JwtAuthenticator::from_config_blocking(cfg)?
            .map(|auth| (Arc::new(auth), cfg.jwks_uri.is_some())),
        None => None,
    };
    let auth_apikey = match &srv_cfg.auth_apikey {
        Some(cfg) => ApiKeyAuthenticator::from_config(cfg)?.map(Arc::new),
        None => None,
    };
    let auth_hmac = match &srv_cfg.auth_hmac {
        Some(cfg) => HmacAuthenticator::from_config(cfg)?.map(|auth| CompiledHmacAuth {
            authenticator: Arc::new(auth),
        }),
        None => None,
    };
    let wasm_filters = compile_wasm_filters(&srv_cfg.wasm_filters)?;

    let eff_srv_waf = merge_waf_scope(http.waf.as_ref(), srv_cfg.waf.as_ref());
    let eff_srv_waf_loc = merge_waf_location(&http.waf_location, &srv_cfg.waf_location);
    let waf_paranoia_crs =
        compile_paranoia_crs_override(&eff_srv_waf, &eff_srv_waf_loc, &mut waf_caches.rulesets)?;
    let waf_geo_acl =
        compile_scoped_geo_acl(&http.waf_location, &eff_srv_waf_loc, &mut waf_caches.mmdb)?;

    let http_access_log_enabled = resolve_access_log_enabled(true, &http.access_logs);
    let srv_access_log_enabled =
        resolve_access_log_enabled(http_access_log_enabled, &srv_cfg.access_logs);
    let mut flat_routes = Vec::new();
    let root_parent = ParentLocationContext {
        server_metrics_label: Arc::clone(&metrics_label),
        server_names: &srv_cfg.server_names,
        add_headers: &srv_add_dirs,
        add_trailers: &srv_add_trailers,
        proxy_headers: &srv_proxy_dirs,
        body_limit: srv_body_limit,
        client_body_timeout: srv_client_body_timeout,
        send_timeout: srv_send_timeout,
        proxy_request_buffering: srv_proxy_request_buffering,
        chunked_transfer_encoding: srv_chunked_transfer_encoding,
        default_type: &srv_default_type,
        mime_types: &srv_mime_types,
        mime_types_explicit: srv_mime_types_explicit,
        mime_scope_hash: srv_mime_scope_hash,
        compression: &srv_compression,
        charset: &srv_charset,
        limit_rate: srv_limit_rate,
        limit_rate_after: srv_limit_rate_after,
        server_tokens: eff_server_tokens,
        static_files: &srv_cfg.static_files,
        error_pages: &srv_cfg.error_pages,
        access_log_enabled: srv_access_log_enabled,
        waf: &eff_srv_waf,
        waf_location: &eff_srv_waf_loc,
        valid_referers: srv_cfg
            .valid_referers
            .as_ref()
            .or(http.valid_referers.as_ref()),
    };
    let loc_env = LocationCompileEnv {
        compiled_srv,
        upstream_ids,
        caches,
    };
    compile_locations_ext_with_ctx(
        &srv_cfg.locations,
        &root_parent,
        &loc_env,
        waf_caches,
        &mut flat_routes,
    )?;

    Ok(CompiledServerExt {
        metrics_label,
        verify_client_policy,
        client_ca_fingerprint,
        allow_tls12,
        allow_tls13,
        underscores_in_headers: eff_underscores,
        merge_slashes: eff_merge_slashes,
        max_header_bytes,
        http2_max_concurrent_streams,
        response_policy: srv_response_policy,
        client_max_body_size: srv_body_limit,
        client_body_timeout: srv_client_body_timeout,
        send_timeout: srv_send_timeout,
        default_type: srv_default_type,
        mime_types: srv_mime_types,
        mime_types_explicit: srv_mime_types_explicit,
        mime_scope_hash: srv_mime_scope_hash,
        static_files: srv_cfg.static_files.clone(),
        error_pages: srv_cfg.error_pages.clone().into_boxed_slice(),
        access_log_enabled: srv_access_log_enabled,
        stub_status: srv_cfg.stub_status,
        compression_ext: srv_cfg.compression_ext.clone(),
        autoindex_options: srv_cfg.autoindex_options,
        absolute_redirect: srv_cfg.absolute_redirect,
        port_in_redirect: srv_cfg.port_in_redirect,
        server_name_in_redirect: srv_cfg.server_name_in_redirect,
        http3_alt_svc,
        auth_basic,
        auth_jwt,
        auth_apikey,
        auth_hmac,
        wasm_filters,
        waf_paranoia_crs,
        waf_geo_acl,
        limit_reqs: srv_cfg.limit_reqs.clone().into_boxed_slice(),
        locations: flat_routes.into_boxed_slice(),
        satisfy: srv_cfg.satisfy,
        valid_referers: srv_valid_referers,
        ssi: srv_cfg.ssi.clone(),
        htaccess: srv_cfg.htaccess.clone(),
        dav: srv_cfg.dav.clone(),
    })
}

fn resolve_access_log_enabled(parent_enabled: bool, scope_logs: &[AccessLogConfig]) -> bool {
    if scope_logs.is_empty() {
        parent_enabled
    } else {
        !scope_logs.iter().all(|l| l.off)
    }
}

struct ParentLocationContext<'a> {
    server_metrics_label: Arc<str>,
    server_names: &'a [String],
    add_headers: &'a [HeaderDirective],
    add_trailers: &'a [AddTrailerDirective],
    proxy_headers: &'a [HeaderDirective],
    body_limit: u64,
    client_body_timeout: Duration,
    send_timeout: Duration,
    proxy_request_buffering: bool,
    chunked_transfer_encoding: bool,
    default_type: &'a str,
    mime_types: &'a Arc<BTreeMap<String, String>>,
    mime_types_explicit: bool,
    mime_scope_hash: u64,
    compression: &'a nginora_config::CompressionConfig,
    charset: &'a Option<String>,
    limit_rate: u64,
    limit_rate_after: u64,
    server_tokens: bool,
    static_files: &'a StaticFileConfig,
    error_pages: &'a [ErrorPageDirective],
    access_log_enabled: bool,
    waf: &'a nginora_config::WafConfig,
    waf_location: &'a WafLocationConfig,
    valid_referers: Option<&'a ValidReferersConfig>,
}

#[derive(Clone, Copy)]
struct LocationCompileEnv<'a> {
    compiled_srv: Option<&'a nginora_router::CompiledServer>,
    upstream_ids: &'a BTreeMap<String, UpstreamId>,
    caches: &'a BTreeMap<String, Arc<CacheZoneRuntime>>,
}

fn compile_locations_ext_with_ctx(
    locations: &[LocationConfig],
    parent: &ParentLocationContext<'_>,
    env: &LocationCompileEnv<'_>,
    waf_caches: &mut WafCompileCaches,
    out: &mut Vec<CompiledRouteExt>,
) -> Result<(), SnapshotCompileError> {
    let LocationCompileEnv {
        compiled_srv,
        upstream_ids,
        caches,
    } = *env;
    for loc in locations {
        let loc_idx = out.len();
        let eff_add = resolve_inherited_headers(parent.add_headers, &loc.add_headers);
        let eff_add_trailers = resolve_inherited_headers(parent.add_trailers, &loc.add_trailers);
        let eff_proxy = resolve_inherited_headers(parent.proxy_headers, &loc.proxy_set_headers);
        let eff_body_limit = loc
            .client_max_body_size
            .map_or(parent.body_limit, |s| s.as_u64());
        let eff_client_body_timeout = loc
            .client_body_timeout
            .map_or(parent.client_body_timeout, DurationSpec::as_duration);
        let eff_send_timeout = loc
            .send_timeout
            .map_or(parent.send_timeout, DurationSpec::as_duration);
        let eff_proxy_request_buffering = loc
            .proxy_request_buffering
            .unwrap_or(parent.proxy_request_buffering);
        let eff_chunked_transfer_encoding = loc
            .chunked_transfer_encoding
            .unwrap_or(parent.chunked_transfer_encoding);
        let eff_default_type: Box<str> = loc
            .default_type
            .as_deref()
            .unwrap_or(parent.default_type)
            .into();
        let (eff_mime_types, eff_mime_types_explicit) = match loc.mime_types {
            Some(ref m) => (Arc::new(m.clone()), true),
            None => (Arc::clone(parent.mime_types), parent.mime_types_explicit),
        };
        let eff_mime_scope_hash = if loc.mime_types.is_some() || loc.default_type.is_some() {
            compute_mime_scope_hash(&eff_default_type, eff_mime_types_explicit, &eff_mime_types)
        } else {
            parent.mime_scope_hash
        };
        let eff_compression = loc
            .compression
            .as_ref()
            .unwrap_or(parent.compression)
            .clone();
        let eff_charset = match &loc.charset {
            Some(cs) => cs.clone(),
            None => parent.charset.clone(),
        };
        let eff_limit_rate = loc.limit_rate.map_or(parent.limit_rate, |s| s.as_u64());
        let eff_limit_rate_after = loc
            .limit_rate_after
            .map_or(parent.limit_rate_after, |s| s.as_u64());
        let eff_vr_cfg = loc.valid_referers.as_ref().or(parent.valid_referers);
        let valid_referers = eff_vr_cfg
            .map(|vr| CompiledValidReferers::compile(vr, parent.server_names))
            .transpose()?;

        let eff_static = merge_static_config(parent.static_files, &loc.static_files);
        let eff_access_log =
            resolve_access_log_enabled(parent.access_log_enabled, &loc.access_logs);
        let eff_errors = if loc.error_pages.is_empty() {
            parent.error_pages.to_vec()
        } else {
            loc.error_pages.clone()
        };

        // Pre-resolve dense `UpstreamId` for static `proxy_pass` / `grpc_pass` targets!
        let router_loc =
            compiled_srv.and_then(|s| s.location(LocationId(u32::try_from(loc_idx).unwrap_or(0))));
        let upstream_id = router_loc
            .and_then(|rl| rl.proxy_pass.as_ref().or(rl.grpc_pass.as_ref()))
            .and_then(|pp| match pp {
                CompiledProxyPass::Static { authority, .. } => {
                    upstream_ids.get(authority.as_ref()).copied()
                }
                CompiledProxyPass::Dynamic { .. } => None,
            });

        let limit_except_proxy_pass = if let Some(ref le) = loc.limit_except
            && let Some(ref pp_str) = le.proxy_pass
        {
            let compiled_pp = ProxyPassRewriter::compile(pp_str, loc.modifier, &loc.pattern)?;
            let le_uid = match &compiled_pp {
                CompiledProxyPass::Static { authority, .. } => {
                    upstream_ids.get(authority.as_ref()).copied()
                }
                CompiledProxyPass::Dynamic { .. } => None,
            };
            Some((compiled_pp, le_uid))
        } else {
            None
        };

        let (fastcgi, fastcgi_ext) = compile_fastcgi_for_location(loc, upstream_ids, caches)?;

        let cache_zone = loc
            .proxy_cache
            .as_deref()
            .filter(|&z| z != "off")
            .and_then(|z| caches.get(z).cloned());
        // NGN-SEC-003: Include `:$server_port:` in default cache key so distinct ports sharing a zone never collide!
        let cache_key_template = loc
            .proxy_cache_key
            .as_deref()
            .map(TemplateString::compile)
            .or_else(|| {
                cache_zone
                    .is_some()
                    .then(|| TemplateString::compile("$scheme:$server_port:$host$request_uri"))
            });
        let cache_bypass = loc
            .proxy_cache_bypass
            .iter()
            .map(|s| TemplateString::compile(s))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let no_cache = loc
            .proxy_no_cache
            .iter()
            .map(|s| TemplateString::compile(s))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let eff_use_stale = if loc.proxy_cache_use_stale.is_empty() {
            cache_zone
                .as_ref()
                .map(|z| z.config.use_stale.clone())
                .unwrap_or_default()
        } else {
            loc.proxy_cache_use_stale.clone()
        };
        let cache_policy = cache_zone.as_ref().map(|z| {
            let lock = loc.proxy_cache_lock || z.config.lock;
            Arc::new(CompiledCachePolicy::compile(
                lock,
                &eff_use_stale,
                &loc.proxy_cache_valid,
                loc.proxy_cache_min_uses,
                &loc.proxy_cache_methods,
            ))
        });

        let upstream_h2 = loc.grpc_pass.is_some()
            || loc
                .proxy_http_version
                .as_deref()
                .is_some_and(|v| v.trim() == "2" || v.trim().eq_ignore_ascii_case("2.0"));

        let has_upgrade_header = eff_proxy
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case("upgrade") && !h.value.is_empty());
        let allow_h1_upgrade = !upstream_h2
            && has_upgrade_header
            && loc.proxy_http_version.as_deref().unwrap_or("1.1").trim() == "1.1";

        let hide_headers = loc
            .proxy_hide_headers
            .iter()
            .filter_map(|h| HeaderName::from_bytes(h.trim().as_bytes()).ok())
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let pass_headers = loc
            .proxy_pass_headers
            .iter()
            .filter_map(|h| HeaderName::from_bytes(h.trim().as_bytes()).ok())
            .collect::<Vec<_>>()
            .into_boxed_slice();

        let response_policy = CompiledResponsePolicy {
            add_headers: compile_header_list(&eff_add),
            add_trailers: compile_header_list(&eff_add_trailers),
            expires: loc.expires.as_deref().map(CompiledExpires::parse),
            charset: eff_charset.clone(),
            server_tokens: parent.server_tokens,
            compression: eff_compression.clone(),
            limit_rate: eff_limit_rate,
            limit_rate_after: eff_limit_rate_after,
            chunked_transfer_encoding: eff_chunked_transfer_encoding,
        };

        let eff_proxy_ssl = effective_upstream_ssl(loc);
        let proxy_ssl_name_template = eff_proxy_ssl
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(TemplateString::compile);
        #[cfg(any(feature = "tls-openssl", feature = "tls-rustls"))]
        let (proxy_ssl_ca, proxy_ssl_client_cert_key) =
            compile_upstream_ssl_credentials(&eff_proxy_ssl)?;
        let subrequest_tls_client = compile_subrequest_tls_client(&eff_proxy_ssl)?;

        let mut grpc_set_headers = Vec::with_capacity(loc.grpc.set_headers.len());
        for dir in &loc.grpc.set_headers {
            grpc_set_headers.push(HeaderTemplate::compile(dir)?);
        }
        let grpc_set_headers = grpc_set_headers.into_boxed_slice();

        let proxy_templates_need_req_headers = router_loc.is_some_and(|rl| {
            rl.proxy_set_headers
                .iter()
                .any(HeaderTemplate::needs_req_headers)
                || matches!(
                    rl.proxy_pass.as_ref().or(rl.grpc_pass.as_ref()),
                    Some(CompiledProxyPass::Dynamic { authority, uri_template, .. })
                        if authority.needs_req_headers()
                            || uri_template.as_ref().is_some_and(|u| {
                                u.path.needs_req_headers()
                                    || u.query
                                        .as_ref()
                                        .is_some_and(TemplateString::needs_req_headers)
                            })
                )
        }) || grpc_set_headers
            .iter()
            .any(HeaderTemplate::needs_req_headers)
            || proxy_ssl_name_template
                .as_ref()
                .is_some_and(TemplateString::needs_req_headers);

        let cache_templates_need_req_headers = cache_key_template
            .as_ref()
            .is_some_and(TemplateString::needs_req_headers)
            || cache_bypass.iter().any(TemplateString::needs_req_headers)
            || no_cache.iter().any(TemplateString::needs_req_headers);
        let sets_host_header = eff_proxy
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case("host"))
            || (loc.grpc_pass.is_some()
                && loc
                    .grpc
                    .set_headers
                    .iter()
                    .any(|h| h.name.eq_ignore_ascii_case("host")));
        let metrics = Arc::new(RouteMetricsHandle::new(
            Arc::clone(&parent.server_metrics_label),
            Arc::from(loc.pattern.as_str()),
        ));

        let connect_timeout = if loc.grpc_pass.is_some() {
            loc.grpc
                .connect_timeout
                .or(loc.proxy_connect_timeout)
                .map_or(Duration::from_secs(10), |d| d.as_duration())
        } else {
            loc.proxy_connect_timeout
                .map_or(Duration::from_secs(10), |d| d.as_duration())
        };
        let read_timeout = if loc.grpc_pass.is_some() {
            loc.grpc
                .read_timeout
                .or(loc.proxy_read_timeout)
                .map_or(Duration::from_secs(60), |d| d.as_duration())
        } else {
            loc.proxy_read_timeout
                .map_or(Duration::from_secs(60), |d| d.as_duration())
        };
        let write_timeout = if loc.grpc_pass.is_some() {
            loc.grpc
                .send_timeout
                .or(loc.proxy_send_timeout)
                .map_or(Duration::from_secs(60), |d| d.as_duration())
        } else {
            loc.proxy_send_timeout
                .map_or(Duration::from_secs(60), |d| d.as_duration())
        };

        let retry_policy = if loc.grpc_pass.is_some() && !loc.grpc.next_upstream.is_empty() {
            CompiledRetryPolicy::compile(
                &loc.grpc.next_upstream,
                loc.proxy_next_upstream_tries,
                loc.proxy_next_upstream_timeout,
            )
        } else {
            CompiledRetryPolicy::compile(
                &loc.proxy_next_upstream,
                loc.proxy_next_upstream_tries,
                loc.proxy_next_upstream_timeout,
            )
        };

        let proxy_redirect_rules = compile_proxy_redirect_rules(
            &loc.proxy_redirect_rules,
            &loc.proxy_redirects,
            loc.proxy_pass.as_deref(),
            &loc.pattern,
            loc.modifier,
        )?;
        let proxy_cookie_domains = compile_cookie_rewrites(&loc.proxy_cookie_domains)?;
        let proxy_cookie_paths = compile_cookie_rewrites(&loc.proxy_cookie_paths)?;
        let proxy_cookie_flags = compile_cookie_flags(&loc.proxy_cookie_flags)?;

        let compiled_sf =
            compile_sub_filter(&loc.sub_filters, loc.sub_filter_once, &loc.sub_filter_types);
        let sub_filter = compiled_sf.static_runtime;
        let dynamic_sub_filters = compiled_sf.dynamic_rules;
        let sub_filter_once = compiled_sf.once;
        let sub_filter_types = compiled_sf.types;

        let auth_basic = match &loc.auth_basic {
            Some(cfg) => HtpasswdVerifier::from_config_blocking(cfg)?.map(Arc::new),
            None => None,
        };
        let auth_jwt = match &loc.auth_jwt {
            Some(cfg) => JwtAuthenticator::from_config_blocking(cfg)?
                .map(|auth| (Arc::new(auth), cfg.jwks_uri.is_some())),
            None => None,
        };
        let auth_apikey = match &loc.auth_apikey {
            Some(cfg) => ApiKeyAuthenticator::from_config(cfg)?.map(Arc::new),
            None => None,
        };
        let auth_hmac = match &loc.auth_hmac {
            Some(cfg) => HmacAuthenticator::from_config(cfg)?.map(|auth| CompiledHmacAuth {
                authenticator: Arc::new(auth),
            }),
            None => None,
        };
        let wasm_filters = compile_wasm_filters(&loc.wasm_filters)?;

        let eff_loc_waf = merge_waf_scope(Some(parent.waf), loc.waf.as_ref());
        let eff_loc_waf_loc = merge_waf_location(parent.waf_location, &loc.waf_location);
        let waf_paranoia_crs = compile_paranoia_crs_override(
            &eff_loc_waf,
            &eff_loc_waf_loc,
            &mut waf_caches.rulesets,
        )?;
        let waf_geo_acl =
            compile_scoped_geo_acl(parent.waf_location, &eff_loc_waf_loc, &mut waf_caches.mmdb)?;

        out.push(CompiledRouteExt {
            upstream_id,
            limit_except_proxy_pass,
            response_policy,
            client_max_body_size: eff_body_limit,
            client_body_timeout: eff_client_body_timeout,
            send_timeout: eff_send_timeout,
            proxy_request_buffering: eff_proxy_request_buffering,
            default_type: eff_default_type.clone(),
            mime_types: Arc::clone(&eff_mime_types),
            mime_types_explicit: eff_mime_types_explicit,
            mime_scope_hash: eff_mime_scope_hash,
            static_files: eff_static.clone(),
            fastcgi,
            fastcgi_ext,
            cache_zone,
            cache_policy,
            cache_key_template,
            cache_bypass,
            no_cache,
            cache_valid: loc.proxy_cache_valid.clone(),
            cache_use_stale: eff_use_stale,
            upstream_h2,
            allow_h1_upgrade,
            connect_timeout,
            read_timeout,
            write_timeout,
            proxy_buffering: loc.proxy_buffering.unwrap_or(true),
            proxy_pass_request_body: loc.proxy_pass_request_body,
            proxy_pass_request_headers: loc.proxy_pass_request_headers,
            proxy_protocol: loc.proxy_protocol,
            hide_headers,
            pass_headers,
            proxy_redirects: loc.proxy_redirects.clone().into_boxed_slice(),
            proxy_redirect_rules,
            proxy_cookie_domains,
            proxy_cookie_paths,
            proxy_cookie_flags,
            grpc: loc.grpc.clone(),
            grpc_set_headers,
            proxy_ssl: eff_proxy_ssl,
            proxy_ssl_name_template,
            #[cfg(any(feature = "tls-openssl", feature = "tls-rustls"))]
            proxy_ssl_ca,
            #[cfg(any(feature = "tls-openssl", feature = "tls-rustls"))]
            proxy_ssl_client_cert_key,
            subrequest_tls_client,
            retry_policy,
            proxy_intercept_errors: loc.proxy_intercept_errors,
            error_pages: eff_errors.clone().into_boxed_slice(),
            auth_request: loc.auth_request.clone(),
            mirror: loc.mirror.clone(),
            auth_basic,
            auth_jwt,
            auth_apikey,
            auth_hmac,
            wasm_filters,
            sub_filter,
            dynamic_sub_filters,
            sub_filter_once,
            sub_filter_types,
            compression_ext: loc.compression_ext.clone(),
            autoindex_options: loc.autoindex_options,
            absolute_redirect: loc.absolute_redirect,
            port_in_redirect: loc.port_in_redirect,
            server_name_in_redirect: loc.server_name_in_redirect,
            stub_status: loc.stub_status,
            waf_paranoia_crs,
            waf_geo_acl,
            limit_reqs: loc.limit_reqs.clone().into_boxed_slice(),
            waf_location_index: loc_idx,
            access_log_enabled: eff_access_log,
            proxy_templates_need_req_headers,
            cache_templates_need_req_headers,
            sets_host_header,
            metrics,
            satisfy: loc.satisfy,
            valid_referers,
            ssi: loc.ssi.clone(),
            htaccess: loc.htaccess.clone(),
            dav: loc.dav.clone(),
        });

        if !loc.nested_locations.is_empty() {
            let child_ctx = ParentLocationContext {
                server_metrics_label: Arc::clone(&parent.server_metrics_label),
                server_names: parent.server_names,
                add_headers: &eff_add,
                add_trailers: &eff_add_trailers,
                proxy_headers: &eff_proxy,
                body_limit: eff_body_limit,
                client_body_timeout: eff_client_body_timeout,
                send_timeout: eff_send_timeout,
                proxy_request_buffering: eff_proxy_request_buffering,
                chunked_transfer_encoding: eff_chunked_transfer_encoding,
                default_type: &eff_default_type,
                mime_types: &eff_mime_types,
                mime_types_explicit: eff_mime_types_explicit,
                mime_scope_hash: eff_mime_scope_hash,
                compression: &eff_compression,
                charset: &eff_charset,
                limit_rate: eff_limit_rate,
                limit_rate_after: eff_limit_rate_after,
                server_tokens: parent.server_tokens,
                static_files: &eff_static,
                error_pages: &eff_errors,
                access_log_enabled: eff_access_log,
                waf: &eff_loc_waf,
                waf_location: &eff_loc_waf_loc,
                valid_referers: eff_vr_cfg,
            };
            compile_locations_ext_with_ctx(
                &loc.nested_locations,
                &child_ctx,
                env,
                waf_caches,
                out,
            )?;
        }
    }
    Ok(())
}

#[cfg(any(feature = "tls-openssl", feature = "tls-rustls"))]
type CompiledUpstreamSslCreds = (
    Option<Arc<pingora_core::protocols::tls::CaType>>,
    Option<Arc<pingora_core::utils::tls::CertKey>>,
);

fn compile_subrequest_tls_client(
    proxy_ssl: &ProxySslConfig,
) -> Result<Option<reqwest::Client>, TlsCertError> {
    if proxy_ssl.verify
        && proxy_ssl.trusted_certificate.is_none()
        && proxy_ssl.certificate.is_none()
        && proxy_ssl.certificate_key.is_none()
    {
        return Ok(None);
    }

    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(10))
        .danger_accept_invalid_certs(!proxy_ssl.verify);

    if let Some(ref ca_path) = proxy_ssl.trusted_certificate {
        let ca_bytes = crate::tls::read_tls_file_bounded(Path::new(ca_path))?;
        let certs = reqwest::Certificate::from_pem_bundle(&ca_bytes)
            .map_err(|e| TlsCertError::InvalidPem(format!("proxy_ssl_trusted_certificate: {e}")))?;
        for cert in certs {
            builder = builder.add_root_certificate(cert);
        }
    }

    if let (Some(cert_path), Some(key_secret)) =
        (&proxy_ssl.certificate, &proxy_ssl.certificate_key)
    {
        let cert_bytes = crate::tls::read_tls_file_bounded(Path::new(cert_path))?;
        let key_path = PathBuf::from(key_secret.expose());
        let key_bytes = read_private_key_zeroizing(&key_path)?;
        let mut combined =
            zeroize::Zeroizing::new(Vec::with_capacity(cert_bytes.len() + key_bytes.len() + 2));
        combined.extend_from_slice(&cert_bytes);
        if !combined.ends_with(b"\n") {
            combined.push(b'\n');
        }
        combined.extend_from_slice(&key_bytes);
        let identity = reqwest::Identity::from_pem(&combined)
            .map_err(|e| TlsCertError::InvalidPem(format!("proxy_ssl_certificate: {e}")))?;
        builder = builder.identity(identity);
    }

    let client = builder
        .build()
        .map_err(|e| TlsCertError::InvalidSslPolicy(format!("subrequest TLS client: {e}")))?;
    Ok(Some(client))
}

/// Pre-compiles `proxy_ssl_trusted_certificate` and `proxy_ssl_certificate` / `proxy_ssl_certificate_key`
/// off Tokio worker threads (`NGN-SEC-030` & `NGN-SEC-054`).
#[cfg(feature = "tls-openssl")]
fn compile_upstream_ssl_credentials(
    proxy_ssl: &ProxySslConfig,
) -> Result<CompiledUpstreamSslCreds, TlsCertError> {
    let ca_bundle = if let Some(ref ca_path) = proxy_ssl.trusted_certificate {
        let ca_bytes = crate::tls::read_tls_file_bounded(Path::new(ca_path))?;
        let certs = openssl::x509::X509::stack_from_pem(&ca_bytes)
            .map_err(|e| TlsCertError::InvalidPem(format!("proxy_ssl_trusted_certificate: {e}")))?;
        if certs.is_empty() {
            return Err(TlsCertError::EmptyChain);
        }
        Some(Arc::new(certs.into_boxed_slice()))
    } else {
        None
    };

    let client_ck = match (&proxy_ssl.certificate, &proxy_ssl.certificate_key) {
        (Some(cert_path), Some(key_secret)) => {
            let cert_bytes = crate::tls::read_tls_file_bounded(Path::new(cert_path))?;
            let key_path = PathBuf::from(key_secret.expose());
            let key_bytes = read_private_key_zeroizing(&key_path)?;
            let certs = openssl::x509::X509::stack_from_pem(&cert_bytes)
                .map_err(|e| TlsCertError::InvalidPem(format!("proxy_ssl_certificate: {e}")))?;
            let Some(leaf) = certs.first() else {
                return Err(TlsCertError::EmptyChain);
            };
            let pkey = openssl::pkey::PKey::private_key_from_pem(&key_bytes)
                .map_err(|e| TlsCertError::InvalidPem(format!("proxy_ssl_certificate_key: {e}")))?;
            let leaf_pub = leaf
                .public_key()
                .map_err(|e| TlsCertError::InvalidPem(e.to_string()))?;
            if !leaf_pub.public_eq(&pkey) {
                return Err(TlsCertError::KeyMismatch);
            }
            Some(Arc::new(pingora_core::utils::tls::CertKey::new(
                certs, pkey,
            )))
        }
        (None, None) => None,
        _ => {
            return Err(TlsCertError::InvalidSslPolicy(
                "proxy_ssl_certificate and proxy_ssl_certificate_key must both be specified"
                    .to_owned(),
            ));
        }
    };

    Ok((ca_bundle, client_ck))
}

#[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
fn compile_upstream_ssl_credentials(
    proxy_ssl: &ProxySslConfig,
) -> Result<CompiledUpstreamSslCreds, TlsCertError> {
    let ca_bundle = if let Some(ref ca_path) = proxy_ssl.trusted_certificate {
        let ca_ders = pingora_rustls::load_pem_file_ca(&ca_path.clone())
            .map_err(|e| TlsCertError::InvalidPem(format!("proxy_ssl_trusted_certificate: {e}")))?;
        if ca_ders.is_empty() {
            return Err(TlsCertError::EmptyChain);
        }
        let wrapped = vec![pingora_core::utils::tls::WrappedX509::new(
            ca_ders,
            pingora_core::utils::tls::parse_x509,
        )];
        let arc_slice: Arc<pingora_core::protocols::tls::CaType> = wrapped.into();
        Some(arc_slice)
    } else {
        None
    };

    let client_ck = match (&proxy_ssl.certificate, &proxy_ssl.certificate_key) {
        (Some(cert_path), Some(key_secret)) => {
            let key_path = PathBuf::from(key_secret.expose());
            let _ = read_private_key_zeroizing(&key_path)?;
            let loaded = pingora_rustls::load_certs_and_key_files(cert_path, key_secret.expose())
                .map_err(|e| TlsCertError::InvalidPem(e.to_string()))?
                .ok_or(TlsCertError::EmptyChain)?;
            let cert_vecs: Vec<Vec<u8>> =
                loaded.0.into_iter().map(|c| c.as_ref().to_vec()).collect();
            let key_vec = loaded.1.secret_der().to_vec();
            Some(Arc::new(pingora_core::utils::tls::CertKey::new(
                cert_vecs, key_vec,
            )))
        }
        (None, None) => None,
        _ => {
            return Err(TlsCertError::InvalidSslPolicy(
                "proxy_ssl_certificate and proxy_ssl_certificate_key must both be specified"
                    .to_owned(),
            ));
        }
    };

    Ok((ca_bundle, client_ck))
}

fn merge_static_config(parent: &StaticFileConfig, child: &StaticFileConfig) -> StaticFileConfig {
    StaticFileConfig {
        root: child.root.clone().or_else(|| parent.root.clone()),
        alias: child.alias.clone(),
        index: if child.index.is_empty() {
            parent.index.clone()
        } else {
            child.index.clone()
        },
        autoindex: child.autoindex || parent.autoindex,
        etag: child.etag.or(parent.etag),
        try_files: if child.try_files.is_empty() {
            parent.try_files.clone()
        } else {
            child.try_files.clone()
        },
        disable_symlinks: if child.disable_symlinks_explicit
            || !matches!(child.disable_symlinks, DisableSymlinks::Off)
        {
            child.disable_symlinks.clone()
        } else {
            parent.disable_symlinks.clone()
        },
        disable_symlinks_explicit: child.disable_symlinks_explicit
            || parent.disable_symlinks_explicit,
    }
}

fn clear_limit_reqs_for_location(loc: &mut LocationConfig) {
    loc.limit_reqs.clear();
    for child in &mut loc.nested_locations {
        clear_limit_reqs_for_location(child);
    }
}

fn clear_limit_reqs_for_redis_delegation(cfg: &mut NginoraConfig) {
    for srv in &mut cfg.http.servers {
        srv.limit_reqs.clear();
        for loc in &mut srv.locations {
            clear_limit_reqs_for_location(loc);
        }
    }
}

fn load_mmdb_cached(
    path: &Path,
    cache: &mut BTreeMap<PathBuf, Arc<MmdbReader>>,
) -> Result<Arc<MmdbReader>, SnapshotCompileError> {
    if let Some(existing) = cache.get(path) {
        return Ok(Arc::clone(existing));
    }
    let reader = Arc::new(MmdbReader::from_file(path)?);
    cache.insert(path.to_path_buf(), Arc::clone(&reader));
    Ok(reader)
}

fn load_custom_rules_cached<'a>(
    path: &Path,
    cache: &'a mut BTreeMap<PathBuf, nginora_waf::LoadedCustomRuleset>,
) -> Result<&'a nginora_waf::LoadedCustomRuleset, SnapshotCompileError> {
    if !cache.contains_key(path) {
        let loaded = load_custom_ruleset_file(path)?;
        cache.insert(path.to_path_buf(), loaded);
    }
    cache.get(path).ok_or_else(|| {
        SnapshotCompileError::Waf(WafError::Compilation(format!(
            "failed to cache custom ruleset '{}'",
            path.display()
        )))
    })
}

fn parse_country_codes(codes: &[String]) -> Vec<[u8; 2]> {
    codes
        .iter()
        .filter_map(|raw| {
            let trimmed = raw.trim();
            let bytes = trimmed.as_bytes();
            match bytes {
                [a, b] if a.is_ascii_alphabetic() && b.is_ascii_alphabetic() => {
                    Some([a.to_ascii_uppercase(), b.to_ascii_uppercase()])
                }
                _ => None,
            }
        })
        .collect()
}

fn build_asn_acl_for_waf_location(
    wl: &WafLocationConfig,
    mmdb_cache: &mut BTreeMap<PathBuf, Arc<MmdbReader>>,
) -> Result<AsnAcl, SnapshotCompileError> {
    let denied_countries = parse_country_codes(&wl.deny_countries);
    let allowed_countries_vec = parse_country_codes(&wl.allow_countries);
    let allowed_asns = (!wl.allow_asns.is_empty()).then(|| wl.allow_asns.clone());
    let mut acl = AsnAcl::compile(
        &[],
        wl.deny_asns.iter().copied(),
        allowed_asns,
        denied_countries,
    );
    if !allowed_countries_vec.is_empty() {
        acl = acl.with_allowed_countries(Some(allowed_countries_vec));
    }
    let country_db = match wl.geoip_country_db.as_deref() {
        Some(p) => Some(load_mmdb_cached(p, mmdb_cache)?),
        None => None,
    };
    let asn_db = match wl.geoip_asn_db.as_deref() {
        Some(p) => Some(load_mmdb_cached(p, mmdb_cache)?),
        None => None,
    };
    Ok(acl.with_mmdb_readers(country_db, asn_db))
}

fn merge_waf_location(parent: &WafLocationConfig, child: &WafLocationConfig) -> WafLocationConfig {
    let mut deny_countries = parent.deny_countries.clone();
    for c in &child.deny_countries {
        if !deny_countries.iter().any(|x| x.eq_ignore_ascii_case(c)) {
            deny_countries.push(c.clone());
        }
    }
    let mut deny_asns = parent.deny_asns.clone();
    for &asn in &child.deny_asns {
        if !deny_asns.contains(&asn) {
            deny_asns.push(asn);
        }
    }
    WafLocationConfig {
        paranoia_level: if child.paranoia_level != 2 {
            child.paranoia_level
        } else {
            parent.paranoia_level
        },
        custom_ruleset_path: child
            .custom_ruleset_path
            .clone()
            .or_else(|| parent.custom_ruleset_path.clone()),
        flood_threshold_rps: child.flood_threshold_rps.or(parent.flood_threshold_rps),
        geoip_country_db: child
            .geoip_country_db
            .clone()
            .or_else(|| parent.geoip_country_db.clone()),
        geoip_asn_db: child
            .geoip_asn_db
            .clone()
            .or_else(|| parent.geoip_asn_db.clone()),
        allow_countries: if child.allow_countries.is_empty() {
            parent.allow_countries.clone()
        } else {
            child.allow_countries.clone()
        },
        deny_countries,
        allow_asns: if child.allow_asns.is_empty() {
            parent.allow_asns.clone()
        } else {
            child.allow_asns.clone()
        },
        deny_asns,
    }
}

fn compile_scoped_geo_acl(
    parent: &WafLocationConfig,
    scope: &WafLocationConfig,
    mmdb_cache: &mut BTreeMap<PathBuf, Arc<MmdbReader>>,
) -> Result<Option<Arc<AsnAcl>>, SnapshotCompileError> {
    let differs = scope.allow_countries != parent.allow_countries
        || scope.deny_countries != parent.deny_countries
        || scope.allow_asns != parent.allow_asns
        || scope.deny_asns != parent.deny_asns
        || scope.geoip_country_db != parent.geoip_country_db
        || scope.geoip_asn_db != parent.geoip_asn_db;
    if !differs {
        return Ok(None);
    }
    let has_policy = !scope.allow_countries.is_empty()
        || !scope.deny_countries.is_empty()
        || !scope.allow_asns.is_empty()
        || !scope.deny_asns.is_empty()
        || scope.geoip_country_db.is_some()
        || scope.geoip_asn_db.is_some();
    if !has_policy {
        return Ok(None);
    }
    Ok(Some(Arc::new(build_asn_acl_for_waf_location(
        scope, mmdb_cache,
    )?)))
}

fn merge_waf_scope(
    parent: Option<&nginora_config::WafConfig>,
    child: Option<&nginora_config::WafConfig>,
) -> nginora_config::WafConfig {
    let base = parent.cloned().unwrap_or_default();
    let Some(c) = child else {
        return base;
    };
    let mut merged = c.clone();
    if !c.mode_explicit {
        merged.mode = base.mode;
    }
    if merged.exclude_rules.is_empty() && !base.exclude_rules.is_empty() {
        merged.exclude_rules = base.exclude_rules;
    }
    if merged.js_challenge.is_none() {
        merged.js_challenge = base.js_challenge;
    }
    merged
}

fn compile_paranoia_crs_override(
    waf: &nginora_config::WafConfig,
    wl: &WafLocationConfig,
    custom_rule_cache: &mut BTreeMap<PathBuf, nginora_waf::LoadedCustomRuleset>,
) -> Result<Option<Arc<CrsRuleSet>>, SnapshotCompileError> {
    let loaded = match wl.custom_ruleset_path.as_deref() {
        Some(p) => Some(load_custom_rules_cached(p, custom_rule_cache)?.clone()),
        None => None,
    };
    let eff_pl = loaded
        .as_ref()
        .and_then(|l| l.paranoia_level)
        .unwrap_or(wl.paranoia_level);
    if eff_pl == 2 && loaded.is_none() {
        return Ok(None);
    }
    let custom_rules: &[CustomRuleSpec] = loaded.as_ref().map_or(&[], |l| l.rules.as_slice());
    let crs = CrsRuleSet::compile_with_ruleset_paranoia(
        &waf.ruleset,
        Some(eff_pl),
        &waf.exclude_rules,
        custom_rules,
    )?;
    Ok(Some(Arc::new(crs)))
}

fn compile_http3_alt_svc(
    http3_enabled: bool,
    listens: &[nginora_config::ListenConfig],
) -> Option<http::HeaderValue> {
    if !http3_enabled {
        return None;
    }
    let quic_port = listens.iter().find_map(|l| {
        if !l.quic {
            return None;
        }
        if let Ok(sock) = l.addr.parse::<std::net::SocketAddr>() {
            return Some(sock.port());
        }
        l.addr
            .rsplit_once(':')
            .and_then(|(_, p)| p.parse::<u16>().ok())
    })?;
    let val = crate::http3::format_alt_svc_header(quic_port);
    http::HeaderValue::from_str(&val).ok()
}

fn compile_wasm_filters(
    configs: &[WasmFilterConfig],
) -> Result<Box<[Arc<WasmFilterPlugin>]>, SnapshotCompileError> {
    let mut out = Vec::with_capacity(configs.len());
    for cfg in configs {
        out.push(Arc::new(WasmFilterPlugin::from_config_blocking(cfg)?));
    }
    Ok(out.into_boxed_slice())
}

fn effective_upstream_ssl(loc: &LocationConfig) -> ProxySslConfig {
    if loc.grpc_pass.is_none() {
        return loc.proxy_ssl.clone();
    }
    let g = &loc.grpc.ssl;
    let p = &loc.proxy_ssl;
    ProxySslConfig {
        verify: g.verify || p.verify,
        trusted_certificate: g
            .trusted_certificate
            .clone()
            .or_else(|| p.trusted_certificate.clone()),
        server_name: g.server_name && p.server_name,
        name: g.name.clone().or_else(|| p.name.clone()),
        certificate: g.certificate.clone().or_else(|| p.certificate.clone()),
        certificate_key: g
            .certificate_key
            .clone()
            .or_else(|| p.certificate_key.clone()),
    }
}

fn compile_fastcgi_for_location(
    loc: &LocationConfig,
    upstream_ids: &BTreeMap<String, UpstreamId>,
    caches: &BTreeMap<String, Arc<CacheZoneRuntime>>,
) -> Result<(Option<CompiledFastCgiConfig>, CompiledFastCgiExt), SnapshotCompileError> {
    let ext_cfg = &loc.fastcgi_ext;
    let cache_zone = ext_cfg
        .cache
        .as_deref()
        .filter(|&z| z != "off")
        .and_then(|z| caches.get(z).cloned());
    let cache_key_template = ext_cfg
        .cache_key
        .as_deref()
        .map(TemplateString::compile)
        .or_else(|| {
            cache_zone.is_some().then(|| {
                TemplateString::compile("$scheme:$server_port:$request_method$host$request_uri")
            })
        });

    let next_upstream = compile_fastcgi_next_upstream(
        &ext_cfg.next_upstream,
        loc.proxy_next_upstream_tries,
        loc.proxy_next_upstream_timeout,
    );

    let Some(ref fcgi_cfg) = loc.fastcgi else {
        return Ok((
            None,
            CompiledFastCgiExt {
                pass_template: None,
                upstream_id: None,
                next_upstream,
                cache_zone,
                cache_key_template,
                cache_valid: ext_cfg.cache_valid.clone().into_boxed_slice(),
                buffering: ext_cfg.buffering,
                intercept_errors: loc.fastcgi_intercept_errors,
            },
        ));
    };

    let trimmed_pass = fcgi_cfg.pass.trim();
    let pool_key = trimmed_pass
        .strip_prefix("fastcgi://")
        .unwrap_or(trimmed_pass);
    let upstream_id = if !trimmed_pass.contains('$') {
        upstream_ids.get(pool_key).copied()
    } else {
        None
    };
    let pass_template = trimmed_pass
        .contains('$')
        .then(|| TemplateString::compile(trimmed_pass));

    let compiled = if upstream_id.is_some() || pass_template.is_some() {
        // Compile parameters/timeouts/split_path_info using a valid placeholder endpoint when
        // `fastcgi_pass` targets a declared `upstream {}` pool or `$var` template.
        let mut temp = fcgi_cfg.clone();
        temp.pass = "127.0.0.1:9000".to_owned();
        CompiledFastCgiConfig::compile(&temp)?
    } else {
        // Validate literal endpoint eagerly at compile time.
        let _ = FastCgiEndpoint::parse(trimmed_pass)?;
        CompiledFastCgiConfig::compile(fcgi_cfg)?
    };

    Ok((
        Some(compiled),
        CompiledFastCgiExt {
            pass_template,
            upstream_id,
            next_upstream,
            cache_zone,
            cache_key_template,
            cache_valid: ext_cfg.cache_valid.clone().into_boxed_slice(),
            buffering: ext_cfg.buffering,
            intercept_errors: loc.fastcgi_intercept_errors,
        },
    ))
}

fn compile_fastcgi_next_upstream(
    tokens: &[String],
    tries: Option<u32>,
    timeout: Option<DurationSpec>,
) -> FastCgiNextUpstreamPolicy {
    let max_tries = tries.map_or(0, |t| usize::try_from(t.min(16)).unwrap_or(16));
    let timeout_dur = timeout.map(|d| d.as_duration()).filter(|d| !d.is_zero());

    if tokens.is_empty() {
        return FastCgiNextUpstreamPolicy::default()
            .with_max_tries(max_tries)
            .with_timeout(timeout_dur);
    }

    let mut pol = FastCgiNextUpstreamPolicy {
        disabled: false,
        on_error: false,
        on_timeout: false,
        on_invalid_header: false,
        on_http_500: false,
        on_http_502: false,
        on_http_503: false,
        on_http_504: false,
        on_http_429: false,
        max_tries,
        timeout: timeout_dur,
    };
    for tok in tokens {
        if tok.eq_ignore_ascii_case("off") {
            return FastCgiNextUpstreamPolicy::off();
        } else if tok.eq_ignore_ascii_case("error") {
            pol.on_error = true;
        } else if tok.eq_ignore_ascii_case("timeout") {
            pol.on_timeout = true;
        } else if tok.eq_ignore_ascii_case("invalid_header") {
            pol.on_invalid_header = true;
        } else if tok.eq_ignore_ascii_case("http_500") {
            pol.on_http_500 = true;
        } else if tok.eq_ignore_ascii_case("http_502") {
            pol.on_http_502 = true;
        } else if tok.eq_ignore_ascii_case("http_503") {
            pol.on_http_503 = true;
        } else if tok.eq_ignore_ascii_case("http_504") {
            pol.on_http_504 = true;
        } else if tok.eq_ignore_ascii_case("http_429") {
            pol.on_http_429 = true;
        }
    }
    pol
}

fn compile_proxy_redirect_rules(
    rules: &[ProxyRedirectRule],
    legacy_pairs: &[(String, String)],
    proxy_pass: Option<&str>,
    location_pattern: &str,
    modifier: LocationModifier,
) -> Result<Box<[CompiledProxyRedirect]>, regex::Error> {
    let default_pair = || -> CompiledProxyRedirect {
        let pass_prefix = proxy_pass
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.contains('$'))
            .unwrap_or("")
            .to_owned()
            .into_boxed_str();
        let loc_prefix = if matches!(
            modifier,
            LocationModifier::Prefix
                | LocationModifier::PreferentialPrefix
                | LocationModifier::Exact
        ) && location_pattern.starts_with('/')
        {
            location_pattern
        } else {
            "/"
        }
        .to_owned()
        .into_boxed_str();
        CompiledProxyRedirect::Default {
            pass_prefix,
            location_prefix: loc_prefix,
        }
    };

    if !rules.is_empty() {
        let mut out = Vec::with_capacity(rules.len());
        for rule in rules {
            match rule {
                ProxyRedirectRule::Off => out.push(CompiledProxyRedirect::Off),
                ProxyRedirectRule::Default => out.push(default_pair()),
                ProxyRedirectRule::Exact { from, to } => out.push(CompiledProxyRedirect::Exact {
                    from: TemplateString::compile(from),
                    to: TemplateString::compile(to),
                }),
                ProxyRedirectRule::Regex {
                    pattern,
                    case_insensitive,
                    replacement,
                } => {
                    let regex = RegexBuilder::new(pattern)
                        .case_insensitive(*case_insensitive)
                        .build()?;
                    out.push(CompiledProxyRedirect::Regex {
                        regex,
                        replacement: TemplateString::compile(replacement),
                    });
                }
            }
        }
        return Ok(out.into_boxed_slice());
    }

    if !legacy_pairs.is_empty() {
        let mut out = Vec::with_capacity(legacy_pairs.len());
        for (from, to) in legacy_pairs {
            if from == "default" && to == "default" {
                out.push(default_pair());
            } else {
                out.push(CompiledProxyRedirect::Exact {
                    from: TemplateString::compile(from),
                    to: TemplateString::compile(to),
                });
            }
        }
        return Ok(out.into_boxed_slice());
    }

    if proxy_pass.is_some() {
        return Ok(Box::new([default_pair()]));
    }
    Ok(Box::new([]))
}

fn compile_cookie_rewrites(
    rules: &[ProxyCookieRewriteRule],
) -> Result<Box<[CompiledCookieRewrite]>, regex::Error> {
    if rules.len() == 1
        && rules
            .first()
            .is_some_and(|r| !r.is_regex && r.pattern.eq_ignore_ascii_case("off"))
    {
        return Ok(Box::new([]));
    }
    let mut out = Vec::with_capacity(rules.len());
    for rule in rules {
        if rule.pattern.eq_ignore_ascii_case("off") && !rule.is_regex {
            continue;
        }
        if rule.is_regex {
            let regex = RegexBuilder::new(&rule.pattern)
                .case_insensitive(rule.case_insensitive)
                .build()?;
            out.push(CompiledCookieRewrite::Regex {
                regex,
                replacement: TemplateString::compile(&rule.replacement),
            });
        } else {
            out.push(CompiledCookieRewrite::Exact {
                pattern: rule.pattern.clone().into_boxed_str(),
                replacement: TemplateString::compile(&rule.replacement),
            });
        }
    }
    Ok(out.into_boxed_slice())
}

fn compile_cookie_flags(
    rules: &[ProxyCookieFlagRule],
) -> Result<Box<[CompiledCookieFlag]>, regex::Error> {
    if rules.len() == 1
        && rules
            .first()
            .is_some_and(|r| !r.is_regex && r.cookie.eq_ignore_ascii_case("off"))
    {
        return Ok(Box::new([]));
    }
    let mut out = Vec::with_capacity(rules.len());
    for rule in rules {
        if rule.cookie.eq_ignore_ascii_case("off") && !rule.is_regex {
            continue;
        }
        let flags: Box<[Box<str>]> = rule
            .flags
            .iter()
            .map(|f| f.trim().to_ascii_lowercase().into_boxed_str())
            .collect::<Vec<_>>()
            .into_boxed_slice();
        if rule.is_regex {
            let regex = RegexBuilder::new(&rule.cookie)
                .case_insensitive(rule.case_insensitive)
                .build()?;
            out.push(CompiledCookieFlag::Regex { regex, flags });
        } else {
            out.push(CompiledCookieFlag::Exact {
                cookie: rule.cookie.clone().into_boxed_str(),
                flags,
            });
        }
    }
    Ok(out.into_boxed_slice())
}

struct CompiledSubFilterSet {
    static_runtime: Option<Arc<SubFilterRuntime>>,
    dynamic_rules: Box<[(Box<str>, TemplateString)]>,
    once: bool,
    types: Box<[String]>,
}

fn compile_sub_filter(
    rules: &[SubFilterRule],
    once: bool,
    types: &[String],
) -> CompiledSubFilterSet {
    if rules.is_empty() {
        return CompiledSubFilterSet {
            static_runtime: None,
            dynamic_rules: Box::new([]),
            once,
            types: Box::new([]),
        };
    }
    let has_vars = rules.iter().any(|r| r.replacement.contains('$'));
    if !has_vars {
        return CompiledSubFilterSet {
            static_runtime: SubFilterRuntime::compile(rules, once, types).map(Arc::new),
            dynamic_rules: Box::new([]),
            once,
            types: Box::new([]),
        };
    }
    let dyn_rules = rules
        .iter()
        .filter(|r| !r.pattern.is_empty())
        .map(|r| {
            (
                r.pattern.clone().into_boxed_str(),
                TemplateString::compile(&r.replacement),
            )
        })
        .collect::<Vec<_>>()
        .into_boxed_slice();
    CompiledSubFilterSet {
        static_runtime: None,
        dynamic_rules: dyn_rules,
        once,
        types: types.to_vec().into_boxed_slice(),
    }
}

#[cfg(test)]
mod wave2b_tests {
    use super::*;
    use nginora_config::compile_from_str;

    type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

    #[test]
    fn snapshot_compiles_wave1_and_wave2a_directives() -> TestResult {
        let conf = r#"
            events {
                worker_connections 64;
            }
            http {
                keepalive_requests 50;
                client_header_timeout 5s;
                client_body_timeout 10s;
                upstream app_pool {
                    hash $http_x_tenant consistent;
                    keepalive 16;
                    keepalive_requests 200;
                    server 127.0.0.1:19001;
                    server 127.0.0.1:19002;
                }
                server {
                    listen 127.0.0.1:18090 http2;
                    listen 127.0.0.1:18090 quic;
                    server_name edge.example.com;
                    http3 on;
                    merge_slashes off;
                    try_files $uri /fallback.html;

                    location /api/ {
                        proxy_pass http://app_pool/;
                        proxy_next_upstream error timeout http_500 http_503 http_429 non_idempotent;
                        proxy_next_upstream_tries 2;
                        proxy_ssl_server_name off;
                        proxy_ssl_name $host;
                        proxy_redirect http://app_pool/ /api/;
                        proxy_cookie_domain backend.internal $host;
                        proxy_cookie_path /internal/ /api/;
                        proxy_cookie_flags session_id secure httponly samesite=strict;
                        proxy_pass_request_body off;
                        proxy_pass_request_headers off;
                        proxy_protocol on;
                        sub_filter "foo" "$host";
                        stub_status on;
                    }

                    location /grpc/ {
                        grpc_pass grpcs://127.0.0.1:50051;
                        grpc_set_header x-req-id $request_id;
                        grpc_next_upstream error http_502;
                    }

                    location /php/ {
                        fastcgi_pass app_pool;
                        fastcgi_next_upstream error timeout http_503;
                        fastcgi_intercept_errors on;
                    }
                }
            }
        "#;

        let compiled =
            compile_from_str(conf).map_err(|d| format!("compile_from_str failed: {d:?}"))?;
        let compiler = SnapshotCompiler::new();
        let snap = compiler.compile_sync(1, &compiled.config, &RuntimeOverlay::default(), None)?;

        assert_eq!(snap.worker_connections_limit, 64);
        let Some(sem) = snap.worker_conn_semaphore.as_ref() else {
            return Err("expected worker_conn_semaphore".into());
        };
        assert_eq!(sem.available_permits(), 64);
        assert_eq!(snap.keepalive_requests, 50);
        assert_eq!(snap.client_header_timeout, Duration::from_secs(5));
        assert_eq!(snap.client_body_timeout, Duration::from_secs(10));

        let Some(&uid) = snap.upstream_ids_by_name.get("app_pool") else {
            return Err("expected app_pool upstream id".into());
        };
        assert!(
            snap.upstream_hash_keys
                .get(uid.0 as usize)
                .and_then(|o| o.as_ref())
                .is_some()
        );

        let Some(srv_ext) = snap.server_ext(ServerId(0)) else {
            return Err("expected server 0 ext".into());
        };
        assert!(!srv_ext.merge_slashes);
        assert!(srv_ext.http3_alt_svc.is_some());
        assert_eq!(
            srv_ext.static_files.try_files,
            vec!["$uri".to_owned(), "/fallback.html".to_owned()]
        );

        let Some(api_route) = srv_ext.route(LocationId(0)) else {
            return Err("expected /api/ route ext".into());
        };
        assert!(api_route.retry_policy.on_http_500);
        assert!(api_route.retry_policy.on_http_503);
        assert!(api_route.retry_policy.on_http_429);
        assert!(api_route.retry_policy.non_idempotent);
        assert_eq!(api_route.retry_policy.max_tries, 2);
        assert!(!api_route.proxy_ssl.server_name);
        assert!(api_route.proxy_ssl_name_template.is_some());
        assert!(!api_route.proxy_redirect_rules.is_empty());
        assert_eq!(api_route.proxy_cookie_domains.len(), 1);
        assert_eq!(api_route.proxy_cookie_paths.len(), 1);
        assert_eq!(api_route.proxy_cookie_flags.len(), 1);
        assert!(!api_route.proxy_pass_request_body);
        assert!(!api_route.proxy_pass_request_headers);
        assert!(api_route.proxy_protocol);
        assert_eq!(api_route.dynamic_sub_filters.len(), 1);
        assert!(api_route.stub_status);

        let Some(grpc_route) = srv_ext.route(LocationId(1)) else {
            return Err("expected /grpc/ route ext".into());
        };
        assert!(grpc_route.upstream_h2);
        assert!(!grpc_route.grpc_set_headers.is_empty());
        assert!(grpc_route.retry_policy.on_http_502);

        let Some(fcgi_route) = srv_ext.route(LocationId(2)) else {
            return Err("expected /php/ route ext".into());
        };
        assert_eq!(fcgi_route.fastcgi_ext.upstream_id, Some(uid));
        assert!(fcgi_route.fastcgi_ext.next_upstream.on_http_503);
        assert!(fcgi_route.fastcgi_ext.intercept_errors);
        Ok(())
    }

    #[test]
    fn snapshot_inherits_and_overrides_scoped_timeouts_mime_compression_charset_and_buffering()
    -> TestResult {
        let conf = r#"
            http {
                client_body_timeout 30s;
                send_timeout 45s;
                proxy_request_buffering on;
                chunked_transfer_encoding on;
                charset utf-8;
                default_type application/octet-stream;
                gzip on;
                gzip_min_length 128;
                gzip_types text/plain application/json;

                server {
                    listen 127.0.0.1:18091;
                    server_name scope.example.com;

                    location /inherit/ {
                        proxy_pass http://127.0.0.1:19001;
                    }

                    location /docs/ {
                        types { }
                        default_type "text/markdown; charset=utf-8";
                        charset off;
                        gzip off;
                        client_body_timeout 0s;
                        send_timeout 12s;
                        proxy_request_buffering off;
                        chunked_transfer_encoding off;

                        location /docs/sub/ {
                            send_timeout 5s;
                            proxy_pass http://127.0.0.1:19001;
                        }
                    }

                    location /custom-types/ {
                        types {
                            application/x-foo foo;
                        }
                        gzip_types application/vnd.custom;
                        proxy_pass http://127.0.0.1:19001;
                    }
                }

                server {
                    listen 127.0.0.1:18092;
                    server_name srv.example.com;
                    client_body_timeout 15s;
                    send_timeout 20s;
                    proxy_request_buffering off;
                    chunked_transfer_encoding off;
                    charset iso-8859-1;
                    default_type text/plain;
                    types {
                        application/x-bar bar;
                    }
                    gzip off;

                    location /srv-inherit/ {
                        proxy_pass http://127.0.0.1:19001;
                    }
                }
            }
        "#;

        let compiled =
            compile_from_str(conf).map_err(|d| format!("compile_from_str failed: {d:?}"))?;
        let snap = SnapshotCompiler::new().compile_sync(
            1,
            &compiled.config,
            &RuntimeOverlay::default(),
            None,
        )?;

        assert_eq!(snap.client_body_timeout, Duration::from_secs(30));
        assert_eq!(snap.send_timeout, Duration::from_secs(45));
        assert!(snap.global_response_policy.chunked_transfer_encoding);

        let srv0 = snap
            .server_ext(ServerId(0))
            .ok_or("expected server 0 ext")?;
        assert_eq!(srv0.client_body_timeout, Duration::from_secs(30));
        assert_eq!(srv0.send_timeout, Duration::from_secs(45));
        assert_eq!(srv0.default_type.as_ref(), "application/octet-stream");
        assert!(!srv0.mime_types_explicit);
        assert!(srv0.response_policy.chunked_transfer_encoding);
        assert!(srv0.response_policy.compression.gzip);
        assert_eq!(srv0.response_policy.charset.as_deref(), Some("utf-8"));

        // `/inherit/` inherits everything from `http -> server`.
        let inherit_loc = srv0.route(LocationId(0)).ok_or("expected /inherit/")?;
        assert_eq!(inherit_loc.client_body_timeout, Duration::from_secs(30));
        assert_eq!(inherit_loc.send_timeout, Duration::from_secs(45));
        assert!(inherit_loc.proxy_request_buffering);
        assert!(inherit_loc.response_policy.chunked_transfer_encoding);
        assert_eq!(
            inherit_loc.default_type.as_ref(),
            "application/octet-stream"
        );
        assert!(!inherit_loc.mime_types_explicit);
        assert_eq!(inherit_loc.mime_scope_hash, srv0.mime_scope_hash);
        assert!(inherit_loc.response_policy.compression.gzip);
        assert_eq!(
            inherit_loc.response_policy.charset.as_deref(),
            Some("utf-8")
        );

        // `/docs/` overrides all fields including empty `types { }`, `charset off;`, `gzip off;`, `client_body_timeout 0s`.
        let docs_loc = srv0.route(LocationId(1)).ok_or("expected /docs/")?;
        assert_eq!(docs_loc.client_body_timeout, Duration::ZERO);
        assert_eq!(docs_loc.send_timeout, Duration::from_secs(12));
        assert!(!docs_loc.proxy_request_buffering);
        assert!(!docs_loc.response_policy.chunked_transfer_encoding);
        assert_eq!(
            docs_loc.default_type.as_ref(),
            "text/markdown; charset=utf-8"
        );
        assert!(docs_loc.mime_types_explicit);
        assert!(docs_loc.mime_types.is_empty());
        assert_ne!(docs_loc.mime_scope_hash, inherit_loc.mime_scope_hash);
        assert!(!docs_loc.response_policy.compression.gzip);
        assert_eq!(docs_loc.response_policy.charset, None);

        // `/docs/sub/` inherits `/docs/` overrides and only overrides `send_timeout`.
        let docs_sub = srv0.route(LocationId(2)).ok_or("expected /docs/sub/")?;
        assert_eq!(docs_sub.client_body_timeout, Duration::ZERO);
        assert_eq!(docs_sub.send_timeout, Duration::from_secs(5));
        assert!(!docs_sub.proxy_request_buffering);
        assert!(!docs_sub.response_policy.chunked_transfer_encoding);
        assert_eq!(
            docs_sub.default_type.as_ref(),
            "text/markdown; charset=utf-8"
        );
        assert!(docs_sub.mime_types_explicit);
        assert!(docs_sub.mime_types.is_empty());
        assert_eq!(docs_sub.mime_scope_hash, docs_loc.mime_scope_hash);
        assert!(!docs_sub.response_policy.compression.gzip);
        assert_eq!(docs_sub.response_policy.charset, None);

        // `/custom-types/` overrides `types {}` and `gzip_types` while keeping `gzip on;` and `default_type`.
        let custom_loc = srv0.route(LocationId(3)).ok_or("expected /custom-types/")?;
        assert!(custom_loc.mime_types_explicit);
        assert_eq!(
            custom_loc.mime_types.get("foo").map(String::as_str),
            Some("application/x-foo")
        );
        assert_ne!(custom_loc.mime_scope_hash, srv0.mime_scope_hash);
        assert_ne!(custom_loc.mime_scope_hash, docs_loc.mime_scope_hash);
        assert!(custom_loc.response_policy.compression.gzip);
        assert_eq!(
            custom_loc.response_policy.compression.gzip_types,
            vec!["application/vnd.custom".to_owned()]
        );

        // Server 1 overrides at `server` scope and `/srv-inherit/` inherits them.
        let srv1 = snap
            .server_ext(ServerId(1))
            .ok_or("expected server 1 ext")?;
        assert_eq!(srv1.client_body_timeout, Duration::from_secs(15));
        assert_eq!(srv1.send_timeout, Duration::from_secs(20));
        assert_eq!(srv1.default_type.as_ref(), "text/plain");
        assert!(srv1.mime_types_explicit);
        assert_eq!(
            srv1.mime_types.get("bar").map(String::as_str),
            Some("application/x-bar")
        );
        assert_eq!(srv1.response_policy.charset.as_deref(), Some("iso-8859-1"));
        assert!(!srv1.response_policy.compression.gzip);
        assert!(!srv1.response_policy.chunked_transfer_encoding);

        let srv1_loc = srv1.route(LocationId(0)).ok_or("expected /srv-inherit/")?;
        assert_eq!(srv1_loc.client_body_timeout, Duration::from_secs(15));
        assert_eq!(srv1_loc.send_timeout, Duration::from_secs(20));
        assert!(!srv1_loc.proxy_request_buffering);
        assert!(!srv1_loc.response_policy.chunked_transfer_encoding);
        assert_eq!(srv1_loc.default_type.as_ref(), "text/plain");
        assert!(srv1_loc.mime_types_explicit);
        assert_eq!(srv1_loc.mime_scope_hash, srv1.mime_scope_hash);
        assert!(!srv1_loc.response_policy.compression.gzip);
        assert_eq!(
            srv1_loc.response_policy.charset.as_deref(),
            Some("iso-8859-1")
        );
        Ok(())
    }
}
