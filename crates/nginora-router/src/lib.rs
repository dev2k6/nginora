#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! Nginora 5-tier `server_name` matcher, hybrid Nginx/Radix/`matchit` `location` router,
//! 16-case `proxy_pass` URI rewriter, `rewrite`/`return`/`if` evaluator, pre-classified
//! static vs. dynamic header templates, and lazy memoized variable engine.
//!
//! Layer 2 crate: depends ONLY on `nginora-config` (zero sibling Layer-2 or Pingora deps)
//! and uses exclusively linear-time `regex` (zero backtracking regex engines).

pub mod location;
pub mod path;
pub mod proxy_pass;
pub mod rewrite;
pub mod template;
pub mod vars;
pub mod vhost;

use ahash::AHashMap;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use nginora_config::{
    HeaderDirective, HttpConfig, LocationConfig, LocationModifier, NginoraConfig, ServerConfig,
};

pub use location::{
    CompiledLocationMeta, FastLocationMatch, LocationMatch, LocationMatchTier, LocationRouter,
};
pub use path::{
    NormalizedUri, SplitRequestTarget, UriNormalizeError, encode_uri_path_bytes_into,
    encode_uri_path_into, encode_uri_query_param_bytes_into, is_already_clean, normalize_path,
    normalize_request_uri, normalize_rewritten_path, sanitize_uri_query_bytes_into,
    split_request_target,
};

/// Maximum compiled NFA bytecode size per regular expression (`1 MiB`, `NGN-AUDIT-064`).
pub(crate) const MAX_REGEX_SIZE_LIMIT: usize = 1024 * 1024;
/// Maximum compiled lazy DFA cache size per regular expression (`1 MiB`, `NGN-AUDIT-064`).
pub(crate) const MAX_REGEX_DFA_SIZE_LIMIT: usize = 1024 * 1024;
/// Maximum aggregate compiled NFA size for a `RegexSet` (`4 MiB`, `NGN-AUDIT-064`).
pub(crate) const MAX_REGEX_SET_SIZE_LIMIT: usize = 4 * 1024 * 1024;
/// Maximum aggregate lazy DFA cache size for a `RegexSet` (`2 MiB`, `NGN-AUDIT-064`).
pub(crate) const MAX_REGEX_SET_DFA_SIZE_LIMIT: usize = 2 * 1024 * 1024;
pub use proxy_pass::{
    CompiledDynamicUri, CompiledProxyPass, ProxyPassRewriter, ProxyScheme, ResolvedProxyPass,
};
pub use rewrite::{
    CompiledIfBlock, CompiledIfCondition, CompiledReturn, CompiledRewritePhase,
    CompiledRewriteRule, MAX_INTERNAL_REDIRECTS, ReturnAction, RewriteOutcome, RewritePhaseResult,
    is_nginx_truthy, sanitize_redirect_location,
};
pub use template::{
    HeaderTemplate, ResolvedHeaderValue, TemplatePart, TemplateString, VarId, VarRef,
    compile_header_templates,
};
pub use vars::{
    LazyVarBag, MAX_VAR_RENDER_BYTES, RequestVarContext, VarEngine, VarTables, murmur3_x86_32,
};
pub use vhost::{
    FastHostMatch, HostMatch, HostMatchTier, VirtualHostEntry, VirtualHostRouter, is_valid_host,
    normalize_host, strip_host_port_and_trailing_dot, validate_and_normalize_host,
};

/// Dense server identifier indexing into compiled router tables (`Box<[CompiledServer]>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ServerId(pub u32);

/// Dense location identifier indexing into compiled location tables (`Box<[CompiledLocation]>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct LocationId(pub u32);

/// Dense upstream identifier indexing into compiled upstream pool tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct UpstreamId(pub u32);

/// Errors emitted while compiling routing tables, regexes, templates, or `proxy_pass` rules.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RouterError {
    /// Cannot compile a listener virtual host router with zero server blocks.
    #[error("virtual host router requires at least one server block")]
    EmptyVirtualHostList,
    /// Two or more servers specified `default_server` on the same listener (`NGN-E0110`).
    #[error("duplicate default_server for the same listener socket")]
    DuplicateDefaultServer,
    /// Invalid regular expression in `server_name`, `location`, `rewrite`, `if`, or `map`.
    #[error("invalid regular expression '{pattern}': {reason}")]
    InvalidRegex {
        /// Original regex pattern.
        pattern: String,
        /// Compiler error detail.
        reason: String,
    },
    /// Invalid `matchit` parameterized API route pattern.
    #[error("invalid matchit route pattern '{pattern}': {reason}")]
    InvalidMatchitRoute {
        /// Original route pattern.
        pattern: String,
        /// `matchit` insertion error.
        reason: String,
    },
    /// Invalid CIDR notation in `geo` block.
    #[error("invalid CIDR or IP address in geo block: '{cidr}'")]
    InvalidCidr {
        /// Offending CIDR string.
        cidr: String,
    },
    /// Invalid percentage bucket in `split_clients`.
    #[error("invalid split_clients bucket for '${target}': {reason}")]
    InvalidSplitClients {
        /// Target variable name.
        target: String,
        /// Reason for failure.
        reason: String,
    },
    /// Invalid HTTP header name in `add_header` or `proxy_set_header`.
    #[error("invalid HTTP header name '{name}'")]
    InvalidHeaderName {
        /// Header name.
        name: String,
    },
    /// Invalid static HTTP header value in `add_header` or `proxy_set_header`.
    #[error("invalid static HTTP header value for '{name}': '{value}'")]
    InvalidHeaderValue {
        /// Header name.
        name: String,
        /// Header value.
        value: String,
    },
    /// Invalid `proxy_pass` or `grpc_pass` target URL.
    #[error("invalid proxy_pass target '{target}': {reason}")]
    InvalidProxyPass {
        /// Raw `proxy_pass` target.
        target: String,
        /// Validation failure reason.
        reason: String,
    },
    /// Case 10 (`NGN-E0120`): Static URI in `proxy_pass` is forbidden inside a regex `location`.
    #[error(
        "proxy_pass '{target}' cannot have a static URI part in regex location '{location}' (NGN-E0120)"
    )]
    ProxyPassUriInRegexLocation {
        /// Offending `proxy_pass` value.
        target: String,
        /// Enclosing regex location pattern.
        location: String,
    },
    /// Case 11 (`NGN-E0121`): Static URI in `proxy_pass` is forbidden inside a `@named` location.
    #[error(
        "proxy_pass '{target}' cannot have a static URI part in named location '{location}' (NGN-E0121)"
    )]
    ProxyPassUriInNamedLocation {
        /// Offending `proxy_pass` value.
        target: String,
        /// Enclosing named location pattern.
        location: String,
    },
    /// Malformed HTTP `Host` header rejected per RFC 9110 (`400 Bad Request`, `NGN-SEC-049`).
    #[error("invalid HTTP Host header '{host}'")]
    InvalidHost {
        /// Offending raw `Host` header value.
        host: String,
    },
    /// Rendered upstream URI failed HTTP URI validation (`400 Bad Request`, `NGN-SEC-011`).
    #[error("invalid upstream URI '{uri}': {reason}")]
    InvalidUpstreamUri {
        /// Offending rendered upstream URI.
        uri: String,
        /// Validation failure reason.
        reason: String,
    },
    /// Duplicate target variable across `map`, `geo`, or `split_clients` (`NGN-SEC-057`).
    #[error("duplicate variable target '${target}' across map/geo/split_clients blocks")]
    DuplicateVariableTarget {
        /// Duplicate variable name without leading `$`.
        target: String,
    },
    /// URI normalization failed during route lookup (`400 Bad Request`).
    #[error(transparent)]
    UriNormalize(#[from] UriNormalizeError),
}

/// Compiled runtime data for a single `location {}` block, indexed by [`LocationId`].
#[derive(Debug, Clone)]
pub struct CompiledLocation {
    /// Dense location identifier within its enclosing server.
    pub id: LocationId,
    /// Location matching modifier.
    pub modifier: LocationModifier,
    /// Location pattern string.
    pub pattern: Box<str>,
    /// Whether `internal;` is set.
    pub internal: bool,
    /// Optional compiled `proxy_pass` target rule.
    pub proxy_pass: Option<CompiledProxyPass>,
    /// Optional compiled `grpc_pass` target rule.
    pub grpc_pass: Option<CompiledProxyPass>,
    /// Optional compiled `fastcgi_pass` target template.
    pub fastcgi_pass: Option<TemplateString>,
    /// Effective `add_header` templates (inheritance already resolved!).
    pub add_headers: Box<[HeaderTemplate]>,
    /// Effective `proxy_set_header` templates (inheritance already resolved!).
    pub proxy_set_headers: Box<[HeaderTemplate]>,
    /// Compiled `set`, `if`, `rewrite`, and `return` phase for this location.
    pub rewrite_phase: CompiledRewritePhase,
}

/// Compiled runtime data for a single `server {}` block, indexed by [`ServerId`].
#[derive(Debug, Clone)]
pub struct CompiledServer {
    /// Dense server identifier.
    pub id: ServerId,
    /// Configured `server_name` values.
    pub server_names: Box<[Box<str>]>,
    /// Per-server hybrid 5-tier location router.
    pub location_router: LocationRouter,
    /// Compiled locations indexed directly by `LocationId.0`.
    pub locations: Box<[CompiledLocation]>,
    /// Effective server-level `add_header` templates (inheritance resolved from `http`).
    pub add_headers: Box<[HeaderTemplate]>,
    /// Effective server-level `proxy_set_header` templates (inheritance resolved from `http`).
    pub proxy_set_headers: Box<[HeaderTemplate]>,
    /// Compiled server-level `set`, `if`, `rewrite`, and `return` phase.
    pub rewrite_phase: CompiledRewritePhase,
}

impl CompiledServer {
    /// Fetches a [`CompiledLocation`] by dense [`LocationId`] in $O(1)$ without panicking.
    #[must_use]
    pub fn location(&self, id: LocationId) -> Option<&CompiledLocation> {
        self.locations.get(id.0 as usize)
    }
}

/// Structured trace emitted by [`HttpRouter::explain_route`] for `nginora explain-route`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteExplanation {
    /// Listener address evaluated.
    pub listener: String,
    /// Normalized lowercase host evaluated.
    pub normalized_host: String,
    /// Normalized `$uri` evaluated.
    pub normalized_uri: String,
    /// Raw query string (`$args`).
    pub args: String,
    /// Winning [`ServerId`].
    pub server_id: Option<ServerId>,
    /// Tier that matched the virtual host.
    pub host_tier: Option<HostMatchTier>,
    /// Matched `server_name` pattern.
    pub matched_server_name: Option<String>,
    /// Winning [`LocationId`], if any (`None` -> `404 Not Found`).
    pub location_id: Option<LocationId>,
    /// Tier that matched the location.
    pub location_tier: Option<LocationMatchTier>,
    /// Matched location pattern.
    pub matched_location_pattern: Option<String>,
    /// Internal redirect count incurred via `rewrite ... last;`.
    pub internal_redirects: u8,
    /// Final status if short-circuited by `return` or `rewrite ... redirect/permanent`.
    pub short_circuit_status: Option<u16>,
    /// Redirect `Location` target if short-circuited by 3xx redirect.
    pub redirect_location: Option<String>,
    /// Computed upstream target if `proxy_pass`, `grpc_pass`, or `fastcgi_pass` applies.
    pub upstream_authority: Option<String>,
    /// Computed upstream URI if `proxy_pass`, `grpc_pass`, or `fastcgi_pass` applies.
    pub upstream_uri: Option<String>,
    /// Step-by-step human-readable trace.
    pub steps: Vec<String>,
}

/// Top-level immutable compiled HTTP router (owned by `RuntimeSnapshot` behind `ArcSwap`).
#[derive(Debug, Clone)]
pub struct HttpRouter {
    /// Per-listener 5-tier `VirtualHostRouter` keyed by normalized listener address.
    listeners: AHashMap<Box<str>, VirtualHostRouter>,
    /// Flat dense slice of compiled servers indexed by `ServerId.0`.
    servers: Box<[CompiledServer]>,
    /// Compiled `map`, `geo`, and `split_clients` tables for lazy memoized `VarEngine`.
    var_tables: VarTables,
    /// Whether consecutive slashes are collapsed (`merge_slashes`).
    merge_slashes: bool,
}

impl HttpRouter {
    /// Compiles an entire [`HttpConfig`] into an immutable lock-free [`HttpRouter`].
    pub fn compile(http: &HttpConfig) -> Result<Self, RouterError> {
        let var_tables = VarTables::compile(&http.maps, &http.geos, &http.split_clients)?;

        let mut servers: Vec<CompiledServer> = Vec::with_capacity(http.servers.len());
        let mut listener_entries: AHashMap<String, Vec<(ServerId, bool)>> = AHashMap::new();

        for (idx, srv_cfg) in http.servers.iter().enumerate() {
            let server_id = ServerId(idx as u32);
            let effective_srv_add =
                resolve_inherited_headers(&http.add_headers, &srv_cfg.add_headers);
            let effective_srv_proxy =
                resolve_inherited_headers(&http.proxy_set_headers, &srv_cfg.proxy_set_headers);

            let location_router = LocationRouter::compile(&srv_cfg.locations)?;
            let mut compiled_locations = Vec::with_capacity(location_router.all_locations().len());
            compile_locations_flat(
                &srv_cfg.locations,
                &effective_srv_add,
                &effective_srv_proxy,
                http.merge_slashes,
                &mut compiled_locations,
            )?;

            let srv_rewrite_phase = CompiledRewritePhase::compile_with_options(
                &srv_cfg.set_vars,
                &srv_cfg.rewrites,
                &srv_cfg.if_blocks,
                srv_cfg.return_directive.as_ref(),
                http.merge_slashes,
            )?;

            servers.push(CompiledServer {
                id: server_id,
                server_names: srv_cfg
                    .server_names
                    .iter()
                    .map(|s| s.as_str().into())
                    .collect::<Vec<_>>()
                    .into_boxed_slice(),
                location_router,
                locations: compiled_locations.into_boxed_slice(),
                add_headers: compile_header_templates(&effective_srv_add)?,
                proxy_set_headers: compile_header_templates(&effective_srv_proxy)?,
                rewrite_phase: srv_rewrite_phase,
            });

            if srv_cfg.listens.is_empty() {
                listener_entries
                    .entry("0.0.0.0:80".to_owned())
                    .or_default()
                    .push((server_id, false));
            } else {
                for listen in &srv_cfg.listens {
                    listener_entries
                        .entry(listen.addr.clone())
                        .or_default()
                        .push((server_id, listen.default_server));
                }
            }
        }

        let mut listeners: AHashMap<Box<str>, VirtualHostRouter> =
            AHashMap::with_capacity(listener_entries.len());
        for (addr, refs) in listener_entries {
            let mut entries = Vec::with_capacity(refs.len());
            for (sid, is_default) in refs {
                if let Some(srv_cfg) = http.servers.get(sid.0 as usize) {
                    entries.push(VirtualHostEntry {
                        server_id: sid,
                        server_names: &srv_cfg.server_names,
                        default_server: is_default,
                    });
                }
            }
            let vhost_router = VirtualHostRouter::compile(&entries)?;
            listeners.insert(addr.into_boxed_str(), vhost_router);
        }

        Ok(Self {
            listeners,
            servers: servers.into_boxed_slice(),
            var_tables,
            merge_slashes: http.merge_slashes,
        })
    }

    /// Returns the compiled [`VirtualHostRouter`] for `listener_addr`, falling back from
    /// IP-specific `ip:port` to wildcard `0.0.0.0:port` or `[::]:port` (matching IP family first
    /// on the stack without heap allocations).
    #[must_use]
    pub fn virtual_host_router(&self, listener_addr: &str) -> Option<&VirtualHostRouter> {
        if let Some(router) = self.listeners.get(listener_addr) {
            return Some(router);
        }
        let (_, port) = listener_addr.rsplit_once(':')?;
        if listener_addr.starts_with('[') {
            lookup_wildcard_listener(&self.listeners, b"[::]:", port)
                .or_else(|| lookup_wildcard_listener(&self.listeners, b"0.0.0.0:", port))
        } else {
            lookup_wildcard_listener(&self.listeners, b"0.0.0.0:", port)
                .or_else(|| lookup_wildcard_listener(&self.listeners, b"[::]:", port))
        }
    }

    /// Looks up a [`CompiledServer`] by dense [`ServerId`] in $O(1)$.
    #[must_use]
    pub fn server(&self, id: ServerId) -> Option<&CompiledServer> {
        self.servers.get(id.0 as usize)
    }

    /// Returns all compiled servers.
    #[must_use]
    pub fn servers(&self) -> &[CompiledServer] {
        &self.servers
    }

    /// Returns the compiled lazy variable tables (`map`, `geo`, `split_clients`).
    #[must_use]
    pub const fn var_tables(&self) -> &VarTables {
        &self.var_tables
    }

    /// Returns whether `merge_slashes` is enabled.
    #[must_use]
    pub const fn merge_slashes(&self) -> bool {
        self.merge_slashes
    }

    /// Dry-run route tracer powering `nginora explain-route`.
    pub fn explain_route(
        &self,
        listener: &str,
        raw_host: &str,
        raw_request_uri: &str,
        method: &str,
    ) -> Result<RouteExplanation, RouterError> {
        let mut steps = Vec::new();
        let norm_host = validate_and_normalize_host(raw_host)?;
        let normalized = normalize_request_uri(raw_request_uri, self.merge_slashes)?;

        steps.push(format!(
            "normalized host='{norm_host}', uri='{}', args='{}'",
            normalized.uri, normalized.args
        ));

        let Some(vhost_router) = self.virtual_host_router(listener) else {
            steps.push(format!("no listener found matching '{listener}'"));
            return Ok(RouteExplanation {
                listener: listener.to_owned(),
                normalized_host: norm_host,
                normalized_uri: normalized.uri,
                args: normalized.args,
                server_id: None,
                host_tier: None,
                matched_server_name: None,
                location_id: None,
                location_tier: None,
                matched_location_pattern: None,
                internal_redirects: 0,
                short_circuit_status: Some(404),
                redirect_location: None,
                upstream_authority: None,
                upstream_uri: None,
                steps,
            });
        };

        let host_match = vhost_router.match_host(raw_host);
        steps.push(format!(
            "matched server {:?} via {:?} (pattern='{}')",
            host_match.server_id, host_match.tier, host_match.matched_pattern
        ));

        let Some(server) = self.server(host_match.server_id) else {
            return Ok(RouteExplanation {
                listener: listener.to_owned(),
                normalized_host: norm_host,
                normalized_uri: normalized.uri,
                args: normalized.args,
                server_id: Some(host_match.server_id),
                host_tier: Some(host_match.tier),
                matched_server_name: Some(host_match.matched_pattern.to_string()),
                location_id: None,
                location_tier: None,
                matched_location_pattern: None,
                internal_redirects: 0,
                short_circuit_status: Some(500),
                redirect_location: None,
                upstream_authority: None,
                upstream_uri: None,
                steps,
            });
        };

        let mut bag = LazyVarBag::new();
        if !host_match.captures.is_empty() {
            bag.set_captures(host_match.captures.clone());
        }
        for (name, val) in &host_match.named_captures {
            bag.set_named_capture(name, val.clone());
        }

        let host_for_ctx = norm_host.clone();
        let ctx = RequestVarContext {
            method,
            scheme: "http",
            host: &host_for_ctx,
            http_host: raw_host,
            uri: &normalized.uri,
            request_uri: raw_request_uri,
            args: &normalized.args,
            server_protocol: "HTTP/1.1",
            server_name: &host_match.matched_pattern,
            ..RequestVarContext::default()
        };

        let mut vars = VarEngine::new(&self.var_tables, &ctx, &mut bag);

        // Execute server-level rewrite/if/return phase.
        let srv_phase = server.rewrite_phase.execute(&mut vars);
        if let Some(ref err) = srv_phase.invalid_uri {
            steps.push(format!(
                "server-level rewrite produced invalid URI: {err} -> 400"
            ));
            return Ok(RouteExplanation {
                listener: listener.to_owned(),
                normalized_host: norm_host,
                normalized_uri: vars.current_uri().to_owned(),
                args: vars.current_args().to_owned(),
                server_id: Some(host_match.server_id),
                host_tier: Some(host_match.tier),
                matched_server_name: Some(host_match.matched_pattern.to_string()),
                location_id: None,
                location_tier: None,
                matched_location_pattern: None,
                internal_redirects: 0,
                short_circuit_status: Some(400),
                redirect_location: None,
                upstream_authority: None,
                upstream_uri: None,
                steps,
            });
        }
        if let Some(ret) = srv_phase.return_action {
            steps.push(format!("server-level short-circuit status={}", ret.status));
            return Ok(RouteExplanation {
                listener: listener.to_owned(),
                normalized_host: norm_host,
                normalized_uri: vars.current_uri().to_owned(),
                args: vars.current_args().to_owned(),
                server_id: Some(host_match.server_id),
                host_tier: Some(host_match.tier),
                matched_server_name: Some(host_match.matched_pattern.to_string()),
                location_id: None,
                location_tier: None,
                matched_location_pattern: None,
                internal_redirects: 0,
                short_circuit_status: Some(ret.status),
                redirect_location: ret.location,
                upstream_authority: None,
                upstream_uri: None,
                steps,
            });
        }

        let mut redirects = 0u8;
        let mut uri_rewritten_by_break = srv_phase.uri_rewritten_by_break;

        loop {
            let current_uri = vars.current_uri().to_owned();
            let Some(loc_match) = server.location_router.match_location(&current_uri) else {
                steps.push(format!("no location matched '{current_uri}' -> 404"));
                return Ok(RouteExplanation {
                    listener: listener.to_owned(),
                    normalized_host: norm_host,
                    normalized_uri: current_uri,
                    args: vars.current_args().to_owned(),
                    server_id: Some(host_match.server_id),
                    host_tier: Some(host_match.tier),
                    matched_server_name: Some(host_match.matched_pattern.to_string()),
                    location_id: None,
                    location_tier: None,
                    matched_location_pattern: None,
                    internal_redirects: redirects,
                    short_circuit_status: Some(404),
                    redirect_location: None,
                    upstream_authority: None,
                    upstream_uri: None,
                    steps,
                });
            };

            steps.push(format!(
                "matched location {:?} via {:?} (pattern='{}')",
                loc_match.location_id, loc_match.tier, loc_match.pattern
            ));

            if !loc_match.captures.is_empty() {
                vars.bag_mut().set_captures(loc_match.captures.clone());
            }
            for (name, val) in &loc_match.named_captures {
                vars.bag_mut().set_named_capture(name, val.clone());
            }
            if !loc_match.route_params.is_empty() {
                vars.bag_mut()
                    .set_route_params(loc_match.route_params.clone());
            }

            let Some(compiled_loc) = server.location(loc_match.location_id) else {
                break;
            };

            let loc_phase = compiled_loc.rewrite_phase.execute(&mut vars);
            if let Some(ref err) = loc_phase.invalid_uri {
                steps.push(format!(
                    "location rewrite produced invalid URI: {err} -> 400"
                ));
                return Ok(RouteExplanation {
                    listener: listener.to_owned(),
                    normalized_host: norm_host,
                    normalized_uri: vars.current_uri().to_owned(),
                    args: vars.current_args().to_owned(),
                    server_id: Some(host_match.server_id),
                    host_tier: Some(host_match.tier),
                    matched_server_name: Some(host_match.matched_pattern.to_string()),
                    location_id: Some(loc_match.location_id),
                    location_tier: Some(loc_match.tier),
                    matched_location_pattern: Some(loc_match.pattern.to_string()),
                    internal_redirects: redirects,
                    short_circuit_status: Some(400),
                    redirect_location: None,
                    upstream_authority: None,
                    upstream_uri: None,
                    steps,
                });
            }
            if let Some(ret) = loc_phase.return_action {
                steps.push(format!("location short-circuit status={}", ret.status));
                return Ok(RouteExplanation {
                    listener: listener.to_owned(),
                    normalized_host: norm_host,
                    normalized_uri: vars.current_uri().to_owned(),
                    args: vars.current_args().to_owned(),
                    server_id: Some(host_match.server_id),
                    host_tier: Some(host_match.tier),
                    matched_server_name: Some(host_match.matched_pattern.to_string()),
                    location_id: Some(loc_match.location_id),
                    location_tier: Some(loc_match.tier),
                    matched_location_pattern: Some(loc_match.pattern.to_string()),
                    internal_redirects: redirects,
                    short_circuit_status: Some(ret.status),
                    redirect_location: ret.location,
                    upstream_authority: None,
                    upstream_uri: None,
                    steps,
                });
            }

            if loc_phase.restart_location_match {
                redirects = redirects.saturating_add(1);
                steps.push(format!(
                    "rewrite ... last -> internal redirect #{redirects} to '{}'",
                    vars.current_uri()
                ));
                if redirects >= MAX_INTERNAL_REDIRECTS {
                    steps.push("exceeded MAX_INTERNAL_REDIRECTS (10) -> 500".to_owned());
                    return Ok(RouteExplanation {
                        listener: listener.to_owned(),
                        normalized_host: norm_host,
                        normalized_uri: vars.current_uri().to_owned(),
                        args: vars.current_args().to_owned(),
                        server_id: Some(host_match.server_id),
                        host_tier: Some(host_match.tier),
                        matched_server_name: Some(host_match.matched_pattern.to_string()),
                        location_id: Some(loc_match.location_id),
                        location_tier: Some(loc_match.tier),
                        matched_location_pattern: Some(loc_match.pattern.to_string()),
                        internal_redirects: redirects,
                        short_circuit_status: Some(500),
                        redirect_location: None,
                        upstream_authority: None,
                        upstream_uri: None,
                        steps,
                    });
                }
                continue;
            }

            if loc_phase.uri_rewritten_by_break {
                uri_rewritten_by_break = true;
            }

            let (upstream_authority, upstream_uri) = if let Some(ref pp) = compiled_loc.proxy_pass {
                let resolved = ProxyPassRewriter::rewrite(
                    pp,
                    raw_request_uri,
                    &mut vars,
                    uri_rewritten_by_break,
                )?;
                let uri_str = String::from_utf8_lossy(&resolved.upstream_uri).into_owned();
                steps.push(format!(
                    "proxy_pass -> {}://{}{}",
                    resolved.scheme.as_str(),
                    resolved.authority,
                    uri_str
                ));
                (Some(resolved.authority), Some(uri_str))
            } else if let Some(ref gp) = compiled_loc.grpc_pass {
                let resolved = ProxyPassRewriter::rewrite(
                    gp,
                    raw_request_uri,
                    &mut vars,
                    uri_rewritten_by_break,
                )?;
                let uri_str = String::from_utf8_lossy(&resolved.upstream_uri).into_owned();
                steps.push(format!(
                    "grpc_pass -> {}://{}{}",
                    resolved.scheme.as_str(),
                    resolved.authority,
                    uri_str
                ));
                (Some(resolved.authority), Some(uri_str))
            } else if let Some(ref fc) = compiled_loc.fastcgi_pass {
                let target = vars.render_string(fc);
                let uri_str = vars.current_uri().to_owned();
                steps.push(format!("fastcgi_pass -> {target}"));
                (Some(target), Some(uri_str))
            } else {
                (None, None)
            };

            return Ok(RouteExplanation {
                listener: listener.to_owned(),
                normalized_host: norm_host,
                normalized_uri: vars.current_uri().to_owned(),
                args: vars.current_args().to_owned(),
                server_id: Some(host_match.server_id),
                host_tier: Some(host_match.tier),
                matched_server_name: Some(host_match.matched_pattern.to_string()),
                location_id: Some(loc_match.location_id),
                location_tier: Some(loc_match.tier),
                matched_location_pattern: Some(loc_match.pattern.to_string()),
                internal_redirects: redirects,
                short_circuit_status: None,
                redirect_location: None,
                upstream_authority,
                upstream_uri,
                steps,
            });
        }

        Ok(RouteExplanation {
            listener: listener.to_owned(),
            normalized_host: norm_host,
            normalized_uri: vars.current_uri().to_owned(),
            args: vars.current_args().to_owned(),
            server_id: Some(host_match.server_id),
            host_tier: Some(host_match.tier),
            matched_server_name: Some(host_match.matched_pattern.to_string()),
            location_id: None,
            location_tier: None,
            matched_location_pattern: None,
            internal_redirects: redirects,
            short_circuit_status: Some(500),
            redirect_location: None,
            upstream_authority: None,
            upstream_uri: None,
            steps,
        })
    }
}

fn lookup_wildcard_listener<'a>(
    listeners: &'a AHashMap<Box<str>, VirtualHostRouter>,
    prefix: &[u8],
    port: &str,
) -> Option<&'a VirtualHostRouter> {
    let mut buf = [0_u8; 32];
    let total = prefix.len().checked_add(port.len())?;
    let dst_prefix = buf.get_mut(..prefix.len())?;
    dst_prefix.copy_from_slice(prefix);
    let dst_port = buf.get_mut(prefix.len()..total)?;
    dst_port.copy_from_slice(port.as_bytes());
    let key_bytes = buf.get(..total)?;
    let key = std::str::from_utf8(key_bytes).ok()?;
    listeners.get(key)
}

/// Resolves Nginx + Nginora header inheritance (`add_header` / `proxy_set_header`):
/// - If `child` is empty, inherits `parent` verbatim.
/// - If any directive in `child` sets `inherit = true`, merges `parent` + `child` (child entries
///   with the same header name override parent entries, preserving order for distinct headers).
/// - Otherwise (standard Nginx compatibility mode), `child` replaces `parent` completely.
#[must_use]
pub fn resolve_inherited_headers(
    parent: &[HeaderDirective],
    child: &[HeaderDirective],
) -> Vec<HeaderDirective> {
    if child.is_empty() {
        return parent.to_vec();
    }
    let uses_inherit = child.iter().any(|h| h.inherit);
    if !uses_inherit {
        return child.to_vec();
    }
    let mut merged = parent.to_vec();
    for c in child {
        // Multi-valued `Set-Cookie` headers must append rather than overwrite prior cookies when
        // `inherit` is enabled (`NGN-AUDIT-064`).
        if c.name.eq_ignore_ascii_case("set-cookie") {
            merged.push(c.clone());
        } else if let Some(existing) = merged
            .iter_mut()
            .find(|p| p.name.eq_ignore_ascii_case(&c.name))
        {
            *existing = c.clone();
        } else {
            merged.push(c.clone());
        }
    }
    merged
}

fn compile_locations_flat(
    configs: &[LocationConfig],
    parent_add_headers: &[HeaderDirective],
    parent_proxy_headers: &[HeaderDirective],
    merge_slashes: bool,
    out: &mut Vec<CompiledLocation>,
) -> Result<(), RouterError> {
    for cfg in configs {
        let id = LocationId(out.len() as u32);
        let eff_add = resolve_inherited_headers(parent_add_headers, &cfg.add_headers);
        let eff_proxy = resolve_inherited_headers(parent_proxy_headers, &cfg.proxy_set_headers);

        let proxy_pass = match cfg.proxy_pass.as_deref() {
            Some(target) => Some(ProxyPassRewriter::compile(
                target,
                cfg.modifier,
                &cfg.pattern,
            )?),
            None => None,
        };
        let grpc_pass = match cfg.grpc_pass.as_deref() {
            Some(target) => {
                let trimmed = target.trim();
                if trimmed.contains("://") {
                    Some(ProxyPassRewriter::compile(
                        trimmed,
                        cfg.modifier,
                        &cfg.pattern,
                    )?)
                } else {
                    let normalized = format!("grpc://{trimmed}");
                    Some(ProxyPassRewriter::compile(
                        &normalized,
                        cfg.modifier,
                        &cfg.pattern,
                    )?)
                }
            }
            None => None,
        };
        let fastcgi_pass = cfg
            .fastcgi
            .as_ref()
            .map(|fc| TemplateString::compile(&fc.pass));

        let rewrite_phase = CompiledRewritePhase::compile_with_options(
            &cfg.set_vars,
            &cfg.rewrites,
            &cfg.if_blocks,
            cfg.return_directive.as_ref(),
            merge_slashes,
        )?;

        out.push(CompiledLocation {
            id,
            modifier: cfg.modifier,
            pattern: cfg.pattern.as_str().into(),
            internal: cfg.internal,
            proxy_pass,
            grpc_pass,
            fastcgi_pass,
            add_headers: compile_header_templates(&eff_add)?,
            proxy_set_headers: compile_header_templates(&eff_proxy)?,
            rewrite_phase,
        });

        if !cfg.nested_locations.is_empty() {
            compile_locations_flat(
                &cfg.nested_locations,
                &eff_add,
                &eff_proxy,
                merge_slashes,
                out,
            )?;
        }
    }
    Ok(())
}
