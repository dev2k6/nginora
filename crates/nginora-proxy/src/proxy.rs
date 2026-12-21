//! Cloudflare Pingora (`>= 0.9.1`) `ProxyHttp` Data Plane engine (`NginoraProxy`, `NginoraCtx`,
//! and `ProxyRuntimeEngine`).
//!
//! Enforces every `AGENTS.md` Data Plane and Wave 3A security invariant:
//! - Pins `Arc<RuntimeSnapshot>` **once** on line 1 of `early_request_filter` via `ArcSwap::load_full()`
//!   (`NGN-SEC-067` — never holding an `arc_swap::Guard` across `.await`).
//! - Routes **every** `request_filter -> Ok(true)` local short-circuit response (`acme-tls/1` `421`,
//!   ACME HTTP-01, Stage-1/Stage-2 WAF `403`/`429`/Challenge, PoW verify, `400`/`413`/`414`/`415`/`421`/`431`,
//!   `return`, `error_page`, static files, and `fastcgi_pass`) exclusively through [`LocalResponseWriter`].
//! - Unified `MAX_INTERNAL_REDIRECTS = 10` loop (`NGN-SEC-034`, `NGN-SEC-024`) across `rewrite ... last;`,
//!   `error_page`, and `try_files` (`@named` and `/internal/uri`) so every redirected route executes
//!   normalization, `rewrite_phase`, Stage-2 WAF, `auth_request`, `cache_raw_key`, and upstream/local dispatch.
//! - Pre-upstream chunked & HTTP/2 body buffering + multi-codec bounded decompression (`NGN-SEC-009`),
//!   multi-`Cookie` joining (`NGN-SEC-044`), underscore header stripping (`NGN-SEC-047`), dynamic
//!   `Connection`-nominated hop-by-hop stripping (`NGN-SEC-021`), `ResolvedHeaderValue::InvalidBytes`
//!   fail-closed `400` (`NGN-SEC-056`), and strict post-`101` `Upgrade` validation (`CVE-2026-2833`).

use std::borrow::Cow;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr as InetSocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use http::header::{self, HeaderName, HeaderValue};
use nginora_acme::Http01ChallengeMap;
use nginora_config::{
    AuthRequestConfig, CompressionExtConfig, ErrorPageDirective, LimitReqDirective, OnBodyLimit,
    SatisfyMode, StaticFileConfig, WafMode,
};
use nginora_fastcgi::{FastCgiEndpoint, FastCgiRequestMeta};
use nginora_router::{
    HeaderTemplate, LazyVarBag, LocationId, MAX_INTERNAL_REDIRECTS, ProxyPassRewriter,
    RequestVarContext, ResolvedHeaderValue, ResolvedProxyPass, ReturnAction, RewritePhaseResult,
    ServerId, TemplateString, VarEngine, normalize_path, normalize_request_uri,
    validate_and_normalize_host,
};
use nginora_telemetry::{
    AccessLogRecord, ListenerMetricsHandle, RequestId, SpanStatus, TRACEPARENT_HEADER,
    TRACESTATE_HEADER, TelemetryHandle, TraceParentHeader, TraceSpanHandle,
};
use nginora_waf::{
    AccessDecision, AsnAcl, AsnGeoMetadata, BodyGateDecision, CHALLENGE_VERIFY_PATH, ConnGuard,
    CrsRuleSet, FloodGuard, GcraDecision, RequestInspectionInput, ResponseInspectionInput,
    ScopedWafPolicy, Stage1Reject, Stage2Input, VerifyChallengeOutcome, WafAction,
    decompress_bounded_stream, join_cookie_headers,
};
use pingora_core::apps::HttpServerOptions;
use pingora_core::connectors::L4Connect;
use pingora_core::prelude::background_service;
use pingora_core::protocols::Digest;
use pingora_core::protocols::http::v2::server::default_h2_options;
use pingora_core::protocols::l4::socket::SocketAddr as PingoraSocketAddr;
use pingora_core::protocols::l4::stream::Stream as PingoraL4Stream;
use pingora_core::upstreams::peer::{ALPN, HttpPeer};
use pingora_error::{Error, ErrorSource, ErrorType, OrErr, Result as PingoraResult};
use pingora_http::{RequestHeader, ResponseHeader};
use pingora_proxy::{FailToProxy, ProxyHttp, Session, http_proxy_service};
use smallvec::SmallVec;
use subtle::ConstantTimeEq as _;
use tokio::io::AsyncWriteExt as _;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};

use crate::auth::{AuthOutcome, HmacAuthenticator};
use crate::cache::CacheStatus;
#[cfg(feature = "cache")]
use crate::cache::{compute_vary_hash, is_rfc9111_response_cacheable, resolve_cache_ttl};
use crate::response::{
    CompiledResponsePolicy, LocalResponseWriter, OwnedSubFilterStream, RedirectUrlOptions,
    StaticFileHandler, StaticOutcome, StaticServeExtOptions, StaticServeParams, StreamCompressor,
    SubFilterRuntime,
};
use crate::snapshot::{
    CompiledCookieFlag, CompiledCookieRewrite, CompiledProxyRedirect, CompiledRetryPolicy,
    CompiledRouteExt, RuntimeSnapshot, SnapshotCompiler, UpstreamId,
};
use crate::tls::TlsConnectionMeta;
use crate::upstream::{
    ActiveConnGuard, ActiveHealthCheckService, AsyncDnsResolver, DnsDiscoveryService,
    PeerSelectInput, check_ssrf_cidrs, parse_peer_socket_addr,
};

/// Default bounded capacity for fire-and-forget `mirror` shadow traffic (`docs/ARCHITECTURE.md` §7).
pub const DEFAULT_MIRROR_QUEUE_CAPACITY: usize = 4_096;

/// Handles to Pingora services registered by [`ProxyRuntimeEngine::attach_to_pingora_server`],
/// enabling callers to wire strict DAG startup ordering (`BootstrapService` -> Proxy Listeners ->
/// Post-Bootstrap Lifecycle).
#[derive(Debug, Clone)]
pub struct AttachedProxyServices {
    /// Listening HTTP/HTTPS/UDS proxy service handles (signal ready only after all sockets are
    /// bound or inherited from the predecessor).
    pub listener_handles: Vec<pingora_core::services::ServiceHandle>,
    /// Shared Active Health Checker and Async DNS Discovery background service handles.
    pub background_handles: Vec<pingora_core::services::ServiceHandle>,
}

/// Wraps a Pingora [`pingora_core::services::Service`] so its `ServiceReadyNotifier` signals
/// readiness strictly AFTER every configured listening socket has been bound or adopted into
/// `ListenFds` (`BootstrapService` -> `ReadyAwareListeningService` -> `PostBootstrapLifecycleService`).
struct ReadyAwareListeningService<S> {
    inner: S,
}

impl<S> ReadyAwareListeningService<S> {
    const fn new(inner: S) -> Self {
        Self { inner }
    }
}

#[async_trait]
impl<S> pingora_core::services::ServiceWithDependents for ReadyAwareListeningService<S>
where
    S: pingora_core::services::Service + Send + Sync,
{
    async fn start_service(
        &mut self,
        #[cfg(unix)] fds: Option<pingora_core::server::ListenFds>,
        shutdown: pingora_core::server::ShutdownWatch,
        listeners_per_fd: usize,
        ready_notifier: pingora_core::services::ServiceReadyNotifier,
    ) {
        let expected =
            pingora_core::services::Service::listen_addresses(&self.inner).unwrap_or_default();
        #[cfg(unix)]
        let fds_for_ready = fds.clone();
        let mut shutdown_for_ready = shutdown.clone();

        let start_fut = pingora_core::services::Service::start_service(
            &mut self.inner,
            #[cfg(unix)]
            fds,
            shutdown,
            listeners_per_fd,
        );

        let notify_fut = async move {
            // Ensure `start_fut` runs its first poll first so inherited/newly-bound FDs enter
            // `ListenFds` and endpoint acceptors spawn before signaling downstream readiness.
            tokio::task::yield_now().await;

            #[cfg(unix)]
            if let Some(ref fds_ref) = fds_for_ready
                && !expected.is_empty()
            {
                loop {
                    let all_ready = {
                        let table = fds_ref.lock();
                        expected.iter().all(|addr| table.get(addr).is_some())
                    };
                    if all_ready {
                        break;
                    }
                    tokio::select! {
                        _ = shutdown_for_ready.changed() => break,
                        () = tokio::time::sleep(Duration::from_millis(2)) => {}
                    }
                }
            }

            #[cfg(not(unix))]
            {
                let _ = expected;
                let _ = shutdown_for_ready.borrow();
            }

            tokio::task::yield_now().await;
            ready_notifier.notify_ready();
        };

        futures::future::join(start_fut, notify_fut).await;
    }

    fn name(&self) -> &str {
        pingora_core::services::Service::name(&self.inner)
    }

    fn threads(&self) -> Option<usize> {
        pingora_core::services::Service::threads(&self.inner)
    }

    fn runtime_opts_override(
        &self,
        global: &pingora_core::server::RuntimeOpts,
    ) -> Option<pingora_core::server::RuntimeOpts> {
        pingora_core::services::Service::runtime_opts_override(&self.inner, global)
    }

    fn on_startup_delay(&self, time_waited: Duration) {
        pingora_core::services::Service::on_startup_delay(&self.inner, time_waited);
    }

    fn listen_addresses(&self) -> Option<Vec<String>> {
        pingora_core::services::Service::listen_addresses(&self.inner)
    }
}

/// Maximum concurrent in-flight `mirror` shadow requests across the background drain pool (`NGN-SEC-055`).
const MAX_CONCURRENT_MIRROR_REQUESTS: usize = 64;

/// Maximum request-target URI byte length before immediate `414 URI Too Long` (`NGN-SEC-019`).
const MAX_REQUEST_URI_BYTES: usize = 8_192;

/// Maximum number of HTTP request headers before immediate `431 Request Header Fields Too Large` (`NGN-SEC-019`).
const MAX_REQUEST_HEADER_COUNT: usize = 100;

/// Default downstream HTTP/1.1 keep-alive request limit per connection (`NGN-SEC-019`).
const DEFAULT_KEEPALIVE_REQUEST_LIMIT: u32 = 1_000;

/// Pingora `0.9.1` native `FixedBuffer` retry buffer capacity (`BODY_BUF_LIMIT = 64 KiB`).
const PINGORA_RETRY_BUF_LIMIT: usize = 64 * 1024;

/// Safe pre-read threshold (`48 KiB`) for `InspectPrefix` chunked `proxy_pass` streams so single-read
/// socket slices never overflow `PINGORA_RETRY_BUF_LIMIT` (`64 KiB`) on forwarded streams.
const CHUNKED_PROXY_SAFE_PREREAD_LIMIT: usize = 48 * 1024;

/// Optional PROXY protocol v1/v2 downstream client address metadata attached to Pingora's
/// `Digest` (`proxy_digest.user_data`) when a listener explicitly enables `proxy_protocol` (`NGN-SEC-020`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyProtocolClientMeta {
    /// Client socket address parsed from the PROXY protocol header.
    pub client_addr: InetSocketAddr,
}

/// Safe fixed-capacity stack ASCII buffer avoiding per-request `String` heap allocations
/// for IP addresses and ports (`#![forbid(unsafe_code)]`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct StackAscii<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> Default for StackAscii<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> std::fmt::Debug for StackAscii<N> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("StackAscii").field(&self.as_str()).finish()
    }
}

impl<const N: usize> StackAscii<N> {
    /// Creates an empty [`StackAscii`] buffer without allocating.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buf: [0_u8; N],
            len: 0,
        }
    }

    /// Formats `val` into a stack buffer (truncating safely only if longer than `N`).
    #[must_use]
    pub fn from_display<T: std::fmt::Display>(val: T) -> Self {
        use std::fmt::Write as _;
        let mut out = Self::new();
        let _ = write!(out, "{val}");
        out
    }

    /// Returns the buffered valid UTF-8 slice in $O(1)$.
    #[must_use]
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(self.buf.get(..self.len).unwrap_or(&[])).unwrap_or("")
    }

    /// Copies bytes from another [`StackAscii`] buffer without heap allocation.
    pub fn copy_from(&mut self, other: &Self) {
        self.len = other.len.min(N);
        if let (Some(dst), Some(src)) = (self.buf.get_mut(..self.len), other.buf.get(..self.len)) {
            dst.copy_from_slice(src);
        }
    }
}

impl<const N: usize> std::fmt::Write for StackAscii<N> {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let bytes = s.as_bytes();
        let avail = N.saturating_sub(self.len);
        let take = bytes.len().min(avail);
        if take > 0
            && let (Some(dst), Some(src)) = (
                self.buf.get_mut(self.len..self.len + take),
                bytes.get(..take),
            )
        {
            dst.copy_from_slice(src);
            self.len += take;
        }
        Ok(())
    }
}

/// Builds a [`RequestVarContext`] using disjoint field borrows of `NginoraCtx` so `&mut ctx.vars`
/// can be passed concurrently to [`VarEngine::new`] (`NGN-SEC-061`).
macro_rules! make_var_ctx {
    ($proxy:expr, $session:expr, $ctx:expr, $req_headers:expr) => {{
        ensure_request_id_slot(&mut $ctx.request_id, &$proxy.telemetry, $session);
        let scheme = if $proxy.is_tls || $ctx.tls_meta.is_some() {
            "https"
        } else {
            "http"
        };
        let bound_port_str = $ctx.server_port_str.as_str();
        let srv_port = if bound_port_str.is_empty() {
            $proxy.listener_port_str()
        } else {
            bound_port_str
        };
        let https_flag = if scheme == "https" { "on" } else { "" };
        let waf_action_str = match $ctx.waf_action {
            WafAction::Allow => "allow",
            WafAction::DetectOnly => "detect_only",
            WafAction::Block => "block",
            WafAction::RateLimit => "rate_limit",
            WafAction::Challenge => "challenge",
        };
        let geo_cc = if !$ctx.geoip_country_code.as_str().is_empty() {
            $ctx.geoip_country_code.as_str()
        } else {
            $ctx.asn_meta
                .as_ref()
                .and_then(|m| m.country_str())
                .unwrap_or("")
        };
        RequestVarContext {
            method: $session.req_header().method.as_str(),
            scheme,
            https: https_flag,
            host: &$ctx.normalized_host,
            http_host: $session
                .req_header()
                .headers
                .get(header::HOST)
                .and_then(|v| v.to_str().ok())
                .unwrap_or(&$ctx.normalized_host),
            uri: &$ctx.normalized_uri,
            request_uri: &$ctx.raw_request_uri,
            args: &$ctx.query_args,
            server_protocol: format_http_version($session.req_header().version),
            remote_addr: $ctx.client_ip_str.as_str(),
            remote_port: $ctx.peer_port_str.as_str(),
            realip_remote_addr: $ctx.peer_ip_str.as_str(),
            server_addr: $ctx.server_addr_str.as_str(),
            server_port: srv_port,
            server_name: &$ctx.matched_server_name,
            request_id: $ctx.request_id.as_ref().map_or("", RequestId::as_str),
            content_type: $session
                .req_header()
                .headers
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or(""),
            content_length: $session
                .req_header()
                .headers
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .unwrap_or(""),
            remote_user: $ctx.remote_user.as_deref().unwrap_or(""),
            proxy_protocol_addr: $ctx.proxy_protocol_addr_str.as_str(),
            proxy_protocol_port: $ctx.proxy_protocol_port_str.as_str(),
            geoip_country_code: geo_cc,
            geoip_country_name: $ctx.geoip_country_name.as_str(),
            geoip_asn: $ctx.geoip_asn_str.as_str(),
            geoip_org: $ctx.geoip_org.as_str(),
            ssl_protocol: $ctx
                .tls_meta
                .as_ref()
                .map_or("", |m| m.protocol_version.as_str()),
            ssl_cipher: $ctx.tls_meta.as_ref().map_or("", |m| m.cipher.as_str()),
            ssl_ja3: $ctx
                .tls_fingerprint
                .as_deref()
                .map_or("", |f| f.ja3.as_str()),
            ssl_ja3_string: $ctx
                .tls_fingerprint
                .as_deref()
                .map_or("", |f| f.ja3_string.as_str()),
            ssl_ja4: $ctx
                .tls_fingerprint
                .as_deref()
                .map_or("", |f| f.ja4.as_str()),
            ssl_ja4_r: $ctx
                .tls_fingerprint
                .as_deref()
                .map_or("", |f| f.ja4_r.as_str()),
            ssl_server_name: $ctx
                .tls_meta
                .as_ref()
                .and_then(|m| m.sni_host.as_deref())
                .unwrap_or(""),
            ssl_session_reused: $ctx
                .tls_meta
                .as_ref()
                .map_or("", |m| if m.session_reused { "r" } else { "." }),
            ssl_client_verify: $ctx
                .tls_meta
                .as_ref()
                .map_or("", |m| m.client_verify.as_str()),
            ssl_client_s_dn: $ctx
                .tls_meta
                .as_ref()
                .map_or("", |m| m.client_s_dn.as_str()),
            ssl_client_i_dn: $ctx
                .tls_meta
                .as_ref()
                .map_or("", |m| m.client_i_dn.as_str()),
            ssl_client_serial: $ctx
                .tls_meta
                .as_ref()
                .map_or("", |m| m.client_serial.as_str()),
            upstream_addr: $ctx.upstream_addrs.last().map_or("", String::as_str),
            upstream_status: $ctx.upstream_status_str.as_str(),
            upstream_response_time: $ctx.upstream_response_time_str.as_str(),
            upstream_connect_time: $ctx.upstream_connect_time_str.as_str(),
            upstream_header_time: $ctx.upstream_header_time_str.as_str(),
            upstream_cache_status: $ctx.cache_status.as_header_str().unwrap_or(""),
            request_time: $ctx.request_time_str.as_str(),
            time_iso8601: $ctx.time_iso8601_str.as_str(),
            time_local: $ctx.time_local_str.as_str(),
            waf_action: waf_action_str,
            waf_score: $ctx.waf_score_str.as_str(),
            invalid_referer: $ctx.invalid_referer,
            request_headers: $req_headers,
            upstream_headers: $ctx.upstream_resp_headers.as_slice(),
            sent_headers: $ctx.sent_resp_headers.as_slice(),
            jwt_claims: $ctx.jwt_claims.as_slice(),
            ..RequestVarContext::default()
        }
    }};
}

/// Fire-and-forget shadow request dispatched via `mirror` directive (`NGN-SEC-055`).
#[derive(Debug, Clone)]
pub struct MirrorTask {
    /// Target mirror URI or resolved upstream URL.
    pub target_uri: String,
    /// Original HTTP method.
    pub method: http::Method,
    /// Sanitized request headers (hop-by-hop and external credentials stripped).
    pub headers: Vec<(HeaderName, HeaderValue)>,
    /// Optional buffered body when `mirror_request_body on;`.
    pub body: Option<Bytes>,
    /// Shared redirect-disabled HTTP client.
    pub client: Option<reqwest::Client>,
    /// Shared async DNS resolver for SSRF validation.
    pub dns_resolver: Option<Arc<AsyncDnsResolver>>,
    /// SSRF deny CIDRs enforced on external mirror targets (`true` when `enforce_ssrf` is set).
    pub deny_cidrs: Arc<[ipnet::IpNet]>,
    /// Whether `target_uri` came from an external URL requiring SSRF CIDR enforcement.
    pub enforce_ssrf: bool,
}

/// Per-request execution context created in `ProxyHttp::new_ctx` and carried across all hooks.
pub struct NginoraCtx {
    /// Monotonic request start timestamp (`$request_time`).
    pub started_at: Instant,
    /// Lazily minted `$request_id` (populated only on downstream error, variable access,
    /// `proxy_pass`, `fastcgi_pass`, or active access logging).
    pub request_id: Option<RequestId>,
    /// Pinned immutable configuration snapshot for the entire lifetime of this request.
    pub snapshot: Option<Arc<RuntimeSnapshot>>,
    /// Raw immediate downstream peer IP (`$realip_remote_addr`).
    pub peer_ip: Option<IpAddr>,
    /// Pre-formatted `$realip_remote_addr`.
    pub peer_ip_str: StackAscii<48>,
    /// Downstream peer TCP port (`$remote_port`).
    pub peer_port: Option<u16>,
    /// Pre-formatted `$remote_port`.
    pub peer_port_str: StackAscii<8>,
    /// Trusted client IP after `set_real_ip_from` / `PROXY protocol` (`$remote_addr`).
    pub client_ip: Option<IpAddr>,
    /// Pre-formatted `$remote_addr`.
    pub client_ip_str: StackAscii<48>,
    /// Pre-formatted `$proxy_protocol_addr` (`NGN-SEC-061`).
    pub proxy_protocol_addr_str: StackAscii<48>,
    /// Pre-formatted `$proxy_protocol_port` (`NGN-SEC-061`).
    pub proxy_protocol_port_str: StackAscii<8>,
    /// Actual bound server endpoint (`ip:port`) when `NginoraProxy::multi_listener` is active.
    pub server_listener_key: StackAscii<64>,
    /// Actual bound server port when `NginoraProxy::multi_listener` is active.
    pub server_port: u16,
    /// Pre-formatted actual `$server_port` when `NginoraProxy::multi_listener` is active.
    pub server_port_str: StackAscii<8>,
    /// Pre-formatted `$server_addr`.
    pub server_addr_str: StackAscii<48>,
    /// Optional GeoIP/ASN metadata resolved in Stage 1.
    pub asn_meta: Option<AsnGeoMetadata>,
    /// Pre-formatted `$geoip_asn` (`NGN-SEC-061`).
    pub geoip_asn_str: StackAscii<16>,
    /// Pre-formatted `$geoip_country_code` from MMDB or static table.
    pub geoip_country_code: StackAscii<4>,
    /// Resolved `$geoip_country_name` from MMDB.
    pub geoip_country_name: String,
    /// Resolved `$geoip_org` from MMDB.
    pub geoip_org: String,
    /// Authenticated user identity (`$remote_user`).
    pub remote_user: Option<String>,
    /// Verified JWT claims (`$jwt_claim_*`).
    pub jwt_claims: Vec<(String, String)>,
    /// Deferred Stage-1 WAF rejection rendered via [`LocalResponseWriter`] in `request_filter` Sub-phase 2a.
    pub early_reject: Option<Stage1Reject>,
    /// Deferred pre-routing HTTP status rejection (`414`, `431`, `421` `acme-tls/1`) rendered via [`LocalResponseWriter`].
    pub early_http_reject_status: Option<u16>,
    /// RAII Count-Min Sketch in-flight flood guard.
    pub flood_guard: Option<FloodGuard>,
    /// RAII scoped `limit_conn` connection guards.
    pub conn_guards: Vec<ConnGuard>,
    /// RAII active upstream connection guard (`max_conns` & `least_conn`).
    pub active_upstream_conn: Option<ActiveConnGuard>,
    /// Matched virtual host [`ServerId`].
    pub matched_server: Option<ServerId>,
    /// Matched route [`LocationId`].
    pub matched_location: Option<LocationId>,
    /// Matched `server_name` string.
    pub matched_server_name: String,
    /// Normalized lowercase `$host`.
    pub normalized_host: String,
    /// Untouched raw `$request_uri`.
    pub raw_request_uri: String,
    /// Normalized `$uri` (updated by `rewrite`).
    pub normalized_uri: String,
    /// Raw query string (`$args`).
    pub query_args: String,
    /// Computed `proxy_pass` / `grpc_pass` target & URI.
    pub resolved_proxy_pass: Option<ResolvedProxyPass>,
    /// Rewritten upstream request-target URI bytes.
    pub rewritten_uri: Option<Bytes>,
    /// Dense [`UpstreamId`] when targeting a named `upstream {}` block.
    pub upstream_id: Option<UpstreamId>,
    /// Logical upstream name for metrics & structured access logs.
    pub upstream_name: Option<String>,
    /// Number of upstream connection attempts made so far.
    pub upstream_tries: u8,
    /// Attempted upstream peer addresses (excluded on `proxy_next_upstream` retries).
    pub upstream_addrs: SmallVec<[String; 2]>,
    /// Upstream HTTP status codes received across attempts.
    pub upstream_statuses: SmallVec<[u16; 2]>,
    /// Monotonic timestamp when current upstream attempt began.
    pub upstream_start: Option<Instant>,
    /// Measured upstream response header latency.
    pub upstream_elapsed: Option<Duration>,
    /// Measured upstream TCP/TLS connect latency.
    pub upstream_connect_elapsed: Option<Duration>,
    /// Measured upstream time-to-first-byte header latency.
    pub upstream_header_elapsed: Option<Duration>,
    /// Pre-formatted `$upstream_status` (comma-separated across retries).
    pub upstream_status_str: StackAscii<32>,
    /// Pre-formatted `$upstream_response_time`.
    pub upstream_response_time_str: StackAscii<24>,
    /// Pre-formatted `$upstream_connect_time`.
    pub upstream_connect_time_str: StackAscii<24>,
    /// Pre-formatted `$upstream_header_time`.
    pub upstream_header_time_str: StackAscii<24>,
    /// Captured upstream response headers for `$upstream_http_*`.
    pub upstream_resp_headers: Vec<(String, String)>,
    /// Captured downstream sent headers for `$sent_http_*`.
    pub sent_resp_headers: Vec<(String, String)>,
    /// Pre-formatted `$request_time`.
    pub request_time_str: StackAscii<16>,
    /// Pre-formatted `$time_iso8601`.
    pub time_iso8601_str: StackAscii<32>,
    /// Pre-formatted `$time_local`.
    pub time_local_str: StackAscii<36>,
    /// Lazy memoized variable bag (`map`, `geo`, `split_clients`, `set`, captures, `matchit`).
    pub vars: LazyVarBag,
    /// Final WAF enforcement decision (`$nginora_waf_action`).
    pub waf_action: WafAction,
    /// Cumulative OWASP CRS anomaly score (`$nginora_waf_score`).
    pub waf_score: u32,
    /// Pre-formatted `$nginora_waf_score`.
    pub waf_score_str: StackAscii<16>,
    /// Whether an inspectable request body exceeded `inspect_body_limit`.
    pub waf_body_truncated: bool,
    /// Pre-evaluated WAF body inspection gate decision.
    pub body_gate: BodyGateDecision,
    /// Normalized `Content-Encoding` header for multi-codec body decompression (`NGN-SEC-009`).
    pub content_encoding_lower: Option<String>,
    /// Streaming request body bytes received so far (for chunked `client_max_body_size` enforcement).
    pub body_bytes_received: u64,
    /// Bounded prefix accumulator for streaming `request_body_filter` WAF inspection.
    pub body_waf_buffer: BytesMut,
    /// Held-back upstream body chunks buffered until streaming `request_body_filter` CRS passes (`NGN-SEC-009`).
    pub pending_upstream_body: BytesMut,
    /// Pre-read body bytes buffered for local `fastcgi_pass` routes during Stage-2 WAF (`NGN-SEC-009`).
    pub fastcgi_preread_body: Option<BytesMut>,
    /// Whether body WAF inspection has already completed.
    pub body_waf_inspected: bool,
    /// HTTP cache lookup outcome (`$upstream_cache_status`).
    pub cache_status: CacheStatus,
    /// Computed cache lookup key for `proxy_cache`.
    pub cache_raw_key: Option<String>,
    /// Whether `proxy_no_cache` conditions evaluated truthy on request variables (`NGN-SEC-003`).
    pub request_no_cache: bool,
    /// Active W3C / OpenTelemetry ingress span handle.
    pub trace_span: Option<TraceSpanHandle>,
    /// Outbound 55-byte W3C `traceparent` header injected into upstream requests.
    pub traceparent_out: Option<TraceParentHeader>,
    /// Optional outbound W3C `tracestate` header.
    pub tracestate_out: Option<String>,
    /// TLS handshake metadata extracted from Pingora `SslDigest`.
    pub tls_meta: Option<TlsConnectionMeta>,
    /// JA3/JA4 fingerprint of the downstream `ClientHello` (`$ssl_ja3`, `$ssl_ja4`, ...).
    pub tls_fingerprint: Option<Arc<nginora_waf::TlsFingerprint>>,
    /// Status code emitted by a local `Ok(true)` short-circuit response.
    pub local_status: Option<u16>,
    /// Payload bytes emitted by a local `Ok(true)` response or streamed proxied response.
    pub response_bytes_sent: u64,
    /// Incremental downstream response compressor (`gzip`/`brotli`/`zstd`).
    pub stream_compressor: Option<StreamCompressor>,
    /// Disable response buffering (`proxy_buffering off` / `text/event-stream` SSE).
    pub unbuffered_stream: bool,
    /// `true` ONLY when downstream sent a valid HTTP/1.1 `Upgrade` on an upgrade-enabled route.
    pub valid_h1_upgrade_requested: bool,
    /// Dynamic `add_header` templates activated by matching safe `if` blocks.
    pub extra_add_headers: Vec<HeaderTemplate>,
    /// Dynamic `proxy_set_header` templates activated by matching safe `if` blocks.
    pub extra_proxy_set_headers: Vec<HeaderTemplate>,
    /// Extra response headers attached to local error responses (e.g. `WWW-Authenticate` on `401`, `NGN-SEC-007`).
    pub extra_error_headers: Vec<(HeaderName, HeaderValue)>,
    /// Optional WAF mode override activated by a matching safe `if` block.
    pub waf_mode_override: Option<WafMode>,
    /// Prevents recursive `error_page` loops (`recursive_error_pages off;` Nginx default).
    pub error_page_handled: bool,
    /// Status override from an `error_page <code> [=<override>] <target>;` internal redirect.
    pub error_page_status_override: Option<u16>,
    /// Whether `proxy_intercept_errors on;` replaced the upstream error response.
    pub intercepted_error_active: bool,
    /// Replacement response body emitted once on the first `response_body_filter` chunk.
    pub intercepted_error_body: Option<Bytes>,
    /// Active streaming `sub_filter` processor initialized in `response_filter`.
    pub response_sub_filter: Option<OwnedSubFilterStream>,
    /// Bounded outbound WAF inspection buffer (`950xxx`).
    pub outbound_waf_buffer: Option<BytesMut>,
    /// Held-back outbound response chunks buffered while initial `8 KiB` outbound WAF runs (`NGN-AUDIT-014`).
    pub pending_outbound_body: BytesMut,
    /// Rolling total response bytes fed into streaming outbound WAF inspection for `unbuffered_stream`.
    pub outbound_waf_stream_bytes: usize,
    /// Accumulated distinct rule score across rolling streaming outbound WAF chunks.
    pub outbound_waf_score: u32,
    /// Whether response headers have already been evaluated by rolling outbound WAF inspection.
    pub outbound_waf_headers_checked: bool,
    /// Distinct CRS rule IDs already triggered during rolling streaming outbound WAF inspection.
    pub outbound_waf_matched_rules: SmallVec<[u32; 4]>,
    /// Whether outbound WAF response inspection has already executed.
    pub outbound_waf_checked: bool,
    /// Active `events { worker_connections }` concurrency permit held until request completion.
    pub worker_conn_permit: Option<OwnedSemaphorePermit>,
    /// `true` when `worker_connections` semaphore was exhausted in `early_request_filter` (`503`).
    pub worker_conn_rejected: bool,
    /// Downstream client IP/port passed to outbound HAProxy PROXY protocol header.
    pub outbound_pp_src: Option<InetSocketAddr>,
    /// Local listener IP/port passed to outbound HAProxy PROXY protocol header.
    pub outbound_pp_dst: Option<InetSocketAddr>,
    /// Decrements listener active connection gauge once in `logging`.
    conn_counted: bool,
    /// Evaluated `$invalid_referer` (`""` = valid or unconfigured, `"1"` = invalid).
    pub invalid_referer: &'static str,
    /// Monotonic start timestamp of the first proxied body chunk for `limit_rate` pacing.
    pub response_rate_start: Option<Instant>,
    /// Merged `.htaccess` `Header` response mutations accumulated in `request_filter`.
    pub htaccess_response_headers: Vec<crate::htaccess::HtaccessHeaderOp>,
    /// Merged `.htaccess` `ErrorDocument <code> <target>` mappings (`NGN-AUDIT-039`).
    pub htaccess_error_documents: Vec<(u16, String)>,
    /// Buffered uncompressed upstream response bytes when `ssi on;` is active for proxied traffic.
    pub ssi_response_buffer: Option<BytesMut>,
}

/// Pure-Rust `#![forbid(unsafe_code)]` Pingora `L4Connect` hook that establishes the upstream L4
/// connection and writes an HAProxy PROXY protocol v1 header before HTTP/TLS traffic begins.
#[derive(Debug, Clone)]
struct OutboundProxyProtocolL4 {
    src_addr: Option<InetSocketAddr>,
    dst_addr: Option<InetSocketAddr>,
    connect_timeout: Duration,
}

#[async_trait]
impl L4Connect for OutboundProxyProtocolL4 {
    async fn connect(&self, addr: &PingoraSocketAddr) -> PingoraResult<PingoraL4Stream> {
        let timeout = self.connect_timeout.max(Duration::from_millis(50));
        match addr {
            PingoraSocketAddr::Inet(inet) => {
                let mut stream =
                    tokio::time::timeout(timeout, tokio::net::TcpStream::connect(*inet))
                        .await
                        .map_err(|_| {
                            Error::explain(
                                ErrorType::ConnectTimedout,
                                "timed out connecting outbound proxy_protocol upstream",
                            )
                        })?
                        .map_err(|e| {
                            Error::explain(
                                ErrorType::ConnectError,
                                format!("failed connecting outbound proxy_protocol upstream: {e}"),
                            )
                        })?;
                let _ = stream.set_nodelay(true);
                let header = crate::proxy_protocol::encode_proxy_protocol_v1(
                    self.src_addr,
                    self.dst_addr.or(Some(*inet)),
                );
                tokio::time::timeout(timeout, stream.write_all(&header))
                    .await
                    .map_err(|_| {
                        Error::explain(
                            ErrorType::WriteTimedout,
                            "timed out writing outbound PROXY protocol header",
                        )
                    })?
                    .map_err(|e| {
                        Error::explain(
                            ErrorType::WriteError,
                            format!("failed writing outbound PROXY protocol header: {e}"),
                        )
                    })?;
                Ok(stream.into())
            }
            #[cfg(unix)]
            PingoraSocketAddr::Unix(sock_addr) => {
                let Some(path) = sock_addr.as_pathname() else {
                    return Err(Error::explain(
                        ErrorType::ConnectError,
                        "unbound unix socket address for outbound proxy_protocol",
                    ));
                };
                let mut stream =
                    tokio::time::timeout(timeout, tokio::net::UnixStream::connect(path))
                        .await
                        .map_err(|_| {
                            Error::explain(
                                ErrorType::ConnectTimedout,
                                "timed out connecting outbound proxy_protocol unix upstream",
                            )
                        })?
                        .map_err(|e| {
                            Error::explain(
                                ErrorType::ConnectError,
                                format!(
                                    "failed connecting outbound proxy_protocol unix upstream: {e}"
                                ),
                            )
                        })?;
                let header =
                    crate::proxy_protocol::encode_proxy_protocol_v1(self.src_addr, self.dst_addr);
                tokio::time::timeout(timeout, stream.write_all(&header))
                    .await
                    .map_err(|_| {
                        Error::explain(
                            ErrorType::WriteTimedout,
                            "timed out writing outbound PROXY protocol header",
                        )
                    })?
                    .map_err(|e| {
                        Error::explain(
                            ErrorType::WriteError,
                            format!("failed writing outbound PROXY protocol header: {e}"),
                        )
                    })?;
                Ok(stream.into())
            }
        }
    }
}

impl NginoraCtx {
    #[inline]
    fn ensure_request_id(&mut self, telemetry: &TelemetryHandle, session: &Session) -> RequestId {
        ensure_request_id_slot(&mut self.request_id, telemetry, session)
    }
}

#[inline]
fn ensure_request_id_slot(
    slot: &mut Option<RequestId>,
    telemetry: &TelemetryHandle,
    session: &Session,
) -> RequestId {
    if let Some(id) = *slot {
        return id;
    }
    let incoming = session
        .req_header()
        .headers
        .get("x-request-id")
        .and_then(|v| v.to_str().ok());
    let id = telemetry.next_request_id(incoming);
    *slot = Some(id);
    id
}

/// Shared Pingora `ProxyHttp` Data Plane service instance bound per listener socket.
#[derive(Clone)]
pub struct NginoraProxy {
    /// Normalized listener address key (e.g. `"0.0.0.0:80"`, `"0.0.0.0:443"`).
    pub listener_key: String,
    /// Lock-free cached Prometheus gauge handle for `nginora_connections_active{listener}`.
    pub listener_metrics: ListenerMetricsHandle,
    /// Whether this listener terminates TLS (`$scheme = "https"`).
    pub is_tls: bool,
    /// Whether this listener expects PROXY protocol headers.
    pub proxy_protocol: bool,
    /// `true` when multiple `listen` addresses share this Pingora `Service`, resolving exact
    /// virtual host & `$server_port` dynamically from `session.server_addr()`.
    pub multi_listener: bool,
    /// Single global lock-free active configuration snapshot.
    pub snapshot: Arc<ArcSwap<RuntimeSnapshot>>,
    /// Single global lock-free ACME HTTP-01 challenge map (`/.well-known/acme-challenge/*`).
    pub acme_http01: Http01ChallengeMap,
    /// Shared Prometheus metrics, W3C tracer, `$request_id` generator, and async access log writer.
    pub telemetry: Arc<TelemetryHandle>,
    /// Non-blocking bounded channel for fire-and-forget `mirror` shadow requests.
    pub mirror_tx: mpsc::Sender<MirrorTask>,
    /// Global atomic counter of currently active in-flight HTTP requests across all listeners.
    pub active_requests: Arc<AtomicU64>,
}

impl std::fmt::Debug for NginoraProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NginoraProxy")
            .field("listener_key", &self.listener_key)
            .field("is_tls", &self.is_tls)
            .finish()
    }
}

impl NginoraProxy {
    /// Constructs a new [`NginoraProxy`] sharing global Data Plane handles.
    #[must_use]
    pub fn new(
        listener_key: impl Into<String>,
        is_tls: bool,
        snapshot: Arc<ArcSwap<RuntimeSnapshot>>,
        acme_http01: Http01ChallengeMap,
        telemetry: Arc<TelemetryHandle>,
    ) -> Self {
        let listener_key = listener_key.into();
        let listener_metrics = ListenerMetricsHandle::new(listener_key.as_str());
        let (mirror_tx, mirror_rx) = mpsc::channel(DEFAULT_MIRROR_QUEUE_CAPACITY);
        spawn_mirror_drain_worker(mirror_rx);
        Self {
            listener_key,
            listener_metrics,
            is_tls,
            proxy_protocol: false,
            multi_listener: false,
            snapshot,
            acme_http01,
            telemetry,
            mirror_tx,
            active_requests: Arc::new(AtomicU64::new(0)),
        }
    }

    fn scheme_str(&self, ctx: &NginoraCtx) -> &'static str {
        if self.is_tls || ctx.tls_meta.is_some() {
            "https"
        } else {
            "http"
        }
    }

    fn listener_port(&self) -> u16 {
        self.listener_key
            .rsplit_once(':')
            .and_then(|(_, p)| p.parse::<u16>().ok())
            .unwrap_or(if self.is_tls { 443 } else { 80 })
    }

    fn listener_port_str(&self) -> &str {
        self.listener_key
            .rsplit_once(':')
            .filter(|(_, p)| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
            .map_or(if self.is_tls { "443" } else { "80" }, |(_, p)| p)
    }

    fn effective_server_port(&self, ctx: &NginoraCtx) -> u16 {
        if ctx.server_port > 0 {
            ctx.server_port
        } else {
            self.listener_port()
        }
    }

    fn resolve_vhost_router<'a>(
        &self,
        snap: &'a RuntimeSnapshot,
        ctx: &NginoraCtx,
    ) -> Option<&'a nginora_router::VirtualHostRouter> {
        if self.multi_listener {
            let bound = ctx.server_listener_key.as_str();
            if !bound.is_empty()
                && let Some(router) = snap.router.virtual_host_router(bound)
            {
                return Some(router);
            }
        }
        snap.router
            .virtual_host_router(&self.listener_key)
            .or_else(|| {
                snap.router
                    .servers()
                    .first()
                    .and_then(|_| snap.router.virtual_host_router("0.0.0.0:80"))
            })
    }

    fn resolve_dynamic_policy_vars(
        &self,
        session: &Session,
        ctx: &mut NginoraCtx,
        snap: &RuntimeSnapshot,
        policy: &CompiledResponsePolicy,
    ) -> SmallVec<[(String, String); 4]> {
        let mut resolved = SmallVec::new();
        if !policy.has_dynamic_headers() {
            return resolved;
        }
        let mut names = Vec::new();
        policy.collect_dynamic_vars(&mut names);
        if names.is_empty() {
            return resolved;
        }
        refresh_dynamic_time_vars(ctx);
        let req_headers_owned = collect_request_headers(session.req_header());
        let var_ctx = make_var_ctx!(self, session, ctx, &req_headers_owned);
        let mut var_eng = VarEngine::new(snap.router.var_tables(), &var_ctx, &mut ctx.vars);
        for name in names {
            if matches!(name, "status" | "upstream_addr" | "upstream_cache_status") {
                continue;
            }
            let val = var_eng.get(name);
            resolved.push((name.to_owned(), val));
        }
        resolved
    }

    fn evaluate_hash_key_for_upstream(
        &self,
        session: &Session,
        ctx: &mut NginoraCtx,
        snap: &RuntimeSnapshot,
        uid: UpstreamId,
        req_headers_opt: Option<&[(String, String)]>,
    ) -> Option<String> {
        let tmpl = snap.upstream_hash_keys.get(uid.0 as usize)?.as_ref()?;
        let owned_hdrs;
        let hdrs: &[(String, String)] = if let Some(h) = req_headers_opt {
            h
        } else if tmpl.needs_req_headers() {
            owned_hdrs = collect_request_headers(session.req_header());
            owned_hdrs.as_slice()
        } else {
            &[]
        };
        let var_ctx = make_var_ctx!(self, session, ctx, hdrs);
        let mut var_eng = VarEngine::new(snap.router.var_tables(), &var_ctx, &mut ctx.vars);
        Some(var_eng.render_string(tmpl))
    }

    fn find_matching_error_page(
        snap: &RuntimeSnapshot,
        ctx: &NginoraCtx,
        status: u16,
    ) -> Option<ErrorPageDirective> {
        if status < 300 || ctx.error_page_handled {
            return None;
        }
        let error_pages: &[ErrorPageDirective] = ctx
            .matched_server
            .and_then(|sid| snap.server_ext(sid))
            .map(|srv| {
                ctx.matched_location
                    .and_then(|lid| srv.route(lid))
                    .map_or(srv.error_pages.as_ref(), |r| r.error_pages.as_ref())
            })
            .unwrap_or(&[]);
        if let Some(found) = error_pages.iter().find(|ep| ep.codes.contains(&status)) {
            return Some(found.clone());
        }
        if let Some((_, target)) = ctx
            .htaccess_error_documents
            .iter()
            .rev()
            .find(|(code, _)| *code == status)
        {
            let trimmed = target.trim();
            if (trimmed.starts_with('/') && !crate::htaccess::is_hidden_ht_path(trimmed))
                || trimmed.starts_with("http://")
                || trimmed.starts_with("https://")
            {
                return Some(ErrorPageDirective {
                    codes: vec![status],
                    response_code: Some(status),
                    target: trimmed.to_owned(),
                });
            }
        }
        None
    }

    /// Evaluates dynamic `add_header` directives from matching `if` blocks, failing closed (`Err(())`)
    /// if any dynamic variable evaluates to illegal HTTP header control bytes (`NGN-SEC-056`).
    fn eval_extra_add_headers(
        &self,
        session: &Session,
        ctx: &mut NginoraCtx,
        snap: &RuntimeSnapshot,
        status: u16,
    ) -> Result<Vec<(HeaderName, HeaderValue)>, ()> {
        if ctx.extra_add_headers.is_empty() {
            return Ok(Vec::new());
        }
        let is_positive = matches!(
            status,
            200 | 201 | 204 | 206 | 301 | 302 | 303 | 304 | 307 | 308
        );
        let templates = ctx.extra_add_headers.clone();
        let req_headers_owned = collect_request_headers(session.req_header());
        let var_ctx = make_var_ctx!(self, session, ctx, &req_headers_owned);
        let mut var_eng = VarEngine::new(snap.router.var_tables(), &var_ctx, &mut ctx.vars);
        let mut scratch = BytesMut::with_capacity(64);
        let mut out = Vec::with_capacity(templates.len());

        for tmpl in &templates {
            if !tmpl.always() && !is_positive {
                continue;
            }
            match tmpl.resolve_value(&mut scratch, |var_ref, buf| {
                var_eng.resolve_into(var_ref, buf)
            }) {
                ResolvedHeaderValue::Value(hv) => out.push((tmpl.name().clone(), hv)),
                ResolvedHeaderValue::Empty => {}
                ResolvedHeaderValue::InvalidBytes => return Err(()),
            }
        }
        Ok(out)
    }

    fn active_response_policy<'a>(
        snap: &'a RuntimeSnapshot,
        ctx: &NginoraCtx,
    ) -> &'a CompiledResponsePolicy {
        if let Some(sid) = ctx.matched_server
            && let Some(srv_ext) = snap.server_ext(sid)
        {
            if let Some(lid) = ctx.matched_location
                && let Some(route_ext) = srv_ext.route(lid)
            {
                return &route_ext.response_policy;
            }
            return &srv_ext.response_policy;
        }
        &snap.global_response_policy
    }

    fn active_mime_scope<'a>(
        snap: &'a RuntimeSnapshot,
        ctx: &NginoraCtx,
    ) -> (
        &'a std::collections::BTreeMap<String, String>,
        bool,
        &'a str,
    ) {
        if let Some(sid) = ctx.matched_server
            && let Some(srv_ext) = snap.server_ext(sid)
        {
            if let Some(lid) = ctx.matched_location
                && let Some(route_ext) = srv_ext.route(lid)
            {
                return (
                    route_ext.mime_types.as_ref(),
                    route_ext.mime_types_explicit,
                    route_ext.default_type.as_ref(),
                );
            }
            return (
                srv_ext.mime_types.as_ref(),
                srv_ext.mime_types_explicit,
                srv_ext.default_type.as_ref(),
            );
        }
        (
            &snap.config.http.mime_types,
            snap.config.http.mime_types_explicit,
            snap.config.http.default_type.as_str(),
        )
    }

    /// Emits a `ReturnAction` (`return <code> [text|url];` or `rewrite ... redirect|permanent;`)
    /// through [`LocalResponseWriter`], failing closed with `400` if `Location` or `add_header`
    /// contains control bytes (`NGN-SEC-056`).
    async fn emit_return_action(
        &self,
        session: &mut Session,
        ctx: &mut NginoraCtx,
        snap: &RuntimeSnapshot,
        mut ret: ReturnAction,
    ) -> PingoraResult<bool> {
        if let Some(override_code) = ctx.error_page_status_override {
            ret.status = override_code;
        }
        let mut extra = Vec::new();
        if let Some(ref loc_url) = ret.location {
            let Ok(hv) = HeaderValue::from_str(loc_url) else {
                return self
                    .write_plain_error_with_extras(session, ctx, snap, 400)
                    .await;
            };
            extra.push((header::LOCATION, hv));
        }
        let Ok(extra_if_hdrs) = self.eval_extra_add_headers(session, ctx, snap, ret.status) else {
            return self
                .write_plain_error_with_extras(session, ctx, snap, 400)
                .await;
        };
        extra.extend(extra_if_hdrs);

        let policy = Self::active_response_policy(snap, ctx);
        let body = Bytes::from(ret.body.unwrap_or_default());
        let content_type = if ret.location.is_some() {
            Some("text/html")
        } else if !body.is_empty() {
            let (mime_types, mime_types_explicit, default_type) =
                Self::active_mime_scope(snap, ctx);
            Some(resolve_nginx_return_content_type(
                &ctx.normalized_uri,
                mime_types,
                mime_types_explicit,
                default_type,
            ))
        } else {
            None
        };

        let sent = if policy.has_dynamic_headers() {
            let dyn_vars = self.resolve_dynamic_policy_vars(session, ctx, snap, policy);
            let status_str = ret.status.to_string();
            LocalResponseWriter::write_buffered(
                session,
                ret.status,
                content_type,
                &extra,
                body,
                policy,
                &|var| {
                    if var == "status" {
                        return Some(Cow::Borrowed(status_str.as_str()));
                    }
                    dyn_vars
                        .iter()
                        .find(|(k, _)| k == var)
                        .map(|(_, v)| Cow::Borrowed(v.as_str()))
                },
            )
            .await?
        } else {
            LocalResponseWriter::write_buffered(
                session,
                ret.status,
                content_type,
                &extra,
                body,
                policy,
                &|_| None,
            )
            .await?
        };

        ctx.local_status = Some(ret.status);
        ctx.response_bytes_sent = sent as u64;
        Ok(true)
    }

    /// Emits a local error status (consulting `error_page` directives first if configured) via
    /// [`LocalResponseWriter`].
    async fn emit_local_error(
        &self,
        session: &mut Session,
        ctx: &mut NginoraCtx,
        snap: &RuntimeSnapshot,
        status: u16,
    ) -> PingoraResult<bool> {
        let policy = Self::active_response_policy(snap, ctx);

        if let Some(ep) = Self::find_matching_error_page(snap, ctx, status) {
            ctx.error_page_handled = true;
            let final_code = ep.response_code.unwrap_or(status);
            if (ep.target.starts_with("http://") || ep.target.starts_with("https://"))
                && let Ok(hv) = HeaderValue::from_str(&ep.target)
            {
                let redir_code = ep.response_code.unwrap_or(302);
                let sent = LocalResponseWriter::write_buffered(
                    session,
                    redir_code,
                    Some("text/html"),
                    &[(header::LOCATION, hv)],
                    Bytes::new(),
                    policy,
                    &|_| None,
                )
                .await?;
                ctx.local_status = Some(redir_code);
                ctx.response_bytes_sent = sent as u64;
                return Ok(true);
            }
            if let Some(sid) = ctx.matched_server
                && let Some(srv) = snap.router.server(sid)
            {
                let target_loc_id = if ep.target.starts_with('@') {
                    srv.location_router
                        .match_named(&ep.target)
                        .map(|m| m.location_id)
                } else {
                    let (raw_p, _) = ep
                        .target
                        .split_once('?')
                        .unwrap_or((ep.target.as_str(), ""));
                    let Ok(norm_p) = normalize_path(raw_p, snap.router.merge_slashes()) else {
                        return self
                            .write_plain_error_with_extras(session, ctx, snap, 400)
                            .await;
                    };
                    srv.location_router
                        .match_location(&norm_p)
                        .map(|m| m.location_id)
                };
                if let Some(tid) = target_loc_id
                    && let Some(target_loc) = srv.location(tid)
                {
                    ctx.matched_location = Some(tid);
                    ctx.error_page_status_override = Some(final_code);
                    let phase = {
                        let var_ctx = make_var_ctx!(self, session, ctx, &[]);
                        let mut var_eng =
                            VarEngine::new(snap.router.var_tables(), &var_ctx, &mut ctx.vars);
                        target_loc.rewrite_phase.execute(&mut var_eng)
                    };
                    if phase.invalid_uri.is_some() {
                        return self
                            .write_plain_error_with_extras(session, ctx, snap, 400)
                            .await;
                    }
                    ctx.extra_add_headers.extend(phase.extra_add_headers);
                    if let Some(ret) = phase.return_action {
                        return self.emit_return_action(session, ctx, snap, ret).await;
                    }
                }
            }
        } else if let Some((_, msg)) = ctx
            .htaccess_error_documents
            .iter()
            .rev()
            .find(|(code, _)| *code == status)
        {
            let msg_owned = msg.clone();
            ctx.error_page_handled = true;
            let sent = LocalResponseWriter::write_buffered_with_htaccess(
                session,
                status,
                Some("text/plain; charset=utf-8"),
                &ctx.extra_error_headers,
                Bytes::from(msg_owned.into_bytes()),
                (
                    policy,
                    &CompressionExtConfig::default(),
                    &ctx.htaccess_response_headers,
                ),
                &|_| None,
            )
            .await?;
            ctx.local_status = Some(status);
            ctx.response_bytes_sent = sent as u64;
            return Ok(true);
        }

        self.write_plain_error_with_extras(session, ctx, snap, status)
            .await
    }

    async fn write_plain_error_with_extras(
        &self,
        session: &mut Session,
        ctx: &mut NginoraCtx,
        snap: &RuntimeSnapshot,
        status: u16,
    ) -> PingoraResult<bool> {
        let policy = Self::active_response_policy(snap, ctx);
        let req_id = ctx.ensure_request_id(&self.telemetry, session);
        let req_id_str = req_id.as_str().to_owned();
        let reason = http::StatusCode::from_u16(status)
            .ok()
            .and_then(|s| s.canonical_reason())
            .unwrap_or("Error");
        let body = Bytes::from(format!(
            "<html><head><title>{status} {reason}</title></head><body><center><h1>{status} {reason}</h1></center><hr><center>nginora</center></body></html>\n"
        ));
        let extra_hdrs = std::mem::take(&mut ctx.extra_error_headers);
        let sent = LocalResponseWriter::write_buffered(
            session,
            status,
            Some("text/html"),
            &extra_hdrs,
            body,
            policy,
            &|var| match var {
                "request_id" => Some(Cow::Borrowed(req_id_str.as_str())),
                _ => None,
            },
        )
        .await?;
        ctx.local_status = Some(status);
        ctx.response_bytes_sent = sent as u64;
        Ok(true)
    }

    /// Executes `auth_request` internal authorization subrequest before upstream proxying (`NGN-SEC-007`).
    ///
    /// Security guarantees:
    /// - Reuses `snap.subrequest_http_client` (`redirect::Policy::none()`, `no_proxy()`) so `3xx` redirects
    ///   are NEVER followed and map to `500`.
    /// - Applies `auth_request_set` in BOTH Case A (declarative `return`/`if`) and Case B (HTTP subrequest).
    /// - Holds `ActiveConnGuard` across `.send().await`.
    /// - Enforces `snap.dns_resolver` + `check_ssrf_cidrs` on dynamic hosts (and rejects dynamic `unix:`).
    /// - Applies `auth_loc.proxy_set_headers` + route timeouts, and preserves `WWW-Authenticate` on `401`.
    async fn execute_auth_subrequest(
        &self,
        session: &mut Session,
        ctx: &mut NginoraCtx,
        snap: &RuntimeSnapshot,
        sid: ServerId,
        auth_uri: &str,
        set_vars: &[(String, String)],
    ) -> PingoraResult<Option<u16>> {
        let (Some(srv), Some(srv_ext)) = (snap.router.server(sid), snap.server_ext(sid)) else {
            return Ok(Some(500));
        };
        let Ok(norm_auth_uri) = normalize_path(auth_uri, srv_ext.merge_slashes) else {
            return Ok(Some(500));
        };
        let Some(loc_match) = srv.location_router.match_location(&norm_auth_uri) else {
            return Ok(Some(500));
        };
        let Some(auth_loc) = srv.location(loc_match.location_id) else {
            return Ok(Some(500));
        };
        let auth_route_ext = srv_ext.route(loc_match.location_id);

        // Case A: internal `location = /auth` uses declarative `return` / `if` (zero network hop!)
        let hdr_pairs = collect_request_headers(session.req_header());
        let mut temp_bag = ctx.vars.clone();
        let (phase, resolved_set_vars_case_a) = {
            let var_ctx = make_var_ctx!(self, session, ctx, &hdr_pairs);
            let mut var_eng = VarEngine::new(snap.router.var_tables(), &var_ctx, &mut temp_bag);
            let phase = auth_loc.rewrite_phase.execute(&mut var_eng);
            let mut captured = Vec::new();
            if phase
                .return_action
                .as_ref()
                .is_some_and(|r| (200..=299).contains(&r.status))
            {
                for (var_name, expr) in set_vars {
                    let trimmed = expr.trim();
                    if !trimmed.starts_with("$upstream_http_")
                        && !trimmed.starts_with("$sent_http_")
                    {
                        let tpl = TemplateString::compile(trimmed);
                        captured.push((var_name.clone(), var_eng.render_string(&tpl)));
                    }
                }
            }
            (phase, captured)
        };
        if phase.invalid_uri.is_some() {
            return Ok(Some(500));
        }
        if let Some(ret) = phase.return_action {
            return match ret.status {
                200..=299 => {
                    for (k, v) in resolved_set_vars_case_a {
                        ctx.vars.set_var(&k, v);
                    }
                    Ok(None)
                }
                401 | 403 => Ok(Some(ret.status)),
                _ => Ok(Some(500)),
            };
        }

        // Case B: `auth_request` location proxies to an HTTP auth service (`proxy_pass`)
        let Some(ref pp) = auth_loc.proxy_pass else {
            return Ok(Some(500));
        };

        let (resolved, evaluated_auth_headers) = {
            let var_ctx = make_var_ctx!(self, session, ctx, &hdr_pairs);
            let mut var_eng = VarEngine::new(snap.router.var_tables(), &var_ctx, &mut temp_bag);
            let Ok(resolved) = ProxyPassRewriter::rewrite(pp, &norm_auth_uri, &mut var_eng, false)
            else {
                return Ok(Some(500));
            };
            let mut eval_hdrs: Vec<(HeaderName, Option<HeaderValue>)> = Vec::new();
            let mut scratch = BytesMut::with_capacity(64);
            for tmpl in auth_loc.proxy_set_headers.iter() {
                match tmpl.resolve_value(&mut scratch, |vr, out| var_eng.resolve_into(vr, out)) {
                    ResolvedHeaderValue::Value(hv) => {
                        eval_hdrs.push((tmpl.name().clone(), Some(hv)))
                    }
                    ResolvedHeaderValue::Empty => eval_hdrs.push((tmpl.name().clone(), None)),
                    ResolvedHeaderValue::InvalidBytes => return Ok(Some(400)),
                }
            }
            (resolved, eval_hdrs)
        };

        if resolved.authority.trim().starts_with("unix:") {
            // `reqwest` does not dial `unix:` sockets; fail closed cleanly (`500`).
            return Ok(Some(500));
        }

        // Hold `_auth_conn_guard` across `.send().await` so `least_conn`/`max_conns` stay accurate!
        let mut _auth_conn_guard: Option<ActiveConnGuard> = None;
        let default_port = if resolved.scheme.is_tls() { 443 } else { 80 };

        let target_addr = if let Some(&up_id) = snap.upstream_ids_by_name.get(&resolved.authority)
            && let Some(pool) = snap.upstream(up_id)
        {
            let hash_key_owned =
                self.evaluate_hash_key_for_upstream(session, ctx, snap, up_id, Some(&hdr_pairs));
            let Some(conn_guard) = pool.select_peer(&PeerSelectInput {
                client_ip: ctx.client_ip,
                hash_key: hash_key_owned.as_deref().map(str::as_bytes),
                attempted_addrs: &[],
            }) else {
                return Ok(Some(500));
            };
            let addr_str = conn_guard.peer().addr_str.clone();
            _auth_conn_guard = Some(conn_guard);
            addr_str
        } else {
            let (parsed_sock, _) = parse_peer_socket_addr(&resolved.authority);
            if let Some(PingoraSocketAddr::Inet(inet)) = parsed_sock {
                if resolved.is_dynamic_host
                    && check_ssrf_cidrs(&resolved.authority, inet.ip(), &snap.upstream_deny_cidrs)
                        .is_err()
                {
                    return Ok(Some(500));
                }
                inet.to_string()
            } else {
                let (host_part, port_part) =
                    split_authority_host_port(&resolved.authority, default_port);
                let deny_slice: &[ipnet::IpNet] = if resolved.is_dynamic_host {
                    &snap.upstream_deny_cidrs
                } else {
                    &[]
                };
                let Ok((ips, _)) = snap.dns_resolver.resolve_host(&host_part, deny_slice).await
                else {
                    return Ok(Some(500));
                };
                let Some(&first_ip) = ips.first() else {
                    return Ok(Some(500));
                };
                InetSocketAddr::new(first_ip, port_part).to_string()
            }
        };

        let url = format!(
            "{}://{}{}",
            resolved.scheme.as_str(),
            target_addr,
            String::from_utf8_lossy(&resolved.upstream_uri)
        );
        let timeout_dur = auth_route_ext.map_or(Duration::from_secs(5), |r| {
            r.read_timeout.min(Duration::from_secs(30))
        });

        let incoming_hdrs = &session.req_header().headers;
        let nominated = collect_connection_nominated_headers(incoming_hdrs, true);
        let mut req_headers = http::HeaderMap::new();
        for (hn, hv) in incoming_hdrs {
            if is_standard_hop_by_hop(hn)
                || nominated.contains(hn)
                || hn == header::HOST
                || hn == header::CONTENT_LENGTH
            {
                continue;
            }
            req_headers.append(hn.clone(), hv.clone());
        }
        if let Ok(hv) = HeaderValue::from_str(&ctx.raw_request_uri) {
            req_headers.insert(HeaderName::from_static("x-original-uri"), hv);
        }
        if let Ok(hv) = HeaderValue::from_str(session.req_header().method.as_str()) {
            req_headers.insert(HeaderName::from_static("x-original-method"), hv);
        }
        for (hn, opt_hv) in evaluated_auth_headers {
            match opt_hv {
                Some(hv) => {
                    req_headers.insert(hn, hv);
                }
                None => {
                    req_headers.remove(&hn);
                }
            }
        }

        let http_client = auth_route_ext
            .and_then(|r| r.subrequest_tls_client.as_ref())
            .unwrap_or(&snap.subrequest_http_client);
        let req_builder = http_client
            .get(url)
            .timeout(timeout_dur)
            .headers(req_headers);

        let Ok(resp) = req_builder.send().await else {
            return Ok(Some(500));
        };
        let code = resp.status().as_u16();
        match code {
            200..=299 => {
                for (var_name, expr) in set_vars {
                    if let Some(hdr_suffix) = expr
                        .trim()
                        .strip_prefix("$upstream_http_")
                        .or_else(|| expr.trim().strip_prefix("$sent_http_"))
                    {
                        let hdr_name = hdr_suffix.replace('_', "-");
                        if let Some(val) =
                            resp.headers().get(&hdr_name).and_then(|v| v.to_str().ok())
                        {
                            ctx.vars.set_var(var_name, val);
                        }
                    }
                }
                Ok(None)
            }
            401 => {
                for www_auth in resp.headers().get_all(header::WWW_AUTHENTICATE) {
                    ctx.extra_error_headers
                        .push((header::WWW_AUTHENTICATE, www_auth.clone()));
                }
                Ok(Some(401))
            }
            403 => Ok(Some(403)),
            // NGN-SEC-007: `3xx` redirects and all other status codes fail closed (`500`)!
            _ => Ok(Some(500)),
        }
    }

    /// Executes `fastcgi_pass` via `nginora-fastcgi` and streams `FCGI_STDOUT` chunks incrementally
    /// through [`LocalResponseWriter`] (`request_filter -> Ok(true)`), failing closed with `502` on
    /// any malformed FastCGI response header (`NGN-SEC-022`).
    async fn execute_fastcgi_handler(
        &self,
        session: &mut Session,
        ctx: &mut NginoraCtx,
        snap: &RuntimeSnapshot,
        route_ext: &CompiledRouteExt,
        fcgi: &nginora_fastcgi::CompiledFastCgiConfig,
    ) -> PingoraResult<FastCgiOutcome> {
        let is_head = session.req_header().method == http::Method::HEAD;
        let max_body = route_ext.client_max_body_size;
        let req_headers_vec = collect_request_headers(session.req_header());

        // Check `fastcgi_cache` HIT on cacheable GET/HEAD requests before reading/forwarding
        // (bypassing when `Authorization`, `auth_apikey`, or `auth_hmac` headers are present).
        #[cfg(feature = "cache")]
        let fastcgi_cache_key: Option<(Arc<crate::cache::CacheZoneRuntime>, String)> = {
            let srv_ext_opt = ctx.matched_server.and_then(|sid| snap.server_ext(sid));
            let has_sensitive_auth_hdr = request_has_sensitive_auth_header(
                session.req_header(),
                Some(route_ext),
                srv_ext_opt,
            );
            if matches!(
                session.req_header().method,
                http::Method::GET | http::Method::HEAD
            ) && !has_sensitive_auth_hdr
                && let Some(ref zone) = route_ext.fastcgi_ext.cache_zone
                && let Some(ref key_tpl) = route_ext.fastcgi_ext.cache_key_template
            {
                refresh_dynamic_time_vars(ctx);
                let raw_key = {
                    let var_ctx = make_var_ctx!(self, session, ctx, &req_headers_vec);
                    let mut var_eng =
                        VarEngine::new(snap.router.var_tables(), &var_ctx, &mut ctx.vars);
                    var_eng.render_string(key_tpl)
                };
                if !zone.is_key_purged(&raw_key) {
                    if let Some((mut cached_resp, body_chunks)) = zone
                        .lookup_buffered_with_req(&raw_key, &session.req_header().headers)
                        .await
                    {
                        ctx.cache_status = CacheStatus::Hit;
                        let status = cached_resp.status.as_u16();
                        let _ = cached_resp.insert_header(
                            "x-cache-status",
                            CacheStatus::Hit.as_header_str().unwrap_or("HIT"),
                        );
                        let mut comp = LocalResponseWriter::begin_streaming_with_ext(
                            session,
                            cached_resp,
                            None,
                            is_head,
                            &route_ext.response_policy,
                            &route_ext.compression_ext,
                            &|var| match var {
                                "upstream_cache_status" => Some(Cow::Borrowed("HIT")),
                                _ => None,
                            },
                        )
                        .await?;
                        let mut total = 0_usize;
                        if !is_head {
                            for chunk in body_chunks {
                                total += LocalResponseWriter::write_stream_chunk(
                                    session, &mut comp, chunk, false,
                                )
                                .await?;
                            }
                            total += LocalResponseWriter::write_stream_chunk(
                                session,
                                &mut comp,
                                Bytes::new(),
                                true,
                            )
                            .await?;
                        }
                        ctx.local_status = Some(status);
                        ctx.response_bytes_sent = total as u64;
                        return Ok(FastCgiOutcome::Served);
                    }
                    ctx.cache_status = CacheStatus::Miss;
                }
                Some((Arc::clone(zone), raw_key))
            } else {
                if has_sensitive_auth_hdr && route_ext.fastcgi_ext.cache_zone.is_some() {
                    ctx.cache_status = CacheStatus::Bypass;
                }
                None
            }
        };

        // Resolve FastCGI endpoint list from `upstream {}` pool, `$var` template, or static target.
        let mut _fcgi_conn_guard: Option<ActiveConnGuard> = None;
        let (endpoints, resolved_label): (Vec<FastCgiEndpoint>, String) = if let Some(uid) =
            route_ext.fastcgi_ext.upstream_id
            && let Some(pool) = snap.upstream(uid)
        {
            let hash_key_owned = self.evaluate_hash_key_for_upstream(
                session,
                ctx,
                snap,
                uid,
                Some(&req_headers_vec),
            );
            let primary = pool.select_peer(&PeerSelectInput {
                client_ip: ctx.client_ip,
                hash_key: hash_key_owned.as_deref().map(str::as_bytes),
                attempted_addrs: &[],
            });
            let mut eps = Vec::new();
            if let Some(ref cg) = primary
                && let Ok(ep) = FastCgiEndpoint::parse(&cg.peer().addr_str)
            {
                eps.push(ep);
            }
            for peer in pool.all_peers() {
                if peer.backup || !peer.is_healthy() {
                    continue;
                }
                if let Ok(ep) = FastCgiEndpoint::parse(&peer.addr_str)
                    && !eps.contains(&ep)
                {
                    eps.push(ep);
                }
            }
            if eps.is_empty() {
                return self
                    .emit_local_error(session, ctx, snap, 502)
                    .await
                    .map(|_| FastCgiOutcome::Served);
            }
            let lbl = pool.name.clone();
            _fcgi_conn_guard = primary;
            (eps, lbl)
        } else if let Some(ref pass_tpl) = route_ext.fastcgi_ext.pass_template {
            let expanded = {
                let var_ctx = make_var_ctx!(self, session, ctx, &req_headers_vec);
                let mut var_eng = VarEngine::new(snap.router.var_tables(), &var_ctx, &mut ctx.vars);
                var_eng.render_string(pass_tpl)
            };
            let trimmed = expanded.trim();
            let pool_key = trimmed.strip_prefix("fastcgi://").unwrap_or(trimmed);
            if let Some(&uid) = snap.upstream_ids_by_name.get(pool_key)
                && let Some(pool) = snap.upstream(uid)
            {
                let hash_key_owned = self.evaluate_hash_key_for_upstream(
                    session,
                    ctx,
                    snap,
                    uid,
                    Some(&req_headers_vec),
                );
                let primary = pool.select_peer(&PeerSelectInput {
                    client_ip: ctx.client_ip,
                    hash_key: hash_key_owned.as_deref().map(str::as_bytes),
                    attempted_addrs: &[],
                });
                let mut eps = Vec::new();
                if let Some(ref cg) = primary
                    && let Ok(ep) = FastCgiEndpoint::parse(&cg.peer().addr_str)
                {
                    eps.push(ep);
                }
                for peer in pool.all_peers() {
                    if !peer.backup
                        && peer.is_healthy()
                        && let Ok(ep) = FastCgiEndpoint::parse(&peer.addr_str)
                        && !eps.contains(&ep)
                    {
                        eps.push(ep);
                    }
                }
                if eps.is_empty() {
                    return self
                        .emit_local_error(session, ctx, snap, 502)
                        .await
                        .map(|_| FastCgiOutcome::Served);
                }
                let lbl = pool.name.clone();
                _fcgi_conn_guard = primary;
                (eps, lbl)
            } else {
                let Ok(ep) = FastCgiEndpoint::parse(trimmed) else {
                    return self
                        .emit_local_error(session, ctx, snap, 502)
                        .await
                        .map(|_| FastCgiOutcome::Served);
                };
                let validated_ep = match ep {
                    FastCgiEndpoint::Tcp(ref host_port) => {
                        if let (Some(PingoraSocketAddr::Inet(inet)), _) =
                            parse_peer_socket_addr(host_port)
                        {
                            if check_ssrf_cidrs(host_port, inet.ip(), &snap.upstream_deny_cidrs)
                                .is_err()
                            {
                                return self
                                    .emit_local_error(session, ctx, snap, 502)
                                    .await
                                    .map(|_| FastCgiOutcome::Served);
                            }
                            FastCgiEndpoint::Tcp(inet.to_string())
                        } else {
                            let (host_part, port_part) = split_authority_host_port(host_port, 9000);
                            let Ok((ips, _)) = snap
                                .dns_resolver
                                .resolve_host(&host_part, &snap.upstream_deny_cidrs)
                                .await
                            else {
                                return self
                                    .emit_local_error(session, ctx, snap, 502)
                                    .await
                                    .map(|_| FastCgiOutcome::Served);
                            };
                            let Some(&first_ip) = ips.first() else {
                                return self
                                    .emit_local_error(session, ctx, snap, 502)
                                    .await
                                    .map(|_| FastCgiOutcome::Served);
                            };
                            FastCgiEndpoint::Tcp(
                                InetSocketAddr::new(first_ip, port_part).to_string(),
                            )
                        }
                    }
                    #[cfg(unix)]
                    FastCgiEndpoint::Unix(_) => {
                        return self
                            .emit_local_error(session, ctx, snap, 502)
                            .await
                            .map(|_| FastCgiOutcome::Served);
                    }
                };
                (vec![validated_ep], "fastcgi".to_owned())
            }
        } else {
            (vec![fcgi.endpoint.clone()], "fastcgi".to_owned())
        };

        let mut req_body = if let Some(preread) = ctx.fastcgi_preread_body.take() {
            preread
        } else {
            let mut buf = BytesMut::new();
            if let Some(buffered) = session.as_downstream().get_retry_buffer() {
                buf.extend_from_slice(&buffered);
            }
            buf
        };
        if max_body > 0 && (req_body.len() as u64) > max_body {
            return self
                .emit_local_error(session, ctx, snap, 413)
                .await
                .map(|_| FastCgiOutcome::Served);
        }

        let declared_cl = parse_content_length_u64(session.req_header());
        let stream_large_body = !session.as_downstream_mut().is_body_done()
            && declared_cl.is_none_or(|cl| cl > 64 * 1024);

        if !stream_large_body {
            while let Some(chunk) = session.as_downstream_mut().read_request_body().await? {
                if max_body > 0
                    && (req_body.len() as u64).saturating_add(chunk.len() as u64) > max_body
                {
                    return self
                        .emit_local_error(session, ctx, snap, 413)
                        .await
                        .map(|_| FastCgiOutcome::Served);
                }
                req_body.extend_from_slice(&chunk);
            }
            ctx.body_bytes_received = req_body.len() as u64;
        } else {
            ctx.body_bytes_received = req_body.len() as u64;
        }

        let doc_root = route_ext
            .static_files
            .root
            .clone()
            .unwrap_or_else(|| "/var/www/html".to_owned());
        let content_type = session
            .req_header()
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let content_length = if stream_large_body {
            declared_cl
        } else {
            (!req_body.is_empty()).then_some(req_body.len() as u64)
        };

        let meta = FastCgiRequestMeta {
            method: session.req_header().method.as_str().to_owned(),
            uri: ctx.normalized_uri.clone(),
            request_uri: ctx.raw_request_uri.clone(),
            query_string: ctx.query_args.clone(),
            document_root: doc_root,
            server_protocol: format_http_version(session.req_header().version).to_owned(),
            scheme: self.scheme_str(ctx).to_owned(),
            content_type,
            content_length,
            remote_addr: ctx
                .client_ip
                .map_or_else(|| "127.0.0.1".to_owned(), |ip| ip.to_string()),
            remote_port: ctx.peer_port.unwrap_or(0),
            server_addr: if ctx.server_addr_str.as_str().is_empty() {
                "127.0.0.1".to_owned()
            } else {
                ctx.server_addr_str.as_str().to_owned()
            },
            server_port: self.effective_server_port(ctx),
            server_name: ctx.matched_server_name.clone(),
            headers: req_headers_vec.clone(),
        };

        refresh_dynamic_time_vars(ctx);
        let mut extra_vars = HashMap::new();
        let req_id = ctx.ensure_request_id(&self.telemetry, session);
        extra_vars.insert("request_id".to_owned(), req_id.as_str().to_owned());
        extra_vars.insert("host".to_owned(), ctx.normalized_host.clone());
        extra_vars.insert(
            "https".to_owned(),
            if self.scheme_str(ctx) == "https" {
                "on".to_owned()
            } else {
                String::new()
            },
        );
        extra_vars.insert(
            "time_iso8601".to_owned(),
            ctx.time_iso8601_str.as_str().to_owned(),
        );
        extra_vars.insert(
            "time_local".to_owned(),
            ctx.time_local_str.as_str().to_owned(),
        );
        extra_vars.insert(
            "request_time".to_owned(),
            ctx.request_time_str.as_str().to_owned(),
        );
        extra_vars.insert(
            "waf_score".to_owned(),
            ctx.waf_score_str.as_str().to_owned(),
        );
        extra_vars.insert(
            "nginora_waf_score".to_owned(),
            ctx.waf_score_str.as_str().to_owned(),
        );
        if let Some(ref ru) = ctx.remote_user {
            extra_vars.insert("remote_user".to_owned(), ru.clone());
        }
        for (ck, cv) in &ctx.jwt_claims {
            extra_vars.insert(format!("jwt_claim_{ck}"), cv.clone());
        }
        if !ctx.geoip_country_code.as_str().is_empty() {
            extra_vars.insert(
                "geoip_country_code".to_owned(),
                ctx.geoip_country_code.as_str().to_owned(),
            );
        }
        if !ctx.geoip_country_name.is_empty() {
            extra_vars.insert(
                "geoip_country_name".to_owned(),
                ctx.geoip_country_name.clone(),
            );
        }
        if !ctx.geoip_asn_str.as_str().is_empty() {
            extra_vars.insert(
                "geoip_asn".to_owned(),
                ctx.geoip_asn_str.as_str().to_owned(),
            );
        }
        if !ctx.geoip_org.is_empty() {
            extra_vars.insert("geoip_org".to_owned(), ctx.geoip_org.clone());
        }

        ctx.upstream_start = Some(Instant::now());
        ctx.upstream_name = Some(resolved_label);
        if let Some(first_ep) = endpoints.first() {
            ctx.upstream_addrs.push(format!("{first_ep:?}"));
        }

        let params = match fcgi.try_build_params(&meta, Some(&extra_vars)) {
            Ok(p) => p,
            Err(_) => {
                return self
                    .emit_local_error(session, ctx, snap, 400)
                    .await
                    .map(|_| FastCgiOutcome::Served);
            }
        };
        let fcgi_opts = nginora_fastcgi::FastCgiRequestOptions::from(fcgi);
        let next_policy = route_ext.fastcgi_ext.next_upstream;

        let mut stream = if stream_large_body {
            let (tx, rx) = mpsc::channel::<Result<Bytes, nginora_fastcgi::FastCgiError>>(8);
            let initial_bytes = req_body.freeze();
            let mut tracked_bytes_received = ctx.body_bytes_received;
            let feed_fut = async {
                // Move `tx` into the future (while keeping `&mut session` borrowed) so `rx` closes
                // immediately on EOF or any early-return path inside `tokio::join!`.
                let tx = tx;
                if !initial_bytes.is_empty() && tx.send(Ok(initial_bytes)).await.is_err() {
                    return Ok(());
                }
                loop {
                    match session.as_downstream_mut().read_request_body().await {
                        Ok(Some(chunk)) => {
                            tracked_bytes_received =
                                tracked_bytes_received.saturating_add(chunk.len() as u64);
                            if max_body > 0 && tracked_bytes_received > max_body {
                                let _ = tx
                                    .send(Err(nginora_fastcgi::FastCgiError::Protocol(
                                        "request body exceeded client_max_body_size".to_owned(),
                                    )))
                                    .await;
                                return Err(Error::explain(
                                    ErrorType::HTTPStatus(413),
                                    "request body exceeded client_max_body_size",
                                ));
                            }
                            if tx.send(Ok(chunk)).await.is_err() {
                                break;
                            }
                        }
                        Ok(None) => break,
                        Err(err) => {
                            let _ = tx
                                .send(Err(nginora_fastcgi::FastCgiError::Protocol(
                                    err.to_string(),
                                )))
                                .await;
                            return Err(err);
                        }
                    }
                }
                drop(tx);
                Ok(())
            };
            let exec_fut = snap.fastcgi_client.execute_streaming_body_next_upstream(
                &endpoints,
                &params,
                rx,
                fcgi_opts,
                next_policy,
            );
            let (feed_res, exec_res) = tokio::join!(feed_fut, exec_fut);
            ctx.body_bytes_received = tracked_bytes_received;
            feed_res?;
            match exec_res {
                Ok(s) => s,
                Err(err) => {
                    let err_code = err.to_http_status();
                    push_upstream_status(ctx, err_code);
                    return self
                        .emit_local_error(session, ctx, snap, err_code)
                        .await
                        .map(|_| FastCgiOutcome::Served);
                }
            }
        } else {
            match snap
                .fastcgi_client
                .execute_streaming_next_upstream(
                    &endpoints,
                    &params,
                    &req_body,
                    fcgi_opts,
                    next_policy,
                )
                .await
            {
                Ok(s) => s,
                Err(err) => {
                    let err_code = err.to_http_status();
                    push_upstream_status(ctx, err_code);
                    return self
                        .emit_local_error(session, ctx, snap, err_code)
                        .await
                        .map(|_| FastCgiOutcome::Served);
                }
            }
        };

        if let Some(started) = ctx.upstream_start {
            let elapsed = started.elapsed();
            ctx.upstream_elapsed = Some(elapsed);
            ctx.upstream_header_elapsed = Some(elapsed);
            ctx.upstream_response_time_str = format_duration_secs(elapsed);
            ctx.upstream_header_time_str = ctx.upstream_response_time_str;
        }
        let head = stream.head().clone();
        push_upstream_status(ctx, head.status);

        // Internal `X-Accel-Redirect` re-dispatch into an `internal;` or URI location!
        if let Some(ref accel_target) = head.x_accel_redirect
            && !accel_target.trim().is_empty()
        {
            return Ok(FastCgiOutcome::InternalRedirect(
                accel_target.trim().to_owned(),
            ));
        }

        // `fastcgi_intercept_errors on;` remaps `>= 300` statuses via `error_page`.
        if head.status >= 300
            && route_ext.fastcgi_ext.intercept_errors
            && let Some(ep) = Self::find_matching_error_page(snap, ctx, head.status)
        {
            ctx.error_page_handled = true;
            if ep.target.starts_with('@') || ep.target.starts_with('/') {
                if let Some(code) = ep.response_code {
                    ctx.error_page_status_override = Some(code);
                }
                return Ok(FastCgiOutcome::InternalRedirect(ep.target));
            }
            return self
                .emit_local_error(session, ctx, snap, head.status)
                .await
                .map(|_| FastCgiOutcome::Served);
        }

        let accel_no_buffering = head.x_accel_buffering
            == Some(nginora_fastcgi::AccelBuffering::No)
            || !route_ext.fastcgi_ext.buffering;
        if accel_no_buffering {
            ctx.unbuffered_stream = true;
        }

        let mut resp = ResponseHeader::build(head.status, Some(head.headers.len() + 6)).or_err(
            ErrorType::InternalError,
            "failed building FastCGI ResponseHeader",
        )?;
        // NGN-SEC-022: Reject malformed FastCGI response header names or values (`502 Bad Gateway`)
        // instead of silently dropping corrupted security/framing headers!
        for (k, v) in &head.headers {
            if k.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0'))
                || v.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0'))
            {
                return self
                    .emit_local_error(session, ctx, snap, 502)
                    .await
                    .map(|_| FastCgiOutcome::Served);
            }
            let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) else {
                return self
                    .emit_local_error(session, ctx, snap, 502)
                    .await
                    .map(|_| FastCgiOutcome::Served);
            };
            let _ = resp.append_header(hn, hv);
        }
        ctx.upstream_resp_headers = collect_response_headers(&resp);

        let resp_for_cache = resp.clone();
        let dyn_vars =
            self.resolve_dynamic_policy_vars(session, ctx, snap, &route_ext.response_policy);
        let cache_status_hdr = ctx.cache_status.as_header_str().unwrap_or("");
        let mut compressor = if accel_no_buffering {
            // Immediate flush mode (`X-Accel-Buffering: no` / `fastcgi_buffering off;`):
            // emit headers without negotiating compression buffer.
            let mut no_comp_policy = route_ext.response_policy.clone();
            no_comp_policy.compression.gzip = false;
            no_comp_policy.compression.brotli = false;
            no_comp_policy.compression.zstd = false;
            LocalResponseWriter::begin_streaming_with_ext(
                session,
                resp,
                None,
                is_head,
                &no_comp_policy,
                &route_ext.compression_ext,
                &|var| match var {
                    "upstream_cache_status" => Some(Cow::Borrowed(cache_status_hdr)),
                    _ => dyn_vars
                        .iter()
                        .find(|(k, _)| k == var)
                        .map(|(_, v)| Cow::Borrowed(v.as_str())),
                },
            )
            .await?
        } else {
            LocalResponseWriter::begin_streaming_with_ext(
                session,
                resp,
                None,
                is_head,
                &route_ext.response_policy,
                &route_ext.compression_ext,
                &|var| match var {
                    "upstream_cache_status" => Some(Cow::Borrowed(cache_status_hdr)),
                    _ => dyn_vars
                        .iter()
                        .find(|(k, _)| k == var)
                        .map(|(_, v)| Cow::Borrowed(v.as_str())),
                },
            )
            .await?
        };

        #[cfg(feature = "cache")]
        let mut cache_acc: Option<Vec<Bytes>> = fastcgi_cache_key.as_ref().and_then(|_| {
            (is_rfc9111_response_cacheable(&resp_for_cache)
                && resolve_cache_ttl(head.status, &route_ext.fastcgi_ext.cache_valid).is_some())
            .then(Vec::new)
        });
        #[cfg(feature = "cache")]
        let mut cache_acc_len = 0_usize;

        let mut total_sent = 0_usize;
        if !is_head {
            while let Some(chunk) = stream.next_body_chunk().await.map_err(|e| {
                Error::explain(ErrorType::HTTPStatus(e.to_http_status()), e.to_string())
            })? {
                #[cfg(feature = "cache")]
                if let Some(ref mut acc) = cache_acc {
                    if cache_acc_len.saturating_add(chunk.len()) <= 4 * 1024 * 1024 {
                        cache_acc_len = cache_acc_len.saturating_add(chunk.len());
                        acc.push(chunk.clone());
                    } else {
                        cache_acc = None;
                    }
                }
                total_sent +=
                    LocalResponseWriter::write_stream_chunk(session, &mut compressor, chunk, false)
                        .await?;
            }
            total_sent += LocalResponseWriter::write_stream_chunk(
                session,
                &mut compressor,
                Bytes::new(),
                true,
            )
            .await?;
        }

        #[cfg(feature = "cache")]
        if let (Some((zone, raw_key)), Some(chunks)) = (fastcgi_cache_key, cache_acc)
            && let Some(ttl) = resolve_cache_ttl(head.status, &route_ext.fastcgi_ext.cache_valid)
        {
            zone.store_buffered_with_req(
                &raw_key,
                &session.req_header().headers,
                &resp_for_cache,
                &chunks,
                ttl,
            )
            .await;
        }
        #[cfg(not(feature = "cache"))]
        let _ = resp_for_cache;

        ctx.local_status = Some(head.status);
        ctx.response_bytes_sent = total_sent as u64;
        Ok(FastCgiOutcome::Served)
    }

    /// Resolves a `mirror` target URI (either an internal `/mirror` or `@mirror` location or an
    /// external `http(s)://...` URL) and dispatches a sanitized shadow task (`NGN-SEC-055`).
    fn dispatch_mirror_tasks(
        &self,
        session: &Session,
        ctx: &mut NginoraCtx,
        snap: &RuntimeSnapshot,
        input: &MirrorDispatchInput<'_>,
    ) {
        let compiled_srv = input.compiled_srv;
        let mirror_cfg = input.mirror_cfg;
        let body_bytes = input.body_bytes;
        let req_headers_owned = input.req_headers_owned;
        let nominated = collect_connection_nominated_headers(&session.req_header().headers, true);

        for target_uri in &mirror_cfg.uris {
            let trimmed = target_uri.trim();
            let (resolved_url, is_external) =
                if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
                    (trimmed.to_owned(), true)
                } else {
                    let loc_id_opt = if trimmed.starts_with('@') {
                        compiled_srv
                            .location_router
                            .match_named(trimmed)
                            .map(|m| m.location_id)
                    } else {
                        let (p, _) = trimmed.split_once('?').unwrap_or((trimmed, ""));
                        normalize_path(p, snap.router.merge_slashes())
                            .ok()
                            .and_then(|np| {
                                compiled_srv
                                    .location_router
                                    .match_location(&np)
                                    .map(|m| m.location_id)
                            })
                    };
                    let Some(m_lid) = loc_id_opt else {
                        continue;
                    };
                    let Some(m_loc) = compiled_srv.location(m_lid) else {
                        continue;
                    };
                    let Some(ref m_pp) = m_loc.proxy_pass else {
                        continue;
                    };
                    let resolved_pp = {
                        let var_ctx = make_var_ctx!(self, session, ctx, req_headers_owned);
                        let mut var_eng =
                            VarEngine::new(snap.router.var_tables(), &var_ctx, &mut ctx.vars);
                        let req_target = if trimmed.starts_with('@') {
                            ctx.raw_request_uri.as_str()
                        } else {
                            trimmed
                        };
                        match ProxyPassRewriter::rewrite(m_pp, req_target, &mut var_eng, false) {
                            Ok(r) => r,
                            Err(_) => continue,
                        }
                    };
                    if resolved_pp.authority.starts_with("unix:") {
                        continue;
                    }
                    let peer_authority = if let Some(&uid) =
                        snap.upstream_ids_by_name.get(&resolved_pp.authority)
                        && let Some(pool) = snap.upstream(uid)
                    {
                        let hash_key_owned = self.evaluate_hash_key_for_upstream(
                            session,
                            ctx,
                            snap,
                            uid,
                            Some(req_headers_owned),
                        );
                        if let Some(cg) = pool.select_peer(&PeerSelectInput {
                            client_ip: ctx.client_ip,
                            hash_key: hash_key_owned.as_deref().map(str::as_bytes),
                            attempted_addrs: &[],
                        }) {
                            cg.peer().addr_str.clone()
                        } else {
                            resolved_pp.authority.clone()
                        }
                    } else {
                        resolved_pp.authority.clone()
                    };
                    let url = format!(
                        "{}://{}{}",
                        resolved_pp.scheme.as_str(),
                        peer_authority,
                        String::from_utf8_lossy(&resolved_pp.upstream_uri)
                    );
                    (url, resolved_pp.is_dynamic_host)
                };

            let mut sanitized_hdrs: Vec<(HeaderName, HeaderValue)> = Vec::new();
            for (k, v) in &session.req_header().headers {
                if is_standard_hop_by_hop(k) || nominated.contains(k) {
                    continue;
                }
                if is_external
                    && matches!(
                        k.as_str(),
                        "authorization" | "cookie" | "proxy-authorization" | "host"
                    )
                {
                    continue;
                }
                sanitized_hdrs.push((k.clone(), v.clone()));
            }

            let task = MirrorTask {
                target_uri: resolved_url,
                method: session.req_header().method.clone(),
                headers: sanitized_hdrs,
                body: if mirror_cfg.mirror_request_body {
                    body_bytes.cloned()
                } else {
                    None
                },
                client: Some(snap.subrequest_http_client.clone()),
                dns_resolver: Some(Arc::clone(&snap.dns_resolver)),
                deny_cidrs: Arc::clone(&snap.upstream_deny_cidrs),
                enforce_ssrf: is_external,
            };
            if self.mirror_tx.try_send(task).is_err() {
                self.telemetry.metrics.record_mirror_dropped(target_uri);
            }
        }
    }
}

#[async_trait]
impl ProxyHttp for NginoraProxy {
    type CTX = NginoraCtx;

    fn new_ctx(&self) -> Self::CTX {
        self.active_requests.fetch_add(1, Ordering::Relaxed);
        self.listener_metrics.inc_active(&self.telemetry.metrics);

        NginoraCtx {
            started_at: Instant::now(),
            request_id: None,
            snapshot: None,
            peer_ip: None,
            peer_ip_str: StackAscii::new(),
            peer_port: None,
            peer_port_str: StackAscii::new(),
            client_ip: None,
            client_ip_str: StackAscii::new(),
            proxy_protocol_addr_str: StackAscii::new(),
            proxy_protocol_port_str: StackAscii::new(),
            server_listener_key: StackAscii::new(),
            server_port: 0,
            server_port_str: StackAscii::new(),
            server_addr_str: StackAscii::new(),
            asn_meta: None,
            geoip_asn_str: StackAscii::new(),
            geoip_country_code: StackAscii::new(),
            geoip_country_name: String::new(),
            geoip_org: String::new(),
            remote_user: None,
            jwt_claims: Vec::new(),
            early_reject: None,
            early_http_reject_status: None,
            flood_guard: None,
            conn_guards: Vec::new(),
            active_upstream_conn: None,
            matched_server: None,
            matched_location: None,
            matched_server_name: String::new(),
            normalized_host: String::new(),
            raw_request_uri: String::new(),
            normalized_uri: String::new(),
            query_args: String::new(),
            resolved_proxy_pass: None,
            rewritten_uri: None,
            upstream_id: None,
            upstream_name: None,
            upstream_tries: 0,
            upstream_addrs: SmallVec::new(),
            upstream_statuses: SmallVec::new(),
            upstream_start: None,
            upstream_elapsed: None,
            upstream_connect_elapsed: None,
            upstream_header_elapsed: None,
            upstream_status_str: StackAscii::new(),
            upstream_response_time_str: StackAscii::new(),
            upstream_connect_time_str: StackAscii::new(),
            upstream_header_time_str: StackAscii::new(),
            upstream_resp_headers: Vec::new(),
            sent_resp_headers: Vec::new(),
            request_time_str: StackAscii::new(),
            time_iso8601_str: StackAscii::new(),
            time_local_str: StackAscii::new(),
            vars: LazyVarBag::new(),
            waf_action: WafAction::Allow,
            waf_score: 0,
            waf_score_str: StackAscii::from_display(0_u32),
            waf_body_truncated: false,
            body_gate: BodyGateDecision::SkipZeroCopy,
            content_encoding_lower: None,
            body_bytes_received: 0,
            body_waf_buffer: BytesMut::new(),
            pending_upstream_body: BytesMut::new(),
            fastcgi_preread_body: None,
            body_waf_inspected: false,
            cache_status: CacheStatus::Disabled,
            cache_raw_key: None,
            request_no_cache: false,
            trace_span: None,
            traceparent_out: None,
            tracestate_out: None,
            tls_meta: None,
            tls_fingerprint: None,
            local_status: None,
            response_bytes_sent: 0,
            stream_compressor: None,
            unbuffered_stream: false,
            valid_h1_upgrade_requested: false,
            extra_add_headers: Vec::new(),
            extra_proxy_set_headers: Vec::new(),
            extra_error_headers: Vec::new(),
            waf_mode_override: None,
            error_page_handled: false,
            error_page_status_override: None,
            intercepted_error_active: false,
            intercepted_error_body: None,
            response_sub_filter: None,
            outbound_waf_buffer: None,
            pending_outbound_body: BytesMut::new(),
            outbound_waf_stream_bytes: 0,
            outbound_waf_score: 0,
            outbound_waf_headers_checked: false,
            outbound_waf_matched_rules: SmallVec::new(),
            outbound_waf_checked: false,
            worker_conn_permit: None,
            worker_conn_rejected: false,
            outbound_pp_src: None,
            outbound_pp_dst: None,
            conn_counted: true,
            invalid_referer: "",
            response_rate_start: None,
            htaccess_response_headers: Vec::new(),
            htaccess_error_documents: Vec::new(),
            ssi_response_buffer: None,
        }
    }

    async fn early_request_filter(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> PingoraResult<()> {
        // 1. NGN-SEC-067: Pin immutable `Arc<RuntimeSnapshot>` on LINE 1 before any `?` early return
        // so `fail_to_proxy` (`LocalResponseWriter`) and `logging` ALWAYS have the active epoch!
        let snap = self.snapshot.load_full();
        ctx.snapshot = Some(Arc::clone(&snap));

        snap.stub_status_counters
            .accepts
            .fetch_add(1, Ordering::Relaxed);
        snap.stub_status_counters
            .requests
            .fetch_add(1, Ordering::Relaxed);
        snap.stub_status_counters
            .active_connections
            .fetch_add(1, Ordering::Relaxed);
        snap.stub_status_counters
            .reading
            .fetch_add(1, Ordering::Relaxed);

        // Enforce `events { worker_connections }` non-blocking concurrency cap (`503` on exhaustion).
        if let Some(ref sem) = snap.worker_conn_semaphore {
            match Arc::clone(sem).try_acquire_owned() {
                Ok(permit) => {
                    ctx.worker_conn_permit = Some(permit);
                }
                Err(_) => {
                    ctx.worker_conn_rejected = true;
                    ctx.early_http_reject_status = Some(503);
                    return Ok(());
                }
            }
        }

        if !snap.client_header_timeout.is_zero() {
            session
                .as_downstream_mut()
                .set_read_timeout(Some(snap.client_header_timeout));
        }
        session
            .as_downstream_mut()
            .set_write_timeout(non_zero_timeout(snap.send_timeout));

        // 2. Only initialize W3C trace span eagerly when OTel tracing is enabled or the caller
        //    supplied an incoming `traceparent` header; otherwise `upstream_request_filter`
        //    emits a zero-span-allocation fast-path `traceparent` if proxying upstream.
        let incoming_tp = session
            .req_header()
            .headers
            .get(TRACEPARENT_HEADER)
            .and_then(|v| v.to_str().ok());
        if self.telemetry.tracer.is_enabled() || incoming_tp.is_some() {
            let incoming_ts = session
                .req_header()
                .headers
                .get(TRACESTATE_HEADER)
                .and_then(|v| v.to_str().ok());
            let span =
                self.telemetry
                    .tracer
                    .start_ingress_span("http.ingress", incoming_tp, incoming_ts);
            let (tp_out, ts_out) = span.outbound_headers();
            ctx.traceparent_out = Some(tp_out);
            ctx.tracestate_out = ts_out;
            ctx.trace_span = Some(span);
        }

        // 3. Extract peer IP, bound server endpoint (for consolidated multi-listener services),
        // optional PROXY protocol metadata (strictly gated on `self.proxy_protocol`), and TLS
        // handshake metadata (`TlsConnectionMeta`).
        if let Some(PingoraSocketAddr::Inet(inet)) = session.server_addr() {
            ctx.server_addr_str = StackAscii::from_display(inet.ip());
            ctx.outbound_pp_dst = Some(*inet);
            if self.multi_listener {
                ctx.server_listener_key = StackAscii::from_display(inet);
                ctx.server_port = inet.port();
                ctx.server_port_str = StackAscii::from_display(inet.port());
            }
        }
        let (mut peer_ip, mut peer_port, mut is_unix) = extract_peer_address(session);
        let h3_meta_opt =
            crate::http3::verify_and_strip_h3_loopback_headers(session.req_header_mut(), peer_ip);
        if let Some(ref h3_meta) = h3_meta_opt {
            peer_ip = h3_meta.peer_addr.ip();
            peer_port = Some(h3_meta.peer_addr.port());
            is_unix = false;
            if h3_meta.server_port > 0 {
                ctx.server_port = h3_meta.server_port;
                ctx.server_port_str = StackAscii::from_display(h3_meta.server_port);
            }
        }
        ctx.peer_ip = Some(peer_ip);
        ctx.peer_ip_str = StackAscii::from_display(peer_ip);
        ctx.peer_port = peer_port;
        if let Some(p) = peer_port {
            ctx.peer_port_str = StackAscii::from_display(p);
            if !is_unix {
                ctx.outbound_pp_src = Some(InetSocketAddr::new(peer_ip, p));
            }
        }
        ctx.tls_meta = if let Some(h3_meta) = h3_meta_opt {
            Some(TlsConnectionMeta {
                sni_host: h3_meta.sni,
                alpn_protocol: Some("h3".to_owned()),
                protocol_version: "TLSv1.3".to_owned(),
                cipher: "TLS_AES_128_GCM_SHA256".to_owned(),
                handshake_verify_client_policy: h3_meta.verify_client_policy,
                handshake_ca_fingerprint: h3_meta.handshake_ca_fingerprint,
                session_reused: false,
                client_verify: h3_meta.client_verify,
                client_s_dn: h3_meta.client_s_dn,
                client_i_dn: h3_meta.client_i_dn,
                client_serial: h3_meta.client_serial,
                client_fingerprint: h3_meta.client_fingerprint,
            })
        } else if self.is_tls {
            extract_tls_meta(session.digest())
        } else {
            None
        };
        ctx.tls_fingerprint = if self.is_tls {
            crate::tls::extract_tls_fingerprint(session.digest())
        } else {
            None
        };

        let proxy_protocol_ip = if self.proxy_protocol {
            if let Some(pp_meta) = extract_proxy_protocol_meta(session.digest()) {
                ctx.proxy_protocol_addr_str = StackAscii::from_display(pp_meta.client_addr.ip());
                ctx.proxy_protocol_port_str = StackAscii::from_display(pp_meta.client_addr.port());
                Some(pp_meta.client_addr.ip())
            } else {
                None
            }
        } else {
            None
        };

        // NGN-SEC-008: RFC 8737 §4 — connections negotiating `acme-tls/1` MUST NEVER process HTTP traffic!
        if ctx
            .tls_meta
            .as_ref()
            .and_then(|m| m.alpn_protocol.as_deref())
            == Some("acme-tls/1")
            || (self.is_tls && crate::tls::extract_pre_tls_acme_alpn(session.digest()))
        {
            ctx.early_http_reject_status = Some(421);
            return Ok(());
        }

        // 4. Validate framing & duplicate/smuggled Content-Length headers (`docs/SECURITY.md` §2).
        validate_strict_content_length(session.req_header())?;

        // 5. NGN-SEC-019: Enforce bounded URI length (`<= 8 KiB` -> `414`) and header count/bytes (`431`).
        ctx.raw_request_uri = extract_raw_request_uri(session.req_header());
        if ctx.raw_request_uri.len() > MAX_REQUEST_URI_BYTES {
            ctx.early_http_reject_status = Some(414);
            return Ok(());
        }
        let default_max_hdr_bytes =
            usize::try_from(snap.config.http.large_client_header_buffers.total_bytes())
                .unwrap_or(32 * 1024)
                .max(1024);
        if session.req_header().headers.len() > MAX_REQUEST_HEADER_COUNT
            || total_request_header_bytes(session.req_header()) > default_max_hdr_bytes * 4
        {
            ctx.early_http_reject_status = Some(431);
            return Ok(());
        }

        // 6. Run Stage-1 global WAF fast path (`NGN-SEC-020`: `evaluate_stage1_multi` across ALL
        // occurrences of `real_ip.header_source()`, halting on any malformed/non-UTF8 token).
        let stage1 = {
            let mut real_ip_hdrs: SmallVec<[&str; 4]> = SmallVec::new();
            if let Some(hdr_name) = snap.waf.real_ip().header_source() {
                for hv in session.req_header().headers.get_all(hdr_name) {
                    real_ip_hdrs.push(hv.to_str().unwrap_or("\x7f"));
                }
            }
            snap.waf
                .evaluate_stage1_multi(peer_ip, is_unix, proxy_protocol_ip, &real_ip_hdrs)
        };
        ctx.client_ip = Some(stage1.client_ip);
        if stage1.client_ip == peer_ip {
            ctx.client_ip_str.copy_from(&ctx.peer_ip_str);
        } else {
            ctx.client_ip_str = StackAscii::from_display(stage1.client_ip);
        }
        if let Some(meta) = stage1.asn_meta {
            if meta.asn > 0 {
                ctx.geoip_asn_str = StackAscii::from_display(meta.asn);
            }
            if let Some(cc) = meta.country_str() {
                ctx.geoip_country_code = StackAscii::from_display(cc);
            }
        }
        if let Some(mmdb_meta) = snap.waf.asn_acl().lookup_full(stage1.client_ip) {
            if let Some(ref cc) = mmdb_meta.country_iso {
                ctx.geoip_country_code = StackAscii::from_display(cc);
            }
            if let Some(cn) = mmdb_meta.country_name {
                ctx.geoip_country_name = cn;
            }
            if let Some(asn) = mmdb_meta.asn
                && ctx.geoip_asn_str.as_str().is_empty()
            {
                ctx.geoip_asn_str = StackAscii::from_display(asn);
            }
            if let Some(org) = mmdb_meta.as_org {
                ctx.geoip_org = org;
            }
        }
        ctx.asn_meta = stage1.asn_meta;
        ctx.flood_guard = stage1.flood_guard;

        if let Some(Stage1Reject::VolumetricFlood {
            drop_immediately: true,
            ..
        }) = stage1.early_reject
        {
            return Err(Error::explain(
                ErrorType::HTTPStatus(429),
                "volumetric flood protection immediate drop",
            ));
        }
        ctx.early_reject = stage1.early_reject;

        // 7. Fast pre-check for WAF body inspection gate (`NGN-SEC-009`, `NGN-SEC-023`).
        let method_str = session.req_header().method.as_str();
        let cl = parse_content_length_u64(session.req_header());
        let has_te_or_h2 = has_transfer_encoding_or_h2_body(session);

        if !(matches!(method_str, "GET" | "HEAD" | "TRACE") && cl.is_none() && !has_te_or_h2) {
            let raw_host = extract_raw_host(session.req_header());
            let srv_idx = self
                .resolve_vhost_router(&snap, ctx)
                .map(|vr| vr.match_host_fast(raw_host).server_id.0 as usize)
                .unwrap_or(0);
            let srv_id = ServerId(u32::try_from(srv_idx).unwrap_or(0));
            let eff_merge_slashes = snap
                .server_ext(srv_id)
                .map_or_else(|| snap.router.merge_slashes(), |s| s.merge_slashes);
            let loc_idx = normalize_request_uri(&ctx.raw_request_uri, eff_merge_slashes)
                .ok()
                .and_then(|norm| {
                    snap.router
                        .server(srv_id)
                        .and_then(|s| s.location_router.match_location_fast(&norm.uri))
                        .map(|lm| lm.location_id.0 as usize)
                });
            let waf_policy = snap.waf.policy_for(srv_idx, loc_idx);
            let ct = session
                .req_header()
                .headers
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok());
            let ce = session
                .req_header()
                .headers
                .get(header::CONTENT_ENCODING)
                .and_then(|v| v.to_str().ok());

            let gate =
                snap.waf
                    .check_body_gate_with_te(waf_policy, method_str, ct, ce, cl, has_te_or_h2);
            if matches!(
                gate,
                BodyGateDecision::InspectPlaintext { .. }
                    | BodyGateDecision::InspectCompressed { .. }
            ) {
                session.as_downstream_mut().enable_retry_buffering();
            }
            ctx.body_gate = gate;
        }

        Ok(())
    }

    async fn request_filter(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> PingoraResult<bool> {
        let Some(snap) = ctx.snapshot.clone() else {
            return Err(Error::explain(
                ErrorType::InternalError,
                "missing pinned RuntimeSnapshot in NginoraCtx",
            ));
        };

        if ctx.raw_request_uri.is_empty() {
            ctx.raw_request_uri = extract_raw_request_uri(session.req_header());
        }

        // ====================================================================
        // Sub-phase 2a: Pre-Routing Intercepts (`acme-tls/1` 421, ACME HTTP-01,
        //               Early Stage-1/Protocol Rejections, Host Validation, PoW Verify)
        // ====================================================================

        // 2a.0 Early protocol/ALPN rejection (`421` `acme-tls/1`, `414`, `431`)
        if let Some(early_code) = ctx.early_http_reject_status {
            if early_code == 421 {
                session.as_downstream_mut().set_keepalive(None);
            }
            return self.emit_local_error(session, ctx, &snap, early_code).await;
        }

        // 2a.1 ACME HTTP-01 (`/.well-known/acme-challenge/<token>`) BEFORE redirects & WAF
        if ctx
            .raw_request_uri
            .starts_with(nginora_acme::ACME_HTTP01_PREFIX)
            && let Some(key_auth) = self.acme_http01.resolve_request_path(&ctx.raw_request_uri)
        {
            let sent = LocalResponseWriter::write_buffered(
                session,
                200,
                Some("application/octet-stream"),
                &[(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
                Bytes::copy_from_slice(key_auth.as_bytes()),
                &snap.global_response_policy,
                &|_| None,
            )
            .await?;
            ctx.local_status = Some(200);
            ctx.response_bytes_sent = sent as u64;
            return Ok(true);
        }

        // 2a.2 NGN-SEC-067: Evaluate Stage-1 rejections (`403` IP ban/ACL/ASN or `429` flood)
        // BEFORE `POST /.nginora/challenge/verify` so banned IPs cannot DoS PoW verification!
        if let Some(ref reject) = ctx.early_reject {
            let code = reject.http_status();
            ctx.waf_action = if code == 429 {
                WafAction::RateLimit
            } else {
                WafAction::Block
            };
            self.telemetry.metrics.record_waf_event(
                if code == 429 { "rate_limit" } else { "block" },
                "stage1",
                "ip_acl",
            );
            return self.emit_local_error(session, ctx, &snap, code).await;
        }

        // 2a.3 Validate `Host` header syntax (`NGN-SEC-011` / RFC 9110: reject `@`, `/`, `?`, `#`, `\`, CTLs)
        {
            let raw_host = extract_raw_host(session.req_header());
            match validate_and_normalize_host(raw_host) {
                Ok(norm_host) => {
                    ctx.normalized_host = norm_host;
                }
                Err(_) => {
                    return self.emit_local_error(session, ctx, &snap, 400).await;
                }
            }
        }

        // 2a.4 Stateless JS/PoW Challenge Verification (`POST /.nginora/challenge/verify`, `NGN-SEC-027`)
        let path_only = ctx
            .raw_request_uri
            .split_once('?')
            .map_or(ctx.raw_request_uri.as_str(), |(p, _)| p);
        if path_only == CHALLENGE_VERIFY_PATH && session.req_header().method == http::Method::POST {
            let mut form_buf = BytesMut::new();
            while let Some(chunk) = session.as_downstream_mut().read_request_body().await? {
                if form_buf.len().saturating_add(chunk.len()) > 8192 {
                    return self.emit_local_error(session, ctx, &snap, 413).await;
                }
                form_buf.extend_from_slice(&chunk);
            }
            let raw_host = extract_raw_host(session.req_header());
            let srv_idx = self
                .resolve_vhost_router(&snap, ctx)
                .map(|vr| vr.match_host_fast(raw_host).server_id.0 as usize)
                .unwrap_or(0);
            let loc_idx = nginora_waf::parse_verify_form_body(&form_buf).and_then(|parsed| {
                let rt_path = parsed
                    .return_to
                    .split_once('?')
                    .map_or(parsed.return_to.as_str(), |(p, _)| p);
                snap.router
                    .server(ServerId(u32::try_from(srv_idx).unwrap_or(0)))
                    .and_then(|s| s.location_router.match_location_fast(rt_path))
                    .map(|lm| lm.location_id.0 as usize)
            });
            let waf_pol = snap.waf.policy_for(srv_idx, loc_idx);
            let ua = session
                .req_header()
                .headers
                .get(header::USER_AGENT)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let client_ip = ctx.client_ip.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
            let is_https = self.is_tls || ctx.tls_meta.is_some();

            match snap.waf.verify_challenge_callback_for_host(
                waf_pol,
                client_ip,
                (!ctx.normalized_host.is_empty()).then_some(ctx.normalized_host.as_str()),
                ua.as_deref(),
                &form_buf,
                is_https,
            ) {
                VerifyChallengeOutcome::Verified {
                    status,
                    redirect_location,
                    set_cookie_header,
                    ..
                } => {
                    let mut extra = Vec::with_capacity(3);
                    if let Ok(hv) = HeaderValue::from_str(&redirect_location) {
                        extra.push((header::LOCATION, hv));
                    }
                    if let Ok(hv) = HeaderValue::from_str(&set_cookie_header) {
                        extra.push((header::SET_COOKIE, hv));
                    }
                    extra.push((header::CACHE_CONTROL, HeaderValue::from_static("no-store")));
                    let sent = LocalResponseWriter::write_buffered(
                        session,
                        status,
                        Some("text/plain"),
                        &extra,
                        Bytes::new(),
                        &snap.global_response_policy,
                        &|_| None,
                    )
                    .await?;
                    ctx.local_status = Some(status);
                    ctx.response_bytes_sent = sent as u64;
                    return Ok(true);
                }
                VerifyChallengeOutcome::InvalidReturnTo => {
                    return self.emit_local_error(session, ctx, &snap, 400).await;
                }
                VerifyChallengeOutcome::InvalidOrExpiredToken
                | VerifyChallengeOutcome::InsufficientWork
                | VerifyChallengeOutcome::ReplayDetected => {
                    ctx.waf_action = WafAction::Block;
                    return self.emit_local_error(session, ctx, &snap, 403).await;
                }
            }
        }

        // ====================================================================
        // Sub-phase 2b: Path Normalization, 5-Tier VHost Routing, Header Limits,
        //               Underscore Stripping & All-TLS `421` Coalescing Guard
        // ====================================================================

        let normalized =
            match normalize_request_uri(&ctx.raw_request_uri, snap.router.merge_slashes()) {
                Ok(n) => n,
                Err(_) => {
                    return self.emit_local_error(session, ctx, &snap, 400).await;
                }
            };
        ctx.normalized_uri = normalized.uri;
        ctx.query_args = normalized.args;

        let Some(vhost_router) = self.resolve_vhost_router(&snap, ctx) else {
            return self.emit_local_error(session, ctx, &snap, 404).await;
        };

        let matched_server_id = {
            let raw_host = extract_raw_host(session.req_header());
            let fast_host = vhost_router.match_host_fast(raw_host);
            if fast_host.capturing_regex_index.is_some() {
                let host_match = vhost_router.match_host(raw_host);
                ctx.matched_server = Some(host_match.server_id);
                ctx.matched_server_name = host_match.matched_pattern.to_string();
                if !host_match.captures.is_empty() {
                    ctx.vars.set_captures(host_match.captures);
                }
                for (k, v) in host_match.named_captures {
                    ctx.vars.set_named_capture(&k, v);
                }
                host_match.server_id
            } else {
                ctx.matched_server = Some(fast_host.server_id);
                ctx.matched_server_name = fast_host.matched_pattern.to_owned();
                fast_host.server_id
            }
        };

        let (Some(compiled_srv), Some(srv_ext)) = (
            snap.router.server(matched_server_id),
            snap.server_ext(matched_server_id),
        ) else {
            return self.emit_local_error(session, ctx, &snap, 500).await;
        };

        // Honor server-level `merge_slashes` override if different from `http.merge_slashes`.
        if srv_ext.merge_slashes != snap.router.merge_slashes() {
            match normalize_request_uri(&ctx.raw_request_uri, srv_ext.merge_slashes) {
                Ok(re_norm) => {
                    ctx.normalized_uri = re_norm.uri;
                    ctx.query_args = re_norm.args;
                    ctx.vars.set_uri(ctx.normalized_uri.clone());
                    ctx.vars.set_args(ctx.query_args.clone());
                    ctx.vars.invalidate_memo();
                }
                Err(_) => {
                    return self.emit_local_error(session, ctx, &snap, 400).await;
                }
            }
        }

        session
            .as_downstream_mut()
            .set_read_timeout(non_zero_timeout(srv_ext.client_body_timeout));
        session
            .as_downstream_mut()
            .set_write_timeout(non_zero_timeout(srv_ext.send_timeout));

        // NGN-SEC-019: Enforce per-server `large_client_header_buffers` ceiling (`431`)!
        if total_request_header_bytes(session.req_header()) > srv_ext.max_header_bytes {
            return self.emit_local_error(session, ctx, &snap, 431).await;
        }

        // NGN-SEC-047: Strip request headers containing underscores when `underscores_in_headers off;`
        // BEFORE variable resolution (`$http_*`), Stage-2 WAF, FastCGI (`HTTP_*`), and upstream!
        if !srv_ext.underscores_in_headers {
            strip_underscore_request_headers(session.req_header_mut());
        }

        // NGN-AUDIT-046: Strip client `Connection`-nominated hop-by-hop headers (and remove custom
        // nominations from `Connection`) BEFORE Wasm/auth/proxy header injection so clients cannot
        // delete internal/proxy-injected headers via `Connection: X-Custom`.
        strip_client_connection_nominated_headers(session.req_header_mut());

        // NGN-SEC-036 & NGN-SEC-002: Enforce TLS `verify_client_policy`, `ssl_protocols`, & CA fingerprint
        // isolation across HTTP/1.1, HTTP/2, and HTTP/3 (`421 Misdirected Request`)!
        if let Some(ref tls_meta) = ctx.tls_meta {
            let policy_mismatch = !tls_meta
                .handshake_verify_client_policy
                .eq_ignore_ascii_case(&srv_ext.verify_client_policy);
            let ca_mismatch = srv_ext.client_ca_fingerprint.is_some()
                && tls_meta.handshake_ca_fingerprint != srv_ext.client_ca_fingerprint;
            let unverified_required = srv_ext.verify_client_policy.eq_ignore_ascii_case("on")
                && tls_meta.client_verify != "SUCCESS";
            let failed_optional = srv_ext
                .verify_client_policy
                .eq_ignore_ascii_case("optional")
                && tls_meta.client_verify.starts_with("FAILED:");
            let proto_disallowed = tls_meta.protocol_version.starts_with("DISALLOWED:")
                || (tls_meta.protocol_version == "TLSv1.2" && !srv_ext.allow_tls12)
                || (tls_meta.protocol_version == "TLSv1.3" && !srv_ext.allow_tls13);

            if policy_mismatch
                || ca_mismatch
                || unverified_required
                || failed_optional
                || proto_disallowed
            {
                return self.emit_local_error(session, ctx, &snap, 421).await;
            }
        }

        let mut req_headers_cache: Option<Vec<(String, String)>> = None;
        let mut uri_rewritten_by_break = false;
        let mut uri_rewritten_by_last = false;
        let mut named_target: Option<String> = None;
        let mut internal_redirects = 0_u8;

        if let Some(ref vr) = srv_ext.valid_referers {
            let ref_hdr = session
                .req_header()
                .headers
                .get(header::REFERER)
                .and_then(|v| v.to_str().ok());
            ctx.invalid_referer = if vr.is_valid(ref_hdr) { "" } else { "1" };
            ctx.vars.invalidate_memo();
        }

        // Server-level `set` / `if` / `rewrite` / `return`
        if !compiled_srv.rewrite_phase.is_empty() {
            if let Some(ret) = compiled_srv.rewrite_phase.simple_static_return() {
                return self.emit_return_action(session, ctx, &snap, ret).await;
            }
            let srv_hdrs: &[(String, String)] = if compiled_srv.rewrite_phase.needs_req_headers() {
                req_headers_cache
                    .get_or_insert_with(|| collect_request_headers(session.req_header()))
                    .as_slice()
            } else {
                &[]
            };
            let pre_uri = ctx.normalized_uri.clone();
            let pre_args = ctx.query_args.clone();
            let (new_uri, new_args, srv_phase) = {
                let var_ctx = make_var_ctx!(self, session, ctx, srv_hdrs);
                let mut var_eng = VarEngine::new(snap.router.var_tables(), &var_ctx, &mut ctx.vars);
                let srv_phase = compiled_srv.rewrite_phase.execute(&mut var_eng);
                (
                    var_eng.current_uri().to_owned(),
                    var_eng.current_args().to_owned(),
                    srv_phase,
                )
            };
            if srv_phase.invalid_uri.is_some() {
                return self.emit_local_error(session, ctx, &snap, 400).await;
            }
            if new_uri != pre_uri || new_args != pre_args || srv_phase.restart_location_match {
                uri_rewritten_by_last = true;
            }
            ctx.normalized_uri = new_uri;
            ctx.query_args = new_args;
            ctx.extra_add_headers.extend(srv_phase.extra_add_headers);
            ctx.extra_proxy_set_headers
                .extend(srv_phase.extra_proxy_set_headers);
            if let Some(m) = srv_phase.waf_mode_override {
                ctx.waf_mode_override = Some(m);
            }
            if let Some(ret) = srv_phase.return_action {
                return self.emit_return_action(session, ctx, &snap, ret).await;
            }
            uri_rewritten_by_break = srv_phase.uri_rewritten_by_break;
        }

        let mut declared_cl = parse_content_length_u64(session.req_header());
        let mut has_te_or_h2 = has_transfer_encoding_or_h2_body(session);
        let mut buffered_inspect_body: Option<Bytes> = session.as_downstream().get_retry_buffer();
        let mut body_read_attempted = buffered_inspect_body.is_some();
        let srv_extra_add_len = ctx.extra_add_headers.len();
        let srv_extra_proxy_len = ctx.extra_proxy_set_headers.len();
        let srv_waf_mode_override = ctx.waf_mode_override;
        let srv_invalid_referer = ctx.invalid_referer;

        // ====================================================================
        // Unified Sub-phases 2b–2d Location Pipeline with 10-Hop Redirect Guard
        // (`NGN-SEC-034`, `NGN-SEC-023`, `NGN-SEC-024`, `NGN-AUDIT-012`)
        // ====================================================================
        loop {
            ctx.conn_guards.clear();
            ctx.waf_mode_override = srv_waf_mode_override;
            ctx.extra_add_headers.truncate(srv_extra_add_len);
            ctx.extra_proxy_set_headers.truncate(srv_extra_proxy_len);
            ctx.invalid_referer = srv_invalid_referer;
            ctx.htaccess_response_headers.clear();
            ctx.htaccess_error_documents.clear();
            ctx.body_waf_inspected = false;
            ctx.waf_body_truncated = false;
            ctx.body_gate = BodyGateDecision::SkipZeroCopy;

            let loc_id = if let Some(ref named_key) = named_target.take() {
                let Some(named_match) = compiled_srv.location_router.match_named(named_key) else {
                    return self.emit_local_error(session, ctx, &snap, 404).await;
                };
                named_match.location_id
            } else {
                let Some(fast_loc) = compiled_srv
                    .location_router
                    .match_location_fast(&ctx.normalized_uri)
                else {
                    // Server-level fallback (`stub_status`, `auth_*`, `wasm_filter`, `root`/`try_files`)
                    // when no `location {}` matches (`NGN-AUDIT-008`).
                    if srv_ext.client_max_body_size > 0
                        && let Some(cl) = declared_cl
                        && cl > srv_ext.client_max_body_size
                    {
                        return self.emit_local_error(session, ctx, &snap, 413).await;
                    }

                    let srv_waf_pol = snap.waf.policy_for(matched_server_id.0 as usize, None);
                    let srv_has_auth = srv_ext.auth_basic.is_some()
                        || srv_ext.auth_jwt.is_some()
                        || srv_ext.auth_apikey.is_some()
                        || srv_ext.auth_hmac.is_some();
                    let srv_plugins = AuthPlugins {
                        basic: srv_ext.auth_basic.as_deref(),
                        jwt: srv_ext.auth_jwt.as_ref().map(|(a, b)| (a.as_ref(), *b)),
                        apikey: srv_ext.auth_apikey.as_deref(),
                        hmac: srv_ext.auth_hmac.as_ref().map(|h| h.authenticator.as_ref()),
                    };

                    let mut body_state = RequestBodyState {
                        req_headers_cache: &mut req_headers_cache,
                        buffered_inspect_body: &mut buffered_inspect_body,
                        body_read_attempted: &mut body_read_attempted,
                        declared_cl,
                        has_te_or_h2,
                    };
                    if let Some(handled) = self
                        .run_scoped_stage2_waf(
                            session,
                            ctx,
                            &snap,
                            &ScopedStage2Config {
                                server_id: matched_server_id,
                                srv_metrics_label: &srv_ext.metrics_label,
                                waf_loc_idx: None,
                                pattern: "/",
                                waf_policy: srv_waf_pol,
                                limit_reqs: &srv_ext.limit_reqs,
                                geo_acls: [srv_ext.waf_geo_acl.as_deref(), None],
                                paranoia_crs: [srv_ext.waf_paranoia_crs.as_deref(), None],
                                satisfy: srv_ext.satisfy,
                                has_auth: srv_has_auth,
                                has_hmac: srv_ext.auth_hmac.is_some(),
                                response_policy: &srv_ext.response_policy,
                                client_max_body_size: srv_ext.client_max_body_size,
                                is_fastcgi_route: false,
                                skip_body_preread: false,
                            },
                            &mut body_state,
                        )
                        .await?
                    {
                        return Ok(handled);
                    }

                    if let Some(auth_err_status) = self
                        .enforce_satisfy_and_auth(
                            session,
                            ctx,
                            &snap,
                            &SatisfyAuthTarget {
                                server_id: matched_server_id,
                                satisfy: srv_ext.satisfy,
                                waf_policy: srv_waf_pol,
                                plugins: &srv_plugins,
                                auth_request: None,
                                client_max_body_size: srv_ext.client_max_body_size,
                                is_fastcgi_route: false,
                            },
                            &mut body_state,
                        )
                        .await?
                    {
                        return self
                            .emit_local_error(session, ctx, &snap, auth_err_status)
                            .await;
                    }

                    if !srv_ext.wasm_filters.is_empty()
                        && let Some(handled) = self
                            .run_wasm_request_filters(
                                session,
                                ctx,
                                &snap,
                                &srv_ext.wasm_filters,
                                &srv_ext.response_policy,
                                &srv_ext.compression_ext,
                            )
                            .await?
                    {
                        return Ok(handled);
                    }
                    if srv_ext.stub_status {
                        let dyn_vars = self.resolve_dynamic_policy_vars(
                            session,
                            ctx,
                            &snap,
                            &srv_ext.response_policy,
                        );
                        let (st, sent) = LocalResponseWriter::write_stub_status(
                            session,
                            &snap.stub_status_counters,
                            &srv_ext.response_policy,
                            &|var| {
                                dyn_vars
                                    .iter()
                                    .find(|(k, _)| k == var)
                                    .map(|(_, v)| Cow::Borrowed(v.as_str()))
                            },
                        )
                        .await?;
                        ctx.local_status = Some(st);
                        ctx.response_bytes_sent = sent as u64;
                        return Ok(true);
                    }
                    let mut eff_srv_static = srv_ext.static_files.clone();
                    if srv_ext.htaccess.enabled {
                        if crate::htaccess::is_hidden_ht_path(&ctx.normalized_uri) {
                            return self.emit_local_error(session, ctx, &snap, 403).await;
                        }
                        if let Some(doc_root_str) = eff_srv_static
                            .alias
                            .as_deref()
                            .or(eff_srv_static.root.as_deref())
                        {
                            let srv_client_ip =
                                ctx.client_ip.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
                            let pre_ht_uri = ctx.normalized_uri.clone();
                            let eff_ht = snap
                                .htaccess_cache
                                .resolve_for_uri(
                                    Path::new(doc_root_str),
                                    &ctx.normalized_uri,
                                    &srv_ext.htaccess,
                                )
                                .await;
                            let auth_hdr = session
                                .req_header()
                                .headers
                                .get(header::AUTHORIZATION)
                                .and_then(|v| v.to_str().ok());
                            let ua_hdr = session
                                .req_header()
                                .headers
                                .get(header::USER_AGENT)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("");
                            let ref_hdr = session
                                .req_header()
                                .headers
                                .get(header::REFERER)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("");
                            match eff_ht
                                .evaluate(&crate::htaccess::HtaccessRequest {
                                    client_ip: srv_client_ip,
                                    uri: &ctx.normalized_uri,
                                    query: &ctx.query_args,
                                    host: &ctx.normalized_host,
                                    user_agent: ua_hdr,
                                    referer: ref_hdr,
                                    is_https: self.is_tls || ctx.tls_meta.is_some(),
                                    authorization: auth_hdr,
                                })
                                .await
                            {
                                crate::htaccess::HtaccessOutcome::Reject {
                                    status,
                                    www_authenticate,
                                } => {
                                    if let Some(www) = www_authenticate
                                        && let Ok(hv) = HeaderValue::from_str(&www)
                                    {
                                        ctx.extra_error_headers
                                            .push((header::WWW_AUTHENTICATE, hv));
                                    }
                                    return self
                                        .emit_local_error(session, ctx, &snap, status)
                                        .await;
                                }
                                crate::htaccess::HtaccessOutcome::Redirect { status, location } => {
                                    let mut extra = Vec::with_capacity(1);
                                    if let Ok(hv) = HeaderValue::from_str(&location) {
                                        extra.push((header::LOCATION, hv));
                                    }
                                    let sent = LocalResponseWriter::write_buffered_with_htaccess(
                                        session,
                                        status,
                                        Some("text/html"),
                                        &extra,
                                        Bytes::new(),
                                        (
                                            &srv_ext.response_policy,
                                            &srv_ext.compression_ext,
                                            &eff_ht.headers,
                                        ),
                                        &|_| None,
                                    )
                                    .await?;
                                    ctx.local_status = Some(status);
                                    ctx.response_bytes_sent = sent as u64;
                                    return Ok(true);
                                }
                                crate::htaccess::HtaccessOutcome::Proceed {
                                    rewritten_uri,
                                    rewritten_query,
                                } => {
                                    ctx.htaccess_error_documents = eff_ht.error_documents;
                                    ctx.htaccess_response_headers = eff_ht.headers;
                                    if let Some(di) = eff_ht.directory_index {
                                        for idx in &di {
                                            if crate::htaccess::is_hidden_ht_path(idx) {
                                                return self
                                                    .emit_local_error(session, ctx, &snap, 403)
                                                    .await;
                                            }
                                        }
                                        eff_srv_static.index = di;
                                    }
                                    if let Some(oi) = eff_ht.options_indexes {
                                        eff_srv_static.autoindex = oi;
                                    }
                                    if let Some(new_q) = rewritten_query {
                                        ctx.query_args = new_q;
                                        ctx.vars.set_args(ctx.query_args.clone());
                                        ctx.vars.invalidate_memo();
                                    }
                                    if let Some(new_u) = rewritten_uri {
                                        let Ok(norm_u) =
                                            normalize_path(&new_u, srv_ext.merge_slashes)
                                        else {
                                            return self
                                                .emit_local_error(session, ctx, &snap, 400)
                                                .await;
                                        };
                                        if crate::htaccess::is_hidden_ht_path(&norm_u) {
                                            return self
                                                .emit_local_error(session, ctx, &snap, 403)
                                                .await;
                                        }
                                        ctx.normalized_uri = norm_u.clone();
                                        ctx.vars.set_uri(ctx.normalized_uri.clone());
                                        ctx.vars.invalidate_memo();
                                        if norm_u != pre_ht_uri {
                                            internal_redirects =
                                                internal_redirects.saturating_add(1);
                                            if internal_redirects >= MAX_INTERNAL_REDIRECTS {
                                                ctx.error_page_handled = true;
                                                return self
                                                    .emit_local_error(session, ctx, &snap, 500)
                                                    .await;
                                            }
                                            uri_rewritten_by_last = true;
                                            uri_rewritten_by_break = false;
                                            continue;
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if let Some(dav_m) =
                        crate::dav::method_allowed(&session.req_header().method, &srv_ext.dav)
                        && (eff_srv_static.root.is_some() || eff_srv_static.alias.is_some())
                    {
                        let req_id_str = ctx
                            .ensure_request_id(&self.telemetry, session)
                            .as_str()
                            .to_owned();
                        let uri_ref = ctx.normalized_uri.as_str();
                        let args_ref = ctx.query_args.as_str();
                        let is_args = if args_ref.is_empty() { "" } else { "?" };
                        let (st, sent) = crate::dav::handle_dav_request(
                            session,
                            dav_m,
                            &crate::dav::DavServeParams {
                                normalized_uri: uri_ref,
                                location_prefix: "/",
                                static_cfg: &eff_srv_static,
                                dav_cfg: &srv_ext.dav,
                                htaccess_enabled: srv_ext.htaccess.enabled,
                                max_body_size: srv_ext.client_max_body_size,
                                policy: &srv_ext.response_policy,
                                comp_ext: &srv_ext.compression_ext,
                            },
                            &|var| match var {
                                "uri" => Some(Cow::Borrowed(uri_ref)),
                                "args" | "query_string" => Some(Cow::Borrowed(args_ref)),
                                "is_args" => Some(Cow::Borrowed(is_args)),
                                "request_id" => Some(Cow::Borrowed(req_id_str.as_str())),
                                _ => None,
                            },
                        )
                        .await?;
                        ctx.local_status = Some(st);
                        ctx.response_bytes_sent = sent as u64;
                        return Ok(true);
                    }

                    if eff_srv_static.root.is_some() || !eff_srv_static.try_files.is_empty() {
                        let req_id_str = ctx
                            .ensure_request_id(&self.telemetry, session)
                            .as_str()
                            .to_owned();
                        let fallback_host = session
                            .req_header()
                            .headers
                            .get(header::HOST)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("localhost")
                            .to_owned();
                        let uri_ref = ctx.normalized_uri.as_str();
                        let args_ref = ctx.query_args.as_str();
                        let is_args = if args_ref.is_empty() { "" } else { "?" };
                        let redirect_opts = build_redirect_url_options(
                            self,
                            &fallback_host,
                            ctx,
                            srv_ext.absolute_redirect,
                            srv_ext.port_in_redirect,
                            srv_ext.server_name_in_redirect,
                            srv_ext.metrics_label.as_ref(),
                        );
                        let scheme_ref = if self.is_tls || ctx.tls_meta.is_some() {
                            "https"
                        } else {
                            "http"
                        };
                        let outcome = StaticFileHandler::serve_with_ext(
                            session,
                            &StaticServeParams {
                                normalized_uri: uri_ref,
                                location_prefix: "/",
                                cfg: &eff_srv_static,
                                mime_types: &srv_ext.mime_types,
                                mime_types_explicit: srv_ext.mime_types_explicit,
                                mime_scope_hash: srv_ext.mime_scope_hash,
                                default_type: &srv_ext.default_type,
                                policy: &srv_ext.response_policy,
                                static_cache: Some(&snap.static_cache),
                            },
                            &StaticServeExtOptions {
                                compression_ext: srv_ext.compression_ext.clone(),
                                autoindex_options: srv_ext.autoindex_options,
                                redirect: redirect_opts,
                                query_args: (!args_ref.is_empty()).then_some(args_ref),
                                ssi: Some(&srv_ext.ssi),
                                htaccess_headers: &ctx.htaccess_response_headers,
                                ssi_allow_virtual_uri: Some(make_ssi_virtual_authorizer(
                                    Arc::clone(&snap),
                                    matched_server_id,
                                )),
                            },
                            &|var| match var {
                                "uri" => Some(Cow::Borrowed(uri_ref)),
                                "args" | "query_string" => Some(Cow::Borrowed(args_ref)),
                                "is_args" => Some(Cow::Borrowed(is_args)),
                                "request_id" => Some(Cow::Borrowed(req_id_str.as_str())),
                                "host" => Some(Cow::Borrowed(ctx.normalized_host.as_str())),
                                "scheme" => Some(Cow::Borrowed(scheme_ref)),
                                "request_uri" => Some(Cow::Borrowed(ctx.raw_request_uri.as_str())),
                                "remote_addr" => Some(Cow::Borrowed(ctx.client_ip_str.as_str())),
                                "server_name" => {
                                    Some(Cow::Borrowed(ctx.matched_server_name.as_str()))
                                }
                                _ => None,
                            },
                        )
                        .await?;
                        match outcome {
                            StaticOutcome::Served { status, bytes_sent } => {
                                ctx.local_status = Some(status);
                                ctx.response_bytes_sent = bytes_sent as u64;
                                return Ok(true);
                            }
                            StaticOutcome::InternalRedirect(target) => {
                                internal_redirects = internal_redirects.saturating_add(1);
                                if internal_redirects >= MAX_INTERNAL_REDIRECTS {
                                    ctx.error_page_handled = true;
                                    return self.emit_local_error(session, ctx, &snap, 500).await;
                                }
                                if target.starts_with('@') {
                                    named_target = Some(target);
                                } else {
                                    let (new_p, new_q) =
                                        if let Some((p, q)) = target.split_once('?') {
                                            (p, Some(q))
                                        } else {
                                            (target.as_str(), None)
                                        };
                                    let Ok(norm_p) = normalize_path(new_p, srv_ext.merge_slashes)
                                    else {
                                        return self
                                            .emit_local_error(session, ctx, &snap, 400)
                                            .await;
                                    };
                                    ctx.normalized_uri = norm_p;
                                    if let Some(q) = new_q {
                                        ctx.query_args = q.to_owned();
                                    }
                                    ctx.vars.set_uri(ctx.normalized_uri.clone());
                                    ctx.vars.set_args(ctx.query_args.clone());
                                    ctx.vars.invalidate_memo();
                                    uri_rewritten_by_last = true;
                                    uri_rewritten_by_break = false;
                                }
                                continue;
                            }
                            StaticOutcome::NotConfigured => {}
                        }
                    }
                    return self.emit_local_error(session, ctx, &snap, 404).await;
                };
                if fast_loc.needs_param_extraction {
                    if let Some(loc_match) = compiled_srv
                        .location_router
                        .match_location(&ctx.normalized_uri)
                    {
                        if !loc_match.captures.is_empty() {
                            ctx.vars.set_captures(loc_match.captures);
                        }
                        for (k, v) in loc_match.named_captures {
                            ctx.vars.set_named_capture(&k, v);
                        }
                        if !loc_match.route_params.is_empty() {
                            ctx.vars.set_route_params(loc_match.route_params);
                        }
                        loc_match.location_id
                    } else {
                        fast_loc.location_id
                    }
                } else {
                    fast_loc.location_id
                }
            };

            ctx.matched_location = Some(loc_id);
            let (Some(compiled_loc), Some(route_ext)) =
                (compiled_srv.location(loc_id), srv_ext.route(loc_id))
            else {
                return self.emit_local_error(session, ctx, &snap, 500).await;
            };

            session
                .as_downstream_mut()
                .set_read_timeout(non_zero_timeout(route_ext.client_body_timeout));
            session
                .as_downstream_mut()
                .set_write_timeout(non_zero_timeout(route_ext.send_timeout));

            // Enforce `internal;` directive: external clients cannot hit an internal location directly!
            if compiled_loc.internal && internal_redirects == 0 {
                return self.emit_local_error(session, ctx, &snap, 404).await;
            }

            if let Some(ref vr) = route_ext.valid_referers {
                let ref_hdr = session
                    .req_header()
                    .headers
                    .get(header::REFERER)
                    .and_then(|v| v.to_str().ok());
                ctx.invalid_referer = if vr.is_valid(ref_hdr) { "" } else { "1" };
                ctx.vars.invalidate_memo();
            }

            let loc_phase = if compiled_loc.rewrite_phase.is_empty() {
                RewritePhaseResult::default()
            } else if let Some(static_ret) = compiled_loc.rewrite_phase.simple_static_return() {
                RewritePhaseResult {
                    return_action: Some(static_ret),
                    ..RewritePhaseResult::default()
                }
            } else {
                let loc_hdrs: &[(String, String)] =
                    if compiled_loc.rewrite_phase.needs_req_headers() {
                        req_headers_cache
                            .get_or_insert_with(|| collect_request_headers(session.req_header()))
                            .as_slice()
                    } else {
                        &[]
                    };
                let (new_uri, new_args, loc_phase) = {
                    let var_ctx = make_var_ctx!(self, session, ctx, loc_hdrs);
                    let mut var_eng =
                        VarEngine::new(snap.router.var_tables(), &var_ctx, &mut ctx.vars);
                    let loc_phase = compiled_loc.rewrite_phase.execute(&mut var_eng);
                    (
                        var_eng.current_uri().to_owned(),
                        var_eng.current_args().to_owned(),
                        loc_phase,
                    )
                };
                // NGN-SEC-024: Reject any rewrite resulting in a path-traversal / invalid URI (`400`)!
                if loc_phase.invalid_uri.is_some() {
                    return self.emit_local_error(session, ctx, &snap, 400).await;
                }
                ctx.normalized_uri = new_uri;
                ctx.query_args = new_args;
                if !loc_phase.extra_add_headers.is_empty() {
                    ctx.extra_add_headers
                        .extend(loc_phase.extra_add_headers.iter().cloned());
                }
                if !loc_phase.extra_proxy_set_headers.is_empty() {
                    ctx.extra_proxy_set_headers
                        .extend(loc_phase.extra_proxy_set_headers.iter().cloned());
                }
                if let Some(m) = loc_phase.waf_mode_override {
                    ctx.waf_mode_override = Some(m);
                }
                loc_phase
            };

            if loc_phase.restart_location_match {
                internal_redirects = internal_redirects.saturating_add(1);
                if internal_redirects >= MAX_INTERNAL_REDIRECTS {
                    ctx.error_page_handled = true;
                    return self.emit_local_error(session, ctx, &snap, 500).await;
                }
                uri_rewritten_by_last = true;
                uri_rewritten_by_break = false;
                continue;
            }

            if loc_phase.uri_rewritten_by_break {
                uri_rewritten_by_break = true;
            }

            // Check `Content-Length` against effective `client_max_body_size` (`413`)
            if loc_phase.return_action.is_none()
                && route_ext.client_max_body_size > 0
                && let Some(cl) = declared_cl
                && cl > route_ext.client_max_body_size
            {
                return self.emit_local_error(session, ctx, &snap, 413).await;
            }

            // ================================================================
            // Sub-phase 2c: Scoped Stage-2 WAF, Chunked/H2 Body Gate, Auth & Mirror
            // ================================================================

            let waf_policy = snap.waf.policy_for(
                matched_server_id.0 as usize,
                Some(route_ext.waf_location_index),
            );
            let loc_has_auth = route_ext.auth_basic.is_some()
                || route_ext.auth_jwt.is_some()
                || route_ext.auth_apikey.is_some()
                || route_ext.auth_hmac.is_some()
                || route_ext
                    .auth_request
                    .as_ref()
                    .is_some_and(|a| a.uri.is_some());
            let loc_plugins = AuthPlugins {
                basic: route_ext.auth_basic.as_deref(),
                jwt: route_ext.auth_jwt.as_ref().map(|(a, b)| (a.as_ref(), *b)),
                apikey: route_ext.auth_apikey.as_deref(),
                hmac: route_ext
                    .auth_hmac
                    .as_ref()
                    .map(|h| h.authenticator.as_ref()),
            };

            let mut body_state = RequestBodyState {
                req_headers_cache: &mut req_headers_cache,
                buffered_inspect_body: &mut buffered_inspect_body,
                body_read_attempted: &mut body_read_attempted,
                declared_cl,
                has_te_or_h2,
            };
            if let Some(handled) = self
                .run_scoped_stage2_waf(
                    session,
                    ctx,
                    &snap,
                    &ScopedStage2Config {
                        server_id: matched_server_id,
                        srv_metrics_label: &srv_ext.metrics_label,
                        waf_loc_idx: Some(route_ext.waf_location_index),
                        pattern: &compiled_loc.pattern,
                        waf_policy,
                        limit_reqs: &route_ext.limit_reqs,
                        geo_acls: [
                            srv_ext.waf_geo_acl.as_deref(),
                            route_ext.waf_geo_acl.as_deref(),
                        ],
                        paranoia_crs: [
                            srv_ext.waf_paranoia_crs.as_deref(),
                            route_ext.waf_paranoia_crs.as_deref(),
                        ],
                        satisfy: route_ext.satisfy,
                        has_auth: loc_has_auth,
                        has_hmac: route_ext.auth_hmac.is_some(),
                        response_policy: &route_ext.response_policy,
                        client_max_body_size: route_ext.client_max_body_size,
                        is_fastcgi_route: route_ext.fastcgi.is_some(),
                        skip_body_preread: loc_phase.return_action.is_some(),
                    },
                    &mut body_state,
                )
                .await?
            {
                return Ok(handled);
            }

            // 2c.2 Unified `satisfy all|any` authentication (`auth_basic`, `auth_jwt`,
            // `auth_apikey`, `auth_hmac`, `auth_request`) evaluated BEFORE `return_action`
            // so `return` never bypasses location access control (`NGN-AUDIT-038`).
            if let Some(auth_err_status) = self
                .enforce_satisfy_and_auth(
                    session,
                    ctx,
                    &snap,
                    &SatisfyAuthTarget {
                        server_id: matched_server_id,
                        satisfy: route_ext.satisfy,
                        waf_policy,
                        plugins: &loc_plugins,
                        auth_request: route_ext.auth_request.as_ref(),
                        client_max_body_size: route_ext.client_max_body_size,
                        is_fastcgi_route: route_ext.fastcgi.is_some(),
                    },
                    &mut body_state,
                )
                .await?
            {
                return self
                    .emit_local_error(session, ctx, &snap, auth_err_status)
                    .await;
            }

            // 2d.0 Local `return` action (`docs/ARCHITECTURE.md` §4.2 Sub-phase 2d — evaluated
            // AFTER Stage-2 ACL / `limit_except` / `limit_req` / `limit_conn` / auth so `return`
            // never bypasses location security policies!).
            if let Some(ret) = loc_phase.return_action {
                if ret.status >= 300
                    && ret.location.is_none()
                    && let Some(ep) = Self::find_matching_error_page(&snap, ctx, ret.status)
                {
                    ctx.error_page_handled = true;
                    let final_code = ep.response_code.unwrap_or(ret.status);
                    if (ep.target.starts_with("http://") || ep.target.starts_with("https://"))
                        && let Ok(hv) = HeaderValue::from_str(&ep.target)
                    {
                        let redir_code = ep.response_code.unwrap_or(302);
                        let policy = Self::active_response_policy(&snap, ctx);
                        let sent = LocalResponseWriter::write_buffered(
                            session,
                            redir_code,
                            Some("text/html"),
                            &[(header::LOCATION, hv)],
                            Bytes::new(),
                            policy,
                            &|_| None,
                        )
                        .await?;
                        ctx.local_status = Some(redir_code);
                        ctx.response_bytes_sent = sent as u64;
                        return Ok(true);
                    }

                    internal_redirects = internal_redirects.saturating_add(1);
                    if internal_redirects >= MAX_INTERNAL_REDIRECTS {
                        ctx.error_page_handled = true;
                        return self.emit_local_error(session, ctx, &snap, 500).await;
                    }
                    ctx.error_page_status_override = Some(final_code);
                    if ep.target.starts_with('@') {
                        named_target = Some(ep.target);
                    } else {
                        let (new_p, new_q) = ep
                            .target
                            .split_once('?')
                            .unwrap_or((ep.target.as_str(), ""));
                        // NGN-SEC-024: Normalize internal `error_page` redirect target path!
                        let Ok(norm_p) = normalize_path(new_p, srv_ext.merge_slashes) else {
                            return self.emit_local_error(session, ctx, &snap, 400).await;
                        };
                        ctx.normalized_uri = norm_p;
                        ctx.query_args = new_q.to_owned();
                        ctx.vars.set_uri(ctx.normalized_uri.clone());
                        ctx.vars.set_args(ctx.query_args.clone());
                        ctx.vars.invalidate_memo();
                        uri_rewritten_by_last = true;
                        uri_rewritten_by_break = false;
                    }
                    continue;
                }

                return self.emit_return_action(session, ctx, &snap, ret).await;
            }

            // 2c.2b WebAssembly HTTP request header filters (`wasm_filter`)
            if !route_ext.wasm_filters.is_empty()
                && let Some(handled) = self
                    .run_wasm_request_filters(
                        session,
                        ctx,
                        &snap,
                        &route_ext.wasm_filters,
                        &route_ext.response_policy,
                        &route_ext.compression_ext,
                    )
                    .await?
            {
                return Ok(handled);
            }

            // 2c.4 Optional non-blocking `mirror` shadow traffic dispatch (`NGN-SEC-055`)
            if let Some(ref mirror_cfg) = route_ext.mirror {
                let mirror_hdrs = req_headers_cache
                    .get_or_insert_with(|| collect_request_headers(session.req_header()));
                self.dispatch_mirror_tasks(
                    session,
                    ctx,
                    &snap,
                    &MirrorDispatchInput {
                        compiled_srv,
                        mirror_cfg,
                        body_bytes: buffered_inspect_body.as_ref(),
                        req_headers_owned: mirror_hdrs,
                    },
                );
            }

            // ================================================================
            // Sub-phase 2d: Opt-in `.htaccess`, `stub_status`, FastCGI, WebDAV, Static, or Upstream
            // ================================================================

            let mut eff_loc_static: StaticFileConfig = route_ext.static_files.clone();
            if route_ext.htaccess.enabled {
                if crate::htaccess::is_hidden_ht_path(&ctx.normalized_uri) {
                    return self.emit_local_error(session, ctx, &snap, 403).await;
                }
                if let Some(doc_root_str) = eff_loc_static
                    .alias
                    .as_deref()
                    .or(eff_loc_static.root.as_deref())
                {
                    let pre_ht_uri = ctx.normalized_uri.clone();
                    let eff_ht = snap
                        .htaccess_cache
                        .resolve_for_uri(
                            Path::new(doc_root_str),
                            &ctx.normalized_uri,
                            &route_ext.htaccess,
                        )
                        .await;
                    let auth_hdr = session
                        .req_header()
                        .headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok());
                    let ua_hdr = session
                        .req_header()
                        .headers
                        .get(header::USER_AGENT)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    let ref_hdr = session
                        .req_header()
                        .headers
                        .get(header::REFERER)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    let eff_ip = ctx.client_ip.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
                    match eff_ht
                        .evaluate(&crate::htaccess::HtaccessRequest {
                            client_ip: eff_ip,
                            uri: &ctx.normalized_uri,
                            query: &ctx.query_args,
                            host: &ctx.normalized_host,
                            user_agent: ua_hdr,
                            referer: ref_hdr,
                            is_https: self.is_tls || ctx.tls_meta.is_some(),
                            authorization: auth_hdr,
                        })
                        .await
                    {
                        crate::htaccess::HtaccessOutcome::Reject {
                            status,
                            www_authenticate,
                        } => {
                            if let Some(www) = www_authenticate
                                && let Ok(hv) = HeaderValue::from_str(&www)
                            {
                                ctx.extra_error_headers.push((header::WWW_AUTHENTICATE, hv));
                            }
                            return self.emit_local_error(session, ctx, &snap, status).await;
                        }
                        crate::htaccess::HtaccessOutcome::Redirect { status, location } => {
                            let mut extra = Vec::with_capacity(1);
                            if let Ok(hv) = HeaderValue::from_str(&location) {
                                extra.push((header::LOCATION, hv));
                            }
                            let sent = LocalResponseWriter::write_buffered_with_htaccess(
                                session,
                                status,
                                Some("text/html"),
                                &extra,
                                Bytes::new(),
                                (
                                    &route_ext.response_policy,
                                    &route_ext.compression_ext,
                                    &eff_ht.headers,
                                ),
                                &|_| None,
                            )
                            .await?;
                            ctx.local_status = Some(status);
                            ctx.response_bytes_sent = sent as u64;
                            return Ok(true);
                        }
                        crate::htaccess::HtaccessOutcome::Proceed {
                            rewritten_uri,
                            rewritten_query,
                        } => {
                            ctx.htaccess_error_documents = eff_ht.error_documents;
                            ctx.htaccess_response_headers = eff_ht.headers;
                            if let Some(di) = eff_ht.directory_index {
                                for idx in &di {
                                    if crate::htaccess::is_hidden_ht_path(idx) {
                                        return self
                                            .emit_local_error(session, ctx, &snap, 403)
                                            .await;
                                    }
                                }
                                eff_loc_static.index = di;
                            }
                            if let Some(oi) = eff_ht.options_indexes {
                                eff_loc_static.autoindex = oi;
                            }
                            if let Some(new_q) = rewritten_query {
                                ctx.query_args = new_q;
                                ctx.vars.set_args(ctx.query_args.clone());
                                ctx.vars.invalidate_memo();
                            }
                            if let Some(new_u) = rewritten_uri {
                                let Ok(norm_u) = normalize_path(&new_u, srv_ext.merge_slashes)
                                else {
                                    return self.emit_local_error(session, ctx, &snap, 400).await;
                                };
                                if crate::htaccess::is_hidden_ht_path(&norm_u) {
                                    return self.emit_local_error(session, ctx, &snap, 403).await;
                                }
                                ctx.normalized_uri = norm_u.clone();
                                ctx.vars.set_uri(ctx.normalized_uri.clone());
                                ctx.vars.invalidate_memo();
                                if norm_u != pre_ht_uri {
                                    internal_redirects = internal_redirects.saturating_add(1);
                                    if internal_redirects >= MAX_INTERNAL_REDIRECTS {
                                        ctx.error_page_handled = true;
                                        return self
                                            .emit_local_error(session, ctx, &snap, 500)
                                            .await;
                                    }
                                    uri_rewritten_by_last = true;
                                    uri_rewritten_by_break = false;
                                    continue;
                                }
                            }
                        }
                    }
                }
            }

            // 2d.0 `stub_status` metrics endpoint
            if route_ext.stub_status {
                let dyn_vars = self.resolve_dynamic_policy_vars(
                    session,
                    ctx,
                    &snap,
                    &route_ext.response_policy,
                );
                let (st, sent) = LocalResponseWriter::write_stub_status(
                    session,
                    &snap.stub_status_counters,
                    &route_ext.response_policy,
                    &|var| {
                        dyn_vars
                            .iter()
                            .find(|(k, _)| k == var)
                            .map(|(_, v)| Cow::Borrowed(v.as_str()))
                    },
                )
                .await?;
                ctx.local_status = Some(st);
                ctx.response_bytes_sent = sent as u64;
                return Ok(true);
            }

            // 2d.1 Pure-Rust FastCGI (`fastcgi_pass`)
            if let Some(ref fcgi) = route_ext.fastcgi {
                match self
                    .execute_fastcgi_handler(session, ctx, &snap, route_ext, fcgi)
                    .await?
                {
                    FastCgiOutcome::Served => return Ok(true),
                    FastCgiOutcome::InternalRedirect(target) => {
                        if target.starts_with("//")
                            || target.contains('\\')
                            || (!target.starts_with('/') && !target.starts_with('@'))
                        {
                            return self.emit_local_error(session, ctx, &snap, 502).await;
                        }
                        internal_redirects = internal_redirects.saturating_add(1);
                        if internal_redirects >= MAX_INTERNAL_REDIRECTS {
                            ctx.error_page_handled = true;
                            return self.emit_local_error(session, ctx, &snap, 500).await;
                        }
                        if !matches!(
                            session.req_header().method,
                            http::Method::GET | http::Method::HEAD
                        ) {
                            session.req_header_mut().set_method(http::Method::GET);
                            session
                                .req_header_mut()
                                .remove_header(&header::TRANSFER_ENCODING);
                            let _ = session
                                .req_header_mut()
                                .insert_header(header::CONTENT_LENGTH, "0");
                            declared_cl = Some(0);
                            has_te_or_h2 = false;
                            ctx.fastcgi_preread_body = None;
                            buffered_inspect_body = None;
                            body_read_attempted = true;
                            ctx.vars.invalidate_memo();
                        }
                        if target.starts_with('@') {
                            named_target = Some(target);
                        } else {
                            let (new_p, new_q) = if let Some((p, q)) = target.split_once('?') {
                                (p, Some(q))
                            } else {
                                (target.as_str(), None)
                            };
                            let Ok(norm_p) = normalize_path(new_p, srv_ext.merge_slashes) else {
                                return self.emit_local_error(session, ctx, &snap, 400).await;
                            };
                            ctx.normalized_uri = norm_p;
                            ctx.query_args = new_q.unwrap_or("").to_owned();
                            ctx.vars.set_uri(ctx.normalized_uri.clone());
                            ctx.vars.set_args(ctx.query_args.clone());
                            ctx.vars.invalidate_memo();
                            uri_rewritten_by_last = true;
                            uri_rewritten_by_break = false;
                        }
                        continue;
                    }
                }
            }

            // Determine active `proxy_pass` / `grpc_pass` (honoring `limit_except` `proxy_pass` override!)
            let method_str = session.req_header().method.as_str();
            let limit_except_override = waf_policy
                .limit_except
                .as_ref()
                .and_then(|le| le.non_exempt_proxy_pass(method_str))
                .and(route_ext.limit_except_proxy_pass.as_ref());

            let (active_proxy_pass, effective_upstream_id) =
                if let Some((le_pp, le_uid)) = limit_except_override {
                    (Some(le_pp), *le_uid)
                } else {
                    (
                        compiled_loc
                            .proxy_pass
                            .as_ref()
                            .or(compiled_loc.grpc_pass.as_ref()),
                        route_ext.upstream_id,
                    )
                };

            // 2d.2 WebDAV (`dav_methods`) or Static file serving (`root` / `alias` / `try_files`)
            if active_proxy_pass.is_none() {
                if let Some(dav_m) =
                    crate::dav::method_allowed(&session.req_header().method, &route_ext.dav)
                    && (eff_loc_static.root.is_some() || eff_loc_static.alias.is_some())
                {
                    let req_id_str = ctx
                        .ensure_request_id(&self.telemetry, session)
                        .as_str()
                        .to_owned();
                    let uri_ref = ctx.normalized_uri.as_str();
                    let args_ref = ctx.query_args.as_str();
                    let is_args = if args_ref.is_empty() { "" } else { "?" };
                    let (st, sent) = crate::dav::handle_dav_request(
                        session,
                        dav_m,
                        &crate::dav::DavServeParams {
                            normalized_uri: uri_ref,
                            location_prefix: &compiled_loc.pattern,
                            static_cfg: &eff_loc_static,
                            dav_cfg: &route_ext.dav,
                            htaccess_enabled: route_ext.htaccess.enabled,
                            max_body_size: route_ext.client_max_body_size,
                            policy: &route_ext.response_policy,
                            comp_ext: &route_ext.compression_ext,
                        },
                        &|var| match var {
                            "uri" => Some(Cow::Borrowed(uri_ref)),
                            "args" | "query_string" => Some(Cow::Borrowed(args_ref)),
                            "is_args" => Some(Cow::Borrowed(is_args)),
                            "request_id" => Some(Cow::Borrowed(req_id_str.as_str())),
                            _ => None,
                        },
                    )
                    .await?;
                    ctx.local_status = Some(st);
                    ctx.response_bytes_sent = sent as u64;
                    return Ok(true);
                }

                let outcome = {
                    let needs_req_id_var = route_ext.response_policy.has_dynamic_headers();
                    let req_id_opt =
                        needs_req_id_var.then(|| ctx.ensure_request_id(&self.telemetry, session));
                    let req_id_str = req_id_opt.as_ref().map_or("", RequestId::as_str);
                    let fallback_host = session
                        .req_header()
                        .headers
                        .get(header::HOST)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("localhost")
                        .to_owned();
                    let uri_ref = ctx.normalized_uri.as_str();
                    let args_ref = ctx.query_args.as_str();
                    let is_args = if args_ref.is_empty() { "" } else { "?" };
                    let redirect_opts = build_redirect_url_options(
                        self,
                        &fallback_host,
                        ctx,
                        route_ext.absolute_redirect,
                        route_ext.port_in_redirect,
                        route_ext.server_name_in_redirect,
                        srv_ext.metrics_label.as_ref(),
                    );

                    let scheme_ref = if self.is_tls || ctx.tls_meta.is_some() {
                        "https"
                    } else {
                        "http"
                    };

                    StaticFileHandler::serve_with_ext(
                        session,
                        &StaticServeParams {
                            normalized_uri: uri_ref,
                            location_prefix: &compiled_loc.pattern,
                            cfg: &eff_loc_static,
                            mime_types: &route_ext.mime_types,
                            mime_types_explicit: route_ext.mime_types_explicit,
                            mime_scope_hash: route_ext.mime_scope_hash,
                            default_type: &route_ext.default_type,
                            policy: &route_ext.response_policy,
                            static_cache: Some(&snap.static_cache),
                        },
                        &StaticServeExtOptions {
                            compression_ext: route_ext.compression_ext.clone(),
                            autoindex_options: route_ext.autoindex_options,
                            redirect: redirect_opts,
                            query_args: (!args_ref.is_empty()).then_some(args_ref),
                            ssi: Some(&route_ext.ssi),
                            htaccess_headers: &ctx.htaccess_response_headers,
                            ssi_allow_virtual_uri: Some(make_ssi_virtual_authorizer(
                                Arc::clone(&snap),
                                matched_server_id,
                            )),
                        },
                        &|var| match var {
                            "uri" => Some(Cow::Borrowed(uri_ref)),
                            "args" | "query_string" => Some(Cow::Borrowed(args_ref)),
                            "is_args" => Some(Cow::Borrowed(is_args)),
                            "request_id" => Some(Cow::Borrowed(req_id_str)),
                            "host" => Some(Cow::Borrowed(ctx.normalized_host.as_str())),
                            "scheme" => Some(Cow::Borrowed(scheme_ref)),
                            "request_uri" => Some(Cow::Borrowed(ctx.raw_request_uri.as_str())),
                            "remote_addr" => Some(Cow::Borrowed(ctx.client_ip_str.as_str())),
                            "server_name" => Some(Cow::Borrowed(ctx.matched_server_name.as_str())),
                            _ => None,
                        },
                    )
                    .await?
                };

                match outcome {
                    StaticOutcome::Served { status, bytes_sent } => {
                        ctx.local_status = Some(status);
                        ctx.response_bytes_sent = bytes_sent as u64;
                        return Ok(true);
                    }
                    StaticOutcome::InternalRedirect(target) => {
                        // NGN-SEC-034 & NGN-SEC-024: Re-enter unified location loop for BOTH `@named`
                        // AND `/internal/uri?args` `try_files` fallbacks (enforcing 10-hop cap, path
                        // normalization, target `rewrite_phase`, Stage-2 WAF, `auth_request`, and cache key)!
                        internal_redirects = internal_redirects.saturating_add(1);
                        if internal_redirects >= MAX_INTERNAL_REDIRECTS {
                            ctx.error_page_handled = true;
                            return self.emit_local_error(session, ctx, &snap, 500).await;
                        }
                        if target.starts_with('@') {
                            named_target = Some(target);
                        } else {
                            let (new_p, new_q) = if let Some((p, q)) = target.split_once('?') {
                                (p, Some(q))
                            } else {
                                (target.as_str(), None)
                            };
                            let Ok(norm_p) = normalize_path(new_p, srv_ext.merge_slashes) else {
                                return self.emit_local_error(session, ctx, &snap, 400).await;
                            };
                            ctx.normalized_uri = norm_p;
                            if let Some(q) = new_q {
                                ctx.query_args = q.to_owned();
                            }
                            ctx.vars.set_uri(ctx.normalized_uri.clone());
                            ctx.vars.set_args(ctx.query_args.clone());
                            ctx.vars.invalidate_memo();
                            uri_rewritten_by_last = true;
                            uri_rewritten_by_break = false;
                        }
                        continue;
                    }
                    StaticOutcome::NotConfigured => {
                        return self.emit_local_error(session, ctx, &snap, 404).await;
                    }
                }
            }

            // 2d.3 Upstream Proxy (`proxy_pass` / `grpc_pass`) -> compute target, cache key & bypasses!
            if let Some(pp) = active_proxy_pass {
                let effective_raw_uri: Cow<'_, str> = if uri_rewritten_by_last {
                    Cow::Owned(format_rewritten_raw_uri(
                        &ctx.normalized_uri,
                        &ctx.query_args,
                    ))
                } else {
                    Cow::Borrowed(&ctx.raw_request_uri)
                };
                let needs_hdrs = route_ext.proxy_templates_need_req_headers
                    || route_ext.cache_templates_need_req_headers;
                let proxy_hdrs: &[(String, String)] = if needs_hdrs {
                    req_headers_cache
                        .get_or_insert_with(|| collect_request_headers(session.req_header()))
                        .as_slice()
                } else {
                    &[]
                };
                let (resolved_res, cache_key, bypass_cache, no_cache_req) = {
                    let var_ctx = make_var_ctx!(self, session, ctx, proxy_hdrs);
                    let mut var_eng =
                        VarEngine::new(snap.router.var_tables(), &var_ctx, &mut ctx.vars);
                    let resolved_res = ProxyPassRewriter::rewrite(
                        pp,
                        effective_raw_uri.as_ref(),
                        &mut var_eng,
                        uri_rewritten_by_break,
                    );
                    let cache_key = route_ext
                        .cache_key_template
                        .as_ref()
                        .map(|key_tpl| var_eng.render_string(key_tpl));
                    let bypass_cache = route_ext
                        .cache_bypass
                        .iter()
                        .any(|tpl| is_nginx_truthy(&var_eng.render_string(tpl)));
                    let no_cache_req = route_ext
                        .no_cache
                        .iter()
                        .any(|tpl| is_nginx_truthy(&var_eng.render_string(tpl)));
                    (resolved_res, cache_key, bypass_cache, no_cache_req)
                };

                // NGN-SEC-011: Reject invalid / smuggled dynamic `proxy_pass` targets (`400 Bad Request`)!
                let Ok(resolved) = resolved_res else {
                    return self.emit_local_error(session, ctx, &snap, 400).await;
                };

                ctx.rewritten_uri = Some(resolved.upstream_uri.clone());
                ctx.upstream_id = effective_upstream_id;
                ctx.resolved_proxy_pass = Some(resolved);
                ctx.unbuffered_stream = !route_ext.proxy_buffering;
                ctx.valid_h1_upgrade_requested = route_ext.allow_h1_upgrade
                    && !session.as_downstream().is_http2()
                    && session.as_downstream().is_upgrade_req();
                ctx.request_no_cache = no_cache_req;
                if bypass_cache {
                    ctx.cache_status = CacheStatus::Bypass;
                }
                if cache_key.is_some() {
                    ctx.cache_raw_key = cache_key;
                }
            }

            return Ok(false);
        }
    }

    async fn request_body_filter(
        &self,
        session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> PingoraResult<()> {
        let Some(ref snap) = ctx.snapshot else {
            return Ok(());
        };

        let chunk_len = body.as_ref().map_or(0, Bytes::len);
        ctx.body_bytes_received = ctx.body_bytes_received.saturating_add(chunk_len as u64);

        let srv_ext = ctx.matched_server.and_then(|sid| snap.server_ext(sid));
        let route_ext = srv_ext.and_then(|s| ctx.matched_location.and_then(|lid| s.route(lid)));

        if let Some(r_ext) = route_ext
            && !r_ext.proxy_pass_request_body
        {
            *body = None;
            return Ok(());
        }

        // 1. Streaming `client_max_body_size` enforcement for chunked requests without `Content-Length`
        let max_body_size = route_ext
            .map(|r| r.client_max_body_size)
            .or_else(|| srv_ext.map(|s| s.client_max_body_size))
            .unwrap_or(0);
        if max_body_size > 0 && ctx.body_bytes_received > max_body_size {
            *body = None;
            return Err(Error::explain(
                ErrorType::HTTPStatus(413),
                "chunked request body exceeded client_max_body_size",
            ));
        }

        // 2. NGN-SEC-009: Streaming WAF prefix inspection when body was not already completed in `request_filter`
        if !ctx.body_waf_inspected {
            match ctx.body_gate {
                BodyGateDecision::SkipZeroCopy
                | BodyGateDecision::RejectPayloadTooLarge413
                | BodyGateDecision::RejectUnsupportedMediaType415 => {}
                BodyGateDecision::InspectPlaintext {
                    buffer_limit,
                    on_body_limit,
                    ..
                }
                | BodyGateDecision::InspectCompressed {
                    buffer_limit,
                    on_body_limit,
                    ..
                } => {
                    if on_body_limit == OnBodyLimit::Reject413
                        && ctx.body_bytes_received > buffer_limit as u64
                    {
                        *body = None;
                        ctx.pending_upstream_body.clear();
                        return Err(Error::explain(
                            ErrorType::HTTPStatus(413),
                            "streaming request body exceeded WAF inspect_body_limit with on_body_limit=reject_413",
                        ));
                    }

                    // Hold back early chunks in `pending_upstream_body` so ZERO body bytes leak to
                    // upstream before CRS evaluation completes!
                    if let Some(incoming) = body.take() {
                        let remaining_cap = buffer_limit.saturating_sub(ctx.body_waf_buffer.len());
                        if remaining_cap > 0 {
                            let take_len = incoming.len().min(remaining_cap);
                            if let Some(prefix) = incoming.get(..take_len) {
                                ctx.body_waf_buffer.extend_from_slice(prefix);
                            }
                        }
                        if incoming.len() > remaining_cap && !ctx.waf_body_truncated {
                            ctx.waf_body_truncated = true;
                            if let (Some(sid), Some(lid)) =
                                (ctx.matched_server, ctx.matched_location)
                                && let (Some(s_ext), Some(c_srv)) =
                                    (snap.server_ext(sid), snap.router.server(sid))
                                && let Some(c_loc) = c_srv.location(lid)
                            {
                                self.telemetry.metrics.record_waf_body_truncated(
                                    &s_ext.metrics_label,
                                    &c_loc.pattern,
                                );
                            }
                        }
                        ctx.pending_upstream_body.extend_from_slice(&incoming);
                    }

                    if end_of_stream || ctx.body_waf_buffer.len() >= buffer_limit {
                        ctx.body_waf_inspected = true;
                        let waf_pol = snap.waf.policy_for(
                            ctx.matched_server.map_or(0, |s| s.0 as usize),
                            route_ext.map(|r| r.waf_location_index),
                        );

                        let payload_cow: Cow<'_, [u8]> = if matches!(
                            ctx.body_gate,
                            BodyGateDecision::InspectCompressed { .. }
                        ) {
                            let enc = ctx.content_encoding_lower.as_deref().unwrap_or("gzip");
                            match decompress_bounded_stream(
                                &ctx.body_waf_buffer,
                                enc,
                                buffer_limit,
                                on_body_limit,
                                !end_of_stream,
                            ) {
                                Ok((decompressed, truncated)) => {
                                    if truncated {
                                        ctx.waf_body_truncated = true;
                                    }
                                    Cow::Owned(decompressed)
                                }
                                Err(code) => {
                                    ctx.pending_upstream_body.clear();
                                    return Err(Error::explain(
                                        ErrorType::HTTPStatus(code),
                                        "compressed request body failed bounded WAF decompression",
                                    ));
                                }
                            }
                        } else {
                            Cow::Borrowed(&ctx.body_waf_buffer)
                        };

                        let req_insp = RequestInspectionInput {
                            method: session.req_header().method.as_str(),
                            uri: &ctx.normalized_uri,
                            query: None,
                            host: None,
                            user_agent: None,
                            cookies: None,
                            extra_headers: &[],
                            content_length: Some(ctx.body_bytes_received),
                            body: Some(&payload_cow),
                            body_truncated: ctx.waf_body_truncated,
                        };
                        let mut eval = waf_pol
                            .crs
                            .evaluate(&req_insp, waf_pol.config.anomaly_threshold);
                        // NGN-SEC-009: Combine header/URI/query score + body score against `anomaly_threshold`,
                        // honor `ctx.waf_mode_override`, and record `record_waf_event` telemetry!
                        ctx.waf_score = ctx.waf_score.saturating_add(eval.total_score);
                        let effective_mode = ctx.waf_mode_override.unwrap_or(waf_pol.config.mode);
                        if effective_mode != WafMode::Off
                            && ctx.waf_score < waf_pol.config.anomaly_threshold
                        {
                            let srv_paranoia = srv_ext.and_then(|s| s.waf_paranoia_crs.as_deref());
                            let loc_paranoia =
                                route_ext.and_then(|r| r.waf_paranoia_crs.as_deref());
                            let mut prev_ptr: Option<*const CrsRuleSet> = None;
                            for ov_crs in [srv_paranoia, loc_paranoia].into_iter().flatten() {
                                let ptr = std::ptr::from_ref(ov_crs);
                                if prev_ptr == Some(ptr) {
                                    continue;
                                }
                                prev_ptr = Some(ptr);
                                let ov_eval =
                                    ov_crs.evaluate(&req_insp, waf_pol.config.anomaly_threshold);
                                ctx.waf_score = ctx.waf_score.saturating_add(ov_eval.total_score);
                                eval.matches.extend(ov_eval.matches);
                                if ctx.waf_score >= waf_pol.config.anomaly_threshold {
                                    break;
                                }
                            }
                        }
                        let threshold_reached = ctx.waf_score >= waf_pol.config.anomaly_threshold;
                        let action_label = if threshold_reached {
                            match effective_mode {
                                WafMode::Block | WafMode::Challenge => "block",
                                WafMode::DetectOnly => "detect_only",
                                WafMode::Off => "allow",
                            }
                        } else {
                            "allow"
                        };

                        for m in &eval.matches {
                            let id_str = m.rule_id.to_string();
                            let cat_str = format!("{:?}", m.category).to_ascii_lowercase();
                            self.telemetry.metrics.record_waf_event(
                                action_label,
                                &id_str,
                                &cat_str,
                            );
                        }

                        if threshold_reached
                            && matches!(effective_mode, WafMode::Block | WafMode::Challenge)
                        {
                            ctx.waf_action = WafAction::Block;
                            ctx.pending_upstream_body.clear();
                            return Err(Error::explain(
                                ErrorType::HTTPStatus(403),
                                "WAF CRS cumulative anomaly threshold exceeded on request body",
                            ));
                        }

                        if threshold_reached && effective_mode == WafMode::DetectOnly {
                            ctx.waf_action = WafAction::DetectOnly;
                        }

                        // Body passed CRS: flush all held-back prefix bytes downstream -> upstream!
                        if !ctx.pending_upstream_body.is_empty() {
                            *body = Some(ctx.pending_upstream_body.split().freeze());
                        }
                    } else {
                        // Hold chunks in `pending_upstream_body` while keeping the upstream body stream open
                        // (`Some(Bytes::new())` — NEVER `*body = None`, which Pingora treats as EOF!).
                        *body = Some(Bytes::new());
                    }
                }
            }
        }

        Ok(())
    }

    #[cfg(feature = "cache")]
    fn request_cache_filter(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> PingoraResult<()> {
        let Some(ref snap) = ctx.snapshot else {
            return Ok(());
        };
        let Some(srv_ext_opt) = ctx.matched_server.and_then(|sid| snap.server_ext(sid)) else {
            return Ok(());
        };
        let Some(route_ext) = ctx.matched_location.and_then(|lid| srv_ext_opt.route(lid)) else {
            return Ok(());
        };
        let Some(ref zone) = route_ext.cache_zone else {
            return Ok(());
        };

        let method = &session.req_header().method;
        let method_ok = route_ext.cache_policy.as_ref().map_or_else(
            || *method == http::Method::GET || *method == http::Method::HEAD,
            |pol| pol.is_method_cacheable(method),
        );
        if !method_ok {
            ctx.cache_status = CacheStatus::Bypass;
            return Ok(());
        }
        // NGN-SEC-003 & NGN-AUDIT-020: Bypass shared cache on `Authorization`, `auth_apikey`,
        // `auth_hmac` credentials, explicit SSE requests, or truthy `proxy_cache_bypass`!
        let accept_sse_only = session
            .req_header()
            .headers
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("text/event-stream"));
        if accept_sse_only
            || ctx.cache_status == CacheStatus::Bypass
            || request_has_sensitive_auth_header(
                session.req_header(),
                Some(route_ext),
                Some(srv_ext_opt),
            )
        {
            ctx.cache_status = CacheStatus::Bypass;
            return Ok(());
        }

        // Enforce `proxy_cache_min_uses` before admitting/looking up cache entries.
        if let Some(ref pol) = route_ext.cache_policy
            && let Some(ref raw_key) = ctx.cache_raw_key
            && !pol.check_min_uses(raw_key)
        {
            ctx.cache_status = CacheStatus::Bypass;
            return Ok(());
        }

        ctx.cache_status = CacheStatus::Miss;
        let lock_override = route_ext.cache_policy.as_ref().map(|p| p.lock);
        zone.enable_session_cache(session, lock_override, None);
        Ok(())
    }

    #[cfg(feature = "cache")]
    fn cache_key_callback(
        &self,
        session: &Session,
        ctx: &mut Self::CTX,
    ) -> PingoraResult<pingora_cache::CacheKey> {
        let raw_key = ctx
            .cache_raw_key
            .clone()
            .unwrap_or_else(|| session.req_header().uri.to_string());
        if let Some(ref snap) = ctx.snapshot
            && let Some(route_ext) = ctx
                .matched_server
                .and_then(|sid| snap.server_ext(sid))
                .and_then(|s| ctx.matched_location.and_then(|lid| s.route(lid)))
            && let Some(ref zone) = route_ext.cache_zone
        {
            return Ok(zone.build_cache_key(&raw_key));
        }
        Ok(pingora_cache::CacheKey::new(
            format!("7:default:0:0:{raw_key}"),
            "default",
        ))
    }

    #[cfg(feature = "cache")]
    fn cache_vary_filter(
        &self,
        meta: &pingora_cache::CacheMeta,
        _ctx: &mut Self::CTX,
        req: &RequestHeader,
    ) -> Option<pingora_cache::key::HashBinary> {
        compute_vary_hash(meta.headers(), req)
    }

    #[cfg(feature = "cache")]
    async fn cache_hit_filter(
        &self,
        _session: &mut Session,
        _meta: &pingora_cache::CacheMeta,
        _hit_handler: &mut pingora_cache::HitHandler,
        is_fresh: bool,
        ctx: &mut Self::CTX,
    ) -> PingoraResult<Option<pingora_cache::ForcedFreshness>> {
        ctx.cache_status = if is_fresh {
            CacheStatus::Hit
        } else {
            CacheStatus::Stale
        };
        Ok(None)
    }

    #[cfg(feature = "cache")]
    fn response_cache_filter(
        &self,
        session: &Session,
        resp: &ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> PingoraResult<pingora_cache::RespCacheable> {
        let Some(ref snap) = ctx.snapshot else {
            return Ok(pingora_cache::RespCacheable::Uncacheable(
                pingora_cache::NoCacheReason::NeverEnabled,
            ));
        };
        let (Some(sid), Some(lid)) = (ctx.matched_server, ctx.matched_location) else {
            return Ok(pingora_cache::RespCacheable::Uncacheable(
                pingora_cache::NoCacheReason::NeverEnabled,
            ));
        };
        let Some(route_ext) = snap.server_ext(sid).and_then(|s| s.route(lid)) else {
            return Ok(pingora_cache::RespCacheable::Uncacheable(
                pingora_cache::NoCacheReason::NeverEnabled,
            ));
        };
        let Some(ref zone) = route_ext.cache_zone else {
            return Ok(pingora_cache::RespCacheable::Uncacheable(
                pingora_cache::NoCacheReason::NeverEnabled,
            ));
        };

        // NGN-SEC-003: Enforce RFC 9111 shared-cache safety (`Set-Cookie`, `Vary: *`,
        // `Cache-Control: private|no-store|no-cache|max-age=0|s-maxage=0`, `Pragma: no-cache`,
        // expired `Expires`) AND `proxy_no_cache`!
        // Never cache unbuffered streams (SSE / `X-Accel-Buffering: no`) or non-cacheable RFC 9111 responses.
        if ctx.unbuffered_stream || ctx.request_no_cache || !is_rfc9111_response_cacheable(resp) {
            return Ok(pingora_cache::RespCacheable::Uncacheable(
                pingora_cache::NoCacheReason::OriginNotCache,
            ));
        }
        if !route_ext.no_cache.is_empty() {
            let req_hdrs = collect_request_headers(session.req_header());
            let up_hdrs = collect_response_headers(resp);
            let mut var_ctx = make_var_ctx!(self, session, ctx, &req_hdrs);
            var_ctx.upstream_headers = &up_hdrs;
            let mut var_eng = VarEngine::new(snap.router.var_tables(), &var_ctx, &mut ctx.vars);
            if route_ext
                .no_cache
                .iter()
                .any(|tpl| is_nginx_truthy(&var_eng.render_string(tpl)))
            {
                return Ok(pingora_cache::RespCacheable::Uncacheable(
                    pingora_cache::NoCacheReason::OriginNotCache,
                ));
            }
        }

        let status = resp.status.as_u16();
        let ttl = if let Some(ref pol) = route_ext.cache_policy {
            pol.resolve_ttl(status)
        } else {
            resolve_cache_ttl(status, &route_ext.cache_valid)
        };
        let Some(ttl) = ttl else {
            return Ok(pingora_cache::RespCacheable::Uncacheable(
                pingora_cache::NoCacheReason::OriginNotCache,
            ));
        };

        if let Some(ref raw_key) = ctx.cache_raw_key {
            let mut ck = zone.build_cache_key(raw_key);
            if let Some(vary_hash) = compute_vary_hash(&resp.headers, session.req_header()) {
                ck.set_variance_key(vary_hash);
            }
            zone.record_admitted_cache_key(raw_key, &ck);
        }

        let now = SystemTime::now();
        let fresh_until = now + ttl;
        let (stale_err_secs, stale_upd_secs) = route_ext.cache_policy.as_ref().map_or_else(
            || {
                let s = if route_ext.cache_use_stale.is_empty() {
                    0
                } else {
                    300
                };
                (s, s)
            },
            |pol| {
                (
                    pol.use_stale.stale_if_error_secs(),
                    pol.use_stale.stale_while_revalidate_secs(),
                )
            },
        );
        let meta = pingora_cache::CacheMeta::new(
            fresh_until,
            now,
            stale_err_secs,
            stale_upd_secs,
            resp.clone(),
        );
        Ok(pingora_cache::RespCacheable::Cacheable(meta))
    }

    #[cfg(feature = "cache")]
    fn should_serve_stale(
        &self,
        _session: &mut Session,
        ctx: &mut Self::CTX,
        error: Option<&Error>,
    ) -> bool {
        let Some(ref snap) = ctx.snapshot else {
            return false;
        };
        let Some(route_ext) = ctx
            .matched_server
            .and_then(|sid| snap.server_ext(sid))
            .and_then(|s| ctx.matched_location.and_then(|lid| s.route(lid)))
        else {
            return false;
        };
        if let Some(ref pol) = route_ext.cache_policy {
            return pol.use_stale.should_serve_stale_error(error);
        }
        false
    }

    async fn upstream_peer(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> PingoraResult<Box<HttpPeer>> {
        ctx.active_upstream_conn = None;

        let Some(snap) = ctx.snapshot.clone() else {
            return Err(Error::explain(
                ErrorType::InternalError,
                "missing RuntimeSnapshot in upstream_peer",
            ));
        };
        let Some(resolved) = ctx.resolved_proxy_pass.clone() else {
            return Err(Error::explain(
                ErrorType::HTTPStatus(502),
                "no upstream target resolved for location",
            ));
        };

        let route_ext = ctx
            .matched_server
            .and_then(|sid| snap.server_ext(sid))
            .and_then(|s| ctx.matched_location.and_then(|lid| s.route(lid)));

        // Enable Pingora retry buffering when `proxy_next_upstream` may replay body on retry.
        if let Some(r_ext) = route_ext
            && r_ext.proxy_request_buffering
            && !r_ext.retry_policy.disabled
            && !ctx.valid_h1_upgrade_requested
            && r_ext
                .retry_policy
                .can_retry_method(&session.req_header().method)
        {
            session.as_downstream_mut().enable_retry_buffering();
        }

        let tls = resolved.scheme.is_tls();
        let default_port: u16 = if tls { 443 } else { 80 };

        let pool_id = ctx
            .upstream_id
            .or_else(|| snap.upstream_ids_by_name.get(&resolved.authority).copied());

        let (peer_sock, default_host) = if let Some(uid) = pool_id
            && let Some(pool) = snap.upstream(uid)
        {
            ctx.upstream_name = Some(pool.name.clone());
            let hash_key_owned =
                self.evaluate_hash_key_for_upstream(session, ctx, &snap, uid, None);
            let select_in = PeerSelectInput {
                client_ip: ctx.client_ip,
                hash_key: hash_key_owned.as_deref().map(str::as_bytes),
                attempted_addrs: &ctx.upstream_addrs,
            };

            let Some(conn_guard) = pool.select_peer(&select_in) else {
                return Err(Error::explain(
                    ErrorType::HTTPStatus(502),
                    "no healthy upstream peers available",
                ));
            };

            let Some(sock) = conn_guard.peer().socket_addr.clone() else {
                return Err(Error::explain(
                    ErrorType::HTTPStatus(502),
                    "selected upstream peer has unresolved address",
                ));
            };
            let addr_label = conn_guard.peer().addr_str.clone();
            ctx.upstream_addrs.push(addr_label);
            ctx.active_upstream_conn = Some(conn_guard);

            let (host_only, _) = split_authority_host_port(&resolved.authority, default_port);
            (sock, host_only)
        } else {
            ctx.upstream_name = Some(resolved.authority.clone());
            let (parsed_sock, _) = parse_peer_socket_addr(&resolved.authority);
            if let Some(sock) = parsed_sock {
                // NGN-SEC-005: Reject dynamic `proxy_pass` resolving to Unix domain sockets or SSRF CIDRs!
                if resolved.is_dynamic_host {
                    match &sock {
                        PingoraSocketAddr::Inet(inet) => {
                            if check_ssrf_cidrs(
                                &resolved.authority,
                                inet.ip(),
                                &snap.upstream_deny_cidrs,
                            )
                            .is_err()
                            {
                                return Err(Error::explain(
                                    ErrorType::HTTPStatus(502),
                                    "dynamic proxy_pass target denied by upstream_deny_cidrs",
                                ));
                            }
                        }
                        #[cfg(unix)]
                        PingoraSocketAddr::Unix(_) => {
                            return Err(Error::explain(
                                ErrorType::HTTPStatus(502),
                                "dynamic proxy_pass to unix domain socket is forbidden",
                            ));
                        }
                    }
                }
                ctx.upstream_addrs.push(resolved.authority.clone());
                let (host_only, _) = split_authority_host_port(&resolved.authority, default_port);
                (sock, host_only)
            } else {
                let (host_part, port_part) =
                    split_authority_host_port(&resolved.authority, default_port);
                let deny_slice: &[ipnet::IpNet] = if resolved.is_dynamic_host {
                    &snap.upstream_deny_cidrs
                } else {
                    &[]
                };
                let (ips, _) = snap
                    .dns_resolver
                    .resolve_host(&host_part, deny_slice)
                    .await
                    .map_err(|_| {
                        self.telemetry
                            .metrics
                            .record_dns_lookup_error(&resolved.authority);
                        Error::explain(
                            ErrorType::HTTPStatus(502),
                            "dynamic upstream DNS resolution or SSRF check failed",
                        )
                    })?;
                let Some(&first_ip) = ips.first() else {
                    return Err(Error::explain(
                        ErrorType::HTTPStatus(502),
                        "DNS returned empty address list",
                    ));
                };
                let inet = InetSocketAddr::new(first_ip, port_part);
                ctx.upstream_addrs.push(inet.to_string());
                (PingoraSocketAddr::Inet(inet), host_part)
            }
        };

        ctx.upstream_tries = ctx.upstream_tries.saturating_add(1);
        ctx.upstream_start = Some(Instant::now());

        // NGN-SEC-030: Resolve SNI/verification hostname (`proxy_ssl_server_name` + `$var`
        // expansion in `proxy_ssl_name`/`grpc_ssl_name`), always keeping a non-empty hostname
        // whenever `proxy_ssl_verify on;` so Pingora never disables TLS verification!
        let expanded_ssl_name = if let Some(r_ext) = route_ext
            && let Some(ref name_tpl) = r_ext.proxy_ssl_name_template
        {
            let owned_hdrs = if name_tpl.needs_req_headers() {
                collect_request_headers(session.req_header())
            } else {
                Vec::new()
            };
            let var_ctx = make_var_ctx!(self, session, ctx, &owned_hdrs);
            let mut var_eng = VarEngine::new(snap.router.var_tables(), &var_ctx, &mut ctx.vars);
            let val = var_eng.render_string(name_tpl);
            let trimmed = val.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        } else {
            route_ext
                .and_then(|r| r.proxy_ssl.name.clone())
                .filter(|s| !s.trim().is_empty())
        };

        let configured_sni = if tls
            && let Some(r_ext) = route_ext
            && !r_ext.proxy_ssl.server_name
            && !r_ext.proxy_ssl.verify
        {
            // `proxy_ssl_server_name off;` with `proxy_ssl_verify off;`: omit TLS SNI extension.
            String::new()
        } else {
            expanded_ssl_name.unwrap_or_else(|| {
                if default_host.is_empty() {
                    "localhost".to_owned()
                } else {
                    default_host
                }
            })
        };

        let mut peer = HttpPeer::new(peer_sock, tls, configured_sni);
        if let Some(r_ext) = route_ext {
            peer.options.connection_timeout = Some(r_ext.connect_timeout);
            peer.options.read_timeout = Some(r_ext.read_timeout);
            peer.options.write_timeout = Some(r_ext.write_timeout);
            peer.options.verify_cert = r_ext.proxy_ssl.verify;
            peer.options.verify_hostname = r_ext.proxy_ssl.verify;
            if r_ext.proxy_protocol {
                peer.options.custom_l4 = Some(Arc::new(OutboundProxyProtocolL4 {
                    src_addr: ctx.outbound_pp_src,
                    dst_addr: ctx.outbound_pp_dst,
                    connect_timeout: r_ext.connect_timeout,
                }));
            }
            #[cfg(any(feature = "tls-openssl", feature = "tls-rustls"))]
            {
                if let Some(ref ca) = r_ext.proxy_ssl_ca {
                    peer.options.ca = Some(Arc::clone(ca));
                }
                if let Some(ref ck) = r_ext.proxy_ssl_client_cert_key {
                    peer.client_cert_key = Some(Arc::clone(ck));
                }
            }
            if r_ext.upstream_h2 {
                peer.options.alpn = ALPN::H2;
            } else {
                peer.options.alpn = ALPN::H1;
            }
        }
        if let Some(uid) = pool_id
            && let Some(pool) = snap.upstream(uid)
            && let Some(ka_idle) = pool.config.keepalive_timeout
        {
            peer.options.idle_timeout = Some(ka_idle.as_duration());
        }

        Ok(Box::new(peer))
    }

    async fn connected_to_upstream(
        &self,
        _session: &mut Session,
        _reused: bool,
        _peer: &HttpPeer,
        #[cfg(unix)] _fd: std::os::unix::io::RawFd,
        #[cfg(windows)] _sock: std::os::windows::io::RawSocket,
        _digest: Option<&Digest>,
        ctx: &mut Self::CTX,
    ) -> PingoraResult<()> {
        if let Some(started) = ctx.upstream_start {
            let conn_dur = started.elapsed();
            ctx.upstream_connect_elapsed = Some(conn_dur);
            ctx.upstream_connect_time_str = format_duration_secs(conn_dur);
        }
        Ok(())
    }

    async fn upstream_request_filter(
        &self,
        session: &mut Session,
        upstream_request: &mut RequestHeader,
        ctx: &mut Self::CTX,
    ) -> PingoraResult<()> {
        let Some(snap) = ctx.snapshot.clone() else {
            return Ok(());
        };
        refresh_dynamic_time_vars(ctx);

        let route_ext_opt = ctx
            .matched_server
            .and_then(|sid| snap.server_ext(sid))
            .and_then(|s| ctx.matched_location.and_then(|lid| s.route(lid)));

        // Honor `proxy_pass_request_headers off;` by clearing client request headers before
        // applying explicit `proxy_set_header` / `grpc_set_header` / `Host` / tracing headers.
        if route_ext_opt.is_some_and(|r| !r.proxy_pass_request_headers) {
            let preserve_cl = route_ext_opt.is_some_and(|r| r.proxy_pass_request_body);
            let keys_to_remove: SmallVec<[HeaderName; 16]> = upstream_request
                .headers
                .keys()
                .filter(|k| {
                    !preserve_cl || (*k != header::CONTENT_LENGTH && *k != header::CONTENT_TYPE)
                })
                .cloned()
                .collect();
            for k in keys_to_remove {
                upstream_request.remove_header(&k);
            }
        }

        if route_ext_opt.is_some_and(|r| !r.proxy_pass_request_body) {
            upstream_request.remove_header(&header::TRANSFER_ENCODING);
            let _ = upstream_request.insert_header(header::CONTENT_LENGTH, "0");
        }

        // 1. NGN-SEC-011: Apply 16-case `proxy_pass` URI transformation, failing closed (`400`) on invalid URI!
        if let Some(ref uri_bytes) = ctx.rewritten_uri {
            let parsed_uri = http::Uri::try_from(uri_bytes.as_ref()).map_err(|_| {
                Error::explain(
                    ErrorType::HTTPStatus(400),
                    "rejected invalid rewritten upstream URI",
                )
            })?;
            upstream_request.set_uri(parsed_uri);
        }

        // 2. NGN-SEC-021: Strip RFC 9110 standard hop-by-hop headers AND all custom headers nominated
        // inside any `Connection` header (protecting `Host`, `Content-Length`, `Content-Type`)!
        let nominated = collect_connection_nominated_headers(&upstream_request.headers, true);
        for nom in &nominated {
            upstream_request.remove_header(nom);
        }
        for hop in [
            "keep-alive",
            "proxy-authenticate",
            "proxy-authorization",
            "proxy-connection",
            "te",
            "trailer",
            "transfer-encoding",
        ] {
            upstream_request.remove_header(hop);
        }
        let permit_h1_upgrade =
            ctx.valid_h1_upgrade_requested && !session.as_downstream().is_http2();
        if permit_h1_upgrade {
            let _ = upstream_request.insert_header(header::CONNECTION, "upgrade");
        } else {
            upstream_request.remove_header(&header::UPGRADE);
            upstream_request.remove_header(&header::CONNECTION);
        }

        let route_sets_host = route_ext_opt.is_some_and(|r| r.sets_host_header);

        // 3. Default `Host` to upstream authority unless `proxy_set_header Host ...` explicitly overrides it
        if !route_sets_host && let Some(ref resolved) = ctx.resolved_proxy_pass {
            let is_unix = resolved
                .authority
                .get(..5)
                .is_some_and(|p| p.eq_ignore_ascii_case("unix:"));
            if !is_unix && validate_and_normalize_host(&resolved.authority).is_err() {
                return Err(Error::explain(
                    ErrorType::HTTPStatus(400),
                    "rejected invalid upstream Host authority",
                ));
            }
            if upstream_request
                .insert_header(header::HOST, &resolved.authority)
                .is_err()
            {
                return Err(Error::explain(
                    ErrorType::HTTPStatus(400),
                    "rejected invalid upstream Host header",
                ));
            }
        }

        // 4. NGN-SEC-056: Apply `proxy_set_header` + `grpc_set_header` templates via
        // `HeaderTemplate::resolve_value`, failing closed with `400 Bad Request` on
        // `ResolvedHeaderValue::InvalidBytes` and blocking `Upgrade` / `Connection: upgrade`
        // injection on non-upgrade or HTTP/2 requests!
        let grpc_headers: &[HeaderTemplate] =
            route_ext_opt.map_or(&[], |r| r.grpc_set_headers.as_ref());
        if let (Some(sid), Some(lid)) = (ctx.matched_server, ctx.matched_location)
            && let Some(c_srv) = snap.router.server(sid)
            && let Some(c_loc) = c_srv.location(lid)
            && (!c_loc.proxy_set_headers.is_empty()
                || !grpc_headers.is_empty()
                || !ctx.extra_proxy_set_headers.is_empty())
        {
            let needs_req_hdrs = !ctx.extra_proxy_set_headers.is_empty()
                || route_ext_opt.is_some_and(|r| r.proxy_templates_need_req_headers);
            let extra_proxy_templates = if ctx.extra_proxy_set_headers.is_empty() {
                Vec::new()
            } else {
                ctx.extra_proxy_set_headers.clone()
            };
            let req_headers_owned = if needs_req_hdrs {
                collect_request_headers(session.req_header())
            } else {
                Vec::new()
            };
            let var_ctx = make_var_ctx!(self, session, ctx, &req_headers_owned);
            let mut var_eng = VarEngine::new(snap.router.var_tables(), &var_ctx, &mut ctx.vars);
            let mut scratch = BytesMut::new();

            for tmpl in c_loc
                .proxy_set_headers
                .iter()
                .chain(grpc_headers.iter())
                .chain(extra_proxy_templates.iter())
            {
                let hdr_name = tmpl.name();
                if hdr_name == header::UPGRADE && !permit_h1_upgrade {
                    upstream_request.remove_header(&header::UPGRADE);
                    continue;
                }
                match tmpl.resolve_value(&mut scratch, |vr, out| var_eng.resolve_into(vr, out)) {
                    ResolvedHeaderValue::Empty => {
                        upstream_request.remove_header(hdr_name);
                    }
                    ResolvedHeaderValue::Value(hv) => {
                        if hdr_name == header::CONNECTION
                            && !permit_h1_upgrade
                            && hv
                                .to_str()
                                .ok()
                                .is_some_and(|s| s.to_ascii_lowercase().contains("upgrade"))
                        {
                            upstream_request.remove_header(&header::CONNECTION);
                            continue;
                        }
                        if hdr_name == header::HOST {
                            let valid_host = hv
                                .to_str()
                                .ok()
                                .and_then(|s| validate_and_normalize_host(s).ok())
                                .is_some();
                            if !valid_host {
                                return Err(Error::explain(
                                    ErrorType::HTTPStatus(400),
                                    "rejected invalid evaluated upstream Host header",
                                ));
                            }
                        }
                        if upstream_request
                            .insert_header(hdr_name.clone(), hv)
                            .is_err()
                        {
                            return Err(Error::explain(
                                ErrorType::HTTPStatus(400),
                                "rejected invalid upstream header",
                            ));
                        }
                    }
                    ResolvedHeaderValue::InvalidBytes => {
                        return Err(Error::explain(
                            ErrorType::HTTPStatus(400),
                            "rejected invalid control bytes in evaluated proxy_set_header value",
                        ));
                    }
                }
            }
        }

        validate_upstream_host_header(upstream_request, ctx.resolved_proxy_pass.as_ref())?;

        // NGN-AUDIT-014: Strip upstream `Accept-Encoding` when outbound WAF is active so origin
        // responses arrive as inspectable plaintext instead of opaque compressed payloads.
        let waf_pol = snap.waf.policy_for(
            ctx.matched_server.map_or(0, |s| s.0 as usize),
            route_ext_opt.map(|r| r.waf_location_index),
        );
        let effective_waf_mode = ctx.waf_mode_override.unwrap_or(waf_pol.config.mode);
        if effective_waf_mode != WafMode::Off {
            upstream_request.remove_header(&header::ACCEPT_ENCODING);
        }

        // 5. Inject `$request_id` and W3C `traceparent` / `tracestate`
        if !upstream_request.headers.contains_key("x-request-id") {
            let req_id = ctx.ensure_request_id(&self.telemetry, session);
            let _ = upstream_request.insert_header("x-request-id", req_id.as_str());
        }
        let tp = ctx
            .traceparent_out
            .unwrap_or_else(|| self.telemetry.tracer.generate_fast_traceparent());
        let _ = upstream_request.insert_header(TRACEPARENT_HEADER, tp.as_str());
        if let Some(ref ts) = ctx.tracestate_out {
            let _ = upstream_request.insert_header(TRACESTATE_HEADER, ts.as_str());
        }

        Ok(())
    }

    async fn upstream_response_filter(
        &self,
        session: &mut Session,
        upstream_response: &mut ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> PingoraResult<()> {
        if let Some(started) = ctx.upstream_start {
            let elapsed = started.elapsed();
            ctx.upstream_elapsed = Some(elapsed);
            ctx.upstream_header_elapsed = Some(elapsed);
            ctx.upstream_response_time_str = format_duration_secs(elapsed);
            ctx.upstream_header_time_str = ctx.upstream_response_time_str;
        }

        let status = upstream_response.status.as_u16();
        push_upstream_status(ctx, status);

        // CVE-2026-2833 / RUSTSEC-2026-0033 Strict Upgrade Defense:
        // An upstream `101 Switching Protocols` response is ONLY permitted when downstream sent
        // an authorized HTTP/1.1 `Upgrade` request AND upstream includes `Upgrade` + `Connection: upgrade`.
        if status == 101 {
            let has_upgrade_hdr = upstream_response.headers.contains_key(header::UPGRADE);
            let conn_is_upgrade = upstream_response
                .headers
                .get_all(header::CONNECTION)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .any(|s| {
                    s.split(',')
                        .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
                });
            if !ctx.valid_h1_upgrade_requested
                || session.as_downstream().is_http2()
                || !has_upgrade_hdr
                || !conn_is_upgrade
            {
                return Err(Error::explain(
                    ErrorType::InvalidHTTPHeader,
                    "rejected unsolicited or malformed upstream 101 Switching Protocols response (CVE-2026-2833)",
                ));
            }
        } else {
            // NGN-SEC-021: Strip any `Connection`-nominated headers and hop-by-hop headers on non-101 responses.
            let nominated = collect_connection_nominated_headers(&upstream_response.headers, false);
            for nom in &nominated {
                upstream_response.remove_header(nom);
            }
            for hop in [
                "upgrade",
                "connection",
                "keep-alive",
                "proxy-connection",
                "te",
                "trailer",
                "transfer-encoding",
            ] {
                upstream_response.remove_header(hop);
            }
        }

        let Some(snap) = ctx.snapshot.clone() else {
            return Ok(());
        };
        let route_ext = ctx
            .matched_server
            .and_then(|sid| snap.server_ext(sid))
            .and_then(|s| ctx.matched_location.and_then(|lid| s.route(lid)));

        let is_fail_status = route_ext.is_some_and(|r| r.retry_policy.should_retry_status(status));
        if let Some(ref conn_guard) = ctx.active_upstream_conn {
            if is_fail_status {
                conn_guard.peer().record_passive_failure();
            } else if status < 500 {
                conn_guard.peer().record_passive_success();
            }
        }

        // Real `proxy_next_upstream` / `grpc_next_upstream` HTTP status retry BEFORE downstream headers flush!
        if let Some(r_ext) = route_ext
            && is_fail_status
            && r_ext
                .retry_policy
                .can_retry_method(&session.req_header().method)
            && (r_ext.proxy_request_buffering
                || (!request_may_have_body(session.req_header()) && ctx.body_bytes_received == 0))
            && !session.as_downstream().retry_buffer_truncated()
            && has_remaining_retry_budget(&snap, ctx, &r_ext.retry_policy)
        {
            ctx.active_upstream_conn = None;
            let mut retry_err = Error::explain(
                ErrorType::HTTPStatus(status),
                format!("proxy_next_upstream retrying status {status}"),
            );
            retry_err.set_retry(true);
            return Err(retry_err);
        }

        ctx.upstream_resp_headers = collect_response_headers(upstream_response);

        let is_x_accel_no = has_x_accel_no_buffering(&upstream_response.headers);
        let is_sse_resp = is_sse_content_type(
            upstream_response
                .headers
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
        );
        if is_x_accel_no || is_sse_resp {
            ctx.unbuffered_stream = true;
            let is_head_req = session.req_header().method == http::Method::HEAD;
            if !is_head_req && status >= 200 && status != 204 && status != 304 {
                // Force chunked/unbuffered framing instead of fixed `Content-Length` so Pingora's
                // HTTP/1.1 `L4Stream` `BufWriter` flushes every SSE chunk immediately.
                upstream_response.remove_header(&header::CONTENT_LENGTH);
            }
        }

        if let Some(r_ext) = route_ext {
            for hidden in r_ext.hide_headers.iter() {
                if !r_ext.pass_headers.contains(hidden) {
                    upstream_response.remove_header(hidden);
                }
            }

            // Apply `proxy_redirect` rules (`Off`, `Default`, `Exact`, `Regex`) to `Location` and `Refresh`.
            if !r_ext.proxy_redirect_rules.is_empty() {
                let srv_ext = ctx.matched_server.and_then(|sid| snap.server_ext(sid));
                refresh_dynamic_time_vars(ctx);
                let redir_host = if !ctx.normalized_host.is_empty() {
                    ctx.normalized_host.clone()
                } else {
                    session
                        .req_header()
                        .headers
                        .get(header::HOST)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("localhost")
                        .to_owned()
                };
                let redir_port = if !ctx.server_port_str.as_str().is_empty() {
                    ctx.server_port_str.as_str().parse::<u16>().ok()
                } else {
                    self.listener_port_str().parse::<u16>().ok()
                };
                let redir_scheme = self.scheme_str(ctx);
                let primary_srv_name = srv_ext.map_or("", |s| s.metrics_label.as_ref());
                let redir_opts = RedirectUrlOptions {
                    absolute_redirect: r_ext.absolute_redirect,
                    port_in_redirect: r_ext.port_in_redirect,
                    server_name_in_redirect: r_ext.server_name_in_redirect,
                    scheme: redir_scheme,
                    host: Some(redir_host.as_str()),
                    server_name: (!primary_srv_name.is_empty()).then_some(primary_srv_name),
                    server_port: redir_port,
                };
                let req_headers_owned = collect_request_headers(session.req_header());
                let var_ctx = make_var_ctx!(self, session, ctx, &req_headers_owned);
                let mut var_eng = VarEngine::new(snap.router.var_tables(), &var_ctx, &mut ctx.vars);
                apply_proxy_redirect_rules(
                    upstream_response,
                    &r_ext.proxy_redirect_rules,
                    &redir_opts,
                    &mut var_eng,
                );
            }

            // Apply `proxy_cookie_domain`, `proxy_cookie_path`, and `proxy_cookie_flags` on `Set-Cookie`.
            if !r_ext.proxy_cookie_domains.is_empty()
                || !r_ext.proxy_cookie_paths.is_empty()
                || !r_ext.proxy_cookie_flags.is_empty()
            {
                let req_headers_owned = collect_request_headers(session.req_header());
                refresh_dynamic_time_vars(ctx);
                let var_ctx = make_var_ctx!(self, session, ctx, &req_headers_owned);
                let mut var_eng = VarEngine::new(snap.router.var_tables(), &var_ctx, &mut ctx.vars);
                apply_proxy_cookie_rewrites(
                    upstream_response,
                    &r_ext.proxy_cookie_domains,
                    &r_ext.proxy_cookie_paths,
                    &r_ext.proxy_cookie_flags,
                    &mut var_eng,
                );
            }
        }

        Ok(())
    }

    async fn response_filter(
        &self,
        session: &mut Session,
        upstream_response: &mut ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> PingoraResult<()> {
        let Some(snap) = ctx.snapshot.clone() else {
            return Ok(());
        };

        if let Some(override_code) = ctx.error_page_status_override
            && let Ok(sc) = http::StatusCode::from_u16(override_code)
        {
            let _ = upstream_response.set_status(sc);
        }

        let upstream_code = upstream_response.status.as_u16();
        if upstream_code >= 300
            && !ctx.error_page_handled
            && let Some(sid) = ctx.matched_server
            && let Some(srv_ext) = snap.server_ext(sid)
            && let Some(route_ext) = ctx.matched_location.and_then(|lid| srv_ext.route(lid))
            && route_ext.proxy_intercept_errors
            && let Some(ep) = Self::find_matching_error_page(&snap, ctx, upstream_code)
            && let Some(c_srv) = snap.router.server(sid)
        {
            let target_loc_id = if ep.target.starts_with('@') {
                c_srv
                    .location_router
                    .match_named(&ep.target)
                    .map(|m| m.location_id)
            } else {
                let (p, _) = ep
                    .target
                    .split_once('?')
                    .unwrap_or((ep.target.as_str(), ""));
                normalize_path(p, snap.router.merge_slashes())
                    .ok()
                    .and_then(|np| {
                        c_srv
                            .location_router
                            .match_location(&np)
                            .map(|m| m.location_id)
                    })
            };
            if let Some(tid) = target_loc_id
                && let Some(target_loc) = c_srv.location(tid)
            {
                ctx.error_page_handled = true;
                ctx.matched_location = Some(tid);
                let final_code = ep.response_code.unwrap_or(upstream_code);
                let phase = {
                    let var_ctx = make_var_ctx!(self, session, ctx, &[]);
                    let mut var_eng =
                        VarEngine::new(snap.router.var_tables(), &var_ctx, &mut ctx.vars);
                    target_loc.rewrite_phase.execute(&mut var_eng)
                };
                if phase.invalid_uri.is_none() {
                    ctx.extra_add_headers.extend(phase.extra_add_headers);
                    if let Some(mut ret) = phase.return_action {
                        ret.status = if ep.response_code.is_some() {
                            final_code
                        } else {
                            ret.status
                        };
                        if let Ok(sc) = http::StatusCode::from_u16(ret.status) {
                            let _ = upstream_response.set_status(sc);
                        }
                        upstream_response.remove_header("transfer-encoding");
                        upstream_response.remove_header(&header::CONTENT_ENCODING);
                        if let Some(ref loc_url) = ret.location
                            && let Ok(hv) = HeaderValue::from_str(loc_url)
                        {
                            let _ = upstream_response.insert_header(header::LOCATION, hv);
                        }
                        let new_body = Bytes::from(ret.body.unwrap_or_default());
                        if !new_body.is_empty() {
                            let default_ct = Self::active_mime_scope(&snap, ctx).2;
                            let _ =
                                upstream_response.insert_header(header::CONTENT_TYPE, default_ct);
                        }
                        let _ = upstream_response.set_content_length(new_body.len());
                        ctx.intercepted_error_active = true;
                        ctx.intercepted_error_body = Some(new_body);
                    }
                }
            }
        }

        let policy = Self::active_response_policy(&snap, ctx);
        let cache_hdr = ctx.cache_status.as_header_str();

        if let Some(cs_str) = cache_hdr
            && let Some(route_ext) = ctx
                .matched_server
                .and_then(|sid| snap.server_ext(sid))
                .and_then(|s| ctx.matched_location.and_then(|lid| s.route(lid)))
            && let Some(ref zone) = route_ext.cache_zone
        {
            route_ext
                .metrics
                .record_cache_request(&self.telemetry.metrics, &zone.name, cs_str);
        }

        let mut scratch = String::new();
        if policy.has_dynamic_headers() {
            let dyn_vars = self.resolve_dynamic_policy_vars(session, ctx, &snap, policy);
            let status_str = upstream_response.status.as_u16().to_string();
            let cache_status_str = cache_hdr.unwrap_or("");
            let up_addr_str = ctx.upstream_addrs.last().cloned().unwrap_or_default();

            policy.apply_headers(
                upstream_response,
                cache_hdr,
                &mut scratch,
                &|var| match var {
                    "status" => Some(Cow::Borrowed(status_str.as_str())),
                    "upstream_cache_status" => Some(Cow::Borrowed(cache_status_str)),
                    "upstream_addr" => Some(Cow::Borrowed(up_addr_str.as_str())),
                    _ => dyn_vars
                        .iter()
                        .find(|(k, _)| k == var)
                        .map(|(_, v)| Cow::Borrowed(v.as_str())),
                },
            );
        } else {
            policy.apply_headers(upstream_response, cache_hdr, &mut scratch, &|_| None);
        }
        if let Ok(extra_hdrs) =
            self.eval_extra_add_headers(session, ctx, &snap, upstream_response.status.as_u16())
        {
            for (k, v) in extra_hdrs {
                let _ = upstream_response.append_header(k, v);
            }
        }

        let srv_ext_opt = ctx.matched_server.and_then(|sid| snap.server_ext(sid));
        let route_ext_opt =
            srv_ext_opt.and_then(|s| ctx.matched_location.and_then(|lid| s.route(lid)));

        // Inject `Alt-Svc` header advertising HTTP/3 (`http3 on;` + QUIC listener) if not already set.
        if let Some(srv_ext) = srv_ext_opt
            && let Some(ref alt_svc_hv) = srv_ext.http3_alt_svc
            && !upstream_response.headers.contains_key("alt-svc")
        {
            let _ = upstream_response.insert_header("alt-svc", alt_svc_hv.clone());
        }

        // Run Wasm `proxy_on_http_response_headers` plugins via `spawn_blocking` (`NGN-AUDIT-037`).
        if let Some(wasm_list) = route_ext_opt
            .map(|r| r.wasm_filters.as_ref())
            .filter(|w| !w.is_empty())
            .or_else(|| srv_ext_opt.map(|s| s.wasm_filters.as_ref()))
            && !wasm_list.is_empty()
        {
            let mut hdrs = collect_response_headers(upstream_response);
            let mut local_override: Option<crate::wasm::WasmLocalResponse> = None;
            for plugin in wasm_list {
                match plugin.run_response_headers_async(&mut hdrs).await {
                    Ok(exec) => match exec.outcome {
                        crate::wasm::WasmFilterOutcome::Continue => {}
                        crate::wasm::WasmFilterOutcome::Pause => break,
                        crate::wasm::WasmFilterOutcome::LocalResponse(local) => {
                            local_override = Some(local);
                            break;
                        }
                    },
                    Err(err) => {
                        tracing::warn!(error = %err, "wasm response filter failed; failing closed 502");
                        return Err(Error::explain(
                            ErrorType::HTTPStatus(502),
                            "wasm response filter failed",
                        ));
                    }
                }
            }
            if let Some(local) = local_override {
                let existing_keys: SmallVec<[HeaderName; 16]> =
                    upstream_response.headers.keys().cloned().collect();
                for k in existing_keys {
                    upstream_response.remove_header(&k);
                }
                if let Ok(sc) = http::StatusCode::from_u16(local.status_code) {
                    let _ = upstream_response.set_status(sc);
                }
                for (k, v) in &local.headers {
                    if k.eq_ignore_ascii_case("transfer-encoding")
                        || k.eq_ignore_ascii_case("content-length")
                        || k.eq_ignore_ascii_case("content-encoding")
                    {
                        continue;
                    }
                    if let (Ok(hn), Ok(hv)) = (
                        HeaderName::from_bytes(k.as_bytes()),
                        HeaderValue::from_str(v),
                    ) {
                        let _ = upstream_response.append_header(hn, hv);
                    }
                }
                let _ = upstream_response.set_content_length(local.body.len());
                ctx.intercepted_error_active = true;
                ctx.intercepted_error_body = Some(Bytes::from(local.body));
            } else {
                apply_mutated_response_headers(upstream_response, &hdrs);
            }
        }

        if !ctx.htaccess_response_headers.is_empty() {
            crate::htaccess::apply_htaccess_header_ops(
                upstream_response,
                upstream_response.status.as_u16(),
                &ctx.htaccess_response_headers,
            );
        }

        let resp_status_pre = upstream_response.status.as_u16();
        let is_head_req = session.req_header().method == http::Method::HEAD;
        if !policy.add_trailers.is_empty()
            && session.as_downstream().is_http2()
            && !is_head_req
            && resp_status_pre >= 200
            && resp_status_pre != 204
            && resp_status_pre != 304
            && resp_status_pre != 101
        {
            let dyn_tr_vars = if policy.has_dynamic_headers() {
                self.resolve_dynamic_policy_vars(session, ctx, &snap, policy)
            } else {
                SmallVec::new()
            };
            let tr_pairs: SmallVec<[(HeaderName, HeaderValue); 4]> = policy
                .applicable_trailers(resp_status_pre, &|var| {
                    dyn_tr_vars
                        .iter()
                        .find(|(k, _)| k == var)
                        .map(|(_, v)| Cow::Borrowed(v.as_str()))
                })
                .into_iter()
                .filter(|(k, _)| {
                    !route_ext_opt
                        .is_some_and(|r| r.hide_headers.contains(k) && !r.pass_headers.contains(k))
                })
                .collect();
            CompiledResponsePolicy::insert_trailer_declaration_header(upstream_response, &tr_pairs);
        }

        // Capture sent response headers so `$sent_http_*` and outbound WAF see final headers.
        ctx.sent_resp_headers = collect_response_headers(upstream_response);

        let resp_status = upstream_response.status.as_u16();
        let resp_ct = upstream_response
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);

        let is_streaming_sse_or_no_buf = is_sse_content_type(resp_ct.as_deref())
            || has_x_accel_no_buffering(&upstream_response.headers);
        if is_streaming_sse_or_no_buf {
            ctx.unbuffered_stream = true;
            if !ctx.intercepted_error_active
                && !is_head_req
                && resp_status >= 200
                && resp_status != 204
                && resp_status != 304
            {
                upstream_response.remove_header(&header::CONTENT_LENGTH);
                if (policy.chunked_transfer_encoding || session.as_downstream().is_http2())
                    && upstream_response
                        .headers
                        .get(header::TRANSFER_ENCODING)
                        .is_none()
                {
                    upstream_response.set_version(http::Version::HTTP_11);
                    let _ = upstream_response.insert_header(header::TRANSFER_ENCODING, "chunked");
                }
            }
        }

        let eff_ssi = route_ext_opt
            .map(|r| &r.ssi)
            .or_else(|| srv_ext_opt.map(|s| &s.ssi));
        if !ctx.unbuffered_stream
            && !ctx.intercepted_error_active
            && resp_status != 101
            && !is_head_req
            && upstream_response
                .headers
                .get(header::CONTENT_ENCODING)
                .is_none()
            && let Some(ssi_cfg) = eff_ssi
            && ssi_cfg.enabled
            && resp_ct
                .as_deref()
                .is_some_and(|ct| crate::ssi::ssi_matches_content_type(ct, &ssi_cfg.types))
        {
            upstream_response.remove_header(&header::CONTENT_LENGTH);
            upstream_response.remove_header(&header::ETAG);
            upstream_response.remove_header(&header::ACCEPT_RANGES);
            ctx.ssi_response_buffer = Some(BytesMut::new());
        }

        // Initialize streaming `sub_filter` when Content-Type matches and response is uncompressed.
        if !ctx.intercepted_error_active
            && resp_status != 101
            && !is_head_req
            && upstream_response
                .headers
                .get(header::CONTENT_ENCODING)
                .is_none()
            && let Some(r_ext) = route_ext_opt
        {
            let runtime_opt: Option<Arc<SubFilterRuntime>> = if let Some(ref rt) = r_ext.sub_filter
            {
                Some(Arc::clone(rt))
            } else if !r_ext.dynamic_sub_filters.is_empty() {
                let req_headers_owned = collect_request_headers(session.req_header());
                refresh_dynamic_time_vars(ctx);
                let var_ctx = make_var_ctx!(self, session, ctx, &req_headers_owned);
                let mut var_eng = VarEngine::new(snap.router.var_tables(), &var_ctx, &mut ctx.vars);
                let expanded_rules: Vec<nginora_config::SubFilterRule> = r_ext
                    .dynamic_sub_filters
                    .iter()
                    .map(|(pat, repl_tpl)| nginora_config::SubFilterRule {
                        pattern: pat.as_ref().to_owned(),
                        replacement: var_eng.render_string(repl_tpl),
                    })
                    .collect();
                let sub_once = r_ext.sub_filter_once;
                let sub_types = r_ext.sub_filter_types.to_vec();
                tokio::task::spawn_blocking(move || {
                    SubFilterRuntime::compile(&expanded_rules, sub_once, &sub_types).map(Arc::new)
                })
                .await
                .ok()
                .flatten()
            } else {
                None
            };

            if let Some(rt) = runtime_opt
                && rt.is_eligible_content_type(resp_ct.as_deref())
            {
                rt.prepare_response_headers(upstream_response);
                ctx.response_sub_filter = Some(OwnedSubFilterStream::new(rt));
            }
        }

        // Initialize outbound WAF response inspection (`950xxx` SQL/stack-trace/PEM leak rules)
        // for textual responses when WAF is not `off`.
        if !ctx.intercepted_error_active && resp_status != 101 {
            let waf_pol = snap.waf.policy_for(
                ctx.matched_server.map_or(0, |s| s.0 as usize),
                route_ext_opt.map(|r| r.waf_location_index),
            );
            let effective_mode = ctx.waf_mode_override.unwrap_or(waf_pol.config.mode);
            if effective_mode != WafMode::Off && is_inspectable_response_ct(resp_ct.as_deref()) {
                ctx.outbound_waf_buffer = Some(BytesMut::new());
                ctx.outbound_waf_checked = false;
                ctx.outbound_waf_stream_bytes = 0;
                ctx.outbound_waf_score = 0;
                ctx.outbound_waf_headers_checked = false;
                ctx.outbound_waf_matched_rules.clear();
                ctx.pending_outbound_body.clear();
            }
        }

        if !ctx.unbuffered_stream
            && !ctx.intercepted_error_active
            && upstream_response.status.as_u16() != 101
        {
            let known_cl = upstream_response
                .headers
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<usize>().ok());
            let accept_enc = session
                .req_header()
                .headers
                .get(header::ACCEPT_ENCODING)
                .and_then(|v| v.to_str().ok());
            let comp_ext = route_ext_opt
                .map(|r| &r.compression_ext)
                .or_else(|| srv_ext_opt.map(|s| &s.compression_ext))
                .cloned()
                .unwrap_or_default();

            ctx.stream_compressor = policy
                .negotiate_compression(upstream_response, accept_enc, known_cl)
                .and_then(|enc| StreamCompressor::new(enc, policy.comp_level_for(enc, &comp_ext)));
        }

        if !policy.chunked_transfer_encoding && !session.as_downstream().is_http2() {
            upstream_response.remove_header(&header::TRANSFER_ENCODING);
            let has_body = !is_head_req
                && resp_status >= 200
                && resp_status != 204
                && resp_status != 304
                && resp_status != 101;
            if has_body
                && upstream_response
                    .headers
                    .get(header::CONTENT_LENGTH)
                    .is_none()
            {
                session.as_downstream_mut().set_keepalive(None);
            }
        }

        Ok(())
    }

    fn response_body_filter(
        &self,
        session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> PingoraResult<Option<Duration>> {
        if ctx.intercepted_error_active {
            if let Some(payload) = ctx.intercepted_error_body.take() {
                ctx.response_bytes_sent = payload.len() as u64;
                *body = Some(payload);
            } else {
                *body = Some(Bytes::new());
            }
            return Ok(None);
        }

        // Outbound WAF response body inspection (`950xxx` SQL/stack-trace/PEM leak detection, `NGN-AUDIT-014`).
        // - Buffered streams (`!ctx.unbuffered_stream`): hold `*body = None` until `>= 8 KiB` or `end_of_stream`.
        // - Unbuffered streams (`ctx.unbuffered_stream`, e.g. SSE / `X-Accel-Buffering: no`): inspect a rolling
        //   `<= 8 KiB` window per chunk immediately with ZERO hold, flushing clean chunks right away and aborting
        //   on any sensitive-data leak (`502`) before emitting the offending chunk.
        if !ctx.outbound_waf_checked && ctx.outbound_waf_buffer.is_some() && ctx.snapshot.is_some()
        {
            let unbuffered = ctx.unbuffered_stream;
            let mut should_eval = !unbuffered;
            let mut clear_waf_buf = false;

            if let Some(ref mut waf_buf) = ctx.outbound_waf_buffer {
                if unbuffered {
                    let incoming_bytes = body.as_deref().unwrap_or(&[]);
                    let mut appended = false;
                    if !incoming_bytes.is_empty() && ctx.outbound_waf_stream_bytes < 64 * 1024 {
                        let remaining = (64_usize.saturating_mul(1024))
                            .saturating_sub(ctx.outbound_waf_stream_bytes);
                        let take = incoming_bytes.len().min(remaining);
                        if let Some(slice) = incoming_bytes.get(..take)
                            && !slice.is_empty()
                        {
                            if slice.len() >= 8192 {
                                waf_buf.clear();
                                if let Some(tail) = slice.get(slice.len() - 8192..) {
                                    waf_buf.extend_from_slice(tail);
                                }
                            } else {
                                let overflow = waf_buf
                                    .len()
                                    .saturating_add(slice.len())
                                    .saturating_sub(8192);
                                if overflow > 0 {
                                    let drop_n = overflow.min(waf_buf.len());
                                    let _ = waf_buf.split_to(drop_n);
                                }
                                waf_buf.extend_from_slice(slice);
                            }
                            ctx.outbound_waf_stream_bytes =
                                ctx.outbound_waf_stream_bytes.saturating_add(take);
                            appended = true;
                        }
                    }
                    should_eval = appended || !ctx.outbound_waf_headers_checked;
                    if end_of_stream || ctx.outbound_waf_stream_bytes >= 64 * 1024 {
                        ctx.outbound_waf_checked = true;
                        clear_waf_buf = true;
                    }
                } else {
                    if let Some(chunk) = body.take() {
                        let avail = 64_usize.saturating_mul(1024).saturating_sub(waf_buf.len());
                        if avail > 0 {
                            let take = chunk.len().min(avail);
                            if let Some(slice) = chunk.get(..take) {
                                waf_buf.extend_from_slice(slice);
                            }
                        }
                        ctx.pending_outbound_body.extend_from_slice(&chunk);
                    }
                    if !end_of_stream && waf_buf.len() < 8192 {
                        *body = None;
                        return Ok(None);
                    }
                    ctx.outbound_waf_checked = true;
                    clear_waf_buf = true;
                }
            }

            if should_eval && let Some(snap) = ctx.snapshot.clone() {
                let route_idx = ctx
                    .matched_server
                    .and_then(|sid| snap.server_ext(sid))
                    .and_then(|s| ctx.matched_location.and_then(|lid| s.route(lid)))
                    .map(|r| r.waf_location_index);
                let waf_pol = snap
                    .waf
                    .policy_for(ctx.matched_server.map_or(0, |s| s.0 as usize), route_idx);
                let strict_block =
                    !matches!(
                        ctx.waf_mode_override,
                        Some(WafMode::Off) | Some(WafMode::DetectOnly)
                    ) && !matches!(waf_pol.config.mode, WafMode::Off | WafMode::DetectOnly);
                let status = session
                    .response_written()
                    .map_or(200, |r| r.status.as_u16());
                let include_headers = !unbuffered || !ctx.outbound_waf_headers_checked;
                ctx.outbound_waf_headers_checked = true;

                let eval_res: Result<_, &'static str> = {
                    let Some(waf_buf) = ctx.outbound_waf_buffer.as_ref() else {
                        return Ok(None);
                    };
                    let ct = ctx
                        .sent_resp_headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                        .map(|(_, v)| v.as_str());
                    let ce = ctx
                        .sent_resp_headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
                        .map(|(_, v)| v.trim().to_ascii_lowercase());
                    let hdr_refs: SmallVec<[(&str, &str); 16]> = if include_headers {
                        ctx.sent_resp_headers
                            .iter()
                            .map(|(k, v)| (k.as_str(), v.as_str()))
                            .collect()
                    } else {
                        SmallVec::new()
                    };

                    let mut decomp_failed = false;
                    let inspect_cow: Cow<'_, [u8]> = if let Some(ref enc) = ce
                        && !enc.is_empty()
                        && enc != "identity"
                    {
                        match decompress_bounded_stream(
                            waf_buf,
                            enc,
                            64 * 1024,
                            OnBodyLimit::InspectPrefix,
                            !end_of_stream,
                        ) {
                            Ok((dec, _)) => Cow::Owned(dec),
                            Err(_) => {
                                if strict_block {
                                    decomp_failed = true;
                                }
                                Cow::Borrowed(waf_buf.as_ref())
                            }
                        }
                    } else {
                        Cow::Borrowed(waf_buf.as_ref())
                    };

                    if decomp_failed {
                        Err("outbound WAF rejected compressed response payload")
                    } else {
                        let inspect_body = if unbuffered {
                            (!inspect_cow.is_empty()).then_some(inspect_cow.as_ref())
                        } else {
                            Some(inspect_cow.as_ref())
                        };
                        Ok(snap.waf.evaluate_response(
                            waf_pol,
                            &ResponseInspectionInput {
                                status,
                                content_type: ct,
                                headers: &hdr_refs,
                                body: inspect_body,
                                body_truncated: !end_of_stream,
                            },
                        ))
                    }
                };

                let outcome = match eval_res {
                    Ok(o) => o,
                    Err(msg) => return abort_outbound_waf_stream(ctx, body, msg),
                };

                for m in &outcome.crs.matches {
                    if unbuffered {
                        if ctx.outbound_waf_matched_rules.contains(&m.rule_id) {
                            continue;
                        }
                        ctx.outbound_waf_matched_rules.push(m.rule_id);
                        ctx.outbound_waf_score = ctx.outbound_waf_score.saturating_add(m.score);
                    }
                    ctx.waf_score = ctx.waf_score.saturating_add(m.score);
                    ctx.waf_score_str = StackAscii::from_display(ctx.waf_score);
                    let id_str = m.rule_id.to_string();
                    let cat_str = format!("{:?}", m.category).to_ascii_lowercase();
                    let act_str = match outcome.action {
                        WafAction::Block if strict_block => "block",
                        WafAction::Block | WafAction::DetectOnly => "detect_only",
                        _ => "allow",
                    };
                    self.telemetry
                        .metrics
                        .record_waf_event(act_str, &id_str, &cat_str);
                }

                let rolling_threshold_hit = unbuffered
                    && !ctx.outbound_waf_matched_rules.is_empty()
                    && ctx.outbound_waf_score >= waf_pol.config.anomaly_threshold;
                if outcome.action == WafAction::Block || rolling_threshold_hit {
                    if strict_block {
                        return abort_outbound_waf_stream(
                            ctx,
                            body,
                            "outbound WAF blocked sensitive response content",
                        );
                    }
                    ctx.waf_action = WafAction::DetectOnly;
                } else if outcome.action == WafAction::DetectOnly {
                    ctx.waf_action = WafAction::DetectOnly;
                }
            }

            if clear_waf_buf {
                ctx.outbound_waf_buffer = None;
            }
            if !unbuffered {
                *body = (!ctx.pending_outbound_body.is_empty())
                    .then(|| ctx.pending_outbound_body.split().freeze());
            }
        }

        // Evaluate in-memory SSI (`ssi on;`) on eligible uncompressed proxied responses.
        if let Some(ref mut ssi_buf) = ctx.ssi_response_buffer {
            if let Some(ref chunk) = *body {
                let avail = crate::ssi::MAX_SSI_OUTPUT_BYTES.saturating_sub(ssi_buf.len());
                if avail > 0 {
                    let take = chunk.len().min(avail);
                    if let Some(slice) = chunk.get(..take) {
                        ssi_buf.extend_from_slice(slice);
                    }
                }
            }
            if !end_of_stream {
                *body = None;
                return Ok(None);
            }
            if let Some(raw_bytes) = ctx.ssi_response_buffer.take() {
                if !raw_bytes.windows(5).any(|w| w == b"<!--#") {
                    *body = Some(raw_bytes.freeze());
                } else {
                    let silent_errors = ctx
                        .snapshot
                        .as_ref()
                        .and_then(|snap| {
                            ctx.matched_server
                                .and_then(|sid| snap.server_ext(sid))
                                .map(|s| {
                                    ctx.matched_location
                                        .and_then(|lid| s.route(lid))
                                        .map_or(s.ssi.silent_errors, |r| r.ssi.silent_errors)
                                })
                        })
                        .unwrap_or(false);
                    let host_owned = ctx.normalized_host.clone();
                    let uri_owned = ctx.normalized_uri.clone();
                    let args_owned = ctx.query_args.clone();
                    let req_uri_owned = ctx.raw_request_uri.clone();
                    let remote_owned = ctx.client_ip_str.as_str().to_owned();
                    let srv_name_owned = ctx.matched_server_name.clone();
                    let scheme_owned = if self.is_tls || ctx.tls_meta.is_some() {
                        "https"
                    } else {
                        "http"
                    };
                    let raw_text = String::from_utf8_lossy(&raw_bytes);
                    let rendered =
                        crate::ssi::process_ssi_memory(&raw_text, silent_errors, &|k| match k {
                            "host" => Some(host_owned.clone()),
                            "uri" => Some(uri_owned.clone()),
                            "args" | "query_string" => Some(args_owned.clone()),
                            "request_uri" => Some(req_uri_owned.clone()),
                            "remote_addr" => Some(remote_owned.clone()),
                            "server_name" => Some(srv_name_owned.clone()),
                            "scheme" => Some(scheme_owned.to_owned()),
                            _ => None,
                        });
                    *body = Some(Bytes::from(rendered));
                }
            }
        }

        // Streaming chunk-boundary-safe `sub_filter` BEFORE compression.
        if let Some(ref mut sf) = ctx.response_sub_filter {
            let raw = body.as_deref().unwrap_or(&[]);
            let replaced = sf.feed_chunk(raw, end_of_stream);
            *body = (!replaced.is_empty() || end_of_stream).then_some(replaced);
        }

        if let Some(ref mut compressor) = ctx.stream_compressor {
            let raw = body.as_deref().unwrap_or(&[]);
            let encoded = compressor.encode_chunk(raw, end_of_stream);
            ctx.response_bytes_sent = ctx.response_bytes_sent.saturating_add(encoded.len() as u64);
            *body = (!encoded.is_empty() || end_of_stream).then_some(encoded);
        } else if let Some(ref chunk) = *body {
            ctx.response_bytes_sent = ctx.response_bytes_sent.saturating_add(chunk.len() as u64);
        }

        if let Some(ref snap) = ctx.snapshot {
            let policy = Self::active_response_policy(snap, ctx);
            if policy.limit_rate > 0 {
                let start = *ctx.response_rate_start.get_or_insert_with(Instant::now);
                if let Some(delay) = crate::response::compute_rate_limit_delay(
                    ctx.response_bytes_sent,
                    policy.limit_rate,
                    policy.limit_rate_after,
                    start.elapsed(),
                ) {
                    return Ok(Some(delay));
                }
            }
        }
        Ok(None)
    }

    async fn response_trailer_filter(
        &self,
        session: &mut Session,
        upstream_trailers: &mut http::HeaderMap,
        ctx: &mut Self::CTX,
    ) -> PingoraResult<Option<Bytes>> {
        let Some(snap) = ctx.snapshot.clone() else {
            return Ok(None);
        };
        let route_ext = ctx
            .matched_server
            .and_then(|sid| snap.server_ext(sid))
            .and_then(|s| ctx.matched_location.and_then(|lid| s.route(lid)));

        let remove_keys: SmallVec<[HeaderName; 8]> = upstream_trailers
            .keys()
            .filter(|k| {
                crate::response::is_forbidden_trailer_field(k.as_str())
                    || route_ext
                        .is_some_and(|r| r.hide_headers.contains(k) && !r.pass_headers.contains(k))
            })
            .cloned()
            .collect();
        for k in remove_keys {
            upstream_trailers.remove(&k);
        }

        let policy = Self::active_response_policy(&snap, ctx);
        if policy.add_trailers.is_empty() {
            return Ok(None);
        }
        let status = session
            .response_written()
            .map_or(200, |r| r.status.as_u16());
        let dyn_vars = if policy.has_dynamic_headers() {
            self.resolve_dynamic_policy_vars(session, ctx, &snap, policy)
        } else {
            SmallVec::new()
        };
        let trailers = policy.applicable_trailers(status, &|var| {
            dyn_vars
                .iter()
                .find(|(k, _)| k == var)
                .map(|(_, v)| Cow::Borrowed(v.as_str()))
        });
        for (k, v) in trailers {
            if route_ext
                .is_some_and(|r| r.hide_headers.contains(&k) && !r.pass_headers.contains(&k))
            {
                continue;
            }
            upstream_trailers.append(k, v);
        }
        Ok(None)
    }

    fn fail_to_connect(
        &self,
        session: &mut Session,
        _peer: &HttpPeer,
        ctx: &mut Self::CTX,
        mut e: Box<Error>,
    ) -> Box<Error> {
        if let Some(ref conn_guard) = ctx.active_upstream_conn {
            conn_guard.peer().record_passive_failure();
        }
        ctx.active_upstream_conn = None;

        let can_retry = evaluate_retry_eligibility(session, ctx, &e);
        e.set_retry(can_retry);
        e
    }

    fn error_while_proxy(
        &self,
        _peer: &HttpPeer,
        session: &mut Session,
        mut e: Box<Error>,
        ctx: &mut Self::CTX,
        client_reused: bool,
    ) -> Box<Error> {
        if e.esource() == &ErrorSource::Upstream
            && let Some(ref conn_guard) = ctx.active_upstream_conn
        {
            conn_guard.peer().record_passive_failure();
        }
        ctx.active_upstream_conn = None;

        if session.response_written().is_some() {
            e.set_retry(false);
            return e;
        }

        let eligible = evaluate_retry_eligibility(session, ctx, &e);
        if !eligible {
            e.set_retry(false);
        } else if matches!(e.retry, pingora_error::RetryType::ReusedOnly) {
            e.retry.decide_reuse(client_reused);
        } else {
            e.set_retry(true);
        }
        e
    }

    async fn fail_to_proxy(
        &self,
        session: &mut Session,
        e: &Error,
        ctx: &mut Self::CTX,
    ) -> FailToProxy {
        ctx.active_upstream_conn = None;

        let code: u16 = match e.etype() {
            ErrorType::HTTPStatus(c) => *c,
            ErrorType::ConnectTimedout | ErrorType::ReadTimedout | ErrorType::WriteTimedout => {
                if e.esource() == &ErrorSource::Downstream {
                    408
                } else {
                    504
                }
            }
            ErrorType::InvalidHTTPHeader | ErrorType::Custom("InvalidChunk") => {
                if e.esource() == &ErrorSource::Upstream {
                    502
                } else {
                    400
                }
            }
            ErrorType::WriteError | ErrorType::ReadError | ErrorType::ConnectionClosed
                if e.esource() == &ErrorSource::Downstream =>
            {
                0
            }
            _ => match e.esource() {
                ErrorSource::Upstream => 502,
                ErrorSource::Downstream => 400,
                ErrorSource::Internal | ErrorSource::Unset => 500,
            },
        };

        if code > 0 && session.response_written().is_none() {
            if let Some(snap) = ctx.snapshot.clone() {
                if code == 502 && ctx.waf_action == WafAction::Block {
                    let policy = Self::active_response_policy(&snap, ctx);
                    let msg = Bytes::from_static(
                        b"502 Bad Gateway: blocked sensitive response content\n",
                    );
                    if let Ok(sent) = LocalResponseWriter::write_buffered(
                        session,
                        502,
                        Some("text/plain; charset=utf-8"),
                        &[],
                        msg,
                        policy,
                        &|_| None,
                    )
                    .await
                    {
                        ctx.local_status = Some(502);
                        ctx.response_bytes_sent = sent as u64;
                    }
                } else {
                    let _ = self.emit_local_error(session, ctx, &snap, code).await;
                }
            } else {
                let _ = session.respond_error(code).await;
            }
        }

        FailToProxy {
            error_code: if code == 0 { 499 } else { code },
            can_reuse_downstream: false,
        }
    }

    async fn logging(&self, session: &mut Session, e: Option<&Error>, ctx: &mut Self::CTX) {
        ctx.active_upstream_conn = None;
        ctx.conn_guards.clear();
        ctx.flood_guard = None;
        ctx.worker_conn_permit = None;

        if let Some(ref snap) = ctx.snapshot {
            let prev_active = snap
                .stub_status_counters
                .active_connections
                .load(Ordering::Relaxed);
            if prev_active > 0 {
                snap.stub_status_counters
                    .active_connections
                    .fetch_sub(1, Ordering::Relaxed);
            }
            let prev_reading = snap.stub_status_counters.reading.load(Ordering::Relaxed);
            if prev_reading > 0 {
                snap.stub_status_counters
                    .reading
                    .fetch_sub(1, Ordering::Relaxed);
            }
            snap.stub_status_counters
                .handled
                .fetch_add(1, Ordering::Relaxed);
        }

        if ctx.conn_counted {
            ctx.conn_counted = false;
            self.active_requests.fetch_sub(1, Ordering::Relaxed);
            self.listener_metrics.dec_active(&self.telemetry.metrics);
        }

        let elapsed = ctx.started_at.elapsed();
        let final_status = session
            .response_written()
            .map(|r| r.status.as_u16())
            .or(ctx.local_status)
            .unwrap_or_else(|| if e.is_some() { 502 } else { 200 });

        let (srv_label, loc_label, route_metrics, epoch, access_log_enabled) =
            if let Some(ref snap) = ctx.snapshot {
                let s_ext = ctx.matched_server.and_then(|sid| snap.server_ext(sid));
                let s_lbl = s_ext.map_or("_default", |s| s.metrics_label.as_ref());
                let l_lbl = ctx
                    .matched_server
                    .and_then(|sid| snap.router.server(sid))
                    .and_then(|s| ctx.matched_location.and_then(|lid| s.location(lid)))
                    .map_or("_unmatched", |l| l.pattern.as_ref());
                let route_ext =
                    s_ext.and_then(|s| ctx.matched_location.and_then(|lid| s.route(lid)));
                let al_enabled = s_ext.map_or_else(
                    || {
                        snap.config.http.access_logs.is_empty()
                            || !snap.config.http.access_logs.iter().all(|l| l.off)
                    },
                    |s| route_ext.map_or(s.access_log_enabled, |r| r.access_log_enabled),
                );
                (
                    s_lbl,
                    l_lbl,
                    route_ext.map(|r| &r.metrics),
                    snap.epoch,
                    al_enabled,
                )
            } else {
                ("_default", "_unmatched", None, 0, true)
            };

        let method_str = session.req_header().method.as_str();
        if let Some(rm) = route_metrics {
            rm.record_http_request(&self.telemetry.metrics, method_str, final_status, elapsed);
        } else {
            self.telemetry.metrics.record_http_request(
                srv_label,
                loc_label,
                method_str,
                final_status,
                elapsed,
            );
        }

        if let (Some(up_name), Some(up_dur)) = (&ctx.upstream_name, ctx.upstream_elapsed) {
            let up_srv = ctx.upstream_addrs.last().map_or("unknown", String::as_str);
            if let Some(rm) = route_metrics {
                rm.record_upstream_request(&self.telemetry.metrics, up_name, up_srv, up_dur);
            } else {
                self.telemetry
                    .metrics
                    .record_upstream_request(up_name, up_srv, up_dur);
            }
        }

        // NGN-SEC-067: Finish OpenTelemetry W3C span if started, AND emit structured `access_log`
        // unconditionally when enabled (even when `early_request_filter` failed prior to span creation!).
        let trace_id = if let Some(mut span) = ctx.trace_span.take() {
            span.set_http_status(final_status);
            if final_status >= 500 {
                span.set_status(SpanStatus::Error {
                    message: format!("HTTP {final_status}"),
                });
            } else {
                span.set_status(SpanStatus::Ok);
            }
            let tid = span.trace_id();
            let _ = span.finish(&self.telemetry.tracer);
            Some(tid)
        } else {
            None
        };

        if !access_log_enabled || self.telemetry.active_access_log_count() == 0 {
            return;
        }

        let body_sent =
            (session.as_downstream().body_bytes_sent() as u64).max(ctx.response_bytes_sent);
        let waf_action_str = match ctx.waf_action {
            WafAction::Allow => "allow",
            WafAction::DetectOnly => "detect_only",
            WafAction::Block => "block",
            WafAction::RateLimit => "rate_limit",
            WafAction::Challenge => "challenge",
        };

        let client_ip_str = if !ctx.client_ip_str.as_str().is_empty() {
            ctx.client_ip_str.as_str().to_owned()
        } else if !ctx.peer_ip_str.as_str().is_empty() {
            ctx.peer_ip_str.as_str().to_owned()
        } else {
            "0.0.0.0".to_owned()
        };
        let uri_logged = if ctx.raw_request_uri.is_empty() {
            extract_raw_request_uri(session.req_header())
        } else {
            std::mem::take(&mut ctx.raw_request_uri)
        };
        let normalized_uri =
            (!ctx.normalized_uri.is_empty()).then(|| std::mem::take(&mut ctx.normalized_uri));

        let need_raw_fp = self.telemetry.logs_raw_tls_fingerprint();
        let request_id = ctx.ensure_request_id(&self.telemetry, session);
        let record = AccessLogRecord {
            timestamp: SystemTime::now(),
            request_id,
            trace_id,
            epoch,
            client_ip: client_ip_str,
            remote_port: ctx.peer_port,
            remote_user: ctx.remote_user.take(),
            host: std::mem::take(&mut ctx.normalized_host),
            server_name: std::mem::take(&mut ctx.matched_server_name),
            server_port: self.effective_server_port(ctx),
            scheme: self.scheme_str(ctx).to_owned(),
            method: method_str.to_owned(),
            uri: uri_logged,
            normalized_uri,
            proto: format_http_version(session.req_header().version).to_owned(),
            status: final_status,
            bytes_sent: body_sent,
            body_bytes_sent: body_sent,
            request_length: ctx.body_bytes_received,
            request_time: elapsed,
            upstream: ctx.upstream_name.take(),
            upstream_addr: ctx.upstream_addrs.pop(),
            upstream_status: ctx.upstream_statuses.last().copied(),
            upstream_time: ctx.upstream_elapsed,
            cache_status: ctx.cache_status.as_header_str().map(str::to_owned),
            waf_action: waf_action_str.to_owned(),
            waf_score: ctx.waf_score,
            tls_proto: ctx.tls_meta.as_ref().map(|m| m.protocol_version.clone()),
            ssl_cipher: ctx.tls_meta.as_ref().map(|m| m.cipher.clone()),
            ssl_ja3: ctx.tls_fingerprint.as_ref().map(|f| f.ja3.clone()),
            ssl_ja3_string: if need_raw_fp {
                ctx.tls_fingerprint.as_ref().map(|f| f.ja3_string.clone())
            } else {
                None
            },
            ssl_ja4: ctx.tls_fingerprint.as_ref().map(|f| f.ja4.clone()),
            ssl_ja4_r: if need_raw_fp {
                ctx.tls_fingerprint.as_ref().map(|f| f.ja4_r.clone())
            } else {
                None
            },
            referer: session
                .req_header()
                .headers
                .get(header::REFERER)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned),
            user_agent: session
                .req_header()
                .headers
                .get(header::USER_AGENT)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned),
            x_forwarded_for: session
                .req_header()
                .headers
                .get("x-forwarded-for")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned),
            extra_vars: None,
        };
        if !self.telemetry.access_logs.is_empty() {
            self.telemetry.log_access(record);
        } else {
            let srv_idx = ctx.matched_server.map(|id| id.0 as usize);
            let loc_idx = ctx.matched_location.map(|id| id.0 as usize);
            self.telemetry
                .log_access_for_scope(srv_idx, loc_idx, record);
        }
    }
}

// ============================================================================
// High-Level Turnkey `ProxyRuntimeEngine` for `nginora-cli` & `nginora-admin`
// ============================================================================

#[derive(Debug, Clone)]
struct ListenerSpec {
    is_ssl: bool,
    enable_h2: bool,
    proxy_proto: bool,
    reuseport: bool,
    /// `listen ... backlog=N;` (Pingora 0.9.1 hardcodes `LISTENER_BACKLOG = 65535`; retained for diagnostics).
    backlog: Option<i32>,
    ipv6only: Option<bool>,
    rcvbuf: Option<usize>,
    sndbuf: Option<usize>,
    fastopen: Option<usize>,
    max_h2_streams: u32,
    max_header_bytes: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct TcpServiceGroupKey {
    is_ssl: bool,
    h2c: bool,
    proxy_proto: bool,
    max_h2_streams: u32,
    max_header_bytes: u32,
}

fn configure_http_proxy_instance(
    http_proxy: &mut pingora_proxy::HttpProxy<NginoraProxy, ()>,
    keepalive_idle: Duration,
    keepalive_requests: usize,
    h2c: bool,
    max_h2_streams: u32,
    max_header_bytes: u32,
) {
    // NGN-SEC-019: Configure bounded keep-alive request limit, cleartext `h2c`, H2 idle timeout,
    // `http2_max_concurrent_streams`, and `max_header_list_size`!
    let mut srv_opts = HttpServerOptions::default();
    let req_limit = u32::try_from(keepalive_requests).unwrap_or(u32::MAX).max(1);
    srv_opts.keepalive_request_limit = Some(req_limit);
    srv_opts.h2c = h2c;
    if !keepalive_idle.is_zero() {
        srv_opts.h2_idle_timeout = Some(keepalive_idle);
    }
    http_proxy.server_options = Some(srv_opts);

    let mut h2_opts = default_h2_options();
    h2_opts.max_concurrent_streams(max_h2_streams);
    h2_opts.max_header_list_size(max_header_bytes);
    http_proxy.h2_options = Some(h2_opts);
}

fn configure_http_proxy_options(
    svc: &mut pingora_core::services::listening::Service<
        pingora_proxy::HttpProxy<NginoraProxy, ()>,
    >,
    keepalive_idle: Duration,
    keepalive_requests: usize,
    h2c: bool,
    max_h2_streams: u32,
    max_header_bytes: u32,
) {
    if let Some(http_proxy) = svc.app_logic_mut() {
        configure_http_proxy_instance(
            http_proxy,
            keepalive_idle,
            keepalive_requests,
            h2c,
            max_h2_streams,
            max_header_bytes,
        );
    }
}

/// Cleartext `ServerApp` wrapper that strips and validates mandatory HAProxy PROXY protocol v1/v2
/// headers once per accepted connection before handing the L4 stream to Pingora's HTTP state machine.
struct ProxyProtocolCleartextApp<A> {
    inner: Arc<A>,
    header_timeout: Duration,
}

impl<A> ProxyProtocolCleartextApp<A> {
    fn new(inner: A, header_timeout: Duration) -> Self {
        Self {
            inner: Arc::new(inner),
            header_timeout,
        }
    }
}

#[async_trait]
impl<A> pingora_core::apps::ServerApp for ProxyProtocolCleartextApp<A>
where
    A: pingora_core::apps::ServerApp + Send + Sync + 'static,
{
    async fn process_new(
        self: &Arc<Self>,
        session: pingora_core::protocols::Stream,
        shutdown: &pingora_core::server::ShutdownWatch,
    ) -> Option<pingora_core::protocols::Stream> {
        let Ok(mut l4) = session
            .into_any()
            .downcast::<pingora_core::protocols::l4::stream::Stream>()
        else {
            tracing::warn!(
                "expected raw L4 stream on cleartext proxy_protocol listener; closing connection"
            );
            return None;
        };

        match tokio::time::timeout(
            self.header_timeout,
            crate::proxy_protocol::consume_proxy_protocol_l4(&mut l4),
        )
        .await
        {
            Ok(Ok(_meta)) => {}
            Ok(Err(err)) => {
                tracing::warn!(
                    error = %err,
                    "rejected invalid or missing PROXY protocol header on HTTP listener"
                );
                return None;
            }
            Err(_) => {
                tracing::warn!("timed out waiting for PROXY protocol header on HTTP listener");
                return None;
            }
        }

        let mut current: pingora_core::protocols::Stream = Box::new(*l4);
        while let Some(next_stream) = self.inner.process_new(current, shutdown).await {
            current = next_stream;
        }
        None
    }

    async fn cleanup(&self) {
        self.inner.cleanup().await;
    }
}

/// Shared Data Plane & Control Plane runtime bundle coordinating `RuntimeSnapshot`, `CertStore`,
/// `UpstreamRuntimeRegistry`, `CacheManager`, `Http01ChallengeMap`, `TelemetryHandle`, and Pingora
/// listener & background services.
#[derive(Clone)]
pub struct ProxyRuntimeEngine {
    /// Non-blocking snapshot & certificate compiler.
    pub compiler: SnapshotCompiler,
    /// Shared active snapshot (`ArcSwap`).
    pub snapshot: Arc<ArcSwap<RuntimeSnapshot>>,
    /// Shared live ACME HTTP-01 challenge map.
    pub acme_http01: Http01ChallengeMap,
    /// Shared observability pipeline.
    pub telemetry: Arc<TelemetryHandle>,
    /// Shared active downstream request gauge across all listeners.
    pub active_requests: Arc<AtomicU64>,
    /// Shared non-blocking `mirror` worker channel.
    mirror_tx: mpsc::Sender<MirrorTask>,
}

impl std::fmt::Debug for ProxyRuntimeEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyRuntimeEngine")
            .field("epoch", &self.snapshot.load().epoch)
            .field(
                "active_requests",
                &self.active_requests.load(Ordering::Relaxed),
            )
            .finish()
    }
}

impl ProxyRuntimeEngine {
    /// Bootstraps a complete [`ProxyRuntimeEngine`] from an initial `(epoch, config, overlay)`.
    pub fn bootstrap(
        epoch: u64,
        config: &nginora_config::NginoraConfig,
        overlay: &nginora_config::RuntimeOverlay,
        telemetry: Arc<TelemetryHandle>,
        acme_http01: Http01ChallengeMap,
    ) -> Result<Self, crate::snapshot::SnapshotCompileError> {
        let compiler = SnapshotCompiler::new();
        let initial_snap = compiler.compile_sync(epoch, config, overlay, None)?;
        telemetry.metrics.set_snapshot_epoch(epoch);
        let snapshot = initial_snap.into_shared();
        let (mirror_tx, mirror_rx) = mpsc::channel(DEFAULT_MIRROR_QUEUE_CAPACITY);
        spawn_mirror_drain_worker(mirror_rx);

        Ok(Self {
            compiler,
            snapshot,
            acme_http01,
            telemetry,
            active_requests: Arc::new(AtomicU64::new(0)),
            mirror_tx,
        })
    }

    /// Creates a per-listener [`NginoraProxy`] instance sharing all global state of this engine.
    #[must_use]
    pub fn proxy_for_listener(
        &self,
        listener_key: impl Into<String>,
        is_tls: bool,
        proxy_protocol: bool,
    ) -> NginoraProxy {
        let listener_key = listener_key.into();
        let listener_metrics = ListenerMetricsHandle::new(listener_key.as_str());
        NginoraProxy {
            listener_key,
            listener_metrics,
            is_tls,
            proxy_protocol,
            multi_listener: false,
            snapshot: Arc::clone(&self.snapshot),
            acme_http01: self.acme_http01.clone(),
            telemetry: Arc::clone(&self.telemetry),
            mirror_tx: self.mirror_tx.clone(),
            active_requests: Arc::clone(&self.active_requests),
        }
    }

    /// Registers all unique `listen` HTTP/HTTPS/UDS services AND the single shared Active Health
    /// Check + DNS Discovery background services onto `server`, returning [`AttachedProxyServices`]
    /// so callers can enforce `BootstrapService` -> Proxy Listeners -> Post-Bootstrap Lifecycle
    /// startup ordering during Tier-2 FD handoff upgrades.
    ///
    /// Enforces `NGN-SEC-002` (never degrades `ssl` listeners to plaintext TCP under `tls-rustls`)
    /// and `NGN-SEC-019` (`HttpServerOptions` keep-alive limits & `H2Options` stream/header caps).
    pub fn attach_to_pingora_server(
        &self,
        server: &mut pingora_core::server::Server,
    ) -> PingoraResult<AttachedProxyServices> {
        let snap = self.snapshot.load_full();
        let http_cfg = &snap.config.http;
        let default_h2_streams = http_cfg.http2_max_concurrent_streams.max(1);
        let default_hdr_bytes = u32::try_from(
            http_cfg
                .large_client_header_buffers
                .total_bytes()
                .min(1024 * 1024),
        )
        .unwrap_or(32 * 1024)
        .max(4096);

        let mut unique_listeners: std::collections::BTreeMap<String, ListenerSpec> =
            std::collections::BTreeMap::new();

        for srv in &http_cfg.servers {
            let srv_h2_streams = srv
                .http2_max_concurrent_streams
                .unwrap_or(default_h2_streams)
                .max(1);
            let srv_hdr_bytes = srv
                .large_client_header_buffers
                .map_or(default_hdr_bytes, |b| {
                    u32::try_from(b.total_bytes().min(1024 * 1024))
                        .unwrap_or(default_hdr_bytes)
                        .max(4096)
                });

            if srv.listens.is_empty() {
                unique_listeners
                    .entry("0.0.0.0:80".to_owned())
                    .or_insert(ListenerSpec {
                        is_ssl: false,
                        enable_h2: srv.http2,
                        proxy_proto: false,
                        reuseport: false,
                        backlog: None,
                        ipv6only: None,
                        rcvbuf: None,
                        sndbuf: None,
                        fastopen: None,
                        max_h2_streams: srv_h2_streams,
                        max_header_bytes: srv_hdr_bytes,
                    });
            } else {
                for l in &srv.listens {
                    if l.quic {
                        // QUIC/UDP endpoints are bound by `Http3Service`, not TCP listeners.
                        continue;
                    }
                    let entry = unique_listeners
                        .entry(l.addr.clone())
                        .or_insert(ListenerSpec {
                            is_ssl: l.ssl,
                            enable_h2: l.http2 || srv.http2,
                            proxy_proto: l.proxy_protocol,
                            reuseport: l.reuseport,
                            backlog: l.backlog,
                            ipv6only: l.ipv6only,
                            rcvbuf: l.rcvbuf.map(|s| s.as_usize()),
                            sndbuf: l.sndbuf.map(|s| s.as_usize()),
                            fastopen: l.fastopen.map(|n| n as usize),
                            max_h2_streams: srv_h2_streams,
                            max_header_bytes: srv_hdr_bytes,
                        });
                    entry.is_ssl |= l.ssl;
                    entry.enable_h2 |= l.http2 || srv.http2;
                    entry.proxy_proto |= l.proxy_protocol;
                    entry.reuseport |= l.reuseport;
                    if entry.backlog.is_none() {
                        entry.backlog = l.backlog;
                    }
                    if entry.ipv6only.is_none() {
                        entry.ipv6only = l.ipv6only;
                    }
                    if entry.rcvbuf.is_none() {
                        entry.rcvbuf = l.rcvbuf.map(|s| s.as_usize());
                    }
                    if entry.sndbuf.is_none() {
                        entry.sndbuf = l.sndbuf.map(|s| s.as_usize());
                    }
                    if entry.fastopen.is_none() {
                        entry.fastopen = l.fastopen.map(|n| n as usize);
                    }
                    entry.max_h2_streams = entry.max_h2_streams.max(srv_h2_streams);
                    entry.max_header_bytes = entry.max_header_bytes.max(srv_hdr_bytes);
                }
            }
        }

        let keepalive_idle = http_cfg.keepalive_timeout.as_duration();
        let keepalive_requests = if http_cfg.keepalive_requests == 0 {
            DEFAULT_KEEPALIVE_REQUEST_LIMIT as usize
        } else {
            http_cfg.keepalive_requests
        };
        let header_timeout = http_cfg
            .client_header_timeout
            .as_duration()
            .max(Duration::from_secs(5));
        let ipv4_ports = collect_ipv4_listener_ports(&unique_listeners);
        let mut tcp_groups: std::collections::BTreeMap<
            TcpServiceGroupKey,
            Vec<(String, ListenerSpec)>,
        > = std::collections::BTreeMap::new();
        let mut listener_handles = Vec::new();
        let mut background_handles = Vec::new();

        for (addr, spec) in unique_listeners {
            #[cfg(unix)]
            if let Some(uds_path) = addr.strip_prefix("unix:") {
                if spec.is_ssl {
                    return Err(Error::explain(
                        ErrorType::Custom("TLSConfigError"),
                        "SSL listener over unix: socket requires TCP transport",
                    ));
                }
                let app = self.proxy_for_listener(addr.clone(), spec.is_ssl, spec.proxy_proto);
                let h2c = spec.enable_h2 && !spec.is_ssl;
                if spec.proxy_proto {
                    let mut proxy = pingora_proxy::http_proxy(&server.configuration, app);
                    configure_http_proxy_instance(
                        &mut proxy,
                        keepalive_idle,
                        keepalive_requests,
                        h2c,
                        spec.max_h2_streams,
                        spec.max_header_bytes,
                    );
                    let mut svc = pingora_core::services::listening::Service::new(
                        "Pingora HTTP Proxy Service".to_owned(),
                        ProxyProtocolCleartextApp::new(proxy, header_timeout),
                    );
                    svc.add_uds(uds_path, None);
                    listener_handles.push(server.add_service(ReadyAwareListeningService::new(svc)));
                } else {
                    let mut svc = http_proxy_service(&server.configuration, app);
                    configure_http_proxy_options(
                        &mut svc,
                        keepalive_idle,
                        keepalive_requests,
                        h2c,
                        spec.max_h2_streams,
                        spec.max_header_bytes,
                    );
                    svc.add_uds(uds_path, None);
                    listener_handles.push(server.add_service(ReadyAwareListeningService::new(svc)));
                }
                continue;
            }

            let group_key = TcpServiceGroupKey {
                is_ssl: spec.is_ssl,
                h2c: spec.enable_h2 && !spec.is_ssl,
                proxy_proto: spec.proxy_proto,
                max_h2_streams: spec.max_h2_streams,
                max_header_bytes: spec.max_header_bytes,
            };
            tcp_groups.entry(group_key).or_default().push((addr, spec));
        }

        for (group_key, endpoints) in tcp_groups {
            let Some((primary_addr, _)) = endpoints.first() else {
                continue;
            };
            let mut app = self.proxy_for_listener(
                primary_addr.clone(),
                group_key.is_ssl,
                group_key.proxy_proto,
            );
            app.multi_listener = endpoints.len() > 1;
            if !group_key.is_ssl && group_key.proxy_proto {
                let mut proxy = pingora_proxy::http_proxy(&server.configuration, app);
                configure_http_proxy_instance(
                    &mut proxy,
                    keepalive_idle,
                    keepalive_requests,
                    group_key.h2c,
                    group_key.max_h2_streams,
                    group_key.max_header_bytes,
                );
                let mut svc = pingora_core::services::listening::Service::new(
                    "Pingora HTTP Proxy Service".to_owned(),
                    ProxyProtocolCleartextApp::new(proxy, header_timeout),
                );
                for (addr, spec) in endpoints {
                    let sock_opts = build_tcp_socket_options_for_spec(&addr, &spec, &ipv4_ports);
                    if let Some(opts) = sock_opts {
                        svc.add_tcp_with_settings(&addr, opts);
                    } else {
                        svc.add_tcp(&addr);
                    }
                }
                listener_handles.push(server.add_service(ReadyAwareListeningService::new(svc)));
                continue;
            }

            let mut svc = http_proxy_service(&server.configuration, app);
            configure_http_proxy_options(
                &mut svc,
                keepalive_idle,
                keepalive_requests,
                group_key.h2c,
                group_key.max_h2_streams,
                group_key.max_header_bytes,
            );

            // Unified pre-TLS hook: enforces PROXY protocol v1/v2 (`proxy_protocol`) if enabled
            // and computes passive JA3/JA4 fingerprints in one read/rewind pass.
            if group_key.is_ssl {
                svc.endpoints().set_pre_tls_callback(Arc::new(
                    crate::proxy_protocol::PreTlsConnectionHook {
                        expect_proxy_protocol: group_key.proxy_proto,
                        read_timeout: Some(header_timeout).filter(|d| !d.is_zero()),
                    },
                ));
            }
            for (addr, spec) in endpoints {
                let sock_opts = build_tcp_socket_options_for_spec(&addr, &spec, &ipv4_ports);
                if spec.is_ssl {
                    // NGN-SEC-002: Wire TLS listener under BOTH `tls-openssl` AND `tls-rustls`;
                    // NEVER fall back to plaintext `svc.add_tcp(&addr)`!
                    #[cfg(any(feature = "tls-openssl", feature = "tls-rustls"))]
                    {
                        let tls_settings = crate::tls::build_tls_settings_for_listener(
                            Arc::clone(&self.compiler.cert_store),
                            Some(addr.clone()),
                            spec.enable_h2,
                        )?;
                        svc.add_tls_with_settings(&addr, sock_opts, tls_settings);
                    }
                    #[cfg(not(any(feature = "tls-openssl", feature = "tls-rustls")))]
                    {
                        let _ = sock_opts;
                        return Err(Error::explain(
                            ErrorType::Custom("TLSBackendDisabled"),
                            "SSL listener configured without tls-openssl or tls-rustls feature enabled",
                        ));
                    }
                } else if let Some(opts) = sock_opts {
                    svc.add_tcp_with_settings(&addr, opts);
                } else {
                    svc.add_tcp(&addr);
                }
            }
            listener_handles.push(server.add_service(ReadyAwareListeningService::new(svc)));
        }

        let hc_svc = background_service(
            "Nginora Active Health Checker",
            ActiveHealthCheckService::new(
                Arc::clone(&self.compiler.upstream_registry),
                Duration::from_secs(2),
            ),
        );
        background_handles.push(server.add_service(hc_svc));

        let dns_svc = background_service(
            "Nginora Async DNS Discovery",
            DnsDiscoveryService::new(
                Arc::clone(&self.compiler.upstream_registry),
                Arc::clone(&self.compiler.dns_resolver),
                Duration::from_secs(5),
            ),
        );
        background_handles.push(server.add_service(dns_svc));

        Ok(AttachedProxyServices {
            listener_handles,
            background_handles,
        })
    }
}

struct MirrorDispatchInput<'a> {
    compiled_srv: &'a nginora_router::CompiledServer,
    mirror_cfg: &'a nginora_config::MirrorConfig,
    body_bytes: Option<&'a Bytes>,
    req_headers_owned: &'a [(String, String)],
}

// ============================================================================
// Pure Helper Functions
// ============================================================================

pub(crate) fn validate_strict_content_length(req: &RequestHeader) -> PingoraResult<()> {
    let mut seen: Option<&[u8]> = None;
    for val in req.headers.get_all(header::CONTENT_LENGTH) {
        let bytes = val.as_bytes();
        if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
            return Err(Error::explain(
                ErrorType::InvalidHTTPHeader,
                "malformed Content-Length header",
            )
            .into_down());
        }
        if let Some(prev) = seen {
            if prev != bytes {
                return Err(Error::explain(
                    ErrorType::InvalidHTTPHeader,
                    "conflicting duplicate Content-Length headers",
                )
                .into_down());
            }
        } else {
            seen = Some(bytes);
        }
    }
    if seen.is_some() && req.headers.contains_key(header::TRANSFER_ENCODING) {
        return Err(Error::explain(
            ErrorType::InvalidHTTPHeader,
            "conflicting Content-Length and Transfer-Encoding headers",
        )
        .into_down());
    }
    Ok(())
}

fn parse_content_length_u64(req: &RequestHeader) -> Option<u64> {
    req.headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
}

fn has_transfer_encoding_or_h2_body(session: &Session) -> bool {
    if session
        .req_header()
        .headers
        .contains_key(header::TRANSFER_ENCODING)
    {
        return true;
    }
    session.as_downstream().is_http2()
        && !matches!(
            session.req_header().method.as_str(),
            "GET" | "HEAD" | "TRACE"
        )
}

fn total_request_header_bytes(req: &RequestHeader) -> usize {
    let mut total = req.uri.path_and_query().map_or(0, |pq| pq.as_str().len());
    for (k, v) in &req.headers {
        total = total
            .saturating_add(k.as_str().len())
            .saturating_add(v.as_bytes().len())
            .saturating_add(4);
    }
    total
}

/// Removes all HTTP request headers whose name contains `'_'` (`underscores_in_headers off;`, `NGN-SEC-047`).
fn strip_underscore_request_headers(req: &mut RequestHeader) {
    let to_remove: SmallVec<[HeaderName; 4]> = req
        .headers
        .keys()
        .filter(|name| name.as_str().contains('_'))
        .cloned()
        .collect();
    for name in to_remove {
        req.remove_header(&name);
    }
}

/// Extracts all custom hop-by-hop header names nominated in any `Connection` header (`NGN-SEC-021`).
fn collect_connection_nominated_headers(
    headers: &http::HeaderMap,
    is_request: bool,
) -> SmallVec<[HeaderName; 4]> {
    let mut nominated = SmallVec::new();
    let mut iter = headers.get_all(header::CONNECTION).iter();
    let Some(first) = iter.next() else {
        return nominated;
    };
    if iter.next().is_none()
        && let Ok(s) = first.to_str()
    {
        let trimmed = s.trim();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("keep-alive")
            || trimmed.eq_ignore_ascii_case("close")
            || trimmed.eq_ignore_ascii_case("upgrade")
        {
            return nominated;
        }
    }
    for val in headers.get_all(header::CONNECTION) {
        for raw_tok in val.as_bytes().split(|&b| b == b',') {
            let trimmed = trim_ascii_bytes(raw_tok);
            if trimmed.is_empty() {
                continue;
            }
            let Ok(name) = HeaderName::from_bytes(trimmed) else {
                continue;
            };
            let s = name.as_str();
            if matches!(s, "close" | "keep-alive" | "upgrade") {
                continue;
            }
            // Protect essential framing/routing headers from client/origin `Connection:` deletion tricks.
            if is_request && matches!(s, "host" | "content-length" | "content-type") {
                continue;
            }
            if !is_request
                && matches!(
                    s,
                    "content-length"
                        | "content-type"
                        | "location"
                        | "set-cookie"
                        | "cache-control"
                        | "vary"
                        | "www-authenticate"
                )
            {
                continue;
            }
            if !nominated.contains(&name) {
                nominated.push(name);
            }
        }
    }
    nominated
}

fn is_standard_hop_by_hop(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

fn trim_ascii_bytes(mut s: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = s.split_first() {
        if first.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = s.split_last() {
        if last.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    s
}

fn is_nginx_truthy(val: &str) -> bool {
    !val.is_empty() && val != "0"
}

fn extract_peer_address(session: &Session) -> (IpAddr, Option<u16>, bool) {
    match session.client_addr() {
        Some(PingoraSocketAddr::Inet(inet)) => (inet.ip(), Some(inet.port()), false),
        #[cfg(unix)]
        Some(PingoraSocketAddr::Unix(_)) => (IpAddr::V4(Ipv4Addr::LOCALHOST), None, true),
        None => (IpAddr::V4(Ipv4Addr::UNSPECIFIED), None, false),
    }
}

#[cfg(feature = "cache")]
fn request_has_sensitive_auth_header(
    req: &RequestHeader,
    route_ext: Option<&CompiledRouteExt>,
    srv_ext: Option<&crate::snapshot::CompiledServerExt>,
) -> bool {
    if req.headers.contains_key(header::AUTHORIZATION) {
        return true;
    }
    if let Some(r) = route_ext {
        if let Some(ref ak) = r.auth_apikey
            && let Some(hn) = ak.header_name()
            && req.headers.contains_key(hn)
        {
            return true;
        }
        if let Some(ref hm) = r.auth_hmac
            && req.headers.contains_key(hm.authenticator.header_name())
        {
            return true;
        }
    }
    if let Some(s) = srv_ext {
        if let Some(ref ak) = s.auth_apikey
            && let Some(hn) = ak.header_name()
            && req.headers.contains_key(hn)
        {
            return true;
        }
        if let Some(ref hm) = s.auth_hmac
            && req.headers.contains_key(hm.authenticator.header_name())
        {
            return true;
        }
    }
    false
}

fn extract_tls_meta(digest: Option<&Digest>) -> Option<TlsConnectionMeta> {
    let ssl_digest = digest?.ssl_digest.as_ref()?;
    ssl_digest.extension.get::<TlsConnectionMeta>().cloned()
}

fn extract_proxy_protocol_meta(digest: Option<&Digest>) -> Option<ProxyProtocolClientMeta> {
    let user_data = digest?.proxy_digest.as_ref()?.user_data.as_deref()?;
    if let Some(meta) = user_data.downcast_ref::<crate::tls::PreTlsConnectionMeta>() {
        return meta.proxy_protocol;
    }
    user_data.downcast_ref::<ProxyProtocolClientMeta>().copied()
}

fn extract_raw_host(req: &RequestHeader) -> &str {
    if let Some(hv) = req.headers.get(header::HOST) {
        return match hv.to_str() {
            Ok(h) if !h.is_empty() => h,
            Ok(_) => "",
            // Preserve invalid byte sentinel so `validate_and_normalize_host` rejects non-ASCII `Host` (`400`)!
            Err(_) => "\x7f",
        };
    }
    req.uri.authority().map_or("", |a| a.as_str())
}

fn extract_raw_request_uri(req: &RequestHeader) -> String {
    let raw_bytes = req.raw_path();
    if !raw_bytes.is_empty() {
        let s = String::from_utf8_lossy(raw_bytes);
        if s.starts_with('/') {
            return s.into_owned();
        }
    }
    req.uri
        .path_and_query()
        .map_or_else(|| "/".to_owned(), |pq| pq.as_str().to_owned())
}

fn collect_request_headers(req: &RequestHeader) -> Vec<(String, String)> {
    let mut out = Vec::with_capacity(req.headers.len());
    for (k, v) in &req.headers {
        if let Ok(vs) = v.to_str() {
            out.push((k.as_str().to_owned(), vs.to_owned()));
        }
    }
    out
}

fn collect_response_headers(resp: &ResponseHeader) -> Vec<(String, String)> {
    let mut out = Vec::with_capacity(resp.headers.len());
    for (k, v) in &resp.headers {
        if let Ok(vs) = v.to_str() {
            out.push((k.as_str().to_owned(), vs.to_owned()));
        }
    }
    out
}

const fn format_http_version(v: http::Version) -> &'static str {
    if matches!(v, http::Version::HTTP_2) {
        "HTTP/2.0"
    } else if matches!(v, http::Version::HTTP_10) {
        "HTTP/1.0"
    } else {
        "HTTP/1.1"
    }
}

const fn non_zero_timeout(d: Duration) -> Option<Duration> {
    if d.is_zero() { None } else { Some(d) }
}

fn request_may_have_body(req: &RequestHeader) -> bool {
    parse_content_length_u64(req).is_some_and(|n| n > 0)
        || req.headers.contains_key(header::TRANSFER_ENCODING)
}

fn resolve_nginx_return_content_type<'a>(
    uri: &str,
    mime_types: &'a std::collections::BTreeMap<String, String>,
    mime_types_explicit: bool,
    default_type: &'a str,
) -> &'a str {
    let last_segment = uri.rsplit('/').next().unwrap_or(uri);
    if let Some((_, ext)) = last_segment.rsplit_once('.')
        && !ext.is_empty()
    {
        let lower = ext.to_ascii_lowercase();
        if let Some(found) = mime_types.get(&lower) {
            return found.as_str();
        }
        if mime_types_explicit || !mime_types.is_empty() {
            return default_type;
        }
        match lower.as_str() {
            "html" | "htm" | "shtml" => return "text/html",
            "gif" => return "image/gif",
            "jpg" => return "image/jpeg",
            _ => {}
        }
    }
    default_type
}

fn format_rewritten_raw_uri(uri: &str, args: &str) -> String {
    let mut out = String::with_capacity(uri.len() + args.len() + 2);
    for &b in uri.as_bytes() {
        if b <= 0x20
            || b >= 0x7F
            || matches!(b, b'"' | b'#' | b'<' | b'>' | b'?' | b'`' | b'{' | b'}')
        {
            let hi = char::from_digit(u32::from(b >> 4), 16)
                .unwrap_or('0')
                .to_ascii_uppercase();
            let lo = char::from_digit(u32::from(b & 0x0F), 16)
                .unwrap_or('0')
                .to_ascii_uppercase();
            out.push('%');
            out.push(hi);
            out.push(lo);
        } else {
            out.push(char::from(b));
        }
    }
    if !args.is_empty() {
        out.push('?');
        out.push_str(args);
    }
    out
}

fn evaluate_retry_eligibility(session: &Session, ctx: &NginoraCtx, err: &Error) -> bool {
    let Some(ref snap) = ctx.snapshot else {
        return false;
    };
    let Some(route_ext) = ctx
        .matched_server
        .and_then(|sid| snap.server_ext(sid))
        .and_then(|s| ctx.matched_location.and_then(|lid| s.route(lid)))
    else {
        return false;
    };

    let pol = &route_ext.retry_policy;
    if pol.disabled {
        return false;
    }

    if session.as_downstream().retry_buffer_truncated() {
        return false;
    }

    if !route_ext.proxy_request_buffering
        && (request_may_have_body(session.req_header()) || ctx.body_bytes_received > 0)
    {
        return false;
    }

    let method = &session.req_header().method;
    let is_non_idempotent = matches!(method.as_str(), "POST" | "PATCH" | "LOCK");
    if is_non_idempotent && !pol.non_idempotent {
        return false;
    }

    let total_peers = ctx
        .upstream_id
        .and_then(|uid| snap.upstream(uid))
        .map_or(1_u8, |p| {
            u8::try_from(p.all_peers().len().min(16)).unwrap_or(16)
        });
    let max_tries = if pol.max_tries == 0 {
        total_peers.max(1)
    } else {
        pol.max_tries.min(total_peers.max(1))
    };
    if ctx.upstream_tries >= max_tries {
        return false;
    }

    if let Some(max_dur) = pol.timeout
        && ctx.started_at.elapsed() >= max_dur
    {
        return false;
    }

    match err.etype() {
        ErrorType::ConnectTimedout | ErrorType::ReadTimedout | ErrorType::WriteTimedout => {
            pol.on_timeout
        }
        ErrorType::InvalidHTTPHeader => pol.on_invalid_header,
        ErrorType::HTTPStatus(code) => pol.should_retry_status(*code),
        _ => pol.on_error,
    }
}

fn split_authority_host_port(raw: &str, default_port: u16) -> (String, u16) {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some((host, after)) = rest.split_once(']')
    {
        let port = after
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(default_port);
        return (host.to_owned(), port);
    }
    if let Some((host, p_str)) = trimmed.rsplit_once(':')
        && !host.contains(':')
        && let Ok(port) = p_str.parse::<u16>()
    {
        return (host.to_owned(), port);
    }
    (trimmed.to_owned(), default_port)
}

/// Spawns a bounded-concurrency, redirect-disabled, SSRF-checked `mirror` background drain loop (`NGN-SEC-055`).
fn spawn_mirror_drain_worker(mut rx: mpsc::Receiver<MirrorTask>) {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(async move {
            let fallback_client = reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(3))
                .build()
                .unwrap_or_else(|_| reqwest::Client::new());
            let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_MIRROR_REQUESTS));

            while let Some(task) = rx.recv().await {
                if !task.target_uri.starts_with("http://")
                    && !task.target_uri.starts_with("https://")
                {
                    continue;
                }
                let Ok(permit) = Arc::clone(&semaphore).try_acquire_owned() else {
                    continue;
                };
                let client = task.client.unwrap_or_else(|| fallback_client.clone());

                tokio::spawn(async move {
                    let _permit = permit;
                    let req_client = if task.enforce_ssrf {
                        let Ok(parsed_url) = reqwest::Url::parse(&task.target_uri) else {
                            return;
                        };
                        let Some(host_str) = parsed_url.host_str() else {
                            return;
                        };
                        let Some(port) = parsed_url.port_or_known_default() else {
                            return;
                        };
                        let clean_host = host_str.trim_start_matches('[').trim_end_matches(']');
                        if let Ok(ip) = clean_host.parse::<IpAddr>() {
                            if check_ssrf_cidrs(clean_host, ip, &task.deny_cidrs).is_err() {
                                return;
                            }
                            client
                        } else {
                            let Some(ref dns) = task.dns_resolver else {
                                if !task.deny_cidrs.is_empty() {
                                    return;
                                }
                                let mut rb = client
                                    .request(task.method, &task.target_uri)
                                    .timeout(Duration::from_secs(3));
                                for (k, v) in task.headers {
                                    rb = rb.header(k, v);
                                }
                                if let Some(b) = task.body {
                                    rb = rb.body(b);
                                }
                                let _ = rb.send().await;
                                return;
                            };
                            let Ok((ips, _)) = dns.resolve_host(clean_host, &task.deny_cidrs).await
                            else {
                                return;
                            };
                            let Some(&first_ip) = ips.first() else {
                                return;
                            };
                            if check_ssrf_cidrs(clean_host, first_ip, &task.deny_cidrs).is_err() {
                                return;
                            }
                            let Ok(pinned) = reqwest::Client::builder()
                                .no_proxy()
                                .redirect(reqwest::redirect::Policy::none())
                                .resolve(clean_host, InetSocketAddr::new(first_ip, port))
                                .timeout(Duration::from_secs(3))
                                .build()
                            else {
                                return;
                            };
                            pinned
                        }
                    } else {
                        client
                    };

                    let mut rb = req_client
                        .request(task.method, &task.target_uri)
                        .timeout(Duration::from_secs(3));
                    for (k, v) in task.headers {
                        rb = rb.header(k, v);
                    }
                    if let Some(b) = task.body {
                        rb = rb.body(b);
                    }
                    let _ = rb.send().await;
                });
            }
        });
    }
}

/// Collects TCP ports bound by explicit IPv4 listeners so co-located IPv6 wildcard listeners
/// (`[::]:port`) enable `IPV6_V6ONLY` and avoid `EADDRINUSE` on dual-stack Linux hosts.
fn collect_ipv4_listener_ports(
    listeners: &std::collections::BTreeMap<String, ListenerSpec>,
) -> std::collections::BTreeSet<u16> {
    listeners
        .keys()
        .filter_map(|addr| {
            addr.parse::<std::net::SocketAddr>()
                .ok()
                .filter(std::net::SocketAddr::is_ipv4)
                .map(|sa| sa.port())
        })
        .collect()
}

/// Outcome of executing a `fastcgi_pass` handler (`Served` vs `X-Accel-Redirect` /
/// `fastcgi_intercept_errors` internal re-dispatch).
enum FastCgiOutcome {
    Served,
    InternalRedirect(String),
}

struct AuthPlugins<'a> {
    basic: Option<&'a crate::auth::HtpasswdVerifier>,
    jwt: Option<(&'a crate::auth::JwtAuthenticator, bool)>,
    apikey: Option<&'a crate::auth::ApiKeyAuthenticator>,
    hmac: Option<&'a HmacAuthenticator>,
}

impl AuthPlugins<'_> {
    fn has_any(&self) -> bool {
        self.basic.is_some() || self.jwt.is_some() || self.apikey.is_some() || self.hmac.is_some()
    }
}

struct ScopedStage2Config<'a> {
    server_id: ServerId,
    srv_metrics_label: &'a str,
    waf_loc_idx: Option<usize>,
    pattern: &'a str,
    waf_policy: &'a ScopedWafPolicy,
    limit_reqs: &'a [LimitReqDirective],
    geo_acls: [Option<&'a AsnAcl>; 2],
    paranoia_crs: [Option<&'a CrsRuleSet>; 2],
    satisfy: SatisfyMode,
    has_auth: bool,
    has_hmac: bool,
    response_policy: &'a CompiledResponsePolicy,
    client_max_body_size: u64,
    is_fastcgi_route: bool,
    skip_body_preread: bool,
}

fn strip_client_connection_nominated_headers(req: &mut RequestHeader) {
    let nominated = collect_connection_nominated_headers(&req.headers, true);
    if nominated.is_empty() {
        return;
    }
    for nom in &nominated {
        req.remove_header(nom);
    }
    let mut kept_tokens: SmallVec<[&'static str; 3]> = SmallVec::new();
    for val in req.headers.get_all(header::CONNECTION) {
        for raw_tok in val.as_bytes().split(|&b| b == b',') {
            let trimmed = trim_ascii_bytes(raw_tok);
            let canonical = if trimmed.eq_ignore_ascii_case(b"upgrade") {
                Some("upgrade")
            } else if trimmed.eq_ignore_ascii_case(b"keep-alive") {
                Some("keep-alive")
            } else if trimmed.eq_ignore_ascii_case(b"close") {
                Some("close")
            } else {
                None
            };
            if let Some(tok) = canonical
                && !kept_tokens.contains(&tok)
            {
                kept_tokens.push(tok);
            }
        }
    }
    req.remove_header(&header::CONNECTION);
    if !kept_tokens.is_empty() {
        let joined = kept_tokens.join(", ");
        let _ = req.insert_header(header::CONNECTION, joined);
    }
}

fn validate_upstream_host_header(
    upstream_request: &RequestHeader,
    resolved_opt: Option<&ResolvedProxyPass>,
) -> PingoraResult<()> {
    let is_unix = resolved_opt.is_some_and(|r| {
        r.authority
            .get(..5)
            .is_some_and(|p| p.eq_ignore_ascii_case("unix:"))
    });
    let mut host_iter = upstream_request.headers.get_all(header::HOST).iter();
    let Some(first_host) = host_iter.next() else {
        return Ok(());
    };
    if host_iter.next().is_some() {
        return Err(Error::explain(
            ErrorType::HTTPStatus(400),
            "rejected duplicate upstream Host header",
        ));
    }
    if !is_unix {
        let valid = first_host
            .to_str()
            .ok()
            .and_then(|s| validate_and_normalize_host(s).ok())
            .is_some();
        if !valid {
            return Err(Error::explain(
                ErrorType::HTTPStatus(400),
                "rejected invalid upstream Host header",
            ));
        }
    }
    Ok(())
}

fn make_ssi_virtual_authorizer(
    snap: Arc<RuntimeSnapshot>,
    srv_id: ServerId,
) -> Arc<dyn Fn(&str) -> bool + Send + Sync> {
    Arc::new(move |virtual_uri: &str| {
        let path_part = virtual_uri.split_once('?').map_or(virtual_uri, |(p, _)| p);
        let Ok(norm) = normalize_path(path_part, snap.router.merge_slashes()) else {
            return false;
        };
        if crate::htaccess::is_hidden_ht_path(&norm) {
            return false;
        }
        let (Some(c_srv), Some(srv_ext)) = (snap.router.server(srv_id), snap.server_ext(srv_id))
        else {
            return false;
        };
        if srv_ext.waf_geo_acl.is_some() {
            return false;
        }
        if let Some(fast_loc) = c_srv.location_router.match_location_fast(&norm) {
            let (Some(c_loc), Some(r_ext)) = (
                c_srv.location(fast_loc.location_id),
                srv_ext.route(fast_loc.location_id),
            ) else {
                return false;
            };
            let waf_pol = snap
                .waf
                .policy_for(srv_id.0 as usize, Some(r_ext.waf_location_index));
            let has_auth = r_ext.auth_basic.is_some()
                || r_ext.auth_jwt.is_some()
                || r_ext.auth_apikey.is_some()
                || r_ext.auth_hmac.is_some()
                || r_ext.auth_request.as_ref().is_some_and(|a| a.uri.is_some());
            !c_loc.internal
                && c_loc.rewrite_phase.simple_static_return().is_none()
                && !has_auth
                && waf_pol.acl.is_empty()
                && r_ext.waf_geo_acl.is_none()
                && !r_ext.htaccess.enabled
        } else {
            let srv_waf_pol = snap.waf.policy_for(srv_id.0 as usize, None);
            let srv_has_auth = srv_ext.auth_basic.is_some()
                || srv_ext.auth_jwt.is_some()
                || srv_ext.auth_apikey.is_some()
                || srv_ext.auth_hmac.is_some();
            !srv_has_auth && srv_waf_pol.acl.is_empty() && !srv_ext.htaccess.enabled
        }
    })
}

struct RequestBodyState<'a> {
    req_headers_cache: &'a mut Option<Vec<(String, String)>>,
    buffered_inspect_body: &'a mut Option<Bytes>,
    body_read_attempted: &'a mut bool,
    declared_cl: Option<u64>,
    has_te_or_h2: bool,
}

struct SatisfyAuthTarget<'a> {
    server_id: ServerId,
    satisfy: SatisfyMode,
    waf_policy: &'a ScopedWafPolicy,
    plugins: &'a AuthPlugins<'a>,
    auth_request: Option<&'a AuthRequestConfig>,
    client_max_body_size: u64,
    is_fastcgi_route: bool,
}

impl NginoraProxy {
    async fn run_scoped_stage2_waf(
        &self,
        session: &mut Session,
        ctx: &mut NginoraCtx,
        snap: &RuntimeSnapshot,
        cfg: &ScopedStage2Config<'_>,
        body_state: &mut RequestBodyState<'_>,
    ) -> PingoraResult<Option<bool>> {
        let ct_hdr = session
            .req_header()
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok());
        let ce_hdr = session
            .req_header()
            .headers
            .get(header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .map(str::to_ascii_lowercase);
        ctx.content_encoding_lower.clone_from(&ce_hdr);

        let scoped_gate = if cfg.skip_body_preread {
            BodyGateDecision::SkipZeroCopy
        } else {
            snap.waf.check_body_gate_with_te(
                cfg.waf_policy,
                session.req_header().method.as_str(),
                ct_hdr,
                ce_hdr.as_deref(),
                body_state.declared_cl,
                body_state.has_te_or_h2,
            )
        };
        ctx.body_gate = scoped_gate;

        match scoped_gate {
            BodyGateDecision::RejectPayloadTooLarge413 => {
                ctx.waf_action = WafAction::Block;
                return self
                    .emit_local_error(session, ctx, snap, 413)
                    .await
                    .map(Some);
            }
            BodyGateDecision::RejectUnsupportedMediaType415 => {
                ctx.waf_action = WafAction::Block;
                return self
                    .emit_local_error(session, ctx, snap, 415)
                    .await
                    .map(Some);
            }
            BodyGateDecision::InspectPlaintext {
                known_truncated, ..
            }
            | BodyGateDecision::InspectCompressed {
                known_truncated, ..
            } => {
                session.as_downstream_mut().enable_retry_buffering();
                if known_truncated {
                    ctx.waf_body_truncated = true;
                    self.telemetry
                        .metrics
                        .record_waf_body_truncated(cfg.srv_metrics_label, cfg.pattern);
                }
            }
            BodyGateDecision::SkipZeroCopy => {}
        }

        // NGN-SEC-009 & NGN-AUDIT-013: Pre-read small (`Content-Length <= 64 KiB`), FastCGI, and
        // short chunked/H2 (`<= 48 KiB`) bodies in `request_filter`, while delegating `> 64 KiB` and
        // streaming chunked payloads exceeding `48 KiB` cleanly to `request_body_filter` without
        // truncating `FixedBuffer` or double-scoring anomaly scores!
        if !*body_state.body_read_attempted
            && ctx.waf_mode_override != Some(WafMode::Off)
            && let BodyGateDecision::InspectPlaintext {
                buffer_limit,
                on_body_limit,
                ..
            }
            | BodyGateDecision::InspectCompressed {
                buffer_limit,
                on_body_limit,
                ..
            } = scoped_gate
        {
            let should_preread = match body_state.declared_cl {
                Some(0) => false,
                Some(cl) => cfg.is_fastcgi_route || cl <= PINGORA_RETRY_BUF_LIMIT as u64,
                None => body_state.has_te_or_h2,
            };

            if should_preread {
                *body_state.body_read_attempted = true;
                let mut acc = BytesMut::new();
                while let Some(chunk) = session.as_downstream_mut().read_request_body().await? {
                    if cfg.client_max_body_size > 0
                        && (acc.len() as u64).saturating_add(chunk.len() as u64)
                            > cfg.client_max_body_size
                    {
                        return self
                            .emit_local_error(session, ctx, snap, 413)
                            .await
                            .map(Some);
                    }
                    acc.extend_from_slice(&chunk);

                    if on_body_limit == OnBodyLimit::Reject413 && acc.len() > buffer_limit {
                        ctx.waf_action = WafAction::Block;
                        return self
                            .emit_local_error(session, ctx, snap, 413)
                            .await
                            .map(Some);
                    }

                    if cfg.is_fastcgi_route {
                        if acc.len() > buffer_limit {
                            ctx.waf_body_truncated = true;
                            break;
                        }
                    } else if body_state.declared_cl.is_none() {
                        let safe_stop = if on_body_limit == OnBodyLimit::Reject413 {
                            buffer_limit.min(PINGORA_RETRY_BUF_LIMIT)
                        } else {
                            buffer_limit.min(CHUNKED_PROXY_SAFE_PREREAD_LIMIT)
                        };
                        if acc.len() >= safe_stop
                            || session.as_downstream().retry_buffer_truncated()
                        {
                            break;
                        }
                    }
                }

                if cfg.is_fastcgi_route {
                    let frozen = acc.clone().freeze();
                    ctx.fastcgi_preread_body = Some(acc);
                    *body_state.buffered_inspect_body = Some(frozen);
                } else {
                    *body_state.buffered_inspect_body = session
                        .as_downstream()
                        .get_retry_buffer()
                        .or_else(|| (!acc.is_empty()).then(|| acc.freeze()));
                }
            }
        }

        // Also pre-read `<= 64 KiB` body when `auth_hmac` is configured and body wasn't read yet (`NGN-AUDIT-016`).
        if cfg.has_hmac
            && !*body_state.body_read_attempted
            && body_state.buffered_inspect_body.is_none()
            && !cfg.skip_body_preread
            && (body_state
                .declared_cl
                .is_some_and(|n| n > 0 && n <= PINGORA_RETRY_BUF_LIMIT as u64)
                || (body_state.declared_cl.is_none() && body_state.has_te_or_h2))
            && let Some(status) = self
                .preread_hmac_body(
                    session,
                    ctx,
                    body_state.buffered_inspect_body,
                    body_state.body_read_attempted,
                    cfg.client_max_body_size,
                    cfg.is_fastcgi_route,
                )
                .await?
        {
            return self
                .emit_local_error(session, ctx, snap, status)
                .await
                .map(Some);
        }

        let decompressed_early_body: Vec<u8>;
        let inspect_body_slice: Option<&[u8]> =
            match (&scoped_gate, body_state.buffered_inspect_body.as_ref()) {
                (
                    BodyGateDecision::InspectPlaintext {
                        buffer_limit,
                        on_body_limit,
                        ..
                    },
                    Some(raw_bytes),
                ) => {
                    if on_body_limit == &OnBodyLimit::Reject413 && raw_bytes.len() > *buffer_limit {
                        ctx.waf_action = WafAction::Block;
                        return self
                            .emit_local_error(session, ctx, snap, 413)
                            .await
                            .map(Some);
                    }
                    if session.as_downstream_mut().is_body_done()
                        || raw_bytes.len() >= *buffer_limit
                    {
                        ctx.body_waf_inspected = true;
                        if raw_bytes.len() > *buffer_limit {
                            ctx.waf_body_truncated = true;
                        }
                        Some(
                            raw_bytes
                                .get(..(*buffer_limit).min(raw_bytes.len()))
                                .unwrap_or(raw_bytes),
                        )
                    } else {
                        // Stream is incomplete below `buffer_limit`; defer body CRS evaluation
                        // exclusively to `request_body_filter` to prevent double-scoring (`NGN-AUDIT-013`).
                        None
                    }
                }
                (
                    BodyGateDecision::InspectCompressed {
                        buffer_limit,
                        on_body_limit,
                        ..
                    },
                    Some(raw_bytes),
                ) => {
                    let is_complete = session.as_downstream_mut().is_body_done();
                    if is_complete || raw_bytes.len() >= *buffer_limit {
                        ctx.body_waf_inspected = true;
                        let enc_name = ce_hdr.as_deref().unwrap_or("gzip");
                        match decompress_bounded_stream(
                            raw_bytes,
                            enc_name,
                            *buffer_limit,
                            *on_body_limit,
                            !is_complete,
                        ) {
                            Ok((dec, truncated)) => {
                                if truncated {
                                    ctx.waf_body_truncated = true;
                                }
                                decompressed_early_body = dec;
                                Some(decompressed_early_body.as_slice())
                            }
                            Err(code) => {
                                ctx.waf_action = WafAction::Block;
                                return self
                                    .emit_local_error(session, ctx, snap, code)
                                    .await
                                    .map(Some);
                            }
                        }
                    } else {
                        None
                    }
                }
                _ => None,
            };

        let has_geo_acl = cfg.geo_acls.iter().any(Option::is_some);
        if !cfg.waf_policy.is_stage2_noop()
            || has_geo_acl
            || !cfg.limit_reqs.is_empty()
            || cfg.paranoia_crs.iter().any(Option::is_some)
            || !matches!(ctx.waf_mode_override, None | Some(WafMode::Off))
        {
            // NGN-AUDIT-040: Evaluate BOTH server and location GeoIP/ASN ACLs (never replace server ACL).
            if let Some(ip) = ctx.client_ip {
                for geo_acl in cfg.geo_acls.into_iter().flatten() {
                    if !matches!(geo_acl.check(ip), nginora_waf::AsnDecision::Allow(_)) {
                        ctx.waf_action = WafAction::Block;
                        return self
                            .emit_local_error(session, ctx, snap, 403)
                            .await
                            .map(Some);
                    }
                }
            }

            let resolved_zone_keys: SmallVec<[(&str, String); 4]> = if snap
                .custom_limit_zone_keys
                .is_empty()
                || (cfg.waf_policy.limit_reqs.is_empty()
                    && cfg.waf_policy.limit_conns.is_empty()
                    && cfg.limit_reqs.is_empty())
            {
                SmallVec::new()
            } else {
                let zone_hdrs = body_state
                    .req_headers_cache
                    .get_or_insert_with(|| collect_request_headers(session.req_header()));
                let var_ctx = make_var_ctx!(self, session, ctx, zone_hdrs);
                let mut var_eng = VarEngine::new(snap.router.var_tables(), &var_ctx, &mut ctx.vars);
                let mut out = SmallVec::with_capacity(snap.custom_limit_zone_keys.len());
                for (expr, tpl) in snap.custom_limit_zone_keys.iter() {
                    out.push((expr.as_ref(), var_eng.render_string(tpl)));
                }
                out
            };
            let custom_zone_refs: SmallVec<[(&str, &str); 4]> = resolved_zone_keys
                .iter()
                .map(|(expr, val)| (*expr, val.as_str()))
                .collect();

            if let Some(ref redis_rl) = snap.redis_rate_limit_zones
                && !cfg.limit_reqs.is_empty()
            {
                let ip_key = nginora_waf::canonical_rate_limit_ip_key(
                    ctx.client_ip.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                );
                let rl_decision = redis_rl
                    .check_all_async(cfg.limit_reqs, |key_expr| {
                        let trimmed = key_expr.trim();
                        if trimmed.is_empty()
                            || trimmed == "$binary_remote_addr"
                            || trimmed == "$remote_addr"
                        {
                            ip_key.as_str()
                        } else {
                            custom_zone_refs
                                .iter()
                                .find(|(expr, _)| *expr == trimmed)
                                .map_or(ip_key.as_str(), |(_, v)| *v)
                        }
                    })
                    .await;
                match rl_decision {
                    GcraDecision::Allow { sleep, .. } if !sleep.is_zero() => {
                        tokio::time::sleep(sleep).await;
                    }
                    GcraDecision::Rejected {
                        retry_after,
                        status,
                    } => {
                        ctx.waf_action = WafAction::RateLimit;
                        for lr in cfg.limit_reqs {
                            self.telemetry.metrics.record_ratelimit_rejection(&lr.zone);
                        }
                        let ra_secs = retry_after.as_secs().max(1).to_string();
                        if let Ok(hv) = HeaderValue::from_str(&ra_secs) {
                            ctx.extra_error_headers.push((header::RETRY_AFTER, hv));
                        }
                        return self
                            .emit_local_error(session, ctx, snap, status)
                            .await
                            .map(Some);
                    }
                    _ => {}
                }
            }

            let stage2 = {
                let mut extra_hdr_refs: SmallVec<[(&str, &str); 16]> =
                    SmallVec::with_capacity(session.req_header().headers.len());
                for (hn, hv) in &session.req_header().headers {
                    let ks = hn.as_str();
                    if ks != "host"
                        && ks != "user-agent"
                        && ks != "cookie"
                        && let Ok(vs) = hv.to_str()
                    {
                        extra_hdr_refs.push((ks, vs));
                    }
                }
                let ua_ref = session
                    .req_header()
                    .headers
                    .get(header::USER_AGENT)
                    .and_then(|v| v.to_str().ok());

                let mut cookie_iter = session
                    .req_header()
                    .headers
                    .get_all(header::COOKIE)
                    .iter()
                    .filter_map(|v| v.to_str().ok());
                let cookies_cow: Option<Cow<'_, str>> =
                    match (cookie_iter.next(), cookie_iter.next()) {
                        (None, _) => None,
                        (Some(first), None) => {
                            let trimmed = first.trim();
                            (!trimmed.is_empty()).then_some(Cow::Borrowed(trimmed))
                        }
                        (Some(first), Some(second)) => join_cookie_headers(
                            std::iter::once(first)
                                .chain(std::iter::once(second))
                                .chain(cookie_iter),
                        )
                        .map(Cow::Owned),
                    };

                let req_insp = RequestInspectionInput {
                    method: session.req_header().method.as_str(),
                    uri: &ctx.normalized_uri,
                    query: (!ctx.query_args.is_empty()).then_some(ctx.query_args.as_str()),
                    host: (!ctx.normalized_host.is_empty()).then_some(ctx.normalized_host.as_str()),
                    user_agent: ua_ref,
                    cookies: cookies_cow.as_deref(),
                    extra_headers: &extra_hdr_refs,
                    content_length: body_state.declared_cl,
                    body: inspect_body_slice,
                    body_truncated: ctx.waf_body_truncated,
                };

                let satisfy_any_mode = cfg.satisfy == SatisfyMode::Any
                    && cfg.has_auth
                    && !cfg.waf_policy.acl.is_empty();
                let stage2_in = Stage2Input {
                    client_ip: ctx.client_ip.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                    custom_zone_keys: &custom_zone_refs,
                    request: req_insp.clone(),
                };
                let mut out = if satisfy_any_mode {
                    snap.waf
                        .evaluate_stage2_skip_acl(cfg.waf_policy, &stage2_in)
                } else {
                    snap.waf.evaluate_stage2(cfg.waf_policy, &stage2_in)
                };

                // Evaluate server and location `paranoia_level` overrides if configured.
                if cfg.waf_policy.config.mode != WafMode::Off && out.action == WafAction::Allow {
                    let mut prev_ptr: Option<*const CrsRuleSet> = None;
                    for override_crs in cfg.paranoia_crs.into_iter().flatten() {
                        let ptr = std::ptr::from_ref(override_crs);
                        if prev_ptr == Some(ptr) {
                            continue;
                        }
                        prev_ptr = Some(ptr);
                        let ov_eval = override_crs
                            .evaluate(&req_insp, cfg.waf_policy.config.anomaly_threshold);
                        if ov_eval.threshold_exceeded {
                            out.crs = ov_eval;
                            match cfg.waf_policy.config.mode {
                                WafMode::Off => {}
                                WafMode::DetectOnly => {
                                    out.action = WafAction::DetectOnly;
                                }
                                WafMode::Block => {
                                    out.action = WafAction::Block;
                                    out.http_status = 403;
                                }
                                WafMode::Challenge => {
                                    let is_nav = matches!(
                                        session.req_header().method,
                                        http::Method::GET | http::Method::HEAD
                                    );
                                    if is_nav {
                                        let rt = if ctx.query_args.is_empty() {
                                            ctx.normalized_uri.clone()
                                        } else {
                                            format!("{}?{}", ctx.normalized_uri, ctx.query_args)
                                        };
                                        let page = cfg
                                            .waf_policy
                                            .challenge_engine
                                            .generate_challenge_for_host(
                                                ctx.client_ip
                                                    .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                                                (!ctx.normalized_host.is_empty())
                                                    .then_some(ctx.normalized_host.as_str()),
                                                &rt,
                                            );
                                        out.http_status = page.status;
                                        out.challenge_page = Some(page);
                                        out.action = WafAction::Challenge;
                                    } else {
                                        out.action = WafAction::Block;
                                        out.http_status = 403;
                                    }
                                }
                            }
                            break;
                        }
                    }
                }

                out
            };

            let should_short_circuit = match ctx.waf_mode_override {
                Some(WafMode::Off) | Some(WafMode::DetectOnly) => {
                    stage2.action == WafAction::RateLimit
                        || (stage2.action == WafAction::Block && stage2.crs.matches.is_empty())
                }
                _ => stage2.should_short_circuit(),
            };
            let stage2_action_str = stage2.action_str();
            ctx.waf_action = stage2.action;
            ctx.waf_score = stage2.crs.total_score;
            ctx.waf_score_str = StackAscii::from_display(ctx.waf_score);
            ctx.conn_guards = stage2.conn_guards;

            for m in &stage2.crs.matches {
                let id_str = m.rule_id.to_string();
                let cat_str = format!("{:?}", m.category).to_ascii_lowercase();
                self.telemetry
                    .metrics
                    .record_waf_event(stage2_action_str, &id_str, &cat_str);
            }

            if should_short_circuit {
                if stage2.action == WafAction::RateLimit {
                    for lr in &cfg.waf_policy.limit_reqs {
                        self.telemetry.metrics.record_ratelimit_rejection(&lr.zone);
                    }
                    if let Some(ra) = stage2.retry_after {
                        let secs = ra.as_secs().max(1).to_string();
                        if let Ok(hv) = HeaderValue::from_str(&secs) {
                            ctx.extra_error_headers.push((header::RETRY_AFTER, hv));
                        }
                    }
                    return self
                        .emit_local_error(session, ctx, snap, stage2.http_status)
                        .await
                        .map(Some);
                }

                if let Some(page) = stage2.challenge_page {
                    let sent = LocalResponseWriter::write_buffered(
                        session,
                        page.status,
                        Some("text/html; charset=utf-8"),
                        &[(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
                        Bytes::from(page.html),
                        cfg.response_policy,
                        &|_| None,
                    )
                    .await?;
                    ctx.local_status = Some(page.status);
                    ctx.response_bytes_sent = sent as u64;
                    return Ok(Some(true));
                }

                return self
                    .emit_local_error(session, ctx, snap, stage2.http_status)
                    .await
                    .map(Some);
            }

            if !stage2.pacing_sleep.is_zero() {
                tokio::time::sleep(stage2.pacing_sleep).await;
            }
        }

        let _ = (cfg.server_id, cfg.waf_loc_idx);
        Ok(None)
    }

    async fn preread_hmac_body(
        &self,
        session: &mut Session,
        ctx: &mut NginoraCtx,
        buffered_inspect_body: &mut Option<Bytes>,
        body_read_attempted: &mut bool,
        client_max_body_size: u64,
        is_fastcgi_route: bool,
    ) -> PingoraResult<Option<u16>> {
        *body_read_attempted = true;
        if !is_fastcgi_route {
            session.as_downstream_mut().enable_retry_buffering();
        }
        let mut acc = BytesMut::new();
        while let Some(chunk) = session.as_downstream_mut().read_request_body().await? {
            if client_max_body_size > 0
                && (acc.len() as u64).saturating_add(chunk.len() as u64) > client_max_body_size
            {
                return Ok(Some(413));
            }
            if !is_fastcgi_route && acc.len().saturating_add(chunk.len()) > PINGORA_RETRY_BUF_LIMIT
            {
                return Ok(Some(413));
            }
            acc.extend_from_slice(&chunk);
        }
        if is_fastcgi_route {
            let frozen = acc.clone().freeze();
            ctx.fastcgi_preread_body = Some(acc);
            *buffered_inspect_body = Some(frozen);
        } else {
            *buffered_inspect_body = session
                .as_downstream()
                .get_retry_buffer()
                .or_else(|| Some(acc.freeze()));
        }
        Ok(None)
    }

    async fn enforce_satisfy_and_auth(
        &self,
        session: &mut Session,
        ctx: &mut NginoraCtx,
        snap: &RuntimeSnapshot,
        target: &SatisfyAuthTarget<'_>,
        body_state: &mut RequestBodyState<'_>,
    ) -> PingoraResult<Option<u16>> {
        let auth_req_uri = target.auth_request.and_then(|a| a.uri.as_deref());
        let has_auth = target.plugins.has_any() || auth_req_uri.is_some();
        if !has_auth {
            return Ok(None);
        }

        if target.satisfy == SatisfyMode::Any && !target.waf_policy.acl.is_empty() {
            let eff_ip = ctx.client_ip.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
            if target.waf_policy.acl.check(eff_ip) == AccessDecision::Allow {
                return Ok(None);
            }
        }

        if target.plugins.hmac.is_some()
            && !*body_state.body_read_attempted
            && body_state.buffered_inspect_body.is_none()
            && (body_state
                .declared_cl
                .is_some_and(|n| n > 0 && n <= PINGORA_RETRY_BUF_LIMIT as u64)
                || (body_state.declared_cl.is_none() && body_state.has_te_or_h2))
            && let Some(status) = self
                .preread_hmac_body(
                    session,
                    ctx,
                    body_state.buffered_inspect_body,
                    body_state.body_read_attempted,
                    target.client_max_body_size,
                    target.is_fastcgi_route,
                )
                .await?
        {
            return Ok(Some(status));
        }

        let body_bytes = body_state.buffered_inspect_body.as_deref();
        match target.satisfy {
            SatisfyMode::All => {
                if let Err((status, www_opt)) = self
                    .enforce_auth_plugins(
                        session,
                        ctx,
                        target.plugins,
                        body_bytes,
                        SatisfyMode::All,
                    )
                    .await
                {
                    if let Some(www) = www_opt
                        && let Ok(hv) = HeaderValue::from_str(&www)
                    {
                        ctx.extra_error_headers.push((header::WWW_AUTHENTICATE, hv));
                    }
                    return Ok(Some(status));
                }
                if let Some(auth_cfg) = target.auth_request
                    && let Some(ref auth_uri) = auth_cfg.uri
                    && let Some(deny_status) = self
                        .execute_auth_subrequest(
                            session,
                            ctx,
                            snap,
                            target.server_id,
                            auth_uri,
                            &auth_cfg.set_vars,
                        )
                        .await?
                {
                    return Ok(Some(deny_status));
                }
                Ok(None)
            }
            SatisfyMode::Any => {
                let mut first_failure: Option<(u16, Option<String>)> = None;
                if target.plugins.has_any() {
                    match self
                        .enforce_auth_plugins(
                            session,
                            ctx,
                            target.plugins,
                            body_bytes,
                            SatisfyMode::Any,
                        )
                        .await
                    {
                        Ok(()) => return Ok(None),
                        Err(fail) => first_failure = Some(fail),
                    }
                }
                if let Some(auth_cfg) = target.auth_request
                    && let Some(ref auth_uri) = auth_cfg.uri
                {
                    match self
                        .execute_auth_subrequest(
                            session,
                            ctx,
                            snap,
                            target.server_id,
                            auth_uri,
                            &auth_cfg.set_vars,
                        )
                        .await?
                    {
                        None => return Ok(None),
                        Some(deny_status) => {
                            if first_failure.is_none() {
                                first_failure = Some((deny_status, None));
                            }
                        }
                    }
                }
                if let Some((status, www_opt)) = first_failure {
                    if let Some(www) = www_opt
                        && let Ok(hv) = HeaderValue::from_str(&www)
                    {
                        ctx.extra_error_headers.push((header::WWW_AUTHENTICATE, hv));
                    }
                    return Ok(Some(status));
                }
                Ok(None)
            }
        }
    }

    async fn enforce_auth_plugins(
        &self,
        session: &mut Session,
        ctx: &mut NginoraCtx,
        plugins: &AuthPlugins<'_>,
        body_bytes: Option<&[u8]>,
        satisfy: SatisfyMode,
    ) -> Result<(), (u16, Option<String>)> {
        let auth_basic = plugins.basic;
        let auth_jwt = plugins.jwt;
        let auth_apikey = plugins.apikey;
        let auth_hmac = plugins.hmac;
        let auth_hdr = session
            .req_header()
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);

        let mut first_failure: Option<(u16, Option<String>)> = None;

        if let Some(basic) = auth_basic {
            match basic
                .authenticate_authorization_header(auth_hdr.as_deref())
                .await
            {
                AuthOutcome::Authenticated(ident) => {
                    if let Some(subj) = ident.subject {
                        ctx.remote_user = Some(subj);
                    }
                    if satisfy == SatisfyMode::Any {
                        return Ok(());
                    }
                }
                AuthOutcome::Challenge(ch) => {
                    if satisfy == SatisfyMode::All {
                        return Err((ch.status, ch.www_authenticate));
                    }
                    if first_failure.is_none() {
                        first_failure = Some((ch.status, ch.www_authenticate));
                    }
                }
            }
        }

        if let Some((jwt, has_jwks_uri)) = auth_jwt {
            if has_jwks_uri && jwt.jwks_key_count() == 0 {
                let _ = jwt.refresh_jwks_if_due().await;
            }
            match jwt.authenticate_authorization_header(auth_hdr.as_deref()) {
                AuthOutcome::Authenticated(ident) => {
                    if let Some(subj) = ident.subject {
                        ctx.remote_user = Some(subj);
                    }
                    let mut bag_claims = SmallVec::new();
                    let mut ctx_claims = Vec::with_capacity(ident.claims.len());
                    for (k, v) in ident.claims {
                        bag_claims.push((k.clone().into_boxed_str(), v.clone().into_boxed_str()));
                        ctx_claims.push((k, v));
                    }
                    ctx.vars.set_jwt_claims(bag_claims);
                    ctx.jwt_claims = ctx_claims;
                    if satisfy == SatisfyMode::Any {
                        return Ok(());
                    }
                }
                AuthOutcome::Challenge(ch) => {
                    if satisfy == SatisfyMode::All {
                        return Err((ch.status, ch.www_authenticate));
                    }
                    if first_failure.is_none() {
                        first_failure = Some((ch.status, ch.www_authenticate));
                    }
                }
            }
        }

        if let Some(apikey) = auth_apikey {
            let query_opt = (!ctx.query_args.is_empty()).then_some(ctx.query_args.as_str());
            match apikey.authenticate(&session.req_header().headers, query_opt) {
                AuthOutcome::Authenticated(ident) => {
                    if ctx.remote_user.is_none() {
                        ctx.remote_user = ident.subject;
                    }
                    if satisfy == SatisfyMode::Any {
                        return Ok(());
                    }
                }
                AuthOutcome::Challenge(ch) => {
                    if satisfy == SatisfyMode::All {
                        return Err((ch.status, ch.www_authenticate));
                    }
                    if first_failure.is_none() {
                        first_failure = Some((ch.status, ch.www_authenticate));
                    }
                }
            }
        }

        if let Some(hmac_auth) = auth_hmac {
            let sig_hdr = session
                .req_header()
                .headers
                .get(hmac_auth.header_name())
                .and_then(|v| v.to_str().ok());
            let ts_hdr = session
                .req_header()
                .headers
                .get("x-timestamp")
                .and_then(|v| v.to_str().ok());
            // NGN-AUDIT-016: Always require and bound `X-Timestamp` skew (`<= 300s`), and
            // cryptographically verify any claimed `X-Content-SHA256` against the actual body!
            let max_skew = Some(Duration::from_secs(300));
            let has_no_body = {
                let req = session.req_header();
                parse_content_length_u64(req) == Some(0)
                    || (parse_content_length_u64(req).is_none()
                        && !has_transfer_encoding_or_h2_body(session))
            };
            let actual_sha: Option<String> = if let Some(bytes) = body_bytes {
                Some(HmacAuthenticator::body_sha256_hex(bytes))
            } else if has_no_body {
                Some(HmacAuthenticator::body_sha256_hex(b""))
            } else {
                None
            };
            let claimed_sha_opt = session
                .req_header()
                .headers
                .get("x-content-sha256")
                .and_then(|v| v.to_str().ok());
            let body_digest_valid = match (claimed_sha_opt, actual_sha.as_deref()) {
                (Some(claimed), Some(actual)) => {
                    let claimed_lower = claimed.trim().to_ascii_lowercase();
                    claimed_lower.len() == actual.len()
                        && bool::from(claimed_lower.as_bytes().ct_eq(actual.as_bytes()))
                }
                (Some(_), None) => false,
                (None, Some(_)) | (None, None) => true,
            };

            let req_uri = if ctx.raw_request_uri.is_empty() {
                ctx.normalized_uri.as_str()
            } else {
                ctx.raw_request_uri.as_str()
            };
            let hmac_outcome = if !body_digest_valid {
                Err((401, None))
            } else {
                match hmac_auth.authenticate(
                    session.req_header().method.as_str(),
                    req_uri,
                    ts_hdr,
                    actual_sha.as_deref(),
                    sig_hdr,
                    max_skew,
                ) {
                    AuthOutcome::Authenticated(ident) => {
                        if ctx.remote_user.is_none() {
                            ctx.remote_user = ident.subject;
                        }
                        Ok(())
                    }
                    AuthOutcome::Challenge(ch) => Err((ch.status, ch.www_authenticate)),
                }
            };

            match hmac_outcome {
                Ok(()) => {
                    if satisfy == SatisfyMode::Any {
                        return Ok(());
                    }
                }
                Err(fail) => {
                    if satisfy == SatisfyMode::All {
                        return Err(fail);
                    }
                    if first_failure.is_none() {
                        first_failure = Some(fail);
                    }
                }
            }
        }

        if satisfy == SatisfyMode::Any
            && let Some(fail) = first_failure
        {
            return Err(fail);
        }
        Ok(())
    }

    async fn run_wasm_request_filters(
        &self,
        session: &mut Session,
        ctx: &mut NginoraCtx,
        snap: &RuntimeSnapshot,
        plugins: &[Arc<crate::wasm::WasmFilterPlugin>],
        policy: &CompiledResponsePolicy,
        comp_ext: &CompressionExtConfig,
    ) -> PingoraResult<Option<bool>> {
        if plugins.is_empty() {
            return Ok(None);
        }
        let mut hdrs = collect_request_headers(session.req_header());
        for plugin in plugins {
            match plugin.run_request_headers_async(&mut hdrs).await {
                Ok(exec) => match exec.outcome {
                    crate::wasm::WasmFilterOutcome::Continue => {}
                    crate::wasm::WasmFilterOutcome::Pause => break,
                    crate::wasm::WasmFilterOutcome::LocalResponse(local) => {
                        let extra: Vec<(HeaderName, HeaderValue)> = local
                            .headers
                            .iter()
                            .filter_map(|(k, v)| {
                                let hn = HeaderName::from_bytes(k.as_bytes()).ok()?;
                                let hv = HeaderValue::from_str(v).ok()?;
                                Some((hn, hv))
                            })
                            .collect();
                        let dyn_vars = self.resolve_dynamic_policy_vars(session, ctx, snap, policy);
                        let sent = LocalResponseWriter::write_buffered_with_ext(
                            session,
                            local.status_code,
                            None,
                            &extra,
                            Bytes::from(local.body),
                            (policy, comp_ext),
                            &|var| {
                                dyn_vars
                                    .iter()
                                    .find(|(k, _)| k == var)
                                    .map(|(_, v)| Cow::Borrowed(v.as_str()))
                            },
                        )
                        .await?;
                        ctx.local_status = Some(local.status_code);
                        ctx.response_bytes_sent = sent as u64;
                        return Ok(Some(true));
                    }
                },
                Err(err) => {
                    tracing::warn!(error = %err, "wasm request filter failed; rejecting 500");
                    return self
                        .emit_local_error(session, ctx, snap, 500)
                        .await
                        .map(Some);
                }
            }
        }
        apply_mutated_request_headers(session.req_header_mut(), &hdrs);
        Ok(None)
    }
}

fn build_redirect_url_options<'a>(
    proxy: &NginoraProxy,
    fallback_host: &'a str,
    ctx: &'a NginoraCtx,
    absolute_redirect: bool,
    port_in_redirect: bool,
    server_name_in_redirect: bool,
    primary_server_name: &'a str,
) -> RedirectUrlOptions<'a> {
    let host = if !ctx.normalized_host.is_empty() {
        ctx.normalized_host.as_str()
    } else {
        fallback_host
    };
    let port_str = if !ctx.server_port_str.as_str().is_empty() {
        ctx.server_port_str.as_str()
    } else {
        proxy.listener_port_str()
    };
    RedirectUrlOptions {
        absolute_redirect,
        port_in_redirect,
        server_name_in_redirect,
        scheme: proxy.scheme_str(ctx),
        host: Some(host),
        server_name: (!primary_server_name.is_empty()).then_some(primary_server_name),
        server_port: port_str.parse::<u16>().ok(),
    }
}

fn apply_mutated_request_headers(req: &mut RequestHeader, next: &[(String, String)]) {
    let existing: SmallVec<[HeaderName; 16]> = req.headers.keys().cloned().collect();
    for k in existing {
        req.remove_header(&k);
    }
    for (k, v) in next {
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            let _ = req.append_header(hn, hv);
        }
    }
}

fn apply_mutated_response_headers(resp: &mut ResponseHeader, next: &[(String, String)]) {
    let existing: SmallVec<[HeaderName; 16]> = resp.headers.keys().cloned().collect();
    for k in existing {
        resp.remove_header(&k);
    }
    for (k, v) in next {
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            let _ = resp.append_header(hn, hv);
        }
    }
}

fn abort_outbound_waf_stream(
    ctx: &mut NginoraCtx,
    body: &mut Option<Bytes>,
    reason: &'static str,
) -> PingoraResult<Option<Duration>> {
    ctx.waf_action = WafAction::Block;
    ctx.response_sub_filter = None;
    ctx.stream_compressor = None;
    ctx.outbound_waf_buffer = None;
    ctx.outbound_waf_checked = true;
    ctx.pending_outbound_body.clear();
    *body = None;
    Err(Error::explain(ErrorType::HTTPStatus(502), reason))
}

fn is_sse_content_type(ct: Option<&str>) -> bool {
    ct.and_then(|raw| raw.split(';').next())
        .map(str::trim)
        .is_some_and(|mime| mime.eq_ignore_ascii_case("text/event-stream"))
}

fn has_x_accel_no_buffering(headers: &http::HeaderMap) -> bool {
    headers
        .get("x-accel-buffering")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("no"))
}

fn is_inspectable_response_ct(ct: Option<&str>) -> bool {
    let Some(raw) = ct else {
        return true;
    };
    let lower = raw.trim().to_ascii_lowercase();
    lower.is_empty()
        || lower.starts_with("text/")
        || lower.starts_with("application/json")
        || lower.starts_with("application/xml")
        || lower.starts_with("application/javascript")
        || lower.starts_with("application/x-www-form-urlencoded")
}

fn format_duration_secs<const N: usize>(dur: Duration) -> StackAscii<N> {
    let total_ms = dur.as_millis();
    let secs = total_ms / 1000;
    let millis = total_ms % 1000;
    StackAscii::from_display(format!("{secs}.{millis:03}"))
}

fn push_upstream_status(ctx: &mut NginoraCtx, status: u16) {
    ctx.upstream_statuses.push(status);
    use std::fmt::Write as _;
    if !ctx.upstream_status_str.as_str().is_empty() {
        let _ = write!(ctx.upstream_status_str, ", {status}");
    } else {
        let _ = write!(ctx.upstream_status_str, "{status}");
    }
}

fn refresh_dynamic_time_vars(ctx: &mut NginoraCtx) {
    ctx.request_time_str = format_duration_secs(ctx.started_at.elapsed());
    let now = time::OffsetDateTime::now_utc();
    let month_abbr = match now.month() {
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
    ctx.time_iso8601_str = StackAscii::from_display(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}+00:00",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second(),
    ));
    ctx.time_local_str = StackAscii::from_display(format!(
        "{:02}/{month_abbr}/{:04}:{:02}:{:02}:{:02} +0000",
        now.day(),
        now.year(),
        now.hour(),
        now.minute(),
        now.second(),
    ));
}

fn has_remaining_retry_budget(
    snap: &RuntimeSnapshot,
    ctx: &NginoraCtx,
    pol: &CompiledRetryPolicy,
) -> bool {
    if pol.disabled {
        return false;
    }
    if let Some(max_dur) = pol.timeout
        && ctx.started_at.elapsed() >= max_dur
    {
        return false;
    }
    let total_peers = ctx
        .upstream_id
        .and_then(|uid| snap.upstream(uid))
        .map_or(1_u8, |p| {
            u8::try_from(p.all_peers().len().min(16)).unwrap_or(16)
        });
    let max_tries = if pol.max_tries == 0 {
        total_peers.max(1)
    } else {
        pol.max_tries.min(total_peers.max(1))
    };
    ctx.upstream_tries < max_tries
}

fn format_redirect_location_prefix(opts: &RedirectUrlOptions<'_>, location_prefix: &str) -> String {
    if !opts.absolute_redirect {
        return location_prefix.to_owned();
    }
    let host_part = if opts.server_name_in_redirect {
        opts.server_name
            .filter(|s| !s.is_empty())
            .or(opts.host)
            .unwrap_or("localhost")
    } else {
        opts.host.filter(|s| !s.is_empty()).unwrap_or("localhost")
    };
    let default_port = if opts.scheme == "https" { 443 } else { 80 };
    let port = opts.server_port.unwrap_or(default_port);
    if opts.port_in_redirect && port != default_port {
        format!(
            "{}://{}:{}{}",
            opts.scheme, host_part, port, location_prefix
        )
    } else {
        format!("{}://{}{}", opts.scheme, host_part, location_prefix)
    }
}

fn rewrite_redirect_value(
    raw: &str,
    rules: &[CompiledProxyRedirect],
    opts: &RedirectUrlOptions<'_>,
    var_eng: &mut VarEngine<'_>,
) -> Option<String> {
    for rule in rules {
        match rule {
            CompiledProxyRedirect::Off => return None,
            CompiledProxyRedirect::Default {
                pass_prefix,
                location_prefix,
            } => {
                if !pass_prefix.is_empty()
                    && let Some(rest) = raw.strip_prefix(pass_prefix.as_ref())
                {
                    let target_base = format_redirect_location_prefix(opts, location_prefix);
                    if let Some(stripped) = rest.strip_prefix('/')
                        && target_base.ends_with('/')
                    {
                        return Some(format!("{target_base}{stripped}"));
                    }
                    if !target_base.ends_with('/') && !rest.is_empty() && !rest.starts_with('/') {
                        return Some(format!("{target_base}/{rest}"));
                    }
                    return Some(format!("{target_base}{rest}"));
                }
            }
            CompiledProxyRedirect::Exact { from, to } => {
                let from_val = var_eng.render_string(from);
                if !from_val.is_empty()
                    && let Some(rest) = raw.strip_prefix(from_val.as_str())
                {
                    let to_val = var_eng.render_string(to);
                    if to_val.starts_with('/') && opts.absolute_redirect {
                        return Some(format!(
                            "{}{}",
                            format_redirect_location_prefix(opts, &to_val),
                            rest
                        ));
                    }
                    return Some(format!("{to_val}{rest}"));
                }
            }
            CompiledProxyRedirect::Regex { regex, replacement } => {
                if let Some(caps) = regex.captures(raw) {
                    let mut cap_vec: SmallVec<[Box<str>; 4]> = SmallVec::new();
                    for i in 1..caps.len().min(10) {
                        let val = caps.get(i).map_or("", |m| m.as_str());
                        cap_vec.push(val.to_owned().into_boxed_str());
                    }
                    var_eng.bag_mut().set_captures(cap_vec);
                    let rep_str = var_eng.render_string(replacement);
                    if let Some(m) = caps.get(0) {
                        let mut out = String::with_capacity(raw.len() + rep_str.len());
                        out.push_str(raw.get(..m.start()).unwrap_or(""));
                        out.push_str(&rep_str);
                        out.push_str(raw.get(m.end()..).unwrap_or(""));
                        return Some(out);
                    }
                }
            }
        }
    }
    None
}

fn apply_proxy_redirect_rules(
    resp: &mut ResponseHeader,
    rules: &[CompiledProxyRedirect],
    opts: &RedirectUrlOptions<'_>,
    var_eng: &mut VarEngine<'_>,
) {
    if let Some(loc_val) = resp.headers.get(header::LOCATION).cloned()
        && let Ok(loc_str) = loc_val.to_str()
        && let Some(rewritten) = rewrite_redirect_value(loc_str, rules, opts, var_eng)
        && let Ok(hv) = HeaderValue::from_str(&rewritten)
    {
        let _ = resp.insert_header(header::LOCATION, hv);
    }

    if let Some(ref_val) = resp.headers.get("refresh").cloned()
        && let Ok(ref_str) = ref_val.to_str()
    {
        // Format: `N; url=http://...` (case-insensitive `url=`).
        let lower = ref_str.to_ascii_lowercase();
        if let Some(pos) = lower.find("url=") {
            let url_start = pos + 4;
            let prefix = ref_str.get(..url_start).unwrap_or("");
            let url_part = ref_str.get(url_start..).unwrap_or("").trim();
            if let Some(rewritten) = rewrite_redirect_value(url_part, rules, opts, var_eng)
                && let Ok(hv) = HeaderValue::from_str(&format!("{prefix}{rewritten}"))
            {
                let _ = resp.insert_header("refresh", hv);
            }
        }
    }
}

fn eval_cookie_rewrite_rules(
    val: &str,
    rules: &[CompiledCookieRewrite],
    var_eng: &mut VarEngine<'_>,
) -> Option<String> {
    for rule in rules {
        match rule {
            CompiledCookieRewrite::Exact {
                pattern,
                replacement,
            } => {
                if val.eq_ignore_ascii_case(pattern.as_ref()) {
                    return Some(var_eng.render_string(replacement));
                }
            }
            CompiledCookieRewrite::Regex { regex, replacement } => {
                if let Some(caps) = regex.captures(val) {
                    let mut cap_vec: SmallVec<[Box<str>; 4]> = SmallVec::new();
                    for i in 1..caps.len().min(10) {
                        cap_vec.push(
                            caps.get(i)
                                .map_or("", |m| m.as_str())
                                .to_owned()
                                .into_boxed_str(),
                        );
                    }
                    var_eng.bag_mut().set_captures(cap_vec);
                    let rep_str = var_eng.render_string(replacement);
                    if let Some(m) = caps.get(0) {
                        let mut out = String::with_capacity(val.len() + rep_str.len());
                        out.push_str(val.get(..m.start()).unwrap_or(""));
                        out.push_str(&rep_str);
                        out.push_str(val.get(m.end()..).unwrap_or(""));
                        return Some(out);
                    }
                }
            }
        }
    }
    None
}

fn rewrite_single_set_cookie(
    raw: &str,
    domains: &[CompiledCookieRewrite],
    paths: &[CompiledCookieRewrite],
    flags: &[CompiledCookieFlag],
    var_eng: &mut VarEngine<'_>,
) -> String {
    let mut parts = raw.split(';');
    let Some(name_val) = parts.next() else {
        return raw.to_owned();
    };
    let cookie_name = name_val
        .split_once('=')
        .map_or(name_val.trim(), |(n, _)| n.trim());

    let mut attrs: Vec<String> = Vec::new();
    let mut has_secure = false;
    let mut has_httponly = false;
    let mut samesite_idx: Option<usize> = None;

    for raw_attr in parts {
        let attr = raw_attr.trim();
        if attr.is_empty() {
            continue;
        }
        if let Some((k, v)) = attr.split_once('=') {
            let k_trim = k.trim();
            let v_trim = v.trim();
            if k_trim.eq_ignore_ascii_case("domain") && !domains.is_empty() {
                let new_dom = eval_cookie_rewrite_rules(v_trim, domains, var_eng)
                    .unwrap_or_else(|| v_trim.to_owned());
                if !new_dom.eq_ignore_ascii_case("off") && !new_dom.is_empty() {
                    attrs.push(format!("Domain={new_dom}"));
                }
                continue;
            }
            if k_trim.eq_ignore_ascii_case("path") && !paths.is_empty() {
                let new_path = eval_cookie_rewrite_rules(v_trim, paths, var_eng)
                    .unwrap_or_else(|| v_trim.to_owned());
                attrs.push(format!("Path={new_path}"));
                continue;
            }
            if k_trim.eq_ignore_ascii_case("samesite") {
                samesite_idx = Some(attrs.len());
            }
        } else if attr.eq_ignore_ascii_case("secure") {
            has_secure = true;
        } else if attr.eq_ignore_ascii_case("httponly") {
            has_httponly = true;
        }
        attrs.push(attr.to_owned());
    }

    for rule in flags {
        let matched = match rule {
            CompiledCookieFlag::Exact { cookie, .. } => cookie_name == cookie.as_ref(),
            CompiledCookieFlag::Regex { regex, .. } => regex.is_match(cookie_name),
        };
        if !matched {
            continue;
        }
        let flag_list = match rule {
            CompiledCookieFlag::Exact { flags, .. } | CompiledCookieFlag::Regex { flags, .. } => {
                flags
            }
        };
        for flag in flag_list.iter() {
            match flag.as_ref() {
                "secure" => {
                    if !has_secure {
                        attrs.push("Secure".to_owned());
                        has_secure = true;
                    }
                }
                "nosecure" => {
                    attrs.retain(|a| !a.eq_ignore_ascii_case("secure"));
                    has_secure = false;
                }
                "httponly" => {
                    if !has_httponly {
                        attrs.push("HttpOnly".to_owned());
                        has_httponly = true;
                    }
                }
                "nohttponly" => {
                    attrs.retain(|a| !a.eq_ignore_ascii_case("httponly"));
                    has_httponly = false;
                }
                "nosamesite" => {
                    attrs.retain(|a| {
                        !a.split_once('=')
                            .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("samesite"))
                    });
                    samesite_idx = None;
                }
                "samesite=strict" => {
                    if let Some(idx) = samesite_idx
                        && let Some(slot) = attrs.get_mut(idx)
                    {
                        *slot = "SameSite=Strict".to_owned();
                    } else {
                        samesite_idx = Some(attrs.len());
                        attrs.push("SameSite=Strict".to_owned());
                    }
                }
                "samesite=lax" => {
                    if let Some(idx) = samesite_idx
                        && let Some(slot) = attrs.get_mut(idx)
                    {
                        *slot = "SameSite=Lax".to_owned();
                    } else {
                        samesite_idx = Some(attrs.len());
                        attrs.push("SameSite=Lax".to_owned());
                    }
                }
                "samesite=none" => {
                    if let Some(idx) = samesite_idx
                        && let Some(slot) = attrs.get_mut(idx)
                    {
                        *slot = "SameSite=None".to_owned();
                    } else {
                        samesite_idx = Some(attrs.len());
                        attrs.push("SameSite=None".to_owned());
                    }
                }
                _ => {}
            }
        }
    }

    if attrs.is_empty() {
        name_val.trim().to_owned()
    } else {
        format!("{}; {}", name_val.trim(), attrs.join("; "))
    }
}

fn apply_proxy_cookie_rewrites(
    resp: &mut ResponseHeader,
    domains: &[CompiledCookieRewrite],
    paths: &[CompiledCookieRewrite],
    flags: &[CompiledCookieFlag],
    var_eng: &mut VarEngine<'_>,
) {
    let existing: Vec<String> = resp
        .headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok().map(str::to_owned))
        .collect();
    if existing.is_empty() {
        return;
    }
    resp.remove_header(&header::SET_COOKIE);
    for raw_cookie in existing {
        let rewritten = rewrite_single_set_cookie(&raw_cookie, domains, paths, flags, var_eng);
        if let Ok(hv) = HeaderValue::from_str(&rewritten) {
            let _ = resp.append_header(header::SET_COOKIE, hv);
        }
    }
}

fn build_tcp_socket_options_for_spec(
    addr: &str,
    spec: &ListenerSpec,
    ipv4_ports: &std::collections::BTreeSet<u16>,
) -> Option<pingora_core::listeners::TcpSocketOptions> {
    let mut opts = build_tcp_socket_options(addr, spec.reuseport, ipv4_ports).unwrap_or_default();
    let mut any_set = opts.so_reuseport.is_some() || opts.ipv6_only.is_some();

    if let Some(v6) = spec.ipv6only {
        opts.ipv6_only = Some(v6);
        any_set = true;
    }
    if let Some(fo) = spec.fastopen {
        opts.tcp_fastopen = Some(fo);
        any_set = true;
    }
    if let Some(rb) = spec.rcvbuf {
        opts.tcp_recv_buf = Some(rb);
        any_set = true;
    }
    if let Some(sb) = spec.sndbuf {
        opts.tcp_snd_buf = Some(sb);
        any_set = true;
    }
    let _ = spec.backlog;
    any_set.then_some(opts)
}

/// Builds Pingora [`TcpSocketOptions`] setting `so_reuseport` and `ipv6_only` when an IPv6
/// wildcard listener (`[::]:port`) shares a port with an IPv4 listener on the same host.
fn build_tcp_socket_options(
    addr: &str,
    reuseport: bool,
    ipv4_ports: &std::collections::BTreeSet<u16>,
) -> Option<pingora_core::listeners::TcpSocketOptions> {
    let need_v6_only = addr.parse::<std::net::SocketAddr>().ok().is_some_and(|sa| {
        sa.is_ipv6() && sa.ip().is_unspecified() && ipv4_ports.contains(&sa.port())
    });
    if !reuseport && !need_v6_only {
        return None;
    }
    let mut opts = pingora_core::listeners::TcpSocketOptions::default();
    if reuseport {
        opts.so_reuseport = Some(true);
    }
    if need_v6_only {
        opts.ipv6_only = Some(true);
    }
    Some(opts)
}

#[cfg(test)]
mod dual_stack_tests {
    use super::*;

    #[test]
    fn dual_stack_wildcard_sets_ipv6_only_only_when_ipv4_shares_port() {
        let ipv4_ports = std::collections::BTreeSet::from([8089_u16, 8444_u16]);

        let opts_v6_shared = build_tcp_socket_options("[::]:8444", false, &ipv4_ports);
        assert_eq!(opts_v6_shared.and_then(|o| o.ipv6_only), Some(true));

        let opts_v4 = build_tcp_socket_options("0.0.0.0:8444", false, &ipv4_ports);
        assert!(opts_v4.is_none());

        let opts_v6_only_listener = build_tcp_socket_options("[::]:9443", false, &ipv4_ports);
        assert!(opts_v6_only_listener.is_none());

        let opts_reuse_and_v6 = build_tcp_socket_options("[::]:8089", true, &ipv4_ports);
        assert_eq!(
            opts_reuse_and_v6.as_ref().and_then(|o| o.so_reuseport),
            Some(true)
        );
        assert_eq!(opts_reuse_and_v6.and_then(|o| o.ipv6_only), Some(true));
    }

    #[test]
    fn validate_strict_content_length_rejects_cl_plus_te() {
        let mut req = match RequestHeader::build("POST", b"/upload", None) {
            Ok(r) => r,
            Err(_) => return,
        };
        let _ = req.insert_header(header::CONTENT_LENGTH, "5");
        let _ = req.insert_header(header::TRANSFER_ENCODING, "chunked");
        let res = validate_strict_content_length(&req);
        assert!(res.is_err());
        if let Err(err) = res {
            assert_eq!(err.etype(), &ErrorType::InvalidHTTPHeader);
            assert_eq!(err.esource(), &ErrorSource::Downstream);
        }
    }
}

#[cfg(test)]
mod wave2b_runtime_tests {
    use super::*;
    use nginora_acme::Http01ChallengeMap;
    use nginora_config::{RuntimeOverlay, compile_from_str};
    use nginora_telemetry::TelemetryHandle;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

    async fn create_test_session(
        raw_req: &[u8],
    ) -> Result<(Session, DuplexStream), Box<dyn std::error::Error + Send + Sync>> {
        let (mut client_sock, server_sock) = tokio::io::duplex(65_536);
        client_sock.write_all(raw_req).await?;
        client_sock.flush().await?;
        let mut session = Session::new_h1(Box::new(server_sock));
        let got = session.as_downstream_mut().read_request().await?;
        if !got {
            return Err("failed reading loopback request".into());
        }
        Ok((session, client_sock))
    }

    #[test]
    fn proxy_redirect_and_cookie_rewrites_expand_vars_and_flags() -> TestResult {
        let conf = r#"
            http {
                server {
                    listen 127.0.0.1:8080;
                    server_name edge.example.com;
                    location / {
                        return 200 "ok";
                    }
                }
            }
        "#;
        let compiled = compile_from_str(conf).map_err(|d| format!("compile failed: {d:?}"))?;
        let snap = SnapshotCompiler::new().compile_sync(
            1,
            &compiled.config,
            &RuntimeOverlay::default(),
            None,
        )?;
        let req = RequestHeader::build("GET", b"/app/login", None)?;
        let mut vars = LazyVarBag::default();
        let var_ctx = RequestVarContext {
            method: "GET",
            uri: "/app/login",
            request_uri: "/app/login",
            host: "edge.example.com",
            scheme: "https",
            https: "on",
            server_protocol: "HTTP/1.1",
            remote_addr: "127.0.0.1",
            realip_remote_addr: "127.0.0.1",
            remote_port: "50000",
            server_addr: "127.0.0.1",
            server_port: "443",
            server_name: "edge.example.com",
            request_id: "req-1",
            request_time: "0.001",
            time_iso8601: "2026-12-14T00:00:00+00:00",
            time_local: "14/Dec/2026:00:00:00 +0000",
            waf_action: "allow",
            waf_score: "0",
            ..RequestVarContext::default()
        };
        let mut var_eng = VarEngine::new(snap.router.var_tables(), &var_ctx, &mut vars);

        let mut resp = ResponseHeader::build(302, None)?;
        resp.insert_header(header::LOCATION, "http://127.0.0.1:9000/home?ok=1")?;
        resp.append_header(
            header::SET_COOKIE,
            "session_id=abc; Domain=backend.internal; Path=/internal/v1",
        )?;

        let redirect_rules = [CompiledProxyRedirect::Default {
            pass_prefix: "http://127.0.0.1:9000/".into(),
            location_prefix: "/app/".into(),
        }];
        let redir_opts = RedirectUrlOptions {
            absolute_redirect: true,
            port_in_redirect: true,
            server_name_in_redirect: false,
            scheme: "https",
            host: Some("edge.example.com"),
            server_name: Some("edge.example.com"),
            server_port: Some(443),
        };
        apply_proxy_redirect_rules(&mut resp, &redirect_rules, &redir_opts, &mut var_eng);
        assert_eq!(
            resp.headers
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok()),
            Some("https://edge.example.com/app/home?ok=1")
        );

        let domain_rules = [CompiledCookieRewrite::Exact {
            pattern: "backend.internal".into(),
            replacement: TemplateString::compile("$host"),
        }];
        let path_rules = [CompiledCookieRewrite::Exact {
            pattern: "/internal/v1".into(),
            replacement: TemplateString::compile("/app/v1"),
        }];
        let flag_rules = [CompiledCookieFlag::Exact {
            cookie: "session_id".into(),
            flags: Box::new(["secure".into(), "httponly".into(), "samesite=strict".into()]),
        }];
        apply_proxy_cookie_rewrites(
            &mut resp,
            &domain_rules,
            &path_rules,
            &flag_rules,
            &mut var_eng,
        );
        let cookie_str = resp
            .headers
            .get(header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(cookie_str.contains("Domain=edge.example.com"));
        assert!(cookie_str.contains("Path=/app/v1"));
        assert!(cookie_str.contains("Secure"));
        assert!(cookie_str.contains("HttpOnly"));
        assert!(cookie_str.contains("SameSite=Strict"));
        let _ = req;
        Ok(())
    }

    #[tokio::test]
    async fn proxy_next_upstream_retries_http_503_and_respects_ssl_sni_and_strip_flags()
    -> TestResult {
        let conf = r#"
            http {
                upstream backend_pool {
                    hash $http_x_tenant consistent;
                    server 127.0.0.1:19101;
                    server 127.0.0.1:19102;
                }
                server {
                    listen 127.0.0.1:18100;
                    server_name api.example.com;

                    location /sni-off/ {
                        proxy_pass https://127.0.0.1:19443/;
                        proxy_ssl_server_name off;
                    }
                    location /sni-tpl/ {
                        proxy_pass https://127.0.0.1:19443/;
                        proxy_ssl_server_name on;
                        proxy_ssl_name tenant-$http_x_tenant.example.com;
                    }
                    location /retry/ {
                        proxy_pass http://backend_pool/;
                        proxy_next_upstream error timeout http_503;
                        proxy_next_upstream_tries 2;
                        proxy_pass_request_body off;
                        proxy_pass_request_headers off;
                    }
                }
            }
        "#;
        let compiled = compile_from_str(conf).map_err(|d| format!("compile failed: {d:?}"))?;
        let telemetry = Arc::new(TelemetryHandle::minimal()?);
        let engine = ProxyRuntimeEngine::bootstrap(
            1,
            &compiled.config,
            &RuntimeOverlay::default(),
            telemetry,
            Http01ChallengeMap::new(),
        )?;
        let proxy = engine.proxy_for_listener("127.0.0.1:18100", false, false);

        // 1. `proxy_ssl_server_name off;` omits SNI on HTTPS upstream peer.
        let (mut sess_off, _c1) =
            create_test_session(b"GET /sni-off/ping HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
                .await?;
        let mut ctx_off = proxy.new_ctx();
        proxy
            .early_request_filter(&mut sess_off, &mut ctx_off)
            .await?;
        assert!(!proxy.request_filter(&mut sess_off, &mut ctx_off).await?);
        let peer_off = proxy.upstream_peer(&mut sess_off, &mut ctx_off).await?;
        assert!(peer_off.sni.is_empty());

        // 2. `proxy_ssl_server_name on; proxy_ssl_name tenant-$http_x_tenant.example.com;` expands SNI.
        let (mut sess_tpl, _c2) = create_test_session(
            b"GET /sni-tpl/ping HTTP/1.1\r\nHost: api.example.com\r\nX-Tenant: acme\r\n\r\n",
        )
        .await?;
        let mut ctx_tpl = proxy.new_ctx();
        proxy
            .early_request_filter(&mut sess_tpl, &mut ctx_tpl)
            .await?;
        assert!(!proxy.request_filter(&mut sess_tpl, &mut ctx_tpl).await?);
        let peer_tpl = proxy.upstream_peer(&mut sess_tpl, &mut ctx_tpl).await?;
        assert_eq!(peer_tpl.sni, "tenant-acme.example.com");

        // 3. `proxy_next_upstream http_503` retries once and strips request body/headers.
        let (mut sess_retry, _c3) = create_test_session(
            b"GET /retry/item HTTP/1.1\r\nHost: api.example.com\r\nX-Tenant: acme\r\nX-Secret: dropme\r\n\r\n",
        )
        .await?;
        let mut ctx_retry = proxy.new_ctx();
        proxy
            .early_request_filter(&mut sess_retry, &mut ctx_retry)
            .await?;
        assert!(
            !proxy
                .request_filter(&mut sess_retry, &mut ctx_retry)
                .await?
        );

        let peer1 = proxy.upstream_peer(&mut sess_retry, &mut ctx_retry).await?;
        let first_addr = peer1.to_string();
        let mut up_req = RequestHeader::build("GET", b"/retry/item", None)?;
        up_req.insert_header("x-secret", "dropme")?;
        proxy
            .upstream_request_filter(&mut sess_retry, &mut up_req, &mut ctx_retry)
            .await?;
        assert!(up_req.headers.get("x-secret").is_none());
        assert_eq!(
            up_req
                .headers
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok()),
            Some("0")
        );

        let mut resp_503_a = ResponseHeader::build(503, None)?;
        let retry_res = proxy
            .upstream_response_filter(&mut sess_retry, &mut resp_503_a, &mut ctx_retry)
            .await;
        let Err(retry_err) = retry_res else {
            return Err("expected retryable error on first 503".into());
        };
        assert!(retry_err.retry());

        let peer2 = proxy.upstream_peer(&mut sess_retry, &mut ctx_retry).await?;
        assert_ne!(peer2.to_string(), first_addr);

        let mut resp_503_b = ResponseHeader::build(503, None)?;
        proxy
            .upstream_response_filter(&mut sess_retry, &mut resp_503_b, &mut ctx_retry)
            .await?;
        assert_eq!(ctx_retry.upstream_status_str.as_str(), "503, 503");
        Ok(())
    }

    #[tokio::test]
    async fn worker_connections_exhaustion_stub_status_and_internal_404() -> TestResult {
        let conf = r#"
            events {
                worker_connections 1;
            }
            http {
                server {
                    listen 127.0.0.1:18101;
                    server_name local.example.com;
                    location /nginx_status {
                        stub_status on;
                    }
                    location /secret {
                        internal;
                        return 200 "internal-only";
                    }
                }
            }
        "#;
        let compiled = compile_from_str(conf).map_err(|d| format!("compile failed: {d:?}"))?;
        let telemetry = Arc::new(TelemetryHandle::minimal()?);
        let engine = ProxyRuntimeEngine::bootstrap(
            1,
            &compiled.config,
            &RuntimeOverlay::default(),
            telemetry,
            Http01ChallengeMap::new(),
        )?;
        let proxy = engine.proxy_for_listener("127.0.0.1:18101", false, false);

        // 1. `stub_status` serves 200 OK with Pingora/Nginx status counters.
        let (mut sess_st, mut client_st) = create_test_session(
            b"GET /nginx_status HTTP/1.1\r\nHost: local.example.com\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut ctx_st = proxy.new_ctx();
        proxy
            .early_request_filter(&mut sess_st, &mut ctx_st)
            .await?;
        assert!(proxy.request_filter(&mut sess_st, &mut ctx_st).await?);
        assert_eq!(ctx_st.local_status, Some(200));
        drop(sess_st);
        drop(ctx_st);
        let mut raw_st = String::new();
        let _ = client_st.read_to_string(&mut raw_st).await;
        assert!(raw_st.contains("Active connections:"));

        // 2. `internal;` rejects direct external requests with 404.
        let (mut sess_int, _client_int) = create_test_session(
            b"GET /secret HTTP/1.1\r\nHost: local.example.com\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut ctx_int = proxy.new_ctx();
        proxy
            .early_request_filter(&mut sess_int, &mut ctx_int)
            .await?;
        assert!(proxy.request_filter(&mut sess_int, &mut ctx_int).await?);
        assert_eq!(ctx_int.local_status, Some(404));
        drop(sess_int);
        drop(ctx_int);

        // 3. Exhausting `worker_connections 1` semaphore yields 503.
        let held_permit = engine
            .snapshot
            .load()
            .worker_conn_semaphore
            .as_ref()
            .and_then(|s| s.clone().try_acquire_owned().ok());
        assert!(held_permit.is_some());
        let (mut sess_503, _client_503) = create_test_session(
            b"GET /nginx_status HTTP/1.1\r\nHost: local.example.com\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut ctx_503 = proxy.new_ctx();
        proxy
            .early_request_filter(&mut sess_503, &mut ctx_503)
            .await?;
        assert!(ctx_503.worker_conn_rejected);
        assert!(proxy.request_filter(&mut sess_503, &mut ctx_503).await?);
        assert_eq!(ctx_503.local_status, Some(503));
        drop(held_permit);
        Ok(())
    }
}
