#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! Cloudflare Pingora (`>= 0.9.1`) Data Plane integration: `RuntimeSnapshot`, `SnapshotCompiler`,
//! `NginoraProxy` (`impl ProxyHttp`), dynamic SNI `CertStore`, load balancing, active health
//! checks, TTL-aware DNS discovery, static file serving, compression, and HTTP caching.

pub mod auth;
pub mod cache;
pub mod dav;
pub mod htaccess;
pub mod http3;
pub mod proxy;
pub mod proxy_protocol;
pub mod response;
pub mod snapshot;
pub mod ssi;
pub mod stream;
pub mod tls;
pub mod upstream;
pub mod wasm;

#[cfg(feature = "cache")]
pub use cache::compute_vary_hash;
pub use cache::{
    CacheManager, CacheStatus, CacheZoneRuntime, MAX_TRACKED_CACHE_KEYS,
    is_rfc9111_response_cacheable, resolve_cache_ttl,
};
pub use http3::{
    Http3CertStore, Http3Service, LoopbackHttp1Backend, MAX_H3_ACTIVE_CONNECTIONS,
    MAX_H3_BUFFERED_BODY_BYTES, MAX_H3_CONCURRENT_REQUESTS, MAX_H3_UNI_STREAMS_PER_CONNECTION,
};
pub use nginora_config::{ConfigDiff, NginoraConfig, ReloadTier, RuntimeOverlay};
pub use nginora_router::{LocationId, ServerId};
pub use proxy::{
    AttachedProxyServices, DEFAULT_MIRROR_QUEUE_CAPACITY, MirrorTask, NginoraCtx, NginoraProxy,
    ProxyProtocolClientMeta, ProxyRuntimeEngine,
};
pub use proxy_protocol::{
    PreTlsConnectionHook, ProxyProtocolScan, consume_proxy_protocol_l4, scan_proxy_protocol,
};
pub use response::{
    CompiledExpires, CompiledHeaderTemplate, CompiledResponsePolicy, ContentEncoding,
    LocalResponseWriter, SERVER_HEADER_FULL, SERVER_HEADER_SHORT, StaticFileCache,
    StaticFileHandler, StaticOutcome, StaticServeParams, StreamCompressor, compress_full_body,
    contains_unescaped_var, expand_template_into, format_http_date, resolve_inherited_headers,
};
pub use snapshot::{
    CompiledCookieFlag, CompiledCookieRewrite, CompiledFastCgiExt, CompiledHmacAuth,
    CompiledProxyRedirect, CompiledRetryPolicy, CompiledRouteExt, CompiledServerExt,
    RuntimeSnapshot, SnapshotCompileError, SnapshotCompiler, UpstreamId, merge_config_with_overlay,
};
pub use stream::{CompiledStreamSnapshot, StreamProxyService};
#[cfg(feature = "tls-openssl")]
pub use tls::configure_tls_acceptor_builder;
pub use tls::{
    CertSource, CertStore, CertSummary, ClientHelloFingerprinter, CompiledCert,
    CompiledDownstreamSslPolicy, DownstreamVerifyMode, NginoraTlsAccept, PreTlsConnectionMeta,
    TlsCertError, TlsConnectionMeta, cert_covers_domain, extract_tls_fingerprint,
    normalize_sni_host, read_private_key_zeroizing, verify_private_key_permissions,
};
#[cfg(any(feature = "tls-openssl", feature = "tls-rustls"))]
pub use tls::{build_tls_settings, build_tls_settings_for_listener};
pub use upstream::{
    ActiveConnGuard, ActiveHealthCheckService, AsyncDnsResolver, DnsDiscoveryService,
    MAX_DNS_CACHE_ENTRIES, PeerRuntime, PeerSelectInput, ProbeErrorKind, UpstreamDetailView,
    UpstreamError, UpstreamPool, UpstreamRuntimeRegistry, UpstreamServerStateView,
    UpstreamSummaryView, canonicalize_ssrf_ip, check_ssrf_cidrs, compute_nginx_ip_hash,
    parse_peer_socket_addr, probe_peer_once,
};
