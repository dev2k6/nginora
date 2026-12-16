#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! Isolated Control Plane REST/JSON Admin API (`axum >= 0.8`) over Unix Domain Socket
//! (`SO_PEERCRED` / `LOCAL_PEERCRED`, atomic `0660` staging) and optional TLS 1.2+ / mTLS / Bearer
//! TCP listener.
//!
//! Exposes all 25 OpenAPI 3.1 endpoints (`docs/api/openapi-admin-v1.yaml`) plus config diff,
//! overlay inspection, WAF emergency mode, rate-limit zone status, and tamper-evident audit
//! log verification with RBAC (`viewer`, `operator`, `admin`), fixed-length constant-time token
//! comparison, `SecretString` redaction, unified single-flight `MutationQueue`, and zero-blocking
//! `ArcSwap::store`.

pub mod audit;
pub mod auth;
pub mod cluster;
pub mod coordinator;
pub mod dashboard;
pub mod error;
pub mod models;
pub mod render;
pub mod routes;
pub mod server;
mod sha256;

pub use audit::{AuditEntry, AuditLog, AuditRecordInput, AuditVerification, GENESIS_HASH};
pub use auth::{
    ActorIdentity, AuthConfig, AuthFailureLimiter, BearerTokenSpec, ClientCertIdentity,
    ConnectionPeer, DEFAULT_AUTH_FAILURE_WINDOW_SECS, DEFAULT_AUTH_MAX_FAILURES, Role,
    UnixPeerCredInfo, parse_if_match_epoch, peer_rate_limit_key,
};
pub use cluster::{
    CLUSTER_NONCE_HEADER, CLUSTER_REPLAY_WINDOW_SECS, CLUSTER_SIGNATURE_HEADER,
    CLUSTER_TIMESTAMP_HEADER, ClusterReplayCache, ClusterSyncClient, compute_cluster_signature,
    compute_cluster_signature_with_nonce, hmac_sha256, verify_cluster_signature,
    verify_cluster_signature_with_cache,
};
pub use coordinator::{
    ControlPlaneCoordinator, DefaultRuntimeHooks, PeerRuntimeInfo, RuntimeHooks, merge_overlay,
};
pub use dashboard::{DASHBOARD_APP_JS, DASHBOARD_HTML};
pub use error::{AdminError, DiagnosticItem, ErrorBody, ErrorEnvelope};
pub use models::{
    AcmeRenewResponse, AddUpstreamServerRequest, AuditListResponse, AuditQuery, CachePurgeRequest,
    CachePurgeResponse, CacheZoneStats, CertExpiryStats, CertListResponse, CertSummary,
    CertUploadRequest, CidrQuery, ClusterAcmeHttp01Token, ClusterPeerSyncResult,
    ClusterStateResponse, ClusterStatsSummary, ClusterSyncRequest, ClusterSyncResponse,
    ClusterSyncSummary, ConfigDiffResponse, ConnectionStats, CreateWafBanRequest, GetConfigQuery,
    HealthResponse, MutationAck, OverlayResponse, PatchUpstreamServerRequest, PatchWafModeRequest,
    RateLimitZoneSummary, ReloadConfigQuery, ReloadResponse, RequestStats, RollbackRequest,
    RouteExplainRequest, RouteExplainResponse, RuntimeStatsSample, ServerAddrQuery, StatsResponse,
    StatusBucketStats, StatusResponse, UpstreamDetail, UpstreamListResponse, UpstreamServerState,
    UpstreamSummary, ValidationResponse, WafBanEntry, WafBansListResponse, WafRateLimitsResponse,
    WafStatsSummary, WafStatusResponse,
};
pub use nginora_config::{AdminApiConfig, RuntimeOverlay};
pub use nginora_proxy::RuntimeSnapshot;
pub use render::{format_conf_token, render_config_as_conf};
pub use routes::{
    CONFIG_CERT_BODY_LIMIT, CONTROL_JSON_BODY_LIMIT, MAX_CONCURRENT_VIEWER_CONFIG_PARSES,
    build_router,
};
pub use server::{
    ADMIN_CONN_IDLE_TIMEOUT, ADMIN_HEADER_AND_TLS_TIMEOUT, ADMIN_HTTP2_MAX_CONCURRENT_STREAMS,
    AdminBindTarget, AdminServer, AdminServerHandle, IsolatedAdminRuntime, MAX_ADMIN_CONNS_PER_IP,
    MAX_CONCURRENT_ADMIN_CONNECTIONS, build_admin_ssl_acceptor, spawn_isolated_admin_runtime,
    spawn_isolated_admin_runtime_with_upgrade,
};
