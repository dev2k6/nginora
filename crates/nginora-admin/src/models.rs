//! OpenAPI 3.1.0 request and response models for `/v1/*` (`docs/api/openapi-admin-v1.yaml`).

use std::collections::BTreeMap;

use nginora_config::{
    ConfigDiff, ReloadTier, RuntimeOverlay, SecretString, ServerOverrideState, WafMode,
};
use serde::{Deserialize, Serialize};

use crate::audit::{AuditEntry, AuditVerification};
use crate::error::DiagnosticItem;

// ============================================================================
// System Endpoints
// ============================================================================

/// Response for `GET /v1/health`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthResponse {
    /// Service status (`"ok"` or `"degraded"`).
    pub status: String,
    /// Current active monotonic snapshot epoch.
    pub epoch: u64,
    /// Process uptime in seconds.
    pub uptime_secs: u64,
}

/// Response for `GET /v1/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusResponse {
    /// OS process ID.
    pub pid: u32,
    /// Nginora version string.
    pub version: String,
    /// Linked Pingora version string.
    pub pingora_version: String,
    /// Active TLS backend (`"openssl"`, `"boringssl"`, `"rustls"`).
    pub tls_backend: String,
    /// Current active snapshot epoch.
    pub epoch: u64,
    /// Currently active downstream connections.
    pub active_connections: u64,
    /// Configured listener addresses.
    pub listeners: Vec<String>,
    /// Number of loaded TLS certificates in `CertStore`.
    pub loaded_certs: usize,
    /// Number of active dynamic IP/CIDR bans in `RuntimeOverlay`.
    pub overlay_bans: usize,
    /// Number of active upstream server overrides/dynamic additions in `RuntimeOverlay`.
    pub overlay_upstream_overrides: usize,
}

// ============================================================================
// Config Endpoints
// ============================================================================

/// Query parameters for `GET /v1/config`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct GetConfigQuery {
    /// Output format (`"json"` or `"conf"`, default `"json"`).
    pub format: Option<String>,
    /// Configuration view (`"effective"`, `"base"`, or `"overlay"`, default `"effective"`).
    pub view: Option<String>,
}

/// Response for `POST /v1/config/validate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationResponse {
    /// `true` iff zero error-level diagnostics occurred.
    pub valid: bool,
    /// Fatal configuration errors.
    pub errors: Vec<DiagnosticItem>,
    /// Non-fatal warnings and compatibility hints.
    pub warnings: Vec<DiagnosticItem>,
    /// Classified reload tier relative to the active snapshot (`tier1_soft` or `tier2_upgrade`).
    pub reload_tier: ReloadTier,
}

/// Response for `POST /v1/config/diff`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigDiffResponse {
    /// Current active epoch compared against.
    pub current_epoch: u64,
    /// Semantic diff between active base config and candidate config.
    pub diff: ConfigDiff,
}

/// Query parameters for `POST /v1/config/reload`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ReloadConfigQuery {
    /// When `true`, clears ephemeral `RuntimeOverlay` back to pure disk/pushed config.
    #[serde(default)]
    pub reset_overlay: bool,
}

/// Response for `POST /v1/config/reload`, `POST /v1/config/rollback`, and `POST /v1/waf/rules/reload`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReloadResponse {
    /// Newly committed snapshot epoch.
    pub epoch: u64,
    /// Reload tier executed (`tier1_soft` or `tier2_upgrade`).
    pub tier: ReloadTier,
    /// Total validation + compilation + atomic swap duration in milliseconds.
    pub duration_ms: f64,
}

/// Optional request body for `POST /v1/config/rollback`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RollbackRequest {
    /// Explicit target epoch in the rollback ring buffer; omit for immediate previous epoch.
    pub target_epoch: Option<u64>,
}

/// Generic acknowledgement returned by mutating overlay endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutationAck {
    /// Newly committed monotonic snapshot epoch.
    pub epoch: u64,
    /// Human-readable confirmation message.
    pub message: String,
}

// ============================================================================
// Upstream Endpoints
// ============================================================================

/// Runtime state of a single upstream server matching `UpstreamServerState`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpstreamServerState {
    /// Backend endpoint (`host:port`, `ip:port`, or `unix:/path`).
    pub addr: String,
    /// Effective load-balancing weight.
    pub weight: u32,
    /// Operational state (`"active"`, `"drain"`, `"down"`).
    pub state: ServerOverrideState,
    /// Health probe state (`"healthy"`, `"unhealthy"`, `"unknown"`).
    pub health: String,
    /// Current active connections to this peer.
    pub active_connections: u64,
    /// Whether this peer is a backup server.
    pub backup: bool,
    /// Last active health check probe latency in milliseconds, if available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_check_latency_ms: Option<f64>,
    /// Last active/passive health check error message, if any.
    pub last_error: Option<String>,
}

/// Upstream cluster summary matching `UpstreamSummary`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpstreamSummary {
    /// Upstream cluster name.
    pub name: String,
    /// Configured load-balancing algorithm name.
    pub algorithm: String,
    /// Effective servers (base + dynamic overlay + state overrides).
    pub servers: Vec<UpstreamServerState>,
}

/// Response for `GET /v1/upstreams`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpstreamListResponse {
    /// Active snapshot epoch.
    pub epoch: u64,
    /// All configured upstream clusters.
    pub upstreams: Vec<UpstreamSummary>,
}

/// Detailed upstream status matching `UpstreamDetail` (`GET /v1/upstreams/{name}`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpstreamDetail {
    /// Upstream cluster name.
    pub name: String,
    /// Load-balancing algorithm name.
    pub algorithm: String,
    /// Effective servers and live health status.
    pub servers: Vec<UpstreamServerState>,
    /// Remaining DNS TTL in seconds if DNS discovery is active.
    pub dns_ttl_remaining_secs: Option<u64>,
    /// Whether active background health checks are enabled.
    pub active_health_check_enabled: bool,
}

/// Request body for `POST /v1/upstreams/{name}/servers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddUpstreamServerRequest {
    /// Backend endpoint (`10.0.1.9:8080`, `[::1]:8080`, or `unix:/run/app.sock`).
    pub addr: String,
    /// Load-balancing weight (minimum 1, default 1).
    #[serde(default = "default_weight")]
    pub weight: u32,
    /// Whether the server is a backup peer (default `false`).
    #[serde(default)]
    pub backup: bool,
}

const fn default_weight() -> u32 {
    1
}

/// Request body for `PATCH /v1/upstreams/{name}/servers` and `PATCH /v1/upstreams/{name}/servers/{addr}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchUpstreamServerRequest {
    /// Optional replacement weight (minimum 1).
    pub weight: Option<u32>,
    /// Optional operational state (`active`, `drain`, `down`).
    pub state: Option<ServerOverrideState>,
}

/// Query selector `?addr=...` for upstream server PATCH/DELETE endpoints.
#[derive(Debug, Clone, Deserialize)]
pub struct ServerAddrQuery {
    /// Server endpoint address.
    pub addr: String,
}

// ============================================================================
// WAF & Rate Limit Endpoints
// ============================================================================

/// Response for `GET /v1/waf/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WafStatusResponse {
    /// Default HTTP-level WAF mode (`off`, `detect_only`, `block`, `challenge`).
    pub default_mode: WafMode,
    /// Active WAF ruleset identifier.
    pub ruleset: String,
    /// Count of active unexpired dynamic IP/CIDR bans.
    pub active_bans: usize,
    /// Cumulative WAF blocked requests counter.
    pub blocked_total: u64,
    /// Cumulative WAF challenged requests counter.
    pub challenged_total: u64,
}

/// Single dynamic IP/CIDR ban entry matching `WafBanEntry`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WafBanEntry {
    /// Canonical CIDR string (e.g., `"203.0.113.42/32"`).
    pub cidr: String,
    /// Operator-provided ban reason.
    pub reason: String,
    /// RFC 3339 creation timestamp.
    pub created_at: String,
    /// Remaining TTL in seconds (`null` for permanent ban).
    pub ttl_remaining_secs: Option<u64>,
}

/// Response for `GET /v1/waf/bans`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WafBansListResponse {
    /// Active snapshot epoch.
    pub epoch: u64,
    /// Active unexpired ban entries.
    pub bans: Vec<WafBanEntry>,
}

/// Request body for `POST /v1/waf/bans`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateWafBanRequest {
    /// IPv4/IPv6 IP or CIDR string (bare IPs normalized to `/32` or `/128`).
    pub cidr: String,
    /// Optional TTL in seconds (`None` = indefinite until removed; minimum `1` when provided).
    pub ttl_seconds: Option<u64>,
    /// Operator-supplied ban reason (defaults to `"manual-admin-ban"`).
    #[serde(default = "default_ban_reason")]
    pub reason: String,
}

fn default_ban_reason() -> String {
    "manual-admin-ban".to_owned()
}

/// Query selector `?cidr=...` for `DELETE /v1/waf/bans`.
#[derive(Debug, Clone, Deserialize)]
pub struct CidrQuery {
    /// IP or CIDR block to unban.
    pub cidr: String,
}

/// Request body for `PATCH /v1/waf/mode` (emergency runtime WAF mode override).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchWafModeRequest {
    /// Scope key (`"http"`, `"server:<name>"`, etc.).
    pub scope: String,
    /// Target WAF mode (`off`, `detect_only`, `block`, `challenge`).
    pub mode: WafMode,
}

/// Configured rate-limit zone summary exposed on `GET /v1/waf/ratelimits`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateLimitZoneSummary {
    /// Zone name.
    pub name: String,
    /// Key expression (e.g., `"$binary_remote_addr"`).
    pub key: String,
    /// Fixed memory cap in bytes.
    pub memory_bytes: u64,
    /// Permitted requests per period.
    pub requests: u64,
    /// Period duration in milliseconds.
    pub period_ms: u64,
}

/// Response for `GET /v1/waf/ratelimits`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WafRateLimitsResponse {
    /// Active snapshot epoch.
    pub epoch: u64,
    /// Configured `limit_req_zone` definitions.
    pub limit_req_zones: Vec<RateLimitZoneSummary>,
}

// ============================================================================
// Certificate / ACME Endpoints
// ============================================================================

/// Loaded TLS certificate metadata matching `CertSummary`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertSummary {
    /// Covered DNS SANs / CNs.
    pub domains: Vec<String>,
    /// Issuing CA label.
    pub issuer: String,
    /// Certificate expiration timestamp (RFC 3339).
    pub not_after: String,
    /// Certificate origin (`"file"`, `"acme"`, or `"api"`).
    pub source: String,
    /// Whole days remaining until expiration (negative if expired).
    pub days_remaining: i64,
}

/// Response for `GET /v1/certs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertListResponse {
    /// All loaded certificates in `CertStore`.
    pub certs: Vec<CertSummary>,
}

/// Request body for `POST /v1/certs/upload`.
///
/// `privkey_pem` is wrapped in [`SecretString`] so it is automatically redacted in `Debug`/`Display`/`Serialize`
/// and zeroized on drop.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertUploadRequest {
    /// PEM-encoded certificate chain (`-----BEGIN CERTIFICATE-----`).
    pub fullchain_pem: String,
    /// PEM-encoded private key (`writeOnly`, wrapped in [`SecretString`]).
    pub privkey_pem: SecretString,
    /// Optional explicit domain list when uploading into a mock/lightweight cert store.
    #[serde(default)]
    pub domains: Vec<String>,
}

/// Response for `POST /v1/certs/{domain}/renew`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcmeRenewResponse {
    /// Domain whose renewal was triggered.
    pub domain: String,
    /// Renewal status (`"queued"` or `"completed"`).
    pub status: String,
}

// ============================================================================
// Cache & Route Explain Endpoints
// ============================================================================

/// Request body for `POST /v1/cache/purge`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachePurgeRequest {
    /// Target `cache_zone` name.
    pub zone: String,
    /// Exact cache key to purge.
    pub key: Option<String>,
    /// Cache key prefix to purge.
    pub prefix: Option<String>,
}

/// Response for `POST /v1/cache/purge`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachePurgeResponse {
    /// Purged cache zone name.
    pub zone: String,
    /// Number of cache entries evicted.
    pub purged_entries: u64,
}

/// Request body for `POST /v1/routes/explain`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteExplainRequest {
    /// Request `Host` / `:authority` header value.
    pub host: String,
    /// Request URI path (e.g., `"/v1/orders"`).
    pub path: String,
    /// HTTP method (default `"GET"`).
    #[serde(default = "default_method")]
    pub method: String,
    /// URI scheme (`"http"` or `"https"`, default `"https"`).
    #[serde(default = "default_scheme")]
    pub scheme: String,
    /// Target listening port (default `443`).
    #[serde(default = "default_port")]
    pub port: u16,
}

fn default_method() -> String {
    "GET".to_owned()
}

fn default_scheme() -> String {
    "https".to_owned()
}

const fn default_port() -> u16 {
    443
}

/// Response for `POST /v1/routes/explain`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteExplainResponse {
    /// Active snapshot epoch evaluated.
    pub epoch: u64,
    /// Matched listener socket string.
    pub listener: String,
    /// Matched virtual host `server_name`.
    pub matched_server: String,
    /// `server_name` precedence tier (`exact`, `leading_wildcard`, `trailing_wildcard`, `regex`, `default_server`).
    pub server_match_tier: String,
    /// Matched `location` pattern, if any.
    pub matched_location: Option<String>,
    /// `location` precedence tier (`exact`, `preferential_prefix`, `matchit`, `regex`, `prefix`, or `null`).
    pub location_match_tier: Option<String>,
    /// Ordered rewrite steps applied during simulation.
    #[serde(default)]
    pub rewrites_applied: Vec<String>,
    /// Target upstream or proxy_pass host, if any.
    pub target_upstream: Option<String>,
    /// Computed upstream URI after `proxy_pass` rewriting, if any.
    pub upstream_uri: Option<String>,
}

// ============================================================================
// Overlay & Audit Endpoints
// ============================================================================

/// Response for `GET /v1/overlay`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayResponse {
    /// Active snapshot epoch.
    pub epoch: u64,
    /// Active runtime overlay mutations.
    pub overlay: RuntimeOverlay,
}

/// Query parameters for `GET /v1/audit`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AuditQuery {
    /// Maximum number of recent entries to return (default `100`, capped at `512`).
    pub limit: Option<usize>,
}

/// Response for `GET /v1/audit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditListResponse {
    /// Cryptographic hash-chain verification status.
    pub verification: AuditVerification,
    /// Recent tamper-evident audit log entries.
    pub entries: Vec<AuditEntry>,
}

// ============================================================================
// Telemetry Snapshot (`GET /v1/stats`)
// ============================================================================

/// Downstream connection counters reported in [`StatsResponse`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionStats {
    /// Currently active downstream connections.
    pub active: u64,
    /// Cumulative accepted downstream connections since process start.
    pub accepted: u64,
}

/// HTTP response status-class breakdown reported in [`RequestStats`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusBucketStats {
    /// Count of `2xx` responses.
    pub status_2xx: u64,
    /// Count of `3xx` responses.
    pub status_3xx: u64,
    /// Count of `4xx` responses.
    pub status_4xx: u64,
    /// Count of `5xx` responses.
    pub status_5xx: u64,
    /// Count of `1xx` or other responses.
    pub other: u64,
}

/// Aggregated HTTP request throughput and status breakdown reported in [`StatsResponse`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RequestStats {
    /// Total requests handled.
    pub total: u64,
    /// Estimated requests per second.
    pub rps: f64,
    /// Status code bucket breakdown.
    pub status_buckets: StatusBucketStats,
}

/// Aggregated WAF and rate-limiting telemetry in [`StatsResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WafStatsSummary {
    /// Default HTTP-level WAF enforcement mode.
    pub mode: WafMode,
    /// Active WAF ruleset identifier.
    pub ruleset: String,
    /// Count of active unexpired dynamic IP/CIDR bans.
    pub active_bans: usize,
    /// Total Stage-2 inspected requests.
    pub inspected_total: u64,
    /// Total blocked requests (`403`).
    pub blocked_total: u64,
    /// Total JS/PoW challenges served (`503`).
    pub challenged_total: u64,
    /// Total requests rejected by rate limits (`429`/`503`).
    pub rate_limited_total: u64,
    /// Total requests rejected by connection limits (`503`).
    pub conn_limited_total: u64,
    /// Total detect-only rule matches.
    pub detect_only_total: u64,
    /// Configured `limit_req_zone` summaries.
    pub rate_limit_zones: Vec<RateLimitZoneSummary>,
}

/// Per-cache-zone hit/miss statistics reported in [`StatsResponse`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CacheZoneStats {
    /// Cache zone name.
    pub name: String,
    /// Configured in-memory budget in bytes.
    pub memory_bytes: u64,
    /// Configured disk cache cap in bytes, if disk persistence is enabled.
    pub max_disk_bytes: Option<u64>,
    /// Cache hit count (`HIT` / `REVALIDATED`).
    pub hits: u64,
    /// Cache miss count (`MISS` / `EXPIRED`).
    pub misses: u64,
    /// Cache bypass/stale count (`BYPASS` / `STALE`).
    pub bypasses: u64,
    /// Total lookups in this zone.
    pub total_requests: u64,
    /// Hit ratio in `[0.0, 1.0]`.
    pub hit_rate: f64,
}

/// TLS / ACME certificate expiration countdown entry in [`StatsResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertExpiryStats {
    /// Covered DNS SANs / CNs.
    pub domains: Vec<String>,
    /// Issuing CA label.
    pub issuer: String,
    /// Expiration timestamp (RFC 3339).
    pub not_after: String,
    /// Origin (`"file"`, `"acme"`, or `"api"`).
    pub source: String,
    /// Whole days remaining until expiration (negative if expired).
    pub days_remaining: i64,
    /// Whole seconds remaining until expiration (negative if expired).
    pub seconds_remaining: i64,
    /// `true` if `seconds_remaining <= 0`.
    pub expired: bool,
}

/// Multi-node cluster sync status summary in [`StatsResponse`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterStatsSummary {
    /// `true` if `cluster {}` is configured with at least one peer URL.
    pub configured: bool,
    /// Total configured peer node URLs.
    pub peer_count: usize,
    /// Peers that succeeded in the most recent sync cycle.
    pub healthy_peers: usize,
    /// Unix timestamp (seconds) of the last completed cluster sync attempt.
    pub last_sync_unix: Option<u64>,
    /// Current local cluster overlay revision clock.
    pub overlay_revision: u64,
}

/// Optional live Data Plane telemetry sample returned by `RuntimeHooks::stats_sample`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RuntimeStatsSample {
    /// Currently active downstream connections.
    pub active_connections: u64,
    /// Cumulative accepted downstream connections.
    pub accepted_connections: u64,
    /// Total handled HTTP requests (when provided explicitly).
    pub total_requests: u64,
    /// Optional instantaneous RPS override (computed automatically when `None`).
    pub rps: Option<f64>,
    /// `2xx` response count.
    pub status_2xx: u64,
    /// `3xx` response count.
    pub status_3xx: u64,
    /// `4xx` response count.
    pub status_4xx: u64,
    /// `5xx` response count.
    pub status_5xx: u64,
    /// `1xx`/other response count.
    pub status_other: u64,
    /// Optional WAF blocked override.
    pub waf_blocked_total: Option<u64>,
    /// Optional WAF challenged override.
    pub waf_challenged_total: Option<u64>,
    /// Optional WAF rate-limited override.
    pub waf_rate_limited_total: Option<u64>,
    /// Optional per-zone cache hit/miss stats.
    pub cache_zones: Vec<CacheZoneStats>,
}

/// Structured telemetry snapshot response for `GET /v1/stats`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StatsResponse {
    /// Process uptime in seconds.
    pub uptime_secs: u64,
    /// Active monotonic configuration snapshot epoch.
    pub epoch: u64,
    /// Active TLS backend (`"openssl"`, `"boringssl"`, `"rustls"`).
    pub tls_backend: String,
    /// Downstream connection gauges/counters.
    pub connections: ConnectionStats,
    /// Request throughput and status bucket breakdown.
    pub requests: RequestStats,
    /// Per-upstream cluster and peer health/latency/connection state.
    pub upstreams: Vec<UpstreamSummary>,
    /// Aggregated WAF and rate-limit counters.
    pub waf: WafStatsSummary,
    /// Cache zone hit rates and capacity budgets.
    pub cache_zones: Vec<CacheZoneStats>,
    /// TLS and ACME certificate expiry countdowns.
    pub certs: Vec<CertExpiryStats>,
    /// Multi-node cluster synchronization summary.
    pub cluster: ClusterStatsSummary,
}

// ============================================================================
// Multi-Node Cluster State Synchronization (`/v1/cluster/*`)
// ============================================================================

/// Replicated ACME HTTP-01 challenge token entry (`/.well-known/acme-challenge/<token>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterAcmeHttp01Token {
    /// RFC 8555 challenge token.
    pub token: String,
    /// Key authorization response payload.
    pub key_authorization: String,
    /// Optional expiration timestamp in Unix epoch seconds.
    pub expires_at_unix: Option<u64>,
}

/// Signed peer state synchronization payload pushed via `POST /v1/cluster/sync`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterSyncRequest {
    /// Logical identifier of the originating peer node.
    pub node_id: String,
    /// Sender wall-clock Unix timestamp (seconds).
    pub sent_at_unix: u64,
    /// Originating node's active configuration snapshot epoch.
    pub snapshot_epoch: u64,
    /// Monotonic overlay Lamport revision clock.
    pub overlay_revision: u64,
    /// Active runtime overlay (dynamic WAF IP bans, upstream overrides, WAF mode overrides).
    pub overlay: RuntimeOverlay,
    /// RFC 3339 creation timestamps keyed by canonical ban CIDR.
    #[serde(default)]
    pub ban_created_at: BTreeMap<String, String>,
    /// Recent IP ban revocation tombstones (`cidr -> revoked_at_unix`) preventing stale resurrection.
    #[serde(default)]
    pub revoked_bans: BTreeMap<String, u64>,
    /// Active ACME HTTP-01 challenge tokens to replicate across peers.
    #[serde(default)]
    pub acme_http01_tokens: Vec<ClusterAcmeHttp01Token>,
    /// Recent ACME HTTP-01 token revocation tombstones (`token -> revoked_at_unix`).
    #[serde(default)]
    pub revoked_acme_tokens: BTreeMap<String, u64>,
}

/// Response returned by `POST /v1/cluster/sync`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterSyncResponse {
    /// `true` when the payload passed HMAC authentication and was merged.
    pub accepted: bool,
    /// `true` when the receiving node's `RuntimeOverlay` changed and triggered an atomic snapshot commit.
    pub overlay_updated: bool,
    /// Receiver's active snapshot epoch after merge.
    pub epoch: u64,
    /// Receiver's active overlay Lamport revision clock after merge.
    pub overlay_revision: u64,
    /// Count of active unexpired dynamic WAF bans on the receiver.
    pub active_bans: usize,
    /// Count of active ACME HTTP-01 challenge tokens on the receiver.
    pub acme_tokens: usize,
}

/// Response returned by `GET /v1/cluster/state`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterStateResponse {
    /// Local node identifier.
    pub node_id: String,
    /// Active configuration snapshot epoch.
    pub snapshot_epoch: u64,
    /// Active overlay Lamport revision clock.
    pub overlay_revision: u64,
    /// Active runtime overlay state.
    pub overlay: RuntimeOverlay,
    /// RFC 3339 creation timestamps keyed by canonical ban CIDR.
    #[serde(default)]
    pub ban_created_at: BTreeMap<String, String>,
    /// Recent IP ban revocation tombstones (`cidr -> revoked_at_unix`).
    #[serde(default)]
    pub revoked_bans: BTreeMap<String, u64>,
    /// Active replicated ACME HTTP-01 challenge tokens.
    #[serde(default)]
    pub acme_http01_tokens: Vec<ClusterAcmeHttp01Token>,
    /// Recent ACME HTTP-01 token revocation tombstones (`token -> revoked_at_unix`).
    #[serde(default)]
    pub revoked_acme_tokens: BTreeMap<String, u64>,
}

/// Per-peer outcome recorded by [`crate::ClusterSyncClient::sync_once`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterPeerSyncResult {
    /// Target peer URL.
    pub peer_url: String,
    /// `true` when the peer acknowledged the sync with `2xx`.
    pub ok: bool,
    /// HTTP status code if a response was received.
    pub status: Option<u16>,
    /// Error summary if sync failed.
    pub error: Option<String>,
}

/// Summary of one full [`crate::ClusterSyncClient::sync_once`] cycle across all peers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterSyncSummary {
    /// Total peers attempted.
    pub attempted: usize,
    /// Peers that accepted the sync.
    pub succeeded: usize,
    /// Peers that failed.
    pub failed: usize,
    /// Detailed per-peer results.
    pub results: Vec<ClusterPeerSyncResult>,
}
