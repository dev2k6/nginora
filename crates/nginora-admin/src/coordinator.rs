//! Control Plane mutation coordinator, single-flight `MutationQueue` (shared between Admin API
//! and `SIGHUP`/`SIGUSR2` `SignalOrchestrator`), deterministic `RuntimeOverlay` merge, compact IR
//! rollback ring buffer, non-blocking `SnapshotCompiler` offloading, and `RuntimeHooks` trait.

use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write as _;
use std::fs::OpenOptions;
use std::io::Write;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use ipnet::IpNet;
use nginora_acme::{Http01ChallengeMap, is_valid_acme_token, validate_acme_directory_url};
use nginora_config::{
    AdminApiConfig, AuthApiKeyConfig, AuthHmacConfig, AuthJwtConfig, CompileOptions, CompileOutput,
    ConfigDiff, DynamicUpstreamServer, IpBanEntry, LbAlgorithm, LocationModifier, NginoraConfig,
    ReloadTier, RuntimeOverlay, SecretString, ServerOverrideState, Severity, UpstreamConfig,
    UpstreamServerOverride, WafConfig, WafMode, WafRuleset,
};
use nginora_proxy::{CertSource, CompiledCert, RuntimeSnapshot, SnapshotCompiler};
use nginora_router::{HostMatchTier, LocationMatchTier};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::sync::Mutex;

use crate::audit::{AuditLog, AuditRecordInput};
use crate::auth::{ActorIdentity, AuthConfig, AuthFailureLimiter};
use crate::cluster::{ClusterReplayCache, parse_peer_endpoint};
use crate::error::{AdminError, DiagnosticItem};
use crate::models::{
    AcmeRenewResponse, AddUpstreamServerRequest, CachePurgeRequest, CachePurgeResponse,
    CacheZoneStats, CertExpiryStats, CertSummary, CertUploadRequest, ClusterAcmeHttp01Token,
    ClusterStateResponse, ClusterStatsSummary, ClusterSyncRequest, ClusterSyncResponse,
    ClusterSyncSummary, ConfigDiffResponse, ConnectionStats, CreateWafBanRequest, MutationAck,
    PatchUpstreamServerRequest, PatchWafModeRequest, RateLimitZoneSummary, ReloadResponse,
    RequestStats, RouteExplainRequest, RouteExplainResponse, RuntimeStatsSample, StatsResponse,
    StatusBucketStats, StatusResponse, UpstreamDetail, UpstreamServerState, UpstreamSummary,
    ValidationResponse, WafBanEntry, WafRateLimitsResponse, WafStatsSummary, WafStatusResponse,
};

/// Live per-peer health and connection telemetry supplied by `nginora-proxy`.
#[derive(Debug, Clone)]
pub struct PeerRuntimeInfo {
    /// Health probe status (`"healthy"`, `"unhealthy"`, `"unknown"`).
    pub health: String,
    /// Active connections currently routed to this peer.
    pub active_connections: u64,
    /// Last active health probe latency in milliseconds.
    pub last_check_latency_ms: Option<f64>,
    /// Last passive/active health error, if any.
    pub last_error: Option<String>,
}

impl Default for PeerRuntimeInfo {
    fn default() -> Self {
        Self {
            health: "unknown".to_owned(),
            active_connections: 0,
            last_check_latency_ms: None,
            last_error: None,
        }
    }
}

/// Integration contract decoupling `nginora-admin` from concrete Data Plane / ACME / Telemetry
/// runtime implementations while supporting zero-blocking snapshot compilation and CLI flag parity.
pub trait RuntimeHooks: Send + Sync + 'static {
    /// Loads and validates the on-disk `.conf` file at `path` (`POST /v1/config/reload` & `SIGHUP`).
    ///
    /// Always invoked inside `tokio::task::spawn_blocking`. `nginora-cli` overrides this method so
    /// CLI `-p` prefix paths, `-g` global directives, and `--strict` warning promotion apply
    /// identically across `SIGHUP` and Admin API disk reloads (`NGN-SEC-042`).
    fn validate_disk_config(&self, path: &Path) -> Result<CompileOutput, AdminError> {
        nginora_config::validate_file(path).map_err(|diags| {
            let items = diags.iter().map(DiagnosticItem::from).collect();
            AdminError::validation("NGN-E0103", "disk configuration validation failed", items)
        })
    }

    /// Compiles a new immutable [`RuntimeSnapshot`] from the merged effective [`NginoraConfig`]
    /// and [`RuntimeOverlay`].
    ///
    /// Always invoked by [`ControlPlaneCoordinator`] inside `tokio::task::spawn_blocking`.
    fn compile_snapshot(
        &self,
        epoch: u64,
        effective_config: NginoraConfig,
        overlay: &RuntimeOverlay,
        previous: &RuntimeSnapshot,
    ) -> Result<RuntimeSnapshot, AdminError> {
        let compiler = SnapshotCompiler::new();
        compiler
            .compile_sync(epoch, &effective_config, overlay, Some(previous))
            .map_err(|err| AdminError::validation("NGN-E0103", err.to_string(), Vec::new()))
    }

    /// Returns total currently active downstream connections.
    fn active_connections(&self) -> u64 {
        0
    }

    /// Returns the active TLS backend label (`"openssl"`, `"boringssl"`, `"rustls"`).
    fn tls_backend(&self) -> &'static str {
        "openssl"
    }

    /// Returns Prometheus text exposition payload for `GET /v1/metrics`.
    fn metrics_text(&self, snapshot: &RuntimeSnapshot) -> String {
        format!(
            "# HELP nginora_config_snapshot_epoch Current active configuration snapshot epoch\n\
             # TYPE nginora_config_snapshot_epoch gauge\n\
             nginora_config_snapshot_epoch {}\n",
            snapshot.epoch
        )
    }

    /// Returns cumulative `(blocked_total, challenged_total)` WAF counters.
    fn waf_counters(&self) -> (u64, u64) {
        (0, 0)
    }

    /// Returns live health and active connection metrics for `(upstream, addr)`.
    fn upstream_peer_runtime(&self, _upstream: &str, _addr: &str) -> PeerRuntimeInfo {
        PeerRuntimeInfo::default()
    }

    /// Returns remaining DNS TTL seconds for an upstream cluster if dynamic DNS is active.
    fn upstream_dns_ttl_secs(&self, _upstream: &str) -> Option<u64> {
        None
    }

    /// Lists loaded TLS certificates currently installed in `CertStore`.
    fn list_certs(&self) -> Vec<CertSummary>;

    /// Validates and atomically installs an uploaded PEM certificate + private key.
    ///
    /// Always invoked inside `tokio::task::spawn_blocking`.
    fn upload_cert(&self, req: &CertUploadRequest) -> Result<CertSummary, AdminError>;

    /// Triggers immediate out-of-band ACME certificate renewal for `domain`.
    fn trigger_acme_renew(
        &self,
        snapshot: &RuntimeSnapshot,
        domain: &str,
    ) -> Result<AcmeRenewResponse, AdminError>;

    /// Purges cached HTTP entries by exact key or prefix in `req.zone`.
    fn purge_cache(
        &self,
        snapshot: &RuntimeSnapshot,
        req: &CachePurgeRequest,
    ) -> Result<u64, AdminError>;

    /// Hot-reloads external custom WAF rule files on blocking Control Plane thread.
    fn reload_waf_rules(&self, _snapshot: &RuntimeSnapshot) -> Result<(), AdminError> {
        Ok(())
    }

    /// Returns the CLI [`CompileOptions`] (`strict`, `prefix_dir`, `global_directives`, etc.)
    /// used so Admin API candidate validation matches `nginora -t` (`NGN-AUDIT-058`).
    fn compile_options(&self) -> Option<CompileOptions> {
        None
    }

    /// Performs a dry-run route match explanation against the live `snapshot`.
    fn explain_route(
        &self,
        snapshot: &RuntimeSnapshot,
        req: &RouteExplainRequest,
    ) -> RouteExplainResponse {
        default_explain_route(snapshot, req)
    }

    /// Returns structured Data Plane telemetry counters for `GET /v1/stats`.
    ///
    /// Default implementation delegates to [`RuntimeHooks::active_connections`] with zeroed
    /// request/cache counters so standalone deployments and existing hook implementations remain
    /// backwards-compatible.
    fn stats_sample(&self, _snapshot: &RuntimeSnapshot) -> RuntimeStatsSample {
        RuntimeStatsSample {
            active_connections: self.active_connections(),
            ..RuntimeStatsSample::default()
        }
    }
}

/// Default [`RuntimeHooks`] backed directly by `nginora_proxy::SnapshotCompiler` (reconciling warm
/// `UpstreamPool`s, `CacheManager` zones, `FastCgiClient` keepalives, WAF GCRA/ban tables, and
/// lock-free `ArcSwap<CertStore>`).
#[derive(Debug)]
pub struct DefaultRuntimeHooks {
    compiler: SnapshotCompiler,
    compile_options: Option<CompileOptions>,
}

impl Default for DefaultRuntimeHooks {
    fn default() -> Self {
        Self::new()
    }
}

impl DefaultRuntimeHooks {
    /// Creates a new [`DefaultRuntimeHooks`] owning a fresh [`SnapshotCompiler`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_compiler(SnapshotCompiler::new())
    }

    /// Creates a [`DefaultRuntimeHooks`] wired to the Data Plane's shared [`SnapshotCompiler`].
    #[must_use]
    pub fn with_compiler(compiler: SnapshotCompiler) -> Self {
        Self {
            compiler,
            compile_options: None,
        }
    }

    /// Configures [`CompileOptions`] (`-p` prefix, `-g` global directives, `--strict`) used by
    /// [`RuntimeHooks::validate_disk_config`] (`NGN-SEC-042`).
    #[must_use]
    pub fn with_compile_options(mut self, options: CompileOptions) -> Self {
        self.compile_options = Some(options);
        self
    }

    /// Returns a reference to the underlying [`SnapshotCompiler`].
    #[must_use]
    pub const fn compiler(&self) -> &SnapshotCompiler {
        &self.compiler
    }
}

impl RuntimeHooks for DefaultRuntimeHooks {
    fn compile_options(&self) -> Option<CompileOptions> {
        self.compile_options.clone()
    }
    fn validate_disk_config(&self, path: &Path) -> Result<CompileOutput, AdminError> {
        match &self.compile_options {
            Some(opts) => nginora_config::validate_file_with_options(path, opts)
                .map(|report| report.output)
                .map_err(|failure| {
                    let items = failure
                        .diagnostics
                        .iter()
                        .map(DiagnosticItem::from)
                        .collect();
                    AdminError::validation(
                        "NGN-E0103",
                        "disk configuration validation failed",
                        items,
                    )
                }),
            None => nginora_config::validate_file(path).map_err(|diags| {
                let items = diags.iter().map(DiagnosticItem::from).collect();
                AdminError::validation("NGN-E0103", "disk configuration validation failed", items)
            }),
        }
    }

    fn compile_snapshot(
        &self,
        epoch: u64,
        effective_config: NginoraConfig,
        overlay: &RuntimeOverlay,
        previous: &RuntimeSnapshot,
    ) -> Result<RuntimeSnapshot, AdminError> {
        self.compiler
            .compile_sync(epoch, &effective_config, overlay, Some(previous))
            .map_err(|err| AdminError::validation("NGN-E0103", err.to_string(), Vec::new()))
    }

    fn list_certs(&self) -> Vec<CertSummary> {
        let now_i64 = i64::try_from(now_unix_secs()).unwrap_or(0);
        self.compiler
            .cert_store
            .load()
            .summaries(now_i64)
            .into_iter()
            .map(|c| CertSummary {
                domains: c.domains,
                issuer: c.issuer,
                not_after: c.not_after,
                source: match c.source {
                    CertSource::File => "file".to_owned(),
                    CertSource::Acme => "acme".to_owned(),
                    CertSource::Api => "api".to_owned(),
                },
                days_remaining: c.days_remaining,
            })
            .collect()
    }

    fn upload_cert(&self, req: &CertUploadRequest) -> Result<CertSummary, AdminError> {
        // NGN-SEC-037: Strictly compile X.509 PEM chain + private key, verifying public-key match
        // (`KeyMismatch`) and RFC 9525 SAN/CN domain coverage (`DomainMismatch`) without any
        // synthetic stub fallback.
        let compiled = CompiledCert::from_pem_bytes(
            req.fullchain_pem.as_bytes(),
            req.privkey_pem.expose().as_bytes(),
            CertSource::Api,
            &req.domains,
            None,
        )
        .map_err(|err| AdminError::validation("NGN-E0103", err.to_string(), Vec::new()))?;

        let now_i64 = i64::try_from(now_unix_secs()).unwrap_or(0);
        let proxy_summary = compiled.summary(now_i64);
        let next_store = self
            .compiler
            .cert_store
            .load()
            .with_upserted_cert(Arc::new(compiled), false);
        self.compiler.cert_store.store(Arc::new(next_store));

        Ok(CertSummary {
            domains: proxy_summary.domains,
            issuer: proxy_summary.issuer,
            not_after: proxy_summary.not_after,
            source: "api".to_owned(),
            days_remaining: proxy_summary.days_remaining,
        })
    }

    fn trigger_acme_renew(
        &self,
        snapshot: &RuntimeSnapshot,
        domain: &str,
    ) -> Result<AcmeRenewResponse, AdminError> {
        let domain_lower = domain.to_ascii_lowercase();
        let known = snapshot.config.http.servers.iter().any(|srv| {
            srv.acme_enabled
                && srv
                    .server_names
                    .iter()
                    .any(|sn| sn.eq_ignore_ascii_case(&domain_lower))
        });
        if !known {
            return Err(AdminError::not_found(format!(
                "ACME-managed domain '{domain}' not found in active configuration"
            )));
        }
        Ok(AcmeRenewResponse {
            domain: domain.to_owned(),
            status: "queued".to_owned(),
        })
    }

    fn purge_cache(
        &self,
        snapshot: &RuntimeSnapshot,
        req: &CachePurgeRequest,
    ) -> Result<u64, AdminError> {
        if !snapshot.config.http.cache_zones.contains_key(&req.zone) {
            return Err(AdminError::not_found(format!(
                "cache zone '{}' not found",
                req.zone
            )));
        }
        if req.key.is_none() && req.prefix.is_none() {
            return Err(AdminError::bad_request(
                "cache purge requires either 'key' or 'prefix'",
            ));
        }
        if let Some(purged) =
            self.compiler
                .cache_manager
                .purge(&req.zone, req.key.as_deref(), req.prefix.as_deref())
        {
            return Ok(purged);
        }
        Ok(0)
    }
}

/// Compact IR entry stored in the bounded rollback ring buffer (`~1-3 MB` even at 10k vhosts,
/// never retaining compiled DFAs or old connection pools).
#[derive(Debug, Clone)]
struct RollbackEntry {
    epoch: u64,
    base_config: Arc<NginoraConfig>,
    overlay: RuntimeOverlay,
    ban_created_at: BTreeMap<String, String>,
}

/// Retention window (`1 hour`) for revoked IP ban tombstones in cluster sync.
const BAN_TOMBSTONE_TTL_SECS: u64 = 3600;

/// Retention window (`30 minutes`) for revoked ACME HTTP-01 challenge tombstones.
const ACME_TOMBSTONE_TTL_SECS: u64 = 1800;
/// Maximum retained IP-ban revocation tombstones.
const MAX_BAN_TOMBSTONES: usize = 8_192;
/// Maximum retained ACME token revocation tombstones.
const MAX_ACME_TOMBSTONES: usize = 8_192;
/// Maximum accepted forward clock skew for peer-provided tombstone timestamps.
const MAX_CLUSTER_TOMBSTONE_FUTURE_SKEW_SECS: u64 = 60;

/// Default TTL (`15 minutes`) assigned to replicated ACME HTTP-01 tokens without explicit expiry.
const DEFAULT_CLUSTER_ACME_TOKEN_TTL_SECS: u64 = 900;

/// Rolling rate tracker for computing instantaneous RPS on `/v1/stats` without Data Plane locks.
#[derive(Debug)]
struct StatsRateWindow {
    last_sampled_at: Instant,
    last_total_requests: u64,
    last_rps: f64,
    has_sampled: bool,
}

impl StatsRateWindow {
    fn new(now: Instant) -> Self {
        Self {
            last_sampled_at: now,
            last_total_requests: 0,
            last_rps: 0.0,
            has_sampled: false,
        }
    }
}

/// Latest cluster sync health observed by [`crate::ClusterSyncClient`].
#[derive(Debug, Default)]
struct ClusterSyncHealth {
    last_sync_unix: Option<u64>,
    healthy_peers: usize,
}

/// Mutable Control Plane state serialized exclusively through `mutation_queue`.
#[derive(Debug)]
struct ControlPlaneState {
    base_config: Arc<NginoraConfig>,
    overlay: RuntimeOverlay,
    ban_created_at: BTreeMap<String, String>,
    revoked_bans: BTreeMap<String, u64>,
    acme_tokens: BTreeMap<String, ClusterAcmeHttp01Token>,
    revoked_acme_tokens: BTreeMap<String, u64>,
    overlay_revision: u64,
    rollback_history: VecDeque<RollbackEntry>,
    overlay_loaded_from_disk: bool,
}

/// Shared Control Plane coordinator owning the serialized `MutationQueue`, rollback ring buffer,
/// RBAC policy, tamper-evident audit log, and lock-free `Arc<ArcSwap<RuntimeSnapshot>>`.
///
/// Designed to be shared directly between [`crate::AdminServer`] and `nginora-cli`'s
/// `SignalOrchestrator` so `SIGHUP`, `SIGUSR2`, and `/v1/*` Admin API mutations operate on a
/// single unified Control Plane state (`NGN-SEC-015`).
#[derive(Clone)]
pub struct ControlPlaneCoordinator {
    snapshot: Arc<ArcSwap<RuntimeSnapshot>>,
    admin_config: Arc<ArcSwap<AdminApiConfig>>,
    auth: Arc<ArcSwap<AuthConfig>>,
    audit: AuditLog,
    hooks: Arc<dyn RuntimeHooks>,
    acme_http01: Http01ChallengeMap,
    started_at: Instant,
    config_path: Option<PathBuf>,
    mutation_queue: Arc<Mutex<ControlPlaneState>>,
    stats_rate_window: Arc<std::sync::Mutex<StatsRateWindow>>,
    cluster_health: Arc<std::sync::Mutex<ClusterSyncHealth>>,
    auth_limiter: Arc<AuthFailureLimiter>,
    cluster_replay_cache: Arc<ClusterReplayCache>,
}

impl ControlPlaneCoordinator {
    /// Creates a new [`ControlPlaneCoordinator`] backed by `snapshot` and [`DefaultRuntimeHooks`].
    #[must_use]
    pub fn new(
        snapshot: Arc<ArcSwap<RuntimeSnapshot>>,
        admin_config: AdminApiConfig,
        config_path: Option<PathBuf>,
    ) -> Self {
        Self::with_hooks(
            snapshot,
            admin_config,
            config_path,
            Arc::new(DefaultRuntimeHooks::new()),
        )
    }

    /// Creates a new [`ControlPlaneCoordinator`] wired directly to a shared [`SnapshotCompiler`].
    #[must_use]
    pub fn with_compiler(
        snapshot: Arc<ArcSwap<RuntimeSnapshot>>,
        admin_config: AdminApiConfig,
        config_path: Option<PathBuf>,
        compiler: SnapshotCompiler,
    ) -> Self {
        Self::with_hooks(
            snapshot,
            admin_config,
            config_path,
            Arc::new(DefaultRuntimeHooks::with_compiler(compiler)),
        )
    }

    /// Creates a new [`ControlPlaneCoordinator`] with custom [`RuntimeHooks`] (zero synchronous
    /// disk I/O in constructor; `overlay_state_file` is loaded lazily via `spawn_blocking` on
    /// first async access per `NGN-SEC-075`).
    #[must_use]
    pub fn with_hooks(
        snapshot: Arc<ArcSwap<RuntimeSnapshot>>,
        admin_config: AdminApiConfig,
        config_path: Option<PathBuf>,
        hooks: Arc<dyn RuntimeHooks>,
    ) -> Self {
        let initial_overlay = snapshot.load().overlay.as_ref().clone();
        Self::with_hooks_and_overlay(snapshot, admin_config, config_path, initial_overlay, hooks)
    }

    /// Creates a new [`ControlPlaneCoordinator`] seeded with an explicit `initial_overlay`
    /// (such as a Tier-2 upgrade handoff overlay) and custom [`RuntimeHooks`] (`NGN-SEC-015`).
    #[must_use]
    pub fn with_hooks_and_overlay(
        snapshot: Arc<ArcSwap<RuntimeSnapshot>>,
        admin_config: AdminApiConfig,
        config_path: Option<PathBuf>,
        initial_overlay: RuntimeOverlay,
        hooks: Arc<dyn RuntimeHooks>,
    ) -> Self {
        let initial = snapshot.load_full();
        let auth = AuthConfig::from_admin_config(&admin_config);
        let audit_path = admin_config.audit_log.as_ref().map(PathBuf::from);
        let audit = AuditLog::new(audit_path);
        let overlay_loaded_from_disk = admin_config.overlay_state_file.is_none();

        let state = ControlPlaneState {
            base_config: Arc::clone(&initial.config),
            overlay: initial_overlay,
            ban_created_at: BTreeMap::new(),
            revoked_bans: BTreeMap::new(),
            acme_tokens: BTreeMap::new(),
            revoked_acme_tokens: BTreeMap::new(),
            overlay_revision: 0,
            rollback_history: VecDeque::with_capacity(admin_config.rollback_history_size.max(1)),
            overlay_loaded_from_disk,
        };
        let now = Instant::now();

        Self {
            snapshot,
            admin_config: Arc::new(ArcSwap::from_pointee(admin_config)),
            auth: Arc::new(ArcSwap::from_pointee(auth)),
            audit,
            hooks,
            acme_http01: Http01ChallengeMap::new(),
            started_at: now,
            config_path,
            mutation_queue: Arc::new(Mutex::new(state)),
            stats_rate_window: Arc::new(std::sync::Mutex::new(StatsRateWindow::new(now))),
            cluster_health: Arc::new(std::sync::Mutex::new(ClusterSyncHealth::default())),
            auth_limiter: Arc::new(AuthFailureLimiter::default()),
            cluster_replay_cache: Arc::new(ClusterReplayCache::new()),
        }
    }

    /// Attaches a shared Data Plane [`Http01ChallengeMap`] so cluster sync replicates live ACME
    /// HTTP-01 challenge tokens directly into Pingora's lock-free lookup table.
    #[must_use]
    pub fn with_acme_http01(mut self, acme_http01: Http01ChallengeMap) -> Self {
        self.acme_http01 = acme_http01;
        self
    }

    /// Returns a reference to the shared ACME HTTP-01 challenge map.
    #[must_use]
    pub const fn acme_http01(&self) -> &Http01ChallengeMap {
        &self.acme_http01
    }

    /// Overrides the [`AuthConfig`] (e.g., to register role-scoped tokens or UDS UID mappings).
    #[must_use]
    pub fn with_auth(self, auth: AuthConfig) -> Self {
        self.auth.store(Arc::new(auth));
        self
    }

    /// Loads the active [`AuthConfig`] atomically (hot-updated across config reloads).
    #[must_use]
    pub fn auth(&self) -> Arc<AuthConfig> {
        self.auth.load_full()
    }

    /// Returns a reference to the bounded authentication failure rate limiter (`NGN-AUDIT-052`).
    #[must_use]
    pub fn auth_limiter(&self) -> &AuthFailureLimiter {
        &self.auth_limiter
    }

    /// Returns a reference to the bounded cluster HMAC replay cache (`NGN-AUDIT-030`).
    #[must_use]
    pub fn cluster_replay_cache(&self) -> &ClusterReplayCache {
        &self.cluster_replay_cache
    }

    /// Returns a reference to the tamper-evident [`AuditLog`].
    #[must_use]
    pub const fn audit(&self) -> &AuditLog {
        &self.audit
    }

    /// Loads the active [`AdminApiConfig`] atomically (`NGN-AUDIT-009`).
    #[must_use]
    pub fn admin_config(&self) -> Arc<AdminApiConfig> {
        self.admin_config.load_full()
    }

    /// Returns a clone of the shared lock-free [`ArcSwap<RuntimeSnapshot>`] handle (`NGN-SEC-015`).
    #[must_use]
    pub fn snapshot_handle(&self) -> Arc<ArcSwap<RuntimeSnapshot>> {
        Arc::clone(&self.snapshot)
    }

    /// Loads the active [`RuntimeSnapshot`] atomically (lock-free).
    #[must_use]
    pub fn current_snapshot(&self) -> Arc<RuntimeSnapshot> {
        self.snapshot.load_full()
    }

    /// Returns the current validated base [`NginoraConfig`] (prior to overlay merge) under the
    /// unified Control Plane lock (`NGN-SEC-015`).
    pub async fn current_base_config(&self) -> Arc<NginoraConfig> {
        let mut state = self.mutation_queue.lock().await;
        self.ensure_overlay_loaded_locked(&mut state).await;
        Arc::clone(&state.base_config)
    }

    /// Returns a clone of the active [`RuntimeOverlay`] under the unified Control Plane lock
    /// (`NGN-SEC-015`).
    pub async fn current_overlay(&self) -> RuntimeOverlay {
        let mut state = self.mutation_queue.lock().await;
        self.ensure_overlay_loaded_locked(&mut state).await;
        state.overlay.clone()
    }

    /// Executes a `SIGHUP` disk configuration reload through the single unified `MutationQueue`,
    /// preserving active Admin API WAF bans, emergency mode overrides, and upstream states
    /// (`NGN-SEC-015`, `NGN-SEC-042`).
    pub async fn reload_from_disk_signal(
        &self,
    ) -> Result<(ReloadResponse, ConfigDiff), AdminError> {
        let actor = ActorIdentity::local_signal("SIGHUP");
        self.reload_from_disk_with_actor(&actor, false).await
    }

    /// Validates the on-disk configuration for a `SIGUSR2` Tier-2 graceful upgrade while holding
    /// the unified `MutationQueue`, returning `(new_base_config, active_overlay, diff)` atomically
    /// so zero WAF bans or server drains are lost across upgrades (`NGN-SEC-015`).
    pub async fn prepare_tier2_upgrade(
        &self,
    ) -> Result<(NginoraConfig, RuntimeOverlay, ConfigDiff), AdminError> {
        let mut state = self.mutation_queue.lock().await;
        self.ensure_overlay_loaded_locked(&mut state).await;

        let candidate = match self.config_path.clone() {
            Some(path) => {
                let hooks = Arc::clone(&self.hooks);
                tokio::task::spawn_blocking(move || hooks.validate_disk_config(&path))
                    .await
                    .map_err(|err| {
                        AdminError::internal(format!("upgrade validator panicked: {err}"))
                    })??
                    .config
            }
            None => (*state.base_config).clone(),
        };

        let now = now_unix_secs();
        let mut active_overlay = state.overlay.clone();
        active_overlay.prune_expired(now);
        let diff = ConfigDiff::classify(&state.base_config, &candidate);
        Ok((candidate, active_overlay, diff))
    }

    /// Rolls back to a prior epoch from a local signal/lifecycle caller (`NGN-SEC-015`).
    pub async fn rollback_signal(
        &self,
        target_epoch: Option<u64>,
    ) -> Result<ReloadResponse, AdminError> {
        let actor = ActorIdentity::local_signal("ROLLBACK");
        self.rollback_config(&actor, None, target_epoch).await
    }

    /// Returns process uptime in whole seconds.
    #[must_use]
    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    /// Builds `GET /v1/status` payload.
    pub async fn status(&self) -> StatusResponse {
        let mut state = self.mutation_queue.lock().await;
        self.ensure_overlay_loaded_locked(&mut state).await;
        let snap = self.current_snapshot();
        let now = now_unix_secs();

        let mut listeners: Vec<String> = snap
            .config
            .http
            .servers
            .iter()
            .flat_map(|s| s.listens.iter().map(|l| l.addr.clone()))
            .collect();
        listeners.sort();
        listeners.dedup();

        let active_bans = state
            .overlay
            .ip_bans
            .values()
            .filter(|b| !is_ban_expired(b, now))
            .count();
        let override_count: usize = state
            .overlay
            .server_overrides
            .values()
            .map(BTreeMap::len)
            .sum();
        let dynamic_count: usize = state.overlay.dynamic_servers.values().map(Vec::len).sum();

        StatusResponse {
            pid: std::process::id(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            pingora_version: "0.9.1".to_owned(),
            tls_backend: self.hooks.tls_backend().to_owned(),
            epoch: snap.epoch,
            active_connections: self.hooks.active_connections(),
            listeners,
            loaded_certs: self.hooks.list_certs().len(),
            overlay_bans: active_bans,
            overlay_upstream_overrides: override_count.saturating_add(dynamic_count),
        }
    }

    /// Returns Prometheus metrics exposition string.
    #[must_use]
    pub fn metrics_text(&self) -> String {
        let snap = self.current_snapshot();
        self.hooks.metrics_text(&snap)
    }

    /// Builds the structured telemetry snapshot for `GET /v1/stats`.
    pub async fn stats(&self) -> StatsResponse {
        let now = now_unix_secs();
        let now_i64 = i64::try_from(now).unwrap_or(i64::MAX);

        let (active_bans, overlay_revision, upstreams) = {
            let mut state = self.mutation_queue.lock().await;
            self.ensure_overlay_loaded_locked(&mut state).await;
            let snap = self.current_snapshot();
            let active_bans = state
                .overlay
                .ip_bans
                .values()
                .filter(|b| !is_ban_expired(b, now))
                .count();
            let rev = state.overlay_revision;
            let ups = collect_upstream_summaries(&snap, &state.overlay, self.hooks.as_ref());
            (active_bans, rev, ups)
        };

        let snap = self.current_snapshot();
        let sample = self.hooks.stats_sample(&snap);
        let prom_text = self.hooks.metrics_text(&snap);
        let prom = parse_prometheus_telemetry_fallback(&prom_text);

        let active_conns = if sample.active_connections > 0 {
            sample.active_connections
        } else {
            self.hooks
                .active_connections()
                .max(prom.connections_active_sum)
        };

        let status_2xx = sample.status_2xx.max(prom.status_2xx);
        let status_3xx = sample.status_3xx.max(prom.status_3xx);
        let status_4xx = sample.status_4xx.max(prom.status_4xx);
        let status_5xx = sample.status_5xx.max(prom.status_5xx);
        let status_other = sample.status_other.max(prom.status_other);
        let bucket_sum = status_2xx
            .saturating_add(status_3xx)
            .saturating_add(status_4xx)
            .saturating_add(status_5xx)
            .saturating_add(status_other);
        let total_requests = sample.total_requests.max(bucket_sum);

        let accepted_connections = if sample.accepted_connections > 0 {
            sample.accepted_connections
        } else {
            prom.connections_accepted.max(active_conns)
        };

        let uptime_secs = self.uptime_secs();
        let rps = match sample.rps {
            Some(r) => r,
            None => self.compute_stats_rps(total_requests, uptime_secs),
        };

        let waf_report = snap.waf.status_report(now);
        let (hook_blocked, hook_challenged) = self.hooks.waf_counters();
        let (waf_mode, waf_ruleset) = match &snap.config.http.waf {
            Some(waf) => (
                waf.mode,
                match &waf.ruleset {
                    WafRuleset::CrsCore => "crs_core".to_owned(),
                    WafRuleset::CrsStrict => "crs_strict".to_owned(),
                    WafRuleset::Custom(s) => s.clone(),
                },
            ),
            None => (WafMode::Off, "crs_core".to_owned()),
        };

        let rate_limit_zones = snap
            .config
            .http
            .limit_req_zones
            .values()
            .map(|z| RateLimitZoneSummary {
                name: z.name.clone(),
                key: z.key.clone(),
                memory_bytes: z.memory_size.as_u64(),
                requests: z.rate.requests,
                period_ms: z.rate.period.millis,
            })
            .collect();

        let blocked_total = sample.waf_blocked_total.unwrap_or_else(|| {
            hook_blocked
                .max(waf_report.blocked_total)
                .max(prom.waf_blocked)
        });
        let challenged_total = sample.waf_challenged_total.unwrap_or_else(|| {
            hook_challenged
                .max(waf_report.challenged_total)
                .max(prom.waf_challenged)
        });
        let rate_limited_total = sample
            .waf_rate_limited_total
            .unwrap_or_else(|| waf_report.rate_limited_total.max(prom.ratelimit_rejections));

        let cache_zones = if !sample.cache_zones.is_empty() {
            sample.cache_zones
        } else {
            build_cache_zone_stats(&snap.config, &prom)
        };

        let certs = self
            .hooks
            .list_certs()
            .into_iter()
            .map(|c| {
                let seconds_remaining =
                    compute_cert_seconds_remaining(&c.not_after, c.days_remaining, now_i64);
                CertExpiryStats {
                    domains: c.domains,
                    issuer: c.issuer,
                    not_after: c.not_after,
                    source: c.source,
                    days_remaining: c.days_remaining,
                    seconds_remaining,
                    expired: seconds_remaining <= 0,
                }
            })
            .collect();

        let (cluster_configured, peer_count) = match &snap.config.cluster {
            Some(c) if !c.nodes.is_empty() => (true, c.nodes.len()),
            _ => (false, 0),
        };
        let (healthy_peers, last_sync_unix) = match self.cluster_health.lock() {
            Ok(g) => (g.healthy_peers.min(peer_count), g.last_sync_unix),
            Err(_) => (0, None),
        };

        StatsResponse {
            uptime_secs,
            epoch: snap.epoch,
            tls_backend: self.hooks.tls_backend().to_owned(),
            connections: ConnectionStats {
                active: active_conns,
                accepted: accepted_connections,
            },
            requests: RequestStats {
                total: total_requests,
                rps,
                status_buckets: StatusBucketStats {
                    status_2xx,
                    status_3xx,
                    status_4xx,
                    status_5xx,
                    other: status_other,
                },
            },
            upstreams,
            waf: WafStatsSummary {
                mode: waf_mode,
                ruleset: waf_ruleset,
                active_bans,
                inspected_total: waf_report.inspected_total,
                blocked_total,
                challenged_total,
                rate_limited_total,
                conn_limited_total: waf_report.conn_limited_total,
                detect_only_total: waf_report.detect_only_total,
                rate_limit_zones,
            },
            cache_zones,
            certs,
            cluster: ClusterStatsSummary {
                configured: cluster_configured,
                peer_count,
                healthy_peers,
                last_sync_unix,
                overlay_revision,
            },
        }
    }

    fn compute_stats_rps(&self, total_requests: u64, uptime_secs: u64) -> f64 {
        let now = Instant::now();
        if let Ok(mut w) = self.stats_rate_window.lock() {
            if !w.has_sampled {
                w.has_sampled = true;
                w.last_sampled_at = now;
                w.last_total_requests = total_requests;
                w.last_rps = (total_requests as f64) / (uptime_secs.max(1) as f64);
                return w.last_rps;
            }
            let elapsed = now.duration_since(w.last_sampled_at).as_secs_f64();
            if elapsed >= 0.05 {
                let delta = total_requests.saturating_sub(w.last_total_requests);
                let rps = (delta as f64) / elapsed;
                w.last_sampled_at = now;
                w.last_total_requests = total_requests;
                w.last_rps = rps;
                return rps;
            }
            return w.last_rps;
        }
        (total_requests as f64) / (uptime_secs.max(1) as f64)
    }

    /// Records the latest cluster peer sync outcome for `/v1/stats` observability.
    pub fn record_cluster_sync_result(&self, summary: &ClusterSyncSummary) {
        if let Ok(mut g) = self.cluster_health.lock() {
            g.last_sync_unix = Some(now_unix_secs());
            g.healthy_peers = summary.succeeded;
        }
    }

    /// Registers an active ACME HTTP-01 `(token, key_authorization)` challenge in both the
    /// local Data Plane [`Http01ChallengeMap`] and the cluster replication registry.
    pub async fn register_acme_http01_token(
        &self,
        token: String,
        key_authorization: String,
        ttl_secs: Option<u64>,
    ) -> Result<(), AdminError> {
        if !is_valid_acme_token(&token) {
            return Err(AdminError::validation(
                "NGN-E0103",
                format!("invalid ACME HTTP-01 token '{token}'"),
                Vec::new(),
            ));
        }
        if key_authorization.trim().is_empty() || key_authorization.len() > 4_096 {
            return Err(AdminError::validation(
                "NGN-E0103",
                "ACME HTTP-01 key_authorization must be non-empty and at most 4096 bytes",
                Vec::new(),
            ));
        }
        let now = now_unix_secs();
        let expires_at_unix = ttl_secs.map(|t| now.saturating_add(t.max(1)));
        let mut state = self.mutation_queue.lock().await;
        if !state.acme_tokens.contains_key(&token)
            && self.acme_http01.len() >= nginora_acme::MAX_HTTP01_CHALLENGES
        {
            return Err(AdminError::validation(
                "NGN-E0103",
                format!(
                    "HTTP-01 challenge capacity ({}) reached",
                    nginora_acme::MAX_HTTP01_CHALLENGES
                ),
                Vec::new(),
            ));
        }
        if !state.acme_tokens.contains_key(&token)
            && state.acme_tokens.len() >= nginora_acme::MAX_HTTP01_CHALLENGES
        {
            return Err(AdminError::validation(
                "NGN-E0103",
                "HTTP-01 replication registry capacity reached",
                Vec::new(),
            ));
        }
        self.acme_http01
            .try_insert(token.clone(), &key_authorization)
            .map_err(|reason| AdminError::validation("NGN-E0103", reason, Vec::new()))?;
        state.revoked_acme_tokens.remove(&token);
        state.acme_tokens.insert(
            token.clone(),
            ClusterAcmeHttp01Token {
                token,
                key_authorization,
                expires_at_unix,
            },
        );
        Ok(())
    }

    /// Removes an ACME HTTP-01 challenge token from both the local map and replication state.
    pub async fn remove_acme_http01_token(&self, token: &str) -> Result<(), AdminError> {
        let mut state = self.mutation_queue.lock().await;
        let needs_tombstone = state.acme_tokens.contains_key(token) || is_valid_acme_token(token);
        if needs_tombstone
            && !state.revoked_acme_tokens.contains_key(token)
            && state.revoked_acme_tokens.len() >= MAX_ACME_TOMBSTONES
        {
            return Err(AdminError::validation(
                "NGN-E0103",
                "ACME revocation tombstone capacity reached",
                Vec::new(),
            ));
        }
        self.acme_http01.remove(token);
        state.acme_tokens.remove(token);
        if needs_tombstone {
            state
                .revoked_acme_tokens
                .insert(token.to_owned(), now_unix_secs());
        }
        Ok(())
    }

    /// Exports local cluster state for `GET /v1/cluster/state`.
    pub async fn export_cluster_state(&self) -> ClusterStateResponse {
        let mut state = self.mutation_queue.lock().await;
        self.ensure_overlay_loaded_locked(&mut state).await;
        let now = now_unix_secs();
        prune_cluster_state_locked(&mut state, &self.acme_http01, now);
        let snap = self.current_snapshot();
        let acme_http01_tokens = collect_acme_tokens_locked(&state, &self.acme_http01);
        ClusterStateResponse {
            node_id: format!("node-{}", std::process::id()),
            snapshot_epoch: snap.epoch,
            overlay_revision: state.overlay_revision,
            overlay: state.overlay.clone(),
            ban_created_at: state.ban_created_at.clone(),
            revoked_bans: state.revoked_bans.clone(),
            acme_http01_tokens,
            revoked_acme_tokens: state.revoked_acme_tokens.clone(),
        }
    }

    /// Builds a signed [`ClusterSyncRequest`] payload for pushing local state to peer nodes.
    pub async fn build_cluster_sync_payload(&self, node_id: &str) -> ClusterSyncRequest {
        let mut state = self.mutation_queue.lock().await;
        self.ensure_overlay_loaded_locked(&mut state).await;
        let now = now_unix_secs();
        prune_cluster_state_locked(&mut state, &self.acme_http01, now);
        let snap = self.current_snapshot();
        let acme_http01_tokens = collect_acme_tokens_locked(&state, &self.acme_http01);
        ClusterSyncRequest {
            node_id: node_id.to_owned(),
            sent_at_unix: now,
            snapshot_epoch: snap.epoch,
            overlay_revision: state.overlay_revision,
            overlay: state.overlay.clone(),
            ban_created_at: state.ban_created_at.clone(),
            revoked_bans: state.revoked_bans.clone(),
            acme_http01_tokens,
            revoked_acme_tokens: state.revoked_acme_tokens.clone(),
        }
    }

    /// Merges incoming peer state from `POST /v1/cluster/sync` (or `pull_peer_state`).
    ///
    /// Replicates dynamic WAF IP bans (with expiry timestamps and tombstone resurrection guards),
    /// monotonic runtime overlay overrides/epoch, validated dynamic servers, and TTL-bounded ACME
    /// HTTP-01 challenge tokens while validating targets against SSRF (`NGN-AUDIT-031`).
    pub async fn apply_cluster_sync(
        &self,
        payload: ClusterSyncRequest,
    ) -> Result<ClusterSyncResponse, AdminError> {
        let mut state = self.mutation_queue.lock().await;
        self.ensure_overlay_loaded_locked(&mut state).await;
        let current = self.current_snapshot();
        let prev_epoch = current.epoch;
        let now = now_unix_secs();

        // Stage expiry pruning with the incoming merge. Invalid or over-cap peer payloads must
        // leave all local state intact, including entries that happened to expire meanwhile.
        let mut new_acme_tokens = state.acme_tokens.clone();
        new_acme_tokens.retain(|_, entry| entry.expires_at_unix.is_none_or(|exp| exp > now));
        let expired_acme_tokens = state
            .acme_tokens
            .keys()
            .filter(|token| !new_acme_tokens.contains_key(*token))
            .cloned()
            .collect::<Vec<_>>();

        let admin_cfg = self.admin_config();
        let is_newer_revision = payload.overlay_revision > state.overlay_revision;
        let mut new_overlay = state.overlay.clone();
        new_overlay.prune_expired(now);
        let mut new_created = state.ban_created_at.clone();
        new_created.retain(|cidr, _| new_overlay.ip_bans.contains_key(cidr));
        let mut new_revoked_bans = state.revoked_bans.clone();
        let mut new_revoked_acme_tokens = state.revoked_acme_tokens.clone();

        for (cidr, revoked_at) in &payload.revoked_bans {
            if *revoked_at <= now.saturating_add(MAX_CLUSTER_TOMBSTONE_FUTURE_SKEW_SECS)
                && now.saturating_sub(*revoked_at) <= BAN_TOMBSTONE_TTL_SECS
            {
                let entry = new_revoked_bans.entry(cidr.clone()).or_insert(0);
                *entry = (*entry).max((*revoked_at).min(now));
            }
        }
        for (tok, revoked_at) in &payload.revoked_acme_tokens {
            if *revoked_at <= now.saturating_add(MAX_CLUSTER_TOMBSTONE_FUTURE_SKEW_SECS)
                && now.saturating_sub(*revoked_at) <= ACME_TOMBSTONE_TTL_SECS
            {
                let entry = new_revoked_acme_tokens.entry(tok.clone()).or_insert(0);
                *entry = (*entry).max((*revoked_at).min(now));
            }
        }

        // Apply peer ban revocations whenever peer revision is strictly newer (or tombstone is newer than local creation).
        for (cidr, revoked_at) in &new_revoked_bans {
            if !payload.overlay.ip_bans.contains_key(cidr) && is_newer_revision {
                new_overlay.ip_bans.remove(cidr);
                new_created.remove(cidr);
            } else if let Some(local_created) = new_created
                .get(cidr)
                .and_then(|s| parse_rfc3339_unix_secs(s))
                && *revoked_at >= local_created
                && !payload.overlay.ip_bans.contains_key(cidr)
            {
                new_overlay.ip_bans.remove(cidr);
                new_created.remove(cidr);
            }
        }

        // Merge active unexpired dynamic WAF IP bans unless shadowed by an active revocation tombstone.
        for (raw_cidr, incoming_ban) in &payload.overlay.ip_bans {
            if is_ban_expired(incoming_ban, now) {
                continue;
            }
            let canonical_net = incoming_ban.cidr.trunc();
            let canonical_cidr = canonical_net.to_string();
            if canonical_cidr != *raw_cidr {
                continue;
            }
            let incoming_created_unix = payload
                .ban_created_at
                .get(&canonical_cidr)
                .and_then(|s| parse_rfc3339_unix_secs(s))
                .unwrap_or(payload.sent_at_unix);
            if new_revoked_bans
                .get(&canonical_cidr)
                .is_some_and(|rev_ts| !is_newer_revision || incoming_created_unix <= *rev_ts)
            {
                continue;
            }

            let merged_ban = match new_overlay.ip_bans.get(&canonical_cidr) {
                Some(existing) if !is_ban_expired(existing, now) => {
                    merge_ip_ban_entries(existing, incoming_ban)
                }
                _ => IpBanEntry {
                    cidr: canonical_net,
                    expires_at_unix: incoming_ban.expires_at_unix,
                    reason: incoming_ban.reason.clone(),
                    created_by: incoming_ban.created_by.clone(),
                },
            };
            new_overlay
                .ip_bans
                .insert(canonical_cidr.clone(), merged_ban);
            let created_fallback = payload.ban_created_at.get(&canonical_cidr).cloned();
            if let std::collections::btree_map::Entry::Vacant(slot) =
                new_created.entry(canonical_cidr)
            {
                slot.insert(created_fallback.unwrap_or_else(now_rfc3339));
            }
        }

        // Merge validated dynamic servers strictly on newer revisions (never allow stale rollback).
        if is_newer_revision {
            for (upstream, servers) in &payload.overlay.dynamic_servers {
                if !state.base_config.http.upstreams.contains_key(upstream) {
                    continue;
                }
                let list = new_overlay
                    .dynamic_servers
                    .entry(upstream.clone())
                    .or_default();
                for srv in servers {
                    if srv.weight == 0
                        || nginora_config::units::validate_upstream_peer_addr(&srv.addr).is_err()
                        || validate_dynamic_upstream_target_async(
                            &srv.addr,
                            &admin_cfg,
                            &state.base_config,
                        )
                        .await
                        .is_err()
                    {
                        continue;
                    }
                    if !list.iter().any(|existing| existing.addr == srv.addr) {
                        list.push(srv.clone());
                    }
                }
            }

            // Merge server overrides only for known upstreams and known base/dynamic servers.
            for (upstream, map) in &payload.overlay.server_overrides {
                let Some(base_up) = state.base_config.http.upstreams.get(upstream) else {
                    continue;
                };
                let target = new_overlay
                    .server_overrides
                    .entry(upstream.clone())
                    .or_default();
                for (addr, ov) in map {
                    if ov.weight == Some(0) {
                        continue;
                    }
                    let known_in_base = base_up.servers.iter().any(|s| s.addr == *addr);
                    let known_in_dyn = new_overlay
                        .dynamic_servers
                        .get(upstream)
                        .is_some_and(|list| list.iter().any(|s| s.addr == *addr));
                    if known_in_base || known_in_dyn {
                        target.insert(addr.clone(), ov.clone());
                    }
                }
            }

            // Merge WAF mode overrides only for validated non-empty scope keys.
            for (scope, mode) in &payload.overlay.waf_mode_overrides {
                if is_valid_waf_mode_scope(scope) {
                    new_overlay.waf_mode_overrides.insert(scope.clone(), *mode);
                }
            }
        }

        if new_revoked_bans.len() > MAX_BAN_TOMBSTONES
            || new_revoked_acme_tokens.len() > MAX_ACME_TOMBSTONES
        {
            return Err(AdminError::validation(
                "NGN-E0103",
                "cluster sync revocation tombstone capacity exceeded",
                Vec::new(),
            ));
        }

        let overlay_updated = new_overlay != state.overlay;
        let final_epoch = if overlay_updated {
            let base = Arc::clone(&state.base_config);
            let next_epoch = self
                .commit_locked(&mut state, &current, base, new_overlay, new_created)
                .await?;
            let actor = ActorIdentity {
                transport: "cluster-hmac".to_owned(),
                uid: None,
                gid: None,
                pid: None,
                subject: Some(payload.node_id.clone()),
                role: crate::auth::Role::Operator,
            };
            self.record_audit_best_effort(AuditRecordInput {
                actor,
                method: "SYNC".to_owned(),
                path: "/v1/cluster/sync".to_owned(),
                status: 200,
                prev_epoch,
                new_epoch: next_epoch,
                summary: format!(
                    "Merged cluster state from '{}' (rev={})",
                    payload.node_id, state.overlay_revision
                ),
            })
            .await;
            next_epoch
        } else {
            prev_epoch
        };

        // Publish cluster revision and tombstones only after any overlay compile/persistence has
        // succeeded. A rejected over-cap payload must remain retryable at its original revision.
        state.overlay_revision = state.overlay_revision.max(payload.overlay_revision);
        state.revoked_bans = new_revoked_bans;
        state.revoked_acme_tokens = new_revoked_acme_tokens;
        state.acme_tokens = new_acme_tokens;
        for token in expired_acme_tokens {
            self.acme_http01.remove(&token);
        }

        // Evict any locally held ACME HTTP-01 tokens covered by an incoming tombstone.
        let ControlPlaneState {
            acme_tokens,
            revoked_acme_tokens,
            ..
        } = &mut *state;
        acme_tokens.retain(|tok, _| {
            let keep = !revoked_acme_tokens.contains_key(tok);
            if !keep {
                self.acme_http01.remove(tok);
            }
            keep
        });

        // Replicate valid unexpired ACME HTTP-01 challenge tokens into lock-free Http01ChallengeMap,
        // bounding tokens without an explicit expiry to a 15-minute TTL (`NGN-AUDIT-031`).
        for mut tok in payload.acme_http01_tokens {
            if state.revoked_acme_tokens.contains_key(&tok.token) {
                continue;
            }
            let effective_exp = tok
                .expires_at_unix
                .unwrap_or_else(|| now.saturating_add(DEFAULT_CLUSTER_ACME_TOKEN_TTL_SECS));
            if effective_exp <= now {
                continue;
            }
            if !is_valid_acme_token(&tok.token) || tok.key_authorization.trim().is_empty() {
                continue;
            }
            tok.expires_at_unix = Some(effective_exp);
            if !state.acme_tokens.contains_key(&tok.token)
                && self.acme_http01.len() >= nginora_acme::MAX_HTTP01_CHALLENGES
            {
                continue;
            }
            if self
                .acme_http01
                .try_insert(tok.token.clone(), &tok.key_authorization)
                .is_err()
            {
                continue;
            }
            state.acme_tokens.insert(tok.token.clone(), tok);
        }

        let active_bans = state
            .overlay
            .ip_bans
            .values()
            .filter(|b| !is_ban_expired(b, now))
            .count();
        let acme_tokens = collect_acme_tokens_locked(&state, &self.acme_http01).len();

        Ok(ClusterSyncResponse {
            accepted: true,
            overlay_updated,
            epoch: final_epoch,
            overlay_revision: state.overlay_revision,
            active_bans,
            acme_tokens,
        })
    }

    /// Snapshots base config, active overlay, and effective config for `GET /v1/config`.
    pub async fn config_views(
        &self,
    ) -> (u64, Arc<NginoraConfig>, RuntimeOverlay, Arc<NginoraConfig>) {
        let mut state = self.mutation_queue.lock().await;
        self.ensure_overlay_loaded_locked(&mut state).await;
        let snap = self.current_snapshot();
        (
            snap.epoch,
            Arc::clone(&state.base_config),
            state.overlay.clone(),
            Arc::clone(&snap.config),
        )
    }

    /// Validates a candidate `.conf` or JSON IR body without modifying active state.
    pub async fn validate_candidate(
        &self,
        body: String,
        is_json: bool,
    ) -> Result<ValidationResponse, AdminError> {
        let active_base = {
            let mut state = self.mutation_queue.lock().await;
            self.ensure_overlay_loaded_locked(&mut state).await;
            Arc::clone(&state.base_config)
        };

        let compile_opts = self.hooks.compile_options();
        let base_for_parse = Arc::clone(&active_base);
        let parsed = tokio::task::spawn_blocking(move || {
            parse_candidate(&body, is_json, compile_opts.as_ref(), Some(&base_for_parse))
        })
        .await
        .map_err(|err| AdminError::internal(format!("validation worker failed: {err}")))?;

        match parsed {
            Ok(output) => {
                let diff = ConfigDiff::classify(&active_base, &output.config);
                let warnings = output
                    .diagnostics
                    .iter()
                    .map(DiagnosticItem::from)
                    .collect();
                Ok(ValidationResponse {
                    valid: true,
                    errors: Vec::new(),
                    warnings,
                    reload_tier: diff.tier,
                })
            }
            Err(diags) => Ok(ValidationResponse {
                valid: false,
                errors: diags,
                warnings: Vec::new(),
                reload_tier: ReloadTier::Tier1Soft,
            }),
        }
    }

    /// Computes a semantic [`ConfigDiff`] between the active base config and a candidate body.
    pub async fn diff_candidate(
        &self,
        body: String,
        is_json: bool,
    ) -> Result<ConfigDiffResponse, AdminError> {
        let active_base = {
            let mut state = self.mutation_queue.lock().await;
            self.ensure_overlay_loaded_locked(&mut state).await;
            Arc::clone(&state.base_config)
        };
        let snap = self.current_snapshot();

        let compile_opts = self.hooks.compile_options();
        let base_for_parse = Arc::clone(&active_base);
        let parsed = tokio::task::spawn_blocking(move || {
            parse_candidate(&body, is_json, compile_opts.as_ref(), Some(&base_for_parse))
        })
        .await
        .map_err(|err| AdminError::internal(format!("diff worker failed: {err}")))?;

        let output = parsed.map_err(|diags| {
            AdminError::validation(
                "NGN-E0103",
                "candidate configuration failed validation",
                diags,
            )
        })?;

        let diff = ConfigDiff::classify(&active_base, &output.config);
        Ok(ConfigDiffResponse {
            current_epoch: snap.epoch,
            diff,
        })
    }

    /// Reloads configuration from disk or optional pushed body, merges overlay (unless `reset_overlay`),
    /// compiles on a blocking thread, and commits atomically via `ArcSwap::store`.
    pub async fn reload_config(
        &self,
        actor: &ActorIdentity,
        if_match: Option<u64>,
        reset_overlay: bool,
        pushed_body: Option<(String, bool)>,
    ) -> Result<ReloadResponse, AdminError> {
        let start = Instant::now();
        let mut state = self.mutation_queue.lock().await;
        self.ensure_overlay_loaded_locked(&mut state).await;
        let current = self.current_snapshot();
        let prev_epoch = current.epoch;

        if let Err(err) = check_if_match(if_match, prev_epoch) {
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path: "/v1/config/reload".to_owned(),
                status: err.status_code().as_u16(),
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("Reload rejected: {err}"),
            })
            .await;
            return Err(err);
        }

        let admin_cfg_snapshot = self.admin_config();
        let candidate_config = match pushed_body {
            Some((body, is_json)) => {
                if !admin_cfg_snapshot.allow_api_config_push {
                    let err = AdminError::forbidden(
                        "NGN-E0403",
                        "pushing configuration bodies requires 'allow_api_config_push on;'",
                    );
                    self.record_audit_best_effort(AuditRecordInput {
                        actor: actor.clone(),
                        method: "POST".to_owned(),
                        path: "/v1/config/reload".to_owned(),
                        status: 403,
                        prev_epoch,
                        new_epoch: prev_epoch,
                        summary: "Reload rejected: allow_api_config_push disabled".to_owned(),
                    })
                    .await;
                    return Err(err);
                }
                let compile_opts = self.hooks.compile_options();
                let base_for_parse = Arc::clone(&state.base_config);
                let parsed = tokio::task::spawn_blocking(move || {
                    parse_candidate(&body, is_json, compile_opts.as_ref(), Some(&base_for_parse))
                })
                .await
                .map_err(|err| AdminError::internal(format!("reload worker failed: {err}")))?;
                match parsed {
                    Ok(out) => out.config,
                    Err(diags) => {
                        let err = AdminError::validation(
                            "NGN-E0103",
                            "pushed configuration validation failed",
                            diags,
                        );
                        self.record_audit_best_effort(AuditRecordInput {
                            actor: actor.clone(),
                            method: "POST".to_owned(),
                            path: "/v1/config/reload".to_owned(),
                            status: 422,
                            prev_epoch,
                            new_epoch: prev_epoch,
                            summary: "Reload failed validation (active snapshot untouched)"
                                .to_owned(),
                        })
                        .await;
                        return Err(err);
                    }
                }
            }
            None => match self.config_path.clone() {
                Some(path) => {
                    let hooks = Arc::clone(&self.hooks);
                    let loaded =
                        tokio::task::spawn_blocking(move || hooks.validate_disk_config(&path))
                            .await
                            .map_err(|err| {
                                AdminError::internal(format!("reload worker failed: {err}"))
                            })?;
                    match loaded {
                        Ok(out) => out.config,
                        Err(err) => {
                            self.record_audit_best_effort(AuditRecordInput {
                                actor: actor.clone(),
                                method: "POST".to_owned(),
                                path: "/v1/config/reload".to_owned(),
                                status: err.status_code().as_u16(),
                                prev_epoch,
                                new_epoch: prev_epoch,
                                summary:
                                    "Disk reload failed validation (active snapshot untouched)"
                                        .to_owned(),
                            })
                            .await;
                            return Err(err);
                        }
                    }
                }
                None => (*state.base_config).clone(),
            },
        };

        let diff = ConfigDiff::classify(&state.base_config, &candidate_config);
        if diff.tier == ReloadTier::Tier2Upgrade {
            let reason = diff.tier2_reasons.join("; ");
            let err = AdminError::validation(
                "NGN-E0401",
                format!("Tier-2 upgrade required ({reason}); soft reload aborted"),
                Vec::new(),
            );
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path: "/v1/config/reload".to_owned(),
                status: 422,
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("Reload aborted: Tier-2 upgrade required ({reason})"),
            })
            .await;
            return Err(err);
        }

        let new_overlay = if reset_overlay {
            RuntimeOverlay::default()
        } else {
            state.overlay.clone()
        };
        let new_ban_created = if reset_overlay {
            BTreeMap::new()
        } else {
            state.ban_created_at.clone()
        };
        let new_epoch = self
            .commit_locked(
                &mut state,
                &current,
                Arc::new(candidate_config),
                new_overlay,
                new_ban_created,
            )
            .await?;
        if reset_overlay {
            state.overlay_revision = state.overlay_revision.saturating_add(1);
        }

        let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
        self.audit
            .record(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path: "/v1/config/reload".to_owned(),
                status: 200,
                prev_epoch,
                new_epoch,
                summary: format!(
                    "Reloaded configuration (reset_overlay={reset_overlay}, tier=tier1_soft)"
                ),
            })
            .await?;

        Ok(ReloadResponse {
            epoch: new_epoch,
            tier: ReloadTier::Tier1Soft,
            duration_ms,
        })
    }

    async fn reload_from_disk_with_actor(
        &self,
        actor: &ActorIdentity,
        reset_overlay: bool,
    ) -> Result<(ReloadResponse, ConfigDiff), AdminError> {
        let start = Instant::now();
        let mut state = self.mutation_queue.lock().await;
        self.ensure_overlay_loaded_locked(&mut state).await;
        let current = self.current_snapshot();
        let prev_epoch = current.epoch;

        let candidate_config = match self.config_path.clone() {
            Some(path) => {
                let hooks = Arc::clone(&self.hooks);
                let loaded = tokio::task::spawn_blocking(move || hooks.validate_disk_config(&path))
                    .await
                    .map_err(|err| AdminError::internal(format!("reload worker failed: {err}")))?;
                match loaded {
                    Ok(out) => out.config,
                    Err(err) => {
                        self.record_audit_best_effort(AuditRecordInput {
                            actor: actor.clone(),
                            method: "SIGNAL".to_owned(),
                            path: "/signal/reload".to_owned(),
                            status: err.status_code().as_u16(),
                            prev_epoch,
                            new_epoch: prev_epoch,
                            summary:
                                "Signal disk reload failed validation (active snapshot untouched)"
                                    .to_owned(),
                        })
                        .await;
                        return Err(err);
                    }
                }
            }
            None => (*state.base_config).clone(),
        };

        let diff = ConfigDiff::classify(&state.base_config, &candidate_config);
        if diff.tier == ReloadTier::Tier2Upgrade {
            let reason = diff.tier2_reasons.join("; ");
            let err = AdminError::validation(
                "NGN-E0401",
                format!("Tier-2 upgrade required ({reason}); soft reload aborted"),
                Vec::new(),
            );
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "SIGNAL".to_owned(),
                path: "/signal/reload".to_owned(),
                status: 422,
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("Signal reload aborted: Tier-2 upgrade required ({reason})"),
            })
            .await;
            return Err(err);
        }

        let new_overlay = if reset_overlay {
            RuntimeOverlay::default()
        } else {
            state.overlay.clone()
        };
        let new_ban_created = if reset_overlay {
            BTreeMap::new()
        } else {
            state.ban_created_at.clone()
        };
        let new_epoch = self
            .commit_locked(
                &mut state,
                &current,
                Arc::new(candidate_config),
                new_overlay,
                new_ban_created,
            )
            .await?;
        if reset_overlay {
            state.overlay_revision = state.overlay_revision.saturating_add(1);
        }

        let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
        self.record_audit_best_effort(AuditRecordInput {
            actor: actor.clone(),
            method: "SIGNAL".to_owned(),
            path: "/signal/reload".to_owned(),
            status: 200,
            prev_epoch,
            new_epoch,
            summary: "Reloaded disk configuration via POSIX SIGHUP (overlay preserved)".to_owned(),
        })
        .await;

        Ok((
            ReloadResponse {
                epoch: new_epoch,
                tier: ReloadTier::Tier1Soft,
                duration_ms,
            },
            diff,
        ))
    }

    /// Recompiles a prior compact IR entry from the rollback ring buffer and swaps atomically.
    pub async fn rollback_config(
        &self,
        actor: &ActorIdentity,
        if_match: Option<u64>,
        target_epoch: Option<u64>,
    ) -> Result<ReloadResponse, AdminError> {
        let start = Instant::now();
        let mut state = self.mutation_queue.lock().await;
        self.ensure_overlay_loaded_locked(&mut state).await;
        let current = self.current_snapshot();
        let prev_epoch = current.epoch;

        if let Err(err) = check_if_match(if_match, prev_epoch) {
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path: "/v1/config/rollback".to_owned(),
                status: err.status_code().as_u16(),
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("Rollback rejected: {err}"),
            })
            .await;
            return Err(err);
        }

        let found = match target_epoch {
            Some(target) => state
                .rollback_history
                .iter()
                .rev()
                .find(|entry| entry.epoch == target)
                .cloned(),
            None => state.rollback_history.back().cloned(),
        };

        let Some(entry) = found else {
            let msg = match target_epoch {
                Some(t) => format!("rollback target epoch {t} not found in history buffer"),
                None => "no previous epoch available in rollback history buffer".to_owned(),
            };
            let err = AdminError::not_found(msg.clone());
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path: "/v1/config/rollback".to_owned(),
                status: 404,
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("Rollback failed: {msg}"),
            })
            .await;
            return Err(err);
        };

        let rolled_from = entry.epoch;
        let new_epoch = self
            .commit_locked(
                &mut state,
                &current,
                entry.base_config,
                entry.overlay,
                entry.ban_created_at,
            )
            .await?;

        let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
        self.audit
            .record(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path: "/v1/config/rollback".to_owned(),
                status: 200,
                prev_epoch,
                new_epoch,
                summary: format!("Rolled back configuration to snapshot epoch {rolled_from}"),
            })
            .await?;

        Ok(ReloadResponse {
            epoch: new_epoch,
            tier: ReloadTier::Tier1Soft,
            duration_ms,
        })
    }

    /// Lists all upstream clusters and effective server states (`GET /v1/upstreams`).
    pub async fn list_upstreams(&self) -> (u64, Vec<UpstreamSummary>) {
        let mut state = self.mutation_queue.lock().await;
        self.ensure_overlay_loaded_locked(&mut state).await;
        let snap = self.current_snapshot();
        let summaries = snap
            .config
            .http
            .upstreams
            .iter()
            .map(|(name, up)| {
                if let Some(&id) = snap.upstream_ids_by_name.get(name)
                    && let Some(pool) = snap.upstream(id)
                {
                    let view = pool.summary_view();
                    return UpstreamSummary {
                        name: view.name,
                        algorithm: view.algorithm,
                        servers: view
                            .servers
                            .into_iter()
                            .map(|s| UpstreamServerState {
                                addr: s.addr,
                                weight: s.weight,
                                state: s.state,
                                health: s.health,
                                active_connections: s.active_connections,
                                backup: s.backup,
                                last_check_latency_ms: s.last_check_latency_ms,
                                last_error: s.last_error,
                            })
                            .collect(),
                    };
                }
                build_upstream_summary(name, up, &state.overlay, self.hooks.as_ref())
            })
            .collect();
        (snap.epoch, summaries)
    }

    /// Returns detailed status of a single upstream cluster (`GET /v1/upstreams/{name}`).
    pub async fn get_upstream(&self, name: &str) -> Result<UpstreamDetail, AdminError> {
        let mut state = self.mutation_queue.lock().await;
        self.ensure_overlay_loaded_locked(&mut state).await;
        let snap = self.current_snapshot();
        if let Some(&id) = snap.upstream_ids_by_name.get(name)
            && let Some(pool) = snap.upstream(id)
        {
            let detail = pool.detail_view();
            return Ok(UpstreamDetail {
                name: detail.name,
                algorithm: detail.algorithm,
                servers: detail
                    .servers
                    .into_iter()
                    .map(|s| UpstreamServerState {
                        addr: s.addr,
                        weight: s.weight,
                        state: s.state,
                        health: s.health,
                        active_connections: s.active_connections,
                        backup: s.backup,
                        last_check_latency_ms: s.last_check_latency_ms,
                        last_error: s.last_error,
                    })
                    .collect(),
                dns_ttl_remaining_secs: detail
                    .dns_ttl_remaining_secs
                    .or_else(|| self.hooks.upstream_dns_ttl_secs(name)),
                active_health_check_enabled: detail.active_health_check_enabled,
            });
        }
        let up = snap
            .config
            .http
            .upstreams
            .get(name)
            .ok_or_else(|| AdminError::not_found(format!("upstream '{name}' not found")))?;
        let summary = build_upstream_summary(name, up, &state.overlay, self.hooks.as_ref());
        Ok(UpstreamDetail {
            name: summary.name,
            algorithm: summary.algorithm,
            servers: summary.servers,
            dns_ttl_remaining_secs: self.hooks.upstream_dns_ttl_secs(name),
            active_health_check_enabled: up.health_check.is_some(),
        })
    }

    /// Dynamically adds a server to an upstream's runtime overlay (`POST /v1/upstreams/{name}/servers`).
    pub async fn add_upstream_server(
        &self,
        actor: &ActorIdentity,
        name: &str,
        if_match: Option<u64>,
        req: AddUpstreamServerRequest,
    ) -> Result<MutationAck, AdminError> {
        let path = format!("/v1/upstreams/{name}/servers");
        let mut state = self.mutation_queue.lock().await;
        self.ensure_overlay_loaded_locked(&mut state).await;
        let current = self.current_snapshot();
        let prev_epoch = current.epoch;

        if let Err(err) = check_if_match(if_match, prev_epoch) {
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path,
                status: err.status_code().as_u16(),
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("Add upstream server rejected: {err}"),
            })
            .await;
            return Err(err);
        }

        // NGN-SEC-016: Strict peer address syntax check (blocks CR/LF/NUL/;/#/braces/quotes/spaces).
        if req.weight == 0 {
            let err = AdminError::validation("NGN-E0103", "server weight must be >= 1", Vec::new());
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path,
                status: 422,
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("Rejected weight=0 server add on upstream '{name}'"),
            })
            .await;
            return Err(err);
        }

        if let Err(reason) = nginora_config::units::validate_upstream_peer_addr(&req.addr) {
            let err = AdminError::validation("NGN-E0103", reason.clone(), Vec::new());
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path,
                status: 422,
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("Rejected invalid peer addr on upstream '{name}': {reason}"),
            })
            .await;
            return Err(err);
        }

        // NGN-SEC-040 & NGN-AUDIT-053: Reject SSRF targets (incl. obfuscated IPv4, DNS resolution,
        // metadata, Admin UDS/TCP, `upgrade_sock`).
        let admin_cfg = self.admin_config();
        if let Err(reason) =
            validate_dynamic_upstream_target_async(&req.addr, &admin_cfg, &state.base_config).await
        {
            let err = AdminError::validation("NGN-E0103", reason.clone(), Vec::new());
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path,
                status: 422,
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!(
                    "Blocked SSRF/control-plane target on upstream '{name}': {reason}"
                ),
            })
            .await;
            return Err(err);
        }

        let Some(base_up) = state.base_config.http.upstreams.get(name) else {
            let err = AdminError::not_found(format!("upstream '{name}' not found"));
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path,
                status: 404,
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("Upstream '{name}' not found"),
            })
            .await;
            return Err(err);
        };

        let trimmed_addr = req.addr.trim();
        let exists_in_base = base_up.servers.iter().any(|s| s.addr == trimmed_addr);
        let exists_in_dynamic = state
            .overlay
            .dynamic_servers
            .get(name)
            .is_some_and(|list| list.iter().any(|s| s.addr == trimmed_addr));
        if exists_in_base || exists_in_dynamic {
            let err = AdminError::validation(
                "NGN-E0103",
                format!("server '{trimmed_addr}' already exists in upstream '{name}'"),
                Vec::new(),
            );
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path,
                status: 422,
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("Duplicate server '{trimmed_addr}' in upstream '{name}'"),
            })
            .await;
            return Err(err);
        }

        let dynamic_total: usize = state.overlay.dynamic_servers.values().map(Vec::len).sum();
        if dynamic_total >= nginora_config::MAX_OVERLAY_DYNAMIC_SERVERS {
            let err = AdminError::validation(
                "NGN-E0103",
                format!(
                    "runtime overlay dynamic server limit ({}) reached",
                    nginora_config::MAX_OVERLAY_DYNAMIC_SERVERS
                ),
                Vec::new(),
            );
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path,
                status: 422,
                prev_epoch,
                new_epoch: prev_epoch,
                summary: "Rejected dynamic upstream server: overlay capacity reached".to_owned(),
            })
            .await;
            return Err(err);
        }

        let mut new_overlay = state.overlay.clone();
        new_overlay
            .dynamic_servers
            .entry(name.to_owned())
            .or_default()
            .push(DynamicUpstreamServer {
                addr: trimmed_addr.to_owned(),
                weight: req.weight,
                backup: req.backup,
            });

        let base = Arc::clone(&state.base_config);
        let ban_created = state.ban_created_at.clone();
        let new_epoch = self
            .commit_locked(&mut state, &current, base, new_overlay, ban_created)
            .await?;
        state.overlay_revision = state.overlay_revision.saturating_add(1);

        let msg = format!(
            "Added server {trimmed_addr} (weight={}, backup={}) to upstream '{name}'",
            req.weight, req.backup
        );
        self.audit
            .record(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path,
                status: 201,
                prev_epoch,
                new_epoch,
                summary: msg.clone(),
            })
            .await?;

        Ok(MutationAck {
            epoch: new_epoch,
            message: msg,
        })
    }

    /// Updates weight or operational state (`active`/`drain`/`down`) of an upstream server.
    pub async fn patch_upstream_server(
        &self,
        actor: &ActorIdentity,
        name: &str,
        addr: &str,
        if_match: Option<u64>,
        req: PatchUpstreamServerRequest,
    ) -> Result<MutationAck, AdminError> {
        let path = format!("/v1/upstreams/{name}/servers");
        let mut state = self.mutation_queue.lock().await;
        self.ensure_overlay_loaded_locked(&mut state).await;
        let current = self.current_snapshot();
        let prev_epoch = current.epoch;

        if let Err(err) = check_if_match(if_match, prev_epoch) {
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "PATCH".to_owned(),
                path,
                status: err.status_code().as_u16(),
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("Patch upstream server rejected: {err}"),
            })
            .await;
            return Err(err);
        }

        if matches!(req.weight, Some(0)) {
            let err = AdminError::validation("NGN-E0103", "weight must be >= 1", Vec::new());
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "PATCH".to_owned(),
                path,
                status: 422,
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("Invalid weight=0 for server '{addr}' in upstream '{name}'"),
            })
            .await;
            return Err(err);
        }

        let Some(base_up) = state.base_config.http.upstreams.get(name) else {
            let err = AdminError::not_found(format!("upstream '{name}' not found"));
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "PATCH".to_owned(),
                path,
                status: 404,
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("Upstream '{name}' not found"),
            })
            .await;
            return Err(err);
        };

        let server_exists = base_up.servers.iter().any(|s| s.addr == addr)
            || state
                .overlay
                .dynamic_servers
                .get(name)
                .is_some_and(|list| list.iter().any(|s| s.addr == addr));
        if !server_exists {
            let err =
                AdminError::not_found(format!("server '{addr}' not found in upstream '{name}'"));
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "PATCH".to_owned(),
                path,
                status: 404,
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("Server '{addr}' not found in upstream '{name}'"),
            })
            .await;
            return Err(err);
        }

        let mut new_overlay = state.overlay.clone();
        let entry = new_overlay
            .server_overrides
            .entry(name.to_owned())
            .or_default()
            .entry(addr.to_owned())
            .or_insert_with(UpstreamServerOverride::default);
        if let Some(w) = req.weight {
            entry.weight = Some(w);
        }
        if let Some(st) = req.state {
            entry.state = st;
        }
        let final_state = entry.state;
        let final_weight = entry.weight;

        let base = Arc::clone(&state.base_config);
        let ban_created = state.ban_created_at.clone();
        let new_epoch = self
            .commit_locked(&mut state, &current, base, new_overlay, ban_created)
            .await?;
        state.overlay_revision = state.overlay_revision.saturating_add(1);

        let msg = format!(
            "Updated server {addr} in upstream '{name}' (weight={final_weight:?}, state={final_state:?})"
        );
        self.audit
            .record(AuditRecordInput {
                actor: actor.clone(),
                method: "PATCH".to_owned(),
                path,
                status: 200,
                prev_epoch,
                new_epoch,
                summary: msg.clone(),
            })
            .await?;

        Ok(MutationAck {
            epoch: new_epoch,
            message: msg,
        })
    }

    /// Removes a dynamically added server from an upstream's runtime overlay.
    pub async fn delete_upstream_server(
        &self,
        actor: &ActorIdentity,
        name: &str,
        addr: &str,
        if_match: Option<u64>,
    ) -> Result<MutationAck, AdminError> {
        let path = format!("/v1/upstreams/{name}/servers");
        let mut state = self.mutation_queue.lock().await;
        self.ensure_overlay_loaded_locked(&mut state).await;
        let current = self.current_snapshot();
        let prev_epoch = current.epoch;

        if let Err(err) = check_if_match(if_match, prev_epoch) {
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "DELETE".to_owned(),
                path,
                status: err.status_code().as_u16(),
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("Delete upstream server rejected: {err}"),
            })
            .await;
            return Err(err);
        }

        if !state.base_config.http.upstreams.contains_key(name) {
            let err = AdminError::not_found(format!("upstream '{name}' not found"));
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "DELETE".to_owned(),
                path,
                status: 404,
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("Upstream '{name}' not found"),
            })
            .await;
            return Err(err);
        }

        let mut new_overlay = state.overlay.clone();
        let removed = new_overlay
            .dynamic_servers
            .get_mut(name)
            .map(|list| {
                let before = list.len();
                list.retain(|s| s.addr != addr);
                list.len() < before
            })
            .unwrap_or(false);

        if !removed {
            let err = AdminError::not_found(format!(
                "dynamic server '{addr}' not found in upstream '{name}' (use PATCH state=down for static config servers)"
            ));
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "DELETE".to_owned(),
                path,
                status: 404,
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("Dynamic server '{addr}' not found in upstream '{name}'"),
            })
            .await;
            return Err(err);
        }

        if let Some(overrides) = new_overlay.server_overrides.get_mut(name) {
            overrides.remove(addr);
        }

        let base = Arc::clone(&state.base_config);
        let ban_created = state.ban_created_at.clone();
        let new_epoch = self
            .commit_locked(&mut state, &current, base, new_overlay, ban_created)
            .await?;
        state.overlay_revision = state.overlay_revision.saturating_add(1);

        let msg = format!("Removed dynamic server {addr} from upstream '{name}'");
        self.audit
            .record(AuditRecordInput {
                actor: actor.clone(),
                method: "DELETE".to_owned(),
                path,
                status: 200,
                prev_epoch,
                new_epoch,
                summary: msg.clone(),
            })
            .await?;

        Ok(MutationAck {
            epoch: new_epoch,
            message: msg,
        })
    }

    /// Returns `GET /v1/waf/status`.
    pub async fn waf_status(&self) -> WafStatusResponse {
        let mut state = self.mutation_queue.lock().await;
        self.ensure_overlay_loaded_locked(&mut state).await;
        let snap = self.current_snapshot();
        let now = now_unix_secs();

        let active_bans = state
            .overlay
            .ip_bans
            .values()
            .filter(|b| !is_ban_expired(b, now))
            .count();
        let (default_mode, ruleset) = match &snap.config.http.waf {
            Some(waf) => (
                waf.mode,
                match &waf.ruleset {
                    WafRuleset::CrsCore => "crs_core".to_owned(),
                    WafRuleset::CrsStrict => "crs_strict".to_owned(),
                    WafRuleset::Custom(s) => s.clone(),
                },
            ),
            None => (WafMode::Off, "crs_core".to_owned()),
        };
        let (hook_blocked, hook_challenged) = self.hooks.waf_counters();
        let report = snap.waf.status_report(now);

        WafStatusResponse {
            default_mode,
            ruleset,
            active_bans,
            blocked_total: hook_blocked.max(report.blocked_total),
            challenged_total: hook_challenged.max(report.challenged_total),
        }
    }

    /// Lists active unexpired dynamic IP/CIDR bans (`GET /v1/waf/bans`).
    pub async fn list_waf_bans(&self) -> (u64, Vec<WafBanEntry>) {
        let mut state = self.mutation_queue.lock().await;
        self.ensure_overlay_loaded_locked(&mut state).await;
        let snap = self.current_snapshot();
        let now = now_unix_secs();

        let bans = state
            .overlay
            .ip_bans
            .iter()
            .filter(|(_, entry)| !is_ban_expired(entry, now))
            .map(|(cidr, entry)| WafBanEntry {
                cidr: cidr.clone(),
                reason: entry.reason.clone(),
                created_at: state
                    .ban_created_at
                    .get(cidr)
                    .cloned()
                    .unwrap_or_else(now_rfc3339),
                ttl_remaining_secs: entry.expires_at_unix.map(|exp| exp.saturating_sub(now)),
            })
            .collect();

        (snap.epoch, bans)
    }

    /// Immediately bans an IP or CIDR across all workers (`POST /v1/waf/bans`).
    pub async fn create_waf_ban(
        &self,
        actor: &ActorIdentity,
        if_match: Option<u64>,
        req: CreateWafBanRequest,
    ) -> Result<MutationAck, AdminError> {
        let mut state = self.mutation_queue.lock().await;
        self.ensure_overlay_loaded_locked(&mut state).await;
        let current = self.current_snapshot();
        let prev_epoch = current.epoch;

        if let Err(err) = check_if_match(if_match, prev_epoch) {
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path: "/v1/waf/bans".to_owned(),
                status: err.status_code().as_u16(),
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("Create WAF ban rejected: {err}"),
            })
            .await;
            return Err(err);
        }

        if matches!(req.ttl_seconds, Some(0)) {
            let err = AdminError::validation(
                "NGN-E0103",
                "ttl_seconds must be >= 1 when set",
                Vec::new(),
            );
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path: "/v1/waf/bans".to_owned(),
                status: 422,
                prev_epoch,
                new_epoch: prev_epoch,
                summary: "Rejected WAF ban with ttl_seconds=0".to_owned(),
            })
            .await;
            return Err(err);
        }

        if req.reason.len() > 256 || req.reason.bytes().any(|byte| byte.is_ascii_control()) {
            let err = AdminError::validation(
                "NGN-E0103",
                "reason must be at most 256 bytes and contain no control characters",
                Vec::new(),
            );
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path: "/v1/waf/bans".to_owned(),
                status: 422,
                prev_epoch,
                new_epoch: prev_epoch,
                summary: "Rejected WAF ban with invalid reason".to_owned(),
            })
            .await;
            return Err(err);
        }

        let net = match parse_ip_or_cidr(&req.cidr) {
            Ok(net) => net,
            Err(msg) => {
                let err = AdminError::validation("NGN-E0103", msg.clone(), Vec::new());
                self.record_audit_best_effort(AuditRecordInput {
                    actor: actor.clone(),
                    method: "POST".to_owned(),
                    path: "/v1/waf/bans".to_owned(),
                    status: 422,
                    prev_epoch,
                    new_epoch: prev_epoch,
                    summary: format!("Rejected invalid WAF ban CIDR: {msg}"),
                })
                .await;
                return Err(err);
            }
        };
        let canonical_cidr = net.to_string();
        if !state.overlay.ip_bans.contains_key(&canonical_cidr)
            && state.overlay.ip_bans.len() >= nginora_config::MAX_OVERLAY_IP_BANS
        {
            let err = AdminError::validation(
                "NGN-E0103",
                format!(
                    "runtime overlay WAF ban limit ({}) reached",
                    nginora_config::MAX_OVERLAY_IP_BANS
                ),
                Vec::new(),
            );
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path: "/v1/waf/bans".to_owned(),
                status: 422,
                prev_epoch,
                new_epoch: prev_epoch,
                summary: "Rejected WAF ban: overlay capacity reached".to_owned(),
            })
            .await;
            return Err(err);
        }
        let now = now_unix_secs();
        let expires_at_unix = req.ttl_seconds.map(|ttl| now.saturating_add(ttl));

        let mut new_overlay = state.overlay.clone();
        new_overlay.ip_bans.insert(
            canonical_cidr.clone(),
            IpBanEntry {
                cidr: net,
                expires_at_unix,
                reason: req.reason.clone(),
                created_by: actor.created_by_label(),
            },
        );
        let mut new_created = state.ban_created_at.clone();
        new_created.insert(canonical_cidr.clone(), now_rfc3339());
        let base = Arc::clone(&state.base_config);
        let new_epoch = self
            .commit_locked(&mut state, &current, base, new_overlay, new_created)
            .await?;
        state.revoked_bans.remove(&canonical_cidr);
        state.overlay_revision = state.overlay_revision.saturating_add(1);

        let ttl_label = match req.ttl_seconds {
            Some(s) => format!("{s}s"),
            None => "permanent".to_owned(),
        };
        let msg = format!(
            "Added IP ban {canonical_cidr} (ttl={ttl_label}, reason={})",
            req.reason
        );
        self.audit
            .record(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path: "/v1/waf/bans".to_owned(),
                status: 201,
                prev_epoch,
                new_epoch,
                summary: msg.clone(),
            })
            .await?;

        Ok(MutationAck {
            epoch: new_epoch,
            message: msg,
        })
    }

    /// Removes a dynamic IP/CIDR ban (`DELETE /v1/waf/bans`).
    pub async fn delete_waf_ban(
        &self,
        actor: &ActorIdentity,
        cidr_raw: &str,
        if_match: Option<u64>,
    ) -> Result<MutationAck, AdminError> {
        let mut state = self.mutation_queue.lock().await;
        self.ensure_overlay_loaded_locked(&mut state).await;
        let current = self.current_snapshot();
        let prev_epoch = current.epoch;

        if let Err(err) = check_if_match(if_match, prev_epoch) {
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "DELETE".to_owned(),
                path: "/v1/waf/bans".to_owned(),
                status: err.status_code().as_u16(),
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("Delete WAF ban rejected: {err}"),
            })
            .await;
            return Err(err);
        }

        let canonical_cidr = parse_ip_or_cidr(cidr_raw)
            .map(|net| net.to_string())
            .unwrap_or_else(|_| cidr_raw.to_owned());

        let mut new_overlay = state.overlay.clone();
        if new_overlay.ip_bans.remove(&canonical_cidr).is_none()
            && new_overlay.ip_bans.remove(cidr_raw).is_none()
        {
            let err = AdminError::not_found(format!("active ban '{cidr_raw}' not found"));
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "DELETE".to_owned(),
                path: "/v1/waf/bans".to_owned(),
                status: 404,
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("Ban '{cidr_raw}' not found"),
            })
            .await;
            return Err(err);
        }

        let mut new_created = state.ban_created_at.clone();
        new_created.remove(&canonical_cidr);
        new_created.remove(cidr_raw);
        let now = now_unix_secs();
        if !state.revoked_bans.contains_key(&canonical_cidr)
            && state.revoked_bans.len() >= MAX_BAN_TOMBSTONES
        {
            return Err(AdminError::validation(
                "NGN-E0103",
                "WAF ban revocation tombstone capacity reached",
                Vec::new(),
            ));
        }

        let base = Arc::clone(&state.base_config);
        let new_epoch = self
            .commit_locked(&mut state, &current, base, new_overlay, new_created)
            .await?;
        state.revoked_bans.insert(canonical_cidr.clone(), now);
        state.overlay_revision = state.overlay_revision.saturating_add(1);

        let msg = format!("Removed IP ban {canonical_cidr}");
        self.audit
            .record(AuditRecordInput {
                actor: actor.clone(),
                method: "DELETE".to_owned(),
                path: "/v1/waf/bans".to_owned(),
                status: 200,
                prev_epoch,
                new_epoch,
                summary: msg.clone(),
            })
            .await?;

        Ok(MutationAck {
            epoch: new_epoch,
            message: msg,
        })
    }

    /// Hot-reloads external custom WAF rule files without restarting (`POST /v1/waf/rules/reload`).
    pub async fn reload_waf_rules(
        &self,
        actor: &ActorIdentity,
        if_match: Option<u64>,
    ) -> Result<ReloadResponse, AdminError> {
        let start = Instant::now();
        let mut state = self.mutation_queue.lock().await;
        self.ensure_overlay_loaded_locked(&mut state).await;
        let current = self.current_snapshot();
        let prev_epoch = current.epoch;

        if let Err(err) = check_if_match(if_match, prev_epoch) {
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path: "/v1/waf/rules/reload".to_owned(),
                status: err.status_code().as_u16(),
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("WAF rule reload rejected: {err}"),
            })
            .await;
            return Err(err);
        }

        let hooks = Arc::clone(&self.hooks);
        let snap_for_hook = Arc::clone(&current);
        let reload_res =
            tokio::task::spawn_blocking(move || hooks.reload_waf_rules(&snap_for_hook))
                .await
                .map_err(|err| AdminError::internal(format!("WAF reload worker failed: {err}")))?;
        if let Err(err) = reload_res {
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path: "/v1/waf/rules/reload".to_owned(),
                status: err.status_code().as_u16(),
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("WAF rule reload failed: {err}"),
            })
            .await;
            return Err(err);
        }

        let base = Arc::clone(&state.base_config);
        let overlay = state.overlay.clone();
        let ban_created = state.ban_created_at.clone();
        let new_epoch = self
            .commit_locked(&mut state, &current, base, overlay, ban_created)
            .await?;

        let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
        self.audit
            .record(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path: "/v1/waf/rules/reload".to_owned(),
                status: 200,
                prev_epoch,
                new_epoch,
                summary: "Reloaded custom WAF rulesets".to_owned(),
            })
            .await?;

        Ok(ReloadResponse {
            epoch: new_epoch,
            tier: ReloadTier::Tier1Soft,
            duration_ms,
        })
    }

    /// Applies an emergency runtime WAF mode override (`PATCH /v1/waf/mode`).
    pub async fn patch_waf_mode(
        &self,
        actor: &ActorIdentity,
        if_match: Option<u64>,
        req: PatchWafModeRequest,
    ) -> Result<MutationAck, AdminError> {
        let mut state = self.mutation_queue.lock().await;
        self.ensure_overlay_loaded_locked(&mut state).await;
        let current = self.current_snapshot();
        let prev_epoch = current.epoch;

        if let Err(err) = check_if_match(if_match, prev_epoch) {
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "PATCH".to_owned(),
                path: "/v1/waf/mode".to_owned(),
                status: err.status_code().as_u16(),
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("Patch WAF mode rejected: {err}"),
            })
            .await;
            return Err(err);
        }

        if !is_valid_waf_mode_scope(&req.scope) {
            let err = AdminError::validation(
                "NGN-E0103",
                "scope must be a valid WAF scope of at most 256 bytes (e.g., 'http', 'server:example.com', or 'location:/api/')",
                Vec::new(),
            );
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "PATCH".to_owned(),
                path: "/v1/waf/mode".to_owned(),
                status: 422,
                prev_epoch,
                new_epoch: prev_epoch,
                summary: "Rejected WAF mode override with empty scope".to_owned(),
            })
            .await;
            return Err(err);
        }

        let mut new_overlay = state.overlay.clone();
        new_overlay
            .waf_mode_overrides
            .insert(req.scope.clone(), req.mode);

        let base = Arc::clone(&state.base_config);
        let ban_created = state.ban_created_at.clone();
        let new_epoch = self
            .commit_locked(&mut state, &current, base, new_overlay, ban_created)
            .await?;
        state.overlay_revision = state.overlay_revision.saturating_add(1);

        let msg = format!(
            "Updated WAF mode override for scope '{}' to {:?}",
            req.scope, req.mode
        );
        self.audit
            .record(AuditRecordInput {
                actor: actor.clone(),
                method: "PATCH".to_owned(),
                path: "/v1/waf/mode".to_owned(),
                status: 200,
                prev_epoch,
                new_epoch,
                summary: msg.clone(),
            })
            .await?;

        Ok(MutationAck {
            epoch: new_epoch,
            message: msg,
        })
    }

    /// Lists configured `limit_req_zone` rate-limit zones (`GET /v1/waf/ratelimits`).
    #[must_use]
    pub fn list_rate_limits(&self) -> WafRateLimitsResponse {
        let snap = self.current_snapshot();
        let limit_req_zones = snap
            .config
            .http
            .limit_req_zones
            .values()
            .map(|z| RateLimitZoneSummary {
                name: z.name.clone(),
                key: z.key.clone(),
                memory_bytes: z.memory_size.as_u64(),
                requests: z.rate.requests,
                period_ms: z.rate.period.millis,
            })
            .collect();
        WafRateLimitsResponse {
            epoch: snap.epoch,
            limit_req_zones,
        }
    }

    /// Lists loaded certificates in `CertStore` (`GET /v1/certs`).
    #[must_use]
    pub fn list_certs(&self) -> Vec<CertSummary> {
        self.hooks.list_certs()
    }

    /// Validates and hot-swaps an uploaded PEM certificate bundle (`POST /v1/certs/upload`).
    ///
    /// Private key bytes are NEVER recorded in audit logs or error messages.
    pub async fn upload_cert(
        &self,
        actor: &ActorIdentity,
        if_match: Option<u64>,
        req: CertUploadRequest,
    ) -> Result<MutationAck, AdminError> {
        let mut state = self.mutation_queue.lock().await;
        self.ensure_overlay_loaded_locked(&mut state).await;
        let current = self.current_snapshot();
        let prev_epoch = current.epoch;

        if let Err(err) = check_if_match(if_match, prev_epoch) {
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path: "/v1/certs/upload".to_owned(),
                status: err.status_code().as_u16(),
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("Cert upload rejected: {err}"),
            })
            .await;
            return Err(err);
        }

        let hooks = Arc::clone(&self.hooks);
        let summary = tokio::task::spawn_blocking(move || hooks.upload_cert(&req))
            .await
            .map_err(|err| AdminError::internal(format!("cert compiler worker failed: {err}")))?;

        let summary = match summary {
            Ok(s) => s,
            Err(err) => {
                self.record_audit_best_effort(AuditRecordInput {
                    actor: actor.clone(),
                    method: "POST".to_owned(),
                    path: "/v1/certs/upload".to_owned(),
                    status: err.status_code().as_u16(),
                    prev_epoch,
                    new_epoch: prev_epoch,
                    summary: format!("Cert upload failed validation: {err}"),
                })
                .await;
                return Err(err);
            }
        };

        let base = Arc::clone(&state.base_config);
        let overlay = state.overlay.clone();
        let ban_created = state.ban_created_at.clone();
        let new_epoch = self
            .commit_locked(&mut state, &current, base, overlay, ban_created)
            .await?;

        let msg = format!(
            "Uploaded and activated TLS certificate for [{}]",
            summary.domains.join(", ")
        );
        self.audit
            .record(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path: "/v1/certs/upload".to_owned(),
                status: 201,
                prev_epoch,
                new_epoch,
                summary: msg.clone(),
            })
            .await?;

        Ok(MutationAck {
            epoch: new_epoch,
            message: msg,
        })
    }

    /// Triggers immediate out-of-band ACME renewal for `domain` (`POST /v1/certs/{domain}/renew`).
    pub async fn renew_acme_cert(
        &self,
        actor: &ActorIdentity,
        domain: &str,
    ) -> Result<AcmeRenewResponse, AdminError> {
        let path = format!("/v1/certs/{domain}/renew");
        let snap = self.current_snapshot();
        let epoch = snap.epoch;

        match self.hooks.trigger_acme_renew(&snap, domain) {
            Ok(resp) => {
                self.audit
                    .record(AuditRecordInput {
                        actor: actor.clone(),
                        method: "POST".to_owned(),
                        path,
                        status: 202,
                        prev_epoch: epoch,
                        new_epoch: epoch,
                        summary: format!(
                            "Triggered ACME renewal for '{domain}' (status={})",
                            resp.status
                        ),
                    })
                    .await?;
                Ok(resp)
            }
            Err(err) => {
                self.record_audit_best_effort(AuditRecordInput {
                    actor: actor.clone(),
                    method: "POST".to_owned(),
                    path,
                    status: err.status_code().as_u16(),
                    prev_epoch: epoch,
                    new_epoch: epoch,
                    summary: format!("ACME renewal for '{domain}' failed: {err}"),
                })
                .await;
                Err(err)
            }
        }
    }

    /// Purges cached HTTP objects by exact key or prefix (`POST /v1/cache/purge`).
    pub async fn purge_cache(
        &self,
        actor: &ActorIdentity,
        req: CachePurgeRequest,
    ) -> Result<CachePurgeResponse, AdminError> {
        let snap = self.current_snapshot();
        let epoch = snap.epoch;

        match self.hooks.purge_cache(&snap, &req) {
            Ok(purged_entries) => {
                self.audit
                    .record(AuditRecordInput {
                        actor: actor.clone(),
                        method: "POST".to_owned(),
                        path: "/v1/cache/purge".to_owned(),
                        status: 200,
                        prev_epoch: epoch,
                        new_epoch: epoch,
                        summary: format!(
                            "Purged cache zone '{}' ({purged_entries} entries)",
                            req.zone
                        ),
                    })
                    .await?;
                Ok(CachePurgeResponse {
                    zone: req.zone,
                    purged_entries,
                })
            }
            Err(err) => {
                self.record_audit_best_effort(AuditRecordInput {
                    actor: actor.clone(),
                    method: "POST".to_owned(),
                    path: "/v1/cache/purge".to_owned(),
                    status: err.status_code().as_u16(),
                    prev_epoch: epoch,
                    new_epoch: epoch,
                    summary: format!("Cache purge on zone '{}' failed: {err}", req.zone),
                })
                .await;
                Err(err)
            }
        }
    }

    /// Dry-run route resolution debugger against the live `RuntimeSnapshot` (`POST /v1/routes/explain`).
    #[must_use]
    pub fn explain_route(&self, req: &RouteExplainRequest) -> RouteExplainResponse {
        let snap = self.current_snapshot();
        self.hooks.explain_route(&snap, req)
    }

    /// Lazily loads `overlay_state_file` off async Tokio workers via `spawn_blocking` (`NGN-SEC-075`).
    async fn ensure_overlay_loaded_locked(&self, state: &mut ControlPlaneState) {
        if state.overlay_loaded_from_disk {
            return;
        }
        state.overlay_loaded_from_disk = true;
        let admin_cfg = self.admin_config();
        let Some(path_str) = admin_cfg.overlay_state_file.clone() else {
            return;
        };
        let loaded = tokio::task::spawn_blocking(move || {
            let p = Path::new(&path_str);
            RuntimeOverlay::load_from_file(p)
        })
        .await;

        if let Ok(Ok(disk_overlay)) = loaded {
            if state.overlay.is_empty() {
                state.overlay = disk_overlay;
            } else {
                // Merge persisted entries beneath any explicit Tier-2 upgrade handoff overlay.
                let mut merged = disk_overlay;
                for (k, v) in &state.overlay.ip_bans {
                    merged.ip_bans.insert(k.clone(), v.clone());
                }
                for (k, v) in &state.overlay.server_overrides {
                    merged.server_overrides.insert(k.clone(), v.clone());
                }
                for (k, v) in &state.overlay.dynamic_servers {
                    merged.dynamic_servers.insert(k.clone(), v.clone());
                }
                for (k, v) in &state.overlay.waf_mode_overrides {
                    merged.waf_mode_overrides.insert(k.clone(), *v);
                }
                state.overlay = merged;
            }
        }
    }

    /// Compiles and commits a new snapshot while holding `mutation_queue`.
    async fn commit_locked(
        &self,
        state: &mut ControlPlaneState,
        current: &Arc<RuntimeSnapshot>,
        new_base: Arc<NginoraConfig>,
        mut new_overlay: RuntimeOverlay,
        mut new_ban_created: BTreeMap<String, String>,
    ) -> Result<u64, AdminError> {
        let now = now_unix_secs();
        new_overlay.ip_bans.retain(|cidr, entry| {
            let keep = !is_ban_expired(entry, now);
            if !keep {
                new_ban_created.remove(cidr);
            }
            keep
        });
        new_overlay
            .validate_limits()
            .map_err(|msg| AdminError::validation("NGN-E0103", msg, Vec::new()))?;

        let next_epoch = current.epoch.saturating_add(1);
        let effective = merge_overlay(&new_base, &new_overlay);

        let hooks = Arc::clone(&self.hooks);
        let overlay_for_compile = new_overlay.clone();
        let prev_for_compile = Arc::clone(current);

        let compiled = tokio::task::spawn_blocking(move || {
            hooks.compile_snapshot(
                next_epoch,
                effective,
                &overlay_for_compile,
                &prev_for_compile,
            )
        })
        .await
        .map_err(|err| AdminError::internal(format!("snapshot compiler task panicked: {err}")))??;

        let admin_cfg = self.admin_config();
        if let Some(path_str) = admin_cfg.overlay_state_file.clone() {
            let overlay_to_persist = new_overlay.clone();
            tokio::task::spawn_blocking(move || {
                persist_overlay_atomic(Path::new(&path_str), &overlay_to_persist)
            })
            .await
            .map_err(|err| AdminError::internal(format!("overlay writer task failed: {err}")))?
            .map_err(|err| {
                AdminError::internal(format!("failed to persist overlay state: {err}"))
            })?;
        }

        // Push compact IR of previous epoch into bounded rollback ring buffer.
        let cap = admin_cfg.rollback_history_size.max(1);
        if state.rollback_history.len() >= cap {
            state.rollback_history.pop_front();
        }
        state.rollback_history.push_back(RollbackEntry {
            epoch: current.epoch,
            base_config: Arc::clone(&state.base_config),
            overlay: state.overlay.clone(),
            ban_created_at: state.ban_created_at.clone(),
        });

        // NGN-AUDIT-009: Hot-swap Control Plane admin_config and bearer/mTLS verification policy
        // whenever reloaded base_config carries an updated `admin_api` block.
        if let Some(new_admin) = new_base.admin_api.as_ref()
            && *new_admin != *admin_cfg
        {
            self.admin_config.store(Arc::new(new_admin.clone()));
            let prev_auth = self.auth.load();
            let mut updated_auth = AuthConfig::from_admin_config(new_admin);
            updated_auth.uds_default_role = prev_auth.uds_default_role;
            updated_auth.uds_uid_roles = prev_auth.uds_uid_roles.clone();
            updated_auth.allow_unauthenticated_loopback = prev_auth.allow_unauthenticated_loopback;
            updated_auth.mtls_default_role = prev_auth.mtls_default_role;
            updated_auth.mtls_subject_roles = prev_auth.mtls_subject_roles.clone();
            self.auth.store(Arc::new(updated_auth));
        }

        // Atomic lock-free Data Plane publication!
        self.snapshot.store(Arc::new(compiled));
        state.base_config = new_base;
        state.overlay = new_overlay;
        state.ban_created_at = new_ban_created;

        Ok(next_epoch)
    }

    async fn record_audit_best_effort(&self, input: AuditRecordInput) {
        let _ = self.audit.record(input).await;
    }
}

// ============================================================================
// Pure Helper Functions
// ============================================================================

/// Deterministically merges `overlay` over `base` using [`RuntimeOverlay::apply`]
/// (4-tier WAF specificity ordering + `mode_explicit` preservation, `NGN-SEC-023` & `NGN-SEC-059`).
#[must_use]
pub fn merge_overlay(base: &NginoraConfig, overlay: &RuntimeOverlay) -> NginoraConfig {
    overlay.apply(base, now_unix_secs())
}

fn collect_upstream_summaries(
    snap: &RuntimeSnapshot,
    overlay: &RuntimeOverlay,
    hooks: &dyn RuntimeHooks,
) -> Vec<UpstreamSummary> {
    snap.config
        .http
        .upstreams
        .iter()
        .map(|(name, up)| {
            if let Some(&id) = snap.upstream_ids_by_name.get(name)
                && let Some(pool) = snap.upstream(id)
            {
                let view = pool.summary_view();
                return UpstreamSummary {
                    name: view.name,
                    algorithm: view.algorithm,
                    servers: view
                        .servers
                        .into_iter()
                        .map(|s| UpstreamServerState {
                            addr: s.addr,
                            weight: s.weight,
                            state: s.state,
                            health: s.health,
                            active_connections: s.active_connections,
                            backup: s.backup,
                            last_check_latency_ms: s.last_check_latency_ms,
                            last_error: s.last_error,
                        })
                        .collect(),
                };
            }
            build_upstream_summary(name, up, overlay, hooks)
        })
        .collect()
}

fn merge_ip_ban_entries(existing: &IpBanEntry, incoming: &IpBanEntry) -> IpBanEntry {
    let keep_incoming = match (existing.expires_at_unix, incoming.expires_at_unix) {
        (None, _) => false,
        (Some(_), None) => true,
        (Some(a), Some(b)) => b > a,
    };
    if keep_incoming {
        incoming.clone()
    } else {
        existing.clone()
    }
}

fn prune_cluster_state_locked(
    state: &mut ControlPlaneState,
    acme_http01: &Http01ChallengeMap,
    now_unix: u64,
) {
    state.overlay.ip_bans.retain(|cidr, entry| {
        let keep = !is_ban_expired(entry, now_unix);
        if !keep {
            state.ban_created_at.remove(cidr);
        }
        keep
    });
    state
        .revoked_bans
        .retain(|_, revoked_at| now_unix.saturating_sub(*revoked_at) <= BAN_TOMBSTONE_TTL_SECS);
    state
        .revoked_acme_tokens
        .retain(|_, revoked_at| now_unix.saturating_sub(*revoked_at) <= ACME_TOMBSTONE_TTL_SECS);
    state.acme_tokens.retain(|token, entry| {
        let keep = entry.expires_at_unix.is_none_or(|exp| exp > now_unix);
        if !keep {
            acme_http01.remove(token);
        }
        keep
    });
}

fn parse_rfc3339_unix_secs(raw: &str) -> Option<u64> {
    OffsetDateTime::parse(raw.trim(), &Rfc3339)
        .ok()
        .and_then(|dt| u64::try_from(dt.unix_timestamp()).ok())
}

fn is_valid_waf_mode_scope(scope: &str) -> bool {
    let trimmed = scope.trim();
    if trimmed.is_empty() || trimmed.len() > 256 || trimmed.bytes().any(|b| b.is_ascii_control()) {
        return false;
    }
    trimmed == "http"
        || trimmed
            .strip_prefix("server:")
            .is_some_and(|s| !s.is_empty())
        || trimmed
            .strip_prefix("location:")
            .is_some_and(|s| !s.is_empty())
}

fn collect_acme_tokens_locked(
    state: &ControlPlaneState,
    acme_http01: &Http01ChallengeMap,
) -> Vec<ClusterAcmeHttp01Token> {
    let mut merged: BTreeMap<String, ClusterAcmeHttp01Token> = state.acme_tokens.clone();
    let live_map = acme_http01.as_arc_swap().load();
    for (token, auth) in live_map.iter() {
        merged
            .entry(token.clone())
            .or_insert_with(|| ClusterAcmeHttp01Token {
                token: token.clone(),
                key_authorization: auth.as_ref().to_owned(),
                expires_at_unix: None,
            });
    }
    merged.into_values().collect()
}

fn compute_cert_seconds_remaining(not_after: &str, days_remaining: i64, now_i64: i64) -> i64 {
    if let Ok(dt) = OffsetDateTime::parse(not_after, &Rfc3339) {
        return dt.unix_timestamp().saturating_sub(now_i64);
    }
    days_remaining.saturating_mul(86_400)
}

#[derive(Debug, Default)]
struct ParsedPromTelemetry {
    connections_active_sum: u64,
    connections_accepted: u64,
    status_2xx: u64,
    status_3xx: u64,
    status_4xx: u64,
    status_5xx: u64,
    status_other: u64,
    waf_blocked: u64,
    waf_challenged: u64,
    ratelimit_rejections: u64,
    cache_zones: BTreeMap<String, (u64, u64, u64)>,
}

fn parse_prometheus_telemetry_fallback(text: &str) -> ParsedPromTelemetry {
    let mut out = ParsedPromTelemetry::default();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((metric_part, val_part)) = trimmed.rsplit_once(' ') else {
            continue;
        };
        let Ok(val_f64) = val_part.trim().parse::<f64>() else {
            continue;
        };
        if !val_f64.is_finite() || val_f64 < 0.0 {
            continue;
        }
        let val = val_f64 as u64;
        let name = metric_part.split('{').next().unwrap_or(metric_part).trim();

        match name {
            "nginora_connections_active" => {
                out.connections_active_sum = out.connections_active_sum.saturating_add(val);
            }
            "nginora_connections_accepted_total" => {
                out.connections_accepted = out.connections_accepted.saturating_add(val);
            }
            "nginora_http_requests_total" => {
                let status_class = extract_prom_label(metric_part, "status_class");
                match status_class.as_deref() {
                    Some("2xx") => out.status_2xx = out.status_2xx.saturating_add(val),
                    Some("3xx") => out.status_3xx = out.status_3xx.saturating_add(val),
                    Some("4xx") => out.status_4xx = out.status_4xx.saturating_add(val),
                    Some("5xx") => out.status_5xx = out.status_5xx.saturating_add(val),
                    _ => out.status_other = out.status_other.saturating_add(val),
                }
            }
            "nginora_waf_events_total" => {
                match extract_prom_label(metric_part, "action").as_deref() {
                    Some("block") => out.waf_blocked = out.waf_blocked.saturating_add(val),
                    Some("challenge") => {
                        out.waf_challenged = out.waf_challenged.saturating_add(val)
                    }
                    _ => {}
                }
            }
            "nginora_ratelimit_rejections_total" => {
                out.ratelimit_rejections = out.ratelimit_rejections.saturating_add(val);
            }
            "nginora_cache_requests_total" => {
                if let Some(zone) = extract_prom_label(metric_part, "zone") {
                    let status = extract_prom_label(metric_part, "status").unwrap_or_default();
                    let entry = out.cache_zones.entry(zone).or_insert((0, 0, 0));
                    match status.as_str() {
                        "HIT" | "REVALIDATED" => entry.0 = entry.0.saturating_add(val),
                        "MISS" | "EXPIRED" => entry.1 = entry.1.saturating_add(val),
                        "BYPASS" | "STALE" | "UPDATING" => {
                            entry.2 = entry.2.saturating_add(val);
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    out
}

fn extract_prom_label(metric_part: &str, key: &str) -> Option<String> {
    let pattern = format!("{key}=\"");
    let idx = metric_part.find(&pattern)?;
    let rest = metric_part.get(idx + pattern.len()..)?;
    let end = rest.find('"')?;
    rest.get(..end).map(ToOwned::to_owned)
}

fn build_cache_zone_stats(cfg: &NginoraConfig, prom: &ParsedPromTelemetry) -> Vec<CacheZoneStats> {
    let mut out = Vec::with_capacity(cfg.http.cache_zones.len());
    for (name, zone_cfg) in &cfg.http.cache_zones {
        let (hits, misses, bypasses) = prom.cache_zones.get(name).copied().unwrap_or((0, 0, 0));
        let total = hits.saturating_add(misses).saturating_add(bypasses);
        let hit_rate = if total > 0 {
            (hits as f64) / (total as f64)
        } else {
            0.0
        };
        out.push(CacheZoneStats {
            name: name.clone(),
            memory_bytes: zone_cfg.memory_size.as_u64(),
            max_disk_bytes: zone_cfg.max_disk_size.map(|s| s.as_u64()),
            hits,
            misses,
            bypasses,
            total_requests: total,
            hit_rate,
        });
    }
    for (name, &(hits, misses, bypasses)) in &prom.cache_zones {
        if !cfg.http.cache_zones.contains_key(name) {
            let total = hits.saturating_add(misses).saturating_add(bypasses);
            let hit_rate = if total > 0 {
                (hits as f64) / (total as f64)
            } else {
                0.0
            };
            out.push(CacheZoneStats {
                name: name.clone(),
                memory_bytes: 0,
                max_disk_bytes: None,
                hits,
                misses,
                bypasses,
                total_requests: total,
                hit_rate,
            });
        }
    }
    out
}

fn build_upstream_summary(
    name: &str,
    up: &UpstreamConfig,
    overlay: &RuntimeOverlay,
    hooks: &dyn RuntimeHooks,
) -> UpstreamSummary {
    let overrides = overlay.server_overrides.get(name);
    let servers = up
        .servers
        .iter()
        .map(|srv| {
            let state = overrides
                .and_then(|map| map.get(&srv.addr))
                .map(|ov| ov.state)
                .unwrap_or(if srv.down {
                    ServerOverrideState::Down
                } else {
                    ServerOverrideState::Active
                });
            let rt = hooks.upstream_peer_runtime(name, &srv.addr);
            UpstreamServerState {
                addr: srv.addr.clone(),
                weight: srv.weight,
                state,
                health: rt.health,
                active_connections: rt.active_connections,
                backup: srv.backup,
                last_check_latency_ms: rt.last_check_latency_ms,
                last_error: rt.last_error,
            }
        })
        .collect();

    let algorithm = match &up.lb {
        LbAlgorithm::WeightedRoundRobin => "weighted_round_robin".to_owned(),
        LbAlgorithm::LeastConn => "least_conn".to_owned(),
        LbAlgorithm::IpHash => "ip_hash".to_owned(),
        LbAlgorithm::Hash {
            consistent: true, ..
        } => "hash_consistent".to_owned(),
        LbAlgorithm::Hash {
            consistent: false, ..
        } => "hash".to_owned(),
        LbAlgorithm::Random {
            two: true,
            least_conn: true,
        } => "random_two_least_conn".to_owned(),
        LbAlgorithm::Random { two: true, .. } => "random_two".to_owned(),
        LbAlgorithm::Random { .. } => "random".to_owned(),
    };

    UpstreamSummary {
        name: name.to_owned(),
        algorithm,
        servers,
    }
}

fn check_if_match(if_match: Option<u64>, current_epoch: u64) -> Result<(), AdminError> {
    if let Some(expected) = if_match
        && expected != current_epoch
    {
        return Err(AdminError::EpochConflict {
            expected,
            current: current_epoch,
        });
    }
    Ok(())
}

/// Parses and semantically validates a candidate JSON IR or `.conf` payload (`NGN-SEC-017`, `NGN-SEC-048`, `NGN-AUDIT-058`).
fn parse_candidate(
    body: &str,
    is_json: bool,
    hooks_opts: Option<&CompileOptions>,
    active_base: Option<&NginoraConfig>,
) -> Result<CompileOutput, Vec<DiagnosticItem>> {
    let output = if is_json {
        let mut cfg: NginoraConfig = serde_json::from_str(body).map_err(|err| {
            vec![DiagnosticItem {
                code: "NGN-E0103".to_owned(),
                severity: "error".to_owned(),
                message: format!("invalid JSON IR payload: {err}"),
                file: None,
                line: None,
                column: None,
                hint: Some("provide a valid NginoraConfig JSON document".to_owned()),
            }]
        })?;

        if let Some(base) = active_base {
            rehydrate_redacted_secrets_from_base(&mut cfg, base);
        }

        // NGN-SEC-017: Run full semantic & security validation (`NGN-E0140`, `NGN-E0145`, `NGN-E0150`,
        // cycles, regexes, peer addresses, empty tokens) on JSON IR payloads!
        let strict = hooks_opts.is_some_and(|o| o.strict);
        let diags = nginora_config::validate_ir(&cfg);
        let errors: Vec<DiagnosticItem> = diags
            .iter()
            .filter(|d| {
                d.severity == Severity::Error || (strict && d.severity == Severity::Warning)
            })
            .map(DiagnosticItem::from)
            .collect();
        if !errors.is_empty() {
            return Err(errors);
        }
        CompileOutput {
            config: cfg,
            diagnostics: diags,
        }
    } else {
        // NGN-SEC-048 & NGN-AUDIT-058: Inherit `-p`/`-g`/`--strict` from RuntimeHooks while ALWAYS
        // disabling filesystem `include` expansion on untrusted API-pushed `.conf` payloads.
        let mut opts = CompileOptions::for_api_push();
        if let Some(base_opts) = hooks_opts {
            opts.strict = base_opts.strict;
            opts.ignore_unknown_directives = base_opts.ignore_unknown_directives;
            opts.prefix_dir.clone_from(&base_opts.prefix_dir);
            opts.global_directives
                .clone_from(&base_opts.global_directives);
            opts.base_dir.clone_from(&base_opts.base_dir);
            opts.allow_includes = false;
        }
        nginora_config::compile_from_str_with_options(body, &opts)
            .map(|report| report.output)
            .map_err(|failure| {
                failure
                    .diagnostics
                    .iter()
                    .map(DiagnosticItem::from)
                    .collect::<Vec<_>>()
            })?
    };

    validate_candidate_ssrf_parity(&output.config)?;
    Ok(output)
}

fn rehydrate_opt_secret(cand: &mut Option<SecretString>, orig: Option<&SecretString>) {
    if let Some(c) = cand.as_mut()
        && c.expose() == "[REDACTED]"
        && let Some(prev) = orig
        && prev.expose() != "[REDACTED]"
    {
        *c = prev.clone();
    }
}

fn rehydrate_secret_vec(cand: &mut [SecretString], orig: &[SecretString]) {
    for (idx, item) in cand.iter_mut().enumerate() {
        if item.expose() == "[REDACTED]"
            && let Some(prev) = orig.get(idx)
            && prev.expose() != "[REDACTED]"
        {
            *item = prev.clone();
        }
    }
}

fn rehydrate_waf_secrets(cand: Option<&mut WafConfig>, orig: Option<&WafConfig>) {
    if let (Some(cw), Some(bw)) = (cand, orig)
        && let (Some(cj), Some(bj)) = (cw.js_challenge.as_mut(), bw.js_challenge.as_ref())
    {
        rehydrate_opt_secret(&mut cj.secret, bj.secret.as_ref());
        rehydrate_opt_secret(&mut cj.secret_file, bj.secret_file.as_ref());
    }
}

fn rehydrate_auth_secrets(
    c_jwt: Option<&mut AuthJwtConfig>,
    c_hmac: Option<&mut AuthHmacConfig>,
    c_ak: Option<&mut AuthApiKeyConfig>,
    b_jwt: Option<&AuthJwtConfig>,
    b_hmac: Option<&AuthHmacConfig>,
    b_ak: Option<&AuthApiKeyConfig>,
) {
    if let (Some(cj), Some(bj)) = (c_jwt, b_jwt) {
        rehydrate_opt_secret(&mut cj.secret, bj.secret.as_ref());
    }
    if let (Some(ch), Some(bh)) = (c_hmac, b_hmac) {
        rehydrate_opt_secret(&mut ch.secret, bh.secret.as_ref());
    }
    if let (Some(ca), Some(ba)) = (c_ak, b_ak) {
        rehydrate_secret_vec(&mut ca.clients, &ba.clients);
    }
}

/// Rehydrates `"[REDACTED]"` placeholders in a JSON-pushed candidate from matching live slots in
/// `base` so legitimate `serde_json::to_string(&NginoraConfig)` round-trips preserve existing
/// secrets while any newly added `"[REDACTED]"` secret remains rejected by `validate_ir`.
fn rehydrate_redacted_secrets_from_base(cand: &mut NginoraConfig, base: &NginoraConfig) {
    if let (Some(ca), Some(ba)) = (cand.admin_api.as_mut(), base.admin_api.as_ref()) {
        rehydrate_opt_secret(&mut ca.ssl_certificate_key, ba.ssl_certificate_key.as_ref());
        rehydrate_secret_vec(&mut ca.bearer_tokens, &ba.bearer_tokens);
    }
    if let (Some(cc), Some(bc)) = (cand.cluster.as_mut(), base.cluster.as_ref()) {
        rehydrate_opt_secret(&mut cc.secret, bc.secret.as_ref());
    }
    if let (Some(ca), Some(ba)) = (cand.acme.as_mut(), base.acme.as_ref()) {
        rehydrate_opt_secret(&mut ca.dns_token, ba.dns_token.as_ref());
        rehydrate_opt_secret(&mut ca.eab_hmac_key, ba.eab_hmac_key.as_ref());
    }
    if let (Some(cr), Some(br)) = (
        cand.http.rate_limit_backend.as_mut(),
        base.http.rate_limit_backend.as_ref(),
    ) && cr.url.expose() == "[REDACTED]"
        && br.url.expose() != "[REDACTED]"
    {
        cr.url = br.url.clone();
    }
    rehydrate_waf_secrets(cand.http.waf.as_mut(), base.http.waf.as_ref());
    rehydrate_auth_secrets(
        cand.http.auth_jwt.as_mut(),
        cand.http.auth_hmac.as_mut(),
        cand.http.auth_apikey.as_mut(),
        base.http.auth_jwt.as_ref(),
        base.http.auth_hmac.as_ref(),
        base.http.auth_apikey.as_ref(),
    );

    for (idx, cs) in cand.http.servers.iter_mut().enumerate() {
        let matched_base = base
            .http
            .servers
            .iter()
            .find(|b| !cs.server_names.is_empty() && b.server_names == cs.server_names)
            .or_else(|| base.http.servers.get(idx));
        let Some(bs) = matched_base else {
            continue;
        };
        rehydrate_opt_secret(&mut cs.ssl.certificate_key, bs.ssl.certificate_key.as_ref());
        rehydrate_waf_secrets(cs.waf.as_mut(), bs.waf.as_ref());
        rehydrate_auth_secrets(
            cs.auth_jwt.as_mut(),
            cs.auth_hmac.as_mut(),
            cs.auth_apikey.as_mut(),
            bs.auth_jwt.as_ref(),
            bs.auth_hmac.as_ref(),
            bs.auth_apikey.as_ref(),
        );
        for cl in &mut cs.locations {
            if let Some(bl) = bs
                .locations
                .iter()
                .find(|b| b.modifier == cl.modifier && b.pattern == cl.pattern)
            {
                rehydrate_opt_secret(
                    &mut cl.proxy_ssl.certificate_key,
                    bl.proxy_ssl.certificate_key.as_ref(),
                );
                rehydrate_opt_secret(
                    &mut cl.grpc.ssl.certificate_key,
                    bl.grpc.ssl.certificate_key.as_ref(),
                );
                rehydrate_waf_secrets(cl.waf.as_mut(), bl.waf.as_ref());
                rehydrate_auth_secrets(
                    cl.auth_jwt.as_mut(),
                    cl.auth_hmac.as_mut(),
                    cl.auth_apikey.as_mut(),
                    bl.auth_jwt.as_ref(),
                    bl.auth_hmac.as_ref(),
                    bl.auth_apikey.as_ref(),
                );
            }
        }
    }

    if let (Some(cs_cfg), Some(bs_cfg)) = (cand.stream.as_mut(), base.stream.as_ref()) {
        for (idx, cs) in cs_cfg.servers.iter_mut().enumerate() {
            let matched_base = bs_cfg
                .servers
                .iter()
                .find(|b| !cs.listens.is_empty() && b.listens == cs.listens)
                .or_else(|| bs_cfg.servers.get(idx));
            if let Some(bs) = matched_base {
                rehydrate_opt_secret(&mut cs.ssl.certificate_key, bs.ssl.certificate_key.as_ref());
            }
        }
    }
}

fn validate_candidate_ssrf_parity(cfg: &NginoraConfig) -> Result<(), Vec<DiagnosticItem>> {
    let mut errors = Vec::new();
    let has_acme_server = cfg.http.servers.iter().any(|s| s.acme_enabled);
    if let Some(acme) = &cfg.acme
        && (has_acme_server || !acme.directory.trim().is_empty())
    {
        if let Err(err) = validate_acme_directory_url(&acme.directory) {
            errors.push(DiagnosticItem {
                code: "NGN-E0103".to_owned(),
                severity: "error".to_owned(),
                message: format!("invalid ACME directory URL: {err}"),
                file: None,
                line: None,
                column: None,
                hint: Some("Use a public https:// ACME directory URL.".to_owned()),
            });
        } else {
            let trimmed_dir = acme.directory.trim().to_ascii_lowercase();
            let after_https = trimmed_dir.strip_prefix("https://").unwrap_or("");
            let auth_end = after_https.find(['/', '?']).unwrap_or(after_https.len());
            let authority = after_https.get(..auth_end).unwrap_or("");
            let host = authority
                .strip_prefix('[')
                .and_then(|s| s.split_once(']').map(|(h, _)| h))
                .unwrap_or_else(|| authority.rsplit_once(':').map_or(authority, |(h, _)| h));
            let is_loopback_host =
                host == "localhost" || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
            if !trimmed_dir.starts_with("https://") || is_loopback_host {
                errors.push(DiagnosticItem {
                    code: "NGN-E0103".to_owned(),
                    severity: "error".to_owned(),
                    message: format!(
                        "API-pushed ACME directory URL '{}' must use https:// and non-loopback hosts",
                        acme.directory
                    ),
                    file: None,
                    line: None,
                    column: None,
                    hint: Some("Use a public https:// ACME directory URL.".to_owned()),
                });
            }
        }
    }

    if let Some(cluster) = &cfg.cluster {
        for node in &cluster.nodes {
            if let Err(err) = parse_peer_endpoint(node) {
                errors.push(DiagnosticItem {
                    code: "NGN-E0103".to_owned(),
                    severity: "error".to_owned(),
                    message: format!("invalid cluster node URL '{node}': {err}"),
                    file: None,
                    line: None,
                    column: None,
                    hint: Some(
                        "Use https:// for remote cluster peers (http:// only for loopback)."
                            .to_owned(),
                    ),
                });
            }
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Enforces `NGN-SEC-040` SSRF and Control Plane socket isolation on dynamic `add_upstream_server` targets.
fn validate_dynamic_upstream_target(
    raw_addr: &str,
    admin_cfg: &AdminApiConfig,
    base_cfg: &NginoraConfig,
) -> Result<(), String> {
    let trimmed = raw_addr.trim();

    if let Some(uds_raw) = trimmed.strip_prefix("unix:") {
        let sock_path = Path::new(uds_raw.trim());
        if sock_path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(format!(
                "unix upstream socket '{trimmed}' cannot contain '..' traversal segments"
            ));
        }

        let mut forbidden_uds: Vec<PathBuf> = vec![
            PathBuf::from(&base_cfg.main.upgrade_sock),
            PathBuf::from("/run/nginora/admin.sock"),
            PathBuf::from("/run/nginora/upgrade.sock"),
            PathBuf::from("/var/run/docker.sock"),
            PathBuf::from("/run/docker.sock"),
            PathBuf::from("/run/containerd/containerd.sock"),
        ];
        if let Some(admin_uds) = admin_cfg.listen.strip_prefix("unix:") {
            forbidden_uds.push(PathBuf::from(admin_uds.trim()));
        }
        if let Some(cfg_admin) = &base_cfg.admin_api
            && let Some(cfg_uds) = cfg_admin.listen.strip_prefix("unix:")
        {
            forbidden_uds.push(PathBuf::from(cfg_uds.trim()));
        }

        let candidate_canon = std::fs::canonicalize(sock_path).ok();
        for blocked in &forbidden_uds {
            if sock_path == blocked.as_path() {
                return Err(format!(
                    "upstream peer '{trimmed}' targets a protected control-plane or system socket"
                ));
            }
            if let Some(ref c_can) = candidate_canon
                && let Ok(b_can) = std::fs::canonicalize(blocked)
                && c_can == &b_can
            {
                return Err(format!(
                    "upstream peer '{trimmed}' resolves to a protected control-plane socket"
                ));
            }
        }
        if let Some(fname) = sock_path.file_name().and_then(|f| f.to_str())
            && matches!(
                fname,
                "admin.sock" | "upgrade.sock" | "docker.sock" | "containerd.sock"
            )
        {
            return Err(format!(
                "upstream peer '{trimmed}' targets reserved control socket '{fname}'"
            ));
        }
        return Ok(());
    }

    // Block Control Plane Admin TCP and Metrics TCP listener endpoints directly (including wildcard binds).
    if let Ok(sock_addr) = trimmed.parse::<SocketAddr>() {
        check_listener_collision(sock_addr, admin_cfg, base_cfg, trimmed)?;
        check_upstream_ip_ssrf(sock_addr.ip(), &base_cfg.http.upstream_deny_cidrs)?;
        return Ok(());
    }

    // Hostname:port target
    let (host_part, port_part) = if let Some(rest) = trimmed.strip_prefix('[') {
        match rest.split_once(']') {
            Some((h, after)) => {
                let port = after.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
                (h, port)
            }
            None => (trimmed, None),
        }
    } else {
        match trimmed.rsplit_once(':') {
            Some((h, p)) => (h, p.parse::<u16>().ok()),
            None => (trimmed, None),
        }
    };
    let host_lower = host_part.trim_end_matches('.').to_ascii_lowercase();
    if is_obfuscated_numeric_ip_host(&host_lower) {
        return Err(format!(
            "upstream peer '{trimmed}' uses obfuscated numeric IP encoding forbidden by SSRF policy"
        ));
    }
    if matches!(
        host_lower.as_str(),
        "metadata.google.internal" | "metadata" | "instance-data"
    ) || host_lower.ends_with(".local")
    {
        return Err(format!(
            "upstream peer '{trimmed}' blocked by cloud-metadata/mDNS SSRF policy"
        ));
    }
    if (host_lower == "localhost" || host_lower.ends_with(".localhost"))
        && let Ok(loopback_ip) = "127.0.0.1".parse::<IpAddr>()
    {
        if let Some(p) = port_part {
            check_listener_collision(
                SocketAddr::new(loopback_ip, p),
                admin_cfg,
                base_cfg,
                trimmed,
            )?;
        }
        check_upstream_ip_ssrf(loopback_ip, &base_cfg.http.upstream_deny_cidrs)?;
    }
    if let Ok(ip) = host_lower.parse::<IpAddr>() {
        if let Some(p) = port_part {
            check_listener_collision(SocketAddr::new(ip, p), admin_cfg, base_cfg, trimmed)?;
        }
        check_upstream_ip_ssrf(ip, &base_cfg.http.upstream_deny_cidrs)?;
    }
    Ok(())
}

/// Async SSRF + DNS rebinding validation for dynamic `add_upstream_server` and cluster sync targets
/// (`NGN-AUDIT-053`). Runs DNS resolution via `tokio::task::spawn_blocking`.
async fn validate_dynamic_upstream_target_async(
    raw_addr: &str,
    admin_cfg: &AdminApiConfig,
    base_cfg: &NginoraConfig,
) -> Result<(), String> {
    validate_dynamic_upstream_target(raw_addr, admin_cfg, base_cfg)?;
    let trimmed = raw_addr.trim();
    if trimmed.starts_with("unix:") || trimmed.parse::<SocketAddr>().is_ok() {
        return Ok(());
    }
    let Some((host_part, port_str)) = (if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split_once(']')
            .and_then(|(h, after)| after.strip_prefix(':').map(|p| (h, p)))
    } else {
        trimmed.rsplit_once(':')
    }) else {
        return Ok(());
    };
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("upstream peer '{trimmed}' has invalid port"))?;
    let host_owned = host_part.trim_end_matches('.').to_owned();
    if host_owned.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    let raw_label = trimmed.to_owned();
    let resolved: Vec<SocketAddr> = tokio::task::spawn_blocking(move || {
        (host_owned.as_str(), port)
            .to_socket_addrs()
            .map(|iter| iter.collect::<Vec<_>>())
    })
    .await
    .map_err(|err| format!("upstream DNS worker failed for '{raw_label}': {err}"))?
    .map_err(|err| format!("upstream DNS resolution failed for '{raw_label}': {err}"))?;

    if resolved.is_empty() {
        return Err(format!(
            "upstream peer '{trimmed}' resolved to zero IP addresses"
        ));
    }
    for addr in resolved {
        check_listener_collision(addr, admin_cfg, base_cfg, trimmed)?;
        check_upstream_ip_ssrf(addr.ip(), &base_cfg.http.upstream_deny_cidrs)?;
    }
    Ok(())
}

fn check_listener_collision(
    sock_addr: SocketAddr,
    admin_cfg: &AdminApiConfig,
    base_cfg: &NginoraConfig,
    raw_addr: &str,
) -> Result<(), String> {
    if let Ok(admin_sock) = normalize_localhost_addr(&admin_cfg.listen).parse::<SocketAddr>()
        && sock_addr.port() == admin_sock.port()
        && (sock_addr.ip() == admin_sock.ip()
            || sock_addr.ip().is_unspecified()
            || admin_sock.ip().is_unspecified())
    {
        return Err(format!(
            "upstream peer '{raw_addr}' cannot target the admin_api listener"
        ));
    }
    if let Some(metrics_cfg) = &base_cfg.metrics
        && let Ok(metrics_sock) =
            normalize_localhost_addr(&metrics_cfg.listen).parse::<SocketAddr>()
        && sock_addr.port() == metrics_sock.port()
        && (sock_addr.ip() == metrics_sock.ip()
            || sock_addr.ip().is_unspecified()
            || metrics_sock.ip().is_unspecified())
    {
        return Err(format!(
            "upstream peer '{raw_addr}' cannot target the metrics listener"
        ));
    }
    Ok(())
}

fn is_obfuscated_numeric_ip_host(host_lower: &str) -> bool {
    if host_lower.is_empty() || host_lower.parse::<IpAddr>().is_ok() {
        return false;
    }
    if host_lower.parse::<u128>().is_ok() {
        return true;
    }
    if let Some(hex_digits) = host_lower.strip_prefix("0x")
        && !hex_digits.is_empty()
        && hex_digits.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return true;
    }
    let parts: Vec<&str> = host_lower.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return false;
    }
    // Any multi-part numeric/hex/octal dot notation that std::net::IpAddr rejected (e.g. `127.1`, `0177.0.0.1`, `0x7f.0.0.1`)
    parts.iter().all(|part| {
        if let Some(hex_p) = part.strip_prefix("0x") {
            !hex_p.is_empty() && hex_p.bytes().all(|b| b.is_ascii_hexdigit())
        } else {
            !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit())
        }
    })
}

fn check_upstream_ip_ssrf(ip: IpAddr, deny_cidrs: &[IpNet]) -> Result<(), String> {
    let canonical = match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    };
    // Always block unspecified (`0.0.0.0`, `::`) and cloud metadata / link-local (`169.254.0.0/16`, `fe80::/10`).
    match canonical {
        IpAddr::V4(v4) => {
            if v4.is_unspecified() || v4.is_link_local() || v4.octets().first() == Some(&0) {
                return Err(format!(
                    "upstream peer IP '{ip}' blocked by link-local/metadata SSRF guard"
                ));
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() || v6.is_unicast_link_local() {
                return Err(format!(
                    "upstream peer IP '{ip}' blocked by link-local/unspecified SSRF guard"
                ));
            }
        }
    }
    if matches_ssrf_deny_cidrs(ip, canonical, deny_cidrs) {
        return Err(format!(
            "upstream peer IP '{ip}' blocked by http.upstream_deny_cidrs SSRF policy"
        ));
    }
    Ok(())
}

fn matches_ssrf_deny_cidrs(raw_ip: IpAddr, canonical_ip: IpAddr, deny_cidrs: &[IpNet]) -> bool {
    for &raw_net in deny_cidrs {
        let trunc_net = raw_net.trunc();
        if trunc_net.contains(&raw_ip) || trunc_net.contains(&canonical_ip) {
            return true;
        }
        // Only project IPv4-mapped IPv6 subnets onto IPv4 when prefix_len > 96
        // (`::ffff:0:0/96` blocks mapped IPv6 literals, NOT `0.0.0.0/0` IPv4!).
        if let IpNet::V6(v6net) = trunc_net
            && v6net.prefix_len() > 96
            && let Some(v4_addr) = v6net.addr().to_ipv4_mapped()
            && let Ok(v4_net) = ipnet::Ipv4Net::new(v4_addr, v6net.prefix_len().saturating_sub(96))
            && IpNet::V4(v4_net.trunc()).contains(&canonical_ip)
        {
            return true;
        }
    }
    false
}

fn normalize_localhost_addr(listen: &str) -> String {
    let trimmed = listen.trim();
    if let Some(port) = trimmed.strip_prefix("localhost:") {
        return format!("127.0.0.1:{port}");
    }
    trimmed.to_owned()
}

fn parse_ip_or_cidr(input: &str) -> Result<IpNet, String> {
    let trimmed = input.trim();
    if let Ok(net) = trimmed.parse::<IpNet>() {
        return Ok(net.trunc());
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(IpNet::from(ip));
    }
    Err(format!(
        "invalid IP or CIDR '{input}'; expected e.g. '203.0.113.42/32' or '2001:db8::/32'"
    ))
}

/// Hardened CSPRNG atomic `0600` writer for `overlay_state_file` (`NGN-SEC-031`):
/// - Rejects symlink parent directories and symlink target files via `symlink_metadata`
/// - Creates missing parent directories with `0o750` permissions
/// - Generates unpredictable 128-bit OS CSPRNG temp suffix via `getrandom::fill`
/// - Opens exclusively with `.create_new(true)` (`O_EXCL`) + `O_NOFOLLOW` + mode `0o600`
/// - Sets `0o600` permissions on the open FD, `sync_all()`, atomic `rename()`, and parent `fsync`
fn persist_overlay_atomic(path: &Path, overlay: &RuntimeOverlay) -> std::io::Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing to overwrite symlink overlay_state_file",
        ));
    }

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        match std::fs::symlink_metadata(parent) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "overlay_state_file parent is a symlink or not a directory",
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    let mut builder = std::fs::DirBuilder::new();
                    builder.recursive(true).mode(0o750);
                    builder.create(parent)?;
                }
                #[cfg(not(unix))]
                {
                    std::fs::create_dir_all(parent)?;
                }
            }
            Err(err) => return Err(err),
        }
    }

    let payload = serde_json::to_vec_pretty(overlay)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;

    let mut rand_bytes = [0u8; 16];
    getrandom::fill(&mut rand_bytes).map_err(|err| {
        std::io::Error::other(format!(
            "CSPRNG getrandom failed for overlay temp file: {err}"
        ))
    })?;
    let mut rand_hex = String::with_capacity(32);
    for b in rand_bytes {
        let _ = write!(rand_hex, "{b:02x}");
    }

    let base_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("overlay.json");
    let tmp_name = format!(".{base_name}.tmp.{}.{rand_hex}", std::process::id());
    let tmp_path = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    };

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
    }

    let mut file = opts.open(&tmp_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = file.set_permissions(std::fs::Permissions::from_mode(0o600)) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err);
        }
    }

    if let Err(err) = file.write_all(&payload).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    drop(file);

    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }

    #[cfg(unix)]
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && let Ok(dir_fd) = std::fs::File::open(parent)
    {
        let _ = dir_fd.sync_all();
    }

    Ok(())
}

fn is_ban_expired(entry: &IpBanEntry, now_unix: u64) -> bool {
    entry.expires_at_unix.is_some_and(|exp| exp <= now_unix)
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned())
}

/// Dry-run route tracer delegating directly to the precompiled `snapshot.router` (`HttpRouter::explain_route`).
fn default_explain_route(
    snapshot: &RuntimeSnapshot,
    req: &RouteExplainRequest,
) -> RouteExplainResponse {
    let listener_probe = format!("0.0.0.0:{}", req.port);
    if !snapshot.config.http.servers.is_empty() {
        let port_suffix = format!(":{}", req.port);
        let want_ssl = req.scheme.eq_ignore_ascii_case("https");
        let chosen_listener = snapshot
            .config
            .http
            .servers
            .iter()
            .flat_map(|s| s.listens.iter())
            .find(|l| l.addr.ends_with(&port_suffix) && l.ssl == want_ssl)
            .or_else(|| {
                snapshot
                    .config
                    .http
                    .servers
                    .iter()
                    .flat_map(|s| s.listens.iter())
                    .find(|l| l.addr.ends_with(&port_suffix))
            })
            .or_else(|| {
                snapshot
                    .config
                    .http
                    .servers
                    .iter()
                    .flat_map(|s| s.listens.iter())
                    .next()
            })
            .map_or_else(|| listener_probe, |l| l.addr.clone());

        if let Ok(trace) =
            snapshot.explain_route(&chosen_listener, &req.host, &req.path, &req.method)
        {
            let server_match_tier = match trace.host_tier.unwrap_or(HostMatchTier::DefaultServer) {
                HostMatchTier::Exact => "exact",
                HostMatchTier::LeadingWildcard => "leading_wildcard",
                HostMatchTier::TrailingWildcard => "trailing_wildcard",
                HostMatchTier::Regex => "regex",
                HostMatchTier::DefaultServer => "default_server",
            };
            let location_match_tier = trace.location_tier.map(|t| {
                match t {
                    LocationMatchTier::Exact => "exact",
                    LocationMatchTier::PreferentialPrefix => "preferential_prefix",
                    LocationMatchTier::Matchit => "matchit",
                    LocationMatchTier::Regex => "regex",
                    LocationMatchTier::Prefix | LocationMatchTier::Named => "prefix",
                }
                .to_owned()
            });
            return RouteExplainResponse {
                epoch: snapshot.epoch,
                listener: trace.listener,
                matched_server: trace.matched_server_name.unwrap_or_else(|| "_".to_owned()),
                server_match_tier: server_match_tier.to_owned(),
                matched_location: trace.matched_location_pattern,
                location_match_tier,
                rewrites_applied: trace.steps,
                target_upstream: trace.upstream_authority,
                upstream_uri: trace.upstream_uri,
            };
        }
    }

    let host_clean = req
        .host
        .split(':')
        .next()
        .unwrap_or(&req.host)
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let want_ssl = req.scheme.eq_ignore_ascii_case("https");
    let port_suffix = format!(":{}", req.port);

    let matching_servers: Vec<&nginora_config::ServerConfig> = snapshot
        .config
        .http
        .servers
        .iter()
        .filter(|srv| {
            srv.listens
                .iter()
                .any(|l| l.addr.ends_with(&port_suffix) && l.ssl == want_ssl)
        })
        .collect();
    let candidates: Vec<&nginora_config::ServerConfig> = if matching_servers.is_empty() {
        snapshot.config.http.servers.iter().collect()
    } else {
        matching_servers
    };

    let mut best_server: Option<(&nginora_config::ServerConfig, String, &'static str)> = None;

    for srv in &candidates {
        for sn in &srv.server_names {
            if !sn.starts_with('*')
                && !sn.ends_with('*')
                && !sn.starts_with('~')
                && sn.eq_ignore_ascii_case(&host_clean)
            {
                best_server = Some((srv, sn.clone(), "exact"));
                break;
            }
        }
        if best_server.is_some() {
            break;
        }
    }

    if best_server.is_none() {
        let mut longest = 0usize;
        for srv in &candidates {
            for sn in &srv.server_names {
                if let Some(suffix) = sn.strip_prefix("*.") {
                    let suffix_lower = suffix.to_ascii_lowercase();
                    if host_clean.ends_with(&format!(".{suffix_lower}"))
                        && suffix_lower.len() > longest
                    {
                        longest = suffix_lower.len();
                        best_server = Some((srv, sn.clone(), "leading_wildcard"));
                    }
                }
            }
        }
    }

    if best_server.is_none() {
        let mut longest = 0usize;
        for srv in &candidates {
            for sn in &srv.server_names {
                if let Some(prefix) = sn.strip_suffix(".*") {
                    let prefix_lower = prefix.to_ascii_lowercase();
                    if host_clean.starts_with(&format!("{prefix_lower}."))
                        && prefix_lower.len() > longest
                    {
                        longest = prefix_lower.len();
                        best_server = Some((srv, sn.clone(), "trailing_wildcard"));
                    }
                }
            }
        }
    }

    if best_server.is_none() {
        let def = candidates
            .iter()
            .copied()
            .find(|s| s.listens.iter().any(|l| l.default_server))
            .or_else(|| candidates.first().copied());
        if let Some(srv) = def {
            let name = srv
                .server_names
                .first()
                .cloned()
                .unwrap_or_else(|| "_".to_owned());
            best_server = Some((srv, name, "default_server"));
        }
    }

    let Some((srv, matched_server, server_tier)) = best_server else {
        return RouteExplainResponse {
            epoch: snapshot.epoch,
            listener: format!("0.0.0.0:{}", req.port),
            matched_server: "_".to_owned(),
            server_match_tier: "default_server".to_owned(),
            matched_location: None,
            location_match_tier: None,
            rewrites_applied: Vec::new(),
            target_upstream: None,
            upstream_uri: None,
        };
    };

    let listener = srv
        .listens
        .iter()
        .find(|l| l.addr.ends_with(&port_suffix))
        .or_else(|| srv.listens.first())
        .map_or_else(|| format!("0.0.0.0:{}", req.port), |l| l.addr.clone());

    let mut matched_loc: Option<(&nginora_config::LocationConfig, &'static str)> = None;

    for loc in &srv.locations {
        if loc.modifier == LocationModifier::Exact && loc.pattern == req.path {
            matched_loc = Some((loc, "exact"));
            break;
        }
    }

    if matched_loc.is_none() {
        let mut best_prefix: Option<(&nginora_config::LocationConfig, &'static str)> = None;
        for loc in &srv.locations {
            if matches!(
                loc.modifier,
                LocationModifier::PreferentialPrefix | LocationModifier::Prefix
            ) && req.path.starts_with(&loc.pattern)
            {
                let replace =
                    best_prefix.is_none_or(|(prev, _)| loc.pattern.len() > prev.pattern.len());
                if replace {
                    let tier = if loc.modifier == LocationModifier::PreferentialPrefix {
                        "preferential_prefix"
                    } else {
                        "prefix"
                    };
                    best_prefix = Some((loc, tier));
                }
            }
        }
        matched_loc = best_prefix;
    }

    let (matched_location, location_match_tier, target_upstream, upstream_uri) = match matched_loc {
        Some((loc, tier)) => {
            let (up, uri) =
                compute_proxy_target(loc.proxy_pass.as_deref(), &loc.pattern, &req.path);
            (Some(loc.pattern.clone()), Some(tier.to_owned()), up, uri)
        }
        None => (None, None, None, None),
    };

    RouteExplainResponse {
        epoch: snapshot.epoch,
        listener,
        matched_server,
        server_match_tier: server_tier.to_owned(),
        matched_location,
        location_match_tier,
        rewrites_applied: Vec::new(),
        target_upstream,
        upstream_uri,
    }
}

fn compute_proxy_target(
    proxy_pass: Option<&str>,
    loc_pattern: &str,
    req_path: &str,
) -> (Option<String>, Option<String>) {
    let Some(pp) = proxy_pass else {
        return (None, None);
    };
    let without_scheme = pp
        .strip_prefix("http://")
        .or_else(|| pp.strip_prefix("https://"))
        .unwrap_or(pp);
    match without_scheme.find('/') {
        None => (Some(without_scheme.to_owned()), Some(req_path.to_owned())),
        Some(idx) => {
            let host = without_scheme.get(..idx).unwrap_or(without_scheme);
            let base_uri = without_scheme.get(idx..).unwrap_or("/");
            let remainder = req_path.strip_prefix(loc_pattern).unwrap_or(req_path);
            let upstream_uri = format!("{base_uri}{remainder}");
            (Some(host.to_owned()), Some(upstream_uri))
        }
    }
}
