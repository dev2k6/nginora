//! Pingora `Server` bootstrap, pre-Tokio daemonization, fail-closed pre-serve privilege dropping
//! (`NGN-SEC-012`, `NGN-SEC-014`), unified `ControlPlaneCoordinator` + `SignalOrchestrator`
//! (`NGN-SEC-015`, `NGN-SEC-042`), and full Data Plane (`nginora-proxy`) + Observability
//! (`nginora-telemetry` `TelemetryRuntimeActivator`) + Automated TLS (`nginora-acme`
//! `AcmeManager` & `RenewalScheduler`) + WAF Control Plane wiring (`NGN-SEC-037`, `NGN-SEC-054`,
//! `NGN-SEC-061`).

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use nginora_acme::{
    AcmeChallenge, AcmeError, AcmeManager, AcmeManagerBuilder, Alpn01ChallengeMap,
    Alpn01ValidationCert, BoxFuture, CertStoreUpdateSink, CloudflareDnsProvider, Dns01Provider,
    Dns01ProviderConfig, DnsHttpRequest, DnsHttpResponse, DnsHttpTransport, FnCertUpdateSink,
    Http01ChallengeMap, IssuedCertificate, RenewalConfig, RenewalHandle, RenewalScheduler,
    Route53DnsProvider, WebhookDnsProvider, extract_acme_domain_groups,
};
use nginora_admin::{
    AcmeRenewResponse, AdminApiConfig, AdminError, CachePurgeRequest, CacheZoneStats,
    CertSummary as AdminCertSummary, CertUploadRequest, ClusterSyncClient, ControlPlaneCoordinator,
    DiagnosticItem, IsolatedAdminRuntime, RuntimeHooks, RuntimeStatsSample,
    spawn_isolated_admin_runtime_with_upgrade,
};
use nginora_config::{CompileOutput, ErrorLogConfig, NginoraConfig, ReloadTier, RuntimeOverlay};
use nginora_proxy::{
    CertSource, CompiledCert, CompiledStreamSnapshot, Http3CertStore, Http3Service,
    LoopbackHttp1Backend, ProxyRuntimeEngine, RuntimeSnapshot, SnapshotCompiler,
    StreamProxyService,
};
use nginora_telemetry::{
    ErrorLogHandle, MetricsServer, TelemetryError, TelemetryHandle, TelemetryRuntimeActivator,
};
use pingora_core::prelude::background_service;
use pingora_core::server::{RunArgs, Server, ShutdownWatch};
use pingora_core::services::{ServiceReadyNotifier, background::BackgroundService};
use tokio::sync::{mpsc, watch};
use tracing_subscriber::EnvFilter;
use zeroize::Zeroizing;

use crate::args::{Cli, active_tls_backend};
use crate::commands::CliError;
use crate::diagnostics::verify_configured_cert_files;
use crate::lifecycle::{
    OverlayHandoff, PidFileGuard, PrivilegeOutcome, SdNotify, build_pingora_opt,
    build_pingora_server_conf, prepare_runtime_dirs_before_drop, resolve_prefix_path,
    verify_or_drop_privileges,
};
use crate::signal::{
    LogReopenHandler, NginoraSignalWatch, OrchestratorOptions, ReloadError, SignalOrchestrator,
    load_and_validate_blocking,
};

/// Non-blocking bridge forwarding `SIGUSR1` (`LogReopenHandler::reopen_logs`) to the async
/// [`TelemetryHandle::reopen_logs`] writer task.
struct TelemetryLogReopenBridge {
    reopen_tx: mpsc::Sender<()>,
}

impl LogReopenHandler for TelemetryLogReopenBridge {
    fn reopen_logs(&self, _config: &NginoraConfig) -> Result<(), String> {
        match self.reopen_tx.try_send(()) {
            Ok(()) | Err(mpsc::error::TrySendError::Full(())) => Ok(()),
            Err(mpsc::error::TrySendError::Closed(())) => {
                Err("telemetry access_log reopen channel is closed".to_owned())
            }
        }
    }
}

/// Redirect-disabled HTTPS transport for ACME DNS-01 providers (`NGN-SEC-040`).
struct ReqwestDnsHttpTransport {
    client: reqwest::Client,
}

impl ReqwestDnsHttpTransport {
    fn try_new() -> Result<Self, AcmeError> {
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|err| AcmeError::DnsProvider {
                provider: "https-transport".to_owned(),
                message: format!("failed to initialize DNS-01 HTTPS client: {err}"),
            })?;
        Ok(Self { client })
    }
}

impl DnsHttpTransport for ReqwestDnsHttpTransport {
    fn redirects_disabled(&self) -> bool {
        true
    }

    fn execute(
        &self,
        request: DnsHttpRequest,
    ) -> BoxFuture<'static, Result<DnsHttpResponse, AcmeError>> {
        let client = self.client.clone();
        Box::pin(async move {
            if request.follow_redirects {
                return Err(AcmeError::DnsProvider {
                    provider: "https-transport".to_owned(),
                    message: "DNS-01 requests MUST NOT follow HTTP redirects".to_owned(),
                });
            }
            let method = reqwest::Method::from_bytes(request.method.as_bytes()).map_err(|_| {
                AcmeError::DnsProvider {
                    provider: "https-transport".to_owned(),
                    message: format!("invalid HTTP method '{}'", request.method),
                }
            })?;
            let mut req = client.request(method, &request.url);
            if let Some(secret) = &request.bearer_token {
                req = req.bearer_auth(secret.expose());
            }
            for (k, v) in &request.headers {
                req = req.header(k, v);
            }
            if let Some(body) = request.body {
                req = req.body(body);
            }
            let resp = req.send().await.map_err(|err| AcmeError::DnsProvider {
                provider: "https-transport".to_owned(),
                message: format!("DNS-01 HTTPS request failed: {err}"),
            })?;
            let status = resp.status().as_u16();
            let text = resp.text().await.map_err(|err| AcmeError::DnsProvider {
                provider: "https-transport".to_owned(),
                message: format!("DNS-01 HTTPS body read failed: {err}"),
            })?;
            Ok(DnsHttpResponse { status, body: text })
        })
    }
}

fn build_dns01_provider_from_env_and_config(
    cfg: &NginoraConfig,
) -> Result<Option<Arc<dyn Dns01Provider>>, AcmeError> {
    let Some(acme) = &cfg.acme else {
        return Ok(None);
    };
    let AcmeChallenge::Dns01 { provider } = &acme.challenge else {
        return Ok(None);
    };
    let Some(token) = acme.dns_token.clone() else {
        return Ok(None);
    };
    let transport: Arc<dyn DnsHttpTransport> = Arc::new(ReqwestDnsHttpTransport::try_new()?);
    let wait = Duration::from_secs(5);

    match provider.to_ascii_lowercase().as_str() {
        "cloudflare" => {
            let zone_id = acme
                .dns_zone_id
                .clone()
                .filter(|z| !z.trim().is_empty())
                .or_else(|| {
                    std::env::var("NGINORA_ACME_CLOUDFLARE_ZONE_ID")
                        .ok()
                        .filter(|z| !z.trim().is_empty())
                });
            if let Some(zone_id) = zone_id {
                let p = CloudflareDnsProvider::try_new(zone_id, token, wait, transport)?;
                return Ok(Some(Arc::new(p)));
            }
            Ok(None)
        }
        "route53" => {
            let zone_id = acme
                .dns_zone_id
                .clone()
                .filter(|z| !z.trim().is_empty())
                .or_else(|| {
                    std::env::var("NGINORA_ACME_ROUTE53_ZONE_ID")
                        .ok()
                        .filter(|z| !z.trim().is_empty())
                });
            if let Some(zone_id) = zone_id {
                let p = Route53DnsProvider::try_new(zone_id, token, wait, transport)?;
                return Ok(Some(Arc::new(p)));
            }
            Ok(None)
        }
        "webhook" => {
            let url = acme
                .dns_webhook_url
                .clone()
                .filter(|u| !u.trim().is_empty())
                .or_else(|| {
                    std::env::var("NGINORA_ACME_WEBHOOK_URL")
                        .ok()
                        .filter(|u| !u.trim().is_empty())
                });
            if let Some(url) = url {
                let p = WebhookDnsProvider::try_new(url, Some(token), wait, transport)?;
                return Ok(Some(Arc::new(p)));
            }
            Ok(None)
        }
        _ => Ok(None),
    }
}

/// [`RuntimeHooks`] bridging `nginora-admin` Control Plane endpoints AND `SignalOrchestrator`
/// (`SIGHUP` / `SIGUSR2`) to `ProxyRuntimeEngine`, `TelemetryHandle`, `AcmeManager`,
/// `StreamProxyService`, `Http3Service`, and `WafEngine` (`NGN-SEC-015`, `037`, `042`, `054`, `061`).
pub struct ProxyAdminRuntimeHooks {
    compiler: SnapshotCompiler,
    snapshot: Arc<ArcSwap<RuntimeSnapshot>>,
    stream_snapshot: Option<Arc<ArcSwap<CompiledStreamSnapshot>>>,
    http3_cert_store: Option<Arc<ArcSwap<Http3CertStore>>>,
    telemetry: Arc<TelemetryHandle>,
    active_requests: Arc<AtomicU64>,
    prefix: PathBuf,
    global_directives: Option<String>,
    strict: bool,
    acme_manager: Arc<OnceLock<Arc<AcmeManager>>>,
    acme_renew_tx: mpsc::Sender<String>,
    acme_wake: Arc<OnceLock<Arc<tokio::sync::Notify>>>,
    access_log_reload_tx: mpsc::Sender<NginoraConfig>,
}

/// Construction parameters for [`ProxyAdminRuntimeHooks`].
pub struct ProxyAdminHooksInit {
    /// Shared Data Plane [`SnapshotCompiler`].
    pub compiler: SnapshotCompiler,
    /// Shared lock-free active [`RuntimeSnapshot`] handle.
    pub snapshot: Arc<ArcSwap<RuntimeSnapshot>>,
    /// Shared [`TelemetryHandle`].
    pub telemetry: Arc<TelemetryHandle>,
    /// Shared active downstream request gauge.
    pub active_requests: Arc<AtomicU64>,
    /// Prefix directory (`-p`).
    pub prefix: PathBuf,
    /// Optional `-g` global directive overrides.
    pub global_directives: Option<String>,
    /// `--strict` warning-as-error policy.
    pub strict: bool,
    /// Lazy post-drop [`AcmeManager`] handle slot.
    pub acme_manager: Arc<OnceLock<Arc<AcmeManager>>>,
    /// Bounded manual ACME renewal queue sender.
    pub acme_renew_tx: mpsc::Sender<String>,
    /// Post-reload ACME reconciliation wakeup handle.
    pub acme_wake: Arc<OnceLock<Arc<tokio::sync::Notify>>>,
}

impl ProxyAdminRuntimeHooks {
    /// Creates [`ProxyAdminRuntimeHooks`] preserving CLI `-p`, `-g`, and `--strict` across both
    /// `POST /v1/config/reload` and `SIGHUP` disk reloads (`NGN-SEC-042`).
    #[must_use]
    pub fn from_init(init: ProxyAdminHooksInit) -> Self {
        Self {
            compiler: init.compiler,
            snapshot: init.snapshot,
            stream_snapshot: None,
            http3_cert_store: None,
            telemetry: init.telemetry,
            active_requests: init.active_requests,
            prefix: init.prefix,
            global_directives: init.global_directives,
            strict: init.strict,
            acme_manager: init.acme_manager,
            acme_renew_tx: init.acme_renew_tx,
            acme_wake: init.acme_wake,
            access_log_reload_tx: mpsc::channel(1).0,
        }
    }

    /// Attaches the shared L4 `stream {}` snapshot (`ArcSwap`) for Tier-1 hot reloads.
    #[must_use]
    pub fn with_stream_snapshot(
        mut self,
        stream_snapshot: Arc<ArcSwap<CompiledStreamSnapshot>>,
    ) -> Self {
        self.stream_snapshot = Some(stream_snapshot);
        self
    }

    /// Attaches the shared HTTP/3 QUIC certificate store (`ArcSwap`) for Tier-1 hot reloads.
    #[must_use]
    pub fn with_http3_cert_store(mut self, http3_cert_store: Arc<ArcSwap<Http3CertStore>>) -> Self {
        self.http3_cert_store = Some(http3_cert_store);
        self
    }

    /// Attaches a bounded channel notifying [`PostBootstrapLifecycleService`] to hot-reload
    /// scoped `access_log` pipelines asynchronously on `SIGHUP`.
    #[must_use]
    pub fn with_access_log_reload_tx(
        mut self,
        access_log_reload_tx: mpsc::Sender<NginoraConfig>,
    ) -> Self {
        self.access_log_reload_tx = access_log_reload_tx;
        self
    }
}

impl RuntimeHooks for ProxyAdminRuntimeHooks {
    fn validate_disk_config(&self, path: &Path) -> Result<CompileOutput, AdminError> {
        load_and_validate_blocking(
            path,
            &self.prefix,
            self.global_directives.as_deref(),
            self.strict,
        )
        .map_err(|err| match err {
            ReloadError::ValidationFailed {
                diagnostics,
                rendered,
            } => {
                let code = diagnostics
                    .first()
                    .map_or("NGN-E0103", |d| d.code.as_str())
                    .to_owned();
                let items: Vec<DiagnosticItem> =
                    diagnostics.iter().map(DiagnosticItem::from).collect();
                AdminError::validation(code, rendered, items)
            }
            other => AdminError::validation("NGN-E0103", other.to_string(), Vec::new()),
        })
    }

    fn compile_snapshot(
        &self,
        epoch: u64,
        effective_config: NginoraConfig,
        overlay: &RuntimeOverlay,
        previous: &RuntimeSnapshot,
    ) -> Result<RuntimeSnapshot, AdminError> {
        // NGN-SEC-037 & NGN-SEC-054: Reload static file certs (enforcing 0o077 & Zeroizing key
        // buffers) while preserving API-uploaded and ACME-issued certs via `merge_dynamic_from`!
        if let Err(err) = self
            .compiler
            .reload_certificates_with_prefix_sync(&effective_config, Some(&self.prefix))
        {
            self.telemetry
                .metrics
                .record_config_reload(ReloadTier::Tier1Soft, false);
            return Err(AdminError::validation(
                "NGN-E0103",
                err.to_string(),
                Vec::new(),
            ));
        }

        let snap =
            match self
                .compiler
                .compile_sync(epoch, &effective_config, overlay, Some(previous))
            {
                Ok(s) => s,
                Err(err) => {
                    self.telemetry
                        .metrics
                        .record_config_reload(ReloadTier::Tier1Soft, false);
                    return Err(AdminError::validation(
                        "NGN-E0103",
                        err.to_string(),
                        Vec::new(),
                    ));
                }
            };

        if let Some(ref stream_sw) = self.stream_snapshot {
            let default_stream = nginora_config::StreamConfig::default();
            let stream_cfg = effective_config.stream.as_ref().unwrap_or(&default_stream);
            let next_stream = CompiledStreamSnapshot::compile_with_maps(
                stream_cfg,
                &effective_config.http.maps,
                Some(overlay),
                epoch,
            )
            .with_upstream_deny_cidrs(effective_config.http.upstream_deny_cidrs.clone());
            stream_sw.store(Arc::new(next_stream));
        }

        if let Some(ref h3_store) = self.http3_cert_store {
            let current_h3 = h3_store.load_full();
            if let Err(err) =
                current_h3.reload_from_nginora_config(&effective_config, Some(&self.prefix))
            {
                tracing::warn!(error = %err, "failed to reload HTTP/3 QUIC cert store on Tier-1 reload");
            }
        }

        if let Some(err_log) = self.telemetry.error_log()
            && let Err(err) =
                err_log.reconfigure(&effective_config.main.error_log, Some(&self.prefix))
        {
            tracing::warn!(error = %err, "failed to reconfigure error_log on Tier-1 reload");
        }

        let _ = self.access_log_reload_tx.try_send(effective_config.clone());

        if let Some(acme_mgr) = self.acme_manager.get() {
            let resolved_cfg = resolve_acme_storage_in_config(&effective_config, &self.prefix);
            let dns_cfg = resolved_cfg
                .acme
                .as_ref()
                .map(Dns01ProviderConfig::from_acme_config)
                .unwrap_or_default();
            if let Err(err) = acme_mgr.reconfigure_with_options(&resolved_cfg, None, dns_cfg) {
                tracing::warn!(error = %err, "ACME reconfigure reported an error on Tier-1 reload");
            }
            if let Some(wake) = self.acme_wake.get() {
                wake.notify_one();
            }
        }

        self.telemetry.metrics.set_snapshot_epoch(epoch);
        self.telemetry
            .metrics
            .record_config_reload(ReloadTier::Tier1Soft, true);
        Ok(snap)
    }

    fn active_connections(&self) -> u64 {
        self.active_requests.load(Ordering::Relaxed)
    }

    fn stats_sample(&self, snapshot: &RuntimeSnapshot) -> RuntimeStatsSample {
        let stub = snapshot.stub_status_counters.snapshot();
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let waf_report = snapshot.waf.status_report(now_unix);
        let prom_text = self.metrics_text(snapshot);
        let parsed = parse_stats_from_prometheus(&prom_text);

        let mut cache_zones = Vec::with_capacity(snapshot.config.http.cache_zones.len());
        for (name, zone_cfg) in &snapshot.config.http.cache_zones {
            let (hits, misses, bypasses) = parsed
                .cache_by_zone
                .get(name.as_str())
                .copied()
                .unwrap_or((0, 0, 0));
            let total = hits.saturating_add(misses).saturating_add(bypasses);
            let hit_rate = if total == 0 {
                0.0
            } else {
                hits as f64 / total as f64
            };
            cache_zones.push(CacheZoneStats {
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

        RuntimeStatsSample {
            active_connections: self.active_connections(),
            accepted_connections: stub.accepts,
            total_requests: stub.requests.max(parsed.total_http_requests),
            rps: None,
            status_2xx: parsed.status_2xx,
            status_3xx: parsed.status_3xx,
            status_4xx: parsed.status_4xx,
            status_5xx: parsed.status_5xx,
            status_other: parsed.status_other,
            waf_blocked_total: Some(waf_report.blocked_total),
            waf_challenged_total: Some(waf_report.challenged_total),
            waf_rate_limited_total: Some(waf_report.rate_limited_total),
            cache_zones,
        }
    }

    fn tls_backend(&self) -> &'static str {
        active_tls_backend()
    }

    fn metrics_text(&self, _snapshot: &RuntimeSnapshot) -> String {
        self.telemetry
            .encode_prometheus_metrics()
            .unwrap_or_default()
    }

    fn waf_counters(&self) -> (u64, u64) {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let snap = self.snapshot.load();
        let report = snap.waf.status_report(now_unix);
        (report.blocked_total, report.challenged_total)
    }

    fn list_certs(&self) -> Vec<AdminCertSummary> {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0_i64, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
        self.compiler
            .cert_store
            .load()
            .summaries(now_unix)
            .into_iter()
            .map(convert_cert_summary)
            .collect()
    }

    fn upload_cert(&self, req: &CertUploadRequest) -> Result<AdminCertSummary, AdminError> {
        let key_zeroizing = Zeroizing::new(req.privkey_pem.expose().as_bytes().to_vec());
        let compiled = CompiledCert::from_pem_bytes(
            req.fullchain_pem.as_bytes(),
            &key_zeroizing,
            CertSource::Api,
            &req.domains,
            None,
        )
        .map_err(|err| AdminError::validation("NGN-E0103", err.to_string(), Vec::new()))?;

        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0_i64, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
        let summary = convert_cert_summary(compiled.summary(now_unix));
        let next_store = self
            .compiler
            .cert_store
            .load()
            .upsert_pem_preserving_policy(
                req.fullchain_pem.as_bytes(),
                &key_zeroizing,
                CertSource::Api,
                &req.domains,
                false,
            )
            .map_err(|err| AdminError::validation("NGN-E0103", err.to_string(), Vec::new()))?;
        self.compiler.cert_store.store(Arc::new(next_store));
        Ok(summary)
    }

    fn trigger_acme_renew(
        &self,
        snapshot: &RuntimeSnapshot,
        domain: &str,
    ) -> Result<AcmeRenewResponse, AdminError> {
        let domain_lower = domain.trim().to_ascii_lowercase();
        let is_managed = snapshot.config.http.servers.iter().any(|srv| {
            srv.acme_enabled
                && srv
                    .server_names
                    .iter()
                    .any(|sn| sn.eq_ignore_ascii_case(&domain_lower))
        });
        if !is_managed {
            return Err(AdminError::not_found(format!(
                "ACME-managed domain '{domain}' not found in active configuration"
            )));
        }

        match self.acme_renew_tx.try_send(domain_lower) {
            Ok(()) => Ok(AcmeRenewResponse {
                domain: domain.to_owned(),
                status: "queued".to_owned(),
            }),
            Err(mpsc::error::TrySendError::Full(_)) => Err(AdminError::validation(
                "NGN-E0429",
                "ACME renewal queue is full; try again shortly",
                Vec::new(),
            )),
            Err(mpsc::error::TrySendError::Closed(_)) => Ok(AcmeRenewResponse {
                domain: domain.to_owned(),
                status: "queued".to_owned(),
            }),
        }
    }

    fn reload_waf_rules(&self, snapshot: &RuntimeSnapshot) -> Result<(), AdminError> {
        let secret_diags = verify_configured_cert_files(&snapshot.config, &self.prefix);
        if let Some(first_err) = secret_diags
            .iter()
            .find(|d| d.severity == nginora_config::Severity::Error)
        {
            let items: Vec<DiagnosticItem> =
                secret_diags.iter().map(DiagnosticItem::from).collect();
            return Err(AdminError::validation(
                first_err.code.as_str(),
                first_err.message.clone(),
                items,
            ));
        }

        let rebuilt = self
            .compiler
            .compile_sync(
                snapshot.epoch,
                &snapshot.config,
                &snapshot.overlay,
                Some(snapshot),
            )
            .map_err(|err| AdminError::validation("NGN-E0103", err.to_string(), Vec::new()))?;
        self.snapshot.store(Arc::new(rebuilt));
        Ok(())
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
        Ok(self
            .compiler
            .cache_manager
            .purge(&req.zone, req.key.as_deref(), req.prefix.as_deref())
            .unwrap_or(0))
    }
}

fn convert_cert_summary(src: nginora_proxy::CertSummary) -> AdminCertSummary {
    let source_label = match src.source {
        CertSource::File => "file",
        CertSource::Acme => "acme",
        CertSource::Api => "api",
    };
    AdminCertSummary {
        domains: src.domains,
        issuer: src.issuer,
        not_after: src.not_after,
        source: source_label.to_owned(),
        days_remaining: src.days_remaining,
    }
}

fn resolve_acme_storage_in_config(cfg: &NginoraConfig, prefix: &Path) -> NginoraConfig {
    let mut cloned = cfg.clone();
    if let Some(ref mut acme) = cloned.acme {
        acme.storage = resolve_prefix_path(prefix, &acme.storage)
            .to_string_lossy()
            .into_owned();
    }
    cloned
}

/// Enforces complete fail-closed privilege dropping across BOTH `daemon on;` and `daemon off;`
/// modes (`NGN-SEC-012`, `NGN-SEC-014`).
///
/// Pre-creates and `chown`s runtime state directories while still root, drops supplementary root
/// groups + GID + UID, verifies impossible UID/GID `0` regain, and returns `Err(CliError)` if any
/// step fails so the caller aborts immediately instead of serving traffic as `root`.
pub fn enforce_privilege_drop_or_abort(
    cfg: &NginoraConfig,
    prefix: &Path,
) -> Result<PrivilegeOutcome, CliError> {
    prepare_runtime_dirs_before_drop(cfg, prefix)?;
    let outcome = verify_or_drop_privileges(cfg)?;
    Ok(outcome)
}

/// Loads optional pre-seeded ACME HTTP-01 challenges from `NGINORA_ACME_HTTP01_SEED_FILE` (used by
/// declarative conformance tests and offline staging suites), rejecting symlinks and non-regular
/// files (`NGN-SEC-031`).
pub fn load_acme_http01_seed_from_env() -> Result<Http01ChallengeMap, CliError> {
    let map = Http01ChallengeMap::new();
    let Some(seed_path) = std::env::var_os("NGINORA_ACME_HTTP01_SEED_FILE") else {
        return Ok(map);
    };
    let path = PathBuf::from(seed_path);
    let lmeta = match std::fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(map),
        Err(err) => {
            return Err(CliError::Io(format!(
                "failed to stat NGINORA_ACME_HTTP01_SEED_FILE '{}': {e}",
                path.display(),
                e = err
            )));
        }
    };
    if lmeta.file_type().is_symlink() || !lmeta.is_file() {
        return Err(CliError::Validation(format!(
            "NGINORA_ACME_HTTP01_SEED_FILE '{}' must be a non-symlink regular file",
            path.display()
        )));
    }
    let raw = std::fs::read(&path).map_err(|e| {
        CliError::Io(format!(
            "failed to read NGINORA_ACME_HTTP01_SEED_FILE '{}': {e}",
            path.display()
        ))
    })?;
    let pairs: BTreeMap<String, String> = serde_json::from_slice(&raw).map_err(|e| {
        CliError::Validation(format!(
            "invalid JSON in NGINORA_ACME_HTTP01_SEED_FILE '{}': {e}",
            path.display()
        ))
    })?;
    for (token, auth) in pairs {
        map.insert(token, auth);
    }
    Ok(map)
}

fn resolve_admin_config_paths(admin: &AdminApiConfig, prefix: &Path) -> AdminApiConfig {
    let mut resolved = admin.clone();
    if let Some(uds_rel) = resolved.listen.strip_prefix("unix:") {
        let full = resolve_prefix_path(prefix, uds_rel.trim());
        resolved.listen = format!("unix:{}", full.display());
    }
    if let Some(overlay) = &resolved.overlay_state_file {
        resolved.overlay_state_file = Some(
            resolve_prefix_path(prefix, overlay)
                .to_string_lossy()
                .into_owned(),
        );
    }
    if let Some(audit) = &resolved.audit_log {
        resolved.audit_log = Some(
            resolve_prefix_path(prefix, audit)
                .to_string_lossy()
                .into_owned(),
        );
    }
    resolved
}

fn build_cert_store_update_sink(
    compiler: SnapshotCompiler,
    telemetry: Arc<TelemetryHandle>,
) -> Arc<dyn CertStoreUpdateSink> {
    Arc::new(FnCertUpdateSink::new(
        move |cert: Arc<IssuedCertificate>| {
            let key_zeroizing = Zeroizing::new(cert.privkey_pem.expose().as_bytes().to_vec());
            let next_store = compiler
                .cert_store
                .load()
                .upsert_pem_preserving_policy(
                    cert.fullchain_pem.as_bytes(),
                    &key_zeroizing,
                    CertSource::Acme,
                    &cert.domains,
                    false,
                )
                .map_err(|err| {
                    AcmeError::CertParse(format!("failed to compile issued ACME PEM: {err}"))
                })?;
            compiler.cert_store.store(Arc::new(next_store));

            for dom in &cert.domains {
                telemetry
                    .metrics
                    .set_tls_cert_expiry(dom, cert.not_after_unix);
            }
            Ok(())
        },
    ))
}

/// Synchronizes ephemeral `acme-tls/1` validation certificates from `Alpn01ChallengeMap` into
/// `SnapshotCompiler.cert_store` whenever an active TLS-ALPN-01 challenge changes (`NGN-SEC-061`).
fn spawn_alpn01_cert_store_bridge(
    alpn_map: Alpn01ChallengeMap,
    compiler: SnapshotCompiler,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut last_ptr = alpn_map.as_arc_swap().load_full();
        let mut active_domains: Vec<String> = Vec::new();

        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                () = tokio::time::sleep(Duration::from_millis(50)) => {
                    let current_ptr = alpn_map.as_arc_swap().load_full();
                    if Arc::ptr_eq(&last_ptr, &current_ptr) {
                        continue;
                    }
                    last_ptr = Arc::clone(&current_ptr);

                    let snapshot_entries: HashMap<String, Arc<Alpn01ValidationCert>> =
                        (*current_ptr).clone();
                    let compiler_for_task = compiler.clone();
                    let prev_domains = active_domains.clone();

                    if let Ok(next_domains) = tokio::task::spawn_blocking(move || {
                        let mut updated_store = (*compiler_for_task.cert_store.load_full()).clone();
                        for old_dom in &prev_domains {
                            if !snapshot_entries.contains_key(old_dom) {
                                updated_store = updated_store.without_alpn_challenge(old_dom);
                            }
                        }
                        let mut cur_domains = Vec::with_capacity(snapshot_entries.len());
                        for (dom, val_cert) in &snapshot_entries {
                            let key_zeroizing =
                                Zeroizing::new(val_cert.privkey_pem.expose().as_bytes().to_vec());
                            if let Ok(compiled) = CompiledCert::from_pem_bytes(
                                val_cert.cert_pem.as_bytes(),
                                &key_zeroizing,
                                CertSource::Acme,
                                std::slice::from_ref(&val_cert.domain),
                                None,
                            ) {
                                updated_store =
                                    updated_store.with_alpn_challenge(dom, Arc::new(compiled));
                                cur_domains.push(dom.clone());
                            }
                        }
                        compiler_for_task.cert_store.store(Arc::new(updated_store));
                        cur_domains
                    })
                    .await
                    {
                        active_domains = next_domains;
                    }
                }
            }
        }
    })
}

struct PostBootstrapInitSlots {
    telemetry_activator: Option<TelemetryRuntimeActivator>,
    reopen_rx: Option<mpsc::Receiver<()>>,
    access_log_reload_rx: Option<mpsc::Receiver<NginoraConfig>>,
    acme_renew_rx: Option<mpsc::Receiver<String>>,
}

/// Pre-listener Pingora [`BackgroundService`] executing immediately after Pingora's
/// `BootstrapService` (which adopts any inherited Tier-2 upgrade FDs) and strictly BEFORE
/// `ReadyAwareListeningService`, `StreamProxyService`, or `Http3Service` begins accepting traffic.
struct BootstrapPrivilegeService {
    config: NginoraConfig,
    prefix: PathBuf,
    sd_notify: SdNotify,
}

#[async_trait]
impl BackgroundService for BootstrapPrivilegeService {
    async fn start_with_ready_notifier(
        &self,
        _shutdown: ShutdownWatch,
        notifier: ServiceReadyNotifier,
    ) {
        // CRITICAL (`NGN-SEC-012`, `NGN-SEC-014`, `NGN-AUDIT-032`): Complete POSIX privilege drop
        // strictly BEFORE any HTTP, Stream, or HTTP/3 listener begins accepting connections!
        match enforce_privilege_drop_or_abort(&self.config, &self.prefix) {
            Ok(outcome) => {
                tracing::debug!(?outcome, "verified pre-listener process privilege state");
            }
            Err(err) => {
                tracing::error!(
                    error = %err,
                    "FATAL: pre-listener privilege drop failed; refusing to start listeners with elevated privileges"
                );
                let _ = self.sd_notify.notify_stopping();
                std::process::exit(1);
            }
        }
        notifier.notify_ready();
    }
}

/// Post-bootstrap Pingora [`BackgroundService`] executing strictly AFTER `BootstrapPrivilegeService`
/// and listener startup to activate Control Plane, Telemetry, PID files, and `sd_notify(READY=1)`.
struct PostBootstrapLifecycleService {
    config: NginoraConfig,
    prefix: PathBuf,
    pid_path: PathBuf,
    admin_enabled: bool,
    upgrade_mode: bool,
    sd_notify: SdNotify,
    orchestrator: Arc<SignalOrchestrator>,
    coordinator: Arc<ControlPlaneCoordinator>,
    compiler: SnapshotCompiler,
    telemetry: Arc<TelemetryHandle>,
    acme_http01_map: Http01ChallengeMap,
    acme_manager_slot: Arc<OnceLock<Arc<AcmeManager>>>,
    acme_wake_slot: Arc<OnceLock<Arc<tokio::sync::Notify>>>,
    init_slots: Mutex<PostBootstrapInitSlots>,
    pid_guard_slot: Arc<Mutex<Option<PidFileGuard>>>,
    pid_handoff_flag: Arc<AtomicBool>,
}

#[async_trait]
impl BackgroundService for PostBootstrapLifecycleService {
    async fn start_with_ready_notifier(
        &self,
        mut shutdown: ShutdownWatch,
        notifier: ServiceReadyNotifier,
    ) {
        let current_pid = std::process::id();

        // 1. CRITICAL (`NGN-SEC-012`, `NGN-SEC-014`): Complete POSIX privilege drop IMMEDIATELY
        // after Pingora binds privileged ports and STRICTLY BEFORE opening logs, PID files,
        // MetricsServer, Admin UDS, ACME directories, or emitting `READY=1`.
        // Fail closed (terminate process non-zero) if privilege drop fails in ANY mode!
        match enforce_privilege_drop_or_abort(&self.config, &self.prefix) {
            Ok(outcome) => {
                tracing::debug!(?outcome, "verified post-bind process privilege state");
            }
            Err(err) => {
                tracing::error!(
                    error = %err,
                    "FATAL: privilege drop failed; refusing to serve traffic with elevated privileges"
                );
                let _ = self.sd_notify.notify_stopping();
                std::process::exit(1);
            }
        }

        self.telemetry
            .metrics
            .set_snapshot_epoch(self.orchestrator.active_snapshot().epoch);

        let (maybe_activator, maybe_reopen_rx, maybe_access_reload_rx, maybe_acme_renew_rx) =
            match self.init_slots.lock() {
                Ok(mut g) => (
                    g.telemetry_activator.take(),
                    g.reopen_rx.take(),
                    g.access_log_reload_rx.take(),
                    g.acme_renew_rx.take(),
                ),
                Err(_) => (None, None, None, None),
            };

        if let Some(err_log) = self.telemetry.error_log()
            && let Err(err) = err_log.reconfigure(&self.config.main.error_log, Some(&self.prefix))
        {
            tracing::error!(error = %err, "failed to open configured error_log target");
        }

        // 2. Activate deferred disk `access_log` (`O_NOFOLLOW` + `0640`) and OTLP/HTTP background
        // exporter now that privileges have been dropped (`NGN-SEC-061`).
        let mut otlp_exporter_handle = None;
        if let Some(activator) = maybe_activator {
            match activator
                .activate(&self.telemetry, Some(&self.prefix), shutdown.clone())
                .await
            {
                Ok(handle) => {
                    otlp_exporter_handle = handle;
                }
                Err(err) => {
                    tracing::error!(
                        error = %err,
                        "failed to activate telemetry access_log / OTLP exporter pipeline"
                    );
                }
            }
        }

        // 3. Write/claim PID file atomically under the target unprivileged user (`NGN-SEC-031`).
        if !self.config.main.daemon || self.upgrade_mode {
            match PidFileGuard::create(self.pid_path.clone(), current_pid) {
                Ok(guard) => {
                    if let Ok(mut slot) = self.pid_guard_slot.lock() {
                        *slot = Some(guard);
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        pid_file = %self.pid_path.display(),
                        error = %err,
                        "could not write PID file (continuing in unprivileged/foreground mode)"
                    );
                }
            }
        }

        // 4. Bind semaphore-gated Prometheus `/metrics` scrape listener if `metrics {}` is present
        //    (during Tier-2 upgrades, asynchronously retry transient `AddrInUse` while the draining
        //    predecessor exits after `CLOSE_TIMEOUT`, without blocking `sd_notify` readiness).
        if let Some(ref metrics_cfg) = self.config.metrics {
            match MetricsServer::bind(metrics_cfg, Arc::clone(&self.telemetry.metrics)).await {
                Ok(metrics_srv) => {
                    let metrics_shutdown = shutdown.clone();
                    tokio::spawn(async move {
                        let _ = metrics_srv.serve(metrics_shutdown).await;
                    });
                }
                Err(TelemetryError::Io(io_err))
                    if self.upgrade_mode && io_err.kind() == std::io::ErrorKind::AddrInUse =>
                {
                    let retry_cfg = metrics_cfg.clone();
                    let retry_registry = Arc::clone(&self.telemetry.metrics);
                    let mut retry_shutdown = shutdown.clone();
                    tracing::debug!(
                        listen = %retry_cfg.listen,
                        "Prometheus metrics listener busy during Tier-2 upgrade; retrying in background"
                    );
                    tokio::spawn(async move {
                        const MAX_UPGRADE_BIND_ATTEMPTS: usize = 40;
                        const UPGRADE_RETRY_INTERVAL: Duration = Duration::from_millis(200);

                        for _ in 0..MAX_UPGRADE_BIND_ATTEMPTS {
                            tokio::select! {
                                changed = retry_shutdown.changed() => {
                                    if changed.is_err() || *retry_shutdown.borrow() {
                                        return;
                                    }
                                }
                                () = tokio::time::sleep(UPGRADE_RETRY_INTERVAL) => {}
                            }
                            match MetricsServer::bind(&retry_cfg, Arc::clone(&retry_registry)).await
                            {
                                Ok(metrics_srv) => {
                                    let _ = metrics_srv.serve(retry_shutdown).await;
                                    return;
                                }
                                Err(TelemetryError::Io(retry_io))
                                    if retry_io.kind() == std::io::ErrorKind::AddrInUse =>
                                {
                                    continue;
                                }
                                Err(retry_err) => {
                                    tracing::error!(
                                        listen = %retry_cfg.listen,
                                        error = %retry_err,
                                        "failed to bind Prometheus metrics scrape listener"
                                    );
                                    return;
                                }
                            }
                        }
                        tracing::error!(
                            listen = %retry_cfg.listen,
                            "timed out waiting to bind Prometheus metrics scrape listener after Tier-2 upgrade"
                        );
                    });
                }
                Err(err) => {
                    tracing::error!(
                        listen = %metrics_cfg.listen,
                        error = %err,
                        "failed to bind Prometheus metrics scrape listener"
                    );
                }
            }
        }

        // 5. Launch isolated 2-thread Control Plane Admin API runtime sharing the SINGLE unified
        // `ControlPlaneCoordinator` (`NGN-SEC-015`).
        let isolated_admin: Option<IsolatedAdminRuntime> = if self.admin_enabled {
            match spawn_isolated_admin_runtime_with_upgrade(
                Arc::clone(&self.coordinator),
                self.upgrade_mode,
            ) {
                Ok(rt) => Some(rt),
                Err(err) => {
                    tracing::error!(
                        error = %err,
                        "failed to start isolated nginora-admin runtime"
                    );
                    None
                }
            }
        } else {
            None
        };

        // 5b. Spawn cluster state synchronizer (`cluster {}`) when configured alongside Admin API.
        let cluster_sync_handle = if self.config.cluster.is_some() && self.admin_enabled {
            let sync_client = ClusterSyncClient::new(Arc::clone(&self.coordinator));
            Some(sync_client.spawn(shutdown.clone()))
        } else {
            None
        };

        // 6. Initialize Automated TLS (`AcmeManager` + `RenewalScheduler` + ALPN-01 bridge) when
        // `acme {}` or `acme on;` virtual hosts are configured (`NGN-SEC-061`).
        let mut acme_renewal_handle: Option<RenewalHandle> = None;
        let mut alpn_bridge_handle: Option<tokio::task::JoinHandle<()>> = None;
        let mut manual_renew_worker: Option<tokio::task::JoinHandle<()>> = None;

        if self.config.acme.is_some() || !extract_acme_domain_groups(&self.config).is_empty() {
            let resolved_cfg = resolve_acme_storage_in_config(&self.config, &self.prefix);
            let alpn01_map = Alpn01ChallengeMap::new();
            let sink =
                build_cert_store_update_sink(self.compiler.clone(), Arc::clone(&self.telemetry));
            let mut builder = AcmeManagerBuilder::from_nginora_config(&resolved_cfg)
                .with_http01_map(self.acme_http01_map.clone())
                .with_alpn01_map(alpn01_map.clone())
                .with_update_sink(sink);
            if let Ok(transport) = ReqwestDnsHttpTransport::try_new() {
                builder = builder.with_dns_http_transport(Arc::new(transport));
            }
            if let Some(ref acme_cfg) = resolved_cfg.acme {
                builder =
                    builder.with_dns01_config(Dns01ProviderConfig::from_acme_config(acme_cfg));
            }

            match build_dns01_provider_from_env_and_config(&resolved_cfg) {
                Ok(Some(dns_provider)) => {
                    builder = builder.with_dns01_provider(dns_provider);
                }
                Ok(None) => {}
                Err(err) => {
                    tracing::error!(error = %err, "failed to configure ACME DNS-01 provider");
                }
            }

            let manager = Arc::new(builder.build());
            let _ = self.acme_manager_slot.set(Arc::clone(&manager));

            alpn_bridge_handle = Some(spawn_alpn01_cert_store_bridge(
                alpn01_map,
                self.compiler.clone(),
                shutdown.clone(),
            ));

            let scheduler = RenewalScheduler::new(Arc::clone(&manager), RenewalConfig::default());
            let handle = scheduler.spawn();
            acme_renewal_handle = Some(handle);

            if let Some(mut renew_rx) = maybe_acme_renew_rx {
                let mgr_for_manual = Arc::clone(&manager);
                let telem_for_manual = Arc::clone(&self.telemetry);
                let mut worker_shutdown = shutdown.clone();
                let wake_notify = Arc::new(tokio::sync::Notify::new());
                let _ = self.acme_wake_slot.set(Arc::clone(&wake_notify));
                let wake_rx = Arc::clone(&wake_notify);

                manual_renew_worker = Some(tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            changed = worker_shutdown.changed() => {
                                if changed.is_err() || *worker_shutdown.borrow() {
                                    break;
                                }
                            }
                            () = wake_rx.notified() => {
                                let now_unix = SystemTime::now()
                                    .duration_since(UNIX_EPOCH)
                                    .map_or(0_i64, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
                                let _ = mgr_for_manual.reconcile_all_at(now_unix).await;
                            }
                            maybe_domain = renew_rx.recv() => {
                                let Some(domain) = maybe_domain else {
                                    break;
                                };
                                if let Err(err) = mgr_for_manual.renew_domain_now(&domain).await {
                                    telem_for_manual
                                        .metrics
                                        .record_acme_renewal_error(&domain, "manual");
                                    tracing::warn!(domain = %domain, error = %err, "manual ACME renewal failed");
                                }
                            }
                        }
                    }
                }));
            }
        }

        // 7. Notify systemd (`READY=1` or `MAINPID=<pid>\nREADY=1`) strictly AFTER privilege drop
        // and Control Plane / Observability readiness!
        if self.upgrade_mode {
            let _ = self.sd_notify.notify_mainpid_ready(current_pid);
        } else {
            let _ = self.sd_notify.notify_ready();
        }

        notifier.notify_ready();

        // 8. Serve SIGUSR1 log-reopen & SIGHUP scoped access_log reload events until shutdown.
        let access_reload_task = maybe_access_reload_rx.map(|mut rx| {
            let telem = Arc::clone(&self.telemetry);
            let prefix = self.prefix.clone();
            let mut sd = shutdown.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        changed = sd.changed() => {
                            if changed.is_err() || *sd.borrow() {
                                break;
                            }
                        }
                        maybe_cfg = rx.recv() => {
                            let Some(next_cfg) = maybe_cfg else {
                                break;
                            };
                            if let Err(err) = telem.reconfigure_access_logs(&next_cfg, Some(&prefix)).await {
                                tracing::error!(error = %err, "failed to reconfigure scoped access_log pipelines");
                            }
                        }
                    }
                }
            })
        });

        if let Some(mut rx) = maybe_reopen_rx {
            loop {
                tokio::select! {
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                    maybe_reopen = rx.recv() => {
                        match maybe_reopen {
                            Some(()) => {
                                if let Err(err) = self.telemetry.reopen_logs().await {
                                    tracing::error!(error = %err, "failed to reopen telemetry access_log files");
                                }
                                if let Some(err_log) = self.telemetry.error_log()
                                    && let Err(err) = err_log.reopen()
                                {
                                    tracing::error!(error = %err, "failed to reopen error_log file");
                                }
                            }
                            None => {
                                let _ = shutdown.changed().await;
                                break;
                            }
                        }
                    }
                }
            }
        } else {
            let _ = shutdown.changed().await;
        }

        // 9. Cleanly stop background tasks, flush access logs & OTLP spans, stop isolated
        // Admin API, and preserve PID file ownership on Tier-2 handoff.
        if let Some(ct) = cluster_sync_handle {
            ct.abort();
        }
        if let Some(at) = access_reload_task {
            at.abort();
        }
        if let Some(rh) = acme_renewal_handle {
            let _ = rh.shutdown().await;
        }
        if let Some(ab) = alpn_bridge_handle {
            ab.abort();
        }
        if let Some(mw) = manual_renew_worker {
            mw.abort();
        }
        let _ = self.telemetry.shutdown_logs().await;
        if let Some(otlp_handle) = otlp_exporter_handle {
            let _ = tokio::time::timeout(Duration::from_secs(2), otlp_handle).await;
        }

        if let Some(admin_rt) = isolated_admin {
            let _ = tokio::task::spawn_blocking(move || admin_rt.shutdown_and_join()).await;
        }

        if self.pid_handoff_flag.load(Ordering::Acquire)
            && let Ok(slot) = self.pid_guard_slot.lock()
            && let Some(guard) = slot.as_ref()
        {
            guard.mark_handed_off();
        }
    }
}

/// Initializes structured `tracing` subscriber once per process, returning an [`ErrorLogHandle`]
/// for dynamic filter reload and `SIGUSR1` reopening.
pub fn init_tracing(cfg: &NginoraConfig) {
    let _ = init_tracing_with_error_log(cfg);
}

fn init_tracing_with_error_log(cfg: &NginoraConfig) -> Option<ErrorLogHandle> {
    // Initialize with `stderr` pre-fork so zero root-owned log files are opened before Pingora
    // drops privileges; `PostBootstrapLifecycleService` immediately reconfigures the target.
    let pre_fork_cfg = ErrorLogConfig {
        target: "stderr".to_owned(),
        level: cfg.main.error_log.level.clone(),
    };
    if let Ok(handle) = ErrorLogHandle::init_global(&pre_fork_cfg, None, true) {
        return Some(handle);
    }

    let default_level = match cfg.main.error_log.level.as_str() {
        "debug" => "debug",
        "info" | "notice" => "info",
        "warn" => "warn",
        "error" | "crit" | "alert" | "emerg" => "error",
        _ => "info",
    };

    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_level));

    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_writer(std::io::stderr)
        .try_init();
    None
}

#[derive(Default)]
struct ParsedPromStats {
    total_http_requests: u64,
    status_2xx: u64,
    status_3xx: u64,
    status_4xx: u64,
    status_5xx: u64,
    status_other: u64,
    cache_by_zone: HashMap<String, (u64, u64, u64)>,
}

fn extract_prom_label<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("{key}=\"");
    let start = line.find(&needle)?.checked_add(needle.len())?;
    let rest = line.get(start..)?;
    let end = rest.find('"')?;
    rest.get(..end)
}

fn parse_stats_from_prometheus(text: &str) -> ParsedPromStats {
    let mut out = ParsedPromStats::default();
    for line in text.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        if line.starts_with("nginora_http_requests_total{") {
            let Some(val_str) = line.rsplit_once(' ').map(|(_, v)| v.trim()) else {
                continue;
            };
            let count = val_str
                .parse::<f64>()
                .ok()
                .map_or(0, |f| if f.is_sign_positive() { f as u64 } else { 0 });
            out.total_http_requests = out.total_http_requests.saturating_add(count);
            match extract_prom_label(line, "status_class") {
                Some("2xx") => out.status_2xx = out.status_2xx.saturating_add(count),
                Some("3xx") => out.status_3xx = out.status_3xx.saturating_add(count),
                Some("4xx") => out.status_4xx = out.status_4xx.saturating_add(count),
                Some("5xx") => out.status_5xx = out.status_5xx.saturating_add(count),
                _ => out.status_other = out.status_other.saturating_add(count),
            }
        } else if line.starts_with("nginora_cache_requests_total{") {
            let Some(val_str) = line.rsplit_once(' ').map(|(_, v)| v.trim()) else {
                continue;
            };
            let count = val_str
                .parse::<f64>()
                .ok()
                .map_or(0, |f| if f.is_sign_positive() { f as u64 } else { 0 });
            if let Some(zone) = extract_prom_label(line, "zone") {
                let entry = out
                    .cache_by_zone
                    .entry(zone.to_owned())
                    .or_insert((0, 0, 0));
                match extract_prom_label(line, "status") {
                    Some("HIT") | Some("REVALIDATED") => {
                        entry.0 = entry.0.saturating_add(count);
                    }
                    Some("MISS") | Some("EXPIRED") => {
                        entry.1 = entry.1.saturating_add(count);
                    }
                    _ => {
                        entry.2 = entry.2.saturating_add(count);
                    }
                }
            }
        }
    }
    out
}

fn resolve_h3_loopback_addr(cfg: &NginoraConfig) -> (SocketAddr, bool) {
    let normalize_bind = |addr: SocketAddr| -> SocketAddr {
        match addr {
            SocketAddr::V4(v4) if v4.ip().is_unspecified() => {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), v4.port())
            }
            SocketAddr::V6(v6) if v6.ip().is_unspecified() => {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), v6.port())
            }
            other => other,
        }
    };
    let mut fallback: Option<(SocketAddr, bool)> = None;
    for srv in &cfg.http.servers {
        for l in &srv.listens {
            if l.quic || l.addr.starts_with("unix:") {
                continue;
            }
            if let Ok(sock) = l.addr.parse::<SocketAddr>() {
                let norm = normalize_bind(sock);
                if !l.ssl {
                    return (norm, false);
                }
                if fallback.is_none() {
                    fallback = Some((norm, true));
                }
            }
        }
    }
    fallback.unwrap_or_else(|| (SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 80), false))
}

fn collect_quic_listen_addrs(cfg: &NginoraConfig) -> Result<Vec<SocketAddr>, CliError> {
    let mut addrs = Vec::new();
    for srv in &cfg.http.servers {
        for l in &srv.listens {
            if l.quic {
                let parsed: SocketAddr = l.addr.parse().map_err(|e| {
                    CliError::Validation(format!("invalid QUIC listen address '{}': {e}", l.addr))
                })?;
                if !addrs.contains(&parsed) {
                    addrs.push(parsed);
                }
            }
        }
    }
    Ok(addrs)
}

/// Bootstraps and runs the Pingora Data Plane + Control Plane server process using
/// [`NginoraSignalWatch`].
///
/// Strictly preserves POSIX fork-safety: NO Tokio runtime or worker thread pool is spawned prior
/// to `Server::run(RunArgs)`, allowing Pingora's `ServerConf::daemon` to daemonize cleanly before
/// service runtimes start (`AGENTS.md` §7, `docs/HOT_RELOAD_AND_LIFECYCLE.md` §5).
pub fn run_server_process(cli: &Cli) -> Result<(), CliError> {
    let startup_binary_path = crate::lifecycle::resolve_startup_binary_path();
    let conf_path = cli.resolved_config_path();
    let mut validated = load_and_validate_blocking(
        &conf_path,
        &cli.prefix,
        cli.global_directives.as_deref(),
        cli.strict,
    )?;

    if cli.daemon_mode {
        validated.config.main.daemon = true;
    }

    let error_log_handle = init_tracing_with_error_log(&validated.config);

    // 1. Load optional ACME HTTP-01 challenge seed map and hardened `0600` RuntimeOverlay
    let acme_http01_map = load_acme_http01_seed_from_env()?;

    let overlay_path = OverlayHandoff::resolve_handoff_path(&validated.config, &cli.prefix);
    let is_ephemeral_upgrade_file = validated
        .config
        .admin_api
        .as_ref()
        .and_then(|a| a.overlay_state_file.as_ref())
        .is_none();
    let initial_overlay = OverlayHandoff::load_optional(
        &overlay_path,
        cli.upgrade_mode && is_ephemeral_upgrade_file,
    )?
    .unwrap_or_default();

    // 2. Construct fork-safe pre-runtime TelemetryHandle + deferred post-drop activator
    // (`NGN-SEC-061`: zero background threads or root-owned files opened pre-fork!)
    let (telemetry_raw, telemetry_activator) =
        TelemetryHandle::prepare_pre_runtime(&validated.config)
            .map_err(|e| CliError::Io(format!("failed to initialize telemetry pipeline: {e}")))?;
    if let Some(el) = error_log_handle {
        telemetry_raw.attach_error_log(el);
    }
    let telemetry = Arc::new(telemetry_raw);

    let engine = ProxyRuntimeEngine::bootstrap(
        1,
        &validated.config,
        &initial_overlay,
        Arc::clone(&telemetry),
        acme_http01_map.clone(),
    )
    .map_err(|e| CliError::Validation(format!("failed to compile initial proxy snapshot: {e}")))?;

    // NGN-SEC-037 & NGN-SEC-054: Load static TLS certs with `0o077` non-symlink enforcement and
    // `Zeroizing<Vec<u8>>` private key scrubbing!
    engine
        .compiler
        .reload_certificates_with_prefix_sync(&validated.config, Some(&cli.prefix))
        .map_err(|err| CliError::Validation(err.to_string()))?;

    // 3. Construct the SINGLE unified `ControlPlaneCoordinator` shared between `AdminServer` AND
    // `SignalOrchestrator` (`NGN-SEC-015`, `NGN-SEC-042` — zero sync disk I/O in constructor!).
    let sd_notify = SdNotify::from_env();
    let pid_handoff_flag = Arc::new(AtomicBool::new(false));
    let pid_guard_slot: Arc<Mutex<Option<PidFileGuard>>> = Arc::new(Mutex::new(None));
    let (reopen_tx, reopen_rx) = mpsc::channel(8);
    let (access_reload_tx, access_reload_rx) = mpsc::channel(8);
    let (acme_renew_tx, acme_renew_rx) = mpsc::channel(32);
    let acme_manager_slot = Arc::new(OnceLock::new());
    let acme_wake_slot = Arc::new(OnceLock::new());

    let stream_snapshot_sw = if let Some(ref stream_cfg) = validated.config.stream
        && !stream_cfg.servers.is_empty()
    {
        Some(Arc::new(ArcSwap::from_pointee(
            CompiledStreamSnapshot::compile_with_maps(
                stream_cfg,
                &validated.config.http.maps,
                Some(&initial_overlay),
                1,
            )
            .with_upstream_deny_cidrs(validated.config.http.upstream_deny_cidrs.clone()),
        )))
    } else {
        None
    };

    let quic_addrs = collect_quic_listen_addrs(&validated.config)?;
    let http3_cert_store_sw = if !quic_addrs.is_empty() {
        let store = Http3CertStore::new();
        store
            .reload_from_nginora_config(&validated.config, Some(&cli.prefix))
            .map_err(|e| CliError::Validation(format!("failed to load HTTP/3 certs: {e}")))?;
        Some(Arc::new(ArcSwap::from_pointee(store)))
    } else {
        None
    };

    let admin_enabled = validated.config.admin_api.is_some();
    let resolved_admin = validated
        .config
        .admin_api
        .as_ref()
        .map_or_else(AdminApiConfig::default, |cfg| {
            resolve_admin_config_paths(cfg, &cli.prefix)
        });

    let mut hooks_builder = ProxyAdminRuntimeHooks::from_init(ProxyAdminHooksInit {
        compiler: engine.compiler.clone(),
        snapshot: Arc::clone(&engine.snapshot),
        telemetry: Arc::clone(&telemetry),
        active_requests: Arc::clone(&engine.active_requests),
        prefix: cli.prefix.clone(),
        global_directives: cli.global_directives.clone(),
        strict: cli.strict,
        acme_manager: Arc::clone(&acme_manager_slot),
        acme_renew_tx,
        acme_wake: Arc::clone(&acme_wake_slot),
    })
    .with_access_log_reload_tx(access_reload_tx);
    if let Some(ref ss) = stream_snapshot_sw {
        hooks_builder = hooks_builder.with_stream_snapshot(Arc::clone(ss));
    }
    if let Some(ref h3_cs) = http3_cert_store_sw {
        hooks_builder = hooks_builder.with_http3_cert_store(Arc::clone(h3_cs));
    }
    let hooks = Arc::new(hooks_builder);

    let coordinator = Arc::new(ControlPlaneCoordinator::with_hooks_and_overlay(
        Arc::clone(&engine.snapshot),
        resolved_admin,
        Some(conf_path.clone()),
        initial_overlay,
        hooks,
    ));

    let mut orch_opts = OrchestratorOptions::new(conf_path, cli.prefix.clone());
    orch_opts.binary_path = startup_binary_path;
    orch_opts.global_directives = cli.global_directives.clone();
    orch_opts.strict = cli.strict;

    let orchestrator = SignalOrchestrator::with_admin_coordinator(
        orch_opts,
        Arc::clone(&coordinator),
        sd_notify.clone(),
        Arc::clone(&pid_handoff_flag),
        Arc::new(TelemetryLogReopenBridge { reopen_tx }),
    );

    // 4. Construct Pingora Server, register Bootstrap + HTTP + Stream + HTTP/3 + Health/DNS + Lifecycle
    let pingora_opt = build_pingora_opt(cli.upgrade_mode, cli.daemon_mode);
    let mut pingora_conf = build_pingora_server_conf(&validated.config, &cli.prefix);
    let keepalive_sum: usize = validated
        .config
        .http
        .upstreams
        .values()
        .filter_map(|u| u.keepalive)
        .sum();
    if keepalive_sum > 0 {
        pingora_conf.upstream_keepalive_pool_size =
            pingora_conf.upstream_keepalive_pool_size.max(keepalive_sum);
    }
    let pid_path = resolve_prefix_path(&cli.prefix, &validated.config.main.pid);

    let mut server = Server::new_with_opt_and_conf(Some(pingora_opt), pingora_conf);
    let bootstrap_handle = server.bootstrap_as_a_service();
    let priv_drop_svc = background_service(
        "Nginora Bootstrap Privilege Drop",
        BootstrapPrivilegeService {
            config: validated.config.clone(),
            prefix: cli.prefix.clone(),
            sd_notify: sd_notify.clone(),
        },
    );
    let priv_drop_handle = server.add_service(priv_drop_svc);
    priv_drop_handle.add_dependency(&bootstrap_handle);

    let attached_services = engine
        .attach_to_pingora_server(&mut server)
        .map_err(|e| CliError::Io(format!("failed to attach proxy listeners: {e}")))?;
    for handle in attached_services
        .listener_handles
        .iter()
        .chain(attached_services.background_handles.iter())
    {
        handle.add_dependency(&priv_drop_handle);
    }

    let mut extra_listener_handles = Vec::new();
    if let Some(ss) = stream_snapshot_sw {
        let stream_svc = StreamProxyService::new(ss);
        let stream_handle = server.add_service(stream_svc);
        stream_handle.add_dependency(&priv_drop_handle);
        extra_listener_handles.push(stream_handle);
    }
    if let Some(h3_cs) = http3_cert_store_sw {
        let (h3_loopback_addr, h3_loopback_tls) = resolve_h3_loopback_addr(&validated.config);
        let h3_backend =
            Arc::new(LoopbackHttp1Backend::new(h3_loopback_addr).with_tls(h3_loopback_tls));
        let h3_svc = Http3Service::new(quic_addrs, h3_cs, h3_backend);
        let h3_handle = server.add_service(h3_svc);
        h3_handle.add_dependency(&priv_drop_handle);
        extra_listener_handles.push(h3_handle);
    }

    let lifecycle_svc = background_service(
        "Nginora Post-Bootstrap Lifecycle",
        PostBootstrapLifecycleService {
            config: validated.config,
            prefix: cli.prefix.clone(),
            pid_path,
            admin_enabled,
            upgrade_mode: cli.upgrade_mode,
            sd_notify,
            orchestrator: Arc::clone(&orchestrator),
            coordinator,
            compiler: engine.compiler.clone(),
            telemetry,
            acme_http01_map,
            acme_manager_slot,
            acme_wake_slot,
            init_slots: Mutex::new(PostBootstrapInitSlots {
                telemetry_activator: Some(telemetry_activator),
                reopen_rx: Some(reopen_rx),
                access_log_reload_rx: Some(access_reload_rx),
                acme_renew_rx: Some(acme_renew_rx),
            }),
            pid_guard_slot: Arc::clone(&pid_guard_slot),
            pid_handoff_flag,
        },
    );
    let lifecycle_handle = server.add_service(lifecycle_svc);
    lifecycle_handle.add_dependency(&priv_drop_handle);
    lifecycle_handle.add_dependencies(&attached_services.listener_handles);
    lifecycle_handle.add_dependencies(&extra_listener_handles);

    let signal_watch = NginoraSignalWatch::new(orchestrator);
    let run_args = RunArgs {
        shutdown_signal: Box::new(signal_watch),
    };

    // Enters Pingora's pre-Tokio daemonize (if `daemon on;`) -> listener bind -> fail-closed
    // privilege drop -> Control Plane & Observability activation -> signal loop -> graceful drain!
    server.run(run_args);

    // Explicitly drop PID guard after Pingora finishes draining all runtimes.
    if let Ok(mut slot) = pid_guard_slot.lock() {
        let _ = slot.take();
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nginora_config::compile_from_str;

    type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

    #[test]
    fn collect_quic_listen_addrs_deduplicates_quic_listeners() -> TestResult {
        let conf = r#"
            http {
                server {
                    listen 0.0.0.0:443 quic reuseport;
                    listen 0.0.0.0:443 ssl;
                    server_name a.example.com;
                    location / { return 200 "a"; }
                }
                server {
                    listen 0.0.0.0:443 quic;
                    server_name b.example.com;
                    location / { return 200 "b"; }
                }
            }
        "#;
        let compiled = compile_from_str(conf).map_err(|d| format!("compile failed: {d:?}"))?;
        let quic_addrs = collect_quic_listen_addrs(&compiled.config)?;
        assert_eq!(quic_addrs.len(), 1);
        assert_eq!(quic_addrs.first().map(SocketAddr::port), Some(443));
        Ok(())
    }

    #[tokio::test]
    async fn runtime_hooks_stats_sample_and_waf_reload_work() -> TestResult {
        let conf = r#"
            http {
                proxy_cache_path /tmp/nginora_cli_runtime_test_cache keys_zone=mycache:2m max_size=16m;
                server {
                    listen 127.0.0.1:18200;
                    server_name runtime.example.com;
                    location / {
                        return 200 "ok";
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
            Arc::clone(&telemetry),
            Http01ChallengeMap::new(),
        )?;

        let (_acme_tx, _acme_rx) = mpsc::channel(4);
        let hooks = ProxyAdminRuntimeHooks::from_init(ProxyAdminHooksInit {
            compiler: engine.compiler.clone(),
            snapshot: Arc::clone(&engine.snapshot),
            telemetry,
            active_requests: Arc::clone(&engine.active_requests),
            prefix: PathBuf::from("."),
            global_directives: None,
            strict: false,
            acme_manager: Arc::new(OnceLock::new()),
            acme_renew_tx: _acme_tx,
            acme_wake: Arc::new(OnceLock::new()),
        });

        let snap = engine.snapshot.load_full();
        let sample = hooks.stats_sample(&snap);
        assert_eq!(sample.active_connections, 0);
        assert_eq!(sample.cache_zones.len(), 1);

        let waf_reload_res = hooks.reload_waf_rules(&snap);
        assert!(
            waf_reload_res.is_ok(),
            "unexpected error: {waf_reload_res:?}"
        );
        Ok(())
    }
}
