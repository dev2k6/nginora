//! Lock-free shared upstream connection pools, 5 Nginx/Pingora load-balancing algorithms,
//! passive + active health checks (`tcp`, `http`, `https`, `grpc`), and TTL-aware async DNS
//! service discovery (`hickory-resolver`) with stale-on-error and SSRF CIDR guards.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr as InetSocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use crossbeam_utils::CachePadded;
use hickory_resolver::TokioResolver;
use hickory_resolver::config::{NameServerConfig, ResolverConfig, ResolverOpts};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use ipnet::IpNet;
use nginora_config::{
    DnsResolverConfig, DynamicUpstreamServer, HealthCheckConfig, HealthCheckType, LbAlgorithm,
    RuntimeOverlay, ServerOverrideState, UpstreamConfig, UpstreamServerConfig,
    UpstreamServerOverride,
};
use pingora_core::protocols::l4::socket::SocketAddr as PingoraSocketAddr;
use pingora_core::server::ShutdownWatch;
use pingora_core::services::background::BackgroundService;
use pingora_ketama::{Bucket as KetamaBucket, Continuum as KetamaContinuum};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Monotonic process reference instant for lock-free `AtomicU64` millisecond timestamps.
fn monotonic_ms(epoch_instant: Instant) -> u64 {
    let elapsed = epoch_instant.elapsed().as_millis();
    u64::try_from(elapsed).unwrap_or(u64::MAX)
}

/// Compact lock-free health probe error code avoiding `Mutex<Option<String>>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ProbeErrorKind {
    /// No error.
    None = 0,
    /// Connection timed out.
    Timeout = 1,
    /// TCP connection refused or reset.
    ConnectFailed = 2,
    /// HTTP status outside `expect_status` range.
    UnexpectedStatus = 3,
    /// HTTP body missing `expect_body` substring.
    BodyMismatch = 4,
    /// gRPC health status not `SERVING`.
    GrpcNotServing = 5,
    /// Passive proxy failure threshold reached (`max_fails`).
    PassiveCircuitOpen = 6,
}

impl ProbeErrorKind {
    const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Timeout,
            2 => Self::ConnectFailed,
            3 => Self::UnexpectedStatus,
            4 => Self::BodyMismatch,
            5 => Self::GrpcNotServing,
            6 => Self::PassiveCircuitOpen,
            _ => Self::None,
        }
    }

    /// Static description emitted in `GET /v1/upstreams` (`last_error`).
    #[must_use]
    pub const fn as_message(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Timeout => Some("health probe timed out"),
            Self::ConnectFailed => Some("connection failed"),
            Self::UnexpectedStatus => Some("unexpected HTTP status code"),
            Self::BodyMismatch => Some("expected response body substring not found"),
            Self::GrpcNotServing => Some("gRPC health check returned non-SERVING"),
            Self::PassiveCircuitOpen => Some("passive max_fails threshold exceeded"),
        }
    }
}

/// Upstream & DNS resolution errors.
#[derive(Debug, Error)]
pub enum UpstreamError {
    /// No healthy peers available in upstream cluster.
    #[error("no healthy upstream peers available in '{0}'")]
    NoHealthyPeers(String),
    /// DNS lookup failed for dynamic upstream host.
    #[error("DNS resolution failed for '{host}': {message}")]
    DnsFailed {
        /// Hostname queried.
        host: String,
        /// Error reason.
        message: String,
    },
    /// Resolved IP blocked by `upstream_deny_cidrs` SSRF policy.
    #[error("upstream address '{ip}' for host '{host}' blocked by upstream_deny_cidrs SSRF policy")]
    SsrfDenied {
        /// Hostname queried.
        host: String,
        /// Denied IP address.
        ip: IpAddr,
    },
    /// Invalid peer address format.
    #[error("invalid upstream peer address '{0}'")]
    InvalidAddress(String),
}

/// Public per-server runtime state serialized by `GET /v1/upstreams`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpstreamServerStateView {
    /// Configured or discovered peer address.
    pub addr: String,
    /// Effective configured weight.
    pub weight: u32,
    /// Administrative state (`active`, `drain`, `down`).
    pub state: ServerOverrideState,
    /// Health classification (`"healthy"`, `"unhealthy"`).
    pub health: String,
    /// Live active in-flight connections across all Tokio workers.
    pub active_connections: u64,
    /// Whether this server is a backup peer.
    pub backup: bool,
    /// Last active probe latency in milliseconds, if measured.
    pub last_check_latency_ms: Option<f64>,
    /// Last health error description, if unhealthy.
    pub last_error: Option<String>,
}

/// Public summary of an upstream cluster serialized by `GET /v1/upstreams`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpstreamSummaryView {
    /// Upstream cluster name.
    pub name: String,
    /// Load-balancing algorithm identifier.
    pub algorithm: String,
    /// Runtime state of each peer in the cluster.
    pub servers: Vec<UpstreamServerStateView>,
}

/// Detailed view of a single upstream cluster serialized by `GET /v1/upstreams/{name}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpstreamDetailView {
    /// Upstream cluster name.
    pub name: String,
    /// Load-balancing algorithm identifier.
    pub algorithm: String,
    /// Runtime state of each peer in the cluster.
    pub servers: Vec<UpstreamServerStateView>,
    /// Remaining DNS TTL in seconds for resolved peers, if applicable.
    pub dns_ttl_remaining_secs: Option<u64>,
    /// Whether active background health probing is configured.
    pub active_health_check_enabled: bool,
}

/// Lock-free atomic runtime state for a single backend peer.
pub struct PeerRuntime {
    /// Original address string (`"10.0.1.5:8080"`, `"unix:/run/app.sock"`, or `"api.local:8080"`).
    pub addr_str: String,
    /// Parsed Pingora socket address (TCP/IPv4/IPv6 or Unix Domain Socket).
    pub socket_addr: Option<PingoraSocketAddr>,
    /// Inet address if TCP/IP (used for Ketama ring and active probes).
    pub inet_addr: Option<InetSocketAddr>,
    /// Configured base weight (`>= 1`).
    pub weight: u32,
    /// Backup flag (`backup`).
    pub backup: bool,
    /// Administrative operational state (`Active`, `Drain`, `Down`).
    pub admin_state: ServerOverrideState,
    /// Maximum concurrent connections (`max_conns`), `None` if unlimited.
    pub max_conns: Option<u32>,
    /// Passive failure threshold (`max_fails`; `0` disables passive ejection).
    pub max_fails: u32,
    /// Passive failure window and ejection duration (`fail_timeout`).
    pub fail_timeout_ms: u64,
    /// Optional linear weight ramp-up duration after recovery (`slow_start`).
    pub slow_start_ms: Option<u64>,
    /// Reference instant for monotonic timestamps.
    clock_origin: Instant,

    // --- Cache-line isolated hot-path atomics ---
    active_conns: CachePadded<AtomicUsize>,
    active_healthy: CachePadded<AtomicBool>,
    passive_fails: CachePadded<AtomicU32>,
    passive_window_start_ms: CachePadded<AtomicU64>,
    passive_unhealthy_until_ms: CachePadded<AtomicU64>,
    consecutive_ok: CachePadded<AtomicU32>,
    consecutive_err: CachePadded<AtomicU32>,
    recovered_at_ms: CachePadded<AtomicU64>,
    last_check_latency_us: CachePadded<AtomicU64>,
    last_error: CachePadded<AtomicU8>,
}

impl std::fmt::Debug for PeerRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerRuntime")
            .field("addr_str", &self.addr_str)
            .field("weight", &self.weight)
            .field("backup", &self.backup)
            .field("admin_state", &self.admin_state)
            .field("healthy", &self.is_healthy())
            .finish()
    }
}

impl PeerRuntime {
    /// Builds a [`PeerRuntime`] from IR config and optional administrative overlay state.
    #[must_use]
    pub fn from_config(
        cfg: &UpstreamServerConfig,
        override_weight: Option<u32>,
        override_state: Option<ServerOverrideState>,
        resolved_inet: Option<InetSocketAddr>,
        clock_origin: Instant,
    ) -> Self {
        let weight = override_weight.unwrap_or(cfg.weight).max(1);
        let admin_state = if cfg.down {
            ServerOverrideState::Down
        } else {
            override_state.unwrap_or(ServerOverrideState::Active)
        };

        let (socket_addr, inet_addr) = if let Some(inet) = resolved_inet {
            (Some(PingoraSocketAddr::Inet(inet)), Some(inet))
        } else {
            parse_peer_socket_addr(&cfg.addr)
        };

        Self {
            addr_str: resolved_inet.map_or_else(|| cfg.addr.clone(), |sa| sa.to_string()),
            socket_addr,
            inet_addr,
            weight,
            backup: cfg.backup,
            admin_state,
            max_conns: cfg.max_conns,
            max_fails: cfg.max_fails,
            fail_timeout_ms: cfg.fail_timeout.millis.max(1000),
            slow_start_ms: cfg.slow_start.map(|d| d.millis).filter(|&m| m > 0),
            clock_origin,
            active_conns: CachePadded::new(AtomicUsize::new(0)),
            active_healthy: CachePadded::new(AtomicBool::new(!cfg.down)),
            passive_fails: CachePadded::new(AtomicU32::new(0)),
            passive_window_start_ms: CachePadded::new(AtomicU64::new(0)),
            passive_unhealthy_until_ms: CachePadded::new(AtomicU64::new(0)),
            consecutive_ok: CachePadded::new(AtomicU32::new(0)),
            consecutive_err: CachePadded::new(AtomicU32::new(0)),
            recovered_at_ms: CachePadded::new(AtomicU64::new(0)),
            last_check_latency_us: CachePadded::new(AtomicU64::new(0)),
            last_error: CachePadded::new(AtomicU8::new(ProbeErrorKind::None as u8)),
        }
    }

    /// Returns `true` if this peer is administratively `Active` AND passes both active and passive
    /// health checks.
    #[must_use]
    pub fn is_healthy(&self) -> bool {
        if self.admin_state != ServerOverrideState::Active || self.socket_addr.is_none() {
            return false;
        }
        if !self.active_healthy.load(Ordering::Acquire) {
            return false;
        }
        let until = self.passive_unhealthy_until_ms.load(Ordering::Acquire);
        if until == 0 {
            return true;
        }
        let now = monotonic_ms(self.clock_origin);
        if now >= until {
            // Half-open recovery window reached: clear circuit so a probe request is admitted,
            // and arm the `slow_start` recovery clock if configured.
            if self
                .passive_unhealthy_until_ms
                .compare_exchange(until, 0, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                self.passive_fails.store(0, Ordering::Release);
                if self.slow_start_ms.is_some() {
                    self.recovered_at_ms.store(now.max(1), Ordering::Release);
                }
            }
            true
        } else {
            false
        }
    }

    /// Computes effective weight accounting for `slow_start` linear ramp-up after recovery.
    #[must_use]
    pub fn effective_weight(&self) -> u32 {
        let base = self.weight.max(1);
        let Some(ramp_ms) = self.slow_start_ms else {
            return base;
        };
        let rec = self.recovered_at_ms.load(Ordering::Acquire);
        if rec == 0 {
            return base;
        }
        let elapsed = monotonic_ms(self.clock_origin).saturating_sub(rec);
        if elapsed >= ramp_ms {
            return base;
        }
        let scaled = u64::from(base).saturating_mul(elapsed) / ramp_ms.max(1);
        u32::try_from(scaled).unwrap_or(base).clamp(1, base)
    }

    /// Current live active connections on this peer.
    #[must_use]
    pub fn active_connections(&self) -> usize {
        self.active_conns.load(Ordering::Relaxed)
    }

    /// Attempts to acquire a connection slot on this peer, enforcing `max_conns` atomically.
    pub fn try_acquire_conn(self: &Arc<Self>) -> Option<ActiveConnGuard> {
        match self.max_conns {
            None => {
                self.active_conns.fetch_add(1, Ordering::Relaxed);
                Some(ActiveConnGuard {
                    peer: Arc::clone(self),
                })
            }
            Some(limit) => {
                let cap = limit as usize;
                let mut current = self.active_conns.load(Ordering::Relaxed);
                loop {
                    if current >= cap {
                        return None;
                    }
                    match self.active_conns.compare_exchange_weak(
                        current,
                        current + 1,
                        Ordering::AcqRel,
                        Ordering::Relaxed,
                    ) {
                        Ok(_) => {
                            return Some(ActiveConnGuard {
                                peer: Arc::clone(self),
                            });
                        }
                        Err(actual) => current = actual,
                    }
                }
            }
        }
    }

    /// Records a passive upstream connect/read failure (`max_fails` / `fail_timeout`).
    pub fn record_passive_failure(&self) {
        if self.max_fails == 0 {
            return;
        }
        let now = monotonic_ms(self.clock_origin);
        let win_start = self.passive_window_start_ms.load(Ordering::Acquire);
        if win_start == 0 || now.saturating_sub(win_start) > self.fail_timeout_ms {
            self.passive_window_start_ms.store(now, Ordering::Release);
            self.passive_fails.store(1, Ordering::Release);
            if self.max_fails <= 1 {
                self.trip_passive_circuit(now);
            }
        } else {
            let fails = self.passive_fails.fetch_add(1, Ordering::AcqRel) + 1;
            if fails >= self.max_fails {
                self.trip_passive_circuit(now);
            }
        }
    }

    fn trip_passive_circuit(&self, now_ms: u64) {
        self.passive_unhealthy_until_ms.store(
            now_ms.saturating_add(self.fail_timeout_ms),
            Ordering::Release,
        );
        self.last_error
            .store(ProbeErrorKind::PassiveCircuitOpen as u8, Ordering::Release);
    }

    /// Records a successful proxied response, resetting passive failure streak.
    pub fn record_passive_success(&self) {
        if self.passive_fails.load(Ordering::Relaxed) != 0 {
            self.passive_fails.store(0, Ordering::Release);
        }
        if self.passive_unhealthy_until_ms.load(Ordering::Relaxed) != 0 {
            self.passive_unhealthy_until_ms.store(0, Ordering::Release);
            self.recovered_at_ms
                .store(monotonic_ms(self.clock_origin).max(1), Ordering::Release);
        }
    }

    /// Records an active health probe outcome, enforcing `rise` and `fall` state transitions.
    pub fn record_active_probe(
        &self,
        result: Result<Duration, ProbeErrorKind>,
        rise: u32,
        fall: u32,
    ) {
        match result {
            Ok(latency) => {
                let us = u64::try_from(latency.as_micros()).unwrap_or(u64::MAX);
                self.last_check_latency_us.store(us, Ordering::Release);
                self.consecutive_err.store(0, Ordering::Release);
                let ok_streak = self.consecutive_ok.fetch_add(1, Ordering::AcqRel) + 1;
                if ok_streak >= rise.max(1) {
                    let was_healthy = self.active_healthy.swap(true, Ordering::AcqRel);
                    self.last_error
                        .store(ProbeErrorKind::None as u8, Ordering::Release);
                    if !was_healthy {
                        self.recovered_at_ms
                            .store(monotonic_ms(self.clock_origin).max(1), Ordering::Release);
                    }
                }
            }
            Err(kind) => {
                self.consecutive_ok.store(0, Ordering::Release);
                self.last_error.store(kind as u8, Ordering::Release);
                let err_streak = self.consecutive_err.fetch_add(1, Ordering::AcqRel) + 1;
                if err_streak >= fall.max(1) {
                    self.active_healthy.store(false, Ordering::Release);
                }
            }
        }
    }

    /// Builds a serializable [`UpstreamServerStateView`] snapshot for Admin API & metrics.
    #[must_use]
    pub fn view(&self) -> UpstreamServerStateView {
        let healthy = self.is_healthy();
        let lat_us = self.last_check_latency_us.load(Ordering::Acquire);
        let last_check_latency_ms = (lat_us > 0).then(|| (lat_us as f64) / 1000.0);
        let err_kind = ProbeErrorKind::from_u8(self.last_error.load(Ordering::Acquire));
        UpstreamServerStateView {
            addr: self.addr_str.clone(),
            weight: self.weight,
            state: self.admin_state,
            health: if healthy {
                "healthy".to_owned()
            } else {
                "unhealthy".to_owned()
            },
            active_connections: self.active_connections() as u64,
            backup: self.backup,
            last_check_latency_ms,
            last_error: if healthy {
                None
            } else {
                err_kind.as_message().map(str::to_owned)
            },
        }
    }

    /// Prometheus `nginora_upstream_health_status` gauge value (`1.0` healthy, `0.5` drain, `0.0` unhealthy/down).
    #[must_use]
    pub fn prometheus_health_value(&self) -> f64 {
        match self.admin_state {
            ServerOverrideState::Drain => 0.5,
            ServerOverrideState::Down => 0.0,
            ServerOverrideState::Active => {
                if self.is_healthy() {
                    1.0
                } else {
                    0.0
                }
            }
        }
    }
}

/// RAII guard decrementing [`PeerRuntime`]'s active connection counter on drop.
#[derive(Debug)]
pub struct ActiveConnGuard {
    peer: Arc<PeerRuntime>,
}

impl ActiveConnGuard {
    /// Borrows the selected [`PeerRuntime`].
    #[must_use]
    pub fn peer(&self) -> &Arc<PeerRuntime> {
        &self.peer
    }
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.peer.active_conns.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Parses an upstream server address string (`127.0.0.1:8080`, `[::1]:8080`, or `unix:/path`)
/// into Pingora's `SocketAddr`. Unresolved DNS hostnames return `(None, None)` until resolved.
#[must_use]
pub fn parse_peer_socket_addr(raw: &str) -> (Option<PingoraSocketAddr>, Option<InetSocketAddr>) {
    let trimmed = raw.trim();
    #[cfg(unix)]
    if let Some(uds_path) = trimmed.strip_prefix("unix:") {
        if let Ok(uds) = std::os::unix::net::SocketAddr::from_pathname(uds_path) {
            return (Some(PingoraSocketAddr::Unix(uds)), None);
        }
        return (None, None);
    }
    if let Ok(inet) = trimmed.parse::<InetSocketAddr>() {
        return (Some(PingoraSocketAddr::Inet(inet)), Some(inet));
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        let inet = InetSocketAddr::new(ip, 80);
        return (Some(PingoraSocketAddr::Inet(inet)), Some(inet));
    }
    (None, None)
}

/// Immutable compiled peer set + Smooth Weighted Round-Robin schedule + Ketama continuum.
/// Swapped atomically via [`ArcSwap`] when DNS service discovery updates resolved IPs.
struct PeerSet {
    primaries: Box<[Arc<PeerRuntime>]>,
    backups: Box<[Arc<PeerRuntime>]>,
    /// Precomputed Nginx Smooth Weighted Round-Robin index sequence over `primaries`.
    swrr_schedule: Box<[u16]>,
    /// Precomputed Smooth Weighted Round-Robin index sequence over `backups`.
    backup_swrr_schedule: Box<[u16]>,
    /// Consistent hashing ring (`hash ... consistent;`) over primary Inet peers.
    ketama_ring: Option<KetamaContinuum>,
    /// Map from InetSocketAddr back to primary index for Ketama lookup.
    inet_to_primary: BTreeMap<InetSocketAddr, usize>,
}

impl PeerSet {
    fn build(peers: Vec<Arc<PeerRuntime>>, build_ketama: bool) -> Self {
        let mut primaries = Vec::new();
        let mut backups = Vec::new();
        for p in peers {
            if p.backup {
                backups.push(p);
            } else {
                primaries.push(p);
            }
        }

        let swrr_schedule = build_smooth_wrr_schedule(&primaries);
        let backup_swrr_schedule = build_smooth_wrr_schedule(&backups);

        let mut inet_to_primary = BTreeMap::new();
        let ketama_ring = if build_ketama {
            let total_weight = primaries.iter().fold(0_u64, |total, peer| {
                total.saturating_add(u64::from(peer.weight.max(1)))
            });
            if total_weight > nginora_config::MAX_CONSISTENT_HASH_TOTAL_WEIGHT {
                // Snapshot compilation rejects this configuration. Keep this public constructor
                // panic-free if called directly with an unvalidated config.
                None
            } else {
                let mut buckets = Vec::new();
                for (idx, peer) in primaries.iter().enumerate() {
                    if let Some(inet) = peer.inet_addr
                        && peer.admin_state == ServerOverrideState::Active
                    {
                        inet_to_primary.entry(inet).or_insert(idx);
                        buckets.push(KetamaBucket::new(inet, peer.weight.max(1)));
                    }
                }
                (!buckets.is_empty()).then(|| KetamaContinuum::new(&buckets))
            }
        } else {
            None
        };

        Self {
            primaries: primaries.into_boxed_slice(),
            backups: backups.into_boxed_slice(),
            swrr_schedule,
            backup_swrr_schedule,
            ketama_ring,
            inet_to_primary,
        }
    }
}

/// Precomputes one exact Nginx Smooth Weighted Round-Robin period (normalized by GCD and capped
/// at 4,096 slots) so runtime selection executes in $O(1)$ via a single atomic `fetch_add`.
fn build_smooth_wrr_schedule(peers: &[Arc<PeerRuntime>]) -> Box<[u16]> {
    if peers.is_empty() {
        return Box::new([]);
    }
    let weights: Vec<u32> = peers.iter().map(|p| p.weight.max(1)).collect();
    let mut divisor = weights.first().copied().unwrap_or(1);
    for &w in &weights {
        divisor = gcd_u32(divisor, w);
    }
    let divisor = divisor.max(1);

    let mut scaled: Vec<i64> = weights
        .iter()
        .map(|&w| i64::from((w / divisor).max(1)))
        .collect();
    let total: i64 = scaled.iter().sum();
    if total > 4096 {
        let factor = ((total + 4095) / 4096).max(1);
        for w in &mut scaled {
            *w = (*w / factor).max(1);
        }
    }
    let period = usize::try_from(scaled.iter().sum::<i64>().max(1)).unwrap_or(1);
    let total_weight: i64 = scaled.iter().sum();

    let mut current = vec![0_i64; peers.len()];
    let mut schedule = Vec::with_capacity(period);

    for _ in 0..period {
        let mut best_idx: usize = 0;
        let mut best_val = i64::MIN;
        for (idx, cur) in current.iter_mut().enumerate() {
            let eff = scaled.get(idx).copied().unwrap_or(1);
            *cur = cur.saturating_add(eff);
            if *cur > best_val {
                best_val = *cur;
                best_idx = idx;
            }
        }
        if let Some(slot) = current.get_mut(best_idx) {
            *slot = slot.saturating_sub(total_weight);
        }
        if let Ok(idx16) = u16::try_from(best_idx) {
            schedule.push(idx16);
        }
    }
    schedule.into_boxed_slice()
}

const fn gcd_u32(mut a: u32, mut b: u32) -> u32 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

/// Context passed into [`UpstreamPool::select_peer`] for hash/sticky/retry decisions.
pub struct PeerSelectInput<'a> {
    /// Trusted client IP (used by `ip_hash`).
    pub client_ip: Option<IpAddr>,
    /// Evaluated hash key bytes (used by `hash <expr> [consistent];`).
    pub hash_key: Option<&'a [u8]>,
    /// Peer address strings already attempted during this request (`proxy_next_upstream`).
    pub attempted_addrs: &'a [String],
}

/// Shared cross-thread upstream cluster runtime.
pub struct UpstreamPool {
    /// Cluster name (`upstream <name>`).
    pub name: String,
    /// Configured IR definition (retained to detect unchanged upstreams on reload).
    pub config: UpstreamConfig,
    /// Load-balancing algorithm.
    pub algorithm: LbAlgorithm,
    /// Lock-free active peer set (atomically updated on DNS refresh).
    peer_set: ArcSwap<PeerSet>,
    /// Unresolved hostname templates `(server_cfg, host, port)` managed by `DnsDiscoveryService`.
    dns_targets: Vec<(UpstreamServerConfig, String, u16)>,
    /// Active `RuntimeOverlay` server overrides retained across DNS discovery refreshes.
    server_overrides: BTreeMap<String, UpstreamServerOverride>,
    /// Active `RuntimeOverlay` dynamic servers retained across DNS discovery refreshes.
    dynamic_servers: Vec<DynamicUpstreamServer>,
    /// Monotonic round-robin & PRNG cursor.
    rr_cursor: CachePadded<AtomicUsize>,
    /// Remaining DNS TTL in seconds (for `GET /v1/upstreams/{name}`).
    dns_ttl_secs: AtomicU64,
    /// Monotonic clock origin for timestamps.
    clock_origin: Instant,
}

impl std::fmt::Debug for UpstreamPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpstreamPool")
            .field("name", &self.name)
            .field("algorithm", &self.algorithm)
            .finish()
    }
}

impl UpstreamPool {
    /// Compiles an [`UpstreamPool`] from `UpstreamConfig` and `RuntimeOverlay`.
    #[must_use]
    pub fn from_config(
        cfg: &UpstreamConfig,
        overlay: &RuntimeOverlay,
        has_dns_resolver: bool,
        clock_origin: Instant,
    ) -> Self {
        let overrides = overlay.server_overrides.get(&cfg.name);
        let dyn_servers = overlay.dynamic_servers.get(&cfg.name);

        let mut peers = Vec::with_capacity(cfg.servers.len());
        let mut dns_targets = Vec::new();

        for srv in &cfg.servers {
            let ov = overrides.and_then(|m| m.get(&srv.addr));
            let peer = Arc::new(PeerRuntime::from_config(
                srv,
                ov.and_then(|o| o.weight),
                ov.map(|o| o.state),
                None,
                clock_origin,
            ));
            if peer.socket_addr.is_none()
                && (srv.resolve || has_dns_resolver)
                && let Some((host, port)) = split_host_port(&srv.addr, 80)
            {
                dns_targets.push((srv.clone(), host, port));
            }
            peers.push(peer);
        }

        if let Some(dynamic_list) = dyn_servers {
            for dyn_srv in dynamic_list {
                let synth = UpstreamServerConfig {
                    addr: dyn_srv.addr.clone(),
                    weight: dyn_srv.weight.max(1),
                    backup: dyn_srv.backup,
                    ..UpstreamServerConfig::default()
                };
                let ov = overrides.and_then(|m| m.get(&dyn_srv.addr));
                peers.push(Arc::new(PeerRuntime::from_config(
                    &synth,
                    ov.and_then(|o| o.weight),
                    ov.map(|o| o.state),
                    None,
                    clock_origin,
                )));
            }
        }

        let build_ketama = matches!(
            cfg.lb,
            LbAlgorithm::Hash {
                consistent: true,
                ..
            }
        );
        let set = PeerSet::build(peers, build_ketama);

        Self {
            name: cfg.name.clone(),
            config: cfg.clone(),
            algorithm: cfg.lb.clone(),
            peer_set: ArcSwap::from_pointee(set),
            dns_targets,
            server_overrides: overrides.cloned().unwrap_or_default(),
            dynamic_servers: dyn_servers.cloned().unwrap_or_default(),
            rr_cursor: CachePadded::new(AtomicUsize::new(0)),
            dns_ttl_secs: AtomicU64::new(0),
            clock_origin,
        }
    }

    /// Returns `true` if this upstream has hostname targets requiring background DNS resolution.
    #[must_use]
    pub fn has_dns_targets(&self) -> bool {
        !self.dns_targets.is_empty()
    }

    /// Borrows the DNS targets `(server_cfg, hostname, port)` for `DnsDiscoveryService`.
    #[must_use]
    pub fn dns_targets(&self) -> &[(UpstreamServerConfig, String, u16)] {
        &self.dns_targets
    }

    /// Snapshot of all current peers (primary + backup) for health probing and Admin API views.
    #[must_use]
    pub fn all_peers(&self) -> Vec<Arc<PeerRuntime>> {
        let guard = self.peer_set.load();
        let mut out = Vec::with_capacity(guard.primaries.len() + guard.backups.len());
        out.extend(guard.primaries.iter().cloned());
        out.extend(guard.backups.iter().cloned());
        out
    }

    /// Total active in-flight connections summed across all peers in this upstream.
    #[must_use]
    pub fn total_active_connections(&self) -> usize {
        let guard = self.peer_set.load();
        guard
            .primaries
            .iter()
            .chain(guard.backups.iter())
            .map(|p| p.active_connections())
            .sum()
    }

    /// Atomically merges freshly resolved DNS peers while preserving static peers, active
    /// `RuntimeOverlay` `server_overrides` / `dynamic_servers`, and warm health state.
    pub fn update_resolved_dns_peers(
        &self,
        resolved_by_host: &BTreeMap<(String, u16), Vec<InetSocketAddr>>,
        ttl_secs: u64,
    ) {
        let current = self.peer_set.load();
        let mut existing_by_addr: BTreeMap<String, Arc<PeerRuntime>> = BTreeMap::new();
        for p in current.primaries.iter().chain(current.backups.iter()) {
            existing_by_addr.insert(p.addr_str.clone(), Arc::clone(p));
        }

        let mut next_peers: Vec<Arc<PeerRuntime>> = Vec::new();
        // Retain static peers that already had valid socket_addr and weren't unresolved hostnames
        for srv in &self.config.servers {
            let (sock, _) = parse_peer_socket_addr(&srv.addr);
            if sock.is_some() {
                if let Some(existing) = existing_by_addr.get(&srv.addr) {
                    next_peers.push(Arc::clone(existing));
                } else {
                    let ov = self.server_overrides.get(&srv.addr);
                    next_peers.push(Arc::new(PeerRuntime::from_config(
                        srv,
                        ov.and_then(|o| o.weight),
                        ov.map(|o| o.state),
                        None,
                        self.clock_origin,
                    )));
                }
            }
        }

        for (srv_cfg, host, port) in &self.dns_targets {
            if let Some(addrs) = resolved_by_host.get(&(host.clone(), *port)) {
                for &inet in addrs {
                    let key = inet.to_string();
                    if let Some(existing) = existing_by_addr.get(&key) {
                        next_peers.push(Arc::clone(existing));
                    } else {
                        // Preserve per-IP override if present, else fall back to hostname template override
                        let ov = self
                            .server_overrides
                            .get(&key)
                            .or_else(|| self.server_overrides.get(&srv_cfg.addr));
                        next_peers.push(Arc::new(PeerRuntime::from_config(
                            srv_cfg,
                            ov.and_then(|o| o.weight),
                            ov.map(|o| o.state),
                            Some(inet),
                            self.clock_origin,
                        )));
                    }
                }
            }
        }

        // Preserve overlay dynamic_servers across DNS refreshes
        for dyn_srv in &self.dynamic_servers {
            if let Some(existing) = existing_by_addr.get(&dyn_srv.addr) {
                next_peers.push(Arc::clone(existing));
            } else {
                let synth = UpstreamServerConfig {
                    addr: dyn_srv.addr.clone(),
                    weight: dyn_srv.weight.max(1),
                    backup: dyn_srv.backup,
                    ..UpstreamServerConfig::default()
                };
                let ov = self.server_overrides.get(&dyn_srv.addr);
                next_peers.push(Arc::new(PeerRuntime::from_config(
                    &synth,
                    ov.and_then(|o| o.weight),
                    ov.map(|o| o.state),
                    None,
                    self.clock_origin,
                )));
            }
        }

        if !next_peers.is_empty() {
            let build_ketama = matches!(
                self.algorithm,
                LbAlgorithm::Hash {
                    consistent: true,
                    ..
                }
            );
            let new_set = PeerSet::build(next_peers, build_ketama);
            self.peer_set.store(Arc::new(new_set));
            self.dns_ttl_secs.store(ttl_secs, Ordering::Release);
        }
    }

    /// Selects a healthy peer and acquires an [`ActiveConnGuard`] in lock-free $O(k)$ time.
    ///
    /// Automatically skips unhealthy, `Down`, `Drain`, `max_conns`-saturated, and previously
    /// attempted peers, falling back to `backup` peers when no primary peer is available.
    #[must_use]
    pub fn select_peer(&self, input: &PeerSelectInput<'_>) -> Option<ActiveConnGuard> {
        let guard = self.peer_set.load();

        if let Some(conn) = self.select_from_tier(
            &guard.primaries,
            &guard.swrr_schedule,
            guard.ketama_ring.as_ref(),
            &guard.inet_to_primary,
            input,
        ) {
            return Some(conn);
        }

        self.select_from_tier(
            &guard.backups,
            &guard.backup_swrr_schedule,
            None,
            &BTreeMap::new(),
            input,
        )
    }

    fn select_from_tier(
        &self,
        peers: &[Arc<PeerRuntime>],
        schedule: &[u16],
        ketama: Option<&KetamaContinuum>,
        inet_to_idx: &BTreeMap<InetSocketAddr, usize>,
        input: &PeerSelectInput<'_>,
    ) -> Option<ActiveConnGuard> {
        if peers.is_empty() {
            return None;
        }

        let is_eligible = |peer: &Arc<PeerRuntime>| -> bool {
            peer.is_healthy() && !input.attempted_addrs.iter().any(|a| a == &peer.addr_str)
        };
        let any_slow_start = peers.iter().any(|p| p.effective_weight() < p.weight.max(1));

        match &self.algorithm {
            LbAlgorithm::WeightedRoundRobin => {
                if any_slow_start {
                    self.select_weighted_rr_dynamic(peers, &is_eligible)
                } else {
                    self.select_swrr(peers, schedule, &is_eligible)
                }
            }
            LbAlgorithm::LeastConn => {
                let mut best: Option<&Arc<PeerRuntime>> = None;
                let mut best_score = u64::MAX;
                let offset = self.rr_cursor.fetch_add(1, Ordering::Relaxed);
                for step in 0..peers.len() {
                    let idx = (offset.wrapping_add(step)) % peers.len();
                    if let Some(candidate) = peers.get(idx)
                        && is_eligible(candidate)
                    {
                        let active = candidate.active_connections() as u64;
                        let eff_w = u64::from(candidate.effective_weight().max(1));
                        let score = (active.saturating_add(1)).saturating_mul(1024) / eff_w;
                        if score < best_score {
                            best_score = score;
                            best = Some(candidate);
                        }
                    }
                }
                if let Some(winner) = best
                    && let Some(g) = winner.try_acquire_conn()
                {
                    return Some(g);
                }
                self.select_linear_fallback(peers, &is_eligible)
            }
            LbAlgorithm::IpHash => {
                let hash = compute_nginx_ip_hash(input.client_ip);
                if any_slow_start {
                    self.select_hashed_effective_weight(peers, hash, &is_eligible)
                } else {
                    self.select_hashed_index(peers, schedule, hash, &is_eligible)
                }
            }
            LbAlgorithm::Hash { consistent, .. } => {
                let key_bytes = input.hash_key.unwrap_or(b"");
                let hash = fnv1a_64(key_bytes);
                if *consistent && let Some(ring) = ketama {
                    let mut ring_idx = ring.node_idx(key_bytes);
                    let mut deferred: Option<&Arc<PeerRuntime>> = None;
                    for step in 0..peers.len().saturating_mul(4).max(8) {
                        if let Some(inet) = ring.get_addr(&mut ring_idx)
                            && let Some(&p_idx) = inet_to_idx.get(inet)
                            && let Some(peer) = peers.get(p_idx)
                            && is_eligible(peer)
                        {
                            let base_w = u64::from(peer.weight.max(1));
                            let eff_w = u64::from(peer.effective_weight().max(1));
                            if eff_w < base_w && (hash.wrapping_add(step as u64) % base_w) >= eff_w
                            {
                                if deferred.is_none() {
                                    deferred = Some(peer);
                                }
                                continue;
                            }
                            if let Some(g) = peer.try_acquire_conn() {
                                return Some(g);
                            }
                        }
                    }
                    if let Some(peer) = deferred
                        && let Some(g) = peer.try_acquire_conn()
                    {
                        return Some(g);
                    }
                }
                if any_slow_start {
                    self.select_hashed_effective_weight(peers, hash, &is_eligible)
                } else {
                    self.select_hashed_index(peers, schedule, hash, &is_eligible)
                }
            }
            LbAlgorithm::Random { two, least_conn } => {
                let seed = splitmix64(self.rr_cursor.fetch_add(1, Ordering::Relaxed) as u64);
                if !*two || peers.len() == 1 {
                    if let Some(g) = self.select_weighted_random(peers, seed, &is_eligible) {
                        return Some(g);
                    }
                    return self.select_linear_fallback(peers, &is_eligible);
                }
                let cand_a = self.pick_weighted_peer(peers, seed, None, &is_eligible);
                let cand_b = self.pick_weighted_peer(
                    peers,
                    splitmix64(seed.wrapping_add(1)),
                    cand_a.map(|(idx, _)| idx),
                    &is_eligible,
                );
                let preferred = match (cand_a.map(|(_, p)| p), cand_b.map(|(_, p)| p)) {
                    (Some(a), Some(b)) => {
                        if *least_conn {
                            let score_a = (a.active_connections() as u64 + 1) * 1024
                                / u64::from(a.effective_weight().max(1));
                            let score_b = (b.active_connections() as u64 + 1) * 1024
                                / u64::from(b.effective_weight().max(1));
                            if score_a <= score_b { Some(a) } else { Some(b) }
                        } else if a.effective_weight() >= b.effective_weight() {
                            Some(a)
                        } else {
                            Some(b)
                        }
                    }
                    (Some(a), None) => Some(a),
                    (None, Some(b)) => Some(b),
                    (None, None) => None,
                };
                if let Some(winner) = preferred
                    && let Some(g) = winner.try_acquire_conn()
                {
                    return Some(g);
                }
                self.select_linear_fallback(peers, &is_eligible)
            }
        }
    }

    fn select_weighted_rr_dynamic<F>(
        &self,
        peers: &[Arc<PeerRuntime>],
        is_eligible: &F,
    ) -> Option<ActiveConnGuard>
    where
        F: Fn(&Arc<PeerRuntime>) -> bool,
    {
        let total_eff: u64 = peers
            .iter()
            .filter(|p| is_eligible(p))
            .map(|p| u64::from(p.effective_weight().max(1)))
            .sum();
        if total_eff > 0 {
            let cursor = self.rr_cursor.fetch_add(1, Ordering::Relaxed) as u64;
            let target = cursor % total_eff;
            let mut acc = 0_u64;
            for peer in peers {
                if !is_eligible(peer) {
                    continue;
                }
                acc = acc.saturating_add(u64::from(peer.effective_weight().max(1)));
                if target < acc
                    && let Some(g) = peer.try_acquire_conn()
                {
                    return Some(g);
                }
            }
        }
        self.select_linear_fallback(peers, is_eligible)
    }

    fn select_hashed_effective_weight<F>(
        &self,
        peers: &[Arc<PeerRuntime>],
        hash: u64,
        is_eligible: &F,
    ) -> Option<ActiveConnGuard>
    where
        F: Fn(&Arc<PeerRuntime>) -> bool,
    {
        let total_eff: u64 = peers
            .iter()
            .map(|p| u64::from(p.effective_weight().max(1)))
            .sum();
        if total_eff > 0 && !peers.is_empty() {
            let target = hash % total_eff;
            let mut acc = 0_u64;
            let mut start_idx = 0_usize;
            for (idx, peer) in peers.iter().enumerate() {
                acc = acc.saturating_add(u64::from(peer.effective_weight().max(1)));
                if target < acc {
                    start_idx = idx;
                    break;
                }
            }
            for step in 0..peers.len() {
                let idx = (start_idx.wrapping_add(step)) % peers.len();
                if let Some(peer) = peers.get(idx)
                    && is_eligible(peer)
                    && let Some(g) = peer.try_acquire_conn()
                {
                    return Some(g);
                }
            }
        }
        self.select_linear_fallback(peers, is_eligible)
    }

    fn pick_weighted_peer<'a, F>(
        &self,
        peers: &'a [Arc<PeerRuntime>],
        seed: u64,
        exclude_idx: Option<usize>,
        is_eligible: &F,
    ) -> Option<(usize, &'a Arc<PeerRuntime>)>
    where
        F: Fn(&Arc<PeerRuntime>) -> bool,
    {
        let total_eff: u64 = peers
            .iter()
            .enumerate()
            .filter(|(idx, p)| Some(*idx) != exclude_idx && is_eligible(p))
            .map(|(_, p)| u64::from(p.effective_weight().max(1)))
            .sum();
        if total_eff == 0 {
            return None;
        }
        let target = seed % total_eff;
        let mut acc = 0_u64;
        for (idx, peer) in peers.iter().enumerate() {
            if Some(idx) == exclude_idx || !is_eligible(peer) {
                continue;
            }
            acc = acc.saturating_add(u64::from(peer.effective_weight().max(1)));
            if target < acc {
                return Some((idx, peer));
            }
        }
        None
    }

    fn select_weighted_random<F>(
        &self,
        peers: &[Arc<PeerRuntime>],
        seed: u64,
        is_eligible: &F,
    ) -> Option<ActiveConnGuard>
    where
        F: Fn(&Arc<PeerRuntime>) -> bool,
    {
        let (_, peer) = self.pick_weighted_peer(peers, seed, None, is_eligible)?;
        peer.try_acquire_conn()
    }

    fn select_swrr<F>(
        &self,
        peers: &[Arc<PeerRuntime>],
        schedule: &[u16],
        is_eligible: &F,
    ) -> Option<ActiveConnGuard>
    where
        F: Fn(&Arc<PeerRuntime>) -> bool,
    {
        if !schedule.is_empty() {
            let start = self.rr_cursor.fetch_add(1, Ordering::Relaxed);
            let max_probes = schedule.len().min(peers.len().saturating_mul(4).max(8));
            for step in 0..max_probes {
                let slot = (start.wrapping_add(step)) % schedule.len();
                if let Some(&peer_idx) = schedule.get(slot)
                    && let Some(peer) = peers.get(usize::from(peer_idx))
                    && is_eligible(peer)
                    && let Some(g) = peer.try_acquire_conn()
                {
                    return Some(g);
                }
            }
        }
        self.select_linear_fallback(peers, is_eligible)
    }

    fn select_hashed_index<F>(
        &self,
        peers: &[Arc<PeerRuntime>],
        schedule: &[u16],
        hash: u64,
        is_eligible: &F,
    ) -> Option<ActiveConnGuard>
    where
        F: Fn(&Arc<PeerRuntime>) -> bool,
    {
        if !schedule.is_empty() {
            let base = (hash as usize) % schedule.len();
            for step in 0..schedule.len() {
                let slot = (base.wrapping_add(step)) % schedule.len();
                if let Some(&peer_idx) = schedule.get(slot)
                    && let Some(peer) = peers.get(usize::from(peer_idx))
                    && is_eligible(peer)
                    && let Some(g) = peer.try_acquire_conn()
                {
                    return Some(g);
                }
            }
        }
        self.select_linear_fallback(peers, is_eligible)
    }

    fn select_linear_fallback<F>(
        &self,
        peers: &[Arc<PeerRuntime>],
        is_eligible: &F,
    ) -> Option<ActiveConnGuard>
    where
        F: Fn(&Arc<PeerRuntime>) -> bool,
    {
        let offset = self.rr_cursor.load(Ordering::Relaxed);
        for step in 0..peers.len() {
            let idx = (offset.wrapping_add(step)) % peers.len();
            if let Some(peer) = peers.get(idx)
                && is_eligible(peer)
                && let Some(g) = peer.try_acquire_conn()
            {
                return Some(g);
            }
        }
        None
    }

    /// Formats the algorithm label for Admin API responses.
    #[must_use]
    pub fn algorithm_name(&self) -> &'static str {
        match &self.algorithm {
            LbAlgorithm::WeightedRoundRobin => "weighted_round_robin",
            LbAlgorithm::LeastConn => "least_conn",
            LbAlgorithm::IpHash => "ip_hash",
            LbAlgorithm::Hash {
                consistent: true, ..
            } => "hash_consistent",
            LbAlgorithm::Hash {
                consistent: false, ..
            } => "hash",
            LbAlgorithm::Random { two: true, .. } => "random_two",
            LbAlgorithm::Random { two: false, .. } => "random",
        }
    }

    /// Builds [`UpstreamSummaryView`] for `GET /v1/upstreams`.
    #[must_use]
    pub fn summary_view(&self) -> UpstreamSummaryView {
        let servers = self.all_peers().iter().map(|p| p.view()).collect();
        UpstreamSummaryView {
            name: self.name.clone(),
            algorithm: self.algorithm_name().to_owned(),
            servers,
        }
    }

    /// Builds [`UpstreamDetailView`] for `GET /v1/upstreams/{name}`.
    #[must_use]
    pub fn detail_view(&self) -> UpstreamDetailView {
        let summary = self.summary_view();
        let ttl = self.dns_ttl_secs.load(Ordering::Acquire);
        UpstreamDetailView {
            name: summary.name,
            algorithm: summary.algorithm,
            servers: summary.servers,
            dns_ttl_remaining_secs: (ttl > 0).then_some(ttl),
            active_health_check_enabled: self.config.health_check.is_some(),
        }
    }
}

/// Computes Nginx-exact `ip_hash` over IPv4 `/24` prefix (first 3 octets!) or full 16-byte IPv6.
#[must_use]
pub fn compute_nginx_ip_hash(ip: Option<IpAddr>) -> u64 {
    let ip = ip.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let mut hash: u64 = 89;
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            // Nginx hashes strictly the /24 prefix (first 3 octets) for IPv4!
            for &b in octets.get(..3).unwrap_or(&octets) {
                hash = (hash.wrapping_mul(113).wrapping_add(u64::from(b))) % 6271;
            }
        }
        IpAddr::V6(v6) => {
            for b in v6.octets() {
                hash = (hash.wrapping_mul(113).wrapping_add(u64::from(b))) % 6271;
            }
        }
    }
    hash
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

const fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn split_host_port(raw: &str, default_port: u16) -> Option<(String, u16)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with("unix:") {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = if let Some(p_str) = after.strip_prefix(':') {
            p_str.parse::<u16>().ok()?
        } else {
            default_port
        };
        return Some((host.to_owned(), port));
    }
    if let Some((host, p_str)) = trimmed.rsplit_once(':')
        && !host.contains(':')
        && let Ok(port) = p_str.parse::<u16>()
    {
        return Some((host.to_owned(), port));
    }
    Some((trimmed.to_owned(), default_port))
}

/// Global shared registry of active [`UpstreamPool`]s reconciled across soft reloads.
#[derive(Debug)]
pub struct UpstreamRuntimeRegistry {
    /// Lock-free map of active upstream pools by name.
    pools: ArcSwap<BTreeMap<String, Arc<UpstreamPool>>>,
    /// Monotonic origin timestamp shared across peer state trackers.
    clock_origin: Instant,
}

impl Default for UpstreamRuntimeRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl UpstreamRuntimeRegistry {
    /// Creates an empty [`UpstreamRuntimeRegistry`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            pools: ArcSwap::from_pointee(BTreeMap::new()),
            clock_origin: Instant::now(),
        }
    }

    /// Reconciles `new_upstreams` + `overlay` against existing pools, reusing unchanged
    /// `Arc<UpstreamPool>` instances so warm connection gauges and health states survive Tier-1 reloads!
    pub fn reconcile(
        &self,
        new_upstreams: &BTreeMap<String, UpstreamConfig>,
        old_overlay: Option<&RuntimeOverlay>,
        new_overlay: &RuntimeOverlay,
        has_dns_resolver: bool,
    ) -> (Vec<Arc<UpstreamPool>>, BTreeMap<String, u32>) {
        let prev = self.pools.load();
        let mut next_map: BTreeMap<String, Arc<UpstreamPool>> = BTreeMap::new();
        let mut dense_vec: Vec<Arc<UpstreamPool>> = Vec::with_capacity(new_upstreams.len());
        let mut name_to_id: BTreeMap<String, u32> = BTreeMap::new();

        for (name, cfg) in new_upstreams {
            let overlay_unchanged = old_overlay.is_some_and(|old_ov| {
                old_ov.server_overrides.get(name) == new_overlay.server_overrides.get(name)
                    && old_ov.dynamic_servers.get(name) == new_overlay.dynamic_servers.get(name)
            });

            let pool = if let Some(existing) = prev.get(name)
                && &existing.config == cfg
                && overlay_unchanged
            {
                Arc::clone(existing)
            } else {
                Arc::new(UpstreamPool::from_config(
                    cfg,
                    new_overlay,
                    has_dns_resolver,
                    self.clock_origin,
                ))
            };

            let id = u32::try_from(dense_vec.len()).unwrap_or(u32::MAX);
            name_to_id.insert(name.clone(), id);
            dense_vec.push(Arc::clone(&pool));
            next_map.insert(name.clone(), pool);
        }

        self.pools.store(Arc::new(next_map));
        (dense_vec, name_to_id)
    }

    /// Looks up a live upstream pool by name (used by Admin API & background health checks).
    #[must_use]
    pub fn get(&self, name: &str) -> Option<Arc<UpstreamPool>> {
        self.pools.load().get(name).cloned()
    }

    /// Lists all active upstream pools.
    #[must_use]
    pub fn list_pools(&self) -> Vec<Arc<UpstreamPool>> {
        self.pools.load().values().cloned().collect()
    }

    /// Produces [`UpstreamSummaryView`]s for `GET /v1/upstreams`.
    #[must_use]
    pub fn summaries(&self) -> Vec<UpstreamSummaryView> {
        self.pools
            .load()
            .values()
            .map(|p| p.summary_view())
            .collect()
    }

    /// Produces [`UpstreamDetailView`] for `GET /v1/upstreams/{name}`.
    #[must_use]
    pub fn detail(&self, name: &str) -> Option<UpstreamDetailView> {
        self.pools.load().get(name).map(|p| p.detail_view())
    }
}

// ============================================================================
// Active Health Checker (TCP / HTTP / HTTPS / gRPC)
// ============================================================================

/// Executes a single non-blocking health probe against `peer` according to `hc`.
pub async fn probe_peer_once(
    peer: &PeerRuntime,
    hc: &HealthCheckConfig,
    http_client: &reqwest::Client,
) -> Result<Duration, ProbeErrorKind> {
    let Some(inet) = peer.inet_addr else {
        return Ok(Duration::ZERO);
    };
    let timeout = hc.timeout.as_duration().max(Duration::from_millis(50));
    let started = Instant::now();

    match hc.check_type {
        HealthCheckType::Tcp => {
            match tokio::time::timeout(timeout, tokio::net::TcpStream::connect(inet)).await {
                Ok(Ok(_stream)) => Ok(started.elapsed()),
                Ok(Err(_)) => Err(ProbeErrorKind::ConnectFailed),
                Err(_) => Err(ProbeErrorKind::Timeout),
            }
        }
        HealthCheckType::Http | HealthCheckType::Https => {
            let scheme = if hc.check_type == HealthCheckType::Https {
                "https"
            } else {
                "http"
            };
            let uri = hc.uri.as_deref().unwrap_or("/");
            let path = if uri.starts_with('/') {
                uri.to_owned()
            } else {
                format!("/{uri}")
            };
            let url = format!("{scheme}://{inet}{path}");
            let send_fut = http_client.get(url).timeout(timeout).send();
            let resp = match tokio::time::timeout(timeout, send_fut).await {
                Ok(Ok(r)) => r,
                Ok(Err(e)) if e.is_timeout() => return Err(ProbeErrorKind::Timeout),
                Ok(Err(_)) => return Err(ProbeErrorKind::ConnectFailed),
                Err(_) => return Err(ProbeErrorKind::Timeout),
            };
            let code = resp.status().as_u16();
            let (min_s, max_s) = hc.expect_status.unwrap_or((200, 299));
            if code < min_s || code > max_s {
                return Err(ProbeErrorKind::UnexpectedStatus);
            }
            if let Some(ref needle) = hc.expect_body {
                let body_bytes = match tokio::time::timeout(timeout, resp.bytes()).await {
                    Ok(Ok(b)) => b,
                    _ => return Err(ProbeErrorKind::BodyMismatch),
                };
                let text = String::from_utf8_lossy(&body_bytes);
                if !text.contains(needle.as_str()) {
                    return Err(ProbeErrorKind::BodyMismatch);
                }
            }
            Ok(started.elapsed())
        }
        HealthCheckType::Grpc => {
            let _ = http_client;
            probe_grpc_health(inet, timeout, started).await
        }
    }
}

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

fn push_h2_frame(out: &mut Vec<u8>, frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) {
    let len = payload.len();
    out.push(((len >> 16) & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push((len & 0xff) as u8);
    out.push(frame_type);
    out.push(flags);
    out.extend_from_slice(&(stream_id & 0x7fff_ffff).to_be_bytes());
    out.extend_from_slice(payload);
}

fn push_hpack_int(out: &mut Vec<u8>, prefix_bits: u8, prefix_mask: u8, mut val: usize) {
    let max_prefix = (1_usize << prefix_bits) - 1;
    if val < max_prefix {
        out.push(prefix_mask | (val as u8));
        return;
    }
    out.push(prefix_mask | (max_prefix as u8));
    val -= max_prefix;
    while val >= 128 {
        out.push(((val & 0x7f) as u8) | 0x80);
        val >>= 7;
    }
    out.push(val as u8);
}

fn push_hpack_str(out: &mut Vec<u8>, s: &[u8]) {
    push_hpack_int(out, 7, 0x00, s.len());
    out.extend_from_slice(s);
}

fn build_grpc_health_request_bytes(authority: &str) -> Vec<u8> {
    let mut headers = Vec::with_capacity(96);
    headers.push(0x83); // :method: POST (static 3)
    headers.push(0x86); // :scheme: http (static 6)
    push_hpack_int(&mut headers, 4, 0x00, 4); // :path (static 4)
    push_hpack_str(&mut headers, b"/grpc.health.v1.Health/Check");
    push_hpack_int(&mut headers, 4, 0x00, 1); // :authority (static 1)
    push_hpack_str(&mut headers, authority.as_bytes());
    push_hpack_int(&mut headers, 4, 0x00, 31); // content-type (static 31)
    push_hpack_str(&mut headers, b"application/grpc");
    headers.push(0x00); // te (literal name + value without indexing)
    push_hpack_str(&mut headers, b"te");
    push_hpack_str(&mut headers, b"trailers");

    let mut wire = Vec::with_capacity(H2_PREFACE.len() + 9 + 9 + headers.len() + 9 + 5);
    wire.extend_from_slice(H2_PREFACE);
    push_h2_frame(&mut wire, 0x04, 0x00, 0, &[]); // SETTINGS
    push_h2_frame(&mut wire, 0x01, 0x04, 1, &headers); // HEADERS (END_HEADERS)
    push_h2_frame(&mut wire, 0x00, 0x01, 1, &[0, 0, 0, 0, 0]); // DATA (END_STREAM + 5-byte gRPC frame)
    wire
}

const HPACK_STATIC_TABLE: &[(&str, &str)] = &[
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
];

const HPACK_HUFFMAN_CODES: [u32; 256] = [
    0x1ff8, 0x7fffd8, 0xfffffe2, 0xfffffe3, 0xfffffe4, 0xfffffe5, 0xfffffe6, 0xfffffe7, 0xfffffe8,
    0xffffea, 0x3ffffffc, 0xfffffe9, 0xfffffea, 0x3ffffffd, 0xfffffeb, 0xfffffec, 0xfffffed,
    0xfffffee, 0xfffffef, 0xffffff0, 0xffffff1, 0xffffff2, 0x3ffffffe, 0xffffff3, 0xffffff4,
    0xffffff5, 0xffffff6, 0xffffff7, 0xffffff8, 0xffffff9, 0xffffffa, 0xffffffb, 0x14, 0x3f8,
    0x3f9, 0xffa, 0x1ff9, 0x15, 0xf8, 0x7fa, 0x3fa, 0x3fb, 0xf9, 0x7fb, 0xfa, 0x16, 0x17, 0x18,
    0x0, 0x1, 0x2, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x5c, 0xfb, 0x7ffc, 0x20, 0xffb,
    0x3fc, 0x1ffa, 0x21, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
    0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0xfc, 0x73, 0xfd, 0x1ffb, 0x7fff0,
    0x1ffc, 0x3ffc, 0x22, 0x7ffd, 0x3, 0x23, 0x4, 0x24, 0x5, 0x25, 0x26, 0x27, 0x6, 0x74, 0x75,
    0x28, 0x29, 0x2a, 0x7, 0x2b, 0x76, 0x2c, 0x8, 0x9, 0x2d, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7ffe,
    0x7fc, 0x3ffd, 0x1ffd, 0xffffffc, 0xfffe6, 0x3fffd2, 0xfffe7, 0xfffe8, 0x3fffd3, 0x3fffd4,
    0x3fffd5, 0x7fffd9, 0x3fffd6, 0x7fffda, 0x7fffdb, 0x7fffdc, 0x7fffdd, 0x7fffde, 0xffffeb,
    0x7fffdf, 0xffffec, 0xffffed, 0x3fffd7, 0x7fffe0, 0xffffee, 0x7fffe1, 0x7fffe2, 0x7fffe3,
    0x7fffe4, 0x1fffdc, 0x3fffd8, 0x7fffe5, 0x3fffd9, 0x7fffe6, 0x7fffe7, 0xffffef, 0x3fffda,
    0x1fffdd, 0xfffe9, 0x3fffdb, 0x3fffdc, 0x7fffe8, 0x7fffe9, 0x1fffde, 0x7fffea, 0x3fffdd,
    0x3fffde, 0xfffff0, 0x1fffdf, 0x3fffdf, 0x7fffeb, 0x7fffec, 0x1fffe0, 0x1fffe1, 0x3fffe0,
    0x1fffe2, 0x7fffed, 0x3fffe1, 0x7fffee, 0x7fffef, 0xfffea, 0x3fffe2, 0x3fffe3, 0x3fffe4,
    0x7ffff0, 0x3fffe5, 0x3fffe6, 0x7ffff1, 0x3ffffe0, 0x3ffffe1, 0xfffeb, 0x7fff1, 0x3fffe7,
    0x7ffff2, 0x3fffe8, 0x1ffffec, 0x3ffffe2, 0x3ffffe3, 0x3ffffe4, 0x7ffffde, 0x7ffffdf,
    0x3ffffe5, 0xfffff1, 0x1ffffed, 0x7fff2, 0x1fffe3, 0x3ffffe6, 0x7ffffe0, 0x7ffffe1, 0x3ffffe7,
    0x7ffffe2, 0xfffff2, 0x1fffe4, 0x1fffe5, 0x3ffffe8, 0x3ffffe9, 0xffffffd, 0x7ffffe3, 0x7ffffe4,
    0x7ffffe5, 0xfffec, 0xfffff3, 0xfffed, 0x1fffe6, 0x3fffe9, 0x1fffe7, 0x1fffe8, 0x7ffff3,
    0x3fffea, 0x3fffeb, 0x1ffffee, 0x1ffffef, 0xfffff4, 0xfffff5, 0x3ffffea, 0x7ffff4, 0x3ffffeb,
    0x7ffffe6, 0x3ffffec, 0x3ffffed, 0x7ffffe7, 0x7ffffe8, 0x7ffffe9, 0x7ffffea, 0x7ffffeb,
    0xffffffe, 0x7ffffec, 0x7ffffed, 0x7ffffee, 0x7ffffef, 0x7fffff0, 0x3ffffee,
];

const HPACK_HUFFMAN_LENGTHS: [u8; 256] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5,
    5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6,
    6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22,
    23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22,
    21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20,
    22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19,
    21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22,
    22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
];

fn decode_hpack_huffman(raw: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(raw.len() * 2);
    let mut acc: u32 = 0;
    let mut bits: u8 = 0;
    for &byte in raw {
        for shift in (0..8).rev() {
            acc = (acc << 1) | u32::from((byte >> shift) & 1);
            bits = bits.saturating_add(1);
            if bits > 30 {
                return None;
            }
            if bits >= 5 {
                let mut matched = None;
                for sym in 0..256_usize {
                    if HPACK_HUFFMAN_LENGTHS.get(sym) == Some(&bits)
                        && HPACK_HUFFMAN_CODES.get(sym) == Some(&acc)
                    {
                        matched = Some(sym as u8);
                        break;
                    }
                }
                if let Some(b) = matched {
                    out.push(b);
                    acc = 0;
                    bits = 0;
                }
            }
        }
    }
    if bits > 7 || (bits > 0 && acc != (1_u32 << bits) - 1) {
        return None;
    }
    Some(out)
}

fn decode_hpack_int(slice: &[u8], pos: &mut usize, prefix_bits: u8) -> Option<usize> {
    let first = *slice.get(*pos)?;
    *pos += 1;
    let mask = (1_u8 << prefix_bits) - 1;
    let mut val = usize::from(first & mask);
    if val < usize::from(mask) {
        return Some(val);
    }
    let mut shift = 0_u32;
    loop {
        let b = *slice.get(*pos)?;
        *pos += 1;
        val = val.checked_add(usize::from(b & 0x7f).checked_shl(shift)?)?;
        if (b & 0x80) == 0 {
            return Some(val);
        }
        shift = shift.checked_add(7)?;
        if shift > 28 {
            return None;
        }
    }
}

fn decode_hpack_string(slice: &[u8], pos: &mut usize) -> Option<String> {
    let first = *slice.get(*pos)?;
    let huffman = (first & 0x80) != 0;
    let len = decode_hpack_int(slice, pos, 7)?;
    let end = pos.checked_add(len)?;
    let raw = slice.get(*pos..end)?;
    *pos = end;
    let bytes = if huffman {
        decode_hpack_huffman(raw)?
    } else {
        raw.to_vec()
    };
    String::from_utf8(bytes).ok()
}

fn lookup_hpack_index(dyn_table: &[(String, String)], idx: usize) -> Option<(&str, &str)> {
    if idx == 0 {
        return None;
    }
    if idx <= HPACK_STATIC_TABLE.len() {
        return HPACK_STATIC_TABLE.get(idx - 1).copied();
    }
    let dyn_idx = idx - HPACK_STATIC_TABLE.len() - 1;
    dyn_table
        .get(dyn_idx)
        .map(|(k, v)| (k.as_str(), v.as_str()))
}

fn decode_hpack_block(
    block: &[u8],
    dyn_table: &mut Vec<(String, String)>,
) -> Option<Vec<(String, String)>> {
    let mut out = Vec::new();
    let mut pos = 0_usize;
    while pos < block.len() {
        let b = *block.get(pos)?;
        if (b & 0x80) != 0 {
            let idx = decode_hpack_int(block, &mut pos, 7)?;
            let (k, v) = lookup_hpack_index(dyn_table, idx)?;
            out.push((k.to_owned(), v.to_owned()));
        } else if (b & 0x40) != 0 {
            let name_idx = decode_hpack_int(block, &mut pos, 6)?;
            let name = if name_idx == 0 {
                decode_hpack_string(block, &mut pos)?
            } else {
                lookup_hpack_index(dyn_table, name_idx)?.0.to_owned()
            };
            let value = decode_hpack_string(block, &mut pos)?;
            if dyn_table.len() >= 128 {
                dyn_table.pop();
            }
            dyn_table.insert(0, (name.clone(), value.clone()));
            out.push((name, value));
        } else if (b & 0x20) != 0 {
            let _max_size = decode_hpack_int(block, &mut pos, 5)?;
        } else {
            let name_idx = decode_hpack_int(block, &mut pos, 4)?;
            let name = if name_idx == 0 {
                decode_hpack_string(block, &mut pos)?
            } else {
                lookup_hpack_index(dyn_table, name_idx)?.0.to_owned()
            };
            let value = decode_hpack_string(block, &mut pos)?;
            out.push((name, value));
        }
    }
    Some(out)
}

fn strip_h2_padding(payload: &[u8], flags: u8) -> Option<&[u8]> {
    if (flags & 0x08) == 0 {
        return Some(payload);
    }
    let (&pad_len, rest) = payload.split_first()?;
    let data_len = rest.len().checked_sub(usize::from(pad_len))?;
    rest.get(..data_len)
}

fn decode_protobuf_varint(slice: &[u8], pos: &mut usize) -> Option<u64> {
    let mut val = 0_u64;
    let mut shift = 0_u32;
    for _ in 0..10 {
        let b = *slice.get(*pos)?;
        *pos += 1;
        val |= u64::from(b & 0x7f).checked_shl(shift)?;
        if (b & 0x80) == 0 {
            return Some(val);
        }
        shift += 7;
    }
    None
}

fn verify_grpc_health_response_body(body: &[u8]) -> bool {
    let Some(&compressed) = body.first() else {
        return false;
    };
    if compressed != 0 {
        return false;
    }
    let Some(len_bytes) = body.get(1..5) else {
        return false;
    };
    let Ok(len_arr) = <[u8; 4]>::try_from(len_bytes) else {
        return false;
    };
    let msg_len = u32::from_be_bytes(len_arr) as usize;
    let Some(msg) = body.get(5..5_usize.saturating_add(msg_len)) else {
        return false;
    };

    // Parse protobuf HealthCheckResponse { ServingStatus status = 1; } where SERVING == 1.
    let mut pos = 0_usize;
    while pos < msg.len() {
        let Some(tag) = decode_protobuf_varint(msg, &mut pos) else {
            return false;
        };
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        match wire_type {
            0 => {
                let Some(v) = decode_protobuf_varint(msg, &mut pos) else {
                    return false;
                };
                if field_num == 1 {
                    return v == 1;
                }
            }
            1 => {
                pos = pos.saturating_add(8);
            }
            2 => {
                let Some(len) = decode_protobuf_varint(msg, &mut pos) else {
                    return false;
                };
                pos = pos.saturating_add(usize::try_from(len).unwrap_or(usize::MAX));
            }
            5 => {
                pos = pos.saturating_add(4);
            }
            _ => return false,
        }
    }
    false
}

async fn read_h2_frame(
    stream: &mut tokio::net::TcpStream,
    deadline: tokio::time::Instant,
) -> Result<(u8, u8, u32, Vec<u8>), ProbeErrorKind> {
    let mut hdr = [0_u8; 9];
    match tokio::time::timeout_at(deadline, stream.read_exact(&mut hdr)).await {
        Ok(Ok(_)) => {}
        Ok(Err(_)) => return Err(ProbeErrorKind::GrpcNotServing),
        Err(_) => return Err(ProbeErrorKind::Timeout),
    }
    let len = (usize::from(hdr.first().copied().unwrap_or(0)) << 16)
        | (usize::from(hdr.get(1).copied().unwrap_or(0)) << 8)
        | usize::from(hdr.get(2).copied().unwrap_or(0));
    if len > 65_536 {
        return Err(ProbeErrorKind::GrpcNotServing);
    }
    let frame_type = hdr.get(3).copied().unwrap_or(0);
    let flags = hdr.get(4).copied().unwrap_or(0);
    let stream_id = u32::from_be_bytes([
        hdr.get(5).copied().unwrap_or(0) & 0x7f,
        hdr.get(6).copied().unwrap_or(0),
        hdr.get(7).copied().unwrap_or(0),
        hdr.get(8).copied().unwrap_or(0),
    ]);
    let mut payload = vec![0_u8; len];
    if len > 0 {
        match tokio::time::timeout_at(deadline, stream.read_exact(&mut payload)).await {
            Ok(Ok(_)) => {}
            Ok(Err(_)) => return Err(ProbeErrorKind::GrpcNotServing),
            Err(_) => return Err(ProbeErrorKind::Timeout),
        }
    }
    Ok((frame_type, flags, stream_id, payload))
}

async fn probe_grpc_health(
    inet: InetSocketAddr,
    timeout: Duration,
    started: Instant,
) -> Result<Duration, ProbeErrorKind> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut stream =
        match tokio::time::timeout_at(deadline, tokio::net::TcpStream::connect(inet)).await {
            Ok(Ok(s)) => s,
            Ok(Err(_)) => return Err(ProbeErrorKind::ConnectFailed),
            Err(_) => return Err(ProbeErrorKind::Timeout),
        };

    let req_bytes = build_grpc_health_request_bytes(&inet.to_string());
    match tokio::time::timeout_at(deadline, stream.write_all(&req_bytes)).await {
        Ok(Ok(())) => {}
        Ok(Err(_)) => return Err(ProbeErrorKind::ConnectFailed),
        Err(_) => return Err(ProbeErrorKind::Timeout),
    }

    let mut dyn_table: Vec<(String, String)> = Vec::new();
    let mut http_status: Option<String> = None;
    let mut grpc_status: Option<String> = None;
    let mut grpc_body: Vec<u8> = Vec::new();
    let mut stream_ended = false;

    for _ in 0..64 {
        if stream_ended {
            break;
        }
        let (frame_type, flags, stream_id, payload) = read_h2_frame(&mut stream, deadline).await?;
        match frame_type {
            // SETTINGS
            0x04 => {
                if (flags & 0x01) == 0 {
                    let mut ack = Vec::with_capacity(9);
                    push_h2_frame(&mut ack, 0x04, 0x01, 0, &[]);
                    let _ = tokio::time::timeout_at(deadline, stream.write_all(&ack)).await;
                }
            }
            // PING
            0x06 => {
                if (flags & 0x01) == 0 && payload.len() == 8 {
                    let mut ack = Vec::with_capacity(17);
                    push_h2_frame(&mut ack, 0x06, 0x01, 0, &payload);
                    let _ = tokio::time::timeout_at(deadline, stream.write_all(&ack)).await;
                }
            }
            // WINDOW_UPDATE
            0x08 => {}
            // RST_STREAM
            0x03 if stream_id == 1 => return Err(ProbeErrorKind::GrpcNotServing),
            // GOAWAY
            0x07 => {
                if !stream_ended {
                    return Err(ProbeErrorKind::GrpcNotServing);
                }
            }
            // HEADERS
            0x01 if stream_id == 1 => {
                let Some(unpadded) = strip_h2_padding(&payload, flags) else {
                    return Err(ProbeErrorKind::GrpcNotServing);
                };
                let mut hdr_block = if (flags & 0x20) != 0 {
                    unpadded.get(5..).unwrap_or(&[]).to_vec()
                } else {
                    unpadded.to_vec()
                };
                let end_stream = (flags & 0x01) != 0;
                let mut end_headers = (flags & 0x04) != 0;
                while !end_headers {
                    let (cont_type, cont_flags, cont_sid, cont_payload) =
                        read_h2_frame(&mut stream, deadline).await?;
                    if cont_type != 0x09
                        || cont_sid != 1
                        || hdr_block.len() + cont_payload.len() > 65_536
                    {
                        return Err(ProbeErrorKind::GrpcNotServing);
                    }
                    hdr_block.extend_from_slice(&cont_payload);
                    end_headers = (cont_flags & 0x04) != 0;
                }
                let Some(decoded) = decode_hpack_block(&hdr_block, &mut dyn_table) else {
                    return Err(ProbeErrorKind::GrpcNotServing);
                };
                for (name, val) in decoded {
                    if name == ":status" {
                        http_status = Some(val);
                    } else if name.eq_ignore_ascii_case("grpc-status") {
                        grpc_status = Some(val);
                    }
                }
                if end_stream {
                    stream_ended = true;
                }
            }
            // DATA
            0x00 if stream_id == 1 => {
                let Some(data) = strip_h2_padding(&payload, flags) else {
                    return Err(ProbeErrorKind::GrpcNotServing);
                };
                if grpc_body.len().saturating_add(data.len()) <= 4096 {
                    grpc_body.extend_from_slice(data);
                }
                if (flags & 0x01) != 0 {
                    stream_ended = true;
                }
            }
            _ => {}
        }
    }

    if stream_ended
        && http_status.as_deref() == Some("200")
        && grpc_status.as_deref() == Some("0")
        && verify_grpc_health_response_body(&grpc_body)
    {
        Ok(started.elapsed())
    } else {
        Err(ProbeErrorKind::GrpcNotServing)
    }
}

/// Pingora `BackgroundService` executing active health checks across all configured upstreams.
pub struct ActiveHealthCheckService {
    registry: Arc<UpstreamRuntimeRegistry>,
    tick_interval: Duration,
    next_due: std::sync::Mutex<BTreeMap<String, (Instant, Duration)>>,
}

impl ActiveHealthCheckService {
    /// Creates a new [`ActiveHealthCheckService`] sharing the global [`UpstreamRuntimeRegistry`].
    #[must_use]
    pub fn new(registry: Arc<UpstreamRuntimeRegistry>, tick_interval: Duration) -> Self {
        Self {
            registry,
            tick_interval: tick_interval.max(Duration::from_millis(50)),
            next_due: std::sync::Mutex::new(BTreeMap::new()),
        }
    }

    /// Runs a sweep of active health checks for pools whose per-upstream `health_check interval` is due.
    pub async fn run_sweep(&self, client: &reqwest::Client) {
        let pools = self.registry.list_pools();
        let now = Instant::now();
        let mut due_pools = Vec::new();

        if let Ok(mut schedule) = self.next_due.lock() {
            schedule.retain(|name, _| pools.iter().any(|p| p.name == *name));
            for pool in pools {
                let Some(ref hc) = pool.config.health_check else {
                    schedule.remove(&pool.name);
                    continue;
                };
                let interval = hc.interval.as_duration().max(Duration::from_millis(50));
                let is_due = match schedule.get(&pool.name) {
                    None => true,
                    Some(&(due_at, prev_interval)) => {
                        if prev_interval != interval {
                            let last_run = due_at.checked_sub(prev_interval).unwrap_or(now);
                            now >= last_run + interval
                        } else {
                            now >= due_at
                        }
                    }
                };
                if is_due {
                    schedule.insert(pool.name.clone(), (now + interval, interval));
                    due_pools.push(pool);
                }
            }
        } else {
            for pool in pools {
                if pool.config.health_check.is_some() {
                    due_pools.push(pool);
                }
            }
        }

        for pool in due_pools {
            if let Some(ref hc) = pool.config.health_check {
                for peer in pool.all_peers() {
                    if peer.admin_state == ServerOverrideState::Down {
                        continue;
                    }
                    let outcome = probe_peer_once(&peer, hc, client).await;
                    peer.record_active_probe(outcome, hc.rise, hc.fall);
                }
            }
        }
    }
}

#[async_trait]
impl BackgroundService for ActiveHealthCheckService {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .pool_max_idle_per_host(2)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        let poll_step = self.tick_interval.min(Duration::from_millis(250));
        let mut ticker = tokio::time::interval(poll_step);
        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    self.run_sweep(&client).await;
                }
            }
        }
    }
}

// ============================================================================
// Async TTL-Aware DNS Resolver & Service Discovery (`hickory-resolver`)
// ============================================================================

/// Maximum entries retained in [`AsyncDnsResolver`]'s TTL cache (`NGN-SEC-055`).
pub const MAX_DNS_CACHE_ENTRIES: usize = 4_096;

/// Async non-blocking DNS resolver supporting custom nameservers, TTL clamping, stale-on-error,
/// bounded RCU cache capacity, and `upstream_deny_cidrs` SSRF enforcement.
pub struct AsyncDnsResolver {
    resolver: Option<TokioResolver>,
    min_ttl: Duration,
    max_ttl: Duration,
    fixed_ttl: Option<Duration>,
    timeout: Duration,
    error_count: AtomicU64,
    cache: ArcSwap<BTreeMap<String, (Vec<IpAddr>, Instant)>>,
}

impl std::fmt::Debug for AsyncDnsResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AsyncDnsResolver")
            .field("min_ttl", &self.min_ttl)
            .field("max_ttl", &self.max_ttl)
            .field("fixed_ttl", &self.fixed_ttl)
            .field("errors", &self.error_count.load(Ordering::Relaxed))
            .finish()
    }
}

impl AsyncDnsResolver {
    /// Builds an [`AsyncDnsResolver`] from optional `DnsResolverConfig` (falling back to system/Cloudflare defaults).
    #[must_use]
    pub fn from_config(cfg: Option<&DnsResolverConfig>) -> Self {
        let mut opts = ResolverOpts::default();
        let timeout = cfg
            .map(|c| c.timeout.as_duration())
            .unwrap_or(Duration::from_secs(5))
            .max(Duration::from_millis(100));
        opts.timeout = timeout;

        let resolver_cfg = cfg.map_or_else(ResolverConfig::default, |dns_cfg| {
            resolver_config_from_servers(&dns_cfg.servers)
        });

        let mut builder =
            TokioResolver::builder_with_config(resolver_cfg, TokioRuntimeProvider::default());
        *builder.options_mut() = opts;
        let resolver = builder.build().ok();

        Self {
            resolver,
            min_ttl: Duration::from_secs(5),
            max_ttl: Duration::from_secs(300),
            fixed_ttl: cfg.and_then(|c| c.valid).map(|d| d.as_duration()),
            timeout,
            error_count: AtomicU64::new(0),
            cache: ArcSwap::from_pointee(BTreeMap::new()),
        }
    }

    /// Total number of failed DNS queries (for `nginora_dns_lookup_errors_total`).
    #[must_use]
    pub fn error_count(&self) -> u64 {
        self.error_count.load(Ordering::Relaxed)
    }

    /// Current number of cached hostnames in the bounded TTL cache.
    #[must_use]
    pub fn cached_entry_count(&self) -> usize {
        self.cache.load().len()
    }

    /// Inserts or updates a resolved hostname in the bounded (`<= 4_096`) TTL cache using race-free RCU.
    pub fn insert_cached_entry(&self, host: String, ips: Vec<IpAddr>, ttl: Duration) {
        let now = Instant::now();
        let expires_at = now + ttl;
        self.cache.rcu(|current| {
            let mut next = (**current).clone();
            if !next.contains_key(&host) && next.len() >= MAX_DNS_CACHE_ENTRIES {
                next.retain(|_, (_, exp)| *exp > now);
                if next.len() >= MAX_DNS_CACHE_ENTRIES
                    && let Some(oldest_key) = next
                        .iter()
                        .min_by_key(|(_, (_, exp))| *exp)
                        .map(|(k, _)| k.clone())
                {
                    next.remove(&oldest_key);
                }
            }
            next.insert(host.clone(), (ips.clone(), expires_at));
            Arc::new(next)
        });
    }

    /// Resolves `host` to IP addresses, respecting TTL cache, stale-on-error fallback, and SSRF deny CIDRs.
    pub async fn resolve_host(
        &self,
        host: &str,
        deny_cidrs: &[IpNet],
    ) -> Result<(Vec<IpAddr>, Duration), UpstreamError> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            check_ssrf_cidrs(host, ip, deny_cidrs)?;
            return Ok((vec![ip], Duration::from_secs(300)));
        }

        let now = Instant::now();
        {
            let cached = self.cache.load();
            if let Some((ips, expires_at)) = cached.get(host)
                && *expires_at > now
            {
                for &ip in ips {
                    check_ssrf_cidrs(host, ip, deny_cidrs)?;
                }
                return Ok((ips.clone(), expires_at.saturating_duration_since(now)));
            }
        }

        let Some(resolver) = self.resolver.as_ref() else {
            return self.stale_or_err(host, "DNS resolver initialization failed", deny_cidrs);
        };
        match tokio::time::timeout(self.timeout, resolver.lookup_ip(host)).await {
            Ok(Ok(lookup)) => {
                let ips: Vec<IpAddr> = lookup.iter().collect();
                if ips.is_empty() {
                    return self.stale_or_err(host, "empty DNS answer", deny_cidrs);
                }
                for &ip in &ips {
                    check_ssrf_cidrs(host, ip, deny_cidrs)?;
                }
                let raw_ttl = lookup
                    .valid_until()
                    .checked_duration_since(Instant::now())
                    .unwrap_or(self.min_ttl);
                let ttl = self
                    .fixed_ttl
                    .unwrap_or_else(|| raw_ttl.clamp(self.min_ttl, self.max_ttl));

                self.insert_cached_entry(host.to_owned(), ips.clone(), ttl);
                Ok((ips, ttl))
            }
            Ok(Err(e)) => self.stale_or_err(host, &e.to_string(), deny_cidrs),
            Err(_) => self.stale_or_err(host, "DNS lookup timed out", deny_cidrs),
        }
    }

    fn stale_or_err(
        &self,
        host: &str,
        reason: &str,
        deny_cidrs: &[IpNet],
    ) -> Result<(Vec<IpAddr>, Duration), UpstreamError> {
        self.error_count.fetch_add(1, Ordering::Relaxed);
        let cached = self.cache.load();
        if let Some((stale_ips, _)) = cached.get(host)
            && !stale_ips.is_empty()
        {
            for &ip in stale_ips {
                check_ssrf_cidrs(host, ip, deny_cidrs)?;
            }
            tracing::warn!(
                host = host,
                reason = reason,
                "DNS lookup failed; serving stale-on-error IPs"
            );
            return Ok((stale_ips.clone(), self.min_ttl));
        }
        Err(UpstreamError::DnsFailed {
            host: host.to_owned(),
            message: reason.to_owned(),
        })
    }
}

fn resolver_config_from_servers(servers: &[String]) -> ResolverConfig {
    let name_servers: Vec<NameServerConfig> = servers
        .iter()
        .filter_map(|server| {
            let (ip, port) = if let Ok(addr) = server.parse::<InetSocketAddr>() {
                (addr.ip(), addr.port())
            } else if let Ok(ip) = server.parse::<IpAddr>() {
                (ip, 53)
            } else {
                return None;
            };
            let mut config = NameServerConfig::udp_and_tcp(ip);
            for connection in &mut config.connections {
                connection.port = port;
            }
            Some(config)
        })
        .collect();
    if name_servers.is_empty() {
        ResolverConfig::default()
    } else {
        ResolverConfig::from_name_servers(name_servers)
    }
}

/// Canonicalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d` -> `a.b.c.d`) so IPv4 SSRF CIDRs
/// (`127.0.0.0/8`, `169.254.0.0/16`, RFC1918) cannot be bypassed via IPv6 mapped literals or AAAA records (`NGN-SEC-005`).
#[must_use]
pub const fn canonicalize_ssrf_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

fn canonicalize_ssrf_net(net: IpNet) -> IpNet {
    match net {
        IpNet::V4(_) => net.trunc(),
        IpNet::V6(v6net) => {
            if v6net.prefix_len() > 96
                && let Some(v4) = v6net.addr().to_ipv4_mapped()
                && let Ok(v4net) = ipnet::Ipv4Net::new(v4, v6net.prefix_len().saturating_sub(96))
            {
                return IpNet::V4(v4net.trunc());
            }
            IpNet::V6(v6net.trunc())
        }
    }
}

/// Validates that `ip` (including IPv4-mapped IPv6 `::ffff:a.b.c.d`) does not fall within any
/// configured `upstream_deny_cidrs` SSRF block (`NGN-SEC-005`).
pub fn check_ssrf_cidrs(host: &str, ip: IpAddr, deny_cidrs: &[IpNet]) -> Result<(), UpstreamError> {
    let canonical_ip = canonicalize_ssrf_ip(ip);
    for &raw_net in deny_cidrs {
        let net = canonicalize_ssrf_net(raw_net);
        if net.contains(&canonical_ip) || raw_net.contains(&ip) {
            return Err(UpstreamError::SsrfDenied {
                host: host.to_owned(),
                ip,
            });
        }
    }
    Ok(())
}

/// Pingora `BackgroundService` refreshing dynamic DNS upstream hostnames on TTL cadence.
pub struct DnsDiscoveryService {
    registry: Arc<UpstreamRuntimeRegistry>,
    resolver: Arc<ArcSwap<AsyncDnsResolver>>,
    refresh_tick: Duration,
}

impl DnsDiscoveryService {
    /// Creates a new [`DnsDiscoveryService`].
    #[must_use]
    pub fn new(
        registry: Arc<UpstreamRuntimeRegistry>,
        resolver: Arc<ArcSwap<AsyncDnsResolver>>,
        refresh_tick: Duration,
    ) -> Self {
        Self {
            registry,
            resolver,
            refresh_tick: refresh_tick.max(Duration::from_secs(1)),
        }
    }

    /// Executes one non-blocking DNS refresh pass across all pools with hostname targets.
    pub async fn refresh_once(&self) {
        let dns = self.resolver.load_full();
        for pool in self.registry.list_pools() {
            if !pool.has_dns_targets() {
                continue;
            }
            let mut resolved_map: BTreeMap<(String, u16), Vec<InetSocketAddr>> = BTreeMap::new();
            let mut min_ttl_secs = 300_u64;
            for (_srv, host, port) in pool.dns_targets() {
                if let Ok((ips, ttl)) = dns.resolve_host(host, &[]).await {
                    min_ttl_secs = min_ttl_secs.min(ttl.as_secs().max(1));
                    let sock_addrs = ips
                        .into_iter()
                        .map(|ip| InetSocketAddr::new(ip, *port))
                        .collect();
                    resolved_map.insert((host.clone(), *port), sock_addrs);
                }
            }
            if !resolved_map.is_empty() {
                pool.update_resolved_dns_peers(&resolved_map, min_ttl_secs);
            }
        }
    }
}

#[async_trait]
impl BackgroundService for DnsDiscoveryService {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let mut ticker = tokio::time::interval(self.refresh_tick);
        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    self.refresh_once().await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nginora_config::DurationSpec;
    use tokio::net::TcpListener;

    #[test]
    fn consistent_hash_oversized_weight_does_not_panic() {
        let cfg = UpstreamConfig {
            name: "oversized".to_owned(),
            lb: LbAlgorithm::Hash {
                key: "$request_uri".to_owned(),
                consistent: true,
            },
            servers: vec![UpstreamServerConfig {
                addr: "127.0.0.1:9000".to_owned(),
                weight: u32::MAX,
                ..UpstreamServerConfig::default()
            }],
            ..UpstreamConfig::default()
        };
        let pool =
            UpstreamPool::from_config(&cfg, &RuntimeOverlay::default(), false, Instant::now());
        assert!(pool.peer_set.load().ketama_ring.is_none());
    }

    #[test]
    fn resolver_config_preserves_each_nameserver_port() {
        let config = resolver_config_from_servers(&[
            "192.0.2.1:5353".to_owned(),
            "2001:db8::1".to_owned(),
            "invalid".to_owned(),
            "[2001:db8::2]:5354".to_owned(),
        ]);
        let ports: Vec<(IpAddr, u16)> = config
            .name_servers()
            .iter()
            .filter_map(|server| {
                server
                    .connections
                    .first()
                    .map(|connection| (server.ip, connection.port))
            })
            .collect();
        assert_eq!(
            ports,
            vec![
                (IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 5353),
                (
                    IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
                    53,
                ),
                (
                    IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2)),
                    5354,
                ),
            ]
        );
    }

    #[test]
    fn dns_refresh_preserves_overlay_server_overrides_and_dynamic_servers() {
        let mut cfg = UpstreamConfig {
            name: "backend".to_owned(),
            lb: LbAlgorithm::WeightedRoundRobin,
            servers: vec![
                UpstreamServerConfig {
                    addr: "api.service.local:8080".to_owned(),
                    weight: 1,
                    resolve: true,
                    ..UpstreamServerConfig::default()
                },
                UpstreamServerConfig {
                    addr: "127.0.0.1:9001".to_owned(),
                    weight: 2,
                    ..UpstreamServerConfig::default()
                },
            ],
            ..UpstreamConfig::default()
        };

        let mut overlay = RuntimeOverlay::default();
        let mut up_ov = BTreeMap::new();
        up_ov.insert(
            "api.service.local:8080".to_owned(),
            UpstreamServerOverride {
                weight: Some(7),
                state: ServerOverrideState::Drain,
            },
        );
        up_ov.insert(
            "10.2.0.5:8080".to_owned(),
            UpstreamServerOverride {
                weight: Some(9),
                state: ServerOverrideState::Down,
            },
        );
        overlay.server_overrides.insert("backend".to_owned(), up_ov);
        overlay.dynamic_servers.insert(
            "backend".to_owned(),
            vec![DynamicUpstreamServer {
                addr: "127.0.0.1:9002".to_owned(),
                weight: 5,
                backup: false,
            }],
        );

        let registry = UpstreamRuntimeRegistry::new();
        let (pools, _) = registry.reconcile(
            &BTreeMap::from([("backend".to_owned(), cfg.clone())]),
            None,
            &overlay,
            true,
        );
        let pool = pools.first().cloned();
        assert!(pool.is_some());
        if let Some(pool) = pool {
            let mut resolved = BTreeMap::new();
            resolved.insert(
                ("api.service.local".to_owned(), 8080),
                vec![
                    InetSocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 4)), 8080),
                    InetSocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 5)), 8080),
                ],
            );
            pool.update_resolved_dns_peers(&resolved, 60);

            let peers = pool.all_peers();
            let p4 = peers.iter().find(|p| p.addr_str == "10.2.0.4:8080");
            assert!(p4.is_some());
            if let Some(p4) = p4 {
                assert_eq!(p4.weight, 7);
                assert_eq!(p4.admin_state, ServerOverrideState::Drain);
            }
            let p5 = peers.iter().find(|p| p.addr_str == "10.2.0.5:8080");
            assert!(p5.is_some());
            if let Some(p5) = p5 {
                assert_eq!(p5.weight, 9);
                assert_eq!(p5.admin_state, ServerOverrideState::Down);
            }
            assert!(
                peers
                    .iter()
                    .any(|p| p.addr_str == "127.0.0.1:9002" && p.weight == 5)
            );
        }
        cfg.name.clear();
    }

    #[test]
    fn slow_start_passive_recovery_and_scaling_across_algorithms() {
        let origin = Instant::now();
        let srv_recover = UpstreamServerConfig {
            addr: "127.0.0.1:8081".to_owned(),
            weight: 10,
            max_fails: 1,
            fail_timeout: DurationSpec::from_millis(1000),
            slow_start: Some(DurationSpec::from_millis(10_000)),
            ..UpstreamServerConfig::default()
        };
        let srv_steady = UpstreamServerConfig {
            addr: "127.0.0.1:8082".to_owned(),
            weight: 10,
            ..UpstreamServerConfig::default()
        };

        let peer_rec = PeerRuntime::from_config(&srv_recover, None, None, None, origin);
        assert_eq!(peer_rec.effective_weight(), 10);
        // Simulate passive circuit trip whose fail_timeout has already elapsed -> triggers slow_start!
        peer_rec
            .passive_unhealthy_until_ms
            .store(1, Ordering::Release);
        // Ensure monotonic_ms(origin) >= 1 so is_healthy() sees now >= 1
        std::thread::sleep(Duration::from_millis(5));
        assert!(peer_rec.is_healthy());
        assert!(
            peer_rec.effective_weight() < 10,
            "recovering from passive fail_timeout must arm slow_start (got eff={})",
            peer_rec.effective_weight()
        );

        // Verify WRR, IpHash, Hash, and single-Random all respect slow_start / weights
        for lb in [
            LbAlgorithm::WeightedRoundRobin,
            LbAlgorithm::IpHash,
            LbAlgorithm::Hash {
                key: "$request_uri".to_owned(),
                consistent: false,
            },
            LbAlgorithm::Random {
                two: false,
                least_conn: false,
            },
        ] {
            let cfg = UpstreamConfig {
                name: "test".to_owned(),
                lb: lb.clone(),
                servers: vec![srv_recover.clone(), srv_steady.clone()],
                ..UpstreamConfig::default()
            };
            let pool = UpstreamPool::from_config(&cfg, &RuntimeOverlay::default(), false, origin);
            let peers = pool.all_peers();
            if let Some(p0) = peers.first() {
                p0.recovered_at_ms
                    .store(monotonic_ms(origin).max(1), Ordering::Release);
                assert_eq!(p0.effective_weight(), 1);
            }

            let mut hits_recover = 0_usize;
            let mut hits_steady = 0_usize;
            for i in 0..110_u32 {
                let ip = IpAddr::V4(Ipv4Addr::new(192, 0, (i / 250) as u8, (i % 250) as u8));
                let key = format!("/item/{i}");
                let sel = pool.select_peer(&PeerSelectInput {
                    client_ip: Some(ip),
                    hash_key: Some(key.as_bytes()),
                    attempted_addrs: &[],
                });
                if let Some(guard) = sel {
                    if guard.peer().addr_str == "127.0.0.1:8081" {
                        hits_recover += 1;
                    } else {
                        hits_steady += 1;
                    }
                }
            }
            assert!(
                hits_steady > hits_recover * 4,
                "lb={lb:?}: expected steady (eff=10) to dominate recovering (eff=1), got steady={hits_steady} recover={hits_recover}"
            );
        }

        // Single-random without slow_start must respect static server weights (9:1)
        let rand_cfg = UpstreamConfig {
            name: "rand".to_owned(),
            lb: LbAlgorithm::Random {
                two: false,
                least_conn: false,
            },
            servers: vec![
                UpstreamServerConfig {
                    addr: "127.0.0.1:8091".to_owned(),
                    weight: 9,
                    ..UpstreamServerConfig::default()
                },
                UpstreamServerConfig {
                    addr: "127.0.0.1:8092".to_owned(),
                    weight: 1,
                    ..UpstreamServerConfig::default()
                },
            ],
            ..UpstreamConfig::default()
        };
        let rand_pool =
            UpstreamPool::from_config(&rand_cfg, &RuntimeOverlay::default(), false, origin);
        let mut heavy = 0_usize;
        let mut light = 0_usize;
        for _ in 0..500 {
            if let Some(g) = rand_pool.select_peer(&PeerSelectInput {
                client_ip: None,
                hash_key: None,
                attempted_addrs: &[],
            }) {
                if g.peer().addr_str == "127.0.0.1:8091" {
                    heavy += 1;
                } else {
                    light += 1;
                }
            }
        }
        assert!(
            heavy > light * 4,
            "single random must respect weight 9:1 (got heavy={heavy}, light={light})"
        );
    }

    fn encode_hpack_huffman_sample(bytes: &[u8]) -> Vec<u8> {
        let mut bit_buf: u64 = 0;
        let mut bit_count: u8 = 0;
        let mut encoded = Vec::new();
        for &b in bytes {
            let code = u64::from(
                HPACK_HUFFMAN_CODES
                    .get(usize::from(b))
                    .copied()
                    .unwrap_or(0),
            );
            let len = HPACK_HUFFMAN_LENGTHS
                .get(usize::from(b))
                .copied()
                .unwrap_or(8);
            bit_buf = (bit_buf << len) | code;
            bit_count += len;
            while bit_count >= 8 {
                bit_count -= 8;
                encoded.push(((bit_buf >> bit_count) & 0xff) as u8);
            }
        }
        if bit_count > 0 {
            let pad = 8 - bit_count;
            bit_buf = (bit_buf << pad) | ((1_u64 << pad) - 1);
            encoded.push((bit_buf & 0xff) as u8);
        }
        let mut out = Vec::with_capacity(1 + encoded.len());
        push_hpack_int(&mut out, 7, 0x80, encoded.len());
        out.extend_from_slice(&encoded);
        out
    }

    #[test]
    fn decodes_hpack_huffman_strings() {
        let mut block = Vec::new();
        block.push(0x88); // :status: 200 (static 8)
        block.push(0x00);
        block.extend_from_slice(&encode_hpack_huffman_sample(b"grpc-status"));
        block.extend_from_slice(&encode_hpack_huffman_sample(b"0"));

        let mut dyn_tbl = Vec::new();
        let decoded = decode_hpack_block(&block, &mut dyn_tbl);
        assert_eq!(
            decoded,
            Some(vec![
                (":status".to_owned(), "200".to_owned()),
                ("grpc-status".to_owned(), "0".to_owned()),
            ])
        );
    }

    async fn spawn_mock_grpc_health_server(
        serving_status: u8,
        grpc_status: &'static str,
    ) -> Result<InetSocketAddr, std::io::Error> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut preface = [0_u8; 24];
            if stream.read_exact(&mut preface).await.is_err() {
                return;
            }
            if preface.as_slice() != H2_PREFACE {
                return;
            }
            // Send server SETTINGS
            let mut srv_frames = Vec::new();
            push_h2_frame(&mut srv_frames, 0x04, 0x00, 0, &[]);
            let _ = stream.write_all(&srv_frames).await;

            // Read client SETTINGS, HEADERS, DATA
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            let mut saw_headers = false;
            let mut saw_end_stream = false;
            for _ in 0..8 {
                if saw_end_stream {
                    break;
                }
                let Ok((ft, flags, sid, payload)) = read_h2_frame(&mut stream, deadline).await
                else {
                    return;
                };
                if ft == 0x01 && sid == 1 {
                    let mut dt = Vec::new();
                    if let Some(hdrs) = decode_hpack_block(&payload, &mut dt) {
                        saw_headers = hdrs
                            .iter()
                            .any(|(k, v)| k == ":path" && v == "/grpc.health.v1.Health/Check")
                            && hdrs
                                .iter()
                                .any(|(k, v)| k == "content-type" && v == "application/grpc");
                    }
                } else if ft == 0x00
                    && sid == 1
                    && (flags & 0x01) != 0
                    && payload == [0, 0, 0, 0, 0]
                {
                    saw_end_stream = true;
                }
            }
            if !saw_headers || !saw_end_stream {
                return;
            }

            // Send response HEADERS (:status 200, content-type application/grpc), DATA, and trailing HEADERS (grpc-status)
            let mut resp = Vec::new();
            let mut hdr1 = vec![0x88]; // :status 200
            push_hpack_int(&mut hdr1, 4, 0x00, 31); // content-type (static 31)
            push_hpack_str(&mut hdr1, b"application/grpc");
            push_h2_frame(&mut resp, 0x01, 0x04, 1, &hdr1);

            let grpc_msg = [0_u8, 0, 0, 0, 2, 0x08, serving_status];
            push_h2_frame(&mut resp, 0x00, 0x00, 1, &grpc_msg);

            let mut trailers = vec![0x00];
            trailers.extend_from_slice(&encode_hpack_huffman_sample(b"grpc-status"));
            trailers.extend_from_slice(&encode_hpack_huffman_sample(grpc_status.as_bytes()));
            push_h2_frame(&mut resp, 0x01, 0x05, 1, &trailers); // END_HEADERS | END_STREAM
            let _ = stream.write_all(&resp).await;
            let _ = stream.flush().await;
            let _ = tokio::time::timeout(Duration::from_millis(50), async {
                let mut drain = [0_u8; 64];
                while let Ok(n) = stream.read(&mut drain).await {
                    if n == 0 {
                        break;
                    }
                }
            })
            .await;
        });
        Ok(addr)
    }

    #[tokio::test]
    async fn grpc_health_probe_verifies_h2_rpc_and_serving_status() -> Result<(), std::io::Error> {
        let ok_addr = spawn_mock_grpc_health_server(1, "0").await?;
        let not_serving_addr = spawn_mock_grpc_health_server(2, "0").await?;
        let bad_status_addr = spawn_mock_grpc_health_server(1, "14").await?;

        let hc = HealthCheckConfig {
            check_type: HealthCheckType::Grpc,
            timeout: DurationSpec::from_secs(2),
            ..HealthCheckConfig::default()
        };
        let client = reqwest::Client::new();
        let origin = Instant::now();

        let p_ok = PeerRuntime::from_config(
            &UpstreamServerConfig {
                addr: ok_addr.to_string(),
                ..UpstreamServerConfig::default()
            },
            None,
            None,
            Some(ok_addr),
            origin,
        );
        assert!(probe_peer_once(&p_ok, &hc, &client).await.is_ok());

        let p_not_serving = PeerRuntime::from_config(
            &UpstreamServerConfig {
                addr: not_serving_addr.to_string(),
                ..UpstreamServerConfig::default()
            },
            None,
            None,
            Some(not_serving_addr),
            origin,
        );
        assert_eq!(
            probe_peer_once(&p_not_serving, &hc, &client).await,
            Err(ProbeErrorKind::GrpcNotServing)
        );

        let p_bad_status = PeerRuntime::from_config(
            &UpstreamServerConfig {
                addr: bad_status_addr.to_string(),
                ..UpstreamServerConfig::default()
            },
            None,
            None,
            Some(bad_status_addr),
            origin,
        );
        assert_eq!(
            probe_peer_once(&p_bad_status, &hc, &client).await,
            Err(ProbeErrorKind::GrpcNotServing)
        );
        Ok(())
    }

    #[tokio::test]
    async fn active_health_check_service_honors_per_upstream_interval() -> Result<(), std::io::Error>
    {
        let l_fast = TcpListener::bind("127.0.0.1:0").await?;
        let a_fast = l_fast.local_addr()?;
        let l_slow = TcpListener::bind("127.0.0.1:0").await?;
        let a_slow = l_slow.local_addr()?;

        let fast_hits = Arc::new(AtomicU32::new(0));
        let slow_hits = Arc::new(AtomicU32::new(0));
        let fast_hits_srv = Arc::clone(&fast_hits);
        let slow_hits_srv = Arc::clone(&slow_hits);

        let h1 = tokio::spawn(async move {
            while let Ok((_s, _)) = l_fast.accept().await {
                fast_hits_srv.fetch_add(1, Ordering::Relaxed);
            }
        });
        let h2 = tokio::spawn(async move {
            while let Ok((_s, _)) = l_slow.accept().await {
                slow_hits_srv.fetch_add(1, Ordering::Relaxed);
            }
        });

        let registry = Arc::new(UpstreamRuntimeRegistry::new());
        let mut map = BTreeMap::new();
        map.insert(
            "fast".to_owned(),
            UpstreamConfig {
                name: "fast".to_owned(),
                servers: vec![UpstreamServerConfig {
                    addr: a_fast.to_string(),
                    ..UpstreamServerConfig::default()
                }],
                health_check: Some(HealthCheckConfig {
                    interval: DurationSpec::from_millis(60),
                    timeout: DurationSpec::from_millis(200),
                    check_type: HealthCheckType::Tcp,
                    ..HealthCheckConfig::default()
                }),
                ..UpstreamConfig::default()
            },
        );
        map.insert(
            "slow".to_owned(),
            UpstreamConfig {
                name: "slow".to_owned(),
                servers: vec![UpstreamServerConfig {
                    addr: a_slow.to_string(),
                    ..UpstreamServerConfig::default()
                }],
                health_check: Some(HealthCheckConfig {
                    interval: DurationSpec::from_secs(10),
                    timeout: DurationSpec::from_millis(200),
                    check_type: HealthCheckType::Tcp,
                    ..HealthCheckConfig::default()
                }),
                ..UpstreamConfig::default()
            },
        );
        registry.reconcile(&map, None, &RuntimeOverlay::default(), false);

        let svc = ActiveHealthCheckService::new(Arc::clone(&registry), Duration::from_millis(50));
        let client = reqwest::Client::new();
        svc.run_sweep(&client).await;
        tokio::time::sleep(Duration::from_millis(80)).await;
        svc.run_sweep(&client).await;
        tokio::time::sleep(Duration::from_millis(80)).await;
        svc.run_sweep(&client).await;
        tokio::time::sleep(Duration::from_millis(20)).await;

        assert_eq!(fast_hits.load(Ordering::Relaxed), 3);
        assert_eq!(slow_hits.load(Ordering::Relaxed), 1);
        h1.abort();
        h2.abort();
        Ok(())
    }
}
