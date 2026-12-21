//! Prometheus metrics catalog (`docs/OPERATIONS_AND_DEPLOYMENT.md` §3.1), bounded-cardinality
//! protection (`NGN-SEC-018`), `/metrics` text exposition encoder, and concurrency-gated async
//! scrape endpoint listener (`NGN-SEC-066`).

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use nginora_config::{MetricsConfig, ReloadTier};
use prometheus::{
    Encoder, GaugeVec, Histogram, HistogramOpts, HistogramVec, IntCounter, IntCounterVec, IntGauge,
    IntGaugeVec, Opts, Registry, TextEncoder,
};

static NEXT_REGISTRY_ID: AtomicU64 = AtomicU64::new(1);
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};

use crate::error::TelemetryError;

/// Standard Prometheus text exposition `Content-Type` header value.
pub const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Default maximum distinct label-tuple time series across a [`MetricsRegistry`] (`NGN-SEC-018`).
pub const DEFAULT_MAX_METRIC_SERIES: usize = 4096;

/// Fallback label value emitted when [`MetricsRegistry`] reaches its `max_series` cardinality cap.
pub const METRIC_OVERFLOW_LABEL: &str = "_overflow";

/// Default maximum concurrent `/metrics` HTTP scrape tasks (`NGN-SEC-066`).
pub const DEFAULT_MAX_CONCURRENT_SCRAPES: usize = 64;

/// Default latency histogram buckets (`0.001..=10.0` seconds) specified in
/// `docs/OPERATIONS_AND_DEPLOYMENT.md` §3.1.
pub const DEFAULT_LATENCY_BUCKETS: &[f64] = &[
    0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];

/// Canonical list of all 17 Nginora Prometheus metric names (`docs/OPERATIONS_AND_DEPLOYMENT.md` §3.1).
pub const METRIC_NAMES: [&str; 17] = [
    "nginora_http_requests_total",
    "nginora_http_request_duration_seconds",
    "nginora_upstream_request_duration_seconds",
    "nginora_upstream_health_status",
    "nginora_upstream_active_connections",
    "nginora_connections_active",
    "nginora_config_reload_total",
    "nginora_config_snapshot_epoch",
    "nginora_waf_events_total",
    "nginora_waf_body_truncated_total",
    "nginora_ratelimit_rejections_total",
    "nginora_tls_cert_expiry_timestamp_seconds",
    "nginora_acme_renewal_errors_total",
    "nginora_cache_requests_total",
    "nginora_dns_lookup_errors_total",
    "nginora_access_log_dropped_total",
    "nginora_mirror_dropped_total",
];

struct MetricDescriptor {
    name: &'static str,
    kind: &'static str,
    help: &'static str,
}

const METRIC_DESCRIPTORS: [MetricDescriptor; 17] = [
    MetricDescriptor {
        name: "nginora_http_requests_total",
        kind: "counter",
        help: "Request volume and error rates partitioned by server, location, method, and status_class",
    },
    MetricDescriptor {
        name: "nginora_http_request_duration_seconds",
        kind: "histogram",
        help: "End-to-end HTTP request processing latency in seconds",
    },
    MetricDescriptor {
        name: "nginora_upstream_request_duration_seconds",
        kind: "histogram",
        help: "Backend origin response latency in seconds",
    },
    MetricDescriptor {
        name: "nginora_upstream_health_status",
        kind: "gauge",
        help: "Backend upstream server health status (1 = healthy, 0.5 = draining, 0 = unhealthy)",
    },
    MetricDescriptor {
        name: "nginora_upstream_active_connections",
        kind: "gauge",
        help: "Live pooled or active backend upstream connections",
    },
    MetricDescriptor {
        name: "nginora_connections_active",
        kind: "gauge",
        help: "Current downstream concurrent connections per listener",
    },
    MetricDescriptor {
        name: "nginora_config_reload_total",
        kind: "counter",
        help: "Configuration reload attempts partitioned by tier and result",
    },
    MetricDescriptor {
        name: "nginora_config_snapshot_epoch",
        kind: "gauge",
        help: "Monotonic current active configuration snapshot epoch",
    },
    MetricDescriptor {
        name: "nginora_waf_events_total",
        kind: "counter",
        help: "WAF blocks, detections, and challenges partitioned by action, rule_id, and category",
    },
    MetricDescriptor {
        name: "nginora_waf_body_truncated_total",
        kind: "counter",
        help: "Inspectable request bodies truncated at inspect_body_limit",
    },
    MetricDescriptor {
        name: "nginora_ratelimit_rejections_total",
        kind: "counter",
        help: "Rate-limit rejections per limit_req or limit_conn zone",
    },
    MetricDescriptor {
        name: "nginora_tls_cert_expiry_timestamp_seconds",
        kind: "gauge",
        help: "Unix timestamp in seconds of TLS certificate not_after expiry",
    },
    MetricDescriptor {
        name: "nginora_acme_renewal_errors_total",
        kind: "counter",
        help: "Failed ACME certificate issuance or renewal attempts",
    },
    MetricDescriptor {
        name: "nginora_cache_requests_total",
        kind: "counter",
        help: "HTTP cache lookup counts partitioned by zone and cache status",
    },
    MetricDescriptor {
        name: "nginora_dns_lookup_errors_total",
        kind: "counter",
        help: "Dynamic upstream DNS lookup refresh error count",
    },
    MetricDescriptor {
        name: "nginora_access_log_dropped_total",
        kind: "counter",
        help: "Access log lines dropped due to slow disk backpressure",
    },
    MetricDescriptor {
        name: "nginora_mirror_dropped_total",
        kind: "counter",
        help: "Shadow mirror requests dropped due to shadow backend congestion",
    },
];

/// Normalizes an HTTP request method into a bounded `&'static str` label (`NGN-SEC-018`).
///
/// Standard RFC 9110 / RFC 5789 HTTP methods map to their canonical uppercase static strings;
/// arbitrary or attacker-supplied extension tokens map to `"OTHER"`, preventing unbounded
/// Prometheus time-series heap growth.
#[inline]
#[must_use]
pub fn normalize_http_method(method: &str) -> &'static str {
    if method.eq_ignore_ascii_case("GET") {
        "GET"
    } else if method.eq_ignore_ascii_case("POST") {
        "POST"
    } else if method.eq_ignore_ascii_case("HEAD") {
        "HEAD"
    } else if method.eq_ignore_ascii_case("PUT") {
        "PUT"
    } else if method.eq_ignore_ascii_case("DELETE") {
        "DELETE"
    } else if method.eq_ignore_ascii_case("OPTIONS") {
        "OPTIONS"
    } else if method.eq_ignore_ascii_case("PATCH") {
        "PATCH"
    } else if method.eq_ignore_ascii_case("CONNECT") {
        "CONNECT"
    } else if method.eq_ignore_ascii_case("TRACE") {
        "TRACE"
    } else {
        "OTHER"
    }
}

/// Maps an HTTP numeric status code into a bounded-cardinality `status_class` label value.
#[inline]
#[must_use]
pub const fn http_status_class(status: u16) -> &'static str {
    match status {
        100..=199 => "1xx",
        200..=299 => "2xx",
        300..=399 => "3xx",
        400..=499 => "4xx",
        500..=599 => "5xx",
        _ => "other",
    }
}

/// Backend upstream peer health state mapped to `nginora_upstream_health_status` gauge values
/// (`1` healthy, `0.5` draining, `0` unhealthy).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UpstreamHealthState {
    /// Healthy and receiving new traffic (`1.0`).
    Healthy,
    /// Administratively draining in-flight requests (`0.5`).
    Draining,
    /// Failed active or passive health checks or marked `down` (`0.0`).
    Unhealthy,
}

impl UpstreamHealthState {
    /// Returns the canonical Prometheus gauge value (`1.0`, `0.5`, or `0.0`).
    #[inline]
    #[must_use]
    pub const fn as_gauge_value(self) -> f64 {
        match self {
            Self::Healthy => 1.0,
            Self::Draining => 0.5,
            Self::Unhealthy => 0.0,
        }
    }
}

/// Lock-free fixed-capacity open-addressed hash table bounding total distinct Prometheus
/// label-tuple time series across a [`MetricsRegistry`] (`NGN-SEC-018`).
struct SeriesCardinalityGuard {
    table: Box<[AtomicU64]>,
    mask: usize,
    count: AtomicUsize,
    max_series: usize,
    hash_state: RandomState,
}

impl SeriesCardinalityGuard {
    const MAX_PROBES: usize = 16;

    fn new(max_series: usize) -> Self {
        let capped_max = max_series.max(1);
        let raw_slots = capped_max.saturating_mul(4).max(64);
        let slot_count = raw_slots.checked_next_power_of_two().unwrap_or(65_536);
        let mut slots = Vec::with_capacity(slot_count);
        slots.resize_with(slot_count, || AtomicU64::new(0));
        Self {
            table: slots.into_boxed_slice(),
            mask: slot_count - 1,
            count: AtomicUsize::new(0),
            max_series: capped_max,
            hash_state: RandomState::new(),
        }
    }

    #[inline]
    fn fingerprint(&self, metric_id: u8, labels: &[&str]) -> u64 {
        let mut hasher = self.hash_state.build_hasher();
        hasher.write_u8(metric_id);
        for lbl in labels {
            hasher.write_usize(lbl.len());
            hasher.write(lbl.as_bytes());
        }
        let h = hasher.finish();
        if h == 0 { 1 } else { h }
    }

    #[inline]
    fn try_reserve_series_slot(&self) -> bool {
        let mut cur = self.count.load(Ordering::Acquire);
        while cur < self.max_series {
            match self.count.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
        false
    }

    /// Returns `true` if `(metric_id, labels)` was already admitted or fits within `max_series`;
    /// returns `false` once the cardinality ceiling is reached so callers fall back to
    /// [`METRIC_OVERFLOW_LABEL`].
    #[inline]
    fn admit(&self, metric_id: u8, labels: &[&str]) -> bool {
        let fp = self.fingerprint(metric_id, labels);
        let base = usize::try_from(fp).unwrap_or(0);

        for step in 0..Self::MAX_PROBES {
            let idx = base.wrapping_add(step) & self.mask;
            let Some(slot) = self.table.get(idx) else {
                return false;
            };
            let current = slot.load(Ordering::Acquire);
            if current == fp {
                return true;
            }
            if current == 0 {
                if !self.try_reserve_series_slot() {
                    return false;
                }
                match slot.compare_exchange(0, fp, Ordering::AcqRel, Ordering::Acquire) {
                    Ok(_) => return true,
                    Err(actual) => {
                        self.count.fetch_sub(1, Ordering::Release);
                        if actual == fp {
                            return true;
                        }
                    }
                }
            }
        }
        false
    }

    #[inline]
    fn active_count(&self) -> usize {
        self.count.load(Ordering::Acquire)
    }
}

/// Isolated, lock-free Prometheus metrics registry containing all 17 Nginora metrics.
///
/// All Data Plane recording helpers use `get_metric_with_label_values`, normalize unbounded
/// labels (`normalize_http_method`), enforce a lock-free `max_series` cardinality cap, and
/// ignore impossible arity mismatches rather than panicking.
#[derive(Clone)]
pub struct MetricsRegistry {
    registry_id: u64,
    registry: Registry,
    cardinality: Arc<SeriesCardinalityGuard>,
    /// `nginora_http_requests_total{server, location, method, status_class}`
    pub http_requests_total: IntCounterVec,
    /// `nginora_http_request_duration_seconds{server, location}`
    pub http_request_duration_seconds: HistogramVec,
    /// `nginora_upstream_request_duration_seconds{upstream, server}`
    pub upstream_request_duration_seconds: HistogramVec,
    /// `nginora_upstream_health_status{upstream, server}`
    pub upstream_health_status: GaugeVec,
    /// `nginora_upstream_active_connections{upstream}`
    pub upstream_active_connections: IntGaugeVec,
    /// `nginora_connections_active{listener}`
    pub connections_active: IntGaugeVec,
    /// `nginora_config_reload_total{tier, result}`
    pub config_reload_total: IntCounterVec,
    /// `nginora_config_snapshot_epoch`
    pub config_snapshot_epoch: IntGauge,
    /// `nginora_waf_events_total{action, rule_id, category}`
    pub waf_events_total: IntCounterVec,
    /// `nginora_waf_body_truncated_total{server, location}`
    pub waf_body_truncated_total: IntCounterVec,
    /// `nginora_ratelimit_rejections_total{zone}`
    pub ratelimit_rejections_total: IntGaugeOrCounterVecAlias,
    /// `nginora_tls_cert_expiry_timestamp_seconds{domain}`
    pub tls_cert_expiry_timestamp_seconds: IntGaugeVec,
    /// `nginora_acme_renewal_errors_total{domain, challenge}`
    pub acme_renewal_errors_total: IntCounterVec,
    /// `nginora_cache_requests_total{zone, status}`
    pub cache_requests_total: IntCounterVec,
    /// `nginora_dns_lookup_errors_total{upstream}`
    pub dns_lookup_errors_total: IntCounterVec,
    /// `nginora_access_log_dropped_total`
    pub access_log_dropped_total: IntCounter,
    /// `nginora_mirror_dropped_total{mirror}`
    pub mirror_dropped_total: IntCounterVec,
}

type IntGaugeOrCounterVecAlias = IntCounterVec;

impl std::fmt::Debug for MetricsRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MetricsRegistry")
            .field("snapshot_epoch", &self.config_snapshot_epoch.get())
            .field("access_log_dropped", &self.access_log_dropped_total.get())
            .field("active_series", &self.active_series_count())
            .field("max_series", &self.max_series())
            .finish()
    }
}

impl MetricsRegistry {
    /// Constructs a new isolated [`MetricsRegistry`] with all 17 Nginora collectors registered
    /// and the default [`DEFAULT_MAX_METRIC_SERIES`] (`4,096`) cardinality cap.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::Prometheus`] only if collector registration fails.
    pub fn new() -> Result<Self, TelemetryError> {
        Self::with_max_series(DEFAULT_MAX_METRIC_SERIES)
    }

    /// Constructs a new isolated [`MetricsRegistry`] with an explicit maximum distinct label-series
    /// cardinality ceiling (`NGN-SEC-018`).
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::Prometheus`] only if collector registration fails.
    pub fn with_max_series(max_series: usize) -> Result<Self, TelemetryError> {
        let registry = Registry::new();

        let http_requests_total = IntCounterVec::new(
            Opts::new(
                "nginora_http_requests_total",
                "Request volume and error rates partitioned by server, location, method, and status_class",
            ),
            &["server", "location", "method", "status_class"],
        )?;
        registry.register(Box::new(http_requests_total.clone()))?;

        let http_request_duration_seconds = HistogramVec::new(
            HistogramOpts::new(
                "nginora_http_request_duration_seconds",
                "End-to-end HTTP request processing latency in seconds",
            )
            .buckets(DEFAULT_LATENCY_BUCKETS.to_vec()),
            &["server", "location"],
        )?;
        registry.register(Box::new(http_request_duration_seconds.clone()))?;

        let upstream_request_duration_seconds = HistogramVec::new(
            HistogramOpts::new(
                "nginora_upstream_request_duration_seconds",
                "Backend origin response latency in seconds",
            )
            .buckets(DEFAULT_LATENCY_BUCKETS.to_vec()),
            &["upstream", "server"],
        )?;
        registry.register(Box::new(upstream_request_duration_seconds.clone()))?;

        let upstream_health_status = GaugeVec::new(
            Opts::new(
                "nginora_upstream_health_status",
                "Backend upstream server health status (1 = healthy, 0.5 = draining, 0 = unhealthy)",
            ),
            &["upstream", "server"],
        )?;
        registry.register(Box::new(upstream_health_status.clone()))?;

        let upstream_active_connections = IntGaugeVec::new(
            Opts::new(
                "nginora_upstream_active_connections",
                "Live pooled or active backend upstream connections",
            ),
            &["upstream"],
        )?;
        registry.register(Box::new(upstream_active_connections.clone()))?;

        let connections_active = IntGaugeVec::new(
            Opts::new(
                "nginora_connections_active",
                "Current downstream concurrent connections per listener",
            ),
            &["listener"],
        )?;
        registry.register(Box::new(connections_active.clone()))?;

        let config_reload_total = IntCounterVec::new(
            Opts::new(
                "nginora_config_reload_total",
                "Configuration reload attempts partitioned by tier and result",
            ),
            &["tier", "result"],
        )?;
        registry.register(Box::new(config_reload_total.clone()))?;

        let config_snapshot_epoch = IntGauge::with_opts(Opts::new(
            "nginora_config_snapshot_epoch",
            "Monotonic current active configuration snapshot epoch",
        ))?;
        registry.register(Box::new(config_snapshot_epoch.clone()))?;

        let waf_events_total = IntCounterVec::new(
            Opts::new(
                "nginora_waf_events_total",
                "WAF blocks, detections, and challenges partitioned by action, rule_id, and category",
            ),
            &["action", "rule_id", "category"],
        )?;
        registry.register(Box::new(waf_events_total.clone()))?;

        let waf_body_truncated_total = IntCounterVec::new(
            Opts::new(
                "nginora_waf_body_truncated_total",
                "Inspectable request bodies truncated at inspect_body_limit",
            ),
            &["server", "location"],
        )?;
        registry.register(Box::new(waf_body_truncated_total.clone()))?;

        let ratelimit_rejections_total = IntCounterVec::new(
            Opts::new(
                "nginora_ratelimit_rejections_total",
                "Rate-limit rejections per limit_req or limit_conn zone",
            ),
            &["zone"],
        )?;
        registry.register(Box::new(ratelimit_rejections_total.clone()))?;

        let tls_cert_expiry_timestamp_seconds = IntGaugeVec::new(
            Opts::new(
                "nginora_tls_cert_expiry_timestamp_seconds",
                "Unix timestamp in seconds of TLS certificate not_after expiry",
            ),
            &["domain"],
        )?;
        registry.register(Box::new(tls_cert_expiry_timestamp_seconds.clone()))?;

        let acme_renewal_errors_total = IntCounterVec::new(
            Opts::new(
                "nginora_acme_renewal_errors_total",
                "Failed ACME certificate issuance or renewal attempts",
            ),
            &["domain", "challenge"],
        )?;
        registry.register(Box::new(acme_renewal_errors_total.clone()))?;

        let cache_requests_total = IntCounterVec::new(
            Opts::new(
                "nginora_cache_requests_total",
                "HTTP cache lookup counts partitioned by zone and cache status",
            ),
            &["zone", "status"],
        )?;
        registry.register(Box::new(cache_requests_total.clone()))?;

        let dns_lookup_errors_total = IntCounterVec::new(
            Opts::new(
                "nginora_dns_lookup_errors_total",
                "Dynamic upstream DNS lookup refresh error count",
            ),
            &["upstream"],
        )?;
        registry.register(Box::new(dns_lookup_errors_total.clone()))?;

        let access_log_dropped_total = IntCounter::with_opts(Opts::new(
            "nginora_access_log_dropped_total",
            "Access log lines dropped due to slow disk backpressure",
        ))?;
        registry.register(Box::new(access_log_dropped_total.clone()))?;

        let mirror_dropped_total = IntCounterVec::new(
            Opts::new(
                "nginora_mirror_dropped_total",
                "Shadow mirror requests dropped due to shadow backend congestion",
            ),
            &["mirror"],
        )?;
        registry.register(Box::new(mirror_dropped_total.clone()))?;

        Ok(Self {
            registry_id: NEXT_REGISTRY_ID.fetch_add(1, Ordering::Relaxed),
            registry,
            cardinality: Arc::new(SeriesCardinalityGuard::new(max_series)),
            http_requests_total,
            http_request_duration_seconds,
            upstream_request_duration_seconds,
            upstream_health_status,
            upstream_active_connections,
            connections_active,
            config_reload_total,
            config_snapshot_epoch,
            waf_events_total,
            waf_body_truncated_total,
            ratelimit_rejections_total,
            tls_cert_expiry_timestamp_seconds,
            acme_renewal_errors_total,
            cache_requests_total,
            dns_lookup_errors_total,
            access_log_dropped_total,
            mirror_dropped_total,
        })
    }

    /// Returns a process-unique numeric identifier for this [`MetricsRegistry`] instance.
    #[inline]
    #[must_use]
    pub const fn id(&self) -> u64 {
        self.registry_id
    }

    /// Returns a reference to the underlying [`prometheus::Registry`].
    #[inline]
    #[must_use]
    pub const fn registry(&self) -> &Registry {
        &self.registry
    }

    /// Returns the number of distinct non-overflow label-tuple series admitted so far.
    #[inline]
    #[must_use]
    pub fn active_series_count(&self) -> usize {
        self.cardinality.active_count()
    }

    /// Returns the configured maximum distinct label-tuple series ceiling (`NGN-SEC-018`).
    #[inline]
    #[must_use]
    pub fn max_series(&self) -> usize {
        self.cardinality.max_series
    }

    /// Records a completed downstream HTTP request (`nginora_http_requests_total` and
    /// `nginora_http_request_duration_seconds`), normalizing `method` via [`normalize_http_method`].
    #[inline]
    pub fn record_http_request(
        &self,
        server: &str,
        location: &str,
        method: &str,
        status: u16,
        duration: Duration,
    ) {
        let norm_method = normalize_http_method(method);
        let status_class = http_status_class(status);

        let req_labels = if self
            .cardinality
            .admit(1, &[server, location, norm_method, status_class])
        {
            [server, location, norm_method, status_class]
        } else {
            [
                METRIC_OVERFLOW_LABEL,
                METRIC_OVERFLOW_LABEL,
                norm_method,
                status_class,
            ]
        };
        if let Ok(counter) = self
            .http_requests_total
            .get_metric_with_label_values(&req_labels)
        {
            counter.inc();
        }

        let dur_labels = if self.cardinality.admit(2, &[server, location]) {
            [server, location]
        } else {
            [METRIC_OVERFLOW_LABEL, METRIC_OVERFLOW_LABEL]
        };
        if let Ok(histogram) = self
            .http_request_duration_seconds
            .get_metric_with_label_values(&dur_labels)
        {
            histogram.observe(duration.as_secs_f64());
        }
    }

    /// Records an upstream backend response latency (`nginora_upstream_request_duration_seconds`).
    #[inline]
    pub fn record_upstream_request(&self, upstream: &str, server: &str, duration: Duration) {
        let labels = if self.cardinality.admit(3, &[upstream, server]) {
            [upstream, server]
        } else {
            [METRIC_OVERFLOW_LABEL, METRIC_OVERFLOW_LABEL]
        };
        if let Ok(histogram) = self
            .upstream_request_duration_seconds
            .get_metric_with_label_values(&labels)
        {
            histogram.observe(duration.as_secs_f64());
        }
    }

    /// Updates an upstream server's health status gauge (`1` healthy, `0.5` draining, `0` unhealthy).
    #[inline]
    pub fn set_upstream_health(&self, upstream: &str, server: &str, state: UpstreamHealthState) {
        let labels = if self.cardinality.admit(4, &[upstream, server]) {
            [upstream, server]
        } else {
            [METRIC_OVERFLOW_LABEL, METRIC_OVERFLOW_LABEL]
        };
        if let Ok(gauge) = self
            .upstream_health_status
            .get_metric_with_label_values(&labels)
        {
            gauge.set(state.as_gauge_value());
        }
    }

    /// Sets the active connection count for an upstream cluster (`nginora_upstream_active_connections`).
    #[inline]
    pub fn set_upstream_active_connections(&self, upstream: &str, count: i64) {
        let label = if self.cardinality.admit(5, &[upstream]) {
            upstream
        } else {
            METRIC_OVERFLOW_LABEL
        };
        if let Ok(gauge) = self
            .upstream_active_connections
            .get_metric_with_label_values(&[label])
        {
            gauge.set(count);
        }
    }

    /// Increments the active connection gauge for an upstream cluster by 1.
    #[inline]
    pub fn inc_upstream_active_connections(&self, upstream: &str) {
        let label = if self.cardinality.admit(5, &[upstream]) {
            upstream
        } else {
            METRIC_OVERFLOW_LABEL
        };
        if let Ok(gauge) = self
            .upstream_active_connections
            .get_metric_with_label_values(&[label])
        {
            gauge.inc();
        }
    }

    /// Decrements the active connection gauge for an upstream cluster by 1.
    #[inline]
    pub fn dec_upstream_active_connections(&self, upstream: &str) {
        let label = if self.cardinality.admit(5, &[upstream]) {
            upstream
        } else {
            METRIC_OVERFLOW_LABEL
        };
        if let Ok(gauge) = self
            .upstream_active_connections
            .get_metric_with_label_values(&[label])
        {
            gauge.dec();
        }
    }

    /// Sets the active downstream concurrent connection count for a listener (`nginora_connections_active`).
    #[inline]
    pub fn set_connections_active(&self, listener: &str, count: i64) {
        let label = if self.cardinality.admit(6, &[listener]) {
            listener
        } else {
            METRIC_OVERFLOW_LABEL
        };
        if let Ok(gauge) = self
            .connections_active
            .get_metric_with_label_values(&[label])
        {
            gauge.set(count);
        }
    }

    /// Increments the active downstream connection gauge for a listener by 1.
    #[inline]
    pub fn inc_connections_active(&self, listener: &str) {
        let label = if self.cardinality.admit(6, &[listener]) {
            listener
        } else {
            METRIC_OVERFLOW_LABEL
        };
        if let Ok(gauge) = self
            .connections_active
            .get_metric_with_label_values(&[label])
        {
            gauge.inc();
        }
    }

    /// Decrements the active downstream connection gauge for a listener by 1.
    #[inline]
    pub fn dec_connections_active(&self, listener: &str) {
        let label = if self.cardinality.admit(6, &[listener]) {
            listener
        } else {
            METRIC_OVERFLOW_LABEL
        };
        if let Ok(gauge) = self
            .connections_active
            .get_metric_with_label_values(&[label])
        {
            gauge.dec();
        }
    }

    /// Records a configuration reload attempt (`nginora_config_reload_total`).
    #[inline]
    pub fn record_config_reload(&self, tier: ReloadTier, ok: bool) {
        let tier_str = match tier {
            ReloadTier::Tier1Soft => "tier1_soft",
            ReloadTier::Tier2Upgrade => "tier2_upgrade",
        };
        let result_str = if ok { "ok" } else { "err" };
        self.record_config_reload_raw(tier_str, result_str);
    }

    /// Records a configuration reload attempt with explicit label strings.
    #[inline]
    pub fn record_config_reload_raw(&self, tier: &str, result: &str) {
        let labels = if self.cardinality.admit(7, &[tier, result]) {
            [tier, result]
        } else {
            [METRIC_OVERFLOW_LABEL, METRIC_OVERFLOW_LABEL]
        };
        if let Ok(counter) = self
            .config_reload_total
            .get_metric_with_label_values(&labels)
        {
            counter.inc();
        }
    }

    /// Updates the monotonic active snapshot epoch gauge (`nginora_config_snapshot_epoch`).
    #[inline]
    pub fn set_snapshot_epoch(&self, epoch: u64) {
        let signed = i64::try_from(epoch).unwrap_or(i64::MAX);
        self.config_snapshot_epoch.set(signed);
    }

    /// Returns the current value of `nginora_config_snapshot_epoch`.
    #[inline]
    #[must_use]
    pub fn snapshot_epoch(&self) -> u64 {
        u64::try_from(self.config_snapshot_epoch.get()).unwrap_or(0)
    }

    /// Records a WAF security event (`nginora_waf_events_total`).
    #[inline]
    pub fn record_waf_event(&self, action: &str, rule_id: &str, category: &str) {
        let labels = if self.cardinality.admit(9, &[action, rule_id, category]) {
            [action, rule_id, category]
        } else {
            [
                METRIC_OVERFLOW_LABEL,
                METRIC_OVERFLOW_LABEL,
                METRIC_OVERFLOW_LABEL,
            ]
        };
        if let Ok(counter) = self.waf_events_total.get_metric_with_label_values(&labels) {
            counter.inc();
        }
    }

    /// Records a truncated WAF request body event (`nginora_waf_body_truncated_total`).
    #[inline]
    pub fn record_waf_body_truncated(&self, server: &str, location: &str) {
        let labels = if self.cardinality.admit(10, &[server, location]) {
            [server, location]
        } else {
            [METRIC_OVERFLOW_LABEL, METRIC_OVERFLOW_LABEL]
        };
        if let Ok(counter) = self
            .waf_body_truncated_total
            .get_metric_with_label_values(&labels)
        {
            counter.inc();
        }
    }

    /// Records a rate-limit rejection (`nginora_ratelimit_rejections_total`).
    #[inline]
    pub fn record_ratelimit_rejection(&self, zone: &str) {
        let label = if self.cardinality.admit(11, &[zone]) {
            zone
        } else {
            METRIC_OVERFLOW_LABEL
        };
        if let Ok(counter) = self
            .ratelimit_rejections_total
            .get_metric_with_label_values(&[label])
        {
            counter.inc();
        }
    }

    /// Sets a domain's TLS certificate expiry Unix timestamp (`nginora_tls_cert_expiry_timestamp_seconds`).
    #[inline]
    pub fn set_tls_cert_expiry(&self, domain: &str, not_after_unix_seconds: i64) {
        let label = if self.cardinality.admit(12, &[domain]) {
            domain
        } else {
            METRIC_OVERFLOW_LABEL
        };
        if let Ok(gauge) = self
            .tls_cert_expiry_timestamp_seconds
            .get_metric_with_label_values(&[label])
        {
            gauge.set(not_after_unix_seconds);
        }
    }

    /// Records an ACME issuance or renewal failure (`nginora_acme_renewal_errors_total`).
    #[inline]
    pub fn record_acme_renewal_error(&self, domain: &str, challenge: &str) {
        let labels = if self.cardinality.admit(13, &[domain, challenge]) {
            [domain, challenge]
        } else {
            [METRIC_OVERFLOW_LABEL, METRIC_OVERFLOW_LABEL]
        };
        if let Ok(counter) = self
            .acme_renewal_errors_total
            .get_metric_with_label_values(&labels)
        {
            counter.inc();
        }
    }

    /// Records an HTTP cache lookup outcome (`nginora_cache_requests_total`, e.g. `HIT`/`MISS`/`STALE`/`BYPASS`).
    #[inline]
    pub fn record_cache_request(&self, zone: &str, status: &str) {
        let labels = if self.cardinality.admit(14, &[zone, status]) {
            [zone, status]
        } else {
            [METRIC_OVERFLOW_LABEL, METRIC_OVERFLOW_LABEL]
        };
        if let Ok(counter) = self
            .cache_requests_total
            .get_metric_with_label_values(&labels)
        {
            counter.inc();
        }
    }

    /// Records a dynamic upstream DNS lookup error (`nginora_dns_lookup_errors_total`).
    #[inline]
    pub fn record_dns_lookup_error(&self, upstream: &str) {
        let label = if self.cardinality.admit(15, &[upstream]) {
            upstream
        } else {
            METRIC_OVERFLOW_LABEL
        };
        if let Ok(counter) = self
            .dns_lookup_errors_total
            .get_metric_with_label_values(&[label])
        {
            counter.inc();
        }
    }

    /// Increments the access log backpressure drop counter (`nginora_access_log_dropped_total`).
    #[inline]
    pub fn inc_access_log_dropped(&self) {
        self.access_log_dropped_total.inc();
    }

    /// Returns the total count of dropped access log lines.
    #[inline]
    #[must_use]
    pub fn access_log_dropped_count(&self) -> u64 {
        self.access_log_dropped_total.get()
    }

    /// Records a dropped shadow traffic mirror request (`nginora_mirror_dropped_total`).
    #[inline]
    pub fn record_mirror_dropped(&self, mirror: &str) {
        let label = if self.cardinality.admit(17, &[mirror]) {
            mirror
        } else {
            METRIC_OVERFLOW_LABEL
        };
        if let Ok(counter) = self
            .mirror_dropped_total
            .get_metric_with_label_values(&[label])
        {
            counter.inc();
        }
    }

    /// Encodes all 17 registered metrics into Prometheus `0.0.4` text exposition bytes.
    ///
    /// Metric vector families that have not yet recorded any samples still emit their canonical
    /// `# HELP` and `# TYPE` metadata headers without synthetic zero-value label series,
    /// guaranteeing complete schema visibility on cold scrape while preserving exact cardinality.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::Prometheus`] if the Prometheus text encoder fails.
    pub fn encode_bytes(&self) -> Result<Vec<u8>, TelemetryError> {
        let families = self.registry.gather();
        let encoder = TextEncoder::new();
        let mut buffer = Vec::with_capacity(4096);
        encoder.encode(&families, &mut buffer)?;

        for desc in &METRIC_DESCRIPTORS {
            let present = families.iter().any(|mf| mf.name() == desc.name);
            if !present {
                buffer.extend_from_slice(b"# HELP ");
                buffer.extend_from_slice(desc.name.as_bytes());
                buffer.push(b' ');
                buffer.extend_from_slice(desc.help.as_bytes());
                buffer.extend_from_slice(b"\n# TYPE ");
                buffer.extend_from_slice(desc.name.as_bytes());
                buffer.push(b' ');
                buffer.extend_from_slice(desc.kind.as_bytes());
                buffer.push(b'\n');
            }
        }

        Ok(buffer)
    }

    /// Encodes all 17 registered metrics into a Prometheus `0.0.4` UTF-8 exposition string.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError`] if encoding or UTF-8 validation fails.
    pub fn encode_text(&self) -> Result<String, TelemetryError> {
        let bytes = self.encode_bytes()?;
        Ok(String::from_utf8(bytes)?)
    }

    #[inline]
    pub(crate) fn resolve_connections_active_gauge(&self, listener: &str) -> Option<IntGauge> {
        let label = if self.cardinality.admit(6, &[listener]) {
            listener
        } else {
            METRIC_OVERFLOW_LABEL
        };
        self.connections_active
            .get_metric_with_label_values(&[label])
            .ok()
    }

    #[inline]
    pub(crate) fn resolve_http_counter(
        &self,
        server: &str,
        location: &str,
        norm_method: &'static str,
        status_class: &'static str,
    ) -> Option<IntCounter> {
        let req_labels = if self
            .cardinality
            .admit(1, &[server, location, norm_method, status_class])
        {
            [server, location, norm_method, status_class]
        } else {
            [
                METRIC_OVERFLOW_LABEL,
                METRIC_OVERFLOW_LABEL,
                norm_method,
                status_class,
            ]
        };
        self.http_requests_total
            .get_metric_with_label_values(&req_labels)
            .ok()
    }

    #[inline]
    pub(crate) fn resolve_http_duration_hist(
        &self,
        server: &str,
        location: &str,
    ) -> Option<Histogram> {
        let dur_labels = if self.cardinality.admit(2, &[server, location]) {
            [server, location]
        } else {
            [METRIC_OVERFLOW_LABEL, METRIC_OVERFLOW_LABEL]
        };
        self.http_request_duration_seconds
            .get_metric_with_label_values(&dur_labels)
            .ok()
    }

    #[inline]
    pub(crate) fn resolve_cache_counter(&self, zone: &str, status: &str) -> Option<IntCounter> {
        let labels = if self.cardinality.admit(14, &[zone, status]) {
            [zone, status]
        } else {
            [METRIC_OVERFLOW_LABEL, METRIC_OVERFLOW_LABEL]
        };
        self.cache_requests_total
            .get_metric_with_label_values(&labels)
            .ok()
    }

    #[inline]
    pub(crate) fn resolve_upstream_duration_hist(
        &self,
        upstream: &str,
        server: &str,
    ) -> Option<Histogram> {
        let labels = if self.cardinality.admit(3, &[upstream, server]) {
            [upstream, server]
        } else {
            [METRIC_OVERFLOW_LABEL, METRIC_OVERFLOW_LABEL]
        };
        self.upstream_request_duration_seconds
            .get_metric_with_label_values(&labels)
            .ok()
    }
}

#[inline]
const fn status_class_index(status: u16) -> Option<(usize, &'static str)> {
    match status {
        100..=199 => Some((0, "1xx")),
        200..=299 => Some((1, "2xx")),
        300..=399 => Some((2, "3xx")),
        400..=499 => Some((3, "4xx")),
        500..=599 => Some((4, "5xx")),
        _ => None,
    }
}

#[inline]
fn cache_status_index(status: &str) -> Option<(usize, &'static str)> {
    if status == "HIT" {
        Some((0, "HIT"))
    } else if status == "MISS" {
        Some((1, "MISS"))
    } else if status == "BYPASS" {
        Some((2, "BYPASS"))
    } else if status == "STALE" {
        Some((3, "STALE"))
    } else if status == "EXPIRED" {
        Some((4, "EXPIRED"))
    } else {
        None
    }
}

/// Lock-free cached handle for `nginora_connections_active{listener}`.
///
/// Resolves the underlying atomic Prometheus `IntGauge` once on first request via `OnceLock`,
/// eliminating per-request `RwLock` + SipHash overhead in the data plane while keeping
/// cardinality enforcement exact.
#[derive(Debug)]
pub struct ListenerMetricsHandle {
    listener: Arc<str>,
    gauge: OnceLock<(u64, Option<IntGauge>)>,
}

impl Clone for ListenerMetricsHandle {
    fn clone(&self) -> Self {
        Self::new(Arc::clone(&self.listener))
    }
}

impl ListenerMetricsHandle {
    /// Creates a lazy cached handle bound to `listener`.
    #[must_use]
    pub fn new(listener: impl Into<Arc<str>>) -> Self {
        Self {
            listener: listener.into(),
            gauge: OnceLock::new(),
        }
    }

    #[inline]
    fn fast_gauge(&self, metrics: &MetricsRegistry) -> Option<&IntGauge> {
        let (cached_id, opt_gauge) = self.gauge.get_or_init(|| {
            (
                metrics.id(),
                metrics.resolve_connections_active_gauge(&self.listener),
            )
        });
        if *cached_id == metrics.id() {
            opt_gauge.as_ref()
        } else {
            None
        }
    }

    /// Increments `nginora_connections_active` lock-free once initialized.
    #[inline]
    pub fn inc_active(&self, metrics: &MetricsRegistry) {
        if let Some(g) = self.fast_gauge(metrics) {
            g.inc();
        } else {
            metrics.inc_connections_active(&self.listener);
        }
    }

    /// Decrements `nginora_connections_active` lock-free once initialized.
    #[inline]
    pub fn dec_active(&self, metrics: &MetricsRegistry) {
        if let Some(g) = self.fast_gauge(metrics) {
            g.dec();
        } else {
            metrics.dec_connections_active(&self.listener);
        }
    }
}

/// Lock-free cached handle for per-route Prometheus request counters, latency histograms,
/// cache lookups, and upstream latency histograms.
///
/// Slots are lazily resolved via `OnceLock` ONLY when a given `(method, status_class)` or
/// cache status is actually observed, preserving exact `SeriesCardinalityGuard` accounting.
#[derive(Debug)]
pub struct RouteMetricsHandle {
    server: Arc<str>,
    location: Arc<str>,
    duration_hist: OnceLock<(u64, Option<Histogram>)>,
    get_counters: [OnceLock<(u64, Option<IntCounter>)>; 5],
    post_counters: [OnceLock<(u64, Option<IntCounter>)>; 5],
    cache_counters: [OnceLock<(u64, String, Option<IntCounter>)>; 5],
    upstream_hist: OnceLock<(u64, String, String, Option<Histogram>)>,
}

impl Clone for RouteMetricsHandle {
    fn clone(&self) -> Self {
        Self::new(Arc::clone(&self.server), Arc::clone(&self.location))
    }
}

impl RouteMetricsHandle {
    /// Creates a lazy cached handle bound to `(server, location)`.
    #[must_use]
    pub fn new(server: impl Into<Arc<str>>, location: impl Into<Arc<str>>) -> Self {
        Self {
            server: server.into(),
            location: location.into(),
            duration_hist: OnceLock::new(),
            get_counters: [
                OnceLock::new(),
                OnceLock::new(),
                OnceLock::new(),
                OnceLock::new(),
                OnceLock::new(),
            ],
            post_counters: [
                OnceLock::new(),
                OnceLock::new(),
                OnceLock::new(),
                OnceLock::new(),
                OnceLock::new(),
            ],
            cache_counters: [
                OnceLock::new(),
                OnceLock::new(),
                OnceLock::new(),
                OnceLock::new(),
                OnceLock::new(),
            ],
            upstream_hist: OnceLock::new(),
        }
    }

    /// Records `nginora_http_requests_total` and `nginora_http_request_duration_seconds`
    /// without per-request Prometheus `RwLock` lookups on warm routes.
    #[inline]
    pub fn record_http_request(
        &self,
        metrics: &MetricsRegistry,
        method: &str,
        status: u16,
        duration: Duration,
    ) {
        let fast_method = if method.eq_ignore_ascii_case("GET") {
            Some((&self.get_counters, "GET"))
        } else if method.eq_ignore_ascii_case("POST") {
            Some((&self.post_counters, "POST"))
        } else {
            None
        };

        let Some((slots, norm_method)) = fast_method else {
            metrics.record_http_request(&self.server, &self.location, method, status, duration);
            return;
        };
        let Some((idx, status_class)) = status_class_index(status) else {
            metrics.record_http_request(&self.server, &self.location, method, status, duration);
            return;
        };
        let Some(counter_slot) = slots.get(idx) else {
            metrics.record_http_request(&self.server, &self.location, method, status, duration);
            return;
        };

        let reg_id = metrics.id();
        let (c_id, opt_counter) = counter_slot.get_or_init(|| {
            (
                reg_id,
                metrics.resolve_http_counter(
                    &self.server,
                    &self.location,
                    norm_method,
                    status_class,
                ),
            )
        });
        let (h_id, opt_hist) = self.duration_hist.get_or_init(|| {
            (
                reg_id,
                metrics.resolve_http_duration_hist(&self.server, &self.location),
            )
        });

        if *c_id != reg_id || *h_id != reg_id {
            metrics.record_http_request(&self.server, &self.location, method, status, duration);
            return;
        }
        if let Some(counter) = opt_counter {
            counter.inc();
        }
        if let Some(hist) = opt_hist {
            hist.observe(duration.as_secs_f64());
        }
    }

    /// Records `nginora_cache_requests_total` without per-request `RwLock` lookups on warm zones.
    #[inline]
    pub fn record_cache_request(&self, metrics: &MetricsRegistry, zone: &str, status: &str) {
        let Some((idx, canonical_status)) = cache_status_index(status) else {
            metrics.record_cache_request(zone, status);
            return;
        };
        let Some(slot) = self.cache_counters.get(idx) else {
            metrics.record_cache_request(zone, status);
            return;
        };
        let reg_id = metrics.id();
        let (cached_id, cached_zone, opt_counter) = slot.get_or_init(|| {
            (
                reg_id,
                zone.to_owned(),
                metrics.resolve_cache_counter(zone, canonical_status),
            )
        });
        if *cached_id == reg_id && cached_zone == zone {
            if let Some(counter) = opt_counter {
                counter.inc();
            }
        } else {
            metrics.record_cache_request(zone, status);
        }
    }

    /// Records `nginora_upstream_request_duration_seconds` without per-request `RwLock` lookups
    /// when `(upstream, peer_addr)` matches the cached handle.
    #[inline]
    pub fn record_upstream_request(
        &self,
        metrics: &MetricsRegistry,
        upstream: &str,
        peer_addr: &str,
        duration: Duration,
    ) {
        let reg_id = metrics.id();
        let (cached_id, cached_up, cached_peer, opt_hist) = self.upstream_hist.get_or_init(|| {
            (
                reg_id,
                upstream.to_owned(),
                peer_addr.to_owned(),
                metrics.resolve_upstream_duration_hist(upstream, peer_addr),
            )
        });
        if *cached_id == reg_id && cached_up == upstream && cached_peer == peer_addr {
            if let Some(hist) = opt_hist {
                hist.observe(duration.as_secs_f64());
            }
        } else {
            metrics.record_upstream_request(upstream, peer_addr, duration);
        }
    }
}

/// Lightweight dedicated async HTTP/1.1 scrape endpoint server for `metrics { listen ...; path ...; }`,
/// gated by an `Arc<Semaphore>` capping concurrent scrape tasks (`NGN-SEC-066`).
pub struct MetricsServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    path: String,
    registry: Arc<MetricsRegistry>,
    max_concurrent_scrapes: usize,
    semaphore: Arc<Semaphore>,
}

impl MetricsServer {
    /// Binds the Prometheus scrape listener specified by [`MetricsConfig`] with the default
    /// [`DEFAULT_MAX_CONCURRENT_SCRAPES`] (`64`) task concurrency limit.
    ///
    /// Emits a warning log if `config.listen` binds to a non-loopback address (`NGN-SEC-066`).
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::Io`] if binding the TCP socket fails.
    pub async fn bind(
        config: &MetricsConfig,
        registry: Arc<MetricsRegistry>,
    ) -> Result<Self, TelemetryError> {
        Self::bind_with_max_concurrent_scrapes(config, registry, DEFAULT_MAX_CONCURRENT_SCRAPES)
            .await
    }

    /// Binds the Prometheus scrape listener with an explicit `max_concurrent_scrapes` semaphore limit.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::Io`] if binding the TCP socket fails.
    pub async fn bind_with_max_concurrent_scrapes(
        config: &MetricsConfig,
        registry: Arc<MetricsRegistry>,
        max_concurrent_scrapes: usize,
    ) -> Result<Self, TelemetryError> {
        let listener = TcpListener::bind(&config.listen).await?;
        let local_addr = listener.local_addr()?;
        if !local_addr.ip().is_loopback() {
            tracing::warn!(
                listen = %local_addr,
                "Prometheus /metrics listener is bound to a non-loopback address; restrict exposure via firewall or bind to 127.0.0.1"
            );
        }
        let path = if config.path.is_empty() {
            "/metrics".to_owned()
        } else {
            config.path.clone()
        };
        let cap = max_concurrent_scrapes.max(1);
        Ok(Self {
            listener,
            local_addr,
            path,
            registry,
            max_concurrent_scrapes: cap,
            semaphore: Arc::new(Semaphore::new(cap)),
        })
    }

    /// Overrides the maximum concurrent scrape limit on an already-bound [`MetricsServer`].
    #[must_use]
    pub fn with_max_concurrent_scrapes(mut self, max_concurrent_scrapes: usize) -> Self {
        let cap = max_concurrent_scrapes.max(1);
        self.max_concurrent_scrapes = cap;
        self.semaphore = Arc::new(Semaphore::new(cap));
        self
    }

    /// Returns the bound local [`SocketAddr`] (useful when binding to ephemeral port `:0` in tests).
    #[inline]
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the configured maximum number of concurrent scrape tasks (`NGN-SEC-066`).
    #[inline]
    #[must_use]
    pub const fn max_concurrent_scrapes(&self) -> usize {
        self.max_concurrent_scrapes
    }

    /// Returns a clone of the underlying concurrency-limiting [`Semaphore`].
    #[inline]
    #[must_use]
    pub fn scrape_semaphore(&self) -> Arc<Semaphore> {
        Arc::clone(&self.semaphore)
    }

    /// Serves a single HTTP/1.1 scrape connection over any async bidirectional byte stream
    /// (such as a `TcpStream` or `tokio::io::DuplexStream`).
    ///
    /// # Errors
    ///
    /// Returns [`std::io::Error`] if writing the HTTP response fails.
    pub async fn serve_stream<S>(
        stream: S,
        expected_path: &str,
        registry: &MetricsRegistry,
    ) -> Result<(), std::io::Error>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        handle_scrape_connection(stream, expected_path, registry).await
    }

    /// Serves a single HTTP/1.1 scrape connection gated by `semaphore` (`NGN-SEC-066`).
    ///
    /// If all `max_concurrent_scrapes` permits are currently held, immediately responds with
    /// `503 Service Unavailable` and returns `Ok(false)` without reading or encoding metrics.
    ///
    /// # Errors
    ///
    /// Returns [`std::io::Error`] if writing the response fails.
    pub async fn serve_stream_gated<S>(
        mut stream: S,
        expected_path: &str,
        registry: &MetricsRegistry,
        semaphore: &Semaphore,
    ) -> Result<bool, std::io::Error>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        match semaphore.try_acquire() {
            Ok(_permit) => {
                handle_scrape_connection(stream, expected_path, registry).await?;
                Ok(true)
            }
            Err(_) => {
                let _ = tokio::time::timeout(Duration::from_secs(2), async {
                    stream
                        .write_all(
                            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await?;
                    stream.flush().await
                })
                .await;
                Ok(false)
            }
        }
    }

    /// Serves `GET <path>` (and `HEAD <path>`) until `shutdown` transitions to `true`, strictly
    /// capping active spawned scrape tasks via `self.semaphore` (`NGN-SEC-066`).
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::Io`] only on unrecoverable accept loop failure.
    pub async fn serve(self, mut shutdown: watch::Receiver<bool>) -> Result<(), TelemetryError> {
        let path = Arc::new(self.path);
        loop {
            if *shutdown.borrow() {
                return Ok(());
            }

            let permit = tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return Ok(());
                    }
                    continue;
                }
                acquired = Arc::clone(&self.semaphore).acquire_owned() => {
                    match acquired {
                        Ok(p) => p,
                        Err(_) => return Ok(()),
                    }
                }
            };

            tokio::select! {
                changed = shutdown.changed() => {
                    drop(permit);
                    if changed.is_err() || *shutdown.borrow() {
                        return Ok(());
                    }
                }
                accepted = self.listener.accept() => {
                    match accepted {
                        Ok((stream, _peer)) => {
                            let registry = Arc::clone(&self.registry);
                            let expected_path = Arc::clone(&path);
                            tokio::spawn(async move {
                                let _held_permit = permit;
                                let _ = handle_scrape_connection(stream, &expected_path, &registry).await;
                            });
                        }
                        Err(err) => {
                            drop(permit);
                            tracing::warn!(error = %err, "metrics scrape accept error");
                        }
                    }
                }
            }
        }
    }
}

async fn handle_scrape_connection<S>(
    mut stream: S,
    expected_path: &str,
    registry: &MetricsRegistry,
) -> Result<(), std::io::Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buf = [0_u8; 4096];
    let mut filled = 0_usize;

    // Bounded 4 KiB header read with strict 5-second timeout against Slowloris scrapers.
    let read_result = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let dst = match buf.get_mut(filled..) {
                Some(slice) if !slice.is_empty() => slice,
                _ => return Ok::<usize, std::io::Error>(filled),
            };
            let n = stream.read(dst).await?;
            if n == 0 {
                return Ok(filled);
            }
            filled = filled.saturating_add(n);
            if let Some(window) = buf.get(..filled)
                && (window.windows(4).any(|w| w == b"\r\n\r\n")
                    || window.windows(2).any(|w| w == b"\n\n"))
            {
                return Ok(filled);
            }
        }
    })
    .await;

    let total = match read_result {
        Ok(Ok(n)) if n > 0 => n,
        _ => return Ok(()),
    };

    let req_bytes = buf.get(..total).unwrap_or(&[]);
    let req_str = match std::str::from_utf8(req_bytes) {
        Ok(s) => s,
        Err(_) => {
            stream
                .write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await?;
            return Ok(());
        }
    };

    let first_line = req_str.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("");
    let target_path = raw_target.split('?').next().unwrap_or("");

    if method != "GET" && method != "HEAD" {
        stream
            .write_all(
                b"HTTP/1.1 405 Method Not Allowed\r\nAllow: GET, HEAD\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await?;
        return Ok(());
    }

    if target_path != expected_path {
        stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await?;
        return Ok(());
    }

    match registry.encode_bytes() {
        Ok(body) => {
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {PROMETHEUS_CONTENT_TYPE}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = tokio::time::timeout(Duration::from_secs(5), async {
                stream.write_all(header.as_bytes()).await?;
                if method == "GET" {
                    stream.write_all(&body).await?;
                }
                stream.flush().await
            })
            .await;
        }
        Err(_) => {
            stream
                .write_all(
                    b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await?;
        }
    }

    Ok(())
}
