#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! Configuration IR, include/glob resolver, semantic validator, Nginx compatibility linter,
//! `ConfigDiff`, and `RuntimeOverlay` for Nginora.
//!
//! Layer 1 crate: strictly pure IR, validation, linting, and diffing with zero Pingora or
//! Layer-2 crate coupling.

pub mod diagnostics;
pub mod include;
pub mod lower;
pub mod overlay;
pub mod units;
mod validate;

pub use diagnostics::{
    LoadedSource, MietteDiagnostic, SourceMap, format_expanded_conf_redacted, render_diagnostics,
};
pub use include::{
    IncludeResolver, MAX_CONFIG_FILE_BYTES, MAX_GLOB_MATCHES, MAX_INCLUDE_DEPTH,
    MAX_MERGED_BLOCK_DEPTH, MAX_TOTAL_INCLUDES, ResolvedAst,
};
pub use lower::CompileOptions;
pub use units::default_upstream_deny_cidrs;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use ipnet::IpNet;
use nginora_ast::SourceSpan;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Canonical IR schema version emitted in `nginora dump` and `GET /v1/config`.
pub const CONFIG_SCHEMA_VERSION: &str = "1.0";

// ============================================================================
// Diagnostics & Error Registry
// ============================================================================

/// Stable Nginora diagnostic code registry (`docs/CONFIG_SYNTAX_AND_NGINX_COMPAT.md` §8.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DiagnosticCode {
    /// `NGN-E0001`: Unterminated string literal.
    E0001,
    /// `NGN-E0002`: Missing semicolon `;` or unexpected token.
    E0002,
    /// `NGN-E0003`: Unclosed block `{`.
    E0003,
    /// `NGN-E0004`: Included literal file not found.
    E0004,
    /// `NGN-E0005`: Circular `include` detected.
    E0005,
    /// `NGN-E0006`: Include nesting depth exceeds limit (16).
    E0006,
    /// `NGN-E0101`: Directive not allowed in this context.
    E0101,
    /// `NGN-E0102`: Invalid argument count for directive.
    E0102,
    /// `NGN-E0103`: Invalid argument value (size, duration, rate, CIDR, regex, port).
    E0103,
    /// `NGN-E0104`: Unknown directive.
    E0104,
    /// `NGN-E0110`: Duplicate `default_server` for the same listener socket.
    E0110,
    /// `NGN-E0120`: Static URI in `proxy_pass` forbidden inside regex location.
    E0120,
    /// `NGN-E0121`: Static URI in `proxy_pass` forbidden inside named `@location`.
    E0121,
    /// `NGN-E0130`: Unsupported directive inside `if` block.
    E0130,
    /// `NGN-E0135`: Circular `map`/`geo` variable dependency cycle.
    E0135,
    /// `NGN-E0140`: Plaintext non-loopback `admin_api` listener forbidden.
    E0140,
    /// `NGN-E0145`: ACME `challenge http-01` enabled without a plaintext port-80 listener.
    E0145,
    /// `NGN-E0150`: Distributed `rate_limit_backend` configured with `on_error=fail_closed` while Redis backend is unavailable.
    E0150,
    /// `NGN-E0199`: Unsupported Nginx directive (with migration guidance).
    E0199,
    /// `NGN-W0201`: Child `add_header` wipes inherited parent headers (suggest `inherit`).
    W0201,
    /// `NGN-W0202`: Child `proxy_set_header` wipes inherited parent headers.
    W0202,
    /// `NGN-W0205`: `proxy_pass` trailing-slash mismatch may corrupt upstream paths.
    W0205,
    /// `NGN-W0210`: `ssl_protocols` includes deprecated TLS < 1.2.
    W0210,
    /// `NGN-W0215`: Unreachable or shadowed regex `location`.
    W0215,
    /// `NGN-W0220`: Distributed `rate_limit_backend` configured with `on_error=fail_open` falls back to local per-node GCRA.
    W0220,
    /// `NGN-I0301`: Tier-3 Nginx compatibility directive accepted as Pingora-managed no-op.
    I0301,
    /// `NGN-E0401`: Listener or process binding changed during `SIGHUP` (requires Tier-2 upgrade).
    E0401,
    /// `NGN-E0402`: Tier-2 `upgrade_sock` FD handoff failed (old process preserved).
    E0402,
}

impl DiagnosticCode {
    /// Returns the stable string identifier (e.g. `"NGN-E0104"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::E0001 => "NGN-E0001",
            Self::E0002 => "NGN-E0002",
            Self::E0003 => "NGN-E0003",
            Self::E0004 => "NGN-E0004",
            Self::E0005 => "NGN-E0005",
            Self::E0006 => "NGN-E0006",
            Self::E0101 => "NGN-E0101",
            Self::E0102 => "NGN-E0102",
            Self::E0103 => "NGN-E0103",
            Self::E0104 => "NGN-E0104",
            Self::E0110 => "NGN-E0110",
            Self::E0120 => "NGN-E0120",
            Self::E0121 => "NGN-E0121",
            Self::E0130 => "NGN-E0130",
            Self::E0135 => "NGN-E0135",
            Self::E0140 => "NGN-E0140",
            Self::E0145 => "NGN-E0145",
            Self::E0150 => "NGN-E0150",
            Self::E0199 => "NGN-E0199",
            Self::W0201 => "NGN-W0201",
            Self::W0202 => "NGN-W0202",
            Self::W0205 => "NGN-W0205",
            Self::W0210 => "NGN-W0210",
            Self::W0215 => "NGN-W0215",
            Self::W0220 => "NGN-W0220",
            Self::I0301 => "NGN-I0301",
            Self::E0401 => "NGN-E0401",
            Self::E0402 => "NGN-E0402",
        }
    }
}

impl fmt::Display for DiagnosticCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Diagnostic severity level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Fatal configuration error preventing startup or reload.
    Error,
    /// Compatibility or security warning (promoted to error under `--strict`).
    Warning,
    /// Informational notice (e.g., Tier-3 Nginx no-op directive).
    Info,
}

/// Structured configuration diagnostic with optional source span and remediation hint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Error)]
#[error("[{code}] {message}")]
pub struct Diagnostic {
    /// Stable diagnostic code (`NGN-Exxxx` / `NGN-Wxxxx` / `NGN-Ixxxx`).
    pub code: DiagnosticCode,
    /// Diagnostic severity.
    pub severity: Severity,
    /// Human-readable error or warning message.
    pub message: String,
    /// Source span inside the offending `.conf` file, if available.
    pub span: Option<SourceSpan>,
    /// Optional remediation or migration hint.
    pub help: Option<String>,
}

impl Diagnostic {
    /// Constructs an error-level [`Diagnostic`].
    #[must_use]
    pub fn error(
        code: DiagnosticCode,
        message: impl Into<String>,
        span: Option<SourceSpan>,
        help: Option<String>,
    ) -> Self {
        Self {
            code,
            severity: Severity::Error,
            message: message.into(),
            span,
            help,
        }
    }

    /// Constructs a warning-level [`Diagnostic`].
    #[must_use]
    pub fn warning(
        code: DiagnosticCode,
        message: impl Into<String>,
        span: Option<SourceSpan>,
        help: Option<String>,
    ) -> Self {
        Self {
            code,
            severity: Severity::Warning,
            message: message.into(),
            span,
            help,
        }
    }

    /// Constructs an info-level [`Diagnostic`].
    #[must_use]
    pub fn info(
        code: DiagnosticCode,
        message: impl Into<String>,
        span: Option<SourceSpan>,
        help: Option<String>,
    ) -> Self {
        Self {
            code,
            severity: Severity::Info,
            message: message.into(),
            span,
            help,
        }
    }
}

// ============================================================================
// Secret Redaction & Value Types
// ============================================================================

/// Redacted secret wrapper whose `Debug`, `Display`, and `Serialize` always emit `"[REDACTED]"`.
///
/// Zeroizes underlying memory on drop.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SecretString(String);

impl SecretString {
    /// Wraps a sensitive string value.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Explicitly exposes the inner secret slice for authorized consumers.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Returns `true` if the underlying secret string is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Serialize for SecretString {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str("[REDACTED]")
    }
}

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Ok(Self(value))
    }
}

/// Byte size value parsed from Nginx size units (`k`/`K`, `m`/`M`, `g`/`G`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub struct SizeBytes(pub u64);

impl SizeBytes {
    /// Returns the size in bytes as `u64`.
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0
    }

    /// Returns the size in bytes as `usize`, saturating on 32-bit platforms.
    #[must_use]
    pub const fn as_usize(self) -> usize {
        if self.0 > usize::MAX as u64 {
            usize::MAX
        } else {
            self.0 as usize
        }
    }
}

/// Duration value parsed from Nginx time units (`ms`, `s`, `m`, `h`, `d`, `w`, `M`, `y`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub struct DurationSpec {
    /// Duration stored in milliseconds.
    pub millis: u64,
}

impl DurationSpec {
    /// Creates a [`DurationSpec`] from seconds.
    #[must_use]
    pub const fn from_secs(secs: u64) -> Self {
        Self {
            millis: secs.saturating_mul(1000),
        }
    }

    /// Creates a [`DurationSpec`] from milliseconds.
    #[must_use]
    pub const fn from_millis(millis: u64) -> Self {
        Self { millis }
    }

    /// Converts to [`std::time::Duration`].
    #[must_use]
    pub const fn as_duration(self) -> Duration {
        Duration::from_millis(self.millis)
    }
}

/// Request rate specification parsed from Nginx `rate=100r/s` or `rate=30r/m`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RateSpec {
    /// Number of permitted requests per `period`.
    pub requests: u64,
    /// Period duration (typically 1 second or 1 minute).
    pub period: DurationSpec,
}

impl Default for RateSpec {
    fn default() -> Self {
        Self {
            requests: 1,
            period: DurationSpec::from_secs(1),
        }
    }
}

// ============================================================================
// Core Enums
// ============================================================================

/// Nginx + Nginora `location` matching modifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocationModifier {
    /// Exact URI match (`location = /path`).
    Exact,
    /// Preferential prefix match (`location ^~ /prefix`) skipping regexes.
    PreferentialPrefix,
    /// Standard prefix match (`location /prefix`).
    #[default]
    Prefix,
    /// Case-sensitive regex match (`location ~ pattern`).
    RegexCaseSensitive,
    /// Case-insensitive regex match (`location ~* pattern`).
    RegexCaseInsensitive,
    /// Named internal location (`location @name`).
    Named,
    /// Parameterized API Gateway route (`location ~matchit /v1/{id}`).
    Matchit,
}

/// Upstream load-balancing algorithm.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LbAlgorithm {
    /// Weighted Round-Robin (Nginx default).
    #[default]
    WeightedRoundRobin,
    /// Least active connections (`least_conn`).
    LeastConn,
    /// Client IP hash (`ip_hash`).
    IpHash,
    /// Generic key hash (`hash <key> [consistent];`).
    Hash {
        /// Key template expression.
        key: String,
        /// Whether consistent Ketama hashing is enabled.
        consistent: bool,
    },
    /// Random or Power-of-Two-Choices (`random [two [least_conn]];`).
    Random {
        /// Power-of-Two-Choices enabled.
        two: bool,
        /// Select least-connected of the two random choices.
        least_conn: bool,
    },
}

/// Native WAF operating mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WafMode {
    /// WAF disabled.
    #[default]
    Off,
    /// Inspect and emit telemetry/logs without blocking.
    DetectOnly,
    /// Block offending requests with HTTP `403`.
    Block,
    /// Serve stateless HMAC JS/PoW challenge for browser traffic.
    Challenge,
}

/// Native WAF built-in or custom ruleset profile.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WafRuleset {
    /// Balanced OWASP CRS core profile (`crs_core`).
    #[default]
    CrsCore,
    /// Strict OWASP CRS profile (`crs_strict`).
    CrsStrict,
    /// Custom external ruleset file or identifier.
    Custom(String),
}

/// Behavior when an inspectable request body exceeds `inspect_body_limit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnBodyLimit {
    /// Inspect the leading prefix and mark `waf_body_truncated`.
    #[default]
    InspectPrefix,
    /// Reject oversized inspectable bodies with `413 Content Too Large`.
    Reject413,
}

/// Supported ACME challenge mechanisms.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AcmeChallenge {
    /// HTTP-01 challenge served at `/.well-known/acme-challenge/*` on port 80.
    #[default]
    Http01,
    /// TLS-ALPN-01 challenge served on ALPN `acme-tls/1`.
    TlsAlpn01,
    /// DNS-01 challenge via configured provider (supports wildcards).
    Dns01 {
        /// DNS provider identifier (`cloudflare`, `route53`, `webhook`).
        provider: String,
    },
}

/// Process shutdown behavior on `SIGTERM`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShutdownSignalMode {
    /// Fast shutdown (Nginx parity default).
    #[default]
    Fast,
    /// Full graceful connection draining (recommended for containers/K8s).
    Graceful,
}

/// Dual-tier reload classification produced by [`ConfigDiff::classify`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReloadTier {
    /// Atomic in-process `ArcSwap` snapshot swap (`< 5 ms`, zero worker respawn).
    Tier1Soft,
    /// Listener or OS-level change requiring Pingora UDS `SCM_RIGHTS` FD handoff upgrade.
    Tier2Upgrade,
}

// ============================================================================
// Canonical IR Structs (`NginoraConfig`)
// ============================================================================

/// Canonical strongly-typed Intermediate Representation compiled from `.conf` files.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NginoraConfig {
    /// Schema version string (`"1.0"`).
    pub schema_version: String,
    /// Global `main` context directives.
    pub main: MainConfig,
    /// `events {}` block directives.
    pub events: EventsConfig,
    /// Optional `admin_api {}` Control Plane configuration.
    pub admin_api: Option<AdminApiConfig>,
    /// Optional `acme {}` Auto-TLS configuration.
    pub acme: Option<AcmeConfig>,
    /// Optional `metrics {}` Prometheus listener configuration.
    pub metrics: Option<MetricsConfig>,
    /// Optional `tracing {}` OpenTelemetry configuration.
    pub tracing: Option<TracingConfig>,
    /// `http {}` proxy, routing, upstream, and WAF configuration.
    pub http: HttpConfig,
    /// Optional top-level L4 TCP/UDP `stream {}` configuration.
    #[serde(default)]
    pub stream: Option<StreamConfig>,
    /// Optional multi-node `cluster {}` state synchronization configuration.
    #[serde(default)]
    pub cluster: Option<ClusterConfig>,
}

impl Default for NginoraConfig {
    fn default() -> Self {
        Self {
            schema_version: CONFIG_SCHEMA_VERSION.to_owned(),
            main: MainConfig::default(),
            events: EventsConfig::default(),
            admin_api: None,
            acme: None,
            metrics: None,
            tracing: None,
            http: HttpConfig::default(),
            stream: None,
            cluster: None,
        }
    }
}

/// Worker thread configuration (`worker_processes auto | <N>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkerProcesses {
    /// Match available CPU cores (`auto`).
    #[default]
    Auto,
    /// Explicit thread count.
    Count(usize),
}

/// Error log target and verbosity level.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorLogConfig {
    /// Output target (`stderr`, file path, or syslog).
    pub target: String,
    /// Minimum log level (`debug`, `info`, `notice`, `warn`, `error`, `crit`, `alert`, `emerg`).
    pub level: String,
}

impl Default for ErrorLogConfig {
    fn default() -> Self {
        Self {
            target: "stderr".to_owned(),
            level: "warn".to_owned(),
        }
    }
}

/// Top-level `main` context directives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MainConfig {
    /// Number of worker threads (`worker_processes`).
    pub worker_processes: WorkerProcesses,
    /// Optional OS user (and group) to drop privileges to after binding sockets.
    pub user: Option<String>,
    /// Optional OS group specified alongside `user`.
    pub group: Option<String>,
    /// PID file path.
    pub pid: String,
    /// Daemonize flag (`daemon on|off`).
    pub daemon: bool,
    /// Error log configuration.
    pub error_log: ErrorLogConfig,
    /// Pingora Tier-2 UDS FD handoff socket path (`upgrade_sock`).
    pub upgrade_sock: String,
    /// Grace period in seconds before forcing connection drain during upgrade/shutdown.
    pub grace_period_seconds: u64,
    /// Maximum graceful shutdown drain timeout in seconds.
    pub graceful_shutdown_timeout_seconds: u64,
    /// Whether `SIGHUP` automatically escalates to Tier-2 upgrade on listener change.
    pub auto_upgrade_on_listener_change: bool,
    /// Shutdown mode when receiving `SIGTERM`.
    pub shutdown_on_sigterm: ShutdownSignalMode,
}

impl Default for MainConfig {
    fn default() -> Self {
        Self {
            worker_processes: WorkerProcesses::Auto,
            user: None,
            group: None,
            pid: "/run/nginora/nginora.pid".to_owned(),
            daemon: false,
            error_log: ErrorLogConfig::default(),
            upgrade_sock: "/run/nginora/upgrade.sock".to_owned(),
            grace_period_seconds: 30,
            graceful_shutdown_timeout_seconds: 300,
            auto_upgrade_on_listener_change: false,
            shutdown_on_sigterm: ShutdownSignalMode::Fast,
        }
    }
}

/// `events {}` context directives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventsConfig {
    /// Maximum concurrent downstream connections per listener budget.
    pub worker_connections: usize,
}

impl Default for EventsConfig {
    fn default() -> Self {
        Self {
            worker_connections: 4096,
        }
    }
}

/// Isolated Dynamic Control Plane Admin API configuration (`admin_api {}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminApiConfig {
    /// Bind address (`unix:/run/nginora/admin.sock` or `ip:port`).
    pub listen: String,
    /// Unix socket file mode (e.g., `0o660`), if listening on UDS.
    pub mode: Option<u32>,
    /// Optional Unix socket group name.
    pub group: Option<String>,
    /// Enable TLS on TCP listener.
    pub ssl: bool,
    /// Server certificate path for TCP TLS.
    pub ssl_certificate: Option<String>,
    /// Server private key path for TCP TLS.
    pub ssl_certificate_key: Option<SecretString>,
    /// Client CA certificate path for mTLS verification.
    pub ssl_client_certificate: Option<String>,
    /// Require mTLS client verification.
    pub ssl_verify_client: bool,
    /// Optional constant-time-verified Bearer tokens.
    pub bearer_tokens: Vec<SecretString>,
    /// Whether `POST /v1/config/reload` accepts pushed config bodies.
    pub allow_api_config_push: bool,
    /// Optional path to persist `RuntimeOverlay` JSON across restarts (`0600`).
    pub overlay_state_file: Option<String>,
    /// Optional path for immutable JSONL Admin API audit log.
    pub audit_log: Option<String>,
    /// Maximum number of compact IR epochs retained for rollback (default 10).
    pub rollback_history_size: usize,
}

impl Default for AdminApiConfig {
    fn default() -> Self {
        Self {
            listen: "unix:/run/nginora/admin.sock".to_owned(),
            mode: Some(0o660),
            group: None,
            ssl: false,
            ssl_certificate: None,
            ssl_certificate_key: None,
            ssl_client_certificate: None,
            ssl_verify_client: false,
            bearer_tokens: Vec::new(),
            allow_api_config_push: false,
            overlay_state_file: None,
            audit_log: None,
            rollback_history_size: 10,
        }
    }
}

/// Automated TLS / ACME configuration (`acme {}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcmeConfig {
    /// Contact email registered with the ACME CA.
    pub email: String,
    /// ACME directory URL (defaults to Let's Encrypt production).
    pub directory: String,
    /// Directory storing account credentials and issued certs (`0700` dir / `0600` files).
    pub storage: String,
    /// ACME challenge method.
    pub challenge: AcmeChallenge,
    /// Renewal lead time before certificate expiry (default 30 days).
    pub renew_before: DurationSpec,
    /// Key type (`ecdsa-p256`, `ecdsa-p384`, `rsa-2048`, `rsa-4096`).
    pub key_type: String,
    /// Optional DNS-01 API token (redacted).
    pub dns_token: Option<SecretString>,
    /// Optional External Account Binding Key ID (`eab_kid`).
    #[serde(default)]
    pub eab_kid: Option<String>,
    /// Optional External Account Binding base64url HMAC key (`eab_hmac_key`, redacted).
    #[serde(default)]
    pub eab_hmac_key: Option<SecretString>,
    /// Optional DNS-01 hosted zone ID (`dns_zone_id`).
    #[serde(default)]
    pub dns_zone_id: Option<String>,
    /// Optional DNS-01 webhook endpoint URL (`dns_webhook_url`).
    #[serde(default)]
    pub dns_webhook_url: Option<String>,
}

impl Default for AcmeConfig {
    fn default() -> Self {
        Self {
            email: String::new(),
            directory: "https://acme-v02.api.letsencrypt.org/directory".to_owned(),
            storage: "/var/lib/nginora/acme".to_owned(),
            challenge: AcmeChallenge::Http01,
            renew_before: DurationSpec::from_secs(30 * 86_400),
            key_type: "ecdsa-p256".to_owned(),
            dns_token: None,
            eab_kid: None,
            eab_hmac_key: None,
            dns_zone_id: None,
            dns_webhook_url: None,
        }
    }
}

/// Native Prometheus `/metrics` listener configuration (`metrics {}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsConfig {
    /// Listen socket address (e.g., `127.0.0.1:9100`).
    pub listen: String,
    /// Scrape endpoint path (default `"/metrics"`).
    pub path: String,
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:9100".to_owned(),
            path: "/metrics".to_owned(),
        }
    }
}

/// Native OpenTelemetry tracing configuration (`tracing {}`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TracingConfig {
    /// OTLP/HTTP collector endpoint URL.
    pub otlp_endpoint: String,
    /// Logical service name emitted in trace resources.
    pub service_name: String,
    /// Head-based sampling ratio in `[0.0, 1.0]`.
    pub sample_ratio: f64,
}

impl Default for TracingConfig {
    fn default() -> Self {
        Self {
            otlp_endpoint: "http://127.0.0.1:4318/v1/traces".to_owned(),
            service_name: "nginora".to_owned(),
            sample_ratio: 0.1,
        }
    }
}

/// Access log configuration (`access_log`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessLogConfig {
    /// Target path, `stdout`, `stderr`, or `off`.
    pub target: String,
    /// Named format (`combined`, `json`, or custom `log_format` name).
    pub format: String,
    /// Optional write buffer size.
    pub buffer: Option<SizeBytes>,
    /// Optional flush interval.
    pub flush: Option<DurationSpec>,
    /// Disable access logging if `true`.
    pub off: bool,
}

/// Dynamic DNS resolver configuration (`resolver` / `dns_resolver`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsResolverConfig {
    /// Upstream DNS nameserver addresses.
    pub servers: Vec<String>,
    /// Optional TTL override (`valid=30s`).
    pub valid: Option<DurationSpec>,
    /// Lookup timeout (`resolver_timeout`).
    pub timeout: DurationSpec,
}

impl Default for DnsResolverConfig {
    fn default() -> Self {
        Self {
            servers: Vec::new(),
            valid: None,
            timeout: DurationSpec::from_secs(5),
        }
    }
}

/// Optional distributed Redis backend for `limit_req` (`rate_limit_backend`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateLimitBackendConfig {
    /// Redis connection URL (credentials redacted on dump).
    pub url: SecretString,
    /// Key prefix in Redis.
    pub prefix: String,
    /// Per-call Redis timeout.
    pub timeout: DurationSpec,
    /// Whether to fall back to local exact GCRA (`true`) or reject (`false`) on Redis error.
    pub fail_open: bool,
}

/// Response compression configuration (`gzip`, `brotli`, `zstd`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompressionConfig {
    /// Enable gzip response compression.
    pub gzip: bool,
    /// Minimum response length in bytes before compressing.
    pub gzip_min_length: usize,
    /// Gzip compression level (`1..=9`).
    pub gzip_comp_level: u32,
    /// Emit `Vary: Accept-Encoding`.
    pub gzip_vary: bool,
    /// MIME types eligible for compression.
    pub gzip_types: Vec<String>,
    /// Enable Brotli response compression.
    pub brotli: bool,
    /// Enable Zstd response compression.
    pub zstd: bool,
}

impl Default for CompressionConfig {
    fn default() -> Self {
        Self {
            gzip: false,
            gzip_min_length: 20,
            gzip_comp_level: 1,
            gzip_vary: false,
            gzip_types: vec!["text/html".to_owned()],
            brotli: false,
            zstd: false,
        }
    }
}

/// Header mutation directive (`add_header` or `proxy_set_header`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderDirective {
    /// Header name.
    pub name: String,
    /// Header value template (may reference `$var`).
    pub value: String,
    /// For `add_header`: apply to all status codes (`always`).
    pub always: bool,
    /// Nginora extension: append/merge with parent headers instead of replacing (`inherit`).
    pub inherit: bool,
}

/// `allow` / `deny` CIDR or `all` rule in declaration order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessRule {
    /// Permit matching client IP/CIDR or `"all"`.
    Allow(String),
    /// Deny matching client IP/CIDR or `"all"`.
    Deny(String),
}

/// Symlink traversal policy for static file resolution (`disable_symlinks`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisableSymlinks {
    /// Symlinks in file paths are allowed (`disable_symlinks off;`, Nginx default).
    #[default]
    Off,
    /// Reject file paths where any component (after optional `from`) is a symlink (`on`).
    On {
        /// Optional prefix path before which symlinks are not checked (`from=...`).
        #[serde(default)]
        from: Option<String>,
    },
    /// Reject symlinks only when symlink owner UID differs from target owner UID (`if_not_owner`).
    IfNotOwner {
        /// Optional prefix path before which symlinks are not checked (`from=...`).
        #[serde(default)]
        from: Option<String>,
    },
}

/// Maximum number and size of buffers for reading large client request header blocks
/// (`large_client_header_buffers <number> <size>;`, default `4` × `8 KiB` = `32 KiB`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LargeClientHeaderBuffers {
    /// Buffer count (`>= 1`, default `4`).
    pub count: usize,
    /// Per-buffer size in bytes (`>= 1024`, default `8 KiB`).
    pub size: SizeBytes,
}

impl LargeClientHeaderBuffers {
    /// Total header block byte budget (`count * size`), saturating on overflow.
    #[must_use]
    pub const fn total_bytes(self) -> u64 {
        (self.count as u64).saturating_mul(self.size.0)
    }
}

impl Default for LargeClientHeaderBuffers {
    fn default() -> Self {
        Self {
            count: 4,
            size: SizeBytes(8 * 1024),
        }
    }
}

/// Method-scoped access control and proxy override (`limit_except <METHOD> ... { ... }`).
///
/// Per Nginx semantics, specifying `"GET"` automatically exempts `"HEAD"` as well.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LimitExceptConfig {
    /// Exempted HTTP methods (uppercase, e.g., `["GET", "HEAD"]`).
    pub methods: Vec<String>,
    /// `allow` / `deny` rules applied to requests whose method is NOT in `methods`.
    #[serde(default)]
    pub access_rules: Vec<AccessRule>,
    /// Optional `proxy_pass` target applied to requests whose method is NOT in `methods`.
    #[serde(default)]
    pub proxy_pass: Option<String>,
}

impl LimitExceptConfig {
    /// Returns `true` if `method` is exempted by this `limit_except` block (matching
    /// case-insensitively and honoring Nginx's rule that `GET` implies `HEAD`).
    #[must_use]
    pub fn is_method_exempt(&self, method: &str) -> bool {
        self.methods.iter().any(|m| {
            m.eq_ignore_ascii_case(method)
                || (m.eq_ignore_ascii_case("GET") && method.eq_ignore_ascii_case("HEAD"))
        })
    }
}

const fn default_http2_max_concurrent_streams() -> u32 {
    128
}

const fn default_true() -> bool {
    true
}

const fn default_one_u32() -> u32 {
    1
}

const fn default_waf_paranoia_level() -> u8 {
    2
}

const fn default_brotli_comp_level() -> u32 {
    6
}

const fn default_zstd_comp_level() -> u32 {
    3
}

const fn default_cluster_sync_interval() -> DurationSpec {
    DurationSpec::from_secs(5)
}

const fn default_send_timeout() -> DurationSpec {
    DurationSpec::from_secs(60)
}

fn default_proxy_cache_methods() -> Vec<String> {
    vec!["GET".to_owned(), "HEAD".to_owned()]
}

fn default_sub_filter_types() -> Vec<String> {
    vec!["text/html".to_owned()]
}

/// Typed `proxy_redirect` rewrite rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyRedirectRule {
    /// Disable `Location`/`Refresh` rewriting (`proxy_redirect off;`).
    Off,
    /// Rewrite using the default `proxy_pass` and `location` prefix (`proxy_redirect default;`).
    Default,
    /// Exact/prefix replacement (`proxy_redirect <from> <to>;`).
    Exact {
        /// Prefix matched at the start of `Location` / `Refresh`.
        from: String,
        /// Replacement prefix (supports variables).
        to: String,
    },
    /// Regular expression replacement (`proxy_redirect ~<pattern> <replacement>;`).
    Regex {
        /// Regular expression pattern without leading `~` or `~*`.
        pattern: String,
        /// Case-insensitive (`~*`) flag.
        #[serde(default)]
        case_insensitive: bool,
        /// Replacement template (supports `$1`..`$9` and variables).
        replacement: String,
    },
}

/// Pre-compressed static file lookup mode (`gzip_static`, `brotli_static`, `zstd_static`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StaticCompressionMode {
    /// Disabled (`off`, default).
    #[default]
    Off,
    /// Serve pre-compressed sibling file when client accepts encoding (`on`).
    On,
    /// Always serve pre-compressed sibling file regardless of `Accept-Encoding` (`always`).
    Always,
}

/// Extended compression settings (`gzip_static`, `brotli_static`, `zstd_static`, `brotli_comp_level`, `zstd_comp_level`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CompressionExtConfig {
    /// Pre-compressed `.gz` lookup (`gzip_static`).
    pub gzip_static: StaticCompressionMode,
    /// Pre-compressed `.br` lookup (`brotli_static`).
    pub brotli_static: StaticCompressionMode,
    /// Pre-compressed `.zst` lookup (`zstd_static`).
    pub zstd_static: StaticCompressionMode,
    /// Brotli compression quality (`1..=11`, default `6`).
    #[serde(default = "default_brotli_comp_level")]
    pub brotli_comp_level: u32,
    /// Zstd compression level (`1..=21`, default `3`).
    #[serde(default = "default_zstd_comp_level")]
    pub zstd_comp_level: u32,
}

impl Default for CompressionExtConfig {
    fn default() -> Self {
        Self {
            gzip_static: StaticCompressionMode::Off,
            brotli_static: StaticCompressionMode::Off,
            zstd_static: StaticCompressionMode::Off,
            brotli_comp_level: default_brotli_comp_level(),
            zstd_comp_level: default_zstd_comp_level(),
        }
    }
}

/// Directory listing output format (`autoindex_format html|json|xml`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoindexFormat {
    /// Classic HTML directory listing (`html`, default).
    #[default]
    Html,
    /// JSON directory listing (`json`).
    Json,
    /// XML directory listing (`xml`).
    Xml,
}

/// Extended directory listing options (`autoindex_format`, `autoindex_exact_size`, `autoindex_localtime`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(default)]
pub struct AutoindexOptions {
    /// Directory listing output format (`autoindex_format`).
    pub format: AutoindexFormat,
    /// Show exact file sizes in bytes (`on`, default) or rounded units (`off`).
    #[serde(default = "default_true")]
    pub exact_size: bool,
    /// Format timestamps in local timezone (`on`) or UTC (`off`, default).
    pub localtime: bool,
}

impl Default for AutoindexOptions {
    fn default() -> Self {
        Self {
            format: AutoindexFormat::Html,
            exact_size: true,
            localtime: false,
        }
    }
}

/// `proxy_cookie_domain` / `proxy_cookie_path` rewrite rule.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyCookieRewriteRule {
    /// Match pattern (literal or regex body without `~`/`~*`).
    pub pattern: String,
    /// Replacement string (supports `$1`..`$9` and variables).
    pub replacement: String,
    /// Whether `pattern` is a regular expression (`~` or `~*`).
    pub is_regex: bool,
    /// Whether regex matching is case-insensitive (`~*`).
    pub case_insensitive: bool,
}

/// `proxy_cookie_flags` rule modifying `Set-Cookie` attributes.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyCookieFlagRule {
    /// Cookie name or regex pattern (without leading `~`/`~*`).
    pub cookie: String,
    /// Whether `cookie` is a regular expression (`~` or `~*`).
    pub is_regex: bool,
    /// Whether regex matching is case-insensitive (`~*`).
    pub case_insensitive: bool,
    /// Cookie flags (`secure`, `nosecure`, `httponly`, `nohttponly`, `samesite=strict|lax|none`, `nosamesite`).
    pub flags: Vec<String>,
}

/// `sub_filter <pattern> <replacement>;` response body substitution rule.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SubFilterRule {
    /// Case-insensitive substring pattern to match.
    pub pattern: String,
    /// Replacement string (supports variables).
    pub replacement: String,
}

/// Logical combination mode for `allow`/`deny` + authentication directives (`satisfy all | any;`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SatisfyMode {
    /// Both access rules AND authentication must succeed (default).
    #[default]
    All,
    /// Either access rules OR authentication succeeding grants access.
    Any,
}

/// Regex entry in `valid_referers` (`~pattern` or `~*pattern`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ValidRefererRegex {
    /// Linear-time regex pattern.
    pub pattern: String,
    /// Whether `~*` case-insensitive matching was specified.
    pub case_insensitive: bool,
}

/// `valid_referers` referer validation policy (`none`, `blocked`, `server_names`, domains, regexes).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ValidReferersConfig {
    /// Allow requests with no `Referer` header (`none`).
    pub allow_none: bool,
    /// Allow requests whose `Referer` was stripped by firewall/proxy (does not start with `http://`/`https://`).
    pub allow_blocked: bool,
    /// Allow requests matching the server's configured `server_name` list (`server_names`).
    pub allow_server_names: bool,
    /// Allowed domain names, wildcards (`*.example.com`, `example.*`), or URL prefixes.
    pub domains: Vec<String>,
    /// Allowed regex patterns (`~...` / `~*...`).
    pub regexes: Vec<ValidRefererRegex>,
}

fn default_ssi_types() -> Vec<String> {
    vec!["text/html".to_owned()]
}

/// Server-Side Includes configuration (`ssi`, `ssi_types`, `ssi_silent_errors`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SsiConfig {
    /// Enable SSI directive evaluation in HTML/matching responses (`ssi on;`).
    pub enabled: bool,
    /// Suppress error output when an SSI command fails (`ssi_silent_errors on;`).
    pub silent_errors: bool,
    /// MIME types scanned for SSI directives (default: `["text/html"]`; `"*"` for all).
    #[serde(default = "default_ssi_types")]
    pub types: Vec<String>,
}

impl Default for SsiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            silent_errors: false,
            types: default_ssi_types(),
        }
    }
}

/// Apache `.htaccess` opt-in and `AllowOverride` category flags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HtaccessConfig {
    /// Enable per-directory `.htaccess` discovery and evaluation (`htaccess on;`).
    pub enabled: bool,
    /// Allow `AuthType Basic`, `AuthName`, `AuthUserFile`, `Require valid-user`.
    pub allow_auth_config: bool,
    /// Allow `Header`, `Redirect`, `RedirectMatch`, `RewriteEngine`/`RewriteCond`/`RewriteRule`, `ErrorDocument`.
    pub allow_file_info: bool,
    /// Allow `Order`, `Allow from`, `Deny from`, `Require ip`, `Require all`.
    pub allow_limit: bool,
    /// Allow `DirectoryIndex`.
    pub allow_indexes: bool,
    /// Allow `Options Indexes` / `Options -Indexes`.
    pub allow_options: bool,
}

impl Default for HtaccessConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            allow_auth_config: true,
            allow_file_info: true,
            allow_limit: true,
            allow_indexes: true,
            allow_options: true,
        }
    }
}

/// HTTP WebDAV methods supported by `dav_methods`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum DavMethod {
    Put,
    Delete,
    Mkcol,
    Copy,
    Move,
}

const fn default_dav_access_mode() -> u32 {
    0o600
}

/// WebDAV module configuration (`dav_methods`, `create_full_put_path`, `dav_access`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DavConfig {
    /// Enabled WebDAV methods (`PUT`, `DELETE`, `MKCOL`, `COPY`, `MOVE`).
    pub methods: Vec<DavMethod>,
    /// Create missing parent directories on `PUT` (`create_full_put_path on;`).
    pub create_full_put_path: bool,
    /// Unix file permission mode applied to newly created files (`dav_access`, default `0o600`).
    #[serde(default = "default_dav_access_mode")]
    pub access_mode: u32,
}

impl Default for DavConfig {
    fn default() -> Self {
        Self {
            methods: Vec::new(),
            create_full_put_path: false,
            access_mode: default_dav_access_mode(),
        }
    }
}

/// `add_trailer <name> <value> [always] [inherit];` response trailer rule.
pub type AddTrailerDirective = HeaderDirective;

/// HTTP Basic authentication configuration (`auth_basic`, `auth_basic_user_file`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AuthBasicConfig {
    /// Authentication realm (`None` when `auth_basic off;`).
    pub realm: Option<String>,
    /// Path to htpasswd file (`auth_basic_user_file`).
    pub user_file: Option<String>,
}

/// JWT bearer authentication configuration (`auth_jwt*`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AuthJwtConfig {
    /// Authentication realm (`auth_jwt "<realm>" | off;`).
    pub realm: Option<String>,
    /// Path to PEM/JWK verification key file (`auth_jwt_key_file`).
    pub key_file: Option<String>,
    /// Inline HMAC shared secret (`auth_jwt_secret`, redacted).
    pub secret: Option<SecretString>,
    /// Remote JWKS endpoint URL (`auth_jwt_jwks_uri`).
    pub jwks_uri: Option<String>,
    /// Required JWT signature algorithm (`auth_jwt_alg`).
    pub alg: Option<String>,
    /// Expected `iss` claim (`auth_jwt_iss`).
    pub iss: Option<String>,
    /// Expected `aud` claim (`auth_jwt_aud`).
    pub aud: Option<String>,
}

/// API key authentication configuration (`auth_apikey*`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AuthApiKeyConfig {
    /// Whether API key authentication is enabled (`auth_apikey on|off;`).
    pub enabled: bool,
    /// Request header carrying the API key (`auth_apikey_header`).
    pub header: Option<String>,
    /// Query parameter carrying the API key (`auth_apikey_query`).
    pub query: Option<String>,
    /// Permitted API keys (`auth_apikey_client` / `auth_apikey_clients`, redacted).
    pub clients: Vec<SecretString>,
}

/// HMAC request signature verification configuration (`auth_hmac*`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AuthHmacConfig {
    /// Whether HMAC request verification is enabled (`auth_hmac on|off;`).
    pub enabled: bool,
    /// Request header carrying the HMAC signature (`auth_hmac_header`).
    pub header: Option<String>,
    /// Shared HMAC secret (`auth_hmac_secret`, redacted).
    pub secret: Option<SecretString>,
    /// HMAC digest algorithm (`auth_hmac_alg`, e.g., `sha256`, `sha512`).
    pub alg: Option<String>,
}

/// WebAssembly HTTP filter plugin directive (`wasm_filter "<path.wasm>" [config="<json>"];`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct WasmFilterConfig {
    /// Path to the `.wasm` filter module.
    pub path: String,
    /// Optional JSON configuration string passed to the filter (`config="..."`).
    pub config: Option<String>,
}

/// Upstream gRPC transport, timeout, retry, header, and TLS settings (`grpc_*`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct GrpcConfig {
    /// gRPC connect timeout (`grpc_connect_timeout`).
    pub connect_timeout: Option<DurationSpec>,
    /// gRPC read timeout (`grpc_read_timeout`).
    pub read_timeout: Option<DurationSpec>,
    /// gRPC send timeout (`grpc_send_timeout`).
    pub send_timeout: Option<DurationSpec>,
    /// Upstream retry conditions (`grpc_next_upstream`).
    pub next_upstream: Vec<String>,
    /// gRPC request header mutations (`grpc_set_header`).
    pub set_headers: Vec<HeaderDirective>,
    /// Upstream gRPC TLS/mTLS settings (`grpc_ssl_*`).
    pub ssl: ProxySslConfig,
}

/// Extended FastCGI directives (`fastcgi_next_upstream`, `fastcgi_cache*`, `fastcgi_buffering`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FastCgiExtConfig {
    /// Upstream retry conditions (`fastcgi_next_upstream`).
    pub next_upstream: Vec<String>,
    /// Named cache zone (`fastcgi_cache`).
    pub cache: Option<String>,
    /// Cache key template (`fastcgi_cache_key`).
    pub cache_key: Option<String>,
    /// Per-status cache validity durations (`fastcgi_cache_valid`).
    pub cache_valid: Vec<(Vec<u16>, DurationSpec)>,
    /// Buffer FastCGI responses (`fastcgi_buffering`, default `true`).
    #[serde(default = "default_true")]
    pub buffering: bool,
}

impl Default for FastCgiExtConfig {
    fn default() -> Self {
        Self {
            next_upstream: Vec::new(),
            cache: None,
            cache_key: None,
            cache_valid: Vec::new(),
            buffering: true,
        }
    }
}

/// Extended WAF, custom ruleset, DDoS flood-threshold, and GeoIP/ASN policy settings
/// (`waf {}` extensions, inheritable across `http` -> `server` -> `location`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WafLocationConfig {
    /// OWASP CRS paranoia level (`1..=4`, default `2`).
    #[serde(default = "default_waf_paranoia_level")]
    pub paranoia_level: u8,
    /// Optional external ruleset file path (`ruleset custom "<path>";`).
    pub custom_ruleset_path: Option<PathBuf>,
    /// Optional per-IP flood detection threshold in requests per second (`flood_threshold_rps`).
    pub flood_threshold_rps: Option<u32>,
    /// Optional MaxMind `.mmdb` Country database path (`geoip_country_db`).
    pub geoip_country_db: Option<PathBuf>,
    /// Optional MaxMind `.mmdb` ASN database path (`geoip_asn_db`).
    pub geoip_asn_db: Option<PathBuf>,
    /// Allowed ISO-3166 alpha-2 country codes (`allow_country` / `allow_countries`).
    pub allow_countries: Vec<String>,
    /// Denied ISO-3166 alpha-2 country codes (`deny_country` / `deny_countries`).
    pub deny_countries: Vec<String>,
    /// Allowed Autonomous System Numbers (`allow_asn` / `allow_asns`).
    pub allow_asns: Vec<u32>,
    /// Denied Autonomous System Numbers (`deny_asn` / `deny_asns`).
    pub deny_asns: Vec<u32>,
}

impl Default for WafLocationConfig {
    fn default() -> Self {
        Self {
            paranoia_level: default_waf_paranoia_level(),
            custom_ruleset_path: None,
            flood_threshold_rps: None,
            geoip_country_db: None,
            geoip_asn_db: None,
            allow_countries: Vec::new(),
            deny_countries: Vec::new(),
            allow_asns: Vec::new(),
            deny_asns: Vec::new(),
        }
    }
}

/// Top-level L4 TCP/UDP `stream {}` configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct StreamConfig {
    /// Named `upstream {}` clusters inside `stream {}`.
    pub upstreams: BTreeMap<String, UpstreamConfig>,
    /// Variable `map $source $target { ... }` blocks inside `stream {}`.
    pub maps: Vec<MapConfig>,
    /// L4 `server {}` blocks inside `stream {}`.
    pub servers: Vec<StreamServerConfig>,
}

/// Socket listener inside `stream { server { listen ...; } }`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(default)]
pub struct StreamListenConfig {
    /// Normalized socket address (`0.0.0.0:5432`, `[::]:53`, `unix:/path`).
    pub addr: String,
    /// UDP listener (`udp`).
    pub udp: bool,
    /// Expect inbound PROXY Protocol v1/v2 header (`proxy_protocol`).
    pub proxy_protocol: bool,
    /// Enable TLS ClientHello SNI peeking on listener (`ssl_preread`).
    pub ssl_preread: bool,
    /// Enable `SO_REUSEPORT` (`reuseport`).
    pub reuseport: bool,
    /// Enable TLS termination (`ssl`).
    pub ssl: bool,
}

impl Default for StreamListenConfig {
    fn default() -> Self {
        Self {
            addr: "0.0.0.0:0".to_owned(),
            udp: false,
            proxy_protocol: false,
            ssl_preread: false,
            reuseport: false,
            ssl: false,
        }
    }
}

/// L4 `server {}` block inside `stream {}`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct StreamServerConfig {
    /// L4 listeners bound to this stream server.
    pub listens: Vec<StreamListenConfig>,
    /// Target upstream name or `host:port` / `unix:/path` (`proxy_pass`).
    pub proxy_pass: Option<String>,
    /// Send outbound PROXY Protocol header to upstream (`proxy_protocol on|off;`).
    pub proxy_protocol: bool,
    /// Upstream connect timeout (`proxy_connect_timeout`).
    pub proxy_connect_timeout: Option<DurationSpec>,
    /// Inactivity timeout between downstream and upstream (`proxy_timeout`).
    pub proxy_timeout: Option<DurationSpec>,
    /// Enable TLS ClientHello SNI peeking (`ssl_preread on|off;`).
    pub ssl_preread: bool,
    /// Optional TLS configuration if `ssl` is enabled.
    pub ssl: SslConfig,
    /// Stream-scoped `allow`/`deny` CIDR rules.
    pub access_rules: Vec<AccessRule>,
}

/// Multi-node state synchronization cluster configuration (`cluster {}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ClusterConfig {
    /// Peer node URLs (`node <url>;`).
    pub nodes: Vec<String>,
    /// Shared HMAC secret for cluster state synchronization (`secret "<hmac_secret>";`).
    pub secret: Option<SecretString>,
    /// Synchronization interval (`sync_interval <dur>;`, default `5s`).
    #[serde(default = "default_cluster_sync_interval")]
    pub sync_interval: DurationSpec,
}

impl Default for ClusterConfig {
    fn default() -> Self {
        Self {
            nodes: Vec::new(),
            secret: None,
            sync_interval: default_cluster_sync_interval(),
        }
    }
}

/// `http {}` context configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HttpConfig {
    /// Default MIME type (`default_type`).
    pub default_type: String,
    /// MIME type mappings (`types {}`: extension -> mime type).
    pub mime_types: BTreeMap<String, String>,
    /// Whether `types { ... }` (including empty `types { }`) was explicitly declared at `http` scope.
    #[serde(default)]
    pub mime_types_explicit: bool,
    /// Optional `charset` value.
    pub charset: Option<String>,
    /// Whether to emit server version tokens (`server_tokens`).
    pub server_tokens: bool,
    /// Named `log_format` templates.
    pub log_formats: BTreeMap<String, String>,
    /// Access log targets at `http` scope.
    pub access_logs: Vec<AccessLogConfig>,
    /// Downstream keepalive timeout (`keepalive_timeout`).
    pub keepalive_timeout: DurationSpec,
    /// Max requests per keepalive connection (`keepalive_requests`).
    pub keepalive_requests: usize,
    /// Client header read timeout (`client_header_timeout`).
    pub client_header_timeout: DurationSpec,
    /// Client body read timeout (`client_body_timeout`).
    pub client_body_timeout: DurationSpec,
    /// Downstream response write timeout (`send_timeout`).
    #[serde(default = "default_send_timeout")]
    pub send_timeout: DurationSpec,
    /// Request body buffering toggle before forwarding upstream (`proxy_request_buffering`).
    #[serde(default = "default_true")]
    pub proxy_request_buffering: bool,
    /// Enable chunked transfer encoding on HTTP/1.1 responses (`chunked_transfer_encoding`).
    #[serde(default = "default_true")]
    pub chunked_transfer_encoding: bool,
    /// Maximum client request body size (`client_max_body_size`; `0` disables check).
    pub client_max_body_size: SizeBytes,
    /// Maximum large client request header buffer budget (`large_client_header_buffers`).
    #[serde(default)]
    pub large_client_header_buffers: LargeClientHeaderBuffers,
    /// Maximum concurrent HTTP/2 streams per connection (`http2_max_concurrent_streams`).
    #[serde(default = "default_http2_max_concurrent_streams")]
    pub http2_max_concurrent_streams: u32,
    /// Permit underscores in client request header names (`underscores_in_headers`, default `false`).
    #[serde(default)]
    pub underscores_in_headers: bool,
    /// Collapse consecutive slashes in URI (`merge_slashes`).
    pub merge_slashes: bool,
    /// Trusted proxy CIDRs (`set_real_ip_from`).
    pub set_real_ip_from: Vec<String>,
    /// Header carrying client IP (`real_ip_header`).
    pub real_ip_header: Option<String>,
    /// Recursive trusted-hop stripping (`real_ip_recursive`).
    pub real_ip_recursive: bool,
    /// Optional dynamic DNS resolver (`resolver` / `dns_resolver`).
    pub dns_resolver: Option<DnsResolverConfig>,
    /// Hardened SSRF deny CIDRs for variable `proxy_pass` (`upstream_deny_cidrs`).
    #[serde(default = "units::default_upstream_deny_cidrs")]
    pub upstream_deny_cidrs: Vec<IpNet>,
    /// Optional Redis rate-limit backend (`rate_limit_backend`).
    pub rate_limit_backend: Option<RateLimitBackendConfig>,
    /// Compression settings (`gzip`, `brotli`, `zstd`).
    pub compression: CompressionConfig,
    /// `http`-level `add_header` directives.
    pub add_headers: Vec<HeaderDirective>,
    /// `http`-level `proxy_set_header` directives.
    pub proxy_set_headers: Vec<HeaderDirective>,
    /// `http`-level `allow`/`deny` rules.
    pub access_rules: Vec<AccessRule>,
    /// `map` blocks declared in `http`.
    pub maps: Vec<MapConfig>,
    /// `geo` blocks declared in `http`.
    pub geos: Vec<GeoConfig>,
    /// `split_clients` blocks declared in `http`.
    pub split_clients: Vec<SplitClientsConfig>,
    /// `limit_req_zone` definitions keyed by zone name.
    pub limit_req_zones: BTreeMap<String, LimitReqZoneConfig>,
    /// `limit_conn_zone` definitions keyed by zone name.
    pub limit_conn_zones: BTreeMap<String, LimitConnZoneConfig>,
    /// Default HTTP status returned on `limit_req` rejection (Nginx default `503`).
    pub limit_req_status: u16,
    /// Default HTTP status returned on `limit_conn` rejection (Nginx default `503`).
    pub limit_conn_status: u16,
    /// `cache_zone` / `proxy_cache_path` definitions keyed by zone name.
    pub cache_zones: BTreeMap<String, CacheZoneConfig>,
    /// Global `http`-level WAF configuration (inherited by servers/locations).
    pub waf: Option<WafConfig>,
    /// Named `upstream {}` clusters keyed by upstream name.
    pub upstreams: BTreeMap<String, UpstreamConfig>,
    /// Virtual host `server {}` blocks in declaration order.
    pub servers: Vec<ServerConfig>,
    /// Enable HTTP/3 over QUIC (`http3 on|off;`).
    #[serde(default)]
    pub http3: bool,
    /// Enable QUIC address validation Retry tokens (`quic_retry on|off;`).
    #[serde(default)]
    pub quic_retry: bool,
    /// Extended WAF/GeoIP/custom-ruleset policy inherited across `http` -> `server` -> `location`.
    #[serde(default)]
    pub waf_location: WafLocationConfig,
    /// Typed `proxy_redirect` rules inherited from `http`.
    #[serde(default)]
    pub proxy_redirect_rules: Vec<ProxyRedirectRule>,
    /// Enable cache lock coalescing (`proxy_cache_lock`).
    #[serde(default)]
    pub proxy_cache_lock: bool,
    /// Stale-while-error/updating conditions (`proxy_cache_use_stale`).
    #[serde(default)]
    pub proxy_cache_use_stale: Vec<String>,
    /// Per-status cache validity durations (`proxy_cache_valid`).
    #[serde(default)]
    pub proxy_cache_valid: Vec<(Vec<u16>, DurationSpec)>,
    /// Cacheable HTTP methods (`proxy_cache_methods`, default `["GET", "HEAD"]`).
    #[serde(default = "default_proxy_cache_methods")]
    pub proxy_cache_methods: Vec<String>,
    /// Minimum request count before caching response (`proxy_cache_min_uses`, default `1`).
    #[serde(default = "default_one_u32")]
    pub proxy_cache_min_uses: u32,
    /// Forward request body upstream (`proxy_pass_request_body`, default `true`).
    #[serde(default = "default_true")]
    pub proxy_pass_request_body: bool,
    /// Forward request headers upstream (`proxy_pass_request_headers`, default `true`).
    #[serde(default = "default_true")]
    pub proxy_pass_request_headers: bool,
    /// Emit absolute URLs in generated redirects (`absolute_redirect`, default `true`).
    #[serde(default = "default_true")]
    pub absolute_redirect: bool,
    /// Include port in generated redirects (`port_in_redirect`, default `true`).
    #[serde(default = "default_true")]
    pub port_in_redirect: bool,
    /// Use primary `server_name` in generated redirects (`server_name_in_redirect`, default `false`).
    #[serde(default)]
    pub server_name_in_redirect: bool,
    /// Intercept FastCGI `>= 300` errors via `error_page` (`fastcgi_intercept_errors`).
    #[serde(default)]
    pub fastcgi_intercept_errors: bool,
    /// Outbound PROXY Protocol header (`proxy_protocol on|off;`).
    #[serde(default)]
    pub proxy_protocol: bool,
    /// HTTP Basic authentication defaults (`auth_basic`, `auth_basic_user_file`).
    #[serde(default)]
    pub auth_basic: Option<AuthBasicConfig>,
    /// `proxy_cookie_domain` rules.
    #[serde(default)]
    pub proxy_cookie_domains: Vec<ProxyCookieRewriteRule>,
    /// `proxy_cookie_path` rules.
    #[serde(default)]
    pub proxy_cookie_paths: Vec<ProxyCookieRewriteRule>,
    /// `proxy_cookie_flags` rules.
    #[serde(default)]
    pub proxy_cookie_flags: Vec<ProxyCookieFlagRule>,
    /// `sub_filter` rules.
    #[serde(default)]
    pub sub_filters: Vec<SubFilterRule>,
    /// Replace only first match per response (`sub_filter_once`, default `true`).
    #[serde(default = "default_true")]
    pub sub_filter_once: bool,
    /// MIME types eligible for `sub_filter` (`sub_filter_types`, default `["text/html"]`).
    #[serde(default = "default_sub_filter_types")]
    pub sub_filter_types: Vec<String>,
    /// Extended compression settings (`gzip_static`, `brotli_static`, `zstd_static`, levels).
    #[serde(default)]
    pub compression_ext: CompressionExtConfig,
    /// Extended directory listing options (`autoindex_format`, `autoindex_exact_size`, `autoindex_localtime`).
    #[serde(default)]
    pub autoindex_options: AutoindexOptions,
    /// Inheritable gRPC defaults (`grpc_*`).
    #[serde(default)]
    pub grpc: GrpcConfig,
    /// Inheritable extended FastCGI defaults (`fastcgi_next_upstream`, `fastcgi_cache*`, `fastcgi_buffering`).
    #[serde(default)]
    pub fastcgi_ext: FastCgiExtConfig,
    /// JWT authentication defaults (`auth_jwt*`).
    #[serde(default)]
    pub auth_jwt: Option<AuthJwtConfig>,
    /// API key authentication defaults (`auth_apikey*`).
    #[serde(default)]
    pub auth_apikey: Option<AuthApiKeyConfig>,
    /// HMAC signature authentication defaults (`auth_hmac*`).
    #[serde(default)]
    pub auth_hmac: Option<AuthHmacConfig>,
    /// Wasm filter plugins (`wasm_filter`).
    #[serde(default)]
    pub wasm_filters: Vec<WasmFilterConfig>,
    /// Access/auth combination mode (`satisfy all | any;`).
    #[serde(default)]
    pub satisfy: SatisfyMode,
    /// Per-request response rate throttle (`limit_rate <size>;`).
    #[serde(default)]
    pub limit_rate: Option<SizeBytes>,
    /// Initial unthrottled byte threshold (`limit_rate_after <size>;`).
    #[serde(default)]
    pub limit_rate_after: Option<SizeBytes>,
    /// Allowed `Referer` validation policy (`valid_referers ...;`).
    #[serde(default)]
    pub valid_referers: Option<ValidReferersConfig>,
    /// Server-Side Includes (`ssi`, `ssi_types`, `ssi_silent_errors`).
    #[serde(default)]
    pub ssi: SsiConfig,
    /// Opt-in Apache `.htaccess` support (`htaccess`, `allow_override`).
    #[serde(default)]
    pub htaccess: HtaccessConfig,
    /// WebDAV methods and file creation permissions (`dav_methods`, `create_full_put_path`, `dav_access`).
    #[serde(default)]
    pub dav: DavConfig,
    /// HTTP trailer fields appended after chunked responses (`add_trailer`).
    #[serde(default)]
    pub add_trailers: Vec<AddTrailerDirective>,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            default_type: "text/plain".to_owned(),
            mime_types: BTreeMap::new(),
            mime_types_explicit: false,
            charset: None,
            server_tokens: false,
            log_formats: BTreeMap::new(),
            access_logs: Vec::new(),
            keepalive_timeout: DurationSpec::from_secs(65),
            keepalive_requests: 1000,
            client_header_timeout: DurationSpec::from_secs(60),
            client_body_timeout: DurationSpec::from_secs(60),
            send_timeout: default_send_timeout(),
            proxy_request_buffering: true,
            chunked_transfer_encoding: true,
            client_max_body_size: SizeBytes(1024 * 1024),
            large_client_header_buffers: LargeClientHeaderBuffers::default(),
            http2_max_concurrent_streams: default_http2_max_concurrent_streams(),
            underscores_in_headers: false,
            merge_slashes: true,
            set_real_ip_from: Vec::new(),
            real_ip_header: None,
            real_ip_recursive: false,
            dns_resolver: None,
            upstream_deny_cidrs: units::default_upstream_deny_cidrs(),
            rate_limit_backend: None,
            compression: CompressionConfig::default(),
            add_headers: Vec::new(),
            proxy_set_headers: Vec::new(),
            access_rules: Vec::new(),
            maps: Vec::new(),
            geos: Vec::new(),
            split_clients: Vec::new(),
            limit_req_zones: BTreeMap::new(),
            limit_conn_zones: BTreeMap::new(),
            limit_req_status: 503,
            limit_conn_status: 503,
            cache_zones: BTreeMap::new(),
            waf: None,
            upstreams: BTreeMap::new(),
            servers: Vec::new(),
            http3: false,
            quic_retry: false,
            waf_location: WafLocationConfig::default(),
            proxy_redirect_rules: Vec::new(),
            proxy_cache_lock: false,
            proxy_cache_use_stale: Vec::new(),
            proxy_cache_valid: Vec::new(),
            proxy_cache_methods: default_proxy_cache_methods(),
            proxy_cache_min_uses: default_one_u32(),
            proxy_pass_request_body: true,
            proxy_pass_request_headers: true,
            absolute_redirect: true,
            port_in_redirect: true,
            server_name_in_redirect: false,
            fastcgi_intercept_errors: false,
            proxy_protocol: false,
            auth_basic: None,
            proxy_cookie_domains: Vec::new(),
            proxy_cookie_paths: Vec::new(),
            proxy_cookie_flags: Vec::new(),
            sub_filters: Vec::new(),
            sub_filter_once: true,
            sub_filter_types: default_sub_filter_types(),
            compression_ext: CompressionExtConfig::default(),
            autoindex_options: AutoindexOptions::default(),
            grpc: GrpcConfig::default(),
            fastcgi_ext: FastCgiExtConfig::default(),
            auth_jwt: None,
            auth_apikey: None,
            auth_hmac: None,
            wasm_filters: Vec::new(),
            satisfy: SatisfyMode::All,
            limit_rate: None,
            limit_rate_after: None,
            valid_referers: None,
            ssi: SsiConfig::default(),
            htaccess: HtaccessConfig::default(),
            dav: DavConfig::default(),
            add_trailers: Vec::new(),
        }
    }
}

/// Active health check protocol type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthCheckType {
    /// TCP connect probe.
    #[default]
    Tcp,
    /// Plain HTTP probe.
    Http,
    /// HTTPS probe.
    Https,
    /// gRPC health checking protocol probe.
    Grpc,
}

/// Native active upstream health check configuration (`health_check`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthCheckConfig {
    /// Probe interval.
    pub interval: DurationSpec,
    /// Probe timeout.
    pub timeout: DurationSpec,
    /// Consecutive successes required to mark healthy (`rise`).
    pub rise: u32,
    /// Consecutive failures required to mark unhealthy (`fall`).
    pub fall: u32,
    /// Probe protocol type (`tcp`, `http`, `https`, `grpc`).
    pub check_type: HealthCheckType,
    /// HTTP probe URI path (e.g., `"/healthz"`).
    pub uri: Option<String>,
    /// Inclusive HTTP status code range `(min, max)` expected for healthy responses.
    pub expect_status: Option<(u16, u16)>,
    /// Optional substring expected in probe response body.
    pub expect_body: Option<String>,
}

impl Default for HealthCheckConfig {
    fn default() -> Self {
        Self {
            interval: DurationSpec::from_secs(5),
            timeout: DurationSpec::from_secs(2),
            rise: 2,
            fall: 3,
            check_type: HealthCheckType::Tcp,
            uri: None,
            expect_status: Some((200, 299)),
            expect_body: None,
        }
    }
}

/// Single peer entry inside an `upstream {}` block (`server <addr> ...;`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamServerConfig {
    /// Peer address (`host:port`, `ip:port`, or `unix:/path`).
    pub addr: String,
    /// Relative load-balancing weight (default `1`).
    pub weight: u32,
    /// Passive failure threshold (`max_fails`, default `1`, `0` disables).
    pub max_fails: u32,
    /// Passive failure window (`fail_timeout`, default `10s`).
    pub fail_timeout: DurationSpec,
    /// Optional maximum concurrent connections cap (`max_conns`).
    pub max_conns: Option<u32>,
    /// Backup peer used only when all primary peers are unhealthy (`backup`).
    pub backup: bool,
    /// Administratively marked down (`down`).
    pub down: bool,
    /// Optional ramp-up duration after recovery (`slow_start`).
    pub slow_start: Option<DurationSpec>,
    /// Force dynamic DNS resolution (`resolve`).
    pub resolve: bool,
}

impl Default for UpstreamServerConfig {
    fn default() -> Self {
        Self {
            addr: String::new(),
            weight: 1,
            max_fails: 1,
            fail_timeout: DurationSpec::from_secs(10),
            max_conns: None,
            backup: false,
            down: false,
            slow_start: None,
            resolve: false,
        }
    }
}

/// Named `upstream <name> { ... }` cluster configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamConfig {
    /// Upstream cluster name.
    pub name: String,
    /// Load-balancing algorithm.
    pub lb: LbAlgorithm,
    /// Configured backend servers.
    pub servers: Vec<UpstreamServerConfig>,
    /// Shared cross-thread keepalive pool capacity (`keepalive`).
    pub keepalive: Option<usize>,
    /// Upstream keepalive idle timeout (`keepalive_timeout`).
    pub keepalive_timeout: Option<DurationSpec>,
    /// Max requests per pooled upstream connection (`keepalive_requests`).
    pub keepalive_requests: Option<usize>,
    /// Optional native active health check definition.
    pub health_check: Option<HealthCheckConfig>,
}

impl Default for UpstreamConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            lb: LbAlgorithm::WeightedRoundRobin,
            servers: Vec::new(),
            keepalive: None,
            keepalive_timeout: None,
            keepalive_requests: None,
            health_check: None,
        }
    }
}

/// Socket listener declaration inside a `server {}` block (`listen`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ListenConfig {
    /// Normalized socket address (`0.0.0.0:80`, `[::]:443`, `unix:/path`).
    pub addr: String,
    /// TLS termination enabled (`ssl`).
    pub ssl: bool,
    /// HTTP/2 enabled on this listener (`http2`).
    pub http2: bool,
    /// Fallback virtual host for this `(ip, port)` (`default_server`).
    pub default_server: bool,
    /// Expect PROXY Protocol v1/v2 header (`proxy_protocol`).
    pub proxy_protocol: bool,
    /// Enable `SO_REUSEPORT` (`reuseport`).
    pub reuseport: bool,
    /// Optional TCP listen backlog (`backlog=N`).
    pub backlog: Option<i32>,
    /// Optional `ipv6only=on|off` flag.
    #[serde(default)]
    pub ipv6only: Option<bool>,
    /// Optional `so_keepalive=on|off|...` specification.
    #[serde(default)]
    pub so_keepalive: Option<String>,
    /// Optional socket receive buffer size (`rcvbuf=SIZE`).
    #[serde(default)]
    pub rcvbuf: Option<SizeBytes>,
    /// Optional socket send buffer size (`sndbuf=SIZE`).
    #[serde(default)]
    pub sndbuf: Option<SizeBytes>,
    /// Optional TCP Fast Open queue limit (`fastopen=N`).
    #[serde(default)]
    pub fastopen: Option<u32>,
    /// QUIC / HTTP/3 listener (`quic`).
    #[serde(default)]
    pub quic: bool,
}

impl Default for ListenConfig {
    fn default() -> Self {
        Self {
            addr: "0.0.0.0:80".to_owned(),
            ssl: false,
            http2: false,
            default_server: false,
            proxy_protocol: false,
            reuseport: false,
            backlog: None,
            ipv6only: None,
            so_keepalive: None,
            rcvbuf: None,
            sndbuf: None,
            fastopen: None,
            quic: false,
        }
    }
}

/// TLS/mTLS settings on a `server {}` block.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SslConfig {
    /// Server certificate chain PEM path (`ssl_certificate`).
    pub certificate: Option<String>,
    /// Server private key PEM path (`ssl_certificate_key`, redacted).
    pub certificate_key: Option<SecretString>,
    /// Enabled TLS protocol versions (`ssl_protocols`).
    pub protocols: Vec<String>,
    /// Cipher list (`ssl_ciphers`).
    pub ciphers: Option<String>,
    /// Prefer server ciphers (`ssl_prefer_server_ciphers`).
    pub prefer_server_ciphers: bool,
    /// Client CA bundle for downstream mTLS (`ssl_client_certificate`).
    pub client_certificate: Option<String>,
    /// Downstream mTLS mode (`off`, `on`, `optional`).
    pub verify_client: Option<String>,
    /// Client cert verification chain depth (`ssl_verify_depth`).
    pub verify_depth: Option<u32>,
    /// OCSP stapling flag (`ssl_stapling`).
    pub stapling: bool,
    /// Reject TLS handshake if SNI has no match (`ssl_reject_handshake`).
    pub reject_handshake: bool,
}

/// Upstream TLS/mTLS verification settings (`proxy_ssl_*`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ProxySslConfig {
    /// Verify upstream TLS certificate (`proxy_ssl_verify`).
    pub verify: bool,
    /// Trusted CA bundle for upstream verification (`proxy_ssl_trusted_certificate`).
    pub trusted_certificate: Option<String>,
    /// Send TLS SNI to upstream (`proxy_ssl_server_name`).
    pub server_name: bool,
    /// Override TLS SNI hostname (`proxy_ssl_name`).
    pub name: Option<String>,
    /// Client certificate for upstream mTLS (`proxy_ssl_certificate`).
    pub certificate: Option<String>,
    /// Client private key for upstream mTLS (`proxy_ssl_certificate_key`).
    pub certificate_key: Option<SecretString>,
}

/// `return <code> [text_or_url];` directive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReturnDirective {
    /// HTTP status code (`200`, `301`, `302`, `403`, `444`, etc.).
    pub status: u16,
    /// Optional body text or redirect URL template.
    pub body_or_url: Option<String>,
}

/// `error_page <code> ... [=<response>] <uri|@named>;` directive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorPageDirective {
    /// Triggering upstream/local status codes.
    pub codes: Vec<u16>,
    /// Optional replacement status code (`=200`).
    pub response_code: Option<u16>,
    /// Target URI or `@named` location.
    pub target: String,
}

/// `limit_req` application directive inside `http`/`server`/`location`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LimitReqDirective {
    /// Target `limit_req_zone` name.
    pub zone: String,
    /// Burst allowance (default `0`).
    pub burst: u32,
    /// Bypass delay for burst requests (`nodelay`).
    pub nodelay: bool,
    /// Explicit delay threshold (`delay=N`).
    pub delay: Option<u32>,
    /// Dry-run mode (`limit_req_dry_run`).
    pub dry_run: bool,
}

/// `limit_conn` application directive inside `http`/`server`/`location`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LimitConnDirective {
    /// Target `limit_conn_zone` name.
    pub zone: String,
    /// Maximum concurrent connections per key.
    pub number: u32,
}

/// Static file serving configuration (`root`, `alias`, `index`, `autoindex`, `etag`, `disable_symlinks`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StaticFileConfig {
    /// Document root (`root`).
    pub root: Option<String>,
    /// Location path alias (`alias`).
    pub alias: Option<String>,
    /// Index file list (`index`).
    pub index: Vec<String>,
    /// Directory listing flag (`autoindex`).
    pub autoindex: bool,
    /// ETag emission flag (`etag`, default `true` in Nginx).
    pub etag: Option<bool>,
    /// `try_files` candidate list and terminal fallback.
    pub try_files: Vec<String>,
    /// Symlink traversal policy (`disable_symlinks`).
    #[serde(default)]
    pub disable_symlinks: DisableSymlinks,
    /// Tracks whether `disable_symlinks` was explicitly configured in this scope (so
    /// `disable_symlinks off;` can override an inherited `on;` from `server` or `http`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disable_symlinks_explicit: bool,
}

/// `auth_request` and `auth_request_set` configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AuthRequestConfig {
    /// Internal URI for async authorization subrequest (`auth_request`).
    pub uri: Option<String>,
    /// Variables populated from auth subrequest headers (`auth_request_set`).
    pub set_vars: Vec<(String, String)>,
}

/// `mirror` and `mirror_request_body` shadow traffic configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MirrorConfig {
    /// Shadow target URIs (`mirror`).
    pub uris: Vec<String>,
    /// Whether to mirror request bodies (`mirror_request_body`).
    pub mirror_request_body: bool,
}

/// Virtual host `server {}` configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServerConfig {
    /// Listening sockets bound to this virtual host.
    pub listens: Vec<ListenConfig>,
    /// Hostname patterns (`server_name`, 5-tier Nginx precedence).
    pub server_names: Vec<String>,
    /// Modern `http2 on|off;` directive.
    pub http2: bool,
    /// Enable automatic ACME issuance/renewal for this server (`acme on;`).
    pub acme_enabled: bool,
    /// TLS and mTLS settings.
    pub ssl: SslConfig,
    /// Inherited or overridden `client_max_body_size`.
    pub client_max_body_size: Option<SizeBytes>,
    /// Inherited or overridden `underscores_in_headers`.
    #[serde(default)]
    pub underscores_in_headers: bool,
    /// Optional server-level override for `merge_slashes`.
    #[serde(default)]
    pub merge_slashes: Option<bool>,
    /// Optional server-level override for `server_tokens`.
    #[serde(default)]
    pub server_tokens: Option<bool>,
    /// Optional server-level override for `large_client_header_buffers`.
    #[serde(default)]
    pub large_client_header_buffers: Option<LargeClientHeaderBuffers>,
    /// Optional server-level override for `http2_max_concurrent_streams`.
    #[serde(default)]
    pub http2_max_concurrent_streams: Option<u32>,
    /// Server-scoped `add_header` directives.
    pub add_headers: Vec<HeaderDirective>,
    /// Server-scoped `proxy_set_header` directives.
    pub proxy_set_headers: Vec<HeaderDirective>,
    /// Server-scoped `allow`/`deny` rules.
    pub access_rules: Vec<AccessRule>,
    /// Server-scoped `limit_req` rules.
    pub limit_reqs: Vec<LimitReqDirective>,
    /// Server-scoped `limit_conn` rules.
    pub limit_conns: Vec<LimitConnDirective>,
    /// Server-scoped `set $var value;` assignments.
    pub set_vars: Vec<(String, String)>,
    /// Server-scoped `rewrite` rules.
    pub rewrites: Vec<RewriteRule>,
    /// Server-scoped safe `if` blocks.
    pub if_blocks: Vec<IfBlockConfig>,
    /// Optional server-level immediate `return`.
    pub return_directive: Option<ReturnDirective>,
    /// Server-scoped `error_page` directives.
    pub error_pages: Vec<ErrorPageDirective>,
    /// Server-scoped static file defaults (`root`, `index`, etc.).
    pub static_files: StaticFileConfig,
    /// Server-scoped WAF overrides.
    pub waf: Option<WafConfig>,
    /// Server-scoped access logs.
    pub access_logs: Vec<AccessLogConfig>,
    /// `location {}` blocks in declaration order.
    pub locations: Vec<LocationConfig>,
    /// Enable HTTP/3 over QUIC (`http3 on|off;`).
    #[serde(default)]
    pub http3: bool,
    /// Enable QUIC address validation Retry tokens (`quic_retry on|off;`).
    #[serde(default)]
    pub quic_retry: bool,
    /// Extended WAF/GeoIP/custom-ruleset policy inherited from `http` or overridden in `server`.
    #[serde(default)]
    pub waf_location: WafLocationConfig,
    /// Typed `proxy_redirect` rules.
    #[serde(default)]
    pub proxy_redirect_rules: Vec<ProxyRedirectRule>,
    /// Enable cache lock coalescing (`proxy_cache_lock`).
    #[serde(default)]
    pub proxy_cache_lock: bool,
    /// Stale-while-error/updating conditions (`proxy_cache_use_stale`).
    #[serde(default)]
    pub proxy_cache_use_stale: Vec<String>,
    /// Per-status cache validity durations (`proxy_cache_valid`).
    #[serde(default)]
    pub proxy_cache_valid: Vec<(Vec<u16>, DurationSpec)>,
    /// Cacheable HTTP methods (`proxy_cache_methods`).
    #[serde(default = "default_proxy_cache_methods")]
    pub proxy_cache_methods: Vec<String>,
    /// Minimum request count before caching response (`proxy_cache_min_uses`).
    #[serde(default = "default_one_u32")]
    pub proxy_cache_min_uses: u32,
    /// Forward request body upstream (`proxy_pass_request_body`).
    #[serde(default = "default_true")]
    pub proxy_pass_request_body: bool,
    /// Forward request headers upstream (`proxy_pass_request_headers`).
    #[serde(default = "default_true")]
    pub proxy_pass_request_headers: bool,
    /// Emit absolute URLs in generated redirects (`absolute_redirect`).
    #[serde(default = "default_true")]
    pub absolute_redirect: bool,
    /// Include port in generated redirects (`port_in_redirect`).
    #[serde(default = "default_true")]
    pub port_in_redirect: bool,
    /// Use primary `server_name` in generated redirects (`server_name_in_redirect`).
    #[serde(default)]
    pub server_name_in_redirect: bool,
    /// Intercept FastCGI `>= 300` errors via `error_page` (`fastcgi_intercept_errors`).
    #[serde(default)]
    pub fastcgi_intercept_errors: bool,
    /// Outbound PROXY Protocol header (`proxy_protocol on|off;`).
    #[serde(default)]
    pub proxy_protocol: bool,
    /// HTTP Basic authentication config (`auth_basic`, `auth_basic_user_file`).
    #[serde(default)]
    pub auth_basic: Option<AuthBasicConfig>,
    /// `proxy_cookie_domain` rules.
    #[serde(default)]
    pub proxy_cookie_domains: Vec<ProxyCookieRewriteRule>,
    /// `proxy_cookie_path` rules.
    #[serde(default)]
    pub proxy_cookie_paths: Vec<ProxyCookieRewriteRule>,
    /// `proxy_cookie_flags` rules.
    #[serde(default)]
    pub proxy_cookie_flags: Vec<ProxyCookieFlagRule>,
    /// `sub_filter` rules.
    #[serde(default)]
    pub sub_filters: Vec<SubFilterRule>,
    /// Replace only first match per response (`sub_filter_once`).
    #[serde(default = "default_true")]
    pub sub_filter_once: bool,
    /// MIME types eligible for `sub_filter` (`sub_filter_types`).
    #[serde(default = "default_sub_filter_types")]
    pub sub_filter_types: Vec<String>,
    /// Serve Nginx-compatible `stub_status` metrics on this server (`stub_status`).
    #[serde(default)]
    pub stub_status: bool,
    /// Extended compression settings (`gzip_static`, `brotli_static`, `zstd_static`, levels).
    #[serde(default)]
    pub compression_ext: CompressionExtConfig,
    /// Extended directory listing options.
    #[serde(default)]
    pub autoindex_options: AutoindexOptions,
    /// Inheritable gRPC settings (`grpc_*`).
    #[serde(default)]
    pub grpc: GrpcConfig,
    /// Inheritable extended FastCGI settings.
    #[serde(default)]
    pub fastcgi_ext: FastCgiExtConfig,
    /// JWT authentication settings (`auth_jwt*`).
    #[serde(default)]
    pub auth_jwt: Option<AuthJwtConfig>,
    /// API key authentication settings (`auth_apikey*`).
    #[serde(default)]
    pub auth_apikey: Option<AuthApiKeyConfig>,
    /// HMAC signature authentication settings (`auth_hmac*`).
    #[serde(default)]
    pub auth_hmac: Option<AuthHmacConfig>,
    /// Wasm filter plugins (`wasm_filter`).
    #[serde(default)]
    pub wasm_filters: Vec<WasmFilterConfig>,
    /// Access/auth combination mode (`satisfy all | any;`).
    #[serde(default)]
    pub satisfy: SatisfyMode,
    /// Per-request response rate throttle (`limit_rate <size>;`).
    #[serde(default)]
    pub limit_rate: Option<SizeBytes>,
    /// Initial unthrottled byte threshold (`limit_rate_after <size>;`).
    #[serde(default)]
    pub limit_rate_after: Option<SizeBytes>,
    /// Allowed `Referer` validation policy (`valid_referers ...;`).
    #[serde(default)]
    pub valid_referers: Option<ValidReferersConfig>,
    /// Server-Side Includes (`ssi`, `ssi_types`, `ssi_silent_errors`).
    #[serde(default)]
    pub ssi: SsiConfig,
    /// Opt-in Apache `.htaccess` support (`htaccess`, `allow_override`).
    #[serde(default)]
    pub htaccess: HtaccessConfig,
    /// WebDAV methods and file creation permissions (`dav_methods`, `create_full_put_path`, `dav_access`).
    #[serde(default)]
    pub dav: DavConfig,
    /// HTTP trailer fields appended after chunked responses (`add_trailer`).
    #[serde(default)]
    pub add_trailers: Vec<AddTrailerDirective>,
    /// Server-scoped downstream response write timeout (`send_timeout`).
    #[serde(default)]
    pub send_timeout: Option<DurationSpec>,
    /// Server-scoped client body read timeout (`client_body_timeout`).
    #[serde(default)]
    pub client_body_timeout: Option<DurationSpec>,
    /// Server-scoped request body buffering toggle (`proxy_request_buffering`).
    #[serde(default)]
    pub proxy_request_buffering: Option<bool>,
    /// Server-scoped chunked transfer encoding toggle (`chunked_transfer_encoding`).
    #[serde(default)]
    pub chunked_transfer_encoding: Option<bool>,
    /// Server-scoped default MIME type (`default_type`).
    #[serde(default)]
    pub default_type: Option<String>,
    /// Server-scoped MIME type mappings (`types {}`); `Some(empty)` clears inherited and built-in types.
    #[serde(default)]
    pub mime_types: Option<BTreeMap<String, String>>,
    /// Server-scoped compression settings (`gzip*`, `brotli`, `zstd`).
    #[serde(default)]
    pub compression: Option<CompressionConfig>,
    /// Server-scoped charset override (`None` = inherit, `Some(None)` = `charset off;`).
    #[serde(default)]
    pub charset: Option<Option<String>>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listens: Vec::new(),
            server_names: Vec::new(),
            http2: false,
            acme_enabled: false,
            ssl: SslConfig::default(),
            client_max_body_size: None,
            underscores_in_headers: false,
            merge_slashes: None,
            server_tokens: None,
            large_client_header_buffers: None,
            http2_max_concurrent_streams: None,
            add_headers: Vec::new(),
            proxy_set_headers: Vec::new(),
            access_rules: Vec::new(),
            limit_reqs: Vec::new(),
            limit_conns: Vec::new(),
            set_vars: Vec::new(),
            rewrites: Vec::new(),
            if_blocks: Vec::new(),
            return_directive: None,
            error_pages: Vec::new(),
            static_files: StaticFileConfig::default(),
            waf: None,
            access_logs: Vec::new(),
            locations: Vec::new(),
            http3: false,
            quic_retry: false,
            waf_location: WafLocationConfig::default(),
            proxy_redirect_rules: Vec::new(),
            proxy_cache_lock: false,
            proxy_cache_use_stale: Vec::new(),
            proxy_cache_valid: Vec::new(),
            proxy_cache_methods: default_proxy_cache_methods(),
            proxy_cache_min_uses: default_one_u32(),
            proxy_pass_request_body: true,
            proxy_pass_request_headers: true,
            absolute_redirect: true,
            port_in_redirect: true,
            server_name_in_redirect: false,
            fastcgi_intercept_errors: false,
            proxy_protocol: false,
            auth_basic: None,
            proxy_cookie_domains: Vec::new(),
            proxy_cookie_paths: Vec::new(),
            proxy_cookie_flags: Vec::new(),
            sub_filters: Vec::new(),
            sub_filter_once: true,
            sub_filter_types: default_sub_filter_types(),
            stub_status: false,
            compression_ext: CompressionExtConfig::default(),
            autoindex_options: AutoindexOptions::default(),
            grpc: GrpcConfig::default(),
            fastcgi_ext: FastCgiExtConfig::default(),
            auth_jwt: None,
            auth_apikey: None,
            auth_hmac: None,
            wasm_filters: Vec::new(),
            satisfy: SatisfyMode::All,
            limit_rate: None,
            limit_rate_after: None,
            valid_referers: None,
            ssi: SsiConfig::default(),
            htaccess: HtaccessConfig::default(),
            dav: DavConfig::default(),
            add_trailers: Vec::new(),
            send_timeout: None,
            client_body_timeout: None,
            proxy_request_buffering: None,
            chunked_transfer_encoding: None,
            default_type: None,
            mime_types: None,
            compression: None,
            charset: None,
        }
    }
}

/// `location {}` block configuration (supports nested locations and `@named`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LocationConfig {
    /// Matching modifier (`=`, `^~`, prefix, `~`, `~*`, `@named`, `~matchit`).
    pub modifier: LocationModifier,
    /// Route pattern or path string.
    pub pattern: String,
    /// Restrict location to internal redirects only (`internal;`).
    pub internal: bool,
    /// Upstream HTTP reverse proxy target (`proxy_pass`).
    pub proxy_pass: Option<String>,
    /// Upstream HTTP version (`"1.0"`, `"1.1"`, or `"2"`).
    pub proxy_http_version: Option<String>,
    /// Upstream gRPC target (`grpc_pass`).
    pub grpc_pass: Option<String>,
    /// Pure-Rust FastCGI configuration (`fastcgi_pass`, etc.).
    pub fastcgi: Option<FastCgiConfig>,
    /// Proxy connect timeout (`proxy_connect_timeout`).
    pub proxy_connect_timeout: Option<DurationSpec>,
    /// Proxy read timeout (`proxy_read_timeout`).
    pub proxy_read_timeout: Option<DurationSpec>,
    /// Proxy send timeout (`proxy_send_timeout`).
    pub proxy_send_timeout: Option<DurationSpec>,
    /// Proxy buffering toggle (`proxy_buffering`, `false` for SSE/streaming).
    pub proxy_buffering: Option<bool>,
    /// Whether upstream `>= 300` error responses are intercepted by `error_page` (`proxy_intercept_errors`).
    #[serde(default)]
    pub proxy_intercept_errors: bool,
    /// Upstream retry conditions (`proxy_next_upstream`).
    pub proxy_next_upstream: Vec<String>,
    /// Maximum upstream retry attempts (`proxy_next_upstream_tries`).
    pub proxy_next_upstream_tries: Option<u32>,
    /// Maximum upstream retry window (`proxy_next_upstream_timeout`).
    pub proxy_next_upstream_timeout: Option<DurationSpec>,
    /// Headers hidden from upstream responses (`proxy_hide_header`).
    pub proxy_hide_headers: Vec<String>,
    /// Headers explicitly forwarded from upstream responses (`proxy_pass_header`).
    pub proxy_pass_headers: Vec<String>,
    /// `proxy_redirect` rewrite rules `(from, to)`.
    pub proxy_redirects: Vec<(String, String)>,
    /// Upstream TLS/mTLS settings.
    pub proxy_ssl: ProxySslConfig,
    /// Named HTTP cache zone (`proxy_cache`).
    pub proxy_cache: Option<String>,
    /// Cache key template (`proxy_cache_key`).
    pub proxy_cache_key: Option<String>,
    /// Per-status cache validity durations (`proxy_cache_valid`).
    pub proxy_cache_valid: Vec<(Vec<u16>, DurationSpec)>,
    /// Variable predicates that bypass cache lookup (`proxy_cache_bypass`).
    #[serde(default)]
    pub proxy_cache_bypass: Vec<String>,
    /// Variable predicates that prevent storing upstream response in cache (`proxy_no_cache`).
    #[serde(default)]
    pub proxy_no_cache: Vec<String>,
    /// `proxy_set_header` directives at location scope.
    pub proxy_set_headers: Vec<HeaderDirective>,
    /// `add_header` directives at location scope.
    pub add_headers: Vec<HeaderDirective>,
    /// Optional `expires` directive value.
    pub expires: Option<String>,
    /// Location-scoped `client_max_body_size`.
    pub client_max_body_size: Option<SizeBytes>,
    /// Location-scoped `allow`/`deny` rules.
    pub access_rules: Vec<AccessRule>,
    /// Optional `limit_except` method restriction block.
    #[serde(default)]
    pub limit_except: Option<LimitExceptConfig>,
    /// Location-scoped `limit_req` rules.
    pub limit_reqs: Vec<LimitReqDirective>,
    /// Location-scoped `limit_conn` rules.
    pub limit_conns: Vec<LimitConnDirective>,
    /// Location-scoped `set` variable assignments.
    pub set_vars: Vec<(String, String)>,
    /// Location-scoped `rewrite` rules.
    pub rewrites: Vec<RewriteRule>,
    /// Location-scoped safe `if` blocks.
    pub if_blocks: Vec<IfBlockConfig>,
    /// Optional immediate `return` directive.
    pub return_directive: Option<ReturnDirective>,
    /// Location-scoped `error_page` directives.
    pub error_pages: Vec<ErrorPageDirective>,
    /// Static file configuration (`root`, `alias`, `index`, `try_files`, `etag`).
    pub static_files: StaticFileConfig,
    /// Optional `auth_request` configuration.
    pub auth_request: Option<AuthRequestConfig>,
    /// Optional `mirror` shadow traffic configuration.
    pub mirror: Option<MirrorConfig>,
    /// Location-scoped WAF overrides.
    pub waf: Option<WafConfig>,
    /// Location-scoped access logs (`access_log`).
    #[serde(default)]
    pub access_logs: Vec<AccessLogConfig>,
    /// Nested child `location {}` blocks.
    pub nested_locations: Vec<LocationConfig>,
    /// Extended WAF/GeoIP/custom-ruleset policy inherited across scopes.
    #[serde(default)]
    pub waf_location: WafLocationConfig,
    /// Typed `proxy_redirect` rules.
    #[serde(default)]
    pub proxy_redirect_rules: Vec<ProxyRedirectRule>,
    /// Enable cache lock coalescing (`proxy_cache_lock`).
    #[serde(default)]
    pub proxy_cache_lock: bool,
    /// Stale-while-error/updating conditions (`proxy_cache_use_stale`).
    #[serde(default)]
    pub proxy_cache_use_stale: Vec<String>,
    /// Cacheable HTTP methods (`proxy_cache_methods`).
    #[serde(default = "default_proxy_cache_methods")]
    pub proxy_cache_methods: Vec<String>,
    /// Minimum request count before caching response (`proxy_cache_min_uses`).
    #[serde(default = "default_one_u32")]
    pub proxy_cache_min_uses: u32,
    /// Forward request body upstream (`proxy_pass_request_body`).
    #[serde(default = "default_true")]
    pub proxy_pass_request_body: bool,
    /// Forward request headers upstream (`proxy_pass_request_headers`).
    #[serde(default = "default_true")]
    pub proxy_pass_request_headers: bool,
    /// Emit absolute URLs in generated redirects (`absolute_redirect`).
    #[serde(default = "default_true")]
    pub absolute_redirect: bool,
    /// Include port in generated redirects (`port_in_redirect`).
    #[serde(default = "default_true")]
    pub port_in_redirect: bool,
    /// Use primary `server_name` in generated redirects (`server_name_in_redirect`).
    #[serde(default)]
    pub server_name_in_redirect: bool,
    /// Intercept FastCGI `>= 300` errors via `error_page` (`fastcgi_intercept_errors`).
    #[serde(default)]
    pub fastcgi_intercept_errors: bool,
    /// Outbound PROXY Protocol header (`proxy_protocol on|off;`).
    #[serde(default)]
    pub proxy_protocol: bool,
    /// HTTP Basic authentication config (`auth_basic`, `auth_basic_user_file`).
    #[serde(default)]
    pub auth_basic: Option<AuthBasicConfig>,
    /// `proxy_cookie_domain` rules.
    #[serde(default)]
    pub proxy_cookie_domains: Vec<ProxyCookieRewriteRule>,
    /// `proxy_cookie_path` rules.
    #[serde(default)]
    pub proxy_cookie_paths: Vec<ProxyCookieRewriteRule>,
    /// `proxy_cookie_flags` rules.
    #[serde(default)]
    pub proxy_cookie_flags: Vec<ProxyCookieFlagRule>,
    /// `sub_filter` rules.
    #[serde(default)]
    pub sub_filters: Vec<SubFilterRule>,
    /// Replace only first match per response (`sub_filter_once`).
    #[serde(default = "default_true")]
    pub sub_filter_once: bool,
    /// MIME types eligible for `sub_filter` (`sub_filter_types`).
    #[serde(default = "default_sub_filter_types")]
    pub sub_filter_types: Vec<String>,
    /// Serve Nginx-compatible `stub_status` metrics on this location (`stub_status`).
    #[serde(default)]
    pub stub_status: bool,
    /// Extended compression settings (`gzip_static`, `brotli_static`, `zstd_static`, levels).
    #[serde(default)]
    pub compression_ext: CompressionExtConfig,
    /// Extended directory listing options.
    #[serde(default)]
    pub autoindex_options: AutoindexOptions,
    /// gRPC transport, timeout, retry, header, and TLS settings (`grpc_*`).
    #[serde(default)]
    pub grpc: GrpcConfig,
    /// Extended FastCGI directives (`fastcgi_next_upstream`, `fastcgi_cache*`, `fastcgi_buffering`).
    #[serde(default)]
    pub fastcgi_ext: FastCgiExtConfig,
    /// JWT authentication settings (`auth_jwt*`).
    #[serde(default)]
    pub auth_jwt: Option<AuthJwtConfig>,
    /// API key authentication settings (`auth_apikey*`).
    #[serde(default)]
    pub auth_apikey: Option<AuthApiKeyConfig>,
    /// HMAC signature authentication settings (`auth_hmac*`).
    #[serde(default)]
    pub auth_hmac: Option<AuthHmacConfig>,
    /// Wasm filter plugins (`wasm_filter`).
    #[serde(default)]
    pub wasm_filters: Vec<WasmFilterConfig>,
    /// Access/auth combination mode (`satisfy all | any;`).
    #[serde(default)]
    pub satisfy: SatisfyMode,
    /// Per-request response rate throttle (`limit_rate <size>;`).
    #[serde(default)]
    pub limit_rate: Option<SizeBytes>,
    /// Initial unthrottled byte threshold (`limit_rate_after <size>;`).
    #[serde(default)]
    pub limit_rate_after: Option<SizeBytes>,
    /// Allowed `Referer` validation policy (`valid_referers ...;`).
    #[serde(default)]
    pub valid_referers: Option<ValidReferersConfig>,
    /// Server-Side Includes (`ssi`, `ssi_types`, `ssi_silent_errors`).
    #[serde(default)]
    pub ssi: SsiConfig,
    /// Opt-in Apache `.htaccess` support (`htaccess`, `allow_override`).
    #[serde(default)]
    pub htaccess: HtaccessConfig,
    /// WebDAV methods and file creation permissions (`dav_methods`, `create_full_put_path`, `dav_access`).
    #[serde(default)]
    pub dav: DavConfig,
    /// HTTP trailer fields appended after chunked responses (`add_trailer`).
    #[serde(default)]
    pub add_trailers: Vec<AddTrailerDirective>,
    /// Location-scoped downstream response write timeout (`send_timeout`).
    #[serde(default)]
    pub send_timeout: Option<DurationSpec>,
    /// Location-scoped client body read timeout (`client_body_timeout`).
    #[serde(default)]
    pub client_body_timeout: Option<DurationSpec>,
    /// Location-scoped request body buffering toggle (`proxy_request_buffering`).
    #[serde(default)]
    pub proxy_request_buffering: Option<bool>,
    /// Location-scoped chunked transfer encoding toggle (`chunked_transfer_encoding`).
    #[serde(default)]
    pub chunked_transfer_encoding: Option<bool>,
    /// Location-scoped default MIME type (`default_type`).
    #[serde(default)]
    pub default_type: Option<String>,
    /// Location-scoped MIME type mappings (`types {}`); `Some(empty)` clears inherited and built-in types.
    #[serde(default)]
    pub mime_types: Option<BTreeMap<String, String>>,
    /// Location-scoped compression settings (`gzip*`, `brotli`, `zstd`).
    #[serde(default)]
    pub compression: Option<CompressionConfig>,
    /// Location-scoped charset override (`None` = inherit, `Some(None)` = `charset off;`).
    #[serde(default)]
    pub charset: Option<Option<String>>,
}

impl Default for LocationConfig {
    fn default() -> Self {
        Self {
            modifier: LocationModifier::Prefix,
            pattern: "/".to_owned(),
            internal: false,
            proxy_pass: None,
            proxy_http_version: None,
            grpc_pass: None,
            fastcgi: None,
            proxy_connect_timeout: None,
            proxy_read_timeout: None,
            proxy_send_timeout: None,
            proxy_buffering: None,
            proxy_intercept_errors: false,
            proxy_next_upstream: Vec::new(),
            proxy_next_upstream_tries: None,
            proxy_next_upstream_timeout: None,
            proxy_hide_headers: Vec::new(),
            proxy_pass_headers: Vec::new(),
            proxy_redirects: Vec::new(),
            proxy_ssl: ProxySslConfig::default(),
            proxy_cache: None,
            proxy_cache_key: None,
            proxy_cache_valid: Vec::new(),
            proxy_cache_bypass: Vec::new(),
            proxy_no_cache: Vec::new(),
            proxy_set_headers: Vec::new(),
            add_headers: Vec::new(),
            expires: None,
            client_max_body_size: None,
            access_rules: Vec::new(),
            limit_except: None,
            limit_reqs: Vec::new(),
            limit_conns: Vec::new(),
            set_vars: Vec::new(),
            rewrites: Vec::new(),
            if_blocks: Vec::new(),
            return_directive: None,
            error_pages: Vec::new(),
            static_files: StaticFileConfig::default(),
            auth_request: None,
            mirror: None,
            waf: None,
            access_logs: Vec::new(),
            nested_locations: Vec::new(),
            waf_location: WafLocationConfig::default(),
            proxy_redirect_rules: Vec::new(),
            proxy_cache_lock: false,
            proxy_cache_use_stale: Vec::new(),
            proxy_cache_methods: default_proxy_cache_methods(),
            proxy_cache_min_uses: default_one_u32(),
            proxy_pass_request_body: true,
            proxy_pass_request_headers: true,
            absolute_redirect: true,
            port_in_redirect: true,
            server_name_in_redirect: false,
            fastcgi_intercept_errors: false,
            proxy_protocol: false,
            auth_basic: None,
            proxy_cookie_domains: Vec::new(),
            proxy_cookie_paths: Vec::new(),
            proxy_cookie_flags: Vec::new(),
            sub_filters: Vec::new(),
            sub_filter_once: true,
            sub_filter_types: default_sub_filter_types(),
            stub_status: false,
            compression_ext: CompressionExtConfig::default(),
            autoindex_options: AutoindexOptions::default(),
            grpc: GrpcConfig::default(),
            fastcgi_ext: FastCgiExtConfig::default(),
            auth_jwt: None,
            auth_apikey: None,
            auth_hmac: None,
            wasm_filters: Vec::new(),
            satisfy: SatisfyMode::All,
            limit_rate: None,
            limit_rate_after: None,
            valid_referers: None,
            ssi: SsiConfig::default(),
            htaccess: HtaccessConfig::default(),
            dav: DavConfig::default(),
            add_trailers: Vec::new(),
            send_timeout: None,
            client_body_timeout: None,
            proxy_request_buffering: None,
            chunked_transfer_encoding: None,
            default_type: None,
            mime_types: None,
            compression: None,
            charset: None,
        }
    }
}

/// Native WAF configuration (`waf {}`), inheritable across `http` -> `server` -> `location`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WafConfig {
    /// Enforcement mode (`off`, `detect_only`, `block`, `challenge`).
    pub mode: WafMode,
    /// Whether `mode` was explicitly set at this exact scope (`true`) rather than inherited (`false`).
    #[serde(default)]
    pub mode_explicit: bool,
    /// Ruleset profile (`crs_core`, `crs_strict`, or custom).
    pub ruleset: WafRuleset,
    /// Anomaly score threshold triggering block/challenge (default `5`).
    pub anomaly_threshold: u32,
    /// Maximum request body bytes buffered for pre-upstream inspection (default `64 KiB`).
    pub inspect_body_limit: SizeBytes,
    /// Behavior when inspectable body exceeds `inspect_body_limit`.
    pub on_body_limit: OnBodyLimit,
    /// Whether compressed request bodies are bounded-decompressed (`true`) or rejected `415` (`false`).
    pub allow_compressed_request_body: bool,
    /// Excluded WAF rule IDs for this scope.
    pub exclude_rules: Vec<u32>,
    /// Optional JS/PoW challenge settings.
    pub js_challenge: Option<JsChallengeConfig>,
}

impl Default for WafConfig {
    fn default() -> Self {
        Self {
            mode: WafMode::Off,
            mode_explicit: false,
            ruleset: WafRuleset::CrsCore,
            anomaly_threshold: 5,
            inspect_body_limit: SizeBytes(64 * 1024),
            on_body_limit: OnBodyLimit::InspectPrefix,
            allow_compressed_request_body: true,
            exclude_rules: Vec::new(),
            js_challenge: None,
        }
    }
}

/// Stateless HMAC JS/Proof-of-Work challenge configuration (`js_challenge {}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsChallengeConfig {
    /// Required SHA-256 leading zero bits (e.g., `16`; `0` for lightweight JS token).
    pub difficulty: u8,
    /// Clearance cookie lifetime (`cookie_ttl`, default `30m`).
    pub cookie_ttl: DurationSpec,
    /// Path to HMAC-SHA256 secret key file (`secret_file`, redacted on dump).
    pub secret_file: Option<SecretString>,
    /// Optional inline HMAC secret (redacted on dump).
    pub secret: Option<SecretString>,
}

impl Default for JsChallengeConfig {
    fn default() -> Self {
        Self {
            difficulty: 16,
            cookie_ttl: DurationSpec::from_secs(30 * 60),
            secret_file: None,
            secret: None,
        }
    }
}

/// `map $source $target { ... }` lookup block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapConfig {
    /// Source expression or variable (e.g., `"$http_upgrade"`).
    pub source: String,
    /// Target variable name without leading `$` (e.g., `"connection_upgrade"`).
    pub target: String,
    /// Default value when no entry matches.
    pub default_value: Option<String>,
    /// Enable hostname wildcard matching (`hostnames;`).
    pub hostnames: bool,
    /// Ordered `(pattern, value)` mapping entries.
    pub entries: Vec<(String, String)>,
}

/// `geo [$address] $target { ... }` CIDR lookup block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeoConfig {
    /// Optional source IP variable (defaults to `$remote_addr`).
    pub source: Option<String>,
    /// Target variable name without leading `$`.
    pub target: String,
    /// Default value when no CIDR matches.
    pub default_value: Option<String>,
    /// Ordered `(cidr_or_ip, value)` entries.
    pub entries: Vec<(String, String)>,
}

/// `split_clients $key $target { ... }` deterministic MurmurHash3 percentage bucketing block.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SplitClientsConfig {
    /// Input key template (e.g., `"${remote_addr}AAA"`).
    pub key: String,
    /// Target variable name without leading `$`.
    pub target: String,
    /// Ordered `(percentage_or_star, value)` buckets; `None` represents `*` (remainder).
    pub buckets: Vec<(Option<f64>, String)>,
}

/// `limit_req_zone <key> zone=<name>:<size> rate=<rate>;` definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LimitReqZoneConfig {
    /// Zone identifier.
    pub name: String,
    /// Key expression (e.g., `"$binary_remote_addr"`).
    pub key: String,
    /// Fixed memory cap for set-associative GCRA table.
    pub memory_size: SizeBytes,
    /// Permitted request rate.
    pub rate: RateSpec,
}

/// `limit_conn_zone <key> zone=<name>:<size>;` definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LimitConnZoneConfig {
    /// Zone identifier.
    pub name: String,
    /// Key expression (e.g., `"$binary_remote_addr"`).
    pub key: String,
    /// Fixed memory cap for sharded atomic connection counter table.
    pub memory_size: SizeBytes,
}

/// `cache_zone <name> { ... }` / `proxy_cache_path` configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheZoneConfig {
    /// Cache zone name.
    pub name: String,
    /// Optional disk cache path.
    pub path: Option<String>,
    /// L1 TinyUFO in-memory cache budget.
    pub memory_size: SizeBytes,
    /// Optional L2 disk cache size cap.
    pub max_disk_size: Option<SizeBytes>,
    /// Enable cache lock / request coalescing (`lock on`).
    pub lock: bool,
    /// Stale-while-revalidate / stale-on-error conditions (`use_stale`).
    pub use_stale: Vec<String>,
}

impl Default for CacheZoneConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            path: None,
            memory_size: SizeBytes(64 * 1024 * 1024),
            max_disk_size: None,
            lock: true,
            use_stale: Vec::new(),
        }
    }
}

/// Pure-Rust FastCGI configuration (`fastcgi_pass`, `fastcgi_param`, etc.).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FastCgiConfig {
    /// FastCGI backend (`127.0.0.1:9000` or `unix:/run/php/php-fpm.sock`).
    pub pass: String,
    /// FastCGI parameters (`fastcgi_param KEY VALUE`).
    pub params: Vec<(String, String)>,
    /// Default script index (`fastcgi_index`).
    pub index: Option<String>,
    /// Optional regex splitting `$fastcgi_script_name` and `$fastcgi_path_info`.
    pub split_path_info: Option<String>,
    /// Read timeout (`fastcgi_read_timeout`).
    pub read_timeout: Option<DurationSpec>,
    /// Send timeout (`fastcgi_send_timeout`).
    pub send_timeout: Option<DurationSpec>,
    /// Enable cross-thread pooled keepalive connections (`fastcgi_keep_conn`).
    pub keep_conn: bool,
}

/// Predicate operator inside a safe `if (...) { ... }` block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IfCondition {
    /// Truthy variable check `($var)`.
    Truthy {
        /// Variable expression.
        var: String,
    },
    /// Exact equality `($var = value)`.
    Equals {
        /// Variable expression.
        var: String,
        /// Expected literal value.
        value: String,
    },
    /// Inequality `($var != value)`.
    NotEquals {
        /// Variable expression.
        var: String,
        /// Disallowed literal value.
        value: String,
    },
    /// Case-sensitive regex match `($var ~ pattern)`.
    RegexMatch {
        /// Variable expression.
        var: String,
        /// Linear-time regex pattern.
        pattern: String,
        /// Case-insensitive (`~*`) if `true`.
        case_insensitive: bool,
        /// Negated (`!~` / `!~*`) if `true`.
        negated: bool,
    },
}

/// Safe declarative `if (...) { ... }` block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IfBlockConfig {
    /// Condition predicate.
    pub condition: IfCondition,
    /// Optional immediate `return`.
    pub return_directive: Option<ReturnDirective>,
    /// Rewrite rules executed when condition holds.
    pub rewrites: Vec<RewriteRule>,
    /// Variable assignments executed when condition holds.
    pub set_vars: Vec<(String, String)>,
    /// `add_header` directives applied when condition holds.
    pub add_headers: Vec<HeaderDirective>,
    /// `proxy_set_header` directives applied when condition holds.
    pub proxy_set_headers: Vec<HeaderDirective>,
    /// Optional WAF mode override when condition holds.
    pub waf_mode: Option<WafMode>,
}

/// Termination flag on a `rewrite` rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RewriteFlag {
    /// Continue processing subsequent rewrite rules.
    #[default]
    None,
    /// Stop rewrite phase and restart location matching (`last`).
    Last,
    /// Stop rewrite phase and stay in current location (`break`).
    Break,
    /// Emit `302 Found` redirect (`redirect`).
    Redirect,
    /// Emit `301 Moved Permanently` redirect (`permanent`).
    Permanent,
}

/// `rewrite <regex> <replacement> [last|break|redirect|permanent];` directive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RewriteRule {
    /// Linear-time regular expression pattern.
    pub pattern: String,
    /// Replacement template (supports `$1`..`$9` and built-in variables).
    pub replacement: String,
    /// Rewrite termination/redirect flag.
    pub flag: RewriteFlag,
}

// ============================================================================
// ConfigDiff & RuntimeOverlay
// ============================================================================

/// Semantic diff between two validated [`NginoraConfig`] epochs used to decide Tier-1 vs Tier-2 reload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigDiff {
    /// Required reload tier (`Tier1Soft` or `Tier2Upgrade`).
    pub tier: ReloadTier,
    /// Human-readable reasons explaining why Tier-2 upgrade is required (empty for Tier-1).
    pub tier2_reasons: Vec<String>,
    /// Upstream clusters whose semantic config changed.
    pub changed_upstreams: Vec<String>,
    /// Upstream clusters unchanged between epochs (eligible for warm pool reuse).
    pub unchanged_upstreams: Vec<String>,
    /// Whether listening socket bindings changed.
    pub listeners_changed: bool,
}

impl ConfigDiff {
    /// Classifies the difference between `old` and `new` into [`ReloadTier::Tier1Soft`] or
    /// [`ReloadTier::Tier2Upgrade`].
    #[must_use]
    pub fn classify(old: &NginoraConfig, new: &NginoraConfig) -> Self {
        let mut tier2_reasons = Vec::new();

        if old.main.worker_processes != new.main.worker_processes {
            tier2_reasons.push("worker_processes changed".to_owned());
        }
        if old.main.user != new.main.user || old.main.group != new.main.group {
            tier2_reasons.push("process user/group changed".to_owned());
        }
        if old.main.upgrade_sock != new.main.upgrade_sock {
            tier2_reasons.push("upgrade_sock path changed".to_owned());
        }
        if old.main.daemon != new.main.daemon {
            tier2_reasons.push("daemon mode changed".to_owned());
        }
        if old.main.pid != new.main.pid {
            tier2_reasons.push("pid file path changed".to_owned());
        }
        if old.main.grace_period_seconds != new.main.grace_period_seconds {
            tier2_reasons.push("main.grace_period_seconds changed".to_owned());
        }
        if old.main.graceful_shutdown_timeout_seconds != new.main.graceful_shutdown_timeout_seconds
        {
            tier2_reasons.push("main.graceful_shutdown_timeout_seconds changed".to_owned());
        }

        let old_listeners = collect_listener_set(old);
        let new_listeners = collect_listener_set(new);
        let old_stream_listeners = collect_stream_listener_set(old);
        let new_stream_listeners = collect_stream_listener_set(new);

        let http_listeners_changed = old_listeners != new_listeners;
        let stream_listeners_changed = old_stream_listeners != new_stream_listeners;
        let listeners_changed = http_listeners_changed || stream_listeners_changed;
        if http_listeners_changed {
            tier2_reasons.push("listener socket bindings changed".to_owned());
        }
        if stream_listeners_changed {
            tier2_reasons.push("stream listener socket bindings changed".to_owned());
        }

        if old.http.http2_max_concurrent_streams != new.http.http2_max_concurrent_streams {
            tier2_reasons.push("http.http2_max_concurrent_streams changed".to_owned());
        }
        if old.http.large_client_header_buffers != new.http.large_client_header_buffers {
            tier2_reasons.push("http.large_client_header_buffers changed".to_owned());
        }
        if collect_server_http_socket_overrides(old) != collect_server_http_socket_overrides(new) {
            tier2_reasons.push(
                "server large_client_header_buffers, http2_max_concurrent_streams, or ssl.prefer_server_ciphers changed"
                    .to_owned(),
            );
        }
        if old.http.keepalive_timeout != new.http.keepalive_timeout
            || old.http.keepalive_requests != new.http.keepalive_requests
        {
            tier2_reasons.push("http keepalive_timeout or keepalive_requests changed".to_owned());
        }

        if admin_api_bind_changed(old.admin_api.as_ref(), new.admin_api.as_ref()) {
            tier2_reasons.push("admin_api listener or TLS binding changed".to_owned());
        }
        if let (Some(o), Some(n)) = (&old.admin_api, &new.admin_api)
            && (o.audit_log != n.audit_log || o.overlay_state_file != n.overlay_state_file)
        {
            tier2_reasons.push("admin_api audit_log or overlay_state_file changed".to_owned());
        }
        if old.acme.is_some() != new.acme.is_some() {
            tier2_reasons.push("acme subsystem enabled or disabled".to_owned());
        }
        if old.cluster.is_some() != new.cluster.is_some() {
            tier2_reasons.push("cluster subsystem enabled or disabled".to_owned());
        }
        if old.metrics != new.metrics {
            tier2_reasons.push("metrics listener or path changed".to_owned());
        }
        if old.tracing != new.tracing {
            tier2_reasons.push("tracing configuration changed".to_owned());
        }

        let mut changed_upstreams = Vec::new();
        let mut unchanged_upstreams = Vec::new();
        for (name, new_up) in &new.http.upstreams {
            match old.http.upstreams.get(name) {
                Some(old_up) if old_up == new_up => unchanged_upstreams.push(name.clone()),
                _ => changed_upstreams.push(name.clone()),
            }
        }

        let tier = if tier2_reasons.is_empty() {
            ReloadTier::Tier1Soft
        } else {
            ReloadTier::Tier2Upgrade
        };

        Self {
            tier,
            tier2_reasons,
            changed_upstreams,
            unchanged_upstreams,
            listeners_changed,
        }
    }
}

/// Listener binding identity key (excluding virtual-host-only `default_server` changes if socket
/// flags are identical, though socket-level options like `ssl`, `proxy_protocol`, `reuseport`,
/// `backlog`, `quic`, and buffer/keepalive options require Tier-2 binding).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ListenerSocketKey {
    addr: String,
    ssl: bool,
    http2: bool,
    proxy_protocol: bool,
    reuseport: bool,
    backlog: Option<i32>,
    ipv6only: Option<bool>,
    so_keepalive: Option<String>,
    rcvbuf: Option<SizeBytes>,
    sndbuf: Option<SizeBytes>,
    fastopen: Option<u32>,
    quic: bool,
}

fn collect_listener_set(cfg: &NginoraConfig) -> BTreeSet<ListenerSocketKey> {
    let mut set = BTreeSet::new();
    for server in &cfg.http.servers {
        for listen in &server.listens {
            set.insert(ListenerSocketKey {
                addr: listen.addr.clone(),
                ssl: listen.ssl,
                http2: listen.http2,
                proxy_protocol: listen.proxy_protocol,
                reuseport: listen.reuseport,
                backlog: listen.backlog,
                ipv6only: listen.ipv6only,
                so_keepalive: listen.so_keepalive.clone(),
                rcvbuf: listen.rcvbuf,
                sndbuf: listen.sndbuf,
                fastopen: listen.fastopen,
                quic: listen.quic,
            });
        }
    }
    set
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ServerHttpSocketOverride {
    listens: Vec<String>,
    server_names: Vec<String>,
    large_client_header_buffers: Option<(usize, SizeBytes)>,
    http2_max_concurrent_streams: Option<u32>,
    prefer_server_ciphers: bool,
}

fn collect_server_http_socket_overrides(cfg: &NginoraConfig) -> BTreeSet<ServerHttpSocketOverride> {
    let mut set = BTreeSet::new();
    for server in &cfg.http.servers {
        if server.large_client_header_buffers.is_some()
            || server.http2_max_concurrent_streams.is_some()
            || server.ssl.prefer_server_ciphers
        {
            let mut listens: Vec<String> = server.listens.iter().map(|l| l.addr.clone()).collect();
            listens.sort();
            let mut server_names = server.server_names.clone();
            server_names.sort();
            set.insert(ServerHttpSocketOverride {
                listens,
                server_names,
                large_client_header_buffers: server
                    .large_client_header_buffers
                    .map(|b| (b.count, b.size)),
                http2_max_concurrent_streams: server.http2_max_concurrent_streams,
                prefer_server_ciphers: server.ssl.prefer_server_ciphers,
            });
        }
    }
    set
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct StreamListenerSocketKey {
    addr: String,
    udp: bool,
    proxy_protocol: bool,
    ssl_preread: bool,
    reuseport: bool,
    ssl: bool,
}

fn collect_stream_listener_set(cfg: &NginoraConfig) -> BTreeSet<StreamListenerSocketKey> {
    let mut set = BTreeSet::new();
    if let Some(stream) = &cfg.stream {
        for server in &stream.servers {
            for listen in &server.listens {
                set.insert(StreamListenerSocketKey {
                    addr: listen.addr.clone(),
                    udp: listen.udp,
                    proxy_protocol: listen.proxy_protocol,
                    ssl_preread: listen.ssl_preread,
                    reuseport: listen.reuseport,
                    ssl: listen.ssl,
                });
            }
        }
    }
    set
}

fn admin_api_bind_changed(old: Option<&AdminApiConfig>, new: Option<&AdminApiConfig>) -> bool {
    match (old, new) {
        (None, None) => false,
        (Some(_), None) | (None, Some(_)) => true,
        (Some(o), Some(n)) => {
            let key_changed = match (&o.ssl_certificate_key, &n.ssl_certificate_key) {
                (None, None) => false,
                (Some(ok), Some(nk)) => nk.expose() != "[REDACTED]" && ok.expose() != nk.expose(),
                _ => true,
            };
            key_changed
                || o.listen != n.listen
                || o.mode != n.mode
                || o.group != n.group
                || o.ssl != n.ssl
                || o.ssl_certificate != n.ssl_certificate
                || o.ssl_client_certificate != n.ssl_client_certificate
                || o.ssl_verify_client != n.ssl_verify_client
        }
    }
}

/// Operational state override applied to an upstream server via Admin API.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerOverrideState {
    /// Server accepts new traffic normally.
    #[default]
    Active,
    /// Server finishes in-flight/sticky requests while rejecting new traffic.
    Drain,
    /// Server is administratively disabled.
    Down,
}

/// Dynamic IP/CIDR ban pushed via `POST /v1/waf/bans`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpBanEntry {
    /// Banned IPv4/IPv6 CIDR block.
    pub cidr: IpNet,
    /// Expiration timestamp in Unix epoch seconds (`None` = indefinite until removed).
    pub expires_at_unix: Option<u64>,
    /// Operator-supplied ban reason.
    pub reason: String,
    /// Caller identity recorded from Admin API authentication.
    pub created_by: String,
}

/// Live weight/state override for an existing upstream server.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct UpstreamServerOverride {
    /// Optional replacement weight.
    pub weight: Option<u32>,
    /// Operational state (`active`, `drain`, `down`).
    pub state: ServerOverrideState,
}

/// Dynamically added upstream server in [`RuntimeOverlay`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicUpstreamServer {
    /// Peer address (`host:port`, `ip:port`, or `unix:/path`).
    pub addr: String,
    /// Load-balancing weight.
    pub weight: u32,
    /// Whether this server is a backup peer.
    pub backup: bool,
}

/// Imperative Control Plane state merged deterministically over file-backed [`NginoraConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RuntimeOverlay {
    /// Active dynamic IP/CIDR bans keyed by canonical CIDR string.
    pub ip_bans: BTreeMap<String, IpBanEntry>,
    /// Per-upstream server overrides (`upstream_name -> (addr -> override)`).
    pub server_overrides: BTreeMap<String, BTreeMap<String, UpstreamServerOverride>>,
    /// Dynamically added servers per upstream (`upstream_name -> servers`).
    pub dynamic_servers: BTreeMap<String, Vec<DynamicUpstreamServer>>,
    /// Emergency WAF mode overrides keyed by scope (`"http"`, `"server:<name>"`, etc.).
    pub waf_mode_overrides: BTreeMap<String, WafMode>,
}

/// Maximum active WAF bans retained in a runtime overlay.
pub const MAX_OVERLAY_IP_BANS: usize = 4_096;
/// Maximum dynamically added upstream peers across all upstreams.
pub const MAX_OVERLAY_DYNAMIC_SERVERS: usize = 1_024;
/// Maximum server state overrides across all upstreams.
pub const MAX_OVERLAY_SERVER_OVERRIDES: usize = 8_192;
/// Maximum emergency WAF mode scopes.
pub const MAX_OVERLAY_WAF_MODE_OVERRIDES: usize = 256;
/// Maximum configured peers in one upstream, bounding pool and load-balancer compilation work.
pub const MAX_UPSTREAM_PEERS: usize = 1_024;
/// Maximum summed primary peer weight for a consistent-hash ring (160 points per weight).
pub const MAX_CONSISTENT_HASH_TOTAL_WEIGHT: u64 = 4_096;

/// Validates peer and consistent-hash limits for a fully merged runtime configuration.
pub fn validate_upstream_runtime_limits(
    upstreams: &BTreeMap<String, UpstreamConfig>,
) -> Result<(), String> {
    for (name, upstream) in upstreams {
        if upstream.servers.len() > MAX_UPSTREAM_PEERS {
            return Err(format!(
                "upstream '{name}' has {} peers; maximum is {MAX_UPSTREAM_PEERS}",
                upstream.servers.len()
            ));
        }
        if matches!(
            upstream.lb,
            LbAlgorithm::Hash {
                consistent: true,
                ..
            }
        ) {
            let total_weight = upstream
                .servers
                .iter()
                .filter(|server| !server.backup)
                .fold(0_u64, |total, server| {
                    total.saturating_add(u64::from(server.weight))
                });
            if total_weight > MAX_CONSISTENT_HASH_TOTAL_WEIGHT {
                return Err(format!(
                    "consistent-hash upstream '{name}' primary weight sum {total_weight} exceeds {MAX_CONSISTENT_HASH_TOTAL_WEIGHT}"
                ));
            }
        }
    }
    Ok(())
}

impl RuntimeOverlay {
    /// Returns `true` if no overlay mutations are active.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ip_bans.is_empty()
            && self.server_overrides.is_empty()
            && self.dynamic_servers.is_empty()
            && self.waf_mode_overrides.is_empty()
    }
}

// ============================================================================
// IR Export, Compilation, Validation & Auditing Entrypoints
// ============================================================================

impl NginoraConfig {
    /// Serializes this [`NginoraConfig`] IR as pretty-printed JSON with all [`SecretString`]
    /// fields automatically redacted as `"[REDACTED]"`.
    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Serializes this [`NginoraConfig`] IR as YAML with all [`SecretString`] fields
    /// automatically redacted as `"[REDACTED]"`.
    pub fn to_yaml(&self) -> Result<String, serde_yaml::Error> {
        serde_yaml::to_string(self)
    }
}

/// Result of compiling and validating a configuration file or source string.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompileOutput {
    /// Canonical validated IR.
    pub config: NginoraConfig,
    /// Non-fatal warnings and informational notices collected during compilation.
    pub diagnostics: Vec<Diagnostic>,
}

/// Full compilation report bundling [`CompileOutput`], loaded [`SourceMap`], and `-T` redacted
/// expanded `.conf` output.
#[derive(Debug, Clone)]
pub struct CompileReport {
    /// Validated IR and non-fatal diagnostics.
    pub output: CompileOutput,
    /// All loaded source files (`FileId -> LoadedSource`) for `miette` rendering.
    pub sources: SourceMap,
    /// Fully expanded `.conf` dump (`# configuration file <path>:`) with secrets redacted.
    pub expanded_conf: String,
}

impl CompileReport {
    /// Renders non-fatal warnings and notices using `miette`'s graphical report handler.
    #[must_use]
    pub fn render_warnings(&self) -> String {
        render_diagnostics(&self.output.diagnostics, &self.sources)
    }
}

/// Error bundle returned when compilation or `--strict` validation fails, pairing all diagnostics
/// with the [`SourceMap`] so callers can render rich `miette` graphical caret snippets.
#[derive(Debug, Clone)]
pub struct CompileFailure {
    /// Fatal errors (and any accompanying warnings/notices).
    pub diagnostics: Vec<Diagnostic>,
    /// Source map of files loaded prior to failure.
    pub sources: SourceMap,
}

impl CompileFailure {
    /// Renders all diagnostics with `miette`'s Unicode graphical caret renderer.
    #[must_use]
    pub fn render_miette(&self) -> String {
        render_diagnostics(&self.diagnostics, &self.sources)
    }
}

/// Compiles and validates an Nginx/Nginora `.conf` source string into [`CompileOutput`].
pub fn compile_from_str(src: &str) -> Result<CompileOutput, Vec<Diagnostic>> {
    compile_from_str_with_options(src, &CompileOptions::default())
        .map(|rep| rep.output)
        .map_err(|fail| fail.diagnostics)
}

/// Compiles and validates an in-memory `.conf` string with explicit [`CompileOptions`], returning
/// a full [`CompileReport`] (including `miette` [`SourceMap`] and `-T` expanded output).
pub fn compile_from_str_with_options(
    src: &str,
    opts: &CompileOptions,
) -> Result<CompileReport, CompileFailure> {
    let resolver = IncludeResolver::with_options(opts.prefix_dir.as_deref(), opts.allow_includes);
    let resolved = resolver
        .resolve_str(
            "<inline.conf>",
            src,
            opts.base_dir.as_deref(),
            opts.global_directives.as_deref(),
        )
        .map_err(|(diagnostics, sources)| CompileFailure {
            diagnostics,
            sources,
        })?;
    compile_resolved(resolved, opts)
}

/// Reads, resolves includes/globs, compiles, and validates a `.conf` file on disk.
pub fn validate_file(path: &Path) -> Result<CompileOutput, Vec<Diagnostic>> {
    validate_file_with_options(path, &CompileOptions::default())
        .map(|rep| rep.output)
        .map_err(|fail| fail.diagnostics)
}

/// Reads, resolves includes/globs, compiles, and validates a `.conf` file on disk with explicit
/// [`CompileOptions`].
pub fn validate_file_with_options(
    path: &Path,
    opts: &CompileOptions,
) -> Result<CompileReport, CompileFailure> {
    let resolver = IncludeResolver::with_options(opts.prefix_dir.as_deref(), opts.allow_includes);
    let resolved = resolver
        .resolve_file(path, opts.global_directives.as_deref())
        .map_err(|(diagnostics, sources)| CompileFailure {
            diagnostics,
            sources,
        })?;
    compile_resolved(resolved, opts)
}

/// Validates a deserialized [`NginoraConfig`] IR directly (used by Admin API JSON config push and
/// programmatic IR callers to enforce every semantic and security invariant without bypassing `.conf` lowering).
#[must_use]
pub fn validate_ir(config: &NginoraConfig) -> Vec<Diagnostic> {
    validate::validate_ir_full(config)
}

/// Runs the Nginx compatibility and security linter (`nginora audit`) on an in-memory string.
///
/// When `strict` is `true`, any `NGN-Wxxxx` warning promotes to an error and fails compilation.
pub fn audit_str(src: &str, strict: bool) -> Result<CompileOutput, Vec<Diagnostic>> {
    let opts = CompileOptions {
        strict,
        ..CompileOptions::default()
    };
    compile_from_str_with_options(src, &opts)
        .map(|rep| rep.output)
        .map_err(|fail| fail.diagnostics)
}

/// Runs the Nginx compatibility and security linter (`nginora audit`) on a `.conf` file on disk.
///
/// When `strict` is `true`, any `NGN-Wxxxx` warning promotes to an error and fails compilation.
pub fn audit_file(path: &Path, strict: bool) -> Result<CompileOutput, Vec<Diagnostic>> {
    let opts = CompileOptions {
        strict,
        ..CompileOptions::default()
    };
    validate_file_with_options(path, &opts)
        .map(|rep| rep.output)
        .map_err(|fail| fail.diagnostics)
}

fn compile_resolved(
    resolved: ResolvedAst,
    opts: &CompileOptions,
) -> Result<CompileReport, CompileFailure> {
    let mut engine = lower::LoweringEngine::new(opts);
    engine.lower_root(&resolved.statements);
    validate::validate_and_lint(&engine.config, &engine.meta, &mut engine.diagnostics);

    if opts.strict {
        for diag in &mut engine.diagnostics {
            if diag.severity == Severity::Warning {
                diag.severity = Severity::Error;
            }
        }
    }

    let has_errors = engine
        .diagnostics
        .iter()
        .any(|d| d.severity == Severity::Error);

    if has_errors {
        let error_diags: Vec<Diagnostic> = engine
            .diagnostics
            .into_iter()
            .filter(|d| d.severity != Severity::Info)
            .collect();
        return Err(CompileFailure {
            diagnostics: error_diags,
            sources: resolved.sources,
        });
    }

    let expanded_conf = format_expanded_conf_redacted(&resolved.sources, &resolved.per_file_asts);

    Ok(CompileReport {
        output: CompileOutput {
            config: engine.config,
            diagnostics: engine.diagnostics,
        },
        sources: resolved.sources,
        expanded_conf,
    })
}
