//! Reopenable `error_log` `tracing_subscriber` layer and `MakeWriter` supporting `stderr`,
//! `stdout`, `off`, append-only files (`O_CREAT|O_APPEND|O_NOFOLLOW`, `0640`) with `SIGUSR1`
//! atomic FD swap via `ArcSwap`, `syslog:server=...`, and dynamic `EnvFilter` level reload.

use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use arc_swap::ArcSwap;
use nginora_config::ErrorLogConfig;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::Registry;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::reload;
use tracing_subscriber::util::SubscriberInitExt;

use crate::error::TelemetryError;
use crate::syslog::{
    MAX_SYSLOG_DATAGRAM_BYTES, SyncSyslogSender, SyslogSeverity, SyslogTargetConfig,
    resolve_local_hostname,
};

type FilterReloadFn = Arc<dyn Fn(&str) -> Result<(), TelemetryError> + Send + Sync>;

/// Maps an Nginx `error_log` level string (`debug`..`emerg`) to a `tracing` `EnvFilter` directive.
#[must_use]
pub fn nginx_error_level_to_filter_str(level: &str) -> &str {
    match level.trim().to_ascii_lowercase().as_str() {
        "debug" => "debug",
        "info" | "notice" => "info",
        "warn" | "warning" => "warn",
        "error" | "err" | "crit" | "alert" | "emerg" => "error",
        other if !other.is_empty() => level.trim(),
        _ => "info",
    }
}

fn build_env_filter(level: &str, honor_rust_log: bool) -> Result<EnvFilter, TelemetryError> {
    if honor_rust_log && let Ok(env_filter) = EnvFilter::try_from_default_env() {
        return Ok(env_filter);
    }
    let directive = nginx_error_level_to_filter_str(level);
    EnvFilter::try_new(directive)
        .map_err(|e| TelemetryError::ErrorLogReload(format!("invalid filter '{level}': {e}")))
}

#[derive(Debug, Clone)]
enum ErrorLogBackend {
    Off,
    Stderr,
    Stdout,
    File {
        open_path: PathBuf,
        file: Arc<std::fs::File>,
    },
    Syslog {
        config: SyslogTargetConfig,
        sender: Arc<SyncSyslogSender>,
        hostname: String,
    },
}

#[derive(Debug, Clone)]
struct ErrorLogSinkState {
    config: ErrorLogConfig,
    prefix_dir: Option<PathBuf>,
    backend: ErrorLogBackend,
}

impl ErrorLogSinkState {
    fn open(config: &ErrorLogConfig, prefix_dir: Option<&Path>) -> Result<Self, TelemetryError> {
        let target = config.target.trim();
        let backend = match target {
            "off" | "/dev/null" => ErrorLogBackend::Off,
            "" | "stderr" | "/dev/stderr" => ErrorLogBackend::Stderr,
            "stdout" | "/dev/stdout" => ErrorLogBackend::Stdout,
            t if SyslogTargetConfig::is_syslog_target(t) => {
                let syslog_cfg = SyslogTargetConfig::parse(t)?;
                let sender = Arc::new(SyncSyslogSender::open(&syslog_cfg.server)?);
                ErrorLogBackend::Syslog {
                    config: syslog_cfg,
                    sender,
                    hostname: resolve_local_hostname(),
                }
            }
            file_target => {
                let p = Path::new(file_target);
                let open_path = if p.is_absolute() {
                    p.to_path_buf()
                } else if let Some(prefix) = prefix_dir {
                    prefix.join(p)
                } else {
                    p.to_path_buf()
                };
                let file = Arc::new(open_error_log_file_sync(&open_path)?);
                ErrorLogBackend::File { open_path, file }
            }
        };

        Ok(Self {
            config: config.clone(),
            prefix_dir: prefix_dir.map(Path::to_path_buf),
            backend,
        })
    }
}

fn open_error_log_file_sync(path: &Path) -> Result<std::fs::File, std::io::Error> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        match std::fs::symlink_metadata(parent) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "refusing to open error_log inside symlink directory",
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir_all(parent)?;
            }
            Err(err) => return Err(err),
        }
    }

    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "refusing to open symlink error_log target",
                ));
            }
            if !meta.file_type().is_file() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "error_log target must be a regular file",
                ));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }

    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o640);
        opts.custom_flags(nix::libc::O_NOFOLLOW);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "opened error_log descriptor is not a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o7777;
        if (mode & 0o137) != 0 {
            file.set_permissions(std::fs::Permissions::from_mode(0o640))?;
        }
    }
    Ok(file)
}

/// Lock-free `tracing_subscriber::fmt::MakeWriter` backed by [`ArcSwap`] so `SIGUSR1`
/// `reopen()` and `SIGHUP` `reconfigure()` swap file descriptors or syslog sockets atomically
/// without dropping or blocking concurrent log events.
#[derive(Debug, Clone)]
pub struct ErrorLogMakeWriter {
    state: Arc<ArcSwap<ErrorLogSinkState>>,
}

impl ErrorLogMakeWriter {
    fn from_state(state: ErrorLogSinkState) -> Self {
        Self {
            state: Arc::new(ArcSwap::from_pointee(state)),
        }
    }

    fn make_with_severity(&self, severity_override: Option<SyslogSeverity>) -> ErrorLogWriter {
        let current = self.state.load_full();
        let backend = match &current.backend {
            ErrorLogBackend::Off => ErrorLogWriterBackend::Off,
            ErrorLogBackend::Stderr => ErrorLogWriterBackend::Stderr {
                buf: Vec::with_capacity(256),
            },
            ErrorLogBackend::Stdout => ErrorLogWriterBackend::Stdout {
                buf: Vec::with_capacity(256),
            },
            ErrorLogBackend::File { file, .. } => ErrorLogWriterBackend::File {
                file: Arc::clone(file),
                buf: Vec::with_capacity(256),
            },
            ErrorLogBackend::Syslog {
                config,
                sender,
                hostname,
            } => ErrorLogWriterBackend::Syslog {
                config: config.clone(),
                sender: Arc::clone(sender),
                hostname: hostname.clone(),
                severity_override,
                buf: Vec::with_capacity(256),
            },
        };
        ErrorLogWriter { backend }
    }
}

impl<'a> MakeWriter<'a> for ErrorLogMakeWriter {
    type Writer = ErrorLogWriter;

    fn make_writer(&'a self) -> Self::Writer {
        self.make_with_severity(None)
    }

    fn make_writer_for(&'a self, meta: &tracing::Metadata<'_>) -> Self::Writer {
        self.make_with_severity(Some(SyslogSeverity::from_tracing_level(*meta.level())))
    }
}

/// Maximum buffered bytes per formatted `error_log` event line (`64 KiB`).
const MAX_ERROR_LOG_LINE_BYTES: usize = 64 * 1024;

/// Sanitizes a single `error_log` event payload by stripping trailing CR/LF and escaping ALL
/// `char::is_control()` characters (CR, LF, NUL, `\x1b` ESC, C0/C1) to prevent log/ANSI injection
/// (`NGN-AUDIT-060`), then terminates with a single `\n`.
fn format_sanitized_error_log_line(raw: &[u8]) -> Vec<u8> {
    let mut end = raw.len();
    while end > 0 {
        match raw.get(end - 1).copied() {
            Some(b'\n' | b'\r') => end -= 1,
            _ => break,
        }
    }
    let slice = raw.get(..end).unwrap_or(&[]);
    let lossy = String::from_utf8_lossy(slice);
    let mut out = String::with_capacity(slice.len().saturating_add(16));
    for ch in lossy.chars() {
        if ch.is_control() {
            match ch {
                '\r' => out.push_str("\\r"),
                '\n' => out.push_str("\\n"),
                '\t' => out.push_str("\\t"),
                _ => {
                    let code = u32::from(ch);
                    if code <= 0xff {
                        let _ = fmt::Write::write_fmt(&mut out, format_args!("\\x{code:02x}"));
                    } else {
                        let _ = fmt::Write::write_fmt(&mut out, format_args!("\\u{{{code:x}}}"));
                    }
                }
            }
        } else {
            out.push(ch);
        }
    }
    out.push('\n');
    out.into_bytes()
}

fn append_bounded_line_bytes(buf: &mut Vec<u8>, data: &[u8]) {
    let remaining = MAX_ERROR_LOG_LINE_BYTES.saturating_sub(buf.len());
    if remaining > 0 {
        let take = data.len().min(remaining);
        if let Some(slice) = data.get(..take) {
            buf.extend_from_slice(slice);
        }
    }
}

enum ErrorLogWriterBackend {
    Off,
    Stderr {
        buf: Vec<u8>,
    },
    Stdout {
        buf: Vec<u8>,
    },
    File {
        file: Arc<std::fs::File>,
        buf: Vec<u8>,
    },
    Syslog {
        config: SyslogTargetConfig,
        sender: Arc<SyncSyslogSender>,
        hostname: String,
        severity_override: Option<SyslogSeverity>,
        buf: Vec<u8>,
    },
}

/// Per-event writer returned by [`ErrorLogMakeWriter`].
pub struct ErrorLogWriter {
    backend: ErrorLogWriterBackend,
}

impl ErrorLogWriter {
    fn flush_line_or_syslog_buffer(&mut self) -> Result<(), std::io::Error> {
        match &mut self.backend {
            ErrorLogWriterBackend::Off => Ok(()),
            ErrorLogWriterBackend::Stderr { buf } => {
                if !buf.is_empty() {
                    let sanitized = format_sanitized_error_log_line(buf);
                    buf.clear();
                    std::io::stderr().write_all(&sanitized)?;
                }
                std::io::stderr().flush()
            }
            ErrorLogWriterBackend::Stdout { buf } => {
                if !buf.is_empty() {
                    let sanitized = format_sanitized_error_log_line(buf);
                    buf.clear();
                    std::io::stdout().write_all(&sanitized)?;
                }
                std::io::stdout().flush()
            }
            ErrorLogWriterBackend::File { file, buf } => {
                if !buf.is_empty() {
                    let sanitized = format_sanitized_error_log_line(buf);
                    buf.clear();
                    (&**file).write_all(&sanitized)?;
                }
                (&**file).flush()
            }
            ErrorLogWriterBackend::Syslog {
                config,
                sender,
                hostname,
                severity_override,
                buf,
            } => {
                if !buf.is_empty() {
                    let mut pkt = Vec::with_capacity(buf.len() + 64);
                    config.format_rfc3164_into(
                        SystemTime::now(),
                        *severity_override,
                        hostname,
                        buf,
                        &mut pkt,
                    );
                    buf.clear();
                    sender.try_send(&pkt)?;
                }
                Ok(())
            }
        }
    }
}

impl Write for ErrorLogWriter {
    fn write(&mut self, data: &[u8]) -> Result<usize, std::io::Error> {
        match &mut self.backend {
            ErrorLogWriterBackend::Off => Ok(data.len()),
            ErrorLogWriterBackend::Stderr { buf }
            | ErrorLogWriterBackend::Stdout { buf }
            | ErrorLogWriterBackend::File { buf, .. } => {
                append_bounded_line_bytes(buf, data);
                Ok(data.len())
            }
            ErrorLogWriterBackend::Syslog { buf, .. } => {
                let remaining = MAX_SYSLOG_DATAGRAM_BYTES.saturating_sub(buf.len());
                if remaining > 0 {
                    let take = data.len().min(remaining);
                    if let Some(slice) = data.get(..take) {
                        buf.extend_from_slice(slice);
                    }
                }
                Ok(data.len())
            }
        }
    }

    fn flush(&mut self) -> Result<(), std::io::Error> {
        self.flush_line_or_syslog_buffer()
    }
}

impl Drop for ErrorLogWriter {
    fn drop(&mut self) {
        let _ = self.flush_line_or_syslog_buffer();
    }
}

/// Control Plane handle to the reopenable and dynamically filter-reloadable `error_log`
/// `tracing_subscriber` layer (`SIGUSR1` `reopen()` and `SIGHUP` `reconfigure()` / `set_level()`).
#[derive(Clone)]
pub struct ErrorLogHandle {
    make_writer: ErrorLogMakeWriter,
    filter_reload: Option<FilterReloadFn>,
}

impl fmt::Debug for ErrorLogHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.make_writer.state.load();
        f.debug_struct("ErrorLogHandle")
            .field("config", &state.config)
            .field("has_filter_reload", &self.filter_reload.is_some())
            .finish()
    }
}

impl ErrorLogHandle {
    /// Opens an `error_log` sink (`stderr`, `stdout`, `off`, file path with `O_CREAT|O_APPEND`, or
    /// `syslog:server=...`) and returns a standalone [`ErrorLogHandle`] without installing a global
    /// subscriber.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError`] if `syslog:` parsing fails or opening the target file fails.
    pub fn new(config: &ErrorLogConfig, prefix_dir: Option<&Path>) -> Result<Self, TelemetryError> {
        let state = ErrorLogSinkState::open(config, prefix_dir)?;
        Ok(Self {
            make_writer: ErrorLogMakeWriter::from_state(state),
            filter_reload: None,
        })
    }

    /// Builds a reloadable `tracing` subscriber (`EnvFilter` + `ErrorLogMakeWriter`) suitable for
    /// either process-global installation or scoped unit tests (`tracing::subscriber::set_default`).
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError`] if the initial filter directive, `syslog:` spec, or log file
    /// open fails.
    pub fn build_subscriber(
        config: &ErrorLogConfig,
        prefix_dir: Option<&Path>,
        honor_rust_log: bool,
    ) -> Result<(impl tracing::Subscriber + Send + Sync, Self), TelemetryError> {
        let state = ErrorLogSinkState::open(config, prefix_dir)?;
        let make_writer = ErrorLogMakeWriter::from_state(state);

        let initial_filter = build_env_filter(&config.level, honor_rust_log)?;
        let (filter_layer, reload_handle) = reload::Layer::new(initial_filter);

        let reload_fn: FilterReloadFn = Arc::new(move |new_level: &str| {
            let next_filter = build_env_filter(new_level, false)?;
            reload_handle
                .reload(next_filter)
                .map_err(|e| TelemetryError::ErrorLogReload(e.to_string()))
        });

        let fmt_layer = tracing_subscriber::fmt::layer()
            .with_target(false)
            .with_ansi(false)
            .with_writer(make_writer.clone());

        let subscriber = Registry::default().with(filter_layer).with(fmt_layer);
        let handle = Self {
            make_writer,
            filter_reload: Some(reload_fn),
        };
        Ok((subscriber, handle))
    }

    /// Builds and installs the global `error_log` `tracing` subscriber once per process.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError`] if opening the `error_log` target fails or if a global
    /// subscriber has already been registered.
    pub fn init_global(
        config: &ErrorLogConfig,
        prefix_dir: Option<&Path>,
        honor_rust_log: bool,
    ) -> Result<Self, TelemetryError> {
        let (subscriber, handle) = Self::build_subscriber(config, prefix_dir, honor_rust_log)?;
        subscriber
            .try_init()
            .map_err(|e| TelemetryError::ErrorLogReload(e.to_string()))?;
        Ok(handle)
    }

    /// Returns a clone of the underlying [`ErrorLogMakeWriter`].
    #[must_use]
    pub fn make_writer(&self) -> ErrorLogMakeWriter {
        self.make_writer.clone()
    }

    /// Returns the currently active [`ErrorLogConfig`].
    #[must_use]
    pub fn current_config(&self) -> ErrorLogConfig {
        self.make_writer.state.load().config.clone()
    }

    /// Atomically reopens a file-backed `error_log` descriptor on `SIGUSR1` (`logrotate`),
    /// working identically whether `daemon` is `on` or `off`.
    ///
    /// No-op for `stderr`, `stdout`, `off`, and `syslog:` targets.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError`] if reopening the file descriptor fails (preserving the prior
    /// descriptor untouched).
    pub fn reopen(&self) -> Result<(), TelemetryError> {
        let current = self.make_writer.state.load_full();
        if let ErrorLogBackend::File { ref open_path, .. } = current.backend {
            let new_file = Arc::new(open_error_log_file_sync(open_path)?);
            let next_state = ErrorLogSinkState {
                config: current.config.clone(),
                prefix_dir: current.prefix_dir.clone(),
                backend: ErrorLogBackend::File {
                    open_path: open_path.clone(),
                    file: new_file,
                },
            };
            self.make_writer.state.store(Arc::new(next_state));
        }
        Ok(())
    }

    /// Dynamically updates the active `tracing` level filter (e.g., on `SIGHUP` `error_log` level
    /// change) without restarting the process.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::ErrorLogReload`] if the level string is invalid or reload fails.
    pub fn set_level(&self, nginx_level: &str) -> Result<(), TelemetryError> {
        if let Some(ref reload_fn) = self.filter_reload {
            reload_fn(nginx_level)?;
        } else {
            let _ = build_env_filter(nginx_level, false)?;
        }
        let current = self.make_writer.state.load_full();
        let mut next = (*current).clone();
        next.config.level = nginx_level.to_owned();
        self.make_writer.state.store(Arc::new(next));
        Ok(())
    }

    /// Reconfigures both the `error_log` target and dynamic level filter on `SIGHUP`.
    ///
    /// If opening the new target or compiling the new filter fails, the prior target and filter
    /// remain active.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError`] if opening the new target or reloading the filter fails.
    pub fn reconfigure(
        &self,
        config: &ErrorLogConfig,
        prefix_dir: Option<&Path>,
    ) -> Result<(), TelemetryError> {
        let next_state = ErrorLogSinkState::open(config, prefix_dir)?;
        if let Some(ref reload_fn) = self.filter_reload {
            reload_fn(&config.level)?;
        } else {
            let _ = build_env_filter(&config.level, false)?;
        }
        self.make_writer.state.store(Arc::new(next_state));
        Ok(())
    }
}
