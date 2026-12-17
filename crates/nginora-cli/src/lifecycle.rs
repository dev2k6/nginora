//! Process lifecycle management: Pingora `ServerConf` pre-Tokio daemonization mapping, CSPRNG
//! `O_EXCL | O_NOFOLLOW` atomic PID file ownership (`PidFileGuard`), strict `0600`
//! `RuntimeOverlay` upgrade handoff, pure-Rust `sd_notify` (`NOTIFY_SOCKET`), complete fail-closed
//! POSIX privilege dropping (`NGN-SEC-012`, `NGN-SEC-014`), and compact IR `RollbackRingBuffer`.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use nginora_config::units::validate_upstream_peer_addr;
use nginora_config::{
    Diagnostic, DiagnosticCode, NginoraConfig, ReloadTier, RuntimeOverlay, ShutdownSignalMode,
    WorkerProcesses,
};
use nix::sys::signal::{self, Signal};
use nix::unistd::{
    Gid, Group, Pid, Uid, User, chown, getegid, geteuid, getgid, getuid, setegid, seteuid, setgid,
    setuid,
};
use pingora_core::server::configuration::{Opt, ServerConf};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::args::SignalAction;

/// Maximum byte length permitted for a valid PID file (`NGN-SEC-041`).
pub const MAX_PID_FILE_BYTES: u64 = 64;

/// Maximum byte length permitted for a persisted/handoff `RuntimeOverlay` JSON file (`10 MiB`).
const MAX_OVERLAY_FILE_BYTES: u64 = 10 * 1024 * 1024;

/// Errors emitted by process lifecycle primitives (PID files, POSIX signals, overlay handoff,
/// privilege management, and rollback buffer).
#[derive(Debug, Error)]
pub enum LifecycleError {
    /// Filesystem I/O or security check failure on PID, socket, or overlay state file.
    #[error("I/O error on '{path}': {source}")]
    Io {
        /// Affected filesystem path.
        path: PathBuf,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Malformed, unsafe, or stale PID file content.
    #[error("invalid PID content in '{path}': '{raw}'")]
    InvalidPid {
        /// PID file path.
        path: PathBuf,
        /// Raw string or rejection reason found inside PID file.
        raw: String,
    },

    /// Failed to deliver POSIX signal to target daemon process.
    #[error("failed to send {signal} to PID {pid}: {source}")]
    SignalFailed {
        /// Target process ID.
        pid: i32,
        /// POSIX signal name.
        signal: &'static str,
        /// Underlying `nix` errno.
        #[source]
        source: nix::errno::Errno,
    },

    /// Failed to serialize or deserialize `RuntimeOverlay` handoff JSON.
    #[error("overlay handoff serialization error at '{path}': {source}")]
    OverlayJson {
        /// Overlay JSON path.
        path: PathBuf,
        /// Underlying JSON error.
        #[source]
        source: serde_json::Error,
    },

    /// Configured OS user or group could not be resolved or dropped to when running as root.
    #[error("privilege drop error: {0}")]
    PrivilegeDrop(String),

    /// Requested rollback target epoch was not found in the bounded history ring.
    #[error("rollback unavailable: {0}")]
    RollbackUnavailable(String),
}

/// Resolves `raw` against `prefix` when `raw` is a relative path.
#[must_use]
pub fn resolve_prefix_path(prefix: &Path, raw: &str) -> PathBuf {
    let candidate = Path::new(raw);
    if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        prefix.join(candidate)
    }
}

/// Applies CLI `-g "<directives>"` global (`main` context) directive overrides onto `cfg`.
///
/// Strictly permits simple `main`-context operational directives (`daemon`, `pid`, `error_log`,
/// `worker_processes`, `user`, `upgrade_sock`, `grace_period_seconds`,
/// `graceful_shutdown_timeout_seconds`, `auto_upgrade_on_listener_change`, `shutdown_on_sigterm`)
/// and rejects block directives (`{` / `}`) or `include` directives (`NGN-SEC-032`).
pub fn apply_global_directives(
    cfg: &mut NginoraConfig,
    directives: &str,
) -> Result<(), Vec<Diagnostic>> {
    if directives.contains('{') || directives.contains('}') {
        return Err(vec![Diagnostic::error(
            DiagnosticCode::E0104,
            "block directives are forbidden in CLI -g global overrides".to_owned(),
            None,
            Some("pass only simple main-context directives in -g".to_owned()),
        )]);
    }

    for raw_clause in directives.split(';') {
        let clause = raw_clause.trim();
        if clause.is_empty() || clause.starts_with('#') {
            continue;
        }
        let tokens: Vec<&str> = clause.split_whitespace().collect();
        let Some(&name) = tokens.first() else {
            continue;
        };
        let args = tokens.get(1..).unwrap_or(&[]);

        match name {
            "daemon" => {
                let Some(&val) = args.first() else {
                    return Err(vec![arity_err("daemon", 1)]);
                };
                if args.len() != 1 {
                    return Err(vec![arity_err("daemon", 1)]);
                }
                cfg.main.daemon = parse_on_off("daemon", val)?;
            }
            "pid" => {
                let Some(&val) = args.first() else {
                    return Err(vec![arity_err("pid", 1)]);
                };
                if args.len() != 1 {
                    return Err(vec![arity_err("pid", 1)]);
                }
                cfg.main.pid = unquote(val).to_owned();
            }
            "error_log" => {
                let Some(&target) = args.first() else {
                    return Err(vec![arity_err("error_log", 1)]);
                };
                if args.len() > 2 {
                    return Err(vec![arity_err("error_log", 2)]);
                }
                cfg.main.error_log.target = unquote(target).to_owned();
                if let Some(&lvl) = args.get(1) {
                    cfg.main.error_log.level = unquote(lvl).to_owned();
                }
            }
            "worker_processes" => {
                let Some(&val) = args.first() else {
                    return Err(vec![arity_err("worker_processes", 1)]);
                };
                if args.len() != 1 {
                    return Err(vec![arity_err("worker_processes", 1)]);
                }
                if val == "auto" {
                    cfg.main.worker_processes = WorkerProcesses::Auto;
                } else {
                    let count = val.parse::<usize>().map_err(|_| {
                        vec![Diagnostic::error(
                            DiagnosticCode::E0103,
                            format!("invalid worker_processes value '{val}' in -g"),
                            None,
                            Some("use 'auto' or a positive integer".to_owned()),
                        )]
                    })?;
                    if count == 0 {
                        return Err(vec![Diagnostic::error(
                            DiagnosticCode::E0103,
                            "worker_processes must be >= 1".to_owned(),
                            None,
                            None,
                        )]);
                    }
                    cfg.main.worker_processes = WorkerProcesses::Count(count);
                }
            }
            "user" => {
                let Some(&u) = args.first() else {
                    return Err(vec![arity_err("user", 1)]);
                };
                if args.len() > 2 {
                    return Err(vec![arity_err("user", 2)]);
                }
                cfg.main.user = Some(unquote(u).to_owned());
                cfg.main.group = args.get(1).map(|g| unquote(g).to_owned());
            }
            "upgrade_sock" => {
                let Some(&val) = args.first() else {
                    return Err(vec![arity_err("upgrade_sock", 1)]);
                };
                if args.len() != 1 {
                    return Err(vec![arity_err("upgrade_sock", 1)]);
                }
                cfg.main.upgrade_sock = unquote(val).to_owned();
            }
            "grace_period_seconds" => {
                let Some(&val) = args.first() else {
                    return Err(vec![arity_err("grace_period_seconds", 1)]);
                };
                if args.len() != 1 {
                    return Err(vec![arity_err("grace_period_seconds", 1)]);
                }
                cfg.main.grace_period_seconds = parse_u64("grace_period_seconds", val)?;
            }
            "graceful_shutdown_timeout_seconds" => {
                let Some(&val) = args.first() else {
                    return Err(vec![arity_err("graceful_shutdown_timeout_seconds", 1)]);
                };
                if args.len() != 1 {
                    return Err(vec![arity_err("graceful_shutdown_timeout_seconds", 1)]);
                }
                cfg.main.graceful_shutdown_timeout_seconds =
                    parse_u64("graceful_shutdown_timeout_seconds", val)?;
            }
            "auto_upgrade_on_listener_change" => {
                let Some(&val) = args.first() else {
                    return Err(vec![arity_err("auto_upgrade_on_listener_change", 1)]);
                };
                if args.len() != 1 {
                    return Err(vec![arity_err("auto_upgrade_on_listener_change", 1)]);
                }
                cfg.main.auto_upgrade_on_listener_change =
                    parse_on_off("auto_upgrade_on_listener_change", val)?;
            }
            "shutdown_on_sigterm" => {
                let Some(&val) = args.first() else {
                    return Err(vec![arity_err("shutdown_on_sigterm", 1)]);
                };
                if args.len() != 1 {
                    return Err(vec![arity_err("shutdown_on_sigterm", 1)]);
                }
                cfg.main.shutdown_on_sigterm = match unquote(val) {
                    "fast" => ShutdownSignalMode::Fast,
                    "graceful" => ShutdownSignalMode::Graceful,
                    other => {
                        return Err(vec![Diagnostic::error(
                            DiagnosticCode::E0103,
                            format!(
                                "invalid shutdown_on_sigterm mode '{other}' (expected 'fast' or 'graceful')"
                            ),
                            None,
                            None,
                        )]);
                    }
                };
            }
            unknown => {
                return Err(vec![Diagnostic::error(
                    DiagnosticCode::E0104,
                    format!("unknown or non-main global directive '{unknown}' in -g"),
                    None,
                    Some("only simple main-context directives are permitted in -g".to_owned()),
                )]);
            }
        }
    }
    Ok(())
}

fn unquote(raw: &str) -> &str {
    raw.strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| raw.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
        .unwrap_or(raw)
}

fn arity_err(directive: &str, expected: usize) -> Diagnostic {
    Diagnostic::error(
        DiagnosticCode::E0102,
        format!("invalid number of arguments for '{directive}' in -g (expected {expected})"),
        None,
        None,
    )
}

fn parse_on_off(directive: &str, raw: &str) -> Result<bool, Vec<Diagnostic>> {
    match unquote(raw) {
        "on" => Ok(true),
        "off" => Ok(false),
        other => Err(vec![Diagnostic::error(
            DiagnosticCode::E0103,
            format!("invalid value '{other}' for '{directive}' (expected 'on' or 'off')"),
            None,
            None,
        )]),
    }
}

fn parse_u64(directive: &str, raw: &str) -> Result<u64, Vec<Diagnostic>> {
    let trimmed = unquote(raw)
        .strip_suffix('s')
        .unwrap_or_else(|| unquote(raw));
    trimmed.parse::<u64>().map_err(|_| {
        vec![Diagnostic::error(
            DiagnosticCode::E0103,
            format!("invalid integer duration '{raw}' for '{directive}'"),
            None,
            None,
        )]
    })
}

/// Validates runtime filesystem paths (`pid`, `upgrade_sock`) and root privilege-drop user/group
/// resolution (`NGN-SEC-012`, `NGN-SEC-032`) during `-t`, startup, and reload checks.
pub fn validate_runtime_security_paths(cfg: &NginoraConfig, prefix: &Path) -> Vec<Diagnostic> {
    let mut diags = Vec::new();

    let pid_path = resolve_prefix_path(prefix, &cfg.main.pid);
    check_runtime_target_and_parent(&pid_path, "pid", &mut diags);

    let upgrade_path = resolve_prefix_path(prefix, &cfg.main.upgrade_sock);
    check_runtime_target_and_parent(&upgrade_path, "upgrade_sock", &mut diags);

    // When invoked as root (`ruid == 0 || euid == 0`), verify `user`, `group`, and
    // `admin_api.group` exist in the system user/group database up front (`NGN-SEC-012`).
    if is_currently_root()
        && let Err(err) = resolve_privilege_target(cfg)
    {
        diags.push(Diagnostic::error(
            DiagnosticCode::E0103,
            err.to_string(),
            None,
            Some(
                "ensure configured user/group exist on this system before starting as root"
                    .to_owned(),
            ),
        ));
    }

    diags
}

fn is_shared_temp_dir(path: &Path) -> bool {
    let is_shared_literal = |p: &Path| {
        matches!(
            p.to_str(),
            Some("/tmp" | "/var/tmp" | "/private/tmp" | "/private/var/tmp")
        )
    };
    if is_shared_literal(path) {
        return true;
    }
    fs::canonicalize(path).is_ok_and(|canon| is_shared_literal(&canon))
}

fn check_runtime_target_and_parent(path: &Path, directive: &str, diags: &mut Vec<Diagnostic>) {
    if path.file_name().is_none() {
        diags.push(Diagnostic::error(
            DiagnosticCode::E0103,
            format!(
                "{directive} path '{}' must include a file name",
                path.display()
            ),
            None,
            None,
        ));
        return;
    }

    if let Ok(tmeta) = fs::symlink_metadata(path)
        && tmeta.file_type().is_symlink()
    {
        diags.push(Diagnostic::error(
            DiagnosticCode::E0103,
            format!(
                "refusing symbolic link at {directive} path '{}'",
                path.display()
            ),
            None,
            Some("use a regular path inside a dedicated 0750/0700 runtime directory".to_owned()),
        ));
    }

    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if is_shared_temp_dir(parent) {
        diags.push(Diagnostic::error(
            DiagnosticCode::E0103,
            format!(
                "{directive} parent directory '{}' is a shared temporary directory; refusing to prevent socket/PID squatting",
                parent.display()
            ),
            None,
            Some("place runtime sockets in a dedicated 0700/0750 directory (e.g. /run/nginora/upgrade)".to_owned()),
        ));
        return;
    }
    if let Ok(pmeta) = fs::symlink_metadata(parent) {
        if pmeta.file_type().is_symlink() || !pmeta.is_dir() {
            diags.push(Diagnostic::error(
                DiagnosticCode::E0103,
                format!(
                    "{directive} parent '{}' is a symbolic link or not a directory",
                    parent.display()
                ),
                None,
                Some(
                    "point runtime files to a non-symlink 0750 directory such as /run/nginora"
                        .to_owned(),
                ),
            ));
            return;
        }
        let mode = pmeta.mode() & 0o7777;
        if (mode & 0o002) != 0 {
            diags.push(Diagnostic::error(
                DiagnosticCode::E0103,
                format!(
                    "{directive} parent directory '{}' is world-writable ({mode:04o}); refusing shared directory to prevent socket/PID squatting",
                    parent.display()
                ),
                None,
                Some("place runtime sockets and PID files in a dedicated 0750/0700 directory (e.g. /run/nginora)".to_owned()),
            ));
        }
    }
}

/// Ensures `parent` exists as a real non-symlink directory not inside `/tmp`/`/var/tmp`,
/// rejecting world-writable (`0o002`) modes (and group/world bits `0o077` when `create_mode`
/// requests owner-only `0o700` confinement).
pub fn ensure_secure_runtime_parent_dir(
    parent: &Path,
    create_mode: u32,
) -> Result<(), LifecycleError> {
    if parent.as_os_str().is_empty() {
        return Ok(());
    }
    if is_shared_temp_dir(parent) {
        return Err(LifecycleError::Io {
            path: parent.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "refusing shared temporary directory (/tmp or /var/tmp) as runtime parent",
            ),
        });
    }
    let forbidden_mask = if (create_mode & 0o077) == 0 {
        0o077
    } else {
        0o002
    };
    match fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(LifecycleError::Io {
                    path: parent.to_path_buf(),
                    source: std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "runtime parent path is a symlink or not a directory",
                    ),
                });
            }
            if (meta.mode() & forbidden_mask) != 0 {
                return Err(LifecycleError::Io {
                    path: parent.to_path_buf(),
                    source: std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "refusing overly permissive runtime parent directory ({:04o})",
                            meta.mode() & 0o7777
                        ),
                    ),
                });
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(create_mode)
                .create(parent)
                .map_err(|source| LifecycleError::Io {
                    path: parent.to_path_buf(),
                    source,
                })?;
            let meta = fs::symlink_metadata(parent).map_err(|source| LifecycleError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
            if is_shared_temp_dir(parent)
                || meta.file_type().is_symlink()
                || !meta.is_dir()
                || (meta.mode() & forbidden_mask) != 0
            {
                return Err(LifecycleError::Io {
                    path: parent.to_path_buf(),
                    source: std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "created runtime parent directory failed permission/symlink verification",
                    ),
                });
            }
            Ok(())
        }
        Err(source) => Err(LifecycleError::Io {
            path: parent.to_path_buf(),
            source,
        }),
    }
}

/// Ensures the parent directory for `upgrade_sock` enforces owner-only `0o700` permissions
/// (mitigating Pingora's internal `0o666` `upgrade_sock` bind without `SO_PEERCRED`).
pub fn ensure_secure_upgrade_sock_parent_dir(parent: &Path) -> Result<(), LifecycleError> {
    ensure_secure_runtime_parent_dir(parent, 0o700)
}

fn generate_csprng_hex_16(err_path: &Path) -> Result<String, LifecycleError> {
    let mut rand_bytes = [0_u8; 16];
    getrandom::fill(&mut rand_bytes).map_err(|err| LifecycleError::Io {
        path: err_path.to_path_buf(),
        source: std::io::Error::other(format!("OS CSPRNG failure: {err}")),
    })?;
    let mut hex = String::with_capacity(32);
    for b in rand_bytes {
        let _ = write!(hex, "{b:02x}");
    }
    Ok(hex)
}

/// Translates [`NginoraConfig`] `main` settings into Pingora's [`ServerConf`].
///
/// Crucially, `ServerConf::daemon` drives Pingora's pre-Tokio daemonization inside
/// `Server::run(RunArgs)` so `fork()` NEVER executes after any Tokio runtime or thread pool has
/// been created (`AGENTS.md` §7, `docs/HOT_RELOAD_AND_LIFECYCLE.md` §5).
///
/// Note (`NGN-SEC-012`, `NGN-SEC-014`): `ServerConf.user` and `ServerConf.group` are intentionally
/// left `None` so Nginora executes its complete, verified fail-closed POSIX privilege drop
/// (`setgroups` + `setresgid`/`setgid` + `setresuid`/`setuid` + impossible-regain verification)
/// uniformly across BOTH `daemon on;` and `daemon off;` modes right after Pingora binds privileged
/// ports and before Control Plane / Telemetry / PID files are created.
#[must_use]
pub fn build_pingora_server_conf(cfg: &NginoraConfig, prefix: &Path) -> ServerConf {
    let threads = match cfg.main.worker_processes {
        WorkerProcesses::Auto => std::thread::available_parallelism().map_or(1, usize::from),
        WorkerProcesses::Count(n) => n.max(1),
    };

    let pid_file = resolve_prefix_path(prefix, &cfg.main.pid)
        .to_string_lossy()
        .into_owned();
    let upgrade_sock = resolve_prefix_path(prefix, &cfg.main.upgrade_sock)
        .to_string_lossy()
        .into_owned();

    let error_log = if cfg.main.error_log.target == "stderr"
        || cfg.main.error_log.target == "off"
        || cfg.main.error_log.target.starts_with("syslog:")
    {
        None
    } else {
        Some(
            resolve_prefix_path(prefix, &cfg.main.error_log.target)
                .to_string_lossy()
                .into_owned(),
        )
    };

    ServerConf {
        version: 1,
        daemon: cfg.main.daemon,
        error_log,
        pid_file,
        upgrade_sock,
        user: None,
        group: None,
        threads,
        work_stealing: true,
        grace_period_seconds: Some(cfg.main.grace_period_seconds),
        graceful_shutdown_timeout_seconds: Some(cfg.main.graceful_shutdown_timeout_seconds),
        ..ServerConf::default()
    }
}

/// Builds Pingora [`Opt`] for [`pingora_core::server::Server::new_with_opt_and_conf`].
///
/// Note on cross-platform Tier-2 upgrade mechanics:
/// - On Linux (`target_os = "linux"`), `Opt::upgrade = true` enables Pingora's native `SCM_RIGHTS`
///   FD handoff over `ServerConf::upgrade_sock`.
/// - On non-Linux Unix platforms (e.g., macOS), `pingora-core 0.9.1`'s `transfer_fd::get_fds_from`
///   returns `ECONNREFUSED` and exits; Tier-2 upgrades instead bind replacement listeners in
///   parallel via `SO_REUSEPORT` while `Opt::upgrade` stays `false` for Pingora bootstrap.
#[must_use]
pub fn build_pingora_opt(upgrade_mode: bool, daemon_override: bool) -> Opt {
    let pingora_fd_upgrade = cfg!(target_os = "linux") && upgrade_mode;
    Opt {
        upgrade: pingora_fd_upgrade,
        daemon: daemon_override,
        nocapture: false,
        test: false,
        conf: None,
    }
}

// ============================================================================
// Atomic PID File Management & POSIX Signal Sender (`NGN-SEC-031`, `NGN-SEC-041`)
// ============================================================================

/// Writes `pid` atomically to `path` via CSPRNG `.<name>.tmp.<pid>.<rand>` + `O_EXCL | O_NOFOLLOW`
/// + open-FD `0644` permissions + `sync_all` + `rename` (`NGN-SEC-031`, `NGN-SEC-032`).
pub fn write_pid_file_atomic(path: &Path, pid: u32) -> Result<(), LifecycleError> {
    if pid <= 1 {
        return Err(LifecycleError::InvalidPid {
            path: path.to_path_buf(),
            raw: pid.to_string(),
        });
    }

    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return Err(LifecycleError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "PID file path must include a valid UTF-8 filename",
            ),
        });
    };

    let parent_dir: PathBuf = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => {
            ensure_secure_runtime_parent_dir(p, 0o750)?;
            p.to_path_buf()
        }
        _ => {
            ensure_secure_runtime_parent_dir(Path::new("."), 0o750)?;
            PathBuf::from(".")
        }
    };

    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(LifecycleError::Io {
                    path: path.to_path_buf(),
                    source: std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "refusing to overwrite symbolic link or non-regular file at PID path",
                    ),
                });
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(LifecycleError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    }

    let rand_hex = generate_csprng_hex_16(path)?;
    let tmp_path = parent_dir.join(format!(".{file_name}.tmp.{pid}.{rand_hex}"));

    let write_res = (|| -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(&tmp_path)?;
        file.set_permissions(fs::Permissions::from_mode(0o644))?;
        writeln!(file, "{pid}")?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(source) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(LifecycleError::Io {
            path: tmp_path,
            source,
        });
    }

    fs::rename(&tmp_path, path).map_err(|source| {
        let _ = fs::remove_file(&tmp_path);
        LifecycleError::Io {
            path: path.to_path_buf(),
            source,
        }
    })?;

    if let Ok(dir_fd) = fs::File::open(&parent_dir) {
        let _ = dir_fd.sync_all();
    }

    Ok(())
}

/// Reads and validates a target daemon PID (`> 1`, non-self, `<= 64` bytes, non-symlink regular
/// file opened with `O_NOFOLLOW | O_NONBLOCK`) from `path` (`NGN-SEC-041`).
pub fn read_pid_file(path: &Path) -> Result<i32, LifecycleError> {
    read_pid_file_internal(path, false)
}

/// Reads and validates a PID (`> 1`, `<= 64` bytes, non-symlink regular file) without rejecting
/// the caller's own PID, for comparing PID file transitions during Tier-2 upgrades.
pub fn read_pid_file_allowing_self(path: &Path) -> Result<i32, LifecycleError> {
    read_pid_file_internal(path, true)
}

/// Checks whether `pid_path` has transitioned to a live daemon PID distinct from both
/// `prior_pid` and `self_pid` (`new_pid != old_pid` and `kill(new_pid, 0)`).
#[must_use]
pub fn verify_daemon_pid_transition(
    pid_path: &Path,
    prior_pid: Option<i32>,
    self_pid: Option<i32>,
) -> Option<i32> {
    let pid = read_pid_file_allowing_self(pid_path).ok()?;
    if pid <= 1 || Some(pid) == prior_pid || Some(pid) == self_pid {
        return None;
    }
    if process_is_alive(pid) {
        Some(pid)
    } else {
        None
    }
}

/// Strips the Linux procfs `" (deleted)"` suffix appended to `/proc/<pid>/exe` when the running
/// binary has been atomically replaced via `mv`/`install`/`dpkg`/`rpm`.
///
/// Preserves paths that literally end in `" (deleted)"` if such a filesystem entry currently exists.
#[must_use]
pub fn strip_deleted_exe_suffix(path: &Path) -> PathBuf {
    if path.exists() {
        return path.to_path_buf();
    }
    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        const DELETED_SUFFIX: &[u8] = b" (deleted)";
        let raw = path.as_os_str().as_bytes();
        if let Some(prefix) = raw.strip_suffix(DELETED_SUFFIX)
            && !prefix.is_empty()
        {
            return PathBuf::from(OsStr::from_bytes(prefix));
        }
    }
    #[cfg(not(unix))]
    {
        const DELETED_SUFFIX: &str = " (deleted)";
        if let Some(s) = path.to_str()
            && let Some(prefix) = s.strip_suffix(DELETED_SUFFIX)
            && !prefix.is_empty()
        {
            return PathBuf::from(prefix);
        }
    }
    path.to_path_buf()
}

/// Captures the server binary launch path before daemonization (`chdir`) or atomic binary swaps.
///
/// Prefers an explicit `argv[0]` path (resolved via `std::path::absolute` without dereferencing
/// symlinks, so symlink-flip upgrades like `/opt/nginora/current/bin/nginora` work seamlessly)
/// ONLY when its `(dev, ino)` matches `std::env::current_exe()`. Otherwise falls back to
/// `std::env::current_exe()` with any Linux `" (deleted)"` suffix stripped.
#[must_use]
pub fn resolve_startup_binary_path() -> Option<PathBuf> {
    let current_exe_clean = std::env::current_exe()
        .ok()
        .map(|p| strip_deleted_exe_suffix(&p));

    if let Some(arg0) = std::env::args_os().next() {
        let has_sep = arg0
            .to_string_lossy()
            .contains(['/', std::path::MAIN_SEPARATOR]);
        if has_sep && let Ok(abs_arg0) = std::path::absolute(Path::new(&arg0)) {
            #[cfg(unix)]
            if let (Some(cur), Ok(arg_meta)) = (&current_exe_clean, fs::metadata(&abs_arg0))
                && let Ok(cur_meta) = fs::metadata(cur)
                && (arg_meta.dev(), arg_meta.ino()) == (cur_meta.dev(), cur_meta.ino())
            {
                return Some(abs_arg0);
            }
            #[cfg(not(unix))]
            if abs_arg0.exists() {
                return Some(abs_arg0);
            }
        }
    }

    current_exe_clean
}

/// Returns `true` when `path` exists as a non-symlink Unix domain socket (`upgrade_sock` bound).
#[must_use]
pub fn is_unix_socket_ready(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(meta) => !meta.file_type().is_symlink() && meta.file_type().is_socket(),
        Err(_) => false,
    }
}

fn read_pid_file_internal(path: &Path, allow_self: bool) -> Result<i32, LifecycleError> {
    let lmeta = fs::symlink_metadata(path).map_err(|source| LifecycleError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    if lmeta.file_type().is_symlink() {
        return Err(LifecycleError::InvalidPid {
            path: path.to_path_buf(),
            raw: "symbolic link rejected".to_owned(),
        });
    }
    if !lmeta.is_file() {
        return Err(LifecycleError::InvalidPid {
            path: path.to_path_buf(),
            raw: "non-regular file rejected".to_owned(),
        });
    }
    if lmeta.len() > MAX_PID_FILE_BYTES {
        return Err(LifecycleError::InvalidPid {
            path: path.to_path_buf(),
            raw: format!("exceeds {MAX_PID_FILE_BYTES}-byte PID file cap"),
        });
    }

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
        .map_err(|source| LifecycleError::Io {
            path: path.to_path_buf(),
            source,
        })?;

    let fmeta = file.metadata().map_err(|source| LifecycleError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !fmeta.is_file() || (fmeta.dev(), fmeta.ino()) != (lmeta.dev(), lmeta.ino()) {
        return Err(LifecycleError::InvalidPid {
            path: path.to_path_buf(),
            raw: "PID file identity changed during open".to_owned(),
        });
    }
    if fmeta.len() > MAX_PID_FILE_BYTES {
        return Err(LifecycleError::InvalidPid {
            path: path.to_path_buf(),
            raw: format!("exceeds {MAX_PID_FILE_BYTES}-byte PID file cap"),
        });
    }

    let mut buf = Vec::with_capacity(32);
    file.take(MAX_PID_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|source| LifecycleError::Io {
            path: path.to_path_buf(),
            source,
        })?;

    if (buf.len() as u64) > MAX_PID_FILE_BYTES {
        return Err(LifecycleError::InvalidPid {
            path: path.to_path_buf(),
            raw: format!("exceeds {MAX_PID_FILE_BYTES}-byte PID file cap"),
        });
    }

    let raw_str = std::str::from_utf8(&buf).map_err(|_| LifecycleError::InvalidPid {
        path: path.to_path_buf(),
        raw: "<non-utf8>".to_owned(),
    })?;
    let trimmed = raw_str.trim();
    let pid = trimmed
        .parse::<i32>()
        .map_err(|_| LifecycleError::InvalidPid {
            path: path.to_path_buf(),
            raw: trimmed.to_owned(),
        })?;

    // NGN-SEC-041: Reject 0, negative PIDs (process-group kill hazards), and PID 1 (init/systemd)!
    if pid <= 1 {
        return Err(LifecycleError::InvalidPid {
            path: path.to_path_buf(),
            raw: trimmed.to_owned(),
        });
    }
    if !allow_self && u32::try_from(pid).ok() == Some(std::process::id()) {
        return Err(LifecycleError::InvalidPid {
            path: path.to_path_buf(),
            raw: format!("{pid} (refusing self-PID)"),
        });
    }

    Ok(pid)
}

/// Checks whether a process with `pid` currently exists (`kill(pid, 0)`).
#[must_use]
pub fn process_is_alive(pid: i32) -> bool {
    if pid <= 1 {
        return false;
    }
    match signal::kill(Pid::from_raw(pid), None) {
        Ok(()) => true,
        Err(nix::errno::Errno::EPERM) => true,
        Err(_) => false,
    }
}

/// Maps a CLI [`SignalAction`] to its Nginx-compatible POSIX [`Signal`].
#[must_use]
pub const fn posix_signal_for_action(action: SignalAction) -> (Signal, &'static str) {
    match action {
        SignalAction::Reload => (Signal::SIGHUP, "SIGHUP"),
        SignalAction::Stop => (Signal::SIGTERM, "SIGTERM"),
        SignalAction::Quit => (Signal::SIGQUIT, "SIGQUIT"),
        SignalAction::Reopen => (Signal::SIGUSR1, "SIGUSR1"),
        SignalAction::Upgrade => (Signal::SIGUSR2, "SIGUSR2"),
    }
}

/// Delivers the POSIX signal corresponding to `action` to `pid` after validating safe PID bounds
/// and target process identity (`NGN-SEC-041`).
pub fn send_posix_signal(pid: i32, action: SignalAction) -> Result<(), LifecycleError> {
    if pid <= 1 || u32::try_from(pid).ok() == Some(std::process::id()) {
        return Err(LifecycleError::InvalidPid {
            path: PathBuf::from("<signal-target>"),
            raw: pid.to_string(),
        });
    }

    #[cfg(target_os = "linux")]
    verify_linux_proc_comm(pid)?;

    let (sig, sig_name) = posix_signal_for_action(action);
    signal::kill(Pid::from_raw(pid), sig).map_err(|source| LifecycleError::SignalFailed {
        pid,
        signal: sig_name,
        source,
    })
}

#[cfg(target_os = "linux")]
fn verify_linux_proc_comm(pid: i32) -> Result<(), LifecycleError> {
    let comm_path = PathBuf::from(format!("/proc/{pid}/comm"));
    if let Ok(raw_comm) = fs::read_to_string(&comm_path) {
        let comm = raw_comm.trim();
        let expected_stem = std::env::current_exe()
            .ok()
            .map(|p| strip_deleted_exe_suffix(&p))
            .and_then(|p| p.file_name().and_then(|s| s.to_str()).map(str::to_owned));
        let matches_nginora = comm.starts_with("nginora")
            || expected_stem
                .as_deref()
                .is_some_and(|exe| comm == exe.get(..exe.len().min(15)).unwrap_or(exe));
        if !comm.is_empty() && !matches_nginora {
            return Err(LifecycleError::InvalidPid {
                path: comm_path,
                raw: format!("PID {pid} belongs to unrelated process '{comm}'"),
            });
        }
    }
    Ok(())
}

/// RAII PID file guard ensuring the PID file is removed on clean shutdown ONLY if it still belongs
/// to this process and has not been handed off to a Tier-2 upgrade successor.
#[derive(Debug)]
pub struct PidFileGuard {
    path: PathBuf,
    pid: u32,
    handed_off: Arc<AtomicBool>,
}

impl PidFileGuard {
    /// Atomically writes `pid` to `path` and returns a [`PidFileGuard`].
    pub fn create(path: PathBuf, pid: u32) -> Result<Self, LifecycleError> {
        write_pid_file_atomic(&path, pid)?;
        Ok(Self {
            path,
            pid,
            handed_off: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Returns a shareable handle allowing `SignalOrchestrator` to mark PID ownership handed off
    /// during Tier-2 upgrades.
    #[must_use]
    pub fn handoff_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.handed_off)
    }

    /// Marks the PID file as transferred to a newly spawned Tier-2 upgrade process.
    pub fn mark_handed_off(&self) {
        self.handed_off.store(true, Ordering::Release);
    }

    /// Returns the managed PID file path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for PidFileGuard {
    fn drop(&mut self) {
        if self.handed_off.load(Ordering::Acquire) {
            return;
        }
        // Only unlink if the PID file is a non-symlink regular file still pointing to our own PID!
        if let Ok(recorded_pid) = read_pid_file_internal(&self.path, true)
            && u32::try_from(recorded_pid).ok() == Some(self.pid)
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

// ============================================================================
// Atomic `0600` RuntimeOverlay Tier-2 Upgrade Handoff (`NGN-SEC-031`)
// ============================================================================

/// Atomic `0600` persistence and Tier-2 upgrade handoff helper for [`RuntimeOverlay`].
pub struct OverlayHandoff;

impl OverlayHandoff {
    /// Resolves the canonical handoff path for `RuntimeOverlay` across Tier-2 upgrades.
    ///
    /// Uses `admin_api.overlay_state_file` if configured; otherwise places `upgrade-overlay.json`
    /// next to `main.upgrade_sock`.
    #[must_use]
    pub fn resolve_handoff_path(cfg: &NginoraConfig, prefix: &Path) -> PathBuf {
        if let Some(admin) = &cfg.admin_api
            && let Some(state_file) = &admin.overlay_state_file
        {
            return resolve_prefix_path(prefix, state_file);
        }
        let sock_path = resolve_prefix_path(prefix, &cfg.main.upgrade_sock);
        sock_path.with_file_name("upgrade-overlay.json")
    }

    /// Atomically writes `overlay` to `path` with strict `0600` permissions, CSPRNG temp suffix,
    /// `O_EXCL | O_NOFOLLOW`, non-world-writable parent directory verification, and `fsync`
    /// (`NGN-SEC-031`, `NGN-SEC-032`).
    pub fn write_atomic_0600(path: &Path, overlay: &RuntimeOverlay) -> Result<(), LifecycleError> {
        let parent_dir = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        ensure_secure_runtime_parent_dir(parent_dir, 0o750)?;

        overlay
            .save_atomic(path)
            .map_err(|source| LifecycleError::Io {
                path: path.to_path_buf(),
                source,
            })
    }

    /// Loads [`RuntimeOverlay`] from `path` if the file exists, strictly rejecting symbolic links,
    /// non-regular files, untrusted owners, group/world permissions (`mode & 0o077 != 0`), or
    /// oversized files (`NGN-SEC-031`), optionally unlinking transient upgrade handoff files once
    /// consumed.
    pub fn load_optional(
        path: &Path,
        unlink_after_read: bool,
    ) -> Result<Option<RuntimeOverlay>, LifecycleError> {
        let lmeta = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(source) => {
                return Err(LifecycleError::Io {
                    path: path.to_path_buf(),
                    source,
                });
            }
        };

        validate_overlay_file_metadata(path, &lmeta)?;

        let file = OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
            .open(path)
            .map_err(|source| LifecycleError::Io {
                path: path.to_path_buf(),
                source,
            })?;

        let fmeta = file.metadata().map_err(|source| LifecycleError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        validate_overlay_file_metadata(path, &fmeta)?;
        if (fmeta.dev(), fmeta.ino()) != (lmeta.dev(), lmeta.ino()) {
            return Err(LifecycleError::Io {
                path: path.to_path_buf(),
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "runtime overlay file inode changed during open",
                ),
            });
        }

        let cap = usize::try_from(fmeta.len()).unwrap_or(0).min(1024 * 1024);
        let mut bytes = Vec::with_capacity(cap);
        file.take(MAX_OVERLAY_FILE_BYTES.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|source| LifecycleError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        if (bytes.len() as u64) > MAX_OVERLAY_FILE_BYTES {
            return Err(LifecycleError::Io {
                path: path.to_path_buf(),
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "runtime overlay file exceeds 10 MiB safety limit",
                ),
            });
        }

        let overlay: RuntimeOverlay =
            serde_json::from_slice(&bytes).map_err(|source| LifecycleError::OverlayJson {
                path: path.to_path_buf(),
                source,
            })?;

        for (up_name, servers) in &overlay.dynamic_servers {
            for srv in servers {
                if let Err(msg) = validate_upstream_peer_addr(&srv.addr) {
                    return Err(LifecycleError::Io {
                        path: path.to_path_buf(),
                        source: std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!("invalid dynamic server in upstream '{up_name}': {msg}"),
                        ),
                    });
                }
                if srv.weight == 0 {
                    return Err(LifecycleError::Io {
                        path: path.to_path_buf(),
                        source: std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!(
                                "dynamic server '{}' in upstream '{up_name}' has weight 0",
                                srv.addr
                            ),
                        ),
                    });
                }
            }
        }

        if unlink_after_read
            && let Ok(check_meta) = fs::symlink_metadata(path)
            && !check_meta.file_type().is_symlink()
            && (check_meta.dev(), check_meta.ino()) == (fmeta.dev(), fmeta.ino())
        {
            let _ = fs::remove_file(path);
        }

        Ok(Some(overlay))
    }
}

fn validate_overlay_file_metadata(path: &Path, meta: &fs::Metadata) -> Result<(), LifecycleError> {
    if meta.file_type().is_symlink() {
        return Err(LifecycleError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "refusing to load runtime overlay from symbolic link",
            ),
        });
    }
    if !meta.is_file() {
        return Err(LifecycleError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "runtime overlay path is not a regular file",
            ),
        });
    }
    let mode = meta.mode() & 0o777;
    if (mode & 0o077) != 0 {
        return Err(LifecycleError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("runtime overlay file has insecure permissions {mode:04o} (expected 0600)"),
            ),
        });
    }
    let owner_uid = meta.uid();
    let cur_euid = geteuid().as_raw();
    let cur_uid = getuid().as_raw();
    if owner_uid != cur_euid && owner_uid != cur_uid && owner_uid != 0 {
        return Err(LifecycleError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("runtime overlay file is owned by untrusted UID {owner_uid}"),
            ),
        });
    }
    if meta.len() > MAX_OVERLAY_FILE_BYTES {
        return Err(LifecycleError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "runtime overlay file exceeds 10 MiB safety limit",
            ),
        });
    }
    Ok(())
}

// ============================================================================
// Pure-Rust `systemd` `sd_notify` Integration (`NOTIFY_SOCKET`)
// ============================================================================

/// Pure-Rust `systemd` `sd_notify` notifier communicating over `NOTIFY_SOCKET` (`Type=notify` +
/// `NotifyAccess=all`).
#[derive(Debug, Clone, Default)]
pub struct SdNotify {
    socket_target: Option<String>,
}

impl SdNotify {
    /// Reads `NOTIFY_SOCKET` from the process environment.
    #[must_use]
    pub fn from_env() -> Self {
        Self {
            socket_target: std::env::var("NOTIFY_SOCKET")
                .ok()
                .filter(|s| !s.is_empty()),
        }
    }

    /// Creates an [`SdNotify`] targeting an explicit Unix datagram socket path (for testing).
    #[must_use]
    pub fn with_socket(path: impl Into<String>) -> Self {
        Self {
            socket_target: Some(path.into()),
        }
    }

    /// Sends raw `state` payload (e.g. `"READY=1\n"`) over `NOTIFY_SOCKET` if configured.
    ///
    /// Returns `Ok(true)` if delivered, `Ok(false)` if `NOTIFY_SOCKET` is unset.
    pub fn send_state(&self, state: &str) -> Result<bool, std::io::Error> {
        let Some(target) = &self.socket_target else {
            return Ok(false);
        };
        let sock = UnixDatagram::unbound()?;

        #[cfg(target_os = "linux")]
        if let Some(abstract_name) = target.strip_prefix('@') {
            use std::os::linux::net::SocketAddrExt;
            let addr = std::os::unix::net::SocketAddr::from_abstract_name(abstract_name)?;
            sock.send_to_addr(state.as_bytes(), &addr)?;
            return Ok(true);
        }

        sock.send_to(state.as_bytes(), target)?;
        Ok(true)
    }

    /// Formats the `RELOADING=1` payload with `MONOTONIC_USEC`.
    #[must_use]
    pub fn format_reloading_payload() -> String {
        let usec = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_micros());
        format!("RELOADING=1\nMONOTONIC_USEC={usec}\n")
    }

    /// Formats the `MAINPID=<pid>\nREADY=1` payload for Tier-2 upgrade readiness handoff.
    #[must_use]
    pub fn format_mainpid_ready_payload(pid: u32) -> String {
        format!("MAINPID={pid}\nREADY=1\n")
    }

    /// Emits `READY=1`.
    pub fn notify_ready(&self) -> Result<bool, std::io::Error> {
        self.send_state("READY=1\n")
    }

    /// Emits `RELOADING=1` with `MONOTONIC_USEC` timestamp.
    pub fn notify_reloading(&self) -> Result<bool, std::io::Error> {
        let payload = Self::format_reloading_payload();
        self.send_state(&payload)
    }

    /// Emits `STOPPING=1`.
    pub fn notify_stopping(&self) -> Result<bool, std::io::Error> {
        self.send_state("STOPPING=1\n")
    }

    /// Emits `MAINPID=<pid>\nREADY=1` during Tier-2 binary upgrade handoff.
    pub fn notify_mainpid_ready(&self, pid: u32) -> Result<bool, std::io::Error> {
        let payload = Self::format_mainpid_ready_payload(pid);
        self.send_state(&payload)
    }
}

// ============================================================================
// Complete Fail-Closed POSIX Privilege Drop (`NGN-SEC-012`, `NGN-SEC-014`)
// ============================================================================

/// Returns `true` when either the effective UID or real UID of the current process is `0` (`root`).
#[must_use]
pub fn is_currently_root() -> bool {
    geteuid().is_root() || getuid().is_root()
}

/// Resolved target UID/GID credentials for POSIX privilege dropping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPrivilegeTarget {
    /// Configured target username.
    pub user_name: String,
    /// Target unprivileged user ID.
    pub uid: Uid,
    /// Target primary group ID.
    pub gid: Gid,
    /// Optional supplementary Admin API UDS group ID (`admin_api { group ...; }`).
    pub admin_gid: Option<Gid>,
}

/// Resolves `cfg.main.user`, `cfg.main.group`, and `cfg.admin_api.group` against the OS user/group
/// database without mutating process credentials.
pub fn resolve_privilege_target(
    cfg: &NginoraConfig,
) -> Result<Option<ResolvedPrivilegeTarget>, LifecycleError> {
    let Some(user_name) = &cfg.main.user else {
        return Ok(None);
    };

    let target_user = User::from_name(user_name)
        .map_err(|err| {
            LifecycleError::PrivilegeDrop(format!("failed to query user '{user_name}': {err}"))
        })?
        .ok_or_else(|| {
            LifecycleError::PrivilegeDrop(format!("configured user '{user_name}' does not exist"))
        })?;

    let target_gid: Gid = if let Some(group_name) = &cfg.main.group {
        let group = Group::from_name(group_name)
            .map_err(|err| {
                LifecycleError::PrivilegeDrop(format!(
                    "failed to query group '{group_name}': {err}"
                ))
            })?
            .ok_or_else(|| {
                LifecycleError::PrivilegeDrop(format!(
                    "configured group '{group_name}' does not exist"
                ))
            })?;
        group.gid
    } else {
        target_user.gid
    };

    let admin_gid = if let Some(admin_cfg) = &cfg.admin_api
        && let Some(admin_group_name) = &admin_cfg.group
    {
        let grp = Group::from_name(admin_group_name)
            .map_err(|err| {
                LifecycleError::PrivilegeDrop(format!(
                    "failed to query admin_api group '{admin_group_name}': {err}"
                ))
            })?
            .ok_or_else(|| {
                LifecycleError::PrivilegeDrop(format!(
                    "configured admin_api group '{admin_group_name}' does not exist"
                ))
            })?;
        Some(grp.gid)
    } else {
        None
    };

    Ok(Some(ResolvedPrivilegeTarget {
        user_name: user_name.clone(),
        uid: target_user.uid,
        gid: target_gid,
        admin_gid,
    }))
}

/// Pre-creates (`0750` / `0700`) and `chown`s runtime state/socket/log directories to the target
/// unprivileged UID/GID while still `root`, right before `verify_or_drop_privileges` executes
/// (`NGN-SEC-012`).
pub fn prepare_runtime_dirs_before_drop(
    cfg: &NginoraConfig,
    prefix: &Path,
) -> Result<(), LifecycleError> {
    if !is_currently_root() {
        return Ok(());
    }
    let Some(target) = resolve_privilege_target(cfg)? else {
        return Ok(());
    };

    // Enforce owner-only `0o700` confinement on `upgrade_sock`'s parent directory FIRST so a
    // shared PID parent directory cannot relax it to `0o750` (`NGN-AUDIT-033`).
    let upgrade_path = resolve_prefix_path(prefix, &cfg.main.upgrade_sock);
    let upgrade_parent = upgrade_path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(p) = upgrade_parent {
        ensure_and_chown_dir(p, 0o700, target.uid, target.gid)?;
    }

    let pid_path = resolve_prefix_path(prefix, &cfg.main.pid);
    if let Some(p) = pid_path.parent()
        && !p.as_os_str().is_empty()
        && Some(p) != upgrade_parent
    {
        ensure_and_chown_dir(p, 0o750, target.uid, target.gid)?;
    }

    if let Some(admin) = &cfg.admin_api {
        let admin_dir_gid = target.admin_gid.unwrap_or(target.gid);
        if let Some(uds_rel) = admin.listen.strip_prefix("unix:") {
            let uds_path = resolve_prefix_path(prefix, uds_rel.trim());
            if let Some(p) = uds_path.parent()
                && !p.as_os_str().is_empty()
            {
                ensure_and_chown_dir(p, 0o750, target.uid, admin_dir_gid)?;
            }
        }
        if let Some(ov) = &admin.overlay_state_file {
            let ov_path = resolve_prefix_path(prefix, ov);
            if let Some(p) = ov_path.parent()
                && !p.as_os_str().is_empty()
            {
                ensure_and_chown_dir(p, 0o750, target.uid, target.gid)?;
            }
        }
        if let Some(audit) = &admin.audit_log {
            let audit_path = resolve_prefix_path(prefix, audit);
            if let Some(p) = audit_path.parent()
                && !p.as_os_str().is_empty()
            {
                ensure_and_chown_dir(p, 0o750, target.uid, target.gid)?;
            }
        }
    }

    if let Some(acme) = &cfg.acme {
        let acme_dir = resolve_prefix_path(prefix, &acme.storage);
        ensure_and_chown_dir(&acme_dir, 0o700, target.uid, target.gid)?;
    }

    Ok(())
}

fn ensure_and_chown_dir(dir: &Path, mode: u32, uid: Uid, gid: Gid) -> Result<(), LifecycleError> {
    ensure_secure_runtime_parent_dir(dir, mode)?;
    chown(dir, Some(uid), Some(gid)).map_err(|err| LifecycleError::Io {
        path: dir.to_path_buf(),
        source: std::io::Error::other(format!("chown({}, {}) failed: {err}", uid, gid)),
    })?;
    Ok(())
}

/// Outcome of evaluating `user <name> [group];` privilege state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrivilegeOutcome {
    /// No `user` directive configured in `main`.
    Unconfigured,
    /// Already running as the configured non-root UID (`systemd` `User=nginora` safe no-op).
    AlreadyTargetUid(u32),
    /// Successfully dropped root privileges to `(uid, gid)` with impossible-regain verification.
    DroppedTo {
        /// New real & effective UID.
        uid: u32,
        /// New real & effective GID.
        gid: u32,
    },
    /// Running as an unprivileged non-root developer account; skipped `setuid` safely.
    SkippedUnprivileged {
        /// Current effective UID.
        current_uid: u32,
        /// Requested username in config.
        requested_user: String,
    },
}

/// Observed process credential state verified immediately after dropping root privileges
/// (`NGN-SEC-014`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PostDropPrivilegeSnapshot {
    /// Expected target UID.
    pub expected_uid: u32,
    /// Expected target GID.
    pub expected_gid: u32,
    /// Actual real UID (`getuid()`).
    pub actual_ruid: u32,
    /// Actual effective UID (`geteuid()`).
    pub actual_euid: u32,
    /// Actual real GID (`getgid()`).
    pub actual_rgid: u32,
    /// Actual effective GID (`getegid()`).
    pub actual_egid: u32,
    /// Whether `setgid(0)` or `setegid(0)` unexpectedly succeeded after drop.
    pub regained_gid0: bool,
    /// Whether `setuid(0)` or `seteuid(0)` unexpectedly succeeded after drop.
    pub regained_uid0: bool,
}

/// Verifies pure UID/GID post-drop state invariants (`NGN-SEC-014`).
pub fn check_privilege_id_invariants(
    snap: PostDropPrivilegeSnapshot,
) -> Result<(), LifecycleError> {
    if snap.actual_ruid != snap.expected_uid || snap.actual_euid != snap.expected_uid {
        return Err(LifecycleError::PrivilegeDrop(format!(
            "UID verification failed after privilege drop: expected {}, got ruid={} euid={}",
            snap.expected_uid, snap.actual_ruid, snap.actual_euid
        )));
    }
    if snap.actual_rgid != snap.expected_gid || snap.actual_egid != snap.expected_gid {
        return Err(LifecycleError::PrivilegeDrop(format!(
            "GID verification failed after privilege drop: expected {}, got rgid={} egid={}",
            snap.expected_gid, snap.actual_rgid, snap.actual_egid
        )));
    }
    if snap.expected_gid != 0 && snap.regained_gid0 {
        return Err(LifecycleError::PrivilegeDrop(
            "CRITICAL: process was able to regain GID 0 after privilege drop".to_owned(),
        ));
    }
    if snap.expected_uid != 0 && snap.regained_uid0 {
        return Err(LifecycleError::PrivilegeDrop(
            "CRITICAL: process was able to regain UID 0 after privilege drop".to_owned(),
        ));
    }
    Ok(())
}

/// Verifies live kernel UID/GID state and confirms regaining UID/GID `0` fails with `EPERM`
/// (`NGN-SEC-014`).
pub fn verify_post_drop_privilege_state(
    expected_uid: Uid,
    expected_gid: Gid,
) -> Result<(), LifecycleError> {
    let regained_gid0 = if expected_gid.as_raw() != 0 {
        setgid(Gid::from_raw(0)).is_ok() || setegid(Gid::from_raw(0)).is_ok()
    } else {
        false
    };
    let regained_uid0 = if !expected_uid.is_root() {
        setuid(Uid::from_raw(0)).is_ok() || seteuid(Uid::from_raw(0)).is_ok()
    } else {
        false
    };

    check_privilege_id_invariants(PostDropPrivilegeSnapshot {
        expected_uid: expected_uid.as_raw(),
        expected_gid: expected_gid.as_raw(),
        actual_ruid: getuid().as_raw(),
        actual_euid: geteuid().as_raw(),
        actual_rgid: getgid().as_raw(),
        actual_egid: getegid().as_raw(),
        regained_gid0,
        regained_uid0,
    })
}

/// Enforces fail-closed root-execution policy (`NGN-AUDIT-032`): when running with root
/// credentials (`ruid == 0 || euid == 0`), refuses to continue without a configured non-root
/// `user` directive (or if `user` resolves to `uid == 0`) unless `NGINORA_ALLOW_ROOT=1`.
pub fn validate_privileged_user_policy(
    is_privileged: bool,
    has_user: bool,
    target_uid: Option<u32>,
    allow_root: bool,
) -> Result<(), LifecycleError> {
    if !is_privileged || allow_root {
        return Ok(());
    }
    if !has_user {
        return Err(LifecycleError::PrivilegeDrop(
            "refusing to run as root without a non-root `user` directive (set NGINORA_ALLOW_ROOT=1 to override)"
                .to_owned(),
        ));
    }
    if target_uid == Some(0) {
        return Err(LifecycleError::PrivilegeDrop(
            "refusing to retain root privileges (`uid == 0`) without NGINORA_ALLOW_ROOT=1"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Evaluates `cfg.main.user` / `cfg.main.group` safely using `nix::unistd` (zero `unsafe`).
///
/// - When started with root privileges (`geteuid().is_root() || getuid().is_root()`), requires a
///   non-root `user` unless `NGINORA_ALLOW_ROOT=1`, clears supplementary root groups (`setgroups`
///   on supported Unix targets), unconditionally drops real, effective, and saved GID then UID
///   (`setresgid`/`setresuid` or `setgid`/`setuid`), and verifies that regaining UID/GID `0` is
///   impossible (`NGN-SEC-012`, `NGN-SEC-014`, `NGN-AUDIT-032`).
/// - When already running unprivileged (`ruid != 0 && euid != 0`) as the target UID (`systemd`
///   `User=nginora`), returns [`PrivilegeOutcome::AlreadyTargetUid`] without failing with `EPERM`.
/// - When running unprivileged under a different developer UID, returns
///   [`PrivilegeOutcome::SkippedUnprivileged`].
pub fn verify_or_drop_privileges(cfg: &NginoraConfig) -> Result<PrivilegeOutcome, LifecycleError> {
    let current_euid = geteuid();
    let current_ruid = getuid();
    let is_privileged = current_euid.is_root() || current_ruid.is_root();
    let allow_root = std::env::var("NGINORA_ALLOW_ROOT").as_deref() == Ok("1");

    let Some(user_name) = &cfg.main.user else {
        validate_privileged_user_policy(is_privileged, false, None, allow_root)?;
        return Ok(PrivilegeOutcome::Unconfigured);
    };

    if !is_privileged {
        let resolved_user = User::from_name(user_name).map_err(|err| {
            LifecycleError::PrivilegeDrop(format!("failed to query user '{user_name}': {err}"))
        })?;
        if let Some(target) = resolved_user
            && target.uid == current_euid
            && target.uid == current_ruid
        {
            return Ok(PrivilegeOutcome::AlreadyTargetUid(current_euid.as_raw()));
        }
        return Ok(PrivilegeOutcome::SkippedUnprivileged {
            current_uid: current_euid.as_raw(),
            requested_user: user_name.clone(),
        });
    }

    let target = resolve_privilege_target(cfg)?
        .ok_or_else(|| LifecycleError::PrivilegeDrop("missing privilege drop target".to_owned()))?;
    validate_privileged_user_policy(true, true, Some(target.uid.as_raw()), allow_root)?;
    if target.gid.as_raw() == 0 && !allow_root {
        return Err(LifecycleError::PrivilegeDrop(
            "refusing to retain root primary group (`gid == 0`) without NGINORA_ALLOW_ROOT=1"
                .to_owned(),
        ));
    }

    // 1. Clear supplementary root groups (`0`/`wheel`/`adm`) while still root (`NGN-SEC-014`).
    // Note: `nix` compiles `setgroups` on Linux, BSDs, and Solaris, excluding `apple_targets`/Redox/Haiku.
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
        target_os = "redox",
        target_os = "haiku"
    )))]
    {
        let supp_groups: Vec<Gid> = match target.admin_gid {
            Some(agid) if agid != target.gid && agid.as_raw() != 0 => vec![target.gid, agid],
            _ => vec![target.gid],
        };
        nix::unistd::setgroups(&supp_groups).map_err(|err| {
            LifecycleError::PrivilegeDrop(format!(
                "setgroups failed for user '{}': {err}",
                target.user_name
            ))
        })?;
    }

    // 2. Unconditionally drop real, effective, and saved GID (never skip when egid == target_gid!).
    #[cfg(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    {
        nix::unistd::setresgid(target.gid, target.gid, target.gid).map_err(|err| {
            LifecycleError::PrivilegeDrop(format!(
                "setresgid({}) failed for user '{}': {err}",
                target.gid.as_raw(),
                target.user_name
            ))
        })?;
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    )))]
    {
        setgid(target.gid).map_err(|err| {
            LifecycleError::PrivilegeDrop(format!(
                "setgid({}) failed for user '{}': {err}",
                target.gid.as_raw(),
                target.user_name
            ))
        })?;
    }

    // 3. Unconditionally drop real, effective, and saved UID.
    #[cfg(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    {
        nix::unistd::setresuid(target.uid, target.uid, target.uid).map_err(|err| {
            LifecycleError::PrivilegeDrop(format!(
                "setresuid({}) failed for user '{}': {err}",
                target.uid.as_raw(),
                target.user_name
            ))
        })?;
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    )))]
    {
        setuid(target.uid).map_err(|err| {
            LifecycleError::PrivilegeDrop(format!(
                "setuid({}) failed for user '{}': {err}",
                target.uid.as_raw(),
                target.user_name
            ))
        })?;
    }

    // 4. Verify real/effective UID+GID and confirm regaining UID/GID 0 fails with EPERM.
    verify_post_drop_privilege_state(target.uid, target.gid)?;

    Ok(PrivilegeOutcome::DroppedTo {
        uid: target.uid.as_raw(),
        gid: target.gid.as_raw(),
    })
}

// ============================================================================
// Compact IR Rollback Ring Buffer (1x Steady-State RAM Invariant)
// ============================================================================

/// Metadata describing a committed configuration epoch inside [`RollbackRingBuffer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochMeta {
    /// Monotonic configuration epoch identifier (`>= 1`).
    pub epoch: u64,
    /// Unix timestamp (seconds) when this epoch was committed.
    pub committed_at_unix: u64,
    /// Reload mechanism that published this epoch.
    pub tier: ReloadTier,
}

/// Compact IR history entry stored in [`RollbackRingBuffer`].
///
/// Retains ONLY validated IR (`Arc<NginoraConfig>`) and `RuntimeOverlay`—never pinning old
/// compiled `RuntimeSnapshot` DFAs, TLS contexts, or upstream socket pools (`docs/ARCHITECTURE.md` §5).
#[derive(Debug, Clone, PartialEq)]
pub struct EpochHistoryEntry {
    /// Epoch metadata.
    pub meta: EpochMeta,
    /// Base `.conf` Intermediate Representation for this epoch.
    pub base_config: Arc<NginoraConfig>,
    /// Active runtime overlay merged at the time of commit.
    pub overlay: RuntimeOverlay,
}

/// Bounded ring buffer of validated `(EpochMeta, Arc<NginoraConfig>, RuntimeOverlay)` snapshots
/// supporting deterministic `< 50 ms` rollback (`POST /v1/config/rollback`).
#[derive(Debug, Clone)]
pub struct RollbackRingBuffer {
    capacity: usize,
    entries: VecDeque<EpochHistoryEntry>,
}

impl Default for RollbackRingBuffer {
    fn default() -> Self {
        Self::new(10)
    }
}

impl RollbackRingBuffer {
    /// Creates a new [`RollbackRingBuffer`] with `capacity` (clamped to `>= 1`).
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            entries: VecDeque::with_capacity(cap),
        }
    }

    /// Returns the maximum number of retained epochs.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Returns the number of currently stored epochs.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no epochs have been recorded yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Records a newly committed epoch, evicting the oldest entry if at capacity.
    pub fn push(
        &mut self,
        epoch: u64,
        tier: ReloadTier,
        base_config: Arc<NginoraConfig>,
        overlay: RuntimeOverlay,
    ) {
        if self.entries.len() >= self.capacity {
            self.entries.pop_front();
        }
        let committed_at_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        self.entries.push_back(EpochHistoryEntry {
            meta: EpochMeta {
                epoch,
                committed_at_unix,
                tier,
            },
            base_config,
            overlay,
        });
    }

    /// Returns the most recently committed epoch entry.
    #[must_use]
    pub fn current(&self) -> Option<&EpochHistoryEntry> {
        self.entries.back()
    }

    /// Returns the epoch immediately preceding the active epoch (`N - 1`), if available.
    #[must_use]
    pub fn previous(&self) -> Option<&EpochHistoryEntry> {
        let len = self.entries.len();
        if len < 2 {
            return None;
        }
        self.entries.get(len.saturating_sub(2))
    }

    /// Looks up a specific historical epoch by number.
    #[must_use]
    pub fn find_epoch(&self, target_epoch: u64) -> Option<&EpochHistoryEntry> {
        self.entries.iter().find(|e| e.meta.epoch == target_epoch)
    }

    /// Resolves a rollback target (`None` selects the immediately preceding epoch; `Some(id)`
    /// selects that specific epoch and rejects rolling back to the already-active epoch if none
    /// older matches).
    pub fn resolve_rollback_target(
        &self,
        target_epoch: Option<u64>,
    ) -> Result<EpochHistoryEntry, LifecycleError> {
        match target_epoch {
            Some(epoch) => self.find_epoch(epoch).cloned().ok_or_else(|| {
                LifecycleError::RollbackUnavailable(format!(
                    "target epoch {epoch} is not present in rollback ring buffer"
                ))
            }),
            None => self.previous().cloned().ok_or_else(|| {
                LifecycleError::RollbackUnavailable(
                    "at least 2 committed epochs are required to roll back".to_owned(),
                )
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener as StdUnixListener;
    use std::process::{Command, Stdio};
    use tempfile::TempDir;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn verify_daemon_pid_transition_enforces_distinct_live_pid() -> TestResult {
        let dir = TempDir::new()?;
        let pid_path = dir.path().join("nginora.pid");

        // Missing PID file -> None
        assert_eq!(verify_daemon_pid_transition(&pid_path, None, None), None);

        let self_pid = i32::try_from(std::process::id())?;
        write_pid_file_atomic(&pid_path, std::process::id())?;
        assert_eq!(
            verify_daemon_pid_transition(&pid_path, None, Some(self_pid)),
            None,
            "self PID must not count as transitioned daemon PID"
        );

        // Spawn a short-lived background child so we have a real live distinct PID
        let mut child = Command::new("/bin/sleep")
            .arg("5")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let child_pid = i32::try_from(child.id())?;
        write_pid_file_atomic(&pid_path, child.id())?;

        // Matches prior_pid -> None
        assert_eq!(
            verify_daemon_pid_transition(&pid_path, Some(child_pid), Some(self_pid)),
            None
        );

        // Distinct from prior_pid & self_pid and alive -> Some(child_pid)
        assert_eq!(
            verify_daemon_pid_transition(&pid_path, Some(999_999), Some(self_pid)),
            Some(child_pid)
        );

        // Kill child and reap -> no longer alive -> None
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(
            verify_daemon_pid_transition(&pid_path, Some(999_999), Some(self_pid)),
            None
        );

        Ok(())
    }

    #[test]
    fn is_unix_socket_ready_distinguishes_socket_from_regular_file_and_symlink() -> TestResult {
        let dir = tempfile::Builder::new()
            .prefix("ngn-sock-")
            .tempdir_in("/tmp")?;
        let regular_path = dir.path().join("not_a_sock");
        fs::write(&regular_path, b"hello")?;
        assert!(!is_unix_socket_ready(&regular_path));

        let sock_path = dir.path().join("upgrade.sock");
        assert!(!is_unix_socket_ready(&sock_path));

        match StdUnixListener::bind(&sock_path) {
            Ok(_listener) => {
                assert!(is_unix_socket_ready(&sock_path));
                let link_path = dir.path().join("link.sock");
                std::os::unix::fs::symlink(&sock_path, &link_path)?;
                assert!(!is_unix_socket_ready(&link_path));
            }
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                // Sandbox denies AF_UNIX bind; regular/missing checks above succeeded.
            }
            Err(err) => return Err(err.into()),
        }

        Ok(())
    }

    #[test]
    fn strip_deleted_exe_suffix_handles_linux_procfs_and_real_files() -> TestResult {
        let deleted = Path::new("/opt/nginora-news-stage-014/bin/nginora (deleted)");
        assert_eq!(
            strip_deleted_exe_suffix(deleted),
            PathBuf::from("/opt/nginora-news-stage-014/bin/nginora")
        );

        let untouched = Path::new("/usr/bin/nginora");
        assert_eq!(
            strip_deleted_exe_suffix(untouched),
            PathBuf::from("/usr/bin/nginora")
        );

        // If a real file on disk literally ends with " (deleted)", preserve it unchanged.
        let dir = TempDir::new()?;
        let literal_path = dir.path().join("nginora (deleted)");
        fs::write(&literal_path, b"bin")?;
        assert_eq!(strip_deleted_exe_suffix(&literal_path), literal_path);

        Ok(())
    }
}
