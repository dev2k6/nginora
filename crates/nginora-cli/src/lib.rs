#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! Nginora CLI library surface exposing `clap` argument parsing, Nginx-compatible flag dispatch,
//! `SignalOrchestrator`, `NginoraSignalWatch` (`impl pingora_core::server::ShutdownSignalWatch`),
//! pre-Tokio daemonization (`ServerConf::daemon`), PID file ownership, `sd_notify`, and Dual-Tier
//! Zero-Downtime Reload/Upgrade entrypoints.

pub mod admin_client;
pub mod args;
pub mod commands;
pub mod diagnostics;
pub mod lifecycle;
pub mod runtime;
pub mod signal;

use std::ffi::OsString;

pub use nginora_config::{CONFIG_SCHEMA_VERSION, NginoraConfig};

pub use admin_client::{
    AdminClient, AdminClientError, AdminEndpoint, AdminHttpResponse, is_loopback_tcp_authority,
};
pub use args::{
    AcmeAction, AcmeArgs, ApiAction, ApiArgs, AuditArgs, Cli, Command, DiffArgs, DumpArgs,
    DumpFormat, ExplainRouteArgs, FmtArgs, OutputFormat, ReloadArgs, SignalAction, UpgradeArgs,
    active_tls_backend, enabled_features, format_version_short, format_version_verbose,
};
pub use commands::{CliError, dispatch_cli};
pub use lifecycle::{
    EpochHistoryEntry, EpochMeta, LifecycleError, MAX_PID_FILE_BYTES, OverlayHandoff, PidFileGuard,
    PostDropPrivilegeSnapshot, PrivilegeOutcome, ResolvedPrivilegeTarget, RollbackRingBuffer,
    SdNotify, apply_global_directives, build_pingora_opt, build_pingora_server_conf,
    check_privilege_id_invariants, ensure_secure_runtime_parent_dir,
    ensure_secure_upgrade_sock_parent_dir, is_currently_root, posix_signal_for_action,
    prepare_runtime_dirs_before_drop, process_is_alive, read_pid_file, resolve_prefix_path,
    resolve_privilege_target, resolve_startup_binary_path, send_posix_signal,
    strip_deleted_exe_suffix, validate_privileged_user_policy, validate_runtime_security_paths,
    verify_or_drop_privileges, verify_post_drop_privilege_state, write_pid_file_atomic,
};
pub use runtime::{
    ProxyAdminHooksInit, ProxyAdminRuntimeHooks, enforce_privilege_drop_or_abort,
    load_acme_http01_seed_from_env,
};
pub use signal::{
    DefaultLogReopenHandler, DefaultSnapshotBuilder, LogReopenHandler, NginoraSignalWatch,
    OrchestratorOptions, ReloadCoordinator, ReloadError, ReloadOutcome, SignalEvent,
    SignalOrchestrator, SnapshotBuilder, load_and_validate_blocking,
    load_and_validate_report_blocking, remove_stale_upgrade_sock_no_follow,
};

/// Canonical package version string reported by `nginora -v` / `nginora -V`.
pub const NGINORA_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Parses arguments from `args` and executes the corresponding Nginora CLI command or server
/// runtime.
pub fn run_from_args<I, T>(args: I) -> Result<(), CliError>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let cli = Cli::try_parse_iter(args).map_err(|clap_err| {
        let _ = clap_err.print();
        if matches!(
            clap_err.kind(),
            clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
        ) {
            // Handled cleanly as help output
            CliError::Io(String::new())
        } else {
            CliError::Validation(String::new())
        }
    })?;
    dispatch_cli(cli)
}
