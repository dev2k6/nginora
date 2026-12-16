//! Implementation of Nginx-compatible CLI flags (`-t`, `-T`, `-s`, `-v`, `-V`) and extended
//! Nginora subcommands (`fmt`, `lint`, `audit`, `diff`, `dump`, `reload`, `upgrade`, `acme`,
//! `explain-route`, `api`).

use std::fmt::Write as _;
use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use nginora_ast::FileId;
use nginora_config::{ConfigDiff, Diagnostic, DiagnosticCode, NginoraConfig, ReloadTier};
use nginora_router::HttpRouter;
use serde::Serialize;
use serde_json::Value;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::admin_client::{AdminClient, AdminClientError, AdminEndpoint};
use crate::args::{
    AcmeAction, AcmeArgs, ApiAction, ApiArgs, AuditArgs, Cli, DEFAULT_PID_PATH, DiffArgs, DumpArgs,
    DumpFormat, ExplainRouteArgs, FmtArgs, OutputFormat, ReloadArgs, SignalAction, TopArgs,
    UpgradeArgs, active_tls_backend, format_version_short, format_version_verbose,
};
use crate::diagnostics::{
    apply_strict_mode, collect_audit_diagnostics, has_fatal_diagnostics,
    render_diagnostics_graphical,
};
use crate::lifecycle::{LifecycleError, read_pid_file, resolve_prefix_path, send_posix_signal};
use crate::signal::{ReloadError, load_and_validate_blocking, load_and_validate_report_blocking};

/// Top-level error returned by CLI command execution (maps cleanly to non-zero `ExitCode::FAILURE`).
#[derive(Debug, Error)]
pub enum CliError {
    /// Configuration validation or lint check failed.
    #[error("{0}")]
    Validation(String),

    /// File or formatting check failed.
    #[error("{0}")]
    Formatting(String),

    /// Lifecycle / PID / signal delivery error.
    #[error(transparent)]
    Lifecycle(#[from] LifecycleError),

    /// Admin API socket communication or non-2xx HTTP status error.
    #[error("{0}")]
    AdminApi(String),

    /// Serialization or I/O failure.
    #[error("{0}")]
    Io(String),
}

impl From<ReloadError> for CliError {
    fn from(err: ReloadError) -> Self {
        match err {
            ReloadError::ValidationFailed { rendered, .. } => Self::Validation(rendered),
            other => Self::Validation(other.to_string()),
        }
    }
}

impl From<AdminClientError> for CliError {
    fn from(err: AdminClientError) -> Self {
        Self::AdminApi(err.to_string())
    }
}

/// Executes `-v` or `-V` version output to `out`.
pub fn execute_version<W: Write>(cli: &Cli, out: &mut W) -> Result<(), CliError> {
    if cli.show_build_info {
        writeln!(out, "{}", format_version_verbose()).map_err(|e| CliError::Io(e.to_string()))?;
    } else {
        writeln!(out, "{}", format_version_short()).map_err(|e| CliError::Io(e.to_string()))?;
    }
    Ok(())
}

/// Executes `nginora -t` and `nginora -T` configuration validation (and optional expanded
/// redacted `.conf` dump).
pub fn execute_test_config<WOut: Write, WErr: Write>(
    cli: &Cli,
    include_dump: bool,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> Result<(), CliError> {
    let conf_path = cli.resolved_config_path();
    let report = load_and_validate_report_blocking(
        &conf_path,
        &cli.prefix,
        cli.global_directives.as_deref(),
        cli.strict,
    )?;

    if !cli.quiet && !report.output.diagnostics.is_empty() {
        let rendered = report.render_warnings();
        let _ = write!(stderr, "{rendered}");
    }

    if !cli.quiet {
        writeln!(
            stderr,
            "nginora: the configuration file {} syntax is ok\nnginora: configuration file {} test is successful",
            conf_path.display(),
            conf_path.display()
        )
        .map_err(|e| CliError::Io(e.to_string()))?;
    }

    if include_dump {
        write!(stdout, "{}", report.expanded_conf).map_err(|e| CliError::Io(e.to_string()))?;
    }

    Ok(())
}

/// Executes `nginora fmt [<files...>] [--check] [--write]`.
pub fn execute_fmt<W: Write>(cli: &Cli, args: &FmtArgs, stdout: &mut W) -> Result<(), CliError> {
    let targets: Vec<PathBuf> = if args.files.is_empty() {
        vec![cli.resolved_config_path()]
    } else {
        args.files.clone()
    };

    let mut unformatted_files = Vec::new();

    for (idx, path) in targets.iter().enumerate() {
        let raw = fs::read_to_string(path)
            .map_err(|e| CliError::Io(format!("failed to read '{}': {e}", path.display())))?;
        let file_id = FileId(u32::try_from(idx).unwrap_or(0));

        let ast = nginora_ast::parse_str(file_id, &raw).map_err(|parse_err| {
            let diag = Diagnostic::error(
                DiagnosticCode::E0002,
                parse_err.to_string(),
                Some(parse_err.span()),
                None,
            );
            let rendered =
                render_diagnostics_graphical(&path.to_string_lossy(), Some(&raw), &[diag]);
            CliError::Validation(rendered)
        })?;

        let formatted = nginora_ast::format_config(&ast);
        if args.check {
            if formatted != raw {
                unformatted_files.push(path.display().to_string());
            }
        } else if args.write {
            if formatted != raw {
                fs::write(path, formatted.as_bytes()).map_err(|e| {
                    CliError::Io(format!("failed to write '{}': {e}", path.display()))
                })?;
            }
        } else {
            write!(stdout, "{formatted}").map_err(|e| CliError::Io(e.to_string()))?;
        }
    }

    if !unformatted_files.is_empty() {
        return Err(CliError::Formatting(format!(
            "would reformat {} file(s): {}",
            unformatted_files.len(),
            unformatted_files.join(", ")
        )));
    }

    Ok(())
}

#[derive(Debug, Serialize)]
struct AuditJsonReport<'a> {
    valid: bool,
    file: String,
    diagnostics: &'a [Diagnostic],
}

/// Executes `nginora lint` or `nginora audit`.
pub fn execute_audit<WOut: Write, WErr: Write>(
    cli: &Cli,
    args: &AuditArgs,
    run_security_audit: bool,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> Result<(), CliError> {
    let conf_path = cli.resolved_config_path();
    let source_text = fs::read_to_string(&conf_path).ok();
    let source_name = conf_path.to_string_lossy().into_owned();

    // Compile first without `--strict` so we can collect all compatibility/security lints before
    // applying `--strict` promotion uniformly across bothtext and JSON output modes.
    match load_and_validate_blocking(
        &conf_path,
        &cli.prefix,
        cli.global_directives.as_deref(),
        false,
    ) {
        Ok(output) => {
            let mut diags = if run_security_audit {
                collect_audit_diagnostics(&output)
            } else {
                output.diagnostics
            };
            apply_strict_mode(&mut diags, cli.strict);
            let fatal = has_fatal_diagnostics(&diags, cli.strict);

            match args.format {
                OutputFormat::Json => {
                    let report = AuditJsonReport {
                        valid: !fatal,
                        file: source_name.clone(),
                        diagnostics: &diags,
                    };
                    let json = serde_json::to_string_pretty(&report)
                        .map_err(|e| CliError::Io(e.to_string()))?;
                    writeln!(stdout, "{json}").map_err(|e| CliError::Io(e.to_string()))?;
                }
                OutputFormat::Text => {
                    if !diags.is_empty() {
                        let rendered = render_diagnostics_graphical(
                            &source_name,
                            source_text.as_deref(),
                            &diags,
                        );
                        write!(stderr, "{rendered}").map_err(|e| CliError::Io(e.to_string()))?;
                    } else if !cli.quiet {
                        writeln!(
                            stdout,
                            "nginora: audit passed with 0 warnings ({source_name})"
                        )
                        .map_err(|e| CliError::Io(e.to_string()))?;
                    }
                }
            }

            if fatal {
                return Err(CliError::Validation(format!(
                    "audit failed under --strict for '{source_name}'"
                )));
            }
            Ok(())
        }
        Err(ReloadError::ValidationFailed {
            mut diagnostics, ..
        }) => {
            apply_strict_mode(&mut diagnostics, cli.strict);
            match args.format {
                OutputFormat::Json => {
                    let report = AuditJsonReport {
                        valid: false,
                        file: source_name.clone(),
                        diagnostics: &diagnostics,
                    };
                    let json = serde_json::to_string_pretty(&report)
                        .map_err(|e| CliError::Io(e.to_string()))?;
                    writeln!(stdout, "{json}").map_err(|e| CliError::Io(e.to_string()))?;
                    Err(CliError::Validation(format!(
                        "configuration validation failed for '{source_name}'"
                    )))
                }
                OutputFormat::Text => {
                    let rendered = render_diagnostics_graphical(
                        &source_name,
                        source_text.as_deref(),
                        &diagnostics,
                    );
                    Err(CliError::Validation(rendered))
                }
            }
        }
        Err(other) => Err(CliError::from(other)),
    }
}

/// Executes `nginora diff <old_conf> <new_conf> [--format text|json]`.
pub fn execute_diff<W: Write>(cli: &Cli, args: &DiffArgs, stdout: &mut W) -> Result<(), CliError> {
    let old_out = load_and_validate_blocking(&args.old_config, &cli.prefix, None, cli.strict)?;
    let new_out = load_and_validate_blocking(&args.new_config, &cli.prefix, None, cli.strict)?;
    let diff = ConfigDiff::classify(&old_out.config, &new_out.config);

    match args.format {
        OutputFormat::Json => {
            let json =
                serde_json::to_string_pretty(&diff).map_err(|e| CliError::Io(e.to_string()))?;
            writeln!(stdout, "{json}").map_err(|e| CliError::Io(e.to_string()))?;
        }
        OutputFormat::Text => {
            let tier_str = match diff.tier {
                ReloadTier::Tier1Soft => "tier1_soft (atomic ArcSwap, zero process respawn)",
                ReloadTier::Tier2Upgrade => "tier2_upgrade (requires graceful socket handoff)",
            };
            writeln!(stdout, "Reload Tier: {tier_str}").map_err(|e| CliError::Io(e.to_string()))?;
            writeln!(stdout, "Listeners Changed: {}", diff.listeners_changed)
                .map_err(|e| CliError::Io(e.to_string()))?;
            if !diff.tier2_reasons.is_empty() {
                writeln!(stdout, "Tier-2 Reasons: {}", diff.tier2_reasons.join(", "))
                    .map_err(|e| CliError::Io(e.to_string()))?;
            }
            writeln!(
                stdout,
                "Changed Upstreams ({}): {}",
                diff.changed_upstreams.len(),
                if diff.changed_upstreams.is_empty() {
                    "none".to_owned()
                } else {
                    diff.changed_upstreams.join(", ")
                }
            )
            .map_err(|e| CliError::Io(e.to_string()))?;
            writeln!(
                stdout,
                "Reused Warm Upstreams ({}): {}",
                diff.unchanged_upstreams.len(),
                if diff.unchanged_upstreams.is_empty() {
                    "none".to_owned()
                } else {
                    diff.unchanged_upstreams.join(", ")
                }
            )
            .map_err(|e| CliError::Io(e.to_string()))?;
        }
    }
    Ok(())
}

/// Executes `nginora dump [--format json|yaml|conf]`, always redacting [`SecretString`] fields.
pub fn execute_dump<W: Write>(cli: &Cli, args: &DumpArgs, stdout: &mut W) -> Result<(), CliError> {
    let conf_path = cli.resolved_config_path();
    let report = load_and_validate_report_blocking(
        &conf_path,
        &cli.prefix,
        cli.global_directives.as_deref(),
        cli.strict,
    )?;

    match args.format {
        DumpFormat::Json => {
            let json = serde_json::to_string_pretty(&report.output.config)
                .map_err(|e| CliError::Io(e.to_string()))?;
            writeln!(stdout, "{json}").map_err(|e| CliError::Io(e.to_string()))?;
        }
        DumpFormat::Yaml => {
            let yaml = serde_yaml::to_string(&report.output.config)
                .map_err(|e| CliError::Io(e.to_string()))?;
            write!(stdout, "{yaml}").map_err(|e| CliError::Io(e.to_string()))?;
        }
        DumpFormat::Conf => {
            write!(stdout, "{}", report.expanded_conf).map_err(|e| CliError::Io(e.to_string()))?;
        }
    }
    Ok(())
}

/// Executes `nginora -s <signal>` (`reload`, `stop`, `quit`, `reopen`, `upgrade`).
pub async fn execute_signal_action<WOut: Write, WErr: Write>(
    cli: &Cli,
    action: SignalAction,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> Result<(), CliError> {
    match action {
        SignalAction::Reload => {
            let args = ReloadArgs {
                reset_overlay: false,
                format: OutputFormat::Text,
            };
            execute_reload(cli, &args, stdout, stderr).await
        }
        SignalAction::Upgrade => {
            let args = UpgradeArgs { skip_test: false };
            execute_upgrade(cli, &args, stdout, stderr)
        }
        SignalAction::Stop | SignalAction::Quit | SignalAction::Reopen => {
            let pid_path = resolve_effective_pid_path(cli);
            let pid = read_pid_file(&pid_path)?;
            send_posix_signal(pid, action)?;
            if !cli.quiet {
                writeln!(
                    stderr,
                    "nginora: sent '{action}' signal to PID {pid} ({})",
                    pid_path.display()
                )
                .map_err(|e| CliError::Io(e.to_string()))?;
            }
            Ok(())
        }
    }
}

/// Executes `nginora reload` / `nginora -s reload`.
///
/// Prefers synchronous `POST /v1/config/reload` over the Admin API UDS socket; falls back to
/// local `-t` validation + `SIGHUP` when `admin_api` is disabled or its socket is absent
/// (`docs/HOT_RELOAD_AND_LIFECYCLE.md` §4.1).
pub async fn execute_reload<WOut: Write, WErr: Write>(
    cli: &Cli,
    args: &ReloadArgs,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> Result<(), CliError> {
    let conf_path = cli.resolved_config_path();
    let best_effort_cfg = load_and_validate_blocking(
        &conf_path,
        &cli.prefix,
        cli.global_directives.as_deref(),
        cli.strict,
    );

    if let Some(endpoint) = AdminEndpoint::from_config_or_override(
        cli.admin_endpoint.as_deref(),
        best_effort_cfg.as_ref().ok().map(|o| &o.config),
        &cli.prefix,
    ) {
        let endpoint_ready = match &endpoint {
            AdminEndpoint::Unix(sock) => std::fs::symlink_metadata(sock).is_ok(),
            AdminEndpoint::Tcp(_) | AdminEndpoint::Https(_) => true,
        };

        if endpoint_ready {
            let client = AdminClient::new(endpoint);
            let path = if args.reset_overlay {
                "/v1/config/reload?reset_overlay=true"
            } else {
                "/v1/config/reload"
            };
            match client.post_json(path, None).await {
                Ok(resp) if resp.is_success() => {
                    writeln!(stdout, "{}", resp.body.trim())
                        .map_err(|e| CliError::Io(e.to_string()))?;
                    return Ok(());
                }
                Ok(resp) => {
                    return Err(CliError::AdminApi(format!(
                        "daemon rejected reload (HTTP {}): {}",
                        resp.status,
                        resp.body.trim()
                    )));
                }
                Err(err) if cli.admin_endpoint.is_some() => {
                    return Err(CliError::AdminApi(err.to_string()));
                }
                Err(_) => {
                    // Fall back to local `-t` + SIGHUP when configured socket isn't listening.
                }
            }
        }
    }

    // Fallback: local `-t` validation first, then `SIGHUP` via PID file!
    let validated = best_effort_cfg?;
    let pid_path = resolve_prefix_path(&cli.prefix, &validated.config.main.pid);
    let pid = read_pid_file(&pid_path)?;
    send_posix_signal(pid, SignalAction::Reload)?;

    match args.format {
        OutputFormat::Json => {
            writeln!(
                stdout,
                "{{\"status\":\"signaled\",\"signal\":\"SIGHUP\",\"pid\":{pid}}}"
            )
            .map_err(|e| CliError::Io(e.to_string()))?;
        }
        OutputFormat::Text => {
            if !cli.quiet {
                writeln!(
                    stderr,
                    "nginora: configuration pre-validated; sent SIGHUP reload to PID {pid}"
                )
                .map_err(|e| CliError::Io(e.to_string()))?;
            }
        }
    }
    Ok(())
}

/// Executes `nginora upgrade` / `nginora -s upgrade` (pre-flight `-t` validation + `SIGUSR2`).
pub fn execute_upgrade<WOut: Write, WErr: Write>(
    cli: &Cli,
    args: &UpgradeArgs,
    _stdout: &mut WOut,
    stderr: &mut WErr,
) -> Result<(), CliError> {
    let pid_path = if args.skip_test {
        resolve_effective_pid_path(cli)
    } else {
        let conf_path = cli.resolved_config_path();
        let validated = load_and_validate_blocking(
            &conf_path,
            &cli.prefix,
            cli.global_directives.as_deref(),
            cli.strict,
        )?;
        resolve_prefix_path(&cli.prefix, &validated.config.main.pid)
    };

    let pid = read_pid_file(&pid_path)?;
    send_posix_signal(pid, SignalAction::Upgrade)?;
    if !cli.quiet {
        writeln!(
            stderr,
            "nginora: triggered Tier-2 graceful upgrade (SIGUSR2) on PID {pid}"
        )
        .map_err(|e| CliError::Io(e.to_string()))?;
    }
    Ok(())
}

/// Executes `nginora acme status|renew`.
pub async fn execute_acme<W: Write>(
    cli: &Cli,
    args: &AcmeArgs,
    stdout: &mut W,
) -> Result<(), CliError> {
    let conf_path = cli.resolved_config_path();
    let cfg_opt = load_and_validate_blocking(
        &conf_path,
        &cli.prefix,
        cli.global_directives.as_deref(),
        false,
    )
    .ok()
    .map(|o| o.config);

    let endpoint = require_admin_endpoint(cli, cfg_opt.as_ref())?;
    let client = AdminClient::new(endpoint);

    match &args.action {
        AcmeAction::Status { format } => {
            let resp = client.get("/v1/certs").await?;
            if !resp.is_success() {
                return Err(CliError::AdminApi(format!(
                    "GET /v1/certs failed (HTTP {}): {}",
                    resp.status,
                    resp.body.trim()
                )));
            }
            match format {
                OutputFormat::Json | OutputFormat::Text => {
                    writeln!(stdout, "{}", resp.body.trim())
                        .map_err(|e| CliError::Io(e.to_string()))?;
                }
            }
        }
        AcmeAction::Renew { domain, format } => {
            let domains: Vec<String> = if let Some(d) = domain {
                vec![d.clone()]
            } else if let Some(cfg) = &cfg_opt {
                collect_acme_domains(cfg)
            } else {
                Vec::new()
            };

            if domains.is_empty() {
                return Err(CliError::Validation(
                    "no ACME domain specified (--domain) and no 'acme on;' virtual hosts found"
                        .to_owned(),
                ));
            }

            let mut results = Vec::with_capacity(domains.len());
            for dom in &domains {
                validate_cli_acme_domain(dom)?;
                let path = format!("/v1/certs/{dom}/renew");
                let resp = client.post_json(&path, Some("{}")).await?;
                if !resp.is_success() {
                    return Err(CliError::AdminApi(format!(
                        "ACME renewal failed for '{dom}' (HTTP {}): {}",
                        resp.status,
                        resp.body.trim()
                    )));
                }
                results.push(resp.body.trim().to_owned());
            }

            match format {
                OutputFormat::Json => {
                    if results.len() == 1
                        && let Some(single) = results.first()
                    {
                        writeln!(stdout, "{single}").map_err(|e| CliError::Io(e.to_string()))?;
                    } else {
                        writeln!(stdout, "[{}]", results.join(","))
                            .map_err(|e| CliError::Io(e.to_string()))?;
                    }
                }
                OutputFormat::Text => {
                    for line in results {
                        writeln!(stdout, "{line}").map_err(|e| CliError::Io(e.to_string()))?;
                    }
                }
            }
        }
    }
    Ok(())
}

fn collect_acme_domains(cfg: &NginoraConfig) -> Vec<String> {
    let mut domains = Vec::new();
    for srv in &cfg.http.servers {
        if srv.acme_enabled {
            for name in &srv.server_names {
                if name != "_" && !name.is_empty() && !domains.contains(name) {
                    domains.push(name.clone());
                }
            }
        }
    }
    domains
}

/// Validates an ACME domain argument before interpolating it into `/v1/certs/{domain}/renew`
/// (`NGN-SEC-051` request-target & CRLF injection defense).
fn validate_cli_acme_domain(domain: &str) -> Result<(), CliError> {
    if domain.is_empty() || domain.len() > 253 || domain.contains("..") {
        return Err(CliError::Validation(format!(
            "invalid ACME domain '{domain}'"
        )));
    }
    let body = domain.strip_prefix("*.").unwrap_or(domain);
    if body.is_empty()
        || body.starts_with('.')
        || body.ends_with('.')
        || !body.contains('.')
        || !body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return Err(CliError::Validation(format!(
            "invalid ACME domain '{domain}' (expected RFC 1123 hostname)"
        )));
    }
    Ok(())
}

/// Executes `nginora api <health|status|reload|rollback|upstreams|bans|certs|metrics>`.
pub async fn execute_api<W: Write>(
    cli: &Cli,
    args: &ApiArgs,
    stdout: &mut W,
) -> Result<(), CliError> {
    let conf_path = cli.resolved_config_path();
    let cfg_opt = load_and_validate_blocking(
        &conf_path,
        &cli.prefix,
        cli.global_directives.as_deref(),
        false,
    )
    .ok()
    .map(|o| o.config);

    let endpoint = require_admin_endpoint(cli, cfg_opt.as_ref())?;
    let client = AdminClient::new(endpoint);

    let resp = match &args.action {
        ApiAction::Health => client.get("/v1/health").await?,
        ApiAction::Status => client.get("/v1/status").await?,
        ApiAction::Reload { reset_overlay } => {
            let path = if *reset_overlay {
                "/v1/config/reload?reset_overlay=true"
            } else {
                "/v1/config/reload"
            };
            client.post_json(path, None).await?
        }
        ApiAction::Rollback { target_epoch } => {
            let payload = match target_epoch {
                Some(ep) => format!("{{\"target_epoch\":{ep}}}"),
                None => "{}".to_owned(),
            };
            client
                .post_json("/v1/config/rollback", Some(&payload))
                .await?
        }
        ApiAction::Upstreams => client.get("/v1/upstreams").await?,
        ApiAction::Bans => client.get("/v1/waf/bans").await?,
        ApiAction::Certs => client.get("/v1/certs").await?,
        ApiAction::Metrics => client.get("/v1/metrics").await?,
    };

    if !resp.is_success() {
        return Err(CliError::AdminApi(format!(
            "Admin API returned HTTP {}: {}",
            resp.status,
            resp.body.trim()
        )));
    }

    writeln!(stdout, "{}", resp.body.trim()).map_err(|e| CliError::Io(e.to_string()))?;
    Ok(())
}

// ============================================================================
// Offline Route Resolution Simulator (`nginora explain-route`)
// ============================================================================

/// Executes `nginora explain-route` offline using `nginora_router::HttpRouter::explain_route`.
pub fn execute_explain_route<W: Write>(
    cli: &Cli,
    args: &ExplainRouteArgs,
    stdout: &mut W,
) -> Result<(), CliError> {
    let conf_path = cli.resolved_config_path();
    let output = load_and_validate_blocking(
        &conf_path,
        &cli.prefix,
        cli.global_directives.as_deref(),
        cli.strict,
    )?;

    let port = args
        .port
        .unwrap_or(if args.scheme.eq_ignore_ascii_case("http") {
            80
        } else {
            443
        });
    let listener = format!("0.0.0.0:{port}");

    let router = HttpRouter::compile(&output.config.http)
        .map_err(|e| CliError::Validation(format!("router compilation failed: {e}")))?;
    let explanation = router
        .explain_route(&listener, &args.host, &args.path, &args.method)
        .map_err(|e| CliError::Validation(format!("route evaluation failed: {e}")))?;

    match args.format {
        OutputFormat::Json => {
            let json = serde_json::to_string_pretty(&explanation)
                .map_err(|e| CliError::Io(e.to_string()))?;
            writeln!(stdout, "{json}").map_err(|e| CliError::Io(e.to_string()))?;
        }
        OutputFormat::Text => {
            writeln!(
                stdout,
                "Listener: {}\nHost: {} -> server={:?} (tier={:?}, pattern={})\nURI: {} (args={}) -> location={:?} (tier={:?}, pattern={}, internal_redirects={})",
                explanation.listener,
                explanation.normalized_host,
                explanation.server_id,
                explanation.host_tier,
                explanation.matched_server_name.as_deref().unwrap_or("<none>"),
                explanation.normalized_uri,
                explanation.args,
                explanation.location_id,
                explanation.location_tier,
                explanation.matched_location_pattern.as_deref().unwrap_or("<none>"),
                explanation.internal_redirects,
            )
            .map_err(|e| CliError::Io(e.to_string()))?;
            if let Some(status) = explanation.short_circuit_status {
                writeln!(
                    stdout,
                    "Short-Circuit: HTTP {status} {}",
                    explanation.redirect_location.as_deref().unwrap_or("")
                )
                .map_err(|e| CliError::Io(e.to_string()))?;
            }
            if let (Some(auth), Some(up_uri)) =
                (&explanation.upstream_authority, &explanation.upstream_uri)
            {
                writeln!(stdout, "Upstream Target: {auth}{up_uri}")
                    .map_err(|e| CliError::Io(e.to_string()))?;
            }
            for (idx, step) in explanation.steps.iter().enumerate() {
                writeln!(stdout, "  {}. {step}", idx.saturating_add(1))
                    .map_err(|e| CliError::Io(e.to_string()))?;
            }
        }
    }
    Ok(())
}

fn resolve_effective_pid_path(cli: &Cli) -> PathBuf {
    let conf_path = cli.resolved_config_path();
    if let Ok(out) = load_and_validate_blocking(
        &conf_path,
        &cli.prefix,
        cli.global_directives.as_deref(),
        false,
    ) {
        return resolve_prefix_path(&cli.prefix, &out.config.main.pid);
    }
    if let Some(globals) = &cli.global_directives {
        let mut fallback_cfg = NginoraConfig::default();
        if crate::lifecycle::apply_global_directives(&mut fallback_cfg, globals).is_ok() {
            return resolve_prefix_path(&cli.prefix, &fallback_cfg.main.pid);
        }
    }
    resolve_prefix_path(&cli.prefix, DEFAULT_PID_PATH)
}

fn require_admin_endpoint(
    cli: &Cli,
    cfg: Option<&NginoraConfig>,
) -> Result<AdminEndpoint, CliError> {
    AdminEndpoint::from_config_or_override(cli.admin_endpoint.as_deref(), cfg, &cli.prefix)
        .ok_or_else(|| {
            CliError::AdminApi(
                "Admin API is not configured (`admin_api {}`) and no --admin-endpoint override was provided".to_owned(),
            )
        })
}

/// Top-level synchronous dispatcher driving CLI flags, subcommands, or daemon server startup.
///
/// Note: intentionally uses unlocked [`io::Stdout`] / [`io::Stderr`] writers for one-shot CLI
/// commands and holds zero stdio locks when entering [`crate::runtime::run_server_process`],
/// ensuring multi-threaded Pingora worker and background `tracing_subscriber` writes to `stderr`
/// never block on a main-thread `StderrLock`.
pub fn dispatch_cli(cli: Cli) -> Result<(), CliError> {
    if cli.show_version || cli.show_build_info {
        let mut stdout = io::stdout();
        return execute_version(&cli, &mut stdout);
    }

    if cli.test_and_dump {
        let mut stdout = io::stdout();
        let mut stderr = io::stderr();
        return execute_test_config(&cli, true, &mut stdout, &mut stderr);
    }

    if cli.test_config {
        let mut stdout = io::stdout();
        let mut stderr = io::stderr();
        return execute_test_config(&cli, false, &mut stdout, &mut stderr);
    }

    if let Some(sig_action) = cli.signal {
        let mut stdout = io::stdout();
        let mut stderr = io::stderr();
        let rt = build_cli_control_runtime()?;
        return rt.block_on(execute_signal_action(
            &cli,
            sig_action,
            &mut stdout,
            &mut stderr,
        ));
    }

    if let Some(cmd) = &cli.command {
        let mut stdout = io::stdout();
        let mut stderr = io::stderr();
        return match cmd {
            crate::args::Command::Fmt(args) => execute_fmt(&cli, args, &mut stdout),
            crate::args::Command::Lint(args) => {
                execute_audit(&cli, args, false, &mut stdout, &mut stderr)
            }
            crate::args::Command::Audit(args) => {
                execute_audit(&cli, args, true, &mut stdout, &mut stderr)
            }
            crate::args::Command::Diff(args) => execute_diff(&cli, args, &mut stdout),
            crate::args::Command::Dump(args) => execute_dump(&cli, args, &mut stdout),
            crate::args::Command::Reload(args) => {
                let rt = build_cli_control_runtime()?;
                rt.block_on(execute_reload(&cli, args, &mut stdout, &mut stderr))
            }
            crate::args::Command::Upgrade(args) => {
                execute_upgrade(&cli, args, &mut stdout, &mut stderr)
            }
            crate::args::Command::Acme(args) => {
                let rt = build_cli_control_runtime()?;
                rt.block_on(execute_acme(&cli, args, &mut stdout))
            }
            crate::args::Command::ExplainRoute(args) => {
                execute_explain_route(&cli, args, &mut stdout)
            }
            crate::args::Command::Api(args) => {
                let rt = build_cli_control_runtime()?;
                rt.block_on(execute_api(&cli, args, &mut stdout))
            }
            crate::args::Command::Top(args) => {
                let rt = build_cli_control_runtime()?;
                rt.block_on(execute_top(&cli, args, &mut stdout))
            }
        };
    }

    // No one-shot flag or subcommand: start the Pingora server process with zero stdio locks held!
    crate::runtime::run_server_process(&cli)
}

fn build_cli_control_runtime() -> Result<tokio::runtime::Runtime, CliError> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| CliError::Io(format!("failed to initialize CLI Tokio runtime: {e}")))
}

// ============================================================================
// Live Terminal Dashboard (`nginora top`)
// ============================================================================

/// Normalized telemetry snapshot rendered by [`render_top_frame`] (`GET /v1/stats` with
/// graceful fallback to `GET /v1/status`).
#[derive(Debug, Clone, PartialEq)]
pub struct TopStatsSnapshot {
    /// True when populated from legacy `v0.1.x` `/v1/status` fallback instead of `/v1/stats`.
    pub is_legacy_status: bool,
    /// Running Nginora version string.
    pub version: String,
    /// Running Pingora version string.
    pub pingora_version: String,
    /// OS process ID if reported.
    pub pid: Option<u32>,
    /// Active monotonic configuration snapshot epoch.
    pub epoch: u64,
    /// Process uptime in seconds, if reported.
    pub uptime_secs: Option<u64>,
    /// Active TLS backend label.
    pub tls_backend: String,
    /// Configured listener bind addresses.
    pub listeners: Vec<String>,
    /// Currently active downstream connections.
    pub active_connections: u64,
    /// Total accepted connections if reported.
    pub accepted_connections: Option<u64>,
    /// Cumulative HTTP requests served if reported.
    pub total_requests: Option<u64>,
    /// Instantaneous or rolling requests per second if reported/derived.
    pub rps: Option<f64>,
    /// HTTP 2xx response count.
    pub status_2xx: u64,
    /// HTTP 3xx response count.
    pub status_3xx: u64,
    /// HTTP 4xx response count.
    pub status_4xx: u64,
    /// HTTP 5xx response count.
    pub status_5xx: u64,
    /// Whether status bucket breakdown data was present.
    pub has_status_breakdown: bool,
    /// Upstream clusters and per-peer health/latency rows.
    pub upstreams: Vec<TopUpstreamGroup>,
    /// WAF and rate-limit summary counters.
    pub waf: TopWafStats,
    /// Cache zone hit-rate rows.
    pub cache_zones: Vec<TopCacheZone>,
    /// Loaded TLS certificates with expiration countdowns.
    pub certs: Vec<TopCertSummary>,
    /// Reported count of loaded certificates (may exceed `certs.len()` on bare `/v1/status`).
    pub loaded_certs_count: usize,
}

/// Upstream cluster summary displayed in `nginora top`.
#[derive(Debug, Clone, PartialEq)]
pub struct TopUpstreamGroup {
    /// Upstream cluster name.
    pub name: String,
    /// Load-balancing algorithm name.
    pub algorithm: String,
    /// Peer endpoints within this upstream cluster.
    pub peers: Vec<TopUpstreamPeer>,
}

/// Individual upstream peer row displayed in `nginora top`.
#[derive(Debug, Clone, PartialEq)]
pub struct TopUpstreamPeer {
    /// Peer endpoint (`ip:port` or `unix:/path`).
    pub addr: String,
    /// Effective load-balancing weight.
    pub weight: u32,
    /// Operational state (`active`, `drain`, `down`).
    pub state: String,
    /// Health check status (`healthy`, `unhealthy`, `unknown`).
    pub health: String,
    /// Current active connections to this peer.
    pub active_connections: u64,
    /// Whether this peer is configured as a backup.
    pub backup: bool,
    /// Last active health probe latency in milliseconds.
    pub latency_ms: Option<f64>,
    /// Last active/passive health error if any.
    pub last_error: Option<String>,
}

/// WAF and rate-limiter counters displayed in `nginora top`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TopWafStats {
    /// Default HTTP-level WAF mode (`off`, `detect_only`, `block`, `challenge`).
    pub default_mode: Option<String>,
    /// Active WAF ruleset identifier.
    pub ruleset: Option<String>,
    /// Active dynamic IP/CIDR bans count.
    pub active_bans: usize,
    /// Cumulative WAF blocked requests.
    pub blocked_total: u64,
    /// Cumulative WAF challenged requests.
    pub challenged_total: u64,
    /// Cumulative rate-limited (`429`) requests.
    pub rate_limited_total: u64,
}

/// Cache zone hit-rate metrics displayed in `nginora top`.
#[derive(Debug, Clone, PartialEq)]
pub struct TopCacheZone {
    /// Cache zone name.
    pub name: String,
    /// Cache hit count.
    pub hits: u64,
    /// Cache miss count.
    pub misses: u64,
    /// Cache hit ratio percentage (`0.0..=100.0`).
    pub hit_rate_pct: Option<f64>,
}

/// TLS certificate metadata used for expiry warning rendering in `nginora top`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopCertSummary {
    /// Covered DNS SANs / CNs.
    pub domains: Vec<String>,
    /// Issuing CA label.
    pub issuer: String,
    /// Expiration timestamp (RFC 3339).
    pub not_after: String,
    /// Origin (`file`, `acme`, `api`).
    pub source: String,
    /// Whole days remaining until expiration (negative if expired).
    pub days_remaining: i64,
}

impl TopStatsSnapshot {
    /// Parses a JSON payload returned by `GET /v1/stats` or legacy `GET /v1/status`.
    pub fn from_json_str(raw: &str, is_legacy_status: bool) -> Result<Self, CliError> {
        let root: Value = serde_json::from_str(raw)
            .map_err(|err| CliError::AdminApi(format!("invalid JSON from Admin API: {err}")))?;

        let version =
            json_str(&root, &["version"]).unwrap_or_else(|| crate::NGINORA_VERSION.to_owned());
        let pingora_version =
            json_str(&root, &["pingora_version"]).unwrap_or_else(|| "0.9.1".to_owned());
        let pid = json_u64(&root, &["pid"]).and_then(|p| u32::try_from(p).ok());
        let epoch = json_u64(&root, &["epoch"]).unwrap_or(0);
        let uptime_secs = json_u64(&root, &["uptime_secs", "uptime_seconds", "uptime"]);
        let tls_backend =
            json_str(&root, &["tls_backend"]).unwrap_or_else(|| active_tls_backend().to_owned());

        let listeners = root
            .get("listeners")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();

        let conns_obj = root.get("connections");
        let reqs_obj = root.get("requests");

        let active_connections = json_u64(&root, &["active_connections"])
            .or_else(|| conns_obj.and_then(|c| json_u64(c, &["active", "active_connections"])))
            .unwrap_or(0);
        let accepted_connections = json_u64(
            &root,
            &[
                "accepted_connections",
                "connections_accepted",
                "total_connections",
            ],
        )
        .or_else(|| {
            conns_obj.and_then(|c| json_u64(c, &["accepted", "accepted_connections", "total"]))
        });

        let total_requests = json_u64(&root, &["total_requests", "requests_total"]).or_else(|| {
            reqs_obj.and_then(|r| json_u64(r, &["total", "total_requests", "requests_total"]))
        });
        let rps = json_f64(
            &root,
            &[
                "rps",
                "requests_per_sec",
                "requests_per_second",
                "current_rps",
            ],
        )
        .or_else(|| {
            reqs_obj.and_then(|r| {
                json_f64(
                    r,
                    &["rps", "per_sec", "requests_per_sec", "requests_per_second"],
                )
            })
        });

        let status_obj = root
            .get("status_codes")
            .or_else(|| root.get("status_buckets"))
            .or_else(|| root.get("status_summary"))
            .or_else(|| {
                reqs_obj.and_then(|r| {
                    r.get("status_codes")
                        .or_else(|| r.get("status_buckets"))
                        .or_else(|| r.get("status_summary"))
                })
            });

        let s2 = status_obj
            .and_then(|s| json_u64(s, &["2xx", "s2xx", "status_2xx"]))
            .or_else(|| json_u64(&root, &["status_2xx"]));
        let s3 = status_obj
            .and_then(|s| json_u64(s, &["3xx", "s3xx", "status_3xx"]))
            .or_else(|| json_u64(&root, &["status_3xx"]));
        let s4 = status_obj
            .and_then(|s| json_u64(s, &["4xx", "s4xx", "status_4xx"]))
            .or_else(|| json_u64(&root, &["status_4xx"]));
        let s5 = status_obj
            .and_then(|s| json_u64(s, &["5xx", "s5xx", "status_5xx"]))
            .or_else(|| json_u64(&root, &["status_5xx"]));
        let has_status_breakdown = s2.is_some() || s3.is_some() || s4.is_some() || s5.is_some();

        let upstreams = parse_upstream_groups(
            root.get("upstreams")
                .or_else(|| root.get("upstream_clusters")),
        );

        let waf_obj = root.get("waf");
        let waf = TopWafStats {
            default_mode: waf_obj
                .and_then(|w| json_str(w, &["default_mode", "mode"]))
                .or_else(|| json_str(&root, &["waf_mode"])),
            ruleset: waf_obj.and_then(|w| json_str(w, &["ruleset"])),
            active_bans: waf_obj
                .and_then(|w| json_u64(w, &["active_bans", "bans"]))
                .or_else(|| json_u64(&root, &["overlay_bans", "active_bans"]))
                .and_then(|n| usize::try_from(n).ok())
                .unwrap_or(0),
            blocked_total: waf_obj
                .and_then(|w| json_u64(w, &["blocked_total", "blocked"]))
                .or_else(|| json_u64(&root, &["waf_blocked_total", "blocked_total"]))
                .unwrap_or(0),
            challenged_total: waf_obj
                .and_then(|w| json_u64(w, &["challenged_total", "challenged"]))
                .or_else(|| json_u64(&root, &["waf_challenged_total", "challenged_total"]))
                .unwrap_or(0),
            rate_limited_total: waf_obj
                .and_then(|w| {
                    json_u64(
                        w,
                        &["rate_limited_total", "rate_limited", "ratelimited_total"],
                    )
                })
                .or_else(|| json_u64(&root, &["rate_limited_total", "ratelimited_total"]))
                .unwrap_or(0),
        };

        let cache_zones = parse_cache_zones(root.get("cache_zones").or_else(|| root.get("caches")));
        let certs = parse_cert_summaries(
            root.get("certs")
                .or_else(|| root.get("certificates"))
                .or_else(|| root.get("tls_certs")),
        );
        let loaded_certs_count = json_u64(&root, &["loaded_certs", "loaded_certs_count"])
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(certs.len())
            .max(certs.len());

        Ok(Self {
            is_legacy_status,
            version,
            pingora_version,
            pid,
            epoch,
            uptime_secs,
            tls_backend,
            listeners,
            active_connections,
            accepted_connections,
            total_requests,
            rps,
            status_2xx: s2.unwrap_or(0),
            status_3xx: s3.unwrap_or(0),
            status_4xx: s4.unwrap_or(0),
            status_5xx: s5.unwrap_or(0),
            has_status_breakdown,
            upstreams,
            waf,
            cache_zones,
            certs,
            loaded_certs_count,
        })
    }
}

fn u64_to_f64(n: u64) -> f64 {
    let hi = u32::try_from(n >> 32).unwrap_or(0);
    let lo = u32::try_from(n & 0xFFFF_FFFF).unwrap_or(0);
    f64::from(hi) * 4_294_967_296.0 + f64::from(lo)
}

fn json_u64(obj: &Value, keys: &[&str]) -> Option<u64> {
    for &key in keys {
        if let Some(val) = obj.get(key)
            && let Some(n) = val.as_u64()
        {
            return Some(n);
        }
    }
    None
}

fn json_i64(obj: &Value, keys: &[&str]) -> Option<i64> {
    for &key in keys {
        if let Some(val) = obj.get(key)
            && let Some(n) = val.as_i64()
        {
            return Some(n);
        }
    }
    None
}

fn json_f64(obj: &Value, keys: &[&str]) -> Option<f64> {
    for &key in keys {
        if let Some(val) = obj.get(key)
            && let Some(n) = val.as_f64()
            && n.is_finite()
        {
            return Some(n);
        }
    }
    None
}

fn json_str(obj: &Value, keys: &[&str]) -> Option<String> {
    for &key in keys {
        if let Some(val) = obj.get(key)
            && let Some(s) = val.as_str()
        {
            return Some(s.to_owned());
        }
    }
    None
}

fn json_bool(obj: &Value, keys: &[&str]) -> Option<bool> {
    for &key in keys {
        if let Some(val) = obj.get(key)
            && let Some(b) = val.as_bool()
        {
            return Some(b);
        }
    }
    None
}

fn parse_upstream_groups(val: Option<&Value>) -> Vec<TopUpstreamGroup> {
    let Some(arr) = val.and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let name = json_str(item, &["name"]).unwrap_or_else(|| "<unnamed>".to_owned());
        let algorithm = json_str(item, &["algorithm"]).unwrap_or_else(|| "round_robin".to_owned());
        let peers_arr = item
            .get("servers")
            .or_else(|| item.get("peers"))
            .and_then(Value::as_array);
        let mut peers = Vec::new();
        if let Some(list) = peers_arr {
            for peer in list {
                let addr = json_str(peer, &["addr", "address"]).unwrap_or_default();
                let weight = json_u64(peer, &["weight"])
                    .and_then(|w| u32::try_from(w).ok())
                    .unwrap_or(1);
                let state = json_str(peer, &["state"]).unwrap_or_else(|| "active".to_owned());
                let health = json_str(peer, &["health"]).unwrap_or_else(|| "unknown".to_owned());
                let active_connections = json_u64(peer, &["active_connections"]).unwrap_or(0);
                let backup = json_bool(peer, &["backup"]).unwrap_or(false);
                let latency_ms =
                    json_f64(peer, &["last_check_latency_ms", "latency_ms", "ewma_ms"]);
                let last_error = json_str(peer, &["last_error"]);
                peers.push(TopUpstreamPeer {
                    addr,
                    weight,
                    state,
                    health,
                    active_connections,
                    backup,
                    latency_ms,
                    last_error,
                });
            }
        }
        out.push(TopUpstreamGroup {
            name,
            algorithm,
            peers,
        });
    }
    out
}

fn parse_cache_zones(val: Option<&Value>) -> Vec<TopCacheZone> {
    let Some(arr) = val.and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let name = json_str(item, &["name"]).unwrap_or_else(|| "default".to_owned());
        let hits = json_u64(item, &["hits", "hit_count"]).unwrap_or(0);
        let misses = json_u64(item, &["misses", "miss_count"]).unwrap_or(0);
        let hit_rate_pct = json_f64(item, &["hit_rate_pct"])
            .or_else(|| json_f64(item, &["hit_rate"]).map(|r| r * 100.0))
            .or_else(|| {
                let total = hits.saturating_add(misses);
                if total > 0 {
                    Some((u64_to_f64(hits) / u64_to_f64(total)) * 100.0)
                } else {
                    None
                }
            });
        out.push(TopCacheZone {
            name,
            hits,
            misses,
            hit_rate_pct,
        });
    }
    out
}

fn parse_cert_summaries(val: Option<&Value>) -> Vec<TopCertSummary> {
    let Some(arr) = val.and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let domains = item
            .get("domains")
            .and_then(Value::as_array)
            .map(|list| {
                list.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let issuer = json_str(item, &["issuer"]).unwrap_or_else(|| "unknown".to_owned());
        let not_after = json_str(item, &["not_after"]).unwrap_or_else(|| "unknown".to_owned());
        let source = json_str(item, &["source"]).unwrap_or_else(|| "file".to_owned());
        let days_remaining = json_i64(item, &["days_remaining"]).unwrap_or(0);
        out.push(TopCertSummary {
            domains,
            issuer,
            not_after,
            source,
            days_remaining,
        });
    }
    out
}

fn resolve_top_endpoint(
    cli: &Cli,
    args: &TopArgs,
    cfg: Option<&NginoraConfig>,
) -> Result<AdminEndpoint, CliError> {
    if let Some(sock) = &args.admin_sock {
        return Ok(AdminEndpoint::Unix(resolve_prefix_path(
            &cli.prefix,
            &sock.to_string_lossy(),
        )));
    }
    if let Some(url) = &args.admin_url {
        return Ok(AdminEndpoint::parse(url, &cli.prefix));
    }
    require_admin_endpoint(cli, cfg)
}

fn format_endpoint_label(endpoint: &AdminEndpoint) -> String {
    match endpoint {
        AdminEndpoint::Unix(path) => format!("unix:{}", path.display()),
        AdminEndpoint::Tcp(addr) => format!("http://{addr}"),
        AdminEndpoint::Https(url) => url.clone(),
    }
}

fn format_uptime(uptime_secs: Option<u64>) -> String {
    let Some(total) = uptime_secs else {
        return "n/a".to_owned();
    };
    let days = total / 86_400;
    let hours = (total % 86_400) / 3_600;
    let mins = (total % 3_600) / 60;
    let secs = total % 60;
    if days > 0 {
        format!("{days}d {hours:02}h {mins:02}m {secs:02}s")
    } else if hours > 0 {
        format!("{hours:02}h {mins:02}m {secs:02}s")
    } else {
        format!("{mins:02}m {secs:02}s")
    }
}

fn format_count(n: u64) -> String {
    let raw = n.to_string();
    let mut out = String::with_capacity(raw.len() + raw.len() / 3);
    let len = raw.len();
    for (idx, ch) in raw.chars().enumerate() {
        if idx > 0 && (len.saturating_sub(idx)) % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

fn truncate_cell(s: &str, max_len: usize) -> String {
    if s.chars().count() <= max_len {
        return s.to_owned();
    }
    if max_len <= 3 {
        return s.chars().take(max_len).collect();
    }
    let mut out: String = s.chars().take(max_len.saturating_sub(3)).collect();
    out.push_str("...");
    out
}

/// Renders a single pure-Rust ANSI/text terminal dashboard frame for `nginora top`.
#[must_use]
pub fn render_top_frame(
    snapshot: &TopStatsSnapshot,
    endpoint_label: &str,
    interval_ms: u64,
    ansi_color: bool,
) -> String {
    let (bold, dim, cyan, green, yellow, red, reset) = if ansi_color {
        (
            "\x1b[1m",
            "\x1b[2m",
            "\x1b[1;36m",
            "\x1b[32m",
            "\x1b[33m",
            "\x1b[1;31m",
            "\x1b[0m",
        )
    } else {
        ("", "", "", "", "", "", "")
    };

    let mut out = String::with_capacity(2048);
    let pid_str = snapshot
        .pid
        .map_or_else(|| "n/a".to_owned(), |p| p.to_string());
    let uptime_str = format_uptime(snapshot.uptime_secs);
    let legacy_tag = if snapshot.is_legacy_status {
        "  [legacy /v1/status]"
    } else {
        ""
    };

    let _ = writeln!(
        out,
        "{cyan}NGINORA TOP{reset}  {bold}v{}{reset} {dim}(pingora/{}){reset}  |  Epoch: {bold}{}{reset}  |  PID: {pid_str}  |  Uptime: {bold}{uptime_str}{reset}{yellow}{legacy_tag}{reset}",
        snapshot.version, snapshot.pingora_version, snapshot.epoch
    );
    let _ = writeln!(
        out,
        "{dim}Endpoint: {endpoint_label}  |  TLS: {}  |  Interval: {interval_ms}ms  |  Ctrl+C to exit{reset}",
        snapshot.tls_backend
    );
    if !snapshot.listeners.is_empty() {
        let _ = writeln!(
            out,
            "{dim}Listeners: {}{reset}",
            snapshot.listeners.join(", ")
        );
    }

    // Traffic & Connections
    let _ = writeln!(out, "\n{bold}[ TRAFFIC & CONNECTIONS ]{reset}");
    let accepted_str = snapshot
        .accepted_connections
        .map_or_else(|| "n/a".to_owned(), format_count);
    let reqs_str = snapshot
        .total_requests
        .map_or_else(|| "n/a".to_owned(), format_count);
    let rps_str = snapshot
        .rps
        .map_or_else(|| "n/a".to_owned(), |r| format!("{r:.1}/s"));
    let _ = writeln!(
        out,
        "  Active Conns: {bold}{:<10}{reset} Accepted: {:<12} Total Reqs: {:<12} RPS: {bold}{rps_str}{reset}",
        format_count(snapshot.active_connections),
        accepted_str,
        reqs_str
    );
    if snapshot.has_status_breakdown {
        let _ = writeln!(
            out,
            "  Status Codes: {green}2xx={}{reset}  3xx={}  {yellow}4xx={}{reset}  {red}5xx={}{reset}",
            format_count(snapshot.status_2xx),
            format_count(snapshot.status_3xx),
            format_count(snapshot.status_4xx),
            format_count(snapshot.status_5xx),
        );
    } else {
        let _ = writeln!(
            out,
            "  {dim}Status Codes: unavailable (endpoint did not report status buckets){reset}"
        );
    }

    // Upstream Peers
    let _ = writeln!(out, "\n{bold}[ UPSTREAM PEERS ]{reset}");
    let total_peers: usize = snapshot.upstreams.iter().map(|u| u.peers.len()).sum();
    if total_peers == 0 {
        let _ = writeln!(out, "  {dim}(no upstream peers configured){reset}");
    } else {
        let _ = writeln!(
            out,
            "  {dim}{:<16} {:<22} {:<8} {:<10} {:>7} {:>9} {:<6}{reset}",
            "CLUSTER", "PEER", "STATE", "HEALTH", "CONNS", "LATENCY", "BACKUP"
        );
        for group in &snapshot.upstreams {
            for peer in &group.peers {
                let health_color = match peer.health.as_str() {
                    "healthy" => green,
                    "unhealthy" => red,
                    _ => yellow,
                };
                let state_color = match peer.state.as_str() {
                    "active" => green,
                    "drain" => yellow,
                    "down" => red,
                    _ => "",
                };
                let lat = peer
                    .latency_ms
                    .map_or_else(|| "-".to_owned(), |ms| format!("{ms:.1}ms"));
                let backup = if peer.backup { "yes" } else { "no" };
                let _ = writeln!(
                    out,
                    "  {:<16} {:<22} {state_color}{:<8}{reset} {health_color}{:<10}{reset} {:>7} {:>9} {:<6}",
                    truncate_cell(&group.name, 16),
                    truncate_cell(&peer.addr, 22),
                    truncate_cell(&peer.state, 8),
                    truncate_cell(&peer.health, 10),
                    format_count(peer.active_connections),
                    lat,
                    backup
                );
            }
        }
    }

    // WAF & Rate Limits
    let _ = writeln!(out, "\n{bold}[ WAF & RATE LIMITS ]{reset}");
    let mode_label = snapshot.waf.default_mode.as_deref().unwrap_or("unknown");
    let ruleset_label = snapshot.waf.ruleset.as_deref().unwrap_or("default");
    let _ = writeln!(
        out,
        "  Mode: {bold}{mode_label}{reset}  |  Ruleset: {ruleset_label}  |  Active Bans: {}  |  Blocked: {red}{}{reset}  |  Challenged: {yellow}{}{reset}  |  Rate-Limited: {yellow}{}{reset}",
        snapshot.waf.active_bans,
        format_count(snapshot.waf.blocked_total),
        format_count(snapshot.waf.challenged_total),
        format_count(snapshot.waf.rate_limited_total),
    );

    // Optional Cache Zones
    if !snapshot.cache_zones.is_empty() {
        let _ = writeln!(out, "\n{bold}[ CACHE ZONES ]{reset}");
        for zone in &snapshot.cache_zones {
            let ratio = zone
                .hit_rate_pct
                .map_or_else(|| "n/a".to_owned(), |pct| format!("{pct:.1}%"));
            let _ = writeln!(
                out,
                "  {:<18} hits={}  misses={}  hit_rate={ratio}",
                truncate_cell(&zone.name, 18),
                format_count(zone.hits),
                format_count(zone.misses),
            );
        }
    }

    // TLS Certificates & Expiry Warnings
    let _ = writeln!(out, "\n{bold}[ TLS CERTIFICATES & EXPIRY ]{reset}");
    let expiring: Vec<&TopCertSummary> = snapshot
        .certs
        .iter()
        .filter(|c| c.days_remaining <= 30)
        .collect();
    if snapshot.loaded_certs_count == 0 && snapshot.certs.is_empty() {
        let _ = writeln!(out, "  {dim}(no TLS certificates loaded){reset}");
    } else if expiring.is_empty() {
        let _ = writeln!(
            out,
            "  Loaded: {}  |  {green}All certificates healthy (>30 days remaining){reset}",
            snapshot.loaded_certs_count
        );
    } else {
        let _ = writeln!(
            out,
            "  Loaded: {}  |  {yellow}Warnings: {} certificate(s) expiring within 30 days{reset}",
            snapshot.loaded_certs_count,
            expiring.len()
        );
        for cert in expiring {
            let (sev_color, sev_label) = if cert.days_remaining < 0 {
                (red, "EXPIRED")
            } else if cert.days_remaining <= 14 {
                (red, "CRITICAL")
            } else {
                (yellow, "WARN")
            };
            let domain_label = if cert.domains.is_empty() {
                "<unnamed>".to_owned()
            } else {
                cert.domains.join(",")
            };
            let _ = writeln!(
                out,
                "  {sev_color}{:<9}{reset} {:<26} {} days left  (expires {}, {})",
                sev_label,
                truncate_cell(&domain_label, 26),
                cert.days_remaining,
                cert.not_after,
                cert.source
            );
        }
    }

    out
}

async fn enrich_legacy_snapshot(snapshot: &mut TopStatsSnapshot, client: &AdminClient) {
    if snapshot.uptime_secs.is_none()
        && let Ok(resp) = client.get("/v1/health").await
        && resp.is_success()
        && let Ok(val) = serde_json::from_str::<Value>(&resp.body)
    {
        snapshot.uptime_secs = json_u64(&val, &["uptime_secs", "uptime_seconds", "uptime"]);
    }

    if snapshot.upstreams.is_empty()
        && let Ok(resp) = client.get("/v1/upstreams").await
        && resp.is_success()
        && let Ok(val) = serde_json::from_str::<Value>(&resp.body)
    {
        snapshot.upstreams = parse_upstream_groups(val.get("upstreams"));
    }

    if snapshot.waf.default_mode.is_none()
        && let Ok(resp) = client.get("/v1/waf/status").await
        && resp.is_success()
        && let Ok(val) = serde_json::from_str::<Value>(&resp.body)
    {
        snapshot.waf.default_mode = json_str(&val, &["default_mode", "mode"]);
        snapshot.waf.ruleset = json_str(&val, &["ruleset"]);
        if let Some(bans) = json_u64(&val, &["active_bans"]).and_then(|n| usize::try_from(n).ok()) {
            snapshot.waf.active_bans = bans;
        }
        snapshot.waf.blocked_total = json_u64(&val, &["blocked_total"]).unwrap_or(0);
        snapshot.waf.challenged_total = json_u64(&val, &["challenged_total"]).unwrap_or(0);
    }

    if snapshot.certs.is_empty()
        && let Ok(resp) = client.get("/v1/certs").await
        && resp.is_success()
        && let Ok(val) = serde_json::from_str::<Value>(&resp.body)
    {
        snapshot.certs = parse_cert_summaries(val.get("certs"));
        snapshot.loaded_certs_count = snapshot.loaded_certs_count.max(snapshot.certs.len());
    }
}

async fn fetch_top_snapshot(
    client: &AdminClient,
    prev_sample: Option<(u64, Instant)>,
) -> Result<(TopStatsSnapshot, String, Option<(u64, Instant)>), CliError> {
    let (resp, is_legacy) = client.get_stats_with_fallback().await?;
    if !resp.is_success() {
        return Err(CliError::AdminApi(format!(
            "Admin API returned HTTP {}: {}",
            resp.status,
            resp.body.trim()
        )));
    }
    let mut snapshot = TopStatsSnapshot::from_json_str(&resp.body, is_legacy)?;
    if is_legacy {
        enrich_legacy_snapshot(&mut snapshot, client).await;
    }

    let now = Instant::now();
    let next_sample = snapshot.total_requests.map(|reqs| (reqs, now));
    if snapshot.rps.is_none()
        && let (Some(curr_reqs), Some((prev_reqs, prev_ts))) =
            (snapshot.total_requests, prev_sample)
    {
        let elapsed = now.saturating_duration_since(prev_ts).as_secs_f64();
        if elapsed > 0.05 {
            let delta = curr_reqs.saturating_sub(prev_reqs);
            let computed_rps = u64_to_f64(delta) / elapsed;
            snapshot.rps = Some(computed_rps);
        }
    }

    Ok((snapshot, resp.body, next_sample))
}

/// Maximum bearer token file / stdin length accepted by `nginora top`.
const MAX_TOP_TOKEN_BYTES: usize = 4096;

/// Reads a bearer token from `--token-file` (verifying non-symlink regular file with no group/world
/// permissions `mode & 0o077 == 0`), `--token -` (stdin), or deprecated `--token <BEARER>`
/// (emitting a deprecation warning to `stderr` only) (`NGN-AUDIT-059`).
pub fn resolve_top_bearer_token(args: &TopArgs) -> Result<Option<Zeroizing<String>>, CliError> {
    if let Some(path) = &args.token_file {
        return read_token_file_0600(path).map(Some);
    }
    let Some(raw) = &args.token else {
        return Ok(None);
    };
    if raw == "-" {
        let mut buf = Zeroizing::new(Vec::new());
        io::stdin()
            .lock()
            .take((MAX_TOP_TOKEN_BYTES as u64).saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|e| CliError::Io(format!("failed to read token from stdin: {e}")))?;
        if buf.len() > MAX_TOP_TOKEN_BYTES {
            return Err(CliError::Validation(format!(
                "stdin bearer token exceeds maximum {MAX_TOP_TOKEN_BYTES} bytes"
            )));
        }
        let s = String::from_utf8(std::mem::take(&mut *buf)).map_err(|_| {
            CliError::Validation("stdin bearer token must be valid UTF-8".to_owned())
        })?;
        let trimmed = Zeroizing::new(s.trim_end_matches(['\r', '\n']).to_owned());
        if trimmed.is_empty() {
            return Err(CliError::Validation(
                "stdin bearer token cannot be empty".to_owned(),
            ));
        }
        return Ok(Some(trimmed));
    }

    eprintln!(
        "warning: `--token <BEARER>` exposes secrets via process arguments (ps); prefer `--token-file <PATH>`, `--token -`, or `NGINORA_ADMIN_TOKEN`"
    );
    Ok(Some(Zeroizing::new(raw.clone())))
}

fn read_token_file_0600(path: &Path) -> Result<Zeroizing<String>, CliError> {
    let lmeta = fs::symlink_metadata(path).map_err(|e| {
        CliError::Io(format!(
            "failed to stat --token-file '{}': {e}",
            path.display()
        ))
    })?;
    if lmeta.file_type().is_symlink() || !lmeta.is_file() {
        return Err(CliError::Validation(format!(
            "--token-file '{}' must be a non-symlink regular file",
            path.display()
        )));
    }

    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(nix::libc::O_NOFOLLOW);
    }
    let file = opts.open(path).map_err(|e| {
        CliError::Io(format!(
            "failed to open --token-file '{}': {e}",
            path.display()
        ))
    })?;
    let meta = file.metadata().map_err(|e| {
        CliError::Io(format!(
            "failed to inspect --token-file '{}': {e}",
            path.display()
        ))
    })?;
    if !meta.is_file() {
        return Err(CliError::Validation(format!(
            "--token-file '{}' is not a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o7777;
        if (mode & 0o077) != 0 {
            return Err(CliError::Validation(format!(
                "--token-file '{}' has overly permissive mode {:04o} (must have no group/world access, e.g. 0600)",
                path.display(),
                mode
            )));
        }
    }

    let mut buf = Zeroizing::new(Vec::new());
    file.take((MAX_TOP_TOKEN_BYTES as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| {
            CliError::Io(format!(
                "failed to read --token-file '{}': {e}",
                path.display()
            ))
        })?;
    if buf.len() > MAX_TOP_TOKEN_BYTES {
        return Err(CliError::Validation(format!(
            "--token-file '{}' exceeds maximum {MAX_TOP_TOKEN_BYTES} bytes",
            path.display()
        )));
    }
    let raw = String::from_utf8(std::mem::take(&mut *buf)).map_err(|_| {
        CliError::Validation(format!(
            "--token-file '{}' must contain valid UTF-8",
            path.display()
        ))
    })?;
    let trimmed = Zeroizing::new(raw.trim_end_matches(['\r', '\n']).to_owned());
    if trimmed.is_empty() {
        return Err(CliError::Validation(format!(
            "--token-file '{}' cannot be empty",
            path.display()
        )));
    }
    Ok(trimmed)
}

/// Executes `nginora top [--admin-sock <path>] [--admin-url <url>] [--token-file <path>] [--token <bearer>] [--interval <ms>] [--once] [--json]`.
pub async fn execute_top<W: Write>(
    cli: &Cli,
    args: &TopArgs,
    stdout: &mut W,
) -> Result<(), CliError> {
    let use_color = io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    execute_top_with_color(cli, args, stdout, use_color).await
}

/// Executes `nginora top` with explicit ANSI color enablement (`use_color`).
pub async fn execute_top_with_color<W: Write>(
    cli: &Cli,
    args: &TopArgs,
    stdout: &mut W,
    use_color: bool,
) -> Result<(), CliError> {
    let conf_path = cli.resolved_config_path();
    let cfg_opt = load_and_validate_blocking(
        &conf_path,
        &cli.prefix,
        cli.global_directives.as_deref(),
        false,
    )
    .ok()
    .map(|o| o.config);

    let endpoint = resolve_top_endpoint(cli, args, cfg_opt.as_ref())?;
    let endpoint_label = format_endpoint_label(&endpoint);
    let mut client = AdminClient::new(endpoint);
    if let Some(tok) = resolve_top_bearer_token(args)? {
        client = client.with_bearer_token(Some(tok.as_str().to_owned()));
    }

    if args.json {
        let (resp, _is_legacy) = client.get_stats_with_fallback().await?;
        if !resp.is_success() {
            return Err(CliError::AdminApi(format!(
                "Admin API returned HTTP {}: {}",
                resp.status,
                resp.body.trim()
            )));
        }
        writeln!(stdout, "{}", resp.body.trim()).map_err(|e| CliError::Io(e.to_string()))?;
        stdout.flush().map_err(|e| CliError::Io(e.to_string()))?;
        return Ok(());
    }

    let interval_ms = args.interval_ms.max(100);

    if args.once {
        let (snapshot, _raw, _next) = fetch_top_snapshot(&client, None).await?;
        let frame = render_top_frame(&snapshot, &endpoint_label, interval_ms, use_color);
        write!(stdout, "{frame}").map_err(|e| CliError::Io(e.to_string()))?;
        stdout.flush().map_err(|e| CliError::Io(e.to_string()))?;
        return Ok(());
    }

    let interval = Duration::from_millis(interval_ms);
    let mut prev_sample: Option<(u64, Instant)> = None;
    if use_color {
        let _ = write!(stdout, "\x1b[?25l");
    }

    let loop_res: Result<(), CliError> = loop {
        match fetch_top_snapshot(&client, prev_sample).await {
            Ok((snapshot, _raw, next_sample)) => {
                prev_sample = next_sample;
                let frame = render_top_frame(&snapshot, &endpoint_label, interval_ms, use_color);
                if use_color && let Err(err) = write!(stdout, "\x1b[2J\x1b[H") {
                    break Err(CliError::Io(err.to_string()));
                }
                if let Err(err) = write!(stdout, "{frame}") {
                    break Err(CliError::Io(err.to_string()));
                }
                if let Err(err) = stdout.flush() {
                    break Err(CliError::Io(err.to_string()));
                }
            }
            Err(err) => break Err(err),
        }

        tokio::select! {
            ctrl_c = tokio::signal::ctrl_c() => {
                let _ = ctrl_c;
                break Ok(());
            }
            () = tokio::time::sleep(interval) => {}
        }
    };

    if use_color {
        let _ = writeln!(stdout, "\x1b[?25h");
        let _ = stdout.flush();
    }

    loop_res
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UnixListener};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn render_top_frame_displays_all_sections_and_tls_expiry_warnings() -> TestResult {
        let stats_json = r#"{
            "version": "0.2.0",
            "pingora_version": "0.9.1",
            "pid": 12345,
            "epoch": 7,
            "uptime_secs": 93784,
            "tls_backend": "openssl",
            "listeners": ["0.0.0.0:443"],
            "active_connections": 42,
            "accepted_connections": 12840,
            "total_requests": 184920,
            "rps": 312.5,
            "status_codes": {"2xx": 180100, "3xx": 1200, "4xx": 3500, "5xx": 120},
            "upstreams": [
                {
                    "name": "api_backend",
                    "algorithm": "ewma",
                    "servers": [
                        {
                            "addr": "10.0.1.10:8080",
                            "weight": 2,
                            "state": "active",
                            "health": "healthy",
                            "active_connections": 18,
                            "backup": false,
                            "last_check_latency_ms": 4.2
                        },
                        {
                            "addr": "10.0.1.11:8080",
                            "weight": 1,
                            "state": "drain",
                            "health": "unhealthy",
                            "active_connections": 2,
                            "backup": true,
                            "last_check_latency_ms": 25.0
                        }
                    ]
                }
            ],
            "waf": {
                "default_mode": "block",
                "ruleset": "owasp-crs",
                "active_bans": 3,
                "blocked_total": 19,
                "challenged_total": 4,
                "rate_limited_total": 27
            },
            "cache_zones": [
                {"name": "edge_cache", "hits": 900, "misses": 100}
            ],
            "certs": [
                {
                    "domains": ["api.example.com"],
                    "issuer": "Let's Encrypt",
                    "not_after": "2026-12-21T00:00:00Z",
                    "source": "acme",
                    "days_remaining": 7
                },
                {
                    "domains": ["old.example.com"],
                    "issuer": "Self",
                    "not_after": "2026-12-01T00:00:00Z",
                    "source": "file",
                    "days_remaining": -2
                }
            ]
        }"#;

        let snap = TopStatsSnapshot::from_json_str(stats_json, false)?;
        let plain = render_top_frame(&snap, "unix:/run/nginora/admin.sock", 1000, false);

        assert!(plain.contains("NGINORA TOP  v0.2.0 (pingora/0.9.1)"));
        assert!(plain.contains("Epoch: 7"));
        assert!(plain.contains("PID: 12345"));
        assert!(plain.contains("Uptime: 1d 02h 03m 04s"));
        assert!(plain.contains("Active Conns: 42"));
        assert!(plain.contains("Accepted: 12,840"));
        assert!(plain.contains("Total Reqs: 184,920"));
        assert!(plain.contains("RPS: 312.5/s"));
        assert!(plain.contains("2xx=180,100"));
        assert!(plain.contains("5xx=120"));
        assert!(plain.contains("api_backend"));
        assert!(plain.contains("10.0.1.10:8080"));
        assert!(plain.contains("healthy"));
        assert!(plain.contains("4.2ms"));
        assert!(plain.contains("10.0.1.11:8080"));
        assert!(plain.contains("drain"));
        assert!(plain.contains("Mode: block"));
        assert!(plain.contains("Active Bans: 3"));
        assert!(plain.contains("Blocked: 19"));
        assert!(plain.contains("Rate-Limited: 27"));
        assert!(plain.contains("edge_cache"));
        assert!(plain.contains("hit_rate=90.0%"));
        assert!(plain.contains("CRITICAL  api.example.com"));
        assert!(plain.contains("EXPIRED   old.example.com"));

        let colored = render_top_frame(&snap, "unix:/run/nginora/admin.sock", 1000, true);
        assert!(colored.contains("\x1b[1;36mNGINORA TOP\x1b[0m"));
        assert!(colored.contains("\x1b[1;31mEXPIRED"));

        // Also verify nested `nginora-admin` StatsResponse schema (`connections`, `requests.status_buckets`, `hit_rate: 0.85`)
        let nested_stats_json = r#"{
            "uptime_secs": 3600,
            "epoch": 11,
            "tls_backend": "rustls",
            "connections": {"active": 15, "accepted": 900},
            "requests": {
                "total": 4200,
                "rps": 75.0,
                "status_buckets": {"status_2xx": 4000, "status_3xx": 50, "status_4xx": 140, "status_5xx": 10, "other": 0}
            },
            "upstreams": [],
            "waf": {"mode": "detect_only", "ruleset": "owasp-crs", "active_bans": 0, "blocked_total": 3, "challenged_total": 1, "rate_limited_total": 8},
            "cache_zones": [{"name": "assets", "hits": 85, "misses": 15, "hit_rate": 0.85}],
            "certs": []
        }"#;
        let nested_snap = TopStatsSnapshot::from_json_str(nested_stats_json, false)?;
        let nested_frame = render_top_frame(&nested_snap, "http://127.0.0.1:9090", 1000, false);
        assert!(nested_frame.contains("Epoch: 11"));
        assert!(nested_frame.contains("Active Conns: 15"));
        assert!(nested_frame.contains("Accepted: 900"));
        assert!(nested_frame.contains("Total Reqs: 4,200"));
        assert!(nested_frame.contains("RPS: 75.0/s"));
        assert!(nested_frame.contains("2xx=4,000"));
        assert!(nested_frame.contains("5xx=10"));
        assert!(nested_frame.contains("Mode: detect_only"));
        assert!(nested_frame.contains("hit_rate=85.0%"));

        Ok(())
    }

    #[tokio::test]
    async fn execute_top_once_and_json_over_mock_uds_with_status_fallback() -> TestResult {
        let dir = tempfile::Builder::new()
            .prefix("ngn-top-")
            .tempdir_in("/tmp")?;
        let sock_path = dir.path().join("admin.sock");
        let conf_path = dir.path().join("nginora.conf");
        fs::write(&conf_path, "")?;

        let stats_payload = r#"{"version":"0.1.1","pingora_version":"0.9.1","pid":777,"epoch":3,"uptime_secs":120,"tls_backend":"openssl","active_connections":9,"accepted_connections":55,"total_requests":400,"rps":12.3,"status_codes":{"2xx":390,"3xx":2,"4xx":7,"5xx":1},"upstreams":[],"waf":{"default_mode":"block","ruleset":"owasp-crs","active_bans":1,"blocked_total":2,"challenged_total":0,"rate_limited_total":5},"certs":[]}"#;
        let legacy_status_payload = r#"{"pid":888,"version":"0.1.0","pingora_version":"0.9.1","tls_backend":"openssl","epoch":2,"active_connections":4,"listeners":["0.0.0.0:80"],"loaded_certs":1,"overlay_bans":2,"overlay_upstream_overrides":0}"#;

        match UnixListener::bind(&sock_path) {
            Ok(listener) => {
                let server = tokio::spawn(async move {
                    // Request 1: --json hits /v1/stats (200)
                    // Request 2: --once hits /v1/stats (404) -> falls back to /v1/status (200)
                    //            plus optional enrichment calls (/v1/health, /v1/upstreams, /v1/waf/status, /v1/certs)
                    for step in 0..6 {
                        let Ok((mut stream, _)) = listener.accept().await else {
                            break;
                        };
                        let mut buf = [0_u8; 2048];
                        let n = stream.read(&mut buf).await.unwrap_or(0);
                        let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                        let (status, reason, body) = if step == 0 && req.contains("GET /v1/stats ")
                        {
                            (200, "OK", stats_payload)
                        } else if req.contains("GET /v1/stats ") {
                            (404, "Not Found", "{\"error\":\"not found\"}")
                        } else if req.contains("GET /v1/status ") {
                            (200, "OK", legacy_status_payload)
                        } else {
                            (404, "Not Found", "{}")
                        };
                        let wire = format!(
                            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(wire.as_bytes()).await;
                        let _ = stream.shutdown().await;
                    }
                });

                let cli = Cli::try_parse_iter(["nginora", "-c", &conf_path.to_string_lossy()])?;

                // 1. `--json` against `/v1/stats`
                let mut json_out = Vec::new();
                match execute_top(
                    &cli,
                    &TopArgs {
                        admin_sock: Some(sock_path.clone()),
                        admin_url: None,
                        token: Some("top-secret-tok".to_owned()),
                        token_file: None,
                        interval_ms: 500,
                        once: false,
                        json: true,
                    },
                    &mut json_out,
                )
                .await
                {
                    Ok(()) => {}
                    Err(CliError::AdminApi(ref msg)) if msg.contains("Operation not permitted") => {
                        server.abort();
                        return Ok(());
                    }
                    Err(err) => {
                        server.abort();
                        return Err(err.into());
                    }
                }
                let json_str = String::from_utf8(json_out)?;
                assert_eq!(json_str.trim(), stats_payload);

                // 2. `--once` falling back from `/v1/stats` (404) to `/v1/status` (200)
                let mut once_out = Vec::new();
                execute_top_with_color(
                    &cli,
                    &TopArgs {
                        admin_sock: Some(sock_path),
                        admin_url: None,
                        token: None,
                        token_file: None,
                        interval_ms: 500,
                        once: true,
                        json: false,
                    },
                    &mut once_out,
                    false,
                )
                .await?;
                let rendered = String::from_utf8(once_out)?;
                assert!(rendered.contains("NGINORA TOP  v0.1.0"));
                assert!(rendered.contains("Epoch: 2"));
                assert!(rendered.contains("PID: 888"));
                assert!(rendered.contains("[legacy /v1/status]"));
                assert!(rendered.contains("Active Conns: 4"));
                assert!(rendered.contains("Active Bans: 2"));

                server.await?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                // Fallback to loopback TCP in restricted AF_UNIX sandboxes
                let listener = match TcpListener::bind("127.0.0.1:0").await {
                    Ok(l) => l,
                    Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return Ok(()),
                    Err(e) => return Err(e.into()),
                };
                let addr = listener.local_addr()?.to_string();
                let server = tokio::spawn(async move {
                    if let Ok((mut stream, _)) = listener.accept().await {
                        let mut buf = [0_u8; 1024];
                        let _ = stream.read(&mut buf).await;
                        let wire = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{stats_payload}",
                            stats_payload.len()
                        );
                        let _ = stream.write_all(wire.as_bytes()).await;
                        let _ = stream.shutdown().await;
                    }
                });
                let cli = Cli::try_parse_iter(["nginora", "-c", &conf_path.to_string_lossy()])?;
                let mut out = Vec::new();
                execute_top_with_color(
                    &cli,
                    &TopArgs {
                        admin_sock: None,
                        admin_url: Some(format!("http://{addr}")),
                        token: None,
                        token_file: None,
                        interval_ms: 1000,
                        once: true,
                        json: false,
                    },
                    &mut out,
                    false,
                )
                .await?;
                let rendered = String::from_utf8(out)?;
                assert!(rendered.contains("NGINORA TOP  v0.1.1"));
                server.await?;
            }
            Err(err) => return Err(err.into()),
        }

        Ok(())
    }
}
