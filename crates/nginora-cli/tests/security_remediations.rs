#![forbid(unsafe_code)]

//! Security regression tests for `nginora-cli` covering all 12 Wave 3C white-box security findings:
//! `NGN-SEC-012`, `NGN-SEC-014`, `NGN-SEC-015`, `NGN-SEC-031`, `NGN-SEC-032`, `NGN-SEC-037`,
//! `NGN-SEC-041`, `NGN-SEC-042`, `NGN-SEC-051`, `NGN-SEC-053`, `NGN-SEC-054`, and `NGN-SEC-061`.

use std::fs;
use std::net::IpAddr;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use nginora_acme::{AcmeKeyType, Http01ChallengeMap, sign_mock_certificate_chain};
use nginora_admin::{
    ActorIdentity, AdminApiConfig, CertUploadRequest, ControlPlaneCoordinator, CreateWafBanRequest,
    PatchWafModeRequest, RuntimeHooks, spawn_isolated_admin_runtime,
};
use nginora_ast::{FileId, SourceSpan};
use nginora_cli::args::TopArgs;
use nginora_cli::commands::{execute_acme, execute_api, execute_reload, resolve_top_bearer_token};
use nginora_cli::diagnostics::{
    redact_conf_line, render_diagnostics_graphical, verify_configured_cert_files,
};
use nginora_cli::{
    AcmeAction, AcmeArgs, AdminClient, AdminClientError, AdminEndpoint, ApiAction, ApiArgs, Cli,
    DefaultLogReopenHandler, OrchestratorOptions, OutputFormat, OverlayHandoff,
    PostDropPrivilegeSnapshot, ProxyAdminHooksInit, ProxyAdminRuntimeHooks, ReloadArgs, SdNotify,
    SignalAction, SignalEvent, SignalOrchestrator, apply_global_directives,
    build_pingora_server_conf, check_privilege_id_invariants,
    ensure_secure_upgrade_sock_parent_dir, load_and_validate_blocking, read_pid_file,
    remove_stale_upgrade_sock_no_follow, resolve_privilege_target, send_posix_signal,
    validate_privileged_user_policy, validate_runtime_security_paths, write_pid_file_atomic,
};
use nginora_config::{
    Diagnostic, DiagnosticCode, JsChallengeConfig, NginoraConfig, RuntimeOverlay, SecretString,
    ServerConfig, WafConfig, WafMode, WorkerProcesses,
};
use nginora_proxy::ProxyRuntimeEngine;
use nginora_telemetry::{AccessLogRecord, RequestId, TelemetryHandle};
use nginora_waf::Stage1Input;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, watch};

type TestResult = Result<(), Box<dyn std::error::Error>>;

// ============================================================================
// NGN-SEC-012 & NGN-SEC-014: Complete Fail-Closed POSIX Privilege Drop
// ============================================================================

#[test]
fn sec_012_014_privilege_drop_invariants_and_fail_closed_user_resolution() -> TestResult {
    let valid_snap = PostDropPrivilegeSnapshot {
        expected_uid: 999,
        expected_gid: 998,
        actual_ruid: 999,
        actual_euid: 999,
        actual_rgid: 998,
        actual_egid: 998,
        regained_gid0: false,
        regained_uid0: false,
    };
    // 1. Exact target UID/GID match with impossible UID/GID 0 regain succeeds.
    check_privilege_id_invariants(valid_snap)?;

    // 2. Real UID remaining 0 while effective UID dropped MUST fail closed (`NGN-SEC-014`).
    assert!(
        check_privilege_id_invariants(PostDropPrivilegeSnapshot {
            actual_ruid: 0,
            ..valid_snap
        })
        .is_err()
    );

    // 3. Real GID remaining 0 while effective GID matched MUST fail closed (`NGN-SEC-014`).
    assert!(
        check_privilege_id_invariants(PostDropPrivilegeSnapshot {
            actual_rgid: 0,
            ..valid_snap
        })
        .is_err()
    );

    // 4. Regaining UID 0 or GID 0 MUST fail closed critically (`NGN-SEC-014`).
    assert!(
        check_privilege_id_invariants(PostDropPrivilegeSnapshot {
            regained_gid0: true,
            ..valid_snap
        })
        .is_err()
    );
    assert!(
        check_privilege_id_invariants(PostDropPrivilegeSnapshot {
            regained_uid0: true,
            ..valid_snap
        })
        .is_err()
    );

    // 5. Non-existent `user`, `group`, or `admin_api.group` fails `resolve_privilege_target`.
    let mut bad_user_cfg = NginoraConfig::default();
    bad_user_cfg.main.user = Some("__nginora_nonexistent_user_sec014__".to_owned());
    assert!(resolve_privilege_target(&bad_user_cfg).is_err());

    // 6. `build_pingora_server_conf` leaves `user` & `group` None so unified fail-closed privilege
    // drop executes uniformly across BOTH `daemon on;` and `daemon off;` (`NGN-SEC-012`).
    let mut daemon_cfg = NginoraConfig::default();
    daemon_cfg.main.daemon = true;
    daemon_cfg.main.user = Some("nobody".to_owned());
    let server_conf = build_pingora_server_conf(&daemon_cfg, std::path::Path::new("/etc/nginora"));
    assert!(server_conf.daemon);
    assert!(server_conf.user.is_none());
    assert!(server_conf.group.is_none());

    Ok(())
}

// ============================================================================
// NGN-SEC-015 & NGN-SEC-042: Unified ControlPlaneCoordinator & CLI Flag Parity
// ============================================================================

#[tokio::test]
async fn sec_015_042_unified_control_plane_preserves_waf_bans_across_sighup_and_honors_cli_flags()
-> TestResult {
    let dir = TempDir::new()?;
    let inc_dir = dir.path().join("inc");
    fs::create_dir_all(&inc_dir)?;
    fs::write(
        inc_dir.join("routes.conf"),
        "location /health { return 200 \"v1\"; }\n",
    )?;

    let conf_path = dir.path().join("nginora.conf");
    fs::write(
        &conf_path,
        "http {\n    server {\n        listen 127.0.0.1:18080;\n        server_name api.example.test;\n        include inc/routes.conf;\n    }\n}\n",
    )?;

    let initial =
        load_and_validate_blocking(&conf_path, dir.path(), Some("worker_processes 2;"), true)?;
    assert_eq!(
        initial.config.main.worker_processes,
        WorkerProcesses::Count(2)
    );

    let telemetry = Arc::new(TelemetryHandle::minimal()?);
    let engine = ProxyRuntimeEngine::bootstrap(
        1,
        &initial.config,
        &RuntimeOverlay::default(),
        Arc::clone(&telemetry),
        Http01ChallengeMap::new(),
    )?;

    let (acme_tx, _acme_rx) = mpsc::channel(8);
    let hooks = Arc::new(ProxyAdminRuntimeHooks::from_init(ProxyAdminHooksInit {
        compiler: engine.compiler.clone(),
        snapshot: Arc::clone(&engine.snapshot),
        telemetry: Arc::clone(&telemetry),
        active_requests: Arc::new(AtomicU64::new(0)),
        prefix: dir.path().to_path_buf(),
        global_directives: Some("worker_processes 2;".to_owned()),
        strict: true,
        acme_manager: Arc::new(OnceLock::new()),
        acme_renew_tx: acme_tx,
        acme_wake: Arc::new(OnceLock::new()),
    }));

    let coordinator = Arc::new(ControlPlaneCoordinator::with_hooks_and_overlay(
        Arc::clone(&engine.snapshot),
        AdminApiConfig::default(),
        Some(conf_path.clone()),
        RuntimeOverlay::default(),
        hooks,
    ));

    let mut orch_opts = OrchestratorOptions::new(conf_path.clone(), dir.path().to_path_buf());
    orch_opts.global_directives = Some("worker_processes 2;".to_owned());
    orch_opts.strict = true;

    let orchestrator = SignalOrchestrator::with_admin_coordinator(
        orch_opts,
        Arc::clone(&coordinator),
        SdNotify::default(),
        Arc::new(AtomicBool::new(false)),
        Arc::new(DefaultLogReopenHandler),
    );

    // 1. Apply dynamic IP ban + WAF mode override via Admin API coordinator (Epoch 1 -> 2 -> 3)
    let admin_actor = ActorIdentity::local_signal("ADMIN_TEST");
    let ban_ack = coordinator
        .create_waf_ban(
            &admin_actor,
            None,
            CreateWafBanRequest {
                cidr: "203.0.113.99/32".to_owned(),
                ttl_seconds: Some(3600),
                reason: "sec-015-split-brain-regression".to_owned(),
            },
        )
        .await?;
    assert_eq!(ban_ack.epoch, 2);

    let mode_ack = coordinator
        .patch_waf_mode(
            &admin_actor,
            None,
            PatchWafModeRequest {
                scope: "http".to_owned(),
                mode: WafMode::Block,
            },
        )
        .await?;
    assert_eq!(mode_ack.epoch, 3);

    // 2. Update included route file on disk and fire SIGHUP through SignalOrchestrator (`NGN-SEC-015`)
    fs::write(
        inc_dir.join("routes.conf"),
        "location /health { return 200 \"v2\"; }\n",
    )?;
    assert!(
        orchestrator
            .process_signal_event(SignalEvent::Hangup)
            .await
            .is_none()
    );

    let post_sighup_snap = orchestrator.active_snapshot();
    assert_eq!(post_sighup_snap.epoch, 4);
    assert_eq!(
        post_sighup_snap.config.main.worker_processes,
        WorkerProcesses::Count(2),
        "-g worker_processes override must persist across reload"
    );

    // Verify dynamic IP ban 203.0.113.99/32 SURVIVED SIGHUP in compiled Stage-1 WafEngine!
    let banned_ip: IpAddr = "203.0.113.99".parse()?;
    let s1 = post_sighup_snap.waf.evaluate_stage1(&Stage1Input {
        peer_ip: banned_ip,
        is_unix_peer: false,
        real_ip_header_value: None,
        proxy_protocol_ip: None,
    });
    assert!(
        s1.early_reject.is_some(),
        "Admin API WAF IP ban must survive SIGHUP reload without split-brain wipe"
    );

    // Verify Tier-2 upgrade handoff preparation ALSO preserves the active WAF ban & mode override!
    let (_up_cfg, up_overlay, _up_diff) = coordinator.prepare_tier2_upgrade().await?;
    assert!(up_overlay.ip_bans.contains_key("203.0.113.99/32"));
    assert_eq!(
        up_overlay.waf_mode_overrides.get("http"),
        Some(&WafMode::Block)
    );

    // 3. NGN-SEC-042: Admin API `POST /v1/config/reload` (no body) honors `-p` relative includes,
    // `-g` directives, AND `--strict` warning-as-error promotion!
    fs::write(
        &conf_path,
        "http {\n    add_header X-Root \"1\";\n    server {\n        listen 127.0.0.1:18080;\n        server_name api.example.test;\n        location /wipe {\n            add_header X-Child \"2\";\n            return 200 \"x\";\n        }\n    }\n}\n",
    )?;
    let strict_err = coordinator
        .reload_config(&admin_actor, None, false, None)
        .await;
    assert!(
        strict_err.is_err(),
        "POST /v1/config/reload without body must enforce CLI --strict policy (NGN-W0201)"
    );
    assert_eq!(
        orchestrator.active_snapshot().epoch,
        4,
        "rejected --strict reload must keep Epoch 4 active"
    );

    Ok(())
}

// ============================================================================
// NGN-SEC-031: Symlink & Permission Hardening on Atomic PID and 0600 Overlay
// ============================================================================

#[test]
fn sec_031_atomic_pid_and_overlay_reject_symlinks_and_insecure_permissions() -> TestResult {
    let dir = TempDir::new()?;
    let victim_file = dir.path().join("victim.txt");
    fs::write(&victim_file, "DO_NOT_OVERWRITE")?;
    fs::set_permissions(&victim_file, fs::Permissions::from_mode(0o600))?;

    // 1. Symlink at PID path must be rejected without touching victim_file
    let symlink_pid = dir.path().join("nginora.pid");
    symlink(&victim_file, &symlink_pid)?;
    assert!(write_pid_file_atomic(&symlink_pid, 12345).is_err());
    assert_eq!(fs::read_to_string(&victim_file)?, "DO_NOT_OVERWRITE");

    // 2. Symlink at RuntimeOverlay path must be rejected by both write_atomic_0600 and load_optional
    let symlink_overlay = dir.path().join("upgrade-overlay.json");
    symlink(&victim_file, &symlink_overlay)?;
    assert!(
        OverlayHandoff::write_atomic_0600(&symlink_overlay, &RuntimeOverlay::default()).is_err()
    );
    assert!(OverlayHandoff::load_optional(&symlink_overlay, false).is_err());
    assert_eq!(fs::read_to_string(&victim_file)?, "DO_NOT_OVERWRITE");

    // 3. Regular overlay file with group/world-readable mode (`0644`) must be rejected by load_optional
    let insecure_overlay = dir.path().join("insecure-overlay.json");
    OverlayHandoff::write_atomic_0600(&insecure_overlay, &RuntimeOverlay::default())?;
    fs::set_permissions(&insecure_overlay, fs::Permissions::from_mode(0o644))?;
    assert!(
        OverlayHandoff::load_optional(&insecure_overlay, false).is_err(),
        "0644 overlay file must be rejected"
    );

    // Restoring strict `0600` allows clean loading
    fs::set_permissions(&insecure_overlay, fs::Permissions::from_mode(0o600))?;
    assert!(OverlayHandoff::load_optional(&insecure_overlay, true)?.is_some());

    Ok(())
}

// ============================================================================
// NGN-SEC-032: No CWD Config Hijacking, `-g` Block/Include Guard, World-Writable Dir & `--strict`
// ============================================================================

#[test]
fn sec_032_no_cwd_config_hijack_strict_tier2_args_and_world_writable_dir_rejection() -> TestResult {
    // 1. Omitted `-c` resolves strictly to `/etc/nginora/nginora.conf` (never `./examples/nginora.conf`)
    let cli_default = Cli::try_parse_iter(["nginora", "-t"])?;
    assert_eq!(
        cli_default.resolved_config_path(),
        PathBuf::from("/etc/nginora/nginora.conf")
    );

    // Relative `-c examples/nginora.conf` resolves strictly under `-p`, ignoring CWD `examples/nginora.conf`!
    let cli_rel = Cli::try_parse_iter([
        "nginora",
        "-t",
        "-p",
        "/srv/nginora",
        "-c",
        "examples/nginora.conf",
    ])?;
    assert_eq!(
        cli_rel.resolved_config_path(),
        PathBuf::from("/srv/nginora/examples/nginora.conf")
    );

    // 2. `-g` rejects `include` and block directives (`http {}` / `admin_api {}`)
    let mut cfg = NginoraConfig::default();
    assert!(apply_global_directives(&mut cfg, "include /etc/passwd;").is_err());
    assert!(apply_global_directives(&mut cfg, "http { server { listen 80; } }").is_err());
    assert!(apply_global_directives(&mut cfg, "admin_api { listen 0.0.0.0:9443; }").is_err());

    // 3. World-writable parent directory (`0o777` / `0o1777`) rejected for `upgrade_sock` and `pid`
    let dir = TempDir::new()?;
    let world_writable = dir.path().join("world_tmp");
    fs::create_dir(&world_writable)?;
    fs::set_permissions(&world_writable, fs::Permissions::from_mode(0o777))?;

    let mut ww_cfg = NginoraConfig::default();
    ww_cfg.main.pid = world_writable
        .join("nginora.pid")
        .to_string_lossy()
        .into_owned();
    ww_cfg.main.upgrade_sock = world_writable
        .join("upgrade.sock")
        .to_string_lossy()
        .into_owned();

    let diags = validate_runtime_security_paths(&ww_cfg, dir.path());
    assert!(
        diags.len() >= 2,
        "both world-writable pid and upgrade_sock parent directories must fail validation"
    );
    assert!(write_pid_file_atomic(&world_writable.join("nginora.pid"), 12345).is_err());
    assert!(
        OverlayHandoff::write_atomic_0600(
            &world_writable.join("upgrade-overlay.json"),
            &RuntimeOverlay::default()
        )
        .is_err()
    );

    // 4. Tier-2 upgrade child arguments preserve `--strict`
    let conf_path = dir.path().join("nginora.conf");
    fs::write(&conf_path, "")?;
    let mut opts = OrchestratorOptions::new(conf_path, dir.path().to_path_buf());
    opts.strict = true;
    opts.global_directives = Some("worker_processes 2;".to_owned());
    let orch = SignalOrchestrator::bootstrap(
        opts,
        NginoraConfig::default(),
        RuntimeOverlay::default(),
        SdNotify::default(),
        Arc::new(AtomicBool::new(false)),
    )?;
    let args = orch.build_tier2_upgrade_args();
    assert!(
        args.iter().any(|a| a == "--strict"),
        "Tier-2 upgrade spawn args must forward --strict"
    );

    Ok(())
}

// ============================================================================
// NGN-SEC-041: Safe PID File Bounds (`> 1`, Non-Self, Non-Symlink, `<= 64`B)
// ============================================================================

#[test]
fn sec_041_read_pid_file_and_send_signal_reject_unsafe_pids_symlinks_and_oversized_files()
-> TestResult {
    let dir = TempDir::new()?;
    let pid_path = dir.path().join("test.pid");

    for bad_content in [
        "0\n".to_owned(),
        "-1\n".to_owned(),
        "-999\n".to_owned(),
        "1\n".to_owned(),
        format!("{}\n", std::process::id()),
        format!("{}\n", "9".repeat(70)),
    ] {
        fs::write(&pid_path, bad_content.as_bytes())?;
        assert!(
            read_pid_file(&pid_path).is_err(),
            "read_pid_file must reject unsafe payload: {bad_content:?}"
        );
    }

    // Symlinked PID file targeting a valid PID must still be rejected
    fs::write(&pid_path, "42424\n")?;
    assert_eq!(read_pid_file(&pid_path)?, 42424);
    let sym_pid = dir.path().join("sym.pid");
    symlink(&pid_path, &sym_pid)?;
    assert!(read_pid_file(&sym_pid).is_err());

    // send_posix_signal rejects 0, -1, 1, and self-PID before calling kill()
    let self_pid = i32::try_from(std::process::id())?;
    for unsafe_pid in [0, -1, 1, self_pid] {
        assert!(send_posix_signal(unsafe_pid, SignalAction::Reload).is_err());
    }

    Ok(())
}

// ============================================================================
// NGN-SEC-051: `AdminClient` Secret Redaction, Cleartext Guard, CRLF & Framing
// ============================================================================

#[tokio::test]
async fn sec_051_admin_client_redacts_debug_blocks_cleartext_remote_token_crlf_and_smuggling()
-> TestResult {
    // 1. Debug formatting redacts Bearer token via SecretString
    let remote_http_client = AdminClient::new(AdminEndpoint::parse(
        "http://198.51.100.25:9443",
        std::path::Path::new("/etc/nginora"),
    ))
    .with_bearer_token(Some("ngn_live_super_secret_token_999".to_owned()));

    let debug_repr = format!("{remote_http_client:?}");
    assert!(debug_repr.contains("[REDACTED]"));
    assert!(!debug_repr.contains("ngn_live_super_secret_token_999"));

    // 2. `https://` parses to `AdminEndpoint::Https`
    assert_eq!(
        AdminEndpoint::parse(
            "https://admin.example.com:9443/",
            std::path::Path::new("/etc/nginora")
        ),
        AdminEndpoint::Https("https://admin.example.com:9443".to_owned())
    );

    // 3. Refuses cleartext Bearer token transmission to non-loopback TCP
    let (mut c_remote, _s_remote) = tokio::io::duplex(1024);
    let cleartext_err = remote_http_client
        .request_over_io(&mut c_remote, "GET", "/v1/status", None)
        .await;
    assert!(matches!(cleartext_err, Err(AdminClientError::Protocol(_))));

    // 4. Rejects CRLF / whitespace / backslash injection in path and token
    let uds_client = AdminClient::new(AdminEndpoint::Unix(PathBuf::from(
        "/run/nginora/admin.sock",
    )))
    .with_bearer_token(Some("good-token".to_owned()));
    let (mut c_crlf, _s_crlf) = tokio::io::duplex(1024);
    assert!(
        uds_client
            .request_over_io(
                &mut c_crlf,
                "GET",
                "/v1/status HTTP/1.1\r\nX-Injected: 1",
                None
            )
            .await
            .is_err()
    );

    let bad_tok_client = AdminClient::new(AdminEndpoint::Unix(PathBuf::from(
        "/run/nginora/admin.sock",
    )))
    .with_bearer_token(Some("tok\r\nX-Evil: 1".to_owned()));
    let (mut c_bad_tok, _s_bad_tok) = tokio::io::duplex(1024);
    assert!(
        bad_tok_client
            .request_over_io(&mut c_bad_tok, "GET", "/v1/status", None)
            .await
            .is_err()
    );

    // CLI `--domain` injection rejected before Admin API call
    let dir = TempDir::new()?;
    let conf_path = dir.path().join("empty.conf");
    fs::write(&conf_path, "")?;
    let cli = Cli::try_parse_iter([
        "nginora",
        "-c",
        &conf_path.to_string_lossy(),
        "--admin-endpoint",
        "http://127.0.0.1:9443",
    ])?;
    let mut out = Vec::new();
    let bad_domain_res = execute_acme(
        &cli,
        &AcmeArgs {
            action: AcmeAction::Renew {
                domain: Some("evil.com/../../v1/config/reload\r\n".to_owned()),
                format: OutputFormat::Json,
            },
        },
        &mut out,
    )
    .await;
    assert!(bad_domain_res.is_err());

    // 5. Rejects mixed Transfer-Encoding + Content-Length response smuggling
    {
        let (mut client_io, mut server_io) = tokio::io::duplex(2048);
        tokio::spawn(async move {
            let mut req_buf = [0_u8; 512];
            let _ = server_io.read(&mut req_buf).await;
            let smuggled = concat!(
                "HTTP/1.1 200 OK\r\n",
                "Transfer-Encoding: chunked\r\n",
                "Content-Length: 2\r\n\r\n",
                "2\r\n{}\r\n0\r\n\r\n"
            );
            let _ = server_io.write_all(smuggled.as_bytes()).await;
            let _ = server_io.shutdown().await;
        });
        assert!(
            uds_client
                .request_over_io(&mut client_io, "GET", "/v1/status", None)
                .await
                .is_err()
        );
    }

    // 6. Rejects truncated chunked response missing `0\r\n\r\n` terminator
    {
        let (mut client_io, mut server_io) = tokio::io::duplex(2048);
        tokio::spawn(async move {
            let mut req_buf = [0_u8; 512];
            let _ = server_io.read(&mut req_buf).await;
            let truncated = concat!(
                "HTTP/1.1 200 OK\r\n",
                "Transfer-Encoding: chunked\r\n\r\n",
                "4\r\n{\"a\""
            );
            let _ = server_io.write_all(truncated.as_bytes()).await;
            let _ = server_io.shutdown().await;
        });
        assert!(
            uds_client
                .request_over_io(&mut client_io, "GET", "/v1/status", None)
                .await
                .is_err()
        );
    }

    Ok(())
}

// ============================================================================
// NGN-SEC-053 & NGN-SEC-054: Inline-Comment/Snippet Redaction & 0600 Key Checks
// ============================================================================

#[test]
fn sec_053_054_inline_comment_redaction_miette_source_masking_and_0600_key_enforcement()
-> TestResult {
    // 1. NGN-SEC-053: Trailing `# comment` after `;` no longer bypasses `redact_conf_line`
    let redacted = redact_conf_line("    bearer_token \"ultra_secret_token_1\"; # trailing note");
    assert!(redacted.contains("\"[REDACTED]\""));
    assert!(!redacted.contains("ultra_secret_token_1"));

    let redacted_multi =
        redact_conf_line("  bearer_token tok_alpha tok_beta; # multi-token inline comment");
    assert!(redacted_multi.contains("\"[REDACTED]\""));
    assert!(!redacted_multi.contains("tok_alpha"));
    assert!(!redacted_multi.contains("tok_beta"));

    let redacted_redis = redact_conf_line(
        "    rate_limit_backend \"redis://:redis_pw_99@127.0.0.1:6379/0\" fail_closed; # redis",
    );
    assert!(redacted_redis.contains("\"[REDACTED]\" fail_closed;"));
    assert!(!redacted_redis.contains("redis_pw_99"));

    // 2. NGN-SEC-053: `render_diagnostics_graphical` masks adjacent secret directives in snippets
    let raw_conf = concat!(
        "admin_api {\n",
        "    bearer_token \"adjacent_plaintext_secret_abc\";\n",
        "    listen 127.0.0.1:9443;\n",
        "}\n"
    );
    let span_offset = raw_conf.find("listen").unwrap_or(0);
    let diag = Diagnostic::warning(
        DiagnosticCode::W0210,
        "sample warning near secret".to_owned(),
        Some(SourceSpan {
            file_id: FileId(0),
            offset: span_offset,
            len: 6,
            line: 3,
            col: 5,
        }),
        None,
    );
    let rendered = render_diagnostics_graphical("test.conf", Some(raw_conf), &[diag]);
    assert!(
        !rendered.contains("adjacent_plaintext_secret_abc"),
        "miette graphical output must never leak adjacent plaintext secret tokens: {rendered}"
    );

    // 3. NGN-SEC-054: `verify_configured_cert_files` rejects `0644` and symlinked private keys & `secret_file`
    let dir = TempDir::new()?;
    let cert_file = dir.path().join("server.crt");
    let key_file = dir.path().join("server.key");
    let pow_secret_file = dir.path().join("pow.secret");
    fs::write(&cert_file, "CERT")?;
    fs::write(&key_file, "KEY")?;
    fs::write(&pow_secret_file, "0123456789abcdef0123456789abcdef")?;

    // Set world-readable `0644` on both key_file and pow_secret_file -> must emit 2 E0103 errors
    fs::set_permissions(&key_file, fs::Permissions::from_mode(0o644))?;
    fs::set_permissions(&pow_secret_file, fs::Permissions::from_mode(0o644))?;

    let mut cfg = NginoraConfig::default();
    cfg.http.waf = Some(WafConfig {
        js_challenge: Some(JsChallengeConfig {
            secret_file: Some(SecretString::new(pow_secret_file.to_string_lossy())),
            ..JsChallengeConfig::default()
        }),
        ..WafConfig::default()
    });
    let mut tls_srv = ServerConfig {
        server_names: vec!["tls.example.test".to_owned()],
        ..ServerConfig::default()
    };
    tls_srv.ssl.certificate = Some(cert_file.to_string_lossy().into_owned());
    tls_srv.ssl.certificate_key = Some(SecretString::new(key_file.to_string_lossy()));
    cfg.http.servers.push(tls_srv);

    let diags_0644 = verify_configured_cert_files(&cfg, dir.path());
    assert_eq!(diags_0644.len(), 2);

    // Fix permissions to `0600` -> 0 errors!
    fs::set_permissions(&key_file, fs::Permissions::from_mode(0o600))?;
    fs::set_permissions(&pow_secret_file, fs::Permissions::from_mode(0o600))?;
    assert!(verify_configured_cert_files(&cfg, dir.path()).is_empty());

    // Symlink to a `0600` key file must STILL be rejected!
    let key_symlink = dir.path().join("symlink.key");
    symlink(&key_file, &key_symlink)?;
    if let Some(first_srv) = cfg.http.servers.first_mut() {
        first_srv.ssl.certificate_key = Some(SecretString::new(key_symlink.to_string_lossy()));
    }
    assert_eq!(verify_configured_cert_files(&cfg, dir.path()).len(), 1);

    Ok(())
}

// ============================================================================
// NGN-SEC-037 & NGN-SEC-061: Uploaded Cert Persistence Across Reload + Telemetry/WAF Wiring
// ============================================================================

#[tokio::test]
async fn sec_037_061_cert_upload_survives_reload_and_telemetry_waf_hooks_wired() -> TestResult {
    let dir = TempDir::new()?;
    let access_log_path = dir.path().join("access.log");
    let conf_path = dir.path().join("nginora.conf");
    fs::write(
        &conf_path,
        format!(
            "acme {{\n    email ops@example.test;\n    challenge tls-alpn-01;\n}}\nhttp {{\n    access_log {} json;\n    waf {{ mode block; }}\n    server {{\n        listen 127.0.0.1:18443 ssl;\n        server_name secure.example.test;\n        acme on;\n        location / {{ return 200 \"ok\"; }}\n    }}\n}}\n",
            access_log_path.display()
        ),
    )?;

    let validated = load_and_validate_blocking(&conf_path, dir.path(), None, false)?;

    // 1. NGN-SEC-061: `TelemetryHandle::prepare_pre_runtime` + post-drop `activate` opens `0640`
    // disk access_log and supports `SIGUSR1` reopen!
    let (telemetry_raw, activator) = TelemetryHandle::prepare_pre_runtime(&validated.config)?;
    let telemetry = Arc::new(telemetry_raw);
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let _otlp_join = activator
        .activate(&telemetry, Some(dir.path()), shutdown_rx)
        .await?;
    assert_eq!(telemetry.active_access_log_count(), 1);

    let sample_rec = AccessLogRecord {
        request_id: RequestId::from_trusted_header("req-sec-061").ok_or("invalid request_id")?,
        status: 200,
        ..AccessLogRecord::default()
    };
    telemetry.log_access(sample_rec);
    telemetry.flush_logs().await?;
    telemetry.reopen_logs().await?;

    let log_meta = fs::symlink_metadata(&access_log_path)?;
    assert_eq!(log_meta.permissions().mode() & 0o777, 0o640);
    let log_contents = fs::read_to_string(&access_log_path)?;
    assert!(log_contents.contains("req-sec-061"));

    // 2. Wire ProxyRuntimeEngine + ProxyAdminRuntimeHooks + ControlPlaneCoordinator
    let engine = ProxyRuntimeEngine::bootstrap(
        1,
        &validated.config,
        &RuntimeOverlay::default(),
        Arc::clone(&telemetry),
        Http01ChallengeMap::new(),
    )?;

    let (acme_tx, mut acme_rx) = mpsc::channel(8);
    let hooks = Arc::new(ProxyAdminRuntimeHooks::from_init(ProxyAdminHooksInit {
        compiler: engine.compiler.clone(),
        snapshot: Arc::clone(&engine.snapshot),
        telemetry: Arc::clone(&telemetry),
        active_requests: Arc::new(AtomicU64::new(3)),
        prefix: dir.path().to_path_buf(),
        global_directives: None,
        strict: false,
        acme_manager: Arc::new(OnceLock::new()),
        acme_renew_tx: acme_tx,
        acme_wake: Arc::new(OnceLock::new()),
    }));

    let coordinator = ControlPlaneCoordinator::with_hooks_and_overlay(
        Arc::clone(&engine.snapshot),
        AdminApiConfig::default(),
        Some(conf_path.clone()),
        RuntimeOverlay::default(),
        Arc::clone(&hooks) as Arc<dyn RuntimeHooks>,
    );

    // 3. NGN-SEC-037: Upload valid matching X.509 PEM cert -> survives reload! Mismatched key -> 422!
    let issued_a = sign_mock_certificate_chain(
        &["secure.example.test".to_owned()],
        AcmeKeyType::EcdsaP256,
        Duration::from_secs(30 * 86_400),
        "Nginora Test CA",
    )?;
    let issued_b = sign_mock_certificate_chain(
        &["other.example.test".to_owned()],
        AcmeKeyType::EcdsaP256,
        Duration::from_secs(30 * 86_400),
        "Nginora Test CA",
    )?;

    let actor = ActorIdentity::local_signal("CERT_TEST");

    // Key-pair mismatch (`issued_a` cert + `issued_b` key) MUST fail validation (`422`)
    let mismatch_res = coordinator
        .upload_cert(
            &actor,
            None,
            CertUploadRequest {
                domains: vec!["secure.example.test".to_owned()],
                fullchain_pem: issued_a.fullchain_pem.clone(),
                privkey_pem: issued_b.privkey_pem.clone(),
            },
        )
        .await;
    assert!(
        mismatch_res.is_err(),
        "mismatched cert/key must fail upload"
    );

    // Valid upload succeeds AND survives `reload_from_disk_signal` (`merge_dynamic_from`)!
    let upload_ack = coordinator
        .upload_cert(
            &actor,
            None,
            CertUploadRequest {
                domains: vec!["secure.example.test".to_owned()],
                fullchain_pem: issued_a.fullchain_pem,
                privkey_pem: issued_a.privkey_pem,
            },
        )
        .await?;
    assert!(upload_ack.epoch >= 2);
    assert_eq!(coordinator.list_certs().len(), 1);

    let (reload_resp, _) = coordinator.reload_from_disk_signal().await?;
    assert!(reload_resp.epoch > upload_ack.epoch);
    let certs_after_reload = coordinator.list_certs();
    assert_eq!(
        certs_after_reload.len(),
        1,
        "API-uploaded certificate must survive config reload without being wiped"
    );
    assert_eq!(
        certs_after_reload.first().map(|c| c.source.as_str()),
        Some("api")
    );

    // 4. NGN-SEC-061: Manual ACME renewal enqueues onto live ACME worker channel, and WAF reload
    // + counters reflect active WafEngine state!
    let acme_resp = coordinator
        .renew_acme_cert(&actor, "secure.example.test")
        .await?;
    assert_eq!(acme_resp.status, "queued");
    assert_eq!(
        acme_rx.try_recv().ok().as_deref(),
        Some("secure.example.test")
    );

    let waf_reload = coordinator.reload_waf_rules(&actor, None).await?;
    assert!(waf_reload.epoch > reload_resp.epoch);

    telemetry.shutdown_logs().await?;
    Ok(())
}

#[tokio::test]
async fn execute_reload_and_api_reload_succeed_with_allow_api_config_push_off() -> TestResult {
    let dir = TempDir::new()?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o750))?;
    let sock_path = dir.path().join("admin.sock");
    let conf_path = dir.path().join("nginora.conf");
    fs::write(
        &conf_path,
        format!(
            "worker_processes 1;\n\
             admin_api {{\n\
                 listen unix:{};\n\
                 allow_api_config_push off;\n\
             }}\n\
             http {{\n\
                 server {{\n\
                     listen 127.0.0.1:18080;\n\
                     server_name reload.example.test;\n\
                     location / {{ return 200 \"ok\"; }}\n\
                 }}\n\
             }}\n",
            sock_path.display()
        ),
    )?;

    let validated = load_and_validate_blocking(&conf_path, dir.path(), None, true)?;
    let telemetry = Arc::new(TelemetryHandle::minimal()?);
    let engine = ProxyRuntimeEngine::bootstrap(
        1,
        &validated.config,
        &RuntimeOverlay::default(),
        Arc::clone(&telemetry),
        Http01ChallengeMap::new(),
    )?;

    let (acme_tx, _acme_rx) = mpsc::channel(8);
    let hooks = Arc::new(ProxyAdminRuntimeHooks::from_init(ProxyAdminHooksInit {
        compiler: engine.compiler.clone(),
        snapshot: Arc::clone(&engine.snapshot),
        telemetry,
        active_requests: Arc::new(AtomicU64::new(0)),
        prefix: dir.path().to_path_buf(),
        global_directives: None,
        strict: true,
        acme_manager: Arc::new(OnceLock::new()),
        acme_renew_tx: acme_tx,
        acme_wake: Arc::new(OnceLock::new()),
    }));

    let admin_cfg = AdminApiConfig {
        listen: format!("unix:{}", sock_path.display()),
        allow_api_config_push: false,
        ..AdminApiConfig::default()
    };

    let coordinator = Arc::new(ControlPlaneCoordinator::with_hooks_and_overlay(
        Arc::clone(&engine.snapshot),
        admin_cfg,
        Some(conf_path.clone()),
        RuntimeOverlay::default(),
        hooks as Arc<dyn RuntimeHooks>,
    ));
    let isolated_admin = spawn_isolated_admin_runtime(Arc::clone(&coordinator))?;
    for _ in 0..40 {
        if fs::symlink_metadata(&sock_path).is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let cli = Cli::try_parse_iter([
        "nginora",
        "-p",
        &dir.path().to_string_lossy(),
        "-c",
        &conf_path.to_string_lossy(),
    ])?;

    let mut out1 = Vec::new();
    let mut err1 = Vec::new();
    execute_reload(
        &cli,
        &ReloadArgs {
            reset_overlay: false,
            format: OutputFormat::Json,
        },
        &mut out1,
        &mut err1,
    )
    .await?;
    let body1 = String::from_utf8(out1)?;
    assert!(
        body1.contains("\"epoch\":2"),
        "expected disk reload epoch 2 with allow_api_config_push off, got: {body1}"
    );

    let mut out2 = Vec::new();
    execute_api(
        &cli,
        &ApiArgs {
            action: ApiAction::Reload {
                reset_overlay: false,
            },
        },
        &mut out2,
    )
    .await?;
    let body2 = String::from_utf8(out2)?;
    assert!(
        body2.contains("\"epoch\":3"),
        "expected api reload epoch 3 with allow_api_config_push off, got: {body2}"
    );

    tokio::task::spawn_blocking(move || isolated_admin.shutdown_and_join()).await?;
    Ok(())
}

// ============================================================================
// NGN-AUDIT-032 / 033 / 059 / 073: Privilege Policy, upgrade_sock, Token File & Response Cap
// ============================================================================

#[test]
fn audit_032_privileged_user_policy_fails_closed_without_allow_root() -> TestResult {
    // 1. Root without `user` directive MUST fail closed unless NGINORA_ALLOW_ROOT=1.
    assert!(validate_privileged_user_policy(true, false, None, false).is_err());
    // 2. Root with `user` resolving to `uid == 0` MUST fail closed unless NGINORA_ALLOW_ROOT=1.
    assert!(validate_privileged_user_policy(true, true, Some(0), false).is_err());
    // 3. Explicit `NGINORA_ALLOW_ROOT=1` permits intentional root operation.
    assert!(validate_privileged_user_policy(true, false, None, true).is_ok());
    assert!(validate_privileged_user_policy(true, true, Some(0), true).is_ok());
    // 4. Root with non-zero target UID passes validation and proceeds to drop.
    assert!(validate_privileged_user_policy(true, true, Some(65_532), false).is_ok());
    // 5. Unprivileged start without `user` remains permitted (`PrivilegeOutcome::Unconfigured`).
    assert!(validate_privileged_user_policy(false, false, None, false).is_ok());
    Ok(())
}

#[test]
fn audit_033_upgrade_sock_0700_confinement_and_unlinkat_safety() -> TestResult {
    let dir = TempDir::new()?;

    // 1. Shared temporary directories (`/tmp`, `/var/tmp`) are rejected for `upgrade_sock`.
    assert!(ensure_secure_upgrade_sock_parent_dir(std::path::Path::new("/tmp")).is_err());
    assert!(ensure_secure_upgrade_sock_parent_dir(std::path::Path::new("/var/tmp")).is_err());

    let mut tmp_sock_cfg = NginoraConfig::default();
    tmp_sock_cfg.main.pid = dir
        .path()
        .join("nginora.pid")
        .to_string_lossy()
        .into_owned();
    tmp_sock_cfg.main.upgrade_sock = "/tmp/nginora_audit033_upgrade.sock".to_owned();
    let diags = validate_runtime_security_paths(&tmp_sock_cfg, dir.path());
    assert!(
        diags
            .iter()
            .any(|d| d.message.contains("shared temporary directory")),
        "expected /tmp upgrade_sock parent rejection, got: {diags:?}"
    );

    // 2. Group-accessible `0o750` parent is rejected by `ensure_secure_upgrade_sock_parent_dir`,
    //    whereas owner-only `0o700` is accepted.
    let sock_dir_0750 = dir.path().join("sock_0750");
    fs::create_dir_all(&sock_dir_0750)?;
    fs::set_permissions(&sock_dir_0750, fs::Permissions::from_mode(0o750))?;
    assert!(ensure_secure_upgrade_sock_parent_dir(&sock_dir_0750).is_err());

    let sock_dir_0700 = dir.path().join("sock_0700");
    fs::create_dir_all(&sock_dir_0700)?;
    fs::set_permissions(&sock_dir_0700, fs::Permissions::from_mode(0o700))?;
    ensure_secure_upgrade_sock_parent_dir(&sock_dir_0700)?;

    // 3. `remove_stale_upgrade_sock_no_follow` removes a stale regular entry without following
    //    or removing a symlink target.
    let stale_file = sock_dir_0700.join("upgrade.sock");
    fs::write(&stale_file, b"stale")?;
    remove_stale_upgrade_sock_no_follow(&stale_file);
    assert!(fs::symlink_metadata(&stale_file).is_err());

    let victim = dir.path().join("victim.txt");
    fs::write(&victim, b"keep-me")?;
    let sym_sock = sock_dir_0700.join("sym.sock");
    symlink(&victim, &sym_sock)?;
    remove_stale_upgrade_sock_no_follow(&sym_sock);
    assert!(
        fs::symlink_metadata(&sym_sock).is_ok(),
        "symlink upgrade_sock must never be followed or unlinked"
    );
    assert_eq!(fs::read(&victim)?, b"keep-me");
    Ok(())
}

#[tokio::test]
async fn audit_059_073_token_file_0600_and_unframed_response_size_limit() -> TestResult {
    let dir = TempDir::new()?;

    // 1. CLI parser supports `--token-file` and rejects simultaneous `--token`.
    let parsed_file = Cli::try_parse_iter(["nginora", "top", "--token-file", "/etc/nginora/tok"])?;
    match parsed_file.command {
        Some(nginora_cli::Command::Top(top_args)) => {
            assert_eq!(
                top_args.token_file.as_deref(),
                Some(std::path::Path::new("/etc/nginora/tok"))
            );
            assert!(top_args.token.is_none());
        }
        other => return Err(format!("unexpected command: {other:?}").into()),
    }
    assert!(
        Cli::try_parse_iter([
            "nginora",
            "top",
            "--token",
            "abc",
            "--token-file",
            "/etc/nginora/tok",
        ])
        .is_err()
    );

    // 2. `resolve_top_bearer_token` reads `0600` files, rejects `0644` and symlinks.
    let good_tok = dir.path().join("good.token");
    fs::write(&good_tok, "super-secret-bearer\n")?;
    fs::set_permissions(&good_tok, fs::Permissions::from_mode(0o600))?;
    let resolved = resolve_top_bearer_token(&TopArgs {
        admin_sock: None,
        admin_url: None,
        token: None,
        token_file: Some(good_tok.clone()),
        interval_ms: 1000,
        once: true,
        json: false,
    })?
    .ok_or("expected resolved token")?;
    assert_eq!(resolved.as_str(), "super-secret-bearer");

    let bad_mode_tok = dir.path().join("world.token");
    fs::write(&bad_mode_tok, "secret\n")?;
    fs::set_permissions(&bad_mode_tok, fs::Permissions::from_mode(0o644))?;
    assert!(
        resolve_top_bearer_token(&TopArgs {
            admin_sock: None,
            admin_url: None,
            token: None,
            token_file: Some(bad_mode_tok),
            interval_ms: 1000,
            once: true,
            json: false,
        })
        .is_err()
    );

    let sym_tok = dir.path().join("sym.token");
    symlink(&good_tok, &sym_tok)?;
    assert!(
        resolve_top_bearer_token(&TopArgs {
            admin_sock: None,
            admin_url: None,
            token: None,
            token_file: Some(sym_tok),
            interval_ms: 1000,
            once: true,
            json: false,
        })
        .is_err()
    );

    // 3. Unframed (`Connection: close` without Content-Length) Admin API response > 16 MiB
    //    must fail closed rather than silently truncating (`NGN-AUDIT-073`).
    let listener = match tokio::net::TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => return Ok(()),
        Err(err) => return Err(err.into()),
    };
    let addr = listener.local_addr()?.to_string();
    let srv = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut req_buf = [0_u8; 1024];
            let _ = stream.read(&mut req_buf).await;
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n")
                .await;
            let oversized = vec![b'A'; 16 * 1024 * 1024 + 256];
            let _ = stream.write_all(&oversized).await;
            let _ = stream.shutdown().await;
        }
    });

    let client = AdminClient::new(AdminEndpoint::Tcp(addr)).with_bearer_token(None);
    let res = client.get("/v1/stats").await;
    assert!(
        matches!(res, Err(AdminClientError::Protocol(ref m)) if m.contains("exceeded maximum size")),
        "oversized unframed Admin API response must fail closed, got: {res:?}"
    );
    srv.await?;
    Ok(())
}
