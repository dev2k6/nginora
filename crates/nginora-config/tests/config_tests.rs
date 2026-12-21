#![forbid(unsafe_code)]

use std::path::Path;

use ipnet::IpNet;
use nginora_config::units::{is_loopback_listen_addr, normalize_listen_addr};
use nginora_config::{
    AccessRule, AcmeChallenge, AcmeConfig, AdminApiConfig, AuthApiKeyConfig, AuthBasicConfig,
    AuthHmacConfig, AuthJwtConfig, AutoindexFormat, ClusterConfig, CompileOptions, ConfigDiff,
    DavMethod, DiagnosticCode, DisableSymlinks, DurationSpec, DynamicUpstreamServer, GeoConfig,
    IfCondition, IpBanEntry, JsChallengeConfig, LargeClientHeaderBuffers, LbAlgorithm,
    LocationConfig, LocationModifier, MAX_CONFIG_FILE_BYTES, MAX_CONSISTENT_HASH_TOTAL_WEIGHT,
    MAX_GLOB_MATCHES, MAX_UPSTREAM_PEERS, MapConfig, NginoraConfig, OnBodyLimit, ProxyRedirectRule,
    RateLimitBackendConfig, RateSpec, ReloadTier, RuntimeOverlay, SatisfyMode, SecretString,
    ServerConfig, ServerOverrideState, Severity, SizeBytes, StaticCompressionMode, StreamConfig,
    StreamListenConfig, StreamServerConfig, UpstreamConfig, UpstreamServerConfig,
    UpstreamServerOverride, WafConfig, WafMode, WafRuleset, WorkerProcesses, audit_file, audit_str,
    compile_from_str, compile_from_str_with_options, default_upstream_deny_cidrs, validate_file,
    validate_file_with_options, validate_ir, validate_upstream_runtime_limits,
};
use proptest::prelude::*;
use tempfile::TempDir;

type TestResult = Result<(), String>;

#[test]
fn consistent_hash_and_upstream_peer_limits_reject_overflow_inputs() -> TestResult {
    let too_heavy = UpstreamConfig {
        name: "heavy".to_owned(),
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
    assert!(
        validate_upstream_runtime_limits(&std::collections::BTreeMap::from([(
            "heavy".to_owned(),
            too_heavy,
        )]))
        .is_err()
    );

    let too_many = UpstreamConfig {
        name: "many".to_owned(),
        servers: (0..=MAX_UPSTREAM_PEERS)
            .map(|idx| UpstreamServerConfig {
                addr: format!("127.0.0.1:{}", 9000 + idx),
                weight: 1,
                ..UpstreamServerConfig::default()
            })
            .collect(),
        ..UpstreamConfig::default()
    };
    assert!(
        validate_upstream_runtime_limits(&std::collections::BTreeMap::from([(
            "many".to_owned(),
            too_many,
        )]))
        .is_err()
    );

    let valid = UpstreamConfig {
        name: "valid".to_owned(),
        lb: LbAlgorithm::Hash {
            key: "$request_uri".to_owned(),
            consistent: true,
        },
        servers: vec![UpstreamServerConfig {
            addr: "127.0.0.1:9000".to_owned(),
            weight: u32::try_from(MAX_CONSISTENT_HASH_TOTAL_WEIGHT).map_err(|e| e.to_string())?,
            ..UpstreamServerConfig::default()
        }],
        ..UpstreamConfig::default()
    };
    assert!(
        validate_upstream_runtime_limits(&std::collections::BTreeMap::from([(
            "valid".to_owned(),
            valid,
        )]))
        .is_ok()
    );
    Ok(())
}

#[test]
fn reference_nginora_conf_compiles_and_passes_strict_audit() -> TestResult {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let conf_path = Path::new(manifest_dir).join("../../examples/nginora.conf");

    let report = validate_file_with_options(&conf_path, &CompileOptions::default())
        .map_err(|f| f.render_miette())?;
    assert!(
        report
            .output
            .diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Warning)
            .all(|d| d.code == DiagnosticCode::W0220),
        "examples/nginora.conf must emit no warnings other than NGN-W0220 for rate_limit_backend fail_open"
    );

    // Under `--strict`, NGN-W0220 promotes to an error; without `rate_limit_backend`, strict audit passes cleanly.
    assert!(audit_file(&conf_path, true).is_err());
    let raw_conf = std::fs::read_to_string(&conf_path).map_err(|e| e.to_string())?;
    let without_rlb: String = raw_conf
        .lines()
        .filter(|line| !line.trim_start().starts_with("rate_limit_backend "))
        .collect::<Vec<_>>()
        .join("\n");
    let _ = compile_from_str_with_options(
        &without_rlb,
        &CompileOptions {
            strict: true,
            base_dir: conf_path.parent().map(Path::to_path_buf),
            ..CompileOptions::default()
        },
    )
    .map_err(|f| f.render_miette())?;

    let cfg = &report.output.config;
    assert_eq!(cfg.schema_version, "1.0");
    assert_eq!(cfg.main.worker_processes, WorkerProcesses::Auto);
    assert_eq!(cfg.main.user.as_deref(), Some("nginora"));
    assert_eq!(cfg.main.grace_period_seconds, 30);
    assert_eq!(cfg.main.graceful_shutdown_timeout_seconds, 300);
    assert_eq!(cfg.events.worker_connections, 65_536);

    let admin = cfg.admin_api.as_ref().ok_or("admin_api block missing")?;
    assert_eq!(admin.listen, "unix:/run/nginora/admin.sock");
    assert_eq!(admin.mode, Some(0o660));
    assert_eq!(admin.group.as_deref(), Some("nginora-admin"));
    assert_eq!(admin.rollback_history_size, 10);

    let acme = cfg.acme.as_ref().ok_or("acme block missing")?;
    assert_eq!(acme.email, "ops@example.com");
    assert_eq!(acme.challenge, AcmeChallenge::Http01);
    assert_eq!(acme.renew_before, DurationSpec::from_secs(30 * 86_400));

    let metrics = cfg.metrics.as_ref().ok_or("metrics block missing")?;
    assert_eq!(metrics.listen, "127.0.0.1:9100");
    assert_eq!(metrics.path, "/metrics");

    let tracing = cfg.tracing.as_ref().ok_or("tracing block missing")?;
    assert!((tracing.sample_ratio - 0.1).abs() < f64::EPSILON);

    let api_up = cfg
        .http
        .upstreams
        .get("api_cluster")
        .ok_or("api_cluster upstream missing")?;
    assert_eq!(api_up.lb, LbAlgorithm::LeastConn);
    assert_eq!(api_up.servers.len(), 3);
    assert!(api_up.servers.get(2).ok_or("backup peer missing")?.backup);
    assert_eq!(api_up.keepalive, Some(256));
    let hc = api_up.health_check.as_ref().ok_or("health_check missing")?;
    assert_eq!(hc.expect_status, Some((200, 299)));

    // Verify `add_header ... inherit;` on `/v1/catalog/` preserved the 3 global security headers
    let https_srv = cfg.http.servers.get(1).ok_or("https server missing")?;
    assert!(https_srv.acme_enabled);
    let catalog_loc = https_srv
        .locations
        .iter()
        .find(|l| l.pattern == "/v1/catalog/")
        .ok_or("catalog location missing")?;
    assert_eq!(catalog_loc.modifier, LocationModifier::PreferentialPrefix);
    assert_eq!(catalog_loc.add_headers.len(), 4);

    // Verify `waf {}` in `/portal/` inherited `js_challenge` from `http.waf`
    let portal_loc = https_srv
        .locations
        .iter()
        .find(|l| l.pattern == "/portal/")
        .ok_or("portal location missing")?;
    let portal_waf = portal_loc.waf.as_ref().ok_or("portal waf missing")?;
    assert_eq!(portal_waf.mode, WafMode::Challenge);
    assert_eq!(portal_waf.ruleset, WafRuleset::CrsCore);
    assert_eq!(
        portal_waf
            .js_challenge
            .as_ref()
            .ok_or("inherited js_challenge missing")?
            .difficulty,
        16
    );

    // Verify `~matchit` parameterized location
    let matchit_loc = https_srv
        .locations
        .iter()
        .find(|l| l.modifier == LocationModifier::Matchit)
        .ok_or("matchit location missing")?;
    assert_eq!(
        matchit_loc.pattern,
        "/v1/tenants/{tenant_id}/items/{item_id}"
    );
    Ok(())
}

#[test]
fn reference_nginx_dropin_conf_compiles_with_tier3_compat_notices() -> TestResult {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let conf_path = Path::new(manifest_dir).join("../../examples/nginx-dropin.conf");

    let out = validate_file(&conf_path).map_err(|e| format!("{e:?}"))?;
    assert!(
        out.diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::I0301 && d.severity == Severity::Info),
        "expected Tier-3 informational notices for multi_accept/sendfile/tcp_nopush/tcp_nodelay"
    );
    assert!(
        audit_file(&conf_path, true).is_ok(),
        "examples/nginx-dropin.conf must pass strict audit cleanly"
    );

    let cfg = &out.config;
    assert_eq!(cfg.http.keepalive_timeout, DurationSpec::from_secs(65));
    assert!(cfg.http.log_formats.contains_key("main"));
    let srv = cfg.http.servers.first().ok_or("server missing")?;
    assert_eq!(srv.if_blocks.len(), 1);
    assert_eq!(
        srv.if_blocks.first().ok_or("if_block missing")?.condition,
        IfCondition::Equals {
            var: "$host".to_owned(),
            value: "www.example.com".to_owned(),
        }
    );
    assert!(
        srv.locations
            .iter()
            .any(|l| l.modifier == LocationModifier::Named && l.pattern == "@app_fallback")
    );
    Ok(())
}

#[test]
fn include_glob_sorting_diamond_reuse_and_cycle_detection() -> TestResult {
    let dir = TempDir::new().map_err(|e| e.to_string())?;
    let conf_d = dir.path().join("conf.d");
    let snippets = dir.path().join("snippets");
    std::fs::create_dir_all(&conf_d).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&snippets).map_err(|e| e.to_string())?;

    // Shared snippet included twice (diamond include, NOT a cycle!)
    std::fs::write(
        snippets.join("common.conf"),
        "proxy_set_header X-Common 1;\n",
    )
    .map_err(|e| e.to_string())?;

    // Deliberately write out of alphabetical order to verify BTreeSet sorting
    std::fs::write(
        conf_d.join("20-beta.conf"),
        "server { listen 8080; server_name beta.local; location / { include ../snippets/common.conf; proxy_pass http://127.0.0.1:9002; } }\n",
    )
    .map_err(|e| e.to_string())?;
    std::fs::write(
        conf_d.join("10-alpha.conf"),
        "server { listen 8080; server_name alpha.local; location / { include ../snippets/common.conf; proxy_pass http://127.0.0.1:9001; } }\n",
    )
    .map_err(|e| e.to_string())?;

    let root_conf = dir.path().join("nginora.conf");
    std::fs::write(
        &root_conf,
        "http {\n    include conf.d/*.conf;\n    include empty.d/*.conf;\n}\n",
    )
    .map_err(|e| e.to_string())?;

    let out = validate_file(&root_conf).map_err(|e| format!("{e:?}"))?;
    assert_eq!(out.config.http.servers.len(), 2);
    let srv0 = out.config.http.servers.first().ok_or("srv0")?;
    let srv1 = out.config.http.servers.get(1).ok_or("srv1")?;
    assert_eq!(srv0.server_names, vec!["alpha.local"]);
    assert_eq!(srv1.server_names, vec!["beta.local"]);
    let loc0 = srv0.locations.first().ok_or("loc0")?;
    let hdr0 = loc0.proxy_set_headers.first().ok_or("hdr0")?;
    assert_eq!(hdr0.name, "X-Common");

    // Circular include `a.conf -> b.conf -> a.conf` must emit `NGN-E0005` with span
    let cycle_a = dir.path().join("cycle_a.conf");
    let cycle_b = dir.path().join("cycle_b.conf");
    std::fs::write(&cycle_a, "include cycle_b.conf;\n").map_err(|e| e.to_string())?;
    std::fs::write(&cycle_b, "include cycle_a.conf;\n").map_err(|e| e.to_string())?;

    let Err(fail) = validate_file_with_options(&cycle_a, &CompileOptions::default()) else {
        return Err("circular include should have failed".to_owned());
    };
    assert!(fail.diagnostics.iter().any(|d| {
        d.code == DiagnosticCode::E0005
            && d.message
                .contains("cycle_a.conf -> cycle_b.conf -> cycle_a.conf")
            && d.span.is_some()
    }));
    let rendered = fail.render_miette();
    assert!(rendered.contains("NGN-E0005"));

    // Missing literal include must emit `NGN-E0004`
    let missing_conf = dir.path().join("missing_root.conf");
    std::fs::write(&missing_conf, "http { include does_not_exist.conf; }\n")
        .map_err(|e| e.to_string())?;
    let Err(errs) = validate_file(&missing_conf) else {
        return Err("missing literal file should have failed".to_owned());
    };
    assert!(errs.iter().any(|d| d.code == DiagnosticCode::E0004));
    Ok(())
}

#[test]
fn include_max_depth_limit_enforced() -> TestResult {
    let dir = TempDir::new().map_err(|e| e.to_string())?;
    // Build chain of 18 nested files (`level_0.conf` -> ... -> `level_17.conf`, depth 17 > 16)
    for i in 0..17_usize {
        let next = format!("include level_{}.conf;\n", i + 1);
        std::fs::write(dir.path().join(format!("level_{i}.conf")), next)
            .map_err(|e| e.to_string())?;
    }
    std::fs::write(dir.path().join("level_17.conf"), "worker_processes 2;\n")
        .map_err(|e| e.to_string())?;

    let Err(errs) = validate_file(&dir.path().join("level_0.conf")) else {
        return Err("include chain deeper than 16 should have failed".to_owned());
    };
    assert!(errs.iter().any(|d| d.code == DiagnosticCode::E0006));
    Ok(())
}

#[test]
fn secret_string_redacts_debug_display_json_yaml_and_expanded_conf() -> TestResult {
    let raw_secret = "super-secret-private-token-9999";
    let secret = SecretString::new(raw_secret);
    assert_eq!(secret.expose(), raw_secret);
    assert_eq!(format!("{secret:?}"), "[REDACTED]");
    assert_eq!(format!("{secret}"), "[REDACTED]");
    assert_eq!(
        serde_json::to_string(&secret).map_err(|e| e.to_string())?,
        "\"[REDACTED]\""
    );

    let conf = format!(
        r#"
        admin_api {{
            listen 127.0.0.1:9443 ssl;
            ssl_certificate /etc/nginora/admin.crt;
            ssl_certificate_key /etc/nginora/{raw_secret}.key;
            bearer_token {raw_secret};
        }}
        acme {{
            email sec@example.com;
            challenge dns-01 cloudflare;
            dns_token {raw_secret};
        }}
        http {{
            rate_limit_backend redis://:{raw_secret}@127.0.0.1:6379/0;
            waf {{
                mode challenge;
                on_body_limit reject_413;
                js_challenge {{
                    secret {raw_secret};
                }}
            }}
            server {{
                listen 443 ssl;
                ssl_certificate /etc/nginora/srv.crt;
                ssl_certificate_key /etc/nginora/{raw_secret}-srv.key;
                location / {{
                    proxy_pass https://127.0.0.1:8443;
                    proxy_ssl_certificate /etc/nginora/client.crt;
                    proxy_ssl_certificate_key /etc/nginora/{raw_secret}-client.key;
                }}
            }}
        }}
        "#
    );

    let report = compile_from_str_with_options(&conf, &CompileOptions::default())
        .map_err(|f| f.render_miette())?;
    let json = report
        .output
        .config
        .to_json_pretty()
        .map_err(|e| e.to_string())?;
    let yaml = report.output.config.to_yaml().map_err(|e| e.to_string())?;

    assert!(!json.contains(raw_secret), "JSON leaked raw secret");
    assert!(json.contains("[REDACTED]"));
    assert!(!yaml.contains(raw_secret), "YAML leaked raw secret");
    assert!(yaml.contains("[REDACTED]"));
    assert!(
        !report.expanded_conf.contains(raw_secret),
        "-T expanded_conf leaked raw secret"
    );
    assert!(
        report
            .expanded_conf
            .contains("# configuration file <inline.conf>:")
    );
    assert!(report.expanded_conf.contains("\"[REDACTED]\""));
    assert_eq!(
        report
            .output
            .config
            .http
            .waf
            .as_ref()
            .ok_or("waf missing")?
            .on_body_limit,
        OnBodyLimit::Reject413
    );
    Ok(())
}

#[test]
fn add_header_inheritance_warning_strict_mode_and_inherit_opt_in() -> TestResult {
    let wiping_conf = r#"
        http {
            add_header X-Frame-Options DENY always;
            server {
                listen 80;
                location / {
                    add_header X-Child 1;
                    return 200 "ok";
                }
            }
        }
    "#;

    // Non-strict mode succeeds (preserving Nginx replacement semantics) and emits NGN-W0201
    let out = audit_str(wiping_conf, false).map_err(|e| format!("{e:?}"))?;
    assert!(
        out.diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::W0201)
    );
    let srv = out.config.http.servers.first().ok_or("srv")?;
    assert_eq!(srv.add_headers.len(), 1);
    let loc = srv.locations.first().ok_or("loc")?;
    assert_eq!(loc.add_headers.len(), 1);
    assert_eq!(loc.add_headers.first().ok_or("hdr")?.name, "X-Child");

    // Strict mode promotes NGN-W0201 to fatal error
    let Err(strict_errs) = audit_str(wiping_conf, true) else {
        return Err("strict audit should fail on NGN-W0201".to_owned());
    };
    assert!(
        strict_errs
            .iter()
            .any(|d| d.code == DiagnosticCode::W0201 && d.severity == Severity::Error)
    );

    // `inherit` keyword merges parent headers and eliminates NGN-W0201
    let inherit_conf = r#"
        http {
            add_header X-Frame-Options DENY always;
            server {
                listen 80;
                location / {
                    add_header X-Child 1 always inherit;
                    return 200 "ok";
                }
            }
        }
    "#;
    let clean = audit_str(inherit_conf, true).map_err(|e| format!("{e:?}"))?;
    let clean_srv = clean.config.http.servers.first().ok_or("srv")?;
    let clean_loc = clean_srv.locations.first().ok_or("loc")?;
    assert_eq!(clean_loc.add_headers.len(), 2);
    assert_eq!(
        clean_loc.add_headers.first().ok_or("h0")?.name,
        "X-Frame-Options"
    );
    assert_eq!(clean_loc.add_headers.get(1).ok_or("h1")?.name, "X-Child");
    Ok(())
}

#[test]
fn semantic_validator_catches_all_error_and_warning_codes() -> TestResult {
    let expect_err_code = |src: &str, code: DiagnosticCode| -> TestResult {
        let Err(diags) = compile_from_str(src) else {
            return Err(format!("expected error {code} for: {src}"));
        };
        if diags.iter().any(|d| d.code == code) {
            Ok(())
        } else {
            Err(format!("expected {code}, got {diags:?}"))
        }
    };

    // NGN-E0101: Directive in wrong context
    expect_err_code("proxy_pass http://127.0.0.1:8080;", DiagnosticCode::E0101)?;

    // NGN-E0104: Unknown directive (and --ignore-unknown-directives downgrade)
    expect_err_code("totally_made_up_directive foo;", DiagnosticCode::E0104)?;
    let tolerated = compile_from_str_with_options(
        "totally_made_up_directive foo;",
        &CompileOptions {
            ignore_unknown_directives: true,
            ..CompileOptions::default()
        },
    )
    .map_err(|f| f.render_miette())?;
    assert!(
        tolerated
            .output
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::E0104 && d.severity == Severity::Warning)
    );

    // NGN-E0110: Duplicate default_server on same listener
    expect_err_code(
        "http { server { listen 80 default_server; } server { listen 0.0.0.0:80 default_server; } }",
        DiagnosticCode::E0110,
    )?;

    // NGN-E0120: Static URI in proxy_pass inside regex location (while variable URI is allowed)
    expect_err_code(
        "http { server { listen 80; location ~ ^/api/(.*)$ { proxy_pass http://127.0.0.1:8080/v1; } } }",
        DiagnosticCode::E0120,
    )?;
    assert!(
        compile_from_str(
            "http { server { listen 80; location ~ ^/api/(.*)$ { proxy_pass http://127.0.0.1:8080/$1; } } }",
        )
        .is_ok(),
        "variable proxy_pass in regex location is allowed (Case 15)"
    );

    // NGN-E0121: Static URI in proxy_pass inside @named location
    expect_err_code(
        "http { server { listen 80; location @fallback { proxy_pass http://127.0.0.1:8080/sub; } } }",
        DiagnosticCode::E0121,
    )?;

    // NGN-E0130: Unsupported directive inside safe `if`
    expect_err_code(
        "http { server { listen 80; location / { if ($arg_x) { proxy_pass http://127.0.0.1:8080; } } } }",
        DiagnosticCode::E0130,
    )?;

    // NGN-E0135: Circular map variable dependency
    expect_err_code(
        r#"
        http {
            map $var_b $var_a { default 1; }
            map $var_a $var_b { default 2; }
        }
        "#,
        DiagnosticCode::E0135,
    )?;

    // NGN-E0140: Plaintext non-loopback admin_api
    expect_err_code("admin_api { listen 0.0.0.0:9443; }", DiagnosticCode::E0140)?;

    // NGN-E0145: ACME http-01 without port-80 (or plaintext loopback) listener
    expect_err_code(
        "acme { email a@b.com; challenge http-01; } http { server { listen 443 ssl; acme on; } }",
        DiagnosticCode::E0145,
    )?;
    expect_err_code(
        "acme { email a@b.com; challenge http-01; } http { server { listen 0.0.0.0:8080; acme on; } }",
        DiagnosticCode::E0145,
    )?;
    let loopback_acme = compile_from_str(
        "acme { email a@b.com; challenge http-01; } http { server { listen 127.0.0.1:18080; return 301 https://$host$request_uri; } }",
    )
    .map_err(|e| format!("{e:?}"))?;
    assert_eq!(
        loopback_acme.config.http.default_type, "text/plain",
        "omitted default_type must match official nginx 'text/plain'"
    );

    // NGN-E0199: Unsupported C module / OpenResty directive
    expect_err_code(
        "load_module modules/ngx_http_geoip_module.so;",
        DiagnosticCode::E0199,
    )?;

    // NGN-W0205, NGN-W0210, NGN-W0215 lints
    let lint_out = compile_from_str(
        r#"
        http {
            server {
                listen 443 ssl;
                ssl_protocols TLSv1.1 TLSv1.2;
                location /api/ {
                    proxy_pass http://127.0.0.1:8080/v2;
                }
                location ^~ /static/ {
                    return 200 "static";
                }
                location ~ ^/static/secret\.txt$ {
                    return 403;
                }
            }
        }
        "#,
    )
    .map_err(|e| format!("{e:?}"))?;
    assert!(
        lint_out
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::W0205)
    );
    assert!(
        lint_out
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::W0210)
    );
    assert!(
        lint_out
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::W0215)
    );
    Ok(())
}

#[test]
fn config_diff_classifies_tier1_soft_vs_tier2_upgrade_and_upstream_reuse() -> TestResult {
    let base = compile_from_str(
        r#"
        worker_processes 4;
        http {
            upstream unchanged_up { server 10.0.0.1:8080; }
            upstream modified_up  { server 10.0.0.2:8080 weight=1; }
            server {
                listen 80;
                location / { proxy_pass http://unchanged_up; }
            }
        }
        "#,
    )
    .map_err(|e| format!("{e:?}"))?
    .config;

    let soft_modified = compile_from_str(
        r#"
        worker_processes 4;
        http {
            upstream unchanged_up { server 10.0.0.1:8080; }
            upstream modified_up  { server 10.0.0.2:8080 weight=5; server 10.0.0.3:8080; }
            waf { mode block; }
            server {
                listen 80;
                location / { proxy_pass http://modified_up; }
                location /new { return 200 "new"; }
            }
        }
        "#,
    )
    .map_err(|e| format!("{e:?}"))?
    .config;

    let diff_soft = ConfigDiff::classify(&base, &soft_modified);
    assert_eq!(diff_soft.tier, ReloadTier::Tier1Soft);
    assert!(diff_soft.is_tier1());
    assert!(!diff_soft.listeners_changed);
    assert_eq!(diff_soft.unchanged_upstreams, vec!["unchanged_up"]);
    assert_eq!(diff_soft.changed_upstreams, vec!["modified_up"]);

    // Changing listener port -> Tier-2
    let mut port_changed = soft_modified.clone();
    port_changed
        .http
        .servers
        .first_mut()
        .ok_or("srv")?
        .listens
        .first_mut()
        .ok_or("listen")?
        .addr = "0.0.0.0:8080".to_owned();
    let diff_port = ConfigDiff::classify(&base, &port_changed);
    assert_eq!(diff_port.tier, ReloadTier::Tier2Upgrade);
    assert!(diff_port.is_tier2());
    assert!(diff_port.listeners_changed);

    // Changing worker_processes -> Tier-2
    let mut workers_changed = base.clone();
    workers_changed.main.worker_processes = WorkerProcesses::Auto;
    let diff_workers = ConfigDiff::classify(&base, &workers_changed);
    assert_eq!(diff_workers.tier, ReloadTier::Tier2Upgrade);
    Ok(())
}

#[test]
fn runtime_overlay_deterministic_merge_expiry_and_atomic_0600_persistence() -> TestResult {
    let base = compile_from_str(
        r#"
        http {
            allow 10.0.0.0/8;
            waf { mode detect_only; }
            upstream api {
                server 10.0.1.1:8080 weight=2;
            }
            server {
                listen 80;
                server_name api.example.com;
                location /login {
                    proxy_pass http://api;
                }
            }
        }
        "#,
    )
    .map_err(|e| format!("{e:?}"))?
    .config;

    let mut overlay = RuntimeOverlay::default();
    assert!(overlay.is_empty());

    // Active ban (expires at 2000) + expired ban (expired at 500)
    overlay.upsert_ip_ban(IpBanEntry {
        cidr: "198.51.100.0/24"
            .parse::<IpNet>()
            .map_err(|e| e.to_string())?,
        expires_at_unix: Some(2_000),
        reason: "credential stuffing".to_owned(),
        created_by: "uid:0".to_owned(),
    })?;
    overlay.upsert_ip_ban(IpBanEntry {
        cidr: "203.0.113.9/32"
            .parse::<IpNet>()
            .map_err(|e| e.to_string())?,
        expires_at_unix: Some(500),
        reason: "old ban".to_owned(),
        created_by: "uid:0".to_owned(),
    })?;

    overlay.add_dynamic_server(
        "api",
        DynamicUpstreamServer {
            addr: "10.0.1.2:8080".to_owned(),
            weight: 4,
            backup: false,
        },
    )?;
    overlay.set_server_override(
        "api",
        "10.0.1.1:8080",
        UpstreamServerOverride {
            weight: Some(1),
            state: ServerOverrideState::Down,
        },
    )?;
    overlay.set_waf_mode_override("server:api.example.com:location:/login", WafMode::Block)?;

    let effective = overlay.apply(&base, 1_000);
    assert_eq!(
        effective.http.access_rules,
        vec![
            AccessRule::Deny("198.51.100.0/24".to_owned()),
            AccessRule::Allow("10.0.0.0/8".to_owned()),
        ]
    );
    let up = effective
        .http
        .upstreams
        .get("api")
        .ok_or("api upstream missing")?;
    assert_eq!(up.servers.len(), 2);
    let s0 = up.servers.first().ok_or("s0")?;
    let s1 = up.servers.get(1).ok_or("s1")?;
    assert!(s0.down);
    assert_eq!(s0.weight, 1);
    assert_eq!(s1.addr, "10.0.1.2:8080");
    let srv0 = effective.http.servers.first().ok_or("srv0")?;
    let loc0 = srv0.locations.first().ok_or("loc0")?;
    assert_eq!(loc0.waf.as_ref().ok_or("waf")?.mode, WafMode::Block);

    assert_eq!(overlay.prune_expired(1_000), 1);
    assert_eq!(overlay.ip_bans.len(), 1);

    // Atomic 0600 persistence roundtrip
    let dir = TempDir::new().map_err(|e| e.to_string())?;
    let overlay_path = dir.path().join("overlay.json");
    overlay
        .save_atomic(&overlay_path)
        .map_err(|e| e.to_string())?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&overlay_path)
            .map_err(|e| e.to_string())?
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o600,
            "overlay state file must enforce 0600 permissions"
        );
    }

    let loaded = RuntimeOverlay::load_from_file(&overlay_path).map_err(|e| e.to_string())?;
    assert_eq!(loaded, overlay);
    Ok(())
}

#[test]
fn runtime_overlay_cardinality_limits_are_enforced() -> TestResult {
    let mut dynamic = RuntimeOverlay::default();
    for idx in 0..nginora_config::MAX_OVERLAY_DYNAMIC_SERVERS {
        let addr = format!(
            "10.{}.{}.{}:8080",
            (idx >> 16) & 255,
            (idx >> 8) & 255,
            idx & 255
        );
        dynamic.add_dynamic_server(
            "api",
            DynamicUpstreamServer {
                addr,
                weight: 1,
                backup: false,
            },
        )?;
    }
    assert!(
        dynamic
            .add_dynamic_server(
                "api",
                DynamicUpstreamServer {
                    addr: "192.0.2.1:8080".to_owned(),
                    weight: 1,
                    backup: false,
                }
            )
            .is_err()
    );
    assert!(
        dynamic
            .add_dynamic_server(
                "api",
                DynamicUpstreamServer {
                    addr: "10.0.0.0:8080".to_owned(),
                    weight: 2,
                    backup: true,
                }
            )
            .is_ok()
    );

    let mut overrides = RuntimeOverlay::default();
    for idx in 0..nginora_config::MAX_OVERLAY_SERVER_OVERRIDES {
        overrides.set_server_override(
            "api",
            format!("peer-{idx}"),
            UpstreamServerOverride::default(),
        )?;
    }
    assert!(
        overrides
            .set_server_override("api", "overflow", UpstreamServerOverride::default())
            .is_err()
    );
    assert!(
        overrides
            .set_server_override("api", "peer-0", UpstreamServerOverride::default())
            .is_ok()
    );

    let mut modes = RuntimeOverlay::default();
    for idx in 0..nginora_config::MAX_OVERLAY_WAF_MODE_OVERRIDES {
        modes.set_waf_mode_override(format!("scope-{idx}"), WafMode::Block)?;
    }
    assert!(
        modes
            .set_waf_mode_override("overflow", WafMode::Block)
            .is_err()
    );
    assert!(modes.set_waf_mode_override("scope-0", WafMode::Off).is_ok());

    let mut overlay = RuntimeOverlay::default();
    for idx in 0..nginora_config::MAX_OVERLAY_IP_BANS {
        let addr = format!(
            "10.{}.{}.{}",
            (idx >> 16) & 255,
            (idx >> 8) & 255,
            idx & 255
        );
        overlay.upsert_ip_ban(IpBanEntry {
            cidr: format!("{addr}/32")
                .parse::<IpNet>()
                .map_err(|err| err.to_string())?,
            expires_at_unix: None,
            reason: String::new(),
            created_by: String::new(),
        })?;
    }
    assert_eq!(overlay.ip_bans.len(), nginora_config::MAX_OVERLAY_IP_BANS);
    let overflow = IpBanEntry {
        cidr: "192.0.2.1/32"
            .parse::<IpNet>()
            .map_err(|err| err.to_string())?,
        expires_at_unix: None,
        reason: String::new(),
        created_by: String::new(),
    };
    assert!(overlay.upsert_ip_ban(overflow).is_err());
    overlay.ip_bans.insert(
        "192.0.2.1/32".to_owned(),
        IpBanEntry {
            cidr: "192.0.2.1/32"
                .parse::<IpNet>()
                .map_err(|err| err.to_string())?,
            expires_at_unix: None,
            reason: String::new(),
            created_by: String::new(),
        },
    );
    assert!(overlay.validate_limits().is_err());
    Ok(())
}

#[test]
fn all_benchmark_configs_validate_cleanly() -> TestResult {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let root = Path::new(manifest_dir).join("../..");

    let conf_paths = [
        "examples/production/api-gateway.conf",
        "examples/production/grpc-websocket.conf",
        "examples/production/multi-tenant-acme.conf",
        "examples/production/php-fpm-wordpress.conf",
        "examples/production/waf-strict.conf",
        "benches/configs/nginora-http1.conf",
        "benches/configs/nginx-http1.conf",
        "benches/configs/nginora-h2-tls.conf",
        "benches/configs/nginx-h2-tls.conf",
        "benches/configs/nginora-waf.conf",
        "benches/configs/nginx-waf.conf",
        "benches/configs/nginora-reload.conf",
        "benches/configs/nginx-reload.conf",
    ];

    let mut failures = Vec::new();
    for rel in conf_paths {
        let p = root.join(rel);
        if p.exists()
            && let Err(fail) = validate_file_with_options(&p, &CompileOptions::default())
        {
            failures.push(format!("{rel} failed:\n{}", fail.render_miette()));
        }
    }
    if !failures.is_empty() {
        return Err(failures.join("\n---\n"));
    }
    Ok(())
}

#[test]
fn cli_global_directives_prefix_geo_split_clients_and_nested_locations() -> TestResult {
    let src = r#"
        daemon off;
        http {
            proxy_cache_path /var/cache/nginora levels=1:2 keys_zone=disk_cache:32m max_size=2g;
            proxy_set_header X-Global 1;

            geo $internal_net {
                default 0;
                10.0.0.0/8 1;
                192.168.0.0/16 1;
            }

            split_clients "${remote_addr}canary" $variant {
                10.5% canary;
                *     stable;
            }

            server {
                listen 8080;
                proxy_intercept_errors on;
                location /app/ {
                    proxy_cache disk_cache;
                    proxy_cache_valid 200 302 10m;
                    proxy_set_header X-App 1 inherit;
                    location /app/admin/ {
                        internal;
                        proxy_intercept_errors off;
                        if ($internal_net != 1) {
                            return 403;
                        }
                        proxy_pass http://unix:/run/app.sock:/admin/;
                    }
                }
            }
        }
    "#;

    let report = compile_from_str_with_options(
        src,
        &CompileOptions {
            strict: true,
            global_directives: Some("daemon on; worker_processes 8;".to_owned()),
            ..CompileOptions::default()
        },
    )
    .map_err(|f| f.render_miette())?;

    let cfg = &report.output.config;
    assert!(cfg.main.daemon);
    assert_eq!(cfg.main.worker_processes, WorkerProcesses::Count(8));
    assert!(cfg.http.cache_zones.contains_key("disk_cache"));
    assert_eq!(cfg.http.geos.len(), 1);
    assert_eq!(cfg.http.split_clients.len(), 1);
    let srv = cfg.http.servers.first().ok_or("srv")?;
    let loc = srv.locations.first().ok_or("loc")?;
    assert!(loc.proxy_intercept_errors);
    assert_eq!(loc.proxy_set_headers.len(), 2);
    let nested = loc.nested_locations.first().ok_or("nested")?;
    assert!(nested.internal);
    assert!(!nested.proxy_intercept_errors);
    assert_eq!(nested.proxy_set_headers.len(), 2);
    Ok(())
}

#[test]
fn sec_003_004_005_006_cache_bypass_auth_basic_symlinks_ssrf_and_limit_except() -> TestResult {
    // auth_basic and auth_basic_user_file are natively lowered and inherited across http -> server -> location.
    let auth_out = compile_from_str(
        r#"
        http {
            auth_basic "Global";
            auth_basic_user_file /etc/nginora/global.htpasswd;
            server {
                listen 80;
                location /admin {
                    auth_basic "Admin";
                    auth_basic_user_file /etc/nginora/admin.htpasswd;
                    proxy_pass http://127.0.0.1:8080;
                }
                location /public {
                    auth_basic off;
                    proxy_pass http://127.0.0.1:8080;
                }
            }
        }
        "#,
    )
    .map_err(|e| format!("{e:?}"))?;
    let srv = auth_out
        .config
        .http
        .servers
        .first()
        .ok_or("missing server")?;
    let admin_loc = srv.locations.first().ok_or("missing /admin")?;
    let admin_auth = admin_loc.auth_basic.as_ref().ok_or("missing admin auth")?;
    assert_eq!(admin_auth.realm.as_deref(), Some("Admin"));
    assert_eq!(
        admin_auth.user_file.as_deref(),
        Some("/etc/nginora/admin.htpasswd")
    );
    let public_loc = srv.locations.get(1).ok_or("missing /public")?;
    let public_auth = public_loc
        .auth_basic
        .as_ref()
        .ok_or("missing public auth")?;
    assert_eq!(public_auth.realm, None);
    assert_eq!(
        public_auth.user_file.as_deref(),
        Some("/etc/nginora/global.htpasswd")
    );

    // Inside limit_except, auth_basic is rejected as misplaced (NGN-E0101).
    let Err(misplaced) = compile_from_str(
        "http { server { listen 80; location / { limit_except GET { auth_basic \"Admin\"; } } } }",
    ) else {
        return Err("expected misplaced auth_basic rejection inside limit_except".to_owned());
    };
    assert!(
        misplaced
            .iter()
            .any(|d| d.code == DiagnosticCode::E0101 && d.severity == Severity::Error)
    );

    // NGN-SEC-005: Default SSRF upstream_deny_cidrs populated with 12 blocks; `off` clears cleanly.
    let def_out =
        compile_from_str("http { server { listen 80; } }").map_err(|e| format!("{e:?}"))?;
    assert_eq!(def_out.config.http.upstream_deny_cidrs.len(), 12);
    assert_eq!(
        def_out.config.http.upstream_deny_cidrs,
        default_upstream_deny_cidrs()
    );
    let opt_out = compile_from_str("http { upstream_deny_cidrs off; server { listen 80; } }")
        .map_err(|e| format!("{e:?}"))?;
    assert!(opt_out.config.http.upstream_deny_cidrs.is_empty());
    assert!(
        compile_from_str("http { upstream_deny_cidrs off 10.0.0.0/8; }").is_err(),
        "mixing 'off' and CIDRs must fail with NGN-E0103"
    );

    // NGN-SEC-003, NGN-SEC-004 (`disable_symlinks`), NGN-SEC-006 (`limit_except`)
    let conf = r#"
        http {
            proxy_cache_path /var/cache/nginora keys_zone=app_cache:16m;
            proxy_cache_bypass $cookie_session $arg_nocache;
            proxy_no_cache $http_pragma;
            disable_symlinks on from=/var/www;

            server {
                listen 80;
                location /cached {
                    proxy_cache app_cache;
                    proxy_pass http://127.0.0.1:8080;
                    location /cached/override {
                        proxy_cache_bypass $http_authorization;
                        disable_symlinks if_not_owner from=$document_root;
                        proxy_pass http://127.0.0.1:8080;
                    }
                }
                location /api {
                    proxy_pass http://127.0.0.1:8081;
                    limit_except GET {
                        allow 10.0.0.0/8;
                        deny all;
                        proxy_pass http://127.0.0.1:8082;
                    }
                }
            }
        }
    "#;
    let out = compile_from_str(conf).map_err(|e| format!("{e:?}"))?;
    let srv = out.config.http.servers.first().ok_or("srv")?;
    assert_eq!(
        srv.static_files.disable_symlinks,
        DisableSymlinks::On {
            from: Some("/var/www".to_owned())
        }
    );
    let cached_loc = srv.locations.first().ok_or("cached_loc")?;
    assert_eq!(
        cached_loc.proxy_cache_bypass,
        vec!["$cookie_session", "$arg_nocache"]
    );
    assert_eq!(cached_loc.proxy_no_cache, vec!["$http_pragma"]);
    let nested_loc = cached_loc.nested_locations.first().ok_or("nested_loc")?;
    assert_eq!(nested_loc.proxy_cache_bypass, vec!["$http_authorization"]);
    assert_eq!(nested_loc.proxy_no_cache, vec!["$http_pragma"]);
    assert_eq!(
        nested_loc.static_files.disable_symlinks,
        DisableSymlinks::IfNotOwner {
            from: Some("$document_root".to_owned())
        }
    );

    let api_loc = srv.locations.get(1).ok_or("api_loc")?;
    assert_eq!(api_loc.proxy_pass.as_deref(), Some("http://127.0.0.1:8081"));
    let le = api_loc
        .limit_except
        .as_ref()
        .ok_or("limit_except missing")?;
    assert_eq!(le.methods, vec!["GET", "HEAD"]);
    assert!(le.is_method_exempt("GET"));
    assert!(le.is_method_exempt("HEAD"));
    assert!(!le.is_method_exempt("POST"));
    assert_eq!(
        le.access_rules,
        vec![
            AccessRule::Allow("10.0.0.0/8".to_owned()),
            AccessRule::Deny("all".to_owned()),
        ]
    );
    assert_eq!(le.proxy_pass.as_deref(), Some("http://127.0.0.1:8082"));

    // NGN-SEC-006: proxy_pass inside limit_except in a regex location MUST still enforce NGN-E0120!
    let Err(le_errs) = compile_from_str(
        "http { server { listen 80; location ~ ^/v1/(.*)$ { limit_except GET { proxy_pass http://127.0.0.1:8080/static; } } } }",
    ) else {
        return Err(
            "expected NGN-E0120 for static URI proxy_pass inside regex limit_except".to_owned(),
        );
    };
    assert!(le_errs.iter().any(|d| d.code == DiagnosticCode::E0120));
    Ok(())
}

#[test]
fn sec_017_052_057_071_075_validate_ir_tokens_var_duplicates_usize_and_localhost() -> TestResult {
    // NGN-SEC-071: SizeBytes::as_usize saturates instead of truncating
    assert_eq!(SizeBytes(u64::MAX).as_usize(), usize::MAX);
    assert_eq!(SizeBytes(4096).as_usize(), 4096);

    // NGN-SEC-075: localhost normalization and loopback validation
    assert_eq!(
        normalize_listen_addr("localhost:9443"),
        Ok("127.0.0.1:9443".to_owned())
    );
    assert_eq!(
        normalize_listen_addr("LOCALHOST"),
        Ok("127.0.0.1:80".to_owned())
    );
    assert!(is_loopback_listen_addr("127.0.0.1:9443"));
    assert!(is_loopback_listen_addr("localhost:9443"));
    assert!(!is_loopback_listen_addr("localhost:notaport"));

    let admin_localhost =
        compile_from_str("admin_api { listen localhost:9443; }").map_err(|e| format!("{e:?}"))?;
    assert_eq!(
        admin_localhost
            .config
            .admin_api
            .as_ref()
            .ok_or("admin_api")?
            .listen,
        "127.0.0.1:9443"
    );

    // NGN-SEC-052: Empty / whitespace bearer_token rejected in .conf and validate_ir
    assert!(compile_from_str("admin_api { listen 127.0.0.1:9443; bearer_token \"\"; }").is_err());
    assert!(
        compile_from_str("admin_api { listen 127.0.0.1:9443; bearer_token \"bad token\"; }")
            .is_err()
    );

    // NGN-SEC-057: Duplicate target variable across map / geo / split_clients rejected
    let Err(dup_errs) = compile_from_str(
        r#"
        http {
            map $host $route_tag { default a; }
            geo $route_tag { default b; }
        }
        "#,
    ) else {
        return Err("duplicate target variable across map and geo must fail".to_owned());
    };
    assert!(dup_errs.iter().any(|d| d.code == DiagnosticCode::E0103));

    // NGN-SEC-017: validate_ir catches security & semantic errors on raw JSON-deserialized IR
    let mut bad_ir = NginoraConfig {
        admin_api: Some(AdminApiConfig {
            listen: "0.0.0.0:9443".to_owned(),
            ssl: false,
            bearer_tokens: vec![SecretString::new("")],
            ..AdminApiConfig::default()
        }),
        ..NginoraConfig::default()
    };
    bad_ir.http.rate_limit_backend = Some(RateLimitBackendConfig {
        url: SecretString::new("redis://127.0.0.1:6379"),
        prefix: "rl:".to_owned(),
        timeout: DurationSpec::from_millis(50),
        fail_open: false,
    });
    bad_ir.http.maps.push(MapConfig {
        source: "$v2".to_owned(),
        target: "v1".to_owned(),
        default_value: None,
        hostnames: false,
        entries: Vec::new(),
    });
    bad_ir.http.geos.push(GeoConfig {
        source: Some("$v1".to_owned()),
        target: "v2".to_owned(),
        default_value: None,
        entries: vec![("not-a-cidr".to_owned(), "1".to_owned())],
    });
    bad_ir.http.servers.push(ServerConfig {
        locations: vec![LocationConfig {
            modifier: LocationModifier::RegexCaseSensitive,
            pattern: "[unclosed".to_owned(),
            proxy_pass: Some("http://127.0.0.1:8080/static".to_owned()),
            ..LocationConfig::default()
        }],
        ..ServerConfig::default()
    });

    let diags = validate_ir(&bad_ir);
    assert!(diags.iter().any(|d| d.code == DiagnosticCode::E0140));
    assert!(diags.iter().any(|d| d.code == DiagnosticCode::E0150));
    assert!(diags.iter().any(|d| d.code == DiagnosticCode::E0135));
    assert!(diags.iter().any(|d| d.code == DiagnosticCode::E0120));
    assert!(diags.iter().any(|d| d.code == DiagnosticCode::E0103));
    Ok(())
}

#[test]
fn sec_019_023_025_029_043_047_058_059_waf_headers_geo_redis_and_overlay() -> TestResult {
    // NGN-SEC-025: geo proxy/delete/ranges/proxy_recursive fail closed with NGN-E0199
    for geo_sub in [
        "proxy 10.0.0.0/8;",
        "delete 127.0.0.1;",
        "ranges;",
        "proxy_recursive;",
    ] {
        let src = format!("http {{ geo $g {{ default 0; {geo_sub} }} }}");
        let Err(errs) = compile_from_str(&src) else {
            return Err(format!("expected NGN-E0199 for geo '{geo_sub}'"));
        };
        assert!(errs.iter().any(|d| d.code == DiagnosticCode::E0199));
    }

    // NGN-SEC-029: rate_limit_backend fail_closed -> NGN-E0150; fail_open -> NGN-W0220
    let Err(rlb_closed) = compile_from_str(
        "http { rate_limit_backend redis://127.0.0.1:6379/0 on_error=fail_closed; }",
    ) else {
        return Err("expected NGN-E0150 for rate_limit_backend on_error=fail_closed".to_owned());
    };
    assert!(rlb_closed.iter().any(|d| d.code == DiagnosticCode::E0150));

    let rlb_open = compile_from_str(
        "http { rate_limit_backend redis://127.0.0.1:6379/0 on_error=fail_open; }",
    )
    .map_err(|e| format!("{e:?}"))?;
    assert!(
        rlb_open
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::W0220 && d.severity == Severity::Warning)
    );

    // NGN-SEC-058: set_real_ip_from / real_ip_header inside server or location (and gzip in main) rejected (NGN-E0101);
    // gzip in server/location is supported since v0.1.6.
    for misplaced in [
        "http { server { listen 80; set_real_ip_from 10.0.0.0/8; } }",
        "http { server { listen 80; real_ip_header X-Forwarded-For; } }",
        "http { server { listen 80; location / { set_real_ip_from 10.0.0.0/8; } } }",
        "gzip on;",
    ] {
        let Err(errs) = compile_from_str(misplaced) else {
            return Err(format!("expected NGN-E0101 for: {misplaced}"));
        };
        assert!(errs.iter().any(|d| d.code == DiagnosticCode::E0101));
    }

    // NGN-SEC-019, NGN-SEC-043, NGN-SEC-047, NGN-SEC-058 (per-server/location overrides)
    let out = compile_from_str(
        r#"
        http {
            large_client_header_buffers 8 16k;
            http2_max_concurrent_streams 256;
            underscores_in_headers off;
            waf {
                mode detect_only;
                ruleset crs_core;
            }
            server {
                listen 80;
                server_name Api.Example.Com;
                underscores_in_headers on;
                merge_slashes off;
                server_tokens on;
                large_client_header_buffers 2 4k;
                http2_max_concurrent_streams 64;
                location /strict {
                    access_log off;
                    waf { ruleset crs_strict; }
                    return 200 "strict";
                }
                location /health {
                    waf_mode off;
                    return 200 "ok";
                }
                location /admin {
                    return 200 "admin";
                }
            }
        }
        "#,
    )
    .map_err(|e| format!("{e:?}"))?;

    assert_eq!(
        out.config.http.large_client_header_buffers,
        LargeClientHeaderBuffers {
            count: 8,
            size: SizeBytes(16 * 1024),
        }
    );
    assert_eq!(
        out.config.http.large_client_header_buffers.total_bytes(),
        128 * 1024
    );
    assert_eq!(out.config.http.http2_max_concurrent_streams, 256);
    assert!(!out.config.http.underscores_in_headers);
    let http_waf = out.config.http.waf.as_ref().ok_or("http waf")?;
    assert!(http_waf.allow_compressed_request_body);
    assert!(http_waf.mode_explicit);

    let srv = out.config.http.servers.first().ok_or("srv")?;
    assert!(srv.underscores_in_headers);
    assert_eq!(srv.merge_slashes, Some(false));
    assert_eq!(srv.server_tokens, Some(true));
    assert_eq!(
        srv.large_client_header_buffers,
        Some(LargeClientHeaderBuffers {
            count: 2,
            size: SizeBytes(4 * 1024),
        })
    );
    assert_eq!(srv.http2_max_concurrent_streams, Some(64));
    assert!(!srv.waf.as_ref().ok_or("srv waf")?.mode_explicit);

    let strict_loc = srv.locations.first().ok_or("strict_loc")?;
    assert_eq!(strict_loc.access_logs.len(), 1);
    assert!(strict_loc.access_logs.first().ok_or("al")?.off);
    let strict_waf = strict_loc.waf.as_ref().ok_or("strict_waf")?;
    assert_eq!(strict_waf.ruleset, WafRuleset::CrsStrict);
    assert!(
        !strict_waf.allow_compressed_request_body,
        "crs_strict MUST default allow_compressed_request_body to false (NGN-SEC-043)"
    );
    assert!(!strict_waf.mode_explicit);

    let health_loc = srv.locations.get(1).ok_or("health_loc")?;
    assert!(health_loc.waf.as_ref().ok_or("health_waf")?.mode_explicit);

    // NGN-SEC-023 & NGN-SEC-059: RuntimeOverlay 4-tier specificity + explicit child mode preservation
    let mut http_overlay = RuntimeOverlay::default();
    http_overlay.set_waf_mode_override("http", WafMode::Block)?;
    let merged_http = http_overlay.apply(&out.config, 1_000);
    let m_srv = merged_http.http.servers.first().ok_or("m_srv")?;
    assert_eq!(
        m_srv
            .locations
            .first()
            .ok_or("l0")?
            .waf
            .as_ref()
            .ok_or("w0")?
            .mode,
        WafMode::Block
    );
    assert_eq!(
        m_srv
            .locations
            .get(1)
            .ok_or("l1")?
            .waf
            .as_ref()
            .ok_or("w1")?
            .mode,
        WafMode::Off,
        "explicit child waf_mode off; must not be clobbered by global 'http' override"
    );

    let mut prec_overlay = RuntimeOverlay::default();
    prec_overlay.set_waf_mode_override("server:api.example.com", WafMode::Off)?;
    prec_overlay.set_waf_mode_override("location:/admin", WafMode::Block)?;
    let merged_prec = prec_overlay.apply(&out.config, 1_000);
    let p_srv = merged_prec.http.servers.first().ok_or("p_srv")?;
    assert_eq!(
        p_srv
            .locations
            .first()
            .ok_or("l0")?
            .waf
            .as_ref()
            .ok_or("w0")?
            .mode,
        WafMode::Off
    );
    assert_eq!(
        p_srv
            .locations
            .get(2)
            .ok_or("l2")?
            .waf
            .as_ref()
            .ok_or("w2")?
            .mode,
        WafMode::Block,
        "'location:/admin' override must take precedence over broader 'server:api.example.com' override"
    );
    Ok(())
}

#[test]
fn sec_031_032_048_053_overlay_symlinks_cli_g_include_limits_and_miette_redaction() -> TestResult {
    let dir = TempDir::new().map_err(|e| e.to_string())?;

    // NGN-SEC-031: RuntimeOverlay::save_atomic & load_from_file reject symlinks and insecure modes
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let real_target = dir.path().join("victim.txt");
        std::fs::write(&real_target, "do-not-clobber").map_err(|e| e.to_string())?;
        let symlink_overlay = dir.path().join("symlink_overlay.json");
        std::os::unix::fs::symlink(&real_target, &symlink_overlay).map_err(|e| e.to_string())?;

        let overlay = RuntimeOverlay::default();
        assert!(
            overlay.save_atomic(&symlink_overlay).is_err(),
            "save_atomic must refuse to overwrite a symlink target"
        );
        assert_eq!(
            std::fs::read_to_string(&real_target).map_err(|e| e.to_string())?,
            "do-not-clobber"
        );
        assert!(
            RuntimeOverlay::load_from_file(&symlink_overlay).is_err(),
            "load_from_file must refuse symlink overlay files"
        );

        let valid_overlay = dir.path().join("valid_overlay.json");
        overlay
            .save_atomic(&valid_overlay)
            .map_err(|e| e.to_string())?;
        std::fs::set_permissions(&valid_overlay, std::fs::Permissions::from_mode(0o644))
            .map_err(|e| e.to_string())?;
        assert!(
            RuntimeOverlay::load_from_file(&valid_overlay).is_err(),
            "load_from_file must reject world-readable 0644 overlay files"
        );
    }

    // NGN-SEC-032: CLI `-g` rejects `include`, blocks, and non-main directives
    for bad_g in [
        "include /etc/passwd;",
        "http { server { listen 80; } }",
        "admin_api { listen 0.0.0.0:9999; }",
        "proxy_pass http://127.0.0.1:8080;",
    ] {
        let res = compile_from_str_with_options(
            "worker_processes 2;",
            &CompileOptions {
                global_directives: Some(bad_g.to_owned()),
                ..CompileOptions::default()
            },
        );
        let Err(fail) = res else {
            return Err(format!("expected CLI -g rejection for: {bad_g}"));
        };
        assert!(
            fail.diagnostics
                .iter()
                .any(|d| d.code == DiagnosticCode::E0101)
        );
    }

    // NGN-SEC-048:
    // (a) CompileOptions::for_api_push() rejects `include`
    let Err(api_inc_fail) =
        compile_from_str_with_options("include /etc/passwd;", &CompileOptions::for_api_push())
    else {
        return Err("API push CompileOptions must reject include directives".to_owned());
    };
    assert!(
        api_inc_fail
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::E0101)
    );

    // (b) Interleaved include + block nesting > 128 fails cleanly with NGN-E0006 (zero stack overflow)
    // Build 4 files, each opening 35 nested `location` blocks and including the next (`4 * 35 = 140 > 128`).
    for idx in 0..4_usize {
        let mut snippet = String::new();
        for d in 0..35_usize {
            snippet.push_str(&format!("location /l_{idx}_{d}/ {{\n"));
        }
        if idx < 3 {
            snippet.push_str(&format!("include deep_{}.conf;\n", idx + 1));
        } else {
            snippet.push_str("return 200 \"leaf\";\n");
        }
        for _ in 0..35_usize {
            snippet.push_str("}\n");
        }
        std::fs::write(dir.path().join(format!("deep_{idx}.conf")), snippet)
            .map_err(|e| e.to_string())?;
    }
    let deep_root = dir.path().join("deep_root.conf");
    std::fs::write(
        &deep_root,
        "http { server { listen 80; include deep_0.conf; } }\n",
    )
    .map_err(|e| e.to_string())?;
    let Err(deep_errs) = validate_file(&deep_root) else {
        return Err("merged block depth > 128 across includes must fail with NGN-E0006".to_owned());
    };
    assert!(deep_errs.iter().any(|d| d.code == DiagnosticCode::E0006));

    // (c) DAG include fanout > MAX_TOTAL_INCLUDES (1024) fails cleanly with NGN-E0006
    // 5 levels with fanout 5 -> 5 + 25 + 125 + 625 + 3125 = 3905 > 1024!
    std::fs::write(dir.path().join("dag_5.conf"), "# leaf\n").map_err(|e| e.to_string())?;
    for lvl in (0..5_usize).rev() {
        let next = format!("include dag_{}.conf;\n", lvl + 1).repeat(5);
        std::fs::write(dir.path().join(format!("dag_{lvl}.conf")), next)
            .map_err(|e| e.to_string())?;
    }
    let Err(dag_errs) = validate_file(&dir.path().join("dag_0.conf")) else {
        return Err("DAG include bomb > 1024 expansions must fail with NGN-E0006".to_owned());
    };
    assert!(dag_errs.iter().any(|d| d.code == DiagnosticCode::E0006));

    // (d) Non-regular file (directory) included directly fails cleanly with NGN-E0004
    let sub_dir = dir.path().join("not_a_regular_file_dir");
    std::fs::create_dir_all(&sub_dir).map_err(|e| e.to_string())?;
    let dir_inc_root = dir.path().join("dir_inc_root.conf");
    std::fs::write(&dir_inc_root, "include not_a_regular_file_dir;\n")
        .map_err(|e| e.to_string())?;
    let Err(dir_inc_errs) = validate_file(&dir_inc_root) else {
        return Err("including a directory must fail with NGN-E0004".to_owned());
    };
    assert!(dir_inc_errs.iter().any(|d| d.code == DiagnosticCode::E0004));

    // (e) Glob match cap > MAX_GLOB_MATCHES (512)
    let glob_dir = dir.path().join("many.d");
    std::fs::create_dir_all(&glob_dir).map_err(|e| e.to_string())?;
    for i in 0..=MAX_GLOB_MATCHES {
        std::fs::write(glob_dir.join(format!("f_{i:04}.conf")), "# ok\n")
            .map_err(|e| e.to_string())?;
    }
    let glob_root = dir.path().join("glob_root.conf");
    std::fs::write(&glob_root, "include many.d/*.conf;\n").map_err(|e| e.to_string())?;
    let Err(glob_errs) = validate_file(&glob_root) else {
        return Err("glob matching > 512 files must fail with NGN-E0006".to_owned());
    };
    assert!(glob_errs.iter().any(|d| d.code == DiagnosticCode::E0006));

    // (e) Oversized input > MAX_CONFIG_FILE_BYTES (10 MiB) rejected immediately
    let huge = " ".repeat((MAX_CONFIG_FILE_BYTES as usize) + 16);
    let Err(huge_errs) = compile_from_str(&huge) else {
        return Err("oversized > 10 MiB config input must fail with NGN-E0004".to_owned());
    };
    assert!(huge_errs.iter().any(|d| d.code == DiagnosticCode::E0004));

    // NGN-SEC-053: Multi-arg `bearer_token`, `secret_file` SecretString, non-echoed Redis URL,
    // and `miette` graphical snippet redaction on BOTH semantic and syntax errors!
    let tok1 = " ultra_secret_tok_alpha_111 ";
    let tok1 = tok1.trim();
    let tok2 = "ultra_secret_tok_beta_222";
    let sf_secret = "/etc/nginora/secret_hmac_key_333";
    let redis_pw = "redis_master_pwd_444";

    let valid_multi = format!(
        r#"
        admin_api {{
            listen 127.0.0.1:9443;
            bearer_token {tok1} {tok2}; # inline comment
        }}
        http {{
            waf {{
                mode challenge;
                js_challenge {{
                    secret_file {sf_secret};
                }}
            }}
        }}
        "#
    );
    let rep = compile_from_str_with_options(&valid_multi, &CompileOptions::default())
        .map_err(|f| f.render_miette())?;
    let dump_json = rep
        .output
        .config
        .to_json_pretty()
        .map_err(|e| e.to_string())?;
    assert!(!rep.expanded_conf.contains(tok1));
    assert!(!rep.expanded_conf.contains(tok2));
    assert!(!rep.expanded_conf.contains(sf_secret));
    assert!(!dump_json.contains(sf_secret));

    // Invalid Redis URL scheme + semantic error adjacent to multi-arg bearer_token
    let sem_err_src = format!(
        "admin_api {{\n    listen 127.0.0.1:9443;\n    bearer_token {tok1} {tok2};\n}}\nhttp {{\n    rate_limit_backend http://:{redis_pw}@127.0.0.1:6379/0;\n    unknown_bad_directive 1;\n}}\n"
    );
    let Err(sem_fail) = compile_from_str_with_options(&sem_err_src, &CompileOptions::default())
    else {
        return Err("expected semantic failure".to_owned());
    };
    let rendered_sem = sem_fail.render_miette();
    assert!(
        !rendered_sem.contains(tok1),
        "miette leaked tok1: {rendered_sem}"
    );
    assert!(
        !rendered_sem.contains(tok2),
        "miette leaked tok2: {rendered_sem}"
    );
    assert!(
        !rendered_sem.contains(redis_pw),
        "miette or rate_limit_backend error leaked redis password: {rendered_sem}"
    );
    assert!(rendered_sem.contains("unknown_bad_directive"));

    // Syntax error (unterminated string) on line right after bearer_token AND on bearer_token itself
    let syn_err_src =
        format!("admin_api {{\n    bearer_token {tok1} {tok2};\n    listen \"127.0.0.1:9443\n}}\n");
    let Err(syn_fail) = compile_from_str_with_options(&syn_err_src, &CompileOptions::default())
    else {
        return Err("expected syntax failure".to_owned());
    };
    let rendered_syn = syn_fail.render_miette();
    assert!(
        !rendered_syn.contains(tok1),
        "syntax-error miette leaked tok1"
    );
    assert!(
        !rendered_syn.contains(tok2),
        "syntax-error miette leaked tok2"
    );

    let unterm_secret_src = format!("admin_api {{\n    bearer_token \"{tok1}\n");
    let Err(unterm_fail) =
        compile_from_str_with_options(&unterm_secret_src, &CompileOptions::default())
    else {
        return Err("expected unterminated secret string failure".to_owned());
    };
    let rendered_unterm = unterm_fail.render_miette();
    assert!(
        !rendered_unterm.contains(tok1),
        "unterminated secret string leaked in miette: {rendered_unterm}"
    );
    Ok(())
}

proptest! {
    #[test]
    fn proptest_unit_parsers_and_compiler_never_panic(
        raw in "\\PC{0,64}",
        n in 1_u64..10_000_u64,
        port in 1_u16..=65_535_u16,
    ) {
        // Arbitrary random Unicode strings must never panic any unit parser or full compiler
        let _ = SizeBytes::parse(&raw);
        let _ = DurationSpec::parse(&raw);
        let _ = RateSpec::parse(&raw);
        let _ = normalize_listen_addr(&raw);
        let _ = compile_from_str(&raw);

        // Structured valid values must parse deterministically
        prop_assert_eq!(SizeBytes::parse(&format!("{n}k")), Ok(SizeBytes(n * 1024)));
        prop_assert_eq!(SizeBytes::parse(&format!("{n}M")), Ok(SizeBytes(n * 1024 * 1024)));
        prop_assert_eq!(DurationSpec::parse(&format!("{n}ms")), Ok(DurationSpec::from_millis(n)));
        prop_assert_eq!(DurationSpec::parse(&format!("{n}s")), Ok(DurationSpec::from_secs(n)));
        prop_assert_eq!(
            RateSpec::parse(&format!("{n}r/s")),
            Ok(RateSpec { requests: n, period: DurationSpec::from_secs(1) })
        );
        prop_assert_eq!(
            normalize_listen_addr(&format!("*:{port}")),
            Ok(format!("0.0.0.0:{port}"))
        );
    }
}

#[test]
fn p0_proxy_redirect_rules_and_tier3_directives_lowered_and_inherited() -> TestResult {
    let out = compile_from_str(
        r#"
        http {
            proxy_cache_path /var/cache/nginora keys_zone=api_cache:10m;
            proxy_cache_lock on;
            proxy_cache_use_stale error timeout updating http_502 http_503;
            proxy_cache_valid 200 302 10m;
            proxy_cache_methods GET HEAD POST;
            proxy_cache_min_uses 3;
            proxy_pass_request_body off;
            proxy_pass_request_headers off;
            absolute_redirect off;
            port_in_redirect off;
            server_name_in_redirect on;
            fastcgi_intercept_errors on;
            proxy_redirect http://backend:8080/ https://public.example.com/;
            proxy_redirect ~*^http://([^:]+):\d+(/.*)$ https://$1$2;

            server {
                listen 80;
                location /inherit {
                    proxy_cache api_cache;
                    proxy_pass http://127.0.0.1:8080;
                }
                location /override {
                    proxy_redirect off;
                    proxy_cache_lock off;
                    proxy_cache_use_stale off;
                    proxy_cache_min_uses 1;
                    proxy_pass_request_body on;
                    proxy_pass_request_headers on;
                    absolute_redirect on;
                    port_in_redirect on;
                    server_name_in_redirect off;
                    fastcgi_intercept_errors off;
                    proxy_pass http://127.0.0.1:8080;
                }
                location /default-redirect {
                    proxy_redirect default;
                    proxy_pass http://127.0.0.1:8080;
                }
            }
        }
        "#,
    )
    .map_err(|e| format!("{e:?}"))?;

    // None of the promoted directives may emit Tier-3 no-op notice NGN-I0301.
    assert!(
        !out.diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::I0301),
        "unexpected NGN-I0301 diagnostics: {:?}",
        out.diagnostics
    );

    let srv = out.config.http.servers.first().ok_or("missing server")?;
    let inherit = srv.locations.first().ok_or("missing /inherit")?;
    assert!(inherit.proxy_cache_lock);
    assert_eq!(
        inherit.proxy_cache_use_stale,
        vec!["error", "timeout", "updating", "http_502", "http_503"]
    );
    assert_eq!(inherit.proxy_cache_valid.len(), 1);
    assert_eq!(inherit.proxy_cache_methods, vec!["GET", "HEAD", "POST"]);
    assert_eq!(inherit.proxy_cache_min_uses, 3);
    assert!(!inherit.proxy_pass_request_body);
    assert!(!inherit.proxy_pass_request_headers);
    assert!(!inherit.absolute_redirect);
    assert!(!inherit.port_in_redirect);
    assert!(inherit.server_name_in_redirect);
    assert!(inherit.fastcgi_intercept_errors);
    assert_eq!(
        inherit.proxy_redirect_rules,
        vec![
            ProxyRedirectRule::Exact {
                from: "http://backend:8080/".to_owned(),
                to: "https://public.example.com/".to_owned(),
            },
            ProxyRedirectRule::Regex {
                pattern: r"^http://([^:]+):\d+(/.*)$".to_owned(),
                case_insensitive: true,
                replacement: "https://$1$2".to_owned(),
            },
        ]
    );
    assert_eq!(inherit.proxy_redirects.len(), 2);

    let over = srv.locations.get(1).ok_or("missing /override")?;
    assert_eq!(over.proxy_redirect_rules, vec![ProxyRedirectRule::Off]);
    assert!(over.proxy_redirects.is_empty());
    assert!(!over.proxy_cache_lock);
    assert!(over.proxy_cache_use_stale.is_empty());
    assert_eq!(over.proxy_cache_min_uses, 1);
    assert!(over.proxy_pass_request_body);
    assert!(over.proxy_pass_request_headers);
    assert!(over.absolute_redirect);
    assert!(over.port_in_redirect);
    assert!(!over.server_name_in_redirect);
    assert!(!over.fastcgi_intercept_errors);

    let def_loc = srv.locations.get(2).ok_or("missing /default-redirect")?;
    assert_eq!(
        def_loc.proxy_redirect_rules,
        vec![ProxyRedirectRule::Default]
    );
    assert_eq!(
        def_loc.proxy_redirects,
        vec![("default".to_owned(), "default".to_owned())]
    );
    Ok(())
}

#[test]
fn p0_listen_socket_options_http3_quic_and_tier2_classification() -> TestResult {
    let base = compile_from_str(
        r#"
        admin_api {
            listen 127.0.0.1:9099;
            bearer_token "tok";
        }
        metrics {
            listen 127.0.0.1:9100;
        }
        tracing {
            otlp_endpoint http://127.0.0.1:4317/v1/traces;
        }
        http {
            http3 on;
            quic_retry on;
            server {
                listen 443 ssl http2 backlog=4096 so_keepalive=30s:10s:5 rcvbuf=65536 sndbuf=128k fastopen=256;
                listen [::]:443 quic reuseport ipv6only=on;
                ssl_certificate /etc/nginora/cert.pem;
                ssl_certificate_key /etc/nginora/key.pem;
                http3 on;
                quic_retry off;
                location / { return 200 "ok"; }
            }
        }
        "#,
    )
    .map_err(|e| format!("{e:?}"))?;

    assert!(base.config.http.http3);
    assert!(base.config.http.quic_retry);
    let srv = base.config.http.servers.first().ok_or("missing server")?;
    assert!(srv.http3);
    assert!(!srv.quic_retry);
    let l0 = srv.listens.first().ok_or("missing listen 0")?;
    assert_eq!(l0.backlog, Some(4096));
    assert_eq!(l0.so_keepalive.as_deref(), Some("30s:10s:5"));
    assert_eq!(l0.rcvbuf, Some(SizeBytes(65536)));
    assert_eq!(l0.sndbuf, Some(SizeBytes(128 * 1024)));
    assert_eq!(l0.fastopen, Some(256));
    assert!(!l0.quic);

    let l1 = srv.listens.get(1).ok_or("missing listen 1")?;
    assert!(l1.quic);
    assert!(l1.reuseport);
    assert_eq!(l1.ipv6only, Some(true));

    // Changing WAF / GeoIP / cache / auth stays Tier-1 SoftReloadable.
    let mut soft_cfg = base.config.clone();
    soft_cfg
        .http
        .servers
        .first_mut()
        .and_then(|s| s.locations.first_mut())
        .ok_or("missing location")?
        .waf_location
        .allow_countries = vec!["US".to_owned()];
    assert_eq!(
        ConfigDiff::classify(&base.config, &soft_cfg).tier,
        ReloadTier::Tier1Soft
    );

    // Changing QUIC listeners, stream, admin_api bind, metrics bind, or tracing endpoint -> Tier-2 Upgrade.
    let mut quic_changed = base.config.clone();
    quic_changed
        .http
        .servers
        .first_mut()
        .and_then(|s| s.listens.get_mut(1))
        .ok_or("missing quic listen")?
        .quic = false;
    assert_eq!(
        ConfigDiff::classify(&base.config, &quic_changed).tier,
        ReloadTier::Tier2Upgrade
    );

    let mut admin_changed = base.config.clone();
    if let Some(ref mut a) = admin_changed.admin_api {
        a.listen = "127.0.0.1:9199".to_owned();
    }
    assert_eq!(
        ConfigDiff::classify(&base.config, &admin_changed).tier,
        ReloadTier::Tier2Upgrade
    );

    // JSON roundtrip redacts SecretString fields (like `ssl_certificate_key`) to `"[REDACTED]"`;
    // `ConfigDiff::classify` must keep that Tier-1 soft-reloadable while flagging real key changes.
    let roundtrip_json = serde_json::to_string(&base.config).map_err(|e| format!("{e:?}"))?;
    let mut json_roundtrip_cfg: NginoraConfig =
        serde_json::from_str(&roundtrip_json).map_err(|e| format!("{e:?}"))?;
    json_roundtrip_cfg.http.server_tokens = true;
    assert_eq!(
        ConfigDiff::classify(&base.config, &json_roundtrip_cfg).tier,
        ReloadTier::Tier1Soft
    );
    if let Some(ref mut a) = admin_changed.admin_api {
        a.listen = "127.0.0.1:9191".to_owned();
        a.ssl_certificate_key = Some(SecretString::new("/etc/nginora/other.key"));
    }
    assert_eq!(
        ConfigDiff::classify(&base.config, &admin_changed).tier,
        ReloadTier::Tier2Upgrade
    );

    let mut metrics_changed = base.config.clone();
    if let Some(ref mut m) = metrics_changed.metrics {
        m.listen = "127.0.0.1:9200".to_owned();
    }
    assert_eq!(
        ConfigDiff::classify(&base.config, &metrics_changed).tier,
        ReloadTier::Tier2Upgrade
    );

    let mut tracing_changed = base.config.clone();
    if let Some(ref mut t) = tracing_changed.tracing {
        t.otlp_endpoint = "http://127.0.0.1:4318/v1/traces".to_owned();
    }
    assert_eq!(
        ConfigDiff::classify(&base.config, &tracing_changed).tier,
        ReloadTier::Tier2Upgrade
    );

    let mut stream_changed = base.config.clone();
    stream_changed.stream = Some(StreamConfig {
        servers: vec![StreamServerConfig {
            listens: vec![StreamListenConfig {
                addr: "0.0.0.0:5432".to_owned(),
                ..StreamListenConfig::default()
            }],
            ..StreamServerConfig::default()
        }],
        ..StreamConfig::default()
    });
    assert_eq!(
        ConfigDiff::classify(&base.config, &stream_changed).tier,
        ReloadTier::Tier2Upgrade
    );
    Ok(())
}

#[test]
fn p0_waf_geoip_asn_paranoia_and_acme_eab_webhook() -> TestResult {
    let out = compile_from_str(
        r#"
        acme {
            email ops@example.com;
            challenge dns-01;
            dns_provider webhook;
            dns_zone_id Z123456;
            dns_webhook_url https://dns.internal.example/hook;
            eab_kid kid_abc;
            eab_hmac_key "super_secret_eab_hmac";
        }
        http {
            waf {
                mode block;
                ruleset custom "/etc/nginora/crs-custom.conf";
                paranoia_level 3;
                flood_threshold_rps 500;
                geoip_country_db /var/lib/geoip/Country.mmdb;
                geoip_asn_db /var/lib/geoip/ASN.mmdb;
                allow_country US CA;
                deny_country XX;
                allow_asn AS13335 15169;
                deny_asn AS64512;
            }
            server {
                listen 80;
                location /api {
                    paranoia_level 4;
                    deny_asn 64513;
                    return 200 "ok";
                }
            }
        }
        "#,
    )
    .map_err(|e| format!("{e:?}"))?;

    let acme = out.config.acme.as_ref().ok_or("missing acme")?;
    assert_eq!(
        acme.challenge,
        AcmeChallenge::Dns01 {
            provider: "webhook".to_owned()
        }
    );
    assert_eq!(acme.dns_token, None);
    assert_eq!(acme.dns_zone_id.as_deref(), Some("Z123456"));
    assert_eq!(
        acme.dns_webhook_url.as_deref(),
        Some("https://dns.internal.example/hook")
    );
    assert_eq!(acme.eab_kid.as_deref(), Some("kid_abc"));
    assert_eq!(
        acme.eab_hmac_key.as_ref().map(SecretString::expose),
        Some("super_secret_eab_hmac")
    );

    let loc = out
        .config
        .http
        .servers
        .first()
        .and_then(|s| s.locations.first())
        .ok_or("missing location")?;
    assert_eq!(loc.waf_location.paranoia_level, 4);
    assert_eq!(loc.waf_location.flood_threshold_rps, Some(500));
    assert_eq!(
        loc.waf_location
            .custom_ruleset_path
            .as_ref()
            .and_then(|p| p.to_str()),
        Some("/etc/nginora/crs-custom.conf")
    );
    assert_eq!(loc.waf_location.allow_countries, vec!["US", "CA"]);
    assert_eq!(loc.waf_location.deny_countries, vec!["XX"]);
    assert_eq!(loc.waf_location.allow_asns, vec![13335, 15169]);
    assert_eq!(loc.waf_location.deny_asns, vec![64513]);

    // Missing EAB pair or webhook URL must fail validation.
    assert!(
        compile_from_str("acme { email ops@example.com; challenge http-01; eab_kid only_kid; }")
            .is_err()
    );
    assert!(
        compile_from_str("acme { email ops@example.com; challenge dns-01; dns_provider webhook; }")
            .is_err()
    );
    Ok(())
}

#[test]
fn p1_standard_nginx_directives_and_grpc_fastcgi_stub_status() -> TestResult {
    let out = compile_from_str(
        r#"
        http {
            proxy_cache_path /var/cache/fcgi keys_zone=fcgi_zone:16m;
            upstream grpc_backend {
                server 127.0.0.1:50051;
            }
            server {
                listen 80;
                stub_status;

                location /app {
                    proxy_protocol on;
                    proxy_cookie_domain internal.local public.example.com;
                    proxy_cookie_path ~^/v1/(.*) /$1;
                    proxy_cookie_flags ~*session secure httponly samesite=lax;
                    sub_filter "http://internal" "https://public";
                    sub_filter_once off;
                    sub_filter_types text/html application/json;
                    gzip_static always;
                    brotli_static on;
                    zstd_static on;
                    brotli_comp_level 9;
                    zstd_comp_level 15;
                    autoindex on;
                    autoindex_format json;
                    autoindex_exact_size off;
                    autoindex_localtime on;
                    proxy_pass http://127.0.0.1:8080;
                }

                location /grpc.Service {
                    grpc_pass grpc_backend;
                    grpc_connect_timeout 2s;
                    grpc_read_timeout 30s;
                    grpc_send_timeout 30s;
                    grpc_next_upstream error timeout http_503;
                    grpc_set_header X-Grpc-Gw "nginora";
                    grpc_ssl_verify on;
                    grpc_ssl_trusted_certificate /etc/nginora/grpc-ca.pem;
                    grpc_ssl_certificate /etc/nginora/grpc-client.pem;
                    grpc_ssl_certificate_key /etc/nginora/grpc-client.key;
                    grpc_ssl_name grpc.internal;
                    grpc_ssl_server_name on;
                }

                location /php {
                    internal;
                    fastcgi_pass 127.0.0.1:9000;
                    fastcgi_next_upstream error timeout invalid_header;
                    fastcgi_cache fcgi_zone;
                    fastcgi_cache_key "$scheme$request_method$host$request_uri";
                    fastcgi_cache_valid 200 5m;
                    fastcgi_buffering off;
                }

                location /nginx_status {
                    stub_status on;
                }
            }
        }
        "#,
    )
    .map_err(|e| format!("{e:?}"))?;

    let srv = out.config.http.servers.first().ok_or("missing server")?;
    assert!(srv.stub_status);

    let app = srv.locations.first().ok_or("missing /app")?;
    assert!(app.proxy_protocol);
    assert_eq!(app.proxy_cookie_domains.len(), 1);
    let cookie_path = app
        .proxy_cookie_paths
        .first()
        .ok_or("missing cookie path")?;
    assert!(cookie_path.is_regex);
    let cookie_flag = app
        .proxy_cookie_flags
        .first()
        .ok_or("missing cookie flag")?;
    assert!(cookie_flag.case_insensitive);
    assert_eq!(
        cookie_flag.flags,
        vec!["secure", "httponly", "samesite=lax"]
    );
    assert_eq!(app.sub_filters.len(), 1);
    assert!(!app.sub_filter_once);
    assert_eq!(app.sub_filter_types, vec!["text/html", "application/json"]);
    assert_eq!(
        app.compression_ext.gzip_static,
        StaticCompressionMode::Always
    );
    assert_eq!(app.compression_ext.brotli_static, StaticCompressionMode::On);
    assert_eq!(app.compression_ext.zstd_static, StaticCompressionMode::On);
    assert_eq!(app.compression_ext.brotli_comp_level, 9);
    assert_eq!(app.compression_ext.zstd_comp_level, 15);
    assert_eq!(app.autoindex_options.format, AutoindexFormat::Json);
    assert!(!app.autoindex_options.exact_size);
    assert!(app.autoindex_options.localtime);

    let grpc_loc = srv.locations.get(1).ok_or("missing /grpc.Service")?;
    assert_eq!(grpc_loc.grpc_pass.as_deref(), Some("grpc_backend"));
    assert_eq!(
        grpc_loc.grpc.connect_timeout,
        Some(DurationSpec::from_secs(2))
    );
    assert_eq!(
        grpc_loc.grpc.next_upstream,
        vec!["error", "timeout", "http_503"]
    );
    assert!(grpc_loc.grpc.ssl.verify);
    assert!(grpc_loc.grpc.ssl.server_name);
    assert_eq!(grpc_loc.grpc.ssl.name.as_deref(), Some("grpc.internal"));

    let fcgi_loc = srv.locations.get(2).ok_or("missing /php")?;
    assert!(fcgi_loc.internal);
    assert_eq!(
        fcgi_loc.fastcgi_ext.next_upstream,
        vec!["error", "timeout", "invalid_header"]
    );
    assert_eq!(fcgi_loc.fastcgi_ext.cache.as_deref(), Some("fcgi_zone"));
    assert!(!fcgi_loc.fastcgi_ext.buffering);

    let status_loc = srv.locations.get(3).ok_or("missing /nginx_status")?;
    assert!(status_loc.stub_status);

    // Out-of-range brotli/zstd compression levels & undeclared fastcgi_cache must fail.
    assert!(compile_from_str("http { brotli_comp_level 12; }").is_err());
    assert!(compile_from_str("http { zstd_comp_level 22; }").is_err());
    assert!(
        compile_from_str("http { server { listen 80; location / { fastcgi_cache missing; } } }")
            .is_err()
    );
    Ok(())
}

#[test]
fn p1_stream_block_and_p3_gateway_auth_wasm_cluster() -> TestResult {
    let out = compile_from_str(
        r#"
        cluster {
            node https://node1.internal:9443;
            node https://node2.internal:9443;
            secret "cluster_hmac_secret";
            sync_interval 10s;
        }
        stream {
            upstream pg_pool {
                least_conn;
                server 10.0.1.10:5432;
                server 10.0.1.11:5432;
            }
            server {
                listen 5432 proxy_protocol reuseport;
                proxy_pass pg_pool;
                proxy_protocol on;
                proxy_connect_timeout 3s;
                proxy_timeout 120s;
                allow 10.0.0.0/8;
                deny all;
            }
            server {
                listen 53 udp;
                listen 8443 ssl_preread;
                ssl_preread on;
                proxy_pass 127.0.0.1:5353;
            }
        }
        http {
            server {
                listen 80;
                location /jwt {
                    auth_jwt "API";
                    auth_jwt_jwks_uri https://idp.example.com/.well-known/jwks.json;
                    auth_jwt_key_file /etc/nginora/jwt.pub;
                    auth_jwt_secret "jwt_inline_secret";
                    auth_jwt_alg RS256;
                    auth_jwt_iss https://idp.example.com;
                    auth_jwt_aud api.example.com;
                    wasm_filter "/opt/nginora/header_rewriter.wasm" config='{"mode":"strict"}';
                    proxy_pass http://127.0.0.1:8080;
                }
                location /apikey {
                    auth_apikey on;
                    auth_apikey_header X-API-Key;
                    auth_apikey_query api_key;
                    auth_apikey_client "key_1" "key_2";
                    proxy_pass http://127.0.0.1:8080;
                }
                location /webhook {
                    auth_hmac on;
                    auth_hmac_header X-Hub-Signature-256;
                    auth_hmac_secret "webhook_secret";
                    auth_hmac_alg sha256;
                    proxy_pass http://127.0.0.1:8080;
                }
            }
        }
        "#,
    )
    .map_err(|e| format!("{e:?}"))?;

    let cluster = out.config.cluster.as_ref().ok_or("missing cluster")?;
    assert_eq!(cluster.nodes.len(), 2);
    assert_eq!(cluster.sync_interval, DurationSpec::from_secs(10));
    assert_eq!(
        cluster.secret.as_ref().map(SecretString::expose),
        Some("cluster_hmac_secret")
    );
    assert!(!format!("{cluster:?}").contains("cluster_hmac_secret"));

    let stream = out.config.stream.as_ref().ok_or("missing stream")?;
    assert!(stream.upstreams.contains_key("pg_pool"));
    let ss0 = stream.servers.first().ok_or("missing stream server 0")?;
    let ss0_l0 = ss0.listens.first().ok_or("missing ss0 listen 0")?;
    assert!(ss0_l0.proxy_protocol);
    assert!(ss0_l0.reuseport);
    assert!(ss0.proxy_protocol);
    let ss1 = stream.servers.get(1).ok_or("missing stream server 1")?;
    assert!(ss1.listens.first().ok_or("missing ss1 listen 0")?.udp);
    assert!(
        ss1.listens
            .get(1)
            .ok_or("missing ss1 listen 1")?
            .ssl_preread
    );
    assert!(ss1.ssl_preread);

    let srv = out.config.http.servers.first().ok_or("missing server")?;
    let jwt_loc = srv.locations.first().ok_or("missing /jwt")?;
    let jwt = jwt_loc.auth_jwt.as_ref().ok_or("missing auth_jwt")?;
    assert_eq!(jwt.realm.as_deref(), Some("API"));
    assert_eq!(jwt.alg.as_deref(), Some("RS256"));
    let wf0 = jwt_loc.wasm_filters.first().ok_or("missing wasm_filter")?;
    assert_eq!(wf0.config.as_deref(), Some(r#"{"mode":"strict"}"#));

    let apikey_loc = srv.locations.get(1).ok_or("missing /apikey")?;
    let apikey = apikey_loc
        .auth_apikey
        .as_ref()
        .ok_or("missing auth_apikey")?;
    assert!(apikey.enabled);
    assert_eq!(apikey.clients.len(), 2);

    let hmac_loc = srv.locations.get(2).ok_or("missing /webhook")?;
    let hmac = hmac_loc.auth_hmac.as_ref().ok_or("missing auth_hmac")?;
    assert!(hmac.enabled);
    assert_eq!(hmac.alg.as_deref(), Some("sha256"));

    // Invalid JSON in wasm_filter config must fail validation.
    assert!(
        compile_from_str(
            "http { server { listen 80; location / { wasm_filter \"/a.wasm\" config=\"{bad\"; } } }"
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn parses_v012_nginx_apache_compat_directives() -> Result<(), String> {
    let out = compile_from_str(
        r#"
        http {
            satisfy any;
            limit_rate 50k;
            limit_rate_after 1m;
            add_trailer X-Global "ok" always;
            ssi on;
            ssi_types text/html application/xhtml+xml;
            htaccess on;
            allow_override AuthConfig FileInfo Limit;

            server {
                listen 80;
                server_name example.com www.example.com;

                valid_referers none blocked server_names *.trusted.com ~\.google\.;

                location / {
                    limit_rate 0;
                    ssi_silent_errors on;
                    add_trailer X-Route "root" inherit;
                    dav_methods PUT DELETE MKCOL COPY MOVE;
                    create_full_put_path on;
                    dav_access user:rw group:rw all:r;
                    proxy_pass http://127.0.0.1:8080;
                }

                location /override-off {
                    allow_override None;
                    proxy_pass http://127.0.0.1:8080;
                }
            }
        }
        "#,
    )
    .map_err(|e| format!("{e:?}"))?;

    assert_eq!(out.config.http.satisfy, SatisfyMode::Any);
    let srv = out.config.http.servers.first().ok_or("missing server")?;
    assert_eq!(srv.satisfy, SatisfyMode::Any);
    assert_eq!(srv.limit_rate.map(|s| s.as_u64()), Some(50 * 1024));
    assert_eq!(srv.limit_rate_after.map(|s| s.as_u64()), Some(1024 * 1024));
    let vr = srv
        .valid_referers
        .as_ref()
        .ok_or("missing valid_referers")?;
    assert!(vr.allow_none && vr.allow_blocked && vr.allow_server_names);
    assert_eq!(vr.domains, vec!["*.trusted.com"]);
    assert_eq!(vr.regexes.len(), 1);

    let loc = srv.locations.first().ok_or("missing /")?;
    assert_eq!(loc.limit_rate.map(|s| s.as_u64()), Some(0));
    assert!(loc.ssi.enabled);
    assert!(loc.ssi.silent_errors);
    assert_eq!(loc.ssi.types, vec!["text/html", "application/xhtml+xml"]);
    assert!(loc.htaccess.enabled);
    assert!(loc.htaccess.allow_auth_config);
    assert!(loc.htaccess.allow_file_info);
    assert!(loc.htaccess.allow_limit);
    assert!(!loc.htaccess.allow_indexes);
    assert_eq!(
        loc.dav.methods,
        vec![
            DavMethod::Put,
            DavMethod::Delete,
            DavMethod::Mkcol,
            DavMethod::Copy,
            DavMethod::Move,
        ]
    );
    assert!(loc.dav.create_full_put_path);
    assert_eq!(loc.dav.access_mode, 0o664);
    assert_eq!(loc.add_trailers.len(), 2);

    let loc_off = srv.locations.get(1).ok_or("missing /override-off")?;
    assert!(!loc_off.htaccess.allow_auth_config);
    assert!(!loc_off.htaccess.allow_file_info);

    // Reject invalid satisfy mode, dav_access, regex in valid_referers, and forbidden trailer name.
    assert!(compile_from_str("http { server { listen 80; satisfy invalid; } }").is_err());
    assert!(compile_from_str("http { server { listen 80; dav_access user:rwx; } }").is_err());
    assert!(compile_from_str("http { server { listen 80; valid_referers ~[unclosed; } }").is_err());
    assert!(
        compile_from_str("http { server { listen 80; add_trailer Content-Length 10; } }").is_err()
    );
    Ok(())
}

#[test]
fn audit_007_redacts_all_v02_secret_directives_in_expanded_conf_and_miette() -> TestResult {
    let secret_conf = r#"
    acme {
        email ops@example.com;
        challenge dns-01 cloudflare;
        dns_token "cf_secret_tok_123";
        eab_kid "kid_1";
        eab_hmac_key "eab_hmac_secret_987";
    }
    http {
        rate_limit_backend redis://user:redis_pw_555@127.0.0.1:6379 prefix=rl: on_error=fail_open;
        server {
            listen 80;
            location /jwt {
                auth_jwt "API";
                auth_jwt_secret "jwt_hs256_secret_abc";
                return 200 "ok";
            }
            location /hmac {
                auth_hmac on;
                auth_hmac_secret "hmac_req_secret_def";
                return 200 "ok";
            }
            location /apikey1 {
                auth_apikey on;
                auth_apikey_client "api_key_single_ghi";
                return 200 "ok";
            }
            location /apikey2 {
                auth_apikey on;
                auth_apikey_clients "api_key_multi_jkl" "api_key_multi_mno";
                return 200 "ok";
            }
            location /grpc {
                grpc_pass grpcs://10.0.0.1:50051;
                grpc_ssl_certificate /etc/nginora/grpc.crt;
                grpc_ssl_certificate_key "/etc/nginora/grpc_secret_pqr.key";
            }
        }
    }
    "#;
    let rep = compile_from_str_with_options(secret_conf, &CompileOptions::default())
        .map_err(|f| f.render_miette())?;
    for leaked in [
        "cf_secret_tok_123",
        "eab_hmac_secret_987",
        "redis_pw_555",
        "jwt_hs256_secret_abc",
        "hmac_req_secret_def",
        "api_key_single_ghi",
        "api_key_multi_jkl",
        "api_key_multi_mno",
        "grpc_secret_pqr.key",
    ] {
        assert!(
            !rep.expanded_conf.contains(leaked),
            "expanded_conf leaked secret '{leaked}'"
        );
    }
    assert!(rep.expanded_conf.contains("prefix=rl:"));

    // Error snippet rendering via miette must also redact v0.2 secret directives on the same source.
    let err_conf = r#"
    http {
        server {
            listen 80;
            auth_jwt "API";
            auth_jwt_secret "jwt_miette_secret_xyz";
            unknown_bad_directive 1;
        }
    }
    "#;
    let Err(fail) = compile_from_str_with_options(err_conf, &CompileOptions::default()) else {
        return Err("expected unknown_bad_directive failure".to_owned());
    };
    let rendered = fail.render_miette();
    assert!(!rendered.contains("jwt_miette_secret_xyz"));
    Ok(())
}

#[test]
fn audit_009_classifies_non_hot_reloadable_fields_as_tier2_and_admin_policy_as_tier1() -> TestResult
{
    let base = compile_from_str(
        r#"
        admin_api {
            listen unix:/run/nginora/admin.sock mode=0660;
            bearer_token "tok1";
            allow_api_config_push off;
            rollback_history_size 5;
        }
        metrics {
            listen 127.0.0.1:9100;
            path /metrics;
        }
        tracing {
            otlp_endpoint http://127.0.0.1:4318/v1/traces;
            service_name nginora;
            sample_ratio 0.1;
        }
        http {
            http2_max_concurrent_streams 128;
            large_client_header_buffers 4 8k;
            keepalive_timeout 65s;
            keepalive_requests 1000;
            server {
                listen 443 ssl http2;
                ssl_certificate /etc/nginora/cert.pem;
                ssl_certificate_key /etc/nginora/key.pem;
                location / { return 200 "ok"; }
            }
        }
        "#,
    )
    .map_err(|e| format!("{e:?}"))?
    .config;

    // Tier-1 soft-reloadable admin policy changes stay Tier1Soft.
    let mut admin_policy = base.clone();
    if let Some(ref mut a) = admin_policy.admin_api {
        a.bearer_tokens.push(SecretString::new("tok2"));
        a.allow_api_config_push = true;
        a.rollback_history_size = 20;
    }
    assert_eq!(
        ConfigDiff::classify(&base, &admin_policy).tier,
        ReloadTier::Tier1Soft
    );

    // Every non-hot-reloaded change must escalate to Tier2Upgrade.
    let mut c = base.clone();
    if let Some(srv) = c.http.servers.first_mut()
        && let Some(l) = srv.listens.first_mut()
    {
        l.http2 = false;
    }
    assert_eq!(
        ConfigDiff::classify(&base, &c).tier,
        ReloadTier::Tier2Upgrade
    );

    let mut c = base.clone();
    c.http.http2_max_concurrent_streams = 256;
    assert_eq!(
        ConfigDiff::classify(&base, &c).tier,
        ReloadTier::Tier2Upgrade
    );

    let mut c = base.clone();
    if let Some(srv) = c.http.servers.first_mut() {
        srv.http2_max_concurrent_streams = Some(64);
    }
    assert_eq!(
        ConfigDiff::classify(&base, &c).tier,
        ReloadTier::Tier2Upgrade
    );

    let mut c = base.clone();
    c.http.large_client_header_buffers.count = 8;
    assert_eq!(
        ConfigDiff::classify(&base, &c).tier,
        ReloadTier::Tier2Upgrade
    );

    let mut c = base.clone();
    if let Some(srv) = c.http.servers.first_mut() {
        srv.large_client_header_buffers = Some(LargeClientHeaderBuffers {
            count: 8,
            size: SizeBytes(16 * 1024),
        });
    }
    assert_eq!(
        ConfigDiff::classify(&base, &c).tier,
        ReloadTier::Tier2Upgrade
    );

    let mut c = base.clone();
    c.http.keepalive_timeout = DurationSpec::from_secs(120);
    assert_eq!(
        ConfigDiff::classify(&base, &c).tier,
        ReloadTier::Tier2Upgrade
    );

    let mut c = base.clone();
    c.http.keepalive_requests = 2000;
    assert_eq!(
        ConfigDiff::classify(&base, &c).tier,
        ReloadTier::Tier2Upgrade
    );

    let mut c = base.clone();
    c.main.grace_period_seconds = 60;
    assert_eq!(
        ConfigDiff::classify(&base, &c).tier,
        ReloadTier::Tier2Upgrade
    );

    let mut c = base.clone();
    c.main.graceful_shutdown_timeout_seconds = 600;
    assert_eq!(
        ConfigDiff::classify(&base, &c).tier,
        ReloadTier::Tier2Upgrade
    );

    let mut c = base.clone();
    if let Some(ref mut a) = c.admin_api {
        a.audit_log = Some("/var/log/nginora/audit.jsonl".to_owned());
    }
    assert_eq!(
        ConfigDiff::classify(&base, &c).tier,
        ReloadTier::Tier2Upgrade
    );

    let mut c = base.clone();
    if let Some(ref mut a) = c.admin_api {
        a.overlay_state_file = Some("/var/lib/nginora/overlay.json".to_owned());
    }
    assert_eq!(
        ConfigDiff::classify(&base, &c).tier,
        ReloadTier::Tier2Upgrade
    );

    let mut c = base.clone();
    c.acme = Some(AcmeConfig::default());
    assert_eq!(
        ConfigDiff::classify(&base, &c).tier,
        ReloadTier::Tier2Upgrade
    );

    let mut c = base.clone();
    c.cluster = Some(ClusterConfig::default());
    assert_eq!(
        ConfigDiff::classify(&base, &c).tier,
        ReloadTier::Tier2Upgrade
    );

    let mut c = base.clone();
    if let Some(ref mut m) = c.metrics {
        m.path = "/prom".to_owned();
    }
    assert_eq!(
        ConfigDiff::classify(&base, &c).tier,
        ReloadTier::Tier2Upgrade
    );

    let mut c = base.clone();
    if let Some(ref mut t) = c.tracing {
        t.sample_ratio = 0.5;
    }
    assert_eq!(
        ConfigDiff::classify(&base, &c).tier,
        ReloadTier::Tier2Upgrade
    );

    let mut c = base.clone();
    if let Some(srv) = c.http.servers.first_mut() {
        srv.ssl.prefer_server_ciphers = true;
    }
    assert_eq!(
        ConfigDiff::classify(&base, &c).tier,
        ReloadTier::Tier2Upgrade
    );

    Ok(())
}

#[test]
fn audit_016_029_outbound_url_https_ssrf_and_nonempty_auth_secrets() -> TestResult {
    // Normal .conf allows loopback http:// for local test mocks (127.0.0.1, [::1], localhost).
    for url in [
        "http://127.0.0.1:8080/jwks.json",
        "http://[::1]:8080/jwks.json",
        "http://localhost:8080/jwks.json",
        "https://idp.example.com/.well-known/jwks.json",
    ] {
        let conf = format!(
            "http {{ server {{ listen 80; location / {{ auth_jwt \"API\"; auth_jwt_jwks_uri \"{url}\"; return 200 \"ok\"; }} }} }}"
        );
        assert!(
            compile_from_str(&conf).is_ok(),
            "expected normal conf jwks_uri '{url}' to succeed"
        );
    }

    // API push rejects plaintext http:// even on loopback.
    let loopback_jwks = r#"
    http {
        server {
            listen 80;
            location / {
                auth_jwt "API";
                auth_jwt_jwks_uri "http://127.0.0.1:8080/jwks.json";
                return 200 "ok";
            }
        }
    }
    "#;
    assert!(compile_from_str_with_options(loopback_jwks, &CompileOptions::for_api_push()).is_err());

    let loopback_acme = r#"
    acme {
        email ops@example.com;
        directory "http://127.0.0.1:14000/dir";
        challenge http-01;
    }
    http { server { listen 80; return 200 "ok"; } }
    "#;
    assert!(compile_from_str(loopback_acme).is_ok());
    assert!(compile_from_str_with_options(loopback_acme, &CompileOptions::for_api_push()).is_err());

    // Non-loopback http:// and SSRF IP literals (metadata, unspecified, RFC1918, ULA, mapped v6)
    // must be rejected on both auth_jwt_jwks_uri and acme.directory.
    for bad_url in [
        "http://idp.example.com/jwks.json",
        "https://169.254.169.254/latest/meta-data",
        "https://[fe80::1]/jwks.json",
        "https://0.0.0.0/jwks.json",
        "https://[::]/jwks.json",
        "https://10.0.0.1/jwks.json",
        "https://192.168.1.10/jwks.json",
        "https://172.16.0.1/jwks.json",
        "https://100.64.0.1/jwks.json",
        "https://[fc00::1]/jwks.json",
        "https://[::ffff:127.0.0.1]/jwks.json",
    ] {
        let jwks_conf = format!(
            "http {{ server {{ listen 80; location / {{ auth_jwt \"API\"; auth_jwt_jwks_uri \"{bad_url}\"; return 200 \"ok\"; }} }} }}"
        );
        assert!(
            compile_from_str(&jwks_conf).is_err(),
            "expected jwks_uri '{bad_url}' to be rejected"
        );
        let acme_conf = format!(
            "acme {{ email ops@example.com; directory \"{bad_url}\"; challenge tls-alpn-01; }} http {{ server {{ listen 443 ssl; acme on; ssl_certificate /etc/c.pem; ssl_certificate_key /etc/k.pem; }} }}"
        );
        assert!(
            compile_from_str(&acme_conf).is_err(),
            "expected acme.directory '{bad_url}' to be rejected"
        );
    }

    // 0-byte / empty auth secrets rejected in .conf and validate_ir.
    assert!(
        compile_from_str(
            r#"http { server { listen 80; location / { auth_jwt "API"; auth_jwt_secret ""; } } }"#
        )
        .is_err()
    );
    assert!(
        compile_from_str(
            r#"http { server { listen 80; location / { auth_hmac on; auth_hmac_secret ""; } } }"#
        )
        .is_err()
    );

    let mut ir = NginoraConfig::default();
    ir.http.servers.push(ServerConfig {
        locations: vec![LocationConfig {
            pattern: "/".to_owned(),
            auth_jwt: Some(AuthJwtConfig {
                secret: Some(SecretString::new("")),
                ..AuthJwtConfig::default()
            }),
            auth_hmac: Some(AuthHmacConfig {
                secret: Some(SecretString::new("")),
                ..AuthHmacConfig::default()
            }),
            ..LocationConfig::default()
        }],
        ..ServerConfig::default()
    });
    assert!(!validate_ir(&ir).is_empty());
    Ok(())
}

#[test]
fn audit_042_075_validate_ir_parity_redacted_rejection_proxy_regexes_and_admin_mode() -> TestResult
{
    // 1. validate_ir parity checks: alg=none, whitespace API key, empty realm, unsafe stream proxy_pass.
    let mut bad_ir = NginoraConfig::default();
    bad_ir.http.auth_basic = Some(AuthBasicConfig {
        realm: Some("   ".to_owned()),
        user_file: None,
    });
    bad_ir.http.auth_jwt = Some(AuthJwtConfig {
        realm: Some(String::new()),
        alg: Some("none".to_owned()),
        ..AuthJwtConfig::default()
    });
    bad_ir.http.auth_apikey = Some(AuthApiKeyConfig {
        enabled: true,
        clients: vec![SecretString::new("bad key")],
        ..AuthApiKeyConfig::default()
    });
    bad_ir.stream = Some(StreamConfig {
        servers: vec![StreamServerConfig {
            proxy_pass: Some("10.0.0.1:5432; inject".to_owned()),
            ..StreamServerConfig::default()
        }],
        ..StreamConfig::default()
    });
    let diags = validate_ir(&bad_ir);
    assert!(
        diags.len() >= 5,
        "expected multiple parity errors: {diags:?}"
    );

    // 2. Live SecretString "[REDACTED]" placeholders rejected by validate_ir.
    let mut redacted_ir = NginoraConfig {
        admin_api: Some(AdminApiConfig {
            bearer_tokens: vec![SecretString::new("[REDACTED]")],
            ..AdminApiConfig::default()
        }),
        acme: Some(AcmeConfig {
            dns_token: Some(SecretString::new("[REDACTED]")),
            eab_hmac_key: Some(SecretString::new("[REDACTED]")),
            ..AcmeConfig::default()
        }),
        cluster: Some(ClusterConfig {
            secret: Some(SecretString::new("[REDACTED]")),
            ..ClusterConfig::default()
        }),
        ..NginoraConfig::default()
    };
    redacted_ir.http.waf = Some(WafConfig {
        js_challenge: Some(JsChallengeConfig {
            secret: Some(SecretString::new("[REDACTED]")),
            ..JsChallengeConfig::default()
        }),
        ..WafConfig::default()
    });
    redacted_ir.http.auth_jwt = Some(AuthJwtConfig {
        secret: Some(SecretString::new("[REDACTED]")),
        ..AuthJwtConfig::default()
    });
    redacted_ir.http.auth_apikey = Some(AuthApiKeyConfig {
        clients: vec![SecretString::new("[REDACTED]")],
        ..AuthApiKeyConfig::default()
    });
    redacted_ir.http.auth_hmac = Some(AuthHmacConfig {
        secret: Some(SecretString::new("[REDACTED]")),
        ..AuthHmacConfig::default()
    });
    let redacted_diags = validate_ir(&redacted_ir);
    assert!(
        redacted_diags.len() >= 8,
        "expected [REDACTED] rejections across all live auth/signing fields: {redacted_diags:?}"
    );

    // 3. proxy_redirect ~ and proxy_cookie_* ~ invalid regexes rejected in .conf compilation.
    for bad_conf in [
        r#"http { server { listen 80; location / { proxy_redirect ~[unclosed http://x; proxy_pass http://127.0.0.1:8080; } } }"#,
        r#"http { server { listen 80; location / { proxy_cookie_domain ~[unclosed example.com; proxy_pass http://127.0.0.1:8080; } } }"#,
        r#"http { server { listen 80; location / { proxy_cookie_path ~[unclosed /; proxy_pass http://127.0.0.1:8080; } } }"#,
        r#"http { server { listen 80; location / { proxy_cookie_flags ~[unclosed secure; proxy_pass http://127.0.0.1:8080; } } }"#,
    ] {
        assert!(
            compile_from_str(bad_conf).is_err(),
            "expected regex failure for {bad_conf}"
        );
    }

    // 4. World-accessible or special-mode-bit admin_api UDS modes rejected in .conf and validate_ir.
    for bad_mode in ["0666", "0777", "04750"] {
        let conf = format!("admin_api {{ listen unix:/run/nginora/admin.sock mode={bad_mode}; }}");
        assert!(
            compile_from_str(&conf).is_err(),
            "expected admin_api mode={bad_mode} to be rejected"
        );
    }
    let ir_bad_mode = NginoraConfig {
        admin_api: Some(AdminApiConfig {
            mode: Some(0o666),
            ..AdminApiConfig::default()
        }),
        ..NginoraConfig::default()
    };
    assert!(!validate_ir(&ir_bad_mode).is_empty());
    Ok(())
}

#[test]
fn audit_064_065_regex_bounds_map_escape_overlay_validation_and_trailer_blocklist() -> TestResult {
    // 1. Single regex exceeding compiled NFA/DFA limit is rejected.
    let huge_pat = "[a-z0-9_-]{1000}{200}";
    let huge_conf = format!(
        "http {{ server {{ listen 80; location ~ \"{huge_pat}\" {{ return 200 \"ok\"; }} }} }}"
    );
    assert!(compile_from_str(&huge_conf).is_err());

    // 2. Aggregate RegexSet exceeding 4 MiB compiled limit while each single regex < 1 MiB.
    let single_pat_part = "[a-z0-9_]{200}{10}";
    let mut locs_src = String::from("http { server { listen 80;\n");
    for idx in 0..80 {
        locs_src.push_str(&format!(
            "location ~ \"^/p{idx}/{single_pat_part}\" {{ return 200 \"ok\"; }}\n"
        ));
    }
    locs_src.push_str("} }");
    assert!(compile_from_str(&locs_src).is_err());

    // 3. Escaped `\~` in map is treated as a literal key, not a regex.
    let escaped_map_conf = r#"
    http {
        map $uri $out {
            default none;
            \~[unclosed literal_hit;
        }
        server { listen 80; return 200 "$out"; }
    }
    "#;
    let out = compile_from_str(escaped_map_conf).map_err(|e| format!("{e:?}"))?;
    let m = out.config.http.maps.first().ok_or("missing map")?;
    assert_eq!(
        m.entries.first().map(|(k, _)| k.as_str()),
        Some(r"\~[unclosed")
    );

    // 4. RuntimeOverlay::add_dynamic_server validates peer addr and weight >= 1.
    let mut overlay = RuntimeOverlay::default();
    assert!(
        overlay
            .add_dynamic_server(
                "api",
                DynamicUpstreamServer {
                    addr: "10.0.0.2:8080; inject".to_owned(),
                    weight: 1,
                    backup: false,
                },
            )
            .is_err()
    );
    assert!(
        overlay
            .add_dynamic_server(
                "api",
                DynamicUpstreamServer {
                    addr: "10.0.0.2:8080".to_owned(),
                    weight: 0,
                    backup: false,
                },
            )
            .is_err()
    );

    // 5. NGN-AUDIT-065: Set-Cookie and Location rejected in add_trailer (.conf and validate_ir).
    assert!(
        compile_from_str("http { server { listen 80; add_trailer Set-Cookie a=1; } }").is_err()
    );
    assert!(
        compile_from_str("http { server { listen 80; add_trailer Location /evil; } }").is_err()
    );
    Ok(())
}

#[test]
fn stream_map_directive_validation_and_namespace_isolation() -> TestResult {
    // 1. `stream { map ... }` with `hostnames;`, regexes, and `default` compiles cleanly AND
    //    reusing the same `$backend` variable name across `http {}` and `stream {}` is allowed.
    let valid_conf = r#"
    http {
        map $host $backend {
            default http_pool;
        }
        server {
            listen 127.0.0.1:18080;
            return 200 "$backend";
        }
    }
    stream {
        map $ssl_preread_server_name $backend {
            hostnames;
            news.test 127.0.0.1:18456;
            .api.news.test 127.0.0.1:18457;
            ~^v([0-9]+)\.news\.test$ 127.0.0.1:18458;
            default 127.0.0.1:18459;
        }
        server {
            listen 127.0.0.1:18443 ssl_preread;
            proxy_pass $backend;
        }
    }
    "#;
    let out = compile_from_str(valid_conf).map_err(|d| format!("compile failed: {d:?}"))?;
    let stream_cfg = out.config.stream.as_ref().ok_or("missing stream config")?;
    assert_eq!(stream_cfg.maps.len(), 1);
    let m = stream_cfg.maps.first().ok_or("missing stream map")?;
    assert_eq!(m.target, "backend");
    assert!(m.hostnames);
    assert_eq!(m.default_value.as_deref(), Some("127.0.0.1:18459"));

    // 2. Duplicate target variable within `stream {}` fails with NGN-E0103.
    let dup_conf = r#"
    stream {
        map $ssl_preread_server_name $tls_be { default 127.0.0.1:18456; }
        map $remote_addr $tls_be { default 127.0.0.1:18457; }
        server { listen 127.0.0.1:18443 ssl_preread; proxy_pass $tls_be; }
    }
    "#;
    let dup_err = compile_from_str(dup_conf)
        .err()
        .ok_or("expected duplicate stream map error")?;
    assert!(dup_err.iter().any(|d| d.code == DiagnosticCode::E0103));

    // 3. Circular stream map dependency fails with NGN-E0135.
    let cyc_conf = r#"
    stream {
        map $b $a { default $b; }
        map $a $b { default $a; }
        server { listen 127.0.0.1:18443; proxy_pass $a; }
    }
    "#;
    let cyc_err = compile_from_str(cyc_conf)
        .err()
        .ok_or("expected cyclic stream map error")?;
    assert!(cyc_err.iter().any(|d| d.code == DiagnosticCode::E0135));

    // 4. Invalid regex inside `stream { map ... }` fails with NGN-E0103.
    let bad_rx_conf = r#"
    stream {
        map $ssl_preread_server_name $tls_be {
            ~^[unclosed 127.0.0.1:18456;
        }
        server { listen 127.0.0.1:18443 ssl_preread; proxy_pass $tls_be; }
    }
    "#;
    assert!(compile_from_str(bad_rx_conf).is_err());

    Ok(())
}

#[test]
fn stage1_timeouts_buffering_chunked_inheritance_and_tier1_diff() -> TestResult {
    // Defaults when omitted
    let defaults = compile_from_str("http { server { listen 80; location / { return 200; } } }")
        .map_err(|d| format!("{d:?}"))?
        .config;
    assert_eq!(defaults.http.send_timeout, DurationSpec::from_secs(60));
    assert!(defaults.http.proxy_request_buffering);
    assert!(defaults.http.chunked_transfer_encoding);
    assert!(!defaults.http.mime_types_explicit);
    let def_srv = defaults.http.servers.first().ok_or("def_srv")?;
    assert_eq!(def_srv.send_timeout, None);
    assert_eq!(def_srv.client_body_timeout, None);
    assert_eq!(def_srv.proxy_request_buffering, None);
    assert_eq!(def_srv.chunked_transfer_encoding, None);
    let def_loc = def_srv.locations.first().ok_or("def_loc")?;
    assert_eq!(def_loc.send_timeout, None);
    assert_eq!(def_loc.proxy_request_buffering, None);
    assert_eq!(def_loc.chunked_transfer_encoding, None);

    // Declared across http -> server -> location -> nested location
    let conf = r#"
    http {
        send_timeout 120s;
        proxy_request_buffering off;
        chunked_transfer_encoding off;
        server {
            listen 80;
            location /inherit {
                proxy_pass http://127.0.0.1:8080;
            }
            location /override {
                send_timeout 300s;
                proxy_request_buffering on;
                chunked_transfer_encoding on;
                proxy_pass http://127.0.0.1:8080;
                location /override/nested {
                    send_timeout 45s;
                    proxy_pass http://127.0.0.1:8080;
                }
            }
        }
    }
    "#;
    let cfg = compile_from_str(conf).map_err(|d| format!("{d:?}"))?.config;
    assert_eq!(cfg.http.send_timeout, DurationSpec::from_secs(120));
    assert!(!cfg.http.proxy_request_buffering);
    assert!(!cfg.http.chunked_transfer_encoding);

    let srv = cfg.http.servers.first().ok_or("srv")?;
    assert_eq!(srv.send_timeout, None);
    assert_eq!(srv.proxy_request_buffering, None);
    assert_eq!(srv.chunked_transfer_encoding, None);

    let loc_inherit = srv
        .locations
        .iter()
        .find(|l| l.pattern == "/inherit")
        .ok_or("loc_inherit")?;
    assert_eq!(loc_inherit.send_timeout, None);
    assert_eq!(loc_inherit.proxy_request_buffering, None);
    assert_eq!(loc_inherit.chunked_transfer_encoding, None);

    let loc_override = srv
        .locations
        .iter()
        .find(|l| l.pattern == "/override")
        .ok_or("loc_override")?;
    assert_eq!(
        loc_override.send_timeout,
        Some(DurationSpec::from_secs(300))
    );
    assert_eq!(loc_override.proxy_request_buffering, Some(true));
    assert_eq!(loc_override.chunked_transfer_encoding, Some(true));

    let nested = loc_override.nested_locations.first().ok_or("nested")?;
    assert_eq!(nested.send_timeout, Some(DurationSpec::from_secs(45)));
    assert_eq!(nested.proxy_request_buffering, None);
    assert_eq!(nested.chunked_transfer_encoding, None);

    // Invalid argument values produce NGN-E0103
    for bad in [
        "http { send_timeout bogus; }",
        "http { proxy_request_buffering maybe; }",
        "http { chunked_transfer_encoding invalid; }",
        "http { server { listen 80; location / { send_timeout notatime; } } }",
    ] {
        let errs = compile_from_str(bad)
            .err()
            .ok_or_else(|| format!("expected error for {bad}"))?;
        assert!(
            errs.iter().any(|d| d.code == DiagnosticCode::E0103),
            "expected NGN-E0103 for {bad}, got {errs:?}"
        );
    }

    // Misplaced in main produces NGN-E0101
    for misplaced in [
        "send_timeout 30s;",
        "proxy_request_buffering off;",
        "chunked_transfer_encoding off;",
    ] {
        let errs = compile_from_str(misplaced)
            .err()
            .ok_or_else(|| format!("expected error for {misplaced}"))?;
        assert!(
            errs.iter().any(|d| d.code == DiagnosticCode::E0101),
            "expected NGN-E0101 for {misplaced}, got {errs:?}"
        );
    }

    // All new Stage 1 fields are Tier-1 soft-reloadable
    let diff = ConfigDiff::classify(&defaults, &cfg);
    assert_eq!(diff.tier, ReloadTier::Tier1Soft, "diff: {diff:?}");
    assert!(diff.tier2_reasons.is_empty());

    // Changing only new server/location fields (types, default_type, charset, compression, client_body_timeout) is also Tier-1
    let mut tweaked = defaults.clone();
    tweaked.http.mime_types_explicit = true;
    tweaked.http.send_timeout = DurationSpec::from_secs(90);
    tweaked.http.proxy_request_buffering = false;
    tweaked.http.chunked_transfer_encoding = false;
    let s = tweaked.http.servers.first_mut().ok_or("s")?;
    s.default_type = Some("application/octet-stream".to_owned());
    s.charset = Some(Some("utf-8".to_owned()));
    s.client_body_timeout = Some(DurationSpec::from_secs(30));
    s.mime_types = Some(std::collections::BTreeMap::new());
    let l = s.locations.first_mut().ok_or("l")?;
    l.charset = Some(None);
    l.compression = Some(nginora_config::CompressionConfig::default());
    let diff2 = ConfigDiff::classify(&defaults, &tweaked);
    assert_eq!(diff2.tier, ReloadTier::Tier1Soft, "diff2: {diff2:?}");

    Ok(())
}

#[test]
fn stage1_types_default_type_charset_timeout_and_compression_in_server_and_location() -> TestResult
{
    let conf = r#"
    http {
        default_type application/octet-stream;
        charset utf-8;
        types {
            text/plain txt log;
        }
        types {
            application/json json;
        }
        gzip on;
        gzip_comp_level 5;
        gzip_min_length 512;
        gzip_vary on;
        gzip_types text/plain application/json;
        brotli on;
        zstd on;

        server {
            listen 80;
            default_type text/html;
            charset iso-8859-1;
            client_body_timeout 45s;
            types {
                text/css CSS;
            }
            types {
                application/javascript js;
            }
            gzip_comp_level 7;

            location /inherit_srv {
                proxy_pass http://127.0.0.1:8080;
            }

            location /clear_types {
                types { }
                default_type "text/markdown; charset=utf-8";
                charset off;
                client_body_timeout 120s;
                gzip off;
                return 200 "hello";

                location /clear_types/nested {
                    brotli off;
                    zstd off;
                    return 200 "nested";
                }
            }
        }
    }
    "#;

    let out = compile_from_str(conf).map_err(|d| format!("compile failed: {d:?}"))?;
    assert!(
        !out.diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::E0101),
        "unexpected NGN-E0101: {:?}",
        out.diagnostics
    );

    let http = &out.config.http;
    assert!(http.mime_types_explicit);
    assert_eq!(
        http.mime_types.get("txt").map(String::as_str),
        Some("text/plain")
    );
    assert_eq!(
        http.mime_types.get("log").map(String::as_str),
        Some("text/plain")
    );
    assert_eq!(
        http.mime_types.get("json").map(String::as_str),
        Some("application/json")
    );
    assert_eq!(http.default_type, "application/octet-stream");
    assert_eq!(http.charset.as_deref(), Some("utf-8"));
    assert!(http.compression.gzip);
    assert_eq!(http.compression.gzip_comp_level, 5);
    assert_eq!(http.compression.gzip_min_length, 512);
    assert!(http.compression.gzip_vary);
    assert!(http.compression.brotli);
    assert!(http.compression.zstd);

    let srv = http.servers.first().ok_or("srv")?;
    assert_eq!(srv.default_type.as_deref(), Some("text/html"));
    assert_eq!(srv.charset, Some(Some("iso-8859-1".to_owned())));
    assert_eq!(srv.client_body_timeout, Some(DurationSpec::from_secs(45)));
    let srv_types = srv.mime_types.as_ref().ok_or("srv mime_types")?;
    // Server types{} replaced http types{}, and two server types{} blocks merged.
    assert!(!srv_types.contains_key("txt"));
    assert_eq!(srv_types.get("css").map(String::as_str), Some("text/css"));
    assert_eq!(
        srv_types.get("js").map(String::as_str),
        Some("application/javascript")
    );
    let srv_comp = srv.compression.as_ref().ok_or("srv compression")?;
    // Field-level override preserves parent compression fields
    assert!(srv_comp.gzip);
    assert_eq!(srv_comp.gzip_comp_level, 7);
    assert_eq!(srv_comp.gzip_min_length, 512);
    assert!(srv_comp.gzip_vary);
    assert!(srv_comp.brotli);
    assert!(srv_comp.zstd);

    let loc_inherit = srv
        .locations
        .iter()
        .find(|l| l.pattern == "/inherit_srv")
        .ok_or("loc_inherit")?;
    assert_eq!(loc_inherit.default_type, None);
    assert_eq!(loc_inherit.mime_types, None);
    assert_eq!(loc_inherit.charset, None);
    assert_eq!(loc_inherit.client_body_timeout, None);
    assert_eq!(loc_inherit.compression, None);

    let loc_clear = srv
        .locations
        .iter()
        .find(|l| l.pattern == "/clear_types")
        .ok_or("loc_clear")?;
    assert_eq!(
        loc_clear.mime_types,
        Some(std::collections::BTreeMap::new())
    );
    assert_eq!(
        loc_clear.default_type.as_deref(),
        Some("text/markdown; charset=utf-8")
    );
    assert_eq!(loc_clear.charset, Some(None));
    assert_eq!(
        loc_clear.client_body_timeout,
        Some(DurationSpec::from_secs(120))
    );
    let loc_comp = loc_clear.compression.as_ref().ok_or("loc_comp")?;
    assert!(!loc_comp.gzip);
    assert_eq!(loc_comp.gzip_comp_level, 7);
    assert_eq!(loc_comp.gzip_min_length, 512);
    assert!(loc_comp.brotli);
    assert!(loc_comp.zstd);

    let nested = loc_clear.nested_locations.first().ok_or("nested")?;
    let nested_comp = nested.compression.as_ref().ok_or("nested_comp")?;
    assert!(!nested_comp.gzip);
    assert_eq!(nested_comp.gzip_comp_level, 7);
    assert!(!nested_comp.brotli);
    assert!(!nested_comp.zstd);

    // Empty `types { }` at http scope marks mime_types_explicit = true cleanly
    let empty_http = compile_from_str("http { types { } }").map_err(|d| format!("{d:?}"))?;
    assert!(empty_http.config.http.mime_types_explicit);
    assert!(empty_http.config.http.mime_types.is_empty());
    assert!(empty_http.diagnostics.is_empty());

    Ok(())
}

#[test]
fn stage1_lookaround_regex_emits_tailored_miette_hint_without_duplicate_aggregate_error()
-> TestResult {
    // 1. Dotfile / well-known negative lookahead idiom
    let dotfile_conf = r#"
    http {
        server {
            listen 80;
            location ~ /\.(?!well-known) {
                deny all;
            }
        }
    }
    "#;
    let Err(fail) = compile_from_str_with_options(dotfile_conf, &CompileOptions::default()) else {
        return Err("expected lookahead regex error".to_owned());
    };
    let e0103s: Vec<_> = fail
        .diagnostics
        .iter()
        .filter(|d| d.code == DiagnosticCode::E0103)
        .collect();
    assert_eq!(
        e0103s.len(),
        1,
        "expected exactly 1 NGN-E0103 (no duplicate unspanned aggregate error), got {e0103s:?}"
    );
    let rendered = fail.render_miette();
    assert!(rendered.contains("NGN-E0103"), "rendered:\n{rendered}");
    assert!(
        rendered.contains("location ^~ /.well-known/"),
        "rendered:\n{rendered}"
    );
    assert!(
        rendered.contains("location ~ /\\."),
        "rendered:\n{rendered}"
    );
    assert!(
        rendered.contains("docs/CONFIG_SYNTAX_AND_NGINX_COMPAT.md"),
        "rendered:\n{rendered}"
    );

    // 2. General negative lookahead in location
    let general_neg = r#"
    http {
        server {
            listen 80;
            location ~ ^/api/(?!health$) {
                proxy_pass http://127.0.0.1:8080;
            }
        }
    }
    "#;
    let Err(fail_neg) = compile_from_str_with_options(general_neg, &CompileOptions::default())
    else {
        return Err("expected general negative lookahead error".to_owned());
    };
    assert_eq!(fail_neg.diagnostics.len(), 1);
    let rendered_neg = fail_neg.render_miette();
    assert!(
        rendered_neg.contains("location ^~ /health$"),
        "rendered:\n{rendered_neg}"
    );
    assert!(
        rendered_neg.contains("docs/CONFIG_SYNTAX_AND_NGINX_COMPAT.md"),
        "rendered:\n{rendered_neg}"
    );

    // 3. Positive lookahead and negative lookbehind
    for pat in ["^/api/(?=v[0-9]+)", "(?<!foo)bar"] {
        let conf = format!("http {{ server {{ listen 80; location ~ {pat} {{ return 200; }} }} }}");
        let Err(f) = compile_from_str_with_options(&conf, &CompileOptions::default()) else {
            return Err(format!("expected look-around error for {pat}"));
        };
        assert_eq!(
            f.diagnostics.len(),
            1,
            "unexpected dup for {pat}: {:?}",
            f.diagnostics
        );
        let r = f.render_miette();
        assert!(r.contains("look-around"), "rendered:\n{r}");
        assert!(
            r.contains("docs/CONFIG_SYNTAX_AND_NGINX_COMPAT.md"),
            "rendered:\n{r}"
        );
    }

    // 4. validate_ir path uses regex_error_help and avoids duplicate aggregate error
    let mut ir = NginoraConfig::default();
    let mut srv = ServerConfig::default();
    let loc = LocationConfig {
        modifier: LocationModifier::RegexCaseSensitive,
        pattern: "/\\.(?!well-known)".to_owned(),
        ..LocationConfig::default()
    };
    srv.locations.push(loc);
    ir.http.servers.push(srv);
    let ir_diags = validate_ir(&ir);
    assert_eq!(ir_diags.len(), 1, "ir_diags: {ir_diags:?}");
    let help = ir_diags
        .first()
        .and_then(|d| d.help.as_deref())
        .ok_or("missing help")?;
    assert!(help.contains("location ^~ /.well-known/"), "help: {help}");

    Ok(())
}

#[test]
fn stage1_zylno_prod_style_multi_snippet_config_compiles_cleanly() -> TestResult {
    let dir = TempDir::new().map_err(|e| e.to_string())?;
    let snippets = dir.path().join("snippets");
    std::fs::create_dir_all(&snippets).map_err(|e| e.to_string())?;

    std::fs::write(
        snippets.join("sse.conf"),
        r#"
        proxy_http_version 1.1;
        proxy_buffering off;
        proxy_request_buffering off;
        chunked_transfer_encoding on;
        send_timeout 3600s;
        proxy_read_timeout 3600s;
        "#,
    )
    .map_err(|e| e.to_string())?;

    std::fs::write(
        snippets.join("document.conf"),
        r#"
        types { }
        default_type "text/markdown; charset=utf-8";
        "#,
    )
    .map_err(|e| e.to_string())?;

    let prod_conf = dir.path().join("prod.conf");
    std::fs::write(
        &prod_conf,
        r#"
        http {
            gzip on;
            gzip_comp_level 6;
            gzip_vary on;
            gzip_types text/plain text/css application/json;
            send_timeout 60s;

            server {
                listen 80;
                server_name app.zylno.test;

                location ^~ /.well-known/ {
                    root /var/www/acme;
                }

                location /events {
                    include snippets/sse.conf;
                    proxy_pass http://127.0.0.1:8080;
                }

                location /upload {
                    client_max_body_size 52m;
                    client_body_timeout 60s;
                    proxy_request_buffering off;
                    gzip off;
                    proxy_pass http://127.0.0.1:8080;
                }

                location /docs/ {
                    include snippets/document.conf;
                    root /var/www/docs;
                }
            }
        }
        "#,
    )
    .map_err(|e| e.to_string())?;

    let out = validate_file(&prod_conf).map_err(|e| format!("{e:?}"))?;
    let errs: Vec<_> = out
        .diagnostics
        .iter()
        .filter(|d| d.severity == Severity::Error)
        .collect();
    assert!(errs.is_empty(), "unexpected errors: {errs:?}");

    let srv = out.config.http.servers.first().ok_or("srv")?;

    let sse = srv
        .locations
        .iter()
        .find(|l| l.pattern == "/events")
        .ok_or("sse")?;
    assert_eq!(sse.proxy_buffering, Some(false));
    assert_eq!(sse.proxy_request_buffering, Some(false));
    assert_eq!(sse.chunked_transfer_encoding, Some(true));
    assert_eq!(sse.send_timeout, Some(DurationSpec::from_secs(3600)));

    let upload = srv
        .locations
        .iter()
        .find(|l| l.pattern == "/upload")
        .ok_or("upload")?;
    assert_eq!(
        upload.client_max_body_size,
        Some(SizeBytes(52 * 1024 * 1024))
    );
    assert_eq!(
        upload.client_body_timeout,
        Some(DurationSpec::from_secs(60))
    );
    assert_eq!(upload.proxy_request_buffering, Some(false));
    let up_comp = upload.compression.as_ref().ok_or("up_comp")?;
    assert!(!up_comp.gzip);
    assert_eq!(up_comp.gzip_comp_level, 6);
    assert!(up_comp.gzip_vary);

    let docs = srv
        .locations
        .iter()
        .find(|l| l.pattern == "/docs/")
        .ok_or("docs")?;
    assert_eq!(docs.mime_types, Some(std::collections::BTreeMap::new()));
    assert_eq!(
        docs.default_type.as_deref(),
        Some("text/markdown; charset=utf-8")
    );

    Ok(())
}
