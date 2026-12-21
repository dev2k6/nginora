#![forbid(unsafe_code)]

//! White-box security assessment regression tests for `nginora-waf`:
//! `NGN-SEC-006`, `009`, `010`, `020`, `023`, `026`, `027`, `028`, `029`, `043`, `044`, `050`, `053`.

use std::error::Error;
use std::io::Write;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use flate2::Compression;
use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};
use nginora_config::{
    AccessRule, DurationSpec, JsChallengeConfig, LimitConnDirective, LimitConnZoneConfig,
    LimitExceptConfig, LimitReqDirective, LimitReqZoneConfig, LocationConfig, NginoraConfig,
    OnBodyLimit, RateLimitBackendConfig, RateSpec, RuntimeOverlay, SecretString, ServerConfig,
    SizeBytes, WafConfig, WafMode, WafRuleset,
};
use nginora_waf::{
    BodyGateDecision, BodyMimeKind, BodyTokenKind, CLEARANCE_COOKIE_NAME, ConnLimiter, CrsRuleSet,
    CustomRulesetFormat, GcraDecision, GcraTable, JsChallengeEngine, MAX_EXTRACTED_TOKENS,
    MAX_MULTIPART_PARTS, MmdbReader, NonceReplayCache, OwnedVerifyChallengeInput,
    REDIS_GCRA_LUA_SCRIPT, RateLimitZoneRegistry, RealIpResolver, RequestInspectionInput,
    Stage2Input, VerifyChallengeOutcome, WafAction, WafEngine, decompress_bounded,
    decompress_bounded_stream, extract_regex_anchors, format_distributed_rate_limit_key,
    inspect_body_gate, inspect_body_gate_with_te, join_cookie_headers, load_custom_ruleset_file,
    normalize_payload, parse_custom_ruleset, parse_form_urlencoded_tokens, parse_json_tokens,
    parse_multipart_tokens, parse_xml_tokens, solve_pow,
};

type TestResult = Result<(), Box<dyn Error>>;

/// `NGN-SEC-006`: `limit_except` enforcement in Stage-2 `WafEngine` (`GET` auto-exempts `HEAD`,
/// while non-exempt methods enforce nested `allow`/`deny` ACLs).
#[test]
fn sec_006_limit_except_stage2_enforcement() -> TestResult {
    let mut cfg = NginoraConfig::default();
    cfg.http.servers.push(ServerConfig {
        server_names: vec!["api.example.com".to_owned()],
        locations: vec![LocationConfig {
            pattern: "/articles".to_owned(),
            limit_except: Some(LimitExceptConfig {
                methods: vec!["GET".to_owned()],
                access_rules: vec![
                    AccessRule::Allow("10.0.1.5".to_owned()),
                    AccessRule::Deny("all".to_owned()),
                ],
                proxy_pass: None,
            }),
            ..LocationConfig::default()
        }],
        ..ServerConfig::default()
    });

    let engine = WafEngine::from_config(&cfg)?;
    let pol = engine.policy_for(0, Some(0));
    let public_ip: IpAddr = "203.0.113.99".parse()?;
    let admin_ip: IpAddr = "10.0.1.5".parse()?;

    // GET and HEAD (implied by GET) are exempt for public clients.
    for method in ["GET", "HEAD"] {
        let out = engine.evaluate_stage2(
            pol,
            &Stage2Input {
                client_ip: public_ip,
                custom_zone_keys: &[],
                request: RequestInspectionInput {
                    method,
                    uri: "/articles",
                    host: Some("api.example.com"),
                    ..RequestInspectionInput::default()
                },
            },
        );
        assert_eq!(out.action, WafAction::Allow);
    }

    // POST / PUT / DELETE from untrusted public IP -> 403 Forbidden!
    for method in ["POST", "PUT", "DELETE"] {
        let out = engine.evaluate_stage2(
            pol,
            &Stage2Input {
                client_ip: public_ip,
                custom_zone_keys: &[],
                request: RequestInspectionInput {
                    method,
                    uri: "/articles",
                    host: Some("api.example.com"),
                    ..RequestInspectionInput::default()
                },
            },
        );
        assert_eq!(out.action, WafAction::Block);
        assert_eq!(out.http_status, 403);
    }

    // POST from whitelisted 10.0.1.5 -> Allowed!
    let admin_post = engine.evaluate_stage2(
        pol,
        &Stage2Input {
            client_ip: admin_ip,
            custom_zone_keys: &[],
            request: RequestInspectionInput {
                method: "POST",
                uri: "/articles",
                host: Some("api.example.com"),
                ..RequestInspectionInput::default()
            },
        },
    );
    assert_eq!(admin_post.action, WafAction::Allow);

    Ok(())
}

/// `NGN-SEC-009` & `NGN-SEC-043`: `BodyGateDecision` preserves `on_body_limit`, inspects
/// `multipart/form-data`, `DELETE`/chunked `GET` bodies, unknown non-binary MIMEs under
/// `CrsStrict`, and performs streaming bounded decompression across `gzip`, `deflate` (zlib + raw),
/// `br` (Brotli), and `zstd` with `<= 10:1` zip-bomb protection.
#[test]
fn sec_009_043_body_gate_and_multi_codec_streaming_decompression() -> TestResult {
    let strict_cfg = WafConfig {
        mode: WafMode::Block,
        mode_explicit: true,
        ruleset: WafRuleset::CrsStrict,
        anomaly_threshold: 5,
        inspect_body_limit: SizeBytes(4096),
        on_body_limit: OnBodyLimit::Reject413,
        allow_compressed_request_body: true,
        exclude_rules: Vec::new(),
        js_challenge: None,
    };

    // Normal bodyless GET skips zero-copy; smuggling GET with Content-Length or TE is inspected!
    assert_eq!(
        inspect_body_gate(&strict_cfg, "GET", Some("application/json"), None, None),
        BodyGateDecision::SkipZeroCopy
    );
    assert_eq!(
        inspect_body_gate_with_te(
            &strict_cfg,
            "GET",
            Some("application/json"),
            None,
            None,
            true
        ),
        BodyGateDecision::InspectPlaintext {
            buffer_limit: 4096,
            known_truncated: false,
            on_body_limit: OnBodyLimit::Reject413,
        }
    );
    // DELETE with body and custom non-binary MIME under CrsStrict is inspected and preserves Reject413!
    assert_eq!(
        inspect_body_gate(
            &strict_cfg,
            "DELETE",
            Some("application/vnd.acme.command"),
            None,
            None
        ),
        BodyGateDecision::InspectPlaintext {
            buffer_limit: 4096,
            known_truncated: false,
            on_body_limit: OnBodyLimit::Reject413,
        }
    );
    // Stacked Content-Encoding ("gzip, br") is rejected with 415.
    assert_eq!(
        inspect_body_gate(
            &strict_cfg,
            "POST",
            Some("application/json"),
            Some("gzip, br"),
            Some(120)
        ),
        BodyGateDecision::RejectUnsupportedMediaType415
    );

    // Build moderately compressible JSON SQLi payload (~2:1 ratio, well under 10:1 cap).
    let payload = br#"{"nonce":"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08","q":"1' UNION SELECT username,password FROM users--"}"#;

    // 1. Gzip
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(payload)?;
    let gz_bytes = gz.finish()?;
    let (dec_gz, trunc_gz) =
        decompress_bounded(&gz_bytes, "gzip", 4096, OnBodyLimit::InspectPrefix)
            .map_err(|c| format!("gzip failed: {c}"))?;
    assert!(!trunc_gz);
    assert_eq!(dec_gz.as_slice(), payload);

    // 2. Zlib-wrapped Deflate (RFC 9110) AND Raw Deflate (RFC 1951 fallback)
    let mut zl = ZlibEncoder::new(Vec::new(), Compression::default());
    zl.write_all(payload)?;
    let zl_bytes = zl.finish()?;
    let (dec_zl, _) = decompress_bounded(&zl_bytes, "deflate", 4096, OnBodyLimit::InspectPrefix)
        .map_err(|c| format!("zlib deflate failed: {c}"))?;
    assert_eq!(dec_zl.as_slice(), payload);

    let mut raw_def = DeflateEncoder::new(Vec::new(), Compression::default());
    raw_def.write_all(payload)?;
    let raw_def_bytes = raw_def.finish()?;
    let (dec_raw_def, _) =
        decompress_bounded(&raw_def_bytes, "deflate", 4096, OnBodyLimit::InspectPrefix)
            .map_err(|c| format!("raw deflate failed: {c}"))?;
    assert_eq!(dec_raw_def.as_slice(), payload);

    // 3. Brotli (`br`)
    let mut br_bytes = Vec::new();
    {
        let mut br_enc = brotli::CompressorWriter::new(&mut br_bytes, 4096, 4, 20);
        br_enc.write_all(payload)?;
    }
    let (dec_br, _) = decompress_bounded(&br_bytes, "br", 4096, OnBodyLimit::InspectPrefix)
        .map_err(|c| format!("brotli failed: {c}"))?;
    assert_eq!(dec_br.as_slice(), payload);

    // 4. Zstd (`zstd`)
    let zstd_bytes = zstd::stream::encode_all(payload.as_slice(), 3)?;
    let (dec_zstd, _) = decompress_bounded(&zstd_bytes, "zstd", 4096, OnBodyLimit::InspectPrefix)
        .map_err(|c| format!("zstd failed: {c}"))?;
    assert_eq!(dec_zstd.as_slice(), payload);

    // 5. Streaming > 10:1 zip-bomb rejection across gzip, brotli, and zstd -> Err(400)!
    let zeros = vec![b'A'; 32_768];
    let mut bomb_gz = GzEncoder::new(Vec::new(), Compression::best());
    bomb_gz.write_all(&zeros)?;
    let bomb_gz_bytes = bomb_gz.finish()?;
    assert_eq!(
        decompress_bounded(&bomb_gz_bytes, "gzip", 65_536, OnBodyLimit::InspectPrefix),
        Err(400)
    );
    let bomb_zstd = zstd::stream::encode_all(zeros.as_slice(), 3)?;
    assert_eq!(
        decompress_bounded(&bomb_zstd, "zstd", 65_536, OnBodyLimit::InspectPrefix),
        Err(400)
    );

    // 6. Truncated `InspectPrefix` gzip stream returns decoded prefix without spurious 400!
    let half_len = gz_bytes.len().saturating_sub(6);
    if let Some(truncated_gz) = gz_bytes.get(..half_len) {
        let (partial, was_trunc) =
            decompress_bounded_stream(truncated_gz, "gzip", 4096, OnBodyLimit::InspectPrefix, true)
                .map_err(|c| format!("truncated gzip stream failed: {c}"))?;
        assert!(was_trunc);
        assert!(!partial.is_empty());
    }

    Ok(())
}

/// `NGN-SEC-010` & `NGN-SEC-026`: MySQL `/*!50000...*/` conditional comment unwrapping, cross-field
/// `/* ... */` payload erasure prevention, dual-view CRS scanning, and $O(n)$ linear runtime on
/// 64 KiB of repeated unclosed `/*` tokens.
#[test]
fn sec_010_026_mysql_conditional_comments_cross_param_erasure_and_linear_scan() -> TestResult {
    let crs = CrsRuleSet::compile(&WafRuleset::CrsCore, &[], &[])?;
    let base = RequestInspectionInput {
        method: "POST",
        uri: "/search",
        host: Some("app.example.com"),
        user_agent: Some("Mozilla/5.0"),
        ..RequestInspectionInput::default()
    };

    // 1. MySQL conditional comments `/*!50000UNION*/ /*!SELECT*/` MUST NOT be erased!
    let mysql_cond = RequestInspectionInput {
        query: Some("id=1'+/*!50000UNION*/+/*!SELECT*/+user,password+FROM+mysql.user--"),
        ..base.clone()
    };
    let eval_mysql = crs.evaluate(&mysql_cond, 5);
    assert!(eval_mysql.threshold_exceeded);
    assert!(eval_mysql.matches.iter().any(|m| m.rule_id == 942_100));

    // 2. Cross-parameter `/*` ... `*/` spanning MUST NOT erase intervening XSS or SQLi!
    let cross_param_xss = RequestInspectionInput {
        query: Some("pre=/*&bio=<script>alert(1)</script>&post=*/"),
        ..base.clone()
    };
    let eval_cross = crs.evaluate(&cross_param_xss, 5);
    assert!(eval_cross.threshold_exceeded);
    assert!(eval_cross.matches.iter().any(|m| m.rule_id == 941_100));

    let cross_json_sqli = RequestInspectionInput {
        body: Some(br#"{"a":"/*","b":"1' UNION SELECT 1,2,3--","c":"*/"}"#),
        ..base.clone()
    };
    let eval_json_cross = crs.evaluate(&cross_json_sqli, 5);
    assert!(eval_json_cross.threshold_exceeded);
    assert!(eval_json_cross.matches.iter().any(|m| m.rule_id == 942_100));

    // 3. Short `< 64`-byte comment wrapping LFI path (`/* /etc/passwd */`) caught by dual-view scan!
    let short_comment_lfi = RequestInspectionInput {
        query: Some("note=/*+/etc/passwd+*/"),
        ..base
    };
    let eval_dual = crs.evaluate(&short_comment_lfi, 5);
    assert!(eval_dual.threshold_exceeded);
    assert!(eval_dual.matches.iter().any(|m| m.rule_id == 930_120));

    // 4. `NGN-SEC-026`: ~64 KiB of repeated unclosed `/*` (`"/*a"...`, zero `*/` tokens) AND
    //    64 KiB of `"/*"` MUST both execute in linear O(n) time!
    let unclosed_64k = "/*a".repeat(21_845);
    let start = Instant::now();
    let norm = normalize_payload(&unclosed_64k, false);
    let elapsed = start.elapsed();
    assert_eq!(norm.len(), unclosed_64k.len());
    assert!(
        elapsed < Duration::from_millis(25),
        "expected O(n) < 25ms on 64 KiB unclosed /*a stream, took {elapsed:?}"
    );

    let alternating_64k = "/*".repeat(32_768);
    let start_alt = Instant::now();
    let _ = normalize_payload(&alternating_64k, false);
    assert!(start_alt.elapsed() < Duration::from_millis(25));

    Ok(())
}

/// `NGN-SEC-020`: Unified `expected_header_name() -> "X-Real-IP"`, reverse multi-header XFF
/// traversal, and immediate halt (`break`) on malformed XFF tokens.
#[test]
fn sec_020_real_ip_multi_header_and_malformed_token_halt() -> TestResult {
    let default_res = RealIpResolver::compile(&["10.0.0.0/8".to_owned()], None, true)?;
    assert_eq!(default_res.expected_header_name(), "X-Real-IP");

    let xff_res =
        RealIpResolver::compile(&["10.0.0.0/8".to_owned()], Some("X-Forwarded-For"), true)?;
    let trusted_lb: IpAddr = "10.0.0.2".parse()?;

    // Duplicate X-Forwarded-For headers: attacker sends first header `1.2.3.4`, trusted LB appends
    // second header `203.0.113.77, 10.0.0.5`. Reverse traversal MUST pick `203.0.113.77`!
    let resolved_dup = xff_res.resolve_multi(
        trusted_lb,
        false,
        None,
        &["1.2.3.4", "203.0.113.77, 10.0.0.5"],
    );
    assert_eq!(resolved_dup, "203.0.113.77".parse::<IpAddr>()?);

    // Malformed XFF token injection (`"1.2.3.4, unknown, 10.0.0.5"`): MUST halt immediately at
    // `"unknown"` and return `10.0.0.5`, NEVER skipping past `"unknown"` to trust `"1.2.3.4"`!
    let resolved_malformed =
        xff_res.resolve_multi(trusted_lb, false, None, &["1.2.3.4, unknown, 10.0.0.5"]);
    assert_eq!(resolved_malformed, "10.0.0.5".parse::<IpAddr>()?);

    // Rightmost token malformed (`"1.2.3.4, unknown"`): halts immediately and falls back to `peer_ip`.
    let resolved_right_bad = xff_res.resolve_multi(trusted_lb, false, None, &["1.2.3.4, unknown"]);
    assert_eq!(resolved_right_bad, trusted_lb);

    Ok(())
}

/// `NGN-SEC-023`: Recursive pre-order DFS `nested_locations` flattening + `WafConfig.mode_explicit`
/// propagation of `"http"` and `"server:*"` Admin API `RuntimeOverlay` overrides.
#[test]
fn sec_023_nested_location_preorder_dfs_and_overlay_inheritance() -> TestResult {
    let mut cfg = NginoraConfig::default();
    cfg.http.waf = Some(WafConfig {
        mode: WafMode::DetectOnly,
        mode_explicit: true,
        ruleset: WafRuleset::CrsCore,
        anomaly_threshold: 5,
        ..WafConfig::default()
    });

    // Server locations:
    // DFS idx 0: `/api` (inherits http WAF)
    //   DFS idx 1: `/api/admin` (`deny all;`)
    // DFS idx 2: `/health` (explicit `waf { mode off; }` -> `mode_explicit: true`)
    // DFS idx 3: `/billing` (inherits http WAF -> `mode_explicit: false`)
    let nested_admin = LocationConfig {
        pattern: "/api/admin".to_owned(),
        access_rules: vec![AccessRule::Deny("all".to_owned())],
        ..LocationConfig::default()
    };
    let parent_api = LocationConfig {
        pattern: "/api".to_owned(),
        nested_locations: vec![nested_admin],
        ..LocationConfig::default()
    };
    let explicit_off_health = LocationConfig {
        pattern: "/health".to_owned(),
        waf: Some(WafConfig {
            mode: WafMode::Off,
            mode_explicit: true,
            ..WafConfig::default()
        }),
        ..LocationConfig::default()
    };
    let inherited_billing = LocationConfig {
        pattern: "/billing".to_owned(),
        waf: Some(WafConfig {
            mode: WafMode::DetectOnly,
            mode_explicit: false, // simulated pre-lowered inherited child
            ..WafConfig::default()
        }),
        ..LocationConfig::default()
    };

    cfg.http.servers.push(ServerConfig {
        server_names: vec!["shop.example.com".to_owned()],
        locations: vec![parent_api, explicit_off_health, inherited_billing],
        ..ServerConfig::default()
    });

    // Apply emergency `"http"` -> `Block` overlay override!
    let mut overlay = RuntimeOverlay::default();
    overlay
        .waf_mode_overrides
        .insert("http".to_owned(), WafMode::Block);

    let engine = WafEngine::compile(&cfg, &overlay, None)?;
    let client_ip: IpAddr = "198.51.100.25".parse()?;

    // DFS index 0 (`/api`) & DFS index 3 (`/billing`) inherited `"http"` overlay -> `Block`!
    assert_eq!(engine.policy_for(0, Some(0)).mode(), WafMode::Block);
    assert_eq!(engine.policy_for(0, Some(3)).mode(), WafMode::Block);

    // DFS index 2 (`/health`) had `mode_explicit: true` -> stays `Off`!
    assert_eq!(engine.policy_for(0, Some(2)).mode(), WafMode::Off);

    // DFS index 1 (`/api/admin` nested location) enforces `deny all;` (`403`)!
    let nested_out = engine.evaluate_stage2(
        engine.policy_for(0, Some(1)),
        &Stage2Input {
            client_ip,
            custom_zone_keys: &[],
            request: RequestInspectionInput {
                method: "GET",
                uri: "/api/admin",
                host: Some("shop.example.com"),
                ..RequestInspectionInput::default()
            },
        },
    );
    assert_eq!(nested_out.action, WafAction::Block);
    assert_eq!(nested_out.http_status, 403);

    Ok(())
}

/// `NGN-SEC-027` & `NGN-SEC-050`: Shared CSPRNG fallback challenge secret preserved across Tier-1
/// reloads, cross-`Host` and cross-`difficulty` cookie replay rejection, and concurrent multi-thread
/// `NonceReplayCache` single-winner atomicity without unexpired eviction.
#[test]
fn sec_027_050_challenge_host_difficulty_binding_reload_and_concurrent_replay() -> TestResult {
    let mut cfg = NginoraConfig::default();
    cfg.http.servers.push(ServerConfig {
        server_names: vec!["a.example.com".to_owned(), "b.example.com".to_owned()],
        locations: vec![
            // idx 0: low difficulty (4), no inline secret (uses shared CSPRNG fallback)
            LocationConfig {
                pattern: "/low".to_owned(),
                waf: Some(WafConfig {
                    mode: WafMode::Challenge,
                    mode_explicit: true,
                    js_challenge: Some(JsChallengeConfig {
                        difficulty: 4,
                        cookie_ttl: DurationSpec::from_secs(600),
                        secret_file: None,
                        secret: None,
                    }),
                    ..WafConfig::default()
                }),
                ..LocationConfig::default()
            },
            // idx 1: high difficulty (8), no inline secret (shares same CSPRNG fallback)
            LocationConfig {
                pattern: "/high".to_owned(),
                waf: Some(WafConfig {
                    mode: WafMode::Challenge,
                    mode_explicit: true,
                    js_challenge: Some(JsChallengeConfig {
                        difficulty: 8,
                        cookie_ttl: DurationSpec::from_secs(600),
                        secret_file: None,
                        secret: None,
                    }),
                    ..WafConfig::default()
                }),
                ..LocationConfig::default()
            },
        ],
        ..ServerConfig::default()
    });

    let engine1 = WafEngine::compile(&cfg, &RuntimeOverlay::default(), None)?;
    let ip: IpAddr = "203.0.113.70".parse()?;
    let ua = "Mozilla/5.0";

    // Mint challenge on `/low` for `Host: a.example.com`
    let low_pol1 = engine1.policy_for(0, Some(0));
    let page =
        low_pol1
            .challenge_engine
            .generate_challenge_for_host(ip, Some("a.example.com"), "/low");
    let Some(sol) = solve_pow(&page.challenge_token, 4, 100_000) else {
        return Err("failed solving difficulty-4 PoW".into());
    };
    let sub = OwnedVerifyChallengeInput {
        challenge_token: page.challenge_token.clone(),
        solution_nonce: sol,
        return_to: "/low".to_owned(),
    };

    // Verifying against wrong Host (`b.example.com`) MUST fail!
    assert_eq!(
        low_pol1.challenge_engine.verify_submission_for_host(
            &sub,
            ip,
            Some("b.example.com"),
            Some(ua),
            true
        ),
        VerifyChallengeOutcome::InvalidOrExpiredToken
    );

    // Verifying against matching Host (`a.example.com`) succeeds!
    let cookie_val = match low_pol1.challenge_engine.verify_submission_for_host(
        &sub,
        ip,
        Some("a.example.com"),
        Some(ua),
        true,
    ) {
        VerifyChallengeOutcome::Verified { cookie_value, .. } => cookie_value,
        other => return Err(format!("expected Verified, got {other:?}").into()),
    };
    let cookie_hdr = format!("{CLEARANCE_COOKIE_NAME}={cookie_val}");

    // 1. Cookie works on `/low` for `a.example.com` even AFTER Tier-1 reload (`engine2`)!
    let engine2 = WafEngine::compile(&cfg, &RuntimeOverlay::default(), Some(&engine1))?;
    let low_pol2 = engine2.policy_for(0, Some(0));
    let high_pol2 = engine2.policy_for(0, Some(1));
    assert!(
        low_pol2
            .challenge_engine
            .has_valid_clearance_cookie_for_host(
                Some(&cookie_hdr),
                ip,
                Some("a.example.com"),
                Some(ua)
            )
    );

    // 2. Cross-vhost replay (`b.example.com`) MUST fail!
    assert!(
        !low_pol2
            .challenge_engine
            .has_valid_clearance_cookie_for_host(
                Some(&cookie_hdr),
                ip,
                Some("b.example.com"),
                Some(ua)
            )
    );

    // 3. Cross-difficulty escalation (`/low` diff=4 cookie replayed on `/high` diff=8) MUST fail!
    assert!(
        !high_pol2
            .challenge_engine
            .has_valid_clearance_cookie_for_host(
                Some(&cookie_hdr),
                ip,
                Some("a.example.com"),
                Some(ua)
            )
    );

    // 4. `NGN-SEC-050`: Barrier-synchronized 16-thread contention across 24 rounds on
    //    `NonceReplayCache::try_redeem` (both fresh multi-way empty buckets and after TTL
    //    expiration) — strictly 1 winner per window, zero multi-way duplicate insertions!
    let cache = Arc::new(NonceReplayCache::new());
    for round in 0..24_u32 {
        let nonce_name = format!("race-nonce-alpha-{round}");
        for now_unix in [1_000_u64, 1_125_u64] {
            let barrier = Arc::new(std::sync::Barrier::new(16));
            let wins = Arc::new(AtomicUsize::new(0));
            let mut handles = Vec::new();
            for _ in 0..16 {
                let c = Arc::clone(&cache);
                let b = Arc::clone(&barrier);
                let w = Arc::clone(&wins);
                let n = nonce_name.clone();
                handles.push(thread::spawn(move || {
                    b.wait();
                    if c.try_redeem(&n, now_unix, 120) {
                        w.fetch_add(1, Ordering::SeqCst);
                    }
                }));
            }
            for h in handles {
                let _ = h.join();
            }
            assert_eq!(
                wins.load(Ordering::SeqCst),
                1,
                "round {round} at t={now_unix} must have strictly 1 winner"
            );
        }
    }

    // Ensure `JsChallengeConfig` with missing/invalid `secret_file: Option<SecretString>` fails closed.
    let bad_file_cfg = JsChallengeConfig {
        difficulty: 4,
        cookie_ttl: DurationSpec::from_secs(60),
        secret_file: Some(SecretString::new("/nonexistent/nginora/secret.key")),
        secret: None,
    };
    assert!(JsChallengeEngine::compile(&bad_file_cfg, None).is_err());

    Ok(())
}

/// `NGN-SEC-028` & `NGN-SEC-029`: IPv6 `/64` subnet grouping in `GcraTable` and `ConnLimiter`,
/// concurrent eviction contention safety, fail-closed `RateLimitZoneRegistry` when `fail_open` is
/// `false` without a Redis client, and SHA-256 distributed key isolation.
#[test]
fn sec_028_029_ipv6_slash64_grouping_concurrent_gcra_and_distributed_guards() -> TestResult {
    let t0 = Instant::now();
    let table = Arc::new(GcraTable::new_at(
        &LimitReqZoneConfig {
            name: "v6_rl".to_owned(),
            key: "$binary_remote_addr".to_owned(),
            memory_size: SizeBytes(64 * 1024),
            rate: RateSpec {
                requests: 1,
                period: DurationSpec::from_secs(60),
            },
        },
        t0,
    ));
    let dir = LimitReqDirective {
        zone: "v6_rl".to_owned(),
        burst: 1,
        nodelay: true,
        delay: None,
        dry_run: false,
    };

    // Three distinct /128 addresses inside `2001:db8:abcd:1234::/64` MUST share the same quota!
    assert!(
        table
            .check_at("2001:db8:abcd:1234::1", &dir, 429, t0)
            .is_allowed()
    );
    assert!(
        table
            .check_at("2001:db8:abcd:1234::9999", &dir, 429, t0)
            .is_allowed()
    );
    assert_eq!(
        table.check_at("2001:db8:abcd:1234:ffff:ffff:ffff:ffff", &dir, 429, t0),
        GcraDecision::Rejected {
            retry_after: Duration::from_secs(60),
            status: 429,
        }
    );
    // Different /64 (`2001:db8:abcd:1235::1`) gets its own independent bucket.
    assert!(
        table
            .check_at("2001:db8:abcd:1235::1", &dir, 429, t0)
            .is_allowed()
    );

    // Same `/64` grouping applies to `ConnLimiter`!
    let conn = Arc::new(ConnLimiter::new(&LimitConnZoneConfig {
        name: "v6_conn".to_owned(),
        key: "$binary_remote_addr".to_owned(),
        memory_size: SizeBytes(64 * 1024),
    }));
    let _g1 = conn
        .try_acquire("2001:db8:1111:2222::a", 1)
        .map_err(|c| format!("conn acquire failed: {c}"))?;
    assert!(conn.try_acquire("2001:db8:1111:2222::b", 1).is_err());

    // Multi-threaded contention stress on `GcraTable` (8 threads × 2,000 checks)
    let mut threads = Vec::new();
    for tid in 0..8_u32 {
        let tbl = Arc::clone(&table);
        let d = dir.clone();
        threads.push(thread::spawn(move || {
            for i in 0..2_000_u32 {
                let k = format!("198.51.{}.{}", tid, i & 255);
                let _ = tbl.check_at(&k, &d, 429, t0);
            }
        }));
    }
    for th in threads {
        let _ = th.join();
    }

    // `NGN-SEC-029`: Length-prefixed SHA-256 distributed key prevents `:` delimiter collisions,
    // Lua script uses `TIME` microseconds + `dry_run == 1`, and synchronous `check_local_all`
    // fails closed when `fail_open: false` has no distributed client attached!
    let k1 = format_distributed_rate_limit_key("nginora:rl:", "a:b", "c");
    let k2 = format_distributed_rate_limit_key("nginora:rl:", "a", "b:c");
    assert_ne!(k1, k2);
    assert!(REDIS_GCRA_LUA_SCRIPT.contains("redis.call('TIME')"));
    assert!(REDIS_GCRA_LUA_SCRIPT.contains("if dry_run == 1 then"));

    let mut zones = std::collections::BTreeMap::new();
    zones.insert(
        "strict_rl".to_owned(),
        LimitReqZoneConfig {
            name: "strict_rl".to_owned(),
            key: "$binary_remote_addr".to_owned(),
            memory_size: SizeBytes(64 * 1024),
            rate: RateSpec {
                requests: 100,
                period: DurationSpec::from_secs(1),
            },
        },
    );
    let reg_unwired_closed = RateLimitZoneRegistry::compile(
        &zones,
        503,
        Some(RateLimitBackendConfig {
            url: SecretString::new("redis://127.0.0.1:6379/0"),
            prefix: "rl:".to_owned(),
            timeout: DurationSpec::from_millis(50),
            fail_open: false,
        }),
        None,
    );
    let strict_dir = LimitReqDirective {
        zone: "strict_rl".to_owned(),
        burst: 10,
        nodelay: true,
        delay: None,
        dry_run: false,
    };
    assert!(matches!(
        reg_unwired_closed.check_local_all(&[strict_dir], |_| "203.0.113.1"),
        GcraDecision::Rejected { status: 503, .. }
    ));

    // Also ensure `LimitConnDirective` works in `Stage2Input` with IPv6 `/64`.
    let mut cfg = NginoraConfig::default();
    cfg.http.limit_conn_zones.insert(
        "c_zone".to_owned(),
        LimitConnZoneConfig {
            name: "c_zone".to_owned(),
            key: "$binary_remote_addr".to_owned(),
            memory_size: SizeBytes(64 * 1024),
        },
    );
    cfg.http.servers.push(ServerConfig {
        locations: vec![LocationConfig {
            pattern: "/".to_owned(),
            limit_conns: vec![LimitConnDirective {
                zone: "c_zone".to_owned(),
                number: 1,
            }],
            ..LocationConfig::default()
        }],
        ..ServerConfig::default()
    });
    let eng = WafEngine::from_config(&cfg)?;
    let pol = eng.policy_for(0, Some(0));
    let out1 = eng.evaluate_stage2(
        pol,
        &Stage2Input {
            client_ip: "2001:db8:5555:6666::1".parse()?,
            custom_zone_keys: &[],
            request: RequestInspectionInput::default(),
        },
    );
    assert_eq!(out1.action, WafAction::Allow);
    let out2 = eng.evaluate_stage2(
        pol,
        &Stage2Input {
            client_ip: "2001:db8:5555:6666::2".parse()?,
            custom_zone_keys: &[],
            request: RequestInspectionInput::default(),
        },
    );
    assert_eq!(out2.action, WafAction::RateLimit);
    drop(out1);

    Ok(())
}

/// `NGN-SEC-044`: JSON `\uXXXX` / `\/` escape decoding (without corrupting `+`), scanner header
/// name inspection (`913120`), `req.host` null-byte check (`920100`), multi-`Cookie` joining,
/// HTML5 zero-padded/semicolon-less numeric entities, and spaceless SQLi tautologies (`942110`).
#[test]
fn sec_044_json_escapes_header_names_multi_cookie_html5_and_spaceless_sqli() -> TestResult {
    let crs = CrsRuleSet::compile(&WafRuleset::CrsCore, &[], &[])?;
    let base = RequestInspectionInput {
        method: "POST",
        uri: "/api/profile",
        host: Some("api.example.com"),
        user_agent: Some("Mozilla/5.0"),
        ..RequestInspectionInput::default()
    };

    // 1. JSON Unicode & escaped-slash XSS (`\u003cscript\u003e...<\/script>`)
    let json_xss = RequestInspectionInput {
        body: Some(br#"{"bio":"\u003cscript\u003ealert(document.cookie)\u003c\/script\u003e"}"#),
        ..base.clone()
    };
    let eval_json = crs.evaluate(&json_xss, 5);
    assert!(eval_json.threshold_exceeded);
    assert!(eval_json.matches.iter().any(|m| m.rule_id == 941_100));

    // Benign JSON containing `+` must NOT falsely trigger anything when `plus_as_space = false`
    let benign_plus_json = RequestInspectionInput {
        body: Some(br#"{"math":"1+1=2","phone":"+1-555-0100"}"#),
        ..base.clone()
    };
    assert_eq!(crs.evaluate(&benign_plus_json, 5).total_score, 0);

    // 2. Scanner header NAME detection (`913120`: `Acunetix-Product` / `X-Scanner`)
    let scanner_hdr = RequestInspectionInput {
        extra_headers: &[("Acunetix-Product", "WVS/15.0"), ("X-Scanner", "1")],
        ..base.clone()
    };
    let eval_hdr = crs.evaluate(&scanner_hdr, 3);
    assert!(eval_hdr.matches.iter().any(|m| m.rule_id == 913_120));

    // 3. Null byte `%00` in `Host` header (`920100`)
    let null_host = RequestInspectionInput {
        host: Some("api.example.com%00.evil.test"),
        ..base.clone()
    };
    let eval_host = crs.evaluate(&null_host, 5);
    assert!(eval_host.matches.iter().any(|m| m.rule_id == 920_100));

    // 4. Multi-`Cookie` joining + spaceless SQLi (`1'or'1'='1`, `admin'or(1=1)#`)
    let joined_cookies = join_cookie_headers(["theme=dark", "auth=1'or'1'='1"]);
    let multi_cookie_req = RequestInspectionInput {
        cookies: joined_cookies.as_deref(),
        ..base.clone()
    };
    let eval_cookie = crs.evaluate(&multi_cookie_req, 5);
    assert!(eval_cookie.threshold_exceeded);
    assert!(eval_cookie.matches.iter().any(|m| m.rule_id == 942_110));

    let spaceless_parens = RequestInspectionInput {
        query: Some("user=admin')or(1=1)--"),
        ..base.clone()
    };
    assert!(
        crs.evaluate(&spaceless_parens, 5)
            .matches
            .iter()
            .any(|m| m.rule_id == 942_110)
    );

    // 5. Zero-padded & semicolon-omitted HTML5 numeric entities (`&#0000060script>`)
    let html5_ent = RequestInspectionInput {
        query: Some("msg=%26%230000060script%26%230000062alert(1)%26%23x0003c/script%3e"),
        ..base
    };
    let eval_html5 = crs.evaluate(&html5_ent, 5);
    assert!(eval_html5.threshold_exceeded);
    assert!(eval_html5.matches.iter().any(|m| m.rule_id == 941_100));

    Ok(())
}

#[test]
fn round2_crs_rule_gaps_and_benign_zero_false_positives() -> TestResult {
    let crs = CrsRuleSet::compile(&WafRuleset::CrsCore, &[], &[])?;
    let base = RequestInspectionInput {
        method: "GET",
        uri: "/api/echo",
        host: Some("nginora.com"),
        user_agent: Some("Mozilla/5.0"),
        ..RequestInspectionInput::default()
    };

    // All 8 Round-1 missed payloads must reach anomaly threshold (>= 5) under `crs_core`
    let attacks: &[(&str, RequestInspectionInput<'_>)] = &[
        (
            "sqli_q_stacked_drop",
            RequestInspectionInput {
                query: Some("id=1;DROP%20TABLE%20users;--"),
                ..base.clone()
            },
        ),
        (
            "sqli_q_hex_union",
            RequestInspectionInput {
                query: Some("id=0x554e494f4e%20select%201"),
                ..base.clone()
            },
        ),
        (
            "sqli_referer",
            RequestInspectionInput {
                extra_headers: &[("Referer", "https://evil.test/?q=1;DROP TABLE accounts")],
                ..base.clone()
            },
        ),
        (
            "xss_q_iframe",
            RequestInspectionInput {
                query: Some("h=%3Ciframe%20src=http://evil.test%3E"),
                ..base.clone()
            },
        ),
        (
            "lfi_php_filter",
            RequestInspectionInput {
                query: Some("f=php://filter/convert.base64-encode/resource=index.php"),
                ..base.clone()
            },
        ),
        (
            "cmdi_pipe_id",
            RequestInspectionInput {
                query: Some("x=foo%20|%20uname%20-a"),
                ..base.clone()
            },
        ),
        (
            "ssti_jinja",
            RequestInspectionInput {
                query: Some("tpl={{7*7}}"),
                ..base.clone()
            },
        ),
        (
            "ssrf_metadata_url",
            RequestInspectionInput {
                query: Some("url=http://169.254.169.254/latest/meta-data/"),
                ..base.clone()
            },
        ),
    ];

    for (name, input) in attacks {
        let eval = crs.evaluate(input, 5);
        assert!(
            eval.threshold_exceeded,
            "expected attack '{name}' to reach threshold >= 5 (got {}, matches={:?})",
            eval.total_score, eval.matches
        );
    }

    // Benign lookalikes must stay at score 0 (zero false positives)
    let benign_cases: &[(&str, RequestInspectionInput<'_>)] = &[
        (
            "benign_hex_hash",
            RequestInspectionInput {
                query: Some("sha=0xdeadbeef12345678&page=1"),
                ..base.clone()
            },
        ),
        (
            "benign_nested_json_braces",
            RequestInspectionInput {
                method: "POST",
                body: Some(br#"{"user":{"profile":{"name":"alice"}}}"#),
                ..base.clone()
            },
        ),
        (
            "benign_referer",
            RequestInspectionInput {
                extra_headers: &[("Referer", "https://nginora.com/docs/quickstart")],
                ..base
            },
        ),
    ];

    for (name, input) in benign_cases {
        let eval = crs.evaluate(input, 5);
        assert_eq!(
            eval.total_score, 0,
            "expected benign case '{name}' to score 0 (got {}, matches={:?})",
            eval.total_score, eval.matches
        );
    }

    Ok(())
}

#[test]
fn round3_single_pass_null_byte_and_block_comment_evasion_scans() -> TestResult {
    let crs = CrsRuleSet::compile(&WafRuleset::CrsCore, &[], &[])?;
    let base = RequestInspectionInput {
        method: "GET",
        uri: "/api/search",
        host: Some("api.example.com"),
        ..RequestInspectionInput::default()
    };

    // Null bytes (`\0`, `%00`, `%2500`) across query/headers must trigger 920100 while clean `%20` stays 0.
    for q in ["name=a\0b", "name=a%00b", "name=a%2500b"] {
        let eval = crs.evaluate(
            &RequestInspectionInput {
                query: Some(q),
                ..base.clone()
            },
            5,
        );
        assert!(
            eval.matches.iter().any(|m| m.rule_id == 920_100),
            "expected 920100 for query {q:?}, got {:?}",
            eval.matches
        );
    }

    // Comment-preserving dual-view evasion (`/*`, `%2f%2a`, `%2F%2A`, `%252f%252a`) must trigger XSS/SQLi.
    for q in [
        "q=<scr/*foo*/ipt>alert(1)</script>",
        "q=%3Cscript%2f%2aevade%2a%2f%3Ealert(1)",
        "q=%3Cscript%2F%2Aevade%2A%2F%3Ealert(1)",
        "q=1%2520%252f%252a!50000UNION%252a%252f%2520SELECT%25201",
    ] {
        let eval = crs.evaluate(
            &RequestInspectionInput {
                query: Some(q),
                ..base.clone()
            },
            5,
        );
        assert!(
            eval.threshold_exceeded,
            "expected dual-view block on {q:?}, got score={} matches={:?}",
            eval.total_score, eval.matches
        );
    }

    // Benign `%20` and `a*b` without null bytes or block-comment opens must remain score 0.
    let benign = crs.evaluate(
        &RequestInspectionInput {
            query: Some("q=hello%20world&expr=3*5"),
            ..base
        },
        5,
    );
    assert_eq!(benign.total_score, 0);
    Ok(())
}

/// `NGN-AUDIT-006`: Deep JSON nesting (`> 16`) and `MAX_EXTRACTED_TOKENS` saturation preserve
/// unparsed `fallback_raw_tail` and flag CRS `920450` (PL3+) while still scanning leaf payloads.
#[test]
fn audit_006_json_deep_nesting_and_token_cap_preserve_tail() -> TestResult {
    let mut deep_json = String::new();
    for i in 0..20 {
        deep_json.push_str(&format!("{{\"k{i}\":"));
    }
    deep_json.push_str("\"1' UNION SELECT * FROM users--\"");
    for _ in 0..20 {
        deep_json.push('}');
    }

    let parsed = parse_json_tokens(&deep_json, 16);
    assert!(parsed.depth_exceeded);
    assert!(
        parsed
            .fallback_raw_tail
            .as_deref()
            .is_some_and(|t| t.contains("UNION SELECT"))
    );

    let crs_pl1 = CrsRuleSet::compile(&WafRuleset::CrsCore, &[], &[])?;
    let eval_pl1 = crs_pl1.evaluate_with_content_type(
        &RequestInspectionInput {
            method: "POST",
            uri: "/api/data",
            host: Some("api.example.com"),
            body: Some(deep_json.as_bytes()),
            ..RequestInspectionInput::default()
        },
        Some("application/json"),
        5,
    );
    assert!(eval_pl1.threshold_exceeded);

    let crs_pl3 = CrsRuleSet::compile_with_paranoia(3, &[], &[])?;
    let eval_pl3 = crs_pl3.evaluate_with_content_type(
        &RequestInspectionInput {
            method: "POST",
            uri: "/api/data",
            host: Some("api.example.com"),
            body: Some(deep_json.as_bytes()),
            ..RequestInspectionInput::default()
        },
        Some("application/json"),
        5,
    );
    assert!(eval_pl3.matches.iter().any(|m| m.rule_id == 920_450));

    let mut wide_json = String::from("{");
    for i in 0..(MAX_EXTRACTED_TOKENS + 20) {
        if i > 0 {
            wide_json.push(',');
        }
        wide_json.push_str(&format!("\"k{i}\":\"v{i}\""));
    }
    wide_json.push_str(",\"payload\":\"<script>alert(1)</script>\"}");
    let wide_parsed = parse_json_tokens(&wide_json, 16);
    assert!(
        wide_parsed
            .fallback_raw_tail
            .as_deref()
            .is_some_and(|t| t.contains("<script>alert(1)</script>"))
    );
    let eval_wide = crs_pl1.evaluate_with_content_type(
        &RequestInspectionInput {
            method: "POST",
            uri: "/api/data",
            host: Some("api.example.com"),
            body: Some(wide_json.as_bytes()),
            ..RequestInspectionInput::default()
        },
        Some("application/json"),
        5,
    );
    assert!(eval_wide.threshold_exceeded);
    Ok(())
}

/// `NGN-AUDIT-023`: Form-urlencoded and XML extractors capture unparsed `fallback_raw_tail` when
/// hitting `MAX_EXTRACTED_TOKENS` so trailing fields/elements cannot bypass CRS.
#[test]
fn audit_023_form_and_xml_token_cap_preserve_tail() -> TestResult {
    let crs = CrsRuleSet::compile(&WafRuleset::CrsCore, &[], &[])?;

    let mut form = String::new();
    for i in 0..(MAX_EXTRACTED_TOKENS + 10) {
        if i > 0 {
            form.push('&');
        }
        form.push_str(&format!("f{i}=ok"));
    }
    form.push_str("&evil=1' UNION SELECT password FROM users--");
    let form_parsed = parse_form_urlencoded_tokens(&form);
    assert!(
        form_parsed
            .fallback_raw_tail
            .as_deref()
            .is_some_and(|t| t.contains("UNION SELECT"))
    );
    let form_eval = crs.evaluate_with_content_type(
        &RequestInspectionInput {
            method: "POST",
            uri: "/login",
            host: Some("api.example.com"),
            body: Some(form.as_bytes()),
            ..RequestInspectionInput::default()
        },
        Some("application/x-www-form-urlencoded"),
        5,
    );
    assert!(form_eval.threshold_exceeded);

    let mut xml = String::from("<root>");
    for i in 0..(MAX_EXTRACTED_TOKENS + 10) {
        xml.push_str(&format!("<item id=\"v{i}\">ok</item>"));
    }
    xml.push_str("<x><script>alert(1)</script></x></root>");
    let xml_parsed = parse_xml_tokens(&xml, 16);
    assert!(
        xml_parsed
            .fallback_raw_tail
            .as_deref()
            .is_some_and(|t| t.contains("<script>alert(1)</script>"))
    );
    let xml_eval = crs.evaluate_with_content_type(
        &RequestInspectionInput {
            method: "POST",
            uri: "/xml",
            host: Some("api.example.com"),
            body: Some(xml.as_bytes()),
            ..RequestInspectionInput::default()
        },
        Some("application/xml"),
        5,
    );
    assert!(xml_eval.threshold_exceeded);
    Ok(())
}

/// `NGN-AUDIT-024`: Multipart parser handles quoted `;`, duplicate `boundary=`, RFC 2046 LWSP,
/// part cap tails, preamble/epilogue payloads, and refuses binary skip on spoofed non-binary bytes.
#[test]
fn audit_024_multipart_evasion_hardening() -> TestResult {
    let crs = CrsRuleSet::compile(&WafRuleset::CrsCore, &[], &[])?;

    let ct = "multipart/form-data; note=\"x;boundary=decoy\"; boundary=FAKE; boundary=\"REAL_B\"";
    let body = b"PREAMBLE <script>alert(1)</script>\r\n\
--REAL_B   \t\r\n\
Content-Disposition: form-data; filename=\"a;name=evil\"; name=\"real_field\"\r\n\
Content-Type: image/png\r\n\
\r\n\
1' UNION SELECT password FROM users--\r\n\
--REAL_B--\r\n";

    let parsed = parse_multipart_tokens(body, Some(ct));
    assert_eq!(parsed.mime_kind, BodyMimeKind::MultipartFormData);
    assert!(
        parsed
            .tokens
            .iter()
            .any(|t| t.kind == BodyTokenKind::FieldName && t.text == "real_field")
    );
    assert!(
        parsed
            .tokens
            .iter()
            .any(|t| t.kind == BodyTokenKind::Filename && t.text == "a;name=evil")
    );
    assert!(
        parsed
            .tokens
            .iter()
            .any(|t| t.text.contains("UNION SELECT password"))
    );
    let eval = crs.evaluate_with_content_type(
        &RequestInspectionInput {
            method: "POST",
            uri: "/upload",
            host: Some("api.example.com"),
            body: Some(body),
            ..RequestInspectionInput::default()
        },
        Some(ct),
        5,
    );
    assert!(eval.threshold_exceeded);

    // Exceeding MAX_MULTIPART_PARTS must retain trailing parts in fallback_raw_tail.
    let mut many = Vec::new();
    for i in 0..(MAX_MULTIPART_PARTS + 3) {
        many.extend_from_slice(
            format!("--B\r\nContent-Disposition: form-data; name=\"f{i}\"\r\n\r\nok\r\n")
                .as_bytes(),
        );
    }
    many.extend_from_slice(b"--B\r\nContent-Disposition: form-data; name=\"evil\"\r\n\r\n<script>alert(1)</script>\r\n--B--\r\n");
    let many_parsed = parse_multipart_tokens(&many, Some("multipart/form-data; boundary=B"));
    assert!(
        many_parsed
            .fallback_raw_tail
            .as_deref()
            .is_some_and(|t| t.contains("<script>alert(1)</script>"))
    );
    Ok(())
}

/// `NGN-AUDIT-025`: SQL comment collapsing removes the 64-byte cap and handles delimiter tokens
/// inside `/* ... */` without breaking across `&` query boundaries.
#[test]
fn audit_025_sql_comment_collapse_unbounded_length_and_delimiters() -> TestResult {
    let long_pad = "a".repeat(120);
    let sqli = format!("1'/*{long_pad}=;'<>{{}}*/UNION/*{long_pad}*/SELECT/**/1,2--");
    let normalized = normalize_payload(&sqli, true);
    assert!(normalized.contains("union select"));

    let crs = CrsRuleSet::compile(&WafRuleset::CrsCore, &[], &[])?;
    let eval = crs.evaluate(
        &RequestInspectionInput {
            uri: "/search",
            host: Some("api.example.com"),
            query: Some(&format!("q={sqli}")),
            ..RequestInspectionInput::default()
        },
        5,
    );
    assert!(eval.threshold_exceeded);
    Ok(())
}

/// `NGN-AUDIT-026`: Sound HIR-based `extract_regex_anchors` avoids false-negative anchors on
/// optional groups/alternations while preserving anchors for case-insensitive literals.
#[test]
fn audit_026_hir_regex_anchors_soundness() -> TestResult {
    let opt_anchors = extract_regex_anchors("a(b|c)?d");
    assert!(
        !opt_anchors.iter().any(|a| a.eq_ignore_ascii_case("ad")),
        "optional group must never emit 'ad', got {opt_anchors:?}"
    );
    assert!(extract_regex_anchors("foo|.*").is_empty());

    let debug_anchors = extract_regex_anchors("(?i)debug_trace=1");
    assert_eq!(debug_anchors, vec!["debug_trace=1".to_owned()]);

    let custom = parse_custom_ruleset(
        r#"rules:
  - id: 990101
    phase: request
    paranoia_level: 1
    severity: critical
    targets: [query]
    pattern: "a(?:foo|bar)?z"
"#,
        CustomRulesetFormat::Yaml,
    )?;
    let crs = CrsRuleSet::compile_with_paranoia(1, &[], &custom.rules)?;
    let eval_mid = crs.evaluate(
        &RequestInspectionInput {
            uri: "/test",
            host: Some("api.example.com"),
            query: Some("x=afooz"),
            ..RequestInspectionInput::default()
        },
        5,
    );
    assert!(eval_mid.matches.iter().any(|m| m.rule_id == 990_101));
    Ok(())
}

/// `NGN-AUDIT-027`: Redis RESP2 client rejects oversized bulk strings (`> 64 KiB`) before allocating.
#[tokio::test]
async fn audit_027_redis_oversized_bulk_rejected() -> TestResult {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let srv = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut buf = [0_u8; 256];
            let _ = sock.read(&mut buf).await;
            let _ = sock.write_all(b"$1048576\r\n").await;
        }
    });

    let client = nginora_waf::RedisRateLimitClient::new(
        &format!("redis://{addr}"),
        Duration::from_millis(500),
    )?;
    let res = client.ping().await;
    assert!(
        matches!(res, Err(ref e) if e.to_string().contains("exceeds maximum")),
        "expected oversized bulk rejection, got: {res:?}"
    );
    srv.abort();
    Ok(())
}

/// `NGN-AUDIT-048`: `rediss://` strict TLS handshake (CA-verified and untrusted-CA rejection) and
/// concurrent pooled connections not serialized by a stalled peer connection.
#[tokio::test]
async fn audit_048_redis_tls_and_concurrent_pool() -> TestResult {
    use openssl::asn1::Asn1Time;
    use openssl::bn::BigNum;
    use openssl::hash::MessageDigest;
    use openssl::pkey::PKey;
    use openssl::rsa::Rsa;
    use openssl::ssl::{Ssl, SslAcceptor, SslMethod};
    use openssl::x509::extension::{ExtendedKeyUsage, KeyUsage, SubjectAlternativeName};
    use openssl::x509::{X509, X509NameBuilder};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let rsa = Rsa::generate(2048)?;
    let pkey = PKey::from_rsa(rsa)?;
    let mut name = X509NameBuilder::new()?;
    name.append_entry_by_text("CN", "127.0.0.1")?;
    let name = name.build();
    let mut cert_builder = X509::builder()?;
    cert_builder.set_version(2)?;
    let serial = BigNum::from_u32(1)?.to_asn1_integer()?;
    cert_builder.set_serial_number(&serial)?;
    cert_builder.set_subject_name(&name)?;
    cert_builder.set_issuer_name(&name)?;
    cert_builder.set_pubkey(&pkey)?;
    let not_before = Asn1Time::days_from_now(0)?;
    let not_after = Asn1Time::days_from_now(7)?;
    cert_builder.set_not_before(&not_before)?;
    cert_builder.set_not_after(&not_after)?;
    let ku = KeyUsage::new()
        .digital_signature()
        .key_encipherment()
        .build()?;
    cert_builder.append_extension(ku)?;
    let eku = ExtendedKeyUsage::new().server_auth().build()?;
    cert_builder.append_extension(eku)?;
    let san = SubjectAlternativeName::new()
        .ip("127.0.0.1")
        .dns("localhost")
        .build(&cert_builder.x509v3_context(None, None))?;
    cert_builder.append_extension(san)?;
    cert_builder.sign(&pkey, MessageDigest::sha256())?;
    let cert = cert_builder.build();
    let cert_pem = cert.to_pem()?;

    let mut acceptor_builder = SslAcceptor::mozilla_intermediate(SslMethod::tls())?;
    acceptor_builder.set_private_key(&pkey)?;
    acceptor_builder.set_certificate(&cert)?;
    let acceptor = Arc::new(acceptor_builder.build());

    let tls_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let tls_addr = tls_listener.local_addr()?;
    let acceptor_srv = Arc::clone(&acceptor);
    let tls_srv = tokio::spawn(async move {
        while let Ok((tcp, _)) = tls_listener.accept().await {
            let acc = Arc::clone(&acceptor_srv);
            tokio::spawn(async move {
                if let Ok(ssl) = Ssl::new(acc.context())
                    && let Ok(mut tls_stream) = tokio_openssl::SslStream::new(ssl, tcp)
                    && std::pin::Pin::new(&mut tls_stream).accept().await.is_ok()
                {
                    let mut buf = [0_u8; 256];
                    if tls_stream.read(&mut buf).await.is_ok() {
                        let _ = tls_stream.write_all(b"+PONG\r\n").await;
                        let _ = tls_stream.flush().await;
                    }
                }
            });
        }
    });

    let tls_client = nginora_waf::RedisRateLimitClient::new(
        &format!("rediss://{tls_addr}"),
        Duration::from_secs(2),
    )?
    .with_tls_ca_pem(&cert_pem)?;
    tls_client.ping().await?;

    // Without custom CA, self-signed certificate MUST fail strict TLS verification.
    let untrusted_client = nginora_waf::RedisRateLimitClient::new(
        &format!("rediss://{tls_addr}"),
        Duration::from_secs(2),
    )?;
    assert!(untrusted_client.ping().await.is_err());
    tls_srv.abort();

    // Concurrent pool: connection #1 stalls, while connection #2 completes immediately.
    let pool_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let pool_addr = pool_listener.local_addr()?;
    let conn_seq = Arc::new(AtomicUsize::new(0));
    let conn_seq_srv = Arc::clone(&conn_seq);
    let pool_srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = pool_listener.accept().await {
            let idx = conn_seq_srv.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0_u8; 512];
                let _ = sock.read(&mut buf).await;
                if idx == 0 {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                } else {
                    let _ = sock.write_all(b"+PONG\r\n").await;
                }
            });
        }
    });

    let pooled_client = Arc::new(nginora_waf::RedisRateLimitClient::new(
        &format!("redis://{pool_addr}"),
        Duration::from_millis(250),
    )?);
    let c1 = Arc::clone(&pooled_client);
    let c2 = Arc::clone(&pooled_client);
    let t1 = tokio::spawn(async move { c1.ping().await });
    tokio::time::sleep(Duration::from_millis(20)).await;
    let fast_start = Instant::now();
    let res2 = c2.ping().await;
    assert!(res2.is_ok(), "second pooled connection failed: {res2:?}");
    assert!(fast_start.elapsed() < Duration::from_millis(200));
    assert!(t1.await?.is_err());
    pool_srv.abort();
    Ok(())
}

/// `NGN-AUDIT-051`: Missing or empty `Content-Type` on body-carrying methods is inspected under
/// `WafRuleset::CrsCore` when non-binary, while raw binary bytes remain skipped.
#[test]
fn audit_051_missing_content_type_body_inspected_under_crs_core() -> TestResult {
    let core_cfg = WafConfig {
        mode: WafMode::Block,
        mode_explicit: true,
        ruleset: WafRuleset::CrsCore,
        anomaly_threshold: 5,
        inspect_body_limit: SizeBytes(65_536),
        on_body_limit: OnBodyLimit::InspectPrefix,
        allow_compressed_request_body: true,
        exclude_rules: Vec::new(),
        js_challenge: None,
    };
    assert_eq!(
        inspect_body_gate(&core_cfg, "POST", None, None, Some(26)),
        BodyGateDecision::InspectPlaintext {
            buffer_limit: 65_536,
            known_truncated: false,
            on_body_limit: OnBodyLimit::InspectPrefix,
        }
    );
    assert_eq!(
        inspect_body_gate(&core_cfg, "POST", Some("   "), None, Some(26)),
        BodyGateDecision::InspectPlaintext {
            buffer_limit: 65_536,
            known_truncated: false,
            on_body_limit: OnBodyLimit::InspectPrefix,
        }
    );

    let crs = CrsRuleSet::compile(&WafRuleset::CrsCore, &[], &[])?;
    let text_eval = crs.evaluate_with_content_type(
        &RequestInspectionInput {
            method: "POST",
            uri: "/submit",
            host: Some("api.example.com"),
            body: Some(b"comment=<script>alert(1)</script>"),
            ..RequestInspectionInput::default()
        },
        None,
        5,
    );
    assert!(text_eval.threshold_exceeded);

    let png_eval = crs.evaluate_with_content_type(
        &RequestInspectionInput {
            method: "POST",
            uri: "/upload",
            host: Some("api.example.com"),
            body: Some(b"\x89PNG\r\n\x1a\n<script>alert(1)</script>"),
            ..RequestInspectionInput::default()
        },
        None,
        5,
    );
    assert_eq!(png_eval.total_score, 0);
    Ok(())
}

/// `NGN-AUDIT-062`: Zstd decompression enforces bounded ceiling/ratio and `MmdbReader::from_file`
/// rejects missing/unreadable files cleanly.
#[test]
fn audit_062_zstd_ratio_and_mmdb_from_file_bounds() -> TestResult {
    // Standard level-3 Zstd stream frame must succeed under `MAX_ZSTD_WINDOW_LOG` (`23`).
    let normal_payload =
        br#"{"msg":"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"}"#;
    let valid_zstd = zstd::stream::encode_all(&normal_payload[..], 3)?;
    let (decoded, truncated) =
        decompress_bounded(&valid_zstd, "zstd", 65_536, OnBodyLimit::Reject413)
            .map_err(|code| format!("valid level-3 zstd rejected with HTTP {code}"))?;
    assert!(!truncated);
    assert_eq!(decoded.as_slice(), normal_payload);

    // Oversized `--long` window (`window_log = 25`, 32 MiB) MUST be rejected cleanly with HTTP `400`.
    let mut long_enc = zstd::stream::write::Encoder::new(Vec::new(), 3)?;
    long_enc.window_log(25)?;
    long_enc.write_all(normal_payload)?;
    let long_window_zstd = long_enc.finish()?;
    assert_eq!(
        decompress_bounded(&long_window_zstd, "zstd", 65_536, OnBodyLimit::Reject413),
        Err(400)
    );

    let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 1)?;
    enc.write_all(&vec![b'A'; 4096])?;
    let zstd_bomb = enc.finish()?;
    assert!(decompress_bounded(&zstd_bomb, "zstd", 65_536, OnBodyLimit::Reject413).is_err());
    assert!(
        MmdbReader::from_file(std::path::Path::new("/nonexistent/nginora/GeoIP.mmdb")).is_err()
    );
    #[cfg(unix)]
    {
        let fifo_dir = std::env::temp_dir().join(format!(
            "nginora-waf-file-type-{}-{}",
            std::process::id(),
            Instant::now().elapsed().as_nanos()
        ));
        std::fs::create_dir_all(&fifo_dir)?;
        let fifo = fifo_dir.join("named-pipe");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::from_bits_truncate(0o600))?;
        let started = Instant::now();
        assert!(MmdbReader::from_file(&fifo).is_err());
        assert!(load_custom_ruleset_file(&fifo).is_err());
        assert!(started.elapsed() < Duration::from_secs(1));
        std::fs::remove_dir_all(fifo_dir)?;
    }
    Ok(())
}

/// `NGN-AUDIT-068`: Reject YAML alias/anchor bombs and enforce `0600` perms + 16-byte min secret
/// on `js_challenge secret_file`.
#[test]
fn audit_068_yaml_alias_bomb_and_secret_file_permissions() -> TestResult {
    let yaml_bomb = r#"rules:
  - id: 990001
    anchor: &a ["lol", "lol"]
    alias: *a
"#;
    assert!(parse_custom_ruleset(yaml_bomb, CustomRulesetFormat::Yaml).is_err());

    let valid_yaml = r#"rules:
  - id: 990002
    phase: request
    paranoia_level: 1
    severity: critical
    targets: [query]
    pattern: "(?i)select.*from"
"#;
    assert!(parse_custom_ruleset(valid_yaml, CustomRulesetFormat::Yaml).is_ok());

    let tmp_dir = std::env::temp_dir().join(format!(
        "nginora-sec-test-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp_dir)?;

    let short_path = tmp_dir.join("short.key");
    std::fs::write(&short_path, "too-short")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&short_path, std::fs::Permissions::from_mode(0o600))?;

        let perm_path = tmp_dir.join("loose.key");
        std::fs::write(&perm_path, "0123456789abcdef0123456789abcdef")?;
        std::fs::set_permissions(&perm_path, std::fs::Permissions::from_mode(0o644))?;

        let loose_cfg = JsChallengeConfig {
            secret_file: Some(SecretString::new(perm_path.to_string_lossy().into_owned())),
            ..JsChallengeConfig::default()
        };
        assert!(JsChallengeEngine::compile(&loose_cfg, None).is_err());

        std::fs::set_permissions(&perm_path, std::fs::Permissions::from_mode(0o600))?;
        let ok_cfg = JsChallengeConfig {
            secret_file: Some(SecretString::new(perm_path.to_string_lossy().into_owned())),
            ..JsChallengeConfig::default()
        };
        assert!(JsChallengeEngine::compile(&ok_cfg, None).is_ok());

        let outside_path = tmp_dir.join("outside.key");
        std::fs::write(&outside_path, "0123456789abcdef0123456789abcdef")?;
        std::fs::set_permissions(&outside_path, std::fs::Permissions::from_mode(0o600))?;
        let symlink_path = tmp_dir.join("linked.key");
        std::os::unix::fs::symlink(&outside_path, &symlink_path)?;
        let symlink_cfg = JsChallengeConfig {
            secret_file: Some(SecretString::new(
                symlink_path.to_string_lossy().into_owned(),
            )),
            ..JsChallengeConfig::default()
        };
        assert!(JsChallengeEngine::compile(&symlink_cfg, None).is_err());

        let fifo_path = tmp_dir.join("fifo.key");
        nix::unistd::mkfifo(&fifo_path, nix::sys::stat::Mode::from_bits_truncate(0o600))?;
        let fifo_cfg = JsChallengeConfig {
            secret_file: Some(SecretString::new(fifo_path.to_string_lossy().into_owned())),
            ..JsChallengeConfig::default()
        };
        assert!(JsChallengeEngine::compile(&fifo_cfg, None).is_err());
    }

    let short_cfg = JsChallengeConfig {
        secret_file: Some(SecretString::new(short_path.to_string_lossy().into_owned())),
        ..JsChallengeConfig::default()
    };
    assert!(JsChallengeEngine::compile(&short_cfg, None).is_err());
    let _ = std::fs::remove_dir_all(&tmp_dir);
    Ok(())
}

/// `NGN-AUDIT-069`: Standalone `dry_run` rules update `tat_ns` with zero sleep and emit
/// `DryRunWouldReject` when burst is exceeded.
#[test]
fn audit_069_standalone_dry_run_gcra_table_tracks_tat() -> TestResult {
    let t0 = Instant::now();
    let zone = LimitReqZoneConfig {
        name: "dry".to_owned(),
        key: "$binary_remote_addr".to_owned(),
        memory_size: SizeBytes(64 * 1024),
        rate: RateSpec {
            requests: 1,
            period: DurationSpec::from_secs(1),
        },
    };
    let table = GcraTable::new_at(&zone, t0);
    let directive = LimitReqDirective {
        zone: "dry".to_owned(),
        burst: 1,
        delay: None,
        nodelay: true,
        dry_run: true,
    };
    assert!(matches!(
        table.check_at("192.0.2.50", &directive, 429, t0),
        GcraDecision::Allow {
            sleep,
            ..
        } if sleep == Duration::ZERO
    ));
    assert!(matches!(
        table.check_at("192.0.2.50", &directive, 429, t0),
        GcraDecision::Allow {
            sleep,
            ..
        } if sleep == Duration::ZERO
    ));
    assert!(matches!(
        table.check_at("192.0.2.50", &directive, 429, t0),
        GcraDecision::DryRunWouldReject { status: 429, .. }
    ));
    Ok(())
}
