#![forbid(unsafe_code)]

//! Offline unit and integration tests for `nginora-acme`.
//!
//! Exercises HTTP-01, TLS-ALPN-01 (`acme-tls/1` `id-pe-acmeIdentifier`), DNS-01 (`cloudflare`,
//! `route53`, `webhook`, `InMemoryDns01Provider`), `0700`/`0600` atomic `CertPersistence`,
//! `SecretString` redaction, HA lease locks, `NGN-E0145` config validation, lock-free
//! `CertStoreUpdateSink`, and background `RenewalScheduler` backoff without network access.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use nginora_acme::{
    ACME_TLS_ALPN_PROTOCOL, AcmeChallenge, AcmeConfig, AcmeError, AcmeKeyType, AcmeManager,
    Alpn01ChallengeMap, BoxFuture, CertPersistence, CloudflareDnsProvider, Dns01Provider,
    DnsHttpRequest, DnsHttpResponse, DnsHttpTransport, FnCertUpdateSink, Http01ChallengeMap,
    InMemoryDns01Provider, IssuedCertificate, MAX_HTTP01_CHALLENGES, MockAcmeCaClient,
    RenewalBackoff, RenewalConfig, RenewalScheduler, Route53DnsProvider, WebhookDnsProvider,
    base64url_no_pad, dns01_record_fqdn, extract_http01_token, extract_tls_alpn01_acme_identifier,
    is_valid_acme_token, sha256_pure, sign_mock_certificate_chain, validate_acme_config,
};
use nginora_config::{
    DiagnosticCode, DurationSpec, ListenConfig, NginoraConfig, SecretString, ServerConfig,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let seq = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("nginora_acme_test_{prefix}_{pid}_{seq}"));
        if dir.exists() {
            let _ = fs::remove_dir_all(&dir);
        }
        fs::create_dir_all(&dir)?;
        Ok(Self { path: dir })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn sha256_and_base64url_match_rfc_test_vectors() -> TestResult {
    // NIST FIPS 180-4 vector for "abc"
    let digest = sha256_pure(b"abc");
    let expected: [u8; 32] = [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22,
        0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
        0x15, 0xad,
    ];
    assert_eq!(digest, expected);
    assert_eq!(
        base64url_no_pad(&digest),
        "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0"
    );
    Ok(())
}

#[test]
fn http01_challenge_map_validates_tokens_and_serves_lock_free() -> TestResult {
    let map = Http01ChallengeMap::new();
    assert!(map.is_empty());

    map.insert("valid_Token-123", "valid_Token-123.thumbprint_xyz");
    assert_eq!(map.len(), 1);

    let hit = map
        .resolve_request_path("/.well-known/acme-challenge/valid_Token-123?foo=bar")
        .ok_or("expected HTTP-01 challenge hit")?;
    assert_eq!(hit.as_ref(), "valid_Token-123.thumbprint_xyz");

    // Unknown token falls through (`None`) so ProxyHttp can proceed or 404.
    assert!(
        map.resolve_request_path("/.well-known/acme-challenge/unknown_token")
            .is_none()
    );

    // Traversal, slashes, dots, empty, and oversized tokens are strictly rejected.
    assert!(!is_valid_acme_token(""));
    assert!(!is_valid_acme_token("../account.json"));
    assert!(!is_valid_acme_token("tok.with.dot"));
    assert!(!is_valid_acme_token(&"a".repeat(257)));
    assert!(extract_http01_token("/.well-known/acme-challenge/../etc/passwd").is_none());
    assert!(extract_http01_token("/other/path").is_none());

    map.remove("valid_Token-123");
    assert!(map.is_empty());
    Ok(())
}

#[test]
fn http01_challenge_registry_enforces_capacity_and_payload_bounds() -> TestResult {
    let map = Http01ChallengeMap::new();
    for idx in 0..MAX_HTTP01_CHALLENGES {
        map.try_insert(format!("token_{idx}"), "thumbprint")?;
    }
    assert_eq!(map.len(), MAX_HTTP01_CHALLENGES);
    assert!(map.try_insert("overflow_token", "thumbprint").is_err());
    assert!(map.try_insert("token_0", "updated-thumbprint").is_ok());
    assert!(map.try_insert("invalid.token", "thumbprint").is_err());
    assert!(map.try_insert("valid_token", "x".repeat(4097)).is_err());
    map.remove("token_0");
    assert!(map.try_insert("overflow_token", "thumbprint").is_ok());
    Ok(())
}

#[tokio::test]
async fn tls_alpn01_cert_contains_critical_acme_identifier_and_redacts_key() -> TestResult {
    let alpn_map = Alpn01ChallengeMap::new();
    let digest = sha256_pure(b"token_abc.thumbprint_123");

    let cert = alpn_map.provision_async("API.Example.COM.", digest).await?;
    assert_eq!(cert.domain, "api.example.com");

    // Verify RFC 8737 critical id-pe-acmeIdentifier extension in generated DER.
    let extracted = extract_tls_alpn01_acme_identifier(&cert.cert_der)?;
    assert_eq!(extracted, digest);

    // Handshake with exclusive `acme-tls/1` resolves; mixed HTTP ALPNs and normal `h2`/`http/1.1` do NOT trigger challenge cert.
    assert!(
        alpn_map
            .resolve_handshake("api.example.com", [ACME_TLS_ALPN_PROTOCOL])
            .is_some()
    );
    assert!(
        alpn_map
            .resolve_handshake(
                "api.example.com",
                [b"h2".as_slice(), ACME_TLS_ALPN_PROTOCOL]
            )
            .is_none()
    );
    assert!(
        alpn_map
            .resolve_handshake(
                "api.example.com",
                [b"h2".as_slice(), b"http/1.1".as_slice()]
            )
            .is_none()
    );

    // SecretString redaction invariant: Debug and JSON never leak private key PEM.
    let dbg_str = format!("{cert:?}");
    let json_str = serde_json::to_string(&*cert)?;
    assert!(dbg_str.contains("[REDACTED]"));
    assert!(!dbg_str.contains("PRIVATE KEY"));
    assert!(json_str.contains("[REDACTED]"));
    assert!(!json_str.contains("PRIVATE KEY"));

    alpn_map.remove("api.example.com");
    assert!(alpn_map.is_empty());
    Ok(())
}

struct RecordingDnsTransport {
    requests: Arc<ArcSwap<Vec<DnsHttpRequest>>>,
}

impl RecordingDnsTransport {
    fn new() -> Self {
        Self {
            requests: Arc::new(ArcSwap::from_pointee(Vec::new())),
        }
    }
}

impl DnsHttpTransport for RecordingDnsTransport {
    fn execute(
        &self,
        request: DnsHttpRequest,
    ) -> BoxFuture<'static, Result<DnsHttpResponse, AcmeError>> {
        let req_clone = request.clone();
        self.requests.rcu(|cur| {
            let mut next = (**cur).clone();
            next.push(req_clone.clone());
            next
        });
        let body = if request.url.contains("/dns_records") && request.method == "POST" {
            r#"{"success":true,"result":{"id":"cf_rec_99"}}"#.to_owned()
        } else {
            r#"{"ok":true}"#.to_owned()
        };
        Box::pin(async move { Ok(DnsHttpResponse { status: 200, body }) })
    }
}

#[tokio::test]
async fn dns01_providers_format_requests_and_redact_bearer_tokens() -> TestResult {
    assert_eq!(
        dns01_record_fqdn("*.Wildcard.Example.com.")?,
        "_acme-challenge.wildcard.example.com"
    );
    assert!(dns01_record_fqdn("localhost").is_err());

    let transport = Arc::new(RecordingDnsTransport::new());
    let secret = SecretString::new("super_secret_dns_api_token_12345");

    // 1. Cloudflare v4 provider
    let cf = CloudflareDnsProvider::new(
        "zone_abc",
        secret.clone(),
        Duration::ZERO,
        Arc::clone(&transport) as Arc<dyn DnsHttpTransport>,
    )
    .with_api_base_url("https://mock.cloudflare.test/client/v4");
    assert!(!format!("{cf:?}").contains("super_secret_dns_api_token_12345"));
    cf.present_txt_record("_acme-challenge.example.com", "digest_val_1")
        .await?;
    cf.cleanup_txt_record("_acme-challenge.example.com", "digest_val_1")
        .await?;

    // 2. Route53 provider
    let r53 = Route53DnsProvider::new(
        "Z123456",
        secret.clone(),
        Duration::ZERO,
        Arc::clone(&transport) as Arc<dyn DnsHttpTransport>,
    )
    .with_endpoint_base_url("https://mock.route53.test");
    assert!(!format!("{r53:?}").contains("super_secret_dns_api_token_12345"));
    r53.present_txt_record("_acme-challenge.example.com", "digest_val_2")
        .await?;
    r53.cleanup_txt_record("_acme-challenge.example.com", "digest_val_2")
        .await?;

    // 3. Generic Webhook provider
    let wh = WebhookDnsProvider::new(
        "https://dns-hook.internal/acme",
        Some(secret),
        Duration::ZERO,
        Arc::clone(&transport) as Arc<dyn DnsHttpTransport>,
    );
    assert!(!format!("{wh:?}").contains("super_secret_dns_api_token_12345"));
    wh.present_txt_record("_acme-challenge.example.com", "digest_val_3")
        .await?;
    wh.cleanup_txt_record("_acme-challenge.example.com", "digest_val_3")
        .await?;

    let recorded = transport.requests.load();
    assert_eq!(recorded.len(), 6);
    for req in recorded.iter() {
        let req_dbg = format!("{req:?}");
        assert!(!req_dbg.contains("super_secret_dns_api_token_12345"));
        assert!(req_dbg.contains("[REDACTED]"));
    }
    Ok(())
}

#[tokio::test]
async fn atomic_0600_storage_enforces_permissions_redaction_and_ha_leases() -> TestResult {
    let tmp = TempDirGuard::new("storage")?;
    let store_root = tmp.path().join("acme_store");
    let persistence = CertPersistence::new(&store_root);

    // Path traversal domain is rejected.
    assert!(persistence.cert_dir_for("../../etc/passwd").is_err());

    // Account JSON persistence with 0600 permissions + real instant-acme AccountCredentials & Key check.
    let (_generated_key, _pkcs8_der) = instant_acme::Key::generate_pkcs8()?;
    const SAMPLE_ACME_CREDENTIALS: &str = r#"{"id":"https://acme.example.test/acct/1","key_pkcs8":"MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgJVWC_QzOTCS5vtsJp2IG-UDc8cdDfeoKtxSZxaznM-mhRANCAAQenCPoGgPFTdPJ7VLLKt56RxPlYT1wNXnHc54PEyBg3LxKaH0-sJkX0mL8LyPEdsfL_Oz4TxHkWLJGrXVtNhfH","directory":"https://acme-staging-v02.api.letsencrypt.org/directory"}"#;
    let parsed_creds: instant_acme::AccountCredentials =
        serde_json::from_str(SAMPLE_ACME_CREDENTIALS)?;
    let serialized_creds = serde_json::to_string_pretty(&parsed_creds)?;
    persistence
        .save_account_json(SecretString::new(serialized_creds))
        .await?;
    let loaded_acct = persistence
        .load_account_json()
        .await?
        .ok_or("expected persisted account.json")?;
    assert_eq!(format!("{loaded_acct}"), "[REDACTED]");
    let _roundtripped: instant_acme::AccountCredentials =
        serde_json::from_str(loaded_acct.expose())?;

    // Certificate persistence (`*.example.com` + `example.com`).
    let cert = sign_mock_certificate_chain(
        &["*.example.com".to_owned(), "example.com".to_owned()],
        AcmeKeyType::EcdsaP256,
        Duration::from_secs(90 * 86_400),
        "Nginora Test CA",
    )?;
    assert!(!format!("{cert:?}").contains("PRIVATE KEY"));
    assert!(!serde_json::to_string(&cert)?.contains("PRIVATE KEY"));

    persistence.save_certificate(cert.clone()).await?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let root_mode = fs::metadata(&store_root)?.permissions().mode() & 0o777;
        assert_eq!(root_mode, 0o700);

        let acct_mode = fs::metadata(persistence.account_path())?
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(acct_mode, 0o600);

        let cert_dir = persistence.cert_dir_for("*.example.com")?;
        assert_eq!(fs::metadata(&cert_dir)?.permissions().mode() & 0o777, 0o700);
        assert_eq!(
            fs::metadata(cert_dir.join("privkey.pem"))?
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(cert_dir.join("fullchain.pem"))?
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        // Loosening privkey.pem to 0644 MUST fail loading with InsecurePermissions.
        fs::set_permissions(
            cert_dir.join("privkey.pem"),
            fs::Permissions::from_mode(0o644),
        )?;
        let insecure_res = persistence.load_certificate("*.example.com").await;
        assert!(matches!(
            insecure_res,
            Err(AcmeError::InsecurePermissions { .. })
        ));

        // Restore 0600 and confirm clean reload.
        fs::set_permissions(
            cert_dir.join("privkey.pem"),
            fs::Permissions::from_mode(0o600),
        )?;
    }

    let reloaded = persistence
        .load_certificate("*.example.com")
        .await?
        .ok_or("expected reloaded wildcard certificate")?;
    assert_eq!(reloaded.domains, cert.domains);
    assert_eq!(reloaded.issuer, "Nginora Test CA");

    // Multi-node HA lease lock contention & release.
    let lease = persistence
        .try_acquire_lease("*.example.com", Duration::from_secs(300))
        .await?;
    let second = persistence
        .try_acquire_lease("*.example.com", Duration::from_secs(300))
        .await;
    assert!(matches!(second, Err(AcmeError::LeaseBusy { .. })));
    lease.release().await?;
    let third = persistence
        .try_acquire_lease("*.example.com", Duration::from_secs(300))
        .await?;
    third.release().await?;

    Ok(())
}

#[test]
fn config_validator_enforces_e0145_port80_and_wildcard_dns01() -> TestResult {
    let mut cfg = NginoraConfig {
        acme: Some(AcmeConfig {
            email: "ops@example.com".to_owned(),
            challenge: AcmeChallenge::Http01,
            ..AcmeConfig::default()
        }),
        ..NginoraConfig::default()
    };
    cfg.http.servers.push(ServerConfig {
        listens: vec![ListenConfig {
            addr: "0.0.0.0:443".to_owned(),
            ssl: true,
            ..ListenConfig::default()
        }],
        server_names: vec!["app.example.com".to_owned()],
        acme_enabled: true,
        ..ServerConfig::default()
    });

    // Missing plaintext port-80 listener triggers NGN-E0145.
    let diags = validate_acme_config(&cfg);
    assert!(diags.iter().any(|d| d.code == DiagnosticCode::E0145));

    // Adding a plaintext port-80 server satisfies NGN-E0145.
    cfg.http.servers.push(ServerConfig {
        listens: vec![ListenConfig {
            addr: "0.0.0.0:80".to_owned(),
            ssl: false,
            ..ListenConfig::default()
        }],
        server_names: vec!["_".to_owned()],
        acme_enabled: false,
        ..ServerConfig::default()
    });
    assert!(validate_acme_config(&cfg).is_empty());

    // Wildcard domain on HTTP-01 fails validation; switching to DNS-01 passes.
    if let Some(first_srv) = cfg.http.servers.first_mut() {
        first_srv.server_names = vec!["*.example.com".to_owned()];
    }
    assert!(!validate_acme_config(&cfg).is_empty());
    if let Some(acme) = cfg.acme.as_mut() {
        acme.challenge = AcmeChallenge::Dns01 {
            provider: "cloudflare".to_owned(),
        };
    }
    assert!(validate_acme_config(&cfg).is_empty());
    Ok(())
}

#[tokio::test]
async fn manager_and_scheduler_issue_renew_and_hot_swap_across_all_challenges() -> TestResult {
    let tmp = TempDirGuard::new("lifecycle")?;

    // Lock-free downstream simulated CertStore updated via CertStoreUpdateSink.
    let live_cert_store: Arc<ArcSwap<HashMap<String, Arc<IssuedCertificate>>>> =
        Arc::new(ArcSwap::from_pointee(HashMap::new()));
    let store_for_sink = Arc::clone(&live_cert_store);
    let sink = Arc::new(FnCertUpdateSink::new(
        move |cert: Arc<IssuedCertificate>| {
            store_for_sink.rcu(|cur| {
                let mut next = (**cur).clone();
                for dom in &cert.domains {
                    next.insert(dom.clone(), Arc::clone(&cert));
                }
                next
            });
            Ok(())
        },
    ));

    let http01 = Http01ChallengeMap::new();
    let alpn01 = Alpn01ChallengeMap::new();
    let dns01 = Arc::new(InMemoryDns01Provider::new());

    // Issue 6-day short-lived certificates to verify both standard and 33% lifetime renewal rules.
    let mock_ca = Arc::new(
        MockAcmeCaClient::new(
            http01.clone(),
            alpn01.clone(),
            Some(Arc::clone(&dns01) as Arc<dyn Dns01Provider>),
        )
        .with_validity_duration(Duration::from_secs(6 * 86_400)),
    );

    // 1. HTTP-01 issuance + disk bootstrap reuse
    let acme_cfg = AcmeConfig {
        email: "ops@example.com".to_owned(),
        storage: tmp.path().join("http01").to_string_lossy().into_owned(),
        challenge: AcmeChallenge::Http01,
        renew_before: DurationSpec::from_secs(24 * 3600),
        key_type: "ecdsa-p256".to_owned(),
        ..AcmeConfig::default()
    };
    let manager = Arc::new(
        AcmeManager::builder(acme_cfg)
            .with_domain_groups(vec![vec![
                "api.example.com".to_owned(),
                "www.example.com".to_owned(),
            ]])
            .with_http01_map(http01.clone())
            .with_alpn01_map(alpn01.clone())
            .with_order_client(Arc::clone(&mock_ca) as Arc<dyn nginora_acme::AcmeOrderClient>)
            .with_update_sink(sink.clone())
            .build(),
    );

    let issued = manager.renew_domain_now("api.example.com").await?;
    assert_eq!(mock_ca.issued_count(), 1);
    assert!(http01.is_empty());
    assert!(live_cert_store.load().contains_key("api.example.com"));
    assert!(live_cert_store.load().contains_key("www.example.com"));

    // At t = not_before + 1 day (5 days left out of 6 = 83% > 33%, and > 1d renew_before), no renewal needed.
    let one_day_later = issued.not_before_unix + 86_400;
    let skipped = manager
        .ensure_group_valid(
            &["api.example.com".to_owned(), "www.example.com".to_owned()],
            one_day_later,
        )
        .await?;
    assert!(skipped.is_none());
    assert_eq!(mock_ca.issued_count(), 1);

    // At t = not_before + 4.2 days (1.8 days left out of 6 = 30% < 33%), short-lived rule triggers renewal
    // even though 1.8d > renew_before (1d)!
    let past_two_thirds = issued.not_before_unix + (4 * 86_400) + 20_000;
    let renewed = manager
        .ensure_group_valid(
            &["api.example.com".to_owned(), "www.example.com".to_owned()],
            past_two_thirds,
        )
        .await?;
    assert!(renewed.is_some());
    assert_eq!(mock_ca.issued_count(), 2);

    // 2. TLS-ALPN-01 (`ecdsa-p384`) & DNS-01 wildcard (`*.wild.example.com`) issuance
    let alpn_cfg = AcmeConfig {
        storage: tmp.path().join("alpn01").to_string_lossy().into_owned(),
        challenge: AcmeChallenge::TlsAlpn01,
        key_type: "ecdsa-p384".to_owned(),
        ..AcmeConfig::default()
    };
    let alpn_mgr = AcmeManager::builder(alpn_cfg)
        .with_domain_groups(vec![vec!["alpn.example.com".to_owned()]])
        .with_http01_map(http01.clone())
        .with_alpn01_map(alpn01.clone())
        .with_order_client(Arc::clone(&mock_ca) as Arc<dyn nginora_acme::AcmeOrderClient>)
        .build();
    let alpn_cert = alpn_mgr.renew_domain_now("alpn.example.com").await?;
    assert_eq!(alpn_cert.key_type, "ecdsa-p384");
    assert!(alpn01.is_empty());

    let dns_cfg = AcmeConfig {
        storage: tmp.path().join("dns01").to_string_lossy().into_owned(),
        challenge: AcmeChallenge::Dns01 {
            provider: "memory".to_owned(),
        },
        ..AcmeConfig::default()
    };
    let dns_mgr = Arc::new(
        AcmeManager::builder(dns_cfg)
            .with_domain_groups(vec![vec!["*.wild.example.com".to_owned()]])
            .with_dns01_provider(Arc::clone(&dns01) as Arc<dyn Dns01Provider>)
            .with_order_client(Arc::clone(&mock_ca) as Arc<dyn nginora_acme::AcmeOrderClient>)
            .build(),
    );

    // 3. Background RenewalScheduler exponential backoff (`5m -> 15m -> 1h -> 6h`) + wakeup recovery
    let default_backoff = RenewalBackoff::default();
    assert_eq!(
        default_backoff.delay_for_failure(1),
        Duration::from_secs(300)
    );
    assert_eq!(
        default_backoff.delay_for_failure(2),
        Duration::from_secs(900)
    );
    assert_eq!(
        default_backoff.delay_for_failure(3),
        Duration::from_secs(3600)
    );
    assert_eq!(
        default_backoff.delay_for_failure(4),
        Duration::from_secs(21600)
    );
    assert_eq!(
        default_backoff.delay_for_failure(9),
        Duration::from_secs(21600)
    );

    // Inject 1 failure, verify sweep records failure & increments error counter, then recovers.
    mock_ca.inject_failures(1);
    let mut sched = RenewalScheduler::new(
        Arc::clone(&dns_mgr),
        RenewalConfig {
            poll_interval: Duration::from_millis(50),
            max_jitter: Duration::from_millis(5),
            check_on_startup: false,
            backoff: RenewalBackoff::new(vec![Duration::from_millis(10)]),
        },
    );
    let t0 = Instant::now();
    let count_fail = sched.run_sweep_once(t0, 1_700_000_000, false).await;
    assert_eq!(count_fail, 0);
    assert_eq!(sched.failure_count("*.wild.example.com"), 1);
    assert_eq!(dns_mgr.metrics_snapshot().renewal_errors_total, 1);

    // Spawn live background scheduler, trigger immediate check, and verify wildcard lookup + shutdown.
    let handle = sched.spawn();
    handle.trigger_check();
    for _ in 0..40 {
        if dns_mgr
            .cert_registry()
            .lookup_domain("app.wild.example.com")
            .is_some()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    handle.shutdown().await?;

    // RFC 9525 single-label TLS wildcard matches `app.wild.example.com` and rejects `a.b.wild.example.com`.
    assert!(
        dns_mgr
            .cert_registry()
            .lookup_domain("app.wild.example.com")
            .is_some()
    );
    assert!(
        dns_mgr
            .cert_registry()
            .lookup_domain("a.b.wild.example.com")
            .is_none()
    );
    assert_eq!(dns01.active_fqdn_count(), 0);

    Ok(())
}
