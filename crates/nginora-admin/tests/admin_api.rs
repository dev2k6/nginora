//! End-to-end integration tests for `nginora-admin`: all 25 OpenAPI 3.1 endpoints,
//! RBAC (`viewer`/`operator`/`admin`), constant-time Bearer & mTLS auth, UDS `SO_PEERCRED`,
//! `SecretString` redaction, `If-Match` optimistic concurrency, compact IR rollback,
//! tamper-evident hash-chained audit log, and `NGN-E0140` non-loopback plaintext rejection.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::body::{Body, to_bytes};
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, ETAG, HOST, IF_MATCH,
    ORIGIN, REFERRER_POLICY, RETRY_AFTER, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::{Method, Request, StatusCode};
use nginora_admin::{
    AcmeRenewResponse, AdminApiConfig, AdminBindTarget, AdminError, AdminServer, AuditListResponse,
    AuditLog, AuthConfig, BearerTokenSpec, CLUSTER_SIGNATURE_HEADER, CLUSTER_TIMESTAMP_HEADER,
    CachePurgeRequest, CachePurgeResponse, CacheZoneStats, CertListResponse, CertSummary,
    CertUploadRequest, ClientCertIdentity, ClusterStateResponse, ClusterSyncClient,
    ClusterSyncRequest, ClusterSyncResponse, ConfigDiffResponse, ConnectionPeer,
    ControlPlaneCoordinator, DASHBOARD_APP_JS, DASHBOARD_HTML, ErrorEnvelope, HealthResponse,
    MutationAck, OverlayResponse, PeerRuntimeInfo, ReloadResponse, Role, RouteExplainResponse,
    RuntimeHooks, RuntimeSnapshot, RuntimeStatsSample, StatsResponse, StatusResponse,
    UpstreamDetail, UpstreamListResponse, ValidationResponse, WafBansListResponse,
    WafRateLimitsResponse, WafStatusResponse, compute_cluster_signature,
};
use nginora_config::{
    AcmeChallenge, AcmeConfig, CacheZoneConfig, ClusterConfig, DurationSpec, LimitReqZoneConfig,
    ListenConfig, LocationConfig, LocationModifier, NginoraConfig, RateSpec, ReloadTier,
    SecretString, ServerConfig, ServerOverrideState, SizeBytes, UpstreamConfig,
    UpstreamServerConfig, WafConfig, WafMode, WafRuleset,
};
use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::ssl::{Ssl, SslConnector, SslMethod, SslVerifyMode};
use openssl::x509::extension::{BasicConstraints, SubjectAlternativeName};
use openssl::x509::{X509, X509NameBuilder};
use std::pin::Pin;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UnixStream};
use tokio_openssl::SslStream;
use tower::ServiceExt;

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_tmp_path(name: &str) -> PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "nginora-admin-test-{}-{seq}-{name}",
        std::process::id()
    ))
}

fn generate_self_signed_leaf_pem(
    dns_san: &str,
) -> Result<(String, String), Box<dyn std::error::Error>> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let ec_key = EcKey::generate(&group)?;
    let pkey = PKey::from_ec_key(ec_key)?;

    let mut name_b = X509NameBuilder::new()?;
    name_b.append_entry_by_nid(Nid::COMMONNAME, dns_san)?;
    let name = name_b.build();

    let mut builder = X509::builder()?;
    builder.set_version(2)?;
    let serial = BigNum::from_u32(1)?.to_asn1_integer()?;
    builder.set_serial_number(&serial)?;
    builder.set_subject_name(&name)?;
    builder.set_issuer_name(&name)?;
    builder.set_pubkey(&pkey)?;
    let not_before = Asn1Time::days_from_now(0)?;
    let not_after = Asn1Time::days_from_now(30)?;
    builder.set_not_before(&not_before)?;
    builder.set_not_after(&not_after)?;
    let bc = BasicConstraints::new().build()?;
    builder.append_extension(bc)?;
    let san = {
        let ctx = builder.x509v3_context(None, None);
        SubjectAlternativeName::new().dns(dns_san).build(&ctx)?
    };
    builder.append_extension(san)?;
    builder.sign(&pkey, MessageDigest::sha256())?;
    let cert = builder.build();

    let cert_pem = String::from_utf8(cert.to_pem()?)?;
    let key_pem = String::from_utf8(pkey.private_key_to_pem_pkcs8()?)?;
    Ok((cert_pem, key_pem))
}

fn sample_config() -> NginoraConfig {
    let mut cfg = NginoraConfig {
        acme: Some(AcmeConfig {
            email: "ops@example.com".to_owned(),
            challenge: AcmeChallenge::TlsAlpn01,
            ..AcmeConfig::default()
        }),
        ..NginoraConfig::default()
    };
    cfg.http.upstream_deny_cidrs.clear();
    cfg.http.waf = Some(WafConfig {
        mode: WafMode::Block,
        ruleset: WafRuleset::CrsCore,
        ..WafConfig::default()
    });
    cfg.http.limit_req_zones.insert(
        "api_rl".to_owned(),
        LimitReqZoneConfig {
            name: "api_rl".to_owned(),
            key: "$binary_remote_addr".to_owned(),
            memory_size: SizeBytes(10 * 1024 * 1024),
            rate: RateSpec {
                requests: 100,
                period: DurationSpec::from_secs(1),
            },
        },
    );
    cfg.http.cache_zones.insert(
        "api_cache".to_owned(),
        CacheZoneConfig {
            name: "api_cache".to_owned(),
            ..CacheZoneConfig::default()
        },
    );
    cfg.http.upstreams.insert(
        "api_backend".to_owned(),
        UpstreamConfig {
            name: "api_backend".to_owned(),
            servers: vec![
                UpstreamServerConfig {
                    addr: "10.0.1.10:8080".to_owned(),
                    weight: 2,
                    ..UpstreamServerConfig::default()
                },
                UpstreamServerConfig {
                    addr: "10.0.1.11:8080".to_owned(),
                    weight: 1,
                    backup: true,
                    ..UpstreamServerConfig::default()
                },
            ],
            ..UpstreamConfig::default()
        },
    );
    let mut srv = ServerConfig::default();
    srv.listens.push(ListenConfig {
        addr: "0.0.0.0:443".to_owned(),
        ssl: true,
        http2: true,
        default_server: true,
        ..ListenConfig::default()
    });
    srv.server_names = vec!["api.example.com".to_owned()];
    srv.acme_enabled = true;
    srv.ssl.certificate = Some("/etc/nginora/cert.pem".to_owned());
    srv.ssl.certificate_key = Some(SecretString::new("SUPER-SECRET-PRIVATE-KEY-PATH"));
    srv.locations.push(LocationConfig {
        modifier: LocationModifier::Prefix,
        pattern: "/v1/".to_owned(),
        proxy_pass: Some("http://api_backend/internal/".to_owned()),
        ..LocationConfig::default()
    });
    srv.locations.push(LocationConfig {
        modifier: LocationModifier::Exact,
        pattern: "/v1/health".to_owned(),
        proxy_pass: Some("http://api_backend".to_owned()),
        ..LocationConfig::default()
    });
    cfg.http.servers.push(srv);
    cfg
}

fn sample_admin_config(
    audit_path: Option<PathBuf>,
    overlay_path: Option<PathBuf>,
) -> AdminApiConfig {
    AdminApiConfig {
        listen: "unix:/tmp/nginora-unused.sock".to_owned(),
        mode: Some(0o660),
        bearer_tokens: vec![
            SecretString::new("viewer:tok-viewer-secret"),
            SecretString::new("operator:tok-operator-secret"),
            SecretString::new("admin:tok-admin-secret"),
        ],
        allow_api_config_push: true,
        overlay_state_file: overlay_path.map(|p| p.display().to_string()),
        audit_log: audit_path.map(|p| p.display().to_string()),
        rollback_history_size: 10,
        ..AdminApiConfig::default()
    }
}

async fn send(
    router: &axum::Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    if_match: Option<&str>,
    content_type: Option<&str>,
    body: impl Into<Body>,
) -> Result<(StatusCode, axum::http::HeaderMap, Vec<u8>), Box<dyn std::error::Error>> {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(tok) = token {
        builder = builder.header(AUTHORIZATION, format!("Bearer {tok}"));
    }
    if let Some(im) = if_match {
        builder = builder.header(IF_MATCH, im);
    }
    if let Some(ct) = content_type {
        builder = builder.header(CONTENT_TYPE, ct);
    }
    let req = builder.body(body.into())?;
    let resp = router.clone().oneshot(req).await?;
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = to_bytes(resp.into_body(), usize::MAX).await?.to_vec();
    Ok((status, headers, bytes))
}

#[tokio::test]
async fn rbac_and_constant_time_bearer_auth() -> TestResult {
    let snap = RuntimeSnapshot::bootstrap(1, sample_config()).into_shared();
    let coord = Arc::new(ControlPlaneCoordinator::new(
        snap,
        sample_admin_config(None, None),
        None,
    ));
    let router = AdminServer::new(coord).router();

    // Missing token -> 401
    let (status, _, _) = send(
        &router,
        Method::GET,
        "/v1/health",
        None,
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Wrong token -> 401
    let (status, _, _) = send(
        &router,
        Method::GET,
        "/v1/health",
        Some("tok-wrong-secret"),
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Viewer can GET /v1/health -> 200
    let (status, _, _) = send(
        &router,
        Method::GET,
        "/v1/health",
        Some("tok-viewer-secret"),
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);

    // Viewer CANNOT create WAF ban (Operator required) -> 403
    let (status, _, _) = send(
        &router,
        Method::POST,
        "/v1/waf/bans",
        Some("tok-viewer-secret"),
        None,
        Some("application/json"),
        r#"{"cidr":"203.0.113.10/32","ttl_seconds":60}"#,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Operator CAN create WAF ban -> 201
    let (status, _, _) = send(
        &router,
        Method::POST,
        "/v1/waf/bans",
        Some("tok-operator-secret"),
        None,
        Some("application/json"),
        r#"{"cidr":"203.0.113.10/32","ttl_seconds":60}"#,
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED);

    // Operator CANNOT reload config (Admin required) -> 403
    let (status, _, _) = send(
        &router,
        Method::POST,
        "/v1/config/reload",
        Some("tok-operator-secret"),
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Admin CAN reload config -> 200
    let (status, _, _) = send(
        &router,
        Method::POST,
        "/v1/config/reload",
        Some("tok-admin-secret"),
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);

    Ok(())
}

#[tokio::test]
async fn all_25_openapi_endpoints_and_audit_chain() -> TestResult {
    let audit_path = unique_tmp_path("audit.jsonl");
    let overlay_path = unique_tmp_path("overlay.json");

    let snap = RuntimeSnapshot::bootstrap(10, sample_config()).into_shared();
    let coord = Arc::new(ControlPlaneCoordinator::new(
        Arc::clone(&snap),
        sample_admin_config(Some(audit_path.clone()), Some(overlay_path.clone())),
        None,
    ));
    let router = AdminServer::new(Arc::clone(&coord)).router();
    let adm = Some("tok-admin-secret");

    // 1. GET /v1/health
    let (st, _, body) = send(
        &router,
        Method::GET,
        "/v1/health",
        adm,
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let health: HealthResponse = serde_json::from_slice(&body)?;
    assert_eq!(health.status, "ok");
    assert_eq!(health.epoch, 10);

    // 2. GET /v1/status
    let (st, _, body) = send(
        &router,
        Method::GET,
        "/v1/status",
        adm,
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let status: StatusResponse = serde_json::from_slice(&body)?;
    assert_eq!(status.epoch, 10);
    assert_eq!(status.listeners, vec!["0.0.0.0:443".to_owned()]);

    // 3. GET /v1/metrics
    let (st, _, body) = send(
        &router,
        Method::GET,
        "/v1/metrics",
        adm,
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let metrics_text = String::from_utf8(body)?;
    assert!(metrics_text.contains("nginora_config_snapshot_epoch 10"));

    // 4. GET /v1/config (JSON & conf, ETag + secret redaction!)
    let (st, headers, body) = send(
        &router,
        Method::GET,
        "/v1/config?format=json&view=effective",
        adm,
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        headers.get(ETAG).and_then(|v| v.to_str().ok()),
        Some("\"10\"")
    );
    let json_text = String::from_utf8(body)?;
    assert!(!json_text.contains("SUPER-SECRET-PRIVATE-KEY-PATH"));
    assert!(json_text.contains("[REDACTED]"));

    let (st, _, body) = send(
        &router,
        Method::GET,
        "/v1/config?format=conf&view=base",
        adm,
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let conf_text = String::from_utf8(body)?;
    assert!(!conf_text.contains("SUPER-SECRET-PRIVATE-KEY-PATH"));
    assert!(conf_text.contains("ssl_certificate_key [REDACTED];"));

    // 5. POST /v1/config/validate & POST /v1/config/diff
    let mut tier1_candidate = sample_config();
    tier1_candidate.http.server_tokens = true;
    let candidate_json = serde_json::to_string(&tier1_candidate)?;

    let (st, _, body) = send(
        &router,
        Method::POST,
        "/v1/config/validate",
        adm,
        None,
        Some("application/json"),
        candidate_json.clone(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let val: ValidationResponse = serde_json::from_slice(&body)?;
    assert!(val.valid);
    assert_eq!(val.reload_tier, ReloadTier::Tier1Soft);

    let (st, _, body) = send(
        &router,
        Method::POST,
        "/v1/config/diff",
        adm,
        None,
        Some("application/json"),
        candidate_json.clone(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let diff: ConfigDiffResponse = serde_json::from_slice(&body)?;
    assert_eq!(diff.diff.tier, ReloadTier::Tier1Soft);

    // 6. POST /v1/config/reload (If-Match conflict -> 409, then match -> 200)
    let (st, _, body) = send(
        &router,
        Method::POST,
        "/v1/config/reload",
        adm,
        Some("\"999\""),
        Some("application/json"),
        candidate_json.clone(),
    )
    .await?;
    assert_eq!(st, StatusCode::CONFLICT);
    let env: ErrorEnvelope = serde_json::from_slice(&body)?;
    assert_eq!(env.error.current_epoch, Some(10));

    let (st, _, body) = send(
        &router,
        Method::POST,
        "/v1/config/reload",
        adm,
        Some("\"10\""),
        Some("application/json"),
        candidate_json,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let reload: ReloadResponse = serde_json::from_slice(&body)?;
    assert_eq!(reload.epoch, 11);
    assert_eq!(snap.load().epoch, 11);
    assert!(snap.load().config.http.server_tokens);

    // 7. POST /v1/config/rollback -> restores epoch 10 IR as epoch 12
    let (st, _, body) = send(
        &router,
        Method::POST,
        "/v1/config/rollback",
        adm,
        Some("\"11\""),
        Some("application/json"),
        r#"{"target_epoch":10}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let rb: ReloadResponse = serde_json::from_slice(&body)?;
    assert_eq!(rb.epoch, 12);
    assert!(!snap.load().config.http.server_tokens);

    // 8 & 9. GET /v1/upstreams & GET /v1/upstreams/{name}
    let (st, _, body) = send(
        &router,
        Method::GET,
        "/v1/upstreams",
        adm,
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let ups: UpstreamListResponse = serde_json::from_slice(&body)?;
    assert_eq!(ups.upstreams.len(), 1);

    let (st, _, body) = send(
        &router,
        Method::GET,
        "/v1/upstreams/api_backend",
        adm,
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let up_detail: UpstreamDetail = serde_json::from_slice(&body)?;
    assert_eq!(up_detail.servers.len(), 2);

    // 10. POST /v1/upstreams/{name}/servers -> 201
    let (st, _, body) = send(
        &router,
        Method::POST,
        "/v1/upstreams/api_backend/servers",
        adm,
        Some("\"12\""),
        Some("application/json"),
        r#"{"addr":"10.0.1.99:8080","weight":5,"backup":false}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::CREATED);
    let ack: MutationAck = serde_json::from_slice(&body)?;
    assert_eq!(ack.epoch, 13);

    // 11. PATCH /v1/upstreams/{name}/servers?addr=...
    let (st, _, body) = send(
        &router,
        Method::PATCH,
        "/v1/upstreams/api_backend/servers?addr=10.0.1.99:8080",
        adm,
        Some("\"13\""),
        Some("application/json"),
        r#"{"weight":8,"state":"drain"}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let ack: MutationAck = serde_json::from_slice(&body)?;
    assert_eq!(ack.epoch, 14);

    // 12. PATCH /v1/upstreams/{name}/servers/{addr} (path alias)
    let (st, _, body) = send(
        &router,
        Method::PATCH,
        "/v1/upstreams/api_backend/servers/10.0.1.10:8080",
        adm,
        Some("\"14\""),
        Some("application/json"),
        r#"{"state":"down"}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let ack: MutationAck = serde_json::from_slice(&body)?;
    assert_eq!(ack.epoch, 15);

    let (st, _, body) = send(
        &router,
        Method::GET,
        "/v1/upstreams/api_backend",
        adm,
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let detail: UpstreamDetail = serde_json::from_slice(&body)?;
    assert!(detail.servers.iter().any(|s| s.addr == "10.0.1.99:8080"
        && s.weight == 8
        && s.state == ServerOverrideState::Drain));
    assert!(
        detail
            .servers
            .iter()
            .any(|s| s.addr == "10.0.1.10:8080" && s.state == ServerOverrideState::Down)
    );

    // 13 & 14. DELETE /v1/upstreams/{name}/servers?addr=... AND /{addr} alias
    let (st, _, body) = send(
        &router,
        Method::DELETE,
        "/v1/upstreams/api_backend/servers?addr=10.0.1.99:8080",
        adm,
        Some("\"15\""),
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let ack: MutationAck = serde_json::from_slice(&body)?;
    assert_eq!(ack.epoch, 16);

    // Add another and delete via path param alias
    let (st, _, _) = send(
        &router,
        Method::POST,
        "/v1/upstreams/api_backend/servers",
        adm,
        Some("\"16\""),
        Some("application/json"),
        r#"{"addr":"10.0.1.100:8080","weight":1}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::CREATED);
    let (st, _, _) = send(
        &router,
        Method::DELETE,
        "/v1/upstreams/api_backend/servers/10.0.1.100:8080",
        adm,
        Some("\"17\""),
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);

    // 15, 16, 17, 18, 19, 20. WAF status, bans (POST/GET/DELETE query & path), rules reload, mode, ratelimits
    let (st, _, _) = send(
        &router,
        Method::POST,
        "/v1/waf/bans",
        adm,
        Some("\"18\""),
        Some("application/json"),
        r#"{"cidr":"203.0.113.42/32","ttl_seconds":3600,"reason":"brute-force"}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _, _) = send(
        &router,
        Method::POST,
        "/v1/waf/bans",
        adm,
        Some("\"19\""),
        Some("application/json"),
        r#"{"cidr":"198.51.100.7/32","ttl_seconds":3600,"reason":"scanner"}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _, body) = send(
        &router,
        Method::GET,
        "/v1/waf/status",
        adm,
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let waf_st: WafStatusResponse = serde_json::from_slice(&body)?;
    assert_eq!(waf_st.active_bans, 2);
    assert_eq!(waf_st.default_mode, WafMode::Block);

    let (st, _, body) = send(
        &router,
        Method::GET,
        "/v1/waf/bans",
        adm,
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let bans: WafBansListResponse = serde_json::from_slice(&body)?;
    assert_eq!(bans.bans.len(), 2);

    // DELETE ?cidr=...
    let (st, _, _) = send(
        &router,
        Method::DELETE,
        "/v1/waf/bans?cidr=203.0.113.42/32",
        adm,
        Some("\"20\""),
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);

    // DELETE /{cidr} (percent-encoded slash)
    let (st, _, _) = send(
        &router,
        Method::DELETE,
        "/v1/waf/bans/198.51.100.7%2F32",
        adm,
        Some("\"21\""),
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);

    // POST /v1/waf/rules/reload
    let (st, _, _) = send(
        &router,
        Method::POST,
        "/v1/waf/rules/reload",
        adm,
        Some("\"22\""),
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);

    // PATCH /v1/waf/mode & GET /v1/waf/ratelimits
    let (st, _, _) = send(
        &router,
        Method::PATCH,
        "/v1/waf/mode",
        adm,
        Some("\"23\""),
        Some("application/json"),
        r#"{"scope":"http","mode":"detect_only"}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);

    let (st, _, body) = send(
        &router,
        Method::GET,
        "/v1/waf/ratelimits",
        adm,
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let rls: WafRateLimitsResponse = serde_json::from_slice(&body)?;
    assert_eq!(rls.limit_req_zones.len(), 1);

    // 21, 22, 23. Certs list, upload (validated X.509 PEM + redacted privkey!), ACME renew
    let (cert_pem, key_pem) = generate_self_signed_leaf_pem("api.example.com")?;
    let key_secret_snippet: String = key_pem
        .lines()
        .nth(1)
        .unwrap_or("BEGIN PRIVATE KEY")
        .to_owned();
    let upload_payload = serde_json::json!({
        "fullchain_pem": cert_pem,
        "privkey_pem": key_pem,
        "domains": ["api.example.com"],
    })
    .to_string();
    let (st, _, _) = send(
        &router,
        Method::POST,
        "/v1/certs/upload",
        adm,
        Some("\"24\""),
        Some("application/json"),
        upload_payload,
    )
    .await?;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _, body) = send(
        &router,
        Method::GET,
        "/v1/certs",
        adm,
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let certs: CertListResponse = serde_json::from_slice(&body)?;
    assert_eq!(certs.certs.len(), 1);

    let (st, _, body) = send(
        &router,
        Method::POST,
        "/v1/certs/api.example.com/renew",
        adm,
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::ACCEPTED);
    let renew: AcmeRenewResponse = serde_json::from_slice(&body)?;
    assert_eq!(renew.domain, "api.example.com");
    assert_eq!(renew.status, "queued");

    // 24. POST /v1/cache/purge
    let (st, _, body) = send(
        &router,
        Method::POST,
        "/v1/cache/purge",
        adm,
        None,
        Some("application/json"),
        r#"{"zone":"api_cache","prefix":"/v1/catalog/"}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let purge: CachePurgeResponse = serde_json::from_slice(&body)?;
    assert_eq!(purge.zone, "api_cache");

    // 25. POST /v1/routes/explain
    let (st, _, body) = send(
        &router,
        Method::POST,
        "/v1/routes/explain",
        adm,
        None,
        Some("application/json"),
        r#"{"host":"api.example.com","path":"/v1/orders","method":"GET","scheme":"https","port":443}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let explain: RouteExplainResponse = serde_json::from_slice(&body)?;
    assert_eq!(explain.matched_server, "api.example.com");
    assert_eq!(explain.server_match_tier, "exact");
    assert_eq!(explain.matched_location.as_deref(), Some("/v1/"));
    assert_eq!(explain.upstream_uri.as_deref(), Some("/internal/orders"));

    // Overlay & Audit inspection
    let (st, _, body) = send(
        &router,
        Method::GET,
        "/v1/overlay",
        adm,
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let ov: OverlayResponse = serde_json::from_slice(&body)?;
    assert_eq!(
        ov.overlay.waf_mode_overrides.get("http"),
        Some(&WafMode::DetectOnly)
    );

    let (st, _, body) = send(
        &router,
        Method::GET,
        "/v1/audit?limit=50",
        adm,
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let audit_resp: AuditListResponse = serde_json::from_slice(&body)?;
    assert!(audit_resp.verification.valid);
    assert!(audit_resp.entries.len() >= 10);

    // Verify tamper-evident JSONL file on disk (and ensure private key NEVER appeared in audit log)
    let raw_jsonl = std::fs::read_to_string(&audit_path)?;
    assert!(!raw_jsonl.contains(&key_secret_snippet));
    assert!(!raw_jsonl.contains("BEGIN PRIVATE KEY"));
    assert!(!raw_jsonl.contains("tok-admin-secret"));
    let disk_verify = AuditLog::verify_jsonl_str(&raw_jsonl)?;
    assert!(disk_verify.valid);

    // Tamper with a single word in the JSONL file and prove chain verification catches it!
    let tampered = raw_jsonl.replacen("Added IP ban", "Tampered IP ban", 1);
    let tampered_verify = AuditLog::verify_jsonl_str(&tampered)?;
    assert!(!tampered_verify.valid);
    assert!(tampered_verify.first_invalid_seq.is_some());

    // Cleanup temp files
    let _ = std::fs::remove_file(&audit_path);
    let _ = std::fs::remove_file(&overlay_path);
    Ok(())
}

fn is_sandbox_perm_err(msg: &str) -> bool {
    msg.contains("Operation not permitted") || msg.contains("Permission denied")
}

#[tokio::test]
async fn unix_domain_socket_transport_and_peer_cred() -> TestResult {
    let sock_path = unique_tmp_path("admin.sock");
    let audit_path = unique_tmp_path("uds-audit.jsonl");

    let mut admin_cfg = AdminApiConfig {
        listen: format!("unix:{}", sock_path.display()),
        mode: Some(0o660),
        audit_log: Some(audit_path.display().to_string()),
        ..AdminApiConfig::default()
    };
    admin_cfg.bearer_tokens.clear();

    let snap = RuntimeSnapshot::bootstrap(1, sample_config()).into_shared();
    let coord = Arc::new(ControlPlaneCoordinator::new(snap, admin_cfg, None));

    let payload = r#"{"cidr":"203.0.113.77/32","ttl_seconds":120,"reason":"uds-test"}"#;
    let raw_http_req = format!(
        "POST /v1/waf/bans HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        payload.len(),
        payload
    );

    let mut used_fallback = false;
    match AdminServer::new(Arc::clone(&coord))
        .spawn_unix(sock_path.clone(), 0o660)
        .await
    {
        Ok(handle) => match UnixStream::connect(&sock_path).await {
            Ok(mut stream) => {
                stream.write_all(raw_http_req.as_bytes()).await?;
                let mut response = Vec::new();
                stream.read_to_end(&mut response).await?;
                let resp_str = String::from_utf8(response)?;
                assert!(
                    resp_str.starts_with("HTTP/1.1 201 Created"),
                    "unexpected response: {resp_str}"
                );
                handle.shutdown();
            }
            Err(err) if is_sandbox_perm_err(&err.to_string()) => {
                handle.shutdown();
                used_fallback = true;
            }
            Err(err) => return Err(err.into()),
        },
        Err(err) if is_sandbox_perm_err(&err.to_string()) => {
            used_fallback = true;
        }
        Err(err) => return Err(err.into()),
    }

    if used_fallback {
        let (mut client, server_io) = tokio::io::duplex(16 * 1024);
        let srv = AdminServer::new(Arc::clone(&coord));
        let peer = nginora_admin::ConnectionPeer::Unix(nginora_admin::UnixPeerCredInfo {
            uid: 501,
            gid: 20,
            pid: Some(12345),
        });
        let server_task = tokio::spawn(async move {
            srv.serve_io(server_io, peer).await;
        });
        client.write_all(raw_http_req.as_bytes()).await?;
        let mut response = Vec::new();
        client.read_to_end(&mut response).await?;
        server_task.await?;
        let resp_str = String::from_utf8(response)?;
        assert!(
            resp_str.starts_with("HTTP/1.1 201 Created"),
            "unexpected response: {resp_str}"
        );
    }

    let (entries, verification) = coord.audit().recent(10).await;
    assert!(verification.valid);
    let last = entries.last().ok_or("expected audit entry")?;
    assert_eq!(last.actor.transport, "uds");
    assert!(last.actor.uid.is_some());
    assert!(last.actor.gid.is_some());

    let _ = std::fs::remove_file(&sock_path);
    let _ = std::fs::remove_file(&audit_path);
    Ok(())
}

#[tokio::test]
async fn tcp_mtls_and_non_loopback_plaintext_guard() -> TestResult {
    // NGN-E0140: non-loopback plaintext listener MUST be rejected
    let err = AdminBindTarget::from_config("0.0.0.0:9443", None, false);
    assert!(err.is_err());

    // Generate real X.509 CA, server cert, and viewer client cert (`OU=viewers`)
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let ca_key = PKey::from_ec_key(EcKey::generate(&group)?)?;
    let mut ca_name_b = X509NameBuilder::new()?;
    ca_name_b.append_entry_by_nid(Nid::COMMONNAME, "Nginora Admin Test CA")?;
    let ca_name = ca_name_b.build();
    let mut ca_b = X509::builder()?;
    ca_b.set_version(2)?;
    let ca_serial = BigNum::from_u32(100)?.to_asn1_integer()?;
    let not_before = Asn1Time::days_from_now(0)?;
    let not_after = Asn1Time::days_from_now(30)?;
    ca_b.set_serial_number(&ca_serial)?;
    ca_b.set_subject_name(&ca_name)?;
    ca_b.set_issuer_name(&ca_name)?;
    ca_b.set_pubkey(&ca_key)?;
    ca_b.set_not_before(&not_before)?;
    ca_b.set_not_after(&not_after)?;
    ca_b.append_extension(BasicConstraints::new().critical().ca().build()?)?;
    ca_b.sign(&ca_key, MessageDigest::sha256())?;
    let ca_cert = ca_b.build();

    let srv_key = PKey::from_ec_key(EcKey::generate(&group)?)?;
    let mut srv_name_b = X509NameBuilder::new()?;
    srv_name_b.append_entry_by_nid(Nid::COMMONNAME, "localhost")?;
    let srv_name = srv_name_b.build();
    let mut srv_b = X509::builder()?;
    srv_b.set_version(2)?;
    let srv_serial = BigNum::from_u32(101)?.to_asn1_integer()?;
    srv_b.set_serial_number(&srv_serial)?;
    srv_b.set_subject_name(&srv_name)?;
    srv_b.set_issuer_name(&ca_name)?;
    srv_b.set_pubkey(&srv_key)?;
    srv_b.set_not_before(&not_before)?;
    srv_b.set_not_after(&not_after)?;
    let san = {
        let ctx = srv_b.x509v3_context(Some(&ca_cert), None);
        SubjectAlternativeName::new()
            .dns("localhost")
            .ip("127.0.0.1")
            .build(&ctx)?
    };
    srv_b.append_extension(san)?;
    srv_b.sign(&ca_key, MessageDigest::sha256())?;
    let srv_cert = srv_b.build();

    let cli_key = PKey::from_ec_key(EcKey::generate(&group)?)?;
    let mut cli_name_b = X509NameBuilder::new()?;
    cli_name_b.append_entry_by_nid(Nid::COMMONNAME, "dashboard")?;
    cli_name_b.append_entry_by_nid(Nid::ORGANIZATIONALUNITNAME, "viewers")?;
    let cli_name = cli_name_b.build();
    let mut cli_b = X509::builder()?;
    cli_b.set_version(2)?;
    let cli_serial = BigNum::from_u32(102)?.to_asn1_integer()?;
    cli_b.set_serial_number(&cli_serial)?;
    cli_b.set_subject_name(&cli_name)?;
    cli_b.set_issuer_name(&ca_name)?;
    cli_b.set_pubkey(&cli_key)?;
    cli_b.set_not_before(&not_before)?;
    cli_b.set_not_after(&not_after)?;
    cli_b.sign(&ca_key, MessageDigest::sha256())?;
    let cli_cert = cli_b.build();

    let ca_path = unique_tmp_path("mtls-ca.pem");
    let srv_cert_path = unique_tmp_path("mtls-srv-cert.pem");
    let srv_key_path = unique_tmp_path("mtls-srv-key.pem");
    std::fs::write(&ca_path, ca_cert.to_pem()?)?;
    std::fs::write(&srv_cert_path, srv_cert.to_pem()?)?;
    std::fs::write(&srv_key_path, srv_key.private_key_to_pem_pkcs8()?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&srv_key_path, std::fs::Permissions::from_mode(0o600))?;
    }

    let admin_cfg = AdminApiConfig {
        ssl: true,
        ssl_certificate: Some(srv_cert_path.display().to_string()),
        ssl_certificate_key: Some(SecretString::new(srv_key_path.display().to_string())),
        ssl_client_certificate: Some(ca_path.display().to_string()),
        ssl_verify_client: true,
        ..AdminApiConfig::default()
    };
    let auth = AuthConfig {
        tokens: vec![BearerTokenSpec::new(
            SecretString::new("backup-token"),
            Role::Admin,
            "backup",
        )],
        uds_default_role: Role::Admin,
        uds_uid_roles: Vec::new(),
        allow_unauthenticated_loopback: false,
        require_mtls: true,
        mtls_default_role: Role::Viewer,
        mtls_subject_roles: Vec::new(),
    };

    let snap = RuntimeSnapshot::bootstrap(1, sample_config()).into_shared();
    let coord =
        Arc::new(ControlPlaneCoordinator::new(snap, admin_cfg.clone(), None).with_auth(auth));

    let mut conn_b = SslConnector::builder(SslMethod::tls_client())?;
    conn_b.cert_store_mut().add_cert(ca_cert.clone())?;
    conn_b.set_verify(SslVerifyMode::PEER);
    conn_b.set_certificate(&cli_cert)?;
    conn_b.set_private_key(&cli_key)?;
    let connector = conn_b.build();

    let bind_addr: std::net::SocketAddr = "127.0.0.1:0".parse()?;
    let mut used_fallback = false;
    match AdminServer::new(Arc::clone(&coord))
        .spawn_tcp(bind_addr, true)
        .await
    {
        Ok(handle) => {
            let bound = handle.tcp_addr().ok_or("expected bound TCP address")?;
            match TcpStream::connect(bound).await {
                Ok(tcp_stream) => {
                    let ssl = connector.configure()?.into_ssl("localhost")?;
                    let mut tls_stream = SslStream::new(ssl, tcp_stream)?;
                    Pin::new(&mut tls_stream).connect().await?;
                    tls_stream
                        .write_all(
                            b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                        )
                        .await?;
                    let mut resp = Vec::new();
                    tls_stream.read_to_end(&mut resp).await?;
                    assert!(String::from_utf8(resp)?.starts_with("HTTP/1.1 200 OK"));

                    let tcp_stream2 = TcpStream::connect(bound).await?;
                    let ssl2 = connector.configure()?.into_ssl("localhost")?;
                    let mut tls_stream2 = SslStream::new(ssl2, tcp_stream2)?;
                    Pin::new(&mut tls_stream2).connect().await?;
                    tls_stream2
                        .write_all(b"POST /v1/config/reload HTTP/1.1\r\nHost: localhost\r\nX-Nginora-Admin: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await?;
                    let mut resp2 = Vec::new();
                    tls_stream2.read_to_end(&mut resp2).await?;
                    assert!(String::from_utf8(resp2)?.starts_with("HTTP/1.1 403 Forbidden"));

                    handle.shutdown();
                }
                Err(err) if is_sandbox_perm_err(&err.to_string()) => {
                    handle.shutdown();
                    used_fallback = true;
                }
                Err(err) => return Err(err.into()),
            }
        }
        Err(err) if is_sandbox_perm_err(&err.to_string()) => {
            used_fallback = true;
        }
        Err(err) => return Err(err.into()),
    }

    if used_fallback {
        let acceptor = Arc::new(nginora_admin::build_admin_ssl_acceptor(&admin_cfg)?);
        {
            let (client_io, server_io) = tokio::io::duplex(16 * 1024);
            let srv = AdminServer::new(Arc::clone(&coord));
            let acc = Arc::clone(&acceptor);
            let task = tokio::spawn(async move {
                srv.serve_tls_io(server_io, "127.0.0.1:55555".to_owned(), &acc)
                    .await;
            });
            let ssl: Ssl = connector.configure()?.into_ssl("localhost")?;
            let mut tls_client = SslStream::new(ssl, client_io)?;
            Pin::new(&mut tls_client).connect().await?;
            tls_client
                .write_all(
                    b"GET /api/v1/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                )
                .await?;
            let mut resp = Vec::new();
            tls_client.read_to_end(&mut resp).await?;
            task.await?;
            assert!(String::from_utf8(resp)?.starts_with("HTTP/1.1 200 OK"));
        }
        {
            let (client_io, server_io) = tokio::io::duplex(16 * 1024);
            let srv = AdminServer::new(Arc::clone(&coord));
            let acc = Arc::clone(&acceptor);
            let task = tokio::spawn(async move {
                srv.serve_tls_io(server_io, "127.0.0.1:55556".to_owned(), &acc)
                    .await;
            });
            let ssl: Ssl = connector.configure()?.into_ssl("localhost")?;
            let mut tls_client = SslStream::new(ssl, client_io)?;
            Pin::new(&mut tls_client).connect().await?;
            tls_client
                .write_all(b"POST /v1/config/reload HTTP/1.1\r\nHost: localhost\r\nX-Nginora-Admin: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await?;
            let mut resp = Vec::new();
            tls_client.read_to_end(&mut resp).await?;
            task.await?;
            assert!(String::from_utf8(resp)?.starts_with("HTTP/1.1 403 Forbidden"));
        }
    }

    // Keep unused import check satisfied when only real mTLS path runs
    let _ = ClientCertIdentity::from_verified_subject(
        "CN=dashboard,OU=viewers".to_owned(),
        Some("viewers"),
        Role::Viewer,
    );

    let _ = std::fs::remove_file(&ca_path);
    let _ = std::fs::remove_file(&srv_cert_path);
    let _ = std::fs::remove_file(&srv_key_path);

    Ok(())
}

#[tokio::test]
async fn tier2_listener_change_rejected_on_soft_reload() -> TestResult {
    let snap = RuntimeSnapshot::bootstrap(5, sample_config()).into_shared();
    let coord = Arc::new(ControlPlaneCoordinator::new(
        Arc::clone(&snap),
        sample_admin_config(None, None),
        None,
    ));
    let router = AdminServer::new(coord).router();

    let mut tier2_cfg = sample_config();
    if let Some(first_srv) = tier2_cfg.http.servers.first_mut() {
        first_srv.listens.push(ListenConfig {
            addr: "0.0.0.0:8443".to_owned(),
            ssl: true,
            ..ListenConfig::default()
        });
    }
    let body_json = serde_json::to_string(&tier2_cfg)?;

    // Validate reports tier2_upgrade
    let (st, _, body) = send(
        &router,
        Method::POST,
        "/v1/config/validate",
        Some("tok-admin-secret"),
        None,
        Some("application/json"),
        body_json.clone(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let val: ValidationResponse = serde_json::from_slice(&body)?;
    assert_eq!(val.reload_tier, ReloadTier::Tier2Upgrade);

    // Reload aborts cleanly with 422 NGN-E0401 leaving epoch 5 intact
    let (st, _, body) = send(
        &router,
        Method::POST,
        "/v1/config/reload",
        Some("tok-admin-secret"),
        Some("\"5\""),
        Some("application/json"),
        body_json,
    )
    .await?;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    let env: ErrorEnvelope = serde_json::from_slice(&body)?;
    assert_eq!(env.error.code, "NGN-E0401");
    assert_eq!(snap.load().epoch, 5);

    // Ensure unused BTreeMap import check not needed; verify upstreams map untouched
    let _: &BTreeMap<_, _> = &snap.load().config.http.upstreams;
    Ok(())
}

#[tokio::test]
async fn unix_socket_handoff_preserves_replacement_inode_on_old_shutdown() -> TestResult {
    let dir = std::env::temp_dir().join(format!(
        "nginora-admin-uds-handoff-{}",
        TMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o750))?;
    }
    let sock_path = dir.join("admin.sock");

    let snap = RuntimeSnapshot::bootstrap(1, sample_config()).into_shared();
    let admin_cfg = sample_admin_config(Some(sock_path.clone()), None);
    let coord1 = Arc::new(ControlPlaneCoordinator::new(
        Arc::clone(&snap),
        admin_cfg.clone(),
        None,
    ));
    let coord2 = Arc::new(ControlPlaneCoordinator::new(snap, admin_cfg, None));

    let handle1 = match AdminServer::new(coord1)
        .spawn_unix(sock_path.clone(), 0o660)
        .await
    {
        Ok(h) => h,
        Err(err) if is_sandbox_perm_err(&err.to_string()) => {
            let _ = std::fs::remove_dir_all(&dir);
            return Ok(());
        }
        Err(err) => return Err(err.into()),
    };

    // Simulate Tier-2 `-u` replacement rebinding the same Unix socket path before predecessor drains.
    let handle2 = match AdminServer::new(coord2)
        .spawn_unix(sock_path.clone(), 0o660)
        .await
    {
        Ok(h) => h,
        Err(err) if is_sandbox_perm_err(&err.to_string()) => {
            handle1.shutdown();
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            let _ = std::fs::remove_dir_all(&dir);
            return Ok(());
        }
        Err(err) => return Err(err.into()),
    };

    // Shutting down the old server MUST NOT unlink the new server's live socket inode.
    handle1.shutdown();
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;

    assert!(
        std::fs::symlink_metadata(&sock_path).is_ok(),
        "old server shutdown unlinked replacement server's live UDS socket"
    );

    match UnixStream::connect(&sock_path).await {
        Ok(mut stream) => {
            stream
                .write_all(
                    b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                )
                .await?;
            let mut resp = Vec::new();
            stream.read_to_end(&mut resp).await?;
            assert!(
                String::from_utf8(resp)?.starts_with("HTTP/1.1 200 OK"),
                "expected replacement UDS server to remain reachable after old shutdown"
            );
        }
        Err(err) if is_sandbox_perm_err(&err.to_string()) => {
            handle2.shutdown();
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            let _ = std::fs::remove_dir_all(&dir);
            return Ok(());
        }
        Err(err) => return Err(err.into()),
    }

    handle2.shutdown();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

struct MockStatsRuntimeHooks;

impl RuntimeHooks for MockStatsRuntimeHooks {
    fn active_connections(&self) -> u64 {
        17
    }

    fn tls_backend(&self) -> &'static str {
        "openssl"
    }

    fn waf_counters(&self) -> (u64, u64) {
        (12, 4)
    }

    fn upstream_peer_runtime(&self, _upstream: &str, addr: &str) -> PeerRuntimeInfo {
        if addr == "10.0.1.10:8080" {
            PeerRuntimeInfo {
                health: "healthy".to_owned(),
                active_connections: 6,
                last_check_latency_ms: Some(3.25),
                last_error: None,
            }
        } else {
            PeerRuntimeInfo {
                health: "unhealthy".to_owned(),
                active_connections: 0,
                last_check_latency_ms: Some(150.0),
                last_error: Some("connection refused".to_owned()),
            }
        }
    }

    fn list_certs(&self) -> Vec<CertSummary> {
        let future_ts = time::OffsetDateTime::now_utc() + time::Duration::days(10);
        let not_after = future_ts
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_else(|_| "2099-01-01T00:00:00Z".to_owned());
        vec![CertSummary {
            domains: vec!["api.example.com".to_owned()],
            issuer: "Let's Encrypt R10".to_owned(),
            not_after,
            source: "acme".to_owned(),
            days_remaining: 10,
        }]
    }

    fn upload_cert(&self, _req: &CertUploadRequest) -> Result<CertSummary, AdminError> {
        Err(AdminError::bad_request("unused in mock"))
    }

    fn trigger_acme_renew(
        &self,
        _snapshot: &RuntimeSnapshot,
        domain: &str,
    ) -> Result<AcmeRenewResponse, AdminError> {
        Ok(AcmeRenewResponse {
            domain: domain.to_owned(),
            status: "queued".to_owned(),
        })
    }

    fn purge_cache(
        &self,
        _snapshot: &RuntimeSnapshot,
        _req: &CachePurgeRequest,
    ) -> Result<u64, AdminError> {
        Ok(0)
    }

    fn stats_sample(&self, _snapshot: &RuntimeSnapshot) -> RuntimeStatsSample {
        RuntimeStatsSample {
            active_connections: 17,
            accepted_connections: 420,
            total_requests: 1000,
            rps: Some(42.5),
            status_2xx: 950,
            status_3xx: 20,
            status_4xx: 25,
            status_5xx: 5,
            status_other: 0,
            waf_blocked_total: Some(12),
            waf_challenged_total: Some(4),
            waf_rate_limited_total: Some(9),
            cache_zones: vec![CacheZoneStats {
                name: "api_cache".to_owned(),
                memory_bytes: 64 * 1024 * 1024,
                max_disk_bytes: Some(512 * 1024 * 1024),
                hits: 800,
                misses: 150,
                bypasses: 50,
                total_requests: 1000,
                hit_rate: 0.8,
            }],
        }
    }
}

#[tokio::test]
async fn stats_endpoint_aggregates_telemetry_and_enforces_auth() -> TestResult {
    let snap = RuntimeSnapshot::bootstrap(7, sample_config()).into_shared();
    let coord = Arc::new(ControlPlaneCoordinator::with_hooks(
        snap,
        sample_admin_config(None, None),
        None,
        Arc::new(MockStatsRuntimeHooks),
    ));
    let router = AdminServer::new(coord).router();

    // Unauthenticated request -> 401
    let (st, _, _) = send(
        &router,
        Method::GET,
        "/v1/stats",
        None,
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Operator adds a ban so active_bans reflects it
    let (st, _, _) = send(
        &router,
        Method::POST,
        "/v1/waf/bans",
        Some("tok-operator-secret"),
        None,
        Some("application/json"),
        r#"{"cidr":"203.0.113.88/32","ttl_seconds":120}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::CREATED);

    // Viewer can read /v1/stats -> 200
    let (st, _, body) = send(
        &router,
        Method::GET,
        "/v1/stats",
        Some("tok-viewer-secret"),
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);

    let stats: StatsResponse = serde_json::from_slice(&body)?;
    assert_eq!(stats.epoch, 8);
    assert_eq!(stats.connections.active, 17);
    assert_eq!(stats.connections.accepted, 420);
    assert_eq!(stats.requests.total, 1000);
    assert!((stats.requests.rps - 42.5).abs() < f64::EPSILON);
    assert_eq!(stats.requests.status_buckets.status_2xx, 950);
    assert_eq!(stats.requests.status_buckets.status_3xx, 20);
    assert_eq!(stats.requests.status_buckets.status_4xx, 25);
    assert_eq!(stats.requests.status_buckets.status_5xx, 5);
    assert_eq!(stats.waf.active_bans, 1);
    assert_eq!(stats.waf.blocked_total, 12);
    assert_eq!(stats.waf.challenged_total, 4);
    assert_eq!(stats.waf.rate_limited_total, 9);
    assert_eq!(stats.waf.rate_limit_zones.len(), 1);
    assert_eq!(stats.cache_zones.len(), 1);
    let zone = stats.cache_zones.first().ok_or("expected cache zone")?;
    assert_eq!(zone.name, "api_cache");
    assert!((zone.hit_rate - 0.8).abs() < f64::EPSILON);
    assert_eq!(stats.certs.len(), 1);
    let cert = stats.certs.first().ok_or("expected cert expiry entry")?;
    assert!(!cert.expired);
    assert!(cert.seconds_remaining > 8 * 86_400);
    assert_eq!(stats.upstreams.len(), 1);

    // Standalone DefaultRuntimeHooks also returns valid defaults with configured zones
    let standalone_snap = RuntimeSnapshot::bootstrap(1, sample_config()).into_shared();
    let standalone_coord = Arc::new(ControlPlaneCoordinator::new(
        standalone_snap,
        sample_admin_config(None, None),
        None,
    ));
    let standalone_router = AdminServer::new(standalone_coord).router();
    let (st, _, body) = send(
        &standalone_router,
        Method::GET,
        "/v1/stats",
        Some("tok-viewer-secret"),
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let standalone_stats: StatsResponse = serde_json::from_slice(&body)?;
    assert_eq!(standalone_stats.epoch, 1);
    assert_eq!(standalone_stats.cache_zones.len(), 1);
    assert_eq!(standalone_stats.upstreams.len(), 1);
    Ok(())
}

#[tokio::test]
async fn embedded_dashboard_served_self_contained_with_csp_and_same_origin_auth() -> TestResult {
    let mut cfg = sample_admin_config(None, None);
    cfg.listen = "127.0.0.1:9443".to_owned();
    let snap = RuntimeSnapshot::bootstrap(1, sample_config()).into_shared();
    let coord = Arc::new(ControlPlaneCoordinator::new(snap, cfg, None));
    let router = AdminServer::new(coord).router();

    // 1. GET /dashboard and GET /dashboard/ serve self-contained React SSR HTML with strict CSP & zero external CDNs
    for dash_uri in ["/dashboard", "/dashboard/"] {
        let html_req = Request::builder()
            .method(Method::GET)
            .uri(dash_uri)
            .header(HOST, "127.0.0.1:9443")
            .body(Body::empty())?;
        let html_resp = router.clone().oneshot(html_req).await?;
        assert_eq!(html_resp.status(), StatusCode::OK);
        assert_eq!(
            html_resp
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("text/html; charset=utf-8")
        );
        assert_eq!(
            html_resp
                .headers()
                .get(CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        assert_eq!(
            html_resp
                .headers()
                .get(X_CONTENT_TYPE_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(
            html_resp
                .headers()
                .get(X_FRAME_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("DENY")
        );
        assert_eq!(
            html_resp
                .headers()
                .get(REFERRER_POLICY)
                .and_then(|v| v.to_str().ok()),
            Some("no-referrer")
        );
        let csp = html_resp
            .headers()
            .get(CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok())
            .ok_or("missing CSP header on /dashboard")?;
        assert!(csp.contains("default-src 'none'"));
        assert!(csp.contains("script-src 'self'"));

        let html_body =
            String::from_utf8(to_bytes(html_resp.into_body(), usize::MAX).await?.to_vec())?;
        assert!(html_body.contains(r#"<div id="root"><div"#));
        assert!(html_body.contains(r#"<script src="/dashboard/app.js" defer></script>"#));
        assert!(html_body.contains("auth-modal"));
        assert!(html_body.contains("upstreams-container"));
        assert!(html_body.contains("bans-tbody"));
        assert!(html_body.contains("purge-form"));
        assert!(html_body.contains("certs-tbody"));
    }
    assert!(!DASHBOARD_HTML.contains("http://"));
    assert!(!DASHBOARD_HTML.contains("https://"));
    assert!(
        !DASHBOARD_APP_JS
            .replace("http://www.w3.org/2000/svg", "")
            .contains("http://")
    );
    assert!(!DASHBOARD_APP_JS.contains("https://"));

    // 2. GET /dashboard/app.js serves React IIFE bundle with full security headers
    let js_req = Request::builder()
        .method(Method::GET)
        .uri("/dashboard/app.js")
        .header(HOST, "127.0.0.1:9443")
        .body(Body::empty())?;
    let js_resp = router.clone().oneshot(js_req).await?;
    assert_eq!(js_resp.status(), StatusCode::OK);
    assert_eq!(
        js_resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/javascript; charset=utf-8")
    );
    assert_eq!(
        js_resp
            .headers()
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        js_resp
            .headers()
            .get(X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        js_resp
            .headers()
            .get(X_FRAME_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert_eq!(
        js_resp
            .headers()
            .get(REFERRER_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some("no-referrer")
    );
    let js_csp = js_resp
        .headers()
        .get(CONTENT_SECURITY_POLICY)
        .and_then(|v| v.to_str().ok())
        .ok_or("missing CSP header on /dashboard/app.js")?;
    assert!(js_csp.contains("default-src 'none'"));
    assert!(js_csp.contains("script-src 'self'"));
    let js_body = String::from_utf8(to_bytes(js_resp.into_body(), usize::MAX).await?.to_vec())?;
    assert!(js_body.contains("/v1/stats"));
    assert!(js_body.contains("/v1/waf/bans"));
    assert!(js_body.contains("/v1/cache/purge"));
    assert!(!js_body.contains("sessionStorage"));
    assert!(!js_body.contains("localStorage"));
    assert!(js_body.contains("IDLE_TOKEN_TTL_MS"));

    // 2b. Top-level cross-site GET /dashboard navigation succeeds, while iframe/script/API cross-site -> 403
    let top_level_nav = Request::builder()
        .method(Method::GET)
        .uri("/dashboard")
        .header(HOST, "127.0.0.1:9443")
        .header("Sec-Fetch-Site", "cross-site")
        .header("Sec-Fetch-Mode", "navigate")
        .header("Sec-Fetch-Dest", "document")
        .body(Body::empty())?;
    assert_eq!(
        router.clone().oneshot(top_level_nav).await?.status(),
        StatusCode::OK
    );

    let iframe_nav = Request::builder()
        .method(Method::GET)
        .uri("/dashboard")
        .header(HOST, "127.0.0.1:9443")
        .header("Sec-Fetch-Site", "cross-site")
        .header("Sec-Fetch-Mode", "navigate")
        .header("Sec-Fetch-Dest", "iframe")
        .body(Body::empty())?;
    assert_eq!(
        router.clone().oneshot(iframe_nav).await?.status(),
        StatusCode::FORBIDDEN
    );

    let cross_site_js = Request::builder()
        .method(Method::GET)
        .uri("/dashboard/app.js")
        .header(HOST, "127.0.0.1:9443")
        .header("Sec-Fetch-Site", "cross-site")
        .header("Sec-Fetch-Mode", "no-cors")
        .header("Sec-Fetch-Dest", "script")
        .body(Body::empty())?;
    assert_eq!(
        router.clone().oneshot(cross_site_js).await?.status(),
        StatusCode::FORBIDDEN
    );

    let cross_site_api = Request::builder()
        .method(Method::GET)
        .uri("/v1/stats")
        .header(HOST, "127.0.0.1:9443")
        .header("Sec-Fetch-Site", "cross-site")
        .header("Sec-Fetch-Mode", "navigate")
        .header("Sec-Fetch-Dest", "document")
        .body(Body::empty())?;
    assert_eq!(
        router.clone().oneshot(cross_site_api).await?.status(),
        StatusCode::FORBIDDEN
    );

    // 2c. Unmatched subpaths return 404 without incrementing AuthFailureLimiter,
    //     while 8 unauthenticated /v1/stats calls over TCP trip 429 Too Many Requests + Retry-After
    for i in 0..6u16 {
        for subpath in ["/favicon.ico", "/dashboard/nonexistent"] {
            let req = Request::builder()
                .method(Method::GET)
                .uri(subpath)
                .header(HOST, "127.0.0.1:9443")
                .extension(ConnectionPeer::Tcp {
                    remote_addr: format!("127.0.0.1:{}", 41_000 + i),
                    mtls_client: None,
                })
                .body(Body::empty())?;
            let resp = router.clone().oneshot(req).await?;
            assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        }
    }
    let post_404_stats = Request::builder()
        .method(Method::GET)
        .uri("/v1/stats")
        .header(HOST, "127.0.0.1:9443")
        .header(AUTHORIZATION, "Bearer tok-viewer-secret")
        .extension(ConnectionPeer::Tcp {
            remote_addr: "127.0.0.1:41999".to_owned(),
            mtls_client: None,
        })
        .body(Body::empty())?;
    assert_eq!(
        router.clone().oneshot(post_404_stats).await?.status(),
        StatusCode::OK
    );

    for i in 0..nginora_admin::DEFAULT_AUTH_MAX_FAILURES {
        let req = Request::builder()
            .method(Method::GET)
            .uri("/v1/stats")
            .header(HOST, "127.0.0.1:9443")
            .extension(ConnectionPeer::Tcp {
                remote_addr: format!("127.0.0.1:{}", 42_000 + i),
                mtls_client: None,
            })
            .body(Body::empty())?;
        assert_eq!(
            router.clone().oneshot(req).await?.status(),
            StatusCode::UNAUTHORIZED
        );
    }
    let locked_stats = Request::builder()
        .method(Method::GET)
        .uri("/v1/stats")
        .header(HOST, "127.0.0.1:9443")
        .header(AUTHORIZATION, "Bearer tok-viewer-secret")
        .extension(ConnectionPeer::Tcp {
            remote_addr: "127.0.0.1:42999".to_owned(),
            mtls_client: None,
        })
        .body(Body::empty())?;
    let locked_resp = router.clone().oneshot(locked_stats).await?;
    assert_eq!(locked_resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(locked_resp.headers().contains_key(RETRY_AFTER));

    // 3. Dashboard API calls enforce Bearer auth (`401` without token, `200` with token)
    let unauth_stats = Request::builder()
        .method(Method::GET)
        .uri("/v1/stats")
        .header(HOST, "127.0.0.1:9443")
        .body(Body::empty())?;
    assert_eq!(
        router.clone().oneshot(unauth_stats).await?.status(),
        StatusCode::UNAUTHORIZED
    );

    // 4. Same-origin browser POST from /dashboard succeeds, while cross-origin Origin -> 403
    let same_origin_ban = Request::builder()
        .method(Method::POST)
        .uri("/v1/waf/bans")
        .header(HOST, "127.0.0.1:9443")
        .header(ORIGIN, "http://127.0.0.1:9443")
        .header("Sec-Fetch-Site", "same-origin")
        .header("X-Nginora-Admin", "1")
        .header(AUTHORIZATION, "Bearer tok-operator-secret")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"cidr":"203.0.113.55/32","ttl_seconds":60}"#))?;
    assert_eq!(
        router.clone().oneshot(same_origin_ban).await?.status(),
        StatusCode::CREATED
    );

    let cross_origin_ban = Request::builder()
        .method(Method::POST)
        .uri("/v1/waf/bans")
        .header(HOST, "127.0.0.1:9443")
        .header(ORIGIN, "https://evil.example")
        .header(AUTHORIZATION, "Bearer tok-operator-secret")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"cidr":"203.0.113.56/32","ttl_seconds":60}"#))?;
    assert_eq!(
        router.oneshot(cross_origin_ban).await?.status(),
        StatusCode::FORBIDDEN
    );

    Ok(())
}

#[tokio::test]
async fn cluster_sync_rejects_replay_bad_hmac_and_missing_headers() -> TestResult {
    let secret = SecretString::new("cluster-hmac-test-secret-01");
    let mut cfg = sample_config();
    cfg.cluster = Some(ClusterConfig {
        nodes: vec!["http://127.0.0.1:9444".to_owned()],
        secret: Some(secret.clone()),
        sync_interval: DurationSpec::from_secs(5),
    });

    let snap = RuntimeSnapshot::bootstrap(1, cfg).into_shared();
    let coord = Arc::new(ControlPlaneCoordinator::new(
        snap,
        sample_admin_config(None, None),
        None,
    ));
    let router = AdminServer::new(Arc::clone(&coord)).router();

    let payload = coord.build_cluster_sync_payload("peer-a").await;
    let body_bytes = serde_json::to_vec(&payload)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();

    // 1. Missing cluster auth headers -> 401
    let missing_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/cluster/sync")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(body_bytes.clone()))?;
    assert_eq!(
        router.clone().oneshot(missing_req).await?.status(),
        StatusCode::UNAUTHORIZED
    );

    // 2. Bad HMAC signature -> 401
    let bad_sig_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/cluster/sync")
        .header(CONTENT_TYPE, "application/json")
        .header(CLUSTER_TIMESTAMP_HEADER, now.to_string())
        .header(CLUSTER_SIGNATURE_HEADER, "0".repeat(64))
        .body(Body::from(body_bytes.clone()))?;
    assert_eq!(
        router.clone().oneshot(bad_sig_req).await?.status(),
        StatusCode::UNAUTHORIZED
    );

    // 3. Expired timestamp outside bounded replay window (now - 300) -> 401
    let stale_ts = now.saturating_sub(300);
    let stale_sig =
        compute_cluster_signature(&secret, stale_ts, "POST", "/v1/cluster/sync", &body_bytes);
    let stale_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/cluster/sync")
        .header(CONTENT_TYPE, "application/json")
        .header(CLUSTER_TIMESTAMP_HEADER, stale_ts.to_string())
        .header(CLUSTER_SIGNATURE_HEADER, stale_sig)
        .body(Body::from(body_bytes.clone()))?;
    assert_eq!(
        router.clone().oneshot(stale_req).await?.status(),
        StatusCode::UNAUTHORIZED
    );

    // 4. Future timestamp outside replay window (now + 300) -> 401
    let future_ts = now.saturating_add(300);
    let future_sig =
        compute_cluster_signature(&secret, future_ts, "POST", "/v1/cluster/sync", &body_bytes);
    let future_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/cluster/sync")
        .header(CONTENT_TYPE, "application/json")
        .header(CLUSTER_TIMESTAMP_HEADER, future_ts.to_string())
        .header(CLUSTER_SIGNATURE_HEADER, future_sig)
        .body(Body::from(body_bytes.clone()))?;
    assert_eq!(
        router.clone().oneshot(future_req).await?.status(),
        StatusCode::UNAUTHORIZED
    );

    // 5. Tampered body with valid signature for original body -> 401
    let valid_sig =
        compute_cluster_signature(&secret, now, "POST", "/v1/cluster/sync", &body_bytes);
    let mut tampered_payload = payload;
    tampered_payload.node_id = "tampered-node".to_owned();
    let tampered_bytes = serde_json::to_vec(&tampered_payload)?;
    let tampered_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/cluster/sync")
        .header(CONTENT_TYPE, "application/json")
        .header(CLUSTER_TIMESTAMP_HEADER, now.to_string())
        .header(CLUSTER_SIGNATURE_HEADER, valid_sig.clone())
        .body(Body::from(tampered_bytes))?;
    assert_eq!(
        router.clone().oneshot(tampered_req).await?.status(),
        StatusCode::UNAUTHORIZED
    );

    // 6. Valid timestamp + HMAC signature -> 200 OK
    let valid_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/cluster/sync")
        .header(CONTENT_TYPE, "application/json")
        .header(CLUSTER_TIMESTAMP_HEADER, now.to_string())
        .header(CLUSTER_SIGNATURE_HEADER, valid_sig)
        .body(Body::from(body_bytes))?;
    let ok_resp = router.clone().oneshot(valid_req).await?;
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let sync_ack: ClusterSyncResponse =
        serde_json::from_slice(&to_bytes(ok_resp.into_body(), usize::MAX).await?)?;
    assert!(sync_ack.accepted);

    // 7. GET /v1/cluster/state rejects bad HMAC and accepts valid HMAC
    let bad_state_req = Request::builder()
        .method(Method::GET)
        .uri("/v1/cluster/state")
        .header(CLUSTER_TIMESTAMP_HEADER, now.to_string())
        .header(CLUSTER_SIGNATURE_HEADER, "f".repeat(64))
        .body(Body::empty())?;
    assert_eq!(
        router.clone().oneshot(bad_state_req).await?.status(),
        StatusCode::UNAUTHORIZED
    );

    let state_sig = compute_cluster_signature(&secret, now, "GET", "/v1/cluster/state", b"");
    let ok_state_req = Request::builder()
        .method(Method::GET)
        .uri("/v1/cluster/state")
        .header(CLUSTER_TIMESTAMP_HEADER, now.to_string())
        .header(CLUSTER_SIGNATURE_HEADER, state_sig)
        .body(Body::empty())?;
    let state_resp = router.oneshot(ok_state_req).await?;
    assert_eq!(state_resp.status(), StatusCode::OK);

    Ok(())
}

#[tokio::test]
async fn rejected_over_capacity_cluster_sync_does_not_advance_revision_or_tombstones() -> TestResult
{
    let snap = RuntimeSnapshot::bootstrap(1, sample_config()).into_shared();
    let coord = ControlPlaneCoordinator::new(snap, sample_admin_config(None, None), None);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let mut overlay = nginora_config::RuntimeOverlay::default();
    for idx in 0..=nginora_config::MAX_OVERLAY_IP_BANS {
        let cidr = format!(
            "10.{}.{}.{}",
            (idx >> 16) & 255,
            (idx >> 8) & 255,
            idx & 255
        );
        let net = format!("{cidr}/32").parse::<ipnet::IpNet>()?;
        overlay.ip_bans.insert(
            net.to_string(),
            nginora_config::IpBanEntry {
                cidr: net,
                expires_at_unix: None,
                reason: String::new(),
                created_by: String::new(),
            },
        );
    }
    let payload = ClusterSyncRequest {
        node_id: "peer-over-cap".to_owned(),
        sent_at_unix: now,
        snapshot_epoch: 2,
        overlay_revision: 7,
        overlay,
        ban_created_at: BTreeMap::new(),
        revoked_bans: BTreeMap::from([("192.0.2.1/32".to_owned(), now)]),
        acme_http01_tokens: Vec::new(),
        revoked_acme_tokens: BTreeMap::from([("tok_cluster_rejected".to_owned(), now)]),
    };
    assert!(coord.apply_cluster_sync(payload).await.is_err());
    let state = coord.build_cluster_sync_payload("receiver").await;
    assert_eq!(state.overlay_revision, 0);
    assert!(state.revoked_bans.is_empty());
    assert!(state.revoked_acme_tokens.is_empty());

    let retry = ClusterSyncRequest {
        node_id: "peer-over-cap".to_owned(),
        sent_at_unix: now,
        snapshot_epoch: 2,
        overlay_revision: 7,
        overlay: nginora_config::RuntimeOverlay::default(),
        ban_created_at: BTreeMap::new(),
        revoked_bans: BTreeMap::new(),
        acme_http01_tokens: Vec::new(),
        revoked_acme_tokens: BTreeMap::new(),
    };
    let accepted = coord.apply_cluster_sync(retry).await?;
    assert!(accepted.accepted);
    assert_eq!(accepted.overlay_revision, 7);
    Ok(())
}

#[tokio::test]
async fn over_capacity_cluster_tombstones_are_rejected_transactionally() -> TestResult {
    let snap = RuntimeSnapshot::bootstrap(1, sample_config()).into_shared();
    let coord = ControlPlaneCoordinator::new(snap, sample_admin_config(None, None), None);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let revoked_bans = (0..8_193)
        .map(|idx| (format!("tombstone-{idx}"), now))
        .collect::<BTreeMap<_, _>>();
    let payload = ClusterSyncRequest {
        node_id: "peer-tombstone-flood".to_owned(),
        sent_at_unix: now,
        snapshot_epoch: 2,
        overlay_revision: 9,
        overlay: nginora_config::RuntimeOverlay::default(),
        ban_created_at: BTreeMap::new(),
        revoked_bans,
        acme_http01_tokens: Vec::new(),
        revoked_acme_tokens: BTreeMap::new(),
    };
    assert!(coord.apply_cluster_sync(payload).await.is_err());
    let state = coord.build_cluster_sync_payload("receiver").await;
    assert_eq!(state.overlay_revision, 0);
    assert!(state.revoked_bans.is_empty());
    Ok(())
}

#[tokio::test]
async fn rejected_cluster_sync_does_not_prune_expired_local_acme_state() -> TestResult {
    let snap = RuntimeSnapshot::bootstrap(1, sample_config()).into_shared();
    let coord = ControlPlaneCoordinator::new(snap, sample_admin_config(None, None), None);
    coord
        .register_acme_http01_token(
            "local_expiring_token".to_owned(),
            "key.auth".to_owned(),
            Some(1),
        )
        .await?;
    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let revoked_bans = (0..8_193)
        .map(|idx| (format!("tombstone-{idx}"), now))
        .collect::<BTreeMap<_, _>>();
    let payload = ClusterSyncRequest {
        node_id: "peer-tombstone-flood".to_owned(),
        sent_at_unix: now,
        snapshot_epoch: 2,
        overlay_revision: 1,
        overlay: nginora_config::RuntimeOverlay::default(),
        ban_created_at: BTreeMap::new(),
        revoked_bans,
        acme_http01_tokens: Vec::new(),
        revoked_acme_tokens: BTreeMap::new(),
    };
    assert!(coord.apply_cluster_sync(payload).await.is_err());
    assert!(
        coord
            .acme_http01()
            .resolve_request_path("/.well-known/acme-challenge/local_expiring_token")
            .is_some()
    );
    Ok(())
}

#[tokio::test]
async fn two_node_cluster_sync_replicates_waf_bans_overlay_and_acme_tokens() -> TestResult {
    let secret = SecretString::new("two-node-cluster-hmac-secret");

    let mut cfg_b = sample_config();
    cfg_b.cluster = Some(ClusterConfig {
        nodes: Vec::new(),
        secret: Some(secret.clone()),
        sync_interval: DurationSpec::from_secs(5),
    });
    let mut admin_b = sample_admin_config(None, None);
    admin_b.listen = "127.0.0.1:0".to_owned();
    let snap_b = RuntimeSnapshot::bootstrap(1, cfg_b).into_shared();
    let coord_b = Arc::new(ControlPlaneCoordinator::new(
        Arc::clone(&snap_b),
        admin_b,
        None,
    ));
    let router_b = AdminServer::new(Arc::clone(&coord_b)).router();

    let mut handle_b = None;
    let mut peer_b_url = String::new();
    match AdminServer::new(Arc::clone(&coord_b))
        .spawn_tcp("127.0.0.1:0".parse()?, false)
        .await
    {
        Ok(h) => {
            if let Some(addr) = h.tcp_addr() {
                peer_b_url = format!("http://{addr}");
            }
            handle_b = Some(h);
        }
        Err(err) if is_sandbox_perm_err(&err.to_string()) => {}
        Err(err) => return Err(err.into()),
    }

    let mut cfg_a = sample_config();
    cfg_a.cluster = Some(ClusterConfig {
        nodes: if peer_b_url.is_empty() {
            Vec::new()
        } else {
            vec![peer_b_url.clone()]
        },
        secret: Some(secret.clone()),
        sync_interval: DurationSpec::from_secs(5),
    });
    let mut admin_a = sample_admin_config(None, None);
    admin_a.listen = "127.0.0.1:0".to_owned();
    let snap_a = RuntimeSnapshot::bootstrap(1, cfg_a).into_shared();
    let coord_a = Arc::new(ControlPlaneCoordinator::new(snap_a, admin_a, None));
    let router_a = AdminServer::new(Arc::clone(&coord_a)).router();

    // 1. Node A adds dynamic WAF ban, drains an upstream peer, and registers an ACME HTTP-01 token
    let (st, _, _) = send(
        &router_a,
        Method::POST,
        "/v1/waf/bans",
        Some("tok-operator-secret"),
        None,
        Some("application/json"),
        r#"{"cidr":"198.51.100.77/32","ttl_seconds":300,"reason":"syn-flood"}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _, _) = send(
        &router_a,
        Method::PATCH,
        "/v1/upstreams/api_backend/servers?addr=10.0.1.10:8080",
        Some("tok-operator-secret"),
        None,
        Some("application/json"),
        r#"{"state":"drain","weight":5}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);

    coord_a
        .register_acme_http01_token(
            "tok_acme_cluster_01".to_owned(),
            "tok_acme_cluster_01.thumbprint-abc".to_owned(),
            Some(120),
        )
        .await?;

    // 2. Replicate Node A -> Node B using ClusterSyncClient over loopback HTTP (or direct signed oneshot fallback)
    let mut use_oneshot = handle_b.is_none();
    if handle_b.is_some() {
        let client_a = ClusterSyncClient::new(Arc::clone(&coord_a)).with_node_id("node-a");
        let summary = client_a.sync_once().await;
        if summary.succeeded == 0
            && summary
                .results
                .iter()
                .any(|r| r.error.as_deref().is_some_and(is_sandbox_perm_err))
        {
            if let Some(h) = handle_b.take() {
                h.shutdown();
            }
            use_oneshot = true;
        } else {
            assert_eq!(summary.attempted, 1);
            assert_eq!(summary.succeeded, 1);
            assert_eq!(summary.failed, 0);
        }
    }
    if use_oneshot {
        let payload = coord_a.build_cluster_sync_payload("node-a").await;
        let body = serde_json::to_vec(&payload)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        let sig = compute_cluster_signature(&secret, now, "POST", "/v1/cluster/sync", &body);
        let req = Request::builder()
            .method(Method::POST)
            .uri("/v1/cluster/sync")
            .header(CONTENT_TYPE, "application/json")
            .header(CLUSTER_TIMESTAMP_HEADER, now.to_string())
            .header(CLUSTER_SIGNATURE_HEADER, sig)
            .body(Body::from(body))?;
        let resp = router_b.clone().oneshot(req).await?;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // 3. Verify Node B now enforces the dynamic WAF ban, upstream drain/weight, and ACME token
    let (st, _, body) = send(
        &router_b,
        Method::GET,
        "/v1/waf/bans",
        Some("tok-viewer-secret"),
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let bans_b: WafBansListResponse = serde_json::from_slice(&body)?;
    assert_eq!(bans_b.bans.len(), 1);
    let replicated_ban = bans_b.bans.first().ok_or("missing replicated ban")?;
    assert_eq!(replicated_ban.cidr, "198.51.100.77/32");
    assert_eq!(replicated_ban.reason, "syn-flood");
    assert!(replicated_ban.ttl_remaining_secs.is_some());

    // Confirm Data Plane RuntimeSnapshot on Node B also enforces the IP ban
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    assert!(!snap_b.load().waf.active_bans(now).is_empty());
    assert!(
        snap_b
            .load()
            .waf
            .evaluate_stage1_multi("198.51.100.77".parse()?, false, None, &[])
            .early_reject
            .is_some()
    );

    let (st, _, body) = send(
        &router_b,
        Method::GET,
        "/v1/upstreams/api_backend",
        Some("tok-viewer-secret"),
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let up_b: UpstreamDetail = serde_json::from_slice(&body)?;
    let drained_srv = up_b
        .servers
        .iter()
        .find(|s| s.addr == "10.0.1.10:8080")
        .ok_or("missing drained server on node B")?;
    assert_eq!(drained_srv.state, ServerOverrideState::Drain);
    assert_eq!(drained_srv.weight, 5);

    assert_eq!(
        coord_b
            .acme_http01()
            .get_token("tok_acme_cluster_01")
            .as_deref(),
        Some("tok_acme_cluster_01.thumbprint-abc")
    );

    // 4. Verify pull_peer_state works from Node A -> Node B when TCP is available
    if handle_b.is_some() {
        let client_a = ClusterSyncClient::new(Arc::clone(&coord_a)).with_node_id("node-a");
        let pulled: ClusterStateResponse = client_a.pull_peer_state(&peer_b_url).await?;
        assert!(pulled.overlay.ip_bans.contains_key("198.51.100.77/32"));
        assert_eq!(pulled.acme_http01_tokens.len(), 1);
    }

    // 5. Verify unban tombstone propagates from Node A -> Node B
    let (st, _, _) = send(
        &router_a,
        Method::DELETE,
        "/v1/waf/bans?cidr=198.51.100.77/32",
        Some("tok-operator-secret"),
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);

    if handle_b.is_some() {
        let client_a = ClusterSyncClient::new(Arc::clone(&coord_a)).with_node_id("node-a");
        let summary = client_a.sync_once().await;
        assert_eq!(summary.succeeded, 1);
    } else {
        let payload: ClusterSyncRequest = coord_a.build_cluster_sync_payload("node-a").await;
        let body = serde_json::to_vec(&payload)?;
        let now2 = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        let sig = compute_cluster_signature(&secret, now2, "POST", "/v1/cluster/sync", &body);
        let req = Request::builder()
            .method(Method::POST)
            .uri("/v1/cluster/sync")
            .header(CONTENT_TYPE, "application/json")
            .header(CLUSTER_TIMESTAMP_HEADER, now2.to_string())
            .header(CLUSTER_SIGNATURE_HEADER, sig)
            .body(Body::from(body))?;
        let resp = router_b.clone().oneshot(req).await?;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    let (st, _, body) = send(
        &router_b,
        Method::GET,
        "/v1/waf/bans",
        Some("tok-viewer-secret"),
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let bans_after: WafBansListResponse = serde_json::from_slice(&body)?;
    assert!(bans_after.bans.is_empty());

    if let Some(h) = handle_b {
        h.shutdown();
    }
    Ok(())
}
