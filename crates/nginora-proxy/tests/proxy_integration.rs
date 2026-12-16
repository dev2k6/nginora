#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! Comprehensive subsystem and end-to-end `ProxyHttp` lifecycle tests for `nginora-proxy`.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::error::Error as StdError;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use http::header;
use ipnet::IpNet;
use nginora_acme::Http01ChallengeMap;
use nginora_config::{
    CacheZoneConfig, CompressionConfig, DurationSpec, FastCgiConfig, HeaderDirective,
    HealthCheckConfig, HealthCheckType, IpBanEntry, JsChallengeConfig, LbAlgorithm, ListenConfig,
    LocationConfig, LocationModifier, NginoraConfig, ReturnDirective, RewriteFlag, RewriteRule,
    RuntimeOverlay, SecretString, ServerConfig, SizeBytes, StaticFileConfig, UpstreamConfig,
    UpstreamServerConfig, WafConfig, WafMode, WafRuleset, compile_from_str,
};
use nginora_proxy::{
    AsyncDnsResolver, CacheManager, CompiledHeaderTemplate, CompiledResponsePolicy,
    ContentEncoding, NginoraProxy, PeerRuntime, PeerSelectInput, ProxyRuntimeEngine,
    RuntimeSnapshot, SnapshotCompiler, UpstreamPool, check_ssrf_cidrs, compress_full_body,
    compute_nginx_ip_hash, expand_template_into, probe_peer_once, resolve_inherited_headers,
};
#[cfg(feature = "tls-openssl")]
use nginora_proxy::{CertSource, CertStore, CompiledCert};
use nginora_telemetry::TelemetryHandle;
use nginora_waf::{BodyGateDecision, CHALLENGE_VERIFY_PATH, solve_pow};
use pingora_core::protocols::Stream;
use pingora_http::{RequestHeader, ResponseHeader};
use pingora_proxy::{ProxyHttp, Session};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::TcpListener;

type TestResult = Result<(), Box<dyn StdError + Send + Sync>>;

#[cfg(feature = "tls-openssl")]
fn generate_self_signed_pem(
    domains: &[&str],
) -> Result<(Vec<u8>, Vec<u8>), Box<dyn StdError + Send + Sync>> {
    let group = openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1)?;
    let key = openssl::ec::EcKey::generate(&group)?;
    let pkey = openssl::pkey::PKey::from_ec_key(key)?;

    let mut name_builder = openssl::x509::X509NameBuilder::new()?;
    if let Some(&first) = domains.first() {
        name_builder.append_entry_by_text("CN", first)?;
    }
    let name = name_builder.build();

    let mut builder = openssl::x509::X509::builder()?;
    builder.set_version(2)?;
    builder.set_subject_name(&name)?;
    builder.set_issuer_name(&name)?;
    builder.set_pubkey(&pkey)?;
    let not_before = openssl::asn1::Asn1Time::days_from_now(0)?;
    let not_after = openssl::asn1::Asn1Time::days_from_now(30)?;
    builder.set_not_before(&not_before)?;
    builder.set_not_after(&not_after)?;

    if !domains.is_empty() {
        let mut san = openssl::x509::extension::SubjectAlternativeName::new();
        for d in domains {
            san.dns(d);
        }
        let ext = san.build(&builder.x509v3_context(None, None))?;
        builder.append_extension(ext)?;
    }

    builder.sign(&pkey, openssl::hash::MessageDigest::sha256())?;
    let cert = builder.build();
    Ok((cert.to_pem()?, pkey.private_key_to_pem_pkcs8()?))
}

#[cfg(unix)]
fn loopback_socket_digest() -> Arc<pingora_core::protocols::SocketDigest> {
    let sd = pingora_core::protocols::SocketDigest::from_raw_fd(-1);
    if let Ok(addr) = "127.0.0.1:50000".parse::<std::net::SocketAddr>() {
        let _ = sd
            .peer_addr
            .set(Some(pingora_core::protocols::l4::socket::SocketAddr::Inet(
                addr,
            )));
    }
    if let Ok(laddr) = "127.0.0.1:80".parse::<std::net::SocketAddr>() {
        let _ = sd
            .local_addr
            .set(Some(pingora_core::protocols::l4::socket::SocketAddr::Inet(
                laddr,
            )));
    }
    Arc::new(sd)
}

/// Creates a real Pingora `Session` backed by an in-memory `tokio::io::DuplexStream` pair,
/// reads the raw HTTP/1.1 `raw_request` into `Session`, and returns `(Session, client_peer_stream)`.
async fn create_loopback_session(
    raw_request: &[u8],
) -> Result<(Session, DuplexStream), Box<dyn StdError + Send + Sync>> {
    let (mut client_sock, server_sock) = tokio::io::duplex(65_536);
    client_sock.write_all(raw_request).await?;
    client_sock.flush().await?;

    let stream: Stream = Box::new(server_sock);
    let mut session = Session::new_h1(stream);
    let got_req = session
        .as_downstream_mut()
        .read_request()
        .await
        .map_err(|e| format!("read_request failed: {e}"))?;
    assert!(got_req, "expected valid HTTP/1.1 request");
    #[cfg(unix)]
    if let Some(d) = session.as_downstream_mut().digest_mut() {
        d.socket_digest = Some(loopback_socket_digest());
    }
    Ok((session, client_sock))
}

async fn read_raw_response(
    client: &mut DuplexStream,
) -> Result<String, Box<dyn StdError + Send + Sync>> {
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut buf)).await;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

// ============================================================================
// 1. TLS SNI `CertStore` & RFC 9525 Single-Label Wildcard Tests
// ============================================================================

#[cfg(feature = "tls-openssl")]
#[tokio::test]
async fn tls_cert_store_rfc9525_wildcard_exact_and_alpn_challenge() -> TestResult {
    let (exact_pem, exact_key) = generate_self_signed_pem(&["api.example.com"])?;
    let (wild_pem, wild_key) = generate_self_signed_pem(&["*.example.com"])?;
    let (def_pem, def_key) = generate_self_signed_pem(&["default.local"])?;
    let (alpn_pem, alpn_key) = generate_self_signed_pem(&["api.example.com"])?;

    let exact_cert = Arc::new(
        CompiledCert::from_pem_async(exact_pem, exact_key, CertSource::File, Vec::new(), None)
            .await?,
    );
    let wild_cert = Arc::new(
        CompiledCert::from_pem_async(wild_pem, wild_key, CertSource::Acme, Vec::new(), None)
            .await?,
    );
    let def_cert = Arc::new(
        CompiledCert::from_pem_async(def_pem, def_key, CertSource::Api, Vec::new(), None).await?,
    );
    let alpn_cert = Arc::new(
        CompiledCert::from_pem_async(alpn_pem, alpn_key, CertSource::Acme, Vec::new(), None)
            .await?,
    );

    let mut store = CertStore::new(false);
    store.insert(Arc::clone(&def_cert), true);
    store.insert(Arc::clone(&wild_cert), false);
    store.insert(Arc::clone(&exact_cert), false);

    // Exact beats wildcard
    let hit_exact = store
        .resolve_sni(Some("API.EXAMPLE.COM."))
        .ok_or("missing exact")?;
    assert_eq!(hit_exact.domains, vec!["api.example.com"]);

    // Single-label subdomain matches wildcard
    let hit_wild = store
        .resolve_sni(Some("web.example.com"))
        .ok_or("missing wildcard")?;
    assert_eq!(hit_wild.domains, vec!["*.example.com"]);

    // Multi-level subdomain & apex MUST NOT match RFC 9525 single-label wildcard
    let hit_multi = store
        .resolve_sni(Some("a.b.example.com"))
        .ok_or("missing default")?;
    assert_eq!(hit_multi.domains, vec!["default.local"]);
    let hit_apex = store
        .resolve_sni(Some("example.com"))
        .ok_or("missing apex default")?;
    assert_eq!(hit_apex.domains, vec!["default.local"]);

    // Strict SNI rejection
    let mut strict_store = CertStore::new(true);
    strict_store.insert(Arc::clone(&wild_cert), false);
    assert!(strict_store.resolve_sni(Some("a.b.example.com")).is_none());
    assert!(strict_store.resolve_sni(Some("app.example.com")).is_some());

    // Ephemeral `acme-tls/1` ALPN challenge copy-on-write
    let with_chal = store.with_alpn_challenge("api.example.com", alpn_cert);
    assert!(
        with_chal
            .resolve_alpn_challenge("API.EXAMPLE.COM")
            .is_some()
    );
    let cleared = with_chal.without_alpn_challenge("api.example.com");
    assert!(cleared.resolve_alpn_challenge("api.example.com").is_none());

    assert_eq!(store.summaries(0).len(), 3);
    Ok(())
}

// ============================================================================
// 2. Upstream Pools, 5 LB Algorithms, Health Checks & Warm Pool Reconciliation
// ============================================================================

fn sample_upstream(lb: LbAlgorithm) -> UpstreamConfig {
    UpstreamConfig {
        name: "backend".to_owned(),
        lb,
        servers: vec![
            UpstreamServerConfig {
                addr: "127.0.0.1:8001".to_owned(),
                weight: 3,
                ..UpstreamServerConfig::default()
            },
            UpstreamServerConfig {
                addr: "127.0.0.1:8002".to_owned(),
                weight: 1,
                ..UpstreamServerConfig::default()
            },
            UpstreamServerConfig {
                addr: "127.0.0.1:8009".to_owned(),
                weight: 1,
                backup: true,
                ..UpstreamServerConfig::default()
            },
        ],
        ..UpstreamConfig::default()
    }
}

#[tokio::test]
async fn upstream_lb_algorithms_health_checks_ssrf_and_warm_pool_reuse() -> TestResult {
    // 1. Smooth Weighted Round-Robin + passive failure backup failover
    let pool_rr = UpstreamPool::from_config(
        &sample_upstream(LbAlgorithm::WeightedRoundRobin),
        &RuntimeOverlay::default(),
        false,
        Instant::now(),
    );
    let empty_in = PeerSelectInput {
        client_ip: None,
        hash_key: None,
        attempted_addrs: &[],
    };
    let mut c1 = 0_usize;
    let mut c2 = 0_usize;
    for _ in 0..8 {
        let g = pool_rr.select_peer(&empty_in).ok_or("no rr peer")?;
        if g.peer().addr_str == "127.0.0.1:8001" {
            c1 += 1;
        } else if g.peer().addr_str == "127.0.0.1:8002" {
            c2 += 1;
        }
    }
    assert_eq!((c1, c2), (6, 2));

    for p in pool_rr.all_peers() {
        if !p.backup {
            p.record_passive_failure();
        }
    }
    let backup_guard = pool_rr.select_peer(&empty_in).ok_or("no backup peer")?;
    assert_eq!(backup_guard.peer().addr_str, "127.0.0.1:8009");

    // 2. LeastConn + max_conns RAII enforcement
    let mut lc_cfg = sample_upstream(LbAlgorithm::LeastConn);
    for s in &mut lc_cfg.servers {
        s.weight = 1;
    }
    if let Some(first) = lc_cfg.servers.first_mut() {
        first.max_conns = Some(1);
    }
    let pool_lc =
        UpstreamPool::from_config(&lc_cfg, &RuntimeOverlay::default(), false, Instant::now());
    let g1 = pool_lc.select_peer(&empty_in).ok_or("missing lc 1")?;
    let g2 = pool_lc.select_peer(&empty_in).ok_or("missing lc 2")?;
    assert_ne!(g1.peer().addr_str, g2.peer().addr_str);
    assert_eq!(pool_lc.total_active_connections(), 2);
    drop(g1);
    drop(g2);
    assert_eq!(pool_lc.total_active_connections(), 0);

    // 3. IP Hash (/24 IPv4 subnet parity with Nginx) + Ketama consistent hash + P2C Random
    let ip_a: IpAddr = "203.0.113.10".parse()?;
    let ip_b: IpAddr = "203.0.113.250".parse()?;
    assert_eq!(
        compute_nginx_ip_hash(Some(ip_a)),
        compute_nginx_ip_hash(Some(ip_b))
    );

    let pool_ketama = UpstreamPool::from_config(
        &sample_upstream(LbAlgorithm::Hash {
            key: "$request_uri".to_owned(),
            consistent: true,
        }),
        &RuntimeOverlay::default(),
        false,
        Instant::now(),
    );
    let k1 = pool_ketama
        .select_peer(&PeerSelectInput {
            client_ip: None,
            hash_key: Some(b"/orders/99"),
            attempted_addrs: &[],
        })
        .ok_or("ketama 1")?;
    let k2 = pool_ketama
        .select_peer(&PeerSelectInput {
            client_ip: None,
            hash_key: Some(b"/orders/99"),
            attempted_addrs: &[],
        })
        .ok_or("ketama 2")?;
    assert_eq!(k1.peer().addr_str, k2.peer().addr_str);

    // 4. SSRF CIDR guard & Active TCP health check `rise`/`fall`
    let deny: Vec<IpNet> = vec!["169.254.0.0/16".parse()?, "127.0.0.0/8".parse()?];
    assert!(check_ssrf_cidrs("meta", "169.254.169.254".parse()?, &deny).is_err());
    assert!(check_ssrf_cidrs("pub", "93.184.216.34".parse()?, &deny).is_ok());

    let probe_listener = TcpListener::bind("127.0.0.1:0").await?;
    let probe_addr = probe_listener.local_addr()?;
    let hc = HealthCheckConfig {
        interval: DurationSpec::from_millis(50),
        timeout: DurationSpec::from_millis(200),
        rise: 2,
        fall: 2,
        check_type: HealthCheckType::Tcp,
        uri: None,
        expect_status: None,
        expect_body: None,
    };
    let peer = PeerRuntime::from_config(
        &UpstreamServerConfig {
            addr: probe_addr.to_string(),
            ..UpstreamServerConfig::default()
        },
        None,
        None,
        None,
        Instant::now(),
    );
    let http_client = reqwest::Client::new();
    drop(probe_listener);
    peer.record_active_probe(probe_peer_once(&peer, &hc, &http_client).await, 2, 2);
    assert!(peer.is_healthy());
    peer.record_active_probe(probe_peer_once(&peer, &hc, &http_client).await, 2, 2);
    assert!(!peer.is_healthy());

    // 5. Async DNS resolver localhost IP resolution + SnapshotCompiler warm pool reuse across epochs
    let dns = AsyncDnsResolver::from_config(None);
    let (ips, _) = dns.resolve_host("127.0.0.1", &[]).await?;
    assert_eq!(ips.len(), 1);

    let compiler = SnapshotCompiler::new();
    let mut cfg1 = NginoraConfig::default();
    cfg1.http.upstreams.insert(
        "backend".to_owned(),
        sample_upstream(LbAlgorithm::LeastConn),
    );
    let snap1 = compiler
        .compile_async(1, cfg1.clone(), RuntimeOverlay::default(), None)
        .await?;
    let snap2 = compiler
        .compile_async(
            2,
            cfg1,
            RuntimeOverlay::default(),
            Some(Arc::new(snap1.clone())),
        )
        .await?;
    let p1 = snap1.upstreams.first().ok_or("snap1 upstream")?;
    let p2 = snap2.upstreams.first().ok_or("snap2 upstream")?;
    assert!(
        Arc::ptr_eq(p1, p2),
        "unchanged upstream pool MUST be reused across Tier-1 soft reloads"
    );
    Ok(())
}

// ============================================================================
// 3. Header Templates, Compression (`zstd`/`br`/`gzip`) & Cache Purge Tests
// ============================================================================

#[test]
fn response_policy_compression_and_cache_purge_contracts() -> TestResult {
    let static_dir = HeaderDirective {
        name: "X-Frame-Options".to_owned(),
        value: "DENY".to_owned(),
        always: true,
        inherit: false,
    };
    assert!(matches!(
        CompiledHeaderTemplate::compile(&static_dir).ok_or("static hdr")?,
        CompiledHeaderTemplate::Static { .. }
    ));

    let mut scratch = String::new();
    expand_template_into(
        "${host}:$request_method:\\$ok",
        &mut scratch,
        &|v| match v {
            "host" => Some(Cow::Borrowed("edge.example.com")),
            "request_method" => Some(Cow::Borrowed("GET")),
            _ => None,
        },
    );
    assert_eq!(scratch, "edge.example.com:GET:$ok");

    let parent = vec![static_dir];
    let child_wipe = vec![HeaderDirective {
        name: "X-Child".to_owned(),
        value: "1".to_owned(),
        always: false,
        inherit: false,
    }];
    assert_eq!(resolve_inherited_headers(&parent, &child_wipe).len(), 1);
    let child_inherit = vec![HeaderDirective {
        name: "X-Child".to_owned(),
        value: "1".to_owned(),
        always: false,
        inherit: true,
    }];
    assert_eq!(resolve_inherited_headers(&parent, &child_inherit).len(), 2);

    let policy = CompiledResponsePolicy {
        compression: CompressionConfig {
            gzip: true,
            gzip_min_length: 8,
            gzip_comp_level: 3,
            gzip_vary: true,
            gzip_types: vec!["application/json".to_owned()],
            brotli: true,
            zstd: true,
        },
        ..CompiledResponsePolicy::default()
    };
    let mut resp = ResponseHeader::build(200, None)?;
    resp.insert_header(header::CONTENT_TYPE, "application/json")?;
    resp.insert_header(header::ETAG, "\"v1\"")?;
    let enc = policy
        .negotiate_compression(&mut resp, Some("gzip, br, zstd"), Some(64))
        .ok_or("expected zstd compression")?;
    assert_eq!(enc, ContentEncoding::Zstd);
    assert_eq!(
        resp.headers.get(header::ETAG).and_then(|v| v.to_str().ok()),
        Some("W/\"v1\"")
    );

    for codec in [
        ContentEncoding::Zstd,
        ContentEncoding::Brotli,
        ContentEncoding::Gzip,
    ] {
        let compressed =
            compress_full_body(codec, 3, b"{\"nginora\":\"fast\"}").ok_or("compress failed")?;
        assert!(!compressed.is_empty());
    }

    let cache_mgr = CacheManager::new();
    let mut zones = BTreeMap::new();
    zones.insert(
        "api".to_owned(),
        CacheZoneConfig {
            name: "api".to_owned(),
            ..CacheZoneConfig::default()
        },
    );
    cache_mgr.reconcile(&zones);
    let zone = cache_mgr.get_zone("api").ok_or("missing cache zone")?;
    zone.record_admitted_key("https://api.example.com/v1/items/1");
    zone.record_admitted_key("https://api.example.com/v1/items/2");
    let count = cache_mgr
        .purge("api", None, Some("https://api.example.com/v1/items/"))
        .ok_or("purge failed")?;
    assert_eq!(count, 2);
    Ok(())
}

// ============================================================================
// 4. End-to-End `ProxyHttp` Sub-Phases 2a–2d, Static Files, FastCGI & WAF Tests
// ============================================================================

#[tokio::test]
async fn proxy_http_acme_waf_pow_static_files_and_local_response_writer() -> TestResult {
    // Prepare isolated temporary static root
    let unique_dir = std::env::temp_dir().join(format!(
        "nginora-proxy-test-{}-{}",
        std::process::id(),
        Instant::now().elapsed().as_nanos()
    ));
    tokio::fs::create_dir_all(&unique_dir).await?;
    let index_path = unique_dir.join("hello.txt");
    tokio::fs::write(&index_path, b"0123456789ABCDEF").await?;

    let mut cfg = NginoraConfig::default();
    cfg.http.add_headers.push(HeaderDirective {
        name: "X-Edge".to_owned(),
        value: "nginora-local".to_owned(),
        always: true,
        inherit: false,
    });
    cfg.http.servers.push(ServerConfig {
        listens: vec![ListenConfig {
            addr: "127.0.0.1:18080".to_owned(),
            default_server: true,
            ..ListenConfig::default()
        }],
        server_names: vec!["app.example.com".to_owned()],
        locations: vec![
            LocationConfig {
                modifier: LocationModifier::Prefix,
                pattern: "/static/".to_owned(),
                static_files: StaticFileConfig {
                    alias: Some(format!("{}/", unique_dir.display())),
                    etag: Some(true),
                    ..StaticFileConfig::default()
                },
                ..LocationConfig::default()
            },
            LocationConfig {
                modifier: LocationModifier::Exact,
                pattern: "/ping".to_owned(),
                return_directive: Some(ReturnDirective {
                    status: 200,
                    body_or_url: Some("pong".to_owned()),
                }),
                ..LocationConfig::default()
            },
            LocationConfig {
                modifier: LocationModifier::Prefix,
                pattern: "/old/".to_owned(),
                rewrites: vec![RewriteRule {
                    pattern: "^/old/(.*)$".to_owned(),
                    replacement: "/new/$1".to_owned(),
                    flag: RewriteFlag::Permanent,
                }],
                ..LocationConfig::default()
            },
            LocationConfig {
                modifier: LocationModifier::Prefix,
                pattern: "/protected/".to_owned(),
                waf: Some(WafConfig {
                    mode: WafMode::Challenge,
                    ruleset: WafRuleset::CrsCore,
                    js_challenge: Some(JsChallengeConfig {
                        difficulty: 4,
                        secret: Some(SecretString::new("0123456789abcdef0123456789abcdef")),
                        ..JsChallengeConfig::default()
                    }),
                    ..WafConfig::default()
                }),
                proxy_pass: Some("http://127.0.0.1:9999".to_owned()),
                ..LocationConfig::default()
            },
            LocationConfig {
                modifier: LocationModifier::Prefix,
                pattern: "/api/".to_owned(),
                client_max_body_size: Some(SizeBytes(32)),
                waf: Some(WafConfig {
                    mode: WafMode::Block,
                    ruleset: WafRuleset::CrsCore,
                    ..WafConfig::default()
                }),
                proxy_pass: Some("http://127.0.0.1:9999".to_owned()),
                ..LocationConfig::default()
            },
        ],
        ..ServerConfig::default()
    });
    let acme_map = Http01ChallengeMap::new();
    acme_map.insert("token_xyz_99", "token_xyz_99.thumbprint_abc");
    let telemetry = Arc::new(TelemetryHandle::minimal()?);
    let engine = ProxyRuntimeEngine::bootstrap(
        1,
        &cfg,
        &RuntimeOverlay::default(),
        Arc::clone(&telemetry),
        acme_map,
    )?;
    let proxy = engine.proxy_for_listener("127.0.0.1:18080", false, false);

    // Case 1: Sub-phase 2a ACME HTTP-01 intercept via LocalResponseWriter (includes X-Edge + Server: nginora!)
    {
        let (mut sess, mut client) = create_loopback_session(
            b"GET /.well-known/acme-challenge/token_xyz_99 HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        let short = proxy.request_filter(&mut sess, &mut ctx).await?;
        assert!(short);
        proxy.logging(&mut sess, None, &mut ctx).await;
        drop(sess);
        let wire = read_raw_response(&mut client).await?;
        assert!(wire.starts_with("HTTP/1.1 200 OK"), "wire={wire}");
        assert!(wire.contains("token_xyz_99.thumbprint_abc"), "wire={wire}");
        assert!(wire.to_ascii_lowercase().contains("x-edge: nginora-local"));
    }

    // Case 2: Sub-phase 2b Path traversal `/../../etc/passwd` -> 400 Bad Request via LocalResponseWriter
    {
        let (mut sess, mut client) = create_loopback_session(
            b"GET /../../etc/passwd HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(proxy.request_filter(&mut sess, &mut ctx).await?);
        proxy.logging(&mut sess, None, &mut ctx).await;
        drop(sess);
        let wire = read_raw_response(&mut client).await?;
        assert!(wire.starts_with("HTTP/1.1 400"), "wire={wire}");
        assert!(wire.to_ascii_lowercase().contains("x-edge: nginora-local"));
    }

    // Case 3: Sub-phase 2c OWASP CRS SQLi blocked pre-upstream (`403 Forbidden`)
    {
        let (mut sess, mut client) = create_loopback_session(
            b"GET /api/users?id=1%27%20UNION%20SELECT%20password%20FROM%20users-- HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert_eq!(ctx.body_gate, BodyGateDecision::SkipZeroCopy);
        assert!(proxy.request_filter(&mut sess, &mut ctx).await?);
        proxy.logging(&mut sess, None, &mut ctx).await;
        drop(sess);
        let wire = read_raw_response(&mut client).await?;
        assert!(wire.starts_with("HTTP/1.1 403"), "wire={wire}");
        assert!(wire.to_ascii_lowercase().contains("x-edge: nginora-local"));
    }

    // Case 4: `early_request_filter` enables Pingora retry buffering on POST JSON, and `413` fires on oversized Content-Length
    {
        let (mut sess, mut client) = create_loopback_session(
            b"POST /api/items HTTP/1.1\r\nHost: app.example.com\r\nContent-Type: application/json\r\nContent-Length: 64\r\nConnection: close\r\n\r\n{}",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(matches!(
            ctx.body_gate,
            BodyGateDecision::InspectPlaintext { .. }
        ));
        assert!(proxy.request_filter(&mut sess, &mut ctx).await?);
        proxy.logging(&mut sess, None, &mut ctx).await;
        drop(sess);
        let wire = read_raw_response(&mut client).await?;
        assert!(wire.starts_with("HTTP/1.1 413"), "wire={wire}");
    }

    // Case 5: JS/PoW Challenge (`503`) + `POST /.nginora/challenge/verify` (`303 See Other` + `__nginora_clearance` cookie)
    {
        let (mut sess, mut client) = create_loopback_session(
            b"GET /protected/dashboard HTTP/1.1\r\nHost: app.example.com\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(proxy.request_filter(&mut sess, &mut ctx).await?);
        drop(sess);
        let wire = read_raw_response(&mut client).await?;
        assert!(wire.starts_with("HTTP/1.1 503"), "wire={wire}");

        // Extract the live `challenge_token` directly from the 503 HTML emitted by `NginoraProxy`,
        // solve the 4-bit SHA-256 PoW, redeem via `POST /.nginora/challenge/verify` (`303`), and
        // verify the issued `__nginora_clearance` cookie passes Stage-2 WAF on `/protected/dashboard`!
        let marker = "name=\"challenge_token\" value=\"";
        let tok_start = wire
            .find(marker)
            .map(|idx| idx + marker.len())
            .ok_or("missing challenge_token input in 503 HTML")?;
        let rest = wire.get(tok_start..).ok_or("slice challenge_token")?;
        let tok_end = rest.find('"').ok_or("unterminated challenge_token")?;
        let token = rest.get(..tok_end).ok_or("challenge_token slice")?;

        let nonce = solve_pow(token, 4, 100_000).ok_or("failed to solve 4-bit PoW")?;
        let form = format!(
            "challenge_token={token}&solution_nonce={nonce}&return_to=%2Fprotected%2Fdashboard"
        );
        let raw_post = format!(
            "POST {CHALLENGE_VERIFY_PATH} HTTP/1.1\r\nHost: app.example.com\r\nUser-Agent: Mozilla/5.0\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            form.len(),
            form
        );
        let (mut v_sess, mut v_client) = create_loopback_session(raw_post.as_bytes()).await?;
        let mut v_ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut v_sess, &mut v_ctx).await?;
        assert!(proxy.request_filter(&mut v_sess, &mut v_ctx).await?);
        drop(v_sess);
        let v_wire = read_raw_response(&mut v_client).await?;
        assert!(v_wire.starts_with("HTTP/1.1 303"), "v_wire={v_wire}");
        assert!(v_wire.contains("__nginora_clearance="), "v_wire={v_wire}");

        let cookie_kv = v_wire
            .lines()
            .find_map(|line| {
                let lower = line.to_ascii_lowercase();
                if lower.starts_with("set-cookie:") {
                    line.split_once(':')
                        .and_then(|(_, v)| v.trim().split(';').next())
                } else {
                    None
                }
            })
            .ok_or("missing Set-Cookie header")?;

        let cleared_get = format!(
            "GET /protected/dashboard HTTP/1.1\r\nHost: app.example.com\r\nUser-Agent: Mozilla/5.0\r\nCookie: {cookie_kv}\r\nConnection: close\r\n\r\n"
        );
        let (mut c_sess, _c_client) = create_loopback_session(cleared_get.as_bytes()).await?;
        let mut c_ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut c_sess, &mut c_ctx).await?;
        let short = proxy.request_filter(&mut c_sess, &mut c_ctx).await?;
        assert!(
            !short,
            "cleared request with valid __nginora_clearance cookie must proceed to upstream"
        );
    }

    // Case 6: Sub-phase 2d Static File (`alias`) + `Range: bytes=0-4` (`206 Partial Content`)
    {
        let (mut sess, mut client) = create_loopback_session(
            b"GET /static/hello.txt HTTP/1.1\r\nHost: app.example.com\r\nRange: bytes=0-4\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(proxy.request_filter(&mut sess, &mut ctx).await?);
        proxy.logging(&mut sess, None, &mut ctx).await;
        drop(sess);
        let wire = read_raw_response(&mut client).await?;
        assert!(wire.starts_with("HTTP/1.1 206"), "wire={wire}");
        assert!(wire.ends_with("01234"), "wire={wire}");
    }

    // Case 7: Dynamic Stage-1 IP Ban via `RuntimeOverlay` + Tier-1 `ArcSwap` soft reload
    {
        let mut overlay = RuntimeOverlay::default();
        overlay.ip_bans.insert(
            "127.0.0.1/32".to_owned(),
            IpBanEntry {
                cidr: "127.0.0.1/32".parse()?,
                expires_at_unix: None,
                reason: "unit-test-ban".to_owned(),
                created_by: "test".to_owned(),
            },
        );
        let prev = engine.snapshot.load_full();
        let next_snap = engine
            .compiler
            .compile_async(2, cfg.clone(), overlay, Some(prev))
            .await?;
        engine.snapshot.store(Arc::new(next_snap));

        let (mut sess, mut client) = create_loopback_session(
            b"GET /ping HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(proxy.request_filter(&mut sess, &mut ctx).await?);
        drop(sess);
        let wire = read_raw_response(&mut client).await?;
        assert!(wire.starts_with("HTTP/1.1 403"), "wire={wire}");
    }

    let _ = tokio::fs::remove_dir_all(&unique_dir).await;
    Ok(())
}

// ============================================================================
// 5. Upstream Proxy Hooks, `proxy_pass` Rewriting, FastCGI & CVE-2026-2833 101 Guard
// ============================================================================

#[tokio::test]
async fn proxy_upstream_hooks_cve_2026_2833_upgrade_guard_and_fastcgi() -> TestResult {
    // Compile directly from real `.conf` text via Layer-1 `nginora_config::compile_from_str`!
    let conf_src = r#"
        http {
            upstream app_pool {
                least_conn;
                server 127.0.0.1:19001 weight=2;
            }

            server {
                listen 127.0.0.1:18081 default_server;
                server_name edge.example.com;

                location /api/ {
                    proxy_pass http://app_pool/v2/;
                    proxy_set_header X-Forwarded-Host $host;
                    proxy_hide_header X-Powered-By;
                    proxy_redirect http://app_pool/ https://edge.example.com/;
                    add_header X-Proxy-Epoch 1 always;
                }

                location /ws/ {
                    proxy_pass http://app_pool;
                    proxy_http_version 1.1;
                    proxy_set_header Upgrade $http_upgrade;
                    proxy_set_header Connection "upgrade";
                }
            }
        }
    "#;

    let compiled_ir =
        compile_from_str(conf_src).map_err(|diags| format!("conf compile error: {diags:?}"))?;
    let telemetry = Arc::new(TelemetryHandle::minimal()?);
    let engine = ProxyRuntimeEngine::bootstrap(
        1,
        &compiled_ir.config,
        &RuntimeOverlay::default(),
        Arc::clone(&telemetry),
        Http01ChallengeMap::new(),
    )?;
    let proxy = engine.proxy_for_listener("127.0.0.1:18081", false, false);

    // 1. Verify `request_filter -> Ok(false)` -> `upstream_peer` -> `upstream_request_filter` -> `upstream_response_filter` -> `response_filter`
    {
        let (mut sess, _client) = create_loopback_session(
            b"GET /api/orders?limit=5 HTTP/1.1\r\nHost: edge.example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        let short = proxy.request_filter(&mut sess, &mut ctx).await?;
        assert!(!short, "expected proxy route to proceed to upstream_peer");

        let peer = proxy.upstream_peer(&mut sess, &mut ctx).await?;
        assert_eq!(
            peer.to_string(),
            "addr: 127.0.0.1:19001, scheme: HTTP, sni: app_pool"
        );

        let mut up_req = RequestHeader::build("GET", b"/api/orders?limit=5", None)?;
        up_req.insert_header(header::UPGRADE, "websocket")?;
        up_req.insert_header(header::CONNECTION, "Upgrade")?;
        proxy
            .upstream_request_filter(&mut sess, &mut up_req, &mut ctx)
            .await?;

        // URI rewritten from `/api/orders?limit=5` -> `/v2/orders?limit=5`
        assert_eq!(up_req.uri.to_string(), "/v2/orders?limit=5");
        // Disallowed `Upgrade` stripped on non-WebSocket `/api/` location!
        assert!(up_req.headers.get(header::UPGRADE).is_none());
        assert_eq!(
            up_req
                .headers
                .get("x-forwarded-host")
                .and_then(|v| v.to_str().ok()),
            Some("edge.example.com")
        );
        assert!(up_req.headers.get("traceparent").is_some());
        assert!(up_req.headers.get("x-request-id").is_some());

        // CVE-2026-2833 defense: if upstream sends unsolicited `101 Switching Protocols` on `/api/`,
        // `upstream_response_filter` MUST reject it!
        let mut rogue_101 = ResponseHeader::build(101, None)?;
        rogue_101.insert_header(header::UPGRADE, "websocket")?;
        rogue_101.insert_header(header::CONNECTION, "upgrade")?;
        assert!(
            proxy
                .upstream_response_filter(&mut sess, &mut rogue_101, &mut ctx)
                .await
                .is_err(),
            "unsolicited 101 on non-upgrade route MUST fail (CVE-2026-2833)"
        );

        // Normal `302` upstream response applies `proxy_hide_header`, `proxy_redirect`, and `add_header`
        let mut up_resp = ResponseHeader::build(302, None)?;
        up_resp.insert_header("x-powered-by", "Express")?;
        up_resp.insert_header(header::LOCATION, "http://app_pool/login")?;
        proxy
            .upstream_response_filter(&mut sess, &mut up_resp, &mut ctx)
            .await?;
        proxy
            .response_filter(&mut sess, &mut up_resp, &mut ctx)
            .await?;
        assert!(up_resp.headers.get("x-powered-by").is_none());
        assert_eq!(
            up_resp
                .headers
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok()),
            Some("https://edge.example.com/login")
        );
        assert_eq!(
            up_resp
                .headers
                .get("x-proxy-epoch")
                .and_then(|v| v.to_str().ok()),
            Some("1")
        );
        proxy.logging(&mut sess, None, &mut ctx).await;
    }

    // 2. Verify legitimate WebSocket `101 Switching Protocols` on `/ws/` IS permitted
    {
        let (mut sess, _client) = create_loopback_session(
            b"GET /ws/chat HTTP/1.1\r\nHost: edge.example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(!proxy.request_filter(&mut sess, &mut ctx).await?);
        assert!(ctx.valid_h1_upgrade_requested);

        let mut valid_101 = ResponseHeader::build(101, None)?;
        valid_101.insert_header(header::UPGRADE, "websocket")?;
        valid_101.insert_header(header::CONNECTION, "upgrade")?;
        proxy
            .upstream_response_filter(&mut sess, &mut valid_101, &mut ctx)
            .await?;
        proxy.logging(&mut sess, None, &mut ctx).await;
    }

    // 3. Verify `fastcgi_pass` error mapping (`502 Bad Gateway` via LocalResponseWriter when FastCGI socket closed)
    {
        let dead_listener = TcpListener::bind("127.0.0.1:0").await?;
        let dead_addr = dead_listener.local_addr()?;
        drop(dead_listener);

        let mut fcgi_cfg = NginoraConfig::default();
        fcgi_cfg.http.servers.push(ServerConfig {
            listens: vec![ListenConfig {
                addr: "127.0.0.1:18082".to_owned(),
                default_server: true,
                ..ListenConfig::default()
            }],
            server_names: vec!["php.example.com".to_owned()],
            locations: vec![LocationConfig {
                modifier: LocationModifier::Prefix,
                pattern: "/".to_owned(),
                fastcgi: Some(FastCgiConfig {
                    pass: dead_addr.to_string(),
                    ..FastCgiConfig::default()
                }),
                ..LocationConfig::default()
            }],
            ..ServerConfig::default()
        });
        let snap = RuntimeSnapshot::bootstrap(1, fcgi_cfg).into_shared();
        let fcgi_proxy = NginoraProxy::new(
            "127.0.0.1:18082",
            false,
            snap,
            Http01ChallengeMap::new(),
            Arc::clone(&telemetry),
        );
        let (mut sess, mut client) = create_loopback_session(
            b"GET /index.php HTTP/1.1\r\nHost: php.example.com\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut ctx = fcgi_proxy.new_ctx();
        fcgi_proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(fcgi_proxy.request_filter(&mut sess, &mut ctx).await?);
        fcgi_proxy.logging(&mut sess, None, &mut ctx).await;
        drop(sess);
        let wire = read_raw_response(&mut client).await?;
        assert!(wire.starts_with("HTTP/1.1 502"), "wire={wire}");
    }

    let prom_text = telemetry.encode_prometheus_metrics()?;
    assert!(prom_text.contains("nginora_http_requests_total"));
    Ok(())
}

// ============================================================================
// 6. Conformance Parity Regressions (`inherit`, `rewrite last`, `error_page`,
//    `proxy_intercept_errors`, and Pre-Upstream WAF Body Blocking)
// ============================================================================

#[tokio::test]
async fn conformance_parity_inherit_rewrite_last_error_page_and_pre_upstream_waf() -> TestResult {
    let conf = r#"
        worker_processes 1;
        events { worker_connections 1024; }
        http {
            add_header X-Global-Security "nosniff" always;

            waf {
                mode block;
                ruleset crs_core;
                anomaly_threshold 5;
                inspect_body_limit 64k;
            }

            server {
                listen 127.0.0.1:18090 default_server;
                server_name parity.example.test;

                add_header X-Server-Policy "strict" always inherit;

                location = /merged-local {
                    add_header X-Local-Tag "short-circuit" always inherit;
                    return 200 "local-ok";
                }

                location = /welcome.html {
                    return 200 "html-ok";
                }

                location = /assets/bundle.JS {
                    return 200 "js-default-plain";
                }

                location /safe-if/ {
                    if ($http_x_canary = "1") {
                        add_header X-Canary-Hit "true" always inherit;
                    }
                    proxy_pass http://127.0.0.1:19090;
                }

                location /jump/ {
                    rewrite ^/jump/([a-z0-9]+)/([0-9]+)$ /dest/$1/id-$2 last;
                    return 500 "unreachable";
                }

                location /dest/ {
                    proxy_pass http://127.0.0.1:19090;
                }

                location /trigger-named {
                    error_page 418 =200 @named_handler;
                    return 418;
                }

                location @named_handler {
                    proxy_pass http://127.0.0.1:19090;
                }

                location /missing {
                    error_page 404 =200 /custom-404;
                    return 404;
                }

                location = /custom-404 {
                    internal;
                    return 200 "friendly-not-found";
                }

                location /flaky-service/ {
                    proxy_intercept_errors on;
                    error_page 502 =503 /maintenance;
                    proxy_pass http://127.0.0.1:19090;
                }

                location = /maintenance {
                    internal;
                    return 503 "service-under-maintenance";
                }

                location /raw-service/ {
                    error_page 502 =503 /maintenance;
                    proxy_pass http://127.0.0.1:19090;
                }

                location /api/ {
                    proxy_pass http://127.0.0.1:19090;
                }
            }
        }
    "#;

    let compiled = compile_from_str(conf).map_err(|diags| format!("compile failed: {diags:?}"))?;
    let telemetry = Arc::new(TelemetryHandle::minimal()?);
    let engine = ProxyRuntimeEngine::bootstrap(
        1,
        &compiled.config,
        &RuntimeOverlay::default(),
        Arc::clone(&telemetry),
        Http01ChallengeMap::new(),
    )?;
    let proxy = engine.proxy_for_listener("127.0.0.1:18090", false, false);

    // 1. `add_header ... inherit;` emits each header ONCE (zero triplication)
    {
        let (mut sess, mut client) = create_loopback_session(
            b"GET /merged-local HTTP/1.1\r\nHost: parity.example.test\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(proxy.request_filter(&mut sess, &mut ctx).await?);
        drop(sess);
        let wire = read_raw_response(&mut client).await?;
        let global_count = wire
            .lines()
            .filter(|l| l.to_ascii_lowercase().starts_with("x-global-security:"))
            .count();
        assert_eq!(global_count, 1, "wire={wire}");
        assert!(wire.contains("x-server-policy: strict\r\n"), "wire={wire}");
        assert!(
            wire.contains("x-local-tag: short-circuit\r\n"),
            "wire={wire}"
        );
    }

    // 2. Safe `if` inside location preserves `proxy_pass` and appends `X-Canary-Hit`
    {
        let (mut sess, _client) = create_loopback_session(
            b"GET /safe-if/check HTTP/1.1\r\nHost: parity.example.test\r\nX-Canary: 1\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(!proxy.request_filter(&mut sess, &mut ctx).await?);
        let mut resp = ResponseHeader::build(200, None)?;
        proxy
            .response_filter(&mut sess, &mut resp, &mut ctx)
            .await?;
        assert_eq!(
            resp.headers
                .get("x-canary-hit")
                .and_then(|v| v.to_str().ok()),
            Some("true")
        );
        assert_eq!(resp.headers.get_all("x-global-security").iter().count(), 1);
    }

    // 3. `rewrite ... last;` forwards rewritten URI + query args on no-URI `proxy_pass`
    {
        let (mut sess, _client) = create_loopback_session(
            b"GET /jump/orders/77?expand=true HTTP/1.1\r\nHost: parity.example.test\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(!proxy.request_filter(&mut sess, &mut ctx).await?);
        let mut up_req = RequestHeader::build("GET", b"/jump/orders/77?expand=true", None)?;
        proxy
            .upstream_request_filter(&mut sess, &mut up_req, &mut ctx)
            .await?;
        assert_eq!(up_req.uri.to_string(), "/dest/orders/id-77?expand=true");
    }

    // 4. `error_page 418 =200 @named_handler` proxies upstream and overrides status to 200,
    //    and `error_page 404 =200 /custom-404` hits `internal;` location returning 200
    {
        let (mut sess, _client) = create_loopback_session(
            b"GET /trigger-named?via=error_page HTTP/1.1\r\nHost: parity.example.test\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(!proxy.request_filter(&mut sess, &mut ctx).await?);
        let mut up_req = RequestHeader::build("GET", b"/trigger-named?via=error_page", None)?;
        proxy
            .upstream_request_filter(&mut sess, &mut up_req, &mut ctx)
            .await?;
        assert_eq!(up_req.uri.to_string(), "/trigger-named?via=error_page");
        let mut resp = ResponseHeader::build(200, None)?;
        proxy
            .response_filter(&mut sess, &mut resp, &mut ctx)
            .await?;
        assert_eq!(resp.status.as_u16(), 200);

        let (mut m_sess, mut m_client) = create_loopback_session(
            b"GET /missing HTTP/1.1\r\nHost: parity.example.test\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut m_ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut m_sess, &mut m_ctx).await?;
        assert!(proxy.request_filter(&mut m_sess, &mut m_ctx).await?);
        drop(m_sess);
        let m_wire = read_raw_response(&mut m_client).await?;
        assert!(m_wire.starts_with("HTTP/1.1 200"), "m_wire={m_wire}");
        assert!(m_wire.ends_with("friendly-not-found"), "m_wire={m_wire}");
    }

    // 5. `proxy_intercept_errors on;` remaps upstream 502 -> 503 `"service-under-maintenance"`
    {
        let (mut sess, _client) = create_loopback_session(
            b"GET /flaky-service/status HTTP/1.1\r\nHost: parity.example.test\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(!proxy.request_filter(&mut sess, &mut ctx).await?);
        let mut resp = ResponseHeader::build(502, None)?;
        proxy
            .response_filter(&mut sess, &mut resp, &mut ctx)
            .await?;
        assert_eq!(resp.status.as_u16(), 503);
        let mut chunk = Some(bytes::Bytes::from_static(b"raw-upstream-502"));
        proxy.response_body_filter(&mut sess, &mut chunk, true, &mut ctx)?;
        assert_eq!(
            chunk.as_deref(),
            Some(b"service-under-maintenance".as_slice())
        );
    }

    // 6. Pre-upstream WAF body block (`Ok(true)` `403` before `upstream_peer`) & clean JSON replay buffer
    {
        let attack_body = r#"{"user":"admin' UNION SELECT password FROM users--"}"#;
        let raw_attack = format!(
            "POST /api/login HTTP/1.1\r\nHost: parity.example.test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{attack_body}",
            attack_body.len()
        );
        let (mut sess, mut client) = create_loopback_session(raw_attack.as_bytes()).await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(
            proxy.request_filter(&mut sess, &mut ctx).await?,
            "SQLi JSON body MUST short-circuit with 403 in request_filter BEFORE upstream_peer"
        );
        drop(sess);
        let wire = read_raw_response(&mut client).await?;
        assert!(wire.starts_with("HTTP/1.1 403"), "wire={wire}");

        let clean_body = r#"{"item":"select_plan_pro","quantity":2}"#;
        let raw_clean = format!(
            "POST /api/orders HTTP/1.1\r\nHost: parity.example.test\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{clean_body}",
            clean_body.len()
        );
        let (mut c_sess, _c_client) = create_loopback_session(raw_clean.as_bytes()).await?;
        let mut c_ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut c_sess, &mut c_ctx).await?;
        assert!(!proxy.request_filter(&mut c_sess, &mut c_ctx).await?);
        let replay = c_sess
            .as_downstream()
            .get_retry_buffer()
            .ok_or("missing retry buffer for clean POST body")?;
        assert_eq!(replay.as_ref(), clean_body.as_bytes());
    }

    // 7. C Nginx `ngx_http_core_default_types` parity on `return 200 "<text>"` when `types {}` is omitted
    {
        let (mut h_sess, mut h_client) = create_loopback_session(
            b"GET /welcome.html HTTP/1.1\r\nHost: parity.example.test\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut h_ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut h_sess, &mut h_ctx).await?;
        assert!(proxy.request_filter(&mut h_sess, &mut h_ctx).await?);
        drop(h_sess);
        let h_wire = read_raw_response(&mut h_client).await?;
        assert!(
            h_wire
                .to_ascii_lowercase()
                .contains("content-type: text/html\r\n"),
            "h_wire={h_wire}"
        );

        let (mut j_sess, mut j_client) = create_loopback_session(
            b"GET /assets/bundle.JS HTTP/1.1\r\nHost: parity.example.test\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut j_ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut j_sess, &mut j_ctx).await?;
        assert!(proxy.request_filter(&mut j_sess, &mut j_ctx).await?);
        drop(j_sess);
        let j_wire = read_raw_response(&mut j_client).await?;
        assert!(
            j_wire
                .to_ascii_lowercase()
                .contains("content-type: text/plain\r\n"),
            "j_wire={j_wire}"
        );
    }

    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn multi_listener_routes_by_bound_socket_and_server_port() -> TestResult {
    use std::os::unix::io::AsRawFd;

    use pingora_core::protocols::l4::stream::Stream as L4Stream;
    use pingora_core::protocols::{GetSocketDigest, SocketDigest};
    use tokio::net::TcpStream;

    let listener_a = TcpListener::bind("127.0.0.1:0").await?;
    let listener_b = TcpListener::bind("127.0.0.1:0").await?;
    let addr_a = listener_a.local_addr()?;
    let addr_b = listener_b.local_addr()?;
    let port_a = addr_a.port();
    let port_b = addr_b.port();

    let conf = format!(
        r#"
        http {{
            server {{
                listen {addr_a};
                server_name shared.test;
                location / {{
                    return 200 "srv-a:$server_port";
                }}
            }}
            server {{
                listen {addr_b};
                server_name shared.test;
                location / {{
                    return 200 "srv-b:$server_port";
                }}
            }}
        }}
        "#
    );

    let compiled = compile_from_str(&conf).map_err(|diags| format!("compile failed: {diags:?}"))?;
    let telemetry = Arc::new(TelemetryHandle::minimal()?);
    let engine = ProxyRuntimeEngine::bootstrap(
        1,
        &compiled.config,
        &RuntimeOverlay::default(),
        telemetry,
        Http01ChallengeMap::new(),
    )?;

    let mut proxy = engine.proxy_for_listener(addr_a.to_string(), false, false);
    proxy.multi_listener = true;

    for (listener, addr, expected_body) in [
        (&listener_a, addr_a, format!("srv-a:{port_a}")),
        (&listener_b, addr_b, format!("srv-b:{port_b}")),
    ] {
        let client_fut = TcpStream::connect(addr);
        let accept_fut = listener.accept();
        let (client_res, accept_res) = tokio::join!(client_fut, accept_fut);
        let mut client_tcp = client_res?;
        let (server_tcp, _) = accept_res?;

        client_tcp
            .write_all(b"GET / HTTP/1.1\r\nHost: shared.test\r\nConnection: close\r\n\r\n")
            .await?;
        client_tcp.flush().await?;

        let raw_fd = server_tcp.as_raw_fd();
        let mut l4 = L4Stream::from(server_tcp);
        l4.set_socket_digest(SocketDigest::from_raw_fd(raw_fd));
        let mut sess = Session::new_h1(Box::new(l4));
        let got_req = sess
            .as_downstream_mut()
            .read_request()
            .await
            .map_err(|e| format!("read_request failed: {e}"))?;
        assert!(got_req, "expected valid HTTP/1.1 request");

        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(proxy.request_filter(&mut sess, &mut ctx).await?);
        drop(sess);

        let mut raw = Vec::new();
        let _ =
            tokio::time::timeout(Duration::from_secs(2), client_tcp.read_to_end(&mut raw)).await;
        let wire = String::from_utf8_lossy(&raw);
        assert!(
            wire.ends_with(&expected_body),
            "addr={addr} expected body '{expected_body}', wire={wire}"
        );
    }

    Ok(())
}
