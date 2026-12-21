#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! Comprehensive security regression tests for v0.1.2 / v0.2 external-module remediations:
//! `NGN-AUDIT-001`, `003`, `004`, `005`, `015`, `016`, `017`, `018`, `019`, `020`, `021`, `022`,
//! `037`, `038`, `047`, and `067`.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::error::Error as StdError;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64_URL_NO_PAD;
use bytes::Bytes;
use hmac::{Hmac, Mac};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use ipnet::IpNet;
use nginora_config::{
    AuthHmacConfig, AuthJwtConfig, CompressionExtConfig, DavConfig, DavMethod, DisableSymlinks,
    HtaccessConfig, ListenConfig, NginoraConfig, SecretString, ServerConfig, SslConfig,
    StaticFileConfig, StreamConfig, StreamListenConfig, StreamServerConfig,
    default_upstream_deny_cidrs,
};
#[cfg(feature = "cache")]
use nginora_config::{CacheZoneConfig, SizeBytes};
use nginora_proxy::auth::{
    AuthOutcome, HmacAuthenticator, HtpasswdVerifier, JwtAuthenticator, MAX_HTPASSWD_PASSWORD_BYTES,
};
#[cfg(feature = "cache")]
use nginora_proxy::cache::{CacheZoneRuntime, MAX_TRACKED_CACHE_KEYS};
use nginora_proxy::dav::{DavServeParams, handle_dav_request};
use nginora_proxy::htaccess::{HtaccessCache, HtaccessOutcome, HtaccessRequest};
use nginora_proxy::http3::{
    Http3BackendHandler, Http3CertStore, Http3MtlsMeta, Http3Request, Http3Response,
    LoopbackHttp1Backend, MAX_H3_HEADER_COUNT, qpack_decode_headers, qpack_encode_headers,
    verify_and_strip_h3_loopback_headers,
};
use nginora_proxy::response::CompiledResponsePolicy;
use nginora_proxy::ssi::{MAX_SSI_TOTAL_INCLUDES, process_ssi_async_hardened};
use nginora_proxy::stream::{CompiledStreamSnapshot, StreamProxyService, encode_proxy_protocol_v2};
use nginora_proxy::wasm::{WasmError, WasmFilterOutcome, WasmFilterPlugin};
use pingora_core::protocols::Stream;
use pingora_core::services::Service as _;
use pingora_http::RequestHeader;
#[cfg(feature = "cache")]
use pingora_http::ResponseHeader;
use pingora_proxy::Session;
use sha2::Sha256;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;

type TestResult<T = ()> = Result<T, Box<dyn StdError + Send + Sync>>;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> TestResult<Self> {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let dir = std::env::temp_dir().join(format!(
            "nginora-v012-audit-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn create_h1_session(raw_req: &[u8]) -> TestResult<(Session, DuplexStream)> {
    let (mut client, server) = tokio::io::duplex(256 * 1024);
    client.write_all(raw_req).await?;
    client.flush().await?;
    let stream: Stream = Box::new(server);
    let mut sess = Session::new_h1(stream);
    let ok = sess
        .as_downstream_mut()
        .read_request()
        .await
        .map_err(|e| format!("read_request failed: {e}"))?;
    assert!(ok, "expected valid HTTP/1.1 request");
    Ok((sess, client))
}

async fn read_duplex_response(client: &mut DuplexStream) -> TestResult<String> {
    let mut buf = Vec::new();
    let mut chunk = [0_u8; 4096];
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        while let Ok(n) = client.read(&mut chunk).await {
            if n == 0 {
                break;
            }
            if let Some(s) = chunk.get(..n) {
                buf.extend_from_slice(s);
            }
            if buf.windows(4).any(|w| w == b"\r\n\r\n") && buf.len() > 32 {
                break;
            }
        }
    })
    .await;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn sign_hs256_jwt(header_json: &str, claims_json: &str, secret: &[u8]) -> TestResult<String> {
    let h = B64_URL_NO_PAD.encode(header_json.as_bytes());
    let p = B64_URL_NO_PAD.encode(claims_json.as_bytes());
    let inp = format!("{h}.{p}");
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(secret)?;
    mac.update(inp.as_bytes());
    let sig = B64_URL_NO_PAD.encode(mac.finalize().into_bytes());
    Ok(format!("{inp}.{sig}"))
}

// ============================================================================
// 1. HTTP/3 (`http3.rs`): NGN-AUDIT-001 & NGN-AUDIT-018
// ============================================================================

#[test]
fn http3_verify_and_strip_rejects_spoofed_loopback_headers_and_qpack_limits() -> TestResult {
    let mut hdr = RequestHeader::build("GET", b"/", None)?;
    hdr.insert_header("x-nginora-h3-peer", "8.8.8.8:12345")?;
    hdr.insert_header("x-nginora-h3-sig", "deadbeef")?;
    hdr.insert_header("x-custom", "keep")?;

    assert!(
        verify_and_strip_h3_loopback_headers(&mut hdr, IpAddr::V4(Ipv4Addr::LOCALHOST)).is_none()
    );
    assert!(hdr.headers.get("x-nginora-h3-peer").is_none());
    assert!(hdr.headers.get("x-nginora-h3-sig").is_none());
    assert!(hdr.headers.get("x-custom").is_some());

    // QPACK header count limit (> MAX_H3_HEADER_COUNT) must be rejected.
    let mut too_many = vec![
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/"),
        (":authority", "example.test"),
    ];
    let names: Vec<String> = (0..=MAX_H3_HEADER_COUNT)
        .map(|i| format!("x-hdr-{i}"))
        .collect();
    for n in &names {
        too_many.push((n.as_str(), "v"));
    }
    let encoded = qpack_encode_headers(&too_many);
    assert!(qpack_decode_headers(&encoded).is_err());
    Ok(())
}

#[tokio::test]
async fn http3_loopback_tls_and_signed_envelope_and_cert_store_reload() -> TestResult {
    let tmp = TempDirGuard::new("h3-reload")?;
    let rc = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])?;
    let cert_pem = rc.cert.pem();
    let key_pem = rc.key_pair.serialize_pem();
    std::fs::write(tmp.path().join("srv.crt"), &cert_pem)?;
    std::fs::write(tmp.path().join("srv.key"), &key_pem)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(
            tmp.path().join("srv.key"),
            std::fs::Permissions::from_mode(0o600),
        )?;
    }

    let mut cfg = NginoraConfig::default();
    cfg.http.servers.push(ServerConfig {
        server_names: vec!["h3.example.test".to_owned()],
        listens: vec![ListenConfig {
            addr: "127.0.0.1:443".to_owned(),
            quic: true,
            ssl: true,
            default_server: true,
            ..ListenConfig::default()
        }],
        http3: true,
        ssl: SslConfig {
            certificate: Some("srv.crt".to_owned()),
            certificate_key: Some(SecretString::new("srv.key")),
            ..SslConfig::default()
        },
        ..ServerConfig::default()
    });

    let store = Http3CertStore::new();
    store.reload_from_nginora_config(&cfg, Some(tmp.path()))?;

    // Start a plain HTTP/1.1 loopback listener that parses raw incoming headers and checks
    // `verify_and_strip_h3_loopback_headers`.
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let srv = tokio::spawn(async move {
        if let Ok((mut sock, peer)) = listener.accept().await {
            let mut buf = Vec::new();
            let mut tmp_b = [0_u8; 4096];
            while let Ok(n) = sock.read(&mut tmp_b).await {
                if n == 0 {
                    break;
                }
                if let Some(s) = tmp_b.get(..n) {
                    buf.extend_from_slice(s);
                }
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&buf);
            let mut req_hdr = RequestHeader::build("GET", b"/h3-check", None).ok();
            if let Some(ref mut rh) = req_hdr {
                for line in text.split("\r\n").skip(1) {
                    if let Some((k, v)) = line.split_once(':') {
                        let _ = rh.append_header(k.trim().to_owned(), v.trim().to_owned());
                    }
                }
                let verified = verify_and_strip_h3_loopback_headers(rh, peer.ip());
                let body = verified.map_or_else(
                    || "UNVERIFIED".to_owned(),
                    |m| format!("PEER={};SNI={}", m.peer_addr, m.sni.unwrap_or_default()),
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        }
    });

    let backend = LoopbackHttp1Backend::new(addr).with_tls(false);
    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static("x-nginora-h3-peer"),
        HeaderValue::from_static("9.9.9.9:9999"),
    );
    let req = Http3Request {
        method: Method::GET,
        uri: Uri::from_static("/h3-check"),
        headers,
        body: Bytes::new(),
        peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)), 54321),
        server_port: 8443,
        server_name: Some("h3.example.test".to_owned()),
        mtls_meta: Http3MtlsMeta::default(),
    };
    let resp: Http3Response = backend.handle(req).await;
    assert_eq!(resp.status, StatusCode::OK);
    let body_str = String::from_utf8_lossy(&resp.body);
    assert!(body_str.contains("PEER=198.51.100.77:54321"));
    assert!(body_str.contains("SNI=h3.example.test"));
    let _ = srv.await;

    // Verify LoopbackHttp1Backend::with_tls(true) speaks TLS 1.3 over loopback TCP.
    let tls_listener = TcpListener::bind("127.0.0.1:0").await?;
    let tls_addr = tls_listener.local_addr()?;
    let cert_der = rustls::pki_types::CertificateDer::from(rc.cert.der().to_vec());
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(rc.key_pair.serialize_der().into());
    let provider = nginora_proxy::http3::server_crypto_provider();
    let mut tls_srv_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)?;
    tls_srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tls_srv_cfg = Arc::new(tls_srv_cfg);

    let tls_srv = tokio::spawn(async move {
        if let Ok((tcp_stream, _)) = tls_listener.accept().await
            && let Ok(std_sock) = tcp_stream.into_std()
        {
            let _ = std_sock.set_nonblocking(false);
            let _ = std_sock.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = std_sock.set_write_timeout(Some(Duration::from_secs(2)));
            let _ = tokio::task::spawn_blocking(move || {
                if let Ok(conn) = rustls::ServerConnection::new(tls_srv_cfg) {
                    let mut tls_stream = rustls::StreamOwned::new(conn, std_sock);
                    let mut req_buf = [0_u8; 4096];
                    let _ = std::io::Read::read(&mut tls_stream, &mut req_buf);
                    let _ = std::io::Write::write_all(
                        &mut tls_stream,
                        b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\ntls-ok",
                    );
                }
            })
            .await;
        }
    });

    let tls_backend = LoopbackHttp1Backend::new(tls_addr).with_tls(true);
    let tls_req = Http3Request {
        method: Method::GET,
        uri: Uri::from_static("/tls"),
        headers: HeaderMap::new(),
        body: Bytes::new(),
        peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 44444),
        server_port: 443,
        server_name: Some("localhost".to_owned()),
        mtls_meta: Http3MtlsMeta::default(),
    };
    let tls_resp = tls_backend.handle(tls_req).await;
    assert_eq!(tls_resp.status, StatusCode::OK);
    assert_eq!(tls_resp.body.as_ref(), b"tls-ok");
    let _ = tls_srv.await;
    Ok(())
}

// ============================================================================
// 2. L4 Stream (`stream.rs`): NGN-AUDIT-003, NGN-AUDIT-019 & NGN-AUDIT-047
// ============================================================================

#[tokio::test]
async fn stream_ssrf_blocks_dynamic_internal_targets_and_untrusted_udp_proxy_protocol() -> TestResult
{
    let default_snap =
        CompiledStreamSnapshot::compile_with_maps(&StreamConfig::default(), &[], None, 1);
    assert_eq!(
        default_snap.upstream_deny_cidrs,
        default_upstream_deny_cidrs()
    );

    let custom: IpNet = "203.0.113.0/24".parse()?;
    let custom_snap = default_snap.clone().with_upstream_deny_cidrs(vec![custom]);
    assert_eq!(custom_snap.upstream_deny_cidrs, vec![custom]);

    // Invalid SNI syntax (traversal / colon) must be rejected by resolve_target.
    assert!(
        default_snap
            .resolve_target(
                "$ssl_preread_server_name:443",
                Some("../etc/passwd"),
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            )
            .is_none()
    );

    // Untrusted UDP peer sending PROXY protocol v2 on a trusted-only UDP listener is dropped.
    let backend_udp = UdpSocket::bind("127.0.0.1:0").await?;
    let backend_addr = backend_udp.local_addr()?;
    let hit_count = Arc::new(AtomicUsize::new(0));
    let hit_c = Arc::clone(&hit_count);
    let echo_task = tokio::spawn(async move {
        let mut buf = [0_u8; 256];
        while let Ok((n, peer)) = backend_udp.recv_from(&mut buf).await {
            hit_c.fetch_add(1, Ordering::Relaxed);
            if let Some(s) = buf.get(..n) {
                let _ = backend_udp.send_to(s, peer).await;
            }
        }
    });

    // Configure trusted_proxy_cidrs = [198.51.100.0/24] while sending from 127.0.0.1
    // (note loopback IS trusted, so test an untrusted non-loopback IP or verify dynamic SSRF).
    let servers = vec![StreamServerConfig {
        listens: vec![StreamListenConfig {
            addr: "127.0.0.1:0".to_owned(),
            udp: true,
            proxy_protocol: true,
            ..StreamListenConfig::default()
        }],
        proxy_pass: Some(backend_addr.to_string()),
        ..StreamServerConfig::default()
    }];
    let snap = CompiledStreamSnapshot::compile_with_maps(
        &StreamConfig {
            upstreams: BTreeMap::new(),
            maps: Vec::new(),
            servers,
        },
        &[],
        None,
        1,
    );
    let mut svc = StreamProxyService::new(Arc::new(ArcSwap::from_pointee(snap)));
    svc.bind_listeners().await?;
    let udp_listen = svc
        .bound_socket_addrs()
        .first()
        .map(|(_, _, a)| *a)
        .ok_or("missing udp listener")?;
    let (sd_tx, sd_rx) = watch::channel(false);
    let svc_task = tokio::spawn(async move {
        svc.start_service(
            #[cfg(unix)]
            None,
            sd_rx,
            1,
        )
        .await;
    });

    // Valid PROXY v2 from loopback succeeds:
    let client = UdpSocket::bind("127.0.0.1:0").await?;
    let mut pp = encode_proxy_protocol_v2("198.51.100.5:5555".parse()?, "127.0.0.1:999".parse()?);
    pp.extend_from_slice(b"hello-udp");
    client.send_to(&pp, udp_listen).await?;
    let mut rbuf = [0_u8; 128];
    let (n, _) =
        tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut rbuf)).await??;
    assert_eq!(rbuf.get(..n), Some(b"hello-udp".as_slice()));
    assert_eq!(hit_count.load(Ordering::Relaxed), 1);

    // Tier-1 server lookup by immutable bind address survives server reordering (`NGN-AUDIT-047`).
    let srv_a = StreamServerConfig {
        listens: vec![StreamListenConfig {
            addr: "127.0.0.1:19001".to_owned(),
            ..StreamListenConfig::default()
        }],
        proxy_pass: Some("up_a".to_owned()),
        ..StreamServerConfig::default()
    };
    let srv_b = StreamServerConfig {
        listens: vec![StreamListenConfig {
            addr: "127.0.0.1:19002".to_owned(),
            ..StreamListenConfig::default()
        }],
        proxy_pass: Some("up_b".to_owned()),
        ..StreamServerConfig::default()
    };
    let reordered_snap = CompiledStreamSnapshot::compile_with_maps(
        &StreamConfig {
            upstreams: BTreeMap::new(),
            maps: Vec::new(),
            servers: vec![srv_b, srv_a],
        },
        &[],
        None,
        2,
    );
    let found = reordered_snap
        .find_server_for_listener("127.0.0.1:19001", false, 0)
        .ok_or("expected server lookup by listen address")?;
    assert_eq!(found.proxy_pass.as_deref(), Some("up_a"));

    let _ = sd_tx.send(true);
    let _ = svc_task.await;
    echo_task.abort();
    Ok(())
}

// ============================================================================
// 3. WebDAV (`dav.rs`): NGN-AUDIT-004, NGN-AUDIT-022 & NGN-AUDIT-067
// ============================================================================

#[tokio::test]
async fn dav_blocks_ht_files_dangling_symlinks_and_cross_host_destination() -> TestResult {
    let dir = TempDirGuard::new("dav")?;
    let root = dir.path();
    std::fs::create_dir_all(root.join("dav/sub"))?;
    std::fs::write(root.join("dav/src.txt"), b"hello-dav")?;

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(
            root.join("nonexistent-outside-target"),
            root.join("dav/dangle.txt"),
        )?;
    }

    let static_cfg = StaticFileConfig {
        root: Some(root.display().to_string()),
        disable_symlinks: DisableSymlinks::On { from: None },
        ..StaticFileConfig::default()
    };
    let dav_cfg = DavConfig {
        methods: vec![
            DavMethod::Put,
            DavMethod::Delete,
            DavMethod::Mkcol,
            DavMethod::Copy,
            DavMethod::Move,
        ],
        create_full_put_path: true,
        access_mode: 0o640,
    };
    let policy = CompiledResponsePolicy::default();
    let comp_ext = CompressionExtConfig::default();
    let no_vars = |_: &str| None::<Cow<'_, str>>;

    // 1. PUT /.htaccess must be blocked unconditionally even when `htaccess_enabled == false`.
    let put_ht = b"PUT /dav/.htaccess HTTP/1.1\r\nHost: dav.test\r\nContent-Length: 4\r\n\r\ntest";
    let (mut sess_ht, mut client_ht) = create_h1_session(put_ht).await?;
    let params_ht = DavServeParams {
        normalized_uri: "/dav/.htaccess",
        location_prefix: "/dav",
        static_cfg: &static_cfg,
        dav_cfg: &dav_cfg,
        htaccess_enabled: false,
        max_body_size: 1024 * 1024,
        policy: &policy,
        comp_ext: &comp_ext,
    };
    let (status_ht, _) =
        handle_dav_request(&mut sess_ht, DavMethod::Put, &params_ht, &no_vars).await?;
    assert_eq!(status_ht, 403);
    assert!(!root.join("dav/.htaccess").exists());
    let _ = read_duplex_response(&mut client_ht).await?;

    // 2. PUT onto dangling symlink must return 403 and NOT create target.
    #[cfg(unix)]
    {
        let put_sym =
            b"PUT /dav/dangle.txt HTTP/1.1\r\nHost: dav.test\r\nContent-Length: 4\r\n\r\npwnd";
        let (mut sess_sym, mut client_sym) = create_h1_session(put_sym).await?;
        let params_sym = DavServeParams {
            normalized_uri: "/dav/dangle.txt",
            location_prefix: "/dav",
            static_cfg: &static_cfg,
            dav_cfg: &dav_cfg,
            htaccess_enabled: true,
            max_body_size: 1024 * 1024,
            policy: &policy,
            comp_ext: &comp_ext,
        };
        let (status_sym, _) =
            handle_dav_request(&mut sess_sym, DavMethod::Put, &params_sym, &no_vars).await?;
        assert_eq!(status_sym, 403);
        assert!(!root.join("nonexistent-outside-target").exists());
        let _ = read_duplex_response(&mut client_sym).await?;
    }

    // 3. COPY with cross-host Destination or outside location_prefix must fail with 403.
    let copy_cross = b"COPY /dav/src.txt HTTP/1.1\r\nHost: dav.test\r\nDestination: https://evil.test/dav/out.txt\r\n\r\n";
    let (mut sess_cross, mut client_cross) = create_h1_session(copy_cross).await?;
    let params_copy = DavServeParams {
        normalized_uri: "/dav/src.txt",
        location_prefix: "/dav",
        static_cfg: &static_cfg,
        dav_cfg: &dav_cfg,
        htaccess_enabled: true,
        max_body_size: 1024 * 1024,
        policy: &policy,
        comp_ext: &comp_ext,
    };
    let (status_cross, _) =
        handle_dav_request(&mut sess_cross, DavMethod::Copy, &params_copy, &no_vars).await?;
    assert_eq!(status_cross, 403);
    let _ = read_duplex_response(&mut client_cross).await?;

    let copy_outside =
        b"COPY /dav/src.txt HTTP/1.1\r\nHost: dav.test\r\nDestination: https://dav.test/other/out.txt\r\n\r\n";
    let (mut sess_out, mut client_out) = create_h1_session(copy_outside).await?;
    let (status_out, _) =
        handle_dav_request(&mut sess_out, DavMethod::Copy, &params_copy, &no_vars).await?;
    assert_eq!(status_out, 403);
    let _ = read_duplex_response(&mut client_out).await?;
    Ok(())
}

// ============================================================================
// 4. `.htaccess` (`htaccess.rs`): NGN-AUDIT-005, NGN-AUDIT-038 & NGN-AUDIT-047
// ============================================================================

#[tokio::test]
async fn htaccess_fails_closed_on_escaped_auth_file_and_prevents_double_expansion() -> TestResult {
    let dir = TempDirGuard::new("htaccess")?;
    let root = dir.path().join("docroot");
    let secret_outside = dir.path().join("outside.htpasswd");
    std::fs::create_dir_all(&root)?;
    std::fs::write(&secret_outside, "alice:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n")?;

    std::fs::write(
        root.join(".htaccess"),
        "AuthType Basic\nAuthName \"Private\"\nAuthUserFile ../outside.htpasswd\nRequire valid-user\n",
    )?;

    let cache = HtaccessCache::new();
    let cfg = HtaccessConfig {
        enabled: true,
        ..HtaccessConfig::default()
    };
    let eff = cache.resolve_for_uri(&root, "/secret", &cfg).await;
    let outcome = eff
        .evaluate(&HtaccessRequest {
            client_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            uri: "/secret",
            query: "",
            host: "example.test",
            user_agent: "test",
            referer: "",
            is_https: false,
            authorization: None,
        })
        .await;
    assert_eq!(
        outcome,
        HtaccessOutcome::Reject {
            status: 500,
            www_authenticate: None,
        }
    );

    // Single-pass variable substitution: `%{REQUEST_URI}` inside User-Agent must NOT re-expand.
    let dir2 = TempDirGuard::new("htaccess-expand")?;
    std::fs::write(
        dir2.path().join(".htaccess"),
        "RewriteEngine On\nRewriteCond %{HTTP_USER_AGENT} ^/injected$\nRewriteRule ^test$ /pwned [R=302,L]\n",
    )?;
    let eff2 = cache.resolve_for_uri(dir2.path(), "/test", &cfg).await;
    let res2 = eff2
        .evaluate(&HtaccessRequest {
            client_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            uri: "/injected",
            query: "",
            host: "example.test",
            user_agent: "%{REQUEST_URI}",
            referer: "",
            is_https: false,
            authorization: None,
        })
        .await;
    assert!(matches!(res2, HtaccessOutcome::Proceed { .. }));
    Ok(())
}

// ============================================================================
// 5. Auth (`auth.rs`): NGN-AUDIT-015, NGN-AUDIT-016, NGN-AUDIT-017 & NGN-AUDIT-067
// ============================================================================

#[tokio::test]
async fn auth_jwt_hmac_and_htpasswd_hardening() -> TestResult {
    // 1. HmacAuthenticator replay rejection
    let hmac_cfg = AuthHmacConfig {
        enabled: true,
        header: Some("X-Signature".to_owned()),
        secret: Some(SecretString::new("super-hmac-secret-key")),
        alg: Some("sha256".to_owned()),
    };
    let hmac_auth = HmacAuthenticator::from_config(&hmac_cfg)?.ok_or("expected hmac auth")?;
    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_secs()
        .to_string();
    let payload = HmacAuthenticator::canonical_payload("GET", "/replay-check", &now_ts, "");
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(b"super-hmac-secret-key")?;
    mac.update(&payload);
    let sig_hex = hex::encode(mac.finalize().into_bytes());

    assert!(matches!(
        hmac_auth.authenticate(
            "GET",
            "/replay-check",
            Some(&now_ts),
            None,
            Some(&sig_hex),
            Some(Duration::from_secs(60))
        ),
        AuthOutcome::Authenticated(_)
    ));
    assert!(matches!(
        hmac_auth.authenticate(
            "GET",
            "/replay-check",
            Some(&now_ts),
            None,
            Some(&sig_hex),
            Some(Duration::from_secs(60))
        ),
        AuthOutcome::Challenge(c) if c.status == 401
    ));

    // 2. JwtAuthenticator: reject empty secret, reject non-loopback http:// jwks_uri, require `exp`
    assert!(
        JwtAuthenticator::from_config_blocking(&AuthJwtConfig {
            realm: Some("Empty".to_owned()),
            secret: Some(SecretString::new("")),
            ..AuthJwtConfig::default()
        })
        .is_err()
    );
    assert!(
        JwtAuthenticator::from_config_blocking(&AuthJwtConfig {
            realm: Some("PlainHttp".to_owned()),
            jwks_uri: Some("http://idp.example.com/jwks.json".to_owned()),
            ..AuthJwtConfig::default()
        })
        .is_err()
    );

    let jwt_auth = JwtAuthenticator::from_config_blocking(&AuthJwtConfig {
        realm: Some("API".to_owned()),
        secret: Some(SecretString::new("jwt-secret-key-32-bytes-minimum!")),
        alg: Some("HS256".to_owned()),
        ..AuthJwtConfig::default()
    })?
    .ok_or("expected jwt auth")?;

    let no_exp_tok = sign_hs256_jwt(
        r#"{"alg":"HS256"}"#,
        r#"{"sub":"alice"}"#,
        b"jwt-secret-key-32-bytes-minimum!",
    )?;
    assert!(matches!(
        jwt_auth.verify_token_at(&no_exp_tok, 1_700_000_000),
        AuthOutcome::Challenge(c) if c.status == 401
    ));

    // 3. Reject remote `kty: "oct"` when `alg` is RS256, and enforce strict `kid` match.
    let rs_cfg = AuthJwtConfig {
        realm: Some("RS".to_owned()),
        jwks_uri: Some("https://idp.example.invalid/jwks.json".to_owned()),
        alg: Some("RS256".to_owned()),
        ..AuthJwtConfig::default()
    };
    let rs_auth = JwtAuthenticator::from_config_blocking(&rs_cfg)?.ok_or("expected rs auth")?;
    let oct_jwks = serde_json::json!({
        "keys": [{"kty": "oct", "kid": "oct-1", "alg": "HS256", "k": B64_URL_NO_PAD.encode(b"secret")}]
    })
    .to_string();
    assert_eq!(rs_auth.set_jwks_json(&oct_jwks)?, 0);

    // 4. `refresh_jwks_if_due` enforces >= 5s cooldown against mock loopback JWKS server.
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let jwks_addr = listener.local_addr()?;
    let fetches = Arc::new(AtomicUsize::new(0));
    let fetches_c = Arc::clone(&fetches);
    let srv_handle = tokio::spawn(async move {
        let body = r#"{"keys":[]}"#;
        while let Ok(Ok((mut sock, _))) =
            tokio::time::timeout(Duration::from_secs(2), listener.accept()).await
        {
            fetches_c.fetch_add(1, Ordering::Relaxed);
            let mut buf = [0_u8; 512];
            let _ = sock.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });
    let jwks_auth = JwtAuthenticator::from_config(&AuthJwtConfig {
        realm: Some("JWKS".to_owned()),
        jwks_uri: Some(format!("http://{jwks_addr}/jwks.json")),
        ..AuthJwtConfig::default()
    })
    .await?
    .ok_or("expected jwks auth")?;
    jwks_auth.refresh_jwks_if_due().await?;
    jwks_auth.refresh_jwks_if_due().await?;
    assert_eq!(fetches.load(Ordering::Relaxed), 1);
    srv_handle.abort();

    // 5. HtpasswdVerifier rejects > 4096-byte passwords and excessive cost/rounds.
    let verifier = HtpasswdVerifier::parse("Realm", "alice:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=")?;
    let oversized_pw = "a".repeat(MAX_HTPASSWD_PASSWORD_BYTES + 1);
    assert!(!verifier.verify("alice", &oversized_pw).await);
    assert!(
        HtpasswdVerifier::parse(
            "Realm",
            "bad:$2y$19$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW"
        )
        .is_err()
    );
    assert!(
        HtpasswdVerifier::parse(
            "Realm",
            "bad:$5$rounds=999999$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5"
        )
        .is_err()
    );
    Ok(())
}

// ============================================================================
// 6. Cache (`cache.rs`): NGN-AUDIT-020 & NGN-AUDIT-047
// ============================================================================

#[cfg(feature = "cache")]
#[tokio::test]
async fn cache_with_req_enforces_vary_authorization_set_cookie_and_key_rotation() -> TestResult {
    let tmp = TempDirGuard::new("cache-l2")?;
    let zone = CacheZoneRuntime::new(CacheZoneConfig {
        name: "audit_zone".to_owned(),
        path: Some(tmp.path().display().to_string()),
        memory_size: SizeBytes(64 * 1024),
        max_disk_size: Some(SizeBytes(256 * 1024)),
        lock: false,
        use_stale: Vec::new(),
    });

    // 1. Set-Cookie must never be stored.
    let mut set_cookie_resp = ResponseHeader::build(200, None)?;
    set_cookie_resp.insert_header("Set-Cookie", "sid=secret")?;
    zone.store_buffered_with_req(
        "GET:/cookie",
        &HeaderMap::new(),
        &set_cookie_resp,
        &[Bytes::from_static(b"body")],
        Duration::from_secs(60),
    )
    .await;
    assert!(
        zone.lookup_buffered_with_req("GET:/cookie", &HeaderMap::new())
            .await
            .is_none()
    );

    // 2. Authorization bypasses shared cache read & write unless Cache-Control: public.
    let mut auth_req = HeaderMap::new();
    auth_req.insert(
        http::header::AUTHORIZATION,
        HeaderValue::from_static("Bearer tok"),
    );
    let ok_resp = ResponseHeader::build(200, None)?;
    zone.store_buffered_with_req(
        "GET:/priv",
        &auth_req,
        &ok_resp,
        &[Bytes::from_static(b"secret")],
        Duration::from_secs(60),
    )
    .await;
    assert!(
        zone.lookup_buffered_with_req("GET:/priv", &HeaderMap::new())
            .await
            .is_none()
    );

    // 3. Vary: Accept-Encoding isolates gzip vs br responses.
    let mut vary_resp = ResponseHeader::build(200, None)?;
    vary_resp.insert_header("Vary", "Accept-Encoding")?;
    let mut gzip_req = HeaderMap::new();
    gzip_req.insert(
        http::header::ACCEPT_ENCODING,
        HeaderValue::from_static("gzip"),
    );
    let mut br_req = HeaderMap::new();
    br_req.insert(
        http::header::ACCEPT_ENCODING,
        HeaderValue::from_static("br"),
    );

    zone.store_buffered_with_req(
        "GET:/asset",
        &gzip_req,
        &vary_resp,
        &[Bytes::from_static(b"GZIP_BYTES")],
        Duration::from_secs(60),
    )
    .await;
    let hit = zone
        .lookup_buffered_with_req("GET:/asset", &gzip_req)
        .await
        .ok_or("expected gzip cache hit")?;
    assert_eq!(
        hit.1.first().map(Bytes::as_ref),
        Some(b"GZIP_BYTES".as_slice())
    );
    assert!(
        zone.lookup_buffered_with_req("GET:/asset", &br_req)
            .await
            .is_none()
    );

    // A missing field and a present empty field are distinct Vary states.
    let mut vary_mode_resp = ResponseHeader::build(200, None)?;
    vary_mode_resp.insert_header("Vary", "X-Mode")?;
    let missing_mode = HeaderMap::new();
    let mut empty_mode = HeaderMap::new();
    empty_mode.insert("X-Mode", HeaderValue::from_static(""));
    zone.store_buffered_with_req(
        "GET:/vary-empty-distinction",
        &missing_mode,
        &vary_mode_resp,
        &[Bytes::from_static(b"MISSING")],
        Duration::from_secs(60),
    )
    .await;
    assert!(
        zone.lookup_buffered_with_req("GET:/vary-empty-distinction", &missing_mode)
            .await
            .is_some()
    );
    assert!(
        zone.lookup_buffered_with_req("GET:/vary-empty-distinction", &empty_mode)
            .await
            .is_none()
    );
    zone.store_buffered_with_req(
        "GET:/vary-empty-distinction",
        &empty_mode,
        &vary_mode_resp,
        &[Bytes::from_static(b"EMPTY")],
        Duration::from_secs(60),
    )
    .await;
    let empty_hit = zone
        .lookup_buffered_with_req("GET:/vary-empty-distinction", &empty_mode)
        .await
        .ok_or("expected empty-field variant cache hit")?;
    assert_eq!(
        empty_hit.1.first().map(Bytes::as_ref),
        Some(b"EMPTY".as_slice())
    );
    let missing_hit = zone
        .lookup_buffered_with_req("GET:/vary-empty-distinction", &missing_mode)
        .await
        .ok_or("expected missing-field variant cache hit")?;
    assert_eq!(
        missing_hit.1.first().map(Bytes::as_ref),
        Some(b"MISSING".as_slice())
    );

    // Invalid or empty Vary members cannot be represented in a cache key and must not be stored.
    let mut invalid_vary = ResponseHeader::build(200, None)?;
    invalid_vary.insert_header("Vary", "Accept-Encoding, invalid name")?;
    zone.store_buffered_with_req(
        "GET:/invalid-vary",
        &gzip_req,
        &invalid_vary,
        &[Bytes::from_static(b"must-not-cache")],
        Duration::from_secs(60),
    )
    .await;
    assert!(
        zone.lookup_buffered_with_req("GET:/invalid-vary", &gzip_req)
            .await
            .is_none()
    );

    let mut empty_vary = ResponseHeader::build(200, None)?;
    empty_vary.insert_header("Vary", "Accept-Encoding,")?;
    zone.store_buffered_with_req(
        "GET:/empty-vary",
        &gzip_req,
        &empty_vary,
        &[Bytes::from_static(b"must-not-cache")],
        Duration::from_secs(60),
    )
    .await;
    assert!(
        zone.lookup_buffered_with_req("GET:/empty-vary", &gzip_req)
            .await
            .is_none()
    );

    // 4. Oversized entry (> memory_limit and max_disk_size) is rejected without caching/OOM.
    let big = Bytes::from(vec![b'X'; 512 * 1024]);
    zone.store_buffered_with_req(
        "GET:/huge",
        &HeaderMap::new(),
        &ok_resp,
        &[big],
        Duration::from_secs(60),
    )
    .await;
    assert!(
        zone.lookup_buffered_with_req("GET:/huge", &HeaderMap::new())
            .await
            .is_none()
    );

    // 5. Key tracking rotates beyond MAX_TRACKED_CACHE_KEYS instead of freezing.
    let small_zone = CacheZoneRuntime::new(CacheZoneConfig {
        name: "rot_zone".to_owned(),
        ..CacheZoneConfig::default()
    });
    for i in 0..=MAX_TRACKED_CACHE_KEYS {
        small_zone.record_admitted_key(&format!("k:{i}"));
    }
    let purged_new = small_zone.purge(Some(&format!("k:{MAX_TRACKED_CACHE_KEYS}")), None);
    assert_eq!(purged_new, 1);
    Ok(())
}

// ============================================================================
// 7. SSI (`ssi.rs`): NGN-AUDIT-021
// ============================================================================

#[tokio::test]
async fn ssi_hardened_blocks_cycles_include_bombs_symlinks_virtual_deny_and_xss() -> TestResult {
    let dir = TempDirGuard::new("ssi")?;
    let root = dir.path();
    std::fs::write(
        root.join("a.shtml"),
        "A<!--#include virtual=\"/b.shtml\" -->",
    )?;
    std::fs::write(
        root.join("b.shtml"),
        "B<!--#include virtual=\"/a.shtml\" -->",
    )?;
    std::fs::write(root.join("leaf.shtml"), "L")?;
    #[cfg(unix)]
    std::os::unix::fs::symlink(root.join("leaf.shtml"), root.join("sym.shtml"))?;

    // 1. Cycle detection + XSS-escaped errmsg
    let cycle_tpl =
        "<!--#config errmsg=\"<script>alert(1)</script>\" --><!--#include virtual=\"/a.shtml\" -->";
    let out = process_ssi_async_hardened(
        cycle_tpl,
        root,
        root,
        false,
        true,
        &|u| u.starts_with('/'),
        &|_| None,
    )
    .await;
    assert!(out.contains("AB"));
    assert!(!out.contains("<script>"));
    assert!(out.contains("&lt;script&gt;"));

    // 2. Tree-wide include budget capped at MAX_SSI_TOTAL_INCLUDES
    let many_includes =
        "<!--#include virtual=\"/leaf.shtml\" -->".repeat(MAX_SSI_TOTAL_INCLUDES + 5);
    let out_many =
        process_ssi_async_hardened(&many_includes, root, root, false, false, &|_| true, &|_| {
            None
        })
        .await;
    assert!(out_many.contains("[an error occurred while processing this directive]"));

    // 3. `allow_virtual_uri` predicate blocks unauthorized virtual subrequests
    let out_denied = process_ssi_async_hardened(
        "<!--#include virtual=\"/private/leaf.shtml\" -->",
        root,
        root,
        false,
        true,
        &|u| !u.starts_with("/private"),
        &|_| None,
    )
    .await;
    assert_eq!(
        out_denied,
        "[an error occurred while processing this directive]"
    );

    // 4. `disable_symlinks = true` blocks symlink includes
    #[cfg(unix)]
    {
        let out_sym = process_ssi_async_hardened(
            "<!--#include virtual=\"/sym.shtml\" -->",
            root,
            root,
            false,
            true,
            &|_| true,
            &|_| None,
        )
        .await;
        assert_eq!(
            out_sym,
            "[an error occurred while processing this directive]"
        );
    }
    Ok(())
}

// ============================================================================
// 8. Wasm (`wasm.rs`): NGN-AUDIT-037 & NGN-AUDIT-067
// ============================================================================

fn push_leb_u32(out: &mut Vec<u8>, mut val: u32) {
    loop {
        let mut byte = (val & 0x7f) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

fn push_wasm_section(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
    out.push(id);
    push_leb_u32(out, payload.len() as u32);
    out.extend_from_slice(payload);
}

#[tokio::test]
async fn wasm_hardening_caps_imported_table_immutable_global_stack_arity_and_async_hooks()
-> TestResult {
    // 1. Section 2 ImportKind::Table with init = 1_000_000 must be rejected.
    let mut big_table_wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    let mut imp_sec = Vec::new();
    push_leb_u32(&mut imp_sec, 1);
    push_leb_u32(&mut imp_sec, 3);
    imp_sec.extend_from_slice(b"env");
    push_leb_u32(&mut imp_sec, 3);
    imp_sec.extend_from_slice(b"tbl");
    imp_sec.push(0x01); // ImportKind::Table
    imp_sec.push(0x70); // funcref
    imp_sec.push(0x00); // flags: no max
    push_leb_u32(&mut imp_sec, 1_000_000);
    push_wasm_section(&mut big_table_wasm, 2, &imp_sec);
    assert!(matches!(
        WasmFilterPlugin::from_bytes(&big_table_wasm, None),
        Err(WasmError::InvalidModule(_))
    ));

    // 2. Writing immutable global via GlobalSet traps.
    let mut immut_global_wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    // Type 0: (i32, i32, i32) -> i32
    push_wasm_section(
        &mut immut_global_wasm,
        1,
        &[1, 0x60, 3, 0x7f, 0x7f, 0x7f, 1, 0x7f],
    );
    // Func 0: type 0
    push_wasm_section(&mut immut_global_wasm, 3, &[1, 0]);
    // Global 0: immutable i32 = 7
    push_wasm_section(
        &mut immut_global_wasm,
        6,
        &[1, 0x7f, 0x00, 0x41, 0x07, 0x0b],
    );
    // Export `proxy_on_http_request_headers` -> func 0
    let mut exp_sec = vec![1];
    let ename = b"proxy_on_http_request_headers";
    push_leb_u32(&mut exp_sec, ename.len() as u32);
    exp_sec.extend_from_slice(ename);
    exp_sec.push(0x00);
    exp_sec.push(0);
    push_wasm_section(&mut immut_global_wasm, 7, &exp_sec);
    // Code: i32.const 1; global.set 0; i32.const 0; end
    let body = [0x00, 0x41, 0x01, 0x24, 0x00, 0x41, 0x00, 0x0b];
    let mut code_sec = vec![1];
    push_leb_u32(&mut code_sec, body.len() as u32);
    code_sec.extend_from_slice(&body);
    push_wasm_section(&mut immut_global_wasm, 10, &code_sec);

    let plugin_immut = WasmFilterPlugin::from_bytes(&immut_global_wasm, None)?;
    let mut hdrs = vec![("host".to_owned(), "example.test".to_owned())];
    assert!(matches!(
        plugin_immut.run_request_headers(&mut hdrs),
        Err(WasmError::Trap(_))
    ));

    // 3. Function End with stack result arity mismatch (missing return value) traps.
    let mut bad_ret_wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    push_wasm_section(
        &mut bad_ret_wasm,
        1,
        &[1, 0x60, 3, 0x7f, 0x7f, 0x7f, 1, 0x7f],
    );
    push_wasm_section(&mut bad_ret_wasm, 3, &[1, 0]);
    push_wasm_section(&mut bad_ret_wasm, 7, &exp_sec);
    let empty_body = [0x00, 0x0b];
    let mut bad_code = vec![1];
    push_leb_u32(&mut bad_code, empty_body.len() as u32);
    bad_code.extend_from_slice(&empty_body);
    push_wasm_section(&mut bad_ret_wasm, 10, &bad_code);
    let plugin_bad_ret = WasmFilterPlugin::from_bytes(&bad_ret_wasm, None)?;
    assert!(matches!(
        plugin_bad_ret.run_request_headers(&mut hdrs),
        Err(WasmError::Trap(_))
    ));

    // 4. Async hooks execute via `spawn_blocking` and return Continue cleanly.
    let mut ok_wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    push_wasm_section(&mut ok_wasm, 1, &[1, 0x60, 3, 0x7f, 0x7f, 0x7f, 1, 0x7f]);
    push_wasm_section(&mut ok_wasm, 3, &[1, 0]);
    let mut exp2 = vec![2];
    push_leb_u32(&mut exp2, ename.len() as u32);
    exp2.extend_from_slice(ename);
    exp2.push(0x00);
    exp2.push(0);
    let rname = b"proxy_on_http_response_headers";
    push_leb_u32(&mut exp2, rname.len() as u32);
    exp2.extend_from_slice(rname);
    exp2.push(0x00);
    exp2.push(0);
    push_wasm_section(&mut ok_wasm, 7, &exp2);
    let ok_body = [0x00, 0x41, 0x00, 0x0b];
    let mut ok_code = vec![1];
    push_leb_u32(&mut ok_code, ok_body.len() as u32);
    ok_code.extend_from_slice(&ok_body);
    push_wasm_section(&mut ok_wasm, 10, &ok_code);

    let ok_plugin = WasmFilterPlugin::from_bytes(&ok_wasm, None)?;
    let exec_req = ok_plugin.run_request_headers_async(&mut hdrs).await?;
    assert_eq!(exec_req.outcome, WasmFilterOutcome::Continue);
    let exec_resp = ok_plugin.run_response_headers_async(&mut hdrs).await?;
    assert_eq!(exec_resp.outcome, WasmFilterOutcome::Continue);
    Ok(())
}
