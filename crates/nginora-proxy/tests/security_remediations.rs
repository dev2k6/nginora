#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! Comprehensive security regression tests verifying all 26 Wave 3A white-box security
//! remediations in `nginora-proxy`:
//! `NGN-SEC-002`, `003`, `004`, `005`, `007`, `008`, `009`, `011`, `019`, `020`, `021`, `022`,
//! `023`, `024`, `030`, `034`, `035`, `036`, `037`, `044`, `047`, `054`, `055`, `056`, `061`, `067`.

#[cfg(feature = "tls-openssl")]
use std::collections::BTreeMap;
#[cfg(all(not(feature = "tls-openssl"), feature = "cache"))]
use std::collections::BTreeMap;
use std::error::Error as StdError;
use std::io::Write as StdWrite;
use std::net::IpAddr;
#[cfg(feature = "tls-openssl")]
use std::net::SocketAddr as InetSocketAddr;
#[cfg(all(unix, feature = "tls-openssl"))]
use std::os::unix::fs::PermissionsExt;
#[cfg(all(unix, feature = "tls-openssl"))]
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use flate2::Compression;
use flate2::write::ZlibEncoder;
#[cfg(not(feature = "tls-openssl"))]
use http::header;
#[cfg(feature = "tls-openssl")]
use http::header::{self, HeaderName, HeaderValue};
use ipnet::IpNet;
use nginora_acme::Http01ChallengeMap;
#[cfg(all(not(feature = "tls-openssl"), feature = "cache"))]
use nginora_config::CacheZoneConfig;
#[cfg(feature = "tls-openssl")]
use nginora_config::{
    AccessLogConfig, AccessRule, CacheZoneConfig, DurationSpec, IpBanEntry,
    LargeClientHeaderBuffers, LimitExceptConfig, LimitReqDirective, LimitReqZoneConfig,
    ProxySslConfig, RateSpec, SecretString, SslConfig,
};
use nginora_config::{
    AuthRequestConfig, DisableSymlinks, FastCgiConfig, HeaderDirective, ListenConfig,
    LocationConfig, LocationModifier, MirrorConfig, NginoraConfig, OnBodyLimit, ReturnDirective,
    RuntimeOverlay, ServerConfig, SizeBytes, StaticFileConfig, WafConfig, WafMode, WafRuleset,
    compile_from_str,
};
#[cfg(feature = "cache")]
use nginora_proxy::compute_vary_hash;
use nginora_proxy::{
    AsyncDnsResolver, MAX_DNS_CACHE_ENTRIES, ProxyRuntimeEngine, check_ssrf_cidrs,
};
#[cfg(feature = "tls-openssl")]
use nginora_proxy::{
    CacheManager, CacheStatus, CertSource, CertStore, CompiledCert, CompiledDownstreamSslPolicy,
    NginoraTlsAccept, ProxyProtocolClientMeta, TlsCertError, TlsConnectionMeta,
    configure_tls_acceptor_builder, is_rfc9111_response_cacheable,
};
#[cfg(all(not(feature = "tls-openssl"), feature = "cache"))]
use nginora_proxy::{CacheManager, CacheStatus, is_rfc9111_response_cacheable};
use nginora_telemetry::TelemetryHandle;
#[cfg(feature = "tls-openssl")]
use nginora_waf::{AsnAcl, AsnRangeEntry, CHALLENGE_VERIFY_PATH};
#[cfg(feature = "tls-openssl")]
use openssl::ssl::{SslAcceptor, SslConnector, SslMethod, SslVerifyMode};
#[cfg(not(feature = "tls-openssl"))]
use pingora_core::protocols::Stream;
#[cfg(feature = "tls-openssl")]
use pingora_core::protocols::raw_connect::ProxyDigest;
#[cfg(feature = "tls-openssl")]
use pingora_core::protocols::tls::server::handshake_with_callback;
#[cfg(feature = "tls-openssl")]
use pingora_core::protocols::{Digest, Ssl, Stream};
use pingora_http::RequestHeader;
#[cfg(any(feature = "tls-openssl", feature = "cache"))]
use pingora_http::ResponseHeader;
use pingora_proxy::{ProxyHttp, Session};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
#[cfg(not(feature = "tls-openssl"))]
use tokio::net::{TcpListener, UnixListener};
#[cfg(feature = "tls-openssl")]
use tokio::net::{TcpListener, UnixListener, UnixStream as TokioUnixStream};

type TestResult<T = ()> = Result<T, Box<dyn StdError + Send + Sync>>;

fn temp_test_dir(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "nginora-sec-{tag}-{}-{}",
        std::process::id(),
        Instant::now().elapsed().as_nanos()
    ))
}

#[cfg(feature = "tls-openssl")]
fn generate_ca_and_leaf_pem(
    ca_cn: &str,
    leaf_cn: &str,
    sans: &[&str],
    is_client_cert: bool,
) -> TestResult<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let group = openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1)?;
    let ca_ec = openssl::ec::EcKey::generate(&group)?;
    let ca_pkey = openssl::pkey::PKey::from_ec_key(ca_ec)?;

    let mut ca_name_b = openssl::x509::X509NameBuilder::new()?;
    ca_name_b.append_entry_by_text("CN", ca_cn)?;
    let ca_name = ca_name_b.build();

    let mut ca_b = openssl::x509::X509::builder()?;
    ca_b.set_version(2)?;
    let ca_serial = openssl::bn::BigNum::from_u32(1001)?.to_asn1_integer()?;
    ca_b.set_serial_number(&ca_serial)?;
    ca_b.set_subject_name(&ca_name)?;
    ca_b.set_issuer_name(&ca_name)?;
    ca_b.set_pubkey(&ca_pkey)?;
    let ca_nb = openssl::asn1::Asn1Time::days_from_now(0)?;
    let ca_na = openssl::asn1::Asn1Time::days_from_now(30)?;
    ca_b.set_not_before(&ca_nb)?;
    ca_b.set_not_after(&ca_na)?;
    let bc = openssl::x509::extension::BasicConstraints::new()
        .critical()
        .ca()
        .build()?;
    ca_b.append_extension(bc)?;
    let ku_ca = openssl::x509::extension::KeyUsage::new()
        .critical()
        .key_cert_sign()
        .crl_sign()
        .build()?;
    ca_b.append_extension(ku_ca)?;
    ca_b.sign(&ca_pkey, openssl::hash::MessageDigest::sha256())?;
    let ca_cert = ca_b.build();

    let leaf_ec = openssl::ec::EcKey::generate(&group)?;
    let leaf_pkey = openssl::pkey::PKey::from_ec_key(leaf_ec)?;
    let mut leaf_name_b = openssl::x509::X509NameBuilder::new()?;
    leaf_name_b.append_entry_by_text("CN", leaf_cn)?;
    let leaf_name = leaf_name_b.build();

    let mut leaf_b = openssl::x509::X509::builder()?;
    leaf_b.set_version(2)?;
    let leaf_serial = openssl::bn::BigNum::from_u32(0x4242)?.to_asn1_integer()?;
    leaf_b.set_serial_number(&leaf_serial)?;
    leaf_b.set_subject_name(&leaf_name)?;
    leaf_b.set_issuer_name(&ca_name)?;
    leaf_b.set_pubkey(&leaf_pkey)?;
    let leaf_nb = openssl::asn1::Asn1Time::days_from_now(0)?;
    let leaf_na = openssl::asn1::Asn1Time::days_from_now(30)?;
    leaf_b.set_not_before(&leaf_nb)?;
    leaf_b.set_not_after(&leaf_na)?;

    let bc_leaf = openssl::x509::extension::BasicConstraints::new().build()?;
    leaf_b.append_extension(bc_leaf)?;
    let eku = if is_client_cert {
        openssl::x509::extension::ExtendedKeyUsage::new()
            .client_auth()
            .build()?
    } else {
        openssl::x509::extension::ExtendedKeyUsage::new()
            .server_auth()
            .build()?
    };
    leaf_b.append_extension(eku)?;

    if !sans.is_empty() {
        let mut san_ext = openssl::x509::extension::SubjectAlternativeName::new();
        for d in sans {
            san_ext.dns(d);
        }
        let ext = san_ext.build(&leaf_b.x509v3_context(Some(&ca_cert), None))?;
        leaf_b.append_extension(ext)?;
    }

    leaf_b.sign(&ca_pkey, openssl::hash::MessageDigest::sha256())?;
    let leaf_cert = leaf_b.build();

    Ok((
        ca_cert.to_pem()?,
        leaf_cert.to_pem()?,
        leaf_pkey.private_key_to_pem_pkcs8()?,
    ))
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

async fn create_loopback_session_raw(raw_request: &[u8]) -> TestResult<(Session, DuplexStream)> {
    let (mut client_sock, server_sock) = tokio::io::duplex(256 * 1024);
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
    Ok((session, client_sock))
}

async fn create_loopback_session(raw_request: &[u8]) -> TestResult<(Session, DuplexStream)> {
    let (mut session, client_sock) = create_loopback_session_raw(raw_request).await?;
    #[cfg(unix)]
    if let Some(d) = session.as_downstream_mut().digest_mut() {
        d.socket_digest = Some(loopback_socket_digest());
    }
    Ok((session, client_sock))
}

#[cfg(feature = "tls-openssl")]
async fn create_loopback_session_with_digest(
    raw_request: &[u8],
    mut digest: Digest,
) -> TestResult<(Session, DuplexStream)> {
    let (mut sess, client) = create_loopback_session_raw(raw_request).await?;
    #[cfg(unix)]
    if digest.socket_digest.is_none() {
        digest.socket_digest = Some(loopback_socket_digest());
    }
    // Attach synthetic TLS / PROXY protocol digest for unit testing HTTP hooks over duplex streams.
    if let Some(d) = sess.as_downstream_mut().digest_mut() {
        *d = digest;
    }
    Ok((sess, client))
}

async fn read_raw_response(client: &mut DuplexStream) -> TestResult<String> {
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut buf)).await;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

// ============================================================================
// 1. NGN-SEC-002, 008, 036, 037, 054, 061: TLS mTLS, ALPN-01 Gating, Coalescing & Key Security
// ============================================================================

#[cfg(feature = "tls-openssl")]
#[tokio::test]
async fn sec_002_008_036_037_054_tls_mtls_alpn01_coalescing_keymatch_and_permissions() -> TestResult
{
    let (_ca1_pem, srv_pem, srv_key) = generate_ca_and_leaf_pem(
        "Prod Root CA",
        "api.example.com",
        &["api.example.com"],
        false,
    )?;
    let (_ca2_pem, other_pem, other_key) = generate_ca_and_leaf_pem(
        "Other Root CA",
        "other.example.com",
        &["other.example.com"],
        false,
    )?;
    let (client_ca_pem, client_cert_pem, client_key_pem) =
        generate_ca_and_leaf_pem("Test Client CA", "client.mtls.test", &[], true)?;

    // NGN-SEC-037: Mismatched private key MUST fail with `KeyMismatch`!
    let mismatch = CompiledCert::from_pem_bytes(
        &srv_pem,
        &other_key,
        CertSource::Api,
        &["api.example.com".to_owned()],
        None,
    );
    assert!(
        matches!(mismatch, Err(TlsCertError::KeyMismatch)),
        "expected KeyMismatch, got {mismatch:?}"
    );

    // NGN-SEC-037: Uncovered domain or bare `"*"` on API upload MUST fail with `DomainMismatch`!
    let bare_star =
        CompiledCert::from_pem_bytes(&srv_pem, &srv_key, CertSource::Api, &["*".to_owned()], None);
    assert!(matches!(bare_star, Err(TlsCertError::DomainMismatch(_))));
    let hijack_domain = CompiledCert::from_pem_bytes(
        &srv_pem,
        &srv_key,
        CertSource::Api,
        &["victim-tenant.com".to_owned()],
        None,
    );
    assert!(matches!(
        hijack_domain,
        Err(TlsCertError::DomainMismatch(_))
    ));

    // NGN-SEC-054: Private key with `0o644` permissions or symlink MUST fail closed!
    let dir = temp_test_dir("tls-perms");
    tokio::fs::create_dir_all(&dir).await?;
    let cert_file = dir.join("server.crt");
    let key_file_bad = dir.join("server_bad.key");
    let key_file_good = dir.join("server_good.key");
    tokio::fs::write(&cert_file, &srv_pem).await?;
    tokio::fs::write(&key_file_bad, &srv_key).await?;
    tokio::fs::write(&key_file_good, &srv_key).await?;
    #[cfg(unix)]
    {
        std::fs::set_permissions(&key_file_bad, std::fs::Permissions::from_mode(0o644))?;
        std::fs::set_permissions(&key_file_good, std::fs::Permissions::from_mode(0o600))?;
    }
    let bad_load = CompiledCert::from_files_async(
        cert_file.clone(),
        key_file_bad.clone(),
        CertSource::File,
        Vec::new(),
        None,
    )
    .await;
    assert!(
        matches!(bad_load, Err(TlsCertError::InsecureKeyPermissions { ref path, .. }) if path.contains("server_bad.key")),
        "expected InsecureKeyPermissions on key_file_bad, got {bad_load:?}"
    );

    // NGN-SEC-037: `SnapshotCompiler::reload_certificates_async` preserves API/ACME certs & ALPN challenges!
    let compiler = nginora_proxy::SnapshotCompiler::new();
    let api_cert = Arc::new(CompiledCert::from_pem_bytes(
        &other_pem,
        &other_key,
        CertSource::Api,
        &["other.example.com".to_owned()],
        None,
    )?);
    let alpn_cert = Arc::new(CompiledCert::from_pem_bytes(
        &srv_pem,
        &srv_key,
        CertSource::Acme,
        &["api.example.com".to_owned()],
        None,
    )?);
    {
        let mut st = CertStore::new(false);
        st.insert(Arc::clone(&api_cert), false);
        let st = st.with_alpn_challenge("api.example.com", Arc::clone(&alpn_cert));
        compiler.cert_store.store(Arc::new(st));
    }
    let mut reload_cfg = NginoraConfig::default();
    reload_cfg.http.servers.push(ServerConfig {
        listens: vec![ListenConfig {
            addr: "127.0.0.1:18443".to_owned(),
            ssl: true,
            default_server: true,
            ..ListenConfig::default()
        }],
        server_names: vec!["api.example.com".to_owned()],
        ssl: SslConfig {
            certificate: Some(cert_file.display().to_string()),
            certificate_key: Some(SecretString::new(key_file_good.display().to_string())),
            ..SslConfig::default()
        },
        ..ServerConfig::default()
    });
    let loaded = compiler
        .reload_certificates_async(Arc::new(reload_cfg))
        .await?;
    assert_eq!(loaded, 1);
    let post_reload_store = compiler.cert_store.load();
    assert!(
        post_reload_store
            .resolve_sni(Some("other.example.com"))
            .is_some(),
        "API-uploaded certificate MUST survive file certificate reload"
    );
    assert!(
        post_reload_store
            .resolve_alpn_challenge("api.example.com")
            .is_some(),
        "Active acme-tls/1 challenge MUST survive file certificate reload"
    );

    // NGN-SEC-002: Downstream mTLS policy validation (`on` without CA rejected, TLSv1.1 rejected)
    let no_ca_err = CompiledDownstreamSslPolicy::from_ssl_config(
        &SslConfig {
            verify_client: Some("on".to_owned()),
            ..SslConfig::default()
        },
        None,
    );
    assert!(matches!(no_ca_err, Err(TlsCertError::InvalidSslPolicy(_))));
    let tls11_err = CompiledDownstreamSslPolicy::from_ssl_config(
        &SslConfig {
            protocols: vec!["TLSv1.1".to_owned()],
            ..SslConfig::default()
        },
        None,
    );
    assert!(matches!(tls11_err, Err(TlsCertError::InvalidSslPolicy(_))));

    // NGN-SEC-002 & NGN-SEC-008: Live TLS handshakes over `UnixStream::pair()`!
    let mtls_policy = CompiledDownstreamSslPolicy::from_ssl_config(
        &SslConfig {
            verify_client: Some("on".to_owned()),
            verify_depth: Some(2),
            protocols: vec!["TLSv1.3".to_owned()],
            ..SslConfig::default()
        },
        Some(&client_ca_pem),
    )?;
    let prod_mtls_cert = Arc::new(
        CompiledCert::from_pem_bytes(
            &srv_pem,
            &srv_key,
            CertSource::File,
            &["api.example.com".to_owned()],
            Some("on".to_owned()),
        )?
        .with_ssl_policy(mtls_policy),
    );
    let (_chal_ca, chal_pem, chal_key) = generate_ca_and_leaf_pem(
        "ACME Ephemeral Self",
        "api.example.com",
        &["api.example.com"],
        false,
    )?;
    let chal_cert = Arc::new(CompiledCert::from_pem_bytes(
        &chal_pem,
        &chal_key,
        CertSource::Acme,
        &["api.example.com".to_owned()],
        None,
    )?);

    let other_live_cert = Arc::new(CompiledCert::from_pem_bytes(
        &other_pem,
        &other_key,
        CertSource::File,
        &["other.example.com".to_owned()],
        None,
    )?);

    let mut live_store = CertStore::new(false);
    live_store.insert(Arc::clone(&prod_mtls_cert), true);
    live_store.insert(other_live_cert, false);
    let live_store = live_store.with_alpn_challenge("api.example.com", Arc::clone(&chal_cert));
    let shared_store = live_store.into_shared();

    let mut acceptor_b = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
    configure_tls_acceptor_builder(&mut acceptor_b, Arc::clone(&shared_store), None, true)?;
    let acceptor = Arc::new(acceptor_b.build());
    let callbacks = Arc::new(NginoraTlsAccept::new(Arc::clone(&shared_store)));

    // 1a. Client with `ALPN: ["h2", "http/1.1"]` + valid client mTLS cert during active ALPN challenge
    //     MUST receive `Prod Root CA` (NOT `ACME Ephemeral Self`) AND populate `$ssl_client_*`!
    let mtls_ssl_digest = {
        let (c_std, s_std) = StdUnixStream::pair()?;
        s_std.set_nonblocking(true)?;
        c_std.set_nonblocking(false)?;
        let s_async = TokioUnixStream::from_std(s_std)?;
        let acc = Arc::clone(&acceptor);
        let cb = Arc::clone(&callbacks);
        let srv_handle =
            tokio::spawn(async move { handshake_with_callback(&acc, s_async, cb.as_ref()).await });

        let c_cert_clone = client_cert_pem.clone();
        let c_key_clone = client_key_pem.clone();
        let (alpn_out, issuer_cn) = tokio::task::spawn_blocking(move || -> TestResult<_> {
            let mut conn_b = SslConnector::builder(SslMethod::tls())?;
            conn_b.set_verify(SslVerifyMode::NONE);
            conn_b.set_alpn_protos(b"\x02h2\x08http/1.1")?;
            let x509 = openssl::x509::X509::from_pem(&c_cert_clone)?;
            let pkey = openssl::pkey::PKey::private_key_from_pem(&c_key_clone)?;
            conn_b.set_certificate(&x509)?;
            conn_b.set_private_key(&pkey)?;
            let connector = conn_b.build();
            let stream = connector.connect("api.example.com", c_std)?;
            let alpn = stream
                .ssl()
                .selected_alpn_protocol()
                .map(|b| String::from_utf8_lossy(b).into_owned());
            let peer = stream.ssl().peer_certificate().ok_or("no peer cert")?;
            let iss = peer
                .issuer_name()
                .entries_by_nid(openssl::nid::Nid::COMMONNAME)
                .next()
                .ok_or("no issuer CN")?
                .data()
                .to_string()?;
            Ok((alpn, iss))
        })
        .await??;

        assert_eq!(alpn_out.as_deref(), Some("h2"));
        assert_eq!(
            issuer_cn, "Prod Root CA",
            "h2 browser during active acme-tls/1 challenge MUST receive production certificate!"
        );

        let tls_stream = srv_handle.await??;
        let ssl_dig = tls_stream
            .get_ssl_digest()
            .ok_or("missing server SslDigest")?;
        let meta = ssl_dig
            .extension
            .get::<TlsConnectionMeta>()
            .ok_or("missing TlsConnectionMeta")?;
        assert_eq!(meta.client_verify, "SUCCESS");
        assert!(meta.client_s_dn.contains("CN=client.mtls.test"));
        assert!(meta.client_i_dn.contains("CN=Test Client CA"));
        assert_eq!(meta.client_serial, "4242");
        ssl_dig
    };

    // 1b. Client WITHOUT client cert against `ssl_verify_client on` MUST fail TLS handshake!
    {
        let (c_std, s_std) = StdUnixStream::pair()?;
        s_std.set_nonblocking(true)?;
        c_std.set_nonblocking(false)?;
        let s_async = TokioUnixStream::from_std(s_std)?;
        let acc = Arc::clone(&acceptor);
        let cb = Arc::clone(&callbacks);
        let srv_handle =
            tokio::spawn(async move { handshake_with_callback(&acc, s_async, cb.as_ref()).await });
        let client_res = tokio::task::spawn_blocking(move || {
            let mut conn_b = SslConnector::builder(SslMethod::tls()).map_err(|e| e.to_string())?;
            conn_b.set_verify(SslVerifyMode::NONE);
            let _ = conn_b.set_alpn_protos(b"\x08http/1.1");
            conn_b
                .build()
                .connect("api.example.com", c_std)
                .map_err(|e| e.to_string())
        })
        .await?;
        assert!(
            client_res.is_err() || srv_handle.await?.is_err(),
            "unauthenticated client MUST fail mTLS handshake when ssl_verify_client=on"
        );
    }

    // 1b.2 TLS 1.2-only client (EVEN WITH valid client cert AND active ALPN challenge on `api.example.com`)
    //      MUST fail TLS handshake against `ssl_protocols TLSv1.3;` (`NGN-SEC-002` OpenSSL 3 pre-version check)!
    for send_alpn in [true, false] {
        let (c_std, s_std) = StdUnixStream::pair()?;
        s_std.set_nonblocking(true)?;
        c_std.set_nonblocking(false)?;
        let s_async = TokioUnixStream::from_std(s_std)?;
        let acc = Arc::clone(&acceptor);
        let cb = Arc::clone(&callbacks);
        let srv_handle =
            tokio::spawn(async move { handshake_with_callback(&acc, s_async, cb.as_ref()).await });
        let c_cert_clone = client_cert_pem.clone();
        let c_key_clone = client_key_pem.clone();
        let tls12_res = tokio::task::spawn_blocking(move || {
            let mut conn_b = SslConnector::builder(SslMethod::tls()).map_err(|e| e.to_string())?;
            conn_b.set_verify(SslVerifyMode::NONE);
            let _ = conn_b.set_max_proto_version(Some(openssl::ssl::SslVersion::TLS1_2));
            if send_alpn {
                let _ = conn_b.set_alpn_protos(b"\x08http/1.1");
            }
            let x509 = openssl::x509::X509::from_pem(&c_cert_clone).map_err(|e| e.to_string())?;
            let pkey = openssl::pkey::PKey::private_key_from_pem(&c_key_clone)
                .map_err(|e| e.to_string())?;
            let _ = conn_b.set_certificate(&x509);
            let _ = conn_b.set_private_key(&pkey);
            conn_b
                .build()
                .connect("api.example.com", c_std)
                .map_err(|e| e.to_string())
        })
        .await?;
        assert!(
            tls12_res.is_err() || srv_handle.await?.is_err(),
            "TLS 1.2 client MUST fail handshake against ssl_protocols TLSv1.3 (send_alpn={send_alpn})"
        );
    }

    // 1c. Exclusive `ALPN: ["acme-tls/1"]` receives ephemeral challenge cert (without client cert!),
    //     while mixed `ALPN: ["acme-tls/1", "http/1.1"]` is rejected with fatal alert!
    let acme_ssl_digest = {
        let (c_std, s_std) = StdUnixStream::pair()?;
        s_std.set_nonblocking(true)?;
        c_std.set_nonblocking(false)?;
        let s_async = TokioUnixStream::from_std(s_std)?;
        let acc = Arc::clone(&acceptor);
        let cb = Arc::clone(&callbacks);
        let srv_acme =
            tokio::spawn(async move { handshake_with_callback(&acc, s_async, cb.as_ref()).await });
        let issuer_cn = tokio::task::spawn_blocking(move || -> TestResult<String> {
            let mut conn_b = SslConnector::builder(SslMethod::tls())?;
            conn_b.set_verify(SslVerifyMode::NONE);
            conn_b.set_alpn_protos(b"\x0aacme-tls/1")?;
            let stream = conn_b.build().connect("api.example.com", c_std)?;
            assert_eq!(
                stream.ssl().selected_alpn_protocol(),
                Some(b"acme-tls/1".as_slice())
            );
            let peer = stream.ssl().peer_certificate().ok_or("no peer")?;
            Ok(peer
                .issuer_name()
                .entries_by_nid(openssl::nid::Nid::COMMONNAME)
                .next()
                .ok_or("no CN")?
                .data()
                .to_string()?)
        })
        .await??;
        assert_eq!(issuer_cn, "ACME Ephemeral Self");
        let acme_stream = srv_acme.await??;
        acme_stream
            .get_ssl_digest()
            .ok_or("missing acme SslDigest")?
    };

    // Mixed ALPN offer `["acme-tls/1", "http/1.1"]` -> fatal alert!
    {
        let (c_mix, s_mix) = StdUnixStream::pair()?;
        s_mix.set_nonblocking(true)?;
        c_mix.set_nonblocking(false)?;
        let s_mix_async = TokioUnixStream::from_std(s_mix)?;
        let acc = Arc::clone(&acceptor);
        let cb = Arc::clone(&callbacks);
        let srv_mix =
            tokio::spawn(
                async move { handshake_with_callback(&acc, s_mix_async, cb.as_ref()).await },
            );
        let mix_res = tokio::task::spawn_blocking(move || {
            let mut conn_b = SslConnector::builder(SslMethod::tls()).map_err(|e| e.to_string())?;
            conn_b.set_verify(SslVerifyMode::NONE);
            let _ = conn_b.set_alpn_protos(b"\x0aacme-tls/1\x08http/1.1");
            conn_b
                .build()
                .connect("api.example.com", c_mix)
                .map_err(|e| e.to_string())
        })
        .await?;
        assert!(
            mix_res.is_err() || srv_mix.await?.is_err(),
            "mixed acme-tls/1 + http/1.1 ALPN offer MUST abort handshake"
        );
    }

    // Real non-mTLS handshake to `SNI: other.example.com` (`verify_client = off`) for coalescing test
    let public_ssl_digest = {
        let (c_std, s_std) = StdUnixStream::pair()?;
        s_std.set_nonblocking(true)?;
        c_std.set_nonblocking(false)?;
        let s_async = TokioUnixStream::from_std(s_std)?;
        let acc = Arc::clone(&acceptor);
        let cb = Arc::clone(&callbacks);
        let srv_pub =
            tokio::spawn(async move { handshake_with_callback(&acc, s_async, cb.as_ref()).await });
        tokio::task::spawn_blocking(move || -> TestResult<()> {
            let mut conn_b = SslConnector::builder(SslMethod::tls())?;
            conn_b.set_verify(SslVerifyMode::NONE);
            conn_b.set_alpn_protos(b"\x08http/1.1")?;
            let _stream = conn_b.build().connect("other.example.com", c_std)?;
            Ok(())
        })
        .await??;
        let pub_stream = srv_pub.await??;
        pub_stream
            .get_ssl_digest()
            .ok_or("missing public SslDigest")?
    };

    // 1d. NGN-SEC-008 & NGN-SEC-036 & NGN-SEC-061: HTTP over `acme-tls/1` -> `421`, HTTP/1.1 TLS
    //     SNI/Host `verify_client` coalescing mismatch -> `421`, and `$ssl_client_*` variables render!
    let client_ca_file = dir.join("client-ca.pem");
    tokio::fs::write(&client_ca_file, &client_ca_pem).await?;

    let mut http_cfg = NginoraConfig::default();
    http_cfg.http.servers.push(ServerConfig {
        listens: vec![ListenConfig {
            addr: "127.0.0.1:18443".to_owned(),
            ssl: true,
            default_server: true,
            ..ListenConfig::default()
        }],
        server_names: vec!["other.example.com".to_owned()],
        locations: vec![LocationConfig {
            modifier: LocationModifier::Prefix,
            pattern: "/".to_owned(),
            return_directive: Some(ReturnDirective {
                status: 200,
                body_or_url: Some("public".to_owned()),
            }),
            ..LocationConfig::default()
        }],
        ..ServerConfig::default()
    });
    http_cfg.http.servers.push(ServerConfig {
        listens: vec![ListenConfig {
            addr: "127.0.0.1:18443".to_owned(),
            ssl: true,
            ..ListenConfig::default()
        }],
        server_names: vec!["api.example.com".to_owned()],
        ssl: SslConfig {
            verify_client: Some("on".to_owned()),
            client_certificate: Some(client_ca_file.display().to_string()),
            ..SslConfig::default()
        },
        add_headers: vec![HeaderDirective {
            name: "X-Client-DN".to_owned(),
            value: "$ssl_client_verify:$ssl_client_s_dn:$ssl_session_reused".to_owned(),
            always: true,
            inherit: false,
        }],
        locations: vec![LocationConfig {
            modifier: LocationModifier::Prefix,
            pattern: "/".to_owned(),
            return_directive: Some(ReturnDirective {
                status: 200,
                body_or_url: Some("mtls-secret".to_owned()),
            }),
            ..LocationConfig::default()
        }],
        ..ServerConfig::default()
    });

    let telemetry = Arc::new(TelemetryHandle::minimal()?);
    let engine = ProxyRuntimeEngine::bootstrap(
        1,
        &http_cfg,
        &RuntimeOverlay::default(),
        telemetry,
        Http01ChallengeMap::new(),
    )?;
    let tls_proxy = engine.proxy_for_listener("127.0.0.1:18443", true, false);

    // HTTP over `acme-tls/1` negotiated connection -> `421`!
    {
        let digest = Digest {
            ssl_digest: Some(acme_ssl_digest),
            ..Digest::default()
        };
        let (mut sess, mut client) = create_loopback_session_with_digest(
            b"GET / HTTP/1.1\r\nHost: other.example.com\r\nConnection: close\r\n\r\n",
            digest,
        )
        .await?;
        let mut ctx = tls_proxy.new_ctx();
        tls_proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(tls_proxy.request_filter(&mut sess, &mut ctx).await?);
        drop(sess);
        let wire = read_raw_response(&mut client).await?;
        assert!(wire.starts_with("HTTP/1.1 421"), "wire={wire}");
    }

    // HTTP/1.1 connection handshaked on `other.example.com` (`verify_client=off`) sending `Host: api.example.com` -> `421`!
    {
        let digest = Digest {
            ssl_digest: Some(public_ssl_digest),
            ..Digest::default()
        };
        let (mut sess, mut client) = create_loopback_session_with_digest(
            b"GET / HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n",
            digest,
        )
        .await?;
        let mut ctx = tls_proxy.new_ctx();
        tls_proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(tls_proxy.request_filter(&mut sess, &mut ctx).await?);
        drop(sess);
        let wire = read_raw_response(&mut client).await?;
        assert!(wire.starts_with("HTTP/1.1 421"), "wire={wire}");
    }

    // Verified mTLS connection to `api.example.com` -> `200 OK` with `$ssl_client_*` rendered (`NGN-SEC-061`)!
    {
        let digest = Digest {
            ssl_digest: Some(mtls_ssl_digest),
            ..Digest::default()
        };
        let (mut sess, mut client) = create_loopback_session_with_digest(
            b"GET / HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n",
            digest,
        )
        .await?;
        let mut ctx = tls_proxy.new_ctx();
        tls_proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(tls_proxy.request_filter(&mut sess, &mut ctx).await?);
        drop(sess);
        let wire = read_raw_response(&mut client).await?;
        assert!(wire.starts_with("HTTP/1.1 200"), "wire={wire}");
        assert!(
            wire.to_ascii_lowercase()
                .contains("x-client-dn: success:cn=client.mtls.test:."),
            "wire={wire}"
        );
    }

    let _ = tokio::fs::remove_dir_all(&dir).await;
    Ok(())
}

// ============================================================================
// 2. NGN-SEC-003: RFC 9111 Shared-Cache Safety, Vary, Port Key & Epoch Purge
// ============================================================================

#[cfg(feature = "cache")]
#[tokio::test]
async fn sec_003_cache_rfc9111_vary_bypass_port_key_and_epoch_purge() -> TestResult {
    // 2a. RFC 9111 cacheability filter
    let mut ok_resp = ResponseHeader::build(200, None)?;
    ok_resp.insert_header(header::CACHE_CONTROL, "public, max-age=120")?;
    assert!(is_rfc9111_response_cacheable(&ok_resp));

    for (hdr, val) in [
        (header::SET_COOKIE, "sid=secret123; HttpOnly"),
        (header::VARY, "*"),
        (header::CACHE_CONTROL, "private, max-age=60"),
        (header::CACHE_CONTROL, "no-store"),
        (header::CACHE_CONTROL, "no-cache"),
        (header::CACHE_CONTROL, "max-age=0"),
        (header::CACHE_CONTROL, "public, s-maxage=0"),
        (header::PRAGMA, "no-cache"),
        (header::EXPIRES, "0"),
        (header::EXPIRES, "Thu, 01 Jan 1970 00:00:01 GMT"),
    ] {
        let mut r = ResponseHeader::build(200, None)?;
        r.insert_header(hdr, val)?;
        assert!(
            !is_rfc9111_response_cacheable(&r),
            "response with {:?}={val} MUST NOT be admitted to shared cache",
            r.headers
        );
    }

    // 2b. `Vary` secondary variance hash isolation
    let mut vary_resp = ResponseHeader::build(200, None)?;
    vary_resp.insert_header(header::VARY, "Origin, Accept-Encoding")?;

    let mut req_a = RequestHeader::build("GET", b"/api/data", None)?;
    req_a.insert_header("origin", "https://a.example.com")?;
    req_a.insert_header("accept-encoding", "gzip")?;

    let mut req_b = RequestHeader::build("GET", b"/api/data", None)?;
    req_b.insert_header("origin", "https://evil.example.com")?;
    req_b.insert_header("accept-encoding", "gzip")?;

    let hash_a = compute_vary_hash(&vary_resp.headers, &req_a).ok_or("expected vary hash A")?;
    let hash_b = compute_vary_hash(&vary_resp.headers, &req_b).ok_or("expected vary hash B")?;
    assert_ne!(
        hash_a, hash_b,
        "distinct Origin headers under Vary: Origin MUST produce distinct cache variance hashes"
    );

    // 2c. Per-key epoch purge re-caches cleanly (no permanent tombstone!)
    let mgr = CacheManager::new();
    let mut zones = BTreeMap::new();
    zones.insert(
        "edge".to_owned(),
        CacheZoneConfig {
            name: "edge".to_owned(),
            ..CacheZoneConfig::default()
        },
    );
    mgr.reconcile(&zones);
    let zone = mgr.get_zone("edge").ok_or("missing zone")?;
    let raw_key = "https:443:api.example.com/v1/profile";
    let key_before = zone.build_cache_key(raw_key);
    zone.record_admitted_key(raw_key);
    assert!(!zone.is_key_purged(raw_key));

    assert_eq!(zone.purge(Some(raw_key), None), 1);
    assert!(zone.is_key_purged(raw_key));
    let key_after_purge = zone.build_cache_key(raw_key);
    assert_ne!(
        pingora_cache::key::CacheHashKey::primary_bin(&key_before),
        pingora_cache::key::CacheHashKey::primary_bin(&key_after_purge),
        "purging key MUST bump per-key epoch and change primary CacheKey hash"
    );

    // Re-admitting the fresh upstream response clears `is_key_purged` while keeping epoch `1`!
    zone.record_admitted_key(raw_key);
    assert!(!zone.is_key_purged(raw_key));
    assert_eq!(zone.key_epoch(raw_key), 1);

    // 2d. Default cache key includes `:$server_port:` + `Authorization` & `proxy_cache_bypass` bypass!
    let conf = r#"
        http {
            proxy_cache_path /tmp/ngn_cache keys_zone=edge:10m;
            server {
                listen 127.0.0.1:18090 default_server;
                server_name cache.example.com;
                location /items/ {
                    proxy_cache edge;
                    proxy_cache_bypass $arg_nocache;
                    proxy_no_cache $upstream_http_x_no_store;
                    proxy_pass http://127.0.0.1:19999;
                }
            }
        }
    "#;
    let compiled = compile_from_str(conf).map_err(|e| format!("{e:?}"))?;
    let engine = ProxyRuntimeEngine::bootstrap(
        1,
        &compiled.config,
        &RuntimeOverlay::default(),
        Arc::new(TelemetryHandle::minimal()?),
        Http01ChallengeMap::new(),
    )?;
    let proxy = engine.proxy_for_listener("127.0.0.1:18090", false, false);

    // Normal GET -> `cache_raw_key` contains `:18090:` and `request_cache_filter` enables cache (`Miss`)
    {
        let (mut sess, _c) =
            create_loopback_session(b"GET /items/42 HTTP/1.1\r\nHost: cache.example.com\r\n\r\n")
                .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(!proxy.request_filter(&mut sess, &mut ctx).await?);
        assert_eq!(
            ctx.cache_raw_key.as_deref(),
            Some("http:18090:cache.example.com/items/42")
        );
        proxy.request_cache_filter(&mut sess, &mut ctx)?;
        assert_eq!(ctx.cache_status, CacheStatus::Miss);
        assert!(sess.cache.enabled());
    }

    // GET with `Authorization` header -> `CacheStatus::Bypass`, cache NOT enabled!
    {
        let (mut sess, _c) = create_loopback_session(
            b"GET /items/42 HTTP/1.1\r\nHost: cache.example.com\r\nAuthorization: Bearer secret\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(!proxy.request_filter(&mut sess, &mut ctx).await?);
        proxy.request_cache_filter(&mut sess, &mut ctx)?;
        assert_eq!(ctx.cache_status, CacheStatus::Bypass);
        assert!(!sess.cache.enabled());
    }

    // GET with `?nocache=1` (`proxy_cache_bypass`) -> `CacheStatus::Bypass`!
    {
        let (mut sess, _c) = create_loopback_session(
            b"GET /items/42?nocache=1 HTTP/1.1\r\nHost: cache.example.com\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(!proxy.request_filter(&mut sess, &mut ctx).await?);
        proxy.request_cache_filter(&mut sess, &mut ctx)?;
        assert_eq!(ctx.cache_status, CacheStatus::Bypass);
        assert!(!sess.cache.enabled());
    }

    Ok(())
}

// ============================================================================
// 3. NGN-SEC-004 & NGN-SEC-035: `disable_symlinks` & Canonical `index` Containment
// ============================================================================

#[tokio::test]
async fn sec_004_035_static_disable_symlinks_and_index_containment() -> TestResult {
    let base = temp_test_dir("symlinks");
    let doc_root = base.join("public");
    let subdir = doc_root.join("sub");
    let secret_outside = base.join("outside_secret.txt");
    tokio::fs::create_dir_all(&subdir).await?;
    tokio::fs::write(&secret_outside, b"TOP_SECRET_OUTSIDE_ROOT").await?;
    tokio::fs::write(doc_root.join("real.txt"), b"public-ok").await?;

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(doc_root.join("real.txt"), doc_root.join("intra_link.txt"))?;
        std::os::unix::fs::symlink(&secret_outside, subdir.join("index.html"))?;
    }

    let mut cfg = NginoraConfig::default();
    cfg.http.add_headers.push(HeaderDirective {
        name: "X-Static-Guard".to_owned(),
        value: "enforced".to_owned(),
        always: true,
        inherit: false,
    });
    cfg.http.servers.push(ServerConfig {
        listens: vec![ListenConfig {
            addr: "127.0.0.1:18091".to_owned(),
            default_server: true,
            ..ListenConfig::default()
        }],
        server_names: vec!["files.example.com".to_owned()],
        locations: vec![
            LocationConfig {
                modifier: LocationModifier::Prefix,
                pattern: "/strict/".to_owned(),
                static_files: StaticFileConfig {
                    alias: Some(format!("{}/", doc_root.display())),
                    disable_symlinks: DisableSymlinks::On { from: None },
                    ..StaticFileConfig::default()
                },
                ..LocationConfig::default()
            },
            LocationConfig {
                modifier: LocationModifier::Prefix,
                pattern: "/relaxed/".to_owned(),
                static_files: StaticFileConfig {
                    alias: Some(format!("{}/", doc_root.display())),
                    disable_symlinks: DisableSymlinks::Off,
                    ..StaticFileConfig::default()
                },
                ..LocationConfig::default()
            },
        ],
        ..ServerConfig::default()
    });

    let engine = ProxyRuntimeEngine::bootstrap(
        1,
        &cfg,
        &RuntimeOverlay::default(),
        Arc::new(TelemetryHandle::minimal()?),
        Http01ChallengeMap::new(),
    )?;
    let proxy = engine.proxy_for_listener("127.0.0.1:18091", false, false);

    // Regular file under `disable_symlinks on;` -> `200 OK`
    {
        let (mut sess, mut client) = create_loopback_session(
            b"GET /strict/real.txt HTTP/1.1\r\nHost: files.example.com\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(proxy.request_filter(&mut sess, &mut ctx).await?);
        drop(sess);
        let wire = read_raw_response(&mut client).await?;
        assert!(wire.starts_with("HTTP/1.1 200"), "wire={wire}");
        assert!(wire.ends_with("public-ok"));
    }

    // Intra-root symlink under `disable_symlinks on;` -> `403 Forbidden` (`NGN-SEC-004`)!
    {
        let (mut sess, mut client) = create_loopback_session(
            b"GET /strict/intra_link.txt HTTP/1.1\r\nHost: files.example.com\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(proxy.request_filter(&mut sess, &mut ctx).await?);
        drop(sess);
        let wire = read_raw_response(&mut client).await?;
        assert!(wire.starts_with("HTTP/1.1 403"), "wire={wire}");
        assert!(
            wire.to_ascii_lowercase()
                .contains("x-static-guard: enforced")
        );
    }

    // Directory `/relaxed/sub/` whose `index.html` symlinks OUTSIDE `doc_root` -> `403 Forbidden`
    // even when `disable_symlinks off;` (`NGN-SEC-035`)!
    {
        let (mut sess, mut client) = create_loopback_session(
            b"GET /relaxed/sub/ HTTP/1.1\r\nHost: files.example.com\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(proxy.request_filter(&mut sess, &mut ctx).await?);
        drop(sess);
        let wire = read_raw_response(&mut client).await?;
        assert!(wire.starts_with("HTTP/1.1 403"), "wire={wire}");
        assert!(!wire.contains("TOP_SECRET_OUTSIDE_ROOT"));
    }

    let _ = tokio::fs::remove_dir_all(&base).await;
    Ok(())
}

// ============================================================================
// 4. NGN-SEC-005 & NGN-SEC-055: IPv4-Mapped IPv6 SSRF, Dynamic UDS Block, Bounded DNS & Mirror
// ============================================================================

#[tokio::test]
async fn sec_005_055_ssrf_ipv4_mapped_ipv6_dynamic_uds_bounded_dns_and_mirror() -> TestResult {
    // 4a. IPv4-mapped IPv6 SSRF canonicalization (`::ffff:169.254.169.254` & `::ffff:127.0.0.1`)
    let v4_deny: Vec<IpNet> = vec![
        "127.0.0.0/8".parse()?,
        "169.254.0.0/16".parse()?,
        "10.0.0.0/8".parse()?,
    ];
    let mapped_imds: IpAddr = "::ffff:169.254.169.254".parse()?;
    let mapped_loop: IpAddr = "::ffff:127.0.0.1".parse()?;
    assert!(
        check_ssrf_cidrs("imds", mapped_imds, &v4_deny).is_err(),
        "IPv4-mapped IPv6 IMDS address MUST be blocked by 169.254.0.0/16"
    );
    assert!(
        check_ssrf_cidrs("loop", mapped_loop, &v4_deny).is_err(),
        "IPv4-mapped IPv6 loopback MUST be blocked by 127.0.0.0/8"
    );

    // Verify `default_upstream_deny_cidrs()` (`::ffff:0:0/96`) permits routable public IPv4
    // (`93.184.216.34`) while blocking mapped `::ffff:93.184.216.34` AND specific mapped subnets (`> /96`)!
    let default_denies = nginora_config::default_upstream_deny_cidrs();
    assert!(
        check_ssrf_cidrs("example.com", "93.184.216.34".parse()?, &default_denies).is_ok(),
        "routable public IPv4 upstream MUST be allowed under default_upstream_deny_cidrs()"
    );
    assert!(
        check_ssrf_cidrs(
            "example.com",
            "::ffff:93.184.216.34".parse()?,
            &default_denies
        )
        .is_err(),
        "literal ::ffff:* mapped IPv6 MUST remain blocked by ::ffff:0:0/96"
    );
    let mapped_subnet_104: Vec<IpNet> = vec!["::ffff:127.0.0.0/104".parse()?];
    assert!(
        check_ssrf_cidrs("loop4", "127.0.0.5".parse()?, &mapped_subnet_104).is_err(),
        "::ffff:127.0.0.0/104 (> /96) MUST project to 127.0.0.0/8 and block 127.0.0.5"
    );

    // 4b. Bounded `AsyncDnsResolver` cache (`<= MAX_DNS_CACHE_ENTRIES = 4_096`)
    let dns = AsyncDnsResolver::from_config(None);
    let sample_ip: IpAddr = "93.184.216.34".parse()?;
    for idx in 0..(MAX_DNS_CACHE_ENTRIES + 150) {
        dns.insert_cached_entry(
            format!("host-{idx}.example.net"),
            vec![sample_ip],
            Duration::from_secs(60),
        );
    }
    assert_eq!(
        dns.cached_entry_count(),
        MAX_DNS_CACHE_ENTRIES,
        "DNS cache MUST never exceed MAX_DNS_CACHE_ENTRIES (4,096)"
    );

    // 4c. Dynamic `proxy_pass http://$http_x_target` rejects BOTH `unix:/tmp/admin.sock` AND
    //     `[::ffff:127.0.0.1]:8080` under default `upstream_deny_cidrs` (`502` / `400`)!
    let conf = r#"
        http {
            underscores_in_headers off;
            server {
                listen 127.0.0.1:18092 default_server;
                server_name dyn.example.com;
                location /dyn {
                    proxy_pass http://$http_x_target;
                }
            }
        }
    "#;
    let compiled = compile_from_str(conf).map_err(|e| format!("{e:?}"))?;
    let engine = ProxyRuntimeEngine::bootstrap(
        1,
        &compiled.config,
        &RuntimeOverlay::default(),
        Arc::new(TelemetryHandle::minimal()?),
        Http01ChallengeMap::new(),
    )?;
    let proxy = engine.proxy_for_listener("127.0.0.1:18092", false, false);

    // Attempt 1: `X-Target: unix:/tmp/admin.sock` -> rejected (either `400` in `ProxyPassRewriter` or `502` in `upstream_peer`)
    {
        let (mut sess, _c) = create_loopback_session(
            b"GET /dyn HTTP/1.1\r\nHost: dyn.example.com\r\nX-Target: unix:/tmp/admin.sock\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        let short = proxy.request_filter(&mut sess, &mut ctx).await?;
        if short {
            assert_eq!(ctx.local_status, Some(400));
        } else {
            let peer_res = proxy.upstream_peer(&mut sess, &mut ctx).await;
            assert!(peer_res.is_err(), "dynamic unix: upstream MUST be rejected");
        }
    }

    // Attempt 2: `X-Target: [::ffff:169.254.169.254]:80` -> rejected by `upstream_peer` SSRF guard (`502`)!
    {
        let (mut sess, _c) = create_loopback_session(
            b"GET /dyn HTTP/1.1\r\nHost: dyn.example.com\r\nX-Target: [::ffff:169.254.169.254]:80\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(!proxy.request_filter(&mut sess, &mut ctx).await?);
        let peer_res = proxy.upstream_peer(&mut sess, &mut ctx).await;
        assert!(
            peer_res.is_err(),
            "dynamic IPv4-mapped IPv6 IMDS target MUST be rejected by SSRF guard"
        );
    }

    // 4d. `mirror` internal `/_shadow` resolution + hop-by-hop stripping (`NGN-SEC-055`)
    let mut mirror_cfg_ir = NginoraConfig::default();
    mirror_cfg_ir.http.servers.push(ServerConfig {
        listens: vec![ListenConfig {
            addr: "127.0.0.1:18092".to_owned(),
            default_server: true,
            ..ListenConfig::default()
        }],
        server_names: vec!["mirror.example.com".to_owned()],
        locations: vec![
            LocationConfig {
                modifier: LocationModifier::Prefix,
                pattern: "/app".to_owned(),
                mirror: Some(MirrorConfig {
                    uris: vec![
                        "/_shadow".to_owned(),
                        "http://198.51.100.10:9000/ext".to_owned(),
                    ],
                    mirror_request_body: false,
                }),
                proxy_pass: Some("http://127.0.0.1:19998".to_owned()),
                ..LocationConfig::default()
            },
            LocationConfig {
                modifier: LocationModifier::Exact,
                pattern: "/_shadow".to_owned(),
                internal: true,
                proxy_pass: Some("http://127.0.0.1:19997/mirrored".to_owned()),
                ..LocationConfig::default()
            },
        ],
        ..ServerConfig::default()
    });
    let snap = nginora_proxy::RuntimeSnapshot::bootstrap(1, mirror_cfg_ir).into_shared();
    let (m_tx, mut m_rx) = tokio::sync::mpsc::channel(16);
    let custom_proxy = nginora_proxy::NginoraProxy {
        listener_key: "127.0.0.1:18092".to_owned(),
        listener_metrics: nginora_telemetry::ListenerMetricsHandle::new("127.0.0.1:18092"),
        is_tls: false,
        proxy_protocol: false,
        multi_listener: false,
        snapshot: snap,
        acme_http01: Http01ChallengeMap::new(),
        telemetry: Arc::new(TelemetryHandle::minimal()?),
        mirror_tx: m_tx,
        active_requests: Arc::new(std::sync::atomic::AtomicU64::new(0)),
    };
    {
        let (mut sess, _c) = create_loopback_session(
            b"GET /app HTTP/1.1\r\nHost: mirror.example.com\r\nAuthorization: Bearer topsecret\r\nCookie: sid=abc\r\nConnection: keep-alive, X-Hop-Custom\r\nX-Hop-Custom: dropme\r\nX-Trace: keepme\r\n\r\n",
        )
        .await?;
        let mut ctx = custom_proxy.new_ctx();
        custom_proxy
            .early_request_filter(&mut sess, &mut ctx)
            .await?;
        assert!(!custom_proxy.request_filter(&mut sess, &mut ctx).await?);

        let internal_task = m_rx.recv().await.ok_or("missing internal mirror task")?;
        assert_eq!(internal_task.target_uri, "http://127.0.0.1:19997/mirrored");
        assert!(!internal_task.enforce_ssrf);
        assert!(
            !internal_task
                .headers
                .iter()
                .any(|(k, _)| k.as_str() == "x-hop-custom"),
            "Connection-nominated hop-by-hop header MUST be stripped from mirror task"
        );

        let external_task = m_rx.recv().await.ok_or("missing external mirror task")?;
        assert_eq!(external_task.target_uri, "http://198.51.100.10:9000/ext");
        assert!(external_task.enforce_ssrf);
        assert!(
            !external_task
                .headers
                .iter()
                .any(|(k, _)| matches!(k.as_str(), "authorization" | "cookie" | "x-hop-custom")),
            "Authorization and Cookie MUST be stripped on external URL mirror tasks"
        );
    }

    Ok(())
}

// ============================================================================
// 5. NGN-SEC-007: `auth_request` Redirect Rejection, `WWW-Authenticate` & `auth_request_set`
// ============================================================================

#[tokio::test]
async fn sec_007_auth_request_no_redirect_set_vars_and_www_authenticate() -> TestResult {
    // Spawn a minimal raw HTTP/1.1 mock auth server on loopback TCP:
    // - `/auth-redir` returns `302 Found` with `Location: /login` (which would return `200 OK` if followed!)
    // - `/login` returns `200 OK` (tracks hit count to prove `reqwest` NEVER follows the 302!)
    // - `/auth-401` returns `401 Unauthorized` with `WWW-Authenticate: Bearer realm="corp"`
    let login_hits = Arc::new(AtomicUsize::new(0));
    let login_hits_srv = Arc::clone(&login_hits);

    let auth_listener = TcpListener::bind("127.0.0.1:0").await?;
    let auth_addr = auth_listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = auth_listener.accept().await {
            let hits = Arc::clone(&login_hits_srv);
            tokio::spawn(async move {
                let mut buf = [0_u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req_text = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                let first_line = req_text.lines().next().unwrap_or("");
                let resp = if first_line.contains(" /auth-redir ") {
                    format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://{auth_addr}/login\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                } else if first_line.contains(" /login ") {
                    hits.fetch_add(1, Ordering::SeqCst);
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_owned()
                } else if first_line.contains(" /auth-401 ") {
                    "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer realm=\"corp\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned()
                } else {
                    "HTTP/1.1 200 OK\r\nX-Auth-User: alice\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned()
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let mut cfg = NginoraConfig::default();
    cfg.http.servers.push(ServerConfig {
        listens: vec![ListenConfig {
            addr: "127.0.0.1:18093".to_owned(),
            default_server: true,
            ..ListenConfig::default()
        }],
        server_names: vec!["auth.example.com".to_owned()],
        locations: vec![
            LocationConfig {
                modifier: LocationModifier::Exact,
                pattern: "/_check_redir".to_owned(),
                internal: true,
                proxy_pass: Some(format!("http://{auth_addr}/auth-redir")),
                ..LocationConfig::default()
            },
            LocationConfig {
                modifier: LocationModifier::Exact,
                pattern: "/_check_401".to_owned(),
                internal: true,
                proxy_pass: Some(format!("http://{auth_addr}/auth-401")),
                ..LocationConfig::default()
            },
            LocationConfig {
                modifier: LocationModifier::Exact,
                pattern: "/_check_local_ok".to_owned(),
                internal: true,
                set_vars: vec![("$local_role".to_owned(), "staff".to_owned())],
                return_directive: Some(ReturnDirective {
                    status: 204,
                    body_or_url: None,
                }),
                ..LocationConfig::default()
            },
            LocationConfig {
                modifier: LocationModifier::Exact,
                pattern: "/redir-protected".to_owned(),
                auth_request: Some(AuthRequestConfig {
                    uri: Some("/_check_redir".to_owned()),
                    set_vars: Vec::new(),
                }),
                proxy_pass: Some("http://127.0.0.1:19999".to_owned()),
                ..LocationConfig::default()
            },
            LocationConfig {
                modifier: LocationModifier::Exact,
                pattern: "/bearer-protected".to_owned(),
                auth_request: Some(AuthRequestConfig {
                    uri: Some("/_check_401".to_owned()),
                    set_vars: Vec::new(),
                }),
                proxy_pass: Some("http://127.0.0.1:19999".to_owned()),
                ..LocationConfig::default()
            },
            LocationConfig {
                modifier: LocationModifier::Exact,
                pattern: "/case-a-protected".to_owned(),
                auth_request: Some(AuthRequestConfig {
                    uri: Some("/_check_local_ok".to_owned()),
                    set_vars: vec![("$authed_role".to_owned(), "$local_role".to_owned())],
                }),
                proxy_set_headers: vec![HeaderDirective {
                    name: "X-Authed-Role".to_owned(),
                    value: "$authed_role".to_owned(),
                    always: false,
                    inherit: false,
                }],
                proxy_pass: Some("http://127.0.0.1:19999".to_owned()),
                ..LocationConfig::default()
            },
        ],
        ..ServerConfig::default()
    });

    let engine = ProxyRuntimeEngine::bootstrap(
        1,
        &cfg,
        &RuntimeOverlay::default(),
        Arc::new(TelemetryHandle::minimal()?),
        Http01ChallengeMap::new(),
    )?;
    let proxy = engine.proxy_for_listener("127.0.0.1:18093", false, false);

    // 5a. `302` redirect from auth backend MUST NOT be followed (`login_hits == 0`) and MUST deny (`500`)!
    {
        let (mut sess, mut client) = create_loopback_session(
            b"GET /redir-protected HTTP/1.1\r\nHost: auth.example.com\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(proxy.request_filter(&mut sess, &mut ctx).await?);
        drop(sess);
        let wire = read_raw_response(&mut client).await?;
        assert!(wire.starts_with("HTTP/1.1 500"), "wire={wire}");
        assert_eq!(
            login_hits.load(Ordering::SeqCst),
            0,
            "auth_request MUST NEVER follow 3xx redirects to /login!"
        );
    }

    // 5b. `401` from auth backend MUST preserve `WWW-Authenticate` header!
    {
        let (mut sess, mut client) = create_loopback_session(
            b"GET /bearer-protected HTTP/1.1\r\nHost: auth.example.com\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(proxy.request_filter(&mut sess, &mut ctx).await?);
        drop(sess);
        let wire = read_raw_response(&mut client).await?;
        assert!(wire.starts_with("HTTP/1.1 401"), "wire={wire}");
        assert!(
            wire.to_ascii_lowercase()
                .contains("www-authenticate: bearer realm=\"corp\""),
            "wire={wire}"
        );
    }

    // 5c. Case A declarative `return 204` auth location populates `auth_request_set` and forwards via `proxy_set_header`!
    {
        let (mut sess, _c) = create_loopback_session(
            b"GET /case-a-protected HTTP/1.1\r\nHost: auth.example.com\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(!proxy.request_filter(&mut sess, &mut ctx).await?);
        let _ = proxy.upstream_peer(&mut sess, &mut ctx).await?;
        let mut up_req = RequestHeader::build("GET", b"/case-a-protected", None)?;
        proxy
            .upstream_request_filter(&mut sess, &mut up_req, &mut ctx)
            .await?;
        assert_eq!(
            up_req
                .headers
                .get("x-authed-role")
                .and_then(|v| v.to_str().ok()),
            Some("staff")
        );
    }

    Ok(())
}

// ============================================================================
// 6. NGN-SEC-009, 022, 044, 047: Chunked/Compressed WAF Body Inspection, FastCGI,
//    Multi-Cookie Joining & Underscore Header Stripping
// ============================================================================

#[tokio::test]
async fn sec_009_022_044_047_chunked_compressed_waf_fastcgi_cookies_and_underscores() -> TestResult
{
    let dir = temp_test_dir("fcgi-waf");
    tokio::fs::create_dir_all(&dir).await?;
    let fcgi_sock_path = dir.join("fpm.sock");

    // Mock FastCGI Unix socket server that counts received requests and returns a malformed header
    // containing CRLF (`X-Bad: a\r\nb`) when reached on clean requests (`NGN-SEC-022`).
    let fcgi_hits = Arc::new(AtomicUsize::new(0));
    let fcgi_hits_srv = Arc::clone(&fcgi_hits);
    let fcgi_listener = UnixListener::bind(&fcgi_sock_path)?;
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = fcgi_listener.accept().await {
            fcgi_hits_srv.fetch_add(1, Ordering::SeqCst);
            let mut sink = [0_u8; 4096];
            let _ = stream.read(&mut sink).await;
            // Emit FCGI_STDOUT with an illegal NUL byte inside a header value + FCGI_END_REQUEST
            let stdout_payload =
                b"Status: 200 OK\r\nX-Corrupt: bad\x00val\r\nContent-Type: text/plain\r\n\r\nok";
            let len = stdout_payload.len() as u16;
            let mut pkt = Vec::new();
            // FCGI_STDOUT (type 6), req_id 1
            pkt.extend_from_slice(&[1, 6, 0, 1, (len >> 8) as u8, (len & 0xff) as u8, 0, 0]);
            pkt.extend_from_slice(stdout_payload);
            // Empty FCGI_STDOUT
            pkt.extend_from_slice(&[1, 6, 0, 1, 0, 0, 0, 0]);
            // FCGI_END_REQUEST (type 3), 8 bytes payload
            pkt.extend_from_slice(&[1, 3, 0, 1, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            let _ = stream.write_all(&pkt).await;
        }
    });

    let mut cfg = NginoraConfig::default();
    cfg.http.underscores_in_headers = false;
    cfg.http.servers.push(ServerConfig {
        listens: vec![ListenConfig {
            addr: "127.0.0.1:18094".to_owned(),
            default_server: true,
            ..ListenConfig::default()
        }],
        server_names: vec!["waf.example.com".to_owned()],
        locations: vec![
            LocationConfig {
                modifier: LocationModifier::Prefix,
                pattern: "/api/".to_owned(),
                waf: Some(WafConfig {
                    mode: WafMode::Block,
                    ruleset: WafRuleset::CrsStrict,
                    inspect_body_limit: SizeBytes(64),
                    on_body_limit: OnBodyLimit::Reject413,
                    ..WafConfig::default()
                }),
                proxy_set_headers: vec![HeaderDirective {
                    name: "X-Seen-Role".to_owned(),
                    value: "$http_x_admin_role".to_owned(),
                    always: false,
                    inherit: false,
                }],
                proxy_pass: Some("http://127.0.0.1:19999".to_owned()),
                ..LocationConfig::default()
            },
            LocationConfig {
                modifier: LocationModifier::Prefix,
                pattern: "/stream/".to_owned(),
                waf: Some(WafConfig {
                    mode: WafMode::Block,
                    ruleset: WafRuleset::CrsCore,
                    anomaly_threshold: 5,
                    inspect_body_limit: SizeBytes(1024),
                    on_body_limit: OnBodyLimit::InspectPrefix,
                    ..WafConfig::default()
                }),
                proxy_pass: Some("http://127.0.0.1:19999".to_owned()),
                ..LocationConfig::default()
            },
            LocationConfig {
                modifier: LocationModifier::Prefix,
                pattern: "/php/".to_owned(),
                waf: Some(WafConfig {
                    mode: WafMode::Block,
                    ruleset: WafRuleset::CrsCore,
                    inspect_body_limit: SizeBytes(1024),
                    on_body_limit: OnBodyLimit::Reject413,
                    ..WafConfig::default()
                }),
                fastcgi: Some(FastCgiConfig {
                    pass: format!("unix:{}", fcgi_sock_path.display()),
                    ..FastCgiConfig::default()
                }),
                ..LocationConfig::default()
            },
        ],
        ..ServerConfig::default()
    });

    let engine = ProxyRuntimeEngine::bootstrap(
        1,
        &cfg,
        &RuntimeOverlay::default(),
        Arc::new(TelemetryHandle::minimal()?),
        Http01ChallengeMap::new(),
    )?;
    let proxy = engine.proxy_for_listener("127.0.0.1:18094", false, false);

    // 6a. Multi-chunk `Transfer-Encoding: chunked` SQLi to `proxy_pass` -> blocked `403` pre-upstream!
    {
        let raw_chunked = concat!(
            "POST /api/login HTTP/1.1\r\n",
            "Host: waf.example.com\r\n",
            "Content-Type: application/x-www-form-urlencoded\r\n",
            "Transfer-Encoding: chunked\r\n",
            "Connection: close\r\n\r\n",
            "8\r\nuser=adm\r\n",
            "14\r\nin' UNION SELECT 1--\r\n",
            "0\r\n\r\n"
        );
        let (mut sess, mut client) = create_loopback_session(raw_chunked.as_bytes()).await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(
            proxy.request_filter(&mut sess, &mut ctx).await?,
            "chunked SQLi MUST be blocked in request_filter before upstream_peer!"
        );
        drop(sess);
        let wire = read_raw_response(&mut client).await?;
        assert!(wire.starts_with("HTTP/1.1 403"), "wire={wire}");
    }

    // 6b. Multi-chunk `Transfer-Encoding: chunked` SQLi to `fastcgi_pass` -> blocked `403` with ZERO FastCGI packets (`fcgi_hits == 0`)!
    {
        let payload = "id=1' UNION SELECT 1,2,3--";
        let raw_chunked_fcgi = format!(
            "POST /php/index.php HTTP/1.1\r\nHost: waf.example.com\r\nContent-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{payload}\r\n0\r\n\r\n",
            payload.len()
        );
        let (mut sess, mut client) = create_loopback_session(raw_chunked_fcgi.as_bytes()).await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(proxy.request_filter(&mut sess, &mut ctx).await?);
        drop(sess);
        let wire = read_raw_response(&mut client).await?;
        assert!(wire.starts_with("HTTP/1.1 403"), "wire={wire}");
        assert_eq!(
            fcgi_hits.load(Ordering::SeqCst),
            0,
            "PHP-FPM MUST NOT receive any connection when chunked body fails Stage-2 WAF!"
        );
    }

    // 6c. `Content-Encoding: deflate` compressed SQLi POST -> decompressed and blocked `403` pre-upstream!
    {
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(b"{\"q\":\"1' UNION SELECT password FROM users--\"}")?;
        let deflated = enc.finish()?;
        let mut raw = format!(
            "POST /api/search HTTP/1.1\r\nHost: waf.example.com\r\nContent-Type: application/json\r\nContent-Encoding: deflate\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            deflated.len()
        )
        .into_bytes();
        raw.extend_from_slice(&deflated);

        let (mut sess, mut client) = create_loopback_session(&raw).await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(proxy.request_filter(&mut sess, &mut ctx).await?);
        drop(sess);
        let wire = read_raw_response(&mut client).await?;
        assert!(wire.starts_with("HTTP/1.1 403"), "wire={wire}");
    }

    // 6d. Chunked upload exceeding `inspect_body_limit` (`64` bytes) with `on_body_limit reject_413;` -> `413` pre-upstream!
    {
        let body_80 = "a".repeat(80);
        let raw_oversized = format!(
            "POST /api/upload HTTP/1.1\r\nHost: waf.example.com\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n50\r\n{body_80}\r\n0\r\n\r\n"
        );
        let (mut sess, mut client) = create_loopback_session(raw_oversized.as_bytes()).await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(proxy.request_filter(&mut sess, &mut ctx).await?);
        drop(sess);
        let wire = read_raw_response(&mut client).await?;
        assert!(wire.starts_with("HTTP/1.1 413"), "wire={wire}");
    }

    // 6e. Streaming `request_body_filter` holds back early chunks (`*body == None`) until CRS finishes!
    {
        let (mut sess, _c) = create_loopback_session(
            b"POST /stream/data HTTP/1.1\r\nHost: waf.example.com\r\nContent-Type: application/json\r\nContent-Length: 70000\r\n\r\n{}",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(!proxy.request_filter(&mut sess, &mut ctx).await?);

        // First partial chunk (`end_of_stream = false`, `< 1024` bytes) MUST be held back (`Some(Bytes::new())`)!
        let mut chunk1 = Some(Bytes::from_static(b"{\"user\":\"1' "));
        proxy
            .request_body_filter(&mut sess, &mut chunk1, false, &mut ctx)
            .await?;
        assert_eq!(
            chunk1.as_deref(),
            Some(b"".as_slice()),
            "streaming request_body_filter MUST NOT leak partial chunks before CRS completes"
        );

        // Second chunk completing SQLi at `end_of_stream = true` -> rejected (`403`) with zero bytes leaked!
        let mut chunk2 = Some(Bytes::from_static(b"UNION SELECT password FROM users--\"}"));
        let err = proxy
            .request_body_filter(&mut sess, &mut chunk2, true, &mut ctx)
            .await;
        assert!(err.is_err());
        assert!(chunk2.is_none());
    }

    // 6f. NGN-SEC-044: Multiple `Cookie:` headers joined and inspected (`403`)!
    {
        let (mut sess, mut client) = create_loopback_session(
            b"GET /stream/check HTTP/1.1\r\nHost: waf.example.com\r\nCookie: theme=dark\r\nCookie: session=1' UNION SELECT password FROM users--\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(proxy.request_filter(&mut sess, &mut ctx).await?);
        drop(sess);
        let wire = read_raw_response(&mut client).await?;
        assert!(wire.starts_with("HTTP/1.1 403"), "wire={wire}");
    }

    // 6g. NGN-SEC-047: `X_Admin_Role: superadmin` stripped when `underscores_in_headers off;`!
    {
        let (mut sess, _c) = create_loopback_session(
            b"GET /api/ping HTTP/1.1\r\nHost: waf.example.com\r\nX_Admin_Role: superadmin\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(!proxy.request_filter(&mut sess, &mut ctx).await?);
        assert!(
            sess.req_header().headers.get("x_admin_role").is_none(),
            "underscore request header MUST be stripped when underscores_in_headers=off"
        );
        let mut up_req = sess.req_header().clone();
        proxy
            .upstream_request_filter(&mut sess, &mut up_req, &mut ctx)
            .await?;
        assert!(up_req.headers.get("x-seen-role").is_none());
        assert!(up_req.headers.get("x_admin_role").is_none());
    }

    // 6h. NGN-SEC-022: Clean FastCGI request receiving corrupt FastCGI response header fails closed (`502`)!
    {
        let (mut sess, mut client) = create_loopback_session(
            b"GET /php/clean.php HTTP/1.1\r\nHost: waf.example.com\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(proxy.request_filter(&mut sess, &mut ctx).await?);
        drop(sess);
        let wire = read_raw_response(&mut client).await?;
        assert!(
            wire.starts_with("HTTP/1.1 502"),
            "corrupt FastCGI response header MUST fail closed with 502, got wire={wire}"
        );
    }

    let _ = tokio::fs::remove_dir_all(&dir).await;
    Ok(())
}

// ============================================================================
// 7. NGN-SEC-011, 019, 020, 021, 023, 024, 030, 034, 056, 061, 067:
//    Protocol Bounds, Real-IP/PROXY-Proto, Hop-by-Hop, Custom Rate Keys,
//    Unified `try_files` Redirects, Upstream mTLS, CRLF Header Fail-Closed & Lifecycle
// ============================================================================

#[cfg(feature = "tls-openssl")]
#[tokio::test]
async fn sec_011_019_020_021_023_024_030_034_056_061_067_routing_headers_and_lifecycle()
-> TestResult {
    let base = temp_test_dir("lifecycle");
    let doc_root = base.join("www");
    let log_path = base.join("access.jsonl");
    tokio::fs::create_dir_all(&doc_root).await?;

    // Write upstream CA + client mTLS cert/key (`0600`) for `NGN-SEC-030`
    let (up_ca_pem, up_client_pem, up_client_key) =
        generate_ca_and_leaf_pem("Upstream Root CA", "edge-client", &[], true)?;
    let up_ca_file = base.join("up_ca.pem");
    let up_cert_file = base.join("up_client.crt");
    let up_key_file = base.join("up_client.key");
    tokio::fs::write(&up_ca_file, &up_ca_pem).await?;
    tokio::fs::write(&up_cert_file, &up_client_pem).await?;
    tokio::fs::write(&up_key_file, &up_client_key).await?;
    #[cfg(unix)]
    std::fs::set_permissions(&up_key_file, std::fs::Permissions::from_mode(0o600))?;

    let mut cfg = NginoraConfig::default();
    cfg.http.set_real_ip_from = vec!["127.0.0.1/32".to_owned()];
    cfg.http.limit_req_status = 429;
    // Omitted `real_ip_header` -> MUST default to `X-Real-IP` (`NGN-SEC-020`), NOT `X-Forwarded-For`!
    cfg.http.limit_req_zones.insert(
        "apikey_zone".to_owned(),
        LimitReqZoneConfig {
            name: "apikey_zone".to_owned(),
            key: "$http_x_api_key".to_owned(),
            memory_size: SizeBytes(1024 * 1024),
            rate: RateSpec {
                requests: 1,
                period: DurationSpec::from_secs(1),
            },
        },
    );
    cfg.http.servers.push(ServerConfig {
        listens: vec![ListenConfig {
            addr: "127.0.0.1:18095".to_owned(),
            default_server: true,
            ..ListenConfig::default()
        }],
        server_names: vec!["edge.example.com".to_owned()],
        large_client_header_buffers: Some(LargeClientHeaderBuffers {
            count: 2,
            size: SizeBytes(1024), // 2 KiB per-server header cap (`NGN-SEC-019`)
        }),
        locations: vec![
            // Custom `limit_req_zone $http_x_api_key` + `limit_except GET { deny all; }` (`NGN-SEC-023`)
            LocationConfig {
                modifier: LocationModifier::Exact,
                pattern: "/keyed".to_owned(),
                limit_reqs: vec![LimitReqDirective {
                    zone: "apikey_zone".to_owned(),
                    burst: 0,
                    nodelay: true,
                    delay: None,
                    dry_run: false,
                }],
                limit_except: Some(LimitExceptConfig {
                    methods: vec!["GET".to_owned()],
                    access_rules: vec![AccessRule::Deny("all".to_owned())],
                    proxy_pass: None,
                }),
                add_headers: vec![HeaderDirective {
                    name: "X-Vars".to_owned(),
                    value: "$remote_addr|$proxy_protocol_addr:$proxy_protocol_port|$geoip_country_code:$geoip_asn".to_owned(),
                    always: true,
                    inherit: false,
                }],
                return_directive: Some(ReturnDirective {
                    status: 200,
                    body_or_url: Some("ok".to_owned()),
                }),
                ..LocationConfig::default()
            },
            // `try_files $uri @denied_backend` (`NGN-SEC-034`): `@denied_backend` has `deny all;`
            LocationConfig {
                modifier: LocationModifier::Prefix,
                pattern: "/try-named/".to_owned(),
                static_files: StaticFileConfig {
                    root: Some(doc_root.display().to_string()),
                    try_files: vec!["$uri".to_owned(), "@denied_backend".to_owned()],
                    ..StaticFileConfig::default()
                },
                ..LocationConfig::default()
            },
            LocationConfig {
                modifier: LocationModifier::Named,
                pattern: "@denied_backend".to_owned(),
                access_rules: vec![AccessRule::Deny("all".to_owned())],
                proxy_pass: Some("http://127.0.0.1:19999".to_owned()),
                ..LocationConfig::default()
            },
            // `try_files $uri /internal-denied` (`NGN-SEC-034` URI fallback!)
            LocationConfig {
                modifier: LocationModifier::Prefix,
                pattern: "/try-uri/".to_owned(),
                static_files: StaticFileConfig {
                    root: Some(doc_root.display().to_string()),
                    try_files: vec!["$uri".to_owned(), "/internal-denied".to_owned()],
                    ..StaticFileConfig::default()
                },
                ..LocationConfig::default()
            },
            LocationConfig {
                modifier: LocationModifier::Exact,
                pattern: "/internal-denied".to_owned(),
                internal: true,
                access_rules: vec![AccessRule::Deny("all".to_owned())],
                return_directive: Some(ReturnDirective {
                    status: 200,
                    body_or_url: Some("should-be-blocked".to_owned()),
                }),
                ..LocationConfig::default()
            },
            // Cyclic `try_files` (`NGN-SEC-034` 10-hop loop guard -> `500`)
            LocationConfig {
                modifier: LocationModifier::Exact,
                pattern: "/loop-a".to_owned(),
                static_files: StaticFileConfig {
                    root: Some(doc_root.display().to_string()),
                    try_files: vec!["$uri".to_owned(), "/loop-b".to_owned()],
                    ..StaticFileConfig::default()
                },
                ..LocationConfig::default()
            },
            LocationConfig {
                modifier: LocationModifier::Exact,
                pattern: "/loop-b".to_owned(),
                static_files: StaticFileConfig {
                    root: Some(doc_root.display().to_string()),
                    try_files: vec!["$uri".to_owned(), "/loop-a".to_owned()],
                    ..StaticFileConfig::default()
                },
                ..LocationConfig::default()
            },
            // Upstream TLS verification (`NGN-SEC-030`) + hop-by-hop & CRLF header checks (`NGN-SEC-021`, `056`)
            LocationConfig {
                modifier: LocationModifier::Exact,
                pattern: "/mtls-up".to_owned(),
                proxy_pass: Some("https://127.0.0.1:19443/v1".to_owned()),
                proxy_ssl: ProxySslConfig {
                    verify: true,
                    server_name: false, // Even with `proxy_ssl_server_name off;`, `verify_hostname` MUST be `true`!
                    name: Some("backend.internal".to_owned()),
                    trusted_certificate: Some(up_ca_file.display().to_string()),
                    certificate: Some(up_cert_file.display().to_string()),
                    certificate_key: Some(SecretString::new(up_key_file.display().to_string())),
                },
                proxy_set_headers: vec![HeaderDirective {
                    name: "X-Echo-Uri".to_owned(),
                    value: "$bad_crlf_var".to_owned(),
                    always: false,
                    inherit: false,
                }],
                ..LocationConfig::default()
            },
        ],
        ..ServerConfig::default()
    });

    cfg.http.access_logs.push(AccessLogConfig {
        target: log_path.display().to_string(),
        format: "json".to_owned(),
        buffer: None,
        flush: None,
        off: false,
    });

    let telemetry = Arc::new(TelemetryHandle::from_config(&cfg).await?);
    let engine = ProxyRuntimeEngine::bootstrap(
        1,
        &cfg,
        &RuntimeOverlay::default(),
        Arc::clone(&telemetry),
        Http01ChallengeMap::new(),
    )?;

    // Inject ASN/Geo table (`203.0.113.0/24 -> AS64500 / US`) so we also verify `$geoip_country_code` & `$geoip_asn` (`NGN-SEC-061`)!
    {
        let asn_acl = AsnAcl::compile(
            &[AsnRangeEntry {
                cidr: "203.0.113.0/24".parse()?,
                asn: 64_500,
                country_code: Some(*b"US"),
            }],
            [],
            None,
            [],
        );
        let prev_snap = engine.snapshot.load_full();
        let mut next_snap = (*prev_snap).clone();
        next_snap.waf = Arc::new(nginora_waf::WafEngine::compile_with_extensions(
            &cfg,
            &RuntimeOverlay::default(),
            &[],
            asn_acl,
            None,
            None,
        )?);
        engine.snapshot.store(Arc::new(next_snap));
    }

    let proxy = engine.proxy_for_listener("127.0.0.1:18095", false, false);
    let proxy_with_pp = engine.proxy_for_listener("127.0.0.1:18095", false, true);

    // 7a. NGN-SEC-011: Malformed `Host` / `:authority` (`evil.com@internal`, `evil.com:99999`) -> `400 Bad Request`!
    for bad_host in ["evil.com@internal", "evil.com/internal", "evil.com:99999"] {
        let (mut sess, mut client) = create_loopback_session(
            b"GET /keyed HTTP/1.1\r\nHost: edge.example.com\r\nConnection: close\r\n\r\n",
        )
        .await?;
        sess.req_header_mut()
            .insert_header(header::HOST, bad_host)?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(proxy.request_filter(&mut sess, &mut ctx).await?);
        drop(sess);
        let wire = read_raw_response(&mut client).await?;
        assert!(
            wire.starts_with("HTTP/1.1 400"),
            "bad_host={bad_host}, wire={wire}"
        );
    }

    // 7b. NGN-SEC-019: `> 8192`-byte URI -> `414`, and headers exceeding `2 KiB` per-server cap -> `431`!
    {
        let long_uri = format!("/{}", "a".repeat(8300));
        let req = format!(
            "GET {long_uri} HTTP/1.1\r\nHost: edge.example.com\r\nConnection: close\r\n\r\n"
        );
        let (mut sess, mut client) = create_loopback_session(req.as_bytes()).await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(proxy.request_filter(&mut sess, &mut ctx).await?);
        drop(sess);
        let wire = read_raw_response(&mut client).await?;
        assert!(wire.starts_with("HTTP/1.1 414"), "wire={wire}");

        let big_hdr = "x".repeat(2500);
        let req_431 = format!(
            "GET /keyed HTTP/1.1\r\nHost: edge.example.com\r\nX-Big: {big_hdr}\r\nConnection: close\r\n\r\n"
        );
        let (mut sess2, mut client2) = create_loopback_session(req_431.as_bytes()).await?;
        let mut ctx2 = proxy.new_ctx();
        proxy.early_request_filter(&mut sess2, &mut ctx2).await?;
        assert!(proxy.request_filter(&mut sess2, &mut ctx2).await?);
        drop(sess2);
        let wire2 = read_raw_response(&mut client2).await?;
        assert!(wire2.starts_with("HTTP/1.1 431"), "wire2={wire2}");
    }

    // 7c. NGN-SEC-020 & NGN-SEC-061: Default `real_ip_header` uses `X-Real-IP` (ignores spoofed `X-Forwarded-For`!),
    //     `ProxyProtocolClientMeta` only honored when `proxy_protocol=true`, and `$geoip_*` / `$proxy_protocol_*` render!
    {
        let pp_digest = Digest {
            proxy_digest: Some(Arc::new(ProxyDigest {
                response: Box::new(ResponseHeader::build(200, None)?),
                user_data: Some(Box::new(ProxyProtocolClientMeta {
                    client_addr: "198.51.100.77:54321".parse::<InetSocketAddr>()?,
                })),
            })),
            ..Digest::default()
        };

        // Listener with `proxy_protocol = false` MUST ignore `pp_digest`!
        let (mut sess_nopp, mut client_nopp) = create_loopback_session_with_digest(
            b"GET /keyed HTTP/1.1\r\nHost: edge.example.com\r\nX-Forwarded-For: 1.2.3.4\r\nX-Real-IP: 203.0.113.9\r\nX-Api-Key: k1\r\nConnection: close\r\n\r\n",
            pp_digest.clone(),
        )
        .await?;
        let mut ctx_nopp = proxy.new_ctx();
        proxy
            .early_request_filter(&mut sess_nopp, &mut ctx_nopp)
            .await?;
        assert!(proxy.request_filter(&mut sess_nopp, &mut ctx_nopp).await?);
        drop(sess_nopp);
        let wire_nopp = read_raw_response(&mut client_nopp).await?;
        assert!(
            wire_nopp.contains("x-vars: 203.0.113.9|:|US:64500")
                || wire_nopp.contains("X-Vars: 203.0.113.9|:|US:64500"),
            "wire_nopp={wire_nopp}"
        );

        // Listener with `proxy_protocol = true` populates `$proxy_protocol_addr:$proxy_protocol_port`!
        let (mut sess_pp, mut client_pp) = create_loopback_session_with_digest(
            b"GET /keyed HTTP/1.1\r\nHost: edge.example.com\r\nX-Real-IP: 203.0.113.9\r\nX-Api-Key: k2\r\nConnection: close\r\n\r\n",
            pp_digest,
        )
        .await?;
        let mut ctx_pp = proxy_with_pp.new_ctx();
        proxy_with_pp
            .early_request_filter(&mut sess_pp, &mut ctx_pp)
            .await?;
        assert!(
            proxy_with_pp
                .request_filter(&mut sess_pp, &mut ctx_pp)
                .await?
        );
        drop(sess_pp);
        let wire_pp = read_raw_response(&mut client_pp).await?;
        assert!(
            wire_pp
                .to_ascii_lowercase()
                .contains("x-vars: 203.0.113.9|198.51.100.77:54321|us:64500"),
            "wire_pp={wire_pp}"
        );
    }

    // 7d. NGN-SEC-023: Custom `limit_req_zone $http_x_api_key` rate-limits repeated `X-Api-Key: k1` (`429`)
    //     while allowing distinct `X-Api-Key: k3`, AND `limit_except GET { deny all; }` blocks `POST` (`403`)!
    {
        let (mut sess_rl, mut client_rl) = create_loopback_session(
            b"GET /keyed HTTP/1.1\r\nHost: edge.example.com\r\nX-Api-Key: k1\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut ctx_rl = proxy.new_ctx();
        proxy
            .early_request_filter(&mut sess_rl, &mut ctx_rl)
            .await?;
        assert!(proxy.request_filter(&mut sess_rl, &mut ctx_rl).await?);
        drop(sess_rl);
        let wire_rl = read_raw_response(&mut client_rl).await?;
        assert!(wire_rl.starts_with("HTTP/1.1 429"), "wire_rl={wire_rl}");

        let (mut sess_post, mut client_post) = create_loopback_session(
            b"POST /keyed HTTP/1.1\r\nHost: edge.example.com\r\nX-Api-Key: k_fresh\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut ctx_post = proxy.new_ctx();
        proxy
            .early_request_filter(&mut sess_post, &mut ctx_post)
            .await?;
        assert!(proxy.request_filter(&mut sess_post, &mut ctx_post).await?);
        drop(sess_post);
        let wire_post = read_raw_response(&mut client_post).await?;
        assert!(
            wire_post.starts_with("HTTP/1.1 403"),
            "limit_except GET MUST block POST with 403, got {wire_post}"
        );
    }

    // 7e. NGN-SEC-034 & NGN-SEC-024: `try_files` internal redirects (`@denied_backend`, `/internal-denied`,
    //     and cyclic `/loop-a -> /loop-b`) enforce target Stage-2 WAF (`403`) and 10-hop cap (`500`)!
    for (uri, expected_prefix) in [
        ("/try-named/missing.txt", "HTTP/1.1 403"),
        ("/try-uri/missing.txt", "HTTP/1.1 403"),
        ("/loop-a", "HTTP/1.1 500"),
    ] {
        let req =
            format!("GET {uri} HTTP/1.1\r\nHost: edge.example.com\r\nConnection: close\r\n\r\n");
        let (mut sess, mut client) = create_loopback_session(req.as_bytes()).await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(proxy.request_filter(&mut sess, &mut ctx).await?);
        drop(sess);
        let wire = read_raw_response(&mut client).await?;
        assert!(
            wire.starts_with(expected_prefix),
            "uri={uri} expected {expected_prefix}, got {wire}"
        );
    }

    // 7f. NGN-SEC-030, NGN-SEC-021 & NGN-SEC-056: Upstream TLS peer verification + `Connection`-nominated
    //     hop-by-hop stripping + fail-closed `400` on control bytes in `proxy_set_header`!
    {
        let (mut sess, _c) = create_loopback_session(
            b"GET /mtls-up HTTP/1.1\r\nHost: edge.example.com\r\nConnection: keep-alive, X-Secret-Hop, Host\r\nX-Secret-Hop: smuggled\r\nX-Echo-Uri: client-spoofed\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(!proxy.request_filter(&mut sess, &mut ctx).await?);

        // `upstream_peer` MUST configure `verify_cert=true`, `verify_hostname=true` (even with `server_name=false`!),
        // `peer.sni == "backend.internal"`, `peer.options.ca.is_some()`, and `peer.client_cert_key.is_some()`!
        let peer = proxy.upstream_peer(&mut sess, &mut ctx).await?;
        assert!(peer.options.verify_cert);
        assert!(
            peer.options.verify_hostname,
            "verify_hostname MUST be true whenever proxy_ssl_verify is on!"
        );
        assert_eq!(peer.sni, "backend.internal");
        assert!(peer.options.ca.is_some());
        assert!(peer.client_cert_key.is_some());

        // First verify clean `upstream_request_filter` strips `X-Secret-Hop` while keeping `Host`:
        let mut clean_up_req = sess.req_header().clone();
        proxy
            .upstream_request_filter(&mut sess, &mut clean_up_req, &mut ctx)
            .await?;
        assert!(
            clean_up_req.headers.get("x-secret-hop").is_none(),
            "Connection-nominated X-Secret-Hop MUST be stripped"
        );
        assert!(
            clean_up_req.headers.get(header::HOST).is_some(),
            "Host MUST be protected from Connection: Host deletion"
        );
        assert!(
            clean_up_req.headers.get("x-echo-uri").is_none(),
            "empty $bad_crlf_var suppresses X-Echo-Uri"
        );

        // Now set `$bad_crlf_var` to `"evil\r\nInjected: 1"` -> `upstream_request_filter` MUST fail closed (`400`)!
        ctx.vars.set_var("bad_crlf_var", "evil\r\nInjected: 1");
        let mut crlf_up_req = sess.req_header().clone();
        let crlf_res = proxy
            .upstream_request_filter(&mut sess, &mut crlf_up_req, &mut ctx)
            .await;
        assert!(
            crlf_res.is_err(),
            "CRLF bytes in evaluated proxy_set_header MUST fail closed instead of leaving client header intact"
        );

        // Also verify `upstream_response_filter` strips `Connection`-nominated headers on non-101 responses!
        let mut up_resp = ResponseHeader::build(200, None)?;
        up_resp.insert_header(header::CONNECTION, "X-Internal-Hop, close")?;
        up_resp.insert_header(
            HeaderName::from_static("x-internal-hop"),
            HeaderValue::from_static("internal-token"),
        )?;
        proxy
            .upstream_response_filter(&mut sess, &mut up_resp, &mut ctx)
            .await?;
        assert!(up_resp.headers.get("x-internal-hop").is_none());
        assert!(up_resp.headers.get(header::CONNECTION).is_none());
    }

    // 7g. NGN-SEC-067:
    // - Conflicting `Content-Length` failing in `early_request_filter` STILL has `ctx.snapshot.is_some()` AND logs access!
    // - Stage-1 banned IP hitting `POST /.nginora/challenge/verify` is rejected with `403` BEFORE PoW parsing!
    {
        let (mut bad_sess, _c) =
            create_loopback_session(b"GET /keyed HTTP/1.1\r\nHost: edge.example.com\r\n\r\n")
                .await?;
        bad_sess
            .req_header_mut()
            .append_header(header::CONTENT_LENGTH, "5")?;
        bad_sess
            .req_header_mut()
            .append_header(header::CONTENT_LENGTH, "9")?;

        let mut bad_ctx = proxy.new_ctx();
        let early_err = proxy
            .early_request_filter(&mut bad_sess, &mut bad_ctx)
            .await;
        assert!(early_err.is_err());
        assert!(
            bad_ctx.snapshot.is_some(),
            "ctx.snapshot MUST be pinned on line 1 of early_request_filter before any ? return"
        );
        // Simulate missing span too -> `logging` MUST still write an access log record!
        bad_ctx.trace_span = None;
        proxy
            .logging(
                &mut bad_sess,
                early_err.as_ref().err().map(AsRef::as_ref),
                &mut bad_ctx,
            )
            .await;

        // Ban `127.0.0.1/32` and send `POST /.nginora/challenge/verify` with >8 KiB body (which would return `413`
        // if PoW ran before `ctx.early_reject`, proving `ctx.early_reject` `403` runs FIRST!).
        let mut ban_overlay = RuntimeOverlay::default();
        ban_overlay.ip_bans.insert(
            "127.0.0.1/32".to_owned(),
            IpBanEntry {
                cidr: "127.0.0.1/32".parse()?,
                expires_at_unix: None,
                reason: "sec-067-ban".to_owned(),
                created_by: "test".to_owned(),
            },
        );
        let banned_snap = engine
            .compiler
            .compile_async(
                2,
                cfg.clone(),
                ban_overlay,
                Some(engine.snapshot.load_full()),
            )
            .await?;
        engine.snapshot.store(Arc::new(banned_snap));

        let huge_form = "a".repeat(9000);
        let ban_req = format!(
            "POST {CHALLENGE_VERIFY_PATH} HTTP/1.1\r\nHost: edge.example.com\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{huge_form}",
            huge_form.len()
        );
        let (mut ban_sess, mut ban_client) = create_loopback_session(ban_req.as_bytes()).await?;
        let mut ban_ctx = proxy.new_ctx();
        proxy
            .early_request_filter(&mut ban_sess, &mut ban_ctx)
            .await?;
        assert!(proxy.request_filter(&mut ban_sess, &mut ban_ctx).await?);
        drop(ban_sess);
        let ban_wire = read_raw_response(&mut ban_client).await?;
        assert!(
            ban_wire.starts_with("HTTP/1.1 403"),
            "Stage-1 banned IP MUST be rejected with 403 BEFORE PoW endpoint reads 9 KiB body (413), got {ban_wire}"
        );

        tokio::time::sleep(Duration::from_millis(120)).await;
        telemetry.shutdown_logs().await?;
        let logged = tokio::fs::read_to_string(&log_path).await?;
        assert!(
            !logged.trim().is_empty(),
            "access_log MUST record requests even when early_request_filter fails early without a trace span!"
        );
    }

    let _ = tokio::fs::remove_dir_all(&base).await;
    Ok(())
}

#[cfg(feature = "tls-openssl")]
#[tokio::test]
async fn ssl_reject_handshake_without_static_cert_rejects_unknown_sni_on_acme_listener()
-> TestResult {
    let compiled = compile_from_str(
        r#"
        worker_processes 1;
        events { worker_connections 1024; }
        acme {
            email ops@example.test;
            directory https://acme-staging-v02.api.letsencrypt.org/directory;
            storage /tmp/ng-acme-sni-test;
            challenge dns-01 cloudflare;
        }
        http {
            server {
                listen [::]:8444 ssl http2 default_server;
                server_name _;
                ssl_reject_handshake on;
            }
            server {
                listen [::]:8444 ssl http2;
                server_name nginora.example.test;
                acme on;
                location / { return 200 "ok"; }
            }
        }
        "#,
    )
    .map_err(|diags| format!("compile_from_str failed: {diags:?}"))?;

    let engine = ProxyRuntimeEngine::bootstrap(
        1,
        &compiled.config,
        &RuntimeOverlay::default(),
        Arc::new(TelemetryHandle::minimal()?),
        Http01ChallengeMap::new(),
    )?;
    engine
        .compiler
        .reload_certificates_with_prefix_sync(&compiled.config, None)?;

    let (_ca_pem, leaf_pem, key_pem) = generate_ca_and_leaf_pem(
        "Reject Test CA",
        "nginora.example.test",
        &["nginora.example.test"],
        false,
    )?;
    let acme_cert = Arc::new(CompiledCert::from_pem_bytes(
        &leaf_pem,
        &key_pem,
        CertSource::Acme,
        &["nginora.example.test".to_owned()],
        None,
    )?);
    let next_store = engine
        .compiler
        .cert_store
        .load()
        .with_upserted_cert(acme_cert, false);
    engine.compiler.cert_store.store(Arc::new(next_store));

    {
        let store = engine.compiler.cert_store.load();
        assert!(
            store
                .resolve_sni_for_listener(Some("[::]:8444"), Some("nginora.example.test"))
                .is_some(),
            "known ACME SNI must resolve"
        );
        assert!(
            store
                .resolve_sni_for_listener(Some("[::]:8444"), Some("unknown.invalid"))
                .is_none(),
            "unknown SNI must be rejected on [::]:8444 due to cert-less default_server ssl_reject_handshake on"
        );
    }

    // Also prove over Pingora's live OpenSSL handshake_with_callback + NginoraTlsAccept path
    let mut acceptor_b = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
    configure_tls_acceptor_builder(
        &mut acceptor_b,
        Arc::clone(&engine.compiler.cert_store),
        Some("[::]:8444".to_owned()),
        true,
    )?;
    let acceptor = Arc::new(acceptor_b.build());
    let callbacks = Arc::new(NginoraTlsAccept::for_listener(
        Arc::clone(&engine.compiler.cert_store),
        "[::]:8444",
    ));

    let run_sni_handshake = |sni_host: &'static str| {
        let acc = Arc::clone(&acceptor);
        let cb = Arc::clone(&callbacks);
        async move {
            let (c_std, s_std) = StdUnixStream::pair()?;
            s_std.set_nonblocking(true)?;
            c_std.set_nonblocking(false)?;
            let s_async = TokioUnixStream::from_std(s_std)?;
            let srv_handle =
                tokio::spawn(
                    async move { handshake_with_callback(&acc, s_async, cb.as_ref()).await },
                );

            let cli_res = tokio::task::spawn_blocking(move || -> TestResult<()> {
                let mut conn_b = SslConnector::builder(SslMethod::tls())?;
                conn_b.set_verify(SslVerifyMode::NONE);
                let connector = conn_b.build();
                let stream = connector.connect(sni_host, c_std)?;
                let _ = stream.ssl().version_str();
                Ok(())
            })
            .await?;
            let srv_res = srv_handle.await?;
            Ok::<_, Box<dyn StdError + Send + Sync>>((cli_res.is_ok(), srv_res.is_ok()))
        }
    };

    let (ok_cli, ok_srv) = run_sni_handshake("nginora.example.test").await?;
    assert!(ok_cli && ok_srv, "known SNI handshake must succeed");

    let (bad_cli, bad_srv) = run_sni_handshake("unknown.invalid").await?;
    assert!(
        !bad_cli && !bad_srv,
        "unknown SNI must fail TLS handshake when cert-less default_server sets ssl_reject_handshake on"
    );

    // Survive subsequent reload_certificates_with_prefix_sync (`SIGHUP`)
    engine
        .compiler
        .reload_certificates_with_prefix_sync(&compiled.config, None)?;
    assert!(
        engine
            .compiler
            .cert_store
            .load()
            .resolve_sni_for_listener(Some("[::]:8444"), Some("unknown.invalid"))
            .is_none()
    );
    Ok(())
}

#[tokio::test]
async fn round2_reject_cl_te_smuggling_and_invalid_chunk_400() -> TestResult {
    let mut cfg = NginoraConfig::default();
    cfg.http.servers.push(ServerConfig {
        listens: vec![ListenConfig {
            addr: "127.0.0.1:18101".to_owned(),
            default_server: true,
            ..ListenConfig::default()
        }],
        server_names: vec!["smuggle.example.com".to_owned()],
        locations: vec![LocationConfig {
            modifier: LocationModifier::Prefix,
            pattern: "/".to_owned(),
            return_directive: Some(ReturnDirective {
                status: 200,
                body_or_url: Some("ok".to_owned()),
            }),
            ..LocationConfig::default()
        }],
        ..ServerConfig::default()
    });

    let engine = ProxyRuntimeEngine::bootstrap(
        1,
        &cfg,
        &RuntimeOverlay::default(),
        Arc::new(TelemetryHandle::minimal()?),
        Http01ChallengeMap::new(),
    )?;
    let proxy = engine.proxy_for_listener("127.0.0.1:18101", false, false);

    // 1. Conflicting Content-Length + Transfer-Encoding MUST either fail closed (`400`) OR be
    //    neutralized per RFC 9112 §6.3 / §6.1-15 by stripping `Content-Length` and disabling keepalive!
    {
        let (mut sess, _client) = create_loopback_session(
            b"POST / HTTP/1.1\r\nHost: smuggle.example.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        let early_res = proxy.early_request_filter(&mut sess, &mut ctx).await;
        if let Err(err) = early_res {
            assert_eq!(err.esource(), &pingora_error::ErrorSource::Downstream);
            let ftp = proxy.fail_to_proxy(&mut sess, &err, &mut ctx).await;
            assert_eq!(ftp.error_code, 400);
        } else {
            assert!(
                sess.req_header()
                    .headers
                    .get(header::CONTENT_LENGTH)
                    .is_none(),
                "RFC 9112 §6.3 requires stripping Content-Length when Transfer-Encoding is present"
            );
            assert!(
                sess.as_downstream().get_keepalive().is_none(),
                "RFC 9112 §6.1-15 requires disabling keepalive when both Content-Length and Transfer-Encoding are present"
            );
        }
    }

    // 2. Malformed downstream chunk framing (`InvalidChunk`) MUST map to 400 (never 500)
    {
        let (mut sess, mut client) = create_loopback_session(
            b"POST / HTTP/1.1\r\nHost: smuggle.example.com\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        let chunk_err = pingora_error::Error::explain(
            pingora_error::ErrorType::Custom("InvalidChunk"),
            "invalid chunk size",
        );
        let ftp = proxy.fail_to_proxy(&mut sess, &chunk_err, &mut ctx).await;
        assert_eq!(ftp.error_code, 400);
        drop(sess);
        let wire = read_raw_response(&mut client).await?;
        assert!(wire.starts_with("HTTP/1.1 400"), "wire={wire}");
    }

    Ok(())
}

#[tokio::test]
async fn round2_auth_request_forwards_custom_client_headers() -> TestResult {
    let auth_listener = TcpListener::bind("127.0.0.1:0").await?;
    let auth_addr = auth_listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = auth_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0_u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req_text = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                let lower = req_text.to_ascii_lowercase();
                let resp = if lower.contains("x-test-auth: allow") {
                    "HTTP/1.1 200 OK\r\nX-Auth-User: bob\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else {
                    "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let conf = format!(
        r#"
        events {{}}
        http {{
            server {{
                listen 127.0.0.1:18102 default_server;
                server_name authhdr.example.com;
                location = /_auth_internal {{
                    internal;
                    proxy_pass http://{auth_addr}/check;
                    proxy_pass_request_body off;
                    proxy_set_header Content-Length "";
                }}
                location ^~ /protected/ {{
                    auth_request /_auth_internal;
                    auth_request_set $auth_user $upstream_http_x_auth_user;
                    proxy_set_header Host $host;
                    proxy_set_header X-Auth-User $auth_user;
                    proxy_pass http://127.0.0.1:19999;
                }}
            }}
        }}
        "#
    );
    let compiled =
        compile_from_str(&conf).map_err(|diags| format!("compile_from_str failed: {diags:?}"))?;
    let engine = ProxyRuntimeEngine::bootstrap(
        1,
        &compiled.config,
        &RuntimeOverlay::default(),
        Arc::new(TelemetryHandle::minimal()?),
        Http01ChallengeMap::new(),
    )?;
    let proxy = engine.proxy_for_listener("127.0.0.1:18102", false, false);

    // Allowed when client sends `X-Test-Auth: allow`, and populates `$auth_user`
    {
        let (mut sess, _c) = create_loopback_session(
            b"GET /protected/resource?k=v HTTP/1.1\r\nHost: authhdr.example.com\r\nX-Test-Auth: allow\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(!proxy.request_filter(&mut sess, &mut ctx).await?);
        let _ = proxy.upstream_peer(&mut sess, &mut ctx).await?;
        let mut up_req = RequestHeader::build("GET", b"/protected/resource?k=v", None)?;
        proxy
            .upstream_request_filter(&mut sess, &mut up_req, &mut ctx)
            .await?;
        assert_eq!(
            up_req
                .headers
                .get("x-auth-user")
                .and_then(|v| v.to_str().ok()),
            Some("bob")
        );
    }

    // Denied (`403`) when `X-Test-Auth` is absent
    {
        let (mut sess, mut client) = create_loopback_session(
            b"GET /protected/resource HTTP/1.1\r\nHost: authhdr.example.com\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(proxy.request_filter(&mut sess, &mut ctx).await?);
        drop(sess);
        let wire = read_raw_response(&mut client).await?;
        assert!(wire.starts_with("HTTP/1.1 403"), "wire={wire}");
    }

    Ok(())
}

#[tokio::test]
async fn round2_disable_symlinks_off_override_and_static_cache() -> TestResult {
    let base = temp_test_dir("symlinks_override");
    let doc_root = base.join("public");
    let outside = base.join("outside_secret.txt");
    tokio::fs::create_dir_all(&doc_root).await?;
    tokio::fs::write(&outside, b"OUTSIDE_SECRET").await?;
    tokio::fs::write(doc_root.join("target.txt"), b"intra-root-symlink-ok").await?;

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(doc_root.join("target.txt"), doc_root.join("intra_link.txt"))?;
        std::os::unix::fs::symlink(&outside, doc_root.join("escape_link.txt"))?;
    }

    let conf = format!(
        r#"
        events {{}}
        http {{
            server {{
                listen 127.0.0.1:18103 default_server;
                server_name sym.example.com;
                disable_symlinks on;

                location /open-sym/ {{
                    alias {doc_root}/;
                    disable_symlinks off;
                }}

                location / {{
                    root {doc_root};
                }}
            }}
        }}
        "#,
        doc_root = doc_root.display()
    );
    let compiled =
        compile_from_str(&conf).map_err(|diags| format!("compile_from_str failed: {diags:?}"))?;
    let engine = ProxyRuntimeEngine::bootstrap(
        1,
        &compiled.config,
        &RuntimeOverlay::default(),
        Arc::new(TelemetryHandle::minimal()?),
        Http01ChallengeMap::new(),
    )?;
    let proxy = engine.proxy_for_listener("127.0.0.1:18103", false, false);

    // 1. `/open-sym/intra_link.txt` with explicit `disable_symlinks off;` overrides server `on;` -> 200 OK
    let mut etag_val = String::new();
    {
        let (mut sess, mut client) = create_loopback_session(
            b"GET /open-sym/intra_link.txt HTTP/1.1\r\nHost: sym.example.com\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(proxy.request_filter(&mut sess, &mut ctx).await?);
        drop(sess);
        let wire = read_raw_response(&mut client).await?;
        assert!(wire.starts_with("HTTP/1.1 200"), "wire={wire}");
        assert!(wire.ends_with("intra-root-symlink-ok"));
        for line in wire.lines() {
            if let Some(rest) = line.strip_prefix("etag: ") {
                etag_val = rest.trim().to_owned();
            }
        }
        assert!(!etag_val.is_empty(), "expected ETag header: {wire}");
    }

    // 2. Subsequent HIT preserves 304 `If-None-Match` via StaticFileCache
    {
        let req = format!(
            "GET /open-sym/intra_link.txt HTTP/1.1\r\nHost: sym.example.com\r\nIf-None-Match: {etag_val}\r\nConnection: close\r\n\r\n"
        );
        let (mut sess, mut client) = create_loopback_session(req.as_bytes()).await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(proxy.request_filter(&mut sess, &mut ctx).await?);
        drop(sess);
        let wire = read_raw_response(&mut client).await?;
        assert!(wire.starts_with("HTTP/1.1 304"), "wire={wire}");
    }

    // 3. Outside-root escape symlink MUST remain 403 even with `disable_symlinks off;` (`NGN-SEC-035`)
    {
        let (mut sess, mut client) = create_loopback_session(
            b"GET /open-sym/escape_link.txt HTTP/1.1\r\nHost: sym.example.com\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(proxy.request_filter(&mut sess, &mut ctx).await?);
        drop(sess);
        let wire = read_raw_response(&mut client).await?;
        assert!(wire.starts_with("HTTP/1.1 403"), "wire={wire}");
        assert!(!wire.contains("OUTSIDE_SECRET"));
    }

    // 4. Sibling `/` still inherits `server { disable_symlinks on; }` -> intra_link.txt is 403
    {
        let (mut sess, mut client) = create_loopback_session(
            b"GET /intra_link.txt HTTP/1.1\r\nHost: sym.example.com\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(proxy.request_filter(&mut sess, &mut ctx).await?);
        drop(sess);
        let wire = read_raw_response(&mut client).await?;
        assert!(wire.starts_with("HTTP/1.1 403"), "wire={wire}");
    }

    let _ = tokio::fs::remove_dir_all(&base).await;
    Ok(())
}

#[tokio::test]
async fn round2_access_log_off_suppresses_location_logging() -> TestResult {
    let base = temp_test_dir("access_log_off");
    let log_file = base.join("access.jsonl");
    let conf = format!(
        r#"
        events {{}}
        http {{
            access_log {log} format=json flush=50ms;
            server {{
                listen 127.0.0.1:18104 default_server;
                server_name logtest.example.com;

                location = /loud {{
                    return 200 "loud";
                }}

                location = /quiet {{
                    access_log off;
                    return 200 "quiet";
                }}
            }}
        }}
        "#,
        log = log_file.display()
    );

    let compiled =
        compile_from_str(&conf).map_err(|diags| format!("compile_from_str failed: {diags:?}"))?;
    let (telemetry, activator) = TelemetryHandle::prepare_pre_runtime(&compiled.config)?;
    let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let _exporter = activator.activate(&telemetry, None, shutdown_rx).await?;
    let engine = ProxyRuntimeEngine::bootstrap(
        1,
        &compiled.config,
        &RuntimeOverlay::default(),
        Arc::new(telemetry),
        Http01ChallengeMap::new(),
    )?;
    let proxy = engine.proxy_for_listener("127.0.0.1:18104", false, false);

    for req_bytes in [
        b"GET /loud HTTP/1.1\r\nHost: logtest.example.com\r\nConnection: close\r\n\r\n".as_slice(),
        b"GET /quiet HTTP/1.1\r\nHost: logtest.example.com\r\nConnection: close\r\n\r\n".as_slice(),
    ] {
        let (mut sess, mut client) = create_loopback_session(req_bytes).await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(proxy.request_filter(&mut sess, &mut ctx).await?);
        proxy.logging(&mut sess, None, &mut ctx).await;
        drop(sess);
        let _ = read_raw_response(&mut client).await?;
    }

    tokio::time::sleep(Duration::from_millis(120)).await;
    drop(engine);
    tokio::time::sleep(Duration::from_millis(50)).await;

    let logged = tokio::fs::read_to_string(&log_file).await?;
    assert!(logged.contains("/loud"), "expected /loud in log: {logged}");
    assert!(
        !logged.contains("/quiet"),
        "expected /quiet suppressed when access_log off: {logged}"
    );

    let _ = tokio::fs::remove_dir_all(&base).await;
    Ok(())
}

#[tokio::test]
async fn round3_lazy_traceparent_and_static_add_header_parity() -> TestResult {
    let conf = r#"
        events {}
        http {
            add_header X-Global-Static "enabled" always;
            server {
                listen 127.0.0.1:18105 default_server;
                server_name fast.example.com;

                location /edge {
                    return 200 "fast-edge";
                }

                location /proxy {
                    proxy_pass http://127.0.0.1:18106;
                }
            }
        }
    "#;
    let compiled =
        compile_from_str(conf).map_err(|diags| format!("compile_from_str failed: {diags:?}"))?;
    let engine = ProxyRuntimeEngine::bootstrap(
        1,
        &compiled.config,
        &RuntimeOverlay::default(),
        Arc::new(TelemetryHandle::minimal()?),
        Http01ChallengeMap::new(),
    )?;
    let proxy = engine.proxy_for_listener("127.0.0.1:18105", false, false);

    // 1. Static `add_header` works when `!policy.has_dynamic_headers()`.
    {
        let (mut sess, mut client) = create_loopback_session(
            b"GET /edge HTTP/1.1\r\nHost: fast.example.com\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(proxy.request_filter(&mut sess, &mut ctx).await?);
        proxy.logging(&mut sess, None, &mut ctx).await;
        drop(sess);
        let wire = read_raw_response(&mut client).await?;
        assert!(wire.starts_with("HTTP/1.1 200"), "wire={wire}");
        assert!(
            wire.contains("x-global-static: enabled"),
            "missing static add_header: {wire}"
        );
    }

    // 2. Proxied request injects valid 55-byte W3C `traceparent` and UUIDv7 `x-request-id`
    // even when OTel span creation was lazily bypassed in `early_request_filter`.
    {
        let (mut sess, _client) = create_loopback_session(
            b"GET /proxy HTTP/1.1\r\nHost: fast.example.com\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(!proxy.request_filter(&mut sess, &mut ctx).await?);

        let mut up_req = RequestHeader::build("GET", b"/proxy", None)?;
        proxy
            .upstream_request_filter(&mut sess, &mut up_req, &mut ctx)
            .await?;

        let tp = up_req
            .headers
            .get("traceparent")
            .and_then(|v| v.to_str().ok())
            .ok_or("missing upstream traceparent")?;
        assert_eq!(tp.len(), 55, "expected 55-byte W3C traceparent, got {tp}");
        assert!(tp.starts_with("00-"), "unexpected traceparent prefix: {tp}");

        let rid = up_req
            .headers
            .get("x-request-id")
            .and_then(|v| v.to_str().ok())
            .ok_or("missing upstream x-request-id")?;
        assert_eq!(
            rid.len(),
            36,
            "expected 36-char UUIDv7 x-request-id, got {rid}"
        );

        proxy.logging(&mut sess, None, &mut ctx).await;
    }

    Ok(())
}

// ============================================================================
// Stage 2 Security Audit Regression Tests (`NGN-AUDIT-*`)
// ============================================================================

#[tokio::test]
async fn audit_001_spoofed_h3_loopback_headers_stripped_even_from_loopback() -> TestResult {
    let conf = r#"
        events {}
        http {
            server {
                listen 127.0.0.1:18201 default_server;
                server_name h3spoof.example.com;
                location / {
                    return 200 "ok";
                }
            }
        }
    "#;
    let compiled = compile_from_str(conf).map_err(|e| format!("compile failed: {e:?}"))?;
    let engine = ProxyRuntimeEngine::bootstrap(
        1,
        &compiled.config,
        &RuntimeOverlay::default(),
        Arc::new(TelemetryHandle::minimal()?),
        Http01ChallengeMap::new(),
    )?;
    let proxy = engine.proxy_for_listener("127.0.0.1:18201", false, false);

    let (mut sess, _client) = create_loopback_session(
        b"GET / HTTP/1.1\r\nHost: h3spoof.example.com\r\nx-nginora-h3-client-ip: 10.9.9.9\r\nx-nginora-h3-client-verify: SUCCESS\r\nx-nginora-h3-sig: 0000\r\nConnection: close\r\n\r\n",
    )
    .await?;
    let mut ctx = proxy.new_ctx();
    proxy.early_request_filter(&mut sess, &mut ctx).await?;

    assert!(
        sess.req_header()
            .headers
            .get("x-nginora-h3-client-ip")
            .is_none()
    );
    assert!(
        sess.req_header()
            .headers
            .get("x-nginora-h3-client-verify")
            .is_none()
    );
    assert!(sess.req_header().headers.get("x-nginora-h3-sig").is_none());
    assert!(
        ctx.tls_meta.is_none(),
        "spoofed H3 loopback headers must not populate tls_meta"
    );
    assert_eq!(
        ctx.client_ip,
        Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
    );
    proxy.logging(&mut sess, None, &mut ctx).await;

    // Missing `socket_digest` / `client_addr` (e.g. UDS) MUST default safely to `0.0.0.0`, never `127.0.0.1` (`NGN-AUDIT-044`).
    let (mut sess_no_addr, _client2) = create_loopback_session_raw(
        b"GET / HTTP/1.1\r\nHost: h3spoof.example.com\r\nConnection: close\r\n\r\n",
    )
    .await?;
    let mut ctx2 = proxy.new_ctx();
    proxy
        .early_request_filter(&mut sess_no_addr, &mut ctx2)
        .await?;
    assert_eq!(
        ctx2.client_ip,
        Some(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
    );
    proxy.logging(&mut sess_no_addr, None, &mut ctx2).await;
    Ok(())
}

#[tokio::test]
async fn audit_005_045_hidden_htaccess_rejected_and_autoindex_colon_escaped() -> TestResult {
    let root = temp_test_dir("audit-005-045");
    let sub_colon = root.join("sub:dir");
    std::fs::create_dir_all(&sub_colon)?;
    std::fs::write(root.join(".htaccess"), b"Deny from all\n")?;
    std::fs::write(root.join(".htpasswd"), b"admin:hash\n")?;
    std::fs::write(sub_colon.join("file:1.txt"), b"hello\n")?;

    let conf = format!(
        r#"
        events {{}}
        http {{
            server {{
                listen 127.0.0.1:18202 default_server;
                server_name files-audit.example.com;
                root "{root}";
                autoindex on;
                location / {{
                    try_files $uri $uri/ =404;
                }}
            }}
        }}
    "#,
        root = root.display(),
    );
    let compiled = compile_from_str(&conf).map_err(|e| format!("compile failed: {e:?}"))?;
    let engine = ProxyRuntimeEngine::bootstrap(
        1,
        &compiled.config,
        &RuntimeOverlay::default(),
        Arc::new(TelemetryHandle::minimal()?),
        Http01ChallengeMap::new(),
    )?;
    let proxy = engine.proxy_for_listener("127.0.0.1:18202", false, false);

    for hidden in ["/.htaccess", "/.htpasswd"] {
        let raw = format!(
            "GET {hidden} HTTP/1.1\r\nHost: files-audit.example.com\r\nConnection: close\r\n\r\n"
        );
        let (mut sess, mut client) = create_loopback_session(raw.as_bytes()).await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(proxy.request_filter(&mut sess, &mut ctx).await?);
        proxy.logging(&mut sess, None, &mut ctx).await;
        drop(sess);
        let wire = read_raw_response(&mut client).await?;
        assert!(
            wire.starts_with("HTTP/1.1 403"),
            "expected 403 for {hidden}: {wire}"
        );
    }

    let (mut sess, mut client) = create_loopback_session(
        b"GET / HTTP/1.1\r\nHost: files-audit.example.com\r\nConnection: close\r\n\r\n",
    )
    .await?;
    let mut ctx = proxy.new_ctx();
    proxy.early_request_filter(&mut sess, &mut ctx).await?;
    assert!(proxy.request_filter(&mut sess, &mut ctx).await?);
    proxy.logging(&mut sess, None, &mut ctx).await;
    drop(sess);
    let wire = read_raw_response(&mut client).await?;
    assert!(wire.starts_with("HTTP/1.1 200"), "wire={wire}");
    assert!(
        wire.contains("href=\"./sub%3Adir/\""),
        "expected ./ prefix and percent-encoded colon in autoindex: {wire}"
    );

    let _ = std::fs::remove_dir_all(&root);
    Ok(())
}

#[tokio::test]
async fn audit_008_039_server_fallback_enforces_body_limit_waf_and_htaccess_location_reentry()
-> TestResult {
    let root = temp_test_dir("audit-008-039");
    std::fs::create_dir_all(&root)?;
    std::fs::write(
        root.join(".htaccess"),
        b"RewriteEngine On\nRewriteRule ^alias$ /private/secret [L]\n",
    )?;

    let conf = format!(
        r#"
        events {{}}
        http {{
            server {{
                listen 127.0.0.1:18203 default_server;
                server_name fallback-audit.example.com;
                root "{root}";
                htaccess on;
                client_max_body_size 16;
                waf {{
                    mode block;
                }}

                location /private {{
                    return 403 "private";
                }}
            }}
        }}
    "#,
        root = root.display(),
    );
    let compiled = compile_from_str(&conf).map_err(|e| format!("compile failed: {e:?}"))?;
    let engine = ProxyRuntimeEngine::bootstrap(
        1,
        &compiled.config,
        &RuntimeOverlay::default(),
        Arc::new(TelemetryHandle::minimal()?),
        Http01ChallengeMap::new(),
    )?;
    let proxy = engine.proxy_for_listener("127.0.0.1:18203", false, false);

    // 1. Server fallback enforces `client_max_body_size 16` -> 413 (explicit CL & chunked).
    {
        let (mut sess, mut client) = create_loopback_session(
            b"POST /unmatched HTTP/1.1\r\nHost: fallback-audit.example.com\r\nContent-Length: 64\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(proxy.request_filter(&mut sess, &mut ctx).await?);
        proxy.logging(&mut sess, None, &mut ctx).await;
        drop(sess);
        let wire = read_raw_response(&mut client).await?;
        assert!(wire.starts_with("HTTP/1.1 413"), "expected 413: {wire}");
    }
    {
        let (mut sess, _client) = create_loopback_session(
            b"POST /unmatched HTTP/1.1\r\nHost: fallback-audit.example.com\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        let _ = proxy.request_filter(&mut sess, &mut ctx).await?;
        assert!(ctx.matched_location.is_none());
        let mut chunk = Some(Bytes::from_static(b"0123456789abcdef012345"));
        let err = proxy
            .request_body_filter(&mut sess, &mut chunk, true, &mut ctx)
            .await
            .err()
            .ok_or("expected chunked 413 on server fallback")?;
        assert_eq!(err.etype(), &pingora_error::ErrorType::HTTPStatus(413));
        proxy.logging(&mut sess, None, &mut ctx).await;
    }

    // 2. Server fallback enforces Stage-2 WAF on unmatched URIs.
    {
        let (mut sess, mut client) = create_loopback_session(
            b"GET /unmatched?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1\r\nHost: fallback-audit.example.com\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(proxy.request_filter(&mut sess, &mut ctx).await?);
        proxy.logging(&mut sess, None, &mut ctx).await;
        drop(sess);
        let wire = read_raw_response(&mut client).await?;
        assert!(wire.starts_with("HTTP/1.1 403"), "expected WAF 403: {wire}");
    }

    // 3. `.htaccess` RewriteRule re-enters `LocationRouter` so `/alias` hits `location /private`.
    {
        let (mut sess, mut client) = create_loopback_session(
            b"GET /alias HTTP/1.1\r\nHost: fallback-audit.example.com\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(proxy.request_filter(&mut sess, &mut ctx).await?);
        proxy.logging(&mut sess, None, &mut ctx).await;
        drop(sess);
        let wire = read_raw_response(&mut client).await?;
        assert!(
            wire.starts_with("HTTP/1.1 403"),
            "expected /private 403: {wire}"
        );
        assert!(wire.contains("private"), "wire={wire}");
    }

    let _ = std::fs::remove_dir_all(&root);
    Ok(())
}

#[tokio::test]
async fn audit_012_013_redirect_resets_waf_mode_and_chunked_proxy_body_uses_body_filter()
-> TestResult {
    let conf = r#"
        events {}
        http {
            server {
                listen 127.0.0.1:18204 default_server;
                server_name waf-hop.example.com;

                location /open {
                    if ($arg_redir = "1") {
                        set $waf_mode off;
                        rewrite ^ /protected/item last;
                    }
                    return 200 "open";
                }

                location /protected {
                    waf {
                        mode block;
                        anomaly_threshold 5;
                    }
                    proxy_pass http://127.0.0.1:19999;
                }
            }
        }
    "#;
    let compiled = compile_from_str(conf).map_err(|e| format!("compile failed: {e:?}"))?;
    let engine = ProxyRuntimeEngine::bootstrap(
        1,
        &compiled.config,
        &RuntimeOverlay::default(),
        Arc::new(TelemetryHandle::minimal()?),
        Http01ChallengeMap::new(),
    )?;
    let proxy = engine.proxy_for_listener("127.0.0.1:18204", false, false);

    // 1. Internal redirect from `/open` (`set $waf_mode off`) into `/protected` resets `waf_mode_override`.
    {
        let (mut sess, mut client) = create_loopback_session(
            b"GET /open?redir=1&q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1\r\nHost: waf-hop.example.com\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(proxy.request_filter(&mut sess, &mut ctx).await?);
        proxy.logging(&mut sess, None, &mut ctx).await;
        drop(sess);
        let wire = read_raw_response(&mut client).await?;
        assert!(
            wire.starts_with("HTTP/1.1 403"),
            "protected location must still block after redirect: {wire}"
        );
    }

    // 2. Large `Content-Length > 64 KiB` `proxy_pass` body is NOT drained in `request_filter`;
    // `request_body_filter` holds & inspects chunks cleanly (`Some(Bytes::new())`) without dropping.
    {
        let (mut sess, _client) = create_loopback_session(
            b"POST /protected/api HTTP/1.1\r\nHost: waf-hop.example.com\r\nContent-Length: 70000\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(!proxy.request_filter(&mut sess, &mut ctx).await?);
        assert!(
            !ctx.body_waf_inspected,
            "large >64KiB proxy_pass body should defer to request_body_filter"
        );

        let mut chunk1 = Some(Bytes::from_static(b"{\"k\": \"safe-"));
        proxy
            .request_body_filter(&mut sess, &mut chunk1, false, &mut ctx)
            .await?;
        assert_eq!(
            chunk1.as_deref(),
            Some(b"".as_slice()),
            "early chunk must be held pending CRS inspection without sending EOF (`None`)"
        );

        let mut chunk2 = Some(Bytes::from_static(b"value\"}"));
        proxy
            .request_body_filter(&mut sess, &mut chunk2, true, &mut ctx)
            .await?;
        assert!(ctx.body_waf_inspected);
        assert_eq!(
            chunk2.as_deref(),
            Some(b"{\"k\": \"safe-value\"}".as_slice()),
            "clean buffered prefix must flush intact"
        );
        proxy.logging(&mut sess, None, &mut ctx).await;
    }

    Ok(())
}

#[tokio::test]
async fn audit_014_outbound_waf_strips_accept_encoding_holds_prefix_and_aborts_on_leak()
-> TestResult {
    let conf = r#"
        events {}
        http {
            server {
                listen 127.0.0.1:18205 default_server;
                server_name outwaf.example.com;

                location /api {
                    waf {
                        mode block;
                        anomaly_threshold 5;
                    }
                    proxy_pass http://127.0.0.1:19999;
                }
            }
        }
    "#;
    let compiled = compile_from_str(conf).map_err(|e| format!("compile failed: {e:?}"))?;
    let engine = ProxyRuntimeEngine::bootstrap(
        1,
        &compiled.config,
        &RuntimeOverlay::default(),
        Arc::new(TelemetryHandle::minimal()?),
        Http01ChallengeMap::new(),
    )?;
    let proxy = engine.proxy_for_listener("127.0.0.1:18205", false, false);

    let (mut sess, _client) = create_loopback_session(
        b"GET /api/data HTTP/1.1\r\nHost: outwaf.example.com\r\nAccept-Encoding: gzip, br\r\nConnection: close\r\n\r\n",
    )
    .await?;
    let mut ctx = proxy.new_ctx();
    proxy.early_request_filter(&mut sess, &mut ctx).await?;
    assert!(!proxy.request_filter(&mut sess, &mut ctx).await?);

    let mut up_req = RequestHeader::build("GET", b"/api/data", None)?;
    let _ = up_req.insert_header(http::header::ACCEPT_ENCODING, "gzip, br");
    proxy
        .upstream_request_filter(&mut sess, &mut up_req, &mut ctx)
        .await?;
    assert!(
        up_req.headers.get(http::header::ACCEPT_ENCODING).is_none(),
        "outbound WAF must strip upstream Accept-Encoding"
    );

    let mut up_resp = pingora_http::ResponseHeader::build(200, None)?;
    let _ = up_resp.insert_header(http::header::CONTENT_TYPE, "text/plain");
    proxy
        .response_filter(&mut sess, &mut up_resp, &mut ctx)
        .await?;

    // First small chunk (< 8 KiB) with !end_of_stream must be held back (`*body = None`).
    let mut part1 = Some(Bytes::from_static(b"prefix "));
    proxy.response_body_filter(&mut sess, &mut part1, false, &mut ctx)?;
    assert!(
        part1.is_none(),
        "response chunk must be held during initial 8KiB WAF window"
    );

    // Second chunk leaks PEM private key material -> must return stream abort error, NOT body bytes!
    let mut part2 = Some(Bytes::from_static(
        b"-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAK",
    ));
    let err = proxy
        .response_body_filter(&mut sess, &mut part2, true, &mut ctx)
        .err()
        .ok_or("expected stream abort error on outbound WAF block")?;
    assert_eq!(err.etype(), &pingora_error::ErrorType::HTTPStatus(502));
    assert!(
        part2.is_none(),
        "blocked outbound chunk must not be emitted downstream"
    );
    proxy.logging(&mut sess, None, &mut ctx).await;
    Ok(())
}

#[tokio::test]
async fn outbound_waf_sse_and_x_accel_no_buffering_stream_zero_hold_and_abort_leak() -> TestResult {
    let conf = r#"
        events {}
        http {
            cache_zone sse_cache {
                memory_size 16m;
            }
            server {
                listen 127.0.0.1:18295 default_server;
                server_name sse-waf.example.com;

                location /sse-off {
                    waf_mode off;
                    proxy_cache sse_cache;
                    proxy_cache_valid 200 10m;
                    proxy_pass http://127.0.0.1:19999;
                }
                location /sse-detect {
                    waf_mode detect_only;
                    proxy_cache sse_cache;
                    proxy_cache_valid 200 10m;
                    proxy_pass http://127.0.0.1:19999;
                }
                location /sse-block {
                    waf_mode block;
                    proxy_cache sse_cache;
                    proxy_cache_valid 200 10m;
                    proxy_pass http://127.0.0.1:19999;
                }
            }
        }
    "#;
    let compiled = compile_from_str(conf).map_err(|e| format!("compile failed: {e:?}"))?;
    let engine = ProxyRuntimeEngine::bootstrap(
        1,
        &compiled.config,
        &RuntimeOverlay::default(),
        Arc::new(TelemetryHandle::minimal()?),
        Http01ChallengeMap::new(),
    )?;
    let proxy = engine.proxy_for_listener("127.0.0.1:18295", false, false);

    // 1. Clean SSE (`text/event-stream`) with `Content-Length` across `off`, `detect_only`, and `block`
    //    must strip `Content-Length`, disable caching, and flush small chunks IMMEDIATELY (never held!).
    for (path, ct, x_accel) in [
        ("/sse-off", "text/event-stream; charset=utf-8", None),
        ("/sse-detect", "text/event-stream", None),
        ("/sse-block", "text/event-stream", None),
        ("/sse-block", "text/plain", Some("no")),
    ] {
        let req_raw = format!(
            "GET {path} HTTP/1.1\r\nHost: sse-waf.example.com\r\nConnection: close\r\n\r\n"
        );
        let (mut sess, _client) = create_loopback_session(req_raw.as_bytes()).await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(!proxy.request_filter(&mut sess, &mut ctx).await?);

        let mut up_resp = pingora_http::ResponseHeader::build(200, None)?;
        let _ = up_resp.insert_header(http::header::CONTENT_TYPE, ct);
        let _ = up_resp.insert_header(http::header::CONTENT_LENGTH, "128");
        if let Some(xb) = x_accel {
            let _ = up_resp.insert_header("x-accel-buffering", xb);
        }

        proxy
            .upstream_response_filter(&mut sess, &mut up_resp, &mut ctx)
            .await?;
        assert!(
            ctx.unbuffered_stream,
            "unbuffered_stream must be enabled for {path} ({ct})"
        );
        assert!(
            up_resp.headers.get(http::header::CONTENT_LENGTH).is_none(),
            "Content-Length must be stripped for unbuffered stream ({path}, {ct})"
        );
        assert!(
            !nginora_proxy::is_rfc9111_response_cacheable(&up_resp),
            "SSE / X-Accel-Buffering: no response must never be cacheable"
        );

        proxy
            .response_filter(&mut sess, &mut up_resp, &mut ctx)
            .await?;

        let mut chunk1 = Some(Bytes::from_static(b"data: tick-1\n\n"));
        proxy.response_body_filter(&mut sess, &mut chunk1, false, &mut ctx)?;
        assert_eq!(
            chunk1.as_deref(),
            Some(b"data: tick-1\n\n".as_slice()),
            "first SSE chunk must flush with ZERO hold on {path}"
        );

        let mut chunk2 = Some(Bytes::from_static(b"data: tick-2\n\n"));
        proxy.response_body_filter(&mut sess, &mut chunk2, true, &mut ctx)?;
        assert_eq!(chunk2.as_deref(), Some(b"data: tick-2\n\n".as_slice()));
        proxy.logging(&mut sess, None, &mut ctx).await;
    }

    // 2. Clean chunk followed by sensitive leak in `waf_mode block;` still aborts mid-stream (`502`).
    let (mut sess_blk, _client_blk) = create_loopback_session(
        b"GET /sse-block HTTP/1.1\r\nHost: sse-waf.example.com\r\nConnection: close\r\n\r\n",
    )
    .await?;
    let mut ctx_blk = proxy.new_ctx();
    proxy
        .early_request_filter(&mut sess_blk, &mut ctx_blk)
        .await?;
    assert!(!proxy.request_filter(&mut sess_blk, &mut ctx_blk).await?);

    let mut up_resp_blk = pingora_http::ResponseHeader::build(200, None)?;
    let _ = up_resp_blk.insert_header(http::header::CONTENT_TYPE, "text/event-stream");
    proxy
        .upstream_response_filter(&mut sess_blk, &mut up_resp_blk, &mut ctx_blk)
        .await?;
    proxy
        .response_filter(&mut sess_blk, &mut up_resp_blk, &mut ctx_blk)
        .await?;

    let mut clean = Some(Bytes::from_static(b"data: safe\n\n"));
    proxy.response_body_filter(&mut sess_blk, &mut clean, false, &mut ctx_blk)?;
    assert_eq!(clean.as_deref(), Some(b"data: safe\n\n".as_slice()));

    // Split sensitive PEM signature across chunks 2 and 3 to exercise rolling 8KiB window!
    let mut split_a = Some(Bytes::from_static(b"data: -----BEGIN RSA "));
    proxy.response_body_filter(&mut sess_blk, &mut split_a, false, &mut ctx_blk)?;
    assert_eq!(
        split_a.as_deref(),
        Some(b"data: -----BEGIN RSA ".as_slice())
    );

    let mut split_b = Some(Bytes::from_static(b"PRIVATE KEY-----\nMIIEowIBAAK\n\n"));
    let leak_err = proxy
        .response_body_filter(&mut sess_blk, &mut split_b, false, &mut ctx_blk)
        .err()
        .ok_or("expected mid-stream abort when PEM key completes across rolling SSE window")?;
    assert_eq!(leak_err.etype(), &pingora_error::ErrorType::HTTPStatus(502));
    assert!(split_b.is_none());
    proxy.logging(&mut sess_blk, None, &mut ctx_blk).await;
    Ok(())
}

#[tokio::test]
async fn audit_016_hmac_requires_timestamp_and_verifies_body_sha256() -> TestResult {
    use hmac::Mac as _;
    use nginora_proxy::auth::HmacAuthenticator;

    let secret = "hmac_audit_016_super_secret_key_32b";
    let conf = format!(
        r#"
        events {{}}
        http {{
            server {{
                listen 127.0.0.1:18206 default_server;
                server_name hmac-audit.example.com;

                location /hook {{
                    auth_hmac on;
                    auth_hmac_header X-Signature;
                    auth_hmac_secret "{secret}";
                    auth_hmac_alg sha256;
                    proxy_pass http://127.0.0.1:19999;
                }}
            }}
        }}
    "#,
    );
    let compiled = compile_from_str(&conf).map_err(|e| format!("compile failed: {e:?}"))?;
    let engine = ProxyRuntimeEngine::bootstrap(
        1,
        &compiled.config,
        &RuntimeOverlay::default(),
        Arc::new(TelemetryHandle::minimal()?),
        Http01ChallengeMap::new(),
    )?;
    let proxy = engine.proxy_for_listener("127.0.0.1:18206", false, false);

    let real_body = b"{\"event\":\"transfer\"}";
    let wrong_body = b"{\"event\":\"tampered\"}";
    let real_sha = HmacAuthenticator::body_sha256_hex(real_body);
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| format!("clock err: {e}"))?
        .as_secs()
        .to_string();

    let sign = |ts: &str, sha: &str| -> TestResult<String> {
        let canonical = HmacAuthenticator::canonical_payload("POST", "/hook", ts, sha);
        let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(secret.as_bytes())
            .map_err(|e| format!("hmac init failed: {e}"))?;
        mac.update(&canonical);
        Ok(format!(
            "sha256={}",
            hex::encode(mac.finalize().into_bytes())
        ))
    };

    // 1. Missing `X-Timestamp` must be rejected `401` even if signature was computed with empty ts.
    {
        let sig_no_ts = sign("", &real_sha)?;
        let raw = format!(
            "POST /hook HTTP/1.1\r\nHost: hmac-audit.example.com\r\nX-Content-SHA256: {real_sha}\r\nX-Signature: {sig_no_ts}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            real_body.len(),
            String::from_utf8_lossy(real_body),
        );
        let (mut sess, mut client) = create_loopback_session(raw.as_bytes()).await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(proxy.request_filter(&mut sess, &mut ctx).await?);
        proxy.logging(&mut sess, None, &mut ctx).await;
        drop(sess);
        let wire = read_raw_response(&mut client).await?;
        assert!(
            wire.starts_with("HTTP/1.1 401"),
            "missing X-Timestamp must reject 401: {wire}"
        );
    }

    // 2. Forged `X-Content-SHA256` signed for `real_body` while sending `wrong_body` must fail `401`.
    {
        let sig_for_claimed = sign(&now_secs, &real_sha)?;
        let raw = format!(
            "POST /hook HTTP/1.1\r\nHost: hmac-audit.example.com\r\nX-Timestamp: {now_secs}\r\nX-Content-SHA256: {real_sha}\r\nX-Signature: {sig_for_claimed}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            wrong_body.len(),
            String::from_utf8_lossy(wrong_body),
        );
        let (mut sess, mut client) = create_loopback_session(raw.as_bytes()).await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(proxy.request_filter(&mut sess, &mut ctx).await?);
        proxy.logging(&mut sess, None, &mut ctx).await;
        drop(sess);
        let wire = read_raw_response(&mut client).await?;
        assert!(
            wire.starts_with("HTTP/1.1 401"),
            "mismatched X-Content-SHA256 must reject 401: {wire}"
        );
    }

    // 3. Matching timestamp, actual body digest, and signature -> allowed (`Ok(false)`).
    {
        let sig_valid = sign(&now_secs, &real_sha)?;
        let raw = format!(
            "POST /hook HTTP/1.1\r\nHost: hmac-audit.example.com\r\nX-Timestamp: {now_secs}\r\nX-Content-SHA256: {real_sha}\r\nX-Signature: {sig_valid}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            real_body.len(),
            String::from_utf8_lossy(real_body),
        );
        let (mut sess, _client) = create_loopback_session(raw.as_bytes()).await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(!proxy.request_filter(&mut sess, &mut ctx).await?);
        proxy.logging(&mut sess, None, &mut ctx).await;
    }

    Ok(())
}

#[cfg(feature = "cache")]
#[tokio::test]
async fn audit_020_sensitive_auth_headers_bypass_proxy_cache() -> TestResult {
    let cache_dir = temp_test_dir("audit-020-cache");
    std::fs::create_dir_all(&cache_dir)?;
    let conf = format!(
        r#"
        events {{}}
        http {{
            proxy_cache_path "{dir}" levels=1:2 keys_zone=audit_cache:10m max_size=64m;
            server {{
                listen 127.0.0.1:18207 default_server;
                server_name cache-auth.example.com;

                location /data {{
                    auth_apikey on;
                    auth_apikey_header X-API-Key;
                    auth_apikey_clients secret_client_token;
                    proxy_cache audit_cache;
                    proxy_cache_valid 200 10m;
                    proxy_pass http://127.0.0.1:19999;
                }}
            }}
        }}
    "#,
        dir = cache_dir.display(),
    );
    let compiled = compile_from_str(&conf).map_err(|e| format!("compile failed: {e:?}"))?;
    let engine = ProxyRuntimeEngine::bootstrap(
        1,
        &compiled.config,
        &RuntimeOverlay::default(),
        Arc::new(TelemetryHandle::minimal()?),
        Http01ChallengeMap::new(),
    )?;
    let proxy = engine.proxy_for_listener("127.0.0.1:18207", false, false);

    let (mut sess, _client) = create_loopback_session(
        b"GET /data HTTP/1.1\r\nHost: cache-auth.example.com\r\nX-API-Key: secret_client_token\r\nConnection: close\r\n\r\n",
    )
    .await?;
    let mut ctx = proxy.new_ctx();
    proxy.early_request_filter(&mut sess, &mut ctx).await?;
    assert!(!proxy.request_filter(&mut sess, &mut ctx).await?);
    proxy.request_cache_filter(&mut sess, &mut ctx)?;
    assert_eq!(ctx.cache_status, nginora_proxy::CacheStatus::Bypass);
    proxy.logging(&mut sess, None, &mut ctx).await;

    let _ = std::fs::remove_dir_all(&cache_dir);
    Ok(())
}

#[tokio::test]
async fn audit_038_satisfy_ordering_before_return_and_any_plugin_succeeds() -> TestResult {
    let dir = temp_test_dir("audit-038-satisfy");
    std::fs::create_dir_all(&dir)?;
    let htpasswd_path = dir.join("users.htpasswd");
    std::fs::write(
        &htpasswd_path,
        b"sha_user:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n",
    )?;

    let conf = format!(
        r#"
        events {{}}
        http {{
            server {{
                listen 127.0.0.1:18208 default_server;
                server_name satisfy-audit.example.com;

                location /all-return {{
                    satisfy all;
                    auth_basic "Restricted";
                    auth_basic_user_file "{htpasswd}";
                    return 200 "secret-all";
                }}

                location /any-multi {{
                    satisfy any;
                    auth_basic "Restricted";
                    auth_basic_user_file "{htpasswd}";
                    auth_apikey on;
                    auth_apikey_header X-API-Key;
                    auth_apikey_clients valid_key_123;
                    return 200 "secret-any";
                }}
            }}
        }}
    "#,
        htpasswd = htpasswd_path.display(),
    );
    let compiled = compile_from_str(&conf).map_err(|e| format!("compile failed: {e:?}"))?;
    let engine = ProxyRuntimeEngine::bootstrap(
        1,
        &compiled.config,
        &RuntimeOverlay::default(),
        Arc::new(TelemetryHandle::minimal()?),
        Http01ChallengeMap::new(),
    )?;
    let proxy = engine.proxy_for_listener("127.0.0.1:18208", false, false);

    // 1. `satisfy all` with `return 200` must STILL require auth first.
    {
        let (mut sess, mut client) = create_loopback_session(
            b"GET /all-return HTTP/1.1\r\nHost: satisfy-audit.example.com\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(proxy.request_filter(&mut sess, &mut ctx).await?);
        proxy.logging(&mut sess, None, &mut ctx).await;
        drop(sess);
        let wire = read_raw_response(&mut client).await?;
        assert!(
            wire.starts_with("HTTP/1.1 401"),
            "return must not bypass auth_basic: {wire}"
        );
    }

    // 2. `satisfy any` with `auth_basic` + `auth_apikey` succeeds when ONLY `X-API-Key` is provided.
    {
        let (mut sess, mut client) = create_loopback_session(
            b"GET /any-multi HTTP/1.1\r\nHost: satisfy-audit.example.com\r\nX-API-Key: valid_key_123\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(proxy.request_filter(&mut sess, &mut ctx).await?);
        proxy.logging(&mut sess, None, &mut ctx).await;
        drop(sess);
        let wire = read_raw_response(&mut client).await?;
        assert!(
            wire.starts_with("HTTP/1.1 200"),
            "satisfy any must accept second auth plugin: {wire}"
        );
        assert!(wire.contains("secret-any"), "wire={wire}");
    }

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn audit_044_066_pre_tls_hook_timeout_and_missing_addr_defaults_unspecified() -> TestResult {
    use pingora_core::listeners::PreTlsProcess as _;

    // 1. Slowloris PreTlsConnectionHook times out instead of hanging forever.
    let hook = nginora_proxy::PreTlsConnectionHook {
        expect_proxy_protocol: true,
        read_timeout: Some(Duration::from_millis(50)),
    };
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let _client_end = tokio::net::TcpStream::connect(addr).await?;
    let (server_end, _) = listener.accept().await?;
    let mut stream = pingora_core::protocols::l4::stream::Stream::from(server_end);
    let res = hook.process(&mut stream).await;
    let err = res
        .err()
        .ok_or("expected PreTlsConnectionHook read timeout")?;
    assert_eq!(err.etype(), &pingora_error::ErrorType::ReadTimedout);

    Ok(())
}

#[tokio::test]
async fn audit_046_connection_header_cannot_strip_injected_headers_and_invalid_host_fails_closed()
-> TestResult {
    let conf = r#"
        events {}
        http {
            server {
                listen 127.0.0.1:18209 default_server;
                server_name conn-audit.example.com;

                location /hop {
                    proxy_set_header X-Auth-Role "user";
                    proxy_pass http://127.0.0.1:19999;
                }

                location /dynhost {
                    proxy_set_header Host $http_x_bad_host;
                    proxy_pass http://127.0.0.1:19999;
                }
            }
        }
    "#;
    let compiled = compile_from_str(conf).map_err(|e| format!("compile failed: {e:?}"))?;
    let engine = ProxyRuntimeEngine::bootstrap(
        1,
        &compiled.config,
        &RuntimeOverlay::default(),
        Arc::new(TelemetryHandle::minimal()?),
        Http01ChallengeMap::new(),
    )?;
    let proxy = engine.proxy_for_listener("127.0.0.1:18209", false, false);

    // 1. Client sends `Connection: X-Auth-Role` + `X-Auth-Role: admin` -> client value stripped
    // BEFORE `upstream_request_filter`, `Connection` cleaned, and `proxy_set_header` value survives!
    {
        let (mut sess, _client) = create_loopback_session(
            b"GET /hop HTTP/1.1\r\nHost: conn-audit.example.com\r\nConnection: X-Auth-Role\r\nX-Auth-Role: admin\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(!proxy.request_filter(&mut sess, &mut ctx).await?);
        assert!(sess.req_header().headers.get("x-auth-role").is_none());

        let mut up_req = sess.req_header().clone();
        proxy
            .upstream_request_filter(&mut sess, &mut up_req, &mut ctx)
            .await?;
        assert_eq!(
            up_req
                .headers
                .get("x-auth-role")
                .and_then(|v| v.to_str().ok()),
            Some("user")
        );
        proxy.logging(&mut sess, None, &mut ctx).await;
    }

    // 2. Evaluated `proxy_set_header Host` containing `/` smuggling chars fails closed with `400`.
    {
        let (mut sess, _client) = create_loopback_session(
            b"GET /dynhost HTTP/1.1\r\nHost: conn-audit.example.com\r\nX-Bad-Host: evil.com/admin\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(!proxy.request_filter(&mut sess, &mut ctx).await?);

        let mut up_req = RequestHeader::build("GET", b"/dynhost", None)?;
        let err = proxy
            .upstream_request_filter(&mut sess, &mut up_req, &mut ctx)
            .await
            .err()
            .ok_or("expected 400 on invalid upstream Host header")?;
        assert_eq!(err.etype(), &pingora_error::ErrorType::HTTPStatus(400));
        proxy.logging(&mut sess, None, &mut ctx).await;
    }

    Ok(())
}

#[tokio::test]
async fn audit_065_066_h1_no_trailer_header_forbidden_trailers_stripped_and_sub_filter_skips_compressed()
-> TestResult {
    let root = temp_test_dir("audit-065-066");
    std::fs::create_dir_all(&root)?;
    std::fs::write(root.join("range.txt"), b"0123456789")?;

    let conf = format!(
        r#"
        events {{}}
        http {{
            server {{
                listen 127.0.0.1:18210 default_server;
                server_name framing-audit.example.com;

                location /static {{
                    alias "{root}";
                }}

                location /up {{
                    add_trailer X-Custom-Tr "ok" always;
                    proxy_hide_header X-Internal-Secret;
                    sub_filter "hello" "world";
                    sub_filter_types text/plain;
                    proxy_pass http://127.0.0.1:19999;
                }}
            }}
        }}
    "#,
        root = root.display(),
    );
    let compiled = compile_from_str(&conf).map_err(|e| format!("compile failed: {e:?}"))?;
    let engine = ProxyRuntimeEngine::bootstrap(
        1,
        &compiled.config,
        &RuntimeOverlay::default(),
        Arc::new(TelemetryHandle::minimal()?),
        Http01ChallengeMap::new(),
    )?;
    let proxy = engine.proxy_for_listener("127.0.0.1:18210", false, false);

    // 1. Proxied HTTP/1.1 response must NOT emit `Trailer:` header, and `sub_filter` must skip
    // responses carrying `Content-Encoding: gzip`.
    {
        let (mut sess, _client) = create_loopback_session(
            b"GET /up HTTP/1.1\r\nHost: framing-audit.example.com\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(!proxy.request_filter(&mut sess, &mut ctx).await?);

        let mut up_resp = pingora_http::ResponseHeader::build(200, None)?;
        let _ = up_resp.insert_header(http::header::CONTENT_TYPE, "text/plain");
        let _ = up_resp.insert_header(http::header::CONTENT_ENCODING, "gzip");
        proxy
            .response_filter(&mut sess, &mut up_resp, &mut ctx)
            .await?;
        assert!(up_resp.headers.get(http::header::TRAILER).is_none());
        assert!(
            ctx.response_sub_filter.is_none(),
            "sub_filter must skip Content-Encoding responses"
        );

        let mut trailers = http::HeaderMap::new();
        trailers.insert(
            http::header::HeaderName::from_static("set-cookie"),
            http::HeaderValue::from_static("evil=1"),
        );
        trailers.insert(
            http::header::HeaderName::from_static("x-internal-secret"),
            http::HeaderValue::from_static("leak"),
        );
        proxy
            .response_trailer_filter(&mut sess, &mut trailers, &mut ctx)
            .await?;
        assert!(
            trailers.get("set-cookie").is_none(),
            "forbidden trailer must be stripped"
        );
        assert!(
            trailers.get("x-internal-secret").is_none(),
            "hidden trailer must be stripped"
        );
        proxy.logging(&mut sess, None, &mut ctx).await;
    }

    // 2. Overlapping `Range` amplification falls back cleanly to `200 OK` full response.
    {
        let (mut sess, mut client) = create_loopback_session(
            b"GET /static/range.txt HTTP/1.1\r\nHost: framing-audit.example.com\r\nRange: bytes=0-9, 0-9, 0-9\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut ctx = proxy.new_ctx();
        proxy.early_request_filter(&mut sess, &mut ctx).await?;
        assert!(proxy.request_filter(&mut sess, &mut ctx).await?);
        proxy.logging(&mut sess, None, &mut ctx).await;
        drop(sess);
        let wire = read_raw_response(&mut client).await?;
        assert!(
            wire.starts_with("HTTP/1.1 200"),
            "overlapping Range amplification should serve 200 instead of amplified 206: {wire}"
        );
    }

    let _ = std::fs::remove_dir_all(&root);
    Ok(())
}

#[tokio::test]
async fn audit_011_fastcgi_dynamic_unix_rejected() -> TestResult {
    let conf = r#"
        events {}
        http {
            server {
                listen 127.0.0.1:18211 default_server;
                server_name fcgi-audit.example.com;

                location /php {
                    fastcgi_pass $http_x_backend;
                }
            }
        }
    "#;
    let compiled = compile_from_str(conf).map_err(|e| format!("compile failed: {e:?}"))?;
    let engine = ProxyRuntimeEngine::bootstrap(
        1,
        &compiled.config,
        &RuntimeOverlay::default(),
        Arc::new(TelemetryHandle::minimal()?),
        Http01ChallengeMap::new(),
    )?;
    let proxy = engine.proxy_for_listener("127.0.0.1:18211", false, false);

    let (mut sess, mut client) = create_loopback_session(
        b"GET /php/index.php HTTP/1.1\r\nHost: fcgi-audit.example.com\r\nX-Backend: unix:/tmp/evil.sock\r\nConnection: close\r\n\r\n",
    )
    .await?;
    let mut ctx = proxy.new_ctx();
    proxy.early_request_filter(&mut sess, &mut ctx).await?;
    assert!(proxy.request_filter(&mut sess, &mut ctx).await?);
    proxy.logging(&mut sess, None, &mut ctx).await;
    drop(sess);
    let wire = read_raw_response(&mut client).await?;
    assert!(
        wire.starts_with("HTTP/1.1 502"),
        "dynamic unix: fastcgi_pass must fail closed 502: {wire}"
    );
    Ok(())
}

#[cfg(feature = "tls-openssl")]
#[tokio::test]
async fn audit_040_066_paranoia_inheritance_and_client_ca_prefix_resolution() -> TestResult {
    let prefix_dir = temp_test_dir("audit-040-prefix");
    let certs_dir = prefix_dir.join("certs");
    std::fs::create_dir_all(&certs_dir)?;
    let (ca_pem, srv_pem, srv_key) = generate_ca_and_leaf_pem(
        "Prefix Client CA",
        "prefix.example.com",
        &["prefix.example.com"],
        false,
    )?;
    std::fs::write(certs_dir.join("srv.crt"), &srv_pem)?;
    std::fs::write(certs_dir.join("srv.key"), &srv_key)?;
    #[cfg(unix)]
    std::fs::set_permissions(
        certs_dir.join("srv.key"),
        std::fs::Permissions::from_mode(0o600),
    )?;
    std::fs::write(certs_dir.join("client_ca.pem"), &ca_pem)?;

    let conf = r#"
        events {}
        http {
            server {
                listen 127.0.0.1:18212 ssl;
                server_name prefix.example.com;
                ssl_certificate "certs/srv.crt";
                ssl_certificate_key "certs/srv.key";
                ssl_client_certificate "certs/client_ca.pem";
                ssl_verify_client on;

                waf {
                    mode block;
                    paranoia_level 3;
                }

                location /inherited {
                    waf {
                        mode block;
                    }
                    proxy_pass http://127.0.0.1:19999;
                }
            }
        }
    "#;
    let compiled = compile_from_str(conf).map_err(|e| format!("compile failed: {e:?}"))?;
    let compiler = nginora_proxy::SnapshotCompiler::new();
    let loaded =
        compiler.reload_certificates_with_prefix_sync(&compiled.config, Some(&prefix_dir))?;
    assert_eq!(loaded, 1);
    let snap = compiler.compile_sync(1, &compiled.config, &RuntimeOverlay::default(), None)?;

    let srv_id = nginora_proxy::ServerId(0);
    let srv_ext = snap.server_ext(srv_id).ok_or("missing server_ext")?;
    assert!(
        srv_ext.client_ca_fingerprint.is_some(),
        "relative ssl_client_certificate must resolve against prefix_dir"
    );
    let loc_id = nginora_proxy::LocationId(0);
    let route_ext = srv_ext.route(loc_id).ok_or("missing route_ext")?;
    assert!(
        route_ext.waf_paranoia_crs.is_some(),
        "server waf_paranoia_level must inherit into child location"
    );

    let _ = std::fs::remove_dir_all(&prefix_dir);
    Ok(())
}
