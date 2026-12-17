#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! End-to-end wire & component integration test suite for Nginora v0.2.0
//! Authentication, WebAssembly filters, Distributed Redis GCRA, GeoIP2/MIME WAF,
//! and ACME Route53/RSA/EAB/reconfigure (`tests/v020_auth_waf_acme.rs`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::error::Error as StdError;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use axum::Router;
use axum::extract::State;
use axum::http::StatusCode as AxumStatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use ipnet::IpNet;
use nginora_acme::{
    AcmeConfig, AcmeError, AcmeKeyType, AcmeManager, AcmeOrderClient, AcmeOrderClientFactory,
    Alpn01ChallengeMap, BoxFuture, CertPersistence, Dns01Provider, Dns01ProviderConfig,
    DnsHttpRequest, DnsHttpResponse, DnsHttpTransport, ExternalAccountBindingConfig,
    Http01ChallengeMap, InstantAcmeClient, MockAcmeCaClient, Route53DnsProvider,
    generate_csr_async, sha256_pure,
};
use nginora_admin::ReloadResponse;
use nginora_config::{
    AcmeChallenge, NginoraConfig, ReloadTier, RuntimeOverlay, SecretString, compile_from_str,
};
use nginora_conformance::{
    CaseRequest, MockUpstreamSpec, RunningMockUpstream, RunningNginoraProcess, UpstreamMode,
    UpstreamProtocol, allocate_ephemeral_loopback_addr, ensure_nginora_binary, send_raw_http1,
};
use nginora_proxy::ProxyRuntimeEngine;
use nginora_proxy::auth::HmacAuthenticator;
use nginora_proxy::wasm::{DEFAULT_WASM_FUEL_LIMIT, WasmError, WasmFilterPlugin};
use nginora_telemetry::TelemetryHandle;
use nginora_waf::{MmdbLookupResult, SyntheticMmdbEntry, encode_synthetic_mmdb, sha1_hex};
use openssl::ec::{EcGroup, EcKey};
use openssl::ecdsa::EcdsaSig;
use openssl::hash::{Hasher, MessageDigest};
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::rsa::Rsa;
use openssl::sign::Signer;
use openssl::x509::X509Req;
use pingora_core::protocols::Stream;
use pingora_core::server::configuration::ServerConf;
use pingora_core::server::{RunArgs, Server, ShutdownSignal, ShutdownSignalWatch};
use pingora_proxy::{ProxyHttp, Session};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, DuplexStream};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex as AsyncMutex, Notify, watch};

type TestResult = Result<(), Box<dyn StdError + Send + Sync>>;
type BoxError = Box<dyn StdError + Send + Sync>;

// ============================================================================
// Shared Test Helpers (Live Pingora Proxy, Base64url, JWT, Wasm Builder)
// ============================================================================

struct TestShutdownWatch(Arc<Notify>);

impl ShutdownSignalWatch for TestShutdownWatch {
    fn recv<'life0, 'async_trait>(
        &'life0 self,
    ) -> Pin<Box<dyn Future<Output = ShutdownSignal> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            self.0.notified().await;
            ShutdownSignal::FastShutdown
        })
    }
}

static LIVE_PROXY_LOCK: std::sync::OnceLock<Arc<AsyncMutex<()>>> = std::sync::OnceLock::new();

struct LiveProxyHandle {
    listen_addr: SocketAddr,
    engine: Arc<ProxyRuntimeEngine>,
    shutdown: Arc<Notify>,
    thread: Option<std::thread::JoinHandle<()>>,
    _tempdir: TempDir,
    _lock_guard: tokio::sync::OwnedMutexGuard<()>,
}

impl LiveProxyHandle {
    async fn start_from_conf(conf: &str, listen_addr: SocketAddr) -> Result<Self, BoxError> {
        let lock_guard = Arc::clone(LIVE_PROXY_LOCK.get_or_init(|| Arc::new(AsyncMutex::new(()))))
            .lock_owned()
            .await;
        let compiled = compile_from_str(conf)
            .map_err(|diags| format!("compile_from_str failed: {diags:?}"))?;
        let tempdir = TempDir::new()?;
        let telemetry = Arc::new(TelemetryHandle::minimal()?);
        let engine = Arc::new(ProxyRuntimeEngine::bootstrap(
            1,
            &compiled.config,
            &RuntimeOverlay::default(),
            telemetry,
            Http01ChallengeMap::default(),
        )?);
        engine
            .compiler
            .reload_certificates_with_prefix_sync(&compiled.config, None)?;

        let srv_conf = ServerConf {
            threads: 1,
            work_stealing: false,
            pid_file: tempdir
                .path()
                .join("nginora.pid")
                .to_string_lossy()
                .into_owned(),
            upgrade_sock: tempdir
                .path()
                .join("upgrade.sock")
                .to_string_lossy()
                .into_owned(),
            ..ServerConf::default()
        };

        let mut server = Server::new_with_opt_and_conf(None, srv_conf);
        let bootstrap_handle = server.bootstrap_as_a_service();
        let attached = engine.attach_to_pingora_server(&mut server)?;
        for h in attached
            .listener_handles
            .iter()
            .chain(attached.background_handles.iter())
        {
            h.add_dependency(&bootstrap_handle);
        }

        let shutdown = Arc::new(Notify::new());
        let shutdown_for_srv = Arc::clone(&shutdown);
        let thread = std::thread::spawn(move || {
            server.run(RunArgs {
                shutdown_signal: Box::new(TestShutdownWatch(shutdown_for_srv)),
            });
        });

        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if thread.is_finished() {
                let _ = thread.join();
                return Err(format!("live proxy exited prematurely for {listen_addr}").into());
            }
            if let Ok(stream) = TcpStream::connect(listen_addr).await {
                drop(stream);
                return Ok(Self {
                    listen_addr,
                    engine,
                    shutdown,
                    thread: Some(thread),
                    _tempdir: tempdir,
                    _lock_guard: lock_guard,
                });
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        shutdown.notify_one();
        let _ = thread.join();
        Err(format!("timed out waiting for live proxy on {listen_addr}").into())
    }
}

impl Drop for LiveProxyHandle {
    fn drop(&mut self) {
        self.shutdown.notify_one();
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

fn b64_std(bytes: &[u8]) -> String {
    openssl::base64::encode_block(bytes)
}

fn b64_url_no_pad(bytes: &[u8]) -> String {
    openssl::base64::encode_block(bytes)
        .replace('+', "-")
        .replace('/', "_")
        .trim_end_matches('=')
        .to_owned()
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn sign_hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>, BoxError> {
    let pkey = PKey::hmac(key)?;
    let mut signer = Signer::new(MessageDigest::sha256(), &pkey)?;
    signer.update(data)?;
    Ok(signer.sign_to_vec()?)
}

fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn sign_hs256_jwt(header_json: &str, claims_json: &str, secret: &[u8]) -> Result<String, BoxError> {
    let h = b64_url_no_pad(header_json.as_bytes());
    let p = b64_url_no_pad(claims_json.as_bytes());
    let input = format!("{h}.{p}");
    let sig = sign_hmac_sha256(secret, input.as_bytes())?;
    Ok(format!("{input}.{}", b64_url_no_pad(&sig)))
}

fn sign_rs256_jwt(
    header_json: &str,
    claims_json: &str,
    rsa: &Rsa<openssl::pkey::Private>,
) -> Result<String, BoxError> {
    let h = b64_url_no_pad(header_json.as_bytes());
    let p = b64_url_no_pad(claims_json.as_bytes());
    let input = format!("{h}.{p}");
    let pkey = PKey::from_rsa(rsa.clone())?;
    let mut signer = Signer::new(MessageDigest::sha256(), &pkey)?;
    signer.update(input.as_bytes())?;
    let sig = signer.sign_to_vec()?;
    Ok(format!("{input}.{}", b64_url_no_pad(&sig)))
}

fn sign_es256_jwt(
    header_json: &str,
    claims_json: &str,
    ec: &EcKey<openssl::pkey::Private>,
) -> Result<String, BoxError> {
    let h = b64_url_no_pad(header_json.as_bytes());
    let p = b64_url_no_pad(claims_json.as_bytes());
    let input = format!("{h}.{p}");
    let pkey = PKey::from_ec_key(ec.clone())?;
    let mut signer = Signer::new(MessageDigest::sha256(), &pkey)?;
    signer.update(input.as_bytes())?;
    let der_sig = signer.sign_to_vec()?;
    let ecdsa = EcdsaSig::from_der(&der_sig)?;
    let r = ecdsa.r().to_vec_padded(32)?;
    let s = ecdsa.s().to_vec_padded(32)?;
    let mut raw = Vec::with_capacity(64);
    raw.extend_from_slice(&r);
    raw.extend_from_slice(&s);
    Ok(format!("{input}.{}", b64_url_no_pad(&raw)))
}

async fn create_loopback_session(raw_request: &[u8]) -> Result<(Session, DuplexStream), BoxError> {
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
    Ok((session, client_sock))
}

async fn read_raw_response(client: &mut DuplexStream) -> Result<String, BoxError> {
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut buf)).await;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn build_http1_request(
    method: &str,
    host: &str,
    raw_uri: &str,
    headers: BTreeMap<String, String>,
    body: Option<String>,
) -> CaseRequest {
    CaseRequest {
        method: method.to_owned(),
        host: Some(host.to_owned()),
        raw_uri: raw_uri.to_owned(),
        http_version: None,
        client_ip: None,
        headers,
        body,
        tls_sni: None,
    }
}

// ============================================================================
// 1. `auth_basic` + `auth_basic_user_file` across ALL 5 htpasswd schemes
// ============================================================================

#[tokio::test]
async fn e2e_auth_basic_htpasswd_all_five_schemes() -> TestResult {
    let upstream = RunningMockUpstream::spawn(
        "auth_basic_up".to_owned(),
        MockUpstreamSpec {
            protocol: UpstreamProtocol::Http1,
            mode: UpstreamMode::EchoJson,
            ..MockUpstreamSpec::default()
        },
    )
    .await?;

    let dir = TempDir::new()?;
    let htpasswd_path = dir.path().join("htpasswd");

    // Dynamically generate a real {SSHA} entry (salted SHA-1) with OpenSSL
    let mut ssha_hasher = Hasher::new(MessageDigest::sha1())?;
    ssha_hasher.update(b"hunter2")?;
    ssha_hasher.update(b"salty!")?;
    let mut ssha_raw = ssha_hasher.finish()?.to_vec();
    ssha_raw.extend_from_slice(b"salty!");

    let htpasswd_contents = format!(
        "\
# Nginora v0.2.0 htpasswd test vector across all 5 schemes
apr_user:$apr1$12345678$4GdAkRFE4EJOZKwlclo3v1
ssha_user:{{SSHA}}{}
sha256_user:$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5
sha512_user:$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1
bcrypt_user:$2y$05$zHs4DkOOGR6N.N9E.5HkrOPu9wG4OL.3t0N7D7KQ67GZwB71Qc9AW
",
        b64_std(&ssha_raw)
    );
    std::fs::write(&htpasswd_path, htpasswd_contents)?;

    let listen_addr = allocate_ephemeral_loopback_addr()?;
    let conf = format!(
        r#"
worker_processes 1;
events {{ worker_connections 256; }}
http {{
    server {{
        listen {listen_addr} default_server;
        server_name auth-basic.example.test;

        location /private/ {{
            auth_basic "Restricted Zone";
            auth_basic_user_file "{htpasswd}";
            proxy_set_header X-Auth-User $remote_user;
            proxy_pass http://{up};
        }}
    }}
}}
"#,
        htpasswd = htpasswd_path.display(),
        up = upstream.addr,
    );

    let nginora_bin = ensure_nginora_binary()?;
    let proxy = RunningNginoraProcess::start(
        &nginora_bin,
        "v020_auth_basic",
        &conf,
        listen_addr,
        &BTreeMap::new(),
    )
    .await?;
    let timeout = Duration::from_secs(3);

    // 1. Missing Authorization header -> 401 + WWW-Authenticate
    let missing = send_raw_http1(
        proxy.listen_addr,
        &build_http1_request(
            "GET",
            "auth-basic.example.test",
            "/private/data",
            BTreeMap::new(),
            None,
        ),
        timeout,
    )
    .await?;
    assert_eq!(missing.status, 401);
    assert_eq!(
        missing.headers.get("www-authenticate").map(String::as_str),
        Some("Basic realm=\"Restricted Zone\"")
    );
    assert!(upstream.drain_captured().await.is_empty());

    // 2. Wrong password -> 401 + WWW-Authenticate
    let bad_pass = send_raw_http1(
        proxy.listen_addr,
        &build_http1_request(
            "GET",
            "auth-basic.example.test",
            "/private/data",
            BTreeMap::from([(
                "Authorization".to_owned(),
                format!("Basic {}", b64_std(b"bcrypt_user:wrong-secret")),
            )]),
            None,
        ),
        timeout,
    )
    .await?;
    assert_eq!(bad_pass.status, 401);
    assert_eq!(
        bad_pass.headers.get("www-authenticate").map(String::as_str),
        Some("Basic realm=\"Restricted Zone\"")
    );
    assert!(upstream.drain_captured().await.is_empty());

    // 3. Non-Basic Authorization scheme -> 401
    let wrong_scheme = send_raw_http1(
        proxy.listen_addr,
        &build_http1_request(
            "GET",
            "auth-basic.example.test",
            "/private/data",
            BTreeMap::from([("Authorization".to_owned(), "Bearer some-token".to_owned())]),
            None,
        ),
        timeout,
    )
    .await?;
    assert_eq!(wrong_scheme.status, 401);
    assert!(upstream.drain_captured().await.is_empty());

    // 4. All 5 schemes succeed with 200 OK and forward `$remote_user`
    let users = [
        ("apr_user", "myPassword"),
        ("ssha_user", "hunter2"),
        ("sha256_user", "Hello world!"),
        ("sha512_user", "Hello world!"),
        ("bcrypt_user", "secret"),
    ];
    for (username, password) in users {
        let creds = format!("{username}:{password}");
        let resp = send_raw_http1(
            proxy.listen_addr,
            &build_http1_request(
                "GET",
                "auth-basic.example.test",
                "/private/item",
                BTreeMap::from([(
                    "Authorization".to_owned(),
                    format!("Basic {}", b64_std(creds.as_bytes())),
                )]),
                None,
            ),
            timeout,
        )
        .await?;
        assert_eq!(
            resp.status,
            200,
            "expected 200 for htpasswd user {username}, got {} ({})",
            resp.status,
            resp.body_text()
        );
        let calls = upstream.drain_captured().await;
        assert_eq!(calls.len(), 1);
        let call = calls.first().ok_or("missing upstream call")?;
        assert_eq!(
            call.headers.get("x-auth-user").map(String::as_str),
            Some(username)
        );
    }

    drop(proxy);
    upstream.shutdown().await;
    Ok(())
}

// ============================================================================
// 2. `auth_jwt`: HS256, RS256, ES256, live JWKS rotation, claims, `$jwt_claim_sub`
// ============================================================================

#[derive(Clone)]
struct MockJwksState {
    jwks_json: Arc<ArcSwap<String>>,
    fetches: Arc<AtomicUsize>,
}

async fn mock_jwks_handler(State(state): State<MockJwksState>) -> impl IntoResponse {
    state.fetches.fetch_add(1, Ordering::SeqCst);
    let body = state.jwks_json.load_full();
    (
        AxumStatusCode::OK,
        [("content-type", "application/json")],
        (*body).clone(),
    )
}

#[tokio::test]
async fn e2e_auth_jwt_hs256_rs256_es256_jwks_rotation_and_claims() -> TestResult {
    let upstream = RunningMockUpstream::spawn(
        "auth_jwt_up".to_owned(),
        MockUpstreamSpec {
            protocol: UpstreamProtocol::Http1,
            mode: UpstreamMode::EchoJson,
            ..MockUpstreamSpec::default()
        },
    )
    .await?;

    let dir = TempDir::new()?;
    let now = now_unix_secs();
    let valid_exp = now + 3600;
    let expired_exp = now - 600;

    // Generate RSA-2048 keys (static RS256 + two rotating JWKS keys)
    let rsa_static = Rsa::generate(2048)?;
    let rsa_pub_path = dir.path().join("rsa.pub");
    std::fs::write(&rsa_pub_path, rsa_static.public_key_to_pem()?)?;

    // Generate ECDSA P-256 key (static ES256)
    let ec_group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let ec_static = EcKey::generate(&ec_group)?;
    let ec_pub_path = dir.path().join("ec.pub");
    std::fs::write(&ec_pub_path, ec_static.public_key_to_pem()?)?;

    // Live mock HTTP JWKS server supporting key rotation
    let jwks_rsa_v1 = Rsa::generate(2048)?;
    let jwks_rsa_v2 = Rsa::generate(2048)?;
    let jwks_v1_json = serde_json::json!({
        "keys": [{
            "kty": "RSA",
            "kid": "rot-v1",
            "alg": "RS256",
            "n": b64_url_no_pad(&jwks_rsa_v1.n().to_vec()),
            "e": b64_url_no_pad(&jwks_rsa_v1.e().to_vec()),
        }]
    })
    .to_string();
    let jwks_v2_json = serde_json::json!({
        "keys": [{
            "kty": "RSA",
            "kid": "rot-v2",
            "alg": "RS256",
            "n": b64_url_no_pad(&jwks_rsa_v2.n().to_vec()),
            "e": b64_url_no_pad(&jwks_rsa_v2.e().to_vec()),
        }]
    })
    .to_string();

    let jwks_state = MockJwksState {
        jwks_json: Arc::new(ArcSwap::from_pointee(jwks_v1_json)),
        fetches: Arc::new(AtomicUsize::new(0)),
    };
    let jwks_router = Router::new()
        .route("/jwks.json", get(mock_jwks_handler))
        .with_state(jwks_state.clone());
    let jwks_listener = TcpListener::bind("127.0.0.1:0").await?;
    let jwks_addr = jwks_listener.local_addr()?;
    let (jwks_stop_tx, jwks_stop_rx) = watch::channel(false);
    let jwks_task = tokio::spawn(async move {
        let mut rx = jwks_stop_rx;
        let _ = axum::serve(jwks_listener, jwks_router)
            .with_graceful_shutdown(async move {
                let _ = rx.changed().await;
            })
            .await;
    });

    let listen_addr = allocate_ephemeral_loopback_addr()?;
    let hs_secret = b"super-secret-hmac-key-32-bytes!!";
    let conf = format!(
        r#"
worker_processes 1;
events {{ worker_connections 256; }}
http {{
    server {{
        listen {listen_addr} default_server;
        server_name jwt.example.test;

        location /hs256/ {{
            auth_jwt "HS256 Zone";
            auth_jwt_alg HS256;
            auth_jwt_secret "super-secret-hmac-key-32-bytes!!";
            auth_jwt_iss "https://idp.example.test";
            auth_jwt_aud "api.example.test";
            proxy_set_header X-User $jwt_claim_sub;
            proxy_pass http://{up};
        }}

        location /rs256/ {{
            auth_jwt "RS256 Zone";
            auth_jwt_alg RS256;
            auth_jwt_key_file "{rsa_pem}";
            auth_jwt_iss "https://idp.example.test";
            auth_jwt_aud "api.example.test";
            proxy_set_header X-User $jwt_claim_sub;
            proxy_pass http://{up};
        }}

        location /es256/ {{
            auth_jwt "ES256 Zone";
            auth_jwt_alg ES256;
            auth_jwt_key_file "{ec_pem}";
            auth_jwt_iss "https://idp.example.test";
            auth_jwt_aud "api.example.test";
            proxy_set_header X-User $jwt_claim_sub;
            proxy_pass http://{up};
        }}

        location /jwks/ {{
            auth_jwt "JWKS Zone";
            auth_jwt_alg RS256;
            auth_jwt_jwks_uri "http://{jwks_addr}/jwks.json";
            auth_jwt_iss "https://idp.example.test";
            auth_jwt_aud "api.example.test";
            proxy_set_header X-User $jwt_claim_sub;
            proxy_pass http://{up};
        }}
    }}
}}
"#,
        rsa_pem = rsa_pub_path.display(),
        ec_pem = ec_pub_path.display(),
        up = upstream.addr,
    );

    let proxy = LiveProxyHandle::start_from_conf(&conf, listen_addr).await?;
    let timeout = Duration::from_secs(3);

    // 1. HS256 valid + claim forwarding + iss/aud/exp validation
    let hs_valid = sign_hs256_jwt(
        r#"{"alg":"HS256","typ":"JWT"}"#,
        &format!(
            r#"{{"sub":"user-hs256","iss":"https://idp.example.test","aud":"api.example.test","exp":{valid_exp}}}"#
        ),
        hs_secret,
    )?;
    let resp_hs = send_raw_http1(
        proxy.listen_addr,
        &build_http1_request(
            "GET",
            "jwt.example.test",
            "/hs256/profile",
            BTreeMap::from([("Authorization".to_owned(), format!("Bearer {hs_valid}"))]),
            None,
        ),
        timeout,
    )
    .await?;
    assert_eq!(resp_hs.status, 200);
    let calls = upstream.drain_captured().await;
    assert_eq!(calls.len(), 1);
    assert_eq!(
        calls
            .first()
            .and_then(|c| c.headers.get("x-user"))
            .map(String::as_str),
        Some("user-hs256")
    );

    // Invalid iss / aud / exp -> 401
    let bad_tokens = [
        sign_hs256_jwt(
            r#"{"alg":"HS256"}"#,
            &format!(
                r#"{{"sub":"u","iss":"https://wrong.example.test","aud":"api.example.test","exp":{valid_exp}}}"#
            ),
            hs_secret,
        )?,
        sign_hs256_jwt(
            r#"{"alg":"HS256"}"#,
            &format!(
                r#"{{"sub":"u","iss":"https://idp.example.test","aud":"other.example.test","exp":{valid_exp}}}"#
            ),
            hs_secret,
        )?,
        sign_hs256_jwt(
            r#"{"alg":"HS256"}"#,
            &format!(
                r#"{{"sub":"u","iss":"https://idp.example.test","aud":"api.example.test","exp":{expired_exp}}}"#
            ),
            hs_secret,
        )?,
    ];
    for tok in bad_tokens {
        let bad_resp = send_raw_http1(
            proxy.listen_addr,
            &build_http1_request(
                "GET",
                "jwt.example.test",
                "/hs256/profile",
                BTreeMap::from([("Authorization".to_owned(), format!("Bearer {tok}"))]),
                None,
            ),
            timeout,
        )
        .await?;
        assert_eq!(bad_resp.status, 401);
        assert!(
            bad_resp
                .headers
                .get("www-authenticate")
                .is_some_and(|v| v.contains("Bearer realm=\"HS256 Zone\""))
        );
    }
    assert!(upstream.drain_captured().await.is_empty());

    // 2. RS256 static PEM verification + $jwt_claim_sub forwarding
    let rs_valid = sign_rs256_jwt(
        r#"{"alg":"RS256","typ":"JWT"}"#,
        &format!(
            r#"{{"sub":"user-rs256","iss":"https://idp.example.test","aud":["other","api.example.test"],"exp":{valid_exp}}}"#
        ),
        &rsa_static,
    )?;
    let resp_rs = send_raw_http1(
        proxy.listen_addr,
        &build_http1_request(
            "GET",
            "jwt.example.test",
            "/rs256/orders",
            BTreeMap::from([("Authorization".to_owned(), format!("Bearer {rs_valid}"))]),
            None,
        ),
        timeout,
    )
    .await?;
    assert_eq!(resp_rs.status, 200);
    let rs_calls = upstream.drain_captured().await;
    assert_eq!(
        rs_calls
            .first()
            .and_then(|c| c.headers.get("x-user"))
            .map(String::as_str),
        Some("user-rs256")
    );

    // 3. ES256 static PEM verification + $jwt_claim_sub forwarding
    let es_valid = sign_es256_jwt(
        r#"{"alg":"ES256","typ":"JWT"}"#,
        &format!(
            r#"{{"sub":"user-es256","iss":"https://idp.example.test","aud":"api.example.test","exp":{valid_exp}}}"#
        ),
        &ec_static,
    )?;
    let resp_es = send_raw_http1(
        proxy.listen_addr,
        &build_http1_request(
            "GET",
            "jwt.example.test",
            "/es256/items",
            BTreeMap::from([("Authorization".to_owned(), format!("Bearer {es_valid}"))]),
            None,
        ),
        timeout,
    )
    .await?;
    assert_eq!(resp_es.status, 200);
    let es_calls = upstream.drain_captured().await;
    assert_eq!(
        es_calls
            .first()
            .and_then(|c| c.headers.get("x-user"))
            .map(String::as_str),
        Some("user-es256")
    );

    // 4. Live mock HTTP JWKS endpoint + key rotation (rot-v1 -> rot-v2)
    let tok_jwks_v1 = sign_rs256_jwt(
        r#"{"alg":"RS256","kid":"rot-v1","typ":"JWT"}"#,
        &format!(
            r#"{{"sub":"alice-v1","iss":"https://idp.example.test","aud":"api.example.test","exp":{valid_exp}}}"#
        ),
        &jwks_rsa_v1,
    )?;
    let tok_jwks_v2 = sign_rs256_jwt(
        r#"{"alg":"RS256","kid":"rot-v2","typ":"JWT"}"#,
        &format!(
            r#"{{"sub":"bob-v2","iss":"https://idp.example.test","aud":"api.example.test","exp":{valid_exp}}}"#
        ),
        &jwks_rsa_v2,
    )?;

    let resp_v1 = send_raw_http1(
        proxy.listen_addr,
        &build_http1_request(
            "GET",
            "jwt.example.test",
            "/jwks/me",
            BTreeMap::from([("Authorization".to_owned(), format!("Bearer {tok_jwks_v1}"))]),
            None,
        ),
        timeout,
    )
    .await?;
    assert_eq!(resp_v1.status, 200);
    let v1_calls = upstream.drain_captured().await;
    assert_eq!(
        v1_calls
            .first()
            .and_then(|c| c.headers.get("x-user"))
            .map(String::as_str),
        Some("alice-v1")
    );
    assert!(jwks_state.fetches.load(Ordering::SeqCst) >= 1);

    // Rotate JWKS on the mock IdP server to rot-v2 and run the JWKS refresh loop
    jwks_state.jwks_json.store(Arc::new(jwks_v2_json));
    let snap = proxy.engine.snapshot.load_full();
    let jwks_auth = snap
        .servers_ext
        .iter()
        .flat_map(|s| s.locations.iter())
        .find_map(|loc| {
            loc.auth_jwt
                .as_ref()
                .and_then(|(auth, has_uri)| has_uri.then_some(Arc::clone(auth)))
        })
        .ok_or("missing JWKS JwtAuthenticator in snapshot")?;

    let before_fetches = jwks_state.fetches.load(Ordering::SeqCst);
    let (refresh_stop_tx, refresh_stop_rx) = watch::channel(false);
    let refresh_handle =
        jwks_auth.spawn_jwks_refresh_loop(Duration::from_millis(30), refresh_stop_rx);

    let rot_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < rot_deadline {
        if jwks_state.fetches.load(Ordering::SeqCst) > before_fetches {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let resp_v2 = send_raw_http1(
        proxy.listen_addr,
        &build_http1_request(
            "GET",
            "jwt.example.test",
            "/jwks/me",
            BTreeMap::from([("Authorization".to_owned(), format!("Bearer {tok_jwks_v2}"))]),
            None,
        ),
        timeout,
    )
    .await?;
    assert_eq!(resp_v2.status, 200);
    let v2_calls = upstream.drain_captured().await;
    assert_eq!(
        v2_calls
            .first()
            .and_then(|c| c.headers.get("x-user"))
            .map(String::as_str),
        Some("bob-v2")
    );

    // Old rot-v1 token is now rejected after rotation
    let resp_v1_stale = send_raw_http1(
        proxy.listen_addr,
        &build_http1_request(
            "GET",
            "jwt.example.test",
            "/jwks/me",
            BTreeMap::from([("Authorization".to_owned(), format!("Bearer {tok_jwks_v1}"))]),
            None,
        ),
        timeout,
    )
    .await?;
    assert_eq!(resp_v1_stale.status, 401);

    let _ = refresh_stop_tx.send(true);
    let _ = refresh_handle.await;
    let _ = jwks_stop_tx.send(true);
    let _ = jwks_task.await;
    drop(proxy);
    upstream.shutdown().await;
    Ok(())
}

// ============================================================================
// 3. `auth_apikey` (header & query) + `auth_hmac` (valid vs tampered URI/sig)
// ============================================================================

#[tokio::test]
async fn e2e_auth_apikey_and_hmac() -> TestResult {
    let upstream = RunningMockUpstream::spawn(
        "auth_ak_hmac_up".to_owned(),
        MockUpstreamSpec {
            protocol: UpstreamProtocol::Http1,
            mode: UpstreamMode::EchoJson,
            ..MockUpstreamSpec::default()
        },
    )
    .await?;

    let listen_addr = allocate_ephemeral_loopback_addr()?;
    let hmac_secret = "webhook_shared_secret_v020";
    let conf = format!(
        r#"
worker_processes 1;
events {{ worker_connections 256; }}
http {{
    server {{
        listen {listen_addr} default_server;
        server_name auth-api.example.test;

        location /apikey/ {{
            auth_apikey on;
            auth_apikey_header X-API-Key;
            auth_apikey_query api_key;
            auth_apikey_clients key_alpha_111 key_beta_222;
            proxy_set_header X-Auth-User $remote_user;
            proxy_pass http://{up};
        }}

        location /hmac/ {{
            auth_hmac on;
            auth_hmac_header X-Signature;
            auth_hmac_secret "{hmac_secret}";
            auth_hmac_alg hmac-sha256;
            proxy_pass http://{up};
        }}
    }}
}}
"#,
        up = upstream.addr,
    );

    let nginora_bin = ensure_nginora_binary()?;
    let proxy = RunningNginoraProcess::start(
        &nginora_bin,
        "v020_auth_apikey_hmac",
        &conf,
        listen_addr,
        &BTreeMap::new(),
    )
    .await?;
    let timeout = Duration::from_secs(3);

    // --- API Key tests ---
    let ak_missing = send_raw_http1(
        proxy.listen_addr,
        &build_http1_request(
            "GET",
            "auth-api.example.test",
            "/apikey/v1",
            BTreeMap::new(),
            None,
        ),
        timeout,
    )
    .await?;
    assert_eq!(ak_missing.status, 401);

    let ak_wrong = send_raw_http1(
        proxy.listen_addr,
        &build_http1_request(
            "GET",
            "auth-api.example.test",
            "/apikey/v1",
            BTreeMap::from([("X-API-Key".to_owned(), "invalid-key".to_owned())]),
            None,
        ),
        timeout,
    )
    .await?;
    assert_eq!(ak_wrong.status, 403);

    let ak_header_ok = send_raw_http1(
        proxy.listen_addr,
        &build_http1_request(
            "GET",
            "auth-api.example.test",
            "/apikey/v1",
            BTreeMap::from([("X-API-Key".to_owned(), "key_alpha_111".to_owned())]),
            None,
        ),
        timeout,
    )
    .await?;
    assert_eq!(ak_header_ok.status, 200);
    let hdr_calls = upstream.drain_captured().await;
    assert_eq!(
        hdr_calls
            .first()
            .and_then(|c| c.headers.get("x-auth-user"))
            .map(String::as_str),
        Some("apikey-client-0")
    );

    let ak_query_ok = send_raw_http1(
        proxy.listen_addr,
        &build_http1_request(
            "GET",
            "auth-api.example.test",
            "/apikey/v1?page=2&api_key=key_beta_222",
            BTreeMap::new(),
            None,
        ),
        timeout,
    )
    .await?;
    assert_eq!(ak_query_ok.status, 200);
    let q_calls = upstream.drain_captured().await;
    assert_eq!(
        q_calls
            .first()
            .and_then(|c| c.headers.get("x-auth-user"))
            .map(String::as_str),
        Some("apikey-client-1")
    );

    // --- HMAC Signature tests ---
    let ts = now_unix_secs().to_string();
    let body = r#"{"action":"deploy","env":"prod"}"#;
    let body_sha = HmacAuthenticator::body_sha256_hex(body.as_bytes());
    let uri = "/hmac/events?source=ci";
    let canonical = HmacAuthenticator::canonical_payload("POST", uri, &ts, &body_sha);
    let sig_hex = hex_lower(&sign_hmac_sha256(hmac_secret.as_bytes(), &canonical)?);
    let sig_hdr = format!("sha256={sig_hex}");

    let hmac_ok = send_raw_http1(
        proxy.listen_addr,
        &build_http1_request(
            "POST",
            "auth-api.example.test",
            uri,
            BTreeMap::from([
                ("X-Timestamp".to_owned(), ts.clone()),
                ("X-Content-SHA256".to_owned(), body_sha.clone()),
                ("X-Signature".to_owned(), sig_hdr.clone()),
                ("Content-Type".to_owned(), "application/json".to_owned()),
            ]),
            Some(body.to_owned()),
        ),
        timeout,
    )
    .await?;
    assert_eq!(hmac_ok.status, 200);
    assert_eq!(upstream.drain_captured().await.len(), 1);

    // Tampered URI with the original signature -> 401/403
    let hmac_tampered_uri = send_raw_http1(
        proxy.listen_addr,
        &build_http1_request(
            "POST",
            "auth-api.example.test",
            "/hmac/events?source=attacker",
            BTreeMap::from([
                ("X-Timestamp".to_owned(), ts.clone()),
                ("X-Content-SHA256".to_owned(), body_sha.clone()),
                ("X-Signature".to_owned(), sig_hdr),
                ("Content-Type".to_owned(), "application/json".to_owned()),
            ]),
            Some(body.to_owned()),
        ),
        timeout,
    )
    .await?;
    assert!(matches!(hmac_tampered_uri.status, 401 | 403));

    // Tampered signature -> 401/403
    let hmac_tampered_sig = send_raw_http1(
        proxy.listen_addr,
        &build_http1_request(
            "POST",
            "auth-api.example.test",
            uri,
            BTreeMap::from([
                ("X-Timestamp".to_owned(), ts),
                ("X-Content-SHA256".to_owned(), body_sha),
                (
                    "X-Signature".to_owned(),
                    "sha256=0000000000000000000000000000000000000000000000000000000000000000"
                        .to_owned(),
                ),
                ("Content-Type".to_owned(), "application/json".to_owned()),
            ]),
            Some(body.to_owned()),
        ),
        timeout,
    )
    .await?;
    assert!(matches!(hmac_tampered_sig.status, 401 | 403));
    assert!(upstream.drain_captured().await.is_empty());

    drop(proxy);
    upstream.shutdown().await;
    Ok(())
}

// ============================================================================
// 4. `wasm_filter`: live header mutation, 403 short-circuit, fuel guard
// ============================================================================

struct TestWasmBuilder {
    types: Vec<(Vec<u8>, Vec<u8>)>,
    imports: Vec<(String, String, u32)>,
    funcs: Vec<(u32, Vec<u8>)>,
    exports: Vec<(String, u8, u32)>,
    data: Vec<(u32, Vec<u8>)>,
}

impl TestWasmBuilder {
    fn new() -> Self {
        Self {
            types: Vec::new(),
            imports: Vec::new(),
            funcs: Vec::new(),
            exports: Vec::new(),
            data: Vec::new(),
        }
    }

    fn add_type(&mut self, params: &[u8], results: &[u8]) -> u32 {
        let idx = u32::try_from(self.types.len()).unwrap_or(u32::MAX);
        self.types.push((params.to_vec(), results.to_vec()));
        idx
    }

    fn add_import_func(&mut self, module: &str, name: &str, type_idx: u32) -> u32 {
        let fn_idx = u32::try_from(self.imports.len()).unwrap_or(u32::MAX);
        self.imports
            .push((module.to_owned(), name.to_owned(), type_idx));
        fn_idx
    }

    fn add_func(&mut self, type_idx: u32, body: Vec<u8>) -> u32 {
        let fn_idx = u32::try_from(self.imports.len() + self.funcs.len()).unwrap_or(u32::MAX);
        self.funcs.push((type_idx, body));
        fn_idx
    }

    fn add_export_func(&mut self, name: &str, func_idx: u32) {
        self.exports.push((name.to_owned(), 0x00, func_idx));
    }

    fn add_data(&mut self, offset: u32, bytes: &[u8]) {
        self.data.push((offset, bytes.to_vec()));
    }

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

    fn push_leb_i32(out: &mut Vec<u8>, mut val: i32) {
        loop {
            let byte = (val & 0x7f) as u8;
            val >>= 7;
            let done = (val == 0 && (byte & 0x40) == 0) || (val == -1 && (byte & 0x40) != 0);
            out.push(if done { byte } else { byte | 0x80 });
            if done {
                break;
            }
        }
    }

    fn push_i32_const(code: &mut Vec<u8>, val: i32) {
        code.push(0x41);
        Self::push_leb_i32(code, val);
    }

    fn push_section(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
        out.push(id);
        Self::push_leb_u32(out, u32::try_from(payload.len()).unwrap_or(u32::MAX));
        out.extend_from_slice(payload);
    }

    fn build(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"\x00asm\x01\x00\x00\x00");

        if !self.types.is_empty() {
            let mut sec = Vec::new();
            Self::push_leb_u32(
                &mut sec,
                u32::try_from(self.types.len()).unwrap_or(u32::MAX),
            );
            for (params, results) in &self.types {
                sec.push(0x60);
                Self::push_leb_u32(&mut sec, u32::try_from(params.len()).unwrap_or(u32::MAX));
                sec.extend_from_slice(params);
                Self::push_leb_u32(&mut sec, u32::try_from(results.len()).unwrap_or(u32::MAX));
                sec.extend_from_slice(results);
            }
            Self::push_section(&mut out, 1, &sec);
        }

        if !self.imports.is_empty() {
            let mut sec = Vec::new();
            Self::push_leb_u32(
                &mut sec,
                u32::try_from(self.imports.len()).unwrap_or(u32::MAX),
            );
            for (m, n, t) in &self.imports {
                Self::push_leb_u32(&mut sec, u32::try_from(m.len()).unwrap_or(u32::MAX));
                sec.extend_from_slice(m.as_bytes());
                Self::push_leb_u32(&mut sec, u32::try_from(n.len()).unwrap_or(u32::MAX));
                sec.extend_from_slice(n.as_bytes());
                sec.push(0x00);
                Self::push_leb_u32(&mut sec, *t);
            }
            Self::push_section(&mut out, 2, &sec);
        }

        if !self.funcs.is_empty() {
            let mut sec = Vec::new();
            Self::push_leb_u32(
                &mut sec,
                u32::try_from(self.funcs.len()).unwrap_or(u32::MAX),
            );
            for (t, _) in &self.funcs {
                Self::push_leb_u32(&mut sec, *t);
            }
            Self::push_section(&mut out, 3, &sec);
        }

        // Memory section: 1 initial page, 4 max pages
        let mut mem_sec = Vec::new();
        mem_sec.push(1);
        mem_sec.push(0x01);
        Self::push_leb_u32(&mut mem_sec, 1);
        Self::push_leb_u32(&mut mem_sec, 4);
        Self::push_section(&mut out, 5, &mem_sec);

        if !self.exports.is_empty() {
            let mut sec = Vec::new();
            Self::push_leb_u32(
                &mut sec,
                u32::try_from(self.exports.len()).unwrap_or(u32::MAX),
            );
            for (name, kind, idx) in &self.exports {
                Self::push_leb_u32(&mut sec, u32::try_from(name.len()).unwrap_or(u32::MAX));
                sec.extend_from_slice(name.as_bytes());
                sec.push(*kind);
                Self::push_leb_u32(&mut sec, *idx);
            }
            Self::push_section(&mut out, 7, &sec);
        }

        if !self.funcs.is_empty() {
            let mut sec = Vec::new();
            Self::push_leb_u32(
                &mut sec,
                u32::try_from(self.funcs.len()).unwrap_or(u32::MAX),
            );
            for (_, body) in &self.funcs {
                Self::push_leb_u32(&mut sec, u32::try_from(body.len()).unwrap_or(u32::MAX));
                sec.extend_from_slice(body);
            }
            Self::push_section(&mut out, 10, &sec);
        }

        if !self.data.is_empty() {
            let mut sec = Vec::new();
            Self::push_leb_u32(&mut sec, u32::try_from(self.data.len()).unwrap_or(u32::MAX));
            for (offset, bytes) in &self.data {
                sec.push(0);
                sec.push(0x41);
                Self::push_leb_i32(&mut sec, i32::try_from(*offset).unwrap_or(0));
                sec.push(0x0b);
                Self::push_leb_u32(&mut sec, u32::try_from(bytes.len()).unwrap_or(u32::MAX));
                sec.extend_from_slice(bytes);
            }
            Self::push_section(&mut out, 11, &sec);
        }

        out
    }
}

fn build_wasm_header_mutator_module() -> Vec<u8> {
    let mut b = TestWasmBuilder::new();
    let t_hook = b.add_type(&[0x7f, 0x7f, 0x7f], &[0x7f]);
    let t_alloc = b.add_type(&[0x7f], &[0x7f]);
    let t_5 = b.add_type(&[0x7f, 0x7f, 0x7f, 0x7f, 0x7f], &[0x7f]);
    let t_3 = b.add_type(&[0x7f, 0x7f, 0x7f], &[0x7f]);

    let fn_get = b.add_import_func("env", "proxy_get_header_map_value", t_5);
    let fn_add = b.add_import_func("env", "proxy_add_header_map_value", t_5);
    let fn_rep = b.add_import_func("env", "proxy_replace_header_map_value", t_5);
    let fn_rem = b.add_import_func("env", "proxy_remove_header_map_value", t_3);

    b.add_data(0, b"x-client-in"); // len 11
    b.add_data(16, b"x-wasm-req"); // len 10
    b.add_data(32, b"x-replace-me"); // len 12
    b.add_data(48, b"mutated"); // len 7
    b.add_data(64, b"x-drop-me"); // len 9
    b.add_data(80, b"x-wasm-resp"); // len 11
    b.add_data(96, b"edge-ok"); // len 7

    let mut alloc_body = vec![0_u8];
    TestWasmBuilder::push_i32_const(&mut alloc_body, 1024);
    alloc_body.push(0x0b);
    let fn_alloc = b.add_func(t_alloc, alloc_body);

    // Request headers hook:
    // 1. get "x-client-in" -> ptr@512, len@516
    // 2. add "x-wasm-req" = (*512, *516)
    // 3. replace "x-replace-me" = "mutated"
    // 4. remove "x-drop-me"
    let mut req_body = vec![0_u8];
    TestWasmBuilder::push_i32_const(&mut req_body, 0);
    TestWasmBuilder::push_i32_const(&mut req_body, 0);
    TestWasmBuilder::push_i32_const(&mut req_body, 11);
    TestWasmBuilder::push_i32_const(&mut req_body, 512);
    TestWasmBuilder::push_i32_const(&mut req_body, 516);
    req_body.push(0x10);
    TestWasmBuilder::push_leb_u32(&mut req_body, fn_get);
    req_body.push(0x1a);

    TestWasmBuilder::push_i32_const(&mut req_body, 0);
    TestWasmBuilder::push_i32_const(&mut req_body, 16);
    TestWasmBuilder::push_i32_const(&mut req_body, 10);
    TestWasmBuilder::push_i32_const(&mut req_body, 512);
    req_body.extend_from_slice(&[0x28, 0x02, 0x00]);
    TestWasmBuilder::push_i32_const(&mut req_body, 516);
    req_body.extend_from_slice(&[0x28, 0x02, 0x00]);
    req_body.push(0x10);
    TestWasmBuilder::push_leb_u32(&mut req_body, fn_add);
    req_body.push(0x1a);

    TestWasmBuilder::push_i32_const(&mut req_body, 0);
    TestWasmBuilder::push_i32_const(&mut req_body, 32);
    TestWasmBuilder::push_i32_const(&mut req_body, 12);
    TestWasmBuilder::push_i32_const(&mut req_body, 48);
    TestWasmBuilder::push_i32_const(&mut req_body, 7);
    req_body.push(0x10);
    TestWasmBuilder::push_leb_u32(&mut req_body, fn_rep);
    req_body.push(0x1a);

    TestWasmBuilder::push_i32_const(&mut req_body, 0);
    TestWasmBuilder::push_i32_const(&mut req_body, 64);
    TestWasmBuilder::push_i32_const(&mut req_body, 9);
    req_body.push(0x10);
    TestWasmBuilder::push_leb_u32(&mut req_body, fn_rem);
    req_body.push(0x1a);

    TestWasmBuilder::push_i32_const(&mut req_body, 0);
    req_body.push(0x0b);
    let fn_req = b.add_func(t_hook, req_body);

    // Response headers hook (map_type=2): add("x-wasm-resp", "edge-ok")
    let mut resp_body = vec![0_u8];
    TestWasmBuilder::push_i32_const(&mut resp_body, 2);
    TestWasmBuilder::push_i32_const(&mut resp_body, 80);
    TestWasmBuilder::push_i32_const(&mut resp_body, 11);
    TestWasmBuilder::push_i32_const(&mut resp_body, 96);
    TestWasmBuilder::push_i32_const(&mut resp_body, 7);
    resp_body.push(0x10);
    TestWasmBuilder::push_leb_u32(&mut resp_body, fn_add);
    resp_body.push(0x1a);
    TestWasmBuilder::push_i32_const(&mut resp_body, 0);
    resp_body.push(0x0b);
    let fn_resp = b.add_func(t_hook, resp_body);

    b.add_export_func("proxy_on_memory_allocate", fn_alloc);
    b.add_export_func("proxy_on_http_request_headers", fn_req);
    b.add_export_func("proxy_on_http_response_headers", fn_resp);
    b.build()
}

fn build_wasm_block_403_module() -> Vec<u8> {
    let mut b = TestWasmBuilder::new();
    let t_hook = b.add_type(&[0x7f, 0x7f, 0x7f], &[0x7f]);
    let t_local = b.add_type(&[0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f], &[0x7f]);
    let fn_local = b.add_import_func("env", "proxy_send_local_response", t_local);
    b.add_data(0, b"Forbidden");
    b.add_data(32, b"blocked by wasm");

    let mut body = vec![0_u8];
    TestWasmBuilder::push_i32_const(&mut body, 403);
    TestWasmBuilder::push_i32_const(&mut body, 0);
    TestWasmBuilder::push_i32_const(&mut body, 9);
    TestWasmBuilder::push_i32_const(&mut body, 32);
    TestWasmBuilder::push_i32_const(&mut body, 15);
    TestWasmBuilder::push_i32_const(&mut body, 0);
    TestWasmBuilder::push_i32_const(&mut body, 0);
    TestWasmBuilder::push_i32_const(&mut body, -1);
    body.push(0x10);
    TestWasmBuilder::push_leb_u32(&mut body, fn_local);
    body.push(0x1a);
    TestWasmBuilder::push_i32_const(&mut body, 1); // PROXY_WASM_ACTION_PAUSE
    body.push(0x0b);
    let fn_req = b.add_func(t_hook, body);
    b.add_export_func("proxy_on_http_request_headers", fn_req);
    b.build()
}

fn build_wasm_infinite_loop_module() -> Vec<u8> {
    let mut b = TestWasmBuilder::new();
    let t_hook = b.add_type(&[0x7f, 0x7f, 0x7f], &[0x7f]);
    let mut body = vec![0_u8];
    body.extend_from_slice(&[0x03, 0x40]); // loop
    body.extend_from_slice(&[0x0c, 0x00]); // br 0
    body.push(0x0b); // end loop
    TestWasmBuilder::push_i32_const(&mut body, 0);
    body.push(0x0b);
    let fn_req = b.add_func(t_hook, body);
    b.add_export_func("proxy_on_http_request_headers", fn_req);
    b.build()
}

#[tokio::test]
async fn e2e_wasm_filter_headers_403_and_fuel_exhaustion() -> TestResult {
    let upstream = RunningMockUpstream::spawn(
        "wasm_up".to_owned(),
        MockUpstreamSpec {
            protocol: UpstreamProtocol::Http1,
            mode: UpstreamMode::EchoJson,
            ..MockUpstreamSpec::default()
        },
    )
    .await?;

    let dir = TempDir::new()?;
    let mutate_path = dir.path().join("header_mutator.wasm");
    let block_path = dir.path().join("block_403.wasm");
    let fuel_path = dir.path().join("infinite_loop.wasm");

    let mutate_bytes = build_wasm_header_mutator_module();
    let block_bytes = build_wasm_block_403_module();
    let fuel_bytes = build_wasm_infinite_loop_module();

    std::fs::write(&mutate_path, &mutate_bytes)?;
    std::fs::write(&block_path, &block_bytes)?;
    std::fs::write(&fuel_path, &fuel_bytes)?;

    // Component check for fuel exhaustion error variant
    let fuel_plugin = WasmFilterPlugin::from_bytes(&fuel_bytes, None)?;
    let mut dummy_hdrs = Vec::new();
    assert!(matches!(
        fuel_plugin.run_request_headers(&mut dummy_hdrs),
        Err(WasmError::OutOfFuel {
            limit: DEFAULT_WASM_FUEL_LIMIT
        })
    ));

    let listen_addr = allocate_ephemeral_loopback_addr()?;
    let conf = format!(
        r#"
worker_processes 1;
events {{ worker_connections 256; }}
http {{
    server {{
        listen {listen_addr} default_server;
        server_name wasm.example.test;

        location /wasm-mutate/ {{
            wasm_filter "{mutate}";
            proxy_pass http://{up};
        }}

        location /wasm-block/ {{
            wasm_filter "{block}";
            proxy_pass http://{up};
        }}

        location /wasm-fuel/ {{
            wasm_filter "{fuel}";
            proxy_pass http://{up};
        }}
    }}
}}
"#,
        mutate = mutate_path.display(),
        block = block_path.display(),
        fuel = fuel_path.display(),
        up = upstream.addr,
    );

    let nginora_bin = ensure_nginora_binary()?;
    let proxy = RunningNginoraProcess::start(
        &nginora_bin,
        "v020_wasm_filter",
        &conf,
        listen_addr,
        &BTreeMap::new(),
    )
    .await?;
    let timeout = Duration::from_secs(3);

    // 1. Request & response header mutation over live proxy
    let resp_mut = send_raw_http1(
        proxy.listen_addr,
        &build_http1_request(
            "GET",
            "wasm.example.test",
            "/wasm-mutate/hello",
            BTreeMap::from([
                ("X-Client-In".to_owned(), "from-edge".to_owned()),
                ("X-Replace-Me".to_owned(), "old-value".to_owned()),
                ("X-Drop-Me".to_owned(), "sensitive".to_owned()),
            ]),
            None,
        ),
        timeout,
    )
    .await?;
    assert_eq!(resp_mut.status, 200);
    assert_eq!(
        resp_mut.headers.get("x-wasm-resp").map(String::as_str),
        Some("edge-ok")
    );
    let mut_calls = upstream.drain_captured().await;
    assert_eq!(mut_calls.len(), 1);
    let call = mut_calls.first().ok_or("missing upstream call")?;
    assert_eq!(
        call.headers.get("x-wasm-req").map(String::as_str),
        Some("from-edge")
    );
    assert_eq!(
        call.headers.get("x-replace-me").map(String::as_str),
        Some("mutated")
    );
    assert!(!call.headers.contains_key("x-drop-me"));

    // 2. 403 local response short-circuit (upstream never reached)
    let resp_block = send_raw_http1(
        proxy.listen_addr,
        &build_http1_request(
            "GET",
            "wasm.example.test",
            "/wasm-block/secret",
            BTreeMap::new(),
            None,
        ),
        timeout,
    )
    .await?;
    assert_eq!(resp_block.status, 403);
    assert!(resp_block.body_text().contains("blocked by wasm"));
    assert!(upstream.drain_captured().await.is_empty());

    // 3. Fuel exhaustion returns 500 promptly without hanging worker
    let resp_fuel = send_raw_http1(
        proxy.listen_addr,
        &build_http1_request(
            "GET",
            "wasm.example.test",
            "/wasm-fuel/spin",
            BTreeMap::new(),
            None,
        ),
        timeout,
    )
    .await?;
    assert_eq!(resp_fuel.status, 500);
    assert!(upstream.drain_captured().await.is_empty());

    drop(proxy);
    upstream.shutdown().await;
    Ok(())
}

// ============================================================================
// 5. Distributed Redis RESP2 GCRA Rate Limiting (`429`, `fail_open` vs `fail_closed`)
// ============================================================================

struct MockRedisState {
    loaded_shas: AsyncMutex<HashSet<String>>,
    tat_us: AsyncMutex<HashMap<String, i64>>,
    evalsha_calls: AtomicUsize,
    eval_calls: AtomicUsize,
}

async fn read_resp2_command(
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
) -> Result<Option<Vec<Vec<u8>>>, std::io::Error> {
    let mut line = String::new();
    let n = reader.read_line(&mut line).await?;
    if n == 0 {
        return Ok(None);
    }
    let trimmed = line.trim_end_matches(['\r', '\n']);
    let Some(count_str) = trimmed.strip_prefix('*') else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("expected RESP2 array header, got {trimmed:?}"),
        ));
    };
    let count: usize = count_str.parse().map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid RESP2 array len")
    })?;
    let mut args = Vec::with_capacity(count);
    for _ in 0..count {
        let mut hdr = String::new();
        let hn = reader.read_line(&mut hdr).await?;
        if hn == 0 {
            return Ok(None);
        }
        let htrimmed = hdr.trim_end_matches(['\r', '\n']);
        let Some(len_str) = htrimmed.strip_prefix('$') else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("expected RESP2 bulk header, got {htrimmed:?}"),
            ));
        };
        let len: usize = len_str.parse().map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid RESP2 bulk len")
        })?;
        let mut buf = vec![0_u8; len + 2];
        reader.read_exact(&mut buf).await?;
        buf.truncate(len);
        args.push(buf);
    }
    Ok(Some(args))
}

async fn run_mock_gcra_eval(
    state: &MockRedisState,
    key: &str,
    now_arg: i64,
    interval_us: i64,
    burst_us: i64,
    delay_thresh_us: i64,
    dry_run: i64,
) -> (i64, i64, i64) {
    let now_us = if now_arg > 0 {
        now_arg
    } else {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(1_000_000, |d| {
                i64::try_from(d.as_micros()).unwrap_or(i64::MAX)
            })
    };
    let interval = interval_us.max(1);
    let burst = burst_us.max(0);

    let mut tat_map = state.tat_us.lock().await;
    let old_tat = tat_map
        .get(key)
        .copied()
        .filter(|&tat| tat > now_us)
        .unwrap_or(now_us);
    let excess_us = old_tat.saturating_sub(now_us);

    if excess_us > burst {
        let retry_us = excess_us.saturating_sub(burst);
        if dry_run == 1 {
            return (1, retry_us, 1);
        }
        return (0, retry_us, 0);
    }

    if dry_run == 0 {
        let new_tat = old_tat.saturating_add(interval);
        tat_map.insert(key.to_owned(), new_tat);
    }
    let sleep_us = if dry_run == 0 && delay_thresh_us >= 0 && excess_us > delay_thresh_us {
        excess_us.saturating_sub(delay_thresh_us)
    } else {
        0
    };
    (1, sleep_us, 0)
}

async fn spawn_mock_redis_resp2_server() -> Result<
    (
        SocketAddr,
        Arc<MockRedisState>,
        watch::Sender<bool>,
        tokio::task::JoinHandle<()>,
    ),
    BoxError,
> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let state = Arc::new(MockRedisState {
        loaded_shas: AsyncMutex::new(HashSet::new()),
        tat_us: AsyncMutex::new(HashMap::new()),
        evalsha_calls: AtomicUsize::new(0),
        eval_calls: AtomicUsize::new(0),
    });
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let state_loop = Arc::clone(&state);

    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop_rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else {
                        break;
                    };
                    let conn_state = Arc::clone(&state_loop);
                    let mut conn_stop = stop_rx.clone();
                    tokio::spawn(async move {
                        let (rd, mut wr) = stream.into_split();
                        let mut reader = BufReader::new(rd);
                        loop {
                            let cmd_opt = tokio::select! {
                                _ = conn_stop.changed() => break,
                                res = read_resp2_command(&mut reader) => match res {
                                    Ok(v) => v,
                                    Err(_) => break,
                                }
                            };
                            let Some(args) = cmd_opt else {
                                break;
                            };
                            let Some(cmd_bytes) = args.first() else {
                                break;
                            };
                            let cmd = String::from_utf8_lossy(cmd_bytes).to_ascii_uppercase();
                            match cmd.as_str() {
                                "PING" => {
                                    let _ = wr.write_all(b"+PONG\r\n").await;
                                }
                                "AUTH" | "SELECT" => {
                                    let _ = wr.write_all(b"+OK\r\n").await;
                                }
                                "EVALSHA" => {
                                    conn_state.evalsha_calls.fetch_add(1, Ordering::SeqCst);
                                    let sha = args
                                        .get(1)
                                        .map(|b| String::from_utf8_lossy(b).into_owned())
                                        .unwrap_or_default();
                                    let is_loaded = conn_state.loaded_shas.lock().await.contains(&sha);
                                    if !is_loaded {
                                        let _ = wr
                                            .write_all(b"-NOSCRIPT No matching script. Please use EVAL.\r\n")
                                            .await;
                                        continue;
                                    }
                                    let reply = dispatch_mock_eval(&conn_state, &args).await;
                                    let _ = wr.write_all(reply.as_bytes()).await;
                                }
                                "EVAL" => {
                                    conn_state.eval_calls.fetch_add(1, Ordering::SeqCst);
                                    if let Some(script) = args.get(1) {
                                        let sha = sha1_hex(script);
                                        conn_state.loaded_shas.lock().await.insert(sha);
                                    }
                                    let reply = dispatch_mock_eval(&conn_state, &args).await;
                                    let _ = wr.write_all(reply.as_bytes()).await;
                                }
                                _ => {
                                    let _ = wr.write_all(b"-ERR unknown command\r\n").await;
                                }
                            }
                        }
                    });
                }
            }
        }
    });

    Ok((addr, state, stop_tx, handle))
}

async fn dispatch_mock_eval(state: &MockRedisState, args: &[Vec<u8>]) -> String {
    let parse_arg = |idx: usize, default: i64| -> i64 {
        args.get(idx)
            .and_then(|b| std::str::from_utf8(b).ok())
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(default)
    };
    let key = args
        .get(3)
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_default();
    let now_arg = parse_arg(4, 0);
    let interval_us = parse_arg(5, 1_000_000);
    let burst_us = parse_arg(6, 0);
    let delay_thresh_us = parse_arg(7, -1);
    let dry_run = parse_arg(8, 0);

    let (allowed, wait_or_retry, dry_hit) = run_mock_gcra_eval(
        state,
        &key,
        now_arg,
        interval_us,
        burst_us,
        delay_thresh_us,
        dry_run,
    )
    .await;
    format!("*3\r\n:{allowed}\r\n:{wait_or_retry}\r\n:{dry_hit}\r\n")
}

#[tokio::test]
async fn e2e_distributed_redis_resp2_gcra_and_fail_open_vs_closed() -> TestResult {
    let upstream = RunningMockUpstream::spawn(
        "dist_rl_up".to_owned(),
        MockUpstreamSpec {
            protocol: UpstreamProtocol::Http1,
            mode: UpstreamMode::EchoJson,
            ..MockUpstreamSpec::default()
        },
    )
    .await?;

    let (redis_addr, redis_state, redis_stop_tx, redis_task) =
        spawn_mock_redis_resp2_server().await?;

    // Spin up TWO independent proxy instances connected to the shared Redis RESP2 endpoint.
    // With rate=1r/s and burst=2 nodelay, GCRA allows 3 requests total across the whole cluster.
    let node_a_addr = allocate_ephemeral_loopback_addr()?;
    let node_b_addr = allocate_ephemeral_loopback_addr()?;

    let make_conf = |listen: SocketAddr, redis: SocketAddr| {
        format!(
            r#"
worker_processes 1;
events {{ worker_connections 256; }}
http {{
    limit_req_zone $binary_remote_addr zone=dist_api:10m rate=1r/s;
    limit_req_status 429;
    rate_limit_backend redis://{redis} prefix=nginora:v020: timeout=400ms on_error=fail_open;

    server {{
        listen {listen} default_server;
        server_name dist-rl.example.test;

        location /limited/ {{
            waf {{
                mode block;
                ruleset crs_core;
            }}
            limit_req zone=dist_api burst=2 nodelay;
            proxy_pass http://{up};
        }}
    }}
}}
"#,
            up = upstream.addr,
        )
    };

    let nginora_bin = ensure_nginora_binary()?;
    let node_a = RunningNginoraProcess::start(
        &nginora_bin,
        "v020_dist_rl_node_a",
        &make_conf(node_a_addr, redis_addr),
        node_a_addr,
        &BTreeMap::new(),
    )
    .await?;
    let node_b = RunningNginoraProcess::start(
        &nginora_bin,
        "v020_dist_rl_node_b",
        &make_conf(node_b_addr, redis_addr),
        node_b_addr,
        &BTreeMap::new(),
    )
    .await?;
    let timeout = Duration::from_secs(3);

    // 2 requests on Node A -> both 200 OK
    for _ in 0..2 {
        let r = send_raw_http1(
            node_a.listen_addr,
            &build_http1_request(
                "GET",
                "dist-rl.example.test",
                "/limited/resource",
                BTreeMap::new(),
                None,
            ),
            timeout,
        )
        .await?;
        assert_eq!(r.status, 200);
    }

    // 1 request on Node B -> 200 OK (consumes the 3rd and final slot in shared cluster quota)
    let b_ok = send_raw_http1(
        node_b.listen_addr,
        &build_http1_request(
            "GET",
            "dist-rl.example.test",
            "/limited/resource",
            BTreeMap::new(),
            None,
        ),
        timeout,
    )
    .await?;
    assert_eq!(b_ok.status, 200);

    // 4th request on Node B -> 429 Too Many Requests with Retry-After
    let b_429 = send_raw_http1(
        node_b.listen_addr,
        &build_http1_request(
            "GET",
            "dist-rl.example.test",
            "/limited/resource",
            BTreeMap::new(),
            None,
        ),
        timeout,
    )
    .await?;
    assert_eq!(b_429.status, 429);
    assert!(b_429.headers.contains_key("retry-after"));

    // 5th request on Node A -> also 429 because shared Redis GCRA state is exhausted
    let a_429 = send_raw_http1(
        node_a.listen_addr,
        &build_http1_request(
            "GET",
            "dist-rl.example.test",
            "/limited/resource",
            BTreeMap::new(),
            None,
        ),
        timeout,
    )
    .await?;
    assert_eq!(a_429.status, 429);

    assert!(redis_state.evalsha_calls.load(Ordering::SeqCst) >= 5);
    assert!(redis_state.eval_calls.load(Ordering::SeqCst) >= 1);
    assert_eq!(upstream.drain_captured().await.len(), 3);

    drop(node_a);
    drop(node_b);
    let _ = redis_stop_tx.send(true);
    let _ = redis_task.await;

    // Now prove `fail_open` vs `fail_closed` against an unreachable Redis endpoint
    let dead_redis_addr = allocate_ephemeral_loopback_addr()?;
    let closed_addr = allocate_ephemeral_loopback_addr()?;
    let open_addr = allocate_ephemeral_loopback_addr()?;

    let mut closed_cfg = compile_from_str(&make_conf(closed_addr, dead_redis_addr))
        .map_err(|diags| format!("compile_from_str failed: {diags:?}"))?
        .config;
    if let Some(ref mut backend) = closed_cfg.http.rate_limit_backend {
        backend.fail_open = false;
    }
    let closed_engine = ProxyRuntimeEngine::bootstrap(
        1,
        &closed_cfg,
        &RuntimeOverlay::default(),
        Arc::new(TelemetryHandle::minimal()?),
        Http01ChallengeMap::default(),
    )?;
    let closed_proxy = closed_engine.proxy_for_listener(closed_addr.to_string(), false, false);
    let (mut closed_sess, mut closed_client) = create_loopback_session(
        b"GET /limited/probe HTTP/1.1\r\nHost: dist-rl.example.test\r\nConnection: close\r\n\r\n",
    )
    .await?;
    let mut closed_ctx = closed_proxy.new_ctx();
    closed_proxy
        .early_request_filter(&mut closed_sess, &mut closed_ctx)
        .await?;
    assert!(
        closed_proxy
            .request_filter(&mut closed_sess, &mut closed_ctx)
            .await?
    );
    drop(closed_sess);
    let closed_wire = read_raw_response(&mut closed_client).await?;
    assert!(
        closed_wire.starts_with("HTTP/1.1 429"),
        "expected 429 fail_closed response, got: {closed_wire}"
    );
    assert!(upstream.drain_captured().await.is_empty());

    let proxy_open = RunningNginoraProcess::start(
        &nginora_bin,
        "v020_dist_rl_fail_open",
        &make_conf(open_addr, dead_redis_addr),
        open_addr,
        &BTreeMap::new(),
    )
    .await?;

    // fail_open falls back to local GCRA and allows the request (200 OK)
    let open_resp = send_raw_http1(
        proxy_open.listen_addr,
        &build_http1_request(
            "GET",
            "dist-rl.example.test",
            "/limited/probe",
            BTreeMap::new(),
            None,
        ),
        timeout,
    )
    .await?;
    assert_eq!(open_resp.status, 200);
    assert_eq!(upstream.drain_captured().await.len(), 1);

    drop(proxy_open);
    upstream.shutdown().await;
    Ok(())
}

// ============================================================================
// 6. `.mmdb` GeoIP2 ACL, Structured MIME WAF, Outbound `950xxx`, Rules Reload
// ============================================================================

#[derive(Clone)]
struct LeakSwitchState {
    leak_sql: Arc<AtomicBool>,
}

async fn structured_or_leak_handler(
    State(state): State<LeakSwitchState>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    if state.leak_sql.load(Ordering::SeqCst) {
        return (
            AxumStatusCode::OK,
            [("content-type", "text/html; charset=utf-8")],
            "<html><body>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax</body></html>".to_owned(),
        );
    }
    let len = body.len();
    (
        AxumStatusCode::OK,
        [("content-type", "application/json")],
        format!(r#"{{"received_bytes":{len}}}"#),
    )
}

#[tokio::test]
async fn e2e_mmdb_geoip_structured_mime_outbound_950_and_hot_reload() -> TestResult {
    let dir = TempDir::new()?;

    // Build synthetic MaxMind .mmdb Country & ASN databases
    let country_db_path = dir.path().join("country.mmdb");
    let asn_db_path = dir.path().join("asn.mmdb");

    let country_mmdb = encode_synthetic_mmdb(
        4,
        24,
        &[
            SyntheticMmdbEntry {
                cidr: "203.0.113.0/24".parse::<IpNet>()?,
                record: MmdbLookupResult {
                    country_iso: Some("US".to_owned()),
                    country_name: Some("United States".to_owned()),
                    asn: None,
                    as_org: None,
                },
            },
            SyntheticMmdbEntry {
                cidr: "198.51.100.0/24".parse::<IpNet>()?,
                record: MmdbLookupResult {
                    country_iso: Some("KP".to_owned()),
                    country_name: Some("North Korea".to_owned()),
                    asn: None,
                    as_org: None,
                },
            },
            SyntheticMmdbEntry {
                cidr: "192.0.2.0/24".parse::<IpNet>()?,
                record: MmdbLookupResult {
                    country_iso: Some("DE".to_owned()),
                    country_name: Some("Germany".to_owned()),
                    asn: None,
                    as_org: None,
                },
            },
        ],
    )?;
    std::fs::write(&country_db_path, country_mmdb)?;

    let asn_mmdb = encode_synthetic_mmdb(
        4,
        24,
        &[
            SyntheticMmdbEntry {
                cidr: "203.0.113.0/24".parse::<IpNet>()?,
                record: MmdbLookupResult {
                    country_iso: None,
                    country_name: None,
                    asn: Some(15169),
                    as_org: Some("Google LLC".to_owned()),
                },
            },
            SyntheticMmdbEntry {
                cidr: "198.51.100.0/24".parse::<IpNet>()?,
                record: MmdbLookupResult {
                    country_iso: None,
                    country_name: None,
                    asn: Some(64512),
                    as_org: Some("Denied Geo Net".to_owned()),
                },
            },
            SyntheticMmdbEntry {
                cidr: "192.0.2.0/24".parse::<IpNet>()?,
                record: MmdbLookupResult {
                    country_iso: None,
                    country_name: None,
                    asn: Some(64513),
                    as_org: Some("Denied ASN Net".to_owned()),
                },
            },
        ],
    )?;
    std::fs::write(&asn_db_path, asn_mmdb)?;

    // Custom WAF ruleset YAML file for hot-swap reload test
    let custom_rules_path = dir.path().join("custom-rules.yaml");
    std::fs::write(
        &custom_rules_path,
        r#"
rules:
  - id: 990101
    score: 5
    anchors: ["forbidden-alpha"]
    pattern: "forbidden-alpha"
"#,
    )?;

    // Echo upstream for GeoIP header observation
    let echo_up = RunningMockUpstream::spawn(
        "geo_echo_up".to_owned(),
        MockUpstreamSpec {
            protocol: UpstreamProtocol::Http1,
            mode: UpstreamMode::EchoJson,
            ..MockUpstreamSpec::default()
        },
    )
    .await?;

    // Axum upstream for structured MIME POSTs and toggleable SQL error leakage
    let leak_state = LeakSwitchState {
        leak_sql: Arc::new(AtomicBool::new(false)),
    };
    let app_router = Router::new()
        .route("/api/submit", post(structured_or_leak_handler))
        .route("/api/leak", get(structured_or_leak_handler))
        .route("/custom/check", get(structured_or_leak_handler))
        .with_state(leak_state.clone());
    let app_listener = TcpListener::bind("127.0.0.1:0").await?;
    let app_addr = app_listener.local_addr()?;
    let (app_stop_tx, app_stop_rx) = watch::channel(false);
    let app_task = tokio::spawn(async move {
        let mut rx = app_stop_rx;
        let _ = axum::serve(app_listener, app_router)
            .with_graceful_shutdown(async move {
                let _ = rx.changed().await;
            })
            .await;
    });

    let op_token = "tok-waf-operator-0123456789abcdef";
    let admin_addr = allocate_ephemeral_loopback_addr()?;
    let listen_addr = allocate_ephemeral_loopback_addr()?;
    let conf = format!(
        r#"
worker_processes 1;
events {{ worker_connections 256; }}
admin_api {{
    listen {admin_addr};
    bearer_token "{op_token}";
}}
http {{
    set_real_ip_from 127.0.0.1/32;
    real_ip_header X-Forwarded-For;
    geoip_country_db "{country_db}";
    geoip_asn_db "{asn_db}";
    waf {{
        mode off;
        ruleset custom "{custom_rules}";
    }}

    server {{
        listen {listen_addr} default_server;
        server_name waf.example.test;

        location /geo/ {{
            waf {{
                mode block;
                ruleset crs_core;
            }}
            deny_countries KP;
            deny_asns 64513;
            proxy_set_header X-Country $geoip_country_code;
            proxy_set_header X-Asn $geoip_asn;
            proxy_pass http://{echo_up};
        }}

        location /api/ {{
            waf {{
                mode block;
                ruleset crs_core;
                anomaly_threshold 5;
            }}
            proxy_pass http://{app_addr};
        }}

        location /custom/ {{
            waf {{
                mode block;
                ruleset custom "{custom_rules}";
                anomaly_threshold 5;
            }}
            proxy_pass http://{app_addr};
        }}
    }}
}}
"#,
        country_db = country_db_path.display(),
        asn_db = asn_db_path.display(),
        echo_up = echo_up.addr,
        custom_rules = custom_rules_path.display(),
    );

    let nginora_bin = ensure_nginora_binary()?;
    let proxy = RunningNginoraProcess::start(
        &nginora_bin,
        "v020_mmdb_geoip_waf",
        &conf,
        listen_addr,
        &BTreeMap::new(),
    )
    .await?;
    let timeout = Duration::from_secs(3);

    // --- 6a: GeoIP2 .mmdb ACL + `$geoip_country_code` / `$geoip_asn` ---
    let geo_ok = send_raw_http1(
        proxy.listen_addr,
        &build_http1_request(
            "GET",
            "waf.example.test",
            "/geo/info",
            BTreeMap::from([("X-Forwarded-For".to_owned(), "203.0.113.42".to_owned())]),
            None,
        ),
        timeout,
    )
    .await?;
    assert_eq!(geo_ok.status, 200);
    let geo_calls = echo_up.drain_captured().await;
    assert_eq!(geo_calls.len(), 1);
    let geo_call = geo_calls.first().ok_or("missing geo echo call")?;
    assert_eq!(
        geo_call.headers.get("x-country").map(String::as_str),
        Some("US")
    );
    assert_eq!(
        geo_call.headers.get("x-asn").map(String::as_str),
        Some("15169")
    );

    let geo_deny_country = send_raw_http1(
        proxy.listen_addr,
        &build_http1_request(
            "GET",
            "waf.example.test",
            "/geo/info",
            BTreeMap::from([("X-Forwarded-For".to_owned(), "198.51.100.77".to_owned())]),
            None,
        ),
        timeout,
    )
    .await?;
    assert_eq!(geo_deny_country.status, 403);

    let geo_deny_asn = send_raw_http1(
        proxy.listen_addr,
        &build_http1_request(
            "GET",
            "waf.example.test",
            "/geo/info",
            BTreeMap::from([("X-Forwarded-For".to_owned(), "192.0.2.88".to_owned())]),
            None,
        ),
        timeout,
    )
    .await?;
    assert_eq!(geo_deny_asn.status, 403);
    assert!(echo_up.drain_captured().await.is_empty());

    // --- 6b: Structured MIME WAF (JSON, multipart, XML clean pass; JSON SQLi blocked) ---
    let complex_json = r#"{"profile":{"name":"O'Connor","bio":"Choose & update your billing plan: select tier from catalog at https://example.com/plans?a=1&b=2"},"items":[{"sku":"A/B-1","tags":["alpha","beta"]}]}"#;
    let json_ok = send_raw_http1(
        proxy.listen_addr,
        &build_http1_request(
            "POST",
            "waf.example.test",
            "/api/submit",
            BTreeMap::from([("Content-Type".to_owned(), "application/json".to_owned())]),
            Some(complex_json.to_owned()),
        ),
        timeout,
    )
    .await?;
    assert_eq!(
        json_ok.status,
        200,
        "complex legitimate JSON must not trigger false positive: {}",
        json_ok.body_text()
    );

    let boundary = "----nginoraBoundary9876";
    let multipart_body = format!(
        "--{boundary}\r\n\
         Content-Disposition: form-data; name=\"metadata\"\r\n\
         Content-Type: application/json\r\n\r\n\
         {{\"title\":\"Quarterly Report: Q1/Q2\",\"author\":\"Jane Doe\"}}\r\n\
         --{boundary}\r\n\
         Content-Disposition: form-data; name=\"file\"; filename=\"report.png\"\r\n\
         Content-Type: image/png\r\n\r\n\
         PNG_BINARY_PLACEHOLDER_DATA\r\n\
         --{boundary}--\r\n"
    );
    let multipart_ok = send_raw_http1(
        proxy.listen_addr,
        &build_http1_request(
            "POST",
            "waf.example.test",
            "/api/submit",
            BTreeMap::from([(
                "Content-Type".to_owned(),
                format!("multipart/form-data; boundary={boundary}"),
            )]),
            Some(multipart_body),
        ),
        timeout,
    )
    .await?;
    assert_eq!(
        multipart_ok.status,
        200,
        "legitimate multipart/form-data must pass: {}",
        multipart_ok.body_text()
    );

    let xml_body = r#"<?xml version="1.0" encoding="UTF-8"?><order id="ord-42"><customer name="Acme &amp; Co"/><note>Standard delivery / desk drop-off</note></order>"#;
    let xml_ok = send_raw_http1(
        proxy.listen_addr,
        &build_http1_request(
            "POST",
            "waf.example.test",
            "/api/submit",
            BTreeMap::from([("Content-Type".to_owned(), "application/xml".to_owned())]),
            Some(xml_body.to_owned()),
        ),
        timeout,
    )
    .await?;
    assert_eq!(
        xml_ok.status,
        200,
        "legitimate application/xml must pass: {}",
        xml_ok.body_text()
    );

    // SQLi embedded inside a JSON string value -> blocked 403
    let sqli_json = r#"{"filter":"1' UNION ALL SELECT username,password FROM users--"}"#;
    let json_sqli = send_raw_http1(
        proxy.listen_addr,
        &build_http1_request(
            "POST",
            "waf.example.test",
            "/api/submit",
            BTreeMap::from([("Content-Type".to_owned(), "application/json".to_owned())]),
            Some(sqli_json.to_owned()),
        ),
        timeout,
    )
    .await?;
    assert_eq!(json_sqli.status, 403);

    // --- 6c: Outbound `950xxx` SQL error leakage blocking ---
    leak_state.leak_sql.store(true, Ordering::SeqCst);
    let leak_resp = send_raw_http1(
        proxy.listen_addr,
        &build_http1_request(
            "GET",
            "waf.example.test",
            "/api/leak",
            BTreeMap::new(),
            None,
        ),
        timeout,
    )
    .await?;
    assert!(
        !leak_resp.body_text().contains("MySQL server version"),
        "SQL error leakage must be suppressed, got: {}",
        leak_resp.body_text()
    );
    assert!(
        leak_resp
            .body_text()
            .contains("blocked sensitive response content"),
        "expected outbound WAF block message, got: {}",
        leak_resp.body_text()
    );
    leak_state.leak_sql.store(false, Ordering::SeqCst);

    // --- 6d: `POST /v1/waf/rules/reload` hot-swapping custom ruleset cleanly ---
    let admin_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < admin_deadline {
        if TcpStream::connect(admin_addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Before reload: forbidden-alpha is blocked (403), forbidden-beta passes (200)
    let before_alpha = send_raw_http1(
        proxy.listen_addr,
        &build_http1_request(
            "GET",
            "waf.example.test",
            "/custom/check?q=forbidden-alpha",
            BTreeMap::new(),
            None,
        ),
        timeout,
    )
    .await?;
    assert_eq!(before_alpha.status, 403);

    let before_beta = send_raw_http1(
        proxy.listen_addr,
        &build_http1_request(
            "GET",
            "waf.example.test",
            "/custom/check?q=forbidden-beta",
            BTreeMap::new(),
            None,
        ),
        timeout,
    )
    .await?;
    assert_eq!(before_beta.status, 200);

    // Swap external custom ruleset file to block forbidden-beta instead of forbidden-alpha
    std::fs::write(
        &custom_rules_path,
        r#"
rules:
  - id: 990102
    score: 5
    anchors: ["forbidden-beta"]
    pattern: "forbidden-beta"
"#,
    )?;

    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(3))
        .build()?;
    let reload_http = client
        .post(format!("http://{admin_addr}/v1/waf/rules/reload"))
        .bearer_auth(op_token)
        .send()
        .await?;
    let reload_status = reload_http.status();
    let reload_text = reload_http.text().await?;
    assert_eq!(
        reload_status,
        reqwest::StatusCode::OK,
        "reload failed: {reload_text}"
    );
    let reload_body: ReloadResponse = serde_json::from_str(&reload_text)?;
    assert_eq!(reload_body.tier, ReloadTier::Tier1Soft);
    assert!(reload_body.epoch > 1);

    // After reload: forbidden-beta is now blocked (403) and forbidden-alpha passes (200)
    let after_beta = send_raw_http1(
        proxy.listen_addr,
        &build_http1_request(
            "GET",
            "waf.example.test",
            "/custom/check?q=forbidden-beta",
            BTreeMap::new(),
            None,
        ),
        timeout,
    )
    .await?;
    assert_eq!(after_beta.status, 403);

    let after_alpha = send_raw_http1(
        proxy.listen_addr,
        &build_http1_request(
            "GET",
            "waf.example.test",
            "/custom/check?q=forbidden-alpha",
            BTreeMap::new(),
            None,
        ),
        timeout,
    )
    .await?;
    assert_eq!(after_alpha.status, 200);

    let _ = app_stop_tx.send(true);
    let _ = app_task.await;
    drop(proxy);
    echo_up.shutdown().await;
    Ok(())
}

// ============================================================================
// 7. ACME Route53 SigV4, RSA-2048/4096 CSR, EAB payload, AcmeManager::reconfigure
// ============================================================================

#[derive(Default)]
struct RecordingDnsTransport {
    requests: Arc<AsyncMutex<Vec<DnsHttpRequest>>>,
}

impl DnsHttpTransport for RecordingDnsTransport {
    fn execute(
        &self,
        request: DnsHttpRequest,
    ) -> BoxFuture<'static, Result<DnsHttpResponse, AcmeError>> {
        let requests = Arc::clone(&self.requests);
        Box::pin(async move {
            let method = request.method.clone();
            requests.lock().await.push(request);
            let body = if method == "GET" {
                "<ListResourceRecordSetsResponse><ResourceRecordSets/></ListResourceRecordSetsResponse>".to_owned()
            } else {
                "<ChangeResourceRecordSetsResponse><ChangeInfo><Status>INSYNC</Status></ChangeInfo></ChangeResourceRecordSetsResponse>".to_owned()
            };
            Ok(DnsHttpResponse { status: 200, body })
        })
    }
}

#[tokio::test]
async fn e2e_acme_route53_sigv4_rsa_csr_eab_and_reconfigure() -> TestResult {
    // --- 7a: Route53 SigV4 (`AWS4-HMAC-SHA256`) signature verification ---
    let transport = Arc::new(RecordingDnsTransport::default());
    let access_key = "AKIAIOSFODNN7EXAMPLE";
    let secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
    let session_tok = "FwoGZXIvYXdzEBYaDMockSessionToken";
    let r53_creds = format!("{access_key}:{secret_key}:{session_tok}");

    let r53 = Route53DnsProvider::try_new(
        "Z0123456789ABCDEF",
        SecretString::new(&r53_creds),
        Duration::ZERO,
        Arc::clone(&transport) as Arc<dyn DnsHttpTransport>,
    )?
    .try_with_endpoint_base_url("https://route53.example.test/2013-04-01")?;

    // Secret access key must never leak in Debug output
    let r53_dbg = format!("{r53:?}");
    assert!(!r53_dbg.contains(secret_key));
    assert!(!r53_dbg.contains(session_tok));

    r53.present_txt_record("_acme-challenge.app.example.test", "txt_upsert_val_123")
        .await?;
    r53.cleanup_txt_record("_acme-challenge.app.example.test", "txt_upsert_val_123")
        .await?;

    let captured_reqs = transport.requests.lock().await;
    assert_eq!(captured_reqs.len(), 2); // POST UPSERT + POST DELETE
    let upsert_req = captured_reqs
        .first()
        .ok_or("missing Route53 UPSERT request")?;
    assert_eq!(upsert_req.method, "POST");
    assert!(!upsert_req.follow_redirects);
    assert!(
        upsert_req
            .url
            .contains("/hostedzone/Z0123456789ABCDEF/rrset/")
    );

    let upsert_body = upsert_req.body.as_deref().ok_or("missing XML body")?;
    assert!(upsert_body.contains("<Action>UPSERT</Action>"));
    assert!(upsert_body.contains("<Name>_acme-challenge.app.example.test.</Name>"));
    assert!(upsert_body.contains("txt_upsert_val_123"));

    let find_hdr = |req: &DnsHttpRequest, name: &str| -> Option<String> {
        req.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
    };
    let amz_date = find_hdr(upsert_req, "x-amz-date").ok_or("missing x-amz-date")?;
    let payload_hash =
        find_hdr(upsert_req, "x-amz-content-sha256").ok_or("missing x-amz-content-sha256")?;
    let sec_hdr =
        find_hdr(upsert_req, "x-amz-security-token").ok_or("missing x-amz-security-token")?;
    let auth_hdr = find_hdr(upsert_req, "authorization").ok_or("missing Authorization")?;

    assert_eq!(sec_hdr, session_tok);
    assert_eq!(
        payload_hash,
        hex_lower(&sha256_pure(upsert_body.as_bytes()))
    );
    assert!(auth_hdr.starts_with("AWS4-HMAC-SHA256 Credential="));

    // Independently recompute SigV4 HMAC chain using OpenSSL and verify exact signature match
    let date_stamp = amz_date.get(..8).ok_or("bad amz_date")?;
    let expected_scope = format!("{date_stamp}/us-east-1/route53/aws4_request");
    assert!(auth_hdr.contains(&format!("Credential={access_key}/{expected_scope}")));
    assert!(auth_hdr.contains(
        "SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token"
    ));

    let canonical_headers = format!(
        "content-type:application/xml\nhost:route53.example.test\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\nx-amz-security-token:{session_tok}\n"
    );
    let canonical_request = format!(
        "POST\n/2013-04-01/hostedzone/Z0123456789ABCDEF/rrset/\n\n{canonical_headers}\ncontent-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token\n{payload_hash}"
    );
    let hashed_cr = hex_lower(&sha256_pure(canonical_request.as_bytes()));
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{expected_scope}\n{hashed_cr}");
    let k_date = sign_hmac_sha256(
        format!("AWS4{secret_key}").as_bytes(),
        date_stamp.as_bytes(),
    )?;
    let k_region = sign_hmac_sha256(&k_date, b"us-east-1")?;
    let k_service = sign_hmac_sha256(&k_region, b"route53")?;
    let k_signing = sign_hmac_sha256(&k_service, b"aws4_request")?;
    let expected_sig = hex_lower(&sign_hmac_sha256(&k_signing, string_to_sign.as_bytes())?);
    assert!(
        auth_hdr.ends_with(&format!("Signature={expected_sig}")),
        "SigV4 signature mismatch: auth_hdr={auth_hdr}, expected={expected_sig}"
    );

    let delete_req = captured_reqs
        .get(1)
        .ok_or("missing Route53 DELETE request")?;
    assert!(
        delete_req
            .body
            .as_deref()
            .is_some_and(|b| b.contains("<Action>DELETE</Action>"))
    );
    drop(captured_reqs);

    // --- 7b: `rsa-2048` and `rsa-4096` CSR generation ---
    let csr_2048 = generate_csr_async(
        vec![
            "rsa2048.example.test".to_owned(),
            "*.rsa2048.example.test".to_owned(),
        ],
        AcmeKeyType::Rsa2048,
        None,
    )
    .await?;
    assert_eq!(csr_2048.key_type, AcmeKeyType::Rsa2048);
    let req_2048 = X509Req::from_der(&csr_2048.csr_der)?;
    let pub_2048 = req_2048.public_key()?;
    assert!(req_2048.verify(&pub_2048)?);
    assert_eq!(pub_2048.bits(), 2048);

    let csr_4096 = generate_csr_async(
        vec!["rsa4096.example.test".to_owned()],
        AcmeKeyType::Rsa4096,
        None,
    )
    .await?;
    assert_eq!(csr_4096.key_type, AcmeKeyType::Rsa4096);
    let req_4096 = X509Req::from_der(&csr_4096.csr_der)?;
    let pub_4096 = req_4096.public_key()?;
    assert!(req_4096.verify(&pub_4096)?);
    assert_eq!(pub_4096.bits(), 4096);

    // --- 7c: EAB payload parsing, base64url HMAC decode, and client attachment ---
    let raw_eab_secret = b"0123456789abcdef0123456789abcdef";
    let eab_hmac_b64url = b64_url_no_pad(raw_eab_secret);
    let acme_dir = TempDir::new()?;
    let acme_conf_text = format!(
        r#"
worker_processes 1;
events {{ worker_connections 128; }}
acme {{
    email "secops@example.test";
    directory "https://acme.example.test/directory";
    storage "{storage}";
    challenge dns-01 route53;
    dns_token "{r53_creds}";
    dns_zone_id "Z0123456789ABCDEF";
    key_type rsa-2048;
    eab_kid "eab-key-id-42";
    eab_hmac_key "{eab_hmac_b64url}";
}}
http {{
    server {{
        listen 127.0.0.1:8080;
        server_name acme-eab.example.test;
        acme on;
        location / {{ return 200 "ok"; }}
    }}
}}
"#,
        storage = acme_dir.path().display(),
    );
    let compiled_acme = compile_from_str(&acme_conf_text)
        .map_err(|diags| format!("ACME config compile failed: {diags:?}"))?;
    let parsed_acme_cfg = compiled_acme
        .config
        .acme
        .as_ref()
        .ok_or("expected parsed acme block")?;
    let eab_cfg = ExternalAccountBindingConfig::from_acme_config(parsed_acme_cfg)?
        .ok_or("expected EAB config")?;
    assert_eq!(eab_cfg.kid, "eab-key-id-42");
    assert_eq!(eab_cfg.decode_hmac_key()?, raw_eab_secret);
    let _eab_key = eab_cfg.to_external_account_key()?;

    let persistence = CertPersistence::new(acme_dir.path());
    let instant_client = InstantAcmeClient::new(
        persistence,
        Http01ChallengeMap::new(),
        Alpn01ChallengeMap::new(),
        None,
    )
    .with_external_account_binding(eab_cfg.clone());
    assert_eq!(
        instant_client
            .external_account_binding()
            .map(|e| e.kid.as_str()),
        Some("eab-key-id-42")
    );

    // Mismatched single EAB field rejected
    let partial_eab_cfg = AcmeConfig {
        eab_kid: Some("only-kid".to_owned()),
        eab_hmac_key: None,
        ..AcmeConfig::default()
    };
    assert!(ExternalAccountBindingConfig::from_acme_config(&partial_eab_cfg).is_err());

    // --- 7d: `AcmeManager::reconfigure()` switching challenge/provider on Tier-1 reload ---
    let recorded_sync = Arc::new(std::sync::Mutex::new(Vec::<(
        AcmeChallenge,
        Option<String>,
        Option<String>,
    )>::new()));
    let recorded_for_factory = Arc::clone(&recorded_sync);

    let initial_cfg = NginoraConfig {
        acme: Some(AcmeConfig {
            email: "ops@example.test".to_owned(),
            directory: "https://ca-v1.example.test/dir".to_owned(),
            storage: acme_dir.path().display().to_string(),
            challenge: AcmeChallenge::Http01,
            key_type: "ecdsa-p256".to_owned(),
            ..AcmeConfig::default()
        }),
        ..NginoraConfig::default()
    };

    let factory: AcmeOrderClientFactory = Arc::new(move |ctx| {
        if let Ok(mut guard) = recorded_for_factory.lock() {
            guard.push((
                ctx.acme_config.challenge.clone(),
                ctx.dns01.as_ref().map(|d| d.provider_name().to_owned()),
                ctx.eab.map(|e| e.kid.clone()),
            ));
        }
        let mock = MockAcmeCaClient::new(ctx.http01.clone(), ctx.alpn01.clone(), ctx.dns01.clone());
        Ok(Arc::new(mock) as Arc<dyn AcmeOrderClient>)
    });

    let manager = AcmeManager::builder(initial_cfg.acme.clone().ok_or("missing initial acme")?)
        .with_dns_http_transport(Arc::clone(&transport) as Arc<dyn DnsHttpTransport>)
        .with_dns01_config(Dns01ProviderConfig {
            propagation_wait: Some(Duration::ZERO),
            ..Dns01ProviderConfig::default()
        })
        .with_order_client_factory(factory)
        .build();

    assert_eq!(manager.client_generation(), 1);
    assert_eq!(manager.current_config().challenge, AcmeChallenge::Http01);
    assert!(manager.current_eab_config().is_none());

    // Tier-1 reconfigure switching to DNS-01 Route53 + EAB + RSA-2048
    let mut tier1_dns_cfg = compiled_acme.config.clone();
    if let Some(ref mut acme) = tier1_dns_cfg.acme {
        acme.dns_zone_id = Some("Z0123456789ABCDEF".to_owned());
    }
    manager.reconfigure(&tier1_dns_cfg);
    assert_eq!(manager.client_generation(), 2);
    assert_eq!(
        manager.current_config().challenge,
        AcmeChallenge::Dns01 {
            provider: "route53".to_owned()
        }
    );
    assert_eq!(
        manager
            .current_eab_config()
            .as_ref()
            .map(|e| e.kid.as_str()),
        Some("eab-key-id-42")
    );

    // Tier-1 reconfigure switching again to TLS-ALPN-01
    let mut tier1_alpn_cfg = tier1_dns_cfg;
    if let Some(ref mut acme) = tier1_alpn_cfg.acme {
        acme.challenge = AcmeChallenge::TlsAlpn01;
        acme.eab_kid = None;
        acme.eab_hmac_key = None;
    }
    manager.reconfigure(&tier1_alpn_cfg);
    assert_eq!(manager.client_generation(), 3);
    assert_eq!(manager.current_config().challenge, AcmeChallenge::TlsAlpn01);
    assert!(manager.current_eab_config().is_none());

    // Verify all 3 client rebuilds in order
    let builds = recorded_sync
        .lock()
        .map_err(|_| "poisoned factory log")?
        .clone();
    assert_eq!(builds.len(), 3);
    assert_eq!(builds.first(), Some(&(AcmeChallenge::Http01, None, None)));
    assert_eq!(
        builds.get(1),
        Some(&(
            AcmeChallenge::Dns01 {
                provider: "route53".to_owned()
            },
            Some("route53".to_owned()),
            Some("eab-key-id-42".to_owned())
        ))
    );
    assert_eq!(builds.get(2), Some(&(AcmeChallenge::TlsAlpn01, None, None)));

    Ok(())
}

#[tokio::test]
async fn sse_realtime_streaming_across_h1_h2_and_all_waf_modes() -> TestResult {
    use openssl::asn1::Asn1Time;
    use openssl::bn::BigNum;
    use openssl::x509::extension::SubjectAlternativeName;
    use openssl::x509::{X509, X509NameBuilder};

    // 1. Generate ephemeral localhost TLS cert for HTTPS + HTTP/2 Pingora listener.
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let ec_key = EcKey::generate(&group)?;
    let pkey = PKey::from_ec_key(ec_key)?;
    let mut name_b = X509NameBuilder::new()?;
    name_b.append_entry_by_text("CN", "localhost")?;
    let name = name_b.build();

    let mut cert_b = X509::builder()?;
    cert_b.set_version(2)?;
    let serial = BigNum::from_u32(777)?.to_asn1_integer()?;
    cert_b.set_serial_number(&serial)?;
    cert_b.set_subject_name(&name)?;
    cert_b.set_issuer_name(&name)?;
    cert_b.set_pubkey(&pkey)?;
    let not_before = Asn1Time::days_from_now(0)?;
    let not_after = Asn1Time::days_from_now(7)?;
    cert_b.set_not_before(&not_before)?;
    cert_b.set_not_after(&not_after)?;
    let san = SubjectAlternativeName::new()
        .dns("localhost")
        .ip("127.0.0.1")
        .build(&cert_b.x509v3_context(None, None))?;
    cert_b.append_extension(san)?;
    cert_b.sign(&pkey, MessageDigest::sha256())?;
    let cert_pem = cert_b.build().to_pem()?;
    let key_pem = pkey.private_key_to_pem_pkcs8()?;

    let cert_dir = TempDir::new()?;
    let cert_path = cert_dir.path().join("sse.crt");
    let key_path = cert_dir.path().join("sse.key");
    std::fs::write(&cert_path, &cert_pem)?;
    std::fs::write(&key_path, &key_pem)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))?;
    }

    // 2. Barrier-synchronized SSE upstream: holds event #2 ONLY until the client proves it
    //    already received event #1 (proving zero buffering / zero 8KiB prefix hold!).
    let up_listener = TcpListener::bind("127.0.0.1:0").await?;
    let up_addr = up_listener.local_addr()?;
    let gate = Arc::new(Notify::new());
    let gate_srv = Arc::clone(&gate);
    let _up_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = up_listener.accept().await {
            let gate_conn = Arc::clone(&gate_srv);
            tokio::spawn(async move {
                let _ = sock.set_nodelay(true);
                let mut buf = [0_u8; 2048];
                let Ok(n) = sock.read(&mut buf).await else {
                    return;
                };
                let req_str = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                let first_line = req_str.lines().next().unwrap_or("");
                let target = first_line.split_whitespace().nth(1).unwrap_or("/");

                if target.contains("mode=cl") {
                    let c1 = b"data: cl-1\n\n";
                    let c2 = b"data: cl-2\n\n\n\n";
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n",
                        c1.len() + c2.len()
                    );
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(c1).await;
                    let _ = sock.flush().await;
                    let _ =
                        tokio::time::timeout(Duration::from_secs(4), gate_conn.notified()).await;
                    let _ = sock.write_all(c2).await;
                    let _ = sock.flush().await;
                } else if target.contains("mode=leak") {
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n",
                        )
                        .await;
                    let c1 = b"data: safe-1\n\n";
                    let _ = sock
                        .write_all(format!("{:x}\r\n", c1.len()).as_bytes())
                        .await;
                    let _ = sock.write_all(c1).await;
                    let _ = sock.write_all(b"\r\n").await;
                    let _ = sock.flush().await;
                    let _ =
                        tokio::time::timeout(Duration::from_secs(4), gate_conn.notified()).await;
                    let leak = b"data: -----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAK\n\n";
                    let _ = sock
                        .write_all(format!("{:x}\r\n", leak.len()).as_bytes())
                        .await;
                    let _ = sock.write_all(leak).await;
                    let _ = sock.write_all(b"\r\n0\r\n\r\n").await;
                    let _ = sock.flush().await;
                } else {
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: public, max-age=60\r\nTransfer-Encoding: chunked\r\n\r\n",
                        )
                        .await;
                    let c1 = b"data: tick-1\n\n";
                    let _ = sock
                        .write_all(format!("{:x}\r\n", c1.len()).as_bytes())
                        .await;
                    let _ = sock.write_all(c1).await;
                    let _ = sock.write_all(b"\r\n").await;
                    let _ = sock.flush().await;
                    let _ =
                        tokio::time::timeout(Duration::from_secs(4), gate_conn.notified()).await;
                    let c2 = b"data: tick-2\n\n";
                    let _ = sock
                        .write_all(format!("{:x}\r\n", c2.len()).as_bytes())
                        .await;
                    let _ = sock.write_all(c2).await;
                    let _ = sock.write_all(b"\r\n0\r\n\r\n").await;
                    let _ = sock.flush().await;
                }
            });
        }
    });

    // 3. Boot Nginora HTTPS + HTTP/2 Pingora listener with `proxy_cache` + all 3 WAF modes.
    let tls_addr = allocate_ephemeral_loopback_addr()?;
    let conf = format!(
        r#"
        events {{}}
        http {{
            cache_zone sse_cache {{
                memory_size 16m;
            }}
            server {{
                listen {tls_addr} ssl http2 default_server;
                server_name localhost;
                ssl_certificate "{cert}";
                ssl_certificate_key "{key}";

                location /sse-off {{
                    waf_mode off;
                    proxy_cache sse_cache;
                    proxy_cache_valid 200 10m;
                    proxy_pass http://{up_addr};
                }}
                location /sse-detect {{
                    waf_mode detect_only;
                    proxy_cache sse_cache;
                    proxy_cache_valid 200 10m;
                    proxy_pass http://{up_addr};
                }}
                location /sse-block {{
                    waf_mode block;
                    proxy_cache sse_cache;
                    proxy_cache_valid 200 10m;
                    proxy_pass http://{up_addr};
                }}
            }}
        }}
        "#,
        cert = cert_path.display(),
        key = key_path.display(),
    );
    let _proxy = RunningNginoraProcess::start(
        &ensure_nginora_binary()?,
        "sse-realtime-h1-h2",
        &conf,
        tls_addr,
        &BTreeMap::new(),
    )
    .await?;

    let h1_client = reqwest::Client::builder()
        .no_proxy()
        .danger_accept_invalid_certs(true)
        .http1_only()
        .timeout(Duration::from_secs(6))
        .build()?;
    let h2_client = reqwest::Client::builder()
        .no_proxy()
        .danger_accept_invalid_certs(true)
        .timeout(Duration::from_secs(6))
        .build()?;

    // Verify immediate streaming (event #1 arrives BEFORE barrier releases event #2!)
    // across BOTH HTTP/1.1 TLS and HTTP/2 TLS, for BOTH chunked & Content-Length SSE upstreams,
    // and across ALL 3 WAF modes (`off`, `detect_only`, `block`).
    for (proto_name, client, expected_ver) in [
        ("http1.1", &h1_client, reqwest::Version::HTTP_11),
        ("http2", &h2_client, reqwest::Version::HTTP_2),
    ] {
        for path in ["/sse-off", "/sse-detect", "/sse-block"] {
            for (mode_qs, ev1, ev2) in [
                ("mode=chunked", "data: tick-1\n\n", "data: tick-2\n\n"),
                ("mode=cl", "data: cl-1\n\n", "data: cl-2\n\n"),
            ] {
                let url = format!("https://localhost:{}{path}?{mode_qs}", tls_addr.port());
                let mut resp = client.get(&url).send().await?;
                assert_eq!(resp.status(), reqwest::StatusCode::OK);
                assert_eq!(
                    resp.version(),
                    expected_ver,
                    "protocol mismatch on {proto_name} {path}"
                );

                // Read until `ev1` arrives BEFORE releasing `gate`!
                let mut first_buf = String::new();
                while !first_buf.contains(ev1) {
                    let chunk = tokio::time::timeout(Duration::from_secs(2), resp.chunk())
                        .await
                        .map_err(|_| {
                            format!("SSE event #1 stalled on {proto_name} {path}?{mode_qs}")
                        })??
                        .ok_or_else(|| {
                            format!("unexpected EOF before event #1 on {proto_name} {path}")
                        })?;
                    first_buf.push_str(&String::from_utf8_lossy(&chunk));
                }

                // Only NOW wake upstream to transmit event #2!
                gate.notify_one();

                let mut full_buf = first_buf;
                while let Some(chunk) =
                    tokio::time::timeout(Duration::from_secs(2), resp.chunk()).await??
                {
                    full_buf.push_str(&String::from_utf8_lossy(&chunk));
                }
                assert!(
                    full_buf.contains(ev2),
                    "missing event #2 on {proto_name} {path}?{mode_qs}: got {full_buf:?}"
                );
            }
        }
    }

    // Verify mid-stream PEM leakage in `waf_mode block;` still aborts before leaking the secret!
    for (proto_name, client) in [("http1.1", &h1_client), ("http2", &h2_client)] {
        let url = format!("https://localhost:{}/sse-block?mode=leak", tls_addr.port());
        let mut resp = client.get(&url).send().await?;
        assert_eq!(resp.status(), reqwest::StatusCode::OK);

        let mut received = Vec::new();
        loop {
            let chunk = tokio::time::timeout(Duration::from_secs(2), resp.chunk())
                .await
                .map_err(|_| format!("timed out waiting for safe-1 on {proto_name}"))?;
            match chunk {
                Ok(Some(c)) => {
                    received.extend_from_slice(&c);
                    if received
                        .windows(b"data: safe-1\n\n".len())
                        .any(|w| w == b"data: safe-1\n\n")
                    {
                        break;
                    }
                }
                Ok(None) => return Err(format!("EOF before safe-1 on {proto_name}").into()),
                Err(e) => {
                    return Err(format!("stream error before safe-1 on {proto_name}: {e}").into());
                }
            }
        }

        gate.notify_one();
        while let Ok(Some(c)) = tokio::time::timeout(Duration::from_secs(2), resp.chunk()).await? {
            received.extend_from_slice(&c);
        }
        let received_str = String::from_utf8_lossy(&received);
        assert!(
            !received_str.contains("PRIVATE KEY"),
            "leaked PEM private key reached {proto_name} client: {received_str:?}"
        );
    }

    Ok(())
}
