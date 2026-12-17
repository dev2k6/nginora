#![forbid(unsafe_code)]

//! End-to-end integration tests for Nginora v0.2.0 Stream, FastCGI Pro, Observability,
//! Cluster Sync, Dashboard, CLI Top, and Lifecycle / Rustls parity:
//! 1. FastCGI Pro: `fastcgi_pass` -> `upstream {}` pool with `fastcgi_next_upstream` failover,
//!    multi-MB streaming upload over FastCGI, `X-Accel-Redirect` internal dispatch to an
//!    `internal;` static location (`404` external vs `200` internal), `X-Accel-Buffering: no`,
//!    and `fastcgi_cache`.
//! 2. L4 `stream {}`: TCP proxy, UDP proxy, and non-terminating TLS `ssl_preread on;` SNI routing
//!    (`alpha.example.test` vs `beta.example.test`) without `StreamProxyService` holding private keys.
//! 3. Telemetry & Observability: `error_log <file>` under `daemon off;` + `SIGUSR1` logrotate
//!    reopen writing to the new inode, non-blocking UDP `syslog:` access/error log delivery without
//!    creating `"syslog:..."` files on disk, scoped per-vhost `access_log` isolation, and OTLP/gRPC
//!    (`:4317` + `grpc://`) 5-byte gRPC-framed Protobuf trace export to a mock HTTP/2 gRPC server.
//! 4. Cluster & Dashboard & CLI Top: `GET /dashboard`, `GET /v1/stats`, 2-node HMAC-SHA256
//!    `POST /v1/cluster/sync` replicating dynamic IP bans & ACME tokens, and `nginora top`
//!    (`--admin-sock <sock> --once` and `--json`) verifying exit 0 and live output.
//! 5. Lifecycle & Rustls parity: `daemon on;` Tier-2 upgrade state transition & negative guards,
//!    plus `--features tls-rustls` mTLS/ALPN/policy parity and Cargo feature-graph verification.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::error::Error as StdError;
use std::fs;
use std::future::Future;
use std::io::{Read as _, Write as _};
use std::net::SocketAddr;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Command as StdCommand;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use axum::body::{Body, to_bytes};
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, HOST,
    X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::{Method, Request, StatusCode};
use bytes::{Bytes, BytesMut};
use hyper::Request as HyperRequest;
use hyper::Response as HyperResponse;
use hyper::body::Incoming;
use hyper::service::service_fn;
use nginora_admin::{
    AdminApiConfig, AdminServer, CLUSTER_SIGNATURE_HEADER, CLUSTER_TIMESTAMP_HEADER,
    ClusterSyncClient, ClusterSyncRequest, ControlPlaneCoordinator, DASHBOARD_APP_JS,
    DASHBOARD_HTML, RuntimeSnapshot as AdminRuntimeSnapshot, StatsResponse, WafBansListResponse,
    compute_cluster_signature,
};
use nginora_cli::{
    NginoraConfig, OrchestratorOptions, OverlayHandoff, ReloadError, SdNotify, SignalOrchestrator,
    active_tls_backend, write_pid_file_atomic,
};
use nginora_config::{
    ClusterConfig, CompileOptions, ConfigDiff, DurationSpec, ListenConfig, LocationConfig,
    LocationModifier, ReloadTier, RuntimeOverlay, SecretString, ServerConfig, SslConfig,
    TracingConfig, UpstreamConfig, UpstreamServerConfig, compile_from_str,
};
use nginora_conformance::{
    CaseRequest, RunningNginoraProcess, allocate_ephemeral_loopback_addr, ensure_nginora_binary,
    send_raw_http1,
};
use nginora_fastcgi::{
    BeginRequestBody, EndRequestBody, FCGI_KEEP_CONN, FCGI_MAX_CONTENT_LEN, ProtocolStatus,
    RecordType, decode_name_value_pairs, read_record, write_empty_record, write_record,
};
use nginora_proxy::{
    CertSource, CertStore, CompiledCert, CompiledDownstreamSslPolicy, CompiledStreamSnapshot,
    DownstreamVerifyMode, NginoraProxy, ProxyRuntimeEngine, StreamProxyService,
};
use nginora_telemetry::{
    OTLP_GRPC_EXPORT_PATH, OtelTracer, OtlpExporterOptions, OtlpProtocol, SpanKind, SpanStatus,
    TelemetryHandle, resolve_otlp_endpoint,
};
use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::ssl::{SslAcceptor, SslConnector, SslMethod, SslVerifyMode};
use openssl::x509::extension::SubjectAlternativeName;
use openssl::x509::{X509, X509NameBuilder};
use pingora_core::protocols::Stream;
use pingora_core::server::ShutdownSignal;
use pingora_core::services::Service as _;
use pingora_proxy::{ProxyHttp, Session};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::process::Command as AsyncCommand;
use tokio::sync::{Notify, watch};
use tower::ServiceExt as _;

type TestResult<T = ()> = Result<T, Box<dyn StdError + Send + Sync>>;

const IO_TIMEOUT: Duration = Duration::from_secs(5);

fn canonical_tempdir() -> TestResult<tempfile::TempDir> {
    let base = fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|_| std::env::temp_dir());
    let dir = tempfile::Builder::new()
        .prefix("ngn-v020-")
        .tempdir_in(base)?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
    Ok(dir)
}

fn short_uds_dir() -> TestResult<tempfile::TempDir> {
    let base = fs::canonicalize(Path::new("/tmp")).unwrap_or_else(|_| PathBuf::from("/tmp"));
    let dir = tempfile::Builder::new().prefix("ngn2-").tempdir_in(base)?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
    Ok(dir)
}

async fn wait_for_nginora_lifecycle_ready(proc: &RunningNginoraProcess) -> TestResult {
    let deadline = Instant::now() + IO_TIMEOUT;
    while !proc.pid_path.exists() {
        if Instant::now() >= deadline {
            return Err("timed out waiting for nginora lifecycle pid_path initialization".into());
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // Allow Pingora's `NginoraSignalWatch` task to register SIGHUP/SIGUSR1 handlers after services start.
    tokio::time::sleep(Duration::from_millis(200)).await;
    Ok(())
}

async fn send_posix_signal(pid: u32, sig_name: &str) -> TestResult {
    let status = AsyncCommand::new("kill")
        .arg(format!("-{sig_name}"))
        .arg(pid.to_string())
        .status()
        .await?;
    if !status.success() {
        return Err(format!("`kill -{sig_name} {pid}` exited with {status}").into());
    }
    Ok(())
}

// ============================================================================
// Mock FastCGI Server Helpers
// ============================================================================

#[derive(Debug, Clone)]
struct CapturedFcgiReq {
    params: Vec<(String, String)>,
    stdin: Bytes,
    stdin_record_count: usize,
}

impl CapturedFcgiReq {
    fn uri(&self) -> &str {
        self.params
            .iter()
            .find(|(k, _)| k == "REQUEST_URI")
            .map_or("", |(_, v)| v.as_str())
    }
}

#[derive(Clone)]
enum FcgiMockBehavior {
    Status503,
    OkBody {
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
    EchoUploadStats,
    XAccelRedirect {
        target: String,
    },
    UnbufferedTwoChunks {
        first_chunk: Vec<u8>,
        second_chunk: Vec<u8>,
        gate: Arc<Notify>,
    },
}

struct MockFcgiServer {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for MockFcgiServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MockFcgiServer {
    async fn start<F>(handler: F) -> TestResult<Self>
    where
        F: Fn(usize, CapturedFcgiReq) -> FcgiMockBehavior + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let handler = Arc::new(handler);

        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let _ = stream.set_nodelay(true);
                let hits_conn = Arc::clone(&hits_bg);
                let h_conn = Arc::clone(&handler);
                tokio::spawn(async move {
                    serve_fcgi_conn(stream, hits_conn, h_conn).await;
                });
            }
        });

        Ok(Self { addr, hits, task })
    }
}

async fn serve_fcgi_conn<F>(mut stream: TcpStream, hits: Arc<AtomicUsize>, handler: Arc<F>)
where
    F: Fn(usize, CapturedFcgiReq) -> FcgiMockBehavior + Send + Sync,
{
    loop {
        let Ok(begin_rec) = read_record(&mut stream).await else {
            return;
        };
        if begin_rec.header.record_type != RecordType::BeginRequest {
            return;
        }
        let Ok(begin) = BeginRequestBody::decode(&begin_rec.content) else {
            return;
        };
        let keep_conn = (begin.flags & FCGI_KEEP_CONN) != 0;
        let req_id = begin_rec.header.request_id;

        let mut raw_params = BytesMut::new();
        loop {
            let Ok(rec) = read_record(&mut stream).await else {
                return;
            };
            if rec.header.record_type == RecordType::Params {
                if rec.content.is_empty() {
                    break;
                }
                raw_params.extend_from_slice(&rec.content);
            } else {
                return;
            }
        }
        let raw_kv = decode_name_value_pairs(&raw_params).unwrap_or_default();
        let params: Vec<(String, String)> = raw_kv
            .into_iter()
            .map(|(k, v)| {
                (
                    String::from_utf8_lossy(&k).into_owned(),
                    String::from_utf8_lossy(&v).into_owned(),
                )
            })
            .collect();

        let mut stdin = BytesMut::new();
        let mut stdin_record_count = 0_usize;
        loop {
            let Ok(rec) = read_record(&mut stream).await else {
                return;
            };
            if rec.header.record_type == RecordType::Stdin {
                if rec.content.is_empty() {
                    break;
                }
                stdin_record_count = stdin_record_count.saturating_add(1);
                stdin.extend_from_slice(&rec.content);
            } else {
                return;
            }
        }

        let call_num = hits.fetch_add(1, Ordering::AcqRel) + 1;
        let captured = CapturedFcgiReq {
            params,
            stdin: stdin.freeze(),
            stdin_record_count,
        };
        let behavior = handler(call_num, captured.clone());

        let mut out_buf = BytesMut::new();
        match behavior {
            FcgiMockBehavior::Status503 => {
                let payload = b"Status: 503 Service Unavailable\r\nContent-Type: text/plain\r\n\r\nprimary-503";
                if encode_stdout_chunks(&mut out_buf, req_id, payload).is_err() {
                    return;
                }
            }
            FcgiMockBehavior::OkBody { headers, body } => {
                let mut payload = Vec::new();
                for (k, v) in headers {
                    payload.extend_from_slice(k.as_bytes());
                    payload.extend_from_slice(b": ");
                    payload.extend_from_slice(v.as_bytes());
                    payload.extend_from_slice(b"\r\n");
                }
                payload.extend_from_slice(b"\r\n");
                payload.extend_from_slice(&body);
                if encode_stdout_chunks(&mut out_buf, req_id, &payload).is_err() {
                    return;
                }
            }
            FcgiMockBehavior::EchoUploadStats => {
                let mut payload = b"Status: 200 OK\r\nContent-Type: text/plain\r\n\r\n".to_vec();
                let summary = format!(
                    "uploaded_bytes={};records={};uri={}",
                    captured.stdin.len(),
                    captured.stdin_record_count,
                    captured.uri()
                );
                payload.extend_from_slice(summary.as_bytes());
                if encode_stdout_chunks(&mut out_buf, req_id, &payload).is_err() {
                    return;
                }
            }
            FcgiMockBehavior::XAccelRedirect { target } => {
                let payload =
                    format!("X-Accel-Redirect: {target}\r\nContent-Type: text/plain\r\n\r\n");
                if encode_stdout_chunks(&mut out_buf, req_id, payload.as_bytes()).is_err() {
                    return;
                }
            }
            FcgiMockBehavior::UnbufferedTwoChunks {
                first_chunk,
                second_chunk,
                gate,
            } => {
                let mut head =
                    b"Status: 200 OK\r\nContent-Type: text/plain\r\nX-Accel-Buffering: no\r\n\r\n"
                        .to_vec();
                head.extend_from_slice(&first_chunk);
                if write_record(&mut out_buf, RecordType::Stdout, req_id, &head).is_err() {
                    return;
                }
                if stream.write_all(&out_buf).await.is_err() || stream.flush().await.is_err() {
                    return;
                }
                out_buf.clear();
                let _ = tokio::time::timeout(IO_TIMEOUT, gate.notified()).await;
                if encode_stdout_chunks(&mut out_buf, req_id, &second_chunk).is_err() {
                    return;
                }
            }
        }

        write_empty_record(&mut out_buf, RecordType::Stdout, req_id);
        let end = EndRequestBody {
            app_status: 0,
            protocol_status: ProtocolStatus::RequestComplete,
        }
        .encode();
        if write_record(&mut out_buf, RecordType::EndRequest, req_id, &end).is_err() {
            return;
        }
        if stream.write_all(&out_buf).await.is_err() || stream.flush().await.is_err() || !keep_conn
        {
            return;
        }
    }
}

fn encode_stdout_chunks(
    dst: &mut BytesMut,
    req_id: u16,
    data: &[u8],
) -> Result<(), nginora_fastcgi::FastCgiError> {
    if data.is_empty() {
        return Ok(());
    }
    for chunk in data.chunks(FCGI_MAX_CONTENT_LEN) {
        write_record(dst, RecordType::Stdout, req_id, chunk)?;
    }
    Ok(())
}

// ============================================================================
// 1. FastCGI Pro End-to-End Test
// ============================================================================

#[tokio::test]
async fn fastcgi_pro_failover_streaming_upload_accel_redirect_nobuf_and_cache() -> TestResult {
    let nginora_bin = ensure_nginora_binary()?;
    let tempdir = canonical_tempdir()?;
    let protected_dir = tempdir.path().join("protected");
    fs::create_dir_all(&protected_dir)?;
    let secret_body = "TOP_SECRET_ACCEL_PAYLOAD_V020\n";
    fs::write(protected_dir.join("secret-report.txt"), secret_body)?;

    let cache_dir = tempdir.path().join("fcgi_cache");
    fs::create_dir_all(&cache_dir)?;

    let failing_fcgi = MockFcgiServer::start(|_, _| FcgiMockBehavior::Status503).await?;
    let healthy_fcgi = MockFcgiServer::start(|call_num, req| {
        let uri = req.uri().to_owned();
        if uri.starts_with("/fcgi-upload") {
            FcgiMockBehavior::EchoUploadStats
        } else if uri.starts_with("/accel-gate") {
            FcgiMockBehavior::XAccelRedirect {
                target: "/protected/secret-report.txt".to_owned(),
            }
        } else if uri.starts_with("/fcgi-cached") {
            FcgiMockBehavior::OkBody {
                headers: vec![
                    ("Status".to_owned(), "200 OK".to_owned()),
                    ("Content-Type".to_owned(), "text/plain".to_owned()),
                    ("Cache-Control".to_owned(), "public, max-age=60".to_owned()),
                ],
                body: format!("rendered-call-{call_num}").into_bytes(),
            }
        } else {
            FcgiMockBehavior::OkBody {
                headers: vec![
                    ("Status".to_owned(), "200 OK".to_owned()),
                    ("Content-Type".to_owned(), "text/plain".to_owned()),
                ],
                body: format!("from=healthy_fcgi;call={call_num};uri={uri}").into_bytes(),
            }
        }
    })
    .await?;

    let nobuf_gate = Arc::new(Notify::new());
    let nobuf_gate_srv = Arc::clone(&nobuf_gate);
    let nobuf_fcgi = MockFcgiServer::start(move |_, _| FcgiMockBehavior::UnbufferedTwoChunks {
        first_chunk: b"chunk-alpha\n".to_vec(),
        second_chunk: b"chunk-omega\n".to_vec(),
        gate: Arc::clone(&nobuf_gate_srv),
    })
    .await?;

    let listen_addr = allocate_ephemeral_loopback_addr()?;
    let conf = format!(
        r#"worker_processes 2;
events {{ worker_connections 1024; }}

http {{
    upstream_deny_cidrs off;
    gzip on;
    gzip_types text/plain;
    gzip_min_length 1;
    proxy_cache_path {cache_dir} keys_zone=fcgi_zone:2m max_size=16m;

    upstream fcgi_pool {{
        server {fail_addr} weight=5;
        server {ok_addr} weight=1;
    }}

    server {{
        listen {listen_addr} default_server;
        server_name fcgi-pro.example.test;

        location /fcgi-failover/ {{
            fastcgi_pass fcgi_pool;
            fastcgi_next_upstream error timeout http_503;
            fastcgi_param SCRIPT_FILENAME /app/failover.php;
        }}

        location /fcgi-upload {{
            client_max_body_size 10m;
            fastcgi_read_timeout 10s;
            fastcgi_send_timeout 10s;
            fastcgi_pass {ok_addr};
            fastcgi_param SCRIPT_FILENAME /app/upload.php;
        }}

        location /accel-gate {{
            fastcgi_pass {ok_addr};
            fastcgi_param SCRIPT_FILENAME /app/accel.php;
        }}

        location /protected/ {{
            internal;
            root {root_dir};
        }}

        location /fcgi-nobuf {{
            fastcgi_pass {nobuf_addr};
            fastcgi_param SCRIPT_FILENAME /app/stream.php;
        }}

        location /fcgi-cached {{
            fastcgi_pass {ok_addr};
            fastcgi_cache fcgi_zone;
            fastcgi_cache_key "$scheme$request_method$host$request_uri";
            fastcgi_cache_valid 200 60s;
            add_header X-Cache-Status $upstream_cache_status always;
            fastcgi_param SCRIPT_FILENAME /app/cached.php;
        }}
    }}
}}
"#,
        cache_dir = cache_dir.display(),
        fail_addr = failing_fcgi.addr,
        ok_addr = healthy_fcgi.addr,
        root_dir = tempdir.path().display(),
        nobuf_addr = nobuf_fcgi.addr,
    );

    let _proc = RunningNginoraProcess::start(
        &nginora_bin,
        "v020-fastcgi-pro",
        &conf,
        listen_addr,
        &BTreeMap::new(),
    )
    .await?;

    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(IO_TIMEOUT)
        .build()?;
    let base_url = format!("http://{listen_addr}");

    // 1. Failover across `upstream fcgi_pool` via `fastcgi_next_upstream http_503`
    let failover_resp = client
        .get(format!("{base_url}/fcgi-failover/ping"))
        .header("Host", "fcgi-pro.example.test")
        .send()
        .await?;
    assert_eq!(failover_resp.status(), reqwest::StatusCode::OK);
    let failover_body = failover_resp.text().await?;
    assert!(
        failover_body.contains("from=healthy_fcgi"),
        "expected failover to healthy backend, got {failover_body:?}"
    );
    assert!(
        failing_fcgi.hits.load(Ordering::Acquire) >= 1,
        "expected failing primary to be attempted before failover"
    );

    // 2. `internal;` static location: direct external request -> 404; `X-Accel-Redirect` -> 200
    let direct_internal = client
        .get(format!("{base_url}/protected/secret-report.txt"))
        .header("Host", "fcgi-pro.example.test")
        .send()
        .await?;
    assert_eq!(
        direct_internal.status(),
        reqwest::StatusCode::NOT_FOUND,
        "external request to `internal;` location must return 404"
    );

    let accel_resp = client
        .get(format!("{base_url}/accel-gate"))
        .header("Host", "fcgi-pro.example.test")
        .send()
        .await?;
    assert_eq!(accel_resp.status(), reqwest::StatusCode::OK);
    assert!(
        !accel_resp.headers().contains_key("x-accel-redirect"),
        "internal X-Accel-Redirect header must not leak to downstream client"
    );
    assert_eq!(accel_resp.text().await?, secret_body);

    // 3. `X-Accel-Buffering: no`: verify first chunk streams immediately BEFORE second chunk
    //    is released, and compression buffering (`gzip`) is bypassed!
    {
        let mut raw_stream = TcpStream::connect(listen_addr).await?;
        raw_stream
            .write_all(
                b"GET /fcgi-nobuf HTTP/1.1\r\nHost: fcgi-pro.example.test\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n",
            )
            .await?;
        raw_stream.flush().await?;

        let mut received = Vec::new();
        let mut tmp = [0_u8; 1024];
        let deadline = tokio::time::Instant::now() + IO_TIMEOUT;
        while tokio::time::Instant::now() < deadline {
            let n = tokio::time::timeout(IO_TIMEOUT, raw_stream.read(&mut tmp)).await??;
            if n == 0 {
                break;
            }
            if let Some(slice) = tmp.get(..n) {
                received.extend_from_slice(slice);
            }
            if String::from_utf8_lossy(&received).contains("chunk-alpha\n") {
                break;
            }
        }
        let first_phase = String::from_utf8_lossy(&received).into_owned();
        assert!(
            first_phase.contains("chunk-alpha\n"),
            "expected immediate flush of first chunk under X-Accel-Buffering: no, got {first_phase:?}"
        );
        assert!(
            !first_phase
                .to_ascii_lowercase()
                .contains("content-encoding: gzip"),
            "X-Accel-Buffering: no must disable compression buffering: {first_phase:?}"
        );
        assert!(
            !first_phase
                .to_ascii_lowercase()
                .contains("x-accel-buffering"),
            "X-Accel-Buffering control header must not leak downstream: {first_phase:?}"
        );

        nobuf_gate.notify_one();
        let mut rest = Vec::new();
        tokio::time::timeout(IO_TIMEOUT, raw_stream.read_to_end(&mut rest)).await??;
        received.extend_from_slice(&rest);
        let full_wire = String::from_utf8_lossy(&received);
        assert!(
            full_wire.contains("chunk-omega\n"),
            "missing second chunk in {full_wire:?}"
        );
    }

    // 4. `fastcgi_cache`: MISS then HIT without re-invoking FastCGI backend
    let hits_before_cache = healthy_fcgi.hits.load(Ordering::Acquire);
    let cache_miss = client
        .get(format!("{base_url}/fcgi-cached?item=42"))
        .header("Host", "fcgi-pro.example.test")
        .send()
        .await?;
    assert_eq!(cache_miss.status(), reqwest::StatusCode::OK);
    assert_eq!(
        cache_miss
            .headers()
            .get("x-cache-status")
            .and_then(|v| v.to_str().ok()),
        Some("MISS")
    );
    let cached_body_1 = cache_miss.text().await?;
    let hits_after_miss = healthy_fcgi.hits.load(Ordering::Acquire);
    assert_eq!(hits_after_miss, hits_before_cache + 1);

    let cache_hit = client
        .get(format!("{base_url}/fcgi-cached?item=42"))
        .header("Host", "fcgi-pro.example.test")
        .send()
        .await?;
    assert_eq!(cache_hit.status(), reqwest::StatusCode::OK);
    assert_eq!(
        cache_hit
            .headers()
            .get("x-cache-status")
            .and_then(|v| v.to_str().ok()),
        Some("HIT")
    );
    let cached_body_2 = cache_hit.text().await?;
    assert_eq!(cached_body_1, cached_body_2);
    assert_eq!(
        healthy_fcgi.hits.load(Ordering::Acquire),
        hits_after_miss,
        "cached HIT must not hit FastCGI backend again"
    );

    // 5. Multi-MB (2.5 MiB) streaming upload over FastCGI
    let pattern = b"NGN_FCGI_STREAM_CHUNK_0123456789";
    let total_upload_len = 2_621_440_usize; // 2.5 MiB
    let mut upload_payload = Vec::with_capacity(total_upload_len);
    while upload_payload.len() < total_upload_len {
        let take = (total_upload_len - upload_payload.len()).min(pattern.len());
        if let Some(slice) = pattern.get(..take) {
            upload_payload.extend_from_slice(slice);
        }
    }
    let upload_resp = client
        .post(format!("{base_url}/fcgi-upload"))
        .header("Host", "fcgi-pro.example.test")
        .body(upload_payload)
        .send()
        .await?;
    assert_eq!(upload_resp.status(), reqwest::StatusCode::OK);
    let upload_text = upload_resp.text().await?;
    assert!(
        upload_text.contains("uploaded_bytes=2621440;"),
        "unexpected upload summary: {upload_text:?}"
    );
    let rec_count: usize = upload_text
        .split(';')
        .find_map(|p| p.strip_prefix("records="))
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    assert!(
        rec_count >= 40,
        "expected >=40 chunked FCGI_STDIN records for 2.5 MiB body, got {rec_count}"
    );

    Ok(())
}

// ============================================================================
// 2. L4 `stream {}`: TCP, UDP, and Non-Terminating TLS `ssl_preread on;`
// ============================================================================

fn build_self_signed_tls_identity(cn: &str) -> TestResult<(X509, PKey<openssl::pkey::Private>)> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let pkey = PKey::from_ec_key(EcKey::generate(&group)?)?;
    let mut nb = X509NameBuilder::new()?;
    nb.append_entry_by_nid(Nid::COMMONNAME, cn)?;
    let name = nb.build();
    let mut b = X509::builder()?;
    b.set_version(2)?;
    let serial = BigNum::from_u32(77)?.to_asn1_integer()?;
    let not_before = Asn1Time::days_from_now(0)?;
    let not_after = Asn1Time::days_from_now(30)?;
    b.set_serial_number(&serial)?;
    b.set_subject_name(&name)?;
    b.set_issuer_name(&name)?;
    b.set_pubkey(&pkey)?;
    b.set_not_before(&not_before)?;
    b.set_not_after(&not_after)?;
    let san = {
        let ctx = b.x509v3_context(None, None);
        SubjectAlternativeName::new().dns(cn).build(&ctx)?
    };
    b.append_extension(san)?;
    b.sign(&pkey, MessageDigest::sha256())?;
    Ok((b.build(), pkey))
}

fn spawn_tls_echo_backend(
    cn: &str,
    tag: &'static str,
) -> TestResult<(SocketAddr, Arc<AtomicBool>, std::thread::JoinHandle<()>)> {
    let (cert, pkey) = build_self_signed_tls_identity(cn)?;
    let mut acc_builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
    acc_builder.set_private_key(&pkey)?;
    acc_builder.set_certificate(&cert)?;
    let acceptor = Arc::new(acc_builder.build());

    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);

    let handle = std::thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let acc = Arc::clone(&acceptor);
                    std::thread::spawn(move || {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
                        let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
                        if let Ok(mut tls_stream) = acc.accept(stream) {
                            let mut buf = [0_u8; 512];
                            if let Ok(n) = tls_stream.read(&mut buf)
                                && let Some(slice) = buf.get(..n)
                            {
                                let mut out = tag.as_bytes().to_vec();
                                out.extend_from_slice(slice);
                                let _ = tls_stream.write_all(&out);
                                let _ = tls_stream.flush();
                                let _ = tls_stream.shutdown();
                            }
                        }
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    Ok((addr, stop, handle))
}

#[tokio::test]
async fn stream_l4_tcp_udp_and_ssl_preread_sni_without_private_keys() -> TestResult {
    // 1. Plain TCP echo backend
    let tcp_backend = TcpListener::bind("127.0.0.1:0").await?;
    let tcp_backend_addr = tcp_backend.local_addr()?;
    let tcp_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = tcp_backend.accept().await {
            tokio::spawn(async move {
                let mut buf = [0_u8; 1024];
                if let Ok(n) = sock.read(&mut buf).await
                    && let Some(slice) = buf.get(..n)
                {
                    let mut out = b"TCP_ECHO:".to_vec();
                    out.extend_from_slice(slice);
                    let _ = sock.write_all(&out).await;
                }
            });
        }
    });

    // 2. UDP echo backend
    let udp_backend = UdpSocket::bind("127.0.0.1:0").await?;
    let udp_backend_addr = udp_backend.local_addr()?;
    let udp_task = tokio::spawn(async move {
        let mut buf = [0_u8; 1024];
        while let Ok((n, peer)) = udp_backend.recv_from(&mut buf).await {
            if let Some(slice) = buf.get(..n) {
                let mut out = b"UDP_ECHO:".to_vec();
                out.extend_from_slice(slice);
                let _ = udp_backend.send_to(&out, peer).await;
            }
        }
    });

    // 3. Two distinct real TLS echo backends (`alpha.example.test` vs `beta.example.test`)
    let (alpha_addr, alpha_stop, alpha_thread) =
        spawn_tls_echo_backend("alpha.example.test", "ALPHA_TLS:")?;
    let (beta_addr, beta_stop, beta_thread) =
        spawn_tls_echo_backend("beta.example.test", "BETA_TLS:")?;

    let conf = format!(
        r#"
        http {{
            map $ssl_preread_server_name $sni_upstream {{
                alpha.example.test alpha_tls;
                beta.example.test  beta_tls;
            }}
            server {{
                listen 127.0.0.1:18100;
                location / {{ return 200 "ok"; }}
            }}
        }}
        stream {{
            upstream tcp_pool {{
                server {tcp_backend_addr};
            }}
            upstream alpha_tls {{
                server {alpha_addr};
            }}
            upstream beta_tls {{
                server {beta_addr};
            }}
            server {{
                listen 127.0.0.1:18101;
                proxy_pass tcp_pool;
                proxy_connect_timeout 2s;
                proxy_timeout 5s;
            }}
            server {{
                listen 127.0.0.1:18102 udp;
                proxy_pass {udp_backend_addr};
                proxy_timeout 1s;
            }}
            server {{
                listen 127.0.0.1:18103 ssl_preread;
                ssl_preread on;
                proxy_pass $sni_upstream;
                proxy_connect_timeout 2s;
                proxy_timeout 5s;
            }}
        }}
        "#
    );

    let compiled = compile_from_str(&conf).map_err(|d| format!("compile failed: {d:?}"))?;
    let mut stream_cfg = compiled
        .config
        .stream
        .clone()
        .ok_or("missing stream config")?;
    for srv in &mut stream_cfg.servers {
        assert!(
            srv.ssl.certificate.is_none() && srv.ssl.certificate_key.is_none(),
            "StreamProxyService must NOT hold any TLS private keys or certificates"
        );
        for l in &mut srv.listens {
            l.addr = "127.0.0.1:0".to_owned();
        }
    }

    let compiled_stream =
        CompiledStreamSnapshot::compile_with_maps(&stream_cfg, &compiled.config.http.maps, None, 1);
    let snap = Arc::new(ArcSwap::from_pointee(compiled_stream));
    let mut svc = StreamProxyService::new(snap);
    svc.bind_listeners().await?;
    let bound = svc.bound_socket_addrs();
    assert_eq!(bound.len(), 3);

    let tcp_listen = bound
        .first()
        .map(|(_, is_udp, addr)| {
            assert!(!*is_udp);
            *addr
        })
        .ok_or("missing TCP listener")?;
    let udp_listen = bound
        .get(1)
        .map(|(_, is_udp, addr)| {
            assert!(*is_udp);
            *addr
        })
        .ok_or("missing UDP listener")?;
    let sni_listen = bound
        .get(2)
        .map(|(_, is_udp, addr)| {
            assert!(!*is_udp);
            *addr
        })
        .ok_or("missing ssl_preread listener")?;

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

    // A. End-to-end TCP proxy
    {
        let mut c = TcpStream::connect(tcp_listen).await?;
        c.write_all(b"l4-tcp-payload").await?;
        c.shutdown().await?;
        let mut buf = Vec::new();
        tokio::time::timeout(IO_TIMEOUT, c.read_to_end(&mut buf)).await??;
        assert_eq!(buf, b"TCP_ECHO:l4-tcp-payload");
    }

    // B. End-to-end UDP proxy
    {
        let uc = UdpSocket::bind("127.0.0.1:0").await?;
        uc.send_to(b"l4-udp-1", udp_listen).await?;
        let mut buf = [0_u8; 256];
        let (n1, _) = tokio::time::timeout(IO_TIMEOUT, uc.recv_from(&mut buf)).await??;
        assert_eq!(buf.get(..n1), Some(b"UDP_ECHO:l4-udp-1".as_slice()));

        uc.send_to(b"l4-udp-2", udp_listen).await?;
        let (n2, _) = tokio::time::timeout(IO_TIMEOUT, uc.recv_from(&mut buf)).await??;
        assert_eq!(buf.get(..n2), Some(b"UDP_ECHO:l4-udp-2".as_slice()));
    }

    // C. Real end-to-end TLS handshake & encrypted data routed strictly by SNI (`ssl_preread on;`)
    for (sni, expected_prefix, payload) in [
        ("alpha.example.test", "ALPHA_TLS:", "hello-alpha"),
        ("beta.example.test", "BETA_TLS:", "hello-beta"),
    ] {
        let sni_owned = sni.to_owned();
        let payload_owned = payload.to_owned();
        let (peer_cn, reply) =
            tokio::task::spawn_blocking(move || -> TestResult<(String, String)> {
                let mut conn_builder = SslConnector::builder(SslMethod::tls())?;
                conn_builder.set_verify(SslVerifyMode::NONE);
                let connector = conn_builder.build();
                let tcp = std::net::TcpStream::connect_timeout(&sni_listen, IO_TIMEOUT)?;
                tcp.set_read_timeout(Some(IO_TIMEOUT))?;
                tcp.set_write_timeout(Some(IO_TIMEOUT))?;
                let mut tls = connector.connect(&sni_owned, tcp)?;

                let cert = tls
                    .ssl()
                    .peer_certificate()
                    .ok_or("missing backend peer cert")?;
                let cn_str = cert
                    .subject_name()
                    .entries_by_nid(Nid::COMMONNAME)
                    .next()
                    .and_then(|e| String::from_utf8(e.data().as_slice().to_vec()).ok())
                    .unwrap_or_default();

                tls.write_all(payload_owned.as_bytes())?;
                tls.flush()?;
                let mut buf = vec![0_u8; 256];
                let n = tls.read(&mut buf)?;
                let text = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[])).into_owned();
                Ok((cn_str, text))
            })
            .await??;

        assert_eq!(peer_cn, sni);
        assert_eq!(reply, format!("{expected_prefix}{payload}"));
    }

    let _ = sd_tx.send(true);
    let _ = svc_task.await;
    tcp_task.abort();
    udp_task.abort();
    alpha_stop.store(true, Ordering::Release);
    beta_stop.store(true, Ordering::Release);
    let _ = alpha_thread.join();
    let _ = beta_thread.join();
    Ok(())
}

// ============================================================================
// 3. Telemetry: `error_log` under `daemon off;` + `SIGUSR1` Logrotate Reopen
// ============================================================================

#[tokio::test]
async fn telemetry_error_log_daemon_off_sigusr1_logrotate_reopen() -> TestResult {
    let nginora_bin = ensure_nginora_binary()?;
    let tempdir = canonical_tempdir()?;
    let error_log_path = tempdir.path().join("error.log");
    let rotated_log_path = tempdir.path().join("error.log.1");
    let listen_addr = allocate_ephemeral_loopback_addr()?;

    let make_conf = |epoch_hdr: &str| -> String {
        format!(
            r#"worker_processes 1;
error_log {err_log} info;
events {{ worker_connections 256; }}

http {{
    server {{
        listen {listen_addr} default_server;
        server_name logrotate.example.test;
        location / {{
            add_header X-Epoch "{epoch_hdr}" always;
            return 200 "epoch={epoch_hdr}";
        }}
    }}
}}
"#,
            err_log = error_log_path.display()
        )
    };

    let proc = RunningNginoraProcess::start(
        &nginora_bin,
        "v020-error-log-sigusr1",
        &make_conf("1"),
        listen_addr,
        &BTreeMap::new(),
    )
    .await?;
    wait_for_nginora_lifecycle_ready(&proc).await?;

    // Emit an ERROR-level log entry into initial `error.log` via rejected SIGHUP reload,
    // plus a valid Tier-1 reload to epoch=2.
    fs::write(&proc.conf_path, "invalid_directive_pre_rotate;\n")?;
    send_posix_signal(proc.pid(), "HUP").await?;
    let pre_deadline = Instant::now() + IO_TIMEOUT;
    while !fs::read_to_string(&error_log_path)
        .unwrap_or_default()
        .contains("SIGHUP configuration reload aborted")
    {
        if Instant::now() >= pre_deadline {
            return Err("timed out waiting for pre-rotate error_log output".into());
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    fs::write(&proc.conf_path, make_conf("2"))?;
    send_posix_signal(proc.pid(), "HUP").await?;
    let deadline = Instant::now() + IO_TIMEOUT;
    loop {
        if send_raw_http1(
            listen_addr,
            &CaseRequest {
                method: "GET".to_owned(),
                host: Some("logrotate.example.test".to_owned()),
                raw_uri: "/".to_owned(),
                http_version: None,
                client_ip: None,
                headers: BTreeMap::new(),
                body: None,
                tls_sni: None,
            },
            Duration::from_secs(2),
        )
        .await
        .is_ok_and(|r| r.body_text() == "epoch=2")
        {
            break;
        }
        if Instant::now() >= deadline {
            return Err("timed out waiting for epoch 2 after SIGHUP".into());
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let pre_rotate_ino = fs::metadata(&error_log_path)?.ino();

    fs::rename(&error_log_path, &rotated_log_path)?;
    send_posix_signal(proc.pid(), "USR1").await?;

    let reopen_deadline = Instant::now() + IO_TIMEOUT;
    let post_reopen_ino = loop {
        if let Ok(meta) = fs::metadata(&error_log_path) {
            let ino = meta.ino();
            if ino != pre_rotate_ino {
                break ino;
            }
        }
        if Instant::now() >= reopen_deadline {
            return Err("timed out waiting for SIGUSR1 to reopen error.log on new inode".into());
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_ne!(
        post_reopen_ino, pre_rotate_ino,
        "SIGUSR1 must open a new inode after logrotate rename"
    );
    // Allow `PostBootstrapLifecycleService` to finish swapping the ArcSwap FD before snapshotting
    // the rotated file's frozen length, then send a fresh `SIGHUP` error event.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let frozen_rotated_len = fs::metadata(&rotated_log_path)?.len();

    // Trigger another error_log entry after SIGUSR1 reopen and verify it writes to the NEW inode
    fs::write(&proc.conf_path, "invalid_directive_post_reopen;\n")?;
    send_posix_signal(proc.pid(), "HUP").await?;

    let write_deadline = Instant::now() + IO_TIMEOUT;
    loop {
        let new_contents = fs::read_to_string(&error_log_path).unwrap_or_default();
        if new_contents.contains("SIGHUP configuration reload aborted")
            || new_contents.contains("reopened")
        {
            break;
        }
        if Instant::now() >= write_deadline {
            return Err(format!(
                "expected post-SIGUSR1 logs in new error.log, got {:?}",
                fs::read_to_string(&error_log_path)
            )
            .into());
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let rotated_len_after = fs::metadata(&rotated_log_path)?.len();
    assert_eq!(
        rotated_len_after, frozen_rotated_len,
        "rotated log inode must remain frozen after SIGUSR1 reopen"
    );
    let new_log_len = fs::metadata(&error_log_path)?.len();
    assert!(
        new_log_len > 0,
        "reopened error.log on new inode must contain post-SIGUSR1 log entries"
    );

    Ok(())
}

// ============================================================================
// 4. Telemetry: UDP `syslog:`, Scoped `access_log` Isolation, OTLP/gRPC HTTP/2
// ============================================================================

struct TokioHyperIo(TcpStream);

impl hyper::rt::Read for TokioHyperIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<std::io::Result<()>> {
        let mut stack = [0_u8; 8192];
        let max = buf.remaining().min(stack.len());
        let Some(dst) = stack.get_mut(..max) else {
            return Poll::Ready(Ok(()));
        };
        let mut read_buf = ReadBuf::new(dst);
        match Pin::new(&mut self.0).poll_read(cx, &mut read_buf) {
            Poll::Ready(Ok(())) => {
                let filled = read_buf.filled();
                buf.put_slice(filled);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl hyper::rt::Write for TokioHyperIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

#[derive(Clone, Default)]
struct TokioHyperExecutor;

impl<F> hyper::rt::Executor<F> for TokioHyperExecutor
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    fn execute(&self, fut: F) {
        tokio::spawn(fut);
    }
}

async fn run_proxy_request_through_session(
    proxy: &NginoraProxy,
    raw_request: &[u8],
) -> TestResult<String> {
    let (mut client_sock, server_sock) = tokio::io::duplex(65_536);
    client_sock.write_all(raw_request).await?;
    client_sock.flush().await?;

    let stream: Stream = Box::new(server_sock);
    let mut session = Session::new_h1(stream);
    let ok = session
        .as_downstream_mut()
        .read_request()
        .await
        .map_err(|e| format!("read_request failed: {e}"))?;
    assert!(ok);

    let mut ctx = proxy.new_ctx();
    proxy.early_request_filter(&mut session, &mut ctx).await?;
    assert!(proxy.request_filter(&mut session, &mut ctx).await?);
    proxy.logging(&mut session, None, &mut ctx).await;
    drop(session);

    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), client_sock.read_to_end(&mut buf)).await;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

#[tokio::test]
async fn telemetry_syslog_udp_scoped_access_log_isolation_and_otlp_grpc_h2_server() -> TestResult {
    let nginora_bin = ensure_nginora_binary()?;
    let tempdir = canonical_tempdir()?;

    // Part A: Non-blocking UDP `syslog:` access & error log delivery via real `nginora` process
    // without creating any `"syslog:..."` file on disk
    let udp_access_rx = UdpSocket::bind("127.0.0.1:0").await?;
    let udp_access_addr = udp_access_rx.local_addr()?;
    let udp_err_rx = UdpSocket::bind("127.0.0.1:0").await?;
    let udp_err_addr = udp_err_rx.local_addr()?;

    let syslog_access_target =
        format!("syslog:server={udp_access_addr},facility=local7,tag=ngn_acc,severity=info");
    let syslog_err_target = format!("syslog:server={udp_err_addr},facility=daemon,tag=ngn_err");

    let syslog_listen = allocate_ephemeral_loopback_addr()?;
    let syslog_conf = format!(
        r#"worker_processes 1;
error_log {syslog_err_target} info;
events {{ worker_connections 256; }}

http {{
    server {{
        listen {syslog_listen} default_server;
        server_name syslog.example.test;
        access_log {syslog_access_target} format=json flush=20ms;
        location /syslog-probe {{
            return 201 "syslog-ok";
        }}
    }}
}}
"#
    );

    let sys_proc = RunningNginoraProcess::start(
        &nginora_bin,
        "v020-syslog-udp",
        &syslog_conf,
        syslog_listen,
        &BTreeMap::new(),
    )
    .await?;
    wait_for_nginora_lifecycle_ready(&sys_proc).await?;

    // Send HTTP request (triggers UDP syslog access_log) and SIGUSR1 (triggers UDP syslog error_log)
    let resp = send_raw_http1(
        syslog_listen,
        &CaseRequest {
            method: "GET".to_owned(),
            host: Some("syslog.example.test".to_owned()),
            raw_uri: "/syslog-probe".to_owned(),
            http_version: None,
            client_ip: None,
            headers: BTreeMap::new(),
            body: None,
            tls_sni: None,
        },
        IO_TIMEOUT,
    )
    .await?;
    assert_eq!(resp.status, 201);
    send_posix_signal(sys_proc.pid(), "USR1").await?;

    let mut acc_buf = [0_u8; 4096];
    let acc_msg = tokio::time::timeout(IO_TIMEOUT, async {
        loop {
            let (n, _) = udp_access_rx.recv_from(&mut acc_buf).await?;
            let text = std::str::from_utf8(acc_buf.get(..n).unwrap_or(&[]))?.to_owned();
            if text.contains("/syslog-probe") {
                return Ok::<String, Box<dyn StdError + Send + Sync>>(text);
            }
        }
    })
    .await??;
    assert!(acc_msg.starts_with("<190>"), "acc_msg={acc_msg}");
    assert!(acc_msg.contains("ngn_acc: "), "acc_msg={acc_msg}");

    let mut err_buf = [0_u8; 4096];
    let (err_n, _) = tokio::time::timeout(IO_TIMEOUT, udp_err_rx.recv_from(&mut err_buf)).await??;
    let err_msg = std::str::from_utf8(err_buf.get(..err_n).unwrap_or(&[]))?;
    assert!(
        err_msg.starts_with('<'),
        "expected RFC 3164 PRI in {err_msg}"
    );
    assert!(err_msg.contains("ngn_err: "), "err_msg={err_msg}");

    assert!(!tempdir.path().join(&syslog_access_target).exists());
    assert!(!tempdir.path().join(&syslog_err_target).exists());
    assert!(!Path::new(&syslog_access_target).exists());
    assert!(!Path::new(&syslog_err_target).exists());
    drop(sys_proc);

    // Part B: Scoped per-vhost `access_log` isolation through live `NginoraProxy`
    let vhost_a_log = tempdir.path().join("vhost_a.log");
    let vhost_b_log = tempdir.path().join("vhost_b.log");
    let scoped_conf = format!(
        r#"
        http {{
            server {{
                listen 127.0.0.1:18120;
                server_name alpha.vhost.test;
                access_log {a_log} format=json;

                location /hello {{
                    return 200 "from-alpha";
                }}
                location = /silent {{
                    access_log off;
                    return 204;
                }}
            }}
            server {{
                listen 127.0.0.1:18120;
                server_name beta.vhost.test;
                access_log {b_log} format=json;

                location /hello {{
                    return 200 "from-beta";
                }}
            }}
        }}
        "#,
        a_log = vhost_a_log.display(),
        b_log = vhost_b_log.display(),
    );
    let scoped_compiled = compile_from_str(&scoped_conf).map_err(|d| format!("{d:?}"))?;
    let scoped_tel = Arc::new(
        TelemetryHandle::from_config_with_prefix(&scoped_compiled.config, Some(tempdir.path()))
            .await?,
    );
    let scoped_engine = ProxyRuntimeEngine::bootstrap(
        1,
        &scoped_compiled.config,
        &RuntimeOverlay::default(),
        Arc::clone(&scoped_tel),
        Default::default(),
    )?;
    let proxy = scoped_engine.proxy_for_listener("127.0.0.1:18120", false, false);

    let r_a = run_proxy_request_through_session(
        &proxy,
        b"GET /hello?who=alpha HTTP/1.1\r\nHost: alpha.vhost.test\r\nConnection: close\r\n\r\n",
    )
    .await?;
    assert!(r_a.ends_with("from-alpha"));

    let r_silent = run_proxy_request_through_session(
        &proxy,
        b"GET /silent?secret=1 HTTP/1.1\r\nHost: alpha.vhost.test\r\nConnection: close\r\n\r\n",
    )
    .await?;
    assert!(r_silent.starts_with("HTTP/1.1 204"));

    let r_b = run_proxy_request_through_session(
        &proxy,
        b"GET /hello?who=beta HTTP/1.1\r\nHost: beta.vhost.test\r\nConnection: close\r\n\r\n",
    )
    .await?;
    assert!(r_b.ends_with("from-beta"));

    scoped_tel.flush_logs().await?;
    scoped_tel.shutdown_logs().await?;

    let a_contents = fs::read_to_string(&vhost_a_log)?;
    let b_contents = fs::read_to_string(&vhost_b_log)?;
    assert!(a_contents.contains("/hello?who=alpha"));
    assert!(!a_contents.contains("/hello?who=beta"));
    assert!(!a_contents.contains("/silent"));
    assert!(b_contents.contains("/hello?who=beta"));
    assert!(!b_contents.contains("/hello?who=alpha"));
    assert!(!b_contents.contains("/silent"));

    // Part C: OTLP/gRPC (`:4317` resolution + real mock HTTP/2 gRPC server receiving 5-byte frame)
    let ep_4317 = resolve_otlp_endpoint("http://127.0.0.1:4317")
        .ok_or("http://127.0.0.1:4317 must resolve to OtlpProtocol::GrpcProtobuf")?;
    assert_eq!(ep_4317.protocol, OtlpProtocol::GrpcProtobuf);
    assert_eq!(
        ep_4317.url,
        format!("http://127.0.0.1:4317{OTLP_GRPC_EXPORT_PATH}")
    );

    #[derive(Clone)]
    struct CapturedGrpcReq {
        path: String,
        content_type: String,
        body: Vec<u8>,
    }

    let grpc_listener = TcpListener::bind("127.0.0.1:0").await?;
    let grpc_addr = grpc_listener.local_addr()?;
    let captured_grpc: Arc<Mutex<Vec<CapturedGrpcReq>>> = Arc::new(Mutex::new(Vec::new()));
    let got_grpc_notify = Arc::new(Notify::new());
    let (h2_shut_tx, mut h2_shut_rx) = watch::channel(false);

    let captured_bg = Arc::clone(&captured_grpc);
    let notify_bg = Arc::clone(&got_grpc_notify);
    let h2_server_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                changed = h2_shut_rx.changed() => {
                    if changed.is_err() || *h2_shut_rx.borrow() {
                        break;
                    }
                }
                accept_res = grpc_listener.accept() => {
                    let Ok((tcp, _)) = accept_res else {
                        break;
                    };
                    let cap_conn = Arc::clone(&captured_bg);
                    let not_conn = Arc::clone(&notify_bg);
                    tokio::spawn(async move {
                        let io = TokioHyperIo(tcp);
                        let svc = service_fn(move |req: HyperRequest<Incoming>| {
                            let cap = Arc::clone(&cap_conn);
                            let not = Arc::clone(&not_conn);
                            async move {
                                let path = req.uri().path().to_owned();
                                let content_type = req
                                    .headers()
                                    .get("content-type")
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("")
                                    .to_owned();
                                let body_bytes = to_bytes(Body::new(req.into_body()), 1024 * 1024)
                                    .await
                                    .unwrap_or_default()
                                    .to_vec();
                                if let Ok(mut g) = cap.lock() {
                                    g.push(CapturedGrpcReq {
                                        path,
                                        content_type,
                                        body: body_bytes,
                                    });
                                }
                                not.notify_one();
                                Ok::<_, Infallible>(
                                    HyperResponse::builder()
                                        .status(200)
                                        .header("content-type", "application/grpc")
                                        .header("grpc-status", "0")
                                        .body(Body::empty())
                                        .unwrap_or_else(|_| HyperResponse::new(Body::empty())),
                                )
                            }
                        });
                        let _ = hyper::server::conn::http2::Builder::new(TokioHyperExecutor)
                            .serve_connection(io, svc)
                            .await;
                    });
                }
            }
        }
    });

    let otel_cfg = NginoraConfig {
        tracing: Some(TracingConfig {
            otlp_endpoint: format!("grpc://{grpc_addr}"),
            service_name: "nginora-v020-grpc-service".to_owned(),
            sample_ratio: 1.0,
        }),
        ..NginoraConfig::default()
    };
    let (otel_handle, activator) = TelemetryHandle::prepare_pre_runtime(&otel_cfg)?;
    let (exp_shut_tx, exp_shut_rx) = watch::channel(false);
    let exporter_join = activator
        .with_exporter_options(OtlpExporterOptions {
            batch_size: 1,
            flush_interval: Duration::from_millis(25),
            export_timeout: Duration::from_secs(2),
        })
        .activate(&otel_handle, Some(tempdir.path()), exp_shut_rx)
        .await?
        .ok_or("expected active OTLP/gRPC background exporter")?;

    let mut span = otel_handle
        .tracer
        .span_builder("http.ingress.grpc_export_test", SpanKind::Server)
        .with_sampled(true)
        .with_attribute("http.method", "GET")
        .start();
    span.set_status(SpanStatus::Ok);
    let _ = span.finish(&otel_handle.tracer);

    tokio::time::timeout(IO_TIMEOUT, got_grpc_notify.notified()).await?;
    let _ = exp_shut_tx.send(true);
    exporter_join.await?;
    let _ = h2_shut_tx.send(true);
    let _ = h2_server_task.await;

    assert_eq!(otel_handle.tracer.export_errors_count(), 0);
    let calls = captured_grpc.lock().map_err(|_| "lock poisoned")?;
    assert_eq!(calls.len(), 1);
    let req = calls.first().ok_or("missing captured gRPC request")?;
    assert_eq!(req.path, OTLP_GRPC_EXPORT_PATH);
    assert_eq!(req.content_type, "application/grpc");
    assert!(req.body.len() > 5, "expected 5-byte gRPC frame + protobuf");
    assert_eq!(req.body.first().copied(), Some(0x00));
    let len_arr: [u8; 4] = req
        .body
        .get(1..5)
        .ok_or("missing gRPC length prefix")?
        .try_into()?;
    let pb_len = u32::from_be_bytes(len_arr) as usize;
    let pb_payload = req.body.get(5..).ok_or("missing protobuf payload")?;
    assert_eq!(pb_len, pb_payload.len());

    assert!(
        pb_payload
            .windows(b"nginora-v020-grpc-service".len())
            .any(|w| w == b"nginora-v020-grpc-service"),
        "missing service.name in Protobuf payload"
    );
    assert!(
        pb_payload
            .windows(b"http.ingress.grpc_export_test".len())
            .any(|w| w == b"http.ingress.grpc_export_test"),
        "missing span name in Protobuf payload"
    );

    let (_t, _rx) = OtelTracer::pipeline(otel_cfg.tracing.as_ref(), 4);
    Ok(())
}

// ============================================================================
// 5. Cluster, Dashboard, `/v1/stats`, and `nginora top` CLI
// ============================================================================

fn build_cluster_node_config(
    peer_urls: Vec<String>,
    secret: Option<SecretString>,
) -> NginoraConfig {
    let mut cfg = NginoraConfig::default();
    cfg.http.upstream_deny_cidrs.clear();
    cfg.http.upstreams.insert(
        "api_backend".to_owned(),
        UpstreamConfig {
            name: "api_backend".to_owned(),
            servers: vec![UpstreamServerConfig {
                addr: "127.0.0.1:18080".to_owned(),
                weight: 1,
                ..UpstreamServerConfig::default()
            }],
            ..UpstreamConfig::default()
        },
    );
    cfg.http.servers.push(ServerConfig {
        listens: vec![ListenConfig {
            addr: "127.0.0.1:8080".to_owned(),
            default_server: true,
            ..ListenConfig::default()
        }],
        server_names: vec!["cluster.example.test".to_owned()],
        locations: vec![LocationConfig {
            modifier: LocationModifier::Prefix,
            pattern: "/".to_owned(),
            proxy_pass: Some("http://api_backend".to_owned()),
            ..LocationConfig::default()
        }],
        ..ServerConfig::default()
    });
    if let Some(sec) = secret {
        cfg.cluster = Some(ClusterConfig {
            nodes: peer_urls,
            secret: Some(sec),
            sync_interval: DurationSpec::from_secs(5),
        });
    }
    cfg
}

fn build_admin_cfg(listen: String) -> AdminApiConfig {
    AdminApiConfig {
        listen,
        mode: Some(0o660),
        bearer_tokens: vec![
            SecretString::new("viewer:tok-viewer-v020"),
            SecretString::new("operator:tok-operator-v020"),
        ],
        allow_api_config_push: true,
        rollback_history_size: 10,
        ..AdminApiConfig::default()
    }
}

#[tokio::test]
async fn cluster_dashboard_stats_sync_and_cli_top() -> TestResult {
    let nginora_bin = ensure_nginora_binary()?;
    let uds_dir = short_uds_dir()?;
    let sock_path = uds_dir.path().join("admin.sock");
    let cluster_secret = SecretString::new("v020-cluster-sync-hmac-key");

    // 1. Spawn Node B on loopback TCP for real HTTP POST /v1/cluster/sync
    let cfg_b = build_cluster_node_config(Vec::new(), Some(cluster_secret.clone()));
    let snap_b = AdminRuntimeSnapshot::bootstrap(1, cfg_b).into_shared();
    let coord_b = Arc::new(ControlPlaneCoordinator::new(
        Arc::clone(&snap_b),
        build_admin_cfg("127.0.0.1:0".to_owned()),
        None,
    ));
    let handle_b = AdminServer::new(Arc::clone(&coord_b))
        .spawn_tcp("127.0.0.1:0".parse()?, false)
        .await?;
    let addr_b = handle_b.tcp_addr().ok_or("missing Node B TCP address")?;
    let peer_b_url = format!("http://{addr_b}");

    // 2. Spawn Node A with UDS Admin API so `nginora top --admin-sock <sock>` hits real live UDS
    let cfg_a = build_cluster_node_config(vec![peer_b_url.clone()], Some(cluster_secret.clone()));
    let snap_a = AdminRuntimeSnapshot::bootstrap(1, cfg_a).into_shared();
    let coord_a = Arc::new(ControlPlaneCoordinator::new(
        Arc::clone(&snap_a),
        build_admin_cfg(format!("unix:{}", sock_path.display())),
        None,
    ));
    let router_a = AdminServer::new(Arc::clone(&coord_a)).router();
    let handle_a = AdminServer::new(Arc::clone(&coord_a))
        .spawn_unix(sock_path.clone(), 0o660)
        .await?;

    // A. `GET /dashboard` HTML & `/dashboard/app.js` JS delivery
    let dash_resp = router_a
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/dashboard")
                .header(HOST, "127.0.0.1:9443")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(dash_resp.status(), StatusCode::OK);
    assert_eq!(
        dash_resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("text/html; charset=utf-8")
    );
    assert_eq!(
        dash_resp
            .headers()
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        dash_resp
            .headers()
            .get(X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        dash_resp
            .headers()
            .get(X_FRAME_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    let csp = dash_resp
        .headers()
        .get(CONTENT_SECURITY_POLICY)
        .and_then(|v| v.to_str().ok())
        .ok_or("missing CSP header")?;
    assert!(csp.contains("default-src 'none'"));
    let html = String::from_utf8(to_bytes(dash_resp.into_body(), usize::MAX).await?.to_vec())?;
    assert!(html.contains(r#"<script src="/dashboard/app.js" defer></script>"#));
    assert!(!DASHBOARD_HTML.is_empty());

    let js_resp = router_a
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/dashboard/app.js")
                .header(HOST, "127.0.0.1:9443")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(js_resp.status(), StatusCode::OK);
    assert_eq!(
        js_resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/javascript; charset=utf-8")
    );
    let js = String::from_utf8(to_bytes(js_resp.into_body(), usize::MAX).await?.to_vec())?;
    assert!(js.contains("/v1/stats"));
    assert!(!DASHBOARD_APP_JS.is_empty());

    // B. `GET /v1/stats` telemetry JSON
    let stats_resp = router_a
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/stats")
                .header(AUTHORIZATION, "Bearer tok-viewer-v020")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(stats_resp.status(), StatusCode::OK);
    let stats_json: StatsResponse =
        serde_json::from_slice(&to_bytes(stats_resp.into_body(), usize::MAX).await?)?;
    assert_eq!(stats_json.epoch, 1);

    // C. Add dynamic WAF ban & ACME HTTP-01 token on Node A -> 2-node HMAC-SHA256 `POST /v1/cluster/sync` -> Node B
    let ban_resp = router_a
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/waf/bans")
                .header(AUTHORIZATION, "Bearer tok-operator-v020")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"cidr":"203.0.113.99/32","ttl_seconds":300,"reason":"v020-sync-test"}"#,
                ))?,
        )
        .await?;
    assert_eq!(ban_resp.status(), StatusCode::CREATED);

    coord_a
        .register_acme_http01_token(
            "acme_tok_v020".to_owned(),
            "acme_tok_v020.thumbprint-xyz".to_owned(),
            Some(120),
        )
        .await?;

    let sync_payload: ClusterSyncRequest = coord_a.build_cluster_sync_payload("node-a").await;
    let payload_bytes = serde_json::to_vec(&sync_payload)?;
    let now_secs = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let valid_hmac = compute_cluster_signature(
        &cluster_secret,
        now_secs,
        "POST",
        "/v1/cluster/sync",
        &payload_bytes,
    );
    assert_eq!(valid_hmac.len(), 64);

    let http_client = reqwest::Client::builder()
        .no_proxy()
        .timeout(IO_TIMEOUT)
        .build()?;
    let bad_hmac_resp = http_client
        .post(format!("{peer_b_url}/v1/cluster/sync"))
        .header(CONTENT_TYPE, "application/json")
        .header(CLUSTER_TIMESTAMP_HEADER, now_secs.to_string())
        .header(CLUSTER_SIGNATURE_HEADER, "0".repeat(64))
        .body(payload_bytes)
        .send()
        .await?;
    assert_eq!(bad_hmac_resp.status(), reqwest::StatusCode::UNAUTHORIZED);

    let sync_client = ClusterSyncClient::new(Arc::clone(&coord_a)).with_node_id("node-a");
    let sync_summary = sync_client.sync_once().await;
    assert_eq!(sync_summary.attempted, 1);
    assert_eq!(sync_summary.succeeded, 1);
    assert_eq!(sync_summary.failed, 0);

    let router_b = AdminServer::new(Arc::clone(&coord_b)).router();
    let bans_b_resp = router_b
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/waf/bans")
                .header(AUTHORIZATION, "Bearer tok-viewer-v020")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(bans_b_resp.status(), StatusCode::OK);
    let bans_b: WafBansListResponse =
        serde_json::from_slice(&to_bytes(bans_b_resp.into_body(), usize::MAX).await?)?;
    assert_eq!(bans_b.bans.len(), 1);
    assert_eq!(
        bans_b.bans.first().map(|b| b.cidr.as_str()),
        Some("203.0.113.99/32")
    );
    assert!(
        snap_b
            .load()
            .waf
            .evaluate_stage1_multi("203.0.113.99".parse()?, false, None, &[])
            .early_reject
            .is_some()
    );
    assert_eq!(
        coord_b.acme_http01().get_token("acme_tok_v020").as_deref(),
        Some("acme_tok_v020.thumbprint-xyz")
    );

    // D. Run real `nginora top --admin-sock <sock> --once` and `--json` subprocesses!
    let sock_str = sock_path.to_string_lossy().into_owned();
    let bin_for_once = nginora_bin.clone();
    let sock_for_once = sock_str.clone();
    let once_out = tokio::task::spawn_blocking(move || {
        StdCommand::new(&bin_for_once)
            .args([
                "top",
                "--admin-sock",
                &sock_for_once,
                "--token",
                "tok-viewer-v020",
                "--once",
            ])
            .output()
    })
    .await??;
    assert!(
        once_out.status.success(),
        "nginora top --once failed: stderr={}",
        String::from_utf8_lossy(&once_out.stderr)
    );
    let once_stdout = String::from_utf8(once_out.stdout)?;
    assert!(
        once_stdout.contains("NGINORA TOP"),
        "expected NGINORA TOP header, got: {once_stdout}"
    );
    assert!(
        once_stdout.contains("Epoch: 2"),
        "expected live epoch in top output, got: {once_stdout}"
    );
    assert!(
        once_stdout.contains("Active Bans: 1"),
        "expected replicated active ban count in top output, got: {once_stdout}"
    );

    let json_out = tokio::task::spawn_blocking(move || {
        StdCommand::new(&nginora_bin)
            .args([
                "top",
                "--admin-sock",
                &sock_str,
                "--token",
                "tok-viewer-v020",
                "--json",
            ])
            .output()
    })
    .await??;
    assert!(
        json_out.status.success(),
        "nginora top --json failed: stderr={}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let parsed_top_json: StatsResponse = serde_json::from_slice(&json_out.stdout)?;
    assert_eq!(parsed_top_json.epoch, 2);
    assert_eq!(parsed_top_json.waf.active_bans, 1);

    handle_a.shutdown();
    handle_b.shutdown();
    Ok(())
}

// ============================================================================
// 6. Lifecycle (`daemon on;` Tier-2 Upgrade) & `--features tls-rustls` Parity
// ============================================================================

#[tokio::test]
async fn lifecycle_daemon_on_tier2_upgrade_and_rustls_parity() -> TestResult {
    // Part A: `daemon on;` Tier-2 upgrade state transition & ConfigDiff classification
    let dir = canonical_tempdir()?;
    let conf_path = dir.path().join("nginora.conf");
    let pid_path = dir.path().join("nginora.pid");
    let sock_path = dir.path().join("upgrade.sock");
    let upgrade_script = dir.path().join("mock_daemon_upgrade.sh");

    fs::write(
        &conf_path,
        "daemon on;\npid nginora.pid;\nupgrade_sock upgrade.sock;\n",
    )?;
    write_pid_file_atomic(&pid_path, 888_888)?;

    let linux_sock_snippet = if cfg!(target_os = "linux") {
        format!(
            "python3 -c \"import socket; s=socket.socket(socket.AF_UNIX); s.bind('{}'); s.listen(1); import time; time.sleep(5)\" >/dev/null 2>&1 &\nNEW_PID=$!\n",
            sock_path.display()
        )
    } else {
        "/bin/sleep 5 >/dev/null 2>&1 &\nNEW_PID=$!\n".to_owned()
    };
    let script_body = format!(
        "#!/bin/sh\nset -e\n{linux_sock_snippet}printf '%s\\n' \"$NEW_PID\" > \"{}\"\nexit 0\n",
        pid_path.display()
    );
    fs::write(&upgrade_script, script_body)?;
    fs::set_permissions(&upgrade_script, fs::Permissions::from_mode(0o755))?;

    let mut cfg = NginoraConfig::default();
    cfg.main.daemon = true;
    cfg.main.pid = "nginora.pid".to_owned();
    cfg.main.upgrade_sock = "upgrade.sock".to_owned();

    let mut opts = OrchestratorOptions::new(conf_path.clone(), dir.path().to_path_buf());
    opts.binary_path = Some(upgrade_script);
    opts.upgrade_child_check_delay = Duration::from_secs(3);

    let pid_handoff = Arc::new(AtomicBool::new(false));
    let mut overlay = RuntimeOverlay::default();
    overlay.ip_bans.insert(
        "198.51.100.42/32".to_owned(),
        nginora_config::IpBanEntry {
            cidr: "198.51.100.42/32".parse()?,
            expires_at_unix: None,
            reason: "pre-upgrade-ban".to_owned(),
            created_by: "test".to_owned(),
        },
    );

    let orch = SignalOrchestrator::bootstrap(
        opts,
        cfg.clone(),
        overlay,
        SdNotify::default(),
        Arc::clone(&pid_handoff),
    )?;
    let upgrade_res = orch.initiate_tier2_upgrade().await;

    if let Ok(grandchild_pid) = nginora_cli::lifecycle::read_pid_file_allowing_self(&pid_path) {
        let _ = StdCommand::new("kill")
            .args(["-KILL", &grandchild_pid.to_string()])
            .status();
    }

    let sig = upgrade_res?;
    if cfg!(target_os = "linux") {
        assert!(matches!(sig, ShutdownSignal::GracefulUpgrade));
    } else {
        assert!(matches!(sig, ShutdownSignal::GracefulTerminate));
    }
    assert!(
        pid_handoff.load(Ordering::Acquire),
        "daemon on; Tier-2 upgrade must mark pid_handoff true"
    );

    let handoff_path = OverlayHandoff::resolve_handoff_path(&cfg, dir.path());
    let loaded_overlay = OverlayHandoff::load_optional(&handoff_path, true)?
        .ok_or("expected persisted OverlayHandoff for Tier-2 child")?;
    assert!(loaded_overlay.ip_bans.contains_key("198.51.100.42/32"));

    // Negative guard: missing grandchild PID transition -> E0402 & pid_handoff=false
    let bad_script = dir.path().join("bad_upgrade.sh");
    fs::write(&bad_script, "#!/bin/sh\nexit 0\n")?;
    fs::set_permissions(&bad_script, fs::Permissions::from_mode(0o755))?;
    write_pid_file_atomic(&pid_path, 777_777)?;
    let mut bad_opts = OrchestratorOptions::new(conf_path, dir.path().to_path_buf());
    bad_opts.binary_path = Some(bad_script);
    bad_opts.upgrade_child_check_delay = Duration::from_millis(120);
    let bad_handoff = Arc::new(AtomicBool::new(false));
    let bad_orch = SignalOrchestrator::bootstrap(
        bad_opts,
        cfg.clone(),
        RuntimeOverlay::default(),
        SdNotify::default(),
        Arc::clone(&bad_handoff),
    )?;
    let bad_err = bad_orch.initiate_tier2_upgrade().await;
    assert!(matches!(bad_err, Err(ReloadError::UpgradeFailed { .. })));
    assert!(!bad_handoff.load(Ordering::Acquire));

    let mut cfg_v2 = cfg.clone();
    cfg_v2.http.servers.push(ServerConfig {
        listens: vec![ListenConfig {
            addr: "127.0.0.1:18443".to_owned(),
            ..ListenConfig::default()
        }],
        ..ServerConfig::default()
    });
    assert_eq!(
        ConfigDiff::classify(&cfg, &cfg_v2).tier,
        ReloadTier::Tier2Upgrade
    );

    // Part B: `--features tls-rustls` parity (backend-agnostic mTLS/ALPN/policy + Cargo metadata)
    assert!(!active_tls_backend().is_empty());

    let (ca_cert, _ca_key) = build_self_signed_tls_identity("Nginora Test CA")?;
    let (leaf_cert, leaf_key) = build_self_signed_tls_identity("parity.rustls.test")?;
    let ca_pem = ca_cert.to_pem()?;
    let leaf_pem = leaf_cert.to_pem()?;
    let leaf_key_pem = leaf_key.private_key_to_pem_pkcs8()?;

    let policy = CompiledDownstreamSslPolicy::from_ssl_config(
        &SslConfig {
            verify_client: Some("on".to_owned()),
            verify_depth: Some(3),
            protocols: vec!["TLSv1.3".to_owned()],
            prefer_server_ciphers: true,
            stapling: true,
            ..SslConfig::default()
        },
        Some(&ca_pem),
    )?;
    assert_eq!(policy.verify_mode, DownstreamVerifyMode::On);
    assert_eq!(policy.verify_depth, 3);
    assert!(!policy.allow_tls12);
    assert!(policy.allow_tls13);
    assert!(policy.prefer_server_ciphers);
    assert!(policy.stapling);
    assert!(policy.client_ca_fingerprint.is_some());

    let compiled_cert = Arc::new(
        CompiledCert::from_pem_bytes(
            &leaf_pem,
            &leaf_key_pem,
            CertSource::File,
            &["parity.rustls.test".to_owned()],
            None,
        )?
        .with_ssl_policy(policy.clone()),
    );
    let mut store = CertStore::new(false);
    store.insert_for_listeners(
        &[("127.0.0.1:443".to_owned(), true)],
        Arc::clone(&compiled_cert),
        false,
    );
    let store_with_alpn =
        store.with_alpn_challenge("parity.rustls.test", Arc::clone(&compiled_cert));
    assert!(
        store_with_alpn
            .resolve_alpn_challenge("PARITY.RUSTLS.TEST")
            .is_some()
    );
    let renewed_store = store_with_alpn.upsert_pem_preserving_policy(
        &leaf_pem,
        &leaf_key_pem,
        CertSource::Acme,
        &["parity.rustls.test".to_owned()],
        false,
    )?;
    let renewed = renewed_store
        .resolve_sni_for_listener(Some("127.0.0.1:443"), Some("parity.rustls.test"))
        .ok_or("missing renewed cert")?;
    assert_eq!(renewed.ssl_policy.verify_mode, DownstreamVerifyMode::On);
    assert_eq!(
        renewed.ssl_policy.client_ca_fingerprint,
        policy.client_ca_fingerprint
    );

    // Verify Cargo feature resolution for `nginora-proxy` & `nginora-cli` under `--features tls-rustls`
    let host_target_triple = if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        "x86_64-unknown-linux-gnu"
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        "aarch64-unknown-linux-gnu"
    } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        "aarch64-apple-darwin"
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        "x86_64-apple-darwin"
    } else {
        return Err(format!(
            "unsupported host platform for cargo metadata --filter-platform: {}/{}",
            std::env::consts::OS,
            std::env::consts::ARCH
        )
        .into());
    };
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for crate_manifest in [
        workspace_root.join("crates/nginora-proxy/Cargo.toml"),
        workspace_root.join("crates/nginora-cli/Cargo.toml"),
    ] {
        let meta_out = StdCommand::new("cargo")
            .args([
                "metadata",
                "--manifest-path",
                &crate_manifest.to_string_lossy(),
                "--no-default-features",
                "--features",
                "tls-rustls,cache",
                "--filter-platform",
                host_target_triple,
                "--format-version",
                "1",
                "--offline",
            ])
            .output()?;
        assert!(
            meta_out.status.success(),
            "cargo metadata failed for {}: {}",
            crate_manifest.display(),
            String::from_utf8_lossy(&meta_out.stderr)
        );
        let meta: serde_json::Value = serde_json::from_slice(&meta_out.stdout)?;
        let resolve = meta
            .get("resolve")
            .and_then(|r| r.get("nodes"))
            .and_then(serde_json::Value::as_array)
            .ok_or("missing resolve.nodes in cargo metadata")?;
        let has_pingora_rustls = resolve.iter().any(|n| {
            n.get("id")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|id| id.contains("pingora-rustls"))
        });
        assert!(
            has_pingora_rustls,
            "expected pingora-rustls in resolved dependency graph for {}",
            crate_manifest.display()
        );
    }

    let _rustls_client = reqwest::Client::builder()
        .use_rustls_tls()
        .no_proxy()
        .timeout(IO_TIMEOUT)
        .build()?;

    let _ = CompileOptions::default();
    Ok(())
}

#[tokio::test]
async fn stream_block_map_ssl_preread_static_loopback_target_routes_tls() -> TestResult {
    let (alpha_addr, alpha_stop, alpha_thread) = spawn_tls_echo_backend("news.test", "NEWS_TLS:")?;
    let (beta_addr, beta_stop, beta_thread) =
        spawn_tls_echo_backend("fallback.test", "FALLBACK_TLS:")?;

    let conf = format!(
        r#"
        stream {{
            map $ssl_preread_server_name $tls_backend {{
                hostnames;
                news.test {alpha_addr};
                .wild.test {beta_addr};
                default {beta_addr};
            }}
            server {{
                listen 127.0.0.1:18443 ssl_preread;
                proxy_pass $tls_backend;
                proxy_connect_timeout 2s;
                proxy_timeout 5s;
            }}
        }}
        "#
    );

    let compiled = compile_from_str(&conf).map_err(|d| format!("compile failed: {d:?}"))?;
    let mut stream_cfg = compiled
        .config
        .stream
        .clone()
        .ok_or("missing stream config")?;
    for srv in &mut stream_cfg.servers {
        for l in &mut srv.listens {
            l.addr = "127.0.0.1:0".to_owned();
        }
    }

    // Explicitly compile with `&stream_cfg` alone (`&[]` http maps) and default `upstream_deny_cidrs`
    // (`127.0.0.0/8` blocked for dynamic targets!) to prove static literal entries in `stream { map ... }`
    // route cleanly to loopback addresses without false SSRF rejection.
    let compiled_stream = CompiledStreamSnapshot::compile(&stream_cfg, None);
    assert_eq!(
        compiled_stream.upstream_deny_cidrs,
        nginora_config::default_upstream_deny_cidrs()
    );
    let mut svc = StreamProxyService::new(Arc::new(ArcSwap::from_pointee(compiled_stream)));
    svc.bind_listeners().await?;
    let sni_listen = svc
        .bound_socket_addrs()
        .first()
        .map(|(_, _, addr)| *addr)
        .ok_or("missing ssl_preread listener")?;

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

    for (sni, expected_cn, expected_prefix, payload) in [
        ("news.test", "news.test", "NEWS_TLS:", "hello-news"),
        (
            "edge.wild.test",
            "fallback.test",
            "FALLBACK_TLS:",
            "hello-wild",
        ),
        (
            "unknown.example",
            "fallback.test",
            "FALLBACK_TLS:",
            "hello-default",
        ),
    ] {
        let sni_owned = sni.to_owned();
        let payload_owned = payload.to_owned();
        let (peer_cn, reply) =
            tokio::task::spawn_blocking(move || -> TestResult<(String, String)> {
                let mut conn_builder = SslConnector::builder(SslMethod::tls())?;
                conn_builder.set_verify(SslVerifyMode::NONE);
                let connector = conn_builder.build();
                let tcp = std::net::TcpStream::connect_timeout(&sni_listen, IO_TIMEOUT)?;
                tcp.set_read_timeout(Some(IO_TIMEOUT))?;
                tcp.set_write_timeout(Some(IO_TIMEOUT))?;
                let mut tls = connector.connect(&sni_owned, tcp)?;

                let cert = tls
                    .ssl()
                    .peer_certificate()
                    .ok_or("missing backend peer cert")?;
                let cn_str = cert
                    .subject_name()
                    .entries_by_nid(Nid::COMMONNAME)
                    .next()
                    .and_then(|e| String::from_utf8(e.data().as_slice().to_vec()).ok())
                    .unwrap_or_default();

                tls.write_all(payload_owned.as_bytes())?;
                tls.flush()?;
                let mut rbuf = vec![0_u8; 256];
                let n = tls.read(&mut rbuf)?;
                let out = String::from_utf8_lossy(rbuf.get(..n).unwrap_or(&[])).into_owned();
                Ok((cn_str, out))
            })
            .await??;
        assert_eq!(peer_cn, expected_cn);
        assert_eq!(reply, format!("{expected_prefix}{payload}"));
    }

    let _ = sd_tx.send(true);
    let _ = svc_task.await;
    alpha_stop.store(true, Ordering::Release);
    beta_stop.store(true, Ordering::Release);
    let _ = alpha_thread.join();
    let _ = beta_thread.join();
    Ok(())
}
