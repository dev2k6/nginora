#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! End-to-end wire & proxy verification suite for Nginora v0.2.0 (`tests/v020_proxy_cache_static.rs`).
//!
//! Covers:
//! 1. `hash $arg_uid consistent;` distributing distinct keys across backends and pinning identical keys.
//! 2. `proxy_next_upstream http_502 http_503` failover, final `502` response body passthrough when all
//!    peers fail, plus `http_429` and `proxy_next_upstream_tries`.
//! 3. Weight-bounded L1 Memory + L2 Disk `cache_zone`: L1 eviction within `memory_size`, L2 disk
//!    persistence under `path`, `max_disk_size` eviction, L1+L2 cache purge, location-level
//!    `proxy_cache_valid`, and `$upstream_cache_status` (`MISS` -> `HIT` -> `BYPASS` / `EXPIRED`).
//! 4. `proxy_redirect` (`default`, `$var` templates, `~` / `~*` regex), `proxy_cookie_domain`,
//!    `proxy_cookie_path`, and `proxy_cookie_flags`.
//! 5. Streaming `sub_filter` across HTTP response body chunk boundaries (`sub_filter_once`,
//!    `sub_filter_types`) and `stub_status` plain-text Nginx format response.
//! 6. Static file upgrades: `gzip_static` / `brotli_static` / `zstd_static`, `If-Modified-Since` -> `304`,
//!    `If-Range` mismatch -> `200`, multi-range `Range: bytes=...` -> `206 multipart/byteranges`, and
//!    directory trailing-slash `301` redirect (`/docs` -> `/docs/`).
//! 7. Outbound `proxy_protocol` v1/v2 wire headers, cleartext `h2c` (`listen ... http2;`),
//!    `Http3Service` QUIC endpoint + `Alt-Svc`, and runtime `$msec`, `$https`, `$upstream_status`,
//!    `$upstream_response_time`, `$upstream_http_*` variables in `add_header` & `access_log`.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime};

use arc_swap::ArcSwap;
use bytes::Bytes;
use http::{Method, StatusCode, Uri};
use nginora_config::{CacheZoneConfig, SizeBytes, compile_from_str};
use nginora_conformance::{
    CaseRequest, ConformanceError, RawHttpResponse, RunningNginoraProcess,
    allocate_ephemeral_loopback_addr, ensure_nginora_binary, send_raw_http1,
};
use nginora_proxy::http3::{
    Http3BackendHandler, Http3MtlsMeta, Http3Request, format_alt_svc_header, qpack_decode_headers,
    qpack_encode_headers,
};
use nginora_proxy::proxy_protocol::encode_proxy_protocol_v2;
use nginora_proxy::{
    CacheStatus, CacheZoneRuntime, ContentEncoding, Http3CertStore, Http3Service,
    LoopbackHttp1Backend, ProxyProtocolScan, compress_full_body, format_http_date,
    scan_proxy_protocol,
};
use pingora_http::ResponseHeader;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket, UnixStream};
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;

type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

const IO_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
struct ScriptedReply {
    status: u16,
    headers: Vec<(String, String)>,
    body_chunks: Vec<Vec<u8>>,
    chunk_delay: Option<Duration>,
    chunked_transfer: bool,
}

impl ScriptedReply {
    fn plain(status: u16, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            headers: vec![("Content-Type".to_owned(), "text/plain".to_owned())],
            body_chunks: vec![body.into()],
            chunk_delay: None,
            chunked_transfer: false,
        }
    }
}

#[derive(Debug, Clone)]
struct CapturedReq {
    request_line: String,
    headers: Vec<(String, String)>,
}

struct MockTcpHttpServer {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl MockTcpHttpServer {
    async fn spawn<F>(responder: F) -> Result<Self, Box<dyn Error + Send + Sync>>
    where
        F: Fn(&CapturedReq, usize) -> ScriptedReply + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let responder = Arc::new(responder);

        let task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let _ = sock.set_nodelay(true);
                let hits_conn = Arc::clone(&hits_bg);
                let resp_fn = Arc::clone(&responder);

                tokio::spawn(async move {
                    let mut buf = Vec::with_capacity(4096);
                    let mut scratch = [0_u8; 2048];
                    let header_end = loop {
                        if let Some(pos) = find_double_crlf(&buf) {
                            break Some(pos);
                        }
                        let Ok(Ok(n)) =
                            tokio::time::timeout(IO_TIMEOUT, sock.read(&mut scratch)).await
                        else {
                            break None;
                        };
                        if n == 0 {
                            break None;
                        }
                        if let Some(slice) = scratch.get(..n) {
                            buf.extend_from_slice(slice);
                        }
                        if buf.len() > 64 * 1024 {
                            break None;
                        }
                    };
                    let Some(hdr_end) = header_end else {
                        return;
                    };
                    let head_bytes = buf.get(..hdr_end).unwrap_or(&[]);
                    let head_str = String::from_utf8_lossy(head_bytes).into_owned();
                    let mut lines = head_str.split("\r\n");
                    let request_line = lines.next().unwrap_or("").to_owned();
                    let mut headers = Vec::new();
                    let mut content_len = 0_usize;
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            let k_trim = k.trim().to_owned();
                            let v_trim = v.trim().to_owned();
                            if k_trim.eq_ignore_ascii_case("content-length") {
                                content_len = v_trim.parse::<usize>().unwrap_or(0);
                            }
                            headers.push((k_trim, v_trim));
                        }
                    }

                    let body_start = hdr_end.saturating_add(4);
                    let mut rem = buf.get(body_start..).unwrap_or(&[]).to_vec();
                    while rem.len() < content_len {
                        let Ok(Ok(n)) =
                            tokio::time::timeout(IO_TIMEOUT, sock.read(&mut scratch)).await
                        else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        if let Some(slice) = scratch.get(..n) {
                            rem.extend_from_slice(slice);
                        }
                    }

                    let seq = hits_conn.fetch_add(1, Ordering::SeqCst);
                    let cap_req = CapturedReq {
                        request_line,
                        headers,
                    };
                    let reply = resp_fn(&cap_req, seq);
                    let reason = match reply.status {
                        200 => "OK",
                        301 => "Moved Permanently",
                        302 => "Found",
                        404 => "Not Found",
                        429 => "Too Many Requests",
                        502 => "Bad Gateway",
                        503 => "Service Unavailable",
                        _ => "Status",
                    };

                    let total_len: usize = reply.body_chunks.iter().map(Vec::len).sum();
                    let mut wire = format!("HTTP/1.1 {} {reason}\r\n", reply.status);
                    for (hk, hv) in &reply.headers {
                        wire.push_str(&format!("{hk}: {hv}\r\n"));
                    }
                    if reply.chunked_transfer {
                        wire.push_str("Transfer-Encoding: chunked\r\n");
                    } else {
                        wire.push_str(&format!("Content-Length: {total_len}\r\n"));
                    }
                    wire.push_str("Connection: close\r\n\r\n");
                    if sock.write_all(wire.as_bytes()).await.is_err() {
                        return;
                    }
                    let _ = sock.flush().await;

                    for chunk in &reply.body_chunks {
                        if let Some(d) = reply.chunk_delay {
                            tokio::time::sleep(d).await;
                        }
                        if reply.chunked_transfer {
                            let hdr = format!("{:x}\r\n", chunk.len());
                            if sock.write_all(hdr.as_bytes()).await.is_err() {
                                return;
                            }
                            if sock.write_all(chunk).await.is_err() {
                                return;
                            }
                            if sock.write_all(b"\r\n").await.is_err() {
                                return;
                            }
                        } else if sock.write_all(chunk).await.is_err() {
                            return;
                        }
                        let _ = sock.flush().await;
                    }
                    if reply.chunked_transfer && sock.write_all(b"0\r\n\r\n").await.is_err() {
                        return;
                    }
                    let _ = sock.flush().await;
                });
            }
        });

        Ok(Self { addr, hits, task })
    }

    fn hit_count(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

impl Drop for MockTcpHttpServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

async fn send_get(
    addr: SocketAddr,
    host: &str,
    raw_uri: &str,
    extra_headers: &[(&str, &str)],
) -> Result<RawHttpResponse, ConformanceError> {
    let mut hdrs = BTreeMap::new();
    for (k, v) in extra_headers {
        hdrs.insert((*k).to_owned(), (*v).to_owned());
    }
    let req = CaseRequest {
        method: "GET".to_owned(),
        host: Some(host.to_owned()),
        raw_uri: raw_uri.to_owned(),
        http_version: None,
        client_ip: None,
        headers: hdrs,
        body: None,
        tls_sni: None,
    };
    send_raw_http1(addr, &req, IO_TIMEOUT).await
}

async fn send_uds_http_post(
    sock_path: &Path,
    path: &str,
    json_body: &str,
) -> Result<(u16, String), Box<dyn Error + Send + Sync>> {
    let mut stream = tokio::time::timeout(IO_TIMEOUT, UnixStream::connect(sock_path)).await??;
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json_body}",
        json_body.len()
    );
    tokio::time::timeout(IO_TIMEOUT, stream.write_all(req.as_bytes())).await??;
    tokio::time::timeout(IO_TIMEOUT, stream.flush()).await??;
    let mut raw = Vec::new();
    tokio::time::timeout(IO_TIMEOUT, stream.read_to_end(&mut raw)).await??;
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or("missing HTTP status line from admin UDS")?;
    let body = text
        .split_once("\r\n\r\n")
        .map_or_else(String::new, |(_, b)| b.to_owned());
    Ok((status, body))
}

async fn wait_for_uds_socket(sock_path: &Path) -> Result<(), Box<dyn Error + Send + Sync>> {
    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline {
        if UnixStream::connect(sock_path).await.is_ok() {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Err(format!(
        "admin UDS socket {} did not become ready",
        sock_path.display()
    )
    .into())
}

fn count_files_recursive(dir: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut count = 0_usize;
    for entry_res in entries {
        let Ok(entry) = entry_res else {
            continue;
        };
        let p = entry.path();
        if p.is_dir() {
            count = count.saturating_add(count_files_recursive(&p));
        } else if p.is_file() {
            count = count.saturating_add(1);
        }
    }
    count
}

// ============================================================================
// 1. Consistent Hash (`hash $arg_uid consistent;`)
// ============================================================================

#[tokio::test]
async fn consistent_hash_arg_uid_distributes_and_pins_peers() -> TestResult {
    let bin = ensure_nginora_binary()?;
    let b0 = MockTcpHttpServer::spawn(|_, _| ScriptedReply::plain(200, b"peer-0")).await?;
    let b1 = MockTcpHttpServer::spawn(|_, _| ScriptedReply::plain(200, b"peer-1")).await?;
    let b2 = MockTcpHttpServer::spawn(|_, _| ScriptedReply::plain(200, b"peer-2")).await?;

    let listen_addr = allocate_ephemeral_loopback_addr()?;
    let conf = format!(
        r#"worker_processes 1;
events {{ worker_connections 1024; }}

http {{
    upstream uid_pool {{
        hash $arg_uid consistent;
        server {0};
        server {1};
        server {2};
    }}

    server {{
        listen {listen_addr} default_server;
        server_name hash.example.test;

        location /route {{
            proxy_pass http://uid_pool;
        }}
    }}
}}
"#,
        b0.addr, b1.addr, b2.addr
    );

    let proc = RunningNginoraProcess::start(
        &bin,
        "v020-consistent-hash",
        &conf,
        listen_addr,
        &BTreeMap::new(),
    )
    .await?;

    // 1. Distinct `$arg_uid` keys distribute across multiple backends.
    let mut seen_backends = BTreeSet::new();
    for i in 0..24_u32 {
        let resp = send_get(
            proc.listen_addr,
            "hash.example.test",
            &format!("/route?uid=user_{i}"),
            &[],
        )
        .await?;
        assert_eq!(resp.status, 200);
        seen_backends.insert(resp.body_text());
    }
    assert!(
        seen_backends.len() >= 2,
        "expected consistent hash to distribute across multiple backends, saw {seen_backends:?}"
    );

    // 2. Identical `$arg_uid` pins strictly to the same peer across repeated requests.
    for key in ["alice", "bob", "carol", "dave", "eve", "frank"] {
        let mut pinned: Option<String> = None;
        for _ in 0..5 {
            let resp = send_get(
                proc.listen_addr,
                "hash.example.test",
                &format!("/route?uid={key}"),
                &[],
            )
            .await?;
            assert_eq!(resp.status, 200);
            let body = resp.body_text();
            match &pinned {
                None => pinned = Some(body),
                Some(first) => {
                    assert_eq!(
                        &body, first,
                        "uid={key} changed backend from {first} to {body}"
                    );
                }
            }
        }
    }

    Ok(())
}

// ============================================================================
// 2. `proxy_next_upstream` Failover, Final `502` Body, `http_429` & `tries`
// ============================================================================

#[tokio::test]
async fn proxy_next_upstream_failover_final_502_body_and_429_tries() -> TestResult {
    let bin = ensure_nginora_binary()?;

    // Pair 1: 502 peer + healthy 200 peer
    let bad_502 =
        MockTcpHttpServer::spawn(|_, _| ScriptedReply::plain(502, b"bad-502-from-peer")).await?;
    let good_from_502 =
        MockTcpHttpServer::spawn(|_, _| ScriptedReply::plain(200, b"healthy-after-502")).await?;

    // Pair 2: 503 peer + healthy 200 peer
    let bad_503 =
        MockTcpHttpServer::spawn(|_, _| ScriptedReply::plain(503, b"bad-503-from-peer")).await?;
    let good_from_503 =
        MockTcpHttpServer::spawn(|_, _| ScriptedReply::plain(200, b"healthy-after-503")).await?;

    // Pair 3: ALL peers fail with 502 (distinct bodies)
    let all_fail_a =
        MockTcpHttpServer::spawn(|_, _| ScriptedReply::plain(502, b"real-final-502-body-a"))
            .await?;
    let all_fail_b =
        MockTcpHttpServer::spawn(|_, _| ScriptedReply::plain(502, b"real-final-502-body-b"))
            .await?;

    // Triple 4: 429 + 429 + 200 with `tries 2` vs `tries 3`
    let rl_a = MockTcpHttpServer::spawn(|_, _| ScriptedReply::plain(429, b"rate-limit-a")).await?;
    let rl_b = MockTcpHttpServer::spawn(|_, _| ScriptedReply::plain(429, b"rate-limit-b")).await?;
    let rl_good =
        MockTcpHttpServer::spawn(|_, _| ScriptedReply::plain(200, b"recovered-200-c")).await?;

    let listen_addr = allocate_ephemeral_loopback_addr()?;
    let conf = format!(
        r#"worker_processes 1;
events {{ worker_connections 1024; }}

http {{
    upstream pool_502 {{
        server {0} max_fails=0;
        server {1} max_fails=0;
    }}
    upstream pool_503 {{
        server {2} max_fails=0;
        server {3} max_fails=0;
    }}
    upstream pool_all_502 {{
        server {4} max_fails=0;
        server {5} max_fails=0;
    }}
    upstream pool_429_2tries {{
        server {6} max_fails=0;
        server {7} max_fails=0;
        server {8} max_fails=0;
    }}
    upstream pool_429_3tries {{
        server {6} max_fails=0;
        server {7} max_fails=0;
        server {8} max_fails=0;
    }}

    server {{
        listen {listen_addr} default_server;
        server_name retry.example.test;

        location /failover-502/ {{
            proxy_next_upstream http_502 http_503;
            add_header X-Up-Status $upstream_status always;
            proxy_pass http://pool_502;
        }}

        location /failover-503/ {{
            proxy_next_upstream http_502 http_503;
            add_header X-Up-Status $upstream_status always;
            proxy_pass http://pool_503;
        }}

        location /all-502/ {{
            proxy_next_upstream http_502 http_503;
            add_header X-Up-Status $upstream_status always;
            proxy_pass http://pool_all_502;
        }}

        location /tries-2/ {{
            proxy_next_upstream http_429;
            proxy_next_upstream_tries 2;
            add_header X-Up-Status $upstream_status always;
            proxy_pass http://pool_429_2tries;
        }}

        location /tries-3/ {{
            proxy_next_upstream http_429;
            proxy_next_upstream_tries 3;
            add_header X-Up-Status $upstream_status always;
            proxy_pass http://pool_429_3tries;
        }}
    }}
}}
"#,
        bad_502.addr,
        good_from_502.addr,
        bad_503.addr,
        good_from_503.addr,
        all_fail_a.addr,
        all_fail_b.addr,
        rl_a.addr,
        rl_b.addr,
        rl_good.addr,
    );

    let proc = RunningNginoraProcess::start(
        &bin,
        "v020-next-upstream",
        &conf,
        listen_addr,
        &BTreeMap::new(),
    )
    .await?;

    // 1. Failover from 502 peer to healthy 200 peer (run 2 requests so both RR slots are proven).
    let mut saw_502_failover = false;
    for _ in 0..2 {
        let resp = send_get(
            proc.listen_addr,
            "retry.example.test",
            "/failover-502/x",
            &[],
        )
        .await?;
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body_text(), "healthy-after-502");
        if resp
            .headers
            .get("x-up-status")
            .is_some_and(|v| v == "502, 200")
        {
            saw_502_failover = true;
        }
    }
    assert!(
        saw_502_failover && bad_502.hit_count() >= 1,
        "expected 502 peer to fail over to healthy 200 peer"
    );

    // 2. Failover from 503 peer to healthy 200 peer.
    let mut saw_503_failover = false;
    for _ in 0..2 {
        let resp = send_get(
            proc.listen_addr,
            "retry.example.test",
            "/failover-503/y",
            &[],
        )
        .await?;
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body_text(), "healthy-after-503");
        if resp
            .headers
            .get("x-up-status")
            .is_some_and(|v| v == "503, 200")
        {
            saw_503_failover = true;
        }
    }
    assert!(
        saw_503_failover && bad_503.hit_count() >= 1,
        "expected 503 peer to fail over to healthy 200 peer"
    );

    // 3. When all peers return 502, client receives 502 AND the real final upstream 502 body!
    let resp_all = send_get(proc.listen_addr, "retry.example.test", "/all-502/z", &[]).await?;
    assert_eq!(resp_all.status, 502);
    assert_eq!(all_fail_a.hit_count(), 1);
    assert_eq!(all_fail_b.hit_count(), 1);
    assert_eq!(
        resp_all.headers.get("x-up-status").map(String::as_str),
        Some("502, 502")
    );
    let body_all = resp_all.body_text();
    assert!(
        body_all == "real-final-502-body-a" || body_all == "real-final-502-body-b",
        "expected real final upstream 502 body, got {body_all:?}"
    );

    // 4. `http_429` with `proxy_next_upstream_tries 2`: stops after 2 tries without hitting 3rd peer.
    // Send up to 3 requests; check the one that starts on `rl_a` only tries 2 peers (`429, 429`).
    let mut saw_429_2tries = false;
    for _ in 0..3 {
        let before_a = rl_a.hit_count();
        let before_b = rl_b.hit_count();
        let before_c = rl_good.hit_count();
        let resp = send_get(proc.listen_addr, "retry.example.test", "/tries-2/q", &[]).await?;
        let delta_a = rl_a.hit_count() - before_a;
        let delta_b = rl_b.hit_count() - before_b;
        let delta_c = rl_good.hit_count() - before_c;
        assert!(delta_a + delta_b + delta_c <= 2);
        if resp.status == 429 {
            assert_eq!(
                resp.headers.get("x-up-status").map(String::as_str),
                Some("429, 429")
            );
            saw_429_2tries = true;
            break;
        }
    }
    assert!(
        saw_429_2tries,
        "expected proxy_next_upstream_tries 2 to stop on 2nd 429"
    );

    // 5. `http_429` with `proxy_next_upstream_tries 3`: reaches healthy 200 peer regardless of start slot.
    for _ in 0..3 {
        let resp = send_get(proc.listen_addr, "retry.example.test", "/tries-3/q", &[]).await?;
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body_text(), "recovered-200-c");
    }

    Ok(())
}

// ============================================================================
// 3. Weight-Bounded L1 Memory + L2 Disk `cache_zone` & `$upstream_cache_status`
// ============================================================================

#[tokio::test]
async fn cache_zone_l1_l2_eviction_purge_valid_and_status() -> TestResult {
    // Part A: Direct L1 weight-bounded eviction, L2 disk persistence, `max_disk_size` LRU eviction,
    // L2 lookup after L1 eviction, and purge deleting L1 + L2 entries.
    let l2_dir = TempDir::new()?;
    let zone_cfg = CacheZoneConfig {
        name: "bounded_l1_l2".to_owned(),
        path: Some(l2_dir.path().display().to_string()),
        memory_size: SizeBytes(256),
        max_disk_size: Some(SizeBytes(4096)),
        lock: true,
        use_stale: Vec::new(),
    };
    let zone = CacheZoneRuntime::new(zone_cfg);
    let mut ok_resp = ResponseHeader::build(200, Some(2))?;
    ok_resp.insert_header("content-type", "text/plain")?;

    let mut raw_keys = Vec::new();
    for i in 0..5_u8 {
        let rk = format!("http:80:cache.test/obj/{i}");
        let payload = Bytes::from(vec![b'A' + i; 120]);
        zone.store_buffered(&rk, &ok_resp, &[payload], Duration::from_secs(60))
            .await;
        raw_keys.push(rk);
    }

    assert!(
        zone.l1_bytes() <= 256,
        "L1 memory exceeded bound: {} > 256",
        zone.l1_bytes()
    );
    assert_eq!(
        count_files_recursive(l2_dir.path()),
        5,
        "all 5 items fit within 4096-byte max_disk_size after L1 eviction"
    );

    // Oldest key was evicted from L1 RAM (`l1_bytes <= 256`), yet lookup succeeds from L2 disk!
    let oldest_key = raw_keys.first().ok_or("missing oldest key")?;
    let (_, l2_chunks) = zone
        .lookup_buffered(oldest_key)
        .await
        .ok_or("expected L2 disk hit after L1 eviction")?;
    let flat: Vec<u8> = l2_chunks.into_iter().flat_map(|c| c.to_vec()).collect();
    assert_eq!(flat, vec![b'A'; 120]);

    // Purge oldest key and verify L1 + L2 disk entry removed.
    let purged = zone.purge_async(Some(oldest_key), None).await;
    assert_eq!(purged, 1);
    assert_eq!(
        count_files_recursive(l2_dir.path()),
        4,
        "purge must unlink L2 disk file"
    );
    assert!(zone.is_key_purged(oldest_key));
    assert!(zone.lookup_buffered(oldest_key).await.is_none());

    // Now test `max_disk_size` eviction with a tight 450-byte disk cap.
    let tight_dir = TempDir::new()?;
    let tight_zone = CacheZoneRuntime::new(CacheZoneConfig {
        name: "tight_disk".to_owned(),
        path: Some(tight_dir.path().display().to_string()),
        memory_size: SizeBytes(200),
        max_disk_size: Some(SizeBytes(450)),
        lock: true,
        use_stale: Vec::new(),
    });
    for i in 0..5_u8 {
        let rk = format!("http:80:tight.test/item/{i}");
        tight_zone
            .store_buffered(
                &rk,
                &ok_resp,
                &[Bytes::from(vec![b'0' + i; 120])],
                Duration::from_secs(60),
            )
            .await;
    }
    assert!(
        tight_zone.disk_bytes() <= 450,
        "L2 disk usage exceeded max_disk_size: {} > 450",
        tight_zone.disk_bytes()
    );
    assert!(
        count_files_recursive(tight_dir.path()) < 5,
        "expected max_disk_size LRU eviction to unlink oldest L2 disk files"
    );

    // Part B: End-to-end live proxy wire test (`MISS` -> `HIT` -> `BYPASS` -> purge -> `MISS` -> expiry)
    let bin = ensure_nginora_binary()?;
    let up = MockTcpHttpServer::spawn(|req, seq| {
        if req.request_line.starts_with("GET /uncached-404/") {
            let mut r = ScriptedReply::plain(404, format!("missing-#{seq}").into_bytes());
            r.headers
                .push(("Cache-Control".to_owned(), "public, max-age=60".to_owned()));
            r
        } else {
            let mut r = ScriptedReply::plain(200, format!("cached-body-#{seq}").into_bytes());
            r.headers
                .push(("Cache-Control".to_owned(), "public, max-age=60".to_owned()));
            r
        }
    })
    .await?;

    let live_tmp = TempDir::new()?;
    let cache_dir = live_tmp.path().join("disk_cache");
    std::fs::create_dir_all(&cache_dir)?;
    let admin_sock = live_tmp.path().join("adm.sock");
    let listen_addr = allocate_ephemeral_loopback_addr()?;

    let conf = format!(
        r#"worker_processes 1;
events {{ worker_connections 1024; }}

admin_api {{
    listen unix:{0} mode=0600;
}}

http {{
    cache_zone live_zone {{
        memory_size 1m;
        path {1};
        max_disk_size 10m;
        lock on;
    }}

    server {{
        listen {listen_addr} default_server;
        server_name cache.example.test;

        location /cached/ {{
            proxy_cache live_zone;
            proxy_cache_valid 200 1s;
            proxy_cache_bypass $arg_nocache;
            add_header X-Upstream-Cache $upstream_cache_status always;
            proxy_pass http://{2};
        }}

        location /uncached-404/ {{
            proxy_cache live_zone;
            proxy_cache_valid 200 60s;
            add_header X-Upstream-Cache $upstream_cache_status always;
            proxy_pass http://{2};
        }}
    }}
}}
"#,
        admin_sock.display(),
        cache_dir.display(),
        up.addr
    );

    let proc = RunningNginoraProcess::start(
        &bin,
        "v020-live-cache",
        &conf,
        listen_addr,
        &BTreeMap::new(),
    )
    .await?;
    wait_for_uds_socket(&admin_sock).await?;

    // 1. MISS on first request
    let r1 = send_get(proc.listen_addr, "cache.example.test", "/cached/item", &[]).await?;
    assert_eq!(r1.status, 200);
    assert_eq!(r1.body_text(), "cached-body-#0");
    assert_eq!(
        r1.headers.get("x-cache-status").map(String::as_str),
        Some("MISS")
    );
    assert_eq!(
        r1.headers.get("x-upstream-cache").map(String::as_str),
        Some("MISS")
    );
    assert_eq!(up.hit_count(), 1);

    // Wait briefly for async L2 disk write completion and confirm disk file exists under `path`.
    let disk_deadline = Instant::now() + Duration::from_secs(2);
    while count_files_recursive(&cache_dir) == 0 && Instant::now() < disk_deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        count_files_recursive(&cache_dir) >= 1,
        "expected L2 disk cache file under {}",
        cache_dir.display()
    );

    // 2. HIT on second request (upstream NOT called)
    let r2 = send_get(proc.listen_addr, "cache.example.test", "/cached/item", &[]).await?;
    assert_eq!(r2.status, 200);
    assert_eq!(r2.body_text(), "cached-body-#0");
    assert_eq!(
        r2.headers.get("x-cache-status").map(String::as_str),
        Some("HIT")
    );
    assert_eq!(
        r2.headers.get("x-upstream-cache").map(String::as_str),
        Some("HIT")
    );
    assert_eq!(up.hit_count(), 1);

    // 3. BYPASS via `proxy_cache_bypass $arg_nocache`
    let r3 = send_get(
        proc.listen_addr,
        "cache.example.test",
        "/cached/item?nocache=1",
        &[],
    )
    .await?;
    assert_eq!(r3.status, 200);
    assert_eq!(r3.body_text(), "cached-body-#1");
    assert_eq!(
        r3.headers.get("x-cache-status").map(String::as_str),
        Some("BYPASS")
    );
    assert_eq!(
        r3.headers.get("x-upstream-cache").map(String::as_str),
        Some("BYPASS")
    );
    assert_eq!(up.hit_count(), 2);

    // 4. Purge via Admin API `POST /v1/cache/purge` -> removes L1 & L2 entries
    let purge_prefix = format!("http:{}:cache.example.test/cached/", listen_addr.port());
    let (purge_status, purge_body) = send_uds_http_post(
        &admin_sock,
        "/v1/cache/purge",
        &format!(r#"{{"zone":"live_zone","prefix":"{purge_prefix}"}}"#),
    )
    .await?;
    assert_eq!(purge_status, 200, "purge failed: {purge_body}");
    let purge_json: serde_json::Value = serde_json::from_str(&purge_body)?;
    assert!(
        purge_json
            .get("purged_entries")
            .and_then(serde_json::Value::as_u64)
            .is_some_and(|n| n >= 1),
        "expected >= 1 purged entry: {purge_body}"
    );
    assert_eq!(
        count_files_recursive(&cache_dir),
        0,
        "expected L2 disk cache files to be deleted on purge"
    );

    // 5. Next request after purge is a fresh MISS re-populating cache
    let r4 = send_get(proc.listen_addr, "cache.example.test", "/cached/item", &[]).await?;
    assert_eq!(r4.status, 200);
    assert_eq!(r4.body_text(), "cached-body-#2");
    assert_eq!(
        r4.headers.get("x-cache-status").map(String::as_str),
        Some("MISS")
    );
    assert_eq!(
        r4.headers.get("x-upstream-cache").map(String::as_str),
        Some("MISS")
    );
    assert_eq!(up.hit_count(), 3);

    // 6. Wait > 1s for `proxy_cache_valid 200 1s;` expiration -> refreshes from upstream!
    tokio::time::sleep(Duration::from_millis(1250)).await;
    let r5 = send_get(proc.listen_addr, "cache.example.test", "/cached/item", &[]).await?;
    assert_eq!(r5.status, 200);
    assert_eq!(r5.body_text(), "cached-body-#3");
    assert_eq!(up.hit_count(), 4);
    let exp_hdr = r5.headers.get("x-cache-status").map(String::as_str);
    assert!(
        matches!(exp_hdr, Some("EXPIRED" | "STALE")),
        "expected EXPIRED/STALE status after TTL expiry, got {exp_hdr:?}"
    );
    assert_eq!(CacheStatus::Expired.as_header_str(), Some("EXPIRED"));

    // 7. Location-level `proxy_cache_valid 200 60s;` does NOT cache `404`
    let r6 = send_get(
        proc.listen_addr,
        "cache.example.test",
        "/uncached-404/nope",
        &[],
    )
    .await?;
    let r7 = send_get(
        proc.listen_addr,
        "cache.example.test",
        "/uncached-404/nope",
        &[],
    )
    .await?;
    assert_eq!(r6.status, 404);
    assert_eq!(r7.status, 404);
    assert_ne!(r6.body_text(), r7.body_text());
    assert_eq!(up.hit_count(), 6);

    Ok(())
}

// ============================================================================
// 4. `proxy_redirect` & `proxy_cookie_domain` / `_path` / `_flags`
// ============================================================================

#[tokio::test]
async fn proxy_redirect_and_proxy_cookie_rewrites_e2e() -> TestResult {
    let bin = ensure_nginora_binary()?;
    let up = MockTcpHttpServer::spawn(|req, _| {
        let mut r = ScriptedReply::plain(302, b"redirecting");
        if req.request_line.starts_with("GET /v1/") {
            r.headers.push((
                "Location".to_owned(),
                "http://app_pool/v1/home?ok=1".to_owned(),
            ));
        } else if req.request_line.starts_with("GET /tpl/") {
            r.headers.push((
                "Location".to_owned(),
                "http://backend.internal/settings".to_owned(),
            ));
        } else if req.request_line.starts_with("GET /rx-cs/") {
            r.headers.push((
                "Location".to_owned(),
                "http://LEGACY.INTERNAL:9000/items/77".to_owned(),
            ));
        } else {
            r.status = 200;
            r.headers.push((
                "Location".to_owned(),
                "http://legacy.internal/ci-target".to_owned(),
            ));
            r.headers.push((
                "Set-Cookie".to_owned(),
                "sid=abc123; Domain=backend.internal; Path=/internal/v1".to_owned(),
            ));
            r.headers.push((
                "Set-Cookie".to_owned(),
                "pref_lang=en; Domain=sub.corp.internal; Path=/legacy/v1; Secure".to_owned(),
            ));
        }
        r
    })
    .await?;

    let listen_addr = allocate_ephemeral_loopback_addr()?;
    let conf = format!(
        r#"worker_processes 1;
events {{ worker_connections 1024; }}

http {{
    upstream app_pool {{
        server {0};
    }}

    server {{
        listen {listen_addr} default_server;
        server_name edge.example.test;

        location /app/ {{
            proxy_redirect default;
            port_in_redirect off;
            proxy_pass http://app_pool/v1/;
        }}

        location /tpl/ {{
            proxy_redirect http://backend.internal/ $scheme://$host:$server_port/edge/;
            proxy_pass http://{0};
        }}

        location /rx-cs/ {{
            proxy_redirect ~^http://LEGACY\.INTERNAL(?::\d+)?(/.*)$ https://$host/v2$1;
            proxy_pass http://{0};
        }}

        location /rx-ci-cookies/ {{
            proxy_redirect ~*^http://LEGACY\.INTERNAL(/.*)$ http://$host/ci$1;
            proxy_cookie_domain backend.internal $host;
            proxy_cookie_domain ~^.*\.corp\.internal$ public.example.test;
            proxy_cookie_path /internal/v1 /public/v1;
            proxy_cookie_path ~^/legacy/(.*)$ /modern/$1;
            proxy_cookie_flags sid secure httponly samesite=strict;
            proxy_cookie_flags ~^pref_ nosecure httponly samesite=lax;
            proxy_pass http://{0};
        }}
    }}
}}
"#,
        up.addr
    );

    let proc = RunningNginoraProcess::start(
        &bin,
        "v020-proxy-redirect-cookie",
        &conf,
        listen_addr,
        &BTreeMap::new(),
    )
    .await?;

    let r_def = send_get(proc.listen_addr, "edge.example.test", "/app/login", &[]).await?;
    assert_eq!(r_def.status, 302);
    assert_eq!(
        r_def.headers.get("location").map(String::as_str),
        Some("http://edge.example.test/app/home?ok=1")
    );

    let r_tpl = send_get(proc.listen_addr, "edge.example.test", "/tpl/go", &[]).await?;
    assert_eq!(r_tpl.status, 302);
    let expected_tpl = format!(
        "http://edge.example.test:{}/edge/settings",
        listen_addr.port()
    );
    assert_eq!(
        r_tpl.headers.get("location").map(String::as_str),
        Some(expected_tpl.as_str())
    );

    let r_cs = send_get(proc.listen_addr, "edge.example.test", "/rx-cs/go", &[]).await?;
    assert_eq!(r_cs.status, 302);
    assert_eq!(
        r_cs.headers.get("location").map(String::as_str),
        Some("https://edge.example.test/v2/items/77")
    );

    let r_ci = send_get(
        proc.listen_addr,
        "edge.example.test",
        "/rx-ci-cookies/go",
        &[],
    )
    .await?;
    assert_eq!(r_ci.status, 200);
    assert_eq!(
        r_ci.headers.get("location").map(String::as_str),
        Some("http://edge.example.test/ci/ci-target")
    );
    let set_cookies = r_ci
        .headers
        .get("set-cookie")
        .map(String::as_str)
        .unwrap_or("");
    assert!(
        set_cookies.contains(
            "sid=abc123; Domain=edge.example.test; Path=/public/v1; Secure; HttpOnly; SameSite=Strict"
        ),
        "unexpected sid Set-Cookie: {set_cookies}"
    );
    assert!(
        set_cookies.contains(
            "pref_lang=en; Domain=public.example.test; Path=/modern/v1; HttpOnly; SameSite=Lax"
        ),
        "unexpected pref_lang Set-Cookie: {set_cookies}"
    );
    assert!(
        !set_cookies.contains("pref_lang=en; Domain=public.example.test; Path=/modern/v1; Secure"),
        "nosecure must remove Secure from pref_lang: {set_cookies}"
    );

    Ok(())
}

// ============================================================================
// 5. Streaming Chunk-Boundary-Safe `sub_filter` & `stub_status`
// ============================================================================

#[tokio::test]
async fn streaming_sub_filter_chunk_boundaries_and_stub_status() -> TestResult {
    let bin = ensure_nginora_binary()?;
    let up = MockTcpHttpServer::spawn(|req, _| {
        let ct = if req.request_line.starts_with("GET /bin/") {
            "application/octet-stream"
        } else if req.request_line.starts_with("GET /json/") {
            "application/json"
        } else {
            "text/html; charset=utf-8"
        };
        ScriptedReply {
            status: 200,
            headers: vec![("Content-Type".to_owned(), ct.to_owned())],
            // Split `"__OLD_HOST__"` across 3 separate HTTP body chunks with real delays!
            body_chunks: vec![
                b"start __OLD".to_vec(),
                b"_HO".to_vec(),
                b"ST__ middle __OLD_".to_vec(),
                b"HOST__ end".to_vec(),
            ],
            chunk_delay: Some(Duration::from_millis(12)),
            chunked_transfer: true,
        }
    })
    .await?;

    let listen_addr = allocate_ephemeral_loopback_addr()?;
    let conf = format!(
        r#"worker_processes 1;
events {{ worker_connections 1024; }}

http {{
    server {{
        listen {listen_addr} default_server;
        server_name stream.example.test;

        location /once/ {{
            sub_filter "__OLD_HOST__" "$host";
            sub_filter_once on;
            proxy_pass http://{0};
        }}

        location /all/ {{
            sub_filter "__OLD_HOST__" "cdn.example.test";
            sub_filter_once off;
            proxy_pass http://{0};
        }}

        location /json/ {{
            sub_filter "__OLD_HOST__" "$host";
            sub_filter_once off;
            sub_filter_types text/plain application/json;
            proxy_pass http://{0};
        }}

        location /bin/ {{
            sub_filter "__OLD_HOST__" "$host";
            sub_filter_once off;
            sub_filter_types text/plain application/json;
            proxy_pass http://{0};
        }}

        location /nginx_status {{
            stub_status on;
        }}
    }}
}}
"#,
        up.addr
    );

    let proc = RunningNginoraProcess::start(
        &bin,
        "v020-sub-filter-stub-status",
        &conf,
        listen_addr,
        &BTreeMap::new(),
    )
    .await?;

    let r_once = send_get(proc.listen_addr, "stream.example.test", "/once/page", &[]).await?;
    assert_eq!(r_once.status, 200);
    assert_eq!(
        r_once.body_text(),
        "start stream.example.test middle __OLD_HOST__ end"
    );

    let r_all = send_get(proc.listen_addr, "stream.example.test", "/all/page", &[]).await?;
    assert_eq!(r_all.status, 200);
    assert_eq!(
        r_all.body_text(),
        "start cdn.example.test middle cdn.example.test end"
    );

    let r_json = send_get(proc.listen_addr, "stream.example.test", "/json/doc", &[]).await?;
    assert_eq!(r_json.status, 200);
    assert_eq!(
        r_json.body_text(),
        "start stream.example.test middle stream.example.test end"
    );

    let r_bin = send_get(proc.listen_addr, "stream.example.test", "/bin/blob", &[]).await?;
    assert_eq!(r_bin.status, 200);
    assert_eq!(
        r_bin.body_text(),
        "start __OLD_HOST__ middle __OLD_HOST__ end"
    );

    let st1 = send_get(
        proc.listen_addr,
        "stream.example.test",
        "/nginx_status",
        &[],
    )
    .await?;
    assert_eq!(st1.status, 200);
    assert!(
        st1.headers
            .get("content-type")
            .is_some_and(|v| v.contains("text/plain"))
    );
    let body1 = st1.body_text();
    let lines: Vec<&str> = body1.lines().collect();
    assert_eq!(
        lines.len(),
        4,
        "expected 4 stub_status lines, got {body1:?}"
    );
    assert!(
        lines
            .first()
            .is_some_and(|l| l.starts_with("Active connections: "))
    );
    assert_eq!(
        lines.get(1).copied(),
        Some("server accepts handled requests")
    );
    assert!(lines.get(3).is_some_and(|l| l.starts_with("Reading: ")
        && l.contains("Writing: ")
        && l.contains("Waiting: ")));

    let parse_requests = |text: &str| -> Option<u64> {
        text.lines()
            .nth(2)?
            .split_whitespace()
            .nth(2)?
            .parse::<u64>()
            .ok()
    };
    let reqs_1 = parse_requests(&body1).ok_or("missing requests counter in stub_status")?;
    let st2 = send_get(
        proc.listen_addr,
        "stream.example.test",
        "/nginx_status",
        &[],
    )
    .await?;
    let reqs_2 = parse_requests(&st2.body_text()).ok_or("missing 2nd requests counter")?;
    assert!(
        reqs_2 > reqs_1,
        "expected stub_status requests count to advance"
    );

    Ok(())
}

// ============================================================================
// 6. Static File Upgrades (`*_static`, `IMS` 304, `If-Range`, Multi-Range 206, 301)
// ============================================================================

#[tokio::test]
async fn static_file_upgrades_precompressed_ims_if_range_multirange_dir_301() -> TestResult {
    let bin = ensure_nginora_binary()?;
    let tmp = TempDir::new()?;
    let root = tmp.path();

    let docs_dir = root.join("docs");
    std::fs::create_dir_all(&docs_dir)?;
    std::fs::write(docs_dir.join("index.html"), b"<h1>Docs Home</h1>")?;

    let data_bytes = b"0123456789abcdefghijABCDEFGHIJ"; // 30 bytes
    std::fs::write(root.join("data.txt"), data_bytes)?;

    let js_raw = b"console.log('raw');";
    let js_gz = compress_full_body(ContentEncoding::Gzip, 6, b"console.log('gz');")
        .ok_or("gzip compress failed")?;
    let js_br = compress_full_body(ContentEncoding::Brotli, 4, b"console.log('br');")
        .ok_or("brotli compress failed")?;
    let js_zst = compress_full_body(ContentEncoding::Zstd, 3, b"console.log('zst');")
        .ok_or("zstd compress failed")?;
    std::fs::write(root.join("app.js"), js_raw)?;
    std::fs::write(root.join("app.js.gz"), &js_gz)?;
    std::fs::write(root.join("app.js.br"), &js_br)?;
    std::fs::write(root.join("app.js.zst"), &js_zst)?;

    let only_zst = compress_full_body(ContentEncoding::Zstd, 3, b"zstd-always-payload")
        .ok_or("zstd compress failed")?;
    std::fs::write(root.join("only_zst.txt.zst"), &only_zst)?;

    let listen_addr = allocate_ephemeral_loopback_addr()?;
    let conf = format!(
        r#"worker_processes 1;
events {{ worker_connections 1024; }}

http {{
    server {{
        listen {listen_addr} default_server;
        server_name static.example.test;

        location /always-zst/ {{
            alias {0}/;
            zstd_static always;
            etag on;
        }}

        location / {{
            root {0};
            index index.html;
            gzip_static on;
            brotli_static on;
            zstd_static on;
            etag on;
            port_in_redirect off;
        }}
    }}
}}
"#,
        root.display()
    );

    let proc = RunningNginoraProcess::start(
        &bin,
        "v020-static-upgrades",
        &conf,
        listen_addr,
        &BTreeMap::new(),
    )
    .await?;

    // 1. Pre-compressed `gzip_static` / `brotli_static` / `zstd_static` negotiation + `always`.
    let r_zst = send_get(
        proc.listen_addr,
        "static.example.test",
        "/app.js",
        &[("Accept-Encoding", "gzip, br, zstd")],
    )
    .await?;
    assert_eq!(r_zst.status, 200);
    assert_eq!(
        r_zst.headers.get("content-encoding").map(String::as_str),
        Some("zstd")
    );
    assert_eq!(r_zst.body, js_zst);

    let r_br = send_get(
        proc.listen_addr,
        "static.example.test",
        "/app.js",
        &[("Accept-Encoding", "gzip, br")],
    )
    .await?;
    assert_eq!(r_br.status, 200);
    assert_eq!(
        r_br.headers.get("content-encoding").map(String::as_str),
        Some("br")
    );
    assert_eq!(r_br.body, js_br);

    let r_gz = send_get(
        proc.listen_addr,
        "static.example.test",
        "/app.js",
        &[("Accept-Encoding", "gzip")],
    )
    .await?;
    assert_eq!(r_gz.status, 200);
    assert_eq!(
        r_gz.headers.get("content-encoding").map(String::as_str),
        Some("gzip")
    );
    assert_eq!(r_gz.body, js_gz);

    let r_always_zst = send_get(
        proc.listen_addr,
        "static.example.test",
        "/always-zst/only_zst.txt",
        &[],
    )
    .await?;
    assert_eq!(r_always_zst.status, 200);
    assert_eq!(
        r_always_zst
            .headers
            .get("content-encoding")
            .map(String::as_str),
        Some("zstd")
    );
    assert_eq!(r_always_zst.body, only_zst);

    // 2. Fetch `data.txt` baseline headers (`ETag` + `Last-Modified`), then test `If-Modified-Since` -> `304`.
    let r_full = send_get(proc.listen_addr, "static.example.test", "/data.txt", &[]).await?;
    assert_eq!(r_full.status, 200);
    assert_eq!(r_full.body, data_bytes);
    let real_etag = r_full
        .headers
        .get("etag")
        .cloned()
        .ok_or("missing ETag on static response")?;
    let future_ims = format_http_date(SystemTime::now() + Duration::from_secs(3600))
        .ok_or("format_http_date failed")?;
    let r_304 = send_get(
        proc.listen_addr,
        "static.example.test",
        "/data.txt",
        &[("If-Modified-Since", &future_ims)],
    )
    .await?;
    assert_eq!(r_304.status, 304);
    assert!(r_304.body.is_empty());

    // 3. `If-Range` mismatch -> `200 OK` full body; `If-Range` match -> `206 Partial Content`.
    let r_if_range_mismatch = send_get(
        proc.listen_addr,
        "static.example.test",
        "/data.txt",
        &[("Range", "bytes=0-4"), ("If-Range", "\"wrong-etag\"")],
    )
    .await?;
    assert_eq!(r_if_range_mismatch.status, 200);
    assert_eq!(r_if_range_mismatch.body, data_bytes);

    let r_if_range_match = send_get(
        proc.listen_addr,
        "static.example.test",
        "/data.txt",
        &[("Range", "bytes=0-4"), ("If-Range", &real_etag)],
    )
    .await?;
    assert_eq!(r_if_range_match.status, 206);
    assert_eq!(r_if_range_match.body, b"01234");

    // 4. Multi-range `Range: bytes=0-4,20-24` -> `206 Partial Content` + `multipart/byteranges`.
    let r_multi = send_get(
        proc.listen_addr,
        "static.example.test",
        "/data.txt",
        &[("Range", "bytes=0-4,20-24")],
    )
    .await?;
    assert_eq!(r_multi.status, 206);
    assert!(
        r_multi
            .headers
            .get("content-type")
            .is_some_and(|ct| ct.contains("multipart/byteranges; boundary="))
    );
    let multi_text = r_multi.body_text();
    assert!(multi_text.contains("Content-Range: bytes 0-4/30"));
    assert!(multi_text.contains("Content-Range: bytes 20-24/30"));
    assert!(multi_text.contains("01234"));
    assert!(multi_text.contains("ABCDE"));

    // 5. Directory trailing-slash `301` redirect (`/docs?tab=api` -> `http://static.example.test/docs/?tab=api`).
    let r_dir_301 = send_get(
        proc.listen_addr,
        "static.example.test",
        "/docs?tab=api",
        &[],
    )
    .await?;
    assert_eq!(r_dir_301.status, 301);
    assert_eq!(
        r_dir_301.headers.get("location").map(String::as_str),
        Some("http://static.example.test/docs/?tab=api")
    );
    let r_dir_ok = send_get(proc.listen_addr, "static.example.test", "/docs/", &[]).await?;
    assert_eq!(r_dir_ok.status, 200);
    assert_eq!(r_dir_ok.body_text(), "<h1>Docs Home</h1>");

    Ok(())
}

// ============================================================================
// 7. Outbound `proxy_protocol`, `h2c`, `Http3Service` + `Alt-Svc`, Runtime Vars
// ============================================================================

fn build_quic_version_negotiation_probe() -> Vec<u8> {
    // RFC 9000 §17.2.1 Initial-sized (>= 1200 bytes) Long Header packet with unsupported version
    // `0x0a0a0a0a` so any compliant QUIC server (Quinn) immediately responds with Version Negotiation.
    let mut pkt = vec![0_u8; 1200];
    if let Some(b) = pkt.get_mut(0) {
        *b = 0xc0; // Long header, Initial packet type
    }
    if let Some(ver) = pkt.get_mut(1..5) {
        ver.copy_from_slice(&[0x0a, 0x0a, 0x0a, 0x0a]);
    }
    if let Some(dcid_len) = pkt.get_mut(5) {
        *dcid_len = 8;
    }
    if let Some(dcid) = pkt.get_mut(6..14) {
        dcid.copy_from_slice(b"ngnprobe");
    }
    if let Some(scid_len) = pkt.get_mut(14) {
        *scid_len = 8;
    }
    if let Some(scid) = pkt.get_mut(15..23) {
        scid.copy_from_slice(b"clntprob");
    }
    pkt
}

#[tokio::test]
async fn outbound_pp_h2c_http3_and_runtime_vars_headers_access_log() -> TestResult {
    let bin = ensure_nginora_binary()?;

    // 1. Raw TCP mock upstream capturing outbound HAProxy PROXY protocol v1 wire bytes
    let pp_listener = TcpListener::bind("127.0.0.1:0").await?;
    let pp_up_addr = pp_listener.local_addr()?;
    let captured_pp_wire: Arc<AsyncMutex<Vec<Vec<u8>>>> = Arc::new(AsyncMutex::new(Vec::new()));
    let captured_pp_bg = Arc::clone(&captured_pp_wire);
    let pp_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = pp_listener.accept().await {
            let cap = Arc::clone(&captured_pp_bg);
            tokio::spawn(async move {
                let mut buf = Vec::with_capacity(2048);
                let mut tmp = [0_u8; 1024];
                let deadline = Instant::now() + IO_TIMEOUT;
                while Instant::now() < deadline {
                    let Ok(Ok(n)) = tokio::time::timeout(IO_TIMEOUT, sock.read(&mut tmp)).await
                    else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    if let Some(slice) = tmp.get(..n) {
                        buf.extend_from_slice(slice);
                    }
                    if find_double_crlf(&buf).is_some() {
                        break;
                    }
                }
                {
                    let mut g = cap.lock().await;
                    g.push(buf);
                }
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\npp-ok",
                    )
                    .await;
                let _ = sock.flush().await;
            });
        }
    });

    // 2. Standard HTTP/1.1 upstream emitting `X-Backend-Tag: tag-v020` and echoing incoming headers
    let echo_up = MockTcpHttpServer::spawn(|req, _| {
        let mut info = String::new();
        for (k, v) in &req.headers {
            if k.starts_with("x-pp-") {
                info.push_str(&format!("{k}={v};"));
            }
        }
        let body = if info.is_empty() {
            "upstream-ok".to_owned()
        } else {
            info
        };
        let mut reply = ScriptedReply::plain(200, body.into_bytes());
        reply
            .headers
            .push(("X-Backend-Tag".to_owned(), "tag-v020".to_owned()));
        reply
    })
    .await?;

    // 3. Self-signed TLS cert (`rcgen`) for HTTPS + HTTP/3 QUIC listener
    let cert = rcgen::generate_simple_self_signed(vec![
        "localhost".to_owned(),
        "wire.example.test".to_owned(),
    ])?;
    let cert_pem = cert.cert.pem();
    let key_pem = cert.key_pair.serialize_pem();
    let tmp = TempDir::new()?;
    let cert_path = tmp.path().join("server.crt");
    let key_path = tmp.path().join("server.key");
    let access_log_path = tmp.path().join("v020_access.log");
    std::fs::write(&cert_path, cert_pem.as_bytes())?;
    std::fs::write(&key_path, key_pem.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))?;
    }

    let http_addr = allocate_ephemeral_loopback_addr()?;
    let pp_in_addr = allocate_ephemeral_loopback_addr()?;
    let h2c_addr = allocate_ephemeral_loopback_addr()?;
    let tls_addr = allocate_ephemeral_loopback_addr()?;
    let quic_addr = allocate_ephemeral_loopback_addr()?;

    let conf = format!(
        r#"worker_processes 1;
events {{ worker_connections 1024; }}

http {{
    log_format v020_fmt '$remote_addr "$request" $status $upstream_status $upstream_response_time $upstream_cache_status $scheme';
    access_log {0} format=v020_fmt flush=50ms;

    server {{
        listen {http_addr} default_server;
        listen {pp_in_addr} proxy_protocol;
        listen {h2c_addr} http2;
        listen {tls_addr} ssl;
        listen {quic_addr} quic;
        http3 on;
        server_name wire.example.test localhost;

        ssl_certificate {1};
        ssl_certificate_key {2};

        location /pp-out {{
            proxy_protocol on;
            proxy_pass http://{3};
        }}

        location /pp-in {{
            proxy_set_header X-PP-Client "$proxy_protocol_addr:$proxy_protocol_port";
            proxy_pass http://{4};
        }}

        location /vars {{
            add_header X-Msec $msec always;
            add_header X-Https $https always;
            add_header X-Up-Status $upstream_status always;
            add_header X-Up-Time $upstream_response_time always;
            add_header X-Up-Hdr $upstream_http_x_backend_tag always;
            proxy_pass http://{4};
        }}
    }}
}}
"#,
        access_log_path.display(),
        cert_path.display(),
        key_path.display(),
        pp_up_addr,
        echo_up.addr
    );

    let proc = RunningNginoraProcess::start(
        &bin,
        "v020-wire-pp-h2c-h3-vars",
        &conf,
        http_addr,
        &BTreeMap::new(),
    )
    .await?;

    // 7a-i. Outbound PROXY protocol v1 wire header received by raw TCP mock upstream
    let r_pp_out = send_get(proc.listen_addr, "wire.example.test", "/pp-out", &[]).await?;
    assert_eq!(r_pp_out.status, 200);
    assert_eq!(r_pp_out.body_text(), "pp-ok");
    let wire_msgs = captured_pp_wire.lock().await;
    let first_wire = wire_msgs
        .first()
        .ok_or("expected outbound proxy_protocol bytes")?;
    match scan_proxy_protocol(first_wire) {
        ProxyProtocolScan::Complete {
            header_len,
            meta: Some(meta),
        } => {
            assert_eq!(meta.client_addr.ip().to_string(), "127.0.0.1");
            let pp_line = String::from_utf8_lossy(first_wire.get(..header_len).unwrap_or(&[]));
            assert!(
                pp_line.starts_with("PROXY TCP4 127.0.0.1 127.0.0.1 ") && pp_line.ends_with("\r\n"),
                "unexpected outbound PROXY v1 header: {pp_line:?}"
            );
            let http_part = String::from_utf8_lossy(first_wire.get(header_len..).unwrap_or(&[]));
            assert!(
                http_part.starts_with("GET /pp-out HTTP/1.1\r\n"),
                "expected HTTP/1.1 request right after PROXY v1 header, got {http_part:?}"
            );
        }
        other => {
            return Err(format!("expected Complete PROXY v1 header, got {other:?}").into());
        }
    }
    drop(wire_msgs);

    // 7a-ii. PROXY protocol v2 binary header accepted by inbound `proxy_protocol` listener
    {
        let src4: SocketAddr = "198.51.100.77:54321".parse()?;
        let dst4: SocketAddr = pp_in_addr;
        let v2_hdr = encode_proxy_protocol_v2(Some(src4), Some(dst4));
        assert!(matches!(
            scan_proxy_protocol(&v2_hdr),
            ProxyProtocolScan::Complete { meta: Some(_), .. }
        ));
        let mut raw_sock =
            tokio::time::timeout(IO_TIMEOUT, tokio::net::TcpStream::connect(pp_in_addr)).await??;
        let mut payload = v2_hdr;
        payload.extend_from_slice(
            b"GET /pp-in HTTP/1.1\r\nHost: wire.example.test\r\nConnection: close\r\n\r\n",
        );
        tokio::time::timeout(IO_TIMEOUT, raw_sock.write_all(&payload)).await??;
        tokio::time::timeout(IO_TIMEOUT, raw_sock.flush()).await??;
        let mut resp_bytes = Vec::new();
        tokio::time::timeout(IO_TIMEOUT, raw_sock.read_to_end(&mut resp_bytes)).await??;
        let resp_text = String::from_utf8_lossy(&resp_bytes);
        assert!(
            resp_text.starts_with("HTTP/1.1 200 OK"),
            "expected 200 from proxy_protocol v2 listener, got {resp_text}"
        );
        assert!(
            resp_text.contains("x-pp-client=198.51.100.77:54321;"),
            "expected forwarded v2 client addr/port, got {resp_text}"
        );
    }

    // 7b. Cleartext `h2c` (`listen ... http2;`) prior-knowledge HTTP/2 round-trip
    {
        let h2c_client = reqwest::Client::builder()
            .no_proxy()
            .http2_prior_knowledge()
            .timeout(IO_TIMEOUT)
            .build()?;
        let h2c_resp = h2c_client
            .get(format!("http://{h2c_addr}/vars"))
            .send()
            .await?;
        assert_eq!(h2c_resp.version(), reqwest::Version::HTTP_2);
        assert_eq!(h2c_resp.status(), reqwest::StatusCode::OK);
        assert_eq!(
            h2c_resp
                .headers()
                .get("x-up-status")
                .and_then(|v| v.to_str().ok()),
            Some("200")
        );
        assert_eq!(h2c_resp.text().await?, "upstream-ok");
    }

    // 7c. Live HTTPS (`$https == "on"`) + `Alt-Svc` header + QUIC UDP probe + `Http3Service` loopback
    {
        let reqwest_cert = reqwest::Certificate::from_pem(cert_pem.as_bytes())?;
        let https_client = reqwest::Client::builder()
            .no_proxy()
            .add_root_certificate(reqwest_cert)
            .danger_accept_invalid_certs(true)
            .timeout(IO_TIMEOUT)
            .build()?;
        let tls_resp = https_client
            .get(format!("https://{tls_addr}/vars"))
            .header("host", "wire.example.test")
            .send()
            .await?;
        assert_eq!(tls_resp.status(), reqwest::StatusCode::OK);
        let expected_alt_svc = format_alt_svc_header(quic_addr.port());
        assert_eq!(
            tls_resp
                .headers()
                .get("alt-svc")
                .and_then(|v| v.to_str().ok()),
            Some(expected_alt_svc.as_str())
        );
        assert_eq!(
            tls_resp
                .headers()
                .get("x-https")
                .and_then(|v| v.to_str().ok()),
            Some("on")
        );
        let msec_val = tls_resp
            .headers()
            .get("x-msec")
            .and_then(|v| v.to_str().ok())
            .ok_or("missing X-Msec header on HTTPS response")?
            .to_owned();
        let (sec_part, ms_part) = msec_val
            .split_once('.')
            .ok_or("expected $msec format <secs>.<ms>")?;
        assert!(sec_part.parse::<u64>().is_ok());
        assert_eq!(ms_part.len(), 3);
        assert_eq!(
            tls_resp
                .headers()
                .get("x-up-status")
                .and_then(|v| v.to_str().ok()),
            Some("200")
        );
        let up_time_str = tls_resp
            .headers()
            .get("x-up-time")
            .and_then(|v| v.to_str().ok())
            .ok_or("missing X-Up-Time header")?;
        assert!(up_time_str.parse::<f64>().is_ok_and(|v| v >= 0.0));
        assert_eq!(
            tls_resp
                .headers()
                .get("x-up-hdr")
                .and_then(|v| v.to_str().ok()),
            Some("tag-v020")
        );

        // Live UDP QUIC Version Negotiation probe against Nginora's active `Http3Service` endpoint!
        let udp = UdpSocket::bind("127.0.0.1:0").await?;
        let probe = build_quic_version_negotiation_probe();
        tokio::time::timeout(IO_TIMEOUT, udp.send_to(&probe, quic_addr)).await??;
        let mut vn_buf = [0_u8; 256];
        let (vn_len, from_addr) =
            tokio::time::timeout(IO_TIMEOUT, udp.recv_from(&mut vn_buf)).await??;
        assert_eq!(from_addr.port(), quic_addr.port());
        let vn = vn_buf.get(..vn_len).ok_or("bad QUIC VN slice")?;
        assert!(vn.len() >= 11, "truncated QUIC Version Negotiation packet");
        assert_eq!(
            vn.get(1..5),
            Some(&[0, 0, 0, 0][..]),
            "expected QUIC Version Negotiation version=0x00000000"
        );
        assert!(
            vn.windows(4).any(|w| w == [0, 0, 0, 1]),
            "expected QUIC v1 (0x00000001) advertised in Version Negotiation"
        );
    }

    // 7c-ii. Direct `Http3Service::from_nginora_config`, `LoopbackHttp1Backend`, QPACK, and `Http3CertStore`
    {
        let compiled_h3 = compile_from_str(&conf).map_err(|d| format!("compile failed: {d:?}"))?;
        let loop_backend = Arc::new(LoopbackHttp1Backend::new(proc.listen_addr));
        let h3_svc = Http3Service::from_nginora_config(
            &compiled_h3.config,
            Arc::clone(&loop_backend) as Arc<dyn Http3BackendHandler>,
        )?
        .ok_or("expected Http3Service from config with quic listener")?;
        let mut next_store =
            Http3CertStore::from_single_pem(cert_pem.as_bytes(), key_pem.as_bytes())?;
        next_store.insert_pem(
            &["wire.example.test".to_owned()],
            cert_pem.as_bytes(),
            key_pem.as_bytes(),
            true,
        )?;
        h3_svc.reload_certs(next_store);

        let h3_req = Http3Request {
            method: Method::GET,
            uri: "/vars".parse::<Uri>()?,
            headers: http::HeaderMap::new(),
            body: Bytes::new(),
            peer_addr: "127.0.0.1:45000".parse()?,
            server_port: proc.listen_addr.port(),
            server_name: Some("wire.example.test".to_owned()),
            mtls_meta: Http3MtlsMeta::default(),
        };
        let h3_resp = loop_backend.handle(h3_req).await;
        assert_eq!(h3_resp.status, StatusCode::OK);
        assert_eq!(h3_resp.body.as_ref(), b"upstream-ok");
        assert_eq!(
            h3_resp
                .headers
                .get("x-up-hdr")
                .and_then(|v| v.to_str().ok()),
            Some("tag-v020")
        );

        let qpack_raw = qpack_encode_headers(&[(":method", "GET"), (":path", "/vars")]);
        let qpack_dec = qpack_decode_headers(&qpack_raw)?;
        assert_eq!(
            qpack_dec,
            vec![
                (":method".to_owned(), "GET".to_owned()),
                (":path".to_owned(), "/vars".to_owned()),
            ]
        );
        let _ = ArcSwap::from_pointee(Http3CertStore::new());
    }

    // 7d. Plain HTTP (`$https` absent/empty) + verify `access_log` written lines
    {
        let r_plain = send_get(proc.listen_addr, "wire.example.test", "/vars", &[]).await?;
        assert_eq!(r_plain.status, 200);
        assert!(
            r_plain.headers.get("x-https").is_none_or(String::is_empty),
            "expected $https empty on plain HTTP, got {:?}",
            r_plain.headers.get("x-https")
        );
        assert_eq!(
            r_plain.headers.get("x-up-status").map(String::as_str),
            Some("200")
        );
        assert_eq!(
            r_plain.headers.get("x-up-hdr").map(String::as_str),
            Some("tag-v020")
        );

        // Wait up to 7s for async access_log flush before dropping `proc`.
        let deadline = Instant::now() + Duration::from_secs(7);
        let mut log_contents = String::new();
        while Instant::now() < deadline {
            if let Ok(text) = std::fs::read_to_string(&access_log_path)
                && text.contains("GET /vars HTTP/2.0")
                && text.contains("GET /vars HTTP/1.1")
                && text.contains(" https\n")
                && text.contains(" http\n")
            {
                log_contents = text;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        if log_contents.is_empty() {
            log_contents = std::fs::read_to_string(&access_log_path).unwrap_or_default();
        }
        drop(proc);
        assert!(
            log_contents.contains("\"GET /vars HTTP/") && log_contents.contains(" 200 200 "),
            "expected access_log with $status and $upstream_status, got: {log_contents:?}"
        );
        assert!(
            log_contents.contains(" https\n") && log_contents.contains(" http\n"),
            "expected both https and http records in access_log, got: {log_contents:?}"
        );
    }

    pp_task.abort();
    Ok(())
}
