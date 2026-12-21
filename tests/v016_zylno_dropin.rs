#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! Live end-to-end integration test suite for Nginora v0.1.6 Zylno drop-in parity
//! (`tests/v016_zylno_dropin.rs`).
//!
//! Covers:
//! 1. Empty `types { }` + `default_type "text/markdown; charset=utf-8";` static serving and
//!    `StaticFileCache` scope isolation across sibling locations (no duplicate `charset=`).
//! 2. Per-location `gzip off;`, inherited `gzip on;`, and `gzip_types` overrides.
//! 3. Real-time SSE with `chunked_transfer_encoding off;` + `proxy_buffering off;` + `send_timeout`
//!    (close-delimited HTTP/1.1 framing, zero-hold first chunk) vs sibling `chunked_transfer_encoding on;`.
//! 4. Streaming 2 MiB upload with `proxy_request_buffering off;`, suppression of body-bearing
//!    `proxy_next_upstream` retries when `proxy_request_buffering off;`, and per-location
//!    `client_body_timeout 200ms;` overriding `http { client_body_timeout 30s; }`.
//! 5. Per-location `send_timeout` compilation in `RuntimeSnapshot` (including `0s` clearing parent)
//!    and `NGN-E0103` `miette` rewrite auto-hint for `location ~ /\.(?!well-known)`.

use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use nginora_config::{CompileOptions, compile_from_str_with_options};
use nginora_conformance::{
    CaseRequest, RawHttpResponse, RunningNginoraProcess, allocate_ephemeral_loopback_addr,
    ensure_nginora_binary, send_raw_http1,
};
use nginora_proxy::RuntimeSnapshot;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

const IO_TIMEOUT: Duration = Duration::from_secs(5);

async fn send_req(
    addr: SocketAddr,
    method: &str,
    host: &str,
    uri: &str,
    headers: Vec<(&str, &str)>,
    body: Option<&str>,
) -> Result<RawHttpResponse, Box<dyn Error + Send + Sync>> {
    let mut hdr_map = BTreeMap::new();
    for (k, v) in headers {
        hdr_map.insert(k.to_owned(), v.to_owned());
    }
    let req = CaseRequest {
        method: method.to_owned(),
        host: Some(host.to_owned()),
        raw_uri: uri.to_owned(),
        http_version: Some("1.1".to_owned()),
        client_ip: None,
        headers: hdr_map,
        body: body.map(ToOwned::to_owned),
        tls_sni: None,
    };
    Ok(send_raw_http1(addr, &req, IO_TIMEOUT).await?)
}

fn header_ci<'a>(resp: &'a RawHttpResponse, name: &str) -> Option<&'a str> {
    resp.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

struct MockServer {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl MockServer {
    fn hit_count(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn read_http_head_and_body(
    sock: &mut TcpStream,
    timeout: Duration,
) -> Option<(String, Vec<(String, String)>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(8192);
    let mut tmp = [0_u8; 16 * 1024];
    let hdr_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        let n = tokio::time::timeout(timeout, sock.read(&mut tmp))
            .await
            .ok()?
            .ok()?;
        if n == 0 {
            return None;
        }
        if let Some(slice) = tmp.get(..n) {
            buf.extend_from_slice(slice);
        }
        if buf.len() > 64 * 1024 {
            return None;
        }
    };
    let head = String::from_utf8_lossy(buf.get(..hdr_end)?).into_owned();
    let mut lines = head.split("\r\n");
    let req_line = lines.next()?.to_owned();
    let mut headers = Vec::new();
    let mut content_len = 0_usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kt = k.trim().to_owned();
            let vt = v.trim().to_owned();
            if kt.eq_ignore_ascii_case("content-length") {
                content_len = vt.parse::<usize>().unwrap_or(0);
            }
            headers.push((kt, vt));
        }
    }
    let body_start = hdr_end.saturating_add(4);
    let mut body = buf.get(body_start..).unwrap_or(&[]).to_vec();
    while body.len() < content_len {
        let n = tokio::time::timeout(timeout, sock.read(&mut tmp))
            .await
            .ok()?
            .ok()?;
        if n == 0 {
            break;
        }
        if let Some(slice) = tmp.get(..n) {
            body.extend_from_slice(slice);
        }
    }
    Some((req_line, headers, body))
}

async fn spawn_mime_mock() -> Result<MockServer, Box<dyn Error + Send + Sync>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);
    let task = tokio::spawn(async move {
        let plain_body = "compressible-text-payload-".repeat(8);
        let json_body = format!(
            "{{\"data\":\"{}\"}}",
            "compressible-json-payload-".repeat(8)
        );
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let _ = sock.set_nodelay(true);
            hits_bg.fetch_add(1, Ordering::SeqCst);
            let pb = plain_body.clone();
            let jb = json_body.clone();
            tokio::spawn(async move {
                let Some((req_line, _, _)) = read_http_head_and_body(&mut sock, IO_TIMEOUT).await
                else {
                    return;
                };
                let (ct, body) = if req_line.contains("/json") {
                    ("application/json", jb.as_bytes())
                } else if req_line.contains("/custom") {
                    ("application/vnd.custom", pb.as_bytes())
                } else {
                    ("text/plain", pb.as_bytes())
                };
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(hdr.as_bytes()).await;
                let _ = sock.write_all(body).await;
                let _ = sock.flush().await;
            });
        }
    });
    Ok(MockServer { addr, hits, task })
}

async fn spawn_sse_mock() -> Result<MockServer, Box<dyn Error + Send + Sync>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let _ = sock.set_nodelay(true);
            hits_bg.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                if read_http_head_and_body(&mut sock, IO_TIMEOUT)
                    .await
                    .is_none()
                {
                    return;
                }
                let head = concat!(
                    "HTTP/1.1 200 OK\r\n",
                    "Content-Type: text/event-stream\r\n",
                    "Transfer-Encoding: chunked\r\n",
                    "Cache-Control: no-cache\r\n",
                    "Connection: close\r\n\r\n"
                );
                if sock.write_all(head.as_bytes()).await.is_err() {
                    return;
                }
                let ev1 = b"data: event-1\n\n";
                let c1 = format!("{:x}\r\n", ev1.len());
                if sock.write_all(c1.as_bytes()).await.is_err()
                    || sock.write_all(ev1).await.is_err()
                    || sock.write_all(b"\r\n").await.is_err()
                {
                    return;
                }
                let _ = sock.flush().await;

                tokio::time::sleep(Duration::from_millis(150)).await;

                let ev2 = b"data: event-2\n\n";
                let c2 = format!("{:x}\r\n", ev2.len());
                if sock.write_all(c2.as_bytes()).await.is_err()
                    || sock.write_all(ev2).await.is_err()
                    || sock.write_all(b"\r\n0\r\n\r\n").await.is_err()
                {
                    return;
                }
                let _ = sock.flush().await;
            });
        }
    });
    Ok(MockServer { addr, hits, task })
}

async fn spawn_upload_verifier_mock(
    expected_len: usize,
) -> Result<MockServer, Box<dyn Error + Send + Sync>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let _ = sock.set_nodelay(true);
            hits_bg.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let Some((_, _, body)) =
                    read_http_head_and_body(&mut sock, Duration::from_secs(15)).await
                else {
                    return;
                };
                let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
                for &b in &body {
                    hash ^= u64::from(b);
                    hash = hash.wrapping_mul(0x0100_0000_01b3);
                }
                let resp_body = format!(
                    "len={} expected={} fnv1a={hash:016x}",
                    body.len(),
                    expected_len
                );
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp_body.len()
                );
                let _ = sock.write_all(hdr.as_bytes()).await;
                let _ = sock.write_all(resp_body.as_bytes()).await;
                let _ = sock.flush().await;
            });
        }
    });
    Ok(MockServer { addr, hits, task })
}

async fn spawn_status_mock(
    status: u16,
    reason: &'static str,
    body: &'static str,
) -> Result<MockServer, Box<dyn Error + Send + Sync>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let _ = sock.set_nodelay(true);
            let h = Arc::clone(&hits_bg);
            tokio::spawn(async move {
                if read_http_head_and_body(&mut sock, IO_TIMEOUT)
                    .await
                    .is_none()
                {
                    return;
                }
                h.fetch_add(1, Ordering::SeqCst);
                let hdr = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(hdr.as_bytes()).await;
                let _ = sock.flush().await;
            });
        }
    });
    Ok(MockServer { addr, hits, task })
}

#[tokio::test]
async fn v016_empty_types_default_type_and_static_cache_isolation() -> TestResult {
    let bin = ensure_nginora_binary()?;
    let tmp = TempDir::new()?;
    let root = tmp.path().join("static_root");
    fs::create_dir_all(&root)?;
    fs::write(root.join("index.html"), "<h1>Hello</h1>")?;
    fs::write(root.join("notes.txt"), "plain notes")?;
    fs::write(root.join("readme.md"), "# Markdown")?;

    let addr = allocate_ephemeral_loopback_addr()?;
    let root_str = root.to_string_lossy().replace('\\', "/");
    let conf = format!(
        r#"
worker_processes 1;
events {{ worker_connections 256; }}
http {{
    charset utf-8;
    default_type text/plain;

    server {{
        listen {addr} default_server;
        server_name docs.test;

        location /docs/ {{
            alias "{root_str}/";
            types {{ }}
            default_type "text/markdown; charset=utf-8";
        }}

        location /web/ {{
            alias "{root_str}/";
        }}
    }}
}}
"#
    );

    let _proc =
        RunningNginoraProcess::start(&bin, "v016-mime-cache", &conf, addr, &BTreeMap::new())
            .await?;

    // Warm StaticFileCache via /web/index.html first
    let web_html_1 = send_req(addr, "GET", "docs.test", "/web/index.html", vec![], None).await?;
    assert_eq!(web_html_1.status, 200);
    let web_ct =
        header_ci(&web_html_1, "content-type").ok_or("missing /web/index.html content-type")?;
    assert!(
        web_ct.starts_with("text/html"),
        "expected /web/index.html to be text/html, got {web_ct:?}"
    );
    assert_eq!(
        web_ct.matches("charset=").count(),
        1,
        "unexpected charset count in {web_ct:?}"
    );

    // Every file under /docs/ MUST return exact `text/markdown; charset=utf-8` (no duplicate charset=)
    for path in ["/docs/index.html", "/docs/notes.txt", "/docs/readme.md"] {
        let resp = send_req(addr, "GET", "docs.test", path, vec![], None).await?;
        assert_eq!(resp.status, 200, "unexpected status for {path}");
        let ct = header_ci(&resp, "content-type").ok_or("missing /docs/* content-type")?;
        assert_eq!(
            ct, "text/markdown; charset=utf-8",
            "wrong content-type for {path}: {ct:?}"
        );
        assert_eq!(
            ct.to_ascii_lowercase().matches("charset=").count(),
            1,
            "duplicate charset= for {path}: {ct:?}"
        );
    }

    // Re-check /web/index.html after /docs/ populated its own cache entry
    let web_html_2 = send_req(addr, "GET", "docs.test", "/web/index.html", vec![], None).await?;
    assert_eq!(web_html_2.status, 200);
    let web_ct_2 =
        header_ci(&web_html_2, "content-type").ok_or("missing /web/index.html content-type (2)")?;
    assert!(
        web_ct_2.starts_with("text/html"),
        "cache leaked from /docs/ into /web/: {web_ct_2:?}"
    );

    // Reverse cache-warming order: warm /docs/notes.txt before /web/notes.txt
    let web_txt = send_req(addr, "GET", "docs.test", "/web/notes.txt", vec![], None).await?;
    assert_eq!(web_txt.status, 200);
    let web_txt_ct =
        header_ci(&web_txt, "content-type").ok_or("missing /web/notes.txt content-type")?;
    assert!(
        web_txt_ct.starts_with("text/plain"),
        "cache leaked from /docs/notes.txt into /web/notes.txt: {web_txt_ct:?}"
    );

    Ok(())
}

#[tokio::test]
async fn v016_per_location_gzip_and_gzip_types_overrides() -> TestResult {
    let bin = ensure_nginora_binary()?;
    let mock = spawn_mime_mock().await?;
    let addr = allocate_ephemeral_loopback_addr()?;
    let conf = format!(
        r#"
worker_processes 1;
events {{ worker_connections 256; }}
http {{
    gzip on;
    gzip_min_length 10;
    gzip_types text/plain application/json;

    server {{
        listen {addr} default_server;
        server_name gzip.test;

        location /compressed {{
            proxy_pass http://{up};
        }}

        location /uncompressed {{
            gzip off;
            proxy_pass http://{up};
        }}

        location /custom-types {{
            gzip_types application/vnd.custom;
            proxy_pass http://{up};
        }}
    }}
}}
"#,
        up = mock.addr
    );

    let _proc =
        RunningNginoraProcess::start(&bin, "v016-gzip-loc", &conf, addr, &BTreeMap::new()).await?;

    let accept_gzip = vec![("Accept-Encoding", "gzip")];

    // 1. /compressed inherits gzip on + text/plain
    let r_comp = send_req(
        addr,
        "GET",
        "gzip.test",
        "/compressed/txt",
        accept_gzip.clone(),
        None,
    )
    .await?;
    assert_eq!(r_comp.status, 200);
    assert_eq!(header_ci(&r_comp, "content-encoding"), Some("gzip"));
    assert_eq!(
        r_comp.body.get(..2),
        Some(&[0x1f_u8, 0x8b_u8][..]),
        "expected gzip magic header on /compressed"
    );

    // 2. /uncompressed sets gzip off
    let r_uncomp = send_req(
        addr,
        "GET",
        "gzip.test",
        "/uncompressed/txt",
        accept_gzip.clone(),
        None,
    )
    .await?;
    assert_eq!(r_uncomp.status, 200);
    assert_eq!(header_ci(&r_uncomp, "content-encoding"), None);
    assert_eq!(
        String::from_utf8_lossy(&r_uncomp.body),
        "compressible-text-payload-".repeat(8)
    );

    // 3. /custom-types compresses application/vnd.custom
    let r_custom_yes = send_req(
        addr,
        "GET",
        "gzip.test",
        "/custom-types/custom",
        accept_gzip.clone(),
        None,
    )
    .await?;
    assert_eq!(r_custom_yes.status, 200);
    assert_eq!(header_ci(&r_custom_yes, "content-encoding"), Some("gzip"));
    assert_eq!(
        r_custom_yes.body.get(..2),
        Some(&[0x1f_u8, 0x8b_u8][..]),
        "expected gzip magic header on /custom-types/custom"
    );

    // 4. /custom-types does NOT compress application/json
    let r_custom_no = send_req(
        addr,
        "GET",
        "gzip.test",
        "/custom-types/json",
        accept_gzip,
        None,
    )
    .await?;
    assert_eq!(r_custom_no.status, 200);
    assert_eq!(header_ci(&r_custom_no, "content-encoding"), None);
    let json_text = String::from_utf8_lossy(&r_custom_no.body);
    assert!(
        json_text.contains("compressible-json-payload-"),
        "expected uncompressed json payload, got {json_text:?}"
    );

    Ok(())
}

async fn raw_sse_exchange(
    addr: SocketAddr,
    path: &str,
) -> Result<(String, Vec<u8>, Vec<u8>, Duration), Box<dyn Error + Send + Sync>> {
    let mut sock = TcpStream::connect(addr).await?;
    sock.set_nodelay(true)?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: sse.test\r\nConnection: close\r\n\r\n");
    sock.write_all(req.as_bytes()).await?;
    sock.flush().await?;

    let mut raw = Vec::with_capacity(4096);
    let mut tmp = [0_u8; 4096];
    let mut first_event_at: Option<Instant> = None;

    let hdr_end = loop {
        if let Some(pos) = find_header_end(&raw) {
            break pos;
        }
        let n = tokio::time::timeout(IO_TIMEOUT, sock.read(&mut tmp)).await??;
        if n == 0 {
            return Err("unexpected EOF before response headers".into());
        }
        if let Some(slice) = tmp.get(..n) {
            raw.extend_from_slice(slice);
        }
    };

    let head = String::from_utf8_lossy(raw.get(..hdr_end).unwrap_or(&[])).into_owned();
    let body_start = hdr_end.saturating_add(4);
    let mut body = raw.get(body_start..).unwrap_or(&[]).to_vec();
    if body
        .windows(b"data: event-1\n\n".len())
        .any(|w| w == b"data: event-1\n\n")
    {
        first_event_at = Some(Instant::now());
    }

    let mut first_snapshot = if first_event_at.is_some() {
        body.clone()
    } else {
        Vec::new()
    };

    loop {
        let n = tokio::time::timeout(IO_TIMEOUT, sock.read(&mut tmp)).await??;
        if n == 0 {
            break;
        }
        if let Some(slice) = tmp.get(..n) {
            body.extend_from_slice(slice);
        }
        if first_event_at.is_none()
            && body
                .windows(b"data: event-1\n\n".len())
                .any(|w| w == b"data: event-1\n\n")
        {
            first_event_at = Some(Instant::now());
            first_snapshot = body.clone();
        }
    }
    let finished_at = Instant::now();
    let delta = first_event_at
        .map(|t1| finished_at.saturating_duration_since(t1))
        .unwrap_or(Duration::ZERO);
    Ok((head, first_snapshot, body, delta))
}

#[tokio::test]
async fn v016_sse_chunked_transfer_encoding_off_vs_on() -> TestResult {
    let bin = ensure_nginora_binary()?;
    let mock = spawn_sse_mock().await?;
    let addr = allocate_ephemeral_loopback_addr()?;
    let conf = format!(
        r#"
worker_processes 1;
events {{ worker_connections 256; }}
http {{
    server {{
        listen {addr} default_server;
        server_name sse.test;

        location /sse-raw {{
            chunked_transfer_encoding off;
            proxy_buffering off;
            send_timeout 10s;
            proxy_pass http://{up};
        }}

        location /sse-chunked {{
            chunked_transfer_encoding on;
            proxy_buffering off;
            send_timeout 10s;
            proxy_pass http://{up};
        }}
    }}
}}
"#,
        up = mock.addr
    );

    let _proc =
        RunningNginoraProcess::start(&bin, "v016-sse-cte", &conf, addr, &BTreeMap::new()).await?;

    // 1. chunked_transfer_encoding off -> no TE: chunked, Connection: close, zero-hold raw SSE
    let (head_raw, first_raw, full_raw, delta_raw) = raw_sse_exchange(addr, "/sse-raw").await?;
    let head_raw_lc = head_raw.to_ascii_lowercase();
    assert!(
        head_raw.starts_with("HTTP/1.1 200"),
        "expected 200 OK on /sse-raw, got {head_raw:?}"
    );
    assert!(
        !head_raw_lc.contains("transfer-encoding: chunked"),
        "expected NO Transfer-Encoding: chunked on /sse-raw, got:\n{head_raw}"
    );
    assert!(
        head_raw_lc.contains("connection: close"),
        "expected Connection: close on /sse-raw, got:\n{head_raw}"
    );
    assert!(
        delta_raw >= Duration::from_millis(80),
        "first SSE event did not arrive before second event (delta={delta_raw:?}, first={:?})",
        String::from_utf8_lossy(&first_raw)
    );
    assert_eq!(
        first_raw.as_slice(),
        b"data: event-1\n\n",
        "expected unframed first SSE event, got {:?}",
        String::from_utf8_lossy(&first_raw)
    );
    assert_eq!(
        full_raw.as_slice(),
        b"data: event-1\n\ndata: event-2\n\n",
        "expected raw close-delimited SSE body without chunk framing, got {:?}",
        String::from_utf8_lossy(&full_raw)
    );

    // 2. Sibling chunked_transfer_encoding on -> Transfer-Encoding: chunked IS present
    let (head_ch, _, full_ch, _) = raw_sse_exchange(addr, "/sse-chunked").await?;
    let head_ch_lc = head_ch.to_ascii_lowercase();
    assert!(
        head_ch.starts_with("HTTP/1.1 200"),
        "expected 200 OK on /sse-chunked, got {head_ch:?}"
    );
    assert!(
        head_ch_lc.contains("transfer-encoding: chunked"),
        "expected Transfer-Encoding: chunked on /sse-chunked, got:\n{head_ch}"
    );
    let ch_text = String::from_utf8_lossy(&full_ch);
    let ch_text_lc = ch_text.to_ascii_lowercase();
    assert!(
        ch_text_lc.contains("f\r\ndata: event-1\n\n\r\n")
            && ch_text_lc.contains("f\r\ndata: event-2\n\n\r\n"),
        "expected HTTP/1.1 hex chunk framing on /sse-chunked, got {ch_text:?}"
    );

    Ok(())
}

#[tokio::test]
async fn v016_streaming_upload_proxy_request_buffering_off_and_client_body_timeout() -> TestResult {
    let bin = ensure_nginora_binary()?;
    let payload_len = 2 * 1024 * 1024;
    let upload_mock = spawn_upload_verifier_mock(payload_len).await?;
    let fail_mock_1 = spawn_status_mock(502, "Bad Gateway", "bad-gw-1").await?;
    let fail_mock_2 = spawn_status_mock(502, "Bad Gateway", "bad-gw-2").await?;

    let addr = allocate_ephemeral_loopback_addr()?;
    let conf = format!(
        r#"
worker_processes 1;
events {{ worker_connections 256; }}
http {{
    client_body_timeout 30s;

    upstream failing_pool {{
        server {f1};
        server {f2};
    }}

    server {{
        listen {addr} default_server;
        server_name upload.test;

        location ~ ^/api/v1/files/upload/ {{
            proxy_request_buffering off;
            client_body_timeout 5s;
            client_max_body_size 52m;
            proxy_pass http://{up};
        }}

        location /no-retry-unbuffered {{
            proxy_request_buffering off;
            proxy_next_upstream error http_502;
            proxy_next_upstream_tries 2;
            proxy_pass http://failing_pool;
        }}

        location /slow-body {{
            proxy_request_buffering off;
            client_body_timeout 200ms;
            proxy_pass http://{up};
        }}
    }}
}}
"#,
        up = upload_mock.addr,
        f1 = fail_mock_1.addr,
        f2 = fail_mock_2.addr
    );

    let _proc =
        RunningNginoraProcess::start(&bin, "v016-upload-stream", &conf, addr, &BTreeMap::new())
            .await?;

    // A. Stream 2 MiB payload through proxy_request_buffering off; verify exact byte count & FNV-1a
    let mut payload = vec![0_u8; payload_len];
    let mut expected_hash: u64 = 0xcbf2_9ce4_8422_2325;
    for (idx, slot) in payload.iter_mut().enumerate() {
        let byte = ((idx.wrapping_mul(31).wrapping_add(17)) & 0xff) as u8;
        *slot = byte;
        expected_hash ^= u64::from(byte);
        expected_hash = expected_hash.wrapping_mul(0x0100_0000_01b3);
    }

    let mut sock = TcpStream::connect(addr).await?;
    sock.set_nodelay(true)?;
    let req_hdr = format!(
        "POST /api/v1/files/upload/blob.bin HTTP/1.1\r\nHost: upload.test\r\nContent-Type: application/octet-stream\r\nContent-Length: {payload_len}\r\nConnection: close\r\n\r\n"
    );
    sock.write_all(req_hdr.as_bytes()).await?;
    for chunk in payload.chunks(64 * 1024) {
        sock.write_all(chunk).await?;
    }
    sock.flush().await?;

    let mut resp_bytes = Vec::new();
    tokio::time::timeout(Duration::from_secs(15), sock.read_to_end(&mut resp_bytes)).await??;
    let resp_str = String::from_utf8_lossy(&resp_bytes);
    assert!(
        resp_str.starts_with("HTTP/1.1 200"),
        "expected 200 OK for 2 MiB streaming upload, got: {}",
        resp_str.chars().take(240).collect::<String>()
    );
    let expected_marker =
        format!("len={payload_len} expected={payload_len} fnv1a={expected_hash:016x}");
    assert!(
        resp_str.contains(&expected_marker),
        "upstream body mismatch: expected {expected_marker:?}, got {resp_str:?}"
    );

    // B. proxy_next_upstream http_502 MUST NOT retry a body-bearing request with proxy_request_buffering off
    let r_fail = send_req(
        addr,
        "POST",
        "upload.test",
        "/no-retry-unbuffered",
        vec![("Content-Type", "text/plain")],
        Some("non-empty-request-body"),
    )
    .await?;
    assert_eq!(r_fail.status, 502);
    let total_hits = fail_mock_1.hit_count() + fail_mock_2.hit_count();
    assert_eq!(
        total_hits, 1,
        "expected zero retries on body-bearing unbuffered POST, got {total_hits} upstream hits"
    );

    // C. Per-location client_body_timeout 200ms overrides http-level 30s on stalled body upload
    let started = Instant::now();
    let mut slow_sock = TcpStream::connect(addr).await?;
    slow_sock.set_nodelay(true)?;
    slow_sock
        .write_all(
            b"POST /slow-body HTTP/1.1\r\nHost: upload.test\r\nContent-Type: application/octet-stream\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n0123456789",
        )
        .await?;
    slow_sock.flush().await?;

    let mut slow_resp = Vec::new();
    let read_res = tokio::time::timeout(
        Duration::from_secs(4),
        slow_sock.read_to_end(&mut slow_resp),
    )
    .await;
    let elapsed = started.elapsed();
    assert!(
        read_res.is_ok(),
        "stalled upload was NOT timed out by per-location client_body_timeout 200ms (elapsed={elapsed:?})"
    );
    let slow_text = String::from_utf8_lossy(&slow_resp);
    assert!(
        slow_resp.is_empty()
            || slow_text.starts_with("HTTP/1.1 408")
            || slow_text.starts_with("HTTP/1.1 502")
            || slow_text.starts_with("HTTP/1.1 504"),
        "expected timeout/close response for stalled upload, got {slow_text:?}"
    );
    assert!(
        elapsed < Duration::from_secs(4),
        "per-location client_body_timeout 200ms took too long: {elapsed:?}"
    );

    Ok(())
}

#[test]
fn v016_send_timeout_compiled_in_snapshot_and_lookaround_ngn_e0103_hint() -> TestResult {
    let valid_conf = r#"
worker_processes 1;
events { worker_connections 256; }
http {
    send_timeout 45s;

    server {
        listen 127.0.0.1:8080 default_server;
        server_name timeout.test;
        send_timeout 15s;

        location /fast {
            send_timeout 5s;
            return 200 "fast";
        }

        location /unlimited {
            send_timeout 0s;
            return 200 "unlimited";
        }

        location /inherited {
            return 200 "inherited";
        }
    }
}
"#;

    let report = compile_from_str_with_options(valid_conf, &CompileOptions::default())
        .map_err(|f| f.render_miette())?;
    let snap = RuntimeSnapshot::bootstrap(1, report.output.config);
    assert_eq!(snap.send_timeout, Duration::from_secs(45));

    let fast_match = snap.explain_route("127.0.0.1:8080", "timeout.test", "/fast", "GET")?;
    let sid = fast_match.server_id.ok_or("missing server_id for /fast")?;
    let fast_lid = fast_match
        .location_id
        .ok_or("missing location_id for /fast")?;
    let srv_ext = snap.server_ext(sid).ok_or("missing CompiledServerExt")?;
    assert_eq!(srv_ext.send_timeout, Duration::from_secs(15));
    assert_eq!(
        srv_ext
            .route(fast_lid)
            .ok_or("missing route ext for /fast")?
            .send_timeout,
        Duration::from_secs(5)
    );

    let unlim_match = snap.explain_route("127.0.0.1:8080", "timeout.test", "/unlimited", "GET")?;
    let unlim_lid = unlim_match
        .location_id
        .ok_or("missing location_id for /unlimited")?;
    assert_eq!(
        srv_ext
            .route(unlim_lid)
            .ok_or("missing route ext for /unlimited")?
            .send_timeout,
        Duration::ZERO
    );

    let inh_match = snap.explain_route("127.0.0.1:8080", "timeout.test", "/inherited", "GET")?;
    let inh_lid = inh_match
        .location_id
        .ok_or("missing location_id for /inherited")?;
    assert_eq!(
        srv_ext
            .route(inh_lid)
            .ok_or("missing route ext for /inherited")?
            .send_timeout,
        Duration::from_secs(15)
    );

    // PCRE negative lookahead must emit NGN-E0103 with exact Nginx-precedence rewrite hint
    let bad_conf = r#"
worker_processes 1;
events { worker_connections 256; }
http {
    server {
        listen 127.0.0.1:8080;
        location ~ /\.(?!well-known) {
            deny all;
        }
    }
}
"#;
    let Err(fail) = compile_from_str_with_options(bad_conf, &CompileOptions::default()) else {
        return Err("expected NGN-E0103 compile error for negative lookahead".into());
    };
    let rendered = fail.render_miette();
    assert!(
        rendered.contains("NGN-E0103"),
        "expected NGN-E0103 in miette output:\n{rendered}"
    );
    assert!(
        rendered.contains("location ^~ /.well-known/"),
        "expected /.well-known/ rewrite hint in miette output:\n{rendered}"
    );
    assert!(
        rendered.contains("location ~ /\\."),
        "expected `location ~ /\\.` rewrite hint in miette output:\n{rendered}"
    );

    Ok(())
}
