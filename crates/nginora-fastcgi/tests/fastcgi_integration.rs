//! Unit and integration tests for `nginora-fastcgi` covering protocol framing, parameter
//! resolution, CGI header parsing, mock TCP/UDS FastCGI responders, streaming, and cross-thread
//! keepalive pooling (`FCGI_KEEP_CONN`).

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::{Bytes, BytesMut};
use nginora_config::{DurationSpec, FastCgiConfig};
use nginora_fastcgi::{
    AccelBuffering, AccelExpires, AsyncReadBody, BeginRequestBody, CgiHeaderParser,
    CompiledFastCgiConfig, DEFAULT_REQUEST_ID, EndRequestBody, FCGI_KEEP_CONN,
    FCGI_MAX_CONTENT_LEN, FastCgiClient, FastCgiEndpoint, FastCgiError, FastCgiNextUpstreamPolicy,
    FastCgiPool, FastCgiPoolConfig, FastCgiRequestMeta, FastCgiRequestOptions, HeaderParseStep,
    ProtocolStatus, RecordHeader, RecordType, Role, decode_name_value_pairs, encode_name_value,
    parse_cgi_headers, read_record, write_begin_request, write_empty_record, write_params_records,
    write_record, write_stream_records, write_stream_records_async,
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
#[cfg(unix)]
use tokio::net::UnixListener;
use tokio::sync::{Notify, mpsc};

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

// ============================================================================
// Mock FastCGI Responder Helpers (TCP & UDS)
// ============================================================================

#[derive(Debug, Clone)]
struct CapturedRequest {
    request_id: u16,
    role: Role,
    keep_conn: bool,
    params: HashMap<String, String>,
    stdin: Bytes,
    stdin_chunk_lens: Vec<usize>,
}

#[derive(Debug, Clone)]
struct MockReply {
    stdout_chunks: Vec<Bytes>,
    stderr: Bytes,
    app_status: u32,
    protocol_status: ProtocolStatus,
    delay_before_reply: Option<Duration>,
    close_after_reply: bool,
}

impl MockReply {
    fn ok_text(body: impl Into<String>) -> Self {
        let payload = format!("Content-Type: text/plain\r\n\r\n{}", body.into());
        Self {
            stdout_chunks: vec![Bytes::from(payload)],
            stderr: Bytes::new(),
            app_status: 0,
            protocol_status: ProtocolStatus::RequestComplete,
            delay_before_reply: None,
            close_after_reply: false,
        }
    }
}

async fn read_fcgi_request<S>(stream: &mut S) -> Result<Option<CapturedRequest>, FastCgiError>
where
    S: AsyncRead + Unpin,
{
    let first = match read_record(stream).await {
        Ok(rec) => rec,
        Err(FastCgiError::Protocol(msg)) if msg.contains("unexpected EOF") => return Ok(None),
        Err(FastCgiError::Io(err))
            if matches!(
                err.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
            ) =>
        {
            return Ok(None);
        }
        Err(err) => return Err(err),
    };

    if first.header.record_type != RecordType::BeginRequest {
        return Err(FastCgiError::Protocol(format!(
            "mock server expected BeginRequest, got {:?}",
            first.header.record_type
        )));
    }
    let begin = BeginRequestBody::decode(&first.content)?;
    let request_id = first.header.request_id;
    let keep_conn = (begin.flags & FCGI_KEEP_CONN) != 0;

    let mut params_raw = BytesMut::new();
    let mut stdin_raw = BytesMut::new();
    let mut stdin_chunk_lens = Vec::new();
    let mut params_done = false;
    let mut stdin_done = false;

    while !(params_done && stdin_done) {
        let rec = read_record(stream).await?;
        match rec.header.record_type {
            RecordType::Params => {
                if rec.content.is_empty() {
                    params_done = true;
                } else {
                    params_raw.extend_from_slice(&rec.content);
                }
            }
            RecordType::Stdin => {
                if rec.content.is_empty() {
                    stdin_done = true;
                } else {
                    stdin_chunk_lens.push(rec.content.len());
                    stdin_raw.extend_from_slice(&rec.content);
                }
            }
            other => {
                return Err(FastCgiError::Protocol(format!(
                    "mock server unexpected record {other:?}"
                )));
            }
        }
    }

    let pairs = decode_name_value_pairs(&params_raw)?;
    let mut params = HashMap::with_capacity(pairs.len());
    for (k, v) in pairs {
        params.insert(
            String::from_utf8_lossy(&k).into_owned(),
            String::from_utf8_lossy(&v).into_owned(),
        );
    }

    Ok(Some(CapturedRequest {
        request_id,
        role: begin.role,
        keep_conn,
        params,
        stdin: stdin_raw.freeze(),
        stdin_chunk_lens,
    }))
}

async fn write_fcgi_reply<S>(stream: &mut S, request_id: u16, reply: &MockReply) -> TestResult
where
    S: AsyncWrite + Unpin,
{
    if let Some(delay) = reply.delay_before_reply {
        tokio::time::sleep(delay).await;
    }

    let mut out = BytesMut::new();
    if !reply.stderr.is_empty() {
        write_stream_records(
            &mut out,
            RecordType::Stderr,
            request_id,
            &reply.stderr,
            true,
        );
    }
    for chunk in &reply.stdout_chunks {
        write_stream_records(&mut out, RecordType::Stdout, request_id, chunk, false);
    }
    if !reply.stdout_chunks.is_empty() {
        write_empty_record(&mut out, RecordType::Stdout, request_id);
    }
    let end = EndRequestBody {
        app_status: reply.app_status,
        protocol_status: reply.protocol_status,
    };
    write_record(&mut out, RecordType::EndRequest, request_id, &end.encode())?;
    stream.write_all(&out).await?;
    stream.flush().await?;
    Ok(())
}

async fn spawn_tcp_mock<F>(
    handler: F,
) -> Result<
    (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>),
    Box<dyn std::error::Error + Send + Sync>,
>
where
    F: Fn(CapturedRequest) -> MockReply + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?.to_string();
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_bg = Arc::clone(&accepts);
    let handler = Arc::new(handler);

    let task = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            accepts_bg.fetch_add(1, Ordering::SeqCst);
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                loop {
                    let req = match read_fcgi_request(&mut socket).await {
                        Ok(Some(r)) => r,
                        Ok(None) | Err(_) => break,
                    };
                    let req_id = req.request_id;
                    let keep_conn = req.keep_conn;
                    let reply = handler(req);
                    if write_fcgi_reply(&mut socket, req_id, &reply).await.is_err() {
                        break;
                    }
                    if !keep_conn || reply.close_after_reply {
                        break;
                    }
                }
            });
        }
    });

    Ok((addr, accepts, task))
}

#[cfg(unix)]
async fn spawn_uds_mock<F>(
    handler: F,
) -> Result<
    (
        std::path::PathBuf,
        Arc<AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ),
    Box<dyn std::error::Error + Send + Sync>,
>
where
    F: Fn(CapturedRequest) -> MockReply + Send + Sync + 'static,
{
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let sock_path = std::path::PathBuf::from(format!(
        "/tmp/nginora-fcgi-{}-{nonce}-{id}.sock",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&sock_path);

    let listener = UnixListener::bind(&sock_path)?;
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_bg = Arc::clone(&accepts);
    let handler = Arc::new(handler);

    let task = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            accepts_bg.fetch_add(1, Ordering::SeqCst);
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                loop {
                    let req = match read_fcgi_request(&mut socket).await {
                        Ok(Some(r)) => r,
                        Ok(None) | Err(_) => break,
                    };
                    let req_id = req.request_id;
                    let keep_conn = req.keep_conn;
                    let reply = handler(req);
                    if write_fcgi_reply(&mut socket, req_id, &reply).await.is_err() {
                        break;
                    }
                    if !keep_conn || reply.close_after_reply {
                        break;
                    }
                }
            });
        }
    });

    Ok((sock_path, accepts, task))
}

// ============================================================================
// 1. Protocol Framing & Name-Value Codec Tests
// ============================================================================

#[test]
fn protocol_header_begin_end_and_nv_roundtrip() -> TestResult {
    let mut buf = BytesMut::new();
    write_begin_request(&mut buf, 42, Role::Responder, true);
    let header = RecordHeader::decode(&buf)?;
    assert_eq!(header.version, 1);
    assert_eq!(header.record_type, RecordType::BeginRequest);
    assert_eq!(header.request_id, 42);
    assert_eq!(header.content_length, 8);

    let body_slice = buf.get(8..16).ok_or("missing begin body")?;
    let begin = BeginRequestBody::decode(body_slice)?;
    assert_eq!(begin.role, Role::Responder);
    assert_eq!(begin.flags, FCGI_KEEP_CONN);

    let end = EndRequestBody {
        app_status: 127,
        protocol_status: ProtocolStatus::RequestComplete,
    };
    let decoded_end = EndRequestBody::decode(&end.encode())?;
    assert_eq!(decoded_end, end);

    // Name-value encoding: test both 1-byte (<128) and 4-byte (>=128) lengths.
    let long_key = "X_LONG_KEY_".repeat(20); // 220 bytes (>= 128)
    let long_val = "v".repeat(300); // 300 bytes (>= 128)
    let mut nv = BytesMut::new();
    encode_name_value(b"REQUEST_METHOD", b"POST", &mut nv)?;
    encode_name_value(long_key.as_bytes(), long_val.as_bytes(), &mut nv)?;
    encode_name_value(b"EMPTY_VAL", b"", &mut nv)?;

    let decoded = decode_name_value_pairs(&nv)?;
    assert_eq!(decoded.len(), 3);
    assert_eq!(
        decoded.first(),
        Some(&(
            Bytes::from_static(b"REQUEST_METHOD"),
            Bytes::from_static(b"POST")
        ))
    );
    assert_eq!(
        decoded.get(1),
        Some(&(Bytes::from(long_key), Bytes::from(long_val)))
    );
    assert_eq!(
        decoded.get(2),
        Some(&(Bytes::from_static(b"EMPTY_VAL"), Bytes::new()))
    );
    Ok(())
}

#[test]
fn protocol_rejects_malformed_inputs_without_panicking() {
    // Truncated header
    assert!(matches!(
        RecordHeader::decode(&[1, 1, 0]),
        Err(FastCgiError::Protocol(_))
    ));
    // Unsupported protocol version
    assert!(matches!(
        RecordHeader::decode(&[2, 1, 0, 1, 0, 0, 0, 0]),
        Err(FastCgiError::Protocol(_))
    ));
    // Unknown record type
    assert!(matches!(
        RecordHeader::decode(&[1, 99, 0, 1, 0, 0, 0, 0]),
        Err(FastCgiError::Protocol(_))
    ));
    // Truncated BeginRequest / EndRequest bodies
    assert!(matches!(
        BeginRequestBody::decode(&[0, 1, 0]),
        Err(FastCgiError::Protocol(_))
    ));
    assert!(matches!(
        EndRequestBody::decode(&[0, 0, 0, 0]),
        Err(FastCgiError::Protocol(_))
    ));
    // Truncated 4-byte NV length
    assert!(matches!(
        decode_name_value_pairs(&[0x80, 0x00]),
        Err(FastCgiError::Protocol(_))
    ));
    // Truncated NV payload
    assert!(matches!(
        decode_name_value_pairs(&[5, 5, b'a', b'b']),
        Err(FastCgiError::Protocol(_))
    ));
}

#[test]
fn protocol_params_large_chunking_splits_at_65535() -> TestResult {
    let huge_val = "x".repeat(FCGI_MAX_CONTENT_LEN + 2048);
    let mut wire = BytesMut::new();
    write_params_records(
        &mut wire,
        DEFAULT_REQUEST_ID,
        [(b"BIG_PARAM".as_slice(), huge_val.as_bytes())],
    )?;

    // Decode back via cursor to verify chunked records + trailing empty terminator.
    let mut cursor = wire.as_ref();
    let mut record_count = 0usize;
    let mut reassembled = BytesMut::new();
    let mut saw_terminator = false;

    while !cursor.is_empty() {
        let hdr = RecordHeader::decode(cursor)?;
        assert_eq!(hdr.record_type, RecordType::Params);
        let payload_start = 8usize;
        let payload_end = payload_start + usize::from(hdr.content_length);
        let frame_end = payload_end + usize::from(hdr.padding_length);
        let payload = cursor
            .get(payload_start..payload_end)
            .ok_or("truncated frame payload")?;
        if payload.is_empty() {
            saw_terminator = true;
        } else {
            reassembled.extend_from_slice(payload);
        }
        cursor = cursor.get(frame_end..).ok_or("truncated frame padding")?;
        record_count += 1;
    }

    assert!(record_count >= 3);
    assert!(saw_terminator);
    let decoded = decode_name_value_pairs(&reassembled)?;
    assert_eq!(decoded.len(), 1);
    assert_eq!(decoded.first().map(|(_, v)| v.len()), Some(huge_val.len()));
    Ok(())
}

// ============================================================================
// 2. Parameter Resolution (`fastcgi_param`, `fastcgi_index`, `fastcgi_split_path_info`)
// ============================================================================

#[test]
fn params_resolution_index_split_path_and_headers() -> TestResult {
    let cfg = FastCgiConfig {
        pass: "127.0.0.1:9000".to_owned(),
        params: vec![
            (
                "SCRIPT_FILENAME".to_owned(),
                "$document_root$fastcgi_script_name".to_owned(),
            ),
            ("PATH_INFO".to_owned(), "$fastcgi_path_info".to_owned()),
            ("QUERY_STRING".to_owned(), "$query_string".to_owned()),
            (
                "CUSTOM_ESC".to_owned(),
                r"price=\$10-${custom_var}".to_owned(),
            ),
        ],
        index: Some("index.php".to_owned()),
        split_path_info: Some(r"^(.+?\.php)(/.*)$".to_owned()),
        read_timeout: Some(DurationSpec::from_secs(15)),
        send_timeout: Some(DurationSpec::from_secs(10)),
        keep_conn: true,
    };
    let compiled = CompiledFastCgiConfig::compile(&cfg)?;

    // Case A: URI with PATH_INFO matching split_path_info
    let mut extra = HashMap::new();
    extra.insert("custom_var".to_owned(), "ok".to_owned());

    let meta = FastCgiRequestMeta {
        method: "POST".to_owned(),
        uri: "/app/index.php/users/42".to_owned(),
        request_uri: "/app/index.php/users/42?page=2".to_owned(),
        query_string: "page=2".to_owned(),
        document_root: "/var/www/html".to_owned(),
        scheme: "https".to_owned(),
        server_name: "shop.example.com".to_owned(),
        server_port: 443,
        content_type: Some("application/json".to_owned()),
        content_length: Some(18),
        headers: vec![
            ("Host".to_owned(), "shop.example.com".to_owned()),
            ("X-Forwarded-For".to_owned(), "203.0.113.10".to_owned()),
            ("Cookie".to_owned(), "a=1".to_owned()),
            ("Cookie".to_owned(), "b=2".to_owned()),
        ],
        ..FastCgiRequestMeta::default()
    };

    let params: HashMap<String, String> = compiled
        .build_params(&meta, Some(&extra))
        .into_iter()
        .collect();

    assert_eq!(
        params.get("SCRIPT_FILENAME").map(String::as_str),
        Some("/var/www/html/app/index.php")
    );
    assert_eq!(
        params.get("PATH_INFO").map(String::as_str),
        Some("/users/42")
    );
    assert_eq!(
        params.get("QUERY_STRING").map(String::as_str),
        Some("page=2")
    );
    assert_eq!(
        params.get("REQUEST_METHOD").map(String::as_str),
        Some("POST")
    );
    assert_eq!(
        params.get("CONTENT_TYPE").map(String::as_str),
        Some("application/json")
    );
    assert_eq!(params.get("CONTENT_LENGTH").map(String::as_str), Some("18"));
    assert_eq!(params.get("HTTPS").map(String::as_str), Some("on"));
    assert_eq!(
        params.get("HTTP_HOST").map(String::as_str),
        Some("shop.example.com")
    );
    assert_eq!(
        params.get("HTTP_X_FORWARDED_FOR").map(String::as_str),
        Some("203.0.113.10")
    );
    assert_eq!(
        params.get("HTTP_COOKIE").map(String::as_str),
        Some("a=1; b=2")
    );
    assert_eq!(
        params.get("CUSTOM_ESC").map(String::as_str),
        Some("price=$10-ok")
    );

    // Case B: Trailing slash appends `fastcgi_index`
    let dir_split = compiled.resolve_script_and_path_info("/blog/");
    assert_eq!(dir_split.script_name, "/blog/index.php");
    assert_eq!(dir_split.path_info, "");

    Ok(())
}

#[test]
fn endpoint_and_regex_validation() -> TestResult {
    assert_eq!(
        FastCgiEndpoint::parse("127.0.0.1:9000")?,
        FastCgiEndpoint::Tcp("127.0.0.1:9000".to_owned())
    );
    assert_eq!(
        FastCgiEndpoint::parse("fastcgi://php-fpm:9000")?,
        FastCgiEndpoint::Tcp("php-fpm:9000".to_owned())
    );
    assert_eq!(
        FastCgiEndpoint::parse("unix:/run/php/php8.3-fpm.sock")?,
        FastCgiEndpoint::Unix(std::path::PathBuf::from("/run/php/php8.3-fpm.sock"))
    );
    assert_eq!(
        FastCgiEndpoint::parse("unix:///run/php/php8.3-fpm.sock")?,
        FastCgiEndpoint::Unix(std::path::PathBuf::from("/run/php/php8.3-fpm.sock"))
    );
    assert!(matches!(
        FastCgiEndpoint::parse(""),
        Err(FastCgiError::InvalidEndpoint(_))
    ));
    assert!(matches!(
        FastCgiEndpoint::parse("127.0.0.1"),
        Err(FastCgiError::InvalidEndpoint(_))
    ));

    let bad_cfg = FastCgiConfig {
        pass: "127.0.0.1:9000".to_owned(),
        split_path_info: Some("[unclosed".to_owned()),
        ..FastCgiConfig::default()
    };
    assert!(matches!(
        CompiledFastCgiConfig::compile(&bad_cfg),
        Err(FastCgiError::InvalidSplitPathInfo { .. })
    ));
    Ok(())
}

// ============================================================================
// 3. CGI Response Header & `Status:` Parser Tests
// ============================================================================

#[test]
fn cgi_header_parser_handles_status_location_multicookie_and_splits() -> TestResult {
    // Explicit Status + multiple Set-Cookie headers
    let head = parse_cgi_headers(
        b"Status: 404 Not Found\r\nContent-Type: text/html; charset=utf-8\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2",
    )?;
    assert_eq!(head.status, 404);
    assert_eq!(head.reason.as_deref(), Some("Not Found"));
    assert_eq!(head.headers.len(), 3);
    assert!(
        !head
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("status"))
    );

    // Implicit 302 redirect when Location is present without Status
    let redirect = parse_cgi_headers(b"Location: /login\r\nX-App: wp")?;
    assert_eq!(redirect.status, 302);

    // Incremental feeding split byte-by-byte across `\r\n\r\n`
    let raw = b"Status: 201 Created\r\nX-Test: ok\r\n\r\nhello-body";
    let mut parser = CgiHeaderParser::new(4096);
    let mut result = None;
    for chunk in raw.chunks(3) {
        match parser.feed(chunk)? {
            HeaderParseStep::Incomplete => {}
            HeaderParseStep::Complete { head, body_prefix } => {
                result = Some((head, body_prefix));
                break;
            }
        }
    }
    let (parsed_head, prefix) = result.ok_or("header parser did not complete")?;
    assert_eq!(parsed_head.status, 201);
    assert_eq!(parsed_head.reason.as_deref(), Some("Created"));
    assert!(!prefix.is_empty());

    // Invalid status rejected cleanly
    assert!(matches!(
        parse_cgi_headers(b"Status: 999 Bogus\r\nContent-Type: text/plain"),
        Err(FastCgiError::HeaderParse(_))
    ));
    // NUL byte rejected
    assert!(matches!(
        parse_cgi_headers(b"X-Bad: a\0b"),
        Err(FastCgiError::HeaderParse(_))
    ));
    // Oversized headers rejected
    let mut tiny_parser = CgiHeaderParser::new(16);
    assert!(matches!(
        tiny_parser.feed(b"X-Very-Long-Header: 1234567890"),
        Err(FastCgiError::HeaderParse(_))
    ));
    Ok(())
}

// ============================================================================
// 4. Mock TCP FastCGI Responder Tests (Buffered, Streaming, Large Payloads, Errors)
// ============================================================================

#[tokio::test]
async fn tcp_mock_roundtrip_large_stdin_stdout_stderr_and_status() -> TestResult {
    let (addr, accepts, server_task) = spawn_tcp_mock(|req| {
        assert_eq!(req.role, Role::Responder);
        let method = req.params.get("REQUEST_METHOD").cloned().unwrap_or_default();
        let script = req
            .params
            .get("SCRIPT_FILENAME")
            .cloned()
            .unwrap_or_default();
        let query = req.params.get("QUERY_STRING").cloned().unwrap_or_default();

        // Echo metadata + full STDIN payload back in two chunks (> 65535 bytes total).
        let header_part = format!(
            "Status: 201 Created\r\nContent-Type: application/octet-stream\r\nX-Script: {script}\r\nX-Method: {method}\r\nX-Query: {query}\r\n\r\n"
        );
        MockReply {
            stdout_chunks: vec![Bytes::from(header_part), req.stdin],
            stderr: Bytes::from_static(b"PHP Notice: test stderr line"),
            app_status: 0,
            protocol_status: ProtocolStatus::RequestComplete,
            delay_before_reply: None,
            close_after_reply: false,
        }
    })
    .await?;

    let cfg = CompiledFastCgiConfig::compile(&FastCgiConfig {
        pass: addr,
        params: vec![
            (
                "SCRIPT_FILENAME".to_owned(),
                "$document_root$fastcgi_script_name".to_owned(),
            ),
            ("QUERY_STRING".to_owned(), "$query_string".to_owned()),
            ("REQUEST_METHOD".to_owned(), "$request_method".to_owned()),
        ],
        index: Some("index.php".to_owned()),
        split_path_info: None,
        read_timeout: Some(DurationSpec::from_secs(5)),
        send_timeout: Some(DurationSpec::from_secs(5)),
        keep_conn: false,
    })?;

    // 100 KiB POST body exercises multi-record FCGI_STDIN and FCGI_STDOUT chunking (> 65535).
    let large_body: Vec<u8> = (0..100_000usize).map(|i| (i % 251) as u8).collect();
    let meta = FastCgiRequestMeta {
        method: "POST".to_owned(),
        uri: "/api/".to_owned(),
        request_uri: "/api/?debug=1".to_owned(),
        query_string: "debug=1".to_owned(),
        document_root: "/srv/www".to_owned(),
        content_type: Some("application/octet-stream".to_owned()),
        content_length: Some(large_body.len() as u64),
        ..FastCgiRequestMeta::default()
    };

    let client = FastCgiClient::default();
    let resp = client.execute(&cfg, &meta, None, &large_body).await?;

    assert_eq!(resp.status, 201);
    assert_eq!(resp.reason.as_deref(), Some("Created"));
    assert_eq!(resp.body.as_ref(), large_body.as_slice());
    assert_eq!(resp.stderr.as_ref(), b"PHP Notice: test stderr line");
    assert_eq!(resp.app_status, 0);
    assert_eq!(resp.protocol_status, ProtocolStatus::RequestComplete);
    assert!(
        resp.headers
            .iter()
            .any(|(k, v)| k == "X-Script" && v == "/srv/www/api/index.php")
    );
    assert!(
        resp.headers
            .iter()
            .any(|(k, v)| k == "X-Query" && v == "debug=1")
    );
    assert_eq!(accepts.load(Ordering::SeqCst), 1);
    // keep_conn = false => connection was not pooled
    assert_eq!(client.pool().idle_count(&cfg.endpoint).await, 0);
    assert_eq!(client.pool().stats().active_connections, 0);

    server_task.abort();
    Ok(())
}

#[tokio::test]
async fn tcp_mock_streaming_chunks_and_protocol_errors() -> TestResult {
    let (addr, _accepts, server_task) = spawn_tcp_mock(|req| {
        match req.params.get("QUERY_STRING").map(String::as_str) {
            Some("short") => {
                return MockReply {
                    stdout_chunks: vec![Bytes::from_static(
                        b"Content-Length: 5\r\nContent-Type: text/plain\r\n\r\nabc",
                    )],
                    stderr: Bytes::new(),
                    app_status: 0,
                    protocol_status: ProtocolStatus::RequestComplete,
                    delay_before_reply: None,
                    close_after_reply: false,
                };
            }
            Some("long") => {
                return MockReply {
                    stdout_chunks: vec![Bytes::from_static(
                        b"Content-Length: 2\r\nContent-Type: text/plain\r\n\r\nabc",
                    )],
                    stderr: Bytes::new(),
                    app_status: 0,
                    protocol_status: ProtocolStatus::RequestComplete,
                    delay_before_reply: None,
                    close_after_reply: false,
                };
            }
            _ => {}
        }
        if req.params.get("QUERY_STRING").map(String::as_str) == Some("overload") {
            return MockReply {
                stdout_chunks: Vec::new(),
                stderr: Bytes::new(),
                app_status: 1,
                protocol_status: ProtocolStatus::Overloaded,
                delay_before_reply: None,
                close_after_reply: true,
            };
        }
        if req.params.get("QUERY_STRING").map(String::as_str) == Some("slow") {
            return MockReply {
                stdout_chunks: vec![Bytes::from_static(b"Content-Type: text/plain\r\n\r\nlate")],
                stderr: Bytes::new(),
                app_status: 0,
                protocol_status: ProtocolStatus::RequestComplete,
                delay_before_reply: Some(Duration::from_millis(250)),
                close_after_reply: true,
            };
        }
        MockReply {
            stdout_chunks: vec![
                Bytes::from_static(
                    b"Status: 200 OK\r\nContent-Type: text/event-stream\r\n\r\nchunk-1;",
                ),
                Bytes::from_static(b"chunk-2;"),
                Bytes::from_static(b"chunk-3"),
            ],
            stderr: Bytes::new(),
            app_status: 0,
            protocol_status: ProtocolStatus::RequestComplete,
            delay_before_reply: None,
            close_after_reply: false,
        }
    })
    .await?;

    let client = FastCgiClient::default();
    let endpoint = FastCgiEndpoint::parse(&addr)?;

    // 1. Streaming response chunks
    let mut stream = client
        .execute_streaming_with_params(
            &endpoint,
            &[("QUERY_STRING".to_owned(), "stream".to_owned())],
            b"",
            FastCgiRequestOptions {
                keep_conn: true,
                ..FastCgiRequestOptions::default()
            },
        )
        .await?;
    assert_eq!(stream.head().status, 200);
    let mut collected = Vec::new();
    let mut chunks_seen = 0usize;
    while let Some(chunk) = stream.next_body_chunk().await? {
        collected.extend_from_slice(&chunk);
        chunks_seen += 1;
    }
    assert_eq!(chunks_seen, 3);
    assert_eq!(collected, b"chunk-1;chunk-2;chunk-3");
    assert_eq!(client.pool().idle_count(&endpoint).await, 1);

    for query in ["short", "long"] {
        let mismatch = client
            .execute_with_params(
                &endpoint,
                &[("QUERY_STRING".to_owned(), query.to_owned())],
                b"",
                FastCgiRequestOptions::default(),
            )
            .await;
        assert!(matches!(mismatch, Err(FastCgiError::Protocol(_))));
    }

    // 2. Backend overloaded -> 503 mapping
    let err = client
        .execute_with_params(
            &endpoint,
            &[("QUERY_STRING".to_owned(), "overload".to_owned())],
            b"",
            FastCgiRequestOptions::default(),
        )
        .await;
    assert!(matches!(err, Err(FastCgiError::BackendOverloaded)));
    if let Err(e) = err {
        assert_eq!(e.to_http_status(), 503);
    }

    // 3. Read timeout -> 504 mapping
    let timeout_err = client
        .execute_with_params(
            &endpoint,
            &[("QUERY_STRING".to_owned(), "slow".to_owned())],
            b"",
            FastCgiRequestOptions {
                read_timeout: Duration::from_millis(50),
                ..FastCgiRequestOptions::default()
            },
        )
        .await;
    assert!(matches!(timeout_err, Err(FastCgiError::ReadTimeout(_))));
    if let Err(e) = timeout_err {
        assert_eq!(e.to_http_status(), 504);
    }

    server_task.abort();
    Ok(())
}

// ============================================================================
// 5. Mock Unix Domain Socket (UDS) FastCGI Responder Test
// ============================================================================

#[cfg(unix)]
#[tokio::test]
async fn uds_mock_php_fpm_roundtrip_with_keepalive() -> TestResult {
    let (sock_path, accepts, server_task) = spawn_uds_mock(|req| {
        let script = req
            .params
            .get("SCRIPT_FILENAME")
            .cloned()
            .unwrap_or_default();
        let path_info = req.params.get("PATH_INFO").cloned().unwrap_or_default();
        MockReply::ok_text(format!("uds:{script}|{path_info}"))
    })
    .await?;

    let pass = format!("unix:{}", sock_path.display());
    let cfg = CompiledFastCgiConfig::compile(&FastCgiConfig {
        pass,
        params: vec![
            (
                "SCRIPT_FILENAME".to_owned(),
                "$document_root$fastcgi_script_name".to_owned(),
            ),
            ("PATH_INFO".to_owned(), "$fastcgi_path_info".to_owned()),
        ],
        index: Some("index.php".to_owned()),
        split_path_info: Some(r"^(.+?\.php)(/.*)$".to_owned()),
        read_timeout: Some(DurationSpec::from_secs(5)),
        send_timeout: Some(DurationSpec::from_secs(5)),
        keep_conn: true,
    })?;

    let client = FastCgiClient::default();
    let meta = FastCgiRequestMeta {
        method: "GET".to_owned(),
        uri: "/index.php/hello/world".to_owned(),
        request_uri: "/index.php/hello/world".to_owned(),
        document_root: "/var/www/site".to_owned(),
        ..FastCgiRequestMeta::default()
    };

    for _ in 0..3 {
        let resp = client.execute(&cfg, &meta, None, b"").await?;
        assert_eq!(resp.status, 200);
        assert_eq!(
            resp.body.as_ref(),
            b"uds:/var/www/site/index.php|/hello/world"
        );
    }

    // All 3 UDS requests reused a single persistent socket via FCGI_KEEP_CONN!
    assert_eq!(accepts.load(Ordering::SeqCst), 1);
    let stats = client.pool().stats();
    assert_eq!(stats.connections_created, 1);
    assert_eq!(stats.pool_hits, 2);
    assert_eq!(stats.active_connections, 0);
    assert_eq!(client.pool().idle_count(&cfg.endpoint).await, 1);

    server_task.abort();
    let _ = std::fs::remove_file(&sock_path);
    Ok(())
}

// ============================================================================
// 6. Cross-Thread Keepalive Pool & Stale Socket Recovery Tests
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cross_thread_keepalive_pool_and_stale_connection_retry() -> TestResult {
    // Part A: Cross-thread concurrent reuse with bounded max_idle_per_endpoint
    let req_counter = Arc::new(AtomicUsize::new(0));
    let req_counter_srv = Arc::clone(&req_counter);
    let (addr, accepts, server_task) = spawn_tcp_mock(move |req| {
        let n = req_counter_srv.fetch_add(1, Ordering::SeqCst);
        let id = req.params.get("X_REQ_ID").cloned().unwrap_or_default();
        MockReply::ok_text(format!("ok:{id}:{n}"))
    })
    .await?;

    let pool = FastCgiPool::new(FastCgiPoolConfig {
        max_idle_per_endpoint: 4,
        idle_timeout: Duration::from_secs(30),
        connect_timeout: Duration::from_secs(5),
        max_requests_per_conn: 100,
        max_active_per_endpoint: Some(64),
    });
    let client = FastCgiClient::new(pool);
    let endpoint = FastCgiEndpoint::parse(&addr)?;

    let mut handles = Vec::new();
    for i in 0..24usize {
        let c = client.clone();
        let ep = endpoint.clone();
        handles.push(tokio::spawn(async move {
            let resp = c
                .execute_with_params(
                    &ep,
                    &[("X_REQ_ID".to_owned(), i.to_string())],
                    b"",
                    FastCgiRequestOptions {
                        keep_conn: true,
                        ..FastCgiRequestOptions::default()
                    },
                )
                .await?;
            assert_eq!(resp.status, 200);
            let body_str = std::str::from_utf8(&resp.body)?;
            assert!(body_str.starts_with(&format!("ok:{i}:")));
            Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
        }));
    }

    for h in handles {
        h.await??;
    }

    let stats = client.pool().stats();
    assert_eq!(stats.active_connections, 0);
    assert!(client.pool().idle_count(&endpoint).await <= 4);
    // Subsequent sequential requests reuse pooled connections with 0 new accepts.
    let accepts_before = accepts.load(Ordering::SeqCst);
    for _ in 0..5 {
        let resp = client
            .execute_with_params(
                &endpoint,
                &[("X_REQ_ID".to_owned(), "seq".to_owned())],
                b"",
                FastCgiRequestOptions {
                    keep_conn: true,
                    ..FastCgiRequestOptions::default()
                },
            )
            .await?;
        assert_eq!(resp.status, 200);
    }
    assert_eq!(accepts.load(Ordering::SeqCst), accepts_before);
    server_task.abort();

    // Part B: Stale keepalive connection recovery (server closes connection after reply #1
    // despite FCGI_KEEP_CONN). Client transparently retries on a fresh socket!
    let (stale_addr, stale_accepts, stale_task) = spawn_tcp_mock(|_req| MockReply {
        stdout_chunks: vec![Bytes::from_static(
            b"Content-Type: text/plain\r\n\r\nrecovered",
        )],
        stderr: Bytes::new(),
        app_status: 0,
        protocol_status: ProtocolStatus::RequestComplete,
        delay_before_reply: None,
        close_after_reply: true,
    })
    .await?;

    let stale_client = FastCgiClient::default();
    let stale_ep = FastCgiEndpoint::parse(&stale_addr)?;
    let opts = FastCgiRequestOptions {
        keep_conn: true,
        ..FastCgiRequestOptions::default()
    };

    let r1 = stale_client
        .execute_with_params(&stale_ep, &[], b"", opts)
        .await?;
    assert_eq!(r1.body.as_ref(), b"recovered");

    // Yield briefly so the server's FIN reaches the client socket (or races with request #2).
    tokio::time::sleep(Duration::from_millis(20)).await;

    let r2 = stale_client
        .execute_with_params(&stale_ep, &[], b"", opts)
        .await?;
    assert_eq!(r2.body.as_ref(), b"recovered");
    assert_eq!(stale_accepts.load(Ordering::SeqCst), 2);
    assert_eq!(stale_client.pool().stats().active_connections, 0);

    stale_task.abort();
    Ok(())
}

// ============================================================================
// 7. Wave 2 Security Hardening Regression Tests (NGN-SEC-013, 022, 045, 068)
// ============================================================================

#[test]
fn sec_013_httpoxy_strips_proxy_header() -> TestResult {
    let cfg = CompiledFastCgiConfig::compile(&FastCgiConfig {
        pass: "127.0.0.1:9000".to_owned(),
        ..FastCgiConfig::default()
    })?;

    let meta = FastCgiRequestMeta {
        uri: "/index.php".to_owned(),
        request_uri: "/index.php".to_owned(),
        document_root: "/var/www/html".to_owned(),
        headers: vec![
            ("Host".to_owned(), "app.example.com".to_owned()),
            (
                "Proxy".to_owned(),
                "http://attacker.invalid:3128".to_owned(),
            ),
            (
                "PROXY".to_owned(),
                "http://attacker2.invalid:8080".to_owned(),
            ),
            ("X-Forwarded-For".to_owned(), "198.51.100.7".to_owned()),
        ],
        ..FastCgiRequestMeta::default()
    };

    let built = cfg.build_params(&meta, None);
    assert!(
        !built
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("HTTP_PROXY")),
        "untrusted Proxy header must never produce HTTP_PROXY"
    );
    assert!(
        built
            .iter()
            .any(|(k, v)| k == "HTTP_X_FORWARDED_FOR" && v == "198.51.100.7")
    );

    let validated = cfg.try_build_params(&meta, None)?;
    assert!(
        !validated
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("HTTP_PROXY"))
    );
    Ok(())
}

#[test]
fn sec_022_cgi_headers_reject_smuggling_and_strip_hop_by_hop() -> TestResult {
    // Bare CR inside header value
    assert!(matches!(
        parse_cgi_headers(b"Content-Type: text/plain\rX-Injected: 1"),
        Err(FastCgiError::HeaderParse(_))
    ));
    // Bare CR inside Status reason
    assert!(matches!(
        parse_cgi_headers(b"Status: 200 OK\rInjected\r\nContent-Type: text/plain"),
        Err(FastCgiError::HeaderParse(_))
    ));
    // ASCII control characters (0x0b VT, 0x0c FF, 0x7f DEL, 0x01 SOH)
    assert!(matches!(
        parse_cgi_headers(b"X-Test: \x0bfoo"),
        Err(FastCgiError::HeaderParse(_))
    ));
    assert!(matches!(
        parse_cgi_headers(b"X-Test: foo\x7fbar"),
        Err(FastCgiError::HeaderParse(_))
    ));
    assert!(matches!(
        parse_cgi_headers(b"X-Test: \x01bad"),
        Err(FastCgiError::HeaderParse(_))
    ));
    // Whitespace before ':' (RFC 9112 §5.1)
    assert!(matches!(
        parse_cgi_headers(b"Content-Type : text/plain"),
        Err(FastCgiError::HeaderParse(_))
    ));
    assert!(matches!(
        parse_cgi_headers(b" Content-Type: text/plain"),
        Err(FastCgiError::HeaderParse(_))
    ));
    // Duplicate Status header
    assert!(matches!(
        parse_cgi_headers(b"Status: 200 OK\r\nStatus: 403 Forbidden\r\nContent-Type: text/plain"),
        Err(FastCgiError::HeaderParse(_))
    ));
    // Conflicting Content-Length headers
    assert!(matches!(
        parse_cgi_headers(b"Content-Length: 10\r\nContent-Length: 20"),
        Err(FastCgiError::HeaderParse(_))
    ));
    // Malformed Content-Length header
    assert!(matches!(
        parse_cgi_headers(b"Content-Length: 10, 10"),
        Err(FastCgiError::HeaderParse(_))
    ));
    // Identical duplicate Content-Length is deduplicated cleanly
    let dedup =
        parse_cgi_headers(b"Content-Length: 42\r\nContent-Length: 42\r\nContent-Type: text/plain")?;
    assert_eq!(
        dedup
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .count(),
        1
    );

    // Hop-by-hop framing headers + Connection-nominated headers are stripped
    let stripped = parse_cgi_headers(
        b"Status: 200 OK\r\n\
          Content-Type: application/json\r\n\
          Transfer-Encoding: chunked\r\n\
          Connection: keep-alive, X-Hop-Secret\r\n\
          Keep-Alive: timeout=5\r\n\
          Upgrade: websocket\r\n\
          TE: trailers\r\n\
          Trailer: X-Checksum\r\n\
          Proxy-Connection: keep-alive\r\n\
          X-Hop-Secret: leaked\r\n\
          X-App-Safe: yes",
    )?;
    assert_eq!(stripped.status, 200);
    let names: Vec<String> = stripped
        .headers
        .iter()
        .map(|(k, _)| k.to_ascii_lowercase())
        .collect();
    assert_eq!(names, vec!["content-type", "x-app-safe"]);
    Ok(())
}

#[test]
fn sec_045_rejects_nul_and_traversal_and_preserves_ipv6_host() -> TestResult {
    // encode_name_value rejects NUL in name or value
    let mut dst = BytesMut::new();
    let err_name = encode_name_value(b"BAD\0NAME", b"ok", &mut dst);
    assert!(matches!(err_name, Err(FastCgiError::InvalidParam(_))));
    if let Err(e) = err_name {
        assert_eq!(e.to_http_status(), 400);
    }
    let err_val = encode_name_value(b"SCRIPT_FILENAME", b"/var/www/a.php\0.jpg", &mut dst);
    assert!(matches!(err_val, Err(FastCgiError::InvalidParam(_))));

    let cfg = CompiledFastCgiConfig::compile(&FastCgiConfig {
        pass: "127.0.0.1:9000".to_owned(),
        params: vec![
            ("HOST_VAR".to_owned(), "$host".to_owned()),
            (
                "SCRIPT_FILENAME".to_owned(),
                "$document_root$fastcgi_script_name".to_owned(),
            ),
        ],
        ..FastCgiConfig::default()
    })?;

    // Traversal `..` rejected in try_build_params
    let traversal_meta = FastCgiRequestMeta {
        uri: "/app/../../etc/passwd".to_owned(),
        request_uri: "/app/../../etc/passwd".to_owned(),
        document_root: "/var/www/html".to_owned(),
        ..FastCgiRequestMeta::default()
    };
    assert!(matches!(
        cfg.try_build_params(&traversal_meta, None),
        Err(FastCgiError::InvalidParam(_))
    ));

    // Backslash traversal also rejected
    let backslash_traversal = FastCgiRequestMeta {
        uri: r"/app/..\secret.php".to_owned(),
        request_uri: r"/app/..\secret.php".to_owned(),
        document_root: "/var/www/html".to_owned(),
        ..FastCgiRequestMeta::default()
    };
    assert!(matches!(
        cfg.try_build_params(&backslash_traversal, None),
        Err(FastCgiError::InvalidParam(_))
    ));

    // NUL byte in URI or header rejected
    let nul_meta = FastCgiRequestMeta {
        uri: "/index.php\0.png".to_owned(),
        request_uri: "/index.php".to_owned(),
        document_root: "/var/www/html".to_owned(),
        ..FastCgiRequestMeta::default()
    };
    assert!(matches!(
        cfg.try_build_params(&nul_meta, None),
        Err(FastCgiError::InvalidParam(_))
    ));

    let nul_header_meta = FastCgiRequestMeta {
        uri: "/index.php".to_owned(),
        request_uri: "/index.php".to_owned(),
        document_root: "/var/www/html".to_owned(),
        headers: vec![("X-Custom".to_owned(), "abc\0def".to_owned())],
        ..FastCgiRequestMeta::default()
    };
    assert!(matches!(
        cfg.try_build_params(&nul_header_meta, None),
        Err(FastCgiError::InvalidParam(_))
    ));

    // Bracket-aware IPv6 `$host` resolution (`[::1]:8080` -> `[::1]`)
    let ipv6_meta = FastCgiRequestMeta {
        uri: "/index.php".to_owned(),
        request_uri: "/index.php".to_owned(),
        document_root: "/var/www/html".to_owned(),
        headers: vec![("Host".to_owned(), "[::1]:8080".to_owned())],
        ..FastCgiRequestMeta::default()
    };
    let ipv6_params: HashMap<String, String> = cfg
        .try_build_params(&ipv6_meta, None)?
        .into_iter()
        .collect();
    assert_eq!(
        ipv6_params.get("HOST_VAR").map(String::as_str),
        Some("[::1]")
    );

    let ipv6_upper_meta = FastCgiRequestMeta {
        uri: "/index.php".to_owned(),
        request_uri: "/index.php".to_owned(),
        document_root: "/var/www/html".to_owned(),
        headers: vec![("Host".to_owned(), "[2001:DB8::1]:443".to_owned())],
        ..FastCgiRequestMeta::default()
    };
    let ipv6_upper_params: HashMap<String, String> = cfg
        .try_build_params(&ipv6_upper_meta, None)?
        .into_iter()
        .collect();
    assert_eq!(
        ipv6_upper_params.get("HOST_VAR").map(String::as_str),
        Some("[2001:db8::1]")
    );

    Ok(())
}

#[tokio::test]
async fn sec_068_streams_large_stdin_chunks_and_caps_active_connections() -> TestResult {
    // Part A: Stream > 128 KiB body in <= 65,535-byte FCGI_STDIN records
    let recorded_chunks = Arc::new(tokio::sync::Mutex::new(Vec::<usize>::new()));
    let recorded_bg = Arc::clone(&recorded_chunks);
    let (addr, _accepts, server_task) = spawn_tcp_mock(move |req| {
        if let Ok(mut guard) = recorded_bg.try_lock() {
            guard.extend_from_slice(&req.stdin_chunk_lens);
        }
        let header = format!(
            "Status: 200 OK\r\nContent-Type: application/octet-stream\r\nX-Stdin-Chunks: {}\r\n\r\n",
            req.stdin_chunk_lens.len()
        );
        MockReply {
            stdout_chunks: vec![Bytes::from(header), req.stdin],
            stderr: Bytes::new(),
            app_status: 0,
            protocol_status: ProtocolStatus::RequestComplete,
            delay_before_reply: None,
            close_after_reply: false,
        }
    })
    .await?;

    let payload: Vec<u8> = (0..150_000usize).map(|i| (i % 251) as u8).collect();
    let client = FastCgiClient::default();
    let ep = FastCgiEndpoint::parse(&addr)?;
    let resp = client
        .execute_with_params(
            &ep,
            &[("REQUEST_METHOD".to_owned(), "POST".to_owned())],
            &payload,
            FastCgiRequestOptions::default(),
        )
        .await?;

    assert_eq!(resp.status, 200);
    assert_eq!(resp.body.as_ref(), payload.as_slice());
    let chunks = recorded_chunks.lock().await;
    assert_eq!(chunks.len(), 3);
    assert!(chunks.iter().all(|&len| len <= FCGI_MAX_CONTENT_LEN));
    assert_eq!(chunks.first().copied(), Some(FCGI_MAX_CONTENT_LEN));
    assert_eq!(chunks.get(1).copied(), Some(FCGI_MAX_CONTENT_LEN));
    assert_eq!(
        chunks.get(2).copied(),
        Some(150_000 - 2 * FCGI_MAX_CONTENT_LEN)
    );
    drop(chunks);
    server_task.abort();

    // Part B: Verify `max_active_per_endpoint` semaphore cap returns PoolOverloaded (503)
    let (slow_addr, _slow_accepts, slow_task) = spawn_tcp_mock(|_req| MockReply {
        stdout_chunks: vec![Bytes::from_static(
            b"Content-Type: text/plain\r\n\r\nslow-ok",
        )],
        stderr: Bytes::new(),
        app_status: 0,
        protocol_status: ProtocolStatus::RequestComplete,
        delay_before_reply: Some(Duration::from_millis(120)),
        close_after_reply: false,
    })
    .await?;

    let capped_pool =
        FastCgiPool::new(FastCgiPoolConfig::default().with_max_active_per_endpoint(Some(2)));
    let capped_client = FastCgiClient::new(capped_pool);
    let slow_ep = FastCgiEndpoint::parse(&slow_addr)?;

    let c1 = capped_client.clone();
    let ep1 = slow_ep.clone();
    let t1 = tokio::spawn(async move {
        c1.execute_with_params(&ep1, &[], b"", FastCgiRequestOptions::default())
            .await
    });

    let c2 = capped_client.clone();
    let ep2 = slow_ep.clone();
    let t2 = tokio::spawn(async move {
        c2.execute_with_params(&ep2, &[], b"", FastCgiRequestOptions::default())
            .await
    });

    // Wait briefly until both permits are checked out.
    tokio::time::sleep(Duration::from_millis(25)).await;
    assert_eq!(capped_client.pool().stats().active_connections, 2);

    // 3rd concurrent request fails fast with PoolOverloaded -> HTTP 503.
    let overflow = capped_client
        .execute_with_params(&slow_ep, &[], b"", FastCgiRequestOptions::default())
        .await;
    assert!(matches!(
        overflow,
        Err(FastCgiError::PoolOverloaded { limit: 2 })
    ));
    if let Err(e) = overflow {
        assert_eq!(e.to_http_status(), 503);
    }

    // Both in-flight requests finish cleanly and release permits.
    assert_eq!(t1.await??.status, 200);
    assert_eq!(t2.await??.status, 200);
    assert_eq!(capped_client.pool().stats().active_connections, 0);

    // Subsequent request succeeds immediately once permits are released.
    let after = capped_client
        .execute_with_params(&slow_ep, &[], b"", FastCgiRequestOptions::default())
        .await?;
    assert_eq!(after.status, 200);
    assert_eq!(capped_client.pool().stats().active_connections, 0);

    slow_task.abort();
    Ok(())
}

#[tokio::test]
async fn x_accel_control_headers_and_status_parsing() -> TestResult {
    let head = parse_cgi_headers(
        b"Status: 200 OK\r\n\
          X-Accel-Redirect: /protected/archive.tar.gz?token=abc\r\n\
          X-Accel-Buffering: no\r\n\
          X-Accel-Expires: 300\r\n\
          Content-Type: application/octet-stream\r\n\
          Set-Cookie: a=1",
    )?;
    assert_eq!(head.status, 200);
    assert_eq!(head.reason.as_deref(), Some("OK"));
    assert_eq!(
        head.x_accel_redirect.as_deref(),
        Some("/protected/archive.tar.gz?token=abc")
    );
    assert_eq!(head.x_accel_buffering, Some(AccelBuffering::No));
    assert_eq!(head.x_accel_expires, Some(AccelExpires::Seconds(300)));
    assert_eq!(
        head.headers,
        vec![
            (
                "Content-Type".to_owned(),
                "application/octet-stream".to_owned()
            ),
            ("Set-Cookie".to_owned(), "a=1".to_owned()),
        ]
    );

    let head_yes_off = parse_cgi_headers(
        b"X-Accel-Buffering: YES\r\nX-Accel-Expires: OFF\r\nContent-Type: text/plain",
    )?;
    assert_eq!(head_yes_off.status, 200);
    assert_eq!(head_yes_off.x_accel_buffering, Some(AccelBuffering::Yes));
    assert_eq!(head_yes_off.x_accel_expires, Some(AccelExpires::Off));

    let head_epoch = parse_cgi_headers(
        b"Status: 206 Partial Content\r\n\
          X-Accel-Expires: @1735689600\r\n\
          X-Accel-Buffering: invalid-value\r\n\
          Content-Type: video/mp4",
    )?;
    assert_eq!(head_epoch.status, 206);
    assert_eq!(head_epoch.x_accel_buffering, None);
    assert_eq!(
        head_epoch.x_accel_expires,
        Some(AccelExpires::AtEpoch(1_735_689_600))
    );

    let head_invalid_expires =
        parse_cgi_headers(b"X-Accel-Expires: -10\r\nContent-Type: text/plain")?;
    assert_eq!(head_invalid_expires.x_accel_expires, None);

    // Verify end-to-end through an in-process mock FastCGI server
    let (addr, _accepts, server_task) = spawn_tcp_mock(|_req| MockReply {
        stdout_chunks: vec![Bytes::from_static(
            b"Status: 200 OK\r\n\
              X-Accel-Redirect: /internal/private-report.pdf\r\n\
              X-Accel-Buffering: no\r\n\
              X-Accel-Expires: @1800000000\r\n\
              Content-Type: application/pdf\r\n\r\n",
        )],
        stderr: Bytes::new(),
        app_status: 0,
        protocol_status: ProtocolStatus::RequestComplete,
        delay_before_reply: None,
        close_after_reply: false,
    })
    .await?;

    let client = FastCgiClient::default();
    let ep = FastCgiEndpoint::parse(&addr)?;
    let resp = client
        .execute_with_params(&ep, &[], b"", FastCgiRequestOptions::default())
        .await?;
    assert_eq!(resp.status, 200);
    assert_eq!(
        resp.x_accel_redirect.as_deref(),
        Some("/internal/private-report.pdf")
    );
    assert_eq!(resp.x_accel_buffering, Some(AccelBuffering::No));
    assert_eq!(
        resp.x_accel_expires,
        Some(AccelExpires::AtEpoch(1_800_000_000))
    );
    assert_eq!(
        resp.headers,
        vec![("Content-Type".to_owned(), "application/pdf".to_owned())]
    );

    server_task.abort();
    Ok(())
}

#[tokio::test]
async fn streaming_body_multi_megabyte_stdin_and_full_duplex_echo() -> TestResult {
    // Full-duplex streaming mock FastCGI server:
    // - Reads BeginRequest + Params
    // - Immediately sends response headers (with X-Accel-Buffering: no) BEFORE STDIN finishes
    // - Echoes every incoming FCGI_STDIN chunk back immediately as FCGI_STDOUT
    // - Loops on the same TCP connection when FCGI_KEEP_CONN is set
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?.to_string();
    let recorded_stdin_lens = Arc::new(tokio::sync::Mutex::new(Vec::<usize>::new()));
    let recorded_bg = Arc::clone(&recorded_stdin_lens);

    let server_task = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let recorded_bg = Arc::clone(&recorded_bg);
            tokio::spawn(async move {
                loop {
                    let first = match read_record(&mut socket).await {
                        Ok(r) => r,
                        Err(_) => break,
                    };
                    if first.header.record_type != RecordType::BeginRequest {
                        break;
                    }
                    let Ok(begin) = BeginRequestBody::decode(&first.content) else {
                        break;
                    };
                    let req_id = first.header.request_id;
                    let keep_conn = (begin.flags & FCGI_KEEP_CONN) != 0;

                    loop {
                        let Ok(rec) = read_record(&mut socket).await else {
                            return;
                        };
                        if rec.header.record_type == RecordType::Params && rec.content.is_empty() {
                            break;
                        }
                    }

                    // Send response headers immediately (full duplex before STDIN EOF!).
                    let mut head_buf = BytesMut::new();
                    write_stream_records(
                        &mut head_buf,
                        RecordType::Stdout,
                        req_id,
                        b"Status: 200 OK\r\nX-Accel-Buffering: no\r\nContent-Type: application/octet-stream\r\n\r\n",
                        false,
                    );
                    if socket.write_all(&head_buf).await.is_err() {
                        break;
                    }

                    loop {
                        let Ok(rec) = read_record(&mut socket).await else {
                            return;
                        };
                        if rec.header.record_type != RecordType::Stdin {
                            return;
                        }
                        if rec.content.is_empty() {
                            break;
                        }
                        recorded_bg.lock().await.push(rec.content.len());
                        if write_stream_records_async(
                            &mut socket,
                            RecordType::Stdout,
                            req_id,
                            &rec.content,
                            false,
                        )
                        .await
                        .is_err()
                        {
                            return;
                        }
                    }

                    let mut tail = BytesMut::new();
                    write_empty_record(&mut tail, RecordType::Stdout, req_id);
                    let end = EndRequestBody {
                        app_status: 0,
                        protocol_status: ProtocolStatus::RequestComplete,
                    };
                    if write_record(&mut tail, RecordType::EndRequest, req_id, &end.encode())
                        .is_err()
                    {
                        break;
                    }
                    if socket.write_all(&tail).await.is_err() || socket.flush().await.is_err() {
                        break;
                    }
                    if !keep_conn {
                        break;
                    }
                }
            });
        }
    });

    // ~3.66 MiB upload streamed through a small 4-slot bounded mpsc channel (chunks > 65,535 bytes)
    let chunk_count = 48usize;
    let chunk_size = 80_000usize;
    let total_bytes = chunk_count * chunk_size;

    let (tx, rx) = mpsc::channel::<Result<Bytes, FastCgiError>>(4);
    let producer = tokio::spawn(async move {
        for idx in 0..chunk_count {
            let fill = ((idx * 37) % 251) as u8;
            let chunk = Bytes::from(vec![fill; chunk_size]);
            if tx.send(Ok(chunk)).await.is_err() {
                break;
            }
        }
    });

    let cfg = CompiledFastCgiConfig::compile(&FastCgiConfig {
        pass: addr.clone(),
        keep_conn: true,
        ..FastCgiConfig::default()
    })?;
    let meta = FastCgiRequestMeta {
        method: "POST".to_owned(),
        uri: "/upload.php".to_owned(),
        request_uri: "/upload.php".to_owned(),
        document_root: "/var/www/html".to_owned(),
        content_length: None,
        ..FastCgiRequestMeta::default()
    };

    let client = FastCgiClient::default();
    let mut stream = client.execute_streaming_body(&cfg, &meta, None, rx).await?;
    assert_eq!(stream.status(), 200);
    assert_eq!(stream.x_accel_buffering(), Some(AccelBuffering::No));

    let mut received = Vec::with_capacity(total_bytes);
    while let Some(chunk) = stream.next_body_chunk().await? {
        received.extend_from_slice(&chunk);
    }
    producer.await?;

    assert_eq!(received.len(), total_bytes);
    for idx in 0..chunk_count {
        let expected_fill = ((idx * 37) % 251) as u8;
        let start = idx * chunk_size;
        let slice = received
            .get(start..start + chunk_size)
            .ok_or("missing echoed chunk slice")?;
        assert!(slice.iter().all(|&b| b == expected_fill));
    }

    let stdin_lens = recorded_stdin_lens.lock().await;
    assert_eq!(stdin_lens.len(), chunk_count * 2);
    assert!(stdin_lens.iter().all(|&len| len <= FCGI_MAX_CONTENT_LEN));
    assert_eq!(stdin_lens.first().copied(), Some(FCGI_MAX_CONTENT_LEN));
    assert_eq!(
        stdin_lens.get(1).copied(),
        Some(chunk_size - FCGI_MAX_CONTENT_LEN)
    );
    drop(stdin_lens);

    // Connection was reunited and returned cleanly to the keepalive pool for reuse!
    let stats_after_first = client.pool().stats();
    assert_eq!(stats_after_first.connections_returned, 1);
    assert_eq!(stats_after_first.active_connections, 0);

    let (tx2, rx2) = mpsc::channel::<Bytes>(1);
    drop(tx2);
    let mut stream2 = client
        .execute_streaming_body(&cfg, &meta, None, rx2)
        .await?;
    assert_eq!(stream2.status(), 200);
    assert!(stream2.next_body_chunk().await?.is_none());
    assert_eq!(client.pool().stats().pool_hits, 1);
    assert_eq!(client.pool().stats().connections_returned, 2);

    server_task.abort();
    Ok(())
}

#[tokio::test]
async fn streaming_body_async_read_adapter_multi_megabyte() -> TestResult {
    let (addr, _accepts, server_task) = spawn_tcp_mock(|req| {
        assert!(
            req.stdin_chunk_lens
                .iter()
                .all(|&len| len <= FCGI_MAX_CONTENT_LEN)
        );
        let header = format!(
            "Status: 201 Created\r\nX-Total-Stdin: {}\r\nContent-Type: application/octet-stream\r\n\r\n",
            req.stdin.len()
        );
        MockReply {
            stdout_chunks: vec![Bytes::from(header), req.stdin],
            stderr: Bytes::new(),
            app_status: 0,
            protocol_status: ProtocolStatus::RequestComplete,
            delay_before_reply: None,
            close_after_reply: false,
        }
    })
    .await?;

    let total_bytes = 2_600_000usize;
    let (mut writer, reader) = tokio::io::duplex(32 * 1024);
    let writer_task = tokio::spawn(async move {
        let block = vec![0xA5u8; 65_000];
        let mut remaining = total_bytes;
        while remaining > 0 {
            let n = remaining.min(block.len());
            if let Some(slice) = block.get(..n) {
                writer.write_all(slice).await?;
            }
            remaining -= n;
        }
        writer.shutdown().await?;
        Ok::<(), std::io::Error>(())
    });

    let client = FastCgiClient::default();
    let ep = FastCgiEndpoint::parse(&addr)?;
    let mut stream = client
        .execute_streaming_body_with_params(
            &ep,
            &[("REQUEST_METHOD".to_owned(), "PUT".to_owned())],
            AsyncReadBody::new(reader),
            FastCgiRequestOptions::default(),
        )
        .await?;
    assert_eq!(stream.status(), 201);
    assert!(
        stream
            .head()
            .headers
            .iter()
            .any(|(k, v)| k == "X-Total-Stdin" && v == "2600000")
    );

    let mut received = 0usize;
    while let Some(chunk) = stream.next_body_chunk().await? {
        assert!(chunk.iter().all(|&b| b == 0xA5));
        received += chunk.len();
    }
    writer_task.await??;
    assert_eq!(received, total_bytes);

    server_task.abort();
    Ok(())
}

#[tokio::test]
async fn unbuffered_stdout_progressive_chunks_with_x_accel_buffering_no() -> TestResult {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?.to_string();

    let gate_chunk2 = Arc::new(Notify::new());
    let gate_chunk3 = Arc::new(Notify::new());
    let gate_chunk2_srv = Arc::clone(&gate_chunk2);
    let gate_chunk3_srv = Arc::clone(&gate_chunk3);

    let server_task = tokio::spawn(async move {
        if let Ok((mut socket, _)) = listener.accept().await {
            let Ok(Some(req)) = read_fcgi_request(&mut socket).await else {
                return;
            };
            let req_id = req.request_id;

            let mut part1 = BytesMut::new();
            write_stream_records(
                &mut part1,
                RecordType::Stdout,
                req_id,
                b"Status: 200 OK\r\nX-Accel-Buffering: no\r\nContent-Type: text/event-stream\r\n\r\ndata: 1\n\n",
                false,
            );
            let _ = socket.write_all(&part1).await;
            let _ = socket.flush().await;

            // Server blocks here until client proves it already yielded chunk 1!
            gate_chunk2_srv.notified().await;
            let mut part2 = BytesMut::new();
            write_stream_records(
                &mut part2,
                RecordType::Stdout,
                req_id,
                b"data: 2\n\n",
                false,
            );
            let _ = socket.write_all(&part2).await;
            let _ = socket.flush().await;

            // Server blocks here until client proves it already yielded chunk 2!
            gate_chunk3_srv.notified().await;
            let mut part3 = BytesMut::new();
            write_stream_records(&mut part3, RecordType::Stdout, req_id, b"data: 3\n\n", true);
            let end = EndRequestBody {
                app_status: 0,
                protocol_status: ProtocolStatus::RequestComplete,
            };
            if write_record(&mut part3, RecordType::EndRequest, req_id, &end.encode()).is_ok() {
                let _ = socket.write_all(&part3).await;
                let _ = socket.flush().await;
            }
        }
    });

    let client = FastCgiClient::default();
    let ep = FastCgiEndpoint::parse(&addr)?;
    let mut stream = client
        .execute_streaming_with_params(&ep, &[], b"", FastCgiRequestOptions::default())
        .await?;

    assert_eq!(stream.status(), 200);
    assert_eq!(stream.x_accel_buffering(), Some(AccelBuffering::No));

    let c1 = stream.next_body_chunk().await?;
    assert_eq!(c1, Some(Bytes::from_static(b"data: 1\n\n")));
    gate_chunk2.notify_one();

    let c2 = stream.next_body_chunk().await?;
    assert_eq!(c2, Some(Bytes::from_static(b"data: 2\n\n")));
    gate_chunk3.notify_one();

    let c3 = stream.next_body_chunk().await?;
    assert_eq!(c3, Some(Bytes::from_static(b"data: 3\n\n")));
    assert!(stream.next_body_chunk().await?.is_none());

    server_task.abort();
    Ok(())
}

#[tokio::test]
async fn multi_endpoint_failover_next_upstream() -> TestResult {
    // Allocate a closed TCP port that immediately fails connect.
    let closed_listener = TcpListener::bind("127.0.0.1:0").await?;
    let dead_addr = closed_listener.local_addr()?.to_string();
    drop(closed_listener);
    let dead_ep = FastCgiEndpoint::parse(&dead_addr)?;

    // Backend emitting truncated invalid CGI headers (no header terminator).
    let invalid_hdr_listener = TcpListener::bind("127.0.0.1:0").await?;
    let invalid_hdr_addr = invalid_hdr_listener.local_addr()?.to_string();
    let invalid_hdr_task = tokio::spawn(async move {
        while let Ok((mut socket, _)) = invalid_hdr_listener.accept().await {
            tokio::spawn(async move {
                if let Ok(Some(req)) = read_fcgi_request(&mut socket).await {
                    let mut out = BytesMut::new();
                    write_stream_records(
                        &mut out,
                        RecordType::Stdout,
                        req.request_id,
                        b"Malformed-Header-Without-Terminator",
                        true,
                    );
                    let end = EndRequestBody {
                        app_status: 0,
                        protocol_status: ProtocolStatus::RequestComplete,
                    };
                    if write_record(
                        &mut out,
                        RecordType::EndRequest,
                        req.request_id,
                        &end.encode(),
                    )
                    .is_ok()
                    {
                        let _ = socket.write_all(&out).await;
                    }
                }
            });
        }
    });
    let invalid_hdr_ep = FastCgiEndpoint::parse(&invalid_hdr_addr)?;

    // Backend returning 503 Service Unavailable
    let (addr_503, hits_503, task_503) = spawn_tcp_mock(|_req| MockReply {
        stdout_chunks: vec![Bytes::from_static(
            b"Status: 503 Service Unavailable\r\nContent-Type: text/plain\r\n\r\nbusy",
        )],
        stderr: Bytes::new(),
        app_status: 0,
        protocol_status: ProtocolStatus::RequestComplete,
        delay_before_reply: None,
        close_after_reply: false,
    })
    .await?;
    let ep_503 = FastCgiEndpoint::parse(&addr_503)?;

    // Backend returning 500 Internal Server Error
    let (addr_500, hits_500, task_500) = spawn_tcp_mock(|_req| MockReply {
        stdout_chunks: vec![Bytes::from_static(
            b"Status: 500 Internal Server Error\r\nContent-Type: text/plain\r\n\r\nerr",
        )],
        stderr: Bytes::new(),
        app_status: 0,
        protocol_status: ProtocolStatus::RequestComplete,
        delay_before_reply: None,
        close_after_reply: false,
    })
    .await?;
    let ep_500 = FastCgiEndpoint::parse(&addr_500)?;

    // Healthy backend returning 200 OK
    let (addr_ok, hits_ok, task_ok) =
        spawn_tcp_mock(|_req| MockReply::ok_text("healthy-upstream")).await?;
    let ep_ok = FastCgiEndpoint::parse(&addr_ok)?;

    let client = FastCgiClient::default();
    let opts = FastCgiRequestOptions::default();

    // 1. Connect error failover (default policy: error + timeout)
    let resp_connect = client
        .execute_next_upstream(
            &[dead_ep.clone(), ep_ok.clone()],
            &[],
            b"ping",
            opts,
            FastCgiNextUpstreamPolicy::default(),
        )
        .await?;
    assert_eq!(resp_connect.status, 200);
    assert_eq!(resp_connect.body, Bytes::from_static(b"healthy-upstream"));

    // 2. Invalid header + 503 + 500 failover before body streaming begins
    let resp_5xx = client
        .execute_next_upstream(
            &[
                invalid_hdr_ep.clone(),
                ep_503.clone(),
                ep_500.clone(),
                ep_ok.clone(),
            ],
            &[],
            b"ping",
            opts,
            FastCgiNextUpstreamPolicy::on_errors_and_5xx(),
        )
        .await?;
    assert_eq!(resp_5xx.status, 200);
    assert_eq!(resp_5xx.body, Bytes::from_static(b"healthy-upstream"));
    assert_eq!(hits_503.load(Ordering::SeqCst), 1);
    assert_eq!(hits_500.load(Ordering::SeqCst), 1);
    assert_eq!(hits_ok.load(Ordering::SeqCst), 2);
    assert_eq!(client.pool().stats().active_connections, 0);

    // 3. Exhausting all 5xx endpoints returns the final endpoint's 5xx response
    let resp_exhausted = client
        .execute_next_upstream(
            &[ep_503.clone(), ep_500.clone()],
            &[],
            b"",
            opts,
            FastCgiNextUpstreamPolicy::on_errors_and_5xx(),
        )
        .await?;
    assert_eq!(resp_exhausted.status, 500);
    assert_eq!(resp_exhausted.body, Bytes::from_static(b"err"));

    // 4. `max_tries(1)` and `off()` do NOT retry onto the next endpoint
    let resp_one_try = client
        .execute_next_upstream(
            &[ep_503.clone(), ep_ok.clone()],
            &[],
            b"",
            opts,
            FastCgiNextUpstreamPolicy::on_errors_and_5xx().with_max_tries(1),
        )
        .await?;
    assert_eq!(resp_one_try.status, 503);
    assert_eq!(hits_ok.load(Ordering::SeqCst), 2);

    let err_off = client
        .execute_next_upstream(
            &[dead_ep.clone(), ep_ok.clone()],
            &[],
            b"",
            opts,
            FastCgiNextUpstreamPolicy::off(),
        )
        .await;
    assert!(matches!(err_off, Err(FastCgiError::Io(_))));

    // 5. Streaming body connect-phase failover (`execute_streaming_body_next_upstream`)
    let (tx, rx) = mpsc::channel::<Bytes>(2);
    tx.send(Bytes::from_static(b"streamed-over-failover"))
        .await?;
    drop(tx);
    let mut stream_failover = client
        .execute_streaming_body_next_upstream(
            &[dead_ep, ep_ok],
            &[],
            rx,
            opts,
            FastCgiNextUpstreamPolicy::default(),
        )
        .await?;
    assert_eq!(stream_failover.status(), 200);
    let body_chunk = stream_failover.next_body_chunk().await?;
    assert_eq!(body_chunk, Some(Bytes::from_static(b"healthy-upstream")));
    assert!(stream_failover.next_body_chunk().await?.is_none());

    invalid_hdr_task.abort();
    task_503.abort();
    task_500.abort();
    task_ok.abort();
    Ok(())
}

/// `NGN-AUDIT-049`: Reject percent-encoded `..` in `uri`/`PATH_INFO` in `try_build_params` and
/// sanitize traversal/NUL bytes cleanly in `build_params`.
#[test]
fn audit_049_fastcgi_percent_encoded_traversal_and_build_params_sanitized() -> TestResult {
    let cfg = CompiledFastCgiConfig::compile(&FastCgiConfig {
        pass: "127.0.0.1:9000".to_owned(),
        split_path_info: Some(r"^(.+?\.php)(/.*)$".to_owned()),
        ..FastCgiConfig::default()
    })?;

    // Percent-encoded traversal in URI
    let pct_uri = FastCgiRequestMeta {
        uri: "/app/%2e%2e/etc/passwd".to_owned(),
        document_root: "/var/www/html".to_owned(),
        ..FastCgiRequestMeta::default()
    };
    assert!(matches!(
        cfg.try_build_params(&pct_uri, None),
        Err(FastCgiError::InvalidParam(_))
    ));

    // Traversal inside resolved PATH_INFO
    let pct_path_info = FastCgiRequestMeta {
        uri: "/index.php/%2e%2e/secret".to_owned(),
        document_root: "/var/www/html".to_owned(),
        ..FastCgiRequestMeta::default()
    };
    assert!(matches!(
        cfg.try_build_params(&pct_path_info, None),
        Err(FastCgiError::InvalidParam(_))
    ));

    // Legacy `build_params` sanitizes `..`, `%2e%2e`, and `\0` so none appear in emitted params.
    let dirty_meta = FastCgiRequestMeta {
        uri: "/app/%2e%2e/../etc/passwd\0".to_owned(),
        request_uri: "/app/%2e%2e/../etc/passwd\0?x=1".to_owned(),
        document_root: "/var/www/html\0".to_owned(),
        headers: vec![("X-Custom\0".to_owned(), "val\0".to_owned())],
        ..FastCgiRequestMeta::default()
    };
    let built = cfg.build_params(&dirty_meta, None);
    for (k, v) in &built {
        assert!(!k.contains('\0'), "NUL leaked into param key {k:?}");
        assert!(!v.contains('\0'), "NUL leaked into param {k}={v:?}");
        assert!(
            !v.split(['/', '\\']).any(|seg| seg == ".."),
            "traversal leaked into param {k}={v:?}"
        );
    }
    Ok(())
}

/// `NGN-AUDIT-050`: Validate `X-Accel-Redirect` as strict single-`/` internal path or `@location`
/// and reject duplicate, SSRF, or traversal targets.
#[test]
fn audit_050_fastcgi_x_accel_redirect_validation() -> TestResult {
    let valid_path = b"Status: 200 OK\r\nX-Accel-Redirect: /internal/file.bin?token=1\r\n\r\n";
    let parsed_path = parse_cgi_headers(valid_path)?;
    assert_eq!(
        parsed_path.x_accel_redirect.as_deref(),
        Some("/internal/file.bin?token=1")
    );

    let valid_named = b"X-Accel-Redirect: @fallback_handler\r\n\r\n";
    let parsed_named = parse_cgi_headers(valid_named)?;
    assert_eq!(
        parsed_named.x_accel_redirect.as_deref(),
        Some("@fallback_handler")
    );

    let invalid_cases: [&[u8]; 11] = [
        b"X-Accel-Redirect: /one\r\nX-Accel-Redirect: /two\r\n\r\n",
        b"X-Accel-Redirect: \r\n\r\n",
        b"X-Accel-Redirect: http://169.254.169.254/latest/meta-data/\r\n\r\n",
        b"X-Accel-Redirect: //evil.com/leak\r\n\r\n",
        b"X-Accel-Redirect: /internal/../etc/passwd\r\n\r\n",
        b"X-Accel-Redirect: /internal/%2e%2e/etc/passwd\r\n\r\n",
        b"X-Accel-Redirect: /internal/%252e%252e/etc/passwd\r\n\r\n",
        b"X-Accel-Redirect: /internal/%25252e%25252e/etc/passwd\r\n\r\n",
        b"X-Accel-Redirect: /internal\\evil\r\n\r\n",
        b"X-Accel-Redirect: /internal/path#frag\r\n\r\n",
        b"X-Accel-Redirect: @bad/loc\r\n\r\n",
    ];
    for raw in invalid_cases {
        assert!(
            matches!(parse_cgi_headers(raw), Err(FastCgiError::HeaderParse(_))),
            "expected HeaderParse error for {:?}",
            String::from_utf8_lossy(raw)
        );
    }
    let mut deeply_encoded = "%2e%2e".to_owned();
    for _ in 0..9 {
        deeply_encoded = deeply_encoded.replace('%', "%25");
    }
    let raw = format!("X-Accel-Redirect: /internal/{deeply_encoded}/etc/passwd\r\n\r\n");
    assert!(matches!(
        parse_cgi_headers(raw.as_bytes()),
        Err(FastCgiError::HeaderParse(_))
    ));
    Ok(())
}

/// `NGN-AUDIT-069`: Buffered FastCGI execution enforces `max_buffered_body_bytes` on both
/// `execute_with_params` and `execute_next_upstream`.
#[tokio::test]
async fn audit_069_fastcgi_buffered_stdout_cap() -> TestResult {
    let (addr, _hits, srv) = spawn_tcp_mock(|_| MockReply::ok_text("X".repeat(2048))).await?;

    let ep = FastCgiEndpoint::parse(&addr)?;
    let client = FastCgiClient::new(FastCgiPool::new(FastCgiPoolConfig::default()));
    let capped_opts = FastCgiRequestOptions {
        max_buffered_body_bytes: 1024,
        ..FastCgiRequestOptions::default()
    };

    let res1 = client.execute_with_params(&ep, &[], b"", capped_opts).await;
    assert!(matches!(res1, Err(FastCgiError::Protocol(_))));

    let res2 = client
        .execute_next_upstream(
            &[ep],
            &[],
            b"",
            capped_opts,
            FastCgiNextUpstreamPolicy::default(),
        )
        .await;
    assert!(matches!(res2, Err(FastCgiError::Protocol(_))));

    srv.abort();
    Ok(())
}
