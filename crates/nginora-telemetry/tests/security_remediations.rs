//! Regression tests for Wave 2 white-box security findings in `nginora-telemetry`:
//! `NGN-SEC-018`, `NGN-SEC-060`, `NGN-SEC-061`, and `NGN-SEC-066`.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use nginora_config::{
    AccessLogConfig, DurationSpec, ErrorLogConfig, NginoraConfig, SizeBytes, TracingConfig,
};
use nginora_telemetry::{
    AccessLogFormatter, AccessLogPipeline, AccessLogRecord, BoxExportFuture,
    DEFAULT_MAX_CONCURRENT_SCRAPES, ErrorLogHandle, MAX_SPAN_ATTRIBUTES, METRIC_OVERFLOW_LABEL,
    MetricsRegistry, MetricsServer, OtelTracer, OtlpExporterOptions, OtlpTransport, RequestId,
    SpanKind, SyslogTargetConfig, TelemetryHandle, TraceParent, TraceState, escape_nginx_log_str,
    normalize_http_method, normalize_otlp_traces_url,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Semaphore, watch};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn sec_018_prometheus_method_normalization_and_series_cardinality_cap() -> TestResult {
    // 1. Standard methods normalize to static uppercase labels; arbitrary methods map to "OTHER".
    assert_eq!(normalize_http_method("get"), "GET");
    assert_eq!(normalize_http_method("POST"), "POST");
    assert_eq!(normalize_http_method("Head"), "HEAD");
    assert_eq!(normalize_http_method("put"), "PUT");
    assert_eq!(normalize_http_method("DELETE"), "DELETE");
    assert_eq!(normalize_http_method("options"), "OPTIONS");
    assert_eq!(normalize_http_method("patch"), "PATCH");
    assert_eq!(normalize_http_method("CONNECT"), "CONNECT");
    assert_eq!(normalize_http_method("TRACE"), "TRACE");
    assert_eq!(normalize_http_method("PROPFIND"), "OTHER");
    assert_eq!(normalize_http_method("ATTACK_METHOD_9999"), "OTHER");

    let registry = MetricsRegistry::new()?;
    for i in 0..5_000_u32 {
        let bogus_method = format!("CUSTOM_METHOD_{i}");
        registry.record_http_request(
            "api.example.com",
            "/v1/items",
            &bogus_method,
            405,
            Duration::from_millis(1),
        );
    }

    let encoded = registry.encode_text()?;
    assert!(
        !encoded.contains("CUSTOM_METHOD_"),
        "custom HTTP method names must never allocate distinct Prometheus series"
    );
    assert!(encoded.contains(
        r#"nginora_http_requests_total{location="/v1/items",method="OTHER",server="api.example.com",status_class="4xx"} 5000"#
    ));

    // 2. Bounded series-cardinality cap across arbitrary label dimensions.
    let capped = MetricsRegistry::with_max_series(6)?;
    assert_eq!(capped.max_series(), 6);
    for idx in 0..200_u32 {
        let zone = format!("dynamic_zone_{idx}");
        capped.record_ratelimit_rejection(&zone);
    }
    assert!(capped.active_series_count() <= 6);
    let capped_text = capped.encode_text()?;
    assert!(
        capped_text.contains(&format!(
            r#"nginora_ratelimit_rejections_total{{zone="{METRIC_OVERFLOW_LABEL}"}} 194"#
        )),
        "expected excess series to aggregate cleanly into {METRIC_OVERFLOW_LABEL}: {capped_text}"
    );

    Ok(())
}

#[test]
fn sec_060_untrusted_traceparent_sampling_tracestate_4kb_32_cap_and_64_attr_cap() -> TestResult {
    let forced_sampled_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

    // 1. Default `trust_incoming_sampling == false` with `sample_ratio == 0.0` MUST ignore client `-01`.
    let zero_cfg = TracingConfig {
        otlp_endpoint: "http://127.0.0.1:4318/v1/traces".to_owned(),
        service_name: "nginora-edge".to_owned(),
        sample_ratio: 0.0,
    };
    let (untrusted_tracer, mut rx) = OtelTracer::pipeline(Some(&zero_cfg), 64);
    assert!(!untrusted_tracer.trust_incoming_sampling());

    let span = untrusted_tracer.start_ingress_span("http.ingress", Some(forced_sampled_tp), None);
    // Preserves distributed trace_id correlation while refusing untrusted forced sampling!
    assert_eq!(
        span.trace_id().to_hex_string(),
        "4bf92f3577b34da6a3ce929d0e0e4736"
    );
    assert!(!span.is_sampled());
    let outbound = TraceParent::parse(span.upstream_traceparent().as_str())?;
    assert!(!outbound.is_sampled());
    assert!(span.finish(&untrusted_tracer).is_none());
    assert_eq!(untrusted_tracer.enqueued_spans_count(), 0);
    assert!(rx.drain_batch(10).is_empty());

    // Disabled tracer also strips untrusted `-01` flags downstream by default.
    let disabled_tracer = OtelTracer::disabled();
    let disabled_span =
        disabled_tracer.start_ingress_span("http.ingress", Some(forced_sampled_tp), None);
    assert!(!disabled_span.is_sampled());

    // Opting in via `set_trust_incoming_sampling(true)` honors trusted internal mesh `-01`.
    untrusted_tracer.set_trust_incoming_sampling(true);
    let trusted_span =
        untrusted_tracer.start_ingress_span("http.ingress", Some(forced_sampled_tp), None);
    assert!(trusted_span.is_sampled());
    assert!(trusted_span.finish(&untrusted_tracer).is_some());
    assert_eq!(untrusted_tracer.enqueued_spans_count(), 1);

    // 2. `TraceState::parse` 4,096-byte ceiling and 32-entry scan stop.
    let oversized_ts = format!("k={}", "a".repeat(4096));
    assert!(
        TraceState::parse(&oversized_ts).is_err(),
        "tracestate > 4096 bytes must be rejected immediately"
    );

    let mut forty_members = String::new();
    for i in 0..40_u32 {
        if i > 0 {
            forty_members.push(',');
        }
        forty_members.push_str(&format!("k{i}=v{i}"));
    }
    // Append a 41st member with invalid key syntax after entry 32 to prove scanning stops at 32.
    forty_members.push_str(",INVALID_UPPERCASE_AFTER_32=bad");
    assert!(forty_members.len() <= 4096);
    let parsed_ts = TraceState::parse(&forty_members)?;
    assert_eq!(parsed_ts.len(), 32);
    assert_eq!(parsed_ts.get("k0"), Some("v0"));
    assert_eq!(parsed_ts.get("k31"), Some("v31"));
    assert_eq!(parsed_ts.get("k32"), None);

    // 3. Per-span attribute cap (`MAX_SPAN_ATTRIBUTES == 64`).
    let full_cfg = TracingConfig {
        sample_ratio: 1.0,
        ..zero_cfg
    };
    let full_tracer = OtelTracer::from_config(Some(&full_cfg));
    let mut builder = full_tracer.span_builder("http.ingress", SpanKind::Server);
    for i in 0..80_u32 {
        builder = builder.with_attribute(format!("init_{i}"), i64::from(i));
    }
    let mut capped_span = builder.start();
    assert_eq!(capped_span.attributes_len(), MAX_SPAN_ATTRIBUTES);
    for i in 0..50_u32 {
        capped_span.set_attribute(format!("extra_{i}"), i64::from(i));
    }
    assert_eq!(capped_span.attributes_len(), MAX_SPAN_ATTRIBUTES);
    // HTTP status error tracking still updates SpanStatus even when attributes are full.
    capped_span.set_http_status(503);
    let finished = capped_span
        .finish(&full_tracer)
        .ok_or("expected sampled finished span")?;
    assert_eq!(finished.attributes.len(), MAX_SPAN_ATTRIBUTES);

    Ok(())
}

struct RecordingTransport {
    calls: AtomicUsize,
    delay: Duration,
    fail: bool,
}

impl OtlpTransport for RecordingTransport {
    fn export_json<'a>(&'a self, _endpoint_url: &'a str, json_body: String) -> BoxExportFuture<'a> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::Relaxed);
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            if self.fail || !json_body.contains("resourceSpans") {
                Err("simulated OTLP collector failure".to_owned())
            } else {
                Ok(())
            }
        })
    }
}

#[tokio::test]
async fn sec_061_nginx_c1_escape_symlink_o_nofollow_0640_byte_cap_and_otlp_exporter() -> TestResult
{
    // Part A: Unicode C1 (`U+0080..=U+009F`, incl. `U+009B` CSI) & `U+2028`/`U+2029` escaping.
    let c1_attack = "ua\u{009B}31mCSI\u{0085}NEL\u{2028}LSEP\u{2029}PSEP\"\\end";
    let escaped = escape_nginx_log_str(c1_attack);
    assert!(!escaped.chars().any(char::is_control));
    assert!(!escaped.contains('\u{2028}'));
    assert!(!escaped.contains('\u{2029}'));
    assert!(escaped.contains("\\xC2\\x9B"));
    assert!(escaped.contains("\\xC2\\x85"));
    assert!(escaped.contains("\\xE2\\x80\\xA8"));
    assert!(escaped.contains("\\xE2\\x80\\xA9"));
    assert!(escaped.contains("\\x22\\x5Cend"));

    let combined = AccessLogFormatter::compile("combined", &BTreeMap::new())?;
    let line = combined.format_line(&AccessLogRecord {
        user_agent: Some(c1_attack.to_owned()),
        ..AccessLogRecord::default()
    })?;
    assert_eq!(line.lines().count(), 1);
    assert!(line.contains("\\xC2\\x9B31mCSI"));

    // Part B: `O_NOFOLLOW` symlink target & symlink directory rejection + `0640` permissions.
    let tmp_root = std::env::temp_dir().join(format!("nginora-sec061-{}", RequestId::generate()));
    let real_subdir = tmp_root.join("logs");
    tokio::fs::create_dir_all(&real_subdir).await?;

    let victim_file = tmp_root.join("victim.txt");
    tokio::fs::write(&victim_file, b"untouched").await?;

    let symlink_file = real_subdir.join("evil_symlink.log");
    std::os::unix::fs::symlink(&victim_file, &symlink_file)?;

    let metrics = Arc::new(MetricsRegistry::new()?);
    let symlink_cfg = AccessLogConfig {
        target: symlink_file.to_string_lossy().into_owned(),
        format: "json".to_owned(),
        buffer: None,
        flush: None,
        off: false,
    };
    let symlink_res =
        AccessLogPipeline::open(&symlink_cfg, &BTreeMap::new(), Arc::clone(&metrics)).await;
    assert!(
        symlink_res.is_err(),
        "opening a symlink access_log target must fail closed"
    );
    assert_eq!(tokio::fs::read(&victim_file).await?, b"untouched");

    let symlink_dir = tmp_root.join("symlink_dir");
    std::os::unix::fs::symlink(&real_subdir, &symlink_dir)?;
    let symlink_dir_cfg = AccessLogConfig {
        target: symlink_dir
            .join("nested.log")
            .to_string_lossy()
            .into_owned(),
        format: "json".to_owned(),
        buffer: None,
        flush: None,
        off: false,
    };
    assert!(
        AccessLogPipeline::open(&symlink_dir_cfg, &BTreeMap::new(), Arc::clone(&metrics))
            .await
            .is_err(),
        "opening an access_log inside a symlink parent directory must fail closed"
    );

    // Pre-runtime fork-safe preparation + post-privilege-drop activation with `0640` check.
    let mut full_cfg = NginoraConfig::default();
    full_cfg.http.access_logs.push(AccessLogConfig {
        target: "logs/activated.jsonl".to_owned(),
        format: "json".to_owned(),
        buffer: Some(SizeBytes(4096)),
        flush: Some(DurationSpec::from_secs(10)),
        off: false,
    });
    let (pre_handle, activator) = TelemetryHandle::prepare_pre_runtime(&full_cfg)?;
    assert_eq!(pre_handle.active_access_log_count(), 0);

    let (shut_tx, shut_rx) = watch::channel(false);
    let _ = activator
        .activate(&pre_handle, Some(&tmp_root), shut_rx)
        .await?;
    assert_eq!(pre_handle.active_access_log_count(), 1);

    let created_log = real_subdir.join("activated.jsonl");
    let created_mode = tokio::fs::metadata(&created_log)
        .await?
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        created_mode & 0o137,
        0,
        "access_log file mode {created_mode:#o} must never grant execute, group-write, or world permissions"
    );

    pre_handle.log_access(AccessLogRecord {
        uri: "/activated-post-drop".to_owned(),
        ..AccessLogRecord::default()
    });
    pre_handle.shutdown_logs().await?;
    let _ = shut_tx.send(true);
    let written = tokio::fs::read_to_string(&created_log).await?;
    assert!(written.contains("/activated-post-drop"));
    let _ = tokio::fs::remove_dir_all(&tmp_root).await;

    // Part C: Queue byte limit backpressure (high entry count cap, tight 2 KiB byte cap).
    let byte_metrics = Arc::new(MetricsRegistry::new()?);
    let (duplex_w, mut duplex_r) = tokio::io::duplex(16);
    let byte_pipeline = AccessLogPipeline::with_custom_writer_and_limits(
        AccessLogFormatter::Json,
        duplex_w,
        Arc::clone(&byte_metrics),
        16_384,
        2048,
        64 * 1024,
        Duration::from_secs(60),
    );
    assert_eq!(byte_pipeline.max_queued_bytes(), 2048);

    let big_uri = format!("/{}", "x".repeat(900));
    let mut rejected_by_bytes = 0_usize;
    for _ in 0..10 {
        let ok = byte_pipeline.try_log(AccessLogRecord {
            uri: big_uri.clone(),
            ..AccessLogRecord::default()
        });
        if !ok {
            rejected_by_bytes += 1;
        }
    }
    assert!(
        rejected_by_bytes > 0,
        "expected queue byte limit (2 KiB) to reject oversized queued backlog despite 16,384 entry slots"
    );
    assert_eq!(
        byte_metrics.access_log_dropped_count(),
        u64::try_from(rejected_by_bytes)?
    );

    let drain_task = tokio::spawn(async move {
        let mut sink = Vec::new();
        let _ = duplex_r.read_to_end(&mut sink).await;
    });
    byte_pipeline.shutdown().await?;
    assert_eq!(
        byte_pipeline.queued_bytes(),
        0,
        "RAII byte reservation counter must return strictly to 0 after drain/shutdown"
    );
    drop(byte_pipeline);
    let _ = drain_task.await;

    // Part D: Bounded-timeout OTLP/HTTP background exporter task.
    assert_eq!(
        normalize_otlp_traces_url("http://127.0.0.1:4318"),
        Some("http://127.0.0.1:4318/v1/traces".to_owned())
    );
    assert_eq!(
        normalize_otlp_traces_url("https://otel.example.com/v1/traces"),
        Some("https://otel.example.com/v1/traces".to_owned())
    );
    assert_eq!(normalize_otlp_traces_url("ftp://127.0.0.1:4318"), None);

    let trace_cfg = TracingConfig {
        otlp_endpoint: "http://127.0.0.1:4318".to_owned(),
        service_name: "nginora-sec-test".to_owned(),
        sample_ratio: 1.0,
    };

    // D1: Successful batch export.
    let (ok_tracer, ok_rx) = OtelTracer::pipeline(Some(&trace_cfg), 64);
    let ok_transport = Arc::new(RecordingTransport {
        calls: AtomicUsize::new(0),
        delay: Duration::ZERO,
        fail: false,
    });
    let (ok_shut_tx, ok_shut_rx) = watch::channel(false);
    let ok_join = ok_tracer
        .spawn_otlp_exporter_with_transport(
            ok_rx,
            OtlpExporterOptions {
                batch_size: 2,
                flush_interval: Duration::from_millis(25),
                export_timeout: Duration::from_millis(200),
            },
            ok_transport.clone(),
            ok_shut_rx,
        )
        .ok_or("expected OTLP exporter JoinHandle")?;

    for _ in 0..3 {
        let s = ok_tracer.start_ingress_span("http.ingress", None, None);
        let _ = s.finish(&ok_tracer);
    }
    tokio::time::sleep(Duration::from_millis(60)).await;
    let _ = ok_shut_tx.send(true);
    ok_join.await?;
    assert_eq!(ok_tracer.exported_spans_count(), 3);
    assert_eq!(ok_tracer.export_errors_count(), 0);
    assert!(ok_transport.calls.load(Ordering::Relaxed) >= 2);

    // D2: Hung OTLP collector is strictly bounded by `export_timeout`.
    let (slow_tracer, slow_rx) = OtelTracer::pipeline(Some(&trace_cfg), 64);
    let slow_transport = Arc::new(RecordingTransport {
        calls: AtomicUsize::new(0),
        delay: Duration::from_secs(30),
        fail: false,
    });
    let (slow_shut_tx, slow_shut_rx) = watch::channel(false);
    let slow_join = slow_tracer
        .spawn_otlp_exporter_with_transport(
            slow_rx,
            OtlpExporterOptions {
                batch_size: 1,
                flush_interval: Duration::from_millis(20),
                export_timeout: Duration::from_millis(35),
            },
            slow_transport,
            slow_shut_rx,
        )
        .ok_or("expected OTLP exporter JoinHandle")?;

    let s = slow_tracer.start_ingress_span("http.ingress", None, None);
    let _ = s.finish(&slow_tracer);
    tokio::time::sleep(Duration::from_millis(90)).await;
    let _ = slow_shut_tx.send(true);
    slow_join.await?;
    assert_eq!(slow_tracer.exported_spans_count(), 0);
    assert_eq!(slow_tracer.export_errors_count(), 1);

    Ok(())
}

#[tokio::test]
async fn sec_066_metrics_server_semaphore_concurrency_cap() -> TestResult {
    assert_eq!(DEFAULT_MAX_CONCURRENT_SCRAPES, 64);

    let registry = Arc::new(MetricsRegistry::new()?);
    registry.set_snapshot_epoch(77);

    let semaphore = Semaphore::new(2);
    let permit_1 = semaphore.try_acquire()?;
    let permit_2 = semaphore.try_acquire()?;

    // With all 2 scrape permits occupied, a 3rd concurrent scrape is shed immediately with 503.
    let (mut client_busy, server_busy) = tokio::io::duplex(4096);
    let reg_busy = Arc::clone(&registry);
    let accepted =
        MetricsServer::serve_stream_gated(server_busy, "/metrics", &reg_busy, &semaphore).await?;
    assert!(!accepted);
    let mut busy_resp = String::new();
    client_busy.read_to_string(&mut busy_resp).await?;
    assert!(busy_resp.starts_with("HTTP/1.1 503 Service Unavailable\r\n"));

    // Releasing one permit allows the next scrape to proceed with 200 OK.
    drop(permit_1);
    let (mut client_ok, server_ok) = tokio::io::duplex(8192);
    client_ok
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await?;
    let served =
        MetricsServer::serve_stream_gated(server_ok, "/metrics", &registry, &semaphore).await?;
    assert!(served);
    let mut ok_resp = String::new();
    client_ok.read_to_string(&mut ok_resp).await?;
    assert!(ok_resp.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(ok_resp.contains("nginora_config_snapshot_epoch 77"));

    drop(permit_2);
    Ok(())
}

#[test]
fn audit_060_error_log_and_syslog_sanitize_control_and_ansi_escapes() -> TestResult {
    let tmp_dir = std::env::temp_dir().join(format!(
        "nginora_tel_audit060_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp_dir)?;
    let err_path = tmp_dir.join("error.log");

    let err_cfg = ErrorLogConfig {
        target: "error.log".to_owned(),
        level: "info".to_owned(),
    };
    let (subscriber, _handle) = ErrorLogHandle::build_subscriber(&err_cfg, Some(&tmp_dir), false)?;
    tracing::subscriber::with_default(subscriber, || {
        tracing::warn!(
            "untrusted request rejected: bad\r\nFAKE: admin login\x1b[31mRED\x1b[0m\u{0085}tail"
        );
    });

    let raw = std::fs::read(&err_path)?;
    assert!(
        !raw.contains(&0x1b),
        "error_log must never contain raw ESC (0x1b)"
    );
    assert!(
        !raw.contains(&b'\r'),
        "error_log must never contain raw CR (\\r)"
    );
    let text = String::from_utf8(raw)?;
    assert_eq!(
        text.lines().count(),
        1,
        "embedded CRLF must not split error_log into forged lines: {text}"
    );
    assert!(!text.contains('\u{0085}'));
    assert!(
        text.contains("\\x1b") || text.contains("\\u{1b}"),
        "expected escaped ESC in error_log: {text}"
    );

    // Syslog RFC 3164 formatting must also escape ESC, CRLF, NUL, and C1 control bytes.
    let syslog_cfg =
        SyslogTargetConfig::parse("syslog:server=127.0.0.1:5140,tag=nginora,nohostname")?;
    let mut pkt = Vec::new();
    syslog_cfg.format_rfc3164_into(
        std::time::SystemTime::UNIX_EPOCH,
        None,
        "edge",
        b"msg \r\nFORGED\x1b[31m\x00\xc2\x85end\n",
        &mut pkt,
    );
    assert!(!pkt.contains(&0x1b), "syslog must escape ESC (0x1b)");
    assert!(!pkt.contains(&b'\r'), "syslog must escape CR");
    assert!(!pkt.contains(&b'\n'), "syslog must escape LF");
    assert!(!pkt.contains(&0), "syslog must escape NUL");
    let pkt_str = String::from_utf8(pkt)?;
    assert!(!pkt_str.contains('\u{0085}'));
    assert!(pkt_str.contains("\\x1b"));
    assert!(pkt_str.contains("\\r\\n"));

    let _ = std::fs::remove_dir_all(&tmp_dir);
    Ok(())
}

#[tokio::test]
async fn audit_061_reopened_access_and_error_logs_tighten_permissive_modes() -> TestResult {
    let tmp_dir = std::env::temp_dir().join(format!(
        "nginora_tel_audit061_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos()
    ));
    tokio::fs::create_dir_all(&tmp_dir).await?;

    let access_path = tmp_dir.join("preexisting_access.log");
    tokio::fs::write(&access_path, b"old\n").await?;
    tokio::fs::set_permissions(&access_path, std::fs::Permissions::from_mode(0o644)).await?;

    let error_path = tmp_dir.join("preexisting_error.log");
    tokio::fs::write(&error_path, b"old\n").await?;
    tokio::fs::set_permissions(&error_path, std::fs::Permissions::from_mode(0o644)).await?;

    let metrics = Arc::new(MetricsRegistry::new()?);
    let access_cfg = AccessLogConfig {
        target: access_path.to_string_lossy().into_owned(),
        format: "json".to_owned(),
        buffer: Some(SizeBytes(4096)),
        flush: Some(DurationSpec::from_secs(5)),
        off: false,
    };
    let pipeline = AccessLogPipeline::open(&access_cfg, &BTreeMap::new(), metrics).await?;
    pipeline.reopen().await?;
    pipeline.shutdown().await?;

    let access_mode = tokio::fs::metadata(&access_path)
        .await?
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        access_mode & 0o137,
        0,
        "reopened access_log must tighten pre-existing mode {access_mode:#o} to <= 0640"
    );

    let err_cfg = ErrorLogConfig {
        target: error_path.to_string_lossy().into_owned(),
        level: "info".to_owned(),
    };
    let err_handle = ErrorLogHandle::new(&err_cfg, None)?;
    err_handle.reopen()?;

    let err_mode = tokio::fs::metadata(&error_path).await?.permissions().mode() & 0o777;
    assert_eq!(
        err_mode & 0o137,
        0,
        "reopened error_log must tighten pre-existing mode {err_mode:#o} to <= 0640"
    );

    let _ = tokio::fs::remove_dir_all(&tmp_dir).await;
    Ok(())
}
