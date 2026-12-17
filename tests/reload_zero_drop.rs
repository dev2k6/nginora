#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! Top-level zero-drop reload and upgrade verification suite (`tests/reload_zero_drop.rs`).
//!
//! Verifies:
//! 1. `ConfigDiff::classify` Tier-1 Soft Reload vs Tier-2 Listener/Process Upgrade classification.
//! 2. Tier-1 `SIGHUP` live soft reload under concurrent HTTP + WebSocket + SSE load:
//!    - 0 dropped requests, 0 `5xx` errors, 0 `ECONNREFUSED`
//!    - Unchanged daemon PID across consecutive reloads
//!    - Persistent WebSocket and SSE streams remain open across reloads
//!    - Deterministic rollback when an invalid `.conf` is reloaded (old epoch continues serving).
//! 3. Tier-2 listener addition reload/upgrade under concurrent traffic + slow in-flight requests:
//!    - 0 dropped slow requests, 0 `ECONNREFUSED`
//!    - Both original listener and newly added listener actively serve traffic.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use nginora_config::{
    ConfigDiff, ListenConfig, NginoraConfig, ReloadTier, ServerConfig, WorkerProcesses,
};
use nginora_conformance::{
    CaseRequest, ConformanceError, MockUpstreamSpec, RunningMockUpstream, RunningNginoraProcess,
    UpstreamMode, UpstreamProtocol, allocate_ephemeral_loopback_addr, ensure_nginora_binary,
    send_raw_http1,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::process::Command as AsyncCommand;

async fn send_posix_signal(pid: u32, sig_name: &str) -> Result<(), ConformanceError> {
    let status = AsyncCommand::new("kill")
        .arg(format!("-{sig_name}"))
        .arg(pid.to_string())
        .status()
        .await
        .map_err(|e| {
            ConformanceError::Process(format!("failed to invoke `kill -{sig_name} {pid}`: {e}"))
        })?;
    if !status.success() {
        return Err(ConformanceError::Process(format!(
            "`kill -{sig_name} {pid}` exited with {status}"
        )));
    }
    Ok(())
}

fn build_tier1_conf(
    listen_addr: SocketAddr,
    active_upstream: SocketAddr,
    ws_upstream: SocketAddr,
    sse_upstream: SocketAddr,
    slow_upstream: SocketAddr,
    epoch_label: &str,
) -> String {
    format!(
        r#"worker_processes 4;
events {{ worker_connections 2048; }}

http {{
    add_header X-Reload-Epoch "{epoch_label}" always;

    upstream active_pool {{
        server {active_upstream};
        keepalive 32;
        keepalive_timeout 60s;
    }}

    upstream slow_pool {{
        server {slow_upstream};
        keepalive 32;
        keepalive_timeout 60s;
    }}

    server {{
        listen {listen_addr} default_server;
        server_name reload.example.test;

        location /api/ {{
            proxy_pass http://active_pool;
        }}

        location /slow/ {{
            proxy_pass http://slow_pool;
        }}

        location /ws {{
            proxy_http_version 1.1;
            proxy_set_header Upgrade $http_upgrade;
            proxy_set_header Connection "Upgrade";
            proxy_pass http://{ws_upstream};
        }}

        location /sse {{
            proxy_buffering off;
            proxy_pass http://{sse_upstream};
        }}
    }}
}}
"#
    )
}

fn build_tier2_conf(
    listen_addr_1: SocketAddr,
    listen_addr_2: Option<SocketAddr>,
    fast_upstream: SocketAddr,
    slow_upstream: SocketAddr,
    upgrade_sock: &Path,
) -> String {
    let second_listen = listen_addr_2
        .map(|a| format!("        listen {a} reuseport default_server;\n"))
        .unwrap_or_default();

    format!(
        r#"worker_processes 4;
upgrade_sock {};
grace_period_seconds 2;
graceful_shutdown_timeout_seconds 10;

events {{ worker_connections 2048; }}

http {{
    upstream fast_pool {{
        server {fast_upstream};
        keepalive 32;
        keepalive_timeout 60s;
    }}

    upstream slow_pool {{
        server {slow_upstream};
        keepalive 32;
        keepalive_timeout 60s;
    }}

    server {{
        listen {listen_addr_1} reuseport default_server;
{second_listen}        server_name upgrade.example.test;

        location /api/ {{
            proxy_pass http://fast_pool;
        }}

        location /slow/ {{
            proxy_pass http://slow_pool;
        }}
    }}
}}
"#,
        upgrade_sock.display()
    )
}

#[test]
fn config_diff_classifies_tier1_vs_tier2_deterministically() -> Result<(), ConformanceError> {
    let mut base = NginoraConfig::default();
    let mut srv = ServerConfig::default();
    srv.listens.push(ListenConfig {
        addr: "127.0.0.1:18080".to_owned(),
        reuseport: true,
        ..ListenConfig::default()
    });
    srv.server_names = vec!["example.test".to_owned()];
    base.http.servers.push(srv);

    // Mutating server_names / routes / headers is strictly Tier-1 Soft Reload
    let mut tier1_next = base.clone();
    if let Some(first_srv) = tier1_next.http.servers.first_mut() {
        first_srv.server_names.push("v2.example.test".to_owned());
    }
    let diff1 = ConfigDiff::classify(&base, &tier1_next);
    if diff1.tier != ReloadTier::Tier1Soft || diff1.listeners_changed {
        return Err(ConformanceError::AssertionFailed {
            suite: "reload_zero_drop".to_owned(),
            case_id: "tier1-classification".to_owned(),
            detail: format!("expected Tier1Soft, got {diff1:?}"),
        });
    }

    // Adding a second listener socket requires Tier-2 Upgrade
    let mut tier2_listener = base.clone();
    if let Some(first_srv) = tier2_listener.http.servers.first_mut() {
        first_srv.listens.push(ListenConfig {
            addr: "127.0.0.1:18081".to_owned(),
            reuseport: true,
            ..ListenConfig::default()
        });
    }
    let diff2 = ConfigDiff::classify(&base, &tier2_listener);
    if diff2.tier != ReloadTier::Tier2Upgrade || !diff2.listeners_changed {
        return Err(ConformanceError::AssertionFailed {
            suite: "reload_zero_drop".to_owned(),
            case_id: "tier2-listener-classification".to_owned(),
            detail: format!("expected Tier2Upgrade on listener addition, got {diff2:?}"),
        });
    }

    // Mutating worker_processes also requires Tier-2 Upgrade
    let mut tier2_workers = base.clone();
    tier2_workers.main.worker_processes = WorkerProcesses::Count(4);
    let diff3 = ConfigDiff::classify(&base, &tier2_workers);
    if diff3.tier != ReloadTier::Tier2Upgrade {
        return Err(ConformanceError::AssertionFailed {
            suite: "reload_zero_drop".to_owned(),
            case_id: "tier2-workers-classification".to_owned(),
            detail: format!("expected Tier2Upgrade on worker_processes change, got {diff3:?}"),
        });
    }

    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tier1_sighup_reload_zero_dropped_connections() -> Result<(), ConformanceError> {
    let nginora_bin = ensure_nginora_binary()?;

    let up_v1 = RunningMockUpstream::spawn(
        "v1".to_owned(),
        MockUpstreamSpec {
            protocol: UpstreamProtocol::Http1,
            mode: UpstreamMode::StaticStatus,
            status: Some(200),
            body: Some("backend-v1".to_owned()),
            delay_ms: None,
            ..MockUpstreamSpec::default()
        },
    )
    .await?;

    let up_v2 = RunningMockUpstream::spawn(
        "v2".to_owned(),
        MockUpstreamSpec {
            protocol: UpstreamProtocol::Http1,
            mode: UpstreamMode::StaticStatus,
            status: Some(200),
            body: Some("backend-v2".to_owned()),
            delay_ms: None,
            ..MockUpstreamSpec::default()
        },
    )
    .await?;

    let up_slow = RunningMockUpstream::spawn(
        "slow".to_owned(),
        MockUpstreamSpec {
            protocol: UpstreamProtocol::Http1,
            mode: UpstreamMode::StaticStatus,
            status: Some(200),
            body: Some("slow-ok".to_owned()),
            delay_ms: Some(60),
            ..MockUpstreamSpec::default()
        },
    )
    .await?;

    let up_ws = RunningMockUpstream::spawn(
        "ws".to_owned(),
        MockUpstreamSpec {
            protocol: UpstreamProtocol::Http1,
            mode: UpstreamMode::WsEcho,
            status: None,
            body: None,
            delay_ms: None,
            ..MockUpstreamSpec::default()
        },
    )
    .await?;

    let up_sse = RunningMockUpstream::spawn(
        "sse".to_owned(),
        MockUpstreamSpec {
            protocol: UpstreamProtocol::Http1,
            mode: UpstreamMode::SseHeartbeat,
            status: None,
            body: None,
            delay_ms: None,
            ..MockUpstreamSpec::default()
        },
    )
    .await?;

    let listen_addr = allocate_ephemeral_loopback_addr()?;
    let initial_conf = build_tier1_conf(
        listen_addr,
        up_v1.addr,
        up_ws.addr,
        up_sse.addr,
        up_slow.addr,
        "epoch-0",
    );

    let mut proc = RunningNginoraProcess::start(
        &nginora_bin,
        "tier1-zero-drop",
        &initial_conf,
        listen_addr,
        &BTreeMap::new(),
    )
    .await?;
    let initial_pid = proc.pid();

    // Verify full HTTP request/response readiness (and NginoraSignalWatch registration) before load
    let warmup = send_raw_http1(
        listen_addr,
        &CaseRequest {
            method: "GET".to_owned(),
            host: Some("reload.example.test".to_owned()),
            raw_uri: "/api/warmup".to_owned(),
            http_version: None,
            client_ip: None,
            headers: BTreeMap::new(),
            body: None,
            tls_sni: None,
        },
        Duration::from_secs(3),
    )
    .await?;
    if warmup.status != 200 {
        return Err(ConformanceError::AssertionFailed {
            suite: "reload_zero_drop".to_owned(),
            case_id: "tier1-warmup".to_owned(),
            detail: format!("warmup returned {}", warmup.status),
        });
    }

    let stop_flag = Arc::new(AtomicBool::new(false));
    let http_failures = Arc::new(AtomicUsize::new(0));
    let http_successes = Arc::new(AtomicUsize::new(0));

    // Spawn 8 concurrent HTTP load generators mixing fast + in-flight slow (60ms) requests
    let mut load_handles = Vec::new();
    for worker_id in 0..8_usize {
        let stop = Arc::clone(&stop_flag);
        let fails = Arc::clone(&http_failures);
        let ok_cnt = Arc::clone(&http_successes);
        load_handles.push(tokio::spawn(async move {
            let mut iter: usize = 0;
            while !stop.load(Ordering::Relaxed) {
                iter = iter.saturating_add(1);
                let uri = if (worker_id + iter).is_multiple_of(5) {
                    "/slow/op"
                } else {
                    "/api/ping"
                };
                let req = CaseRequest {
                    method: "GET".to_owned(),
                    host: Some("reload.example.test".to_owned()),
                    raw_uri: uri.to_owned(),
                    http_version: None,
                    client_ip: None,
                    headers: BTreeMap::new(),
                    body: None,
                    tls_sni: None,
                };
                match send_raw_http1(listen_addr, &req, Duration::from_secs(2)).await {
                    Ok(resp) if resp.status == 200 => {
                        ok_cnt.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {
                        fails.fetch_add(1, Ordering::Relaxed);
                    }
                }
                tokio::time::sleep(Duration::from_millis(6)).await;
            }
        }));
    }

    // Open a persistent RFC 6455 WebSocket (`101 Switching Protocols`) connection across all
    // SIGHUP reloads and verify continuous bidirectional frame echo!
    let ws_stop = Arc::clone(&stop_flag);
    let ws_handle = tokio::spawn(async move {
        let Ok(mut stream) = TcpStream::connect(listen_addr).await else {
            return Err("WebSocket TCP connect failed".to_owned());
        };
        let _ = stream.set_nodelay(true);
        let hs = concat!(
            "GET /ws HTTP/1.1\r\n",
            "Host: reload.example.test\r\n",
            "Upgrade: websocket\r\n",
            "Connection: Upgrade\r\n",
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
            "Sec-WebSocket-Version: 13\r\n\r\n"
        );
        if stream.write_all(hs.as_bytes()).await.is_err() {
            return Err("WebSocket handshake write failed".to_owned());
        }
        let mut hs_buf = Vec::with_capacity(512);
        let mut scratch = [0_u8; 256];
        loop {
            if hs_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
            match tokio::time::timeout(Duration::from_secs(2), stream.read(&mut scratch)).await {
                Ok(Ok(0)) => return Err("WebSocket handshake closed prematurely".to_owned()),
                Ok(Ok(n)) => {
                    if let Some(chunk) = scratch.get(..n) {
                        hs_buf.extend_from_slice(chunk);
                    }
                }
                Ok(Err(e)) => return Err(format!("WebSocket handshake read error: {e}")),
                Err(_) => return Err("WebSocket 101 handshake timed out".to_owned()),
            }
        }
        let hs_text = String::from_utf8_lossy(&hs_buf);
        if !hs_text.starts_with("HTTP/1.1 101") {
            return Err(format!("expected WebSocket 101 upgrade, got: {hs_text}"));
        }

        let mut seq: u64 = 0;
        while !ws_stop.load(Ordering::Relaxed) {
            seq = seq.saturating_add(1);
            let msg = format!("ws-frame-{seq}");
            let mask: [u8; 4] = [0x12, 0x34, 0x56, 0x78];
            let msg_bytes = msg.as_bytes();
            let mut frame = Vec::with_capacity(6 + msg_bytes.len());
            frame.push(0x81); // FIN + text frame
            frame.push(0x80 | u8::try_from(msg_bytes.len()).unwrap_or(0)); // MASK bit + len (< 126)
            frame.extend_from_slice(&mask);
            for (idx, &b) in msg_bytes.iter().enumerate() {
                let m = mask.get(idx % 4).copied().unwrap_or(0);
                frame.push(b ^ m);
            }
            if stream.write_all(&frame).await.is_err() || stream.flush().await.is_err() {
                return Err("WebSocket frame write failed during SIGHUP reload".to_owned());
            }

            let mut hdr = [0_u8; 2];
            if tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut hdr))
                .await
                .map_err(|_| "WebSocket echo read timed out".to_owned())?
                .is_err()
            {
                return Err("WebSocket closed unexpectedly during SIGHUP reload".to_owned());
            }
            let plen = usize::from(hdr.get(1).copied().unwrap_or(0) & 0x7f);
            let mut payload = vec![0_u8; plen];
            if tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut payload))
                .await
                .map_err(|_| "WebSocket payload read timed out".to_owned())?
                .is_err()
            {
                return Err("WebSocket payload EOF during SIGHUP reload".to_owned());
            }
            if payload != msg_bytes {
                return Err(format!(
                    "WebSocket echo mismatch: expected {msg:?}, got {:?}",
                    String::from_utf8_lossy(&payload)
                ));
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        if seq == 0 {
            return Err("WebSocket exchanged 0 echo frames".to_owned());
        }
        Ok(())
    });

    // Open a persistent SSE stream across all SIGHUP reloads and verify continuous chunks
    let sse_stop = Arc::clone(&stop_flag);
    let sse_handle = tokio::spawn(async move {
        let Ok(mut stream) = TcpStream::connect(listen_addr).await else {
            return Err("SSE TCP connect failed".to_owned());
        };
        let req =
            "GET /sse HTTP/1.1\r\nHost: reload.example.test\r\nAccept: text/event-stream\r\n\r\n";
        if stream.write_all(req.as_bytes()).await.is_err() {
            return Err("SSE request write failed".to_owned());
        }
        let mut buf = [0_u8; 512];
        let mut chunks_seen: usize = 0;
        while !sse_stop.load(Ordering::Relaxed) {
            match tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf)).await {
                Ok(Ok(0)) => return Err("SSE stream unexpectedly closed during reload".to_owned()),
                Ok(Ok(_n)) => {
                    chunks_seen = chunks_seen.saturating_add(1);
                }
                Ok(Err(e)) => return Err(format!("SSE read error during reload: {e}")),
                Err(_) => return Err("SSE heartbeat stalled >2s during reload".to_owned()),
            }
        }
        if chunks_seen == 0 {
            return Err("SSE stream received 0 heartbeat chunks".to_owned());
        }
        Ok(())
    });

    // Execute 6 consecutive Tier-1 SIGHUP reloads switching `v1 <-> v2` and updating headers
    for reload_idx in 1..=6_usize {
        let target_up = if reload_idx % 2 == 1 {
            up_v2.addr
        } else {
            up_v1.addr
        };
        let epoch_tag = format!("epoch-{reload_idx}");
        let next_conf = build_tier1_conf(
            listen_addr,
            target_up,
            up_ws.addr,
            up_sse.addr,
            up_slow.addr,
            &epoch_tag,
        );
        let tmp_conf = proc.conf_path.with_extension("conf.tmp");
        tokio::fs::write(&tmp_conf, &next_conf).await?;
        tokio::fs::rename(&tmp_conf, &proc.conf_path).await?;

        send_posix_signal(initial_pid, "HUP").await?;

        // Wait up to 1.5s for the new epoch header to appear on fresh requests
        let wait_deadline = Instant::now() + Duration::from_millis(1500);
        let mut observed_new_epoch = false;
        while Instant::now() < wait_deadline {
            let probe_req = CaseRequest {
                method: "GET".to_owned(),
                host: Some("reload.example.test".to_owned()),
                raw_uri: "/api/check".to_owned(),
                http_version: None,
                client_ip: None,
                headers: BTreeMap::new(),
                body: None,
                tls_sni: None,
            };
            let resp = send_raw_http1(listen_addr, &probe_req, Duration::from_secs(2)).await?;
            if resp
                .headers
                .get("x-reload-epoch")
                .is_some_and(|v| v == &epoch_tag)
            {
                observed_new_epoch = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        if !observed_new_epoch {
            stop_flag.store(true, Ordering::Relaxed);
            return Err(ConformanceError::AssertionFailed {
                suite: "reload_zero_drop".to_owned(),
                case_id: "tier1-sighup-epoch-propagation".to_owned(),
                detail: format!(
                    "SIGHUP reload #{reload_idx} (`{epoch_tag}`) did not take effect within 1.5s"
                ),
            });
        }

        // Verify daemon PID never changed (in-process ArcSwap, zero worker respawn)
        if proc.pid() != initial_pid || proc.try_wait()?.is_some() {
            stop_flag.store(true, Ordering::Relaxed);
            return Err(ConformanceError::AssertionFailed {
                suite: "reload_zero_drop".to_owned(),
                case_id: "tier1-pid-invariance".to_owned(),
                detail: "daemon exited or changed PID during Tier-1 SIGHUP reload".to_owned(),
            });
        }
    }

    // Reload #7: Inject a deliberately broken `.conf` -> `-t` must fail and SIGHUP must keep epoch-6 alive!
    let broken_conf = "worker_processes 2;\nhttp { server { unknown_broken_directive_xyz 123 } }\n";
    tokio::fs::write(&proc.conf_path, broken_conf).await?;
    let broken_check = AsyncCommand::new(&nginora_bin)
        .arg("-t")
        .arg("-c")
        .arg(&proc.conf_path)
        .output()
        .await
        .map_err(|e| {
            ConformanceError::Process(format!("failed to run `-t` on broken conf: {e}"))
        })?;
    if broken_check.status.success() {
        stop_flag.store(true, Ordering::Relaxed);
        return Err(ConformanceError::AssertionFailed {
            suite: "reload_zero_drop".to_owned(),
            case_id: "tier1-broken-conf-rejected".to_owned(),
            detail: "expected `nginora -t` to fail on broken config, but exited 0".to_owned(),
        });
    }

    send_posix_signal(initial_pid, "HUP").await?;
    tokio::time::sleep(Duration::from_millis(120)).await;

    // Traffic MUST continue uninterrupted on `epoch-6`!
    let post_broken_resp = send_raw_http1(
        listen_addr,
        &CaseRequest {
            method: "GET".to_owned(),
            host: Some("reload.example.test".to_owned()),
            raw_uri: "/api/after-broken-reload".to_owned(),
            http_version: None,
            client_ip: None,
            headers: BTreeMap::new(),
            body: None,
            tls_sni: None,
        },
        Duration::from_secs(2),
    )
    .await?;

    stop_flag.store(true, Ordering::Relaxed);
    for h in load_handles {
        let _ = h.await;
    }
    let ws_outcome = ws_handle
        .await
        .map_err(|e| ConformanceError::Process(format!("WebSocket task join error: {e}")))?;
    if let Err(ws_err) = ws_outcome {
        return Err(ConformanceError::AssertionFailed {
            suite: "reload_zero_drop".to_owned(),
            case_id: "tier1-websocket-stream-survival".to_owned(),
            detail: ws_err,
        });
    }

    let sse_outcome = sse_handle
        .await
        .map_err(|e| ConformanceError::Process(format!("SSE task join error: {e}")))?;

    if let Err(sse_err) = sse_outcome {
        return Err(ConformanceError::AssertionFailed {
            suite: "reload_zero_drop".to_owned(),
            case_id: "tier1-sse-stream-survival".to_owned(),
            detail: sse_err,
        });
    }

    if post_broken_resp.status != 200
        || post_broken_resp
            .headers
            .get("x-reload-epoch")
            .map(String::as_str)
            != Some("epoch-6")
    {
        return Err(ConformanceError::AssertionFailed {
            suite: "reload_zero_drop".to_owned(),
            case_id: "tier1-deterministic-rollback".to_owned(),
            detail: format!(
                "expected active epoch-6 to survive broken reload, got status={} headers={:?}",
                post_broken_resp.status, post_broken_resp.headers
            ),
        });
    }

    let total_fails = http_failures.load(Ordering::Relaxed);
    let total_oks = http_successes.load(Ordering::Relaxed);
    if total_fails != 0 || total_oks == 0 {
        let stderr_dump = tokio::fs::read_to_string(proc.tempdir.path().join("nginora-stderr.log"))
            .await
            .unwrap_or_default();
        return Err(ConformanceError::AssertionFailed {
            suite: "reload_zero_drop".to_owned(),
            case_id: "tier1-zero-dropped-requests".to_owned(),
            detail: format!(
                "expected 0 failed requests under concurrent SIGHUP load, got {total_fails} failures ({total_oks} succeeded); slow_stats={:?} v1_stats={:?} v2_stats={:?}; nginora stderr:\n{stderr_dump}",
                up_slow.stats(),
                up_v1.stats(),
                up_v2.stats(),
            ),
        });
    }

    drop(proc);
    up_v1.shutdown().await;
    up_v2.shutdown().await;
    up_slow.shutdown().await;
    up_ws.shutdown().await;
    up_sse.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tier2_listener_upgrade_zero_dropped_connections() -> Result<(), ConformanceError> {
    let nginora_bin = ensure_nginora_binary()?;

    let up_fast = RunningMockUpstream::spawn(
        "fast".to_owned(),
        MockUpstreamSpec {
            protocol: UpstreamProtocol::Http1,
            mode: UpstreamMode::StaticStatus,
            status: Some(200),
            body: Some("fast-ok".to_owned()),
            delay_ms: None,
            ..MockUpstreamSpec::default()
        },
    )
    .await?;

    let up_slow = RunningMockUpstream::spawn(
        "slow".to_owned(),
        MockUpstreamSpec {
            protocol: UpstreamProtocol::Http1,
            mode: UpstreamMode::StaticStatus,
            status: Some(200),
            body: Some("slow-drained-ok".to_owned()),
            delay_ms: Some(220),
            ..MockUpstreamSpec::default()
        },
    )
    .await?;

    let addr_1 = allocate_ephemeral_loopback_addr()?;
    let addr_2 = allocate_ephemeral_loopback_addr()?;
    let sock_dir = tempfile::TempDir::new()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(sock_dir.path(), std::fs::Permissions::from_mode(0o700))?;
    }
    let upgrade_sock = sock_dir.path().join("upgrade.sock");

    let conf_v1 = build_tier2_conf(addr_1, None, up_fast.addr, up_slow.addr, &upgrade_sock);
    let proc = RunningNginoraProcess::start(
        &nginora_bin,
        "tier2-zero-drop",
        &conf_v1,
        addr_1,
        &BTreeMap::new(),
    )
    .await?;

    // Launch 12 slow in-flight requests right before triggering Tier-2 upgrade
    let mut slow_tasks = Vec::new();
    for _ in 0..12_usize {
        slow_tasks.push(tokio::spawn(async move {
            let req = CaseRequest {
                method: "GET".to_owned(),
                host: Some("upgrade.example.test".to_owned()),
                raw_uri: "/slow/inflight".to_owned(),
                http_version: None,
                client_ip: None,
                headers: BTreeMap::new(),
                body: None,
                tls_sni: None,
            };
            send_raw_http1(addr_1, &req, Duration::from_secs(4)).await
        }));
    }

    // Give slow requests 40ms to enter upstream wait before sending SIGUSR2
    tokio::time::sleep(Duration::from_millis(40)).await;

    // Write new Tier-2 config adding `addr_2` listener and trigger upgrade via SIGUSR2
    let conf_v2 = build_tier2_conf(
        addr_1,
        Some(addr_2),
        up_fast.addr,
        up_slow.addr,
        &upgrade_sock,
    );
    let tmp_conf = proc.conf_path.with_extension("conf.tmp");
    tokio::fs::write(&tmp_conf, &conf_v2).await?;
    tokio::fs::rename(&tmp_conf, &proc.conf_path).await?;

    send_posix_signal(proc.pid(), "USR2").await?;

    // Wait for newly added listener `addr_2` to bind and serve 200 OK
    let deadline = Instant::now() + Duration::from_secs(4);
    let mut addr2_ready = false;
    while Instant::now() < deadline {
        let probe = CaseRequest {
            method: "GET".to_owned(),
            host: Some("upgrade.example.test".to_owned()),
            raw_uri: "/api/new-listener".to_owned(),
            http_version: None,
            client_ip: None,
            headers: BTreeMap::new(),
            body: None,
            tls_sni: None,
        };
        if let Ok(resp) = send_raw_http1(addr_2, &probe, Duration::from_millis(500)).await
            && resp.status == 200
        {
            addr2_ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Every single pre-upgrade slow request on `addr_1` MUST complete with 200 OK!
    for task in slow_tasks {
        let res = task
            .await
            .map_err(|e| ConformanceError::Process(format!("slow task join failed: {e}")))??;
        if res.status != 200 || res.body_text() != "slow-drained-ok" {
            return Err(ConformanceError::AssertionFailed {
                suite: "reload_zero_drop".to_owned(),
                case_id: "tier2-slow-request-drain".to_owned(),
                detail: format!(
                    "in-flight slow request failed during Tier-2 upgrade: status={} body={:?}",
                    res.status,
                    res.body_text()
                ),
            });
        }
    }

    if !addr2_ready {
        return Err(ConformanceError::AssertionFailed {
            suite: "reload_zero_drop".to_owned(),
            case_id: "tier2-new-listener-active".to_owned(),
            detail: format!(
                "newly added listener {addr_2} did not become ready within 4s after SIGUSR2"
            ),
        });
    }

    // Original listener `addr_1` must also continue serving traffic cleanly
    let addr1_check = send_raw_http1(
        addr_1,
        &CaseRequest {
            method: "GET".to_owned(),
            host: Some("upgrade.example.test".to_owned()),
            raw_uri: "/api/original-listener".to_owned(),
            http_version: None,
            client_ip: None,
            headers: BTreeMap::new(),
            body: None,
            tls_sni: None,
        },
        Duration::from_secs(2),
    )
    .await?;
    if addr1_check.status != 200 {
        return Err(ConformanceError::AssertionFailed {
            suite: "reload_zero_drop".to_owned(),
            case_id: "tier2-original-listener-active".to_owned(),
            detail: format!("original listener {addr_1} returned {}", addr1_check.status),
        });
    }

    // Clean up any upgraded daemon PID written to `pid_path`
    if let Ok(pid_txt) = tokio::fs::read_to_string(&proc.pid_path).await
        && let Ok(new_pid) = pid_txt.trim().parse::<u32>()
        && new_pid != proc.pid()
    {
        let _ = send_posix_signal(new_pid, "TERM").await;
    }

    drop(proc);
    up_fast.shutdown().await;
    up_slow.shutdown().await;
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tier2_upgrade_without_reuseport_preserves_listeners_admin_and_metrics()
-> Result<(), ConformanceError> {
    use tokio::net::UnixStream;

    let nginora_bin = ensure_nginora_binary()?;

    let up_fast = RunningMockUpstream::spawn(
        "fast-no-reuseport".to_owned(),
        MockUpstreamSpec {
            protocol: UpstreamProtocol::Http1,
            mode: UpstreamMode::StaticStatus,
            status: Some(200),
            body: Some("fast-no-reuseport-ok".to_owned()),
            delay_ms: None,
            ..MockUpstreamSpec::default()
        },
    )
    .await?;

    let up_slow = RunningMockUpstream::spawn(
        "slow-no-reuseport".to_owned(),
        MockUpstreamSpec {
            protocol: UpstreamProtocol::Http1,
            mode: UpstreamMode::StaticStatus,
            status: Some(200),
            body: Some("slow-no-reuseport-ok".to_owned()),
            delay_ms: Some(250),
            ..MockUpstreamSpec::default()
        },
    )
    .await?;

    let listen_addr = allocate_ephemeral_loopback_addr()?;
    let metrics_addr = allocate_ephemeral_loopback_addr()?;
    let runtime_dir = tempfile::TempDir::new()?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(runtime_dir.path(), std::fs::Permissions::from_mode(0o750))?;
    }
    let upgrade_sock = runtime_dir.path().join("upgrade.sock");
    let admin_sock = runtime_dir.path().join("admin.sock");

    // Intentionally omit `reuseport` on `listen` (exact standard Nginx syntax) to exercise
    // Pingora `BootstrapService` -> `ReadyAwareListeningService` `SCM_RIGHTS` FD inheritance!
    let conf = format!(
        r#"worker_processes 1;
daemon off;
grace_period_seconds 1;
graceful_shutdown_timeout_seconds 5;
upgrade_sock {upgrade_sock};

events {{ worker_connections 256; }}

admin_api {{
    listen unix:{admin_sock} mode=0600;
}}

metrics {{
    listen {metrics_addr};
    path /metrics;
}}

http {{
    upstream fast_pool {{ server {fast_up}; }}
    upstream slow_pool {{ server {slow_up}; }}

    server {{
        listen {listen_addr};
        server_name localhost;

        location /slow/ {{
            proxy_pass http://slow_pool;
        }}

        location / {{
            proxy_pass http://fast_pool;
        }}
    }}
}}
"#,
        upgrade_sock = upgrade_sock.display(),
        admin_sock = admin_sock.display(),
        fast_up = up_fast.addr,
        slow_up = up_slow.addr,
    );

    let mut proc = RunningNginoraProcess::start(
        &nginora_bin,
        "tier2-no-reuseport",
        &conf,
        listen_addr,
        &BTreeMap::new(),
    )
    .await?;
    let old_pid = proc.pid();

    // Launch slow in-flight requests right before triggering `SIGUSR2`
    let mut slow_tasks = Vec::new();
    for _ in 0..8_usize {
        slow_tasks.push(tokio::spawn(async move {
            let req = CaseRequest {
                method: "GET".to_owned(),
                host: Some("localhost".to_owned()),
                raw_uri: "/slow/inflight".to_owned(),
                http_version: None,
                client_ip: None,
                headers: BTreeMap::new(),
                body: None,
                tls_sni: None,
            };
            send_raw_http1(listen_addr, &req, Duration::from_secs(6)).await
        }));
    }

    tokio::time::sleep(Duration::from_millis(40)).await;
    send_posix_signal(old_pid, "USR2").await?;

    // Wait for predecessor (`old_pid`) to complete Pingora's 5s CLOSE_TIMEOUT + 1s grace period and exit
    let drain_deadline = Instant::now() + Duration::from_secs(12);
    let mut old_exited = false;
    while Instant::now() < drain_deadline {
        if proc.try_wait()?.is_some() {
            old_exited = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    if !old_exited {
        return Err(ConformanceError::AssertionFailed {
            suite: "reload_zero_drop".to_owned(),
            case_id: "tier2-no-reuseport-old-exit".to_owned(),
            detail: format!("predecessor PID {old_pid} did not exit within 12s after SIGUSR2"),
        });
    }

    // 1. All slow in-flight requests must have completed cleanly
    for task in slow_tasks {
        let res = task
            .await
            .map_err(|e| ConformanceError::Process(format!("slow task join failed: {e}")))??;
        if res.status != 200 || res.body_text() != "slow-no-reuseport-ok" {
            return Err(ConformanceError::AssertionFailed {
                suite: "reload_zero_drop".to_owned(),
                case_id: "tier2-no-reuseport-slow-drain".to_owned(),
                detail: format!(
                    "expected 200 slow-no-reuseport-ok, got status={} body={:?}",
                    res.status,
                    res.body_text()
                ),
            });
        }
    }

    // 2. PID file must now point to a different, live successor PID
    let new_pid_txt = tokio::fs::read_to_string(&proc.pid_path).await?;
    let new_pid: u32 =
        new_pid_txt
            .trim()
            .parse()
            .map_err(|e| ConformanceError::AssertionFailed {
                suite: "reload_zero_drop".to_owned(),
                case_id: "tier2-no-reuseport-pid-handoff".to_owned(),
                detail: format!("invalid pid file '{new_pid_txt}': {e}"),
            })?;
    if new_pid == old_pid {
        return Err(ConformanceError::AssertionFailed {
            suite: "reload_zero_drop".to_owned(),
            case_id: "tier2-no-reuseport-pid-handoff".to_owned(),
            detail: format!("expected PID file to switch from {old_pid}, still {new_pid}"),
        });
    }

    // 3. Zero bind-retry loops and zero panics in stderr across both processes
    let stderr_dump = tokio::fs::read_to_string(proc.tempdir.path().join("nginora-stderr.log"))
        .await
        .unwrap_or_default();
    if stderr_dump.contains("is in use, will try again") || stderr_dump.contains("panicked") {
        let _ = send_posix_signal(new_pid, "TERM").await;
        return Err(ConformanceError::AssertionFailed {
            suite: "reload_zero_drop".to_owned(),
            case_id: "tier2-no-reuseport-zero-bind-race".to_owned(),
            detail: format!("unexpected bind retry/panic during Tier-2 upgrade:\n{stderr_dump}"),
        });
    }

    // 4. Successor listener continues serving HTTP traffic cleanly after predecessor exited
    let post_req = CaseRequest {
        method: "GET".to_owned(),
        host: Some("localhost".to_owned()),
        raw_uri: "/".to_owned(),
        http_version: None,
        client_ip: None,
        headers: BTreeMap::new(),
        body: None,
        tls_sni: None,
    };
    let post_resp = send_raw_http1(listen_addr, &post_req, Duration::from_secs(3)).await?;
    if post_resp.status != 200 || post_resp.body_text() != "fast-no-reuseport-ok" {
        let _ = send_posix_signal(new_pid, "TERM").await;
        return Err(ConformanceError::AssertionFailed {
            suite: "reload_zero_drop".to_owned(),
            case_id: "tier2-no-reuseport-post-exit-http".to_owned(),
            detail: format!(
                "expected 200 fast-no-reuseport-ok after old exit, got status={} body={:?}",
                post_resp.status,
                post_resp.body_text()
            ),
        });
    }

    // 5. Admin UDS socket was NOT unlinked by predecessor shutdown and answers `/v1/health`
    if std::fs::symlink_metadata(&admin_sock).is_err() {
        let _ = send_posix_signal(new_pid, "TERM").await;
        return Err(ConformanceError::AssertionFailed {
            suite: "reload_zero_drop".to_owned(),
            case_id: "tier2-no-reuseport-admin-uds-preserved".to_owned(),
            detail: format!(
                "admin UDS socket '{}' disappeared after predecessor exited",
                admin_sock.display()
            ),
        });
    }
    let mut uds_stream = UnixStream::connect(&admin_sock).await?;
    uds_stream
        .write_all(b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await?;
    let mut admin_raw = Vec::new();
    uds_stream.read_to_end(&mut admin_raw).await?;
    let admin_str = String::from_utf8_lossy(&admin_raw);
    if !admin_str.starts_with("HTTP/1.1 200 OK") {
        let _ = send_posix_signal(new_pid, "TERM").await;
        return Err(ConformanceError::AssertionFailed {
            suite: "reload_zero_drop".to_owned(),
            case_id: "tier2-no-reuseport-admin-uds-health".to_owned(),
            detail: format!("unexpected admin UDS /v1/health reply: {admin_str}"),
        });
    }

    // 6. Metrics listener rebound cleanly on successor after predecessor released port
    let metrics_deadline = Instant::now() + Duration::from_secs(4);
    let mut metrics_ok = false;
    while Instant::now() < metrics_deadline {
        let m_req = CaseRequest {
            method: "GET".to_owned(),
            host: Some("localhost".to_owned()),
            raw_uri: "/metrics".to_owned(),
            http_version: None,
            client_ip: None,
            headers: BTreeMap::new(),
            body: None,
            tls_sni: None,
        };
        if let Ok(m_resp) = send_raw_http1(metrics_addr, &m_req, Duration::from_secs(1)).await
            && m_resp.status == 200
        {
            metrics_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    if !metrics_ok {
        let _ = send_posix_signal(new_pid, "TERM").await;
        return Err(ConformanceError::AssertionFailed {
            suite: "reload_zero_drop".to_owned(),
            case_id: "tier2-no-reuseport-metrics-rebound".to_owned(),
            detail: format!("metrics endpoint {metrics_addr}/metrics did not recover on successor"),
        });
    }

    let _ = send_posix_signal(new_pid, "TERM").await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    drop(proc);
    up_fast.shutdown().await;
    up_slow.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn tier2_upgrade_succeeds_after_atomic_binary_replacement() -> Result<(), ConformanceError> {
    use std::os::unix::fs::PermissionsExt as _;

    let nginora_bin = ensure_nginora_binary()?;
    let up = RunningMockUpstream::spawn(
        "atomic-upgrade".to_owned(),
        MockUpstreamSpec {
            protocol: UpstreamProtocol::Http1,
            mode: UpstreamMode::StaticStatus,
            status: Some(200),
            body: Some("atomic-upgrade-ok".to_owned()),
            delay_ms: None,
            ..MockUpstreamSpec::default()
        },
    )
    .await?;

    let bin_stage = tempfile::TempDir::new()?;
    let bin_dir = bin_stage.path().join("bin");
    tokio::fs::create_dir_all(&bin_dir).await?;
    let live_bin = bin_dir.join("nginora");
    tokio::fs::copy(&nginora_bin, &live_bin).await?;
    std::fs::set_permissions(&live_bin, std::fs::Permissions::from_mode(0o755))?;

    let listen_addr = allocate_ephemeral_loopback_addr()?;
    let upgrade_sock = bin_stage.path().join("upgrade.sock");
    let conf = format!(
        r#"worker_processes 1;
daemon off;
error_log stderr info;
grace_period_seconds 1;
graceful_shutdown_timeout_seconds 3;
upgrade_sock {upgrade_sock};

events {{ worker_connections 128; }}

http {{
    upstream app {{ server {upstream}; }}
    server {{
        listen {listen_addr} reuseport default_server;
        server_name localhost;
        location / {{
            proxy_pass http://app;
        }}
    }}
}}
"#,
        upgrade_sock = upgrade_sock.display(),
        upstream = up.addr,
    );

    let mut proc = RunningNginoraProcess::start(
        &live_bin,
        "tier2-atomic-binary-replace",
        &conf,
        listen_addr,
        &BTreeMap::new(),
    )
    .await?;
    let old_pid = proc.pid();

    // Atomically replace the running binary while old_pid holds its unlinked inode open
    // (on Linux this turns `/proc/<old_pid>/exe` into `".../bin/nginora (deleted)"`).
    let staged_new_bin = bin_dir.join("nginora.new");
    tokio::fs::copy(&nginora_bin, &staged_new_bin).await?;
    std::fs::set_permissions(&staged_new_bin, std::fs::Permissions::from_mode(0o755))?;
    tokio::fs::rename(&staged_new_bin, &live_bin).await?;

    send_posix_signal(old_pid, "USR2").await?;

    let drain_deadline = Instant::now() + Duration::from_secs(12);
    let mut old_exited = false;
    while Instant::now() < drain_deadline {
        if proc.try_wait()?.is_some() {
            old_exited = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    if !old_exited {
        return Err(ConformanceError::AssertionFailed {
            suite: "reload_zero_drop".to_owned(),
            case_id: "tier2-atomic-replace-old-exit".to_owned(),
            detail: format!("predecessor PID {old_pid} did not exit within 12s after SIGUSR2"),
        });
    }

    let pid_deadline = Instant::now() + Duration::from_secs(5);
    let mut new_pid = old_pid;
    while Instant::now() < pid_deadline {
        if let Ok(new_pid_txt) = tokio::fs::read_to_string(&proc.pid_path).await
            && let Ok(parsed) = new_pid_txt.trim().parse::<u32>()
            && parsed != old_pid
        {
            new_pid = parsed;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    if new_pid == old_pid {
        let stderr_log = tokio::fs::read_to_string(proc.tempdir.path().join("nginora-stderr.log"))
            .await
            .unwrap_or_default();
        return Err(ConformanceError::AssertionFailed {
            suite: "reload_zero_drop".to_owned(),
            case_id: "tier2-atomic-replace-new-pid".to_owned(),
            detail: format!(
                "expected new successor PID != {old_pid}, got {new_pid}; stderr:\n{stderr_log}"
            ),
        });
    }

    let post_resp = send_raw_http1(
        listen_addr,
        &CaseRequest {
            method: "GET".to_owned(),
            host: Some("localhost".to_owned()),
            raw_uri: "/post-upgrade".to_owned(),
            http_version: None,
            client_ip: None,
            headers: BTreeMap::new(),
            body: None,
            tls_sni: None,
        },
        Duration::from_secs(3),
    )
    .await?;
    if post_resp.status != 200 || post_resp.body_text() != "atomic-upgrade-ok" {
        let _ = send_posix_signal(new_pid, "TERM").await;
        return Err(ConformanceError::AssertionFailed {
            suite: "reload_zero_drop".to_owned(),
            case_id: "tier2-atomic-replace-traffic".to_owned(),
            detail: format!(
                "expected 200 atomic-upgrade-ok after upgrade, got status={} body={:?}",
                post_resp.status,
                post_resp.body_text()
            ),
        });
    }

    let _ = send_posix_signal(new_pid, "TERM").await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    drop(proc);
    up.shutdown().await;
    Ok(())
}
