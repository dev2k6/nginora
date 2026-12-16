# Production Operations, Deployment & SRE Runbook

This guide covers everything required to deploy, tune, monitor, troubleshoot, and migrate production infrastructure to **Nginora** on Linux (`systemd`), Docker, and Kubernetes. For source builds, Cargo feature profiles, `.deb`/`.rpm`/OCI packaging, artifact signing, and cutting releases, see [BUILD_AND_RELEASE.md](BUILD_AND_RELEASE.md).

---

## 1. Linux Host & Kernel Tuning

Before running Nginora at high concurrency (`> 10,000` connections or `> 50,000 RPS`), apply the following baseline `sysctl` profile (`/etc/sysctl.d/99-nginora.conf`):

```ini
# Expand TCP accept queue and backlog
net.core.somaxconn = 65535
net.ipv4.tcp_max_syn_backlog = 65535
net.core.netdev_max_backlog = 65535

# Ephemeral port range for high-throughput upstream connections
net.ipv4.ip_local_port_range = 1024 65535
net.ipv4.tcp_tw_reuse = 1

# TCP congestion control & socket buffers
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.ipv4.tcp_rmem = 4096 87380 16777216
net.ipv4.tcp_wmem = 4096 65536 16777216

# File descriptor ceiling
fs.file-max = 2097152
```

Apply with `sysctl --system`. Ensure the `nginora` service unit sets `LimitNOFILE=1048576`.

---

## 2. Packaging & Deployment

### 2.1 Multi-Arch Packages & Filesystem Standard Layout (Linux / FHS)

Prebuilt release artifacts (`scripts/release.sh`, `.github/workflows/release.yml`, and `scripts/install.sh`) ship for **both `x86_64` (`amd64`) and `aarch64` (`arm64`)** Linux targets:
- **Debian / Ubuntu (`.deb`)**: `nginora_<ver>-1_amd64.deb`, `nginora_<ver>-1_arm64.deb`
- **RHEL / Rocky / Fedora (`.rpm`)**: `nginora-<ver>-1.x86_64.rpm`, `nginora-<ver>-1.aarch64.rpm`
- **Portable Archives (`.tar.gz`)**: `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`
- **Multi-Arch OCI Image**: `linux/amd64` and `linux/arm64` distroless images built from [Dockerfile](../Dockerfile) + `packaging/docker/nginora.conf`

| Path | Ownership & Mode | Purpose |
| :--- | :--- | :--- |
| `/usr/bin/nginora` | `root:root` `0755` | Stripped release binary |
| `/etc/nginora/nginora.conf` | `root:nginora` `0640` | Root configuration file |
| `/etc/nginora/conf.d/*.conf` | `root:nginora` `0640` | Modular virtual hosts & upstreams |
| `/run/nginora/nginora.pid` | `nginora:nginora` `0644` | Active process PID |
| `/run/nginora/upgrade.sock` | `nginora:nginora` `0600` | Pingora Tier-2 UDS FD handoff socket |
| `/run/nginora/admin.sock` | `nginora:nginora-admin` `0660` | Dynamic Control Plane Admin API socket |
| `/var/lib/nginora/acme/` | `nginora:nginora` `0700` | ACME account & certificates (`0600` files) |
| `/var/lib/nginora/overlay.json` | `nginora:nginora` `0600` | Persisted Admin API runtime overlay |
| `/var/log/nginora/` | `nginora:adm` `0750` | Structured JSON access & error logs |

### 2.2 `systemd` Service Deployment
Use the hardened unit file at [examples/deploy/nginora.service](../examples/deploy/nginora.service):
- Uses `Type=notify` + `NotifyAccess=all` (`sd_notify` `READY=1` / `RELOADING=1` / `STOPPING=1` and `MAINPID=` handoff during Tier-2 binary upgrades).
- Runs as unprivileged user `nginora` with `SupplementaryGroups=nginora-admin` (allowing `0660` group ownership on `/run/nginora/admin.sock` without `EPERM`), `AmbientCapabilities=CAP_NET_BIND_SERVICE`, and strict sandboxing (`ProtectSystem=strict`, `NoNewPrivileges=true`, `PrivateTmp=true`).
- `ExecStartPre=/usr/bin/nginora -t -q -c /etc/nginora/nginora.conf` prevents broken configs from restarting the daemon.
- `ExecReload=/usr/bin/nginora -s reload` triggers Tier-1 zero-downtime `ArcSwap` reload (with pre-validation).
- **Classic `daemon on;` Tier-2 Upgrades (`nginora -s upgrade` / `SIGUSR2`)**: When running with `daemon on;`, Pingora's pre-Tokio `daemonize()` performs a POSIX double-fork where the intermediate child exits `0` and the grandchild daemon writes the new PID file and binds `upgrade_sock` (on Linux). `SignalOrchestrator` detects `daemon on;`, treats the intermediate `0` exit as expected, verifies grandchild PID transition (`new_pid != old_pid`), and waits for `upgrade_sock` readiness before draining active connections in the old master.

### 2.3 Hardened Multi-Stage Container (`Dockerfile`)
Builds multi-arch (`linux/amd64`, `linux/arm64`) with `--features openssl-vendored` (statically linking OpenSSL so the runtime binary has zero external `libssl.so.3` dependency inside `distroless/cc-debian12:nonroot`; alternatively use `--features tls-rustls`):
```dockerfile
# Stage 1: Build (statically vendored OpenSSL for distroless compatibility)
FROM rust:1.88-bookworm AS builder
WORKDIR /src
RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config perl cmake clang \
    && rm -rf /var/lib/apt/lists/*
COPY . .
RUN cargo build --release --locked --bin nginora --features openssl-vendored \
    && install -d -m 0750 /etc/nginora /etc/nginora/conf.d /tmp/nginora \
    && install -m 0640 /src/packaging/docker/nginora.conf /etc/nginora/nginora.conf \
    && /src/target/release/nginora -V \
    && /src/target/release/nginora -t -c /etc/nginora/nginora.conf

# Stage 2: Minimal Runtime (Distroless Debian nonroot — includes ca-certificates)
FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=builder /src/target/release/nginora /usr/bin/nginora
COPY --from=builder --chown=65532:65532 /etc/nginora /etc/nginora
COPY --from=builder --chown=65532:65532 /tmp/nginora /tmp/nginora
USER 65532:65532
EXPOSE 8080 8443 9100
ENTRYPOINT ["/usr/bin/nginora"]
CMD ["-c", "/etc/nginora/nginora.conf", "-g", "daemon off; shutdown_on_sigterm graceful; error_log stderr info;"]
```

### 2.4 Kubernetes Deployment Notes
- Mount `/etc/nginora/` from ConfigMap/Secret and watch changes with a lightweight reload sidecar calling `POST /v1/config/reload` over `/run/nginora/admin.sock` (or `SIGHUP` via shared process namespace).
- Wire Kubernetes probes directly to Admin API or dedicated local health listener:
  - `livenessProbe` / `readinessProbe`: `GET /v1/health` (`200 OK`).
- Set `terminationGracePeriodSeconds` slightly larger than `graceful_shutdown_timeout_seconds`, and either enable `shutdown_on_sigterm graceful;` (shown in the `Dockerfile` `CMD` above) or configure `preStop: ["nginora", "-s", "quit"]` so active connections drain cleanly before SIGKILL.

---

## 3. Observability Stack

### 3.1 Prometheus Metrics Catalog (`GET /metrics` & `GET /v1/metrics`)

| Metric Name | Type | Labels | Purpose |
| :--- | :--- | :--- | :--- |
| `nginora_http_requests_total` | Counter | `server`, `location`, `method`, `status_class` | Request volume & error rates (bounded cardinality—never raw URI!) |
| `nginora_http_request_duration_seconds` | Histogram | `server`, `location` | End-to-end latency (`buckets: 0.001..10.0`) |
| `nginora_upstream_request_duration_seconds` | Histogram | `upstream`, `server` | Backend origin response latency |
| `nginora_upstream_health_status` | Gauge | `upstream`, `server` | `1` healthy, `0.5` draining, `0` unhealthy |
| `nginora_upstream_active_connections` | Gauge | `upstream` | Live pooled/active backend connections |
| `nginora_connections_active` | Gauge | `listener` | Current downstream concurrent connections |
| `nginora_config_reload_total` | Counter | `tier`, `result` | Reload audit (`tier1_soft`/`tier2_upgrade`, `ok`/`err`) |
| `nginora_config_snapshot_epoch` | Gauge | — | Monotonic current config epoch |
| `nginora_waf_events_total` | Counter | `action`, `rule_id`, `category` | WAF blocks, detections, and challenges |
| `nginora_waf_body_truncated_total` | Counter | `server`, `location` | Inspectable request bodies truncated at `inspect_body_limit` (`on_body_limit inspect_prefix`) |
| `nginora_ratelimit_rejections_total` | Counter | `zone` | Rate-limit rejections per zone |
| `nginora_tls_cert_expiry_timestamp_seconds` | Gauge | `domain` | Unix timestamp of certificate `not_after` |
| `nginora_acme_renewal_errors_total` | Counter | `domain`, `challenge` | Failed ACME issuance/renewal attempts |
| `nginora_cache_requests_total` | Counter | `zone`, `status` | Cache `HIT`/`MISS`/`STALE`/`BYPASS` counts |
| `nginora_dns_lookup_errors_total` | Counter | `upstream` | Dynamic DNS refresh error count |
| `nginora_access_log_dropped_total` | Counter | — | Access log lines dropped due to slow disk backpressure |
| `nginora_mirror_dropped_total` | Counter | `mirror` | Shadow `mirror` requests dropped due to shadow backend congestion |

### 3.2 Recommended Alerting Rules (Prometheus)
- **High 5xx Ratio**: `sum(rate(nginora_http_requests_total{status_class="5xx"}[5m])) / sum(rate(nginora_http_requests_total[5m])) > 0.01` for `2m`.
- **All Upstream Peers Unhealthy**: `sum by (upstream) (nginora_upstream_health_status) == 0` for `30s` (Page immediately!).
- **TLS Certificate Expiring Soon / ACME Renewal Error**: `(nginora_tls_cert_expiry_timestamp_seconds - time()) < 14 * 86400` (Warning at 14d; Critical at 5d) OR `increase(nginora_acme_renewal_errors_total[1h]) > 0`.
- **Reload Validation Failure**: `increase(nginora_config_reload_total{result="err"}[5m]) > 0`.
- **Access Log Backpressure**: `increase(nginora_access_log_dropped_total[5m]) > 0`.

### 3.3 Structured JSON Access Log, `syslog:`, Reopenable `error_log` & OTLP Tracing
Enabled with `access_log /var/log/nginora/access.jsonl format=json buffer=64k flush=5s;`:
```json
{
  "ts": "2026-12-13T03:50:01.124Z",
  "request_id": "019b1420-8a11-7c30-a1f2-001122334455",
  "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
  "epoch": 15,
  "client_ip": "198.51.100.14",
  "host": "api.example.com",
  "method": "GET",
  "uri": "/v1/orders",
  "proto": "HTTP/2.0",
  "status": 200,
  "bytes_sent": 4821,
  "request_time_ms": 14.32,
  "upstream": "api_cluster",
  "upstream_addr": "10.0.1.12:8080",
  "upstream_status": 200,
  "upstream_time_ms": 13.91,
  "cache_status": "MISS",
  "waf_action": "allow",
  "waf_score": 0,
  "tls_proto": "TLSv1.3",
  "ja3": "ada70206e40642a3e4461f35503241d5",
  "ja4": "t13d1516h2_8daaf6152771_e5627efa2ab1"
}
```

### 3.4 Live Monitoring: `nginora top`, `/dashboard`, `syslog:` & OTLP Tracing
- **Terminal Live Dashboard (`nginora top`)**: Polls `GET /v1/stats` (with automatic `GET /v1/status` fallback) over Unix socket or HTTPS Admin API:
  ```bash
  nginora top                                        # Live ANSI dashboard via /run/nginora/admin.sock
  nginora top --interval 500                         # 500ms refresh (min 100ms)
  nginora top --admin-url https://127.0.0.1:9443 --token "$NGINORA_ADMIN_TOKEN"
  nginora top --once                                 # Single frame & exit 0
  nginora top --json                                 # Raw JSON telemetry snapshot & exit 0
  ```
- **Embedded SRE Web Dashboard (`GET /dashboard`)**: Served directly by `nginora-admin` (dark-mode UI visualizing RPS, status buckets, upstream health/latencies, WAF counters, cache hit rates, certificate expiry countdowns, and `cluster {}` peer sync).
- **Syslog Transport & Atomic Log Reopen**: Both `access_log` (scoped per `http`/`server`/`location`) and `error_log` support `syslog:server=<host|unix:/path>` RFC 3164 datagrams and `SIGUSR1` (`nginora -s reopen`) atomic FD rotation via `ArcSwap` without dropping entries.
- **OpenTelemetry Tracing (`tracing {}`)**: Supports both **OTLP/gRPC (`:4317`)** (`/opentelemetry.proto.collector.trace.v1.TraceService/Export`) and **OTLP/HTTP (`:4318`)** JSON batch export with W3C `traceparent`/`tracestate` propagation.
- **Nginx `stub_status`**: Enable `stub_status;` inside a `server` or `location` block for classic plain-text active connection and request counters.

---

## 4. SRE Incident Runbooks

### Runbook 1 — Sudden 502 / 503 Spike
1. Inspect live upstream health: `nginora api upstreams` (or `curl --unix-socket /run/nginora/admin.sock http://localhost/v1/upstreams`).
2. Check if active health checks ejected backends (`status: unhealthy`, `last_error`) or if DNS lookup failed (`nginora_dns_lookup_errors_total`).
3. Drain a flapping backend immediately without editing config files:
   `curl --unix-socket /run/nginora/admin.sock -X PATCH "http://localhost/v1/upstreams/api_cluster/servers?addr=10.0.1.12:8080" -d '{"state":"drain"}'`.
4. Check `error_log` for upstream connect/read timeouts or upstream TLS verification errors.

### Runbook 2 — Bad Config Pushed / Rollback Required
1. Because `nginora -s reload` validates before swapping, **syntax errors never impact traffic**.
2. If a syntactically valid config introduced a bad routing or WAF regression:
   - Execute instant nanosecond rollback via Admin API:
     `curl --unix-socket /run/nginora/admin.sock -X POST http://localhost/v1/config/rollback`
   - Verify `nginora_config_snapshot_epoch` reverted and error rate dropped.
   - Diagnose the bad route offline with `nginora explain-route --host <h> --path <p>`.

### Runbook 3 — Active L7 DDoS / Credential-Stuffing Attack
1. Remember: `nginora-admin` runs on an **isolated Tokio runtime**—it stays responsive even under heavy Data Plane load.
2. Push immediate CIDR bans with TTL (takes effect `< 5 ms` across all workers):
   `curl --unix-socket /run/nginora/admin.sock -X POST http://localhost/v1/waf/bans -d '{"cidr":"203.0.113.0/24","ttl_seconds":7200,"reason":"ddos-burst"}'`.
3. If attack is distributed across thousands of IPs, switch affected server/location to `waf { mode challenge; }` (JS/PoW clearance) and reload with `nginora -s reload` (zero dropped legitimate connections!).

### Runbook 4 — ACME Certificate Renewal Failure
1. Inspect status: `nginora acme status`.
2. Verify port `80` (HTTP-01) or `443` (TLS-ALPN-01) reachability from external internet and check `error_log` for ACME CA rate-limit or DNS-01 webhook errors.
3. Once resolved, trigger immediate renewal: `nginora acme renew --domain api.example.com`.
4. Emergency manual fallback: upload a valid cert bundle live via `POST /v1/certs/upload` (hot-swaps `CertStore` with zero restart).

### Runbook 5 — Elevated Memory or File Descriptor Usage
1. Check `nginora api status` (active connections, snapshot epoch, cached objects) and `/proc/$(cat /run/nginora/nginora.pid)/fd | wc -l`.
2. Confirm `LimitNOFILE` is `>= 1048576` and verify `cache_zone` `max_size` / `keepalive` limits are sized appropriately for host RAM.
3. Check if a Tier-2 upgrade left an old process draining long-lived streams longer than expected (inspect `graceful_shutdown_timeout_seconds`).

---

## 5. Zero-Downtime Nginx → Nginora Migration Playbook

1. **Offline Validation**: Copy production `/etc/nginx/` to `/etc/nginora/` and run:
   ```bash
   nginora -t -c /etc/nginora/nginx.conf
   nginora audit -c /etc/nginora/nginx.conf
   ```
2. **Resolve Audit Findings**:
   - Address any `NGN-E0199` unsupported legacy directives (e.g., replace `load_module` C modules with native `waf {}` / `brotli` / `headers`).
   - Review `NGN-W0201` (`add_header` wiping) and `NGN-W0205` (`proxy_pass` slash traps) warnings.
3. **Route Verification**: Spot-check critical URLs with `nginora explain-route` and optionally run your config through `nginora-conformance` differential mode against your current `nginx`.
4. **Shadow / Canary Cutover**:
   - Deploy Nginora on 1 canary edge node (or alternate port with traffic mirroring).
   - Compare P50/P99 latency, status distribution, and RSS memory in Prometheus/Grafana against Nginx nodes for 24–72 hours.
5. **Progressive Rollout**: Replace Nginx edge nodes progressively while keeping `nginora -s reload` hooked into existing automation/CI pipelines.
6. **Unlock Nginora Native Capabilities**: Once baseline parity is confirmed, progressively enable active `health_check`, dynamic `dns_resolver`, built-in `acme` (retiring Certbot), native `waf`, and `admin_api`.
