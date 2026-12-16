# Nginora

**Cloudflare Pingora Core + Drop-in Nginx Configuration Shell.**

Nginora is a production-grade, memory-safe reverse proxy, API gateway, and Web Application Firewall (WAF) written in Rust on top of [Cloudflare Pingora](https://github.com/cloudflare/pingora) (`>= 0.9.1`). It preserves **native Nginx `.conf` configuration syntax and runtime routing semantics** while eliminating Nginx OSS's architectural bottlenecks and commercial paywalls.

---

## Why Nginora?

Nginx revolutionized web serving two decades ago, but its C multi-process architecture and open-source feature boundaries create painful operational ceilings for modern infrastructure:

- **Memory Safety & Efficiency**: Written in Rust (`#![forbid(unsafe_code)]` across all Nginora crates) with Pingora's multi-threaded Tokio work-stealing runtime and shared upstream connection pools—eliminating C memory-corruption CVEs and avoiding Nginx's per-worker connection pool multiplication.
- **Zero-Downtime, Zero-Spike Hot Reload**: Standard `nginx -s reload` forks an entire new fleet of worker processes, doubling RAM and leaving zombie workers alive for hours when WebSocket/gRPC/SSE clients stay connected. Nginora introduces a **Dual-Tier Reload Engine**:
  - **Tier 1 (Soft Reload via `ArcSwap`)**: Atomically swaps routing, upstreams, WAF rules, rate limits, headers, and TLS certificates in nanoseconds—zero worker respawns, zero memory spikes, zero dropped streams.
  - **Tier 2 (Graceful Upgrade via Pingora FD Handoff)**: Transfers listening sockets over a Unix Domain Socket when bind ports change or during live binary upgrades.
- **Enterprise Features Without the Paywall**: Active HTTP/TCP/gRPC health checks, TTL-respecting dynamic upstream DNS re-resolution, live Dynamic Control Plane Admin API & embedded SRE `/dashboard` (`cluster {}` multi-node sync), built-in zero-copy Rust WAF & Anti-DDoS (OWASP CRS, GeoIP `.mmdb`, Redis RESP2 GCRA, `950xxx` outbound leakage), automatic ACME/Let's Encrypt TLS (ECDSA + RSA-2048/4096, Route53 SigV4, EAB), HTTP/3 QUIC, L4 `stream {}` (`ssl_preread`), native JWT/API-Key/HMAC/Basic auth, sandboxed `wasm_filter`, L1+L2 disk caching, and Prometheus/OpenTelemetry (`:4317` gRPC & `:4318` HTTP)/`syslog:`/`nginora top` observability—all built in.
- **True 1-to-1 Drop-in Nginx Replacement (`nginx` → `nginora`)**: Keep your battle-tested `/etc/nginx/nginx.conf`, `mime.types`, `sites-enabled/*`, `http {}`, `stream {}`, `server {}`, `location {}`, `upstream {}`, `proxy_pass` (static & variable), `fastcgi_pass` (PHP-FPM + caching), `auth_basic`, `auth_request`, `satisfy`, `limit_rate`, `valid_referers`, `ssi`, opt-in `.htaccess` + `allow_override`, WebDAV `dav_methods`, `add_trailer`, `mirror`, `split_clients`, `sub_filter`, `proxy_cookie_*`, `stub_status`, `rewrite`, `map`, and distro tuning directives with zero rewrites—validated continuously by an automated **Nginx Behavioral Conformance & Differential Testing Suite** against official `nginx:stable`.

---

## Comparison Matrix

| Capability | Nginora | Nginx OSS | Nginx Plus | Caddy | Pingap |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Core Engine** | Rust / Pingora (`>= 0.9.1`) | C (multi-process) | C (multi-process) | Go (`net/http`) | Rust / Pingora |
| **Memory Safety** | Rust (`forbid(unsafe_code)`) | Manual C | Manual C | Go GC | Rust |
| **Config Format** | **Native Nginx `.conf`** + Nginora blocks + JSON API | Nginx `.conf` | Nginx `.conf` | Caddyfile / JSON | TOML |
| **Drop-in Distro `nginx.conf` + PHP-FPM** | **Yes (stock Ubuntu/Debian/Alpine + native FastCGI + `stream {}`)** | Native | Native | No (rewrite) | No (TOML) |
| **Shared Upstream Conn Pool** | Yes (cross-thread) | No (per-worker) | No (per-worker) | Yes | Yes |
| **Hot Reload Without Worker Respawn** | **Yes (Tier-1 `ArcSwap`)** + Tier-2 FD handoff (incl. `daemon on;`) | No (forks workers) | No (forks workers) | Yes (in-process) | Partial / restart |
| **Active Health Checks** | **Native (TCP/HTTP/HTTPS/gRPC)** | Passive only | Commercial only | HTTP only | Basic |
| **Dynamic Upstream DNS TTL** | **Native** | Hacky (`set` + `resolver`) | Native | Native | Basic |
| **Protocols** | **H1 / H2 (downstream & upstream) / H3 QUIC / gRPC / WS / L4 `stream {}`** | H1 / H2 / H3 / gRPC / Stream | H1 / H2 / H3 / gRPC / Stream | H1 / H2 / H3 | H1 / H2 / gRPC |
| **Built-in WAF & Anti-DDoS** | **Native Rust (CRS PL 1–4 + `950xxx` + GeoIP `.mmdb` + Exact GCRA/CMS/Redis RESP2 + PoW Challenge)** | ModSecurity C++ (external) | App Protect (paid) | External plugins | Plugins |
| **Edge Auth & Extensibility** | **Native (`auth_basic`, `auth_jwt`, `auth_apikey`, `auth_hmac`, `auth_request`, `wasm_filter`)** | `auth_basic` / `auth_request` | + JWT | Plugins | Plugins |
| **Automatic ACME / Let's Encrypt** | **Native (`instant-acme`: HTTP-01, TLS-ALPN-01, Route53/CF/Webhook DNS-01, EAB, RSA/ECDSA)** | External (Certbot) | External | Native | Native |
| **Dynamic Admin API & UI** | **Native REST/JSON + `/dashboard` + `nginora top` + `cluster {}` sync** | None | Commercial API | Native JSON API | Web UI / API |
| **Observability** | Prometheus + OTel (gRPC `:4317` & HTTP `:4318`) + `syslog:` + JSON logs + `stub_status` | 7-counter `stub_status` | Commercial metrics | Prometheus | Prometheus |

---

## Architecture Overview

Nginora cleanly separates the **Control Plane** (parsing, validation, compilation, ACME, Admin API) from the lock-free **Data Plane** (Pingora Tokio workers reading immutable snapshots via `ArcSwap`).

```mermaid
flowchart LR
    subgraph ControlPlane["Control Plane"]
        CONF[".conf Files & Globs"] --> PARSER["nginora-ast (Lexer/Parser)"]
        PARSER --> COMPILER["nginora-config (Validator, Linter, IR)"]
        API["nginora-admin (UDS/mTLS REST API)"] --> MERGE["Overlay & Snapshot Builder"]
        ACME["nginora-acme (instant-acme)"] --> CERT["ArcSwap CertStore"]
        COMPILER --> MERGE
        MERGE --> SNAP["ArcSwap RuntimeSnapshot"]
    end

    subgraph DataPlane["Data Plane (Pingora Core)"]
        CLIENT["Clients (H1/H2/WS/gRPC)"] --> TLS["TlsAccept (Dynamic SNI)"]
        CERT -.-> TLS
        TLS --> WAF["nginora-waf (Early/Request Filter)"]
        WAF --> ROUTER["nginora-router (5-tier Host + Hybrid Location)"]
        SNAP -.-> WAF
        SNAP -.-> ROUTER
        ROUTER --> UPSTREAM["LoadBalancer + Active Health + Dynamic DNS"]
        UPSTREAM --> BACKEND["Upstreams (H1/H2/gRPC/WS)"]
        UPSTREAM --> TELEM["nginora-telemetry (Prometheus/OTel/JSON Logs)"]
    end
```

---

## Installation

Install prebuilt multi-arch Linux binaries (`x86_64`/`amd64` and `aarch64`/`arm64` `.deb`, `.rpm`, or portable `.tar.gz` with automatic `SHA256SUMS` verification and Tier-2 zero-downtime upgrade if already running):

```bash
# Install latest release (auto-detects Linux x86_64/aarch64, glibc/musl, deb/rpm/tar)
curl -fsSL https://nginora.com/install.sh | sudo sh

# Pin a specific version or install binary-only without systemd
curl -fsSL https://nginora.com/install.sh | sudo sh -s -- --version v0.1.4
curl -fsSL https://nginora.com/install.sh | sh -s -- --no-systemd
```

---

## Quick Start (Target Production UX)

### 1. Write or Reuse an Nginx `.conf` File

Nginora runs vanilla Nginx configs (`examples/nginx-dropin.conf`) out of the box and unlocks native extensions seamlessly (`examples/nginora.conf`):

```nginx
worker_processes auto;

admin_api {
    listen unix:/run/nginora/admin.sock mode=0660;
}

acme {
    email ops@example.com;
    storage /var/lib/nginora/acme;
    challenge http-01;
}

http {
    dns_resolver 1.1.1.1 8.8.8.8 valid=30s;

    upstream api_cluster {
        least_conn;
        server api-1.internal:8080 weight=3;
        server api-2.internal:8080 weight=2;
        keepalive 128;

        health_check interval=5s timeout=2s rise=2 fall=3
                     type=http uri=/healthz expect_status=200-299;
    }

    server {
        listen 80;
        listen 443 ssl http2;
        server_name api.example.com;
        acme on;

        waf {
            mode block;
            ruleset crs_core;
            anomaly_threshold 5;
        }

        location /v1/ {
            proxy_pass http://api_cluster;
            proxy_http_version 2;
            proxy_set_header Host $host;
            proxy_set_header X-Real-IP $remote_addr;
            add_header Strict-Transport-Security "max-age=63072000" always inherit;
        }
    }
}
```

### 2. Validate, Audit, and Reload With Zero Downtime

```bash
# Validate syntax, semantics, and Nginx compatibility
nginora -t -c /etc/nginora/nginora.conf

# Run compatibility & security lint audit (catches add_header traps, unsafe if, etc.)
nginora audit -c /etc/nginora/nginora.conf --strict

# Explain exact route resolution for a request (dry-run debugger)
nginora explain-route --host api.example.com --path /v1/orders

# Tier-1 Soft Reload (nanosecond ArcSwap pointer swap, zero worker respawn)
nginora -s reload

# Tier-2 Graceful Binary / Listener Upgrade (Pingora UDS FD handoff)
nginora -s upgrade

# Live terminal metrics & health dashboard
nginora top

# Push an emergency IP ban live via Admin API without editing files
curl --unix-socket /run/nginora/admin.sock -X POST http://localhost/v1/waf/bans \
  -H "Content-Type: application/json" \
  -d '{"cidr": "203.0.113.42/32", "ttl_seconds": 3600, "reason": "credential-stuffing"}'
```

---

## Documentation Index

### Core Governance & Specifications
- [AGENTS.md](AGENTS.md) — AI Coding Agent & Developer Operating Manual (invariants, crate rules, directive SOP, verification gates)
- [SPECS.md](SPECS.md) — Master Normative Specification (SLOs, FR/NFR catalog, Nginx pain-point resolutions, scope boundaries)
- [CONTRIBUTING.md](CONTRIBUTING.md) — Contribution workflow, coding invariants, and PR checklist
- [SECURITY.md](SECURITY.md) — GitHub Security Policy, private vulnerability reporting, and patch SLAs
- [CHANGELOG.md](CHANGELOG.md) — Keep-a-Changelog release history
- [LICENSE](LICENSE) — Apache License 2.0 (aligned with Cloudflare Pingora)

### Architecture & Subsystem Designs
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — Control Plane / Data Plane architecture, Pingora `ProxyHttp` lifecycle, `ArcSwap` state model, dynamic SNI
- [docs/CONFIG_SYNTAX_AND_NGINX_COMPAT.md](docs/CONFIG_SYNTAX_AND_NGINX_COMPAT.md) — Formal `.conf` EBNF grammar, precedence algorithms, `proxy_pass` truth table, directive compatibility matrix, IR schema
- [docs/ROUTING_AND_PROXY_ENGINE.md](docs/ROUTING_AND_PROXY_ENGINE.md) — Hybrid $O(k)$ Nginx/Radix router, load balancing, active health checks, dynamic DNS, HTTP/2, WebSocket, gRPC, caching
- [docs/HOT_RELOAD_AND_LIFECYCLE.md](docs/HOT_RELOAD_AND_LIFECYCLE.md) — Dual-Tier Zero-Downtime Reload (`ArcSwap` + Pingora FD handoff), CLI specification, POSIX signals
- [docs/WAF_ACME_AND_ADMIN_API.md](docs/WAF_ACME_AND_ADMIN_API.md) — Native Rust WAF & Anti-DDoS, `instant-acme` auto-TLS, Dynamic Control Plane Admin API
- [docs/api/openapi-admin-v1.yaml](docs/api/openapi-admin-v1.yaml) — Formal OpenAPI 3.1.0 machine-readable contract for the `/v1/*` Admin API

### Quality, Security, Operations & Roadmap
- [docs/TESTING_STRATEGY.md](docs/TESTING_STRATEGY.md) — 6-layer testing blueprint: Parser/Fuzz, Nginx Conformance Suite, Differential `nginx:stable` Oracle, Reload/Chaos/Pebble/WAF verification, Benchmarks
- [docs/SECURITY.md](docs/SECURITY.md) — STRIDE threat model, smuggling/ReDoS/Slowloris/SSRF mitigations, memory safety policy, supply-chain security
- [docs/OPERATIONS_AND_DEPLOYMENT.md](docs/OPERATIONS_AND_DEPLOYMENT.md) — Kernel tuning, `systemd`/Docker/Kubernetes deployment, Prometheus/OTel observability, SRE runbooks, Nginx migration playbook
- [docs/BUILD_AND_RELEASE.md](docs/BUILD_AND_RELEASE.md) — End-to-end build, Cargo feature profiles, `.deb`/`.rpm`/tarball/OCI packaging, CycloneDX SBOM & `cosign` signing, release runbook, hotfix & rollback lifecycle
- [docs/ROADMAP.md](docs/ROADMAP.md) — 5-phase production delivery plan and measurable exit criteria

### Architecture Decision Records (ADRs)
- [ADR-0001](docs/adr/0001-nginx-conf-primary-syntax-with-serde-ir.md) — Native Nginx `.conf` primary syntax compiled to typed `serde` IR
- [ADR-0002](docs/adr/0002-dual-tier-hot-reload-arcswap-and-fd-handoff.md) — Dual-Tier Hot Reload (`ArcSwap` soft swap + Pingora UDS FD handoff)
- [ADR-0003](docs/adr/0003-hybrid-router-nginx-precedence-and-radix-tree.md) — Hybrid $O(k)$ router preserving exact Nginx `server_name` and `location` precedence
- [ADR-0004](docs/adr/0004-tls-backend-openssl-default-with-pluggable-rustls.md) — `pingora-openssl` default TLS backend with pluggable `TlsProvider` (`pingora-rustls` opt-in)
- [ADR-0005](docs/adr/0005-native-rust-waf-and-acme-in-process.md) — Native in-process Rust WAF and `instant-acme` engine

### Reference Configurations & Test Fixtures
- [examples/nginora.conf](examples/nginora.conf) — Full production Nginora config with extensions
- [examples/nginx-dropin.conf](examples/nginx-dropin.conf) — Pure vanilla Nginx drop-in compatibility config
- [examples/deploy/nginora.service](examples/deploy/nginora.service) — Hardened `systemd` unit file
- [examples/conformance/location-precedence.yaml](examples/conformance/location-precedence.yaml) — Declarative Nginx conformance fixture example
