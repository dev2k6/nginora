# Changelog

All notable changes to **Nginora** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
as defined in [docs/BUILD_AND_RELEASE.md](docs/BUILD_AND_RELEASE.md#9-versioning-support-window--deprecation-policy).

---

## [Unreleased]

### Planned
- 24-hour continuous soak (B6) and 4-hour nightly LibFuzzer release qualification toward `v1.0.0` GA.

---

## [0.1.6] - 2026-12-21

### Added
- **Scoped `send_timeout` & `chunked_transfer_encoding` (`http` / `server` / `location`)**: Added Tier-1 soft-reloadable `send_timeout` (default `60s`) and `chunked_transfer_encoding` (default `on`) with full inheritance across `http`, `server`, `location`, and nested `location` blocks (`chunked_transfer_encoding off;` applies to HTTP/1.1 close-delimited responses such as SSE and is a no-op on HTTP/2 & HTTP/3).
- **Scoped `proxy_request_buffering` (`http` / `server` / `location`)**: Added Tier-1 soft-reloadable `proxy_request_buffering` (default `on`). When `off`, streaming uploads disable retry buffering and body-bearing `proxy_next_upstream` replays while preserving `NGN-SEC-009` bounded prefix WAF inspection on inspectable MIME types.
- **Scoped MIME, Charset & Body Timeout Directives (`http` / `server` / `location`)**: Extended `default_type`, `types {}`, `charset` (including `charset off;`), and `client_body_timeout` to `server` and `location` scopes with full inheritance; empty `types { }` cleanly clears inherited and built-in MIME mappings so all files fall back to `default_type`.
- **Scoped Compression Field-Level Inheritance (`http` / `server` / `location`)**: Extended `gzip`, `gzip_types`, `gzip_min_length`, `gzip_comp_level`, `gzip_vary`, `brotli`, and `zstd` to `server` and `location` scopes with field-level inheritance (`http → server → location → nested location`).
- **Pattern-Aware `NGN-E0103` PCRE Look-Around Auto-Hints & Docs**: Upgraded linear-time regex validation diagnostics (`NGN-E0103`) to detect PCRE look-ahead, look-behind, and backreferences and emit actionable rewrite hints (including the drop-in `location ^~ /.well-known/` + `location ~ /\.` Nginx-precedence replacement for `/\.(?!well-known)`), filtered individually invalid patterns before aggregate `RegexSet` validation to suppress duplicate unspanned errors, and documented migration examples in [docs/CONFIG_SYNTAX_AND_NGINX_COMPAT.md](docs/CONFIG_SYNTAX_AND_NGINX_COMPAT.md#46-regular-expression-engine--migrating-pcre-look-around-patterns).

### Security
- **FD-Pinned `O_NOFOLLOW` & TOCTOU-Free Filesystem Hardening**: Replaced path-based file operations with `rustix` FD-pinned `O_NOFOLLOW` verification across ACME storage, WebDAV (`PUT`/`MKCOL`/`COPY`/`MOVE`/`DELETE`), L2 disk cache, static file serving and `StaticFileCache` inode/mtime revalidation, SSI includes, `.htaccess`, TLS PEM/CA loaders, `.htpasswd`/`auth_jwt_key_file`, and Wasm module loaders—rejecting symlinks, FIFOs, and oversized files without blocking.
- **Bounded Memory, Concurrency & Cardinality Guards**: Enforced HTTP/3 QUIC `128 MiB` aggregate body-buffer cap with `512` max connections, `16` concurrent request/uni streams per connection, and strict HTTP/1.1 & HTTP/3 response framing; capped `autoindex` enumeration at 4,096 entries (`NGN-SEC-076`); added strict FastCGI `Content-Length` enforcement; bounded ACME HTTP-01 challenge registry capacity/payload size; hardened Admin `AuthFailureLimiter`, `ClusterReplayCache`, and `HMAC` replay-cache saturation handling with transactional cluster tombstone caps; and added `RuntimeOverlay` plus consistent-hash peer/weight cardinality limits.
- **Dependency & Supply-Chain Hardening**: Upgraded `hickory-resolver` to `0.26.2` (preserving per-nameserver ports) and `prometheus` to `0.14`, pinned explicit `version = "0.1.6"` on internal workspace path dependencies, and updated `deny.toml` to v2 (`unsound = "all"`).

---

## [0.1.4] - 2026-12-16

### Added
- **React 19 SSR Admin Control Plane Dashboard (`/dashboard`)**: Rewrote the embedded `/dashboard` SRE UI using React 19, Vite, and Tailwind CSS v4 with pre-rendered SSR HTML + single-file IIFE `/dashboard/app.js` embedded via `include_str!` (zero runtime Node.js required for `cargo build`), strict `script-src 'self'` CSP, memory-only Bearer token lifecycle, and live telemetry, upstream weight/state controls, WAF ban management, cache purge, and ACME cert status.
- **CI Frontend & Drift Gate**: Added Node 22 + `pnpm --frozen-lockfile --ignore-scripts`, `tsc --noEmit`, Vite bundle build, `node --check`, and `git diff --exit-code` embedded asset drift verification to `.github/workflows/ci.yml` and `.github/workflows/release.yml`.

### Security
- **75/75 Security Audit Remediations (`NGN-AUDIT-001`..`075`)**: Hardened proxy chunked/early-body WAF buffering and `Upgrade` handling, router/FastCGI `X-Accel-Redirect` and path traversal checks, WAF CRS anchors & bounded Zstd decompression & TLS-pinned Redis RESP2 (`rediss://`), ACME SSRF/DNS pinning and exclusive `acme-tls/1` ALPN, Admin API mTLS OU enforcement, `AuthFailureLimiter` `429` protection, `ClusterReplayCache` nonce verification, `SecretString` rehydration/redaction, telemetry log control-character escaping, and CLI root fail-closed policy + `0700` `upgrade_sock` directory handling.
- **Dashboard & Packaging Hardening**: Paused background dashboard polling on `401`/`429` or open Auth modal to prevent `AuthFailureLimiter` self-lockout, added `10s` `AbortController` fetch timeouts and single-flight/stale-response guards, permitted top-level `GET /dashboard` navigation under `Sec-Fetch-Site: cross-site` (`navigate`/`document` only), pinned exact `dashboard-ui` dependencies, added `.dockerignore`, and stripped `node_modules`/`dist`/`.DS_Store` from release tarballs.

---

## [0.1.2] - 2026-12-16

### Added
- **Nginx & Apache HTTP Compatibility**: Added `satisfy any | all;`, async `limit_rate` / `limit_rate_after`, `valid_referers` + `$invalid_referer`, pure-Rust `ssi` / `ssi_types` / `ssi_silent_errors`, opt-in `.htaccess` / `allow_override` (bounded mtime cache + `.ht*` `403`), hardened WebDAV core (`dav_methods PUT DELETE MKCOL COPY MOVE`, `create_full_put_path`, `dav_access`), and `add_trailer` (HTTP/2 trailing `HEADERS` frames + `Trailer:` header declaration), validated by E2E and `nginx 1.31.8` differential tests.
- **Wave 1 & 2 Enterprise Capabilities**: Added L4 TCP/UDP `stream {}` proxying (`ssl_preread`), HTTP/3 QUIC (`quinn` + `rustls`), L1+L2 disk caching, native edge auth (`auth_basic*`, `auth_jwt*`, `auth_apikey*`, `auth_hmac*`), `wasm_filter`, GeoIP `.mmdb`, Redis RESP2 GCRA, AWS Route53 SigV4 DNS-01 ACME, `syslog:` / reopenable `error_log` / OTLP gRPC `:4317`, `cluster {}` sync, and `nginora top`.

### Changed
- Bumped workspace MSRV to Rust `1.88` (Edition `2024`).

---

## [0.1.1] - 2026-12-14

### Added
- Passive TLS client fingerprinting: JA3 and JA4 computed from the raw `ClientHello` by a pre-TLS hook on every TLS listener (OpenSSL and rustls backends), exposed as `$ssl_ja3`, `$ssl_ja3_string`, `$ssl_ja4`, `$ssl_ja4_r` and as `ja3`/`ja4` in the JSON access log. Usable in `map`, `if`, `proxy_set_header`, `log_format` and `limit_req_zone` keys.
- `tls_client_hello` fuzz target and a Wireshark-verified regression corpus of real `ClientHello`s (`crates/nginora-waf/tests/fixtures/client_hello/`).
- Wire-level HAProxy PROXY protocol v1/v2 parsing on HTTP, HTTPS, and UDS listeners.

### Fixed
- Fixed Tier-2 `SCM_RIGHTS` upgrade `BootstrapService` -> `ReadyAwareListeningService` dependency ordering on non-`reuseport` listeners and hardened admin UDS/metrics handoff.
- Workspace manifests no longer fail to load on recent Cargo (`default-features = false` on `nginora-proxy`/`nginora-admin` members).

---

## [0.1.0] - 2026-12-13

### Added
- **11-Crate Acyclic Rust Workspace** (Rust `1.85+`, Edition 2024, **Cloudflare Pingora `0.9.1`**):
  - `nginora-ast` (Layer 0): Zero-copy Nginx `.conf` lexer, recursive-descent parser, lossless spanned AST, and idempotent `.conf` formatter (`16/16` tests).
  - `nginora-config` (Layer 1): Deterministic sorted glob `include` resolver (cycle `NGN-E0005` / depth-16 `NGN-E0006`), AST-to-IR lowering, context inheritance (`add_header ... inherit;` & `NGN-W0201`/`NGN-W0202`), all 26 `DiagnosticCode` variants with `miette` caret rendering, `SecretString` (`ZeroizeOnDrop` + `"[REDACTED]"`), `ConfigDiff::classify()`, and `RuntimeOverlay` (`12/12` tests).
  - `nginora-router` (Layer 2): 5-tier `server_name`, 5-tier hybrid `location` + `matchit` parameterized routes, all 16 static & variable `proxy_pass` URI rewrite rules, pre-classified static zero-alloc `HeaderTemplate`, and lazy memoized `VarEngine` (`54` built-in `VarId`s + `map`/`geo`/`split_clients`) (`10/10` tests).
  - `nginora-waf` (Layer 2): `IpRadixTrie` CIDR/ASN ACLs, anti-spoofing `RealIpResolver`, fixed-capacity `CachePadded` sharded 4-way exact GCRA `limit_req` + Redis Lua client, atomic `ConnLimiter`, `pingora-limits` CMS flood detector, linear-time `aho-corasick` + `regex` OWASP CRS (`crs_core`/`crs_strict`, PL 1–4), bounded `<= 10:1` decompression guard, and stateless HMAC WebCrypto SHA-256 JS/PoW challenge (`10/10` tests).
  - `nginora-acme` (Layer 2): `instant-acme` `0.8.6` HTTP-01, RFC 8737 TLS-ALPN-01 (`id-pe-acmeIdentifier`), and DNS-01 (Cloudflare, Route53, webhook), atomic `0700`/`0600` persistence (`spawn_blocking`), HA renewal leases, and jittered renewal scheduler (`7/7` tests).
  - `nginora-fastcgi` (Layer 2): Pure-Rust async FastCGI v1.0 client over TCP/UDS with cross-thread `FCGI_KEEP_CONN` pooling and stale-socket recovery (`10/10` tests).
  - `nginora-telemetry` (Layer 2): All 17/17 canonical `nginora_*` Prometheus metrics, strict W3C `traceparent`/`tracestate` + OTLP/HTTP JSON exporter, 20-field structured JSON + Nginx `log_format` non-blocking access logging with `SIGUSR1` atomic reopen, and RFC 9562 UUIDv7 `RequestId` (`7/7` tests).
  - `nginora-proxy` (Layer 3): Immutable `RuntimeSnapshot` + `SnapshotCompiler` (`ArcSwap::load_full()` pinned once per request), `NginoraProxy` (`impl ProxyHttp`), `LocalResponseWriter`, Pingora native `enable_retry_buffering()` pre-upstream WAF body inspection, strict post-`101` WebSocket `Upgrade` gating (`CVE-2026-2833`), dynamic SNI `NginoraTlsAccept`, all 5 LB algorithms, active TCP/HTTP/HTTPS/gRPC health checks, dynamic TTL-aware `hickory-resolver` DNS + SSRF `upstream_deny_cidrs`, `MemCache` + `CacheLock` caching, `auth_request`, `mirror`, streaming `zstd`/`br`/`gzip`, and path-traversal-hardened static file serving (`6/6` tests).
  - `nginora-admin` (Layer 4): Isolated 2-thread Axum `0.8` Control Plane exposing all 25/25 OpenAPI 3.1 `/v1/*` endpoints (+ 5 extensions & `/api/v1/*` alias), UDS `0660` `SO_PEERCRED` + mTLS + constant-time `subtle` Bearer auth, 3-tier RBAC, `If-Match` concurrency, compact IR rollback ring buffer, and tamper-evident SHA-256 hash-chained `admin-audit.jsonl` (`6/6` tests).
  - `nginora-cli` (Layer 5): Drop-in Nginx CLI (`-c`, `-p`, `-t`, `-T`, `-q`, `-s reload|stop|quit|reopen|upgrade`, `-g`, `-v`, `-V`, `-u`, `-d`) + `fmt`/`lint`/`audit`/`diff`/`dump`/`reload`/`upgrade`/`acme`/`explain-route`/`api` subcommands, custom `NginoraSignalWatch` (`ShutdownSignalWatch`), pre-Tokio `ServerConf::daemon`, and `sd_notify` (`15/15` tests).
  - `nginora-conformance`: Declarative YAML conformance runner + wire-exact HTTP/1.1/WS/SSE/FastCGI mock upstreams + live `nginx` differential oracle (`NGINORA_DIFF_NGINX=1`) (`4/4` tests).
- **White-Box Security Hardening (`75 / 75` Findings `NGN-SEC-001`..`075` Remediated)**:
  - **Fail-Closed Directives & Validation**: `auth_basic` / `auth_basic_user_file` and unsupported `geo` sub-directives (`proxy`, `ranges`, `include`, `proxy_recursive`, `delete`) fail closed with `NGN-E0199`; `rate_limit_backend` enforces `NGN-E0150` (`fail_closed`) / `NGN-W0220` (`fail_open`, `--strict` error).
  - **Runtime Security Enforcement**: Promoted & enforced `disable_symlinks` (with unconditional `NGN-SEC-035` canonical root containment), `limit_except`, `proxy_cache_bypass`/`proxy_no_cache` + RFC 9111 `private`/`Set-Cookie`/`Vary` shared-cache isolation (`NGN-SEC-003`), `large_client_header_buffers` (`414`/`431`, `NGN-SEC-019`), `http2_max_concurrent_streams`, `underscores_in_headers`, default `upstream_deny_cidrs` SSRF protection (`NGN-SEC-005`), live TLS SNI-vs-`Host` `421 Misdirected Request` (`NGN-SEC-036`), `auth_request` redirect-SSRF blocking (`NGN-SEC-007`), chunked pre-upstream WAF inspection on `proxy_pass` & `fastcgi_pass` (`NGN-SEC-009`/`010`), mTLS `ssl_verify_client`/`ssl_client_certificate`/`ssl_verify_depth`, and fail-closed pre-serve POSIX privilege drop (`NGN-SEC-012`/`014`) + unified `ControlPlaneCoordinator` (`NGN-SEC-015`).
  - **CI, Systemd & Packaging Hardening**: `RuntimeDirectoryMode=0750`, `--locked` `fuzz/` audit in `.github/workflows/security.yml`, `deny.toml` strict advisories, CSPRNG `getrandom` + `O_NOFOLLOW` + `0600` atomic file writes, `Zeroizing` key buffers, and `NGN-SEC-074` stale-binary detection in `nginora-conformance`.
- **End-to-End Verification, Conformance, Benchmarks & Fuzzing**:
  - **18/18** conformance YAML suites (`112/112` runtime cases, `2/2` compile-error cases), **73/73** live differential parity cases against official `nginx 1.31.8` (`0` unregistered divergences), and `6/6` `live_security_conformance` tests.
  - **5 top-level integration suites (`42/42` PASS)**: `tests/fastcgi_e2e.rs` (`6/6`), `tests/waf_security_integration.rs` (`12/12`), `tests/acme_tls_integration.rs` (`9/9`), `tests/admin_api_integration.rs` (`12/12`), and `tests/reload_zero_drop.rs` (`3/3`).
  - **Security & Invariant Audit**: `11/11` crates verified `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]`, `0` `#[allow]` bypasses, `0` hot-path `Mutex`/`RwLock`/`DashMap`/`fancy-regex` (`auditor-security` `11/11` PASS).
  - **26 Post-Remediation Microbenchmarks (`benches/micro_benchmarks.rs`)** + matched Nginora-vs-Nginx benchmark scripts (`benches/scripts/`): all `4/4` SLO gates passing (`100k`-route lookup P99 `500.5 ns`, combined WAF overhead P99 `11.42 µs`, 64 KiB ReDoS P99 `778.98 µs`, 1,000-vhost compile P99 `208.12 ms`).
  - **5 Fuzz Targets (`fuzz/Cargo.toml`)**: `conf_parser`, `uri_proxy_pass`, `waf_engine`, `var_expansion`, and `fastcgi_codec` (offline seed-corpus replay tests PASS, `0` panics).
- **Operations, Packaging, Examples & CI/CD**:
  - 5 turnkey production `.conf` templates under `examples/production/` (all passing `nginora -t --strict` & `nginora audit`).
  - Complete Linux/Kubernetes deployment manifests under `packaging/{systemd,logrotate,debian,rpm,k8s}/`.
  - Observability stack under `deploy/monitoring/` (Grafana dashboard wiring all 17/17 `nginora_*` metrics, Prometheus SLO/security/TLS alert rules, Alertmanager, OTel Collector).
  - Production GitHub Actions pipelines under `.github/workflows/{ci,security,release}.yml`.
  - Code-verified implementation report at [docs/COMPATIBILITY_REPORT.md](docs/COMPATIBILITY_REPORT.md).
- **Live Linux Production Deployment, Iterative Optimization & Hardening (`nginora.com` / `zylno`)**:
  - **Live Linux Runtime Fixes (`801b027`)**: Preserved disk config reload when `allow_api_config_push off;`, enforced cert-less `ssl_reject_handshake on;` per listener on ACME ports, and enabled automatic `IPV6_V6ONLY` on dual-stack `[::]:port` wildcard bindings sharing IPv4 ports.
  - **Round 2 & 3 Hot-Path & Security Hardening (`7871068`, `340182c`)**: Hardened `auth_request` header forwarding, `disable_symlinks off` child overrides, OWASP CRS SQLi/RCE/LFI rules (`930_130`/`931_130`/`932_100`/`932_160`/`941_180`/`942_170`/`942_200`), bounded lock-free `StaticFileCache`, `StackAscii` formatters, `OnceLock` Prometheus handles, per-thread UUIDv7/trace entropy, zero-alloc host/location matching, and dynamic response header gating.
  - **Memory & Worker Consolidation (`017cd79`)**: Canonical `Arc<CrsRuleSet>` deduplication & Tier-1 reload reuse in `WafEngine` + consolidated Pingora TCP/TLS listener `Service` groups (`multi_listener` routing via `session.server_addr()` with zero-alloc IP-family wildcard fallback). Verified on live VPS `zylno`: reduced worker threads **`40 -> 23`**, dropped post-15-reload RSS growth from `793.0M` to **`103.0 MiB` (`+0.3 MiB` delta across 15 reloads, `17,056/17,056` HTTP `200`, `0` errors)**, Edge P99 **`3.18ms`** (`68,255 RPS`), WAF Flood `403` **`49,795 RPS`**, `300/300` live E2E conformance pass, and hardened production deployment on `nginora.com` (`46.5M` steady cgroup RAM, `/etc/logrotate.d/nginora` + `nginora -s reopen`).
  - **Manifest & Packaging Hygiene (`8bc4eff`)**: Eliminated all Cargo manifest warnings, removed unused `rand` workspace dev-dependency, and aligned repository URLs across `Cargo.toml`, `systemd`, Debian/RPM packaging, and `.github/workflows/release.yml` to `https://github.com/dev2k6/nginora`.

### Architecture & Blueprint Baseline
- Complete production architecture and specification blueprint (`v1.0-spec`) targeting **Cloudflare Pingora (`>= 0.9.1`)** and Rust `1.85+` (Edition 2024):
  - Master specification ([SPECS.md](SPECS.md)) covering `FR-001`–`FR-095`, `NFR-001`–`NFR-018`, quantitative SLOs, and 10 explicit Nginx OSS pain-point resolutions (`G1`–`G10`).
  - AI Agent & Contributor Operating Manual ([AGENTS.md](AGENTS.md)) and Contribution Guidelines ([CONTRIBUTING.md](CONTRIBUTING.md)).
  - Control Plane / Data Plane architecture ([docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)): 11-crate acyclic Cargo workspace, Pingora `ProxyHttp` lifecycle, `LocalResponseWriter`, compact IR rollback ring buffer, and hot-path allocation/cache-line budget.
  - Formal `.conf` EBNF grammar, 16-case static + variable `proxy_pass` truth table, stock Ubuntu/Debian/Alpine distro compatibility matrix, `auth_request`, `mirror`, `split_clients`, `nginora-fastcgi`, and `NGN-E/W/I` diagnostic code registry ([docs/CONFIG_SYNTAX_AND_NGINX_COMPAT.md](docs/CONFIG_SYNTAX_AND_NGINX_COMPAT.md)).
  - Hybrid $O(k)$ Nginx-exact / `matchit` router, load balancing, active health checks, dynamic TTL-aware DNS, HTTP/2 (`421 Misdirected Request`), WebSocket (`CVE-2026-2833` strict `101` gating), gRPC, SSE, static files, and `pingora-cache` / `TinyUFO` ([docs/ROUTING_AND_PROXY_ENGINE.md](docs/ROUTING_AND_PROXY_ENGINE.md)).
  - Dual-Tier Zero-Downtime Reload (`ArcSwap` + Pingora `upgrade_sock` FD handoff), synchronous UDS `nginora -s reload`, custom `ShutdownSignalWatch` bridging, and POSIX fork-safety ([docs/HOT_RELOAD_AND_LIFECYCLE.md](docs/HOT_RELOAD_AND_LIFECYCLE.md)).
  - Native in-process WAF (fixed-capacity set-associative exact GCRA + `pingora-limits` CMS + Redis Lua GCRA, OWASP CRS, Pingora early body buffering with anti-evasion guards, stateless HMAC JS/PoW challenge), `instant-acme` automated TLS, and Dynamic Control Plane Admin API ([docs/WAF_ACME_AND_ADMIN_API.md](docs/WAF_ACME_AND_ADMIN_API.md), [docs/api/openapi-admin-v1.yaml](docs/api/openapi-admin-v1.yaml)).
  - 6-layer testing strategy including 14-category Nginx Conformance Suite, `nginx:stable` Differential Oracle, Pebble ACME E2E, reload chaos, fuzzing, and `B1`–`B7` benchmarks ([docs/TESTING_STRATEGY.md](docs/TESTING_STRATEGY.md)).
  - Security threat model ([SECURITY.md](SECURITY.md), [docs/SECURITY.md](docs/SECURITY.md)), Linux operations & SRE runbooks ([docs/OPERATIONS_AND_DEPLOYMENT.md](docs/OPERATIONS_AND_DEPLOYMENT.md)), build/packaging/release lifecycle ([docs/BUILD_AND_RELEASE.md](docs/BUILD_AND_RELEASE.md)), 5-phase delivery roadmap ([docs/ROADMAP.md](docs/ROADMAP.md)), 5 ADRs (`docs/adr/`), and reference configs/fixtures (`examples/`).
- Adopted [Apache License 2.0](LICENSE) matching Cloudflare Pingora.
