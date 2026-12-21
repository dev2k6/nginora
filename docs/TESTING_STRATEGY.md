# Testing, Nginx Conformance & Verification Strategy

Because Nginora makes two strong engineering promises—**(1) preserving native Nginx `.conf` syntax and routing semantics**, and **(2) solving the reliability, performance, reload, WAF, ACME, and control-plane gaps Nginx OSS cannot solve**—testing is treated as a first-class architectural pillar.

This document specifies Nginora's **6-layer verification framework**, including the `nginora-conformance` harness, the **Differential Testing Oracle against official `nginx:stable`**, fuzzing/property-testing suites, zero-drop reload & chaos suites, Pebble ACME E2E tests, benchmarks, and release CI/CD gates.

---

## 1. The 6-Layer Testing Pyramid

```mermaid
flowchart TB
    L6["Layer 6: Performance, 24h Soak & Chaos Benchmarks (wrk2 / oha / h2load / RSS & FD leak checks)"]
    L5["Layer 5: Nginora Differentiator E2E Suites (Zero-Drop Tier1/2 Reload, Dynamic DNS, Active HC, WAF, Pebble ACME, Admin API)"]
    L4["Layer 4: Differential Testing Oracle (Identical .conf + HTTP Corpus vs Official nginx:stable)"]
    L3["Layer 3: Nginx Behavioral Conformance Suite (nginora-conformance YAML Fixtures inspired by nginx-tests)"]
    L2["Layer 2: Property-Based Testing (proptest) & Continuous Fuzzing (cargo-fuzz / libFuzzer)"]
    L1["Layer 1: Fast Unit & Snapshot Tests (Lexer/AST insta snapshots, IR validation, Router, WAF, Vars)"]

    L6 --> L5 --> L4 --> L3 --> L2 --> L1
```

| Layer | Crate / Location | Run Frequency | Coverage / Pass Gate |
| :--- | :--- | :--- | :--- |
| **L1: Unit & Snapshot** | `crates/*/src/**` | Every commit & PR | `>= 85%` line coverage on `ast`, `config`, `router`, `waf`; `100%` pass |
| **L2: Property & Fuzz** | `crates/*/tests/`, `fuzz/` | Quick `proptest` on PR; `cargo-fuzz` nightly (`>= 4h`) | `0` panics, `0` timeouts, `0` OOMs |
| **L3: Nginx Conformance** | `crates/nginora-conformance/`, `tests/conformance/` | Every PR | `100%` pass across all Tier-1 & Tier-2 fixtures |
| **L4: Differential Oracle** | `tests/differential/` (`nginx:stable` container) | Every PR touching parser/router/proxy + Nightly | `0` undocumented divergences from `nginx:stable` |
| **L5: Differentiator E2E** | `tests/e2e/` (Reload, DNS, HC, WAF, Pebble, Admin) | Every PR (core subset) + Nightly (full) | `0` dropped connections, `0` 5xx on reloads, `100%` pass |
| **L6: Perf & Soak** | `benches/`, `tests/soak/` | Nightly + Release Candidate | Meets all SLOs in [SPECS.md](../SPECS.md#3-quantitative-service-level-objectives-slos--targets) |

---

## 2. Layer 1 & 2 — Nginx `.conf` Parser, Lexer, Property & Fuzz Testing

### 2.1 Lexer & Parser Edge-Case Matrix (`nginora-ast`)
Every single test case below MUST have deterministic unit + `insta` snapshot tests:

| Test Group | Mandatory Cases |
| :--- | :--- |
| **Comments & `#`** | Leading `#`, inline `#` after `;`, `#` inside URL/argument (`return 302 https://a.b/x#frag;`), `#` inside single & double quotes |
| **Quoting & Escapes** | Double quotes `\"`, `\\`, `\n`, `\t`, `\$`; single quotes `\'`, `\\`; mixed quotes; unterminated quote (`NGN-E0001` exact byte span) |
| **Regex Inline Braces** | `location ~ ^/users/[0-9]{2,4}$ {`, `rewrite ^/([a-z]{1,3})/ /v/$1;`, `http{` (no space before block), `${host}_suffix` |
| **Multiline & Formatting** | Multiline `log_format`, multiline `add_header`, CRLF (`\r\n`) vs LF (`\n`), UTF-8 in quoted strings, empty blocks `events {}` |
| **`include` Resolution** | Relative path from nested subdirectory, sorted glob expansion (`conf.d/*.conf`), empty glob (allowed), missing explicit file (`NGN-E0004`), direct self-include & 3-file cycle (`NGN-E0005`), depth `> 16` (`NGN-E0006`) |
| **Semantic Validation** | Invalid directive context (`NGN-E0101`), wrong arity (`NGN-E0102`), invalid size/duration/CIDR (`NGN-E0103`), duplicate `default_server` (`NGN-E0110`), `proxy_pass` with URI inside regex/named location (`NGN-E0120`/`NGN-E0121`), plaintext remote `admin_api` (`NGN-E0140`) |
| **Linter Diagnostics** | Child `add_header` wiping parent (`NGN-W0201`), `add_header ... inherit;` suppresses warning, `proxy_pass` slash mismatch (`NGN-W0205`), weak `ssl_protocols TLSv1` (`NGN-W0210`), shadowed regex location (`NGN-W0215`) |
| **Round-Trip AST Printer** | `parse(print(parse(src))) == parse(src)` structural equivalence for all valid corpus configs |

### 2.2 Property-Based Tests (`proptest`)
1. **Parser Totality**: Generate arbitrary UTF-8 and semi-structured `.conf` token trees (`{`, `}`, `;`, `"`, `'`, `#`, `$var`, regexes) — assert parser **never panics**, always terminates linearly, and produces valid byte spans within input bounds.
2. **Router Equivalence Oracle**: Generate random sets of `server_name` rules (exact, leading wildcard, trailing wildcard, regex) and `location` rules (`=`, `^~`, prefix, `~`, `~*`), plus random Host/URI inputs. Compare Nginora's compiled $O(k)$ `VirtualHostRouter` / `LocationRouter` against a naive $O(N)$ reference specification implementation implementing the literal Nginx algorithm line-by-line. Assert **100% identical winner** across 50,000 generated cases!
3. **`ConfigDiff` Monotonicity**: Generate random config mutations; assert that mutating any non-listener directive ALWAYS classifies as `Tier1Soft`, and adding/removing/altering any `listen` socket ALWAYS classifies as `Tier2Upgrade`.

### 2.3 Continuous Fuzzing (`fuzz/fuzz_targets/`)
Six mandatory `cargo-fuzz` (libFuzzer) targets seeded from real-world `nginx.conf` repositories, `nginx-tests`, OWASP CRS, and FastCGI wire corpora:
1. `conf_parser`: Feeds arbitrary bytes to `nginora_ast::parse_str` + `nginora_ast::format_config` + `nginora_config::compile_from_str`.
2. `uri_proxy_pass`: Feeds arbitrary raw HTTP request targets + `location`/`proxy_pass` configs to URI normalizer & `ProxyPassRewriter`.
3. `waf_engine`: Feeds arbitrary headers, URIs, and bounded bodies into `nginora-waf` — asserts zero panics, zero OOM, and bounded execution time (`< 5 ms` worst-case on 64 KiB adversarial input to prove ReDoS immunity).
4. `var_expansion`: Feeds arbitrary variable templates and request headers into `VarEngine`.
5. `fastcgi_codec`: Feeds arbitrary binary FastCGI v1.0 record streams and name-value parameter frames into `nginora-fastcgi` — asserts zero panics, bounded allocations, and strict protocol error handling.
6. `tls_client_hello`: Feeds arbitrary bytes into the JA3/JA4 `ClientHello` scanner/parser (`nginora_waf::tls_fingerprint`) that runs before every downstream TLS handshake — asserts zero panics, exact declared-length reassembly, fixed fingerprint shape, and fragmentation invariance. Seeded with the real-client captures in `crates/nginora-waf/tests/fixtures/client_hello/`.

---

## 3. Layer 3 — Nginx Behavioral Conformance Suite (`nginora-conformance`)

Inspired directly by official [`nginx/nginx-tests`](https://github.com/nginx/nginx-tests), Nginora implements a fast, self-contained Rust test harness (`crates/nginora-conformance`) driven by **declarative YAML test fixtures** (see concrete example in [examples/conformance/location-precedence.yaml](../examples/conformance/location-precedence.yaml)).

### 3.1 Declarative Fixture Schema
Each YAML suite defines:
- `suite`: Name and requirement references (`FR-xxx`).
- `diff_nginx`: `true | false` (whether this suite also runs automatically against the `nginx:stable` differential oracle!).
- `upstreams`: Built-in mock HTTP/1.1, HTTP/2, WebSocket, or gRPC echo servers (dynamically bound to ephemeral loopback ports, substituted via `{{upstream.<name>.addr}}`) that echo back the exact received method, raw URI, headers, HTTP version, and body as JSON.
- `nginx_conf`: The exact `.conf` configuration under test.
- `cases`: Ordered HTTP requests (`method`, `host`, `raw_uri`, `http_version`, `headers`, `body`, `tls_sni`) and assertions (`status`, `headers_exact`, `headers_absent`, `body_exact`, `body_contains`, `upstream_received.raw_uri`, `upstream_received.headers`, `upstream_received.upstream`).

### 3.2 Mandatory Conformance Test Matrix (14 Categories)

| Category | Fixture Files | Exact Scenarios Verified |
| :--- | :--- | :--- |
| **1. `server_name` Precedence** | `server-name-precedence.yaml` | Exact > longest leading wildcard `*.a.b` > `*.b` > longest trailing wildcard `a.b.*` > `a.*` > `.example.com` shorthand > regex in declaration order > `default_server` > first-declared fallback; port stripping; case insensitivity |
| **2. `location` Precedence** | `location-precedence.yaml` | `=` beats everything; longest prefix remembered; `^~` stops regex search; `~` vs `~*` declaration order beats specificity; fallback to longest prefix; nested locations; `@named` locations; `internal` 404 from external client |
| **3. `proxy_pass` URI Matrix** | `proxy-pass-uri.yaml` | All **16 canonical cases** from [CONFIG_SYNTAX_AND_NGINX_COMPAT.md](CONFIG_SYNTAX_AND_NGINX_COMPAT.md#44-proxy_pass-uri-rewriting-truth-table-normative), including Cases 1–12 static rules (`%2F` preservation vs decoding, query-string merge, trailing slash edge cases, `rewrite ... break`, compile rejection of regex/named URI) AND Cases 13–16 variable `proxy_pass http://$backend` rules + SSRF `upstream_deny_cidrs` guard |
| **4. Rewrite, Return & `try_files`** | `rewrite-return-tryfiles.yaml` | `rewrite` `last` (re-matches location) vs `break` (stays in location) vs `redirect` (`302`) vs `permanent` (`301`); `$1`..`$9` captures; `?` query suppression; loop limit (`10` → `500`); `return 204/301/404`; `try_files $uri $uri/ @fallback` and `=404` |
| **5. `map`, `geo`, `set` & Safe `if`** | `map-geo-if.yaml` | `map` exact/wildcard/regex/hostnames/default; `geo` IPv4/IPv6 CIDR longest-prefix; `set` variable scoping; `if ($scheme = http) { return 301 ...; }`; `if` + `add_header` + `proxy_pass` without losing headers |
| **6. Headers, Local Pipeline & Real IP** | `headers-and-realip.yaml` | `proxy_set_header` empty value deletes header; `proxy_hide_header`; `proxy_pass_header`; `proxy_redirect`; `add_header` default wipe vs `always` (on 4xx/5xx) vs Nginora `inherit` — **verified identically on proxied, static `root`/`alias`, `return`, WAF `403`, and `fastcgi_pass` responses (`LocalResponseWriter`)**; hop-by-hop stripping; `set_real_ip_from` rejects spoofed `X-Forwarded-For` from untrusted IPs |
| **7. Load Balancing & Failover** | `upstream-lb-failover.yaml` | Smooth weighted RR distribution ratios; `least_conn`; `ip_hash` `/24` affinity; `hash $uri consistent` minimal remapping; `backup` activates only when primaries fail; `down` never receives traffic; `max_fails`/`fail_timeout`; `proxy_next_upstream` retries GET on 502/timeout and does NOT retry POST unless `non_idempotent` |
| **8. HTTP/1.1 & HTTP/2** | `http1-and-http2.yaml` | Keepalive reuse; chunked transfer encoding; `Expect: 100-continue`; HTTP/2 multiplexing (`100` concurrent streams); HTTP/2 header lowercase normalization; upstream HTTP/2 (`proxy_http_version 2`); `client_max_body_size` (`413`) on both `Content-Length` and chunked bodies |
| **9. WebSocket, gRPC & SSE** | `ws-grpc-sse.yaml` | Full WebSocket bidirectional frame echo (`101 Switching Protocols`); **CVE-2026-2833 smuggling test** (client sends `Upgrade: websocket` + pipelined smuggled bytes while backend returns `200`/`403` → backend MUST NOT receive smuggled bytes as a separate request!); gRPC unary + streaming + trailers (`grpc-status`); SSE chunk latency `< 20 ms` with `proxy_buffering off` |
| **10. TLS / SNI & mTLS** | `tls-sni-mtls.yaml` | Multi-domain SNI selection (exact, wildcard, default fallback); `ssl_reject_handshake on`; TLS 1.2 & 1.3 handshake; TLS 1.0/1.1 rejected; mTLS (`ssl_verify_client on` rejects missing/untrusted client cert, populates `$ssl_client_s_dn`); upstream `proxy_ssl_verify` |
| **11. Rate & Conn Limiting** | `limit-req-conn.yaml` | `limit_req_zone` + `limit_req burst=N nodelay`; `delay=M`; `limit_req_status 429`; `limit_req_dry_run on` logs without rejecting; `limit_conn` concurrency cap + guaranteed release after abrupt client RST |
| **12. Static, Compression & Cache** | `static-compress-cache.yaml` | `root` vs `alias`; `../` path traversal returns `400`/`403`; `ETag` + `If-None-Match` (`304`); `expires` & `charset`; `Range: bytes=0-9` (`206`) & invalid range (`416`); `gzip`/`brotli`/`zstd` negotiation + `Vary: Accept-Encoding`; `proxy_cache` `MISS → HIT → EXPIRED → STALE` + `proxy_cache_lock` stampede coalescing (`50` concurrent misses → `1` upstream hit!) |
| **13. Stock Distro Drop-In Corpus** | `distro-dropin/*.yaml` | Verbatim unmodified `/etc/nginx/nginx.conf` from **Ubuntu 24.04**, **Debian 12**, **Alpine Linux**, **official `nginx:stable` Docker image**, plus React/Vite SPA & K8s Ingress templates — asserting `nginora -t` exits `0` with **zero manual config edits** and identical runtime behavior |
| **14. Gateway Subrequests, FastCGI & H2 `421`** | `gateway-fastcgi-h2.yaml` | `auth_request` (`200` allow + `auth_request_set`, `401`/`403` propagate, `500` on error); `mirror` shadow delivery + zero added latency when shadow upstream stalls; `split_clients` deterministic distribution; `fastcgi_pass` (TCP & UDS mock PHP-FPM server, `fastcgi_split_path_info`, `fastcgi_keep_conn` reuse); HTTP/2 coalescing `421 Misdirected Request` on mTLS mismatch |

---

## 4. Layer 4 — Differential Testing Harness Against Official `nginx:stable`

To guarantee **true drop-in behavioral fidelity** (not just our interpretation of the Nginx docs), `nginora-conformance` includes an automated **Differential Oracle Runner**:

### 4.1 Execution Protocol
1. For every conformance YAML fixture marked `diff_nginx: true`, the runner:
   - Spins up the shared mock echo upstreams on ephemeral ports.
   - Renders the exact `.conf` into two isolated temp directories: one for **`nginora`** and one for official **`nginx:stable`** (Docker container or local `nginx` binary).
   - Verifies both `nginx -t` and `nginora -t` return identical pass/fail exit codes!
   - Replays the identical sequence of raw HTTP/1.1, HTTP/2, and TLS requests against both servers.
2. **Response Normalization**:
   - Strips nondeterministic headers (`Date`, `Server` when default, `X-Request-ID`) and normalizes header casing for HTTP/1.1 vs HTTP/2 comparison.
3. **Exact Parity Assertion**:
   - Asserts identical HTTP status code, identical response headers, identical response body, AND identical `upstream_received` payload (exact raw URI, query string, method, forwarded headers) between `nginx:stable` and `nginora`.
4. **Explicit Divergence Allowlist (`crates/nginora-conformance/src/allowlist.rs`)**:
   - Any intentional divergence where Nginora fixes an Nginx bug or enforces a stricter security invariant MUST be explicitly registered with a `case_id`, `reason`, and link to [SPECS.md](../SPECS.md#intentional-security-divergences-from-stock-nginx-agentsmd-invariant-7). Unregistered divergences fail CI immediately!
   - **Registered Intentional Security Divergences (`v0.1.0`)**:
     - `NGN-SEC-035`: Unconditional canonical root containment (`403 Forbidden`) on static file symlinks escaping `root`, even when `disable_symlinks off;` is configured.
     - `NGN-SEC-019`: RFC 9110 `414 URI Too Long` / `431 Request Header Fields Too Large` for oversized request lines/headers exceeding `large_client_header_buffers`.
     - `NGN-SEC-005`: Default `upstream_deny_cidrs` SSRF protection blocking loopback, link-local/metadata, IPv4-mapped IPv6 (`::ffff:0:0/96`), and `unix:` sockets on dynamic `$var` `proxy_pass` targets (overridable via `upstream_deny_cidrs off;`).
     - `NGN-SEC-076`: `autoindex` enumeration stops after 4,096 visible entries to bound memory and CPU on adversarially large directories.
     - Safe `if` execution preserving parent `proxy_pass`/`try_files`/`add_header`, and `add_header ... inherit;`.

### 4.2 Verified `v0.1.0` Suite Counts
- **Conformance & Live Differential (`nginora-conformance`)**: `18` YAML suites, `112` runtime cases, `2` compile-error cases, `73` live differential cases verified against `/opt/homebrew/bin/nginx 1.31.8` (`0` unregistered divergences), plus `6` live-wire security conformance tests (`live_security_conformance.rs`).
- **Top-Level Integration Suites (`tests/*.rs`)**: `fastcgi_e2e` (`6`), `waf_security_integration` (`12`), `acme_tls_integration` (`9`), `admin_api_integration` (`12`), `reload_zero_drop` (`3`) — `42` total integration tests.
- **Fuzz Targets (`fuzz/Cargo.toml`)**: `5` targets (`conf_parser`, `uri_proxy_pass`, `waf_engine`, `var_expansion`, `fastcgi_codec`).

---

## 5. Layer 5 — Testing What Nginx Cannot Solve (Differentiator E2E Suite)

These automated integration tests (`tests/e2e/`) directly prove every Nginx pain-point gap (`G1`–`G10` in [SPECS.md](../SPECS.md#2-solving-what-nginx-oss-fails-to-solve)):

### 5.1 Zero-Drop Tier-1 Soft Reload Under Heavy Load (`test_reload_tier1_zero_drop`)
- **Setup**: Start `nginora` with 4 worker threads, 2 mock upstreams (`v1` and `v2`), and a WebSocket + SSE echo upstream.
- **Load**: Run continuous traffic generator at `5,000–10,000 RPS` HTTP/1.1 + HTTP/2 AND maintain **500 open WebSocket connections** + **100 active SSE streams** sending heartbeat frames every 100 ms.
- **Trigger**: Over 10 seconds, mutate `.conf` and send `SIGHUP` (`nginora -s reload`) **10 consecutive times** (switching routes `v1 ↔ v2`, adding headers, toggling WAF modes, rotating a TLS cert).
- **Mandatory Assertions**:
  - Process PID is **100% unchanged** (proves no worker fork).
  - **0 dropped HTTP requests**, **0 `5xx` errors**, **0 `ECONNREFUSED`**.
  - **All 500 WebSocket connections and 100 SSE streams remain open** with 0 missed heartbeats.
  - Peak RSS growth across all 10 reloads is **`< 5%`** (vs Nginx OSS doubling RSS and leaving zombie workers!).
  - New route/header takes effect within **`< 10 ms`** of reload completion; `nginora_config_snapshot_epoch` increments monotonically.
  - Inject an **11th deliberately broken `.conf`** → `nginora -s reload` exits `1`, prints `miette` span error, and traffic continues unaffected on Epoch 10!

### 5.2 Zero-Drop Tier-2 Graceful Binary / Listener Upgrade (`test_upgrade_tier2_fd_handoff`)
- **Setup**: Linux environment with `upgrade_sock /tmp/test-upgrade.sock;`, continuous `3,000 RPS` TCP/HTTP traffic + 50 slow requests (2-second backend delay).
- **Trigger**: Add a new listener port `:18081` in `.conf` and run `nginora -s upgrade` (`SIGUSR2`).
- **Mandatory Assertions**:
  - New PID replaces old PID in PID file.
  - **0 `ECONNREFUSED`**, **0 dropped slow requests** (all 50 complete with `200 OK` on old PID before old PID exits `0`).
  - Both old listener `:18080` and new listener `:18081` serve traffic immediately.
  - Negative test: Trigger upgrade with an unbindable port / invalid config → new process exits `1`, old PID stays alive and keeps serving `:18080` with zero disruption.

### 5.3 Active Health Checks & Slow-Start (`test_active_health_check`)
- **Setup**: Upstream with 2 backends (`A`, `B`) and `health_check interval=200ms timeout=100ms rise=2 fall=3 type=http uri=/healthz expect_status=200;`.
- **Scenario**: Flip backend `A`'s `/healthz` to `503`. Wait 1 second. Send 100 client requests → **100% route to `B`** (`0` failed client requests!). Flip `A`'s `/healthz` back to `200` → after 2 successful probes (`rise=2`), `A` automatically re-enters rotation and `nginora_upstream_health_status` transitions `1 → 0 → 1`.
- Repeat for `type=tcp` and `type=grpc` (`grpc.health.v1.Health/Check`).

### 5.4 Dynamic TTL-Aware Upstream DNS Failover (`test_dynamic_dns_ttl`)
- **Setup**: Embedded in-process mock UDP DNS server returning `A 127.0.0.10` with `TTL = 1s` for `svc.test.local`, pointed to `dns_resolver 127.0.0.1:<dns_port>;`.
- **Scenario**: Send requests → all reach mock server `127.0.0.10`. Update mock DNS record to `A 127.0.0.11` **without reloading Nginora**. Wait `2s` → assert 100% of new traffic automatically shifts to `127.0.0.11`!
- **Resilience Case**: Make mock DNS return `SERVFAIL` → assert Nginora retains last known-good IP `127.0.0.11` (no outage) and increments `nginora_dns_lookup_errors_total`.

### 5.5 Native WAF, Smuggling & Anti-DDoS Verification (`test_waf_suite`)
1. **Attack Detection Corpus**: SQLi (`' OR 1=1--`, `UNION SELECT`), XSS (`<script>alert(1)</script>`, `<img onerror=...>`), LFI (`../../etc/passwd`, double-encoded `%252e%252e%252f`), RCE (`; cat /etc/shadow`), Scanner UAs → assert `403 Forbidden` in `block` mode, `200 OK` + security log event in `detect_only` mode.
2. **False-Positive Regression Suite**: Replay 1,000 realistic legitimate API payloads (JSON with SQL words like `"select"`, HTML snippets on excluded paths, UUIDs, JWTs, GraphQL queries, multipart uploads) → assert `< 0.1%` false-positive rate and proper `exclude_rule` suppression.
3. **Pre-Upstream Bounded Body Protection & Anti-Evasion**: (a) Send a malicious SQLi JSON body → assert `403 Forbidden` AND assert mock upstream received **0 requests / 0 headers** (proving Pingora early body buffering runs in `request_filter` BEFORE `upstream_peer`!). (b) Send a clean JSON body `<= 64 KiB` → assert upstream receives exact unmodified full bytes (proving zero stream hang!). (c) Send a `Content-Encoding: gzip` SQLi JSON body → assert bounded gunzip catches SQLi (`403` in `crs_core`) or rejects (`415` when `allow_compressed_request_body off;`), and assert a `100:1` zip-bomb body returns `400`. (d) Upload a `10 MiB` clean JSON payload with `inspect_body_limit 64k` → assert `inspect_prefix` increments `nginora_waf_body_truncated_total` without buffering 10 MiB, while `on_body_limit reject_413` returns `413`.
4. **JS / PoW Challenge Flow (Stateless & Replay-Safe)**: Request without cookie → receives `503` HTML challenge with HMAC-signed `challenge_token`; headless test solver computes SHA-256 PoW nonce → posts to `/.nginora/challenge/verify` → receives signed `__nginora_clearance` cookie → subsequent request succeeds (`200 OK`); replaying the same `(challenge_token, solution_nonce)` a second time fails (anti-replay cache), supplying `return_to=https://evil.test` is rejected (open-redirect guard), and replaying cookie from a different IP or tampered signature fails (`503`).
5. **Distributed Redis Rate Limit & Fixed-Capacity Set-Associative GCRA Fallback**: Spin up 2 independent Nginora instances pointing to the same Redis container with `rate=10r/s burst=5 nodelay` → send 10 requests to Instance A and 10 to Instance B simultaneously → assert combined allowed requests `<= 15`. Stop Redis → assert `on_error=fail_open` gracefully falls back to the local fixed-capacity set-associative exact GCRA table! Also blast **1,000,000 randomized spoofed source IPs** against a `10m` GCRA zone + `pingora-limits` CMS tripwire → assert **strictly flat RSS (`<= 10m` zone budget, zero OOM, zero rehash stall)**!
6. **HTTP Request Smuggling Suite**: Automated `CL.TE`, `TE.CL`, `TE.TE` obfuscated headers, duplicate mismatched `Content-Length`, bare CR/LF header injection, and `CVE-2026-2833` premature `Upgrade` tunneling → **100% rejected or safely neutralized**.

### 5.6 End-to-End Automated ACME TLS Against Pebble (`test_acme_pebble`)
- Uses Let's Encrypt's official containerized test ACME server **[Pebble](https://github.com/letsencrypt/pebble)** (`ghcr.io/letsencrypt/pebble`) + `challtestsrv`:
  1. **HTTP-01 Issuance**: Start Nginora with `acme on;` and `return 301 https://$host$request_uri;` on port 80 → verify Nginora intercepts `/.well-known/acme-challenge/*` before the redirect, obtains a Pebble-signed cert, writes `0600` files, hot-swaps `CertStore`, and serves valid HTTPS!
  2. **TLS-ALPN-01 Issuance**: Close HTTP port 80; verify Nginora answers `acme-tls/1` directly in `TlsAccept` and obtains the cert.
  3. **DNS-01 Wildcard Issuance**: Point Nginora webhook DNS-01 provider to `challtestsrv` → verify `*.example.test` wildcard cert issuance.
  4. **Zero-Drop Renewal Rotation**: Force immediate renewal via `POST /v1/certs/example.test/renew` under concurrent TLS handshakes → verify serial number updates on new handshakes with `0` TLS handshake errors.

### 5.7 Dynamic Admin API Suite (`test_admin_api`)
- Verify UDS `0660` permissions & `SO_PEERCRED` audit logging.
- Verify live `POST /v1/waf/bans` blocks attacker IP across all workers in `< 10 ms` and auto-expires after `ttl_seconds`.
- Verify `PATCH /v1/upstreams/{name}/servers?addr=127.0.0.1:8081` with `{"state": "drain"}` stops new requests to that backend while completing in-flight requests, and `DELETE /v1/waf/bans?cidr=203.0.113.42/32` cleanly unbans CIDRs containing `/`.
- Verify `If-Match` optimistic concurrency returns `409 Conflict` on stale epoch.
- Verify `POST /v1/config/rollback` instantly restores previous snapshot epoch.
- Verify Admin API responsiveness (`< 50 ms`) while Data Plane workers are saturated at 100% CPU under synthetic load.

---

## 6. Layer 6 — Performance, Scale & 24-Hour Soak Benchmarks

### 6.1 Reproducible Benchmark Scenarios (`benches/`)
Benchmarks run on identical pinned hardware comparing **Nginora** vs **Nginx OSS (`worker_processes auto`)** using `wrk2` (constant-throughput latency histograms avoiding coordinated omission), `oha`, and `h2load`:

| Benchmark | Workload | Target Verification |
| :--- | :--- | :--- |
| **B1: Plain Reverse Proxy** | 16 threads, 1,000 keepalive conns, 1 KB response | Throughput parity or higher; P99 proxy overhead `< 0.30 ms` |
| **B2: TLS 1.3 + HTTP/2 Multiplexing** | `h2load -n 500000 -c 500 -m 100` | Upstream connection count `<= 1/8` of Nginx OSS (shared pool proof) |
| **B3: 10,000 Virtual Hosts Scale** | 10,000 `server` blocks × 10 `location` blocks = 100k routes | Routing lookup `< 2 µs` P99; startup `< 1 s`; RSS `< 50%` of Nginx |
| **B4: WAF Overhead** | `crs_core` + GCRA rate limit enabled on B1 | Added P99 latency `< 0.20 ms` |
| **B5: Reload-Under-Load Memory** | 50 reloads/min under 10k RPS + 1,000 WS conns | Nginora RSS flat (`< 5%` variance) vs Nginx monotonic RSS climb |
| **B6: 24-Hour Soak Test** | Continuous mixed H1/H2/WS/WAF traffic + periodic reloads | `0` panics, `0` FD leaks (`/proc/<pid>/fd`), RSS drift `< 1%` after warmup |
| **B7: Hot-Path Allocation & 64-Core Scaling** | `dhat-rs` heap profiler on router/WAF/plain proxy fast path + 32/64-core `limit_req` contention stress | `0` allocs in router lookup, clean WAF fast path & static headers; `<= 4` small Nginora allocs/req total (excl. Pingora `Box<HttpPeer>` & compact `AccessLogEntry`); linear multi-core scaling with fixed-capacity `CachePadded` buckets |

---

## 7. CI/CD Pipeline & Release Quality Gates

```yaml
# Logical CI Gate Structure (GitHub Actions / Self-Hosted Linux Runners)
PR Fast Gate (< 8 min):
  - cargo fmt --all -- --check
  - cargo clippy --workspace --all-targets -- -D warnings
  - cargo audit && cargo deny check
  - cargo nextest run --workspace (L1 Unit + L2 Quick Proptest + L3 Conformance)
  - Differential Oracle Suite against nginx:stable (L4)
  - Core E2E Smoke (Tier-1 Reload, Active HC, WAF, Admin API)

Nightly Deep Gate:
  - Full L5 E2E Suite (Tier-2 Linux FD Upgrade, Pebble ACME, Redis Rate Limit, Dynamic DNS)
  - 4-hour cargo-fuzz campaign across all 5 fuzz targets
  - Benchmark regression check (fails if P99 regresses > 10% or RSS > 10%)

Release Candidate Gate (Required before tagging vX.Y.Z):
  - 100% pass on PR + Nightly gates
  - 24-hour Soak Test (B6) clean
  - Cross-compilation verification: linux-x86_64, linux-aarch64, macos-aarch64
  - SBOM generation (CycloneDX) & artifact signing (cosign)
```
