# Nginora v0.1.6 Implementation & Nginx Compatibility Report

> **Verification Baseline**: Audited directly against the security-hardened 11-crate Rust workspace (`v0.1.6` feature baseline, Rust Edition 2024, MSRV `1.88`, Pingora `>= 0.9.1`, **75/75 white-box security findings `NGN-SEC-001`..`075` & `NGN-AUDIT-001`..`075` remediated**) with full `P0`/`P1`/`P2`/`P3` implementation coverage across L4 `stream {}` (including `stream { map ... }`), HTTP/3 QUIC, zero-hold HTTP/1.1 & HTTP/2 SSE streaming across all WAF modes, `v0.1.6` production drop-in scoping (`send_timeout`, `proxy_request_buffering`, `chunked_transfer_encoding`, `http`/`server`/`location` scoping for `types {}`/`default_type`/`charset`/`client_body_timeout`/`gzip*`/`brotli`/`zstd`, and pattern-aware `NGN-E0103` PCRE look-around auto-hints), L1+L2 disk caching, native edge auth (`auth_basic*`, `auth_jwt*`, `auth_apikey*`, `auth_hmac*`), `satisfy`, `limit_rate*`, `valid_referers`/`$invalid_referer`, `ssi*`, opt-in `.htaccess`/`allow_override`, WebDAV `dav_*`, `add_trailer`, `wasm_filter`, GeoIP `.mmdb`, Redis RESP2 GCRA, AWS Route53 SigV4 ACME, `syslog:` / reopenable `error_log` / OTLP gRPC `:4317`, `nginora top`, React 19 `/dashboard`, and `cluster {}` sync.

---

## 1. Executive Summary

| Verification Dimension | Target / Spec | Verified `v0.1.6` Status | Source of Truth |
| :--- | :---: | :---: | :--- |
| Workspace Crates (Acyclic Layers 0–5) | 11 crates (+ root workspace) | **11 / 11 Implemented & Verified** | `crates/nginora-*/src/**` |
| White-Box Security Remediations (`NGN-SEC-001`..`075`) | 75 | **75 / 75 Remediated & Regression-Tested** | All 11 crates + `tests/*` |
| Memory Safety (`#![forbid(unsafe_code)]`) | 11 / 11 | **11 / 11 Enforced** (`0` `#[allow]` bypasses) | All crate roots (`lib.rs` / `main.rs`) |
| Pingora Security Floor (`>= 0.9.1`) | `>= 0.9.1` | **`0.9.1` Verified** (`CVE-2025-4366`, `CVE-2026-2833`) | `Cargo.lock`, `nginora-proxy/src/proxy.rs` |
| Conformance Suite (`tests/conformance/` + `examples/conformance/`) | YAML conformance + `v020_*` | **All Suites PASS** | `crates/nginora-conformance`, `tests/conformance/` |
| Differential Oracle vs Official `nginx` (`NGINORA_DIFF_NGINX=1`) | Live `nginx:stable` | **73 / 73 Differential Cases PASS (`0` unregistered divergences)** | `nginora-conformance` |
| `NGN-*` Diagnostic & Control Plane Codes | 28 Config + 7 Admin/CLI HTTP | **35 / 35 Implemented & Tested** | `nginora-config/src/lib.rs`, `nginora-admin/src/error.rs`, `nginora-cli/src/runtime.rs` |
| Canonical `nginora_*` Prometheus Metrics | 17 | **17 / 17 Implemented & Wired to Grafana** | `nginora-telemetry/src/metrics.rs`, `deploy/monitoring/` |
| OpenAPI 3.1 Admin API & Dashboard Routes | 25 OpenAPI + 8 API Ext + 3 UI | **25 / 25 OpenAPI + 8 Extensions + `/dashboard` + `/api/v1/*` Alias** | `nginora-admin/src/routes.rs`, `docs/api/openapi-admin-v1.yaml` |
| Built-in Nginx/Nginora Variables (`VarId` / `VarRef`) | 64 static + 9 dynamic families | **64 / 64 Static + 9 / 9 Dynamic Families** | `nginora-router/src/template.rs` |
| Post-Remediation Microbenchmark SLO Gates (`benches/micro_benchmarks.rs`) | 4 SLO gates (26 benchmarks) | **4 / 4 SLO Gates PASS** (`208.12 ms` 1k-vhost compile P99, `500.5 ns` 100k-route P99, `11.42 µs` WAF P99, `778.98 µs` 64 KiB ReDoS P99) | `benches/micro_benchmarks.rs`, `benches/README.md` |
| Fuzz Targets (`fuzz/Cargo.toml`) | 5+ targets | **Build, Clippy Clean & Seed Replay PASS** (`conf_parser`, `uri_proxy_pass`, `waf_engine`, `var_expansion`, `fastcgi_codec`, `tls_client_hello`) | `fuzz/fuzz_targets/*.rs` |

---

## 2. Nginx Directive & Nginora Extension Audit

Status legend:
- **Implemented**: Parsed in `nginora-ast`, lowered into typed IR in `nginora-config`, compiled into `RuntimeSnapshot`, and enforced in the Data Plane / Control Plane.
- **Compat No-Op (Tier 3)**: Accepted cleanly in `nginora-config` with `NGN-I0301` info notice so stock Ubuntu/Debian/Alpine and drop-in Nginx configs pass `nginora -t` without edits; managed automatically by Pingora/Tokio.
- **Partial**: Core directive(s) implemented while select sub-directives or legacy syntax variants currently map to Tier-3 compat no-ops or remain scoped for post-`0.1.0`.
- **Unsupported (`NGN-E0199`)**: Explicitly rejected **fail-closed** at config validation with `NGN-E0199` and an actionable migration hint (never silently ignored when security-sensitive).
- **Planned**: Scheduled for a subsequent milestone (see [ROADMAP.md](ROADMAP.md)).

### 2.1 Core Nginx Directives by Context

| Context | Directives | Spec Tier | `v0.1.6` Status | Implementation Notes |
| :--- | :--- | :-: | :-: | :--- |
| `main` | `worker_processes`, `user`, `pid`, `error_log`, `include`, `daemon` | Tier 1 | **Implemented** | Pre-Tokio `ServerConf::daemon` + Tier-2 `SIGUSR2` double-fork grandchild PID handoff, fail-closed pre-serve POSIX privilege drop, `error_log` file (`0640` `O_NOFOLLOW`) / `stderr` / `stdout` / `off` / `syslog:server=...` + `SIGUSR1` atomic FD reopen (`ArcSwap`), sorted glob `include` |
| `main` | `worker_rlimit_nofile`, `pcre_jit`, `timer_resolution`, `working_directory`, `env`, `thread_pool`, `lock_file`, `master_process`, `worker_priority`, `worker_cpu_affinity`, `worker_shutdown_timeout`, `ssl_engine` | Tier 3 | **Compat No-Op** | Emits `NGN-I0301`; Tokio/Pingora manages OS runtime resources |
| `main` | `load_module`, `mail`, `*_by_lua_*`, `perl*` | Unsupported | **Unsupported (`NGN-E0199`)** | Rejected fail-closed with native Nginora / `wasm_filter` migration guidance |
| `main` | `stream {}` (`listen [udp] [proxy_protocol] [ssl_preread] [reuseport] [ssl]`, `map {}`, `upstream {}`, `server {}`, `proxy_pass`, `proxy_protocol`, `ssl_preread`, `proxy_connect_timeout`, `proxy_timeout`, `allow`/`deny`, `ssl_*`) | Tier 1/2 | **Implemented** | L4 TCP/UDP `StreamProxyService` with TLS `ClientHello` SNI peeking (`$ssl_preread_server_name`), L4 `map` (`hostnames;`, regexes, `default`), inbound/outbound PROXY protocol v1/v2, CIDR ACLs, and UDP NAT sessions |
| `events` | `worker_connections` | Tier 1 | **Implemented** | Maps to downstream connection budget |
| `events` | `use`, `multi_accept`, `accept_mutex`, `accept_mutex_delay`, `worker_aio_requests`, `debug_connection` | Tier 3 | **Compat No-Op** | Emits `NGN-I0301`; Tokio epoll/kqueue handles natively |
| `http` / `server` / `location` | `default_type`, `types {}`, `charset` | Tier 1 | **Implemented** | Defaults to `text/plain` with C Nginx `ngx_http_core_default_types` (`html`/`htm`/`shtml`/`gif`/`jpg`) parity; empty `types { }` clears inherited & built-in MIME table so all files fall back to `default_type`; `charset off;` supported |
| `http` | `log_format`, `access_log` | Tier 2 | **Implemented** | Classic `$var` templates + 20-field `format=json` non-blocking MPSC pipeline (`0640` `O_NOFOLLOW`), `syslog:server=...`, scoped per-server/location registry, & `SIGUSR1` atomic reopen |
| `http` | `keepalive_timeout`, `keepalive_requests`, `client_max_body_size`, `client_header_timeout`, `large_client_header_buffers`, `http2_max_concurrent_streams`, `merge_slashes`, `underscores_in_headers`, `absolute_redirect`, `port_in_redirect`, `server_name_in_redirect` | Tier 1 | **Implemented** | All enforced in Data Plane (`NGN-SEC-019` returns `414`/`431`; `underscores_in_headers off;` default prevents smuggling; redirect URL behavior honors `absolute_redirect`/`port_in_redirect`/`server_name_in_redirect`) |
| `http` / `server` / `location` | `client_body_timeout`, `send_timeout`, `chunked_transfer_encoding` | Tier 1 | **Implemented** | Inheritable across `http`/`server`/`location`/nested `location` (Tier-1 soft-reloadable); `chunked_transfer_encoding off;` applies to HTTP/1.1 close-delimited responses (e.g., SSE) and is a no-op on HTTP/2 & HTTP/3 |
| `http` | `client_header_buffer_size`, `client_body_buffer_size` | Tier 1 (spec) | **Compat No-Op** | Accepted cleanly via `NGN-I0301`; Pingora manages framing/buffers natively |
| `http` / `server` / `location` | `gzip`, `gzip_types`, `gzip_min_length`, `gzip_comp_level`, `gzip_vary`, `brotli`, `zstd` | Tier 2 | **Implemented** | Streaming `zstd`/`br`/`gzip` negotiation with field-level inheritance (`http → server → location → nested location`) |
| `http` | `gzip_static`, `brotli_static`, `brotli_comp_level`, `zstd_static`, `zstd_comp_level` | Tier 2 | **Implemented** | Pre-compressed `*_static` (`off`/`on`/`always`) & quality levels (`gzip_proxied`/`gzip_http_version`/`gzip_buffers`/`gzip_disable` accepted as Tier-3 `NGN-I0301`) |
| `http` | `map`, `geo`, `split_clients` | Tier 1 | **Implemented** | Lazy memoized `VarEngine` with exact/wildcard/regex `map`, longest-prefix IPv4/IPv6 CIDR `geo`, MurmurHash3 `split_clients`, and compile-time cycle check (`NGN-E0135`). Unsupported `geo` sub-directives (`proxy`, `ranges`, `include`, `proxy_recursive`, `delete`) fail closed with `NGN-E0199` |
| `http` | `limit_req_zone`, `limit_req`, `limit_req_status`, `limit_req_dry_run`, `limit_conn_zone`, `limit_conn`, `limit_conn_status` | Tier 1/2 | **Implemented** | Fixed-capacity OS-CSPRNG-seeded `CachePadded` sharded 4-way exact GCRA + atomic `ConnLimiter` (`ConnGuard`) + pure-Rust async RESP2 `RedisRateLimitClient` (`EVALSHA`/`EVAL`). Note: `nginora-config` validator still enforces static `NGN-E0150` / `NGN-W0220` checks on `rate_limit_backend` |
| `http` | `resolver`, `resolver_timeout` | Tier 2 | **Implemented** | Powers background TTL-aware `hickory-resolver` dynamic upstream DNS with stale-on-error fallback |
| `http` | `set_real_ip_from`, `real_ip_header`, `real_ip_recursive` | Tier 1 | **Implemented** | Trusted-proxy recursive XFF/header extraction with anti-spoofing |
| `http` | `proxy_cache_path`, `proxy_cache`, `proxy_cache_key`, `proxy_cache_valid`, `proxy_cache_bypass`, `proxy_no_cache`, `proxy_cache_lock`, `proxy_cache_use_stale`, `proxy_cache_methods`, `proxy_cache_min_uses` | Tier 2 | **Implemented** | Bounded LRU L1 RAM (`pingora-cache`) + optional sharded L2 disk `Storage` (`path`/`max_disk_size` / `max_size`), RFC 9111 isolation (`private`/`Set-Cookie`/`Vary`), `CacheLock`, `use_stale`, `min_uses`, `methods`, and L1+L2 `POST /v1/cache/purge` |
| `http` | `ssl_session_cache`, `ssl_session_timeout`, `ssl_session_tickets`, `ssl_dhparam`, `ssl_ecdh_curve`, `ssl_stapling_verify`, `ssl_trusted_certificate`, `ssl_buffer_size` | Tier 1 (spec) | **Compat No-Op** | Accepted cleanly via `NGN-I0301`; OpenSSL/Rustls/Pingora manages TLS session resumption |
| `http` | Stock Ubuntu/Debian/Alpine distro tuning (`sendfile`, `tcp_nopush`, `tcp_nodelay`, `*_hash_*`, `proxy_buffers*`, `open_file_cache*`, `lingering_*`, `aio`, `directio`, etc. — 30+ directives) | Tier 3 | **Compat No-Op** | Accepted with `NGN-I0301` so stock distro `/etc/nginx/nginx.conf` files pass `nginora -t` |
| `upstream` | `server` (`weight`, `max_fails`, `fail_timeout`, `max_conns`, `backup`, `down`, `slow_start`, `resolve`), `least_conn`, `ip_hash`, `hash ... [consistent]`, `random [two [least_conn]]`, `keepalive`, `keepalive_timeout`, `keepalive_requests` | Tier 1/2 | **Implemented** | All 5 LB algorithms (`SWRR`, `least_conn`, `ip_hash`, `pingora-ketama` consistent hash, `P2C`), passive health, `slow_start` linear weight scaling, shared cross-thread pools; `zone` accepted as Tier-3 `NGN-I0301` |
| `server` | `listen` (`ssl`, `http2`, `quic`, `default_server`, `proxy_protocol`, `reuseport`, `backlog`), `server_name`, `http2 on\|off`, `http3 on\|off`, `quic_retry on\|off` | Tier 1/2 | **Implemented** | Full 5-tier `server_name` precedence, duplicate `default_server` rejected (`NGN-E0110`), RFC 9113 `421 Misdirected Request`, and QUIC/HTTP/3 (`Http3Service` over `quinn` + `rustls` + `Alt-Svc`) |
| `server` | `ssl_certificate`, `ssl_certificate_key`, `ssl_protocols`, `ssl_ciphers`, `ssl_prefer_server_ciphers`, `ssl_client_certificate`, `ssl_verify_client`, `ssl_verify_depth`, `ssl_stapling`, `ssl_reject_handshake` | Tier 1 | **Implemented** | Dynamic SNI (`ArcSwap<CertStore>`), OCSP stapling & `ssl_prefer_server_ciphers` on both `tls-openssl` and `tls-rustls`, mTLS `ssl_verify_client`, `0600`/`!is_symlink` key guard, `NGN-W0210` weak TLS lint |
| `server` / `location` | `stub_status` | Tier 1 | **Implemented** | Nginx-compatible plain-text active connections and request counters (`Active connections`, `accepts handled requests`, `Reading`/`Writing`/`Waiting`) |
| `server` / `location` | `location` (`=`, `^~`, `~`, `~*`, prefix, `@named`, nested, `~matchit`) | Tier 2 | **Implemented** | Exact 5-tier Nginx precedence + nested regex location precedence + `matchit` `{param}`/`{*rest}` (`$route_param_*`) |
| `http` / `server` / `location` | `proxy_request_buffering` | Tier 1 | **Implemented** | Default `on`. When `off`, streams uploads with retry buffering and body-bearing `proxy_next_upstream` replays disabled, while `NGN-SEC-009` bounded prefix WAF inspection remains active on inspectable MIME types |
| `server` / `location` | `proxy_pass`, `proxy_http_version`, `proxy_set_header`, `proxy_hide_header`, `proxy_pass_header`, `proxy_redirect`, `proxy_cookie_domain`, `proxy_cookie_path`, `proxy_cookie_flags`, `proxy_buffering`, `proxy_intercept_errors`, `proxy_pass_request_body`, `proxy_pass_request_headers`, `proxy_protocol`, `proxy_connect_timeout`, `proxy_read_timeout`, `proxy_send_timeout`, `proxy_next_upstream`, `proxy_next_upstream_tries`, `proxy_next_upstream_timeout`, `sub_filter`, `sub_filter_once`, `sub_filter_types` | Tier 2 | **Implemented** | All 16 `proxy_pass` truth-table cases, HTTP/2 upstream, `ProxyRedirectRule` (`off`/`default`/exact/`~`/`~*`), `proxy_cookie_*`, streaming `sub_filter*`, outbound `proxy_protocol` v1/v2, `proxy_pass_request_body`/`headers`, retries & `proxy_intercept_errors`, strict `101` WebSocket gating (`CVE-2026-2833`). (`proxy_ignore_client_abort` accepted as Tier-3 `NGN-I0301`) |
| `server` / `location` | `proxy_ssl_verify`, `proxy_ssl_trusted_certificate`, `proxy_ssl_server_name`, `proxy_ssl_name`, `proxy_ssl_certificate`, `proxy_ssl_certificate_key` | Tier 1 | **Supported / Implemented** | Upstream TLS & mTLS lowered and enforced in `nginora-proxy` |
| `server` / `location` | `grpc_pass`, `grpc_set_header`, `grpc_connect_timeout`, `grpc_read_timeout`, `grpc_send_timeout`, `grpc_next_upstream`, `grpc_ssl_*` | Tier 1 | **Implemented** | Full HTTP/2 upstream gRPC (`grpc://`, `grpcs://`), headers, timeouts, retries, mTLS, & `type=grpc` h2c active health probes |
| `server` / `location` | `fastcgi_pass`, `fastcgi_param`, `fastcgi_index`, `fastcgi_split_path_info`, `fastcgi_read_timeout`, `fastcgi_send_timeout`, `fastcgi_keep_conn`, `fastcgi_next_upstream`, `fastcgi_cache`, `fastcgi_cache_key`, `fastcgi_cache_valid`, `fastcgi_buffering`, `fastcgi_intercept_errors` | Tier 2 | **Implemented** | Pure-Rust `nginora-fastcgi` over TCP/UDS/upstream/`$var` with cross-thread `FCGI_KEEP_CONN` pooling, duplex streaming, L1/L2 caching, failover, & `X-Accel-Redirect`/`X-Accel-Buffering` |
| `server` / `location` | `auth_request`, `auth_request_set`, `mirror`, `mirror_request_body` | Tier 1 | **Implemented** | Async auth subrequests (`200`/`401`/`403` + `NGN-SEC-007` redirect-SSRF block) & bounded fire-and-forget traffic shadowing (`nginora_mirror_dropped_total`) |
| `server` / `location` | `auth_basic`, `auth_basic_user_file` | Tier 1 | **Implemented** | Native htpasswd verification (`$2a$`/`$2b$`/`$2y$` bcrypt, `$5$`, `$6$`, `$apr1$`) offloaded to `spawn_blocking` with sharded memoization cache |
| `server` / `location` | `rewrite`, `return`, `set`, `if`, `error_page`, `try_files`, `internal`, `expires`, `add_header` (default + `always` + `inherit`) | Tier 2 | **Implemented** | Safe `if` (`NGN-E0130`, including RHS variable interpolation), 10-hop internal redirect guard, `internal;` enforcement, `add_header` wipe (`NGN-W0201`) vs `inherit;`, all local responses via `LocalResponseWriter` |
| `server` / `location` | `root`, `alias`, `index`, `autoindex`, `autoindex_format`, `autoindex_exact_size`, `autoindex_localtime`, `etag`, `disable_symlinks` | Tier 1 | **Implemented** | `html`/`json`/`xml` autoindex, `If-Range`, multi-range `206`, trailing-slash `301`, `gzip_static`/`brotli_static`/`zstd_static`, `disable_symlinks` with unconditional `NGN-SEC-035` canonical root containment |
| `server` / `location` | `allow`, `deny`, `limit_except`, `satisfy`, `server_tokens` | Tier 1 | **Implemented** | First-match-wins IPv4/IPv6/IPv4-mapped CIDR ACLs, `limit_except` HTTP method gating with nested `allow`/`deny`, `satisfy any \| all` coordination with edge auth, `Server` token control |
| `http` / `server` / `location` | `limit_rate`, `limit_rate_after`, `add_trailer` | Tier 1 | **Implemented** | Async bandwidth pacing (`limit_rate`/`limit_rate_after`) for static & proxied responses; `add_trailer` enforces RFC 9110 §6.5.1 field validation, emits `Trailer:` declaration + HTTP/2 wire trailing `HEADERS` frames |
| `server` / `location` | `valid_referers` (`$invalid_referer`), `ssi`, `ssi_types`, `ssi_silent_errors` | Tier 1 | **Implemented** | Exact/wildcard/linear-time regex `valid_referers` (`none`/`blocked`/`server_names`) + pure-Rust SSI (`echo`/`set`/`include`/`if`/`config`) |
| `location` | `dav_methods`, `create_full_put_path`, `dav_access` | Tier 1 | **Implemented** | Core WebDAV `PUT`/`DELETE`/`MKCOL`/`COPY`/`MOVE` with canonical root containment and octal Unix permissions |
| `server` / `location` | `uwsgi_pass`, `scgi_pass` | Unsupported | **Unsupported (`NGN-E0199`)** | Deferred post-v1.0; emits `NGN-E0199` recommending `proxy_pass` |

### 2.2 Nginora First-Class Extensions

| Context | Extension Block / Directive | `v0.1.6` Status | Verified By |
| :--- | :--- | :-: | :--- |
| `main` | `upgrade_sock`, `grace_period_seconds`, `graceful_shutdown_timeout_seconds`, `auto_upgrade_on_listener_change`, `shutdown_on_sigterm` | **Implemented** | `nginora-cli`, `tests/reload_zero_drop.rs` |
| `main` | `admin_api {}` (`listen`, `ssl_*`, `allow_api_config_push`, `overlay_state_file`, `audit_log`, `rollback_history_size`, `bearer_token`) | **Implemented** | `nginora-admin`, `tests/admin_api_integration.rs` |
| `main` / `server` | `acme {}` (`email`, `directory`, `storage`, `challenge`, `renew_before`, `key_type` incl. `rsa-2048`/`rsa-4096`, `eab_kid`, `eab_hmac_key`, `dns_provider`, `dns_token`, `dns_zone_id`, `dns_webhook_url`) + `acme on\|off;` | **Implemented** | `nginora-acme` (incl. Route53 SigV4), `tests/acme_tls_integration.rs` |
| `main` | `metrics {}` (`listen`, `path`) | **Implemented** | `nginora-telemetry` |
| `main` | `tracing {}` (`otlp_endpoint`, `service_name`, `sample_ratio`) | **Implemented** | `nginora-telemetry` (OTLP/gRPC `:4317` & OTLP/HTTP `:4318`, W3C `traceparent`/`tracestate`) |
| `main` | `cluster {}` (`node`, `secret`, `sync_interval`) | **Implemented** | `nginora-admin`, `nginora-cli` (HMAC-SHA256 peer overlay & ACME HTTP-01 sync) |
| `http` | `dns_resolver`, `upstream_deny_cidrs` (default SSRF deny + `off;` opt-out), `cache_zone {}` (`memory_size`, `path`, `max_disk_size`, `lock`, `use_stale`) | **Implemented** | `nginora-config`, `nginora-proxy` (L1 LRU + L2 sharded disk) |
| `http` | `rate_limit_backend` (Redis RESP2 distributed GCRA) | **Implemented in Data Plane** | `nginora-waf::RedisRateLimitClient` wired in `nginora-proxy` (`NGN-E0150`/`NGN-W0220` static checks preserved in `nginora-config`) |
| `upstream` | `health_check` (`interval`, `timeout`, `rise`, `fall`, `type=tcp\|http\|https\|grpc`, `uri`, `expect_status`, `expect_body`) | **Implemented** | `nginora-config`, `nginora-proxy` |
| `http` / `server` / `location` | `waf {}` (`mode`, `ruleset crs_core\|crs_strict\|custom`, `paranoia_level`, `flood_threshold_rps`, `geoip_country_db`, `geoip_asn_db`, `allow_countries`, `deny_countries`, `allow_asns`, `deny_asns`, `anomaly_threshold`, `inspect_body_limit`, `on_body_limit`, `allow_compressed_request_body`, `exclude_rule`, `js_challenge {}`), `waf_mode` | **Implemented** | `nginora-waf` (incl. `.mmdb` reader, JSON/Multipart/XML MIME parsers, `950xxx` outbound rules), `tests/waf_security_integration.rs` |
| `http` / `server` / `location` | `auth_jwt*`, `auth_apikey*`, `auth_hmac*`, `wasm_filter` | **Implemented** | `nginora-proxy` (`auth.rs`, `wasm.rs`) |
| `http` / `server` / `location` | `htaccess`, `allow_override` | **Implemented** | `nginora-proxy` (`htaccess.rs`), `tests/v012_nginx_apache_compat.rs` (`403` `.ht*` hardening + mtime cache) |
| `server` / `location` | `location ~matchit /path/{param}/{*rest}`, `add_header ... inherit;` | **Implemented** | `nginora-router`, conformance `02b` & `04b` |

---

## 3. Diagnostic Code Registry Audit (`NGN-*`)

All **35 concrete `NGN-*` codes** implemented across `nginora-ast`, `nginora-config`, `nginora-router`, `nginora-acme`, `nginora-admin`, and `nginora-cli`:

### 3.1 Configuration, Validation, Lint & Lifecycle Codes (`nginora-config::DiagnosticCode` — 28 codes)

| Code | Severity | Meaning | Source Location |
| :--- | :-: | :--- | :--- |
| `NGN-E0001` | Error | Unterminated string literal | `nginora-ast/src/error.rs`, `nginora-config/src/diagnostics.rs` |
| `NGN-E0002` | Error | Missing semicolon `;` or unexpected token | `nginora-ast/src/error.rs`, `nginora-config/src/diagnostics.rs` |
| `NGN-E0003` | Error | Unclosed block `{` | `nginora-ast/src/error.rs`, `nginora-config/src/diagnostics.rs` |
| `NGN-E0004` | Error | Included literal file not found | `nginora-config/src/include.rs` |
| `NGN-E0005` | Error | Circular `include` detected (with full chain) | `nginora-config/src/include.rs` |
| `NGN-E0006` | Error | Include nesting depth exceeds limit (`16`) | `nginora-config/src/include.rs` |
| `NGN-E0101` | Error | Directive not allowed in this context | `nginora-config/src/lower.rs` |
| `NGN-E0102` | Error | Invalid argument count for directive | `nginora-config/src/lower.rs` |
| `NGN-E0103` | Error | Invalid argument value (size, duration, rate, CIDR, regex, port); includes pattern-aware PCRE look-around/backreference auto-hints (e.g., `location ^~ /.well-known/` rewrite — see [§4.6](CONFIG_SYNTAX_AND_NGINX_COMPAT.md#46-regular-expression-engine--migrating-pcre-look-around-patterns)) with duplicate unspanned aggregate regex errors suppressed | `nginora-config/src/lower.rs`, `validate.rs`, `units.rs` |
| `NGN-E0104` | Error | Unknown directive (downgradable via `--ignore-unknown-directives`) | `nginora-config/src/lower.rs` |
| `NGN-E0110` | Error | Duplicate `default_server` for the same `(ip, port)` listener | `nginora-config/src/validate.rs`, `nginora-router/src/lib.rs` |
| `NGN-E0120` | Error | Static URI in `proxy_pass` forbidden inside regex location | `nginora-config/src/validate.rs`, `nginora-router/src/proxy_pass.rs` |
| `NGN-E0121` | Error | Static URI in `proxy_pass` forbidden inside `@named` location | `nginora-config/src/validate.rs`, `nginora-router/src/proxy_pass.rs` |
| `NGN-E0130` | Error | Unsupported directive inside safe `if` block | `nginora-config/src/lower.rs` |
| `NGN-E0135` | Error | Circular `map`/`geo`/`split_clients` variable dependency cycle | `nginora-config/src/validate.rs` |
| `NGN-E0140` | Error | Plaintext non-loopback `admin_api` listener forbidden | `nginora-config/src/validate.rs`, `nginora-admin/src/server.rs` |
| `NGN-E0145` | Error | ACME `challenge http-01` enabled without plaintext port-80 (or loopback) listener | `nginora-config/src/validate.rs`, `nginora-acme/src/manager.rs` |
| `NGN-E0150` | Error | Static validation guard when `rate_limit_backend` specifies `on_error=fail_closed` (`NGN-SEC-029`) | `nginora-config/src/validate.rs` |
| `NGN-E0199` | Error | Unsupported / fail-closed Nginx directive (`load_module`, unsupported `geo` sub-directives, `uwsgi_pass`, `scgi_pass`, `mail`, Lua, Perl) with migration guidance | `nginora-config/src/lower.rs` |
| `NGN-W0201` | Warning | Child `add_header` wipes inherited parent headers (suggest `inherit`) | `nginora-config/src/lower.rs` |
| `NGN-W0202` | Warning | Child `proxy_set_header` wipes inherited parent headers | `nginora-config/src/lower.rs` |
| `NGN-W0205` | Warning | `proxy_pass` trailing-slash mismatch may corrupt upstream paths | `nginora-config/src/validate.rs` |
| `NGN-W0210` | Warning | `ssl_protocols` includes deprecated TLS < 1.2 | `nginora-config/src/validate.rs` |
| `NGN-W0215` | Warning | Unreachable or shadowed regex `location` | `nginora-config/src/validate.rs` |
| `NGN-W0220` | Warning | Distributed `rate_limit_backend` configured with `on_error=fail_open` falls back to local per-node GCRA (fatal under `--strict`, `NGN-SEC-029`) | `nginora-config/src/validate.rs` |
| `NGN-I0301` | Info | Tier-3 Nginx compatibility directive accepted as Pingora-managed no-op | `nginora-config/src/lower.rs` |
| `NGN-E0401` | Error | Listener/process binding changed during Tier-1 `SIGHUP` reload (requires Tier-2 upgrade) | `nginora-config/src/lib.rs`, `nginora-cli/src/signal.rs`, `nginora-admin/src/coordinator.rs` |
| `NGN-E0402` | Error | Tier-2 `upgrade_sock` FD handoff failed (old process preserved) | `nginora-config/src/lib.rs`, `nginora-cli/src/signal.rs` |

### 3.2 Control Plane Admin API & Runtime HTTP Error Codes (`nginora-admin` & `nginora-cli` — 7 additional codes)

| Code | HTTP Status | Meaning | Source Location |
| :--- | :-: | :--- | :--- |
| `NGN-E0400` | `400 Bad Request` | Malformed Admin API query, header, or JSON payload | `nginora-admin/src/error.rs` |
| `NGN-E0401` *(shared)* | `401 Unauthorized` | Missing or invalid Bearer/mTLS/peer credentials | `nginora-admin/src/error.rs`, `auth.rs` |
| `NGN-E0403` | `403 Forbidden` | Caller lacks required RBAC role or `allow_api_config_push off` | `nginora-admin/src/auth.rs`, `coordinator.rs` |
| `NGN-E0404` | `404 Not Found` | Target upstream, server, ban, cert, cache zone, or rollback epoch not found | `nginora-admin/src/error.rs` |
| `NGN-E0409` | `409 Conflict` | Optimistic concurrency `If-Match` snapshot epoch mismatch | `nginora-admin/src/error.rs` |
| `NGN-E0422` | `422 Unprocessable Entity` | Audit log or Control Plane payload validation failure | `nginora-admin/src/audit.rs`, `error.rs` |
| `NGN-E0429` | `422` / Rate-Limit | ACME manual renewal queue is full; retry shortly | `nginora-cli/src/runtime.rs` |
| `NGN-E0500` | `500 Internal Server Error` | Sanitized internal Control Plane failure (never leaks secrets/traces) | `nginora-admin/src/error.rs` |

---

## 4. Prometheus Metrics Parity Audit (`17 / 17`)

Every canonical metric in [docs/OPERATIONS_AND_DEPLOYMENT.md](OPERATIONS_AND_DEPLOYMENT.md#31-prometheus-metrics-catalog-get-metrics--get-v1metrics) is implemented in `crates/nginora-telemetry/src/metrics.rs` and wired into `deploy/monitoring/grafana-nginora-overview.json` & `deploy/monitoring/prometheus-rules.yaml`:

| # | Metric Name | Type | Labels | Status |
| :-: | :--- | :-: | :--- | :-: |
| 1 | `nginora_http_requests_total` | Counter | `server`, `location`, `method`, `status_class` | **Verified** |
| 2 | `nginora_http_request_duration_seconds` | Histogram | `server`, `location` | **Verified** |
| 3 | `nginora_upstream_request_duration_seconds` | Histogram | `upstream`, `server` | **Verified** |
| 4 | `nginora_upstream_health_status` | Gauge | `upstream`, `server` (`1` / `0.5` / `0`) | **Verified** |
| 5 | `nginora_upstream_active_connections` | Gauge | `upstream` | **Verified** |
| 6 | `nginora_connections_active` | Gauge | `listener` | **Verified** |
| 7 | `nginora_config_reload_total` | Counter | `tier`, `result` | **Verified** |
| 8 | `nginora_config_snapshot_epoch` | Gauge | — | **Verified** |
| 9 | `nginora_waf_events_total` | Counter | `action`, `rule_id`, `category` | **Verified** |
| 10 | `nginora_waf_body_truncated_total` | Counter | `server`, `location` | **Verified** |
| 11 | `nginora_ratelimit_rejections_total` | Counter | `zone` | **Verified** |
| 12 | `nginora_tls_cert_expiry_timestamp_seconds` | Gauge | `domain` | **Verified** |
| 13 | `nginora_acme_renewal_errors_total` | Counter | `domain`, `challenge` | **Verified** |
| 14 | `nginora_cache_requests_total` | Counter | `zone`, `status` | **Verified** |
| 15 | `nginora_dns_lookup_errors_total` | Counter | `upstream` | **Verified** |
| 16 | `nginora_access_log_dropped_total` | Counter | — | **Verified** |
| 17 | `nginora_mirror_dropped_total` | Counter | `mirror` | **Verified** |

---

## 5. Admin API & Dashboard Route Audit (`25 / 25` OpenAPI + `8` API Extensions + `3` Dashboard UI Routes)

Audited against [docs/api/openapi-admin-v1.yaml](api/openapi-admin-v1.yaml) and `crates/nginora-admin/src/routes.rs` (also mounted under `/api/v1/*` alias):

| # | Method & Path | `operationId` | Min RBAC Role | Status |
| :-: | :--- | :--- | :-: | :-: |
| 1 | `GET /v1/health` | `getHealth` | `viewer` | **Verified** |
| 2 | `GET /v1/status` | `getStatus` | `viewer` | **Verified** |
| 3 | `GET /v1/metrics` | `getMetrics` | `viewer` | **Verified** |
| 4 | `GET /v1/config` | `getConfig` | `viewer` | **Verified** |
| 5 | `POST /v1/config/validate` | `validateConfig` | `viewer` | **Verified** |
| 6 | `POST /v1/config/reload` | `reloadConfig` | `admin` | **Verified** |
| 7 | `POST /v1/config/rollback` | `rollbackConfig` | `admin` | **Verified** |
| 8 | `GET /v1/upstreams` | `listUpstreams` | `viewer` | **Verified** |
| 9 | `GET /v1/upstreams/{name}` | `getUpstream` | `viewer` | **Verified** |
| 10 | `POST /v1/upstreams/{name}/servers` | `addUpstreamServer` | `operator` | **Verified** |
| 11 | `PATCH /v1/upstreams/{name}/servers` (`?addr=`) | `patchUpstreamServerByQuery` | `operator` | **Verified** |
| 12 | `DELETE /v1/upstreams/{name}/servers` (`?addr=`) | `deleteUpstreamServerByQuery` | `operator` | **Verified** |
| 13 | `PATCH /v1/upstreams/{name}/servers/{addr}` | `patchUpstreamServerByPath` | `operator` | **Verified** |
| 14 | `DELETE /v1/upstreams/{name}/servers/{addr}` | `deleteUpstreamServerByPath` | `operator` | **Verified** |
| 15 | `GET /v1/waf/status` | `getWafStatus` | `viewer` | **Verified** |
| 16 | `GET /v1/waf/bans` | `listWafBans` | `viewer` | **Verified** |
| 17 | `POST /v1/waf/bans` | `createWafBan` | `operator` | **Verified** |
| 18 | `DELETE /v1/waf/bans` (`?cidr=`) | `deleteWafBanByQuery` | `operator` | **Verified** |
| 19 | `DELETE /v1/waf/bans/{cidr}` | `deleteWafBanByPath` | `operator` | **Verified** |
| 20 | `POST /v1/waf/rules/reload` | `reloadWafRules` | `operator` | **Verified** |
| 21 | `GET /v1/certs` | `listCerts` | `viewer` | **Verified** |
| 22 | `POST /v1/certs/upload` | `uploadCert` | `admin` | **Verified** |
| 23 | `POST /v1/certs/{domain}/renew` | `renewAcmeCert` | `operator` | **Verified** |
| 24 | `POST /v1/cache/purge` | `purgeCache` | `operator` | **Verified** |
| 25 | `POST /v1/routes/explain` | `explainRoute` | `viewer` | **Verified** |

**Implemented Control Plane Extensions (beyond OpenAPI v1 baseline)**:
- `GET /v1/stats` — Aggregated telemetry snapshot for `nginora top` and `/dashboard` (uptime, epoch, connections, RPS/status buckets, upstreams, WAF, cache zones, cert expiry, cluster summary)
- `POST /v1/config/diff` — Dry-run Tier-1 vs Tier-2 `ConfigDiff` classification
- `PATCH /v1/waf/mode` — Live scoped WAF mode override (`http` / `server:<name>`)
- `GET /v1/waf/ratelimits` — Live rate-limit zone status inspection
- `GET /v1/overlay` — Inspect active `RuntimeOverlay` entries
- `GET /v1/audit` — Query tamper-evident SHA-256 hash-chained `admin-audit.jsonl`
- `POST /v1/cluster/sync` — Signed HMAC-SHA256 peer `RuntimeOverlay` + ACME HTTP-01 token sync (`cluster {}`)
- `GET /v1/cluster/state` — Export local cluster overlay state & Lamport revision clock
- `GET /dashboard` (`GET /dashboard/`, `GET /dashboard/app.js`) — Embedded CSP-hardened dark-mode SRE web dashboard

---

## 6. Known Gaps & Release Qualification

1. **Legacy Protocols (`uwsgi_pass`, `scgi_pass`, `mail {}`) & C/Lua Extensions**: Intentionally out of scope for v1.0 (`NGN-E0199` emitted fail-closed with migration guidance to `proxy_pass`, `wasm_filter`, or native Nginora blocks).
2. **`rate_limit_backend` Static Validation Guard**: While `RedisRateLimitClient` (pure-Rust RESP2 GCRA with `AUTH`, `SELECT`, `EVALSHA`/`EVAL`) is wired into `nginora-waf` and `nginora-proxy` for `redis://` URLs, `nginora-config/src/validate.rs` still retains static `NGN-E0150` (`on_error=fail_closed`) / `NGN-W0220` (`on_error=fail_open`) checks during `-t` validation.
3. **24-Hour Continuous Soak (B6) & 4-Hour Nightly LibFuzzer Campaigns**: Offline seed replay across fuzz targets and all 26 post-remediation microbenchmarks pass; multi-hour soak & live `nginx:stable` CI matrix are wired in `.github/workflows/{ci,security}.yml` for release qualification toward `v1.0.0` GA.
