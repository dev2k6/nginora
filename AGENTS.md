# AGENTS.md — Nginora Engineering & AI Agent Operating Manual

This document is the authoritative operating manual for AI coding agents and human engineers working on **Nginora**. Every code change, design decision, and test addition MUST comply with the invariants, crate boundaries, and verification gates defined here.

---

## 1. Mission & Core Identity

Nginora is a production-grade reverse proxy, API gateway, and WAF built on **Cloudflare Pingora (`>= 0.9.1`)** with a **native Nginx `.conf` configuration shell**.

When making any design or implementation trade-off, optimize strictly in this priority order:
1. **Correctness & Security**: Zero memory safety violations, zero HTTP request smuggling, exact Nginx behavioral fidelity for supported directives.
2. **Operational Reliability**: Zero dropped connections on reload/upgrade, bounded memory/CPU under adversarial load, deterministic rollback on invalid config.
3. **Data Plane Performance**: Lock-free hot paths (`ArcSwap`), minimal heap allocations per request, $O(k)$ routing, never blocking Tokio worker threads.
4. **Operator Ergonomics**: Actionable source-spanned diagnostics (`miette`), drop-in Nginx CLI UX (`-t`, `-T`, `-s reload`), zero external sidecars required for TLS/WAF/health checks.

---

## 2. Non-Negotiable Engineering Invariants

Every PR and agent session MUST uphold these invariants without exception:

1. **Memory Safety (`#![forbid(unsafe_code)]`)**:
   - Every crate in the `nginora-*` workspace MUST declare `#![forbid(unsafe_code)]` at its crate root (`lib.rs` / `main.rs`).
   - Any unavoidable FFI (OpenSSL/BoringSSL, OS socket `SCM_RIGHTS` FD passing) stays strictly encapsulated inside audited upstream crates (`pingora-core`, `pingora-openssl`, `nix`/`libc` via Pingora).
2. **Zero-Panic Data Plane**:
   - NEVER call `.unwrap()`, `.expect()`, `panic!()`, `todo!()`, `unimplemented!()`, or unchecked slice indexing (`buf[i]`) anywhere on the request/response hot path (`nginora-proxy`, `nginora-router`, `nginora-waf`, `nginora-telemetry`).
   - Enforce Clippy lints workspace-wide: `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]` in library code (relaxed only inside `#[cfg(test)]`).
3. **Lock-Free Hot Path**:
   - NEVER use `std::sync::Mutex`, `std::sync::RwLock`, or `tokio::sync::RwLock` to guard routing tables, virtual hosts, certificate stores, or WAF rules on the request path.
   - Read immutable compiled snapshots via `arc_swap::ArcSwap::load()` (or `load_full()` when holding an `Arc<RuntimeSnapshot>` across `.await` points—NEVER hold an `arc_swap::Guard` across an `.await`).
4. **Never Block Tokio Worker Threads**:
   - NEVER run blocking file I/O (`std::fs`), synchronous DNS lookups, synchronous OpenSSL PEM parsing, or heavy config compilation on Pingora's async Tokio worker threads.
   - Offload config parsing, certificate compilation, and disk I/O to `tokio::task::spawn_blocking` or dedicated Control Plane threads.
5. **ReDoS-Free Regular Expressions**:
   - Use ONLY Rust's `regex` crate (guaranteed linear-time $O(n)$ NFA/DFA execution) and `aho-corasick` for `server_name` regexes, `location ~`/`~*`, `rewrite`, `map`, and WAF rules.
   - NEVER introduce PCRE/backtracking regex engines (e.g., `fancy-regex`) into request-handling code.
6. **Pingora Security Floor (`>= 0.9.1`)**:
   - NEVER downgrade `pingora` below `0.9.1`. Earlier versions are vulnerable to `CVE-2025-4366` and `CVE-2026-2833` (`RUSTSEC-2026-0033` premature HTTP `Upgrade` request smuggling).
   - Strictly enforce that connection upgrade tunneling occurs ONLY after an upstream `101 Switching Protocols` response.
7. **Nginx Semantics First**:
   - NEVER "simplify" Nginx matching rules (`server_name` 5-tier precedence, `location` 5-tier precedence, `proxy_pass` URI rewriting) in ways that break drop-in `.conf` compatibility. Refer to [docs/CONFIG_SYNTAX_AND_NGINX_COMPAT.md](docs/CONFIG_SYNTAX_AND_NGINX_COMPAT.md) before touching parser or router code.
   - Every intentional divergence from Nginx (e.g., fixing "If is Evil" or adding `add_header ... inherit;`) MUST be documented in [SPECS.md](SPECS.md) and registered in the Differential Testing allowlist in [docs/TESTING_STRATEGY.md](docs/TESTING_STRATEGY.md).

---

## 3. Planned Cargo Workspace Architecture

Follow strict acyclic layering. Lower crates MUST NOT depend on higher crates.

```text
nginora/
├── Cargo.toml                     # Workspace root, Rust MSRV 1.88+, Edition 2024
├── crates/
│   ├── nginora-ast/               # Layer 0: Lexer, recursive-descent parser, spanned AST, .conf formatter
│   ├── nginora-config/            # Layer 1: Include/glob resolver, validator/linter, serde IR, ConfigDiff, RuntimeOverlay
│   ├── nginora-router/            # Layer 2: 5-tier server_name, hybrid Nginx/Radix/matchit location router, URI rewriter, vars
│   ├── nginora-waf/               # Layer 2: IP/CIDR/ASN, exact GCRA + pingora-limits CMS + Redis, OWASP CRS, JS/PoW challenge
│   ├── nginora-acme/              # Layer 2: instant-acme HTTP-01/TLS-ALPN-01/DNS-01, 0600 store, renewal loop
│   ├── nginora-fastcgi/           # Layer 2: Pure-Rust async FastCGI client (TCP/UDS, cross-thread keepalive) for PHP-FPM
│   ├── nginora-telemetry/         # Layer 2: Prometheus metrics, OpenTelemetry W3C tracing, structured access logs
│   ├── nginora-proxy/             # Layer 3: RuntimeSnapshot & SnapshotCompiler, Pingora ProxyHttp, TlsAccept SNI, LB/HC/DNS, cache
│   ├── nginora-admin/             # Layer 4: Axum REST/JSON Control Plane over UDS / mTLS, RBAC, overlay coordinator, audit log
│   ├── nginora-cli/               # Layer 5: `nginora` binary, clap CLI, custom SignalOrchestrator, dual-tier reload/upgrade
│   └── nginora-conformance/       # Test Harness: Declarative Nginx conformance runner + differential nginx:stable oracle
├── tests/                         # Integration, reload/chaos, Pebble ACME, WAF, and soak test suites
├── benches/                       # Criterion microbenchmarks + wrk2/oha/h2load benchmark scripts
├── fuzz/                          # cargo-fuzz targets (.conf parser, URI/proxy_pass, WAF engine, variable expansion)
├── docs/                          # Technical specifications, ADRs, testing strategy, security, ops runbooks
└── examples/                      # Production configs, drop-in Nginx config, systemd unit, conformance YAML fixtures
```

### Dependency Rules
- `nginora-ast` MUST have zero dependency on `pingora`, `tokio`, or network crates (pure sync parsing library, fast to fuzz and unit test).
- `nginora-config` depends ONLY on `nginora-ast`, `serde`, `miette`, `thiserror`, `regex`, `glob`—strictly pure IR, validation, linting, and diffing with **zero** Pingora or Layer-2 crate coupling so `-t` and `audit` remain fast, deterministic, and strictly acyclic.
- `nginora-router`, `nginora-waf`, `nginora-acme`, `nginora-fastcgi`, and `nginora-telemetry` MUST NOT depend on each other; they depend only on `nginora-config` and are compiled together into `RuntimeSnapshot` inside `nginora-proxy` (Layer 3).
- `nginora-cli` is the ONLY binary crate.

---

## 4. Tech Stack & Pinned Crate Baseline

| Purpose | Crate | Minimum Version | Notes |
| :--- | :--- | :--- | :--- |
| Proxy Core / LB / Limits / Cache | `pingora` (and subcrates) | `>= 0.9.1` | Default TLS feature: `openssl` (or `boringssl`); optional `rustls` |
| Lock-Free Snapshot Swap | `arc-swap` | `>= 1.9` | Use `load_full()` before `.await` |
| Parameterized Radix Router | `matchit` | `>= 0.9` | Used for explicit API Gateway parameterized routes; paired with Nginx prefix trie |
| ACME Auto-TLS | `instant-acme` | `>= 0.8` | HTTP-01, TLS-ALPN-01, DNS-01 |
| CLI Argument Parsing | `clap` | `>= 4.6` | Derive API; custom handling for Nginx `-t`, `-T`, `-s`, `-g` flags |
| Admin API HTTP Server | `axum` + `hyper` | `axum >= 0.8`, `hyper >= 1` | Bound to Unix Domain Socket by default |
| Linear-Time Pattern Matching | `regex`, `aho-corasick` | `>= 1.11`, `>= 1.1` | Guaranteed $O(n)$ matching, zero ReDoS |
| Diagnostics & Errors | `miette`, `thiserror` | `>= 7`, `>= 2` | Rich file:line:col caret diagnostics for `.conf` errors |
| Serialization / IR | `serde`, `serde_json`, `serde_yaml` | `>= 1` | Typed IR export (`nginora dump`) and Admin API payloads |
| Fast Hashing | `ahash` | `>= 0.8` | Deterministic/seeded HashMaps for exact `server_name` & `location =` lookup |
| Observability | `tracing`, `prometheus`, `opentelemetry` | Current stable | Structured JSON logs + `/metrics` + W3C `traceparent` |
| Testing | `insta`, `proptest`, `wiremock`, `cargo-nextest` | Current stable | Snapshot AST tests, property tests, mock upstreams |

---

## 5. Error Handling, Logging & Diagnostics Standards

### Configuration & Control Plane Errors
- Every lexer, parser, include-resolver, and semantic validation error MUST preserve exact `SourceSpan` (`file_id`, `byte_offset`, `len`, `line`, `col`).
- Render CLI config errors (`nginora -t`, `nginora audit`) with `miette` graphical diagnostics including:
  - Error code (e.g., `NGN-E0104` for unknown directive, `NGN-W0201` for `add_header` inheritance wipe).
  - Exact source snippet with highlighted token span.
  - Actionable remediation hint (especially when migrating an unsupported Nginx directive).

### Data Plane Errors
- Map internal runtime errors to `pingora_error::Error` with explicit `ErrorType` and clean HTTP status mapping (`400`, `403`, `404`, `413`, `429`, `502`, `503`, `504`).
- NEVER leak internal stack traces, upstream internal IPs, filesystem paths, or config snippets in client-facing error bodies.
- Log structured `tracing` events with `request_id`, `server_name`, `location`, `upstream`, `status`, `latency_ms`, and `snapshot_epoch`.

### Secret Redaction
- Wrap sensitive config fields (TLS private keys, ACME account keys, Redis passwords, Admin API bearer tokens, DNS-01 provider tokens) in a `SecretString` newtype whose `Debug`, `Display`, and `Serialize` (for dumps/logs) emit `"[REDACTED]"`.

---

## 6. Standard Operating Procedure: Adding a Directive or Feature

Whenever adding support for an Nginx directive or a Nginora extension, execute these 9 steps in order:

1. **Specification Check**: Locate the directive in [docs/CONFIG_SYNTAX_AND_NGINX_COMPAT.md](docs/CONFIG_SYNTAX_AND_NGINX_COMPAT.md) and [SPECS.md](SPECS.md). Confirm allowed contexts (`main`, `http`, `server`, `location`, `upstream`, etc.), argument arity, inheritance rules, and defaults. Update the spec first if introducing a new extension.
2. **AST (`nginora-ast`)**: Verify the generic lexer/parser parses the directive syntax with full span preservation. Add parser snapshot test (`insta`).
3. **IR & Validation (`nginora-config`)**:
   - Add strongly typed fields to `NginoraConfig` (IR) with `serde` attributes.
   - Implement context validation, argument type parsing (sizes `10m`, durations `30s`, rates `100r/s`, CIDRs, variables), and inheritance resolution.
   - Classify the field in `ConfigDiff::classify()` as **Tier-1 Soft-Reloadable** or **Tier-2 Requires Upgrade**.
4. **Compilation (`nginora-router` / `nginora-waf` / `nginora-proxy`)**: Lower the IR field into immutable, pre-parsed runtime structures inside `nginora_proxy::RuntimeSnapshot` (e.g., pre-compiled `Regex`, `SocketAddr`, `HeaderName`, `Duration`). Never parse strings per request.
5. **Data Plane Hook (`nginora-proxy` / `nginora-waf`)**: Wire execution into the exact `ProxyHttp` lifecycle phase defined in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
6. **Unit & Property Tests**: Add unit tests covering valid values, boundary conditions, inheritance overrides, and invalid syntax/semantic rejection with expected error codes.
7. **Nginx Conformance Fixture**: Add a declarative YAML test case under `tests/conformance/` verifying runtime behavior (headers, status, upstream URI, precedence).
8. **Differential Test**: If it is a standard Nginx directive, run the differential harness against `nginx:stable` to prove behavioral parity.
9. **Observability & Docs**: Expose relevant metrics/log fields if applicable and update the compatibility matrix status in [docs/CONFIG_SYNTAX_AND_NGINX_COMPAT.md](docs/CONFIG_SYNTAX_AND_NGINX_COMPAT.md).

---

## 7. Mandatory Verification & Definition of Done (DoD)

An agent MUST NOT declare any implementation task complete until ALL applicable gates pass:

```bash
# 1. Formatting & strict lints (zero warnings allowed)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# 2. Unit & integration tests
cargo nextest run --workspace

# 3. Nginx behavioral conformance suite
cargo nextest run -p nginora-conformance

# 4. Differential parity against official nginx:stable (required for parser/router/proxy PRs)
NGINORA_DIFF_NGINX=1 cargo nextest run -p nginora-conformance --test differential

# 5. Security & dependency hygiene
cargo audit
cargo deny check

# 6. Reload & zero-drop smoke verification (required for config/proxy/cli PRs)
cargo test --test reload_zero_drop -- --nocapture
```

### Agent Anti-Patterns (Strictly Forbidden)
- Suppressing warnings with `#[allow(dead_code)]`, `#[allow(clippy::unwrap_used)]`, or `#[allow(unused)]` to get green CI.
- Leaving `TODO`, `FIXME`, or stubbed handlers in merged code.
- Parsing regexes, durations, IP CIDRs, or `.conf` variables from strings inside `request_filter` or `upstream_peer`.
- Holding an `arc_swap::Guard` across any `.await` boundary (always call `let snap = self.snapshot.load_full();` once per request in `early_request_filter` and store `Arc<RuntimeSnapshot>` in `NginoraCtx` so the entire request executes against a single consistent config epoch!).
- Attempting to short-circuit a normal `200 OK` HTTP response from `ProxyHttp::early_request_filter` (which returns `Result<()>`, not `Result<bool>`): always serve local short-circuit HTTP responses (ACME HTTP-01, WAF `403`/`429`/Challenge, `return`, static files, `fastcgi_pass`) from `ProxyHttp::request_filter` returning `Ok(true)`, AND route every such local response through `LocalResponseWriter` so `add_header`, `expires`, `charset`, and streaming compression are never skipped!
- Calling `session.read_request_body()` manually inside `request_filter` and then returning `Ok(false)` to proxy upstream (which drains the downstream stream and hangs upstream!): always use Pingora's native early body buffering (`early_request_body_buffer_limit` / retry buffer) for pre-upstream WAF body inspection.
- Calling `fork()` (`daemon on;`) after initializing any Tokio runtime or thread pool (use Pingora's pre-runtime `ServerConf::daemon` exclusively), or using `DashMap` as a "lock-free" unbounded rate-limit table (use the fixed-capacity sharded set-associative GCRA table).
- Modifying `RuntimeSnapshot` fields via interior mutability (`RefCell`/`Mutex`) for config state—runtime config state MUST remain strictly immutable per epoch (ephemeral counters like rate limits, active connection gauges, and health states live in dedicated `CachePadded` atomic/sharded structures referenced by the snapshot).
- Allocating per-request `String`s for static `add_header` / `proxy_set_header` values, eagerly evaluating unused `map`/`geo`/`split_clients` blocks, string-keyed HashMap lookups for upstreams on the hot path, or enabling early body buffering on `GET`/`HEAD` / non-inspectable MIME uploads (always use pre-classified `HeaderTemplate::Static(HeaderValue)`, lazy memoized `VarEngine`, integer `UpstreamId(u32)` / `LocationId(u32)` slice indexing via `.get()`, and single-branch zero-copy fast-path bypasses).

---

## 8. Key Reference Map

Before modifying any subsystem, read its canonical spec first:

| If you are touching... | Read first... |
| :--- | :--- |
| Overall requirements, SLOs, Nginx gaps | [SPECS.md](SPECS.md) |
| Workspace layout, `ProxyHttp` hooks, `ArcSwap`, TLS SNI | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) |
| `.conf` grammar, directives, `proxy_pass`, variables | [docs/CONFIG_SYNTAX_AND_NGINX_COMPAT.md](docs/CONFIG_SYNTAX_AND_NGINX_COMPAT.md) |
| Router, load balancing, health checks, DNS, H2/WS/gRPC, cache | [docs/ROUTING_AND_PROXY_ENGINE.md](docs/ROUTING_AND_PROXY_ENGINE.md) |
| CLI flags, signals, Tier-1 soft reload, Tier-2 FD handoff | [docs/HOT_RELOAD_AND_LIFECYCLE.md](docs/HOT_RELOAD_AND_LIFECYCLE.md) |
| WAF rules, rate limits, JS challenge, ACME, Admin API | [docs/WAF_ACME_AND_ADMIN_API.md](docs/WAF_ACME_AND_ADMIN_API.md) |
| Conformance harness, differential oracle, fuzzing, benchmarks | [docs/TESTING_STRATEGY.md](docs/TESTING_STRATEGY.md) |
| Threat model, smuggling/ReDoS/SSRF defenses | [docs/SECURITY.md](docs/SECURITY.md) |
| `systemd`, Docker, K8s, metrics, SRE runbooks, migration | [docs/OPERATIONS_AND_DEPLOYMENT.md](docs/OPERATIONS_AND_DEPLOYMENT.md) |
| Build commands, feature profiles, packaging, release & hotfix | [docs/BUILD_AND_RELEASE.md](docs/BUILD_AND_RELEASE.md) |
| Milestones & phased execution order | [docs/ROADMAP.md](docs/ROADMAP.md) |

---

## 9. Disk Space & Build Artifact Hygiene

Cargo `target/` directories (especially `target/debug/` and `/private/tmp/nginora-target-*` from E2E/conformance/fuzz runs) can grow to tens of gigabytes rapidly. Every agent session MUST prevent disk exhaustion:

1. **Check Disk & Artifact Size**: Before and after running `cargo build`, `cargo test`, `cargo nextest`, or fuzzing suites, check free disk space (`df -h .`) and `target/` size (`du -sh target /private/tmp/nginora-target-* 2>/dev/null`).
2. **Auto-Clean When Needed**: If available disk space drops below **30 GiB** or `target/` / temporary build directories exceed **15 GiB** after verification finishes:
   - Stop any leftover test `nginora` daemon processes spawned by the session.
   - Clean stale build artifacts (`cargo clean`, `cargo sweep -t 1` if installed, or `rm -rf target /private/tmp/nginora-target-*`).
3. **Avoid Unbounded Duplication**: Reuse a single `CARGO_TARGET_DIR` when possible instead of spawning separate multi-gigabyte target directories per test run.
