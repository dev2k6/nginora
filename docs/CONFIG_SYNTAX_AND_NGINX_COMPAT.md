# Configuration Syntax, Formal Grammar & Nginx Compatibility Specification

This document specifies Nginora's native Nginx `.conf` lexer and parser grammar, context inheritance model, exact behavioral matching algorithms (`server_name`, `location`, `proxy_pass`, `rewrite`, `if`, `add_header`), built-in variables, the full **Nginx Directive Compatibility Matrix**, Nginora's first-class extensions, and the canonical `serde` Intermediate Representation (`NginoraConfig`).

---

## 1. Design Principle: Native `.conf` Shell → Typed `serde` IR

As recorded in [ADR-0001](adr/0001-nginx-conf-primary-syntax-with-serde-ir.md), Nginora does **not** force operators to abandon battle-tested Nginx `.conf` syntax for TOML/YAML. Instead:
1. Operators author standard **`.conf` files** (vanilla Nginx configs work as drop-ins; Nginora features are expressed as clean, idiomatic `.conf` blocks and directives).
2. `nginora-ast` parses `.conf` into a lossless, source-spanned AST using a hand-written zero-copy Rust Lexer and Recursive-Descent Parser.
3. `nginora-config` lowers the AST into **`NginoraConfig`**, a strongly-typed `serde` IR used internally by the validator, diff engine, Admin API JSON endpoints, and `nginora dump --format json|yaml|conf`.

---

## 2. Formal EBNF Grammar (`nginora-ast`)

```ebnf
config_file     = { trivia | statement } EOF ;

trivia          = whitespace | comment ;
whitespace      = ( " " | "\t" | "\r" | "\n" )+ ;
comment         = "#" { any_char_except_newline } ( "\n" | EOF ) ;

(* Matches real Nginx lexical grammar: the head token of a statement is a general
   argument so `map {}` (`'' close;`, `~^/api/ 1;`), `geo {}` (`10.0.0.0/8 1;`),
   and `types {}` (`text/html html;`) parse uniformly; semantic validation enforces
   identifier rules for standard directives in Stage 3. *)
statement       = argument { whitespace+ argument } trivia* ( ";" | block ) ;

block           = "{" { trivia | statement } "}" ;

argument        = double_quoted_string
                | single_quoted_string
                | kv_quoted_arg
                | unquoted_word ;

kv_quoted_arg   = bare_word "=" ( double_quoted_string | single_quoted_string ) ;

double_quoted_string = '"' { dq_escape | dq_char } '"' ;
dq_escape       = "\\" ( '"' | "\\" | "n" | "r" | "t" | "$" ) ;
dq_char         = any_char_except_double_quote_and_backslash ;

single_quoted_string = "'" { sq_escape | sq_char } "'" ;
sq_escape       = "\\" ( "'" | "\\" | "$" ) ;
sq_char         = any_char_except_single_quote_and_backslash ;

(* Unquoted words may contain variables (${var}), regex quantifiers ({2,4}),
   and matchit route parameters ({tenant_id}, {*rest}) when `{` is NOT preceded
   by whitespace and the statement already has its head token. *)
unquoted_word   = unquoted_atom+ ;
unquoted_atom   = var_braced_token            (* ${var_name} *)
                | inline_brace_group          (* {2,4}, {tenant_id}, {*rest} inside non-head arg *)
                | escaped_char                (* \space, \;, \{, \}, \" *)
                | bare_char ;                 (* any char except whitespace, ';', '{', '}', '"', "'" ; '#' allowed mid-token *)

var_braced_token   = "${" ident "}" ;
inline_brace_group = "{" { any_char_except_braces_and_newline } "}" ;
bare_word          = ( ASCII_ALPHA | "_" ) { ASCII_ALPHANUMERIC | "_" | "-" } ;
```

### 2.1 Critical Nginx Lexer Edge Cases (Must Pass Parser Tests)
1. **Inline Braces Inside Unquoted Tokens**: In `location ~ ^/items/[0-9]{2,4}$ {` or `location ~matchit /v1/tenants/{tenant_id} {`, the `{2,4}` and `{tenant_id}` are part of the unquoted argument because they have no preceding whitespace—whereas the trailing `{` opens the block.
   - Disambiguation rule: A `{` starts a `block` if and only if (a) it is preceded by whitespace/trivia, OR (b) it immediately follows a zero-argument block head (`http{`, `events{`). A `{` inside a non-head argument immediately following a non-whitespace character is lexed as an `inline_brace_group` / `var_braced_token` until the matching `}`.
2. **Non-Identifier Statement Heads (`map`, `geo`, `types`)**: Because the lexical grammar uses `statement = argument ...`, entries such as `'' close;`, `~^/api/ 1;`, `*.example.com up;`, `10.0.0.0/8 internal;`, and `text/html html;` parse cleanly into the generic AST; Stage-3 semantic validation verifies that non-table contexts use valid `bare_word` directive names.
3. **Key-Value Quoted Arguments**: Directives such as `health_check ... expect_body="ok";` parse cleanly via `kv_quoted_arg` without requiring quoting the entire key-value pair.
4. **`#` Inside Arguments**: `#` begins a comment ONLY at token start (after whitespace, `;`, `{`, or `}`). Inside an argument such as `return 302 https://example.com/app#section;` or `"#fff"`, `#` is literal data!
5. **Multiline Directives**: Statements may span arbitrary lines until terminated by `;` or `{ ... }`.
6. **Variable Interpolation**:
   - Single-quoted strings (`'...'`) and double-quoted strings (`"..."`) BOTH support `$var` interpolation in Nginx where a directive accepts variables (unlike POSIX shell!). Escaping `\$` yields a literal `$` in both quote forms.
   - Variables are parsed into a typed `TemplateString(Vec<TemplatePart::Literal(SmolStr) | TemplatePart::Var(VarRef)>)` during IR lowering—NEVER re-scanned at request time!
7. **`include` Resolution**:
   - `include` is allowed in ANY context (`main`, `http`, `server`, `location`, `upstream`, `stream`, `waf`).
   - Relative paths resolve relative to the directory containing the **currently parsed file** (or `-p` prefix for top-level `-c`), matching Nginx behavior.
   - Glob patterns (`conf.d/*.conf`, `sites-enabled/*`) MUST be sorted lexicographically (`BTreeSet` / byte order) for deterministic `server` and `location` declaration order across filesystems.
   - Circular includes (`a.conf → b.conf → a.conf`) MUST abort with error code `NGN-E0005` showing the full include chain. Maximum include nesting depth: `16`.
   - An include glob matching zero files is allowed (matching Nginx `include conf.d/*.conf;` when `conf.d` is empty), emitting an `info`-level trace. A literal non-glob path that does not exist MUST fail with `NGN-E0004`.

---

## 3. Context Hierarchy & Inheritance Rules

```text
main
├── events {}
├── admin_api {}        [Nginora]
├── acme {}             [Nginora]
├── metrics {}          [Nginora]
├── tracing {}          [Nginora]
├── cluster {}          [Nginora multi-node sync]
├── stream {}           [L4 TCP/UDP + ssl_preread]
│   ├── map {}
│   ├── upstream {}
│   └── server {}
└── http {}
    ├── types {}
    ├── map {}
    ├── geo {}
    ├── split_clients {}
    ├── limit_req_zone / limit_conn_zone
    ├── cache_zone {} / proxy_cache_path
    ├── waf {}          [Nginora, inheritable]
    ├── upstream {}
    │   └── health_check [Nginora]
    └── server {}
        ├── waf {}      [overrides/merges http waf]
        ├── if {}       [safe declarative subset]
        └── location {} (supports nested location {} and @named)
            ├── waf {}
            ├── if {}
            └── limit_except {}
```

### Inheritance Semantics
- **Scalar Directives** (e.g., `proxy_read_timeout`, `client_max_body_size`, `gzip`, `keepalive_timeout`, `root`): Inherit from parent (`http → server → location → nested location`) unless explicitly overridden in the child context.
- **Array Directives (`add_header`, `proxy_set_header`)**:
  - **Standard Nginx Compatibility Mode (Default)**: If a child block defines **any** `add_header` (or `proxy_set_header`), it **replaces** the entire parent list of `add_header` (or `proxy_set_header`) directives, exactly matching Nginx.
  - **Nginora Safety Enhancement**:
    1. `nginora audit` (and `nginora -t --strict`) emits warning **`NGN-W0201`** whenever a child block defines `add_header` while its parent also defined `add_header` without specifying `inherit` or `override`.
    2. Adding the `inherit` keyword (`add_header X-Cache $upstream_cache_status always inherit;`) appends/merges with inherited parent headers instead of wiping them!

---

## 4. Normative Nginx Behavioral Algorithms

### 4.1 `listen` Resolution & `default_server`
- Multiple `server` blocks may share the same `(ip, port)` socket (e.g., `listen 80;`, `listen [::]:80;`, `listen 443 ssl http2;`).
- If `default_server` is specified on one `server` block for a given `(ip, port)`, that block is the fallback virtual host.
- Specifying `default_server` on two or more `server` blocks for the exact same `(ip, port)` MUST fail validation with **`NGN-E0110`**.
- If no `server` block specifies `default_server` on `(ip, port)`, the **first** `server` block declared for that `(ip, port)` (after deterministic sorted `include` expansion) becomes the default server.
- IP-specific bindings (`listen 10.0.0.5:80;`) take precedence over wildcard bindings (`listen 0.0.0.0:80;` / `listen 80;`) when matching an incoming connection's local destination address.

### 4.2 `server_name` 5-Tier Matching Precedence
Given a normalized lowercase ASCII `Host` header (port stripped, trailing dot stripped if configured):

1. **Tier 1 — Exact Name**: Exact match in `exact_hosts` map (e.g., `api.example.com`).
2. **Tier 2 — Longest Leading Wildcard**: Wildcard starting with `*` (e.g., `*.api.example.com` beats `*.example.com`). Matches **multi-level** subdomains (`a.b.example.com` matches `*.example.com`, matching Nginx—contrast with TLS SNI certificate wildcards which follow RFC 9525 single-label matching!).
   - Note: Nginx special shorthand `.example.com` compiles into BOTH exact `example.com` (Tier 1) AND leading wildcard `*.example.com` (Tier 2).
3. **Tier 3 — Longest Trailing Wildcard**: Wildcard ending with `*` (e.g., `www.example.*` beats `www.*`).
4. **Tier 4 — Regular Expressions (`~`)**: Evaluated strictly in **configuration declaration order** using linear-time Rust `regex`. First match wins (named captures like `~^(?<subdomain>.+)\.example\.com$` populate `$subdomain`).
5. **Tier 5 — Default Server**: Listener's `default_server` fallback.

### 4.3 `location` 5-Tier Matching Precedence
Given the normalized request path `$uri` (percent-decoded, collapsed `//`, resolved `/./` and `/../` with traversal-above-root rejection `400 Bad Request`):

1. **Exact Match (`location = /path`)**: Checked first via hash map in $O(k)$ expected time in URI length ($O(1)$ independent of route count $N$). If matched, **stop immediately** and select this location.
2. **Longest Prefix Match (`location /prefix` and `location ^~ /prefix`)**: Lookup the longest matching prefix in the compressed Prefix Radix Trie in $O(k)$ time. Remember the winning prefix node `best_prefix`.
3. **Preferential Prefix Short-Circuit (`^~`)**: If `best_prefix` carries the `^~` modifier, **stop immediately** and select `best_prefix` (skip all regex locations!).
4. **Regular Expression Locations (`~` case-sensitive, `~*` case-insensitive)**: Evaluate regex locations in **strict configuration declaration order** (accelerated via `RegexSet` pre-screen returning the lowest matching index!). If any regex matches, select the lowest-index (first declared) regex location and **stop**.
5. **Prefix Fallback**: If no regex matched, select `best_prefix`. If no prefix matched either (no `location /`), return `404 Not Found`.

*Nested Locations*: If the winning prefix location contains nested child `location` blocks, run Steps 1–5 recursively within the child scope.

*Explicit API Gateway Parameterized Routes (Nginora Extension)*:
- `location ~matchit /v1/users/{id}/orders/{*rest}` participates as an opt-in structured API route tier evaluated after `=` and `^~` (or in its own declared precedence order), powered by `matchit` (`0.9+`), populating `$route_param_id` and `$route_param_rest`.

### 4.4 `proxy_pass` URI Rewriting Truth Table (Normative)

Nginx's `proxy_pass` behavior is notoriously subtle and is a primary focus of `nginora-conformance`. Nginora MUST match all 12 canonical cases below:

| # | Location Definition | `proxy_pass` Directive | Incoming Request | Upstream URI Sent | Rule Applied |
| :-: | :--- | :--- | :--- | :--- | :--- |
| 1 | `location /api/` | `proxy_pass http://up;` | `GET /api/v1/users?a=1` | `/api/v1/users?a=1` | No URI in `proxy_pass` → forward full original raw URI + query verbatim |
| 2 | `location /api/` | `proxy_pass http://up/;` | `GET /api/v1/users?a=1` | `/v1/users?a=1` | Has URI `/` → replace matched prefix `/api/` with `/` |
| 3 | `location /api/` | `proxy_pass http://up/v2/;` | `GET /api/users` | `/v2/users` | Replace `/api/` with `/v2/` |
| 4 | `location /api` | `proxy_pass http://up/v2/;` | `GET /api/users` | `/v2//users` | Replace `/api` with `/v2/` (exact Nginx concat!) |
| 5 | `location /api/` | `proxy_pass http://up/v2;` | `GET /api/users` | `/v2users` | Replace `/api/` with `/v2` (emit `NGN-W0205` lint warning in `audit`!) |
| 6 | `location = /health` | `proxy_pass http://up/status;` | `GET /health` | `/status` | Exact match replaced by `/status` |
| 7 | `location /api/` | `proxy_pass http://up;` | `GET /api/a%2Fb/c` | `/api/a%2Fb/c` | No URI → raw untouched `$request_uri` forwarded verbatim (`%2F` preserved!) |
| 8 | `location /api/` | `proxy_pass http://up/;` | `GET /api/a%2Fb/c` | `/a/b/c` | Has URI → Nginx decodes & normalizes `$uri` (`%2F` → `/`) before replacing `/api/` with `/` (exact `nginx:stable` parity!) |
| 9 | `location ~ ^/api/(.*)$` | `proxy_pass http://up;` | `GET /api/foo` | `/api/foo` | Regex location with no URI → valid, passes full URI |
| 10 | `location ~ ^/api/(.*)$` | `proxy_pass http://up/bar;` | — | **Compile Error `NGN-E0120`** | Regex location MUST NOT specify static URI in `proxy_pass` (matches Nginx!) |
| 11 | `location @fallback` | `proxy_pass http://up/bar;` | — | **Compile Error `NGN-E0121`** | Named location MUST NOT specify static URI in `proxy_pass` (matches Nginx!) |
| 12 | `location /api/` (with `rewrite ^/api/(.*) /$1 break;`) | `proxy_pass http://up/ignored/;` | `GET /api/foo` | `/foo` | When `rewrite ... break` modified URI inside the location, `proxy_pass` URI component is ignored and the rewritten URI is forwarded (matches Nginx!) |

#### Variable-Based `proxy_pass` Truth Table (Cases 13–16)
When the `proxy_pass` target contains **any variable** (`$backend`, `$uri`, etc.), Nginx switches to variable-resolution semantics (distinct from static prefix substitution):

| # | Location Definition | `proxy_pass` Directive | Incoming Request | Upstream URI Sent | Rule Applied |
| :-: | :--- | :--- | :--- | :--- | :--- |
| 13 | `location /api/` | `proxy_pass http://$backend;` | `GET /api/v1/users?a=1` | `/api/v1/users?a=1` | Variable host with **NO URI** → forwards untouched raw `$request_uri` verbatim |
| 14 | `location /api/` | `proxy_pass http://$backend/fixed;` | `GET /api/v1/users?a=1` | `/fixed` | Variable host **WITH URI** → replaces the **ENTIRE** request URI with `/fixed` (NOT prefix substitution—exact Nginx rule!) |
| 15 | `location ~ ^/v1/(.*)$` | `proxy_pass http://$backend/$1$is_args$args;` | `GET /v1/orders?id=9` | `/orders?id=9` | Regex location WITH variable `proxy_pass` IS allowed (unlike static URI Case 10); evaluates full template as exact upstream target |
| 16 | `location /dyn/` | `proxy_pass http://$host_var;` (not in `upstream {}`) | `GET /dyn/ping` | `/dyn/ping` | Resolves `$host_var` dynamically via `resolver`/`dns_resolver` (enforcing `upstream_deny_cidrs` SSRF guard if configured; returns `502` if unresolved or denied) |

### 4.5 Safe `if` Semantics (Solving Nginx's "If is Evil")
Nginx's `if` directive inside `location` creates an implicit pseudo-location that breaks `try_files`, drops `proxy_pass` headers, and causes unpredictable side effects. Nginora fixes this cleanly:
- Supported conditions: `($var)`, `($var = value)`, `($var != value)`, `($var ~ regex)`, `($var ~* regex)`, `($var !~ regex)`, `($var !~* regex)`.
- Supported statements inside `if { ... }`: `return`, `rewrite`, `set`, `add_header`, `proxy_set_header`, `waf_mode`.
- Execution model: `if` executes strictly as an ordered guard predicate during the rewrite/policy phase of the **same** matched `location` without creating a hidden sub-location or discarding parent `try_files`/`proxy_pass` settings.
- Unsupported side-effecting block directives inside `if` (e.g., nesting `proxy_pass` inside `if`) fail validation with `NGN-E0130` and recommend a clean `map` + upstream variable or dedicated `location`.

### 4.6 Regular Expression Engine & Migrating PCRE Look-Around Patterns
Nginora uses Rust's linear-time `regex` crate (NFA/DFA with guaranteed $O(n)$ matching) rather than PCRE backtracking across `server_name`, `location ~`/`~*`, `rewrite`, `map`, and WAF rules. This eliminates ReDoS attack surfaces by construction, at the intentional trade-off of rejecting non-regular PCRE constructs—look-ahead (`(?=...)`, `(?!...)`), look-behind (`(?<=...)`, `(?<!...)`), and backreferences—at config load time with **`NGN-E0103`** and a **pattern-aware auto-hint** (without duplicate unspanned aggregate regex errors).

#### Migrating Negative Look-Ahead Dotfile Exclusions (`/\.(?!well-known)`)
The most common real-world Nginx look-ahead blocks dotfiles while exempting ACME/security endpoints under `/.well-known/`. Rewrite it using Nginx's 5-tier `location` precedence (§4.3):

```nginx
# Before (PCRE negative lookahead — rejected with NGN-E0103 + auto-hint):
# location ~ /\.(?!well-known) { deny all; }

# After (exact Nginx 5-tier precedence — linear-time, ReDoS-free):
location ^~ /.well-known/ {
    allow all;
}
location ~ /\. {
    deny all;
}
```

**Why this works**: In §4.3 Step 3, a preferential prefix (`^~`) immediately short-circuits regex evaluation when it is the longest matching prefix. Any request under `/.well-known/` matches `location ^~ /.well-known/` and stops **before** `location ~ /\.` is ever tested, while all other dotfiles (`.env`, `.git`, `.htaccess`) fall through to `location ~ /\.` and are denied.

#### General Pattern for `(?!...)` Exclusions
- **Prefix exclusions**: Split the excluded path into a `location ^~ /excluded-prefix/` block (placing the allow/proxy behavior inside it), followed by the broader `location ~` regex block.
- **Exact-path exclusions**: Use `location = /exact-path` (§4.3 Step 1, evaluated before both prefix and regex locations) followed by the broader `location ~` block.
- **Positive look-around / backreferences**: Replace with explicit character classes, capture groups tested via `map`/`if`, or split into dedicated `location` blocks so every rule compiles in guaranteed linear time.

---

## 5. Built-in Nginx Variables Reference

All variables are resolved via a zero-allocation `VarId` enum (`64` built-in variants) and `VarRef` enum (`10` variants: static `Builtin(VarId)` plus `9` dynamic families) compiled at config load time (`VarRef::Builtin(VarId)` or `VarRef::HttpHeader` / `SentHttpHeader` / `UpstreamHttpHeader` / `Arg` / `Cookie` / `Capture` / `RouteParam` / `JwtClaim` / `Custom`):

| Category | Variables |
| :--- | :--- |
| **Request** | `$request`, `$request_method`, `$scheme`, `$https`, `$host`, `$http_host`, `$uri`, `$request_uri`, `$args`, `$query_string`, `$is_args`, `$arg_<name>`, `$server_protocol`, `$content_type`, `$content_length`, `$request_length`, `$request_time`, `$time_local`, `$time_iso8601`, `$msec`, `$remote_user`, `$request_id`, `$invalid_referer` |
| **Headers & Cookies** | `$http_<name>` (lowercase, `-` → `_`), `$cookie_<name>`, `$sent_http_<name>` |
| **Network, Real IP & Geo** | `$remote_addr`, `$binary_remote_addr`, `$remote_port`, `$realip_remote_addr`, `$server_addr`, `$server_port`, `$server_name`, `$proxy_add_x_forwarded_for`, `$proxy_protocol_addr`, `$proxy_protocol_port`, `$geoip_country_code`, `$geoip_country_name`, `$geoip_asn`, `$geoip_org` |
| **TLS / mTLS** | `$ssl_protocol`, `$ssl_cipher`, `$ssl_server_name`, `$ssl_preread_server_name`, `$ssl_session_reused`, `$ssl_client_verify`, `$ssl_client_s_dn`, `$ssl_client_i_dn`, `$ssl_client_serial`, plus Nginora TLS client fingerprints `$ssl_ja3`, `$ssl_ja3_string`, `$ssl_ja4`, `$ssl_ja4_r` (see `docs/WAF_ACME_AND_ADMIN_API.md` §1.6) |
| **Upstream & Cache** | `$upstream_addr`, `$upstream_status`, `$upstream_response_time`, `$upstream_connect_time`, `$upstream_header_time`, `$upstream_http_<name>`, `$upstream_cache_status` |
| **Response** | `$status`, `$body_bytes_sent`, `$bytes_sent` |
| **Static & FastCGI** | `$document_root`, `$realpath_root`, `$fastcgi_script_name`, `$fastcgi_path_info` |
| **Captures, Auth & Routing** | `$1`..`$9` (regex captures), `$<named>` (named regex captures), `$route_param_<name>` (`matchit` params), `$jwt_claim_<name>` (verified JWT claims), `$nginora_waf_action`, `$nginora_waf_score` |

---

## 6. Nginx Directive Compatibility Matrix

> For the detailed code-verified `v0.1.6` audit (including all 35 `NGN-*` codes, 17 Prometheus metrics, and 33+ Admin API / Dashboard routes), see [COMPATIBILITY_REPORT.md](COMPATIBILITY_REPORT.md).

- **Tier 1 (Full Parity)**: Parsed, validated, compiled, and verified by conformance + differential tests against `nginx:stable`.
- **Tier 2 (Extended)**: Full Nginx behavior PLUS Nginora enhancements (backward compatible).
- **Tier 3 (Compat No-Op)**: Accepted cleanly without breaking drop-in `nginx.conf` files; emits info diagnostic (`NGN-I0301`) explaining Pingora handles it automatically.
- **Unsupported**: Rejected cleanly with `NGN-E0199` + exact migration hint.
- **`v0.1.6` Status Badges**: `Supported` (implemented & tested), `Partial` (core implemented; listed buffer/legacy sub-directives currently Tier-3 compat no-ops), `Compat No-Op` (`NGN-I0301`), `Unsupported` (`NGN-E0199`).

| Context | Directive | Tier | `v0.1.6` Status | Notes / Nginora Behavior |
| :--- | :--- | :-: | :-: | :--- |
| `main` | `worker_processes` | Tier 1 | **Supported** | Integer or `auto` → sets Pingora `threads` |
| `main` | `user` | Tier 1 | **Supported** | Drops privileges after binding ports |
| `main` | `pid` | Tier 1 | **Supported** | PID file path (default `/run/nginora/nginora.pid`) |
| `main` | `error_log` | Tier 1 | **Supported** | File (`0640` `O_NOFOLLOW`), `stderr`, `stdout`, `off`, `syslog:server=...` + level (`debug`..`emerg`) + `SIGUSR1` atomic FD reopen (`ArcSwap`) |
| `main` | `include` | Tier 1 | **Supported** | Glob expansion, sorted, cycle-checked (`NGN-E0005`/`NGN-E0006`) |
| `main` | `daemon` | Tier 1 | **Supported** | `on` / `off` (default `off`; `daemon on;` executes strictly pre-runtime via Pingora `ServerConf::daemon`, with Tier-2 `SIGUSR2` double-fork grandchild PID handoff) |
| `main` | `stream {}` (`listen`, `map`, `proxy_pass`, `proxy_protocol`, `ssl_preread`, `proxy_connect_timeout`, `proxy_timeout`, `allow`/`deny`, `ssl_*`, `upstream {}`) | Tier 1/2 | **Supported** | L4 TCP/UDP `StreamProxyService` with TLS ClientHello SNI `ssl_preread` (`$ssl_preread_server_name`), L4 `map` (`hostnames;`, regexes, `default`), inbound/outbound `proxy_protocol`, and CIDR ACLs |
| `main` | `worker_rlimit_nofile`, `pcre_jit`, `timer_resolution` | Tier 3 | **Compat No-Op** | Accepted (`NGN-I0301`); Tokio/Rust runtime manages automatically |
| `main` | `load_module` | Unsupported | **Unsupported** | `NGN-E0199`: C `.so` modules unsupported; use native Nginora blocks or `wasm_filter` |
| `events` | `worker_connections` | Tier 1 | **Supported** | Maps to per-listener max concurrent connections budget |
| `events` | `use`, `multi_accept`, `accept_mutex` | Tier 3 | **Compat No-Op** | Accepted (`NGN-I0301`); Tokio epoll/kqueue handles natively |
| `http` / `server` / `location` | `default_type`, `types {}`, `charset` | Tier 1 | **Supported** | MIME table (`text/plain` default + C Nginx `ngx_http_core_default_types` parity) & response charset (`charset off;` supported); an empty `types { }` clears the inherited & built-in MIME table so all files fall back to `default_type` |
| `http` | `log_format`, `access_log` | Tier 2 | **Supported** | Classic Nginx templates + `format=json` + `syslog:server=...` + `SIGUSR1` reopen + scoped per-server/location registry |
| `http` | `keepalive_timeout`, `keepalive_requests` | Tier 1 | **Supported** | Downstream HTTP keepalive control |
| `http` | `client_max_body_size`, `client_header_timeout`, `large_client_header_buffers`, `client_header_buffer_size`, `client_body_buffer_size` | Tier 1 | **Partial** | `client_max_body_size`, `client_header_timeout`, and `large_client_header_buffers` (`414`/`431` per `NGN-SEC-019`) enforced in Data Plane; `client_header_buffer_size`/`client_body_buffer_size` accepted as Tier-3 `NGN-I0301` |
| `http` / `server` / `location` | `client_body_timeout`, `send_timeout`, `chunked_transfer_encoding` | Tier 1 | **Supported** | Inheritable per-scope timeouts & framing control; `chunked_transfer_encoding off;` applies to HTTP/1.1 close-delimited responses (e.g., SSE) and is a no-op on HTTP/2 & HTTP/3 |
| `http` / `server` / `location` | `gzip`, `gzip_types`, `gzip_min_length`, `gzip_comp_level`, `gzip_vary`, `brotli`, `zstd` | Tier 2 | **Supported** | Streaming Gzip, Brotli, and Zstd negotiation with field-level inheritance (`http → server → location → nested location`) |
| `http` | `gzip_static`, `brotli_static`, `brotli_comp_level`, `zstd_static`, `zstd_comp_level`, `gzip_proxied`, `gzip_http_version`, `gzip_buffers`, `gzip_disable` | Tier 2 | **Partial** | Pre-compressed `*_static` (`off`/`on`/`always`) & quality levels active; `gzip_proxied`/`gzip_http_version`/`gzip_buffers`/`gzip_disable` accepted as Tier-3 `NGN-I0301` |
| `http` | `merge_slashes`, `http2_max_concurrent_streams`, `underscores_in_headers`, `absolute_redirect`, `port_in_redirect`, `server_name_in_redirect` | Tier 1 | **Supported** | All 6 directives lowered and enforced in Data Plane (`absolute_redirect`, `port_in_redirect`, `server_name_in_redirect` govern `Location` generation) |
| `http` | `map`, `geo`, `split_clients` | Tier 1 | **Supported** | Exact, wildcard, regex, CIDR, and MurmurHash3 percentage lookup tables (`NGN-E0135` cycle check); unsupported `geo` sub-directives (`proxy`, `ranges`, `include`, `proxy_recursive`, `delete`) fail closed with `NGN-E0199` |
| `http` | `limit_req_zone`, `limit_req`, `limit_req_status`, `limit_req_dry_run` | Tier 2 | **Supported** | Shared cross-thread OS-CSPRNG-seeded exact sharded GCRA + pure-Rust RESP2 `RedisRateLimitClient` (`rate_limit_backend`); static validator preserves `NGN-E0150` / `NGN-W0220` policy checks |
| `http` | `limit_conn_zone`, `limit_conn`, `limit_conn_status` | Tier 1 | **Supported** | Atomic cross-thread connection counters (`ConnGuard`) |
| `http` | `resolver`, `resolver_timeout` | Tier 2 | **Supported** | Automatically powers dynamic TTL-aware upstream DNS (`hickory-resolver`) |
| `http` | `set_real_ip_from`, `real_ip_header`, `real_ip_recursive` | Tier 1 | **Supported** | Trusted proxy CIDR real-IP extraction with anti-spoofing |
| `http` | `proxy_cache_path`, `proxy_cache`, `proxy_cache_key`, `proxy_cache_valid`, `proxy_cache_bypass`, `proxy_no_cache`, `proxy_cache_lock`, `proxy_cache_use_stale`, `proxy_cache_methods`, `proxy_cache_min_uses` | Tier 2 | **Supported** | Bounded LRU L1 RAM (`pingora-cache`) + optional sharded L2 disk cache (`path` / `max_disk_size` / `max_size`), RFC 9111 isolation (`private`/`Set-Cookie`/`Vary`), per-location `lock`/`use_stale`/`methods`/`min_uses`, and L1+L2 `POST /v1/cache/purge` |
| `http` | `ssl_session_cache`, `ssl_session_timeout`, `ssl_session_tickets` | Tier 1 | **Compat No-Op** | Accepted as Tier-3 `NGN-I0301`; OpenSSL/Rustls/Pingora manages TLS session resumption |
| `http` | `sendfile`, `tcp_nopush`, `tcp_nodelay`, `types_hash_max_size`, `types_hash_bucket_size`, `server_names_hash_bucket_size`, `server_names_hash_max_size`, `variables_hash_max_size`, `variables_hash_bucket_size`, `proxy_buffers`, `proxy_buffer_size`, `proxy_busy_buffers_size`, `proxy_temp_file_write_size`, `proxy_max_temp_file_size`, `open_file_cache`, `open_file_cache_valid`, `open_file_cache_min_uses`, `open_file_cache_errors`, `reset_timedout_connection`, `keepalive_disable`, `msie_padding`, `lingering_close`, `lingering_time`, `lingering_timeout`, `aio`, `directio`, `output_buffers`, `postpone_output` | Tier 3 | **Compat No-Op** | Stock Ubuntu/Debian/Alpine `/etc/nginx/nginx.conf` tuning directives accepted cleanly as Pingora-managed no-ops (`NGN-I0301`) so distro configs pass `-t` with zero edits |
| `upstream` | `server` (`weight`, `max_fails`, `fail_timeout`, `max_conns`, `backup`, `down`, `slow_start`, `resolve`) | Tier 2 | **Supported** | Dynamic DNS enabled automatically when `dns_resolver` is set |
| `upstream` | `least_conn`, `ip_hash`, `hash ... [consistent]`, `random [two [least_conn]]` | Tier 1 | **Supported** | Implemented over `pingora-load-balancing` & `pingora-ketama` |
| `upstream` | `keepalive`, `keepalive_timeout`, `keepalive_requests` | Tier 1 | **Supported** | Shared across ALL worker threads |
| `server` | `listen` (`ssl`, `http2`, `quic`, `default_server`, `proxy_protocol`, `reuseport`, `backlog`, `ipv6only`, `so_keepalive`, `rcvbuf`, `sndbuf`, `fastopen`) | Tier 1/2 | **Supported** | Full IPv4/IPv6/UDS + QUIC UDP listeners (`listen ... quic`) |
| `server` | `server_name` | Tier 1 | **Supported** | Full 5-tier precedence (verified differentially vs `nginx`) |
| `server` | `http2 on\|off`, `http3 on\|off`, `quic_retry on\|off` | Tier 1/2 | **Supported** | HTTP/2 (`listen ... http2` & `http2 on;`) + HTTP/3 QUIC (`Http3Service` over `quinn` + `rustls` + `Alt-Svc` header) |
| `server` | `ssl_certificate`, `ssl_certificate_key`, `ssl_protocols`, `ssl_ciphers`, `ssl_prefer_server_ciphers`, `ssl_client_certificate`, `ssl_verify_client`, `ssl_verify_depth`, `ssl_stapling`, `ssl_reject_handshake` | Tier 1 | **Supported** | Dynamic SNI via `ArcSwap<CertStore>`; OCSP stapling & cipher server preference supported on both `tls-openssl` and `tls-rustls` |
| `server` / `location` | `stub_status` | Tier 1 | **Supported** | Nginx-compatible plain-text active connections & request counters (`Active connections`, `accepts handled requests`, `Reading`/`Writing`/`Waiting`) |
| `server` / `location` | `location` (`=`, `^~`, `~`, `~*`, prefix, `@named`, nested) | Tier 2 | **Supported** | Exact 5-tier Nginx precedence + nested regex precedence + opt-in `~matchit` parameterized routes |
| `http` / `server` / `location` | `proxy_request_buffering` | Tier 1 | **Supported** | Default `on`. When `off`, enables streaming uploads with retry buffering and body-bearing `proxy_next_upstream` replays disabled, while `NGN-SEC-009` bounded prefix WAF inspection remains active on inspectable MIME types |
| `server` / `location` | `proxy_pass`, `proxy_http_version`, `proxy_set_header`, `proxy_hide_header`, `proxy_pass_header`, `proxy_redirect`, `proxy_cookie_domain`, `proxy_cookie_path`, `proxy_cookie_flags`, `proxy_buffering`, `proxy_intercept_errors`, `proxy_ignore_client_abort`, `proxy_pass_request_body`, `proxy_pass_request_headers`, `proxy_protocol`, `proxy_connect_timeout`, `proxy_read_timeout`, `proxy_send_timeout`, `proxy_next_upstream`, `proxy_next_upstream_tries`, `proxy_next_upstream_timeout`, `sub_filter`, `sub_filter_once`, `sub_filter_types` | Tier 2 | **Partial** | Full 16-case `proxy_pass`, HTTP/2 upstream, `ProxyRedirectRule` (`off`/`default`/exact/`~`/`~*` regex), `proxy_cookie_*`, streaming `sub_filter*`, outbound `proxy_protocol` v1/v2, `proxy_pass_request_body`/`headers`, timeouts, retries & `proxy_intercept_errors` enforced; `proxy_ignore_client_abort` accepted as Tier-3 `NGN-I0301` |
| `server` / `location` | `proxy_ssl_verify`, `proxy_ssl_trusted_certificate`, `proxy_ssl_server_name`, `proxy_ssl_name`, `proxy_ssl_certificate`, `proxy_ssl_certificate_key` | Tier 1 | **Supported** | Upstream TLS & mTLS |
| `server` / `location` | `grpc_pass`, `grpc_set_header`, `grpc_connect_timeout`, `grpc_read_timeout`, `grpc_send_timeout`, `grpc_next_upstream`, `grpc_ssl_verify`, `grpc_ssl_trusted_certificate`, `grpc_ssl_server_name`, `grpc_ssl_name`, `grpc_ssl_certificate`, `grpc_ssl_certificate_key` | Tier 1 | **Supported** | Full native HTTP/2 gRPC with trailers, retries, headers, and upstream gRPC TLS/mTLS |
| `server` / `location` | `fastcgi_pass`, `fastcgi_param`, `fastcgi_index`, `fastcgi_split_path_info`, `fastcgi_read_timeout`, `fastcgi_send_timeout`, `fastcgi_keep_conn`, `fastcgi_next_upstream`, `fastcgi_cache`, `fastcgi_cache_key`, `fastcgi_cache_valid`, `fastcgi_buffering`, `fastcgi_intercept_errors` | Tier 2 | **Supported** | Pure-Rust `nginora-fastcgi` over TCP/UDS/upstream/`$var` with cross-thread keepalive pool, response caching, failover, and `X-Accel-Redirect`/`X-Accel-Buffering` |
| `server` / `location` | `auth_request`, `auth_request_set`, `mirror`, `mirror_request_body` | Tier 1 | **Supported** | Async auth subrequests (shared pool) & non-blocking fire-and-forget traffic shadowing |
| `server` / `location` | `auth_basic`, `auth_basic_user_file` | Tier 1 | **Supported** | Native htpasswd verification (`$2a$`/`$2b$`/`$2y$` bcrypt, `$5$`, `$6$`, `$apr1$`) offloaded to `spawn_blocking` with sharded memoization cache |
| `server` / `location` | `rewrite`, `return`, `set`, `if`, `error_page`, `try_files`, `internal`, `expires` | Tier 2 | **Supported** | Safe `if` execution (including RHS variable interpolation); 10-hop internal redirect guard; `internal;` enforcement; `Cache-Control`/`Expires` helper |
| `server` / `location` | `add_header` | Tier 2 | **Supported** | Compatible default + optional `inherit` keyword + `NGN-W0201` lint |
| `server` / `location` | `root`, `alias`, `index`, `autoindex`, `autoindex_format`, `autoindex_exact_size`, `autoindex_localtime`, `etag`, `disable_symlinks` | Tier 1 | **Supported** | Path-traversal-hardened static file server (`html`/`json`/`xml` autoindex, `If-Range`, multi-range `206`, trailing-slash `301`, `gzip_static`/`brotli_static`/`zstd_static`); `disable_symlinks` enforced with unconditional `NGN-SEC-035` canonical root containment |
| `server` / `location` | `allow`, `deny`, `limit_except`, `satisfy`, `server_tokens` | Tier 1 | **Supported** | CIDR ACLs, `limit_except` method gating (with nested `allow`/`deny`), `satisfy any \| all` ACL+auth coordination, and `server_tokens` enforced in Data Plane |
| `http` / `server` / `location` | `limit_rate`, `limit_rate_after`, `add_trailer` | Tier 1 | **Supported** | Async bandwidth pacing (`limit_rate`/`limit_rate_after`) for static & proxied responses; `add_trailer` validates RFC 9110 §6.5.1 names and emits `Trailer:` declaration + HTTP/2 wire trailing `HEADERS` frames (Pingora `0.9.1` does not emit H1 chunk footers) |
| `server` / `location` | `valid_referers`, `ssi`, `ssi_types`, `ssi_silent_errors` | Tier 1 | **Supported** | Hotlink/referer matching (`none`/`blocked`/`server_names`/exact/wildcard/`~`/`~*`, sets `$invalid_referer`) and pure-Rust SSI (`echo`/`set`/`include`/`if`/`config`) |
| `location` | `dav_methods`, `create_full_put_path`, `dav_access` | Tier 1 | **Supported** | Hardened WebDAV core (`PUT`/`DELETE`/`MKCOL`/`COPY`/`MOVE`) with canonical root containment and octal Unix permissions |
| `server` / `location` | `uwsgi_pass`, `scgi_pass` | Unsupported (v1) | **Unsupported** | `NGN-E0199`: Deferred post-v1.0 (use HTTP/1.1 or HTTP/2 `proxy_pass`) |

---

## 7. Nginora First-Class Extensions (`.conf` Native Syntax)

All Nginora extensions follow standard Nginx `.conf` block/directive grammar so syntax highlighters, editors, and operators stay in one coherent language:

```nginx
# 0. Lifecycle & Graceful Upgrade Controls (main context)
upgrade_sock /run/nginora/upgrade.sock;
grace_period_seconds 30;
graceful_shutdown_timeout_seconds 300;
auto_upgrade_on_listener_change on;     # on | off (auto-escalate SIGHUP to Tier-2 on Linux)
shutdown_on_sigterm fast;               # fast (Nginx parity) | graceful (recommended for containers)

# 1. Isolated Dynamic Control Plane Admin API (main context)
admin_api {
    listen unix:/run/nginora/admin.sock mode=0660 group=nginora-admin;
    # Optional mTLS remote admin:
    # listen 10.0.0.10:9443 ssl;
    # ssl_certificate /etc/nginora/admin.crt;
    # ssl_certificate_key /etc/nginora/admin.key;
    # ssl_client_certificate /etc/nginora/admin-ca.crt;
    # ssl_verify_client on;
    allow_api_config_push off;          # off (disk reload only) | on (accept .conf/IR push via API)
    overlay_state_file /var/lib/nginora/overlay.json;
    audit_log /var/log/nginora/admin-audit.jsonl;
    rollback_history_size 10;
}

# 2. Built-in Automated TLS / ACME (main context + `acme on;` inside server)
acme {
    email ops@example.com;
    directory https://acme-v02.api.letsencrypt.org/directory;
    storage /var/lib/nginora/acme;
    challenge http-01;            # http-01 (requires a port-80 listener) | tls-alpn-01 | dns-01
    dns_provider cloudflare;      # cloudflare | route53 (SigV4) | webhook
    dns_zone_id Z1234567890;
    # dns_webhook_url https://dns.internal/records;
    # dns_token "<api-token>";
    # eab_kid "<eab-key-id>";
    # eab_hmac_key "<base64url-hmac-key>";
    renew_before 30d;
    key_type ecdsa-p256;          # ecdsa-p256 | ecdsa-p384 | rsa-2048 | rsa-4096
}

# 3. Native Prometheus Metrics & OpenTelemetry Tracing (main context)
metrics {
    listen 127.0.0.1:9100;
    path /metrics;
}

tracing {
    otlp_endpoint http://127.0.0.1:4317; # Supports both OTLP/gRPC (:4317) and OTLP/HTTP (:4318)
    service_name nginora-edge;
    sample_ratio 0.1;
}

# 3b. Multi-Node Cluster State Sync & L4 Stream Proxying (main context)
cluster {
    node https://edge-2.internal:9443;
    secret "<shared-hmac-secret>";
    sync_interval 5s;
}

stream {
    upstream tls_backends {
        server 10.0.2.10:8443;
    }
    server {
        listen 8443 ssl_preread;
        ssl_preread on;
        proxy_protocol on;
        proxy_pass tls_backends;
    }
}

# 4. Dynamic DNS, SSRF Guard, Caching & Distributed Rate-Limit Backend (http context)
dns_resolver 1.1.1.1 8.8.8.8 valid=30s;     # Alias for `resolver` with automatic upstream TTL refresh
upstream_deny_cidrs 169.254.0.0/16 127.0.0.0/8;  # SSRF guard for variable `proxy_pass` targets
rate_limit_backend redis://127.0.0.1:6379/0 prefix=nginora:rl: timeout=50ms on_error=fail_open;

cache_zone api_cache {
    memory_size 256m;
    path /var/cache/nginora/api_cache;
    max_disk_size 2g;
    lock on;
    use_stale error timeout updating http_500 http_502 http_503 http_504;
}

# 5. Native Active Health Checks (upstream context)
health_check interval=5s timeout=2s rise=2 fall=3
             type=http uri=/healthz expect_status=200-299 expect_body="ok";

# 6. Native WAF & Anti-DDoS (http / server / location context, inheritable)
waf {
    mode block;                   # off | detect_only | block | challenge
    ruleset crs_core;             # crs_core | crs_strict | custom "/etc/nginora/waf-rules.yaml"
    paranoia_level 2;             # 1..=4
    flood_threshold_rps 500;
    geoip_country_db /var/lib/nginora/GeoLite2-Country.mmdb;
    geoip_asn_db /var/lib/nginora/GeoLite2-ASN.mmdb;
    deny_countries KP;
    deny_asns 64512;
    anomaly_threshold 5;
    inspect_body_limit 64k;
    on_body_limit inspect_prefix; # inspect_prefix (logs waf_body_truncated) | reject_413 (strict APIs)
    allow_compressed_request_body on; # on (bounded <=10:1 gunzip) | off (default in crs_strict)
    exclude_rule 942100 941110;
    js_challenge {
        difficulty 16;            # PoW leading zero bits (or 0 for lightweight JS token)
        cookie_ttl 30m;
        secret_file /etc/nginora/waf-hmac.key;
    }
}

# 7. Native Edge Authentication & Wasm Filter Extensions (http / server / location context)
# auth_jwt "API";
# auth_jwt_jwks_uri https://idp.example.com/.well-known/jwks.json; # or auth_jwt_key_file / auth_jwt_secret
# auth_jwt_alg RS256;
# auth_jwt_iss https://idp.example.com/;
# auth_jwt_aud api.example.com;
#
# auth_apikey on;
# auth_apikey_header X-API-Key;
# auth_apikey_client "live-token-1";
#
# auth_hmac on;
# auth_hmac_header X-Signature;
# auth_hmac_secret "<shared-hmac-secret>";
# auth_hmac_alg sha256;
#
# wasm_filter /etc/nginora/filters/edge_policy.wasm config="{\"strict\":true}";
#
# 8. Opt-in Apache .htaccess Compatibility (http / server / location context, default off)
# htaccess on;                    # on | off (also unconditionally blocks direct requests to .ht* with 403)
# allow_override AuthConfig FileInfo Limit Indexes Options; # None | All | AuthConfig | FileInfo | Limit | Indexes | Options
```

---

## 8. Canonical `serde` IR (`NginoraConfig`) & Diagnostic Code Registry

### 8.1 IR Structure
`NginoraConfig` is serializable via `serde` (`nginora dump --format json|yaml|conf` and `GET /v1/config`):
```json
{
  "schema_version": "1.0",
  "main": { "worker_processes": "auto", "pid": "/run/nginora/nginora.pid", "user": "nginora" },
  "admin_api": { "listen": "unix:/run/nginora/admin.sock", "mode": "0660", "rollback_history_size": 10 },
  "acme": { "email": "ops@example.com", "challenge": "http-01", "renew_before_secs": 2592000 },
  "http": {
    "upstreams": { "api_cluster": { "lb": "least_conn", "servers": [], "health_check": {} } },
    "servers": [
      {
        "listens": [{ "addr": "0.0.0.0:443", "ssl": true, "http2": true, "default_server": false }],
        "server_names": ["api.example.com"],
        "acme_enabled": true,
        "locations": []
      }
    ]
  }
}
```
All sensitive fields (`SecretString`) serialize as `"[REDACTED]"` in `dump` and `GET /v1/config`.

### 8.2 Stable Diagnostic Code Registry

| Code Range | Category | Examples |
| :--- | :--- | :--- |
| `NGN-E0001` – `NGN-E0099` | Lexer / Parser / Include | `NGN-E0001` Unterminated string; `NGN-E0002` Missing semicolon `;`; `NGN-E0003` Unclosed block `{`; `NGN-E0004` Included file not found; `NGN-E0005` Circular `include` detected; `NGN-E0006` Include nesting depth exceeds limit (`16`) |
| `NGN-E0100` – `NGN-E0199` | Semantic / Context / Type | `NGN-E0101` Directive not allowed in context; `NGN-E0102` Invalid argument count; `NGN-E0103` Invalid duration/size/CIDR/regex (includes pattern-aware PCRE look-around/backreference auto-hint, e.g., `location ^~ /.well-known/` rewrite — see §4.6); `NGN-E0104` Unknown directive; `NGN-E0110` Duplicate `default_server`; `NGN-E0120` `proxy_pass` URI in regex location; `NGN-E0121` `proxy_pass` URI in named location; `NGN-E0130` Unsupported directive inside `if`; `NGN-E0135` Circular `map`/`geo` variable dependency cycle; `NGN-E0140` Plaintext non-loopback `admin_api` forbidden; `NGN-E0145` ACME `challenge http-01` enabled without a plaintext port-80 listener; `NGN-E0150` `rate_limit_backend` `on_error=fail_closed` static validation guard; `NGN-E0199` Unsupported / fail-closed Nginx directive (`load_module`, unsupported `geo` sub-directives, `uwsgi_pass`, `scgi_pass`, `mail`, Lua, Perl) with migration guide |
| `NGN-W0200` – `NGN-W0299` | Compatibility & Safety Lints (`audit` / `--strict`) | `NGN-W0201` Child `add_header` wipes inherited parent headers (suggest `inherit`); `NGN-W0202` Child `proxy_set_header` wipes inherited parent headers; `NGN-W0205` `proxy_pass` trailing-slash mismatch may corrupt paths; `NGN-W0210` `ssl_protocols` includes deprecated TLS < 1.2; `NGN-W0215` Unreachable shadowed regex `location`; `NGN-W0220` `rate_limit_backend` `on_error=fail_open` falls back to local per-node GCRA (fatal under `--strict`) |
| `NGN-I0300` – `NGN-I0399` | Informational Compat Notices | `NGN-I0301` Tier-3 Nginx directive accepted as Pingora-managed no-op |
| `NGN-E0400` – `NGN-E0500` | Lifecycle, Reload & Admin API Errors | `NGN-E0400` Malformed Admin API request; `NGN-E0401` Listener or process binding changed during `SIGHUP` reload (requires Tier-2 upgrade) / Admin API `401 Unauthorized`; `NGN-E0402` Tier-2 `upgrade_sock` FD handoff failed (old process preserved); `NGN-E0403` Admin API RBAC `403 Forbidden`; `NGN-E0404` Admin API resource `404 Not Found`; `NGN-E0409` `If-Match` epoch conflict (`409`); `NGN-E0422` Admin payload/audit validation error (`422`); `NGN-E0429` ACME manual renewal queue full; `NGN-E0500` Internal Control Plane error (`500`) |
