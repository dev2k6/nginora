# Security Architecture & Threat Model

Because Nginora operates at the untrusted internet edge as a TLS terminator, reverse proxy, and WAF, security is built directly into its language choices, protocol state machines, and default configuration posture.

---

## 1. Memory Safety & Attack Surface Reduction

- **`#![forbid(unsafe_code)]`**: Mandatory at the crate root of all 11 `nginora-*` crates. Eliminates buffer overflows, use-after-free, double-free, and out-of-bounds reads in all configuration parsing, routing, variable evaluation, WAF inspection, ACME handling, FastCGI framing, and Admin API code.
- **Minimal Trusted FFI Boundary**: Only Cloudflare Pingora's audited networking stack and the selected TLS provider (`pingora-openssl` / `pingora-boringssl`, or pure-Rust `pingora-rustls` via `--features tls-rustls`) interact with native C libraries.
- **Pingora Floor (`>= 0.9.1`)**: Explicitly patches `CVE-2025-4366` (request smuggling/caching) and `CVE-2026-2833` / `RUSTSEC-2026-0033` (premature HTTP connection upgrade smuggling).

---

## 2. STRIDE Threat Model & Mitigations

| Trust Boundary | Threat (STRIDE) | Specific Attack Vector | Nginora Built-in Mitigation |
| :--- | :--- | :--- | :--- |
| **Internet Client → Data Plane** | **Tampering / Smuggling** | HTTP/1.1 `CL.TE` / `TE.CL` desync, duplicate `Content-Length`, bare CR/LF header injection, premature `Upgrade` smuggling (`CVE-2026-2833`) | Strict RFC 9112/9113 parser in Pingora `>= 0.9.1`; reject ambiguous framing (`400`); defer upgrade tunneling strictly until upstream `101 Switching Protocols`; strip disallowed hop-by-hop headers |
| **Internet Client → Data Plane** | **Denial of Service / WAF Evasion** | Slowloris, HTTP/2 Rapid Reset (`CVE-2023-44487`), ReDoS against `location ~` or WAF regexes, huge header/body OOM, zip/compression bomb, `Content-Encoding: gzip` SQLi evasion, 64 KiB prefix-truncation bypass | Strict `client_header_timeout` / `client_body_timeout`, `http2_max_concurrent_streams` & reset throttling, **linear-time Rust `regex` only (zero backtracking)**, Pingora native early body buffer capped at `inspect_body_limit` (`64 KiB`) with bounded `<= 10:1` decompression (`allow_compressed_request_body off;` in `crs_strict`) and `on_body_limit reject_413;` option, `client_max_body_size` streaming enforcement, fixed-capacity OOM-proof GCRA rate-limit tables |
| **Internet Client → Data Plane** | **Spoofing** | Forged `X-Forwarded-For` / `X-Real-IP` / `PROXY protocol` headers to bypass IP bans or rate limits | `set_real_ip_from` MUST explicitly whitelist trusted upstream proxy CIDRs; untrusted peers' forwarded headers are ignored or overwritten for `$remote_addr` |
| **Internet Client → Static Files** | **Information Disclosure** | Path traversal (`../../etc/passwd`, `%2e%2e%2f`, symlink escape) | Strict dot-segment normalization rejecting traversal above root (`400`), canonicalized `starts_with(canonical_root)` check, `disable_symlinks` support |
| **Data Plane → Upstream** | **Elevation / SSRF** | Dynamic `proxy_pass` variables pointing to cloud metadata (`169.254.169.254`) or internal loopback | Static `upstream` blocks preferred; dynamic variable `proxy_pass` supports `upstream_deny_cidrs` (blocking RFC1918/link-local/metadata by default when variable host proxying is enabled) |
| **Operator / Local Process → Admin API** | **Elevation of Privilege** | Unauthorized process modifying routes, lifting IP bans, or exfiltrating config | Admin API disabled by default; defaults to UDS `0660` with `SO_PEERCRED` audit logging; remote TCP requires TLS + mTLS or constant-time Bearer tokens (`NGN-E0140` forbids plaintext non-loopback); secrets always redacted (`SecretString`) |
| **Disk / ACME Store** | **Information Disclosure** | Leakage of TLS private keys, ACME account keys, or WAF HMAC secrets | Enforced `0700` dirs / `0600` files; atomic temp-write + rename; startup warning/rejection if private key file is group/world-readable (`mode & 0o077 != 0`) |
| **Supply Chain / Build** | **Tampering** | Vulnerable crates or malicious dependency updates | Locked `Cargo.lock`, automated `cargo-audit` + `cargo-deny` (advisories + license + source checks) in every PR, CycloneDX SBOM + `cosign` release signatures |

---

## 3. Secure Defaults Checklist

Unlike vanilla Nginx (which defaults to exposing version banners and legacy ciphers in older distros), Nginora's secure defaults protect operators out of the box (while remaining configurable where strict legacy parity is needed):

1. `server_tokens off;` (default in Nginora profile; can be set `on` for differential testing).
2. `ssl_protocols TLSv1.2 TLSv1.3;` (TLS 1.0 and 1.1 disabled by default; enabling emits `NGN-W0210`).
3. `client_max_body_size 1m;`, `client_header_timeout 15s;`, `client_body_timeout 30s;`.
4. `large_client_header_buffers 4 8k;` (total header block capped at `32 KiB`, max `100` headers).
5. `admin_api` disabled unless explicitly declared; plaintext non-loopback rejected (`NGN-E0140`).
6. Privilege dropping: run as dedicated unprivileged `nginora` user with only `CAP_NET_BIND_SERVICE` (never run workers as `root`).
7. Constant-time comparisons (`subtle::ConstantTimeEq`) for all bearer tokens, Basic Auth hashes, and JS Challenge HMAC cookies.
8. Error responses (`400`, `403`, `502`, `503`, `504`) never include internal upstream IPs, filesystem paths, or Rust error debug strings.
9. HTTP/3 request buffering is capped at `128 MiB` aggregate across active streams; per-stream body limits above that are clamped, and request concurrency is reduced as configured body size rises. The service admits at most `512` active QUIC connections, `16` bidirectional request streams, and `16` client unidirectional streams per connection; excess connections are refused and excess request streams are reset with `H3_EXCESSIVE_LOAD`.

---

## 4. Secret Handling Policy

All configuration values holding sensitive material MUST be wrapped in `nginora_config::SecretString`:
- `ssl_certificate_key` PEM contents in memory (zeroized on drop via `zeroize` crate).
- `acme` account private keys & DNS-01 provider API tokens.
- `rate_limit_backend` Redis password in URI (`redis://:****@host`).
- `admin_api` bearer token hashes.
- `waf.js_challenge` HMAC signing keys.

`SecretString` implements `Debug`, `Display`, and `Serialize` to output `"[REDACTED]"`, making accidental leakage via `nginora -T`, `nginora dump`, `GET /v1/config`, or `tracing` logs structurally impossible.

---

## 5. Vulnerability Disclosure & Patch SLA

- **Reporting**: Security researchers report privately via GitHub Security Advisories (`SECURITY.md` contact) rather than public issues.
- **Response Targets**:
  - Critical (RCE, HTTP smuggling, auth bypass, crash-on-packet): Acknowledgement `< 24h`, hotfix release `< 72h`.
  - High (WAF bypass, DoS, TLS downgrade): Acknowledgement `< 48h`, fix `< 7 days`.
  - Medium / Low: Scheduled in next minor patch release with full CVE advisory and regression test added to `tests/e2e/waf_security`.
