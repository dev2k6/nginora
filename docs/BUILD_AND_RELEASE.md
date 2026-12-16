# Build, Packaging & Release Lifecycle Guide

This document defines the complete software delivery lifecycle for **Nginora**—from local developer setup and exact post-coding verification/build commands to Cargo feature profiles, multi-architecture packaging (`.deb`, `.rpm`, tarballs, multi-arch Docker), SBOM & `cosign` signing, zero-downtime binary rollout, and emergency hotfix/rollback procedures.

---

## 1. End-to-End Delivery Lifecycle

```mermaid
flowchart LR
    DEV["1. Code & Local Verify (fmt, clippy, nextest)"] --> BUILD["2. Profile & Feature Build (release / openssl-vendored)"]
    BUILD --> RC["3. Release Candidate Tag (vX.Y.Z-rc.N + 24h Soak B6)"]
    RC --> PKG["4. Multi-Arch Packaging (tar.gz, .deb, .rpm, OCI)"]
    PKG --> SIGN["5. Supply Chain (CycloneDX SBOM + SHA256 + cosign)"]
    SIGN --> PUB["6. Publish (GitHub Release, APT/RPM, GHCR)"]
    PUB --> ROLL["7. Zero-Downtime Fleet Upgrade (nginora -s upgrade)"]
```

---

## 2. Developer Toolchain & System Prerequisites

### 2.1 Required Toolchain
- **Rust MSRV**: `1.88+` (Edition `2024`) via `rustup` (`rust-toolchain.toml` pins the exact stable channel).
- **Components**: `rustfmt`, `clippy`.
- **Linux Build Dependencies** (Debian/Ubuntu):
  ```bash
  sudo apt-get update && sudo apt-get install -y \
    build-essential pkg-config perl cmake libssl-dev clang
  ```
- **macOS Build Dependencies** (Tier-2 dev environment):
  ```bash
  xcode-select --install
  brew install pkg-config openssl@3 cmake
  ```

### 2.2 Recommended Cargo Developer & Release Tools
```bash
# Test runner, security/license auditing, fuzzing, allocation profiling
cargo install cargo-nextest --locked
cargo install cargo-audit cargo-deny --locked
cargo install cargo-fuzz --locked           # requires nightly for fuzz campaigns

# Packaging, cross-compilation & SBOM generation
cargo install cargo-deb cargo-generate-rpm --locked
cargo install cargo-cyclonedx --locked
cargo install cross --locked                # or cargo-zigbuild for musl/arm64 cross-builds
```
- **Optional E2E / Benchmark Tools**: Docker (`nginx:stable` differential oracle & Pebble ACME E2E), `wrk2` / `oha` / `h2load` (benchmarks).

---

## 3. Post-Coding Verification Workflow (Before Every Commit / PR)

After finishing any code change, run the mandatory gate sequence in order (exact rules in [AGENTS.md](../AGENTS.md#7-mandatory-verification--definition-of-done-dod)):

```bash
# 1. Auto-format & strict zero-warning Clippy (enforces #![forbid(unsafe_code)] & zero-panic lints)
cargo fmt --all
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# 2. Fast unit, snapshot (insta), property (proptest) & integration tests
cargo nextest run --workspace

# 3. Nginx behavioral conformance suite (all 14 categories)
cargo nextest run -p nginora-conformance

# 4. Differential parity against official nginx:stable (requires Docker or local nginx)
NGINORA_DIFF_NGINX=1 cargo nextest run -p nginora-conformance --test differential

# 5. Reload zero-drop & E2E smoke tests
cargo nextest run --test reload_zero_drop

# 6. Dependency vulnerability & license policy audit
cargo audit
cargo deny check
```

### Commit Convention (Required for Automated Changelog Generation)
Use **Conventional Commits**:
- `feat(router): support variable proxy_pass URI replacement`
- `fix(waf): enforce 10:1 decompression ratio cap on gzip request bodies`
- `perf(proxy): cache-line pad exact GCRA shard buckets`
- `docs(ops): add systemd NotifyAccess=all requirement`
- `test(conformance): add Alpine stock nginx.conf drop-in fixture`
- `chore(release): prepare v1.0.0`

---

## 4. Cargo Profiles & Feature Build Matrix

### 4.1 Workspace Release Profiles (`Cargo.toml`)
```toml
[profile.release]
opt-level = 3
lto = "thin"
codegen-units = 1
strip = "symbols"
panic = "abort"

# Profiling release build (keeps symbols for Linux perf / flamegraph / dhat-rs)
[profile.release-debug]
inherits = "release"
debug = true
strip = "none"
```

### 4.2 Feature Matrix & Exact Build Commands

| Build Profile | Cargo Command | Target Size | Use Case |
| :--- | :--- | :---: | :--- |
| **Default Production** (dynamic OpenSSL) | `cargo build --release --locked --bin nginora` | `< 35 MB` | Standard Linux distros with system OpenSSL 3 |
| **Self-Contained / Distroless** (vendored OpenSSL) | `cargo build --release --locked --bin nginora --features openssl-vendored` | `< 40 MB` | Distroless containers & portable Linux tarballs (zero `libssl.so.3` dependency) |
| **Enterprise Full** (+ Redis, GeoIP, OTel HTTP) | `cargo build --release --locked --bin nginora --features "openssl-vendored,redis,geoip,otel"` | `< 44 MB` | Clustered rate limiting, MaxMind GeoIP/ASN, OTLP/HTTP tracing |
| **Minimal Core Edge Proxy** | `cargo build --release --locked --bin nginora --no-default-features --features "tls-openssl,admin"` | `< 22 MB` | Ultra-lean L7 reverse proxy without WAF/ACME/FastCGI/Cache |
| **BoringSSL / FIPS** | `cargo build --release --locked --bin nginora --no-default-features --features "tls-boringssl,waf,acme,admin,fastcgi,cache"` | `< 40 MB` | Regulated / FIPS-140 compliance environments |
| **Pure-Rust TLS (Opt-In)** | `cargo build --release --locked --bin nginora --no-default-features --features "tls-rustls,waf,acme,admin,fastcgi,cache"` | `< 36 MB` | Zero-C-TLS pure-Rust builds |
| **Profiling / Allocation Audit (`B7`)** | `cargo build --profile release-debug --locked --bin nginora --features dhat-heap` | — | Running `perf` flamegraphs and `dhat-rs` allocation benchmarks |

### 4.3 Post-Build Binary Sanity Verification
Always verify the compiled binary before packaging:
```bash
# Confirm version, Pingora floor (>= 0.9.1), TLS backend, and enabled features
./target/release/nginora -V

# Verify binary size & dynamic library linkage (no unexpected libssl.so on vendored builds!)
ls -lh ./target/release/nginora
ldd ./target/release/nginora          # Linux (use `otool -L` on macOS)

# Smoke-test both reference configurations
./target/release/nginora -t -c examples/nginx-dropin.conf
./target/release/nginora -t -c examples/nginora.conf
./target/release/nginora audit -c examples/nginora.conf --strict
```

---

## 5. Cross-Compilation & Multi-Format Packaging

### 5.1 Supported Release Target Matrix

| Target Triple | Tier | Packaging Formats | Notes |
| :--- | :-: | :--- | :--- |
| `x86_64-unknown-linux-gnu` | Tier 1 | `.tar.gz`, `.deb`, `.rpm`, OCI (`linux/amd64`) | Primary production Linux target (`openssl-vendored`) |
| `aarch64-unknown-linux-gnu` | Tier 1 | `.tar.gz`, `.deb`, `.rpm`, OCI (`linux/arm64`) | AWS Graviton / Ampere ARM64 production servers |
| `x86_64-unknown-linux-musl` | Tier 1 | `.tar.gz` (fully static binary) | Minimal/Alpine static deployments |
| `aarch64-unknown-linux-musl` | Tier 1 | `.tar.gz` (fully static binary) | Minimal/Alpine ARM64 static deployments |
| `aarch64-apple-darwin` | Tier 2 | `.tar.gz` / Homebrew formula | Local macOS development & `-t`/`audit` CI tooling |

### 5.2 Exact Packaging Commands

#### 1. Portable Release Tarball (`tar.gz`)
```bash
VERSION="1.0.0"
TARGET="x86_64-unknown-linux-gnu"
cross build --release --locked --target "${TARGET}" --bin nginora --features openssl-vendored

STAGE="dist/nginora-v${VERSION}-${TARGET}"
mkdir -p "${STAGE}/examples" "${STAGE}/systemd"
cp "target/${TARGET}/release/nginora" "${STAGE}/"
cp examples/nginora.conf examples/nginx-dropin.conf "${STAGE}/examples/"
cp examples/deploy/nginora.service "${STAGE}/systemd/"
cp README.md LICENSE "${STAGE}/"
tar -C dist -czf "dist/nginora-v${VERSION}-${TARGET}.tar.gz" "nginora-v${VERSION}-${TARGET}"
```

#### 2. Debian / Ubuntu Package (`.deb`)
```bash
cargo deb --locked --target x86_64-unknown-linux-gnu -- --features openssl-vendored
```
Package maintainer scripts (`postinst` / `prerm`) MUST:
- Create dedicated system user `nginora` and admin group `nginora-admin` (if absent) and add `nginora` to `nginora-admin`.
- Install `/usr/bin/nginora` (`0755`), `/lib/systemd/system/nginora.service`, and default `/etc/nginora/nginora.conf` marked as `conffile` (never silently overwriting operator edits on upgrade!).
- Create `/var/lib/nginora/acme` (`0700`) and `/var/log/nginora` (`0750`).
- On package upgrade (`postinst upgrade`): run `nginora -t -q` and trigger **Tier-2 zero-downtime upgrade** (`nginora -s upgrade`) instead of hard-restarting the daemon!

#### 3. RHEL / Rocky / Fedora Package (`.rpm`)
```bash
cargo build --release --locked --target x86_64-unknown-linux-gnu --bin nginora --features openssl-vendored
cargo generate-rpm -p crates/nginora-cli --target x86_64-unknown-linux-gnu
```

#### 4. Multi-Arch Hardened OCI Container Image (Distroless)
```bash
docker buildx build \
  --platform linux/amd64,linux/arm64 \
  --tag ghcr.io/nginora/nginora:v1.0.0 \
  --tag ghcr.io/nginora/nginora:v1.0 \
  --tag ghcr.io/nginora/nginora:latest \
  --push .
```

---

## 6. Supply Chain Security: SBOM, Checksums & Artifact Signing

Every official release MUST generate verifiable provenance and signatures before publication:

```bash
# 1. Generate CycloneDX Software Bill of Materials (SBOM) from locked Cargo.lock
cargo cyclonedx --format json --override-filename nginora-v1.0.0.cdx.json

# 2. Compute SHA-256 checksums for all release archives & packages
(cd dist && sha256sum nginora-v1.0.0-* *.deb *.rpm *.cdx.json > SHA256SUMS)

# 3. Sign SHA256SUMS and container images via Sigstore cosign (keyless OIDC in GitHub Actions)
cosign sign-blob --yes \
  --output-signature dist/SHA256SUMS.sig \
  --output-certificate dist/SHA256SUMS.pem \
  dist/SHA256SUMS

cosign sign --yes ghcr.io/nginora/nginora:v1.0.0
```

Operators verify downloaded artifacts before deploying:
```bash
cosign verify-blob \
  --signature SHA256SUMS.sig \
  --certificate SHA256SUMS.pem \
  --certificate-identity-regexp "^https://github.com/nginora/nginora/" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
```

---

## 7. Step-by-Step Release Runbook

Follow this exact 10-step checklist to promote code from `main` to a production release:

1. **Freeze & Branch**: Cut `release/vX.Y` from `main` once all Phase/Milestone exit gates in [ROADMAP.md](ROADMAP.md) are green.
2. **Version Bump & Changelog**: Update workspace version in root `Cargo.toml`, regenerate `Cargo.lock` (`cargo check --workspace`), and finalize `CHANGELOG.md` (grouping Breaking, Features, Security, Performance, Bug Fixes).
3. **Cut Release Candidate Tag**:
   ```bash
   git tag -s vX.Y.Z-rc.1 -m "Release candidate vX.Y.Z-rc.1"
   git push origin vX.Y.Z-rc.1
   ```
4. **Run Release Candidate Gate** ([TESTING_STRATEGY.md](TESTING_STRATEGY.md#7-cicd-pipeline--release-quality-gates)):
   - Full PR + Nightly suite (all 14 conformance categories + `nginx:stable` differential oracle + Pebble ACME + Redis + Tier-1/Tier-2 reload chaos).
   - **4-hour `cargo-fuzz`** campaign across all 4 fuzz targets (`0` crashes/hangs).
   - **24-hour Soak Test (`B6`)** (`0` panics, `0` FD leaks, `< 1%` RSS drift) + **Benchmarks `B1`–`B7`** verifying zero latency/RSS/allocation regressions.
5. **Security Audit**: Verify `cargo audit` and `cargo deny check` report `0` unmitigated advisories (including OpenSSL/Pingora advisories).
6. **Sign & Push Final Release Tag**:
   ```bash
   git tag -s vX.Y.Z -m "Nginora vX.Y.Z"
   git push origin vX.Y.Z
   ```
7. **Automated Release Pipeline**: CI builds all Tier-1/Tier-2 targets, packages `.tar.gz` / `.deb` / `.rpm` / multi-arch OCI images, generates CycloneDX SBOM, signs with `cosign`, and creates a draft GitHub Release.
8. **Canary Verification**: Deploy the RC/release package to a canary Linux node, verify `nginora -V`, `nginora -t`, `nginora -s upgrade` (zero-drop binary handoff from `vX.Y.(Z-1)`), and Prometheus metrics for `>= 1h`.
9. **Publish**: Undraft GitHub Release, promote APT/RPM repo metadata, and move `:latest` / `:vX.Y` OCI tags.
10. **Merge Back**: Merge `CHANGELOG.md` and release notes back to `main`.

---

## 8. Production Upgrade, Rollback & Emergency Hotfix Lifecycle

### 8.1 Zero-Downtime Production Binary Upgrade (`v1.0.0` → `v1.0.1`)
```bash
# 1. Install new binary/package (does NOT stop the running process!)
sudo apt-get update && sudo apt-get install --only-upgrade nginora

# 2. Validate existing production config against the NEW binary
sudo nginora -t -c /etc/nginora/nginora.conf

# 3. Trigger Tier-2 Graceful Binary Upgrade (Pingora SCM_RIGHTS FD handoff + overlay snapshot)
sudo nginora -s upgrade

# 4. Verify new version, new PID, and zero dropped connections
nginora api status
journalctl -u nginora -n 30 --no-pager
```

### 8.2 Instant Production Rollback
- **Config regression (same binary)**: Execute `< 50 ms` IR rollback via Admin API (no restart, zero dropped connections):
  ```bash
  nginora api rollback
  ```
- **Binary regression (after upgrade)**: Reinstall previous package version and invoke `nginora -s upgrade` cleanly in reverse:
  ```bash
  sudo apt-get install --allow-downgrades nginora=1.0.0-1
  sudo nginora -s upgrade
  ```

### 8.3 Emergency Security Hotfix Lifecycle (`< 72h` Critical CVE SLA)
Matches the SLA committed in [SECURITY.md](SECURITY.md#5-vulnerability-disclosure--patch-sla):
1. Develop and review the patch privately on a GitHub Security Advisory fork targeting `release/vX.Y`.
2. Add a regression test in `tests/e2e/` or `tests/conformance/` proving the exploit is neutralized.
3. Run fast-tracked RC verification (all L1–L5 gates + targeted soak/fuzz on the patched component).
4. Tag `vX.Y.(Z+1)`, publish signed artifacts + CVE advisory simultaneously, and cherry-pick to `main` and the `N-1` supported minor branch.

---

## 9. Versioning, Support Window & Deprecation Policy

- **Semantic Versioning (`semver`)**: Strict post-`v1.0.0` compatibility across CLI flags, `.conf` directives, `NGN-E/W` diagnostic codes, `/v1/*` Admin API JSON contracts, and Prometheus metric names.
- **Maintenance Support Window**: Active bugfix and security support for the current minor release (`v1.N`) and security backports for the previous minor release (`v1.(N-1)`).
- **MSRV Policy**: Bumping Rust MSRV requires at least a minor version bump (`v1.(N+1).0`) and a changelog notice.
- **Deprecation Policy**: No directive, CLI flag, or `/v1` API field is ever removed without emitting a deprecation warning (`NGN-Wxxxx` / HTTP `Deprecation` header) for at least **one full minor release cycle** prior to removal in a major release (`v2.0.0`).
