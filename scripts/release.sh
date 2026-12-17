#!/usr/bin/env bash
set -euo pipefail

# Nginora All-in-One Multi-Arch Release Packager & Optional GitHub Release Publisher
# Builds x86_64-unknown-linux-gnu (amd64) and aarch64-unknown-linux-gnu (arm64).
# Usage:
#   ./scripts/release.sh <version_tag> [--arch all|x86_64|aarch64] [--build-host <ssh-host>] [--publish]
# Examples:
#   ./scripts/release.sh v0.1.5
#   ./scripts/release.sh v0.1.5 --arch all --build-host zylno
#   ./scripts/release.sh v0.1.5 --arch aarch64 --publish

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

VERSION_TAG=""
BUILD_HOST=""
ARCH_MODE="auto"
PUBLISH=0
PUBLISH_ONLY=0
REMOTE_SRC_DIR="/opt/nginora-src"
GITHUB_REPO="dev2k6/nginora"
SSH_OPTS=(-o ConnectTimeout=15 -o ServerAliveInterval=15 -o ServerAliveCountMax=20 -o TCPKeepAlive=yes)

log() {
    printf '[nginora-release] %s\n' "$*"
}

warn() {
    printf '[nginora-release] WARN: %s\n' "$*" >&2
}

die() {
    printf '[nginora-release] ERROR: %s\n' "$*" >&2
    exit 1
}

usage() {
    cat <<'EOF'
Nginora Multi-Arch Release Builder & Publisher

Usage:
  ./scripts/release.sh <version_tag> [--arch <mode>] [--build-host <ssh-host>] [--publish]

Options:
  --arch <mode>         Target architecture(s): all | x86_64 | aarch64 (aliases: amd64, arm64)
                        Default: all when cross-toolchain is available, else native host arch
  --build-host <host>   SSH host for Linux compilation (default: local on Linux, else zylno on macOS)
  --publish             Authenticate if needed and publish/upload dist/<version_tag>/* to GitHub Releases
  --publish-only        Verify existing dist/<version_tag>/SHA256SUMS, generate notes, and publish without rebuilding
  -h, --help            Show this help message
EOF
}

normalize_arch_mode() {
    case "$1" in
        auto|all) printf '%s' "$1" ;;
        x86_64|amd64) printf 'x86_64' ;;
        aarch64|arm64) printf 'aarch64' ;;
        *) die "Invalid --arch '${1}' (expected: all, x86_64, aarch64)" ;;
    esac
}

parse_args() {
    if [ $# -lt 1 ]; then
        usage
        exit 1
    fi

    while [ $# -gt 0 ]; do
        case "$1" in
            --arch)
                [ $# -ge 2 ] || die "--arch requires an argument"
                ARCH_MODE="$(normalize_arch_mode "$2")"
                shift 2
                ;;
            --arch=*)
                ARCH_MODE="$(normalize_arch_mode "${1#--arch=}")"
                shift
                ;;
            --build-host)
                [ $# -ge 2 ] || die "--build-host requires an argument"
                BUILD_HOST="$2"
                shift 2
                ;;
            --build-host=*)
                BUILD_HOST="${1#--build-host=}"
                shift
                ;;
            --publish)
                PUBLISH=1
                shift
                ;;
            --publish-only)
                PUBLISH=1
                PUBLISH_ONLY=1
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            -*)
                die "Unknown option: $1"
                ;;
            *)
                if [ -z "$VERSION_TAG" ]; then
                    VERSION_TAG="$1"
                    shift
                else
                    die "Unexpected argument: $1"
                fi
                ;;
        esac
    done

    [ -n "$VERSION_TAG" ] || die "Missing <version_tag> (e.g. v0.1.5)"
    case "$VERSION_TAG" in
        v[0-9]*) ;;
        *) die "Version tag must start with 'v' (got: ${VERSION_TAG})" ;;
    esac
}

validate_version_against_cargo() {
    local cargo_ver semver
    semver="${VERSION_TAG#v}"
    cargo_ver="$(python3 -c 'import pathlib, tomllib; print(tomllib.loads(pathlib.Path("Cargo.toml").read_text())["workspace"]["package"]["version"])')"
    if [ "$semver" != "$cargo_ver" ] && [[ "$semver" != "${cargo_ver}-"* ]]; then
        die "Tag ${VERSION_TAG} does not match Cargo.toml workspace version ${cargo_ver}"
    fi
}

native_linux_arch() {
    case "$(uname -m)" in
        x86_64|amd64) printf 'x86_64' ;;
        aarch64|arm64) printf 'aarch64' ;;
        *) die "Unsupported Linux host architecture: $(uname -m)" ;;
    esac
}

has_rust_target() {
    local target="$1"
    if command -v rustup >/dev/null 2>&1; then
        rustup target list --installed | grep -Fxq "$target"
    else
        # Fallback if rustup is absent (e.g. distro rustc)
        rustc --print target-list 2>/dev/null | grep -Fxq "$target"
    fi
}

ensure_rust_target() {
    local target="$1"
    if has_rust_target "$target"; then
        return 0
    fi
    if command -v rustup >/dev/null 2>&1; then
        log "Installing Rust target ${target} via rustup..."
        rustup target add "$target"
    else
        die "Rust target '${target}' is not installed and rustup is unavailable"
    fi
}

cross_gcc_for_target() {
    case "$1" in
        x86_64-unknown-linux-gnu) printf 'x86_64-linux-gnu-gcc' ;;
        aarch64-unknown-linux-gnu) printf 'aarch64-linux-gnu-gcc' ;;
        *) die "Unsupported target: $1" ;;
    esac
}

resolve_local_targets() {
    local host_arch native_target cross_target cross_gcc
    host_arch="$(native_linux_arch)"
    native_target="${host_arch}-unknown-linux-gnu"
    if [ "$host_arch" = "x86_64" ]; then
        cross_target="aarch64-unknown-linux-gnu"
    else
        cross_target="x86_64-unknown-linux-gnu"
    fi
    cross_gcc="$(cross_gcc_for_target "$cross_target")"

    case "$ARCH_MODE" in
        auto)
            if command -v "$cross_gcc" >/dev/null 2>&1 && (has_rust_target "$cross_target" || command -v rustup >/dev/null 2>&1); then
                log "Cross-toolchain '${cross_gcc}' detected; defaulting to --arch all (${native_target}, ${cross_target})"
                RESOLVED_TARGETS=("x86_64-unknown-linux-gnu" "aarch64-unknown-linux-gnu")
            else
                warn "Cross-compiler '${cross_gcc}' not found; building native target ${native_target} only (pass --arch all after installing cross-toolchain)"
                RESOLVED_TARGETS=("${native_target}")
            fi
            ;;
        all)
            command -v "$cross_gcc" >/dev/null 2>&1 || die "--arch all requires cross-compiler '${cross_gcc}' (e.g. install gcc-aarch64-linux-gnu / gcc-x86_64-linux-gnu)"
            RESOLVED_TARGETS=("x86_64-unknown-linux-gnu" "aarch64-unknown-linux-gnu")
            ;;
        x86_64)
            if [ "$host_arch" != "x86_64" ]; then
                command -v x86_64-linux-gnu-gcc >/dev/null 2>&1 || die "Cross-compiling x86_64 from ${host_arch} requires x86_64-linux-gnu-gcc"
            fi
            RESOLVED_TARGETS=("x86_64-unknown-linux-gnu")
            ;;
        aarch64)
            if [ "$host_arch" != "aarch64" ]; then
                command -v aarch64-linux-gnu-gcc >/dev/null 2>&1 || die "Cross-compiling aarch64 from ${host_arch} requires aarch64-linux-gnu-gcc"
            fi
            RESOLVED_TARGETS=("aarch64-unknown-linux-gnu")
            ;;
    esac

    command -v dpkg-deb >/dev/null 2>&1 || die "dpkg-deb is required to build .deb packages"
    command -v docker >/dev/null 2>&1 || die "docker is required to build .rpm packages via rockylinux:9"
    command -v python3 >/dev/null 2>&1 || die "python3 is required"

    local t
    for t in "${RESOLVED_TARGETS[@]}"; do
        ensure_rust_target "$t"
    done
}

build_and_package_target_local() {
    local target="$1" bundle_dir="$2" stage_root="$3"
    local host_arch native_target semver rpm_ver deb_arch rpm_arch
    local bin_path stage_base archive_base deb_root installed_kb rpm_stage rpm_src
    local is_cross=0 cross_prefix="" qemu_bin=""

    host_arch="$(native_linux_arch)"
    native_target="${host_arch}-unknown-linux-gnu"
    semver="${VERSION_TAG#v}"
    rpm_ver="${semver//-/_}"

    case "$target" in
        x86_64-unknown-linux-gnu)
            deb_arch="amd64"
            rpm_arch="x86_64"
            cross_prefix="x86_64-linux-gnu"
            qemu_bin="qemu-x86_64"
            ;;
        aarch64-unknown-linux-gnu)
            deb_arch="arm64"
            rpm_arch="aarch64"
            cross_prefix="aarch64-linux-gnu"
            qemu_bin="qemu-aarch64"
            ;;
        *)
            die "Unsupported target: ${target}"
            ;;
    esac

    if [ "$target" != "$native_target" ]; then
        is_cross=1
    fi

    log "Building nginora release binary for ${target} (openssl-vendored, cross=${is_cross})..."
    (
        if [ "$is_cross" -eq 1 ]; then
            local target_under target_upper
            target_under="${target//-/_}"
            target_upper="$(printf '%s' "$target_under" | tr '[:lower:]' '[:upper:]')"
            export "CC_${target_under}=${cross_prefix}-gcc"
            export "CARGO_TARGET_${target_upper}_LINKER=${cross_prefix}-gcc"
            export PKG_CONFIG_ALLOW_CROSS=1
            if command -v "${cross_prefix}-g++" >/dev/null 2>&1; then
                export "CXX_${target_under}=${cross_prefix}-g++"
            fi
            if command -v "${cross_prefix}-ar" >/dev/null 2>&1; then
                export "AR_${target_under}=${cross_prefix}-ar"
            fi
        fi
        cargo build --release --locked --target "${target}" --bin nginora --features openssl-vendored
    )

    bin_path="${REPO_ROOT}/target/${target}/release/nginora"
    [ -x "$bin_path" ] || die "Expected binary not found at ${bin_path}"

    if [ "$is_cross" -eq 0 ]; then
        if ldd "$bin_path" | grep -E 'libssl\.so|libcrypto\.so'; then
            die "Vendored OpenSSL build must not dynamically link libssl/libcrypto (${target})"
        fi
        "$bin_path" -V
        "$bin_path" -t -c "${REPO_ROOT}/examples/nginora.conf"
        "$bin_path" -t -c "${REPO_ROOT}/examples/nginx-dropin.conf"
    else
        local readelf_bin=""
        if command -v "${cross_prefix}-readelf" >/dev/null 2>&1; then
            readelf_bin="${cross_prefix}-readelf"
        elif command -v readelf >/dev/null 2>&1; then
            readelf_bin="readelf"
        fi
        if [ -n "$readelf_bin" ]; then
            "$readelf_bin" -h "$bin_path" | grep -E 'Machine:' || true
            if "$readelf_bin" -d "$bin_path" | grep -E 'libssl\.so|libcrypto\.so'; then
                die "Vendored OpenSSL cross build must not dynamically link libssl/libcrypto (${target})"
            fi
        fi
        if command -v "${qemu_bin}-static" >/dev/null 2>&1; then
            "${qemu_bin}-static" "$bin_path" -V
            "${qemu_bin}-static" "$bin_path" -t -c "${REPO_ROOT}/examples/nginora.conf"
            "${qemu_bin}-static" "$bin_path" -t -c "${REPO_ROOT}/examples/nginx-dropin.conf"
        elif command -v "${qemu_bin}" >/dev/null 2>&1; then
            "${qemu_bin}" "$bin_path" -V
            "${qemu_bin}" "$bin_path" -t -c "${REPO_ROOT}/examples/nginora.conf"
            "${qemu_bin}" "$bin_path" -t -c "${REPO_ROOT}/examples/nginx-dropin.conf"
        else
            log "QEMU user emulator (${qemu_bin}) not found; skipped runtime smoke test for cross binary ${target}"
        fi
    fi

    stage_base="${stage_root}/${target}"
    mkdir -p "${stage_base}"

    archive_base="nginora-${VERSION_TAG}-${target}"
    mkdir -p "${stage_base}/${archive_base}/examples" "${stage_base}/${archive_base}/systemd" "${stage_base}/${archive_base}/logrotate"
    install -m 0755 "$bin_path" "${stage_base}/${archive_base}/nginora"
    install -m 0644 "${REPO_ROOT}/examples/nginora.conf" "${REPO_ROOT}/examples/nginx-dropin.conf" "${stage_base}/${archive_base}/examples/"
    install -m 0644 "${REPO_ROOT}/packaging/systemd/nginora.service" "${stage_base}/${archive_base}/systemd/nginora.service"
    install -m 0644 "${REPO_ROOT}/packaging/systemd/nginora.sysusers" "${stage_base}/${archive_base}/systemd/nginora.sysusers"
    install -m 0644 "${REPO_ROOT}/packaging/systemd/nginora.tmpfiles" "${stage_base}/${archive_base}/systemd/nginora.tmpfiles"
    install -m 0644 "${REPO_ROOT}/packaging/logrotate/nginora" "${stage_base}/${archive_base}/logrotate/nginora"
    install -m 0644 "${REPO_ROOT}/README.md" "${REPO_ROOT}/LICENSE" "${stage_base}/${archive_base}/"
    tar -C "${stage_base}" -czf "${bundle_dir}/${archive_base}.tar.gz" "${archive_base}"

    deb_root="${stage_base}/nginora_${semver}-1_${deb_arch}"
    mkdir -p "${deb_root}/DEBIAN"
    install -D -m 0755 "$bin_path" "${deb_root}/usr/bin/nginora"
    install -D -m 0644 "${REPO_ROOT}/packaging/systemd/nginora.service" "${deb_root}/lib/systemd/system/nginora.service"
    install -D -m 0644 "${REPO_ROOT}/packaging/systemd/nginora.sysusers" "${deb_root}/usr/lib/sysusers.d/nginora.conf"
    install -D -m 0644 "${REPO_ROOT}/packaging/systemd/nginora.tmpfiles" "${deb_root}/usr/lib/tmpfiles.d/nginora.conf"
    install -D -m 0644 "${REPO_ROOT}/packaging/logrotate/nginora" "${deb_root}/etc/logrotate.d/nginora"
    install -d -m 0750 "${deb_root}/etc/nginora/conf.d"
    install -D -m 0640 "${REPO_ROOT}/examples/nginora.conf" "${deb_root}/etc/nginora/nginora.conf"
    install -D -m 0644 "${REPO_ROOT}/LICENSE" "${deb_root}/usr/share/doc/nginora/copyright"
    install -m 0755 "${REPO_ROOT}/packaging/debian/postinst" "${deb_root}/DEBIAN/postinst"
    install -m 0755 "${REPO_ROOT}/packaging/debian/prerm" "${deb_root}/DEBIAN/prerm"
    printf '/etc/nginora/nginora.conf\n/etc/logrotate.d/nginora\n' > "${deb_root}/DEBIAN/conffiles"
    installed_kb="$(du -sk "${deb_root}/usr" "${deb_root}/lib" "${deb_root}/etc" | awk '{sum += $1} END {print sum}')"
    cat > "${deb_root}/DEBIAN/control" <<EOF
Package: nginora
Version: ${semver}-1
Section: httpd
Priority: optional
Architecture: ${deb_arch}
Installed-Size: ${installed_kb}
Maintainer: Nginora Maintainers <maintainers@nginora.io>
Homepage: https://github.com/dev2k6/nginora
Depends: libc6, adduser, ca-certificates
Recommends: logrotate
Description: High-performance Pingora reverse proxy, API gateway, and WAF
 Nginora is a memory-safe, production-grade reverse proxy, API gateway, and
 Web Application Firewall built on Cloudflare Pingora with a native Nginx
 .conf configuration shell.
EOF
    dpkg-deb --root-owner-group --build "${deb_root}" "${bundle_dir}/nginora_${semver}-1_${deb_arch}.deb"
    dpkg-deb --info "${bundle_dir}/nginora_${semver}-1_${deb_arch}.deb"
    dpkg-deb --contents "${bundle_dir}/nginora_${semver}-1_${deb_arch}.deb"

    rpm_stage="${stage_base}/rpm"
    rpm_src="${rpm_stage}/nginora-${rpm_ver}"
    mkdir -p "${rpm_src}/target/release"
    cp -R "${REPO_ROOT}/packaging" "${REPO_ROOT}/examples" "${REPO_ROOT}/README.md" "${REPO_ROOT}/LICENSE" "${rpm_src}/"
    find "${rpm_src}" -name '.DS_Store' -delete
    install -m 0755 "$bin_path" "${rpm_src}/target/release/nginora"
    tar -C "${rpm_stage}" -czf "${rpm_stage}/nginora-${rpm_ver}.tar.gz" "nginora-${rpm_ver}"
    python3 - "${REPO_ROOT}/packaging/rpm/nginora.spec" "${rpm_ver}" "${rpm_stage}/nginora.spec" <<'PY'
import pathlib, re, sys
src_spec, rpm_ver, out_spec = sys.argv[1], sys.argv[2], sys.argv[3]
spec = pathlib.Path(src_spec).read_text(encoding="utf-8")
spec = re.sub(r"^Version:\s+.*$", f"Version:        {rpm_ver}", spec, count=1, flags=re.MULTILINE)
spec = spec.replace(
    "cargo build --release --locked --bin nginora --features openssl-vendored",
    "test -x target/release/nginora",
)
spec = "%global debug_package %{nil}\n%global __strip /bin/true\n" + spec
pathlib.Path(out_spec).write_text(spec, encoding="utf-8")
PY
    local rpm_builder_img="nginora-rpmbuilder:el9"
    if ! docker image inspect "${rpm_builder_img}" >/dev/null 2>&1; then
        log "Preparing cached ${rpm_builder_img} Docker builder image..."
        printf 'FROM rockylinux:9\nRUN dnf install -y rpm-build systemd-rpm-macros && dnf clean all\n' \
            | docker build -t "${rpm_builder_img}" -
    fi
    docker run --rm \
        -v "${rpm_stage}:/rpmstage" \
        -v "${bundle_dir}:/dist" \
        "${rpm_builder_img}" \
        bash -euo pipefail -c "
            mkdir -p /root/rpmbuild/{BUILD,RPMS,SOURCES,SPECS,SRPMS} &&
            cp /rpmstage/nginora-${rpm_ver}.tar.gz /root/rpmbuild/SOURCES/ &&
            cp /rpmstage/nginora.spec /root/rpmbuild/SPECS/nginora.spec &&
            rpmbuild -bb --nodeps --define 'dist %{nil}' --target '${rpm_arch}' /root/rpmbuild/SPECS/nginora.spec &&
            rpm -qip /root/rpmbuild/RPMS/${rpm_arch}/*.rpm &&
            rpm -qlp /root/rpmbuild/RPMS/${rpm_arch}/*.rpm &&
            cp /root/rpmbuild/RPMS/${rpm_arch}/*.rpm /dist/
        "
}

build_local_linux() {
    local bundle_dir stage_root target
    bundle_dir="${REPO_ROOT}/dist/${VERSION_TAG}"
    mkdir -p "$bundle_dir"

    resolve_local_targets

    stage_root="$(mktemp -d)"
    trap 'rm -rf "${stage_root:-}"' RETURN

    for target in "${RESOLVED_TARGETS[@]}"; do
        build_and_package_target_local "$target" "$bundle_dir" "$stage_root"
    done

    install -m 0755 "${REPO_ROOT}/scripts/install.sh" "${bundle_dir}/install.sh"
    (
        cd "${bundle_dir}"
        shopt -s nullglob
        local artifacts=( *.tar.gz *.deb *.rpm )
        [ "${#artifacts[@]}" -gt 0 ] || die "No release artifacts generated in ${bundle_dir}"
        sha256sum "${artifacts[@]}" > SHA256SUMS
        sha256sum -c SHA256SUMS
    )
}

build_remote_ssh() {
    local host="$1" semver rpm_ver bundle_dir remote_stage
    semver="${VERSION_TAG#v}"
    rpm_ver="${semver//-/_}"
    bundle_dir="${REPO_ROOT}/dist/${VERSION_TAG}"
    remote_stage="/tmp/nginora-release-stage/${VERSION_TAG}"

    rm -rf "$bundle_dir"
    mkdir -p "$bundle_dir"

    log "Syncing clean workspace sources to ${host}:${REMOTE_SRC_DIR} (preserving target/)..."
    ssh "${SSH_OPTS[@]}" "$host" "mkdir -p '${REMOTE_SRC_DIR}' '${remote_stage}' && rm -rf '${REMOTE_SRC_DIR}/crates' '${REMOTE_SRC_DIR}/src' '${REMOTE_SRC_DIR}/examples' '${REMOTE_SRC_DIR}/packaging' '${REMOTE_SRC_DIR}/scripts' '${remote_stage:?}'/*"
    COPYFILE_DISABLE=1 tar -C "$REPO_ROOT" -cf - \
        --exclude='.DS_Store' \
        --exclude='*/.DS_Store' \
        --exclude='*/node_modules' \
        --exclude='crates/nginora-admin/dashboard-ui/dist' \
        --exclude='crates/nginora-admin/dashboard-ui/dist-ssr' \
        Cargo.toml Cargo.lock crates src examples packaging scripts README.md LICENSE \
        | ssh "${SSH_OPTS[@]}" "$host" "tar --warning=no-unknown-keyword -C '${REMOTE_SRC_DIR}' -xf -"

    log "Compiling multi-arch release binaries (--arch ${ARCH_MODE}) and packaging on ${host}..."
    ssh "${SSH_OPTS[@]}" "$host" bash -s -- "$REMOTE_SRC_DIR" "$remote_stage" "$VERSION_TAG" "$semver" "$rpm_ver" "$ARCH_MODE" <<'REMOTE_EOF'
set -euo pipefail
export PATH="/root/.cargo/bin:${PATH}"

SRC_DIR="$1"
STAGE_OUT="$2"
VERSION_TAG="$3"
SEMVER="$4"
RPM_VER="$5"
ARCH_MODE="$6"

cd "$SRC_DIR"

case "$(uname -m)" in
    x86_64|amd64) HOST_ARCH="x86_64" ;;
    aarch64|arm64) HOST_ARCH="aarch64" ;;
    *) echo "ERROR: Unsupported remote host architecture: $(uname -m)" >&2; exit 1 ;;
esac
NATIVE_TARGET="${HOST_ARCH}-unknown-linux-gnu"
if [ "$HOST_ARCH" = "x86_64" ]; then
    CROSS_TARGET="aarch64-unknown-linux-gnu"
    CROSS_GCC="aarch64-linux-gnu-gcc"
else
    CROSS_TARGET="x86_64-unknown-linux-gnu"
    CROSS_GCC="x86_64-linux-gnu-gcc"
fi

has_rust_target() {
    if command -v rustup >/dev/null 2>&1; then
        rustup target list --installed | grep -Fxq "$1"
    else
        rustc --print target-list 2>/dev/null | grep -Fxq "$1"
    fi
}

ensure_rust_target() {
    if has_rust_target "$1"; then
        return 0
    fi
    if command -v rustup >/dev/null 2>&1; then
        rustup target add "$1"
    else
        echo "ERROR: Rust target $1 not installed and rustup unavailable" >&2
        exit 1
    fi
}

TARGETS=()
case "$ARCH_MODE" in
    auto)
        if command -v "$CROSS_GCC" >/dev/null 2>&1 && (has_rust_target "$CROSS_TARGET" || command -v rustup >/dev/null 2>&1); then
            echo "[remote] Cross-toolchain '${CROSS_GCC}' detected; building x86_64 + aarch64"
            TARGETS=("x86_64-unknown-linux-gnu" "aarch64-unknown-linux-gnu")
        else
            echo "[remote] WARN: '${CROSS_GCC}' not found; building native ${NATIVE_TARGET} only" >&2
            TARGETS=("${NATIVE_TARGET}")
        fi
        ;;
    all)
        command -v "$CROSS_GCC" >/dev/null 2>&1 || { echo "ERROR: --arch all requires ${CROSS_GCC}" >&2; exit 1; }
        TARGETS=("x86_64-unknown-linux-gnu" "aarch64-unknown-linux-gnu")
        ;;
    x86_64)
        if [ "$HOST_ARCH" != "x86_64" ]; then
            command -v x86_64-linux-gnu-gcc >/dev/null 2>&1 || { echo "ERROR: x86_64-linux-gnu-gcc required" >&2; exit 1; }
        fi
        TARGETS=("x86_64-unknown-linux-gnu")
        ;;
    aarch64)
        if [ "$HOST_ARCH" != "aarch64" ]; then
            command -v aarch64-linux-gnu-gcc >/dev/null 2>&1 || { echo "ERROR: aarch64-linux-gnu-gcc required" >&2; exit 1; }
        fi
        TARGETS=("aarch64-unknown-linux-gnu")
        ;;
esac

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

for TARGET in "${TARGETS[@]}"; do
    ensure_rust_target "$TARGET"

    case "$TARGET" in
        x86_64-unknown-linux-gnu)
            DEB_ARCH="amd64"
            RPM_ARCH="x86_64"
            CROSS_PREFIX="x86_64-linux-gnu"
            QEMU_BIN="qemu-x86_64"
            ;;
        aarch64-unknown-linux-gnu)
            DEB_ARCH="arm64"
            RPM_ARCH="aarch64"
            CROSS_PREFIX="aarch64-linux-gnu"
            QEMU_BIN="qemu-aarch64"
            ;;
    esac

    IS_CROSS=0
    if [ "$TARGET" != "$NATIVE_TARGET" ]; then
        IS_CROSS=1
    fi

    echo "[remote] Building ${TARGET} (cross=${IS_CROSS})..."
    (
        if [ "$IS_CROSS" -eq 1 ]; then
            TARGET_UNDER="${TARGET//-/_}"
            TARGET_UPPER="$(printf '%s' "$TARGET_UNDER" | tr '[:lower:]' '[:upper:]')"
            export "CC_${TARGET_UNDER}=${CROSS_PREFIX}-gcc"
            export "CARGO_TARGET_${TARGET_UPPER}_LINKER=${CROSS_PREFIX}-gcc"
            export PKG_CONFIG_ALLOW_CROSS=1
            command -v "${CROSS_PREFIX}-g++" >/dev/null 2>&1 && export "CXX_${TARGET_UNDER}=${CROSS_PREFIX}-g++"
            command -v "${CROSS_PREFIX}-ar" >/dev/null 2>&1 && export "AR_${TARGET_UNDER}=${CROSS_PREFIX}-ar"
        fi
        cargo build --release --locked --target "${TARGET}" --bin nginora --features openssl-vendored
    )

    BIN="${SRC_DIR}/target/${TARGET}/release/nginora"
    test -x "$BIN"
    if [ "$IS_CROSS" -eq 0 ]; then
        if ldd "$BIN" | grep -E 'libssl\.so|libcrypto\.so'; then
            echo "ERROR: Vendored OpenSSL build must not dynamically link libssl/libcrypto (${TARGET})" >&2
            exit 1
        fi
        "$BIN" -V
        "$BIN" -t -c "${SRC_DIR}/examples/nginora.conf"
        "$BIN" -t -c "${SRC_DIR}/examples/nginx-dropin.conf"
    else
        READELF_BIN=""
        if command -v "${CROSS_PREFIX}-readelf" >/dev/null 2>&1; then
            READELF_BIN="${CROSS_PREFIX}-readelf"
        elif command -v readelf >/dev/null 2>&1; then
            READELF_BIN="readelf"
        fi
        if [ -n "$READELF_BIN" ]; then
            "$READELF_BIN" -h "$BIN" | grep -E 'Machine:' || true
            if "$READELF_BIN" -d "$BIN" | grep -E 'libssl\.so|libcrypto\.so'; then
                echo "ERROR: Vendored OpenSSL cross build must not dynamically link libssl/libcrypto (${TARGET})" >&2
                exit 1
            fi
        fi
        if command -v "${QEMU_BIN}-static" >/dev/null 2>&1; then
            "${QEMU_BIN}-static" "$BIN" -V
            "${QEMU_BIN}-static" "$BIN" -t -c "${SRC_DIR}/examples/nginora.conf"
            "${QEMU_BIN}-static" "$BIN" -t -c "${SRC_DIR}/examples/nginx-dropin.conf"
        elif command -v "${QEMU_BIN}" >/dev/null 2>&1; then
            "${QEMU_BIN}" "$BIN" -V
            "${QEMU_BIN}" "$BIN" -t -c "${SRC_DIR}/examples/nginora.conf"
            "${QEMU_BIN}" "$BIN" -t -c "${SRC_DIR}/examples/nginx-dropin.conf"
        fi
    fi

    TARGET_WORK="${WORK}/${TARGET}"
    mkdir -p "${TARGET_WORK}"

    echo "[remote] Packaging .tar.gz for ${TARGET}..."
    ARCHIVE_BASE="nginora-${VERSION_TAG}-${TARGET}"
    mkdir -p "${TARGET_WORK}/${ARCHIVE_BASE}/examples" "${TARGET_WORK}/${ARCHIVE_BASE}/systemd" "${TARGET_WORK}/${ARCHIVE_BASE}/logrotate"
    install -m 0755 "$BIN" "${TARGET_WORK}/${ARCHIVE_BASE}/nginora"
    install -m 0644 "${SRC_DIR}/examples/nginora.conf" "${SRC_DIR}/examples/nginx-dropin.conf" "${TARGET_WORK}/${ARCHIVE_BASE}/examples/"
    install -m 0644 "${SRC_DIR}/packaging/systemd/nginora.service" "${TARGET_WORK}/${ARCHIVE_BASE}/systemd/nginora.service"
    install -m 0644 "${SRC_DIR}/packaging/systemd/nginora.sysusers" "${TARGET_WORK}/${ARCHIVE_BASE}/systemd/nginora.sysusers"
    install -m 0644 "${SRC_DIR}/packaging/systemd/nginora.tmpfiles" "${TARGET_WORK}/${ARCHIVE_BASE}/systemd/nginora.tmpfiles"
    install -m 0644 "${SRC_DIR}/packaging/logrotate/nginora" "${TARGET_WORK}/${ARCHIVE_BASE}/logrotate/nginora"
    install -m 0644 "${SRC_DIR}/README.md" "${SRC_DIR}/LICENSE" "${TARGET_WORK}/${ARCHIVE_BASE}/"
    tar -C "${TARGET_WORK}" -czf "${STAGE_OUT}/${ARCHIVE_BASE}.tar.gz" "${ARCHIVE_BASE}"

    echo "[remote] Packaging .deb for ${TARGET}..."
    DEB_DIR="${TARGET_WORK}/nginora_${SEMVER}-1_${DEB_ARCH}"
    mkdir -p "${DEB_DIR}/DEBIAN"
    install -D -m 0755 "$BIN" "${DEB_DIR}/usr/bin/nginora"
    install -D -m 0644 "${SRC_DIR}/packaging/systemd/nginora.service" "${DEB_DIR}/lib/systemd/system/nginora.service"
    install -D -m 0644 "${SRC_DIR}/packaging/systemd/nginora.sysusers" "${DEB_DIR}/usr/lib/sysusers.d/nginora.conf"
    install -D -m 0644 "${SRC_DIR}/packaging/systemd/nginora.tmpfiles" "${DEB_DIR}/usr/lib/tmpfiles.d/nginora.conf"
    install -D -m 0644 "${SRC_DIR}/packaging/logrotate/nginora" "${DEB_DIR}/etc/logrotate.d/nginora"
    install -d -m 0750 "${DEB_DIR}/etc/nginora/conf.d"
    install -D -m 0640 "${SRC_DIR}/examples/nginora.conf" "${DEB_DIR}/etc/nginora/nginora.conf"
    install -D -m 0644 "${SRC_DIR}/LICENSE" "${DEB_DIR}/usr/share/doc/nginora/copyright"
    install -m 0755 "${SRC_DIR}/packaging/debian/postinst" "${DEB_DIR}/DEBIAN/postinst"
    install -m 0755 "${SRC_DIR}/packaging/debian/prerm" "${DEB_DIR}/DEBIAN/prerm"
    printf '/etc/nginora/nginora.conf\n/etc/logrotate.d/nginora\n' > "${DEB_DIR}/DEBIAN/conffiles"
    INSTALLED_KB="$(du -sk "${DEB_DIR}/usr" "${DEB_DIR}/lib" "${DEB_DIR}/etc" | awk '{sum += $1} END {print sum}')"
    cat > "${DEB_DIR}/DEBIAN/control" <<EOF
Package: nginora
Version: ${SEMVER}-1
Section: httpd
Priority: optional
Architecture: ${DEB_ARCH}
Installed-Size: ${INSTALLED_KB}
Maintainer: Nginora Maintainers <maintainers@nginora.io>
Homepage: https://github.com/dev2k6/nginora
Depends: libc6, adduser, ca-certificates
Recommends: logrotate
Description: High-performance Pingora reverse proxy, API gateway, and WAF
 Nginora is a memory-safe, production-grade reverse proxy, API gateway, and
 Web Application Firewall built on Cloudflare Pingora with a native Nginx
 .conf configuration shell.
EOF
    DEB_OUT="${STAGE_OUT}/nginora_${SEMVER}-1_${DEB_ARCH}.deb"
    dpkg-deb --root-owner-group --build "${DEB_DIR}" "${DEB_OUT}"
    dpkg-deb --info "${DEB_OUT}"
    dpkg-deb --contents "${DEB_OUT}"

    RPM_STAGE="${TARGET_WORK}/rpm"
    RPM_SRC="${RPM_STAGE}/nginora-${RPM_VER}"
    mkdir -p "${RPM_SRC}/target/release"
    cp -R "${SRC_DIR}/packaging" "${SRC_DIR}/examples" "${SRC_DIR}/README.md" "${SRC_DIR}/LICENSE" "${RPM_SRC}/"
    find "${RPM_SRC}" -name '.DS_Store' -delete
    install -m 0755 "$BIN" "${RPM_SRC}/target/release/nginora"
    tar -C "${RPM_STAGE}" -czf "${RPM_STAGE}/nginora-${RPM_VER}.tar.gz" "nginora-${RPM_VER}"
    python3 - "${SRC_DIR}/packaging/rpm/nginora.spec" "${RPM_VER}" "${RPM_STAGE}/nginora.spec" <<'PY'
import pathlib, re, sys
src_spec, rpm_ver, out_spec = sys.argv[1], sys.argv[2], sys.argv[3]
spec = pathlib.Path(src_spec).read_text(encoding="utf-8")
spec = re.sub(r"^Version:\s+.*$", f"Version:        {rpm_ver}", spec, count=1, flags=re.MULTILINE)
spec = spec.replace(
    "cargo build --release --locked --bin nginora --features openssl-vendored",
    "test -x target/release/nginora",
)
spec = "%global debug_package %{nil}\n%global __strip /bin/true\n" + spec
pathlib.Path(out_spec).write_text(spec, encoding="utf-8")
PY
    echo "[remote] Packaging .rpm for ${TARGET}..."
    RPM_BUILDER_IMG="nginora-rpmbuilder:el9"
    if ! docker image inspect "${RPM_BUILDER_IMG}" >/dev/null 2>&1; then
        echo "[remote] Preparing cached ${RPM_BUILDER_IMG} builder image..."
        printf 'FROM rockylinux:9\nRUN dnf install -y rpm-build systemd-rpm-macros && dnf clean all\n' \
            | docker build -t "${RPM_BUILDER_IMG}" -
    fi
    docker run --rm \
        -v "${RPM_STAGE}:/rpmstage" \
        -v "${STAGE_OUT}:/dist" \
        "${RPM_BUILDER_IMG}" \
        bash -euo pipefail -c "
            mkdir -p /root/rpmbuild/{BUILD,RPMS,SOURCES,SPECS,SRPMS} &&
            cp /rpmstage/nginora-${RPM_VER}.tar.gz /root/rpmbuild/SOURCES/ &&
            cp /rpmstage/nginora.spec /root/rpmbuild/SPECS/nginora.spec &&
            rpmbuild -bb --nodeps --define 'dist %{nil}' --target '${RPM_ARCH}' /root/rpmbuild/SPECS/nginora.spec &&
            rpm -qip /root/rpmbuild/RPMS/${RPM_ARCH}/*.rpm &&
            rpm -qlp /root/rpmbuild/RPMS/${RPM_ARCH}/*.rpm &&
            cp /root/rpmbuild/RPMS/${RPM_ARCH}/*.rpm /dist/
        "
done

install -m 0755 "${SRC_DIR}/scripts/install.sh" "${STAGE_OUT}/install.sh"
(
    cd "${STAGE_OUT}"
    shopt -s nullglob
    ARTIFACTS=( *.tar.gz *.deb *.rpm )
    [ "${#ARTIFACTS[@]}" -gt 0 ] || { echo "ERROR: No artifacts produced" >&2; exit 1; }
    sha256sum "${ARTIFACTS[@]}" > SHA256SUMS
    sha256sum -c SHA256SUMS
)
ls -lh "${STAGE_OUT}"
REMOTE_EOF

    log "Downloading built release bundle from ${host}:${remote_stage} -> ${bundle_dir}..."
    local dl_attempt=1
    while true; do
        if ssh "${SSH_OPTS[@]}" "$host" "tar -C '${remote_stage}' -cf - ." | tar -C "${bundle_dir}" -xf -; then
            break
        fi
        if [ "$dl_attempt" -ge 3 ]; then
            die "Failed to download built release bundle from ${host}:${remote_stage} after 3 attempts"
        fi
        warn "Download interrupted (attempt ${dl_attempt}/3); retrying in 2s..."
        dl_attempt=$((dl_attempt + 1))
        sleep 2
    done

    (
        cd "${bundle_dir}"
        if command -v sha256sum >/dev/null 2>&1; then
            sha256sum -c SHA256SUMS
        else
            shasum -a 256 -c SHA256SUMS
        fi
    )
}

generate_release_notes() {
    local bundle_dir notes_file
    bundle_dir="${REPO_ROOT}/dist/${VERSION_TAG}"
    notes_file="${REPO_ROOT}/dist/${VERSION_TAG}-notes.md"

    python3 - "${VERSION_TAG}" "${bundle_dir}" "${notes_file}" <<'PY'
import pathlib, sys

version_tag, bundle_dir, notes_file = sys.argv[1], pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3])
sums_path = bundle_dir / "SHA256SUMS"
sums_text = sums_path.read_text(encoding="utf-8").strip()

tarballs = sorted(p.name for p in bundle_dir.glob("*.tar.gz"))
debs = sorted(p.name for p in bundle_dir.glob("*.deb"))
rpms = sorted(p.name for p in bundle_dir.glob("*.rpm"))

artifact_lines = []
for name in tarballs:
    artifact_lines.append(f"- **Portable archive**: `{name}`")
for name in debs:
    artifact_lines.append(f"- **Debian / Ubuntu package**: `{name}`")
for name in rpms:
    artifact_lines.append(f"- **RHEL / Rocky / Alma / Fedora package**: `{name}`")
artifact_lines.append("- **Installer script**: `install.sh`")
artifacts_md = "\n".join(artifact_lines)

notes = f"""# Nginora {version_tag}

Production-grade reverse proxy, API gateway, and Web Application Firewall built on **Cloudflare Pingora (`0.9.1`)** with a native Nginx `.conf` configuration shell.

## One-Line Linux Installation

```sh
curl -fsSL https://nginora.com/install.sh | sudo sh
```

Install binary only (without systemd/root):

```sh
curl -fsSL https://nginora.com/install.sh | sh -s -- --no-systemd
```

## Highlights in {version_tag}

- **Zero-Hold Real-Time SSE Streaming & L4 `stream {{ map }}` & Atomic Tier-2 Upgrade Fixes**:
  - **Tier-2 `SIGUSR2` Atomic Binary Replacement Fix (`NGN-E0402`)**: Captures the server launch path pre-daemonization (preserving symlink-flip paths) and strips Linux kernel `/proc/self/exe` `" (deleted)"` suffixes after atomic `mv`/`install`/`dpkg`/`rpm` upgrades.
  - **Full `stream {{ map $source $target {{ ... }} }}` Support**: Lowers, validates (isolated L4 namespace + `NGN-E0135` cycle check), and compiles `map` blocks inside `stream {{}}` with `hostnames;` wildcards, linear-time `~`/`~*` captures, and static-vs-dynamic SSRF classification so static loopback/internal map literals route cleanly without false `NGN-AUDIT-003` blocks.
  - **Zero-Hold Real-Time HTTP/1.1 & HTTP/2 SSE Streaming Across All WAF Modes**: Switches outbound WAF response inspection to a zero-hold rolling `<= 8 KiB` window on `text/event-stream` and `X-Accel-Buffering: no` streams (aborts immediately on mid-stream secrets in `block` mode), strips downstream `Content-Length` to prevent Pingora HTTP/1.1 `L4Stream` `BufWriter` stalls, and exempts SSE streams from `ssi` and `proxy_cache` buffering.
- **React 19 SSR Admin Control Plane (`/dashboard`)**: Rewritten self-contained SRE control plane UI built with React 19, Vite, and Tailwind CSS v4—pre-rendered and embedded with zero runtime Node.js dependencies, strict `script-src 'self'` CSP isolation, memory-only Bearer token lifecycle, `AuthFailureLimiter` `429` backoff handling, and live telemetry/upstream/WAF/cache/ACME management.
- **Comprehensive Security Hardening (`NGN-AUDIT-001`..`075`)**: Remediated all 75 security audit findings across proxy request smuggling/body buffering, router/FastCGI path canonicalization, WAF CRS & Redis RESP2 rate limiting, ACME SSRF/DNS pinning, Admin RBAC/mTLS/`SecretString` rehydration, telemetry control-char escaping, and CLI/packaging privilege boundaries.
- **Nginx & Apache HTTP Compatibility + Wave 2 Capabilities**: Full support for `satisfy any | all;`, async `limit_rate` / `limit_rate_after`, `valid_referers` / `$invalid_referer`, pure-Rust `ssi*`, opt-in `.htaccess` + `allow_override` (unconditional `.ht*` `403`), hardened WebDAV `dav_methods`, `add_trailer`, L4 `stream {{}}`, HTTP/3 QUIC, L1+L2 disk caching, native edge auth (`auth_basic*`/`auth_jwt*`/`auth_apikey*`/`auth_hmac*`), and `wasm_filter`.
- **100% `#![forbid(unsafe_code)]` Rust Workspace**: 11 acyclic crates (Rust `1.88+`, Edition `2024`) with zero-panic hot-path lints (`unwrap_used`, `expect_used`, `panic`, `indexing_slicing` denied).
- **Drop-In Nginx `.conf` Shell**: 5-tier `server_name`, 5-tier hybrid `location` + `matchit` parameterized routes, all 16 `proxy_pass` URI rewrite rules, and `miette` caret diagnostics (`nginora -t --strict`, `nginora audit`).
- **Dual-Tier Zero-Downtime Reload**: Sub-millisecond lock-free `ArcSwap` Tier-1 soft reloads + Pingora `SCM_RIGHTS` FD-handoff Tier-2 binary upgrades (`nginora -s upgrade`) with `BootstrapService` -> `ReadyAwareListeningService` ordering and wire-level PROXY protocol v1/v2 + JA3/JA4 fingerprinting.
- **Built-In Security & Automation**: Native OWASP CRS WAF, fixed-capacity GCRA rate limiting, HMAC JS/PoW challenge, strict post-`101` WebSocket gating (`CVE-2026-2833`), and built-in `instant-acme` automated TLS (HTTP-01, TLS-ALPN-01, Cloudflare/Route53/Webhook DNS-01).
- **Multi-Architecture Linux Releases**: Official `x86_64` (`amd64`) and `aarch64` (`arm64`) `.tar.gz`, `.deb`, `.rpm`, and distroless multi-arch OCI container images.

## Release Artifacts & SHA-256 Checksums

{artifacts_md}

```text
{sums_text}
```
"""
notes_file.write_text(notes, encoding="utf-8")
print(f"Wrote release notes to {notes_file}")
PY
}

publish_github_release() {
    local bundle_dir notes_file
    bundle_dir="${REPO_ROOT}/dist/${VERSION_TAG}"
    notes_file="${REPO_ROOT}/dist/${VERSION_TAG}-notes.md"

    command -v gh >/dev/null 2>&1 || die "GitHub CLI (gh) is required for --publish"
    if ! gh auth status >/dev/null 2>&1; then
        log "GitHub CLI authentication required; starting interactive login..."
        gh auth login -h github.com -p https -w
    fi

    if gh release view "${VERSION_TAG}" --repo "${GITHUB_REPO}" >/dev/null 2>&1; then
        log "Updating existing GitHub Release ${VERSION_TAG}..."
        gh release edit "${VERSION_TAG}" \
            --repo "${GITHUB_REPO}" \
            --title "Nginora ${VERSION_TAG}" \
            --notes-file "${notes_file}" \
            --draft=false
        gh release upload "${VERSION_TAG}" "${bundle_dir}"/* \
            --repo "${GITHUB_REPO}" \
            --clobber
    else
        log "Creating and publishing GitHub Release ${VERSION_TAG}..."
        gh release create "${VERSION_TAG}" "${bundle_dir}"/* \
            --repo "${GITHUB_REPO}" \
            --title "Nginora ${VERSION_TAG}" \
            --notes-file "${notes_file}"
    fi

    local latest_effective
    latest_effective="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/${GITHUB_REPO}/releases/latest")"
    log "Verified releases/latest -> ${latest_effective}"
}

main() {
    parse_args "$@"
    cd "$REPO_ROOT"
    validate_version_against_cargo

    local host_os host_arch build_local=0
    host_os="$(uname -s)"
    host_arch="$(uname -m)"

    if [ -n "$BUILD_HOST" ]; then
        build_local=0
    elif [ "$host_os" = "Linux" ] && { [ "$host_arch" = "x86_64" ] || [ "$host_arch" = "amd64" ] || [ "$host_arch" = "aarch64" ] || [ "$host_arch" = "arm64" ]; }; then
        build_local=1
    else
        BUILD_HOST="zylno"
        build_local=0
    fi

    if [ "$PUBLISH_ONLY" -eq 1 ]; then
        local bundle_dir="${REPO_ROOT}/dist/${VERSION_TAG}"
        [ -f "${bundle_dir}/SHA256SUMS" ] || die "Missing ${bundle_dir}/SHA256SUMS for --publish-only"
        log "Verifying existing release bundle in ${bundle_dir}..."
        (
            cd "${bundle_dir}"
            if command -v sha256sum >/dev/null 2>&1; then
                sha256sum -c SHA256SUMS
            else
                shasum -a 256 -c SHA256SUMS
            fi
        )
    elif [ "$build_local" -eq 1 ]; then
        build_local_linux
    else
        build_remote_ssh "$BUILD_HOST"
    fi

    generate_release_notes

    log "Release bundle ready in dist/${VERSION_TAG}/:"
    ls -lh "${REPO_ROOT}/dist/${VERSION_TAG}/"

    if [ "$PUBLISH" -eq 1 ]; then
        publish_github_release
    else
        log "Publish when ready with:"
        log "  gh release create ${VERSION_TAG} dist/${VERSION_TAG}/* --repo ${GITHUB_REPO} --title 'Nginora ${VERSION_TAG}' --notes-file dist/${VERSION_TAG}-notes.md"
    fi
}

main "$@"
