#!/bin/sh
set -eu

# Nginora universal Linux installer & zero-downtime upgrader
# Usage:
#   curl -fsSL https://nginora.com/install.sh | sudo sh
#   curl -fsSL https://nginora.com/install.sh | sudo sh -s -- --version v0.1.5
#   curl -fsSL https://nginora.com/install.sh | sh -s -- --no-systemd

NGINORA_BASE_URL="${NGINORA_BASE_URL:-}"
NGINORA_GITHUB_REPO="${NGINORA_GITHUB_REPO:-dev2k6/nginora}"
NGINORA_VERSION="${NGINORA_VERSION:-}"
NGINORA_ARCH="${NGINORA_ARCH:-}"
NGINORA_METHOD="${NGINORA_METHOD:-auto}"
NGINORA_BIN_DIR="${NGINORA_BIN_DIR:-}"
NO_SYSTEMD=0
VERIFY_COSIGN=0
ASSUME_YES=0
UNINSTALL=0
PURGE=0
TMP_DIR=""

log() {
    printf '[nginora-install] %s\n' "$*"
}

warn() {
    printf '[nginora-install] WARN: %s\n' "$*" >&2
}

die() {
    printf '[nginora-install] ERROR: %s\n' "$*" >&2
    exit 1
}

cleanup() {
    if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
        rm -rf "$TMP_DIR"
    fi
}
trap cleanup EXIT INT TERM

usage() {
    cat <<'EOF'
Nginora Installer — Drop-in Nginx Replacement on Cloudflare Pingora

Usage:
  curl -fsSL https://nginora.com/install.sh | sudo sh
  curl -fsSL https://nginora.com/install.sh | sudo sh -s -- [OPTIONS]

Options:
  --version <tag>       Pin release version (e.g. v0.1.5); defaults to latest
  --arch <arch>         Override architecture: amd64 | x86_64 | arm64 | aarch64
  --method <mode>       auto | deb | rpm | tar (default: auto)
  --base-url <url>      Override release mirror base URL
  --bin-dir <dir>       Target bin dir for --no-systemd / non-root installs
  --no-systemd          Install binary only without systemd unit or /etc config
  --verify-cosign       Also verify SHA256SUMS.sig using cosign if available
  -y, --yes             Non-interactive confirmation (default when piped)
  --uninstall           Stop service and remove Nginora binaries/units
  --purge               Used with --uninstall to also remove /etc/nginora & state
  -h, --help            Show this help message
EOF
}

parse_args() {
    while [ $# -gt 0 ]; do
        case "$1" in
            --version)
                [ $# -ge 2 ] || die "--version requires an argument"
                NGINORA_VERSION="$2"
                shift 2
                ;;
            --version=*)
                NGINORA_VERSION="${1#--version=}"
                shift
                ;;
            --arch)
                [ $# -ge 2 ] || die "--arch requires an argument"
                NGINORA_ARCH="$2"
                shift 2
                ;;
            --arch=*)
                NGINORA_ARCH="${1#--arch=}"
                shift
                ;;
            --method)
                [ $# -ge 2 ] || die "--method requires an argument"
                NGINORA_METHOD="$2"
                shift 2
                ;;
            --method=*)
                NGINORA_METHOD="${1#--method=}"
                shift
                ;;
            --base-url)
                [ $# -ge 2 ] || die "--base-url requires an argument"
                NGINORA_BASE_URL="${2%/}"
                shift 2
                ;;
            --base-url=*)
                NGINORA_BASE_URL="${1#--base-url=}"
                NGINORA_BASE_URL="${NGINORA_BASE_URL%/}"
                shift
                ;;
            --bin-dir)
                [ $# -ge 2 ] || die "--bin-dir requires an argument"
                NGINORA_BIN_DIR="$2"
                shift 2
                ;;
            --bin-dir=*)
                NGINORA_BIN_DIR="${1#--bin-dir=}"
                shift
                ;;
            --no-systemd)
                NO_SYSTEMD=1
                shift
                ;;
            --verify-cosign)
                VERIFY_COSIGN=1
                shift
                ;;
            -y|--yes)
                ASSUME_YES=1
                shift
                ;;
            --uninstall)
                UNINSTALL=1
                shift
                ;;
            --purge)
                PURGE=1
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                die "Unknown option: $1 (try --help)"
                ;;
        esac
    done
    NGINORA_BASE_URL="${NGINORA_BASE_URL%/}"
    if [ -n "$NGINORA_BASE_URL" ]; then
        case "$NGINORA_BASE_URL" in
            https://*) ;;
            *) die "NGINORA_BASE_URL / --base-url must start with https:// (refusing cleartext HTTP)" ;;
        esac
    fi
}

need_cmd() {
    command -v "$1" >/dev/null 2>&1 || die "Required command '$1' is not installed"
}

enforce_https_url() {
    case "$1" in
        https://*) ;;
        *) die "Refusing non-HTTPS download URL: $1" ;;
    esac
}

fetch_to_file() {
    url="$1"
    dest="$2"
    enforce_https_url "$url"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --retry-delay 1 "$url" -o "$dest"
    elif command -v wget >/dev/null 2>&1; then
        wget --https-only --secure-protocol=TLSv1_2 -qO "$dest" "$url"
    else
        die "Either curl or wget is required"
    fi
}

fetch_text() {
    url="$1"
    enforce_https_url "$url"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --proto '=https' --tlsv1.2 "$url"
    elif command -v wget >/dev/null 2>&1; then
        wget --https-only --secure-protocol=TLSv1_2 -qO- "$url"
    else
        die "Either curl or wget is required"
    fi
}

detect_arch() {
    raw_arch="${NGINORA_ARCH:-$(uname -m)}"
    case "$raw_arch" in
        x86_64|amd64)
            ARCH="x86_64"
            DEB_ARCH="amd64"
            RPM_ARCH="x86_64"
            ;;
        aarch64|arm64)
            ARCH="aarch64"
            DEB_ARCH="arm64"
            RPM_ARCH="aarch64"
            ;;
        *)
            die "Unsupported CPU architecture: $raw_arch (supported: x86_64/amd64, aarch64/arm64)"
            ;;
    esac
}

detect_libc() {
    if [ -f /etc/alpine-release ] || ls /lib/ld-musl-*.so* >/dev/null 2>&1; then
        LIBC="musl"
        return
    fi
    if command -v ldd >/dev/null 2>&1; then
        if ldd --version 2>&1 | grep -qi musl; then
            LIBC="musl"
            return
        fi
    fi
    LIBC="gnu"
}

detect_os() {
    os_name="$(uname -s)"
    case "$os_name" in
        Linux) ;;
        *)
            die "Unsupported OS '$os_name'. Nginora packages target Linux; build from source on macOS via cargo."
            ;;
    esac
}

resolve_version() {
    if [ -n "$NGINORA_VERSION" ] && [ "$NGINORA_VERSION" != "latest" ]; then
        case "$NGINORA_VERSION" in
            v*) ;;
            *) NGINORA_VERSION="v${NGINORA_VERSION}" ;;
        esac
        return
    fi

    if [ -n "$NGINORA_BASE_URL" ]; then
        if resolved="$(fetch_text "${NGINORA_BASE_URL}/latest" 2>/dev/null || true)"; then
            resolved="$(printf '%s' "$resolved" | tr -d '[:space:]')"
            case "$resolved" in
                v[0-9]*)
                    NGINORA_VERSION="$resolved"
                    return
                    ;;
            esac
        fi
    fi

    if command -v curl >/dev/null 2>&1; then
        gh_url="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/${NGINORA_GITHUB_REPO}/releases/latest" 2>/dev/null || true)"
        gh_tag="${gh_url##*/}"
        case "$gh_tag" in
            v[0-9]*)
                NGINORA_VERSION="$gh_tag"
                return
                ;;
        esac
    elif command -v wget >/dev/null 2>&1; then
        gh_loc="$(wget --spider --max-redirect=0 "https://github.com/${NGINORA_GITHUB_REPO}/releases/latest" 2>&1 | sed -n 's/^[Ll]ocation: *//p' | head -n 1 || true)"
        gh_tag="${gh_loc##*/}"
        case "$gh_tag" in
            v[0-9]*)
                NGINORA_VERSION="$gh_tag"
                return
                ;;
        esac
    fi

    die "Failed to resolve latest release from https://github.com/${NGINORA_GITHUB_REPO}/releases (verify the repo is public and has a published release, or pass --version v0.1.5)"
}

sha256_file() {
    target="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$target" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$target" | awk '{print $1}'
    else
        die "sha256sum or shasum is required to verify download integrity"
    fi
}

verify_checksum_and_sig() {
    base_url="$1"
    artifact_file="$2"
    sums_file="${TMP_DIR}/SHA256SUMS"
    artifact_name="$(basename "$artifact_file")"

    log "Verifying SHA-256 checksum for ${artifact_name}..."
    fetch_to_file "${base_url}/SHA256SUMS" "$sums_file" || die "Failed to download ${base_url}/SHA256SUMS"

    expected_hash="$(awk -v name="$artifact_name" '$2 == name || $2 == ("*" name) || $2 == ("./" name) { print $1; exit }' "$sums_file")"
    [ -n "$expected_hash" ] || die "SHA256SUMS does not contain an entry for ${artifact_name}"

    actual_hash="$(sha256_file "$artifact_file")"
    if [ "$expected_hash" != "$actual_hash" ]; then
        die "Checksum mismatch for ${artifact_name}: expected ${expected_hash}, got ${actual_hash}"
    fi
    log "Checksum verified (${actual_hash})"

    if [ "$VERIFY_COSIGN" -eq 1 ]; then
        command -v cosign >/dev/null 2>&1 || die "--verify-cosign requested, but cosign binary is not installed"
        sig_file="${TMP_DIR}/SHA256SUMS.sig"
        pem_file="${TMP_DIR}/SHA256SUMS.pem"
        fetch_to_file "${base_url}/SHA256SUMS.sig" "$sig_file" \
            || die "Failed to download ${base_url}/SHA256SUMS.sig for --verify-cosign"
        fetch_to_file "${base_url}/SHA256SUMS.pem" "$pem_file" \
            || die "Failed to download ${base_url}/SHA256SUMS.pem for --verify-cosign"
        cosign verify-blob \
            --certificate "$pem_file" \
            --signature "$sig_file" \
            --certificate-oidc-issuer https://token.actions.githubusercontent.com \
            --certificate-identity-regexp "^https://github.com/${NGINORA_GITHUB_REPO}/" \
            "$sums_file" || die "Cosign signature verification failed"
        log "Sigstore cosign signature verified"
    fi
}

download_with_mirror_fallback() {
    artifact_name="$1"
    dest_file="${TMP_DIR}/${artifact_name}"
    gh_base="https://github.com/${NGINORA_GITHUB_REPO}/releases/download/${NGINORA_VERSION}"

    if [ -n "$NGINORA_BASE_URL" ]; then
        mirror_base="${NGINORA_BASE_URL}/${NGINORA_VERSION}"
        if fetch_to_file "${mirror_base}/${artifact_name}" "$dest_file" 2>/dev/null; then
            ACTIVE_BASE_URL="$mirror_base"
            DOWNLOADED_PATH="$dest_file"
            return 0
        fi
    fi

    if fetch_to_file "${gh_base}/${artifact_name}" "$dest_file" 2>/dev/null; then
        ACTIVE_BASE_URL="$gh_base"
        DOWNLOADED_PATH="$dest_file"
        return 0
    fi

    return 1
}

ensure_system_user_and_dirs() {
    if command -v getent >/dev/null 2>&1; then
        if ! getent group nginora >/dev/null 2>&1; then
            if command -v groupadd >/dev/null 2>&1; then
                groupadd --system nginora
            elif command -v addgroup >/dev/null 2>&1; then
                addgroup -S nginora 2>/dev/null || addgroup --system nginora
            fi
        fi
        if ! getent group nginora-admin >/dev/null 2>&1; then
            if command -v groupadd >/dev/null 2>&1; then
                groupadd --system nginora-admin
            elif command -v addgroup >/dev/null 2>&1; then
                addgroup -S nginora-admin 2>/dev/null || addgroup --system nginora-admin
            fi
        fi
        if ! getent passwd nginora >/dev/null 2>&1; then
            nologin_shell="/usr/sbin/nologin"
            [ -x "$nologin_shell" ] || nologin_shell="/sbin/nologin"
            [ -x "$nologin_shell" ] || nologin_shell="/bin/false"
            if command -v useradd >/dev/null 2>&1; then
                useradd --system --gid nginora --groups nginora-admin \
                    --home-dir /var/lib/nginora --no-create-home \
                    --shell "$nologin_shell" \
                    --comment "Nginora Reverse Proxy, API Gateway & WAF" \
                    nginora
            elif command -v adduser >/dev/null 2>&1; then
                adduser -S -D -H -h /var/lib/nginora -s "$nologin_shell" -G nginora nginora 2>/dev/null \
                    || adduser --system --ingroup nginora --home /var/lib/nginora --no-create-home --shell "$nologin_shell" nginora
                if command -v usermod >/dev/null 2>&1; then
                    usermod -aG nginora-admin nginora || true
                elif command -v addgroup >/dev/null 2>&1; then
                    addgroup nginora nginora-admin 2>/dev/null || true
                fi
            fi
        fi
    fi

    log_group="adm"
    if ! command -v getent >/dev/null 2>&1 || ! getent group adm >/dev/null 2>&1; then
        log_group="nginora"
    fi

    install -d -o nginora -g nginora -m 0750 /run/nginora
    install -d -o nginora -g nginora -m 0700 /var/lib/nginora
    install -d -o nginora -g nginora -m 0700 /var/lib/nginora/acme
    install -d -o nginora -g "$log_group" -m 0750 /var/log/nginora
    install -d -o root -g nginora -m 0750 /etc/nginora
    install -d -o root -g nginora -m 0750 /etc/nginora/conf.d
}

trigger_zero_downtime_upgrade_if_running() {
    bin_path="$1"
    conf_path="/etc/nginora/nginora.conf"
    pid_file="/run/nginora/nginora.pid"
    if [ ! -L "$pid_file" ] && [ -f "$pid_file" ] && [ -f "$conf_path" ]; then
        pid_val="$(cat "$pid_file" 2>/dev/null || true)"
        case "$pid_val" in
            *[!0-9]*|"") pid_val="" ;;
        esac
        if [ -n "$pid_val" ] && kill -0 "$pid_val" 2>/dev/null; then
            log "Running Nginora instance detected (PID ${pid_val}); triggering Tier-2 zero-downtime upgrade..."
            if "$bin_path" -t -q -c "$conf_path"; then
                "$bin_path" -s upgrade -c "$conf_path" || warn "Tier-2 upgrade command exited non-zero; verify with 'systemctl status nginora'"
            else
                warn "Existing config validation failed; skipping automatic Tier-2 upgrade"
            fi
        fi
    fi
}

install_from_tar() {
    tar_name="nginora-${NGINORA_VERSION}-${ARCH}-unknown-linux-${LIBC}.tar.gz"
    download_with_mirror_fallback "$tar_name" || die "Could not download ${tar_name} from GitHub Releases (https://github.com/${NGINORA_GITHUB_REPO}/releases)"
    verify_checksum_and_sig "$ACTIVE_BASE_URL" "$DOWNLOADED_PATH"

    extract_dir="${TMP_DIR}/extract"
    mkdir -p "$extract_dir"
    tar -C "$extract_dir" -xzf "$DOWNLOADED_PATH"

    stage_dir="${extract_dir}/nginora-${NGINORA_VERSION}-${ARCH}-unknown-linux-${LIBC}"
    [ -d "$stage_dir" ] || stage_dir="$(find "$extract_dir" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
    [ -x "${stage_dir}/nginora" ] || die "Extracted archive did not contain executable nginora binary"

    if [ "$NO_SYSTEMD" -eq 1 ] || [ "$(id -u)" -ne 0 ]; then
        if [ -n "$NGINORA_BIN_DIR" ]; then
            target_dir="$NGINORA_BIN_DIR"
        elif [ "$(id -u)" -eq 0 ]; then
            target_dir="/usr/local/bin"
        else
            target_dir="${HOME}/.local/bin"
        fi
        mkdir -p "$target_dir"
        install -m 0755 "${stage_dir}/nginora" "${target_dir}/nginora.new"
        mv "${target_dir}/nginora.new" "${target_dir}/nginora"
        log "Installed binary to ${target_dir}/nginora ($("${target_dir}/nginora" -V))"
        case ":${PATH}:" in
            *":${target_dir}:"*) ;;
            *) warn "Add '${target_dir}' to your PATH to invoke 'nginora' directly." ;;
        esac
        return
    fi

    ensure_system_user_and_dirs

    install -m 0755 "${stage_dir}/nginora" /usr/bin/nginora.new
    mv /usr/bin/nginora.new /usr/bin/nginora

    if [ ! -f /etc/nginora/nginora.conf ] && [ -f "${stage_dir}/examples/nginora.conf" ]; then
        install -o root -g nginora -m 0640 "${stage_dir}/examples/nginora.conf" /etc/nginora/nginora.conf
        log "Installed starter config at /etc/nginora/nginora.conf"
    fi

    if [ -f "${stage_dir}/logrotate/nginora" ]; then
        install -m 0644 "${stage_dir}/logrotate/nginora" /etc/logrotate.d/nginora
    fi

    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ] && [ -f "${stage_dir}/systemd/nginora.service" ]; then
        install -m 0644 "${stage_dir}/systemd/nginora.service" /etc/systemd/system/nginora.service
        systemctl daemon-reload
        systemctl enable nginora >/dev/null 2>&1 || true
        log "Installed and enabled /etc/systemd/system/nginora.service"
    fi

    trigger_zero_downtime_upgrade_if_running /usr/bin/nginora
    log "Installed $(/usr/bin/nginora -V)"
    log "Next: validate config via 'nginora -t -c /etc/nginora/nginora.conf' and start with 'sudo systemctl start nginora'"
}

install_from_deb() {
    [ "$(id -u)" -eq 0 ] || die ".deb installation requires root (use sudo or pass --no-systemd)"
    semver="${NGINORA_VERSION#v}"
    deb_name="nginora_${semver}-1_${DEB_ARCH}.deb"
    if ! download_with_mirror_fallback "$deb_name"; then
        warn "Package ${deb_name} not available; falling back to portable .tar.gz install"
        install_from_tar
        return
    fi
    verify_checksum_and_sig "$ACTIVE_BASE_URL" "$DOWNLOADED_PATH"

    chmod 0700 "$TMP_DIR"
    chmod 0600 "$DOWNLOADED_PATH"
    if command -v apt-get >/dev/null 2>&1; then
        DEBIAN_FRONTEND=noninteractive apt-get -o APT::Sandbox::User=root install -y --no-install-recommends "$DOWNLOADED_PATH"
    else
        dpkg -i "$DOWNLOADED_PATH"
    fi
    log "Installed $(/usr/bin/nginora -V) via Debian package"
}

install_from_rpm() {
    [ "$(id -u)" -eq 0 ] || die ".rpm installation requires root (use sudo or pass --no-systemd)"
    rpm_ver="${NGINORA_VERSION#v}"
    rpm_ver="$(printf '%s' "$rpm_ver" | tr '-' '_')"
    rpm_name="nginora-${rpm_ver}-1.${RPM_ARCH}.rpm"
    if ! download_with_mirror_fallback "$rpm_name"; then
        rpm_name_el9="nginora-${rpm_ver}-1.el9.${RPM_ARCH}.rpm"
        if ! download_with_mirror_fallback "$rpm_name_el9"; then
            warn "Package ${rpm_name} not available; falling back to portable .tar.gz install"
            install_from_tar
            return
        fi
    fi
    verify_checksum_and_sig "$ACTIVE_BASE_URL" "$DOWNLOADED_PATH"

    if command -v dnf >/dev/null 2>&1; then
        dnf install -y "$DOWNLOADED_PATH"
    elif command -v yum >/dev/null 2>&1; then
        yum install -y "$DOWNLOADED_PATH"
    else
        rpm -Uvh "$DOWNLOADED_PATH"
    fi
    log "Installed $(/usr/bin/nginora -V) via RPM package"
}

do_uninstall() {
    if [ "$(id -u)" -eq 0 ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl stop nginora >/dev/null 2>&1 || true
        systemctl disable nginora >/dev/null 2>&1 || true
    fi

    if [ "$(id -u)" -eq 0 ]; then
        if command -v dpkg-query >/dev/null 2>&1 && dpkg-query -W -f='${Status}' nginora 2>/dev/null | grep -q "install ok installed"; then
            if [ "$PURGE" -eq 1 ]; then
                dpkg --purge nginora || true
            else
                dpkg -r nginora || true
            fi
        elif command -v rpm >/dev/null 2>&1 && rpm -q nginora >/dev/null 2>&1; then
            rpm -e nginora || true
        fi
        rm -f /usr/bin/nginora /usr/local/bin/nginora /etc/systemd/system/nginora.service /etc/logrotate.d/nginora
        systemctl daemon-reload >/dev/null 2>&1 || true
        if [ "$PURGE" -eq 1 ]; then
            rm -rf /etc/nginora /var/lib/nginora /var/log/nginora /run/nginora
            log "Nginora uninstalled and purged (/etc/nginora, /var/lib/nginora, /var/log/nginora removed)"
        else
            log "Nginora uninstalled (preserved /etc/nginora and /var/lib/nginora; pass --purge to remove)"
        fi
    else
        target_dir="${NGINORA_BIN_DIR:-${HOME}/.local/bin}"
        rm -f "${target_dir}/nginora"
        log "Removed ${target_dir}/nginora"
    fi
}

main() {
    parse_args "$@"
    if [ "$UNINSTALL" -eq 1 ]; then
        do_uninstall
        exit 0
    fi

    detect_os
    detect_arch
    detect_libc
    need_cmd tar
    resolve_version

    TMP_DIR="$(mktemp -d 2>/dev/null || mktemp -d -t nginora-install)"
    chmod 0700 "$TMP_DIR"
    log "Installing Nginora ${NGINORA_VERSION} (${ARCH}/${DEB_ARCH}, ${LIBC})..."

    method="$NGINORA_METHOD"
    if [ "$method" = "auto" ]; then
        if [ "$NO_SYSTEMD" -eq 1 ] || [ "$(id -u)" -ne 0 ] || [ "$LIBC" != "gnu" ]; then
            method="tar"
        elif command -v dpkg >/dev/null 2>&1 && command -v apt-get >/dev/null 2>&1; then
            method="deb"
        elif command -v rpm >/dev/null 2>&1 && (command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1); then
            method="rpm"
        else
            method="tar"
        fi
    fi

    case "$method" in
        deb) install_from_deb ;;
        rpm) install_from_rpm ;;
        tar) install_from_tar ;;
        *) die "Invalid --method '${method}' (expected auto, deb, rpm, or tar)" ;;
    esac
}

main "$@"
