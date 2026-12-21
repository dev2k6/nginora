Name:           nginora
Version:        0.1.6
Release:        1%{?dist}
Summary:        High-performance Pingora reverse proxy, API gateway, and WAF

License:        Apache-2.0
URL:            https://github.com/dev2k6/nginora
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  cargo >= 1.88
BuildRequires:  rustc >= 1.88
BuildRequires:  pkgconf-pkg-config
BuildRequires:  openssl-devel
BuildRequires:  cmake
BuildRequires:  clang
BuildRequires:  perl
BuildRequires:  systemd-rpm-macros

Requires:       ca-certificates
Requires(pre):  shadow-utils
Recommends:     logrotate
%{?systemd_requires}

%description
Nginora is a memory-safe, production-grade reverse proxy, API gateway, and
Web Application Firewall built on Cloudflare Pingora with a native Nginx
.conf configuration shell.

Features include dual-tier zero-downtime hot reload (lock-free ArcSwap soft
reloads and Pingora SCM_RIGHTS FD-handoff binary upgrades), built-in ACME
automated TLS, active upstream health checks, dynamic TTL-aware DNS, native
Rust WAF with GCRA rate limiting, FastCGI, and Prometheus/OpenTelemetry
observability.

%prep
%autosetup -n %{name}-%{version}

%build
cargo build --release --locked --bin nginora --features openssl-vendored

%install
install -D -m 0755 target/release/nginora \
    %{buildroot}%{_bindir}/nginora
install -D -m 0644 packaging/systemd/nginora.service \
    %{buildroot}%{_unitdir}/nginora.service
install -D -m 0644 packaging/systemd/nginora.sysusers \
    %{buildroot}%{_sysusersdir}/nginora.conf
install -D -m 0644 packaging/systemd/nginora.tmpfiles \
    %{buildroot}%{_tmpfilesdir}/nginora.conf
install -D -m 0644 packaging/logrotate/nginora \
    %{buildroot}%{_sysconfdir}/logrotate.d/nginora

install -d -m 0750 %{buildroot}%{_sysconfdir}/nginora/conf.d
install -D -m 0640 examples/nginora.conf \
    %{buildroot}%{_sysconfdir}/nginora/nginora.conf

install -d -m 0700 %{buildroot}%{_sharedstatedir}/nginora/acme
install -d -m 0750 %{buildroot}%{_localstatedir}/log/nginora

%pre
getent group nginora >/dev/null || groupadd -r nginora
getent group nginora-admin >/dev/null || groupadd -r nginora-admin
getent passwd nginora >/dev/null || \
    useradd -r -g nginora -G nginora-admin -d %{_sharedstatedir}/nginora \
    -s /sbin/nologin -c "Nginora Reverse Proxy, API Gateway & WAF" nginora
if ! id -nG nginora 2>/dev/null | grep -qw nginora-admin; then
    usermod -aG nginora-admin nginora
fi
exit 0

%post
%systemd_post nginora.service
%tmpfiles_create %{_tmpfilesdir}/nginora.conf
# On package upgrade ($1 >= 2), perform Tier-2 zero-downtime upgrade
if [ "$1" -ge 2 ] && [ ! -L /run/nginora/nginora.pid ] && [ -f /run/nginora/nginora.pid ]; then
    if %{_bindir}/nginora -t -q -c %{_sysconfdir}/nginora/nginora.conf; then
        %{_bindir}/nginora -s upgrade -c %{_sysconfdir}/nginora/nginora.conf || :
    else
        echo "nginora: config validation failed; skipping automatic Tier-2 upgrade" >&2
    fi
fi

%preun
# Stop only on final uninstall ($1 == 0), never on package upgrade
%systemd_preun nginora.service

%postun
# Do not hard-restart on upgrade; %post handles Tier-2 zero-downtime upgrade
if [ "$1" -eq 0 ]; then
    %systemd_postun nginora.service
fi

%files
%license LICENSE
%doc README.md
%attr(0755,root,root) %{_bindir}/nginora
%attr(0644,root,root) %{_unitdir}/nginora.service
%attr(0644,root,root) %{_sysusersdir}/nginora.conf
%attr(0644,root,root) %{_tmpfilesdir}/nginora.conf
%config(noreplace) %attr(0644,root,root) %{_sysconfdir}/logrotate.d/nginora
%dir %attr(0750,root,nginora) %{_sysconfdir}/nginora
%dir %attr(0750,root,nginora) %{_sysconfdir}/nginora/conf.d
%config(noreplace) %attr(0640,root,nginora) %{_sysconfdir}/nginora/nginora.conf
%dir %attr(0700,nginora,nginora) %{_sharedstatedir}/nginora
%dir %attr(0700,nginora,nginora) %{_sharedstatedir}/nginora/acme
%dir %attr(0750,nginora,adm) %{_localstatedir}/log/nginora

%changelog
* Mon Dec 21 2026 Nginora Maintainers <maintainers@nginora.io> - 0.1.6-1
- Add server/location scoping for types {} (including empty types {}), default_type, charset, client_body_timeout, and gzip*/brotli/zstd compression directives
- Add send_timeout, proxy_request_buffering, and chunked_transfer_encoding directives across http, server, and location scopes (Tier-1 soft-reloadable)
- Enforce strict StaticFileCache MIME-scope isolation, close-delimited HTTP/1.1 streaming for SSE when chunked_transfer_encoding is off, and body-bearing retry suppression when proxy_request_buffering is off
- Add pattern-aware NGN-E0103 rewrite auto-hints for PCRE look-around regexes (e.g. /.well-known/) and suppress duplicate aggregate regex errors

* Thu Dec 17 2026 Nginora Maintainers <maintainers@nginora.io> - 0.1.5-1
- Fix Tier-2 SIGUSR2 zero-downtime binary upgrade after atomic executable replacement (/proc/self/exe '(deleted)')
- Add full Nginx-compatible map support inside L4 stream {} blocks with static vs dynamic SSRF classification
- Fix zero-hold real-time SSE (text/event-stream / X-Accel-Buffering: no) streaming across HTTP/1.1, HTTP/2, and all WAF modes

* Wed Dec 16 2026 Nginora Maintainers <maintainers@nginora.io> - 0.1.4-1
- Rewrite embedded /dashboard control plane UI with React 19 SSR, Vite, and Tailwind CSS v4 under strict CSP and zero-Node Cargo builds
- Remediate all 75 security audit findings (NGN-AUDIT-001..075) across proxy, router, WAF, FastCGI, ACME, admin, telemetry, and CLI crates
- Harden dashboard AuthFailureLimiter backoff, fetch timeouts, packaging hygiene (.dockerignore), and CI frontend drift checks

* Tue Dec 15 2026 Nginora Maintainers <maintainers@nginora.io> - 0.1.2-1
- Add classic Nginx/Apache HTTP compatibility directives: satisfy (any/all), limit_rate & limit_rate_after, valid_referers & $invalid_referer, ssi/ssi_types/ssi_silent_errors, opt-in .htaccess parsing with .ht* 403 hardening, WebDAV core (dav_methods/create_full_put_path/dav_access), and add_trailer
- Bump workspace MSRV to Rust 1.88 (Edition 2024)

* Mon Dec 14 2026 Nginora Maintainers <maintainers@nginora.io> - 0.1.1-1
- Add passive JA3/JA4 TLS client fingerprinting ($ssl_ja3, $ssl_ja4, $ssl_ja3_string, $ssl_ja4_r)
- Fix Tier-2 SCM_RIGHTS upgrade BootstrapService dependency race on non-reuseport listeners and harden admin UDS/metrics handoff

* Sun Dec 13 2026 Nginora Maintainers <maintainers@nginora.io> - 0.1.0-1
- Initial Nginora production RPM package with hardened systemd unit and Tier-2 upgrade support
