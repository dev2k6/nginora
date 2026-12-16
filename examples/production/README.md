# Nginora Production Configuration Templates

Turnkey, validated `.conf` templates for common production deployments on **Nginora** (Pingora-backed reverse proxy, API gateway, and native Rust WAF).

## Template Index

| Template | Use Case | Key Nginora Features Demonstrated |
| :--- | :--- | :--- |
| [api-gateway.conf](api-gateway.conf) | Multi-service API Gateway | Parameterized `location ~matchit` routes, Redis-backed GCRA `limit_req`, CORS with `add_header ... inherit;`, active HTTP `health_check`, `cache_zone` (TinyUFO), dynamic `dns_resolver`, SSRF `upstream_deny_cidrs` |
| [php-fpm-wordpress.conf](php-fpm-wordpress.conf) | WordPress / PHP-FPM Hosting | Pure-Rust `fastcgi_pass unix:...`, `fastcgi_split_path_info`, `fastcgi_keep_conn`, `try_files`, hardened static caching (`expires`, `disable_symlinks`), targeted WAF `exclude_rule` for `/wp-admin/` and `/wp-json/` |
| [grpc-websocket.conf](grpc-websocket.conf) | gRPC & Realtime Edge | Native HTTP/2 `grpc_pass` (`grpc://` and `grpcs://`), native `type=grpc` active health checks, strict Pingora `>= 0.9.1` WebSocket `101` upgrade safety, long-lived SSE streaming (`proxy_buffering off;`) |
| [multi-tenant-acme.conf](multi-tenant-acme.conf) | Multi-Tenant SaaS / Auto-TLS | Built-in `instant-acme` HTTP-01 (with TLS-ALPN-01 option), automatic `ArcSwap` cert rotation, multiple SNI vhosts + `ssl_reject_handshake on;` fallback, sorted `include conf.d/*.conf;` |
| [waf-strict.conf](waf-strict.conf) | Hardened WAF & Anti-DDoS Edge | `ruleset crs_strict`, `on_body_limit reject_413`, `allow_compressed_request_body off`, fixed-capacity sharded GCRA bursts (`nodelay` & `delay=N`), stateless JS/PoW `js_challenge`, trusted `real_ip` CIDR extraction |

## Quick Validation & Usage

Test any template for syntax, semantic validity, and Nginx compatibility lints before deploying:

```bash
# Validate syntax & semantic rules (pass -p . for repo-relative paths, or an absolute path)
nginora -p . -t -c examples/production/api-gateway.conf
nginora -p . -t --strict -c examples/production/api-gateway.conf

# Run compatibility & security audit lints (e.g., NGN-W0201 header-wipe checks)
nginora -p . audit -c examples/production/api-gateway.conf

# Inspect compiled typed IR (secrets are automatically redacted)
nginora -p . dump --format json -c examples/production/api-gateway.conf

# Dry-run route resolution against a template
nginora -p . explain-route -c examples/production/api-gateway.conf \
    --host api.example.com --path /v1/tenants/acme/orders/42 --port 443
```

## Production Deployment Checklist

Before using a template in production:

1. **Replace placeholder domains & upstreams**: Update `example.com`, `*.internal`, and backend ports to match your environment.
2. **Provision required paths & permissions**:
   - Runtime sockets & PID: `/run/nginora/` (owned by `nginora:nginora-admin`, `0750`)
   - State & ACME storage: `/var/lib/nginora/` and `/var/lib/nginora/acme/` (`0700`)
   - Logs: `/var/log/nginora/` (`0750`)
   - TLS certificates (for non-ACME templates): `/etc/nginora/certs/` (private keys `0600`)
   - WAF JS/PoW HMAC secret (for `waf-strict.conf`): generate a 32-byte random key at `/etc/nginora/waf-hmac.key` (`0600`)
3. **Configure trusted `set_real_ip_from` CIDRs**: Only list load balancers/CDNs you control so clients cannot spoof `X-Forwarded-For`.
4. **Encrypt non-loopback Control Plane & Telemetry links**: Always use `rediss://` (TLS) for remote Redis rate-limit stores and `https://` for remote OTLP collectors.
5. **Reload cleanly**:
   - Tier-1 soft reload (routes, upstreams, TLS certs, WAF rules — zero dropped connections): `nginora -s reload`
   - Tier-2 graceful binary/listener upgrade (FD handoff over `upgrade_sock`): `kill -USR2 $(cat /run/nginora/nginora.pid)`
