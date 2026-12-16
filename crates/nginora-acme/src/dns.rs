//! Pluggable DNS-01 (`_acme-challenge.<domain>`) provider trait and built-in adapters
//! (`cloudflare`, `route53`, `webhook`, and `InMemoryDns01Provider`).
//!
//! Hardened against SSRF & plaintext token leakage (`NGN-SEC-040`: mandatory `https://`,
//! SSRF IP/host filtering, redirect-disabled transport) and XML/URL-path injection
//! (`NGN-SEC-062`: strict RFC 1123 DNS labels, base64url TXT validation, `[A-Za-z0-9_-]+`
//! provider IDs, and XML escaping).

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use hmac::{Hmac, Mac};
use nginora_config::{SecretString, default_upstream_deny_cidrs};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use time::{OffsetDateTime, UtcOffset};
use zeroize::Zeroizing;

use crate::challenge::normalize_sni_domain;
use crate::client::sha256_pure;
use crate::error::AcmeError;

/// Boxed `Send` future alias used by dyn-compatible async traits in `nginora-acme`.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Maximum total length of a normalized DNS FQDN (without trailing dot) per RFC 1035.
const MAX_DNS_FQDN_LEN: usize = 253;

/// Maximum length of a single DNS label per RFC 1035.
const MAX_DNS_LABEL_LEN: usize = 63;

/// Maximum length of a DNS-01 TXT value or provider resource identifier.
const MAX_PROVIDER_ID_LEN: usize = 128;

/// Computes the canonical RFC 8555 §8.4 DNS-01 TXT record FQDN (`_acme-challenge.<base_domain>`).
///
/// Wildcard prefixes (`*.example.com`) are stripped per RFC 8555 §8.4 so both `*.example.com`
/// and `example.com` map to `_acme-challenge.example.com`. Enforces strict RFC 1123 label syntax
/// (`NGN-SEC-062`).
pub fn dns01_record_fqdn(domain: &str) -> Result<String, AcmeError> {
    let normalized = normalize_sni_domain(domain);
    let base = normalized.strip_prefix("*.").unwrap_or(&normalized);
    validate_strict_dns_hostname(base, domain)?;

    let fqdn = format!("_acme-challenge.{base}");
    if fqdn.len() > MAX_DNS_FQDN_LEN {
        return Err(AcmeError::InvalidDomain {
            domain: domain.to_owned(),
            reason: "resulting `_acme-challenge` FQDN exceeds 253 bytes".to_owned(),
        });
    }
    Ok(fqdn)
}

/// Validates that `base` is a strict multi-label RFC 1123 DNS hostname (`[a-z0-9-]`, non-numeric TLD).
fn validate_strict_dns_hostname(base: &str, raw_for_err: &str) -> Result<(), AcmeError> {
    if base.is_empty() || base.len() > MAX_DNS_FQDN_LEN || !base.contains('.') {
        return Err(AcmeError::InvalidDomain {
            domain: raw_for_err.to_owned(),
            reason: "DNS-01 identifier must be a valid multi-label fully-qualified DNS name"
                .to_owned(),
        });
    }

    let mut label_count = 0usize;
    let mut last_label = "";
    for label in base.split('.') {
        label_count = label_count.saturating_add(1);
        last_label = label;
        if label.is_empty() || label.len() > MAX_DNS_LABEL_LEN {
            return Err(AcmeError::InvalidDomain {
                domain: raw_for_err.to_owned(),
                reason: "DNS label must be 1..=63 characters".to_owned(),
            });
        }
        let starts_or_ends_hyphen = label.starts_with('-') || label.ends_with('-');
        let valid_chars = label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if starts_or_ends_hyphen || !valid_chars {
            return Err(AcmeError::InvalidDomain {
                domain: raw_for_err.to_owned(),
                reason:
                    "DNS labels may contain only `[a-z0-9-]` and must not start or end with `-`"
                        .to_owned(),
            });
        }
    }

    if label_count < 2 || last_label.len() < 2 || last_label.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AcmeError::InvalidDomain {
            domain: raw_for_err.to_owned(),
            reason: "DNS hostname must have a valid non-numeric TLD".to_owned(),
        });
    }

    Ok(())
}

/// Validates an `_acme-challenge.<domain>` TXT record FQDN passed directly to a [`Dns01Provider`]
/// (`NGN-SEC-062`).
pub fn validate_acme_record_fqdn(record_fqdn: &str) -> Result<String, AcmeError> {
    let norm = normalize_sni_domain(record_fqdn);
    if norm.is_empty() || norm.len() > MAX_DNS_FQDN_LEN {
        return Err(AcmeError::InvalidDomain {
            domain: record_fqdn.to_owned(),
            reason: "DNS-01 record FQDN must be 1..=253 bytes".to_owned(),
        });
    }
    let suffix = norm
        .strip_prefix("_acme-challenge.")
        .ok_or_else(|| AcmeError::InvalidDomain {
            domain: record_fqdn.to_owned(),
            reason: "DNS-01 record FQDN must start with `_acme-challenge.`".to_owned(),
        })?;
    validate_strict_dns_hostname(suffix, record_fqdn)?;
    Ok(norm)
}

/// Validates that a DNS-01 TXT value conforms strictly to RFC 8555 base64url `[A-Za-z0-9_-]+`
/// (`NGN-SEC-062`).
pub fn validate_dns01_txt_value(provider: &str, txt_value: &str) -> Result<(), AcmeError> {
    if txt_value.is_empty()
        || txt_value.len() > 255
        || !txt_value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(AcmeError::DnsProvider {
            provider: provider.to_owned(),
            message: "DNS-01 TXT value must be non-empty base64url (`[A-Za-z0-9_-]+`)".to_owned(),
        });
    }
    Ok(())
}

/// Validates a provider URL path identifier (`zone_id`, `hosted_zone_id`, Cloudflare `record_id`)
/// strictly against `[A-Za-z0-9_-]+` to prevent URL path traversal or query injection (`NGN-SEC-062`).
pub fn validate_dns_provider_id(
    provider: &str,
    field_name: &str,
    value: &str,
) -> Result<(), AcmeError> {
    if value.is_empty()
        || value.len() > MAX_PROVIDER_ID_LEN
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(AcmeError::DnsProvider {
            provider: provider.to_owned(),
            message: format!(
                "invalid `{field_name}`: expected 1..={MAX_PROVIDER_ID_LEN} characters in `[A-Za-z0-9_-]`"
            ),
        });
    }
    Ok(())
}

/// Validates a production DNS-01 HTTPS endpoint URL (`NGN-SEC-040`):
/// - Must use `https://` (rejecting `http://`, `unix:`, etc.)
/// - Must not contain control chars, whitespace, userinfo `@`, or fragments `#`
/// - Host must not resolve to `localhost`, cloud metadata, loopback, link-local, or RFC1918/private IPs.
pub fn validate_dns_provider_https_url(raw_url: &str) -> Result<String, AcmeError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(AcmeError::Config(
            "DNS-01 endpoint URL must not be empty or contain whitespace/control characters"
                .to_owned(),
        ));
    }

    let rest = if let Some(after) = trimmed.strip_prefix("https://") {
        after
    } else if trimmed
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        trimmed.get(8..).unwrap_or("")
    } else {
        return Err(AcmeError::Config(
            "DNS-01 provider endpoint must use `https://` transport".to_owned(),
        ));
    };

    if rest.contains('#') {
        return Err(AcmeError::Config(
            "DNS-01 provider endpoint URL must not contain a `#` fragment".to_owned(),
        ));
    }

    let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = rest.get(..authority_end).unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(AcmeError::Config(
            "DNS-01 provider endpoint URL has missing authority or forbidden userinfo `@`"
                .to_owned(),
        ));
    }

    let host = extract_url_host(authority)?;
    let lower_host = host.trim_end_matches('.').to_ascii_lowercase();
    if lower_host.is_empty()
        || lower_host == "localhost"
        || lower_host.ends_with(".localhost")
        || lower_host.ends_with(".local")
        || lower_host == "metadata.google.internal"
        || lower_host == "metadata"
    {
        return Err(AcmeError::Config(format!(
            "DNS-01 provider endpoint host `{lower_host}` is forbidden by SSRF policy"
        )));
    }

    if let Ok(ip) = lower_host.parse::<IpAddr>() {
        if is_ssrf_denied_ip(ip) {
            return Err(AcmeError::Config(format!(
                "DNS-01 provider endpoint IP `{ip}` is forbidden by SSRF policy"
            )));
        }
    } else {
        validate_strict_dns_hostname(&lower_host, raw_url).map_err(|e| {
            AcmeError::Config(format!("invalid DNS-01 provider endpoint host: {e}"))
        })?;
    }

    Ok(trimmed.to_owned())
}

/// Returns `true` when `ip` falls into any forbidden SSRF range (loopback, RFC1918,
/// link-local/metadata, CGNAT, ULA, unspecified, multicast, broadcast, or IPv4-mapped equivalents).
pub(crate) fn is_ssrf_denied_ip(ip: IpAddr) -> bool {
    let canonical_ip = match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    };
    let deny_cidrs = default_upstream_deny_cidrs();
    let denied_by_cidr = deny_cidrs.iter().any(|net| net.contains(&canonical_ip));
    let denied_special = match canonical_ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            let first_seg = v6.segments().first().copied().unwrap_or(0);
            let is_ula = (first_seg & 0xfe00) == 0xfc00;
            let is_link_local = (first_seg & 0xffc0) == 0xfe80;
            v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || is_ula || is_link_local
        }
    };
    denied_by_cidr || denied_special
}

pub(crate) fn extract_url_host_port(
    authority: &str,
    default_port: u16,
) -> Result<(&str, u16), AcmeError> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let (ipv6_str, remainder) = after_open
            .split_once(']')
            .ok_or_else(|| AcmeError::Config("unclosed IPv6 bracket in endpoint URL".to_owned()))?;
        let port = if let Some(port_str) = remainder.strip_prefix(':') {
            validate_port_str(port_str)?
        } else if !remainder.is_empty() {
            return Err(AcmeError::Config(
                "invalid authority suffix after IPv6 literal in endpoint URL".to_owned(),
            ));
        } else {
            default_port
        };
        Ok((ipv6_str, port))
    } else if let Some((host_part, port_part)) = authority.rsplit_once(':') {
        if host_part.contains(':') {
            return Err(AcmeError::Config(
                "IPv6 literal in endpoint URL must be enclosed in `[...]`".to_owned(),
            ));
        }
        let port = validate_port_str(port_part)?;
        Ok((host_part, port))
    } else {
        Ok((authority, default_port))
    }
}

/// Validates a set of resolved [`SocketAddr`] entries against the SSRF deny policy, failing closed
/// if any resolved IP belongs to loopback, private, link-local, metadata, ULA, or unspecified ranges.
pub fn validate_resolved_ssrf_addrs(
    addrs: &[SocketAddr],
    context: &str,
) -> Result<Vec<SocketAddr>, AcmeError> {
    if addrs.is_empty() {
        return Err(AcmeError::Config(format!(
            "{context} DNS lookup returned zero IP addresses"
        )));
    }
    let mut verified = Vec::with_capacity(addrs.len());
    for addr in addrs {
        if is_ssrf_denied_ip(addr.ip()) {
            return Err(AcmeError::Config(format!(
                "{context} resolved to forbidden SSRF IP `{}`",
                addr.ip()
            )));
        }
        verified.push(*addr);
    }
    Ok(verified)
}

/// Resolves a validated `https://` DNS-01 URL asynchronously and verifies that EVERY returned IP
/// passes [`validate_resolved_ssrf_addrs`], returning `(canonical_host, pinned_socket_addrs)`.
pub async fn resolve_and_validate_dns_url(
    raw_url: &str,
) -> Result<(String, Vec<SocketAddr>), AcmeError> {
    let validated = validate_dns_provider_https_url(raw_url)?;
    let rest = if let Some(after) = validated.strip_prefix("https://") {
        after
    } else {
        validated.get(8..).unwrap_or("")
    };
    let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = rest.get(..authority_end).unwrap_or("");
    let (host, port) = extract_url_host_port(authority, 443)?;
    let lower_host = host.trim_end_matches('.').to_ascii_lowercase();
    if let Ok(ip) = lower_host.parse::<IpAddr>() {
        let checked =
            validate_resolved_ssrf_addrs(&[SocketAddr::new(ip, port)], "DNS-01 provider")?;
        return Ok((lower_host, checked));
    }
    let resolved: Vec<SocketAddr> = tokio::net::lookup_host((lower_host.as_str(), port))
        .await
        .map_err(|err| AcmeError::DnsProvider {
            provider: "dns-transport".to_owned(),
            message: format!("DNS resolution failed for `{lower_host}`: {err}"),
        })?
        .collect();
    let checked = validate_resolved_ssrf_addrs(&resolved, "DNS-01 provider")?;
    Ok((lower_host, checked))
}

fn extract_url_host(authority: &str) -> Result<&str, AcmeError> {
    extract_url_host_port(authority, 443).map(|(host, _)| host)
}

fn validate_port_str(port_str: &str) -> Result<u16, AcmeError> {
    let port: u16 = port_str
        .parse()
        .map_err(|_| AcmeError::Config("invalid port in DNS-01 endpoint URL".to_owned()))?;
    if port == 0 {
        return Err(AcmeError::Config(
            "port 0 is forbidden in DNS-01 endpoint URL".to_owned(),
        ));
    }
    Ok(port)
}

/// Escapes XML special characters (`&`, `<`, `>`, `"`, `'`) for defense-in-depth inside XML bodies (`NGN-SEC-062`).
#[must_use]
pub fn escape_xml_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

/// Pluggable DNS-01 TXT record provisioning trait (`docs/WAF_ACME_AND_ADMIN_API.md` §2.2).
pub trait Dns01Provider: Send + Sync + 'static {
    /// Human-readable provider identifier (`"cloudflare"`, `"route53"`, `"webhook"`, `"memory"`).
    fn provider_name(&self) -> &str;

    /// Creates or updates the TXT record at `record_fqdn` (e.g., `_acme-challenge.example.com`)
    /// with `txt_value` (`base64url(SHA256(key_authorization))`).
    fn present_txt_record<'a>(
        &'a self,
        record_fqdn: &'a str,
        txt_value: &'a str,
    ) -> BoxFuture<'a, Result<(), AcmeError>>;

    /// Deletes the specific TXT record `(record_fqdn, txt_value)` after ACME validation completes.
    fn cleanup_txt_record<'a>(
        &'a self,
        record_fqdn: &'a str,
        txt_value: &'a str,
    ) -> BoxFuture<'a, Result<(), AcmeError>>;

    /// Recommended wait duration before notifying the ACME CA (or between propagation checks).
    fn propagation_delay(&self) -> Duration {
        Duration::from_secs(5)
    }
}

/// Outbound HTTP request description used by [`DnsHttpTransport`] so built-in REST DNS-01
/// providers remain pure, deterministic, and decoupled from specific HTTP client crates.
#[derive(Clone)]
pub struct DnsHttpRequest {
    /// HTTP method (`"GET"`, `"POST"`, `"DELETE"`).
    pub method: String,
    /// Target HTTPS endpoint URL.
    pub url: String,
    /// Optional Bearer/API authorization header value (wrapped in [`SecretString`] for redaction).
    pub bearer_token: Option<SecretString>,
    /// Additional non-secret HTTP headers `(name, value)`.
    pub headers: Vec<(String, String)>,
    /// Optional serialized request body (JSON or XML).
    pub body: Option<String>,
    /// Must always be `false` on DNS-01 calls so `Authorization` tokens never follow HTTP redirects (`NGN-SEC-040`).
    pub follow_redirects: bool,
}

impl fmt::Debug for DnsHttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_headers: Vec<(&str, &str)> = self
            .headers
            .iter()
            .map(|(k, v)| {
                let lower = k.to_ascii_lowercase();
                if lower == "authorization"
                    || lower == "x-amz-security-token"
                    || lower == "x-api-key"
                {
                    (k.as_str(), "[REDACTED]")
                } else {
                    (k.as_str(), v.as_str())
                }
            })
            .collect();
        f.debug_struct("DnsHttpRequest")
            .field("method", &self.method)
            .field("url", &self.url)
            .field("bearer_token", &self.bearer_token)
            .field("headers", &redacted_headers)
            .field("has_body", &self.body.is_some())
            .field("follow_redirects", &self.follow_redirects)
            .finish()
    }
}

/// HTTP response returned by a [`DnsHttpTransport`].
#[derive(Debug, Clone)]
pub struct DnsHttpResponse {
    /// HTTP status code (`200`, `201`, etc.).
    pub status: u16,
    /// UTF-8 response body.
    pub body: String,
}

impl DnsHttpResponse {
    /// Returns `true` if `status` is in `200..300`.
    #[must_use]
    pub const fn is_success(&self) -> bool {
        self.status >= 200 && self.status < 300
    }
}

/// Abstract async HTTP transport injected into REST-based DNS-01 providers (`cloudflare`,
/// `route53`, `webhook`).
///
/// Production implementations MUST disable automatic HTTP redirects (`redirects_disabled() == true`)
/// and enforce TLS certificate verification (`NGN-SEC-040`).
pub trait DnsHttpTransport: Send + Sync + 'static {
    /// Sends `request` and returns the status + body without following HTTP redirects.
    fn execute(
        &self,
        request: DnsHttpRequest,
    ) -> BoxFuture<'static, Result<DnsHttpResponse, AcmeError>>;

    /// Reports whether automatic `3xx` redirect following is disabled on this client (`true` required).
    fn redirects_disabled(&self) -> bool {
        true
    }
}

fn verify_transport_policy(
    provider: &str,
    transport: &dyn DnsHttpTransport,
    url: &str,
) -> Result<(), AcmeError> {
    if !transport.redirects_disabled() {
        return Err(AcmeError::DnsProvider {
            provider: provider.to_owned(),
            message: "DNS-01 HTTPS transport MUST disable HTTP redirects".to_owned(),
        });
    }
    validate_dns_provider_https_url(url)?;
    Ok(())
}

/// Production SSRF-hardened [`DnsHttpTransport`] backed by `reqwest` (`https://` only,
/// redirect-disabled, no system proxy, and DNS-resolution IP pinning against private/metadata ranges).
#[derive(Debug, Clone)]
pub struct PinnedReqwestDnsHttpTransport {
    timeout: Duration,
}

impl Default for PinnedReqwestDnsHttpTransport {
    fn default() -> Self {
        Self::new(Duration::from_secs(15))
    }
}

impl PinnedReqwestDnsHttpTransport {
    /// Creates a new SSRF-pinned `reqwest` transport with the given request timeout.
    #[must_use]
    pub const fn new(timeout: Duration) -> Self {
        Self { timeout }
    }
}

impl DnsHttpTransport for PinnedReqwestDnsHttpTransport {
    fn execute(
        &self,
        request: DnsHttpRequest,
    ) -> BoxFuture<'static, Result<DnsHttpResponse, AcmeError>> {
        let timeout = self.timeout;
        Box::pin(async move {
            if request.follow_redirects {
                return Err(AcmeError::DnsProvider {
                    provider: "dns-transport".to_owned(),
                    message: "DNS-01 HTTPS transport forbids HTTP redirect following".to_owned(),
                });
            }
            let (host, pinned_addrs) = resolve_and_validate_dns_url(&request.url).await?;
            let method = reqwest::Method::from_bytes(request.method.as_bytes()).map_err(|_| {
                AcmeError::DnsProvider {
                    provider: "dns-transport".to_owned(),
                    message: format!("invalid HTTP method `{}`", request.method),
                }
            })?;
            let client = reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(timeout)
                .timeout(timeout)
                .resolve_to_addrs(&host, &pinned_addrs)
                .build()
                .map_err(|err| AcmeError::DnsProvider {
                    provider: "dns-transport".to_owned(),
                    message: format!("failed to build DNS-01 HTTPS client: {err}"),
                })?;

            let mut req_builder = client.request(method, &request.url);
            if let Some(token) = &request.bearer_token {
                req_builder = req_builder.bearer_auth(token.expose());
            }
            for (name, val) in &request.headers {
                req_builder = req_builder.header(name, val);
            }
            if let Some(body) = request.body {
                req_builder = req_builder.body(body);
            }
            let rsp = req_builder
                .send()
                .await
                .map_err(|err| AcmeError::DnsProvider {
                    provider: "dns-transport".to_owned(),
                    message: format!("DNS-01 HTTPS request failed: {err}"),
                })?;
            let status = rsp.status().as_u16();
            let body = rsp.text().await.map_err(|err| AcmeError::DnsProvider {
                provider: "dns-transport".to_owned(),
                message: format!("failed reading DNS-01 HTTPS response body: {err}"),
            })?;
            Ok(DnsHttpResponse { status, body })
        })
    }

    fn redirects_disabled(&self) -> bool {
        true
    }
}

// ============================================================================
// 1. Generic Webhook DNS-01 Provider
// ============================================================================

/// Payload posted by [`WebhookDnsProvider`] to external DNS automation hooks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookDnsPayload {
    /// Action requested (`"present"` or `"cleanup"`).
    pub action: String,
    /// Fully-qualified TXT record name (`"_acme-challenge.example.com"`).
    pub fqdn: String,
    /// ACME DNS-01 digest value.
    pub value: String,
    /// Recommended TTL in seconds.
    pub ttl: u32,
}

/// Built-in generic HTTPS `webhook` DNS-01 provider (`POST` create/delete TXT record with Bearer auth).
pub struct WebhookDnsProvider {
    endpoint_url: String,
    bearer_token: Option<SecretString>,
    propagation_wait: Duration,
    transport: Arc<dyn DnsHttpTransport>,
}

impl fmt::Debug for WebhookDnsProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebhookDnsProvider")
            .field("endpoint_url", &self.endpoint_url)
            .field("bearer_token", &self.bearer_token)
            .field("propagation_wait", &self.propagation_wait)
            .finish()
    }
}

impl WebhookDnsProvider {
    /// Validated constructor resolving `webhook_url` from an explicit argument or the
    /// `NGINORA_ACME_WEBHOOK_URL` environment variable, with optional `bearer_token`.
    pub fn try_from_config(
        webhook_url: Option<&str>,
        bearer_token: Option<SecretString>,
        propagation_wait: Duration,
        transport: Arc<dyn DnsHttpTransport>,
    ) -> Result<Self, AcmeError> {
        let resolved_url = resolve_non_empty_param_or_env(
            webhook_url,
            "NGINORA_ACME_WEBHOOK_URL",
            "webhook",
            "webhook_url",
        )?;
        let normalized_token = bearer_token.filter(|tok| !tok.expose().trim().is_empty());
        Self::try_new(resolved_url, normalized_token, propagation_wait, transport)
    }

    /// Validated constructor enforcing `https://`, SSRF host policy, and redirect-disabled transport (`NGN-SEC-040`).
    pub fn try_new(
        endpoint_url: impl Into<String>,
        bearer_token: Option<SecretString>,
        propagation_wait: Duration,
        transport: Arc<dyn DnsHttpTransport>,
    ) -> Result<Self, AcmeError> {
        let raw = endpoint_url.into();
        verify_transport_policy("webhook", transport.as_ref(), &raw)?;
        let validated_url = validate_dns_provider_https_url(&raw)?;
        Ok(Self {
            endpoint_url: validated_url,
            bearer_token,
            propagation_wait,
            transport,
        })
    }

    /// Constructs a [`WebhookDnsProvider`] (prefer [`Self::try_new`] to fail fast on invalid URLs;
    /// runtime dispatch always enforces the exact same `https://` + SSRF + redirect checks).
    #[must_use]
    pub fn new(
        endpoint_url: impl Into<String>,
        bearer_token: Option<SecretString>,
        propagation_wait: Duration,
        transport: Arc<dyn DnsHttpTransport>,
    ) -> Self {
        Self {
            endpoint_url: endpoint_url.into(),
            bearer_token,
            propagation_wait,
            transport,
        }
    }

    async fn dispatch(
        &self,
        action: &str,
        record_fqdn: &str,
        txt_value: &str,
    ) -> Result<(), AcmeError> {
        verify_transport_policy("webhook", self.transport.as_ref(), &self.endpoint_url)?;
        let clean_fqdn = validate_acme_record_fqdn(record_fqdn)?;
        validate_dns01_txt_value("webhook", txt_value)?;

        let payload = WebhookDnsPayload {
            action: action.to_owned(),
            fqdn: clean_fqdn,
            value: txt_value.to_owned(),
            ttl: 60,
        };
        let body = serde_json::to_string(&payload)?;
        let req = DnsHttpRequest {
            method: "POST".to_owned(),
            url: self.endpoint_url.clone(),
            bearer_token: self.bearer_token.clone(),
            headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
            body: Some(body),
            follow_redirects: false,
        };
        let rsp = self.transport.execute(req).await?;
        if !rsp.is_success() {
            return Err(AcmeError::DnsProvider {
                provider: "webhook".to_owned(),
                message: format!("webhook `{action}` failed with HTTP status {}", rsp.status),
            });
        }
        Ok(())
    }
}

impl Dns01Provider for WebhookDnsProvider {
    fn provider_name(&self) -> &str {
        "webhook"
    }

    fn present_txt_record<'a>(
        &'a self,
        record_fqdn: &'a str,
        txt_value: &'a str,
    ) -> BoxFuture<'a, Result<(), AcmeError>> {
        Box::pin(async move { self.dispatch("present", record_fqdn, txt_value).await })
    }

    fn cleanup_txt_record<'a>(
        &'a self,
        record_fqdn: &'a str,
        txt_value: &'a str,
    ) -> BoxFuture<'a, Result<(), AcmeError>> {
        Box::pin(async move { self.dispatch("cleanup", record_fqdn, txt_value).await })
    }

    fn propagation_delay(&self) -> Duration {
        self.propagation_wait
    }
}

// ============================================================================
// 2. Cloudflare v4 API DNS-01 Provider
// ============================================================================

/// Built-in Cloudflare v4 REST API DNS-01 provider (`cloudflare`).
pub struct CloudflareDnsProvider {
    api_base_url: String,
    zone_id: String,
    api_token: SecretString,
    propagation_wait: Duration,
    transport: Arc<dyn DnsHttpTransport>,
    /// Tracks created record IDs keyed by `(fqdn, txt_value)` for clean deletion.
    record_ids: Arc<ArcSwap<HashMap<(String, String), String>>>,
}

impl fmt::Debug for CloudflareDnsProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CloudflareDnsProvider")
            .field("api_base_url", &self.api_base_url)
            .field("zone_id", &self.zone_id)
            .field("api_token", &self.api_token)
            .field("propagation_wait", &self.propagation_wait)
            .finish()
    }
}

#[derive(Serialize)]
struct CloudflareCreateTxt<'a> {
    r#type: &'static str,
    name: &'a str,
    content: &'a str,
    ttl: u32,
}

#[derive(Deserialize)]
struct CloudflareCreateResponse {
    success: bool,
    result: Option<CloudflareRecordResult>,
}

#[derive(Deserialize)]
struct CloudflareRecordResult {
    id: String,
}

impl CloudflareDnsProvider {
    /// Validated constructor resolving `zone_id` from an explicit argument or the
    /// `NGINORA_ACME_CLOUDFLARE_ZONE_ID` environment variable.
    pub fn try_from_config(
        zone_id: Option<&str>,
        api_token: SecretString,
        propagation_wait: Duration,
        transport: Arc<dyn DnsHttpTransport>,
    ) -> Result<Self, AcmeError> {
        let resolved_zone = resolve_non_empty_param_or_env(
            zone_id,
            "NGINORA_ACME_CLOUDFLARE_ZONE_ID",
            "cloudflare",
            "zone_id",
        )?;
        Self::try_new(resolved_zone, api_token, propagation_wait, transport)
    }

    /// Validated constructor checking `zone_id` (`[A-Za-z0-9_-]+`) and redirect-disabled HTTPS transport (`NGN-SEC-040`, `NGN-SEC-062`).
    pub fn try_new(
        zone_id: impl Into<String>,
        api_token: SecretString,
        propagation_wait: Duration,
        transport: Arc<dyn DnsHttpTransport>,
    ) -> Result<Self, AcmeError> {
        let zid = zone_id.into();
        validate_dns_provider_id("cloudflare", "zone_id", &zid)?;
        let api_base_url = "https://api.cloudflare.com/client/v4".to_owned();
        verify_transport_policy("cloudflare", transport.as_ref(), &api_base_url)?;
        Ok(Self {
            api_base_url,
            zone_id: zid,
            api_token,
            propagation_wait,
            transport,
            record_ids: Arc::new(ArcSwap::from_pointee(HashMap::new())),
        })
    }

    /// Creates a Cloudflare DNS-01 provider targeting `zone_id` with a redacted `api_token`.
    #[must_use]
    pub fn new(
        zone_id: impl Into<String>,
        api_token: SecretString,
        propagation_wait: Duration,
        transport: Arc<dyn DnsHttpTransport>,
    ) -> Self {
        Self {
            api_base_url: "https://api.cloudflare.com/client/v4".to_owned(),
            zone_id: zone_id.into(),
            api_token,
            propagation_wait,
            transport,
            record_ids: Arc::new(ArcSwap::from_pointee(HashMap::new())),
        }
    }

    /// Validated override for the Cloudflare API base URL (`https://` + SSRF check, `NGN-SEC-040`).
    pub fn try_with_api_base_url(mut self, base_url: impl Into<String>) -> Result<Self, AcmeError> {
        let candidate = base_url.into().trim_end_matches('/').to_owned();
        let validated = validate_dns_provider_https_url(&candidate)?;
        self.api_base_url = validated;
        Ok(self)
    }

    /// Overrides the Cloudflare API base URL (validated at request dispatch time).
    #[must_use]
    pub fn with_api_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.api_base_url = base_url.into().trim_end_matches('/').to_owned();
        self
    }
}

impl Dns01Provider for CloudflareDnsProvider {
    fn provider_name(&self) -> &str {
        "cloudflare"
    }

    fn present_txt_record<'a>(
        &'a self,
        record_fqdn: &'a str,
        txt_value: &'a str,
    ) -> BoxFuture<'a, Result<(), AcmeError>> {
        Box::pin(async move {
            verify_transport_policy("cloudflare", self.transport.as_ref(), &self.api_base_url)?;
            validate_dns_provider_id("cloudflare", "zone_id", &self.zone_id)?;
            let clean_fqdn = validate_acme_record_fqdn(record_fqdn)?;
            validate_dns01_txt_value("cloudflare", txt_value)?;

            let payload = CloudflareCreateTxt {
                r#type: "TXT",
                name: &clean_fqdn,
                content: txt_value,
                ttl: 60,
            };
            let req = DnsHttpRequest {
                method: "POST".to_owned(),
                url: format!("{}/zones/{}/dns_records", self.api_base_url, self.zone_id),
                bearer_token: Some(self.api_token.clone()),
                headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
                body: Some(serde_json::to_string(&payload)?),
                follow_redirects: false,
            };
            let rsp = self.transport.execute(req).await?;
            if !rsp.is_success() {
                return Err(AcmeError::DnsProvider {
                    provider: "cloudflare".to_owned(),
                    message: format!("create TXT failed with HTTP {}", rsp.status),
                });
            }
            let parsed: CloudflareCreateResponse = serde_json::from_str(&rsp.body)?;
            if !parsed.success {
                return Err(AcmeError::DnsProvider {
                    provider: "cloudflare".to_owned(),
                    message: "Cloudflare API returned `success: false`".to_owned(),
                });
            }
            if let Some(rec) = parsed.result {
                validate_dns_provider_id("cloudflare", "record_id", &rec.id)?;
                let key = (clean_fqdn, txt_value.to_owned());
                let rec_id = rec.id;
                self.record_ids.rcu(|cur| {
                    let mut next = (**cur).clone();
                    next.insert(key.clone(), rec_id.clone());
                    next
                });
            }
            Ok(())
        })
    }

    fn cleanup_txt_record<'a>(
        &'a self,
        record_fqdn: &'a str,
        txt_value: &'a str,
    ) -> BoxFuture<'a, Result<(), AcmeError>> {
        Box::pin(async move {
            verify_transport_policy("cloudflare", self.transport.as_ref(), &self.api_base_url)?;
            validate_dns_provider_id("cloudflare", "zone_id", &self.zone_id)?;
            let clean_fqdn = validate_acme_record_fqdn(record_fqdn)?;
            validate_dns01_txt_value("cloudflare", txt_value)?;

            let key = (clean_fqdn, txt_value.to_owned());
            let record_id = self.record_ids.load().get(&key).cloned();
            if let Some(id) = record_id {
                validate_dns_provider_id("cloudflare", "record_id", &id)?;
                let req = DnsHttpRequest {
                    method: "DELETE".to_owned(),
                    url: format!(
                        "{}/zones/{}/dns_records/{}",
                        self.api_base_url, self.zone_id, id
                    ),
                    bearer_token: Some(self.api_token.clone()),
                    headers: Vec::new(),
                    body: None,
                    follow_redirects: false,
                };
                let rsp = self.transport.execute(req).await?;
                if !rsp.is_success() && rsp.status != 404 {
                    return Err(AcmeError::DnsProvider {
                        provider: "cloudflare".to_owned(),
                        message: format!("delete TXT failed with HTTP {}", rsp.status),
                    });
                }
                self.record_ids.rcu(|cur| {
                    let mut next = (**cur).clone();
                    next.remove(&key);
                    next
                });
            }
            Ok(())
        })
    }

    fn propagation_delay(&self) -> Duration {
        self.propagation_wait
    }
}

// ============================================================================
// 3. AWS Route53 ChangeResourceRecordSets DNS-01 Provider (SigV4)
// ============================================================================

/// Default AWS region for global Route53 API requests.
const DEFAULT_ROUTE53_REGION: &str = "us-east-1";

/// AWS SigV4 service name for Route53.
const ROUTE53_SERVICE_NAME: &str = "route53";

/// Parsed AWS SigV4 credentials (`ACCESS_KEY_ID:SECRET_ACCESS_KEY[:SESSION_TOKEN]`).
#[derive(Clone, PartialEq, Eq)]
pub struct AwsSigV4Credentials {
    /// AWS Access Key ID (e.g. `AKIA...`).
    pub access_key_id: String,
    /// AWS Secret Access Key (redacted in `Debug` output).
    pub secret_access_key: SecretString,
    /// Optional STS temporary session token (`x-amz-security-token`, redacted).
    pub session_token: Option<SecretString>,
}

impl fmt::Debug for AwsSigV4Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsSigV4Credentials")
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &self.secret_access_key)
            .field("session_token", &self.session_token)
            .finish()
    }
}

impl AwsSigV4Credentials {
    /// Parses `ACCESS_KEY_ID:SECRET_ACCESS_KEY[:SESSION_TOKEN]` from a `dns_token` secret.
    ///
    /// Returns `Ok(None)` when `token` is empty/whitespace or does not contain `:` (caller may
    /// check environment variables or legacy token handling). Returns `Err` if `:` is present
    /// with malformed/empty key components.
    pub fn parse_from_token(token: &SecretString) -> Result<Option<Self>, AcmeError> {
        let raw = token.expose().trim();
        if raw.is_empty() || !raw.contains(':') {
            return Ok(None);
        }
        let parts: Vec<&str> = raw.split(':').collect();
        if parts.len() < 2 || parts.len() > 3 {
            return Err(AcmeError::DnsProvider {
                provider: "route53".to_owned(),
                message: "invalid Route53 SigV4 credential format; expected `ACCESS_KEY_ID:SECRET_ACCESS_KEY[:SESSION_TOKEN]`".to_owned(),
            });
        }
        let access_key_id = parts.first().copied().unwrap_or("").trim();
        let secret_access_key = parts.get(1).copied().unwrap_or("").trim();
        if access_key_id.is_empty() || secret_access_key.is_empty() {
            return Err(AcmeError::DnsProvider {
                provider: "route53".to_owned(),
                message: "Route53 SigV4 `ACCESS_KEY_ID` and `SECRET_ACCESS_KEY` must not be empty"
                    .to_owned(),
            });
        }
        if access_key_id
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(AcmeError::DnsProvider {
                provider: "route53".to_owned(),
                message:
                    "Route53 SigV4 `ACCESS_KEY_ID` contains invalid whitespace or control bytes"
                        .to_owned(),
            });
        }
        let session_token = parts
            .get(2)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(SecretString::new);

        Ok(Some(Self {
            access_key_id: access_key_id.to_owned(),
            secret_access_key: SecretString::new(secret_access_key),
            session_token,
        }))
    }

    /// Loads AWS credentials from `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, and optional
    /// `AWS_SESSION_TOKEN` environment variables.
    pub fn from_env() -> Result<Option<Self>, AcmeError> {
        Self::from_env_with(|key| std::env::var(key).ok())
    }

    /// Loads AWS credentials using a custom environment-lookup function (for deterministic tests).
    pub fn from_env_with<F>(mut get_env: F) -> Result<Option<Self>, AcmeError>
    where
        F: FnMut(&str) -> Option<String>,
    {
        let key_id = get_env("AWS_ACCESS_KEY_ID")
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty());
        let secret = get_env("AWS_SECRET_ACCESS_KEY")
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty());
        match (key_id, secret) {
            (Some(ak), Some(sk)) => {
                let session = get_env("AWS_SESSION_TOKEN")
                    .map(|v| v.trim().to_owned())
                    .filter(|v| !v.is_empty())
                    .map(SecretString::new);
                Ok(Some(Self {
                    access_key_id: ak,
                    secret_access_key: SecretString::new(sk),
                    session_token: session,
                }))
            }
            (None, None) => Ok(None),
            _ => Err(AcmeError::DnsProvider {
                provider: "route53".to_owned(),
                message: "both `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` must be set"
                    .to_owned(),
            }),
        }
    }
}

/// Output of AWS Signature Version 4 (`AWS4-HMAC-SHA256`) request signing.
#[derive(Clone, PartialEq, Eq)]
pub struct SignedSigV4Headers {
    /// AWS SigV4 canonical request string.
    pub canonical_request: String,
    /// AWS SigV4 string-to-sign.
    pub string_to_sign: String,
    /// Lowercase hex SHA-256 digest of the request body.
    pub payload_sha256_hex: String,
    /// ISO 8601 basic UTC timestamp (`YYYYMMDDTHHMMSSZ`).
    pub amz_date: String,
    /// Semicolon-separated sorted lowercase signed header names.
    pub signed_headers: String,
    /// Hex-encoded 64-char HMAC-SHA256 signature.
    pub signature: String,
    /// Complete `Authorization` header value (`AWS4-HMAC-SHA256 ...`).
    pub authorization: String,
    /// Outbound HTTP headers (`x-amz-date`, `x-amz-content-sha256`, optional
    /// `x-amz-security-token`, and `Authorization`).
    pub headers: Vec<(String, String)>,
}

impl fmt::Debug for SignedSigV4Headers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let safe_headers: Vec<(&str, &str)> = self
            .headers
            .iter()
            .map(|(k, v)| {
                if k.eq_ignore_ascii_case("x-amz-security-token")
                    || k.eq_ignore_ascii_case("authorization")
                {
                    (k.as_str(), "[REDACTED]")
                } else {
                    (k.as_str(), v.as_str())
                }
            })
            .collect();
        f.debug_struct("SignedSigV4Headers")
            .field("amz_date", &self.amz_date)
            .field("signed_headers", &self.signed_headers)
            .field("payload_sha256_hex", &self.payload_sha256_hex)
            .field("headers", &safe_headers)
            .finish()
    }
}

/// Formats a UTC timestamp in AWS SigV4 `x-amz-date` basic ISO 8601 format (`YYYYMMDDTHHMMSSZ`).
#[must_use]
pub fn format_aws_amz_date(dt: OffsetDateTime) -> String {
    let utc = dt.to_offset(UtcOffset::UTC);
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        utc.year(),
        u8::from(utc.month()),
        utc.day(),
        utc.hour(),
        utc.minute(),
        utc.second()
    )
}

/// AWS SigV4 scope and timestamp parameters for [`sign_aws_sigv4_request`].
#[derive(Debug, Clone, Copy)]
pub struct AwsSigV4SigningParams<'a> {
    /// AWS region (`"us-east-1"` for global Route53).
    pub region: &'a str,
    /// AWS service name (`"route53"`).
    pub service: &'a str,
    /// UTC timestamp in basic ISO 8601 format (`YYYYMMDDTHHMMSSZ`).
    pub amz_date: &'a str,
    /// Whether to include and sign `x-amz-content-sha256` (`true` for Route53).
    pub include_content_sha256: bool,
}

/// Signs an HTTP request using AWS Signature Version 4 (`AWS4-HMAC-SHA256`).
///
/// Includes `host`, `x-amz-date`, `x-amz-content-sha256` (when `params.include_content_sha256` is
/// `true`), optional `x-amz-security-token`, and any `extra_headers` in the canonical request.
pub fn sign_aws_sigv4_request(
    method: &str,
    url: &str,
    extra_headers: &[(&str, &str)],
    payload: &[u8],
    creds: &AwsSigV4Credentials,
    params: AwsSigV4SigningParams<'_>,
) -> Result<SignedSigV4Headers, AcmeError> {
    let AwsSigV4SigningParams {
        region,
        service,
        amz_date,
        include_content_sha256,
    } = params;
    if amz_date.len() != 16 || amz_date.as_bytes().get(8) != Some(&b'T') || !amz_date.ends_with('Z')
    {
        return Err(AcmeError::DnsProvider {
            provider: "route53".to_owned(),
            message: format!("invalid AWS `x-amz-date` timestamp `{amz_date}`"),
        });
    }
    let date_stamp = amz_date.get(..8).ok_or_else(|| AcmeError::DnsProvider {
        provider: "route53".to_owned(),
        message: "truncated AWS `x-amz-date`".to_owned(),
    })?;
    if !date_stamp.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AcmeError::DnsProvider {
            provider: "route53".to_owned(),
            message: format!("invalid date component in `x-amz-date`: `{amz_date}`"),
        });
    }

    let (host, raw_path, raw_query) = parse_sigv4_url_parts(url)?;
    let canonical_uri = canonicalize_sigv4_uri(raw_path);
    let canonical_query = canonicalize_sigv4_query(raw_query)?;
    let payload_sha256_hex = hex::encode(sha256_pure(payload));

    let mut header_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    header_map
        .entry("host".to_owned())
        .or_default()
        .push(host.to_ascii_lowercase());
    header_map
        .entry("x-amz-date".to_owned())
        .or_default()
        .push(amz_date.to_owned());
    if include_content_sha256 {
        header_map
            .entry("x-amz-content-sha256".to_owned())
            .or_default()
            .push(payload_sha256_hex.clone());
    }
    if let Some(token) = &creds.session_token {
        header_map
            .entry("x-amz-security-token".to_owned())
            .or_default()
            .push(normalize_sigv4_header_value(token.expose()));
    }
    for &(raw_name, raw_val) in extra_headers {
        let name = raw_name.trim().to_ascii_lowercase();
        if name.is_empty()
            || name == "authorization"
            || name == "host"
            || name == "x-amz-date"
            || name == "x-amz-content-sha256"
            || name == "x-amz-security-token"
        {
            continue;
        }
        header_map
            .entry(name)
            .or_default()
            .push(normalize_sigv4_header_value(raw_val));
    }

    let mut canonical_headers = String::new();
    let mut signed_header_names = Vec::with_capacity(header_map.len());
    for (name, vals) in &header_map {
        canonical_headers.push_str(name);
        canonical_headers.push(':');
        canonical_headers.push_str(&vals.join(","));
        canonical_headers.push('\n');
        signed_header_names.push(name.as_str());
    }
    let signed_headers = signed_header_names.join(";");

    let method_upper = method.trim().to_ascii_uppercase();
    let canonical_request = format!(
        "{method_upper}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_sha256_hex}"
    );
    let hashed_canonical_request = hex::encode(sha256_pure(canonical_request.as_bytes()));
    let credential_scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let string_to_sign =
        format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{hashed_canonical_request}");

    let k_secret = Zeroizing::new(format!("AWS4{}", creds.secret_access_key.expose()));
    let k_date = hmac_sha256_raw(k_secret.as_bytes(), date_stamp.as_bytes())?;
    let k_region = hmac_sha256_raw(k_date.as_slice(), region.as_bytes())?;
    let k_service = hmac_sha256_raw(k_region.as_slice(), service.as_bytes())?;
    let k_signing = hmac_sha256_raw(k_service.as_slice(), b"aws4_request")?;
    let sig_bytes = hmac_sha256_raw(k_signing.as_slice(), string_to_sign.as_bytes())?;
    let signature = hex::encode(sig_bytes.as_slice());

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
        creds.access_key_id, credential_scope, signed_headers, signature
    );

    let mut headers = Vec::with_capacity(4);
    headers.push(("x-amz-date".to_owned(), amz_date.to_owned()));
    if include_content_sha256 {
        headers.push((
            "x-amz-content-sha256".to_owned(),
            payload_sha256_hex.clone(),
        ));
    }
    if let Some(token) = &creds.session_token {
        headers.push(("x-amz-security-token".to_owned(), token.expose().to_owned()));
    }
    headers.push(("Authorization".to_owned(), authorization.clone()));

    Ok(SignedSigV4Headers {
        canonical_request,
        string_to_sign,
        payload_sha256_hex,
        amz_date: amz_date.to_owned(),
        signed_headers,
        signature,
        authorization,
        headers,
    })
}

fn hmac_sha256_raw(key: &[u8], data: &[u8]) -> Result<Zeroizing<[u8; 32]>, AcmeError> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|err| AcmeError::DnsProvider {
        provider: "route53".to_owned(),
        message: format!("HMAC-SHA256 key initialization failed: {err}"),
    })?;
    mac.update(data);
    Ok(Zeroizing::new(mac.finalize().into_bytes().into()))
}

fn parse_sigv4_url_parts(url: &str) -> Result<(&str, &str, &str), AcmeError> {
    let after_scheme = if let Some((_, rest)) = url.split_once("://") {
        rest
    } else {
        return Err(AcmeError::DnsProvider {
            provider: "route53".to_owned(),
            message: "Route53 URL must include scheme (`https://`)".to_owned(),
        });
    };
    let without_frag = after_scheme
        .split_once('#')
        .map_or(after_scheme, |(base, _)| base);
    let (authority, path_and_query) = match without_frag.find(['/', '?']) {
        Some(idx) => (
            without_frag.get(..idx).unwrap_or(""),
            without_frag.get(idx..).unwrap_or(""),
        ),
        None => (without_frag, ""),
    };
    if authority.is_empty() {
        return Err(AcmeError::DnsProvider {
            provider: "route53".to_owned(),
            message: "Route53 URL is missing host authority".to_owned(),
        });
    }
    let (raw_path, raw_query) = match path_and_query.split_once('?') {
        Some((p, q)) => (p, q),
        None => (path_and_query, ""),
    };
    Ok((authority, raw_path, raw_query))
}

fn canonicalize_sigv4_uri(raw_path: &str) -> String {
    if raw_path.is_empty() || raw_path == "/" {
        return "/".to_owned();
    }
    let has_trailing_slash = raw_path.ends_with('/');
    let mut segments: Vec<&str> = Vec::new();
    for seg in raw_path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                let _ = segments.pop();
            }
            other => segments.push(other),
        }
    }
    if segments.is_empty() {
        return "/".to_owned();
    }
    let mut out = String::with_capacity(raw_path.len() + 8);
    for seg in segments {
        out.push('/');
        // Decode existing %XX first if any so we don't double-encode valid unreserved characters.
        let decoded = percent_decode_bytes(seg);
        aws_uri_encode_bytes(&decoded, &mut out);
    }
    if has_trailing_slash {
        out.push('/');
    }
    out
}

fn canonicalize_sigv4_query(raw_query: &str) -> Result<String, AcmeError> {
    if raw_query.is_empty() {
        return Ok(String::new());
    }
    let mut pairs: Vec<(String, String)> = Vec::new();
    for part in raw_query.split('&') {
        if part.is_empty() {
            continue;
        }
        let (raw_k, raw_v) = match part.split_once('=') {
            Some((k, v)) => (k, v),
            None => (part, ""),
        };
        let mut enc_k = String::with_capacity(raw_k.len());
        aws_uri_encode_bytes(&percent_decode_bytes(raw_k), &mut enc_k);
        let mut enc_v = String::with_capacity(raw_v.len());
        aws_uri_encode_bytes(&percent_decode_bytes(raw_v), &mut enc_v);
        pairs.push((enc_k, enc_v));
    }
    pairs.sort();
    let encoded: Vec<String> = pairs.into_iter().map(|(k, v)| format!("{k}={v}")).collect();
    Ok(encoded.join("&"))
}

fn percent_decode_bytes(input: &str) -> Vec<u8> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let cur = bytes.get(i).copied().unwrap_or(0);
        if cur == b'%'
            && let (Some(&h1), Some(&h2)) = (bytes.get(i + 1), bytes.get(i + 2))
            && let (Some(n1), Some(n2)) = (hex_nibble(h1), hex_nibble(h2))
        {
            out.push((n1 << 4) | n2);
            i += 3;
            continue;
        }
        out.push(cur);
        i += 1;
    }
    out
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn aws_uri_encode_bytes(bytes: &[u8], out: &mut String) {
    const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            let hi = usize::from(b >> 4);
            let lo = usize::from(b & 0x0F);
            out.push(char::from(HEX_UPPER.get(hi).copied().unwrap_or(b'0')));
            out.push(char::from(HEX_UPPER.get(lo).copied().unwrap_or(b'0')));
        }
    }
}

fn normalize_sigv4_header_value(raw: &str) -> String {
    let trimmed = raw.trim();
    let mut out = String::with_capacity(trimmed.len());
    let mut in_quotes = false;
    let mut pending_space = false;
    let mut prev_escape = false;
    for ch in trimmed.chars() {
        if ch == '"' && !prev_escape {
            if pending_space {
                out.push(' ');
                pending_space = false;
            }
            in_quotes = !in_quotes;
            out.push(ch);
            prev_escape = false;
            continue;
        }
        prev_escape = in_quotes && ch == '\\' && !prev_escape;
        if !in_quotes && ch.is_ascii_whitespace() {
            pending_space = true;
        } else {
            if pending_space {
                out.push(' ');
                pending_space = false;
            }
            out.push(ch);
        }
    }
    out
}

fn resolve_non_empty_param_or_env(
    explicit: Option<&str>,
    env_var: &str,
    provider: &str,
    field_name: &str,
) -> Result<String, AcmeError> {
    resolve_non_empty_param_or_env_with(explicit, env_var, provider, field_name, |k| {
        std::env::var(k).ok()
    })
}

fn resolve_non_empty_param_or_env_with<F>(
    explicit: Option<&str>,
    env_var: &str,
    provider: &str,
    field_name: &str,
    mut get_env: F,
) -> Result<String, AcmeError>
where
    F: FnMut(&str) -> Option<String>,
{
    if let Some(val) = explicit {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_owned());
        }
    }
    if let Some(env_val) = get_env(env_var) {
        let trimmed = env_val.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_owned());
        }
    }
    Err(AcmeError::Config(format!(
        "DNS-01 provider `{provider}` requires `{field_name}` or `{env_var}` environment variable"
    )))
}

/// Optional explicit configuration overrides for constructing built-in [`Dns01Provider`]s
/// (`cloudflare`, `route53`, `webhook`) without relying solely on environment variables.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Dns01ProviderConfig {
    /// Explicit DNS zone ID (`cloudflare` / `route53`); falls back to `AcmeConfig.dns_zone_id`,
    /// then `NGINORA_ACME_CLOUDFLARE_ZONE_ID` or `NGINORA_ACME_ROUTE53_ZONE_ID`.
    pub zone_id: Option<String>,
    /// Explicit webhook endpoint URL (`webhook`); falls back to `AcmeConfig.dns_webhook_url`,
    /// then `NGINORA_ACME_WEBHOOK_URL`.
    pub webhook_url: Option<String>,
    /// Propagation wait duration after presenting a TXT record (defaults to `5s`).
    pub propagation_wait: Option<Duration>,
}

impl Dns01ProviderConfig {
    /// Extracts `dns_zone_id` and `dns_webhook_url` from an [`nginora_config::AcmeConfig`].
    #[must_use]
    pub fn from_acme_config(config: &nginora_config::AcmeConfig) -> Self {
        Self {
            zone_id: config.dns_zone_id.clone(),
            webhook_url: config.dns_webhook_url.clone(),
            propagation_wait: None,
        }
    }

    /// Returns a merged [`Dns01ProviderConfig`] preferring non-empty overrides in `self` and
    /// falling back to `config.dns_zone_id` / `config.dns_webhook_url`.
    #[must_use]
    pub fn with_acme_config_fallback(&self, config: &nginora_config::AcmeConfig) -> Self {
        let zone_id = self
            .zone_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| config.dns_zone_id.clone());
        let webhook_url = self
            .webhook_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| config.dns_webhook_url.clone());
        Self {
            zone_id,
            webhook_url,
            propagation_wait: self.propagation_wait,
        }
    }
}

/// Builds a built-in [`Dns01Provider`] (`cloudflare`, `route53`, or `webhook`) from explicit
/// configuration and `dns_token`, falling back to environment variables where omitted.
pub fn build_dns01_provider(
    provider_name: &str,
    dns_token: Option<&SecretString>,
    provider_config: &Dns01ProviderConfig,
    transport: Arc<dyn DnsHttpTransport>,
) -> Result<Arc<dyn Dns01Provider>, AcmeError> {
    build_dns01_provider_with_env(
        provider_name,
        dns_token,
        provider_config,
        transport,
        |key| std::env::var(key).ok(),
    )
}

/// Builds a built-in [`Dns01Provider`] using a custom environment-lookup function (useful for
/// deterministic unit tests without mutating process-wide environment variables).
pub fn build_dns01_provider_with_env<F>(
    provider_name: &str,
    dns_token: Option<&SecretString>,
    provider_config: &Dns01ProviderConfig,
    transport: Arc<dyn DnsHttpTransport>,
    mut get_env: F,
) -> Result<Arc<dyn Dns01Provider>, AcmeError>
where
    F: FnMut(&str) -> Option<String>,
{
    let wait = provider_config
        .propagation_wait
        .unwrap_or_else(|| Duration::from_secs(5));
    match provider_name.trim().to_ascii_lowercase().as_str() {
        "cloudflare" => {
            let token = dns_token
                .filter(|t| !t.expose().trim().is_empty())
                .cloned()
                .ok_or_else(|| {
                    AcmeError::Config(
                        "DNS-01 provider `cloudflare` requires `dns_token`".to_owned(),
                    )
                })?;
            let zone_id = resolve_non_empty_param_or_env_with(
                provider_config.zone_id.as_deref(),
                "NGINORA_ACME_CLOUDFLARE_ZONE_ID",
                "cloudflare",
                "zone_id",
                get_env,
            )?;
            let provider = CloudflareDnsProvider::try_new(zone_id, token, wait, transport)?;
            Ok(Arc::new(provider))
        }
        "route53" => {
            let zone_id = resolve_non_empty_param_or_env_with(
                provider_config.zone_id.as_deref(),
                "NGINORA_ACME_ROUTE53_ZONE_ID",
                "route53",
                "zone_id",
                &mut get_env,
            )?;
            let resolved_token = match dns_token.filter(|t| !t.expose().trim().is_empty()) {
                Some(tok) => tok.clone(),
                None => {
                    let creds = AwsSigV4Credentials::from_env_with(&mut get_env)?
                        .ok_or_else(|| {
                            AcmeError::DnsProvider {
                                provider: "route53".to_owned(),
                                message: "missing Route53 credentials (`ACCESS_KEY_ID:SECRET_ACCESS_KEY[:SESSION_TOKEN]` or `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`)".to_owned(),
                            }
                        })?;
                    let formatted = match &creds.session_token {
                        Some(st) => format!(
                            "{}:{}:{}",
                            creds.access_key_id,
                            creds.secret_access_key.expose(),
                            st.expose()
                        ),
                        None => format!(
                            "{}:{}",
                            creds.access_key_id,
                            creds.secret_access_key.expose()
                        ),
                    };
                    SecretString::new(formatted)
                }
            };
            let provider = Route53DnsProvider::try_new(zone_id, resolved_token, wait, transport)?;
            Ok(Arc::new(provider))
        }
        "webhook" => {
            let webhook_url = resolve_non_empty_param_or_env_with(
                provider_config.webhook_url.as_deref(),
                "NGINORA_ACME_WEBHOOK_URL",
                "webhook",
                "webhook_url",
                get_env,
            )?;
            let normalized_token = dns_token.filter(|t| !t.expose().trim().is_empty()).cloned();
            let provider =
                WebhookDnsProvider::try_new(webhook_url, normalized_token, wait, transport)?;
            Ok(Arc::new(provider))
        }
        other => Err(AcmeError::Config(format!(
            "unsupported DNS-01 provider `{other}`"
        ))),
    }
}

enum Route53AuthMode {
    SigV4(AwsSigV4Credentials),
    LegacyBearer(SecretString),
}

/// Built-in AWS Route53 DNS-01 provider (`route53`) supporting AWS SigV4 (`AWS4-HMAC-SHA256`).
pub struct Route53DnsProvider {
    endpoint_base_url: String,
    hosted_zone_id: String,
    region: String,
    auth_token: SecretString,
    propagation_wait: Duration,
    transport: Arc<dyn DnsHttpTransport>,
}

impl fmt::Debug for Route53DnsProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Route53DnsProvider")
            .field("endpoint_base_url", &self.endpoint_base_url)
            .field("hosted_zone_id", &self.hosted_zone_id)
            .field("region", &self.region)
            .field("auth_token", &self.auth_token)
            .field("propagation_wait", &self.propagation_wait)
            .finish()
    }
}

impl Route53DnsProvider {
    /// Validated constructor resolving `zone_id` from an explicit argument or the
    /// `NGINORA_ACME_ROUTE53_ZONE_ID` environment variable, and `dns_token`
    /// (`ACCESS_KEY_ID:SECRET_ACCESS_KEY[:SESSION_TOKEN]`) or `AWS_ACCESS_KEY_ID` /
    /// `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN` env vars.
    pub fn try_from_config(
        zone_id: Option<&str>,
        dns_token: Option<SecretString>,
        propagation_wait: Duration,
        transport: Arc<dyn DnsHttpTransport>,
    ) -> Result<Self, AcmeError> {
        let resolved_zone = resolve_non_empty_param_or_env(
            zone_id,
            "NGINORA_ACME_ROUTE53_ZONE_ID",
            "route53",
            "zone_id",
        )?;
        let token = dns_token.unwrap_or_else(|| SecretString::new(""));
        Self::try_new(resolved_zone, token, propagation_wait, transport)
    }

    /// Validated constructor checking `hosted_zone_id` (`[A-Za-z0-9_-]+`) and redirect-disabled HTTPS transport (`NGN-SEC-040`, `NGN-SEC-062`).
    pub fn try_new(
        hosted_zone_id: impl Into<String>,
        auth_token: SecretString,
        propagation_wait: Duration,
        transport: Arc<dyn DnsHttpTransport>,
    ) -> Result<Self, AcmeError> {
        let hz = hosted_zone_id.into();
        validate_dns_provider_id("route53", "hosted_zone_id", &hz)?;
        let endpoint_base_url = "https://route53.amazonaws.com/2013-04-01".to_owned();
        verify_transport_policy("route53", transport.as_ref(), &endpoint_base_url)?;
        Ok(Self {
            endpoint_base_url,
            hosted_zone_id: hz,
            region: DEFAULT_ROUTE53_REGION.to_owned(),
            auth_token,
            propagation_wait,
            transport,
        })
    }

    /// Creates a Route53 DNS-01 provider for `hosted_zone_id`.
    #[must_use]
    pub fn new(
        hosted_zone_id: impl Into<String>,
        auth_token: SecretString,
        propagation_wait: Duration,
        transport: Arc<dyn DnsHttpTransport>,
    ) -> Self {
        Self {
            endpoint_base_url: "https://route53.amazonaws.com/2013-04-01".to_owned(),
            hosted_zone_id: hosted_zone_id.into(),
            region: DEFAULT_ROUTE53_REGION.to_owned(),
            auth_token,
            propagation_wait,
            transport,
        }
    }

    /// Overrides the AWS SigV4 signing region (defaults to `"us-east-1"`).
    #[must_use]
    pub fn with_region(mut self, region: impl Into<String>) -> Self {
        self.region = region.into();
        self
    }

    /// Validated override for the Route53 API endpoint URL (`https://` + SSRF check, `NGN-SEC-040`).
    pub fn try_with_endpoint_base_url(mut self, url: impl Into<String>) -> Result<Self, AcmeError> {
        let candidate = url.into().trim_end_matches('/').to_owned();
        let validated = validate_dns_provider_https_url(&candidate)?;
        self.endpoint_base_url = validated;
        Ok(self)
    }

    /// Overrides the Route53 API endpoint URL (validated at request dispatch time).
    #[must_use]
    pub fn with_endpoint_base_url(mut self, url: impl Into<String>) -> Self {
        self.endpoint_base_url = url.into().trim_end_matches('/').to_owned();
        self
    }

    fn resolve_auth_mode(&self) -> Result<Route53AuthMode, AcmeError> {
        if let Some(creds) = AwsSigV4Credentials::parse_from_token(&self.auth_token)? {
            return Ok(Route53AuthMode::SigV4(creds));
        }
        if let Some(env_creds) = AwsSigV4Credentials::from_env()? {
            return Ok(Route53AuthMode::SigV4(env_creds));
        }
        if !self.auth_token.expose().trim().is_empty() {
            return Ok(Route53AuthMode::LegacyBearer(self.auth_token.clone()));
        }
        Err(AcmeError::DnsProvider {
            provider: "route53".to_owned(),
            message: "missing Route53 credentials (`ACCESS_KEY_ID:SECRET_ACCESS_KEY[:SESSION_TOKEN]` or `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`)".to_owned(),
        })
    }

    /// Builds a signed (or legacy-authenticated) Route53 [`DnsHttpRequest`] using `amz_date`.
    pub fn build_signed_request(
        &self,
        method: &str,
        url: String,
        extra_headers: &[(&str, &str)],
        body: Option<String>,
        amz_date: &str,
    ) -> Result<DnsHttpRequest, AcmeError> {
        let payload_bytes = body.as_deref().unwrap_or("").as_bytes();
        match self.resolve_auth_mode()? {
            Route53AuthMode::SigV4(creds) => {
                let signed = sign_aws_sigv4_request(
                    method,
                    &url,
                    extra_headers,
                    payload_bytes,
                    &creds,
                    AwsSigV4SigningParams {
                        region: &self.region,
                        service: ROUTE53_SERVICE_NAME,
                        amz_date,
                        include_content_sha256: true,
                    },
                )?;
                let mut headers: Vec<(String, String)> = extra_headers
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                    .collect();
                headers.extend(signed.headers);
                Ok(DnsHttpRequest {
                    method: method.to_owned(),
                    url,
                    bearer_token: None,
                    headers,
                    body,
                    follow_redirects: false,
                })
            }
            Route53AuthMode::LegacyBearer(tok) => Ok(DnsHttpRequest {
                method: method.to_owned(),
                url,
                bearer_token: Some(tok),
                headers: extra_headers
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                    .collect(),
                body,
                follow_redirects: false,
            }),
        }
    }

    /// Lists TXT resource record sets for `record_fqdn` via signed `GET /2013-04-01/hostedzone/{zone_id}/rrset`.
    pub async fn list_txt_records(&self, record_fqdn: &str) -> Result<DnsHttpResponse, AcmeError> {
        verify_transport_policy("route53", self.transport.as_ref(), &self.endpoint_base_url)?;
        validate_dns_provider_id("route53", "hosted_zone_id", &self.hosted_zone_id)?;
        let clean_fqdn = validate_acme_record_fqdn(record_fqdn)?;
        let url = format!(
            "{}/hostedzone/{}/rrset?name={clean_fqdn}.&type=TXT",
            self.endpoint_base_url, self.hosted_zone_id
        );
        let amz_date = format_aws_amz_date(OffsetDateTime::now_utc());
        let req = self.build_signed_request("GET", url, &[], None, &amz_date)?;
        let rsp = self.transport.execute(req).await?;
        if !rsp.is_success() {
            return Err(AcmeError::DnsProvider {
                provider: "route53".to_owned(),
                message: format!("Route53 `GET rrset` failed with HTTP {}", rsp.status),
            });
        }
        Ok(rsp)
    }

    async fn change_batch(
        &self,
        action: &str,
        record_fqdn: &str,
        txt_value: &str,
    ) -> Result<(), AcmeError> {
        verify_transport_policy("route53", self.transport.as_ref(), &self.endpoint_base_url)?;
        validate_dns_provider_id("route53", "hosted_zone_id", &self.hosted_zone_id)?;
        let clean_fqdn = validate_acme_record_fqdn(record_fqdn)?;
        validate_dns01_txt_value("route53", txt_value)?;

        let safe_action = escape_xml_text(action);
        let safe_fqdn = escape_xml_text(&clean_fqdn);
        let safe_txt = escape_xml_text(txt_value);

        let xml_body = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
             <ChangeResourceRecordSetsRequest xmlns=\"https://route53.amazonaws.com/doc/2013-04-01/\">\
             <ChangeBatch><Changes><Change><Action>{safe_action}</Action>\
             <ResourceRecordSet><Name>{safe_fqdn}.</Name><Type>TXT</Type><TTL>60</TTL>\
             <ResourceRecords><ResourceRecord><Value>\"{safe_txt}\"</Value></ResourceRecord></ResourceRecords>\
             </ResourceRecordSet></Change></Changes></ChangeBatch></ChangeResourceRecordSetsRequest>"
        );
        let url = format!(
            "{}/hostedzone/{}/rrset/",
            self.endpoint_base_url, self.hosted_zone_id
        );
        let amz_date = format_aws_amz_date(OffsetDateTime::now_utc());
        let req = self.build_signed_request(
            "POST",
            url,
            &[("Content-Type", "application/xml")],
            Some(xml_body),
            &amz_date,
        )?;
        let rsp = self.transport.execute(req).await?;
        if !rsp.is_success() {
            return Err(AcmeError::DnsProvider {
                provider: "route53".to_owned(),
                message: format!("Route53 `{action}` failed with HTTP {}", rsp.status),
            });
        }
        Ok(())
    }
}

impl Dns01Provider for Route53DnsProvider {
    fn provider_name(&self) -> &str {
        "route53"
    }

    fn present_txt_record<'a>(
        &'a self,
        record_fqdn: &'a str,
        txt_value: &'a str,
    ) -> BoxFuture<'a, Result<(), AcmeError>> {
        Box::pin(async move { self.change_batch("UPSERT", record_fqdn, txt_value).await })
    }

    fn cleanup_txt_record<'a>(
        &'a self,
        record_fqdn: &'a str,
        txt_value: &'a str,
    ) -> BoxFuture<'a, Result<(), AcmeError>> {
        Box::pin(async move { self.change_batch("DELETE", record_fqdn, txt_value).await })
    }

    fn propagation_delay(&self) -> Duration {
        self.propagation_wait
    }
}

// ============================================================================
// 4. Lock-Free In-Memory DNS-01 Provider (Offline Tests & Conformance Harness)
// ============================================================================

/// Lock-free in-memory DNS-01 TXT registry backed by [`ArcSwap`] for deterministic offline unit
/// tests and local ACME conformance testing without external network access.
#[derive(Clone, Debug, Default)]
pub struct InMemoryDns01Provider {
    records: Arc<ArcSwap<HashMap<String, Vec<String>>>>,
    propagation_wait: Duration,
}

impl InMemoryDns01Provider {
    /// Creates an empty [`InMemoryDns01Provider`] with zero propagation sleep by default.
    #[must_use]
    pub fn new() -> Self {
        Self {
            records: Arc::new(ArcSwap::from_pointee(HashMap::new())),
            propagation_wait: Duration::ZERO,
        }
    }

    /// Configures a custom simulated propagation delay.
    #[must_use]
    pub const fn with_propagation_delay(mut self, delay: Duration) -> Self {
        self.propagation_wait = delay;
        self
    }

    /// Returns all currently provisioned TXT values for `record_fqdn`.
    #[must_use]
    pub fn lookup_txt(&self, record_fqdn: &str) -> Vec<String> {
        let key = normalize_sni_domain(record_fqdn);
        self.records.load().get(&key).cloned().unwrap_or_default()
    }

    /// Returns the count of distinct FQDNs currently holding TXT records.
    #[must_use]
    pub fn active_fqdn_count(&self) -> usize {
        self.records.load().len()
    }
}

impl Dns01Provider for InMemoryDns01Provider {
    fn provider_name(&self) -> &str {
        "memory"
    }

    fn present_txt_record<'a>(
        &'a self,
        record_fqdn: &'a str,
        txt_value: &'a str,
    ) -> BoxFuture<'a, Result<(), AcmeError>> {
        Box::pin(async move {
            let key = validate_acme_record_fqdn(record_fqdn)?;
            validate_dns01_txt_value("memory", txt_value)?;
            let val = txt_value.to_owned();
            self.records.rcu(|cur| {
                let mut next = (**cur).clone();
                let list = next.entry(key.clone()).or_default();
                if !list.contains(&val) {
                    list.push(val.clone());
                }
                next
            });
            Ok(())
        })
    }

    fn cleanup_txt_record<'a>(
        &'a self,
        record_fqdn: &'a str,
        txt_value: &'a str,
    ) -> BoxFuture<'a, Result<(), AcmeError>> {
        Box::pin(async move {
            let key = validate_acme_record_fqdn(record_fqdn)?;
            validate_dns01_txt_value("memory", txt_value)?;
            let val = txt_value.to_owned();
            self.records.rcu(|cur| {
                let mut next = (**cur).clone();
                let remove_entry = if let Some(list) = next.get_mut(&key) {
                    list.retain(|item| item != &val);
                    list.is_empty()
                } else {
                    false
                };
                if remove_entry {
                    next.remove(&key);
                }
                next
            });
            Ok(())
        })
    }

    fn propagation_delay(&self) -> Duration {
        self.propagation_wait
    }
}
