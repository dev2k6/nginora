//! RFC 8555 ACME order execution client built on `instant-acme` (`>= 0.8`), plus an offline
//! challenge-verifying `MockAcmeCaClient` for deterministic unit and conformance tests.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use arc_swap::ArcSwap;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, ExternalAccountKey,
    HttpClient, Identifier, NewAccount, NewOrder, Order, OrderStatus, RetryPolicy,
};
use nginora_config::{AcmeChallenge, AcmeConfig, SecretString};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair,
    PKCS_ECDSA_P256_SHA256,
};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::challenge::{Alpn01ChallengeMap, Http01ChallengeMap};
use crate::dns::{
    BoxFuture, Dns01Provider, dns01_record_fqdn, extract_url_host_port, is_ssrf_denied_ip,
};
use crate::error::AcmeError;
use crate::storage::{CertPersistence, IssuedCertificate, current_unix_timestamp};
use crate::x509::{AcmeKeyType, extract_tls_alpn01_acme_identifier, generate_csr_async};

/// Pluggable ACME CA issuance backend used by [`crate::AcmeManager`] and [`crate::RenewalScheduler`].
pub trait AcmeOrderClient: Send + Sync + 'static {
    /// Executes an ACME order (account setup, challenge provisioning, CA validation, CSR
    /// finalization) for `domains` under `acme_config` and returns the newly issued certificate.
    fn issue_certificate<'a>(
        &'a self,
        acme_config: &'a AcmeConfig,
        domains: &'a [String],
    ) -> BoxFuture<'a, Result<IssuedCertificate, AcmeError>>;
}

/// External Account Binding (RFC 8555 §7.3.4) configuration (`kid` + base64url HMAC key)
/// required by CAs such as ZeroSSL or Google Trust Services during account creation.
#[derive(Clone, PartialEq, Eq)]
pub struct ExternalAccountBindingConfig {
    /// Key identifier (`kid`) provided by the ACME CA.
    pub kid: String,
    /// Base64url-encoded (with or without `=` padding) HMAC-SHA256 secret key.
    pub hmac_key_b64url: SecretString,
}

impl fmt::Debug for ExternalAccountBindingConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExternalAccountBindingConfig")
            .field("kid", &self.kid)
            .field("hmac_key_b64url", &self.hmac_key_b64url)
            .finish()
    }
}

impl ExternalAccountBindingConfig {
    /// Creates an [`ExternalAccountBindingConfig`] from `kid` and a base64url-encoded HMAC key.
    #[must_use]
    pub fn new(kid: impl Into<String>, hmac_key_b64url: SecretString) -> Self {
        Self {
            kid: kid.into(),
            hmac_key_b64url,
        }
    }

    /// Extracts EAB credentials from [`AcmeConfig`] (`eab_kid` and `eab_hmac_key`) if configured.
    pub fn from_acme_config(config: &AcmeConfig) -> Result<Option<Self>, AcmeError> {
        let kid = config
            .eab_kid
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(ToOwned::to_owned);
        let hmac_key = config
            .eab_hmac_key
            .as_ref()
            .filter(|v| !v.expose().trim().is_empty())
            .cloned();
        match (kid, hmac_key) {
            (Some(k), Some(secret)) => Ok(Some(Self {
                kid: k,
                hmac_key_b64url: secret,
            })),
            (None, None) => Ok(None),
            _ => Err(AcmeError::Config(
                "both `eab_kid` and `eab_hmac_key` must be configured together in `acme {}`"
                    .to_owned(),
            )),
        }
    }

    /// Loads EAB credentials from `NGINORA_ACME_EAB_KID` and `NGINORA_ACME_EAB_HMAC_KEY`
    /// environment variables if both are set and non-empty.
    pub fn from_env() -> Result<Option<Self>, AcmeError> {
        Self::from_env_with(|key| std::env::var(key).ok())
    }

    /// Loads EAB credentials using a custom environment-lookup function (for deterministic tests).
    pub fn from_env_with<F>(mut get_env: F) -> Result<Option<Self>, AcmeError>
    where
        F: FnMut(&str) -> Option<String>,
    {
        let kid = get_env("NGINORA_ACME_EAB_KID")
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty());
        let hmac_key = get_env("NGINORA_ACME_EAB_HMAC_KEY")
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty());
        match (kid, hmac_key) {
            (Some(k), Some(secret)) => Ok(Some(Self {
                kid: k,
                hmac_key_b64url: SecretString::new(secret),
            })),
            (None, None) => Ok(None),
            _ => Err(AcmeError::Config(
                "both `NGINORA_ACME_EAB_KID` and `NGINORA_ACME_EAB_HMAC_KEY` must be set together"
                    .to_owned(),
            )),
        }
    }

    /// Validates `kid` and base64url-decodes the raw HMAC key bytes.
    pub fn decode_hmac_key(&self) -> Result<Vec<u8>, AcmeError> {
        let kid = self.kid.trim();
        if kid.is_empty() {
            return Err(AcmeError::Config(
                "ACME External Account Binding `kid` must not be empty".to_owned(),
            ));
        }
        let raw_b64 = self.hmac_key_b64url.expose().trim().trim_end_matches('=');
        if raw_b64.is_empty() {
            return Err(AcmeError::Config(
                "ACME External Account Binding HMAC key must not be empty".to_owned(),
            ));
        }
        let decoded = URL_SAFE_NO_PAD.decode(raw_b64).map_err(|err| {
            AcmeError::Config(format!(
                "invalid base64url ACME External Account Binding HMAC key: {err}"
            ))
        })?;
        if decoded.is_empty() {
            return Err(AcmeError::Config(
                "decoded ACME External Account Binding HMAC key must not be empty".to_owned(),
            ));
        }
        Ok(decoded)
    }

    /// Converts this configuration into an [`instant_acme::ExternalAccountKey`].
    pub fn to_external_account_key(&self) -> Result<ExternalAccountKey, AcmeError> {
        let key_bytes = Zeroizing::new(self.decode_hmac_key()?);
        Ok(ExternalAccountKey::new(
            self.kid.trim().to_owned(),
            key_bytes.as_slice(),
        ))
    }
}

fn parse_acme_directory_authority(raw_url: &str) -> Result<(String, String, u16, bool), AcmeError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(AcmeError::Config(
            "ACME `directory` URL must not be empty or contain whitespace/control characters"
                .to_owned(),
        ));
    }

    let (is_http, default_port, rest) = if let Some(after) = trimmed.strip_prefix("https://") {
        (false, 443u16, after)
    } else if trimmed
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        (false, 443u16, trimmed.get(8..).unwrap_or(""))
    } else if let Some(after) = trimmed.strip_prefix("http://") {
        (true, 80u16, after)
    } else if trimmed
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
    {
        (true, 80u16, trimmed.get(7..).unwrap_or(""))
    } else {
        return Err(AcmeError::Config(
            "ACME `directory` URL must use `https://` (or `http://` only for explicit loopback)"
                .to_owned(),
        ));
    };

    if rest.contains('#') {
        return Err(AcmeError::Config(
            "ACME `directory` URL must not contain a `#` fragment".to_owned(),
        ));
    }

    let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = rest.get(..authority_end).unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(AcmeError::Config(
            "ACME `directory` URL has missing host authority or forbidden userinfo `@`".to_owned(),
        ));
    }

    let (host, port) = extract_url_host_port(authority, default_port)?;
    let lower_host = host.trim_end_matches('.').to_ascii_lowercase();
    if lower_host.is_empty()
        || lower_host.ends_with(".localhost")
        || lower_host.ends_with(".local")
        || lower_host == "metadata.google.internal"
        || lower_host == "metadata"
    {
        return Err(AcmeError::Config(format!(
            "ACME `directory` host `{lower_host}` is forbidden by SSRF policy"
        )));
    }

    let is_explicit_loopback = lower_host == "localhost"
        || lower_host.parse::<IpAddr>().is_ok_and(|ip| match ip {
            IpAddr::V4(v4) => v4.is_loopback(),
            IpAddr::V6(v6) => {
                v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
            }
        });

    if is_http && !is_explicit_loopback {
        return Err(AcmeError::Config(format!(
            "ACME `directory` URL `{trimmed}` must use `https://` for non-loopback hosts"
        )));
    }

    if let Ok(ip) = lower_host.parse::<IpAddr>() {
        if !is_explicit_loopback && is_ssrf_denied_ip(ip) {
            return Err(AcmeError::Config(format!(
                "ACME `directory` IP `{ip}` is forbidden by SSRF policy"
            )));
        }
    } else if lower_host != "localhost"
        && (!lower_host.contains('.')
            || lower_host.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            }))
    {
        return Err(AcmeError::Config(format!(
            "ACME `directory` host `{lower_host}` must be a valid DNS hostname or IP literal"
        )));
    }

    Ok((trimmed.to_owned(), lower_host, port, is_explicit_loopback))
}

/// Validates an ACME `directory` URL (`NGN-AUDIT-029`):
/// - Enforces `https://` for all non-loopback hosts (`http://` allowed ONLY for `localhost`/`127.0.0.1`/`[::1]`)
/// - Rejects whitespace, control characters, userinfo `@`, fragments `#`, `.local`, `metadata.*`
/// - Rejects private, link-local/metadata (`169.254.0.0/16`), CGNAT, ULA, and unspecified IP literals.
pub fn validate_acme_directory_url(raw_url: &str) -> Result<String, AcmeError> {
    parse_acme_directory_authority(raw_url).map(|(url, _, _, _)| url)
}

/// Validates an ACME `directory` URL and resolves non-loopback hostnames asynchronously to guard
/// against DNS rebinding into loopback, RFC1918, metadata, or link-local IP ranges (`NGN-AUDIT-029`).
pub async fn resolve_and_validate_acme_directory_url(
    raw_url: &str,
) -> Result<(String, Vec<SocketAddr>), AcmeError> {
    let (validated, lower_host, port, is_explicit_loopback) =
        parse_acme_directory_authority(raw_url)?;
    if let Ok(ip) = lower_host.parse::<IpAddr>() {
        return Ok((validated, vec![SocketAddr::new(ip, port)]));
    }
    let resolved: Vec<SocketAddr> = tokio::net::lookup_host((lower_host.as_str(), port))
        .await
        .map_err(|err| {
            AcmeError::Config(format!(
                "failed to resolve ACME directory `{lower_host}`: {err}"
            ))
        })?
        .collect();
    if resolved.is_empty() {
        return Err(AcmeError::Config(format!(
            "ACME directory `{lower_host}` resolved to zero IP addresses"
        )));
    }
    for addr in &resolved {
        let allowed_loopback = is_explicit_loopback && addr.ip().is_loopback();
        if !allowed_loopback && is_ssrf_denied_ip(addr.ip()) {
            return Err(AcmeError::Config(format!(
                "ACME directory `{lower_host}` resolved to forbidden SSRF IP `{}`",
                addr.ip()
            )));
        }
    }
    Ok((validated, resolved))
}

/// Factory closure producing an [`instant_acme::HttpClient`] (used for custom TLS roots or tests).
pub type AcmeHttpClientFactory = Arc<dyn Fn() -> Box<dyn HttpClient> + Send + Sync>;

/// Production RFC 8555 ACME client powered by `instant-acme`.
pub struct InstantAcmeClient {
    persistence: CertPersistence,
    http01: Http01ChallengeMap,
    alpn01: Alpn01ChallengeMap,
    dns01: Option<Arc<dyn Dns01Provider>>,
    custom_ca_root_pem: Option<PathBuf>,
    http_client_factory: Option<AcmeHttpClientFactory>,
    eab: Option<ExternalAccountBindingConfig>,
    retry_policy: RetryPolicy,
    cached_account: ArcSwap<Option<(String, Account)>>,
    /// Control-Plane singleflight guard preventing concurrent account registrations from racing (`NGN-SEC-064`).
    account_init_lock: tokio::sync::Mutex<()>,
}

impl std::fmt::Debug for InstantAcmeClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InstantAcmeClient")
            .field("persistence", &self.persistence)
            .field("has_dns01", &self.dns01.is_some())
            .field("has_eab", &self.eab.is_some())
            .field("custom_ca_root_pem", &self.custom_ca_root_pem)
            .finish()
    }
}

enum CleanupItem {
    Http01 {
        token: String,
    },
    TlsAlpn01 {
        domain: String,
    },
    Dns01 {
        record_fqdn: String,
        txt_value: String,
    },
}

impl InstantAcmeClient {
    /// Constructs a production [`InstantAcmeClient`].
    #[must_use]
    pub fn new(
        persistence: CertPersistence,
        http01: Http01ChallengeMap,
        alpn01: Alpn01ChallengeMap,
        dns01: Option<Arc<dyn Dns01Provider>>,
    ) -> Self {
        Self {
            persistence,
            http01,
            alpn01,
            dns01,
            custom_ca_root_pem: None,
            http_client_factory: None,
            eab: None,
            retry_policy: RetryPolicy::new()
                .initial_delay(Duration::from_millis(500))
                .backoff(2.0)
                .timeout(Duration::from_secs(90)),
            cached_account: ArcSwap::from_pointee(None),
            account_init_lock: tokio::sync::Mutex::new(()),
        }
    }

    /// Configures a custom trusted CA root PEM file (useful for local Pebble ACME test servers).
    #[must_use]
    pub fn with_custom_ca_root(mut self, pem_path: impl Into<PathBuf>) -> Self {
        self.custom_ca_root_pem = Some(pem_path.into());
        self
    }

    /// Configures External Account Binding (`kid` + base64url HMAC key) for account registration.
    #[must_use]
    pub fn with_external_account_binding(mut self, eab: ExternalAccountBindingConfig) -> Self {
        self.eab = Some(eab);
        self
    }

    /// Optionally configures External Account Binding (`kid` + base64url HMAC key).
    #[must_use]
    pub fn with_optional_external_account_binding(
        mut self,
        eab: Option<ExternalAccountBindingConfig>,
    ) -> Self {
        self.eab = eab;
        self
    }

    /// Overrides the `instant-acme` HTTP transport factory (primarily for mock/in-memory CA tests).
    #[must_use]
    pub fn with_http_client_factory<F>(mut self, factory: F) -> Self
    where
        F: Fn() -> Box<dyn HttpClient> + Send + Sync + 'static,
    {
        self.http_client_factory = Some(Arc::new(factory));
        self
    }

    /// Returns the configured External Account Binding settings, if any.
    #[must_use]
    pub const fn external_account_binding(&self) -> Option<&ExternalAccountBindingConfig> {
        self.eab.as_ref()
    }

    /// Returns the registered DNS-01 provider, if any.
    #[must_use]
    pub const fn dns01_provider(&self) -> Option<&Arc<dyn Dns01Provider>> {
        self.dns01.as_ref()
    }

    /// Overrides the polling [`RetryPolicy`] used while waiting for ACME order readiness.
    #[must_use]
    pub const fn with_retry_policy(mut self, policy: RetryPolicy) -> Self {
        self.retry_policy = policy;
        self
    }

    fn build_account_builder(&self) -> Result<instant_acme::AccountBuilder, AcmeError> {
        if let Some(factory) = &self.http_client_factory {
            Ok(Account::builder_with_http(factory()))
        } else if let Some(root_pem) = &self.custom_ca_root_pem {
            Ok(Account::builder_with_root(root_pem)?)
        } else {
            Ok(Account::builder()?)
        }
    }

    /// Restores the persisted `account.json` credentials (`0600`) or registers a new ACME account
    /// when `account.json` does not exist yet.
    ///
    /// Serialized via an async singleflight mutex (`NGN-SEC-064`): when `account.json` exists on
    /// disk, any deserialization or transient CA `from_credentials` failure is propagated strictly
    /// so persisted account credentials are NEVER overwritten.
    pub async fn get_or_create_account(&self, config: &AcmeConfig) -> Result<Account, AcmeError> {
        let validated_dir = validate_acme_directory_url(&config.directory)?;

        if let Some((cached_dir, account)) = self.cached_account.load().as_ref()
            && cached_dir == &validated_dir
        {
            return Ok(account.clone());
        }

        let _singleflight = self.account_init_lock.lock().await;

        if let Some((cached_dir, account)) = self.cached_account.load().as_ref()
            && cached_dir == &validated_dir
        {
            return Ok(account.clone());
        }

        if self.http_client_factory.is_none() {
            let _resolved = resolve_and_validate_acme_directory_url(&validated_dir).await?;
        }

        if let Some(saved_json) = self.persistence.load_account_json().await? {
            let creds: AccountCredentials = serde_json::from_str(saved_json.expose())?;
            let builder = self.build_account_builder()?;
            let restored = builder.from_credentials(creds).await?;
            self.cached_account
                .store(Arc::new(Some((validated_dir.clone(), restored.clone()))));
            return Ok(restored);
        }

        let mailto = if config.email.trim().is_empty() {
            None
        } else if config.email.starts_with("mailto:") {
            Some(config.email.clone())
        } else {
            Some(format!("mailto:{}", config.email.trim()))
        };
        let contact_vec: Vec<&str> = mailto.as_deref().into_iter().collect();

        let effective_eab = match &self.eab {
            Some(explicit) => Some(explicit.clone()),
            None => match ExternalAccountBindingConfig::from_acme_config(config)? {
                Some(from_cfg) => Some(from_cfg),
                None => ExternalAccountBindingConfig::from_env()?,
            },
        };
        let eab_key = effective_eab
            .as_ref()
            .map(ExternalAccountBindingConfig::to_external_account_key)
            .transpose()?;

        let builder = self.build_account_builder()?;
        let (account, credentials) = builder
            .create(
                &NewAccount {
                    contact: &contact_vec,
                    terms_of_service_agreed: true,
                    only_return_existing: false,
                },
                validated_dir.clone(),
                eab_key.as_ref(),
            )
            .await?;

        let creds_json = SecretString::new(serde_json::to_string_pretty(&credentials)?);
        self.persistence.save_account_json(creds_json).await?;
        self.cached_account
            .store(Arc::new(Some((validated_dir, account.clone()))));
        Ok(account)
    }

    async fn cleanup_items(&self, items: Vec<CleanupItem>) {
        for item in items {
            match item {
                CleanupItem::Http01 { token } => {
                    self.http01.remove(&token);
                }
                CleanupItem::TlsAlpn01 { domain } => {
                    self.alpn01.remove(&domain);
                }
                CleanupItem::Dns01 {
                    record_fqdn,
                    txt_value,
                } => {
                    if let Some(dns) = &self.dns01
                        && let Err(err) = dns.cleanup_txt_record(&record_fqdn, &txt_value).await
                    {
                        tracing::warn!(
                            record = %record_fqdn,
                            error = %err,
                            "failed to clean up ACME DNS-01 TXT record"
                        );
                    }
                }
            }
        }
    }

    async fn drive_order(
        &self,
        config: &AcmeConfig,
        domains: &[String],
        mut order: Order,
        cleanups: &mut Vec<CleanupItem>,
    ) -> Result<IssuedCertificate, AcmeError> {
        let wanted_type = match &config.challenge {
            AcmeChallenge::Http01 => ChallengeType::Http01,
            AcmeChallenge::TlsAlpn01 => ChallengeType::TlsAlpn01,
            AcmeChallenge::Dns01 { .. } => ChallengeType::Dns01,
        };
        let wanted_label = match &config.challenge {
            AcmeChallenge::Http01 => "http-01",
            AcmeChallenge::TlsAlpn01 => "tls-alpn-01",
            AcmeChallenge::Dns01 { .. } => "dns-01",
        };

        let mut authorizations = order.authorizations();
        while let Some(authz_res) = authorizations.next().await {
            let mut authz = authz_res?;
            if authz.status == AuthorizationStatus::Valid {
                continue;
            }
            let ident_display = authz.identifier().to_string();
            if authz.wildcard && !matches!(config.challenge, AcmeChallenge::Dns01 { .. }) {
                return Err(AcmeError::WildcardRequiresDns01(ident_display));
            }

            let mut challenge = authz.challenge(wanted_type.clone()).ok_or_else(|| {
                AcmeError::ChallengeNotOffered {
                    identifier: ident_display.clone(),
                    challenge_type: wanted_label.to_owned(),
                }
            })?;

            let key_auth = challenge.key_authorization();
            let token = challenge.token.clone();

            match &config.challenge {
                AcmeChallenge::Http01 => {
                    self.http01
                        .try_insert(token.clone(), key_auth.as_str())
                        .map_err(|reason| AcmeError::OrderFailed {
                            domains: ident_display.clone(),
                            reason: reason.to_owned(),
                        })?;
                    cleanups.push(CleanupItem::Http01 { token });
                }
                AcmeChallenge::TlsAlpn01 => {
                    let digest_ref = key_auth.digest();
                    let digest: [u8; 32] = digest_ref.as_ref().try_into().map_err(|_| {
                        AcmeError::CertParse("invalid key authorization SHA-256 length".to_owned())
                    })?;
                    self.alpn01.provision_async(&ident_display, digest).await?;
                    cleanups.push(CleanupItem::TlsAlpn01 {
                        domain: ident_display,
                    });
                }
                AcmeChallenge::Dns01 { provider } => {
                    let dns_provider = self.dns01.as_ref().ok_or_else(|| {
                        AcmeError::Config(format!(
                            "DNS-01 challenge configured (`{provider}`) without a registered Dns01Provider"
                        ))
                    })?;
                    let fqdn = dns01_record_fqdn(&ident_display)?;
                    let txt_val = key_auth.dns_value();
                    dns_provider.present_txt_record(&fqdn, &txt_val).await?;
                    cleanups.push(CleanupItem::Dns01 {
                        record_fqdn: fqdn,
                        txt_value: txt_val,
                    });
                    let wait = dns_provider.propagation_delay();
                    if !wait.is_zero() {
                        tokio::time::sleep(wait).await;
                    }
                }
            }

            challenge.set_ready().await?;
        }

        let ready_status = order.poll_ready(&self.retry_policy).await?;
        if ready_status != OrderStatus::Ready {
            return Err(AcmeError::OrderFailed {
                domains: domains.join(", "),
                reason: format!("order ended in `{ready_status:?}` instead of `Ready`"),
            });
        }

        let key_type = AcmeKeyType::parse(&config.key_type)?;
        let generated_csr = generate_csr_async(domains.to_vec(), key_type, None).await?;
        order.finalize_csr(&generated_csr.csr_der).await?;
        let fullchain_pem = order.poll_certificate(&self.retry_policy).await?;

        IssuedCertificate::from_pem_bundle(
            domains.to_vec(),
            fullchain_pem,
            generated_csr.privkey_pem,
            key_type.as_str(),
            current_unix_timestamp(),
        )
    }
}

impl AcmeOrderClient for InstantAcmeClient {
    fn issue_certificate<'a>(
        &'a self,
        acme_config: &'a AcmeConfig,
        domains: &'a [String],
    ) -> BoxFuture<'a, Result<IssuedCertificate, AcmeError>> {
        Box::pin(async move {
            if domains.is_empty() {
                return Err(AcmeError::Config(
                    "cannot issue ACME certificate for empty domain list".to_owned(),
                ));
            }
            for domain in domains {
                if domain.starts_with("*.")
                    && !matches!(acme_config.challenge, AcmeChallenge::Dns01 { .. })
                {
                    return Err(AcmeError::WildcardRequiresDns01(domain.clone()));
                }
            }

            let account = self.get_or_create_account(acme_config).await?;
            let identifiers: Vec<Identifier> =
                domains.iter().map(|d| Identifier::Dns(d.clone())).collect();
            let order = account.new_order(&NewOrder::new(&identifiers)).await?;

            let mut cleanups = Vec::with_capacity(domains.len());
            let result = self
                .drive_order(acme_config, domains, order, &mut cleanups)
                .await;
            self.cleanup_items(cleanups).await;
            result
        })
    }
}

// ============================================================================
// Offline Challenge-Verifying Mock ACME CA (Unit & Conformance Testing)
// ============================================================================

/// Offline ACME CA simulator that exercises the exact Data Plane challenge registries
/// ([`Http01ChallengeMap`], [`Alpn01ChallengeMap`], and [`Dns01Provider`]), verifies challenge
/// cleanup after authorization, and signs real X.509 certificates using `rcgen`.
pub struct MockAcmeCaClient {
    http01: Http01ChallengeMap,
    alpn01: Alpn01ChallengeMap,
    dns01: Option<Arc<dyn Dns01Provider>>,
    validity_duration: Duration,
    fail_remaining: AtomicU64,
    issued_count: AtomicU64,
    issuer_common_name: String,
}

impl std::fmt::Debug for MockAcmeCaClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MockAcmeCaClient")
            .field("validity_duration", &self.validity_duration)
            .field("issued_count", &self.issued_count.load(Ordering::Relaxed))
            .field("issuer_common_name", &self.issuer_common_name)
            .finish()
    }
}

impl MockAcmeCaClient {
    /// Creates an offline [`MockAcmeCaClient`] issuing 90-day X.509 certificates by default.
    #[must_use]
    pub fn new(
        http01: Http01ChallengeMap,
        alpn01: Alpn01ChallengeMap,
        dns01: Option<Arc<dyn Dns01Provider>>,
    ) -> Self {
        Self {
            http01,
            alpn01,
            dns01,
            validity_duration: Duration::from_secs(90 * 86_400),
            fail_remaining: AtomicU64::new(0),
            issued_count: AtomicU64::new(0),
            issuer_common_name: "Nginora Offline Mock ACME CA".to_owned(),
        }
    }

    /// Configures the validity window (`not_after - not_before`) of issued certificates
    /// (e.g., `6 days` to test short-lived 33% renewal thresholds).
    #[must_use]
    pub const fn with_validity_duration(mut self, validity: Duration) -> Self {
        self.validity_duration = validity;
        self
    }

    /// Injects `count` transient CA failures before succeeding (for exponential backoff testing).
    pub fn inject_failures(&self, count: u64) {
        self.fail_remaining.store(count, Ordering::SeqCst);
    }

    /// Total number of certificates successfully issued by this mock CA.
    #[must_use]
    pub fn issued_count(&self) -> u64 {
        self.issued_count.load(Ordering::SeqCst)
    }
}

impl AcmeOrderClient for MockAcmeCaClient {
    fn issue_certificate<'a>(
        &'a self,
        acme_config: &'a AcmeConfig,
        domains: &'a [String],
    ) -> BoxFuture<'a, Result<IssuedCertificate, AcmeError>> {
        Box::pin(async move {
            if domains.is_empty() {
                return Err(AcmeError::Config("empty domain list".to_owned()));
            }

            // Simulate transient CA failure if injected.
            let mut should_fail = false;
            let mut cur = self.fail_remaining.load(Ordering::SeqCst);
            while cur > 0 {
                match self.fail_remaining.compare_exchange(
                    cur,
                    cur - 1,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                ) {
                    Ok(_) => {
                        should_fail = true;
                        break;
                    }
                    Err(actual) => cur = actual,
                }
            }
            if should_fail {
                return Err(AcmeError::OrderFailed {
                    domains: domains.join(", "),
                    reason: "simulated transient ACME CA failure".to_owned(),
                });
            }

            let order_seq = self.issued_count.load(Ordering::Relaxed) + 1;
            let mut cleanups = Vec::with_capacity(domains.len());

            let validation_res = async {
                for (idx, domain) in domains.iter().enumerate() {
                    if domain.starts_with("*.")
                        && !matches!(acme_config.challenge, AcmeChallenge::Dns01 { .. })
                    {
                        return Err(AcmeError::WildcardRequiresDns01(domain.clone()));
                    }

                    let token = format!("nginora_tok_{order_seq}_{idx}");
                    let key_auth = format!("{token}.mock_jwk_thumbprint");
                    let digest = sha256_pure(key_auth.as_bytes());

                    match &acme_config.challenge {
                        AcmeChallenge::Http01 => {
                            self.http01
                                .try_insert(token.clone(), &key_auth)
                                .map_err(|reason| AcmeError::OrderFailed {
                                    domains: domain.clone(),
                                    reason: reason.to_owned(),
                                })?;
                            cleanups.push(CleanupItem::Http01 {
                                token: token.clone(),
                            });

                            let req_path = format!("/.well-known/acme-challenge/{token}");
                            let served =
                                self.http01.resolve_request_path(&req_path).ok_or_else(|| {
                                    AcmeError::OrderFailed {
                                        domains: domain.clone(),
                                        reason: "HTTP-01 challenge not served on Data Plane map"
                                            .to_owned(),
                                    }
                                })?;
                            if served.as_ref() != key_auth {
                                return Err(AcmeError::OrderFailed {
                                    domains: domain.clone(),
                                    reason: "HTTP-01 key authorization mismatch".to_owned(),
                                });
                            }
                        }
                        AcmeChallenge::TlsAlpn01 => {
                            self.alpn01.provision_async(domain, digest).await?;
                            cleanups.push(CleanupItem::TlsAlpn01 {
                                domain: domain.clone(),
                            });

                            let cert = self
                                .alpn01
                                .resolve_handshake(domain, [b"acme-tls/1".as_slice()])
                                .ok_or_else(|| AcmeError::OrderFailed {
                                    domains: domain.clone(),
                                    reason: "TLS-ALPN-01 validation cert missing for acme-tls/1"
                                        .to_owned(),
                                })?;
                            let extracted = extract_tls_alpn01_acme_identifier(&cert.cert_der)?;
                            if extracted != digest {
                                return Err(AcmeError::OrderFailed {
                                    domains: domain.clone(),
                                    reason: "TLS-ALPN-01 id-pe-acmeIdentifier digest mismatch"
                                        .to_owned(),
                                });
                            }
                        }
                        AcmeChallenge::Dns01 { provider } => {
                            let dns = self.dns01.as_ref().ok_or_else(|| {
                                AcmeError::Config(format!("missing Dns01Provider for `{provider}`"))
                            })?;
                            let fqdn = dns01_record_fqdn(domain)?;
                            let txt_val = base64url_no_pad(&digest);
                            dns.present_txt_record(&fqdn, &txt_val).await?;
                            cleanups.push(CleanupItem::Dns01 {
                                record_fqdn: fqdn,
                                txt_value: txt_val,
                            });
                        }
                    }
                }
                Ok(())
            }
            .await;

            // Always remove challenge artifacts just like the production client.
            for item in cleanups {
                match item {
                    CleanupItem::Http01 { token } => self.http01.remove(&token),
                    CleanupItem::TlsAlpn01 { domain } => self.alpn01.remove(&domain),
                    CleanupItem::Dns01 {
                        record_fqdn,
                        txt_value,
                    } => {
                        if let Some(dns) = &self.dns01 {
                            let _ = dns.cleanup_txt_record(&record_fqdn, &txt_value).await;
                        }
                    }
                }
            }
            validation_res?;

            let key_type = AcmeKeyType::parse(&acme_config.key_type)?;
            let domains_owned = domains.to_vec();
            let validity = self.validity_duration;
            let issuer_cn = self.issuer_common_name.clone();

            let cert = tokio::task::spawn_blocking(move || {
                sign_mock_certificate_chain(&domains_owned, key_type, validity, &issuer_cn)
            })
            .await
            .map_err(|e| AcmeError::BlockingTask(e.to_string()))??;

            self.issued_count.fetch_add(1, Ordering::SeqCst);
            Ok(cert)
        })
    }
}

/// Signs a real X.509 leaf + CA certificate chain using `rcgen` for offline tests and fixtures.
pub fn sign_mock_certificate_chain(
    domains: &[String],
    key_type: AcmeKeyType,
    validity: Duration,
    issuer_cn: &str,
) -> Result<IssuedCertificate, AcmeError> {
    let generated = crate::x509::generate_csr(domains, key_type, None)?;
    let leaf_key = KeyPair::from_pem(generated.privkey_pem.expose())?;

    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, issuer_cn);
    ca_params.distinguished_name = ca_dn;
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let ca_cert = ca_params.self_signed(&ca_key)?;

    let now = OffsetDateTime::now_utc();
    let validity_secs = i64::try_from(validity.as_secs()).unwrap_or(90 * 86_400);
    let not_after = now + time::Duration::seconds(validity_secs);

    let mut leaf_params = CertificateParams::new(domains.to_vec())?;
    leaf_params.distinguished_name = DistinguishedName::new();
    leaf_params.not_before = now;
    leaf_params.not_after = not_after;
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key)?;

    let fullchain_pem = format!("{}{}", leaf_cert.pem(), ca_cert.pem());
    IssuedCertificate::from_pem_bundle(
        domains.to_vec(),
        fullchain_pem,
        generated.privkey_pem,
        key_type.as_str(),
        now.unix_timestamp(),
    )
}

/// Computes a 32-byte SHA-256 digest via RustCrypto `sha2::Sha256` (`NGN-SEC-072`).
#[must_use]
pub fn sha256_pure(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Encodes `bytes` using RFC 4648 base64url without padding (`=`), matching ACME DNS-01 encoding.
#[must_use]
pub fn base64url_no_pad(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((bytes.len() * 4).div_ceil(3));

    let (chunks, rem) = bytes.as_chunks::<3>();
    for &[b0, b1, b2] in chunks {
        let i0 = usize::from(b0 >> 2);
        let i1 = usize::from(((b0 & 0x03) << 4) | (b1 >> 4));
        let i2 = usize::from(((b1 & 0x0F) << 2) | (b2 >> 6));
        let i3 = usize::from(b2 & 0x3F);

        for idx in [i0, i1, i2, i3] {
            if let Some(&ch) = ALPHABET.get(idx) {
                out.push(char::from(ch));
            }
        }
    }

    if rem.len() == 1 {
        let b0 = rem.first().copied().unwrap_or(0);
        let i0 = usize::from(b0 >> 2);
        let i1 = usize::from((b0 & 0x03) << 4);
        for idx in [i0, i1] {
            if let Some(&ch) = ALPHABET.get(idx) {
                out.push(char::from(ch));
            }
        }
    } else if rem.len() == 2 {
        let b0 = rem.first().copied().unwrap_or(0);
        let b1 = rem.get(1).copied().unwrap_or(0);
        let i0 = usize::from(b0 >> 2);
        let i1 = usize::from(((b0 & 0x03) << 4) | (b1 >> 4));
        let i2 = usize::from((b1 & 0x0F) << 2);
        for idx in [i0, i1, i2] {
            if let Some(&ch) = ALPHABET.get(idx) {
                out.push(char::from(ch));
            }
        }
    }

    out
}
