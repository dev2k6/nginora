//! Lock-free Data Plane challenge registries for HTTP-01 and TLS-ALPN-01.
//!
//! Both [`Http01ChallengeMap`] and [`Alpn01ChallengeMap`] use [`arc_swap::ArcSwap`] over immutable
//! maps so `ProxyHttp::request_filter` and `TlsAccept` perform $O(1)$ lookups with zero mutexes.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use arc_swap::ArcSwap;
use nginora_config::SecretString;
use rcgen::{
    CertificateParams, CustomExtension, DistinguishedName, KeyPair, PKCS_ECDSA_P256_SHA256,
};
use serde::Serialize;

use crate::error::AcmeError;

/// URI path prefix intercepted in `ProxyHttp::request_filter` Sub-phase 2a before routing/WAF.
pub const ACME_HTTP01_PREFIX: &str = "/.well-known/acme-challenge/";

/// TLS ALPN protocol identifier negotiated during RFC 8737 TLS-ALPN-01 validation (`acme-tls/1`).
pub const ACME_TLS_ALPN_PROTOCOL: &[u8] = b"acme-tls/1";

/// UTF-8 name of the TLS-ALPN-01 protocol (`"acme-tls/1"`).
pub const ACME_TLS_ALPN_NAME: &str = "acme-tls/1";

/// RFC 8737 `id-pe-acmeIdentifier` X.509 extension OID (`1.3.6.1.5.5.7.1.31`).
pub const ID_PE_ACME_IDENTIFIER_OID: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 1, 31];

/// Maximum accepted length for an RFC 8555 HTTP-01 challenge token.
const MAX_ACME_TOKEN_LEN: usize = 256;
/// Maximum simultaneous HTTP-01 authorizations retained by one process.
pub const MAX_HTTP01_CHALLENGES: usize = 4_096;
/// Maximum key-authorization payload retained per challenge.
const MAX_HTTP01_KEY_AUTH_BYTES: usize = 4_096;

/// Validates that `token` conforms strictly to RFC 8555 §8.3 base64url characters (`[A-Za-z0-9_-]+`).
///
/// Rejects empty tokens, slashes, dots, query parameters, and oversized inputs to prevent path
/// confusion or memory abuse on the unauthenticated Data Plane fast path.
#[must_use]
pub fn is_valid_acme_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= MAX_ACME_TOKEN_LEN
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Extracts and validates the `<token>` segment from a request URI or path matching
/// `/.well-known/acme-challenge/<token>`.
#[must_use]
pub fn extract_http01_token(request_uri_or_path: &str) -> Option<&str> {
    let path = request_uri_or_path
        .split_once('?')
        .map_or(request_uri_or_path, |(p, _)| p);
    let token = path.strip_prefix(ACME_HTTP01_PREFIX)?;
    if is_valid_acme_token(token) {
        Some(token)
    } else {
        None
    }
}

/// Normalizes a DNS/SNI hostname by trimming a trailing dot and converting to ASCII lowercase.
#[must_use]
pub fn normalize_sni_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Lock-free HTTP-01 challenge registry (`token -> key_authorization`) shared between
/// `nginora-acme` (Control Plane writer) and `NginoraProxy::request_filter` (Data Plane reader).
#[derive(Clone, Debug, Default)]
pub struct Http01ChallengeMap {
    inner: Arc<ArcSwap<HashMap<String, Arc<str>>>>,
}

impl Http01ChallengeMap {
    /// Creates an empty lock-free [`Http01ChallengeMap`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::new(ArcSwap::from_pointee(HashMap::new())),
        }
    }

    /// Publishes an active `(token, key_authorization)` pair atomically via copy-on-write [`ArcSwap::rcu`].
    pub fn insert(&self, token: impl Into<String>, key_authorization: impl AsRef<str>) {
        let _ = self.try_insert(token, key_authorization);
    }

    /// Inserts a challenge if its token, key authorization, and aggregate capacity are valid.
    pub fn try_insert(
        &self,
        token: impl Into<String>,
        key_authorization: impl AsRef<str>,
    ) -> Result<(), &'static str> {
        let token_str = token.into();
        let key_authorization = key_authorization.as_ref();
        if !is_valid_acme_token(&token_str) {
            return Err("invalid HTTP-01 challenge token");
        }
        if key_authorization.is_empty() || key_authorization.len() > MAX_HTTP01_KEY_AUTH_BYTES {
            return Err("HTTP-01 key authorization is empty or oversized");
        }
        let auth_arc: Arc<str> = Arc::from(key_authorization);
        let mut inserted = false;
        self.inner.rcu(|current| {
            inserted = false;
            if !current.contains_key(&token_str) && current.len() >= MAX_HTTP01_CHALLENGES {
                return (**current).clone();
            }
            let mut next = (**current).clone();
            next.insert(token_str.clone(), Arc::clone(&auth_arc));
            inserted = true;
            next
        });
        if inserted {
            Ok(())
        } else {
            Err("HTTP-01 challenge capacity reached")
        }
    }

    /// Removes a completed or expired challenge `token` atomically.
    pub fn remove(&self, token: &str) {
        self.inner.rcu(|current| {
            let mut next = (**current).clone();
            next.remove(token);
            next
        });
    }

    /// Looks up the `key_authorization` response body for a validated `token` in lock-free $O(1)$ time.
    #[must_use]
    pub fn get_token(&self, token: &str) -> Option<Arc<str>> {
        if !is_valid_acme_token(token) {
            return None;
        }
        let guard = self.inner.load();
        guard.get(token).cloned()
    }

    /// Resolves a full HTTP request path/URI (e.g. `"/.well-known/acme-challenge/abc_123"`).
    ///
    /// Returns `Some(key_authorization)` if the path is a valid ACME HTTP-01 request for an
    /// active token, allowing `ProxyHttp::request_filter` Sub-phase 2a to respond immediately
    /// with `200 OK` (`Content-Type: application/octet-stream`) before routing, redirects, or WAF.
    #[must_use]
    pub fn resolve_request_path(&self, request_uri_or_path: &str) -> Option<Arc<str>> {
        let token = extract_http01_token(request_uri_or_path)?;
        let guard = self.inner.load();
        guard.get(token).cloned()
    }

    /// Returns the number of currently active HTTP-01 challenges.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.load().len()
    }

    /// Returns `true` when no HTTP-01 challenges are active.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.load().is_empty()
    }

    /// Exposes the underlying [`ArcSwap`] handle for zero-overhead Data Plane sharing.
    #[must_use]
    pub fn as_arc_swap(&self) -> &Arc<ArcSwap<HashMap<String, Arc<str>>>> {
        &self.inner
    }
}

/// Ephemeral self-signed RFC 8737 certificate carrying the critical `id-pe-acmeIdentifier`
/// extension for `acme-tls/1` validation handshakes.
#[derive(Clone, Serialize)]
pub struct Alpn01ValidationCert {
    /// Normalized lowercase ASCII domain name matched against TLS SNI.
    pub domain: String,
    /// PEM-encoded ephemeral self-signed validation certificate.
    pub cert_pem: String,
    /// DER-encoded ephemeral self-signed validation certificate.
    #[serde(skip_serializing)]
    pub cert_der: Vec<u8>,
    /// Redacted PEM-encoded PKCS#8 ECDSA P-256 private key (`"[REDACTED]"` in `Debug`/`Serialize`).
    pub privkey_pem: SecretString,
    /// SHA-256 digest of `key_authorization` embedded in `id-pe-acmeIdentifier`.
    pub key_auth_sha256: [u8; 32],
}

impl fmt::Debug for Alpn01ValidationCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Alpn01ValidationCert")
            .field("domain", &self.domain)
            .field("cert_der_len", &self.cert_der.len())
            .field("privkey_pem", &self.privkey_pem)
            .finish()
    }
}

/// Synchronously generates an RFC 8737 TLS-ALPN-01 self-signed validation certificate containing
/// a single DNS Subject Alternative Name and the critical `id-pe-acmeIdentifier` extension.
///
/// Call [`generate_tls_alpn01_cert_async`] from async tasks to offload key generation onto
/// Tokio's blocking thread pool.
pub fn generate_tls_alpn01_cert(
    domain: &str,
    key_auth_sha256: &[u8; 32],
) -> Result<Alpn01ValidationCert, AcmeError> {
    let normalized = normalize_sni_domain(domain);
    if normalized.is_empty() || normalized.starts_with("*.") {
        return Err(AcmeError::InvalidDomain {
            domain: domain.to_owned(),
            reason: "TLS-ALPN-01 requires a concrete non-wildcard DNS hostname".to_owned(),
        });
    }

    let mut params = CertificateParams::new(vec![normalized.clone()])?;
    params.distinguished_name = DistinguishedName::new();
    params
        .custom_extensions
        .push(CustomExtension::new_acme_identifier(key_auth_sha256));

    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let cert = params.self_signed(&key_pair)?;

    Ok(Alpn01ValidationCert {
        domain: normalized,
        cert_pem: cert.pem(),
        cert_der: cert.der().to_vec(),
        privkey_pem: SecretString::new(key_pair.serialize_pem()),
        key_auth_sha256: *key_auth_sha256,
    })
}

/// Generates a TLS-ALPN-01 validation certificate on Tokio's `spawn_blocking` pool so async
/// worker threads never run synchronous key generation.
pub async fn generate_tls_alpn01_cert_async(
    domain: String,
    key_auth_sha256: [u8; 32],
) -> Result<Alpn01ValidationCert, AcmeError> {
    tokio::task::spawn_blocking(move || generate_tls_alpn01_cert(&domain, &key_auth_sha256))
        .await
        .map_err(|err| AcmeError::BlockingTask(err.to_string()))?
}

/// Lock-free TLS-ALPN-01 challenge certificate registry (`sni_domain -> Alpn01ValidationCert`)
/// queried by `NginoraTlsAccept` whenever a `ClientHello` advertises ALPN `acme-tls/1`.
#[derive(Clone, Debug, Default)]
pub struct Alpn01ChallengeMap {
    inner: Arc<ArcSwap<HashMap<String, Arc<Alpn01ValidationCert>>>>,
}

impl Alpn01ChallengeMap {
    /// Creates an empty lock-free [`Alpn01ChallengeMap`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::new(ArcSwap::from_pointee(HashMap::new())),
        }
    }

    /// Inserts a pre-generated [`Alpn01ValidationCert`] atomically via [`ArcSwap::rcu`].
    pub fn insert(&self, cert: Alpn01ValidationCert) -> Arc<Alpn01ValidationCert> {
        let key = normalize_sni_domain(&cert.domain);
        let shared = Arc::new(cert);
        self.inner.rcu(|current| {
            let mut next = (**current).clone();
            next.insert(key.clone(), Arc::clone(&shared));
            next
        });
        shared
    }

    /// Generates an ephemeral `acme-tls/1` certificate on `spawn_blocking` and atomically publishes it.
    pub async fn provision_async(
        &self,
        domain: &str,
        key_auth_sha256: [u8; 32],
    ) -> Result<Arc<Alpn01ValidationCert>, AcmeError> {
        let cert = generate_tls_alpn01_cert_async(domain.to_owned(), key_auth_sha256).await?;
        Ok(self.insert(cert))
    }

    /// Removes the `acme-tls/1` validation certificate for `domain` once validation finishes.
    pub fn remove(&self, domain: &str) {
        let key = normalize_sni_domain(domain);
        self.inner.rcu(|current| {
            let mut next = (**current).clone();
            next.remove(&key);
            next
        });
    }

    /// Looks up an active `acme-tls/1` validation certificate for `sni_hostname` in lock-free $O(1)$ time.
    #[must_use]
    pub fn lookup_sni(&self, sni_hostname: &str) -> Option<Arc<Alpn01ValidationCert>> {
        let key = normalize_sni_domain(sni_hostname);
        let guard = self.inner.load();
        guard.get(&key).cloned()
    }

    /// Checks whether `advertised_alpn_protocols` includes `acme-tls/1` and, if so, resolves
    /// the ephemeral validation certificate for `sni_hostname`.
    #[must_use]
    pub fn resolve_handshake<'a, I>(
        &self,
        sni_hostname: &str,
        advertised_alpn_protocols: I,
    ) -> Option<Arc<Alpn01ValidationCert>>
    where
        I: IntoIterator<Item = &'a [u8]>,
    {
        // RFC 8737 §3: TLS-ALPN-01 challenge certificates must ONLY be served
        // when the client exclusively negotiates `acme-tls/1` (no mixed HTTP ALPNs).
        let mut iter = advertised_alpn_protocols.into_iter();
        let first = iter.next()?;
        if first != ACME_TLS_ALPN_PROTOCOL || iter.next().is_some() {
            return None;
        }
        self.lookup_sni(sni_hostname)
    }

    /// Returns the number of active TLS-ALPN-01 challenges.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.load().len()
    }

    /// Returns `true` when no TLS-ALPN-01 challenges are active.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.load().is_empty()
    }

    /// Exposes the underlying [`ArcSwap`] handle for zero-overhead Data Plane sharing.
    #[must_use]
    pub fn as_arc_swap(&self) -> &Arc<ArcSwap<HashMap<String, Arc<Alpn01ValidationCert>>>> {
        &self.inner
    }
}
