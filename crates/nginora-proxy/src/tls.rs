//! Dynamic TLS certificate store (`ArcSwap<CertStore>`), downstream mTLS & protocol/cipher
//! policy enforcement, and multi-domain SNI / RFC 8737 `acme-tls/1` handshake callbacks
//! (`NginoraTlsAccept`).
//!
//! Security invariants enforced here:
//! - `NGN-SEC-002`: Enforces per-vhost `ssl_verify_client` (`off`, `on`, `optional`, `optional_no_ca`),
//!   `ssl_client_certificate`, `ssl_verify_depth`, `ssl_protocols` (TLS 1.2+ floor), and `ssl_ciphers`,
//!   populating `$ssl_client_verify`, `$ssl_client_s_dn`, `$ssl_client_i_dn`, `$ssl_client_serial`,
//!   and `$ssl_session_reused`, plus native `pingora-rustls` `TlsSettings` support (never degrading
//!   `ssl` listeners to plaintext TCP).
//! - `NGN-SEC-008`: Strictly gates ephemeral `acme-tls/1` validation certificates on an exclusive
//!   ClientHello `acme-tls/1` ALPN offer so normal `h2`/`http/1.1` browsers receive the production
//!   certificate during active renewals.
//! - `NGN-SEC-036`: Per-listener SNI scoping and CA fingerprint tracking for `421 Misdirected Request`
//!   coalescing protection across HTTP/1.1 and HTTP/2.
//! - `NGN-SEC-037`: Cryptographic leaf-certificate / private-key public-key match verification and
//!   RFC 9525 SAN/CN domain coverage validation on uploaded certificates.
//! - `NGN-SEC-054`: Strict `0o077` private key permission & symlink rejection and `Zeroizing<Vec<u8>>`
//!   in-memory PEM key buffer scrubbing.

#[cfg(any(feature = "tls-openssl", feature = "tls-rustls"))]
use std::any::Any;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use ahash::AHashMap;
use arc_swap::ArcSwap;
#[cfg(any(feature = "tls-openssl", feature = "tls-rustls"))]
use async_trait::async_trait;
use nginora_config::SslConfig;
use serde::{Deserialize, Serialize};
use sha1::{Digest as Sha1Digest, Sha1};
use sha2::{Digest as Sha2Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

/// Origin of a loaded TLS certificate in [`CertStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertSource {
    /// Loaded from `ssl_certificate` / `ssl_certificate_key` files on disk.
    File,
    /// Provisioned or renewed automatically by `nginora-acme`.
    Acme,
    /// Uploaded dynamically via `POST /v1/certs/upload`.
    Api,
}

/// Public summary of a loaded certificate returned by `GET /v1/certs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertSummary {
    /// Subject Alternative Names (or Subject CN) covered by this certificate.
    pub domains: Vec<String>,
    /// Human-readable issuer summary.
    pub issuer: String,
    /// ISO-8601 / ASN.1 expiration timestamp string.
    pub not_after: String,
    /// Certificate origin (`file`, `acme`, or `api`).
    pub source: CertSource,
    /// Whole days remaining until expiration (negative if expired).
    pub days_remaining: i64,
}

/// Errors occurring during PEM certificate or downstream TLS policy compilation on the Control Plane.
#[derive(Debug, Error)]
pub enum TlsCertError {
    /// Failed to read certificate or key file from disk.
    #[error("failed to read TLS file '{path}': {message}")]
    Io {
        /// File path.
        path: String,
        /// OS error description.
        message: String,
    },
    /// PEM payload contained no X.509 certificates.
    #[error("certificate chain PEM contains no X.509 certificates")]
    EmptyChain,
    /// Invalid X.509 or private key PEM syntax.
    #[error("invalid TLS PEM material: {0}")]
    InvalidPem(String),
    /// Private key does not match the leaf X.509 certificate's SubjectPublicKeyInfo (`NGN-SEC-037`).
    #[error("TLS private key does not match leaf X.509 certificate public key")]
    KeyMismatch,
    /// Requested domain is not covered by the certificate's SANs or Subject CN (`NGN-SEC-037`).
    #[error("certificate SANs/CN do not cover domain '{0}'")]
    DomainMismatch(String),
    /// Private key file has group/world permissions (`mode & 0o077 != 0`) or is a symlink (`NGN-SEC-054`).
    #[error(
        "insecure permissions {mode:#o} on TLS private key '{path}' (symlinks and group/other bits 0o077 are forbidden)"
    )]
    InsecureKeyPermissions {
        /// File path.
        path: String,
        /// Observed Unix mode bits.
        mode: u32,
    },
    /// Invalid downstream mTLS / protocol / cipher policy (`NGN-SEC-002`).
    #[error("invalid TLS policy configuration: {0}")]
    InvalidSslPolicy(String),
    /// Blocking task join failure.
    #[error("TLS compilation blocking task failed: {0}")]
    Join(String),
}

/// Maximum size accepted for a PEM certificate or private key file.
pub const MAX_TLS_FILE_BYTES: usize = 4 * 1024 * 1024;

/// Reads a TLS certificate or CA bundle from a bounded regular file without following symlinks.
pub fn read_tls_file_bounded(path: &Path) -> Result<Vec<u8>, TlsCertError> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK | nix::libc::O_CLOEXEC);
    }
    let file = options.open(path).map_err(|e| TlsCertError::Io {
        path: path.display().to_string(),
        message: e.to_string(),
    })?;
    let metadata = file.metadata().map_err(|e| TlsCertError::Io {
        path: path.display().to_string(),
        message: e.to_string(),
    })?;
    if !metadata.is_file() || metadata.len() > MAX_TLS_FILE_BYTES as u64 {
        return Err(TlsCertError::Io {
            path: path.display().to_string(),
            message: format!("TLS file must be regular and at most {MAX_TLS_FILE_BYTES} bytes"),
        });
    }
    let mut bytes = Vec::with_capacity(usize::try_from(metadata.len()).unwrap_or(0));
    file.take((MAX_TLS_FILE_BYTES as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| TlsCertError::Io {
            path: path.display().to_string(),
            message: e.to_string(),
        })?;
    if bytes.len() > MAX_TLS_FILE_BYTES {
        return Err(TlsCertError::Io {
            path: path.display().to_string(),
            message: format!("TLS file exceeds {MAX_TLS_FILE_BYTES} bytes"),
        });
    }
    Ok(bytes)
}

/// Validates that a private key file on disk is a regular file (not a symlink) and on Unix has no
/// group or world permission bits set (`(mode & 0o077) == 0`, `NGN-SEC-054`).
pub fn verify_private_key_permissions(path: &Path) -> Result<(), TlsCertError> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| TlsCertError::Io {
        path: path.display().to_string(),
        message: e.to_string(),
    })?;
    if meta.file_type().is_symlink() {
        return Err(TlsCertError::InsecureKeyPermissions {
            path: path.display().to_string(),
            mode: 0o777,
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(TlsCertError::InsecureKeyPermissions {
                path: path.display().to_string(),
                mode,
            });
        }
    }
    Ok(())
}

/// Validates file mode `0600`/`0400` (`(mode & 0o077) == 0`, non-symlink) and reads private key
/// bytes into a drop-scrubbed [`Zeroizing<Vec<u8>>`] buffer (`NGN-SEC-054`).
pub fn read_private_key_zeroizing(path: &Path) -> Result<Zeroizing<Vec<u8>>, TlsCertError> {
    verify_private_key_permissions(path)?;
    let raw = read_tls_file_bounded(path)?;
    Ok(Zeroizing::new(raw))
}

/// Normalized Nginx `ssl_verify_client` enforcement mode (`NGN-SEC-002`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum DownstreamVerifyMode {
    /// `ssl_verify_client off;` (default).
    #[default]
    Off,
    /// `ssl_verify_client on;` (client certificate mandatory and must chain to `ssl_client_certificate`).
    On,
    /// `ssl_verify_client optional;` (client certificate optional; if presented, must chain to CA).
    Optional,
    /// `ssl_verify_client optional_no_ca;` (client certificate optional; handshake succeeds even if untrusted, result recorded in `$ssl_client_verify`).
    OptionalNoCa,
}

impl DownstreamVerifyMode {
    /// Parses an `ssl_verify_client` directive token.
    pub fn parse(raw: Option<&str>) -> Result<Self, TlsCertError> {
        match raw.unwrap_or("off").trim().to_ascii_lowercase().as_str() {
            "" | "off" => Ok(Self::Off),
            "on" => Ok(Self::On),
            "optional" => Ok(Self::Optional),
            "optional_no_ca" => Ok(Self::OptionalNoCa),
            other => Err(TlsCertError::InvalidSslPolicy(format!(
                "unsupported ssl_verify_client mode '{other}'"
            ))),
        }
    }

    /// Canonical lowercase policy token stored in [`TlsConnectionMeta::handshake_verify_client_policy`].
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::On => "on",
            Self::Optional => "optional",
            Self::OptionalNoCa => "optional_no_ca",
        }
    }
}

/// Pre-compiled per-certificate downstream TLS protocol, cipher, and mTLS policy (`NGN-SEC-002`).
#[derive(Clone)]
pub struct CompiledDownstreamSslPolicy {
    /// Client certificate verification mode (`ssl_verify_client`).
    pub verify_mode: DownstreamVerifyMode,
    /// Maximum X.509 client certificate chain depth (`ssl_verify_depth`, default `1`).
    pub verify_depth: u32,
    /// SHA-256 fingerprint of the configured `ssl_client_certificate` bundle (prevents cross-CA connection coalescing).
    pub client_ca_fingerprint: Option<[u8; 32]>,
    /// Permit TLS 1.2 (`true` by default unless `ssl_protocols TLSv1.3;` only).
    pub allow_tls12: bool,
    /// Permit TLS 1.3 (`true` by default unless `ssl_protocols TLSv1.2;` only).
    pub allow_tls13: bool,
    /// Prefer server cipher suite order (`ssl_prefer_server_ciphers`).
    pub prefer_server_ciphers: bool,
    /// Enable background OCSP stapling (`ssl_stapling`).
    pub stapling: bool,
    /// Optional OpenSSL TLS 1.2 cipher list (`ssl_ciphers`).
    pub tls12_cipher_list: Option<String>,
    /// Optional OpenSSL TLS 1.3 ciphersuites (`TLS_*` tokens in `ssl_ciphers`).
    pub tls13_ciphersuites: Option<String>,
    #[cfg(feature = "tls-openssl")]
    pub(crate) client_ca_store: Option<Arc<openssl::x509::store::X509Store>>,
    #[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
    pub(crate) client_root_store: Option<Arc<pingora_rustls::RootCertStore>>,
    #[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
    pub(crate) client_cert_verifier: Option<Arc<dyn pingora_rustls::ClientCertVerifier>>,
}

impl Default for CompiledDownstreamSslPolicy {
    fn default() -> Self {
        Self {
            verify_mode: DownstreamVerifyMode::Off,
            verify_depth: 1,
            client_ca_fingerprint: None,
            allow_tls12: true,
            allow_tls13: true,
            prefer_server_ciphers: false,
            stapling: false,
            tls12_cipher_list: None,
            tls13_ciphersuites: None,
            #[cfg(feature = "tls-openssl")]
            client_ca_store: None,
            #[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
            client_root_store: None,
            #[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
            client_cert_verifier: None,
        }
    }
}

impl std::fmt::Debug for CompiledDownstreamSslPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledDownstreamSslPolicy")
            .field("verify_mode", &self.verify_mode)
            .field("verify_depth", &self.verify_depth)
            .field("allow_tls12", &self.allow_tls12)
            .field("allow_tls13", &self.allow_tls13)
            .field("prefer_server_ciphers", &self.prefer_server_ciphers)
            .field("stapling", &self.stapling)
            .finish()
    }
}

impl CompiledDownstreamSslPolicy {
    /// Parses `ssl_protocols` into `(allow_tls12, allow_tls13)` flags (TLS 1.2+ floor).
    #[must_use]
    pub fn parse_protocols(protocols: &[String]) -> (bool, bool) {
        if protocols.is_empty() {
            return (true, true);
        }
        let mut v12 = false;
        let mut v13 = false;
        for proto in protocols {
            match proto.trim() {
                "TLSv1.2" => v12 = true,
                "TLSv1.3" => v13 = true,
                _ => {}
            }
        }
        if !v12 && !v13 {
            (true, true)
        } else {
            (v12, v13)
        }
    }

    /// Compiles a [`CompiledDownstreamSslPolicy`] from [`SslConfig`] and optional `ssl_client_certificate` PEM bytes.
    ///
    /// Fails closed if `ssl_verify_client` is `on` or `optional` without a valid CA bundle, or if
    /// `ssl_protocols` enables deprecated protocols below TLS 1.2.
    pub fn from_ssl_config(
        ssl_cfg: &SslConfig,
        client_ca_pem: Option<&[u8]>,
    ) -> Result<Self, TlsCertError> {
        let verify_mode = DownstreamVerifyMode::parse(ssl_cfg.verify_client.as_deref())?;
        let verify_depth = ssl_cfg.verify_depth.unwrap_or(1);

        let (allow_tls12, allow_tls13) = if ssl_cfg.protocols.is_empty() {
            (true, true)
        } else {
            let mut v12 = false;
            let mut v13 = false;
            for proto in &ssl_cfg.protocols {
                match proto.trim() {
                    "TLSv1.2" => v12 = true,
                    "TLSv1.3" => v13 = true,
                    other => {
                        return Err(TlsCertError::InvalidSslPolicy(format!(
                            "deprecated or unknown ssl_protocols token '{other}' (TLSv1.2 minimum floor required)"
                        )));
                    }
                }
            }
            if !v12 && !v13 {
                return Err(TlsCertError::InvalidSslPolicy(
                    "ssl_protocols must enable at least TLSv1.2 or TLSv1.3".to_owned(),
                ));
            }
            (v12, v13)
        };

        let (tls12_cipher_list, tls13_ciphersuites) =
            split_cipher_config(ssl_cfg.ciphers.as_deref());

        let mut client_ca_fingerprint = None;
        #[cfg(feature = "tls-openssl")]
        let mut client_ca_store = None;
        #[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
        let mut client_root_store: Option<Arc<pingora_rustls::RootCertStore>> = None;
        #[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
        let mut client_cert_verifier: Option<Arc<dyn pingora_rustls::ClientCertVerifier>> = None;

        if let Some(ca_bytes) = client_ca_pem {
            let mut hasher = Sha256::new();
            Sha2Digest::update(&mut hasher, ca_bytes);
            let digest: [u8; 32] = Sha2Digest::finalize(hasher).into();
            client_ca_fingerprint = Some(digest);

            #[cfg(feature = "tls-openssl")]
            {
                let certs = openssl::x509::X509::stack_from_pem(ca_bytes).map_err(|e| {
                    TlsCertError::InvalidPem(format!("invalid ssl_client_certificate PEM: {e}"))
                })?;
                if certs.is_empty() {
                    return Err(TlsCertError::InvalidSslPolicy(
                        "ssl_client_certificate contains zero X.509 CA certificates".to_owned(),
                    ));
                }
                let mut store_builder = openssl::x509::store::X509StoreBuilder::new()
                    .map_err(|e| TlsCertError::InvalidSslPolicy(e.to_string()))?;
                for ca in certs {
                    store_builder
                        .add_cert(ca)
                        .map_err(|e| TlsCertError::InvalidSslPolicy(e.to_string()))?;
                }
                client_ca_store = Some(Arc::new(store_builder.build()));
            }

            #[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
            {
                pingora_rustls::install_default_crypto_provider();
                let der_certs = parse_pem_blocks(ca_bytes, "CERTIFICATE")?;
                if der_certs.is_empty() {
                    return Err(TlsCertError::InvalidSslPolicy(
                        "ssl_client_certificate contains zero X.509 CA certificates".to_owned(),
                    ));
                }
                let mut roots = pingora_rustls::RootCertStore::empty();
                for der in der_certs {
                    roots
                        .add(pingora_rustls::CertificateDer::from(der))
                        .map_err(|e| {
                            TlsCertError::InvalidPem(format!("invalid ssl_client_certificate: {e}"))
                        })?;
                }
                let roots_arc = Arc::new(roots);
                if matches!(
                    verify_mode,
                    DownstreamVerifyMode::On
                        | DownstreamVerifyMode::Optional
                        | DownstreamVerifyMode::OptionalNoCa
                ) {
                    let provider = pingora_rustls::CryptoProvider::get_default()
                        .cloned()
                        .ok_or_else(|| {
                            TlsCertError::InvalidSslPolicy(
                                "rustls CryptoProvider unavailable".to_owned(),
                            )
                        })?;
                    let builder = pingora_rustls::WebPkiClientVerifier::builder_with_provider(
                        Arc::clone(&roots_arc),
                        provider,
                    );
                    let verifier = if verify_mode == DownstreamVerifyMode::On {
                        builder.build()
                    } else {
                        builder.allow_unauthenticated().build()
                    }
                    .map_err(|e| {
                        TlsCertError::InvalidSslPolicy(format!(
                            "failed to build WebPkiClientVerifier: {e}"
                        ))
                    })?;
                    client_cert_verifier = Some(verifier);
                }
                client_root_store = Some(roots_arc);
            }
        } else if matches!(
            verify_mode,
            DownstreamVerifyMode::On | DownstreamVerifyMode::Optional
        ) {
            return Err(TlsCertError::InvalidSslPolicy(format!(
                "ssl_verify_client '{}' requires ssl_client_certificate to be configured",
                verify_mode.as_str()
            )));
        }

        #[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
        if matches!(
            verify_mode,
            DownstreamVerifyMode::On | DownstreamVerifyMode::Optional
        ) && client_cert_verifier.is_none()
        {
            return Err(TlsCertError::InvalidSslPolicy(
                "downstream mTLS requires ssl_client_certificate".to_owned(),
            ));
        }

        Ok(Self {
            verify_mode,
            verify_depth,
            client_ca_fingerprint,
            allow_tls12,
            allow_tls13,
            prefer_server_ciphers: ssl_cfg.prefer_server_ciphers,
            stapling: ssl_cfg.stapling,
            tls12_cipher_list,
            tls13_ciphersuites,
            #[cfg(feature = "tls-openssl")]
            client_ca_store,
            #[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
            client_root_store,
            #[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
            client_cert_verifier,
        })
    }
}

fn split_cipher_config(raw: Option<&str>) -> (Option<String>, Option<String>) {
    let Some(ciphers) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return (None, None);
    };
    let mut tls12_parts = Vec::new();
    let mut tls13_parts = Vec::new();
    for token in ciphers.split(':').map(str::trim).filter(|t| !t.is_empty()) {
        if token.starts_with("TLS_") {
            tls13_parts.push(token);
        } else {
            tls12_parts.push(token);
        }
    }
    let c12 = (!tls12_parts.is_empty()).then(|| tls12_parts.join(":"));
    let c13 = (!tls13_parts.is_empty()).then(|| tls13_parts.join(":"));
    (c12, c13)
}

/// Cached DER-encoded OCSP stapling response for a leaf certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OcspCacheEntry {
    /// Raw DER-encoded `OCSPResponse` bytes.
    pub der: Arc<[u8]>,
    /// Unix timestamp in seconds when this response was fetched.
    pub fetched_at_unix: i64,
    /// Optional `nextUpdate` Unix timestamp parsed from `BasicOCSPResponse`.
    pub next_update_unix: Option<i64>,
}

fn shared_ocsp_http_client() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new())
    })
}

fn current_unix_secs() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

/// Extracts `id-ad-ocsp` (`1.3.6.1.5.5.7.48.1`) responder URI(s) from the X.509 Authority
/// Information Access extension via `x509-parser`.
#[must_use]
pub fn extract_ocsp_responder_urls(cert_der: &[u8]) -> Vec<String> {
    let Ok((_, cert)) = x509_parser::parse_x509_certificate(cert_der) else {
        return Vec::new();
    };
    let mut urls = Vec::new();
    for ext in cert.extensions() {
        if let x509_parser::extensions::ParsedExtension::AuthorityInfoAccess(aia) =
            ext.parsed_extension()
        {
            for desc in &aia.accessdescs {
                if desc.access_method.to_id_string() == "1.3.6.1.5.5.7.48.1"
                    && let x509_parser::extensions::GeneralName::URI(uri) = desc.access_location
                {
                    let trimmed = uri.trim();
                    if (trimmed.starts_with("http://") || trimmed.starts_with("https://"))
                        && !urls.iter().any(|u| u == trimmed)
                    {
                        urls.push(trimmed.to_owned());
                    }
                }
            }
        }
    }
    urls
}

fn push_der_tlv(out: &mut Vec<u8>, tag: u8, value: &[u8]) {
    out.push(tag);
    let len = value.len();
    if len < 128 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
    }
    out.extend_from_slice(value);
}

/// Builds a DER-encoded RFC 6960 `OCSPRequest` (`SHA-1` `CertID`) for `leaf_der` issued by `issuer_der`.
pub fn build_ocsp_request_der(leaf_der: &[u8], issuer_der: &[u8]) -> Result<Vec<u8>, TlsCertError> {
    let (_, leaf) = x509_parser::parse_x509_certificate(leaf_der)
        .map_err(|e| TlsCertError::InvalidPem(format!("invalid leaf X.509 DER for OCSP: {e}")))?;
    let (_, issuer) = x509_parser::parse_x509_certificate(issuer_der)
        .map_err(|e| TlsCertError::InvalidPem(format!("invalid issuer X.509 DER for OCSP: {e}")))?;

    let mut name_hasher = Sha1::new();
    Sha1Digest::update(&mut name_hasher, issuer.subject().as_raw());
    let issuer_name_hash: [u8; 20] = Sha1Digest::finalize(name_hasher).into();

    let mut key_hasher = Sha1::new();
    Sha1Digest::update(
        &mut key_hasher,
        issuer.public_key().subject_public_key.data.as_ref(),
    );
    let issuer_key_hash: [u8; 20] = Sha1Digest::finalize(key_hasher).into();

    let raw_serial = leaf.raw_serial();
    let mut serial_val = Vec::with_capacity(raw_serial.len() + 1);
    if raw_serial.is_empty() {
        serial_val.push(0x00);
    } else {
        if raw_serial.first().is_some_and(|&b| (b & 0x80) != 0) {
            serial_val.push(0x00);
        }
        serial_val.extend_from_slice(raw_serial);
    }

    // SHA-1 AlgorithmIdentifier (1.3.14.3.2.26 + NULL)
    const SHA1_ALG_ID: &[u8] = &[
        0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00,
    ];

    let mut cert_id_inner = Vec::with_capacity(64 + serial_val.len());
    cert_id_inner.extend_from_slice(SHA1_ALG_ID);
    push_der_tlv(&mut cert_id_inner, 0x04, &issuer_name_hash);
    push_der_tlv(&mut cert_id_inner, 0x04, &issuer_key_hash);
    push_der_tlv(&mut cert_id_inner, 0x02, &serial_val);

    let mut cert_id = Vec::with_capacity(cert_id_inner.len() + 4);
    push_der_tlv(&mut cert_id, 0x30, &cert_id_inner);

    let mut single_req = Vec::with_capacity(cert_id.len() + 4);
    push_der_tlv(&mut single_req, 0x30, &cert_id);

    let mut req_list = Vec::with_capacity(single_req.len() + 4);
    push_der_tlv(&mut req_list, 0x30, &single_req);

    let mut tbs_req = Vec::with_capacity(req_list.len() + 4);
    push_der_tlv(&mut tbs_req, 0x30, &req_list);

    let mut ocsp_req = Vec::with_capacity(tbs_req.len() + 4);
    push_der_tlv(&mut ocsp_req, 0x30, &tbs_req);
    Ok(ocsp_req)
}

fn read_der_tlv(slice: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = slice.split_first()?;
    let (&len_byte, after_len) = rest.split_first()?;
    let (len, body_start) = if (len_byte & 0x80) == 0 {
        (usize::from(len_byte), after_len)
    } else {
        let num_octets = usize::from(len_byte & 0x7f);
        if num_octets == 0 || num_octets > 4 {
            return None;
        }
        let octets = after_len.get(..num_octets)?;
        let mut len_acc = 0_usize;
        for &b in octets {
            len_acc = (len_acc << 8) | usize::from(b);
        }
        (len_acc, after_len.get(num_octets..)?)
    };
    let val = body_start.get(..len)?;
    let rem = body_start.get(len..)?;
    Some((tag, val, rem))
}

/// Validates a DER-encoded RFC 6960 `OCSPResponse` (`responseStatus == successful (0)` and
/// `ResponseBytes` present) without blocking or requiring OpenSSL.
pub fn validate_ocsp_response_der(der: &[u8]) -> Result<Option<i64>, TlsCertError> {
    let (tag, outer_val, outer_rem) = read_der_tlv(der)
        .ok_or_else(|| TlsCertError::InvalidPem("malformed OCSPResponse DER".to_owned()))?;
    if tag != 0x30 || !outer_rem.is_empty() {
        return Err(TlsCertError::InvalidPem(
            "OCSPResponse must be a single DER SEQUENCE".to_owned(),
        ));
    }
    let (status_tag, status_val, after_status) = read_der_tlv(outer_val)
        .ok_or_else(|| TlsCertError::InvalidPem("missing OCSPResponseStatus".to_owned()))?;
    if status_tag != 0x0a || status_val != [0x00] {
        return Err(TlsCertError::InvalidPem(
            "OCSPResponseStatus is not successful (0)".to_owned(),
        ));
    }
    let (rb_ctx_tag, rb_ctx_val, _) = read_der_tlv(after_status)
        .ok_or_else(|| TlsCertError::InvalidPem("OCSPResponse missing responseBytes".to_owned()))?;
    if rb_ctx_tag != 0xa0 {
        return Err(TlsCertError::InvalidPem(
            "OCSPResponse invalid responseBytes tag".to_owned(),
        ));
    }
    let (rb_seq_tag, rb_seq_val, _) = read_der_tlv(rb_ctx_val).ok_or_else(|| {
        TlsCertError::InvalidPem("OCSPResponse malformed responseBytes".to_owned())
    })?;
    if rb_seq_tag != 0x30 {
        return Err(TlsCertError::InvalidPem(
            "OCSPResponse responseBytes must be SEQUENCE".to_owned(),
        ));
    }
    let (oid_tag, oid_val, after_oid) = read_der_tlv(rb_seq_val).ok_or_else(|| {
        TlsCertError::InvalidPem("OCSPResponse missing responseType OID".to_owned())
    })?;
    // id-pkix-ocsp-basic = 1.3.6.1.5.5.7.48.1.1 -> 2b 06 01 05 05 07 30 01 01
    if oid_tag != 0x06 || oid_val != [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01] {
        return Err(TlsCertError::InvalidPem(
            "unsupported OCSP responseType OID".to_owned(),
        ));
    }
    let (resp_oct_tag, resp_oct_val, _) = read_der_tlv(after_oid).ok_or_else(|| {
        TlsCertError::InvalidPem("OCSPResponse missing response OCTET STRING".to_owned())
    })?;
    if resp_oct_tag != 0x04 || resp_oct_val.is_empty() {
        return Err(TlsCertError::InvalidPem(
            "OCSPResponse response must be non-empty OCTET STRING".to_owned(),
        ));
    }

    #[cfg(feature = "tls-openssl")]
    {
        let parsed = openssl::ocsp::OcspResponse::from_der(der).map_err(|e| {
            TlsCertError::InvalidPem(format!("OpenSSL rejected OCSPResponse DER: {e}"))
        })?;
        if parsed.status() != openssl::ocsp::OcspResponseStatus::SUCCESSFUL {
            return Err(TlsCertError::InvalidPem(
                "OCSPResponseStatus is not SUCCESSFUL".to_owned(),
            ));
        }
    }

    Ok(None)
}

/// Fetches and validates a DER OCSP response asynchronously from `url` via `reqwest::Client`.
pub async fn fetch_ocsp_response_async(
    client: &reqwest::Client,
    url: &str,
    request_der: &[u8],
) -> Result<(Vec<u8>, Option<i64>), TlsCertError> {
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err(TlsCertError::InvalidSslPolicy(format!(
            "unsupported OCSP responder scheme in '{url}'"
        )));
    }
    let resp = client
        .post(url)
        .header("content-type", "application/ocsp-request")
        .header("accept", "application/ocsp-response")
        .body(request_der.to_vec())
        .timeout(std::time::Duration::from_secs(5))
        .send()
        .await
        .map_err(|e| TlsCertError::Io {
            path: url.to_owned(),
            message: e.to_string(),
        })?;
    if !resp.status().is_success() {
        return Err(TlsCertError::Io {
            path: url.to_owned(),
            message: format!("OCSP responder returned HTTP {}", resp.status()),
        });
    }
    let bytes = resp.bytes().await.map_err(|e| TlsCertError::Io {
        path: url.to_owned(),
        message: e.to_string(),
    })?;
    if bytes.is_empty() || bytes.len() > 65_536 {
        return Err(TlsCertError::InvalidPem(
            "OCSP response body empty or exceeds 64 KiB limit".to_owned(),
        ));
    }
    let next_update = validate_ocsp_response_der(&bytes)?;
    Ok((bytes.to_vec(), next_update))
}

/// Pre-compiled X.509 certificate chain and private key ready for lock-free TLS handshakes.
#[derive(Clone)]
pub struct CompiledCert {
    /// Covered DNS names (lowercase ASCII, e.g. `"api.example.com"`, `"*.example.com"`).
    pub domains: Vec<String>,
    /// Issuer common/organization summary.
    pub issuer: String,
    /// Formatted `not_after` timestamp.
    pub not_after: String,
    /// Expiration Unix epoch timestamp in seconds (if parseable).
    pub not_after_unix: Option<i64>,
    /// Origin of this certificate.
    pub source: CertSource,
    /// Configured downstream `ssl_verify_client` policy (`"off"`, `"on"`, `"optional"`, `"optional_no_ca"`).
    pub verify_client_policy: Option<String>,
    /// Pre-compiled downstream mTLS, TLS version, and cipher suite policy (`NGN-SEC-002`).
    pub ssl_policy: CompiledDownstreamSslPolicy,
    /// Leaf certificate DER bytes (public material used for AIA/OCSP request construction).
    pub(crate) leaf_der: Vec<u8>,
    /// First intermediate/issuer certificate DER bytes, if provided in the chain.
    pub(crate) issuer_der: Option<Vec<u8>>,
    /// OCSP responder URLs extracted from leaf X.509 AIA extension.
    pub(crate) ocsp_responder_urls: Vec<String>,
    /// Lock-free cached DER OCSP response updated asynchronously in the background.
    pub(crate) ocsp_response: Arc<ArcSwap<Option<OcspCacheEntry>>>,
    /// Rate-limiter timestamp (Unix seconds) for background OCSP refresh attempts.
    pub(crate) ocsp_last_attempt_unix: Arc<AtomicI64>,
    #[cfg(feature = "tls-openssl")]
    pub(crate) leaf: openssl::x509::X509,
    #[cfg(feature = "tls-openssl")]
    pub(crate) intermediates: Vec<openssl::x509::X509>,
    #[cfg(feature = "tls-openssl")]
    pub(crate) pkey: openssl::pkey::PKey<openssl::pkey::Private>,
    #[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
    pub(crate) certified_key: Arc<ArcSwap<pingora_rustls::sign::CertifiedKey>>,
    /// Raw public certificate chain PEM bytes retained when compiled without OpenSSL.
    #[cfg(not(feature = "tls-openssl"))]
    pub fullchain_pem: Vec<u8>,
}

impl std::fmt::Debug for CompiledCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledCert")
            .field("domains", &self.domains)
            .field("issuer", &self.issuer)
            .field("not_after", &self.not_after)
            .field("source", &self.source)
            .field("verify_client_policy", &self.verify_client_policy)
            .field("pkey", &"[REDACTED]")
            .finish()
    }
}

impl CompiledCert {
    /// Attaches a pre-compiled [`CompiledDownstreamSslPolicy`] (`ssl_verify_client`, `ssl_client_certificate`,
    /// `ssl_protocols`, `ssl_ciphers`, `ssl_prefer_server_ciphers`, `ssl_stapling`) to this certificate.
    #[must_use]
    pub fn with_ssl_policy(mut self, policy: CompiledDownstreamSslPolicy) -> Self {
        self.verify_client_policy = Some(policy.verify_mode.as_str().to_owned());
        self.ssl_policy = policy;
        if self.ssl_policy.stapling {
            self.spawn_ocsp_refresh_if_needed();
        }
        self
    }

    /// Returns the OCSP responder URLs extracted from this certificate's AIA extension.
    #[must_use]
    pub fn ocsp_responder_urls(&self) -> &[String] {
        &self.ocsp_responder_urls
    }

    /// Returns cached OCSP DER bytes in $O(1)$ lock-free time if present and unexpired.
    #[must_use]
    pub fn cached_ocsp_der(&self) -> Option<Arc<[u8]>> {
        let guard = self.ocsp_response.load();
        let entry = guard.as_ref().as_ref()?;
        let now = current_unix_secs();
        if let Some(next_up) = entry.next_update_unix
            && now >= next_up
        {
            return None;
        }
        Some(Arc::clone(&entry.der))
    }

    /// Stores validated DER OCSP bytes into the lock-free cache and updates Rustls `CertifiedKey::ocsp`.
    pub fn set_cached_ocsp(&self, der: Vec<u8>, next_update_unix: Option<i64>) {
        let entry = OcspCacheEntry {
            der: Arc::from(der.as_slice()),
            fetched_at_unix: current_unix_secs(),
            next_update_unix,
        };
        self.ocsp_response.store(Arc::new(Some(entry)));
        #[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
        {
            let cur = self.certified_key.load();
            let mut next_ck = (**cur).clone();
            next_ck.ocsp = Some(der);
            self.certified_key.store(Arc::new(next_ck));
        }
    }

    /// Asynchronously fetches a fresh OCSP stapling response from the certificate's AIA responder
    /// using `client` and updates the lock-free cache.
    pub async fn refresh_ocsp_async(&self, client: &reqwest::Client) -> Result<bool, TlsCertError> {
        if !self.ssl_policy.stapling || self.ocsp_responder_urls.is_empty() {
            return Ok(false);
        }
        let Some(ref issuer_der) = self.issuer_der else {
            return Ok(false);
        };
        let req_der = build_ocsp_request_der(&self.leaf_der, issuer_der)?;
        let mut last_err = None;
        for url in &self.ocsp_responder_urls {
            match fetch_ocsp_response_async(client, url, &req_der).await {
                Ok((der, next_update)) => {
                    self.set_cached_ocsp(der, next_update);
                    return Ok(true);
                }
                Err(err) => {
                    last_err = Some(err);
                }
            }
        }
        if let Some(err) = last_err {
            Err(err)
        } else {
            Ok(false)
        }
    }

    /// Triggers a non-blocking background OCSP fetch via Tokio when `ssl_stapling on;` is enabled
    /// and the cached response is missing or due for refresh (rate-limited to once per 60s).
    pub fn spawn_ocsp_refresh_if_needed(&self) {
        if !self.ssl_policy.stapling
            || self.ocsp_responder_urls.is_empty()
            || self.issuer_der.is_none()
        {
            return;
        }
        let now = current_unix_secs();
        let needs_refresh = {
            let guard = self.ocsp_response.load();
            match guard.as_ref() {
                None => true,
                Some(entry) => {
                    let expired = entry.next_update_unix.is_some_and(|exp| now + 3600 >= exp);
                    let stale = now.saturating_sub(entry.fetched_at_unix) >= 3600;
                    expired || stale
                }
            }
        };
        if !needs_refresh {
            return;
        }
        let prev = self.ocsp_last_attempt_unix.load(Ordering::Acquire);
        if prev != 0 && now.saturating_sub(prev) < 60 {
            return;
        }
        if self
            .ocsp_last_attempt_unix
            .compare_exchange(prev, now.max(1), Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let cert = self.clone();
        handle.spawn(async move {
            if let Err(err) = cert.refresh_ocsp_async(shared_ocsp_http_client()).await {
                tracing::debug!(error = %err, domains = ?cert.domains, "background OCSP refresh failed");
            }
        });
    }

    /// Parses a PEM certificate chain and private key synchronously, verifying key-pair match and
    /// domain SAN/CN coverage (`NGN-SEC-037`).
    ///
    /// Callers on async runtimes MUST invoke [`CompiledCert::from_pem_async`] or run inside
    /// `tokio::task::spawn_blocking` so Tokio worker threads never block on ASN.1 parsing.
    pub fn from_pem_bytes(
        fullchain_pem: &[u8],
        privkey_pem: &[u8],
        source: CertSource,
        explicit_domains: &[String],
        verify_client_policy: Option<String>,
    ) -> Result<Self, TlsCertError> {
        let mode = DownstreamVerifyMode::parse(verify_client_policy.as_deref())?;
        let ssl_policy = CompiledDownstreamSslPolicy {
            verify_mode: mode,
            ..CompiledDownstreamSslPolicy::default()
        };

        #[cfg(feature = "tls-openssl")]
        {
            let stack = openssl::x509::X509::stack_from_pem(fullchain_pem)
                .map_err(|e| TlsCertError::InvalidPem(e.to_string()))?;
            let mut iter = stack.into_iter();
            let leaf = iter.next().ok_or(TlsCertError::EmptyChain)?;
            let intermediates: Vec<openssl::x509::X509> = iter.collect();
            let pkey = openssl::pkey::PKey::private_key_from_pem(privkey_pem)
                .map_err(|e| TlsCertError::InvalidPem(e.to_string()))?;

            // NGN-SEC-037: Verify leaf certificate public key matches private key!
            let leaf_pub = leaf.public_key().map_err(|e| {
                TlsCertError::InvalidPem(format!("failed to read leaf public key: {e}"))
            })?;
            if !leaf_pub.public_eq(&pkey) {
                return Err(TlsCertError::KeyMismatch);
            }

            let mut cert_domains: Vec<String> = Vec::new();
            if let Some(sans) = leaf.subject_alt_names() {
                for san in sans {
                    if let Some(dns) = san.dnsname() {
                        let lower = normalize_sni_host(dns);
                        if !lower.is_empty() && lower != "*" && !cert_domains.contains(&lower) {
                            cert_domains.push(lower);
                        }
                    }
                }
            }
            if cert_domains.is_empty() {
                for entry in leaf
                    .subject_name()
                    .entries_by_nid(openssl::nid::Nid::COMMONNAME)
                {
                    if let Ok(utf8) = entry.data().to_string() {
                        let lower = normalize_sni_host(&utf8);
                        if !lower.is_empty() && lower != "*" && !cert_domains.contains(&lower) {
                            cert_domains.push(lower);
                        }
                    }
                }
            }

            let domains = merge_and_verify_domains(&cert_domains, explicit_domains, source)?;

            let issuer = extract_x509_name_summary(leaf.issuer_name());
            let not_after = leaf.not_after().to_string();
            let not_after_unix = compute_not_after_unix(&leaf);
            let leaf_der = leaf.to_der().unwrap_or_default();
            let issuer_der = intermediates.first().and_then(|c| c.to_der().ok());
            let ocsp_responder_urls = extract_ocsp_responder_urls(&leaf_der);

            Ok(Self {
                domains,
                issuer,
                not_after,
                not_after_unix,
                source,
                verify_client_policy,
                ssl_policy,
                leaf_der,
                issuer_der,
                ocsp_responder_urls,
                ocsp_response: Arc::new(ArcSwap::from_pointee(None)),
                ocsp_last_attempt_unix: Arc::new(AtomicI64::new(0)),
                leaf,
                intermediates,
                pkey,
            })
        }

        #[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
        {
            pingora_rustls::install_default_crypto_provider();
            let cert_ders = parse_pem_blocks(fullchain_pem, "CERTIFICATE")?;
            let leaf_der = cert_ders.first().cloned().ok_or(TlsCertError::EmptyChain)?;
            let issuer_der = cert_ders.get(1).cloned();
            let certs: Vec<pingora_rustls::CertificateDer<'static>> = cert_ders
                .into_iter()
                .map(pingora_rustls::CertificateDer::from)
                .collect();
            let privkey_der = parse_private_key_pem_der(privkey_pem)?;
            let provider = pingora_rustls::CryptoProvider::get_default().ok_or_else(|| {
                TlsCertError::InvalidPem("rustls CryptoProvider unavailable".to_owned())
            })?;
            let signing_key = provider
                .key_provider
                .load_private_key(privkey_der)
                .map_err(|e| TlsCertError::InvalidPem(e.to_string()))?;
            let certified_key = pingora_rustls::sign::CertifiedKey::new(certs, signing_key);
            certified_key
                .keys_match()
                .map_err(|_| TlsCertError::KeyMismatch)?;

            let meta = extract_x509_metadata_from_der(&leaf_der)?;
            let domains = merge_and_verify_domains(&meta.domains, explicit_domains, source)?;

            Ok(Self {
                domains,
                issuer: meta.issuer,
                not_after: meta.not_after,
                not_after_unix: meta.not_after_unix,
                source,
                verify_client_policy,
                ssl_policy,
                leaf_der,
                issuer_der,
                ocsp_responder_urls: meta.ocsp_responder_urls,
                ocsp_response: Arc::new(ArcSwap::from_pointee(None)),
                ocsp_last_attempt_unix: Arc::new(AtomicI64::new(0)),
                certified_key: Arc::new(ArcSwap::from_pointee(certified_key)),
                fullchain_pem: fullchain_pem.to_vec(),
            })
        }

        #[cfg(not(any(feature = "tls-openssl", feature = "tls-rustls")))]
        {
            let cert_ders = parse_pem_blocks(fullchain_pem, "CERTIFICATE")?;
            let leaf_der = cert_ders.first().cloned().ok_or(TlsCertError::EmptyChain)?;
            let issuer_der = cert_ders.get(1).cloned();
            if !privkey_pem.windows(11).any(|w| w == b"-----BEGIN ") {
                return Err(TlsCertError::InvalidPem(
                    "missing PEM private key header".to_owned(),
                ));
            }
            let meta = extract_x509_metadata_from_der(&leaf_der)?;
            let domains = merge_and_verify_domains(&meta.domains, explicit_domains, source)?;
            Ok(Self {
                domains,
                issuer: meta.issuer,
                not_after: meta.not_after,
                not_after_unix: meta.not_after_unix,
                source,
                verify_client_policy,
                ssl_policy,
                leaf_der,
                issuer_der,
                ocsp_responder_urls: meta.ocsp_responder_urls,
                ocsp_response: Arc::new(ArcSwap::from_pointee(None)),
                ocsp_last_attempt_unix: Arc::new(AtomicI64::new(0)),
                fullchain_pem: fullchain_pem.to_vec(),
            })
        }
    }

    /// Offloads PEM parsing to `tokio::task::spawn_blocking` (zeroizing `privkey_pem` on completion).
    pub async fn from_pem_async(
        fullchain_pem: Vec<u8>,
        privkey_pem: Vec<u8>,
        source: CertSource,
        explicit_domains: Vec<String>,
        verify_client_policy: Option<String>,
    ) -> Result<Self, TlsCertError> {
        let zeroizing_key = Zeroizing::new(privkey_pem);
        tokio::task::spawn_blocking(move || {
            Self::from_pem_bytes(
                &fullchain_pem,
                &zeroizing_key,
                source,
                &explicit_domains,
                verify_client_policy,
            )
        })
        .await
        .map_err(|e| TlsCertError::Join(e.to_string()))?
    }

    /// Synchronously reads certificate chain and private key files (enforcing `0o077` private key
    /// permissions and `Zeroizing` key buffer scrubbing) and compiles them.
    pub fn from_files_sync(
        cert_path: &Path,
        key_path: &Path,
        source: CertSource,
        explicit_domains: &[String],
        verify_client_policy: Option<String>,
    ) -> Result<Self, TlsCertError> {
        let cert_bytes = read_tls_file_bounded(cert_path)?;
        let key_bytes = read_private_key_zeroizing(key_path)?;
        Self::from_pem_bytes(
            &cert_bytes,
            &key_bytes,
            source,
            explicit_domains,
            verify_client_policy,
        )
    }

    /// Reads certificate chain and private key files on a `spawn_blocking` thread (enforcing `0o077`
    /// private key permissions and `Zeroizing` key buffer scrubbing) and compiles them.
    pub async fn from_files_async(
        cert_path: PathBuf,
        key_path: PathBuf,
        source: CertSource,
        explicit_domains: Vec<String>,
        verify_client_policy: Option<String>,
    ) -> Result<Self, TlsCertError> {
        tokio::task::spawn_blocking(move || {
            Self::from_files_sync(
                &cert_path,
                &key_path,
                source,
                &explicit_domains,
                verify_client_policy,
            )
        })
        .await
        .map_err(|e| TlsCertError::Join(e.to_string()))?
    }

    /// Builds a [`CertSummary`] snapshot relative to `now_unix` seconds.
    #[must_use]
    pub fn summary(&self, now_unix: i64) -> CertSummary {
        let days_remaining = self
            .not_after_unix
            .map_or(0, |exp| exp.saturating_sub(now_unix) / 86_400);
        CertSummary {
            domains: self.domains.clone(),
            issuer: self.issuer.clone(),
            not_after: self.not_after.clone(),
            source: self.source,
            days_remaining,
        }
    }
}

/// Validates and merges explicit domain hints against leaf X.509 SANs / Subject CN (`NGN-SEC-037`).
fn merge_and_verify_domains(
    cert_domains: &[String],
    explicit_domains: &[String],
    source: CertSource,
) -> Result<Vec<String>, TlsCertError> {
    if source == CertSource::Api {
        if explicit_domains.is_empty() {
            if cert_domains.is_empty() {
                return Err(TlsCertError::DomainMismatch("<empty>".to_owned()));
            }
            return Ok(cert_domains.to_vec());
        }
        let mut verified = cert_domains.to_vec();
        for extra in explicit_domains {
            let lower = normalize_sni_host(extra);
            if lower.is_empty() || lower == "*" || !cert_covers_domain(cert_domains, &lower) {
                return Err(TlsCertError::DomainMismatch(extra.clone()));
            }
            if !verified.contains(&lower) {
                verified.push(lower);
            }
        }
        return Ok(verified);
    }

    let mut out = cert_domains.to_vec();
    for extra in explicit_domains {
        let lower = normalize_sni_host(extra);
        // Never admit catch-all placeholders (`_`, `*`) or regex `~` patterns into SNI lookup tables.
        if lower.is_empty() || lower == "*" || lower == "_" || lower.starts_with('~') {
            continue;
        }
        if (cert_domains.is_empty() || cert_covers_domain(cert_domains, &lower))
            && !out.contains(&lower)
        {
            out.push(lower);
        }
    }
    Ok(out)
}

/// Returns `true` if `candidate` (either exact hostname or `*.parent` wildcard) is covered by at
/// least one SAN/CN pattern in `cert_domains` under RFC 9525 single-label wildcard semantics.
#[must_use]
pub fn cert_covers_domain(cert_domains: &[String], candidate: &str) -> bool {
    let cand = normalize_sni_host(candidate);
    if cand.is_empty() || cand == "*" {
        return false;
    }
    for pat in cert_domains {
        if pat == &cand {
            return true;
        }
        if let Some(parent) = pat.strip_prefix("*.")
            && parent.contains('.')
            && let Some((first_label, cand_parent)) = cand.split_once('.')
            && !first_label.is_empty()
            && first_label != "*"
            && !first_label.contains('.')
            && cand_parent == parent
        {
            return true;
        }
    }
    false
}

#[cfg(not(feature = "tls-openssl"))]
struct ParsedX509Metadata {
    domains: Vec<String>,
    issuer: String,
    not_after: String,
    not_after_unix: Option<i64>,
    ocsp_responder_urls: Vec<String>,
}

#[cfg(not(feature = "tls-openssl"))]
fn extract_x509_metadata_from_der(leaf_der: &[u8]) -> Result<ParsedX509Metadata, TlsCertError> {
    let (_, cert) = x509_parser::parse_x509_certificate(leaf_der)
        .map_err(|e| TlsCertError::InvalidPem(format!("invalid leaf X.509 certificate: {e}")))?;

    let mut domains = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for name in &san.value.general_names {
            if let x509_parser::extensions::GeneralName::DNSName(dns) = name {
                let lower = normalize_sni_host(dns);
                if !lower.is_empty() && lower != "*" && !domains.contains(&lower) {
                    domains.push(lower);
                }
            }
        }
    }
    if domains.is_empty() {
        for cn in cert.subject().iter_common_name() {
            if let Ok(text) = cn.as_str() {
                let lower = normalize_sni_host(text);
                if !lower.is_empty() && lower != "*" && !domains.contains(&lower) {
                    domains.push(lower);
                }
            }
        }
    }

    let issuer = cert
        .issuer()
        .iter_common_name()
        .chain(cert.issuer().iter_organization())
        .find_map(|attr| attr.as_str().ok().map(str::to_owned))
        .unwrap_or_else(|| "unknown".to_owned());

    let not_after_ts = cert.validity().not_after;
    let not_after = not_after_ts.to_string();
    let not_after_unix = Some(not_after_ts.timestamp());
    let ocsp_responder_urls = extract_ocsp_responder_urls(leaf_der);

    Ok(ParsedX509Metadata {
        domains,
        issuer,
        not_after,
        not_after_unix,
        ocsp_responder_urls,
    })
}

#[cfg(not(feature = "tls-openssl"))]
fn parse_pem_blocks(pem: &[u8], expected_label: &str) -> Result<Vec<Vec<u8>>, TlsCertError> {
    use base64::Engine as _;
    let text = std::str::from_utf8(pem)
        .map_err(|_| TlsCertError::InvalidPem("PEM contains non-UTF8 bytes".to_owned()))?;
    let begin_tag = format!("-----BEGIN {expected_label}-----");
    let end_tag = format!("-----END {expected_label}-----");
    let mut blocks = Vec::new();
    let mut rest = text;
    while let Some(start_idx) = rest.find(&begin_tag) {
        let after_begin = rest
            .get(start_idx + begin_tag.len()..)
            .ok_or_else(|| TlsCertError::InvalidPem("truncated PEM header".to_owned()))?;
        let end_idx = after_begin
            .find(&end_tag)
            .ok_or_else(|| TlsCertError::InvalidPem(format!("missing {end_tag}")))?;
        let b64_region = after_begin.get(..end_idx).unwrap_or("");
        let compact: String = b64_region.chars().filter(|c| !c.is_whitespace()).collect();
        let der = base64::engine::general_purpose::STANDARD
            .decode(compact.as_bytes())
            .map_err(|e| TlsCertError::InvalidPem(format!("invalid PEM base64: {e}")))?;
        if !der.is_empty() {
            blocks.push(der);
        }
        rest = after_begin.get(end_idx + end_tag.len()..).unwrap_or("");
    }
    Ok(blocks)
}

#[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
fn parse_private_key_pem_der(
    pem: &[u8],
) -> Result<pingora_rustls::PrivateKeyDer<'static>, TlsCertError> {
    for (label, ctor) in [
        (
            "PRIVATE KEY",
            (|d: Vec<u8>| pingora_rustls::PrivateKeyDer::Pkcs8(d.into()))
                as fn(Vec<u8>) -> pingora_rustls::PrivateKeyDer<'static>,
        ),
        ("RSA PRIVATE KEY", |d: Vec<u8>| {
            pingora_rustls::PrivateKeyDer::Pkcs1(d.into())
        }),
        ("EC PRIVATE KEY", |d: Vec<u8>| {
            pingora_rustls::PrivateKeyDer::Sec1(d.into())
        }),
    ] {
        let mut found = parse_pem_blocks(pem, label)?;
        if let Some(first) = found.drain(..).next() {
            return Ok(ctor(first));
        }
    }
    Err(TlsCertError::InvalidPem(
        "no supported PEM private key block found".to_owned(),
    ))
}

#[cfg(feature = "tls-openssl")]
fn extract_x509_name_summary(name: &openssl::x509::X509NameRef) -> String {
    for nid in [
        openssl::nid::Nid::COMMONNAME,
        openssl::nid::Nid::ORGANIZATIONNAME,
    ] {
        if let Some(entry) = name.entries_by_nid(nid).next()
            && let Ok(utf8) = entry.data().to_string()
        {
            return utf8;
        }
    }
    "unknown".to_owned()
}

#[cfg(feature = "tls-openssl")]
fn format_x509_dn_rfc2253(name: &openssl::x509::X509NameRef) -> String {
    let mut parts = Vec::new();
    for entry in name.entries() {
        let short = entry.object().nid().short_name().unwrap_or("OID");
        if let Ok(val) = entry.data().to_string() {
            parts.push(format!("{short}={val}"));
        }
    }
    parts.reverse();
    parts.join(",")
}

#[cfg(feature = "tls-openssl")]
fn format_x509_serial_hex(cert: &openssl::x509::X509Ref) -> String {
    cert.serial_number()
        .to_bn()
        .ok()
        .and_then(|bn| bn.to_hex_str().ok().map(|s| s.to_string()))
        .unwrap_or_default()
}

#[cfg(feature = "tls-openssl")]
fn compute_not_after_unix(cert: &openssl::x509::X509Ref) -> Option<i64> {
    let epoch = openssl::asn1::Asn1Time::from_unix(0).ok()?;
    let diff = epoch.diff(cert.not_after()).ok()?;
    let secs = i64::from(diff.days)
        .saturating_mul(86_400)
        .saturating_add(i64::from(diff.secs));
    Some(secs)
}

/// Normalizes an SNI hostname: trims surrounding whitespace and trailing `.`, converts to ASCII lowercase.
#[must_use]
pub fn normalize_sni_host(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('.');
    trimmed.to_ascii_lowercase()
}

#[derive(Debug, Clone, Default)]
struct SniLookupTable {
    exact: AHashMap<String, Arc<CompiledCert>>,
    wildcards: AHashMap<String, Arc<CompiledCert>>,
    default_cert: Option<Arc<CompiledCert>>,
    reject_unknown_sni: bool,
}

impl SniLookupTable {
    fn insert(&mut self, cert: &Arc<CompiledCert>, is_default: bool) {
        for domain in &cert.domains {
            let norm = normalize_sni_host(domain);
            if let Some(parent) = norm.strip_prefix("*.") {
                if parent.contains('.') {
                    self.wildcards.insert(parent.to_owned(), Arc::clone(cert));
                }
            } else if !norm.is_empty() && norm != "*" {
                self.exact.insert(norm, Arc::clone(cert));
            }
        }
        if is_default || self.default_cert.is_none() {
            self.default_cert = Some(Arc::clone(cert));
        }
    }

    fn resolve_explicit_host(&self, sni: Option<&str>) -> Option<&Arc<CompiledCert>> {
        let raw_host = sni?;
        let host = normalize_sni_host(raw_host);
        if host.is_empty() {
            return None;
        }
        if let Some(exact) = self.exact.get(&host) {
            return Some(exact);
        }
        if let Some((first_label, parent)) = host.split_once('.')
            && !first_label.is_empty()
            && !first_label.contains('.')
            && parent.contains('.')
            && let Some(wildcard) = self.wildcards.get(parent)
        {
            return Some(wildcard);
        }
        None
    }

    fn resolve(&self, sni: Option<&str>) -> Option<&Arc<CompiledCert>> {
        if let Some(hit) = self.resolve_explicit_host(sni) {
            return Some(hit);
        }
        if self.reject_unknown_sni {
            None
        } else {
            self.default_cert.as_ref()
        }
    }
}

static NEXT_CERT_STORE_GEN: AtomicU64 = AtomicU64::new(1);

fn next_cert_store_generation() -> u64 {
    NEXT_CERT_STORE_GEN.fetch_add(1, Ordering::Relaxed)
}

/// Immutable multi-domain SNI and ACME TLS-ALPN-01 certificate store swapped atomically via [`ArcSwap`].
#[derive(Debug, Clone, Default)]
pub struct CertStore {
    /// Global SNI table (all certificates + API/ACME dynamic certificates).
    global: SniLookupTable,
    /// Per-listener SNI tables isolating `default_server` and `ssl_reject_handshake` per socket (`NGN-SEC-036`).
    per_listener: AHashMap<String, SniLookupTable>,
    /// Ephemeral `acme-tls/1` validation certificates keyed by lowercase domain.
    alpn_challenges: AHashMap<String, Arc<CompiledCert>>,
    /// Deduplicated list of loaded certificates for inspection and metrics.
    certs: Vec<Arc<CompiledCert>>,
    /// Monotonic generation bumped on every mutation for lock-free verifier cache invalidation.
    generation: u64,
}

impl CertStore {
    /// Creates an empty [`CertStore`].
    #[must_use]
    pub fn new(reject_unknown_sni: bool) -> Self {
        Self {
            global: SniLookupTable {
                reject_unknown_sni,
                ..SniLookupTable::default()
            },
            per_listener: AHashMap::new(),
            alpn_challenges: AHashMap::new(),
            certs: Vec::new(),
            generation: next_cert_store_generation(),
        }
    }

    /// Wraps this [`CertStore`] in a shared lock-free [`ArcSwap`].
    #[must_use]
    pub fn into_shared(self) -> Arc<ArcSwap<Self>> {
        Arc::new(ArcSwap::from_pointee(self))
    }

    /// Inserts a compiled certificate globally (`exact` and `*.parent` wildcards).
    pub fn insert(&mut self, cert: Arc<CompiledCert>, is_default: bool) {
        if cert.ssl_policy.stapling {
            cert.spawn_ocsp_refresh_if_needed();
        }
        self.global.insert(&cert, is_default);
        // Propagate dynamically uploaded API / ACME certs into existing listener scopes as exact/wildcard matches.
        if matches!(cert.source, CertSource::Api | CertSource::Acme) {
            for scope in self.per_listener.values_mut() {
                scope.insert(&cert, false);
            }
        }
        self.certs.push(cert);
        self.generation = next_cert_store_generation();
    }

    /// Inserts a compiled certificate scoped to specific `listen` addresses (`NGN-SEC-036`).
    pub fn insert_for_listeners(
        &mut self,
        listeners: &[(String, bool)],
        cert: Arc<CompiledCert>,
        reject_unknown_sni: bool,
    ) {
        if cert.ssl_policy.stapling {
            cert.spawn_ocsp_refresh_if_needed();
        }
        let any_default = listeners.iter().any(|(_, is_def)| *is_def);
        self.global.insert(&cert, any_default);
        for (addr, is_def) in listeners {
            let scope = self.per_listener.entry(addr.clone()).or_default();
            scope.reject_unknown_sni |= reject_unknown_sni;
            scope.insert(&cert, *is_def);
        }
        self.certs.push(cert);
        self.generation = next_cert_store_generation();
    }

    /// Marks `listener_addr` as rejecting unknown SNI handshakes (`ssl_reject_handshake on;`),
    /// even when the default server block configures no static `ssl_certificate`.
    pub fn mark_listener_reject_unknown_sni(&mut self, listener_addr: &str) {
        let scope = self
            .per_listener
            .entry(listener_addr.to_owned())
            .or_default();
        scope.reject_unknown_sni = true;
        self.generation = next_cert_store_generation();
    }

    /// Preserves all non-file (`CertSource::Api` and `CertSource::Acme`) certificates and active
    /// `acme-tls/1` challenges from `prev` across a `SIGHUP` file certificate reload (`NGN-SEC-037`).
    pub fn merge_dynamic_from(&mut self, prev: &Self) {
        for (domain, chal) in &prev.alpn_challenges {
            self.alpn_challenges
                .entry(domain.clone())
                .or_insert_with(|| Arc::clone(chal));
        }
        for cert in &prev.certs {
            if matches!(cert.source, CertSource::Api | CertSource::Acme) {
                self.insert(Arc::clone(cert), false);
            }
        }
        self.generation = next_cert_store_generation();
    }

    /// Returns a cloned [`CertStore`] with an additional uploaded/renewed certificate merged in
    /// for atomic `ArcSwap::store` publication.
    #[must_use]
    pub fn with_upserted_cert(&self, cert: Arc<CompiledCert>, is_default: bool) -> Self {
        let mut next = self.clone();
        next.insert(cert, is_default);
        next
    }

    /// Compiles a renewed/uploaded PEM certificate pair and upserts it into a cloned [`CertStore`]
    /// while preserving the existing vhost's [`CompiledDownstreamSslPolicy`] (mTLS, protocols,
    /// ciphers, `ssl_prefer_server_ciphers`, `ssl_stapling`).
    pub fn upsert_pem_preserving_policy(
        &self,
        fullchain_pem: &[u8],
        privkey_pem: &[u8],
        source: CertSource,
        explicit_domains: &[String],
        is_default: bool,
    ) -> Result<Self, TlsCertError> {
        let mut compiled = CompiledCert::from_pem_bytes(
            fullchain_pem,
            privkey_pem,
            source,
            explicit_domains,
            None,
        )?;

        let mut matched_policy: Option<CompiledDownstreamSslPolicy> = None;
        for dom in &compiled.domains {
            if let Some(existing) = self.global.resolve_explicit_host(Some(dom)) {
                matched_policy = Some(existing.ssl_policy.clone());
                break;
            }
        }
        if matched_policy.is_none() {
            'listener_loop: for scope in self.per_listener.values() {
                for dom in &compiled.domains {
                    if let Some(existing) = scope.resolve_explicit_host(Some(dom)) {
                        matched_policy = Some(existing.ssl_policy.clone());
                        break 'listener_loop;
                    }
                }
            }
        }
        if matched_policy.is_none()
            && let Some(existing) = self.certs.iter().find(|c| {
                c.domains
                    .iter()
                    .any(|d| compiled.domains.iter().any(|cd| cd == d))
            })
        {
            matched_policy = Some(existing.ssl_policy.clone());
        }
        if matched_policy.is_none()
            && is_default
            && let Some(ref def) = self.global.default_cert
        {
            matched_policy = Some(def.ssl_policy.clone());
        }

        if let Some(policy) = matched_policy {
            compiled = compiled.with_ssl_policy(policy);
        }

        let arc_cert = Arc::new(compiled);
        let mut next = self.clone();
        next.certs.retain(|c| c.domains != arc_cert.domains);
        if next.global.default_cert.as_ref().is_some_and(|dc| {
            dc.domains
                .iter()
                .any(|d| arc_cert.domains.iter().any(|nd| nd == d))
        }) {
            next.global.default_cert = Some(Arc::clone(&arc_cert));
        }
        for scope in next.per_listener.values_mut() {
            if scope.default_cert.as_ref().is_some_and(|dc| {
                dc.domains
                    .iter()
                    .any(|d| arc_cert.domains.iter().any(|nd| nd == d))
            }) {
                scope.default_cert = Some(Arc::clone(&arc_cert));
            }
        }
        next.insert(arc_cert, is_default);
        Ok(next)
    }

    #[cfg(any(feature = "tls-openssl", feature = "tls-rustls"))]
    fn certs_for_listener(&self, listener_key: Option<&str>) -> Vec<Arc<CompiledCert>> {
        if let Some(lk) = listener_key
            && let Some(scope) = self.per_listener.get(lk)
        {
            let mut out: Vec<Arc<CompiledCert>> = Vec::new();
            for c in scope
                .exact
                .values()
                .chain(scope.wildcards.values())
                .chain(scope.default_cert.iter())
            {
                if !out.iter().any(|existing| Arc::ptr_eq(existing, c)) {
                    out.push(Arc::clone(c));
                }
            }
            if !out.is_empty() {
                return out;
            }
        }
        self.certs.clone()
    }

    /// Returns a cloned [`CertStore`] with an ephemeral `acme-tls/1` validation certificate registered.
    #[must_use]
    pub fn with_alpn_challenge(&self, domain: &str, cert: Arc<CompiledCert>) -> Self {
        let mut next = self.clone();
        next.alpn_challenges
            .insert(normalize_sni_host(domain), cert);
        next.generation = next_cert_store_generation();
        next
    }

    /// Returns a cloned [`CertStore`] with an `acme-tls/1` challenge removed.
    #[must_use]
    pub fn without_alpn_challenge(&self, domain: &str) -> Self {
        let mut next = self.clone();
        next.alpn_challenges.remove(&normalize_sni_host(domain));
        next.generation = next_cert_store_generation();
        next
    }

    /// Resolves an `acme-tls/1` validation certificate for `sni`.
    #[must_use]
    pub fn resolve_alpn_challenge(&self, sni: &str) -> Option<&Arc<CompiledCert>> {
        let lower = normalize_sni_host(sni);
        self.alpn_challenges.get(&lower)
    }

    /// Resolves a server certificate for `sni` in $O(k)$ lock-free time following RFC 9525:
    /// 1. Exact SNI match (`api.example.com`).
    /// 2. Single-label wildcard (`*.example.com` matches `api.example.com`, NOT `a.b.example.com` or `example.com`).
    /// 3. Fallback `default_cert` unless `reject_unknown_sni` is enabled.
    #[must_use]
    pub fn resolve_sni(&self, sni: Option<&str>) -> Option<&Arc<CompiledCert>> {
        self.global.resolve(sni)
    }

    /// Resolves a server certificate scoped to `listener_key` if per-listener bindings exist,
    /// falling back to global lookup otherwise (`NGN-SEC-036`).
    #[must_use]
    pub fn resolve_sni_for_listener(
        &self,
        listener_key: Option<&str>,
        sni: Option<&str>,
    ) -> Option<&Arc<CompiledCert>> {
        if let Some(lk) = listener_key
            && let Some(scope) = self.per_listener.get(lk)
        {
            return scope.resolve(sni);
        }
        self.global.resolve(sni)
    }

    /// Looks up a compiled certificate's `client_ca_fingerprint` for `server_names` (or default cert).
    #[must_use]
    pub fn lookup_client_ca_fingerprint(&self, server_names: &[String]) -> Option<[u8; 32]> {
        for name in server_names {
            let trimmed = name.trim();
            if !trimmed.is_empty()
                && let Some(cert) = self.global.resolve_explicit_host(Some(trimmed))
                && cert.ssl_policy.client_ca_fingerprint.is_some()
            {
                return cert.ssl_policy.client_ca_fingerprint;
            }
        }
        self.certs
            .iter()
            .find_map(|c| c.ssl_policy.client_ca_fingerprint)
    }

    /// Total number of loaded server certificates (excluding ephemeral ALPN challenges).
    #[must_use]
    pub fn len(&self) -> usize {
        self.certs.len()
    }

    /// Returns `true` if no server certificates are loaded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.certs.is_empty()
    }

    /// Produces [`CertSummary`] records for `GET /v1/certs`.
    #[must_use]
    pub fn summaries(&self, now_unix: i64) -> Vec<CertSummary> {
        self.certs.iter().map(|c| c.summary(now_unix)).collect()
    }

    /// Returns all `(domain, expiry_unix_secs)` pairs for Prometheus `nginora_tls_cert_expiry_timestamp_seconds`.
    #[must_use]
    pub fn domain_expiries(&self) -> Vec<(String, i64)> {
        let mut out = Vec::new();
        for cert in &self.certs {
            if let Some(ts) = cert.not_after_unix {
                for domain in &cert.domains {
                    out.push((domain.clone(), ts));
                }
            }
        }
        out
    }
}

/// Refreshes cached OCSP stapling responses across all certificates in `store` with `ssl_stapling on;`.
pub async fn refresh_ocsp_for_store(store: &CertStore, client: &reqwest::Client) -> usize {
    let mut updated = 0_usize;
    for cert in &store.certs {
        if cert.ssl_policy.stapling && matches!(cert.refresh_ocsp_async(client).await, Ok(true)) {
            updated = updated.saturating_add(1);
        }
    }
    updated
}

/// Per-connection TLS handshake metadata attached to Pingora's `SslDigest.extension`
/// for downstream variable resolution (`$ssl_*`) and `421 Misdirected Request` checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsConnectionMeta {
    /// SNI hostname sent in `ClientHello`, normalized to lowercase ASCII.
    pub sni_host: Option<String>,
    /// Negotiated ALPN protocol (`"h2"`, `"http/1.1"`, `"acme-tls/1"`).
    pub alpn_protocol: Option<String>,
    /// Negotiated TLS protocol version (`"TLSv1.3"`, `"TLSv1.2"`).
    pub protocol_version: String,
    /// Negotiated cipher suite name.
    pub cipher: String,
    /// `ssl_verify_client` policy of the certificate/server matched during TLS handshake.
    pub handshake_verify_client_policy: String,
    /// SHA-256 fingerprint of the client CA bundle active during TLS handshake (`NGN-SEC-036`).
    pub handshake_ca_fingerprint: Option<[u8; 32]>,
    /// Whether the TLS session was resumed (`$ssl_session_reused`: `"r"` vs `"."`).
    pub session_reused: bool,
    /// `$ssl_client_verify` (`"SUCCESS"`, `"NONE"`, or `"FAILED:..."`, `NGN-SEC-002`).
    pub client_verify: String,
    /// `$ssl_client_s_dn` RFC 2253 Subject DN of verified/presented client certificate.
    pub client_s_dn: String,
    /// `$ssl_client_i_dn` RFC 2253 Issuer DN of client certificate.
    pub client_i_dn: String,
    /// `$ssl_client_serial` uppercase hex serial number of client certificate.
    pub client_serial: String,
    /// `$ssl_client_fingerprint` lowercase SHA-1 hex digest of presented client certificate.
    pub client_fingerprint: String,
}

impl Default for TlsConnectionMeta {
    fn default() -> Self {
        Self {
            sni_host: None,
            alpn_protocol: None,
            protocol_version: String::new(),
            cipher: String::new(),
            handshake_verify_client_policy: "off".to_owned(),
            handshake_ca_fingerprint: None,
            session_reused: false,
            client_verify: "NONE".to_owned(),
            client_s_dn: String::new(),
            client_i_dn: String::new(),
            client_serial: String::new(),
            client_fingerprint: String::new(),
        }
    }
}

/// Dynamic lock-free Pingora `TlsAccept` handler reading from `Arc<ArcSwap<CertStore>>`.
#[derive(Clone)]
pub struct NginoraTlsAccept {
    /// Shared certificate store across listeners and ACME renewal tasks.
    pub cert_store: Arc<ArcSwap<CertStore>>,
    /// Optional listener address key (`"0.0.0.0:443"`) for per-listener SNI isolation (`NGN-SEC-036`).
    pub listener_key: Option<String>,
}

impl NginoraTlsAccept {
    /// Constructs a new [`NginoraTlsAccept`] backed by `cert_store`.
    #[must_use]
    pub fn new(cert_store: Arc<ArcSwap<CertStore>>) -> Self {
        Self {
            cert_store,
            listener_key: None,
        }
    }

    /// Constructs a per-listener [`NginoraTlsAccept`] scoped to `listener_key`.
    #[must_use]
    pub fn for_listener(
        cert_store: Arc<ArcSwap<CertStore>>,
        listener_key: impl Into<String>,
    ) -> Self {
        Self {
            cert_store,
            listener_key: Some(listener_key.into()),
        }
    }
}

#[cfg(feature = "tls-openssl")]
fn apply_openssl_cert_and_policy(
    ssl: &mut pingora_core::protocols::tls::TlsRef,
    cert: &CompiledCert,
    include_intermediates: bool,
) {
    use openssl::ssl::{SslVerifyMode, SslVersion};

    // Post-version-selection enforcement: reject if the negotiated TLS version is disallowed by
    // `cert.ssl_policy` (covers no-SNI handshakes and non-ACME TLS 1.2 attempts during active
    // `acme-tls/1` challenges; legitimate TLS 1.2 `acme-tls/1` validators attach `alpn_cert` in
    // `alpn_select_callback`).
    let negotiated = ssl.version_str();
    if (negotiated == "TLSv1.2" && !cert.ssl_policy.allow_tls12)
        || (negotiated == "TLSv1.3" && !cert.ssl_policy.allow_tls13)
        || !matches!(negotiated, "TLSv1.2" | "TLSv1.3")
    {
        return;
    }

    if let Err(err) = pingora_openssl::ext::ssl_use_certificate(ssl, &cert.leaf) {
        tracing::warn!(error = %err, "failed to attach leaf certificate in SNI callback");
        return;
    }
    if include_intermediates {
        for inter in &cert.intermediates {
            if let Err(err) = pingora_openssl::ext::ssl_add_chain_cert(ssl, inter) {
                tracing::warn!(error = %err, "failed to attach chain certificate in SNI callback");
            }
        }
    }
    if let Err(err) = pingora_openssl::ext::ssl_use_private_key(ssl, &cert.pkey) {
        tracing::warn!(error = %err, "failed to attach private key in SNI callback");
        return;
    }

    // Enforce per-server TLS protocol floor/ceiling (`NGN-SEC-002`)
    let min_ver = if cert.ssl_policy.allow_tls12 {
        SslVersion::TLS1_2
    } else {
        SslVersion::TLS1_3
    };
    let max_ver = if cert.ssl_policy.allow_tls13 {
        SslVersion::TLS1_3
    } else {
        SslVersion::TLS1_2
    };
    let _ = ssl.set_min_proto_version(Some(min_ver));
    let _ = ssl.set_max_proto_version(Some(max_ver));

    // Enforce per-server cipher lists (`NGN-SEC-002`, `NGN-AUDIT-066`; `CIPHER_SERVER_PREFERENCE`
    // is applied at `SslAcceptorBuilder` level via `apply_listener_cipher_preference` since
    // `openssl` `SslRef` does not wrap `SSL_set_options` under `#![forbid(unsafe_code)]`).
    if let Some(ref c12) = cert.ssl_policy.tls12_cipher_list {
        let _ = ssl.set_cipher_list(c12);
    }
    if let Some(ref c13) = cert.ssl_policy.tls13_ciphersuites {
        let _ = ssl.set_ciphersuites(c13);
    }

    // Enforce per-server downstream mTLS (`ssl_verify_client`, `ssl_client_certificate`, `ssl_verify_depth`)
    ssl.param_mut()
        .set_depth(i32::try_from(cert.ssl_policy.verify_depth).unwrap_or(1));
    if let Some(ref ca_store) = cert.ssl_policy.client_ca_store {
        let _ = pingora_openssl::ext::ssl_set_verify_cert_store(ssl, ca_store);
    }
    match cert.ssl_policy.verify_mode {
        DownstreamVerifyMode::Off => {
            ssl.set_verify(SslVerifyMode::NONE);
        }
        DownstreamVerifyMode::On => {
            if cert.ssl_policy.client_ca_store.is_some() {
                ssl.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
            } else {
                // Fail closed if `verify_client_policy` was set to `"on"` without a CA store!
                ssl.set_verify_callback(
                    SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT,
                    |_, _| false,
                );
            }
        }
        DownstreamVerifyMode::Optional => {
            if cert.ssl_policy.client_ca_store.is_some() {
                ssl.set_verify(SslVerifyMode::PEER);
            } else {
                ssl.set_verify_callback(SslVerifyMode::PEER, |_, _| false);
            }
        }
        DownstreamVerifyMode::OptionalNoCa => {
            // Accept untrusted client certificates at the TLS layer while recording actual X509VerifyResult!
            ssl.set_verify_callback(SslVerifyMode::PEER, |_, _| true);
        }
    }
}

#[cfg(feature = "tls-openssl")]
#[async_trait]
impl pingora_core::listeners::TlsAccept for NginoraTlsAccept {
    async fn certificate_callback(&self, ssl: &mut pingora_core::protocols::tls::TlsRef) {
        // Lock-free guard held strictly synchronously (no `.await` inside this block).
        let store = self.cert_store.load();
        let sni = ssl
            .servername(openssl::ssl::NameType::HOST_NAME)
            .map(normalize_sni_host);

        // NGN-SEC-008: NEVER attach an ephemeral `acme-tls/1` challenge cert here unless ALPN was
        // already negotiated to `acme-tls/1`. In OpenSSL 3's standard handshake sequence,
        // `certificate_callback` fires BEFORE `alpn_select_callback`: we attach the production cert
        // here (deferring intermediates only while an active ALPN challenge exists for `sni` so
        // `alpn_select_callback` can cleanly swap in the single self-signed `acme-tls/1` cert ONLY
        // when the client exclusively offers `acme-tls/1`, or append `intermediates` for `h2`/`http/1.1`!).
        if ssl.selected_alpn_protocol() == Some(b"acme-tls/1") {
            if let Some(ref host) = sni
                && let Some(alpn_cert) = store.resolve_alpn_challenge(host)
            {
                let _ = pingora_openssl::ext::ssl_use_certificate(ssl, &alpn_cert.leaf);
                let _ = pingora_openssl::ext::ssl_use_private_key(ssl, &alpn_cert.pkey);
                ssl.set_verify(openssl::ssl::SslVerifyMode::NONE);
            }
            return;
        }

        let has_active_alpn_challenge = sni
            .as_deref()
            .is_some_and(|host| store.resolve_alpn_challenge(host).is_some());

        if let Some(cert) =
            store.resolve_sni_for_listener(self.listener_key.as_deref(), sni.as_deref())
        {
            apply_openssl_cert_and_policy(ssl, cert, !has_active_alpn_challenge);
        }
    }

    async fn handshake_complete_callback(
        &self,
        ssl: &pingora_core::protocols::tls::TlsRef,
    ) -> Option<Arc<dyn Any + Send + Sync>> {
        let store = self.cert_store.load();
        let sni_host = ssl
            .servername(openssl::ssl::NameType::HOST_NAME)
            .map(normalize_sni_host);
        let alpn_protocol = ssl
            .selected_alpn_protocol()
            .and_then(|b| std::str::from_utf8(b).ok())
            .map(str::to_owned);

        let matched_cert = if alpn_protocol.as_deref() == Some("acme-tls/1") {
            None
        } else {
            store.resolve_sni_for_listener(self.listener_key.as_deref(), sni_host.as_deref())
        };
        let (verify_policy, ca_fp) = if alpn_protocol.as_deref() == Some("acme-tls/1") {
            ("acme-tls/1".to_owned(), None)
        } else if let Some(cert) = matched_cert {
            let pol = cert
                .verify_client_policy
                .clone()
                .unwrap_or_else(|| cert.ssl_policy.verify_mode.as_str().to_owned());
            (pol, cert.ssl_policy.client_ca_fingerprint)
        } else {
            ("off".to_owned(), None)
        };

        let mut protocol_version = ssl.version_str().to_owned();
        if let Some(cert) = matched_cert {
            let version_allowed = match protocol_version.as_str() {
                "TLSv1.2" => cert.ssl_policy.allow_tls12,
                "TLSv1.3" => cert.ssl_policy.allow_tls13,
                _ => false,
            };
            if !version_allowed {
                protocol_version = format!("DISALLOWED:{protocol_version}");
            }
        }
        let cipher = ssl
            .current_cipher()
            .map_or_else(|| "unknown".to_owned(), |c| c.name().to_owned());
        let session_reused = ssl.session_reused();

        let (client_verify, client_s_dn, client_i_dn, client_serial, client_fingerprint) =
            if let Some(peer_cert) = ssl.peer_certificate() {
                let verify_res = ssl.verify_result();
                let status = if verify_res == openssl::x509::X509VerifyResult::OK {
                    "SUCCESS".to_owned()
                } else {
                    format!("FAILED:{}", verify_res.error_string())
                };
                let fp = peer_cert
                    .digest(openssl::hash::MessageDigest::sha1())
                    .map(|d| hex::encode(d.as_ref()))
                    .unwrap_or_default();
                (
                    status,
                    format_x509_dn_rfc2253(peer_cert.subject_name()),
                    format_x509_dn_rfc2253(peer_cert.issuer_name()),
                    format_x509_serial_hex(&peer_cert),
                    fp,
                )
            } else {
                (
                    "NONE".to_owned(),
                    String::new(),
                    String::new(),
                    String::new(),
                    String::new(),
                )
            };

        Some(Arc::new(TlsConnectionMeta {
            sni_host,
            alpn_protocol,
            protocol_version,
            cipher,
            handshake_verify_client_policy: verify_policy,
            handshake_ca_fingerprint: ca_fp,
            session_reused,
            client_verify,
            client_s_dn,
            client_i_dn,
            client_serial,
            client_fingerprint,
        }))
    }
}

#[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
fn format_x509_name_rfc2253_parser(name: &x509_parser::x509::X509Name<'_>) -> String {
    let mut parts = Vec::new();
    let reg = x509_parser::objects::oid_registry();
    for rdn in name.iter_rdn() {
        for attr in rdn.iter() {
            let label = x509_parser::objects::oid2abbrev(attr.attr_type(), reg).unwrap_or("OID");
            if let Ok(val) = attr.as_str() {
                parts.push(format!("{label}={val}"));
            }
        }
    }
    parts.reverse();
    parts.join(",")
}

#[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
fn format_raw_serial_hex(raw: &[u8]) -> String {
    let trimmed: Vec<u8> = raw.iter().copied().skip_while(|&b| b == 0).collect();
    if trimmed.is_empty() {
        "00".to_owned()
    } else {
        hex::encode_upper(trimmed)
    }
}

#[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
fn extract_peer_x509_meta_der(peer_der: &[u8]) -> (String, String, String) {
    let Ok((_, cert)) = x509_parser::parse_x509_certificate(peer_der) else {
        return (String::new(), String::new(), String::new());
    };
    (
        format_x509_name_rfc2253_parser(cert.subject()),
        format_x509_name_rfc2253_parser(cert.issuer()),
        format_raw_serial_hex(cert.raw_serial()),
    )
}

#[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
fn is_tls13_cipher_suite(cs: rustls::CipherSuite) -> bool {
    matches!(
        cs,
        rustls::CipherSuite::TLS13_AES_128_GCM_SHA256
            | rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
            | rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
            | rustls::CipherSuite::TLS13_AES_128_CCM_SHA256
            | rustls::CipherSuite::TLS13_AES_128_CCM_8_SHA256
    )
}

#[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
#[derive(Debug)]
struct RustlsDynamicCertResolver {
    cert_store: Arc<ArcSwap<CertStore>>,
    listener_key: Option<String>,
}

#[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
impl pingora_rustls::ResolvesServerCert for RustlsDynamicCertResolver {
    fn resolve(
        &self,
        client_hello: pingora_rustls::ClientHello<'_>,
    ) -> Option<Arc<pingora_rustls::sign::CertifiedKey>> {
        let store = self.cert_store.load();
        let sni = client_hello.server_name();
        let mut offered_count = 0_usize;
        let mut offered_acme = false;
        if let Some(alpn_iter) = client_hello.alpn() {
            for proto in alpn_iter {
                offered_count += 1;
                if proto == b"acme-tls/1" {
                    offered_acme = true;
                }
            }
        }
        if offered_acme {
            // RFC 8737 §3: Reject mixed ALPN offers alongside `acme-tls/1`.
            if offered_count != 1 {
                return None;
            }
            let host = sni?;
            return store
                .resolve_alpn_challenge(host)
                .map(|c| c.certified_key.load_full());
        }
        let cert = store.resolve_sni_for_listener(self.listener_key.as_deref(), sni)?;

        // Enforce per-vhost `ssl_protocols` against offered cipher suites when mixed versions exist.
        let client_offers_tls13 = client_hello
            .cipher_suites()
            .iter()
            .any(|&cs| is_tls13_cipher_suite(cs));
        let client_offers_tls12 = client_hello
            .cipher_suites()
            .iter()
            .any(|&cs| !is_tls13_cipher_suite(cs));
        if (!cert.ssl_policy.allow_tls12 && !client_offers_tls13)
            || (!cert.ssl_policy.allow_tls13 && !client_offers_tls12)
        {
            return None;
        }

        if cert.ssl_policy.stapling && cert.cached_ocsp_der().is_none() {
            cert.spawn_ocsp_refresh_if_needed();
        }
        Some(cert.certified_key.load_full())
    }
}

#[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
#[derive(Debug)]
struct CachedRootSubjects {
    generation: u64,
    subjects: &'static [rustls::DistinguishedName],
}

#[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
#[derive(Debug)]
struct RustlsDynamicClientCertVerifier {
    cert_store: Arc<ArcSwap<CertStore>>,
    listener_key: Option<String>,
    cached_subjects: ArcSwap<CachedRootSubjects>,
}

#[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
impl RustlsDynamicClientCertVerifier {
    fn collect_listener_subjects(
        store: &CertStore,
        listener_key: Option<&str>,
    ) -> Vec<rustls::DistinguishedName> {
        let mut root_subjects = Vec::new();
        for cert in store.certs_for_listener(listener_key) {
            if let Some(ref roots) = cert.ssl_policy.client_root_store {
                root_subjects.extend(roots.subjects());
            }
        }
        root_subjects
    }

    fn new(cert_store: Arc<ArcSwap<CertStore>>, listener_key: Option<String>) -> Self {
        let (generation, subjects): (u64, &'static [rustls::DistinguishedName]) = {
            let store = cert_store.load();
            let collected = Self::collect_listener_subjects(&store, listener_key.as_deref());
            let leaked: &'static [rustls::DistinguishedName] = if collected.is_empty() {
                &[]
            } else {
                Box::leak(collected.into_boxed_slice())
            };
            (store.generation, leaked)
        };
        Self {
            cert_store,
            listener_key,
            cached_subjects: ArcSwap::from_pointee(CachedRootSubjects {
                generation,
                subjects,
            }),
        }
    }
}

#[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
impl pingora_rustls::ClientCertVerifier for RustlsDynamicClientCertVerifier {
    fn offer_client_auth(&self) -> bool {
        let store = self.cert_store.load();
        store
            .certs_for_listener(self.listener_key.as_deref())
            .into_iter()
            .any(|c| c.ssl_policy.verify_mode != DownstreamVerifyMode::Off)
    }

    fn client_auth_mandatory(&self) -> bool {
        let store = self.cert_store.load();
        let certs = store.certs_for_listener(self.listener_key.as_deref());
        let has_on = certs
            .iter()
            .any(|c| c.ssl_policy.verify_mode == DownstreamVerifyMode::On);
        let has_non_on = certs
            .iter()
            .any(|c| c.ssl_policy.verify_mode != DownstreamVerifyMode::On);
        has_on && !has_non_on
    }

    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        let store = self.cert_store.load();
        let cur = self.cached_subjects.load();
        if cur.generation == store.generation {
            return cur.subjects;
        }
        let collected = Self::collect_listener_subjects(&store, self.listener_key.as_deref());
        let same_subjects = collected.len() == cur.subjects.len()
            && collected
                .iter()
                .zip(cur.subjects.iter())
                .all(|(a, b)| a.as_ref() == b.as_ref());
        let subjects: &'static [rustls::DistinguishedName] = if same_subjects {
            cur.subjects
        } else if collected.is_empty() {
            &[]
        } else {
            Box::leak(collected.into_boxed_slice())
        };
        self.cached_subjects.store(Arc::new(CachedRootSubjects {
            generation: store.generation,
            subjects,
        }));
        subjects
    }

    fn verify_client_cert(
        &self,
        end_entity: &pingora_rustls::CertificateDer<'_>,
        intermediates: &[pingora_rustls::CertificateDer<'_>],
        now: pingora_rustls::UnixTime,
    ) -> Result<pingora_rustls::ClientCertVerified, pingora_rustls::RusTlsError> {
        let store = self.cert_store.load();
        let certs = store.certs_for_listener(self.listener_key.as_deref());
        if certs
            .iter()
            .any(|c| c.ssl_policy.verify_mode == DownstreamVerifyMode::OptionalNoCa)
        {
            return Ok(pingora_rustls::ClientCertVerified::assertion());
        }
        let mut last_err = None;
        for cert in &certs {
            if matches!(
                cert.ssl_policy.verify_mode,
                DownstreamVerifyMode::On | DownstreamVerifyMode::Optional
            ) && let Some(ref verifier) = cert.ssl_policy.client_cert_verifier
            {
                match verifier.verify_client_cert(end_entity, intermediates, now) {
                    Ok(verified) => return Ok(verified),
                    Err(e) => last_err = Some(e),
                }
            }
        }
        Err(last_err.unwrap_or_else(|| {
            pingora_rustls::RusTlsError::General(
                "client certificate rejected by mTLS policy".to_owned(),
            )
        }))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &pingora_rustls::CertificateDer<'_>,
        dss: &pingora_rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, pingora_rustls::RusTlsError> {
        pingora_rustls::install_default_crypto_provider();
        let provider = pingora_rustls::CryptoProvider::get_default().ok_or_else(|| {
            pingora_rustls::RusTlsError::General("CryptoProvider unavailable".to_owned())
        })?;
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &pingora_rustls::CertificateDer<'_>,
        dss: &pingora_rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, pingora_rustls::RusTlsError> {
        pingora_rustls::install_default_crypto_provider();
        let provider = pingora_rustls::CryptoProvider::get_default().ok_or_else(|| {
            pingora_rustls::RusTlsError::General("CryptoProvider unavailable".to_owned())
        })?;
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<pingora_rustls::SignatureScheme> {
        pingora_rustls::install_default_crypto_provider();
        pingora_rustls::CryptoProvider::get_default()
            .map(|p| p.signature_verification_algorithms.supported_schemes())
            .unwrap_or_default()
    }
}

#[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
#[async_trait]
impl pingora_core::listeners::TlsAccept for NginoraTlsAccept {
    async fn handshake_complete_callback(
        &self,
        ssl: &pingora_core::protocols::tls::TlsRef,
    ) -> Option<Arc<dyn Any + Send + Sync>> {
        let store = self.cert_store.load();
        let sni_host = ssl.server_name().map(normalize_sni_host);
        let matched_cert =
            store.resolve_sni_for_listener(self.listener_key.as_deref(), sni_host.as_deref());
        let (verify_policy, ca_fp) = if let Some(cert) = matched_cert {
            let pol = cert
                .verify_client_policy
                .clone()
                .unwrap_or_else(|| cert.ssl_policy.verify_mode.as_str().to_owned());
            (pol, cert.ssl_policy.client_ca_fingerprint)
        } else {
            ("off".to_owned(), None)
        };

        let (client_verify, client_s_dn, client_i_dn, client_serial, client_fingerprint) =
            if let Some(peer_der) = ssl.peer_certificate_der() {
                let mut hasher = Sha1::new();
                Sha1Digest::update(&mut hasher, peer_der);
                let fp = hex::encode(Sha1Digest::finalize(hasher));
                let (s_dn, i_dn, serial) = extract_peer_x509_meta_der(peer_der);
                let status = if let Some(cert) = matched_cert {
                    match cert.ssl_policy.verify_mode {
                        DownstreamVerifyMode::Off => "NONE".to_owned(),
                        DownstreamVerifyMode::On
                        | DownstreamVerifyMode::Optional
                        | DownstreamVerifyMode::OptionalNoCa => {
                            if let Some(ref verifier) = cert.ssl_policy.client_cert_verifier {
                                let chain = ssl.peer_cert_chain_der().unwrap_or(&[]);
                                let end_entity = pingora_rustls::CertificateDer::from(peer_der);
                                let inters = chain.get(1..).unwrap_or(&[]);
                                match verifier.verify_client_cert(
                                    &end_entity,
                                    inters,
                                    pingora_rustls::UnixTime::now(),
                                ) {
                                    Ok(_) => "SUCCESS".to_owned(),
                                    Err(e) => format!("FAILED:{e}"),
                                }
                            } else {
                                "FAILED:no CA configured".to_owned()
                            }
                        }
                    }
                } else {
                    "FAILED:no matching server certificate".to_owned()
                };
                (status, s_dn, i_dn, serial, fp)
            } else {
                (
                    "NONE".to_owned(),
                    String::new(),
                    String::new(),
                    String::new(),
                    String::new(),
                )
            };

        let mut protocol_version = match ssl.version() {
            Some("TLSv1_3") | Some("TLSv1.3") => "TLSv1.3".to_owned(),
            Some("TLSv1_2") | Some("TLSv1.2") => "TLSv1.2".to_owned(),
            Some(other) => other.to_owned(),
            None => "TLSv1.3".to_owned(),
        };
        if let Some(cert) = matched_cert {
            let version_allowed = match protocol_version.as_str() {
                "TLSv1.2" => cert.ssl_policy.allow_tls12,
                "TLSv1.3" => cert.ssl_policy.allow_tls13,
                _ => false,
            };
            if !version_allowed {
                protocol_version = format!("DISALLOWED:{protocol_version}");
            }
        }

        Some(Arc::new(TlsConnectionMeta {
            sni_host,
            alpn_protocol: None,
            protocol_version,
            cipher: ssl.current_cipher_name().unwrap_or("unknown").to_owned(),
            handshake_verify_client_policy: verify_policy,
            handshake_ca_fingerprint: ca_fp,
            session_reused: false,
            client_verify,
            client_s_dn,
            client_i_dn,
            client_serial,
            client_fingerprint,
        }))
    }
}

/// Applies `ssl_prefer_server_ciphers` (`SslOptions::CIPHER_SERVER_PREFERENCE`) to an OpenSSL
/// [`openssl::ssl::SslAcceptorBuilder`] based on the listener's active [`CertStore`] policies.
#[cfg(feature = "tls-openssl")]
pub fn apply_listener_cipher_preference(
    builder: &mut openssl::ssl::SslAcceptorBuilder,
    store: &CertStore,
    listener_key: Option<&str>,
) {
    let certs = store.certs_for_listener(listener_key);
    if certs.is_empty() {
        return;
    }
    if certs.iter().any(|c| c.ssl_policy.prefer_server_ciphers) {
        builder.set_options(openssl::ssl::SslOptions::CIPHER_SERVER_PREFERENCE);
    } else {
        builder.clear_options(openssl::ssl::SslOptions::CIPHER_SERVER_PREFERENCE);
    }
}

/// Wires the hardened TLS 1.2+ floor, `ssl_prefer_server_ciphers`, non-blocking OCSP stapling,
/// and RFC 8737 `acme-tls/1`-gated ALPN selection callback onto an OpenSSL
/// [`openssl::ssl::SslAcceptorBuilder`] (`NGN-SEC-008`).
#[cfg(feature = "tls-openssl")]
pub fn configure_tls_acceptor_builder(
    builder: &mut openssl::ssl::SslAcceptorBuilder,
    cert_store: Arc<ArcSwap<CertStore>>,
    listener_key: Option<String>,
    enable_h2: bool,
) -> pingora_error::Result<()> {
    use openssl::ssl::{AlpnError, NameType, SniError, SslVerifyMode, SslVersion};
    use pingora_error::{ErrorType, OrErr};

    // Secure default: TLS 1.2 minimum floor (`docs/SECURITY.md` §3).
    builder
        .set_min_proto_version(Some(SslVersion::TLS1_2))
        .or_err(
            ErrorType::Custom("TLSConfigError"),
            "failed to set TLS 1.2 min version",
        )?;

    apply_listener_cipher_preference(builder, &cert_store.load(), listener_key.as_deref());

    // Non-blocking OCSP stapling (`ssl_stapling on;`): serve cached DER response on handshake,
    // never performing synchronous network I/O on TLS/Tokio worker threads.
    let ocsp_store = Arc::clone(&cert_store);
    let ocsp_listener_key = listener_key.clone();
    builder
        .set_status_callback(move |ssl| {
            let store = ocsp_store.load();
            let sni = ssl.servername(NameType::HOST_NAME);
            let Some(cert) = store.resolve_sni_for_listener(ocsp_listener_key.as_deref(), sni)
            else {
                return Ok(false);
            };
            if !cert.ssl_policy.stapling {
                return Ok(false);
            }
            if let Some(der) = cert.cached_ocsp_der() {
                if ssl.set_ocsp_status(&der).is_ok() {
                    return Ok(true);
                }
            } else {
                cert.spawn_ocsp_refresh_if_needed();
            }
            Ok(false)
        })
        .or_err(
            ErrorType::Custom("TLSConfigError"),
            "failed to register OCSP status callback",
        )?;

    // NGN-SEC-002: OpenSSL 3 runs `servername_callback` inside `tls_early_post_process_client_hello`
    // *before* `ssl_choose_server_version` (whereas `SSL_CTX_set_cert_cb` runs *after* version
    // selection). Configure per-vhost `min_proto_version` / `max_proto_version` and cipher suites
    // here so `ssl_protocols TLSv1.3;` rejects TLS 1.2 clients during version negotiation!
    let sni_cert_store = Arc::clone(&cert_store);
    let sni_listener_key = listener_key.clone();
    builder.set_servername_callback(move |ssl, _alert| {
        let store = sni_cert_store.load();
        let sni = ssl.servername(NameType::HOST_NAME);
        let has_alpn_challenge = sni.is_some_and(|h| store.resolve_alpn_challenge(h).is_some());

        let Some(cert) = store.resolve_sni_for_listener(sni_listener_key.as_deref(), sni) else {
            return if has_alpn_challenge {
                Ok(())
            } else {
                Err(SniError::ALERT_FATAL)
            };
        };

        if has_alpn_challenge {
            // Keep TLS 1.2..=1.3 open until `alpn_select_callback` inspects whether the client
            // exclusively negotiated `acme-tls/1`; non-ACME connections re-verify `ssl_policy` below!
            let _ = ssl.set_min_proto_version(Some(SslVersion::TLS1_2));
            let _ = ssl.set_max_proto_version(Some(SslVersion::TLS1_3));
        } else {
            let min_ver = if cert.ssl_policy.allow_tls12 {
                SslVersion::TLS1_2
            } else {
                SslVersion::TLS1_3
            };
            let max_ver = if cert.ssl_policy.allow_tls13 {
                SslVersion::TLS1_3
            } else {
                SslVersion::TLS1_2
            };
            if ssl.set_min_proto_version(Some(min_ver)).is_err()
                || ssl.set_max_proto_version(Some(max_ver)).is_err()
            {
                return Err(SniError::ALERT_FATAL);
            }
            if cert.ssl_policy.stapling && cert.cached_ocsp_der().is_none() {
                cert.spawn_ocsp_refresh_if_needed();
            }
        }

        if let Some(ref c12) = cert.ssl_policy.tls12_cipher_list
            && ssl.set_cipher_list(c12).is_err()
        {
            return Err(SniError::ALERT_FATAL);
        }
        if let Some(ref c13) = cert.ssl_policy.tls13_ciphersuites
            && ssl.set_ciphersuites(c13).is_err()
        {
            return Err(SniError::ALERT_FATAL);
        }

        Ok(())
    });

    builder.set_alpn_select_callback(move |ssl, client_wire| {
        let store = cert_store.load();
        let sni = ssl.servername(NameType::HOST_NAME);

        // NGN-SEC-008: If ClientHello offers `acme-tls/1`, enforce RFC 8737 §3 exclusive ALPN
        // negotiation and attach the ephemeral `acme-tls/1` certificate ONLY here!
        if let Some(acme_proto) = select_wire_alpn(client_wire, b"acme-tls/1") {
            if count_wire_alpn_protocols(client_wire) != 1 {
                return Err(AlpnError::ALERT_FATAL);
            }
            if let Some(host) = sni
                && let Some(alpn_cert) = store.resolve_alpn_challenge(host)
            {
                if pingora_openssl::ext::ssl_use_certificate(ssl, &alpn_cert.leaf).is_err()
                    || pingora_openssl::ext::ssl_use_private_key(ssl, &alpn_cert.pkey).is_err()
                {
                    return Err(AlpnError::ALERT_FATAL);
                }
                ssl.set_verify(SslVerifyMode::NONE);
                return Ok(acme_proto);
            }
            return Err(AlpnError::ALERT_FATAL);
        }

        // Non-ACME handshake: ensure a production certificate exists for this SNI, enforce its
        // `ssl_protocols` policy even if an `alpn_challenge` kept TLS 1.2 open during `servername_callback`
        // or if SNI was omitted, and attach any deferred intermediates!
        let Some(prod_cert) = store.resolve_sni_for_listener(listener_key.as_deref(), sni) else {
            return Err(AlpnError::ALERT_FATAL);
        };
        let negotiated_ver = ssl.version_str();
        if (negotiated_ver == "TLSv1.2" && !prod_cert.ssl_policy.allow_tls12)
            || (negotiated_ver == "TLSv1.3" && !prod_cert.ssl_policy.allow_tls13)
            || !matches!(negotiated_ver, "TLSv1.2" | "TLSv1.3")
        {
            return Err(AlpnError::ALERT_FATAL);
        }
        if sni.is_some_and(|h| store.resolve_alpn_challenge(h).is_some()) {
            for inter in &prod_cert.intermediates {
                let _ = pingora_openssl::ext::ssl_add_chain_cert(ssl, inter);
            }
        }

        if enable_h2 && let Some(h2) = select_wire_alpn(client_wire, b"h2") {
            return Ok(h2);
        }
        if let Some(h1) = select_wire_alpn(client_wire, b"http/1.1") {
            return Ok(h1);
        }
        Err(AlpnError::NOACK)
    });

    Ok(())
}

/// Builds Pingora [`pingora_core::listeners::tls::TlsSettings`] wired to [`NginoraTlsAccept`]
/// with TLS 1.2/1.3 floor, per-listener SNI scoping, and `acme-tls/1` ALPN gating.
#[cfg(feature = "tls-openssl")]
pub fn build_tls_settings_for_listener(
    cert_store: Arc<ArcSwap<CertStore>>,
    listener_key: Option<String>,
    enable_h2: bool,
) -> pingora_error::Result<pingora_core::listeners::tls::TlsSettings> {
    let accept = match &listener_key {
        Some(lk) => NginoraTlsAccept::for_listener(Arc::clone(&cert_store), lk.clone()),
        None => NginoraTlsAccept::new(Arc::clone(&cert_store)),
    };
    let callbacks: pingora_core::listeners::TlsAcceptCallbacks = Box::new(accept);
    let mut settings = pingora_core::listeners::tls::TlsSettings::with_callbacks(callbacks)?;
    configure_tls_acceptor_builder(&mut settings, cert_store, listener_key, enable_h2)?;
    Ok(settings)
}

/// Builds Pingora [`pingora_core::listeners::tls::TlsSettings`] wired to [`NginoraTlsAccept`]
/// (global listener scope).
#[cfg(feature = "tls-openssl")]
pub fn build_tls_settings(
    cert_store: Arc<ArcSwap<CertStore>>,
    enable_h2: bool,
) -> pingora_error::Result<pingora_core::listeners::tls::TlsSettings> {
    build_tls_settings_for_listener(cert_store, None, enable_h2)
}

/// Builds a rustls [`pingora_rustls::ServerConfig`] with full parity: `ssl_protocols`
/// (`TLSv1.2` / `TLSv1.3`), `WebPkiClientVerifier` mTLS, `b"acme-tls/1"` ALPN alongside
/// `h2`/`http/1.1`, and dynamic `CertStore` resolution with OCSP stapling.
#[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
pub fn build_rustls_server_config(
    cert_store: Arc<ArcSwap<CertStore>>,
    listener_key: Option<String>,
    enable_h2: bool,
) -> Result<pingora_rustls::ServerConfig, TlsCertError> {
    pingora_rustls::install_default_crypto_provider();
    let provider = pingora_rustls::CryptoProvider::get_default()
        .cloned()
        .ok_or_else(|| {
            TlsCertError::InvalidSslPolicy("rustls CryptoProvider unavailable".to_owned())
        })?;

    let (allow_tls12, allow_tls13) = {
        let store = cert_store.load();
        let certs = store.certs_for_listener(listener_key.as_deref());
        if certs.is_empty() {
            (true, true)
        } else {
            (
                certs.iter().any(|c| c.ssl_policy.allow_tls12),
                certs.iter().any(|c| c.ssl_policy.allow_tls13),
            )
        }
    };

    let mut versions: Vec<&'static rustls::SupportedProtocolVersion> = Vec::with_capacity(2);
    if allow_tls12 {
        versions.push(&pingora_rustls::version::TLS12);
    }
    if allow_tls13 {
        versions.push(&pingora_rustls::version::TLS13);
    }
    if versions.is_empty() {
        versions.push(&pingora_rustls::version::TLS12);
        versions.push(&pingora_rustls::version::TLS13);
    }

    let verifier = Arc::new(RustlsDynamicClientCertVerifier::new(
        Arc::clone(&cert_store),
        listener_key.clone(),
    ));
    let resolver = Arc::new(RustlsDynamicCertResolver {
        cert_store,
        listener_key,
    });

    let mut config = pingora_rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&versions)
        .map_err(|e| TlsCertError::InvalidSslPolicy(e.to_string()))?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(resolver);

    let mut alpn = Vec::with_capacity(3);
    if enable_h2 {
        alpn.push(b"h2".to_vec());
    }
    alpn.push(b"http/1.1".to_vec());
    alpn.push(b"acme-tls/1".to_vec());
    config.alpn_protocols = alpn;
    Ok(config)
}

/// Builds a Pingora rustls [`pingora_core::listeners::tls::Acceptor`] from [`build_rustls_server_config`].
#[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
pub fn build_rustls_acceptor_for_listener(
    cert_store: Arc<ArcSwap<CertStore>>,
    listener_key: Option<String>,
    enable_h2: bool,
) -> Result<pingora_core::listeners::tls::Acceptor, TlsCertError> {
    let config = build_rustls_server_config(cert_store, listener_key, enable_h2)?;
    Ok(pingora_core::listeners::tls::Acceptor::from_server_config(
        Arc::new(config),
    ))
}

/// Builds Pingora [`pingora_core::listeners::tls::TlsSettings`] under `tls-rustls` (`NGN-SEC-002`).
#[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
pub fn build_tls_settings_for_listener(
    cert_store: Arc<ArcSwap<CertStore>>,
    listener_key: Option<String>,
    enable_h2: bool,
) -> pingora_error::Result<pingora_core::listeners::tls::TlsSettings> {
    let accept = match &listener_key {
        Some(lk) => NginoraTlsAccept::for_listener(Arc::clone(&cert_store), lk.clone()),
        None => NginoraTlsAccept::new(Arc::clone(&cert_store)),
    };
    let callbacks: pingora_core::listeners::TlsAcceptCallbacks = Box::new(accept);
    let mut settings = pingora_core::listeners::tls::TlsSettings::with_callbacks(callbacks)?;
    settings.set_client_cert_verifier(Arc::new(RustlsDynamicClientCertVerifier::new(
        Arc::clone(&cert_store),
        listener_key.clone(),
    )));
    settings.set_cert_resolver(Arc::new(RustlsDynamicCertResolver {
        cert_store,
        listener_key,
    }));
    if enable_h2 {
        settings.enable_h2();
    } else {
        settings.set_alpn(pingora_core::protocols::ALPN::H1);
    }
    Ok(settings)
}

/// Builds Pingora [`pingora_core::listeners::tls::TlsSettings`] under `tls-rustls` (global scope).
#[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
pub fn build_tls_settings(
    cert_store: Arc<ArcSwap<CertStore>>,
    enable_h2: bool,
) -> pingora_error::Result<pingora_core::listeners::tls::TlsSettings> {
    build_tls_settings_for_listener(cert_store, None, enable_h2)
}

/// Combined pre-TLS L4 connection metadata carried inside Pingora's `ProxyDigest::user_data`.
///
/// Sharing one wrapper ensures [`ClientHelloFingerprinter`] preserves any
/// [`crate::ProxyProtocolClientMeta`] (`NGN-SEC-020`) already attached before TLS.
#[derive(Debug, Clone, Default)]
pub struct PreTlsConnectionMeta {
    /// Optional PROXY protocol client address captured before TLS.
    pub proxy_protocol: Option<crate::proxy::ProxyProtocolClientMeta>,
    /// Optional passive JA3/JA4 `ClientHello` fingerprint captured before TLS.
    pub tls_fingerprint: Option<Arc<nginora_waf::TlsFingerprint>>,
    /// True when the `ClientHello` offered `acme-tls/1` exclusively in its ALPN extension.
    pub exclusive_acme_tls_alpn: bool,
}

/// Pingora pre-TLS hook that reads the raw `ClientHello`, computes JA3/JA4
/// ([`nginora_waf::TlsFingerprint`]) and rewinds every byte it read, so the TLS backend sees
/// the untouched stream. Works for both `tls-openssl` and `tls-rustls`.
///
/// The fingerprint travels to the HTTP layer inside [`PreTlsConnectionMeta`] in the L4 stream's
/// `ProxyDigest::user_data` (Pingora forwards it through `SslStream`/`TlsStream` into the
/// session `Digest` for H1 and H2). Read it back with [`extract_tls_fingerprint`].
///
/// It never rejects a connection: non-TLS prefixes (plaintext, PROXY protocol), malformed or
/// oversized hellos and read errors simply yield no fingerprint. Slow clients are bounded by
/// Pingora's 60 s handshake timeout, which also covers this hook.
#[derive(Debug, Default, Clone, Copy)]
pub struct ClientHelloFingerprinter;

#[async_trait::async_trait]
impl pingora_core::listeners::PreTlsProcess for ClientHelloFingerprinter {
    async fn process(
        &self,
        stream: &mut pingora_core::protocols::l4::stream::Stream,
    ) -> pingora_error::Result<()> {
        crate::proxy_protocol::PreTlsConnectionHook {
            expect_proxy_protocol: false,
            read_timeout: None,
        }
        .process(stream)
        .await
    }
}

/// Returns `true` if the connection offered `acme-tls/1` exclusively in its pre-TLS `ClientHello` ALPN.
#[must_use]
pub fn extract_pre_tls_acme_alpn(digest: Option<&pingora_core::protocols::Digest>) -> bool {
    let Some(ud) = digest
        .and_then(|d| d.proxy_digest.as_ref())
        .and_then(|pd| pd.user_data.as_deref())
    else {
        return false;
    };
    ud.downcast_ref::<PreTlsConnectionMeta>()
        .is_some_and(|meta| meta.exclusive_acme_tls_alpn)
}

/// Returns the JA3/JA4 fingerprint captured by [`ClientHelloFingerprinter`] for this connection.
#[must_use]
pub fn extract_tls_fingerprint(
    digest: Option<&pingora_core::protocols::Digest>,
) -> Option<Arc<nginora_waf::TlsFingerprint>> {
    let ud = digest?.proxy_digest.as_ref()?.user_data.as_deref()?;
    if let Some(meta) = ud.downcast_ref::<PreTlsConnectionMeta>() {
        return meta.tls_fingerprint.clone();
    }
    ud.downcast_ref::<Arc<nginora_waf::TlsFingerprint>>()
        .cloned()
}

/// Safely scans an RFC 7301 length-prefixed ALPN wire buffer for `wanted` without unchecked indexing.
#[cfg(feature = "tls-openssl")]
fn select_wire_alpn<'a>(mut wire: &'a [u8], wanted: &[u8]) -> Option<&'a [u8]> {
    while let Some((&len_byte, rest)) = wire.split_first() {
        let len = usize::from(len_byte);
        let proto = rest.get(..len)?;
        if proto == wanted {
            return Some(proto);
        }
        wire = rest.get(len..)?;
    }
    None
}

/// Counts total protocol entries in an RFC 7301 length-prefixed ALPN wire buffer (returns `0` if malformed).
#[cfg(feature = "tls-openssl")]
fn count_wire_alpn_protocols(mut wire: &[u8]) -> usize {
    let mut count = 0_usize;
    while let Some((&len_byte, rest)) = wire.split_first() {
        let len = usize::from(len_byte);
        if len == 0 {
            return 0;
        }
        let Some(after) = rest.get(len..) else {
            return 0;
        };
        count = count.saturating_add(1);
        wire = after;
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

    #[cfg(unix)]
    #[test]
    fn bounded_tls_loader_rejects_fifo_and_oversized_files() -> TestResult {
        use std::time::{Duration, SystemTime, UNIX_EPOCH};
        let dir = std::env::temp_dir().join(format!(
            "nginora-tls-loader-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        ));
        std::fs::create_dir_all(&dir)?;
        let fifo = dir.join("cert.pem");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::from_bits_truncate(0o600))?;
        let started = std::time::Instant::now();
        assert!(read_tls_file_bounded(&fifo).is_err());
        assert!(started.elapsed() < Duration::from_secs(1));
        let oversized = dir.join("large.pem");
        std::fs::write(&oversized, vec![b'x'; MAX_TLS_FILE_BYTES + 1])?;
        assert!(read_tls_file_bounded(&oversized).is_err());
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    fn build_aia_ocsp_extension_der(url: &str) -> Vec<u8> {
        // AuthorityInfoAccessSyntax ::= SEQUENCE OF AccessDescription
        // AccessDescription ::= SEQUENCE { accessMethod id-ad-ocsp (1.3.6.1.5.5.7.48.1), accessLocation [6] IA5String }
        const OID_AD_OCSP: &[u8] = &[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01];
        let mut desc_inner = Vec::with_capacity(OID_AD_OCSP.len() + url.len() + 4);
        desc_inner.extend_from_slice(OID_AD_OCSP);
        push_der_tlv(&mut desc_inner, 0x86, url.as_bytes());
        let mut access_desc = Vec::with_capacity(desc_inner.len() + 4);
        push_der_tlv(&mut access_desc, 0x30, &desc_inner);
        let mut aia_seq = Vec::with_capacity(access_desc.len() + 4);
        push_der_tlv(&mut aia_seq, 0x30, &access_desc);
        aia_seq
    }

    fn build_minimal_successful_ocsp_response_der() -> Vec<u8> {
        // Minimal RFC 6960 OCSPResponse { responseStatus successful(0), responseBytes [0] { id-pkix-ocsp-basic, BasicOCSPResponse } }
        const OID_PKIX_OCSP_BASIC: &[u8] = &[
            0x06, 0x09, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01,
        ];
        // Minimal BasicOCSPResponse stub inside OCTET STRING
        let basic_resp = vec![
            0x30, 0x16, 0x30, 0x08, 0xa1, 0x04, 0x18, 0x02, 0x30, 0x30, 0x30, 0x00, 0x30, 0x06,
            0x06, 0x02, 0x2a, 0x03, 0x05, 0x00, 0x03, 0x02, 0x00, 0x00,
        ];
        let mut rb_inner = Vec::new();
        rb_inner.extend_from_slice(OID_PKIX_OCSP_BASIC);
        push_der_tlv(&mut rb_inner, 0x04, &basic_resp);
        let mut rb_seq = Vec::new();
        push_der_tlv(&mut rb_seq, 0x30, &rb_inner);
        let mut rb_ctx = Vec::new();
        push_der_tlv(&mut rb_ctx, 0xa0, &rb_seq);

        let mut outer_inner = Vec::new();
        outer_inner.extend_from_slice(&[0x0a, 0x01, 0x00]); // ENUMERATED 0 (successful)
        outer_inner.extend_from_slice(&rb_ctx);
        let mut out = Vec::new();
        push_der_tlv(&mut out, 0x30, &outer_inner);
        out
    }

    fn generate_test_ca_and_leaf(
        domain: &str,
        ocsp_url: Option<&str>,
        is_client: bool,
    ) -> TestResult<(String, String, String, String)> {
        use rcgen::{
            BasicConstraints, CertificateParams, CustomExtension, DistinguishedName, DnType,
            ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
        };

        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let mut ca_dn = DistinguishedName::new();
        ca_dn.push(DnType::CommonName, "Nginora Test CA");
        ca_params.distinguished_name = ca_dn;
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let ca_cert = ca_params.self_signed(&ca_key)?;

        let mut leaf_params = CertificateParams::new(vec![domain.to_owned()])?;
        let mut leaf_dn = DistinguishedName::new();
        leaf_dn.push(DnType::CommonName, domain);
        leaf_params.distinguished_name = leaf_dn;
        leaf_params.serial_number = Some(rcgen::SerialNumber::from(vec![0x42, 0x42]));
        leaf_params.extended_key_usages = vec![if is_client {
            ExtendedKeyUsagePurpose::ClientAuth
        } else {
            ExtendedKeyUsagePurpose::ServerAuth
        }];
        if let Some(url) = ocsp_url {
            leaf_params
                .custom_extensions
                .push(CustomExtension::from_oid_content(
                    &[1, 3, 6, 1, 5, 5, 7, 1, 1],
                    build_aia_ocsp_extension_der(url),
                ));
        }
        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key)?;
        let fullchain = format!("{}\n{}", leaf_cert.pem(), ca_cert.pem());

        Ok((
            ca_cert.pem(),
            leaf_cert.pem(),
            fullchain,
            leaf_key.serialize_pem(),
        ))
    }

    #[tokio::test]
    async fn ocsp_aia_extraction_async_fetch_and_cache_works() -> TestResult {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let ocsp_url = format!("http://{addr}/ocsp");
        let ocsp_resp_der = build_minimal_successful_ocsp_response_der();
        let ocsp_resp_srv = ocsp_resp_der.clone();

        let srv_handle = tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return false;
            };
            let mut buf = vec![0_u8; 4096];
            let Ok(n) = sock.read(&mut buf).await else {
                return false;
            };
            let req_text = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
            let saw_ocsp_ct = req_text
                .to_ascii_lowercase()
                .contains("content-type: application/ocsp-request");
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/ocsp-response\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                ocsp_resp_srv.len()
            );
            let _ = sock.write_all(header.as_bytes()).await;
            let _ = sock.write_all(&ocsp_resp_srv).await;
            let _ = sock.shutdown().await;
            saw_ocsp_ct
        });

        let (_ca_pem, _leaf_pem, fullchain_pem, leaf_key_pem) =
            generate_test_ca_and_leaf("ocsp.example.test", Some(&ocsp_url), false)?;

        let policy = CompiledDownstreamSslPolicy::from_ssl_config(
            &SslConfig {
                stapling: true,
                ..SslConfig::default()
            },
            None,
        )?;
        let compiled = CompiledCert::from_pem_bytes(
            fullchain_pem.as_bytes(),
            leaf_key_pem.as_bytes(),
            CertSource::File,
            &["ocsp.example.test".to_owned()],
            None,
        )?
        .with_ssl_policy(policy);

        assert_eq!(compiled.ocsp_responder_urls(), &[ocsp_url]);
        let client = reqwest::Client::builder().no_proxy().build()?;
        let fetched = compiled.refresh_ocsp_async(&client).await?;
        assert!(fetched);
        assert!(srv_handle.await?);
        assert_eq!(
            compiled.cached_ocsp_der().as_deref(),
            Some(ocsp_resp_der.as_slice())
        );

        #[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
        assert_eq!(
            compiled.certified_key.load().ocsp.as_deref(),
            Some(ocsp_resp_der.as_slice())
        );

        Ok(())
    }

    #[test]
    fn upsert_pem_preserving_policy_retains_mtls_protocols_and_stapling() -> TestResult {
        let (ca_pem, _leaf_pem, chain1, key1) =
            generate_test_ca_and_leaf("renew.example.test", None, false)?;
        let (_ca2, _leaf2, chain2, key2) =
            generate_test_ca_and_leaf("renew.example.test", None, false)?;

        let policy = CompiledDownstreamSslPolicy::from_ssl_config(
            &SslConfig {
                verify_client: Some("on".to_owned()),
                verify_depth: Some(3),
                protocols: vec!["TLSv1.3".to_owned()],
                prefer_server_ciphers: true,
                stapling: true,
                ..SslConfig::default()
            },
            Some(ca_pem.as_bytes()),
        )?;

        let cert1 = Arc::new(
            CompiledCert::from_pem_bytes(
                chain1.as_bytes(),
                key1.as_bytes(),
                CertSource::File,
                &["renew.example.test".to_owned()],
                None,
            )?
            .with_ssl_policy(policy.clone()),
        );

        let mut store = CertStore::new(false);
        store.insert_for_listeners(&[("0.0.0.0:443".to_owned(), true)], cert1, false);

        let updated = store.upsert_pem_preserving_policy(
            chain2.as_bytes(),
            key2.as_bytes(),
            CertSource::Acme,
            &["renew.example.test".to_owned()],
            false,
        )?;
        let resolved = updated
            .resolve_sni_for_listener(Some("0.0.0.0:443"), Some("renew.example.test"))
            .ok_or("missing renewed cert")?;
        assert_eq!(resolved.source, CertSource::Acme);
        assert_eq!(resolved.ssl_policy.verify_mode, DownstreamVerifyMode::On);
        assert_eq!(resolved.ssl_policy.verify_depth, 3);
        assert!(!resolved.ssl_policy.allow_tls12);
        assert!(resolved.ssl_policy.allow_tls13);
        assert!(resolved.ssl_policy.prefer_server_ciphers);
        assert!(resolved.ssl_policy.stapling);
        assert_eq!(
            resolved.ssl_policy.client_ca_fingerprint,
            policy.client_ca_fingerprint
        );

        // No-SNI default_server fallback on that listener must also receive the renewed cert
        let no_sni = updated
            .resolve_sni_for_listener(Some("0.0.0.0:443"), None)
            .ok_or("missing default_server renewed cert")?;
        assert_eq!(no_sni.source, CertSource::Acme);
        assert_eq!(no_sni.ssl_policy.verify_mode, DownstreamVerifyMode::On);

        Ok(())
    }

    #[cfg(feature = "tls-openssl")]
    #[tokio::test]
    async fn openssl_honors_cipher_server_preference_and_ocsp_stapling() -> TestResult {
        use openssl::ssl::{
            SslAcceptor, SslConnector, SslMethod, SslOptions, SslVerifyMode, StatusType,
        };
        use pingora_core::protocols::tls::server::handshake_with_callback;

        let (_ca_pem, _leaf_pem, fullchain_pem, leaf_key_pem) = generate_test_ca_and_leaf(
            "staple.openssl.test",
            Some("http://127.0.0.1:9999/ocsp"),
            false,
        )?;
        let policy_pref_on = CompiledDownstreamSslPolicy::from_ssl_config(
            &SslConfig {
                prefer_server_ciphers: true,
                stapling: true,
                ..SslConfig::default()
            },
            None,
        )?;
        let compiled = Arc::new(
            CompiledCert::from_pem_bytes(
                fullchain_pem.as_bytes(),
                leaf_key_pem.as_bytes(),
                CertSource::File,
                &["staple.openssl.test".to_owned()],
                None,
            )?
            .with_ssl_policy(policy_pref_on),
        );
        let expected_ocsp = build_minimal_successful_ocsp_response_der();
        compiled.set_cached_ocsp(expected_ocsp.clone(), None);

        let mut store = CertStore::new(false);
        store.insert(Arc::clone(&compiled), true);
        let shared = store.into_shared();

        let mut acc_b = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
        configure_tls_acceptor_builder(&mut acc_b, Arc::clone(&shared), None, true)?;
        assert!(
            acc_b
                .options()
                .contains(SslOptions::CIPHER_SERVER_PREFERENCE)
        );
        let acceptor = Arc::new(acc_b.build());
        let callbacks = Arc::new(NginoraTlsAccept::new(Arc::clone(&shared)));

        // Verify clearing CIPHER_SERVER_PREFERENCE when ssl_prefer_server_ciphers is off
        let policy_pref_off = CompiledDownstreamSslPolicy::from_ssl_config(
            &SslConfig {
                prefer_server_ciphers: false,
                ..SslConfig::default()
            },
            None,
        )?;
        let cert_off = Arc::new(
            CompiledCert::from_pem_bytes(
                fullchain_pem.as_bytes(),
                leaf_key_pem.as_bytes(),
                CertSource::File,
                &["staple.openssl.test".to_owned()],
                None,
            )?
            .with_ssl_policy(policy_pref_off),
        );
        let mut store_off = CertStore::new(false);
        store_off.insert(cert_off, true);
        let mut acc_off = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
        configure_tls_acceptor_builder(&mut acc_off, store_off.into_shared(), None, true)?;
        assert!(
            !acc_off
                .options()
                .contains(SslOptions::CIPHER_SERVER_PREFERENCE)
        );

        // Perform live TLS handshake requesting status_type = OCSP and assert stapled response arrives
        let (c_std, s_std) = std::os::unix::net::UnixStream::pair()?;
        s_std.set_nonblocking(true)?;
        c_std.set_nonblocking(false)?;
        let s_async = tokio::net::UnixStream::from_std(s_std)?;
        let srv = tokio::spawn(async move {
            handshake_with_callback(&acceptor, s_async, callbacks.as_ref()).await
        });

        let stapled_bytes = tokio::task::spawn_blocking(move || -> TestResult<Option<Vec<u8>>> {
            let mut conn_b = SslConnector::builder(SslMethod::tls())?;
            conn_b.set_verify(SslVerifyMode::NONE);
            let connector = conn_b.build();
            let mut cfg = connector.configure()?;
            cfg.set_status_type(StatusType::OCSP)?;
            let stream = cfg.connect("staple.openssl.test", c_std)?;
            Ok(stream.ssl().ocsp_status().map(<[u8]>::to_vec))
        })
        .await??;

        assert!(srv.await?.is_ok());
        assert_eq!(stapled_bytes.as_deref(), Some(expected_ocsp.as_slice()));
        Ok(())
    }

    #[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
    #[tokio::test]
    async fn rustls_parity_x509_meta_alpn_acme_tls_protocols_and_mtls() -> TestResult {
        use pingora_core::protocols::tls::server::handshake_with_callback;

        let (client_ca_pem, client_cert_pem, _client_chain, client_key_pem) =
            generate_test_ca_and_leaf("client.rustls.test", None, true)?;
        let (_srv_ca, _srv_leaf, srv_chain, srv_key) =
            generate_test_ca_and_leaf("api.rustls.test", None, false)?;
        let (_acme_ca, _acme_leaf, acme_chain, acme_key) =
            generate_test_ca_and_leaf("api.rustls.test", None, false)?;

        // 1. Verify X.509 SAN, issuer, not_after, and expiry extraction via x509-parser
        let mtls_policy = CompiledDownstreamSslPolicy::from_ssl_config(
            &SslConfig {
                verify_client: Some("on".to_owned()),
                protocols: vec!["TLSv1.3".to_owned()],
                ..SslConfig::default()
            },
            Some(client_ca_pem.as_bytes()),
        )?;
        let prod_cert = Arc::new(
            CompiledCert::from_pem_bytes(
                srv_chain.as_bytes(),
                srv_key.as_bytes(),
                CertSource::Api,
                &[],
                None,
            )?
            .with_ssl_policy(mtls_policy),
        );
        assert_eq!(prod_cert.domains, vec!["api.rustls.test".to_owned()]);
        assert_eq!(prod_cert.issuer, "Nginora Test CA");
        assert!(prod_cert.not_after_unix.is_some());

        // Api cert domain mismatch must fail even under tls-rustls
        let hijack = CompiledCert::from_pem_bytes(
            srv_chain.as_bytes(),
            srv_key.as_bytes(),
            CertSource::Api,
            &["evil.example.test".to_owned()],
            None,
        );
        assert!(matches!(hijack, Err(TlsCertError::DomainMismatch(_))));

        let acme_cert = Arc::new(CompiledCert::from_pem_bytes(
            acme_chain.as_bytes(),
            acme_key.as_bytes(),
            CertSource::Acme,
            &["api.rustls.test".to_owned()],
            None,
        )?);

        let mut store = CertStore::new(false);
        store.insert(Arc::clone(&prod_cert), true);
        assert_eq!(store.domain_expiries().len(), 1);
        let shared = store
            .with_alpn_challenge("api.rustls.test", Arc::clone(&acme_cert))
            .into_shared();

        // Verify build_tls_settings_for_listener succeeds with WebPkiClientVerifier
        let _settings = build_tls_settings_for_listener(Arc::clone(&shared), None, true)?;

        // 2. Test build_rustls_acceptor_for_listener (TLS 1.3 only + WebPkiClientVerifier + acme-tls/1)
        let acceptor = Arc::new(build_rustls_acceptor_for_listener(
            Arc::clone(&shared),
            None,
            true,
        )?);
        let callbacks = Arc::new(NginoraTlsAccept::new(Arc::clone(&shared)));

        // 2a. Valid mTLS client over TLS 1.3 populates $ssl_protocol, $ssl_cipher, $ssl_client_*
        {
            let (c_io, s_io) = tokio::io::duplex(64 * 1024);
            let acc = Arc::clone(&acceptor);
            let cb = Arc::clone(&callbacks);
            let srv_task =
                tokio::spawn(async move { handshake_with_callback(&acc, s_io, cb.as_ref()).await });

            pingora_rustls::install_default_crypto_provider();
            let provider = pingora_rustls::CryptoProvider::get_default()
                .cloned()
                .ok_or("no CryptoProvider")?;
            let c_certs: Vec<pingora_rustls::CertificateDer<'static>> =
                parse_pem_blocks(client_cert_pem.as_bytes(), "CERTIFICATE")?
                    .into_iter()
                    .map(pingora_rustls::CertificateDer::from)
                    .collect();
            let c_key = parse_private_key_pem_der(client_key_pem.as_bytes())?;
            let client_cfg = pingora_rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCertForTest))
                .with_client_auth_cert(c_certs, c_key)?;
            let connector = pingora_rustls::TlsConnector::from(Arc::new(client_cfg));
            let sni = pingora_rustls::ServerName::try_from("api.rustls.test")?.to_owned();
            let _c_stream = connector.connect(sni, c_io).await?;

            let srv_stream = srv_task.await??;
            let ssl_dig = srv_stream.ssl_digest().ok_or("missing rustls SslDigest")?;
            let meta = ssl_dig
                .extension
                .get::<TlsConnectionMeta>()
                .ok_or("missing rustls TlsConnectionMeta")?;
            assert_eq!(meta.protocol_version, "TLSv1.3");
            assert!(!meta.cipher.is_empty());
            assert_eq!(meta.client_verify, "SUCCESS");
            assert!(meta.client_s_dn.contains("CN=client.rustls.test"));
            assert!(meta.client_i_dn.contains("CN=Nginora Test CA"));
            assert_eq!(meta.client_serial, "4242");
            assert_eq!(meta.client_fingerprint.len(), 40);
        }

        // 2b. TLS 1.2 client MUST be rejected when ssl_protocols TLSv1.3; is configured
        {
            let (c_io, s_io) = tokio::io::duplex(64 * 1024);
            let acc = Arc::clone(&acceptor);
            let cb = Arc::clone(&callbacks);
            let srv_task =
                tokio::spawn(async move { handshake_with_callback(&acc, s_io, cb.as_ref()).await });

            let provider = pingora_rustls::CryptoProvider::get_default()
                .cloned()
                .ok_or("no CryptoProvider")?;
            let tls12_cfg = pingora_rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&pingora_rustls::version::TLS12])?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCertForTest))
                .with_no_client_auth();
            let connector = pingora_rustls::TlsConnector::from(Arc::new(tls12_cfg));
            let sni = pingora_rustls::ServerName::try_from("api.rustls.test")?.to_owned();
            let client_res = connector.connect(sni, c_io).await;
            assert!(
                client_res.is_err() || srv_task.await?.is_err(),
                "TLS 1.2 client must be rejected under ssl_protocols TLSv1.3"
            );
        }

        // 2c. Exclusive `acme-tls/1` ALPN serves challenge CertifiedKey, mixed ALPN is rejected
        {
            let mut store_no_mtls = CertStore::new(false);
            let prod_no_mtls = Arc::new(CompiledCert::from_pem_bytes(
                srv_chain.as_bytes(),
                srv_key.as_bytes(),
                CertSource::File,
                &["api.rustls.test".to_owned()],
                None,
            )?);
            store_no_mtls.insert(prod_no_mtls, true);
            let shared_acme = store_no_mtls
                .with_alpn_challenge("api.rustls.test", Arc::clone(&acme_cert))
                .into_shared();
            let acme_acc = Arc::new(build_rustls_acceptor_for_listener(
                Arc::clone(&shared_acme),
                None,
                true,
            )?);
            let acme_cb = Arc::new(NginoraTlsAccept::new(Arc::clone(&shared_acme)));

            let (c_io, s_io) = tokio::io::duplex(64 * 1024);
            let acc = Arc::clone(&acme_acc);
            let cb = Arc::clone(&acme_cb);
            let srv_task =
                tokio::spawn(async move { handshake_with_callback(&acc, s_io, cb.as_ref()).await });

            let provider = pingora_rustls::CryptoProvider::get_default()
                .cloned()
                .ok_or("no CryptoProvider")?;
            let mut client_cfg =
                pingora_rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
                    .with_safe_default_protocol_versions()?
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCertForTest))
                    .with_no_client_auth();
            client_cfg.alpn_protocols = vec![b"acme-tls/1".to_vec()];
            let connector = pingora_rustls::TlsConnector::from(Arc::new(client_cfg));
            let sni = pingora_rustls::ServerName::try_from("api.rustls.test")?.to_owned();
            let c_stream = connector.connect(sni, c_io).await?;
            assert_eq!(
                c_stream.get_ref().1.alpn_protocol(),
                Some(b"acme-tls/1".as_slice())
            );
            let expected_chal_der = acme_cert.leaf_der.as_slice();
            let presented = c_stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|c| c.first())
                .map(|c| c.as_ref());
            assert_eq!(presented, Some(expected_chal_der));
            assert!(srv_task.await?.is_ok());

            // Mixed ALPN offer ["acme-tls/1", "http/1.1"] MUST be rejected
            let (c_io2, s_io2) = tokio::io::duplex(64 * 1024);
            let acc2 = Arc::clone(&acme_acc);
            let cb2 = Arc::clone(&acme_cb);
            let srv_task2 =
                tokio::spawn(
                    async move { handshake_with_callback(&acc2, s_io2, cb2.as_ref()).await },
                );
            let mut bad_cfg = pingora_rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCertForTest))
                .with_no_client_auth();
            bad_cfg.alpn_protocols = vec![b"acme-tls/1".to_vec(), b"http/1.1".to_vec()];
            let bad_conn = pingora_rustls::TlsConnector::from(Arc::new(bad_cfg));
            let sni2 = pingora_rustls::ServerName::try_from("api.rustls.test")?.to_owned();
            let res2 = bad_conn.connect(sni2, c_io2).await;
            assert!(res2.is_err() || srv_task2.await?.is_err());
        }

        Ok(())
    }

    #[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
    #[derive(Debug)]
    struct AcceptAnyServerCertForTest;

    #[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
    impl pingora_rustls::ServerCertVerifier for AcceptAnyServerCertForTest {
        fn verify_server_cert(
            &self,
            _: &pingora_rustls::CertificateDer<'_>,
            _: &[pingora_rustls::CertificateDer<'_>],
            _: &pingora_rustls::ServerName<'_>,
            _: &[u8],
            _: pingora_rustls::UnixTime,
        ) -> Result<pingora_rustls::ServerCertVerified, pingora_rustls::RusTlsError> {
            Ok(pingora_rustls::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &pingora_rustls::CertificateDer<'_>,
            _: &pingora_rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, pingora_rustls::RusTlsError>
        {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &pingora_rustls::CertificateDer<'_>,
            _: &pingora_rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, pingora_rustls::RusTlsError>
        {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<pingora_rustls::SignatureScheme> {
            pingora_rustls::CryptoProvider::get_default()
                .map(|p| p.signature_verification_algorithms.supported_schemes())
                .unwrap_or_default()
        }
    }
}
