//! HTTP/3 and QUIC listener runtime integration (`quinn` + `rustls`), RFC 9114 framing,
//! and RFC 9204 static/Huffman QPACK (`QPACK_MAX_TABLE_CAPACITY = 0`).

use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ahash::AHashMap;
use arc_swap::ArcSwap;
use async_trait::async_trait;
use base64::Engine as _;
use bytes::{Bytes, BytesMut};
use hmac::{Hmac, Mac};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use nginora_config::NginoraConfig;
#[cfg(unix)]
use pingora_core::server::ListenFds;
use pingora_core::server::ShutdownWatch;
use pingora_core::services::Service;
use quinn::crypto::rustls::{HandshakeData, QuicServerConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use sha1::{Digest as Sha1Digest, Sha1};
use sha2::{Digest as Sha2Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tracing::{debug, warn};
use zeroize::Zeroizing;

use crate::tls::{normalize_sni_host, read_private_key_zeroizing, read_tls_file_bounded};

/// ALPN protocol identifier for HTTP/3 (RFC 9114 §3.1).
pub const H3_ALPN: &[u8] = b"h3";
/// Default maximum HTTP/3 field section size (`SETTINGS_MAX_FIELD_SECTION_SIZE`).
pub const DEFAULT_H3_MAX_FIELD_SECTION_SIZE: u64 = 65_536;
/// Default maximum HTTP/3 request body size buffered per stream (16 MiB).
pub const DEFAULT_H3_MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
/// Maximum aggregate request-body buffering across active HTTP/3 streams (128 MiB).
pub const MAX_H3_BUFFERED_BODY_BYTES: usize = 128 * 1024 * 1024;
/// Maximum number of concurrently processed HTTP/3 request streams across all listeners.
pub const MAX_H3_CONCURRENT_REQUESTS: usize = 16;
/// Maximum active HTTP/3 connections across all listeners.
pub const MAX_H3_ACTIVE_CONNECTIONS: usize = 512;
/// Maximum client-initiated unidirectional streams per HTTP/3 connection.
pub const MAX_H3_UNI_STREAMS_PER_CONNECTION: u32 = 16;
/// Default `Alt-Svc` `ma` lifetime in seconds (24 hours).
pub const DEFAULT_ALT_SVC_MAX_AGE_SECS: u64 = 86_400;
/// Maximum decoded header lines allowed per HTTP/3 HEADERS block (`NGN-AUDIT-018`).
pub const MAX_H3_HEADER_COUNT: usize = 100;

fn h3_request_limits(configured_max_body_bytes: usize) -> (usize, usize) {
    let max_body_bytes = configured_max_body_bytes.clamp(1, MAX_H3_BUFFERED_BODY_BYTES);
    let max_concurrent_requests =
        (MAX_H3_BUFFERED_BODY_BYTES / max_body_bytes).clamp(1, MAX_H3_CONCURRENT_REQUESTS);
    (max_body_bytes, max_concurrent_requests)
}
/// Maximum buffered bytes allowed on a client HTTP/3 control stream (`NGN-AUDIT-018`).
const MAX_H3_CONTROL_BUF_BYTES: usize = 65_536;
/// Maximum timestamp skew accepted for signed HTTP/3->HTTP/1.1 loopback metadata (`NGN-AUDIT-001`).
const MAX_H3_LOOPBACK_SKEW_SECS: u64 = 30;
/// Prefix shared by internal authenticated HTTP/3 loopback headers (`NGN-AUDIT-001`).
const H3_LOOPBACK_HEADER_PREFIX: &str = "x-nginora-h3-";

// RFC 9114 §6.2 Unidirectional Stream Types
const H3_UNI_CONTROL: u64 = 0x00;
const H3_UNI_PUSH: u64 = 0x01;
const H3_UNI_QPACK_ENCODER: u64 = 0x02;
const H3_UNI_QPACK_DECODER: u64 = 0x03;

// RFC 9114 §7.2 Frame Types
const H3_FRAME_DATA: u64 = 0x00;
const H3_FRAME_HEADERS: u64 = 0x01;
const H3_FRAME_CANCEL_PUSH: u64 = 0x03;
const H3_FRAME_SETTINGS: u64 = 0x04;
const H3_FRAME_PUSH_PROMISE: u64 = 0x05;
const H3_FRAME_GOAWAY: u64 = 0x07;
const H3_FRAME_MAX_PUSH_ID: u64 = 0x0d;

// RFC 9114 §7.2.4 Setting Identifiers
const H3_SETTING_QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
const H3_SETTING_MAX_FIELD_SECTION_SIZE: u64 = 0x06;
const H3_SETTING_QPACK_BLOCKED_STREAMS: u64 = 0x07;

// RFC 9114 §8.1 HTTP/3 Error Codes
const H3_NO_ERROR: u32 = 0x0100;
const H3_GENERAL_PROTOCOL_ERROR: u32 = 0x0101;
const H3_STREAM_CREATION_ERROR: u32 = 0x0103;
const H3_CLOSED_CRITICAL_STREAM: u32 = 0x0104;
const H3_FRAME_UNEXPECTED: u32 = 0x0105;
const H3_FRAME_ERROR: u32 = 0x0106;
const H3_EXCESSIVE_LOAD: u32 = 0x0107;
const H3_SETTINGS_ERROR: u32 = 0x0109;
const H3_MESSAGE_ERROR: u32 = 0x010e;
const H3_QPACK_DECOMPRESSION_FAILED: u32 = 0x0200;

/// Formats an HTTP `Alt-Svc` header advertising HTTP/3 on `port` (`h3=":443"; ma=86400`).
#[must_use]
pub fn format_alt_svc_header(port: u16) -> String {
    format_alt_svc_header_with_max_age(port, DEFAULT_ALT_SVC_MAX_AGE_SECS)
}

/// Formats an HTTP `Alt-Svc` header advertising HTTP/3 on `port` with an explicit `ma=` TTL.
#[must_use]
pub fn format_alt_svc_header_with_max_age(port: u16, max_age_secs: u64) -> String {
    format!("h3=\":{port}\"; ma={max_age_secs}")
}

/// Errors emitted by HTTP/3 configuration, QPACK encoding/decoding, or QUIC endpoint setup.
#[derive(Debug, Error)]
pub enum Http3Error {
    /// Invalid PEM certificate or private key material.
    #[error("invalid HTTP/3 TLS credential: {0}")]
    InvalidTls(String),
    /// QUIC endpoint or socket I/O error.
    #[error("HTTP/3 I/O error: {0}")]
    Io(#[from] io::Error),
    /// Invalid QUIC varint or truncated frame.
    #[error("HTTP/3 wire framing error: {0}")]
    Frame(String),
    /// QPACK decoding/encoding error.
    #[error("QPACK codec error: {0}")]
    Qpack(String),
    /// Backend forwarding error.
    #[error("HTTP/3 backend error: {0}")]
    Backend(String),
}

// ============================================================================
// TLS Certificate Store & ArcSwap Hot-Reload Resolver
// ============================================================================

/// Lock-free certificate store for HTTP/3 QUIC listeners, swapped via `ArcSwap`.
#[derive(Clone)]
struct Http3CertEntry {
    key: Arc<CertifiedKey>,
    verify_client_policy: String,
    client_ca_fingerprint: Option<[u8; 32]>,
    client_ca_verifier: Option<Arc<dyn ClientCertVerifier>>,
    reject_handshake: bool,
}

#[derive(Clone, Default)]
struct Http3CertStoreInner {
    default_entry: Option<Http3CertEntry>,
    exact: AHashMap<String, Http3CertEntry>,
    wildcards: Vec<(String, Http3CertEntry)>,
    any_mtls: bool,
    all_mandatory_mtls: bool,
    any_optional_no_ca: bool,
    ca_verifiers: Vec<Arc<dyn ClientCertVerifier>>,
}

impl Http3CertStoreInner {
    fn resolve_entry(&self, server_name: Option<&str>) -> Option<&Http3CertEntry> {
        if let Some(raw) = server_name {
            let norm = normalize_sni_host(raw);
            if let Some(found) = self.exact.get(&norm) {
                return Some(found);
            }
            if let Some((_, dot_rest)) = norm.split_once('.') {
                for (suffix, entry) in &self.wildcards {
                    if dot_rest == suffix {
                        return Some(entry);
                    }
                }
            }
        }
        if self
            .default_entry
            .as_ref()
            .is_some_and(|e| e.reject_handshake && server_name.is_some())
        {
            return None;
        }
        self.default_entry.as_ref()
    }

    fn recompute_mtls_flags(&mut self) {
        let mut any_mtls = false;
        let mut all_mandatory = false;
        let mut first = true;
        let mut any_opt_no_ca = false;
        let mut verifiers = Vec::new();
        let entries = self
            .default_entry
            .iter()
            .chain(self.exact.values())
            .chain(self.wildcards.iter().map(|(_, e)| e));
        for entry in entries {
            let is_mtls = !entry.verify_client_policy.eq_ignore_ascii_case("off");
            let is_on = entry.verify_client_policy.eq_ignore_ascii_case("on");
            if is_mtls {
                any_mtls = true;
            }
            if entry
                .verify_client_policy
                .eq_ignore_ascii_case("optional_no_ca")
            {
                any_opt_no_ca = true;
            }
            if first {
                all_mandatory = is_on;
                first = false;
            } else {
                all_mandatory &= is_on;
            }
            if let Some(ref v) = entry.client_ca_verifier {
                verifiers.push(Arc::clone(v));
            }
        }
        self.any_mtls = any_mtls;
        self.all_mandatory_mtls = !first && all_mandatory;
        self.any_optional_no_ca = any_opt_no_ca;
        self.ca_verifiers = verifiers;
    }
}

/// Lock-free certificate store for HTTP/3 QUIC listeners, swapped via `ArcSwap`.
#[derive(Default)]
pub struct Http3CertStore {
    inner: Arc<ArcSwap<Http3CertStoreInner>>,
}

impl Clone for Http3CertStore {
    fn clone(&self) -> Self {
        let snapshot = self.inner.load().as_ref().clone();
        Self {
            inner: Arc::new(ArcSwap::from_pointee(snapshot)),
        }
    }
}

impl std::fmt::Debug for Http3CertStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let inner = self.inner.load();
        f.debug_struct("Http3CertStore")
            .field("has_default", &inner.default_entry.is_some())
            .field("exact_domains", &inner.exact.len())
            .field("wildcards", &inner.wildcards.len())
            .field("any_mtls", &inner.any_mtls)
            .finish()
    }
}

fn resolve_h3_path(raw: &str, prefix: Option<&Path>) -> PathBuf {
    let p = Path::new(raw);
    if p.is_relative()
        && let Some(pfx) = prefix
    {
        return pfx.join(p);
    }
    p.to_path_buf()
}

#[cfg(feature = "tls-openssl")]
fn openssl_verify_handshake_sig(
    message: &[u8],
    cert_der: &[u8],
    dss: &rustls::DigitallySignedStruct,
) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
    use openssl::hash::MessageDigest;
    use openssl::pkey::Id;
    use openssl::rsa::Padding;
    use openssl::sign::{RsaPssSaltlen, Verifier};
    use openssl::x509::X509;
    use rustls::SignatureScheme;

    let x509 = X509::from_der(cert_der)
        .map_err(|_| rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
    let pkey = x509
        .public_key()
        .map_err(|_| rustls::Error::InvalidCertificate(rustls::CertificateError::BadSignature))?;

    let ok = match dss.scheme {
        SignatureScheme::ED25519 => {
            if pkey.id() != Id::ED25519 {
                return Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::BadSignature,
                ));
            }
            let Ok(mut v) = Verifier::new_without_digest(&pkey) else {
                return Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::BadSignature,
                ));
            };
            v.verify_oneshot(dss.signature(), message).unwrap_or(false)
        }
        SignatureScheme::ECDSA_NISTP256_SHA256 | SignatureScheme::ECDSA_NISTP384_SHA384 => {
            let md = if dss.scheme == SignatureScheme::ECDSA_NISTP384_SHA384 {
                MessageDigest::sha384()
            } else {
                MessageDigest::sha256()
            };
            let Ok(mut v) = Verifier::new(md, &pkey) else {
                return Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::BadSignature,
                ));
            };
            v.verify_oneshot(dss.signature(), message).unwrap_or(false)
        }
        SignatureScheme::RSA_PSS_SHA256
        | SignatureScheme::RSA_PSS_SHA384
        | SignatureScheme::RSA_PSS_SHA512 => {
            let md = match dss.scheme {
                SignatureScheme::RSA_PSS_SHA384 => MessageDigest::sha384(),
                SignatureScheme::RSA_PSS_SHA512 => MessageDigest::sha512(),
                _ => MessageDigest::sha256(),
            };
            let Ok(mut v) = Verifier::new(md, &pkey) else {
                return Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::BadSignature,
                ));
            };
            if v.set_rsa_padding(Padding::PKCS1_PSS).is_err()
                || v.set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH).is_err()
            {
                return Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::BadSignature,
                ));
            }
            v.verify_oneshot(dss.signature(), message).unwrap_or(false)
        }
        SignatureScheme::RSA_PKCS1_SHA256
        | SignatureScheme::RSA_PKCS1_SHA384
        | SignatureScheme::RSA_PKCS1_SHA512 => {
            let md = match dss.scheme {
                SignatureScheme::RSA_PKCS1_SHA384 => MessageDigest::sha384(),
                SignatureScheme::RSA_PKCS1_SHA512 => MessageDigest::sha512(),
                _ => MessageDigest::sha256(),
            };
            let Ok(mut v) = Verifier::new(md, &pkey) else {
                return Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::BadSignature,
                ));
            };
            if v.set_rsa_padding(Padding::PKCS1).is_err() {
                return Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::BadSignature,
                ));
            }
            v.verify_oneshot(dss.signature(), message).unwrap_or(false)
        }
        _ => {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadSignature,
            ));
        }
    };

    if ok {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    } else {
        Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::BadSignature,
        ))
    }
}

fn verify_tls12_sig_dispatch(
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &rustls::DigitallySignedStruct,
) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
    let provider = server_crypto_provider();
    if !provider.signature_verification_algorithms.all.is_empty() {
        return rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &provider.signature_verification_algorithms,
        );
    }
    #[cfg(feature = "tls-openssl")]
    {
        openssl_verify_handshake_sig(message, cert.as_ref(), dss)
    }
    #[cfg(not(feature = "tls-openssl"))]
    {
        let _ = (message, cert, dss);
        Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::BadSignature,
        ))
    }
}

fn verify_tls13_sig_dispatch(
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &rustls::DigitallySignedStruct,
) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
    let provider = server_crypto_provider();
    if !provider.signature_verification_algorithms.all.is_empty() {
        return rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &provider.signature_verification_algorithms,
        );
    }
    #[cfg(feature = "tls-openssl")]
    {
        openssl_verify_handshake_sig(message, cert.as_ref(), dss)
    }
    #[cfg(not(feature = "tls-openssl"))]
    {
        let _ = (message, cert, dss);
        Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::BadSignature,
        ))
    }
}

fn supported_sig_schemes_dispatch() -> Vec<rustls::SignatureScheme> {
    let provider = server_crypto_provider();
    if !provider.signature_verification_algorithms.all.is_empty() {
        return provider
            .signature_verification_algorithms
            .supported_schemes();
    }
    vec![
        rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
        rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
        rustls::SignatureScheme::ED25519,
        rustls::SignatureScheme::RSA_PSS_SHA256,
        rustls::SignatureScheme::RSA_PSS_SHA384,
        rustls::SignatureScheme::RSA_PSS_SHA512,
        rustls::SignatureScheme::RSA_PKCS1_SHA256,
        rustls::SignatureScheme::RSA_PKCS1_SHA384,
        rustls::SignatureScheme::RSA_PKCS1_SHA512,
    ]
}

#[cfg(feature = "tls-openssl")]
struct OpensslClientCertVerifier {
    store: Arc<openssl::x509::store::X509Store>,
    mandatory: bool,
}

#[cfg(feature = "tls-openssl")]
impl std::fmt::Debug for OpensslClientCertVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpensslClientCertVerifier")
            .field("mandatory", &self.mandatory)
            .finish()
    }
}

#[cfg(feature = "tls-openssl")]
impl ClientCertVerifier for OpensslClientCertVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        self.mandatory
    }

    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let leaf = openssl::x509::X509::from_der(end_entity.as_ref()).map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        let mut chain = openssl::stack::Stack::new().map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        for inter_der in intermediates {
            let inter = openssl::x509::X509::from_der(inter_der.as_ref()).map_err(|_| {
                rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
            })?;
            let _ = chain.push(inter);
        }
        let mut ctx = openssl::x509::X509StoreContext::new().map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer)
        })?;
        let verified = ctx
            .init(&self.store, &leaf, &chain, |c| c.verify_cert())
            .map_err(|_| {
                rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer)
            })?;
        if verified {
            Ok(ClientCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        verify_tls12_sig_dispatch(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        verify_tls13_sig_dispatch(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        supported_sig_schemes_dispatch()
    }
}

type H3ClientCaVerifierPair = (Option<[u8; 32]>, Option<Arc<dyn ClientCertVerifier>>);

fn build_h3_client_ca_verifier(
    ca_pem: Option<&[u8]>,
    verify_policy: &str,
) -> Result<H3ClientCaVerifierPair, Http3Error> {
    let norm = verify_policy.to_ascii_lowercase();
    if !matches!(norm.as_str(), "off" | "on" | "optional" | "optional_no_ca") {
        return Err(Http3Error::InvalidTls(format!(
            "unsupported ssl_verify_client mode '{verify_policy}'"
        )));
    }
    let Some(ca_bytes) = ca_pem else {
        if matches!(norm.as_str(), "on" | "optional") {
            return Err(Http3Error::InvalidTls(format!(
                "ssl_verify_client '{norm}' requires ssl_client_certificate"
            )));
        }
        return Ok((None, None));
    };

    let ca_digest: [u8; 32] = {
        let mut h = Sha256::new();
        Sha2Digest::update(&mut h, ca_bytes);
        h.finalize().into()
    };
    let ders = parse_pem_blocks(ca_bytes, "CERTIFICATE")?;
    if ders.is_empty() {
        return Err(Http3Error::InvalidTls(
            "ssl_client_certificate contains zero CERTIFICATE blocks".to_owned(),
        ));
    }
    if norm == "off" {
        return Ok((Some(ca_digest), None));
    }

    let provider = server_crypto_provider();
    if !provider.signature_verification_algorithms.all.is_empty() {
        let mut roots = rustls::RootCertStore::empty();
        for der in ders {
            roots.add(CertificateDer::from(der)).map_err(|e| {
                Http3Error::InvalidTls(format!("invalid ssl_client_certificate: {e}"))
            })?;
        }
        let builder = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider);
        let verifier: Arc<dyn ClientCertVerifier> = if norm == "on" {
            builder.build()
        } else {
            builder.allow_unauthenticated().build()
        }
        .map_err(|e| {
            Http3Error::InvalidTls(format!("failed building HTTP/3 mTLS verifier: {e}"))
        })?;
        return Ok((Some(ca_digest), Some(verifier)));
    }

    #[cfg(feature = "tls-openssl")]
    {
        let mut store_builder = openssl::x509::store::X509StoreBuilder::new()
            .map_err(|e| Http3Error::InvalidTls(e.to_string()))?;
        for der in ders {
            let ca = openssl::x509::X509::from_der(&der).map_err(|e| {
                Http3Error::InvalidTls(format!("invalid ssl_client_certificate: {e}"))
            })?;
            store_builder
                .add_cert(ca)
                .map_err(|e| Http3Error::InvalidTls(e.to_string()))?;
        }
        Ok((
            Some(ca_digest),
            Some(Arc::new(OpensslClientCertVerifier {
                store: Arc::new(store_builder.build()),
                mandatory: norm == "on",
            })),
        ))
    }

    #[cfg(not(feature = "tls-openssl"))]
    {
        Err(Http3Error::InvalidTls(
            "no TLS signature verification provider available for mTLS".to_owned(),
        ))
    }
}

struct H3MtlsInsertSpec<'a> {
    verify_client_policy: &'a str,
    client_ca_pem: Option<&'a [u8]>,
    reject_handshake: bool,
}

impl Http3CertStore {
    /// Creates an empty [`Http3CertStore`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a store with a single default PEM certificate and private key.
    pub fn from_single_pem(cert_pem: &[u8], key_pem: &[u8]) -> Result<Self, Http3Error> {
        let key = load_certified_key_from_pem(cert_pem, key_pem)?;
        let mut inner = Http3CertStoreInner {
            default_entry: Some(Http3CertEntry {
                key,
                verify_client_policy: "off".to_owned(),
                client_ca_fingerprint: None,
                client_ca_verifier: None,
                reject_handshake: false,
            }),
            ..Http3CertStoreInner::default()
        };
        inner.recompute_mtls_flags();
        Ok(Self {
            inner: Arc::new(ArcSwap::from_pointee(inner)),
        })
    }

    /// Inserts a certificate for `domains` and optionally promotes it as the default certificate.
    pub fn insert_pem(
        &mut self,
        domains: &[String],
        cert_pem: &[u8],
        key_pem: &[u8],
        set_default: bool,
    ) -> Result<(), Http3Error> {
        self.insert_pem_with_mtls(
            domains,
            cert_pem,
            key_pem,
            set_default,
            H3MtlsInsertSpec {
                verify_client_policy: "off",
                client_ca_pem: None,
                reject_handshake: false,
            },
        )
    }

    /// Inserts a certificate for `domains` together with downstream `ssl_verify_client` policy.
    fn insert_pem_with_mtls(
        &mut self,
        domains: &[String],
        cert_pem: &[u8],
        key_pem: &[u8],
        set_default: bool,
        mtls: H3MtlsInsertSpec<'_>,
    ) -> Result<(), Http3Error> {
        let key = load_certified_key_from_pem(cert_pem, key_pem)?;
        let norm_policy = mtls.verify_client_policy.to_ascii_lowercase();
        let (client_ca_fingerprint, client_ca_verifier) =
            build_h3_client_ca_verifier(mtls.client_ca_pem, &norm_policy)?;
        let entry = Http3CertEntry {
            key,
            verify_client_policy: norm_policy,
            client_ca_fingerprint,
            client_ca_verifier,
            reject_handshake: mtls.reject_handshake,
        };
        let mut next = self.inner.load().as_ref().clone();
        if set_default || next.default_entry.is_none() {
            next.default_entry = Some(entry.clone());
        }
        for raw in domains {
            let norm = normalize_sni_host(raw);
            if norm.is_empty() || norm == "_" || norm.starts_with('~') {
                continue;
            }
            if let Some(suffix) = norm.strip_prefix("*.") {
                next.wildcards.push((suffix.to_owned(), entry.clone()));
            } else if norm != "*" {
                next.exact.insert(norm, entry.clone());
            }
        }
        next.recompute_mtls_flags();
        self.inner.store(Arc::new(next));
        Ok(())
    }

    /// Builds an [`Http3CertStore`] from all QUIC/HTTP3-enabled `server {}` blocks in [`NginoraConfig`].
    pub fn from_nginora_config(cfg: &NginoraConfig) -> Result<Self, Http3Error> {
        Self::from_nginora_config_with_prefix(cfg, None)
    }

    /// Builds an [`Http3CertStore`] resolving relative certificate paths against `prefix`.
    pub fn from_nginora_config_with_prefix(
        cfg: &NginoraConfig,
        prefix: Option<&Path>,
    ) -> Result<Self, Http3Error> {
        let mut store = Self::new();
        for srv in &cfg.http.servers {
            let has_quic = srv.http3 || srv.listens.iter().any(|l| l.quic);
            if !has_quic {
                continue;
            }
            let (Some(cert_path), Some(key_secret)) =
                (&srv.ssl.certificate, &srv.ssl.certificate_key)
            else {
                continue;
            };
            let cert_pem = read_tls_file_bounded(&resolve_h3_path(cert_path, prefix))
                .map_err(|e| Http3Error::InvalidTls(e.to_string()))?;
            let key_pem: Zeroizing<Vec<u8>> =
                read_private_key_zeroizing(&resolve_h3_path(key_secret.expose(), prefix))
                    .map_err(|e| Http3Error::InvalidTls(e.to_string()))?;
            let client_ca_pem = match &srv.ssl.client_certificate {
                Some(ca_path) => Some(
                    read_tls_file_bounded(&resolve_h3_path(ca_path, prefix))
                        .map_err(|e| Http3Error::InvalidTls(e.to_string()))?,
                ),
                None => None,
            };
            let verify_policy = srv.ssl.verify_client.as_deref().unwrap_or("off");
            let is_default = srv.listens.iter().any(|l| l.default_server);
            store.insert_pem_with_mtls(
                &srv.server_names,
                &cert_pem,
                &key_pem,
                is_default,
                H3MtlsInsertSpec {
                    verify_client_policy: verify_policy,
                    client_ca_pem: client_ca_pem.as_deref(),
                    reject_handshake: srv.ssl.reject_handshake,
                },
            )?;
        }
        Ok(store)
    }

    /// Atomically reloads all QUIC server certificates and mTLS policies from `cfg` (`NGN-AUDIT-001`).
    pub fn reload_from_nginora_config(
        &self,
        cfg: &NginoraConfig,
        prefix: Option<&Path>,
    ) -> Result<(), Http3Error> {
        let compiled = Self::from_nginora_config_with_prefix(cfg, prefix)?;
        let next = compiled.inner.load_full();
        self.inner.store(next);
        Ok(())
    }

    fn resolve(&self, server_name: Option<&str>) -> Option<Arc<CertifiedKey>> {
        self.inner
            .load()
            .resolve_entry(server_name)
            .map(|e| Arc::clone(&e.key))
    }

    fn resolve_mtls_policy(
        &self,
        server_name: Option<&str>,
    ) -> (
        String,
        Option<[u8; 32]>,
        Option<Arc<dyn ClientCertVerifier>>,
    ) {
        let inner = self.inner.load();
        if let Some(entry) = inner.resolve_entry(server_name) {
            (
                entry.verify_client_policy.clone(),
                entry.client_ca_fingerprint,
                entry.client_ca_verifier.clone(),
            )
        } else {
            ("off".to_owned(), None, None)
        }
    }
}

#[derive(Debug)]
struct Http3CertResolver(Arc<ArcSwap<Http3CertStore>>);

impl ResolvesServerCert for Http3CertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let store = self.0.load();
        store.resolve(client_hello.server_name())
    }
}

#[derive(Debug)]
struct Http3ClientCertVerifier(Arc<ArcSwap<Http3CertStore>>);

impl ClientCertVerifier for Http3ClientCertVerifier {
    fn offer_client_auth(&self) -> bool {
        self.0.load().inner.load().any_mtls
    }

    fn client_auth_mandatory(&self) -> bool {
        self.0.load().inner.load().all_mandatory_mtls
    }

    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let store = self.0.load();
        let inner = store.inner.load();
        if !inner.any_mtls || inner.any_optional_no_ca {
            return Ok(ClientCertVerified::assertion());
        }
        let mut last_err: Option<rustls::Error> = None;
        for verifier in &inner.ca_verifiers {
            match verifier.verify_client_cert(end_entity, intermediates, now) {
                Ok(v) => return Ok(v),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or(rustls::Error::InvalidCertificate(
            rustls::CertificateError::UnknownIssuer,
        )))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        verify_tls12_sig_dispatch(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        verify_tls13_sig_dispatch(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        supported_sig_schemes_dispatch()
    }
}

fn parse_pem_blocks(pem: &[u8], expected_label: &str) -> Result<Vec<Vec<u8>>, Http3Error> {
    let text = std::str::from_utf8(pem)
        .map_err(|_| Http3Error::InvalidTls("PEM payload is not valid UTF-8".to_owned()))?;
    let begin_tag = format!("-----BEGIN {expected_label}-----");
    let end_tag = format!("-----END {expected_label}-----");
    let mut out = Vec::new();
    let mut rest = text;

    while let Some(start_idx) = rest.find(&begin_tag) {
        let after_begin = rest
            .get(start_idx + begin_tag.len()..)
            .ok_or_else(|| Http3Error::InvalidTls("truncated PEM block".to_owned()))?;
        let end_idx = after_begin
            .find(&end_tag)
            .ok_or_else(|| Http3Error::InvalidTls(format!("missing {end_tag}")))?;
        let b64_slice = after_begin.get(..end_idx).unwrap_or("");
        let compact: String = b64_slice.chars().filter(|c| !c.is_whitespace()).collect();
        let der = base64::engine::general_purpose::STANDARD
            .decode(compact.as_bytes())
            .map_err(|e| Http3Error::InvalidTls(format!("invalid PEM base64: {e}")))?;
        if !der.is_empty() {
            out.push(der);
        }
        rest = after_begin.get(end_idx + end_tag.len()..).unwrap_or("");
    }
    Ok(out)
}

fn parse_private_key_der(pem: &[u8]) -> Result<PrivateKeyDer<'static>, Http3Error> {
    for (label, ctor) in [
        (
            "PRIVATE KEY",
            (|d: Vec<u8>| PrivateKeyDer::Pkcs8(d.into())) as fn(Vec<u8>) -> PrivateKeyDer<'static>,
        ),
        ("RSA PRIVATE KEY", |d: Vec<u8>| {
            PrivateKeyDer::Pkcs1(d.into())
        }),
        ("EC PRIVATE KEY", |d: Vec<u8>| PrivateKeyDer::Sec1(d.into())),
    ] {
        let mut blocks = parse_pem_blocks(pem, label)?;
        if let Some(first) = blocks.drain(..).next() {
            return Ok(ctor(first));
        }
    }
    Err(Http3Error::InvalidTls(
        "no supported PEM private key block found".to_owned(),
    ))
}

#[derive(Debug)]
struct RingKeyProvider;

impl rustls::crypto::KeyProvider for RingKeyProvider {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn rustls::sign::SigningKey>, rustls::Error> {
        rustls::crypto::ring::sign::any_supported_type(&key_der)
    }
}

#[cfg(feature = "tls-openssl")]
#[derive(Debug)]
struct OpensslRandom;

#[cfg(feature = "tls-openssl")]
impl rustls::crypto::SecureRandom for OpensslRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), rustls::crypto::GetRandomFailed> {
        openssl::rand::rand_bytes(buf).map_err(|_| rustls::crypto::GetRandomFailed)
    }
}

#[cfg(all(unix, not(feature = "tls-openssl")))]
#[derive(Debug)]
struct UrandomRandom;

#[cfg(all(unix, not(feature = "tls-openssl")))]
impl rustls::crypto::SecureRandom for UrandomRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), rustls::crypto::GetRandomFailed> {
        use std::io::Read as _;
        let mut f =
            std::fs::File::open("/dev/urandom").map_err(|_| rustls::crypto::GetRandomFailed)?;
        f.read_exact(buf)
            .map_err(|_| rustls::crypto::GetRandomFailed)
    }
}

/// Returns the active `rustls` [`rustls::crypto::CryptoProvider`] configured for HTTP/3 QUIC
/// endpoints and local TLS loopback connections.
pub fn server_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    #[cfg(feature = "tls-rustls")]
    pingora_rustls::install_default_crypto_provider();

    if let Some(provider) = rustls::crypto::CryptoProvider::get_default() {
        return Arc::clone(provider);
    }

    #[cfg(feature = "tls-openssl")]
    let secure_random: &'static dyn rustls::crypto::SecureRandom = &OpensslRandom;
    #[cfg(all(unix, not(feature = "tls-openssl")))]
    let secure_random: &'static dyn rustls::crypto::SecureRandom = &UrandomRandom;

    Arc::new(rustls::crypto::CryptoProvider {
        cipher_suites: rustls::crypto::ring::DEFAULT_CIPHER_SUITES.to_vec(),
        kx_groups: rustls::crypto::ring::DEFAULT_KX_GROUPS.to_vec(),
        signature_verification_algorithms: rustls::crypto::WebPkiSupportedAlgorithms {
            all: &[],
            mapping: &[],
        },
        secure_random,
        key_provider: &RingKeyProvider,
    })
}

/// Parses a PEM certificate chain and private key into a verified `rustls` [`CertifiedKey`].
pub fn load_certified_key_from_pem(
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<Arc<CertifiedKey>, Http3Error> {
    let cert_ders = parse_pem_blocks(cert_pem, "CERTIFICATE")?;
    if cert_ders.is_empty() {
        return Err(Http3Error::InvalidTls(
            "certificate PEM contains no CERTIFICATE blocks".to_owned(),
        ));
    }
    let certs: Vec<CertificateDer<'static>> =
        cert_ders.into_iter().map(CertificateDer::from).collect();
    let key_der = parse_private_key_der(key_pem)?;
    let signing_key = rustls::crypto::ring::sign::any_supported_type(&key_der)
        .map_err(|e| Http3Error::InvalidTls(format!("failed loading private key: {e}")))?;
    let ck = CertifiedKey::new(certs, signing_key);
    ck.keys_match()
        .map_err(|_| Http3Error::InvalidTls("private key does not match certificate".to_owned()))?;
    Ok(Arc::new(ck))
}

// ============================================================================
// HTTP/3 Backend Handler Abstraction + Loopback HTTP/1.1 Forwarder
// ============================================================================

/// Authenticated QUIC/HTTP3 peer & mTLS metadata verified on the local HTTP/1.1 loopback (`NGN-AUDIT-001`).
#[derive(Debug, Clone)]
pub struct VerifiedH3LoopbackMeta {
    pub peer_addr: SocketAddr,
    pub server_port: u16,
    pub sni: Option<String>,
    pub verify_client_policy: String,
    pub client_verify: String,
    pub handshake_ca_fingerprint: Option<[u8; 32]>,
    pub client_s_dn: String,
    pub client_i_dn: String,
    pub client_serial: String,
    pub client_fingerprint: String,
}

/// Verified per-connection mTLS state extracted from the QUIC TLS 1.3 handshake (`NGN-AUDIT-001`).
#[derive(Debug, Clone)]
pub struct Http3MtlsMeta {
    pub verify_client_policy: String,
    pub client_verify: String,
    pub handshake_ca_fingerprint: Option<[u8; 32]>,
    pub client_s_dn: String,
    pub client_i_dn: String,
    pub client_serial: String,
    pub client_fingerprint: String,
}

impl Default for Http3MtlsMeta {
    fn default() -> Self {
        Self {
            verify_client_policy: "off".to_owned(),
            client_verify: "NONE".to_owned(),
            handshake_ca_fingerprint: None,
            client_s_dn: String::new(),
            client_i_dn: String::new(),
            client_serial: String::new(),
            client_fingerprint: String::new(),
        }
    }
}

fn h3_loopback_secret() -> &'static [u8; 32] {
    static SECRET: OnceLock<[u8; 32]> = OnceLock::new();
    SECRET.get_or_init(|| {
        let mut key = [0_u8; 32];
        #[cfg(feature = "tls-openssl")]
        if openssl::rand::rand_bytes(&mut key).is_ok() {
            return key;
        }
        if server_crypto_provider()
            .secure_random
            .fill(&mut key)
            .is_ok()
        {
            return key;
        }
        #[cfg(unix)]
        {
            use std::io::Read as _;
            if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
                let _ = f.read_exact(&mut key);
            }
        }
        key
    })
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn append_len_prefixed(mac: &mut Hmac<Sha256>, bytes: &[u8]) {
    let len_u32 = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    mac.update(&len_u32.to_be_bytes());
    mac.update(bytes);
}

struct H3LoopbackMacFields<'a> {
    peer: &'a str,
    port: &'a str,
    sni: &'a str,
    vpol: &'a str,
    cver: &'a str,
    cafp: &'a str,
    msdn_b64: &'a str,
    midn_b64: &'a str,
    mser: &'a str,
    mfp: &'a str,
    ts: &'a str,
}

fn compute_h3_loopback_mac(fields: &H3LoopbackMacFields<'_>) -> Option<[u8; 32]> {
    let mut mac = Hmac::<Sha256>::new_from_slice(h3_loopback_secret()).ok()?;
    for field in [
        fields.peer,
        fields.port,
        fields.sni,
        fields.vpol,
        fields.cver,
        fields.cafp,
        fields.msdn_b64,
        fields.midn_b64,
        fields.mser,
        fields.mfp,
        fields.ts,
    ] {
        append_len_prefixed(&mut mac, field.as_bytes());
    }
    Some(mac.finalize().into_bytes().into())
}

/// Verifies signed HTTP/3 loopback metadata headers (`x-nginora-h3-*`) and unconditionally
/// strips all `x-nginora-h3-*` headers from `headers` regardless of outcome (`NGN-AUDIT-001`).
pub fn verify_and_strip_h3_loopback_headers(
    headers: &mut pingora_http::RequestHeader,
    socket_peer_ip: IpAddr,
) -> Option<VerifiedH3LoopbackMeta> {
    let mut vals: AHashMap<String, String> = AHashMap::new();
    let mut duplicate = false;
    let mut keys_to_remove = Vec::new();

    for (k, v) in headers.headers.iter() {
        let lower = k.as_str().to_ascii_lowercase();
        if lower.starts_with(H3_LOOPBACK_HEADER_PREFIX) {
            keys_to_remove.push(k.clone());
            if let Ok(s) = v.to_str() {
                if vals.insert(lower, s.trim().to_owned()).is_some() {
                    duplicate = true;
                }
            } else {
                duplicate = true;
            }
        }
    }

    for k in keys_to_remove {
        headers.remove_header(&k);
    }

    if duplicate || vals.is_empty() || !socket_peer_ip.is_loopback() {
        return None;
    }

    let peer_str = vals.get("x-nginora-h3-peer")?;
    let port_str = vals.get("x-nginora-h3-port")?;
    let sni_str = vals.get("x-nginora-h3-sni")?;
    let vpol_str = vals.get("x-nginora-h3-vpol")?;
    let cver_str = vals.get("x-nginora-h3-cver")?;
    let cafp_str = vals.get("x-nginora-h3-cafp")?;
    let msdn_b64 = vals.get("x-nginora-h3-msdn")?;
    let midn_b64 = vals.get("x-nginora-h3-midn")?;
    let mser_str = vals.get("x-nginora-h3-mser")?;
    let mfp_str = vals.get("x-nginora-h3-mfp")?;
    let ts_str = vals.get("x-nginora-h3-ts")?;
    let sig_hex = vals.get("x-nginora-h3-sig")?;

    let ts_val: u64 = ts_str.parse().ok()?;
    if ts_val.abs_diff(current_unix_secs()) > MAX_H3_LOOPBACK_SKEW_SECS {
        return None;
    }

    let sig_bytes = hex::decode(sig_hex).ok()?;
    if sig_bytes.len() != 32 {
        return None;
    }
    let expected = compute_h3_loopback_mac(&H3LoopbackMacFields {
        peer: peer_str,
        port: port_str,
        sni: sni_str,
        vpol: vpol_str,
        cver: cver_str,
        cafp: cafp_str,
        msdn_b64,
        midn_b64,
        mser: mser_str,
        mfp: mfp_str,
        ts: ts_str,
    })?;
    if !bool::from(expected.as_slice().ct_eq(sig_bytes.as_slice())) {
        return None;
    }

    let peer_addr: SocketAddr = peer_str.parse().ok()?;
    let server_port: u16 = port_str.parse().ok()?;
    let sni = (!sni_str.is_empty()).then(|| sni_str.clone());
    let handshake_ca_fingerprint = if cafp_str.is_empty() {
        None
    } else {
        let raw = hex::decode(cafp_str).ok()?;
        let arr: [u8; 32] = raw.try_into().ok()?;
        Some(arr)
    };
    let sdn_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(msdn_b64.as_bytes())
        .ok()?;
    let idn_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(midn_b64.as_bytes())
        .ok()?;
    let client_s_dn = String::from_utf8(sdn_bytes).ok()?;
    let client_i_dn = String::from_utf8(idn_bytes).ok()?;

    Some(VerifiedH3LoopbackMeta {
        peer_addr,
        server_port,
        sni,
        verify_client_policy: vpol_str.clone(),
        client_verify: cver_str.clone(),
        handshake_ca_fingerprint,
        client_s_dn,
        client_i_dn,
        client_serial: mser_str.clone(),
        client_fingerprint: mfp_str.clone(),
    })
}

fn format_x509_name_rfc2253_h3(name: &x509_parser::x509::X509Name<'_>) -> String {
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

fn format_raw_serial_hex_h3(raw: &[u8]) -> String {
    let trimmed: Vec<u8> = raw.iter().copied().skip_while(|&b| b == 0).collect();
    if trimmed.is_empty() {
        "00".to_owned()
    } else {
        hex::encode_upper(trimmed)
    }
}

fn extract_peer_x509_meta_der_h3(peer_der: &[u8]) -> (String, String, String) {
    let Ok((_, cert)) = x509_parser::parse_x509_certificate(peer_der) else {
        return (String::new(), String::new(), String::new());
    };
    (
        format_x509_name_rfc2253_h3(cert.subject()),
        format_x509_name_rfc2253_h3(cert.issuer()),
        format_raw_serial_hex_h3(cert.raw_serial()),
    )
}

/// Decoded HTTP/3 request passed to [`Http3BackendHandler`].
#[derive(Debug, Clone)]
pub struct Http3Request {
    /// HTTP method (`GET`, `POST`, etc.).
    pub method: Method,
    /// Request target URI (`path?query`).
    pub uri: Uri,
    /// Normalized lowercase HTTP headers (excluding pseudo-headers).
    pub headers: HeaderMap,
    /// Full request payload bytes.
    pub body: Bytes,
    /// Remote QUIC client socket address.
    pub peer_addr: SocketAddr,
    /// Local QUIC listener port.
    pub server_port: u16,
    /// Optional TLS SNI hostname from the QUIC handshake.
    pub server_name: Option<String>,
    /// Verified QUIC/TLS mTLS metadata from the handshake.
    pub mtls_meta: Http3MtlsMeta,
}

/// HTTP/3 response returned by [`Http3BackendHandler`].
#[derive(Debug, Clone)]
pub struct Http3Response {
    /// HTTP status code.
    pub status: StatusCode,
    /// Response headers (hop-by-hop headers are stripped before QPACK encoding).
    pub headers: HeaderMap,
    /// Response body bytes.
    pub body: Bytes,
}

impl Http3Response {
    /// Constructs a plain text error response.
    #[must_use]
    pub fn text(status: StatusCode, body: impl Into<Bytes>) -> Self {
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        Self {
            status,
            headers,
            body: body.into(),
        }
    }
}

/// Async handler bridging HTTP/3 streams to Nginora's local HTTP pipeline or test backends.
#[async_trait]
pub trait Http3BackendHandler: Send + Sync {
    /// Executes a single decoded HTTP/3 request and returns the HTTP response.
    async fn handle(&self, req: Http3Request) -> Http3Response;
}

/// Default [`Http3BackendHandler`] forwarding HTTP/3 requests over local HTTP/1.1 loopback to a
/// Nginora HTTP or HTTPS listener socket.
#[derive(Debug, Clone)]
pub struct LoopbackHttp1Backend {
    target_addr: SocketAddr,
    io_timeout: Duration,
    max_response_bytes: usize,
    use_tls: bool,
}

impl LoopbackHttp1Backend {
    /// Creates a loopback forwarder targeting `target_addr`.
    #[must_use]
    pub fn new(target_addr: SocketAddr) -> Self {
        Self {
            target_addr,
            io_timeout: Duration::from_secs(30),
            max_response_bytes: DEFAULT_H3_MAX_BODY_BYTES,
            use_tls: false,
        }
    }

    /// Sets the connect/read timeout for the local loopback HTTP/1.1 hop.
    #[must_use]
    pub fn with_timeout(mut self, io_timeout: Duration) -> Self {
        self.io_timeout = io_timeout;
        self
    }

    /// Enables or disables TLS encryption on the local loopback HTTP/1.1 hop (`NGN-AUDIT-001`).
    #[must_use]
    pub fn with_tls(mut self, use_tls: bool) -> Self {
        self.use_tls = use_tls;
        self
    }
}

#[async_trait]
impl Http3BackendHandler for LoopbackHttp1Backend {
    async fn handle(&self, req: Http3Request) -> Http3Response {
        match forward_over_http1_loopback(
            self.target_addr,
            &req,
            self.io_timeout,
            self.max_response_bytes,
            self.use_tls,
        )
        .await
        {
            Ok(resp) => resp,
            Err(err) => {
                debug!(target = %self.target_addr, error = %err, "HTTP/3 loopback backend error");
                Http3Response::text(StatusCode::BAD_GATEWAY, "502 Bad Gateway")
            }
        }
    }
}

fn is_hop_by_hop_header(name: &str) -> bool {
    matches!(
        name,
        "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade" | "te"
    )
}

#[derive(Debug)]
struct LoopbackTlsVerifier;

impl rustls::client::danger::ServerCertVerifier for LoopbackTlsVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        verify_tls12_sig_dispatch(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        verify_tls13_sig_dispatch(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        supported_sig_schemes_dispatch()
    }
}

fn loopback_tls_client_config() -> Result<Arc<rustls::ClientConfig>, Http3Error> {
    static CFG: OnceLock<Result<Arc<rustls::ClientConfig>, String>> = OnceLock::new();
    let res = CFG.get_or_init(|| {
        let builder = rustls::ClientConfig::builder_with_provider(server_crypto_provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS loopback client protocol config failed: {e}"))?;
        let mut cfg = builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(LoopbackTlsVerifier))
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Arc::new(cfg))
    });
    res.clone().map_err(Http3Error::Backend)
}

struct TokioNonBlockingTcp<'a>(&'a TcpStream);

impl io::Read for TokioNonBlockingTcp<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.try_read(buf)
    }
}

impl io::Write for TokioNonBlockingTcp<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.try_write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

async fn flush_rustls_writes(
    stream: &TcpStream,
    conn: &mut rustls::ClientConnection,
) -> Result<(), Http3Error> {
    while conn.wants_write() {
        match conn.write_tls(&mut TokioNonBlockingTcp(stream)) {
            Ok(0) => {
                return Err(Http3Error::Backend("TLS loopback write EOF".to_owned()));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                stream.writable().await?;
            }
            Err(e) => return Err(Http3Error::Io(e)),
        }
    }
    Ok(())
}

async fn exchange_over_tls_loopback(
    stream: TcpStream,
    target_addr: SocketAddr,
    sni_hint: Option<&str>,
    wire: &[u8],
    max_response_bytes: usize,
) -> Result<Vec<u8>, Http3Error> {
    let sni_owned: ServerName<'static> = sni_hint
        .filter(|s| !s.is_empty())
        .and_then(|s| ServerName::try_from(s).ok().map(|sn| sn.to_owned()))
        .unwrap_or_else(|| ServerName::IpAddress(target_addr.ip().into()));

    let mut tls = rustls::ClientConnection::new(loopback_tls_client_config()?, sni_owned)
        .map_err(|e| Http3Error::Backend(format!("TLS loopback init failed: {e}")))?;

    while tls.is_handshaking() {
        flush_rustls_writes(&stream, &mut tls).await?;
        if tls.is_handshaking() && tls.wants_read() {
            match tls.read_tls(&mut TokioNonBlockingTcp(&stream)) {
                Ok(0) => {
                    return Err(Http3Error::Backend(
                        "TLS loopback EOF during handshake".to_owned(),
                    ));
                }
                Ok(_) => {
                    tls.process_new_packets().map_err(|e| {
                        Http3Error::Backend(format!("TLS loopback handshake failed: {e}"))
                    })?;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    stream.readable().await?;
                }
                Err(e) => return Err(Http3Error::Io(e)),
            }
        }
    }

    let mut written = 0_usize;
    while written < wire.len() {
        let slice = wire.get(written..).unwrap_or(&[]);
        let n = io::Write::write(&mut tls.writer(), slice)?;
        written = written.saturating_add(n);
        flush_rustls_writes(&stream, &mut tls).await?;
    }
    flush_rustls_writes(&stream, &mut tls).await?;

    let mut raw = Vec::new();
    let mut buf = [0_u8; 8192];
    loop {
        flush_rustls_writes(&stream, &mut tls).await?;
        match io::Read::read(&mut tls.reader(), &mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if raw.len().saturating_add(n) > max_response_bytes.saturating_add(65_536) {
                    return Err(Http3Error::Backend(
                        "loopback HTTP/1.1 response exceeded size limit".to_owned(),
                    ));
                }
                if let Some(chunk) = buf.get(..n) {
                    raw.extend_from_slice(chunk);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                match tls.read_tls(&mut TokioNonBlockingTcp(&stream)) {
                    Ok(0) => break,
                    Ok(_) => {
                        tls.process_new_packets().map_err(|err| {
                            Http3Error::Backend(format!("TLS loopback decode failed: {err}"))
                        })?;
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        stream.readable().await?;
                    }
                    Err(err) => return Err(Http3Error::Io(err)),
                }
            }
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(Http3Error::Io(e)),
        }
    }
    Ok(raw)
}

async fn forward_over_http1_loopback(
    target_addr: SocketAddr,
    req: &Http3Request,
    io_timeout: Duration,
    max_response_bytes: usize,
    use_tls: bool,
) -> Result<Http3Response, Http3Error> {
    let mut stream = tokio::time::timeout(io_timeout, TcpStream::connect(target_addr))
        .await
        .map_err(|_| Http3Error::Backend("loopback connect timeout".to_owned()))??;
    let _ = stream.set_nodelay(true);

    let path_and_query = req
        .uri
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    let mut wire = Vec::with_capacity(768 + req.body.len());
    let head = format!("{} {} HTTP/1.1\r\n", req.method.as_str(), path_and_query);
    wire.extend_from_slice(head.as_bytes());

    let mut has_host = false;
    let mut has_content_length = false;
    let mut has_xfp = false;
    for (name, value) in &req.headers {
        let lower = name.as_str();
        if is_hop_by_hop_header(lower) || lower.starts_with(H3_LOOPBACK_HEADER_PREFIX) {
            continue;
        }
        if lower == "host" {
            has_host = true;
        } else if lower == "content-length" {
            has_content_length = true;
        } else if lower == "x-forwarded-proto" {
            has_xfp = true;
        }
        wire.extend_from_slice(lower.as_bytes());
        wire.extend_from_slice(b": ");
        wire.extend_from_slice(value.as_bytes());
        wire.extend_from_slice(b"\r\n");
    }

    if !has_host {
        let host_val = req
            .server_name
            .as_deref()
            .filter(|s| !s.is_empty())
            .map_or_else(|| target_addr.to_string(), ToOwned::to_owned);
        wire.extend_from_slice(format!("host: {host_val}\r\n").as_bytes());
    }
    if !has_xfp {
        wire.extend_from_slice(b"x-forwarded-proto: https\r\n");
    }
    if !has_content_length && !req.body.is_empty() {
        wire.extend_from_slice(format!("content-length: {}\r\n", req.body.len()).as_bytes());
    }

    // Attach HMAC-signed internal QUIC/HTTP3 peer & mTLS envelope (`NGN-AUDIT-001`).
    let peer_str = req.peer_addr.to_string();
    let port_str = req.server_port.to_string();
    let sni_str = req.server_name.as_deref().unwrap_or("");
    let vpol_str = if req.mtls_meta.verify_client_policy.is_empty() {
        "off"
    } else {
        req.mtls_meta.verify_client_policy.as_str()
    };
    let cver_str = if req.mtls_meta.client_verify.is_empty() {
        "NONE"
    } else {
        req.mtls_meta.client_verify.as_str()
    };
    let cafp_str = req
        .mtls_meta
        .handshake_ca_fingerprint
        .map(hex::encode)
        .unwrap_or_default();
    let msdn_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(req.mtls_meta.client_s_dn.as_bytes());
    let midn_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(req.mtls_meta.client_i_dn.as_bytes());
    let mser_str = req.mtls_meta.client_serial.as_str();
    let mfp_str = req.mtls_meta.client_fingerprint.as_str();
    let ts_str = current_unix_secs().to_string();
    if let Some(sig) = compute_h3_loopback_mac(&H3LoopbackMacFields {
        peer: &peer_str,
        port: &port_str,
        sni: sni_str,
        vpol: vpol_str,
        cver: cver_str,
        cafp: &cafp_str,
        msdn_b64: &msdn_b64,
        midn_b64: &midn_b64,
        mser: mser_str,
        mfp: mfp_str,
        ts: &ts_str,
    }) {
        let sig_hex = hex::encode(sig);
        for (k, v) in [
            ("x-nginora-h3-peer", peer_str.as_str()),
            ("x-nginora-h3-port", port_str.as_str()),
            ("x-nginora-h3-sni", sni_str),
            ("x-nginora-h3-vpol", vpol_str),
            ("x-nginora-h3-cver", cver_str),
            ("x-nginora-h3-cafp", cafp_str.as_str()),
            ("x-nginora-h3-msdn", msdn_b64.as_str()),
            ("x-nginora-h3-midn", midn_b64.as_str()),
            ("x-nginora-h3-mser", mser_str),
            ("x-nginora-h3-mfp", mfp_str),
            ("x-nginora-h3-ts", ts_str.as_str()),
            ("x-nginora-h3-sig", sig_hex.as_str()),
        ] {
            wire.extend_from_slice(k.as_bytes());
            wire.extend_from_slice(b": ");
            wire.extend_from_slice(v.as_bytes());
            wire.extend_from_slice(b"\r\n");
        }
    }

    wire.extend_from_slice(b"connection: close\r\n\r\n");
    wire.extend_from_slice(&req.body);

    let raw = if use_tls {
        tokio::time::timeout(
            io_timeout,
            exchange_over_tls_loopback(
                stream,
                target_addr,
                req.server_name.as_deref(),
                &wire,
                max_response_bytes,
            ),
        )
        .await
        .map_err(|_| Http3Error::Backend("TLS loopback I/O timeout".to_owned()))??
    } else {
        tokio::time::timeout(io_timeout, stream.write_all(&wire))
            .await
            .map_err(|_| Http3Error::Backend("loopback write timeout".to_owned()))??;

        let mut plain_raw = Vec::new();
        let mut buf = [0_u8; 8192];
        loop {
            let n = tokio::time::timeout(io_timeout, stream.read(&mut buf))
                .await
                .map_err(|_| Http3Error::Backend("loopback read timeout".to_owned()))??;
            if n == 0 {
                break;
            }
            if plain_raw.len().saturating_add(n) > max_response_bytes.saturating_add(65_536) {
                return Err(Http3Error::Backend(
                    "loopback HTTP/1.1 response exceeded size limit".to_owned(),
                ));
            }
            if let Some(chunk) = buf.get(..n) {
                plain_raw.extend_from_slice(chunk);
            }
        }
        plain_raw
    };

    parse_http1_response(&raw, req.method == Method::HEAD, max_response_bytes)
}

fn find_header_terminator(raw: &[u8]) -> Option<usize> {
    raw.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_http1_response(
    raw: &[u8],
    is_head: bool,
    max_body_bytes: usize,
) -> Result<Http3Response, Http3Error> {
    let hdr_end = find_header_terminator(raw)
        .ok_or_else(|| Http3Error::Backend("malformed HTTP/1.1 response headers".to_owned()))?;
    let head_bytes = raw
        .get(..hdr_end)
        .ok_or_else(|| Http3Error::Backend("truncated HTTP/1.1 response headers".to_owned()))?;
    let body_raw = raw.get(hdr_end + 4..).unwrap_or(&[]);

    let head_str = std::str::from_utf8(head_bytes)
        .map_err(|_| Http3Error::Backend("non-UTF-8 HTTP/1.1 status/headers".to_owned()))?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| Http3Error::Backend("empty HTTP/1.1 status line".to_owned()))?;
    let mut status_parts = status_line.split_whitespace();
    let proto = status_parts
        .next()
        .ok_or_else(|| Http3Error::Backend("missing HTTP/1.1 protocol version".to_owned()))?;
    if !matches!(proto, "HTTP/1.0" | "HTTP/1.1") {
        return Err(Http3Error::Backend(
            "unsupported HTTP response version".to_owned(),
        ));
    }
    let code_str = status_parts
        .next()
        .ok_or_else(|| Http3Error::Backend("missing HTTP/1.1 status code".to_owned()))?;
    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Http3Error::Backend(
            "malformed HTTP/1.1 status code".to_owned(),
        ));
    }
    let code: u16 = code_str
        .parse()
        .map_err(|_| Http3Error::Backend(format!("invalid HTTP/1.1 status '{code_str}'")))?;
    let status = StatusCode::from_u16(code)
        .map_err(|_| Http3Error::Backend(format!("out-of-range HTTP/1.1 status '{code}'")))?;

    let mut headers = HeaderMap::new();
    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name_raw, val_raw)) = line.split_once(':') else {
            return Err(Http3Error::Backend(
                "malformed HTTP/1.1 response header".to_owned(),
            ));
        };
        if name_raw.is_empty()
            || !name_raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        {
            return Err(Http3Error::Backend(
                "invalid HTTP/1.1 response header name".to_owned(),
            ));
        }
        let lower_name = name_raw.to_ascii_lowercase();
        let val_trimmed = val_raw.trim_matches([' ', '\t']);
        if val_trimmed
            .bytes()
            .any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
        {
            return Err(Http3Error::Backend(
                "invalid HTTP/1.1 response header value".to_owned(),
            ));
        }
        if lower_name == "transfer-encoding" {
            if is_chunked || !val_trimmed.eq_ignore_ascii_case("chunked") {
                return Err(Http3Error::Backend(
                    "unsupported or duplicate HTTP/1.1 Transfer-Encoding".to_owned(),
                ));
            }
            is_chunked = true;
            continue;
        }
        if lower_name == "content-length" {
            if val_trimmed.is_empty() || !val_trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Http3Error::Backend(
                    "invalid HTTP/1.1 Content-Length".to_owned(),
                ));
            }
            let parsed = val_trimmed
                .parse::<usize>()
                .map_err(|_| Http3Error::Backend("invalid HTTP/1.1 Content-Length".to_owned()))?;
            if content_length.is_some() {
                return Err(Http3Error::Backend(
                    "duplicate HTTP/1.1 Content-Length headers".to_owned(),
                ));
            }
            content_length = Some(parsed);
        }
        if is_hop_by_hop_header(&lower_name) {
            continue;
        }
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(lower_name.as_bytes()),
            HeaderValue::from_str(val_trimmed),
        ) {
            headers.append(hn, hv);
        }
    }

    if is_chunked && content_length.is_some() {
        return Err(Http3Error::Backend(
            "conflicting HTTP/1.1 response framing".to_owned(),
        ));
    }

    let body = if is_head || status == StatusCode::NO_CONTENT || status == StatusCode::NOT_MODIFIED
    {
        Bytes::new()
    } else if is_chunked {
        decode_http1_chunked(body_raw, max_body_bytes)?
    } else if let Some(len) = content_length {
        if len > max_body_bytes || body_raw.len() != len {
            return Err(Http3Error::Backend(
                "HTTP/1.1 response body length mismatch or limit exceeded".to_owned(),
            ));
        }
        Bytes::copy_from_slice(body_raw)
    } else {
        if body_raw.len() > max_body_bytes {
            return Err(Http3Error::Backend(
                "HTTP/1.1 response body exceeded size limit".to_owned(),
            ));
        }
        Bytes::copy_from_slice(body_raw)
    };

    Ok(Http3Response {
        status,
        headers,
        body,
    })
}

fn decode_http1_chunked(mut input: &[u8], max_body_bytes: usize) -> Result<Bytes, Http3Error> {
    let mut out = BytesMut::new();
    let mut saw_terminator = false;
    while let Some(crlf) = input.windows(2).position(|w| w == b"\r\n") {
        let size_line = input
            .get(..crlf)
            .and_then(|s| std::str::from_utf8(s).ok())
            .ok_or_else(|| Http3Error::Backend("invalid chunked size line".to_owned()))?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| Http3Error::Backend(format!("invalid chunk size '{hex_part}'")))?;
        input = input
            .get(crlf + 2..)
            .ok_or_else(|| Http3Error::Backend("truncated chunked line".to_owned()))?;
        if chunk_len == 0 {
            let trailer_end = if input.starts_with(b"\r\n") {
                Some(2)
            } else {
                find_header_terminator(input).map(|end| end + 4)
            };
            let Some(trailer_end) = trailer_end else {
                return Err(Http3Error::Backend(
                    "malformed chunked trailer terminator".to_owned(),
                ));
            };
            if input.get(trailer_end..) != Some(&[][..]) {
                return Err(Http3Error::Backend(
                    "bytes after chunked response terminator".to_owned(),
                ));
            }
            if trailer_end > 2 {
                let trailers = input.get(..trailer_end - 4).unwrap_or_default();
                let Ok(trailers) = std::str::from_utf8(trailers) else {
                    return Err(Http3Error::Backend("invalid chunked trailers".to_owned()));
                };
                for line in trailers.split("\r\n") {
                    let Some((name, value)) = line.split_once(':') else {
                        return Err(Http3Error::Backend("malformed chunked trailer".to_owned()));
                    };
                    if name.is_empty()
                        || !name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
                        || value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
                    {
                        return Err(Http3Error::Backend("invalid chunked trailer".to_owned()));
                    }
                }
            }
            saw_terminator = true;
            break;
        }
        if out.len().saturating_add(chunk_len) > max_body_bytes {
            return Err(Http3Error::Backend(
                "chunked body exceeded max size".to_owned(),
            ));
        }
        let chunk = input
            .get(..chunk_len)
            .ok_or_else(|| Http3Error::Backend("truncated chunk payload".to_owned()))?;
        if input.get(chunk_len..chunk_len + 2) != Some(b"\r\n") {
            return Err(Http3Error::Backend(
                "missing CRLF after chunk payload".to_owned(),
            ));
        }
        out.extend_from_slice(chunk);
        input = input.get(chunk_len + 2..).unwrap_or(&[]);
    }
    if !saw_terminator {
        return Err(Http3Error::Backend(
            "truncated chunked HTTP/1.1 body (missing 0\\r\\n\\r\\n)".to_owned(),
        ));
    }
    Ok(out.freeze())
}

// ============================================================================
// QUIC Variable-Length Integers (RFC 9000 §16) & HTTP/3 Frames (RFC 9114)
// ============================================================================

/// Encodes a 62-bit QUIC variable-length integer into `out`.
pub fn encode_varint(val: u64, out: &mut Vec<u8>) -> Result<(), Http3Error> {
    if val < 64 {
        out.push(u8::try_from(val).unwrap_or(0));
    } else if val < 16_384 {
        let v = u16::try_from(val).unwrap_or(0) | 0x4000;
        out.extend_from_slice(&v.to_be_bytes());
    } else if val < 1_073_741_824 {
        let v = u32::try_from(val).unwrap_or(0) | 0x8000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    } else if val < 4_611_686_018_427_387_904 {
        let v = val | 0xc000_0000_0000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        return Err(Http3Error::Frame(
            "varint exceeds 62-bit QUIC range".to_owned(),
        ));
    }
    Ok(())
}

/// Decodes a QUIC variable-length integer from `buf`, returning `Ok(Some((value, bytes_consumed)))`,
/// `Ok(None)` if `buf` needs more bytes, or `Err` if malformed.
pub fn decode_varint(buf: &[u8]) -> Result<Option<(u64, usize)>, Http3Error> {
    let Some(&first) = buf.first() else {
        return Ok(None);
    };
    let len = 1_usize << (first >> 6);
    let Some(bytes) = buf.get(..len) else {
        return Ok(None);
    };
    let mut val = u64::from(first & 0x3f);
    for &b in bytes.get(1..).unwrap_or(&[]) {
        val = (val << 8) | u64::from(b);
    }
    Ok(Some((val, len)))
}

fn encode_h3_frame(frame_type: u64, payload: &[u8]) -> Result<Vec<u8>, Http3Error> {
    let mut out = Vec::with_capacity(16 + payload.len());
    encode_varint(frame_type, &mut out)?;
    encode_varint(u64::try_from(payload.len()).unwrap_or(u64::MAX), &mut out)?;
    out.extend_from_slice(payload);
    Ok(out)
}

fn encode_settings_frame(max_field_section_size: u64) -> Result<Vec<u8>, Http3Error> {
    let mut payload = Vec::with_capacity(24);
    encode_varint(H3_SETTING_QPACK_MAX_TABLE_CAPACITY, &mut payload)?;
    encode_varint(0, &mut payload)?;
    encode_varint(H3_SETTING_MAX_FIELD_SECTION_SIZE, &mut payload)?;
    encode_varint(max_field_section_size, &mut payload)?;
    encode_varint(H3_SETTING_QPACK_BLOCKED_STREAMS, &mut payload)?;
    encode_varint(0, &mut payload)?;
    encode_h3_frame(H3_FRAME_SETTINGS, &payload)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FrameTry {
    NeedMore,
    Frame {
        frame_type: u64,
        header_len: usize,
        payload_len: usize,
    },
}

fn try_peek_h3_frame(buf: &[u8]) -> Result<FrameTry, Http3Error> {
    let Some((frame_type, type_len)) = decode_varint(buf)? else {
        return Ok(FrameTry::NeedMore);
    };
    let after_type = buf.get(type_len..).unwrap_or(&[]);
    let Some((payload_len_u64, len_bytes)) = decode_varint(after_type)? else {
        return Ok(FrameTry::NeedMore);
    };
    let payload_len = usize::try_from(payload_len_u64)
        .map_err(|_| Http3Error::Frame("HTTP/3 frame length exceeds usize".to_owned()))?;
    let header_len = type_len.saturating_add(len_bytes);
    if buf.len() < header_len.saturating_add(payload_len) {
        return Ok(FrameTry::NeedMore);
    }
    Ok(FrameTry::Frame {
        frame_type,
        header_len,
        payload_len,
    })
}

const fn is_forbidden_h2_frame(frame_type: u64) -> bool {
    matches!(frame_type, 0x02 | 0x06 | 0x08 | 0x09)
}

// ============================================================================
// RFC 9204 QPACK Static Table (99 entries) + RFC 7541 Huffman Codec
// ============================================================================

const QPACK_STATIC_TABLE: [(&str, &str); 99] = [
    (":authority", ""),
    (":path", "/"),
    ("age", "0"),
    ("content-disposition", ""),
    ("content-length", "0"),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("referer", ""),
    ("set-cookie", ""),
    (":method", "CONNECT"),
    (":method", "DELETE"),
    (":method", "GET"),
    (":method", "HEAD"),
    (":method", "OPTIONS"),
    (":method", "POST"),
    (":method", "PUT"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "103"),
    (":status", "200"),
    (":status", "304"),
    (":status", "404"),
    (":status", "503"),
    ("accept", "*/*"),
    ("accept", "application/dns-message"),
    ("accept-encoding", "gzip, deflate, br"),
    ("accept-ranges", "bytes"),
    ("access-control-allow-headers", "cache-control"),
    ("access-control-allow-headers", "content-type"),
    ("access-control-allow-origin", "*"),
    ("cache-control", "max-age=0"),
    ("cache-control", "max-age=2592000"),
    ("cache-control", "max-age=604800"),
    ("cache-control", "no-cache"),
    ("cache-control", "no-store"),
    ("cache-control", "public, max-age=31536000"),
    ("content-encoding", "br"),
    ("content-encoding", "gzip"),
    ("content-type", "application/dns-message"),
    ("content-type", "application/javascript"),
    ("content-type", "application/json"),
    ("content-type", "application/x-www-form-urlencoded"),
    ("content-type", "image/gif"),
    ("content-type", "image/jpeg"),
    ("content-type", "image/png"),
    ("content-type", "text/css"),
    ("content-type", "text/html; charset=utf-8"),
    ("content-type", "text/plain"),
    ("content-type", "text/plain; charset=utf-8"),
    ("range", "bytes=0-"),
    ("strict-transport-security", "max-age=31536000"),
    (
        "strict-transport-security",
        "max-age=31536000; includesubdomains",
    ),
    (
        "strict-transport-security",
        "max-age=31536000; includesubdomains; preload",
    ),
    ("vary", "accept-encoding"),
    ("vary", "origin"),
    ("x-content-type-options", "nosniff"),
    ("x-xss-protection", "1; mode=block"),
    (":status", "100"),
    (":status", "204"),
    (":status", "206"),
    (":status", "302"),
    (":status", "400"),
    (":status", "403"),
    (":status", "421"),
    (":status", "425"),
    (":status", "500"),
    ("accept-language", ""),
    ("access-control-allow-credentials", "FALSE"),
    ("access-control-allow-credentials", "TRUE"),
    ("access-control-allow-headers", "*"),
    ("access-control-allow-methods", "get"),
    ("access-control-allow-methods", "get, post, options"),
    ("access-control-allow-methods", "options"),
    ("access-control-expose-headers", "content-length"),
    ("access-control-request-headers", "content-type"),
    ("access-control-request-method", "get"),
    ("access-control-request-method", "post"),
    ("alt-svc", "clear"),
    ("authorization", ""),
    (
        "content-security-policy",
        "script-src 'none'; object-src 'none'; base-uri 'none'",
    ),
    ("early-data", "1"),
    ("expect-ct", ""),
    ("forwarded", ""),
    ("if-range", ""),
    ("origin", ""),
    ("purpose", "prefetch"),
    ("server", ""),
    ("timing-allow-origin", "*"),
    ("upgrade-insecure-requests", "1"),
    ("user-agent", ""),
    ("x-forwarded-for", ""),
    ("x-frame-options", "deny"),
    ("x-frame-options", "sameorigin"),
];

const HUFFMAN_CODES: [u32; 256] = [
    0x1ff8, 0x7fffd8, 0xfffffe2, 0xfffffe3, 0xfffffe4, 0xfffffe5, 0xfffffe6, 0xfffffe7, 0xfffffe8,
    0xffffea, 0x3ffffffc, 0xfffffe9, 0xfffffea, 0x3ffffffd, 0xfffffeb, 0xfffffec, 0xfffffed,
    0xfffffee, 0xfffffef, 0xffffff0, 0xffffff1, 0xffffff2, 0x3ffffffe, 0xffffff3, 0xffffff4,
    0xffffff5, 0xffffff6, 0xffffff7, 0xffffff8, 0xffffff9, 0xffffffa, 0xffffffb, 0x14, 0x3f8,
    0x3f9, 0xffa, 0x1ff9, 0x15, 0xf8, 0x7fa, 0x3fa, 0x3fb, 0xf9, 0x7fb, 0xfa, 0x16, 0x17, 0x18,
    0x0, 0x1, 0x2, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x5c, 0xfb, 0x7ffc, 0x20, 0xffb,
    0x3fc, 0x1ffa, 0x21, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
    0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0xfc, 0x73, 0xfd, 0x1ffb, 0x7fff0,
    0x1ffc, 0x3ffc, 0x22, 0x7ffd, 0x3, 0x23, 0x4, 0x24, 0x5, 0x25, 0x26, 0x27, 0x6, 0x74, 0x75,
    0x28, 0x29, 0x2a, 0x7, 0x2b, 0x76, 0x2c, 0x8, 0x9, 0x2d, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7ffe,
    0x7fc, 0x3ffd, 0x1ffd, 0xffffffc, 0xfffe6, 0x3fffd2, 0xfffe7, 0xfffe8, 0x3fffd3, 0x3fffd4,
    0x3fffd5, 0x7fffd9, 0x3fffd6, 0x7fffda, 0x7fffdb, 0x7fffdc, 0x7fffdd, 0x7fffde, 0xffffeb,
    0x7fffdf, 0xffffec, 0xffffed, 0x3fffd7, 0x7fffe0, 0xffffee, 0x7fffe1, 0x7fffe2, 0x7fffe3,
    0x7fffe4, 0x1fffdc, 0x3fffd8, 0x7fffe5, 0x3fffd9, 0x7fffe6, 0x7fffe7, 0xffffef, 0x3fffda,
    0x1fffdd, 0xfffe9, 0x3fffdb, 0x3fffdc, 0x7fffe8, 0x7fffe9, 0x1fffde, 0x7fffea, 0x3fffdd,
    0x3fffde, 0xfffff0, 0x1fffdf, 0x3fffdf, 0x7fffeb, 0x7fffec, 0x1fffe0, 0x1fffe1, 0x3fffe0,
    0x1fffe2, 0x7fffed, 0x3fffe1, 0x7fffee, 0x7fffef, 0xfffea, 0x3fffe2, 0x3fffe3, 0x3fffe4,
    0x7ffff0, 0x3fffe5, 0x3fffe6, 0x7ffff1, 0x3ffffe0, 0x3ffffe1, 0xfffeb, 0x7fff1, 0x3fffe7,
    0x7ffff2, 0x3fffe8, 0x1ffffec, 0x3ffffe2, 0x3ffffe3, 0x3ffffe4, 0x7ffffde, 0x7ffffdf,
    0x3ffffe5, 0xfffff1, 0x1ffffed, 0x7fff2, 0x1fffe3, 0x3ffffe6, 0x7ffffe0, 0x7ffffe1, 0x3ffffe7,
    0x7ffffe2, 0xfffff2, 0x1fffe4, 0x1fffe5, 0x3ffffe8, 0x3ffffe9, 0xffffffd, 0x7ffffe3, 0x7ffffe4,
    0x7ffffe5, 0xfffec, 0xfffff3, 0xfffed, 0x1fffe6, 0x3fffe9, 0x1fffe7, 0x1fffe8, 0x7ffff3,
    0x3fffea, 0x3fffeb, 0x1ffffee, 0x1ffffef, 0xfffff4, 0xfffff5, 0x3ffffea, 0x7ffff4, 0x3ffffeb,
    0x7ffffe6, 0x3ffffec, 0x3ffffed, 0x7ffffe7, 0x7ffffe8, 0x7ffffe9, 0x7ffffea, 0x7ffffeb,
    0xffffffe, 0x7ffffec, 0x7ffffed, 0x7ffffee, 0x7ffffef, 0x7fffff0, 0x3ffffee,
];

const HUFFMAN_LENGTHS: [u8; 256] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5,
    5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6,
    6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22,
    23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22,
    21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20,
    22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19,
    21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22,
    22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
];

#[derive(Clone, Copy, Default)]
struct HuffNode {
    children: [u16; 2],
    symbol: Option<u16>,
}

static HUFFMAN_TRIE: OnceLock<Vec<HuffNode>> = OnceLock::new();

fn huffman_trie() -> &'static [HuffNode] {
    HUFFMAN_TRIE.get_or_init(|| {
        let mut nodes = vec![HuffNode::default()];
        for (sym, (&code, &len)) in HUFFMAN_CODES.iter().zip(HUFFMAN_LENGTHS.iter()).enumerate() {
            let mut cur = 0_usize;
            for bit_pos in (0..len).rev() {
                let bit = usize::from(((code >> bit_pos) & 1) as u8);
                let next = nodes.get(cur).map_or(0, |n| {
                    usize::from(n.children.get(bit).copied().unwrap_or(0))
                });
                if next == 0 {
                    let new_idx = nodes.len();
                    nodes.push(HuffNode::default());
                    if let Some(node) = nodes.get_mut(cur)
                        && let Some(slot) = node.children.get_mut(bit)
                    {
                        *slot = u16::try_from(new_idx).unwrap_or(0);
                    }
                    cur = new_idx;
                } else {
                    cur = next;
                }
            }
            if let Some(node) = nodes.get_mut(cur) {
                node.symbol = Some(u16::try_from(sym).unwrap_or(0));
            }
        }
        // Insert EOS (symbol 256, 30 bits of all 1s)
        let mut cur = 0_usize;
        for _ in 0..30 {
            let next = nodes
                .get(cur)
                .map_or(0, |n| usize::from(n.children.get(1).copied().unwrap_or(0)));
            if next == 0 {
                let new_idx = nodes.len();
                nodes.push(HuffNode::default());
                if let Some(node) = nodes.get_mut(cur)
                    && let Some(slot) = node.children.get_mut(1)
                {
                    *slot = u16::try_from(new_idx).unwrap_or(0);
                }
                cur = new_idx;
            } else {
                cur = next;
            }
        }
        if let Some(node) = nodes.get_mut(cur) {
            node.symbol = Some(256);
        }
        nodes
    })
}

fn huffman_encode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut acc: u64 = 0;
    let mut bits_in_acc: u8 = 0;

    for &b in input {
        let idx = usize::from(b);
        let code = u64::from(HUFFMAN_CODES.get(idx).copied().unwrap_or(0));
        let len = HUFFMAN_LENGTHS.get(idx).copied().unwrap_or(8);
        acc = (acc << len) | code;
        bits_in_acc = bits_in_acc.saturating_add(len);
        while bits_in_acc >= 8 {
            bits_in_acc -= 8;
            out.push(((acc >> bits_in_acc) & 0xff) as u8);
        }
    }
    if bits_in_acc > 0 {
        let pad = 8 - bits_in_acc;
        let last = ((acc << pad) | ((1_u64 << pad) - 1)) & 0xff;
        out.push(last as u8);
    }
    out
}

fn huffman_decode(input: &[u8]) -> Result<Vec<u8>, Http3Error> {
    let trie = huffman_trie();
    let mut out = Vec::with_capacity(input.len().saturating_mul(2));
    let mut cur = 0_usize;
    let mut bits_since_leaf = 0_u8;
    let mut all_ones_since_leaf = true;

    for &byte in input {
        for shift in (0..8).rev() {
            let bit = usize::from((byte >> shift) & 1);
            bits_since_leaf = bits_since_leaf.saturating_add(1);
            if bit == 0 {
                all_ones_since_leaf = false;
            }
            let node = trie
                .get(cur)
                .ok_or_else(|| Http3Error::Qpack("invalid Huffman trie state".to_owned()))?;
            let next = usize::from(node.children.get(bit).copied().unwrap_or(0));
            if next == 0 {
                return Err(Http3Error::Qpack("invalid Huffman bit sequence".to_owned()));
            }
            cur = next;
            let next_node = trie
                .get(cur)
                .ok_or_else(|| Http3Error::Qpack("invalid Huffman trie state".to_owned()))?;
            if let Some(sym) = next_node.symbol {
                if sym == 256 {
                    return Err(Http3Error::Qpack(
                        "unexpected Huffman EOS symbol".to_owned(),
                    ));
                }
                out.push(u8::try_from(sym).unwrap_or(0));
                cur = 0;
                bits_since_leaf = 0;
                all_ones_since_leaf = true;
            }
        }
    }

    if bits_since_leaf > 7 || !all_ones_since_leaf {
        return Err(Http3Error::Qpack(
            "invalid Huffman trailing padding".to_owned(),
        ));
    }
    Ok(out)
}

fn encode_prefixed_int(prefix_bits: u8, prefix_mask: u8, mut val: u64, out: &mut Vec<u8>) {
    let max_prefix = (1_u64 << prefix_bits) - 1;
    if val < max_prefix {
        out.push(prefix_mask | (val as u8));
        return;
    }
    out.push(prefix_mask | (max_prefix as u8));
    val -= max_prefix;
    while val >= 128 {
        out.push(((val & 0x7f) as u8) | 0x80);
        val >>= 7;
    }
    out.push(val as u8);
}

fn decode_prefixed_int(buf: &[u8], prefix_bits: u8) -> Result<(u64, usize), Http3Error> {
    let &first = buf
        .first()
        .ok_or_else(|| Http3Error::Qpack("truncated prefixed integer".to_owned()))?;
    let mask = ((1_u16 << prefix_bits) - 1) as u8;
    let initial = u64::from(first & mask);
    if initial < u64::from(mask) {
        return Ok((initial, 1));
    }

    let mut val = initial;
    let mut shift = 0_u32;
    for (idx, &b) in buf.get(1..).unwrap_or(&[]).iter().enumerate() {
        let low = u64::from(b & 0x7f);
        let shifted = low
            .checked_shl(shift)
            .ok_or_else(|| Http3Error::Qpack("prefixed integer overflow".to_owned()))?;
        val = val
            .checked_add(shifted)
            .ok_or_else(|| Http3Error::Qpack("prefixed integer overflow".to_owned()))?;
        if (b & 0x80) == 0 {
            return Ok((val, idx + 2));
        }
        shift = shift.saturating_add(7);
        if shift > 56 {
            return Err(Http3Error::Qpack("prefixed integer exceeds u64".to_owned()));
        }
    }
    Err(Http3Error::Qpack(
        "unterminated prefixed integer".to_owned(),
    ))
}

fn encode_qpack_string(bytes: &[u8], prefix_bits: u8, prefix_mask: u8, out: &mut Vec<u8>) {
    let huff = huffman_encode(bytes);
    if huff.len() < bytes.len() {
        let h_bit = 1_u8 << prefix_bits;
        encode_prefixed_int(prefix_bits, prefix_mask | h_bit, huff.len() as u64, out);
        out.extend_from_slice(&huff);
    } else {
        encode_prefixed_int(prefix_bits, prefix_mask, bytes.len() as u64, out);
        out.extend_from_slice(bytes);
    }
}

fn decode_qpack_string(buf: &[u8], prefix_bits: u8) -> Result<(Vec<u8>, usize), Http3Error> {
    let &first = buf
        .first()
        .ok_or_else(|| Http3Error::Qpack("truncated QPACK string".to_owned()))?;
    let huffman = (first & (1_u8 << prefix_bits)) != 0;
    let (len_u64, int_len) = decode_prefixed_int(buf, prefix_bits)?;
    let len = usize::try_from(len_u64)
        .map_err(|_| Http3Error::Qpack("QPACK string length overflow".to_owned()))?;
    let end = int_len
        .checked_add(len)
        .ok_or_else(|| Http3Error::Qpack("QPACK string offset overflow".to_owned()))?;
    let raw = buf
        .get(int_len..end)
        .ok_or_else(|| Http3Error::Qpack("truncated QPACK string payload".to_owned()))?;
    if huffman {
        Ok((huffman_decode(raw)?, end))
    } else {
        Ok((raw.to_vec(), end))
    }
}

fn find_static_exact(name: &str, value: &str) -> Option<usize> {
    QPACK_STATIC_TABLE
        .iter()
        .position(|&(n, v)| n == name && v == value)
}

fn find_static_name(name: &str) -> Option<usize> {
    QPACK_STATIC_TABLE.iter().position(|&(n, _)| n == name)
}

/// Encodes HTTP headers into a QPACK Header Block with `Required Insert Count = 0` (static-only).
pub fn qpack_encode_headers(headers: &[(&str, &str)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    // Required Insert Count = 0 (8-bit prefix), Sign = 0, Delta Base = 0 (7-bit prefix)
    out.push(0x00);
    out.push(0x00);

    for &(name, value) in headers {
        let lower_name = name.to_ascii_lowercase();
        if let Some(idx) = find_static_exact(&lower_name, value) {
            // Indexed Field Line: 1 T=1 Index(6+)
            encode_prefixed_int(6, 0xc0, idx as u64, &mut out);
        } else if let Some(name_idx) = find_static_name(&lower_name) {
            // Literal Field Line with Name Reference: 01 N=0 T=1 NameIdx(4+)
            encode_prefixed_int(4, 0x50, name_idx as u64, &mut out);
            encode_qpack_string(value.as_bytes(), 7, 0x00, &mut out);
        } else {
            // Literal Field Line with Literal Name: 001 N=0 H NameLen(3+)
            encode_qpack_string(lower_name.as_bytes(), 3, 0x20, &mut out);
            encode_qpack_string(value.as_bytes(), 7, 0x00, &mut out);
        }
    }
    out
}

/// Decodes a QPACK Header Block assuming `QPACK_MAX_TABLE_CAPACITY = 0` (static table + literals)
/// with default `SETTINGS_MAX_FIELD_SECTION_SIZE` and header count limits (`NGN-AUDIT-018`).
pub fn qpack_decode_headers(block: &[u8]) -> Result<Vec<(String, String)>, Http3Error> {
    qpack_decode_headers_with_limits(
        block,
        DEFAULT_H3_MAX_FIELD_SECTION_SIZE,
        MAX_H3_HEADER_COUNT,
    )
}

/// Decodes a QPACK Header Block enforcing explicit field-section size and header count limits (`NGN-AUDIT-018`).
pub fn qpack_decode_headers_with_limits(
    block: &[u8],
    max_field_section_bytes: u64,
    max_header_count: usize,
) -> Result<Vec<(String, String)>, Http3Error> {
    let (req_insert_count, ric_len) = decode_prefixed_int(block, 8)?;
    if req_insert_count != 0 {
        return Err(Http3Error::Qpack(
            "non-zero QPACK Required Insert Count rejected when dynamic table capacity is 0"
                .to_owned(),
        ));
    }
    let after_ric = block
        .get(ric_len..)
        .ok_or_else(|| Http3Error::Qpack("truncated QPACK delta base".to_owned()))?;
    let (_delta_base, db_len) = decode_prefixed_int(after_ric, 7)?;
    let mut rest = after_ric.get(db_len..).unwrap_or(&[]);

    let mut headers = Vec::new();
    let mut field_section_bytes = 0_u64;
    while let Some(&first) = rest.first() {
        if headers.len() >= max_header_count {
            return Err(Http3Error::Qpack(
                "HTTP/3 header count exceeded limit".to_owned(),
            ));
        }
        let (name, value, next_rest) = if (first & 0x80) != 0 {
            // Indexed Field Line: 1 T Index(6+)
            let is_static = (first & 0x40) != 0;
            if !is_static {
                return Err(Http3Error::Qpack(
                    "dynamic table indexed field line rejected".to_owned(),
                ));
            }
            let (idx_u64, consumed) = decode_prefixed_int(rest, 6)?;
            let idx = usize::try_from(idx_u64)
                .map_err(|_| Http3Error::Qpack("static table index overflow".to_owned()))?;
            let &(name, value) = QPACK_STATIC_TABLE
                .get(idx)
                .ok_or_else(|| Http3Error::Qpack(format!("invalid static table index {idx}")))?;
            (
                name.to_owned(),
                value.to_owned(),
                rest.get(consumed..).unwrap_or(&[]),
            )
        } else if (first & 0xc0) == 0x40 {
            // Literal Field Line with Name Reference: 01 N T NameIdx(4+)
            let is_static = (first & 0x10) != 0;
            if !is_static {
                return Err(Http3Error::Qpack(
                    "dynamic table name reference rejected".to_owned(),
                ));
            }
            let (name_idx_u64, idx_len) = decode_prefixed_int(rest, 4)?;
            let name_idx = usize::try_from(name_idx_u64)
                .map_err(|_| Http3Error::Qpack("static name index overflow".to_owned()))?;
            let &(name, _) = QPACK_STATIC_TABLE.get(name_idx).ok_or_else(|| {
                Http3Error::Qpack(format!("invalid static table name index {name_idx}"))
            })?;
            let after_idx = rest.get(idx_len..).unwrap_or(&[]);
            let (val_bytes, val_len) = decode_qpack_string(after_idx, 7)?;
            let value = String::from_utf8(val_bytes)
                .map_err(|_| Http3Error::Qpack("non-UTF-8 header value".to_owned()))?;
            (
                name.to_owned(),
                value,
                after_idx.get(val_len..).unwrap_or(&[]),
            )
        } else if (first & 0xe0) == 0x20 {
            // Literal Field Line with Literal Name: 001 N H NameLen(3+)
            let (name_bytes, name_len) = decode_qpack_string(rest, 3)?;
            let name = String::from_utf8(name_bytes)
                .map_err(|_| Http3Error::Qpack("non-UTF-8 header name".to_owned()))?;
            let after_name = rest.get(name_len..).unwrap_or(&[]);
            let (val_bytes, val_len) = decode_qpack_string(after_name, 7)?;
            let value = String::from_utf8(val_bytes)
                .map_err(|_| Http3Error::Qpack("non-UTF-8 header value".to_owned()))?;
            (name, value, after_name.get(val_len..).unwrap_or(&[]))
        } else {
            // Post-base indexed (0001...) or post-base literal name ref (0000...)
            return Err(Http3Error::Qpack(
                "post-base QPACK reference rejected with dynamic table capacity 0".to_owned(),
            ));
        };
        let entry_cost = (name.len() as u64)
            .saturating_add(value.len() as u64)
            .saturating_add(32);
        field_section_bytes = field_section_bytes.saturating_add(entry_cost);
        if field_section_bytes > max_field_section_bytes {
            return Err(Http3Error::Qpack(
                "QPACK decoded field section exceeded SETTINGS_MAX_FIELD_SECTION_SIZE".to_owned(),
            ));
        }
        headers.push((name, value));
        rest = next_rest;
    }
    Ok(headers)
}

// ============================================================================
// HTTP/3 Service & QUIC Connection / Stream Loop
// ============================================================================

#[derive(Debug)]
struct BoundQuicListener {
    endpoint: quinn::Endpoint,
    local_addr: SocketAddr,
}

#[derive(Clone)]
struct H3Admission {
    max_body_bytes: usize,
    active_requests: Arc<Semaphore>,
    active_connections: Arc<Semaphore>,
}

/// Pingora [`Service`] serving HTTP/3 over QUIC (`quinn` + `rustls`, ALPN `h3`).
pub struct Http3Service {
    name: String,
    listen_addrs: Vec<SocketAddr>,
    cert_store: Arc<ArcSwap<Http3CertStore>>,
    backend: Arc<dyn Http3BackendHandler>,
    max_field_section_size: u64,
    max_body_bytes: usize,
    prebound: Vec<BoundQuicListener>,
}

impl std::fmt::Debug for Http3Service {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Http3Service")
            .field("name", &self.name)
            .field("listen_addrs", &self.listen_addrs)
            .finish()
    }
}

impl Http3Service {
    /// Creates a new [`Http3Service`] listening on `listen_addrs` with hot-reloadable `cert_store`.
    #[must_use]
    pub fn new(
        listen_addrs: Vec<SocketAddr>,
        cert_store: Arc<ArcSwap<Http3CertStore>>,
        backend: Arc<dyn Http3BackendHandler>,
    ) -> Self {
        Self {
            name: "Nginora HTTP/3".to_owned(),
            listen_addrs,
            cert_store,
            backend,
            max_field_section_size: DEFAULT_H3_MAX_FIELD_SECTION_SIZE,
            max_body_bytes: DEFAULT_H3_MAX_BODY_BYTES,
            prebound: Vec::new(),
        }
    }

    /// Builds an [`Http3Service`] from [`NginoraConfig`] if any server defines a `quic` listener.
    pub fn from_nginora_config(
        cfg: &NginoraConfig,
        backend: Arc<dyn Http3BackendHandler>,
    ) -> Result<Option<Self>, Http3Error> {
        let mut addrs = Vec::new();
        for srv in &cfg.http.servers {
            for l in &srv.listens {
                if l.quic {
                    let parsed: SocketAddr = l.addr.parse().map_err(|e| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("invalid QUIC listen address '{}': {e}", l.addr),
                        )
                    })?;
                    if !addrs.contains(&parsed) {
                        addrs.push(parsed);
                    }
                }
            }
        }
        if addrs.is_empty() {
            return Ok(None);
        }
        let store = Http3CertStore::from_nginora_config(cfg)?;
        Ok(Some(Self::new(
            addrs,
            Arc::new(ArcSwap::from_pointee(store)),
            backend,
        )))
    }

    /// Atomically hot-reloads the QUIC TLS certificate store (`ArcSwap`).
    pub fn reload_certs(&self, next: Http3CertStore) {
        self.cert_store.store(Arc::new(next));
    }

    /// Configures maximum HTTP/3 request body size per stream, capped by the 128 MiB aggregate
    /// body-buffer budget so concurrent streams remain bounded.
    #[must_use]
    pub fn with_max_body_bytes(mut self, max_body_bytes: usize) -> Self {
        self.max_body_bytes = max_body_bytes.clamp(1, MAX_H3_BUFFERED_BODY_BYTES);
        self
    }

    fn build_quinn_server_config(&self) -> Result<quinn::ServerConfig, Http3Error> {
        let provider = server_crypto_provider();
        let client_verifier = Arc::new(Http3ClientCertVerifier(Arc::clone(&self.cert_store)));
        let mut tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| Http3Error::InvalidTls(format!("TLS 1.3 config failed: {e}")))?
            .with_client_cert_verifier(client_verifier)
            .with_cert_resolver(Arc::new(Http3CertResolver(Arc::clone(&self.cert_store))));
        tls_cfg.alpn_protocols = vec![H3_ALPN.to_vec()];
        tls_cfg.max_early_data_size = 0;

        let quic_crypto = QuicServerConfig::try_from(tls_cfg)
            .map_err(|e| Http3Error::InvalidTls(format!("QUIC crypto init failed: {e}")))?;
        let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
        let mut transport = quinn::TransportConfig::default();
        transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(
            u32::try_from(MAX_H3_CONCURRENT_REQUESTS).unwrap_or(16),
        ));
        transport
            .max_concurrent_uni_streams(quinn::VarInt::from_u32(MAX_H3_UNI_STREAMS_PER_CONNECTION));
        transport.keep_alive_interval(Some(Duration::from_secs(15)));
        server_cfg.transport_config(Arc::new(transport));
        Ok(server_cfg)
    }

    /// Pre-binds all UDP QUIC endpoints immediately so ephemeral ports (`127.0.0.1:0`) can be
    /// inspected before [`Service::start_service`] runs.
    pub fn bind_endpoints(&mut self) -> Result<(), Http3Error> {
        if !self.prebound.is_empty() {
            return Ok(());
        }
        let server_cfg = self.build_quinn_server_config()?;
        let mut bound = Vec::with_capacity(self.listen_addrs.len());
        for &addr in &self.listen_addrs {
            let std_sock = std::net::UdpSocket::bind(addr)?;
            let local_addr = std_sock.local_addr()?;
            let endpoint = quinn::Endpoint::new(
                quinn::EndpointConfig::default(),
                Some(server_cfg.clone()),
                std_sock,
                Arc::new(quinn::TokioRuntime),
            )?;
            bound.push(BoundQuicListener {
                endpoint,
                local_addr,
            });
        }
        self.prebound = bound;
        Ok(())
    }

    /// Returns the local UDP socket addresses of pre-bound QUIC endpoints.
    #[must_use]
    pub fn bound_socket_addrs(&self) -> Vec<SocketAddr> {
        self.prebound.iter().map(|b| b.local_addr).collect()
    }
}

#[async_trait]
impl Service for Http3Service {
    async fn start_service(
        &mut self,
        #[cfg(unix)] _fds: Option<ListenFds>,
        mut shutdown: ShutdownWatch,
        _listeners_per_fd: usize,
    ) {
        if self.prebound.is_empty()
            && let Err(err) = self.bind_endpoints()
        {
            warn!(error = %err, "failed to bind HTTP/3 QUIC endpoints");
            return;
        }

        let endpoints = std::mem::take(&mut self.prebound);
        let mut handles = Vec::with_capacity(endpoints.len());
        let (max_body_bytes, max_concurrent_requests) = h3_request_limits(self.max_body_bytes);
        let admission = H3Admission {
            max_body_bytes,
            active_requests: Arc::new(Semaphore::new(max_concurrent_requests)),
            active_connections: Arc::new(Semaphore::new(MAX_H3_ACTIVE_CONNECTIONS)),
        };

        for bound in endpoints {
            let backend = Arc::clone(&self.backend);
            let cert_store = Arc::clone(&self.cert_store);
            let max_field_section_size = self.max_field_section_size;
            let sd = shutdown.clone();
            handles.push(tokio::spawn(run_quic_endpoint(
                bound.endpoint,
                bound.local_addr,
                cert_store,
                backend,
                max_field_section_size,
                admission.clone(),
                sd,
            )));
        }

        let _ = shutdown.changed().await;
        for handle in handles {
            let _ = handle.await;
        }
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn listen_addresses(&self) -> Option<Vec<String>> {
        let addrs: Vec<String> = self.listen_addrs.iter().map(ToString::to_string).collect();
        (!addrs.is_empty()).then_some(addrs)
    }
}

async fn run_quic_endpoint(
    endpoint: quinn::Endpoint,
    local_addr: SocketAddr,
    cert_store: Arc<ArcSwap<Http3CertStore>>,
    backend: Arc<dyn Http3BackendHandler>,
    max_field_section_size: u64,
    admission: H3Admission,
    mut shutdown: ShutdownWatch,
) {
    let server_port = local_addr.port();
    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            _ = shutdown.changed() => break,
            incoming_opt = endpoint.accept() => {
                let Some(incoming) = incoming_opt else {
                    break;
                };
                let backend_c = Arc::clone(&backend);
                let store_c = Arc::clone(&cert_store);
                let connection_permit = match admission.active_connections.clone().try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => {
                        incoming.refuse();
                        continue;
                    }
                };
                let admission_c = admission.clone();
                let sd = shutdown.clone();
                tokio::spawn(async move {
                    let _connection_permit = connection_permit;
                    match incoming.await {
                        Ok(conn) => {
                            handle_h3_connection(
                                conn,
                                server_port,
                                store_c,
                                backend_c,
                                max_field_section_size,
                                admission_c,
                                sd,
                            )
                            .await;
                        }
                        Err(err) => {
                            debug!(listener = %local_addr, error = %err, "QUIC handshake failed");
                        }
                    }
                });
            }
        }
    }
    endpoint.close(quinn::VarInt::from_u32(H3_NO_ERROR), b"server shutdown");
    endpoint.wait_idle().await;
}

async fn handle_h3_connection(
    conn: quinn::Connection,
    server_port: u16,
    cert_store: Arc<ArcSwap<Http3CertStore>>,
    backend: Arc<dyn Http3BackendHandler>,
    max_field_section_size: u64,
    admission: H3Admission,
    mut shutdown: ShutdownWatch,
) {
    let peer_addr = conn.remote_address();
    let server_name = conn
        .handshake_data()
        .and_then(|d| d.downcast::<HandshakeData>().ok())
        .and_then(|hs| hs.server_name);

    let (verify_client_policy, handshake_ca_fingerprint, ca_verifier) = {
        let store = cert_store.load();
        store.resolve_mtls_policy(server_name.as_deref())
    };
    let peer_certs = conn
        .peer_identity()
        .and_then(|id| id.downcast::<Vec<CertificateDer<'static>>>().ok());
    let (client_verify, client_s_dn, client_i_dn, client_serial, client_fingerprint) =
        if let Some(ref certs) = peer_certs
            && let Some(end_entity) = certs.first()
        {
            let mut sha1_h = Sha1::new();
            Sha1Digest::update(&mut sha1_h, end_entity.as_ref());
            let fp = hex::encode(Sha1Digest::finalize(sha1_h));
            let (s_dn, i_dn, serial) = extract_peer_x509_meta_der_h3(end_entity.as_ref());
            let status = if verify_client_policy.eq_ignore_ascii_case("off") {
                "NONE".to_owned()
            } else if let Some(ref v) = ca_verifier {
                let inters = certs.get(1..).unwrap_or(&[]);
                match v.verify_client_cert(end_entity, inters, UnixTime::now()) {
                    Ok(_) => "SUCCESS".to_owned(),
                    Err(e) => format!("FAILED:{e}"),
                }
            } else {
                "FAILED:no CA configured".to_owned()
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

    if (verify_client_policy.eq_ignore_ascii_case("on") && client_verify != "SUCCESS")
        || (verify_client_policy.eq_ignore_ascii_case("optional")
            && client_verify.starts_with("FAILED:"))
    {
        conn.close(
            quinn::VarInt::from_u32(H3_GENERAL_PROTOCOL_ERROR),
            b"client certificate verification failed",
        );
        return;
    }

    let mtls_meta = Http3MtlsMeta {
        verify_client_policy,
        client_verify,
        handshake_ca_fingerprint,
        client_s_dn,
        client_i_dn,
        client_serial,
        client_fingerprint,
    };

    // Open server HTTP/3 control stream (RFC 9114 §6.2.1) and keep it alive for connection lifetime.
    let mut ctrl_send = match conn.open_uni().await {
        Ok(s) => s,
        Err(err) => {
            debug!(peer = %peer_addr, error = %err, "failed opening HTTP/3 control stream");
            return;
        }
    };
    let mut ctrl_init = Vec::with_capacity(32);
    if encode_varint(H3_UNI_CONTROL, &mut ctrl_init).is_err() {
        return;
    }
    let Ok(settings_frame) = encode_settings_frame(max_field_section_size) else {
        return;
    };
    ctrl_init.extend_from_slice(&settings_frame);
    if ctrl_send.write_all(&ctrl_init).await.is_err() {
        return;
    }

    // Accept client unidirectional streams (control, QPACK encoder/decoder, GREASE).
    let seen_control = Arc::new(AtomicBool::new(false));
    let uni_conn = conn.clone();
    let uni_seen_control = Arc::clone(&seen_control);
    let uni_task = tokio::spawn(async move {
        while let Ok(recv) = uni_conn.accept_uni().await {
            let c = uni_conn.clone();
            let sc = Arc::clone(&uni_seen_control);
            tokio::spawn(handle_client_uni_stream(c, recv, sc));
        }
    });

    // Accept HTTP/3 bidirectional request streams.
    loop {
        if *shutdown.borrow() {
            conn.close(quinn::VarInt::from_u32(H3_NO_ERROR), b"shutdown");
            break;
        }
        tokio::select! {
            _ = shutdown.changed() => {
                conn.close(quinn::VarInt::from_u32(H3_NO_ERROR), b"shutdown");
                break;
            }
            bi = conn.accept_bi() => {
                match bi {
                    Ok((send, recv)) => {
                        let request_permit = match admission.active_requests.clone().try_acquire_owned() {
                            Ok(permit) => permit,
                            Err(_) => {
                                let code = quinn::VarInt::from_u32(H3_EXCESSIVE_LOAD);
                                let mut send = send;
                                let mut recv = recv;
                                let _ = send.reset(code);
                                let _ = recv.stop(code);
                                continue;
                            }
                        };
                        let b = Arc::clone(&backend);
                        let sni = server_name.clone();
                        let mtls = mtls_meta.clone();
                        let stream_ctx = H3StreamCtx {
                            peer_addr,
                            server_port,
                            server_name: sni,
                            mtls_meta: mtls,
                            max_field_section_size,
                            max_body_bytes: admission.max_body_bytes,
                        };
                        tokio::spawn(handle_h3_request_stream(
                            send,
                            recv,
                            stream_ctx,
                            b,
                            request_permit,
                        ));
                    }
                    Err(_) => break,
                }
            }
        }
    }

    drop(ctrl_send);
    uni_task.abort();
}

async fn handle_client_uni_stream(
    conn: quinn::Connection,
    mut recv: quinn::RecvStream,
    seen_control: Arc<AtomicBool>,
) {
    let mut buf = BytesMut::with_capacity(256);
    let stream_type = loop {
        if !buf.is_empty() {
            match decode_varint(&buf) {
                Ok(Some((ty, used))) => {
                    let _ = buf.split_to(used);
                    break ty;
                }
                Ok(None) => {}
                Err(_) => {
                    conn.close(
                        quinn::VarInt::from_u32(H3_GENERAL_PROTOCOL_ERROR),
                        b"bad uni stream",
                    );
                    return;
                }
            }
        }
        let mut tmp = [0_u8; 64];
        match recv.read(&mut tmp).await {
            Ok(Some(n)) => {
                if buf.len().saturating_add(n) > MAX_H3_CONTROL_BUF_BYTES {
                    conn.close(
                        quinn::VarInt::from_u32(H3_EXCESSIVE_LOAD),
                        b"uni stream header exceeded buffer limit",
                    );
                    return;
                }
                if let Some(slice) = tmp.get(..n) {
                    buf.extend_from_slice(slice);
                }
            }
            Ok(None) | Err(_) => return,
        }
    };

    match stream_type {
        H3_UNI_CONTROL => {
            if seen_control.swap(true, Ordering::AcqRel) {
                conn.close(
                    quinn::VarInt::from_u32(H3_STREAM_CREATION_ERROR),
                    b"duplicate client control stream",
                );
                return;
            }
            let mut seen_settings = false;
            loop {
                while !buf.is_empty() {
                    match try_peek_h3_frame(&buf) {
                        Ok(FrameTry::NeedMore) => break,
                        Ok(FrameTry::Frame {
                            frame_type,
                            header_len,
                            payload_len,
                        }) => {
                            let _ = buf.split_to(header_len);
                            let payload = buf.split_to(payload_len);
                            if is_forbidden_h2_frame(frame_type) {
                                conn.close(
                                    quinn::VarInt::from_u32(H3_FRAME_UNEXPECTED),
                                    b"forbidden HTTP/2 frame",
                                );
                                return;
                            }
                            if !seen_settings {
                                if frame_type != H3_FRAME_SETTINGS {
                                    conn.close(
                                        quinn::VarInt::from_u32(H3_FRAME_UNEXPECTED),
                                        b"expected SETTINGS first",
                                    );
                                    return;
                                }
                                if validate_settings_payload(&payload).is_err() {
                                    conn.close(
                                        quinn::VarInt::from_u32(H3_SETTINGS_ERROR),
                                        b"invalid SETTINGS",
                                    );
                                    return;
                                }
                                seen_settings = true;
                            } else if frame_type == H3_FRAME_SETTINGS {
                                conn.close(
                                    quinn::VarInt::from_u32(H3_FRAME_UNEXPECTED),
                                    b"duplicate SETTINGS",
                                );
                                return;
                            } else if matches!(
                                frame_type,
                                H3_FRAME_DATA | H3_FRAME_HEADERS | H3_FRAME_PUSH_PROMISE
                            ) {
                                conn.close(
                                    quinn::VarInt::from_u32(H3_FRAME_UNEXPECTED),
                                    b"unexpected frame on control stream",
                                );
                                return;
                            } else {
                                let _ = matches!(
                                    frame_type,
                                    H3_FRAME_CANCEL_PUSH | H3_FRAME_GOAWAY | H3_FRAME_MAX_PUSH_ID
                                );
                            }
                        }
                        Err(_) => {
                            conn.close(
                                quinn::VarInt::from_u32(H3_FRAME_ERROR),
                                b"malformed control frame",
                            );
                            return;
                        }
                    }
                }

                let mut tmp = [0_u8; 512];
                match recv.read(&mut tmp).await {
                    Ok(Some(n)) => {
                        if buf.len().saturating_add(n) > MAX_H3_CONTROL_BUF_BYTES {
                            conn.close(
                                quinn::VarInt::from_u32(H3_EXCESSIVE_LOAD),
                                b"control stream buffer exceeded 64 KiB",
                            );
                            return;
                        }
                        if let Some(slice) = tmp.get(..n) {
                            buf.extend_from_slice(slice);
                        }
                    }
                    Ok(None) => {
                        // RFC 9114 §6.2.1: client closing control stream is H3_CLOSED_CRITICAL_STREAM.
                        conn.close(
                            quinn::VarInt::from_u32(H3_CLOSED_CRITICAL_STREAM),
                            b"client closed control stream",
                        );
                        return;
                    }
                    Err(_) => return,
                }
            }
        }
        H3_UNI_QPACK_ENCODER | H3_UNI_QPACK_DECODER => {
            let mut tmp = [0_u8; 256];
            while let Ok(Some(_)) = recv.read(&mut tmp).await {}
        }
        H3_UNI_PUSH => {
            conn.close(
                quinn::VarInt::from_u32(H3_STREAM_CREATION_ERROR),
                b"client push stream forbidden",
            );
        }
        _ => {
            // Unknown or GREASE unidirectional stream type: drain gracefully (RFC 9114 §6.2).
            let mut tmp = [0_u8; 256];
            while let Ok(Some(_)) = recv.read(&mut tmp).await {}
        }
    }
}

fn validate_settings_payload(mut payload: &[u8]) -> Result<(), Http3Error> {
    let mut seen = BTreeMap::new();
    while !payload.is_empty() {
        let Some((id, id_len)) = decode_varint(payload)? else {
            return Err(Http3Error::Frame("truncated SETTINGS id".to_owned()));
        };
        payload = payload.get(id_len..).unwrap_or(&[]);
        let Some((val, val_len)) = decode_varint(payload)? else {
            return Err(Http3Error::Frame("truncated SETTINGS value".to_owned()));
        };
        payload = payload.get(val_len..).unwrap_or(&[]);
        if seen.insert(id, val).is_some() {
            return Err(Http3Error::Frame(
                "duplicate SETTINGS identifier".to_owned(),
            ));
        }
    }
    Ok(())
}

struct H3StreamCtx {
    peer_addr: SocketAddr,
    server_port: u16,
    server_name: Option<String>,
    mtls_meta: Http3MtlsMeta,
    max_field_section_size: u64,
    max_body_bytes: usize,
}

async fn handle_h3_request_stream(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    stream_ctx: H3StreamCtx,
    backend: Arc<dyn Http3BackendHandler>,
    _request_permit: tokio::sync::OwnedSemaphorePermit,
) {
    let peer_addr = stream_ctx.peer_addr;
    let max_field_section_size = stream_ctx.max_field_section_size;
    let max_body_bytes = stream_ctx.max_body_bytes;
    let req = match read_h3_request(
        &mut recv,
        stream_ctx,
        max_field_section_size,
        max_body_bytes,
    )
    .await
    {
        Ok(r) => r,
        Err((code, msg)) => {
            debug!(peer = %peer_addr, code, error = %msg, "HTTP/3 request stream error");
            let _ = send.reset(quinn::VarInt::from_u32(code));
            return;
        }
    };

    let is_head = req.method == Method::HEAD;
    let resp = backend.handle(req).await;

    if let Err(err) = write_h3_response(&mut send, &resp, is_head).await {
        debug!(peer = %peer_addr, error = %err, "failed writing HTTP/3 response");
    }
}

async fn read_h3_request(
    recv: &mut quinn::RecvStream,
    stream_ctx: H3StreamCtx,
    max_field_section_size: u64,
    max_body_bytes: usize,
) -> Result<Http3Request, (u32, String)> {
    let mut buf = BytesMut::with_capacity(1024);
    let mut eof = false;
    let mut parsed_headers: Option<Vec<(String, String)>> = None;
    let mut body = BytesMut::new();
    let mut seen_trailers = false;

    loop {
        while !buf.is_empty() {
            let frame_try = try_peek_h3_frame(&buf).map_err(|e| (H3_FRAME_ERROR, e.to_string()))?;
            let FrameTry::Frame {
                frame_type,
                header_len,
                payload_len,
            } = frame_try
            else {
                break;
            };

            if is_forbidden_h2_frame(frame_type)
                || matches!(
                    frame_type,
                    H3_FRAME_SETTINGS
                        | H3_FRAME_CANCEL_PUSH
                        | H3_FRAME_GOAWAY
                        | H3_FRAME_MAX_PUSH_ID
                )
            {
                return Err((
                    H3_FRAME_UNEXPECTED,
                    format!("unexpected frame type {frame_type:#x} on request stream"),
                ));
            }

            if frame_type == H3_FRAME_HEADERS && (payload_len as u64) > max_field_section_size {
                return Err((
                    H3_EXCESSIVE_LOAD,
                    "HTTP/3 HEADERS payload exceeded max_field_section_size".to_owned(),
                ));
            }

            let _ = buf.split_to(header_len);
            let payload = buf.split_to(payload_len);

            match frame_type {
                H3_FRAME_HEADERS => {
                    if parsed_headers.is_none() {
                        let decoded = qpack_decode_headers_with_limits(
                            &payload,
                            max_field_section_size,
                            MAX_H3_HEADER_COUNT,
                        )
                        .map_err(|e| (H3_QPACK_DECOMPRESSION_FAILED, e.to_string()))?;
                        parsed_headers = Some(decoded);
                    } else if !seen_trailers {
                        let decoded_trailers = qpack_decode_headers_with_limits(
                            &payload,
                            max_field_section_size,
                            MAX_H3_HEADER_COUNT,
                        )
                        .map_err(|e| (H3_QPACK_DECOMPRESSION_FAILED, e.to_string()))?;
                        for (t_name, _) in &decoded_trailers {
                            if t_name.starts_with(':')
                                || t_name.bytes().any(|b| b.is_ascii_uppercase())
                            {
                                return Err((
                                    H3_MESSAGE_ERROR,
                                    "invalid HTTP/3 trailer header name".to_owned(),
                                ));
                            }
                        }
                        seen_trailers = true;
                    } else {
                        return Err((H3_FRAME_UNEXPECTED, "duplicate trailing HEADERS".to_owned()));
                    }
                }
                H3_FRAME_DATA => {
                    if parsed_headers.is_none() || seen_trailers {
                        return Err((
                            H3_FRAME_UNEXPECTED,
                            "DATA frame outside valid request body section".to_owned(),
                        ));
                    }
                    if body.len().saturating_add(payload.len()) > max_body_bytes {
                        return Err((
                            H3_EXCESSIVE_LOAD,
                            "HTTP/3 request body exceeded max_body_bytes".to_owned(),
                        ));
                    }
                    body.extend_from_slice(&payload);
                }
                _ => {
                    // Extension / GREASE frame: ignore per RFC 9114 §7.2.8.
                }
            }
        }

        if eof {
            if !buf.is_empty() {
                return Err((H3_FRAME_ERROR, "truncated trailing HTTP/3 frame".to_owned()));
            }
            break;
        }

        let mut tmp = [0_u8; 8192];
        match recv.read(&mut tmp).await {
            Ok(Some(n)) => {
                if buf.len().saturating_add(n) > max_body_bytes.saturating_add(128 * 1024) {
                    return Err((
                        H3_EXCESSIVE_LOAD,
                        "HTTP/3 stream buffer limit exceeded".to_owned(),
                    ));
                }
                if let Some(slice) = tmp.get(..n) {
                    buf.extend_from_slice(slice);
                }
            }
            Ok(None) => eof = true,
            Err(err) => {
                return Err((H3_GENERAL_PROTOCOL_ERROR, err.to_string()));
            }
        }
    }

    let raw_headers = parsed_headers.ok_or_else(|| {
        (
            H3_MESSAGE_ERROR,
            "request stream ended without HEADERS".to_owned(),
        )
    })?;
    build_http3_request(raw_headers, body.freeze(), stream_ctx)
        .map_err(|msg| (H3_MESSAGE_ERROR, msg))
}

fn build_http3_request(
    raw_headers: Vec<(String, String)>,
    body: Bytes,
    stream_ctx: H3StreamCtx,
) -> Result<Http3Request, String> {
    let mut method_str: Option<String> = None;
    let mut path_str: Option<String> = None;
    let mut scheme_str: Option<String> = None;
    let mut authority_str: Option<String> = None;
    let mut seen_regular = false;
    let mut host_values: Vec<String> = Vec::new();
    let mut cl_values: Vec<String> = Vec::new();
    let mut headers = HeaderMap::new();

    for (name, value) in raw_headers {
        if name.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(format!("uppercase HTTP/3 field name '{name}' rejected"));
        }
        if let Some(pseudo) = name.strip_prefix(':') {
            if seen_regular {
                return Err("pseudo-header appeared after regular header".to_owned());
            }
            match pseudo {
                "method" => {
                    if method_str.is_some() {
                        return Err("duplicate :method".to_owned());
                    }
                    method_str = Some(value);
                }
                "path" => {
                    if path_str.is_some() {
                        return Err("duplicate :path".to_owned());
                    }
                    path_str = Some(value);
                }
                "scheme" => {
                    if scheme_str.is_some() {
                        return Err("duplicate :scheme".to_owned());
                    }
                    scheme_str = Some(value);
                }
                "authority" => {
                    if authority_str.is_some() {
                        return Err("duplicate :authority".to_owned());
                    }
                    authority_str = Some(value);
                }
                other => return Err(format!("unsupported pseudo-header ':{other}'")),
            }
        } else {
            seen_regular = true;
            if is_hop_by_hop_header(name.as_str()) {
                return Err(format!("forbidden hop-by-hop header '{name}' in HTTP/3"));
            }
            let hn = HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| format!("invalid HTTP/3 header name '{name}'"))?;
            let hv = HeaderValue::from_str(&value)
                .map_err(|_| format!("invalid HTTP/3 header value for '{name}'"))?;
            if name == "host" {
                host_values.push(value.clone());
            } else if name == "content-length" {
                cl_values.push(value.clone());
            }
            headers.append(hn, hv);
        }
    }

    let method_raw = method_str.ok_or_else(|| "missing :method".to_owned())?;
    let method =
        Method::from_bytes(method_raw.as_bytes()).map_err(|_| "invalid :method".to_owned())?;

    if method != Method::CONNECT {
        let scheme = scheme_str.ok_or_else(|| "missing :scheme".to_owned())?;
        if scheme != "https" && scheme != "http" {
            return Err(format!("unsupported :scheme '{scheme}'"));
        }
        if path_str.as_deref().is_none_or(str::is_empty) {
            return Err("missing or empty :path".to_owned());
        }
    }

    if host_values.len() > 1 {
        return Err("duplicate Host header in HTTP/3 request".to_owned());
    }
    if let Some(ref auth) = authority_str {
        if auth.is_empty()
            || auth.contains('@')
            || auth
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
            || auth.parse::<http::uri::Authority>().is_err()
        {
            return Err("invalid :authority pseudo-header".to_owned());
        }
        if let Some(host_val) = host_values.first()
            && !host_val.eq_ignore_ascii_case(auth)
        {
            return Err("mismatched :authority and Host headers".to_owned());
        }
    }

    if !cl_values.is_empty() {
        if cl_values.len() > 1 {
            return Err("duplicate content-length header in HTTP/3 request".to_owned());
        }
        if let Some(cl_raw) = cl_values.first() {
            let trimmed = cl_raw.trim();
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err("invalid content-length header".to_owned());
            }
            let declared_len: u64 = trimmed
                .parse()
                .map_err(|_| "content-length overflow".to_owned())?;
            if declared_len != body.len() as u64 {
                return Err("content-length does not match HTTP/3 request body length".to_owned());
            }
        }
    }

    if let Some(auth) = authority_str
        && !headers.contains_key(http::header::HOST)
        && let Ok(hv) = HeaderValue::from_str(&auth)
    {
        headers.insert(http::header::HOST, hv);
    }

    let path_raw = path_str.unwrap_or_else(|| "/".to_owned());
    let uri: Uri = path_raw
        .parse()
        .map_err(|_| format!("invalid :path '{path_raw}'"))?;

    Ok(Http3Request {
        method,
        uri,
        headers,
        body,
        peer_addr: stream_ctx.peer_addr,
        server_port: stream_ctx.server_port,
        server_name: stream_ctx.server_name,
        mtls_meta: stream_ctx.mtls_meta,
    })
}

async fn write_h3_response(
    send: &mut quinn::SendStream,
    resp: &Http3Response,
    is_head: bool,
) -> Result<(), Http3Error> {
    let (content_length, send_body) = validate_h3_response(resp, is_head)?;
    let status_str = resp.status.as_u16().to_string();
    let mut header_pairs: Vec<(&str, String)> = Vec::with_capacity(resp.headers.len() + 2);
    header_pairs.push((":status", status_str));

    for (name, value) in &resp.headers {
        let lower = name.as_str();
        if is_hop_by_hop_header(lower) {
            continue;
        }
        if let Ok(val_str) = value.to_str() {
            header_pairs.push((lower, val_str.to_owned()));
        }
    }
    if resp.status == StatusCode::RESET_CONTENT {
        if content_length.is_none() {
            header_pairs.push(("content-length", "0".to_owned()));
        }
    } else if content_length.is_none() && (send_body || (is_head && !resp.body.is_empty())) {
        header_pairs.push(("content-length", resp.body.len().to_string()));
    }

    let header_refs: Vec<(&str, &str)> =
        header_pairs.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let qpack_block = qpack_encode_headers(&header_refs);
    let headers_frame = encode_h3_frame(H3_FRAME_HEADERS, &qpack_block)?;
    send.write_all(&headers_frame)
        .await
        .map_err(|e| Http3Error::Frame(e.to_string()))?;

    if send_body {
        let data_frame = encode_h3_frame(H3_FRAME_DATA, &resp.body)?;
        send.write_all(&data_frame)
            .await
            .map_err(|e| Http3Error::Frame(e.to_string()))?;
    }

    send.finish()
        .map_err(|e| Http3Error::Frame(e.to_string()))?;
    Ok(())
}

fn validate_h3_response(
    resp: &Http3Response,
    is_head: bool,
) -> Result<(Option<u64>, bool), Http3Error> {
    if resp.status.is_informational() {
        return Err(Http3Error::Backend(
            "informational status cannot be serialized as a final HTTP/3 response".to_owned(),
        ));
    }

    let mut content_length = None;
    for value in resp.headers.get_all(http::header::CONTENT_LENGTH) {
        let raw = value
            .to_str()
            .map_err(|_| Http3Error::Backend("invalid HTTP/3 Content-Length".to_owned()))?;
        if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Http3Error::Backend(
                "invalid HTTP/3 Content-Length".to_owned(),
            ));
        }
        let parsed = raw
            .parse::<u64>()
            .map_err(|_| Http3Error::Backend("HTTP/3 Content-Length overflow".to_owned()))?;
        if content_length.replace(parsed).is_some() {
            return Err(Http3Error::Backend(
                "duplicate HTTP/3 Content-Length".to_owned(),
            ));
        }
    }

    if resp.status == StatusCode::NO_CONTENT && content_length.is_some() {
        return Err(Http3Error::Backend(
            "204 response must not include Content-Length".to_owned(),
        ));
    }
    if resp.status == StatusCode::RESET_CONTENT && content_length.is_some_and(|len| len != 0) {
        return Err(Http3Error::Backend(
            "205 response Content-Length must be zero".to_owned(),
        ));
    }

    let body_is_suppressed = is_head
        || resp.status == StatusCode::NO_CONTENT
        || resp.status == StatusCode::RESET_CONTENT
        || resp.status == StatusCode::NOT_MODIFIED;
    if !body_is_suppressed
        && content_length.is_some_and(|len| u64::try_from(resp.body.len()) != Ok(len))
    {
        return Err(Http3Error::Backend(
            "HTTP/3 response body length does not match Content-Length".to_owned(),
        ));
    }

    Ok((content_length, !body_is_suppressed && !resp.body.is_empty()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;
    use tokio::sync::watch;

    type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

    #[test]
    fn http3_global_request_admission_bounds_body_memory() {
        assert_eq!(
            h3_request_limits(DEFAULT_H3_MAX_BODY_BYTES),
            (DEFAULT_H3_MAX_BODY_BYTES, 8)
        );
        assert_eq!(h3_request_limits(1), (1, MAX_H3_CONCURRENT_REQUESTS));
        assert_eq!(
            h3_request_limits(usize::MAX),
            (MAX_H3_BUFFERED_BODY_BYTES, 1)
        );
    }

    #[test]
    fn http3_response_framing_matches_status_and_content_length() {
        let mut valid = Http3Response {
            status: StatusCode::OK,
            headers: HeaderMap::new(),
            body: Bytes::from_static(b"abc"),
        };
        valid
            .headers
            .insert(http::header::CONTENT_LENGTH, HeaderValue::from_static("3"));
        assert!(matches!(
            validate_h3_response(&valid, false),
            Ok((Some(3), true))
        ));

        valid
            .headers
            .insert(http::header::CONTENT_LENGTH, HeaderValue::from_static("2"));
        assert!(validate_h3_response(&valid, false).is_err());

        let mut duplicate = Http3Response {
            status: StatusCode::OK,
            headers: HeaderMap::new(),
            body: Bytes::from_static(b"abc"),
        };
        duplicate
            .headers
            .append(http::header::CONTENT_LENGTH, HeaderValue::from_static("3"));
        duplicate
            .headers
            .append(http::header::CONTENT_LENGTH, HeaderValue::from_static("3"));
        assert!(validate_h3_response(&duplicate, false).is_err());

        let no_content = Http3Response {
            status: StatusCode::NO_CONTENT,
            headers: HeaderMap::new(),
            body: Bytes::from_static(b"must not be sent"),
        };
        assert!(matches!(
            validate_h3_response(&no_content, false),
            Ok((None, false))
        ));

        let not_modified = Http3Response {
            status: StatusCode::NOT_MODIFIED,
            headers: HeaderMap::new(),
            body: Bytes::from_static(b"must not be sent"),
        };
        assert!(matches!(
            validate_h3_response(&not_modified, false),
            Ok((None, false))
        ));
    }

    #[test]
    fn http1_backend_response_framing_is_strict() {
        let parse = |raw: &[u8]| parse_http1_response(raw, false, 16);
        assert!(parse(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc").is_ok());
        assert!(parse(b"HTTP/1.1 200 OK\r\nContent-Length: +3\r\n\r\nabc").is_err());
        assert!(parse(b"HTTP/1.1 0200 OK\r\nContent-Length: 3\r\n\r\nabc").is_err());
        assert!(parse(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabc").is_err());
        assert!(
            parse(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabc").is_err()
        );
        assert!(parse(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n").is_err());
        assert!(parse(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: xchunked\r\n\r\n0\r\n\r\n").is_err());
        assert!(
            parse(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n")
                .is_ok()
        );
        assert!(parse(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;ext=yes\r\nabc\r\n0\r\nX-Trailer: ok\r\n\r\n").is_ok());
        assert!(
            parse(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n invalid: yes\r\n\r\n"
            )
            .is_err()
        );
        assert!(
            parse(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\nextra"
            )
            .is_err()
        );
    }

    struct EchoH3Backend;

    #[async_trait]
    impl Http3BackendHandler for EchoH3Backend {
        async fn handle(&self, req: Http3Request) -> Http3Response {
            let mut headers = HeaderMap::new();
            headers.insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain"),
            );
            headers.insert(
                HeaderName::from_static("x-h3-method"),
                HeaderValue::from_str(req.method.as_str())
                    .unwrap_or_else(|_| HeaderValue::from_static("UNKNOWN")),
            );
            let body_text = format!(
                "{} {}|{}",
                req.method,
                req.uri,
                String::from_utf8_lossy(&req.body)
            );
            Http3Response {
                status: StatusCode::OK,
                headers,
                body: Bytes::from(body_text),
            }
        }
    }

    #[derive(Debug)]
    struct PinnedTestCertVerifier(CertificateDer<'static>);

    impl rustls::client::danger::ServerCertVerifier for PinnedTestCertVerifier {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            if end_entity.as_ref() == self.0.as_ref() {
                Ok(rustls::client::danger::ServerCertVerified::assertion())
            } else {
                Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::UnknownIssuer,
                ))
            }
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            vec![
                rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
                rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
                rustls::SignatureScheme::ED25519,
                rustls::SignatureScheme::RSA_PSS_SHA256,
                rustls::SignatureScheme::RSA_PSS_SHA384,
                rustls::SignatureScheme::RSA_PSS_SHA512,
                rustls::SignatureScheme::RSA_PKCS1_SHA256,
            ]
        }
    }

    fn build_quinn_test_client(
        cert_der: CertificateDer<'static>,
    ) -> Result<quinn::Endpoint, Http3Error> {
        let provider = server_crypto_provider();
        let mut client_tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| Http3Error::InvalidTls(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedTestCertVerifier(cert_der)))
            .with_no_client_auth();
        client_tls.alpn_protocols = vec![H3_ALPN.to_vec()];

        let quic_client = quinn::crypto::rustls::QuicClientConfig::try_from(client_tls)
            .map_err(|e| Http3Error::InvalidTls(e.to_string()))?;
        let client_cfg = quinn::ClientConfig::new(Arc::new(quic_client));
        let mut endpoint = quinn::Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0)))?;
        endpoint.set_default_client_config(client_cfg);
        Ok(endpoint)
    }

    async fn read_all_frames(
        recv: &mut quinn::RecvStream,
    ) -> Result<(Vec<(String, String)>, Vec<u8>), Http3Error> {
        let raw = recv
            .read_to_end(1024 * 1024)
            .await
            .map_err(|e| Http3Error::Frame(e.to_string()))?;
        let mut slice = raw.as_slice();
        let mut headers = None;
        let mut body = Vec::new();
        while !slice.is_empty() {
            let FrameTry::Frame {
                frame_type,
                header_len,
                payload_len,
            } = try_peek_h3_frame(slice)?
            else {
                return Err(Http3Error::Frame("incomplete frame in response".to_owned()));
            };
            let payload = slice
                .get(header_len..header_len + payload_len)
                .ok_or_else(|| Http3Error::Frame("truncated frame payload".to_owned()))?;
            match frame_type {
                H3_FRAME_HEADERS => {
                    headers = Some(qpack_decode_headers(payload)?);
                }
                H3_FRAME_DATA => {
                    body.extend_from_slice(payload);
                }
                _ => {}
            }
            slice = slice.get(header_len + payload_len..).unwrap_or(&[]);
        }
        Ok((headers.unwrap_or_default(), body))
    }

    #[test]
    fn alt_svc_header_formatting() {
        assert_eq!(format_alt_svc_header(443), "h3=\":443\"; ma=86400");
        assert_eq!(
            format_alt_svc_header_with_max_age(8443, 3600),
            "h3=\":8443\"; ma=3600"
        );
    }

    #[test]
    fn qpack_static_huffman_roundtrip() -> TestResult {
        let input = vec![
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "api.example.test"),
            (":path", "/v1/items?page=2"),
            ("accept", "*/*"),
            ("x-custom-token", "hello-h3-world"),
        ];
        let encoded = qpack_encode_headers(&input);
        let decoded = qpack_decode_headers(&encoded)?;
        let expected: Vec<(String, String)> = input
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        assert_eq!(decoded, expected);
        Ok(())
    }

    #[tokio::test]
    async fn quinn_client_http3_get_and_post_roundtrip() -> TestResult {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])?;
        let cert_pem = cert.cert.pem();
        let key_pem = cert.key_pair.serialize_pem();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());

        let store = Http3CertStore::from_single_pem(cert_pem.as_bytes(), key_pem.as_bytes())?;
        let store_swap = Arc::new(ArcSwap::from_pointee(store));
        let mut svc = Http3Service::new(
            vec![SocketAddr::from(([127, 0, 0, 1], 0))],
            store_swap,
            Arc::new(EchoH3Backend),
        );
        svc.bind_endpoints()?;
        let server_addr = svc
            .bound_socket_addrs()
            .first()
            .copied()
            .ok_or("missing bound QUIC endpoint")?;

        let (sd_tx, sd_rx) = watch::channel(false);
        let svc_task = tokio::spawn(async move {
            svc.start_service(
                #[cfg(unix)]
                None,
                sd_rx,
                1,
            )
            .await;
        });

        let client_ep = build_quinn_test_client(cert_der)?;
        let conn = client_ep.connect(server_addr, "localhost")?.await?;

        // Read server HTTP/3 control stream and verify SETTINGS with QPACK_MAX_TABLE_CAPACITY = 0.
        let mut server_ctrl = conn.accept_uni().await?;
        let mut ctrl_buf = [0_u8; 64];
        let ctrl_n = server_ctrl
            .read(&mut ctrl_buf)
            .await?
            .ok_or("missing server control stream bytes")?;
        let ctrl_slice = ctrl_buf.get(..ctrl_n).ok_or("bad slice")?;
        let (uni_type, type_len) =
            decode_varint(ctrl_slice)?.ok_or("missing control stream type")?;
        assert_eq!(uni_type, H3_UNI_CONTROL);
        let after_type = ctrl_slice.get(type_len..).unwrap_or(&[]);
        let FrameTry::Frame {
            frame_type,
            header_len,
            payload_len,
        } = try_peek_h3_frame(after_type)?
        else {
            return Err("missing server SETTINGS frame".into());
        };
        assert_eq!(frame_type, H3_FRAME_SETTINGS);
        let settings_payload = after_type
            .get(header_len..header_len + payload_len)
            .ok_or("truncated SETTINGS")?;
        validate_settings_payload(settings_payload)?;

        // Open client control stream and send SETTINGS.
        let mut client_ctrl = conn.open_uni().await?;
        let mut client_ctrl_bytes = Vec::new();
        encode_varint(H3_UNI_CONTROL, &mut client_ctrl_bytes)?;
        client_ctrl_bytes
            .extend_from_slice(&encode_settings_frame(DEFAULT_H3_MAX_FIELD_SECTION_SIZE)?);
        client_ctrl.write_all(&client_ctrl_bytes).await?;

        // 1) HTTP/3 GET /hello?q=1
        {
            let (mut send, mut recv) = conn.open_bi().await?;
            let qpack_hdrs = qpack_encode_headers(&[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "localhost"),
                (":path", "/hello?q=1"),
                ("user-agent", "nginora-h3-test/1.0"),
            ]);
            let frame = encode_h3_frame(H3_FRAME_HEADERS, &qpack_hdrs)?;
            send.write_all(&frame).await?;
            send.finish()?;

            let (resp_hdrs, resp_body) = read_all_frames(&mut recv).await?;
            assert!(resp_hdrs.iter().any(|(k, v)| k == ":status" && v == "200"));
            assert!(
                resp_hdrs
                    .iter()
                    .any(|(k, v)| k == "x-h3-method" && v == "GET")
            );
            assert_eq!(resp_body, b"GET /hello?q=1|");
        }

        // 2) HTTP/3 POST /submit with body
        {
            let (mut send, mut recv) = conn.open_bi().await?;
            let qpack_hdrs = qpack_encode_headers(&[
                (":method", "POST"),
                (":scheme", "https"),
                (":authority", "localhost"),
                (":path", "/submit"),
                ("content-type", "application/json"),
            ]);
            let hdr_frame = encode_h3_frame(H3_FRAME_HEADERS, &qpack_hdrs)?;
            let data_frame = encode_h3_frame(H3_FRAME_DATA, br#"{"ok":true}"#)?;
            send.write_all(&hdr_frame).await?;
            send.write_all(&data_frame).await?;
            send.finish()?;

            let (resp_hdrs, resp_body) = read_all_frames(&mut recv).await?;
            assert!(resp_hdrs.iter().any(|(k, v)| k == ":status" && v == "200"));
            assert!(
                resp_hdrs
                    .iter()
                    .any(|(k, v)| k == "x-h3-method" && v == "POST")
            );
            assert_eq!(resp_body, br#"POST /submit|{"ok":true}"#);
        }

        drop(client_ctrl);
        conn.close(quinn::VarInt::from_u32(H3_NO_ERROR), b"done");
        client_ep.wait_idle().await;
        let _ = sd_tx.send(true);
        let _ = svc_task.await;
        Ok(())
    }

    #[tokio::test]
    async fn quinn_client_http3_loopback_http1_backend() -> TestResult {
        // Local HTTP/1.1 listener simulating Nginora's local HTTP listener port.
        let h1_listener = TcpListener::bind("127.0.0.1:0").await?;
        let h1_addr = h1_listener.local_addr()?;
        let h1_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = h1_listener.accept().await {
                tokio::spawn(async move {
                    let mut req_buf = [0_u8; 2048];
                    let _ = sock.read(&mut req_buf).await;
                    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 11\r\nConnection: close\r\n\r\nfrom-http1!";
                    let _ = sock.write_all(resp).await;
                });
            }
        });

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])?;
        let cert_pem = cert.cert.pem();
        let key_pem = cert.key_pair.serialize_pem();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());

        let store = Http3CertStore::from_single_pem(cert_pem.as_bytes(), key_pem.as_bytes())?;
        let mut svc = Http3Service::new(
            vec![SocketAddr::from(([127, 0, 0, 1], 0))],
            Arc::new(ArcSwap::from_pointee(store)),
            Arc::new(LoopbackHttp1Backend::new(h1_addr)),
        );
        svc.bind_endpoints()?;
        let quic_addr = svc
            .bound_socket_addrs()
            .first()
            .copied()
            .ok_or("missing bound QUIC endpoint")?;

        let (sd_tx, sd_rx) = watch::channel(false);
        let svc_task = tokio::spawn(async move {
            svc.start_service(
                #[cfg(unix)]
                None,
                sd_rx,
                1,
            )
            .await;
        });

        let client_ep = build_quinn_test_client(cert_der)?;
        let conn = client_ep.connect(quic_addr, "localhost")?.await?;

        let (mut send, mut recv) = conn.open_bi().await?;
        let qpack_hdrs = qpack_encode_headers(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "localhost"),
            (":path", "/loopback"),
        ]);
        send.write_all(&encode_h3_frame(H3_FRAME_HEADERS, &qpack_hdrs)?)
            .await?;
        send.finish()?;

        let (resp_hdrs, resp_body) = read_all_frames(&mut recv).await?;
        assert!(resp_hdrs.iter().any(|(k, v)| k == ":status" && v == "200"));
        assert_eq!(resp_body, b"from-http1!");

        conn.close(quinn::VarInt::from_u32(H3_NO_ERROR), b"done");
        client_ep.wait_idle().await;
        let _ = sd_tx.send(true);
        let _ = svc_task.await;
        h1_task.abort();
        Ok(())
    }

    #[test]
    fn qpack_rejects_non_zero_dynamic_insert_count_and_resolves_sni_certs() -> TestResult {
        // Non-zero Required Insert Count (0x01, 0x00) must be rejected when table capacity = 0.
        assert!(qpack_decode_headers(&[0x01, 0x00]).is_err());

        let cert_a = rcgen::generate_simple_self_signed(vec!["a.h3.test".to_owned()])?;
        let cert_b = rcgen::generate_simple_self_signed(vec!["*.wild.test".to_owned()])?;
        let mut store = Http3CertStore::new();
        store.insert_pem(
            &["a.h3.test".to_owned()],
            cert_a.cert.pem().as_bytes(),
            cert_a.key_pair.serialize_pem().as_bytes(),
            true,
        )?;
        store.insert_pem(
            &["*.wild.test".to_owned()],
            cert_b.cert.pem().as_bytes(),
            cert_b.key_pair.serialize_pem().as_bytes(),
            false,
        )?;

        assert!(store.resolve(Some("a.h3.test")).is_some());
        assert!(store.resolve(Some("sub.wild.test")).is_some());
        assert!(store.resolve(Some("unknown.test")).is_some());
        Ok(())
    }
}
