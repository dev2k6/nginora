#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! Automated TLS (`instant-acme`) supporting HTTP-01, TLS-ALPN-01, and DNS-01 challenges,
//! `0600` atomic certificate storage with [`nginora_config::SecretString`] redaction, and
//! non-blocking background renewal scheduling.
//!
//! Layer-2 crate: depends only on `nginora-config` (never on sibling Layer-2 crates).

pub mod challenge;
pub mod client;
pub mod dns;
pub mod error;
pub mod manager;
pub mod scheduler;
pub mod storage;
pub mod x509;

pub use challenge::{
    ACME_HTTP01_PREFIX, ACME_TLS_ALPN_NAME, ACME_TLS_ALPN_PROTOCOL, Alpn01ChallengeMap,
    Alpn01ValidationCert, Http01ChallengeMap, ID_PE_ACME_IDENTIFIER_OID, MAX_HTTP01_CHALLENGES,
    extract_http01_token, generate_tls_alpn01_cert, generate_tls_alpn01_cert_async,
    is_valid_acme_token, normalize_sni_domain,
};
pub use client::{
    AcmeHttpClientFactory, AcmeOrderClient, ExternalAccountBindingConfig, InstantAcmeClient,
    MockAcmeCaClient, base64url_no_pad, resolve_and_validate_acme_directory_url, sha256_pure,
    sign_mock_certificate_chain, validate_acme_directory_url,
};
pub use dns::{
    AwsSigV4Credentials, AwsSigV4SigningParams, BoxFuture, CloudflareDnsProvider, Dns01Provider,
    Dns01ProviderConfig, DnsHttpRequest, DnsHttpResponse, DnsHttpTransport, InMemoryDns01Provider,
    PinnedReqwestDnsHttpTransport, Route53DnsProvider, SignedSigV4Headers, WebhookDnsPayload,
    WebhookDnsProvider, build_dns01_provider, build_dns01_provider_with_env, dns01_record_fqdn,
    escape_xml_text, format_aws_amz_date, resolve_and_validate_dns_url, sign_aws_sigv4_request,
    validate_acme_record_fqdn, validate_dns_provider_https_url, validate_dns_provider_id,
    validate_dns01_txt_value, validate_resolved_ssrf_addrs,
};
pub use error::AcmeError;
pub use manager::{
    AcmeCertRegistry, AcmeClientBuildContext, AcmeManager, AcmeManagerBuilder, AcmeMetricsSnapshot,
    AcmeOrderClientFactory, CertStoreUpdateSink, DEFAULT_MANUAL_RENEW_COOLDOWN, FnCertUpdateSink,
    extract_acme_domain_groups, validate_acme_config,
};
pub use nginora_config::{AcmeChallenge, AcmeConfig};
pub use scheduler::{RenewalBackoff, RenewalConfig, RenewalHandle, RenewalScheduler};
pub use storage::{
    CertPersistence, CertificateSummary, DomainLeaseGuard, IssuedCertificate, StoredCertMeta,
    current_unix_timestamp, sanitize_domain_dir_name, verify_secret_file_mode_0600,
};
pub use x509::{
    AcmeKeyType, GeneratedCsr, ParsedCertMetadata, extract_first_cert_der_from_pem,
    extract_tls_alpn01_acme_identifier, generate_csr, generate_csr_async,
    parse_leaf_cert_metadata_from_der, parse_leaf_cert_metadata_from_pem,
};
