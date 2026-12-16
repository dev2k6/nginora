//! Zero-panic X.509 PEM/DER metadata inspection and PKCS#10 CSR generation (`rcgen`).
//!
//! Uses checked slice `.get()` operations exclusively (`#![deny(clippy::indexing_slicing)]`)
//! so malformed ASN.1 inputs can never panic.

use nginora_config::SecretString;
use openssl::pkey::PKey;
use openssl::rsa::Rsa;
use rcgen::{
    CertificateParams, DistinguishedName, KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384,
};
use time::{Date, Month, PrimitiveDateTime, Time};
use zeroize::Zeroizing;

use crate::error::AcmeError;

/// Supported certificate private key algorithms configured via `acme { key_type ...; }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum AcmeKeyType {
    /// ECDSA P-256 (`secp256r1`), default and fastest.
    #[default]
    EcdsaP256,
    /// ECDSA P-384 (`secp384r1`).
    EcdsaP384,
    /// RSA 2048-bit (`rsa-2048`).
    Rsa2048,
    /// RSA 4096-bit (`rsa-4096`).
    Rsa4096,
}

impl AcmeKeyType {
    /// Parses a `key_type` configuration string (`ecdsa-p256`, `ecdsa-p384`, `rsa-2048`, `rsa-4096`).
    pub fn parse(raw: &str) -> Result<Self, AcmeError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "ecdsa-p256" | "p256" => Ok(Self::EcdsaP256),
            "ecdsa-p384" | "p384" => Ok(Self::EcdsaP384),
            "rsa-2048" | "rsa2048" => Ok(Self::Rsa2048),
            "rsa-4096" | "rsa4096" => Ok(Self::Rsa4096),
            other => Err(AcmeError::UnsupportedKeyType {
                key_type: other.to_owned(),
                reason: "expected one of `ecdsa-p256`, `ecdsa-p384`, `rsa-2048`, or `rsa-4096`"
                    .to_owned(),
            }),
        }
    }

    /// Canonical `.conf` identifier string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EcdsaP256 => "ecdsa-p256",
            Self::EcdsaP384 => "ecdsa-p384",
            Self::Rsa2048 => "rsa-2048",
            Self::Rsa4096 => "rsa-4096",
        }
    }
}

/// Generated PKCS#10 DER Certificate Signing Request paired with its redacted PEM private key.
#[derive(Debug, Clone)]
pub struct GeneratedCsr {
    /// DER-encoded PKCS#10 CSR submitted to `Order::finalize_csr`.
    pub csr_der: Vec<u8>,
    /// PEM-encoded PKCS#8 private key wrapped in [`SecretString`].
    pub privkey_pem: SecretString,
    /// Key algorithm used.
    pub key_type: AcmeKeyType,
}

/// Synchronously generates a fresh keypair (or loads `existing_key_pem` if provided) and builds
/// a PKCS#10 DER CSR covering `domains` as Subject Alternative Names.
pub fn generate_csr(
    domains: &[String],
    key_type: AcmeKeyType,
    existing_key_pem: Option<&SecretString>,
) -> Result<GeneratedCsr, AcmeError> {
    if domains.is_empty() {
        return Err(AcmeError::Config(
            "cannot generate CSR for empty domain list".to_owned(),
        ));
    }

    let key_pair = if let Some(pem) = existing_key_pem {
        KeyPair::from_pem(pem.expose())?
    } else {
        match key_type {
            AcmeKeyType::EcdsaP256 => KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?,
            AcmeKeyType::EcdsaP384 => KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)?,
            AcmeKeyType::Rsa2048 => generate_rsa_key_pair(2048, key_type)?,
            AcmeKeyType::Rsa4096 => generate_rsa_key_pair(4096, key_type)?,
        }
    };

    let mut params = CertificateParams::new(domains.to_vec())?;
    params.distinguished_name = DistinguishedName::new();
    let csr = params.serialize_request(&key_pair)?;

    Ok(GeneratedCsr {
        csr_der: csr.der().to_vec(),
        privkey_pem: SecretString::new(key_pair.serialize_pem()),
        key_type,
    })
}

fn generate_rsa_key_pair(bits: u32, key_type: AcmeKeyType) -> Result<KeyPair, AcmeError> {
    let rsa = Rsa::generate(bits).map_err(|err| AcmeError::UnsupportedKeyType {
        key_type: key_type.as_str().to_owned(),
        reason: format!("OpenSSL RSA-{bits} key generation failed: {err}"),
    })?;
    let pkey = PKey::from_rsa(rsa).map_err(|err| AcmeError::UnsupportedKeyType {
        key_type: key_type.as_str().to_owned(),
        reason: format!("OpenSSL PKey conversion failed: {err}"),
    })?;
    let pem_bytes = Zeroizing::new(pkey.private_key_to_pem_pkcs8().map_err(|err| {
        AcmeError::UnsupportedKeyType {
            key_type: key_type.as_str().to_owned(),
            reason: format!("OpenSSL PKCS#8 PEM export failed: {err}"),
        }
    })?);
    let pem_str =
        std::str::from_utf8(pem_bytes.as_slice()).map_err(|err| AcmeError::UnsupportedKeyType {
            key_type: key_type.as_str().to_owned(),
            reason: format!("OpenSSL PKCS#8 PEM is not valid UTF-8: {err}"),
        })?;
    Ok(KeyPair::from_pem(pem_str)?)
}

/// Generates a PKCS#10 CSR on Tokio's `spawn_blocking` pool so worker threads never stall on keygen.
pub async fn generate_csr_async(
    domains: Vec<String>,
    key_type: AcmeKeyType,
    existing_key_pem: Option<SecretString>,
) -> Result<GeneratedCsr, AcmeError> {
    tokio::task::spawn_blocking(move || generate_csr(&domains, key_type, existing_key_pem.as_ref()))
        .await
        .map_err(|err| AcmeError::BlockingTask(err.to_string()))?
}

/// Extracted validity window and issuer summary from an X.509 leaf certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCertMetadata {
    /// Validity start (`notBefore`) as Unix epoch seconds (UTC).
    pub not_before_unix: i64,
    /// Validity end (`notAfter`) as Unix epoch seconds (UTC).
    pub not_after_unix: i64,
    /// Extracted issuer Common Name (CN) or fallback summary.
    pub issuer: String,
}

/// Extracts the first `CERTIFICATE` PEM block from `pem_bundle` and decodes its DER bytes.
pub fn extract_first_cert_der_from_pem(pem_bundle: &str) -> Result<Vec<u8>, AcmeError> {
    const BEGIN_MARKER: &str = "-----BEGIN CERTIFICATE-----";
    const END_MARKER: &str = "-----END CERTIFICATE-----";

    let after_begin = pem_bundle
        .split_once(BEGIN_MARKER)
        .map(|(_, rest)| rest)
        .ok_or_else(|| AcmeError::CertParse("missing `-----BEGIN CERTIFICATE-----`".to_owned()))?;

    let b64_body = after_begin
        .split_once(END_MARKER)
        .map(|(body, _)| body)
        .ok_or_else(|| AcmeError::CertParse("missing `-----END CERTIFICATE-----`".to_owned()))?;

    decode_base64_standard(b64_body)
}

/// Parses `notBefore`, `notAfter`, and `issuer` directly from the first X.509 certificate in `pem_bundle`.
pub fn parse_leaf_cert_metadata_from_pem(
    pem_bundle: &str,
) -> Result<ParsedCertMetadata, AcmeError> {
    let der = extract_first_cert_der_from_pem(pem_bundle)?;
    parse_leaf_cert_metadata_from_der(&der)
}

/// Parses `notBefore`, `notAfter`, and `issuer` directly from a DER-encoded X.509 certificate.
pub fn parse_leaf_cert_metadata_from_der(der: &[u8]) -> Result<ParsedCertMetadata, AcmeError> {
    let (cert_tag, cert_seq, cert_trailing) = read_der_tlv(der)?;
    if cert_tag != 0x30 {
        return Err(AcmeError::CertParse(
            "outer X.509 Certificate is not an ASN.1 SEQUENCE".to_owned(),
        ));
    }
    if !cert_trailing.is_empty() {
        return Err(AcmeError::CertParse(
            "trailing bytes after outer X.509 Certificate DER".to_owned(),
        ));
    }

    let (tbs_tag, mut tbs, _) = read_der_tlv(cert_seq)?;
    if tbs_tag != 0x30 {
        return Err(AcmeError::CertParse(
            "X.509 TBSCertificate is not an ASN.1 SEQUENCE".to_owned(),
        ));
    }

    // 1. Optional [0] EXPLICIT Version (tag 0xA0)
    let (first_tag, _, after_first) = read_der_tlv(tbs)?;
    if first_tag == 0xA0 {
        tbs = after_first;
    }

    // 2. serialNumber (INTEGER, tag 0x02)
    let (serial_tag, _, after_serial) = read_der_tlv(tbs)?;
    if serial_tag != 0x02 {
        return Err(AcmeError::CertParse(
            "expected X.509 serialNumber INTEGER".to_owned(),
        ));
    }
    tbs = after_serial;

    // 3. signature AlgorithmIdentifier (SEQUENCE, tag 0x30)
    let (sig_tag, _, after_sig) = read_der_tlv(tbs)?;
    if sig_tag != 0x30 {
        return Err(AcmeError::CertParse(
            "expected X.509 signature AlgorithmIdentifier SEQUENCE".to_owned(),
        ));
    }
    tbs = after_sig;

    // 4. issuer Name (SEQUENCE, tag 0x30)
    let (issuer_tag, issuer_bytes, after_issuer) = read_der_tlv(tbs)?;
    if issuer_tag != 0x30 {
        return Err(AcmeError::CertParse(
            "expected X.509 issuer Name SEQUENCE".to_owned(),
        ));
    }
    let issuer =
        extract_common_name_from_rdn_seq(issuer_bytes).unwrap_or_else(|| "ACME CA".to_owned());
    tbs = after_issuer;

    // 5. validity (SEQUENCE, tag 0x30) -> notBefore, notAfter
    let (val_tag, val_bytes, _) = read_der_tlv(tbs)?;
    if val_tag != 0x30 {
        return Err(AcmeError::CertParse(
            "expected X.509 Validity SEQUENCE".to_owned(),
        ));
    }

    let (nb_tag, nb_val, after_nb) = read_der_tlv(val_bytes)?;
    let not_before_unix = parse_asn1_time(nb_tag, nb_val)?;

    let (na_tag, na_val, after_na) = read_der_tlv(after_nb)?;
    if !after_na.is_empty() {
        return Err(AcmeError::CertParse(
            "trailing bytes inside X.509 Validity SEQUENCE".to_owned(),
        ));
    }
    let not_after_unix = parse_asn1_time(na_tag, na_val)?;

    Ok(ParsedCertMetadata {
        not_before_unix,
        not_after_unix,
        issuer,
    })
}

/// Extracts the 32-byte SHA-256 digest from an RFC 8737 `id-pe-acmeIdentifier` (`1.3.6.1.5.5.7.1.31`)
/// critical X.509 v3 extension inside `cert_der`.
///
/// Used by both internal verification and offline TLS-ALPN-01 ACME CA conformance mocks.
pub fn extract_tls_alpn01_acme_identifier(cert_der: &[u8]) -> Result<[u8; 32], AcmeError> {
    // DER encoding of OID 1.3.6.1.5.5.7.1.31: 06 08 2B 06 01 05 05 07 01 1F
    const ACME_ID_OID_TLV: &[u8] = &[0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x1F];

    let (cert_tag, cert_seq, cert_trailing) = read_der_tlv(cert_der)?;
    if cert_tag != 0x30 {
        return Err(AcmeError::CertParse("invalid outer SEQUENCE".to_owned()));
    }
    if !cert_trailing.is_empty() {
        return Err(AcmeError::CertParse(
            "trailing bytes after outer X.509 Certificate DER".to_owned(),
        ));
    }
    let (tbs_tag, mut cursor, _) = read_der_tlv(cert_seq)?;
    if tbs_tag != 0x30 {
        return Err(AcmeError::CertParse("invalid TBSCertificate".to_owned()));
    }

    while !cursor.is_empty() {
        let (tag, value, rest) = read_der_tlv(cursor)?;
        cursor = rest;
        // X.509v3 extensions live in [3] EXPLICIT (tag 0xA3)
        if tag == 0xA3 {
            let (ext_seq_tag, mut ext_list, _) = read_der_tlv(value)?;
            if ext_seq_tag != 0x30 {
                return Err(AcmeError::CertParse(
                    "invalid Extensions SEQUENCE".to_owned(),
                ));
            }
            while !ext_list.is_empty() {
                let (item_tag, item_bytes, next_exts) = read_der_tlv(ext_list)?;
                ext_list = next_exts;
                if item_tag != 0x30 || !item_bytes.starts_with(ACME_ID_OID_TLV) {
                    continue;
                }
                let after_oid = item_bytes.get(ACME_ID_OID_TLV.len()..).ok_or_else(|| {
                    AcmeError::CertParse("truncated acmeIdentifier extension".to_owned())
                })?;
                // RFC 8737 §3 requires critical = BOOLEAN TRUE (01 01 FF) followed by extnValue OCTET STRING
                let (next_tag, next_val, after_crit) = read_der_tlv(after_oid)?;
                if next_tag != 0x01 || next_val != [0xFF] {
                    return Err(AcmeError::CertParse(
                        "id-pe-acmeIdentifier extension MUST be marked critical".to_owned(),
                    ));
                }
                let (oct_tag, oct_val, after_oct) = read_der_tlv(after_crit)?;
                if oct_tag != 0x04 {
                    return Err(AcmeError::CertParse(
                        "expected extnValue OCTET STRING".to_owned(),
                    ));
                }
                if !after_oct.is_empty() {
                    return Err(AcmeError::CertParse(
                        "trailing bytes after acmeIdentifier extnValue".to_owned(),
                    ));
                }
                // Inside extnValue is the DER-encoded Authorization (OCTET STRING SIZE (32)): 04 20 <32 bytes>
                let (inner_tag, digest_slice, after_inner) = read_der_tlv(oct_val)?;
                if inner_tag != 0x04 {
                    return Err(AcmeError::CertParse(
                        "expected inner acmeIdentifier OCTET STRING".to_owned(),
                    ));
                }
                if !after_inner.is_empty() {
                    return Err(AcmeError::CertParse(
                        "trailing bytes after inner acmeIdentifier OCTET STRING".to_owned(),
                    ));
                }
                let digest: [u8; 32] = digest_slice.try_into().map_err(|_| {
                    AcmeError::CertParse(format!(
                        "acmeIdentifier digest length must be 32, got {}",
                        digest_slice.len()
                    ))
                })?;
                return Ok(digest);
            }
        }
    }

    Err(AcmeError::CertParse(
        "missing critical id-pe-acmeIdentifier extension".to_owned(),
    ))
}

fn extract_common_name_from_rdn_seq(mut rdn_seq: &[u8]) -> Option<String> {
    // OID 2.5.4.3 (CommonName): 06 03 55 04 03
    const CN_OID_TLV: &[u8] = &[0x06, 0x03, 0x55, 0x04, 0x03];

    while !rdn_seq.is_empty() {
        let (set_tag, mut set_bytes, rest_rdn) = read_der_tlv(rdn_seq).ok()?;
        rdn_seq = rest_rdn;
        if set_tag != 0x31 {
            continue;
        }
        while !set_bytes.is_empty() {
            let (ava_tag, ava_bytes, rest_set) = read_der_tlv(set_bytes).ok()?;
            set_bytes = rest_set;
            if ava_tag == 0x30 && ava_bytes.starts_with(CN_OID_TLV) {
                let after_oid = ava_bytes.get(CN_OID_TLV.len()..)?;
                let (_str_tag, str_bytes, _) = read_der_tlv(after_oid).ok()?;
                let text = std::str::from_utf8(str_bytes).ok()?.trim();
                if !text.is_empty() {
                    return Some(text.to_owned());
                }
            }
        }
    }
    None
}

fn read_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), AcmeError> {
    let tag = *input
        .first()
        .ok_or_else(|| AcmeError::CertParse("unexpected EOF reading ASN.1 tag".to_owned()))?;
    let first_len = *input
        .get(1)
        .ok_or_else(|| AcmeError::CertParse("unexpected EOF reading ASN.1 length".to_owned()))?;

    let (len, header_len) = if (first_len & 0x80) == 0 {
        (usize::from(first_len), 2usize)
    } else {
        let num_octets = usize::from(first_len & 0x7F);
        if num_octets == 0 || num_octets > 4 {
            return Err(AcmeError::CertParse(
                "unsupported or indefinite ASN.1 length encoding".to_owned(),
            ));
        }
        let len_bytes = input.get(2..2 + num_octets).ok_or_else(|| {
            AcmeError::CertParse("unexpected EOF in multi-byte ASN.1 length".to_owned())
        })?;
        // X.690 §8.1.3.5: DER requires minimal length encoding (no leading 0x00, no long-form < 128).
        if len_bytes.first() == Some(&0) {
            return Err(AcmeError::CertParse(
                "non-canonical ASN.1 DER length with leading zero".to_owned(),
            ));
        }
        let mut acc = 0usize;
        for &b in len_bytes {
            acc = (acc << 8) | usize::from(b);
        }
        if acc < 128 {
            return Err(AcmeError::CertParse(
                "non-canonical ASN.1 DER long-form length below 128".to_owned(),
            ));
        }
        (acc, 2 + num_octets)
    };

    let end = header_len
        .checked_add(len)
        .ok_or_else(|| AcmeError::CertParse("ASN.1 length overflow".to_owned()))?;
    let value = input
        .get(header_len..end)
        .ok_or_else(|| AcmeError::CertParse("ASN.1 value exceeds outer buffer".to_owned()))?;
    let rest = input
        .get(end..)
        .ok_or_else(|| AcmeError::CertParse("ASN.1 trailing slice out of bounds".to_owned()))?;
    Ok((tag, value, rest))
}

fn parse_asn1_time(tag: u8, bytes: &[u8]) -> Result<i64, AcmeError> {
    let raw = std::str::from_utf8(bytes)
        .map_err(|_| AcmeError::CertParse("ASN.1 Time is not valid ASCII".to_owned()))?;
    let digits = raw
        .strip_suffix('Z')
        .ok_or_else(|| AcmeError::CertParse(format!("ASN.1 Time `{raw}` missing trailing Z")))?;

    let (year, rem) = match tag {
        // UTCTime: YYMMDDHHMMSSZ (RFC 5280 §4.1.2.5.1)
        0x17 => {
            if digits.len() != 12 {
                return Err(AcmeError::CertParse(format!(
                    "invalid UTCTime length in `{raw}`"
                )));
            }
            let yy: i32 = digits
                .get(0..2)
                .ok_or_else(|| AcmeError::CertParse("missing UTCTime year".to_owned()))?
                .parse()
                .map_err(|_| AcmeError::CertParse("invalid UTCTime year".to_owned()))?;
            let full_year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            let rest = digits
                .get(2..)
                .ok_or_else(|| AcmeError::CertParse("truncated UTCTime".to_owned()))?;
            (full_year, rest)
        }
        // GeneralizedTime: YYYYMMDDHHMMSSZ
        0x18 => {
            if digits.len() != 14 {
                return Err(AcmeError::CertParse(format!(
                    "invalid GeneralizedTime length in `{raw}`"
                )));
            }
            let yyyy: i32 = digits
                .get(0..4)
                .ok_or_else(|| AcmeError::CertParse("missing GeneralizedTime year".to_owned()))?
                .parse()
                .map_err(|_| AcmeError::CertParse("invalid GeneralizedTime year".to_owned()))?;
            let rest = digits
                .get(4..)
                .ok_or_else(|| AcmeError::CertParse("truncated GeneralizedTime".to_owned()))?;
            (yyyy, rest)
        }
        other => {
            return Err(AcmeError::CertParse(format!(
                "unexpected ASN.1 Time tag {other:#x}"
            )));
        }
    };

    let month_u8: u8 = rem
        .get(0..2)
        .ok_or_else(|| AcmeError::CertParse("missing month".to_owned()))?
        .parse()
        .map_err(|_| AcmeError::CertParse("invalid month".to_owned()))?;
    let day: u8 = rem
        .get(2..4)
        .ok_or_else(|| AcmeError::CertParse("missing day".to_owned()))?
        .parse()
        .map_err(|_| AcmeError::CertParse("invalid day".to_owned()))?;
    let hour: u8 = rem
        .get(4..6)
        .ok_or_else(|| AcmeError::CertParse("missing hour".to_owned()))?
        .parse()
        .map_err(|_| AcmeError::CertParse("invalid hour".to_owned()))?;
    let minute: u8 = rem
        .get(6..8)
        .ok_or_else(|| AcmeError::CertParse("missing minute".to_owned()))?
        .parse()
        .map_err(|_| AcmeError::CertParse("invalid minute".to_owned()))?;
    let second: u8 = rem
        .get(8..10)
        .ok_or_else(|| AcmeError::CertParse("missing second".to_owned()))?
        .parse()
        .map_err(|_| AcmeError::CertParse("invalid second".to_owned()))?;

    let month = Month::try_from(month_u8)
        .map_err(|_| AcmeError::CertParse(format!("out-of-range month {month_u8}")))?;
    let date = Date::from_calendar_date(year, month, day)
        .map_err(|err| AcmeError::CertParse(format!("invalid calendar date: {err}")))?;
    let time = Time::from_hms(hour, minute, second)
        .map_err(|err| AcmeError::CertParse(format!("invalid clock time: {err}")))?;

    Ok(PrimitiveDateTime::new(date, time)
        .assume_utc()
        .unix_timestamp())
}

fn decode_base64_standard(input: &str) -> Result<Vec<u8>, AcmeError> {
    let mut clean = Vec::with_capacity(input.len());
    for b in input.bytes() {
        if !b.is_ascii_whitespace() {
            clean.push(b);
        }
    }
    if clean.is_empty() || clean.len() % 4 != 0 {
        return Err(AcmeError::CertParse("invalid PEM base64 length".to_owned()));
    }

    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    let (chunks, _) = clean.as_chunks::<4>();
    for &[a_byte, b_byte, c_byte, d_byte] in chunks {
        let a = b64_val(a_byte)?;
        let b = b64_val(b_byte)?;

        if a == 64 || b == 64 {
            return Err(AcmeError::CertParse(
                "unexpected padding in leading base64 sextets".to_owned(),
            ));
        }

        let c = b64_val(c_byte)?;
        let d = b64_val(d_byte)?;

        out.push((a << 2) | (b >> 4));
        if c != 64 {
            out.push(((b & 0x0F) << 4) | (c >> 2));
            if d != 64 {
                out.push(((c & 0x03) << 6) | d);
            }
        } else if d != 64 {
            return Err(AcmeError::CertParse(
                "invalid single base64 padding character followed by non-padding".to_owned(),
            ));
        }
    }

    Ok(out)
}

const fn b64_val(byte: u8) -> Result<u8, AcmeError> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        b'=' => Ok(64),
        _ => Err(AcmeError::CertParse(String::new())),
    }
}
