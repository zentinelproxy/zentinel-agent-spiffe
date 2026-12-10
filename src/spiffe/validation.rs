//! X.509 certificate validation for SPIFFE SVIDs.
//!
//! Provides certificate parsing, SPIFFE ID extraction, and validation
//! against trust bundles.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use std::collections::HashMap;
use thiserror::Error;
use tracing::{debug, trace, warn};
use x509_parser::prelude::*;

use crate::allowlist::{extract_trust_domain, extract_workload_path};

/// Errors that can occur during certificate validation.
#[derive(Debug, Error)]
pub enum ValidationError {
    #[error("failed to decode certificate: {0}")]
    DecodingFailed(String),

    #[error("failed to parse certificate: {0}")]
    ParseFailed(String),

    #[error("certificate has no SPIFFE ID in SAN URIs")]
    NoSpiffeId,

    #[error("invalid SPIFFE ID format: {0}")]
    InvalidSpiffeId(String),

    #[error("certificate has expired")]
    Expired,

    #[error("certificate not yet valid")]
    NotYetValid,

    #[error("trust domain '{0}' not found in trust bundles")]
    UnknownTrustDomain(String),

    #[error("certificate chain verification failed: {0}")]
    ChainVerificationFailed(String),
}

/// Result of certificate validation.
#[derive(Debug, Clone)]
pub struct ValidationResult {
    /// Whether the certificate is valid.
    pub valid: bool,
    /// Extracted SPIFFE ID.
    pub spiffe_id: Option<String>,
    /// Trust domain.
    pub trust_domain: Option<String>,
    /// Workload path.
    pub workload_path: Option<String>,
    /// Additional certificate information.
    pub cert_info: Option<CertificateInfo>,
    /// Error message if validation failed.
    pub error: Option<String>,
}

impl ValidationResult {
    /// Create a successful validation result.
    pub fn success(
        spiffe_id: String,
        trust_domain: String,
        workload_path: Option<String>,
        cert_info: CertificateInfo,
    ) -> Self {
        Self {
            valid: true,
            spiffe_id: Some(spiffe_id),
            trust_domain: Some(trust_domain),
            workload_path,
            cert_info: Some(cert_info),
            error: None,
        }
    }

    /// Create a failed validation result.
    #[allow(dead_code)]
    pub fn failure(error: impl Into<String>) -> Self {
        Self {
            valid: false,
            spiffe_id: None,
            trust_domain: None,
            workload_path: None,
            cert_info: None,
            error: Some(error.into()),
        }
    }
}

/// Information extracted from a certificate.
#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct CertificateInfo {
    /// Certificate serial number (hex).
    pub serial_number: String,
    /// Issuer distinguished name.
    pub issuer: String,
    /// Subject distinguished name.
    pub subject: String,
    /// Not valid before timestamp (Unix seconds).
    pub not_before: i64,
    /// Not valid after timestamp (Unix seconds).
    pub not_after: i64,
    /// Additional claims extracted from the certificate.
    pub claims: HashMap<String, String>,
}

/// Extract the SPIFFE ID from an X.509 certificate.
///
/// The SPIFFE ID is stored in the Subject Alternative Name (SAN) URI extension.
pub fn extract_spiffe_id_from_cert(cert_der: &[u8]) -> Result<String, ValidationError> {
    let (_, cert) = X509Certificate::from_der(cert_der)
        .map_err(|e| ValidationError::ParseFailed(format!("DER parse failed: {}", e)))?;

    // An X.509-SVID carries exactly one URI SAN, and it is the SPIFFE ID
    // (SPIFFE X509-SVID spec, section 2). More than one is not an SVID.
    let uris: Vec<&str> = match cert.subject_alternative_name() {
        Ok(Some(san)) => san
            .value
            .general_names
            .iter()
            .filter_map(|name| match name {
                GeneralName::URI(uri) => Some(*uri),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    };

    match uris.as_slice() {
        [uri] if uri.starts_with("spiffe://") => {
            trace!(spiffe_id = %uri, "Found SPIFFE ID in certificate SAN");
            Ok(uri.to_string())
        }
        [] => Err(ValidationError::NoSpiffeId),
        [uri] => Err(ValidationError::InvalidSpiffeId(uri.to_string())),
        _ => Err(ValidationError::InvalidSpiffeId(format!(
            "certificate has {} URI SANs, an X.509-SVID has exactly one",
            uris.len()
        ))),
    }
}

/// Decode the chain Zentinel sends in `RequestMetadata::client_cert_chain`:
/// leaf first, each certificate base64-encoded DER.
pub fn decode_verified_chain(chain: &[String]) -> Result<Vec<Vec<u8>>, ValidationError> {
    chain
        .iter()
        .map(|cert| {
            BASE64.decode(cert.trim()).map_err(|e| {
                ValidationError::DecodingFailed(format!("Base64 decode failed: {}", e))
            })
        })
        .collect()
}

/// Validate a client certificate chain (DER, leaf first) and extract the
/// SPIFFE identity. The certificates after the leaf are untrusted
/// intermediates for path building; they never act as trust anchors.
///
/// This performs:
/// 1. Certificate parsing
/// 2. SPIFFE ID extraction from SAN
/// 3. Validity period check
/// 4. Path validation against the trust bundle of the SVID's trust domain
///
/// A certificate is only ever accepted if it chains to a CA in the bundle
/// for its own trust domain. `None`, an empty map, or a map without that
/// trust domain all reject: there is no "parse only" mode.
pub fn validate_certificate_chain(
    mut chain: Vec<Vec<u8>>,
    trust_bundles: Option<&HashMap<String, Vec<Vec<u8>>>>,
) -> Result<ValidationResult, ValidationError> {
    if chain.is_empty() {
        return Err(ValidationError::DecodingFailed(
            "No certificate in the chain".to_string(),
        ));
    }
    let cert_der = chain.remove(0);
    let intermediates = chain;

    // Parse the certificate
    let (_, cert) = X509Certificate::from_der(&cert_der)
        .map_err(|e| ValidationError::ParseFailed(format!("Certificate parse failed: {}", e)))?;

    // Extract SPIFFE ID
    let spiffe_id = extract_spiffe_id_from_cert(&cert_der)?;

    // Parse SPIFFE ID components
    let trust_domain = extract_trust_domain(&spiffe_id)
        .ok_or_else(|| ValidationError::InvalidSpiffeId(spiffe_id.clone()))?
        .to_string();

    let workload_path = extract_workload_path(&spiffe_id).map(String::from);

    // Check validity period
    let now = chrono::Utc::now().timestamp();
    let not_before = cert.validity.not_before.timestamp();
    let not_after = cert.validity.not_after.timestamp();

    if now < not_before {
        warn!(
            spiffe_id = %spiffe_id,
            not_before = %not_before,
            now = %now,
            "Certificate not yet valid"
        );
        return Err(ValidationError::NotYetValid);
    }

    if now > not_after {
        warn!(
            spiffe_id = %spiffe_id,
            not_after = %not_after,
            now = %now,
            "Certificate has expired"
        );
        return Err(ValidationError::Expired);
    }

    // Verify against the trust bundle of this trust domain
    let bundle = match trust_bundles.and_then(|b| b.get(&trust_domain)) {
        Some(bundle) if !bundle.is_empty() => bundle,
        _ => {
            warn!(
                spiffe_id = %spiffe_id,
                trust_domain = %trust_domain,
                "Trust domain not found in trust bundles"
            );
            return Err(ValidationError::UnknownTrustDomain(trust_domain));
        }
    };
    if let Err(e) = verify_chain(&cert_der, &intermediates, bundle) {
        warn!(
            spiffe_id = %spiffe_id,
            trust_domain = %trust_domain,
            error = %e,
            "Certificate does not chain to the trust bundle"
        );
        return Err(e);
    }

    // Build certificate info
    let cert_info = CertificateInfo {
        serial_number: cert.serial.to_str_radix(16),
        issuer: cert.issuer.to_string(),
        subject: cert.subject.to_string(),
        not_before,
        not_after,
        claims: extract_certificate_claims(&cert),
    };

    debug!(
        spiffe_id = %spiffe_id,
        trust_domain = %trust_domain,
        serial = %cert_info.serial_number,
        "Certificate validation successful"
    );

    Ok(ValidationResult::success(
        spiffe_id,
        trust_domain,
        workload_path,
        cert_info,
    ))
}

/// Verify that `leaf_der` chains to one of `bundle` (trust anchors), possibly
/// through `intermediates`, as a TLS client certificate.
///
/// Full RFC 5280 path validation by `rustls-webpki`: every signature on the
/// path, validity periods of every certificate, basic constraints (a CA
/// certificate is rejected as the leaf, a non-CA is rejected as an issuer),
/// path length and name constraints, and the client-auth extended key usage
/// when the leaf carries an EKU extension.
fn verify_chain(
    leaf_der: &[u8],
    intermediates: &[Vec<u8>],
    bundle: &[Vec<u8>],
) -> Result<(), ValidationError> {
    use rustls_pki_types::{CertificateDer, UnixTime};

    let anchor_ders: Vec<CertificateDer<'_>> = bundle
        .iter()
        .map(|der| CertificateDer::from(der.as_slice()))
        .collect();
    let anchors: Vec<_> = anchor_ders
        .iter()
        .filter_map(|der| match webpki::anchor_from_trusted_cert(der) {
            Ok(anchor) => Some(anchor),
            Err(e) => {
                warn!(error = ?e, "Skipping unparsable trust bundle certificate");
                None
            }
        })
        .collect();
    if anchors.is_empty() {
        return Err(ValidationError::ChainVerificationFailed(
            "trust bundle contains no usable CA certificate".to_string(),
        ));
    }

    let leaf = CertificateDer::from(leaf_der);
    let end_entity = webpki::EndEntityCert::try_from(&leaf).map_err(|e| {
        ValidationError::ChainVerificationFailed(format!("leaf certificate rejected: {e:?}"))
    })?;
    let intermediates: Vec<CertificateDer<'_>> = intermediates
        .iter()
        .map(|der| CertificateDer::from(der.as_slice()))
        .collect();

    end_entity
        .verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            &anchors,
            &intermediates,
            UnixTime::now(),
            webpki::KeyUsage::client_auth(),
            None,
            None,
        )
        .map(|_| ())
        .map_err(|e| ValidationError::ChainVerificationFailed(format!("{e:?}")))
}

/// Extract additional claims from the certificate.
fn extract_certificate_claims(cert: &X509Certificate) -> HashMap<String, String> {
    let mut claims = HashMap::new();

    // Extract common name from subject
    for rdn in cert.subject().iter() {
        for attr in rdn.iter() {
            if attr.attr_type() == &oid_registry::OID_X509_COMMON_NAME {
                if let Ok(cn) = attr.as_str() {
                    claims.insert("cn".to_string(), cn.to_string());
                }
            }
            if attr.attr_type() == &oid_registry::OID_X509_ORGANIZATION_NAME {
                if let Ok(o) = attr.as_str() {
                    claims.insert("organization".to_string(), o.to_string());
                }
            }
        }
    }

    // Extract DNS names from SAN
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        let dns_names: Vec<String> = san
            .value
            .general_names
            .iter()
            .filter_map(|name| {
                if let GeneralName::DNSName(dns) = name {
                    Some(dns.to_string())
                } else {
                    None
                }
            })
            .collect();

        if !dns_names.is_empty() {
            claims.insert("dns_names".to_string(), dns_names.join(","));
        }
    }

    claims
}

#[cfg(test)]
mod tests {
    use super::*;

    // Test certificate data (self-signed for testing)
    #[allow(dead_code)]
    const TEST_CERT_PEM: &str = r#"-----BEGIN CERTIFICATE-----
MIIBkTCB+wIJAKHBfpEgcMFvMAoGCCqGSM49BAMCMBExDzANBgNVBAMMBnRlc3Rj
YTAeFw0yNDAxMDEwMDAwMDBaFw0yNTAxMDEwMDAwMDBaMBMxETAPBgNVBAMMCHRl
c3R3b3JrMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEtest1234567890abcdef
ghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ012345678900aNS
MFAwHQYDVR0OBBYEFBBBBBBBBBBBBBBBBBBBBBBBBBBBMBMGCSsGAQQBgtpLAQQG
c3BpZmZlMA4GA1UdDwEB/wQEAwIFoDAKBggqhkjOPQQDAgNIADBFAiEAtest1234
aiAiEAtest56789=
-----END CERTIFICATE-----"#;

    #[test]
    fn test_decode_verified_chain() {
        assert_eq!(
            decode_verified_chain(&["AQI=".to_string(), "Aw==".to_string()]).unwrap(),
            vec![vec![1, 2], vec![3]]
        );
        assert!(matches!(
            decode_verified_chain(&["not base64!".to_string()]),
            Err(ValidationError::DecodingFailed(_))
        ));
        assert!(matches!(
            validate_certificate_chain(Vec::new(), None),
            Err(ValidationError::DecodingFailed(_))
        ));
    }

    #[test]
    fn test_extract_trust_domain_helper() {
        assert_eq!(
            extract_trust_domain("spiffe://example.org/workload"),
            Some("example.org")
        );
    }

    #[test]
    fn test_validation_result_success() {
        let result = ValidationResult::success(
            "spiffe://example.org/app".to_string(),
            "example.org".to_string(),
            Some("/app".to_string()),
            CertificateInfo {
                serial_number: "1234".to_string(),
                issuer: "CN=Test CA".to_string(),
                subject: "CN=Test".to_string(),
                not_before: 0,
                not_after: i64::MAX,
                claims: HashMap::new(),
            },
        );

        assert!(result.valid);
        assert_eq!(
            result.spiffe_id,
            Some("spiffe://example.org/app".to_string())
        );
        assert!(result.error.is_none());
    }

    #[test]
    fn test_validation_result_failure() {
        let result = ValidationResult::failure("Test error");
        assert!(!result.valid);
        assert!(result.spiffe_id.is_none());
        assert_eq!(result.error, Some("Test error".to_string()));
    }
}
