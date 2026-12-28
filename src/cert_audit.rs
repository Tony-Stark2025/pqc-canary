//! X.509 certificate chain audit for:
//! - Exact wire-level `Certificate` message byte size (relevant to ML-DSA 15–50x bloat)
//! - CA/B Forum Ballot SC-081v3 lifetime readiness (200d active, 100d Mar 15 2027, 47d Mar 15 2029)
//! - Leaf key algorithm & signature algorithm quantum status (NIST IR 8547 / CNSA 2.0)

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use x509_parser::prelude::*;
use x509_parser::public_key::PublicKey;

pub const SC081_PHASE1_SECS: i64 = 200 * 86_400; // Effective Mar 15, 2026
pub const SC081_PHASE2_SECS: i64 = 100 * 86_400; // Effective Mar 15, 2027
pub const SC081_PHASE3_SECS: i64 = 47 * 86_400; // Effective Mar 15, 2029

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Sc081Status {
    Pass,
    Warn,
    Fail,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertAudit {
    pub inspected: bool,
    /// Explicitly false: v0.3.x inspects wire cert metadata without WebPKI trust-store / SAN / signature verification.
    pub verified: bool,
    pub reason: Option<String>,
    pub chain_depth: usize,
    pub chain_wire_bytes: usize,
    pub leaf_der_bytes: usize,
    pub leaf_subject: Option<String>,
    pub issuer: Option<String>,
    pub is_self_signed: bool,
    pub key_algorithm: Option<String>,
    pub signature_algorithm: Option<String>,
    pub not_before: Option<String>,
    pub not_after: Option<String>,
    pub lifetime_days: Option<f64>,
    pub days_remaining: Option<f64>,
    pub sc081_200d: Sc081Status,
    pub sc081_100d: Sc081Status,
    pub sc081_47d: Sc081Status,
    pub quantum_leaf_status: Option<String>,
}

impl CertAudit {
    pub fn unavailable(reason: String) -> Self {
        Self {
            inspected: false,
            verified: false,
            reason: Some(reason),
            chain_depth: 0,
            chain_wire_bytes: 0,
            leaf_der_bytes: 0,
            leaf_subject: None,
            issuer: None,
            is_self_signed: false,
            key_algorithm: None,
            signature_algorithm: None,
            not_before: None,
            not_after: None,
            lifetime_days: None,
            days_remaining: None,
            sc081_200d: Sc081Status::Unknown,
            sc081_100d: Sc081Status::Unknown,
            sc081_47d: Sc081Status::Unknown,
            quantum_leaf_status: None,
        }
    }
}

fn describe_public_key(spki: &SubjectPublicKeyInfo<'_>) -> (String, String) {
    match spki.parsed() {
        Ok(PublicKey::RSA(rsa)) => {
            let bits = rsa.key_size();
            (format!("RSA-{bits}"), "quantum_vulnerable_shor".to_string())
        }
        Ok(PublicKey::EC(ec)) => {
            let bits = ec.key_size();
            let alg = match spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.as_oid().ok())
            {
                Some(oid) => match oid.to_id_string().as_str() {
                    "1.2.840.10045.3.1.7" => "ECDSA-P256".to_string(),
                    "1.3.132.0.34" => "ECDSA-P384".to_string(),
                    "1.3.132.0.35" => "ECDSA-P521".to_string(),
                    other => format!("EC-{bits} ({other})"),
                },
                None => format!("EC-{bits}"),
            };
            (alg, "quantum_vulnerable_shor".to_string())
        }
        Ok(PublicKey::DSA(_)) => ("DSA".to_string(), "quantum_vulnerable_shor".to_string()),
        Ok(PublicKey::GostR3410(_)) | Ok(PublicKey::GostR3410_2012(_)) => {
            ("GOST".to_string(), "quantum_vulnerable_shor".to_string())
        }
        Ok(PublicKey::Unknown(_)) | Err(_) => {
            let oid = spki.algorithm.algorithm.to_id_string();
            // NIST FIPS 204 ML-DSA / FIPS 205 SLH-DSA OID arc prefixes
            let status = match oid.as_str() {
                "2.16.840.1.101.3.4.3.17" => {
                    return ("ML-DSA-44".to_string(), "pqc_fips204".to_string())
                }
                "2.16.840.1.101.3.4.3.18" => {
                    return ("ML-DSA-65".to_string(), "pqc_fips204".to_string())
                }
                "2.16.840.1.101.3.4.3.19" => {
                    return ("ML-DSA-87".to_string(), "pqc_fips204_cnsa2".to_string())
                }
                "2.16.840.1.101.3.4.3.20" => {
                    return ("SLH-DSA-SHA2-128s".to_string(), "pqc_fips205".to_string())
                }
                "2.16.840.1.101.3.4.3.21" => {
                    return ("SLH-DSA-SHA2-128f".to_string(), "pqc_fips205".to_string())
                }
                "2.16.840.1.101.3.4.3.22" => {
                    return ("SLH-DSA-SHA2-192s".to_string(), "pqc_fips205".to_string())
                }
                "2.16.840.1.101.3.4.3.23" => {
                    return ("SLH-DSA-SHA2-192f".to_string(), "pqc_fips205".to_string())
                }
                "2.16.840.1.101.3.4.3.24" => {
                    return ("SLH-DSA-SHA2-256s".to_string(), "pqc_fips205".to_string())
                }
                "2.16.840.1.101.3.4.3.25" => {
                    return ("SLH-DSA-SHA2-256f".to_string(), "pqc_fips205".to_string())
                }
                "1.3.101.112" => {
                    return ("Ed25519".to_string(), "quantum_vulnerable_shor".to_string())
                }
                "1.3.101.113" => {
                    return ("Ed448".to_string(), "quantum_vulnerable_shor".to_string())
                }
                _ => "unknown".to_string(),
            };
            (format!("OID:{oid}"), status)
        }
    }
}

fn evaluate_cap_secs(lifetime_secs: i64, cap_secs: i64) -> Sc081Status {
    // Reject inverted/invalid validity windows (not_before > not_after) outright.
    if lifetime_secs <= 0 {
        return Sc081Status::Fail;
    }
    if lifetime_secs <= cap_secs {
        Sc081Status::Pass
    } else if lifetime_secs <= cap_secs + (cap_secs * 15 / 100) {
        Sc081Status::Warn
    } else {
        Sc081Status::Fail
    }
}

pub fn audit_cert_chain(certs_der: &[Vec<u8>], handshake_bytes: usize) -> CertAudit {
    let Some(leaf_der) = certs_der.first() else {
        return CertAudit::unavailable("empty_certificate_chain".to_string());
    };

    let (trailing, cert) = match parse_x509_certificate(leaf_der) {
        Ok(parsed) => parsed,
        Err(e) => {
            return CertAudit::unavailable(format!("x509_parse_failed: {e}"));
        }
    };
    if !trailing.is_empty() {
        return CertAudit::unavailable(format!(
            "x509_trailing_bytes: {} trailing bytes in leaf DER",
            trailing.len()
        ));
    }

    let not_before_ts = cert.validity().not_before.timestamp();
    let not_after_ts = cert.validity().not_after.timestamp();
    // CA/B Forum BR §6.3.2 inclusive validity period (+1s).
    let raw_diff = not_after_ts - not_before_ts;
    let lifetime_secs = if raw_diff < 0 {
        raw_diff
    } else {
        raw_diff.saturating_add(1)
    };
    let lifetime_days = (raw_diff as f64 / 86_400.0 * 10.0).round() / 10.0;
    let now_ts = Utc::now().timestamp();
    let days_remaining = ((not_after_ts - now_ts) as f64 / 86_400.0 * 10.0).round() / 10.0;

    let not_before = DateTime::from_timestamp(not_before_ts, 0).map(|dt| dt.to_rfc3339());
    let not_after = DateTime::from_timestamp(not_after_ts, 0).map(|dt| dt.to_rfc3339());

    let (key_alg, quantum_status) = describe_public_key(cert.public_key());
    let sig_alg = cert.signature_algorithm.algorithm.to_id_string();

    let subject_str = cert.subject().to_string();
    let issuer_str = cert.issuer().to_string();
    let is_self_signed = cert.subject().as_raw() == cert.issuer().as_raw();

    CertAudit {
        inspected: true,
        verified: false,
        reason: if raw_diff < 0 {
            Some("invalid_validity_window: not_before > not_after".to_string())
        } else {
            None
        },
        chain_depth: certs_der.len(),
        chain_wire_bytes: handshake_bytes,
        leaf_der_bytes: leaf_der.len(),
        leaf_subject: Some(subject_str),
        issuer: Some(issuer_str),
        is_self_signed,
        key_algorithm: Some(key_alg),
        signature_algorithm: Some(sig_alg),
        not_before,
        not_after,
        lifetime_days: Some(lifetime_days),
        days_remaining: Some(days_remaining),
        sc081_200d: evaluate_cap_secs(lifetime_secs, SC081_PHASE1_SECS),
        sc081_100d: evaluate_cap_secs(lifetime_secs, SC081_PHASE2_SECS),
        sc081_47d: evaluate_cap_secs(lifetime_secs, SC081_PHASE3_SECS),
        quantum_leaf_status: Some(quantum_status),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sc081_caps_classify_accurately() {
        assert_eq!(
            evaluate_cap_secs(90 * 86_400, SC081_PHASE2_SECS),
            Sc081Status::Pass
        );
        // 100d + 1s over the inclusive cap must WARN, never round down to PASS.
        assert_eq!(
            evaluate_cap_secs(100 * 86_400 + 1, SC081_PHASE2_SECS),
            Sc081Status::Warn
        );
        assert_eq!(
            evaluate_cap_secs(110 * 86_400, SC081_PHASE2_SECS),
            Sc081Status::Warn
        );
        assert_eq!(
            evaluate_cap_secs(199 * 86_400, SC081_PHASE2_SECS),
            Sc081Status::Fail
        );
        assert_eq!(
            evaluate_cap_secs(45 * 86_400, SC081_PHASE3_SECS),
            Sc081Status::Pass
        );
        assert_eq!(
            evaluate_cap_secs(90 * 86_400, SC081_PHASE3_SECS),
            Sc081Status::Fail
        );
        // Inverted validity window (not_before > not_after) must FAIL.
        assert_eq!(
            evaluate_cap_secs(-86_400, SC081_PHASE2_SECS),
            Sc081Status::Fail
        );
        assert_eq!(evaluate_cap_secs(0, SC081_PHASE3_SECS), Sc081Status::Fail);
    }
}
