//! X.509 certificate chain audit for:
//! - Exact wire-level `Certificate` message byte size (relevant to ML-DSA 15–50x bloat)
//! - CA/B Forum Ballot SC-081v3 lifetime readiness (200d active, 100d Mar 15 2027, 47d Mar 15 2029)
//! - Leaf key algorithm & signature algorithm quantum status (NIST IR 8547 / CNSA 2.0)

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use x509_parser::prelude::*;
use x509_parser::public_key::PublicKey;

pub const SC081_PHASE1_DAYS: f64 = 200.0; // Effective Mar 15, 2026
pub const SC081_PHASE2_DAYS: f64 = 100.0; // Effective Mar 15, 2027
pub const SC081_PHASE3_DAYS: f64 = 47.0; // Effective Mar 15, 2029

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

fn evaluate_cap(lifetime_days: f64, cap_days: f64) -> Sc081Status {
    if lifetime_days <= cap_days {
        Sc081Status::Pass
    } else if lifetime_days <= cap_days * 1.15 {
        Sc081Status::Warn
    } else {
        Sc081Status::Fail
    }
}

pub fn audit_cert_chain(certs_der: &[Vec<u8>], handshake_bytes: usize) -> CertAudit {
    let Some(leaf_der) = certs_der.first() else {
        return CertAudit::unavailable("empty_certificate_chain".to_string());
    };

    let (_, cert) = match parse_x509_certificate(leaf_der) {
        Ok(parsed) => parsed,
        Err(e) => {
            return CertAudit::unavailable(format!("x509_parse_failed: {e}"));
        }
    };

    let not_before_ts = cert.validity().not_before.timestamp();
    let not_after_ts = cert.validity().not_after.timestamp();
    let lifetime_days = ((not_after_ts - not_before_ts) as f64 / 86_400.0 * 10.0).round() / 10.0;
    let now_ts = Utc::now().timestamp();
    let days_remaining = ((not_after_ts - now_ts) as f64 / 86_400.0 * 10.0).round() / 10.0;

    let not_before = DateTime::from_timestamp(not_before_ts, 0).map(|dt| dt.to_rfc3339());
    let not_after = DateTime::from_timestamp(not_after_ts, 0).map(|dt| dt.to_rfc3339());

    let (key_alg, quantum_status) = describe_public_key(cert.public_key());
    let sig_alg = cert.signature_algorithm.algorithm.to_id_string();

    let subject_str = cert.subject().to_string();
    let issuer_str = cert.issuer().to_string();
    let is_self_signed = subject_str == issuer_str;

    CertAudit {
        inspected: true,
        reason: None,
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
        sc081_200d: evaluate_cap(lifetime_days, SC081_PHASE1_DAYS),
        sc081_100d: evaluate_cap(lifetime_days, SC081_PHASE2_DAYS),
        sc081_47d: evaluate_cap(lifetime_days, SC081_PHASE3_DAYS),
        quantum_leaf_status: Some(quantum_status),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sc081_caps_classify_accurately() {
        assert_eq!(evaluate_cap(90.0, SC081_PHASE2_DAYS), Sc081Status::Pass);
        assert_eq!(evaluate_cap(110.0, SC081_PHASE2_DAYS), Sc081Status::Warn);
        assert_eq!(evaluate_cap(199.0, SC081_PHASE2_DAYS), Sc081Status::Fail);
        assert_eq!(evaluate_cap(45.0, SC081_PHASE3_DAYS), Sc081Status::Pass);
        assert_eq!(evaluate_cap(90.0, SC081_PHASE3_DAYS), Sc081Status::Fail);
    }
}
