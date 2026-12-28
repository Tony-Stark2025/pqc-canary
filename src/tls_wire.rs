//! Minimal, pure-Rust TLS 1.3/1.2 wire-level ClientHello builder and response parser.
//!
//! Zero C dependencies. Built specifically for active probing of:
//! - Hybrid post-quantum key exchange negotiation (`X25519MLKEM768`, codepoint `0x11EC`)
//! - Fragmented / multi-segment `ClientHello` middlebox and single-`read()` handling
//! - Silent downgrade detection vs. classical `X25519` baseline
//! - Plaintext TLS 1.2 `Certificate` chain byte-size & X.509 extraction

use anyhow::{anyhow, bail, Result};
use ml_kem::{kem::Kem, DecapsulationKey, EncapsulationKey, KeyExport, MlKem768};
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};

use crate::tls13_decrypt::ClientSecrets;

pub const GROUP_X25519_MLKEM768: u16 = 0x11EC;
pub const GROUP_SECP256R1_MLKEM768: u16 = 0x11EB;
pub const GROUP_SECP384R1_MLKEM1024: u16 = 0x11ED;
pub const GROUP_X25519: u16 = 0x001D;
pub const GROUP_SECP256R1: u16 = 0x0017;
pub const GROUP_SECP384R1: u16 = 0x0018;

pub const TLS_VERSION_1_2: u16 = 0x0303;
pub const TLS_VERSION_1_3: u16 = 0x0304;

/// RFC 8446 §4.1.3 SHA-256("HelloRetryRequest") magic ServerHello.random sentinel.
pub const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

#[cfg(test)]
const MLKEM768_EK_LEN: usize = 1184;
const X25519_PUB_LEN: usize = 32;
#[cfg(test)]
pub const X25519_MLKEM768_KEY_SHARE_LEN: usize = MLKEM768_EK_LEN + X25519_PUB_LEN; // 1216 bytes
#[cfg(test)]
const MLKEM_Q: u16 = 3329;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeProfile {
    /// Offers TLS 1.3 + TLS 1.2 with `X25519MLKEM768` preferred and classical `x25519` fallback.
    HybridPqc,
    /// Offers `X25519MLKEM768` key share only (isolates strict server key-share rejection).
    HybridOnly,
    /// Offers TLS 1.3 + TLS 1.2 with classical `X25519` / P-256 / P-384 only.
    ClassicalOnly,
    /// Offers TLS 1.3 + TLS 1.2 with `secp256r1` key share only (isolates P-256-only edges like Azure).
    P256Only,
    /// Offers TLS 1.2 only so servers return the `Certificate` chain in plaintext.
    Tls12CertExtract,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHelloPacket {
    pub record: Vec<u8>,
    pub key_share_bytes: usize,
    pub total_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerHelloInfo {
    pub negotiated_version: u16,
    pub cipher_suite: u16,
    pub selected_group: Option<u16>,
    pub key_exchange: Option<Vec<u8>>,
    pub is_hello_retry_request: bool,
    pub cookie: Option<Vec<u8>>,
    pub record_bytes: usize,
    /// Exact byte length of the ServerHello handshake message (`4 + hs_len`) for transcript hashing.
    pub handshake_len: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsAlert {
    pub level: u8,
    pub description: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaintextCertChain {
    pub handshake_bytes: usize,
    pub certs_der: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerResponse {
    ServerHello(ServerHelloInfo),
    Alert(TlsAlert),
    UnexpectedRecord { content_type: u8, len: usize },
}

pub fn group_name(group: u16) -> String {
    match group {
        GROUP_X25519_MLKEM768 => "X25519MLKEM768".to_string(),
        GROUP_SECP256R1_MLKEM768 => "SecP256r1MLKEM768".to_string(),
        GROUP_SECP384R1_MLKEM1024 => "SecP384r1MLKEM1024".to_string(),
        GROUP_X25519 => "x25519".to_string(),
        GROUP_SECP256R1 => "secp256r1".to_string(),
        GROUP_SECP384R1 => "secp384r1".to_string(),
        0x0019 => "secp521r1".to_string(),
        other => format!("0x{other:04X}"),
    }
}

pub fn is_pqc_hybrid_group(group: u16) -> bool {
    matches!(
        group,
        GROUP_X25519_MLKEM768 | GROUP_SECP256R1_MLKEM768 | GROUP_SECP384R1_MLKEM1024
    )
}

pub fn version_name(version: u16) -> &'static str {
    match version {
        TLS_VERSION_1_3 => "TLS 1.3",
        TLS_VERSION_1_2 => "TLS 1.2",
        0x0302 => "TLS 1.1",
        0x0301 => "TLS 1.0",
        _ => "unknown",
    }
}

pub fn cipher_suite_name(cs: u16) -> String {
    match cs {
        0x1301 => "TLS_AES_128_GCM_SHA256".to_string(),
        0x1302 => "TLS_AES_256_GCM_SHA384".to_string(),
        0x1303 => "TLS_CHACHA20_POLY1305_SHA256".to_string(),
        0xC02B => "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256".to_string(),
        0xC02C => "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384".to_string(),
        0xC02F => "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".to_string(),
        0xC030 => "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384".to_string(),
        0xCCA9 => "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256".to_string(),
        0xCCA8 => "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256".to_string(),
        other => format!("0x{other:04X}"),
    }
}

pub fn alert_name(desc: u8) -> String {
    match desc {
        0 => "close_notify".to_string(),
        10 => "unexpected_message".to_string(),
        22 => "record_overflow".to_string(),
        40 => "handshake_failure".to_string(),
        47 => "illegal_parameter".to_string(),
        50 => "decode_error".to_string(),
        70 => "protocol_version".to_string(),
        71 => "insufficient_security".to_string(),
        80 => "internal_error".to_string(),
        109 => "missing_extension".to_string(),
        112 => "unrecognized_name".to_string(),
        other => format!("alert_{other}"),
    }
}

fn fill_random(buf: &mut [u8]) -> Result<()> {
    getrandom::getrandom(buf).map_err(|e| anyhow!("OS RNG error: {e}"))
}

/// Generates a genuine FIPS 203 ML-KEM-768 keypair returning `(dk, ek_bytes)`.
fn generate_real_mlkem768_keypair() -> (DecapsulationKey<MlKem768>, Vec<u8>) {
    let (dk, ek): (DecapsulationKey<MlKem768>, EncapsulationKey<MlKem768>) =
        MlKem768::generate_keypair();
    (dk, ek.to_bytes().to_vec())
}

/// Generates a genuine RFC 7748 X25519 ephemeral keypair returning `(secret, pub_bytes)`.
fn generate_real_x25519_keypair() -> (EphemeralSecret, [u8; X25519_PUB_LEN]) {
    let secret = EphemeralSecret::random();
    let pub_bytes = X25519PublicKey::from(&secret).to_bytes();
    (secret, pub_bytes)
}

#[cfg(test)]
fn generate_real_mlkem768_ek() -> Vec<u8> {
    generate_real_mlkem768_keypair().1
}

fn push_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn push_u24(out: &mut Vec<u8>, v: usize) {
    let b = (v as u32).to_be_bytes();
    out.extend_from_slice(&b[1..4]);
}

fn push_ext(out: &mut Vec<u8>, ext_type: u16, payload: &[u8]) -> Result<()> {
    let len = u16::try_from(payload.len())
        .map_err(|_| anyhow!("TLS extension 0x{ext_type:04X} exceeds 65535B"))?;
    push_u16(out, ext_type);
    push_u16(out, len);
    out.extend_from_slice(payload);
    Ok(())
}

fn build_sni_extension(sni: &str) -> Result<Vec<u8>> {
    let name = sni.as_bytes();
    if name.len() > 255 {
        bail!(
            "SNI hostname exceeds RFC 6066 255-byte limit: {}",
            name.len()
        );
    }
    let entry_len = 1 + 2 + name.len();
    let mut payload = Vec::with_capacity(2 + entry_len);
    push_u16(&mut payload, entry_len as u16);
    payload.push(0x00); // host_name
    push_u16(&mut payload, name.len() as u16);
    payload.extend_from_slice(name);
    Ok(payload)
}

fn build_supported_groups_extension(groups: &[u16]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(2 + groups.len() * 2);
    push_u16(&mut payload, (groups.len() * 2) as u16);
    for g in groups {
        push_u16(&mut payload, *g);
    }
    payload
}

fn build_sig_algs_extension() -> Vec<u8> {
    let algs: &[u16] = &[
        0x0403, // ecdsa_secp256r1_sha256
        0x0503, // ecdsa_secp384r1_sha384
        0x0807, // ed25519
        0x0804, // rsa_pss_rsae_sha256
        0x0805, // rsa_pss_rsae_sha384
        0x0806, // rsa_pss_rsae_sha512
        0x0401, // rsa_pkcs1_sha256
        0x0501, // rsa_pkcs1_sha384
        0x0601, // rsa_pkcs1_sha512
    ];
    let mut payload = Vec::with_capacity(2 + algs.len() * 2);
    push_u16(&mut payload, (algs.len() * 2) as u16);
    for a in algs {
        push_u16(&mut payload, *a);
    }
    payload
}

pub fn build_client_hello(sni: &str, profile: ProbeProfile) -> Result<ClientHelloPacket> {
    Ok(build_client_hello_with_secrets(sni, profile)?.0)
}

pub fn build_client_hello_with_secrets(
    sni: &str,
    profile: ProbeProfile,
) -> Result<(ClientHelloPacket, ClientSecrets)> {
    let mut secrets = ClientSecrets {
        mlkem_dk: None,
        hybrid_x25519: None,
        classical_x25519: None,
    };
    let mut random = [0u8; 32];
    fill_random(&mut random)?;
    let mut session_id = [0u8; 32];
    fill_random(&mut session_id)?;

    let mut body = Vec::with_capacity(1600);
    // legacy_version = TLS 1.2 (0x0303)
    push_u16(&mut body, TLS_VERSION_1_2);
    body.extend_from_slice(&random);
    // legacy_session_id (32 bytes for RFC 8446 middlebox compatibility)
    body.push(session_id.len() as u8);
    body.extend_from_slice(&session_id);

    // Cipher suites (TLS 1.3 + common TLS 1.2 ECDHE suites + SCSV)
    let suites: &[u16] = match profile {
        ProbeProfile::Tls12CertExtract => &[0xC02B, 0xC02C, 0xC02F, 0xC030, 0xCCA9, 0xCCA8, 0x00FF],
        _ => &[
            0x1301, 0x1302, 0x1303, 0xC02B, 0xC02C, 0xC02F, 0xC030, 0xCCA9, 0xCCA8, 0x00FF,
        ],
    };
    push_u16(&mut body, (suites.len() * 2) as u16);
    for cs in suites {
        push_u16(&mut body, *cs);
    }

    // legacy_compression_methods: null only
    body.push(1);
    body.push(0);

    // Extensions
    let mut exts = Vec::with_capacity(1400);
    if !sni.is_empty() && sni.parse::<std::net::IpAddr>().is_err() {
        push_ext(&mut exts, 0x0000, &build_sni_extension(sni)?)?;
    }

    // ec_point_formats (uncompressed) for TLS 1.2 friendliness
    push_ext(&mut exts, 0x000B, &[1, 0])?;
    push_ext(&mut exts, 0x000D, &build_sig_algs_extension())?;

    let mut key_share_bytes = 0usize;
    match profile {
        ProbeProfile::HybridPqc => {
            let groups = [
                GROUP_X25519_MLKEM768,
                GROUP_X25519,
                GROUP_SECP256R1,
                GROUP_SECP384R1,
            ];
            push_ext(
                &mut exts,
                0x000A,
                &build_supported_groups_extension(&groups),
            )?;
            // supported_versions: TLS 1.3, TLS 1.2
            push_ext(&mut exts, 0x002B, &[4, 0x03, 0x04, 0x03, 0x03])?;

            let (dk, mut ek_plus_x25519) = generate_real_mlkem768_keypair();
            let (hyb_x_sk, hyb_x_pk) = generate_real_x25519_keypair();
            ek_plus_x25519.extend_from_slice(&hyb_x_pk);

            let (cls_x_sk, x25519_fallback) = generate_real_x25519_keypair();
            secrets.mlkem_dk = Some(dk);
            secrets.hybrid_x25519 = Some(hyb_x_sk);
            secrets.classical_x25519 = Some(cls_x_sk);

            let mut shares =
                Vec::with_capacity(2 + 4 + ek_plus_x25519.len() + 4 + x25519_fallback.len());
            let entries_len = 4 + ek_plus_x25519.len() + 4 + x25519_fallback.len();
            push_u16(&mut shares, entries_len as u16);
            // Primary hybrid key share: X25519MLKEM768 (1,216 bytes)
            push_u16(&mut shares, GROUP_X25519_MLKEM768);
            push_u16(&mut shares, ek_plus_x25519.len() as u16);
            shares.extend_from_slice(&ek_plus_x25519);
            // Classical fallback key share: x25519 (32 bytes)
            push_u16(&mut shares, GROUP_X25519);
            push_u16(&mut shares, x25519_fallback.len() as u16);
            shares.extend_from_slice(&x25519_fallback);

            key_share_bytes = ek_plus_x25519.len();
            push_ext(&mut exts, 0x0033, &shares)?;
        }
        ProbeProfile::HybridOnly => {
            let groups = [
                GROUP_X25519_MLKEM768,
                GROUP_X25519,
                GROUP_SECP256R1,
                GROUP_SECP384R1,
            ];
            push_ext(
                &mut exts,
                0x000A,
                &build_supported_groups_extension(&groups),
            )?;
            push_ext(&mut exts, 0x002B, &[4, 0x03, 0x04, 0x03, 0x03])?;

            let (dk, mut ek_plus_x25519) = generate_real_mlkem768_keypair();
            let (hyb_x_sk, hyb_x_pk) = generate_real_x25519_keypair();
            ek_plus_x25519.extend_from_slice(&hyb_x_pk);
            secrets.mlkem_dk = Some(dk);
            secrets.hybrid_x25519 = Some(hyb_x_sk);

            let mut shares = Vec::with_capacity(2 + 4 + ek_plus_x25519.len());
            push_u16(&mut shares, (4 + ek_plus_x25519.len()) as u16);
            push_u16(&mut shares, GROUP_X25519_MLKEM768);
            push_u16(&mut shares, ek_plus_x25519.len() as u16);
            shares.extend_from_slice(&ek_plus_x25519);

            key_share_bytes = ek_plus_x25519.len();
            push_ext(&mut exts, 0x0033, &shares)?;
        }
        ProbeProfile::P256Only => {
            let groups = [GROUP_SECP256R1, GROUP_SECP384R1];
            push_ext(
                &mut exts,
                0x000A,
                &build_supported_groups_extension(&groups),
            )?;
            push_ext(&mut exts, 0x002B, &[4, 0x03, 0x04, 0x03, 0x03])?;

            // Uncompressed P-256 generator point G (always a valid curve point for probing).
            const P256_G: [u8; 65] = [
                0x04, 0x6B, 0x17, 0xD1, 0xF2, 0xE1, 0x2C, 0x42, 0x47, 0xF8, 0xBC, 0xE6, 0xE5, 0x63,
                0xA4, 0x40, 0xF2, 0x77, 0x03, 0x7D, 0x81, 0x2D, 0xEB, 0x33, 0xA0, 0xF4, 0xA1, 0x39,
                0x45, 0xD8, 0x98, 0xC2, 0x96, 0x4F, 0xE3, 0x42, 0xE2, 0xFE, 0x1A, 0x7F, 0x9B, 0x8E,
                0xE7, 0xEB, 0x4A, 0x7C, 0x0F, 0x9E, 0x16, 0x2B, 0xCE, 0x33, 0x57, 0x6B, 0x31, 0x5E,
                0xCE, 0xCB, 0xB6, 0x40, 0x68, 0x37, 0xBF, 0x51, 0xF5,
            ];
            let mut shares = Vec::with_capacity(2 + 4 + P256_G.len());
            push_u16(&mut shares, (4 + P256_G.len()) as u16);
            push_u16(&mut shares, GROUP_SECP256R1);
            push_u16(&mut shares, P256_G.len() as u16);
            shares.extend_from_slice(&P256_G);

            key_share_bytes = P256_G.len();
            push_ext(&mut exts, 0x0033, &shares)?;
        }
        ProbeProfile::ClassicalOnly => {
            let groups = [GROUP_X25519, GROUP_SECP256R1, GROUP_SECP384R1];
            push_ext(
                &mut exts,
                0x000A,
                &build_supported_groups_extension(&groups),
            )?;
            push_ext(&mut exts, 0x002B, &[4, 0x03, 0x04, 0x03, 0x03])?;

            let (cls_x_sk, x25519_key) = generate_real_x25519_keypair();
            secrets.classical_x25519 = Some(cls_x_sk);
            let mut shares = Vec::with_capacity(2 + 4 + x25519_key.len());
            push_u16(&mut shares, (4 + x25519_key.len()) as u16);
            push_u16(&mut shares, GROUP_X25519);
            push_u16(&mut shares, x25519_key.len() as u16);
            shares.extend_from_slice(&x25519_key);

            key_share_bytes = x25519_key.len();
            push_ext(&mut exts, 0x0033, &shares)?;
        }
        ProbeProfile::Tls12CertExtract => {
            let groups = [GROUP_X25519, GROUP_SECP256R1, GROUP_SECP384R1];
            push_ext(
                &mut exts,
                0x000A,
                &build_supported_groups_extension(&groups),
            )?;
            push_ext(&mut exts, 0x002B, &[2, 0x03, 0x03])?;
        }
    }

    let exts_len =
        u16::try_from(exts.len()).map_err(|_| anyhow!("ClientHello extensions exceed 65535B"))?;
    push_u16(&mut body, exts_len);
    body.extend_from_slice(&exts);

    // Wrap in Handshake header (type = 0x01 ClientHello)
    let mut handshake = Vec::with_capacity(4 + body.len());
    handshake.push(0x01);
    push_u24(&mut handshake, body.len());
    handshake.extend_from_slice(&body);

    // Wrap in TLSPlaintext record (type = 0x16 Handshake, legacy_record_version = 0x0301)
    let mut record = Vec::with_capacity(5 + handshake.len());
    record.push(0x16);
    push_u16(&mut record, 0x0301);
    push_u16(&mut record, handshake.len() as u16);
    record.extend_from_slice(&handshake);

    let total_bytes = record.len();
    Ok((
        ClientHelloPacket {
            record,
            key_share_bytes,
            total_bytes,
        },
        secrets,
    ))
}

fn read_u16(data: &[u8], off: usize) -> Result<u16> {
    if off + 2 > data.len() {
        bail!("truncated u16 at offset {off}");
    }
    Ok(u16::from_be_bytes([data[off], data[off + 1]]))
}

fn read_u24(data: &[u8], off: usize) -> Result<usize> {
    if off + 3 > data.len() {
        bail!("truncated u24 at offset {off}");
    }
    Ok(((data[off] as usize) << 16) | ((data[off + 1] as usize) << 8) | (data[off + 2] as usize))
}

/// Parses the first TLS record (`ServerHello` or `Alert`) received from the server.
pub fn parse_server_record(content_type: u8, payload: &[u8]) -> Result<ServerResponse> {
    if content_type == 0x15 {
        if payload.len() < 2 {
            bail!("truncated TLS alert record");
        }
        return Ok(ServerResponse::Alert(TlsAlert {
            level: payload[0],
            description: payload[1],
        }));
    }
    if content_type != 0x16 {
        return Ok(ServerResponse::UnexpectedRecord {
            content_type,
            len: payload.len(),
        });
    }
    if payload.len() < 4 || payload[0] != 0x02 {
        bail!(
            "expected ServerHello handshake (0x02), got {:?}",
            payload.first()
        );
    }

    let hs_len = read_u24(payload, 1)?;
    let hs_end = 4 + hs_len;
    if hs_end > payload.len() {
        bail!(
            "truncated ServerHello handshake ({} > {})",
            hs_end,
            payload.len()
        );
    }
    let body = &payload[4..hs_end];
    let mut off = 0;

    let legacy_version = read_u16(body, off)?;
    off += 2;

    if off + 32 > body.len() {
        bail!("truncated ServerHello.random");
    }
    let is_hrr = body[off..off + 32] == HELLO_RETRY_REQUEST_RANDOM;
    off += 32;

    let sid_len = *body
        .get(off)
        .ok_or_else(|| anyhow!("missing session_id len"))? as usize;
    if sid_len > 32 {
        bail!("invalid ServerHello session_id length: {sid_len}");
    }
    off += 1 + sid_len;
    if off > body.len() {
        bail!("truncated session_id");
    }

    let cipher_suite = read_u16(body, off)?;
    off += 2;

    // compression_method (1 byte, MUST be 0x00 per RFC 8446 §4.1.3)
    let comp = *body
        .get(off)
        .ok_or_else(|| anyhow!("missing ServerHello compression_method"))?;
    if comp != 0x00 {
        bail!("unexpected ServerHello compression_method: 0x{comp:02X}");
    }
    off += 1;

    let mut negotiated_version = legacy_version;
    let mut selected_group: Option<u16> = None;
    let mut key_exchange: Option<Vec<u8>> = None;
    let mut cookie: Option<Vec<u8>> = None;
    let mut seen_exts = std::collections::HashSet::new();

    if off < body.len() {
        let exts_len = read_u16(body, off)? as usize;
        off += 2;
        let exts_end = off
            .checked_add(exts_len)
            .ok_or_else(|| anyhow!("ServerHello extensions length overflow"))?;
        if exts_end != body.len() {
            bail!(
                "invalid ServerHello extensions length ({exts_end} != {})",
                body.len()
            );
        }
        while off < exts_end {
            let ext_type = read_u16(body, off)?;
            let ext_len = read_u16(body, off + 2)? as usize;
            off += 4;
            let next_off = off
                .checked_add(ext_len)
                .ok_or_else(|| anyhow!("ServerHello extension overflow"))?;
            if next_off > exts_end {
                bail!("truncated ServerHello extension 0x{ext_type:04X}");
            }
            if !seen_exts.insert(ext_type) {
                bail!("duplicate ServerHello extension 0x{ext_type:04X}");
            }
            let ext_data = &body[off..next_off];
            match ext_type {
                0x002B => {
                    if ext_data.len() != 2 {
                        bail!("invalid supported_versions length in ServerHello");
                    }
                    negotiated_version = read_u16(ext_data, 0)?;
                }
                0x002C => {
                    if ext_data.len() < 2 {
                        bail!("truncated cookie extension");
                    }
                    let clen = read_u16(ext_data, 0)? as usize;
                    if 2 + clen != ext_data.len() {
                        bail!("invalid cookie extension length");
                    }
                    cookie = Some(ext_data[2..2 + clen].to_vec());
                }
                0x0033 => {
                    if ext_data.len() < 2 {
                        bail!("truncated key_share extension");
                    }
                    selected_group = Some(read_u16(ext_data, 0)?);
                    if is_hrr {
                        if ext_data.len() != 2 {
                            bail!("unexpected trailing bytes in HRR key_share");
                        }
                    } else if ext_data.len() >= 4 {
                        let kx_len = read_u16(ext_data, 2)? as usize;
                        if 4 + kx_len != ext_data.len() {
                            bail!("invalid ServerHello key_share length");
                        }
                        key_exchange = Some(ext_data[4..4 + kx_len].to_vec());
                    } else {
                        bail!("truncated ServerHello key_share entry");
                    }
                }
                _ => {}
            }
            off = next_off;
        }
    }

    Ok(ServerResponse::ServerHello(ServerHelloInfo {
        negotiated_version,
        cipher_suite,
        selected_group,
        key_exchange,
        is_hello_retry_request: is_hrr,
        cookie,
        record_bytes: payload.len() + 5,
        handshake_len: hs_end,
    }))
}

/// Scans concatenated TLS 1.2 handshake stream bytes for a plaintext `Certificate` message (`0x0B`).
pub fn parse_tls12_certificate_message(
    handshake_stream: &[u8],
) -> Result<Option<PlaintextCertChain>> {
    let mut off = 0;
    while off + 4 <= handshake_stream.len() {
        let hs_type = handshake_stream[off];
        let hs_len = read_u24(handshake_stream, off + 1)?;
        let msg_end = off + 4 + hs_len;
        if msg_end > handshake_stream.len() {
            // Need more bytes from the network
            return Ok(None);
        }
        if hs_type == 0x0B {
            let body = &handshake_stream[off + 4..msg_end];
            let list_len = read_u24(body, 0)?;
            if 3 + list_len != body.len() {
                bail!("invalid TLS 1.2 Certificate list length");
            }
            let mut certs = Vec::new();
            let mut c_off = 3;
            let c_end = 3 + list_len;
            while c_off < c_end {
                if c_off + 3 > c_end {
                    bail!("truncated TLS 1.2 DER cert length");
                }
                let der_len = read_u24(body, c_off)?;
                c_off += 3;
                if der_len == 0 || c_off + der_len > c_end {
                    bail!("invalid or truncated DER certificate entry");
                }
                certs.push(body[c_off..c_off + der_len].to_vec());
                c_off += der_len;
            }
            return Ok(Some(PlaintextCertChain {
                handshake_bytes: 4 + hs_len,
                certs_der: certs,
            }));
        }
        off = msg_end;
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_client_hello_exceeds_single_eth_packet_and_passes_fips203_mod_q() {
        let pkt = build_client_hello("example.com", ProbeProfile::HybridPqc).unwrap();
        assert_eq!(pkt.key_share_bytes, X25519_MLKEM768_KEY_SHARE_LEN);
        assert!(
            pkt.total_bytes > 1300,
            "expected fat hybrid ClientHello, got {} bytes",
            pkt.total_bytes
        );
        // Verify record header is Handshake / legacy TLS 1.0
        assert_eq!(pkt.record[0], 0x16);
        assert_eq!(pkt.record[1], 0x03);
        assert_eq!(pkt.record[2], 0x01);

        // Verify genuine FIPS 203 ML-KEM-768 encapsulation key is 1,184 bytes and all
        // 12-bit polynomial coefficients in the first 1,152 bytes are < 3329.
        let ek = generate_real_mlkem768_ek();
        assert_eq!(ek.len(), MLKEM768_EK_LEN);
        for chunk in ek[..1152].as_chunks::<3>().0 {
            let c0 = (chunk[0] as u16) | (((chunk[1] & 0x0F) as u16) << 8);
            let c1 = (((chunk[1] >> 4) & 0x0F) as u16) | ((chunk[2] as u16) << 4);
            assert!(c0 < MLKEM_Q);
            assert!(c1 < MLKEM_Q);
        }
    }

    #[test]
    fn parses_tls13_server_hello_with_x25519_mlkem768() {
        let mut body = Vec::new();
        push_u16(&mut body, TLS_VERSION_1_2);
        body.extend_from_slice(&[0xAA; 32]); // random
        body.push(0); // empty session_id
        push_u16(&mut body, 0x1301); // TLS_AES_128_GCM_SHA256
        body.push(0); // compression

        let mut exts = Vec::new();
        push_ext(&mut exts, 0x002B, &TLS_VERSION_1_3.to_be_bytes()).unwrap();
        let mut ks = Vec::new();
        push_u16(&mut ks, GROUP_X25519_MLKEM768);
        push_u16(&mut ks, 4);
        ks.extend_from_slice(&[1, 2, 3, 4]);
        push_ext(&mut exts, 0x0033, &ks).unwrap();

        push_u16(&mut body, exts.len() as u16);
        body.extend_from_slice(&exts);

        let mut hs = vec![0x02];
        push_u24(&mut hs, body.len());
        hs.extend_from_slice(&body);

        match parse_server_record(0x16, &hs).unwrap() {
            ServerResponse::ServerHello(info) => {
                assert_eq!(info.negotiated_version, TLS_VERSION_1_3);
                assert_eq!(info.selected_group, Some(GROUP_X25519_MLKEM768));
                assert!(!info.is_hello_retry_request);
            }
            other => panic!("unexpected response: {other:?}"),
        }
    }

    #[test]
    fn detects_hello_retry_request_magic_random() {
        let mut body = Vec::new();
        push_u16(&mut body, TLS_VERSION_1_2);
        body.extend_from_slice(&HELLO_RETRY_REQUEST_RANDOM);
        body.push(0);
        push_u16(&mut body, 0x1302);
        body.push(0);

        let mut exts = Vec::new();
        push_ext(&mut exts, 0x002B, &TLS_VERSION_1_3.to_be_bytes()).unwrap();
        push_ext(&mut exts, 0x0033, &GROUP_X25519.to_be_bytes()).unwrap();
        push_u16(&mut body, exts.len() as u16);
        body.extend_from_slice(&exts);

        let mut hs = vec![0x02];
        push_u24(&mut hs, body.len());
        hs.extend_from_slice(&body);

        match parse_server_record(0x16, &hs).unwrap() {
            ServerResponse::ServerHello(info) => {
                assert!(info.is_hello_retry_request);
                assert_eq!(info.selected_group, Some(GROUP_X25519));
            }
            other => panic!("unexpected response: {other:?}"),
        }
    }
}
