//! Pure-Rust TLS 1.3 handshake key-schedule & record decryption for extracting encrypted
//! `Certificate` chains from TLS 1.3-only endpoints (zero C / OpenSSL / `aws-lc-rs`).
//!
//! Supports:
//! - Hybrid `X25519MLKEM768` (`0x11EC`, RFC 10024: `mlkem_ss || x25519_ss`)
//! - Classical `x25519` (`0x001D`)
//! - Cipher suites: `TLS_AES_128_GCM_SHA256` (`0x1301`), `TLS_AES_256_GCM_SHA384` (`0x1302`),
//!   `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`)

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes128Gcm, Aes256Gcm,
};
use anyhow::{anyhow, bail, Result};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use ml_kem::{kem::Decapsulate, Ciphertext, DecapsulationKey, MlKem768};
use sha2::{Digest, Sha256, Sha384};
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};

use crate::tls_wire::{PlaintextCertChain, GROUP_X25519, GROUP_X25519_MLKEM768};

pub struct ClientSecrets {
    pub mlkem_dk: Option<DecapsulationKey<MlKem768>>,
    pub hybrid_x25519: Option<EphemeralSecret>,
    pub classical_x25519: Option<EphemeralSecret>,
}

fn hkdf_expand_label_sha256(
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let mut info = Vec::with_capacity(2 + 1 + 6 + label.len() + 1 + context.len());
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    let full_label_len = 6 + label.len();
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    let hk = Hkdf::<Sha256>::from_prk(secret).map_err(|_| anyhow!("invalid SHA-256 PRK"))?;
    hk.expand(&info, out)
        .map_err(|_| anyhow!("HKDF-Expand-Label SHA-256 failed"))
}

fn hkdf_expand_label_sha384(
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let mut info = Vec::with_capacity(2 + 1 + 6 + label.len() + 1 + context.len());
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    let full_label_len = 6 + label.len();
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    let hk = Hkdf::<Sha384>::from_prk(secret).map_err(|_| anyhow!("invalid SHA-384 PRK"))?;
    hk.expand(&info, out)
        .map_err(|_| anyhow!("HKDF-Expand-Label SHA-384 failed"))
}

pub fn compute_shared_secret(
    secrets: ClientSecrets,
    selected_group: u16,
    server_key_exchange: &[u8],
) -> Result<Vec<u8>> {
    match selected_group {
        GROUP_X25519_MLKEM768 => {
            if server_key_exchange.len() != 1088 + 32 {
                bail!(
                    "expected 1120B X25519MLKEM768 server share, got {}B",
                    server_key_exchange.len()
                );
            }
            let dk = secrets
                .mlkem_dk
                .ok_or_else(|| anyhow!("missing ML-KEM-768 decapsulation key"))?;
            let x_priv = secrets
                .hybrid_x25519
                .ok_or_else(|| anyhow!("missing hybrid X25519 secret"))?;

            let ct_bytes: [u8; 1088] = server_key_exchange[..1088].try_into()?;
            let ct = Ciphertext::<MlKem768>::from(ct_bytes);
            let mlkem_ss = dk.decapsulate(&ct);

            let srv_x: [u8; 32] = server_key_exchange[1088..1120].try_into()?;
            let x_ss = x_priv.diffie_hellman(&X25519PublicKey::from(srv_x));
            if !x_ss.was_contributory() {
                bail!("non-contributory X25519 shared secret (low-order/zero point)");
            }

            let mut combined = Vec::with_capacity(64);
            combined.extend_from_slice(mlkem_ss.as_slice());
            combined.extend_from_slice(x_ss.as_bytes());
            Ok(combined)
        }
        GROUP_X25519 => {
            if server_key_exchange.len() != 32 {
                bail!(
                    "expected 32B x25519 server share, got {}B",
                    server_key_exchange.len()
                );
            }
            let x_priv = secrets
                .classical_x25519
                .ok_or_else(|| anyhow!("missing classical X25519 secret"))?;
            let srv_x: [u8; 32] = server_key_exchange.try_into()?;
            let x_ss = x_priv.diffie_hellman(&X25519PublicKey::from(srv_x));
            if !x_ss.was_contributory() {
                bail!("non-contributory X25519 shared secret (low-order/zero point)");
            }
            Ok(x_ss.as_bytes().to_vec())
        }
        other => bail!("TLS 1.3 decryption unsupported for group 0x{other:04X}"),
    }
}

pub enum HandshakeCipher {
    Aes128Gcm { key: [u8; 16], iv: [u8; 12] },
    Aes256Gcm { key: [u8; 32], iv: [u8; 12] },
    ChaCha20Poly1305 { key: [u8; 32], iv: [u8; 12] },
}

pub fn derive_server_handshake_cipher(
    cipher_suite: u16,
    shared_secret: &[u8],
    client_hello_hs: &[u8],
    server_hello_hs: &[u8],
) -> Result<HandshakeCipher> {
    match cipher_suite {
        0x1301 | 0x1303 => {
            let zero = [0u8; 32];
            let (early_secret, _) = Hkdf::<Sha256>::extract(Some(&zero), &zero);
            let empty_hash = Sha256::digest([]);
            let mut derived = [0u8; 32];
            hkdf_expand_label_sha256(&early_secret, b"derived", &empty_hash, &mut derived)?;
            let (hs_secret, _) = Hkdf::<Sha256>::extract(Some(&derived), shared_secret);

            let mut th = Sha256::new();
            th.update(client_hello_hs);
            th.update(server_hello_hs);
            let transcript_hash = th.finalize();

            let mut s_hs_traffic = [0u8; 32];
            hkdf_expand_label_sha256(
                &hs_secret,
                b"s hs traffic",
                &transcript_hash,
                &mut s_hs_traffic,
            )?;
            let mut iv = [0u8; 12];
            hkdf_expand_label_sha256(&s_hs_traffic, b"iv", &[], &mut iv)?;
            if cipher_suite == 0x1301 {
                let mut key = [0u8; 16];
                hkdf_expand_label_sha256(&s_hs_traffic, b"key", &[], &mut key)?;
                Ok(HandshakeCipher::Aes128Gcm { key, iv })
            } else {
                let mut key = [0u8; 32];
                hkdf_expand_label_sha256(&s_hs_traffic, b"key", &[], &mut key)?;
                Ok(HandshakeCipher::ChaCha20Poly1305 { key, iv })
            }
        }
        0x1302 => {
            let zero = [0u8; 48];
            let (early_secret, _) = Hkdf::<Sha384>::extract(Some(&zero), &zero);
            let empty_hash = Sha384::digest([]);
            let mut derived = [0u8; 48];
            hkdf_expand_label_sha384(&early_secret, b"derived", &empty_hash, &mut derived)?;
            let (hs_secret, _) = Hkdf::<Sha384>::extract(Some(&derived), shared_secret);

            let mut th = Sha384::new();
            th.update(client_hello_hs);
            th.update(server_hello_hs);
            let transcript_hash = th.finalize();

            let mut s_hs_traffic = [0u8; 48];
            hkdf_expand_label_sha384(
                &hs_secret,
                b"s hs traffic",
                &transcript_hash,
                &mut s_hs_traffic,
            )?;
            let mut key = [0u8; 32];
            let mut iv = [0u8; 12];
            hkdf_expand_label_sha384(&s_hs_traffic, b"key", &[], &mut key)?;
            hkdf_expand_label_sha384(&s_hs_traffic, b"iv", &[], &mut iv)?;
            Ok(HandshakeCipher::Aes256Gcm { key, iv })
        }
        other => bail!("unsupported TLS 1.3 cipher suite 0x{other:04X}"),
    }
}

fn xor_nonce(iv: &[u8; 12], seq: u64) -> [u8; 12] {
    let mut nonce = *iv;
    let seq_bytes = seq.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= seq_bytes[i];
    }
    nonce
}

/// Decrypts one TLS 1.3 `ApplicationData` record and returns `(inner_content_type, plaintext)`.
pub fn decrypt_record(
    cipher: &HandshakeCipher,
    seq: u64,
    header: &[u8; 5],
    ciphertext: &[u8],
) -> Result<(u8, Vec<u8>)> {
    let payload = Payload {
        msg: ciphertext,
        aad: header,
    };
    let mut pt = match cipher {
        HandshakeCipher::Aes128Gcm { key, iv } => {
            let c = Aes128Gcm::new(key.into());
            let nonce = xor_nonce(iv, seq).into();
            c.decrypt(&nonce, payload)
                .map_err(|_| anyhow!("AES-128-GCM decrypt failed (seq={seq})"))?
        }
        HandshakeCipher::Aes256Gcm { key, iv } => {
            let c = Aes256Gcm::new(key.into());
            let nonce = xor_nonce(iv, seq).into();
            c.decrypt(&nonce, payload)
                .map_err(|_| anyhow!("AES-256-GCM decrypt failed (seq={seq})"))?
        }
        HandshakeCipher::ChaCha20Poly1305 { key, iv } => {
            let c = ChaCha20Poly1305::new(key.into());
            let nonce = xor_nonce(iv, seq).into();
            c.decrypt(&nonce, payload)
                .map_err(|_| anyhow!("ChaCha20-Poly1305 decrypt failed (seq={seq})"))?
        }
    };

    // RFC 8446 §5.4: strip zero padding, last non-zero byte is inner content type.
    while pt.last() == Some(&0) {
        pt.pop();
    }
    let inner_ct = pt
        .pop()
        .ok_or_else(|| anyhow!("empty TLS 1.3 inner plaintext"))?;
    if pt.len() > 16_384 {
        bail!("TLS 1.3 inner plaintext exceeds 16384B limit: {}", pt.len());
    }
    Ok((inner_ct, pt))
}

fn read_u24(data: &[u8], off: usize) -> Result<usize> {
    if off + 3 > data.len() {
        bail!("truncated u24 at offset {off}");
    }
    Ok(((data[off] as usize) << 16) | ((data[off + 1] as usize) << 8) | (data[off + 2] as usize))
}

/// Scans decrypted TLS 1.3 handshake bytes for a `Certificate` message (`0x0B`).
pub fn parse_tls13_certificate_message(
    handshake_stream: &[u8],
) -> Result<Option<PlaintextCertChain>> {
    let mut off = 0;
    while off + 4 <= handshake_stream.len() {
        let hs_type = handshake_stream[off];
        let hs_len = read_u24(handshake_stream, off + 1)?;
        let msg_end = off + 4 + hs_len;
        if msg_end > handshake_stream.len() {
            return Ok(None);
        }
        if hs_type == 0x0B {
            let body = &handshake_stream[off + 4..msg_end];
            if body.is_empty() {
                bail!("empty TLS 1.3 Certificate message");
            }
            let ctx_len = body[0] as usize;
            if ctx_len != 0 {
                bail!("non-empty TLS 1.3 server certificate_request_context ({ctx_len}B)");
            }
            let list_off = 1 + ctx_len;
            if list_off + 3 > body.len() {
                bail!("truncated TLS 1.3 Certificate list");
            }
            let list_len = read_u24(body, list_off)?;
            let mut c_off = list_off + 3;
            let c_end = c_off
                .checked_add(list_len)
                .ok_or_else(|| anyhow!("TLS 1.3 Certificate list length overflow"))?;
            if c_end != body.len() {
                bail!("invalid TLS 1.3 Certificate list length");
            }
            let mut certs = Vec::new();
            while c_off < c_end {
                if c_off + 3 > c_end {
                    bail!("truncated TLS 1.3 DER cert length");
                }
                let der_len = read_u24(body, c_off)?;
                c_off += 3;
                if der_len == 0 {
                    bail!("empty TLS 1.3 DER cert entry");
                }
                let next_der = c_off
                    .checked_add(der_len)
                    .ok_or_else(|| anyhow!("TLS 1.3 DER cert length overflow"))?;
                if next_der > c_end {
                    bail!("truncated TLS 1.3 DER cert entry");
                }
                certs.push(body[c_off..next_der].to_vec());
                c_off = next_der;
                // Per-certificate extensions (2-byte length + data)
                if c_off + 2 > c_end {
                    bail!("truncated TLS 1.3 cert extensions length");
                }
                let ext_len = u16::from_be_bytes([body[c_off], body[c_off + 1]]) as usize;
                let next_off = c_off
                    .checked_add(2 + ext_len)
                    .ok_or_else(|| anyhow!("TLS 1.3 cert extensions overflow"))?;
                if next_off > c_end {
                    bail!("truncated TLS 1.3 cert extensions payload");
                }
                c_off = next_off;
            }
            if c_off != c_end {
                bail!("trailing bytes in TLS 1.3 Certificate list");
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
