//! Async Tokio multi-probe engine executing:
//! 1. Full hybrid `X25519MLKEM768` ClientHello
//! 2. TCP-split fragmented hybrid ClientHello (catches single-`read()` & middlebox failures)
//! 3. Classical `X25519`-only baseline comparison
//! 4. Plaintext TLS 1.2 `Certificate` chain extraction for SC-081v3 / byte-size auditing

use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::cert_audit::{audit_cert_chain, CertAudit};
use crate::report::{ProbeOutcome, ScanResult, TargetVerdict};
use crate::tls13_decrypt::{
    compute_shared_secret, decrypt_record, derive_server_handshake_cipher,
    parse_tls13_certificate_message,
};
use crate::tls_wire::{
    alert_name, build_client_hello, build_client_hello_with_secrets, cipher_suite_name, group_name,
    is_pqc_hybrid_group, parse_server_record, parse_tls12_certificate_message, version_name,
    PlaintextCertChain, ProbeProfile, ServerResponse, TLS_VERSION_1_3,
};

#[derive(Debug, Clone)]
pub struct ProbeConfig {
    pub default_port: u16,
    pub timeout_ms: u64,
    pub split_at: usize,
    pub split_delay_ms: u64,
    pub inspect_certs: bool,
}

impl Default for ProbeConfig {
    fn default() -> Self {
        Self {
            default_port: 443,
            timeout_ms: 5000,
            split_at: 512,
            split_delay_ms: 15,
            inspect_certs: true,
        }
    }
}

pub fn format_socket_addr(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

pub fn parse_target(raw: &str, default_port: u16) -> (String, u16) {
    let trimmed = raw.trim();
    let without_scheme = if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("https://") {
        &trimmed[8..]
    } else if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://") {
        &trimmed[7..]
    } else {
        trimmed
    };
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim();
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);

    if let Some(rest) = host_port.strip_prefix('[') {
        if let Some((host, after)) = rest.split_once(']') {
            let port = after
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(default_port);
            return (host.to_string(), port);
        }
    }

    if host_port.matches(':').count() > 1 {
        // Bare IPv6 literal without brackets
        return (host_port.to_string(), default_port);
    }

    if let Some((host, port_str)) = host_port.rsplit_once(':') {
        if let Ok(port) = port_str.parse::<u16>() {
            return (host.to_string(), port);
        }
    }
    (host_port.to_string(), default_port)
}

async fn read_tls_record_raw(stream: &mut TcpStream) -> Result<([u8; 5], Vec<u8>)> {
    let mut header = [0u8; 5];
    stream
        .read_exact(&mut header)
        .await
        .context("reading TLS record header")?;
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if len > 18432 {
        bail!("TLS record exceeds RFC maximum length: {len}");
    }
    let mut payload = vec![0u8; len];
    stream
        .read_exact(&mut payload)
        .await
        .context("reading TLS record payload")?;
    Ok((header, payload))
}

async fn read_tls_record(stream: &mut TcpStream) -> Result<(u8, Vec<u8>)> {
    let (header, payload) = read_tls_record_raw(stream).await?;
    Ok((header[0], payload))
}

async fn run_single_hello(
    host: &str,
    port: u16,
    profile: ProbeProfile,
    split: Option<(usize, u64)>,
    timeout_ms: u64,
) -> ProbeOutcome {
    let pkt = match build_client_hello(host, profile) {
        Ok(p) => p,
        Err(e) => return ProbeOutcome::error(0, 0, format!("build ClientHello failed: {e}")),
    };

    let dur = Duration::from_millis(timeout_ms);
    let started = Instant::now();
    let addr = format_socket_addr(host, port);

    let fut = async {
        let mut stream = TcpStream::connect(&addr)
            .await
            .with_context(|| format!("TCP connect to {addr}"))?;
        let _ = stream.set_nodelay(true);

        if let Some((split_at, delay_ms)) = split {
            if split_at >= pkt.record.len() {
                eprintln!(
                    "warn: --split-at {split_at} exceeds ClientHello size {}B; clamping",
                    pkt.record.len()
                );
            }
            let idx = split_at.clamp(1, pkt.record.len().saturating_sub(1));
            stream
                .write_all(&pkt.record[..idx])
                .await
                .context("write ClientHello segment 1")?;
            stream.flush().await.context("flush segment 1")?;
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
            stream
                .write_all(&pkt.record[idx..])
                .await
                .context("write ClientHello segment 2")?;
            stream.flush().await.context("flush segment 2")?;
        } else {
            stream
                .write_all(&pkt.record)
                .await
                .context("write ClientHello")?;
            stream.flush().await.context("flush ClientHello")?;
        }

        let (ct, payload) = read_tls_record(&mut stream).await?;
        parse_server_record(ct, &payload)
    };

    match timeout(dur, fut).await {
        Err(_) => ProbeOutcome::timeout(
            pkt.total_bytes,
            pkt.key_share_bytes,
            started.elapsed().as_millis() as u64,
        ),
        Ok(Err(e)) => ProbeOutcome {
            status: "error".to_string(),
            client_hello_bytes: pkt.total_bytes,
            key_share_bytes: pkt.key_share_bytes,
            server_hello_bytes: None,
            tls_version: None,
            cipher_suite: None,
            selected_group: None,
            selected_group_id: None,
            is_pqc_hybrid: false,
            is_hrr: false,
            latency_ms: started.elapsed().as_millis() as u64,
            error: Some(e.to_string()),
        },
        Ok(Ok(ServerResponse::ServerHello(sh))) => ProbeOutcome {
            status: if sh.is_hello_retry_request {
                "hrr".to_string()
            } else {
                "ok".to_string()
            },
            client_hello_bytes: pkt.total_bytes,
            key_share_bytes: pkt.key_share_bytes,
            server_hello_bytes: Some(sh.record_bytes),
            tls_version: Some(version_name(sh.negotiated_version).to_string()),
            cipher_suite: Some(cipher_suite_name(sh.cipher_suite)),
            selected_group: sh.selected_group.map(group_name),
            selected_group_id: sh.selected_group,
            is_pqc_hybrid: sh.selected_group.map(is_pqc_hybrid_group).unwrap_or(false),
            is_hrr: sh.is_hello_retry_request,
            latency_ms: started.elapsed().as_millis() as u64,
            error: None,
        },
        Ok(Ok(ServerResponse::Alert(alert))) => ProbeOutcome {
            status: "alert".to_string(),
            client_hello_bytes: pkt.total_bytes,
            key_share_bytes: pkt.key_share_bytes,
            server_hello_bytes: None,
            tls_version: None,
            cipher_suite: None,
            selected_group: None,
            selected_group_id: None,
            is_pqc_hybrid: false,
            is_hrr: false,
            latency_ms: started.elapsed().as_millis() as u64,
            error: Some(format!(
                "TLS alert (level={}, {})",
                alert.level,
                alert_name(alert.description)
            )),
        },
        Ok(Ok(ServerResponse::UnexpectedRecord { content_type, len })) => ProbeOutcome::error(
            pkt.total_bytes,
            pkt.key_share_bytes,
            format!("unexpected TLS record content_type=0x{content_type:02X}, len={len}"),
        ),
    }
}

async fn fetch_tls13_cert_chain(
    host: &str,
    port: u16,
    timeout_ms: u64,
) -> Result<PlaintextCertChain> {
    let (pkt, secrets) = build_client_hello_with_secrets(host, ProbeProfile::HybridPqc)?;
    let addr = format_socket_addr(host, port);
    let fut = async {
        let mut stream = TcpStream::connect(&addr).await?;
        let _ = stream.set_nodelay(true);
        stream.write_all(&pkt.record).await?;
        stream.flush().await?;

        let (ct, sh_payload) = read_tls_record(&mut stream).await?;
        let sh = match parse_server_record(ct, &sh_payload)? {
            ServerResponse::ServerHello(info) => info,
            ServerResponse::Alert(a) => {
                bail!("TLS 1.3 cert probe alert: {}", alert_name(a.description))
            }
            ServerResponse::UnexpectedRecord { content_type, len } => {
                bail!("unexpected record 0x{content_type:02X} ({len}B)")
            }
        };
        if sh.negotiated_version != TLS_VERSION_1_3 {
            bail!(
                "server selected {} instead of TLS 1.3",
                version_name(sh.negotiated_version)
            );
        }
        if sh.is_hello_retry_request {
            bail!("server sent HelloRetryRequest during TLS 1.3 cert extraction");
        }
        let group = sh
            .selected_group
            .ok_or_else(|| anyhow::anyhow!("missing selected_group in TLS 1.3 ServerHello"))?;
        let server_kx = sh
            .key_exchange
            .ok_or_else(|| anyhow::anyhow!("missing key_exchange in TLS 1.3 ServerHello"))?;

        let shared_secret = compute_shared_secret(secrets, group, &server_kx)?;
        // Hash strictly the ServerHello handshake message (exclude any coalesced trailing bytes).
        let cipher = derive_server_handshake_cipher(
            sh.cipher_suite,
            &shared_secret,
            &pkt.record[5..],
            &sh_payload[..sh.handshake_len],
        )?;

        let mut hs_buf = Vec::with_capacity(8192);
        let mut seq = 0u64;
        for _ in 0..16 {
            let (hdr, rec_payload) = read_tls_record_raw(&mut stream).await?;
            match hdr[0] {
                0x14 => continue, // middlebox ChangeCipherSpec
                0x15 => {
                    let desc = rec_payload.get(1).copied().unwrap_or(255);
                    bail!("TLS 1.3 alert after ServerHello: {}", alert_name(desc));
                }
                0x17 => {
                    let (inner_ct, pt) = decrypt_record(&cipher, seq, &hdr, &rec_payload)?;
                    seq += 1;
                    if inner_ct == 0x15 {
                        let desc = pt.get(1).copied().unwrap_or(255);
                        bail!("encrypted TLS 1.3 alert: {}", alert_name(desc));
                    }
                    if inner_ct == 0x16 {
                        hs_buf.extend_from_slice(&pt);
                        if let Some(chain) = parse_tls13_certificate_message(&hs_buf)? {
                            return Ok(chain);
                        }
                    }
                }
                other => bail!("unexpected record type 0x{other:02X} after ServerHello"),
            }
        }
        bail!("TLS 1.3 Certificate message not found within 16 records")
    };

    match timeout(Duration::from_millis(timeout_ms), fut).await {
        Err(_) => bail!("TLS 1.3 certificate probe timed out after {timeout_ms}ms"),
        Ok(res) => res,
    }
}

async fn fetch_tls12_cert_chain(
    host: &str,
    port: u16,
    timeout_ms: u64,
) -> Result<PlaintextCertChain> {
    let pkt = build_client_hello(host, ProbeProfile::Tls12CertExtract)?;
    let addr = format_socket_addr(host, port);
    let fut = async {
        let mut stream = TcpStream::connect(&addr).await?;
        let _ = stream.set_nodelay(true);
        stream.write_all(&pkt.record).await?;
        stream.flush().await?;

        let mut hs_buf = Vec::with_capacity(8192);
        for _ in 0..8 {
            let (ct, payload) = read_tls_record(&mut stream).await?;
            if ct == 0x15 {
                let desc = payload.get(1).copied().unwrap_or(255);
                bail!(
                    "server rejected TLS 1.2 cert probe with alert: {}",
                    alert_name(desc)
                );
            }
            if ct != 0x16 {
                bail!("unexpected record type 0x{ct:02X} during cert probe");
            }
            hs_buf.extend_from_slice(&payload);
            if let Some(chain) = parse_tls12_certificate_message(&hs_buf)? {
                return Ok(chain);
            }
        }
        bail!("TLS 1.2 Certificate message not received within 8 records")
    };

    match timeout(Duration::from_millis(timeout_ms), fut).await {
        Err(_) => bail!("TLS 1.2 certificate probe timed out after {timeout_ms}ms"),
        Ok(res) => res,
    }
}

fn classify_verdict(
    hybrid: &ProbeOutcome,
    frag: &ProbeOutcome,
    classical: &ProbeOutcome,
) -> TargetVerdict {
    if hybrid.status == "timeout" && classical.status == "ok" {
        return TargetVerdict::FragFailure;
    }
    if frag.status != "ok"
        && frag.status != "hrr"
        && (hybrid.status == "ok" || classical.status == "ok")
    {
        return TargetVerdict::FragFailure;
    }
    if hybrid.is_pqc_hybrid {
        return TargetVerdict::PqcActive;
    }
    if hybrid.status == "hrr" {
        return TargetVerdict::HrrRetry;
    }
    if hybrid.status == "ok" {
        if hybrid.tls_version.as_deref() == Some("TLS 1.3") {
            return TargetVerdict::SilentDowngrade;
        }
        return TargetVerdict::Tls12Only;
    }
    if hybrid.status == "timeout" {
        return TargetVerdict::Timeout;
    }
    if hybrid
        .error
        .as_deref()
        .map(|e| e.starts_with("TCP connect"))
        .unwrap_or(false)
    {
        return TargetVerdict::Unreachable;
    }
    TargetVerdict::Error
}

pub async fn scan_target(raw: &str, cfg: &ProbeConfig) -> ScanResult {
    let (host, port) = parse_target(raw, cfg.default_port);

    let (mut hybrid, mut frag, mut classical) = tokio::join!(
        run_single_hello(&host, port, ProbeProfile::HybridPqc, None, cfg.timeout_ms),
        run_single_hello(
            &host,
            port,
            ProbeProfile::HybridPqc,
            Some((cfg.split_at, cfg.split_delay_ms)),
            cfg.timeout_ms
        ),
        run_single_hello(
            &host,
            port,
            ProbeProfile::ClassicalOnly,
            None,
            cfg.timeout_ms
        ),
    );

    let mut verdict = classify_verdict(&hybrid, &frag, &classical);

    // Confirmation retry on candidate FRAG_FAILURE to eliminate transient packet-loss
    // false positives (caught in our 5,000-domain Tranco audit: 15/15 were jitter/flakiness).
    if verdict == TargetVerdict::FragFailure {
        tokio::time::sleep(Duration::from_millis(250)).await;
        let (h2, f2, c2) = tokio::join!(
            run_single_hello(&host, port, ProbeProfile::HybridPqc, None, cfg.timeout_ms),
            run_single_hello(
                &host,
                port,
                ProbeProfile::HybridPqc,
                Some((cfg.split_at, cfg.split_delay_ms)),
                cfg.timeout_ms
            ),
            run_single_hello(
                &host,
                port,
                ProbeProfile::ClassicalOnly,
                None,
                cfg.timeout_ms
            ),
        );
        hybrid = h2;
        frag = f2;
        classical = c2;
        verdict = classify_verdict(&hybrid, &frag, &classical);
    }

    let cert_audit: Option<CertAudit> = if cfg.inspect_certs {
        match fetch_tls13_cert_chain(&host, port, cfg.timeout_ms).await {
            Ok(chain) => Some(audit_cert_chain(&chain.certs_der, chain.handshake_bytes)),
            Err(tls13_err) => match fetch_tls12_cert_chain(&host, port, cfg.timeout_ms).await {
                Ok(chain) => Some(audit_cert_chain(&chain.certs_der, chain.handshake_bytes)),
                Err(tls12_err) => Some(CertAudit::unavailable(format!(
                    "tls13_failed ({tls13_err}); tls12_failed ({tls12_err})"
                ))),
            },
        }
    } else {
        None
    };

    let mut notes = Vec::new();
    if hybrid.is_pqc_hybrid && !frag.is_pqc_hybrid {
        notes.push(format!(
            "split ClientHello at {}B failed or downgraded (status={}, group={})",
            cfg.split_at,
            frag.status,
            frag.selected_group.as_deref().unwrap_or("none")
        ));
    }
    if hybrid.status == "ok"
        && !hybrid.is_pqc_hybrid
        && hybrid.tls_version.as_deref() == Some("TLS 1.3")
    {
        notes.push(format!(
            "offered X25519MLKEM768 ({}B) but server negotiated {}",
            hybrid.key_share_bytes,
            hybrid.selected_group.as_deref().unwrap_or("unknown")
        ));
    }
    if hybrid.status == "ok" && classical.status == "ok" && !hybrid.is_pqc_hybrid {
        notes.push("silent classical fallback: endpoint stays reachable without PQC".to_string());
    }

    ScanResult {
        target: format!("{host}:{port}"),
        host,
        port,
        checked_at: chrono::Utc::now().to_rfc3339(),
        verdict,
        hybrid_probe: hybrid,
        fragmented_probe: frag,
        classical_probe: classical,
        cert_audit,
        notes,
    }
}

pub async fn diagnose_target(raw: &str, default_port: u16, timeout_ms: u64) -> String {
    let (host, port) = parse_target(raw, default_port);
    let mut out = format!("=== DIAGNOSE {host}:{port} ===\n");
    let profiles = [
        ("hybrid+x25519", ProbeProfile::HybridPqc, None),
        ("hybrid-only", ProbeProfile::HybridOnly, None),
        ("classical-x25519", ProbeProfile::ClassicalOnly, None),
        ("classical-p256", ProbeProfile::P256Only, None),
        ("hybrid-split-1B", ProbeProfile::HybridPqc, Some((1, 15))),
        ("hybrid-split-64B", ProbeProfile::HybridPqc, Some((64, 15))),
        (
            "hybrid-split-256B",
            ProbeProfile::HybridPqc,
            Some((256, 15)),
        ),
        (
            "hybrid-split-512B",
            ProbeProfile::HybridPqc,
            Some((512, 15)),
        ),
        (
            "hybrid-split-1024B",
            ProbeProfile::HybridPqc,
            Some((1024, 15)),
        ),
        (
            "hybrid-split-1350B",
            ProbeProfile::HybridPqc,
            Some((1350, 15)),
        ),
    ];
    for (label, profile, split) in profiles {
        let res = run_single_hello(&host, port, profile, split, timeout_ms).await;
        out.push_str(&format!(
            "{:<20} status={:<8} ver={:<8} group={:<16} hrr={:<5} ch={}B sh={} {} \n",
            label,
            res.status,
            res.tls_version.as_deref().unwrap_or("-"),
            res.selected_group.as_deref().unwrap_or("-"),
            res.is_hrr,
            res.client_hello_bytes,
            res.server_hello_bytes
                .map(|v| format!("{v}B"))
                .unwrap_or_else(|| "-".to_string()),
            res.error.as_deref().unwrap_or("")
        ));
    }
    out
}
