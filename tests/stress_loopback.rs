//! End-to-end TCP loopback stress tests verifying every `pqc-canary` verdict against
//! deterministic simulated TLS servers and broken single-`read()` middleboxes.

use std::process::Command;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

fn build_server_hello_record(tls_ver: u16, selected_group: Option<u16>, is_hrr: bool) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&0x0303u16.to_be_bytes()); // legacy_version = TLS 1.2
    if is_hrr {
        body.extend_from_slice(&HRR_RANDOM);
    } else {
        body.extend_from_slice(&[0x55; 32]);
    }
    body.push(0); // session_id len
    body.extend_from_slice(&0x1301u16.to_be_bytes()); // cipher_suite
    body.push(0); // compression

    if tls_ver == 0x0304 {
        let mut exts = Vec::new();
        exts.extend_from_slice(&0x002Bu16.to_be_bytes());
        exts.extend_from_slice(&2u16.to_be_bytes());
        exts.extend_from_slice(&0x0304u16.to_be_bytes());
        if let Some(g) = selected_group {
            exts.extend_from_slice(&0x0033u16.to_be_bytes());
            if is_hrr {
                exts.extend_from_slice(&2u16.to_be_bytes());
                exts.extend_from_slice(&g.to_be_bytes());
            } else {
                exts.extend_from_slice(&6u16.to_be_bytes());
                exts.extend_from_slice(&g.to_be_bytes());
                exts.extend_from_slice(&2u16.to_be_bytes());
                exts.extend_from_slice(&[0x01, 0x02]);
            }
        }
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
    }

    let mut hs = vec![0x02];
    let hs_len = (body.len() as u32).to_be_bytes();
    hs.extend_from_slice(&hs_len[1..4]);
    hs.extend_from_slice(&body);

    let mut rec = vec![0x16, 0x03, 0x03];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

async fn read_full_record(stream: &mut tokio::net::TcpStream) -> Option<usize> {
    let mut hdr = [0u8; 5];
    stream.read_exact(&mut hdr).await.ok()?;
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await.ok()?;
    Some(5 + len)
}

async fn spawn_mock_server(mode: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        for _ in 0..6 {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                match mode {
                    "pqc_ok" => {
                        if let Some(n) = read_full_record(&mut sock).await {
                            let group = if n > 1000 { 0x11EC } else { 0x001D };
                            let resp = build_server_hello_record(0x0304, Some(group), false);
                            let _ = sock.write_all(&resp).await;
                        }
                    }
                    "silent_downgrade" => {
                        if read_full_record(&mut sock).await.is_some() {
                            let resp = build_server_hello_record(0x0304, Some(0x001D), false);
                            let _ = sock.write_all(&resp).await;
                        }
                    }
                    "single_read_broken" => {
                        // Simulates a naive server that performs a single read() and resets
                        // if the entire ClientHello didn't arrive in the first TCP segment.
                        let mut buf = [0u8; 4096];
                        let Ok(n) = sock.read(&mut buf).await else {
                            return;
                        };
                        if n < 5 {
                            return;
                        }
                        let expected = 5 + u16::from_be_bytes([buf[3], buf[4]]) as usize;
                        if n < expected {
                            // Drop connection immediately (TCP FIN/RST) on fragmented ClientHello!
                            drop(sock);
                            return;
                        }
                        let group = if expected > 1000 { 0x11EC } else { 0x001D };
                        let resp = build_server_hello_record(0x0304, Some(group), false);
                        let _ = sock.write_all(&resp).await;
                    }
                    "tls12_only" => {
                        if read_full_record(&mut sock).await.is_some() {
                            let resp = build_server_hello_record(0x0303, None, false);
                            let _ = sock.write_all(&resp).await;
                        }
                    }
                    "hrr" => {
                        if read_full_record(&mut sock).await.is_some() {
                            let resp = build_server_hello_record(0x0304, Some(0x0017), true);
                            let _ = sock.write_all(&resp).await;
                        }
                    }
                    _ => {}
                }
            });
        }
    });

    format!("127.0.0.1:{}", addr.port())
}

async fn run_cli(target: String) -> (i32, serde_json::Value) {
    tokio::task::spawn_blocking(move || {
        let bin = env!("CARGO_BIN_EXE_pqc-canary");
        let out = Command::new(bin)
            .args([
                "check",
                &target,
                "--no-cert",
                "--timeout-ms",
                "2000",
                "--format",
                "json",
            ])
            .output()
            .expect("failed to execute pqc-canary");
        let code = out.status.code().unwrap_or(-1);
        let val: serde_json::Value =
            serde_json::from_slice(&out.stdout).expect("valid JSON stdout");
        (code, val)
    })
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mock_pqc_active_verdict() {
    let addr = spawn_mock_server("pqc_ok").await;
    let (code, json) = run_cli(addr).await;
    assert_eq!(code, 0);
    assert_eq!(json[0]["verdict"], "PQC_ACTIVE");
    assert_eq!(json[0]["hybrid_probe"]["selected_group"], "X25519MLKEM768");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mock_silent_downgrade_verdict() {
    let addr = spawn_mock_server("silent_downgrade").await;
    let (code, json) = run_cli(addr).await;
    assert_eq!(code, 0);
    assert_eq!(json[0]["verdict"], "SILENT_DOWNGRADE");
    assert_eq!(json[0]["hybrid_probe"]["selected_group"], "x25519");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mock_single_read_fragmentation_failure_detected() {
    let addr = spawn_mock_server("single_read_broken").await;
    let (_, json) = run_cli(addr).await;
    assert_eq!(
        json[0]["verdict"], "FRAG_FAILURE",
        "must catch single-read() drop on TCP-split ClientHello: {json}"
    );
    assert_eq!(json[0]["hybrid_probe"]["status"], "ok");
    assert_ne!(json[0]["fragmented_probe"]["status"], "ok");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mock_tls12_only_verdict() {
    let addr = spawn_mock_server("tls12_only").await;
    let (_, json) = run_cli(addr).await;
    assert_eq!(json[0]["verdict"], "TLS12_ONLY");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mock_hrr_retry_verdict() {
    let addr = spawn_mock_server("hrr").await;
    let (_, json) = run_cli(addr).await;
    assert_eq!(json[0]["verdict"], "HRR_RETRY");
}
