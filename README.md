# pqc-canary

[![CI](https://github.com/Tony-Stark2025/pqc-canary/actions/workflows/ci.yml/badge.svg)](https://github.com/Tony-Stark2025/pqc-canary/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Tony-Stark2025/pqc-canary)](https://github.com/Tony-Stark2025/pqc-canary/releases)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)

Zero-C Rust CLI canary for the **two TLS failures hitting production in 2027**:

1. **Hybrid PQC (`X25519MLKEM768`, `0x11EC`) silent downgrades & fragmentation** — the key share jumps from 32B → 1,216B (~38×), pushing TLS 1.3 `ClientHello` past a single TCP/Ethernet packet. Broken middleboxes, DPI proxies, and single-`read()` servers either drop the connection or silently fall back to classical TLS without alerting anyone.
2. **CA/B Forum Ballot `SC-081v3` cert-lifetime compression** — max public TLS cert validity dropped to 200 days in March 2026, drops to **100 days on March 15, 2027**, and hits **47 days in March 2029**.

`pqc-canary` compiles to a single **~5.6 MB pure-Rust binary** with **zero OpenSSL / CGo / `aws-lc-rs` dependencies**, including pure-Rust TLS 1.3 `X25519MLKEM768` handshake decryption (`ml-kem`, `x25519-dalek`, `sha2`, `hkdf`, `aes-gcm`, `chacha20poly1305`).

---

## Installation

### Prebuilt Binary (GitHub Releases)
Download the archive for your platform (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `x86_64-unknown-linux-musl`, `aarch64-apple-darwin`, or `x86_64-pc-windows-msvc`) plus its `.sha256` checksum from [Releases](https://github.com/Tony-Stark2025/pqc-canary/releases).

### From Source (Rust)
```bash
cargo install --git https://github.com/Tony-Stark2025/pqc-canary --tag v0.3.3 --locked
```

---

## Quick Start

```bash
# Probe one or more endpoints directly
pqc-canary check cloudflare.com google.com api.example.com

# Save a baseline snapshot
pqc-canary check api.example.com --save-baseline baseline.json

# Fail CI if a config change silently disables X25519MLKEM768,
# breaks a TCP-split ClientHello, or regresses cert lifespan > 100 days
pqc-canary check api.example.com --baseline baseline.json --fail-on frag

# Run a 4-profile + 6-offset TCP fragmentation matrix (1B..1350B) on one host
pqc-canary diagnose portal.azure.com

# Batch scan from a file (formats: table, markdown, json, sarif, cbom)
pqc-canary batch --file targets/seed.txt --concurrency 16 --format json > scan.json

# Render a Markdown summary (PR comment / Slack / Substack) from a saved scan
pqc-canary report --input scan.json

# Diff two previously saved JSON reports
pqc-canary diff --baseline old.json --current new.json
```

### Exit Codes
- `0` — clean (or `--fail-on none`)
- `1` — runtime / I/O / parse error
- `2` — policy failure (`--fail-on`)
- `3` — regression vs. `--baseline` (when `--fail-on != none`, or on `diff`)

### GitHub Action

```yaml
- uses: Tony-Stark2025/pqc-canary@v0.3.3
  with:
    version: v0.3.3
    targets: |
      api.example.com
      www.example.com
    fail-on: frag
    format: sarif
```

---

## How Each Target Is Probed

1. **Three concurrent handshake probes (`tokio::join!`):**
   - **`hybrid_probe`** — TLS 1.3 `ClientHello` offering `X25519MLKEM768` (`0x11EC`, genuine FIPS 203 `ml-kem` + `x25519-dalek` 1,216B key share) plus classical `x25519` fallback.
   - **`fragmented_probe`** — the same fat hybrid `ClientHello` intentionally split across **two TCP segments** (`--split-at 512 --split-delay-ms 15`) to catch single-`read()` parsers, DPI buffers, and middlebox timeouts. Automatically retries once after 250 ms before flagging `FRAG_FAILURE`.
   - **`classical_probe`** — classical `x25519`-only baseline to distinguish a dead host from a PQC/MTU-specific failure.
2. **Sequential certificate extraction (`cert_probe`):** completes a pure-Rust TLS 1.3 handshake to decrypt the `Certificate` chain off the wire (even on TLS 1.3-only hosts like `etherscan.io`), falling back to plaintext TLS 1.2 only when needed. Measures handshake message wire size, chain depth, leaf key/signature algorithm, `is_self_signed` (raw DER DN match), days remaining, and exact integer-second `SC-081v3` (200d / 100d / 47d) compliance.

### Verdicts

| Verdict | Meaning |
| :--- | :--- |
| `PQC_ACTIVE` | Negotiated hybrid PQC (`X25519MLKEM768` / `SecP256r1MLKEM768` / `SecP384r1MLKEM1024`) |
| `SILENT_DOWNGRADE` | TLS 1.3 succeeded, but downgraded to classical `x25519` / P-256 / P-384 |
| `FRAG_FAILURE` | Classical or unsplit hybrid succeeded, but TCP-split `ClientHello` failed (after confirmation retry) |
| `HRR_RETRY` | Server replied with a TLS 1.3 `HelloRetryRequest` |
| `TLS12_ONLY` | Negotiated TLS 1.2 only |
| `TIMEOUT` | Host did not respond within `--timeout-ms` |
| `UNREACHABLE` | DNS failure or TCP connect refused on target port (non-web / closed port 443) |
| `ERROR` | Connected over TCP, but failed at TLS layer (alert or EOF) |

---

## Verified Snapshots (Dec 27, 2026)

### Tranco Top 5,000 (`targets/tranco-5000.txt` — `1m 43s`, single vantage point `UTC+1`)
Full writeup: [I scanned 5,000 domains for PQC fragmentation bugs. Found zero.](https://brightstark.substack.com/p/i-scanned-5000-domains-for-pqc-fragmentation)

Stripping out `1,060` unreachable/non-443 hosts (mostly bare DNS/infra apexes like `awsdns-*.com`) and `208` timeouts leaves **`3,732` reachable TLS endpoints**:

- `PQC_ACTIVE` (`X25519MLKEM768`): **2,423 / 3,732 (64.9%)**
- `SILENT_DOWNGRADE` (TLS 1.3 classical): **730 / 3,732 (19.6%)**
- `TLS12_ONLY`: **512 / 3,732 (13.7%)**
- `HRR_RETRY` (`secp384r1`: 29, `secp256r1`: 23): **52 / 3,732 (1.4%)**
- Deterministic `FRAG_FAILURE`: **0 / 3,732** (all 15 initial flags were transient jitter/flakiness on re-verification, which motivated the confirmation retry added in `v0.3.1`)
- `SC-081v3` **100-day cap** (Mar 15, 2027 — `3,726` inspected): **1,887 fail (50.6%)**, **1,837 pass (49.3%)**, 2 warn
- `SC-081v3` **47-day cap** (Mar 15, 2029): **3,673 fail (98.6%)**, **53 pass (1.4%)**
- Cert chains over `10 KB` (before `ML-DSA` bloat): **15 hosts** (led by `alibaba.com` `13,942B`, `alidns.com` `13,935B`, `quark.cn` `13,935B`, `taobao.com` `11,978B`)
- **13 already expired** while answering on port 443; **2 self-signed / private-CA** (`xxpkg.com`, `wampserver.com`)

### Curated 102 Major Tech/Infra Domains ([benchmarks/seed-2026-12-27.md](benchmarks/seed-2026-12-27.md))
- **94 / 102** `PQC_ACTIVE` · **5 / 102** `SILENT_DOWNGRADE` (`github.com`, `api.github.com`, `ghcr.io`, `quay.io`, `www.hetzner.com`) · **1** `TLS12_ONLY` (`www.ovhcloud.com`) · **2** `TIMEOUT` (`coinbase.com`, `www.okx.com`) · **0** `ERROR` · **0** `FRAG_FAILURE`
- `SC-081v3` **100-day cap:** **69 pass**, **31 fail** (e.g. `crates.io` 397d, `www.scaleway.com` 397d / 6,517B, `www.paloaltonetworks.com` 367d, `www.netlify.com` 365d, `api.stripe.com` 199d / 7,916B), **2 not inspected**
- `SC-081v3` **47-day cap:** **3 pass**, **97 fail**, **2 not inspected**

---

## v0.3.3 Scope & Honest Limitations

- **Certificate inspection is metadata-only (`verified: false`):** `cert_audit` does **not** verify WebPKI trust-store chains, `CertificateVerify` signatures, or hostname/SAN matches yet. A hostile server could present a forged cert and still receive `SC-081v3` lifetime metadata.
- **No automatic `HelloRetryRequest` follow-through in `cert_probe` yet:** P-256/P-384-first TLS 1.3-only servers that reject TLS 1.2 may report `inspected: false`.
- **Direct egress only:** No `HTTPS_PROXY` / `HTTP_PROXY` tunneling support yet.
- **Public edges only:** Zero repeatable fragmentation failures at top-5,000 CDN/cloud edges says nothing about corporate SSL-inspection proxies, VPN tunnels, or edge-to-origin links.
- **No repo auto-patching:** `pqc-canary` intentionally stays a read-only wire verifier rather than mutating Go/nginx/`cert-manager` configs blindly.
- **Output formats:** `table`, `markdown`, `json`, `sarif` (2.1.0 with `partialFingerprints` and SC-081v3/expiring/TLS rules), `cbom` (CycloneDX 1.6).
- **Fail policies (`--fail-on`):** `none`, `frag`, `downgrade`, `cert-100d`, `cert-47d`, `expiring` (expired, `<7d` for `>=30d` certs, or `<15%` remaining), `any`.

## License

Dual-licensed under [MIT](LICENSE-MIT) OR [Apache-2.0](LICENSE-APACHE). See [SECURITY.md](SECURITY.md) for vulnerability reporting.
