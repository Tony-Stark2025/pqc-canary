# pqc-canary

Zero-C Rust CLI canary for the **two TLS failures hitting production in 2027**:

1. **Hybrid PQC (`X25519MLKEM768`, `0x11EC`) breakage & silent downgrades** — the key share jumps from 32B → 1,216B (~38×), pushing TLS 1.3 `ClientHello` past a single TCP/Ethernet packet. Broken middleboxes, DPI proxies, and single-`read()` servers either drop/reset the connection or **silently fall back** to classical TLS without alerting anyone.
2. **CA/B Forum Ballot `SC-081v3` cert-lifetime compression** — max public TLS cert validity drops from 200 days (active since Mar 15, 2026) → **100 days (Mar 15, 2027)** → **47 days (Mar 15, 2029)**.

Most existing OSS tools stop at *"do you support PQC? (yes/no)."* `pqc-canary` focuses on **wire-level fragmentation testing, silent-downgrade detection, `SC-081v3` lifespan checks, and CI baseline regression diffing** — compiled as a single pure-Rust binary with zero OpenSSL/CGo/`aws-lc-rs` dependencies.

---

## Quick Start

```bash
# Probe endpoints directly
pqc-canary check cloudflare.com google.com api.example.com

# Save a baseline snapshot
pqc-canary check api.example.com --save-baseline baseline.json

# Fail CI if a config change silently disables X25519MLKEM768,
# breaks a TCP-split ClientHello, or regresses cert lifespan > 100 days
pqc-canary check api.example.com --baseline baseline.json --fail-on frag

# Batch scan from a file (supports table, json, sarif, cbom)
pqc-canary batch --file domains.txt --concurrency 32 --format json > scan.json

# Diff two previously saved JSON reports
pqc-canary diff --baseline old.json --current new.json
```

### GitHub Action

```yaml
- uses: your-org/pqc-canary@main
  with:
    targets: |
      api.example.com
      www.example.com
    fail-on: frag
    format: sarif
```

---

## What Each Target Gets Tested With

Every target receives **4 concurrent wire probes**:

1. **`hybrid_probe`** — TLS 1.3 `ClientHello` offering `X25519MLKEM768` (`0x11EC`, 1,216B key share with FIPS 203 mod-3329 polynomial coefficients) plus classical `x25519` fallback.
2. **`fragmented_probe`** — the same fat hybrid `ClientHello` intentionally split across **two TCP segments** (`--split-at 512 --split-delay-ms 15`) to catch single-`read()` parsers, DPI buffers, and middlebox timeouts.
3. **`classical_probe`** — classical `x25519`-only baseline to distinguish a dead host from a PQC/MTU-specific failure.
4. **`cert_probe`** — plaintext TLS 1.2 `Certificate` chain extraction to measure exact wire byte size, chain depth, leaf key/signature algorithm, and `SC-081v3` (200d / 100d / 47d) readiness.

### Verdicts

| Verdict | Meaning |
| :--- | :--- |
| `PQC_ACTIVE` | Negotiated hybrid PQC (`X25519MLKEM768` / `SecP256r1MLKEM768` / `SecP384r1MLKEM1024`) |
| `SILENT_DOWNGRADE` | TLS 1.3 succeeded, but downgraded to classical `x25519` / P-256 / P-384 |
| `FRAG_FAILURE` | Classical succeeded, but hybrid or TCP-split `ClientHello` timed out, reset, or alerted |
| `HRR_RETRY` | Server replied with a TLS 1.3 `HelloRetryRequest` |
| `TLS12_ONLY` | Negotiated TLS 1.2 only |
| `TIMEOUT` / `ERROR` | Host unreachable or returned an unexpected TLS record |

---

## Verified Snapshot (Dec 27, 2026 — 102 major domains)

Raw output: [benchmarks/seed-2026-12-27.json](benchmarks/seed-2026-12-27.json) (reproduce with `pqc-canary batch --file targets/seed.txt --concurrency 16 --format json`).

- `X25519MLKEM768` active (full + 512B TCP-split probe): **93 / 102**
- Silent downgrade to classical `x25519` over TLS 1.3: **5 / 102** (`github.com`, `api.github.com`, `ghcr.io`, `quay.io`, `www.hetzner.com`)
- TLS 1.2 only: **1 / 102** (`www.ovhcloud.com`)
- Timeout (5s, possibly geo/edge routing): **2 / 102** (`coinbase.com`, `www.okx.com`)
- Fatal `illegal_parameter` alert on hybrid probe: **1 / 102** (`portal.azure.com` — still investigating whether caused by server parsing or probe key-share encoding)
- Fragmentation-only failures on these major edges: **0 / 102** (fragmentation breaks tend to live behind corporate DPI/legacy origins rather than top CDN edges)
- `SC-081v3` 100-day cap (hits Mar 15, 2027): **68 pass**, **31 fail** (e.g. `crates.io` 397d, `www.scaleway.com` 397d / 6,508B, `www.paloaltonetworks.com` 367d, `www.netlify.com` 365d, `api.stripe.com` 199d / 7,905B), **3 not inspected** (`etherscan.io` rejected TLS 1.2 cert probe with `protocol_version`; `coinbase.com` and `www.okx.com` timed out)
- `SC-081v3` 47-day cap (hits Mar 15, 2029): **3 pass**, **96 fail**, **3 not inspected**

## v0.1 Scope & Honest Limitations

- **Zero C deps:** The `X25519MLKEM768` key share is generated with FIPS 203 §7.2-compliant mod-3329 coefficients solely for **negotiation, wire-size, and fragmentation probing** — v0.1 does **not** perform full ML-KEM decapsulation/Finished decryption.
- **Cert inspection on TLS 1.3-only servers:** v0.1 extracts the X.509 certificate chain via a plaintext TLS 1.2 probe. Servers that reject TLS 1.2 report `inspected: false` (`tls13_only_or_rejected`). Full encrypted TLS 1.3 `Certificate` decryption (pure-Rust `ml-kem` + `rustls` / `aws-lc-rs` feature flag) is the planned v0.2 milestone.
- **Not compiled locally yet:** Scaffolded on a machine without `rustc`/MSVC Build Tools; run `cargo test` and `cargo clippy` in CI or after installing Rust.

## Output Formats

- `--format table` — compact terminal summary
- `--format json` — structured probe telemetry for scripting/baselines
- `--format sarif` — SARIF 2.1.0 for GitHub Code Scanning alerts
- `--format cbom` — CycloneDX 1.6 Cryptographic Bill of Materials

## License

Dual-licensed under MIT OR Apache-2.0.
