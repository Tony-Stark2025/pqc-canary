# pqc-canary — OSS Adoption & Grant Launch Plan

Goal: **real OSS adoption, reproducible empirical evidence, and a strong Alpha-Omega / OpenSSF grant submission** (opens **Jan 1, 2027**).

---

## 1. Green CI First (Day 1)
1. Push this repo to a public GitHub repository (`pqc-canary`).
2. Confirm the 3-OS GitHub Actions matrix (`.github/workflows/ci.yml`) passes:
   - `cargo fmt --all -- --check`
   - `cargo clippy --all-targets -- -D warnings`
   - `cargo test --all-targets`
   - `cargo build --release`
3. Verify against live endpoints with known different behavior:
   - `cloudflare.com` (expected `PQC_ACTIVE` with `X25519MLKEM768`)
   - `www.google.com` (expected `PQC_ACTIVE`)
   - a classical-only host (expected `SILENT_DOWNGRADE`)
   - tune `split-at` / `split-delay-ms` / `cert_probe` edge cases if anything unexpected appears.

## 2. Publish Reproducible Empirical Data (Day 2–3)
```bash
pqc-canary batch --file targets/seed.txt --concurrency 16 --format json > benchmark-2026-12.json
```
Extract **only verified numbers** directly from `benchmark-2026-12.json`:
- % negotiating `X25519MLKEM768` (`PQC_ACTIVE`)
- % suffering `SILENT_DOWNGRADE` (TLS 1.3 without PQC)
- % suffering `FRAG_FAILURE` (TCP-split `ClientHello` reset/timeout/alert)
- Cert lifespan distribution heading into **Mar 15, 2027 (`SC-081v3` 100-day cap)**
- Exact list of `tls13_only_or_rejected` cert probes (be transparent about v0.1 limitations)

Publish a short, direct, screenshot-backed post on X (`@bladeofshanghai`) + commit the sanitized JSON & summary script to `benchmarks/` so anyone can reproduce it.

## 3. Non-Dilutive Grant Targets
- **Alpha-Omega / OpenSSF** (opens **Jan 1, 2027**, closes **Jan 31, 2027** — `$50K–$100K`):
  - Pitch: maintain an open, zero-C Rust wire-level TLS PQC & `SC-081v3` regression harness used in CI to catch silent downgrades and fragmented-`ClientHello` outages before `100d` (Mar 2027) and `47d` (Mar 2029) rollouts.
  - v0.2 roadmap funded by grant: full pure-Rust ML-KEM/TLS 1.3 `Certificate` decryption (`ml-kem`), multi-segment/MTU sweep mode (`256B`..`1400B`), and public historical regression tracker.
- **GitHub Secure Open Source Fund** (rolling — `$10K` cash + `$10K` Azure).
