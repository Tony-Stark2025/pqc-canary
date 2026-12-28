# I scanned 5,000 domains for PQC fragmentation bugs. Found zero. Found 1,887 certs failing the March 15 cap instead.

Everyone talking about post-quantum TLS keeps telling the same story. `X25519MLKEM768` turns a 32-byte key share into 1,216 bytes, blows the TLS 1.3 `ClientHello` past a 1,500-byte Ethernet frame, and starts dropping packets at firewalls and single-`read()` servers.

Fair theory. I wanted to know if it actually shows up on the public internet, or if people are mostly repeating the same slide deck.

So I built [pqc-canary](https://github.com/Tony-Stark2025/pqc-canary) (5.6 MB Rust binary, zero OpenSSL, zero C deps) and pointed it at the Tranco top 5,000 domains.

Four probes per domain, all concurrent:
- full hybrid `X25519MLKEM768` `ClientHello`
- the exact same `ClientHello` split across two TCP segments at byte 512 with a 15 ms delay
- classical `x25519` baseline
- full certificate extraction (pure-Rust `X25519MLKEM768` decryption using `ml-kem`, `x25519-dalek`, `sha2`, `hkdf`, `aes-gcm`, and `chacha20poly1305`, falling back to TLS 1.2 only when needed)

All 5,000 domains finished in 1 minute 43 seconds.

## First, my own tool lied to me

Unit tests were green (10/10, including a simulated single-`read()` server that drops split `ClientHello`s). Then reality hit.

Three bugs nearly made it into this post:

First, v0.1 used synthetic ML-KEM-768 keys whose 12-bit polynomial coefficients stayed below `q = 3329`. Cloudflare took them fine. `portal.azure.com` slammed the door with a fatal `illegal_parameter` alert on every probe. I swapped in real `ml-kem` `0.3.8` + `x25519-dalek` `3.0.0` keys and re-ran `diagnose portal.azure.com`. 10/10 passed, including TCP splits from 1 byte to 1,350 bytes.

Second, my first 5,000-domain run flagged 15 `FRAG_FAILURE`s. Look closer and 7 of them had timed out on the unsplit hybrid probe while passing the split probe and classical baseline, which makes zero physical sense lol. I re-tested all 15 at concurrency 4 with a 7-second timeout:
- 7 were `PQC_ACTIVE`
- 4 were `SILENT_DOWNGRADE`
- 1 was `TLS12_ONLY`
- 2 timed out
- the last one (`jftechws.com`) passed a 64-byte split while timing out on a tiny 216-byte classical `ClientHello` — flaky rate-limiting, not fragmentation

So I added a confirmation retry before emitting `FRAG_FAILURE` in v0.3.1. A single dropped packet shouldn't page anyone in CI.

Third, 1,060 of the 5,000 domains returned `ERROR`. Most of those aren't broken HTTPS servers. They're bare DNS nameservers and infra apexes like `awsdns-39.com` that don't even listen on port 443. Only 35 were real TLS alerts or resets (`handshake_failure`, `internal_error`, `unrecognized_name`, or EOF on the record header). Another 208 timed out at 4 seconds.

Real denominator of reachable TLS endpoints: **3,732**.

## The numbers across 3,732 reachable domains

- **2,423 (64.9%)** negotiated `X25519MLKEM768` and survived a 512B TCP-split `ClientHello`
- **730 (19.6%)** negotiated TLS 1.3 and silently downgraded to classical `x25519`
- **512 (13.7%)** are still on TLS 1.2 only
- **52 (1.4%)** sent a TLS 1.3 `HelloRetryRequest` (`secp384r1`: 29, `secp256r1`: 23)
- **0 (0.0%)** repeatable fragmentation-only failures at public edges

I ran the same tool on a separate curated list of 102 major Cloud, AI, Dev Infra, Fintech, and Security domains earlier today. 94/102 negotiated `X25519MLKEM768`. 5 silently downgraded over TLS 1.3: `github.com`, `api.github.com`, `ghcr.io`, `quay.io`, and `www.hetzner.com`. Nothing pages you when PQC turns off quietly. A working classical connection looks green.

And on fragmentation: zero repeatable breaks at public top-5,000 edges. Cloudflare, Google, AWS, Azure, and Fastly already did that homework. The ugly stuff lives *behind* the public edge — corporate SSL-inspection boxes, VPN tunnels, weird DPI appliances, and internal origins. A scan from the outside internet can't see any of that.

## The actual deadline nobody's arguing about

Quantum computers can wait a few years. Expired certs can't.

Under CA/B Forum Ballot `SC-081v3`, max public TLS cert validity dropped to 200 days in March 2026. On **March 15, 2027** (78 days from now) it drops to **100 days**. March 2029 hits **47 days**.

`pqc-canary` decrypted and audited **3,726 certs** across those 3,732 reachable hosts:

- **1,887 (50.6%) fail the 100-day cap.** 1,837 pass, 2 in the warning band.
- **3,673 (98.6%) fail the 47-day cap.** Only 53 are already at <=47 days (mostly Fastly/Certainly 30-day certs).
- **13 certs are already expired** while still answering on port 443 (`skynet.be` at -21.5d, `people.com.cn` at -21.9d, `ezvizlife.com` at -598.6d, `bsgslb.com` at -1,267.9d).
- **2 are self-signed or private-CA** (`xxpkg.com` at 999,999d, `wampserver.com` at 3,650d), which is why v0.3.1 now tags `is_self_signed`.

On the 102 curated tech/infra domains, 31/100 reachable certs still fail the 100-day cap — including `crates.io` (397d), `www.scaleway.com` (397d), `www.paloaltonetworks.com` (367d, 17.1 days left), `www.netlify.com` (365d), and `api.stripe.com` (199d).

Getting a cert is free. The real bottleneck is manual renewal plumbing on non-ACME boxes, multi-CDN fanouts, and forgotten origins.

## Bonus: cert chains are already getting fat

15 domains in the Tranco top 5,000 send over 10 KB of cert chain bytes *before* `ML-DSA` signatures even show up:

| Domain | Chain wire size | Depth | Leaf key |
| :--- | ---: | ---: | :--- |
| `alibaba.com` | 13,942 B | 3 | ECDSA-P256 |
| `alidns.com` | 13,935 B | 3 | ECDSA-P256 |
| `quark.cn` | 13,935 B | 3 | ECDSA-P256 |
| `taobao.com` | 11,978 B | 3 | ECDSA-P256 |
| `feedburner.com` | 11,525 B | 3 | ECDSA-P256 |
| `recaptcha.net` | 11,525 B | 3 | ECDSA-P256 |
| `chrome.com` | 11,525 B | 3 | ECDSA-P256 |
| `proxy.golang.org` *(curated list)* | 11,303 B | 3 | ECDSA-P256 |

When `ML-DSA` chains land on top of that, you want to know which ingress configs are closest to hitting buffer limits before it happens in prod.

## Caveats

- Single vantage point (Windows, `UTC+1`, Dec 27, 2026). Some of the 208 timeouts are probably geo/routing.
- Public edges only. Can't speak for what's behind corporate DPI or edge-to-origin links.
- Naive `days_remaining <= 21` checks throw noise on healthy 30-day Fastly certs (`finn.no`, `costco.com`, `wikihow.com`) and Meta's normal 91-day DigiCert rotation (8.1 days left). Percent remaining is the better signal.

If you want to run this against your own origins, CI, or vendor list, the code, GitHub Action, Tranco list, and Markdown report generator are here:

https://github.com/Tony-Stark2025/pqc-canary
