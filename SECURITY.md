# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.3.x` | Yes |
| `< 0.3.0` | No |

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities in `pqc-canary` (e.g., panics/DoS on malformed TLS wire data, command injection in `action.yml`, or cryptographic/parsing flaws).

- **Preferred:** Use GitHub **Private Vulnerability Reporting** on this repository (`Security` tab → `Report a vulnerability`).
- **Response target:** Initial acknowledgment within 72 hours; fix or advisory planned within 14 days for confirmed high/critical issues.

## Scope Notes

- `pqc-canary` is an active TLS probing tool. Only scan endpoints you own or have permission to probe.
- As of `v0.3.x`, `cert_audit` inspects certificate metadata off the wire without full WebPKI trust-store, hostname/SAN, or `CertificateVerify` signature verification (`verified: false`).
