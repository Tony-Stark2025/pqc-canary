//! Report models, table printer, baseline regression diff, SARIF 2.1.0, and CycloneDX 1.6 CBOM.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::cert_audit::{CertAudit, Sc081Status};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TargetVerdict {
    PqcActive,
    SilentDowngrade,
    FragFailure,
    HrrRetry,
    Tls12Only,
    Timeout,
    Unreachable,
    Error,
}

impl TargetVerdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            TargetVerdict::PqcActive => "PQC_ACTIVE",
            TargetVerdict::SilentDowngrade => "SILENT_DOWNGRADE",
            TargetVerdict::FragFailure => "FRAG_FAILURE",
            TargetVerdict::HrrRetry => "HRR_RETRY",
            TargetVerdict::Tls12Only => "TLS12_ONLY",
            TargetVerdict::Timeout => "TIMEOUT",
            TargetVerdict::Unreachable => "UNREACHABLE",
            TargetVerdict::Error => "ERROR",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeOutcome {
    pub status: String,
    pub client_hello_bytes: usize,
    pub key_share_bytes: usize,
    pub server_hello_bytes: Option<usize>,
    pub tls_version: Option<String>,
    pub cipher_suite: Option<String>,
    pub selected_group: Option<String>,
    pub selected_group_id: Option<u16>,
    pub is_pqc_hybrid: bool,
    pub is_hrr: bool,
    pub latency_ms: u64,
    pub error: Option<String>,
}

impl ProbeOutcome {
    pub fn error(ch_bytes: usize, ks_bytes: usize, msg: String) -> Self {
        Self {
            status: "error".to_string(),
            client_hello_bytes: ch_bytes,
            key_share_bytes: ks_bytes,
            server_hello_bytes: None,
            tls_version: None,
            cipher_suite: None,
            selected_group: None,
            selected_group_id: None,
            is_pqc_hybrid: false,
            is_hrr: false,
            latency_ms: 0,
            error: Some(msg),
        }
    }

    pub fn timeout(ch_bytes: usize, ks_bytes: usize, elapsed_ms: u64) -> Self {
        Self {
            status: "timeout".to_string(),
            client_hello_bytes: ch_bytes,
            key_share_bytes: ks_bytes,
            server_hello_bytes: None,
            tls_version: None,
            cipher_suite: None,
            selected_group: None,
            selected_group_id: None,
            is_pqc_hybrid: false,
            is_hrr: false,
            latency_ms: elapsed_ms,
            error: Some("probe timed out".to_string()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    pub target: String,
    pub host: String,
    pub port: u16,
    pub checked_at: String,
    pub verdict: TargetVerdict,
    pub hybrid_probe: ProbeOutcome,
    pub fragmented_probe: ProbeOutcome,
    pub classical_probe: ProbeOutcome,
    pub cert_audit: Option<CertAudit>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Regression {
    pub target: String,
    pub kind: String,
    pub before: String,
    pub after: String,
}

pub fn diff_baselines(baseline: &[ScanResult], current: &[ScanResult]) -> Vec<Regression> {
    let base_map: HashMap<&str, &ScanResult> =
        baseline.iter().map(|r| (r.target.as_str(), r)).collect();
    let mut regressions = Vec::new();

    for cur in current {
        let Some(prev) = base_map.get(cur.target.as_str()) else {
            continue;
        };
        if prev.hybrid_probe.is_pqc_hybrid && !cur.hybrid_probe.is_pqc_hybrid {
            regressions.push(Regression {
                target: cur.target.clone(),
                kind: "pqc_downgrade".to_string(),
                before: prev
                    .hybrid_probe
                    .selected_group
                    .clone()
                    .unwrap_or_else(|| "pqc".to_string()),
                after: cur
                    .hybrid_probe
                    .selected_group
                    .clone()
                    .unwrap_or_else(|| cur.hybrid_probe.status.clone()),
            });
        }
        if prev.verdict != TargetVerdict::FragFailure && cur.verdict == TargetVerdict::FragFailure {
            regressions.push(Regression {
                target: cur.target.clone(),
                kind: "fragmentation_failure".to_string(),
                before: prev.verdict.as_str().to_string(),
                after: cur.verdict.as_str().to_string(),
            });
        }
        if let (Some(pb), Some(pc)) = (&prev.cert_audit, &cur.cert_audit) {
            if pb.sc081_100d == Sc081Status::Pass && pc.sc081_100d == Sc081Status::Fail {
                regressions.push(Regression {
                    target: cur.target.clone(),
                    kind: "sc081_100d_regression".to_string(),
                    before: format!("{:.1}d", pb.lifetime_days.unwrap_or(0.0)),
                    after: format!("{:.1}d", pc.lifetime_days.unwrap_or(0.0)),
                });
            }
            if pb.sc081_47d == Sc081Status::Pass && pc.sc081_47d == Sc081Status::Fail {
                regressions.push(Regression {
                    target: cur.target.clone(),
                    kind: "sc081_47d_regression".to_string(),
                    before: format!("{:.1}d", pb.lifetime_days.unwrap_or(0.0)),
                    after: format!("{:.1}d", pc.lifetime_days.unwrap_or(0.0)),
                });
            }
            if pb.inspected && !pc.inspected {
                regressions.push(Regression {
                    target: cur.target.clone(),
                    kind: "cert_audit_lost".to_string(),
                    before: "inspected".to_string(),
                    after: pc
                        .reason
                        .clone()
                        .unwrap_or_else(|| "unavailable".to_string()),
                });
            }
        }
        if prev.verdict == TargetVerdict::PqcActive
            && matches!(
                cur.verdict,
                TargetVerdict::Timeout | TargetVerdict::Unreachable | TargetVerdict::Error
            )
        {
            regressions.push(Regression {
                target: cur.target.clone(),
                kind: "availability_regression".to_string(),
                before: prev.verdict.as_str().to_string(),
                after: cur.verdict.as_str().to_string(),
            });
        }
    }
    regressions
}

/// Returns true when a cert is expired or genuinely near expiration rather than
/// simply inside a normal short-lived ACME (e.g. 30d or 7d) rotation window.
pub fn is_expiring_soon(days_remaining: f64, lifetime_days: f64) -> bool {
    if days_remaining <= 0.0 {
        return true;
    }
    if lifetime_days >= 30.0 && days_remaining < 7.0 {
        return true;
    }
    if lifetime_days > 0.0 && (days_remaining / lifetime_days) < 0.15 {
        return true;
    }
    false
}

pub fn should_fail(results: &[ScanResult], regressions: &[Regression], policy: &str) -> bool {
    if policy == "none" {
        return false;
    }
    if !regressions.is_empty() {
        return true;
    }
    match policy {
        "frag" => results
            .iter()
            .any(|r| r.verdict == TargetVerdict::FragFailure),
        "downgrade" => results.iter().any(|r| {
            matches!(
                r.verdict,
                TargetVerdict::FragFailure
                    | TargetVerdict::SilentDowngrade
                    | TargetVerdict::Tls12Only
            )
        }),
        "cert-100d" => results.iter().any(|r| {
            r.cert_audit
                .as_ref()
                .map(|c| !c.is_self_signed && c.sc081_100d == Sc081Status::Fail)
                .unwrap_or(false)
        }),
        "cert-47d" => results.iter().any(|r| {
            r.cert_audit
                .as_ref()
                .map(|c| !c.is_self_signed && c.sc081_47d == Sc081Status::Fail)
                .unwrap_or(false)
        }),
        "expiring" => results.iter().any(|r| {
            r.cert_audit
                .as_ref()
                .filter(|c| !c.is_self_signed)
                .and_then(|c| Some((c.days_remaining?, c.lifetime_days?)))
                .map(|(rem, life)| is_expiring_soon(rem, life))
                .unwrap_or(false)
        }),
        "any" => results.iter().any(|r| {
            matches!(
                r.verdict,
                TargetVerdict::FragFailure
                    | TargetVerdict::SilentDowngrade
                    | TargetVerdict::Tls12Only
                    | TargetVerdict::Timeout
                    | TargetVerdict::Unreachable
                    | TargetVerdict::Error
            ) || r
                .cert_audit
                .as_ref()
                .filter(|c| !c.is_self_signed)
                .map(|c| {
                    c.sc081_100d == Sc081Status::Fail
                        || c.sc081_47d == Sc081Status::Fail
                        || c.days_remaining
                            .zip(c.lifetime_days)
                            .map(|(rem, life)| is_expiring_soon(rem, life))
                            .unwrap_or(false)
                })
                .unwrap_or(false)
        }),
        _ => false,
    }
}

pub fn render_table(results: &[ScanResult], regressions: &[Regression]) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "{:<26} {:<17} {:<16} {:<7} {:<11} {:<7} {:<9}\n",
        "TARGET", "VERDICT", "HYBRID GROUP", "FRAG", "CERT/BYTES", "EXP(d)", "SC081"
    ));
    out.push_str(&format!("{}\n", "-".repeat(100)));

    for r in results {
        let group = r.hybrid_probe.selected_group.as_deref().unwrap_or("-");
        let frag = if r.fragmented_probe.is_pqc_hybrid {
            "pqc-ok"
        } else if r.fragmented_probe.status == "ok" {
            "cls-ok"
        } else {
            r.fragmented_probe.status.as_str()
        };
        let (cert_days, exp_days, sc_tag) = match &r.cert_audit {
            Some(c) if c.inspected => {
                let d = c
                    .lifetime_days
                    .map(|v| format!("{v:.0}d/{}B", c.chain_wire_bytes))
                    .unwrap_or_else(|| "-".to_string());
                let exp = c
                    .days_remaining
                    .map(|v| format!("{v:.0}d"))
                    .unwrap_or_else(|| "-".to_string());
                let tag = format!("100:{:?}", c.sc081_100d).to_lowercase();
                (d, exp, tag)
            }
            _ => ("n/a".to_string(), "-".to_string(), "n/a".to_string()),
        };

        out.push_str(&format!(
            "{:<26} {:<17} {:<16} {:<7} {:<11} {:<7} {:<9}\n",
            r.target,
            r.verdict.as_str(),
            group,
            frag,
            cert_days,
            exp_days,
            sc_tag
        ));
        for n in &r.notes {
            out.push_str(&format!("  -> {n}\n"));
        }
    }

    if !regressions.is_empty() {
        out.push_str("\nREGRESSIONS VS BASELINE:\n");
        for reg in regressions {
            out.push_str(&format!(
                "  [!] {} ({}): {} -> {}\n",
                reg.target, reg.kind, reg.before, reg.after
            ));
        }
    }
    out
}

/// Generates a clean Markdown summary ready for GitHub PR comments, Slack/issues, or Substack.
pub fn render_markdown(results: &[ScanResult], regressions: &[Regression]) -> String {
    let total = results.len();
    let pqc = results
        .iter()
        .filter(|r| r.verdict == TargetVerdict::PqcActive)
        .count();
    let downgrade: Vec<&ScanResult> = results
        .iter()
        .filter(|r| r.verdict == TargetVerdict::SilentDowngrade)
        .collect();
    let frag: Vec<&ScanResult> = results
        .iter()
        .filter(|r| r.verdict == TargetVerdict::FragFailure)
        .collect();
    let tls12: Vec<&ScanResult> = results
        .iter()
        .filter(|r| r.verdict == TargetVerdict::Tls12Only)
        .collect();
    let timeouts: Vec<&ScanResult> = results
        .iter()
        .filter(|r| r.verdict == TargetVerdict::Timeout)
        .collect();
    let hrr_count = results
        .iter()
        .filter(|r| r.verdict == TargetVerdict::HrrRetry)
        .count();
    let unreachable_count = results
        .iter()
        .filter(|r| r.verdict == TargetVerdict::Unreachable)
        .count();
    let errors: Vec<&ScanResult> = results
        .iter()
        .filter(|r| r.verdict == TargetVerdict::Error)
        .collect();

    let inspected: Vec<&ScanResult> = results
        .iter()
        .filter(|r| r.cert_audit.as_ref().map(|c| c.inspected).unwrap_or(false))
        .collect();
    let self_signed_count = inspected
        .iter()
        .filter(|r| {
            r.cert_audit
                .as_ref()
                .map(|c| c.is_self_signed)
                .unwrap_or(false)
        })
        .count();
    let public_certs: Vec<&ScanResult> = inspected
        .iter()
        .copied()
        .filter(|r| {
            !r.cert_audit
                .as_ref()
                .map(|c| c.is_self_signed)
                .unwrap_or(false)
        })
        .collect();
    let mut fail_100d: Vec<&ScanResult> = public_certs
        .iter()
        .copied()
        .filter(|r| {
            r.cert_audit
                .as_ref()
                .map(|c| c.sc081_100d == Sc081Status::Fail)
                .unwrap_or(false)
        })
        .collect();
    fail_100d.sort_by(|a, b| {
        let la = a
            .cert_audit
            .as_ref()
            .and_then(|c| c.lifetime_days)
            .unwrap_or(0.0);
        let lb = b
            .cert_audit
            .as_ref()
            .and_then(|c| c.lifetime_days)
            .unwrap_or(0.0);
        lb.partial_cmp(&la).unwrap_or(std::cmp::Ordering::Equal)
    });
    let pass_100d = public_certs
        .iter()
        .filter(|r| {
            r.cert_audit
                .as_ref()
                .map(|c| c.sc081_100d == Sc081Status::Pass)
                .unwrap_or(false)
        })
        .count();
    let pass_47d = public_certs
        .iter()
        .filter(|r| {
            r.cert_audit
                .as_ref()
                .map(|c| c.sc081_47d == Sc081Status::Pass)
                .unwrap_or(false)
        })
        .count();
    let fail_47d = public_certs
        .iter()
        .filter(|r| {
            r.cert_audit
                .as_ref()
                .map(|c| c.sc081_47d == Sc081Status::Fail)
                .unwrap_or(false)
        })
        .count();

    let mut expiring: Vec<&ScanResult> = public_certs
        .iter()
        .copied()
        .filter(|r| {
            r.cert_audit
                .as_ref()
                .and_then(|c| Some((c.days_remaining?, c.lifetime_days?)))
                .map(|(rem, life)| is_expiring_soon(rem, life))
                .unwrap_or(false)
        })
        .collect();
    expiring.sort_by(|a, b| {
        let da = a
            .cert_audit
            .as_ref()
            .and_then(|c| c.days_remaining)
            .unwrap_or(9999.0);
        let db = b
            .cert_audit
            .as_ref()
            .and_then(|c| c.days_remaining)
            .unwrap_or(9999.0);
        da.partial_cmp(&db).unwrap_or(std::cmp::Ordering::Equal)
    });

    let mut by_chain = inspected.clone();
    by_chain.sort_by(|a, b| {
        let ca = a
            .cert_audit
            .as_ref()
            .map(|c| c.chain_wire_bytes)
            .unwrap_or(0);
        let cb = b
            .cert_audit
            .as_ref()
            .map(|c| c.chain_wire_bytes)
            .unwrap_or(0);
        cb.cmp(&ca)
    });

    let mut out = String::new();
    out.push_str("## pqc-canary TLS & SC-081v3 Report\n\n");
    out.push_str(&format!("- **Targets scanned:** {total}\n"));
    out.push_str(&format!(
        "- **Hybrid PQC (`X25519MLKEM768`) active:** {pqc} / {total}\n"
    ));
    out.push_str(&format!(
        "- **Silent downgrades (TLS 1.3 classical):** {}\n",
        downgrade.len()
    ));
    out.push_str(&format!("- **Fragmentation failures:** {}\n", frag.len()));
    out.push_str(&format!(
        "- **TLS 1.2 only / HRR / timeouts / unreachable / errors:** {} / {} / {} / {} / {}\n",
        tls12.len(),
        hrr_count,
        timeouts.len(),
        unreachable_count,
        errors.len()
    ));
    out.push_str(&format!(
        "- **SC-081v3 100-day cap (Mar 15, 2027):** {pass_100d} pass, {} fail, {} not inspected\n",
        fail_100d.len(),
        total.saturating_sub(inspected.len())
    ));
    out.push_str(&format!(
        "- **SC-081v3 47-day cap (Mar 15, 2029):** {pass_47d} pass, {fail_47d} fail, {} not inspected ({self_signed_count} self-signed excluded from SC-081v3)\n\n",
        total.saturating_sub(inspected.len())
    ));

    if !regressions.is_empty() {
        out.push_str("### Regressions vs. Baseline\n\n");
        for reg in regressions {
            out.push_str(&format!(
                "- `{}` (`{}`): `{}` -> `{}`\n",
                reg.target, reg.kind, reg.before, reg.after
            ));
        }
        out.push('\n');
    }

    if !expiring.is_empty() {
        out.push_str("### Expiring Soon (expired, < 7d for >=30d certs, or < 15% remaining)\n\n");
        out.push_str("| Target | Days Left | Lifetime | Issuer |\n");
        out.push_str("| :--- | ---: | ---: | :--- |\n");
        for r in expiring {
            let c = r.cert_audit.as_ref().unwrap();
            out.push_str(&format!(
                "| `{}` | {:.1}d | {:.0}d | {} |\n",
                r.target,
                c.days_remaining.unwrap_or(0.0),
                c.lifetime_days.unwrap_or(0.0),
                c.issuer.as_deref().unwrap_or("-")
            ));
        }
        out.push('\n');
    }

    if !frag.is_empty() {
        out.push_str("### Fragmentation Failures (Fix First)\n\n");
        for r in frag {
            out.push_str(&format!(
                "- `{}` — split probe status `{}`, error: `{}`\n",
                r.target,
                r.fragmented_probe.status,
                r.fragmented_probe.error.as_deref().unwrap_or("none")
            ));
        }
        out.push_str("\n> Remediation: check TLS terminator/DPI buffer limits and ensure multi-segment ClientHello reassembly works before enabling hybrid ML-KEM globally.\n\n");
    }

    if !downgrade.is_empty() {
        out.push_str("### Silent Downgrades (TLS 1.3 Classical Fallback)\n\n");
        for r in downgrade {
            out.push_str(&format!(
                "- `{}` — negotiated `{}`\n",
                r.target,
                r.hybrid_probe.selected_group.as_deref().unwrap_or("-")
            ));
        }
        out.push_str("\n> Remediation: enable `X25519MLKEM768` (`0x11EC`) in OpenSSL 3.5+ / Envoy / nginx, or in Go 1.24+ ensure explicit `tls.Config.CurvePreferences` includes `tls.X25519MLKEM768`.\n\n");
    }

    if !fail_100d.is_empty() {
        out.push_str("### Exceeding SC-081v3 100-Day Cap (Mar 15, 2027)\n\n");
        out.push_str("| Target | Lifetime | Chain Wire Size | Leaf Key | Days Left |\n");
        out.push_str("| :--- | ---: | ---: | :--- | ---: |\n");
        for r in fail_100d.iter().take(25) {
            let c = r.cert_audit.as_ref().unwrap();
            out.push_str(&format!(
                "| `{}` | {:.0}d | {}B | {} | {:.1}d |\n",
                r.target,
                c.lifetime_days.unwrap_or(0.0),
                c.chain_wire_bytes,
                c.key_algorithm.as_deref().unwrap_or("-"),
                c.days_remaining.unwrap_or(0.0)
            ));
        }
        if fail_100d.len() > 25 {
            out.push_str(&format!("\n*…and {} more.*\n", fail_100d.len() - 25));
        }
        out.push('\n');
    }

    if !by_chain.is_empty() {
        out.push_str("### Largest Certificate Chains (ML-DSA Bloat Watchlist)\n\n");
        out.push_str("| Target | Wire Size | Depth | Leaf Key |\n");
        out.push_str("| :--- | ---: | ---: | :--- |\n");
        for r in by_chain.iter().take(10) {
            let c = r.cert_audit.as_ref().unwrap();
            out.push_str(&format!(
                "| `{}` | {}B | {} | {} |\n",
                r.target,
                c.chain_wire_bytes,
                c.chain_depth,
                c.key_algorithm.as_deref().unwrap_or("-")
            ));
        }
        out.push('\n');
    }

    out
}

pub fn render_sarif(results: &[ScanResult]) -> Value {
    let mut sarif_results = Vec::new();
    let mut push_result = |rule_id: &str, level: &str, target: &str, msg: String| {
        sarif_results.push(json!({
            "ruleId": rule_id,
            "level": level,
            "message": { "text": msg },
            "partialFingerprints": {
                "primaryLocationLineHash": format!("{rule_id}:{target}")
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": format!("targets/{target}") }
                }
            }]
        }));
    };

    for r in results {
        match r.verdict {
            TargetVerdict::FragFailure => push_result(
                "pqc-canary/fragmented-clienthello-failure",
                "error",
                &r.target,
                format!(
                    "{} failed or reset on a TCP-split hybrid ClientHello ({}B)",
                    r.target, r.hybrid_probe.client_hello_bytes
                ),
            ),
            TargetVerdict::SilentDowngrade => push_result(
                "pqc-canary/silent-pqc-downgrade",
                "warning",
                &r.target,
                format!(
                    "{} silently downgraded from X25519MLKEM768 to {}",
                    r.target,
                    r.hybrid_probe
                        .selected_group
                        .as_deref()
                        .unwrap_or("classical")
                ),
            ),
            TargetVerdict::Tls12Only => push_result(
                "pqc-canary/tls12-only",
                "warning",
                &r.target,
                format!("{} negotiated TLS 1.2 without TLS 1.3 hybrid PQC", r.target),
            ),
            TargetVerdict::Timeout => push_result(
                "pqc-canary/probe-timeout",
                "note",
                &r.target,
                format!("{} timed out during TLS probing", r.target),
            ),
            TargetVerdict::Error => push_result(
                "pqc-canary/tls-error",
                "error",
                &r.target,
                format!(
                    "{} failed at the TLS layer: {}",
                    r.target,
                    r.hybrid_probe.error.as_deref().unwrap_or("unknown")
                ),
            ),
            _ => {}
        }

        if let Some(c) = &r.cert_audit {
            if c.inspected && !c.is_self_signed {
                if c.sc081_100d == Sc081Status::Fail {
                    push_result(
                        "pqc-canary/sc081-100d",
                        "warning",
                        &r.target,
                        format!(
                            "{} cert lifetime {:.0}d exceeds SC-081v3 100-day cap (Mar 15, 2027)",
                            r.target,
                            c.lifetime_days.unwrap_or(0.0)
                        ),
                    );
                }
                if let (Some(rem), Some(life)) = (c.days_remaining, c.lifetime_days) {
                    if is_expiring_soon(rem, life) {
                        push_result(
                            "pqc-canary/cert-expiring",
                            if rem <= 0.0 { "error" } else { "warning" },
                            &r.target,
                            format!(
                                "{} cert has {:.1}d remaining (lifetime {:.0}d)",
                                r.target, rem, life
                            ),
                        );
                    }
                }
            }
        }
    }

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "pqc-canary",
                    "version": env!("CARGO_PKG_VERSION"),
                    "rules": [
                        {
                            "id": "pqc-canary/fragmented-clienthello-failure",
                            "shortDescription": { "text": "TCP-split hybrid PQC ClientHello failure" }
                        },
                        {
                            "id": "pqc-canary/silent-pqc-downgrade",
                            "shortDescription": { "text": "Silent downgrade from X25519MLKEM768 to classical key exchange" }
                        },
                        {
                            "id": "pqc-canary/tls12-only",
                            "shortDescription": { "text": "Endpoint negotiated TLS 1.2 only" }
                        },
                        {
                            "id": "pqc-canary/probe-timeout",
                            "shortDescription": { "text": "TLS probe timed out" }
                        },
                        {
                            "id": "pqc-canary/tls-error",
                            "shortDescription": { "text": "TLS handshake error or alert" }
                        },
                        {
                            "id": "pqc-canary/sc081-100d",
                            "shortDescription": { "text": "Certificate exceeds SC-081v3 100-day cap" }
                        },
                        {
                            "id": "pqc-canary/cert-expiring",
                            "shortDescription": { "text": "Certificate is expired or expiring soon" }
                        }
                    ]
                }
            },
            "results": sarif_results
        }]
    })
}

pub fn render_cbom(results: &[ScanResult]) -> Value {
    let mut components = Vec::new();
    for r in results {
        let negotiated = r
            .hybrid_probe
            .selected_group
            .clone()
            .unwrap_or_else(|| "unknown".to_string());
        components.push(json!({
            "type": "cryptographic-asset",
            "name": format!("tls-kex:{}", r.target),
            "description": format!("Negotiated TLS key exchange for {}", r.target),
            "cryptoProperties": {
                "assetType": "protocol",
                "protocolProperties": {
                    "type": "tls",
                    "version": r.hybrid_probe.tls_version,
                    "cipherSuites": [{
                        "name": r.hybrid_probe.cipher_suite
                    }]
                }
            },
            "properties": [
                { "name": "pqc-canary:verdict", "value": r.verdict.as_str() },
                { "name": "pqc-canary:named_group", "value": negotiated },
                { "name": "pqc-canary:client_hello_bytes", "value": r.hybrid_probe.client_hello_bytes.to_string() },
                { "name": "pqc-canary:frag_status", "value": r.fragmented_probe.status }
            ]
        }));
    }

    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "timestamp": chrono::Utc::now().to_rfc3339(),
            "tools": {
                "components": [{
                    "type": "application",
                    "name": "pqc-canary",
                    "version": env!("CARGO_PKG_VERSION")
                }]
            }
        },
        "components": components
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(target: &str, verdict: TargetVerdict, is_pqc: bool, group: &str) -> ScanResult {
        let outcome = ProbeOutcome {
            status: "ok".to_string(),
            client_hello_bytes: 1500,
            key_share_bytes: if is_pqc { 1216 } else { 32 },
            server_hello_bytes: Some(128),
            tls_version: Some("TLS 1.3".to_string()),
            cipher_suite: Some("TLS_AES_128_GCM_SHA256".to_string()),
            selected_group: Some(group.to_string()),
            selected_group_id: if is_pqc { Some(0x11EC) } else { Some(0x001D) },
            is_pqc_hybrid: is_pqc,
            is_hrr: false,
            latency_ms: 12,
            error: None,
        };
        ScanResult {
            target: target.to_string(),
            host: target.split(':').next().unwrap().to_string(),
            port: 443,
            checked_at: "2026-12-26T00:00:00Z".to_string(),
            verdict,
            hybrid_probe: outcome.clone(),
            fragmented_probe: outcome.clone(),
            classical_probe: outcome,
            cert_audit: None,
            notes: vec![],
        }
    }

    #[test]
    fn detects_silent_pqc_regression_in_baseline_diff() {
        let base = vec![sample(
            "api.example.com:443",
            TargetVerdict::PqcActive,
            true,
            "X25519MLKEM768",
        )];
        let cur = vec![sample(
            "api.example.com:443",
            TargetVerdict::SilentDowngrade,
            false,
            "x25519",
        )];
        let regs = diff_baselines(&base, &cur);
        assert_eq!(regs.len(), 1);
        assert_eq!(regs[0].kind, "pqc_downgrade");
        assert!(!should_fail(&cur, &regs, "none"));
        assert!(should_fail(&cur, &regs, "downgrade"));
    }

    #[test]
    fn expiring_soon_avoids_short_lived_cert_false_positives() {
        // Healthy 30-day Fastly/Certainly cert with 11d remaining (36.7% left) must NOT alert.
        assert!(!is_expiring_soon(11.0, 30.0));
        // Healthy 91-day Meta DigiCert cert with 8.1d remaining (8.9% left) DOES alert on tight margin.
        assert!(is_expiring_soon(8.1, 91.0));
        // 397-day cert with 50d left (12.6% left) DOES alert.
        assert!(is_expiring_soon(50.0, 397.0));
        // 199-day cert with 60d left (30.2% left) must NOT alert.
        assert!(!is_expiring_soon(60.0, 199.0));
        // 30-day cert with < 7d left alerts.
        assert!(is_expiring_soon(5.0, 30.0));
        // Short-lived 6.5d ACME cert with 5d left (77% left) must NOT permanently page.
        assert!(!is_expiring_soon(5.0, 6.5));
        // Any expired cert (<= 0d) always alerts.
        assert!(is_expiring_soon(-1.0, 6.5));
    }
}
