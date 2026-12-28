mod cert_audit;
mod probe;
mod report;
mod tls13_decrypt;
mod tls_wire;

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use tokio::sync::Semaphore;

use crate::probe::{diagnose_target, scan_target, ProbeConfig};
use crate::report::{
    diff_baselines, render_cbom, render_markdown, render_sarif, render_table, should_fail,
    ScanResult,
};

#[derive(Debug, Parser)]
#[command(
    name = "pqc-canary",
    version,
    about = "Zero-C Rust canary for TLS 1.3 X25519MLKEM768 fragmentation, silent downgrades, and SC-081v3 (100d/47d) cert readiness."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, ValueEnum)]
enum OutputFormat {
    Table,
    Markdown,
    Json,
    Sarif,
    Cbom,
}

#[derive(Debug, Clone, ValueEnum)]
enum FailPolicy {
    None,
    Frag,
    Downgrade,
    Cert100d,
    Cert47d,
    Expiring,
    Any,
}

impl FailPolicy {
    fn as_str(&self) -> &'static str {
        match self {
            FailPolicy::None => "none",
            FailPolicy::Frag => "frag",
            FailPolicy::Downgrade => "downgrade",
            FailPolicy::Cert100d => "cert-100d",
            FailPolicy::Cert47d => "cert-47d",
            FailPolicy::Expiring => "expiring",
            FailPolicy::Any => "any",
        }
    }
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Probe one or more endpoints directly.
    Check {
        /// Hostnames or host:port targets (e.g. cloudflare.com api.example.com:8443).
        #[arg(required = true)]
        targets: Vec<String>,

        #[arg(long, default_value_t = 443)]
        port: u16,

        #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
        format: OutputFormat,

        #[arg(long, value_enum, default_value_t = FailPolicy::None)]
        fail_on: FailPolicy,

        #[arg(long)]
        baseline: Option<PathBuf>,

        #[arg(long)]
        save_baseline: Option<PathBuf>,

        #[arg(long, default_value_t = false)]
        force_save_baseline: bool,

        #[arg(long, default_value_t = 8)]
        concurrency: usize,

        #[arg(long, default_value_t = 512)]
        split_at: usize,

        #[arg(long, default_value_t = 15)]
        split_delay_ms: u64,

        #[arg(long, default_value_t = 5000)]
        timeout_ms: u64,

        #[arg(long, default_value_t = false)]
        no_cert: bool,
    },

    /// Probe a newline-separated list of targets concurrently.
    Batch {
        #[arg(long)]
        file: PathBuf,

        #[arg(long, default_value_t = 443)]
        port: u16,

        #[arg(long, default_value_t = 16)]
        concurrency: usize,

        #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
        format: OutputFormat,

        #[arg(long, value_enum, default_value_t = FailPolicy::None)]
        fail_on: FailPolicy,

        #[arg(long)]
        baseline: Option<PathBuf>,

        #[arg(long)]
        save_baseline: Option<PathBuf>,

        #[arg(long, default_value_t = false)]
        force_save_baseline: bool,

        #[arg(long, default_value_t = 512)]
        split_at: usize,

        #[arg(long, default_value_t = 15)]
        split_delay_ms: u64,

        #[arg(long, default_value_t = 5000)]
        timeout_ms: u64,

        #[arg(long, default_value_t = false)]
        no_cert: bool,
    },

    /// Compare two previously saved JSON reports and exit non-zero on regressions.
    Diff {
        #[arg(long)]
        baseline: PathBuf,

        #[arg(long)]
        current: PathBuf,
    },

    /// Run a key-share & multi-offset TCP fragmentation matrix against one target.
    Diagnose {
        target: String,

        #[arg(long, default_value_t = 443)]
        port: u16,

        #[arg(long, default_value_t = 5000)]
        timeout_ms: u64,
    },

    /// Render a Markdown summary report (PR comment / Slack / Substack) from a saved JSON scan.
    Report {
        #[arg(long)]
        input: PathBuf,
    },
}

async fn run_probes(targets: Vec<String>, cfg: ProbeConfig, concurrency: usize) -> Vec<ScanResult> {
    let sem = std::sync::Arc::new(Semaphore::new(concurrency.max(1)));
    let mut handles = Vec::with_capacity(targets.len());

    for target in targets {
        let permit = sem.clone();
        let c = cfg.clone();
        handles.push(tokio::spawn(async move {
            let _guard = permit.acquire_owned().await.ok();
            scan_target(&target, &c).await
        }));
    }

    let mut results = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(res) = h.await {
            results.push(res);
        }
    }
    results
}

fn load_json_results(path: &PathBuf) -> Result<Vec<ScanResult>> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("reading baseline file {}", path.display()))?;
    let trimmed = raw.trim_start_matches('\u{feff}');
    let parsed: Vec<ScanResult> = serde_json::from_str(trimmed)
        .with_context(|| format!("parsing JSON report {}", path.display()))?;
    Ok(parsed)
}

fn emit_output(
    results: &[ScanResult],
    regressions: &[report::Regression],
    format: OutputFormat,
) -> Result<()> {
    match format {
        OutputFormat::Table => print!("{}", render_table(results, regressions)),
        OutputFormat::Markdown => print!("{}", render_markdown(results, regressions)),
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(results)?);
        }
        OutputFormat::Sarif => {
            println!("{}", serde_json::to_string_pretty(&render_sarif(results))?);
        }
        OutputFormat::Cbom => {
            println!("{}", serde_json::to_string_pretty(&render_cbom(results))?);
        }
    }
    Ok(())
}

fn maybe_save_baseline(path: Option<PathBuf>, results: &[ScanResult], force: bool) -> Result<()> {
    let Some(out_path) = path else {
        return Ok(());
    };
    let all_dead = !results.is_empty()
        && results.iter().all(|r| {
            matches!(
                r.verdict,
                report::TargetVerdict::Unreachable | report::TargetVerdict::Timeout
            )
        });
    if all_dead && !force {
        anyhow::bail!(
            "refusing to overwrite baseline {} because 100% of targets were UNREACHABLE/TIMEOUT (pass --force-save-baseline to override)",
            out_path.display()
        );
    }
    std::fs::write(
        &out_path,
        serde_json::to_string_pretty(results).unwrap_or_default(),
    )
    .with_context(|| format!("saving baseline {}", out_path.display()))?;
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    let result: Result<u8> = match cli.command {
        Commands::Check {
            targets,
            port,
            format,
            fail_on,
            baseline,
            save_baseline,
            force_save_baseline,
            concurrency,
            split_at,
            split_delay_ms,
            timeout_ms,
            no_cert,
        } => {
            let cfg = ProbeConfig {
                default_port: port,
                timeout_ms,
                split_at,
                split_delay_ms,
                inspect_certs: !no_cert,
            };
            let results = run_probes(targets, cfg, concurrency).await;
            let regressions = match baseline {
                Some(path) => match load_json_results(&path) {
                    Ok(base) => diff_baselines(&base, &results),
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::FAILURE;
                    }
                },
                None => vec![],
            };
            if let Err(e) = maybe_save_baseline(save_baseline, &results, force_save_baseline) {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
            if let Err(e) = emit_output(&results, &regressions, format) {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
            if fail_on.as_str() != "none" && !regressions.is_empty() {
                Ok(3)
            } else if should_fail(&results, &regressions, fail_on.as_str()) {
                Ok(2)
            } else {
                Ok(0)
            }
        }
        Commands::Batch {
            file,
            port,
            concurrency,
            format,
            fail_on,
            baseline,
            save_baseline,
            force_save_baseline,
            split_at,
            split_delay_ms,
            timeout_ms,
            no_cert,
        } => {
            let content = match std::fs::read_to_string(&file) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("error reading {}: {e}", file.display());
                    return ExitCode::FAILURE;
                }
            };
            let targets: Vec<String> = content
                .lines()
                .map(|l| l.split('#').next().unwrap_or("").trim().to_string())
                .filter(|l| !l.is_empty())
                .collect();

            let cfg = ProbeConfig {
                default_port: port,
                timeout_ms,
                split_at,
                split_delay_ms,
                inspect_certs: !no_cert,
            };
            let results = run_probes(targets, cfg, concurrency).await;
            let regressions = match baseline {
                Some(path) => match load_json_results(&path) {
                    Ok(base) => diff_baselines(&base, &results),
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::FAILURE;
                    }
                },
                None => vec![],
            };
            if let Err(e) = maybe_save_baseline(save_baseline, &results, force_save_baseline) {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
            if let Err(e) = emit_output(&results, &regressions, format) {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
            if fail_on.as_str() != "none" && !regressions.is_empty() {
                Ok(3)
            } else if should_fail(&results, &regressions, fail_on.as_str()) {
                Ok(2)
            } else {
                Ok(0)
            }
        }
        Commands::Diff { baseline, current } => {
            match (load_json_results(&baseline), load_json_results(&current)) {
                (Ok(base), Ok(cur)) => {
                    let regs = diff_baselines(&base, &cur);
                    if regs.is_empty() {
                        println!("No regressions detected.");
                        Ok(0)
                    } else {
                        for r in &regs {
                            println!("[!] {} ({}): {} -> {}", r.target, r.kind, r.before, r.after);
                        }
                        Ok(3)
                    }
                }
                (Err(e), _) | (_, Err(e)) => Err(e),
            }
        }
        Commands::Diagnose {
            target,
            port,
            timeout_ms,
        } => {
            print!("{}", diagnose_target(&target, port, timeout_ms).await);
            Ok(0)
        }
        Commands::Report { input } => match load_json_results(&input) {
            Ok(results) => {
                print!("{}", render_markdown(&results, &[]));
                Ok(0)
            }
            Err(e) => Err(e),
        },
    };

    match result {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
