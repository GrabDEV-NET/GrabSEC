//! `grabsec` command line interface.

use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use grabsec_checks::common::integrity::create_baseline;
use grabsec_checks::{ResourceOptions, Resources, all_modules};
use grabsec_core::engine::EngineEvent;
use grabsec_core::output::{render_console, render_json};
use grabsec_core::util::{parse_duration, parse_size};
use grabsec_core::{Engine, ModuleSelection, ModuleStatus, ScanConfig, ScanContext, Severity, SuppressionList};
use grabsec_signatures::hashing::{Wanted, hash_file};
use grabsec_signatures::yara::RuleSet;

mod config;
use config::{Config, Settings};

const ABOUT: &str = "GrabSEC – read-only host security scanner.\n\n\
Combines static analysis (hashes, YARA rules, configuration, integrity) with dynamic \
analysis (processes, memory, sockets, cross-view rootkit checks). It never deletes or \
modifies anything. Run as root/Administrator for full coverage.";

#[derive(Parser)]
#[command(name = "grabsec", version, about = ABOUT, long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan this host (default modules unless --modules is given).
    Scan(Box<ScanArgs>),
    /// List available modules on this platform.
    Modules,
    /// Integrity baselines.
    Baseline {
        #[command(subcommand)]
        cmd: BaselineCmd,
    },
    /// Print MD5/SHA-1/SHA-256 of files.
    Hash {
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
    /// Validate YARA rule files/directories and list the rules.
    Rules {
        #[arg(required = true)]
        paths: Vec<PathBuf>,
    },
}

#[derive(Subcommand)]
enum BaselineCmd {
    /// Hash critical system files into a baseline JSON file.
    Create {
        /// Output file (store it off-host!).
        #[arg(short, long)]
        out: PathBuf,
        /// Paths to include instead of the platform's critical paths.
        #[arg(short, long = "path")]
        paths: Vec<PathBuf>,
        #[arg(long, default_value_t = 16)]
        max_depth: usize,
    },
}

#[derive(Clone, Copy, ValueEnum, PartialEq, Eq)]
enum Format {
    Text,
    Json,
}

#[derive(Args)]
struct ScanArgs {
    /// Only run these modules (comma separated ids, see `grabsec modules`).
    #[arg(short, long, value_delimiter = ',')]
    modules: Vec<String>,
    /// Skip these modules.
    #[arg(short = 'x', long, value_delimiter = ',')]
    exclude: Vec<String>,
    /// Files/directories for signature scans (default: platform hot spots).
    #[arg(short, long = "path")]
    paths: Vec<PathBuf>,
    /// Additional hash lists (file or directory).
    #[arg(long = "hashes")]
    hashes: Vec<PathBuf>,
    /// Additional YARA rules (file or directory).
    #[arg(long = "rules")]
    rules: Vec<PathBuf>,
    /// IOC IP address lists (one IP per line, optional `;description`).
    #[arg(long = "ioc-ips")]
    ioc_ips: Vec<PathBuf>,
    /// Do not load the built-in rules and hashes.
    #[arg(long)]
    no_builtin: bool,
    /// Suppression list (TOML) for reviewed false positives; repeatable.
    /// Hidden findings are counted and listed in the report.
    #[arg(long, value_name = "FILE")]
    suppress: Vec<PathBuf>,
    /// Integrity baseline to compare against.
    #[arg(long)]
    baseline: Option<PathBuf>,
    /// Enable expensive checks (full PID range, process memory YARA scan).
    #[arg(long)]
    deep: bool,
    /// Skip files larger than this (e.g. 32M, 1G) [default: 32M].
    #[arg(long, value_parser = parse_size)]
    max_file_size: Option<u64>,
    /// Maximum directory recursion depth [default: 8].
    #[arg(long)]
    max_depth: Option<usize>,
    /// Output format.
    #[arg(short, long, value_enum, default_value_t = Format::Text)]
    format: Format,
    /// Write the report to a file instead of stdout.
    #[arg(short, long)]
    output: Option<PathBuf>,
    /// Hide findings below this severity (info, low, medium, high, critical) [default: low].
    #[arg(long)]
    min_severity: Option<Severity>,
    /// Exit with code 1 if a finding at or above this severity exists [default: high].
    #[arg(long)]
    fail_on: Option<Severity>,
    /// Worker threads for modules and file scans [default: CPU cores, at most 4].
    #[arg(short = 'j', long, value_parser = clap::value_parser!(u16).range(1..=64))]
    jobs: Option<u16>,
    /// Lower GrabSEC's own CPU and I/O priority (nice 10 / idle I/O class on
    /// Linux, background mode on Windows) to reduce load on busy hosts.
    #[arg(long)]
    low_priority: bool,
    /// Overall time budget (e.g. 10m, 1h). Modules not started by then are
    /// skipped; file and memory scans stop early. Both are reported.
    #[arg(long, value_parser = parse_duration, value_name = "DURATION")]
    time_budget: Option<std::time::Duration>,
    /// Configuration file (default: loaded from the platform location if present,
    /// e.g. /etc/grabsec/grabsec.toml). Command-line options take precedence.
    #[arg(long, value_name = "FILE", conflicts_with = "no_config")]
    config: Option<PathBuf>,
    /// Do not load the default configuration file.
    #[arg(long)]
    no_config: bool,
    /// Disable ANSI colours.
    #[arg(long)]
    no_color: bool,
    /// No progress output on stderr.
    #[arg(short, long)]
    quiet: bool,
}

fn main() -> ExitCode {
    #[cfg(windows)]
    grabsec_platform::windows::enable_ansi_console();

    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("grabsec: error: {e:#}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> Result<u8> {
    match cli.command {
        Command::Scan(a) => scan(*a),
        Command::Modules => {
            let res = Arc::new(Resources::builtin());
            let platform = grabsec_platform::current();
            let family = platform.host_info().os_family;
            println!("{:<22} {:<8} {:<12} {:<12} DESCRIPTION", "ID", "TYPE", "CATEGORY", "PRIVILEGES");
            for m in all_modules(res) {
                let fam = m.os_families();
                if !fam.is_empty() && !fam.contains(&family) {
                    continue;
                }
                let privs = match m.privilege_need() {
                    grabsec_core::PrivilegeNeed::None => "none",
                    grabsec_core::PrivilegeNeed::Recommended => "recommended",
                    grabsec_core::PrivilegeNeed::Required => "required",
                };
                println!(
                    "{:<22} {:<8} {:<12} {:<12} {}{}",
                    m.id(),
                    m.analysis(),
                    m.category(),
                    privs,
                    m.description(),
                    if m.is_deep() { " [deep]" } else { "" }
                );
            }
            Ok(0)
        }
        Command::Baseline { cmd: BaselineCmd::Create { out, paths, max_depth } } => {
            let platform = grabsec_platform::current();
            let roots = if paths.is_empty() { platform.critical_paths() } else { paths };
            if roots.is_empty() {
                bail!("no paths to baseline");
            }
            eprintln!("Hashing {} root path(s)…", roots.len());
            let (b, unreadable) = create_baseline(&roots, max_depth, &platform.host_info().hostname);
            let json = serde_json::to_string_pretty(&b)?;
            std::fs::write(&out, json).with_context(|| format!("writing {}", out.display()))?;
            eprintln!(
                "Baseline with {} entries written to {}{}",
                b.entries.len(),
                out.display(),
                if unreadable > 0 { format!(" ({unreadable} unreadable – run elevated)") } else { String::new() }
            );
            eprintln!("Store it off-host: a local attacker with root could modify it.");
            Ok(0)
        }
        Command::Hash { files } => {
            let mut failed = false;
            for f in files {
                match hash_file(&f, Wanted::ALL) {
                    Ok(h) => println!(
                        "{}\n  md5    {}\n  sha1   {}\n  sha256 {}\n  size   {}",
                        f.display(),
                        h.md5.unwrap_or_default(),
                        h.sha1.unwrap_or_default(),
                        h.sha256.unwrap_or_default(),
                        h.size
                    ),
                    Err(e) => {
                        eprintln!("{}: {e}", f.display());
                        failed = true;
                    }
                }
            }
            Ok(if failed { 2 } else { 0 })
        }
        Command::Rules { paths } => {
            let mut bad = false;
            for p in paths {
                let (rs, warnings, skipped) = RuleSet::load_path_detailed(&p);
                for w in &warnings {
                    eprintln!("warning: {w}");
                }
                for s in rs.compile_all() {
                    eprintln!("warning: {}: {s}: regex exceeds the size limit and never matches", p.display());
                    bad = true;
                }
                bad |= !warnings.is_empty() || rs.is_empty();
                println!("{}: {} rule(s) loaded, {} skipped", p.display(), rs.len(), skipped.len());
                if !skipped.is_empty() {
                    // why rules were skipped, most common first
                    let mut reasons: std::collections::BTreeMap<&str, usize> = Default::default();
                    for s in &skipped {
                        *reasons.entry(s.reason.as_str()).or_default() += 1;
                    }
                    let mut reasons: Vec<_> = reasons.into_iter().collect();
                    reasons.sort_by_key(|a| std::cmp::Reverse(a.1));
                    println!("skipped (not supported by the built-in engine):");
                    for (r, n) in reasons {
                        println!("  {n:6}  {r}");
                    }
                    for s in &skipped {
                        eprintln!("skipped {}: {}", s.rule, s.error);
                    }
                }
                println!("loaded:");
                for r in rs.rule_names() {
                    println!("  {r}");
                }
            }
            Ok(if bad { 1 } else { 0 })
        }
    }
}

fn scan(a: ScanArgs) -> Result<u8> {
    // Configuration and suppression lists first: a broken file must stop
    // the scan instead of silently showing (or hiding) findings.
    let cfg = Config::discover(a.config.as_deref(), a.no_config)?;
    for w in &cfg.warnings {
        eprintln!("warning: {w}");
    }
    let s: Settings = config::merge(&a, &cfg)?;
    let mut suppressions = cfg.suppressions.clone();
    for p in &s.suppress {
        suppressions.merge(SuppressionList::load(p)?);
    }
    let res = Resources::load(&ResourceOptions {
        hash_paths: s.hashes.clone(),
        rule_paths: s.rules.clone(),
        ioc_ip_paths: s.ioc_ips.clone(),
        no_builtin: s.no_builtin,
    });
    let show_progress = !a.quiet && std::io::stderr().is_terminal();
    for w in &res.warnings {
        eprintln!("warning: {w}");
    }
    let res = Arc::new(res);

    let engine = Engine::new(all_modules(res.clone()));
    let unknown: Vec<&str> = engine.unknown_ids(&s.modules).into_iter().chain(engine.unknown_ids(&s.exclude)).collect();
    if !unknown.is_empty() {
        bail!("unknown module id(s): {} (see `grabsec modules`)", unknown.join(", "));
    }
    for p in &s.paths {
        if !p.exists() {
            bail!("scan path does not exist: {}", p.display());
        }
    }

    if s.low_priority {
        for r in grabsec_platform::priority::lower_priority() {
            match r {
                Ok(what) if !a.quiet => eprintln!("note: low priority: {what}"),
                Ok(_) => {}
                Err(e) => eprintln!("warning: could not lower priority: {e}"),
            }
        }
    }
    let platform = grabsec_platform::current();
    let config = ScanConfig {
        scan_paths: s.paths.clone(),
        max_file_size: s.max_file_size,
        max_depth: s.max_depth,
        baseline: s.baseline.clone(),
        deep: s.deep,
        jobs: s.jobs,
        deadline: s.time_budget.map(|b| std::time::Instant::now() + b),
        // own inputs and outputs are data, not suspects
        exclude_paths: s
            .hashes
            .iter()
            .chain(&s.rules)
            .chain(&s.ioc_ips)
            .chain(&s.suppress)
            .chain(s.baseline.iter())
            .chain(a.output.iter())
            .cloned()
            .collect(),
        ..ScanConfig::default()
    };
    let ctx = ScanContext::new(platform.as_ref(), &config);
    if !ctx.is_elevated() && !a.quiet {
        eprintln!("note: running without root/Administrator – results will be partial.");
    }
    let sel = ModuleSelection { include: s.modules.clone(), exclude: s.exclude.clone(), deep: s.deep };

    let mut report = engine.run(&ctx, &sel, |ev| {
        if !show_progress {
            return;
        }
        let mut err = std::io::stderr();
        match ev {
            EngineEvent::ModuleStarted { id, index, total } => {
                let _ = write!(err, "\r\x1b[2K[{}/{}] {id} …", index + 1, total);
            }
            EngineEvent::ModuleFinished { id, status, findings } => {
                let s = match status {
                    ModuleStatus::Failed(e) => format!("failed: {e}"),
                    other => format!("{} ({findings} findings)", other.label()),
                };
                let _ = write!(err, "\r\x1b[2K  {id}: {s}");
            }
        }
        let _ = err.flush();
    });
    if show_progress {
        eprint!("\r\x1b[2K");
    }

    report.config_file = cfg.path.as_ref().map(|p| p.display().to_string());
    report.signatures = Some(grabsec_core::report::SignatureData {
        hashes: res.hashdb.len(),
        yara_rules: res.rules.len(),
        ioc_ips: res.ioc_ips.len(),
    });
    if !suppressions.is_empty() {
        for w in report.apply_suppressions(&suppressions, &grabsec_core::util::today_utc()) {
            if !a.quiet {
                eprintln!("warning: {w}");
            }
        }
    }
    report.apply_min_severity(s.min_severity);
    let to_terminal = a.output.is_none() && std::io::stdout().is_terminal();
    let rendered = match a.format {
        Format::Json => render_json(&report),
        Format::Text => render_console(&report, to_terminal && !a.no_color && std::env::var_os("NO_COLOR").is_none()),
    };
    match &a.output {
        Some(path) => {
            std::fs::write(path, &rendered).with_context(|| format!("writing {}", path.display()))?;
            if !a.quiet {
                eprintln!(
                    "Report written to {} ({} findings, highest: {})",
                    path.display(),
                    report.summary.total,
                    report.summary.highest.map(|s| s.to_string()).unwrap_or_else(|| "none".into())
                );
            }
        }
        None => {
            let mut out = std::io::stdout().lock();
            out.write_all(rendered.as_bytes())?;
            if a.format == Format::Json {
                writeln!(out)?;
            }
        }
    }
    Ok(report.exit_code(s.fail_on) as u8)
}
