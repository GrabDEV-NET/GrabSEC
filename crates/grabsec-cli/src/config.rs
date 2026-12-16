//! Configuration file (`grabsec.toml`).
//!
//! The file mirrors the options of `grabsec scan` in a `[scan]` table and can
//! carry `[[suppress]]` entries (same format as `--suppress` files):
//!
//! ```toml
//! [scan]
//! paths = ["/srv/www", "/opt"]
//! exclude = ["linux-pkg-integrity"]
//! max-file-size = "64M"
//! fail-on = "medium"
//! suppress = ["suppress.d/web.toml"]   # relative to this file
//!
//! [[suppress]]
//! rule = "SSH-003"
//! reason = "password login required by the hosting provider"
//! ```
//!
//! Precedence: command line > config file > built-in defaults. Lists of
//! *data* (`rules`, `hashes`, `ioc-ips`, `suppress`) are combined; lists that
//! *select* (`modules`, `exclude`, `paths`) are replaced by the command line.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use grabsec_core::Severity;
use grabsec_core::suppress::{EntrySpec, SuppressionList};
use grabsec_core::util::{parse_duration, parse_size};
use serde::Deserialize;

use crate::ScanArgs;

pub const DEFAULT_MAX_FILE_SIZE: u64 = 32 * 1024 * 1024;
pub const DEFAULT_MAX_DEPTH: usize = 8;
pub const DEFAULT_MIN_SEVERITY: Severity = Severity::Low;
pub const DEFAULT_FAIL_ON: Severity = Severity::High;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileSpec {
    #[serde(default)]
    scan: ScanSpec,
    #[serde(default)]
    suppress: Vec<EntrySpec>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct ScanSpec {
    modules: Option<Vec<String>>,
    exclude: Option<Vec<String>>,
    paths: Option<Vec<PathBuf>>,
    #[serde(default)]
    hashes: Vec<PathBuf>,
    #[serde(default)]
    rules: Vec<PathBuf>,
    #[serde(default)]
    ioc_ips: Vec<PathBuf>,
    #[serde(default)]
    suppress: Vec<PathBuf>,
    no_builtin: Option<bool>,
    baseline: Option<PathBuf>,
    deep: Option<bool>,
    max_file_size: Option<SizeSpec>,
    max_depth: Option<usize>,
    min_severity: Option<Severity>,
    fail_on: Option<Severity>,
    jobs: Option<u16>,
    low_priority: Option<bool>,
    time_budget: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum SizeSpec {
    Bytes(u64),
    Text(String),
}

/// A loaded and validated configuration file.
#[derive(Debug, Default)]
pub struct Config {
    pub path: Option<PathBuf>,
    scan: ScanSpec,
    max_file_size: Option<u64>,
    time_budget: Option<Duration>,
    /// Inline `[[suppress]]` entries.
    pub suppressions: SuppressionList,
    pub warnings: Vec<String>,
}

/// Platform default location; loaded automatically when it exists.
pub fn default_path() -> PathBuf {
    if cfg!(windows) {
        let pd = std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| r"C:\ProgramData".into());
        pd.join("GrabSEC").join("grabsec.toml")
    } else if cfg!(any(target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly")) {
        PathBuf::from("/usr/local/etc/grabsec/grabsec.toml")
    } else {
        PathBuf::from("/etc/grabsec/grabsec.toml")
    }
}

impl Config {
    /// `explicit` from `--config` must exist; otherwise the default path is
    /// used if present (unless `no_config`).
    pub fn discover(explicit: Option<&Path>, no_config: bool) -> Result<Config> {
        match explicit {
            Some(p) => Config::load(p),
            None if no_config => Ok(Config::default()),
            None => {
                let p = default_path();
                if p.is_file() { Config::load(&p) } else { Ok(Config::default()) }
            }
        }
    }

    pub fn load(path: &Path) -> Result<Config> {
        let text = std::fs::read_to_string(path).with_context(|| format!("cannot read config {}", path.display()))?;
        let mut cfg = Config::parse(&text, path)?;
        cfg.warnings.extend(permission_warning(path));
        Ok(cfg)
    }

    /// Parse `text`; relative paths are resolved against the file's directory.
    pub fn parse(text: &str, path: &Path) -> Result<Config> {
        let spec: FileSpec =
            toml::from_str(text).map_err(|e| anyhow::anyhow!("invalid config {}: {e}", path.display()))?;
        let base = path.parent().map(Path::to_path_buf).unwrap_or_default();
        let mut scan = spec.scan;
        let abs = |v: &mut Vec<PathBuf>| v.iter_mut().for_each(|p| *p = resolve(&base, p));
        if let Some(v) = scan.paths.as_mut() {
            abs(v);
        }
        abs(&mut scan.hashes);
        abs(&mut scan.rules);
        abs(&mut scan.ioc_ips);
        abs(&mut scan.suppress);
        if let Some(b) = scan.baseline.as_mut() {
            *b = resolve(&base, b);
        }
        let max_file_size = match &scan.max_file_size {
            None => None,
            Some(SizeSpec::Bytes(n)) => Some(*n),
            Some(SizeSpec::Text(t)) => Some(
                parse_size(t).map_err(|e| anyhow::anyhow!("invalid config {}: max-file-size: {e}", path.display()))?,
            ),
        };
        let time_budget = match &scan.time_budget {
            None => None,
            Some(t) => Some(
                parse_duration(t)
                    .map_err(|e| anyhow::anyhow!("invalid config {}: time-budget: {e}", path.display()))?,
            ),
        };
        if let Some(j) = scan.jobs
            && !(1..=64).contains(&j)
        {
            bail!("invalid config {}: jobs must be between 1 and 64", path.display());
        }
        let suppressions = SuppressionList::from_specs(spec.suppress, &path.display().to_string())?;
        Ok(Config {
            path: Some(path.to_path_buf()),
            scan,
            max_file_size,
            time_budget,
            suppressions,
            warnings: Vec::new(),
        })
    }
}

fn resolve(base: &Path, p: &Path) -> PathBuf {
    if p.is_absolute() || base.as_os_str().is_empty() { p.to_path_buf() } else { base.join(p) }
}

#[cfg(unix)]
fn permission_warning(path: &Path) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(path).ok()?;
    (m.mode() & 0o022 != 0).then(|| {
        format!(
            "config {} is writable by group/others: whoever can change it can hide findings (chmod go-w)",
            path.display()
        )
    })
}

#[cfg(not(unix))]
fn permission_warning(_path: &Path) -> Option<String> {
    None
}

/// The effective scan settings after merging command line and config file.
#[derive(Debug, Clone, PartialEq)]
pub struct Settings {
    pub modules: Vec<String>,
    pub exclude: Vec<String>,
    pub paths: Vec<PathBuf>,
    pub hashes: Vec<PathBuf>,
    pub rules: Vec<PathBuf>,
    pub ioc_ips: Vec<PathBuf>,
    pub suppress: Vec<PathBuf>,
    pub no_builtin: bool,
    pub baseline: Option<PathBuf>,
    pub deep: bool,
    pub max_file_size: u64,
    pub max_depth: usize,
    pub min_severity: Severity,
    pub fail_on: Severity,
    pub jobs: usize,
    pub low_priority: bool,
    pub time_budget: Option<Duration>,
}

/// Default worker count: CPU cores, at most 4 (a scanner should not
/// monopolise a production host).
pub fn default_jobs() -> usize {
    std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(4)
}

/// Merge: command line wins over the config file, which wins over defaults.
pub fn merge(a: &ScanArgs, c: &Config) -> Result<Settings> {
    let s = &c.scan;
    let pick = |cli: &Vec<String>, cfg: &Option<Vec<String>>| {
        if cli.is_empty() { cfg.clone().unwrap_or_default() } else { cli.clone() }
    };
    let join = |cfg: &Vec<PathBuf>, cli: &Vec<PathBuf>| cfg.iter().chain(cli).cloned().collect::<Vec<_>>();
    let settings = Settings {
        modules: pick(&a.modules, &s.modules),
        exclude: pick(&a.exclude, &s.exclude),
        paths: if a.paths.is_empty() { s.paths.clone().unwrap_or_default() } else { a.paths.clone() },
        hashes: join(&s.hashes, &a.hashes),
        rules: join(&s.rules, &a.rules),
        ioc_ips: join(&s.ioc_ips, &a.ioc_ips),
        suppress: join(&s.suppress, &a.suppress),
        no_builtin: a.no_builtin || s.no_builtin.unwrap_or(false),
        baseline: a.baseline.clone().or_else(|| s.baseline.clone()),
        deep: a.deep || s.deep.unwrap_or(false),
        max_file_size: a.max_file_size.or(c.max_file_size).unwrap_or(DEFAULT_MAX_FILE_SIZE),
        max_depth: a.max_depth.or(s.max_depth).unwrap_or(DEFAULT_MAX_DEPTH),
        min_severity: a.min_severity.or(s.min_severity).unwrap_or(DEFAULT_MIN_SEVERITY),
        fail_on: a.fail_on.or(s.fail_on).unwrap_or(DEFAULT_FAIL_ON),
        jobs: a.jobs.or(s.jobs).map(usize::from).unwrap_or_else(default_jobs),
        low_priority: a.low_priority || s.low_priority.unwrap_or(false),
        time_budget: a.time_budget.or(c.time_budget),
    };
    if settings.max_depth == 0 {
        bail!("max-depth must be at least 1");
    }
    Ok(settings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    fn args(extra: &[&str]) -> ScanArgs {
        #[derive(Parser)]
        struct T {
            #[command(flatten)]
            a: ScanArgs,
        }
        let mut v = vec!["t"];
        v.extend_from_slice(extra);
        T::parse_from(v).a
    }

    fn cfg(text: &str) -> Config {
        Config::parse(text, Path::new("/etc/grabsec/grabsec.toml")).unwrap()
    }

    #[test]
    fn defaults_without_config() {
        let s = merge(&args(&[]), &Config::default()).unwrap();
        assert_eq!(s.max_file_size, DEFAULT_MAX_FILE_SIZE);
        assert_eq!(s.max_depth, DEFAULT_MAX_DEPTH);
        assert_eq!(s.min_severity, Severity::Low);
        assert_eq!(s.fail_on, Severity::High);
        assert!(s.paths.is_empty() && s.suppress.is_empty() && !s.deep);
        assert!((1..=4).contains(&s.jobs));
        assert!(!s.low_priority && s.time_budget.is_none());
    }

    #[test]
    fn config_values_and_relative_paths() {
        let c = cfg(r#"
            [scan]
            paths = ["/srv/www"]
            exclude = ["linux-pkg-integrity"]
            rules = ["rules.d"]
            suppress = ["suppress.toml", "/abs/s.toml"]
            max-file-size = "64M"
            max-depth = 12
            min-severity = "info"
            fail-on = "medium"
            deep = true
            jobs = 2
            low-priority = true
            time-budget = "15m"

            [[suppress]]
            rule = "SSH-003"
            reason = "provider"
        "#);
        let s = merge(&args(&[]), &c).unwrap();
        assert_eq!(s.paths, [PathBuf::from("/srv/www")]);
        assert_eq!(s.exclude, ["linux-pkg-integrity"]);
        assert_eq!(s.rules, [PathBuf::from("/etc/grabsec/rules.d")]);
        assert_eq!(s.suppress, [PathBuf::from("/etc/grabsec/suppress.toml"), PathBuf::from("/abs/s.toml")]);
        assert_eq!(s.max_file_size, 64 * 1024 * 1024);
        assert_eq!(s.max_depth, 12);
        assert_eq!(s.min_severity, Severity::Info);
        assert_eq!(s.fail_on, Severity::Medium);
        assert!(s.deep);
        assert_eq!(s.jobs, 2);
        assert!(s.low_priority);
        assert_eq!(s.time_budget, Some(Duration::from_secs(900)));
        assert_eq!(c.suppressions.entries().len(), 1);
    }

    #[test]
    fn command_line_wins_and_data_lists_combine() {
        let c = cfg(r#"
            [scan]
            paths = ["/srv/www"]
            modules = ["ssh-config"]
            rules = ["/etc/grabsec/rules"]
            fail-on = "medium"
            max-file-size = 1000
        "#);
        let s = merge(
            &args(&[
                "-p",
                "/opt",
                "-m",
                "suid",
                "--rules",
                "/tmp/r",
                "--fail-on",
                "critical",
                "--max-file-size",
                "1K",
                "-j",
                "3",
            ]),
            &c,
        )
        .unwrap();
        assert_eq!(s.paths, [PathBuf::from("/opt")]);
        assert_eq!(s.modules, ["suid"]);
        assert_eq!(s.rules, [PathBuf::from("/etc/grabsec/rules"), PathBuf::from("/tmp/r")]);
        assert_eq!(s.fail_on, Severity::Critical);
        assert_eq!(s.max_file_size, 1024);
        assert_eq!(s.jobs, 3);
    }

    #[test]
    fn rejects_unknown_keys_and_bad_values() {
        let p = Path::new("c.toml");
        for (text, want) in [
            ("[scan]\nfail_on = \"high\"\n", "unknown field"),
            ("[scan]\nmax-file-size = \"lots\"\n", "max-file-size"),
            ("[scan]\nfail-on = \"severe\"\n", "fail-on"),
            ("[scan]\ntime-budget = \"soon\"\n", "time-budget"),
            ("[scan]\njobs = 0\n", "jobs"),
            ("[scna]\n", "unknown field"),
            ("[[suppress]]\nrule = \"*\"\nreason = \"x\"\n", "blanket"),
        ] {
            let err = format!("{:#}", Config::parse(text, p).unwrap_err());
            assert!(err.contains(want), "{text:?}: {err}");
        }
        assert!(merge(&args(&[]), &cfg("[scan]\nmax-depth = 0\n")).is_err());
    }

    #[test]
    fn bundled_example_is_valid() {
        let c = Config::parse(include_str!("../../../rules/grabsec.example.toml"), Path::new("/etc/grabsec/x.toml"))
            .unwrap();
        merge(&args(&[]), &c).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn warns_about_writable_config() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("grabsec.toml");
        std::fs::write(&p, "[scan]\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Config::load(&p).unwrap().warnings.is_empty());
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(Config::load(&p).unwrap().warnings.len(), 1);
    }
}
