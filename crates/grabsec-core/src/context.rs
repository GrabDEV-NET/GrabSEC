//! Scan configuration and the context handed to every module.

use std::path::PathBuf;
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::platform::{Platform, PrivilegeInfo};

/// User-controlled scan settings (from CLI flags).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanConfig {
    /// Paths for file-based scans (signatures, hashes). Empty = platform
    /// default hot spots.
    pub scan_paths: Vec<PathBuf>,
    /// Files larger than this are not hashed / signature-scanned.
    pub max_file_size: u64,
    /// Maximum recursion depth for directory walks.
    pub max_depth: usize,
    /// Integrity baseline to compare against.
    pub baseline: Option<PathBuf>,
    /// Enable expensive checks (full PID brute force, process memory scan).
    pub deep: bool,
    /// Bytes of process memory to scan per process in memory scans.
    pub max_memory_per_process: u64,
    /// Worker threads for modules and file scans (1 = sequential).
    #[serde(default = "one")]
    pub jobs: usize,
    /// Global time budget: modules not started by then are skipped, file
    /// and memory scans stop early and report it.
    #[serde(skip)]
    pub deadline: Option<Instant>,
    /// Files and directories that file scans never inspect: GrabSEC's own
    /// signature data, report and baseline. Threat feeds and reports quote
    /// malware strings and would match the YARA rules.
    #[serde(default)]
    pub exclude_paths: Vec<PathBuf>,
}

fn one() -> usize {
    1
}

impl Default for ScanConfig {
    fn default() -> Self {
        ScanConfig {
            scan_paths: Vec::new(),
            max_file_size: 32 * 1024 * 1024,
            max_depth: 8,
            baseline: None,
            deep: false,
            max_memory_per_process: 256 * 1024 * 1024,
            jobs: 1,
            deadline: None,
            exclude_paths: Vec::new(),
        }
    }
}

/// Everything a module may use while running.
pub struct ScanContext<'a> {
    pub platform: &'a dyn Platform,
    pub config: &'a ScanConfig,
    pub privileges: PrivilegeInfo,
}

impl<'a> ScanContext<'a> {
    pub fn new(platform: &'a dyn Platform, config: &'a ScanConfig) -> Self {
        let privileges = platform.privileges();
        ScanContext { platform, config, privileges }
    }

    pub fn is_elevated(&self) -> bool {
        self.privileges.is_elevated()
    }

    /// True once the global time budget (`--time-budget`) is used up.
    pub fn time_up(&self) -> bool {
        self.config.deadline.is_some_and(|d| Instant::now() >= d)
    }

    /// Worker threads to use (at least 1).
    pub fn jobs(&self) -> usize {
        self.config.jobs.max(1)
    }

    /// Paths for file scans: user supplied or platform defaults.
    pub fn file_scan_paths(&self) -> Vec<PathBuf> {
        if self.config.scan_paths.is_empty() {
            disjoint_roots(self.platform.default_scan_paths())
        } else {
            disjoint_roots(self.config.scan_paths.clone())
        }
    }
}

/// Remove duplicate roots and roots inside another root (`/home` and
/// `/home/user/x`), so overlapping `--path` options do not scan and report
/// the same files twice. Paths are compared canonicalised; the given
/// spelling is kept for walking and reporting.
pub fn disjoint_roots(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let canon: Vec<PathBuf> = paths.iter().map(|p| std::fs::canonicalize(p).unwrap_or_else(|_| p.clone())).collect();
    let mut order: Vec<usize> = (0..paths.len()).collect();
    // outer paths first; stable, so of two equal roots the first given wins
    order.sort_by_key(|&i| canon[i].components().count());
    let mut keep = vec![false; paths.len()];
    for (n, &i) in order.iter().enumerate() {
        keep[i] = !order[..n].iter().any(|&j| keep[j] && canon[i].starts_with(&canon[j]));
    }
    // the order given on the command line is kept
    paths.into_iter().zip(keep).filter_map(|(p, k)| k.then_some(p)).collect()
}

#[cfg(test)]
mod root_tests {
    use super::*;

    #[test]
    fn overlapping_roots_are_merged() {
        let dir = tempfile::tempdir().unwrap();
        let outer = dir.path().to_path_buf();
        let inner = outer.join("a/b");
        std::fs::create_dir_all(&inner).unwrap();
        let other = PathBuf::from("/does-not-exist-grabsec");
        let roots =
            disjoint_roots(vec![inner.clone(), outer.clone(), outer.join("a/../a/b"), other.clone(), outer.clone()]);
        assert_eq!(roots, vec![outer, other]);
        assert_eq!(disjoint_roots(vec![inner.clone()]), vec![inner]);
    }
}
