//! Scan configuration and the context handed to every module.

use std::path::PathBuf;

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

    /// Paths for file scans: user supplied or platform defaults.
    pub fn file_scan_paths(&self) -> Vec<PathBuf> {
        if self.config.scan_paths.is_empty() {
            self.platform.default_scan_paths()
        } else {
            self.config.scan_paths.clone()
        }
    }
}
