//! `hash-scan`: compare file hashes against known-bad lists (static).

use std::sync::Arc;

use grabsec_core::module::ModuleError;
use grabsec_core::{AnalysisKind, Category, CheckModule, ModuleOutput, ScanContext};

use super::filescan::{FileResult, hash_finding, scan_files};
use crate::resources::Resources;

pub struct HashScan {
    pub res: Arc<Resources>,
}

impl CheckModule for HashScan {
    fn id(&self) -> &'static str {
        "hash-scan"
    }
    fn is_expensive(&self) -> bool {
        true
    }
    fn description(&self) -> &'static str {
        "Hash files in the scan paths (MD5/SHA-1/SHA-256) and match against threat hash lists"
    }
    fn category(&self) -> Category {
        Category::Malware
    }
    fn analysis(&self) -> AnalysisKind {
        AnalysisKind::Static
    }

    fn run(&self, ctx: &ScanContext<'_>) -> Result<ModuleOutput, ModuleError> {
        if self.res.hashdb.is_empty() {
            return Ok(ModuleOutput::skip("no hash lists loaded (use --hashes)"));
        }
        let mut out = ModuleOutput::new();
        scan_files(ctx, &mut out, |path, _| FileResult {
            findings: hash_finding(&self.res, path, None).into_iter().collect(),
            unreadable: false,
        });
        Ok(out)
    }
}
