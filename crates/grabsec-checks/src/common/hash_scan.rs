//! `hash-scan`: compare file hashes against known-bad lists (static).

use std::sync::Arc;

use grabsec_core::module::ModuleError;
use grabsec_core::{AnalysisKind, Category, CheckModule, ModuleOutput, ScanContext};

use super::filescan::{for_each_scan_file, hash_finding};
use crate::resources::Resources;

pub struct HashScan {
    pub res: Arc<Resources>,
}

impl CheckModule for HashScan {
    fn id(&self) -> &'static str {
        "hash-scan"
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
        let mut found = Vec::new();
        for_each_scan_file(ctx, &mut out, |path, _| {
            if let Some(f) = hash_finding(&self.res, path, None) {
                found.push(f);
            }
        });
        out.findings.extend(found);
        Ok(out)
    }
}
