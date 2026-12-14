//! `yara-scan`: match files against YARA(-subset) rules (static).

use std::sync::Arc;

use grabsec_core::module::ModuleError;
use grabsec_core::util::read_limited;
use grabsec_core::{AnalysisKind, Category, CheckModule, ModuleOutput, ScanContext};

use super::filescan::{for_each_scan_file, yara_findings};
use crate::resources::Resources;

pub struct YaraScan {
    pub res: Arc<Resources>,
}

impl CheckModule for YaraScan {
    fn id(&self) -> &'static str {
        "yara-scan"
    }
    fn description(&self) -> &'static str {
        "Scan files in the scan paths with YARA rules (built-in subset engine)"
    }
    fn category(&self) -> Category {
        Category::Malware
    }
    fn analysis(&self) -> AnalysisKind {
        AnalysisKind::Static
    }

    fn run(&self, ctx: &ScanContext<'_>) -> Result<ModuleOutput, ModuleError> {
        if self.res.rules.is_empty() {
            return Ok(ModuleOutput::skip("no YARA rules loaded (use --rules)"));
        }
        let mut out = ModuleOutput::new();
        let mut found = Vec::new();
        let mut unreadable = 0u64;
        for_each_scan_file(ctx, &mut out, |path, len| match read_limited(path, len) {
            Ok(data) => {
                let m = self.res.rules.scan(&data);
                found.extend(yara_findings(m, &path.display().to_string(), AnalysisKind::Static, "MAL-YARA-001", None));
            }
            Err(_) => unreadable += 1,
        });
        if unreadable > 0 {
            out.limit(format!("{unreadable} files could not be read"));
        }
        out.findings.extend(found);
        Ok(out)
    }
}
