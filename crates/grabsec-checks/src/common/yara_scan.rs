//! `yara-scan`: match files against YARA(-subset) rules (static).

use std::sync::Arc;

use grabsec_core::module::ModuleError;
use grabsec_core::util::read_limited;
use grabsec_core::{AnalysisKind, Category, CheckModule, ModuleOutput, ScanContext};

use super::filescan::{FileResult, scan_files, yara_findings};
use crate::resources::Resources;

pub struct YaraScan {
    pub res: Arc<Resources>,
}

impl CheckModule for YaraScan {
    fn id(&self) -> &'static str {
        "yara-scan"
    }
    fn is_expensive(&self) -> bool {
        true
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
        scan_files(ctx, &mut out, |path, len| match read_limited(path, len) {
            Ok(data) => FileResult {
                findings: yara_findings(
                    self.res.rules.scan(&data),
                    &path.display().to_string(),
                    AnalysisKind::Static,
                    "MAL-YARA-001",
                    None,
                ),
                unreadable: false,
            },
            Err(_) => FileResult { findings: Vec::new(), unreadable: true },
        });
        Ok(out)
    }
}
