//! Shared helpers for signature-based file inspection.

use std::path::Path;

use grabsec_core::fswalk::{self, WalkOptions, WalkStats};
use grabsec_core::{AnalysisKind, Category, Finding, ModuleOutput, ScanContext, Severity};
use grabsec_signatures::hash_file;
use grabsec_signatures::yara::RuleMatch;

use crate::resources::Resources;

/// Walk the scan paths and call `f` for each regular file within the size
/// limit. Access problems end up as module limitations.
pub fn for_each_scan_file(ctx: &ScanContext<'_>, out: &mut ModuleOutput, mut f: impl FnMut(&Path, u64)) {
    let opts = WalkOptions { max_depth: ctx.config.max_depth, ..WalkOptions::default() };
    let mut total = WalkStats::default();
    let mut too_big = 0u64;
    for root in ctx.file_scan_paths() {
        let st = fswalk::walk(&root, &opts, &mut |e| {
            if !e.meta.is_file() {
                return;
            }
            let len = e.meta.len();
            if len == 0 {
                return;
            }
            if len > ctx.config.max_file_size {
                too_big += 1;
                return;
            }
            f(e.path, len);
        });
        total.files += st.files;
        total.denied += st.denied;
        total.errors += st.errors;
    }
    out.inspected += total.files;
    if total.denied > 0 {
        out.limit(format!("{} files/directories not readable (permission denied)", total.denied));
    }
    if too_big > 0 {
        out.limit(format!("{too_big} files larger than --max-file-size skipped"));
    }
}

/// Hash `path` and look it up in the hash DB.
pub fn hash_finding(res: &Resources, path: &Path, context: Option<&str>) -> Option<Finding> {
    if res.hashdb.is_empty() {
        return None;
    }
    let h = hash_file(path, res.hashdb.wanted()).ok()?;
    let hit = res.hashdb.lookup(&h)?;
    let name = hit.name.clone().unwrap_or_else(|| "unnamed entry".into());
    Some(
        Finding::new(
            "MAL-HASH-001",
            Severity::Critical,
            AnalysisKind::Static,
            Category::Malware,
            format!("Known malicious file: {name}"),
        )
        .location(path.display().to_string())
        .reason(format!(
            "The file's {} hash is listed in the threat list '{}'. Hash matches are exact: \
             this file is byte-identical to a known sample.",
            hit.kind.as_str(),
            hit.source
        ))
        .evidence(hit.kind.as_str(), &hit.hash)
        .evidence("size", h.size)
        .evidence_opt("context", context)
        .recommendation(
            "Isolate the host, preserve the file for analysis (do not execute it) and investigate \
             how it got there. GrabSEC does not delete or quarantine files.",
        ),
    )
}

/// Turn YARA matches into findings.
pub fn yara_findings(
    matches: Vec<RuleMatch>,
    location: &str,
    analysis: AnalysisKind,
    rule_id: &str,
    context: Option<&str>,
) -> Vec<Finding> {
    matches
        .into_iter()
        .map(|m| {
            let severity = m.meta_str("severity").and_then(|s| s.parse::<Severity>().ok()).unwrap_or(Severity::High);
            let desc = m.meta_str("description").unwrap_or("no description").to_string();
            let strings: Vec<String> =
                m.strings.iter().take(5).map(|s| format!("{}@{:#x}: {}", s.id, s.offset, s.preview)).collect();
            Finding::new(rule_id, severity, analysis, Category::Malware, format!("YARA rule {} matched", m.rule))
                .location(location)
                .reason(format!(
                    "Content matches signature rule '{}': {desc}. Signature matches indicate known patterns; \
                     heuristic rules can also match legitimate files (e.g. security tools, documentation).",
                    m.rule
                ))
                .evidence("rule", &m.rule)
                .evidence_opt("tags", (!m.tags.is_empty()).then(|| m.tags.join(",")))
                .evidence_opt("strings", (!strings.is_empty()).then(|| strings.join(" | ")))
                .evidence_opt("context", context)
                .recommendation("Review the file/process; confirm with a second engine or a sandbox before acting.")
        })
        .collect()
}
