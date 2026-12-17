//! The scan report.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

use crate::finding::{AnalysisKind, Category, Finding, Severity};
use crate::module::ModuleStatus;
use crate::platform::{HostInfo, PrivilegeInfo};
use crate::suppress::{EntryState, SuppressionList, SuppressionUse};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleRun {
    pub id: String,
    pub category: Category,
    pub analysis: AnalysisKind,
    pub status: ModuleStatus,
    pub duration_ms: u64,
    pub findings: usize,
    pub inspected: u64,
}

/// Amount of signature data the scan used (built-in plus supplied files).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureData {
    pub hashes: usize,
    pub yara_rules: usize,
    pub ioc_ips: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Summary {
    pub total: usize,
    pub by_severity: BTreeMap<String, usize>,
    pub by_analysis: BTreeMap<String, usize>,
    pub highest: Option<Severity>,
    /// Findings hidden by `--min-severity`.
    pub suppressed: usize,
    /// Findings hidden by `--suppress` lists (see `Report::suppressions`).
    #[serde(default)]
    pub suppressed_by_list: usize,
}

impl Summary {
    fn compute(findings: &[Finding], suppressed: usize) -> Self {
        let mut s = Summary { total: findings.len(), suppressed, ..Default::default() };
        for sev in Severity::ALL {
            s.by_severity.insert(sev.as_str().into(), 0);
        }
        for f in findings {
            *s.by_severity.entry(f.severity.as_str().into()).or_default() += 1;
            *s.by_analysis.entry(f.analysis.as_str().into()).or_default() += 1;
        }
        s.highest = findings.iter().map(|f| f.severity).max();
        s
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub tool: String,
    pub version: String,
    pub schema_version: u32,
    /// RFC 3339 UTC timestamp.
    pub started_at: String,
    pub duration_ms: u64,
    pub host: HostInfo,
    pub privileges: PrivilegeInfo,
    /// Configuration file used for this scan, if any.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub config_file: Option<String>,
    /// Signature data loaded for this scan.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub signatures: Option<SignatureData>,
    pub modules: Vec<ModuleRun>,
    pub findings: Vec<Finding>,
    pub summary: Summary,
    /// Suppression entries of this scan and how many findings each hid.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub suppressions: Vec<SuppressionUse>,
}

impl Report {
    pub fn new(
        host: HostInfo,
        privileges: PrivilegeInfo,
        started_at: SystemTime,
        duration: Duration,
        modules: Vec<ModuleRun>,
        mut findings: Vec<Finding>,
    ) -> Self {
        sort_findings(&mut findings);
        let summary = Summary::compute(&findings, 0);
        Report {
            tool: "grabsec".into(),
            version: crate::VERSION.into(),
            schema_version: crate::REPORT_SCHEMA_VERSION,
            started_at: humantime::format_rfc3339_seconds(started_at).to_string(),
            duration_ms: duration.as_millis() as u64,
            host,
            privileges,
            config_file: None,
            signatures: None,
            modules,
            findings,
            summary,
            suppressions: Vec::new(),
        }
    }

    /// Hide findings covered by `list` (applied before `--min-severity`).
    /// `today` is `YYYY-MM-DD`. Returns warnings for expired and unused
    /// entries; the per-entry statistics end up in `suppressions`.
    pub fn apply_suppressions(&mut self, list: &SuppressionList, today: &str) -> Vec<String> {
        let before = self.findings.len();
        let (kept, uses) = list.apply(std::mem::take(&mut self.findings), today);
        self.findings = kept;
        let hidden = before - self.findings.len();
        let mut warnings = Vec::new();
        for u in &uses {
            match u.state {
                EntryState::Expired => warnings.push(format!(
                    "suppression {} ({}) expired on {} and was not applied",
                    u.source,
                    u.rule,
                    u.expires.as_deref().unwrap_or("?")
                )),
                EntryState::Active if u.matched == 0 => {
                    warnings.push(format!("suppression {} ({}) matched no finding", u.source, u.rule))
                }
                EntryState::Active => {}
            }
        }
        let by_list = self.summary.suppressed_by_list + hidden;
        self.summary = Summary::compute(&self.findings, self.summary.suppressed);
        self.summary.suppressed_by_list = by_list;
        self.suppressions.extend(uses);
        warnings
    }

    /// Drop findings below `min` and recompute the summary.
    pub fn apply_min_severity(&mut self, min: Severity) {
        let before = self.findings.len();
        self.findings.retain(|f| f.severity >= min);
        let suppressed = self.summary.suppressed + (before - self.findings.len());
        let by_list = self.summary.suppressed_by_list;
        self.summary = Summary::compute(&self.findings, suppressed);
        self.summary.suppressed_by_list = by_list;
    }

    /// Process exit code: 0 = nothing at/above `fail_on`, 1 = findings at or
    /// above `fail_on`, 3 = at least one module failed (and nothing worse).
    pub fn exit_code(&self, fail_on: Severity) -> i32 {
        if self.findings.iter().any(|f| f.severity >= fail_on) {
            1
        } else if self.modules.iter().any(|m| matches!(m.status, ModuleStatus::Failed(_))) {
            3
        } else {
            0
        }
    }
}

/// Most severe first, then by category, module and title for stable output.
pub fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.category.as_str().cmp(b.category.as_str()))
            .then_with(|| a.module.cmp(&b.module))
            .then_with(|| a.title.cmp(&b.title))
            .then_with(|| a.location.cmp(&b.location))
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::{OsFamily, PrivilegeLevel};

    fn f(sev: Severity, kind: AnalysisKind) -> Finding {
        Finding::new("X", sev, kind, Category::Malware, format!("{sev}"))
    }

    fn report(findings: Vec<Finding>, failed: bool) -> Report {
        Report::new(
            HostInfo {
                hostname: "h".into(),
                os_family: OsFamily::Linux,
                os: "linux".into(),
                arch: "x86_64".into(),
                kernel: None,
            },
            PrivilegeInfo { level: PrivilegeLevel::Elevated, user: "root".into(), detail: None },
            SystemTime::UNIX_EPOCH,
            Duration::from_millis(5),
            vec![ModuleRun {
                id: "m".into(),
                category: Category::Malware,
                analysis: AnalysisKind::Static,
                status: if failed { ModuleStatus::Failed("x".into()) } else { ModuleStatus::Completed },
                duration_ms: 1,
                findings: 0,
                inspected: 0,
            }],
            findings,
        )
    }

    #[test]
    fn sorted_and_summarised() {
        let r = report(
            vec![
                f(Severity::Low, AnalysisKind::Static),
                f(Severity::Critical, AnalysisKind::Dynamic),
                f(Severity::Medium, AnalysisKind::Static),
            ],
            false,
        );
        assert_eq!(r.findings[0].severity, Severity::Critical);
        assert_eq!(r.findings[2].severity, Severity::Low);
        assert_eq!(r.summary.total, 3);
        assert_eq!(r.summary.by_severity["critical"], 1);
        assert_eq!(r.summary.by_analysis["static"], 2);
        assert_eq!(r.summary.highest, Some(Severity::Critical));
        assert_eq!(r.started_at, "1970-01-01T00:00:00Z");
    }

    #[test]
    fn min_severity_filter_counts_suppressed() {
        let mut r =
            report(vec![f(Severity::Info, AnalysisKind::Static), f(Severity::High, AnalysisKind::Static)], false);
        r.apply_min_severity(Severity::Low);
        assert_eq!(r.findings.len(), 1);
        assert_eq!(r.summary.suppressed, 1);
        assert_eq!(r.summary.total, 1);
    }

    #[test]
    fn suppressions_change_summary_and_exit_code() {
        let mut r =
            report(vec![f(Severity::High, AnalysisKind::Static), f(Severity::Low, AnalysisKind::Static)], false);
        let list = SuppressionList::parse(
            "[[suppress]]\nrule = \"X\"\nreason = \"accepted\"\n\n[[suppress]]\nrule = \"Y\"\nreason = \"unused\"\n",
            "s",
        )
        .unwrap();
        let w = r.apply_suppressions(&list, "2026-12-16");
        assert!(r.findings.is_empty());
        assert_eq!(r.summary.suppressed_by_list, 2);
        assert_eq!(r.summary.total, 0);
        assert_eq!(r.exit_code(Severity::High), 0);
        assert_eq!(r.suppressions[0].matched, 2);
        assert_eq!(w, ["suppression s#2 (Y) matched no finding"]);
        r.apply_min_severity(Severity::Low);
        assert_eq!(r.summary.suppressed_by_list, 2, "kept across min-severity");
    }

    #[test]
    fn exit_codes() {
        let r = report(vec![f(Severity::Medium, AnalysisKind::Static)], false);
        assert_eq!(r.exit_code(Severity::High), 0);
        assert_eq!(r.exit_code(Severity::Medium), 1);
        let r = report(vec![], true);
        assert_eq!(r.exit_code(Severity::High), 3);
    }
}
