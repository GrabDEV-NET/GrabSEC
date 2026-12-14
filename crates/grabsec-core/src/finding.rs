//! The finding data model.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// How severe a finding is. Ordered from least to most severe, so
/// `Severity::High > Severity::Low` holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Inventory / context information, not suspicious by itself.
    Info,
    /// Weak indicator or minor hardening gap.
    Low,
    /// Suspicious, should be reviewed.
    Medium,
    /// Strong indicator of compromise or serious misconfiguration.
    High,
    /// Near-certain compromise (e.g. known-malicious hash, hidden process).
    Critical,
}

impl Severity {
    pub const ALL: [Severity; 5] =
        [Severity::Info, Severity::Low, Severity::Medium, Severity::High, Severity::Critical];

    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

impl FromStr for Severity {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "info" | "informational" => Ok(Severity::Info),
            "low" => Ok(Severity::Low),
            "medium" | "med" => Ok(Severity::Medium),
            "high" => Ok(Severity::High),
            "critical" | "crit" => Ok(Severity::Critical),
            other => Err(format!("unknown severity '{other}' (expected info, low, medium, high, critical)")),
        }
    }
}

/// Which analysis method produced the finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AnalysisKind {
    /// Looks at data at rest: file contents, hashes, signatures, configuration
    /// files, on-disk integrity.
    Static,
    /// Looks at the running system: processes, memory, sockets, kernel state,
    /// cross-view comparisons.
    Dynamic,
}

impl AnalysisKind {
    pub fn as_str(self) -> &'static str {
        match self {
            AnalysisKind::Static => "static",
            AnalysisKind::Dynamic => "dynamic",
        }
    }
}

impl fmt::Display for AnalysisKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

/// Functional area of a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Category {
    Malware,
    Rootkit,
    Persistence,
    Integrity,
    Network,
    Memory,
    Hardening,
    /// Findings about the scan itself (missing privileges, unreadable rules).
    Scanner,
}

impl Category {
    pub fn as_str(self) -> &'static str {
        match self {
            Category::Malware => "malware",
            Category::Rootkit => "rootkit",
            Category::Persistence => "persistence",
            Category::Integrity => "integrity",
            Category::Network => "network",
            Category::Memory => "memory",
            Category::Hardening => "hardening",
            Category::Scanner => "scanner",
        }
    }
}

impl fmt::Display for Category {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

/// A single result reported by a check module.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    /// Stable rule identifier, e.g. `LNX-RK-001`. Useful for suppression lists
    /// and for documentation.
    pub rule_id: String,
    /// Id of the module that produced the finding (filled in by the engine).
    pub module: String,
    pub severity: Severity,
    pub analysis: AnalysisKind,
    pub category: Category,
    /// One-line summary.
    pub title: String,
    /// Why this is considered suspicious. Always human readable.
    pub reason: String,
    /// The affected object (path, pid, socket, registry key …).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    /// Supporting data (hashes, matched strings, command lines …).
    #[serde(skip_serializing_if = "BTreeMap::is_empty", default)]
    pub evidence: BTreeMap<String, String>,
    /// What an analyst could do next. GrabSEC never does this itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recommendation: Option<String>,
}

impl Finding {
    /// Start a new finding. Use the builder methods to add details.
    pub fn new(
        rule_id: impl Into<String>,
        severity: Severity,
        analysis: AnalysisKind,
        category: Category,
        title: impl Into<String>,
    ) -> Self {
        Finding {
            rule_id: rule_id.into(),
            module: String::new(),
            severity,
            analysis,
            category,
            title: title.into(),
            reason: String::new(),
            location: None,
            evidence: BTreeMap::new(),
            recommendation: None,
        }
    }

    pub fn reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = reason.into();
        self
    }

    pub fn location(mut self, location: impl Into<String>) -> Self {
        self.location = Some(location.into());
        self
    }

    pub fn evidence(mut self, key: impl Into<String>, value: impl ToString) -> Self {
        self.evidence.insert(key.into(), value.to_string());
        self
    }

    pub fn evidence_opt(self, key: impl Into<String>, value: Option<impl ToString>) -> Self {
        match value {
            Some(v) => self.evidence(key, v),
            None => self,
        }
    }

    pub fn recommendation(mut self, rec: impl Into<String>) -> Self {
        self.recommendation = Some(rec.into());
        self
    }

    pub fn with_severity(mut self, severity: Severity) -> Self {
        self.severity = severity;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_is_ordered() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::High > Severity::Medium);
        assert!(Severity::Medium > Severity::Low);
        assert!(Severity::Low > Severity::Info);
        let mut v = vec![Severity::Low, Severity::Critical, Severity::Info];
        v.sort();
        assert_eq!(v, vec![Severity::Info, Severity::Low, Severity::Critical]);
    }

    #[test]
    fn severity_parses_case_insensitive() {
        assert_eq!("HIGH".parse::<Severity>().unwrap(), Severity::High);
        assert_eq!(" crit ".parse::<Severity>().unwrap(), Severity::Critical);
        assert!("urgent".parse::<Severity>().is_err());
        for s in Severity::ALL {
            assert_eq!(s.as_str().parse::<Severity>().unwrap(), s);
        }
    }

    #[test]
    fn finding_builder_and_json_shape() {
        let f = Finding::new("TEST-001", Severity::High, AnalysisKind::Dynamic, Category::Rootkit, "Hidden process")
            .reason("visible via probe, not via listing")
            .location("pid 4242")
            .evidence("pid", 4242)
            .evidence_opt("name", None::<String>);

        let json = serde_json::to_value(&f).unwrap();
        assert_eq!(json["severity"], "high");
        assert_eq!(json["analysis"], "dynamic");
        assert_eq!(json["category"], "rootkit");
        assert_eq!(json["evidence"]["pid"], "4242");
        assert!(json["evidence"].get("name").is_none());
        assert!(json.get("recommendation").is_none());
    }
}
