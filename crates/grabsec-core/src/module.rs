//! The check-module contract.
//!
//! A check module is a self-contained unit that inspects one aspect of the
//! system and emits [`Finding`]s. Modules are registered in
//! `grabsec-checks::registry`; the engine only knows this trait. To add a
//! check, implement [`CheckModule`] and add it to the registry – no change in
//! the core is required.

use serde::{Deserialize, Serialize};

use crate::context::ScanContext;
use crate::finding::{AnalysisKind, Category, Finding};
use crate::platform::OsFamily;

/// How much a module depends on elevated privileges.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PrivilegeNeed {
    /// Works fully without root/Administrator.
    None,
    /// Runs without, but results are partial (e.g. other users' processes).
    Recommended,
    /// Pointless without elevation; skipped with a note when unprivileged.
    Required,
}

/// Final state of a module run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", content = "detail", rename_all = "lowercase")]
pub enum ModuleStatus {
    /// Ran to completion with full visibility.
    Completed,
    /// Ran, but some data could not be read (usually privileges).
    Partial(String),
    /// Did not run (unsupported platform, missing privileges, no input).
    Skipped(String),
    /// Aborted with an error or panic. Other modules are unaffected.
    Failed(String),
}

impl ModuleStatus {
    pub fn label(&self) -> &'static str {
        match self {
            ModuleStatus::Completed => "completed",
            ModuleStatus::Partial(_) => "partial",
            ModuleStatus::Skipped(_) => "skipped",
            ModuleStatus::Failed(_) => "failed",
        }
    }

    pub fn detail(&self) -> Option<&str> {
        match self {
            ModuleStatus::Completed => None,
            ModuleStatus::Partial(d) | ModuleStatus::Skipped(d) | ModuleStatus::Failed(d) => Some(d),
        }
    }
}

/// What a module returns.
#[derive(Debug, Clone, Default)]
pub struct ModuleOutput {
    pub findings: Vec<Finding>,
    /// Reasons why visibility was limited. Non-empty => status `Partial`.
    pub limitations: Vec<String>,
    /// Number of objects inspected (files, processes, sockets …), for the
    /// report. Purely informational.
    pub inspected: u64,
    /// Set by a module that decided at runtime that it has nothing to do
    /// (e.g. no baseline given). Results in status `Skipped`.
    pub skipped: Option<String>,
}

impl ModuleOutput {
    pub fn new() -> Self {
        Self::default()
    }

    /// Output of a module that did not run, with the reason.
    pub fn skip(reason: impl Into<String>) -> Self {
        ModuleOutput { skipped: Some(reason.into()), ..Self::default() }
    }

    pub fn push(&mut self, f: Finding) {
        self.findings.push(f);
    }

    pub fn limit(&mut self, why: impl Into<String>) {
        let why = why.into();
        if !self.limitations.contains(&why) {
            self.limitations.push(why);
        }
    }

    /// Merge warnings of a partial collection into the limitations.
    pub fn absorb_warnings(&mut self, complete: bool, warnings: &[String]) {
        for w in warnings {
            self.limit(w.clone());
        }
        if !complete && warnings.is_empty() {
            self.limit("data source returned incomplete results");
        }
    }
}

/// Error type for modules: anything displayable.
pub type ModuleError = Box<dyn std::error::Error + Send + Sync>;

pub trait CheckModule: Send + Sync {
    /// Stable, short, kebab-case identifier used on the command line.
    fn id(&self) -> &'static str;

    /// One-line description shown by `grabsec modules`.
    fn description(&self) -> &'static str;

    fn category(&self) -> Category;

    /// Primary analysis method. Individual findings carry their own kind,
    /// a module may mix both.
    fn analysis(&self) -> AnalysisKind;

    fn privilege_need(&self) -> PrivilegeNeed {
        PrivilegeNeed::None
    }

    /// OS families this module supports. Empty = all.
    fn os_families(&self) -> &'static [OsFamily] {
        &[]
    }

    /// Expensive modules (full memory scans …) only run when selected
    /// explicitly or with `--deep`.
    fn is_deep(&self) -> bool {
        false
    }

    /// Long-running modules (file system walks, package verification) are
    /// started after the quick ones, so that with a time budget or few
    /// worker threads the fast, high-value checks always run.
    fn is_expensive(&self) -> bool {
        false
    }

    /// Execute the check. Must be read-only.
    fn run(&self, ctx: &ScanContext<'_>) -> Result<ModuleOutput, ModuleError>;
}
