//! The scan engine: selects, runs and isolates check modules.

use std::panic::{self, AssertUnwindSafe};
use std::time::{Instant, SystemTime};

use crate::context::ScanContext;
use crate::finding::{AnalysisKind, Category, Finding, Severity};
use crate::module::{CheckModule, ModuleStatus, PrivilegeNeed};
use crate::report::{ModuleRun, Report};

/// Which modules to run.
#[derive(Debug, Clone, Default)]
pub struct ModuleSelection {
    /// Explicit module ids. Empty = all non-deep modules (plus deep ones if
    /// `deep` is set).
    pub include: Vec<String>,
    pub exclude: Vec<String>,
    pub deep: bool,
}

/// Progress notifications for interactive front ends.
#[derive(Debug)]
pub enum EngineEvent<'a> {
    ModuleStarted { id: &'a str, index: usize, total: usize },
    ModuleFinished { id: &'a str, status: &'a ModuleStatus, findings: usize },
}

pub struct Engine {
    modules: Vec<Box<dyn CheckModule>>,
}

impl Engine {
    pub fn new(modules: Vec<Box<dyn CheckModule>>) -> Self {
        Engine { modules }
    }

    pub fn modules(&self) -> impl Iterator<Item = &dyn CheckModule> {
        self.modules.iter().map(|m| m.as_ref())
    }

    /// Validate module ids given by the user. Returns the unknown ones.
    pub fn unknown_ids<'s>(&self, ids: &'s [String]) -> Vec<&'s str> {
        ids.iter().map(|s| s.as_str()).filter(|id| !self.modules.iter().any(|m| m.id() == *id)).collect()
    }

    fn is_selected(&self, m: &dyn CheckModule, sel: &ModuleSelection) -> bool {
        if sel.exclude.iter().any(|e| e == m.id()) {
            return false;
        }
        if sel.include.is_empty() { !m.is_deep() || sel.deep } else { sel.include.iter().any(|i| i == m.id()) }
    }

    /// Run all selected modules and build the report.
    pub fn run(
        &self,
        ctx: &ScanContext<'_>,
        sel: &ModuleSelection,
        mut on_event: impl FnMut(EngineEvent<'_>),
    ) -> Report {
        let started_at = SystemTime::now();
        let t0 = Instant::now();
        let host = ctx.platform.host_info();
        let family = host.os_family;

        let selected: Vec<&dyn CheckModule> =
            self.modules.iter().map(|m| m.as_ref()).filter(|m| self.is_selected(*m, sel)).collect();

        let mut runs = Vec::with_capacity(selected.len());
        let mut findings = Vec::new();

        if !ctx.is_elevated() {
            findings.push(
                Finding::new(
                    "GS-SCAN-001",
                    Severity::Info,
                    AnalysisKind::Dynamic,
                    Category::Scanner,
                    "Scan ran without elevated privileges",
                )
                .reason(
                    "Without root/Administrator rights other users' processes, memory, \
                     protected files and some kernel interfaces are not visible. \
                     Results are partial; modules that need elevation are skipped.",
                )
                .evidence("user", &ctx.privileges.user)
                .recommendation("Re-run with sudo / as elevated Administrator for full coverage.")
                .tap_module("engine"),
            );
        }

        let total = selected.len();
        for (index, m) in selected.into_iter().enumerate() {
            on_event(EngineEvent::ModuleStarted { id: m.id(), index, total });
            let mt = Instant::now();

            let supported = m.os_families().is_empty() || m.os_families().contains(&family);
            let (status, mut out_findings, inspected) = if !supported {
                (ModuleStatus::Skipped(format!("not available on {}", family.as_str())), vec![], 0)
            } else if m.privilege_need() == PrivilegeNeed::Required && !ctx.is_elevated() {
                (ModuleStatus::Skipped("requires root/Administrator privileges".into()), vec![], 0)
            } else {
                let result = panic::catch_unwind(AssertUnwindSafe(|| m.run(ctx)));
                match result {
                    Ok(Ok(mut out)) => {
                        if m.privilege_need() == PrivilegeNeed::Recommended && !ctx.is_elevated() {
                            out.limit("not elevated: results limited to what the current user can see");
                        }
                        let status = if let Some(reason) = out.skipped.take() {
                            ModuleStatus::Skipped(reason)
                        } else if out.limitations.is_empty() {
                            ModuleStatus::Completed
                        } else {
                            ModuleStatus::Partial(out.limitations.join("; "))
                        };
                        (status, out.findings, out.inspected)
                    }
                    Ok(Err(e)) => (ModuleStatus::Failed(e.to_string()), vec![], 0),
                    Err(panic) => {
                        let msg = panic
                            .downcast_ref::<&str>()
                            .map(|s| s.to_string())
                            .or_else(|| panic.downcast_ref::<String>().cloned())
                            .unwrap_or_else(|| "unknown panic".into());
                        (ModuleStatus::Failed(format!("module panicked: {msg}")), vec![], 0)
                    }
                }
            };

            for f in &mut out_findings {
                f.module = m.id().to_string();
            }
            on_event(EngineEvent::ModuleFinished { id: m.id(), status: &status, findings: out_findings.len() });
            runs.push(ModuleRun {
                id: m.id().to_string(),
                category: m.category(),
                analysis: m.analysis(),
                status,
                duration_ms: mt.elapsed().as_millis() as u64,
                findings: out_findings.len(),
                inspected,
            });
            findings.extend(out_findings);
        }

        Report::new(host, ctx.privileges.clone(), started_at, t0.elapsed(), runs, findings)
    }
}

trait TapModule {
    fn tap_module(self, id: &str) -> Self;
}

impl TapModule for Finding {
    fn tap_module(mut self, id: &str) -> Self {
        self.module = id.to_string();
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::ScanConfig;
    use crate::module::{ModuleError, ModuleOutput};
    use crate::platform::*;
    use std::path::PathBuf;

    struct MockPlatform {
        elevated: bool,
    }

    impl Platform for MockPlatform {
        fn host_info(&self) -> HostInfo {
            HostInfo {
                hostname: "test".into(),
                os_family: OsFamily::Linux,
                os: "linux".into(),
                arch: "x86_64".into(),
                kernel: None,
            }
        }
        fn privileges(&self) -> PrivilegeInfo {
            PrivilegeInfo {
                level: if self.elevated { PrivilegeLevel::Elevated } else { PrivilegeLevel::Unprivileged },
                user: "tester".into(),
                detail: None,
            }
        }
        fn processes(&self) -> Result<Collected<ProcessInfo>, PlatformError> {
            Ok(Collected::default())
        }
        fn sockets(&self) -> Result<Collected<SocketInfo>, PlatformError> {
            Ok(Collected::default())
        }
        fn persistence_entries(&self) -> Result<Collected<PersistenceEntry>, PlatformError> {
            Ok(Collected::default())
        }
        fn default_scan_paths(&self) -> Vec<PathBuf> {
            vec![]
        }
        fn critical_paths(&self) -> Vec<PathBuf> {
            vec![]
        }
        fn user_writable_dirs(&self) -> Vec<PathBuf> {
            vec![]
        }
    }

    struct Fixed {
        id: &'static str,
        need: PrivilegeNeed,
        deep: bool,
        families: &'static [OsFamily],
        behaviour: u8, // 0 ok, 1 err, 2 panic
    }

    impl CheckModule for Fixed {
        fn id(&self) -> &'static str {
            self.id
        }
        fn description(&self) -> &'static str {
            "test"
        }
        fn category(&self) -> Category {
            Category::Malware
        }
        fn analysis(&self) -> AnalysisKind {
            AnalysisKind::Static
        }
        fn privilege_need(&self) -> PrivilegeNeed {
            self.need
        }
        fn is_deep(&self) -> bool {
            self.deep
        }
        fn os_families(&self) -> &'static [OsFamily] {
            self.families
        }
        fn run(&self, _ctx: &ScanContext<'_>) -> Result<ModuleOutput, ModuleError> {
            match self.behaviour {
                0 => {
                    let mut o = ModuleOutput::new();
                    o.push(Finding::new("T-1", Severity::High, AnalysisKind::Static, Category::Malware, "x"));
                    Ok(o)
                }
                1 => Err("boom".into()),
                _ => panic!("kaputt"),
            }
        }
    }

    fn m(id: &'static str) -> Fixed {
        Fixed { id, need: PrivilegeNeed::None, deep: false, families: &[], behaviour: 0 }
    }

    fn status_of<'r>(r: &'r Report, id: &str) -> &'r ModuleStatus {
        &r.modules.iter().find(|m| m.id == id).unwrap().status
    }

    #[test]
    fn isolates_errors_and_panics() {
        let prev = panic::take_hook();
        panic::set_hook(Box::new(|_| {}));
        let engine = Engine::new(vec![
            Box::new(m("ok")),
            Box::new(Fixed { behaviour: 1, ..m("err") }),
            Box::new(Fixed { behaviour: 2, ..m("panic") }),
        ]);
        let p = MockPlatform { elevated: true };
        let cfg = ScanConfig::default();
        let ctx = ScanContext::new(&p, &cfg);
        let r = engine.run(&ctx, &ModuleSelection::default(), |_| {});
        panic::set_hook(prev);

        assert_eq!(status_of(&r, "ok"), &ModuleStatus::Completed);
        assert!(matches!(status_of(&r, "err"), ModuleStatus::Failed(e) if e == "boom"));
        assert!(matches!(status_of(&r, "panic"), ModuleStatus::Failed(e) if e.contains("kaputt")));
        assert_eq!(r.findings.len(), 1);
        assert_eq!(r.findings[0].module, "ok");
    }

    #[test]
    fn privilege_handling() {
        let engine = Engine::new(vec![
            Box::new(Fixed { need: PrivilegeNeed::Required, ..m("req") }),
            Box::new(Fixed { need: PrivilegeNeed::Recommended, ..m("rec") }),
        ]);
        let p = MockPlatform { elevated: false };
        let cfg = ScanConfig::default();
        let ctx = ScanContext::new(&p, &cfg);
        let r = engine.run(&ctx, &ModuleSelection::default(), |_| {});
        assert!(matches!(status_of(&r, "req"), ModuleStatus::Skipped(_)));
        assert!(matches!(status_of(&r, "rec"), ModuleStatus::Partial(_)));
        // the unprivileged notice + the finding of "rec"
        assert!(r.findings.iter().any(|f| f.rule_id == "GS-SCAN-001"));
        assert!(r.findings.iter().any(|f| f.module == "rec"));
    }

    #[test]
    fn selection_deep_exclude_and_os() {
        let engine = Engine::new(vec![
            Box::new(m("a")),
            Box::new(Fixed { deep: true, ..m("deep") }),
            Box::new(Fixed { families: &[OsFamily::Windows], ..m("win") }),
        ]);
        let p = MockPlatform { elevated: true };
        let cfg = ScanConfig::default();
        let ctx = ScanContext::new(&p, &cfg);

        let r = engine.run(&ctx, &ModuleSelection::default(), |_| {});
        assert!(r.modules.iter().all(|m| m.id != "deep"));
        assert!(matches!(status_of(&r, "win"), ModuleStatus::Skipped(_)));

        let sel = ModuleSelection { deep: true, exclude: vec!["a".into()], ..Default::default() };
        let r = engine.run(&ctx, &sel, |_| {});
        assert!(r.modules.iter().any(|m| m.id == "deep"));
        assert!(r.modules.iter().all(|m| m.id != "a"));

        let sel = ModuleSelection { include: vec!["deep".into()], ..Default::default() };
        let r = engine.run(&ctx, &sel, |_| {});
        assert_eq!(r.modules.len(), 1);

        assert_eq!(engine.unknown_ids(&["a".into(), "nope".into()]), vec!["nope"]);
    }
}
