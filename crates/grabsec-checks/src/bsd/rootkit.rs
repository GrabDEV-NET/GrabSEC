//! `bsd-rootkit` (FreeBSD): cross-view hidden-process detection.
//!
//! View 1: `sysctl kern.proc.proc` (the full process list).
//! View 2: per-PID `sysctl kern.proc.pid.<n>` brute force.
//! View 3: the system `ps` (userland view).
//! A process found by 2 but missing in 1 indicates kernel-level list
//! manipulation (DKOM on allproc); found by 1 but missing in 3 indicates a
//! trojaned ps / userland hook.

use std::collections::HashSet;

use grabsec_core::module::ModuleError;
use grabsec_core::{
    AnalysisKind, Category, CheckModule, Finding, ModuleOutput, OsFamily, PrivilegeNeed, ScanContext, Severity,
};
use grabsec_platform::bsd::{parse_ps, run_tool, sysctl};

pub struct FreeBsdRootkit;

impl CheckModule for FreeBsdRootkit {
    fn id(&self) -> &'static str {
        "bsd-rootkit"
    }
    fn description(&self) -> &'static str {
        "FreeBSD cross-view hidden process detection (process list vs PID probe vs ps)"
    }
    fn category(&self) -> Category {
        Category::Rootkit
    }
    fn analysis(&self) -> AnalysisKind {
        AnalysisKind::Dynamic
    }
    fn privilege_need(&self) -> PrivilegeNeed {
        PrivilegeNeed::Recommended
    }
    fn os_families(&self) -> &'static [OsFamily] {
        &[OsFamily::Bsd]
    }

    fn run(&self, ctx: &ScanContext<'_>) -> Result<ModuleOutput, ModuleError> {
        let mut out = ModuleOutput::new();
        let procs = sysctl::processes()?.items;
        let me = std::process::id();
        let listed: HashSet<u32> = procs.iter().map(|p| p.pid).collect();
        // helper processes started by GrabSEC itself (other modules run in parallel)
        let own_children: HashSet<u32> = procs.iter().filter(|p| p.ppid == Some(me)).map(|p| p.pid).collect();
        let max = listed.iter().copied().max().unwrap_or(0);
        // FreeBSD pid_max default is 99999
        let upto = if ctx.config.deep { 99_999 } else { (max + 1024).min(99_999) };
        out.inspected = upto as u64;
        let candidates: Vec<u32> = (1..=upto).filter(|p| !listed.contains(p) && sysctl::pid_exists(*p)).collect();
        if !candidates.is_empty() {
            let relisted: HashSet<u32> = sysctl::processes()?.items.iter().map(|p| p.pid).collect();
            for pid in candidates.into_iter().filter(|p| !relisted.contains(p) && sysctl::pid_exists(*p)) {
                out.push(
                    Finding::new("BSD-RK-001", Severity::Critical, AnalysisKind::Dynamic, Category::Rootkit,
                        format!("Process {pid} hidden from the kernel process list"))
                        .location(format!("pid {pid}"))
                        .reason("The PID answers a direct sysctl lookup but is missing from the full process list (checked twice). This indicates manipulation of kernel process lists (DKOM).")
                        .recommendation("Treat the host as compromised; acquire memory and rebuild from trusted media."),
                );
            }
        }
        if let Some(ps) = run_tool("/bin/ps", &["-axo", "pid=,ppid=,uid=,comm="]) {
            let ps_pids: HashSet<u32> = parse_ps(&ps).into_iter().map(|p| p.pid).collect();
            let alive = |p: u32| !own_children.contains(&p) && sysctl::pid_exists(p);
            for pid in super::ps_view_missing(&listed, &ps_pids, me, alive) {
                out.push(
                    Finding::new(
                        "BSD-RK-002",
                        Severity::High,
                        AnalysisKind::Dynamic,
                        Category::Rootkit,
                        format!("Process {pid} hidden from ps"),
                    )
                    .location(format!("pid {pid}"))
                    .reason(
                        "The kernel lists the process but /bin/ps does not show it: trojaned ps or userland hooking.",
                    )
                    .recommendation("Verify /bin/ps with `freebsd-update IDS` or against installation media."),
                );
            }
        }
        Ok(out)
    }
}
