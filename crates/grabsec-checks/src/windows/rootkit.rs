//! Cross-view hidden process detection.
//!
//! View 1: the ToolHelp process snapshot (backed by
//! `NtQuerySystemInformation`, which walks the kernel's active process list).
//! View 2: brute-force `OpenProcess` over the PID space, which resolves PIDs
//! through the kernel handle table (`PspCidTable`).
//!
//! A rootkit that unlinks its process from the active process list (DKOM)
//! disappears from view 1 but usually stays resolvable in view 2. This does
//! not detect rootkits that also scrub the CID table or hook `OpenProcess`
//! in the kernel – a userspace tool cannot rule those out.

use std::collections::HashSet;

use grabsec_core::module::ModuleError;
use grabsec_core::{
    AnalysisKind, Category, CheckModule, Finding, ModuleOutput, OsFamily, PrivilegeNeed, ScanContext, Severity,
};
use grabsec_platform::windows::process::{Probe, probe_process};
use grabsec_platform::windows::process::{exe_path, snapshot_pids};

pub struct WindowsRootkit;

/// PID upper bound for the brute force.
fn probe_limit(max_listed: u32, deep: bool) -> u32 {
    if deep {
        // Windows PIDs are multiples of 4 and practically below 2^22.
        4_194_304
    } else {
        max_listed.saturating_mul(2).saturating_add(4096).max(65_536)
    }
}

impl CheckModule for WindowsRootkit {
    fn id(&self) -> &'static str {
        "windows-rootkit"
    }

    fn description(&self) -> &'static str {
        "Cross-view: process list (ToolHelp) vs. direct PID probing (OpenProcess) to find DKOM-hidden processes"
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
        &[OsFamily::Windows]
    }

    fn run(&self, ctx: &ScanContext<'_>) -> Result<ModuleOutput, ModuleError> {
        let mut out = ModuleOutput::new();
        let listed: HashSet<u32> = snapshot_pids()?;
        let max_listed = listed.iter().copied().max().unwrap_or(0);
        let limit = probe_limit(max_listed, ctx.config.deep);

        let mut candidates = Vec::new();
        let mut unknown = 0u64;
        // PID 0 (Idle) cannot be opened; the low two bits of a PID are ignored
        // by the kernel, so stepping by 4 covers every possible process.
        for pid in (8..=limit).step_by(4) {
            out.inspected += 1;
            if listed.contains(&pid) {
                continue;
            }
            match probe_process(pid) {
                Probe::Running | Probe::AccessDenied => candidates.push(pid),
                Probe::NotFound | Probe::Exited => {}
                Probe::Unknown => unknown += 1,
            }
        }
        if unknown > 0 {
            out.limit(format!("{unknown} PIDs returned unexpected errors while probing"));
        }
        if candidates.is_empty() {
            return Ok(out);
        }

        // Second look to rule out processes started during the probe.
        let relisted = snapshot_pids()?;
        for pid in candidates {
            if relisted.contains(&pid) {
                continue;
            }
            // Only a process confirmed to be running is a strong indicator.
            // "Access denied" can also be an exited process whose object is
            // still referenced by a handle held by a privileged service.
            let (severity, confirmed) = match probe_process(pid) {
                Probe::Running => (Severity::Critical, true),
                Probe::AccessDenied => (Severity::Medium, false),
                _ => continue,
            };
            let path = exe_path(pid).ok();
            out.push(
                Finding::new(
                    "WIN-RK-001",
                    severity,
                    AnalysisKind::Dynamic,
                    Category::Rootkit,
                    if confirmed {
                        format!("Process hidden from the process list (PID {pid})")
                    } else {
                        format!("Unlisted PID {pid} exists but cannot be opened")
                    },
                )
                .evidence(
                    "state",
                    if confirmed { "running (confirmed)" } else { "access denied (running state unknown)" },
                )
                .reason(
                    "The PID resolves to a running process when opened directly, but it is missing from two \
                     consecutive process-list snapshots. Unlinking a process from the kernel's active process \
                     list (DKOM) is a classic rootkit technique. Possible false positives: a process that started \
                     and was listed only between the two snapshots, or exotic minimal/pico processes on some \
                     builds (Registry, Memory Compression and Secure System are normally listed).",
                )
                .location(format!("pid {pid}"))
                .evidence("pid", pid)
                .evidence_opt("image", path.map(|p| p.display().to_string()))
                .evidence("probe_limit", limit)
                .recommendation(
                    "Re-run the scan to confirm; then investigate offline (memory image with Volatility \
                     `windows.psscan` vs `windows.pslist`) or with a boot-time / kernel-level scanner.",
                ),
            );
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits() {
        assert_eq!(probe_limit(1000, false), 65_536);
        assert_eq!(probe_limit(100_000, false), 204_096);
        assert_eq!(probe_limit(10, true), 4_194_304);
        assert_eq!(probe_limit(u32::MAX, false), u32::MAX);
    }
}
