//! Memory forensics on Windows: committed private memory that is both
//! writable and executable (RWX) is the typical footprint of shellcode
//! injection, reflective DLL loading and unpacking stubs.
//!
//! Only `VirtualQueryEx` is used: region metadata is read, process memory is
//! neither read nor written. JIT runtimes (browsers, .NET, Java, Node,
//! PowerShell) legitimately allocate RWX memory; they are reported with
//! reduced severity. The name-based JIT list can be abused by malware that
//! injects into or masquerades as such a process.

use grabsec_core::module::ModuleError;
use grabsec_core::{
    AnalysisKind, Category, CheckModule, Finding, ModuleOutput, OsFamily, PrivilegeNeed, ScanContext, Severity,
};
use grabsec_platform::parsers_windows::is_write_exec;
use grabsec_platform::windows::process::snapshot;
use grabsec_platform::windows::{RegionKind, private_exec_regions};

pub struct WindowsMemory;

/// Processes known to use JIT compilers (RWX memory is expected).
const JIT_PROCESSES: [&str; 22] = [
    "chrome.exe",
    "msedge.exe",
    "msedgewebview2.exe",
    "firefox.exe",
    "brave.exe",
    "opera.exe",
    "iexplore.exe",
    "java.exe",
    "javaw.exe",
    "node.exe",
    "dotnet.exe",
    "powershell.exe",
    "pwsh.exe",
    "powershell_ise.exe",
    "code.exe",
    "teams.exe",
    "ms-teams.exe",
    "slack.exe",
    "discord.exe",
    "spotify.exe",
    "devenv.exe",
    "searchapp.exe",
];

fn is_jit(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    JIT_PROCESSES.contains(&n.as_str())
}

impl CheckModule for WindowsMemory {
    fn id(&self) -> &'static str {
        "windows-memory"
    }

    fn description(&self) -> &'static str {
        "Process memory map analysis: private RWX regions indicating code injection"
    }

    fn category(&self) -> Category {
        Category::Memory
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

    fn run(&self, _ctx: &ScanContext<'_>) -> Result<ModuleOutput, ModuleError> {
        let mut out = ModuleOutput::new();
        let mut denied = 0usize;
        let me = std::process::id();
        for p in snapshot()? {
            if p.pid <= 4 || p.pid == me {
                continue;
            }
            let regions = match private_exec_regions(p.pid) {
                Ok(r) => r,
                Err(_) => {
                    denied += 1;
                    continue;
                }
            };
            out.inspected += 1;
            let rwx: Vec<_> =
                regions.iter().filter(|r| r.kind == RegionKind::Private && is_write_exec(r.protect)).collect();
            if rwx.is_empty() {
                continue;
            }
            let total: usize = rwx.iter().map(|r| r.size).sum();
            let first: Vec<String> = rwx.iter().take(5).map(|r| format!("{:#x}+{:#x}", r.base, r.size)).collect();
            let private_rx =
                regions.iter().filter(|r| r.kind == RegionKind::Private && !is_write_exec(r.protect)).count();
            let jit = is_jit(&p.name);
            let (sev, why) = if jit {
                (
                    Severity::Low,
                    "Process contains private memory that is writable and executable. This process is a known \
                     JIT runtime, where RWX memory is normal; it is still listed because injected code \
                     frequently hides in such processes.",
                )
            } else {
                (
                    Severity::Medium,
                    "Process contains committed private memory that is writable and executable (RWX). Regular \
                     compiled programs map code from image files; RWX private memory is typical of shellcode \
                     injection, reflective DLL loading or packers. Some legitimate software (JIT engines, \
                     anti-cheat, older DRM) also does this.",
                )
            };
            out.push(
                Finding::new(
                    "WIN-MEM-001",
                    sev,
                    AnalysisKind::Dynamic,
                    Category::Memory,
                    format!("RWX private memory in {} (PID {})", p.name, p.pid),
                )
                .reason(why)
                .location(format!("pid {} ({})", p.pid, p.name))
                .evidence("pid", p.pid)
                .evidence("process", &p.name)
                .evidence("rwx_regions", rwx.len())
                .evidence("rwx_bytes", total)
                .evidence("first_regions", first.join(", "))
                .evidence("private_rx_regions", private_rx)
                .evidence("jit_runtime", jit)
                .recommendation(
                    "Dump the listed regions (e.g. with a memory forensics tool) and scan them with YARA; check the \
                     process's parent, image path and loaded modules.",
                ),
            );
        }
        if denied > 0 {
            out.limit(format!(
                "{denied} processes could not be opened for memory queries (protected processes or not elevated)"
            ));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jit_names_case_insensitive() {
        assert!(is_jit("Chrome.EXE"));
        assert!(is_jit("pwsh.exe"));
        assert!(!is_jit("notepad.exe"));
    }
}
