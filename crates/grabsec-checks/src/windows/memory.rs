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
use grabsec_platform::windows::process::module_names;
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

/// DLLs of runtimes that JIT-compile code into RWX memory.
const JIT_RUNTIME_MODULES: &[&str] = &[
    "clr.dll",      // .NET Framework 4.x
    "coreclr.dll",  // .NET (Core) 5+
    "clrjit.dll",   // .NET JIT
    "mscorwks.dll", // .NET Framework 2.0/3.5
    "jvm.dll",      // Java HotSpot
    "mono-2.0-bdwgc.dll",
    "mono-2.0-sgen.dll",
    "libnode.dll", // embedded Node.js / V8
    "v8.dll",
    "chakra.dll",
    "jscript9.dll",
];

/// Which JIT runtime (if any) a module list indicates.
pub fn jit_runtime(modules: &[String]) -> Option<&'static str> {
    JIT_RUNTIME_MODULES.iter().copied().find(|m| modules.iter().any(|x| x == m))
}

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

    fn run(&self, ctx: &ScanContext<'_>) -> Result<ModuleOutput, ModuleError> {
        let mut out = ModuleOutput::new();
        let mut denied = 0usize;
        let me = std::process::id();
        let procs = snapshot()?;
        let total = procs.len();
        for (n, p) in procs.into_iter().enumerate() {
            if ctx.time_up() {
                out.limit(format!("time budget exhausted: stopped after {n} of {total} processes"));
                break;
            }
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
            // Prefer evidence (a loaded JIT runtime DLL) over the spoofable name list.
            let runtime = module_names(p.pid).ok().and_then(|m| jit_runtime(&m));
            let jit = runtime.is_some() || is_jit(&p.name);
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
                .evidence_opt("jit_runtime", runtime)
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

    #[test]
    fn detects_jit_runtime_by_module() {
        let m = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(jit_runtime(&m(&["ntdll.dll", "clr.dll"])), Some("clr.dll"));
        assert_eq!(jit_runtime(&m(&["ntdll.dll", "coreclr.dll", "clrjit.dll"])), Some("coreclr.dll"));
        assert_eq!(jit_runtime(&m(&["ntdll.dll", "kernel32.dll"])), None);
    }
}
