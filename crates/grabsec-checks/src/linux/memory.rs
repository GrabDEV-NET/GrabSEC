//! `linux-memory`: process memory forensics via /proc/<pid>/maps and
//! /proc/<pid>/mem (dynamic, read-only).
//!
//! * executable mappings of deleted files, memfd objects or temp dirs,
//! * anonymous RWX regions (shellcode/injection indicator),
//! * with `--deep`: YARA scan of readable process memory.

use std::fs::File;
use std::os::unix::fs::FileExt;
use std::sync::Arc;

use grabsec_core::module::ModuleError;
use grabsec_core::{
    AnalysisKind, Category, CheckModule, Finding, ModuleOutput, OsFamily, PrivilegeNeed, ScanContext, Severity,
};
use grabsec_platform::linux::procfs;
use grabsec_platform::parsers::MapsEntry;

use crate::common::filescan::yara_findings;
use crate::resources::Resources;

/// Programs with JIT compilers legitimately map RWX memory.
const JIT_PROCESSES: &[&str] = &[
    "java",
    "node",
    "chrome",
    "chromium",
    "firefox",
    "firefox-esr",
    "thunderbird",
    "dotnet",
    "mono",
    "qemu",
    "Web Content",
    "WebExtensions",
    "code",
    "electron",
    "slack",
    "teams",
    "gnome-shell",
    "pypy",
    "luajit",
    "php-fpm",
    "beam.smp",
    "julia",
    "Isolated Web Co",
    "RDD Process",
    "Socket Process",
    "Utility Process",
];

pub struct LinuxMemory {
    pub res: Arc<Resources>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct MapsVerdict {
    pub rwx_anon: Vec<String>,
    pub exec_deleted: Vec<String>,
    pub exec_memfd: Vec<String>,
    pub exec_tmp: Vec<String>,
}

/// Classify the mappings of one process (pure).
pub fn assess_maps(maps: &[MapsEntry]) -> MapsVerdict {
    let mut v = MapsVerdict::default();
    for m in maps.iter().filter(|m| m.exec) {
        let desc = format!("{:#x}-{:#x} {}", m.start, m.end, m.path);
        if m.is_memfd() {
            v.exec_memfd.push(desc);
        } else if m.is_deleted() {
            v.exec_deleted.push(desc);
        } else if ["/tmp/", "/var/tmp/", "/dev/shm/"].iter().any(|t| m.path.starts_with(t)) {
            v.exec_tmp.push(desc);
        } else if m.write && m.is_anonymous() && m.path != "[vsyscall]" {
            v.rwx_anon.push(desc);
        }
    }
    v
}

fn is_jit(name: &str) -> bool {
    JIT_PROCESSES.iter().any(|j| name.starts_with(j))
}

impl LinuxMemory {
    fn yara_memory(&self, pid: u32, maps: &[MapsEntry], budget: u64, out: &mut ModuleOutput, loc: &str) -> bool {
        let Ok(mem) = File::open(format!("/proc/{pid}/mem")) else { return false };
        let mut used = 0u64;
        for m in maps.iter().filter(|m| m.read && !m.path.starts_with("[v")) {
            if used >= budget {
                break;
            }
            let size = m.size().min(16 * 1024 * 1024).min(budget - used);
            let mut buf = vec![0u8; size as usize];
            let n = match mem.read_at(&mut buf, m.start) {
                Ok(n) => n,
                Err(_) => continue,
            };
            used += n as u64;
            buf.truncate(n);
            let matches = self.res.rules.scan(&buf);
            if !matches.is_empty() {
                let region = format!("{loc} region {:#x}-{:#x} {}", m.start, m.end, m.path);
                out.findings.extend(yara_findings(
                    matches,
                    &region,
                    AnalysisKind::Dynamic,
                    "MEM-004",
                    Some("process memory"),
                ));
            }
        }
        true
    }
}

impl CheckModule for LinuxMemory {
    fn id(&self) -> &'static str {
        "linux-memory"
    }
    fn description(&self) -> &'static str {
        "Process memory: executable memfd/deleted/temp mappings, anonymous RWX regions; with --deep YARA scan of process memory"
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
        &[OsFamily::Linux]
    }

    fn run(&self, ctx: &ScanContext<'_>) -> Result<ModuleOutput, ModuleError> {
        let mut out = ModuleOutput::new();
        let mut pids: Vec<u32> = procfs::list_pids()?.into_iter().collect();
        pids.sort_unstable();
        let me = std::process::id();
        let (mut unreadable, mut mem_unreadable) = (0u32, 0u32);
        let do_yara = ctx.config.deep && !self.res.rules.is_empty();

        let total = pids.len();
        for (n, pid) in pids.into_iter().filter(|p| *p != me).enumerate() {
            if ctx.time_up() {
                out.limit(format!("time budget exhausted: stopped after {n} of {total} processes"));
                break;
            }
            let maps = match procfs::maps(pid) {
                Ok(m) if !m.is_empty() => m,
                Ok(_) => continue, // kernel thread
                Err(_) => {
                    unreadable += 1;
                    continue;
                }
            };
            out.inspected += 1;
            let name = procfs::status(pid).map(|s| s.name).unwrap_or_default();
            let loc = format!("pid {pid} ({name})");
            let v = assess_maps(&maps);
            let mk = |id: &str, sev: Severity, title: &str, regions: &[String]| {
                Finding::new(id, sev, AnalysisKind::Dynamic, Category::Memory, title)
                    .location(loc.clone())
                    .evidence("regions", regions.iter().take(5).cloned().collect::<Vec<_>>().join(" | "))
                    .evidence("count", regions.len())
            };
            if !v.exec_memfd.is_empty() {
                out.push(mk("MEM-001", Severity::High, "Executable code mapped from memfd (fileless)", &v.exec_memfd)
                    .reason("Executable memory backed by an anonymous memfd object: code was loaded without a file on disk. Typical for fileless malware and in-memory loaders; rarely legitimate (some sandboxes/JITs).")
                    .recommendation("Dump the region(s) from /proc/<pid>/mem for analysis."));
            }
            if !v.exec_deleted.is_empty() {
                let in_usr = v.exec_deleted.iter().all(|r| r.contains(" /usr/") || r.contains(" /lib"));
                out.push(mk("MEM-002", if in_usr { Severity::Low } else { Severity::High }, "Executable mapping of a deleted file", &v.exec_deleted)
                    .reason("Code is executed from a file that no longer exists. For /usr and /lib paths this is usually a library replaced by an update (service needs restart); elsewhere it indicates self-deleting malware.")
                    .recommendation("Restart services after updates; otherwise recover the mapping for analysis."));
            }
            if !v.exec_tmp.is_empty() {
                out.push(mk("MEM-003", Severity::High, "Executable mapping from a temporary directory", &v.exec_tmp)
                    .reason("A binary or library from /tmp, /var/tmp or /dev/shm is mapped executable – common for droppers and injected libraries.")
                    .recommendation("Identify the library and how it was loaded (LD_PRELOAD, dlopen)."));
            }
            if !v.rwx_anon.is_empty() {
                let jit = is_jit(&name);
                out.push(mk("MEM-005", if jit { Severity::Info } else { Severity::Medium }, "Anonymous memory that is writable and executable (RWX)", &v.rwx_anon)
                    .reason(if jit {
                        "RWX memory in a process with a JIT compiler is expected (the name-based allowlist can be spoofed)."
                    } else {
                        "Writable+executable anonymous memory is how injected shellcode usually runs. Some JIT runtimes and old software also create it."
                    })
                    .recommendation("Dump the region and scan it (grabsec scan --deep runs YARA over process memory)."));
            }
            if do_yara && !self.yara_memory(pid, &maps, ctx.config.max_memory_per_process, &mut out, &loc) {
                mem_unreadable += 1;
            }
        }
        if unreadable > 0 {
            out.limit(format!("memory maps of {unreadable} processes not readable"));
        }
        if mem_unreadable > 0 {
            out.limit(format!("memory of {mem_unreadable} processes not readable (ptrace restrictions)"));
        }
        if ctx.config.deep && self.res.rules.is_empty() {
            out.limit("--deep given but no YARA rules loaded: memory content not scanned");
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use grabsec_platform::parsers::parse_maps_line;

    #[test]
    fn classifies_mappings() {
        let maps: Vec<MapsEntry> = [
            "7f00-7f10 r-xp 00000000 08:01 1 /usr/lib/libc.so.6",
            "7f20-7f30 rwxp 00000000 00:00 0 ",
            "7f40-7f50 r-xp 00000000 00:01 9 /memfd:x (deleted)",
            "7f60-7f70 r-xp 00000000 08:01 7 /opt/app/lib.so (deleted)",
            "7f80-7f90 r-xp 00000000 08:01 8 /dev/shm/libx.so",
            "7fa0-7fb0 rw-p 00000000 00:00 0 [heap]",
            "ffffffffff600000-ffffffffff601000 --xp 00000000 00:00 0 [vsyscall]",
        ]
        .iter()
        .filter_map(|l| parse_maps_line(l))
        .collect();
        let v = assess_maps(&maps);
        assert_eq!(v.rwx_anon.len(), 1);
        assert_eq!(v.exec_memfd.len(), 1);
        assert_eq!(v.exec_deleted.len(), 1);
        assert_eq!(v.exec_tmp.len(), 1);
    }

    #[test]
    fn own_process_is_readable() {
        let maps = procfs::maps(std::process::id()).unwrap();
        assert!(maps.iter().any(|m| m.exec));
    }
}
