//! `linux-rootkit`: cross-view and artefact based rootkit detection (dynamic).
//!
//! What this can find from user space:
//! * processes hidden from the /proc *listing* but reachable by PID
//!   (getdents/filldir hooking LKMs, libprocesshider-style LD_PRELOAD),
//! * processes hidden from the system's own `ps` (userland rootkits – our
//!   static binary is not affected by LD_PRELOAD),
//! * kernel modules unlinked from the module list but still in sysfs,
//! * listening sockets hidden from /proc/net but visible via netlink,
//! * known rootkit files, including files hidden from directory listings,
//! * suspicious kernel taint and LD_PRELOAD in process environments,
//! * module symbols in /proc/kallsyms of modules missing from the module
//!   list, and symbol names of public rootkits,
//! * ftrace callbacks owned by modules on syscalls and functions rootkits
//!   hook to hide things (/sys/kernel/tracing/enabled_functions).
//!
//! What it cannot reliably find: a kernel rootkit that hooks *all* views
//! consistently (PID lookup, sysfs, netlink), modifies the syscall table or
//! uses eBPF/firmware implants. Such rootkits require offline/memory
//! forensics (e.g. booting from trusted media, Volatility on a RAM image).

use std::collections::HashSet;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use grabsec_core::module::ModuleError;
use grabsec_core::{
    AnalysisKind, Category, CheckModule, Finding, ModuleOutput, OsFamily, PrivilegeNeed, ScanContext, Severity,
    SocketProto, SocketState,
};
use grabsec_platform::linux::{kernel, netlink, procfs};
use grabsec_platform::parsers_kernel::{
    KNOWN_ROOTKIT_MODULES, is_sensitive_hook_target, kallsyms_modules, parse_enabled_functions, parse_kallsyms_line,
    rootkit_symbol_marker,
};

use crate::resources::Resources;

pub struct LinuxRootkit {
    pub res: Arc<Resources>,
}

fn f(id: &str, sev: Severity, kind: AnalysisKind, title: impl Into<String>) -> Finding {
    Finding::new(id, sev, kind, Category::Rootkit, title)
}

/// PIDs that resolve by direct lookup but are missing from the listing.
/// Threads are filtered (their TIDs resolve too but are never listed).
pub fn hidden_pid_candidates(
    listed: &HashSet<u32>,
    upto: u32,
    exists: impl Fn(u32) -> bool,
    is_leader: impl Fn(u32) -> Option<bool>,
) -> Vec<u32> {
    (1..=upto)
        .filter(|pid| !listed.contains(pid))
        .filter(|pid| exists(*pid))
        .filter(|pid| is_leader(*pid) == Some(true))
        .collect()
}

impl LinuxRootkit {
    fn hidden_processes(&self, ctx: &ScanContext<'_>, out: &mut ModuleOutput) {
        let Ok(listed) = procfs::list_pids() else {
            out.limit("cannot list /proc");
            return;
        };
        let max_listed = listed.iter().copied().max().unwrap_or(0);
        let upto = if ctx.config.deep {
            procfs::pid_max()
        } else {
            procfs::last_pid().unwrap_or(0).max(max_listed).saturating_add(256).min(procfs::pid_max())
        };
        out.inspected += upto as u64;
        let candidates = hidden_pid_candidates(&listed, upto, procfs::pid_exists, procfs::is_thread_group_leader);
        if candidates.is_empty() {
            return;
        }
        // race protection: a fresh listing must still miss them
        let relisted = procfs::list_pids().unwrap_or_default();
        for pid in candidates.into_iter().filter(|p| !relisted.contains(p) && procfs::pid_exists(*p)) {
            let info = procfs::process_info(pid);
            out.push(
                f(
                    "LNX-RK-001",
                    Severity::Critical,
                    AnalysisKind::Dynamic,
                    format!("Process {pid} hidden from /proc listing"),
                )
                .location(format!("pid {pid}"))
                .reason(
                    "The PID is reachable via direct /proc/<pid> lookup but does not appear when the /proc \
                         directory is enumerated (checked twice). Only rootkits that filter directory listings \
                         (getdents hooks) cause this.",
                )
                .evidence_opt("name", info.as_ref().map(|i| i.name.clone()))
                .evidence_opt("exe", info.as_ref().and_then(|i| i.exe.as_ref()).map(|e| e.display().to_string()))
                .evidence_opt("cmdline", info.and_then(|i| i.cmdline))
                .recommendation(
                    "Treat the host as compromised: acquire memory and disk images, rebuild from trusted media.",
                ),
            );
        }
    }

    /// Compare our view with the system `ps` (affected by LD_PRELOAD rootkits).
    fn userland_view(&self, out: &mut ModuleOutput) {
        let Some(ps) = ["/bin/ps", "/usr/bin/ps"].into_iter().find(|p| Path::new(p).exists()) else {
            return;
        };
        let Ok(output) = Command::new(ps).args(["-e", "-o", "pid="]).env("LC_ALL", "C").output() else {
            return;
        };
        if !output.status.success() {
            return;
        }
        let ps_pids: HashSet<u32> =
            String::from_utf8_lossy(&output.stdout).lines().filter_map(|l| l.trim().parse().ok()).collect();
        if ps_pids.is_empty() {
            return;
        }
        let ours = procfs::list_pids().unwrap_or_default();
        let me = std::process::id();
        for pid in ours.difference(&ps_pids) {
            // started after ps ran? ps itself? gone meanwhile?
            if *pid == me || !procfs::pid_exists(*pid) || *pid > ps_pids.iter().copied().max().unwrap_or(0) {
                continue;
            }
            let Some(info) = procfs::process_info(*pid) else { continue };
            if info.ppid == Some(me) {
                continue;
            }
            out.push(
                f(
                    "LNX-RK-002",
                    Severity::High,
                    AnalysisKind::Dynamic,
                    format!("Process {pid} hidden from the system's ps"),
                )
                .location(format!("pid {pid} ({})", info.name))
                .reason(format!(
                    "GrabSEC sees the process in /proc, but '{ps}' does not list it. This points to a userland \
                         rootkit (LD_PRELOAD library or trojanised ps). Verify GrabSEC was built statically \
                         (musl) so it is immune to LD_PRELOAD."
                ))
                .evidence("name", &info.name)
                .evidence_opt("exe", info.exe.map(|e| e.display().to_string()))
                .recommendation("Check /etc/ld.so.preload, LD_PRELOAD and the integrity of procps."),
            );
        }
    }

    fn kernel_modules(&self, out: &mut ModuleOutput) {
        let (Ok(listed), Ok(sysfs)) = (kernel::proc_modules(), kernel::sysfs_loadable_modules()) else {
            out.limit("kernel module lists not readable");
            return;
        };
        out.inspected += listed.len() as u64;
        for m in sysfs.difference(&listed) {
            out.push(
                f(
                    "LNX-RK-003",
                    Severity::Critical,
                    AnalysisKind::Dynamic,
                    format!("Kernel module '{m}' hidden from module list"),
                )
                .location(format!("/sys/module/{m}"))
                .reason(
                    "The module is present in sysfs but missing from /proc/modules (lsmod). LKM rootkits \
                         unlink themselves from the kernel module list to hide.",
                )
                .recommendation("Acquire a memory image for analysis; do not trust this kernel."),
            );
        }
        for m in listed.difference(&sysfs) {
            out.push(
                f("LNX-RK-004", Severity::Medium, AnalysisKind::Dynamic, format!("Kernel module '{m}' missing in sysfs"))
                    .location("/proc/modules")
                    .reason("The module is listed in /proc/modules but has no sysfs entry; some rootkits remove their kobject. Can briefly happen while a module is loading/unloading."),
            );
        }

        // out-of-tree / unsigned modules
        if let Some(t) = kernel::taint() {
            let flags = kernel::describe_taint(t);
            if flags.iter().any(|(c, _)| matches!(*c, "O" | "E" | "F")) {
                let mut suspicious = Vec::new();
                for m in &listed {
                    if let Ok(taint) = std::fs::read_to_string(format!("/sys/module/{m}/taint")) {
                        let taint = taint.trim();
                        if taint.contains('O') || taint.contains('E') || taint.contains('F') {
                            suspicious.push(format!("{m}({taint})"));
                        }
                    }
                }
                out.push(
                    f(
                        "LNX-RK-005",
                        Severity::Medium,
                        AnalysisKind::Dynamic,
                        "Kernel tainted by out-of-tree/unsigned module",
                    )
                    .location("/proc/sys/kernel/tainted")
                    .reason(
                        "Out-of-tree (O), unsigned (E) or force-loaded (F) modules are loaded. Expected for \
                             e.g. NVIDIA, VirtualBox or ZFS drivers; every LKM rootkit also taints the kernel.",
                    )
                    .evidence("taint", t)
                    .evidence("flags", flags.iter().map(|(c, d)| format!("{c}: {d}")).collect::<Vec<_>>().join("; "))
                    .evidence_opt("modules", (!suspicious.is_empty()).then(|| suspicious.join(", ")))
                    .recommendation("Verify every listed module belongs to known, installed software."),
                );
            }
        }
    }

    /// /proc/kallsyms as a third view of loaded modules, plus symbol names
    /// that public rootkits leave behind.
    fn kallsyms_view(&self, out: &mut ModuleOutput) {
        let Ok(syms) = kernel::kallsyms() else {
            out.limit("/proc/kallsyms not readable");
            return;
        };
        if let Ok(listed) = kernel::proc_modules() {
            // re-read the module list before reporting: modules come and go
            let in_syms = kallsyms_modules(&syms);
            let missing: Vec<&String> = in_syms.iter().filter(|m| !listed.contains(*m)).collect();
            let relisted = if missing.is_empty() { listed } else { kernel::proc_modules().unwrap_or(listed) };
            for m in missing.into_iter().filter(|m| !relisted.contains(*m)) {
                out.push(
                    f(
                        "LNX-RK-011",
                        Severity::Critical,
                        AnalysisKind::Dynamic,
                        format!("Kernel module '{m}' has symbols but is hidden from the module list"),
                    )
                    .location("/proc/kallsyms")
                    .reason(
                        "/proc/kallsyms lists symbols of this module, but /proc/modules (lsmod) does not \
                         list the module. Rootkits that only filter the module list leave their symbols \
                         behind.",
                    )
                    .evidence("module", m)
                    .recommendation("Acquire a memory image for analysis; do not trust this kernel."),
                );
            }
        }
        let mut reported = std::collections::BTreeSet::new();
        for e in syms.lines().filter_map(parse_kallsyms_line) {
            let Some(module) = e.module.as_deref() else { continue };
            if KNOWN_ROOTKIT_MODULES.contains(&module) && reported.insert(module.to_string()) {
                out.push(
                    f(
                        "LNX-RK-012",
                        Severity::Critical,
                        AnalysisKind::Dynamic,
                        format!("Known rootkit module '{module}' loaded"),
                    )
                    .location("/proc/kallsyms")
                    .reason("A kernel module with the name of a public rootkit owns kernel symbols.")
                    .evidence("module", module)
                    .recommendation("Acquire a memory image for analysis; rebuild the host from trusted media."),
                );
            } else if let Some(marker) = rootkit_symbol_marker(&e)
                && reported.insert(format!("{module}:{}", e.name))
                && reported.iter().filter(|r| r.starts_with(&format!("{module}:"))).count() <= 5
            {
                out.push(
                    f(
                        "LNX-RK-012",
                        Severity::High,
                        AnalysisKind::Dynamic,
                        format!("Rootkit-style symbol '{}' in module '{module}'", e.name),
                    )
                    .location("/proc/kallsyms")
                    .reason(format!(
                        "The symbol name contains '{marker}', a name used by public rootkits and the \
                         ftrace hooking code they share. Legitimate drivers rarely use such names."
                    ))
                    .evidence("module", module)
                    .evidence("symbol", &e.name)
                    .recommendation("Check where the module comes from (modinfo, package ownership)."),
                );
            }
        }
    }

    /// Functions with ftrace callbacks: a module hooking getdents, kill or
    /// the /proc/net seq_show functions is how modern LKM rootkits hide.
    fn ftrace_hooks(&self, ctx: &ScanContext<'_>, out: &mut ModuleOutput) {
        let text = match kernel::ftrace_enabled_functions() {
            None => {
                out.limit("tracefs not mounted: ftrace hooks not checked");
                return;
            }
            Some(Err(_)) => {
                if ctx.is_elevated() {
                    out.limit("ftrace enabled_functions not readable");
                }
                return;
            }
            Some(Ok(t)) => t,
        };
        for hook in parse_enabled_functions(&text) {
            out.inspected += 1;
            if !is_sensitive_hook_target(&hook.function) {
                continue;
            }
            let livepatch = hook.record.contains("klp_")
                || hook.owner_module.as_deref().is_some_and(|m| m.starts_with("livepatch"));
            if livepatch {
                continue;
            }
            let (sev, who) = match &hook.owner_module {
                Some(m) => (Severity::High, format!("a callback in kernel module '{m}'")),
                None => (Severity::Medium, "a kprobe or eBPF trampoline".to_string()),
            };
            out.push(
                f(
                    "LNX-RK-013",
                    sev,
                    AnalysisKind::Dynamic,
                    format!("Kernel function {} is hooked via ftrace", hook.function),
                )
                .location("/sys/kernel/tracing/enabled_functions")
                .reason(format!(
                    "{} is intercepted by {who}. Rootkits hook exactly these functions to hide processes, \
                         files, modules or connections. Tracing and security tools (bpftrace, Tetragon, \
                         Falco's modern probe, perf) can cause this too while they run.",
                    hook.function
                ))
                .evidence("function", &hook.function)
                .evidence_opt("module", hook.owner_module.as_ref())
                .evidence("record", &hook.record)
                .recommendation("Identify the owner of the hook; unexplained module hooks mean a compromised kernel."),
            );
        }
    }

    fn hidden_listeners(&self, out: &mut ModuleOutput) {
        let nl = match netlink::inet_sockets() {
            Ok(v) => v,
            Err(e) => {
                out.limit(format!("netlink sock_diag unavailable: {e}"));
                return;
            }
        };
        let proc_inodes = || -> HashSet<u64> {
            ["/proc/net/tcp", "/proc/net/tcp6", "/proc/net/udp", "/proc/net/udp6"]
                .iter()
                .zip([SocketProto::Tcp, SocketProto::Tcp, SocketProto::Udp, SocketProto::Udp])
                .flat_map(|(p, proto)| procfs::read_net_table(Path::new(p), proto).unwrap_or_default())
                .filter_map(|s| s.inode)
                .collect()
        };
        let first = proc_inodes();
        let candidates: Vec<_> = nl
            .iter()
            .filter(|s| s.inode != 0)
            .filter(|s| s.state == SocketState::Listen || (s.proto == SocketProto::Udp && s.remote.port() == 0))
            .filter(|s| !first.contains(&s.inode))
            .collect();
        out.inspected += nl.len() as u64;
        if candidates.is_empty() {
            return;
        }
        let second = proc_inodes();
        for s in candidates.into_iter().filter(|s| !second.contains(&s.inode)) {
            out.push(
                f(
                    "LNX-RK-006",
                    Severity::Critical,
                    AnalysisKind::Dynamic,
                    format!("Listening port {} hidden from /proc/net", s.local.port()),
                )
                .location(format!("{:?} {}", s.proto, s.local).to_lowercase())
                .reason(
                    "The kernel reports this listening socket via netlink (sock_diag), but it is missing from \
                         /proc/net/{tcp,udp}{,6} (checked twice). Rootkits hide backdoor ports by hooking the \
                         /proc/net seq_file functions.",
                )
                .evidence("inode", s.inode)
                .evidence("uid", s.uid)
                .recommendation("Capture traffic on that port from another host; treat the system as compromised."),
            );
        }
    }

    fn artifacts(&self, out: &mut ModuleOutput) {
        for (path, name) in &self.res.rootkit_artifacts {
            out.inspected += 1;
            let p = Path::new(path);
            if std::fs::symlink_metadata(p).is_err() {
                continue;
            }
            let listed = p
                .parent()
                .and_then(|d| std::fs::read_dir(d).ok())
                .map(|rd| rd.filter_map(Result::ok).any(|e| Some(e.file_name().as_os_str()) == p.file_name()))
                .unwrap_or(true);
            let (sev, title, why) = if listed {
                (
                    Severity::High,
                    format!("Known rootkit artefact present: {path}"),
                    format!(
                        "Path is associated with: {name}. Some entries are generic and can be legitimate – verify."
                    ),
                )
            } else {
                (
                    Severity::Critical,
                    format!("Hidden file: {path}"),
                    format!(
                        "The path exists but is not shown in its directory listing – a file-hiding rootkit is active. Associated with: {name}."
                    ),
                )
            };
            out.push(
                f(if listed { "LNX-RK-007" } else { "LNX-RK-008" }, sev, AnalysisKind::Static, title)
                    .location(path.clone())
                    .reason(why)
                    .recommendation("Preserve the file for analysis; check package ownership."),
            );
        }

        // regular files in /dev are a classic hiding place
        let mut odd = Vec::new();
        let opts = grabsec_core::fswalk::WalkOptions {
            max_depth: 3,
            same_filesystem: true,
            skip: ["/dev/shm", "/dev/mqueue", "/dev/hugepages", "/dev/pts"].iter().map(Into::into).collect(),
        };
        grabsec_core::fswalk::walk(Path::new("/dev"), &opts, &mut |e| {
            if e.meta.is_file() {
                odd.push(e.path.display().to_string());
            }
        });
        for p in odd.into_iter().take(50) {
            out.push(
                f("LNX-RK-009", Severity::Medium, AnalysisKind::Static, "Regular file inside /dev")
                    .location(p)
                    .reason("/dev should only contain device nodes, directories and symlinks. Rootkits store configuration and payloads here because it is rarely inspected.")
                    .recommendation("Inspect the file's content and origin."),
            );
        }
    }

    fn preload_env(&self, ctx: &ScanContext<'_>, out: &mut ModuleOutput) {
        let Ok(pids) = procfs::list_pids() else { return };
        let mut denied = 0;
        for pid in pids {
            match procfs::environ(pid) {
                Ok(env) => {
                    if let Some(v) = env.iter().find(|e| e.starts_with("LD_PRELOAD=") && e.len() > 11) {
                        let name = procfs::status(pid).map(|s| s.name).unwrap_or_default();
                        out.push(
                            f("LNX-RK-010", Severity::Medium, AnalysisKind::Dynamic, format!("LD_PRELOAD set for process {pid} ({name})"))
                                .location(format!("pid {pid}"))
                                .reason("The process was started with a preloaded library that can intercept libc functions. Used by some legitimate tools (e.g. libeatmydata, profilers) and by userland rootkits.")
                                .evidence("env", v)
                                .recommendation("Identify the library and the parent that set the variable."),
                        );
                    }
                }
                Err(_) => denied += 1,
            }
        }
        if denied > 0 && !ctx.is_elevated() {
            out.limit(format!("environment of {denied} processes not readable"));
        }
    }
}

impl CheckModule for LinuxRootkit {
    fn id(&self) -> &'static str {
        "linux-rootkit"
    }
    fn description(&self) -> &'static str {
        "Cross-view rootkit detection: hidden PIDs, ps vs /proc, hidden kernel modules (sysfs, kallsyms), rootkit symbols, ftrace hooks, hidden listeners (netlink vs /proc/net), artefacts, taint, LD_PRELOAD"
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
        &[OsFamily::Linux]
    }

    fn run(&self, ctx: &ScanContext<'_>) -> Result<ModuleOutput, ModuleError> {
        let mut out = ModuleOutput::new();
        self.hidden_processes(ctx, &mut out);
        self.userland_view(&mut out);
        self.kernel_modules(&mut out);
        self.kallsyms_view(&mut out);
        self.ftrace_hooks(ctx, &mut out);
        self.hidden_listeners(&mut out);
        self.artifacts(&mut out);
        self.preload_env(ctx, &mut out);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hidden_pid_logic_filters_threads() {
        let listed: HashSet<u32> = [1, 2, 3].into();
        // 5 exists and is a process (hidden), 6 exists but is a thread, 7 does not exist
        let exists = |p: u32| matches!(p, 1 | 2 | 3 | 5 | 6);
        let leader = |p: u32| match p {
            5 => Some(true),
            6 => Some(false),
            _ => None,
        };
        assert_eq!(hidden_pid_candidates(&listed, 10, exists, leader), vec![5]);
    }

    #[test]
    fn live_system_has_no_hidden_pids_or_modules() {
        let listed = procfs::list_pids().unwrap();
        let upto = procfs::last_pid().unwrap_or(1000).min(200_000);
        let c = hidden_pid_candidates(&listed, upto, procfs::pid_exists, procfs::is_thread_group_leader);
        // processes can be born between listing and probing; re-check like the module does
        let relisted = procfs::list_pids().unwrap();
        let persistent: Vec<_> = c.into_iter().filter(|p| !relisted.contains(p) && procfs::pid_exists(*p)).collect();
        assert!(persistent.is_empty(), "unexpected hidden pids {persistent:?}");
    }
}
