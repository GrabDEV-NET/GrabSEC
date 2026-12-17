//! `linux-ebpf`: inventory and risk assessment of loaded eBPF programs
//! (dynamic).
//!
//! eBPF rootkits (ebpfkit, TripleCross, boopkit, bad-bpf) need no kernel
//! module: they load programs that hook syscalls and rewrite user memory
//! with `bpf_probe_write_user`, or filter packets for magic triggers. This
//! module enumerates programs through `bpf(2)` like `bpftool prog show`,
//! resolves the helpers each program calls (translated instructions plus
//! `/proc/kallsyms`) and cross-checks the kernel's ID enumeration against
//! the programs that processes and links actually reference.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io;

use grabsec_core::module::ModuleError;
use grabsec_core::{
    AnalysisKind, Category, CheckModule, Finding, ModuleOutput, OsFamily, PrivilegeNeed, ScanContext, Severity,
};
use grabsec_platform::linux::{bpf, kernel};
use grabsec_platform::parsers_kernel::{bpf_prog_type_name, kallsyms_address};

pub struct LinuxEbpf;

/// Program types that run in kernel tracing context (can observe or
/// influence syscalls) or on the packet path (can implement magic-packet
/// triggers and hide traffic).
const TRACING_TYPES: &[u32] = &[2, 5, 7, 17, 24, 26, 29]; // kprobe, tracepoint, perf_event, raw_tp, raw_tp_w, tracing, lsm
const PACKET_TYPES: &[u32] = &[3, 4, 6]; // sched_cls, sched_act, xdp

/// Helpers that matter for rootkit detection: (kallsyms name, rule, severity, meaning).
const RISKY_HELPERS: &[(&str, &str, Severity, &str)] = &[
    (
        "bpf_probe_write_user",
        "LNX-BPF-001",
        Severity::High,
        "writes into the memory of user processes. eBPF rootkits use it to rewrite syscall results \
         (hide files and processes, alter sudoers or SSH keys in flight); the kernel logs a warning when it \
         is loaded because legitimate tools practically never need it",
    ),
    (
        "bpf_override_return",
        "LNX-BPF-002",
        Severity::Medium,
        "forces kernel functions to return a chosen value. Meant for error injection testing; rootkits use \
         it to make syscalls such as kill or bpf itself fail selectively",
    ),
    (
        "bpf_send_signal",
        "LNX-BPF-003",
        Severity::Low,
        "sends signals to processes from kernel context. Used by some security agents to stop processes, \
         and by rootkits to kill tools that inspect them",
    ),
    ("bpf_send_signal_thread", "LNX-BPF-003", Severity::Low, "sends signals to threads from kernel context"),
];

fn is_denied(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::EPERM) | Some(libc::EACCES))
}

fn holders_text(h: Option<&Vec<(u32, String)>>) -> String {
    match h {
        Some(v) if !v.is_empty() => v.iter().map(|(p, c)| format!("{c}[{p}]")).collect::<Vec<_>>().join(", "),
        _ => "none (pinned, attached without a link, or loader exited)".into(),
    }
}

impl CheckModule for LinuxEbpf {
    fn id(&self) -> &'static str {
        "linux-ebpf"
    }
    fn description(&self) -> &'static str {
        "eBPF programs: inventory, risky helpers (probe_write_user, override_return, send_signal), tracing/packet programs, programs hidden from the bpf(2) enumeration"
    }
    fn category(&self) -> Category {
        Category::Rootkit
    }
    fn analysis(&self) -> AnalysisKind {
        AnalysisKind::Dynamic
    }
    fn privilege_need(&self) -> PrivilegeNeed {
        PrivilegeNeed::Required
    }
    fn os_families(&self) -> &'static [OsFamily] {
        &[OsFamily::Linux]
    }

    fn run(&self, _ctx: &ScanContext<'_>) -> Result<ModuleOutput, ModuleError> {
        let mut out = ModuleOutput::new();
        let ids = match bpf::program_ids() {
            Ok(ids) => ids,
            Err(e) if is_denied(&e) => {
                out.limit("bpf(2) program enumeration denied (needs CAP_SYS_ADMIN)");
                return Ok(out);
            }
            Err(e) if e.raw_os_error() == Some(libc::ENOSYS) => {
                out.limit("kernel built without eBPF support");
                return Ok(out);
            }
            Err(e) => return Err(format!("bpf(BPF_PROG_GET_NEXT_ID): {e}").into()),
        };

        // helper addresses relative to __bpf_call_base, as found in the
        // translated instructions
        let syms = kernel::kallsyms().unwrap_or_default();
        let helper_offsets: HashMap<i64, usize> = match kallsyms_address(&syms, "__bpf_call_base") {
            Some(base) => RISKY_HELPERS
                .iter()
                .enumerate()
                .filter_map(|(i, (name, ..))| {
                    kallsyms_address(&syms, name).map(|a| (a as i64).wrapping_sub(base as i64)).map(|off| (off, i))
                })
                .collect(),
            None => {
                out.limit("kernel symbol addresses not visible (kptr_restrict): helper analysis skipped");
                HashMap::new()
            }
        };

        let (holders, denied) = bpf::program_holders();
        if denied > 0 {
            out.limit(format!("file descriptors of {denied} processes not readable"));
        }

        let mut no_insns = 0;
        let listed: BTreeSet<u32> = ids.iter().copied().collect();
        for id in &ids {
            let prog = match bpf::program(*id) {
                Ok(Some(p)) => p,
                Ok(None) => continue,
                Err(e) => {
                    out.limit(format!("program {id} not readable: {e}"));
                    continue;
                }
            };
            out.inspected += 1;
            if !prog.insns_available {
                no_insns += 1;
            }
            let kind = bpf_prog_type_name(prog.prog_type);
            let loc = format!("bpf prog {} ({kind} '{}')", prog.id, prog.name);
            let held = holders_text(holders.get(&prog.id));
            let base = |id: &str, sev: Severity, title: String| {
                Finding::new(id, sev, AnalysisKind::Dynamic, Category::Rootkit, title)
                    .location(loc.clone())
                    .evidence("prog_id", prog.id)
                    .evidence("type", kind)
                    .evidence("name", &prog.name)
                    .evidence("tag", &prog.tag)
                    .evidence("loaded_by_uid", prog.created_by_uid)
                    .evidence("loaded_at", format!("{} s after boot", prog.load_time_ns / 1_000_000_000))
                    .evidence("held_by", &held)
            };

            out.push(
                base("LNX-BPF-000", Severity::Info, format!("eBPF program loaded ({kind})"))
                    .reason("Inventory of a loaded eBPF program; not suspicious by itself."),
            );

            let mut flagged = false;
            let used: BTreeSet<usize> =
                prog.helper_calls.iter().filter_map(|imm| helper_offsets.get(&(*imm as i64)).copied()).collect();
            for i in used {
                let (helper, rule, sev, meaning) = RISKY_HELPERS[i];
                flagged |= sev >= Severity::Medium;
                out.push(
                    base(rule, sev, format!("eBPF program calls {helper}"))
                        .reason(format!("The program {meaning}."))
                        .evidence("helper", helper)
                        .recommendation(
                            "Identify the loader (held_by, loaded_by_uid) and the software it belongs to; \
                             dump the program with `bpftool prog dump xlated id <id>`.",
                        ),
                );
            }

            let tracing = TRACING_TYPES.contains(&prog.prog_type);
            if !flagged && (tracing || PACKET_TYPES.contains(&prog.prog_type)) {
                let what = if tracing {
                    "runs in kernel tracing context and can observe or change what syscalls and kernel functions see"
                } else {
                    "sits on the network packet path and can inspect, drop or rewrite traffic (magic-packet triggers)"
                };
                out.push(
                    base("LNX-BPF-005", Severity::Low, format!("{kind} eBPF program loaded"))
                        .reason(format!(
                            "This program {what}. Expected with observability and security tools (bpftrace, \
                             Falco, Tetragon, Cilium, systemd); review it if no such software is installed."
                        ))
                        .recommendation("Match the program to installed software via held_by and its name."),
                );
            }
        }
        if no_insns > 0 && !helper_offsets.is_empty() {
            out.limit(format!("instructions of {no_insns} programs not available: helper analysis incomplete"));
        }

        // cross-view: programs referenced by processes or links must be
        // enumerable by ID
        let mut referenced: BTreeMap<u32, String> = BTreeMap::new();
        for (id, h) in &holders {
            referenced.insert(*id, format!("held by {}", holders_text(Some(h))));
        }
        match bpf::link_program_ids() {
            Ok(ids) => {
                for id in ids {
                    referenced.entry(id).or_insert_with(|| "referenced by a bpf link".into());
                }
            }
            Err(e) => out.limit(format!("bpf links not enumerable: {e}")),
        }
        let missing: Vec<u32> = referenced.keys().copied().filter(|id| !listed.contains(id)).collect();
        if !missing.is_empty() {
            // re-enumerate once: programs loaded after the first pass are not hidden
            let again: BTreeSet<u32> = bpf::program_ids().unwrap_or_default().into_iter().collect();
            for id in missing.into_iter().filter(|id| !again.contains(id)) {
                out.push(
                    Finding::new(
                        "LNX-BPF-004",
                        Severity::High,
                        AnalysisKind::Dynamic,
                        Category::Rootkit,
                        format!("eBPF program {id} hidden from the kernel's program list"),
                    )
                    .location(format!("bpf prog {id}"))
                    .reason(
                        "The program is in use (an open descriptor or a bpf link refers to it), but the bpf(2) \
                         ID enumeration does not return it, twice in a row. eBPF rootkits hook the bpf \
                         syscall to hide their own programs from bpftool.",
                    )
                    .evidence("reference", &referenced[&id])
                    .recommendation("Treat the kernel as compromised; acquire a memory image for analysis."),
                );
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn holder_formatting() {
        assert_eq!(holders_text(Some(&vec![(12, "systemd".into()), (99, "loader".into())])), "systemd[12], loader[99]");
        assert!(holders_text(None).starts_with("none"));
    }

    #[test]
    fn live_system_does_not_crash() {
        // unprivileged: limited, privileged: inventory. Never an error.
        let p = grabsec_platform::current();
        let cfg = grabsec_core::ScanConfig::default();
        let ctx = ScanContext::new(p.as_ref(), &cfg);
        let out = LinuxEbpf.run(&ctx).expect("module runs");
        assert!(out.findings.iter().all(|f| f.rule_id != "LNX-BPF-004"), "{:?}", out.findings);
    }
}
