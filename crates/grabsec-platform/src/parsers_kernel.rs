//! Pure parsers for Linux kernel introspection data: `/proc/kallsyms`,
//! ftrace's `enabled_functions`, `/proc/<pid>/fdinfo` of BPF objects and
//! translated eBPF instructions. Compiled everywhere so the logic is
//! unit-tested on every CI runner.

use std::collections::BTreeSet;

/// One line of `/proc/kallsyms`: `ffffffffc0a01000 t hacked_kill\t[diamorphine]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KallsymsEntry {
    /// Zero when the reader may not see addresses (kptr_restrict).
    pub addr: u64,
    pub kind: char,
    pub name: String,
    pub module: Option<String>,
}

pub fn parse_kallsyms_line(line: &str) -> Option<KallsymsEntry> {
    let mut it = line.split_whitespace();
    let addr = u64::from_str_radix(it.next()?, 16).ok()?;
    let kind = it.next()?.chars().next()?;
    let name = it.next()?.to_string();
    let module = it.next().and_then(|m| m.strip_prefix('[')).and_then(|m| m.strip_suffix(']')).map(str::to_string);
    Some(KallsymsEntry { addr, kind, name, module })
}

/// Pseudo "modules" in kallsyms that are not loadable kernel modules
/// (JIT-compiled BPF programs, kprobe/ftrace trampolines).
pub fn is_pseudo_module(name: &str) -> bool {
    name == "bpf" || name.starts_with("__builtin__")
}

/// Names of real kernel modules that own symbols in kallsyms.
pub fn kallsyms_modules(text: &str) -> BTreeSet<String> {
    text.lines().filter_map(parse_kallsyms_line).filter_map(|e| e.module).filter(|m| !is_pseudo_module(m)).collect()
}

/// Names of public rootkit kernel modules (Diamorphine, Reptile, …).
pub const KNOWN_ROOTKIT_MODULES: &[&str] =
    &["diamorphine", "reptile", "reptile_module", "suterusu", "kovid", "adore", "adore_ng", "khook", "nurupo"];

/// Symbol name fragments that public rootkits (and the widely copied
/// ftrace hooking helper) leave in their modules.
const ROOTKIT_SYMBOL_MARKERS: &[&str] = &[
    "hacked_",
    "hide_pid",
    "hide_proc",
    "hide_module",
    "hide_file",
    "hidden_pid",
    "module_hide",
    "unhide_module",
    "fh_ftrace_thunk",
    "fh_install_hook",
    "khook_",
    "orig_getdents",
    "orig_kill",
    "give_root",
    "rootkit",
];

/// The marker a module symbol matches, if any. Only symbols that belong
/// to a loadable module are considered; the core kernel is not.
pub fn rootkit_symbol_marker(entry: &KallsymsEntry) -> Option<&'static str> {
    let module = entry.module.as_deref()?;
    if is_pseudo_module(module) {
        return None;
    }
    let name = entry.name.to_ascii_lowercase();
    ROOTKIT_SYMBOL_MARKERS.iter().copied().find(|m| name.contains(m))
}

/// Address of a core-kernel symbol (first match), if visible.
pub fn kallsyms_address(text: &str, symbol: &str) -> Option<u64> {
    text.lines()
        .filter_map(parse_kallsyms_line)
        .find(|e| e.module.is_none() && e.name == symbol)
        .map(|e| e.addr)
        .filter(|a| *a != 0)
}

/// One function with an ftrace callback, from `enabled_functions`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FtraceHook {
    pub function: String,
    /// Module that owns a callback or trampoline (`[name]`), if any.
    pub owner_module: Option<String>,
    /// The raw record (first line plus continuation lines).
    pub record: String,
}

/// Parse `/sys/kernel/tracing/enabled_functions`. Records start at column
/// 0; continuation lines (direct trampolines) start with whitespace.
pub fn parse_enabled_functions(text: &str) -> Vec<FtraceHook> {
    let mut out: Vec<FtraceHook> = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if line.starts_with(char::is_whitespace) {
            if let Some(last) = out.last_mut() {
                last.record.push('\n');
                last.record.push_str(line.trim());
            }
            continue;
        }
        let Some(function) = line.split_whitespace().next() else { continue };
        out.push(FtraceHook { function: function.to_string(), owner_module: None, record: line.trim().to_string() });
    }
    for hook in &mut out {
        hook.owner_module = hook
            .record
            .split(['[', ']'])
            .skip(1)
            .step_by(2)
            .map(str::trim)
            .find(|m| !m.is_empty() && !is_pseudo_module(m))
            .map(str::to_string);
    }
    out
}

/// Strip syscall wrapper prefixes: `__x64_sys_getdents64` → `getdents64`.
pub fn syscall_base_name(func: &str) -> &str {
    const PREFIXES: &[&str] =
        &["__x64_sys_", "__ia32_sys_", "__arm64_sys_", "__riscv_sys_", "__se_sys_", "__do_sys_", "ksys_", "sys_"];
    let func = func.split('.').next().unwrap_or(func); // drop .isra.0 / .cold
    PREFIXES.iter().find_map(|p| func.strip_prefix(p)).unwrap_or(func)
}

/// Kernel functions rootkits hook to hide processes, files, modules,
/// connections or to intercept signals.
const HOOK_SENSITIVE: &[&str] = &[
    "getdents",
    "getdents64",
    "kill",
    "tkill",
    "tgkill",
    "filldir",
    "filldir64",
    "iterate_dir",
    "proc_pid_readdir",
    "proc_root_readdir",
    "tcp4_seq_show",
    "tcp6_seq_show",
    "udp4_seq_show",
    "udp6_seq_show",
    "packet_rcv",
    "tpacket_rcv",
    "bpf",
    "ptrace",
    "inet_ioctl",
];

pub fn is_sensitive_hook_target(func: &str) -> bool {
    HOOK_SENSITIVE.contains(&syscall_base_name(func))
}

/// `prog_id:` of a BPF program or link fd's fdinfo.
pub fn parse_fdinfo_prog_id(text: &str) -> Option<u32> {
    text.lines().find_map(|l| l.strip_prefix("prog_id:")).and_then(|v| v.trim().parse().ok())
}

/// `imm` of every helper call (opcode 0x85, src_reg 0) in translated eBPF
/// instructions. In the translated form the immediate is the helper's
/// address relative to `__bpf_call_base`.
pub fn helper_call_immediates(insns: &[u8]) -> Vec<i32> {
    insns
        .chunks_exact(8)
        .filter(|i| i[0] == 0x85 && i[1] >> 4 == 0)
        .map(|i| i32::from_le_bytes([i[4], i[5], i[6], i[7]]))
        .collect()
}

/// Human name of a `bpf_prog_type`.
pub fn bpf_prog_type_name(t: u32) -> &'static str {
    const NAMES: &[&str] = &[
        "unspec",
        "socket_filter",
        "kprobe",
        "sched_cls",
        "sched_act",
        "tracepoint",
        "xdp",
        "perf_event",
        "cgroup_skb",
        "cgroup_sock",
        "lwt_in",
        "lwt_out",
        "lwt_xmit",
        "sock_ops",
        "sk_skb",
        "cgroup_device",
        "sk_msg",
        "raw_tracepoint",
        "cgroup_sock_addr",
        "lwt_seg6local",
        "lirc_mode2",
        "sk_reuseport",
        "flow_dissector",
        "cgroup_sysctl",
        "raw_tracepoint_writable",
        "cgroup_sockopt",
        "tracing",
        "struct_ops",
        "ext",
        "lsm",
        "sk_lookup",
        "syscall",
        "netfilter",
    ];
    NAMES.get(t as usize).copied().unwrap_or("unknown")
}

#[cfg(test)]
mod tests {
    use super::*;

    const KALLSYMS: &str = "\
ffffffff81000000 T _stext
ffffffff81234560 T __bpf_call_base
ffffffff81234990 t bpf_probe_write_user
ffffffffc0a01000 t hacked_kill\t[diamorphine]
ffffffffc0a01100 t ext4_fill_super\t[ext4]
ffffffffc0b00000 t bpf_prog_6deef7357e7b4530_sd_fw_egress\t[bpf]
ffffffffc0c00000 t kprobe_trampoline\t[__builtin__kprobes]
";

    #[test]
    fn kallsyms_parsing() {
        let e = parse_kallsyms_line("ffffffffc0a01000 t hacked_kill\t[diamorphine]").unwrap();
        assert_eq!(
            (e.addr, e.kind, e.name.as_str(), e.module.as_deref()),
            (0xffffffffc0a01000, 't', "hacked_kill", Some("diamorphine"))
        );
        assert_eq!(parse_kallsyms_line("0000000000000000 T _stext").unwrap().module, None);
        assert!(parse_kallsyms_line("garbage").is_none());
        let mods: Vec<_> = kallsyms_modules(KALLSYMS).into_iter().collect();
        assert_eq!(mods, ["diamorphine", "ext4"]);
        assert_eq!(kallsyms_address(KALLSYMS, "__bpf_call_base"), Some(0xffffffff81234560));
        assert_eq!(kallsyms_address("0000000000000000 T __bpf_call_base", "__bpf_call_base"), None);
    }

    #[test]
    fn rootkit_symbols() {
        let markers: Vec<_> = KALLSYMS
            .lines()
            .filter_map(parse_kallsyms_line)
            .filter_map(|e| rootkit_symbol_marker(&e).map(|m| (e.name, m)))
            .collect();
        assert_eq!(markers, [("hacked_kill".to_string(), "hacked_")]);
    }

    #[test]
    fn enabled_functions_parsing() {
        let text = "\
__x64_sys_getdents64 (1) R I   \ttramp: 0xffffffffc0b0d000 (fh_ftrace_thunk+0x0/0x20 [rootkit]) ->ftrace_ops_assist_func+0x0/0xf0
schedule (1)   \tftrace_stub+0x0/0x10 [__builtin__ftrace]
bpf_fentry_test1 (1) R   D   M \ttramp: ftrace_regs_caller+0x0/0x65 (call_direct_funcs+0x0/0x20)
\t\tdirect-->bpf_trampoline_6442505433+0x0/0x10a [bpf]
";
        let hooks = parse_enabled_functions(text);
        assert_eq!(hooks.len(), 3);
        assert_eq!(hooks[0].function, "__x64_sys_getdents64");
        assert_eq!(hooks[0].owner_module.as_deref(), Some("rootkit"));
        assert_eq!(hooks[1].owner_module, None);
        assert_eq!(hooks[2].owner_module, None);
        assert!(hooks[2].record.contains("direct-->bpf_trampoline"));
        assert!(is_sensitive_hook_target(&hooks[0].function));
        assert!(!is_sensitive_hook_target("schedule"));
        assert!(is_sensitive_hook_target("filldir64.isra.0"));
        assert_eq!(syscall_base_name("__arm64_sys_kill"), "kill");
    }

    #[test]
    fn fdinfo_and_insns() {
        assert_eq!(parse_fdinfo_prog_id("pos:\t0\nflags:\t02000002\nprog_type:\t2\nprog_id:\t42\n"), Some(42));
        assert_eq!(parse_fdinfo_prog_id("pos:\t0\n"), None);
        // r1 = 0; call helper(imm = 0x1234); call pseudo (src_reg 1); exit
        let mut insns = vec![0xb7, 0x01, 0, 0, 0, 0, 0, 0];
        insns.extend([0x85, 0x00, 0, 0, 0x34, 0x12, 0, 0]);
        insns.extend([0x85, 0x10, 0, 0, 0x05, 0, 0, 0]);
        insns.extend([0x95, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(helper_call_immediates(&insns), [0x1234]);
        assert_eq!(bpf_prog_type_name(2), "kprobe");
        assert_eq!(bpf_prog_type_name(26), "tracing");
        assert_eq!(bpf_prog_type_name(999), "unknown");
    }
}
