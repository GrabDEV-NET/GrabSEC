//! Kernel state: loaded modules, taint flags, security sysctls.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

/// Module names from /proc/modules (the kernel's module list).
pub fn proc_modules() -> std::io::Result<BTreeSet<String>> {
    Ok(fs::read_to_string("/proc/modules")?
        .lines()
        .filter_map(|l| l.split_whitespace().next().map(String::from))
        .collect())
}

/// Loadable modules according to sysfs: /sys/module/<name> directories that
/// have an `initstate` attribute (built-in modules do not).
pub fn sysfs_loadable_modules() -> std::io::Result<BTreeSet<String>> {
    let mut set = BTreeSet::new();
    for e in fs::read_dir("/sys/module")?.filter_map(Result::ok) {
        if e.path().join("initstate").exists() {
            set.insert(e.file_name().to_string_lossy().into_owned());
        }
    }
    Ok(set)
}

/// /proc/sys/kernel/tainted.
pub fn taint() -> Option<u64> {
    fs::read_to_string("/proc/sys/kernel/tainted").ok()?.trim().parse().ok()
}

/// Decode taint bits that are relevant for security.
pub fn describe_taint(t: u64) -> Vec<(&'static str, &'static str)> {
    const BITS: [(u32, &str, &str); 8] = [
        (0, "P", "proprietary module loaded"),
        (1, "F", "module was force-loaded"),
        (7, "D", "kernel died recently (OOPS/BUG)"),
        (9, "W", "kernel issued a warning"),
        (12, "O", "out-of-tree module loaded"),
        (13, "E", "unsigned module loaded"),
        (15, "K", "kernel has been live patched"),
        (17, "T", "kernel built with struct randomization plugin"),
    ];
    BITS.iter().filter(|(b, _, _)| t & (1 << b) != 0).map(|(_, c, d)| (*c, *d)).collect()
}

/// Read a sysctl value by its dotted name, e.g. `kernel.kptr_restrict`.
pub fn sysctl(name: &str) -> Option<String> {
    let p = Path::new("/proc/sys").join(name.replace('.', "/"));
    fs::read_to_string(p).ok().map(|s| s.trim().to_string())
}

/// Contents of `/proc/kallsyms`. Addresses are zero unless the reader may
/// see them (root with `kernel.kptr_restrict` < 2).
pub fn kallsyms() -> std::io::Result<String> {
    std::fs::read_to_string("/proc/kallsyms")
}

/// Contents of ftrace's `enabled_functions` (tracefs, root only). `None`
/// if tracefs is not mounted or not readable.
pub fn ftrace_enabled_functions() -> Option<std::io::Result<String>> {
    for p in ["/sys/kernel/tracing/enabled_functions", "/sys/kernel/debug/tracing/enabled_functions"] {
        match std::fs::read_to_string(p) {
            Ok(s) => return Some(Ok(s)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Some(Err(e)),
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn taint_bits() {
        let d = describe_taint((1 << 12) | (1 << 13));
        assert_eq!(d.iter().map(|x| x.0).collect::<Vec<_>>(), vec!["O", "E"]);
        assert!(describe_taint(0).is_empty());
    }
}
