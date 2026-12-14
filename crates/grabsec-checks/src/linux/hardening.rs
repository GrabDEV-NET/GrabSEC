//! `linux-hardening`: kernel and system configuration (static).

use std::path::Path;

use grabsec_core::module::ModuleError;
use grabsec_core::{AnalysisKind, Category, CheckModule, Finding, ModuleOutput, OsFamily, ScanContext, Severity};
use grabsec_platform::linux::kernel::sysctl;

pub struct LinuxHardening;

/// `(sysctl, bad value predicate description, expected, severity, reason)`
struct SysctlRule {
    name: &'static str,
    expected: &'static str,
    bad: fn(&str) -> bool,
    severity: Severity,
    reason: &'static str,
}

const SYSCTL_RULES: &[SysctlRule] = &[
    SysctlRule {
        name: "kernel.randomize_va_space",
        expected: "2",
        bad: |v| v != "2",
        severity: Severity::Medium,
        reason: "ASLR is weakened or disabled, making memory corruption exploits much easier.",
    },
    SysctlRule {
        name: "kernel.kptr_restrict",
        expected: "1 or 2",
        bad: |v| v == "0",
        severity: Severity::Low,
        reason: "Kernel pointers are exposed to unprivileged users, which helps kernel exploits bypass KASLR.",
    },
    SysctlRule {
        name: "kernel.dmesg_restrict",
        expected: "1",
        bad: |v| v == "0",
        severity: Severity::Low,
        reason: "Unprivileged users can read the kernel log (addresses, hardware details).",
    },
    SysctlRule {
        name: "kernel.yama.ptrace_scope",
        expected: ">= 1",
        bad: |v| v == "0",
        severity: Severity::Low,
        reason: "Any process can ptrace other processes of the same user (credential theft from running programs).",
    },
    SysctlRule {
        name: "fs.protected_symlinks",
        expected: "1",
        bad: |v| v == "0",
        severity: Severity::Medium,
        reason: "Symlink attacks in world-writable sticky directories (/tmp) are possible.",
    },
    SysctlRule {
        name: "fs.protected_hardlinks",
        expected: "1",
        bad: |v| v == "0",
        severity: Severity::Medium,
        reason: "Hardlink attacks against privileged programs are possible.",
    },
    SysctlRule {
        name: "fs.suid_dumpable",
        expected: "0",
        bad: |v| v == "1",
        severity: Severity::Low,
        reason: "SUID programs may dump core, potentially leaking secrets.",
    },
    SysctlRule {
        name: "kernel.unprivileged_bpf_disabled",
        expected: "1 or 2",
        bad: |v| v == "0",
        severity: Severity::Low,
        reason: "Unprivileged users can load eBPF programs – a frequent kernel exploit surface.",
    },
    SysctlRule {
        name: "net.ipv4.conf.all.accept_redirects",
        expected: "0",
        bad: |v| v == "1",
        severity: Severity::Low,
        reason: "ICMP redirects are accepted, enabling traffic redirection by local attackers.",
    },
    SysctlRule {
        name: "net.ipv4.tcp_syncookies",
        expected: "1",
        bad: |v| v == "0",
        severity: Severity::Low,
        reason: "SYN cookies are disabled; the host is more susceptible to SYN floods.",
    },
];

/// Firewall configuration indicators (config only; rules are not parsed).
fn firewall_indicators() -> Vec<String> {
    let mut v = Vec::new();
    if std::fs::read_to_string("/etc/ufw/ufw.conf").is_ok_and(|t| t.lines().any(|l| l.trim() == "ENABLED=yes")) {
        v.push("ufw enabled".into());
    }
    for (unit, label) in [
        ("firewalld.service", "firewalld"),
        ("nftables.service", "nftables.service"),
        ("netfilter-persistent.service", "netfilter-persistent"),
        ("iptables.service", "iptables.service"),
        ("shorewall.service", "shorewall"),
        ("csf.service", "csf"),
    ] {
        let enabled = [
            "/etc/systemd/system/multi-user.target.wants",
            "/etc/systemd/system/sysinit.target.wants",
            "/etc/systemd/system/basic.target.wants",
        ]
        .iter()
        .any(|d| Path::new(d).join(unit).exists());
        if enabled {
            v.push(format!("{label} enabled"));
        }
    }
    if std::fs::read_to_string("/proc/net/ip_tables_names").is_ok_and(|t| !t.trim().is_empty()) {
        v.push("iptables tables loaded".into());
    }
    v
}

impl CheckModule for LinuxHardening {
    fn id(&self) -> &'static str {
        "linux-hardening"
    }
    fn description(&self) -> &'static str {
        "Kernel sysctl hardening, host firewall presence, world-writable PATH dirs and /etc files"
    }
    fn category(&self) -> Category {
        Category::Hardening
    }
    fn analysis(&self) -> AnalysisKind {
        AnalysisKind::Static
    }
    fn os_families(&self) -> &'static [OsFamily] {
        &[OsFamily::Linux]
    }

    fn run(&self, _ctx: &ScanContext<'_>) -> Result<ModuleOutput, ModuleError> {
        let mut out = ModuleOutput::new();
        for r in SYSCTL_RULES {
            let Some(v) = sysctl(r.name) else { continue };
            out.inspected += 1;
            if (r.bad)(&v) {
                out.push(
                    Finding::new(
                        "LNX-HARD-001",
                        r.severity,
                        AnalysisKind::Static,
                        Category::Hardening,
                        format!("Weak sysctl {}", r.name),
                    )
                    .location(format!("/proc/sys/{}", r.name.replace('.', "/")))
                    .reason(r.reason)
                    .evidence("current", &v)
                    .evidence("expected", r.expected)
                    .recommendation(format!("Set {} in /etc/sysctl.d/ after checking compatibility.", r.name)),
                );
            }
        }

        let fw = firewall_indicators();
        if fw.is_empty() {
            out.push(
                Finding::new("LNX-HARD-002", Severity::Medium, AnalysisKind::Static, Category::Hardening, "No host firewall configuration detected")
                    .location("ufw / firewalld / nftables / iptables")
                    .reason("No enabled firewall service or loaded iptables tables were found. Note: this checks configuration, not the active nftables ruleset (which requires `nft list ruleset` as root).")
                    .recommendation("Enable a host firewall that only allows required inbound services."),
            );
        }

        // world-writable directories in root's/system PATH
        for dir in ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"] {
            if let Ok(m) = std::fs::metadata(dir) {
                use std::os::unix::fs::MetadataExt;
                if m.mode() & 0o002 != 0 {
                    out.push(
                        Finding::new(
                            "LNX-HARD-003",
                            Severity::High,
                            AnalysisKind::Static,
                            Category::Hardening,
                            format!("World-writable PATH directory {dir}"),
                        )
                        .location(dir)
                        .reason("Any user can place binaries that root will execute (PATH hijacking).")
                        .recommendation("chmod o-w on the directory."),
                    );
                }
            }
        }

        // world-writable files in /etc
        let opts = grabsec_core::fswalk::WalkOptions { max_depth: 4, ..Default::default() };
        let mut ww = Vec::new();
        grabsec_core::fswalk::walk(Path::new("/etc"), &opts, &mut |e| {
            use std::os::unix::fs::MetadataExt;
            if e.meta.is_file() && e.meta.mode() & 0o002 != 0 {
                ww.push(e.path.display().to_string());
            }
        });
        for p in ww {
            out.push(
                Finding::new(
                    "LNX-HARD-004",
                    Severity::High,
                    AnalysisKind::Static,
                    Category::Hardening,
                    "World-writable file in /etc",
                )
                .location(p)
                .reason("System configuration writable by every user allows privilege escalation or persistence.")
                .recommendation("Remove the world-writable bit."),
            );
        }
        Ok(out)
    }
}
