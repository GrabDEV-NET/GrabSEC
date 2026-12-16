//! `suid`: SUID/SGID binaries and (Linux) file capabilities (static).

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use grabsec_core::fswalk::{self, WalkOptions};
use grabsec_core::module::ModuleError;
use grabsec_core::{AnalysisKind, Category, CheckModule, Finding, ModuleOutput, OsFamily, ScanContext, Severity};

/// SUID/SGID programs shipped by common Linux distributions and BSDs.
const KNOWN_SUID: &[&str] = &[
    "passwd",
    "sudo",
    "su",
    "mount",
    "umount",
    "ping",
    "ping6",
    "chsh",
    "chfn",
    "newgrp",
    "gpasswd",
    "pkexec",
    "fusermount",
    "fusermount3",
    "ssh-keysign",
    "dbus-daemon-launch-helper",
    "polkit-agent-helper-1",
    "Xorg.wrap",
    "unix_chkpwd",
    "chage",
    "expiry",
    "crontab",
    "at",
    "wall",
    "write",
    "bsd-write",
    "ssh-agent",
    "dotlockfile",
    "mount.nfs",
    "mount.cifs",
    "pam_timestamp_check",
    "staprun",
    "newuidmap",
    "newgidmap",
    "ntfs-3g",
    "pppd",
    "snap-confine",
    "chrome-sandbox",
    "VBoxHeadless",
    "VBoxNetAdpCtl",
    "VBoxNetDHCP",
    "VBoxNetNAT",
    "VBoxSDL",
    "VBoxVolInfo",
    "VirtualBoxVM",
    "mlocate",
    "plocate",
    "locate",
    "utempter",
    "Xorg",
    "doas",
    "lpr",
    "lpq",
    "lprm",
    "login",
    "opieinfo",
    "opiepasswd",
    "quota",
    "rcp",
    "rlogin",
    "rsh",
    "shutdown",
    "timedc",
    "traceroute",
    "traceroute6",
    "lock",
    "btsockstat",
    "netstat",
    "fstat",
    "wall",
    "sendmail",
    "postdrop",
    "postqueue",
    "ksu",
    "suexec",
    "kismet_cap_linux_wifi",
    "kismet_cap_linux_bluetooth",
    "dmcrypt-get-device",
    "mail-lock",
    "mail-unlock",
    "mail-touchlock",
    "screen",
    "procmail",
    "userhelper",
    "usernetctl",
    "cdrecord",
    "sg",
    "lockdev",
    "Xorg.bin",
    "vmware-user-suid-wrapper",
    "fping",
    "fping6",
    "mtr-packet",
    "chromium-sandbox",
    // FreeBSD base system
    "atq",
    "atrm",
    "batch",
    "chpass",
    "ypchpass",
    "ypchfn",
    "ypchsh",
    "dma",
    "dma-mbox-create",
    "mksnap_ffs",
    "poweroff",
    "ppp",
    "ulog-helper",
    "authpf",
    "authpf-noip",
    "lpc",
    "rcmdsh",
];

/// Binaries that give a shell / arbitrary file access when SUID (GTFOBins).
const DANGEROUS_SUID: &[&str] = &[
    "bash",
    "sh",
    "dash",
    "zsh",
    "ksh",
    "csh",
    "tcsh",
    "fish",
    "find",
    "vim",
    "vi",
    "nano",
    "less",
    "more",
    "awk",
    "gawk",
    "mawk",
    "nawk",
    "python",
    "python2",
    "python3",
    "perl",
    "ruby",
    "php",
    "lua",
    "node",
    "env",
    "cp",
    "mv",
    "dd",
    "tee",
    "nmap",
    "tar",
    "zip",
    "unzip",
    "rsync",
    "socat",
    "nc",
    "ncat",
    "netcat",
    "busybox",
    "git",
    "gdb",
    "strace",
    "ed",
    "sed",
    "cat",
    "base64",
    "xxd",
    "openssl",
    "wget",
    "curl",
    "docker",
    "systemctl",
    "taskset",
    "time",
    "timeout",
    "nice",
    "ionice",
    "chroot",
    "install",
    "chmod",
    "chown",
    "ln",
    "flock",
    "script",
    "expect",
    "tclsh",
    "wish",
    "jjs",
    "jrunscript",
    "rview",
    "rvim",
    "view",
    "emacs",
    "make",
    "man",
    "nohup",
    "run-parts",
];

const SUID_DIRS: &[&str] = &[
    "/bin",
    "/sbin",
    "/usr/bin",
    "/usr/sbin",
    "/usr/local/bin",
    "/usr/local/sbin",
    "/usr/lib",
    "/usr/lib64",
    "/usr/libexec",
    "/usr/local/lib",
    "/usr/local/libexec",
    "/lib",
    "/lib64",
    "/opt",
    "/snap",
    "/tmp",
    "/var/tmp",
    "/dev/shm",
    "/home",
    "/root",
    "/srv",
    "/var/www",
];

/// Strip version suffixes: `python3.11` -> `python3`, `perl5.36` -> `perl5`.
fn base_name(name: &str) -> &str {
    name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.')
}

pub fn is_dangerous(name: &str) -> bool {
    DANGEROUS_SUID.contains(&name) || DANGEROUS_SUID.contains(&base_name(name))
}

pub fn is_known(name: &str) -> bool {
    KNOWN_SUID.contains(&name)
}

/// Decode `security.capability` xattr (vfs_cap_data) into the permitted
/// capability bitmask.
pub fn parse_vfs_cap(data: &[u8]) -> Option<u64> {
    if data.len() < 12 {
        return None;
    }
    let rd = |o: usize| u32::from_le_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]]);
    let magic = rd(0) & 0xFF00_0000;
    let lo = rd(4) as u64;
    let hi = if magic >= 0x0200_0000 && data.len() >= 20 { rd(12) as u64 } else { 0 };
    Some(lo | (hi << 32))
}

/// Capabilities that amount to (near) root.
pub const DANGEROUS_CAPS: &[(u32, &str)] = &[
    (1, "cap_dac_override"),
    (2, "cap_dac_read_search"),
    (6, "cap_setgid"),
    (7, "cap_setuid"),
    (16, "cap_sys_module"),
    (19, "cap_sys_ptrace"),
    (21, "cap_sys_admin"),
    (0, "cap_chown"),
    (3, "cap_fowner"),
];

pub fn dangerous_caps(mask: u64) -> Vec<&'static str> {
    DANGEROUS_CAPS.iter().filter(|(b, _)| mask & (1u64 << b) != 0).map(|(_, n)| *n).collect()
}

#[cfg(target_os = "linux")]
fn file_caps(path: &Path) -> Option<u64> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let p = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut buf = [0u8; 64];
    // SAFETY: valid NUL-terminated path and name, buffer pointer/size valid.
    // lgetxattr does not follow symlinks.
    let n = unsafe { libc::lgetxattr(p.as_ptr(), c"security.capability".as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
    if n <= 0 {
        return None;
    }
    parse_vfs_cap(&buf[..n as usize])
}

#[cfg(not(target_os = "linux"))]
fn file_caps(_path: &Path) -> Option<u64> {
    None
}

pub struct Suid;

impl CheckModule for Suid {
    fn id(&self) -> &'static str {
        "suid"
    }
    fn is_expensive(&self) -> bool {
        true
    }
    fn description(&self) -> &'static str {
        "SUID/SGID binaries (unknown, GTFOBins-dangerous, in temp/home) and dangerous Linux file capabilities"
    }
    fn category(&self) -> Category {
        Category::Hardening
    }
    fn analysis(&self) -> AnalysisKind {
        AnalysisKind::Static
    }
    fn os_families(&self) -> &'static [OsFamily] {
        &[OsFamily::Linux, OsFamily::Bsd, OsFamily::MacOs]
    }

    fn run(&self, ctx: &ScanContext<'_>) -> Result<ModuleOutput, ModuleError> {
        let mut out = ModuleOutput::new();
        let writable: Vec<PathBuf> =
            ["/tmp", "/var/tmp", "/dev/shm", "/home", "/root", "/srv", "/var/www"].iter().map(PathBuf::from).collect();
        let opts = WalkOptions { max_depth: ctx.config.max_depth, same_filesystem: false, ..WalkOptions::default() };
        let mut denied = 0;
        let mut seen = std::collections::HashSet::new();

        for dir in SUID_DIRS {
            let root = Path::new(dir);
            // /bin -> /usr/bin on merged-/usr systems: scan once
            let Ok(canon) = root.canonicalize() else { continue };
            if !seen.insert(canon) {
                continue;
            }
            let st = fswalk::walk(root, &opts, &mut |e| {
                if !e.meta.is_file() {
                    return;
                }
                out.inspected += 1;
                let mode = e.meta.mode();
                let name = e.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                let loc = e.path.display().to_string();
                let suid = mode & 0o4000 != 0;
                let sgid = mode & 0o2000 != 0;
                if suid || sgid {
                    let kind = match (suid, sgid) {
                        (true, true) => "SUID+SGID",
                        (true, false) => "SUID",
                        _ => "SGID",
                    };
                    let owner_root = e.meta.uid() == 0;
                    let in_writable = writable.iter().any(|w| e.path.starts_with(w));
                    let (id, sev, title, reason) = if in_writable {
                        ("SUID-001", Severity::High, format!("{kind} binary in user-writable location"),
                         "Privileged binaries never belong in temp or home directories; this is a typical privilege-escalation backdoor.".to_string())
                    } else if suid && owner_root && is_dangerous(&name) {
                        (
                            "SUID-002",
                            Severity::High,
                            format!("SUID-root on a shell-capable program ({name})"),
                            format!(
                                "'{name}' can spawn a shell or read/write arbitrary files (see GTFOBins). As SUID-root it gives every local user root access."
                            ),
                        )
                    } else if !is_known(&name) {
                        let sev = if suid && owner_root { Severity::Medium } else { Severity::Low };
                        ("SUID-003", sev, format!("Unusual {kind} binary ({name})"),
                         "Not in the list of SUID/SGID programs shipped by common distributions. Third-party software can be legitimate; verify package ownership.".to_string())
                    } else {
                        (
                            "SUID-000",
                            Severity::Info,
                            format!("{kind} binary ({name})"),
                            "Inventory: known privileged program.".to_string(),
                        )
                    };
                    out.findings.push(
                        Finding::new(id, sev, AnalysisKind::Static, Category::Hardening, title)
                            .location(loc.clone())
                            .reason(reason)
                            .evidence("mode", format!("{:04o}", mode & 0o7777))
                            .evidence("owner_uid", e.meta.uid())
                            .recommendation(
                                "Verify with the package manager; remove the bit if not required (chmod u-s).",
                            ),
                    );
                }
                if let Some(mask) = file_caps(e.path) {
                    let caps = dangerous_caps(mask);
                    if !caps.is_empty() {
                        let interp = is_dangerous(&name);
                        out.findings.push(
                            Finding::new(
                                "CAP-001",
                                if interp { Severity::High } else { Severity::Medium },
                                AnalysisKind::Static,
                                Category::Hardening,
                                format!("File capabilities grant root-equivalent rights ({name})"),
                            )
                            .location(loc)
                            .reason(format!(
                                "The file carries capabilities {} which allow privilege escalation{}. File \
                                 capabilities are less visible than SUID bits and are used as stealthy backdoors.",
                                caps.join(", "),
                                if interp {
                                    " – on an interpreter/shell-capable program this is equivalent to root"
                                } else {
                                    ""
                                }
                            ))
                            .evidence("cap_mask", format!("{mask:#x}"))
                            .recommendation("Check with `getcap`; remove with `setcap -r` if not required."),
                        );
                    }
                }
            });
            denied += st.denied;
        }
        if denied > 0 {
            out.limit(format!("{denied} directories not readable"));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classification() {
        assert!(is_dangerous("python3.11"));
        assert!(is_dangerous("bash"));
        assert!(!is_dangerous("passwd"));
        assert!(is_known("passwd"));
        assert!(!is_known("backdoor"));
        // FreeBSD base system programs seen in a stock install
        for n in ["atq", "chpass", "authpf", "mksnap_ffs", "ulog-helper", "dma", "lpc"] {
            assert!(is_known(n), "{n}");
        }
    }

    #[test]
    fn vfs_cap_decoding() {
        // VFS_CAP_REVISION_2, permitted = cap_setuid (bit 7) | cap_net_raw (bit 13)
        let mut d = vec![];
        d.extend_from_slice(&0x0200_0001u32.to_le_bytes());
        d.extend_from_slice(&((1u32 << 7) | (1 << 13)).to_le_bytes());
        d.extend_from_slice(&0u32.to_le_bytes());
        d.extend_from_slice(&0u32.to_le_bytes());
        d.extend_from_slice(&0u32.to_le_bytes());
        let m = parse_vfs_cap(&d).unwrap();
        assert_eq!(dangerous_caps(m), vec!["cap_setuid"]);
        assert!(parse_vfs_cap(&[0; 4]).is_none());
        // cap_net_raw alone (ping) is not dangerous
        assert!(dangerous_caps(1 << 13).is_empty());
    }
}
