//! Linux implementation of the platform layer (procfs, sysfs, netlink).
//!
//! Besides the [`Platform`] trait this module exposes Linux-only primitives
//! (`procfs`, `netlink`, `kernel`) that Linux-specific check modules use for
//! cross-view comparisons.

pub mod bpf;
pub mod kernel;
pub mod netlink;
pub mod persistence;
pub mod procfs;

use std::fs;
use std::path::PathBuf;

use grabsec_core::platform::*;

use crate::parsers::os_release_pretty_name;
use crate::unix;

#[derive(Debug, Default)]
pub struct LinuxPlatform;

impl Platform for LinuxPlatform {
    fn host_info(&self) -> HostInfo {
        let distro = fs::read_to_string("/etc/os-release").ok().and_then(|t| os_release_pretty_name(&t));
        let kernel = unix::kernel_release();
        HostInfo {
            hostname: unix::hostname(),
            os_family: OsFamily::Linux,
            os: std::env::consts::OS.into(),
            arch: std::env::consts::ARCH.into(),
            kernel: match (distro, kernel) {
                (Some(d), Some(k)) => Some(format!("{d}, {k}")),
                (d, k) => d.or(k),
            },
        }
    }

    fn privileges(&self) -> PrivilegeInfo {
        // A non-root process may still hold capabilities (e.g. in a container
        // or via file capabilities). Report them; do not treat as elevated.
        let detail = procfs::status(std::process::id())
            .and_then(|s| s.cap_eff)
            .filter(|c| *c != 0 && unix::euid() != 0)
            .map(|c| format!("non-root with effective capabilities {c:#x}"));
        unix::privileges(detail)
    }

    fn processes(&self) -> Result<Collected<ProcessInfo>, PlatformError> {
        Ok(procfs::processes())
    }

    fn sockets(&self) -> Result<Collected<SocketInfo>, PlatformError> {
        Ok(procfs::sockets())
    }

    fn persistence_entries(&self) -> Result<Collected<PersistenceEntry>, PlatformError> {
        Ok(persistence::collect())
    }

    fn default_scan_paths(&self) -> Vec<PathBuf> {
        let mut v = unix::temp_dirs();
        for p in [
            "/usr/local/bin",
            "/usr/local/sbin",
            "/etc/cron.d",
            "/etc/cron.hourly",
            "/etc/cron.daily",
            "/etc/init.d",
            "/etc/systemd/system",
            "/etc/profile.d",
            "/etc/update-motd.d",
            "/var/spool/cron",
            "/var/www",
        ] {
            let p = PathBuf::from(p);
            if p.exists() {
                v.push(p);
            }
        }
        for (_, home) in unix::home_dirs() {
            for sub in [".config/autostart", ".local/bin", ".ssh"] {
                let p = home.join(sub);
                if p.exists() {
                    v.push(p);
                }
            }
        }
        v
    }

    fn critical_paths(&self) -> Vec<PathBuf> {
        [
            "/bin",
            "/sbin",
            "/usr/bin",
            "/usr/sbin",
            "/usr/local/bin",
            "/usr/local/sbin",
            "/etc/passwd",
            "/etc/shadow",
            "/etc/group",
            "/etc/sudoers",
            "/etc/sudoers.d",
            "/etc/ssh/sshd_config",
            "/etc/ld.so.preload",
            "/etc/ld.so.conf",
            "/etc/pam.d",
            "/etc/hosts",
            "/etc/crontab",
        ]
        .iter()
        .map(PathBuf::from)
        .filter(|p| p.exists())
        .collect()
    }

    fn user_writable_dirs(&self) -> Vec<PathBuf> {
        let mut v = unix::temp_dirs();
        v.push(PathBuf::from("/dev/mqueue"));
        v.push(PathBuf::from("/run/user"));
        v
    }

    fn process_image(&self, p: &ProcessInfo) -> Option<PathBuf> {
        // the kernel keeps the image of a deleted or memfd executable
        // readable through the process' exe link
        if p.exe_deleted || p.exe.as_ref().is_some_and(|e| e.starts_with("/memfd:")) {
            Some(PathBuf::from(format!("/proc/{}/exe", p.pid)))
        } else {
            p.exe.clone()
        }
    }
}
