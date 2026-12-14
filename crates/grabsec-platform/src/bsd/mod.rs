//! BSD implementation (FreeBSD primarily; OpenBSD/NetBSD/DragonFly get the
//! file-based parts).
//!
//! * processes: `sysctl(KERN_PROC_PROC)` on FreeBSD (no procfs required);
//!   other BSDs fall back to parsing `ps` output.
//! * sockets:   parsed from `sockstat` (FreeBSD) / `netstat` output.
//!   Native `sysctl net.inet.*.pcblist` parsing is on the roadmap.
//! * persistence: rc.conf, rc.d scripts, cron, periodic, shell rc files.

#[cfg(target_os = "freebsd")]
pub mod sysctl;

use std::path::{Path, PathBuf};
use std::process::Command;

use grabsec_core::platform::*;

use crate::parsers::CrontabKind;
pub use crate::parsers_bsd::{parse_ps, parse_rc_conf, parse_sockstat};
use crate::unix::{self, persist::Collector};

#[derive(Debug, Default)]
pub struct BsdPlatform;

/// Run a read-only system utility by absolute path and return stdout.
pub fn run_tool(path: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(path).args(args).env_clear().env("LC_ALL", "C").output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

impl Platform for BsdPlatform {
    fn host_info(&self) -> HostInfo {
        HostInfo {
            hostname: unix::hostname(),
            os_family: OsFamily::Bsd,
            os: std::env::consts::OS.into(),
            arch: std::env::consts::ARCH.into(),
            kernel: unix::kernel_release(),
        }
    }

    fn privileges(&self) -> PrivilegeInfo {
        unix::privileges(None)
    }

    fn processes(&self) -> Result<Collected<ProcessInfo>, PlatformError> {
        #[cfg(target_os = "freebsd")]
        {
            match sysctl::processes() {
                Ok(p) => return Ok(p),
                Err(e) => {
                    let mut c = ps_processes();
                    c.warnings.push(format!("sysctl kern.proc failed ({e}); fell back to ps"));
                    c.complete = false;
                    return Ok(c);
                }
            }
        }
        #[allow(unreachable_code)]
        Ok(ps_processes())
    }

    fn sockets(&self) -> Result<Collected<SocketInfo>, PlatformError> {
        match run_tool("/usr/bin/sockstat", &["-46", "-q"]) {
            Some(t) => {
                let items = parse_sockstat(&t);
                if unix::euid() == 0 {
                    Ok(Collected::complete(items))
                } else {
                    Ok(Collected::partial(items, vec!["sockstat shows only own sockets' owners without root".into()]))
                }
            }
            None => Ok(Collected::empty_unsupported("socket listing without /usr/bin/sockstat")),
        }
    }

    fn persistence_entries(&self) -> Result<Collected<PersistenceEntry>, PlatformError> {
        Ok(collect_persistence())
    }

    fn default_scan_paths(&self) -> Vec<PathBuf> {
        let mut v = unix::temp_dirs();
        for p in [
            "/usr/local/bin",
            "/usr/local/sbin",
            "/usr/local/etc/rc.d",
            "/etc/rc.d",
            "/var/cron/tabs",
            "/usr/local/www",
        ] {
            let p = PathBuf::from(p);
            if p.exists() {
                v.push(p);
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
            "/etc/rc.conf",
            "/etc/master.passwd",
            "/etc/passwd",
            "/etc/group",
            "/etc/ssh/sshd_config",
            "/etc/crontab",
            "/boot/loader.conf",
            "/etc/pf.conf",
            "/usr/local/etc/sudoers",
        ]
        .iter()
        .map(PathBuf::from)
        .filter(|p| p.exists())
        .collect()
    }

    fn user_writable_dirs(&self) -> Vec<PathBuf> {
        unix::temp_dirs()
    }
}

fn ps_processes() -> Collected<ProcessInfo> {
    match run_tool("/bin/ps", &["-axo", "pid=,ppid=,uid=,comm="]) {
        Some(t) => Collected::complete(parse_ps(&t)),
        None => Collected::empty_unsupported("process listing without /bin/ps"),
    }
}

fn collect_persistence() -> Collected<PersistenceEntry> {
    let mut c = Collector::default();
    for f in ["/etc/rc.conf", "/etc/rc.conf.local", "/etc/defaults/vendor.conf"] {
        let p = Path::new(f);
        let Some(text) = c.read(p) else { continue };
        for (k, v) in parse_rc_conf(&text) {
            if k.ends_with("_enable") && v.eq_ignore_ascii_case("yes") {
                c.add("rc.conf", f, k.trim_end_matches("_enable"), Some("system".into()));
            } else if k.ends_with("_flags") || k.ends_with("_program") || k.ends_with("_command") {
                c.add("rc.conf", f, format!("{k}={v}"), Some("system".into()));
            }
        }
    }
    c.script_dir(Path::new("/usr/local/etc/rc.d"), "rc.d");
    if Path::new("/etc/rc.local").exists() {
        c.script(Path::new("/etc/rc.local"), "rc.local", None);
    }
    c.crontab(Path::new("/etc/crontab"), CrontabKind::System, None);
    c.crontab_dir(Path::new("/etc/cron.d"), CrontabKind::System);
    c.crontab_dir(Path::new("/var/cron/tabs"), CrontabKind::User);
    for d in ["/usr/local/etc/periodic/daily", "/usr/local/etc/periodic/weekly", "/usr/local/etc/periodic/security"] {
        c.script_dir(Path::new(d), "periodic");
    }
    c.line_file(Path::new("/boot/loader.conf"), "loader.conf");
    c.line_file(Path::new("/boot/loader.conf.local"), "loader.conf");
    for f in ["/etc/profile", "/etc/csh.cshrc", "/etc/csh.login"] {
        if Path::new(f).exists() {
            c.script(Path::new(f), "shell-rc", Some("system".into()));
        }
    }
    for (user, home) in unix::home_dirs() {
        c.shell_rc(&home, &user);
        c.authorized_keys(&home, &user);
    }
    c.finish()
}
