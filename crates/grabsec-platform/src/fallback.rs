//! Generic fallback for operating systems without a dedicated
//! implementation (e.g. macOS). Only file-based information is collected;
//! process and socket enumeration report "unsupported" so that dependent
//! modules mark their results as partial instead of silently passing.

use std::path::{Path, PathBuf};

use grabsec_core::platform::*;

#[derive(Debug, Default)]
pub struct FallbackPlatform;

impl Platform for FallbackPlatform {
    fn host_info(&self) -> HostInfo {
        HostInfo {
            #[cfg(unix)]
            hostname: crate::unix::hostname(),
            #[cfg(not(unix))]
            hostname: "unknown".into(),
            os_family: if cfg!(target_os = "macos") { OsFamily::MacOs } else { OsFamily::Other },
            os: std::env::consts::OS.into(),
            arch: std::env::consts::ARCH.into(),
            #[cfg(unix)]
            kernel: crate::unix::kernel_release(),
            #[cfg(not(unix))]
            kernel: None,
        }
    }

    fn privileges(&self) -> PrivilegeInfo {
        #[cfg(unix)]
        {
            crate::unix::privileges(None)
        }
        #[cfg(not(unix))]
        {
            PrivilegeInfo { level: PrivilegeLevel::Unprivileged, user: "unknown".into(), detail: None }
        }
    }

    fn processes(&self) -> Result<Collected<ProcessInfo>, PlatformError> {
        Ok(Collected::empty_unsupported("process enumeration"))
    }

    fn sockets(&self) -> Result<Collected<SocketInfo>, PlatformError> {
        Ok(Collected::empty_unsupported("socket enumeration"))
    }

    fn persistence_entries(&self) -> Result<Collected<PersistenceEntry>, PlatformError> {
        #[cfg(unix)]
        {
            let mut c = crate::unix::persist::Collector::default();
            // macOS launchd: inventory of plist files (content parsing is on the roadmap)
            for d in ["/Library/LaunchAgents", "/Library/LaunchDaemons"] {
                for f in c.files_in(Path::new(d)) {
                    c.add("launchd", f.display().to_string(), f.display().to_string(), Some("system".into()));
                }
            }
            c.crontab(Path::new("/etc/crontab"), crate::parsers::CrontabKind::System, None);
            for (user, home) in crate::unix::home_dirs() {
                c.shell_rc(&home, &user);
                c.authorized_keys(&home, &user);
            }
            Ok(c.finish())
        }
        #[cfg(not(unix))]
        {
            let _ = Path::new("");
            Ok(Collected::empty_unsupported("persistence enumeration"))
        }
    }

    fn default_scan_paths(&self) -> Vec<PathBuf> {
        vec![std::env::temp_dir()]
    }

    fn critical_paths(&self) -> Vec<PathBuf> {
        ["/bin", "/sbin", "/usr/bin", "/usr/sbin"].iter().map(PathBuf::from).filter(|p| p.exists()).collect()
    }

    fn user_writable_dirs(&self) -> Vec<PathBuf> {
        vec![std::env::temp_dir()]
    }
}
