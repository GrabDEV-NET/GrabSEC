//! Windows implementation of the platform layer (Win32 API, read-only).
//!
//! Besides the [`Platform`] trait this module exposes Windows-only
//! primitives (`registry`, `process`) that the Windows check modules use for
//! cross-view comparisons and configuration checks.
//!
//! Known gaps (MVP): process command lines are not collected (needs PEB
//! reading via `NtQueryInformationProcess`); scheduled tasks are read from
//! the on-disk XML store only (not the Task Scheduler COM API); WMI event
//! subscriptions are not enumerated.

pub mod net;
pub mod persistence;
pub mod process;
pub mod registry;
pub mod trust;

use std::collections::HashMap;
use std::env;
use std::mem;
use std::path::{Path, PathBuf};

use grabsec_core::platform::*;
use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
use windows_sys::Win32::System::Console::{
    ENABLE_VIRTUAL_TERMINAL_PROCESSING, GetConsoleMode, GetStdHandle, STD_OUTPUT_HANDLE, SetConsoleMode,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

pub use process::{Region, RegionKind, private_exec_regions, process_exists_by_open};
use registry::Root;

#[derive(Debug, Default)]
pub struct WindowsPlatform;

impl WindowsPlatform {
    pub fn new() -> Self {
        WindowsPlatform
    }
}

/// Enable ANSI escape processing on stdout (Windows 10+ consoles). Errors
/// are ignored: output then simply falls back to plain text in old consoles.
pub fn enable_ansi_console() {
    // SAFETY: querying/setting the mode of our own stdout handle.
    unsafe {
        let h = GetStdHandle(STD_OUTPUT_HANDLE);
        if h.is_null() {
            return;
        }
        let mut mode = 0;
        if GetConsoleMode(h, &mut mode) != 0 {
            SetConsoleMode(h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
        }
    }
}

/// Is the current process token elevated (UAC)?
pub fn is_elevated() -> bool {
    let mut token = std::ptr::null_mut();
    // SAFETY: pseudo-handle of the current process; out-pointer is valid.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return false;
    }
    let token = process::Handle(token);
    let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut ret = 0u32;
    // SAFETY: valid token handle; output buffer of the declared size.
    let ok = unsafe {
        GetTokenInformation(
            token.0,
            TokenElevation,
            (&mut elev as *mut TOKEN_ELEVATION).cast(),
            mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret,
        )
    };
    ok != 0 && elev.TokenIsElevated != 0
}

fn env_path(var: &str, fallback: &str) -> PathBuf {
    env::var_os(var).map(PathBuf::from).unwrap_or_else(|| PathBuf::from(fallback))
}

pub fn system_drive() -> PathBuf {
    let d = env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    PathBuf::from(format!("{d}\\"))
}

pub fn system_root() -> PathBuf {
    env_path("SystemRoot", r"C:\Windows")
}

pub fn program_data() -> PathBuf {
    env_path("ProgramData", r"C:\ProgramData")
}

/// `(user name, profile dir)` for real profiles under `<SystemDrive>\Users`.
pub fn user_profiles() -> Vec<(String, PathBuf)> {
    let users = system_drive().join("Users");
    let mut v: Vec<(String, PathBuf)> = std::fs::read_dir(&users)
        .map(|rd| {
            rd.filter_map(Result::ok)
                .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
                .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
                .filter(|(n, _)| !matches!(n.as_str(), "Default" | "Default User" | "All Users" | "Public"))
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

fn existing(paths: impl IntoIterator<Item = PathBuf>) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = paths.into_iter().filter(|p| p.exists()).collect();
    v.sort();
    v.dedup();
    v
}

/// "Windows 11 Pro 23H2 (build 22631)".
fn os_version() -> Option<String> {
    let key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    let mut product = registry::read_string(Root::LocalMachine, key, "ProductName")?;
    let build = registry::read_string(Root::LocalMachine, key, "CurrentBuild");
    // ProductName still says "Windows 10" on Windows 11 (build >= 22000).
    if build.as_deref().and_then(|b| b.parse::<u32>().ok()).is_some_and(|b| b >= 22000) {
        product = product.replace("Windows 10", "Windows 11");
    }
    let mut s = product;
    if let Some(dv) = registry::read_string(Root::LocalMachine, key, "DisplayVersion") {
        s.push(' ');
        s.push_str(&dv);
    }
    if let Some(b) = build {
        s.push_str(&format!(" (build {b})"));
    }
    Some(s)
}

impl Platform for WindowsPlatform {
    fn host_info(&self) -> HostInfo {
        HostInfo {
            hostname: env::var("COMPUTERNAME").unwrap_or_else(|_| "unknown".into()),
            os_family: OsFamily::Windows,
            os: env::consts::OS.into(),
            arch: env::consts::ARCH.into(),
            kernel: os_version(),
        }
    }

    fn privileges(&self) -> PrivilegeInfo {
        let user = match (env::var("USERDOMAIN"), env::var("USERNAME")) {
            (Ok(d), Ok(u)) => format!("{d}\\{u}"),
            (_, Ok(u)) => u,
            _ => "unknown".into(),
        };
        let elevated = is_elevated();
        PrivilegeInfo {
            level: if elevated { PrivilegeLevel::Elevated } else { PrivilegeLevel::Unprivileged },
            user,
            detail: Some(if elevated { "UAC: elevated".into() } else { "UAC: not elevated".into() }),
        }
    }

    fn processes(&self) -> Result<Collected<ProcessInfo>, PlatformError> {
        let raw = process::snapshot()?;
        let mut items = Vec::with_capacity(raw.len());
        let mut unreadable = 0usize;
        for p in raw {
            let exe = if p.pid > 4 { process::exe_path(p.pid).ok() } else { None };
            if exe.is_none() && p.pid > 4 {
                unreadable += 1;
            }
            items.push(ProcessInfo {
                pid: p.pid,
                ppid: Some(p.ppid),
                name: p.name,
                exe,
                exe_deleted: false,
                // MVP gap: command lines need PEB access (NtQueryInformationProcess).
                cmdline: None,
                uid: None,
                user: None,
            });
        }
        Ok(if unreadable > 0 {
            Collected::partial(
                items,
                vec![format!(
                    "image path of {unreadable} processes not readable (protected processes or needs elevation)"
                )],
            )
        } else {
            Collected::complete(items)
        })
    }

    fn sockets(&self) -> Result<Collected<SocketInfo>, PlatformError> {
        let (mut items, warnings) = net::sockets();
        let names: HashMap<u32, String> =
            process::snapshot().unwrap_or_default().into_iter().map(|p| (p.pid, p.name)).collect();
        for s in &mut items {
            s.process_name = s.pid.and_then(|pid| names.get(&pid).cloned());
        }
        Ok(if warnings.is_empty() { Collected::complete(items) } else { Collected::partial(items, warnings) })
    }

    fn persistence_entries(&self) -> Result<Collected<PersistenceEntry>, PlatformError> {
        Ok(persistence::collect())
    }

    fn default_scan_paths(&self) -> Vec<PathBuf> {
        let root = system_root();
        let mut v = vec![
            env::temp_dir(),
            root.join("Temp"),
            system_drive().join(r"Users\Public"),
            program_data().join(r"Microsoft\Windows\Start Menu\Programs\StartUp"),
        ];
        for (_, home) in user_profiles() {
            v.push(home.join(r"AppData\Local\Temp"));
            v.push(home.join(r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"));
        }
        existing(v)
    }

    fn critical_paths(&self) -> Vec<PathBuf> {
        let sys32 = system_root().join("System32");
        existing([
            sys32.join(r"drivers\etc\hosts"),
            sys32.join("drivers"),
            sys32.join("lsass.exe"),
            sys32.join("svchost.exe"),
            sys32.join("winlogon.exe"),
            sys32.join("services.exe"),
            sys32.join("csrss.exe"),
            sys32.join("smss.exe"),
            sys32.join("wininit.exe"),
            sys32.join("userinit.exe"),
            sys32.join("cmd.exe"),
            sys32.join(r"WindowsPowerShell\v1.0\powershell.exe"),
            system_root().join("explorer.exe"),
        ])
    }

    fn user_writable_dirs(&self) -> Vec<PathBuf> {
        let drive = system_drive();
        let mut v = vec![
            env::temp_dir(),
            system_root().join("Temp"),
            drive.join(r"Users\Public"),
            drive.join("$Recycle.Bin"),
            // ProgramData is deliberately not listed: its root is user-writable,
            // but vendor subfolders usually are not. The process check rates it
            // separately (weaker signal) until ACLs are evaluated.
        ];
        for (_, home) in user_profiles() {
            v.push(home.join(r"AppData\Local\Temp"));
            v.push(home.join("Downloads"));
        }
        v
    }

    fn file_signature(&self, path: &Path) -> Option<FileSignature> {
        trust::verify_file(path)
    }
}
