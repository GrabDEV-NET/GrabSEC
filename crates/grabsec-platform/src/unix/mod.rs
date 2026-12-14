//! Helpers shared by all Unix-like platforms (Linux, BSD, macOS).

pub mod persist;

use std::ffi::CStr;
use std::fs;
use std::path::PathBuf;

use grabsec_core::platform::{PrivilegeInfo, PrivilegeLevel};

use crate::parsers::{PasswdEntry, parse_passwd};

pub fn euid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

pub fn hostname() -> String {
    let mut buf = [0u8; 256];
    // SAFETY: buffer pointer and length are valid; gethostname NUL-terminates
    // on success when the name fits (we reserve the last byte).
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len() - 1) };
    if rc != 0 {
        return "unknown".into();
    }
    CStr::from_bytes_until_nul(&buf).map(|c| c.to_string_lossy().into_owned()).unwrap_or_else(|_| "unknown".into())
}

/// `uname -sr`.
pub fn kernel_release() -> Option<String> {
    // SAFETY: utsname is plain old data; zeroed is a valid initial state and
    // uname fills it on success.
    let mut u: libc::utsname = unsafe { std::mem::zeroed() };
    // SAFETY: valid pointer to a utsname struct.
    if unsafe { libc::uname(&mut u) } != 0 {
        return None;
    }
    let field = |f: &[libc::c_char]| {
        // SAFETY: uname NUL-terminates every field.
        unsafe { CStr::from_ptr(f.as_ptr()) }.to_string_lossy().into_owned()
    };
    Some(format!("{} {}", field(&u.sysname), field(&u.release)))
}

/// Accounts from /etc/passwd (read directly: works in static binaries
/// without NSS and cannot be fooled by a hooked libc).
pub fn accounts() -> Vec<PasswdEntry> {
    fs::read_to_string("/etc/passwd").map(|t| parse_passwd(&t)).unwrap_or_default()
}

pub fn user_name(uid: u32) -> Option<String> {
    accounts().into_iter().find(|a| a.uid == uid).map(|a| a.name)
}

/// Home directories of root and of regular (login) users that exist.
pub fn home_dirs() -> Vec<(String, PathBuf)> {
    let mut v: Vec<(String, PathBuf)> = accounts()
        .into_iter()
        .filter(|a| a.uid == 0 || a.uid >= 1000)
        .filter(|a| !a.shell.ends_with("nologin") && !a.shell.ends_with("false"))
        .map(|a| (a.name, PathBuf::from(a.home)))
        .filter(|(_, h)| h.is_dir() && h != &PathBuf::from("/"))
        .collect();
    v.sort();
    v.dedup_by(|a, b| a.1 == b.1);
    v
}

pub fn privileges(extra_detail: Option<String>) -> PrivilegeInfo {
    let uid = euid();
    let user = user_name(uid).unwrap_or_else(|| format!("uid {uid}"));
    PrivilegeInfo {
        level: if uid == 0 { PrivilegeLevel::Elevated } else { PrivilegeLevel::Unprivileged },
        user,
        detail: extra_detail,
    }
}

/// Standard world-writable locations.
pub fn temp_dirs() -> Vec<PathBuf> {
    ["/tmp", "/var/tmp", "/dev/shm"].iter().map(PathBuf::from).filter(|p| p.exists()).collect()
}
