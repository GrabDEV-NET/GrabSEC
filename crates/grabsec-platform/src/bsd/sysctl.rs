//! FreeBSD process enumeration through sysctl (no procfs needed).

use std::io;

use grabsec_core::platform::{Collected, ProcessInfo};

use crate::unix;

fn c_name(raw: &[libc::c_char]) -> String {
    let bytes: Vec<u8> = raw.iter().take_while(|c| **c != 0).map(|c| *c as u8).collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

fn sysctl_procs(mib: &[libc::c_int]) -> io::Result<Vec<libc::kinfo_proc>> {
    let mut len: libc::size_t = 0;
    // SAFETY: size query with null buffer, valid mib pointer/length.
    let rc =
        unsafe { libc::sysctl(mib.as_ptr(), mib.len() as u32, std::ptr::null_mut(), &mut len, std::ptr::null(), 0) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let sz = std::mem::size_of::<libc::kinfo_proc>();
    let cap = len / sz + 16; // slack for processes started in between
    let mut buf: Vec<libc::kinfo_proc> = Vec::with_capacity(cap);
    let mut bytes = cap * sz;
    // SAFETY: buffer has room for `bytes` bytes; the kernel writes at most that.
    let rc = unsafe {
        libc::sysctl(mib.as_ptr(), mib.len() as u32, buf.as_mut_ptr().cast(), &mut bytes, std::ptr::null(), 0)
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the kernel initialised `bytes / sz` complete records.
    unsafe { buf.set_len(bytes / sz) };
    Ok(buf)
}

/// All processes (one record per process, not per thread).
pub fn processes() -> io::Result<Collected<ProcessInfo>> {
    let mib = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_PROC, 0];
    let procs = sysctl_procs(&mib)?;
    let mut items: Vec<ProcessInfo> = procs
        .iter()
        .map(|k| ProcessInfo {
            pid: k.ki_pid as u32,
            ppid: Some(k.ki_ppid as u32),
            name: c_name(&k.ki_comm),
            uid: Some(k.ki_uid),
            exe: exe_path(k.ki_pid),
            ..Default::default()
        })
        .collect();
    let users: std::collections::HashMap<u32, String> = unix::accounts().into_iter().map(|a| (a.uid, a.name)).collect();
    for p in &mut items {
        p.user = p.uid.and_then(|u| users.get(&u).cloned());
    }
    Ok(Collected::complete(items))
}

/// Single PID lookup (`KERN_PROC_PID`) – independent of the list query,
/// used for cross-view comparisons.
pub fn pid_exists(pid: u32) -> bool {
    let mib = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_PID, pid as libc::c_int];
    matches!(sysctl_procs(&mib), Ok(v) if !v.is_empty())
}

/// Executable path via `kern.proc.pathname.<pid>`.
pub fn exe_path(pid: i32) -> Option<std::path::PathBuf> {
    let mib = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_PATHNAME, pid];
    let mut buf = vec![0u8; 1024];
    let mut len = buf.len();
    // SAFETY: valid buffer and length; mib is valid.
    let rc =
        unsafe { libc::sysctl(mib.as_ptr(), mib.len() as u32, buf.as_mut_ptr().cast(), &mut len, std::ptr::null(), 0) };
    if rc != 0 || len == 0 {
        return None;
    }
    buf.truncate(len.saturating_sub(1));
    Some(std::path::PathBuf::from(String::from_utf8_lossy(&buf).into_owned()))
}

/// `kern.securelevel`.
pub fn securelevel() -> Option<i32> {
    let mut v: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>();
    let name = c"kern.securelevel";
    // SAFETY: valid NUL-terminated name, output buffer of the right size.
    let rc = unsafe {
        libc::sysctlbyname(name.as_ptr(), (&mut v as *mut libc::c_int).cast(), &mut len, std::ptr::null(), 0)
    };
    (rc == 0).then_some(v)
}
