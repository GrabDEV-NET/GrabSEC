//! Process enumeration, existence probing and memory-region queries.

use std::collections::HashSet;
use std::io;
use std::mem;
use std::path::PathBuf;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, MODULEENTRY32W, Module32FirstW, Module32NextW, PROCESSENTRY32W, Process32FirstW,
    Process32NextW, TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Memory::{MEM_COMMIT, MEMORY_BASIC_INFORMATION, VirtualQueryEx};
use windows_sys::Win32::System::Threading::{
    GetExitCodeProcess, OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_VM_READ, QueryFullProcessImageNameW,
};

use crate::parsers_windows::is_executable;

/// Exit code reported for a process that is still running.
const STILL_ACTIVE: u32 = 259;

/// Owned kernel handle, closed on drop.
pub(crate) struct Handle(pub(crate) HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: we own the handle and close it exactly once.
            unsafe { CloseHandle(self.0) };
        }
    }
}

/// One entry of the ToolHelp process snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawProcess {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
}

/// Processes as reported by the ToolHelp snapshot (the "API view").
pub fn snapshot() -> io::Result<Vec<RawProcess>> {
    // SAFETY: plain API call; the result is checked.
    let h = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let h = Handle(h);
    // SAFETY: PROCESSENTRY32W is plain data; zeroed is valid, dwSize set below.
    let mut e: PROCESSENTRY32W = unsafe { mem::zeroed() };
    e.dwSize = mem::size_of::<PROCESSENTRY32W>() as u32;
    let mut out = Vec::new();
    // SAFETY: valid snapshot handle and initialised entry struct.
    let mut ok = unsafe { Process32FirstW(h.0, &mut e) };
    while ok != 0 {
        let len = e.szExeFile.iter().position(|c| *c == 0).unwrap_or(e.szExeFile.len());
        out.push(RawProcess {
            pid: e.th32ProcessID,
            ppid: e.th32ParentProcessID,
            name: String::from_utf16_lossy(&e.szExeFile[..len]),
        });
        // SAFETY: as above.
        ok = unsafe { Process32NextW(h.0, &mut e) };
    }
    Ok(out)
}

/// File names of the modules (DLLs) loaded in a process, lower-case.
/// Needs query/read access to the process; fails for protected processes.
pub fn module_names(pid: u32) -> io::Result<Vec<String>> {
    // SAFETY: plain API call; the result is checked.
    let h = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) };
    if h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let h = Handle(h);
    // SAFETY: MODULEENTRY32W is plain data; zeroed is valid, dwSize set below.
    let mut e: MODULEENTRY32W = unsafe { mem::zeroed() };
    e.dwSize = mem::size_of::<MODULEENTRY32W>() as u32;
    let mut out = Vec::new();
    // SAFETY: valid snapshot handle and initialised entry struct.
    let mut ok = unsafe { Module32FirstW(h.0, &mut e) };
    while ok != 0 {
        let len = e.szModule.iter().position(|c| *c == 0).unwrap_or(e.szModule.len());
        out.push(String::from_utf16_lossy(&e.szModule[..len]).to_ascii_lowercase());
        // SAFETY: as above.
        ok = unsafe { Module32NextW(h.0, &mut e) };
    }
    Ok(out)
}

/// PIDs of the current snapshot.
pub fn snapshot_pids() -> io::Result<HashSet<u32>> {
    Ok(snapshot()?.into_iter().map(|p| p.pid).collect())
}

fn open(pid: u32, access: u32) -> io::Result<Handle> {
    // SAFETY: plain API call; the result is checked.
    let h = unsafe { OpenProcess(access, 0, pid) };
    if h.is_null() { Err(io::Error::last_os_error()) } else { Ok(Handle(h)) }
}

/// Full Win32 path of the process image.
pub fn exe_path(pid: u32) -> io::Result<PathBuf> {
    let h = open(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
    let mut buf = vec![0u16; 32768];
    let mut len = buf.len() as u32;
    // SAFETY: valid process handle, buffer valid for `len` UTF-16 units.
    let ok = unsafe { QueryFullProcessImageNameW(h.0, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(PathBuf::from(String::from_utf16_lossy(&buf[..len as usize])))
}

/// Does a running process with this PID exist, judged by opening it
/// directly (independent of the process list)?
///
/// * `Some(true)`  – opened and still running, or access denied (the object
///   exists but is protected),
/// * `Some(false)` – no such process, or the process object only survives
///   because someone holds a handle to an already terminated process,
/// * `None`        – unexpected error, unknown.
pub fn process_exists_by_open(pid: u32) -> Option<bool> {
    match probe_process(pid) {
        Probe::Running | Probe::AccessDenied => Some(true),
        Probe::NotFound | Probe::Exited => Some(false),
        Probe::Unknown => None,
    }
}

/// Result of a direct PID lookup via `OpenProcess`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    /// Opened and `GetExitCodeProcess` reports STILL_ACTIVE.
    Running,
    /// Opened, but the process has already exited (object kept alive by a handle).
    Exited,
    /// The PID exists but cannot be opened (protected process or another
    /// user's process). Whether it is still running is unknown.
    AccessDenied,
    /// No process with this PID.
    NotFound,
    Unknown,
}

pub fn probe_process(pid: u32) -> Probe {
    match open(pid, PROCESS_QUERY_LIMITED_INFORMATION) {
        Ok(h) => {
            let mut code = 0u32;
            // SAFETY: valid handle opened with query rights.
            let ok = unsafe { GetExitCodeProcess(h.0, &mut code) };
            match (ok != 0, code == STILL_ACTIVE) {
                (false, _) => Probe::Unknown,
                (true, true) => Probe::Running,
                (true, false) => Probe::Exited,
            }
        }
        Err(_) => {
            // SAFETY: reads the thread-local last error set by OpenProcess.
            match unsafe { GetLastError() } {
                ERROR_ACCESS_DENIED => Probe::AccessDenied,
                ERROR_INVALID_PARAMETER => Probe::NotFound,
                _ => Probe::Unknown,
            }
        }
    }
}

/// Memory type of a region.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegionKind {
    Private,
    Image,
    Mapped,
    Other(u32),
}

/// A committed, executable memory region of a process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Region {
    pub base: usize,
    pub size: usize,
    /// `PAGE_*` protection of the region.
    pub protect: u32,
    pub kind: RegionKind,
}

const MEM_PRIVATE: u32 = 0x20000;
const MEM_MAPPED: u32 = 0x40000;
const MEM_IMAGE: u32 = 0x1000000;

/// Committed executable regions of a process (read-only query via
/// `VirtualQueryEx`; process memory is never written).
pub fn private_exec_regions(pid: u32) -> io::Result<Vec<Region>> {
    let h = open(pid, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ)?;
    let mut out = Vec::new();
    let mut addr: usize = 0;
    // Hard stop to avoid pathological loops on odd address spaces.
    for _ in 0..1_000_000 {
        // SAFETY: MEMORY_BASIC_INFORMATION is plain data.
        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { mem::zeroed() };
        // SAFETY: valid process handle; output buffer of the declared size.
        let n = unsafe { VirtualQueryEx(h.0, addr as *const _, &mut mbi, mem::size_of::<MEMORY_BASIC_INFORMATION>()) };
        if n == 0 {
            break; // end of the address space (or error)
        }
        let base = mbi.BaseAddress as usize;
        let size = mbi.RegionSize;
        if mbi.State == MEM_COMMIT && is_executable(mbi.Protect) {
            let kind = match mbi.Type {
                MEM_PRIVATE => RegionKind::Private,
                MEM_IMAGE => RegionKind::Image,
                MEM_MAPPED => RegionKind::Mapped,
                other => RegionKind::Other(other),
            };
            out.push(Region { base, size, protect: mbi.Protect, kind });
        }
        match base.checked_add(size) {
            Some(next) if next > addr && size > 0 => addr = next,
            _ => break,
        }
    }
    Ok(out)
}
