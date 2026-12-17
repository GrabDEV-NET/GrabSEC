//! Read-only eBPF introspection through `bpf(2)`, the same calls `bpftool
//! prog show` uses: enumerate program and link IDs, open them by ID and
//! query their info. Opening an ID yields a new file descriptor that is
//! closed again right away; nothing is attached, detached or modified.
//! Needs CAP_SYS_ADMIN (root); unprivileged calls fail with EPERM.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use crate::parsers_kernel::{helper_call_immediates, parse_fdinfo_prog_id};

const BPF_PROG_GET_NEXT_ID: libc::c_int = 11;
const BPF_PROG_GET_FD_BY_ID: libc::c_int = 13;
const BPF_OBJ_GET_INFO_BY_FD: libc::c_int = 15;
const BPF_LINK_GET_FD_BY_ID: libc::c_int = 30;
const BPF_LINK_GET_NEXT_ID: libc::c_int = 31;

/// Upper bound for translated program size we read (1 MiB).
const MAX_XLATED: usize = 1 << 20;

/// `start_id`/`prog_id`/`link_id`, `next_id`, `open_flags` of `union bpf_attr`.
#[repr(C)]
#[derive(Default)]
struct IdAttr {
    id: u32,
    next_id: u32,
    open_flags: u32,
    pad: u32,
}

/// `info` member of `union bpf_attr`.
#[repr(C)]
struct InfoAttr {
    bpf_fd: u32,
    info_len: u32,
    info: u64,
}

fn sys_bpf<T>(cmd: libc::c_int, attr: &mut T) -> io::Result<libc::c_long> {
    // SAFETY: `attr` is a valid, initialised attribute struct of the given
    // size; the kernel only reads it and writes back output fields.
    let r = unsafe { libc::syscall(libc::SYS_bpf, cmd, attr as *mut T, std::mem::size_of::<T>()) };
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r) }
}

fn next_ids(cmd: libc::c_int) -> io::Result<Vec<u32>> {
    let mut ids = Vec::new();
    let mut cur = 0;
    loop {
        let mut a = IdAttr { id: cur, ..Default::default() };
        match sys_bpf(cmd, &mut a) {
            Ok(_) => {
                cur = a.next_id;
                ids.push(cur);
            }
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return Ok(ids),
            Err(e) => return Err(e),
        }
        if ids.len() > 1_000_000 {
            return Ok(ids);
        }
    }
}

fn fd_by_id(cmd: libc::c_int, id: u32) -> io::Result<OwnedFd> {
    let mut a = IdAttr { id, ..Default::default() };
    let fd = sys_bpf(cmd, &mut a)?;
    // SAFETY: the kernel returned a fresh descriptor that we now own.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

fn info_by_fd(fd: &OwnedFd, buf: &mut [u8]) -> io::Result<()> {
    let mut a = InfoAttr { bpf_fd: fd.as_raw_fd() as u32, info_len: buf.len() as u32, info: buf.as_mut_ptr() as u64 };
    sys_bpf(BPF_OBJ_GET_INFO_BY_FD, &mut a).map(|_| ())
}

fn u32_at(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap_or_default())
}

fn u64_at(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap_or_default())
}

/// A loaded eBPF program (subset of `struct bpf_prog_info`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BpfProgram {
    pub id: u32,
    pub prog_type: u32,
    pub name: String,
    /// Hex tag (hash of the instructions), as shown by bpftool.
    pub tag: String,
    /// Nanoseconds since boot.
    pub load_time_ns: u64,
    pub created_by_uid: u32,
    /// Helper call immediates of the translated program (empty if the
    /// kernel did not hand out the instructions).
    pub helper_calls: Vec<i32>,
    pub insns_available: bool,
}

/// IDs of all loaded programs as the kernel enumerates them.
pub fn program_ids() -> io::Result<Vec<u32>> {
    next_ids(BPF_PROG_GET_NEXT_ID)
}

/// Info of one program; `Ok(None)` if it vanished meanwhile.
pub fn program(id: u32) -> io::Result<Option<BpfProgram>> {
    let fd = match fd_by_id(BPF_PROG_GET_FD_BY_ID, id) {
        Ok(fd) => fd,
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return Ok(None),
        Err(e) => return Err(e),
    };
    // bpf_prog_info is 232 bytes today; the kernel accepts a larger,
    // zero-filled buffer and fills what it knows.
    let mut buf = vec![0u8; 256];
    info_by_fd(&fd, &mut buf)?;
    let name_raw = &buf[64..80];
    let name = String::from_utf8_lossy(&name_raw[..name_raw.iter().position(|b| *b == 0).unwrap_or(16)]).into_owned();
    let mut prog = BpfProgram {
        id: u32_at(&buf, 4),
        prog_type: u32_at(&buf, 0),
        name,
        tag: buf[8..16].iter().map(|b| format!("{b:02x}")).collect(),
        load_time_ns: u64_at(&buf, 40),
        created_by_uid: u32_at(&buf, 48),
        helper_calls: Vec::new(),
        insns_available: false,
    };
    let xlated_len = u32_at(&buf, 20) as usize;
    if xlated_len > 0 && xlated_len <= MAX_XLATED {
        let mut insns = vec![0u8; xlated_len];
        let mut buf2 = vec![0u8; 256];
        buf2[20..24].copy_from_slice(&(xlated_len as u32).to_le_bytes());
        buf2[32..40].copy_from_slice(&(insns.as_mut_ptr() as u64).to_le_bytes());
        if info_by_fd(&fd, &mut buf2).is_ok() {
            let got = (u32_at(&buf2, 20) as usize).min(xlated_len);
            prog.helper_calls = helper_call_immediates(&insns[..got]);
            prog.insns_available = got > 0;
        }
    }
    Ok(Some(prog))
}

/// Program IDs referenced by BPF links (kprobe, tracing, XDP, … attachments).
/// Kernels before 5.8 have no link IDs; that yields an empty list.
pub fn link_program_ids() -> io::Result<Vec<u32>> {
    let ids = match next_ids(BPF_LINK_GET_NEXT_ID) {
        Ok(ids) => ids,
        Err(e) if e.raw_os_error() == Some(libc::EINVAL) => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut progs = Vec::new();
    for id in ids {
        let Ok(fd) = fd_by_id(BPF_LINK_GET_FD_BY_ID, id) else { continue };
        let mut buf = vec![0u8; 256];
        if info_by_fd(&fd, &mut buf).is_ok() {
            progs.push(u32_at(&buf, 8));
        }
    }
    Ok(progs)
}

/// Processes holding a BPF program or link fd, by program ID, read from
/// `/proc/<pid>/fdinfo`. Returns the map and the number of processes whose
/// descriptors could not be read.
pub fn program_holders() -> (BTreeMap<u32, Vec<(u32, String)>>, usize) {
    let mut map: BTreeMap<u32, Vec<(u32, String)>> = BTreeMap::new();
    let mut denied = 0;
    let Ok(pids) = super::procfs::list_pids() else { return (map, 0) };
    for pid in pids {
        let Ok(fds) = fs::read_dir(format!("/proc/{pid}/fd")) else {
            denied += 1;
            continue;
        };
        let comm = fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default().trim().to_string();
        for fd in fds.flatten() {
            let Ok(target) = fs::read_link(fd.path()) else { continue };
            let t = target.to_string_lossy();
            if t != "anon_inode:bpf-prog" && t != "anon_inode:bpf_link" {
                continue;
            }
            let info = fs::read_to_string(format!("/proc/{pid}/fdinfo/{}", fd.file_name().to_string_lossy()));
            if let Some(prog) = info.ok().as_deref().and_then(parse_fdinfo_prog_id) {
                let holders = map.entry(prog).or_default();
                if !holders.iter().any(|(p, _)| *p == pid) {
                    holders.push((pid, comm.clone()));
                }
            }
        }
    }
    (map, denied)
}
