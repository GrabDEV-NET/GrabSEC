//! Process and socket enumeration via /proc.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use grabsec_core::platform::{Collected, ProcessInfo, SocketInfo, SocketProto, SocketState};

use crate::parsers::{
    MapsEntry, ProcStatus, parse_maps_line, parse_proc_net_line, parse_proc_net_packet, parse_proc_status, tcp_state,
};
use crate::unix;

pub fn status(pid: u32) -> Option<ProcStatus> {
    fs::read_to_string(format!("/proc/{pid}/status")).ok().map(|t| parse_proc_status(&t))
}

/// PIDs as returned by reading the /proc directory (the "listing view").
pub fn list_pids() -> io::Result<HashSet<u32>> {
    Ok(fs::read_dir("/proc")?.filter_map(Result::ok).filter_map(|e| e.file_name().to_str()?.parse().ok()).collect())
}

/// Does a process with this PID exist? Uses a direct path lookup, which does
/// not go through directory enumeration (getdents) and therefore still works
/// if a rootkit filters the /proc listing. Threads also resolve here – use
/// [`is_thread_group_leader`] to filter them.
pub fn pid_exists(pid: u32) -> bool {
    fs::symlink_metadata(format!("/proc/{pid}")).is_ok()
}

/// True if `pid` is a process (thread group leader), not a thread id.
pub fn is_thread_group_leader(pid: u32) -> Option<bool> {
    status(pid).and_then(|s| s.tgid).map(|t| t == pid)
}

/// Last PID handed out by the kernel (5th field of /proc/loadavg).
pub fn last_pid() -> Option<u32> {
    fs::read_to_string("/proc/loadavg").ok()?.split_whitespace().nth(4)?.parse().ok()
}

pub fn pid_max() -> u32 {
    fs::read_to_string("/proc/sys/kernel/pid_max").ok().and_then(|s| s.trim().parse().ok()).unwrap_or(32768)
}

/// `/proc/<pid>/exe` target and whether it was deleted.
pub fn exe(pid: u32) -> io::Result<(PathBuf, bool)> {
    let p = fs::read_link(format!("/proc/{pid}/exe"))?;
    let s = p.to_string_lossy();
    if let Some(stripped) = s.strip_suffix(" (deleted)") { Ok((PathBuf::from(stripped), true)) } else { Ok((p, false)) }
}

pub fn cmdline(pid: u32) -> Option<String> {
    let raw = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    if raw.is_empty() {
        return None; // kernel threads have no cmdline
    }
    let parts: Vec<String> =
        raw.split(|b| *b == 0).filter(|s| !s.is_empty()).map(|s| String::from_utf8_lossy(s).into_owned()).collect();
    Some(parts.join(" "))
}

/// Raw environment of a process (needs same uid or root).
pub fn environ(pid: u32) -> io::Result<Vec<String>> {
    let raw = fs::read(format!("/proc/{pid}/environ"))?;
    Ok(raw.split(|b| *b == 0).filter(|s| !s.is_empty()).map(|s| String::from_utf8_lossy(s).into_owned()).collect())
}

pub fn maps(pid: u32) -> io::Result<Vec<MapsEntry>> {
    Ok(fs::read_to_string(format!("/proc/{pid}/maps"))?.lines().filter_map(parse_maps_line).collect())
}

/// True for kernel threads (no mm: empty cmdline and no exe link, ppid 2).
pub fn is_kernel_thread(pid: u32, st: &ProcStatus) -> bool {
    pid == 2 || st.ppid == Some(2) || (pid != 1 && st.ppid == Some(0))
}

pub fn process_info(pid: u32) -> Option<ProcessInfo> {
    let st = status(pid)?;
    let (exe, deleted) = match exe(pid) {
        Ok((p, d)) => (Some(p), d),
        Err(_) => (None, false),
    };
    Some(ProcessInfo {
        pid,
        ppid: st.ppid,
        name: st.name.clone(),
        exe,
        exe_deleted: deleted,
        cmdline: cmdline(pid),
        uid: st.uid,
        user: None,
    })
}

pub fn processes() -> Collected<ProcessInfo> {
    let pids = match list_pids() {
        Ok(p) => p,
        Err(e) => return Collected::partial(vec![], vec![format!("cannot read /proc: {e}")]),
    };
    let users: HashMap<u32, String> = unix::accounts().into_iter().map(|a| (a.uid, a.name)).collect();
    let me = unix::euid();
    let mut items = Vec::with_capacity(pids.len());
    let mut no_exe = 0usize;
    let mut sorted: Vec<u32> = pids.into_iter().collect();
    sorted.sort_unstable();
    for pid in sorted {
        let Some(mut p) = process_info(pid) else { continue };
        if p.exe.is_none() && p.cmdline.is_some() && p.uid != Some(me) && me != 0 {
            no_exe += 1;
        }
        p.user = p.uid.and_then(|u| users.get(&u).cloned());
        items.push(p);
    }
    if no_exe > 0 {
        Collected::partial(
            items,
            vec![format!("executable path of {no_exe} processes of other users not readable (needs root)")],
        )
    } else {
        Collected::complete(items)
    }
}

/// Map socket inode -> pid by scanning /proc/*/fd. Returns the map and the
/// number of processes whose fds could not be read.
pub fn socket_owners() -> (HashMap<u64, u32>, usize) {
    let mut map = HashMap::new();
    let mut denied = 0;
    let Ok(pids) = list_pids() else { return (map, 0) };
    for pid in pids {
        let rd = match fs::read_dir(format!("/proc/{pid}/fd")) {
            Ok(rd) => rd,
            Err(_) => {
                denied += 1;
                continue;
            }
        };
        for fd in rd.filter_map(Result::ok) {
            if let Ok(target) = fs::read_link(fd.path()) {
                let t = target.to_string_lossy();
                if let Some(inode) = t.strip_prefix("socket:[").and_then(|s| s.strip_suffix(']')) {
                    if let Ok(i) = inode.parse() {
                        map.insert(i, pid);
                    }
                }
            }
        }
    }
    (map, denied)
}

/// Parse one /proc/net table.
pub fn read_net_table(path: &Path, proto: SocketProto) -> io::Result<Vec<SocketInfo>> {
    let text = fs::read_to_string(path)?;
    Ok(text
        .lines()
        .skip(1)
        .filter_map(parse_proc_net_line)
        .map(|e| SocketInfo {
            proto,
            local: Some(e.local),
            remote: Some(e.remote),
            state: tcp_state(proto, e.state),
            pid: None,
            process_name: None,
            inode: Some(e.inode),
        })
        .collect())
}

pub fn sockets() -> Collected<SocketInfo> {
    let mut items = Vec::new();
    let mut warnings = Vec::new();
    let tables = [
        ("/proc/net/tcp", SocketProto::Tcp),
        ("/proc/net/tcp6", SocketProto::Tcp),
        ("/proc/net/udp", SocketProto::Udp),
        ("/proc/net/udp6", SocketProto::Udp),
        ("/proc/net/raw", SocketProto::Raw),
        ("/proc/net/raw6", SocketProto::Raw),
    ];
    for (path, proto) in tables {
        match read_net_table(Path::new(path), proto) {
            Ok(v) => items.extend(v),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => warnings.push(format!("{path}: {e}")),
        }
    }
    if let Ok(text) = fs::read_to_string("/proc/net/packet") {
        for inode in parse_proc_net_packet(&text) {
            items.push(SocketInfo {
                proto: SocketProto::Packet,
                local: None,
                remote: None,
                state: SocketState::Stateless,
                pid: None,
                process_name: None,
                inode: Some(inode),
            });
        }
    }

    let (owners, denied) = socket_owners();
    let mut names: HashMap<u32, String> = HashMap::new();
    let mut unowned = 0;
    for s in &mut items {
        if let Some(pid) = s.inode.and_then(|i| owners.get(&i)).copied() {
            s.pid = Some(pid);
            let name = names.entry(pid).or_insert_with(|| status(pid).map(|st| st.name).unwrap_or_default()).clone();
            s.process_name = Some(name).filter(|n| !n.is_empty());
        } else if s.inode != Some(0) {
            unowned += 1;
        }
    }
    if denied > 0 && unowned > 0 {
        warnings.push(format!(
            "{unowned} sockets could not be attributed to a process ({denied} processes' fds not readable; needs root)"
        ));
    }
    if warnings.is_empty() { Collected::complete(items) } else { Collected::partial(items, warnings) }
}
