//! TCP/UDP endpoint tables via the IP Helper API.

use std::io;
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

use grabsec_core::platform::SocketInfo;

use crate::parsers_windows::{IpTable, parse_ip_table};

fn fetch(table: IpTable) -> io::Result<Vec<SocketInfo>> {
    let af = match table {
        IpTable::Tcp4 | IpTable::Udp4 => AF_INET,
        IpTable::Tcp6 | IpTable::Udp6 => AF_INET6,
    } as u32;
    let call = |buf: *mut core::ffi::c_void, size: &mut u32| -> u32 {
        match table {
            // SAFETY: `buf` is null (size query) or valid for `*size` bytes.
            IpTable::Tcp4 | IpTable::Tcp6 => unsafe {
                GetExtendedTcpTable(buf, size, 0, af, TCP_TABLE_OWNER_PID_ALL, 0)
            },
            // SAFETY: as above.
            IpTable::Udp4 | IpTable::Udp6 => unsafe { GetExtendedUdpTable(buf, size, 0, af, UDP_TABLE_OWNER_PID, 0) },
        }
    };
    let mut size = 0u32;
    let rc = call(ptr::null_mut(), &mut size);
    if rc != ERROR_INSUFFICIENT_BUFFER && rc != NO_ERROR {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    // The table can grow between calls; retry with the reported size.
    for _ in 0..5 {
        // u32 storage guarantees DWORD alignment of the buffer.
        let mut buf = vec![0u32; (size as usize).div_ceil(4) + 64];
        let mut len = (buf.len() * 4) as u32;
        let rc = call(buf.as_mut_ptr().cast(), &mut len);
        if rc == NO_ERROR {
            let bytes: Vec<u8> = buf.iter().flat_map(|d| d.to_ne_bytes()).collect();
            return Ok(parse_ip_table(&bytes[..(len as usize).min(bytes.len())], table));
        }
        if rc != ERROR_INSUFFICIENT_BUFFER {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        size = len;
    }
    Err(io::Error::other("endpoint table kept growing"))
}

/// All TCP and UDP endpoints (IPv4 and IPv6) with owning PIDs. Errors of
/// individual tables are returned as warnings.
pub fn sockets() -> (Vec<SocketInfo>, Vec<String>) {
    let mut items = Vec::new();
    let mut warnings = Vec::new();
    for t in [IpTable::Tcp4, IpTable::Tcp6, IpTable::Udp4, IpTable::Udp6] {
        match fetch(t) {
            Ok(v) => items.extend(v),
            Err(e) => warnings.push(format!("{t:?} table: {e}")),
        }
    }
    (items, warnings)
}
