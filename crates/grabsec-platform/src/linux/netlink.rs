//! Socket enumeration through the netlink `sock_diag` interface.
//!
//! This is a second, independent view of the kernel's socket tables. Many
//! Linux rootkits hide ports by hooking the `/proc/net/*` seq_file show
//! functions (`tcp4_seq_show` …) but leave netlink untouched, so comparing
//! both views reveals hidden listeners. Unprivileged access is allowed.
//!
//! The request/response structures are encoded by hand (fixed offsets from
//! `<linux/inet_diag.h>`) to avoid unsafe struct transmutes.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use grabsec_core::platform::{SocketProto, SocketState};

use crate::parsers::tcp_state;

const NETLINK_SOCK_DIAG: i32 = 4;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_DUMP: u16 = 0x300;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLMSG_HDRLEN: usize = 16;
const INET_DIAG_MSG_LEN: usize = 72;

/// A socket as seen through sock_diag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagSocket {
    pub proto: SocketProto,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub state: SocketState,
    pub uid: u32,
    pub inode: u64,
}

struct Fd(i32);

impl Drop for Fd {
    fn drop(&mut self) {
        // SAFETY: we own the descriptor and close it exactly once.
        unsafe { libc::close(self.0) };
    }
}

/// Build an `nlmsghdr` + `inet_diag_req_v2` dump request.
fn build_request(family: u8, protocol: u8, seq: u32) -> Vec<u8> {
    let total = NLMSG_HDRLEN + 56;
    let mut b = Vec::with_capacity(total);
    b.extend_from_slice(&(total as u32).to_ne_bytes()); // nlmsg_len
    b.extend_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes()); // nlmsg_type
    b.extend_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes()); // nlmsg_flags
    b.extend_from_slice(&seq.to_ne_bytes()); // nlmsg_seq
    b.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid
    // inet_diag_req_v2
    b.push(family); // sdiag_family
    b.push(protocol); // sdiag_protocol
    b.push(0); // idiag_ext
    b.push(0); // pad
    b.extend_from_slice(&u32::MAX.to_ne_bytes()); // idiag_states: all
    b.extend_from_slice(&[0u8; 48]); // inet_diag_sockid (wildcard)
    debug_assert_eq!(b.len(), total);
    b
}

/// Parse one `inet_diag_msg` payload.
fn parse_diag_msg(p: &[u8], proto: SocketProto) -> Option<DiagSocket> {
    if p.len() < INET_DIAG_MSG_LEN {
        return None;
    }
    let family = p[0];
    let state = p[1];
    let sport = u16::from_be_bytes([p[4], p[5]]);
    let dport = u16::from_be_bytes([p[6], p[7]]);
    let ip = |off: usize| -> Option<IpAddr> {
        match family as i32 {
            libc::AF_INET => Some(IpAddr::V4(Ipv4Addr::new(p[off], p[off + 1], p[off + 2], p[off + 3]))),
            libc::AF_INET6 => {
                let mut a = [0u8; 16];
                a.copy_from_slice(&p[off..off + 16]);
                Some(IpAddr::V6(Ipv6Addr::from(a)))
            }
            _ => None,
        }
    };
    let rd_u32 = |off: usize| u32::from_ne_bytes([p[off], p[off + 1], p[off + 2], p[off + 3]]);
    Some(DiagSocket {
        proto,
        local: SocketAddr::new(ip(8)?, sport),
        remote: SocketAddr::new(ip(24)?, dport),
        state: tcp_state(proto, state),
        uid: rd_u32(64),
        inode: rd_u32(68) as u64,
    })
}

/// Walk all netlink messages in a datagram. Returns `Ok(true)` when the dump
/// is finished.
fn parse_datagram(buf: &[u8], proto: SocketProto, out: &mut Vec<DiagSocket>) -> io::Result<bool> {
    let mut off = 0;
    while off + NLMSG_HDRLEN <= buf.len() {
        let len = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
        let ty = u16::from_ne_bytes(buf[off + 4..off + 6].try_into().unwrap());
        if len < NLMSG_HDRLEN || off + len > buf.len() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "truncated netlink message"));
        }
        match ty {
            NLMSG_DONE => return Ok(true),
            NLMSG_ERROR => {
                let errno = i32::from_ne_bytes(buf[off + 16..off + 20].try_into().unwrap_or([0; 4]));
                return Err(io::Error::from_raw_os_error(-errno));
            }
            SOCK_DIAG_BY_FAMILY => {
                if let Some(s) = parse_diag_msg(&buf[off + NLMSG_HDRLEN..off + len], proto) {
                    out.push(s);
                }
            }
            _ => {}
        }
        off += (len + 3) & !3; // NLMSG_ALIGN
    }
    Ok(false)
}

fn dump(family: u8, protocol: u8, proto: SocketProto) -> io::Result<Vec<DiagSocket>> {
    // SAFETY: plain socket(2) call; the result is checked.
    let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, NETLINK_SOCK_DIAG) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = Fd(fd);
    let req = build_request(family, protocol, 1);
    // SAFETY: sockaddr_nl is POD; zeroed + nl_family is the kernel address.
    let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    // SAFETY: valid buffer/len and a valid sockaddr_nl of the given size.
    let rc = unsafe {
        libc::sendto(
            fd.0,
            req.as_ptr().cast(),
            req.len(),
            0,
            (&sa as *const libc::sockaddr_nl).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut out = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        // SAFETY: buf is valid for buf.len() bytes.
        let n = unsafe { libc::recv(fd.0, buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        if n == 0 || parse_datagram(&buf[..n as usize], proto, &mut out)? {
            break;
        }
    }
    Ok(out)
}

/// All TCP and UDP sockets (IPv4 + IPv6) as reported by sock_diag.
pub fn inet_sockets() -> io::Result<Vec<DiagSocket>> {
    let mut v = Vec::new();
    for family in [libc::AF_INET as u8, libc::AF_INET6 as u8] {
        v.extend(dump(family, libc::IPPROTO_TCP as u8, SocketProto::Tcp)?);
        v.extend(dump(family, libc::IPPROTO_UDP as u8, SocketProto::Udp)?);
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_layout() {
        let r = build_request(libc::AF_INET as u8, libc::IPPROTO_TCP as u8, 7);
        assert_eq!(r.len(), 72);
        assert_eq!(u32::from_ne_bytes(r[0..4].try_into().unwrap()), 72);
        assert_eq!(u16::from_ne_bytes(r[4..6].try_into().unwrap()), 20);
        assert_eq!(r[16], libc::AF_INET as u8);
        assert_eq!(r[17], 6);
    }

    #[test]
    fn parses_synthetic_message() {
        let mut msg = vec![0u8; NLMSG_HDRLEN + INET_DIAG_MSG_LEN];
        let len = msg.len() as u32;
        msg[0..4].copy_from_slice(&len.to_ne_bytes());
        msg[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        let p = &mut msg[NLMSG_HDRLEN..];
        p[0] = libc::AF_INET as u8;
        p[1] = 0x0A; // LISTEN
        p[4..6].copy_from_slice(&4444u16.to_be_bytes());
        p[8..12].copy_from_slice(&[0, 0, 0, 0]);
        p[64..68].copy_from_slice(&1000u32.to_ne_bytes());
        p[68..72].copy_from_slice(&987654u32.to_ne_bytes());
        let mut done = vec![0u8; NLMSG_HDRLEN];
        done[0..4].copy_from_slice(&(NLMSG_HDRLEN as u32).to_ne_bytes());
        done[4..6].copy_from_slice(&NLMSG_DONE.to_ne_bytes());
        msg.extend(done);

        let mut out = Vec::new();
        assert!(parse_datagram(&msg, SocketProto::Tcp, &mut out).unwrap());
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].local, "0.0.0.0:4444".parse().unwrap());
        assert_eq!(out[0].state, SocketState::Listen);
        assert_eq!(out[0].uid, 1000);
        assert_eq!(out[0].inode, 987654);
    }

    #[test]
    fn live_dump_matches_proc() {
        // The live kernel must answer; at least the call must not fail.
        let v = inet_sockets().expect("sock_diag dump");
        // every listening TCP socket in /proc/net/tcp must also be in netlink
        let procv = crate::linux::procfs::read_net_table(std::path::Path::new("/proc/net/tcp"), SocketProto::Tcp)
            .unwrap_or_default();
        for s in procv.iter().filter(|s| s.state == SocketState::Listen) {
            assert!(v.iter().any(|d| Some(d.inode) == s.inode), "listener {:?} missing in netlink", s.local);
        }
    }
}
