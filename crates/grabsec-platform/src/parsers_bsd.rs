//! Pure parsers for BSD tool output (`ps`, `sockstat`, `rc.conf`).
//! cfg-independent so they are unit-tested on every CI platform.

use grabsec_core::platform::{ProcessInfo, SocketInfo, SocketProto, SocketState};

/// Parse `ps -axo pid=,ppid=,uid=,comm=` output.
pub fn parse_ps(text: &str) -> Vec<ProcessInfo> {
    text.lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let pid = it.next()?.parse().ok()?;
            let ppid = it.next()?.parse().ok();
            let uid = it.next()?.parse().ok();
            let name = it.collect::<Vec<_>>().join(" ");
            Some(ProcessInfo { pid, ppid, uid, name, ..Default::default() })
        })
        .collect()
}

/// Parse FreeBSD `sockstat -46 -q` output:
/// `USER COMMAND PID FD PROTO LOCAL FOREIGN [STATE]`.
pub fn parse_sockstat(text: &str) -> Vec<SocketInfo> {
    text.lines()
        .filter_map(|l| {
            let c: Vec<&str> = l.split_whitespace().collect();
            if c.len() < 7 {
                return None;
            }
            let proto = if c[4].starts_with("tcp") {
                SocketProto::Tcp
            } else if c[4].starts_with("udp") {
                SocketProto::Udp
            } else {
                return None;
            };
            let local = parse_bsd_addr(c[5]);
            let remote = parse_bsd_addr(c[6]);
            let state = match proto {
                SocketProto::Tcp => match c.get(7).copied() {
                    Some("LISTEN") => SocketState::Listen,
                    Some("ESTABLISHED") => SocketState::Established,
                    Some(o) => SocketState::Other(o.to_ascii_lowercase()),
                    // without a state column: listening if foreign is *:*
                    None if c[6] == "*:*" => SocketState::Listen,
                    None => SocketState::Established,
                },
                _ => SocketState::Stateless,
            };
            Some(SocketInfo {
                proto,
                local,
                remote,
                state,
                pid: c[2].parse().ok(),
                process_name: Some(c[1].to_string()),
                inode: None,
            })
        })
        .collect()
}

/// `1.2.3.4:22`, `*:22`, `[::1]:22`, `::1:22` (sockstat prints v6 unbracketed).
fn parse_bsd_addr(s: &str) -> Option<std::net::SocketAddr> {
    let (host, port) = s.rsplit_once(':')?;
    let port: u16 = port.parse().ok()?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let ip: std::net::IpAddr = if host == "*" { std::net::Ipv4Addr::UNSPECIFIED.into() } else { host.parse().ok()? };
    Some(std::net::SocketAddr::new(ip, port))
}

/// `name_enable="YES"` services and `*_flags` from rc.conf-style files.
pub fn parse_rc_conf(text: &str) -> Vec<(String, String)> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| {
            let (k, v) = l.split_once('=')?;
            let v = v.trim().trim_matches('"').trim_matches('\'');
            Some((k.trim().to_string(), v.to_string()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sockstat_lines() {
        let t = "root     sshd       812   4  tcp4   *:22                  *:*\n\
                 www      nginx      900   6  tcp6   ::1:8080              *:*                  LISTEN\n\
                 bob      ssh        1234  3  tcp4   10.0.0.2:50000        10.0.0.9:22          ESTABLISHED\n\
                 root     syslogd    500   7  udp4   *:514                 *:*\n";
        let s = parse_sockstat(t);
        assert_eq!(s.len(), 4);
        assert_eq!(s[0].state, SocketState::Listen);
        assert_eq!(s[0].local.unwrap().port(), 22);
        assert_eq!(s[1].local.unwrap(), "[::1]:8080".parse().unwrap());
        assert_eq!(s[2].state, SocketState::Established);
        assert_eq!(s[3].proto, SocketProto::Udp);
        assert_eq!(s[0].pid, Some(812));
    }

    #[test]
    fn ps_and_rc_conf() {
        let p = parse_ps("    1     0     0 init\n  812     1     0 sshd\n");
        assert_eq!(p[1].pid, 812);
        assert_eq!(p[1].name, "sshd");
        let rc = parse_rc_conf("sshd_enable=\"YES\"\n# x\npf_enable='NO'\n");
        assert_eq!(rc, vec![("sshd_enable".into(), "YES".into()), ("pf_enable".into(), "NO".into())]);
    }
}
