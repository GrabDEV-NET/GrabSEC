//! `network`: listening ports and connections (dynamic).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::Arc;

use grabsec_core::module::ModuleError;
use grabsec_core::{
    AnalysisKind, Category, CheckModule, Finding, ModuleOutput, OsFamily, PrivilegeNeed, ScanContext, Severity,
    SocketInfo, SocketProto, SocketState,
};

use super::process::is_under;
use crate::resources::Resources;

pub struct Network {
    pub res: Arc<Resources>,
}

/// Processes that legitimately open packet/raw sockets on Linux.
const RAW_SOCKET_ALLOW: &[&str] = &[
    "dhclient",
    "dhcpcd",
    "NetworkManager",
    "systemd-network",
    "systemd-networkd",
    "wpa_supplicant",
    "tcpdump",
    "dumpcap",
    "wireshark",
    "tshark",
    "lldpd",
    "keepalived",
    "arping",
    "ping",
    "ping6",
    "avahi-daemon",
    "hostapd",
    "dnsmasq",
    "dhcpd",
    "udhcpc",
    "zebra",
    "bird",
    "ladvd",
    "suricata",
    "snort",
    "zeek",
    "iwd",
    "connmand",
    "cdpr",
    "nmap",
    "pppd",
    "openvpn",
    "wg",
    "charon",
    "radvd",
    "systemd-resolve",
    "kea-dhcp4",
];

/// Ports that worms and IoT botnets (Mirai, Bashlite, Gafgyt, miners)
/// probe when they spread: telnet, SSH, router/TR-064 and IoT services,
/// SMB, RDP, Redis, Docker, Hadoop YARN.
const WORM_PORTS: &[u16] =
    &[22, 23, 80, 81, 445, 2323, 2375, 3389, 5555, 6379, 7547, 8080, 8081, 8088, 37215, 52869, 60001];

/// Distinct remote hosts with a pending connection from one process before
/// it counts as scanning. A browser or package manager rarely has more than
/// a handful of connections in SYN-SENT at the same moment.
const SCAN_MIN_TARGETS: usize = 10;

/// TCP connection attempt that has not been answered yet.
fn is_syn_sent(s: &SocketInfo) -> bool {
    s.proto == SocketProto::Tcp && matches!(&s.state, SocketState::Other(o) if o == "syn-sent" || o == "syn_sent")
}

/// One process that has pending connection attempts to many hosts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanSuspect {
    pub pid: Option<u32>,
    pub process_name: Option<String>,
    pub targets: BTreeSet<IpAddr>,
    /// Attempts per remote port.
    pub ports: BTreeMap<u16, usize>,
}

impl ScanSuspect {
    /// Share of attempts that go to typical worm ports.
    pub fn worm_port_share(&self) -> f64 {
        let total: usize = self.ports.values().sum();
        let worm: usize = self.ports.iter().filter(|(p, _)| WORM_PORTS.contains(p)).map(|(_, n)| n).sum();
        if total == 0 { 0.0 } else { worm as f64 / total as f64 }
    }

    pub fn severity(&self) -> Severity {
        if self.targets.len() >= 3 * SCAN_MIN_TARGETS || self.worm_port_share() >= 0.8 {
            Severity::High
        } else {
            Severity::Medium
        }
    }
}

/// Group pending outbound attempts (SYN-SENT) per process and return the
/// processes that try to reach many different hosts at once: network
/// scanning as done by worms and botnets that spread. Loopback targets are
/// ignored. Attempts without a known owner are grouped together.
pub fn outbound_scanners(socks: &[SocketInfo]) -> Vec<ScanSuspect> {
    let mut by_owner: BTreeMap<Option<u32>, ScanSuspect> = BTreeMap::new();
    for s in socks.iter().filter(|s| is_syn_sent(s)) {
        let Some(r) = s.remote else { continue };
        if r.ip().is_loopback() || r.ip().is_unspecified() {
            continue;
        }
        let e = by_owner.entry(s.pid).or_insert_with(|| ScanSuspect {
            pid: s.pid,
            process_name: s.process_name.clone(),
            targets: BTreeSet::new(),
            ports: BTreeMap::new(),
        });
        e.targets.insert(r.ip());
        *e.ports.entry(r.port()).or_default() += 1;
    }
    by_owner.into_values().filter(|s| s.targets.len() >= SCAN_MIN_TARGETS).collect()
}

fn sock_desc(s: &SocketInfo) -> String {
    let proto = format!("{:?}", s.proto).to_lowercase();
    match (s.local, s.remote) {
        (Some(l), Some(r)) if !r.ip().is_unspecified() => format!("{proto} {l} -> {r}"),
        (Some(l), _) => format!("{proto} {l}"),
        _ => proto,
    }
}

impl CheckModule for Network {
    fn id(&self) -> &'static str {
        "network"
    }
    fn description(&self) -> &'static str {
        "Listening ports, connections to suspicious ports/IOC addresses, raw/packet sockets, listeners of processes in temp dirs"
    }
    fn category(&self) -> Category {
        Category::Network
    }
    fn analysis(&self) -> AnalysisKind {
        AnalysisKind::Dynamic
    }
    fn privilege_need(&self) -> PrivilegeNeed {
        PrivilegeNeed::Recommended
    }

    fn run(&self, ctx: &ScanContext<'_>) -> Result<ModuleOutput, ModuleError> {
        let mut out = ModuleOutput::new();
        let socks = ctx.platform.sockets()?;
        out.absorb_warnings(socks.complete, &socks.warnings);
        let family = ctx.platform.host_info().os_family;

        // pid -> exe, for "listener owned by temp-dir binary"
        let procs = ctx.platform.processes().map(|c| c.items).unwrap_or_default();
        let exe_of: HashMap<u32, String> =
            procs.iter().filter_map(|p| Some((p.pid, p.exe.as_ref()?.display().to_string()))).collect();
        let writable = ctx.platform.user_writable_dirs();

        for s in &socks.items {
            out.inspected += 1;
            let desc = sock_desc(s);
            let owner = match (s.pid, &s.process_name) {
                (Some(pid), Some(n)) => format!("{n} (pid {pid})"),
                (Some(pid), None) => format!("pid {pid}"),
                _ => "unknown process".into(),
            };
            let base = |id: &str, sev: Severity, title: String| {
                Finding::new(id, sev, AnalysisKind::Dynamic, Category::Network, title)
                    .location(desc.clone())
                    .evidence("owner", &owner)
                    .evidence_opt("exe", s.pid.and_then(|p| exe_of.get(&p)))
            };

            if s.is_listening() {
                let port = s.local.map(|a| a.port()).unwrap_or(0);
                let exe_in_tmp = s
                    .pid
                    .and_then(|p| exe_of.get(&p))
                    .is_some_and(|e| is_under(std::path::Path::new(e), &writable, family == OsFamily::Windows));
                if exe_in_tmp {
                    out.push(
                        base("NET-003", Severity::High, format!("Port {port} opened by a binary in a temp directory"))
                            .reason(
                                "A network service is provided by an executable located in a user-writable \
                                 temporary directory. This is typical for bind shells and implants.",
                            )
                            .recommendation("Identify and analyse the binary; check firewall exposure."),
                    );
                } else if let Some(why) = self.res.suspicious_ports.get(&port) {
                    out.push(
                        base("NET-001", Severity::Medium, format!("Listener on suspicious port {port}"))
                            .reason(format!(
                                "Port {port} is commonly associated with: {why}. Weak indicator on its own; \
                                 check which program listens and whether that is expected."
                            ))
                            .recommendation("Verify the owning program and close the port if not needed."),
                    );
                } else if s.is_wildcard_bound() && s.proto == SocketProto::Tcp {
                    out.push(
                        base("NET-000", Severity::Info, format!("TCP port {port} listens on all interfaces"))
                            .reason("Inventory: service reachable from the network (subject to firewall)."),
                    );
                }
            }

            // an unanswered attempt counts too: offline hosts and blocked C2
            // servers never get past SYN-SENT
            let attempt = is_syn_sent(s);
            if (s.state == SocketState::Established || attempt)
                && let Some(r) = s.remote
            {
                if let Some(why) = self.res.ioc_ips.get(&r.ip()) {
                    let title = if attempt {
                        format!("Connection attempt to IOC address {}", r.ip())
                    } else {
                        format!("Connection to IOC address {}", r.ip())
                    };
                    out.push(
                        base("NET-004", Severity::High, title)
                            .evidence("state", if attempt { "syn-sent" } else { "established" })
                            .reason(format!("The remote address is on a supplied indicator list ({why})."))
                            .recommendation(
                                "Treat as potential C2 traffic; capture traffic and investigate the process.",
                            ),
                    );
                } else if !attempt && let Some(why) = self.res.suspicious_ports.get(&r.port()) {
                    out.push(
                        base(
                            "NET-002",
                            Severity::Medium,
                            format!("Outbound connection to suspicious port {}", r.port()),
                        )
                        .reason(format!(
                            "Remote port {} is commonly associated with: {why} (e.g. C2 or mining pool).",
                            r.port()
                        ))
                        .recommendation("Check the destination's reputation and the owning process."),
                    );
                }
            }

            if matches!(s.proto, SocketProto::Packet | SocketProto::Raw) {
                let name = s.process_name.clone().unwrap_or_default();
                let allowed = RAW_SOCKET_ALLOW.iter().any(|a| name.starts_with(a));
                if !allowed {
                    let sev = if s.pid.is_some() { Severity::Medium } else { Severity::Low };
                    out.push(
                        base("NET-005", sev, format!("{:?} socket held by {owner}", s.proto))
                            .reason(
                                "Raw/packet sockets see all traffic and can receive packets for closed ports. \
                                 Passive 'magic packet' backdoors (e.g. BPFDoor) rely on them. Expected for \
                                 DHCP clients, sniffers and routing daemons; unknown owners need review.",
                            )
                            .recommendation(
                                "Identify the owning process; packet-filter (BPF) programs can be listed with bpftool.",
                            ),
                    );
                }
            }
        }

        for sc in outbound_scanners(&socks.items) {
            let owner = match (sc.pid, &sc.process_name) {
                (Some(pid), Some(n)) => format!("{n} (pid {pid})"),
                (Some(pid), None) => format!("pid {pid}"),
                _ => "unknown process".into(),
            };
            let mut by_count: Vec<(&u16, &usize)> = sc.ports.iter().collect();
            by_count.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
            let ports: Vec<String> = by_count.iter().take(8).map(|(p, n)| format!("{p}×{n}")).collect();
            let sample: Vec<String> = sc.targets.iter().take(10).map(IpAddr::to_string).collect();
            out.push(
                Finding::new(
                    "NET-006",
                    sc.severity(),
                    AnalysisKind::Dynamic,
                    Category::Network,
                    format!("{owner} is trying to reach {} hosts at once (network scanning)", sc.targets.len()),
                )
                .location(owner.clone())
                .evidence("owner", &owner)
                .evidence_opt("exe", sc.pid.and_then(|p| exe_of.get(&p)))
                .evidence("targets", sc.targets.len())
                .evidence("ports", ports.join(", "))
                .evidence("sample", sample.join(", "))
                .reason(format!(
                    "The process has unanswered TCP connection attempts (SYN-SENT) to {} different hosts at \
                     the same moment{}. Worms and IoT botnets (Mirai, Gafgyt, miners) spread this way: they \
                     probe many addresses for telnet, SSH or exposed services. Legitimate network scanners \
                     (nmap, monitoring) look the same.",
                    sc.targets.len(),
                    if sc.worm_port_share() >= 0.8 { ", mostly on ports used for spreading" } else { "" }
                ))
                .recommendation(
                    "Identify the process and its executable; isolate the host if it is not an authorised scanner.",
                ),
            );
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attempt(pid: u32, ip: &str, port: u16) -> SocketInfo {
        SocketInfo {
            proto: SocketProto::Tcp,
            local: Some("10.0.0.5:40000".parse().unwrap()),
            remote: Some(std::net::SocketAddr::new(ip.parse().unwrap(), port)),
            state: SocketState::Other("syn-sent".into()),
            pid: Some(pid),
            process_name: Some(format!("p{pid}")),
            inode: None,
        }
    }

    #[test]
    fn scanning_needs_many_hosts_from_one_process() {
        let mut socks: Vec<SocketInfo> = (1..=12).map(|i| attempt(7, &format!("192.0.2.{i}"), 23)).collect();
        // a browser with a few pending connections is not scanning
        socks.extend((1..=4).map(|i| attempt(8, &format!("198.51.100.{i}"), 443)));
        // loopback and established connections do not count
        socks.extend((1..=20).map(|i| attempt(9, &format!("127.0.0.{i}"), 23)));
        let mut est = attempt(9, "203.0.113.1", 23);
        est.state = SocketState::Established;
        socks.push(est);
        let found = outbound_scanners(&socks);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].pid, Some(7));
        assert_eq!(found[0].targets.len(), 12);
        assert_eq!(found[0].severity(), Severity::High); // telnet only
    }

    #[test]
    fn scanning_severity() {
        let mixed: Vec<SocketInfo> = (1..=12).map(|i| attempt(7, &format!("192.0.2.{i}"), 9000 + i)).collect();
        assert_eq!(outbound_scanners(&mixed)[0].severity(), Severity::Medium);
        let wide: Vec<SocketInfo> = (1..=30).map(|i| attempt(7, &format!("192.0.2.{i}"), 9000)).collect();
        assert_eq!(outbound_scanners(&wide)[0].severity(), Severity::High);
        // BSD sockstat spelling
        let mut bsd = attempt(7, "192.0.2.1", 23);
        bsd.state = SocketState::Other("syn_sent".into());
        assert!(is_syn_sent(&bsd));
    }
}
