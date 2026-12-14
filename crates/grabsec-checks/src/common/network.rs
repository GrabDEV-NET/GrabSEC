//! `network`: listening ports and connections (dynamic).

use std::collections::HashMap;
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

            if s.state == SocketState::Established
                && let Some(r) = s.remote
            {
                if let Some(why) = self.res.ioc_ips.get(&r.ip()) {
                    out.push(
                        base("NET-004", Severity::High, format!("Connection to IOC address {}", r.ip()))
                            .reason(format!("The remote address is on a supplied indicator list ({why})."))
                            .recommendation(
                                "Treat as potential C2 traffic; capture traffic and investigate the process.",
                            ),
                    );
                } else if let Some(why) = self.res.suspicious_ports.get(&r.port()) {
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
        Ok(out)
    }
}
