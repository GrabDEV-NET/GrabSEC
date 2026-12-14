//! `bsd-hardening`: securelevel, firewall and rc.conf settings (static).

use grabsec_core::module::ModuleError;
use grabsec_core::{AnalysisKind, Category, CheckModule, Finding, ModuleOutput, OsFamily, ScanContext, Severity};
use grabsec_platform::parsers_bsd::parse_rc_conf;

pub struct BsdHardening;

/// Evaluate rc.conf (pure, testable).
pub fn evaluate_rc_conf(rc: &[(String, String)]) -> Vec<(&'static str, Severity, &'static str, &'static str)> {
    let yes = |k: &str| rc.iter().rev().find(|(key, _)| key == k).is_some_and(|(_, v)| v.eq_ignore_ascii_case("yes"));
    let mut v = Vec::new();
    if !(yes("pf_enable") || yes("firewall_enable") || yes("ipfilter_enable") || yes("npf")) {
        v.push((
            "BSD-HARD-002",
            Severity::Medium,
            "No packet filter enabled in rc.conf",
            "Neither pf, ipfw nor ipfilter is enabled; all listening services are reachable from the network.",
        ));
    }
    if yes("sendmail_enable") {
        v.push((
            "BSD-HARD-003",
            Severity::Low,
            "Sendmail daemon enabled",
            "A full MTA listening on the network increases attack surface; most hosts only need local delivery.",
        ));
    }
    if yes("telnetd_enable") || yes("inetd_enable") {
        v.push((
            "BSD-HARD-004",
            Severity::Medium,
            "inetd/telnetd enabled",
            "Legacy network services (often cleartext) are enabled via inetd.",
        ));
    }
    if !yes("clear_tmp_enable") {
        v.push((
            "BSD-HARD-005",
            Severity::Info,
            "/tmp is not cleared at boot",
            "clear_tmp_enable is not set; dropped files survive reboots.",
        ));
    }
    v
}

impl CheckModule for BsdHardening {
    fn id(&self) -> &'static str {
        "bsd-hardening"
    }
    fn description(&self) -> &'static str {
        "BSD hardening: kern.securelevel, packet filter and services in rc.conf"
    }
    fn category(&self) -> Category {
        Category::Hardening
    }
    fn analysis(&self) -> AnalysisKind {
        AnalysisKind::Static
    }
    fn os_families(&self) -> &'static [OsFamily] {
        &[OsFamily::Bsd]
    }

    fn run(&self, _ctx: &ScanContext<'_>) -> Result<ModuleOutput, ModuleError> {
        let mut out = ModuleOutput::new();
        #[cfg(target_os = "freebsd")]
        if let Some(level) = grabsec_platform::bsd::sysctl::securelevel() {
            out.inspected += 1;
            if level < 1 {
                out.push(
                    Finding::new("BSD-HARD-001", Severity::Low, AnalysisKind::Dynamic, Category::Hardening, "kern.securelevel below 1")
                        .location("sysctl kern.securelevel")
                        .evidence("securelevel", level)
                        .reason("At securelevel <= 0, root can load kernel modules, write to /dev/mem and remove immutable flags – which rootkits rely on.")
                        .recommendation("Consider kern_securelevel_enable=\"YES\" and kern_securelevel=\"1\" in rc.conf (check compatibility)."),
                );
            }
        }
        let mut rc = Vec::new();
        for f in ["/etc/defaults/rc.conf", "/etc/rc.conf", "/etc/rc.conf.local"] {
            if let Ok(t) = std::fs::read_to_string(f) {
                rc.extend(parse_rc_conf(&t));
                out.inspected += 1;
            }
        }
        if rc.is_empty() {
            return Ok(ModuleOutput::skip("no rc.conf found"));
        }
        for (id, sev, title, reason) in evaluate_rc_conf(&rc) {
            out.push(
                Finding::new(id, sev, AnalysisKind::Static, Category::Hardening, title)
                    .location("/etc/rc.conf")
                    .reason(reason)
                    .recommendation("Review rc.conf with sysrc(8)."),
            );
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rc_conf_rules() {
        let rc = parse_rc_conf("pf_enable=\"NO\"\nsendmail_enable=\"YES\"\n");
        let ids: Vec<_> = evaluate_rc_conf(&rc).iter().map(|x| x.0).collect();
        assert_eq!(ids, vec!["BSD-HARD-002", "BSD-HARD-003", "BSD-HARD-005"]);
        // later assignment wins (defaults first, then rc.conf)
        let rc = parse_rc_conf("pf_enable=\"NO\"\npf_enable=\"YES\"\nclear_tmp_enable=YES\n");
        assert!(evaluate_rc_conf(&rc).is_empty());
    }
}
