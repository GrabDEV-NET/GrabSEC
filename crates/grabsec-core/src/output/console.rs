use std::fmt::Write;

use crate::finding::Severity;
use crate::module::ModuleStatus;
use crate::platform::PrivilegeLevel;
use crate::report::Report;

struct Style {
    color: bool,
}

impl Style {
    fn paint(&self, code: &str, text: &str) -> String {
        if self.color { format!("\x1b[{code}m{text}\x1b[0m") } else { text.to_string() }
    }

    fn severity(&self, s: Severity) -> String {
        let label = format!("{:<8}", s.as_str().to_uppercase());
        let code = match s {
            Severity::Critical => "1;97;41",
            Severity::High => "1;31",
            Severity::Medium => "1;33",
            Severity::Low => "36",
            Severity::Info => "2",
        };
        self.paint(code, &label)
    }

    fn bold(&self, t: &str) -> String {
        self.paint("1", t)
    }

    fn dim(&self, t: &str) -> String {
        self.paint("2", t)
    }
}

/// Render a report for a terminal. `color` enables ANSI escape codes.
pub fn render_console(report: &Report, color: bool) -> String {
    let st = Style { color };
    let mut o = String::new();
    let h = &report.host;

    let _ = writeln!(
        o,
        "{} {} — host {} ({} {}{})",
        st.bold("GrabSEC"),
        report.version,
        h.hostname,
        h.os,
        h.arch,
        h.kernel.as_deref().map(|k| format!(", {k}")).unwrap_or_default()
    );
    let priv_label = match report.privileges.level {
        PrivilegeLevel::Elevated => "elevated",
        PrivilegeLevel::Unprivileged => "UNPRIVILEGED",
    };
    let _ = writeln!(
        o,
        "Started {} · {} ms · running as {} ({})",
        report.started_at, report.duration_ms, report.privileges.user, priv_label
    );
    if let Some(c) = &report.config_file {
        let _ = writeln!(o, "Config  {c}");
    }
    if let Some(s) = &report.signatures {
        let _ = writeln!(o, "Data    {} hashes · {} YARA rules · {} IOC addresses", s.hashes, s.yara_rules, s.ioc_ips);
    }
    if report.privileges.level == PrivilegeLevel::Unprivileged {
        let _ = writeln!(
            o,
            "{}",
            st.paint("33", "! Not running as root/Administrator: results are partial and some modules are skipped.")
        );
    }

    let _ = writeln!(o, "\n{}", st.bold("Modules"));
    for m in &report.modules {
        let status = match &m.status {
            ModuleStatus::Completed => st.paint("32", "completed"),
            ModuleStatus::Partial(_) => st.paint("33", "partial  "),
            ModuleStatus::Skipped(_) => st.dim("skipped  "),
            ModuleStatus::Failed(_) => st.paint("31", "failed   "),
        };
        let _ = write!(
            o,
            "  {:<9} {:<22} {:<8} {:>4} findings {:>7} inspected {:>6} ms",
            status,
            m.id,
            m.analysis.as_str(),
            m.findings,
            m.inspected,
            m.duration_ms
        );
        if let Some(d) = m.status.detail() {
            let _ = write!(o, "\n            {}", st.dim(&truncate(d, 160)));
        }
        o.push('\n');
    }

    let _ = writeln!(o, "\n{} ({})", st.bold("Findings"), report.findings.len());
    if report.findings.is_empty() {
        let _ = writeln!(o, "  No findings at or above the selected severity.");
    }
    for f in &report.findings {
        let _ = writeln!(
            o,
            "\n{} {} {:<11} {}  {}",
            st.severity(f.severity),
            st.dim(&format!("[{}]", f.analysis.as_str())),
            f.category.as_str(),
            st.dim(&f.rule_id),
            st.bold(&f.title)
        );
        let w = f.evidence.keys().map(|k| k.chars().count()).max().unwrap_or(0).clamp(5, 16);
        if let Some(loc) = &f.location {
            let _ = writeln!(o, "    {:<w$} : {loc}", "where");
        }
        if !f.reason.is_empty() {
            let _ = writeln!(o, "    {:<w$} : {}", "why", f.reason);
        }
        for (k, v) in &f.evidence {
            let v = v.replace('\n', " ⏎ ");
            let _ = writeln!(o, "    {} : {}", st.dim(&format!("{:<w$}", truncate(k, w))), truncate(&v, 200));
        }
        if let Some(r) = &f.recommendation {
            let _ = writeln!(o, "    {:<w$} : {r}", "next");
        }
        let _ = writeln!(o, "    {}", st.dim(&format!("module: {}", f.module)));
    }

    if !report.suppressions.is_empty() {
        let _ = writeln!(o, "\n{}", st.bold("Suppressions"));
        for u in &report.suppressions {
            let scope = match (&u.location, &u.module) {
                (Some(l), Some(m)) => format!(" @ {l} [{m}]"),
                (Some(l), None) => format!(" @ {l}"),
                (None, Some(m)) => format!(" [{m}]"),
                (None, None) => String::new(),
            };
            let (state, note) = match u.state {
                crate::suppress::EntryState::Expired => {
                    ("expired".to_string(), format!(" · expired {}, not applied", u.expires.as_deref().unwrap_or("")))
                }
                crate::suppress::EntryState::Active => (
                    format!("{} hidden", u.matched),
                    u.expires.as_deref().map(|d| format!(" · valid until {d}")).unwrap_or_default(),
                ),
            };
            let _ = writeln!(o, "  {:<10} {}{scope} – {}", state, u.rule, truncate(&u.reason, 70));
            let _ = writeln!(o, "  {:<10} {}", "", st.dim(&format!("{}{note}", u.source)));
        }
    }

    let s = &report.summary;
    let _ = writeln!(o, "\n{}", st.bold("Summary"));
    let counts: Vec<String> = Severity::ALL
        .iter()
        .rev()
        .map(|sev| format!("{} {}", s.by_severity.get(sev.as_str()).copied().unwrap_or(0), sev))
        .collect();
    let _ = writeln!(
        o,
        "  {} findings: {} | static {} / dynamic {}{}",
        s.total,
        counts.join(", "),
        s.by_analysis.get("static").copied().unwrap_or(0),
        s.by_analysis.get("dynamic").copied().unwrap_or(0),
        if s.suppressed > 0 { format!(" | {} below threshold hidden", s.suppressed) } else { String::new() }
    );
    if s.suppressed_by_list > 0 {
        let _ = writeln!(o, "  {} findings hidden by suppression lists (listed above)", s.suppressed_by_list);
    }
    let _ = writeln!(
        o,
        "  {}",
        st.dim(
            "GrabSEC is read-only and heuristic: verify findings before acting. It complements, \
                not replaces, professional AV/EDR and forensic tooling."
        )
    );
    o
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let t: String = s.chars().take(max.saturating_sub(1)).collect();
        format!("{t}…")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{AnalysisKind, Category, Finding};
    use crate::platform::{HostInfo, OsFamily, PrivilegeInfo};
    use std::time::{Duration, SystemTime};

    #[test]
    fn renders_without_color_codes() {
        let r = Report::new(
            HostInfo {
                hostname: "box".into(),
                os_family: OsFamily::Linux,
                os: "linux".into(),
                arch: "x86_64".into(),
                kernel: Some("6.1".into()),
            },
            PrivilegeInfo { level: PrivilegeLevel::Unprivileged, user: "u".into(), detail: None },
            SystemTime::UNIX_EPOCH,
            Duration::ZERO,
            vec![],
            vec![
                Finding::new("R-1", Severity::High, AnalysisKind::Static, Category::Malware, "Bad file")
                    .reason("matched")
                    .location("/tmp/x"),
            ],
        );
        let out = render_console(&r, false);
        assert!(!out.contains('\x1b'));
        assert!(out.contains("HIGH"));
        assert!(out.contains("[static]"));
        assert!(out.contains("/tmp/x"));
        assert!(out.contains("UNPRIVILEGED"));
        let colored = render_console(&r, true);
        assert!(colored.contains("\x1b[1;31m"));
    }

    #[test]
    fn truncates_on_char_boundary() {
        assert_eq!(truncate("äöüäöü", 4), "äöü…");
        assert_eq!(truncate("abc", 4), "abc");
    }
}
