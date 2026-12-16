//! `persistence`: autostart mechanisms (static analysis of configuration).

use std::path::PathBuf;
use std::sync::Arc;

use grabsec_core::module::ModuleError;
use grabsec_core::util::read_limited;
use grabsec_core::{AnalysisKind, Category, CheckModule, Finding, ModuleOutput, PrivilegeNeed, ScanContext, Severity};

use super::filescan::{hash_finding, yara_findings};
use super::signing::{is_pe_path, signature_finding};
use crate::patterns;
use crate::resources::Resources;

pub struct Persistence {
    pub res: Arc<Resources>,
}

/// Mechanisms whose "command" is a whole script body, not a command line.
const SCRIPT_MECHANISMS: &[&str] =
    &["shell-rc", "cron-script", "rc.local", "motd-script", "at-job", "rc.d", "periodic"];

/// Expand `%VAR%` (Windows) using the process environment.
fn expand_env(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) => {
                let var = &after[..end];
                match std::env::var(var) {
                    Ok(v) if !var.is_empty() => out.push_str(&v),
                    _ => {
                        out.push('%');
                        out.push_str(var);
                        out.push('%');
                    }
                }
                rest = &after[end + 1..];
            }
            None => {
                out.push_str(&rest[start..]);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

/// File extensions that end an executable path in a Windows command line.
const WIN_EXEC_EXT: &[&str] =
    &[".exe", ".dll", ".sys", ".lnk", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".com", ".scr", ".cpl"];

/// Best-effort extraction of the executable a persistence command starts.
/// Returns only absolute paths (Unix `/…` or Windows `X:\…`).
///
/// Unquoted Windows paths may contain spaces (`C:\Program Files\x.exe /a`);
/// like `CreateProcess`, the longest prefix that exists on disk wins,
/// otherwise the prefix ending in a known executable extension.
pub fn extract_target(cmd: &str) -> Option<PathBuf> {
    extract_target_with(cmd, &|p: &str| std::path::Path::new(p).is_file())
}

pub fn extract_target_with(cmd: &str, exists: &dyn Fn(&str) -> bool) -> Option<PathBuf> {
    let c = cmd.trim().trim_start_matches(['-', '@', ':', '+', '!']);
    if let Some(rest) = c.strip_prefix(r"\SystemRoot\") {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        return Some(PathBuf::from(format!("{root}\\{rest}")));
    }
    let clean = |t: &str| expand_env(t).trim_end_matches([',', ';']).to_string();
    let is_win_abs = |t: &str| {
        let b = t.as_bytes();
        b.len() > 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/')
    };
    let token = if let Some(stripped) = c.strip_prefix('"') {
        clean(stripped.split('"').next()?)
    } else {
        let expanded = expand_env(c);
        if is_win_abs(&expanded) && expanded.contains(' ') {
            let parts: Vec<&str> = expanded.split(' ').collect();
            let prefixes: Vec<String> = (1..=parts.len()).map(|n| parts[..n].join(" ")).collect();
            let lower = |s: &str| s.to_ascii_lowercase();
            prefixes
                .iter()
                .rev()
                .map(|p| clean(p))
                .find(|p| exists(p))
                .or_else(|| {
                    prefixes.iter().map(|p| clean(p)).find(|p| WIN_EXEC_EXT.iter().any(|e| lower(p).ends_with(e)))
                })
                .unwrap_or_else(|| clean(parts[0]))
        } else {
            clean(c.split_whitespace().next()?)
        }
    };
    (token.starts_with('/') || is_win_abs(&token)).then(|| PathBuf::from(token))
}

impl CheckModule for Persistence {
    fn id(&self) -> &'static str {
        "persistence"
    }
    fn description(&self) -> &'static str {
        "Autostart/persistence entries (cron, systemd, rc, shell init, ld.so.preload, Run keys, services, tasks) with heuristics and target signature checks"
    }
    fn category(&self) -> Category {
        Category::Persistence
    }
    fn analysis(&self) -> AnalysisKind {
        AnalysisKind::Static
    }
    fn privilege_need(&self) -> PrivilegeNeed {
        PrivilegeNeed::Recommended
    }

    fn run(&self, ctx: &ScanContext<'_>) -> Result<ModuleOutput, ModuleError> {
        let mut out = ModuleOutput::new();
        let entries = ctx.platform.persistence_entries()?;
        out.absorb_warnings(entries.complete, &entries.warnings);
        let mut checked_targets = std::collections::HashSet::new();
        let writable = ctx.platform.user_writable_dirs();

        for e in &entries.items {
            out.inspected += 1;
            let short_cmd: String = e.command.chars().take(300).collect();
            let base = |id: &str, sev: Severity, title: String| {
                Finding::new(id, sev, AnalysisKind::Static, Category::Persistence, title)
                    .location(e.location.clone())
                    .evidence("mechanism", &e.mechanism)
                    .evidence("command", &short_cmd)
                    .evidence_opt("scope", e.scope.as_ref())
            };

            // inventory (visible with --min-severity info)
            out.push(
                base("PERS-000", Severity::Info, format!("Autostart entry ({})", e.mechanism))
                    .reason("Inventory of a persistence mechanism; not suspicious by itself."),
            );

            if e.mechanism == "ld.so.preload" {
                out.push(
                    base("PERS-002", Severity::High, "Library forced into every process via /etc/ld.so.preload".into())
                        .reason(
                            "/etc/ld.so.preload injects a shared library into every dynamically linked \
                             program. It is rarely used legitimately and is the classic loading mechanism \
                             of userland rootkits (Jynx, Azazel, libprocesshider).",
                        )
                        .recommendation(
                            "Identify the library's origin; compare with package ownership (dpkg -S / rpm -qf).",
                        ),
                );
            }
            if e.location.ends_with("authorized_keys2") {
                out.push(
                    base("PERS-003", Severity::Low, "SSH key in legacy authorized_keys2 file".into())
                        .reason("authorized_keys2 is deprecated and often overlooked, which makes it a favourite place to hide backdoor keys.")
                        .recommendation("Verify every key; move legitimate keys to authorized_keys."),
                );
            }

            let hits = patterns::assess(&e.command);
            if let Some(sev) = patterns::max_severity(&hits) {
                out.push(
                    base("PERS-001", sev, format!("Suspicious {} autostart entry", e.mechanism))
                        .reason(format!(
                            "The persisted command matches: {}. Autostart entries survive reboots and are \
                             the most common way malware keeps access.",
                            patterns::describe(&hits)
                        ))
                        .recommendation("Verify who created the entry and when (file mtime, package ownership)."),
                );
            }

            if SCRIPT_MECHANISMS.contains(&e.mechanism.as_str()) {
                continue;
            }
            let Some(target) = extract_target(&e.command) else { continue };
            if !checked_targets.insert(target.clone()) {
                continue;
            }
            match std::fs::metadata(&target) {
                Ok(m) if m.is_file() => {
                    let ctxs = format!("target of {} entry in {}", e.mechanism, e.location);
                    if let Some(f) = hash_finding(&self.res, &target, Some(&ctxs)) {
                        out.push(f);
                    }
                    if is_pe_path(&target)
                        && let Some(sig) = ctx.platform.file_signature(&target)
                    {
                        if sig.state == grabsec_core::SignatureState::Unsigned {
                            let in_writable = writable.iter().any(|d| {
                                target.to_string_lossy().to_lowercase().starts_with(&d.to_string_lossy().to_lowercase())
                            });
                            out.push(
                                base(
                                    "PERS-005",
                                    if in_writable { Severity::Medium } else { Severity::Low },
                                    "Autostart target is not code-signed".into(),
                                )
                                .reason(format!(
                                    "{} has neither an embedded Authenticode signature nor a catalog \
                                     signature. Most commercial software and all Windows components are \
                                     signed; unsigned autostart binaries are common for malware{}.",
                                    target.display(),
                                    if in_writable { " and this one lives in a user-writable directory" } else { "" }
                                ))
                                .evidence("signature", sig.summary())
                                .recommendation("Identify the software and where the file came from."),
                            );
                        } else if let Some(f) = signature_finding(&sig, &target, &ctxs) {
                            out.push(f);
                        }
                    }
                    if !self.res.rules.is_empty()
                        && m.len() <= ctx.config.max_file_size
                        && let Ok(data) = read_limited(&target, ctx.config.max_file_size)
                    {
                        out.findings.extend(yara_findings(
                            self.res.rules.scan(&data),
                            &target.display().to_string(),
                            AnalysisKind::Static,
                            "MAL-YARA-003",
                            Some(&ctxs),
                        ));
                    }
                }
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    out.push(
                        base("PERS-004", Severity::Low, "Autostart entry points to a missing file".into())
                            .reason(format!(
                                "The target {} does not exist. Usually a leftover of uninstalled software; \
                                 can also be a dropper that deleted itself or a placeholder for later re-infection.",
                                target.display()
                            ))
                            .recommendation(
                                "Remove stale entries after verification (GrabSEC does not change anything).",
                            ),
                    );
                }
                Err(_) => {}
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_extraction() {
        assert_eq!(extract_target("/usr/bin/foo --x"), Some(PathBuf::from("/usr/bin/foo")));
        assert_eq!(extract_target("-/usr/bin/foo"), Some(PathBuf::from("/usr/bin/foo")));
        assert_eq!(
            extract_target(r#""C:\Program Files\App\app.exe" /background"#),
            Some(PathBuf::from(r"C:\Program Files\App\app.exe"))
        );
        assert_eq!(extract_target("cd / && run-parts x"), None);
        assert_eq!(extract_target("rundll32.exe shell32.dll,Control_RunDLL"), None);
        assert!(
            extract_target(r"\SystemRoot\System32\drivers\acpi.sys")
                .unwrap()
                .to_string_lossy()
                .ends_with(r"\System32\drivers\acpi.sys")
        );
    }

    #[test]
    fn windows_paths_with_spaces_and_commas() {
        let none = |_: &str| false;
        // unquoted path with spaces, nothing on disk: cut at the .exe
        assert_eq!(
            extract_target_with(r"C:\Program Files (x86)\Vendor\App\upd.exe /svc", &none),
            Some(PathBuf::from(r"C:\Program Files (x86)\Vendor\App\upd.exe"))
        );
        // startup .lnk with spaces
        assert_eq!(
            extract_target_with(r"C:\ProgramData\Start Menu\Programs\StartUp\My Tool.lnk", &none),
            Some(PathBuf::from(r"C:\ProgramData\Start Menu\Programs\StartUp\My Tool.lnk"))
        );
        // Userinit has a trailing comma
        assert_eq!(
            extract_target_with(r"C:\Windows\system32\userinit.exe,", &none),
            Some(PathBuf::from(r"C:\Windows\system32\userinit.exe"))
        );
        // longest existing prefix wins (CreateProcess semantics)
        let exists = |p: &str| p == r"C:\Program Files\A B\run";
        assert_eq!(
            extract_target_with(r"C:\Program Files\A B\run --flag", &exists),
            Some(PathBuf::from(r"C:\Program Files\A B\run"))
        );
    }

    #[test]
    fn env_expansion() {
        // SAFETY (test only): single-threaded use of a unique variable name.
        unsafe { std::env::set_var("GRABSEC_TEST_DIR", r"C:\X") };
        assert_eq!(expand_env(r"%GRABSEC_TEST_DIR%\a.exe"), r"C:\X\a.exe");
        assert_eq!(expand_env("%NOPE_NOT_SET%\\a"), "%NOPE_NOT_SET%\\a");
        assert_eq!(expand_env("100%"), "100%");
    }
}
