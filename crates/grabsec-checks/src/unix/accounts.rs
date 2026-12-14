//! `accounts`: local user database hardening (static).

use std::os::unix::fs::MetadataExt;
use std::path::Path;

use grabsec_core::module::ModuleError;
use grabsec_core::{AnalysisKind, Category, CheckModule, Finding, ModuleOutput, OsFamily, ScanContext, Severity};
use grabsec_platform::parsers::{PasswdEntry, parse_passwd};

/// Findings from the account list alone (pure, testable).
pub fn evaluate_accounts(
    accts: &[PasswdEntry],
    allowed_uid0: &[&str],
) -> Vec<(&'static str, Severity, String, String)> {
    let mut v = Vec::new();
    for a in accts {
        if a.uid == 0 && !allowed_uid0.contains(&a.name.as_str()) {
            v.push((
                "ACC-001",
                Severity::High,
                format!("Additional UID 0 account '{}'", a.name),
                "Every account with UID 0 has full root privileges. Extra UID-0 accounts are a classic backdoor."
                    .to_string(),
            ));
        }
        if a.password.is_empty() {
            v.push((
                "ACC-002",
                Severity::High,
                format!("Account '{}' has an empty password field", a.name),
                "An empty password field in passwd allows login without a password on many systems.".to_string(),
            ));
        }
    }
    let mut uids: Vec<u32> = accts.iter().map(|a| a.uid).collect();
    uids.sort_unstable();
    for w in uids.windows(2) {
        if w[0] == w[1] && w[0] != 0 {
            let names: Vec<&str> = accts.iter().filter(|a| a.uid == w[0]).map(|a| a.name.as_str()).collect();
            v.push((
                "ACC-003",
                Severity::Medium,
                format!("Duplicate UID {}", w[0]),
                format!("Accounts {} share a UID and therefore all permissions.", names.join(", ")),
            ));
        }
    }
    v.dedup_by(|a, b| a.0 == b.0 && a.2 == b.2);
    v
}

/// Accounts with an empty password hash in shadow (`name::...`).
pub fn empty_shadow_hashes(shadow: &str) -> Vec<String> {
    shadow
        .lines()
        .filter_map(|l| {
            let mut f = l.split(':');
            let name = f.next()?;
            let hash = f.next()?;
            (!name.is_empty() && hash.is_empty()).then(|| name.to_string())
        })
        .collect()
}

/// Lines granting passwordless sudo to everything.
pub fn nopasswd_all(sudoers: &str) -> Vec<String> {
    sudoers
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#') && l.contains("NOPASSWD") && l.trim_end().ends_with("ALL"))
        .map(String::from)
        .collect()
}

pub struct Accounts;

impl CheckModule for Accounts {
    fn id(&self) -> &'static str {
        "accounts"
    }
    fn description(&self) -> &'static str {
        "Local accounts: extra UID 0, empty passwords, duplicate UIDs, shadow/passwd permissions, passwordless sudo"
    }
    fn category(&self) -> Category {
        Category::Hardening
    }
    fn analysis(&self) -> AnalysisKind {
        AnalysisKind::Static
    }
    fn os_families(&self) -> &'static [OsFamily] {
        &[OsFamily::Linux, OsFamily::Bsd, OsFamily::MacOs]
    }

    fn run(&self, ctx: &ScanContext<'_>) -> Result<ModuleOutput, ModuleError> {
        let mut out = ModuleOutput::new();
        let bsd = ctx.platform.host_info().os_family == OsFamily::Bsd;
        let passwd = std::fs::read_to_string("/etc/passwd").map_err(|e| format!("/etc/passwd: {e}"))?;
        let accts = parse_passwd(&passwd);
        out.inspected = accts.len() as u64;
        let allowed: &[&str] = if bsd { &["root", "toor"] } else { &["root"] };
        let mk = |id: &str, sev: Severity, title: String, reason: String, loc: &str| {
            Finding::new(id, sev, AnalysisKind::Static, Category::Hardening, title)
                .location(loc)
                .reason(reason)
                .recommendation("Verify the account's purpose; lock or remove unauthorised accounts.")
        };
        for (id, sev, title, reason) in evaluate_accounts(&accts, allowed) {
            out.push(mk(id, sev, title, reason, "/etc/passwd"));
        }

        // permissions of the account databases
        let shadow_path = if bsd { "/etc/master.passwd" } else { "/etc/shadow" };
        if let Ok(m) = std::fs::metadata(shadow_path)
            && m.mode() & 0o004 != 0
        {
            out.push(mk(
                "ACC-004",
                Severity::High,
                format!("{shadow_path} is world-readable"),
                "Password hashes can be read by every user and cracked offline.".into(),
                shadow_path,
            ));
        }
        if let Ok(m) = std::fs::metadata("/etc/passwd")
            && m.mode() & 0o022 != 0
        {
            out.push(mk(
                "ACC-005",
                Severity::Critical,
                "/etc/passwd is group/world-writable".into(),
                "Any user could add a UID 0 account and become root.".into(),
                "/etc/passwd",
            ));
        }

        match std::fs::read_to_string(shadow_path) {
            Ok(shadow) => {
                for name in empty_shadow_hashes(&shadow) {
                    out.push(mk(
                        "ACC-006",
                        Severity::High,
                        format!("Account '{name}' has no password"),
                        "The password hash field is empty: login (e.g. via su or console) requires no password.".into(),
                        shadow_path,
                    ));
                }
            }
            Err(_) => out.limit(format!("{shadow_path} not readable (needs root)")),
        }

        let mut sudo_files =
            vec![Path::new("/etc/sudoers").to_path_buf(), Path::new("/usr/local/etc/sudoers").to_path_buf()];
        for d in ["/etc/sudoers.d", "/usr/local/etc/sudoers.d"] {
            if let Ok(rd) = std::fs::read_dir(d) {
                sudo_files.extend(rd.filter_map(Result::ok).map(|e| e.path()));
            }
        }
        for f in sudo_files.iter().filter(|f| f.exists()) {
            match std::fs::read_to_string(f) {
                Ok(t) => {
                    for line in nopasswd_all(&t) {
                        out.push(
                            mk(
                                "ACC-007",
                                Severity::Low,
                                "Passwordless sudo to ALL commands".into(),
                                "NOPASSWD: ALL means a compromised account becomes root without knowing any password."
                                    .into(),
                                &f.display().to_string(),
                            )
                            .evidence("rule", line),
                        );
                    }
                }
                Err(_) => out.limit("sudoers not readable (needs root)"),
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_rules() {
        let a = parse_passwd(
            "root:x:0:0::/root:/bin/bash\nbackdoor:x:0:0::/:/bin/sh\nnopw::1001:1001::/home/n:/bin/sh\n\
             a:x:1002:1002::/home/a:/bin/sh\nb:x:1002:1002::/home/b:/bin/sh\n",
        );
        let ids: Vec<_> = evaluate_accounts(&a, &["root"]).iter().map(|x| x.0).collect();
        assert_eq!(ids, vec!["ACC-001", "ACC-002", "ACC-003"]);
        let toor = parse_passwd("toor:*:0:0::0:0:Bourne-again Superuser:/root:\n");
        assert!(evaluate_accounts(&toor, &["root", "toor"]).is_empty());
    }

    #[test]
    fn shadow_and_sudoers() {
        assert_eq!(
            empty_shadow_hashes("root:$y$j9T$abc:19000::::::\nguest::19000::::::\nlocked:!:1::::::\n"),
            vec!["guest"]
        );
        let s = "# x\n%sudo ALL=(ALL:ALL) ALL\nbob ALL=(ALL) NOPASSWD: ALL\ndeploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart app\n";
        assert_eq!(nopasswd_all(s), vec!["bob ALL=(ALL) NOPASSWD: ALL"]);
    }
}
