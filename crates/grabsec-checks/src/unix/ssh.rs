//! `ssh-config`: OpenSSH server hardening (static).

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use grabsec_core::module::ModuleError;
use grabsec_core::{AnalysisKind, Category, CheckModule, Finding, ModuleOutput, OsFamily, ScanContext, Severity};

/// Effective global sshd settings: first value wins (sshd semantics),
/// `Include` is followed, parsing stops at the first `Match` block.
#[derive(Debug, Default, Clone)]
pub struct SshdConfig {
    pub values: HashMap<String, String>,
    pub files: Vec<PathBuf>,
}

impl SshdConfig {
    pub fn get(&self, key: &str) -> Option<&str> {
        self.values.get(&key.to_ascii_lowercase()).map(String::as_str)
    }
}

/// Expand a simple Include pattern (only `*` in the file name supported).
fn expand_include(pattern: &str, base: &Path) -> Vec<PathBuf> {
    let p = if Path::new(pattern).is_absolute() { PathBuf::from(pattern) } else { base.join(pattern) };
    let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    if !name.contains('*') {
        return vec![p];
    }
    let (pre, suf) = name.split_once('*').unwrap_or((&name, ""));
    let dir = p.parent().unwrap_or(Path::new("/"));
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|f| {
                    let n = f.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                    n.starts_with(pre) && n.ends_with(suf) && n.len() >= pre.len() + suf.len()
                })
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

/// Parse text; `include` resolves Include directives (injected for tests).
pub fn parse_sshd(text: &str, cfg: &mut SshdConfig, include: &mut dyn FnMut(&str) -> Vec<String>, depth: u8) -> bool {
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let (k, v) = match l.split_once(|c: char| c.is_whitespace() || c == '=') {
            Some((k, v)) => (k.trim().to_ascii_lowercase(), v.trim().trim_start_matches('=').trim().to_string()),
            None => continue,
        };
        if k == "match" {
            return false; // global section ends
        }
        if k == "include" {
            if depth < 8 {
                for inc in v.split_whitespace() {
                    for t in include(inc) {
                        if !parse_sshd(&t, cfg, include, depth + 1) {
                            return false;
                        }
                    }
                }
            }
            continue;
        }
        cfg.values.entry(k).or_insert(v);
    }
    true
}

pub fn load_sshd(path: &Path) -> Option<SshdConfig> {
    let text = std::fs::read_to_string(path).ok()?;
    let mut cfg = SshdConfig { files: vec![path.to_path_buf()], ..Default::default() };
    let base = path.parent().unwrap_or(Path::new("/etc/ssh")).to_path_buf();
    let mut files = Vec::new();
    let mut inc = |pat: &str| {
        expand_include(pat, &base)
            .into_iter()
            .filter_map(|p| {
                let t = std::fs::read_to_string(&p).ok()?;
                files.push(p);
                Some(t)
            })
            .collect()
    };
    parse_sshd(&text, &mut cfg, &mut inc, 0);
    cfg.files.extend(files);
    Some(cfg)
}

/// Evaluate settings; returns `(rule_id, severity, title, reason)`.
pub fn evaluate(cfg: &SshdConfig) -> Vec<(&'static str, Severity, String, String)> {
    let mut v = Vec::new();
    let yes = |k: &str| cfg.get(k).is_some_and(|x| x.eq_ignore_ascii_case("yes"));
    if yes("permitrootlogin") {
        v.push(("SSH-001", Severity::Medium, "SSH allows root login with password".into(),
            "PermitRootLogin yes allows direct root logins including password authentication, which invites brute force. Use 'prohibit-password' or 'no'.".into()));
    }
    if yes("permitemptypasswords") {
        v.push((
            "SSH-002",
            Severity::High,
            "SSH permits empty passwords".into(),
            "PermitEmptyPasswords yes allows logins to accounts without a password.".into(),
        ));
    }
    match cfg.get("passwordauthentication") {
        Some(x) if x.eq_ignore_ascii_case("no") => {}
        explicit => v.push((
            "SSH-003",
            Severity::Low,
            "SSH password authentication enabled".into(),
            format!(
                "PasswordAuthentication is {} – passwords can be brute-forced; key-based authentication is stronger.",
                if explicit.is_some() { "set to yes" } else { "not set (OpenSSH default: yes)" }
            ),
        )),
    }
    if yes("permituserenvironment") {
        v.push(("SSH-004", Severity::Medium, "SSH PermitUserEnvironment enabled".into(),
            "Users can set environment variables such as LD_PRELOAD via ~/.ssh/environment, which can be abused for persistence or to bypass restrictions.".into()));
    }
    if let Some(akf) = cfg.get("authorizedkeysfile") {
        let unusual = akf.split_whitespace().any(|f| {
            !matches!(
                f,
                ".ssh/authorized_keys"
                    | ".ssh/authorized_keys2"
                    | "%h/.ssh/authorized_keys"
                    | "%h/.ssh/authorized_keys2"
            )
        });
        if unusual {
            v.push(("SSH-005", Severity::Medium, "Non-standard AuthorizedKeysFile location".into(),
                format!("AuthorizedKeysFile is '{akf}'. Additional key files are a known trick to hide backdoor keys from administrators.")));
        }
    }
    if let Some(cmd) = cfg.get("authorizedkeyscommand")
        && !cmd.eq_ignore_ascii_case("none")
    {
        v.push((
            "SSH-006",
            Severity::Low,
            "AuthorizedKeysCommand configured".into(),
            format!("Keys are fetched by running '{cmd}'. Legitimate for central key management; verify the command."),
        ));
    }
    let weak = |k: &str, needles: &[&str]| {
        cfg.get(k).filter(|x| needles.iter().any(|n| x.to_ascii_lowercase().contains(n))).map(String::from)
    };
    if let Some(c) = weak("ciphers", &["cbc", "arcfour", "3des"]) {
        v.push((
            "SSH-007",
            Severity::Low,
            "Weak SSH ciphers enabled".into(),
            format!("Ciphers includes legacy algorithms: {c}"),
        ));
    }
    if let Some(c) = weak("kexalgorithms", &["group1-sha1", "group-exchange-sha1"]) {
        v.push((
            "SSH-008",
            Severity::Low,
            "Weak SSH key exchange enabled".into(),
            format!("KexAlgorithms includes SHA-1 based algorithms: {c}"),
        ));
    }
    if cfg.get("protocol").is_some_and(|p| p.contains('1')) {
        v.push((
            "SSH-009",
            Severity::Medium,
            "SSH protocol 1 configured".into(),
            "Protocol 1 is broken. Modern OpenSSH ignores it, but its presence indicates an outdated configuration."
                .into(),
        ));
    }
    v
}

pub struct SshConfig;

impl CheckModule for SshConfig {
    fn id(&self) -> &'static str {
        "ssh-config"
    }
    fn description(&self) -> &'static str {
        "OpenSSH server configuration hardening (root login, passwords, key files, weak crypto)"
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

    fn run(&self, _ctx: &ScanContext<'_>) -> Result<ModuleOutput, ModuleError> {
        let candidates = ["/etc/ssh/sshd_config", "/usr/local/etc/ssh/sshd_config", "/private/etc/ssh/sshd_config"];
        let Some(path) = candidates.iter().map(Path::new).find(|p| p.exists()) else {
            return Ok(ModuleOutput::skip("no sshd_config found (OpenSSH server not installed?)"));
        };
        let mut out = ModuleOutput::new();
        let Some(cfg) = load_sshd(path) else {
            out.limit(format!("{} not readable", path.display()));
            return Ok(out);
        };
        out.inspected = cfg.files.len() as u64;
        let files = cfg.files.iter().map(|f| f.display().to_string()).collect::<Vec<_>>().join(", ");
        for (id, sev, title, reason) in evaluate(&cfg) {
            out.push(
                Finding::new(id, sev, AnalysisKind::Static, Category::Hardening, title)
                    .location(path.display().to_string())
                    .reason(reason)
                    .evidence("files", &files)
                    .recommendation(
                        "Adjust sshd_config and reload sshd; Match blocks are not evaluated by this check.",
                    ),
            );
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(main: &str, inc: &str) -> SshdConfig {
        let mut cfg = SshdConfig::default();
        let inc = inc.to_string();
        let mut f = |_p: &str| vec![inc.clone()];
        parse_sshd(main, &mut cfg, &mut f, 0);
        cfg
    }

    #[test]
    fn first_value_wins_and_include_order() {
        // Debian puts Include first so drop-ins override the main file.
        let c =
            parse("Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication yes\n", "PasswordAuthentication no\n");
        assert_eq!(c.get("PasswordAuthentication"), Some("no"));
        let ids: Vec<_> = evaluate(&c).iter().map(|x| x.0).collect();
        assert!(!ids.contains(&"SSH-003"));
    }

    #[test]
    fn match_block_ends_global_section() {
        let c = parse("PermitRootLogin no\nMatch User bob\n  PermitRootLogin yes\n", "");
        assert_eq!(c.get("permitrootlogin"), Some("no"));
    }

    #[test]
    fn insecure_config_is_flagged() {
        let c = parse(
            "PermitRootLogin yes\nPermitEmptyPasswords yes\nPermitUserEnvironment yes\n\
             AuthorizedKeysFile .ssh/authorized_keys /var/tmp/.k\nCiphers aes128-cbc,aes256-ctr\nKexAlgorithms=diffie-hellman-group1-sha1\n",
            "",
        );
        let ids: Vec<_> = evaluate(&c).iter().map(|x| x.0).collect();
        for id in ["SSH-001", "SSH-002", "SSH-003", "SSH-004", "SSH-005", "SSH-007", "SSH-008"] {
            assert!(ids.contains(&id), "{id} missing in {ids:?}");
        }
    }

    #[test]
    fn hardened_config_is_clean() {
        let c = parse(
            "PermitRootLogin prohibit-password\nPasswordAuthentication no\nAuthorizedKeysFile .ssh/authorized_keys\n",
            "",
        );
        assert!(evaluate(&c).is_empty());
    }

    #[test]
    fn include_glob() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("a.conf"), "x").unwrap();
        std::fs::write(d.path().join("b.conf"), "x").unwrap();
        std::fs::write(d.path().join("c.txt"), "x").unwrap();
        let v = expand_include("*.conf", d.path());
        assert_eq!(v.len(), 2);
    }
}
