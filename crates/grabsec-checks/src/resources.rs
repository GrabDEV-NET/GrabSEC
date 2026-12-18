//! Signatures and IOC data shared by the modules.
//!
//! Built-in data (from the repository's `rules/` directory) is embedded at
//! compile time so a single static binary works out of the box. User data is
//! loaded at runtime with `--hashes`, `--rules` and `--ioc-ips` and is
//! *added* to the built-in data (disable built-ins with `--no-builtin`).

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use grabsec_signatures::HashDb;
use grabsec_signatures::feeds::FeedHeader;
use grabsec_signatures::yara::RuleSet;

// The rule files are embedded XOR-masked (see build.rs) so that the binary
// does not contain its own signatures in clear text and match itself.
const KEY: &[u8] = b"GrabSEC/rules-mask/v1";
const BUILTIN_HASHES: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/hashes.bin"));
const BUILTIN_YARA: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/yara.bin"));
const BUILTIN_PORTS: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/ports.bin"));
const BUILTIN_ARTIFACTS: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/artifacts.bin"));

fn unmask(data: &[u8]) -> String {
    let plain: Vec<u8> = data.iter().enumerate().map(|(i, b)| b ^ KEY[i % KEY.len()] ^ (i as u8)).collect();
    String::from_utf8(plain).expect("built-in rule files are UTF-8")
}

#[derive(Debug, Clone, Default)]
pub struct ResourceOptions {
    pub hash_paths: Vec<PathBuf>,
    pub rule_paths: Vec<PathBuf>,
    pub ioc_ip_paths: Vec<PathBuf>,
    /// Do not load the embedded default rules/hashes.
    pub no_builtin: bool,
}

#[derive(Debug, Default)]
pub struct Resources {
    pub hashdb: HashDb,
    pub rules: RuleSet,
    pub suspicious_ports: BTreeMap<u16, String>,
    pub ioc_ips: HashMap<IpAddr, String>,
    pub rootkit_artifacts: Vec<(String, String)>,
    /// Problems while loading (bad rule files, unreadable lists).
    pub warnings: Vec<String>,
}

/// `key;value` lines, `#` comments.
fn parse_kv_lines(text: &str) -> Vec<(String, String)> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| match l.split_once(';') {
            Some((k, v)) => (k.trim().to_string(), v.trim().to_string()),
            None => (l.to_string(), String::new()),
        })
        .collect()
}

impl Resources {
    /// Only the embedded defaults (used by tests and `--no-builtin=false`).
    pub fn builtin() -> Self {
        let mut r = Resources::default();
        r.load_builtin();
        r
    }

    fn load_builtin(&mut self) {
        self.hashdb.load_str(&unmask(BUILTIN_HASHES), "builtin");
        match RuleSet::compile_str(&unmask(BUILTIN_YARA), "builtin:grabsec-default.yar") {
            Ok(rs) => self.rules.merge(rs),
            Err(e) => self.warnings.push(format!("built-in YARA rules failed to compile: {e}")),
        }
    }

    pub fn load(opts: &ResourceOptions) -> Self {
        let mut r = Resources::default();
        if !opts.no_builtin {
            r.load_builtin();
        }
        // ports and artifacts are heuristics data, always loaded
        for (k, v) in parse_kv_lines(&unmask(BUILTIN_PORTS)) {
            if let Ok(p) = k.parse() {
                r.suspicious_ports.insert(p, v);
            }
        }
        r.rootkit_artifacts = parse_kv_lines(&unmask(BUILTIN_ARTIFACTS));

        for p in &opts.hash_paths {
            match r.hashdb.load_path(p) {
                Ok(st) if st.added == 0 && st.not_listed > 0 => r.warnings.push(format!(
                    "{}: all {} rows are labelled benign or unlabelled, nothing listed",
                    p.display(),
                    st.not_listed
                )),
                Ok(st) if st.added == 0 => r.warnings.push(format!("{}: no hashes found", p.display())),
                Ok(_) => {}
                Err(e) => r.warnings.push(format!("hash list {e}")),
            }
        }
        for p in &opts.rule_paths {
            let (rs, warns) = RuleSet::load_path(p);
            if rs.is_empty() && warns.is_empty() {
                r.warnings.push(format!("{}: no YARA rules found", p.display()));
            }
            r.rules.merge(rs);
            r.warnings.extend(warns);
        }
        for p in &opts.ioc_ip_paths {
            r.load_ioc_ips(p);
        }
        r
    }

    fn load_ioc_ips(&mut self, p: &Path) {
        match std::fs::read_to_string(p) {
            Ok(t) => {
                if let Some(h) = t.lines().take(64).find_map(FeedHeader::detect) {
                    let before = self.ioc_ips.len();
                    for line in t.lines().filter(|l| !l.trim_start().starts_with('#')) {
                        if let Some((ip, why)) = h.ip_entry(line) {
                            self.ioc_ips.entry(ip).or_insert(why);
                        }
                    }
                    if self.ioc_ips.len() == before {
                        self.warnings.push(format!(
                            "{}: no ip:port indicators in {} export",
                            p.display(),
                            h.feed.label()
                        ));
                    }
                    return;
                }
                for (k, v) in parse_kv_lines(&t) {
                    match k.parse::<IpAddr>() {
                        Ok(ip) => {
                            self.ioc_ips.insert(ip, if v.is_empty() { p.display().to_string() } else { v });
                        }
                        Err(_) => self.warnings.push(format!("{}: invalid IP '{k}'", p.display())),
                    }
                }
            }
            Err(e) => self.warnings.push(format!("{}: {e}", p.display())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_data_loads_cleanly() {
        let r = Resources::load(&ResourceOptions::default());
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);
        assert_eq!(r.hashdb.len(), 3);
        assert!(r.rules.len() >= 5);
        assert_eq!(r.suspicious_ports.get(&4444).map(String::as_str), Some("Metasploit default handler"));
        assert!(r.rootkit_artifacts.iter().any(|(p, _)| p.contains("libkeyutils")));
    }

    #[test]
    fn embedded_rules_unmask_to_repository_files() {
        let yar = include_str!("../../../rules/yara/grabsec-default.yar");
        assert_eq!(unmask(BUILTIN_YARA), yar);
        // masked bytes must not contain the rule text
        assert!(!BUILTIN_YARA.windows(4).any(|w| w == b"rule"));
    }

    #[test]
    fn escaped_credential_theft_rule_still_matches() {
        // assembled at runtime: no plaintext tool strings in the repository
        let sample = ["SEK", "URLSA::logon", "passwords ... ", "privi", "lege::debug"].concat();
        let r = Resources::builtin();
        let hits = r.rules.scan(sample.as_bytes());
        assert!(hits.iter().any(|m| m.rule == "GrabSEC_Mimikatz_Strings"), "{hits:?}");
        assert!(r.rules.scan(b"sekur lsa privilege").iter().all(|m| m.rule != "GrabSEC_Mimikatz_Strings"));
    }

    #[test]
    fn no_builtin_and_ioc_ips() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("ips.txt");
        std::fs::write(&f, "# c\n203.0.113.7;test C2\nnot-an-ip\n2001:db8::1\n").unwrap();
        let r = Resources::load(&ResourceOptions { ioc_ip_paths: vec![f], no_builtin: true, ..Default::default() });
        assert!(r.hashdb.is_empty() && r.rules.is_empty());
        assert_eq!(r.ioc_ips.len(), 2);
        assert_eq!(r.warnings.len(), 1);
    }

    #[test]
    fn threatfox_export_as_ioc_ips() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("threatfox.csv");
        std::fs::write(
            &f,
            r#"################
# ThreatFox IOCs: recent additions - CSV format
#
# "first_seen_utc","ioc_id","ioc_value","ioc_type","threat_type","fk_malware","malware_alias","malware_printable","last_seen_utc","confidence_level","is_compromised","reference","tags","anonymous","reporter"
"2026-12-17 11:05:34", "1", "198.51.100.7:8187", "ip:port", "botnet_cc", "win.vidar", "None", "Vidar", "", "100", "False", "None", "vidar", "0", "x"
"2026-12-17 11:05:35", "2", "198.51.100.7:443", "ip:port", "botnet_cc", "win.vidar", "None", "Vidar", "", "100", "False", "None", "vidar", "0", "x"
"2026-12-17 11:05:36", "3", "evil.example", "domain", "botnet_cc", "win.vidar", "None", "Vidar", "", "100", "False", "None", "vidar", "0", "x"
"#,
        )
        .unwrap();
        let r = Resources::load(&ResourceOptions { ioc_ip_paths: vec![f], no_builtin: true, ..Default::default() });
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);
        assert_eq!(r.ioc_ips.len(), 1);
        let why = &r.ioc_ips[&"198.51.100.7".parse::<IpAddr>().unwrap()];
        assert_eq!(why, "Vidar botnet_cc (ThreatFox), port 8187, confidence 100%");
    }
}
