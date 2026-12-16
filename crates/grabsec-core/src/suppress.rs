//! Suppression lists for known false positives (`--suppress FILE`).
//!
//! A suppression hides findings that an analyst has reviewed and accepted.
//! Because a security tool must not let findings disappear silently, the
//! design is deliberately strict:
//!
//! * every entry names a rule and gives a `reason`;
//! * blanket entries (`rule = "*"`) are rejected, and a `critical` finding is
//!   only suppressed by an entry with a concrete `location`;
//! * unknown keys are an error, so a typo such as `loction` cannot turn a
//!   narrow entry into a broad one;
//! * entries can expire; expired entries no longer apply and are reported;
//! * the report lists every entry with the number of findings it hid, and
//!   entries that matched nothing are reported as unused.
//!
//! ```toml
//! [[suppress]]
//! rule     = "PROC-003"                      # exact id, or a prefix such as "SUID-*"
//! location = 'C:\ProgramData\GitHub\*'       # optional glob: * any text, ? one character
//! module   = "processes"                     # optional
//! reason   = "GitHub Actions runner agent, verified 2026-12-16"
//! expires  = 2027-06-30                      # optional, TOML date or "YYYY-MM-DD"
//! ```

use std::fmt;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::finding::{Finding, Severity};

#[derive(Debug, thiserror::Error)]
pub enum SuppressError {
    #[error("cannot read suppression file {path}")]
    Io { path: String, source: std::io::Error },
    #[error("invalid suppression file {source_name}: {message}")]
    Parse { source_name: String, message: String },
    #[error("{source_name}: entry {index}: {message}")]
    Invalid { source_name: String, index: usize, message: String },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFile {
    #[serde(default)]
    suppress: Vec<EntrySpec>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum DateLike {
    Date(toml::value::Datetime),
    Text(String),
}

/// An entry as written in a file, before validation. Public so that other
/// files (e.g. `grabsec.toml`) can embed `[[suppress]]` tables.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntrySpec {
    pub rule: String,
    pub location: Option<String>,
    pub module: Option<String>,
    pub reason: String,
    pub expires: Option<DateLike>,
}

/// One validated suppression entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// `file#n`, 1-based, for messages.
    pub source: String,
    pub rule: String,
    pub location: Option<String>,
    pub module: Option<String>,
    pub reason: String,
    /// `YYYY-MM-DD`; the entry applies up to and including this day.
    pub expires: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EntryState {
    /// Applied to the findings of this scan.
    Active,
    /// Past its `expires` date; not applied.
    Expired,
}

impl fmt::Display for EntryState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            EntryState::Active => "active",
            EntryState::Expired => "expired",
        })
    }
}

/// How an entry was used in a scan; part of the report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuppressionUse {
    pub source: String,
    pub rule: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub location: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub module: Option<String>,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub expires: Option<String>,
    pub state: EntryState,
    /// Number of findings this entry hid.
    pub matched: usize,
}

#[derive(Debug, Clone, Default)]
pub struct SuppressionList {
    entries: Vec<Entry>,
}

impl SuppressionList {
    pub fn load(path: &Path) -> Result<Self, SuppressError> {
        let text = std::fs::read_to_string(path)
            .map_err(|source| SuppressError::Io { path: path.display().to_string(), source })?;
        Self::parse(&text, &path.display().to_string())
    }

    pub fn parse(text: &str, source_name: &str) -> Result<Self, SuppressError> {
        let raw: RawFile = toml::from_str(text)
            .map_err(|e| SuppressError::Parse { source_name: source_name.into(), message: e.to_string() })?;
        Self::from_specs(raw.suppress, source_name)
    }

    /// Validate entries that were deserialized elsewhere.
    pub fn from_specs(specs: Vec<EntrySpec>, source_name: &str) -> Result<Self, SuppressError> {
        let mut entries = Vec::with_capacity(specs.len());
        for (i, r) in specs.into_iter().enumerate() {
            let index = i + 1;
            let invalid = |message: String| SuppressError::Invalid { source_name: source_name.into(), index, message };
            let rule = r.rule.trim().to_string();
            validate_rule(&rule).map_err(invalid)?;
            let reason = r.reason.trim().to_string();
            if reason.is_empty() {
                return Err(invalid("`reason` must explain why the finding is accepted".into()));
            }
            let location = r.location.map(|l| l.trim().to_string());
            if let Some(l) = &location
                && (l.is_empty() || l.chars().all(|c| c == '*'))
            {
                return Err(invalid("`location` must not be empty or only `*`; omit it instead".into()));
            }
            let expires = match r.expires {
                None => None,
                Some(d) => Some(normalise_date(d).map_err(invalid)?),
            };
            entries.push(Entry {
                source: format!("{source_name}#{index}"),
                rule,
                location,
                module: r.module.map(|m| m.trim().to_string()).filter(|m| !m.is_empty()),
                reason,
                expires,
            });
        }
        Ok(SuppressionList { entries })
    }

    pub fn merge(&mut self, other: SuppressionList) {
        self.entries.extend(other.entries);
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Split `findings` into kept findings and usage statistics. `today` is
    /// `YYYY-MM-DD`; entries with an earlier `expires` date are not applied.
    /// A finding is counted for the first entry that matches it.
    pub fn apply(&self, findings: Vec<Finding>, today: &str) -> (Vec<Finding>, Vec<SuppressionUse>) {
        let ci = cfg!(windows);
        let states: Vec<EntryState> = self
            .entries
            .iter()
            .map(|e| match &e.expires {
                Some(d) if d.as_str() < today => EntryState::Expired,
                _ => EntryState::Active,
            })
            .collect();
        let mut counts = vec![0usize; self.entries.len()];
        let kept = findings
            .into_iter()
            .filter(|f| {
                let hit =
                    self.entries.iter().enumerate().find(|(i, e)| states[*i] == EntryState::Active && e.matches(f, ci));
                match hit {
                    Some((i, _)) => {
                        counts[i] += 1;
                        false
                    }
                    None => true,
                }
            })
            .collect();
        let uses = self
            .entries
            .iter()
            .zip(states)
            .zip(counts)
            .map(|((e, state), matched)| SuppressionUse {
                source: e.source.clone(),
                rule: e.rule.clone(),
                location: e.location.clone(),
                module: e.module.clone(),
                reason: e.reason.clone(),
                expires: e.expires.clone(),
                state,
                matched,
            })
            .collect();
        (kept, uses)
    }
}

impl Entry {
    /// Does this entry cover `f`? `ci` = case-insensitive location match.
    pub fn matches(&self, f: &Finding, ci: bool) -> bool {
        if !rule_matches(&self.rule, &f.rule_id) {
            return false;
        }
        if let Some(m) = &self.module
            && !m.eq_ignore_ascii_case(&f.module)
        {
            return false;
        }
        match &self.location {
            Some(pat) => f.location.as_deref().is_some_and(|loc| glob_match(pat, loc, ci)),
            // critical findings are never hidden by an entry without location
            None => f.severity < Severity::Critical,
        }
    }
}

fn validate_rule(rule: &str) -> Result<(), String> {
    let base = rule.strip_suffix('*').unwrap_or(rule);
    if base.is_empty() {
        return Err("`rule` must name a rule id (blanket `*` is not allowed)".into());
    }
    if !base.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err(format!("`rule` {rule:?} is not a rule id (letters, digits, `-`; optional trailing `*`)"));
    }
    if rule.ends_with('*') && base.len() < 3 {
        return Err(format!("`rule` prefix {rule:?} is too broad (at least 3 characters before `*`)"));
    }
    Ok(())
}

fn rule_matches(pattern: &str, id: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => id.len() >= prefix.len() && id[..prefix.len()].eq_ignore_ascii_case(prefix),
        None => pattern.eq_ignore_ascii_case(id),
    }
}

fn normalise_date(d: DateLike) -> Result<String, String> {
    let s = match d {
        DateLike::Date(dt) => {
            if dt.time.is_some() || dt.offset.is_some() {
                return Err("`expires` must be a date without time, e.g. 2027-06-30".into());
            }
            dt.to_string()
        }
        DateLike::Text(t) => t.trim().to_string(),
    };
    let b = s.as_bytes();
    let ok = b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b.iter().enumerate().all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit())
        && (1..=12).contains(&s[5..7].parse::<u8>().unwrap_or(0))
        && (1..=31).contains(&s[8..10].parse::<u8>().unwrap_or(0));
    if ok { Ok(s) } else { Err(format!("`expires` {s:?} is not a date in the form YYYY-MM-DD")) }
}

/// Glob match: `*` matches any text (including path separators), `?` one
/// character, everything else literally.
pub fn glob_match(pattern: &str, text: &str, case_insensitive: bool) -> bool {
    let norm = |s: &str| -> Vec<char> {
        if case_insensitive { s.chars().flat_map(char::to_lowercase).collect() } else { s.chars().collect() }
    };
    let (p, t) = (norm(pattern), norm(text));
    let (mut pi, mut ti) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || (p[pi] != '*' && p[pi] == t[ti])) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some((pi, ti));
            pi += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|c| *c == '*')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{AnalysisKind, Category};

    fn finding(rule: &str, sev: Severity, module: &str, loc: Option<&str>) -> Finding {
        let mut f = Finding::new(rule, sev, AnalysisKind::Static, Category::Hardening, "t");
        f.module = module.into();
        f.location = loc.map(String::from);
        f
    }

    #[test]
    fn bundled_example_is_valid() {
        let l = SuppressionList::parse(include_str!("../../../rules/suppress.example.toml"), "example").unwrap();
        assert_eq!(l.entries().len(), 3);
    }

    #[test]
    fn glob() {
        assert!(glob_match("/usr/bin/*", "/usr/bin/at", false));
        assert!(glob_match("*at", "/usr/bin/at", false));
        assert!(glob_match("/usr/b?n/at", "/usr/bin/at", false));
        assert!(glob_match("a*b*c", "a__b__b__c", false));
        assert!(!glob_match("/usr/bin/*", "/usr/sbin/at", false));
        assert!(!glob_match("/usr/bin/at", "/usr/bin/atq", false));
        assert!(glob_match(r"C:\ProgramData\GitHub\*", r"c:\programdata\github\agent.exe", true));
        assert!(!glob_match(r"C:\ProgramData\GitHub\*", r"c:\programdata\github\agent.exe", false));
        assert!(glob_match("*", "", false));
    }

    #[test]
    fn parses_full_entry_and_dates() {
        let l = SuppressionList::parse(
            r#"
            [[suppress]]
            rule = "SUID-*"
            location = "/usr/bin/*"
            module = "suid"
            reason = "distribution defaults"
            expires = 2027-06-30

            [[suppress]]
            rule = "SSH-003"
            reason = "lab host"
            expires = "2027-01-01"
            "#,
            "s.toml",
        )
        .unwrap();
        assert_eq!(l.entries().len(), 2);
        assert_eq!(l.entries()[0].expires.as_deref(), Some("2027-06-30"));
        assert_eq!(l.entries()[1].expires.as_deref(), Some("2027-01-01"));
        assert_eq!(l.entries()[1].source, "s.toml#2");
    }

    #[test]
    fn rejects_dangerous_or_sloppy_entries() {
        let bad = [
            ("rule = \"*\"\nreason = \"x\"", "blanket"),
            ("rule = \"SU*\"\nreason = \"x\"", "too broad"),
            ("rule = \"SSH-001\"\nreason = \"  \"", "reason"),
            ("rule = \"SSH-001\"", "missing field"),
            ("rule = \"SSH-001\"\nreason = \"x\"\nloction = \"/x\"", "unknown field"),
            ("rule = \"SSH-001\"\nreason = \"x\"\nlocation = \"*\"", "location"),
            ("rule = \"SSH-001\"\nreason = \"x\"\nexpires = \"30.06.2027\"", "YYYY-MM-DD"),
            ("rule = \"SSH-001\"\nreason = \"x\"\nexpires = 2027-06-30T10:00:00", "without time"),
            ("rule = \"SSH 001\"\nreason = \"x\"", "not a rule id"),
        ];
        for (body, want) in bad {
            let err = SuppressionList::parse(&format!("[[suppress]]\n{body}\n"), "s").unwrap_err().to_string();
            assert!(err.contains(want), "{body:?}: {err}");
        }
        assert!(SuppressionList::parse("[[supress]]\nrule = \"X-1\"\nreason = \"x\"\n", "s").is_err());
        assert!(SuppressionList::parse("", "s").unwrap().is_empty());
    }

    #[test]
    fn matching_rules() {
        let l = SuppressionList::parse(
            r#"
            [[suppress]]
            rule = "SUID-*"
            location = "/usr/bin/*"
            reason = "a"

            [[suppress]]
            rule = "ssh-003"
            module = "ssh-config"
            reason = "b"
            "#,
            "s",
        )
        .unwrap();
        let e = &l.entries();
        assert!(e[0].matches(&finding("SUID-003", Severity::Medium, "suid", Some("/usr/bin/at")), false));
        assert!(!e[0].matches(&finding("SUID-003", Severity::Medium, "suid", Some("/opt/x")), false));
        assert!(!e[0].matches(&finding("SUID-003", Severity::Medium, "suid", None), false));
        assert!(!e[0].matches(&finding("SSH-003", Severity::Low, "ssh-config", Some("/usr/bin/x")), false));
        assert!(e[1].matches(&finding("SSH-003", Severity::Low, "ssh-config", None), false));
        assert!(!e[1].matches(&finding("SSH-003", Severity::Low, "other", None), false));
    }

    #[test]
    fn critical_needs_location() {
        let l = SuppressionList::parse(
            "[[suppress]]\nrule = \"MAL-HASH-001\"\nreason = \"x\"\n\n\
             [[suppress]]\nrule = \"MAL-HASH-001\"\nlocation = \"/srv/samples/*\"\nreason = \"malware lab\"\n",
            "s",
        )
        .unwrap();
        let e = l.entries();
        assert!(!e[0].matches(&finding("MAL-HASH-001", Severity::Critical, "hash-scan", Some("/tmp/x")), false));
        assert!(e[0].matches(&finding("MAL-HASH-001", Severity::High, "hash-scan", Some("/tmp/x")), false));
        assert!(e[1].matches(&finding("MAL-HASH-001", Severity::Critical, "hash-scan", Some("/srv/samples/a")), false));
    }

    #[test]
    fn apply_counts_expiry_and_first_match() {
        let l = SuppressionList::parse(
            r#"
            [[suppress]]
            rule = "SUID-003"
            reason = "first"

            [[suppress]]
            rule = "SUID-*"
            reason = "second, shadowed"

            [[suppress]]
            rule = "SSH-001"
            reason = "old"
            expires = 2026-12-15

            [[suppress]]
            rule = "SSH-002"
            reason = "today still valid"
            expires = 2026-12-16
            "#,
            "s",
        )
        .unwrap();
        let fs = vec![
            finding("SUID-003", Severity::Medium, "suid", Some("/a")),
            finding("SUID-003", Severity::Medium, "suid", Some("/b")),
            finding("SSH-001", Severity::Medium, "ssh-config", None),
            finding("SSH-002", Severity::High, "ssh-config", None),
            finding("ACC-006", Severity::High, "accounts", None),
        ];
        let (kept, uses) = l.apply(fs, "2026-12-16");
        let ids: Vec<&str> = kept.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(ids, ["SSH-001", "ACC-006"]);
        assert_eq!(uses.iter().map(|u| u.matched).collect::<Vec<_>>(), [2, 0, 0, 1]);
        assert_eq!(uses[2].state, EntryState::Expired);
        assert_eq!(uses[3].state, EntryState::Active);
    }
}
