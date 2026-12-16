//! `linux-pkg-integrity`: verify installed binaries against the package
//! manager's checksums (static). Currently dpkg (Debian/Ubuntu); RPM is on
//! the roadmap.
//!
//! Caveat: the checksum database lives on the same disk. An attacker with
//! root can update it too – use `integrity-baseline` with an off-host
//! baseline for stronger guarantees.

use std::collections::HashSet;
use std::path::Path;

use grabsec_core::module::ModuleError;
use grabsec_core::{AnalysisKind, Category, CheckModule, Finding, ModuleOutput, OsFamily, ScanContext, Severity};
use grabsec_signatures::hashing::{Wanted, hash_file};

pub struct PkgIntegrity;

/// Only verify security-relevant locations (fast, high signal).
pub fn is_monitored(rel: &str) -> bool {
    const PREFIXES: &[&str] = &["usr/bin/", "usr/sbin/", "bin/", "sbin/", "usr/lib/openssh/", "usr/libexec/"];
    PREFIXES.iter().any(|p| rel.starts_with(p))
        || (rel.contains("/security/pam_") && rel.ends_with(".so"))
        || rel.contains("libkeyutils.so")
        || rel.contains("/libpam.so")
}

/// Parse `/var/lib/dpkg/diversions` (triplets: original, diverted-to, package).
pub fn parse_diversions(text: &str) -> HashSet<String> {
    text.lines().step_by(3).map(|l| l.trim_start_matches('/').to_string()).collect()
}

/// Parse a dpkg `.md5sums` file: `<md5>  <relative path>`.
pub fn parse_md5sums(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|l| {
            let (h, p) = l.split_once("  ")?;
            (h.len() == 32).then(|| (h.to_string(), p.trim().to_string()))
        })
        .collect()
}

impl CheckModule for PkgIntegrity {
    fn id(&self) -> &'static str {
        "linux-pkg-integrity"
    }
    fn is_expensive(&self) -> bool {
        true
    }
    fn description(&self) -> &'static str {
        "Verify system binaries and PAM modules against dpkg checksums (detects trojanised binaries)"
    }
    fn category(&self) -> Category {
        Category::Integrity
    }
    fn analysis(&self) -> AnalysisKind {
        AnalysisKind::Static
    }
    fn os_families(&self) -> &'static [OsFamily] {
        &[OsFamily::Linux]
    }

    fn run(&self, _ctx: &ScanContext<'_>) -> Result<ModuleOutput, ModuleError> {
        let info = Path::new("/var/lib/dpkg/info");
        if !info.is_dir() {
            return Ok(ModuleOutput::skip("no dpkg database (RPM verification is not implemented yet)"));
        }
        let mut out = ModuleOutput::new();
        let diverted =
            std::fs::read_to_string("/var/lib/dpkg/diversions").map(|t| parse_diversions(&t)).unwrap_or_default();
        let mut seen = HashSet::new();
        let mut unreadable = 0;
        let mut files: Vec<_> = std::fs::read_dir(info)?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "md5sums"))
            .collect();
        files.sort();
        for f in files {
            let pkg = f.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
            let Ok(text) = std::fs::read_to_string(&f) else { continue };
            for (md5, rel) in parse_md5sums(&text) {
                if !is_monitored(&rel) || diverted.contains(&rel) {
                    continue;
                }
                let abs = format!("/{rel}");
                // merged-/usr: /bin/x and /usr/bin/x are the same file
                let key = std::fs::canonicalize(&abs).map(|p| p.display().to_string()).unwrap_or(abs.clone());
                if !seen.insert(key) {
                    continue;
                }
                let h = match hash_file(Path::new(&abs), Wanted { md5: true, sha1: false, sha256: true }) {
                    Ok(h) => h,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(_) => {
                        unreadable += 1;
                        continue;
                    }
                };
                out.inspected += 1;
                if h.md5.as_deref() != Some(md5.as_str()) {
                    out.push(
                        Finding::new("PKG-001", Severity::High, AnalysisKind::Static, Category::Integrity, "Packaged file differs from package checksum")
                            .location(abs)
                            .reason("The file's content does not match the checksum recorded by its package. Trojanised system binaries (ssh, sshd, ps, login, PAM modules) are a common rootkit technique. Benign causes: manual edits, prelink, or a failed upgrade.")
                            .evidence("package", &pkg)
                            .evidence("expected_md5", &md5)
                            .evidence_opt("actual_md5", h.md5.as_ref())
                            .evidence_opt("sha256", h.sha256.as_ref())
                            .recommendation("Compare with a fresh copy from the package mirror (apt-get download) and analyse the difference."),
                    );
                }
            }
        }
        if unreadable > 0 {
            out.limit(format!("{unreadable} packaged files not readable"));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn md5sums_and_filters() {
        let v = parse_md5sums("d41d8cd98f00b204e9800998ecf8427e  usr/bin/ls\nbad line\n");
        assert_eq!(v, vec![("d41d8cd98f00b204e9800998ecf8427e".into(), "usr/bin/ls".into())]);
        assert!(is_monitored("usr/sbin/sshd"));
        assert!(is_monitored("usr/lib/x86_64-linux-gnu/security/pam_unix.so"));
        assert!(!is_monitored("usr/share/doc/ls/README"));
        let d = parse_diversions("/usr/bin/foo\n/usr/bin/foo.distrib\npkg\n/bin/sh\n/bin/sh.distrib\ndash\n");
        assert!(d.contains("usr/bin/foo") && d.contains("bin/sh") && d.len() == 2);
    }
}
