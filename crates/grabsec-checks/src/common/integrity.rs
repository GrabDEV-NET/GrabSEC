//! `integrity-baseline`: compare critical files against a saved baseline.
//!
//! Workflow: `grabsec baseline create --out base.json` on a known-good
//! system, store the file **off the host** (an attacker with root can modify
//! anything stored locally), later run `grabsec scan --baseline base.json`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use grabsec_core::fswalk::{self, WalkOptions};
use grabsec_core::module::ModuleError;
use grabsec_core::{AnalysisKind, Category, CheckModule, Finding, ModuleOutput, ScanContext, Severity};
use grabsec_signatures::hashing::{Wanted, hash_file};
use serde::{Deserialize, Serialize};

pub const BASELINE_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineEntry {
    /// SHA-256 of the content, or `symlink:<target>` for symlinks.
    pub sha256: String,
    pub size: u64,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub mode: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub uid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub gid: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Baseline {
    pub version: u32,
    pub created_at: String,
    pub host: String,
    pub roots: Vec<String>,
    pub entries: BTreeMap<String, BaselineEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    Modified { path: String, old: String, new: String },
    PermissionsChanged { path: String, old: Option<u32>, new: Option<u32>, setuid_added: bool },
    OwnerChanged { path: String, old: (Option<u32>, Option<u32>), new: (Option<u32>, Option<u32>) },
    Added { path: String },
    Removed { path: String },
}

fn entry_for(path: &Path, meta: &std::fs::Metadata) -> Option<BaselineEntry> {
    let sha256 = if meta.file_type().is_symlink() {
        format!("symlink:{}", std::fs::read_link(path).ok()?.display())
    } else if meta.is_file() {
        hash_file(path, Wanted::SHA256).ok()?.sha256?
    } else {
        return None;
    };
    #[cfg(unix)]
    let (mode, uid, gid) = {
        use std::os::unix::fs::MetadataExt;
        (Some(meta.mode() & 0o7777), Some(meta.uid()), Some(meta.gid()))
    };
    #[cfg(not(unix))]
    let (mode, uid, gid) = (None, None, None);
    Some(BaselineEntry { sha256, size: meta.len(), mode, uid, gid })
}

/// Hash all files below `roots`. Returns the baseline and the number of
/// unreadable entries.
pub fn create_baseline(roots: &[PathBuf], max_depth: usize, host: &str) -> (Baseline, u64) {
    let mut entries = BTreeMap::new();
    let mut unreadable = 0;
    let opts = WalkOptions { max_depth, same_filesystem: false, ..WalkOptions::default() };
    for root in roots {
        let st = fswalk::walk(root, &opts, &mut |e| match entry_for(e.path, e.meta) {
            Some(en) => {
                entries.insert(e.path.display().to_string(), en);
            }
            None if e.meta.is_file() => unreadable += 1,
            None => {}
        });
        unreadable += st.denied;
    }
    (
        Baseline {
            version: BASELINE_VERSION,
            created_at: humantime::format_rfc3339_seconds(std::time::SystemTime::now()).to_string(),
            host: host.to_string(),
            roots: roots.iter().map(|r| r.display().to_string()).collect(),
            entries,
        },
        unreadable,
    )
}

/// Pure comparison of two snapshots.
pub fn diff(old: &BTreeMap<String, BaselineEntry>, new: &BTreeMap<String, BaselineEntry>) -> Vec<Change> {
    let mut v = Vec::new();
    for (path, o) in old {
        match new.get(path) {
            None => v.push(Change::Removed { path: path.clone() }),
            Some(n) => {
                if o.sha256 != n.sha256 {
                    v.push(Change::Modified { path: path.clone(), old: o.sha256.clone(), new: n.sha256.clone() });
                }
                if o.mode != n.mode {
                    let suid = |m: Option<u32>| m.is_some_and(|m| m & 0o6000 != 0);
                    v.push(Change::PermissionsChanged {
                        path: path.clone(),
                        old: o.mode,
                        new: n.mode,
                        setuid_added: suid(n.mode) && !suid(o.mode),
                    });
                }
                if (o.uid, o.gid) != (n.uid, n.gid) {
                    v.push(Change::OwnerChanged { path: path.clone(), old: (o.uid, o.gid), new: (n.uid, n.gid) });
                }
            }
        }
    }
    for path in new.keys() {
        if !old.contains_key(path) {
            v.push(Change::Added { path: path.clone() });
        }
    }
    v
}

pub struct IntegrityBaseline;

impl CheckModule for IntegrityBaseline {
    fn id(&self) -> &'static str {
        "integrity-baseline"
    }
    fn is_expensive(&self) -> bool {
        true
    }
    fn description(&self) -> &'static str {
        "Compare critical system files with a previously created baseline (--baseline)"
    }
    fn category(&self) -> Category {
        Category::Integrity
    }
    fn analysis(&self) -> AnalysisKind {
        AnalysisKind::Static
    }

    fn run(&self, ctx: &ScanContext<'_>) -> Result<ModuleOutput, ModuleError> {
        let Some(path) = &ctx.config.baseline else {
            return Ok(ModuleOutput::skip("no --baseline given (create one with `grabsec baseline create`)"));
        };
        let text =
            std::fs::read_to_string(path).map_err(|e| format!("cannot read baseline {}: {e}", path.display()))?;
        let base: Baseline = serde_json::from_str(&text).map_err(|e| format!("invalid baseline file: {e}"))?;
        if base.version != BASELINE_VERSION {
            return Err(format!("unsupported baseline version {}", base.version).into());
        }
        let roots: Vec<PathBuf> = base.roots.iter().map(PathBuf::from).collect();
        let (current, unreadable) = create_baseline(&roots, ctx.config.max_depth.max(16), &base.host);
        let mut out = ModuleOutput::new();
        out.inspected = current.entries.len() as u64;
        if unreadable > 0 {
            out.limit(format!("{unreadable} files not readable; they appear as 'removed'"));
        }
        let fmt_mode = |m: Option<u32>| m.map(|m| format!("{m:04o}")).unwrap_or_else(|| "-".into());
        for c in diff(&base.entries, &current.entries) {
            let f = match c {
                Change::Modified { path, old, new } => Finding::new(
                    "INT-001", Severity::High, AnalysisKind::Static, Category::Integrity,
                    "Critical file content changed since baseline",
                )
                .location(path)
                .evidence("baseline_sha256", old)
                .evidence("current_sha256", new)
                .reason("The file differs from the known-good baseline. Expected after updates; otherwise an indicator of trojanised binaries or tampered configuration.")
                .recommendation("Correlate with package updates; verify with the package manager (dpkg --verify / rpm -V)."),
                Change::PermissionsChanged { path, old, new, setuid_added } => Finding::new(
                    "INT-002",
                    if setuid_added { Severity::High } else { Severity::Medium },
                    AnalysisKind::Static, Category::Integrity,
                    if setuid_added { "SUID/SGID bit added since baseline" } else { "File permissions changed since baseline" },
                )
                .location(path)
                .evidence("baseline_mode", fmt_mode(old))
                .evidence("current_mode", fmt_mode(new))
                .reason("Permission changes on system files can open privilege escalation paths (a new SUID bit is a classic backdoor)."),
                Change::OwnerChanged { path, old, new } => Finding::new(
                    "INT-003", Severity::Medium, AnalysisKind::Static, Category::Integrity,
                    "File ownership changed since baseline",
                )
                .location(path)
                .evidence("baseline_uid_gid", format!("{:?}", old))
                .evidence("current_uid_gid", format!("{:?}", new))
                .reason("System files owned by a different user can be modified by that user."),
                Change::Added { path } => Finding::new(
                    "INT-004", Severity::Medium, AnalysisKind::Static, Category::Integrity,
                    "New file in critical location since baseline",
                )
                .location(path)
                .reason("A file appeared in a monitored system location. Normal after software installation; otherwise review."),
                Change::Removed { path } => Finding::new(
                    "INT-005", Severity::Low, AnalysisKind::Static, Category::Integrity,
                    "File removed (or unreadable) since baseline",
                )
                .location(path)
                .reason("A baselined file is missing or not readable."),
            };
            out.push(f);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(h: &str, mode: u32) -> BaselineEntry {
        BaselineEntry { sha256: h.into(), size: 1, mode: Some(mode), uid: Some(0), gid: Some(0) }
    }

    #[test]
    fn diff_detects_all_change_kinds() {
        let old: BTreeMap<_, _> = [
            ("/bin/a".to_string(), e("1", 0o755)),
            ("/bin/b".to_string(), e("2", 0o755)),
            ("/bin/c".to_string(), e("3", 0o755)),
        ]
        .into();
        let mut new = old.clone();
        new.insert("/bin/a".into(), e("X", 0o755));
        new.insert("/bin/b".into(), e("2", 0o4755));
        new.remove("/bin/c");
        new.insert("/bin/d".into(), e("4", 0o755));
        let d = diff(&old, &new);
        assert_eq!(d.len(), 4);
        assert!(d.contains(&Change::Modified { path: "/bin/a".into(), old: "1".into(), new: "X".into() }));
        assert!(d.iter().any(|c| matches!(c, Change::PermissionsChanged { setuid_added: true, .. })));
        assert!(d.contains(&Change::Removed { path: "/bin/c".into() }));
        assert!(d.contains(&Change::Added { path: "/bin/d".into() }));
    }

    #[test]
    fn create_and_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("f"), b"hello").unwrap();
        let (b, unreadable) = create_baseline(&[dir.path().to_path_buf()], 4, "h");
        assert_eq!(unreadable, 0);
        assert_eq!(b.entries.len(), 1);
        let json = serde_json::to_string(&b).unwrap();
        let back: Baseline = serde_json::from_str(&json).unwrap();
        assert!(diff(&b.entries, &back.entries).is_empty());
        std::fs::write(dir.path().join("f"), b"tampered").unwrap();
        let (b2, _) = create_baseline(&[dir.path().to_path_buf()], 4, "h");
        assert!(matches!(diff(&b.entries, &b2.entries)[0], Change::Modified { .. }));
    }
}
