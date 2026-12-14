//! Known-bad hash database.
//!
//! Text format (UTF-8), one entry per line:
//!
//! ```text
//! # comment
//! 44d88612fea8a8f36de82e1278abb02f;EICAR test file
//! 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f
//! "275a02…","…"            <- quoted CSV (first hex column is used)
//! ```
//!
//! The hash type is derived from its length (32 = MD5, 40 = SHA-1,
//! 64 = SHA-256). Separators `;`, `,`, tab and whitespace are accepted; the
//! remainder of the line becomes the threat name.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use crate::hashing::{FileHashes, Wanted};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum HashKind {
    Md5,
    Sha1,
    Sha256,
}

impl HashKind {
    fn from_len(n: usize) -> Option<Self> {
        match n {
            32 => Some(HashKind::Md5),
            40 => Some(HashKind::Sha1),
            64 => Some(HashKind::Sha256),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            HashKind::Md5 => "md5",
            HashKind::Sha1 => "sha1",
            HashKind::Sha256 => "sha256",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    name: Option<String>,
    source: String,
}

/// A positive lookup result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashHit {
    pub kind: HashKind,
    pub hash: String,
    pub name: Option<String>,
    /// File (or "builtin") the entry came from.
    pub source: String,
}

#[derive(Debug, Clone, Default)]
pub struct HashDb {
    md5: HashMap<String, Entry>,
    sha1: HashMap<String, Entry>,
    sha256: HashMap<String, Entry>,
}

/// Statistics of one load operation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LoadStats {
    pub added: usize,
    pub skipped_lines: usize,
}

impl HashDb {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.md5.len() + self.sha1.len() + self.sha256.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Only compute digests that can actually match.
    pub fn wanted(&self) -> Wanted {
        Wanted { md5: !self.md5.is_empty(), sha1: !self.sha1.is_empty(), sha256: !self.sha256.is_empty() }
    }

    pub fn insert(&mut self, hash: &str, name: Option<&str>, source: &str) -> bool {
        let h = hash.trim().to_ascii_lowercase();
        if !h.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        let Some(kind) = HashKind::from_len(h.len()) else { return false };
        let entry =
            Entry { name: name.map(str::trim).filter(|n| !n.is_empty()).map(String::from), source: source.to_string() };
        self.map_mut(kind).insert(h, entry);
        true
    }

    fn map_mut(&mut self, kind: HashKind) -> &mut HashMap<String, Entry> {
        match kind {
            HashKind::Md5 => &mut self.md5,
            HashKind::Sha1 => &mut self.sha1,
            HashKind::Sha256 => &mut self.sha256,
        }
    }

    fn map(&self, kind: HashKind) -> &HashMap<String, Entry> {
        match kind {
            HashKind::Md5 => &self.md5,
            HashKind::Sha1 => &self.sha1,
            HashKind::Sha256 => &self.sha256,
        }
    }

    /// Parse a hash list. Lines that contain no recognisable hash are
    /// counted, not treated as errors (feeds often carry headers).
    pub fn load_str(&mut self, text: &str, source: &str) -> LoadStats {
        let mut st = LoadStats::default();
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
                continue;
            }
            let fields: Vec<&str> = line
                .split([';', ',', '\t', ' '])
                .map(|f| f.trim().trim_matches('"'))
                .filter(|f| !f.is_empty())
                .collect();
            let hash_idx = fields
                .iter()
                .position(|f| HashKind::from_len(f.len()).is_some() && f.bytes().all(|b| b.is_ascii_hexdigit()));
            match hash_idx {
                Some(i) => {
                    let name = if fields.len() > i + 1 { Some(fields[i + 1..].join(" ")) } else { None };
                    if self.insert(fields[i], name.as_deref(), source) {
                        st.added += 1;
                    } else {
                        st.skipped_lines += 1;
                    }
                }
                None => st.skipped_lines += 1,
            }
        }
        st
    }

    pub fn load_file(&mut self, path: &Path) -> std::io::Result<LoadStats> {
        let bytes = fs::read(path)?;
        let text = String::from_utf8_lossy(&bytes);
        Ok(self.load_str(&text, &path.display().to_string()))
    }

    /// Load a file or every `*.txt`/`*.csv`/`*.hashes` file in a directory.
    pub fn load_path(&mut self, path: &Path) -> Result<LoadStats, String> {
        if path.is_dir() {
            let mut total = LoadStats::default();
            let mut entries: Vec<_> = fs::read_dir(path)
                .map_err(|e| format!("{}: {e}", path.display()))?
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| {
                    p.extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| matches!(e, "txt" | "csv" | "hashes" | "sha256" | "md5"))
                })
                .collect();
            entries.sort();
            for p in entries {
                let st = self.load_file(&p).map_err(|e| format!("{}: {e}", p.display()))?;
                total.added += st.added;
                total.skipped_lines += st.skipped_lines;
            }
            Ok(total)
        } else {
            self.load_file(path).map_err(|e| format!("{}: {e}", path.display()))
        }
    }

    /// Look up any of the computed hashes. SHA-256 is preferred.
    pub fn lookup(&self, h: &FileHashes) -> Option<HashHit> {
        let candidates = [
            (HashKind::Sha256, h.sha256.as_deref()),
            (HashKind::Sha1, h.sha1.as_deref()),
            (HashKind::Md5, h.md5.as_deref()),
        ];
        for (kind, value) in candidates {
            if let Some(v) = value
                && let Some(e) = self.map(kind).get(v)
            {
                return Some(HashHit { kind, hash: v.to_string(), name: e.name.clone(), source: e.source.clone() });
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hashing::hash_bytes;

    #[test]
    fn parses_mixed_formats() {
        let mut db = HashDb::new();
        let st = db.load_str(
            "# header\n\
             44D88612FEA8A8F36DE82E1278ABB02F;EICAR test\n\
             \"2024-01-01\",\"275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f\",\"Mirai\"\n\
             3395856ce81f2b7382dee72602f798b642f14140\n\
             not-a-hash\n\
             abcd\n",
            "test",
        );
        assert_eq!(st.added, 3);
        assert_eq!(st.skipped_lines, 2);
        assert_eq!(db.len(), 3);
        assert_eq!(db.wanted(), Wanted::ALL);
    }

    #[test]
    fn lookup_prefers_sha256_and_returns_name() {
        let mut db = HashDb::new();
        let h = hash_bytes(b"malicious", Wanted::ALL);
        db.insert(h.md5.as_ref().unwrap(), Some("by-md5"), "a");
        db.insert(h.sha256.as_ref().unwrap(), Some("by-sha256"), "b");
        let hit = db.lookup(&h).unwrap();
        assert_eq!(hit.kind, HashKind::Sha256);
        assert_eq!(hit.name.as_deref(), Some("by-sha256"));
        assert!(db.lookup(&hash_bytes(b"benign", Wanted::ALL)).is_none());
    }

    #[test]
    fn wanted_only_includes_present_kinds() {
        let mut db = HashDb::new();
        db.insert(&"a".repeat(64), None, "x");
        assert_eq!(db.wanted(), Wanted::SHA256);
    }

    #[test]
    fn loads_directory() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.txt"), "a".repeat(32)).unwrap();
        std::fs::write(dir.path().join("b.csv"), "b".repeat(40)).unwrap();
        std::fs::write(dir.path().join("ignored.bin"), "c".repeat(64)).unwrap();
        let mut db = HashDb::new();
        let st = db.load_path(dir.path()).unwrap();
        assert_eq!(st.added, 2);
    }
}
