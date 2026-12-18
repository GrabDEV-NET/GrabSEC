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

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::sync::Arc;

use crate::feeds::{FeedHeader, TableHeader, TableRow};

/// Format of the file being loaded, decided by its first lines.
#[derive(Debug, Default)]
enum Format {
    /// Nothing but comments seen yet.
    #[default]
    Unknown,
    /// abuse.ch export (header comment).
    Feed(FeedHeader),
    /// Labelled table with a header row.
    Table(TableHeader),
    /// One hash per line, optional name after it.
    Plain,
}

/// Threat names from plain lines are cut here: a wide feature table
/// without a recognised header must not turn into megabyte-long names.
const MAX_NAME_LEN: usize = 120;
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

/// Names and sources repeat a lot (malware families, one file per feed):
/// they are interned and shared between entries.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    name: Option<Arc<str>>,
    source: Arc<str>,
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

/// Digests are stored binary (16/20/32 bytes instead of hex strings) so
/// that full feed dumps with millions of entries stay small in memory.
#[derive(Debug, Clone, Default)]
pub struct HashDb {
    md5: HashMap<[u8; 16], Entry>,
    sha1: HashMap<[u8; 20], Entry>,
    sha256: HashMap<[u8; 32], Entry>,
    strings: HashSet<Arc<str>>,
}

/// Decode a hex digest of exactly `N` bytes.
fn decode_hex<const N: usize>(hex: &str) -> Option<[u8; N]> {
    let b = hex.as_bytes();
    if b.len() != 2 * N {
        return None;
    }
    let nib = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut out = [0u8; N];
    for (i, o) in out.iter_mut().enumerate() {
        *o = nib(b[2 * i])? << 4 | nib(b[2 * i + 1])?;
    }
    Some(out)
}

/// Statistics of one load operation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LoadStats {
    pub added: usize,
    pub skipped_lines: usize,
    /// Rows of a labelled table marked benign or unlabelled.
    pub not_listed: usize,
}

/// First hex digest of a plain line and the rest of the line as name.
fn plain_hash(line: &str) -> Option<(String, Option<String>)> {
    let fields: Vec<&str> =
        line.split([';', ',', '\t', ' ']).map(|f| f.trim().trim_matches('"')).filter(|f| !f.is_empty()).collect();
    let i = fields
        .iter()
        .position(|f| HashKind::from_len(f.len()).is_some() && f.bytes().all(|b| b.is_ascii_hexdigit()))?;
    let mut name = fields[i + 1..].join(" ");
    if name.len() > MAX_NAME_LEN {
        let mut cut = MAX_NAME_LEN;
        while !name.is_char_boundary(cut) {
            cut -= 1;
        }
        name.truncate(cut);
        name.push('…');
    }
    Some((fields[i].to_string(), (!name.is_empty()).then_some(name)))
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

    fn intern(&mut self, s: &str) -> Arc<str> {
        if let Some(a) = self.strings.get(s) {
            return a.clone();
        }
        let a: Arc<str> = Arc::from(s);
        self.strings.insert(a.clone());
        a
    }

    pub fn insert(&mut self, hash: &str, name: Option<&str>, source: &str) -> bool {
        let h = hash.trim();
        let Some(kind) = HashKind::from_len(h.len()) else { return false };
        let name = name.map(str::trim).filter(|n| !n.is_empty()).map(|n| self.intern(n));
        let entry = Entry { name, source: self.intern(source) };
        match kind {
            HashKind::Md5 => decode_hex(h).map(|k| self.md5.insert(k, entry)).is_some(),
            HashKind::Sha1 => decode_hex(h).map(|k| self.sha1.insert(k, entry)).is_some(),
            HashKind::Sha256 => decode_hex(h).map(|k| self.sha256.insert(k, entry)).is_some(),
        }
    }

    fn get(&self, kind: HashKind, hex: &str) -> Option<&Entry> {
        match kind {
            HashKind::Md5 => self.md5.get(&decode_hex(hex)?),
            HashKind::Sha1 => self.sha1.get(&decode_hex(hex)?),
            HashKind::Sha256 => self.sha256.get(&decode_hex(hex)?),
        }
    }

    /// Parse a hash list. Lines that contain no recognisable hash are
    /// counted, not treated as errors (feeds often carry headers).
    pub fn load_str(&mut self, text: &str, source: &str) -> LoadStats {
        let mut st = LoadStats::default();
        let mut fmt = Format::Unknown;
        for line in text.lines() {
            self.load_line(line, source, &mut fmt, &mut st);
        }
        st
    }

    /// Stream a file line by line: feed dumps can be hundreds of MB.
    pub fn load_file(&mut self, path: &Path) -> std::io::Result<LoadStats> {
        let source = path.display().to_string();
        let mut reader = BufReader::with_capacity(1 << 20, fs::File::open(path)?);
        let mut st = LoadStats::default();
        let mut fmt = Format::Unknown;
        let mut buf = Vec::new();
        loop {
            buf.clear();
            if reader.read_until(b'\n', &mut buf)? == 0 {
                return Ok(st);
            }
            let line = String::from_utf8_lossy(&buf);
            self.load_line(&line, &source, &mut fmt, &mut st);
        }
    }

    fn load_line(&mut self, raw: &str, source: &str, fmt: &mut Format, st: &mut LoadStats) {
        let line = raw.trim();
        if line.starts_with('#') {
            if matches!(fmt, Format::Unknown | Format::Plain)
                && let Some(h) = FeedHeader::detect(line)
            {
                *fmt = Format::Feed(h);
            }
            return;
        }
        if line.is_empty() || line.starts_with("//") {
            return;
        }
        if matches!(fmt, Format::Unknown) {
            let header = if plain_hash(line).is_none() { TableHeader::detect(line) } else { None };
            match header {
                Some(h) if h.is_informative() => return *fmt = Format::Table(h),
                Some(_) => {
                    *fmt = Format::Plain;
                    return st.skipped_lines += 1;
                }
                None => *fmt = Format::Plain,
            }
        }
        let (hash, name) = match fmt {
            Format::Feed(h) => match h.hash_entry(line) {
                Some((hash, name)) => (hash, Some(name)),
                None => return st.skipped_lines += 1,
            },
            Format::Table(h) => match h.row(line) {
                TableRow::Bad(hash, name) => (hash, name),
                TableRow::NotBad => return st.not_listed += 1,
                TableRow::Invalid => return st.skipped_lines += 1,
            },
            _ => match plain_hash(line) {
                Some(entry) => entry,
                None => return st.skipped_lines += 1,
            },
        };
        if self.insert(&hash, name.as_deref(), source) {
            st.added += 1;
        } else {
            st.skipped_lines += 1;
        }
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
                total.not_listed += st.not_listed;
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
                && let Some(e) = self.get(kind, v)
            {
                return Some(HashHit {
                    kind,
                    hash: v.to_string(),
                    name: e.name.as_deref().map(String::from),
                    source: e.source.to_string(),
                });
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
    fn malwarebazaar_export() {
        let mut db = HashDb::new();
        let text = format!(
            "# MalwareBazaar recent malware samples (CSV)\n\
             # \"first_seen_utc\",\"sha256_hash\",\"md5_hash\",\"sha1_hash\",\"reporter\",\"file_name\",\"file_type_guess\",\"mime_type\",\"signature\",\"clamav\",\"vtpercent\",\"imphash\",\"ssdeep\",\"tlsh\"\n\
             \"2026-12-17 11:00:00\", \"{}\", \"{}\", \"{}\", \"r\", \"x, y.exe\", \"exe\", \"application/x-dosexec\", \"AgentTesla\", \"n/a\", \"n/a\", \"n/a\", \"\", \"\"\n",
            "a".repeat(64),
            "b".repeat(32),
            "c".repeat(40)
        );
        let st = db.load_str(&text, "bazaar");
        assert_eq!((st.added, st.skipped_lines), (1, 0));
        // only SHA-256 is taken, so no MD5/SHA-1 needs to be computed
        assert_eq!(db.wanted(), Wanted::SHA256);
        let h = FileHashes { sha256: Some("a".repeat(64)), ..Default::default() };
        assert_eq!(db.lookup(&h).unwrap().name.as_deref(), Some("AgentTesla (MalwareBazaar, exe)"));
    }

    #[test]
    fn labelled_dataset_skips_goodware() {
        let mut db = HashDb::new();
        let (good, bad) = ("a".repeat(64), "b".repeat(64));
        let text = format!(
            "sha256,category,binary_label,split\n{good},Goodware,Goodware,train\n{bad},Trojan,Malware,test\nnot-a-hash,Trojan,Malware,test\n"
        );
        let st = db.load_str(&text, "manifest");
        assert_eq!((st.added, st.not_listed, st.skipped_lines), (1, 1, 1));
        let lookup = |h: &str| db.lookup(&FileHashes { sha256: Some(h.to_string()), ..Default::default() });
        assert!(lookup(&good).is_none());
        assert_eq!(lookup(&bad).unwrap().name.as_deref(), Some("Trojan"));
    }

    #[test]
    fn long_plain_names_are_cut() {
        let mut db = HashDb::new();
        let line = format!("{},{}", "c".repeat(64), "0,1,".repeat(500));
        db.load_str(&line, "wide");
        let hit = db.lookup(&FileHashes { sha256: Some("c".repeat(64)), ..Default::default() }).unwrap();
        assert!(hit.name.unwrap().chars().count() <= MAX_NAME_LEN + 1);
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
