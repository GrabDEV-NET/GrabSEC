//! # Built-in YARA-subset engine
//!
//! A small, pure-Rust implementation of the most commonly used part of the
//! [YARA](https://virustotal.github.io/yara/) rule language. It exists so that
//! GrabSEC can ship as a single static binary without `libyara`. It is **not**
//! a full YARA implementation: rules that use unsupported features are
//! rejected with a clear error (and skipped by [`RuleSet::load_path`]), never
//! silently mis-evaluated.
//!
//! ## Supported
//!
//! * `rule name : tag1 tag2 { meta: … strings: … condition: … }`, several
//!   rules per file, `private` and `global` rule modifiers, `//` and `/* */`
//!   comments.
//! * `meta:` values: text strings, integers, `true` / `false`.
//! * Text strings with escapes `\" \\ \n \t \r \xNN` and the modifiers
//!   `nocase`, `wide`, `ascii`, `fullword`, `private`.
//! * Hex strings: bytes, `??`, nibble wildcards (`?A`, `B?`), jumps
//!   (`[n]`, `[n-m]`, `[n-]`, `[-]`) and alternatives (`( AA | BB CC )`).
//! * Regular expressions `/…/is` (Rust `regex` syntax in byte mode, which is
//!   close to but not identical with YARA's), modifiers `nocase`,
//!   `fullword`, `ascii`, `private`.
//! * Conditions: `and`, `or`, `not`, parentheses, `true`, `false`, `$a`,
//!   `$a at N`, `$a in (N..M)`, `#a`, `@a` / `@a[i]`, `filesize`, size
//!   suffixes `KB`/`MB`, `uint8/16/32(…)`, `int8/16/32(…)`, `uint16be` /
//!   `uint32be`, comparisons `== != < <= > >=`, `any|all|none|N of them`,
//!   `… of ($a, $b*)`, references to earlier rules by name.
//!
//! ## Not supported (rejected with an error)
//!
//! `import` / modules (`pe.`, `elf.`, `math.` …), `include`, `for` loops,
//! `entrypoint`, arithmetic and bitwise operators, `xor` / `base64`
//! modifiers, `wide` regexes, `~` in hex strings, percentages (`50% of`),
//! external variables.
//!
//! ## Semantic differences
//!
//! * Matches are found non-overlapping (left-most first) and capped at
//!   1000 per string, so `#a` may be lower than in YARA for overlapping
//!   patterns.
//! * `fullword` is checked after matching; a rejected match may hide a later
//!   overlapping one.

mod compile;
mod lexer;
mod parser;

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use serde::Serialize;

use compile::{CompiledRule, Evaluator};

/// Errors produced while loading rules.
#[derive(Debug, thiserror::Error)]
pub enum YaraError {
    #[error("{origin}:{line}: {msg}")]
    Parse { origin: String, line: usize, msg: String },
    #[error("{origin}: rule '{rule}': {msg}")]
    Compile { origin: String, rule: String, msg: String },
}

/// A matched rule.
#[derive(Debug, Clone, Serialize)]
pub struct RuleMatch {
    pub rule: String,
    pub tags: Vec<String>,
    pub meta: BTreeMap<String, String>,
    /// Up to three matches per non-private string that matched.
    pub strings: Vec<StringMatch>,
}

impl RuleMatch {
    pub fn meta_str(&self, key: &str) -> Option<&str> {
        self.meta.get(key).map(String::as_str)
    }
}

/// One string occurrence inside a matched rule.
#[derive(Debug, Clone, Serialize)]
pub struct StringMatch {
    pub id: String,
    pub offset: usize,
    /// Printable preview of the matched bytes (max. 48 bytes, non-printable
    /// bytes as `\xNN`).
    pub preview: String,
}

/// A compiled collection of rules.
#[derive(Debug, Clone, Default)]
pub struct RuleSet {
    rules: Vec<CompiledRule>,
}

const PREVIEW_BYTES: usize = 48;
const MATCHES_REPORTED_PER_STRING: usize = 3;

impl RuleSet {
    pub fn new() -> Self {
        Self::default()
    }

    /// Parse and compile rule source. `origin` (usually the file name) is
    /// used in error messages.
    pub fn compile_str(src: &str, origin: &str) -> Result<RuleSet, YaraError> {
        let raw = parser::Parser::new(src, origin).parse_file()?;
        let mut rules = Vec::with_capacity(raw.len());
        for r in raw {
            let name = r.name.clone();
            let compiled = compile::compile_rule(r).map_err(|msg| YaraError::Compile {
                origin: origin.to_string(),
                rule: name,
                msg,
            })?;
            rules.push(compiled);
        }
        Ok(RuleSet { rules })
    }

    /// Append all rules of `other`.
    pub fn merge(&mut self, other: RuleSet) {
        self.rules.extend(other.rules);
    }

    /// Load a single rule file, or every `*.yar` / `*.yara` file in a
    /// directory (non-recursive, sorted by name). Files that fail to load are
    /// skipped and reported as warnings `"<file>: <error>"`.
    pub fn load_path(path: &Path) -> (RuleSet, Vec<String>) {
        let mut set = RuleSet::new();
        let mut warnings = Vec::new();
        let files: Vec<std::path::PathBuf> = if path.is_dir() {
            match std::fs::read_dir(path) {
                Ok(rd) => {
                    let mut v: Vec<_> = rd
                        .filter_map(|e| e.ok().map(|e| e.path()))
                        .filter(|p| {
                            p.is_file()
                                && p.extension()
                                    .and_then(|e| e.to_str())
                                    .is_some_and(|e| e.eq_ignore_ascii_case("yar") || e.eq_ignore_ascii_case("yara"))
                        })
                        .collect();
                    v.sort();
                    v
                }
                Err(e) => {
                    warnings.push(format!("{}: {e}", path.display()));
                    return (set, warnings);
                }
            }
        } else {
            vec![path.to_path_buf()]
        };
        for f in files {
            let origin = f.display().to_string();
            match std::fs::read(&f) {
                Ok(bytes) => {
                    let src = String::from_utf8_lossy(&bytes);
                    match RuleSet::compile_str(&src, &origin) {
                        Ok(rs) => set.merge(rs),
                        Err(e) => warnings.push(format!("{origin}: {e}")),
                    }
                }
                Err(e) => warnings.push(format!("{origin}: {e}")),
            }
        }
        (set, warnings)
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn rule_names(&self) -> Vec<&str> {
        self.rules.iter().map(|r| r.name.as_str()).collect()
    }

    /// Evaluate all rules against `data`. Private rules are evaluated (and
    /// can be referenced) but not reported. If any global rule is false,
    /// nothing matches.
    pub fn scan(&self, data: &[u8]) -> Vec<RuleMatch> {
        let mut results: HashMap<String, bool> = HashMap::new();
        for r in self.rules.iter().filter(|r| r.global) {
            let ok = Evaluator::new(r, data, &results).eval_bool(&r.condition);
            if !ok {
                return Vec::new();
            }
            results.insert(r.name.clone(), true);
        }
        let mut out = Vec::new();
        for r in &self.rules {
            let ev = Evaluator::new(r, data, &results);
            let matched = if r.global { true } else { ev.eval_bool(&r.condition) };
            if matched && !r.private {
                out.push(build_match(r, &ev, data));
            }
            drop(ev);
            results.insert(r.name.clone(), matched);
        }
        out
    }
}

fn build_match(r: &CompiledRule, ev: &Evaluator<'_, '_>, data: &[u8]) -> RuleMatch {
    let mut strings = Vec::new();
    for (i, s) in r.strings.iter().enumerate() {
        if s.private {
            continue;
        }
        for &(start, end) in ev.matches(i).iter().take(MATCHES_REPORTED_PER_STRING) {
            strings.push(StringMatch { id: s.id.clone(), offset: start, preview: preview(&data[start..end]) });
        }
    }
    RuleMatch { rule: r.name.clone(), tags: r.tags.clone(), meta: r.meta.clone(), strings }
}

fn preview(bytes: &[u8]) -> String {
    let mut s = String::new();
    for &b in bytes.iter().take(PREVIEW_BYTES) {
        if b.is_ascii_graphic() || b == b' ' {
            s.push(b as char);
        } else {
            s.push_str(&format!("\\x{b:02x}"));
        }
    }
    if bytes.len() > PREVIEW_BYTES {
        s.push('…');
    }
    s
}

#[cfg(test)]
mod tests;
