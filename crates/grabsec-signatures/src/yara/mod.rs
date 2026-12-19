//! # Built-in YARA-subset engine
//!
//! A small, pure-Rust implementation of the most commonly used part of the
//! [YARA](https://virustotal.github.io/yara/) rule language. It exists so that
//! GrabSEC can ship as a single static binary without `libyara`. It is **not**
//! a full YARA implementation: rules that use unsupported features are
//! rejected with a clear error, never silently mis-evaluated.
//! [`RuleSet::load_path`] skips such rules one by one (and rules that
//! reference them), so large third-party collections such as YARA-Forge load
//! with everything the engine understands; `import` lines are ignored.
//!
//! ## Speed
//!
//! A prefilter derives literal atoms from every string (prefixes, suffixes
//! or fixed runs inside hex strings) and finds them all in one Aho-Corasick
//! pass; only strings whose atoms occur are searched with their regex, and
//! regexes are compiled on first use. Results are identical to searching
//! every string.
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

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::OnceLock;

use aho_corasick::AhoCorasick;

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
    /// Built on first scan, reset when rules are added.
    prefilter: OnceLock<Prefilter>,
}

/// One Aho-Corasick pass over the data decides which strings can match at
/// all: a string whose atoms (literal prefixes or suffixes, see
/// `compile::atoms_of`) do not occur has no matches, so its regex is never
/// run. With thousands of rules this replaces thousands of regex passes by
/// one automaton pass; results are identical.
#[derive(Debug, Clone)]
struct Prefilter {
    ac: Option<AhoCorasick>,
    /// Automaton pattern -> strings (flat index) that use it as atom.
    owners: Vec<Vec<usize>>,
    /// Flat index of each rule's first string.
    base: Vec<usize>,
    /// Strings without atoms: always searched.
    always: Vec<usize>,
    total: usize,
}

impl Prefilter {
    fn build(rules: &[CompiledRule]) -> Prefilter {
        let mut ids: HashMap<&[u8], usize> = HashMap::new();
        let mut patterns: Vec<&[u8]> = Vec::new();
        let mut owners: Vec<Vec<usize>> = Vec::new();
        let mut base = Vec::with_capacity(rules.len());
        let mut always = Vec::new();
        let mut flat = 0;
        for r in rules {
            base.push(flat);
            for s in &r.strings {
                match &s.atoms {
                    Some(atoms) => {
                        for a in atoms {
                            let id = *ids.entry(a.as_slice()).or_insert_with(|| {
                                patterns.push(a.as_slice());
                                owners.push(Vec::new());
                                patterns.len() - 1
                            });
                            owners[id].push(flat);
                        }
                    }
                    None => always.push(flat),
                }
                flat += 1;
            }
        }
        let ac = if patterns.is_empty() { None } else { AhoCorasick::new(&patterns).ok() };
        if ac.is_none() {
            // no automaton: every string is searched
            always = (0..flat).collect();
        }
        Prefilter { ac, owners, base, always, total: flat }
    }

    /// Per string (flat index): can it match `data`?
    fn possible(&self, data: &[u8]) -> Vec<bool> {
        let mut p = vec![false; self.total];
        for &i in &self.always {
            p[i] = true;
        }
        if let Some(ac) = &self.ac {
            let mut seen = vec![false; self.owners.len()];
            let mut left = self.owners.len();
            for m in ac.find_overlapping_iter(data) {
                let id = m.pattern().as_usize();
                if !seen[id] {
                    seen[id] = true;
                    for &i in &self.owners[id] {
                        p[i] = true;
                    }
                    left -= 1;
                    if left == 0 {
                        break;
                    }
                }
            }
        }
        p
    }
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
        Ok(RuleSet { rules, prefilter: OnceLock::new() })
    }

    /// Lenient variant of [`RuleSet::compile_str`] for third-party rule
    /// collections: every rule is parsed on its own, rules that use features
    /// the engine does not support (or that reference such rules) are
    /// skipped and returned as errors, the rest is loaded. `import` lines
    /// are ignored; rules that actually use a module fail individually.
    pub fn compile_str_lenient(src: &str, origin: &str) -> (RuleSet, Vec<SkippedRule>) {
        let mut set = RuleSet::new();
        let mut skipped = Vec::new();
        let mut known: HashSet<String> = HashSet::new();
        for chunk in split_rules(src) {
            let (parsed, names) =
                parser::Parser::with_context(chunk.text, origin, chunk.line, std::mem::take(&mut known))
                    .parse_file_keep_names();
            known = names;
            let raw = match parsed {
                Ok(raw) => raw,
                Err(e) => {
                    skipped.push(SkippedRule {
                        rule: chunk.name.to_string(),
                        error: e.to_string(),
                        reason: reason_of(&e),
                    });
                    continue;
                }
            };
            for r in raw {
                let name = r.name.clone();
                match compile::compile_rule(r) {
                    Ok(c) => set.rules.push(c),
                    Err(msg) => {
                        // later references to it must fail, not evaluate false
                        known.remove(&name);
                        let e = YaraError::Compile { origin: origin.to_string(), rule: name.clone(), msg };
                        skipped.push(SkippedRule { rule: name, error: e.to_string(), reason: reason_of(&e) });
                    }
                }
            }
        }
        (set, skipped)
    }

    /// Append all rules of `other`.
    pub fn merge(&mut self, other: RuleSet) {
        self.rules.extend(other.rules);
        self.prefilter = OnceLock::new();
    }

    /// Load a single rule file, or every `*.yar` / `*.yara` file in a
    /// directory (non-recursive, sorted by name). Rules the engine cannot
    /// handle are skipped one by one (see [`RuleSet::compile_str_lenient`]);
    /// each file with skipped rules or read errors yields one warning.
    pub fn load_path(path: &Path) -> (RuleSet, Vec<String>) {
        let (set, mut warnings, skipped) = Self::load_path_detailed(path);
        let mut by_file: BTreeMap<&str, Vec<&SkippedRule>> = BTreeMap::new();
        for s in &skipped {
            by_file.entry(s.origin()).or_default().push(s);
        }
        for (file, list) in by_file {
            let mut reasons: BTreeMap<&str, usize> = BTreeMap::new();
            for s in &list {
                *reasons.entry(s.reason.as_str()).or_default() += 1;
            }
            let mut top: Vec<(&str, usize)> = reasons.into_iter().collect();
            top.sort_by_key(|a| std::cmp::Reverse(a.1));
            let top: Vec<String> = top.iter().take(3).map(|(r, n)| format!("{r} ({n})")).collect();
            warnings.push(format!(
                "{file}: {} rule(s) skipped, not supported by the built-in engine: {}",
                list.len(),
                top.join(", ")
            ));
        }
        (set, warnings)
    }

    /// [`RuleSet::load_path`] with every skipped rule listed separately.
    /// Returns the rules, file-level errors and the skipped rules.
    pub fn load_path_detailed(path: &Path) -> (RuleSet, Vec<String>, Vec<SkippedRule>) {
        let mut set = RuleSet::new();
        let mut warnings = Vec::new();
        let mut skipped = Vec::new();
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
                    return (set, warnings, skipped);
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
                    let (rs, sk) = RuleSet::compile_str_lenient(&src, &origin);
                    if rs.is_empty() && sk.is_empty() && !src.trim().is_empty() {
                        warnings.push(format!("{origin}: no rules found"));
                    }
                    set.merge(rs);
                    skipped.extend(sk);
                }
                Err(e) => warnings.push(format!("{origin}: {e}")),
            }
        }
        (set, warnings, skipped)
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Compile every string's regex now (normally deferred to first use)
    /// and return `rule $string` for those that exceed the regex size limit
    /// and would therefore never match.
    pub fn compile_all(&self) -> Vec<String> {
        let mut bad = Vec::new();
        for r in &self.rules {
            for s in &r.strings {
                if s.regex.get().is_none() {
                    bad.push(format!("{} {}", r.name, s.id));
                }
            }
        }
        bad
    }

    pub fn rule_names(&self) -> Vec<&str> {
        self.rules.iter().map(|r| r.name.as_str()).collect()
    }

    /// Evaluate all rules against `data`. Private rules are evaluated (and
    /// can be referenced) but not reported. If any global rule is false,
    /// nothing matches.
    pub fn scan(&self, data: &[u8]) -> Vec<RuleMatch> {
        let pf = self.prefilter.get_or_init(|| Prefilter::build(&self.rules));
        let possible = pf.possible(data);
        let slice = |i: usize| &possible[pf.base[i]..pf.base[i] + self.rules[i].strings.len()];
        let mut results: HashMap<String, bool> = HashMap::new();
        for (i, r) in self.rules.iter().enumerate().filter(|(_, r)| r.global) {
            let ok = Evaluator::new(r, data, &results).with_prefilter(slice(i)).eval_bool(&r.condition);
            if !ok {
                return Vec::new();
            }
            results.insert(r.name.clone(), true);
        }
        let mut out = Vec::new();
        for (i, r) in self.rules.iter().enumerate() {
            let ev = Evaluator::new(r, data, &results).with_prefilter(slice(i));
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

/// A rule that [`RuleSet::compile_str_lenient`] could not load.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedRule {
    pub rule: String,
    /// Full error message (`file:line: …` or `file: rule '…': …`).
    pub error: String,
    /// The error without names, numbers and file positions, for grouping:
    /// `'…': modules are not supported by the built-in engine`.
    pub reason: String,
}

impl SkippedRule {
    fn origin(&self) -> &str {
        // the origin is the part before the first ": " (Windows drive
        // letters contain ':' but not ": ")
        self.error
            .split(": ")
            .next()
            .map(|o| o.rsplit_once(':').filter(|(_, l)| l.chars().all(|c| c.is_ascii_digit())).map_or(o, |(f, _)| f))
            .unwrap_or("")
    }
}

fn reason_of(e: &YaraError) -> String {
    let msg = match e {
        YaraError::Parse { msg, .. } | YaraError::Compile { msg, .. } => msg,
    };
    // collapse quoted names: "'pe.imphash': modules …" -> "'…': modules …"
    let mut out = String::new();
    let mut quoted = false;
    for c in msg.chars() {
        if c == '\'' {
            if !quoted {
                out.push_str("'…'");
            }
            quoted = !quoted;
        } else if !quoted {
            out.push(c);
        }
    }
    out
}

/// Whether a block comment is open at the end of `line`. Text strings
/// (single-line in YARA) and `//` comments are skipped, so `"C:/*"` does
/// not open a comment.
fn ends_in_comment(line: &str, mut in_comment: bool) -> bool {
    let b = line.as_bytes();
    let mut i = 0;
    let mut in_str = false;
    while i < b.len() {
        if in_comment {
            if b[i..].starts_with(b"*/") {
                in_comment = false;
                i += 1;
            }
        } else if in_str {
            match b[i] {
                b'\\' => i += 1,
                b'"' => in_str = false,
                _ => {}
            }
        } else if b[i] == b'"' {
            in_str = true;
        } else if b[i..].starts_with(b"//") {
            break;
        } else if b[i..].starts_with(b"/*") {
            in_comment = true;
            i += 1;
        }
        i += 1;
    }
    in_comment
}

/// One `rule` of a source file and the line it starts on.
struct Chunk<'a> {
    name: &'a str,
    line: usize,
    text: &'a str,
}

/// Split rule source at the lines that start a rule (`[private|global]*
/// rule name`). Text before the first rule (imports, comments) is dropped.
/// Rule headers inside block comments are not recognised as such.
fn split_rules(src: &str) -> Vec<Chunk<'_>> {
    let mut starts: Vec<(usize, usize, &str)> = Vec::new(); // byte offset, line, name
    let mut offset = 0;
    let mut in_comment = false;
    for (i, line) in src.split_inclusive('\n').enumerate() {
        let t = line.trim_start();
        if !in_comment {
            let mut words = t.split(|c: char| c.is_whitespace() || c == ':' || c == '{').filter(|w| !w.is_empty());
            let mut w = words.next();
            while matches!(w, Some("private" | "global")) {
                w = words.next();
            }
            if w == Some("rule")
                && let Some(name) = words.next()
            {
                starts.push((offset, i + 1, name));
            }
        }
        in_comment = ends_in_comment(line, in_comment);
        offset += line.len();
    }
    starts
        .iter()
        .enumerate()
        .map(|(k, &(at, line, name))| {
            let end = starts.get(k + 1).map_or(src.len(), |n| n.0);
            Chunk { name, line, text: &src[at..end] }
        })
        .collect()
}

#[cfg(test)]
impl RuleSet {
    /// [`RuleSet::scan`] without the prefilter, for equivalence tests.
    pub(crate) fn scan_naive(&self, data: &[u8]) -> Vec<String> {
        let mut results: HashMap<String, bool> = HashMap::new();
        for r in self.rules.iter().filter(|r| r.global) {
            if !Evaluator::new(r, data, &results).eval_bool(&r.condition) {
                return Vec::new();
            }
            results.insert(r.name.clone(), true);
        }
        let mut out = Vec::new();
        for r in &self.rules {
            let m = r.global || Evaluator::new(r, data, &results).eval_bool(&r.condition);
            if m && !r.private {
                out.push(r.name.clone());
            }
            results.insert(r.name.clone(), m);
        }
        out
    }

    /// Data that contains every atom of the rules from `from` on (step
    /// `step`), for equivalence tests.
    pub(crate) fn atom_soup(&self, from: usize, step: usize) -> Vec<u8> {
        let mut d = Vec::new();
        for r in self.rules.iter().skip(from).step_by(step) {
            for s in &r.strings {
                if let Some(a) = s.atoms.as_ref().and_then(|a| a.first()) {
                    d.extend_from_slice(a);
                    d.extend_from_slice(b" \x00 ");
                }
            }
        }
        d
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
