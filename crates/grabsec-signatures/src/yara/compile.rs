//! Turns parsed strings into byte regexes and evaluates conditions.

use std::cell::OnceCell;
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write;
use std::sync::OnceLock;

use regex::bytes::{Regex, RegexBuilder};

use super::lexer::{CmpOp, hex_val};
use super::parser::{Expr, Quant, RawRule, RawString, ReadKind, StringKind};

/// Maximum number of matches recorded per string and buffer.
pub(crate) const MAX_MATCHES_PER_STRING: usize = 1000;

#[derive(Debug, Clone)]
pub(crate) struct CompiledString {
    /// Identifier including `$`.
    pub id: String,
    pub regex: LazyRegex,
    pub fullword: bool,
    pub private: bool,
    /// Byte sequences of which every match contains at least one (a set of
    /// prefixes or suffixes); `None` if no useful set exists. Used by the
    /// rule set's prefilter to skip the regex for absent strings.
    pub atoms: Option<Vec<Vec<u8>>>,
}

#[derive(Debug, Clone)]
pub(crate) struct CompiledRule {
    pub name: String,
    pub tags: Vec<String>,
    pub meta: BTreeMap<String, String>,
    pub private: bool,
    pub global: bool,
    pub strings: Vec<CompiledString>,
    pub condition: Expr,
}

pub(crate) fn compile_rule(raw: RawRule) -> Result<CompiledRule, String> {
    let mut strings = Vec::with_capacity(raw.strings.len());
    for s in &raw.strings {
        let (regex, atoms) = compile_string(s).map_err(|e| format!("string '${}': {e}", s.id))?;
        strings.push(CompiledString {
            id: format!("${}", s.id),
            regex,
            fullword: s.fullword,
            private: s.private,
            atoms,
        });
    }
    Ok(CompiledRule {
        name: raw.name,
        tags: raw.tags,
        meta: raw.meta,
        private: raw.private,
        global: raw.global,
        strings,
        condition: raw.condition,
    })
}

/// A string's regex, validated at load time but compiled on first use:
/// with a prefilter most strings of a large rule set never need one, and
/// compiling tens of thousands of regexes up front takes seconds.
#[derive(Debug, Clone)]
pub(crate) struct LazyRegex {
    pattern: String,
    nocase: bool,
    dotall: bool,
    unicode: bool,
    compiled: OnceLock<Option<Regex>>,
}

impl LazyRegex {
    fn builder(&self) -> RegexBuilder {
        let mut b = RegexBuilder::new(&self.pattern);
        b.unicode(self.unicode)
            .case_insensitive(self.nocase)
            .dot_matches_new_line(self.dotall)
            .size_limit(REGEX_SIZE_LIMIT);
        b
    }

    /// The compiled regex. `None` only if it exceeds the size limit, which
    /// the syntax check at load time cannot rule out; such a string never
    /// matches (rules are tested with `grabsec rules`, which compiles all).
    pub fn get(&self) -> Option<&Regex> {
        self.compiled.get_or_init(|| self.builder().build().ok()).as_ref()
    }
}

const REGEX_SIZE_LIMIT: usize = 32 * 1024 * 1024;

/// Literal byte sequences used by the prefilter.
pub(crate) type Atoms = Vec<Vec<u8>>;

fn compile_string(s: &RawString) -> Result<(LazyRegex, Option<Atoms>), String> {
    match &s.kind {
        StringKind::Text(bytes) => {
            let ascii = escape_bytes(bytes);
            let wide = {
                let mut w = String::new();
                for b in bytes {
                    w.push_str(&escape_bytes(&[*b]));
                    w.push_str(r"\x00");
                }
                w
            };
            let body = match (s.wide, s.ascii) {
                (true, true) => format!("(?:{ascii}|{wide})"),
                (true, false) => wide,
                _ => ascii,
            };
            let flags = if s.nocase { "(?si-u)" } else { "(?s-u)" };
            build(&format!("{flags}{body}"), false, false)
        }
        StringKind::Hex(src) => {
            let body = hex_to_regex(src)?;
            build(&format!("(?s-u){body}"), false, false)
        }
        StringKind::Regex { pattern, flags } => {
            let nocase = s.nocase || flags.contains('i');
            let dotall = flags.contains('s');
            build(pattern, nocase, dotall)
        }
    }
}

fn build(pattern: &str, nocase: bool, dotall: bool) -> Result<(LazyRegex, Option<Atoms>), String> {
    // syntax check only; byte semantics first (like YARA), Unicode mode for
    // patterns that need it (e.g. `\p{..}` classes)
    let check = |unicode: bool| {
        regex_syntax::ParserBuilder::new()
            .unicode(unicode)
            .utf8(unicode)
            .case_insensitive(nocase)
            .dot_matches_new_line(dotall)
            .build()
            .parse(pattern)
            .map_err(Box::new)
    };
    let (unicode, atoms) = match check(false) {
        Ok(hir) => (false, atoms_of_hir(&hir)),
        Err(e) => {
            check(true).map_err(|_| format!("regex parse error:\n{e}"))?;
            (true, None)
        }
    };
    let lazy = LazyRegex { pattern: pattern.to_string(), nocase, dotall, unicode, compiled: OnceLock::new() };
    Ok((lazy, atoms))
}

/// Shortest atom worth prefiltering on, and the most atoms per string.
const MIN_ATOM_LEN: usize = 3;
const MAX_ATOMS: usize = 64;

/// Byte sequences of which every match of `pattern` contains at least
/// one: literal prefixes, suffixes or a fixed run inside the pattern (e.g.
/// `85 C0 74` in `FF 15 ?? ?? ?? ?? 85 C0 74`), whichever set has the
/// longest shortest member. Case-insensitive patterns expand to their case
/// variants. `None` when no selective set exists; the string is then always
/// searched with its regex.
#[cfg(test)]
fn atoms_of(pattern: &str, nocase: bool, dotall: bool) -> Option<Vec<Vec<u8>>> {
    let hir = regex_syntax::ParserBuilder::new()
        .unicode(false)
        .utf8(false)
        .case_insensitive(nocase)
        .dot_matches_new_line(dotall)
        .build()
        .parse(pattern)
        .ok()?;
    atoms_of_hir(&hir)
}

/// [`atoms_of`] on a parsed pattern.
fn atoms_of_hir(hir: &regex_syntax::hir::Hir) -> Option<Vec<Vec<u8>>> {
    use regex_syntax::hir::literal::{ExtractKind, Extractor};
    let mut best: Option<Vec<Vec<u8>>> = None;
    for kind in [ExtractKind::Prefix, ExtractKind::Suffix] {
        let mut ex = Extractor::new();
        ex.kind(kind).limit_total(MAX_ATOMS * 4);
        let mut seq = ex.extract(hir);
        seq.dedup();
        if let Some(lits) = seq.literals() {
            consider(&mut best, lits.iter().map(|l| l.as_bytes().to_vec()).collect());
        }
    }
    if let Some(inner) = inner_atoms(hir) {
        consider(&mut best, inner);
    }
    best
}

fn shortest(set: &[Vec<u8>]) -> usize {
    set.iter().map(Vec::len).min().unwrap_or(0)
}

/// Keep `cand` if it is a usable atom set and more selective than `best`.
fn consider(best: &mut Option<Vec<Vec<u8>>>, cand: Vec<Vec<u8>>) {
    let usable = !cand.is_empty() && cand.len() <= MAX_ATOMS && shortest(&cand) >= MIN_ATOM_LEN;
    let better = best.as_ref().is_none_or(|b| {
        let (c, o) = (shortest(&cand), shortest(b));
        c > o || (c == o && cand.len() < b.len())
    });
    if usable && better {
        *best = Some(cand);
    }
}

/// Required literal runs anywhere in the pattern (see [`atoms_of`]).
fn inner_atoms(h: &regex_syntax::hir::Hir) -> Option<Vec<Vec<u8>>> {
    use regex_syntax::hir::HirKind;
    match h.kind() {
        HirKind::Literal(l) => Some(vec![l.0.to_vec()]),
        HirKind::Capture(c) => inner_atoms(&c.sub),
        HirKind::Repetition(r) if r.min >= 1 => inner_atoms(&r.sub),
        HirKind::Alternation(branches) => {
            // every branch must contribute
            let mut all = Vec::new();
            for b in branches {
                all.extend(inner_atoms(b)?);
                if all.len() > MAX_ATOMS {
                    return None;
                }
            }
            Some(all)
        }
        HirKind::Concat(parts) => {
            let mut best: Option<Vec<Vec<u8>>> = None;
            let mut run: Vec<u8> = Vec::new();
            for p in parts {
                if let HirKind::Literal(l) = p.kind() {
                    run.extend_from_slice(&l.0);
                    continue;
                }
                if !run.is_empty() {
                    consider(&mut best, vec![std::mem::take(&mut run)]);
                }
                if let Some(c) = inner_atoms(p) {
                    consider(&mut best, c);
                }
            }
            if !run.is_empty() {
                consider(&mut best, vec![run]);
            }
            best
        }
        _ => None,
    }
}

/// Escape raw bytes for use inside a byte regex.
fn escape_bytes(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        if b.is_ascii_alphanumeric() || b == b'_' {
            s.push(b as char);
        } else {
            let _ = write!(s, r"\x{b:02X}");
        }
    }
    s
}

/// Convert a YARA hex string body into regex syntax.
///
/// Supports bytes (`4D`), wildcards (`??`), nibble wildcards (`?A`, `B?`),
/// jumps (`[n]`, `[n-m]`, `[n-]`, `[-]`) and alternatives (`( AA | BB CC )`).
pub(crate) fn hex_to_regex(src: &str) -> Result<String, String> {
    let chars: Vec<char> = src.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    let mut depth = 0usize;
    let mut tokens = 0usize;
    while i < chars.len() {
        let c = chars[i];
        match c {
            c if c.is_whitespace() => i += 1,
            '(' => {
                depth += 1;
                out.push_str("(?:");
                i += 1;
            }
            ')' => {
                if depth == 0 {
                    return Err("unbalanced ')' in hex string".into());
                }
                depth -= 1;
                out.push(')');
                i += 1;
            }
            '|' => {
                if depth == 0 {
                    return Err("'|' outside of a group in hex string".into());
                }
                out.push('|');
                i += 1;
            }
            '[' => {
                let end = chars[i..]
                    .iter()
                    .position(|&c| c == ']')
                    .map(|p| p + i)
                    .ok_or("unterminated jump '[' in hex string")?;
                let inner: String = chars[i + 1..end].iter().filter(|c| !c.is_whitespace()).collect();
                out.push_str(&jump_to_regex(&inner)?);
                tokens += 1;
                i = end + 1;
            }
            '~' => {
                return Err("'~' (not) in hex strings is not supported by the built-in engine".into());
            }
            _ => {
                let c2 = chars
                    .get(i + 1)
                    .copied()
                    .filter(|c| c.is_ascii_hexdigit() || *c == '?')
                    .ok_or("odd number of nibbles in hex string")?;
                out.push_str(&byte_to_regex(c, c2)?);
                tokens += 1;
                i += 2;
            }
        }
    }
    if depth != 0 {
        return Err("unbalanced '(' in hex string".into());
    }
    if tokens == 0 {
        return Err("empty hex string".into());
    }
    Ok(out)
}

fn byte_to_regex(hi: char, lo: char) -> Result<String, String> {
    let nib = |c: char| -> Result<Option<u8>, String> {
        if c == '?' {
            Ok(None)
        } else {
            hex_val(c as u8)
                .filter(|_| c.is_ascii())
                .map(Some)
                .ok_or_else(|| format!("invalid character '{c}' in hex string"))
        }
    };
    Ok(match (nib(hi)?, nib(lo)?) {
        (Some(h), Some(l)) => format!(r"\x{:02X}", h << 4 | l),
        (None, None) => ".".into(),
        (Some(h), None) => format!(r"[\x{:02X}-\x{:02X}]", h << 4, h << 4 | 0xF),
        (None, Some(l)) => {
            let mut s = String::from("[");
            for h in 0..16u8 {
                let _ = write!(s, r"\x{:02X}", h << 4 | l);
            }
            s.push(']');
            s
        }
    })
}

fn jump_to_regex(inner: &str) -> Result<String, String> {
    let num = |s: &str| s.parse::<u32>().map_err(|_| format!("invalid jump '[{inner}]'"));
    match inner.split_once('-') {
        None => Ok(format!(".{{{}}}", num(inner)?)),
        Some(("", "")) => Ok(".*?".into()),
        Some((lo, "")) => Ok(format!(".{{{},}}?", num(lo)?)),
        Some((lo, hi)) => {
            let lo = if lo.is_empty() { 0 } else { num(lo)? };
            let hi = num(hi)?;
            if lo > hi {
                return Err(format!("invalid jump range '[{inner}]'"));
            }
            Ok(format!(".{{{lo},{hi}}}?"))
        }
    }
}

// ---- evaluation -------------------------------------------------------------

/// Find all matches of one string (start, end), honouring `fullword`.
pub(crate) fn find_all(s: &CompiledString, data: &[u8]) -> Vec<(usize, usize)> {
    let mut v = Vec::new();
    let Some(re) = s.regex.get() else { return v };
    for m in re.find_iter(data) {
        if m.start() == m.end() {
            continue;
        }
        if s.fullword && !word_boundary_ok(data, m.start(), m.end()) {
            continue;
        }
        v.push((m.start(), m.end()));
        if v.len() >= MAX_MATCHES_PER_STRING {
            break;
        }
    }
    v
}

fn word_boundary_ok(data: &[u8], start: usize, end: usize) -> bool {
    let alnum = |b: u8| b.is_ascii_alphanumeric();
    // A wide match ends with the 0x00 high byte of its last character.
    let wide = end - start >= 2 && data[end - 1] == 0;
    let before = if wide { start.checked_sub(2) } else { start.checked_sub(1) };
    if before.is_some_and(|i| alnum(data[i])) {
        return false;
    }
    !data.get(end).is_some_and(|&b| alnum(b))
}

pub(crate) struct Evaluator<'r, 'd> {
    rule: &'r CompiledRule,
    data: &'d [u8],
    cache: Vec<OnceCell<Vec<(usize, usize)>>>,
    results: &'r HashMap<String, bool>,
    /// Per string of this rule: false if the prefilter proved that it
    /// cannot match (none of its atoms occurs in the data).
    possible: Option<&'r [bool]>,
}

impl<'r, 'd> Evaluator<'r, 'd> {
    pub fn new(rule: &'r CompiledRule, data: &'d [u8], results: &'r HashMap<String, bool>) -> Self {
        Evaluator { rule, data, cache: vec![OnceCell::new(); rule.strings.len()], results, possible: None }
    }

    pub fn with_prefilter(mut self, possible: &'r [bool]) -> Self {
        self.possible = Some(possible);
        self
    }

    /// Matches of string `i`, computed lazily (short-circuiting conditions
    /// avoid unnecessary regex scans).
    pub fn matches(&self, i: usize) -> &[(usize, usize)] {
        self.cache[i].get_or_init(|| {
            if self.possible.is_some_and(|p| !p[i]) {
                return Vec::new();
            }
            find_all(&self.rule.strings[i], self.data)
        })
    }

    pub fn eval_bool(&self, e: &Expr) -> bool {
        match e {
            Expr::Bool(b) => *b,
            Expr::Str(i) => !self.matches(*i).is_empty(),
            Expr::StrAt(i, at) => match self.eval_int(at) {
                Some(at) => self.matches(*i).iter().any(|(s, _)| *s as i64 == at),
                None => false,
            },
            Expr::StrIn(i, lo, hi) => match (self.eval_int(lo), self.eval_int(hi)) {
                (Some(lo), Some(hi)) => self.matches(*i).iter().any(|(s, _)| (lo..=hi).contains(&(*s as i64))),
                _ => false,
            },
            Expr::Cmp(a, op, b) => match (self.eval_int(a), self.eval_int(b)) {
                (Some(a), Some(b)) => match op {
                    CmpOp::Eq => a == b,
                    CmpOp::Ne => a != b,
                    CmpOp::Lt => a < b,
                    CmpOp::Le => a <= b,
                    CmpOp::Gt => a > b,
                    CmpOp::Ge => a >= b,
                },
                _ => false,
            },
            Expr::And(a, b) => self.eval_bool(a) && self.eval_bool(b),
            Expr::Or(a, b) => self.eval_bool(a) || self.eval_bool(b),
            Expr::Not(a) => !self.eval_bool(a),
            Expr::Of(q, set) => {
                let hits = set.iter().filter(|i| !self.matches(**i).is_empty()).count();
                match q {
                    Quant::Any => hits >= 1,
                    Quant::All => hits == set.len(),
                    Quant::None => hits == 0,
                    Quant::AtLeast(n) => hits as i64 >= *n,
                }
            }
            Expr::RuleRef(name) => self.results.get(name).copied().unwrap_or(false),
            // Integer in boolean context: non-zero is true (YARA semantics).
            Expr::Int(_) | Expr::Filesize | Expr::Count(_) | Expr::Offset(..) | Expr::Read(..) => {
                self.eval_int(e).is_some_and(|v| v != 0)
            }
        }
    }

    /// Integer value; `None` = undefined (e.g. read out of bounds).
    pub fn eval_int(&self, e: &Expr) -> Option<i64> {
        match e {
            Expr::Int(n) => Some(*n),
            Expr::Filesize => Some(self.data.len() as i64),
            Expr::Count(i) => Some(self.matches(*i).len() as i64),
            Expr::Offset(i, n) => {
                let idx = usize::try_from(*n - 1).ok()?;
                self.matches(*i).get(idx).map(|(s, _)| *s as i64)
            }
            Expr::Read(kind, at) => {
                let at = usize::try_from(self.eval_int(at)?).ok()?;
                read_int(self.data, at, *kind)
            }
            Expr::Bool(b) => Some(*b as i64),
            _ => Some(self.eval_bool(e) as i64),
        }
    }
}

fn read_int(data: &[u8], at: usize, kind: ReadKind) -> Option<i64> {
    let get = |n: usize| -> Option<&[u8]> { data.get(at..at.checked_add(n)?) };
    Some(match kind {
        ReadKind::U8 => get(1)?[0] as i64,
        ReadKind::I8 => get(1)?[0] as i8 as i64,
        ReadKind::U16 => u16::from_le_bytes(get(2)?.try_into().ok()?) as i64,
        ReadKind::I16 => i16::from_le_bytes(get(2)?.try_into().ok()?) as i64,
        ReadKind::U32 => u32::from_le_bytes(get(4)?.try_into().ok()?) as i64,
        ReadKind::I32 => i32::from_le_bytes(get(4)?.try_into().ok()?) as i64,
        ReadKind::U16Be => u16::from_be_bytes(get(2)?.try_into().ok()?) as i64,
        ReadKind::U32Be => u32::from_be_bytes(get(4)?.try_into().ok()?) as i64,
    })
}

#[cfg(test)]
mod atom_tests {
    use super::atoms_of;

    fn atoms(p: &str) -> Option<Vec<String>> {
        atoms_of(p, false, false).map(|v| {
            let mut v: Vec<String> = v.iter().map(|a| String::from_utf8_lossy(a).into_owned()).collect();
            v.sort();
            v
        })
    }

    #[test]
    fn atom_sets() {
        // ascii|wide alternation keeps both variants
        assert_eq!(atoms(r"(?s-u)(?:Ransom|R\x00a\x00n\x00s\x00o\x00m\x00)").unwrap().len(), 2);
        // fixed run after a short prefix and wildcards
        assert_eq!(atoms_of(r"(?s-u)\xFF\x15....\x85\xC0\x74", false, false), Some(vec![vec![0x85, 0xC0, 0x74]]));
        // only short literals: no atom
        assert_eq!(atoms(r"(?s-u)\xFF.\x15.\x85"), None);
        assert_eq!(atoms(r"(?s-u).{4}"), None);
        // case-insensitive text expands
        assert!(atoms_of("(?si-u)evil", false, false).is_some_and(|v| v.len() >= 2));
    }
}
