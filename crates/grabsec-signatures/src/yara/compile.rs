//! Turns parsed strings into byte regexes and evaluates conditions.

use std::cell::OnceCell;
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write;

use regex::bytes::{Regex, RegexBuilder};

use super::lexer::{CmpOp, hex_val};
use super::parser::{Expr, Quant, RawRule, RawString, ReadKind, StringKind};

/// Maximum number of matches recorded per string and buffer.
pub(crate) const MAX_MATCHES_PER_STRING: usize = 1000;

#[derive(Debug, Clone)]
pub(crate) struct CompiledString {
    /// Identifier including `$`.
    pub id: String,
    pub regex: Regex,
    pub fullword: bool,
    pub private: bool,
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
        let regex = compile_string(s).map_err(|e| format!("string '${}': {e}", s.id))?;
        strings.push(CompiledString { id: format!("${}", s.id), regex, fullword: s.fullword, private: s.private });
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

fn compile_string(s: &RawString) -> Result<Regex, String> {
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

fn build(pattern: &str, nocase: bool, dotall: bool) -> Result<Regex, String> {
    let make = |unicode: bool| {
        RegexBuilder::new(pattern)
            .unicode(unicode)
            .case_insensitive(nocase)
            .dot_matches_new_line(dotall)
            .size_limit(32 * 1024 * 1024)
            .build()
    };
    // Byte semantics first (like YARA); fall back to Unicode mode for
    // patterns that need it (e.g. `\p{..}` classes).
    make(false).or_else(|e| make(true).map_err(|_| e.to_string()))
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
    for m in s.regex.find_iter(data) {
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
}

impl<'r, 'd> Evaluator<'r, 'd> {
    pub fn new(rule: &'r CompiledRule, data: &'d [u8], results: &'r HashMap<String, bool>) -> Self {
        Evaluator { rule, data, cache: vec![OnceCell::new(); rule.strings.len()], results }
    }

    /// Matches of string `i`, computed lazily (short-circuiting conditions
    /// avoid unnecessary regex scans).
    pub fn matches(&self, i: usize) -> &[(usize, usize)] {
        self.cache[i].get_or_init(|| find_all(&self.rule.strings[i], self.data))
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
