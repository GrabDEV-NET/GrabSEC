//! Recursive-descent parser producing [`RawRule`]s.
//!
//! Grammar of conditions (lowest to highest precedence):
//!
//! ```text
//! or_expr  := and_expr ('or' and_expr)*
//! and_expr := not_expr ('and' not_expr)*
//! not_expr := 'not' not_expr | cmp_expr
//! cmp_expr := primary (CMP primary)?
//! primary  := '(' or_expr ')' | 'true' | 'false' | 'filesize' | INT
//!           | $id ['at' primary | 'in' '(' primary '..' primary ')']
//!           | #id | @id ['[' INT ']'] | uintXX '(' primary ')'
//!           | quant 'of' set | rule_name
//! quant    := 'any' | 'all' | 'none' | INT
//! set      := 'them' | '(' ($id | $prefix*) (',' ...)* ')'
//! ```

use std::collections::{BTreeMap, HashSet};

use super::YaraError;
use super::lexer::{CmpOp, LexError, Lexer, Tok};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReadKind {
    U8,
    U16,
    U32,
    U16Be,
    U32Be,
    I8,
    I16,
    I32,
}

impl ReadKind {
    fn from_name(s: &str) -> Option<Self> {
        Some(match s {
            "uint8" | "uint8be" => ReadKind::U8,
            "uint16" => ReadKind::U16,
            "uint32" => ReadKind::U32,
            "uint16be" => ReadKind::U16Be,
            "uint32be" => ReadKind::U32Be,
            "int8" | "int8be" => ReadKind::I8,
            "int16" => ReadKind::I16,
            "int32" => ReadKind::I32,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Quant {
    Any,
    All,
    None,
    AtLeast(i64),
}

/// Condition AST. String references are resolved to indices into the rule's
/// string table at parse time.
#[derive(Debug, Clone)]
pub(crate) enum Expr {
    Bool(bool),
    Int(i64),
    Filesize,
    Str(usize),
    StrAt(usize, Box<Expr>),
    StrIn(usize, Box<Expr>, Box<Expr>),
    Count(usize),
    /// Offset of the n-th (1-based) match.
    Offset(usize, i64),
    Read(ReadKind, Box<Expr>),
    Cmp(Box<Expr>, CmpOp, Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    Of(Quant, Vec<usize>),
    /// Reference to an earlier rule's result.
    RuleRef(String),
}

#[derive(Debug, Clone)]
pub(crate) enum StringKind {
    Text(Vec<u8>),
    Hex(String),
    Regex { pattern: String, flags: String },
}

#[derive(Debug, Clone)]
pub(crate) struct RawString {
    /// Identifier without `$`; empty for anonymous strings.
    pub id: String,
    pub kind: StringKind,
    pub nocase: bool,
    pub wide: bool,
    pub ascii: bool,
    pub fullword: bool,
    pub private: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct RawRule {
    pub name: String,
    pub tags: Vec<String>,
    pub meta: BTreeMap<String, String>,
    pub private: bool,
    pub global: bool,
    pub strings: Vec<RawString>,
    pub condition: Expr,
}

type PResult<T> = Result<T, YaraError>;

pub(crate) struct Parser<'a> {
    lx: Lexer<'a>,
    peeked: Option<(Tok, usize)>,
    origin: String,
    rules_seen: HashSet<String>,
    // State of the rule currently being parsed.
    cur_rule: String,
    cur_ids: Vec<String>,
}

impl<'a> Parser<'a> {
    pub fn new(src: &'a str, origin: &str) -> Self {
        Self::with_context(src, origin, 1, HashSet::new())
    }

    /// Parser for one part of a file starting at `line`, where the rules
    /// `known` were already defined earlier (for references and duplicates).
    pub fn with_context(src: &'a str, origin: &str, line: usize, known: HashSet<String>) -> Self {
        Parser {
            lx: Lexer::starting_at(src, line),
            peeked: None,
            origin: origin.to_string(),
            rules_seen: known,
            cur_rule: String::new(),
            cur_ids: Vec::new(),
        }
    }

    fn perr<T>(&self, line: usize, msg: impl Into<String>) -> PResult<T> {
        Err(YaraError::Parse { origin: self.origin.clone(), line, msg: msg.into() })
    }

    fn cerr<T>(&self, msg: impl Into<String>) -> PResult<T> {
        Err(YaraError::Compile { origin: self.origin.clone(), rule: self.cur_rule.clone(), msg: msg.into() })
    }

    fn lex_err(&self, e: LexError) -> YaraError {
        YaraError::Parse { origin: self.origin.clone(), line: e.line, msg: e.msg }
    }

    fn next(&mut self) -> PResult<(Tok, usize)> {
        if let Some(t) = self.peeked.take() {
            return Ok(t);
        }
        self.lx.next_token().map_err(|e| self.lex_err(e))
    }

    fn peek(&mut self) -> PResult<Tok> {
        if self.peeked.is_none() {
            let t = self.lx.next_token().map_err(|e| self.lex_err(e))?;
            self.peeked = Some(t);
        }
        Ok(self.peeked.as_ref().map(|(t, _)| t.clone()).unwrap_or(Tok::Eof))
    }

    fn peek_line(&mut self) -> PResult<usize> {
        self.peek()?;
        Ok(self.peeked.as_ref().map(|(_, l)| *l).unwrap_or(0))
    }

    fn expect(&mut self, want: Tok, what: &str) -> PResult<usize> {
        let (t, line) = self.next()?;
        if t == want { Ok(line) } else { self.perr(line, format!("expected {what}, found {}", describe(&t))) }
    }

    fn peek_ident_is(&mut self, word: &str) -> PResult<bool> {
        Ok(matches!(self.peek()?, Tok::Ident(ref s) if s == word))
    }

    /// [`Parser::parse_file`] that also hands back the set of known rule
    /// names (the given ones plus those parsed here).
    pub fn parse_file_keep_names(mut self) -> (PResult<Vec<RawRule>>, HashSet<String>) {
        let r = self.parse_all();
        (r, self.rules_seen)
    }

    pub fn parse_file(mut self) -> PResult<Vec<RawRule>> {
        self.parse_all()
    }

    fn parse_all(&mut self) -> PResult<Vec<RawRule>> {
        let mut rules = Vec::new();
        loop {
            let (tok, line) = self.next()?;
            let mut private = false;
            let mut global = false;
            let mut tok = tok;
            let mut line = line;
            loop {
                match &tok {
                    Tok::Ident(s) if s == "private" => private = true,
                    Tok::Ident(s) if s == "global" => global = true,
                    _ => break,
                }
                (tok, line) = self.next()?;
            }
            match tok {
                Tok::Eof if !private && !global => return Ok(rules),
                Tok::Ident(ref s) if s == "rule" => {
                    let r = self.parse_rule(private, global)?;
                    self.rules_seen.insert(r.name.clone());
                    rules.push(r);
                }
                Tok::Ident(ref s) if s == "import" => {
                    return self.perr(line, "modules (import) are not supported by the built-in engine");
                }
                Tok::Ident(ref s) if s == "include" => {
                    return self.perr(line, "'include' is not supported by the built-in engine");
                }
                other => {
                    return self.perr(line, format!("expected 'rule', found {}", describe(&other)));
                }
            }
        }
    }

    fn parse_rule(&mut self, private: bool, global: bool) -> PResult<RawRule> {
        let (tok, line) = self.next()?;
        let name = match tok {
            Tok::Ident(n) if !n.contains('.') => n,
            other => {
                return self.perr(line, format!("expected rule name, found {}", describe(&other)));
            }
        };
        if self.rules_seen.contains(&name) {
            return self.perr(line, format!("duplicate rule name '{name}'"));
        }
        self.cur_rule = name.clone();
        self.cur_ids.clear();

        let mut tags = Vec::new();
        if self.peek()? == Tok::Colon {
            self.next()?;
            while let Tok::Ident(t) = self.peek()? {
                self.next()?;
                tags.push(t);
            }
        }
        self.expect(Tok::LBrace, "'{'")?;

        let mut meta = BTreeMap::new();
        let mut strings: Vec<RawString> = Vec::new();
        loop {
            let (tok, line) = self.next()?;
            match tok {
                Tok::Ident(ref s) if s == "meta" => {
                    self.expect(Tok::Colon, "':' after 'meta'")?;
                    self.parse_meta(&mut meta)?;
                }
                Tok::Ident(ref s) if s == "strings" => {
                    self.expect(Tok::Colon, "':' after 'strings'")?;
                    self.parse_strings(&mut strings)?;
                    if strings.is_empty() {
                        return self.perr(line, "empty 'strings' section");
                    }
                }
                Tok::Ident(ref s) if s == "condition" => {
                    self.expect(Tok::Colon, "':' after 'condition'")?;
                    self.cur_ids = strings.iter().map(|s| s.id.clone()).collect();
                    let condition = self.parse_or()?;
                    self.expect(Tok::RBrace, "'}' at end of rule")?;
                    return Ok(RawRule { name, tags, meta, private, global, strings, condition });
                }
                Tok::RBrace => return self.perr(line, format!("rule '{name}' has no condition")),
                other => {
                    return self
                        .perr(line, format!("expected 'meta', 'strings' or 'condition', found {}", describe(&other)));
                }
            }
        }
    }

    fn parse_meta(&mut self, meta: &mut BTreeMap<String, String>) -> PResult<()> {
        loop {
            let key = match self.peek()? {
                Tok::Ident(k) if k != "strings" && k != "condition" => k,
                _ => return Ok(()),
            };
            self.next()?;
            self.expect(Tok::Assign, "'=' in meta entry")?;
            let (v, line) = self.next()?;
            let value = match v {
                Tok::Str(b) => String::from_utf8_lossy(&b).into_owned(),
                Tok::Int(i) => i.to_string(),
                Tok::Ident(ref s) if s == "true" || s == "false" => s.clone(),
                other => {
                    return self.perr(line, format!("invalid meta value {}", describe(&other)));
                }
            };
            meta.insert(key, value);
        }
    }

    fn parse_strings(&mut self, out: &mut Vec<RawString>) -> PResult<()> {
        loop {
            let id = match self.peek()? {
                Tok::StrId(id) => id,
                Tok::StrWild(_) => {
                    let l = self.peek_line()?;
                    return self.perr(l, "wildcards are not allowed in string definitions");
                }
                _ => return Ok(()),
            };
            let (_, line) = self.next()?;
            if !id.is_empty() && out.iter().any(|s| s.id == id) {
                return self.perr(line, format!("duplicate string identifier '${id}'"));
            }
            self.expect(Tok::Assign, "'=' after string identifier")?;
            // Raw read of the value: nothing is peeked at this point.
            self.lx.skip_trivia().map_err(|e| self.lex_err(e))?;
            let vline = self.lx.line();
            let kind = match self.lx.peek_byte() {
                Some(b'"') => match self.lx.next_token().map_err(|e| self.lex_err(e))? {
                    (Tok::Str(b), _) => {
                        if b.is_empty() {
                            return self.perr(vline, "empty text string");
                        }
                        StringKind::Text(b)
                    }
                    _ => unreachable!("lexer returns Str for '\"'"),
                },
                Some(b'{') => StringKind::Hex(self.lx.read_hex_body().map_err(|e| self.lex_err(e))?),
                Some(b'/') => {
                    let (pattern, flags) = self.lx.read_regex().map_err(|e| self.lex_err(e))?;
                    StringKind::Regex { pattern, flags }
                }
                _ => {
                    return self.perr(vline, "expected text string, hex string or regular expression");
                }
            };
            let mut s =
                RawString { id, kind, nocase: false, wide: false, ascii: false, fullword: false, private: false };
            // Modifiers.
            while let Tok::Ident(m) = self.peek()? {
                let ml = self.peek_line()?;
                match m.as_str() {
                    "nocase" => s.nocase = true,
                    "wide" => s.wide = true,
                    "ascii" => s.ascii = true,
                    "fullword" => s.fullword = true,
                    "private" => s.private = true,
                    "xor" | "base64" | "base64wide" => {
                        return self.perr(ml, format!("string modifier '{m}' is not supported by the built-in engine"));
                    }
                    _ => break,
                }
                self.next()?;
            }
            match &s.kind {
                StringKind::Hex(_) if s.nocase || s.wide || s.ascii || s.fullword => {
                    return self.perr(vline, "hex strings only accept the 'private' modifier");
                }
                StringKind::Regex { .. } if s.wide => {
                    return self.perr(vline, "'wide' regular expressions are not supported by the built-in engine");
                }
                _ => {}
            }
            out.push(s);
        }
    }

    // ---- conditions -------------------------------------------------------

    fn parse_or(&mut self) -> PResult<Expr> {
        let mut lhs = self.parse_and()?;
        while self.peek_ident_is("or")? {
            self.next()?;
            let rhs = self.parse_and()?;
            lhs = Expr::Or(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_and(&mut self) -> PResult<Expr> {
        let mut lhs = self.parse_not()?;
        while self.peek_ident_is("and")? {
            self.next()?;
            let rhs = self.parse_not()?;
            lhs = Expr::And(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_not(&mut self) -> PResult<Expr> {
        if self.peek_ident_is("not")? {
            self.next()?;
            return Ok(Expr::Not(Box::new(self.parse_not()?)));
        }
        self.parse_cmp()
    }

    fn parse_cmp(&mut self) -> PResult<Expr> {
        let lhs = self.parse_primary()?;
        if let Tok::Cmp(op) = self.peek()? {
            self.next()?;
            let rhs = self.parse_primary()?;
            return Ok(Expr::Cmp(Box::new(lhs), op, Box::new(rhs)));
        }
        Ok(lhs)
    }

    fn string_index(&self, id: &str) -> PResult<usize> {
        if id.is_empty() {
            return self.cerr("anonymous '$' can only be referenced via 'them'");
        }
        match self.cur_ids.iter().position(|s| s == id) {
            Some(i) => Ok(i),
            None => self.cerr(format!("undefined string identifier '${id}'")),
        }
    }

    fn parse_primary(&mut self) -> PResult<Expr> {
        let (tok, line) = self.next()?;
        match tok {
            Tok::LParen => {
                let e = self.parse_or()?;
                self.expect(Tok::RParen, "')'")?;
                Ok(e)
            }
            Tok::Int(n) => {
                if self.peek_ident_is("of")? {
                    self.next()?;
                    let set = self.parse_set()?;
                    return Ok(Expr::Of(Quant::AtLeast(n), set));
                }
                Ok(Expr::Int(n))
            }
            Tok::StrId(id) => {
                let idx = self.string_index(&id)?;
                if self.peek_ident_is("at")? {
                    self.next()?;
                    let at = self.parse_primary()?;
                    return Ok(Expr::StrAt(idx, Box::new(at)));
                }
                if self.peek_ident_is("in")? {
                    self.next()?;
                    self.expect(Tok::LParen, "'(' after 'in'")?;
                    let lo = self.parse_primary()?;
                    self.expect(Tok::DotDot, "'..' in range")?;
                    let hi = self.parse_primary()?;
                    self.expect(Tok::RParen, "')' after range")?;
                    return Ok(Expr::StrIn(idx, Box::new(lo), Box::new(hi)));
                }
                Ok(Expr::Str(idx))
            }
            Tok::Count(id) => Ok(Expr::Count(self.string_index(&id)?)),
            Tok::Offset(id) => {
                let idx = self.string_index(&id)?;
                let mut n = 1;
                if self.peek()? == Tok::LBracket {
                    self.next()?;
                    let (t, l) = self.next()?;
                    n = match t {
                        Tok::Int(i) if i >= 1 => i,
                        other => {
                            return self.perr(l, format!("expected match index >= 1, found {}", describe(&other)));
                        }
                    };
                    self.expect(Tok::RBracket, "']'")?;
                }
                Ok(Expr::Offset(idx, n))
            }
            Tok::StrWild(_) => self.perr(line, "string wildcards are only allowed inside an 'of' set"),
            Tok::Ident(word) => self.parse_ident(word, line),
            other => self.perr(line, format!("unexpected {} in condition", describe(&other))),
        }
    }

    fn parse_ident(&mut self, word: String, line: usize) -> PResult<Expr> {
        match word.as_str() {
            "true" => Ok(Expr::Bool(true)),
            "false" => Ok(Expr::Bool(false)),
            "filesize" => Ok(Expr::Filesize),
            "any" | "all" | "none" => {
                if !self.peek_ident_is("of")? {
                    return self.perr(line, format!("expected 'of' after '{word}'"));
                }
                self.next()?;
                let set = self.parse_set()?;
                let q = match word.as_str() {
                    "any" => Quant::Any,
                    "all" => Quant::All,
                    _ => Quant::None,
                };
                Ok(Expr::Of(q, set))
            }
            "for" => self.perr(line, "'for' loops are not supported by the built-in engine"),
            "entrypoint" => self.perr(line, "'entrypoint' is not supported by the built-in engine"),
            "them" => self.perr(line, "'them' is only valid after 'of'"),
            w if w.contains('.') => self.perr(line, format!("'{w}': modules are not supported by the built-in engine")),
            w => {
                if let Some(kind) = ReadKind::from_name(w) {
                    self.expect(Tok::LParen, "'(' after integer function")?;
                    let at = self.parse_primary()?;
                    self.expect(Tok::RParen, "')'")?;
                    return Ok(Expr::Read(kind, Box::new(at)));
                }
                if self.rules_seen.contains(w) {
                    return Ok(Expr::RuleRef(w.to_string()));
                }
                self.perr(line, format!("unknown identifier '{w}'"))
            }
        }
    }

    fn parse_set(&mut self) -> PResult<Vec<usize>> {
        let (tok, line) = self.next()?;
        match tok {
            Tok::Ident(ref s) if s == "them" => {
                if self.cur_ids.is_empty() {
                    return self.cerr("'them' used in a rule without strings");
                }
                Ok((0..self.cur_ids.len()).collect())
            }
            Tok::LParen => {
                let mut set = Vec::new();
                loop {
                    let (t, l) = self.next()?;
                    match t {
                        Tok::StrId(id) => {
                            let i = self.string_index(&id)?;
                            if !set.contains(&i) {
                                set.push(i);
                            }
                        }
                        Tok::StrWild(prefix) => {
                            let hits: Vec<usize> = self
                                .cur_ids
                                .iter()
                                .enumerate()
                                .filter(|(_, id)| id.starts_with(&prefix))
                                .map(|(i, _)| i)
                                .collect();
                            if hits.is_empty() {
                                return self.cerr(format!("'${prefix}*' matches no string"));
                            }
                            for i in hits {
                                if !set.contains(&i) {
                                    set.push(i);
                                }
                            }
                        }
                        other => {
                            return self
                                .perr(l, format!("expected string identifier in set, found {}", describe(&other)));
                        }
                    }
                    match self.next()? {
                        (Tok::Comma, _) => continue,
                        (Tok::RParen, _) => return Ok(set),
                        (other, l) => {
                            return self.perr(l, format!("expected ',' or ')' in set, found {}", describe(&other)));
                        }
                    }
                }
            }
            other => self.perr(line, format!("expected 'them' or '(' after 'of', found {}", describe(&other))),
        }
    }
}

fn describe(t: &Tok) -> String {
    match t {
        Tok::Ident(s) => format!("'{s}'"),
        Tok::Int(i) => format!("integer {i}"),
        Tok::Str(_) => "text string".into(),
        Tok::StrId(s) => format!("'${s}'"),
        Tok::StrWild(s) => format!("'${s}*'"),
        Tok::Count(s) => format!("'#{s}'"),
        Tok::Offset(s) => format!("'@{s}'"),
        Tok::LBrace => "'{'".into(),
        Tok::RBrace => "'}'".into(),
        Tok::LParen => "'('".into(),
        Tok::RParen => "')'".into(),
        Tok::LBracket => "'['".into(),
        Tok::RBracket => "']'".into(),
        Tok::Colon => "':'".into(),
        Tok::Comma => "','".into(),
        Tok::Assign => "'='".into(),
        Tok::Cmp(_) => "comparison operator".into(),
        Tok::DotDot => "'..'".into(),
        Tok::Eof => "end of file".into(),
    }
}
