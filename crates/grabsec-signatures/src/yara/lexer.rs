//! Tokeniser for the YARA subset.
//!
//! The lexer is driven by the parser. Text strings, hex strings and regular
//! expressions are context dependent in YARA (`{` opens both a rule body and a
//! hex string, `/` starts a regex), so the parser reads those *raw* via
//! [`Lexer::read_hex_body`] and [`Lexer::read_regex`] when it knows a string
//! value is expected.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Tok {
    /// Identifier or keyword. May contain dots (`pe.is_pe`) so that module
    /// references can be rejected with a helpful message.
    Ident(String),
    Int(i64),
    /// Text string literal (escapes already resolved).
    Str(Vec<u8>),
    /// `$name` (empty name = anonymous `$`).
    StrId(String),
    /// `$name*` wildcard (empty prefix = `$*`).
    StrWild(String),
    /// `#name`
    Count(String),
    /// `@name`
    Offset(String),
    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Colon,
    Comma,
    Assign,
    Cmp(CmpOp),
    DotDot,
    Eof,
}

#[derive(Debug)]
pub(crate) struct LexError {
    pub line: usize,
    pub msg: String,
}

type LResult<T> = Result<T, LexError>;

pub(crate) struct Lexer<'a> {
    src: &'a [u8],
    pos: usize,
    line: usize,
}

impl<'a> Lexer<'a> {
    /// Lexer for a source (or a part of a file) that starts at `line`.
    pub fn starting_at(src: &'a str, line: usize) -> Self {
        Lexer { src: src.as_bytes(), pos: 0, line }
    }

    pub fn line(&self) -> usize {
        self.line
    }

    pub fn peek_byte(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn peek_at(&self, n: usize) -> Option<u8> {
        self.src.get(self.pos + n).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek_byte()?;
        self.pos += 1;
        if b == b'\n' {
            self.line += 1;
        }
        Some(b)
    }

    fn err<T>(&self, msg: impl Into<String>) -> LResult<T> {
        Err(LexError { line: self.line, msg: msg.into() })
    }

    /// Skip whitespace and `//` / `/* */` comments.
    pub fn skip_trivia(&mut self) -> LResult<()> {
        loop {
            match self.peek_byte() {
                Some(b) if b.is_ascii_whitespace() => {
                    self.bump();
                }
                Some(b'/') if self.peek_at(1) == Some(b'/') => {
                    while let Some(b) = self.peek_byte() {
                        if b == b'\n' {
                            break;
                        }
                        self.bump();
                    }
                }
                Some(b'/') if self.peek_at(1) == Some(b'*') => {
                    let start = self.line;
                    self.bump();
                    self.bump();
                    loop {
                        match self.bump() {
                            None => {
                                return Err(LexError { line: start, msg: "unterminated comment".into() });
                            }
                            Some(b'*') if self.peek_byte() == Some(b'/') => {
                                self.bump();
                                break;
                            }
                            _ => {}
                        }
                    }
                }
                _ => return Ok(()),
            }
        }
    }

    /// Next token and the line it starts on.
    pub fn next_token(&mut self) -> LResult<(Tok, usize)> {
        self.skip_trivia()?;
        let line = self.line;
        let Some(b) = self.peek_byte() else {
            return Ok((Tok::Eof, line));
        };
        let tok = match b {
            b'{' => self.single(Tok::LBrace),
            b'}' => self.single(Tok::RBrace),
            b'(' => self.single(Tok::LParen),
            b')' => self.single(Tok::RParen),
            b'[' => self.single(Tok::LBracket),
            b']' => self.single(Tok::RBracket),
            b':' => self.single(Tok::Colon),
            b',' => self.single(Tok::Comma),
            b'=' => {
                self.bump();
                if self.peek_byte() == Some(b'=') {
                    self.bump();
                    Tok::Cmp(CmpOp::Eq)
                } else {
                    Tok::Assign
                }
            }
            b'!' => {
                self.bump();
                if self.peek_byte() == Some(b'=') {
                    self.bump();
                    Tok::Cmp(CmpOp::Ne)
                } else {
                    return self.err("unexpected '!' (did you mean '!=' or 'not'?)");
                }
            }
            b'<' | b'>' => {
                self.bump();
                let eq = self.peek_byte() == Some(b'=');
                if eq {
                    self.bump();
                }
                Tok::Cmp(match (b, eq) {
                    (b'<', false) => CmpOp::Lt,
                    (b'<', true) => CmpOp::Le,
                    (_, false) => CmpOp::Gt,
                    (_, true) => CmpOp::Ge,
                })
            }
            b'.' => {
                self.bump();
                if self.peek_byte() == Some(b'.') {
                    self.bump();
                    Tok::DotDot
                } else {
                    return self.err("unexpected '.'");
                }
            }
            b'"' => Tok::Str(self.read_text()?),
            b'$' => {
                self.bump();
                let name = self.word(false);
                if self.peek_byte() == Some(b'*') {
                    self.bump();
                    Tok::StrWild(name)
                } else {
                    Tok::StrId(name)
                }
            }
            b'#' | b'@' => {
                self.bump();
                let name = self.word(false);
                if name.is_empty() {
                    return self.err(format!("expected string identifier after '{}'", b as char));
                }
                if b == b'#' { Tok::Count(name) } else { Tok::Offset(name) }
            }
            b'0'..=b'9' => Tok::Int(self.read_int()?),
            b if b.is_ascii_alphabetic() || b == b'_' => Tok::Ident(self.word(true)),
            b'/' => return self.err("unexpected '/' (arithmetic is not supported)"),
            other => {
                return self.err(format!("unexpected character '{}'", other.escape_ascii()));
            }
        };
        Ok((tok, line))
    }

    fn single(&mut self, t: Tok) -> Tok {
        self.bump();
        t
    }

    /// Read `[A-Za-z0-9_]*` (plus `.` inside identifiers if `dots`).
    fn word(&mut self, dots: bool) -> String {
        let start = self.pos;
        while let Some(b) = self.peek_byte() {
            let ok = b.is_ascii_alphanumeric()
                || b == b'_'
                || (dots && b == b'.' && self.peek_at(1).is_some_and(|n| n.is_ascii_alphabetic()));
            if !ok {
                break;
            }
            self.bump();
        }
        String::from_utf8_lossy(&self.src[start..self.pos]).into_owned()
    }

    fn read_int(&mut self) -> LResult<i64> {
        let (radix, start) = if self.peek_byte() == Some(b'0') && matches!(self.peek_at(1), Some(b'x' | b'X')) {
            self.bump();
            self.bump();
            (16, self.pos)
        } else {
            (10, self.pos)
        };
        while self.peek_byte().is_some_and(|b| b.is_ascii_hexdigit() && (radix == 16 || b.is_ascii_digit())) {
            self.bump();
        }
        let digits = std::str::from_utf8(&self.src[start..self.pos]).unwrap_or("");
        let mut n = match i64::from_str_radix(digits, radix) {
            Ok(n) => n,
            Err(_) => return self.err(format!("invalid integer '{digits}'")),
        };
        // Size suffixes.
        let mult = match (self.peek_byte(), self.peek_at(1)) {
            (Some(b'K'), Some(b'B')) => 1024,
            (Some(b'M'), Some(b'B')) => 1024 * 1024,
            _ => 1,
        };
        if mult > 1 {
            self.bump();
            self.bump();
            n = match n.checked_mul(mult) {
                Some(v) => v,
                None => return self.err("integer overflow"),
            };
        }
        if self.peek_byte().is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return self.err("invalid number literal");
        }
        Ok(n)
    }

    fn read_text(&mut self) -> LResult<Vec<u8>> {
        self.bump(); // opening quote
        let start = self.line;
        let unterminated = || Err(LexError { line: start, msg: "unterminated text string".into() });
        let mut out = Vec::new();
        loop {
            match self.bump() {
                None | Some(b'\n') => return unterminated(),
                Some(b'"') => return Ok(out),
                Some(b'\\') => match self.bump() {
                    Some(b'"') => out.push(b'"'),
                    Some(b'\\') => out.push(b'\\'),
                    Some(b'n') => out.push(b'\n'),
                    Some(b't') => out.push(b'\t'),
                    Some(b'r') => out.push(b'\r'),
                    Some(b'x') => {
                        let hi = self.bump().and_then(hex_val);
                        let lo = self.bump().and_then(hex_val);
                        match (hi, lo) {
                            (Some(h), Some(l)) => out.push(h << 4 | l),
                            _ => return self.err("invalid \\x escape (expected two hex digits)"),
                        }
                    }
                    Some(c) => {
                        return self.err(format!("unsupported escape sequence '\\{}'", c.escape_ascii()));
                    }
                    None => return unterminated(),
                },
                Some(c) => out.push(c),
            }
        }
    }

    /// Read a hex string body. The current byte must be `{`. Returns the raw
    /// content between the braces with comments removed.
    pub fn read_hex_body(&mut self) -> LResult<String> {
        self.bump();
        let mut out = Vec::new();
        loop {
            match self.peek_byte() {
                None => return self.err("unterminated hex string"),
                Some(b'}') => {
                    self.bump();
                    return Ok(String::from_utf8_lossy(&out).into_owned());
                }
                Some(b'/') if matches!(self.peek_at(1), Some(b'/' | b'*')) => {
                    self.skip_trivia()?;
                    out.push(b' ');
                }
                Some(c) => {
                    self.bump();
                    out.push(c);
                }
            }
        }
    }

    /// Read `/pattern/flags`. The current byte must be `/`. Returns the
    /// pattern (with `\/` unescaped) and the flag letters.
    pub fn read_regex(&mut self) -> LResult<(String, String)> {
        self.bump();
        let start = self.line;
        let unterminated = || Err(LexError { line: start, msg: "unterminated regular expression".into() });
        let mut pat = Vec::new();
        loop {
            match self.bump() {
                None | Some(b'\n') => return unterminated(),
                Some(b'/') => break,
                Some(b'\\') => match self.bump() {
                    Some(b'/') => pat.push(b'/'),
                    Some(c) => {
                        pat.push(b'\\');
                        pat.push(c);
                    }
                    None => return unterminated(),
                },
                Some(c) => pat.push(c),
            }
        }
        let mut flags = String::new();
        while let Some(b @ (b'i' | b's')) = self.peek_byte() {
            // Only treat as flags if not the start of a following identifier.
            if self.peek_at(1).is_some_and(|n| n.is_ascii_alphanumeric() && n != b'i' && n != b's') {
                break;
            }
            self.bump();
            flags.push(b as char);
        }
        Ok((String::from_utf8_lossy(&pat).into_owned(), flags))
    }
}

pub(crate) fn hex_val(b: u8) -> Option<u8> {
    (b as char).to_digit(16).map(|d| d as u8)
}
