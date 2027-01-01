use std::borrow::Cow;

use crate::ast::{Span, SqlError};

/// Zero-copy token borrowing slices directly from the input SQL buffer (`&'a str`).
/// Only escaped string literals (`'O''Reilly'`) allocate via `Cow::Owned`.
#[derive(Debug, Clone, PartialEq)]
pub enum TokenKind<'a> {
    Ident(&'a str),
    StringLit(Cow<'a, str>),
    IntLit(i64),
    FloatLit(f64),
    PositionalParam(usize),
    NamedParam(&'a str),
    LParen,
    RParen,
    Comma,
    Semicolon,
    Dot,
    Star,
    Plus,
    Minus,
    Slash,
    Percent,
    Eq,
    Neq,
    Lt,
    Lte,
    Gt,
    Gte,
    Arrow,
    DoubleArrow,
    Eof,
}

#[derive(Debug, Clone)]
pub struct Token<'a> {
    pub kind: TokenKind<'a>,
    pub span: Span,
}

pub struct ZeroCopyLexer<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    line: usize,
    col: usize,
}

impl<'a> ZeroCopyLexer<'a> {
    pub fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            line: 1,
            col: 1,
        }
    }

    pub fn tokenize_all(&mut self) -> Result<Vec<Token<'a>>, SqlError> {
        let mut tokens = Vec::with_capacity(32);
        loop {
            let tok = self.next_token()?;
            let is_eof = tok.kind == TokenKind::Eof;
            tokens.push(tok);
            if is_eof {
                break;
            }
        }
        Ok(tokens)
    }

    pub fn next_token(&mut self) -> Result<Token<'a>, SqlError> {
        self.skip_whitespace_and_comments();

        let start = self.pos;
        let line = self.line;
        let col = self.col;

        if self.pos >= self.bytes.len() {
            return Ok(Token {
                kind: TokenKind::Eof,
                span: Span {
                    start,
                    end: start,
                    line,
                    col,
                },
            });
        }

        let b = self.bytes[self.pos];
        match b {
            b'(' => Ok(self.single(TokenKind::LParen)),
            b')' => Ok(self.single(TokenKind::RParen)),
            b',' => Ok(self.single(TokenKind::Comma)),
            b';' => Ok(self.single(TokenKind::Semicolon)),
            b'.' => Ok(self.single(TokenKind::Dot)),
            b'*' => Ok(self.single(TokenKind::Star)),
            b'+' => Ok(self.single(TokenKind::Plus)),
            b'-' => {
                if self.peek_byte(1) == Some(b'>') {
                    if self.peek_byte(2) == Some(b'>') {
                        self.advance(3);
                        Ok(Token {
                            kind: TokenKind::DoubleArrow,
                            span: Span {
                                start,
                                end: self.pos,
                                line,
                                col,
                            },
                        })
                    } else {
                        self.advance(2);
                        Ok(Token {
                            kind: TokenKind::Arrow,
                            span: Span {
                                start,
                                end: self.pos,
                                line,
                                col,
                            },
                        })
                    }
                } else {
                    Ok(self.single(TokenKind::Minus))
                }
            }
            b'/' => Ok(self.single(TokenKind::Slash)),
            b'%' => Ok(self.single(TokenKind::Percent)),
            b'=' => Ok(self.single(TokenKind::Eq)),
            b'!' => {
                if self.peek_byte(1) == Some(b'=') {
                    self.advance(2);
                    Ok(Token {
                        kind: TokenKind::Neq,
                        span: Span {
                            start,
                            end: self.pos,
                            line,
                            col,
                        },
                    })
                } else {
                    Err(SqlError::parse_at(
                        self.src,
                        Span {
                            start,
                            end: start + 1,
                            line,
                            col,
                        },
                        "Unexpected '!', expected '!=' or 'NOT'",
                    ))
                }
            }
            b'<' => {
                if self.peek_byte(1) == Some(b'=') {
                    self.advance(2);
                    Ok(Token {
                        kind: TokenKind::Lte,
                        span: Span {
                            start,
                            end: self.pos,
                            line,
                            col,
                        },
                    })
                } else if self.peek_byte(1) == Some(b'>') {
                    self.advance(2);
                    Ok(Token {
                        kind: TokenKind::Neq,
                        span: Span {
                            start,
                            end: self.pos,
                            line,
                            col,
                        },
                    })
                } else {
                    Ok(self.single(TokenKind::Lt))
                }
            }
            b'>' => {
                if self.peek_byte(1) == Some(b'=') {
                    self.advance(2);
                    Ok(Token {
                        kind: TokenKind::Gte,
                        span: Span {
                            start,
                            end: self.pos,
                            line,
                            col,
                        },
                    })
                } else {
                    Ok(self.single(TokenKind::Gt))
                }
            }
            b'$' | b'?' => {
                self.advance(1);
                let num_start = self.pos;
                while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    self.advance(1);
                }
                if self.pos == num_start {
                    return Err(SqlError::parse_at(
                        self.src,
                        Span {
                            start,
                            end: self.pos,
                            line,
                            col,
                        },
                        "Positional parameter must carry a 1-based index (e.g. $1 or ?1)",
                    ));
                }
                let idx: usize = self.src[num_start..self.pos].parse().map_err(|_| {
                    SqlError::parse_at(
                        self.src,
                        Span {
                            start,
                            end: self.pos,
                            line,
                            col,
                        },
                        "Invalid positional parameter index",
                    )
                })?;
                if idx == 0 {
                    return Err(SqlError::parse_at(
                        self.src,
                        Span {
                            start,
                            end: self.pos,
                            line,
                            col,
                        },
                        "Positional parameters are 1-indexed ($1, $2, ...)",
                    ));
                }
                Ok(Token {
                    kind: TokenKind::PositionalParam(idx),
                    span: Span {
                        start,
                        end: self.pos,
                        line,
                        col,
                    },
                })
            }
            b':' => {
                self.advance(1);
                let id_start = self.pos;
                while self.pos < self.bytes.len()
                    && (self.bytes[self.pos].is_ascii_alphanumeric()
                        || self.bytes[self.pos] == b'_')
                {
                    self.advance(1);
                }
                if self.pos == id_start {
                    return Err(SqlError::parse_at(
                        self.src,
                        Span {
                            start,
                            end: self.pos,
                            line,
                            col,
                        },
                        "Expected parameter name after ':' (e.g. :hlc_now)",
                    ));
                }
                Ok(Token {
                    kind: TokenKind::NamedParam(&self.src[id_start..self.pos]),
                    span: Span {
                        start,
                        end: self.pos,
                        line,
                        col,
                    },
                })
            }
            b'\'' => self.lex_string_literal(start, line, col),
            b'"' => self.lex_quoted_ident(start, line, col),
            b'0'..=b'9' => self.lex_number(start, line, col),
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                while self.pos < self.bytes.len()
                    && (self.bytes[self.pos].is_ascii_alphanumeric()
                        || self.bytes[self.pos] == b'_')
                {
                    self.advance(1);
                }
                Ok(Token {
                    kind: TokenKind::Ident(&self.src[start..self.pos]),
                    span: Span {
                        start,
                        end: self.pos,
                        line,
                        col,
                    },
                })
            }
            _ => Err(SqlError::parse_at(
                self.src,
                Span {
                    start,
                    end: start + 1,
                    line,
                    col,
                },
                format!("Unexpected character '{}'", b as char),
            )),
        }
    }

    fn lex_string_literal(
        &mut self,
        start: usize,
        line: usize,
        col: usize,
    ) -> Result<Token<'a>, SqlError> {
        self.advance(1); // opening '
        let content_start = self.pos;
        let mut has_escape = false;

        loop {
            if self.pos >= self.bytes.len() {
                return Err(SqlError::parse_at(
                    self.src,
                    Span {
                        start,
                        end: self.pos,
                        line,
                        col,
                    },
                    "Unterminated single-quoted string literal",
                ));
            }
            if self.bytes[self.pos] == b'\'' {
                if self.peek_byte(1) == Some(b'\'') {
                    has_escape = true;
                    self.advance(2);
                } else {
                    let content_end = self.pos;
                    self.advance(1); // closing '
                    let raw_slice = &self.src[content_start..content_end];
                    let cow = if has_escape {
                        Cow::Owned(raw_slice.replace("''", "'"))
                    } else {
                        Cow::Borrowed(raw_slice)
                    };
                    return Ok(Token {
                        kind: TokenKind::StringLit(cow),
                        span: Span {
                            start,
                            end: self.pos,
                            line,
                            col,
                        },
                    });
                }
            } else {
                self.advance_char();
            }
        }
    }

    fn lex_quoted_ident(
        &mut self,
        start: usize,
        line: usize,
        col: usize,
    ) -> Result<Token<'a>, SqlError> {
        self.advance(1);
        let id_start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos] != b'"' {
            self.advance_char();
        }
        if self.pos >= self.bytes.len() {
            return Err(SqlError::parse_at(
                self.src,
                Span {
                    start,
                    end: self.pos,
                    line,
                    col,
                },
                "Unterminated double-quoted identifier",
            ));
        }
        let id_end = self.pos;
        self.advance(1);
        Ok(Token {
            kind: TokenKind::Ident(&self.src[id_start..id_end]),
            span: Span {
                start,
                end: self.pos,
                line,
                col,
            },
        })
    }

    fn lex_number(&mut self, start: usize, line: usize, col: usize) -> Result<Token<'a>, SqlError> {
        let mut is_float = false;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.advance(1);
        }
        if self.pos < self.bytes.len()
            && self.bytes[self.pos] == b'.'
            && self
                .peek_byte(1)
                .map(|c| c.is_ascii_digit())
                .unwrap_or(false)
        {
            is_float = true;
            self.advance(1);
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.advance(1);
            }
        }
        let slice = &self.src[start..self.pos];
        let span = Span {
            start,
            end: self.pos,
            line,
            col,
        };
        if is_float {
            let val: f64 = slice
                .parse()
                .map_err(|_| SqlError::parse_at(self.src, span, "Invalid floating-point literal"))?;
            Ok(Token {
                kind: TokenKind::FloatLit(val),
                span,
            })
        } else {
            let val: i64 = slice
                .parse()
                .map_err(|_| SqlError::parse_at(self.src, span, "Invalid integer literal"))?;
            Ok(Token {
                kind: TokenKind::IntLit(val),
                span,
            })
        }
    }

    fn skip_whitespace_and_comments(&mut self) {
        loop {
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
                if self.bytes[self.pos] == b'\n' {
                    self.pos += 1;
                    self.line += 1;
                    self.col = 1;
                } else {
                    self.pos += 1;
                    self.col += 1;
                }
            }
            // `--` single-line SQL comment
            if self.pos + 1 < self.bytes.len()
                && self.bytes[self.pos] == b'-'
                && self.bytes[self.pos + 1] == b'-'
            {
                while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                    self.pos += 1;
                }
                continue;
            }
            break;
        }
    }

    fn single(&mut self, kind: TokenKind<'a>) -> Token<'a> {
        let start = self.pos;
        let line = self.line;
        let col = self.col;
        self.advance(1);
        Token {
            kind,
            span: Span {
                start,
                end: self.pos,
                line,
                col,
            },
        }
    }

    fn peek_byte(&self, delta: usize) -> Option<u8> {
        self.bytes.get(self.pos + delta).copied()
    }

    fn advance(&mut self, count: usize) {
        self.pos += count;
        self.col += count;
    }

    fn advance_char(&mut self) {
        let ch = self.src[self.pos..].chars().next().unwrap();
        let len = ch.len_utf8();
        self.pos += len;
        if ch == '\n' {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
    }
}
