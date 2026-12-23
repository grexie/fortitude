//! Forlica (`.for`) lexer.
//!
//! Strictly integer-only: floating-point literals (e.g. `1.5`, `1e3`) and float
//! type keywords (`float`, `f32`, `f64`, `fixed`, `ufixed`) are rejected at lex time.

use anyhow::{bail, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenKind {
    // Keywords
    Pragma,
    Forlica,
    Interface,
    Contract,
    Is,
    Function,
    Constructor,
    Event,
    Emit,
    Returns,
    Return,
    External,
    Public,
    Internal,
    Private,
    View,
    Pure,
    Payable,
    Memory,
    Calldata,
    Storage,
    Indexed,
    Constant,
    Immutable,
    Mapping,
    If,
    Else,
    While,
    For,
    Require,
    Revert,
    True,
    False,
    Let,
    // Identifiers & Literals
    Ident(String),
    IntLit(String), // Decimal or 0x hex integer (up to 256-bit)
    StrLit(String),
    // Punctuation
    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Semi,
    Comma,
    Dot,
    Colon,
    FatArrow, // =>
    // Operators
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    PlusEq,
    MinusEq,
    StarEq,
    SlashEq,
    Eq,
    EqEq,
    BangEq,
    Lt,
    LtEq,
    Gt,
    GtEq,
    AndAnd,
    OrOr,
    Bang,
    Amp,
    Pipe,
    Caret,
    Eof,
}

#[derive(Debug, Clone)]
pub struct Token {
    pub kind: TokenKind,
    pub line: usize,
    pub col: usize,
}

pub fn tokenize(src: &str) -> Result<Vec<Token>> {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut col = 1usize;
    let mut out = Vec::new();

    while i < n {
        let c = bytes[i] as char;

        // Whitespace
        if c == ' ' || c == '\t' || c == '\r' {
            i += 1;
            col += 1;
            continue;
        }
        if c == '\n' {
            i += 1;
            line += 1;
            col = 1;
            continue;
        }

        // Line comment //
        if c == '/' && i + 1 < n && bytes[i + 1] == b'/' {
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        // Block comment /* ... */
        if c == '/' && i + 1 < n && bytes[i + 1] == b'*' {
            i += 2;
            col += 2;
            let mut closed = false;
            while i + 1 < n {
                if bytes[i] == b'\n' {
                    line += 1;
                    col = 1;
                    i += 1;
                } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    col += 2;
                    closed = true;
                    break;
                } else {
                    i += 1;
                    col += 1;
                }
            }
            if !closed {
                bail!("unterminated block comment at line {line}");
            }
            continue;
        }

        let start_col = col;

        // String literal (UTF-8 aware via `char_indices()`, `[VM-L01]`)
        if c == '"' {
            i += 1;
            col += 1;
            let mut s = String::new();
            let mut closed = false;
            let mut chars = src[i..].char_indices();
            while let Some((rel, ch)) = chars.next() {
                if ch == '"' {
                    i += rel + 1;
                    col += 1;
                    closed = true;
                    break;
                }
                if ch == '\\' {
                    let Some((_, esc)) = chars.next() else {
                        bail!("unterminated string escape at line {line}");
                    };
                    match esc {
                        'n' => s.push('\n'),
                        'r' => s.push('\r'),
                        't' => s.push('\t'),
                        '"' => s.push('"'),
                        '\\' => s.push('\\'),
                        other => s.push(other),
                    }
                    col += 2;
                } else if ch == '\n' {
                    bail!("unterminated string literal at line {line}");
                } else {
                    s.push(ch);
                    col += 1;
                }
            }
            if !closed {
                bail!("unterminated string literal at line {line}");
            }
            out.push(Token {
                kind: TokenKind::StrLit(s),
                line,
                col: start_col,
            });
            continue;
        }

        // Integer literal (decimal or 0x hex, underscores permitted)
        if c.is_ascii_digit() {
            let mut lit = String::new();
            if c == '0' && i + 1 < n && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X') {
                lit.push_str("0x");
                i += 2;
                col += 2;
                while i < n && ((bytes[i] as char).is_ascii_hexdigit() || bytes[i] == b'_') {
                    if bytes[i] != b'_' {
                        lit.push(bytes[i] as char);
                    }
                    i += 1;
                    col += 1;
                }
            } else {
                while i < n && ((bytes[i] as char).is_ascii_digit() || bytes[i] == b'_') {
                    if bytes[i] != b'_' {
                        lit.push(bytes[i] as char);
                    }
                    i += 1;
                    col += 1;
                }
                // Reject floating-point literals cleanly (unless inside pragma version!)
                if i < n && bytes[i] == b'.' && i + 1 < n && (bytes[i + 1] as char).is_ascii_digit()
                {
                    let is_pragma_line = out
                        .iter()
                        .rev()
                        .take_while(|t| t.line == line)
                        .any(|t| matches!(t.kind, TokenKind::Pragma));
                    if !is_pragma_line {
                        bail!(
                            "line {line}:{start_col}: floating-point literals are forbidden in Forlica (integer-only Fortitude VM)"
                        );
                    }
                }
            }
            out.push(Token {
                kind: TokenKind::IntLit(lit),
                line,
                col: start_col,
            });
            continue;
        }

        // Identifiers & Keywords
        if c.is_ascii_alphabetic() || c == '_' {
            let mut ident = String::new();
            while i < n && ((bytes[i] as char).is_ascii_alphanumeric() || bytes[i] == b'_') {
                ident.push(bytes[i] as char);
                i += 1;
                col += 1;
            }
            // Reject floating-point type keywords
            if matches!(
                ident.as_str(),
                "f32" | "f64" | "float" | "double" | "fixed" | "ufixed"
            ) {
                bail!(
                    "line {line}:{start_col}: floating-point type `{ident}` is forbidden in Forlica (use uint256/int256 integer arithmetic)"
                );
            }
            let kind = match ident.as_str() {
                "pragma" => TokenKind::Pragma,
                "forlica" => TokenKind::Forlica,
                "interface" => TokenKind::Interface,
                "contract" => TokenKind::Contract,
                "is" => TokenKind::Is,
                "function" => TokenKind::Function,
                "constructor" => TokenKind::Constructor,
                "event" => TokenKind::Event,
                "emit" => TokenKind::Emit,
                "returns" => TokenKind::Returns,
                "return" => TokenKind::Return,
                "external" => TokenKind::External,
                "public" => TokenKind::Public,
                "internal" => TokenKind::Internal,
                "private" => TokenKind::Private,
                "view" => TokenKind::View,
                "pure" => TokenKind::Pure,
                "payable" => TokenKind::Payable,
                "memory" => TokenKind::Memory,
                "calldata" => TokenKind::Calldata,
                "storage" => TokenKind::Storage,
                "indexed" => TokenKind::Indexed,
                "constant" => TokenKind::Constant,
                "immutable" => TokenKind::Immutable,
                "mapping" => TokenKind::Mapping,
                "if" => TokenKind::If,
                "else" => TokenKind::Else,
                "while" => TokenKind::While,
                "for" => TokenKind::For,
                "require" => TokenKind::Require,
                "revert" => TokenKind::Revert,
                "true" => TokenKind::True,
                "false" => TokenKind::False,
                "let" => TokenKind::Let,
                _ => TokenKind::Ident(ident),
            };
            out.push(Token {
                kind,
                line,
                col: start_col,
            });
            continue;
        }

        // Two-char operators
        let next = if i + 1 < n {
            Some(bytes[i + 1] as char)
        } else {
            None
        };
        let two = match (c, next) {
            ('=', Some('>')) => Some(TokenKind::FatArrow),
            ('=', Some('=')) => Some(TokenKind::EqEq),
            ('!', Some('=')) => Some(TokenKind::BangEq),
            ('<', Some('=')) => Some(TokenKind::LtEq),
            ('>', Some('=')) => Some(TokenKind::GtEq),
            ('&', Some('&')) => Some(TokenKind::AndAnd),
            ('|', Some('|')) => Some(TokenKind::OrOr),
            ('+', Some('=')) => Some(TokenKind::PlusEq),
            ('-', Some('=')) => Some(TokenKind::MinusEq),
            ('*', Some('=')) => Some(TokenKind::StarEq),
            ('/', Some('=')) => Some(TokenKind::SlashEq),
            _ => None,
        };
        if let Some(kind) = two {
            out.push(Token {
                kind,
                line,
                col: start_col,
            });
            i += 2;
            col += 2;
            continue;
        }

        // Single-char punctuation & operators
        let one = match c {
            '{' => TokenKind::LBrace,
            '}' => TokenKind::RBrace,
            '(' => TokenKind::LParen,
            ')' => TokenKind::RParen,
            '[' => TokenKind::LBracket,
            ']' => TokenKind::RBracket,
            ';' => TokenKind::Semi,
            ',' => TokenKind::Comma,
            '.' => TokenKind::Dot,
            ':' => TokenKind::Colon,
            '+' => TokenKind::Plus,
            '-' => TokenKind::Minus,
            '*' => TokenKind::Star,
            '/' => TokenKind::Slash,
            '%' => TokenKind::Percent,
            '=' => TokenKind::Eq,
            '<' => TokenKind::Lt,
            '>' => TokenKind::Gt,
            '!' => TokenKind::Bang,
            '&' => TokenKind::Amp,
            '|' => TokenKind::Pipe,
            '^' => TokenKind::Caret,
            _ => bail!("line {line}:{start_col}: unexpected character `{c}`"),
        };
        out.push(Token {
            kind: one,
            line,
            col: start_col,
        });
        i += 1;
        col += 1;
    }

    out.push(Token {
        kind: TokenKind::Eof,
        line,
        col,
    });
    Ok(out)
}
