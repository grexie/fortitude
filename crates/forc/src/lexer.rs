//! Forlica (`.for`) lexer.
//!
//! Strictly integer-only: floating-point literals (e.g. `1.5`, `1e3`) and float
//! type keywords (`float`, `f32`, `f64`, `fixed`, `ufixed`) are rejected at lex time.

use anyhow::{bail, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenKind {
    // Keywords (unambiguous; contextual keywords like `from`, `as`, `using`, `abstract`,
    // `virtual`, `override`, `super`, `error`, `type` remain `Ident` to prevent collisions!)
    Pragma,
    Forlica,
    Import,
    Interface,
    Contract,
    Library,
    Is,
    Function,
    Constructor,
    Modifier,
    Struct,
    Enum,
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
    Defer,
    While,
    Do,
    For,
    Break,
    Continue,
    Delete,
    Unchecked,
    Try,
    Catch,
    Require,
    Assert,
    Revert,
    True,
    False,
    Let,
    // Identifiers & Literals
    Ident(String),
    IntLit(String), // Decimal or 0x hex integer (up to 256-bit)
    StrLit(String),
    HexLit(Vec<u8>), // hex"deadbeef"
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
    ColonEq, // := (Yul inline assembly assignment)
    Question, // ?
    FatArrow, // =>
    // Operators
    Plus,
    Minus,
    Star,
    StarStar, // **
    Slash,
    Percent,
    PlusPlus,   // ++
    MinusMinus, // --
    PlusEq,
    MinusEq,
    StarEq,
    SlashEq,
    PercentEq,
    AmpEq,
    PipeEq,
    CaretEq,
    ShlEq,
    ShrEq,
    Shl, // <<
    Shr, // >>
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
    Tilde, // ~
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

        // Hex string literal: hex"dead_beef" or hex'deadbeef'
        if i + 3 < n && &bytes[i..i + 3] == b"hex" && (bytes[i + 3] == b'"' || bytes[i + 3] == b'\'')
        {
            let quote = bytes[i + 3];
            i += 4;
            col += 4;
            let mut hex_str = String::new();
            let mut closed = false;
            while i < n {
                if bytes[i] == quote {
                    i += 1;
                    col += 1;
                    closed = true;
                    break;
                }
                if bytes[i] == b'_' {
                    i += 1;
                    col += 1;
                    continue;
                }
                if bytes[i] == b'\n' {
                    bail!("unterminated hex literal at line {line}");
                }
                hex_str.push(bytes[i] as char);
                i += 1;
                col += 1;
            }
            if !closed {
                bail!("unterminated hex literal at line {line}");
            }
            if hex_str.len() % 2 != 0 {
                bail!("line {line}:{start_col}: hex literal must have an even number of hex digits");
            }
            let decoded = hex::decode(&hex_str)
                .map_err(|e| anyhow::anyhow!("line {line}:{start_col}: invalid hex literal: {e}"))?;
            out.push(Token {
                kind: TokenKind::HexLit(decoded),
                line,
                col: start_col,
            });
            continue;
        }

        // String literal (double-quoted `"..."` or Solidity single-quoted `'...'`, UTF-8 aware `[VM-L01]`)
        if c == '"' || c == '\'' {
            let quote = c;
            i += 1;
            col += 1;
            let mut s = String::new();
            let mut closed = false;
            let mut chars = src[i..].char_indices();
            while let Some((rel, ch)) = chars.next() {
                if ch == quote {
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
                        'n' => {
                            s.push('\n');
                            col += 2;
                        }
                        'r' => {
                            s.push('\r');
                            col += 2;
                        }
                        't' => {
                            s.push('\t');
                            col += 2;
                        }
                        '0' => {
                            s.push('\0');
                            col += 2;
                        }
                        '"' => {
                            s.push('"');
                            col += 2;
                        }
                        '\'' => {
                            s.push('\'');
                            col += 2;
                        }
                        '\\' => {
                            s.push('\\');
                            col += 2;
                        }
                        'x' => {
                            let Some((_, h1)) = chars.next() else {
                                bail!("line {line}: incomplete \\xHH escape in string literal");
                            };
                            let Some((_, h2)) = chars.next() else {
                                bail!("line {line}: incomplete \\xHH escape in string literal");
                            };
                            let (Some(d1), Some(d2)) = (h1.to_digit(16), h2.to_digit(16)) else {
                                bail!("line {line}: invalid hex digits `\\x{h1}{h2}` in string literal");
                            };
                            let byte = ((d1 << 4) | d2) as u8;
                            if byte > 0x7f {
                                bail!(
                                    "line {line}: non-ASCII byte escape `\\x{byte:02x}` in UTF-8 string literal (use `hex\"...\"` for raw non-ASCII bytes)"
                                );
                            }
                            s.push(byte as char);
                            col += 4;
                        }
                        'u' => {
                            let mut val = 0u32;
                            for _ in 0..4 {
                                let Some((_, hc)) = chars.next() else {
                                    bail!("line {line}: incomplete \\uHHHH escape in string literal");
                                };
                                let Some(d) = hc.to_digit(16) else {
                                    bail!("line {line}: invalid hex digit `{hc}` in \\uHHHH escape");
                                };
                                val = (val << 4) | d;
                            }
                            let Some(uc) = char::from_u32(val) else {
                                bail!("line {line}: invalid Unicode scalar `\\u{val:04x}`");
                            };
                            s.push(uc);
                            col += 6;
                        }
                        other => {
                            bail!(
                                "line {line}: unsupported string escape sequence `\\{other}`"
                            );
                        }
                    }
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
                // Allow Solidity non-fractional integer power-of-10 literals like `1e18` or `25e6`
                // while still rejecting negative exponents (`1e-3`) or decimal fractions (`1.5`).
                if i < n && (bytes[i] == b'e' || bytes[i] == b'E') {
                    if i + 1 < n && bytes[i + 1] == b'-' {
                        bail!(
                            "line {line}:{start_col}: negative scientific exponent is forbidden in Forlica/Solidity integer-only mode"
                        );
                    }
                    if i + 1 < n
                        && ((bytes[i + 1] as char).is_ascii_digit()
                            || (bytes[i + 1] == b'+'
                                && i + 2 < n
                                && (bytes[i + 2] as char).is_ascii_digit()))
                    {
                        i += 1;
                        col += 1;
                        if bytes[i] == b'+' {
                            i += 1;
                            col += 1;
                        }
                        let mut exp_str = String::new();
                        while i < n && ((bytes[i] as char).is_ascii_digit() || bytes[i] == b'_') {
                            if bytes[i] != b'_' {
                                exp_str.push(bytes[i] as char);
                            }
                            i += 1;
                            col += 1;
                        }
                        let exp: usize = exp_str.parse().map_err(|_| {
                            anyhow::anyhow!("line {line}:{start_col}: invalid integer exponent")
                        })?;
                        if exp > 77 {
                            bail!("line {line}:{start_col}: integer literal exponent e{exp} exceeds uint256 range");
                        }
                        if lit != "0" {
                            for _ in 0..exp {
                                lit.push('0');
                            }
                        }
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
                "import" => TokenKind::Import,
                "interface" => TokenKind::Interface,
                "contract" => TokenKind::Contract,
                "library" => TokenKind::Library,
                "is" => TokenKind::Is,
                "function" => TokenKind::Function,
                "constructor" => TokenKind::Constructor,
                "modifier" => TokenKind::Modifier,
                "struct" => TokenKind::Struct,
                "enum" => TokenKind::Enum,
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
                "defer" => TokenKind::Defer,
                "while" => TokenKind::While,
                "do" => TokenKind::Do,
                "for" => TokenKind::For,
                "break" => TokenKind::Break,
                "continue" => TokenKind::Continue,
                "delete" => TokenKind::Delete,
                "unchecked" => TokenKind::Unchecked,
                "try" => TokenKind::Try,
                "catch" => TokenKind::Catch,
                "require" => TokenKind::Require,
                "assert" => TokenKind::Assert,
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

        // Three-char operators: <<=, >>=
        if i + 2 < n {
            let three = match (bytes[i], bytes[i + 1], bytes[i + 2]) {
                (b'<', b'<', b'=') => Some(TokenKind::ShlEq),
                (b'>', b'>', b'=') => Some(TokenKind::ShrEq),
                _ => None,
            };
            if let Some(kind) = three {
                out.push(Token {
                    kind,
                    line,
                    col: start_col,
                });
                i += 3;
                col += 3;
                continue;
            }
        }

        // Two-char operators
        let next = if i + 1 < n {
            Some(bytes[i + 1] as char)
        } else {
            None
        };
        let two = match (c, next) {
            (':', Some('=')) => Some(TokenKind::ColonEq),
            ('=', Some('>')) => Some(TokenKind::FatArrow),
            ('=', Some('=')) => Some(TokenKind::EqEq),
            ('!', Some('=')) => Some(TokenKind::BangEq),
            ('<', Some('=')) => Some(TokenKind::LtEq),
            ('>', Some('=')) => Some(TokenKind::GtEq),
            ('<', Some('<')) => Some(TokenKind::Shl),
            ('>', Some('>')) => Some(TokenKind::Shr),
            ('&', Some('&')) => Some(TokenKind::AndAnd),
            ('|', Some('|')) => Some(TokenKind::OrOr),
            ('*', Some('*')) => Some(TokenKind::StarStar),
            ('+', Some('+')) => Some(TokenKind::PlusPlus),
            ('-', Some('-')) => Some(TokenKind::MinusMinus),
            ('+', Some('=')) => Some(TokenKind::PlusEq),
            ('-', Some('=')) => Some(TokenKind::MinusEq),
            ('*', Some('=')) => Some(TokenKind::StarEq),
            ('/', Some('=')) => Some(TokenKind::SlashEq),
            ('%', Some('=')) => Some(TokenKind::PercentEq),
            ('&', Some('=')) => Some(TokenKind::AmpEq),
            ('|', Some('=')) => Some(TokenKind::PipeEq),
            ('^', Some('=')) => Some(TokenKind::CaretEq),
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
            '?' => TokenKind::Question,
            '+' => TokenKind::Plus,
            '-' => TokenKind::Minus,
            '*' => TokenKind::Star,
            '/' => TokenKind::Slash,
            '%' => TokenKind::Percent,
            '=' => TokenKind::Eq,
            '<' => TokenKind::Lt,
            '>' => TokenKind::Gt,
            '!' => TokenKind::Bang,
            '~' => TokenKind::Tilde,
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
