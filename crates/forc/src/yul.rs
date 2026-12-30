//! Inline Yul Assembly (`assembly { ... }`) Parser & Solid IR (Integer-Only WASI P2 WAT) Runtime.
//!
//! Enables `.sol` and `.for` contracts compiled by `forc` to execute Solidity inline assembly
//! natively on Fortitude's deterministic integer-only Solid VM (`fort:contract@0.1.0`), bridging
//! EVM word/memory/storage/calldata conventions onto Fortitude's host primitives cleanly:
//!
//! - **256-bit words:** Represented identically to Forlica `uint256` (32-byte LE `[u64; 4]` heap ptr).
//! - **Virtual EVM linear memory:** Bounds-checked 64 KiB big-endian byte-addressed arena allocated
//!   lazily on first `assembly` execution (zero cost for contracts without inline assembly), with
//!   Solidity's free-memory pointer initialized to `0x80` at offset `0x40`.
//! - **Storage (`sload` / `sstore`):** Endianness-bridged to `solid:chain-state/slots` (`V7+`) or
//!   `solid:chain-state/kv`, matching `var.slot` and `var.offset` 1-for-1.
//! - **Transient storage (`tload` / `tstore`, EIP-1153):** Transaction-scoped table reset on every
//!   `execute` call.
//! - **Hashing (`keccak256` vs `sha3` / `poseidon2`):** Pure integer-only bit-exact Ethereum
//!   `Keccak-256` (`0x01` pad) emitted on demand, plus native host `SHA3-256` (`0x06` pad) and
//!   `Poseidon2` (`FIP-114`).
//! - **Cross-contract calls (`call`, `staticcall`, `delegatecall`):** Lowered directly to Fortitude
//!   `solid:chain-ctx` (`call-contract`, `static-call`, `delegate-call`) with 32-byte addresses and
//!   full `returndatasize()` / `returndatacopy()` tracking.

use crate::lexer::{Token, TokenKind};
use anyhow::{bail, Result};
use std::fmt::Write as _;

/// Maximum recursion depth for Yul blocks and expressions.
const MAX_YUL_DEPTH: usize = 96;

#[derive(Debug, Clone)]
pub struct YulBlock {
    pub memory_safe: bool,
    pub stmts: Vec<YulStmt>,
}

#[derive(Debug, Clone)]
pub enum YulLiteral {
    Int(String),
    Bool(bool),
    Str(String),
    Hex(Vec<u8>),
}

#[derive(Debug, Clone)]
pub enum YulExpr {
    Lit(YulLiteral),
    Ident(String),
    /// Outer Solidity/Forlica variable metadata: `x.slot`, `x.offset`, `x.length`.
    Member {
        base: String,
        field: String,
    },
    Call {
        name: String,
        args: Vec<YulExpr>,
    },
}

#[derive(Debug, Clone)]
pub struct YulCase {
    pub value: YulLiteral,
    pub body: Vec<YulStmt>,
}

#[derive(Debug, Clone)]
pub enum YulStmt {
    Block(Vec<YulStmt>),
    VarDecl {
        names: Vec<String>,
        init: Option<YulExpr>,
    },
    Assign {
        names: Vec<String>,
        value: YulExpr,
    },
    If {
        cond: YulExpr,
        body: Vec<YulStmt>,
    },
    Switch {
        expr: YulExpr,
        cases: Vec<YulCase>,
        default: Option<Vec<YulStmt>>,
    },
    For {
        init: Vec<YulStmt>,
        cond: YulExpr,
        post: Vec<YulStmt>,
        body: Vec<YulStmt>,
    },
    Break,
    Continue,
    Leave,
    FnDecl {
        name: String,
        params: Vec<String>,
        returns: Vec<String>,
        body: Vec<YulStmt>,
    },
    ExprStmt(YulExpr),
}

// ============================================================================
// Yul Parser (consumes `forc::lexer::Token` slice cleanly)
// ============================================================================

struct YulParser<'a> {
    tokens: &'a [Token],
    pos: &'a mut usize,
    depth: usize,
}

pub fn parse_yul_block(tokens: &[Token], pos: &mut usize) -> Result<YulBlock> {
    let mut p = YulParser {
        tokens,
        pos,
        depth: 0,
    };
    p.parse_assembly_stmt()
}

impl<'a> YulParser<'a> {
    fn peek(&self) -> &Token {
        &self.tokens[(*self.pos).min(self.tokens.len() - 1)]
    }

    fn peek_kind(&self) -> &TokenKind {
        &self.peek().kind
    }

    fn peek_n(&self, off: usize) -> &TokenKind {
        let idx = (*self.pos + off).min(self.tokens.len() - 1);
        &self.tokens[idx].kind
    }

    fn bump(&mut self) -> Token {
        let t = self.peek().clone();
        if *self.pos + 1 < self.tokens.len() {
            *self.pos += 1;
        }
        t
    }

    fn expect(&mut self, expected: &TokenKind) -> Result<Token> {
        let t = self.peek().clone();
        if &t.kind == expected {
            self.bump();
            Ok(t)
        } else {
            bail!(
                "line {}:{}: expected {:?} in inline assembly, found {:?}",
                t.line,
                t.col,
                expected,
                t.kind
            )
        }
    }

    fn is_yul_ident_token(kind: &TokenKind) -> Option<String> {
        // In Yul, many Solidity keywords (e.g. `return`, `revert`, `byte`, `address`, `delete`,
        // `memory`, `storage`, `calldata`, `pure`, `view`, `payable`, `is`, `do`, `while`, `if`,
        // `for`, `let`, `function`) can appear as identifiers or opcode names (`return(p, n)`,
        // `revert(p, n)`). Map opcode-capable Solidity keywords cleanly!
        match kind {
            TokenKind::Ident(s) => Some(s.clone()),
            TokenKind::Return => Some("return".into()),
            TokenKind::Revert => Some("revert".into()),
            TokenKind::Memory => Some("memory".into()),
            TokenKind::Storage => Some("storage".into()),
            TokenKind::Calldata => Some("calldata".into()),
            TokenKind::Payable => Some("payable".into()),
            TokenKind::External => Some("external".into()),
            TokenKind::Public => Some("public".into()),
            TokenKind::Internal => Some("internal".into()),
            TokenKind::Private => Some("private".into()),
            TokenKind::View => Some("view".into()),
            TokenKind::Pure => Some("pure".into()),
            TokenKind::Delete => Some("delete".into()),
            TokenKind::Is => Some("is".into()),
            TokenKind::Event => Some("event".into()),
            TokenKind::Emit => Some("emit".into()),
            TokenKind::Mapping => Some("mapping".into()),
            TokenKind::Constant => Some("constant".into()),
            TokenKind::Immutable => Some("immutable".into()),
            TokenKind::Contract => Some("contract".into()),
            TokenKind::Library => Some("library".into()),
            TokenKind::Interface => Some("interface".into()),
            TokenKind::Struct => Some("struct".into()),
            TokenKind::Enum => Some("enum".into()),
            TokenKind::Modifier => Some("modifier".into()),
            TokenKind::Constructor => Some("constructor".into()),
            TokenKind::Indexed => Some("indexed".into()),
            TokenKind::Require => Some("require".into()),
            TokenKind::Assert => Some("assert".into()),
            TokenKind::Try => Some("try".into()),
            TokenKind::Catch => Some("catch".into()),
            TokenKind::Unchecked => Some("unchecked".into()),
            TokenKind::Forlica => Some("forlica".into()),
            _ => None,
        }
    }

    fn expect_yul_ident(&mut self) -> Result<String> {
        let t = self.bump();
        if let Some(name) = Self::is_yul_ident_token(&t.kind) {
            Ok(name)
        } else {
            bail!(
                "line {}:{}: expected Yul identifier, found {:?}",
                t.line,
                t.col,
                t.kind
            )
        }
    }

    fn with_depth<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        self.depth += 1;
        if self.depth > MAX_YUL_DEPTH {
            let t = self.peek();
            let (line, col) = (t.line, t.col);
            self.depth -= 1;
            bail!("line {line}:{col}: inline assembly exceeds maximum nesting depth ({MAX_YUL_DEPTH})");
        }
        let r = f(self);
        self.depth -= 1;
        r
    }

    fn parse_assembly_stmt(&mut self) -> Result<YulBlock> {
        // Consume contextual `assembly` identifier
        let t = self.bump();
        match &t.kind {
            TokenKind::Ident(s) if s == "assembly" => {}
            other => bail!(
                "line {}:{}: expected `assembly`, found {:?}",
                t.line,
                t.col,
                other
            ),
        }
        // Optional dialect string: `assembly "evmasm" { ... }`
        if let TokenKind::StrLit(_) = self.peek_kind() {
            self.bump();
        }
        // Optional assembly flags: `assembly ("memory-safe") { ... }`
        let mut memory_safe = false;
        if *self.peek_kind() == TokenKind::LParen {
            self.bump();
            while *self.peek_kind() != TokenKind::RParen && *self.peek_kind() != TokenKind::Eof {
                if let TokenKind::StrLit(flag) = self.bump().kind {
                    if flag == "memory-safe" {
                        memory_safe = true;
                    }
                }
                if *self.peek_kind() == TokenKind::Comma {
                    self.bump();
                } else {
                    break;
                }
            }
            self.expect(&TokenKind::RParen)?;
        }
        let stmts = self.parse_block()?;
        Ok(YulBlock { memory_safe, stmts })
    }

    fn parse_block(&mut self) -> Result<Vec<YulStmt>> {
        self.with_depth(|p| {
            p.expect(&TokenKind::LBrace)?;
            let mut stmts = Vec::new();
            while *p.peek_kind() != TokenKind::RBrace && *p.peek_kind() != TokenKind::Eof {
                // Skip optional stray semicolons in assembly blocks
                if *p.peek_kind() == TokenKind::Semi {
                    p.bump();
                    continue;
                }
                stmts.push(p.parse_stmt()?);
            }
            p.expect(&TokenKind::RBrace)?;
            Ok(stmts)
        })
    }

    fn parse_stmt(&mut self) -> Result<YulStmt> {
        match self.peek_kind() {
            TokenKind::LBrace => Ok(YulStmt::Block(self.parse_block()?)),
            TokenKind::Let => self.parse_var_decl(),
            TokenKind::If => {
                self.bump();
                let cond = self.parse_expr()?;
                let body = self.parse_block()?;
                Ok(YulStmt::If { cond, body })
            }
            TokenKind::For => {
                self.bump();
                let init = self.parse_block()?;
                let cond = self.parse_expr()?;
                let post = self.parse_block()?;
                let body = self.parse_block()?;
                Ok(YulStmt::For {
                    init,
                    cond,
                    post,
                    body,
                })
            }
            TokenKind::Break => {
                self.bump();
                Ok(YulStmt::Break)
            }
            TokenKind::Continue => {
                self.bump();
                Ok(YulStmt::Continue)
            }
            TokenKind::Function => self.parse_fn_decl(),
            TokenKind::Ident(s) if s == "leave" => {
                self.bump();
                Ok(YulStmt::Leave)
            }
            TokenKind::Ident(s) if s == "switch" => self.parse_switch(),
            _ => {
                // Could be `a, b := expr` OR `a := expr` OR function call expression `mstore(0, 1)`
                if self.looks_like_yul_assign() {
                    let mut names = vec![self.expect_yul_ident()?];
                    while *self.peek_kind() == TokenKind::Comma {
                        self.bump();
                        names.push(self.expect_yul_ident()?);
                    }
                    self.expect(&TokenKind::ColonEq)?;
                    let value = self.parse_expr()?;
                    Ok(YulStmt::Assign { names, value })
                } else {
                    let expr = self.parse_expr()?;
                    Ok(YulStmt::ExprStmt(expr))
                }
            }
        }
    }

    fn looks_like_yul_assign(&self) -> bool {
        let mut idx = 0usize;
        if Self::is_yul_ident_token(self.peek_n(idx)).is_none() {
            return false;
        }
        idx += 1;
        while *self.peek_n(idx) == TokenKind::Comma {
            idx += 1;
            if Self::is_yul_ident_token(self.peek_n(idx)).is_none() {
                return false;
            }
            idx += 1;
        }
        *self.peek_n(idx) == TokenKind::ColonEq
    }

    fn parse_var_decl(&mut self) -> Result<YulStmt> {
        self.expect(&TokenKind::Let)?;
        let mut names = vec![self.expect_yul_ident()?];
        while *self.peek_kind() == TokenKind::Comma {
            self.bump();
            names.push(self.expect_yul_ident()?);
        }
        let init = if *self.peek_kind() == TokenKind::ColonEq {
            self.bump();
            Some(self.parse_expr()?)
        } else {
            None
        };
        Ok(YulStmt::VarDecl { names, init })
    }

    fn parse_switch(&mut self) -> Result<YulStmt> {
        let _ = self.bump(); // "switch"
        let expr = self.parse_expr()?;
        let mut cases = Vec::new();
        let mut default = None;
        loop {
            match self.peek_kind() {
                TokenKind::Ident(s) if s == "case" => {
                    self.bump();
                    let value = self.parse_literal()?;
                    let body = self.parse_block()?;
                    cases.push(YulCase { value, body });
                }
                TokenKind::Ident(s) if s == "default" => {
                    self.bump();
                    if default.is_some() {
                        bail!("duplicate `default` branch in Yul `switch`");
                    }
                    default = Some(self.parse_block()?);
                    break;
                }
                _ => break,
            }
        }
        if cases.is_empty() && default.is_none() {
            bail!("Yul `switch` statement must contain at least one `case` or `default`");
        }
        Ok(YulStmt::Switch {
            expr,
            cases,
            default,
        })
    }

    fn parse_fn_decl(&mut self) -> Result<YulStmt> {
        self.expect(&TokenKind::Function)?;
        let name = self.expect_yul_ident()?;
        self.expect(&TokenKind::LParen)?;
        let mut params = Vec::new();
        if *self.peek_kind() != TokenKind::RParen {
            loop {
                params.push(self.expect_yul_ident()?);
                if *self.peek_kind() == TokenKind::Comma {
                    self.bump();
                } else {
                    break;
                }
            }
        }
        self.expect(&TokenKind::RParen)?;
        let mut returns = Vec::new();
        if *self.peek_kind() == TokenKind::Minus && *self.peek_n(1) == TokenKind::Gt {
            self.bump(); // -
            self.bump(); // >
            loop {
                returns.push(self.expect_yul_ident()?);
                if *self.peek_kind() == TokenKind::Comma {
                    self.bump();
                } else {
                    break;
                }
            }
        }
        let body = self.parse_block()?;
        Ok(YulStmt::FnDecl {
            name,
            params,
            returns,
            body,
        })
    }

    fn parse_literal(&mut self) -> Result<YulLiteral> {
        let t = self.bump();
        match t.kind {
            TokenKind::IntLit(s) => Ok(YulLiteral::Int(s)),
            TokenKind::True => Ok(YulLiteral::Bool(true)),
            TokenKind::False => Ok(YulLiteral::Bool(false)),
            TokenKind::StrLit(s) => Ok(YulLiteral::Str(s)),
            TokenKind::HexLit(b) => Ok(YulLiteral::Hex(b)),
            other => bail!(
                "line {}:{}: expected Yul literal, found {:?}",
                t.line,
                t.col,
                other
            ),
        }
    }

    fn parse_expr(&mut self) -> Result<YulExpr> {
        self.with_depth(|p| match p.peek_kind() {
            TokenKind::IntLit(_)
            | TokenKind::True
            | TokenKind::False
            | TokenKind::StrLit(_)
            | TokenKind::HexLit(_) => Ok(YulExpr::Lit(p.parse_literal()?)),
            _ => {
                let name = p.expect_yul_ident()?;
                if *p.peek_kind() == TokenKind::LParen {
                    p.bump();
                    let mut args = Vec::new();
                    if *p.peek_kind() != TokenKind::RParen {
                        loop {
                            args.push(p.parse_expr()?);
                            if *p.peek_kind() == TokenKind::Comma {
                                p.bump();
                            } else {
                                break;
                            }
                        }
                    }
                    p.expect(&TokenKind::RParen)?;
                    Ok(YulExpr::Call { name, args })
                } else if *p.peek_kind() == TokenKind::Dot {
                    p.bump();
                    let field = p.expect_yul_ident()?;
                    Ok(YulExpr::Member { base: name, field })
                } else {
                    Ok(YulExpr::Ident(name))
                }
            }
        })
    }
}

/// Converts a Yul short string or hex literal into a 32-byte little-endian `[u64; 4]` 256-bit word.
/// Matches Solidity/Yul specification: short strings are left-aligned (big-endian bytes 0..len,
/// right-padded with zeros to 32 bytes).
pub fn yul_bytes_literal_to_u256_limbs(bytes: &[u8]) -> Result<[u64; 4]> {
    if bytes.len() > 32 {
        bail!(
            "Yul string/hex literal exceeds 32 bytes ({} bytes)",
            bytes.len()
        );
    }
    let mut be = [0u8; 32];
    be[..bytes.len()].copy_from_slice(bytes);
    let mut le = [0u8; 32];
    for i in 0..32 {
        le[i] = be[31 - i];
    }
    Ok([
        u64::from_le_bytes(le[0..8].try_into().unwrap()),
        u64::from_le_bytes(le[8..16].try_into().unwrap()),
        u64::from_le_bytes(le[16..24].try_into().unwrap()),
        u64::from_le_bytes(le[24..32].try_into().unwrap()),
    ])
}

// ============================================================================
// Pure Integer-Only Ethereum Keccak-256 WAT Helper (`0x01` domain separator)
// ============================================================================

/// Packed 240-byte constant table for Keccak-f[1600]:
/// - Bytes `0..192`: 24 round constants (`u64` LE)
/// - Bytes `192..216`: 24 `PILN` lane indices (`u8`)
/// - Bytes `216..240`: 24 `ROTC` left-rotation counts (`u8`)
pub fn keccak256_const_table() -> Vec<u8> {
    const RC: [u64; 24] = [
        0x0000_0000_0000_0001,
        0x0000_0000_0000_8082,
        0x8000_0000_0000_808a,
        0x8000_0000_8000_8000,
        0x0000_0000_0000_808b,
        0x0000_0000_8000_0001,
        0x8000_0000_8000_8081,
        0x8000_0000_0000_8009,
        0x0000_0000_0000_008a,
        0x0000_0000_0000_0088,
        0x0000_0000_8000_8009,
        0x0000_0000_8000_000a,
        0x0000_0000_8000_808b,
        0x8000_0000_0000_008b,
        0x8000_0000_0000_8089,
        0x8000_0000_0000_8003,
        0x8000_0000_0000_8002,
        0x8000_0000_0000_0080,
        0x0000_0000_0000_800a,
        0x8000_0000_8000_000a,
        0x8000_0000_8000_8081,
        0x8000_0000_0000_8080,
        0x0000_0000_8000_0001,
        0x8000_0000_8000_8008,
    ];
    const PILN: [u8; 24] = [
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
    ];
    const ROTC: [u8; 24] = [
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
    ];
    let mut table = Vec::with_capacity(240);
    for rc in RC {
        table.extend_from_slice(&rc.to_le_bytes());
    }
    table.extend_from_slice(&PILN);
    table.extend_from_slice(&ROTC);
    table
}

/// Emits pure integer-only `$keccak_f1600` and `$hash_keccak256(ptr, len) -> bytes32_ptr`.
///
/// Produces bit-exact Ethereum `Keccak-256` (`0x01` domain separator, rate 136 bytes) using only
/// integer Wasm instructions (`i64.xor`, `i64.and`, `i64.rotl`), 100% compliant with `solid-core`
/// Chain Mode. Emitted strictly on demand when `keccak256(...)` is used.
pub fn emit_keccak256_wat(out: &mut String, tbl_ptr: u32) {
    let piln_ptr = tbl_ptr + 192;
    let rotc_ptr = tbl_ptr + 216;
    let _ = write!(
        out,
        r#"  ;; Pure integer-only Keccak-f[1600] permutation & Ethereum Keccak-256 (`0x01` pad)
  (func $keccak_f1600 (param $st i32) (param $bc i32)
    (local $r i32) (local $i i32) (local $j i32) (local $t i64) (local $t2 i64)
    (local $b0 i64) (local $b1 i64) (local $b2 i64) (local $b3 i64) (local $b4 i64)
    (local.set $r (i32.const 0))
    (loop $rounds
      ;; Theta: bc[i] = st[i] ^ st[i+5] ^ st[i+10] ^ st[i+15] ^ st[i+20]
      (local.set $i (i32.const 0))
      (loop $th1
        (i64.store (i32.add (local.get $bc) (i32.shl (local.get $i) (i32.const 3)))
          (i64.xor
            (i64.xor
              (i64.load (i32.add (local.get $st) (i32.shl (local.get $i) (i32.const 3))))
              (i64.load (i32.add (local.get $st) (i32.shl (i32.add (local.get $i) (i32.const 5)) (i32.const 3)))))
            (i64.xor
              (i64.load (i32.add (local.get $st) (i32.shl (i32.add (local.get $i) (i32.const 10)) (i32.const 3))))
              (i64.xor
                (i64.load (i32.add (local.get $st) (i32.shl (i32.add (local.get $i) (i32.const 15)) (i32.const 3))))
                (i64.load (i32.add (local.get $st) (i32.shl (i32.add (local.get $i) (i32.const 20)) (i32.const 3))))))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br_if $th1 (i32.lt_u (local.get $i) (i32.const 5))))
      (local.set $i (i32.const 0))
      (loop $th2
        (local.set $t
          (i64.xor
            (i64.load (i32.add (local.get $bc) (i32.shl (i32.rem_u (i32.add (local.get $i) (i32.const 4)) (i32.const 5)) (i32.const 3))))
            (i64.rotl
              (i64.load (i32.add (local.get $bc) (i32.shl (i32.rem_u (i32.add (local.get $i) (i32.const 1)) (i32.const 5)) (i32.const 3))))
              (i64.const 1))))
        (local.set $j (i32.const 0))
        (loop $th3
          (i64.store (i32.add (local.get $st) (i32.shl (i32.add (local.get $j) (local.get $i)) (i32.const 3)))
            (i64.xor
              (i64.load (i32.add (local.get $st) (i32.shl (i32.add (local.get $j) (local.get $i)) (i32.const 3))))
              (local.get $t)))
          (local.set $j (i32.add (local.get $j) (i32.const 5)))
          (br_if $th3 (i32.lt_u (local.get $j) (i32.const 25))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br_if $th2 (i32.lt_u (local.get $i) (i32.const 5))))
      ;; Rho + Pi
      (local.set $t (i64.load offset=8 (local.get $st)))
      (local.set $i (i32.const 0))
      (loop $rp
        (local.set $j (i32.load8_u (i32.add (i32.const {piln_ptr}) (local.get $i))))
        (local.set $t2 (i64.load (i32.add (local.get $st) (i32.shl (local.get $j) (i32.const 3)))))
        (i64.store (i32.add (local.get $st) (i32.shl (local.get $j) (i32.const 3)))
          (i64.rotl (local.get $t) (i64.extend_i32_u (i32.load8_u (i32.add (i32.const {rotc_ptr}) (local.get $i))))))
        (local.set $t (local.get $t2))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br_if $rp (i32.lt_u (local.get $i) (i32.const 24))))
      ;; Chi
      (local.set $j (i32.const 0))
      (loop $chi
        (local.set $b0 (i64.load (i32.add (local.get $st) (i32.shl (local.get $j) (i32.const 3)))))
        (local.set $b1 (i64.load (i32.add (local.get $st) (i32.shl (i32.add (local.get $j) (i32.const 1)) (i32.const 3)))))
        (local.set $b2 (i64.load (i32.add (local.get $st) (i32.shl (i32.add (local.get $j) (i32.const 2)) (i32.const 3)))))
        (local.set $b3 (i64.load (i32.add (local.get $st) (i32.shl (i32.add (local.get $j) (i32.const 3)) (i32.const 3)))))
        (local.set $b4 (i64.load (i32.add (local.get $st) (i32.shl (i32.add (local.get $j) (i32.const 4)) (i32.const 3)))))
        (i64.store (i32.add (local.get $st) (i32.shl (local.get $j) (i32.const 3)))
          (i64.xor (local.get $b0) (i64.and (i64.xor (local.get $b1) (i64.const -1)) (local.get $b2))))
        (i64.store (i32.add (local.get $st) (i32.shl (i32.add (local.get $j) (i32.const 1)) (i32.const 3)))
          (i64.xor (local.get $b1) (i64.and (i64.xor (local.get $b2) (i64.const -1)) (local.get $b3))))
        (i64.store (i32.add (local.get $st) (i32.shl (i32.add (local.get $j) (i32.const 2)) (i32.const 3)))
          (i64.xor (local.get $b2) (i64.and (i64.xor (local.get $b3) (i64.const -1)) (local.get $b4))))
        (i64.store (i32.add (local.get $st) (i32.shl (i32.add (local.get $j) (i32.const 3)) (i32.const 3)))
          (i64.xor (local.get $b3) (i64.and (i64.xor (local.get $b4) (i64.const -1)) (local.get $b0))))
        (i64.store (i32.add (local.get $st) (i32.shl (i32.add (local.get $j) (i32.const 4)) (i32.const 3)))
          (i64.xor (local.get $b4) (i64.and (i64.xor (local.get $b0) (i64.const -1)) (local.get $b1))))
        (local.set $j (i32.add (local.get $j) (i32.const 5)))
        (br_if $chi (i32.lt_u (local.get $j) (i32.const 25))))
      ;; Iota
      (i64.store (local.get $st)
        (i64.xor (i64.load (local.get $st))
          (i64.load (i32.add (i32.const {tbl_ptr}) (i32.shl (local.get $r) (i32.const 3))))))
      (local.set $r (i32.add (local.get $r) (i32.const 1)))
      (br_if $rounds (i32.lt_u (local.get $r) (i32.const 24)))))

  (func $hash_keccak256 (param $ptr i32) (param $len i32) (result i32)
    (local $st i32) (local $bc i32) (local $i i32) (local $pos i32) (local $out i32)
    (local.set $st (call $alloc (i32.const 240)))
    (local.set $bc (i32.add (local.get $st) (i32.const 200)))
    ;; Zero 200-byte sponge state
    (local.set $i (i32.const 0))
    (loop $z
      (i64.store (i32.add (local.get $st) (local.get $i)) (i64.const 0))
      (local.set $i (i32.add (local.get $i) (i32.const 8)))
      (br_if $z (i32.lt_u (local.get $i) (i32.const 200))))
    ;; Absorb byte-by-byte at rate = 136 bytes
    (local.set $i (i32.const 0))
    (local.set $pos (i32.const 0))
    (block $abs_done
      (loop $abs
        (br_if $abs_done (i32.ge_u (local.get $i) (local.get $len)))
        (i32.store8 (i32.add (local.get $st) (local.get $pos))
          (i32.xor
            (i32.load8_u (i32.add (local.get $st) (local.get $pos)))
            (i32.load8_u (i32.add (local.get $ptr) (local.get $i)))))
        (local.set $pos (i32.add (local.get $pos) (i32.const 1)))
        (if (i32.eq (local.get $pos) (i32.const 136))
          (then
            (call $keccak_f1600 (local.get $st) (local.get $bc))
            (local.set $pos (i32.const 0))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $abs)))
    ;; Ethereum Keccak-256 padding: XOR 0x01 at pos, XOR 0x80 at rate-1 (135)
    (i32.store8 (i32.add (local.get $st) (local.get $pos))
      (i32.xor (i32.load8_u (i32.add (local.get $st) (local.get $pos))) (i32.const 1)))
    (i32.store8 offset=135 (local.get $st)
      (i32.xor (i32.load8_u offset=135 (local.get $st)) (i32.const 128)))
    (call $keccak_f1600 (local.get $st) (local.get $bc))
    (local.set $out (call $alloc (i32.const 32)))
    (call $memcpy (local.get $out) (local.get $st) (i32.const 32))
    (local.get $out))
"#
    );
}

// ============================================================================
// Solid IR (Integer-Only WAT) Runtime for Inline Yul Assembly
// ============================================================================

/// Emits the Yul/EVM-to-Solid-IR runtime helpers strictly on demand (only when a contract contains
/// an `assembly { ... }` block).
pub fn emit_yul_runtime_wat(
    out: &mut String,
    slots: bool,
    err_oob: (u32, u32),
    err_invalid: (u32, u32),
    uses_yul_call: bool,
    uses_yul_staticcall: bool,
    uses_yul_delegatecall: bool,
    uses_yul_tstorage: bool,
    uses_yul_log: bool,
) {
    let _ = write!(
        out,
        r#"  ;; === Inline Yul Assembly -> Fortitude Solid IR Runtime ===
  ;; Lazily initializes a 64 KiB bounds-checked EVM virtual linear memory arena
  ;; with Solidity's free-memory pointer (0x80) stored big-endian at offset 0x40.
  (func $evm_ensure_mem
    (local $base i32) (local $i i32)
    (if (i32.eqz (global.get $evm_mem_base))
      (then
        (local.set $base (call $alloc (i32.const 65536)))
        (local.set $i (i32.const 0))
        (loop $z
          (i64.store (i32.add (local.get $base) (local.get $i)) (i64.const 0))
          (local.set $i (i32.add (local.get $i) (i32.const 8)))
          (br_if $z (i32.lt_u (local.get $i) (i32.const 65536))))
        ;; Solidity free memory pointer at 0x40 = 0x80 (big-endian word: byte 0x5f = 0x80)
        (i32.store8 offset=95 (local.get $base) (i32.const 128))
        (global.set $evm_mem_base (local.get $base))
        (global.set $evm_msize (i32.const 128)))))

  ;; Convert LE u256 word to bounded i32 offset (< 65536), reverting cleanly on overflow.
  (func $evm_u256_to_off (param $w i32) (result i32)
    (local $lo i64)
    (if (i64.ne (i64.or (i64.load offset=8 (local.get $w))
          (i64.or (i64.load offset=16 (local.get $w)) (i64.load offset=24 (local.get $w)))) (i64.const 0))
      (then
        (call $set_revert (i32.const {oob_p}) (i32.const {oob_l}))
        (return (i32.const 0))))
    (local.set $lo (i64.load (local.get $w)))
    (if (i64.gt_u (local.get $lo) (i64.const 65536))
      (then
        (call $set_revert (i32.const {oob_p}) (i32.const {oob_l}))
        (return (i32.const 0))))
    (i32.wrap_i64 (local.get $lo)))

  (func $evm_touch (param $end i32)
    (local $aligned i32)
    (if (i32.gt_u (local.get $end) (i32.const 65536))
      (then
        (call $set_revert (i32.const {oob_p}) (i32.const {oob_l}))
        (return)))
    (local.set $aligned (i32.and (i32.add (local.get $end) (i32.const 31)) (i32.const -32)))
    (if (i32.gt_u (local.get $aligned) (global.get $evm_msize))
      (then (global.set $evm_msize (local.get $aligned)))))

  ;; mload(off): load 32 big-endian bytes from EVM memory -> LE u256 word
  (func $yul_mload (param $off_w i32) (result i32)
    (local $off i32)
    (call $evm_ensure_mem)
    (local.set $off (call $evm_u256_to_off (local.get $off_w)))
    (if (global.get $reverted) (then (return (call $b32_zero))))
    (call $evm_touch (i32.add (local.get $off) (i32.const 32)))
    (if (global.get $reverted) (then (return (call $b32_zero))))
    (call $b32_rev (i32.add (global.get $evm_mem_base) (local.get $off))))

  ;; mstore(off, val): store LE u256 word as 32 big-endian bytes in EVM memory
  (func $yul_mstore (param $off_w i32) (param $val_w i32)
    (local $off i32) (local $be i32)
    (call $evm_ensure_mem)
    (local.set $off (call $evm_u256_to_off (local.get $off_w)))
    (if (global.get $reverted) (then (return)))
    (call $evm_touch (i32.add (local.get $off) (i32.const 32)))
    (if (global.get $reverted) (then (return)))
    (local.set $be (call $b32_rev (local.get $val_w)))
    (call $memcpy (i32.add (global.get $evm_mem_base) (local.get $off)) (local.get $be) (i32.const 32)))

  ;; mstore8(off, val): store low byte of LE u256 word at EVM memory offset
  (func $yul_mstore8 (param $off_w i32) (param $val_w i32)
    (local $off i32)
    (call $evm_ensure_mem)
    (local.set $off (call $evm_u256_to_off (local.get $off_w)))
    (if (global.get $reverted) (then (return)))
    (call $evm_touch (i32.add (local.get $off) (i32.const 1)))
    (if (global.get $reverted) (then (return)))
    (i32.store8 (i32.add (global.get $evm_mem_base) (local.get $off)) (i32.load8_u (local.get $val_w))))

  ;; mcopy(dst, src, len): overlap-safe copy inside EVM memory (EIP-5656)
  (func $yul_mcopy (param $dst_w i32) (param $src_w i32) (param $len_w i32)
    (local $dst i32) (local $src i32) (local $len i32) (local $tmp i32)
    (call $evm_ensure_mem)
    (local.set $dst (call $evm_u256_to_off (local.get $dst_w)))
    (local.set $src (call $evm_u256_to_off (local.get $src_w)))
    (local.set $len (call $evm_u256_to_off (local.get $len_w)))
    (if (global.get $reverted) (then (return)))
    (if (i32.eqz (local.get $len)) (then (return)))
    (call $evm_touch (i32.add (local.get $dst) (local.get $len)))
    (call $evm_touch (i32.add (local.get $src) (local.get $len)))
    (if (global.get $reverted) (then (return)))
    (local.set $tmp (call $alloc (local.get $len)))
    (call $memcpy (local.get $tmp) (i32.add (global.get $evm_mem_base) (local.get $src)) (local.get $len))
    (call $memcpy (i32.add (global.get $evm_mem_base) (local.get $dst)) (local.get $tmp) (local.get $len)))

  ;; Bridge a Forlica bytes/string buffer `[u32 len, data...]` into EVM memory `[u256_be(len), data...]`
  (func $evm_bridge_bytes_in (param $fbuf i32) (result i32)
    (local $len i32) (local $ptr i32) (local $end i32) (local $len_be i32)
    (call $evm_ensure_mem)
    (local.set $len (if (result i32) (i32.eqz (local.get $fbuf)) (then (i32.const 0)) (else (i32.load (local.get $fbuf)))))
    ;; Read Solidity free memory pointer at 0x40 (or fallback to $evm_msize)
    (local.set $ptr (call $evm_u256_to_off (call $b32_rev (i32.add (global.get $evm_mem_base) (i32.const 64)))))
    (if (i32.lt_u (local.get $ptr) (global.get $evm_msize))
      (then (local.set $ptr (global.get $evm_msize))))
    (local.set $end (i32.and (i32.add (i32.add (local.get $ptr) (i32.add (i32.const 32) (local.get $len))) (i32.const 31)) (i32.const -32)))
    (call $evm_touch (local.get $end))
    (if (global.get $reverted) (then (return (call $b32_zero))))
    (local.set $len_be (call $b32_rev (call $u256_from_u64 (i64.extend_i32_u (local.get $len)))))
    (call $memcpy (i32.add (global.get $evm_mem_base) (local.get $ptr)) (local.get $len_be) (i32.const 32))
    (if (i32.gt_u (local.get $len) (i32.const 0))
      (then (call $memcpy (i32.add (global.get $evm_mem_base) (i32.add (local.get $ptr) (i32.const 32)))
              (i32.add (local.get $fbuf) (i32.const 4)) (local.get $len))))
    ;; Advance free memory pointer at 0x40
    (call $yul_mstore (call $u256_from_u64 (i64.const 64)) (call $u256_from_u64 (i64.extend_i32_u (local.get $end))))
    (call $u256_from_u64 (i64.extend_i32_u (local.get $ptr))))

  ;; Bridge EVM `[u256_be(len), data...]` back into a Forlica `[u32 len, data...]` buffer
  (func $evm_bridge_bytes_out (param $off_w i32) (result i32)
    (local $off i32) (local $len i32)
    (call $evm_ensure_mem)
    (local.set $off (call $evm_u256_to_off (local.get $off_w)))
    (if (global.get $reverted) (then (return (call $str_from_raw (i32.const 0) (i32.const 0)))))
    (local.set $len (call $evm_u256_to_off (call $yul_mload (local.get $off_w))))
    (if (global.get $reverted) (then (return (call $str_from_raw (i32.const 0) (i32.const 0)))))
    (call $evm_touch (i32.add (i32.add (local.get $off) (i32.const 32)) (local.get $len)))
    (if (global.get $reverted) (then (return (call $str_from_raw (i32.const 0) (i32.const 0)))))
    (call $str_from_raw (i32.add (global.get $evm_mem_base) (i32.add (local.get $off) (i32.const 32))) (local.get $len)))

  ;; Exact EVM arithmetic semantics (div/mod by zero return 0, never trap!)
  (func $yul_iszero_i32 (param $a i32) (result i32)
    (i64.eqz
      (i64.or
        (i64.or (i64.load (local.get $a)) (i64.load offset=8 (local.get $a)))
        (i64.or (i64.load offset=16 (local.get $a)) (i64.load offset=24 (local.get $a))))))

  (func $yul_div (param $a i32) (param $b i32) (result i32)
    (if (call $yul_iszero_i32 (local.get $b)) (then (return (call $b32_zero))))
    (call $u256_divmod (local.get $a) (local.get $b) (i32.const 0)))

  (func $yul_mod (param $a i32) (param $b i32) (result i32)
    (if (call $yul_iszero_i32 (local.get $b)) (then (return (call $b32_zero))))
    (call $u256_divmod (local.get $a) (local.get $b) (i32.const 1)))

  (func $yul_sdiv (param $a i32) (param $b i32) (result i32)
    (local $b_neg1 i32)
    (if (call $yul_iszero_i32 (local.get $b)) (then (return (call $b32_zero))))
    (local.set $b_neg1
      (i32.and
        (i32.and (i64.eq (i64.load (local.get $b)) (i64.const -1)) (i64.eq (i64.load offset=8 (local.get $b)) (i64.const -1)))
        (i32.and (i64.eq (i64.load offset=16 (local.get $b)) (i64.const -1)) (i64.eq (i64.load offset=24 (local.get $b)) (i64.const -1)))))
    ;; EVM sdiv(INT256_MIN, -1) == INT256_MIN (never reverts!)
    (if (i32.and (call $i256_is_min (local.get $a)) (local.get $b_neg1))
      (then (return (local.get $a))))
    (call $i256_divmod (local.get $a) (local.get $b) (i32.const 0)))

  (func $yul_smod (param $a i32) (param $b i32) (result i32)
    (if (call $yul_iszero_i32 (local.get $b)) (then (return (call $b32_zero))))
    (call $i256_divmod (local.get $a) (local.get $b) (i32.const 1)))

  ;; Fast modular addition for already-reduced operands `x < n, y < n`: `(x + y) % n` in O(1)
  (func $yul_add_reduced (param $x i32) (param $y i32) (param $n i32) (result i32)
    (local $sum i32) (local $carry i32)
    (local.set $sum (call $u256_add_wrap (local.get $x) (local.get $y)))
    (local.set $carry (i32.wrap_i64 (call $u256_lt (local.get $sum) (local.get $x))))
    (if (i32.or (local.get $carry) (i64.eqz (call $u256_lt (local.get $sum) (local.get $n))))
      (then (return (call $u256_sub_wrap (local.get $sum) (local.get $n)))))
    (local.get $sum))

  ;; Exact 257-bit addmod(a, b, n) = (a + b) % n (returns 0 if n == 0)
  (func $yul_addmod (param $a i32) (param $b i32) (param $n i32) (result i32)
    (local $am i32) (local $bm i32)
    (if (call $yul_iszero_i32 (local.get $n)) (then (return (call $b32_zero))))
    (local.set $am (if (result i32) (i64.ne (call $u256_lt (local.get $a) (local.get $n)) (i64.const 0))
      (then (local.get $a)) (else (call $u256_divmod (local.get $a) (local.get $n) (i32.const 1)))))
    (local.set $bm (if (result i32) (i64.ne (call $u256_lt (local.get $b) (local.get $n)) (i64.const 0))
      (then (local.get $b)) (else (call $u256_divmod (local.get $b) (local.get $n) (i32.const 1)))))
    (call $yul_add_reduced (local.get $am) (local.get $bm) (local.get $n)))

  ;; Exact 512-bit mulmod(a, b, n) = (a * b) % n via O(256) double-and-add mod n (returns 0 if n == 0)
  (func $yul_mulmod (param $a i32) (param $b i32) (param $n i32) (result i32)
    (local $res i32) (local $cur i32) (local $bit i32) (local $limb i32) (local $sh i32)
    (if (call $yul_iszero_i32 (local.get $n)) (then (return (call $b32_zero))))
    (local.set $res (call $b32_zero))
    (local.set $cur (if (result i32) (i64.ne (call $u256_lt (local.get $a) (local.get $n)) (i64.const 0))
      (then (local.get $a)) (else (call $u256_divmod (local.get $a) (local.get $n) (i32.const 1)))))
    (local.set $bit (i32.const 0))
    (loop $lp
      (local.set $limb (i32.shr_u (local.get $bit) (i32.const 6)))
      (local.set $sh (i32.and (local.get $bit) (i32.const 63)))
      (if (i64.ne (i64.and (i64.shr_u (i64.load (i32.add (local.get $b) (i32.shl (local.get $limb) (i32.const 3)))) (i64.extend_i32_u (local.get $sh))) (i64.const 1)) (i64.const 0))
        (then (local.set $res (call $yul_add_reduced (local.get $res) (local.get $cur) (local.get $n)))))
      (local.set $cur (call $yul_add_reduced (local.get $cur) (local.get $cur) (local.get $n)))
      (local.set $bit (i32.add (local.get $bit) (i32.const 1)))
      (br_if $lp (i32.lt_u (local.get $bit) (i32.const 256))))
    (local.get $res))

  ;; Exact EVM byte(i, x): extract i-th byte from MSB (0 = MSB, 31 = LSB); returns 0 if i >= 32
  (func $yul_byte (param $idx_w i32) (param $x i32) (result i32)
    (local $idx i64)
    (if (i64.ne (i64.or (i64.load offset=8 (local.get $idx_w))
          (i64.or (i64.load offset=16 (local.get $idx_w)) (i64.load offset=24 (local.get $idx_w)))) (i64.const 0))
      (then (return (call $b32_zero))))
    (local.set $idx (i64.load (local.get $idx_w)))
    (if (i64.ge_u (local.get $idx) (i64.const 32)) (then (return (call $b32_zero))))
    ;; x is stored LE, so MSB byte i is at byte offset (31 - i)
    (call $u256_from_u64 (i64.extend_i32_u (i32.load8_u (i32.add (local.get $x) (i32.sub (i32.const 31) (i32.wrap_i64 (local.get $idx))))))))

  ;; Exact EVM signextend(b, x): sign-extend x from (b + 1) low bytes
  (func $yul_signextend (param $b_w i32) (param $x i32) (result i32)
    (local $b i32) (local $out i32) (local $sign i32) (local $fill i32) (local $i i32)
    (if (i64.ne (i64.or (i64.load offset=8 (local.get $b_w))
          (i64.or (i64.load offset=16 (local.get $b_w)) (i64.load offset=24 (local.get $b_w)))) (i64.const 0))
      (then (return (local.get $x))))
    (if (i64.ge_u (i64.load (local.get $b_w)) (i64.const 31)) (then (return (local.get $x))))
    (local.set $b (i32.wrap_i64 (i64.load (local.get $b_w))))
    (local.set $out (call $alloc (i32.const 32)))
    (call $memcpy (local.get $out) (local.get $x) (i32.const 32))
    (local.set $sign (i32.shr_u (i32.load8_u (i32.add (local.get $out) (local.get $b))) (i32.const 7)))
    (local.set $fill (select (i32.const 255) (i32.const 0) (local.get $sign)))
    (local.set $i (i32.add (local.get $b) (i32.const 1)))
    (block $done
      (loop $lp
        (br_if $done (i32.ge_u (local.get $i) (i32.const 32)))
        (i32.store8 (i32.add (local.get $out) (local.get $i)) (local.get $fill))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $lp)))
    (local.get $out))

  ;; Exact EVM calldata helpers (zero-padded beyond $call_len)
  (func $yul_calldataload (param $off_w i32) (result i32)
    (local $off i64) (local $be i32) (local $i i32) (local $src i32)
    (local.set $be (call $b32_zero))
    (if (i64.ne (i64.or (i64.load offset=8 (local.get $off_w))
          (i64.or (i64.load offset=16 (local.get $off_w)) (i64.load offset=24 (local.get $off_w)))) (i64.const 0))
      (then (return (local.get $be))))
    (local.set $off (i64.load (local.get $off_w)))
    (if (i64.ge_u (local.get $off) (i64.extend_i32_u (global.get $call_len)))
      (then (return (local.get $be))))
    (local.set $i (i32.const 0))
    (loop $lp
      (local.set $src (i32.add (i32.wrap_i64 (local.get $off)) (local.get $i)))
      (if (i32.lt_u (local.get $src) (global.get $call_len))
        (then (i32.store8 (i32.add (local.get $be) (local.get $i))
                (i32.load8_u (i32.add (global.get $call_ptr) (local.get $src))))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $lp (i32.lt_u (local.get $i) (i32.const 32))))
    (call $b32_rev (local.get $be)))

  (func $yul_calldatacopy (param $dst_w i32) (param $off_w i32) (param $len_w i32)
    (local $dst i32) (local $len i32) (local $off i64) (local $i i32) (local $src i64)
    (call $evm_ensure_mem)
    (local.set $dst (call $evm_u256_to_off (local.get $dst_w)))
    (local.set $len (call $evm_u256_to_off (local.get $len_w)))
    (if (global.get $reverted) (then (return)))
    (if (i32.eqz (local.get $len)) (then (return)))
    (call $evm_touch (i32.add (local.get $dst) (local.get $len)))
    (if (global.get $reverted) (then (return)))
    (local.set $off
      (if (result i64)
        (i64.ne (i64.or (i64.load offset=8 (local.get $off_w))
          (i64.or (i64.load offset=16 (local.get $off_w)) (i64.load offset=24 (local.get $off_w)))) (i64.const 0))
        (then (i64.const -1))
        (else (i64.load (local.get $off_w)))))
    (local.set $i (i32.const 0))
    (loop $lp
      (local.set $src (i64.add (local.get $off) (i64.extend_i32_u (local.get $i))))
      (i32.store8 (i32.add (global.get $evm_mem_base) (i32.add (local.get $dst) (local.get $i)))
        (if (result i32) (i32.and (i64.ge_u (local.get $src) (local.get $off)) (i64.lt_u (local.get $src) (i64.extend_i32_u (global.get $call_len))))
          (then (i32.load8_u (i32.add (global.get $call_ptr) (i32.wrap_i64 (local.get $src)))))
          (else (i32.const 0))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $lp (i32.lt_u (local.get $i) (local.get $len)))))

  (func $yul_returndatacopy (param $dst_w i32) (param $off_w i32) (param $len_w i32)
    (local $dst i32) (local $off i32) (local $len i32)
    (call $evm_ensure_mem)
    (local.set $dst (call $evm_u256_to_off (local.get $dst_w)))
    (local.set $off (call $evm_u256_to_off (local.get $off_w)))
    (local.set $len (call $evm_u256_to_off (local.get $len_w)))
    (if (global.get $reverted) (then (return)))
    (if (i32.gt_u (i32.add (local.get $off) (local.get $len)) (global.get $evm_ret_len))
      (then (call $set_revert (i32.const {oob_p}) (i32.const {oob_l})) (return)))
    (if (i32.eqz (local.get $len)) (then (return)))
    (call $evm_touch (i32.add (local.get $dst) (local.get $len)))
    (if (global.get $reverted) (then (return)))
    (call $memcpy (i32.add (global.get $evm_mem_base) (local.get $dst))
      (i32.add (global.get $evm_ret_ptr) (local.get $off)) (local.get $len)))

  ;; Exact EVM return(p, n) / revert(p, n) / invalid()
  (func $yul_return (param $off_w i32) (param $len_w i32)
    (local $off i32) (local $len i32) (local $buf i32)
    (if (i32.or (global.get $reverted) (global.get $evm_early_return)) (then (return)))
    (call $evm_ensure_mem)
    (local.set $off (call $evm_u256_to_off (local.get $off_w)))
    (local.set $len (call $evm_u256_to_off (local.get $len_w)))
    (if (i32.or (global.get $reverted) (global.get $evm_early_return)) (then (return)))
    (if (i32.gt_u (local.get $len) (i32.const 0))
      (then
        (call $evm_touch (i32.add (local.get $off) (local.get $len)))
        (if (i32.or (global.get $reverted) (global.get $evm_early_return)) (then (return)))
        (local.set $buf (call $alloc (local.get $len)))
        (call $memcpy (local.get $buf) (i32.add (global.get $evm_mem_base) (local.get $off)) (local.get $len))
        (global.set $out_ptr (local.get $buf))
        (global.set $out_len (local.get $len)))
      (else
        (global.set $out_ptr (i32.const 0))
        (global.set $out_len (i32.const 0))))
    (global.set $evm_early_return (i32.const 1)))

  ;; Exact RFC 3629 UTF-8 validator (`FORLICA-006`) so `$yul_revert` never traps Component Model
  ;; string lifting when reverting with raw Solidity ABI error bytes (e.g. `0x08c379a0...`).
  (func $yul_is_valid_utf8 (param $ptr i32) (param $len i32) (result i32)
    (local $i i32) (local $b0 i32) (local $b1 i32) (local $b2 i32) (local $b3 i32)
    (local.set $i (i32.const 0))
    (block $done
      (loop $lp
        (br_if $done (i32.ge_u (local.get $i) (local.get $len)))
        (local.set $b0 (i32.load8_u (i32.add (local.get $ptr) (local.get $i))))
        ;; 1-byte ASCII: 0x00..=0x7F
        (if (i32.lt_u (local.get $b0) (i32.const 128))
          (then
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br $lp)))
        ;; 2-byte: 0xC2..=0xDF, 0x80..=0xBF
        (if (i32.and (i32.ge_u (local.get $b0) (i32.const 194)) (i32.le_u (local.get $b0) (i32.const 223)))
          (then
            (if (i32.ge_u (i32.add (local.get $i) (i32.const 1)) (local.get $len)) (then (return (i32.const 0))))
            (local.set $b1 (i32.load8_u (i32.add (local.get $ptr) (i32.add (local.get $i) (i32.const 1)))))
            (if (i32.ne (i32.and (local.get $b1) (i32.const 192)) (i32.const 128)) (then (return (i32.const 0))))
            (local.set $i (i32.add (local.get $i) (i32.const 2)))
            (br $lp)))
        ;; 3-byte: 0xE0..=0xEF
        (if (i32.and (i32.ge_u (local.get $b0) (i32.const 224)) (i32.le_u (local.get $b0) (i32.const 239)))
          (then
            (if (i32.ge_u (i32.add (local.get $i) (i32.const 2)) (local.get $len)) (then (return (i32.const 0))))
            (local.set $b1 (i32.load8_u (i32.add (local.get $ptr) (i32.add (local.get $i) (i32.const 1)))))
            (local.set $b2 (i32.load8_u (i32.add (local.get $ptr) (i32.add (local.get $i) (i32.const 2)))))
            (if (i32.ne (i32.and (local.get $b1) (i32.const 192)) (i32.const 128)) (then (return (i32.const 0))))
            (if (i32.ne (i32.and (local.get $b2) (i32.const 192)) (i32.const 128)) (then (return (i32.const 0))))
            ;; Overlong E0 (< 0xA0) and UTF-16 surrogates ED (>= 0xA0)
            (if (i32.and (i32.eq (local.get $b0) (i32.const 224)) (i32.lt_u (local.get $b1) (i32.const 160))) (then (return (i32.const 0))))
            (if (i32.and (i32.eq (local.get $b0) (i32.const 237)) (i32.ge_u (local.get $b1) (i32.const 160))) (then (return (i32.const 0))))
            (local.set $i (i32.add (local.get $i) (i32.const 3)))
            (br $lp)))
        ;; 4-byte: 0xF0..=0xF4
        (if (i32.and (i32.ge_u (local.get $b0) (i32.const 240)) (i32.le_u (local.get $b0) (i32.const 244)))
          (then
            (if (i32.ge_u (i32.add (local.get $i) (i32.const 3)) (local.get $len)) (then (return (i32.const 0))))
            (local.set $b1 (i32.load8_u (i32.add (local.get $ptr) (i32.add (local.get $i) (i32.const 1)))))
            (local.set $b2 (i32.load8_u (i32.add (local.get $ptr) (i32.add (local.get $i) (i32.const 2)))))
            (local.set $b3 (i32.load8_u (i32.add (local.get $ptr) (i32.add (local.get $i) (i32.const 3)))))
            (if (i32.ne (i32.and (local.get $b1) (i32.const 192)) (i32.const 128)) (then (return (i32.const 0))))
            (if (i32.ne (i32.and (local.get $b2) (i32.const 192)) (i32.const 128)) (then (return (i32.const 0))))
            (if (i32.ne (i32.and (local.get $b3) (i32.const 192)) (i32.const 128)) (then (return (i32.const 0))))
            ;; Overlong F0 (< 0x90) and > U+10FFFF F4 (>= 0x90)
            (if (i32.and (i32.eq (local.get $b0) (i32.const 240)) (i32.lt_u (local.get $b1) (i32.const 144))) (then (return (i32.const 0))))
            (if (i32.and (i32.eq (local.get $b0) (i32.const 244)) (i32.ge_u (local.get $b1) (i32.const 144))) (then (return (i32.const 0))))
            (local.set $i (i32.add (local.get $i) (i32.const 4)))
            (br $lp)))
        (return (i32.const 0))))
    (i32.const 1))

  (func $yul_revert (param $off_w i32) (param $len_w i32)
    (local $off i32) (local $len i32) (local $buf i32) (local $hex i32)
    (if (i32.or (global.get $reverted) (global.get $evm_early_return)) (then (return)))
    (call $evm_ensure_mem)
    (local.set $off (call $evm_u256_to_off (local.get $off_w)))
    (local.set $len (call $evm_u256_to_off (local.get $len_w)))
    (if (i32.and (i32.eqz (global.get $reverted)) (i32.gt_u (local.get $len) (i32.const 0)))
      (then
        (call $evm_touch (i32.add (local.get $off) (local.get $len)))
        (if (i32.eqz (global.get $reverted))
          (then
            (local.set $buf (call $alloc (local.get $len)))
            (call $memcpy (local.get $buf) (i32.add (global.get $evm_mem_base) (local.get $off)) (local.get $len))
            (if (call $yul_is_valid_utf8 (local.get $buf) (local.get $len))
              (then (call $set_revert (local.get $buf) (local.get $len)))
              (else
                (local.set $hex (call $fmt_hex (local.get $buf) (local.get $len)))
                (call $set_revert (i32.add (local.get $hex) (i32.const 4)) (i32.load (local.get $hex)))))
            (return)))))
    (call $set_revert (i32.const {inv_p}) (i32.const {inv_l})))

  ;; Storage bridge: convert Yul LE 256-bit word <-> Fortitude V7 big-endian 32-byte slot word!
  (func $yul_sload (param $slot_le i32) (result i32)
    (local $k_be i32) (local $v_be i32)
    (local.set $k_be (call $b32_rev (local.get $slot_le)))
    (local.set $v_be {sload_call})
    (call $b32_rev (local.get $v_be)))

  (func $yul_sstore (param $slot_le i32) (param $val_le i32)
    (local $k_be i32) (local $v_be i32)
    (if (i32.or (global.get $reverted) (global.get $evm_early_return)) (then (return)))
    (local.set $k_be (call $b32_rev (local.get $slot_le)))
    (local.set $v_be (call $b32_rev (local.get $val_le)))
    {sstore_call})
"#,
        oob_p = err_oob.0,
        oob_l = err_oob.1,
        inv_p = err_invalid.0,
        inv_l = err_invalid.1,
        sload_call = if slots {
            "(call $get_word (local.get $k_be))"
        } else {
            "(call $kv_load_b32 (local.get $k_be) (i32.const 32))"
        },
        sstore_call = if slots {
            "(call $put_word (local.get $k_be) (local.get $v_be))"
        } else {
            "(call $kv_store_b32 (local.get $k_be) (local.get $v_be))"
        },
    );

    if uses_yul_tstorage && slots {
        // `FORLICA-002`: Real host-backed, TxOverlay-checkpointed EIP-1153 transient storage
        // (`solid:chain-state/slots@0.1.0::{tload, tstore}`), scoped per `(tx, contract_address)`,
        // rolled back on subcall revert, and rejected inside `static-call`!
        out.push_str(
            r#"  ;; EIP-1153 host-backed transaction-scoped transient storage (`solid:chain-state/slots::{tload, tstore}`)
  (func $yul_tload (param $slot_le i32) (result i32)
    (local $k_be i32) (local $ret i32) (local $v_be i32) (local $p i32) (local $l i32)
    (local.set $k_be (call $b32_rev (local.get $slot_le)))
    (local.set $ret (call $alloc (i32.const 8)))
    (call $host_tload (local.get $k_be) (i32.const 32) (local.get $ret))
    (local.set $p (i32.load (local.get $ret)))
    (local.set $l (i32.load offset=4 (local.get $ret)))
    (local.set $v_be (call $b32_zero))
    (if (i32.ge_u (local.get $l) (i32.const 32))
      (then (call $memcpy (local.get $v_be) (local.get $p) (i32.const 32)))
      (else
        (if (i32.gt_u (local.get $l) (i32.const 0))
          (then (call $memcpy (local.get $v_be) (local.get $p) (local.get $l))))))
    (call $b32_rev (local.get $v_be)))

  (func $yul_tstore (param $slot_le i32) (param $val_le i32)
    (local $k_be i32) (local $v_be i32)
    (if (i32.or (global.get $reverted) (global.get $evm_early_return)) (then (return)))
    (local.set $k_be (call $b32_rev (local.get $slot_le)))
    (local.set $v_be (call $b32_rev (local.get $val_le)))
    (call $host_tstore (local.get $k_be) (i32.const 32) (local.get $v_be) (i32.const 32)))
"#,
        );
    }

    if uses_yul_call {
        out.push_str(
            r#"  ;; Yul call(gas, addr, val, inOff, inLen, outOff, outLen) -> 1 (ok) | 0 (reverted)
  ;; `FORLICA-003`: rejects value >= 2^128 without silently truncating to low 128 bits.
  ;; `FORLICA-014`: forwards explicit `gas` cap (saturated to u64::MAX) to `call-contract-gas`.
  (func $yul_call (param $gas_w i32) (param $addr_w i32) (param $val_w i32)
                  (param $in_off_w i32) (param $in_len_w i32) (param $out_off_w i32) (param $out_len_w i32) (result i32)
    (local $in_off i32) (local $in_len i32) (local $out_off i32) (local $out_len i32)
    (local $payload i32) (local $target i32) (local $has_val i32) (local $gas_cap i64)
    (local $ret i32) (local $rlen i32) (local $copy i32)
    (call $evm_ensure_mem)
    (local.set $in_off (call $evm_u256_to_off (local.get $in_off_w)))
    (local.set $in_len (call $evm_u256_to_off (local.get $in_len_w)))
    (local.set $out_off (call $evm_u256_to_off (local.get $out_off_w)))
    (local.set $out_len (call $evm_u256_to_off (local.get $out_len_w)))
    (if (i32.or (global.get $reverted) (global.get $evm_early_return)) (then (return (call $b32_zero))))
    (if (i32.gt_u (local.get $in_len) (i32.const 0)) (then (call $evm_touch (i32.add (local.get $in_off) (local.get $in_len)))))
    (if (i32.gt_u (local.get $out_len) (i32.const 0)) (then (call $evm_touch (i32.add (local.get $out_off) (local.get $out_len)))))
    (if (i32.or (global.get $reverted) (global.get $evm_early_return)) (then (return (call $b32_zero))))
    ;; `FORLICA-003`: Fortitude native custody values are u128; any val >= 2^128 fails cleanly returning 0!
    (if (i64.ne (i64.or (i64.load offset=16 (local.get $val_w)) (i64.load offset=24 (local.get $val_w))) (i64.const 0))
      (then
        (global.set $evm_ret_ptr (i32.const 0))
        (global.set $evm_ret_len (i32.const 0))
        (return (call $b32_zero))))
    (local.set $gas_cap
      (select (i64.const -1) (i64.load (local.get $gas_w))
        (i64.ne (i64.or (i64.load offset=8 (local.get $gas_w))
          (i64.or (i64.load offset=16 (local.get $gas_w)) (i64.load offset=24 (local.get $gas_w)))) (i64.const 0))))
    (local.set $payload (call $str_from_raw (i32.add (global.get $evm_mem_base) (local.get $in_off)) (local.get $in_len)))
    ;; addr_w is LE u256 word -> reverse to raw 32-byte Fortitude contract address
    (local.set $target (call $b32_rev (local.get $addr_w)))
    (local.set $has_val (i32.eqz (call $yul_iszero_i32 (local.get $val_w))))
    (local.set $ret (call $host_call_contract_gas (local.get $target) (local.get $payload)
      (select (local.get $val_w) (i32.const 0) (local.get $has_val)) (local.get $gas_cap) (i32.const 1)))
    (if (global.get $try_ok)
      (then
        (local.set $rlen (i32.load (local.get $ret)))
        (global.set $evm_ret_ptr (i32.add (local.get $ret) (i32.const 4)))
        (global.set $evm_ret_len (local.get $rlen))
        (local.set $copy (select (local.get $rlen) (local.get $out_len) (i32.lt_u (local.get $rlen) (local.get $out_len))))
        (if (i32.gt_u (local.get $copy) (i32.const 0))
          (then (call $memcpy (i32.add (global.get $evm_mem_base) (local.get $out_off)) (global.get $evm_ret_ptr) (local.get $copy))))
        (return (call $u256_from_u64 (i64.const 1))))
      (else
        (local.set $rlen (i32.load (global.get $try_err_buf)))
        (global.set $evm_ret_ptr (i32.add (global.get $try_err_buf) (i32.const 4)))
        (global.set $evm_ret_len (local.get $rlen))
        (local.set $copy (select (local.get $rlen) (local.get $out_len) (i32.lt_u (local.get $rlen) (local.get $out_len))))
        (if (i32.gt_u (local.get $copy) (i32.const 0))
          (then (call $memcpy (i32.add (global.get $evm_mem_base) (local.get $out_off)) (global.get $evm_ret_ptr) (local.get $copy))))
        (return (call $b32_zero))))
    (call $b32_zero))
"#,
        );
    }

    if uses_yul_staticcall {
        out.push_str(
            r#"  ;; Yul staticcall(gas, addr, inOff, inLen, outOff, outLen) -> 1 (ok) | 0 (reverted)
  (func $yul_staticcall (param $gas_w i32) (param $addr_w i32)
                        (param $in_off_w i32) (param $in_len_w i32) (param $out_off_w i32) (param $out_len_w i32) (result i32)
    (local $in_off i32) (local $in_len i32) (local $out_off i32) (local $out_len i32)
    (local $payload i32) (local $target i32) (local $gas_cap i64) (local $ret i32) (local $rlen i32) (local $copy i32)
    (call $evm_ensure_mem)
    (local.set $in_off (call $evm_u256_to_off (local.get $in_off_w)))
    (local.set $in_len (call $evm_u256_to_off (local.get $in_len_w)))
    (local.set $out_off (call $evm_u256_to_off (local.get $out_off_w)))
    (local.set $out_len (call $evm_u256_to_off (local.get $out_len_w)))
    (if (i32.or (global.get $reverted) (global.get $evm_early_return)) (then (return (call $b32_zero))))
    (if (i32.gt_u (local.get $in_len) (i32.const 0)) (then (call $evm_touch (i32.add (local.get $in_off) (local.get $in_len)))))
    (if (i32.gt_u (local.get $out_len) (i32.const 0)) (then (call $evm_touch (i32.add (local.get $out_off) (local.get $out_len)))))
    (if (i32.or (global.get $reverted) (global.get $evm_early_return)) (then (return (call $b32_zero))))
    (local.set $gas_cap
      (select (i64.const -1) (i64.load (local.get $gas_w))
        (i64.ne (i64.or (i64.load offset=8 (local.get $gas_w))
          (i64.or (i64.load offset=16 (local.get $gas_w)) (i64.load offset=24 (local.get $gas_w)))) (i64.const 0))))
    (local.set $payload (call $str_from_raw (i32.add (global.get $evm_mem_base) (local.get $in_off)) (local.get $in_len)))
    (local.set $target (call $b32_rev (local.get $addr_w)))
    (local.set $ret (call $host_static_call_gas (local.get $target) (local.get $payload) (local.get $gas_cap) (i32.const 1)))
    (if (global.get $try_ok)
      (then
        (local.set $rlen (i32.load (local.get $ret)))
        (global.set $evm_ret_ptr (i32.add (local.get $ret) (i32.const 4)))
        (global.set $evm_ret_len (local.get $rlen))
        (local.set $copy (select (local.get $rlen) (local.get $out_len) (i32.lt_u (local.get $rlen) (local.get $out_len))))
        (if (i32.gt_u (local.get $copy) (i32.const 0))
          (then (call $memcpy (i32.add (global.get $evm_mem_base) (local.get $out_off)) (global.get $evm_ret_ptr) (local.get $copy))))
        (return (call $u256_from_u64 (i64.const 1))))
      (else
        (local.set $rlen (i32.load (global.get $try_err_buf)))
        (global.set $evm_ret_ptr (i32.add (global.get $try_err_buf) (i32.const 4)))
        (global.set $evm_ret_len (local.get $rlen))
        (local.set $copy (select (local.get $rlen) (local.get $out_len) (i32.lt_u (local.get $rlen) (local.get $out_len))))
        (if (i32.gt_u (local.get $copy) (i32.const 0))
          (then (call $memcpy (i32.add (global.get $evm_mem_base) (local.get $out_off)) (global.get $evm_ret_ptr) (local.get $copy))))
        (return (call $b32_zero))))
    (call $b32_zero))
"#,
        );
    }

    if uses_yul_delegatecall {
        out.push_str(
            r#"  ;; Non-reverting FIP-1967 delegatecall helper returning buffer + setting $try_ok / $try_err_buf
  (func $host_delegate_call_try (param $target i32) (param $payload i32) (result i32)
    (local $ret i32) (local $p i32) (local $l i32)
    (if (i32.or (global.get $reverted) (global.get $evm_early_return))
      (then
        (global.set $try_ok (i32.const 0))
        (return (call $str_from_raw (i32.const 0) (i32.const 0)))))
    (local.set $ret (call $alloc (i32.const 16)))
    (call $ctx_delegate_call (local.get $target) (i32.const 32)
      (i32.add (local.get $payload) (i32.const 4)) (i32.load (local.get $payload))
      (local.get $ret))
    (local.set $p (i32.load offset=4 (local.get $ret)))
    (local.set $l (i32.load offset=8 (local.get $ret)))
    (if (i32.eqz (i32.load8_u (local.get $ret)))
      (then
        (global.set $try_ok (i32.const 1))
        (return (call $str_from_raw (local.get $p) (local.get $l))))
      (else
        (global.set $try_ok (i32.const 0))
        (global.set $try_err_buf (call $str_from_raw (local.get $p) (local.get $l)))
        (return (call $str_from_raw (i32.const 0) (i32.const 0)))))
    (call $str_from_raw (i32.const 0) (i32.const 0)))

  ;; Yul delegatecall(gas, addr, inOff, inLen, outOff, outLen) -> 1 (ok) | 0 (reverted)
  (func $yul_delegatecall (param $gas_w i32) (param $addr_w i32)
                          (param $in_off_w i32) (param $in_len_w i32) (param $out_off_w i32) (param $out_len_w i32) (result i32)
    (local $in_off i32) (local $in_len i32) (local $out_off i32) (local $out_len i32)
    (local $payload i32) (local $target i32) (local $gas_cap i64) (local $ret i32) (local $rlen i32) (local $copy i32)
    (call $evm_ensure_mem)
    (local.set $in_off (call $evm_u256_to_off (local.get $in_off_w)))
    (local.set $in_len (call $evm_u256_to_off (local.get $in_len_w)))
    (local.set $out_off (call $evm_u256_to_off (local.get $out_off_w)))
    (local.set $out_len (call $evm_u256_to_off (local.get $out_len_w)))
    (if (i32.or (global.get $reverted) (global.get $evm_early_return)) (then (return (call $b32_zero))))
    (if (i32.gt_u (local.get $in_len) (i32.const 0)) (then (call $evm_touch (i32.add (local.get $in_off) (local.get $in_len)))))
    (if (i32.gt_u (local.get $out_len) (i32.const 0)) (then (call $evm_touch (i32.add (local.get $out_off) (local.get $out_len)))))
    (if (i32.or (global.get $reverted) (global.get $evm_early_return)) (then (return (call $b32_zero))))
    (local.set $gas_cap
      (select (i64.const -1) (i64.load (local.get $gas_w))
        (i64.ne (i64.or (i64.load offset=8 (local.get $gas_w))
          (i64.or (i64.load offset=16 (local.get $gas_w)) (i64.load offset=24 (local.get $gas_w)))) (i64.const 0))))
    (local.set $payload (call $str_from_raw (i32.add (global.get $evm_mem_base) (local.get $in_off)) (local.get $in_len)))
    (local.set $target (call $b32_rev (local.get $addr_w)))
    (local.set $ret (call $host_delegate_call_gas_try (local.get $target) (local.get $payload) (local.get $gas_cap)))
    (if (global.get $try_ok)
      (then
        (local.set $rlen (i32.load (local.get $ret)))
        (global.set $evm_ret_ptr (i32.add (local.get $ret) (i32.const 4)))
        (global.set $evm_ret_len (local.get $rlen))
        (local.set $copy (select (local.get $rlen) (local.get $out_len) (i32.lt_u (local.get $rlen) (local.get $out_len))))
        (if (i32.gt_u (local.get $copy) (i32.const 0))
          (then (call $memcpy (i32.add (global.get $evm_mem_base) (local.get $out_off)) (global.get $evm_ret_ptr) (local.get $copy))))
        (return (call $u256_from_u64 (i64.const 1))))
      (else
        (local.set $rlen (i32.load (global.get $try_err_buf)))
        (global.set $evm_ret_ptr (i32.add (global.get $try_err_buf) (i32.const 4)))
        (global.set $evm_ret_len (local.get $rlen))
        (local.set $copy (select (local.get $rlen) (local.get $out_len) (i32.lt_u (local.get $rlen) (local.get $out_len))))
        (if (i32.gt_u (local.get $copy) (i32.const 0))
          (then (call $memcpy (i32.add (global.get $evm_mem_base) (local.get $out_off)) (global.get $evm_ret_ptr) (local.get $copy))))
        (return (call $b32_zero))))
    (call $b32_zero))
"#,
        );
    }

    if uses_yul_log && slots {
        out.push_str(
            r#"  ;; Yul log0..log4 -> Fortitude receipt event (`solid:chain-state/slots::emit-event`)
  ;; `FORLICA-013`: Wire format `[0xfe][u8 topic_count][topic_0 (32B BE)]...[payload bytes]`
  ;; so `log0` can NEVER emit `[0x00, 0x00]` (`CHILD_EVENT_MAGIC`)!
  (func $yul_log (param $off_w i32) (param $len_w i32) (param $tc i32)
                 (param $t0 i32) (param $t1 i32) (param $t2 i32) (param $t3 i32)
    (local $off i32) (local $len i32) (local $tot i32) (local $buf i32) (local $cur i32)
    (if (i32.or (global.get $reverted) (global.get $evm_early_return)) (then (return)))
    (call $evm_ensure_mem)
    (local.set $off (call $evm_u256_to_off (local.get $off_w)))
    (local.set $len (call $evm_u256_to_off (local.get $len_w)))
    (if (i32.or (global.get $reverted) (global.get $evm_early_return)) (then (return)))
    (if (i32.gt_u (local.get $len) (i32.const 0)) (then (call $evm_touch (i32.add (local.get $off) (local.get $len)))))
    (if (i32.or (global.get $reverted) (global.get $evm_early_return)) (then (return)))
    (local.set $tot (i32.add (i32.const 2) (i32.add (i32.mul (local.get $tc) (i32.const 32)) (local.get $len))))
    (local.set $buf (call $alloc (local.get $tot)))
    (i32.store8 (local.get $buf) (i32.const 254))
    (i32.store8 offset=1 (local.get $buf) (local.get $tc))
    (local.set $cur (i32.add (local.get $buf) (i32.const 2)))
    (if (i32.ge_u (local.get $tc) (i32.const 1))
      (then (call $memcpy (local.get $cur) (call $b32_rev (local.get $t0)) (i32.const 32)) (local.set $cur (i32.add (local.get $cur) (i32.const 32)))))
    (if (i32.ge_u (local.get $tc) (i32.const 2))
      (then (call $memcpy (local.get $cur) (call $b32_rev (local.get $t1)) (i32.const 32)) (local.set $cur (i32.add (local.get $cur) (i32.const 32)))))
    (if (i32.ge_u (local.get $tc) (i32.const 3))
      (then (call $memcpy (local.get $cur) (call $b32_rev (local.get $t2)) (i32.const 32)) (local.set $cur (i32.add (local.get $cur) (i32.const 32)))))
    (if (i32.ge_u (local.get $tc) (i32.const 4))
      (then (call $memcpy (local.get $cur) (call $b32_rev (local.get $t3)) (i32.const 32)) (local.set $cur (i32.add (local.get $cur) (i32.const 32)))))
    (if (i32.gt_u (local.get $len) (i32.const 0))
      (then (call $memcpy (local.get $cur) (i32.add (global.get $evm_mem_base) (local.get $off)) (local.get $len))))
    (call $host_event (local.get $buf) (local.get $tot)))
"#,
        );
    }
}
