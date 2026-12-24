//! Recursive-descent parser for Forlica (`.for`) source files.

use crate::ast::*;
use crate::lexer::{tokenize, Token, TokenKind};
use anyhow::{anyhow, bail, Result};

/// Maximum recursive nesting depth for types, blocks, statements, and expressions (`[VM-L01]`).
const MAX_PARSE_DEPTH: usize = 128;

pub fn parse(src: &str) -> Result<SourceUnit> {
    let tokens = tokenize(src)?;
    let mut p = Parser {
        tokens,
        pos: 0,
        depth: 0,
    };
    p.parse_unit()
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    depth: usize,
}

impl Parser {
    fn with_depth<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        self.depth += 1;
        if self.depth > MAX_PARSE_DEPTH {
            let t = self.peek();
            let line = t.line;
            let col = t.col;
            self.depth -= 1;
            bail!("line {line}:{col}: maximum nesting depth ({MAX_PARSE_DEPTH}) exceeded");
        }
        let res = f(self);
        self.depth -= 1;
        res
    }
    fn peek(&self) -> &Token {
        &self.tokens[self.pos.min(self.tokens.len() - 1)]
    }

    fn peek_kind(&self) -> &TokenKind {
        &self.peek().kind
    }

    fn peek_n(&self, offset: usize) -> &TokenKind {
        let idx = (self.pos + offset).min(self.tokens.len() - 1);
        &self.tokens[idx].kind
    }

    fn bump(&mut self) -> Token {
        let t = self.peek().clone();
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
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
                "line {}:{}: expected {:?}, found {:?}",
                t.line,
                t.col,
                expected,
                t.kind
            )
        }
    }

    fn expect_ident(&mut self) -> Result<String> {
        let t = self.bump();
        match t.kind {
            TokenKind::Ident(s) => Ok(s),
            other => bail!(
                "line {}:{}: expected identifier, found {:?}",
                t.line,
                t.col,
                other
            ),
        }
    }

    fn parse_unit(&mut self) -> Result<SourceUnit> {
        let mut pragma = None;
        let mut interfaces = Vec::new();
        let mut contracts = Vec::new();

        while *self.peek_kind() != TokenKind::Eof {
            match self.peek_kind() {
                TokenKind::Pragma => {
                    pragma = Some(self.parse_pragma()?);
                }
                TokenKind::Interface => {
                    interfaces.push(self.parse_interface()?);
                }
                TokenKind::Contract => {
                    contracts.push(self.parse_contract()?);
                }
                other => {
                    let t = self.peek();
                    bail!(
                        "line {}:{}: unexpected top-level token {:?}",
                        t.line,
                        t.col,
                        other
                    );
                }
            }
        }

        Ok(SourceUnit {
            pragma,
            interfaces,
            contracts,
        })
    }

    fn parse_pragma(&mut self) -> Result<String> {
        self.expect(&TokenKind::Pragma)?;
        if *self.peek_kind() == TokenKind::Forlica {
            self.bump();
        } else {
            let _ = self.expect_ident()?;
        }
        let mut ver = String::new();
        while *self.peek_kind() != TokenKind::Semi && *self.peek_kind() != TokenKind::Eof {
            let t = self.bump();
            match t.kind {
                TokenKind::Caret => ver.push('^'),
                TokenKind::GtEq => ver.push_str(">="),
                TokenKind::LtEq => ver.push_str("<="),
                TokenKind::Gt => ver.push('>'),
                TokenKind::Lt => ver.push('<'),
                TokenKind::Dot => ver.push('.'),
                TokenKind::IntLit(s) | TokenKind::Ident(s) => ver.push_str(&s),
                _ => {}
            }
        }
        self.expect(&TokenKind::Semi)?;
        Ok(ver)
    }

    fn parse_interface(&mut self) -> Result<InterfaceDecl> {
        self.expect(&TokenKind::Interface)?;
        let name = self.expect_ident()?;
        self.expect(&TokenKind::LBrace)?;
        let mut functions = Vec::new();
        let mut events = Vec::new();
        while *self.peek_kind() != TokenKind::RBrace && *self.peek_kind() != TokenKind::Eof {
            match self.peek_kind() {
                TokenKind::Function => {
                    let sig = self.parse_function_sig(false)?;
                    self.expect(&TokenKind::Semi)?;
                    functions.push(sig);
                }
                TokenKind::Ident(s)
                    if s == "shielded"
                        && matches!(
                            self.peek_n(1),
                            TokenKind::External | TokenKind::Public | TokenKind::Function
                        ) =>
                {
                    let sig = self.parse_shielded_function_sig()?;
                    self.expect(&TokenKind::Semi)?;
                    functions.push(sig);
                }
                TokenKind::Event => {
                    events.push(self.parse_event()?);
                }
                other => {
                    let t = self.peek();
                    bail!("line {}:{}: unexpected token {:?} in interface", t.line, t.col, other);
                }
            }
        }
        self.expect(&TokenKind::RBrace)?;
        Ok(InterfaceDecl {
            name,
            functions,
            events,
        })
    }

    fn parse_contract(&mut self) -> Result<ContractDecl> {
        self.expect(&TokenKind::Contract)?;
        let name = self.expect_ident()?;
        let mut bases = Vec::new();
        if *self.peek_kind() == TokenKind::Is {
            self.bump();
            loop {
                bases.push(self.expect_ident()?);
                if *self.peek_kind() == TokenKind::Comma {
                    self.bump();
                } else {
                    break;
                }
            }
        }
        self.expect(&TokenKind::LBrace)?;
        let mut state_vars = Vec::new();
        let mut events = Vec::new();
        let mut constructor = None;
        let mut fallback = None;
        let mut functions = Vec::new();

        while *self.peek_kind() != TokenKind::RBrace && *self.peek_kind() != TokenKind::Eof {
            match self.peek_kind() {
                TokenKind::Event => events.push(self.parse_event()?),
                TokenKind::Constructor => {
                    if constructor.is_some() {
                        bail!("duplicate constructor in contract `{name}`");
                    }
                    constructor = Some(self.parse_constructor()?);
                }
                TokenKind::Ident(s) if s == "fallback" && *self.peek_n(1) == TokenKind::LParen => {
                    if fallback.is_some() {
                        bail!("duplicate fallback in contract `{name}`");
                    }
                    fallback = Some(self.parse_fallback()?);
                }
                TokenKind::Ident(s)
                    if s == "shielded"
                        && matches!(
                            self.peek_n(1),
                            TokenKind::External | TokenKind::Public | TokenKind::Function
                        ) =>
                {
                    functions.push(self.parse_shielded_function()?);
                }
                TokenKind::Function => {
                    functions.push(self.parse_function()?);
                }
                _ => {
                    state_vars.push(self.parse_state_var()?);
                }
            }
        }
        self.expect(&TokenKind::RBrace)?;
        Ok(ContractDecl {
            name,
            bases,
            state_vars,
            events,
            constructor,
            fallback,
            functions,
        })
    }

    fn parse_event(&mut self) -> Result<EventDecl> {
        self.expect(&TokenKind::Event)?;
        let name = self.expect_ident()?;
        self.expect(&TokenKind::LParen)?;
        let mut params = Vec::new();
        if *self.peek_kind() != TokenKind::RParen {
            loop {
                let ty = self.parse_type()?;
                if ty.contains_merkle_path() {
                    bail!("`merkle20` cannot be used in event parameters");
                }
                let indexed = if *self.peek_kind() == TokenKind::Indexed {
                    self.bump();
                    true
                } else {
                    false
                };
                let pname = match self.peek_kind() {
                    TokenKind::Ident(_) => self.expect_ident()?,
                    _ => String::new(),
                };
                params.push(EventParam {
                    ty,
                    indexed,
                    name: pname,
                });
                if *self.peek_kind() == TokenKind::Comma {
                    self.bump();
                } else {
                    break;
                }
            }
        }
        self.expect(&TokenKind::RParen)?;
        self.expect(&TokenKind::Semi)?;
        Ok(EventDecl { name, params })
    }

    fn parse_state_var(&mut self) -> Result<StateVarDecl> {
        let is_shielded = match self.peek_kind() {
            TokenKind::Ident(s) if s == "shielded" => {
                self.bump();
                true
            }
            _ => false,
        };
        let ty = self.parse_type()?;
        if is_shielded && !matches!(ty, Type::Mapping(_, _)) {
            bail!("`shielded` state variable modifier currently applies strictly to `shielded mapping(K => V)`");
        }
        let mut visibility = Visibility::Internal;
        let mut is_constant = false;
        loop {
            match self.peek_kind() {
                TokenKind::Public => {
                    self.bump();
                    visibility = Visibility::Public;
                }
                TokenKind::Internal => {
                    self.bump();
                    visibility = Visibility::Internal;
                }
                TokenKind::Private => {
                    self.bump();
                    visibility = Visibility::Private;
                }
                TokenKind::Constant | TokenKind::Immutable => {
                    self.bump();
                    is_constant = true;
                }
                _ => break,
            }
        }
        if is_shielded && visibility == Visibility::Public {
            bail!("`shielded mapping` cannot be declared `public` (plaintext getter would break privacy)");
        }
        if ty.contains_merkle_path() {
            bail!("`merkle20` type is only allowed on `private` parameters of `shielded` functions");
        }
        let name = self.expect_ident()?;
        let init = if *self.peek_kind() == TokenKind::Eq {
            self.bump();
            Some(self.parse_expr()?)
        } else {
            None
        };
        if is_shielded && init.is_some() {
            bail!("`shielded mapping` cannot have an inline initializer");
        }
        self.expect(&TokenKind::Semi)?;
        Ok(StateVarDecl {
            ty,
            visibility,
            is_constant,
            is_shielded,
            name,
            init,
        })
    }

    fn parse_constructor(&mut self) -> Result<ConstructorDecl> {
        self.expect(&TokenKind::Constructor)?;
        let params = self.parse_params()?;
        // `[AUDIT-M04]`: constructor executes publicly via `init(...)`; forbid `private` or `merkle20` params!
        if params.iter().any(|p| p.is_private) {
            bail!("constructor parameters cannot be `private` (constructors execute publicly in init())");
        }
        if params.iter().any(|p| p.ty.contains_merkle_path()) {
            bail!("`merkle20` is only permitted on `private` parameters of `shielded` functions");
        }
        // Ignore optional visibility modifiers like `public`
        while matches!(self.peek_kind(), TokenKind::Public | TokenKind::Payable) {
            self.bump();
        }
        let body = self.parse_block()?;
        Ok(ConstructorDecl { params, body })
    }

    fn parse_fallback(&mut self) -> Result<FunctionDecl> {
        let _ = self.expect_ident()?; // "fallback"
        let params = self.parse_params()?;
        if !params.is_empty() {
            bail!("fallback() cannot take parameters");
        }
        let mut visibility = Visibility::External;
        let mut mutability = Mutability::Mutable;
        loop {
            match self.peek_kind() {
                TokenKind::External => {
                    self.bump();
                    visibility = Visibility::External;
                }
                TokenKind::Public => {
                    self.bump();
                    visibility = Visibility::Public;
                }
                TokenKind::Payable => {
                    self.bump();
                    mutability = Mutability::Payable;
                }
                TokenKind::Ident(s) if s == "override" || s == "virtual" => {
                    self.bump();
                }
                _ => break,
            }
        }
        let returns = if *self.peek_kind() == TokenKind::Returns {
            self.bump();
            self.expect(&TokenKind::LParen)?;
            let ty = self.parse_type()?;
            self.skip_data_location();
            if let TokenKind::Ident(_) = self.peek_kind() {
                self.bump();
            }
            self.expect(&TokenKind::RParen)?;
            Some(ty)
        } else {
            None
        };
        let body = self.parse_block()?;
        Ok(FunctionDecl {
            sig: FunctionSig {
                name: "fallback".into(),
                params: vec![],
                visibility,
                mutability,
                returns,
                is_shielded: false,
            },
            body,
        })
    }

    fn parse_shielded_function_sig(&mut self) -> Result<FunctionSig> {
        let _ = self.expect_ident()?; // "shielded"
        let mut leading_vis: Option<Visibility> = None;
        while matches!(self.peek_kind(), TokenKind::External | TokenKind::Public) {
            leading_vis = Some(match self.bump().kind {
                TokenKind::External => Visibility::External,
                TokenKind::Public => Visibility::Public,
                _ => unreachable!(),
            });
        }
        let mut sig = self.parse_function_sig(true)?;
        if let Some(vis) = leading_vis {
            sig.visibility = vis;
        }
        sig.is_shielded = true;
        Ok(sig)
    }

    fn parse_shielded_function(&mut self) -> Result<FunctionDecl> {
        let sig = self.parse_shielded_function_sig()?;
        let body = self.parse_block()?;
        Ok(FunctionDecl { sig, body })
    }

    fn parse_function_sig(&mut self, mut is_shielded: bool) -> Result<FunctionSig> {
        self.expect(&TokenKind::Function)?;
        let name = self.expect_ident()?;
        let params = self.parse_params()?;
        let mut visibility = Visibility::Public;
        let mut mutability = Mutability::Mutable;
        loop {
            match self.peek_kind() {
                TokenKind::External => {
                    self.bump();
                    visibility = Visibility::External;
                }
                TokenKind::Public => {
                    self.bump();
                    visibility = Visibility::Public;
                }
                TokenKind::Internal => {
                    self.bump();
                    visibility = Visibility::Internal;
                }
                TokenKind::Private => {
                    self.bump();
                    visibility = Visibility::Private;
                }
                TokenKind::View => {
                    self.bump();
                    mutability = Mutability::View;
                }
                TokenKind::Pure => {
                    self.bump();
                    mutability = Mutability::Pure;
                }
                TokenKind::Payable => {
                    self.bump();
                    mutability = Mutability::Payable;
                }
                TokenKind::Ident(s) if s == "shielded" => {
                    self.bump();
                    is_shielded = true;
                }
                TokenKind::Ident(s) if s == "override" || s == "virtual" => {
                    self.bump();
                }
                _ => break,
            }
        }
        let returns = if *self.peek_kind() == TokenKind::Returns {
            self.bump();
            self.expect(&TokenKind::LParen)?;
            let ty = self.parse_type()?;
            self.skip_data_location();
            // Optional named return parameter
            if let TokenKind::Ident(_) = self.peek_kind() {
                self.bump();
            }
            self.expect(&TokenKind::RParen)?;
            Some(ty)
        } else {
            None
        };
        if !is_shielded && params.iter().any(|p| p.is_private) {
            bail!("`private` parameters are only permitted on `shielded external` functions");
        }
        if params
            .iter()
            .any(|p| (!p.is_private && p.ty.contains_merkle_path()) || (p.is_private && p.ty.contains_merkle_path() && !matches!(p.ty, Type::MerklePath(_))))
        {
            bail!("`merkle20` is only permitted directly on `private` parameters of `shielded` functions");
        }
        if returns.as_ref().is_some_and(Type::contains_merkle_path) {
            bail!("`merkle20` cannot be used as a function return type");
        }
        if is_shielded && !matches!(visibility, Visibility::External | Visibility::Public) {
            bail!("`shielded` functions must be `external` or `public`");
        }
        Ok(FunctionSig {
            name,
            params,
            visibility,
            mutability,
            returns,
            is_shielded,
        })
    }

    fn parse_function(&mut self) -> Result<FunctionDecl> {
        let sig = self.parse_function_sig(false)?;
        let body = self.parse_block()?;
        Ok(FunctionDecl { sig, body })
    }

    fn parse_params(&mut self) -> Result<Vec<Param>> {
        self.expect(&TokenKind::LParen)?;
        let mut params = Vec::new();
        if *self.peek_kind() != TokenKind::RParen {
            loop {
                let is_private = if *self.peek_kind() == TokenKind::Private {
                    self.bump();
                    true
                } else {
                    false
                };
                let ty = self.parse_type()?;
                self.skip_data_location();
                let name = match self.peek_kind() {
                    TokenKind::Ident(_) => self.expect_ident()?,
                    _ => format!("_arg{}", params.len()),
                };
                params.push(Param {
                    ty,
                    name,
                    is_private,
                });
                if *self.peek_kind() == TokenKind::Comma {
                    self.bump();
                } else {
                    break;
                }
            }
        }
        self.expect(&TokenKind::RParen)?;
        Ok(params)
    }

    fn skip_data_location(&mut self) {
        while matches!(
            self.peek_kind(),
            TokenKind::Memory | TokenKind::Calldata | TokenKind::Storage
        ) {
            self.bump();
        }
    }

    fn is_type_start(&self) -> bool {
        match self.peek_kind() {
            TokenKind::Mapping => true,
            TokenKind::Ident(s) => Self::parse_type_name(s).is_some(),
            _ => false,
        }
    }

    fn parse_type_name(s: &str) -> Option<Type> {
        match s {
            "bool" => Some(Type::Bool),
            "uint8" | "u8" => Some(Type::Uint(8)),
            "uint16" | "u16" => Some(Type::Uint(16)),
            "uint32" | "u32" => Some(Type::Uint(32)),
            "uint64" | "u64" => Some(Type::Uint(64)),
            "uint128" | "u128" => Some(Type::Uint(128)),
            "uint256" | "uint" | "u256" => Some(Type::Uint(256)),
            "int8" | "i8" => Some(Type::Int(8)),
            "int16" | "i16" => Some(Type::Int(16)),
            "int32" | "i32" => Some(Type::Int(32)),
            "int64" | "i64" => Some(Type::Int(64)),
            "int128" | "i128" => Some(Type::Int(128)),
            "int256" | "int" | "i256" => Some(Type::Int(256)),
            "bytes4" => Some(Type::Bytes4),
            "bytes32" => Some(Type::Bytes32),
            "tag32" | "address" => Some(Type::Tag32),
            "string" => Some(Type::String),
            "bytes" => Some(Type::Bytes),
            "merkle20" | "MerklePath20" => Some(Type::MerklePath(20)),
            _ => None,
        }
    }

    fn parse_type(&mut self) -> Result<Type> {
        self.with_depth(|p| p.parse_type_inner())
    }

    fn parse_type_inner(&mut self) -> Result<Type> {
        if *self.peek_kind() == TokenKind::Mapping {
            self.bump();
            self.expect(&TokenKind::LParen)?;
            let key = self.parse_type()?;
            self.expect(&TokenKind::FatArrow)?;
            let val = self.parse_type()?;
            self.expect(&TokenKind::RParen)?;
            return Ok(Type::Mapping(Box::new(key), Box::new(val)));
        }
        let t = self.bump();
        let mut ty = match t.kind {
            TokenKind::Ident(ref s) => Self::parse_type_name(s)
                .ok_or_else(|| anyhow!("line {}:{}: unknown type `{s}`", t.line, t.col))?,
            other => bail!("line {}:{}: expected type, found {:?}", t.line, t.col, other),
        };
        // Support Solidity/Forlica dynamic array suffix `T[]` (required for IFRC1155, `[P1-07]`).
        while *self.peek_kind() == TokenKind::LBracket {
            self.bump();
            self.expect(&TokenKind::RBracket)?;
            ty = Type::Array(Box::new(ty));
        }
        Ok(ty)
    }

    fn parse_block(&mut self) -> Result<Vec<Stmt>> {
        self.with_depth(|p| {
            p.expect(&TokenKind::LBrace)?;
            let mut stmts = Vec::new();
            while *p.peek_kind() != TokenKind::RBrace && *p.peek_kind() != TokenKind::Eof {
                stmts.push(p.parse_stmt()?);
            }
            p.expect(&TokenKind::RBrace)?;
            Ok(stmts)
        })
    }

    fn parse_stmt(&mut self) -> Result<Stmt> {
        match self.peek_kind() {
            TokenKind::Require => {
                self.bump();
                self.expect(&TokenKind::LParen)?;
                let cond = self.parse_expr()?;
                let reason = if *self.peek_kind() == TokenKind::Comma {
                    self.bump();
                    let t = self.bump();
                    match t.kind {
                        TokenKind::StrLit(s) => s,
                        other => bail!("expected revert string in require, found {:?}", other),
                    }
                } else {
                    "requirement failed".into()
                };
                self.expect(&TokenKind::RParen)?;
                self.expect(&TokenKind::Semi)?;
                Ok(Stmt::Require { cond, reason })
            }
            TokenKind::Revert => {
                self.bump();
                self.expect(&TokenKind::LParen)?;
                let reason = if *self.peek_kind() != TokenKind::RParen {
                    let t = self.bump();
                    match t.kind {
                        TokenKind::StrLit(s) => s,
                        _ => "reverted".into(),
                    }
                } else {
                    "reverted".into()
                };
                self.expect(&TokenKind::RParen)?;
                self.expect(&TokenKind::Semi)?;
                Ok(Stmt::Revert { reason })
            }
            TokenKind::Emit => {
                self.bump();
                let event = self.expect_ident()?;
                self.expect(&TokenKind::LParen)?;
                let mut args = Vec::new();
                if *self.peek_kind() != TokenKind::RParen {
                    loop {
                        args.push(self.parse_expr()?);
                        if *self.peek_kind() == TokenKind::Comma {
                            self.bump();
                        } else {
                            break;
                        }
                    }
                }
                self.expect(&TokenKind::RParen)?;
                self.expect(&TokenKind::Semi)?;
                Ok(Stmt::Emit { event, args })
            }
            TokenKind::If => {
                self.bump();
                self.expect(&TokenKind::LParen)?;
                let cond = self.parse_expr()?;
                self.expect(&TokenKind::RParen)?;
                let then_body = self.parse_block()?;
                let else_body = if *self.peek_kind() == TokenKind::Else {
                    self.bump();
                    if *self.peek_kind() == TokenKind::If {
                        vec![self.parse_stmt()?]
                    } else {
                        self.parse_block()?
                    }
                } else {
                    Vec::new()
                };
                Ok(Stmt::If {
                    cond,
                    then_body,
                    else_body,
                })
            }
            TokenKind::While => {
                self.bump();
                self.expect(&TokenKind::LParen)?;
                let cond = self.parse_expr()?;
                self.expect(&TokenKind::RParen)?;
                let body = self.parse_block()?;
                Ok(Stmt::While { cond, body })
            }
            TokenKind::For => {
                // Bounded static loop: `for (uint32 i = START; i < END; i += 1) { ... }`
                self.bump();
                self.expect(&TokenKind::LParen)?;
                let loop_ty = self.parse_type()?;
                if !matches!(loop_ty, Type::Uint(8 | 16 | 32 | 64)) {
                    bail!("for-loop variable must have an unsigned scalar integer type (uint8/16/32/64), found {:?}", loop_ty);
                }
                let var = self.expect_ident()?;
                self.expect(&TokenKind::Eq)?;
                let start = match self.bump().kind {
                    TokenKind::IntLit(s) => s.parse::<u32>()?,
                    other => bail!("for-loop start must be a constant u32 literal, found {:?}", other),
                };
                self.expect(&TokenKind::Semi)?;
                let cond_var = self.expect_ident()?;
                if cond_var != var {
                    bail!("for-loop condition variable `{cond_var}` must match `{var}`");
                }
                self.expect(&TokenKind::Lt)?;
                let end = match self.bump().kind {
                    TokenKind::IntLit(s) => s.parse::<u32>()?,
                    other => bail!("for-loop bound must be a constant u32 literal, found {:?}", other),
                };
                self.expect(&TokenKind::Semi)?;
                let step_var = self.expect_ident()?;
                if step_var != var {
                    bail!("for-loop step variable `{step_var}` must match `{var}`");
                }
                self.expect(&TokenKind::PlusEq)?;
                match self.bump().kind {
                    TokenKind::IntLit(ref s) if s == "1" => {}
                    other => bail!("for-loop step must be `+= 1`, found {:?}", other),
                }
                self.expect(&TokenKind::RParen)?;
                if end < start || (end - start) > 32 {
                    bail!("bounded for-loop range {start}..{end} exceeds maximum 32 static iterations");
                }
                let body = self.parse_block()?;
                Ok(Stmt::For {
                    var,
                    start,
                    end,
                    body,
                })
            }
            TokenKind::Ident(s) if s == "circuit" && *self.peek_n(1) == TokenKind::LBrace => {
                self.bump();
                let body = self.parse_block()?;
                Ok(Stmt::CircuitBlock(body))
            }
            TokenKind::Return => {
                self.bump();
                let val = if *self.peek_kind() == TokenKind::Semi {
                    None
                } else {
                    Some(self.parse_expr()?)
                };
                self.expect(&TokenKind::Semi)?;
                Ok(Stmt::Return(val))
            }
            _ => {
                // Local typed variable declaration: `<Type> [memory] <ident> [= expr];`
                if self.is_type_start()
                    && !matches!(self.peek_n(1), TokenKind::LParen)
                {
                    let ty = self.parse_type()?;
                    if ty.contains_merkle_path() {
                        bail!("`merkle20` cannot be declared as a local variable");
                    }
                    self.skip_data_location();
                    let name = self.expect_ident()?;
                    let init = if *self.peek_kind() == TokenKind::Eq {
                        self.bump();
                        Some(self.parse_expr()?)
                    } else {
                        None
                    };
                    self.expect(&TokenKind::Semi)?;
                    return Ok(Stmt::VarDecl { ty, name, init });
                }

                // Assignment or expression statement
                let expr = self.parse_expr()?;
                let assign_op = match self.peek_kind() {
                    TokenKind::Eq => Some(AssignOp::Assign),
                    TokenKind::PlusEq => Some(AssignOp::AddAssign),
                    TokenKind::MinusEq => Some(AssignOp::SubAssign),
                    TokenKind::StarEq => Some(AssignOp::MulAssign),
                    TokenKind::SlashEq => Some(AssignOp::DivAssign),
                    _ => None,
                };
                if let Some(op) = assign_op {
                    self.bump();
                    let target = expr_to_lvalue(expr)?;
                    let value = self.parse_expr()?;
                    self.expect(&TokenKind::Semi)?;
                    Ok(Stmt::Assign { target, op, value })
                } else {
                    self.expect(&TokenKind::Semi)?;
                    Ok(Stmt::ExprStmt(expr))
                }
            }
        }
    }

    fn parse_expr(&mut self) -> Result<Expr> {
        self.with_depth(|p| p.parse_or())
    }

    fn parse_or(&mut self) -> Result<Expr> {
        let mut lhs = self.parse_and()?;
        while *self.peek_kind() == TokenKind::OrOr {
            self.bump();
            let rhs = self.parse_and()?;
            lhs = Expr::Binary {
                op: BinaryOp::Or,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_and(&mut self) -> Result<Expr> {
        let mut lhs = self.parse_eq()?;
        while *self.peek_kind() == TokenKind::AndAnd {
            self.bump();
            let rhs = self.parse_eq()?;
            lhs = Expr::Binary {
                op: BinaryOp::And,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_eq(&mut self) -> Result<Expr> {
        let mut lhs = self.parse_cmp()?;
        loop {
            let op = match self.peek_kind() {
                TokenKind::EqEq => BinaryOp::Eq,
                TokenKind::BangEq => BinaryOp::Ne,
                _ => break,
            };
            self.bump();
            let rhs = self.parse_cmp()?;
            lhs = Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_cmp(&mut self) -> Result<Expr> {
        let mut lhs = self.parse_bit()?;
        loop {
            let op = match self.peek_kind() {
                TokenKind::Lt => BinaryOp::Lt,
                TokenKind::LtEq => BinaryOp::Le,
                TokenKind::Gt => BinaryOp::Gt,
                TokenKind::GtEq => BinaryOp::Ge,
                _ => break,
            };
            self.bump();
            let rhs = self.parse_bit()?;
            lhs = Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_bit(&mut self) -> Result<Expr> {
        let mut lhs = self.parse_add()?;
        loop {
            let op = match self.peek_kind() {
                TokenKind::Amp => BinaryOp::BitAnd,
                TokenKind::Pipe => BinaryOp::BitOr,
                TokenKind::Caret => BinaryOp::BitXor,
                _ => break,
            };
            self.bump();
            let rhs = self.parse_add()?;
            lhs = Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_add(&mut self) -> Result<Expr> {
        let mut lhs = self.parse_mul()?;
        loop {
            let op = match self.peek_kind() {
                TokenKind::Plus => BinaryOp::Add,
                TokenKind::Minus => BinaryOp::Sub,
                _ => break,
            };
            self.bump();
            let rhs = self.parse_mul()?;
            lhs = Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_mul(&mut self) -> Result<Expr> {
        let mut lhs = self.parse_unary()?;
        loop {
            let op = match self.peek_kind() {
                TokenKind::Star => BinaryOp::Mul,
                TokenKind::Slash => BinaryOp::Div,
                TokenKind::Percent => BinaryOp::Mod,
                _ => break,
            };
            self.bump();
            let rhs = self.parse_unary()?;
            lhs = Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> Result<Expr> {
        self.with_depth(|p| match p.peek_kind() {
            TokenKind::Bang => {
                p.bump();
                Ok(Expr::Unary {
                    op: UnaryOp::Not,
                    expr: Box::new(p.parse_unary()?),
                })
            }
            TokenKind::Minus => {
                p.bump();
                Ok(Expr::Unary {
                    op: UnaryOp::Neg,
                    expr: Box::new(p.parse_unary()?),
                })
            }
            _ => p.parse_postfix(),
        })
    }

    fn parse_postfix(&mut self) -> Result<Expr> {
        let mut expr = self.parse_primary()?;
        loop {
            match self.peek_kind() {
                TokenKind::Dot => {
                    self.bump();
                    let field = self.expect_ident()?;
                    expr = Expr::Member {
                        object: Box::new(expr),
                        field,
                    };
                }
                TokenKind::LBracket => {
                    self.bump();
                    let index = self.parse_expr()?;
                    self.expect(&TokenKind::RBracket)?;
                    expr = Expr::Index {
                        target: Box::new(expr),
                        index: Box::new(index),
                    };
                }
                TokenKind::LParen => {
                    let callee = match expr {
                        Expr::Ident(s) => s,
                        Expr::Member { object, field } => match *object {
                            Expr::Ident(obj) => format!("{obj}.{field}"),
                            _ => bail!("only direct or module-qualified function calls are supported in Forlica"),
                        },
                        _ => bail!("only direct function calls are supported in Forlica"),
                    };
                    self.bump();
                    let mut args = Vec::new();
                    if *self.peek_kind() != TokenKind::RParen {
                        loop {
                            args.push(self.parse_expr()?);
                            if *self.peek_kind() == TokenKind::Comma {
                                self.bump();
                            } else {
                                break;
                            }
                        }
                    }
                    self.expect(&TokenKind::RParen)?;
                    expr = Expr::Call { callee, args };
                }
                _ => break,
            }
        }
        Ok(expr)
    }

    fn parse_primary(&mut self) -> Result<Expr> {
        let t = self.bump();
        match t.kind {
            TokenKind::IntLit(s) => Ok(Expr::IntLit(s)),
            TokenKind::True => Ok(Expr::BoolLit(true)),
            TokenKind::False => Ok(Expr::BoolLit(false)),
            TokenKind::StrLit(s) => Ok(Expr::StrLit(s)),
            TokenKind::Ident(s) => Ok(Expr::Ident(s)),
            TokenKind::LParen => {
                let e = self.parse_expr()?;
                self.expect(&TokenKind::RParen)?;
                Ok(e)
            }
            other => bail!(
                "line {}:{}: unexpected token {:?} in expression",
                t.line,
                t.col,
                other
            ),
        }
    }
}

fn expr_to_lvalue(e: Expr) -> Result<LValue> {
    match e {
        Expr::Ident(name) => Ok(LValue::Var(name)),
        Expr::Index { target, index } => Ok(LValue::Index {
            base: Box::new(expr_to_lvalue(*target)?),
            index: *index,
        }),
        _ => bail!("invalid assignment target"),
    }
}
