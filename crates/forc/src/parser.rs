//! Recursive-descent parser for Forlica (`.for`) source files (`v0.8.0` Solidity `0.8.x` parity).

use crate::ast::*;
use crate::lexer::{tokenize, Token, TokenKind};
use anyhow::{bail, Result};

/// Maximum recursive nesting depth for types, blocks, statements, and expressions (`[VM-L01]`, `FORLICA-001`).
const MAX_PARSE_DEPTH: usize = 128;

/// Maximum consecutive array dimensions on a single type (`T[][][]...`, `FORLICA-001`).
const MAX_ARRAY_DIMS: usize = 16;

/// Returns `true` iff `ty` is an elementary primitive value type permitted as the underlying
/// type of a user-defined value type `type T is <V>;` (`FORLICA-002`).
fn is_primitive_udvt_underlying(ty: &Type) -> bool {
    matches!(
        ty,
        Type::Bool
            | Type::Uint(_)
            | Type::Int(_)
            | Type::Bytes4
            | Type::Bytes32
            | Type::FixedBytes(_)
            | Type::Address
            | Type::Tag40
            | Type::Tag32
            | Type::Timer
    )
}

pub fn parse(src: &str) -> Result<SourceUnit> {
    let tokens = tokenize(src)?;
    let mut p = Parser {
        tokens,
        pos: 0,
        depth: 0,
    };
    p.parse_unit()
}

pub fn parse_type_list(src: &str) -> Result<Vec<Type>> {
    let trimmed = src.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let tokens = tokenize(trimmed)?;
    let mut p = Parser {
        tokens,
        pos: 0,
        depth: 0,
    };
    let mut out = Vec::new();
    loop {
        out.push(p.parse_type()?);
        if *p.peek_kind() == TokenKind::Comma {
            p.bump();
        } else {
            break;
        }
    }
    if *p.peek_kind() != TokenKind::Eof {
        bail!("unexpected trailing token in ABI signature parameter list: `{}`", trimmed);
    }
    Ok(out)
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

    fn with_chain_depth<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        let saved = self.depth;
        let res = f(self);
        self.depth = saved;
        res
    }

    fn bump_depth(&mut self) -> Result<()> {
        self.depth += 1;
        if self.depth > MAX_PARSE_DEPTH {
            let t = self.peek();
            bail!(
                "line {}:{}: maximum nesting depth ({MAX_PARSE_DEPTH}) exceeded",
                t.line,
                t.col
            );
        }
        Ok(())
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

    fn is_ident_str(&self, s: &str) -> bool {
        matches!(self.peek_kind(), TokenKind::Ident(id) if id == s)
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
        let mut imports = Vec::new();
        let mut libraries = Vec::new();
        let mut interfaces = Vec::new();
        let mut contracts = Vec::new();
        let mut enums = Vec::new();
        let mut structs = Vec::new();
        let mut errors = Vec::new();
        let mut udvts = Vec::new();

        while *self.peek_kind() != TokenKind::Eof {
            match self.peek_kind() {
                TokenKind::Pragma => {
                    pragma = Some(self.parse_pragma()?);
                }
                TokenKind::Import => {
                    imports.push(self.parse_import()?);
                }
                TokenKind::Library => {
                    libraries.push(self.parse_library()?);
                }
                TokenKind::Interface => {
                    interfaces.push(self.parse_interface()?);
                }
                TokenKind::Contract => {
                    contracts.push(self.parse_contract(false)?);
                }
                TokenKind::Ident(s) if s == "abstract" && *self.peek_n(1) == TokenKind::Contract => {
                    self.bump();
                    contracts.push(self.parse_contract(true)?);
                }
                TokenKind::Enum => {
                    enums.push(self.parse_enum()?);
                }
                TokenKind::Struct => {
                    structs.push(self.parse_struct()?);
                }
                TokenKind::Ident(s) if s == "error" && matches!(self.peek_n(1), TokenKind::Ident(_)) => {
                    errors.push(self.parse_error()?);
                }
                TokenKind::Ident(s) if s == "type" && matches!(self.peek_n(1), TokenKind::Ident(_)) => {
                    udvts.push(self.parse_udvt()?);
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
            imports,
            libraries,
            interfaces,
            contracts,
            enums,
            structs,
            errors,
            udvts,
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

    fn parse_import(&mut self) -> Result<ImportDecl> {
        self.expect(&TokenKind::Import)?;
        let mut symbols = Vec::new();
        let mut aliases = Vec::new();
        let mut namespace = None;
        if *self.peek_kind() == TokenKind::LBrace {
            self.bump();
            while *self.peek_kind() != TokenKind::RBrace && *self.peek_kind() != TokenKind::Eof {
                let sym = self.expect_ident()?;
                if self.is_ident_str("as") {
                    self.bump();
                    let alias = self.expect_ident()?;
                    aliases.push((alias, sym.clone()));
                }
                symbols.push(sym);
                if *self.peek_kind() == TokenKind::Comma {
                    self.bump();
                } else {
                    break;
                }
            }
            self.expect(&TokenKind::RBrace)?;
            if !self.is_ident_str("from") {
                bail!("expected `from` in import declaration");
            }
            self.bump();
        } else if *self.peek_kind() == TokenKind::Star {
            self.bump();
            if self.is_ident_str("as") {
                self.bump();
                namespace = Some(self.expect_ident()?);
            }
            if !self.is_ident_str("from") {
                bail!("expected `from` in wildcard import");
            }
            self.bump();
        }
        let path = match self.bump().kind {
            TokenKind::StrLit(s) => s,
            other => bail!("expected import path string literal, found {:?}", other),
        };
        if self.is_ident_str("as") {
            self.bump();
            namespace = Some(self.expect_ident()?);
        }
        self.expect(&TokenKind::Semi)?;
        Ok(ImportDecl {
            path,
            symbols,
            aliases,
            namespace,
        })
    }

    fn parse_enum(&mut self) -> Result<EnumDecl> {
        self.expect(&TokenKind::Enum)?;
        let name = self.expect_ident()?;
        self.expect(&TokenKind::LBrace)?;
        let mut variants = Vec::new();
        while *self.peek_kind() != TokenKind::RBrace && *self.peek_kind() != TokenKind::Eof {
            variants.push(self.expect_ident()?);
            if *self.peek_kind() == TokenKind::Comma {
                self.bump();
            } else {
                break;
            }
        }
        self.expect(&TokenKind::RBrace)?;
        if variants.is_empty() || variants.len() > 256 {
            bail!("enum `{name}` must have 1..=256 variants");
        }
        Ok(EnumDecl { name, variants })
    }

    fn parse_struct(&mut self) -> Result<StructDecl> {
        self.expect(&TokenKind::Struct)?;
        let name = self.expect_ident()?;
        self.expect(&TokenKind::LBrace)?;
        let mut fields = Vec::new();
        while *self.peek_kind() != TokenKind::RBrace && *self.peek_kind() != TokenKind::Eof {
            let ty = self.parse_type()?;
            if ty.contains_merkle_path() {
                bail!("`merkle20` cannot be used inside a struct");
            }
            if ty.contains_noteset() {
                bail!("`noteset` cannot be used inside a struct");
            }
            let fname = self.expect_ident()?;
            self.expect(&TokenKind::Semi)?;
            fields.push(StructField { ty, name: fname });
        }
        self.expect(&TokenKind::RBrace)?;
        if fields.is_empty() {
            bail!("struct `{name}` must have at least one field");
        }
        Ok(StructDecl { name, fields })
    }

    fn parse_error(&mut self) -> Result<ErrorDecl> {
        let _ = self.expect_ident()?; // "error"
        let name = self.expect_ident()?;
        let params = self.parse_params()?;
        if params.iter().any(|p| p.is_private) {
            bail!("custom error `{name}` parameters cannot be `private`");
        }
        if params.iter().any(|p| p.ty.contains_merkle_path()) {
            bail!("`merkle20` cannot be used in custom error parameters");
        }
        if params.iter().any(|p| p.ty.contains_noteset()) {
            bail!("`noteset` cannot be used in custom error parameters");
        }
        self.expect(&TokenKind::Semi)?;
        Ok(ErrorDecl { name, params })
    }

    fn parse_udvt(&mut self) -> Result<UserDefinedTypeDecl> {
        let _ = self.expect_ident()?; // "type"
        let name = self.expect_ident()?;
        self.expect(&TokenKind::Is)?;
        let underlying = self.parse_type()?;
        if !is_primitive_udvt_underlying(&underlying) {
            bail!(
                "user-defined value type `{name}` underlying type must be a primitive value type (found {:?})",
                underlying
            );
        }
        self.expect(&TokenKind::Semi)?;
        Ok(UserDefinedTypeDecl { name, underlying })
    }

    fn parse_using(&mut self) -> Result<UsingDecl> {
        let _ = self.expect_ident()?; // "using"
        let mut library = String::new();
        let mut functions: Vec<(Option<String>, String)> = Vec::new();
        if *self.peek_kind() == TokenKind::LBrace {
            self.bump();
            while *self.peek_kind() != TokenKind::RBrace && *self.peek_kind() != TokenKind::Eof {
                let first = self.expect_ident()?;
                if *self.peek_kind() == TokenKind::Dot {
                    self.bump();
                    let func = self.expect_ident()?;
                    if library.is_empty() {
                        library = first.clone();
                    }
                    functions.push((Some(first), func));
                } else {
                    functions.push((None, first));
                }
                if *self.peek_kind() == TokenKind::Comma {
                    self.bump();
                } else {
                    break;
                }
            }
            self.expect(&TokenKind::RBrace)?;
        } else {
            library = self.expect_ident()?;
        }
        self.expect(&TokenKind::For)?;
        let target_type = if *self.peek_kind() == TokenKind::Star {
            self.bump();
            None
        } else {
            let ty = self.parse_type()?;
            if ty.contains_noteset() {
                bail!("`noteset` cannot be used as a `using ... for` target type");
            }
            if ty.contains_merkle_path() {
                bail!("`merkle20` cannot be used as a `using ... for` target type");
            }
            Some(ty)
        };
        // Ignore optional `global`
        if self.is_ident_str("global") {
            self.bump();
        }
        self.expect(&TokenKind::Semi)?;
        Ok(UsingDecl {
            library,
            functions,
            target_type,
        })
    }

    fn parse_modifier(&mut self) -> Result<ModifierDecl> {
        self.expect(&TokenKind::Modifier)?;
        let name = self.expect_ident()?;
        let params = if *self.peek_kind() == TokenKind::LParen {
            self.parse_params()?
        } else {
            Vec::new()
        };
        if params.iter().any(|p| p.is_private) {
            bail!("modifier `{name}` parameters cannot be `private`");
        }
        if params.iter().any(|p| p.ty.contains_merkle_path()) {
            bail!("`merkle20` cannot be used as a modifier parameter");
        }
        if params.iter().any(|p| p.ty.contains_noteset()) {
            bail!("`noteset` cannot be used as a modifier parameter");
        }
        while self.is_ident_str("virtual") || self.is_ident_str("override") {
            self.bump();
        }
        let body = self.parse_block()?;
        if crate::circuit::contains_circuit_block(&body) {
            bail!("modifier `{name}` cannot contain a `circuit {{ ... }}` block");
        }
        Ok(ModifierDecl { name, params, body })
    }

    fn parse_library(&mut self) -> Result<LibraryDecl> {
        self.expect(&TokenKind::Library)?;
        let name = self.expect_ident()?;
        self.expect(&TokenKind::LBrace)?;
        let mut enums = Vec::new();
        let mut structs = Vec::new();
        let mut errors = Vec::new();
        let mut udvts = Vec::new();
        let mut constants = Vec::new();
        let mut functions = Vec::new();

        while *self.peek_kind() != TokenKind::RBrace && *self.peek_kind() != TokenKind::Eof {
            match self.peek_kind() {
                TokenKind::Enum => enums.push(self.parse_enum()?),
                TokenKind::Struct => structs.push(self.parse_struct()?),
                TokenKind::Ident(s) if s == "error" && matches!(self.peek_n(1), TokenKind::Ident(_)) => {
                    errors.push(self.parse_error()?);
                }
                TokenKind::Ident(s) if s == "type" && matches!(self.peek_n(1), TokenKind::Ident(_)) => {
                    udvts.push(self.parse_udvt()?);
                }
                TokenKind::Function => {
                    let f = self.parse_function()?;
                    if f.sig.is_shielded
                        || f.body
                            .as_deref()
                            .is_some_and(crate::circuit::contains_circuit_block)
                    {
                        bail!(
                            "library `{name}` function `{}` cannot be `shielded` or contain `circuit {{ ... }}`",
                            f.sig.name
                        );
                    }
                    functions.push(f);
                }
                _ => {
                    let sv = self.parse_state_var()?;
                    if !sv.is_constant {
                        bail!("library `{name}` cannot declare mutable state variable `{}` (only `constant` allowed)", sv.name);
                    }
                    constants.push(sv);
                }
            }
        }
        self.expect(&TokenKind::RBrace)?;
        Ok(LibraryDecl {
            name,
            enums,
            structs,
            errors,
            udvts,
            constants,
            functions,
        })
    }

    fn parse_interface(&mut self) -> Result<InterfaceDecl> {
        self.expect(&TokenKind::Interface)?;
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
        let mut enums = Vec::new();
        let mut structs = Vec::new();
        let mut errors = Vec::new();
        let mut udvts = Vec::new();
        let mut functions = Vec::new();
        let mut events = Vec::new();
        while *self.peek_kind() != TokenKind::RBrace && *self.peek_kind() != TokenKind::Eof {
            match self.peek_kind() {
                TokenKind::Enum => enums.push(self.parse_enum()?),
                TokenKind::Struct => structs.push(self.parse_struct()?),
                TokenKind::Ident(s) if s == "error" && matches!(self.peek_n(1), TokenKind::Ident(_)) => {
                    errors.push(self.parse_error()?);
                }
                TokenKind::Ident(s) if s == "type" && matches!(self.peek_n(1), TokenKind::Ident(_)) => {
                    udvts.push(self.parse_udvt()?);
                }
                TokenKind::Function => {
                    let sig = self.parse_function_sig()?;
                    if sig.params.iter().any(|p| p.is_private) {
                        bail!(
                            "interface `{name}` function `{}` cannot declare `private` witness parameters (declare only the public on-chain ABI)",
                            sig.name
                        );
                    }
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
                    let t = self.peek();
                    bail!(
                        "line {}:{}: prefix `shielded external function ...` has been removed; write `function <name>(...) external shielded ...`",
                        t.line,
                        t.col
                    );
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
        let own_functions = functions.clone();
        Ok(InterfaceDecl {
            name,
            bases,
            enums,
            structs,
            errors,
            udvts,
            functions,
            own_functions,
            events,
        })
    }

    fn parse_contract(&mut self, is_abstract: bool) -> Result<ContractDecl> {
        self.expect(&TokenKind::Contract)?;
        let name = self.expect_ident()?;
        let mut bases = Vec::new();
        let mut inline_base_calls = Vec::new();
        if *self.peek_kind() == TokenKind::Is {
            self.bump();
            loop {
                let base_name = self.expect_ident()?;
                bases.push(base_name.clone());
                if *self.peek_kind() == TokenKind::LParen {
                    let args = self.parse_arg_list()?;
                    inline_base_calls.push(BaseCtorCall { base_name, args });
                }
                if *self.peek_kind() == TokenKind::Comma {
                    self.bump();
                } else {
                    break;
                }
            }
        }
        self.expect(&TokenKind::LBrace)?;
        let mut usings = Vec::new();
        let mut enums = Vec::new();
        let mut structs = Vec::new();
        let mut errors = Vec::new();
        let mut udvts = Vec::new();
        let mut modifiers = Vec::new();
        let mut state_vars = Vec::new();
        let mut events = Vec::new();
        let mut constructor = None;
        let mut receive = None;
        let mut fallback = None;
        let mut functions = Vec::new();

        while *self.peek_kind() != TokenKind::RBrace && *self.peek_kind() != TokenKind::Eof {
            match self.peek_kind() {
                TokenKind::Event => events.push(self.parse_event()?),
                TokenKind::Enum => enums.push(self.parse_enum()?),
                TokenKind::Struct => structs.push(self.parse_struct()?),
                TokenKind::Modifier => modifiers.push(self.parse_modifier()?),
                TokenKind::Ident(s) if s == "using" => {
                    usings.push(self.parse_using()?);
                }
                TokenKind::Ident(s) if s == "error" && matches!(self.peek_n(1), TokenKind::Ident(_)) => {
                    errors.push(self.parse_error()?);
                }
                TokenKind::Ident(s) if s == "type" && matches!(self.peek_n(1), TokenKind::Ident(_)) => {
                    udvts.push(self.parse_udvt()?);
                }
                TokenKind::Constructor => {
                    if constructor.is_some() {
                        bail!("duplicate constructor in contract `{name}`");
                    }
                    constructor = Some(self.parse_constructor(&bases)?);
                }
                TokenKind::Ident(s) if s == "receive" && *self.peek_n(1) == TokenKind::LParen => {
                    if receive.is_some() {
                        bail!("duplicate receive() in contract `{name}`");
                    }
                    receive = Some(self.parse_receive()?);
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
                    let t = self.peek();
                    bail!(
                        "line {}:{}: prefix `shielded external function ...` has been removed; write `function <name>(...) external shielded ...`",
                        t.line,
                        t.col
                    );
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
            is_abstract,
            bases,
            inline_base_calls,
            usings,
            enums,
            structs,
            errors,
            udvts,
            modifiers,
            state_vars,
            events,
            constructor,
            receive,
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
                if ty.contains_noteset() {
                    bail!("`noteset` cannot be used in event parameters");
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
        if self.is_ident_str("anonymous") {
            self.bump();
        }
        self.expect(&TokenKind::Semi)?;
        Ok(EventDecl { name, params })
    }

    fn parse_state_var(&mut self) -> Result<StateVarDecl> {
        if matches!(self.peek_kind(), TokenKind::Ident(s) if s == "shielded") {
            let t = self.peek();
            bail!(
                "line {}:{}: `shielded mapping` has been removed; declare a commitment tree state variable with `noteset` (e.g. `noteset private notes;`)",
                t.line,
                t.col
            );
        }
        let ty = self.parse_type()?;
        let is_noteset = matches!(ty, Type::NoteSet);
        if ty.contains_noteset() && !is_noteset {
            bail!("`noteset` cannot be nested inside mappings, arrays, or tuples; declare a top-level `noteset` state variable");
        }
        let mut visibility = Visibility::Internal;
        let mut is_constant = false;
        let mut is_immutable = false;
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
                TokenKind::Constant => {
                    self.bump();
                    is_constant = true;
                }
                TokenKind::Immutable => {
                    self.bump();
                    is_immutable = true;
                }
                TokenKind::Ident(s) if s == "override" => {
                    self.bump();
                    let _ = self.parse_override_list()?;
                }
                _ => break,
            }
        }
        if is_noteset && visibility == Visibility::Public {
            bail!("`noteset` cannot be declared `public` (plaintext getter would expose internal state; expose `.root()`, `.isValidRoot()`, or `.isNullified()` view functions instead)");
        }
        if is_noteset && (is_constant || is_immutable) {
            bail!("`noteset` cannot be declared `constant` or `immutable`");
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
        if is_noteset && init.is_some() {
            bail!("`noteset` cannot have an inline initializer");
        }
        self.expect(&TokenKind::Semi)?;
        Ok(StateVarDecl {
            ty,
            visibility,
            is_constant,
            is_immutable,
            name,
            init,
        })
    }

    fn parse_arg_list(&mut self) -> Result<Vec<Expr>> {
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
        Ok(args)
    }

    fn parse_constructor(&mut self, bases: &[String]) -> Result<ConstructorDecl> {
        self.expect(&TokenKind::Constructor)?;
        let params = self.parse_params()?;
        if params.iter().any(|p| p.is_private) {
            bail!("constructor parameters cannot be `private` (constructors execute publicly in init())");
        }
        if params.iter().any(|p| p.ty.contains_merkle_path()) {
            bail!("`merkle20` is only permitted on `private` parameters of `shielded` functions");
        }
        if params.iter().any(|p| p.ty.contains_noteset()) {
            bail!("`noteset` cannot be used as a constructor parameter");
        }
        let mut base_calls = Vec::new();
        let mut modifiers = Vec::new();
        loop {
            match self.peek_kind() {
                TokenKind::Public | TokenKind::Payable | TokenKind::Internal => {
                    self.bump();
                }
                TokenKind::Ident(s) => {
                    let id = s.clone();
                    self.bump();
                    let args = if *self.peek_kind() == TokenKind::LParen {
                        self.parse_arg_list()?
                    } else {
                        Vec::new()
                    };
                    if bases.iter().any(|b| b == &id) {
                        base_calls.push(BaseCtorCall {
                            base_name: id,
                            args,
                        });
                    } else {
                        modifiers.push(ModifierInvocation { name: id, args });
                    }
                }
                _ => break,
            }
        }
        let body = self.parse_block()?;
        Ok(ConstructorDecl {
            params,
            base_calls,
            modifiers,
            body,
        })
    }

    fn parse_receive(&mut self) -> Result<FunctionDecl> {
        let _ = self.expect_ident()?; // "receive"
        let params = self.parse_params()?;
        if !params.is_empty() {
            bail!("receive() cannot take parameters");
        }
        let mut visibility = Visibility::External;
        let mut mutability = Mutability::Payable;
        let mut is_virtual = false;
        let mut is_override = false;
        let mut override_bases = Vec::new();
        let mut modifiers = Vec::new();
        loop {
            match self.peek_kind() {
                TokenKind::External => {
                    self.bump();
                    visibility = Visibility::External;
                }
                TokenKind::Payable => {
                    self.bump();
                    mutability = Mutability::Payable;
                }
                TokenKind::Ident(s) if s == "virtual" => {
                    self.bump();
                    is_virtual = true;
                }
                TokenKind::Ident(s) if s == "override" => {
                    self.bump();
                    is_override = true;
                    override_bases = self.parse_override_list()?;
                }
                TokenKind::Ident(s) => {
                    let mod_name = s.clone();
                    self.bump();
                    let args = if *self.peek_kind() == TokenKind::LParen {
                        self.parse_arg_list()?
                    } else {
                        Vec::new()
                    };
                    modifiers.push(ModifierInvocation {
                        name: mod_name,
                        args,
                    });
                }
                _ => break,
            }
        }
        let body = if *self.peek_kind() == TokenKind::Semi {
            self.bump();
            None
        } else {
            Some(self.parse_block()?)
        };
        Ok(FunctionDecl {
            sig: FunctionSig {
                name: "receive".into(),
                params: vec![],
                visibility,
                mutability,
                returns: None,
                return_names: Vec::new(),
                return_storage_refs: Vec::new(),
                is_shielded: false,
                is_virtual,
                is_override,
                override_bases,
                modifiers,
            },
            body,
        })
    }

    fn parse_fallback(&mut self) -> Result<FunctionDecl> {
        let _ = self.expect_ident()?; // "fallback"
        let params = self.parse_params()?;
        if params.iter().any(|p| p.is_private) {
            bail!("fallback() parameters cannot be `private`");
        }
        if params.len() > 1 || (params.len() == 1 && params[0].ty != Type::Bytes) {
            bail!("fallback() accepts either 0 parameters or `(bytes calldata input)`");
        }
        let mut visibility = Visibility::External;
        let mut mutability = Mutability::Mutable;
        let mut is_virtual = false;
        let mut is_override = false;
        let mut override_bases = Vec::new();
        let mut modifiers = Vec::new();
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
                TokenKind::Ident(s) if s == "virtual" => {
                    self.bump();
                    is_virtual = true;
                }
                TokenKind::Ident(s) if s == "override" => {
                    self.bump();
                    is_override = true;
                    override_bases = self.parse_override_list()?;
                }
                TokenKind::Ident(s) => {
                    let mod_name = s.clone();
                    self.bump();
                    let args = if *self.peek_kind() == TokenKind::LParen {
                        self.parse_arg_list()?
                    } else {
                        Vec::new()
                    };
                    modifiers.push(ModifierInvocation {
                        name: mod_name,
                        args,
                    });
                }
                _ => break,
            }
        }
        let (returns, return_names, return_storage_refs) = self.parse_optional_returns()?;
        let body = if *self.peek_kind() == TokenKind::Semi {
            self.bump();
            None
        } else {
            let mut b = self.parse_block()?;
            if let Some(in_param) = params.first() {
                b.insert(
                    0,
                    Stmt::VarDecl {
                        ty: Type::Bytes,
                        name: in_param.name.clone(),
                        init: Some(Expr::Member {
                            object: Box::new(Expr::Ident("msg".into())),
                            field: "data".into(),
                        }),
                        is_storage_ref: false,
                    },
                );
            }
            Some(b)
        };
        Ok(FunctionDecl {
            sig: FunctionSig {
                name: "fallback".into(),
                params: vec![],
                visibility,
                mutability,
                returns,
                return_names,
                return_storage_refs,
                is_shielded: false,
                is_virtual,
                is_override,
                override_bases,
                modifiers,
            },
            body,
        })
    }

    fn parse_override_list(&mut self) -> Result<Vec<String>> {
        let mut bases = Vec::new();
        if *self.peek_kind() == TokenKind::LParen {
            self.bump();
            while *self.peek_kind() != TokenKind::RParen && *self.peek_kind() != TokenKind::Eof {
                bases.push(self.expect_ident()?);
                if *self.peek_kind() == TokenKind::Comma {
                    self.bump();
                } else {
                    break;
                }
            }
            self.expect(&TokenKind::RParen)?;
        }
        Ok(bases)
    }

    fn parse_optional_returns(&mut self) -> Result<(Option<Type>, Vec<String>, Vec<bool>)> {
        if *self.peek_kind() != TokenKind::Returns {
            return Ok((None, Vec::new(), Vec::new()));
        }
        self.bump();
        self.expect(&TokenKind::LParen)?;
        let mut tys = Vec::new();
        let mut names = Vec::new();
        let mut storage_refs = Vec::new();
        if *self.peek_kind() != TokenKind::RParen {
            loop {
                let ty = self.parse_type()?;
                let is_storage_ref = self.take_data_location_is_storage();
                let rname = if let TokenKind::Ident(_) = self.peek_kind() {
                    self.expect_ident()?
                } else {
                    String::new()
                };
                tys.push(ty);
                names.push(rname);
                storage_refs.push(is_storage_ref);
                if *self.peek_kind() == TokenKind::Comma {
                    self.bump();
                } else {
                    break;
                }
            }
        }
        self.expect(&TokenKind::RParen)?;
        let ret = match tys.len() {
            0 => None,
            1 => Some(tys.into_iter().next().unwrap()),
            _ => Some(Type::Tuple(tys)),
        };
        Ok((ret, names, storage_refs))
    }

    fn parse_function_sig(&mut self) -> Result<FunctionSig> {
        self.expect(&TokenKind::Function)?;
        let name = self.expect_ident()?;
        let params = self.parse_params()?;
        let mut visibility = Visibility::Public;
        let mut mutability = Mutability::Mutable;
        let mut is_shielded = false;
        let mut is_virtual = false;
        let mut is_override = false;
        let mut override_bases = Vec::new();
        let mut modifiers = Vec::new();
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
                TokenKind::Ident(s) if s == "virtual" => {
                    self.bump();
                    is_virtual = true;
                }
                TokenKind::Ident(s) if s == "override" => {
                    self.bump();
                    is_override = true;
                    override_bases = self.parse_override_list()?;
                }
                TokenKind::Ident(s) => {
                    let mod_name = s.clone();
                    self.bump();
                    let args = if *self.peek_kind() == TokenKind::LParen {
                        self.parse_arg_list()?
                    } else {
                        Vec::new()
                    };
                    modifiers.push(ModifierInvocation {
                        name: mod_name,
                        args,
                    });
                }
                _ => break,
            }
        }
        let (returns, return_names, return_storage_refs) = self.parse_optional_returns()?;
        if !is_shielded && params.iter().any(|p| p.is_private) {
            bail!("`private` parameters are only permitted on `function ... external shielded` functions");
        }
        if params.iter().any(|p| {
            (!p.is_private && p.ty.contains_merkle_path())
                || (p.is_private
                    && p.ty.contains_merkle_path()
                    && !matches!(p.ty, Type::MerklePath(_)))
        }) {
            bail!("`merkle20` is only permitted directly on `private` parameters of `shielded` functions");
        }
        if returns.as_ref().is_some_and(Type::contains_merkle_path) {
            bail!("`merkle20` cannot be used as a function return type");
        }
        if params.iter().any(|p| p.ty.contains_noteset()) {
            bail!("`noteset` cannot be used as a function parameter");
        }
        if returns.as_ref().is_some_and(Type::contains_noteset) {
            bail!("`noteset` cannot be used as a function return type");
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
            return_names,
            return_storage_refs,
            is_shielded,
            is_virtual,
            is_override,
            override_bases,
            modifiers,
        })
    }

    fn parse_function(&mut self) -> Result<FunctionDecl> {
        let sig = self.parse_function_sig()?;
        let body = if *self.peek_kind() == TokenKind::Semi {
            self.bump();
            None
        } else {
            Some(self.parse_block()?)
        };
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
                let is_storage_ref = self.take_data_location_is_storage();
                let name = match self.peek_kind() {
                    TokenKind::Ident(_) => self.expect_ident()?,
                    _ => format!("_arg{}", params.len()),
                };
                params.push(Param {
                    ty,
                    name,
                    is_private,
                    is_storage_ref,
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

    fn take_data_location_is_storage(&mut self) -> bool {
        let mut is_storage = false;
        while matches!(
            self.peek_kind(),
            TokenKind::Memory | TokenKind::Calldata | TokenKind::Storage
        ) {
            if *self.peek_kind() == TokenKind::Storage {
                is_storage = true;
            }
            self.bump();
        }
        is_storage
    }

    fn parse_builtin_type_name(s: &str) -> Option<Type> {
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
            "bytes40" => Some(Type::Bytes40),
            "tag40" => Some(Type::Tag40),
            "address" => Some(Type::Address),
            "tag32" => Some(Type::Tag32),
            "timer" => Some(Type::Timer),
            "noteset" => Some(Type::NoteSet),
            "string" => Some(Type::String),
            "bytes" => Some(Type::Bytes),
            "merkle20" | "MerklePath20" => Some(Type::MerklePath(20)),
            _ => {
                // `FORLICA-007` / `Codex FORLICA-001`: preserve exact bit width (multiples of 8 in 8..=256)
                // instead of rounding up to power-of-two widths!
                if let Some(rest) = s.strip_prefix("uint") {
                    if let Ok(bits) = rest.parse::<u16>() {
                        if (8..=256).contains(&bits) && bits % 8 == 0 {
                            return Some(Type::Uint(bits));
                        }
                    }
                }
                if let Some(rest) = s.strip_prefix("int") {
                    if let Ok(bits) = rest.parse::<u16>() {
                        if (8..=256).contains(&bits) && bits % 8 == 0 {
                            return Some(Type::Int(bits));
                        }
                    }
                }
                if let Some(rest) = s.strip_prefix("bytes") {
                    if let Ok(n) = rest.parse::<u8>() {
                        if (1..=32).contains(&n) {
                            return Some(match n {
                                4 => Type::Bytes4,
                                32 => Type::Bytes32,
                                other => Type::FixedBytes(other),
                            });
                        }
                    }
                }
                None
            }
        }
    }

    /// Lookahead check for whether the current token starts a local variable declaration
    /// `<Type> [memory|storage|calldata] <ident> [= ...];` (including user-defined types like
    /// `Order memory o = ...`, `IFRC20 token = ...`, `uint256[4] memory arr`, etc.).
    fn looks_like_var_decl(&self) -> bool {
        if *self.peek_kind() == TokenKind::Mapping {
            return true;
        }
        let TokenKind::Ident(first) = self.peek_kind() else {
            return false;
        };
        let is_builtin = Self::parse_builtin_type_name(first).is_some();
        // Scan past optional `payable` after `address` (`address payable x = ...;`)
        let mut idx = 1usize;
        if first == "address" && *self.peek_n(idx) == TokenKind::Payable {
            idx += 1;
        }
        // Scan past optional array suffixes `[]` or `[N]`
        while *self.peek_n(idx) == TokenKind::LBracket {
            if *self.peek_n(idx + 1) == TokenKind::RBracket {
                idx += 2;
            } else if matches!(self.peek_n(idx + 1), TokenKind::IntLit(_))
                && *self.peek_n(idx + 2) == TokenKind::RBracket
            {
                idx += 3;
            } else {
                // `arr[i] = ...` is indexing, not a type!
                return false;
            }
        }
        // Optional data location (`memory`, `calldata`, `storage`)
        let mut saw_loc = false;
        while matches!(
            self.peek_n(idx),
            TokenKind::Memory | TokenKind::Calldata | TokenKind::Storage
        ) {
            idx += 1;
            saw_loc = true;
        }
        // Must be followed by an identifier (the variable name), and then `;` or `=` or `,` or `)`!
        if !matches!(self.peek_n(idx), TokenKind::Ident(_)) {
            return false;
        }
        let after_name = self.peek_n(idx + 1);
        if is_builtin || saw_loc {
            return matches!(
                after_name,
                TokenKind::Semi | TokenKind::Eq | TokenKind::Comma | TokenKind::RParen
            );
        }
        // User-defined type `TypeName varName;` or `TypeName varName = ...;`
        matches!(
            after_name,
            TokenKind::Semi | TokenKind::Eq | TokenKind::Comma | TokenKind::RParen
        )
    }

    /// Lookahead check for tuple assignment `(a, b) = expr;` or `(uint256 a, bool b) = expr;`.
    fn looks_like_tuple_assign(&self) -> bool {
        if *self.peek_kind() != TokenKind::LParen {
            return false;
        }
        let mut depth = 0usize;
        let mut saw_comma = false;
        let mut idx = 0usize;
        loop {
            match self.peek_n(idx) {
                TokenKind::LParen => depth += 1,
                TokenKind::RParen => {
                    depth -= 1;
                    if depth == 0 {
                        return saw_comma && *self.peek_n(idx + 1) == TokenKind::Eq;
                    }
                }
                TokenKind::Comma if depth == 1 => saw_comma = true,
                TokenKind::Eof | TokenKind::Semi => return false,
                _ => {}
            }
            idx += 1;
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
            // Optional Solidity 0.8.18 named mapping key: `mapping(tag32 owner => uint256 balance)`
            if matches!(self.peek_kind(), TokenKind::Ident(_)) {
                self.bump();
            }
            self.expect(&TokenKind::FatArrow)?;
            let val = self.parse_type()?;
            if matches!(self.peek_kind(), TokenKind::Ident(_)) {
                self.bump();
            }
            self.expect(&TokenKind::RParen)?;
            return Ok(Type::Mapping(Box::new(key), Box::new(val)));
        }
        let t = self.bump();
        let mut ty = match t.kind {
            TokenKind::Ident(ref s) => {
                if s == "address" && *self.peek_kind() == TokenKind::Payable {
                    self.bump();
                    Type::Address
                } else if let Some(bt) = Self::parse_builtin_type_name(s) {
                    bt
                } else {
                    Type::Named(s.clone())
                }
            }
            other => bail!("line {}:{}: expected type, found {:?}", t.line, t.col, other),
        };
        // Dynamic `T[]` or fixed-size `T[N]` array suffixes (bounded by `MAX_ARRAY_DIMS` + `MAX_PARSE_DEPTH`, `FORLICA-001`)
        self.with_chain_depth(|p| {
            let mut dims = 0usize;
            while *p.peek_kind() == TokenKind::LBracket {
                dims += 1;
                if dims > MAX_ARRAY_DIMS {
                    let t = p.peek();
                    bail!(
                        "line {}:{}: maximum array dimension depth ({MAX_ARRAY_DIMS}) exceeded",
                        t.line,
                        t.col
                    );
                }
                p.bump_depth()?;
                p.bump();
                if *p.peek_kind() == TokenKind::RBracket {
                    p.bump();
                    ty = Type::Array(Box::new(ty));
                } else {
                    let n = match p.bump().kind {
                        TokenKind::IntLit(s) => s.parse::<u32>()?,
                        other => bail!("expected constant array length in T[N], found {:?}", other),
                    };
                    if n == 0 || n > 1024 {
                        bail!("fixed array length {n} out of supported range 1..=1024");
                    }
                    p.expect(&TokenKind::RBracket)?;
                    ty = Type::FixedArray(Box::new(ty), n);
                }
            }
            Ok(ty)
        })
    }

    fn parse_block(&mut self) -> Result<Vec<Stmt>> {
        self.with_depth(|p| {
            p.expect(&TokenKind::LBrace)?;
            let mut stmts = Vec::new();
            while *p.peek_kind() != TokenKind::RBrace && *p.peek_kind() != TokenKind::Eof {
                p.parse_stmt_into(&mut stmts)?;
            }
            p.expect(&TokenKind::RBrace)?;
            Ok(stmts)
        })
    }

    fn parse_defer_after_keyword(&mut self, target: Option<LValue>) -> Result<Stmt> {
        self.expect(&TokenKind::Defer)?;
        self.expect(&TokenKind::LParen)?;
        let timestamp = self.parse_expr()?;
        let gas_limit = if *self.peek_kind() == TokenKind::Comma {
            self.bump();
            Some(self.parse_expr()?)
        } else {
            None
        };
        self.expect(&TokenKind::RParen)?;
        let guard = if *self.peek_kind() == TokenKind::If {
            self.bump();
            self.expect(&TokenKind::LParen)?;
            let g = self.parse_expr()?;
            self.expect(&TokenKind::RParen)?;
            Some(g)
        } else {
            None
        };
        let body = self.parse_block()?;
        if *self.peek_kind() == TokenKind::Semi {
            self.bump();
        }
        Ok(Stmt::Defer {
            timestamp,
            gas_limit,
            guard,
            body,
            target,
        })
    }

    fn parse_stmt_into(&mut self, out: &mut Vec<Stmt>) -> Result<()> {
        // Desugar `timer t = defer(...) [if (...)] { ... }[;]` directly in the enclosing block scope!
        if self.looks_like_var_decl() {
            let save_pos = self.pos;
            let ty = self.parse_type()?;
            let is_storage_ref = self.take_data_location_is_storage();
            if let TokenKind::Ident(name) = self.peek_kind().clone() {
                self.bump();
                if *self.peek_kind() == TokenKind::Eq && *self.peek_n(1) == TokenKind::Defer {
                    if ty.contains_merkle_path() {
                        bail!("`merkle20` cannot be declared as a local variable");
                    }
                    if ty.contains_noteset() {
                        bail!("`noteset` can only be declared as a contract state variable");
                    }
                    self.bump(); // '='
                    let def = self.parse_defer_after_keyword(Some(LValue::Var(name.clone())))?;
                    if *self.peek_kind() == TokenKind::Semi {
                        self.bump();
                    }
                    out.push(Stmt::VarDecl {
                        ty,
                        name,
                        init: None,
                        is_storage_ref,
                    });
                    out.push(def);
                    return Ok(());
                }
            }
            self.pos = save_pos;
        }
        // Desugar `return defer(...) [if (...)] { ... }[;]` cleanly!
        if *self.peek_kind() == TokenKind::Return && *self.peek_n(1) == TokenKind::Defer {
            self.bump(); // 'return'
            let tmp = format!("__ret_defer_{}", self.pos);
            let def = self.parse_defer_after_keyword(Some(LValue::Var(tmp.clone())))?;
            if *self.peek_kind() == TokenKind::Semi {
                self.bump();
            }
            out.push(Stmt::VarDecl {
                ty: Type::Timer,
                name: tmp.clone(),
                init: None,
                is_storage_ref: false,
            });
            out.push(def);
            out.push(Stmt::Return(Some(Expr::Ident(tmp))));
            return Ok(());
        }
        out.push(self.parse_stmt()?);
        Ok(())
    }

    fn parse_simple_stmt_no_semi(&mut self) -> Result<Stmt> {
        if self.looks_like_var_decl() {
            let ty = self.parse_type()?;
            if ty.contains_merkle_path() {
                bail!("`merkle20` cannot be declared as a local variable");
            }
            if ty.contains_noteset() {
                bail!("`noteset` can only be declared as a contract state variable");
            }
            let is_storage_ref = self.take_data_location_is_storage();
            let name = self.expect_ident()?;
            let init = if *self.peek_kind() == TokenKind::Eq {
                self.bump();
                Some(self.parse_expr()?)
            } else {
                None
            };
            return Ok(Stmt::VarDecl {
                ty,
                name,
                init,
                is_storage_ref,
            });
        }

        let expr = self.parse_expr()?;
        let assign_op = match self.peek_kind() {
            TokenKind::Eq => Some(AssignOp::Assign),
            TokenKind::PlusEq => Some(AssignOp::AddAssign),
            TokenKind::MinusEq => Some(AssignOp::SubAssign),
            TokenKind::StarEq => Some(AssignOp::MulAssign),
            TokenKind::SlashEq => Some(AssignOp::DivAssign),
            TokenKind::PercentEq => Some(AssignOp::ModAssign),
            TokenKind::AmpEq => Some(AssignOp::BitAndAssign),
            TokenKind::PipeEq => Some(AssignOp::BitOrAssign),
            TokenKind::CaretEq => Some(AssignOp::BitXorAssign),
            TokenKind::ShlEq => Some(AssignOp::ShlAssign),
            TokenKind::ShrEq => Some(AssignOp::ShrAssign),
            _ => None,
        };
        if let Some(op) = assign_op {
            self.bump();
            let target = expr_to_lvalue(expr)?;
            if op == AssignOp::Assign && *self.peek_kind() == TokenKind::Defer {
                return self.parse_defer_after_keyword(Some(target));
            }
            let value = self.parse_expr()?;
            Ok(Stmt::Assign { target, op, value })
        } else {
            Ok(Stmt::ExprStmt(expr))
        }
    }

    fn parse_stmt(&mut self) -> Result<Stmt> {
        self.with_depth(|p| p.parse_stmt_inner())
    }

    fn parse_stmt_inner(&mut self) -> Result<Stmt> {
        match self.peek_kind() {
            TokenKind::LBrace => {
                let body = self.parse_block()?;
                Ok(Stmt::Block(body))
            }
            TokenKind::Unchecked => {
                self.bump();
                let body = self.parse_block()?;
                Ok(Stmt::Unchecked(body))
            }
            TokenKind::Break => {
                self.bump();
                self.expect(&TokenKind::Semi)?;
                Ok(Stmt::Break)
            }
            TokenKind::Continue => {
                self.bump();
                self.expect(&TokenKind::Semi)?;
                Ok(Stmt::Continue)
            }
            TokenKind::Delete => {
                self.bump();
                let expr = self.parse_expr()?;
                let lv = expr_to_lvalue(expr)?;
                self.expect(&TokenKind::Semi)?;
                Ok(Stmt::Delete(lv))
            }
            TokenKind::Assert => {
                self.bump();
                self.expect(&TokenKind::LParen)?;
                let cond = self.parse_expr()?;
                self.expect(&TokenKind::RParen)?;
                self.expect(&TokenKind::Semi)?;
                Ok(Stmt::Assert { cond })
            }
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
                // Custom error: `revert InsufficientBalance(a, b);`
                if let TokenKind::Ident(_) = self.peek_kind() {
                    let name = self.expect_ident()?;
                    let args = self.parse_arg_list()?;
                    self.expect(&TokenKind::Semi)?;
                    return Ok(Stmt::RevertCustom { name, args });
                }
                self.expect(&TokenKind::LParen)?;
                let reason = if *self.peek_kind() != TokenKind::RParen {
                    let t = self.bump();
                    match t.kind {
                        TokenKind::StrLit(s) => s,
                        other => bail!(
                            "line {}:{}: `revert(...)` requires a string literal (found {:?}); use a string literal or custom error `revert MyError(...)`",
                            t.line,
                            t.col,
                            other
                        ),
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
                let args = self.parse_arg_list()?;
                self.expect(&TokenKind::Semi)?;
                Ok(Stmt::Emit { event, args })
            }
            TokenKind::If => {
                self.bump();
                self.expect(&TokenKind::LParen)?;
                let cond = self.parse_expr()?;
                self.expect(&TokenKind::RParen)?;
                let then_body = if *self.peek_kind() == TokenKind::LBrace {
                    self.parse_block()?
                } else {
                    let mut stmts = Vec::new();
                    self.parse_stmt_into(&mut stmts)?;
                    stmts
                };
                let else_body = if *self.peek_kind() == TokenKind::Else {
                    self.bump();
                    if *self.peek_kind() == TokenKind::LBrace {
                        self.parse_block()?
                    } else {
                        let mut stmts = Vec::new();
                        self.parse_stmt_into(&mut stmts)?;
                        stmts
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
            TokenKind::Defer => self.parse_defer_after_keyword(None),
            TokenKind::While => {
                self.bump();
                self.expect(&TokenKind::LParen)?;
                let cond = self.parse_expr()?;
                self.expect(&TokenKind::RParen)?;
                let body = self.parse_block()?;
                Ok(Stmt::While { cond, body })
            }
            TokenKind::Do => {
                self.bump();
                let body = self.parse_block()?;
                self.expect(&TokenKind::While)?;
                self.expect(&TokenKind::LParen)?;
                let cond = self.parse_expr()?;
                self.expect(&TokenKind::RParen)?;
                self.expect(&TokenKind::Semi)?;
                Ok(Stmt::DoWhile { body, cond })
            }
            TokenKind::For => {
                self.bump();
                self.expect(&TokenKind::LParen)?;
                let init = if *self.peek_kind() == TokenKind::Semi {
                    None
                } else {
                    Some(Box::new(self.parse_simple_stmt_no_semi()?))
                };
                self.expect(&TokenKind::Semi)?;
                let cond = if *self.peek_kind() == TokenKind::Semi {
                    None
                } else {
                    Some(self.parse_expr()?)
                };
                self.expect(&TokenKind::Semi)?;
                let post = if *self.peek_kind() == TokenKind::RParen {
                    None
                } else {
                    Some(Box::new(self.parse_simple_stmt_no_semi()?))
                };
                self.expect(&TokenKind::RParen)?;
                let body = self.parse_block()?;
                // `FORLICA-011`: always emit `Stmt::GeneralFor` so loop index types (`uint8`/`uint16`/etc.)
                // and body mutations of the loop variable are preserved verbatim; `circuit.rs` recognizes
                // statically bounded `GeneralFor` loops when unrolling `circuit {}` blocks.
                Ok(Stmt::GeneralFor {
                    init,
                    cond,
                    post,
                    body,
                })
            }
            TokenKind::Try => self.parse_try_catch(),
            TokenKind::Ident(s) if s == "_" && *self.peek_n(1) == TokenKind::Semi => {
                self.bump();
                self.expect(&TokenKind::Semi)?;
                Ok(Stmt::ModifierPlaceholder)
            }
            TokenKind::Ident(s) if s == "circuit" && *self.peek_n(1) == TokenKind::LBrace => {
                self.bump();
                let body = self.parse_block()?;
                Ok(Stmt::CircuitBlock(body))
            }
            TokenKind::Ident(s)
                if s == "assembly"
                    && matches!(
                        self.peek_n(1),
                        TokenKind::LBrace | TokenKind::LParen | TokenKind::StrLit(_)
                    ) =>
            {
                let block = crate::yul::parse_yul_block(&self.tokens, &mut self.pos)?;
                Ok(Stmt::Assembly(block))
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
                if self.looks_like_tuple_assign() {
                    return self.parse_tuple_assign();
                }
                let stmt = self.parse_simple_stmt_no_semi()?;
                if matches!(stmt, Stmt::Defer { .. }) {
                    // Block-terminated `lvalue = defer(...) { ... }` allows optional trailing `;`
                    if *self.peek_kind() == TokenKind::Semi {
                        self.bump();
                    }
                } else {
                    self.expect(&TokenKind::Semi)?;
                }
                Ok(stmt)
            }
        }
    }

    fn parse_try_catch(&mut self) -> Result<Stmt> {
        self.expect(&TokenKind::Try)?;
        let call = self.parse_expr()?;
        let returns = if *self.peek_kind() == TokenKind::Returns {
            self.bump();
            let ret_params = self.parse_params()?;
            if ret_params.iter().any(|p| p.is_private) {
                bail!("`try ... returns (...)` parameters cannot be `private`");
            }
            if ret_params.iter().any(|p| p.ty.contains_noteset()) {
                bail!("`noteset` cannot be used in `try ... returns (...)`");
            }
            if ret_params.iter().any(|p| p.ty.contains_merkle_path()) {
                bail!("`merkle20` cannot be used in `try ... returns (...)`");
            }
            ret_params
        } else {
            Vec::new()
        };
        let then_body = self.parse_block()?;
        let mut catch_clauses = Vec::new();
        if *self.peek_kind() != TokenKind::Catch {
            bail!("`try` statement must have at least one `catch` clause");
        }
        while *self.peek_kind() == TokenKind::Catch {
            self.bump();
            if self.is_ident_str("Error") && *self.peek_n(1) == TokenKind::LParen {
                self.bump();
                let params = self.parse_params()?;
                if params.len() != 1 || params[0].ty != Type::String {
                    bail!("`catch Error(...)` requires a single `string memory` parameter");
                }
                let var = params.first().map(|p| p.name.clone());
                let body = self.parse_block()?;
                catch_clauses.push(CatchClause::Error { var, body });
            } else if self.is_ident_str("Panic") && *self.peek_n(1) == TokenKind::LParen {
                bail!("`catch Panic(uint)` is not supported in Forlica (use `catch Error(string memory)` or `catch (bytes memory)` / `catch {{ ... }}`)");
            } else if *self.peek_kind() == TokenKind::LParen {
                // `catch (bytes memory lowLevelData)`
                let params = self.parse_params()?;
                if params.len() != 1 || params[0].ty != Type::Bytes {
                    bail!("`catch (...)` requires a single `bytes memory` parameter");
                }
                let var = params.first().map(|p| p.name.clone());
                let body = self.parse_block()?;
                catch_clauses.push(CatchClause::Bytes { var, body });
            } else {
                let body = self.parse_block()?;
                catch_clauses.push(CatchClause::Any { body });
            }
        }
        Ok(Stmt::TryCatch {
            call,
            returns,
            then_body,
            catch_clauses,
        })
    }

    fn parse_tuple_assign(&mut self) -> Result<Stmt> {
        self.expect(&TokenKind::LParen)?;
        let mut targets = Vec::new();
        loop {
            if *self.peek_kind() == TokenKind::Comma {
                targets.push(TupleTarget::Ignore);
                self.bump();
                if *self.peek_kind() == TokenKind::RParen {
                    targets.push(TupleTarget::Ignore);
                    break;
                }
                continue;
            }
            if *self.peek_kind() == TokenKind::RParen {
                break;
            }
            if self.looks_like_var_decl() {
                let ty = self.parse_type()?;
                if ty.contains_merkle_path() {
                    bail!("`merkle20` cannot be declared as a local variable");
                }
                if ty.contains_noteset() {
                    bail!("`noteset` can only be declared as a contract state variable");
                }
                let is_storage_ref = self.take_data_location_is_storage();
                let name = self.expect_ident()?;
                targets.push(TupleTarget::Decl {
                    ty,
                    name,
                    is_storage_ref,
                });
            } else {
                let expr = self.parse_expr()?;
                targets.push(TupleTarget::Existing(expr_to_lvalue(expr)?));
            }
            if *self.peek_kind() == TokenKind::Comma {
                self.bump();
                if *self.peek_kind() == TokenKind::RParen {
                    targets.push(TupleTarget::Ignore);
                    break;
                }
            } else {
                break;
            }
        }
        self.expect(&TokenKind::RParen)?;
        self.expect(&TokenKind::Eq)?;
        let value = self.parse_expr()?;
        self.expect(&TokenKind::Semi)?;
        Ok(Stmt::TupleAssign { targets, value })
    }

    // -----------------------------------------------------------------------
    // Expression Grammar (Solidity 0.8.x exact operator precedence!)
    //   ternary ?:  <  ||  <  &&  <  == !=  <  < <= > >=
    //   <  |  <  ^  <  &  <  << >>  <  + -  <  * / %  <  ** (right-assoc)
    //   <  unary (! - ~ ++ --)  <  postfix (. [] () ++ --)
    // -----------------------------------------------------------------------

    fn parse_expr(&mut self) -> Result<Expr> {
        self.with_depth(|p| p.parse_ternary())
    }

    fn parse_ternary(&mut self) -> Result<Expr> {
        self.with_depth(|p| {
            let cond = p.parse_or()?;
            if *p.peek_kind() == TokenKind::Question {
                p.bump();
                let then_expr = p.parse_expr()?;
                p.expect(&TokenKind::Colon)?;
                let else_expr = p.parse_ternary()?;
                Ok(Expr::Ternary {
                    cond: Box::new(cond),
                    then_expr: Box::new(then_expr),
                    else_expr: Box::new(else_expr),
                })
            } else {
                Ok(cond)
            }
        })
    }

    fn parse_or(&mut self) -> Result<Expr> {
        self.with_chain_depth(|p| {
            let mut lhs = p.parse_and()?;
            while *p.peek_kind() == TokenKind::OrOr {
                p.bump_depth()?;
                p.bump();
                let rhs = p.parse_and()?;
                lhs = Expr::Binary {
                    op: BinaryOp::Or,
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                };
            }
            Ok(lhs)
        })
    }

    fn parse_and(&mut self) -> Result<Expr> {
        self.with_chain_depth(|p| {
            let mut lhs = p.parse_eq()?;
            while *p.peek_kind() == TokenKind::AndAnd {
                p.bump_depth()?;
                p.bump();
                let rhs = p.parse_eq()?;
                lhs = Expr::Binary {
                    op: BinaryOp::And,
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                };
            }
            Ok(lhs)
        })
    }

    fn parse_eq(&mut self) -> Result<Expr> {
        self.with_chain_depth(|p| {
            let mut lhs = p.parse_cmp()?;
            loop {
                let op = match p.peek_kind() {
                    TokenKind::EqEq => BinaryOp::Eq,
                    TokenKind::BangEq => BinaryOp::Ne,
                    _ => break,
                };
                p.bump_depth()?;
                p.bump();
                let rhs = p.parse_cmp()?;
                lhs = Expr::Binary {
                    op,
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                };
            }
            Ok(lhs)
        })
    }

    fn parse_cmp(&mut self) -> Result<Expr> {
        self.with_chain_depth(|p| {
            let mut lhs = p.parse_bitor()?;
            loop {
                let op = match p.peek_kind() {
                    TokenKind::Lt => BinaryOp::Lt,
                    TokenKind::LtEq => BinaryOp::Le,
                    TokenKind::Gt => BinaryOp::Gt,
                    TokenKind::GtEq => BinaryOp::Ge,
                    _ => break,
                };
                p.bump_depth()?;
                p.bump();
                let rhs = p.parse_bitor()?;
                lhs = Expr::Binary {
                    op,
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                };
            }
            Ok(lhs)
        })
    }

    fn parse_bitor(&mut self) -> Result<Expr> {
        self.with_chain_depth(|p| {
            let mut lhs = p.parse_bitxor()?;
            while *p.peek_kind() == TokenKind::Pipe {
                p.bump_depth()?;
                p.bump();
                let rhs = p.parse_bitxor()?;
                lhs = Expr::Binary {
                    op: BinaryOp::BitOr,
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                };
            }
            Ok(lhs)
        })
    }

    fn parse_bitxor(&mut self) -> Result<Expr> {
        self.with_chain_depth(|p| {
            let mut lhs = p.parse_bitand()?;
            while *p.peek_kind() == TokenKind::Caret {
                p.bump_depth()?;
                p.bump();
                let rhs = p.parse_bitand()?;
                lhs = Expr::Binary {
                    op: BinaryOp::BitXor,
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                };
            }
            Ok(lhs)
        })
    }

    fn parse_bitand(&mut self) -> Result<Expr> {
        self.with_chain_depth(|p| {
            let mut lhs = p.parse_shift()?;
            while *p.peek_kind() == TokenKind::Amp {
                p.bump_depth()?;
                p.bump();
                let rhs = p.parse_shift()?;
                lhs = Expr::Binary {
                    op: BinaryOp::BitAnd,
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                };
            }
            Ok(lhs)
        })
    }

    fn parse_shift(&mut self) -> Result<Expr> {
        self.with_chain_depth(|p| {
            let mut lhs = p.parse_add()?;
            loop {
                let op = match p.peek_kind() {
                    TokenKind::Shl => BinaryOp::Shl,
                    TokenKind::Shr => BinaryOp::Shr,
                    _ => break,
                };
                p.bump_depth()?;
                p.bump();
                let rhs = p.parse_add()?;
                lhs = Expr::Binary {
                    op,
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                };
            }
            Ok(lhs)
        })
    }

    fn parse_add(&mut self) -> Result<Expr> {
        self.with_chain_depth(|p| {
            let mut lhs = p.parse_mul()?;
            loop {
                let op = match p.peek_kind() {
                    TokenKind::Plus => BinaryOp::Add,
                    TokenKind::Minus => BinaryOp::Sub,
                    _ => break,
                };
                p.bump_depth()?;
                p.bump();
                let rhs = p.parse_mul()?;
                lhs = Expr::Binary {
                    op,
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                };
            }
            Ok(lhs)
        })
    }

    fn parse_mul(&mut self) -> Result<Expr> {
        self.with_chain_depth(|p| {
            let mut lhs = p.parse_exp()?;
            loop {
                let op = match p.peek_kind() {
                    TokenKind::Star => BinaryOp::Mul,
                    TokenKind::Slash => BinaryOp::Div,
                    TokenKind::Percent => BinaryOp::Mod,
                    _ => break,
                };
                p.bump_depth()?;
                p.bump();
                let rhs = p.parse_exp()?;
                lhs = Expr::Binary {
                    op,
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                };
            }
            Ok(lhs)
        })
    }

    /// Right-associative exponentiation `a ** b ** c == a ** (b ** c)` (exact Solidity 0.8.x).
    fn parse_exp(&mut self) -> Result<Expr> {
        self.with_depth(|p| {
            let lhs = p.parse_unary()?;
            if *p.peek_kind() == TokenKind::StarStar {
                p.bump();
                let rhs = p.parse_exp()?;
                Ok(Expr::Binary {
                    op: BinaryOp::Exp,
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                })
            } else {
                Ok(lhs)
            }
        })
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
            TokenKind::Tilde => {
                p.bump();
                Ok(Expr::Unary {
                    op: UnaryOp::BitNot,
                    expr: Box::new(p.parse_unary()?),
                })
            }
            TokenKind::PlusPlus => {
                p.bump();
                let target = Box::new(expr_to_lvalue(p.parse_unary()?)?);
                Ok(Expr::Update {
                    target,
                    inc: true,
                    prefix: true,
                })
            }
            TokenKind::MinusMinus => {
                p.bump();
                let target = Box::new(expr_to_lvalue(p.parse_unary()?)?);
                Ok(Expr::Update {
                    target,
                    inc: false,
                    prefix: true,
                })
            }
            _ => p.parse_postfix(),
        })
    }

    fn parse_postfix(&mut self) -> Result<Expr> {
        self.with_chain_depth(|p| {
            let mut expr = p.parse_primary()?;
            loop {
                match p.peek_kind() {
                    TokenKind::Dot => {
                        p.bump_depth()?;
                        p.bump();
                        let field = p.expect_ident()?;
                        // Optional Solidity call options `{value: amt, gas: g}` followed by `(args...)`
                        if *p.peek_kind() == TokenKind::LBrace
                            && matches!(p.peek_n(1), TokenKind::Ident(k) if k == "value" || k == "gas")
                            && *p.peek_n(2) == TokenKind::Colon
                        {
                            p.bump(); // {
                            let mut val_expr = None;
                            let mut gas_expr = None;
                            while *p.peek_kind() != TokenKind::RBrace
                                && *p.peek_kind() != TokenKind::Eof
                            {
                                let opt_key = p.expect_ident()?;
                                p.expect(&TokenKind::Colon)?;
                                let opt_val = p.parse_expr()?;
                                if opt_key == "value" {
                                    val_expr = Some(Box::new(opt_val));
                                } else if opt_key == "gas" {
                                    gas_expr = Some(Box::new(opt_val));
                                } else {
                                    bail!("unsupported call option `{opt_key}` (only `value` and `gas` are supported)");
                                }
                                if *p.peek_kind() == TokenKind::Comma {
                                    p.bump();
                                } else {
                                    break;
                                }
                            }
                            p.expect(&TokenKind::RBrace)?;
                            let args = p.parse_arg_list()?;
                            expr = Expr::MethodCall {
                                receiver: Box::new(expr),
                                method: field,
                                value_opt: val_expr,
                                gas_opt: gas_expr,
                                args,
                            };
                        } else if *p.peek_kind() == TokenKind::LParen {
                            let args = p.parse_arg_list()?;
                            match expr {
                                Expr::Ident(obj) => {
                                    expr = Expr::Call {
                                        callee: format!("{obj}.{field}"),
                                        args,
                                    };
                                }
                                other => {
                                    expr = Expr::MethodCall {
                                        receiver: Box::new(other),
                                        method: field,
                                        value_opt: None,
                                        gas_opt: None,
                                        args,
                                    };
                                }
                            }
                        } else {
                            expr = Expr::Member {
                                object: Box::new(expr),
                                field,
                            };
                        }
                    }
                    TokenKind::LBracket => {
                        p.bump_depth()?;
                        p.bump();
                        let index = p.parse_expr()?;
                        p.expect(&TokenKind::RBracket)?;
                        expr = Expr::Index {
                            target: Box::new(expr),
                            index: Box::new(index),
                        };
                    }
                    TokenKind::LParen => {
                        p.bump_depth()?;
                        let callee = match expr {
                            Expr::Ident(s) => s,
                            _ => bail!("only direct or receiver-qualified function calls are supported in Forlica"),
                        };
                        // Named struct literal: `Order({maker: a, amount: b})`
                        if *p.peek_n(1) == TokenKind::LBrace {
                            p.bump(); // (
                            p.bump(); // {
                            let mut fields = Vec::new();
                            if *p.peek_kind() != TokenKind::RBrace {
                                loop {
                                    let fname = p.expect_ident()?;
                                    p.expect(&TokenKind::Colon)?;
                                    let fval = p.parse_expr()?;
                                    fields.push((fname, fval));
                                    if *p.peek_kind() == TokenKind::Comma {
                                        p.bump();
                                    } else {
                                        break;
                                    }
                                }
                            }
                            p.expect(&TokenKind::RBrace)?;
                            p.expect(&TokenKind::RParen)?;
                            expr = Expr::StructLit {
                                name: callee,
                                fields,
                            };
                        } else {
                            let args = p.parse_arg_list()?;
                            expr = Expr::Call { callee, args };
                        }
                    }
                    TokenKind::PlusPlus => {
                        p.bump_depth()?;
                        p.bump();
                        let target = Box::new(expr_to_lvalue(expr)?);
                        expr = Expr::Update {
                            target,
                            inc: true,
                            prefix: false,
                        };
                    }
                    TokenKind::MinusMinus => {
                        p.bump_depth()?;
                        p.bump();
                        let target = Box::new(expr_to_lvalue(expr)?);
                        expr = Expr::Update {
                            target,
                            inc: false,
                            prefix: false,
                        };
                    }
                    _ => break,
                }
            }
            Ok(expr)
        })
    }

    fn parse_primary(&mut self) -> Result<Expr> {
        // `type(T).min`, `type(T).max`, `type(IFRC20).interfaceId`
        if self.is_ident_str("type") && *self.peek_n(1) == TokenKind::LParen {
            self.bump(); // "type"
            self.expect(&TokenKind::LParen)?;
            let ty = self.parse_type()?;
            self.expect(&TokenKind::RParen)?;
            self.expect(&TokenKind::Dot)?;
            let member = self.expect_ident()?;
            return Ok(Expr::TypeMeta { ty, member });
        }
        // `payable(expr)` -> tag32/address identity cast
        if *self.peek_kind() == TokenKind::Payable && *self.peek_n(1) == TokenKind::LParen {
            self.bump();
            let args = self.parse_arg_list()?;
            return Ok(Expr::Call {
                callee: "address".into(),
                args,
            });
        }
        // `new bytes(n)` / `new string(n)` / `new uint256[](n)` dynamic allocation
        if self.is_ident_str("new") {
            self.bump();
            let ty = self.parse_type()?;
            self.expect(&TokenKind::LParen)?;
            let len = self.parse_expr()?;
            self.expect(&TokenKind::RParen)?;
            return Ok(Expr::NewArray {
                ty,
                len: Box::new(len),
            });
        }
        let t = self.bump();
        match t.kind {
            TokenKind::IntLit(s) => {
                // Solidity currency & Fortitude millisecond time unit suffixes:
                // wei (1), gwei (10^9), ether (10^18 = 1 FORT),
                // seconds (1_000 ms), minutes (60_000 ms), hours (3_600_000 ms),
                // days (86_400_000 ms), weeks (604_800_000 ms).
                let scaled = if let TokenKind::Ident(unit) = self.peek_kind() {
                    let mult: Option<&str> = match unit.as_str() {
                        "wei" => Some("1"),
                        "gwei" => Some("1000000000"),
                        "ether" => Some("1000000000000000000"),
                        "seconds" => Some("1000"),
                        "minutes" => Some("60000"),
                        "hours" => Some("3600000"),
                        "days" => Some("86400000"),
                        "weeks" => Some("604800000"),
                        _ => None,
                    };
                    if let Some(m) = mult {
                        self.bump();
                        scale_int_literal(&s, m)?
                    } else {
                        s
                    }
                } else {
                    s
                };
                Ok(Expr::IntLit(scaled))
            }
            TokenKind::True => Ok(Expr::BoolLit(true)),
            TokenKind::False => Ok(Expr::BoolLit(false)),
            TokenKind::StrLit(s) => Ok(Expr::StrLit(s)),
            TokenKind::HexLit(b) => Ok(Expr::HexLit(b)),
            TokenKind::Ident(s) => Ok(Expr::Ident(s)),
            TokenKind::LParen => {
                let first = self.parse_expr()?;
                if *self.peek_kind() == TokenKind::Comma {
                    let mut elems = vec![first];
                    while *self.peek_kind() == TokenKind::Comma {
                        self.bump();
                        elems.push(self.parse_expr()?);
                    }
                    self.expect(&TokenKind::RParen)?;
                    Ok(Expr::Tuple(elems))
                } else {
                    self.expect(&TokenKind::RParen)?;
                    Ok(first)
                }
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
        Expr::Member { object, field } => Ok(LValue::Member {
            base: Box::new(expr_to_lvalue(*object)?),
            field,
        }),
        _ => bail!("invalid assignment target"),
    }
}

/// Exact decimal integer multiplication for Solidity unit suffixes (`ether`, `gwei`, `days`, etc.).
fn scale_int_literal(lit: &str, mult_dec: &str) -> Result<String> {
    let limbs = crate::codegen::parse_u256_limbs(lit)?;
    let mult: u128 = mult_dec.parse()?;
    let mut out = [0u64; 4];
    let mut carry: u128 = 0;
    for i in 0..4 {
        let v = (limbs[i] as u128) * mult + carry;
        out[i] = v as u64;
        carry = v >> 64;
    }
    if carry != 0 {
        bail!("integer literal `{lit}` with unit suffix exceeds uint256 range");
    }
    // Format [u64; 4] as exact hex literal `0x...`
    let mut bytes = [0u8; 32];
    for i in 0..4 {
        bytes[i * 8..(i + 1) * 8].copy_from_slice(&out[i].to_le_bytes());
    }
    bytes.reverse();
    let hex_s = hex::encode(bytes);
    let trimmed = hex_s.trim_start_matches('0');
    Ok(if trimmed.is_empty() {
        "0".to_string()
    } else {
        format!("0x{trimmed}")
    })
}
