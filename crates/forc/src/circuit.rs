//! `FIP-114` Level 2 Forlica Split Circuit Compiler (`circuit { ... }` -> `Fip114Program`).
//!
//! Enforces the bounded deterministic circuit subset inside `shielded external` functions:
//! - Allows: fixed `for` loops (`<= 32` iters, statically unrolled), `bytes32` / `uint128` /
//!   `bool` / `merkle20` private witnesses, public input bindings (including automatic
//!   `this.address` / `circuit.contractAddress`), `poseidon2(dom, ...)`, `poseidon2Compress`,
//!   `merkleRoot(leaf, path)`, KoalaBear field ALU (`+`, `-`, `*`), digest `==` / `!=`,
//!   active-gated `require_if` / `require_zero_if_inactive`, and exact 128-bit integer linear
//!   conservation equations (`require(a + b == c + d)`).
//! - Rejects: unbounded `while` loops, dynamic heap types (`bytes`, `string`, `T[]`),
//!   ambient storage reads/writes (`sload`, `sstore`, state vars), `emit`, `delegatecall`,
//!   `msg.sender` / `msg.callerTag`, and `revert`/`return` inside `circuit { ... }`.
//!
//! Calls `fort_crypto::compile_l2_program` at compile time to pin the exact 556-byte `FTL2DS01`
//! descriptor, 32-byte `verifier_id`, and deterministic `proof_weight`.

use crate::abi::{canonical_signature, public_abi_params, AbiParam, ShieldedCircuitAbi};
use crate::ast::*;
use anyhow::{anyhow, bail, ensure, Result};
use fort_crypto::{
    compile_l2_program, fip4_selector, DigestSrc, FieldAluOp, Fip114Op, Fip114Program,
    DOM_FRC2634_CONSUME_NF, DOM_FRC2634_NF, DOM_FRC2634_PERMIT, DOM_FRC2634_SPEND,
    DOM_FRC2634_SPENDER, DOM_FRC3455_ENTRY, DOM_FRC3455_MINT_NF, DOM_FRC3455_NF, DOM_FRC34_CTX,
    DOM_FRC34_ENTRY, DOM_FRC34_KV, DOM_FRC34_KV_INIT, DOM_FRC34_MAP, DOM_FRC34_MINT_NF,
    DOM_FRC34_NF, DOM_FRC34_OWNER, DOM_FRC4634_CLAIM, DOM_FRC4634_CLAIM_NF, DOM_FRC4634_DEPOSIT_NF,
    DOM_FRC4634_NF, DOM_FRC4634_SHARE, DOM_FRC4634_YIELD_NF, DOM_FRC734_NF, DOM_FRC734_NFT,
    DOM_SPEND_PK,
    KOALABEAR_MODULUS, KOALA_TREE_DEPTH, MAX_L2_LOG_ROWS, MAX_L2_PUBLIC_BLOCKS, MIN_L2_LOG_ROWS,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

/// Describes how a public block `pub[idx]` inside `FTL2ST01` is populated from on-chain calldata/context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PublicBinding {
    /// Automatic `hash_bytes_to_koala(solid:chain-ctx::contract-address())` (`this.address`).
    ContractAddress,
    /// Canonical 32-byte KoalaBear digest passed directly as a `bytes32` parameter.
    CanonicalDigest { param_name: String },
    /// Raw 32-byte parameter (`bytes32` / `uint256` / `tag32`) hashed via `poseidon2-hash(raw32)`.
    HashedBytes32 { param_name: String },
    /// Public `uint128` parameter encoded as canonical `limbs5_pad8(v)` (`5 × u32 LE || 12 zero bytes`).
    Uint128Limbs { param_name: String },
    /// Public scalar (`uint64` / `uint32` / `uint16` / `uint8` / `bool`) encoded as `limbs5_pad8(v)`.
    ScalarU64Limbs { param_name: String },
}

impl PublicBinding {
    pub fn label(&self) -> String {
        match self {
            Self::ContractAddress => "contract_address(poseidon2)".into(),
            Self::CanonicalDigest { param_name } => format!("digest:{param_name}"),
            Self::HashedBytes32 { param_name } => format!("hashed32:{param_name}"),
            Self::Uint128Limbs { param_name } => format!("u128:{param_name}"),
            Self::ScalarU64Limbs { param_name } => format!("u64:{param_name}"),
        }
    }
}

/// Describes where each `private` parameter lives inside `Fip114L2Witness`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PrivateBinding {
    InitReg { name: String, reg_idx: u8 },
    WitnessDigest { name: String, witness_idx: u16 },
    Uint128Val { name: String, val_idx: u8 },
    ActiveBool { name: String },
    MerklePath20 { name: String, path_idx: u8 },
}

/// Complete compiled `FIP-114` Level 2 circuit artifact emitted by `forc` for one `shielded external` function.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompiledForlicaCircuit {
    pub function_name: String,
    pub signature: String,
    pub selector: String,
    pub verifier_id_hex: String,
    pub descriptor_hex: String,
    pub log_rows: u8,
    pub proof_weight: u16,
    pub num_public_blocks: u8,
    pub public_bindings: Vec<PublicBinding>,
    pub private_bindings: Vec<PrivateBinding>,
    pub program: Fip114Program,
}

impl CompiledForlicaCircuit {
    pub fn verifier_id_bytes(&self) -> [u8; 32] {
        hex::decode(&self.verifier_id_hex)
            .expect("valid verifier_id_hex")
            .try_into()
            .expect("32 bytes")
    }

    pub fn descriptor_bytes(&self) -> Vec<u8> {
        hex::decode(&self.descriptor_hex).expect("valid descriptor_hex")
    }

    pub fn to_abi(&self, f: &FunctionDecl) -> ShieldedCircuitAbi {
        ShieldedCircuitAbi {
            function_name: self.function_name.clone(),
            signature: self.signature.clone(),
            selector: self.selector.clone(),
            verifier_id: format!("0x{}", self.verifier_id_hex),
            descriptor_hex: format!("0x{}", self.descriptor_hex),
            log_rows: self.log_rows,
            proof_weight: self.proof_weight,
            num_public_blocks: self.num_public_blocks,
            public_bindings: self.public_bindings.iter().map(|b| b.label()).collect(),
            private_params: f
                .sig
                .params
                .iter()
                .filter(|p| p.is_private)
                .map(|p| AbiParam {
                    name: p.name.clone(),
                    ty: p.ty.canonical_fip4(),
                })
                .collect(),
        }
    }
}

/// Compiles all `shielded external` functions declared in `contract` into pinned `FIP-114` Level 2 circuits
/// using canonical interface-scoped (contract-name-independent) circuit names (`FRC-002`).
pub fn compile_contract_circuits_with_unit(
    unit: &SourceUnit,
    contract: &ContractDecl,
) -> Result<Vec<CompiledForlicaCircuit>> {
    compile_contract_circuits_inner(Some(unit), contract)
}

/// Compiles all `shielded external` functions declared in `contract` into pinned `FIP-114` Level 2 circuits.
pub fn compile_contract_circuits(contract: &ContractDecl) -> Result<Vec<CompiledForlicaCircuit>> {
    compile_contract_circuits_inner(None, contract)
}

fn compile_contract_circuits_inner(
    unit: Option<&SourceUnit>,
    contract: &ContractDecl,
) -> Result<Vec<CompiledForlicaCircuit>> {
    // `[AUDIT-H03]` + `FORLICA-009`: forbid `circuit { ... }` inside constructor, receive, or fallback
    // across ALL statement variants (never silently dropped!).
    if let Some(ref ctor) = contract.constructor {
        if contains_circuit_block(&ctor.body) {
            bail!(
                "constructor in `{}` cannot contain a `circuit {{ ... }}` block",
                contract.name
            );
        }
    }
    if let Some(ref rc) = contract.receive {
        if rc.body.as_deref().is_some_and(contains_circuit_block) {
            bail!(
                "receive() in `{}` cannot contain a `circuit {{ ... }}` block",
                contract.name
            );
        }
    }
    if let Some(ref fb) = contract.fallback {
        if fb.body.as_deref().is_some_and(contains_circuit_block) {
            bail!(
                "fallback() in `{}` cannot contain a `circuit {{ ... }}` block",
                contract.name
            );
        }
    }
    let state_names: HashSet<&str> = contract
        .state_vars
        .iter()
        .map(|s| s.name.as_str())
        .collect();
    let mut out = Vec::new();
    for f in &contract.functions {
        if !f.sig.is_shielded {
            // Non-shielded functions MUST NOT contain `circuit { ... }` blocks.
            if f.body.as_deref().is_some_and(contains_circuit_block) {
                bail!(
                    "function `{}` contains a `circuit {{ ... }}` block but is not marked `shielded`",
                    f.sig.name
                );
            }
            continue;
        }
        let compiled = compile_shielded_function(unit, contract, f, &state_names)?;
        out.push(compiled);
    }
    Ok(out)
}

/// Exhaustive recursive check for any `Stmt::CircuitBlock` inside ANY nested statement (`FORLICA-009`).
fn contains_circuit_block(stmts: &[Stmt]) -> bool {
    for s in stmts {
        match s {
            Stmt::CircuitBlock(_) => return true,
            Stmt::If {
                then_body,
                else_body,
                ..
            } => {
                if contains_circuit_block(then_body) || contains_circuit_block(else_body) {
                    return true;
                }
            }
            Stmt::While { body, .. }
            | Stmt::DoWhile { body, .. }
            | Stmt::For { body, .. }
            | Stmt::Defer { body, .. }
            | Stmt::Block(body)
            | Stmt::Unchecked(body) => {
                if contains_circuit_block(body) {
                    return true;
                }
            }
            Stmt::GeneralFor {
                init, post, body, ..
            } => {
                if init
                    .as_deref()
                    .is_some_and(|i| contains_circuit_block(std::slice::from_ref(i)))
                    || post
                        .as_deref()
                        .is_some_and(|p| contains_circuit_block(std::slice::from_ref(p)))
                    || contains_circuit_block(body)
                {
                    return true;
                }
            }
            Stmt::TryCatch {
                then_body,
                catch_clauses,
                ..
            } => {
                if contains_circuit_block(then_body)
                    || catch_clauses.iter().any(|cl| match cl {
                        CatchClause::Error { body, .. }
                        | CatchClause::Bytes { body, .. }
                        | CatchClause::Any { body } => contains_circuit_block(body),
                    })
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

/// Collects unconditional top-level `Stmt::CircuitBlock`s (unwrapping `Stmt::Block` wrappers from
/// modifier expansion) while rejecting any `Stmt::CircuitBlock` nested inside conditional/loop/try
/// control flow (`FORLICA-009`).
fn collect_top_level_circuit_blocks<'a>(
    stmts: &'a [Stmt],
    out: &mut Vec<&'a [Stmt]>,
    fn_name: &str,
) -> Result<()> {
    for s in stmts {
        match s {
            Stmt::CircuitBlock(inner) => out.push(inner),
            Stmt::Block(inner) => collect_top_level_circuit_blocks(inner, out, fn_name)?,
            Stmt::If {
                then_body,
                else_body,
                ..
            } if contains_circuit_block(then_body) || contains_circuit_block(else_body) => {
                bail!(
                    "shielded function `{fn_name}` cannot nest `circuit {{ ... }}` inside `if`/`else`"
                );
            }
            Stmt::While { body, .. }
            | Stmt::DoWhile { body, .. }
            | Stmt::For { body, .. }
            | Stmt::GeneralFor { body, .. }
                if contains_circuit_block(body) =>
            {
                bail!("shielded function `{fn_name}` cannot nest `circuit {{ ... }}` inside a loop");
            }
            Stmt::Unchecked(body) if contains_circuit_block(body) => {
                bail!("shielded function `{fn_name}` cannot nest `circuit {{ ... }}` inside `unchecked`");
            }
            Stmt::Defer { body, .. } if contains_circuit_block(body) => {
                bail!("shielded function `{fn_name}` cannot nest `circuit {{ ... }}` inside `defer`");
            }
            Stmt::TryCatch {
                then_body,
                catch_clauses,
                ..
            } if contains_circuit_block(then_body)
                || catch_clauses.iter().any(|cl| match cl {
                    CatchClause::Error { body, .. }
                    | CatchClause::Bytes { body, .. }
                    | CatchClause::Any { body } => contains_circuit_block(body),
                }) =>
            {
                bail!("shielded function `{fn_name}` cannot nest `circuit {{ ... }}` inside `try`/`catch`");
            }
            _ => {}
        }
    }
    Ok(())
}

fn resolve_domain_const(expr: &Expr) -> Result<u32> {
    match expr {
        Expr::IntLit(s) => {
            let v = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                u32::from_str_radix(h, 16)?
            } else {
                s.parse::<u32>()?
            };
            ensure!(
                v < KOALABEAR_MODULUS,
                "circuit Poseidon2 domain constant {v:#x} >= KOALABEAR_MODULUS"
            );
            Ok(v)
        }
        Expr::Ident(name) => Ok(match name.as_str() {
            "DOM_SPEND_PK" => DOM_SPEND_PK,
            "DOM_FRC34_OWNER" => DOM_FRC34_OWNER,
            "DOM_FRC34_MAP" => DOM_FRC34_MAP,
            "DOM_FRC34_ENTRY" => DOM_FRC34_ENTRY,
            "DOM_FRC34_NF" => DOM_FRC34_NF,
            "DOM_FRC34_KV" => DOM_FRC34_KV,
            "DOM_FRC34_CTX" => DOM_FRC34_CTX,
            "DOM_FRC34_MINT_NF" => DOM_FRC34_MINT_NF,
            "DOM_FRC34_KV_INIT" => DOM_FRC34_KV_INIT,
            "DOM_FRC734_NFT" => DOM_FRC734_NFT,
            "DOM_FRC734_NF" => DOM_FRC734_NF,
            "DOM_FRC3455_ENTRY" => DOM_FRC3455_ENTRY,
            "DOM_FRC3455_NF" => DOM_FRC3455_NF,
            "DOM_FRC3455_MINT_NF" => DOM_FRC3455_MINT_NF,
            "DOM_FRC2634_SPENDER" => DOM_FRC2634_SPENDER,
            "DOM_FRC2634_PERMIT" => DOM_FRC2634_PERMIT,
            "DOM_FRC2634_NF" => DOM_FRC2634_NF,
            "DOM_FRC2634_CONSUME_NF" => DOM_FRC2634_CONSUME_NF,
            "DOM_FRC2634_SPEND" => DOM_FRC2634_SPEND,
            "DOM_FRC4634_SHARE" => DOM_FRC4634_SHARE,
            "DOM_FRC4634_NF" => DOM_FRC4634_NF,
            "DOM_FRC4634_DEPOSIT_NF" => DOM_FRC4634_DEPOSIT_NF,
            "DOM_FRC4634_YIELD_NF" => DOM_FRC4634_YIELD_NF,
            "DOM_FRC4634_CLAIM" => DOM_FRC4634_CLAIM,
            "DOM_FRC4634_CLAIM_NF" => DOM_FRC4634_CLAIM_NF,
            other => bail!("unknown circuit domain separator constant `{other}`"),
        }),
        _ => bail!("poseidon2() first argument in circuit must be a u32 domain constant"),
    }
}

const MAX_UNROLLED_CIRCUIT_STMTS: usize = 512;

fn unroll_circuit_stmts(stmts: &[Stmt]) -> Result<Vec<Stmt>> {
    let mut out = Vec::new();
    let mut loop_seq = 0usize;
    let mut steps = 0usize;
    unroll_circuit_stmts_inner(stmts, &mut out, &mut loop_seq, &mut steps)?;
    Ok(out)
}

const MAX_UNROLLED_CIRCUIT_STEPS: usize = 2048;

/// Extracts a statically bounded `(var, start, end)` loop from `Stmt::GeneralFor` inside `circuit {}`
/// (`FORLICA-011`: parser uniformly emits `GeneralFor`, and `circuit.rs` recognizes bounded loops).
fn extract_bounded_circuit_for<'a>(
    init: &'a Option<Box<Stmt>>,
    cond: &'a Option<Expr>,
    post: &'a Option<Box<Stmt>>,
) -> Option<(&'a str, u32, u32)> {
    let (
        Some(init_s),
        Some(Expr::Binary {
            op: BinaryOp::Lt,
            lhs,
            rhs,
        }),
        Some(post_s),
    ) = (init, cond, post)
    else {
        return None;
    };
    let (
        Stmt::VarDecl {
            ty: Type::Uint(8..=64),
            name,
            init: Some(Expr::IntLit(start_s)),
            ..
        },
        Expr::Ident(cvar),
        Expr::IntLit(end_s),
    ) = (init_s.as_ref(), lhs.as_ref(), rhs.as_ref())
    else {
        return None;
    };
    let step_ok = match post_s.as_ref() {
        Stmt::Assign {
            target: LValue::Var(sv),
            op: AssignOp::AddAssign,
            value: Expr::IntLit(step),
        } => sv == name && step == "1",
        Stmt::ExprStmt(Expr::Update {
            target,
            inc: true,
            ..
        }) => matches!(target.as_ref(), LValue::Var(sv) if sv == name),
        _ => false,
    };
    if cvar != name || !step_ok {
        return None;
    }
    let start = start_s.parse::<u32>().ok()?;
    let end = end_s.parse::<u32>().ok()?;
    Some((name.as_str(), start, end))
}

fn unroll_circuit_stmts_inner(
    stmts: &[Stmt],
    out: &mut Vec<Stmt>,
    loop_seq: &mut usize,
    steps: &mut usize,
) -> Result<()> {
    for s in stmts {
        *steps = steps.saturating_add(1);
        ensure!(
            *steps <= MAX_UNROLLED_CIRCUIT_STEPS,
            "circuit unroller step budget exceeded ({MAX_UNROLLED_CIRCUIT_STEPS}; possible nested empty loop blowup)"
        );
        ensure!(
            out.len() < MAX_UNROLLED_CIRCUIT_STMTS,
            "circuit unrolled statement count exceeds {MAX_UNROLLED_CIRCUIT_STMTS} (possible nested loop blowup)"
        );
        match s {
            Stmt::Block(inner) => {
                unroll_circuit_stmts_inner(inner, out, loop_seq, steps)?;
            }
            Stmt::For {
                var,
                start,
                end,
                body,
            } => {
                ensure!(
                    *end >= *start && (*end - *start) <= 32,
                    "circuit for-loop exceeds 32 bounded iterations"
                );
                let seq_id = *loop_seq;
                *loop_seq += 1;
                for i in *start..*end {
                    *steps = steps.saturating_add(1);
                    ensure!(
                        *steps <= MAX_UNROLLED_CIRCUIT_STEPS,
                        "circuit unroller step budget exceeded ({MAX_UNROLLED_CIRCUIT_STEPS}; possible nested empty loop blowup)"
                    );
                    let mut renames: HashMap<String, String> = HashMap::new();
                    let mut sub_body: Vec<Stmt> = Vec::with_capacity(body.len());
                    for st in body {
                        let mut st1 = subst_stmt(st, var, i);
                        if let Stmt::VarDecl {
                            ref mut name,
                            ref mut init,
                            ..
                        } = st1
                        {
                            if let Some(ref mut e) = init {
                                *e = rename_expr(e, &renames);
                            }
                            let fresh = format!("__loop{seq_id}_{i}_{name}");
                            renames.insert(name.clone(), fresh.clone());
                            *name = fresh;
                        } else {
                            st1 = rename_stmt(&st1, &renames);
                        }
                        sub_body.push(st1);
                    }
                    unroll_circuit_stmts_inner(&sub_body, out, loop_seq, steps)?;
                }
            }
            Stmt::GeneralFor {
                init,
                cond,
                post,
                body,
            } => {
                let Some((var, start, end)) = extract_bounded_circuit_for(init, cond, post) else {
                    bail!(
                        "circuit `for` loop must have static bounded form `for (uint32 i = START; i < END; i += 1)` with END - START <= 32"
                    );
                };
                ensure!(
                    end >= start && (end - start) <= 32,
                    "circuit for-loop exceeds 32 bounded iterations"
                );
                let seq_id = *loop_seq;
                *loop_seq += 1;
                for i in start..end {
                    *steps = steps.saturating_add(1);
                    ensure!(
                        *steps <= MAX_UNROLLED_CIRCUIT_STEPS,
                        "circuit unroller step budget exceeded ({MAX_UNROLLED_CIRCUIT_STEPS}; possible nested empty loop blowup)"
                    );
                    let mut renames: HashMap<String, String> = HashMap::new();
                    let mut sub_body: Vec<Stmt> = Vec::with_capacity(body.len());
                    for st in body {
                        let mut st1 = subst_stmt(st, var, i);
                        if let Stmt::VarDecl {
                            ref mut name,
                            ref mut init,
                            ..
                        } = st1
                        {
                            if let Some(ref mut e) = init {
                                *e = rename_expr(e, &renames);
                            }
                            let fresh = format!("__loop{seq_id}_{i}_{name}");
                            renames.insert(name.clone(), fresh.clone());
                            *name = fresh;
                        } else {
                            st1 = rename_stmt(&st1, &renames);
                        }
                        sub_body.push(st1);
                    }
                    unroll_circuit_stmts_inner(&sub_body, out, loop_seq, steps)?;
                }
            }
            Stmt::While { .. } | Stmt::DoWhile { .. } => {
                bail!("unbounded `while`/`do..while` loops are forbidden inside `circuit {{ ... }}` (FIP-114 Level 2)")
            }
            Stmt::Defer { .. } => {
                bail!("`defer` is forbidden inside `circuit {{ ... }}` (FIP-117)")
            }
            Stmt::If { .. } => {
                bail!("runtime `if` branches are forbidden inside `circuit {{ ... }}`; use `require_if(flag, ...)`")
            }
            Stmt::Emit { .. } => {
                bail!("`emit` is forbidden inside `circuit {{ ... }}` (emit events in public settlement)")
            }
            Stmt::Return(_) | Stmt::Revert { .. } | Stmt::RevertCustom { .. } => {
                bail!("`return`/`revert` are forbidden inside `circuit {{ ... }}`; use `require(...)`")
            }
            Stmt::CircuitBlock(_) => {
                bail!("nested `circuit {{ ... }}` blocks are forbidden")
            }
            other => out.push(other.clone()),
        }
    }
    Ok(())
}

fn rename_stmt(stmt: &Stmt, renames: &HashMap<String, String>) -> Stmt {
    if renames.is_empty() {
        return stmt.clone();
    }
    match stmt {
        Stmt::VarDecl {
            ty,
            name,
            init,
            is_storage_ref,
        } => Stmt::VarDecl {
            ty: ty.clone(),
            name: name.clone(),
            init: init.as_ref().map(|e| rename_expr(e, renames)),
            is_storage_ref: *is_storage_ref,
        },
        Stmt::Assign { target, op, value } => Stmt::Assign {
            target: match target {
                LValue::Var(n) => LValue::Var(renames.get(n).cloned().unwrap_or_else(|| n.clone())),
                other => other.clone(),
            },
            op: *op,
            value: rename_expr(value, renames),
        },
        Stmt::Require { cond, reason } => Stmt::Require {
            cond: rename_expr(cond, renames),
            reason: reason.clone(),
        },
        Stmt::ExprStmt(e) => Stmt::ExprStmt(rename_expr(e, renames)),
        Stmt::For {
            var,
            start,
            end,
            body,
        } => {
            let mut inner = renames.clone();
            inner.remove(var);
            let mut new_body = Vec::with_capacity(body.len());
            for s in body {
                if let Stmt::VarDecl {
                    ty,
                    name,
                    init,
                    is_storage_ref,
                } = s
                {
                    new_body.push(Stmt::VarDecl {
                        ty: ty.clone(),
                        name: name.clone(),
                        init: init.as_ref().map(|e| rename_expr(e, &inner)),
                        is_storage_ref: *is_storage_ref,
                    });
                    inner.remove(name);
                } else {
                    new_body.push(rename_stmt(s, &inner));
                }
            }
            Stmt::For {
                var: var.clone(),
                start: *start,
                end: *end,
                body: new_body,
            }
        }
        Stmt::GeneralFor {
            init,
            cond,
            post,
            body,
        } => {
            let mut inner = renames.clone();
            let new_init = init.as_ref().map(|i| {
                let s = rename_stmt(i, &inner);
                if let Stmt::VarDecl { name, .. } = i.as_ref() {
                    inner.remove(name);
                }
                Box::new(s)
            });
            let new_cond = cond.as_ref().map(|c| rename_expr(c, &inner));
            let new_post = post.as_ref().map(|p| Box::new(rename_stmt(p, &inner)));
            let mut new_body = Vec::with_capacity(body.len());
            for s in body {
                if let Stmt::VarDecl {
                    ty,
                    name,
                    init,
                    is_storage_ref,
                } = s
                {
                    new_body.push(Stmt::VarDecl {
                        ty: ty.clone(),
                        name: name.clone(),
                        init: init.as_ref().map(|e| rename_expr(e, &inner)),
                        is_storage_ref: *is_storage_ref,
                    });
                    inner.remove(name);
                } else {
                    new_body.push(rename_stmt(s, &inner));
                }
            }
            Stmt::GeneralFor {
                init: new_init,
                cond: new_cond,
                post: new_post,
                body: new_body,
            }
        }
        other => other.clone(),
    }
}

fn rename_expr(expr: &Expr, renames: &HashMap<String, String>) -> Expr {
    match expr {
        Expr::Ident(s) => Expr::Ident(renames.get(s).cloned().unwrap_or_else(|| s.clone())),
        Expr::Member { object, field } => Expr::Member {
            object: Box::new(rename_expr(object, renames)),
            field: field.clone(),
        },
        Expr::Index { target, index } => Expr::Index {
            target: Box::new(rename_expr(target, renames)),
            index: Box::new(rename_expr(index, renames)),
        },
        Expr::Call { callee, args } => Expr::Call {
            callee: callee.clone(),
            args: args.iter().map(|a| rename_expr(a, renames)).collect(),
        },
        Expr::Unary { op, expr } => Expr::Unary {
            op: *op,
            expr: Box::new(rename_expr(expr, renames)),
        },
        Expr::Binary { op, lhs, rhs } => Expr::Binary {
            op: *op,
            lhs: Box::new(rename_expr(lhs, renames)),
            rhs: Box::new(rename_expr(rhs, renames)),
        },
        other => other.clone(),
    }
}

fn subst_stmt(stmt: &Stmt, var: &str, val: u32) -> Stmt {
    match stmt {
        Stmt::VarDecl {
            ty,
            name,
            init,
            is_storage_ref,
        } => Stmt::VarDecl {
            ty: ty.clone(),
            name: name.clone(),
            init: init.as_ref().map(|e| subst_expr(e, var, val)),
            is_storage_ref: *is_storage_ref,
        },
        Stmt::Assign { target, op, value } => Stmt::Assign {
            target: target.clone(),
            op: *op,
            value: subst_expr(value, var, val),
        },
        Stmt::Require { cond, reason } => Stmt::Require {
            cond: subst_expr(cond, var, val),
            reason: reason.clone(),
        },
        Stmt::ExprStmt(e) => Stmt::ExprStmt(subst_expr(e, var, val)),
        Stmt::For {
            var: inner,
            start,
            end,
            body,
        } => {
            if inner == var {
                stmt.clone()
            } else {
                Stmt::For {
                    var: inner.clone(),
                    start: *start,
                    end: *end,
                    body: body.iter().map(|s| subst_stmt(s, var, val)).collect(),
                }
            }
        }
        Stmt::GeneralFor {
            init,
            cond,
            post,
            body,
        } => {
            let shadows = matches!(
                init.as_deref(),
                Some(Stmt::VarDecl { name, .. }) if name == var
            );
            if shadows {
                stmt.clone()
            } else {
                Stmt::GeneralFor {
                    init: init.as_ref().map(|i| Box::new(subst_stmt(i, var, val))),
                    cond: cond.as_ref().map(|c| subst_expr(c, var, val)),
                    post: post.as_ref().map(|p| Box::new(subst_stmt(p, var, val))),
                    body: body.iter().map(|s| subst_stmt(s, var, val)).collect(),
                }
            }
        }
        other => other.clone(),
    }
}

fn subst_expr(expr: &Expr, var: &str, val: u32) -> Expr {
    match expr {
        Expr::Ident(s) if s == var => Expr::IntLit(val.to_string()),
        Expr::Member { object, field } => Expr::Member {
            object: Box::new(subst_expr(object, var, val)),
            field: field.clone(),
        },
        Expr::Index { target, index } => Expr::Index {
            target: Box::new(subst_expr(target, var, val)),
            index: Box::new(subst_expr(index, var, val)),
        },
        Expr::Call { callee, args } => Expr::Call {
            callee: callee.clone(),
            args: args.iter().map(|a| subst_expr(a, var, val)).collect(),
        },
        Expr::Unary { op, expr } => Expr::Unary {
            op: *op,
            expr: Box::new(subst_expr(expr, var, val)),
        },
        Expr::Binary { op, lhs, rhs } => Expr::Binary {
            op: *op,
            lhs: Box::new(subst_expr(lhs, var, val)),
            rhs: Box::new(subst_expr(rhs, var, val)),
        },
        other => other.clone(),
    }
}

fn collect_expr_refs(expr: &Expr, out: &mut Vec<String>) {
    match expr {
        Expr::Ident(s) => out.push(s.clone()),
        Expr::Member { object, .. } => collect_expr_refs(object, out),
        Expr::Index { target, index } => {
            collect_expr_refs(target, out);
            collect_expr_refs(index, out);
        }
        Expr::Call { args, .. } => {
            for a in args {
                collect_expr_refs(a, out);
            }
        }
        Expr::Unary { expr, .. } => collect_expr_refs(expr, out),
        Expr::Binary { lhs, rhs, .. } => {
            collect_expr_refs(lhs, out);
            collect_expr_refs(rhs, out);
        }
        _ => {}
    }
}

struct CircuitLowering<'a> {
    state_names: &'a HashSet<&'a str>,
    pub_param_types: HashMap<String, Type>,
    priv_param_types: HashMap<String, Type>,
    /// Public block allocations (deduplicated by `PublicBinding`).
    pub_bindings: Vec<PublicBinding>,
    /// Private witness bindings.
    priv_bindings: Vec<PrivateBinding>,
    /// Maps variable name -> `DigestSrc` (for bytes32/digest vars & params).
    digest_env: HashMap<String, DigestSrc>,
    /// Maps variable name -> `V[0..8]` index (for uint128 vars & bound public uint128s).
    val_env: HashMap<String, u8>,
    /// Active boolean flag parameter name (if any).
    active_bool_name: Option<String>,
    /// Merkle path parameter name -> `path_idx`.
    merkle_env: HashMap<String, u8>,
    /// Tracks consumed `private merkle20` parameters to forbid unconstrained reuse (`[AUDIT-CRIT-03]`).
    used_merkle: HashSet<String>,
    /// Tracks immutable `InitReg` private input parameter names (cannot be reassigned!).
    immutable_params: HashSet<String>,
    /// Which registers `R[0..8]` are currently occupied by which variable name.
    reg_owner: [Option<String>; 8],
    /// Next witness digest index.
    next_witness_digest: u16,
    /// Next `V[0..8]` index.
    next_val_idx: u8,
    /// Next merkle path index.
    next_merkle_idx: u8,
    /// Emitted ops.
    ops: Vec<Fip114Op>,
    /// Statement liveness (`var -> last statement index where referenced`).
    last_use: HashMap<String, usize>,
}

impl<'a> CircuitLowering<'a> {
    fn intern_public(&mut self, binding: PublicBinding) -> Result<u8> {
        if let Some(pos) = self.pub_bindings.iter().position(|b| b == &binding) {
            return Ok(pos as u8);
        }
        ensure!(
            self.pub_bindings.len() < MAX_L2_PUBLIC_BLOCKS,
            "circuit exceeds MAX_L2_PUBLIC_BLOCKS ({MAX_L2_PUBLIC_BLOCKS})"
        );
        let idx = self.pub_bindings.len() as u8;
        self.pub_bindings.push(binding);
        Ok(idx)
    }

    fn alloc_reg(&mut self, name: &str, cur_stmt: usize) -> Result<u8> {
        // First reclaim any register whose owner's last_use < cur_stmt, AND evict its digest_env
        // entry so dead names can NEVER alias the newly allocated variable (`[AUDIT-H01]`)!
        for slot in &mut self.reg_owner {
            if let Some(ref owner) = slot {
                let lu = self.last_use.get(owner).copied().unwrap_or(0);
                if lu < cur_stmt {
                    self.digest_env.remove(owner);
                    *slot = None;
                }
            }
        }
        for (i, slot) in self.reg_owner.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(name.to_string());
                return Ok(i as u8);
            }
        }
        bail!(
            "circuit exceeded 8 live simultaneous digest registers while allocating `{name}` \
             (reduce overlapping live temporaries)"
        )
    }

    fn alloc_val_for_public(&mut self, param_name: &str) -> Result<u8> {
        if let Some(&v) = self.val_env.get(param_name) {
            return Ok(v);
        }
        let ty = self
            .pub_param_types
            .get(param_name)
            .cloned()
            .ok_or_else(|| anyhow!("unknown public numeric parameter `{param_name}`"))?;
        let pb = match ty {
            Type::Uint(128) => PublicBinding::Uint128Limbs {
                param_name: param_name.to_string(),
            },
            Type::Uint(8 | 16 | 32 | 64) | Type::Bool => PublicBinding::ScalarU64Limbs {
                param_name: param_name.to_string(),
            },
            other => bail!(
                "public parameter `{param_name}` of type {:?} cannot be used in uint128 circuit arithmetic",
                other
            ),
        };
        let pub_idx = self.intern_public(pb)?;
        ensure!(
            (self.next_val_idx as usize) < 8,
            "circuit exceeded 8 uint128 registers (V0..V7)"
        );
        let v_idx = self.next_val_idx;
        self.next_val_idx += 1;
        // Constrain V[v_idx] == pub[pub_idx] directly on-trace!
        self.ops.push(Fip114Op::Move {
            src: DigestSrc::Val(v_idx),
            out_reg: None,
            bind_pub: Some(pub_idx),
            bind_pub_if_active: None,
        });
        self.val_env.insert(param_name.to_string(), v_idx);
        self.priv_bindings.push(PrivateBinding::Uint128Val {
            name: format!("__pub_{param_name}"),
            val_idx: v_idx,
        });
        Ok(v_idx)
    }

    fn resolve_digest_expr(&mut self, expr: &Expr) -> Result<DigestSrc> {
        match expr {
            Expr::IntLit(s) => {
                let v = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                    u32::from_str_radix(h, 16)?
                } else {
                    s.parse::<u32>()?
                };
                ensure!(
                    v < KOALABEAR_MODULUS,
                    "circuit literal {v:#x} >= KOALABEAR_MODULUS"
                );
                Ok(DigestSrc::Const(v))
            }
            Expr::Member { object, field } => {
                if let Expr::Ident(obj) = object.as_ref() {
                    if (obj == "this" && field == "address")
                        || (obj == "circuit" && field == "contractAddress")
                    {
                        let idx = self.intern_public(PublicBinding::ContractAddress)?;
                        return Ok(DigestSrc::Pub(idx));
                    }
                    if obj == "msg" && (field == "sender" || field == "callerTag") {
                        bail!("`msg.{field}` is strictly forbidden inside `circuit {{ ... }}` (hides wallet addresses)");
                    }
                }
                bail!("unsupported member expression in `circuit {{ ... }}`")
            }
            Expr::Call { callee, args } if callee == "poseidon2Bytes" => {
                ensure!(args.len() == 1, "poseidon2Bytes() expects 1 public parameter");
                let Expr::Ident(name) = &args[0] else {
                    bail!("poseidon2Bytes() argument must be a public parameter identifier");
                };
                let ty = self
                    .pub_param_types
                    .get(name)
                    .ok_or_else(|| anyhow!("poseidon2Bytes(`{name}`) requires a public parameter"))?;
                ensure!(
                    matches!(ty, Type::Bytes32 | Type::Tag32 | Type::Uint(256)),
                    "poseidon2Bytes(`{name}`) requires bytes32/tag32/uint256 parameter"
                );
                let idx = self.intern_public(PublicBinding::HashedBytes32 {
                    param_name: name.clone(),
                })?;
                Ok(DigestSrc::Pub(idx))
            }
            Expr::Call { callee, args } if callee == "bytes32" => {
                ensure!(args.len() == 1, "bytes32() expects 1 argument");
                self.resolve_digest_expr(&args[0])
            }
            Expr::Ident(name) => {
                if self.state_names.contains(name.as_str()) {
                    bail!("contract state variable `{name}` cannot be read inside `circuit {{ ... }}` (FIP-114 Level 2)");
                }
                if let Some(&src) = self.digest_env.get(name) {
                    return Ok(src);
                }
                if let Some(&v_idx) = self.val_env.get(name) {
                    return Ok(DigestSrc::Val(v_idx));
                }
                if let Some(ty) = self.pub_param_types.get(name).cloned() {
                    let pb = match ty {
                        Type::Bytes32 => PublicBinding::CanonicalDigest {
                            param_name: name.clone(),
                        },
                        Type::Tag32 | Type::Uint(256) => PublicBinding::HashedBytes32 {
                            param_name: name.clone(),
                        },
                        Type::Uint(128) => PublicBinding::Uint128Limbs {
                            param_name: name.clone(),
                        },
                        Type::Uint(8 | 16 | 32 | 64) | Type::Bool => PublicBinding::ScalarU64Limbs {
                            param_name: name.clone(),
                        },
                        other => bail!(
                            "public parameter `{name}` of type {:?} is unsupported inside `circuit {{ ... }}`",
                            other
                        ),
                    };
                    let idx = self.intern_public(pb)?;
                    return Ok(DigestSrc::Pub(idx));
                }
                bail!("unknown identifier `{name}` inside `circuit {{ ... }}`")
            }
            _ => bail!("unsupported digest operand expression inside `circuit {{ ... }}`: {expr:?}"),
        }
    }

    /// Pure side-effect-free collection of linear integer terms before allocating any public vals (`[AUDIT-CRIT-02]`).
    fn collect_u128_linear_terms(
        &self,
        expr: &Expr,
        sign: i8,
        terms: &mut Vec<(String, i8)>,
        const_limb0: &mut i8,
    ) -> Result<bool> {
        match expr {
            Expr::Ident(name) => {
                if self.val_env.contains_key(name) {
                    terms.push((name.clone(), sign));
                    return Ok(true);
                }
                if let Some(ty) = self.pub_param_types.get(name) {
                    if matches!(ty, Type::Uint(8 | 16 | 32 | 64 | 128) | Type::Bool) {
                        terms.push((name.clone(), sign));
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            Expr::IntLit(s) if s == "0" => Ok(true),
            Expr::IntLit(s) if s == "1" => {
                let next = *const_limb0 as i16 + sign as i16;
                ensure!(
                    (-1..=1).contains(&next),
                    "constant term out of -1..=1 in uint128 equation"
                );
                *const_limb0 = next as i8;
                Ok(true)
            }
            Expr::Binary {
                op: BinaryOp::Add,
                lhs,
                rhs,
            } => Ok(
                self.collect_u128_linear_terms(lhs, sign, terms, const_limb0)?
                    && self.collect_u128_linear_terms(rhs, sign, terms, const_limb0)?,
            ),
            Expr::Binary {
                op: BinaryOp::Sub,
                lhs,
                rhs,
            } => Ok(
                self.collect_u128_linear_terms(lhs, sign, terms, const_limb0)?
                    && self.collect_u128_linear_terms(rhs, -sign, terms, const_limb0)?,
            ),
            _ => Ok(false),
        }
    }

    fn emit_u128_linear_eq(&mut self, lhs: &Expr, rhs: &Expr) -> Result<bool> {
        let mut terms: Vec<(String, i8)> = Vec::new();
        let mut const_limb0 = 0i8;
        if !(self.collect_u128_linear_terms(lhs, 1, &mut terms, &mut const_limb0)?
            && self.collect_u128_linear_terms(rhs, -1, &mut terms, &mut const_limb0)?)
        {
            return Ok(false);
        }
        let mut coeffs = [0i8; 8];
        for (name, sign) in terms {
            let v = if let Some(&existing) = self.val_env.get(&name) {
                existing
            } else {
                self.alloc_val_for_public(&name)?
            };
            let next = coeffs[v as usize] as i16 + sign as i16;
            ensure!(
                (-1..=1).contains(&next),
                "variable `{name}` appears multiple times with same sign in uint128 equation"
            );
            coeffs[v as usize] = next as i8;
        }
        self.ops.push(Fip114Op::U128LinearEq {
            coeffs,
            const_limb0,
        });
        Ok(true)
    }

    fn expr_uses_val(&self, expr: &Expr) -> bool {
        match expr {
            Expr::Ident(n) => {
                self.val_env.contains_key(n)
                    || self
                        .pub_param_types
                        .get(n)
                        .is_some_and(|t| matches!(t, Type::Uint(8 | 16 | 32 | 64 | 128) | Type::Bool))
            }
            Expr::Binary {
                op: BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul,
                lhs,
                rhs,
            } => self.expr_uses_val(lhs) || self.expr_uses_val(rhs),
            _ => false,
        }
    }

    fn is_numeric_digest_src(&self, src: DigestSrc) -> bool {
        match src {
            DigestSrc::Val(_) => true,
            DigestSrc::Pub(idx) => matches!(
                self.pub_bindings.get(idx as usize),
                Some(PublicBinding::Uint128Limbs { .. } | PublicBinding::ScalarU64Limbs { .. })
            ),
            _ => false,
        }
    }

    fn emit_circuit_stmt(&mut self, stmt: &Stmt, stmt_idx: usize) -> Result<()> {
        match stmt {
            Stmt::VarDecl { ty, name, init, .. } => {
                ensure!(
                    matches!(ty, Type::Bytes32),
                    "circuit local `{name}` must have type `bytes32` (found {:?})",
                    ty
                );
                // `[AUDIT-H01]`: reject variable shadowing of parameters or existing locals!
                ensure!(
                    !self.pub_param_types.contains_key(name)
                        && !self.priv_param_types.contains_key(name)
                        && !self.digest_env.contains_key(name)
                        && !self.val_env.contains_key(name)
                        && !self.merkle_env.contains_key(name)
                        && self.active_bool_name.as_deref() != Some(name.as_str()),
                    "circuit local `{name}` shadows an existing parameter or local variable"
                );
                let init_expr = init
                    .as_ref()
                    .ok_or_else(|| anyhow!("circuit local `{name}` must be initialized"))?;
                let reg = self.alloc_reg(name, stmt_idx)?;
                self.emit_digest_assign(init_expr, Some(reg), None, None)?;
                self.digest_env.insert(name.clone(), DigestSrc::Reg(reg));
                Ok(())
            }
            Stmt::Assign { target, op, value } => {
                ensure!(
                    *op == AssignOp::Assign,
                    "compound assignment `{op:?}` unsupported inside `circuit {{ ... }}`"
                );
                let LValue::Var(name) = target else {
                    bail!("indexed assignment is forbidden inside `circuit {{ ... }}`");
                };
                ensure!(
                    !self.immutable_params.contains(name),
                    "cannot reassign private input parameter `{name}` inside `circuit {{ ... }}`"
                );
                if let Some(&DigestSrc::Reg(reg)) = self.digest_env.get(name) {
                    self.emit_digest_assign(value, Some(reg), None, None)?;
                    Ok(())
                } else {
                    bail!("cannot reassign non-register `{name}` inside `circuit {{ ... }}`")
                }
            }
            Stmt::Require { cond, .. } => self.emit_require_expr(cond, false),
            Stmt::ExprStmt(Expr::Call { callee, args }) => match callee.as_str() {
                "require_if" => {
                    ensure!(
                        args.len() == 2,
                        "require_if(flag, a == b) expects 2 arguments"
                    );
                    let Expr::Ident(flag) = &args[0] else {
                        bail!("require_if first argument must be the `private bool` active flag");
                    };
                    ensure!(
                        self.active_bool_name.as_deref() == Some(flag.as_str()),
                        "require_if flag `{flag}` is not the declared `private bool` parameter"
                    );
                    self.emit_require_expr(&args[1], true)
                }
                "require_zero_if_inactive" => {
                    ensure!(
                        args.len() == 2,
                        "require_zero_if_inactive(flag, val) expects 2 arguments"
                    );
                    let Expr::Ident(flag) = &args[0] else {
                        bail!("require_zero_if_inactive first argument must be `private bool` flag");
                    };
                    ensure!(
                        self.active_bool_name.as_deref() == Some(flag.as_str()),
                        "require_zero_if_inactive flag `{flag}` is not the declared `private bool` parameter"
                    );
                    let Expr::Ident(vname) = &args[1] else {
                        bail!("require_zero_if_inactive second argument must be a `private uint128` param");
                    };
                    let &v_idx = self.val_env.get(vname).ok_or_else(|| {
                        anyhow!("`{vname}` is not a uint128 witness register")
                    })?;
                    self.ops.push(Fip114Op::ZeroValIfInactive { val_idx: v_idx });
                    Ok(())
                }
                "bind" => {
                    ensure!(args.len() == 1, "bind(param) expects 1 public parameter");
                    // `ZK-011`: allow `bind(pub_u128)` even after an earlier `require(...)`
                    // promoted `param` into `val_env`!
                    if let Expr::Ident(name) = &args[0] {
                        if let Some(ty) = self.pub_param_types.get(name).cloned() {
                            let pb = match ty {
                                Type::Bytes32 => PublicBinding::CanonicalDigest {
                                    param_name: name.clone(),
                                },
                                Type::Tag32 | Type::Uint(256) | Type::ContractRef(_) => {
                                    PublicBinding::HashedBytes32 {
                                        param_name: name.clone(),
                                    }
                                }
                                Type::Uint(128) => PublicBinding::Uint128Limbs {
                                    param_name: name.clone(),
                                },
                                Type::Uint(8..=64) | Type::Bool => PublicBinding::ScalarU64Limbs {
                                    param_name: name.clone(),
                                },
                                other => bail!(
                                    "bind(`{name}`) unsupported for public parameter type {:?}",
                                    other
                                ),
                            };
                            let idx = self.intern_public(pb)?;
                            self.ops.push(Fip114Op::Move {
                                src: DigestSrc::Pub(idx),
                                out_reg: None,
                                bind_pub: None,
                                bind_pub_if_active: None,
                            });
                            return Ok(());
                        }
                    }
                    let src = self.resolve_digest_expr(&args[0])?;
                    ensure!(
                        matches!(src, DigestSrc::Pub(_)),
                        "bind() argument must be a public parameter or `this.address`"
                    );
                    self.ops.push(Fip114Op::Move {
                        src,
                        out_reg: None,
                        bind_pub: None,
                        bind_pub_if_active: None,
                    });
                    Ok(())
                }
                other => bail!("unsupported call `{other}(...)` inside `circuit {{ ... }}`"),
            },
            other => bail!("unsupported statement inside `circuit {{ ... }}`: {other:?}"),
        }
    }

    fn emit_digest_assign(
        &mut self,
        expr: &Expr,
        out_reg: Option<u8>,
        bind_pub: Option<u8>,
        bind_pub_if_active: Option<u8>,
    ) -> Result<()> {
        match expr {
            Expr::Call { callee, args } => match callee.as_str() {
                "poseidon2" | "crypto.poseidon2" => {
                    ensure!(
                        args.len() >= 2,
                        "poseidon2(dom, arg1, ...) in circuit expects domain + at least 1 input"
                    );
                    let dom = resolve_domain_const(&args[0])?;
                    let mut inputs = Vec::with_capacity(args.len() - 1);
                    for a in &args[1..] {
                        // `ZK-011`: reject integer literals >= 2^26 in poseidon2 data lanes,
                        // which would hash raw lane 0 instead of canonical 26-bit `limbs5_pad8`.
                        let src = self.resolve_digest_expr(a)?;
                        if let DigestSrc::Const(c) = src {
                            ensure!(
                                c < (1u32 << 26),
                                "ZK-011: integer literal {c} >= 2^26 in poseidon2() data input diverges from canonical limbs5_pad8 encoding; pass it as a public uint128 parameter or canonical bytes32"
                            );
                        }
                        inputs.push(src);
                    }
                    self.ops.push(Fip114Op::Poseidon2Sponge {
                        dom,
                        inputs,
                        out_reg,
                        bind_pub,
                        bind_pub_if_active,
                    });
                    Ok(())
                }
                "poseidon2Compress" | "crypto.poseidon2Compress" => {
                    ensure!(args.len() == 2, "poseidon2Compress(left, right) expects 2 arguments");
                    ensure!(
                        bind_pub_if_active.is_none(),
                        "poseidon2Compress does not take active-gated bind_pub"
                    );
                    let left = self.resolve_digest_expr(&args[0])?;
                    let right = self.resolve_digest_expr(&args[1])?;
                    self.ops.push(Fip114Op::Poseidon2Compress {
                        left,
                        right,
                        out_reg,
                        bind_pub,
                    });
                    Ok(())
                }
                "merkleRoot" | "merkleRoot20" => {
                    ensure!(args.len() == 2, "merkleRoot(leaf, path) expects 2 arguments");
                    let leaf = self.resolve_digest_expr(&args[0])?;
                    let Expr::Ident(pname) = &args[1] else {
                        bail!("merkleRoot second argument must be a `private merkle20` parameter");
                    };
                    let &path_idx = self
                        .merkle_env
                        .get(pname)
                        .ok_or_else(|| anyhow!("`{pname}` is not a declared `private merkle20` parameter"))?;
                    // `[AUDIT-CRIT-03]`: reject reusing a `merkle20` param across multiple `merkleRoot()` calls.
                    ensure!(
                        self.used_merkle.insert(pname.clone()),
                        "private merkle20 `{pname}` cannot be reused across multiple merkleRoot() calls (AIR proves each MerklePath independently)"
                    );
                    self.ops.push(Fip114Op::MerklePath {
                        leaf,
                        path_idx,
                        depth: KOALA_TREE_DEPTH as u8,
                        out_reg,
                        bind_pub,
                        bind_pub_if_active,
                    });
                    Ok(())
                }
                "poseidon2Bytes" | "bytes32" => {
                    let src = self.resolve_digest_expr(expr)?;
                    self.ops.push(Fip114Op::Move {
                        src,
                        out_reg,
                        bind_pub,
                        bind_pub_if_active,
                    });
                    Ok(())
                }
                other => bail!("unsupported circuit expression call `{other}(...)`"),
            },
            Expr::Binary {
                op: op @ (BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul),
                lhs,
                rhs,
            } => {
                ensure!(
                    bind_pub_if_active.is_none(),
                    "FieldAlu does not support active-gated bind_pub directly"
                );
                let l = self.resolve_digest_expr(lhs)?;
                let r = self.resolve_digest_expr(rhs)?;
                // `[AUDIT-CRIT-02]`: FieldAlu is carry-less mod-p vector arithmetic; reject integer operands!
                ensure!(
                    !self.is_numeric_digest_src(l) && !self.is_numeric_digest_src(r),
                    "FieldAlu (+, -, *) operates strictly on bytes32 field digests, not uint128/uint64 integers (use exact require(a + b == c + d) for integer arithmetic)"
                );
                let alu = match op {
                    BinaryOp::Add => FieldAluOp::Add,
                    BinaryOp::Sub => FieldAluOp::Sub,
                    BinaryOp::Mul => FieldAluOp::Mul,
                    _ => unreachable!(),
                };
                self.ops.push(Fip114Op::FieldAlu {
                    op: alu,
                    lhs: l,
                    rhs: r,
                    out_reg,
                    bind_pub,
                });
                Ok(())
            }
            _ => {
                let src = self.resolve_digest_expr(expr)?;
                self.ops.push(Fip114Op::Move {
                    src,
                    out_reg,
                    bind_pub,
                    bind_pub_if_active,
                });
                Ok(())
            }
        }
    }

    fn emit_require_expr(&mut self, cond: &Expr, only_if_active: bool) -> Result<()> {
        match cond {
            Expr::Binary {
                op: BinaryOp::Eq,
                lhs,
                rhs,
            } => {
                if self.expr_uses_val(lhs) || self.expr_uses_val(rhs) {
                    // `[AUDIT-CRIT-02]`: NEVER silently fall back from uint128/uint64 arithmetic to carry-less FieldAlu!
                    ensure!(
                        !only_if_active,
                        "require_if does not support uint128 linear equations; gate inputs with require_zero_if_inactive()"
                    );
                    ensure!(
                        self.emit_u128_linear_eq(lhs, rhs)?,
                        "unsupported uint128/uint64 arithmetic expression inside circuit `require(...)` (only exact linear sums/differences with coefficients in -1..=1 are supported)"
                    );
                    return Ok(());
                }
                // Check if lhs or rhs is a compound call/alu and the other is a public param -> fold directly!
                if matches!(lhs.as_ref(), Expr::Call { .. } | Expr::Binary { .. }) {
                    if let Ok(DigestSrc::Pub(pb)) = self.resolve_digest_expr(rhs) {
                        return if only_if_active {
                            self.emit_digest_assign(lhs, None, None, Some(pb))
                        } else {
                            self.emit_digest_assign(lhs, None, Some(pb), None)
                        };
                    }
                }
                if matches!(rhs.as_ref(), Expr::Call { .. } | Expr::Binary { .. }) {
                    if let Ok(DigestSrc::Pub(pb)) = self.resolve_digest_expr(lhs) {
                        return if only_if_active {
                            self.emit_digest_assign(rhs, None, None, Some(pb))
                        } else {
                            self.emit_digest_assign(rhs, None, Some(pb), None)
                        };
                    }
                }
                let l = self.resolve_digest_expr(lhs)?;
                let r = self.resolve_digest_expr(rhs)?;
                self.ops.push(Fip114Op::AssertEq {
                    lhs: l,
                    rhs: r,
                    only_if_active,
                });
                Ok(())
            }
            Expr::Binary {
                op: BinaryOp::Ne,
                lhs,
                rhs,
            } => {
                ensure!(
                    !only_if_active,
                    "require_if does not support `!=`; use unconditional `require(a != b)`"
                );
                let l = self.resolve_digest_expr(lhs)?;
                let r = self.resolve_digest_expr(rhs)?;
                // `ZK-009`: `DigestSrc::Const(c)` encodes `[c, 0, ...]` in lane 0 whereas `Val` /
                // `Uint128Limbs` / `ScalarU64Limbs` encode 5 × 26-bit limbs (`lane[0] < 2^26`).
                // Comparing `Val != Const(c)` for `c >= 2^26` would be a silent tautology!
                let l_num = self.is_numeric_digest_src(l);
                let r_num = self.is_numeric_digest_src(r);
                if l_num {
                    if let DigestSrc::Const(c) = r {
                        ensure!(
                            c < (1u32 << 26),
                            "ZK-009: circuit `require(int != {c})` with literal >= 2^26 cannot use single-lane Const (would be a tautology against 26-bit limbs5); pass the constant as a public uint128 parameter"
                        );
                    }
                }
                if r_num {
                    if let DigestSrc::Const(c) = l {
                        ensure!(
                            c < (1u32 << 26),
                            "ZK-009: circuit `require({c} != int)` with literal >= 2^26 cannot use single-lane Const (would be a tautology against 26-bit limbs5); pass the constant as a public uint128 parameter"
                        );
                    }
                }
                self.ops.push(Fip114Op::AssertNeq { lhs: l, rhs: r });
                Ok(())
            }
            _ => bail!(
                "circuit `require(...)` supports `==` (digests or uint128 linear sums) and `!=` (digests); found {cond:?}"
            ),
        }
    }
}

/// Computes the canonical, cosmetic-contract-name-independent circuit identifier (`FRC-002`):
/// - If `contract` implements an interface declaring `f`'s exact public ABI signature (e.g.
///   `IFRC34::shieldedTransfer`), returns `<InterfaceName>::<fnName>` so every conforming token
///   contract produces the identical `verifier_id` regardless of concrete contract name.
/// - Otherwise returns `fip114::<canonical_signature>` (independent of concrete contract name).
fn canonical_circuit_program_name(
    unit: Option<&SourceUnit>,
    contract: &ContractDecl,
    f: &FunctionDecl,
    sig: &str,
) -> String {
    if let Some(u) = unit {
        let mut ifaces = crate::abi::collect_supported_interfaces(u, contract);
        ifaces.sort_by(|a, b| a.name.cmp(&b.name));
        for iface in ifaces {
            for ifn in &iface.functions {
                let ipubs = public_abi_params(ifn);
                let itys: Vec<Type> = ipubs.iter().map(|p| p.ty.clone()).collect();
                if canonical_signature(&ifn.name, &itys) == sig {
                    return format!("{}::{}", iface.name, f.sig.name);
                }
            }
        }
    }
    let fallback = format!("fip114::{sig}");
    if fallback.len() <= 128 {
        fallback
    } else {
        format!("fip114::{}::{}", f.sig.name, hex::encode(fip4_selector(sig)))
    }
}

fn compile_shielded_function(
    unit: Option<&SourceUnit>,
    contract: &ContractDecl,
    f: &FunctionDecl,
    state_names: &HashSet<&str>,
) -> Result<CompiledForlicaCircuit> {
    let mut circuit_blocks: Vec<&[Stmt]> = Vec::new();
    let body = f.body.as_deref().unwrap_or(&[]);
    collect_top_level_circuit_blocks(body, &mut circuit_blocks, &f.sig.name)?;
    ensure!(
        circuit_blocks.len() == 1,
        "shielded function `{}` in `{}` must contain exactly one top-level `circuit {{ ... }}` block (found {})",
        f.sig.name,
        contract.name,
        circuit_blocks.len()
    );
    let stmts = unroll_circuit_stmts(circuit_blocks[0])?;

    // Compute exact liveness (`last_use`) and reference counts across unrolled statements,
    // including `Stmt::Assign` target variables (`[AUDIT-H01]`).
    let mut last_use: HashMap<String, usize> = HashMap::new();
    let mut ref_counts: HashMap<String, usize> = HashMap::new();
    for (idx, st) in stmts.iter().enumerate() {
        let mut refs = Vec::new();
        match st {
            Stmt::VarDecl { init: Some(e), .. } => collect_expr_refs(e, &mut refs),
            Stmt::Assign { target, value, .. } => {
                if let LValue::Var(n) = target {
                    refs.push(n.clone());
                }
                collect_expr_refs(value, &mut refs);
            }
            Stmt::Require { cond, .. } => collect_expr_refs(cond, &mut refs),
            Stmt::ExprStmt(e) => collect_expr_refs(e, &mut refs),
            _ => {}
        }
        for r in refs {
            last_use.insert(r.clone(), idx);
            *ref_counts.entry(r).or_insert(0) += 1;
        }
    }

    let mut lowering = CircuitLowering {
        state_names,
        pub_param_types: HashMap::new(),
        priv_param_types: HashMap::new(),
        pub_bindings: Vec::new(),
        priv_bindings: Vec::new(),
        digest_env: HashMap::new(),
        val_env: HashMap::new(),
        active_bool_name: None,
        merkle_env: HashMap::new(),
        used_merkle: HashSet::new(),
        immutable_params: HashSet::new(),
        reg_owner: std::array::from_fn(|_| None),
        next_witness_digest: 0,
        next_val_idx: 0,
        next_merkle_idx: 0,
        ops: Vec::new(),
        last_use,
    };

    // Allocate private and public parameters deterministically; forbid duplicates & reserved `__pub_` prefix (`[AUDIT-H01]`).
    let mut seen_param_names = HashSet::<String>::new();
    for p in &f.sig.params {
        ensure!(
            seen_param_names.insert(p.name.clone()),
            "duplicate parameter name `{}` in shielded function `{}`",
            p.name,
            f.sig.name
        );
        if p.is_private {
            ensure!(
                !p.name.starts_with("__pub_"),
                "private parameter `{}` cannot use reserved `__pub_` prefix",
                p.name
            );
            lowering.immutable_params.insert(p.name.clone());
            lowering.priv_param_types.insert(p.name.clone(), p.ty.clone());
            match &p.ty {
                Type::Bytes32 => {
                    let count = ref_counts.get(&p.name).copied().unwrap_or(0);
                    // Multi-use private digests (e.g. `spendSk`) MUST live in a persistent register R[0..8]
                    // so the AIR enforces cross-row equality (`R_next == R_local`). Single-use digests
                    // (tweaks, salts, blindings, slot keys) stream straight from Witness(i)!
                    if count >= 2 {
                        let Some((reg_i, slot)) = lowering
                            .reg_owner
                            .iter_mut()
                            .enumerate()
                            .find(|(_, s)| s.is_none())
                        else {
                            bail!(
                                "multi-use private parameter `{}` in `{}` requires a persistent register (max 8 live)",
                                p.name,
                                f.sig.name
                            );
                        };
                        *slot = Some(p.name.clone());
                        lowering
                            .digest_env
                            .insert(p.name.clone(), DigestSrc::Reg(reg_i as u8));
                        lowering.priv_bindings.push(PrivateBinding::InitReg {
                            name: p.name.clone(),
                            reg_idx: reg_i as u8,
                        });
                        continue;
                    }
                    let idx = lowering.next_witness_digest;
                    lowering.next_witness_digest += 1;
                    lowering
                        .digest_env
                        .insert(p.name.clone(), DigestSrc::Witness(idx));
                    lowering.priv_bindings.push(PrivateBinding::WitnessDigest {
                        name: p.name.clone(),
                        witness_idx: idx,
                    });
                }
                Type::Uint(128) => {
                    ensure!(
                        (lowering.next_val_idx as usize) < 8,
                        "shielded function `{}` exceeds 8 private uint128 witness values",
                        f.sig.name
                    );
                    let v = lowering.next_val_idx;
                    lowering.next_val_idx += 1;
                    lowering.val_env.insert(p.name.clone(), v);
                    lowering.priv_bindings.push(PrivateBinding::Uint128Val {
                        name: p.name.clone(),
                        val_idx: v,
                    });
                }
                Type::Bool => {
                    ensure!(
                        lowering.active_bool_name.is_none(),
                        "shielded function `{}` supports at most 1 `private bool` active flag",
                        f.sig.name
                    );
                    lowering.active_bool_name = Some(p.name.clone());
                    lowering.priv_bindings.push(PrivateBinding::ActiveBool {
                        name: p.name.clone(),
                    });
                }
                Type::MerklePath(20) => {
                    let idx = lowering.next_merkle_idx;
                    lowering.next_merkle_idx += 1;
                    lowering.merkle_env.insert(p.name.clone(), idx);
                    lowering.priv_bindings.push(PrivateBinding::MerklePath20 {
                        name: p.name.clone(),
                        path_idx: idx,
                    });
                }
                other => bail!(
                    "unsupported `private` parameter type {:?} for `{}` in `{}`",
                    other,
                    p.name,
                    f.sig.name
                ),
            }
        } else {
            lowering.pub_param_types.insert(p.name.clone(), p.ty.clone());
        }
    }

    // Lower every statement in the circuit block.
    for (idx, st) in stmts.iter().enumerate() {
        lowering.emit_circuit_stmt(st, idx)?;
    }
    ensure!(
        !lowering.pub_bindings.is_empty(),
        "circuit in `{}` must bind at least one public input",
        f.sig.name
    );

    // `Grok FORLICA-005`: reject unbound non-dynamic public parameters so callers/relayers cannot
    // malleate public inputs that drive on-chain settlement without circuit authorization!
    let bound_names: HashSet<&str> = lowering
        .pub_bindings
        .iter()
        .filter_map(|b| match b {
            PublicBinding::CanonicalDigest { param_name }
            | PublicBinding::HashedBytes32 { param_name }
            | PublicBinding::Uint128Limbs { param_name }
            | PublicBinding::ScalarU64Limbs { param_name } => Some(param_name.as_str()),
            PublicBinding::ContractAddress => None,
        })
        .collect();
    for p in &f.sig.params {
        if p.is_private {
            continue;
        }
        if p.name == "zkProof" || p.ty.is_dynamic() {
            continue;
        }
        if !bound_names.contains(p.name.as_str()) {
            bail!(
                "Grok FORLICA-005: public parameter `{}` of shielded function `{}` is not bound inside `circuit {{ ... }}`; reference `{}` in a constraint or call `bind({});`",
                p.name,
                f.sig.name,
                p.name,
                p.name
            );
        }
    }

    let pub_params = public_abi_params(&f.sig);
    let pub_tys: Vec<Type> = pub_params.iter().map(|p| p.ty.clone()).collect();
    let sig = canonical_signature(&f.sig.name, &pub_tys);
    let sel = fip4_selector(&sig);
    let prog_name = canonical_circuit_program_name(unit, contract, f, &sig);

    // Choose the smallest valid `log_rows` in MIN_L2_LOG_ROWS..=MAX_L2_LOG_ROWS.
    let mut chosen_program: Option<Fip114Program> = None;
    let mut last_err = String::new();
    for lr in MIN_L2_LOG_ROWS..=MAX_L2_LOG_ROWS {
        let candidate = Fip114Program {
            name: prog_name.clone(),
            log_rows: lr as u8,
            num_public_blocks: lowering.pub_bindings.len() as u8,
            num_witness_digests: lowering.next_witness_digest,
            num_merkle_paths: lowering.next_merkle_idx,
            ops: lowering.ops.clone(),
        };
        match candidate.validate() {
            Ok(_) => {
                chosen_program = Some(candidate);
                break;
            }
            Err(e) => {
                last_err = e;
            }
        }
    }
    let program = chosen_program.ok_or_else(|| {
        anyhow!(
            "circuit `{}` failed FIP-114 L2 bounds validation (max 2^{MAX_L2_LOG_ROWS} rows): {last_err}",
            f.sig.name
        )
    })?;

    let compiled = compile_l2_program(&program)
        .map_err(|e| anyhow!("FIP-114 L2 setup_preprocessed failed for `{}`: {e}", f.sig.name))?;

    Ok(CompiledForlicaCircuit {
        function_name: f.sig.name.clone(),
        signature: sig,
        selector: format!("0x{}", hex::encode(sel)),
        verifier_id_hex: hex::encode(compiled.verifier_id),
        descriptor_hex: hex::encode(compiled.descriptor_bytes),
        log_rows: program.log_rows,
        proof_weight: compiled.proof_weight,
        num_public_blocks: program.num_public_blocks,
        public_bindings: lowering.pub_bindings,
        private_bindings: lowering.priv_bindings,
        program,
    })
}
