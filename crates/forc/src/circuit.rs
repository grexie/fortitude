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
    /// Dynamic `bytes` / `string` parameter hashed via `poseidon2-hash(payload)` (`Grok FORLICA-005`).
    HashedDynamic { param_name: String },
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
            Self::HashedDynamic { param_name } => format!("hashed_dyn:{param_name}"),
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
pub(crate) fn contains_circuit_block(stmts: &[Stmt]) -> bool {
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
                let pb = match ty {
                    Type::Bytes32
                    | Type::Address
                    | Type::Tag40
                    | Type::Tag32
                    | Type::Uint(256)
                    | Type::ContractRef(_) => {
                        PublicBinding::HashedBytes32 {
                            param_name: name.clone(),
                        }
                    }
                    Type::Bytes | Type::String => PublicBinding::HashedDynamic {
                        param_name: name.clone(),
                    },
                    other => bail!(
                        "poseidon2Bytes(`{name}`) requires bytes32/tag32/uint256/bytes/string parameter (found {:?})",
                        other
                    ),
                };
                let idx = self.intern_public(pb)?;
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
                        Type::Address | Type::Tag40 | Type::Tag32 | Type::Uint(256) => PublicBinding::HashedBytes32 {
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
                                Type::Address
                                | Type::Tag40
                                | Type::Tag32
                                | Type::Uint(256)
                                | Type::ContractRef(_) => {
                                    PublicBinding::HashedBytes32 {
                                        param_name: name.clone(),
                                    }
                                }
                                Type::Bytes | Type::String => PublicBinding::HashedDynamic {
                                    param_name: name.clone(),
                                },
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

/// Enforces the check-then-effect rule for `shielded` functions:
/// NO state change, event emission, deferred scheduling, external state-mutating call,
/// inline assembly, parameter mutation, or early `return` may occur before the unique
/// top-level `circuit { ... }` block (including inside expanded modifier prologues).
/// Pure/view checks (`require`, `revert`, state reads, `noteset` view methods, `view`/`pure`
/// internal or external helpers) ARE permitted before `circuit { ... }`.
fn check_before_circuit_purity(
    unit: Option<&SourceUnit>,
    contract: &ContractDecl,
    f: &FunctionDecl,
    body: &[Stmt],
) -> Result<()> {
    struct PurityCtx<'a> {
        fn_name: &'a str,
        unit: Option<&'a SourceUnit>,
        contract: &'a ContractDecl,
        state_vars: HashMap<&'a str, &'a StateVarDecl>,
        fn_muts: HashMap<&'a str, Mutability>,
        fn_transitively_has_assembly: HashSet<&'a str>,
        fn_mutated_params: HashMap<&'a str, HashSet<usize>>,
        param_names: HashSet<String>,
        param_aliases: HashMap<String, HashSet<String>>,
        local_vars: HashSet<String>,
        storage_ref_locals: HashSet<String>,
        type_names: HashSet<String>,
    }

    impl<'a> PurityCtx<'a> {
        fn is_type_or_pure_builtin(callee: &str) -> bool {
            if matches!(
                callee,
                "bool"
                    | "tag32"
                    | "address"
                    | "bytes4"
                    | "bytes32"
                    | "timer"
                    | "string"
                    | "bytes"
                    | "payable"
                    | "sha3"
                    | "keccak256"
                    | "sha256"
                    | "ripemd160"
                    | "gasleft"
                    | "blockhash"
                    | "addmod"
                    | "mulmod"
                    | "ecrecover"
                    | "abi.encode"
                    | "abi.encodePacked"
                    | "abi.encodeWithSelector"
                    | "abi.encodeWithSignature"
                    | "abi.encodeCall"
                    | "abi.decode"
                    | "bytes.concat"
                    | "string.concat"
                    | "crypto.sha3"
                    | "crypto.poseidon2"
                    | "crypto.poseidon2Compress"
                    | "crypto.verifyMlDsa65"
                    | "crypto.verifySlhDsa"
                    | "crypto.verifyStark"
                    | "custody.balances"
                    | "custody.balanceOf"
                    | "custody.feeBalances"
                    | "custody.spendableBalance"
                    | "custody.escrowedBalance"
                    | "custody.isPaused"
                    | "fort.balance"
                    | "fort.codehash"
                    | "fort.codesize"
                    | "fort.storageRead"
                    | "fort.staticcall"
            ) {
                return true;
            }
            if let Some(rest) = callee.strip_prefix("uint").or_else(|| callee.strip_prefix("int")) {
                if rest.is_empty()
                    || rest
                        .parse::<u16>()
                        .is_ok_and(|b| (8..=256).contains(&b) && b % 8 == 0)
                {
                    return true;
                }
            }
            if let Some(rest) = callee.strip_prefix("bytes") {
                if rest.parse::<u8>().is_ok_and(|n| (1..=32).contains(&n)) {
                    return true;
                }
            }
            false
        }

        fn is_read_only_noteset_method(method: &str) -> bool {
            matches!(
                method,
                "root" | "nextIndex" | "epoch" | "isValidRoot" | "isNullified"
            )
        }

        fn is_external_method_read_only(&self, method: &str) -> bool {
            let Some(u) = self.unit else {
                return false;
            };
            let mut saw_any = false;
            for iface in &u.interfaces {
                for sig in &iface.functions {
                    if sig.name == method {
                        saw_any = true;
                        if !matches!(sig.mutability, Mutability::View | Mutability::Pure) {
                            return false;
                        }
                    }
                }
            }
            for c in &u.contracts {
                for cf in &c.functions {
                    if cf.sig.name == method
                        && matches!(cf.sig.visibility, Visibility::External | Visibility::Public)
                    {
                        saw_any = true;
                        if !matches!(cf.sig.mutability, Mutability::View | Mutability::Pure) {
                            return false;
                        }
                    }
                }
                for sv in &c.state_vars {
                    if sv.name == method && sv.visibility == Visibility::Public {
                        saw_any = true;
                    }
                }
            }
            // Synthesized FRC-165 `supportsInterface` is `view`, so permit it only when NO
            // interface or contract in the compilation unit declared a mutable override above.
            saw_any || method == "supportsInterface"
        }

        fn check_lvalue_mutable_target(&self, lv: &LValue) -> Result<()> {
            fn walk_lv<'b>(
                ctx: &PurityCtx<'b>,
                lv: &LValue,
            ) -> Result<(&'static str, String, bool)> {
                match lv {
                    LValue::Var(name) => Ok(("var", name.clone(), false)),
                    LValue::Index { base, index } => {
                        ctx.check_expr(index)?;
                        let (k, r, _) = walk_lv(ctx, base)?;
                        Ok((k, r, true))
                    }
                    LValue::Member { base, field } => {
                        if matches!(base.as_ref(), LValue::Var(b) if b == "this") {
                            return Ok(("this", field.clone(), false));
                        }
                        walk_lv(ctx, base)
                    }
                }
            }
            let (kind, root, has_index) = walk_lv(self, lv)?;
            if kind == "this" {
                bail!(
                    "shielded function `{}` cannot modify contract state `{root}` before `circuit {{ ... }}` (check-then-effect rule)",
                    self.fn_name
                );
            }
            if self.param_names.contains(&root) {
                bail!(
                    "shielded function `{}` cannot mutate parameter `{root}` before `circuit {{ ... }}`",
                    self.fn_name
                );
            }
            if has_index {
                bail!(
                    "shielded function `{}` cannot perform indexed mutation on `{root}` before `circuit {{ ... }}` (could mutate storage or aliased public array parameter)",
                    self.fn_name
                );
            }
            if self.storage_ref_locals.contains(&root) {
                bail!(
                    "shielded function `{}` cannot modify storage reference `{root}` before `circuit {{ ... }}` (check-then-effect rule)",
                    self.fn_name
                );
            }
            if self.state_vars.contains_key(root.as_str()) && !self.local_vars.contains(&root) {
                bail!(
                    "shielded function `{}` cannot modify contract state `{root}` before `circuit {{ ... }}` (check-then-effect rule)",
                    self.fn_name
                );
            }
            Ok(())
        }

        fn expr_is_storage_root(&self, expr: &Expr) -> bool {
            match expr {
                Expr::Ident(n) => {
                    self.storage_ref_locals.contains(n)
                        || (self.state_vars.contains_key(n.as_str())
                            && !self.local_vars.contains(n))
                }
                Expr::Member { object, .. } => {
                    matches!(object.as_ref(), Expr::Ident(b) if b == "this")
                        || self.expr_is_storage_root(object)
                }
                Expr::Index { target, .. } => self.expr_is_storage_root(target),
                _ => false,
            }
        }

        fn check_expr(&self, expr: &Expr) -> Result<()> {
            match expr {
                Expr::IntLit(_)
                | Expr::BoolLit(_)
                | Expr::StrLit(_)
                | Expr::HexLit(_)
                | Expr::Ident(_)
                | Expr::TypeMeta { .. } => Ok(()),
                Expr::Member { object, .. } => self.check_expr(object),
                Expr::Index { target, index } => {
                    self.check_expr(target)?;
                    self.check_expr(index)
                }
                Expr::Unary { expr: inner, .. } => self.check_expr(inner),
                Expr::Binary { lhs, rhs, .. } => {
                    self.check_expr(lhs)?;
                    self.check_expr(rhs)
                }
                Expr::Ternary {
                    cond,
                    then_expr,
                    else_expr,
                } => {
                    self.check_expr(cond)?;
                    self.check_expr(then_expr)?;
                    self.check_expr(else_expr)
                }
                Expr::Tuple(elems) => {
                    for e in elems {
                        self.check_expr(e)?;
                    }
                    Ok(())
                }
                Expr::NewArray { len, .. } => self.check_expr(len),
                Expr::StructLit { fields, .. } => {
                    for (_, v) in fields {
                        self.check_expr(v)?;
                    }
                    Ok(())
                }
                Expr::Update { target, .. } => self.check_lvalue_mutable_target(target),
                Expr::Call { callee, args } => {
                    for a in args {
                        self.check_expr(a)?;
                    }
                    if Self::is_type_or_pure_builtin(callee) {
                        return Ok(());
                    }
                    if let Some((obj, method)) = callee.split_once('.') {
                        if let Some(sv) = self.state_vars.get(obj) {
                            if sv.is_noteset() {
                                if Self::is_read_only_noteset_method(method) {
                                    return Ok(());
                                }
                                bail!(
                                    "shielded function `{}` cannot call state-mutating `noteset` method `{obj}.{method}()` before `circuit {{ ... }}` (check-then-effect rule)",
                                    self.fn_name
                                );
                            }
                            if method == "cancel" {
                                bail!(
                                    "shielded function `{}` cannot cancel timer `{obj}` before `circuit {{ ... }}` (check-then-effect rule)",
                                    self.fn_name
                                );
                            }
                            if matches!(method, "push" | "pop") {
                                bail!(
                                    "shielded function `{}` cannot mutate storage array `{obj}.{method}()` before `circuit {{ ... }}` (check-then-effect rule)",
                                    self.fn_name
                                );
                            }
                        }
                        if self.storage_ref_locals.contains(obj)
                            && matches!(method, "push" | "pop" | "cancel")
                        {
                            bail!(
                                "shielded function `{}` cannot mutate storage `{obj}.{method}()` before `circuit {{ ... }}` (check-then-effect rule)",
                                self.fn_name
                            );
                        }
                        if matches!(method, "push" | "pop")
                            && (self.param_names.contains(obj)
                                || self.param_aliases.contains_key(obj))
                        {
                            bail!(
                                "shielded function `{}` cannot mutate parameter `{obj}.{method}()` before `circuit {{ ... }}`",
                                self.fn_name
                            );
                        }
                        if method == "cancel" {
                            bail!(
                                "shielded function `{}` cannot call `{callee}()` before `circuit {{ ... }}` (check-then-effect rule)",
                                self.fn_name
                            );
                        }
                        if obj == "custody" || obj == "shielded" || obj == "fort" {
                            bail!(
                                "shielded function `{}` cannot call state-mutating host operation `{callee}()` before `circuit {{ ... }}` (check-then-effect rule)",
                                self.fn_name
                            );
                        }
                        if matches!(method, "call" | "delegatecall" | "transfer" | "send") {
                            bail!(
                                "shielded function `{}` cannot perform external call `{callee}()` before `circuit {{ ... }}` (check-then-effect rule)",
                                self.fn_name
                            );
                        }
                        if method == "staticcall" {
                            return Ok(());
                        }
                        if self.is_external_method_read_only(method) {
                            return Ok(());
                        }
                        bail!(
                            "shielded function `{}` cannot call non-view method `{callee}()` before `circuit {{ ... }}` (check-then-effect rule)",
                            self.fn_name
                        );
                    }
                    // Check internal/contract functions BEFORE `type_names` so a mutable function
                    // colliding with a declared interface/contract/struct/enum name cannot slip past!
                    if let Some(mutability) = self.fn_muts.get(callee.as_str()) {
                        if !matches!(mutability, Mutability::View | Mutability::Pure) {
                            bail!(
                                "shielded function `{}` cannot call state-mutating function `{callee}()` before `circuit {{ ... }}` (mark `{callee}` `view`/`pure` or move it after `circuit {{ ... }}`)",
                                self.fn_name
                            );
                        }
                        if self.fn_transitively_has_assembly.contains(callee.as_str()) {
                            bail!(
                                "shielded function `{}` cannot call helper `{callee}()` containing inline `assembly` before `circuit {{ ... }}` (Yul `return`/`stop` could bypass STARK proof verification)",
                                self.fn_name
                            );
                        }
                        if let Some(mut_idxs) = self.fn_mutated_params.get(callee.as_str()) {
                            for (arg_i, arg) in args.iter().enumerate() {
                                if mut_idxs.contains(&arg_i) {
                                    let mut roots = HashSet::new();
                                    collect_expr_root_idents(arg, &mut roots);
                                    for r in roots {
                                        if self.param_names.contains(&r)
                                            || self.param_aliases.contains_key(&r)
                                        {
                                            bail!(
                                                "shielded function `{}` cannot pass parameter `{r}` to mutating helper `{callee}()` before `circuit {{ ... }}`",
                                                self.fn_name
                                            );
                                        }
                                    }
                                }
                            }
                        }
                        return Ok(());
                    }
                    if self.type_names.contains(callee) && args.len() == 1 {
                        return Ok(());
                    }
                    // Also allow contract's own public state variable getters if called unqualified
                    if self
                        .contract
                        .state_vars
                        .iter()
                        .any(|sv| sv.name == callee.as_str() && sv.visibility == Visibility::Public)
                    {
                        return Ok(());
                    }
                    bail!(
                        "shielded function `{}` cannot call `{callee}()` before `circuit {{ ... }}` (cannot prove zero state changes)",
                        self.fn_name
                    )
                }
                Expr::MethodCall {
                    receiver,
                    method,
                    value_opt,
                    gas_opt,
                    args,
                } => {
                    self.check_expr(receiver)?;
                    if let Some(v) = value_opt {
                        self.check_expr(v)?;
                        bail!(
                            "shielded function `{}` cannot send value in `.{method}{{value: ...}}()` before `circuit {{ ... }}` (check-then-effect rule)",
                            self.fn_name
                        );
                    }
                    if let Some(g) = gas_opt {
                        self.check_expr(g)?;
                    }
                    for a in args {
                        self.check_expr(a)?;
                    }
                    if method == "cancel" {
                        bail!(
                            "shielded function `{}` cannot call `.cancel()` before `circuit {{ ... }}` (check-then-effect rule)",
                            self.fn_name
                        );
                    }
                    if matches!(method.as_str(), "insert" | "nullify") {
                        bail!(
                            "shielded function `{}` cannot call `noteset.{method}()` before `circuit {{ ... }}` (check-then-effect rule)",
                            self.fn_name
                        );
                    }
                    if let Expr::Member { object, field } = receiver.as_ref() {
                        if matches!(object.as_ref(), Expr::Ident(b) if b == "this")
                            && self
                                .state_vars
                                .get(field.as_str())
                                .is_some_and(|sv| sv.is_noteset())
                            && Self::is_read_only_noteset_method(method)
                        {
                            return Ok(());
                        }
                    }
                    if matches!(method.as_str(), "push" | "pop")
                        && self.expr_is_storage_root(receiver)
                    {
                        bail!(
                            "shielded function `{}` cannot mutate storage array via `.{method}()` before `circuit {{ ... }}` (check-then-effect rule)",
                            self.fn_name
                        );
                    }
                    if method == "staticcall" {
                        return Ok(());
                    }
                    if matches!(method.as_str(), "call" | "delegatecall" | "transfer" | "send") {
                        bail!(
                            "shielded function `{}` cannot perform external call `.{method}()` before `circuit {{ ... }}` (check-then-effect rule)",
                            self.fn_name
                        );
                    }
                    if self.is_external_method_read_only(method) {
                        return Ok(());
                    }
                    bail!(
                        "shielded function `{}` cannot call non-view method `.{method}()` before `circuit {{ ... }}` (check-then-effect rule)",
                        self.fn_name
                    )
                }
            }
        }

        /// Walks statements before `Stmt::CircuitBlock`. Returns `Ok(true)` once `Stmt::CircuitBlock`
        /// is reached (halting further checks); returns `Ok(false)` while still before `circuit`.
        fn walk_before_circuit(&mut self, stmts: &[Stmt], allow_top_circuit: bool) -> Result<bool> {
            for s in stmts {
                match s {
                    Stmt::CircuitBlock(_) => {
                        if allow_top_circuit {
                            return Ok(true);
                        }
                        unreachable!("nested circuit blocks are rejected earlier");
                    }
                    Stmt::Block(inner) => {
                        let saved_locals = self.local_vars.clone();
                        let saved_srefs = self.storage_ref_locals.clone();
                        let reached = self.walk_before_circuit(inner, allow_top_circuit)?;
                        self.local_vars = saved_locals;
                        self.storage_ref_locals = saved_srefs;
                        if reached {
                            return Ok(true);
                        }
                    }
                    Stmt::Unchecked(inner) => {
                        let saved_locals = self.local_vars.clone();
                        let saved_srefs = self.storage_ref_locals.clone();
                        self.walk_before_circuit(inner, false)?;
                        self.local_vars = saved_locals;
                        self.storage_ref_locals = saved_srefs;
                    }
                    Stmt::VarDecl {
                        name,
                        init,
                        is_storage_ref,
                        ..
                    } => {
                        if let Some(e) = init {
                            self.check_expr(e)?;
                            record_alias_from_expr(
                                name,
                                e,
                                &self.param_names,
                                &mut self.param_aliases,
                            );
                        }
                        self.local_vars.insert(name.clone());
                        if *is_storage_ref {
                            self.storage_ref_locals.insert(name.clone());
                        }
                    }
                    Stmt::Assign { target, value, .. } => {
                        self.check_expr(value)?;
                        self.check_lvalue_mutable_target(target)?;
                        if let LValue::Var(name) = target {
                            record_alias_from_expr(
                                name,
                                value,
                                &self.param_names,
                                &mut self.param_aliases,
                            );
                        }
                    }
                    Stmt::TupleAssign { targets, value } => {
                        self.check_expr(value)?;
                        for t in targets {
                            match t {
                                TupleTarget::Ignore => {}
                                TupleTarget::Decl {
                                    name,
                                    is_storage_ref,
                                    ..
                                } => {
                                    self.local_vars.insert(name.clone());
                                    if *is_storage_ref {
                                        self.storage_ref_locals.insert(name.clone());
                                    }
                                }
                                TupleTarget::Existing(lv) => {
                                    self.check_lvalue_mutable_target(lv)?;
                                }
                            }
                        }
                    }
                    Stmt::Delete(lv) => {
                        self.check_lvalue_mutable_target(lv)?;
                    }
                    Stmt::Require { cond, .. } | Stmt::Assert { cond } => {
                        self.check_expr(cond)?;
                    }
                    Stmt::Revert { .. } => {}
                    Stmt::RevertCustom { args, .. } => {
                        for a in args {
                            self.check_expr(a)?;
                        }
                    }
                    Stmt::Emit { event, .. } => {
                        bail!(
                            "shielded function `{}` cannot `emit {event}(...)` before `circuit {{ ... }}` (check-then-effect rule)",
                            self.fn_name
                        );
                    }
                    Stmt::Defer { .. } => {
                        bail!(
                            "shielded function `{}` cannot schedule `defer(...)` before `circuit {{ ... }}` (check-then-effect rule)",
                            self.fn_name
                        );
                    }
                    Stmt::Assembly(_) => {
                        bail!(
                            "shielded function `{}` cannot execute inline `assembly` before `circuit {{ ... }}` (check-then-effect rule)",
                            self.fn_name
                        );
                    }
                    Stmt::TryCatch { .. } => {
                        bail!(
                            "shielded function `{}` cannot execute `try`/`catch` before `circuit {{ ... }}` (check-then-effect rule)",
                            self.fn_name
                        );
                    }
                    Stmt::Return(_) => {
                        bail!(
                            "shielded function `{}` cannot `return` before `circuit {{ ... }}` (every non-reverting path must verify the circuit proof)",
                            self.fn_name
                        );
                    }
                    Stmt::If {
                        cond,
                        then_body,
                        else_body,
                    } => {
                        self.check_expr(cond)?;
                        let saved_locals = self.local_vars.clone();
                        let saved_srefs = self.storage_ref_locals.clone();
                        self.walk_before_circuit(then_body, false)?;
                        self.local_vars = saved_locals.clone();
                        self.storage_ref_locals = saved_srefs.clone();
                        self.walk_before_circuit(else_body, false)?;
                        self.local_vars = saved_locals;
                        self.storage_ref_locals = saved_srefs;
                    }
                    Stmt::While { cond, body } | Stmt::DoWhile { body, cond } => {
                        self.check_expr(cond)?;
                        let saved_locals = self.local_vars.clone();
                        let saved_srefs = self.storage_ref_locals.clone();
                        self.walk_before_circuit(body, false)?;
                        self.local_vars = saved_locals;
                        self.storage_ref_locals = saved_srefs;
                    }
                    Stmt::For { var, body, .. } => {
                        let saved_locals = self.local_vars.clone();
                        let saved_srefs = self.storage_ref_locals.clone();
                        self.local_vars.insert(var.clone());
                        self.walk_before_circuit(body, false)?;
                        self.local_vars = saved_locals;
                        self.storage_ref_locals = saved_srefs;
                    }
                    Stmt::GeneralFor {
                        init,
                        cond,
                        post,
                        body,
                    } => {
                        let saved_locals = self.local_vars.clone();
                        let saved_srefs = self.storage_ref_locals.clone();
                        if let Some(i) = init {
                            self.walk_before_circuit(std::slice::from_ref(i), false)?;
                        }
                        if let Some(c) = cond {
                            self.check_expr(c)?;
                        }
                        if let Some(p) = post {
                            self.walk_before_circuit(std::slice::from_ref(p), false)?;
                        }
                        self.walk_before_circuit(body, false)?;
                        self.local_vars = saved_locals;
                        self.storage_ref_locals = saved_srefs;
                    }
                    Stmt::ExprStmt(e) => {
                        self.check_expr(e)?;
                    }
                    Stmt::Break | Stmt::Continue | Stmt::ModifierPlaceholder => {}
                }
            }
            Ok(false)
        }
    }

    let state_vars: HashMap<&str, &StateVarDecl> = contract
        .state_vars
        .iter()
        .map(|s| (s.name.as_str(), s))
        .collect();
    let fn_muts: HashMap<&str, Mutability> = contract
        .functions
        .iter()
        .map(|cf| (cf.sig.name.as_str(), cf.sig.mutability.clone()))
        .collect();
    let param_names: HashSet<String> = f.sig.params.iter().map(|p| p.name.clone()).collect();
    let mut type_names: HashSet<String> = HashSet::new();
    for s in &contract.structs {
        type_names.insert(s.name.clone());
    }
    for e in &contract.enums {
        type_names.insert(e.name.clone());
    }
    for u in &contract.udvts {
        type_names.insert(u.name.clone());
    }
    if let Some(u) = unit {
        for iface in &u.interfaces {
            type_names.insert(iface.name.clone());
        }
        for c in &u.contracts {
            type_names.insert(c.name.clone());
        }
        for s in &u.structs {
            type_names.insert(s.name.clone());
        }
        for e in &u.enums {
            type_names.insert(e.name.clone());
        }
        for ud in &u.udvts {
            type_names.insert(ud.name.clone());
        }
    }

    let fn_transitively_has_assembly = compute_fn_transitively_has_assembly(contract);
    let fn_mutated_params = compute_fn_mutated_params(contract, &fn_transitively_has_assembly);

    let mut ctx = PurityCtx {
        fn_name: &f.sig.name,
        unit,
        contract,
        state_vars,
        fn_muts,
        fn_transitively_has_assembly,
        fn_mutated_params,
        param_names,
        param_aliases: HashMap::new(),
        local_vars: HashSet::new(),
        storage_ref_locals: HashSet::new(),
        type_names,
    };
    let reached = ctx.walk_before_circuit(body, true)?;
    ensure!(
        reached,
        "internal error: top-level `circuit {{ ... }}` block not reached in `{}`",
        f.sig.name
    );
    Ok(())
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
    // Check-then-effect rule: `circuit { ... }` MUST precede any state change or early return.
    check_before_circuit_purity(unit, contract, f, body)?;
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

    // `Grok FORLICA-005`: reject ALL unbound public parameters — including dynamic `bytes`,
    // `string`, and `T[]` — unless either:
    //  1. It is the trailing `bytes memory zkProof` proof transport parameter (BOTH name `zkProof`
    //     AND type `bytes`, in the final public parameter slot), OR
    //  2. It is directly bound inside `circuit { ... }` (via constraint, `bind(p)`, or
    //     `poseidon2Bytes(p)`), OR
    //  3. (Dynamic params only) It is unconditionally committed to a circuit-bound `bytes32`
    //     parameter via a top-level settlement `require(boundHash == hash(...param...))` before
    //     either variable is mutated (the canonical FRC-34/734/2634/3455/4634 `auxHash` pattern).
    let bound_names: HashSet<&str> = lowering
        .pub_bindings
        .iter()
        .filter_map(|b| match b {
            PublicBinding::CanonicalDigest { param_name }
            | PublicBinding::HashedBytes32 { param_name }
            | PublicBinding::HashedDynamic { param_name }
            | PublicBinding::Uint128Limbs { param_name }
            | PublicBinding::ScalarU64Limbs { param_name } => Some(param_name.as_str()),
            PublicBinding::ContractAddress => None,
        })
        .collect();
    let fn_transitively_has_assembly = compute_fn_transitively_has_assembly(contract);
    let fn_mutated_params = compute_fn_mutated_params(contract, &fn_transitively_has_assembly);
    let pub_params_list: Vec<&Param> = f.sig.params.iter().filter(|p| !p.is_private).collect();
    for (idx, p) in pub_params_list.iter().enumerate() {
        // `FORLICA-005`: The trailing `bytes` parameter of a `shielded` function is the
        // STARK proof transport parameter regardless of its identifier name.
        let is_trailing_zk_proof = idx + 1 == pub_params_list.len() && p.ty == Type::Bytes;
        if is_trailing_zk_proof {
            continue;
        }
        if bound_names.contains(p.name.as_str()) {
            continue;
        }
        if p.ty.is_dynamic()
            && is_dynamic_param_committed_in_settlement(
                body,
                &p.name,
                &bound_names,
                &fn_transitively_has_assembly,
                &fn_mutated_params,
            )
        {
            continue;
        }
        bail!(
            "Grok FORLICA-005: public parameter `{}` of type {:?} in shielded function `{}` is not bound inside `circuit {{ ... }}`; reference `{}` in a constraint, call `bind({});` / `poseidon2Bytes({})`, or commit it unconditionally via `require(boundHash == crypto.poseidon2({}))`",
            p.name,
            p.ty,
            f.sig.name,
            p.name,
            p.name,
            p.name,
            p.name
        );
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

/// Computes the transitive set of internal contract functions that execute inline `assembly`
/// (directly or via helper call chains). Used by BOTH `check_before_circuit_purity` and
/// `scan_settlement_commitments` (`FORLICA-003`) so Yul `return()`/`stop()` in a helper can
/// NEVER bypass STARK verification or post-circuit commitment checks.
fn compute_fn_transitively_has_assembly(contract: &ContractDecl) -> HashSet<&str> {
    fn scan_expr<'b>(e: &'b Expr, calls: &mut Vec<&'b str>) {
        match e {
            Expr::Call { callee, args } => {
                calls.push(callee.as_str());
                for a in args {
                    scan_expr(a, calls);
                }
            }
            Expr::MethodCall {
                receiver,
                value_opt,
                gas_opt,
                args,
                ..
            } => {
                scan_expr(receiver, calls);
                if let Some(v) = value_opt {
                    scan_expr(v, calls);
                }
                if let Some(g) = gas_opt {
                    scan_expr(g, calls);
                }
                for a in args {
                    scan_expr(a, calls);
                }
            }
            Expr::Member { object, .. } => scan_expr(object, calls),
            Expr::Index { target, index } => {
                scan_expr(target, calls);
                scan_expr(index, calls);
            }
            Expr::Unary { expr: inner, .. } => scan_expr(inner, calls),
            Expr::Binary { lhs, rhs, .. } => {
                scan_expr(lhs, calls);
                scan_expr(rhs, calls);
            }
            Expr::Ternary {
                cond,
                then_expr,
                else_expr,
            } => {
                scan_expr(cond, calls);
                scan_expr(then_expr, calls);
                scan_expr(else_expr, calls);
            }
            Expr::Tuple(es) => {
                for x in es {
                    scan_expr(x, calls);
                }
            }
            Expr::NewArray { len, .. } => scan_expr(len, calls),
            Expr::StructLit { fields, .. } => {
                for (_, v) in fields {
                    scan_expr(v, calls);
                }
            }
            Expr::Update { target, .. } => scan_lv(target, calls),
            Expr::IntLit(_)
            | Expr::BoolLit(_)
            | Expr::StrLit(_)
            | Expr::HexLit(_)
            | Expr::Ident(_)
            | Expr::TypeMeta { .. } => {}
        }
    }
    fn scan_lv<'b>(lv: &'b LValue, calls: &mut Vec<&'b str>) {
        match lv {
            LValue::Var(_) => {}
            LValue::Index { base, index } => {
                scan_lv(base, calls);
                scan_expr(index, calls);
            }
            LValue::Member { base, .. } => scan_lv(base, calls),
        }
    }
    fn scan_stmts<'b>(stmts: &'b [Stmt], has_asm: &mut bool, calls: &mut Vec<&'b str>) {
        for s in stmts {
            match s {
                Stmt::Assembly(_) => *has_asm = true,
                Stmt::VarDecl { init: Some(e), .. }
                | Stmt::Require { cond: e, .. }
                | Stmt::Assert { cond: e }
                | Stmt::ExprStmt(e)
                | Stmt::Return(Some(e)) => scan_expr(e, calls),
                Stmt::Assign { target, value, .. } => {
                    scan_lv(target, calls);
                    scan_expr(value, calls);
                }
                Stmt::TupleAssign { targets, value } => {
                    scan_expr(value, calls);
                    for t in targets {
                        if let TupleTarget::Existing(lv) = t {
                            scan_lv(lv, calls);
                        }
                    }
                }
                Stmt::Delete(lv) => scan_lv(lv, calls),
                Stmt::RevertCustom { args, .. } | Stmt::Emit { args, .. } => {
                    for a in args {
                        scan_expr(a, calls);
                    }
                }
                Stmt::If {
                    cond,
                    then_body,
                    else_body,
                } => {
                    scan_expr(cond, calls);
                    scan_stmts(then_body, has_asm, calls);
                    scan_stmts(else_body, has_asm, calls);
                }
                Stmt::While { cond, body } | Stmt::DoWhile { body, cond } => {
                    scan_expr(cond, calls);
                    scan_stmts(body, has_asm, calls);
                }
                Stmt::For { body, .. }
                | Stmt::Block(body)
                | Stmt::Unchecked(body)
                | Stmt::CircuitBlock(body) => scan_stmts(body, has_asm, calls),
                Stmt::GeneralFor {
                    init,
                    cond,
                    post,
                    body,
                } => {
                    if let Some(i) = init {
                        scan_stmts(std::slice::from_ref(i), has_asm, calls);
                    }
                    if let Some(c) = cond {
                        scan_expr(c, calls);
                    }
                    if let Some(p) = post {
                        scan_stmts(std::slice::from_ref(p), has_asm, calls);
                    }
                    scan_stmts(body, has_asm, calls);
                }
                Stmt::Defer {
                    timestamp,
                    gas_limit,
                    guard,
                    body,
                    target,
                } => {
                    scan_expr(timestamp, calls);
                    if let Some(g) = gas_limit {
                        scan_expr(g, calls);
                    }
                    if let Some(g) = guard {
                        scan_expr(g, calls);
                    }
                    if let Some(lv) = target {
                        scan_lv(lv, calls);
                    }
                    scan_stmts(body, has_asm, calls);
                }
                Stmt::TryCatch {
                    call,
                    then_body,
                    catch_clauses,
                    ..
                } => {
                    scan_expr(call, calls);
                    scan_stmts(then_body, has_asm, calls);
                    for cl in catch_clauses {
                        match cl {
                            CatchClause::Error { body, .. }
                            | CatchClause::Bytes { body, .. }
                            | CatchClause::Any { body } => {
                                scan_stmts(body, has_asm, calls);
                            }
                        }
                    }
                }
                Stmt::VarDecl { init: None, .. }
                | Stmt::Revert { .. }
                | Stmt::Return(None)
                | Stmt::Break
                | Stmt::Continue
                | Stmt::ModifierPlaceholder => {}
            }
        }
    }
    let mut fn_transitively_has_assembly: HashSet<&str> = HashSet::new();
    let mut fn_callees: HashMap<&str, Vec<&str>> = HashMap::new();
    for cf in &contract.functions {
        let mut has_asm = false;
        let mut calls = Vec::new();
        if let Some(b) = &cf.body {
            scan_stmts(b, &mut has_asm, &mut calls);
        }
        if has_asm {
            fn_transitively_has_assembly.insert(cf.sig.name.as_str());
        }
        fn_callees.insert(cf.sig.name.as_str(), calls);
    }
    loop {
        let mut changed = false;
        for (&caller, callees) in &fn_callees {
            if !fn_transitively_has_assembly.contains(caller)
                && callees
                    .iter()
                    .any(|c| fn_transitively_has_assembly.contains(c))
            {
                fn_transitively_has_assembly.insert(caller);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    fn_transitively_has_assembly
}

fn is_ref_param_type(ty: &Type) -> bool {
    matches!(
        ty,
        Type::Array(_) | Type::FixedArray(_, _) | Type::Bytes | Type::String | Type::Named(_)
    )
}

fn collect_expr_root_idents(expr: &Expr, out: &mut HashSet<String>) {
    match expr {
        Expr::Ident(n) => {
            out.insert(n.clone());
        }
        Expr::Member { object, .. } | Expr::Unary { expr: object, .. } => {
            collect_expr_root_idents(object, out);
        }
        Expr::Index { target, .. } => collect_expr_root_idents(target, out),
        Expr::Ternary {
            then_expr,
            else_expr,
            ..
        } => {
            collect_expr_root_idents(then_expr, out);
            collect_expr_root_idents(else_expr, out);
        }
        Expr::Call { callee, args }
            if matches!(callee.as_str(), "bytes" | "string") && args.len() == 1 =>
        {
            collect_expr_root_idents(&args[0], out);
        }
        _ => {}
    }
}

fn record_alias_from_expr(
    var_name: &str,
    expr: &Expr,
    tracked_roots: &HashSet<String>,
    aliases: &mut HashMap<String, HashSet<String>>,
) {
    let mut roots = HashSet::new();
    collect_expr_root_idents(expr, &mut roots);
    let mut mapped = HashSet::new();
    for r in roots {
        if tracked_roots.contains(&r) {
            mapped.insert(r.clone());
        }
        if let Some(prev) = aliases.get(&r) {
            mapped.extend(prev.iter().cloned());
        }
    }
    if !mapped.is_empty() {
        aliases.entry(var_name.to_string()).or_default().extend(mapped);
    }
}

fn mark_mutated_with_aliases(
    name: &str,
    aliases: &HashMap<String, HashSet<String>>,
    mutated: &mut HashSet<String>,
) {
    mutated.insert(name.to_string());
    if let Some(targets) = aliases.get(name) {
        for t in targets {
            mutated.insert(t.clone());
        }
    }
}

/// Inter-procedural analysis (`FORLICA-004`): computes for each contract function which parameter
/// indices (especially reference types `T[]`, `bytes`, `string`, `struct`) may be mutated in place
/// directly, via local aliases, via inline assembly, or transitively by passing to another mutating helper.
fn compute_fn_mutated_params<'a>(
    contract: &'a ContractDecl,
    fn_transitively_has_assembly: &HashSet<&'a str>,
) -> HashMap<&'a str, HashSet<usize>> {
    let empty_mut: HashMap<&str, HashSet<usize>> = HashMap::new();
    let mut mutated_params: HashMap<&'a str, HashSet<usize>> = HashMap::new();

    // Seed conservative inline-assembly mutations on reference params.
    for cf in &contract.functions {
        let entry = mutated_params.entry(cf.sig.name.as_str()).or_default();
        if fn_transitively_has_assembly.contains(cf.sig.name.as_str()) {
            for (idx, p) in cf.sig.params.iter().enumerate() {
                if is_ref_param_type(&p.ty) {
                    entry.insert(idx);
                }
            }
        }
    }

    // Iterate to fixed point so transitive `helper1(arr) -> helper2(arr) -> arr[0] = 1` is caught.
    loop {
        let mut changed = false;
        let snapshot = mutated_params.clone();
        for cf in &contract.functions {
            let Some(body) = &cf.body else {
                continue;
            };
            let param_idx_by_name: HashMap<String, usize> = cf
                .sig
                .params
                .iter()
                .enumerate()
                .map(|(i, p)| (p.name.clone(), i))
                .collect();
            let param_names: HashSet<String> = param_idx_by_name.keys().cloned().collect();
            let mut aliases: HashMap<String, HashSet<String>> = HashMap::new();
            let mut mutated_names: HashSet<String> = HashSet::new();
            record_mutated_in_stmts_full(
                body,
                &param_names,
                &mut aliases,
                &snapshot,
                &mut mutated_names,
            );
            let entry = mutated_params.entry(cf.sig.name.as_str()).or_default();
            for mname in mutated_names {
                if let Some(&idx) = param_idx_by_name.get(&mname) {
                    if entry.insert(idx) {
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }
    let _ = empty_mut;
    mutated_params
}

fn lvalue_calls_assembly_fn(lv: &LValue, asm_fns: &HashSet<&str>) -> bool {
    match lv {
        LValue::Var(_) => false,
        LValue::Index { base, index } => {
            lvalue_calls_assembly_fn(base, asm_fns) || expr_calls_assembly_fn(index, asm_fns)
        }
        LValue::Member { base, .. } => lvalue_calls_assembly_fn(base, asm_fns),
    }
}

fn expr_calls_assembly_fn(expr: &Expr, asm_fns: &HashSet<&str>) -> bool {
    if asm_fns.is_empty() {
        return false;
    }
    match expr {
        Expr::Call { callee, args } => {
            asm_fns.contains(callee.as_str())
                || args.iter().any(|a| expr_calls_assembly_fn(a, asm_fns))
        }
        Expr::MethodCall {
            receiver,
            value_opt,
            gas_opt,
            args,
            ..
        } => {
            expr_calls_assembly_fn(receiver, asm_fns)
                || value_opt
                    .as_deref()
                    .is_some_and(|v| expr_calls_assembly_fn(v, asm_fns))
                || gas_opt
                    .as_deref()
                    .is_some_and(|g| expr_calls_assembly_fn(g, asm_fns))
                || args.iter().any(|a| expr_calls_assembly_fn(a, asm_fns))
        }
        Expr::Member { object, .. } | Expr::Unary { expr: object, .. } => {
            expr_calls_assembly_fn(object, asm_fns)
        }
        Expr::Index { target, index } => {
            expr_calls_assembly_fn(target, asm_fns) || expr_calls_assembly_fn(index, asm_fns)
        }
        Expr::Binary { lhs, rhs, .. } => {
            expr_calls_assembly_fn(lhs, asm_fns) || expr_calls_assembly_fn(rhs, asm_fns)
        }
        Expr::Ternary {
            cond,
            then_expr,
            else_expr,
        } => {
            expr_calls_assembly_fn(cond, asm_fns)
                || expr_calls_assembly_fn(then_expr, asm_fns)
                || expr_calls_assembly_fn(else_expr, asm_fns)
        }
        Expr::Tuple(args) => args.iter().any(|a| expr_calls_assembly_fn(a, asm_fns)),
        Expr::StructLit { fields, .. } => fields
            .iter()
            .any(|(_, v)| expr_calls_assembly_fn(v, asm_fns)),
        Expr::NewArray { len, .. } => expr_calls_assembly_fn(len, asm_fns),
        Expr::Update { target, .. } => lvalue_calls_assembly_fn(target, asm_fns),
        _ => false,
    }
}

fn stmts_call_assembly_fn(stmts: &[Stmt], asm_fns: &HashSet<&str>) -> bool {
    for s in stmts {
        let hit = match s {
            Stmt::Assembly(_) => true,
            Stmt::VarDecl { init: Some(e), .. }
            | Stmt::Require { cond: e, .. }
            | Stmt::Assert { cond: e }
            | Stmt::ExprStmt(e)
            | Stmt::Return(Some(e)) => expr_calls_assembly_fn(e, asm_fns),
            Stmt::Assign { target, value, .. } => {
                lvalue_calls_assembly_fn(target, asm_fns) || expr_calls_assembly_fn(value, asm_fns)
            }
            Stmt::TupleAssign { targets, value } => {
                expr_calls_assembly_fn(value, asm_fns)
                    || targets.iter().any(|t| match t {
                        TupleTarget::Existing(lv) => lvalue_calls_assembly_fn(lv, asm_fns),
                        _ => false,
                    })
            }
            Stmt::Delete(lv) => lvalue_calls_assembly_fn(lv, asm_fns),
            Stmt::RevertCustom { args, .. } | Stmt::Emit { args, .. } => {
                args.iter().any(|a| expr_calls_assembly_fn(a, asm_fns))
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
            } => {
                expr_calls_assembly_fn(cond, asm_fns)
                    || stmts_call_assembly_fn(then_body, asm_fns)
                    || stmts_call_assembly_fn(else_body, asm_fns)
            }
            Stmt::While { cond, body } | Stmt::DoWhile { body, cond } => {
                expr_calls_assembly_fn(cond, asm_fns) || stmts_call_assembly_fn(body, asm_fns)
            }
            Stmt::For { body, .. } | Stmt::Block(body) | Stmt::Unchecked(body) => {
                stmts_call_assembly_fn(body, asm_fns)
            }
            Stmt::GeneralFor {
                init,
                cond,
                post,
                body,
            } => {
                init.as_deref()
                    .is_some_and(|i| stmts_call_assembly_fn(std::slice::from_ref(i), asm_fns))
                    || cond
                        .as_ref()
                        .is_some_and(|c| expr_calls_assembly_fn(c, asm_fns))
                    || post
                        .as_deref()
                        .is_some_and(|p| stmts_call_assembly_fn(std::slice::from_ref(p), asm_fns))
                    || stmts_call_assembly_fn(body, asm_fns)
            }
            Stmt::Defer {
                timestamp,
                gas_limit,
                guard,
                target,
                ..
            } => {
                expr_calls_assembly_fn(timestamp, asm_fns)
                    || gas_limit
                        .as_ref()
                        .is_some_and(|g| expr_calls_assembly_fn(g, asm_fns))
                    || guard
                        .as_ref()
                        .is_some_and(|g| expr_calls_assembly_fn(g, asm_fns))
                    || target
                        .as_ref()
                        .is_some_and(|lv| lvalue_calls_assembly_fn(lv, asm_fns))
            }
            Stmt::TryCatch {
                call,
                then_body,
                catch_clauses,
                ..
            } => {
                expr_calls_assembly_fn(call, asm_fns)
                    || stmts_call_assembly_fn(then_body, asm_fns)
                    || catch_clauses.iter().any(|c| match c {
                        CatchClause::Error { body, .. }
                        | CatchClause::Bytes { body, .. }
                        | CatchClause::Any { body } => stmts_call_assembly_fn(body, asm_fns),
                    })
            }
            _ => false,
        };
        if hit {
            return true;
        }
    }
    false
}

/// Checks whether a dynamic public parameter (`bytes`, `string`, `T[]`) is unconditionally committed
/// to a circuit-bound `bytes32` parameter via a top-level settlement `require(...)` before either
/// variable is mutated (`Grok FORLICA-005`, `FORLICA-003`, `FORLICA-004`).
///
/// Matches canonical patterns such as:
/// - `require(auxHash == crypto.poseidon2(encryptedNotes), "...");`
/// - `require(auxHash == crypto.poseidon2Compress(crypto.poseidon2(uri), crypto.poseidon2(encryptedNote)), "...");`
fn is_dynamic_param_committed_in_settlement(
    stmts: &[Stmt],
    param_name: &str,
    bound_names: &HashSet<&str>,
    asm_fns: &HashSet<&str>,
    fn_mutated_params: &HashMap<&str, HashSet<usize>>,
) -> bool {
    let mut mutated = HashSet::<String>::new();
    let mut tracked_roots: HashSet<String> = bound_names.iter().map(|s| (*s).to_string()).collect();
    tracked_roots.insert(param_name.to_string());
    let mut aliases = HashMap::<String, HashSet<String>>::new();
    matches!(
        scan_settlement_commitments(
            stmts,
            param_name,
            bound_names,
            &tracked_roots,
            asm_fns,
            fn_mutated_params,
            &mut aliases,
            &mut mutated,
        ),
        PathCommitOutcome::CommittedOrReverted
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PathCommitOutcome {
    CommittedOrReverted,
    FallsThrough,
    EarlyReturnUncommitted,
}

#[allow(clippy::too_many_arguments)]
fn scan_settlement_commitments(
    stmts: &[Stmt],
    param_name: &str,
    bound_names: &HashSet<&str>,
    tracked_roots: &HashSet<String>,
    asm_fns: &HashSet<&str>,
    fn_mutated_params: &HashMap<&str, HashSet<usize>>,
    aliases: &mut HashMap<String, HashSet<String>>,
    mutated: &mut HashSet<String>,
) -> PathCommitOutcome {
    for stmt in stmts {
        match stmt {
            Stmt::CircuitBlock(_) => {}
            Stmt::Block(inner) | Stmt::Unchecked(inner) => {
                match scan_settlement_commitments(
                    inner,
                    param_name,
                    bound_names,
                    tracked_roots,
                    asm_fns,
                    fn_mutated_params,
                    aliases,
                    mutated,
                ) {
                    PathCommitOutcome::FallsThrough => {}
                    outcome => return outcome,
                }
            }
            Stmt::Require { cond, .. } | Stmt::Assert { cond } => {
                // `FORLICA-003`: Any helper transitively invoking inline Yul `return()`/`stop()`
                // inside a `require`/`assert` condition can early-exit before verifying commitment!
                if expr_calls_assembly_fn(cond, asm_fns) {
                    return PathCommitOutcome::EarlyReturnUncommitted;
                }
                if expr_unconditionally_commits_param(
                    cond,
                    param_name,
                    bound_names,
                    aliases,
                    fn_mutated_params,
                    mutated,
                ) {
                    return PathCommitOutcome::CommittedOrReverted;
                }
                record_mutated_in_expr_full(cond, aliases, fn_mutated_params, mutated);
            }
            Stmt::Assign { target, value, .. } => {
                if lvalue_calls_assembly_fn(target, asm_fns)
                    || expr_calls_assembly_fn(value, asm_fns)
                {
                    return PathCommitOutcome::EarlyReturnUncommitted;
                }
                record_mutated_in_expr_full(value, aliases, fn_mutated_params, mutated);
                record_mutated_lvalue_full(target, aliases, fn_mutated_params, mutated);
                if let LValue::Var(vname) = target {
                    record_alias_from_expr(vname, value, tracked_roots, aliases);
                }
            }
            Stmt::TupleAssign { targets, value } => {
                if expr_calls_assembly_fn(value, asm_fns)
                    || targets.iter().any(|t| match t {
                        TupleTarget::Existing(lv) => lvalue_calls_assembly_fn(lv, asm_fns),
                        _ => false,
                    })
                {
                    return PathCommitOutcome::EarlyReturnUncommitted;
                }
                record_mutated_in_expr_full(value, aliases, fn_mutated_params, mutated);
                for t in targets {
                    if let TupleTarget::Existing(lv) = t {
                        record_mutated_lvalue_full(lv, aliases, fn_mutated_params, mutated);
                    }
                }
            }
            Stmt::Delete(lv) => {
                if lvalue_calls_assembly_fn(lv, asm_fns) {
                    return PathCommitOutcome::EarlyReturnUncommitted;
                }
                record_mutated_lvalue_full(lv, aliases, fn_mutated_params, mutated);
            }
            Stmt::VarDecl { name, init, .. } => {
                if let Some(e) = init {
                    if expr_calls_assembly_fn(e, asm_fns) {
                        return PathCommitOutcome::EarlyReturnUncommitted;
                    }
                    record_mutated_in_expr_full(e, aliases, fn_mutated_params, mutated);
                    record_alias_from_expr(name, e, tracked_roots, aliases);
                }
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
            } => {
                if expr_calls_assembly_fn(cond, asm_fns) {
                    return PathCommitOutcome::EarlyReturnUncommitted;
                }
                record_mutated_in_expr_full(cond, aliases, fn_mutated_params, mutated);
                let mut then_mut = mutated.clone();
                let mut else_mut = mutated.clone();
                let mut then_al = aliases.clone();
                let mut else_al = aliases.clone();
                let then_res = scan_settlement_commitments(
                    then_body,
                    param_name,
                    bound_names,
                    tracked_roots,
                    asm_fns,
                    fn_mutated_params,
                    &mut then_al,
                    &mut then_mut,
                );
                let else_res = scan_settlement_commitments(
                    else_body,
                    param_name,
                    bound_names,
                    tracked_roots,
                    asm_fns,
                    fn_mutated_params,
                    &mut else_al,
                    &mut else_mut,
                );
                if then_res == PathCommitOutcome::EarlyReturnUncommitted
                    || else_res == PathCommitOutcome::EarlyReturnUncommitted
                {
                    return PathCommitOutcome::EarlyReturnUncommitted;
                }
                if then_res == PathCommitOutcome::CommittedOrReverted
                    && else_res == PathCommitOutcome::CommittedOrReverted
                {
                    return PathCommitOutcome::CommittedOrReverted;
                }
                if then_res == PathCommitOutcome::FallsThrough {
                    mutated.extend(then_mut);
                    for (k, v) in then_al {
                        aliases.entry(k).or_default().extend(v);
                    }
                }
                if else_res == PathCommitOutcome::FallsThrough {
                    mutated.extend(else_mut);
                    for (k, v) in else_al {
                        aliases.entry(k).or_default().extend(v);
                    }
                }
            }
            Stmt::While { cond, body } | Stmt::DoWhile { body, cond } => {
                if expr_calls_assembly_fn(cond, asm_fns) {
                    return PathCommitOutcome::EarlyReturnUncommitted;
                }
                record_mutated_in_expr_full(cond, aliases, fn_mutated_params, mutated);
                record_mutated_in_stmts_full(body, tracked_roots, aliases, fn_mutated_params, mutated);
                let mut loop_mut = mutated.clone();
                let mut loop_al = aliases.clone();
                if scan_settlement_commitments(
                    body,
                    param_name,
                    bound_names,
                    tracked_roots,
                    asm_fns,
                    fn_mutated_params,
                    &mut loop_al,
                    &mut loop_mut,
                ) == PathCommitOutcome::EarlyReturnUncommitted
                {
                    return PathCommitOutcome::EarlyReturnUncommitted;
                }
            }
            Stmt::For { body, .. } => {
                if stmts_call_assembly_fn(body, asm_fns) {
                    return PathCommitOutcome::EarlyReturnUncommitted;
                }
                record_mutated_in_stmts_full(body, tracked_roots, aliases, fn_mutated_params, mutated);
                let mut loop_mut = mutated.clone();
                let mut loop_al = aliases.clone();
                if scan_settlement_commitments(
                    body,
                    param_name,
                    bound_names,
                    tracked_roots,
                    asm_fns,
                    fn_mutated_params,
                    &mut loop_al,
                    &mut loop_mut,
                ) == PathCommitOutcome::EarlyReturnUncommitted
                {
                    return PathCommitOutcome::EarlyReturnUncommitted;
                }
            }
            Stmt::Defer {
                timestamp,
                gas_limit,
                guard,
                body,
                target,
            } => {
                if target
                    .as_ref()
                    .is_some_and(|lv| lvalue_calls_assembly_fn(lv, asm_fns))
                    || expr_calls_assembly_fn(timestamp, asm_fns)
                    || gas_limit
                        .as_ref()
                        .is_some_and(|g| expr_calls_assembly_fn(g, asm_fns))
                    || guard
                        .as_ref()
                        .is_some_and(|g| expr_calls_assembly_fn(g, asm_fns))
                {
                    return PathCommitOutcome::EarlyReturnUncommitted;
                }
                if let Some(lv) = target {
                    record_mutated_lvalue_full(lv, aliases, fn_mutated_params, mutated);
                }
                record_mutated_in_expr_full(timestamp, aliases, fn_mutated_params, mutated);
                if let Some(g) = gas_limit {
                    record_mutated_in_expr_full(g, aliases, fn_mutated_params, mutated);
                }
                if let Some(g) = guard {
                    record_mutated_in_expr_full(g, aliases, fn_mutated_params, mutated);
                }
                record_mutated_in_stmts_full(body, tracked_roots, aliases, fn_mutated_params, mutated);
            }
            Stmt::GeneralFor {
                init,
                cond,
                post,
                body,
            } => {
                // `FORLICA-003`: Scan `init`, `cond`, and `post` bound/step expressions for
                // early-returning assembly helpers, returns, and mutations BEFORE loop body!
                if let Some(i) = init {
                    if stmts_call_assembly_fn(std::slice::from_ref(i.as_ref()), asm_fns) {
                        return PathCommitOutcome::EarlyReturnUncommitted;
                    }
                    let init_res = scan_settlement_commitments(
                        std::slice::from_ref(i.as_ref()),
                        param_name,
                        bound_names,
                        tracked_roots,
                        asm_fns,
                        fn_mutated_params,
                        aliases,
                        mutated,
                    );
                    if init_res != PathCommitOutcome::FallsThrough {
                        return init_res;
                    }
                }
                if let Some(c) = cond {
                    if expr_calls_assembly_fn(c, asm_fns) {
                        return PathCommitOutcome::EarlyReturnUncommitted;
                    }
                    record_mutated_in_expr_full(c, aliases, fn_mutated_params, mutated);
                }
                if let Some(p) = post {
                    if stmts_call_assembly_fn(std::slice::from_ref(p.as_ref()), asm_fns) {
                        return PathCommitOutcome::EarlyReturnUncommitted;
                    }
                    record_mutated_in_stmts_full(
                        std::slice::from_ref(p.as_ref()),
                        tracked_roots,
                        aliases,
                        fn_mutated_params,
                        mutated,
                    );
                    let mut post_mut = mutated.clone();
                    let mut post_al = aliases.clone();
                    if scan_settlement_commitments(
                        std::slice::from_ref(p.as_ref()),
                        param_name,
                        bound_names,
                        tracked_roots,
                        asm_fns,
                        fn_mutated_params,
                        &mut post_al,
                        &mut post_mut,
                    ) == PathCommitOutcome::EarlyReturnUncommitted
                    {
                        return PathCommitOutcome::EarlyReturnUncommitted;
                    }
                }
                record_mutated_in_stmts_full(body, tracked_roots, aliases, fn_mutated_params, mutated);
                let mut loop_mut = mutated.clone();
                let mut loop_al = aliases.clone();
                if scan_settlement_commitments(
                    body,
                    param_name,
                    bound_names,
                    tracked_roots,
                    asm_fns,
                    fn_mutated_params,
                    &mut loop_al,
                    &mut loop_mut,
                ) == PathCommitOutcome::EarlyReturnUncommitted
                {
                    return PathCommitOutcome::EarlyReturnUncommitted;
                }
            }
            Stmt::TryCatch {
                call,
                then_body,
                catch_clauses,
                ..
            } => {
                if expr_calls_assembly_fn(call, asm_fns) {
                    return PathCommitOutcome::EarlyReturnUncommitted;
                }
                record_mutated_in_expr_full(call, aliases, fn_mutated_params, mutated);
                let mut then_mut = mutated.clone();
                let mut then_al = aliases.clone();
                let then_res = scan_settlement_commitments(
                    then_body,
                    param_name,
                    bound_names,
                    tracked_roots,
                    asm_fns,
                    fn_mutated_params,
                    &mut then_al,
                    &mut then_mut,
                );
                if then_res == PathCommitOutcome::EarlyReturnUncommitted {
                    return PathCommitOutcome::EarlyReturnUncommitted;
                }
                let mut all_committed = then_res == PathCommitOutcome::CommittedOrReverted;
                let mut fallthrough_mut = HashSet::new();
                let mut fallthrough_al: HashMap<String, HashSet<String>> = HashMap::new();
                if then_res == PathCommitOutcome::FallsThrough {
                    fallthrough_mut.extend(then_mut);
                    for (k, v) in then_al {
                        fallthrough_al.entry(k).or_default().extend(v);
                    }
                }
                for cl in catch_clauses {
                    let body = match cl {
                        CatchClause::Error { body, .. }
                        | CatchClause::Bytes { body, .. }
                        | CatchClause::Any { body } => body,
                    };
                    let mut c_mut = mutated.clone();
                    let mut c_al = aliases.clone();
                    let c_res = scan_settlement_commitments(
                        body,
                        param_name,
                        bound_names,
                        tracked_roots,
                        asm_fns,
                        fn_mutated_params,
                        &mut c_al,
                        &mut c_mut,
                    );
                    if c_res == PathCommitOutcome::EarlyReturnUncommitted {
                        return PathCommitOutcome::EarlyReturnUncommitted;
                    }
                    if c_res != PathCommitOutcome::CommittedOrReverted {
                        all_committed = false;
                        fallthrough_mut.extend(c_mut);
                        for (k, v) in c_al {
                            fallthrough_al.entry(k).or_default().extend(v);
                        }
                    }
                }
                if all_committed {
                    return PathCommitOutcome::CommittedOrReverted;
                }
                mutated.extend(fallthrough_mut);
                for (k, v) in fallthrough_al {
                    aliases.entry(k).or_default().extend(v);
                }
            }
            Stmt::Revert { .. } => {
                return PathCommitOutcome::CommittedOrReverted;
            }
            Stmt::RevertCustom { args, .. } => {
                if args.iter().any(|a| expr_calls_assembly_fn(a, asm_fns)) {
                    return PathCommitOutcome::EarlyReturnUncommitted;
                }
                return PathCommitOutcome::CommittedOrReverted;
            }
            Stmt::Return(e) => {
                if let Some(ex) = e {
                    record_mutated_in_expr_full(ex, aliases, fn_mutated_params, mutated);
                }
                return PathCommitOutcome::EarlyReturnUncommitted;
            }
            Stmt::ExprStmt(e) => {
                if expr_calls_assembly_fn(e, asm_fns) {
                    return PathCommitOutcome::EarlyReturnUncommitted;
                }
                record_mutated_in_expr_full(e, aliases, fn_mutated_params, mutated);
            }
            Stmt::Emit { args, .. } => {
                if args.iter().any(|a| expr_calls_assembly_fn(a, asm_fns)) {
                    return PathCommitOutcome::EarlyReturnUncommitted;
                }
                for a in args {
                    record_mutated_in_expr_full(a, aliases, fn_mutated_params, mutated);
                }
            }
            Stmt::Assembly(_) => {
                // Conservative: inline assembly can return or mutate arbitrary outer locals.
                return PathCommitOutcome::EarlyReturnUncommitted;
            }
            Stmt::Break | Stmt::Continue | Stmt::ModifierPlaceholder => {}
        }
    }
    PathCommitOutcome::FallsThrough
}

fn record_mutated_lvalue_full(
    lv: &LValue,
    aliases: &HashMap<String, HashSet<String>>,
    fn_mutated_params: &HashMap<&str, HashSet<usize>>,
    mutated: &mut HashSet<String>,
) {
    match lv {
        LValue::Var(n) => {
            mark_mutated_with_aliases(n, aliases, mutated);
        }
        LValue::Index { base, index } => {
            record_mutated_lvalue_full(base, aliases, fn_mutated_params, mutated);
            record_mutated_in_expr_full(index, aliases, fn_mutated_params, mutated);
        }
        LValue::Member { base, .. } => {
            record_mutated_lvalue_full(base, aliases, fn_mutated_params, mutated);
        }
    }
}

fn record_mutated_in_expr_full(
    expr: &Expr,
    aliases: &HashMap<String, HashSet<String>>,
    fn_mutated_params: &HashMap<&str, HashSet<usize>>,
    mutated: &mut HashSet<String>,
) {
    match expr {
        Expr::Update { target, .. } => {
            record_mutated_lvalue_full(target, aliases, fn_mutated_params, mutated);
        }
        Expr::Member { object, .. } | Expr::Unary { expr: object, .. } => {
            record_mutated_in_expr_full(object, aliases, fn_mutated_params, mutated);
        }
        Expr::Index { target, index } => {
            record_mutated_in_expr_full(target, aliases, fn_mutated_params, mutated);
            record_mutated_in_expr_full(index, aliases, fn_mutated_params, mutated);
        }
        Expr::Call { callee, args } => {
            // `FORLICA-004`: Parser lowers `ident.push(...)` / `ident.pop()` to
            // `Expr::Call { callee: "<ident>.push" | "<ident>.pop", .. }`!
            if let Some((obj, method)) = callee.split_once('.') {
                if matches!(method, "push" | "pop") {
                    mark_mutated_with_aliases(obj, aliases, mutated);
                }
            }
            // `FORLICA-004`: Passing a reference variable (`T[]`, `bytes`, `string`, `struct`)
            // into an internal helper that mutates that parameter in place mutates the caller's buffer!
            if let Some(mut_idxs) = fn_mutated_params.get(callee.as_str()) {
                for (arg_i, arg) in args.iter().enumerate() {
                    if mut_idxs.contains(&arg_i) {
                        let mut roots = HashSet::new();
                        collect_expr_root_idents(arg, &mut roots);
                        for r in roots {
                            mark_mutated_with_aliases(&r, aliases, mutated);
                        }
                    }
                }
            }
            for a in args {
                record_mutated_in_expr_full(a, aliases, fn_mutated_params, mutated);
            }
        }
        Expr::Tuple(args) => {
            for a in args {
                record_mutated_in_expr_full(a, aliases, fn_mutated_params, mutated);
            }
        }
        Expr::MethodCall {
            receiver,
            method,
            value_opt,
            gas_opt,
            args,
        } => {
            if matches!(method.as_str(), "push" | "pop") {
                let mut roots = HashSet::new();
                collect_expr_root_idents(receiver, &mut roots);
                for r in roots {
                    mark_mutated_with_aliases(&r, aliases, mutated);
                }
            }
            record_mutated_in_expr_full(receiver, aliases, fn_mutated_params, mutated);
            if let Some(v) = value_opt {
                record_mutated_in_expr_full(v, aliases, fn_mutated_params, mutated);
            }
            if let Some(g) = gas_opt {
                record_mutated_in_expr_full(g, aliases, fn_mutated_params, mutated);
            }
            for a in args {
                record_mutated_in_expr_full(a, aliases, fn_mutated_params, mutated);
            }
        }
        Expr::Binary { lhs, rhs, .. } => {
            record_mutated_in_expr_full(lhs, aliases, fn_mutated_params, mutated);
            record_mutated_in_expr_full(rhs, aliases, fn_mutated_params, mutated);
        }
        Expr::Ternary {
            cond,
            then_expr,
            else_expr,
        } => {
            record_mutated_in_expr_full(cond, aliases, fn_mutated_params, mutated);
            record_mutated_in_expr_full(then_expr, aliases, fn_mutated_params, mutated);
            record_mutated_in_expr_full(else_expr, aliases, fn_mutated_params, mutated);
        }
        Expr::StructLit { fields, .. } => {
            for (_, v) in fields {
                record_mutated_in_expr_full(v, aliases, fn_mutated_params, mutated);
            }
        }
        Expr::NewArray { len, .. } => {
            record_mutated_in_expr_full(len, aliases, fn_mutated_params, mutated);
        }
        _ => {}
    }
}

fn record_mutated_in_stmts_full(
    stmts: &[Stmt],
    tracked_roots: &HashSet<String>,
    aliases: &mut HashMap<String, HashSet<String>>,
    fn_mutated_params: &HashMap<&str, HashSet<usize>>,
    mutated: &mut HashSet<String>,
) {
    for s in stmts {
        match s {
            Stmt::Assign { target, value, .. } => {
                record_mutated_in_expr_full(value, aliases, fn_mutated_params, mutated);
                record_mutated_lvalue_full(target, aliases, fn_mutated_params, mutated);
                if let LValue::Var(vname) = target {
                    record_alias_from_expr(vname, value, tracked_roots, aliases);
                }
            }
            Stmt::TupleAssign { targets, value } => {
                record_mutated_in_expr_full(value, aliases, fn_mutated_params, mutated);
                for t in targets {
                    if let TupleTarget::Existing(lv) = t {
                        record_mutated_lvalue_full(lv, aliases, fn_mutated_params, mutated);
                    }
                }
            }
            Stmt::Delete(lv) => record_mutated_lvalue_full(lv, aliases, fn_mutated_params, mutated),
            Stmt::If {
                cond,
                then_body,
                else_body,
            } => {
                record_mutated_in_expr_full(cond, aliases, fn_mutated_params, mutated);
                record_mutated_in_stmts_full(
                    then_body,
                    tracked_roots,
                    aliases,
                    fn_mutated_params,
                    mutated,
                );
                record_mutated_in_stmts_full(
                    else_body,
                    tracked_roots,
                    aliases,
                    fn_mutated_params,
                    mutated,
                );
            }
            Stmt::While { cond, body } | Stmt::DoWhile { body, cond } => {
                record_mutated_in_expr_full(cond, aliases, fn_mutated_params, mutated);
                record_mutated_in_stmts_full(body, tracked_roots, aliases, fn_mutated_params, mutated);
            }
            Stmt::For { body, .. }
            | Stmt::Block(body)
            | Stmt::Unchecked(body)
            | Stmt::Defer { body, .. } => {
                record_mutated_in_stmts_full(body, tracked_roots, aliases, fn_mutated_params, mutated);
            }
            Stmt::GeneralFor {
                init,
                cond,
                post,
                body,
            } => {
                if let Some(i) = init {
                    record_mutated_in_stmts_full(
                        std::slice::from_ref(i.as_ref()),
                        tracked_roots,
                        aliases,
                        fn_mutated_params,
                        mutated,
                    );
                }
                if let Some(c) = cond {
                    record_mutated_in_expr_full(c, aliases, fn_mutated_params, mutated);
                }
                if let Some(p) = post {
                    record_mutated_in_stmts_full(
                        std::slice::from_ref(p.as_ref()),
                        tracked_roots,
                        aliases,
                        fn_mutated_params,
                        mutated,
                    );
                }
                record_mutated_in_stmts_full(body, tracked_roots, aliases, fn_mutated_params, mutated);
            }
            Stmt::TryCatch {
                call,
                then_body,
                catch_clauses,
                ..
            } => {
                record_mutated_in_expr_full(call, aliases, fn_mutated_params, mutated);
                record_mutated_in_stmts_full(
                    then_body,
                    tracked_roots,
                    aliases,
                    fn_mutated_params,
                    mutated,
                );
                for cl in catch_clauses {
                    match cl {
                        CatchClause::Error { body, .. }
                        | CatchClause::Bytes { body, .. }
                        | CatchClause::Any { body } => record_mutated_in_stmts_full(
                            body,
                            tracked_roots,
                            aliases,
                            fn_mutated_params,
                            mutated,
                        ),
                    }
                }
            }
            Stmt::VarDecl { name, init: Some(e), .. } => {
                record_mutated_in_expr_full(e, aliases, fn_mutated_params, mutated);
                record_alias_from_expr(name, e, tracked_roots, aliases);
            }
            Stmt::Return(Some(e))
            | Stmt::ExprStmt(e)
            | Stmt::Require { cond: e, .. }
            | Stmt::Assert { cond: e } => {
                record_mutated_in_expr_full(e, aliases, fn_mutated_params, mutated);
            }
            Stmt::Emit { args, .. } | Stmt::RevertCustom { args, .. } => {
                for a in args {
                    record_mutated_in_expr_full(a, aliases, fn_mutated_params, mutated);
                }
            }
            _ => {}
        }
    }
}

fn expr_unconditionally_commits_param(
    cond: &Expr,
    param_name: &str,
    bound_names: &HashSet<&str>,
    aliases: &HashMap<String, HashSet<String>>,
    fn_mutated_params: &HashMap<&str, HashSet<usize>>,
    mutated: &HashSet<String>,
) -> bool {
    match cond {
        Expr::Binary {
            op: BinaryOp::And,
            lhs,
            rhs,
        } => {
            if expr_unconditionally_commits_param(
                lhs,
                param_name,
                bound_names,
                aliases,
                fn_mutated_params,
                mutated,
            ) {
                return true;
            }
            if expr_has_impure_call_or_mutation(lhs) {
                return false;
            }
            let mut after_lhs = mutated.clone();
            record_mutated_in_expr_full(lhs, aliases, fn_mutated_params, &mut after_lhs);
            expr_unconditionally_commits_param(
                rhs,
                param_name,
                bound_names,
                aliases,
                fn_mutated_params,
                &after_lhs,
            )
        }
        Expr::Binary {
            op: BinaryOp::Eq,
            lhs,
            rhs,
        } => {
            let check_pair = |bound_side: &Expr, hash_side: &Expr| -> bool {
                let Expr::Ident(bname) = bound_side else {
                    return false;
                };
                bound_names.contains(bname.as_str())
                    && !mutated.contains(bname.as_str())
                    && is_crypto_hash_binding_param(hash_side, param_name, mutated)
            };
            check_pair(lhs, rhs) || check_pair(rhs, lhs)
        }
        _ => false,
    }
}

fn expr_has_impure_call_or_mutation(expr: &Expr) -> bool {
    match expr {
        Expr::Update { .. } => true,
        Expr::Call { callee, args } => {
            let is_known_pure = matches!(
                callee.as_str(),
                "crypto.poseidon2"
                    | "crypto.poseidon2Compress"
                    | "poseidon2"
                    | "poseidon2Compress"
                    | "sha3"
                    | "keccak256"
                    | "crypto.blake3"
                    | "blake3"
                    | "abi.encode"
                    | "abi.encodePacked"
                    | "bytes.concat"
                    | "string.concat"
                    | "bytes"
                    | "string"
                    | "bool"
                    | "tag32"
                    | "bytes4"
                    | "bytes32"
                    | "uint8"
                    | "uint16"
                    | "uint32"
                    | "uint64"
                    | "uint128"
                    | "uint256"
                    | "int8"
                    | "int16"
                    | "int32"
                    | "int64"
                    | "int128"
                    | "int256"
            );
            !is_known_pure || args.iter().any(expr_has_impure_call_or_mutation)
        }
        Expr::MethodCall { .. } => true,
        Expr::Member { object, .. } | Expr::Unary { expr: object, .. } => {
            expr_has_impure_call_or_mutation(object)
        }
        Expr::Index { target, index } => {
            expr_has_impure_call_or_mutation(target) || expr_has_impure_call_or_mutation(index)
        }
        Expr::Binary { lhs, rhs, .. } => {
            expr_has_impure_call_or_mutation(lhs) || expr_has_impure_call_or_mutation(rhs)
        }
        Expr::Ternary {
            cond,
            then_expr,
            else_expr,
        } => {
            expr_has_impure_call_or_mutation(cond)
                || expr_has_impure_call_or_mutation(then_expr)
                || expr_has_impure_call_or_mutation(else_expr)
        }
        Expr::Tuple(args) => args.iter().any(expr_has_impure_call_or_mutation),
        Expr::StructLit { fields, .. } => {
            fields.iter().any(|(_, v)| expr_has_impure_call_or_mutation(v))
        }
        Expr::NewArray { len, .. } => expr_has_impure_call_or_mutation(len),
        _ => false,
    }
}

fn is_crypto_hash_binding_param(
    expr: &Expr,
    param_name: &str,
    mutated: &HashSet<String>,
) -> bool {
    let Expr::Call { callee, args } = expr else {
        return false;
    };
    let is_hash = matches!(
        callee.as_str(),
        "crypto.poseidon2"
            | "crypto.poseidon2Compress"
            | "poseidon2"
            | "poseidon2Compress"
            | "sha3"
            | "keccak256"
            | "crypto.blake3"
    );
    if !is_hash {
        return false;
    }
    args.iter()
        .any(|a| hash_arg_binds_param(a, param_name, mutated))
}

fn hash_arg_binds_param(expr: &Expr, param_name: &str, mutated: &HashSet<String>) -> bool {
    match expr {
        Expr::Ident(n) => n == param_name && !mutated.contains(param_name),
        Expr::Call { callee, args }
            if matches!(
                callee.as_str(),
                "crypto.poseidon2"
                    | "crypto.poseidon2Compress"
                    | "poseidon2"
                    | "poseidon2Compress"
                    | "sha3"
                    | "keccak256"
                    | "crypto.blake3"
                    | "abi.encode"
                    | "bytes"
                    | "string"
            ) =>
        {
            args.iter()
                .any(|a| hash_arg_binds_param(a, param_name, mutated))
        }
        Expr::Call { callee, args }
            if matches!(
                callee.as_str(),
                "abi.encodePacked" | "bytes.concat" | "string.concat"
            ) && args.len() == 1 =>
        {
            hash_arg_binds_param(&args[0], param_name, mutated)
        }
        _ => false,
    }
}

#[cfg(test)]
mod forlica_004_push_pop_unit_tests {
    use super::*;

    fn mk_commit_req(param: &str) -> Stmt {
        Stmt::Require {
            cond: Expr::Binary {
                op: BinaryOp::Eq,
                lhs: Box::new(Expr::Ident("auxHash".into())),
                rhs: Box::new(Expr::Call {
                    callee: "crypto.poseidon2".into(),
                    args: vec![Expr::Call {
                        callee: "abi.encode".into(),
                        args: vec![Expr::Ident(param.into())],
                    }],
                }),
            },
            reason: "bad aux".into(),
        }
    }

    #[test]
    fn expr_call_push_and_pop_mark_committed_param_mutated() {
        let bound: HashSet<&str> = ["auxHash"].into_iter().collect();
        let asm_fns: HashSet<&str> = HashSet::new();
        let mut_params: HashMap<&str, HashSet<usize>> = HashMap::new();

        // Baseline: unmodified `amounts` followed by commitment `require` passes.
        assert!(is_dynamic_param_committed_in_settlement(
            &[mk_commit_req("amounts")],
            "amounts",
            &bound,
            &asm_fns,
            &mut_params,
        ));

        // `amounts.push(1)` parsed as `Expr::Call { callee: "amounts.push" }` MUST fail!
        let push_stmt = Stmt::ExprStmt(Expr::Call {
            callee: "amounts.push".into(),
            args: vec![Expr::IntLit("1".into())],
        });
        assert!(
            !is_dynamic_param_committed_in_settlement(
                &[push_stmt, mk_commit_req("amounts")],
                "amounts",
                &bound,
                &asm_fns,
                &mut_params,
            ),
            "FORLICA-004: amounts.push(1) before commitment require MUST mark amounts mutated"
        );

        // `amounts.pop()` parsed as `Expr::Call { callee: "amounts.pop" }` MUST fail!
        let pop_stmt = Stmt::ExprStmt(Expr::Call {
            callee: "amounts.pop".into(),
            args: vec![],
        });
        assert!(
            !is_dynamic_param_committed_in_settlement(
                &[pop_stmt, mk_commit_req("amounts")],
                "amounts",
                &bound,
                &asm_fns,
                &mut_params,
            ),
            "FORLICA-004: amounts.pop() before commitment require MUST mark amounts mutated"
        );

        // Chained `Expr::MethodCall { receiver: amounts[0], method: "push" }` MUST also fail!
        let mcall_push = Stmt::ExprStmt(Expr::MethodCall {
            receiver: Box::new(Expr::Index {
                target: Box::new(Expr::Ident("amounts".into())),
                index: Box::new(Expr::IntLit("0".into())),
            }),
            method: "push".into(),
            value_opt: None,
            gas_opt: None,
            args: vec![Expr::IntLit("7".into())],
        });
        assert!(
            !is_dynamic_param_committed_in_settlement(
                &[mcall_push, mk_commit_req("amounts")],
                "amounts",
                &bound,
                &asm_fns,
                &mut_params,
            ),
            "FORLICA-004: MethodCall amounts[0].push(7) before commitment require MUST mark amounts mutated"
        );
    }
}
