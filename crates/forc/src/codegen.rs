//! Direct Forlica (`.for`) -> Deterministic Integer-Only WebAssembly Component (`fort:contract@0.1.0`) codegen.
//!
//! Zero floating-point opcodes, zero external compiler dependencies (`rustc` NOT required).
//! Emits a pure integer core Wasm module (with full checked 256-bit `uint256`/`int256` limb
//! arithmetic, FIP-4 4-byte SHA3-256 dispatch, and FRC-165 interface introspection), embeds the
//! Fortitude WIT metadata, and wraps it into a validated WASI Preview 2 Component via `wit-component`.

use crate::abi::{
    canonical_signature, collect_supported_interfaces, interface_id_of, public_abi_params,
    public_getter_signature,
};
use crate::ast::*;
use crate::circuit::{CompiledForlicaCircuit, PublicBinding};
use crate::{
    layout::{width, Field},
    StorageTarget,
};
use anyhow::{anyhow, bail, Context, Result};
use fort_crypto::{
    fip4_selector, koala_digest_to_bytes32, koala_empty_note_tree_root_bytes,
    koala_empty_subtree_hashes, sha3_256, KOALA_TREE_DEPTH, L2_STMT_MAGIC_V2,
};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use wasm_encoder::{CustomSection, Section};
use wit_component::{ComponentEncoder, StringEncoding};
use wit_parser::Resolve;

const WIT_CHAIN_STATE: &str = include_str!("../../../wit/deps/chain-state/chain-state.wit");
const WIT_CHAIN_CTX: &str = include_str!("../../../wit/deps/chain-ctx/chain-ctx.wit");
const WIT_CRYPTO_PQ: &str = include_str!("../../../wit/deps/crypto-pq/crypto-pq.wit");
const WIT_CONTRACT: &str = include_str!("../../../wit/contract.wit");

#[derive(Debug, Clone)]
pub struct GeneratedArtifact {
    pub wat: String,
    pub core_wasm: Vec<u8>,
    pub component_wasm: Vec<u8>,
    pub deferred_opcodes: Vec<crate::abi::DeferredOpcodeAbi>,
}

/// Compile a parsed contract from `unit` into a deployable `fort:contract@0.1.0` WASI P2 Component.
pub fn generate_component(unit: &SourceUnit, contract: &ContractDecl) -> Result<GeneratedArtifact> {
    let circuits = crate::circuit::compile_contract_circuits(contract)?;
    generate_for(unit, contract, StorageTarget::Legacy, &[], &circuits)
}

pub(crate) fn generate_for(
    unit: &SourceUnit,
    contract: &ContractDecl,
    target: StorageTarget,
    layout: &[Field],
    circuits: &[CompiledForlicaCircuit],
) -> Result<GeneratedArtifact> {
    let mut cg = Codegen::new(unit, contract, target == StorageTarget::Slots, layout, circuits);
    let wat = cg.emit_module()?;
    let core_wasm_raw =
        wat::parse_str(&wat).with_context(|| format!("forc internal WAT error:\n{wat}"))?;
    let mut core_wasm = strip_name_custom_sections(&core_wasm_raw)?;

    // Parse embedded Fortitude WIT world and attach `component-type` custom section.
    let mut resolve = Resolve::new();
    let _ = resolve.push_str("chain-state.wit", WIT_CHAIN_STATE)?;
    let _ = resolve.push_str("chain-ctx.wit", WIT_CHAIN_CTX)?;
    let _ = resolve.push_str("crypto-pq.wit", WIT_CRYPTO_PQ)?;
    if !cg.slots && cg.uses_custody_notes {
        bail!("FIP-115 Mode B custody-notes requires `--storage slots`");
    }
    if !cg.slots && cg.uses_custody {
        bail!("FIP-115 custody requires `--storage slots`");
    }
    let world_name = if cg.uses_deferred || cg.uses_deferred_cancel || cg.uses_deferred_is_pending {
        if cg.slots {
            "contract-v15"
        } else {
            "contract-v15-kv"
        }
    } else if cg.uses_custody_notes {
        "contract-v13"
    } else if cg.uses_custody {
        "contract-custody"
    } else if cg.slots {
        "contract-slots"
    } else {
        "contract"
    };
    let contract_pkg_id = resolve.push_str("contract.wit", WIT_CONTRACT)?;
    let world_id = resolve.select_world(&[contract_pkg_id], Some(world_name))?;

    let meta =
        wit_component::metadata::encode(&resolve, world_id, StringEncoding::UTF8, None, false)?;
    CustomSection {
        name: Cow::Borrowed("component-type:forc"),
        data: Cow::Borrowed(&meta),
    }
    .append_to(&mut core_wasm);

    let component_wasm = ComponentEncoder::default()
        .module(&core_wasm)?
        .validate(true)
        .encode()
        .context("wit-component failed to encode Forlica contract component")?;

    let deferred_opcodes = cg
        .deferred_sites
        .iter()
        .map(|s| crate::abi::DeferredOpcodeAbi {
            enclosing_function: s.enclosing_fn.clone(),
            fn_local_index: s.fn_local_index,
            capture_types: s
                .captures
                .iter()
                .map(|(_, ty)| ty.canonical_fip4())
                .collect(),
            captures: s
                .captures
                .iter()
                .map(|(name, ty)| (name.clone(), ty.canonical_fip4()))
                .collect(),
            body_opcode: format!("0x{:08x}", s.body_opcode),
            guard_opcode: s.guard_opcode.map(|op| format!("0x{:08x}", op)),
        })
        .collect();

    Ok(GeneratedArtifact {
        wat,
        core_wasm,
        component_wasm,
        deferred_opcodes,
    })
}

/// Parse a decimal or `0x` hex integer literal up to 256 bits into 4 little-endian `u64` limbs.
pub fn parse_u256_limbs(lit: &str) -> Result<[u64; 4]> {
    let s = lit.trim();
    if let Some(hex_part) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        if hex_part.is_empty() || hex_part.len() > 64 {
            bail!("hex literal out of 256-bit range: {lit}");
        }
        let mut padded = vec![b'0'; 64 - hex_part.len()];
        padded.extend_from_slice(hex_part.as_bytes());
        let bytes = hex::decode(&padded).map_err(|e| anyhow!("invalid hex literal {lit}: {e}"))?;
        // hex is big-endian -> convert to little-endian limbs
        let mut le = [0u8; 32];
        for i in 0..32 {
            le[i] = bytes[31 - i];
        }
        Ok([
            u64::from_le_bytes(le[0..8].try_into().unwrap()),
            u64::from_le_bytes(le[8..16].try_into().unwrap()),
            u64::from_le_bytes(le[16..24].try_into().unwrap()),
            u64::from_le_bytes(le[24..32].try_into().unwrap()),
        ])
    } else {
        let mut limbs = [0u64; 4];
        for ch in s.chars() {
            let d = ch
                .to_digit(10)
                .ok_or_else(|| anyhow!("invalid decimal literal: {lit}"))?
                as u128;
            let mut carry = d;
            for limb in &mut limbs {
                let v = (*limb as u128) * 10 + carry;
                *limb = v as u64;
                carry = v >> 64;
            }
            if carry != 0 {
                bail!("decimal literal exceeds uint256 range: {lit}");
            }
        }
        Ok(limbs)
    }
}

/// Deterministically strips unreachable top-level `(func $name ...)` helper definitions from the
/// generated WAT runtime preamble via exact transitive call-graph reachability from `roots` and
/// exported helpers (e.g. `cabi_realloc`).
fn prune_unused_wat_helpers(helpers_wat: &str, roots: &[&str]) -> String {
    fn is_wat_id_byte(b: u8) -> bool {
        b.is_ascii_graphic() && !matches!(b, b'(' | b')' | b'"' | b';')
    }

    fn collect_wat_calls(src: &str, out: &mut HashSet<String>) {
        let bytes = src.as_bytes();
        let n = bytes.len();
        let mut i = 0usize;
        while i < n {
            match bytes[i] {
                b';' if i + 1 < n && bytes[i + 1] == b';' => {
                    i += 2;
                    while i < n && bytes[i] != b'\n' {
                        i += 1;
                    }
                }
                b'"' => {
                    i += 1;
                    while i < n {
                        if bytes[i] == b'\\' {
                            i += 2;
                        } else if bytes[i] == b'"' {
                            i += 1;
                            break;
                        } else {
                            i += 1;
                        }
                    }
                }
                b'c' if i + 4 <= n
                    && &bytes[i..i + 4] == b"call"
                    && (i == 0 || !is_wat_id_byte(bytes[i - 1]))
                    && (i + 4 == n || bytes[i + 4].is_ascii_whitespace()) =>
                {
                    let mut j = i + 4;
                    while j < n && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if j < n && bytes[j] == b'$' {
                        let start = j;
                        j += 1;
                        while j < n && is_wat_id_byte(bytes[j]) {
                            j += 1;
                        }
                        if j > start + 1 {
                            out.insert(src[start..j].to_string());
                        }
                        i = j;
                    } else {
                        i += 4;
                    }
                }
                _ => i += 1,
            }
        }
    }

    // Parse top-level S-expressions in `helpers_wat`
    struct Chunk<'a> {
        name: Option<String>,
        always_keep: bool,
        text: &'a str,
    }
    let mut chunks: Vec<Chunk<'_>> = Vec::new();
    let bytes = helpers_wat.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    while i < n {
        // Skip whitespace and line comments between top-level items
        while i < n {
            if bytes[i].is_ascii_whitespace() {
                i += 1;
            } else if bytes[i] == b';' && i + 1 < n && bytes[i + 1] == b';' {
                i += 2;
                while i < n && bytes[i] != b'\n' {
                    i += 1;
                }
            } else {
                break;
            }
        }
        if i >= n {
            break;
        }
        if bytes[i] != b'(' {
            // Unexpected raw text: fall back to unpruned helpers_wat cleanly
            return helpers_wat.to_string();
        }
        let start = i;
        let mut depth = 0i32;
        while i < n {
            match bytes[i] {
                b';' if i + 1 < n && bytes[i + 1] == b';' => {
                    i += 2;
                    while i < n && bytes[i] != b'\n' {
                        i += 1;
                    }
                }
                b'"' => {
                    i += 1;
                    while i < n {
                        if bytes[i] == b'\\' {
                            i += 2;
                        } else if bytes[i] == b'"' {
                            i += 1;
                            break;
                        } else {
                            i += 1;
                        }
                    }
                }
                b'(' => {
                    depth += 1;
                    i += 1;
                }
                b')' => {
                    depth -= 1;
                    i += 1;
                    if depth == 0 {
                        break;
                    }
                }
                _ => i += 1,
            }
        }
        if depth != 0 {
            return helpers_wat.to_string();
        }
        let text = &helpers_wat[start..i];
        let mut name = None;
        let mut always_keep = true;
        if let Some(rest) = text.strip_prefix("(func") {
            let trimmed = rest.trim_start();
            if trimmed.starts_with('$') {
                let end = trimmed
                    .as_bytes()
                    .iter()
                    .position(|&b| !is_wat_id_byte(b))
                    .unwrap_or(trimmed.len());
                name = Some(trimmed[..end].to_string());
                always_keep = text.contains("(export ");
            }
        }
        chunks.push(Chunk {
            name,
            always_keep,
            text,
        });
    }

    let mut by_name: HashMap<&str, usize> = HashMap::new();
    for (idx, c) in chunks.iter().enumerate() {
        if let Some(ref nm) = c.name {
            by_name.insert(nm.as_str(), idx);
        }
    }

    let mut reachable: HashSet<String> = HashSet::new();
    for root in roots {
        collect_wat_calls(root, &mut reachable);
    }
    for c in &chunks {
        if c.always_keep {
            collect_wat_calls(c.text, &mut reachable);
        }
    }

    let mut queue: std::collections::VecDeque<String> = reachable.iter().cloned().collect();
    while let Some(callee) = queue.pop_front() {
        if let Some(&idx) = by_name.get(callee.as_str()) {
            let mut newly = HashSet::new();
            collect_wat_calls(chunks[idx].text, &mut newly);
            for next in newly {
                if reachable.insert(next.clone()) {
                    queue.push_back(next);
                }
            }
        }
    }

    let mut out = String::with_capacity(helpers_wat.len());
    for c in &chunks {
        let keep = c.always_keep
            || c.name
                .as_deref()
                .is_some_and(|nm| reachable.contains(nm));
        if keep {
            out.push_str("  ");
            out.push_str(c.text);
            out.push('\n');
        }
    }
    out
}

/// Wasm value type category used by `forc` codegen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ValRep {
    I64, // bool, u8..u64, i8..i64, bytes4
    I32, // heap ptr to: uint256/int256 (32B), tag32/bytes32 (32B), string/bytes ([u32 len, data])
}

fn val_rep(ty: &Type) -> ValRep {
    if ty.is_scalar_int() {
        ValRep::I64
    } else {
        ValRep::I32
    }
}

fn wasm_ty(ty: &Type) -> &'static str {
    match val_rep(ty) {
        ValRep::I64 => "i64",
        ValRep::I32 => "i32",
    }
}

#[derive(Debug, Clone)]
struct DeferredContinuationSpec {
    index: u32,
    enclosing_fn: String,
    fn_local_index: u32,
    guard_opcode: Option<u32>,
    body_opcode: u32,
    captures: Vec<(String, Type)>,
    guard: Option<Expr>,
    body: Vec<Stmt>,
}

struct Codegen<'a> {
    slots: bool,
    layout: &'a [Field],
    unit: &'a SourceUnit,
    contract: &'a ContractDecl,
    /// Static data buffer placed starting at offset 0x0100.
    data: Vec<u8>,
    data_dedup: HashMap<Vec<u8>, (u32, u32)>,
    state_vars: HashMap<String, StateVarDecl>,
    func_sigs: HashMap<String, FunctionSig>,
    events: HashMap<String, EventDecl>,
    label_counter: usize,
    /// Extra per-function Wasm locals allocated on demand (eliminates linear memory scratch collisions `[FORC-C05]`).
    extra_locals: Vec<String>,
    /// Mutability of the currently emitting function (`[FORC-H04]`).
    current_mutability: Mutability,
    /// Return type of the currently emitting function (for `Expr::Update` revert guards).
    current_ret_ty: Option<Type>,
    /// Whether codegen is currently inside the constructor (`[FORC-H04]`).
    in_constructor: bool,
    /// Whether codegen is currently inside a `shielded` function (`FORLICA-009`).
    in_shielded_fn: bool,
    /// Name of the currently emitting `shielded` function (used when emitting STARK verify at `Stmt::CircuitBlock`).
    current_shielded_fn: Option<String>,
    /// Name of the trailing `bytes` STARK proof parameter in the currently emitting `shielded` function (`FORLICA-005`).
    current_proof_param: Option<String>,
    /// Tracks that `Stmt::CircuitBlock` emitted STARK proof verification exactly once per shielded function.
    emitted_circuit_verify: bool,
    /// Compiled FIP-114 Level 2 circuits keyed by function name.
    circuits: HashMap<String, CompiledForlicaCircuit>,
    /// Interned revert message `(ptr, len)` for dynamic ABI length > u16::MAX (`[FORC-02]`).
    err_len16: (u32, u32),
    /// Interned revert message `(ptr, len)` for invalid `tag40` contract+chain checksum.
    err_tag40: (u32, u32),
    // On-demand host import flags (FIP-114 Level 1/2, FIP-1967, tag40, and zero-caller-tag privacy!)
    uses_caller_tag: bool,
    uses_caller_tag40: bool,
    uses_verify_tag40: bool,
    uses_derive_tag40: bool,
    uses_b40: bool,
    uses_chain_id: bool,
    uses_poseidon2_hash: bool,
    uses_poseidon2_compress: bool,
    uses_verify_stark: bool,
    uses_l2_limbs: bool,
    uses_shielded_mapping: bool,
    uses_attached_cm: bool,
    uses_disclosed_val: bool,
    uses_emit_shielded: bool,
    uses_delegate_call: bool,
    // v0.8.0 (Protocol V13 & Solidity 0.8.x parity) on-demand flags & state
    unchecked_depth: usize,
    loop_stack: Vec<(String, String)>,
    uses_unchecked_wide: bool,
    uses_wide_bit: bool,
    uses_wide_shift: bool,
    uses_b32_lt: bool,
    uses_nonpow2_wide: bool,
    uses_exp: bool,
    uses_call_contract: bool,
    uses_call_contract_gas: bool,
    uses_static_call: bool,
    uses_static_call_gas: bool,
    uses_delegate_call_gas: bool,
    uses_clone_contract: bool,
    uses_init_cloned: bool,
    uses_blake3: bool,
    uses_mldsa65: bool,
    uses_mldsa87: bool,
    uses_slh_dsa: bool,
    uses_custody: bool,
    uses_custody_emit_sealed: bool,
    uses_custody_notes: bool,
    uses_deferred: bool,
    uses_deferred_cancel: bool,
    uses_deferred_is_pending: bool,
    deferred_sites: Vec<DeferredContinuationSpec>,
    used_selectors: HashSet<u32>,
    declared_locals: HashSet<String>,
    in_deferred_body: bool,
    current_fn_scope: String,
    current_fn_defer_idx: u32,
    // Solidity (.sol) & inline Yul assembly -> Solid IR on-demand flags
    uses_keccak256: bool,
    uses_yul: bool,
    uses_yul_call: bool,
    uses_yul_staticcall: bool,
    uses_yul_delegatecall: bool,
    uses_yul_tstorage: bool,
    uses_yul_log: bool,
    yul_funcs_wat: String,
}

impl<'a> Codegen<'a> {
    fn new(
        unit: &'a SourceUnit,
        contract: &'a ContractDecl,
        slots: bool,
        layout: &'a [Field],
        circuits_slice: &[CompiledForlicaCircuit],
    ) -> Self {
        let mut circuits = HashMap::new();
        for c in circuits_slice {
            circuits.insert(c.function_name.clone(), c.clone());
        }
        let mut state_vars = HashMap::new();
        for sv in &contract.state_vars {
            state_vars.insert(sv.name.clone(), sv.clone());
        }
        let mut func_sigs = HashMap::new();
        for f in &contract.functions {
            func_sigs.insert(f.sig.name.clone(), f.sig.clone());
        }
        let mut events = HashMap::new();
        for base in &contract.bases {
            if let Some(iface) = unit.interfaces.iter().find(|i| &i.name == base) {
                for ev in &iface.events {
                    events.insert(ev.name.clone(), ev.clone());
                }
            }
        }
        for ev in &contract.events {
            events.insert(ev.name.clone(), ev.clone());
        }
        Self {
            slots,
            layout,
            unit,
            contract,
            data: Vec::new(),
            data_dedup: HashMap::new(),
            state_vars,
            func_sigs,
            events,
            label_counter: 0,
            extra_locals: Vec::new(),
            current_mutability: Mutability::Mutable,
            current_ret_ty: None,
            in_constructor: false,
            in_shielded_fn: false,
            current_shielded_fn: None,
            current_proof_param: None,
            emitted_circuit_verify: false,
            err_len16: (0, 0),
            err_tag40: (0, 0),
            circuits,
            uses_caller_tag: false,
            uses_caller_tag40: false,
            uses_verify_tag40: false,
            uses_derive_tag40: false,
            uses_b40: false,
            uses_chain_id: false,
            uses_poseidon2_hash: false,
            uses_poseidon2_compress: false,
            uses_verify_stark: false,
            uses_l2_limbs: false,
            uses_shielded_mapping: false,
            uses_attached_cm: false,
            uses_disclosed_val: false,
            uses_emit_shielded: false,
            uses_delegate_call: false,
            unchecked_depth: 0,
            loop_stack: Vec::new(),
            uses_unchecked_wide: false,
            uses_wide_bit: false,
            uses_wide_shift: false,
            uses_b32_lt: false,
            uses_nonpow2_wide: false,
            uses_exp: false,
            uses_call_contract: false,
            uses_call_contract_gas: false,
            uses_static_call: false,
            uses_static_call_gas: false,
            uses_delegate_call_gas: false,
            uses_clone_contract: false,
            uses_init_cloned: false,
            uses_blake3: false,
            uses_mldsa65: false,
            uses_mldsa87: false,
            uses_slh_dsa: false,
            uses_custody: false,
            uses_custody_emit_sealed: false,
            uses_custody_notes: false,
            uses_deferred: false,
            uses_deferred_cancel: false,
            uses_deferred_is_pending: false,
            deferred_sites: Vec::new(),
            used_selectors: HashSet::new(),
            declared_locals: HashSet::new(),
            in_deferred_body: false,
            current_fn_scope: String::new(),
            current_fn_defer_idx: 0,
            uses_keccak256: false,
            uses_yul: false,
            uses_yul_call: false,
            uses_yul_staticcall: false,
            uses_yul_delegatecall: false,
            uses_yul_tstorage: false,
            uses_yul_log: false,
            yul_funcs_wat: String::new(),
        }
    }

    fn next_label(&mut self, prefix: &str) -> String {
        self.label_counter += 1;
        format!("${prefix}_{}", self.label_counter)
    }

    fn alloc_extra_local(&mut self, prefix: &str, wasm_t: &str) -> String {
        let name = self.next_label(prefix);
        self.extra_locals.push(format!("    (local {name} {wasm_t})\n"));
        name
    }

    fn check_can_write_state(&self, op: &str) -> Result<()> {
        if matches!(self.current_mutability, Mutability::View | Mutability::Pure) {
            bail!(
                "{op} is forbidden inside {:?} function",
                self.current_mutability
            );
        }
        Ok(())
    }

    fn check_can_read_state(&self, op: &str) -> Result<()> {
        if self.current_mutability == Mutability::Pure {
            bail!("{op} is forbidden inside Pure function");
        }
        Ok(())
    }

    /// Intern static bytes in linear memory (starting at `0x0100`) and return `(ptr, len)`.
    fn intern_bytes(&mut self, bytes: &[u8]) -> (u32, u32) {
        if let Some(&loc) = self.data_dedup.get(bytes) {
            return loc;
        }
        let base = 0x0100u32 + self.data.len() as u32;
        self.data.extend_from_slice(bytes);
        let loc = (base, bytes.len() as u32);
        self.data_dedup.insert(bytes.to_vec(), loc);
        loc
    }

    fn intern_str(&mut self, s: &str) -> (u32, u32) {
        self.intern_bytes(s.as_bytes())
    }

    fn is_frc20_contract(&self) -> bool {
        self.contract.bases.iter().any(|b| b == "IFRC20")
    }

    /// Canonical storage key for a scalar/string state variable (`[P1-07]`):
    /// aligns `IFRC20` contracts 1-for-1 with the canonical FRC-20 storage layout (`m:name`,
    /// `m:sym`, `m:dec`, `m:icon`, `m:supply`) so RPC storage reads, SDK reads, and contract getters
    /// agree bit-for-bit across Rust and Forlica contracts!
    fn state_var_storage_key(&self, name: &str) -> String {
        if self.is_frc20_contract() {
            match name {
                "name" => return "m:name".into(),
                "symbol" => return "m:sym".into(),
                "decimals" => return "m:dec".into(),
                "iconUrl" => return "m:icon".into(),
                "totalSupply" => return "m:supply".into(),
                _ => {}
            }
        }
        format!("for:v:{name}")
    }

    /// Canonical storage prefix & separator for mappings (`[P1-07]`):
    /// aligns `IFRC20` `balanceOf` -> `b:<tag32>` and `allowance` -> `a:<owner><spender>`.
    fn mapping_storage_prefix_and_sep(&self, map_name: &str) -> (String, String) {
        if self.is_frc20_contract() {
            match map_name {
                "balanceOf" => return ("b:".into(), String::new()),
                "allowance" => return ("a:".into(), String::new()),
                _ => {}
            }
        }
        (format!("for:m:{map_name}:"), ":".into())
    }

    fn push_slot(&mut self, out: &mut String, name: &str) -> Result<usize> {
        let f = self
            .layout
            .iter()
            .find(|f| f.name == name)
            .context("unknown state field")?;
        let mut key = [0; 32];
        key[24..].copy_from_slice(&f.slot.to_be_bytes());
        let p = self.intern_bytes(&key).0;
        writeln!(out, "    (i32.const {p})")?;
        Ok(f.offset)
    }

    fn read_word(&mut self, out: &mut String, ty: &Type, offset: usize) -> Result<()> {
        if *ty == Type::Tag40 {
            self.uses_derive_tag40 = true;
            self.uses_b40 = true;
            writeln!(out, "    (call $get_word)\n    (call $host_derive_tag40_self)")?;
        } else if ty.is_dynamic() {
            writeln!(out, "    (call $get_bytes)")?;
        } else if ty.is_bytes32_like() {
            writeln!(out, "    (call $get_word)")?;
        } else if offset == 0 && matches!(ty, Type::Uint(64)) {
            writeln!(out, "    (call $get_u64)")?;
        } else if offset == 0 && matches!(ty, Type::Uint(8) | Type::Bool) {
            writeln!(out, "    (call $get_u8)")?;
        } else if offset == 0 && matches!(ty, Type::Uint(128)) {
            writeln!(out, "    (call $get_u128)")?;
        } else {
            let n = width(ty)?;
            writeln!(
                out,
                "    (i32.const {}) (i32.const {n}) (i32.const {}) (call $field)",
                32 - offset - n,
                ty.is_signed() as u8
            )?;
            if ty.is_scalar_int() {
                writeln!(out, "    (i64.load)")?;
            }
        }
        Ok(())
    }

    fn write_word(&self, out: &mut String, ty: &Type, offset: usize) -> Result<()> {
        if *ty == Type::Tag40 || ty.is_bytes32_like() {
            writeln!(out, "    (call $put_word)")?;
        } else if ty.is_dynamic() {
            writeln!(out, "    (call $put_bytes)")?;
        } else if offset == 0 && matches!(ty, Type::Uint(64)) {
            writeln!(out, "    (call $put_u64)")?;
        } else if offset == 0 && matches!(ty, Type::Uint(8) | Type::Bool) {
            writeln!(out, "    (call $put_u8)")?;
        } else if offset == 0 && matches!(ty, Type::Uint(128)) {
            writeln!(out, "    (call $put_u128)")?;
        } else {
            let n = width(ty)?;
            if ty.is_scalar_int() {
                writeln!(out, "    (call $u256_from_u64)")?;
            }
            writeln!(
                out,
                "    (i32.const {}) (i32.const {n}) (call $set_field)",
                32 - offset - n
            )?;
        }
        Ok(())
    }

    fn map_step(&self, out: &mut String, ty: &Type) -> Result<()> {
        if matches!(ty, Type::String | Type::Bytes) {
            writeln!(
                out,
                "    (local.set $tmp_i32)\n    (call $hash_sha3 (i32.add (local.get $tmp_i32) (i32.const 4)) (i32.load (local.get $tmp_i32)))\n    (call $child)"
            )?;
            return Ok(());
        }
        if matches!(ty, Type::Uint(64)) {
            writeln!(out, "    (call $child_u64)")?;
            return Ok(());
        }
        if matches!(ty, Type::Uint(8)) {
            writeln!(out, "    (call $child_u8)")?;
            return Ok(());
        }
        if *ty != Type::Tag40 && !ty.is_bytes32_like() {
            let n = width(ty)?;
            // `FORLICA-012`: `FixedBytes(1..=8)` (like `bytes4`) are left-aligned at offset 0.
            let pos = if matches!(ty, Type::Bytes4 | Type::FixedBytes(1..=8)) {
                0
            } else {
                32 - n
            };
            if ty.is_scalar_int() {
                writeln!(out, "    (call $u256_from_u64)")?;
            }
            writeln!(
                out,
                "    (i32.const {pos}) (i32.const {n}) (i32.const {}) (call $key_word)",
                ty.is_signed() as u8
            )?;
        }
        writeln!(out, "    (call $child)")?;
        Ok(())
    }

    fn emit_module(&mut self) -> Result<String> {
        // Validate contract-level invariants (`[FORC-M03]`):
        // - No duplicate state variable names
        // - No duplicate/overloaded or reserved function names
        // - No duplicate 4-byte FIP-4 method selectors
        let mut seen_sv = HashSet::new();
        for sv in &self.contract.state_vars {
            if !seen_sv.insert(&sv.name) {
                bail!("duplicate state variable `{}`", sv.name);
            }
        }
        let mut seen_fn_names = HashSet::new();
        for f in &self.contract.functions {
            if matches!(
                f.sig.name.as_str(),
                "execute" | "init" | "fallback" | "cabi_realloc"
            ) {
                bail!(
                    "function name `{}` is reserved in Forlica",
                    f.sig.name
                );
            }
            if !seen_fn_names.insert(&f.sig.name) {
                bail!(
                    "duplicate or overloaded function name `{}` is not supported in Forlica",
                    f.sig.name
                );
            }
        }

        // Synthesize a default zero-arg constructor `init()` if state-var initializers exist
        // without an explicit constructor (`[FORC-H04]`).
        let effective_ctor: Option<ConstructorDecl> = if let Some(ctor) = &self.contract.constructor
        {
            Some(ctor.clone())
        } else if self.contract.state_vars.iter().any(|sv| sv.init.is_some()) {
            Some(ConstructorDecl {
                params: Vec::new(),
                base_calls: Vec::new(),
                modifiers: Vec::new(),
                body: Vec::new(),
            })
        } else {
            None
        };

        // Check for duplicate 4-byte FIP-4 selectors across all dispatchable entrypoints (`[FORC-M03]`).
        // Always reserve `0x00000000` (`INIT_SELECTOR`, FIP-4 / Protocol V12) so no method or getter
        // can ever collide with the special-cased constructor opcode even on constructorless contracts.
        let mut seen_selectors: HashMap<[u8; 4], String> = HashMap::new();
        seen_selectors.insert(
            fort_crypto::INIT_SELECTOR,
            "reserved constructor opcode init (0x00000000)".to_string(),
        );
        if let Some(ref ctor) = effective_ctor {
            let tys: Vec<Type> = ctor.params.iter().map(|p| p.ty.clone()).collect();
            let sig = canonical_signature("init", &tys);
            seen_selectors.insert(fort_crypto::INIT_SELECTOR, sig);
        }
        for sv in &self.contract.state_vars {
            if sv.visibility == Visibility::Public {
                let (keys, _) = public_getter_signature(sv);
                let sig = canonical_signature(&sv.name, &keys);
                let sel = fip4_selector(&sig);
                if let Some(prev) = seen_selectors.insert(sel, sig.clone()) {
                    bail!(
                        "duplicate FIP-4 selector 0x{} between `{prev}` and `{sig}`",
                        hex::encode(sel)
                    );
                }
            }
        }
        let mut has_explicit_supports_iface = false;
        for f in &self.contract.functions {
            if !matches!(f.sig.visibility, Visibility::External | Visibility::Public) {
                continue;
            }
            if f.sig.name == "supportsInterface" {
                has_explicit_supports_iface = true;
            }
            let pub_params = public_abi_params(&f.sig);
            let tys: Vec<Type> = pub_params.iter().map(|p| p.ty.clone()).collect();
            let sig = canonical_signature(&f.sig.name, &tys);
            let sel = fip4_selector(&sig);
            if let Some(prev) = seen_selectors.insert(sel, sig.clone()) {
                bail!(
                    "duplicate FIP-4 selector 0x{} between `{prev}` and `{sig}`",
                    hex::encode(sel)
                );
            }
        }
        if !has_explicit_supports_iface {
            let sel = fip4_selector("supportsInterface(bytes4)");
            if let Some(prev) =
                seen_selectors.insert(sel, "supportsInterface(bytes4)".to_string())
            {
                bail!(
                    "duplicate FIP-4 selector 0x{} between `{prev}` and auto-synthesized `supportsInterface(bytes4)`",
                    hex::encode(sel)
                );
            }
        }
        self.used_selectors.clear();
        self.used_selectors.insert(0u32);
        for sel in seen_selectors.keys() {
            self.used_selectors.insert(u32::from_be_bytes(*sel));
        }

        // Pre-intern common revert strings
        let err_short = self.intern_str("payload shorter than 4-byte FIP-4 selector");
        let err_unknown = self.intern_str("unknown FIP-4 function selector");
        let err_trunc = self.intern_str("truncated ABI call payload");
        let err_trail = self.intern_str("trailing ABI call payload bytes");
        let err_bool = self.intern_str("invalid bool ABI value");
        let err_init = self.intern_str("contract already initialized");
        let err_ovf = self.intern_str("integer overflow");
        let err_udf = self.intern_str("integer underflow");
        let err_div0 = self.intern_str("division by zero");
        self.err_len16 = self.intern_str("dynamic ABI length exceeds u16::MAX");
        self.err_tag40 = self.intern_str("tag40: invalid contract checksum");
        // In Slots mode, `[255; 32]` is the reserved constructor-init sentinel slot.
        // Proxies delegating to an implementation without calling `init` do not touch it.
        let key_init_flag = if self.slots {
            self.intern_bytes(&[255; 32])
        } else if self.is_frc20_contract() {
            self.intern_str("m:init")
        } else {
            self.intern_str("for:sys:init")
        };

        // `FORLICA-005`: Pre-scan contract for any inline `assembly {}` block so every function
        // (regardless of declaration order) guards against `$evm_early_return` set by internal helpers.
        if contract_contains_assembly(self.contract) {
            self.uses_yul = true;
            self.uses_unchecked_wide = true;
        }

        // Emit user-defined functions first (so all strings/keys are interned before data section!)
        let mut user_funcs_wat = String::new();
        for f in &self.contract.functions {
            self.emit_user_function(&mut user_funcs_wat, f)?;
        }

        // Emit constructor body as `$fn_ctor` if present (or synthesized for state-var initializers)
        if let Some(ref ctor) = effective_ctor {
            self.emit_constructor_fn(&mut user_funcs_wat, ctor, key_init_flag, err_init)?;
        }

        // Emit receive() body as `$fn_receive` if present (Solidity empty-calldata handler)
        if let Some(rc) = &self.contract.receive {
            self.emit_user_function(&mut user_funcs_wat, rc)?;
        }

        // Emit fallback body as `$fn_fallback` if present (FIP-1967 proxy forwarding!)
        if let Some(fb) = &self.contract.fallback {
            self.emit_user_function(&mut user_funcs_wat, fb)?;
        }

        // Emit FIP-117 compiler-generated deferred continuation guard/body functions via worklist
        // so arbitrarily nested `defer(...)` statements inside deferred bodies are lowered cleanly.
        let mut defer_work_idx = 0usize;
        while defer_work_idx < self.deferred_sites.len() {
            let spec = self.deferred_sites[defer_work_idx].clone();
            self.emit_deferred_continuation_fns(&mut user_funcs_wat, &spec)?;
            defer_work_idx += 1;
        }

        // Append any local Yul functions lowered during `assembly { ... }` emission
        if !self.yul_funcs_wat.is_empty() {
            user_funcs_wat.push_str(&self.yul_funcs_wat);
        }

        // Emit `execute` dispatcher
        let dispatch_wat = self.emit_execute(
            effective_ctor.as_ref(),
            err_short,
            err_unknown,
            err_trunc,
            err_trail,
            err_bool,
        )?;

        // Assemble full WAT module
        let mut out = String::new();
        out.push_str("(module\n");
        // Imports matching fort:contract@0.1.0 canonical ABI
        if self.slots {
            out.push_str(r#"  (import "solid:chain-state/slots@0.1.0" "load" (func $host_load (param i32 i32 i32)))
  (import "solid:chain-state/slots@0.1.0" "store" (func $host_store (param i32 i32 i32 i32)))
  (import "solid:chain-state/slots@0.1.0" "load-bytes" (func $host_load_bytes (param i32 i32 i32)))
  (import "solid:chain-state/slots@0.1.0" "store-bytes" (func $host_store_bytes (param i32 i32 i32 i32)))
  (import "solid:chain-state/slots@0.1.0" "emit-event" (func $host_event (param i32 i32)))
  (import "solid:chain-state/slots@0.1.0" "mapping-slot" (func $host_map (param i32 i32 i32 i32 i32)))
"#);
            if self.uses_yul_tstorage {
                out.push_str(
                    r#"  (import "solid:chain-state/slots@0.1.0" "tload" (func $host_tload (param i32 i32 i32)))
  (import "solid:chain-state/slots@0.1.0" "tstore" (func $host_tstore (param i32 i32 i32 i32)))
"#,
                );
            }
        } else {
            if self.uses_yul_tstorage {
                bail!("EIP-1153 `tload`/`tstore` requires `--storage slots` (host-backed transient storage)");
            }
            out.push_str("  (import \"solid:chain-state/kv@0.1.0\" \"get\" (func $kv_get (param i32 i32 i32)))\n");
            out.push_str("  (import \"solid:chain-state/kv@0.1.0\" \"set\" (func $kv_set (param i32 i32 i32 i32)))\n");
            out.push_str("  (import \"solid:chain-state/kv@0.1.0\" \"delete\" (func $kv_delete (param i32 i32)))\n");
        }
        out.push_str("  (import \"solid:chain-ctx/context@0.1.0\" \"block-height\" (func $ctx_block_height (result i64)))\n");
        out.push_str("  (import \"solid:chain-ctx/context@0.1.0\" \"block-timestamp\" (func $ctx_block_timestamp (result i64)))\n");
        if self.uses_chain_id {
            out.push_str("  (import \"solid:chain-ctx/context@0.1.0\" \"chain-id\" (func $ctx_chain_id (result i64)))\n");
        }
        if self.uses_caller_tag {
            out.push_str("  (import \"solid:chain-ctx/context@0.1.0\" \"caller-tag\" (func $ctx_caller_tag (param i32)))\n");
        }
        if self.uses_caller_tag40 {
            out.push_str("  (import \"solid:chain-ctx/context@0.1.0\" \"caller-tag40\" (func $ctx_caller_tag40 (param i32)))\n");
        }
        if self.uses_verify_tag40 {
            out.push_str("  (import \"solid:chain-ctx/context@0.1.0\" \"verify-tag40\" (func $ctx_verify_tag40 (param i32 i32 i32 i32) (result i32)))\n");
        }
        if self.uses_derive_tag40 {
            out.push_str("  (import \"solid:chain-ctx/context@0.1.0\" \"derive-tag40\" (func $ctx_derive_tag40 (param i32 i32 i32 i32 i32)))\n");
        }
        out.push_str("  (import \"solid:chain-ctx/context@0.1.0\" \"contract-address\" (func $ctx_contract_address (param i32)))\n");
        out.push_str("  (import \"solid:chain-ctx/context@0.1.0\" \"gas-remaining\" (func $ctx_gas_remaining (result i64)))\n");
        if self.uses_attached_cm {
            out.push_str("  (import \"solid:chain-ctx/context@0.1.0\" \"attached-value-commitment\" (func $ctx_attached_cm (param i32)))\n");
        }
        if self.uses_disclosed_val {
            out.push_str("  (import \"solid:chain-ctx/context@0.1.0\" \"disclosed-value-le\" (func $ctx_disclosed_le (param i32)))\n");
        }
        if self.uses_emit_shielded {
            out.push_str("  (import \"solid:chain-ctx/context@0.1.0\" \"emit-shielded-output\" (func $ctx_emit_shielded (param i32 i32 i32 i32 i32 i32 i32 i32 i32)))\n");
        }
        if self.uses_delegate_call {
            out.push_str("  (import \"solid:chain-ctx/context@0.1.0\" \"delegate-call\" (func $ctx_delegate_call (param i32 i32 i32 i32 i32)))\n");
        }
        if self.uses_delegate_call_gas {
            out.push_str("  (import \"solid:chain-ctx/context@0.1.0\" \"delegate-call-gas\" (func $ctx_delegate_call_gas (param i32 i32 i32 i32 i64 i32)))\n");
        }
        if self.uses_call_contract {
            out.push_str("  (import \"solid:chain-ctx/context@0.1.0\" \"call-contract\" (func $ctx_call_contract (param i32 i32 i32 i32 i32 i32 i32)))\n");
        }
        if self.uses_call_contract_gas {
            out.push_str("  (import \"solid:chain-ctx/context@0.1.0\" \"call-contract-gas\" (func $ctx_call_contract_gas (param i32 i32 i32 i32 i32 i32 i64 i32)))\n");
        }
        if self.uses_static_call {
            out.push_str("  (import \"solid:chain-ctx/context@0.1.0\" \"static-call\" (func $ctx_static_call (param i32 i32 i32 i32 i32)))\n");
        }
        if self.uses_static_call_gas {
            out.push_str("  (import \"solid:chain-ctx/context@0.1.0\" \"static-call-gas\" (func $ctx_static_call_gas (param i32 i32 i32 i32 i64 i32)))\n");
        }
        if self.uses_clone_contract {
            out.push_str("  (import \"solid:chain-ctx/context@0.1.0\" \"clone-contract\" (func $ctx_clone_contract (param i32 i32 i32 i32 i32 i32 i32)))\n");
        }
        if self.uses_init_cloned {
            out.push_str("  (import \"solid:chain-ctx/context@0.1.0\" \"init-cloned\" (func $ctx_init_cloned (param i32 i32 i32 i32 i32)))\n");
        }
        out.push_str("  (import \"solid:crypto-pq/primitives@0.1.0\" \"sha3256\" (func $crypto_sha3256 (param i32 i32 i32)))\n");
        if self.uses_blake3 {
            out.push_str("  (import \"solid:crypto-pq/primitives@0.1.0\" \"blake3\" (func $crypto_blake3 (param i32 i32 i32)))\n");
        }
        if self.uses_mldsa65 {
            out.push_str("  (import \"solid:crypto-pq/primitives@0.1.0\" \"mldsa65-verify\" (func $crypto_mldsa65_verify (param i32 i32 i32 i32 i32 i32) (result i32)))\n");
        }
        if self.uses_mldsa87 {
            out.push_str("  (import \"solid:crypto-pq/primitives@0.1.0\" \"mldsa87-verify\" (func $crypto_mldsa87_verify (param i32 i32 i32 i32 i32 i32) (result i32)))\n");
        }
        if self.uses_slh_dsa {
            out.push_str("  (import \"solid:crypto-pq/primitives@0.1.0\" \"slh-dsa-verify\" (func $crypto_slh_dsa_verify (param i32 i32 i32 i32 i32 i32) (result i32)))\n");
        }
        if self.uses_poseidon2_hash {
            out.push_str("  (import \"solid:crypto-pq/primitives@0.1.0\" \"poseidon2-hash\" (func $crypto_poseidon2_hash (param i32 i32 i32)))\n");
        }
        if self.uses_poseidon2_compress {
            out.push_str("  (import \"solid:crypto-pq/primitives@0.1.0\" \"poseidon2-compress\" (func $crypto_poseidon2_compress (param i32 i32 i32 i32 i32)))\n");
        }
        if self.uses_verify_stark {
            out.push_str("  (import \"solid:crypto-pq/primitives@0.1.0\" \"verify-stark\" (func $crypto_verify_stark (param i32 i32 i32 i32 i32 i32) (result i32)))\n");
        }
        if self.uses_custody {
            out.push_str("  (import \"solid:chain-ctx/custody@0.1.0\" \"accept-custody\" (func $custody_accept (param i32)))\n");
            out.push_str("  (import \"solid:chain-ctx/custody@0.1.0\" \"custody-balances\" (func $custody_balances (param i32)))\n");
            out.push_str("  (import \"solid:chain-ctx/custody@0.1.0\" \"burn-custody\" (func $custody_burn (param i32 i32 i32)))\n");
        }
        if self.uses_custody_emit_sealed {
            out.push_str("  (import \"solid:chain-ctx/custody@0.1.0\" \"emit-sealed-output\" (func $custody_emit_sealed_output (param i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32)))\n");
        }
        if self.uses_custody_notes {
            out.push_str("  (import \"solid:chain-ctx/custody-notes@0.1.0\" \"accept-custody-note\" (func $cnotes_accept (param i32)))\n");
            out.push_str("  (import \"solid:chain-ctx/custody-notes@0.1.0\" \"forward-custody-note\" (func $cnotes_forward (param i32 i32 i32 i32 i32 i32 i32)))\n");
        }
        if self.uses_deferred {
            out.push_str("  (import \"solid:chain-ctx/deferred@0.1.0\" \"deferred\" (func $ctx_deferred (param i64 i32 i32 i32 i32 i32 i64 i32)))\n");
            out.push_str("  (import \"solid:chain-ctx/deferred@0.1.0\" \"enter-deferred-opcode\" (func $ctx_enter_deferred_opcode (param i32) (result i32)))\n");
        }
        if self.uses_deferred_cancel {
            out.push_str("  (import \"solid:chain-ctx/deferred@0.1.0\" \"cancel-deferred\" (func $ctx_cancel_deferred (param i32 i32 i32)))\n");
        }
        if self.uses_deferred_is_pending {
            out.push_str("  (import \"solid:chain-ctx/deferred@0.1.0\" \"is-deferred-pending\" (func $ctx_is_deferred_pending (param i32 i32) (result i32)))\n");
        }
        out.push('\n');

        // Fixed bounded linear memory (32 pages = 2 MiB when STARK verification is used so large
        // L2 proofs + encrypted notes + events never hit the bump cap; 16 pages = 1 MiB otherwise).
        let mem_pages: u32 = if self.uses_verify_stark { 32 } else { 16 };
        let _ = writeln!(out, "  (memory (export \"memory\") {mem_pages} {mem_pages})");
        // Globals: heap bump ptr (starts at 0x9000), revert flag + ptr/len, output ptr/len, raw calldata ptr/len
        out.push_str("  (global $heap (mut i32) (i32.const 36864))\n");
        out.push_str("  (global $reverted (mut i32) (i32.const 0))\n");
        out.push_str("  (global $rev_ptr (mut i32) (i32.const 0))\n");
        out.push_str("  (global $rev_len (mut i32) (i32.const 0))\n");
        out.push_str("  (global $out_ptr (mut i32) (i32.const 0))\n");
        out.push_str("  (global $out_len (mut i32) (i32.const 0))\n");
        out.push_str("  (global $call_ptr (mut i32) (i32.const 0))\n");
        out.push_str("  (global $call_len (mut i32) (i32.const 0))\n");
        if self.uses_call_contract
            || self.uses_call_contract_gas
            || self.uses_static_call
            || self.uses_static_call_gas
            || self.uses_yul_delegatecall
            || self.uses_delegate_call_gas
        {
            out.push_str("  (global $try_ok (mut i32) (i32.const 0))\n");
            out.push_str("  (global $try_err_buf (mut i32) (i32.const 0))\n");
        }
        if self.uses_yul {
            out.push_str("  (global $evm_mem_base (mut i32) (i32.const 0))\n");
            out.push_str("  (global $evm_msize (mut i32) (i32.const 0))\n");
            out.push_str("  (global $evm_ret_ptr (mut i32) (i32.const 0))\n");
            out.push_str("  (global $evm_ret_len (mut i32) (i32.const 0))\n");
            out.push_str("  (global $evm_early_return (mut i32) (i32.const 0))\n");
        }
        out.push('\n');

        // Runtime helpers (alloc, cabi_realloc, memcpy, memeq, u256 arithmetic, kv/slots helpers)
        // Prune unreachable helper functions deterministically to keep V7 contract bytecode compact!
        let mut helpers_wat = String::new();
        self.emit_runtime_helpers(&mut helpers_wat, err_ovf, err_udf, err_div0);
        out.push_str(&prune_unused_wat_helpers(
            &helpers_wat,
            &[&user_funcs_wat, &dispatch_wat],
        ));

        // User functions & constructor
        out.push_str(&user_funcs_wat);

        // Exported execute entrypoint
        out.push_str(&dispatch_wat);

        // Enforce static-data bounds in BOTH Legacy and Slots modes (`[FORC-C05]`).
        if self.data.len() > 32768 - 256 {
            bail!("static data overlaps scratch space");
        }
        // Static data segment at 0x0100
        if !self.data.is_empty() {
            out.push_str("  (data (i32.const 256) \"");
            for &b in &self.data {
                let _ = write!(out, "\\{:02x}", b);
            }
            out.push_str("\")\n");
        }
        out.push_str(")\n");
        Ok(out)
    }

    fn emit_runtime_helpers(
        &mut self,
        out: &mut String,
        err_ovf: (u32, u32),
        err_udf: (u32, u32),
        err_div0: (u32, u32),
    ) {
        let mem_bytes: u32 = if self.uses_verify_stark {
            32 * 65_536
        } else {
            16 * 65_536
        };
        let set_revert_guard = if self.uses_yul {
            "(i32.eqz (i32.or (global.get $reverted) (global.get $evm_early_return)))"
        } else {
            "(i32.eqz (global.get $reverted))"
        };
        let _ = write!(
            out,
            r#"  ;; Bump allocator (bounds-checked to {mem_bytes} B) & Canonical ABI cabi_realloc (`[VM-L01]`)
  (func $alloc (param $size i32) (result i32)
    (local $p i32) (local $next i32)
    (if (i32.gt_u (local.get $size) (i32.const {mem_bytes})) (then (unreachable)))
    (local.set $p (i32.and (i32.add (global.get $heap) (i32.const 7)) (i32.const -8)))
    (local.set $next (i32.add (local.get $p) (local.get $size)))
    (if (i32.or (i32.lt_u (local.get $next) (local.get $p)) (i32.gt_u (local.get $next) (i32.const {mem_bytes})))
      (then (unreachable)))
    (global.set $heap (local.get $next))
    (local.get $p)
  )
  (func (export "cabi_realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
    (local $p i32) (local $mask i32) (local $next i32) (local $copy i32)
    (if (i32.eqz (local.get $align)) (then (local.set $align (i32.const 1))))
    (if (i32.gt_u (local.get $new_size) (i32.const {mem_bytes})) (then (unreachable)))
    (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
    (local.set $p (i32.and (i32.add (global.get $heap) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
    (local.set $next (i32.add (local.get $p) (local.get $new_size)))
    (if (i32.or (i32.lt_u (local.get $next) (local.get $p)) (i32.gt_u (local.get $next) (i32.const {mem_bytes})))
      (then (unreachable)))
    (global.set $heap (local.get $next))
    (if (i32.and (i32.ne (local.get $old_ptr) (i32.const 0))
          (i32.and (i32.ne (local.get $old_size) (i32.const 0)) (i32.ne (local.get $new_size) (i32.const 0))))
      (then
        (local.set $copy (select (local.get $old_size) (local.get $new_size) (i32.lt_u (local.get $old_size) (local.get $new_size))))
        (call $memcpy (local.get $p) (local.get $old_ptr) (local.get $copy))
      )
    )
    (local.get $p)
  )

  (func $set_revert (param $p i32) (param $l i32)
    (if {set_revert_guard}
      (then
        (global.set $reverted (i32.const 1))
        (global.set $rev_ptr (local.get $p))
        (global.set $rev_len (local.get $l))
      )
    )
  )

  (func $memcpy (param $dst i32) (param $src i32) (param $len i32)
    (local $i i32) (local $end8 i32)
    (local.set $end8 (i32.and (local.get $len) (i32.const -8)))
    (block $brk8
      (loop $lp8
        (br_if $brk8 (i32.ge_u (local.get $i) (local.get $end8)))
        (i64.store align=1 (i32.add (local.get $dst) (local.get $i))
          (i64.load align=1 (i32.add (local.get $src) (local.get $i))))
        (local.set $i (i32.add (local.get $i) (i32.const 8)))
        (br $lp8)
      )
    )
    (block $brk
      (loop $lp
        (br_if $brk (i32.ge_u (local.get $i) (local.get $len)))
        (i32.store8 (i32.add (local.get $dst) (local.get $i))
          (i32.load8_u (i32.add (local.get $src) (local.get $i))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $lp)
      )
    )
  )

  ;; Allocate 32-byte zeroed buffer (used for uint256, int256, tag32, bytes32)
  (func $b32_zero (result i32)
    (local $p i32)
    (local.set $p (call $alloc (i32.const 32)))
    (i64.store (local.get $p) (i64.const 0))
    (i64.store offset=8 (local.get $p) (i64.const 0))
    (i64.store offset=16 (local.get $p) (i64.const 0))
    (i64.store offset=24 (local.get $p) (i64.const 0))
    (local.get $p)
  )

  ;; Reverse 32 bytes (big-endian bytes32 <-> little-endian uint256/int256 limbs)
  (func $b32_rev (param $src i32) (result i32)
    (local $dst i32) (local $i i32)
    (local.set $dst (call $alloc (i32.const 32)))
    (block $brk
      (loop $lp
        (br_if $brk (i32.ge_u (local.get $i) (i32.const 32)))
        (i32.store8 (i32.add (local.get $dst) (local.get $i))
          (i32.load8_u (i32.add (local.get $src) (i32.sub (i32.const 31) (local.get $i)))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $lp)
      )
    )
    (local.get $dst)
  )

  (func $u256_from_u64 (param $v i64) (result i32)
    (local $p i32)
    (local.set $p (call $b32_zero))
    (i64.store (local.get $p) (local.get $v))
    (local.get $p)
  )

  (func $i256_from_i64 (param $v i64) (result i32)
    (local $p i32) (local $sign i64)
    (local.set $sign (i64.shr_s (local.get $v) (i64.const 63)))
    (local.set $p (call $alloc (i32.const 32)))
    (i64.store (local.get $p) (local.get $v))
    (i64.store offset=8 (local.get $p) (local.get $sign))
    (i64.store offset=16 (local.get $p) (local.get $sign))
    (i64.store offset=24 (local.get $p) (local.get $sign))
    (local.get $p)
  )

  ;; Checked scalar arithmetic helpers with width bounds (`[FORC-C04]`)
  (func $u64_add (param $a i64) (param $b i64) (param $max i64) (result i64)
    (local $s i64)
    (local.set $s (i64.add (local.get $a) (local.get $b)))
    (if (i32.or (i64.lt_u (local.get $s) (local.get $a)) (i64.gt_u (local.get $s) (local.get $max)))
      (then (call $set_revert (i32.const {ovf_p}) (i32.const {ovf_l})) (return (i64.const 0))))
    (local.get $s)
  )
  (func $u64_sub (param $a i64) (param $b i64) (result i64)
    (if (i64.lt_u (local.get $a) (local.get $b))
      (then (call $set_revert (i32.const {udf_p}) (i32.const {udf_l})) (return (i64.const 0))))
    (i64.sub (local.get $a) (local.get $b))
  )
  (func $u64_mul (param $a i64) (param $b i64) (param $max i64) (result i64)
    (if (i32.or (i64.eqz (local.get $a)) (i64.eqz (local.get $b))) (then (return (i64.const 0))))
    (if (i64.gt_u (local.get $b) (i64.div_u (local.get $max) (local.get $a)))
      (then (call $set_revert (i32.const {ovf_p}) (i32.const {ovf_l})) (return (i64.const 0))))
    (i64.mul (local.get $a) (local.get $b))
  )
  (func $u64_div (param $a i64) (param $b i64) (result i64)
    (if (i64.eqz (local.get $b))
      (then (call $set_revert (i32.const {div0_p}) (i32.const {div0_l})) (return (i64.const 0))))
    (i64.div_u (local.get $a) (local.get $b))
  )
  (func $u64_rem (param $a i64) (param $b i64) (result i64)
    (if (i64.eqz (local.get $b))
      (then (call $set_revert (i32.const {div0_p}) (i32.const {div0_l})) (return (i64.const 0))))
    (i64.rem_u (local.get $a) (local.get $b))
  )
  (func $i64_add (param $a i64) (param $b i64) (param $min i64) (param $max i64) (result i64)
    (local $s i64)
    (if (i32.or
          (i32.and (i64.gt_s (local.get $b) (i64.const 0)) (i64.gt_s (local.get $a) (i64.sub (i64.const 9223372036854775807) (local.get $b))))
          (i32.and (i64.lt_s (local.get $b) (i64.const 0)) (i64.lt_s (local.get $a) (i64.sub (i64.const -9223372036854775808) (local.get $b)))))
      (then (call $set_revert (i32.const {ovf_p}) (i32.const {ovf_l})) (return (i64.const 0))))
    (local.set $s (i64.add (local.get $a) (local.get $b)))
    (if (i32.or (i64.lt_s (local.get $s) (local.get $min)) (i64.gt_s (local.get $s) (local.get $max)))
      (then (call $set_revert (i32.const {ovf_p}) (i32.const {ovf_l})) (return (i64.const 0))))
    (local.get $s)
  )
  (func $i64_sub (param $a i64) (param $b i64) (param $min i64) (param $max i64) (result i64)
    (local $d i64)
    (if (i32.or
          (i32.and (i64.lt_s (local.get $b) (i64.const 0)) (i64.gt_s (local.get $a) (i64.add (i64.const 9223372036854775807) (local.get $b))))
          (i32.and (i64.gt_s (local.get $b) (i64.const 0)) (i64.lt_s (local.get $a) (i64.add (i64.const -9223372036854775808) (local.get $b)))))
      (then (call $set_revert (i32.const {udf_p}) (i32.const {udf_l})) (return (i64.const 0))))
    (local.set $d (i64.sub (local.get $a) (local.get $b)))
    (if (i32.or (i64.lt_s (local.get $d) (local.get $min)) (i64.gt_s (local.get $d) (local.get $max)))
      (then (call $set_revert (i32.const {udf_p}) (i32.const {udf_l})) (return (i64.const 0))))
    (local.get $d)
  )
  (func $i64_mul (param $a i64) (param $b i64) (param $min i64) (param $max i64) (result i64)
    (local $p i64)
    (if (i32.or (i64.eqz (local.get $a)) (i64.eqz (local.get $b))) (then (return (i64.const 0))))
    (if (i32.or
          (i32.and (i64.eq (local.get $a) (i64.const -9223372036854775808)) (i64.eq (local.get $b) (i64.const -1)))
          (i32.and (i64.eq (local.get $b) (i64.const -9223372036854775808)) (i64.eq (local.get $a) (i64.const -1))))
      (then (call $set_revert (i32.const {ovf_p}) (i32.const {ovf_l})) (return (i64.const 0))))
    (local.set $p (i64.mul (local.get $a) (local.get $b)))
    (if (i64.ne (i64.div_s (local.get $p) (local.get $a)) (local.get $b))
      (then (call $set_revert (i32.const {ovf_p}) (i32.const {ovf_l})) (return (i64.const 0))))
    (if (i32.or (i64.lt_s (local.get $p) (local.get $min)) (i64.gt_s (local.get $p) (local.get $max)))
      (then (call $set_revert (i32.const {ovf_p}) (i32.const {ovf_l})) (return (i64.const 0))))
    (local.get $p)
  )
  (func $i64_div (param $a i64) (param $b i64) (param $min i64) (result i64)
    (if (i64.eqz (local.get $b))
      (then (call $set_revert (i32.const {div0_p}) (i32.const {div0_l})) (return (i64.const 0))))
    (if (i32.and (i64.eq (local.get $a) (local.get $min)) (i64.eq (local.get $b) (i64.const -1)))
      (then (call $set_revert (i32.const {ovf_p}) (i32.const {ovf_l})) (return (i64.const 0))))
    (i64.div_s (local.get $a) (local.get $b))
  )
  (func $i64_rem (param $a i64) (param $b i64) (result i64)
    (if (i64.eqz (local.get $b))
      (then (call $set_revert (i32.const {div0_p}) (i32.const {div0_l})) (return (i64.const 0))))
    (if (i32.and (i64.eq (local.get $a) (i64.const -9223372036854775808)) (i64.eq (local.get $b) (i64.const -1)))
      (then (return (i64.const 0))))
    (i64.rem_s (local.get $a) (local.get $b))
  )
  (func $i64_neg (param $a i64) (param $min i64) (result i64)
    (if (i64.eq (local.get $a) (local.get $min))
      (then (call $set_revert (i32.const {ovf_p}) (i32.const {ovf_l})) (return (i64.const 0))))
    (i64.sub (i64.const 0) (local.get $a))
  )

  ;; 128-bit range check helpers (`[FORC-C04]`)
  (func $u128_check (param $p i32) (result i32)
    (if (i64.ne (i64.or (i64.load offset=16 (local.get $p)) (i64.load offset=24 (local.get $p))) (i64.const 0))
      (then (call $set_revert (i32.const {ovf_p}) (i32.const {ovf_l}))))
    (local.get $p)
  )
  (func $i128_check (param $p i32) (result i32)
    (local $sign i64)
    (local.set $sign (i64.shr_s (i64.load offset=8 (local.get $p)) (i64.const 63)))
    (if (i32.or
          (i64.ne (i64.load offset=16 (local.get $p)) (local.get $sign))
          (i64.ne (i64.load offset=24 (local.get $p)) (local.get $sign)))
      (then (call $set_revert (i32.const {ovf_p}) (i32.const {ovf_l}))))
    (local.get $p)
  )

  ;; Checked coercion range & sign helpers (`[FORC-01]`)
  (func $u64_range_check (param $v i64) (param $max i64) (result i64)
    (if (i64.gt_u (local.get $v) (local.get $max))
      (then (call $set_revert (i32.const {ovf_p}) (i32.const {ovf_l})) (return (i64.const 0))))
    (local.get $v)
  )
  (func $i64_to_u_check (param $v i64) (param $max i64) (result i64)
    (if (i32.or (i64.lt_s (local.get $v) (i64.const 0)) (i64.gt_u (local.get $v) (local.get $max)))
      (then (call $set_revert (i32.const {ovf_p}) (i32.const {ovf_l})) (return (i64.const 0))))
    (local.get $v)
  )
  (func $u64_to_i_check (param $v i64) (param $max i64) (result i64)
    (if (i64.gt_u (local.get $v) (local.get $max))
      (then (call $set_revert (i32.const {ovf_p}) (i32.const {ovf_l})) (return (i64.const 0))))
    (local.get $v)
  )
  (func $i64_range_check (param $v i64) (param $min i64) (param $max i64) (result i64)
    (if (i32.or (i64.lt_s (local.get $v) (local.get $min)) (i64.gt_s (local.get $v) (local.get $max)))
      (then (call $set_revert (i32.const {ovf_p}) (i32.const {ovf_l})) (return (i64.const 0))))
    (local.get $v)
  )
  (func $b32_nonneg_check (param $p i32) (result i32)
    (if (i64.lt_s (i64.load offset=24 (local.get $p)) (i64.const 0))
      (then (call $set_revert (i32.const {ovf_p}) (i32.const {ovf_l}))))
    (local.get $p)
  )
  (func $u256_to_i128_check (param $p i32) (result i32)
    (if (i32.or
          (i64.ne (i64.or (i64.load offset=16 (local.get $p)) (i64.load offset=24 (local.get $p))) (i64.const 0))
          (i64.lt_s (i64.load offset=8 (local.get $p)) (i64.const 0)))
      (then (call $set_revert (i32.const {ovf_p}) (i32.const {ovf_l}))))
    (local.get $p)
  )
  (func $wide_u_to_u64 (param $p i32) (result i64)
    (if (i64.ne
          (i64.or (i64.load offset=8 (local.get $p))
            (i64.or (i64.load offset=16 (local.get $p)) (i64.load offset=24 (local.get $p))))
          (i64.const 0))
      (then (call $set_revert (i32.const {ovf_p}) (i32.const {ovf_l})) (return (i64.const 0))))
    (i64.load (local.get $p))
  )
  (func $wide_s_to_i64 (param $p i32) (result i64)
    (local $v i64) (local $sign i64)
    (local.set $v (i64.load (local.get $p)))
    (local.set $sign (i64.shr_s (local.get $v) (i64.const 63)))
    (if (i32.or
          (i64.ne (i64.load offset=8 (local.get $p)) (local.get $sign))
          (i32.or
            (i64.ne (i64.load offset=16 (local.get $p)) (local.get $sign))
            (i64.ne (i64.load offset=24 (local.get $p)) (local.get $sign))))
      (then (call $set_revert (i32.const {ovf_p}) (i32.const {ovf_l})) (return (i64.const 0))))
    (local.get $v)
  )

  (func $u256_from_limbs (param $l0 i64) (param $l1 i64) (param $l2 i64) (param $l3 i64) (result i32)
    (local $p i32)
    (local.set $p (call $alloc (i32.const 32)))
    (i64.store (local.get $p) (local.get $l0))
    (i64.store offset=8 (local.get $p) (local.get $l1))
    (i64.store offset=16 (local.get $p) (local.get $l2))
    (i64.store offset=24 (local.get $p) (local.get $l3))
    (local.get $p)
  )

  (func $b32_eq (param $a i32) (param $b i32) (result i64)
    (i64.extend_i32_u
      (i32.and
        (i32.and
          (i64.eq (i64.load (local.get $a)) (i64.load (local.get $b)))
          (i64.eq (i64.load offset=8 (local.get $a)) (i64.load offset=8 (local.get $b)))
        )
        (i32.and
          (i64.eq (i64.load offset=16 (local.get $a)) (i64.load offset=16 (local.get $b)))
          (i64.eq (i64.load offset=24 (local.get $a)) (i64.load offset=24 (local.get $b)))
        )
      )
    )
  )

  ;; Unsigned 256-bit compare: returns 1 if a < b else 0
  (func $u256_lt (param $a i32) (param $b i32) (result i64)
    (local $xa i64) (local $xb i64)
    (local.set $xa (i64.load offset=24 (local.get $a)))
    (local.set $xb (i64.load offset=24 (local.get $b)))
    (if (i64.ne (local.get $xa) (local.get $xb))
      (then (return (i64.extend_i32_u (i64.lt_u (local.get $xa) (local.get $xb))))))
    (local.set $xa (i64.load offset=16 (local.get $a)))
    (local.set $xb (i64.load offset=16 (local.get $b)))
    (if (i64.ne (local.get $xa) (local.get $xb))
      (then (return (i64.extend_i32_u (i64.lt_u (local.get $xa) (local.get $xb))))))
    (local.set $xa (i64.load offset=8 (local.get $a)))
    (local.set $xb (i64.load offset=8 (local.get $b)))
    (if (i64.ne (local.get $xa) (local.get $xb))
      (then (return (i64.extend_i32_u (i64.lt_u (local.get $xa) (local.get $xb))))))
    (i64.extend_i32_u (i64.lt_u (i64.load (local.get $a)) (i64.load (local.get $b))))
  )

  ;; Signed 256-bit compare: returns 1 if a < b else 0
  (func $i256_lt (param $a i32) (param $b i32) (result i64)
    (local $xa i64) (local $xb i64)
    (local.set $xa (i64.load offset=24 (local.get $a)))
    (local.set $xb (i64.load offset=24 (local.get $b)))
    (if (i64.ne (local.get $xa) (local.get $xb))
      (then (return (i64.extend_i32_u (i64.lt_s (local.get $xa) (local.get $xb))))))
    (call $u256_lt (local.get $a) (local.get $b))
  )

  ;; Checked uint256 addition
  (func $u256_add (param $a i32) (param $b i32) (result i32)
    (local $out i32) (local $carry i64) (local $i i32)
    (local $va i64) (local $vb i64) (local $s1 i64) (local $s2 i64) (local $c1 i64) (local $c2 i64)
    (local.set $out (call $alloc (i32.const 32)))
    (block $brk
      (loop $lp
        (br_if $brk (i32.ge_u (local.get $i) (i32.const 32)))
        (local.set $va (i64.load (i32.add (local.get $a) (local.get $i))))
        (local.set $vb (i64.load (i32.add (local.get $b) (local.get $i))))
        (local.set $s1 (i64.add (local.get $va) (local.get $vb)))
        (local.set $c1 (i64.extend_i32_u (i64.lt_u (local.get $s1) (local.get $va))))
        (local.set $s2 (i64.add (local.get $s1) (local.get $carry)))
        (local.set $c2 (i64.extend_i32_u (i64.lt_u (local.get $s2) (local.get $s1))))
        (i64.store (i32.add (local.get $out) (local.get $i)) (local.get $s2))
        (local.set $carry (i64.add (local.get $c1) (local.get $c2)))
        (local.set $i (i32.add (local.get $i) (i32.const 8)))
        (br $lp)
      )
    )
    (if (i64.ne (local.get $carry) (i64.const 0))
      (then (call $set_revert (i32.const {ovf_p}) (i32.const {ovf_l})))
    )
    (local.get $out)
  )

  ;; Checked uint256 subtraction
  (func $u256_sub (param $a i32) (param $b i32) (result i32)
    (local $out i32) (local $borrow i64) (local $i i32)
    (local $va i64) (local $vb i64) (local $d1 i64) (local $d2 i64) (local $b1 i64) (local $b2 i64)
    (local.set $out (call $alloc (i32.const 32)))
    (block $brk
      (loop $lp
        (br_if $brk (i32.ge_u (local.get $i) (i32.const 32)))
        (local.set $va (i64.load (i32.add (local.get $a) (local.get $i))))
        (local.set $vb (i64.load (i32.add (local.get $b) (local.get $i))))
        (local.set $b1 (i64.extend_i32_u (i64.lt_u (local.get $va) (local.get $vb))))
        (local.set $d1 (i64.sub (local.get $va) (local.get $vb)))
        (local.set $b2 (i64.extend_i32_u (i64.lt_u (local.get $d1) (local.get $borrow))))
        (local.set $d2 (i64.sub (local.get $d1) (local.get $borrow)))
        (i64.store (i32.add (local.get $out) (local.get $i)) (local.get $d2))
        (local.set $borrow (i64.add (local.get $b1) (local.get $b2)))
        (local.set $i (i32.add (local.get $i) (i32.const 8)))
        (br $lp)
      )
    )
    (if (i64.ne (local.get $borrow) (i64.const 0))
      (then (call $set_revert (i32.const {udf_p}) (i32.const {udf_l})))
    )
    (local.get $out)
  )

  ;; Checked uint256 multiplication (8x8 u32 schoolbook with overflow check)
  (func $u256_mul (param $a i32) (param $b i32) (result i32)
    (local $out i32) (local $i i32) (local $j i32) (local $k i32)
    (local $va i64) (local $vb i64) (local $prod i64) (local $carry i64) (local $acc i64)
    (local.set $out (call $b32_zero))
    (block $bi
      (loop $li
        (br_if $bi (i32.ge_u (local.get $i) (i32.const 8)))
        (local.set $va (i64.load32_u (i32.add (local.get $a) (i32.shl (local.get $i) (i32.const 2)))))
        (local.set $carry (i64.const 0))
        (local.set $j (i32.const 0))
        (block $bj
          (loop $lj
            (br_if $bj (i32.ge_u (local.get $j) (i32.const 8)))
            (local.set $vb (i64.load32_u (i32.add (local.get $b) (i32.shl (local.get $j) (i32.const 2)))))
            (local.set $k (i32.add (local.get $i) (local.get $j)))
            (local.set $prod (i64.add (i64.mul (local.get $va) (local.get $vb)) (local.get $carry)))
            (if (i32.lt_u (local.get $k) (i32.const 8))
              (then
                (local.set $acc (i64.add (local.get $prod)
                  (i64.load32_u (i32.add (local.get $out) (i32.shl (local.get $k) (i32.const 2))))))
                (i32.store (i32.add (local.get $out) (i32.shl (local.get $k) (i32.const 2))) (i32.wrap_i64 (local.get $acc)))
                (local.set $carry (i64.shr_u (local.get $acc) (i64.const 32)))
              )
              (else
                (if (i64.ne (local.get $prod) (i64.const 0))
                  (then (call $set_revert (i32.const {ovf_p}) (i32.const {ovf_l}))))
                (local.set $carry (i64.const 0))
              )
            )
            (local.set $j (i32.add (local.get $j) (i32.const 1)))
            (br $lj)
          )
        )
        (if (i64.ne (local.get $carry) (i64.const 0))
          (then (call $set_revert (i32.const {ovf_p}) (i32.const {ovf_l}))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $li)
      )
    )
    (local.get $out)
  )

  ;; Helper: shift 256-bit value left by 1 bit in place + insert low bit
  (func $u256_shl1_in (param $p i32) (param $inbit i64)
    (local $l0 i64) (local $l1 i64) (local $l2 i64) (local $l3 i64)
    (local.set $l0 (i64.load (local.get $p)))
    (local.set $l1 (i64.load offset=8 (local.get $p)))
    (local.set $l2 (i64.load offset=16 (local.get $p)))
    (local.set $l3 (i64.load offset=24 (local.get $p)))
    (i64.store offset=24 (local.get $p) (i64.or (i64.shl (local.get $l3) (i64.const 1)) (i64.shr_u (local.get $l2) (i64.const 63))))
    (i64.store offset=16 (local.get $p) (i64.or (i64.shl (local.get $l2) (i64.const 1)) (i64.shr_u (local.get $l1) (i64.const 63))))
    (i64.store offset=8  (local.get $p) (i64.or (i64.shl (local.get $l1) (i64.const 1)) (i64.shr_u (local.get $l0) (i64.const 63))))
    (i64.store           (local.get $p) (i64.or (i64.shl (local.get $l0) (i64.const 1)) (i64.and (local.get $inbit) (i64.const 1))))
  )

  ;; In-place 256-bit subtraction `a -= b` (zero heap allocation inside `$u256_divmod`, `[VM-L01]`)
  (func $u256_sub_inplace (param $a i32) (param $b i32)
    (local $borrow i64) (local $i i32)
    (local $va i64) (local $vb i64) (local $d1 i64) (local $d2 i64) (local $b1 i64) (local $b2 i64)
    (block $brk
      (loop $lp
        (br_if $brk (i32.ge_u (local.get $i) (i32.const 32)))
        (local.set $va (i64.load (i32.add (local.get $a) (local.get $i))))
        (local.set $vb (i64.load (i32.add (local.get $b) (local.get $i))))
        (local.set $b1 (i64.extend_i32_u (i64.lt_u (local.get $va) (local.get $vb))))
        (local.set $d1 (i64.sub (local.get $va) (local.get $vb)))
        (local.set $b2 (i64.extend_i32_u (i64.lt_u (local.get $d1) (local.get $borrow))))
        (local.set $d2 (i64.sub (local.get $d1) (local.get $borrow)))
        (i64.store (i32.add (local.get $a) (local.get $i)) (local.get $d2))
        (local.set $borrow (i64.add (local.get $b1) (local.get $b2)))
        (local.set $i (i32.add (local.get $i) (i32.const 8)))
        (br $lp)
      )
    )
  )

  ;; Checked uint256 div/mod: returns quotient if want_rem==0 else remainder
  (func $u256_divmod (param $a i32) (param $b i32) (param $want_rem i32) (result i32)
    (local $q i32) (local $r i32) (local $bit i32) (local $limb i32) (local $shift i32) (local $abit i64)
    (if (i32.wrap_i64 (call $b32_eq (local.get $b) (call $b32_zero)))
      (then
        (call $set_revert (i32.const {div0_p}) (i32.const {div0_l}))
        (return (call $b32_zero))
      )
    )
    (local.set $q (call $b32_zero))
    (local.set $r (call $b32_zero))
    (local.set $bit (i32.const 255))
    (block $brk
      (loop $lp
        (local.set $limb (i32.shr_u (local.get $bit) (i32.const 6)))
        (local.set $shift (i32.and (local.get $bit) (i32.const 63)))
        (local.set $abit (i64.and (i64.shr_u (i64.load (i32.add (local.get $a) (i32.shl (local.get $limb) (i32.const 3)))) (i64.extend_i32_u (local.get $shift))) (i64.const 1)))
        (call $u256_shl1_in (local.get $r) (local.get $abit))
        (if (i64.eqz (call $u256_lt (local.get $r) (local.get $b)))
          (then
            (call $u256_sub_inplace (local.get $r) (local.get $b))
            (i64.store (i32.add (local.get $q) (i32.shl (local.get $limb) (i32.const 3)))
              (i64.or (i64.load (i32.add (local.get $q) (i32.shl (local.get $limb) (i32.const 3))))
                (i64.shl (i64.const 1) (i64.extend_i32_u (local.get $shift)))))
          )
        )
        (br_if $brk (i32.eqz (local.get $bit)))
        (local.set $bit (i32.sub (local.get $bit) (i32.const 1)))
        (br $lp)
      )
    )
    (if (result i32) (local.get $want_rem) (then (local.get $r)) (else (local.get $q)))
  )

  ;; Signed 256-bit two's-complement helpers (`[FORC-C04]`)
  (func $i256_is_neg (param $a i32) (result i32)
    (i64.lt_s (i64.load offset=24 (local.get $a)) (i64.const 0))
  )
  (func $i256_is_min (param $a i32) (result i32)
    (i32.and
      (i32.and
        (i64.eqz (i64.load (local.get $a)))
        (i64.eqz (i64.load offset=8 (local.get $a))))
      (i32.and
        (i64.eqz (i64.load offset=16 (local.get $a)))
        (i64.eq (i64.load offset=24 (local.get $a)) (i64.const -9223372036854775808))))
  )
  (func $i256_neg_unchecked (param $a i32) (result i32)
    (local $out i32) (local $carry i64) (local $i i32) (local $inv i64) (local $sum i64)
    (local.set $out (call $alloc (i32.const 32)))
    (local.set $carry (i64.const 1))
    (block $brk
      (loop $lp
        (br_if $brk (i32.ge_u (local.get $i) (i32.const 32)))
        (local.set $inv (i64.xor (i64.load (i32.add (local.get $a) (local.get $i))) (i64.const -1)))
        (local.set $sum (i64.add (local.get $inv) (local.get $carry)))
        (local.set $carry (i64.extend_i32_u (i64.lt_u (local.get $sum) (local.get $inv))))
        (i64.store (i32.add (local.get $out) (local.get $i)) (local.get $sum))
        (local.set $i (i32.add (local.get $i) (i32.const 8)))
        (br $lp)
      )
    )
    (local.get $out)
  )
  (func $i256_neg (param $a i32) (result i32)
    (if (call $i256_is_min (local.get $a))
      (then (call $set_revert (i32.const {ovf_p}) (i32.const {ovf_l})) (return (call $b32_zero))))
    (call $i256_neg_unchecked (local.get $a))
  )
  (func $i256_add (param $a i32) (param $b i32) (result i32)
    (local $out i32) (local $carry i64) (local $i i32)
    (local $va i64) (local $vb i64) (local $s1 i64) (local $s2 i64) (local $c1 i64) (local $c2 i64)
    (local $sa i32) (local $sb i32) (local $sr i32)
    (local.set $out (call $alloc (i32.const 32)))
    (block $brk
      (loop $lp
        (br_if $brk (i32.ge_u (local.get $i) (i32.const 32)))
        (local.set $va (i64.load (i32.add (local.get $a) (local.get $i))))
        (local.set $vb (i64.load (i32.add (local.get $b) (local.get $i))))
        (local.set $s1 (i64.add (local.get $va) (local.get $vb)))
        (local.set $c1 (i64.extend_i32_u (i64.lt_u (local.get $s1) (local.get $va))))
        (local.set $s2 (i64.add (local.get $s1) (local.get $carry)))
        (local.set $c2 (i64.extend_i32_u (i64.lt_u (local.get $s2) (local.get $s1))))
        (i64.store (i32.add (local.get $out) (local.get $i)) (local.get $s2))
        (local.set $carry (i64.add (local.get $c1) (local.get $c2)))
        (local.set $i (i32.add (local.get $i) (i32.const 8)))
        (br $lp)
      )
    )
    (local.set $sa (call $i256_is_neg (local.get $a)))
    (local.set $sb (call $i256_is_neg (local.get $b)))
    (local.set $sr (call $i256_is_neg (local.get $out)))
    (if (i32.and (i32.eq (local.get $sa) (local.get $sb)) (i32.ne (local.get $sr) (local.get $sa)))
      (then (call $set_revert (i32.const {ovf_p}) (i32.const {ovf_l}))))
    (local.get $out)
  )
  (func $i256_sub (param $a i32) (param $b i32) (result i32)
    (local $out i32) (local $borrow i64) (local $i i32)
    (local $va i64) (local $vb i64) (local $d1 i64) (local $d2 i64) (local $b1 i64) (local $b2 i64)
    (local $sa i32) (local $sb i32) (local $sr i32)
    (local.set $out (call $alloc (i32.const 32)))
    (block $brk
      (loop $lp
        (br_if $brk (i32.ge_u (local.get $i) (i32.const 32)))
        (local.set $va (i64.load (i32.add (local.get $a) (local.get $i))))
        (local.set $vb (i64.load (i32.add (local.get $b) (local.get $i))))
        (local.set $b1 (i64.extend_i32_u (i64.lt_u (local.get $va) (local.get $vb))))
        (local.set $d1 (i64.sub (local.get $va) (local.get $vb)))
        (local.set $b2 (i64.extend_i32_u (i64.lt_u (local.get $d1) (local.get $borrow))))
        (local.set $d2 (i64.sub (local.get $d1) (local.get $borrow)))
        (i64.store (i32.add (local.get $out) (local.get $i)) (local.get $d2))
        (local.set $borrow (i64.add (local.get $b1) (local.get $b2)))
        (local.set $i (i32.add (local.get $i) (i32.const 8)))
        (br $lp)
      )
    )
    (local.set $sa (call $i256_is_neg (local.get $a)))
    (local.set $sb (call $i256_is_neg (local.get $b)))
    (local.set $sr (call $i256_is_neg (local.get $out)))
    (if (i32.and (i32.ne (local.get $sa) (local.get $sb)) (i32.ne (local.get $sr) (local.get $sa)))
      (then (call $set_revert (i32.const {udf_p}) (i32.const {udf_l}))))
    (local.get $out)
  )
  (func $i256_mul (param $a i32) (param $b i32) (result i32)
    (local $na i32) (local $nb i32) (local $rneg i32) (local $ua i32) (local $ub i32) (local $up i32)
    (local.set $na (call $i256_is_neg (local.get $a)))
    (local.set $nb (call $i256_is_neg (local.get $b)))
    (local.set $rneg (i32.xor (local.get $na) (local.get $nb)))
    (local.set $ua (if (result i32) (local.get $na) (then (call $i256_neg_unchecked (local.get $a))) (else (local.get $a))))
    (local.set $ub (if (result i32) (local.get $nb) (then (call $i256_neg_unchecked (local.get $b))) (else (local.get $b))))
    (local.set $up (call $u256_mul (local.get $ua) (local.get $ub)))
    (if (global.get $reverted) (then (return (local.get $up))))
    (if (local.get $rneg)
      (then
        (if (i32.and (call $i256_is_neg (local.get $up)) (i32.eqz (call $i256_is_min (local.get $up))))
          (then (call $set_revert (i32.const {ovf_p}) (i32.const {ovf_l})) (return (call $b32_zero))))
        (return (call $i256_neg_unchecked (local.get $up)))
      )
      (else
        (if (call $i256_is_neg (local.get $up))
          (then (call $set_revert (i32.const {ovf_p}) (i32.const {ovf_l})) (return (call $b32_zero))))
        (return (local.get $up))
      )
    )
    (local.get $up)
  )
  (func $i256_divmod (param $a i32) (param $b i32) (param $want_rem i32) (result i32)
    (local $na i32) (local $nb i32) (local $ua i32) (local $ub i32) (local $u i32) (local $b_is_neg1 i32)
    (if (i32.wrap_i64 (call $b32_eq (local.get $b) (call $b32_zero)))
      (then (call $set_revert (i32.const {div0_p}) (i32.const {div0_l})) (return (call $b32_zero))))
    (local.set $b_is_neg1
      (i32.and
        (i32.and (i64.eq (i64.load (local.get $b)) (i64.const -1)) (i64.eq (i64.load offset=8 (local.get $b)) (i64.const -1)))
        (i32.and (i64.eq (i64.load offset=16 (local.get $b)) (i64.const -1)) (i64.eq (i64.load offset=24 (local.get $b)) (i64.const -1)))))
    (if (i32.and (call $i256_is_min (local.get $a)) (local.get $b_is_neg1))
      (then
        (if (i32.eqz (local.get $want_rem))
          (then (call $set_revert (i32.const {ovf_p}) (i32.const {ovf_l}))))
        (return (call $b32_zero))))
    (local.set $na (call $i256_is_neg (local.get $a)))
    (local.set $nb (call $i256_is_neg (local.get $b)))
    (local.set $ua (if (result i32) (local.get $na) (then (call $i256_neg_unchecked (local.get $a))) (else (local.get $a))))
    (local.set $ub (if (result i32) (local.get $nb) (then (call $i256_neg_unchecked (local.get $b))) (else (local.get $b))))
    (local.set $u (call $u256_divmod (local.get $ua) (local.get $ub) (local.get $want_rem)))
    (if (local.get $want_rem)
      (then
        (if (local.get $na) (then (return (call $i256_neg_unchecked (local.get $u))))))
      (else
        (if (i32.xor (local.get $na) (local.get $nb)) (then (return (call $i256_neg_unchecked (local.get $u)))))))
    (local.get $u)
  )

  ;; String helper: allocate [u32 len, bytes...] from (ptr, len)
  (func $str_from_raw (param $p i32) (param $l i32) (result i32)
    (local $s i32)
    (local.set $s (call $alloc (i32.add (i32.const 4) (local.get $l))))
    (i32.store (local.get $s) (local.get $l))
    (call $memcpy (i32.add (local.get $s) (i32.const 4)) (local.get $p) (local.get $l))
    (local.get $s)
  )

  ;; String equality
  (func $str_eq (param $a i32) (param $b i32) (result i64)
    (local $la i32) (local $i i32)
    (local.set $la (i32.load (local.get $a)))
    (if (i32.ne (local.get $la) (i32.load (local.get $b))) (then (return (i64.const 0))))
    (block $brk
      (loop $lp
        (br_if $brk (i32.ge_u (local.get $i) (local.get $la)))
        (if (i32.ne
              (i32.load8_u (i32.add (i32.add (local.get $a) (i32.const 4)) (local.get $i)))
              (i32.load8_u (i32.add (i32.add (local.get $b) (i32.const 4)) (local.get $i))))
          (then (return (i64.const 0))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $lp)
      )
    )
    (i64.const 1)
  )

  ;; Build KV key by concatenating (p1, l1) + (p2, l2) -> returns [u32 len, bytes...]
  (func $key_concat (param $p1 i32) (param $l1 i32) (param $p2 i32) (param $l2 i32) (result i32)
    (local $tot i32) (local $buf i32)
    (local.set $tot (i32.add (local.get $l1) (local.get $l2)))
    (local.set $buf (call $alloc (i32.add (i32.const 4) (local.get $tot))))
    (i32.store (local.get $buf) (local.get $tot))
    (call $memcpy (i32.add (local.get $buf) (i32.const 4)) (local.get $p1) (local.get $l1))
    (call $memcpy (i32.add (i32.add (local.get $buf) (i32.const 4)) (local.get $l1)) (local.get $p2) (local.get $l2))
    (local.get $buf)
  )

  ;; Format unsigned i64 as ASCII decimal string [u32 len, digits...]
  (func $fmt_u64_dec (param $v i64) (result i32)
    (local $tmp i32) (local $n i32) (local $i i32) (local $out i32)
    (local.set $tmp (call $alloc (i32.const 24)))
    (if (i64.eqz (local.get $v))
      (then
        (i32.store8 (local.get $tmp) (i32.const 48))
        (local.set $n (i32.const 1))
      )
      (else
        (block $brk
          (loop $lp
            (br_if $brk (i64.eqz (local.get $v)))
            (i32.store8 (i32.add (local.get $tmp) (local.get $n))
              (i32.add (i32.const 48) (i32.wrap_i64 (i64.rem_u (local.get $v) (i64.const 10)))))
            (local.set $v (i64.div_u (local.get $v) (i64.const 10)))
            (local.set $n (i32.add (local.get $n) (i32.const 1)))
            (br $lp)
          )
        )
      )
    )
    (local.set $out (call $alloc (i32.add (i32.const 4) (local.get $n))))
    (i32.store (local.get $out) (local.get $n))
    (block $brk2
      (loop $lp2
        (br_if $brk2 (i32.ge_u (local.get $i) (local.get $n)))
        (i32.store8 (i32.add (i32.add (local.get $out) (i32.const 4)) (local.get $i))
          (i32.load8_u (i32.add (local.get $tmp) (i32.sub (i32.sub (local.get $n) (i32.const 1)) (local.get $i)))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $lp2)
      )
    )
    (local.get $out)
  )

  ;; Format signed i64 as ASCII decimal string [u32 len, '-'?, digits...]
  (func $fmt_i64_dec (param $v i64) (result i32)
    (local $mag i64) (local $d i32) (local $dl i32) (local $out i32)
    (if (i64.ge_s (local.get $v) (i64.const 0))
      (then (return (call $fmt_u64_dec (local.get $v)))))
    (local.set $mag (i64.sub (i64.const 0) (local.get $v)))
    (local.set $d (call $fmt_u64_dec (local.get $mag)))
    (local.set $dl (i32.load (local.get $d)))
    (local.set $out (call $alloc (i32.add (i32.const 5) (local.get $dl))))
    (i32.store (local.get $out) (i32.add (i32.const 1) (local.get $dl)))
    (i32.store8 (i32.add (local.get $out) (i32.const 4)) (i32.const 45))
    (call $memcpy (i32.add (local.get $out) (i32.const 5)) (i32.add (local.get $d) (i32.const 4)) (local.get $dl))
    (local.get $out)
  )

  ;; Format raw bytes (p, l) as "0x..." lowercase hex string [u32 len, ascii...]
  (func $fmt_hex (param $p i32) (param $l i32) (result i32)
    (local $out i32) (local $i i32) (local $b i32) (local $hi i32) (local $lo i32) (local $dst i32)
    (local.set $out (call $alloc (i32.add (i32.const 6) (i32.mul (local.get $l) (i32.const 2)))))
    (i32.store (local.get $out) (i32.add (i32.const 2) (i32.mul (local.get $l) (i32.const 2))))
    (i32.store8 (i32.add (local.get $out) (i32.const 4)) (i32.const 48))
    (i32.store8 (i32.add (local.get $out) (i32.const 5)) (i32.const 120))
    (block $brk
      (loop $lp
        (br_if $brk (i32.ge_u (local.get $i) (local.get $l)))
        (local.set $b (i32.load8_u (i32.add (local.get $p) (local.get $i))))
        (local.set $hi (i32.shr_u (local.get $b) (i32.const 4)))
        (local.set $lo (i32.and (local.get $b) (i32.const 15)))
        (local.set $dst (i32.add (i32.add (local.get $out) (i32.const 6)) (i32.mul (local.get $i) (i32.const 2))))
        (i32.store8 (local.get $dst) (select (i32.add (i32.const 48) (local.get $hi)) (i32.add (i32.const 87) (local.get $hi)) (i32.lt_u (local.get $hi) (i32.const 10))))
        (i32.store8 offset=1 (local.get $dst) (select (i32.add (i32.const 48) (local.get $lo)) (i32.add (i32.const 87) (local.get $lo)) (i32.lt_u (local.get $lo) (i32.const 10))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $lp)
      )
    )
    (local.get $out)
  )

  ;; Format little-endian 256-bit unsigned integer: decimal if < 2^64, else 0x big-endian hex
  (func $fmt_u256 (param $p i32) (result i32)
    (if (i64.eqz (i64.or (i64.load offset=8 (local.get $p)) (i64.or (i64.load offset=16 (local.get $p)) (i64.load offset=24 (local.get $p)))))
      (then (return (call $fmt_u64_dec (i64.load (local.get $p))))))
    (call $fmt_hex (call $b32_rev (local.get $p)) (i32.const 32))
  )

{storage_helpers}  ;; SHA3-256 helper over raw (ptr, len) -> 32-byte heap ptr
  (func $hash_sha3 (param $p i32) (param $l i32) (result i32)
    (local $out i32)
    (call $crypto_sha3256 (local.get $p) (local.get $l) (i32.const 32816))
    (local.set $out (call $b32_zero))
    (call $memcpy (local.get $out) (i32.load (i32.const 32816)) (i32.const 32))
    (local.get $out)
  )

  ;; SHA3-256 over two concatenated 32-byte values (a || b) -> 32-byte heap ptr
  (func $hash_sha3_pair (param $a i32) (param $b i32) (result i32)
    (local $buf i32)
    (local.set $buf (call $alloc (i32.const 64)))
    (call $memcpy (local.get $buf) (local.get $a) (i32.const 32))
    (call $memcpy (i32.add (local.get $buf) (i32.const 32)) (local.get $b) (i32.const 32))
    (call $hash_sha3 (local.get $buf) (i32.const 64))
  )

  ;; Contract address helper -> 32-byte heap ptr
  (func $get_contract_address (result i32)
    (local $out i32) (local $p i32) (local $l i32)
    (call $ctx_contract_address (i32.const 32800))
    (local.set $p (i32.load (i32.const 32800)))
    (local.set $l (i32.load (i32.const 32804)))
    (local.set $out (call $b32_zero))
    (if (i32.gt_u (local.get $l) (i32.const 32)) (then (local.set $l (i32.const 32))))
    (call $memcpy (local.get $out) (local.get $p) (local.get $l))
    (local.get $out)
  )

"#,
            storage_helpers = if self.slots {
                include_str!("slots.wat")
            } else {
                include_str!("legacy.wat")
            },
            ovf_p = err_ovf.0,
            ovf_l = err_ovf.1,
            udf_p = err_udf.0,
            udf_l = err_udf.1,
            div0_p = err_div0.0,
            div0_l = err_div0.1
        );

        if self.uses_caller_tag {
            out.push_str(
                r#"  ;; Caller tag helper -> 32-byte heap ptr (omitted when contract never reads msg.sender / msg.callerTag!)
  (func $get_caller_tag (result i32)
    (local $out i32) (local $p i32) (local $l i32)
    (call $ctx_caller_tag (i32.const 32800))
    (local.set $p (i32.load (i32.const 32800)))
    (local.set $l (i32.load (i32.const 32804)))
    (local.set $out (call $b32_zero))
    (if (i32.gt_u (local.get $l) (i32.const 32)) (then (local.set $l (i32.const 32))))
    (call $memcpy (local.get $out) (local.get $p) (local.get $l))
    (local.get $out)
  )
"#,
            );
        }
        if self.uses_b40 || self.uses_caller_tag40 || self.uses_verify_tag40 || self.uses_derive_tag40 {
            out.push_str(
                r#"  ;; 40-byte zeroed tag40 / bytes40 heap allocator & equality helper
  (func $b40_zero (result i32)
    (local $p i32)
    (local.set $p (call $alloc (i32.const 40)))
    (i64.store (local.get $p) (i64.const 0))
    (i64.store offset=8 (local.get $p) (i64.const 0))
    (i64.store offset=16 (local.get $p) (i64.const 0))
    (i64.store offset=24 (local.get $p) (i64.const 0))
    (i64.store offset=32 (local.get $p) (i64.const 0))
    (local.get $p)
  )
  (func $b40_eq (param $a i32) (param $b i32) (result i64)
    (i64.extend_i32_u
      (i32.and
        (i32.and
          (i32.and (i64.eq (i64.load (local.get $a)) (i64.load (local.get $b)))
                   (i64.eq (i64.load offset=8 (local.get $a)) (i64.load offset=8 (local.get $b))))
          (i32.and (i64.eq (i64.load offset=16 (local.get $a)) (i64.load offset=16 (local.get $b)))
                   (i64.eq (i64.load offset=24 (local.get $a)) (i64.load offset=24 (local.get $b)))))
        (i64.eq (i64.load offset=32 (local.get $a)) (i64.load offset=32 (local.get $b)))))
  )
"#,
            );
        }
        if self.uses_caller_tag40 {
            out.push_str(
                r#"  ;; Solid VM contract+chain-bound 40-byte caller tag40 helper (omitted if msg.sender unread)
  (func $get_caller_tag40 (result i32)
    (local $out i32) (local $p i32) (local $l i32)
    (call $ctx_caller_tag40 (i32.const 32800))
    (local.set $p (i32.load (i32.const 32800)))
    (local.set $l (i32.load (i32.const 32804)))
    (local.set $out (call $b40_zero))
    (if (i32.gt_u (local.get $l) (i32.const 40)) (then (local.set $l (i32.const 40))))
    (call $memcpy (local.get $out) (local.get $p) (local.get $l))
    (local.get $out)
  )
"#,
            );
        }
        if self.uses_verify_tag40 {
            out.push_str(
                r#"  ;; Solid VM native tag40 contract+chain checksum verifier
  (func $host_verify_tag40 (param $tag_ptr i32) (param $tgt_ptr i32) (param $tgt_len i32) (result i32)
    (call $ctx_verify_tag40 (local.get $tag_ptr) (i32.const 40) (local.get $tgt_ptr) (local.get $tgt_len))
  )
"#,
            );
        }
        if self.uses_derive_tag40 {
            out.push_str(
                r#"  ;; Solid VM native tag40 derivation for explicit or self target contract
  (func $host_derive_tag40 (param $raw_ptr i32) (param $tgt_ptr i32) (param $tgt_len i32) (result i32)
    (local $out i32) (local $p i32) (local $l i32)
    (call $ctx_derive_tag40 (local.get $raw_ptr) (i32.const 32) (local.get $tgt_ptr) (local.get $tgt_len) (i32.const 32800))
    (local.set $p (i32.load (i32.const 32800)))
    (local.set $l (i32.load (i32.const 32804)))
    (local.set $out (call $b40_zero))
    (if (i32.gt_u (local.get $l) (i32.const 40)) (then (local.set $l (i32.const 40))))
    (call $memcpy (local.get $out) (local.get $p) (local.get $l))
    (local.get $out)
  )
  (func $host_derive_tag40_self (param $raw_ptr i32) (result i32)
    (call $host_derive_tag40 (local.get $raw_ptr) (i32.const 0) (i32.const 0))
  )
"#,
            );
        }
        if !self.slots {
            out.push_str(
                r#"  ;; Legacy raw 32-byte slot write helper for FIP-1967 sstore
  (func $kv_store_b32 (param $k i32) (param $v i32)
    (call $kv_set (local.get $k) (i32.const 32) (local.get $v) (i32.const 32))
  )
"#,
            );
        }
        if self.uses_poseidon2_hash {
            out.push_str(
                r#"  ;; FIP-114 Level 1: KoalaBear Poseidon2-16 sponge hash over raw (ptr, len) -> 32B heap ptr
  (func $hash_poseidon2 (param $p i32) (param $l i32) (result i32)
    (local $out i32)
    (call $crypto_poseidon2_hash (local.get $p) (local.get $l) (i32.const 32832))
    (local.set $out (call $b32_zero))
    (call $memcpy (local.get $out) (i32.load (i32.const 32832)) (i32.const 32))
    (local.get $out)
  )
"#,
            );
        }
        if self.uses_poseidon2_compress {
            out.push_str(
                r#"  ;; FIP-114 Level 1: Strict KoalaBear Poseidon2-16 2-to-1 compression (32B, 32B) -> 32B heap ptr
  (func $hash_poseidon2_compress (param $a i32) (param $b i32) (result i32)
    (local $out i32)
    (call $crypto_poseidon2_compress (local.get $a) (i32.const 32) (local.get $b) (i32.const 32) (i32.const 32832))
    (local.set $out (call $b32_zero))
    (if (i32.eqz (i32.load8_u (i32.const 32832)))
      (then
        (call $memcpy (local.get $out) (i32.load (i32.const 32836)) (i32.const 32))
      )
      (else
        (call $set_revert (i32.load (i32.const 32836)) (i32.load (i32.const 32840)))
      )
    )
    (local.get $out)
  )
"#,
            );
        }
        if self.uses_verify_stark {
            out.push_str(
                r#"  ;; FIP-114 Level 1/2: Host Plonky3 STARK verification (vid32, proof_bytes, pub_bytes) -> bool i64
  (func $host_verify_stark (param $vid i32) (param $proof i32) (param $pub i32) (result i64)
    (i64.extend_i32_u
      (call $crypto_verify_stark
        (local.get $vid) (i32.const 32)
        (i32.add (local.get $proof) (i32.const 4)) (i32.load (local.get $proof))
        (i32.add (local.get $pub) (i32.const 4)) (i32.load (local.get $pub))
      )
    )
  )
"#,
            );
        }
        if self.uses_l2_limbs {
            out.push_str(
                r#"  ;; FIP-114 Level 2: Encode 32B LE uint128 heap ptr into canonical KoalaBear limbs5_pad8 (32B)
  (func $u128_to_limbs5_b32 (param $src i32) (result i32)
    (local $lo i64) (local $hi i64) (local $out i32)
    (local.set $lo (i64.load (local.get $src)))
    (local.set $hi (i64.load offset=8 (local.get $src)))
    (local.set $out (call $b32_zero))
    (i32.store (local.get $out)
      (i32.wrap_i64 (i64.and (local.get $lo) (i64.const 67108863))))
    (i32.store offset=4 (local.get $out)
      (i32.wrap_i64 (i64.and (i64.shr_u (local.get $lo) (i64.const 26)) (i64.const 67108863))))
    (i32.store offset=8 (local.get $out)
      (i32.wrap_i64 (i64.and
        (i64.or (i64.shr_u (local.get $lo) (i64.const 52)) (i64.shl (local.get $hi) (i64.const 12)))
        (i64.const 67108863))))
    (i32.store offset=12 (local.get $out)
      (i32.wrap_i64 (i64.and (i64.shr_u (local.get $hi) (i64.const 14)) (i64.const 67108863))))
    (i32.store offset=16 (local.get $out)
      (i32.wrap_i64 (i64.and (i64.shr_u (local.get $hi) (i64.const 40)) (i64.const 16777215))))
    (local.get $out)
  )
  ;; FIP-114 Level 2: Encode scalar i64 into canonical KoalaBear limbs5_pad8 (32B)
  (func $u64_to_limbs5_b32 (param $v i64) (result i32)
    (local $out i32)
    (local.set $out (call $b32_zero))
    (i32.store (local.get $out)
      (i32.wrap_i64 (i64.and (local.get $v) (i64.const 67108863))))
    (i32.store offset=4 (local.get $out)
      (i32.wrap_i64 (i64.and (i64.shr_u (local.get $v) (i64.const 26)) (i64.const 67108863))))
    (i32.store offset=8 (local.get $out)
      (i32.wrap_i64 (i64.shr_u (local.get $v) (i64.const 52))))
    (local.get $out)
  )
"#,
            );
        }
        if self.uses_shielded_mapping {
            let empty_sub = koala_empty_subtree_hashes();
            let mut zeros_flat = Vec::with_capacity(KOALA_TREE_DEPTH * 32);
            for lvl in 0..KOALA_TREE_DEPTH {
                zeros_flat.extend_from_slice(&koala_digest_to_bytes32(&empty_sub[lvl]));
            }
            let (zeros_p, _) = self.intern_bytes(&zeros_flat);
            let (empty_root_p, _) = self.intern_bytes(&koala_empty_note_tree_root_bytes());
            let (err_nf_p, err_nf_l) = self.intern_str("shielded mapping: nullifier already spent");
            let halted = self.early_exit_cond();
            if self.slots {
                let _ = write!(
                    out,
                    r#"  ;; FIP-114 Level 2 (v0.7.0): Depth-20 KoalaBear Poseidon2-16 shielded mapping
  ;; with bounded 64-root refcounted ring-buffer + automatic 2^20 epoch rollover (slots)
  (func $smap_slot_key (param $base i64) (param $off i64) (result i32)
    (local $k i32) (local $s i64)
    (local.set $k (call $b32_zero))
    (local.set $s (i64.add (local.get $base) (local.get $off)))
    (i32.store8 offset=24 (local.get $k) (i32.wrap_i64 (i64.shr_u (local.get $s) (i64.const 56))))
    (i32.store8 offset=25 (local.get $k) (i32.wrap_i64 (i64.shr_u (local.get $s) (i64.const 48))))
    (i32.store8 offset=26 (local.get $k) (i32.wrap_i64 (i64.shr_u (local.get $s) (i64.const 40))))
    (i32.store8 offset=27 (local.get $k) (i32.wrap_i64 (i64.shr_u (local.get $s) (i64.const 32))))
    (i32.store8 offset=28 (local.get $k) (i32.wrap_i64 (i64.shr_u (local.get $s) (i64.const 24))))
    (i32.store8 offset=29 (local.get $k) (i32.wrap_i64 (i64.shr_u (local.get $s) (i64.const 16))))
    (i32.store8 offset=30 (local.get $k) (i32.wrap_i64 (i64.shr_u (local.get $s) (i64.const 8))))
    (i32.store8 offset=31 (local.get $k) (i32.wrap_i64 (local.get $s)))
    (local.get $k)
  )
  (func $smap_next_index (param $base i64) (result i64)
    (i64.load (call $field (call $smap_slot_key (local.get $base) (i64.const 1)) (i32.const 24) (i32.const 8) (i32.const 0)))
  )
  (func $smap_epoch (param $base i64) (result i64)
    (i64.load (call $field (call $smap_slot_key (local.get $base) (i64.const 7)) (i32.const 24) (i32.const 8) (i32.const 0)))
  )
  (func $smap_root (param $base i64) (result i32)
    (local $out i32)
    (if (i64.eqz (call $smap_next_index (local.get $base)))
      (then
        (local.set $out (call $b32_zero))
        (call $memcpy (local.get $out) (i32.const {empty_root_p}) (i32.const 32))
        (return (local.get $out))
      )
    )
    (call $get_word (call $smap_slot_key (local.get $base) (i64.const 0)))
  )
  (func $smap_is_valid_root (param $base i64) (param $r i32) (result i64)
    (local $slot i32)
    (if (i32.wrap_i64 (call $b32_eq (local.get $r) (i32.const {empty_root_p})))
      (then (return (i64.const 1)))
    )
    (local.set $slot (call $child (call $smap_slot_key (local.get $base) (i64.const 2)) (local.get $r)))
    (if (i64.ne (i64.load (call $field (local.get $slot) (i32.const 24) (i32.const 8) (i32.const 0))) (i64.const 0))
      (then (return (i64.const 1)))
    )
    (local.set $slot (call $child (call $smap_slot_key (local.get $base) (i64.const 8)) (local.get $r)))
    (i64.extend_i32_u (i32.ne (i32.wrap_i64 (i64.load (call $field (local.get $slot) (i32.const 31) (i32.const 1) (i32.const 0)))) (i32.const 0)))
  )
  (func $smap_is_nullified (param $base i64) (param $nf i32) (result i64)
    (local $slot i32)
    (local.set $slot (call $child (call $smap_slot_key (local.get $base) (i64.const 3)) (local.get $nf)))
    (i64.extend_i32_u (i32.ne (i32.wrap_i64 (i64.load (call $field (local.get $slot) (i32.const 31) (i32.const 1) (i32.const 0)))) (i32.const 0)))
  )
  (func $smap_nullify (param $base i64) (param $nf i32)
    (local $slot i32)
    (if {halted} (then (return)))
    (if (i64.ne (call $smap_is_nullified (local.get $base) (local.get $nf)) (i64.const 0))
      (then
        (call $set_revert (i32.const {err_nf_p}) (i32.const {err_nf_l}))
        (return)
      )
    )
    (local.set $slot (call $child (call $smap_slot_key (local.get $base) (i64.const 3)) (local.get $nf)))
    (call $set_field (local.get $slot) (call $u256_from_u64 (i64.const 1)) (i32.const 31) (i32.const 1))
  )
  (func $smap_insert (param $base i64) (param $leaf i32) (result i32)
    (local $idx i64) (local $pos i64) (local $lv i32) (local $cur i32)
    (local $fr_base i32) (local $fr_slot i32) (local $left i32) (local $vr_slot i32)
    (local $cursor i64) (local $ring_slot i32) (local $old_root i32) (local $old_cnt i64)
    (local $prev_root i32) (local $arch_slot i32) (local $ep i64)
    (if {halted} (then (return (call $b32_zero))))
    (local.set $idx (call $smap_next_index (local.get $base)))
    (if (i64.ge_u (local.get $idx) (i64.const 1048576))
      (then
        ;; Automatic epoch rollover at 2^20 leaves: archive completed epoch root permanently,
        ;; increment epoch counter, and restart active tree at leaf index 0.
        (local.set $prev_root (call $get_word (call $smap_slot_key (local.get $base) (i64.const 0))))
        (local.set $arch_slot (call $child (call $smap_slot_key (local.get $base) (i64.const 8)) (local.get $prev_root)))
        (call $set_field (local.get $arch_slot) (call $u256_from_u64 (i64.const 1)) (i32.const 31) (i32.const 1))
        (local.set $ep (call $smap_epoch (local.get $base)))
        (call $set_field (call $smap_slot_key (local.get $base) (i64.const 7)) (call $u256_from_u64 (i64.add (local.get $ep) (i64.const 1))) (i32.const 24) (i32.const 8))
        (local.set $idx (i64.const 0))
      )
    )
    (local.set $fr_base (call $smap_slot_key (local.get $base) (i64.const 4)))
    (local.set $cur (local.get $leaf))
    (local.set $pos (local.get $idx))
    (local.set $lv (i32.const 0))
    (block $done
      (loop $lp
        (br_if $done (i32.ge_u (local.get $lv) (i32.const 20)))
        (local.set $fr_slot (call $child (local.get $fr_base)
          (call $key_word (call $u256_from_u64 (i64.extend_i32_u (local.get $lv))) (i32.const 24) (i32.const 8) (i32.const 0))))
        (if (i64.eqz (i64.and (local.get $pos) (i64.const 1)))
          (then
            (call $put_word (local.get $fr_slot) (local.get $cur))
            (local.set $cur (call $hash_poseidon2_compress (local.get $cur) (i32.add (i32.const {zeros_p}) (i32.mul (local.get $lv) (i32.const 32)))))
          )
          (else
            (local.set $left (call $get_word (local.get $fr_slot)))
            (local.set $cur (call $hash_poseidon2_compress (local.get $left) (local.get $cur)))
          )
        )
        (if {halted} (then (return (call $b32_zero))))
        (local.set $pos (i64.shr_u (local.get $pos) (i64.const 1)))
        (local.set $lv (i32.add (local.get $lv) (i32.const 1)))
        (br $lp)
      )
    )
    (call $put_word (call $smap_slot_key (local.get $base) (i64.const 0)) (local.get $cur))
    (call $set_field (call $smap_slot_key (local.get $base) (i64.const 1)) (call $u256_from_u64 (i64.add (local.get $idx) (i64.const 1))) (i32.const 24) (i32.const 8))
    ;; Bounded 64-root refcounted ring-buffer update (O(1) storage & O(1) validity lookup)
    (local.set $cursor (i64.load (call $field (call $smap_slot_key (local.get $base) (i64.const 5)) (i32.const 24) (i32.const 8) (i32.const 0))))
    (local.set $ring_slot (call $child (call $smap_slot_key (local.get $base) (i64.const 6))
      (call $key_word (call $u256_from_u64 (i64.and (local.get $cursor) (i64.const 63))) (i32.const 24) (i32.const 8) (i32.const 0))))
    (if (i64.ge_u (local.get $cursor) (i64.const 64))
      (then
        (local.set $old_root (call $get_word (local.get $ring_slot)))
        (local.set $vr_slot (call $child (call $smap_slot_key (local.get $base) (i64.const 2)) (local.get $old_root)))
        (local.set $old_cnt (i64.load (call $field (local.get $vr_slot) (i32.const 24) (i32.const 8) (i32.const 0))))
        (if (i64.gt_u (local.get $old_cnt) (i64.const 0))
          (then
            (call $set_field (local.get $vr_slot) (call $u256_from_u64 (i64.sub (local.get $old_cnt) (i64.const 1))) (i32.const 24) (i32.const 8))
          )
        )
      )
    )
    (call $put_word (local.get $ring_slot) (local.get $cur))
    (local.set $vr_slot (call $child (call $smap_slot_key (local.get $base) (i64.const 2)) (local.get $cur)))
    (local.set $old_cnt (i64.load (call $field (local.get $vr_slot) (i32.const 24) (i32.const 8) (i32.const 0))))
    (call $set_field (local.get $vr_slot) (call $u256_from_u64 (i64.add (local.get $old_cnt) (i64.const 1))) (i32.const 24) (i32.const 8))
    (call $set_field (call $smap_slot_key (local.get $base) (i64.const 5)) (call $u256_from_u64 (i64.add (local.get $cursor) (i64.const 1))) (i32.const 24) (i32.const 8))
    (local.get $cur)
  )
"#
                );
            } else {
                let _ = write!(
                    out,
                    r#"  ;; FIP-114 Level 2 (v0.7.0): Depth-20 KoalaBear Poseidon2-16 shielded mapping
  ;; with bounded 64-root refcounted ring-buffer + automatic 2^20 epoch rollover (legacy KV)
  (func $smap_kv_key (param $pfx_p i32) (param $pfx_l i32) (param $tag i32) (param $arg_p i32) (param $arg_l i32) (result i32)
    (local $buf i32) (local $tot i32)
    (local.set $tot (i32.add (i32.add (local.get $pfx_l) (i32.const 1)) (local.get $arg_l)))
    (local.set $buf (call $alloc (i32.add (i32.const 4) (local.get $tot))))
    (i32.store (local.get $buf) (local.get $tot))
    (call $memcpy (i32.add (local.get $buf) (i32.const 4)) (local.get $pfx_p) (local.get $pfx_l))
    (i32.store8 (i32.add (i32.add (local.get $buf) (i32.const 4)) (local.get $pfx_l)) (local.get $tag))
    (if (local.get $arg_l)
      (then (call $memcpy (i32.add (i32.add (local.get $buf) (i32.const 5)) (local.get $pfx_l)) (local.get $arg_p) (local.get $arg_l)))
    )
    (local.get $buf)
  )
  (func $smap_next_index_kv (param $pp i32) (param $pl i32) (result i64)
    (local $k i32)
    (local.set $k (call $smap_kv_key (local.get $pp) (local.get $pl) (i32.const 105) (i32.const 0) (i32.const 0)))
    (call $kv_load_i64 (i32.add (local.get $k) (i32.const 4)) (i32.load (local.get $k)))
  )
  (func $smap_epoch_kv (param $pp i32) (param $pl i32) (result i64)
    (local $k i32)
    (local.set $k (call $smap_kv_key (local.get $pp) (local.get $pl) (i32.const 101) (i32.const 0) (i32.const 0)))
    (call $kv_load_i64 (i32.add (local.get $k) (i32.const 4)) (i32.load (local.get $k)))
  )
  (func $smap_root_kv (param $pp i32) (param $pl i32) (result i32)
    (local $k i32) (local $out i32)
    (if (i64.eqz (call $smap_next_index_kv (local.get $pp) (local.get $pl)))
      (then
        (local.set $out (call $b32_zero))
        (call $memcpy (local.get $out) (i32.const {empty_root_p}) (i32.const 32))
        (return (local.get $out))
      )
    )
    (local.set $k (call $smap_kv_key (local.get $pp) (local.get $pl) (i32.const 114) (i32.const 0) (i32.const 0)))
    (call $kv_load_b32 (i32.add (local.get $k) (i32.const 4)) (i32.load (local.get $k)))
  )
  (func $smap_is_valid_root_kv (param $pp i32) (param $pl i32) (param $r i32) (result i64)
    (local $k i32)
    (if (i32.wrap_i64 (call $b32_eq (local.get $r) (i32.const {empty_root_p})))
      (then (return (i64.const 1)))
    )
    (local.set $k (call $smap_kv_key (local.get $pp) (local.get $pl) (i32.const 118) (local.get $r) (i32.const 32)))
    (if (i64.ne (call $kv_load_i64 (i32.add (local.get $k) (i32.const 4)) (i32.load (local.get $k))) (i64.const 0))
      (then (return (i64.const 1)))
    )
    (local.set $k (call $smap_kv_key (local.get $pp) (local.get $pl) (i32.const 97) (local.get $r) (i32.const 32)))
    (i64.extend_i32_u (i64.ne (call $kv_load_i64 (i32.add (local.get $k) (i32.const 4)) (i32.load (local.get $k))) (i64.const 0)))
  )
  (func $smap_is_nullified_kv (param $pp i32) (param $pl i32) (param $nf i32) (result i64)
    (local $k i32)
    (local.set $k (call $smap_kv_key (local.get $pp) (local.get $pl) (i32.const 110) (local.get $nf) (i32.const 32)))
    (i64.extend_i32_u (i64.ne (call $kv_load_i64 (i32.add (local.get $k) (i32.const 4)) (i32.load (local.get $k))) (i64.const 0)))
  )
  (func $smap_nullify_kv (param $pp i32) (param $pl i32) (param $nf i32)
    (local $k i32)
    (if {halted} (then (return)))
    (if (i64.ne (call $smap_is_nullified_kv (local.get $pp) (local.get $pl) (local.get $nf)) (i64.const 0))
      (then
        (call $set_revert (i32.const {err_nf_p}) (i32.const {err_nf_l}))
        (return)
      )
    )
    (local.set $k (call $smap_kv_key (local.get $pp) (local.get $pl) (i32.const 110) (local.get $nf) (i32.const 32)))
    (call $kv_store_i64 (i32.add (local.get $k) (i32.const 4)) (i32.load (local.get $k)) (i64.const 1))
  )
  (func $smap_insert_kv (param $pp i32) (param $pl i32) (param $leaf i32) (result i32)
    (local $idx i64) (local $pos i64) (local $lv i32) (local $cur i32)
    (local $lvbuf i32) (local $fk i32) (local $left i32) (local $rk i32)
    (local $cursor i64) (local $ring_k i32) (local $old_root i32) (local $old_cnt i64)
    (local $prev_root i32) (local $ep i64)
    (if {halted} (then (return (call $b32_zero))))
    (local.set $idx (call $smap_next_index_kv (local.get $pp) (local.get $pl)))
    (if (i64.ge_u (local.get $idx) (i64.const 1048576))
      (then
        (local.set $rk (call $smap_kv_key (local.get $pp) (local.get $pl) (i32.const 114) (i32.const 0) (i32.const 0)))
        (local.set $prev_root (call $kv_load_b32 (i32.add (local.get $rk) (i32.const 4)) (i32.load (local.get $rk))))
        (local.set $rk (call $smap_kv_key (local.get $pp) (local.get $pl) (i32.const 97) (local.get $prev_root) (i32.const 32)))
        (call $kv_store_i64 (i32.add (local.get $rk) (i32.const 4)) (i32.load (local.get $rk)) (i64.const 1))
        (local.set $ep (call $smap_epoch_kv (local.get $pp) (local.get $pl)))
        (local.set $rk (call $smap_kv_key (local.get $pp) (local.get $pl) (i32.const 101) (i32.const 0) (i32.const 0)))
        (call $kv_store_i64 (i32.add (local.get $rk) (i32.const 4)) (i32.load (local.get $rk)) (i64.add (local.get $ep) (i64.const 1)))
        (local.set $idx (i64.const 0))
      )
    )
    (local.set $lvbuf (call $alloc (i32.const 4)))
    (local.set $cur (local.get $leaf))
    (local.set $pos (local.get $idx))
    (local.set $lv (i32.const 0))
    (block $done
      (loop $lp
        (br_if $done (i32.ge_u (local.get $lv) (i32.const 20)))
        (i32.store (local.get $lvbuf) (local.get $lv))
        (local.set $fk (call $smap_kv_key (local.get $pp) (local.get $pl) (i32.const 102) (local.get $lvbuf) (i32.const 4)))
        (if (i64.eqz (i64.and (local.get $pos) (i64.const 1)))
          (then
            (call $kv_set (i32.add (local.get $fk) (i32.const 4)) (i32.load (local.get $fk)) (local.get $cur) (i32.const 32))
            (local.set $cur (call $hash_poseidon2_compress (local.get $cur) (i32.add (i32.const {zeros_p}) (i32.mul (local.get $lv) (i32.const 32)))))
          )
          (else
            (local.set $left (call $kv_load_b32 (i32.add (local.get $fk) (i32.const 4)) (i32.load (local.get $fk))))
            (local.set $cur (call $hash_poseidon2_compress (local.get $left) (local.get $cur)))
          )
        )
        (if {halted} (then (return (call $b32_zero))))
        (local.set $pos (i64.shr_u (local.get $pos) (i64.const 1)))
        (local.set $lv (i32.add (local.get $lv) (i32.const 1)))
        (br $lp)
      )
    )
    (local.set $rk (call $smap_kv_key (local.get $pp) (local.get $pl) (i32.const 114) (i32.const 0) (i32.const 0)))
    (call $kv_set (i32.add (local.get $rk) (i32.const 4)) (i32.load (local.get $rk)) (local.get $cur) (i32.const 32))
    (local.set $rk (call $smap_kv_key (local.get $pp) (local.get $pl) (i32.const 105) (i32.const 0) (i32.const 0)))
    (call $kv_store_i64 (i32.add (local.get $rk) (i32.const 4)) (i32.load (local.get $rk)) (i64.add (local.get $idx) (i64.const 1)))
    ;; Bounded 64-root refcounted ring-buffer update (legacy KV)
    (local.set $rk (call $smap_kv_key (local.get $pp) (local.get $pl) (i32.const 99) (i32.const 0) (i32.const 0)))
    (local.set $cursor (call $kv_load_i64 (i32.add (local.get $rk) (i32.const 4)) (i32.load (local.get $rk))))
    (i32.store (local.get $lvbuf) (i32.wrap_i64 (i64.and (local.get $cursor) (i64.const 63))))
    (local.set $ring_k (call $smap_kv_key (local.get $pp) (local.get $pl) (i32.const 115) (local.get $lvbuf) (i32.const 4)))
    (if (i64.ge_u (local.get $cursor) (i64.const 64))
      (then
        (local.set $old_root (call $kv_load_b32 (i32.add (local.get $ring_k) (i32.const 4)) (i32.load (local.get $ring_k))))
        (local.set $rk (call $smap_kv_key (local.get $pp) (local.get $pl) (i32.const 118) (local.get $old_root) (i32.const 32)))
        (local.set $old_cnt (call $kv_load_i64 (i32.add (local.get $rk) (i32.const 4)) (i32.load (local.get $rk))))
        (if (i64.gt_u (local.get $old_cnt) (i64.const 0))
          (then
            (call $kv_store_i64 (i32.add (local.get $rk) (i32.const 4)) (i32.load (local.get $rk)) (i64.sub (local.get $old_cnt) (i64.const 1)))
          )
        )
      )
    )
    (call $kv_set (i32.add (local.get $ring_k) (i32.const 4)) (i32.load (local.get $ring_k)) (local.get $cur) (i32.const 32))
    (local.set $rk (call $smap_kv_key (local.get $pp) (local.get $pl) (i32.const 118) (local.get $cur) (i32.const 32)))
    (local.set $old_cnt (call $kv_load_i64 (i32.add (local.get $rk) (i32.const 4)) (i32.load (local.get $rk))))
    (call $kv_store_i64 (i32.add (local.get $rk) (i32.const 4)) (i32.load (local.get $rk)) (i64.add (local.get $old_cnt) (i64.const 1)))
    (local.set $rk (call $smap_kv_key (local.get $pp) (local.get $pl) (i32.const 99) (i32.const 0) (i32.const 0)))
    (call $kv_store_i64 (i32.add (local.get $rk) (i32.const 4)) (i32.load (local.get $rk)) (i64.add (local.get $cursor) (i64.const 1)))
    (local.get $cur)
  )
"#
                );
            }
        }
        if self.uses_attached_cm {
            out.push_str(
                r#"  ;; FIP-114 Level 1: attached-value-commitment() -> 32B heap ptr
  (func $get_attached_commitment (result i32)
    (local $out i32) (local $p i32) (local $l i32)
    (call $ctx_attached_cm (i32.const 32832))
    (local.set $p (i32.load (i32.const 32832)))
    (local.set $l (i32.load (i32.const 32836)))
    (local.set $out (call $b32_zero))
    (if (i32.gt_u (local.get $l) (i32.const 32)) (then (local.set $l (i32.const 32))))
    (call $memcpy (local.get $out) (local.get $p) (local.get $l))
    (local.get $out)
  )
"#,
            );
        }
        if self.uses_disclosed_val {
            out.push_str(
                r#"  ;; FIP-114 Level 1: disclosed-value-le() -> 32B LE uint128 heap ptr (0 if None)
  (func $get_disclosed_value (result i32)
    (local $out i32) (local $p i32) (local $l i32)
    (call $ctx_disclosed_le (i32.const 32832))
    (local.set $out (call $b32_zero))
    (if (i32.load8_u (i32.const 32832))
      (then
        (local.set $p (i32.load (i32.const 32836)))
        (local.set $l (i32.load (i32.const 32840)))
        (if (i32.gt_u (local.get $l) (i32.const 16)) (then (local.set $l (i32.const 16))))
        (call $memcpy (local.get $out) (local.get $p) (local.get $l))
      )
    )
    (local.get $out)
  )
  (func $get_has_disclosed_value (result i64)
    (call $ctx_disclosed_le (i32.const 32832))
    (i64.extend_i32_u (i32.ne (i32.load8_u (i32.const 32832)) (i32.const 0)))
  )
"#,
            );
        }
        if self.uses_emit_shielded {
            let halted = self.early_exit_cond();
            let _ = write!(
                out,
                r#"  ;; FIP-114 Level 1: emit-shielded-output(ek_bytes, spk32, val_u128_32, memo_bytes) -> cm32
  (func $host_emit_shielded (param $ek i32) (param $spk i32) (param $val i32) (param $memo i32) (result i32)
    (local $out i32)
    (if {halted} (then (return (call $b32_zero))))
    (call $ctx_emit_shielded
      (i32.add (local.get $ek) (i32.const 4)) (i32.load (local.get $ek))
      (local.get $spk) (i32.const 32)
      (local.get $val) (i32.const 16)
      (i32.add (local.get $memo) (i32.const 4)) (i32.load (local.get $memo))
      (i32.const 32832)
    )
    (local.set $out (call $b32_zero))
    (if (i32.eqz (i32.load8_u (i32.const 32832)))
      (then
        (call $memcpy (local.get $out) (i32.load (i32.const 32836)) (i32.const 32))
      )
      (else
        (call $set_revert (i32.load (i32.const 32836)) (i32.load (i32.const 32840)))
      )
    )
    (local.get $out)
  )
"#,
            );
        }
        if self.uses_delegate_call {
            let halted = self.early_exit_cond();
            let _ = write!(
                out,
                r#"  ;; FIP-1967: delegate-call(impl32, payload_bytes) -> bytes [u32 len, raw bytes...]
  (func $host_delegate_call (param $impl i32) (param $pl i32) (result i32)
    (if {halted} (then (return (call $str_from_raw (i32.const 0) (i32.const 0)))))
    (call $ctx_delegate_call
      (local.get $impl) (i32.const 32)
      (i32.add (local.get $pl) (i32.const 4)) (i32.load (local.get $pl))
      (i32.const 32832)
    )
    (if (i32.eqz (i32.load8_u (i32.const 32832)))
      (then
        (return (call $str_from_raw (i32.load (i32.const 32836)) (i32.load (i32.const 32840))))
      )
      (else
        (call $set_revert (i32.load (i32.const 32836)) (i32.load (i32.const 32840)))
      )
    )
    (call $str_from_raw (i32.const 0) (i32.const 0))
  )
"#,
            );
        }
        if self.uses_unchecked_wide {
            crate::v080_wat::emit_unchecked_wide_helpers(out);
        }
        if self.uses_wide_bit {
            crate::v080_wat::emit_wide_bitwise_helpers(out);
        }
        if self.uses_wide_shift {
            crate::v080_wat::emit_wide_shift_helpers(out);
        }
        if self.uses_b32_lt {
            crate::v080_wat::emit_b32_lt_helper(out);
        }
        if self.uses_nonpow2_wide {
            crate::v080_wat::emit_nonpow2_wide_helpers(out, err_ovf);
        }
        if self.uses_exp {
            crate::v080_wat::emit_exp_helpers(out, self.uses_unchecked_wide);
        }
        if self.uses_keccak256 {
            let tbl = crate::yul::keccak256_const_table();
            let (tbl_ptr, _) = self.intern_bytes(&tbl);
            crate::yul::emit_keccak256_wat(out, tbl_ptr);
        }
        if self.uses_yul {
            let err_oob = self.intern_str("assembly memory access out of bounds");
            let err_inv = self.intern_str("assembly revert");
            crate::yul::emit_yul_runtime_wat(
                out,
                self.slots,
                err_oob,
                err_inv,
                self.uses_yul_call,
                self.uses_yul_staticcall,
                self.uses_yul_delegatecall,
                self.uses_yul_tstorage,
                self.uses_yul_log,
            );
        }
        let err_sealed_env = if self.uses_custody_emit_sealed {
            Some(self.intern_str("custody: sealedEnvelope must be 1813 bytes"))
        } else {
            None
        };
        crate::v080_wat::emit_v13_host_wrappers(
            out,
            self.uses_call_contract,
            self.uses_static_call,
            self.uses_clone_contract,
            self.uses_init_cloned,
            self.uses_blake3,
            self.uses_mldsa65,
            self.uses_mldsa87,
            self.uses_slh_dsa,
            self.uses_custody,
            err_sealed_env,
            self.uses_custody_notes,
            self.uses_yul,
        );
        crate::v080_wat::emit_v13_gas_host_wrappers(
            out,
            self.uses_call_contract_gas,
            self.uses_static_call_gas,
            self.uses_delegate_call_gas,
            self.uses_yul,
        );
        crate::v080_wat::emit_v15_deferred_wrappers(
            out,
            self.uses_deferred,
            self.uses_deferred_cancel,
            self.uses_deferred_is_pending,
            self.uses_yul,
        );
    }

    fn emit_constructor_fn(
        &mut self,
        out: &mut String,
        ctor: &ConstructorDecl,
        key_init_flag: (u32, u32),
        err_init: (u32, u32),
    ) -> Result<()> {
        let mut locals: HashMap<String, Type> = HashMap::new();
        let mut local_decls = String::new();
        let mut params_wat = String::new();
        for p in &ctor.params {
            if locals.insert(p.name.clone(), p.ty.clone()).is_some() {
                bail!("duplicate constructor parameter `{}`", p.name);
            }
            let _ = write!(params_wat, " (param $l_{} {})", p.name, wasm_ty(&p.ty));
        }

        // Collect inner local declarations (reject duplicates `[FORC-M03]`)
        collect_stmt_locals(&ctor.body, &mut locals, &mut local_decls)?;

        self.extra_locals.clear();
        self.current_mutability = Mutability::Mutable;
        self.current_ret_ty = None;
        self.in_constructor = true;
        self.in_shielded_fn = false;
        self.current_shielded_fn = None;
        self.current_proof_param = None;
        self.emitted_circuit_verify = false;
        self.in_deferred_body = false;
        self.current_fn_scope = "constructor".to_string();
        self.current_fn_defer_idx = 0;
        self.declared_locals = ctor.params.iter().map(|p| p.name.clone()).collect();

        let mut body_wat = String::new();
        if self.uses_yul {
            self.emit_revert_guard(&mut body_wat, None);
        }
        if self.slots {
            let key = key_init_flag.0;
            writeln!(body_wat, "    (if (i32.wrap_i64 (i64.load (call $field (i32.const {key}) (i32.const 24) (i32.const 8) (i32.const 0)))) (then (call $set_revert (i32.const {}) (i32.const {})) (return)))",err_init.0,err_init.1)?;
            writeln!(body_wat,"    (call $set_field (i32.const {key}) (call $u256_from_u64 (i64.const 1)) (i32.const 0) (i32.const 32))")?;
        } else {
            // Guard against double initialization
            let _ = writeln!(
            body_wat,
            "    (if (i64.ne (call $kv_load_i64 (i32.const {}) (i32.const {})) (i64.const 0))\n      (then (call $set_revert (i32.const {}) (i32.const {})) (return)))",
            key_init_flag.0, key_init_flag.1, err_init.0, err_init.1
        );
            let _ = writeln!(
                body_wat,
                "    (call $kv_store_i64 (i32.const {}) (i32.const {}) (i64.const 1))",
                key_init_flag.0, key_init_flag.1
            );
        }
        // Apply state variable default initializers (e.g. `uint8 public decimals = 18;`)
        for sv in &self.contract.state_vars {
            if let Some(init_expr) = &sv.init {
                self.emit_state_var_write(&mut body_wat, &sv.name, &sv.ty, init_expr, &locals)?;
                self.emit_revert_guard(&mut body_wat, None);
            }
        }

        // Emit constructor body
        for stmt in &ctor.body {
            self.emit_stmt(&mut body_wat, stmt, &locals, None)?;
        }

        self.in_constructor = false;
        let extra = self.extra_locals.concat();
        let _ = writeln!(
            out,
            "  (func $fn_ctor{params_wat}\n{local_decls}{extra}    (local $tmp_i32 i32) (local $tmp_i64 i64) (local $tmp_key i32) (local $tmp_a i32) (local $tmp_b i32)\n{body_wat}  )\n"
        );
        Ok(())
    }

    fn emit_user_function(&mut self, out: &mut String, f: &FunctionDecl) -> Result<()> {
        let mut locals: HashMap<String, Type> = HashMap::new();
        let mut local_decls = String::new();
        let mut params_wat = String::new();
        let effective_params = public_abi_params(&f.sig);
        for p in &effective_params {
            if locals.insert(p.name.clone(), p.ty.clone()).is_some() {
                bail!("duplicate parameter `{}` in function `{}`", p.name, f.sig.name);
            }
            let _ = write!(params_wat, " (param $l_{} {})", p.name, wasm_ty(&p.ty));
        }
        let ret_wat = match &f.sig.returns {
            Some(rt) => format!(" (result {})", wasm_ty(rt)),
            None => String::new(),
        };
        let fbody = f.body.as_deref().unwrap_or(&[]);
        collect_stmt_locals(fbody, &mut locals, &mut local_decls)?;

        self.extra_locals.clear();
        self.loop_stack.clear();
        self.unchecked_depth = 0;
        self.current_mutability = f.sig.mutability.clone();
        self.current_ret_ty = f.sig.returns.clone();
        self.in_constructor = false;
        self.in_shielded_fn = f.sig.is_shielded;
        self.current_shielded_fn = if f.sig.is_shielded {
            Some(f.sig.name.clone())
        } else {
            None
        };
        self.current_proof_param = if f.sig.is_shielded {
            effective_params.last().map(|p| p.name.clone())
        } else {
            None
        };
        self.emitted_circuit_verify = false;
        self.in_deferred_body = false;
        self.current_fn_scope = f.sig.name.clone();
        self.current_fn_defer_idx = 0;
        self.declared_locals = effective_params.iter().map(|p| p.name.clone()).collect();

        let mut body_wat = String::new();
        if self.uses_yul {
            self.emit_revert_guard(&mut body_wat, f.sig.returns.as_ref());
        }
        for stmt in fbody {
            self.emit_stmt(&mut body_wat, stmt, &locals, f.sig.returns.as_ref())?;
        }
        if f.sig.is_shielded && !self.emitted_circuit_verify {
            bail!(
                "internal error: shielded function `{}` never emitted STARK proof verification",
                f.sig.name
            );
        }
        // Fallback default return if control falls off end
        if let Some(rt) = &f.sig.returns {
            self.emit_default_val(&mut body_wat, rt);
            body_wat.push('\n');
        }
        self.in_shielded_fn = false;
        self.current_shielded_fn = None;
        self.current_proof_param = None;
        self.emitted_circuit_verify = false;

        let extra = self.extra_locals.concat();
        let _ = writeln!(
            out,
            "  (func $fn_{}{params_wat}{ret_wat}\n{local_decls}{extra}    (local $tmp_i32 i32) (local $tmp_i64 i64) (local $tmp_key i32) (local $tmp_a i32) (local $tmp_b i32)\n{body_wat}  )\n",
            f.sig.name
        );
        Ok(())
    }

    /// Emits the pinned `FIP-114` Level 2 KoalaBear STARK circuit proof verification against
    /// the canonical domain-bound `FTL2ST02` envelope right at the `Stmt::CircuitBlock` site.
    fn emit_l2_circuit_verify(
        &mut self,
        body_wat: &mut String,
        fn_name: &str,
        ret_ty: Option<&Type>,
    ) -> Result<()> {
        let circ = self
            .circuits
            .get(fn_name)
            .cloned()
            .ok_or_else(|| anyhow!("missing compiled FIP-114 L2 circuit for `{fn_name}`"))?;
        self.uses_verify_stark = true;
        self.uses_chain_id = true;
        let vid = circ.verifier_id_bytes();
        let desc = circ.descriptor_bytes();
        let (vid_p, _) = self.intern_bytes(&vid);
        let (magic_p, _) = self.intern_bytes(L2_STMT_MAGIC_V2);
        let (desc_p, desc_l) = self.intern_bytes(&desc);
        let header_len = 48usize; // magic(8) + chain_id(8) + contract_address(32)
        let total_stmt_len = header_len + desc_l as usize + circ.public_bindings.len() * 32;
        let stmt_buf = self.alloc_extra_local("l2_stmt", "i32");
        let (err_pf_p, err_pf_l) = self.intern_str("FIP-114 L2: invalid shielded proof");

        let _ = writeln!(
            body_wat,
            "    (local.set {stmt_buf} (call $alloc (i32.const {})))\n    (i32.store (local.get {stmt_buf}) (i32.const {total_stmt_len}))\n    (call $memcpy (i32.add (local.get {stmt_buf}) (i32.const 4)) (i32.const {magic_p}) (i32.const 8))\n    (i64.store (i32.add (local.get {stmt_buf}) (i32.const 12)) (call $ctx_chain_id))\n    (call $memcpy (i32.add (local.get {stmt_buf}) (i32.const 20)) (call $get_contract_address) (i32.const 32))\n    (call $memcpy (i32.add (local.get {stmt_buf}) (i32.const 52)) (i32.const {desc_p}) (i32.const {desc_l}))",
            4 + total_stmt_len
        );
        for (idx, binding) in circ.public_bindings.iter().enumerate() {
            let dst_off = 4 + header_len + desc_l as usize + idx * 32;
            match binding {
                PublicBinding::ContractAddress => {
                    self.uses_poseidon2_hash = true;
                    let _ = writeln!(
                        body_wat,
                        "    (call $memcpy (i32.add (local.get {stmt_buf}) (i32.const {dst_off})) (call $hash_poseidon2 (call $get_contract_address) (i32.const 32)) (i32.const 32))"
                    );
                }
                PublicBinding::CanonicalDigest { param_name } => {
                    let _ = writeln!(
                        body_wat,
                        "    (call $memcpy (i32.add (local.get {stmt_buf}) (i32.const {dst_off})) (local.get $l_{param_name}) (i32.const 32))"
                    );
                }
                PublicBinding::HashedBytes32 { param_name } => {
                    self.uses_poseidon2_hash = true;
                    let _ = writeln!(
                        body_wat,
                        "    (call $memcpy (i32.add (local.get {stmt_buf}) (i32.const {dst_off})) (call $hash_poseidon2 (local.get $l_{param_name}) (i32.const 32)) (i32.const 32))"
                    );
                }
                PublicBinding::HashedDynamic { param_name } => {
                    self.uses_poseidon2_hash = true;
                    let _ = writeln!(
                        body_wat,
                        "    (call $memcpy (i32.add (local.get {stmt_buf}) (i32.const {dst_off})) (call $hash_poseidon2 (i32.add (local.get $l_{param_name}) (i32.const 4)) (i32.load (local.get $l_{param_name}))) (i32.const 32))"
                    );
                }
                PublicBinding::Uint128Limbs { param_name } => {
                    self.uses_l2_limbs = true;
                    let _ = writeln!(
                        body_wat,
                        "    (call $memcpy (i32.add (local.get {stmt_buf}) (i32.const {dst_off})) (call $u128_to_limbs5_b32 (local.get $l_{param_name})) (i32.const 32))"
                    );
                }
                PublicBinding::ScalarU64Limbs { param_name } => {
                    self.uses_l2_limbs = true;
                    let _ = writeln!(
                        body_wat,
                        "    (call $memcpy (i32.add (local.get {stmt_buf}) (i32.const {dst_off})) (call $u64_to_limbs5_b32 (local.get $l_{param_name})) (i32.const 32))"
                    );
                }
            }
        }
        let proof_param = self.current_proof_param.as_deref().unwrap_or("zkProof");
        let _ = writeln!(
            body_wat,
            "    (if (i64.eqz (call $host_verify_stark (i32.const {vid_p}) (local.get $l_{proof_param}) (local.get {stmt_buf})))\n      (then\n        (call $set_revert (i32.const {err_pf_p}) (i32.const {err_pf_l}))"
        );
        if let Some(rt) = ret_ty {
            self.emit_default_val(body_wat, rt);
            body_wat.push_str("\n        (return)\n");
        } else {
            body_wat.push_str("        (return)\n");
        }
        body_wat.push_str("      )\n    )\n");
        Ok(())
    }

    fn alloc_deferred_opcode(
        &mut self,
        kind: &str,
        enclosing_fn: &str,
        capture_sig: &str,
        fn_local_index: u32,
    ) -> u32 {
        // FORLICA-006: Scope continuation opcodes to `(contract.name, enclosing_fn, canonical_capture_types_sig, fn_local_index)`
        // rather than a global file-order counter so inserting a `defer` in another function or
        // changing capture types during a FIP-1967 proxy upgrade can NEVER collide with or misroute
        // pending V1 deferred entries into a different V2 body!
        let mut attempt: u32 = 0;
        loop {
            let mut input = Vec::with_capacity(96);
            input.extend_from_slice(b"fort:defer:");
            input.extend_from_slice(kind.as_bytes());
            input.extend_from_slice(b":v2:");
            input.extend_from_slice(self.contract.name.as_bytes());
            input.push(b':');
            input.extend_from_slice(enclosing_fn.as_bytes());
            input.push(b':');
            input.extend_from_slice(capture_sig.as_bytes());
            input.push(b':');
            input.extend_from_slice(&fn_local_index.to_le_bytes());
            if attempt > 0 {
                input.extend_from_slice(b":retry:");
                input.extend_from_slice(&attempt.to_le_bytes());
            }
            let h = sha3_256(&input);
            let op = u32::from_be_bytes([h[0], h[1], h[2], h[3]]);
            if op != 0 && self.used_selectors.insert(op) {
                return op;
            }
            attempt = attempt.wrapping_add(1);
        }
    }

    fn emit_encode_captured_local(
        &mut self,
        out: &mut String,
        buf_local: &str,
        name: &str,
        ty: &Type,
        ret_ty: Option<&Type>,
    ) -> Result<()> {
        match ty {
            Type::Bool => {
                let _ = writeln!(
                    out,
                    "    (local.set $tmp_i32 (call $alloc (i32.const 1)))\n    (i32.store8 (local.get $tmp_i32) (i64.ne (local.get $l_{name}) (i64.const 0)))\n    (local.set {buf_local} (call $key_concat (i32.add (local.get {buf_local}) (i32.const 4)) (i32.load (local.get {buf_local})) (local.get $tmp_i32) (i32.const 1)))"
                );
            }
            Type::Uint(8) | Type::Int(8) => {
                let _ = writeln!(
                    out,
                    "    (local.set $tmp_i32 (call $alloc (i32.const 1)))\n    (i32.store8 (local.get $tmp_i32) (i32.wrap_i64 (local.get $l_{name})))\n    (local.set {buf_local} (call $key_concat (i32.add (local.get {buf_local}) (i32.const 4)) (i32.load (local.get {buf_local})) (local.get $tmp_i32) (i32.const 1)))"
                );
            }
            Type::Uint(16) | Type::Int(16) => {
                let _ = writeln!(
                    out,
                    "    (local.set $tmp_i32 (call $alloc (i32.const 2)))\n    (i32.store16 (local.get $tmp_i32) (i32.wrap_i64 (local.get $l_{name})))\n    (local.set {buf_local} (call $key_concat (i32.add (local.get {buf_local}) (i32.const 4)) (i32.load (local.get {buf_local})) (local.get $tmp_i32) (i32.const 2)))"
                );
            }
            Type::Uint(32) | Type::Int(32) => {
                let _ = writeln!(
                    out,
                    "    (local.set $tmp_i32 (call $alloc (i32.const 4)))\n    (i32.store (local.get $tmp_i32) (i32.wrap_i64 (local.get $l_{name})))\n    (local.set {buf_local} (call $key_concat (i32.add (local.get {buf_local}) (i32.const 4)) (i32.load (local.get {buf_local})) (local.get $tmp_i32) (i32.const 4)))"
                );
            }
            Type::Bytes4 => {
                let _ = writeln!(
                    out,
                    "    (local.set $tmp_i32 (call $alloc (i32.const 4)))\n    (i32.store8 (local.get $tmp_i32) (i32.wrap_i64 (i64.shr_u (local.get $l_{name}) (i64.const 24))))\n    (i32.store8 offset=1 (local.get $tmp_i32) (i32.wrap_i64 (i64.shr_u (local.get $l_{name}) (i64.const 16))))\n    (i32.store8 offset=2 (local.get $tmp_i32) (i32.wrap_i64 (i64.shr_u (local.get $l_{name}) (i64.const 8))))\n    (i32.store8 offset=3 (local.get $tmp_i32) (i32.wrap_i64 (local.get $l_{name})))\n    (local.set {buf_local} (call $key_concat (i32.add (local.get {buf_local}) (i32.const 4)) (i32.load (local.get {buf_local})) (local.get $tmp_i32) (i32.const 4)))"
                );
            }
            Type::Uint(64) | Type::Int(64) => {
                let _ = writeln!(
                    out,
                    "    (local.set $tmp_i32 (call $alloc (i32.const 8)))\n    (i64.store (local.get $tmp_i32) (local.get $l_{name}))\n    (local.set {buf_local} (call $key_concat (i32.add (local.get {buf_local}) (i32.const 4)) (i32.load (local.get {buf_local})) (local.get $tmp_i32) (i32.const 8)))"
                );
            }
            Type::Uint(bits @ (24 | 40 | 48 | 56)) | Type::Int(bits @ (24 | 40 | 48 | 56)) => {
                let n = (*bits / 8) as usize;
                let _ = writeln!(
                    out,
                    "    (local.set $tmp_i32 (call $alloc (i32.const 8)))\n    (i64.store (local.get $tmp_i32) (local.get $l_{name}))\n    (local.set {buf_local} (call $key_concat (i32.add (local.get {buf_local}) (i32.const 4)) (i32.load (local.get {buf_local})) (local.get $tmp_i32) (i32.const {n})))"
                );
            }
            Type::Uint(bits @ 72..=248) | Type::Int(bits @ 72..=248) => {
                let n = (*bits / 8) as usize;
                let _ = writeln!(
                    out,
                    "    (local.set $tmp_i32 (local.get $l_{name}))\n    (if (i32.eqz (local.get $tmp_i32)) (then (local.set $tmp_i32 (call $b32_zero))))\n    (local.set {buf_local} (call $key_concat (i32.add (local.get {buf_local}) (i32.const 4)) (i32.load (local.get {buf_local})) (local.get $tmp_i32) (i32.const {n})))"
                );
            }
            Type::Tag40 | Type::Bytes40 => {
                self.uses_b40 = true;
                let _ = writeln!(
                    out,
                    "    (local.set $tmp_i32 (local.get $l_{name}))\n    (if (i32.eqz (local.get $tmp_i32)) (then (local.set $tmp_i32 (call $b40_zero))))\n    (local.set {buf_local} (call $key_concat (i32.add (local.get {buf_local}) (i32.const 4)) (i32.load (local.get {buf_local})) (local.get $tmp_i32) (i32.const 40)))"
                );
            }
            Type::Uint(256)
            | Type::Int(256)
            | Type::Address
            | Type::Tag32
            | Type::Bytes32
            | Type::Timer
            | Type::ContractRef(_) => {
                let _ = writeln!(
                    out,
                    "    (local.set $tmp_i32 (local.get $l_{name}))\n    (if (i32.eqz (local.get $tmp_i32)) (then (local.set $tmp_i32 (call $b32_zero))))\n    (local.set {buf_local} (call $key_concat (i32.add (local.get {buf_local}) (i32.const 4)) (i32.load (local.get {buf_local})) (local.get $tmp_i32) (i32.const 32)))"
                );
            }
            Type::FixedBytes(n) => {
                let n = *n as usize;
                if n <= 8 {
                    let _ = writeln!(out, "    (local.set $tmp_i32 (call $alloc (i32.const {n})))");
                    for bi in 0..n {
                        let sh = (n - 1 - bi) * 8;
                        let _ = writeln!(
                            out,
                            "    (i32.store8 offset={bi} (local.get $tmp_i32) (i32.wrap_i64 (i64.shr_u (local.get $l_{name}) (i64.const {sh}))))"
                        );
                    }
                    let _ = writeln!(
                        out,
                        "    (local.set {buf_local} (call $key_concat (i32.add (local.get {buf_local}) (i32.const 4)) (i32.load (local.get {buf_local})) (local.get $tmp_i32) (i32.const {n})))"
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "    (local.set $tmp_i32 (local.get $l_{name}))\n    (if (i32.eqz (local.get $tmp_i32)) (then (local.set $tmp_i32 (call $b32_zero))))\n    (local.set {buf_local} (call $key_concat (i32.add (local.get {buf_local}) (i32.const 4)) (i32.load (local.get {buf_local})) (local.get $tmp_i32) (i32.const {n})))"
                    );
                }
            }
            Type::String | Type::Bytes => {
                let (l16_p, l16_l) = self.err_len16;
                let _ = writeln!(
                    out,
                    "    (local.set $tmp_i32 (local.get $l_{name}))\n    (if (i32.eqz (local.get $tmp_i32)) (then (local.set $tmp_i32 (call $str_from_raw (i32.const 0) (i32.const 0)))))\n    (if (i32.gt_u (i32.load (local.get $tmp_i32)) (i32.const 65535))\n      (then (call $set_revert (i32.const {l16_p}) (i32.const {l16_l}))))"
                );
                self.emit_revert_guard(out, ret_ty);
                let _ = writeln!(
                    out,
                    "    (local.set $tmp_a (call $alloc (i32.const 2)))\n    (i32.store16 (local.get $tmp_a) (i32.load (local.get $tmp_i32)))\n    (local.set {buf_local} (call $key_concat (i32.add (local.get {buf_local}) (i32.const 4)) (i32.load (local.get {buf_local})) (local.get $tmp_a) (i32.const 2)))\n    (local.set {buf_local} (call $key_concat (i32.add (local.get {buf_local}) (i32.const 4)) (i32.load (local.get {buf_local})) (i32.add (local.get $tmp_i32) (i32.const 4)) (i32.load (local.get $tmp_i32))))"
                );
            }
            Type::Array(inner) => {
                let elem_bytes = fixed_elem_byte_width(inner)?;
                let (l16_p, l16_l) = self.err_len16;
                let _ = writeln!(
                    out,
                    "    (local.set $tmp_i32 (local.get $l_{name}))\n    (if (i32.eqz (local.get $tmp_i32)) (then (local.set $tmp_i32 (call $str_from_raw (i32.const 0) (i32.const 0)))))\n    (local.set $tmp_b (i32.div_u (i32.load (local.get $tmp_i32)) (i32.const {elem_bytes})))\n    (if (i32.gt_u (local.get $tmp_b) (i32.const 65535))\n      (then (call $set_revert (i32.const {l16_p}) (i32.const {l16_l}))))"
                );
                self.emit_revert_guard(out, ret_ty);
                let _ = writeln!(
                    out,
                    "    (local.set $tmp_a (call $alloc (i32.const 2)))\n    (i32.store16 (local.get $tmp_a) (local.get $tmp_b))\n    (local.set {buf_local} (call $key_concat (i32.add (local.get {buf_local}) (i32.const 4)) (i32.load (local.get {buf_local})) (local.get $tmp_a) (i32.const 2)))\n    (local.set {buf_local} (call $key_concat (i32.add (local.get {buf_local}) (i32.const 4)) (i32.load (local.get {buf_local})) (i32.add (local.get $tmp_i32) (i32.const 4)) (i32.load (local.get $tmp_i32))))"
                );
            }
            other => bail!("unsupported captured local variable `{name}` type {:?}", other),
        }
        Ok(())
    }

    fn emit_deferred_continuation_fns(
        &mut self,
        out: &mut String,
        spec: &DeferredContinuationSpec,
    ) -> Result<()> {
        let mut params_wat = String::new();
        let mut base_locals: HashMap<String, Type> = HashMap::new();
        for (name, ty) in &spec.captures {
            base_locals.insert(name.clone(), ty.clone());
            let _ = write!(params_wat, " (param $l_{name} {})", wasm_ty(ty));
        }

        // 1. Optional guard function `$__defer_guard_{k}` evaluated in strict `View` mutability.
        if let Some(ref guard_expr) = spec.guard {
            self.extra_locals.clear();
            self.loop_stack.clear();
            self.unchecked_depth = 0;
            self.current_mutability = Mutability::View;
            self.current_ret_ty = Some(Type::Bool);
            self.in_constructor = false;
            self.in_shielded_fn = false;
            self.current_shielded_fn = None;
            self.emitted_circuit_verify = false;
            self.in_deferred_body = false;
            self.declared_locals = spec.captures.iter().map(|(n, _)| n.clone()).collect();

            let mut guard_wat = String::new();
            if self.uses_yul {
                self.emit_revert_guard(&mut guard_wat, Some(&Type::Bool));
            }
            let gty = self.emit_expr(&mut guard_wat, guard_expr, &base_locals, Some(&Type::Bool))?;
            if gty == Type::Timer {
                self.emit_coerce(&mut guard_wat, &gty, &Type::Bool)?;
            } else if gty != Type::Bool {
                bail!(
                    "defer(...) guard expression must have type `bool` or `timer`, found {:?}",
                    gty
                );
            }
            guard_wat.push_str("    (i64.const 0)\n    (i64.ne)\n    (i64.extend_i32_u)\n");

            let extra = self.extra_locals.concat();
            let _ = writeln!(
                out,
                "  (func $__defer_guard_{}{params_wat} (result i64)\n{extra}    (local $tmp_i32 i32) (local $tmp_i64 i64) (local $tmp_key i32) (local $tmp_a i32) (local $tmp_b i32)\n{guard_wat}  )\n",
                spec.index
            );
        }

        // 2. Body function `$__defer_body_{k}` evaluated in `Mutable` (`external`) context.
        let mut body_locals = base_locals;
        let mut body_local_decls = String::new();
        collect_stmt_locals(&spec.body, &mut body_locals, &mut body_local_decls)?;

        self.extra_locals.clear();
        self.loop_stack.clear();
        self.unchecked_depth = 0;
        self.current_mutability = Mutability::Mutable;
        self.current_ret_ty = None;
        self.in_constructor = false;
        self.in_shielded_fn = false;
        self.current_shielded_fn = None;
        self.current_proof_param = None;
        self.emitted_circuit_verify = false;
        self.in_deferred_body = true;
        self.current_fn_scope = format!("{}::defer{}", spec.enclosing_fn, spec.fn_local_index);
        self.current_fn_defer_idx = 0;
        self.declared_locals = spec.captures.iter().map(|(n, _)| n.clone()).collect();

        let mut body_wat = String::new();
        if self.uses_yul {
            self.emit_revert_guard(&mut body_wat, None);
        }
        for stmt in &spec.body {
            self.emit_stmt(&mut body_wat, stmt, &body_locals, None)?;
        }
        self.in_deferred_body = false;

        let extra = self.extra_locals.concat();
        let _ = writeln!(
            out,
            "  (func $__defer_body_{}{params_wat}\n{body_local_decls}{extra}    (local $tmp_i32 i32) (local $tmp_i64 i64) (local $tmp_key i32) (local $tmp_a i32) (local $tmp_b i32)\n{body_wat}  )\n",
            spec.index
        );
        Ok(())
    }

    fn emit_default_val(&mut self, out: &mut String, ty: &Type) {
        if ty.is_scalar_int() {
            out.push_str("    (i64.const 0)");
        } else if ty.is_dynamic() {
            out.push_str("    (call $str_from_raw (i32.const 0) (i32.const 0))");
        } else if ty.is_bytes40_like() {
            self.uses_b40 = true;
            out.push_str("    (call $b40_zero)");
        } else if let Type::Tuple(tys) = ty {
            let _ = write!(out, "    (call $alloc (i32.const {}))", (tys.len().max(1)) * 8);
        } else {
            out.push_str("    (call $b32_zero)");
        }
    }

    fn emit_stmt(
        &mut self,
        out: &mut String,
        stmt: &Stmt,
        locals: &HashMap<String, Type>,
        ret_ty: Option<&Type>,
    ) -> Result<()> {
        match stmt {
            Stmt::VarDecl { ty, name, init, .. } => {
                if let Some(expr) = init {
                    let ety = self.emit_expr(out, expr, locals, Some(ty))?;
                    self.emit_coerce(out, &ety, ty)?;
                } else {
                    self.emit_default_val(out, ty);
                    out.push('\n');
                }
                let _ = writeln!(out, "    (local.set $l_{name})");
                self.declared_locals.insert(name.clone());
                self.emit_revert_guard(out, ret_ty);
                Ok(())
            }
            Stmt::Assign { target, op, value } => {
                self.emit_assign(out, target, *op, value, locals, ret_ty)
            }
            Stmt::Require { cond, reason } => {
                let (rp, rl) = self.intern_str(reason);
                self.emit_cond_i64(out, cond, locals, "require condition")?;
                let cond_local = self.alloc_extra_local("req", "i64");
                let _ = writeln!(out, "    (local.set {cond_local})");
                self.emit_revert_guard(out, ret_ty);
                let _ = writeln!(
                    out,
                    "    (if (i64.eqz (local.get {cond_local}))\n      (then\n        (call $set_revert (i32.const {rp}) (i32.const {rl}))"
                );
                if let Some(rt) = ret_ty {
                    self.emit_default_val(out, rt);
                    out.push_str("\n        (return)\n");
                } else {
                    out.push_str("        (return)\n");
                }
                out.push_str("      )\n    )\n");
                Ok(())
            }
            Stmt::Revert { reason } => {
                let (rp, rl) = self.intern_str(reason);
                let _ = writeln!(
                    out,
                    "    (call $set_revert (i32.const {rp}) (i32.const {rl}))"
                );
                if let Some(rt) = ret_ty {
                    self.emit_default_val(out, rt);
                    out.push_str("\n    (return)\n");
                } else {
                    out.push_str("    (return)\n");
                }
                Ok(())
            }
            Stmt::Emit { event, args } => {
                self.check_can_write_state("emit")?;
                let ev_decl = self
                    .events
                    .get(event)
                    .cloned()
                    .ok_or_else(|| anyhow!("undeclared event `{event}`"))?;
                if args.len() != ev_decl.params.len() {
                    bail!(
                        "event `{event}` expects {} arguments, got {}",
                        ev_decl.params.len(),
                        args.len()
                    );
                }
                // Persist deterministic TYPED event record (`u16 name_len || name || u8 argc || encoded_args...`)
                // with u16 LE length prefixes on dynamic args (`[FORC-M03]`).
                let (cnt_p, cnt_l) = if self.slots {
                    (0, 0)
                } else {
                    self.intern_str("for:log:count")
                };
                let (pfx_p, pfx_l) = if self.slots {
                    (0, 0)
                } else {
                    self.intern_str("for:log:")
                };
                let mut header = Vec::with_capacity(2 + event.len() + 1);
                header.extend_from_slice(&(event.len() as u16).to_le_bytes());
                header.extend_from_slice(event.as_bytes());
                header.push(args.len().min(255) as u8);
                let (hdr_p, hdr_l) = self.intern_bytes(&header);
                let ev_buf = self.alloc_extra_local("ev", "i32");
                let _ = writeln!(
                    out,
                    "    (local.set {ev_buf} (call $str_from_raw (i32.const {hdr_p}) (i32.const {hdr_l})))"
                );
                for (arg, param) in args.iter().zip(ev_decl.params.iter()) {
                    let aty = self.emit_expr(out, arg, locals, Some(&param.ty))?;
                    self.emit_coerce(out, &aty, &param.ty)?;
                    match &param.ty {
                        Type::Tag40 | Type::Bytes40 => {
                            let _ = writeln!(
                                out,
                                "    (local.set $tmp_i32)\n    (local.set {ev_buf} (call $key_concat (i32.add (local.get {ev_buf}) (i32.const 4)) (i32.load (local.get {ev_buf})) (local.get $tmp_i32) (i32.const 40)))"
                            );
                        }
                        Type::Address | Type::Tag32 | Type::Bytes32 | Type::Timer | Type::ContractRef(_) => {
                            let _ = writeln!(
                                out,
                                "    (local.set $tmp_i32)\n    (local.set {ev_buf} (call $key_concat (i32.add (local.get {ev_buf}) (i32.const 4)) (i32.load (local.get {ev_buf})) (local.get $tmp_i32) (i32.const 32)))"
                            );
                        }
                        Type::Uint(bits) | Type::Int(bits) if *bits >= 72 => {
                            let n = (*bits / 8) as usize;
                            let _ = writeln!(
                                out,
                                "    (local.set $tmp_i32)\n    (local.set {ev_buf} (call $key_concat (i32.add (local.get {ev_buf}) (i32.const 4)) (i32.load (local.get {ev_buf})) (local.get $tmp_i32) (i32.const {n})))"
                            );
                        }
                        Type::Bytes4 | Type::FixedBytes(_) => {
                            let n = if param.ty == Type::Bytes4 {
                                4usize
                            } else if let Type::FixedBytes(k) = param.ty {
                                k as usize
                            } else {
                                unreachable!()
                            };
                            if n <= 8 {
                                let _ = writeln!(
                                    out,
                                    "    (local.set $tmp_i64)\n    (local.set $tmp_i32 (call $alloc (i32.const {n})))"
                                );
                                for bi in 0..n {
                                    let sh = (n - 1 - bi) * 8;
                                    let _ = writeln!(
                                        out,
                                        "    (i32.store8 offset={bi} (local.get $tmp_i32) (i32.wrap_i64 (i64.shr_u (local.get $tmp_i64) (i64.const {sh}))))"
                                    );
                                }
                                let _ = writeln!(
                                    out,
                                    "    (local.set {ev_buf} (call $key_concat (i32.add (local.get {ev_buf}) (i32.const 4)) (i32.load (local.get {ev_buf})) (local.get $tmp_i32) (i32.const {n})))"
                                );
                            } else {
                                let _ = writeln!(
                                    out,
                                    "    (local.set $tmp_i32)\n    (local.set {ev_buf} (call $key_concat (i32.add (local.get {ev_buf}) (i32.const 4)) (i32.load (local.get {ev_buf})) (local.get $tmp_i32) (i32.const {n})))"
                                );
                            }
                        }
                        Type::Array(inner) => {
                            let elem_bytes = fixed_elem_byte_width(inner)?;
                            let (l16_p, l16_l) = self.err_len16;
                            let _ = writeln!(
                                out,
                                "    (local.set $tmp_i32)\n    (local.set $tmp_b (i32.div_u (i32.load (local.get $tmp_i32)) (i32.const {elem_bytes})))\n    (if (i32.gt_u (local.get $tmp_b) (i32.const 65535))\n      (then (call $set_revert (i32.const {l16_p}) (i32.const {l16_l}))))"
                            );
                            self.emit_revert_guard(out, ret_ty);
                            let _ = writeln!(
                                out,
                                "    (local.set $tmp_a (call $alloc (i32.const 2)))\n    (i32.store16 (local.get $tmp_a) (local.get $tmp_b))\n    (local.set {ev_buf} (call $key_concat (i32.add (local.get {ev_buf}) (i32.const 4)) (i32.load (local.get {ev_buf})) (local.get $tmp_a) (i32.const 2)))\n    (local.set {ev_buf} (call $key_concat (i32.add (local.get {ev_buf}) (i32.const 4)) (i32.load (local.get {ev_buf})) (i32.add (local.get $tmp_i32) (i32.const 4)) (i32.load (local.get $tmp_i32))))"
                            );
                        }
                        Type::String | Type::Bytes => {
                            let (l16_p, l16_l) = self.err_len16;
                            let _ = writeln!(
                                out,
                                "    (local.set $tmp_i32)\n    (if (i32.gt_u (i32.load (local.get $tmp_i32)) (i32.const 65535))\n      (then (call $set_revert (i32.const {l16_p}) (i32.const {l16_l}))))"
                            );
                            self.emit_revert_guard(out, ret_ty);
                            let _ = writeln!(
                                out,
                                "    (local.set $tmp_a (call $alloc (i32.const 2)))\n    (i32.store16 (local.get $tmp_a) (i32.load (local.get $tmp_i32)))\n    (local.set {ev_buf} (call $key_concat (i32.add (local.get {ev_buf}) (i32.const 4)) (i32.load (local.get {ev_buf})) (local.get $tmp_a) (i32.const 2)))\n    (local.set {ev_buf} (call $key_concat (i32.add (local.get {ev_buf}) (i32.const 4)) (i32.load (local.get {ev_buf})) (i32.add (local.get $tmp_i32) (i32.const 4)) (i32.load (local.get $tmp_i32))))"
                            );
                        }
                        _ => {
                            let _ = writeln!(
                                out,
                                "    (local.set $tmp_i64)\n    (local.set $tmp_i32 (call $alloc (i32.const 8)))\n    (i64.store (local.get $tmp_i32) (local.get $tmp_i64))\n    (local.set {ev_buf} (call $key_concat (i32.add (local.get {ev_buf}) (i32.const 4)) (i32.load (local.get {ev_buf})) (local.get $tmp_i32) (i32.const 8)))"
                            );
                        }
                    }
                    self.emit_revert_guard(out, ret_ty);
                }
                // [FORC-03] Guard against emitting events when `$reverted != 0` (covers 0-arg `emit Ping();` too!)
                self.emit_revert_guard(out, ret_ty);
                if self.slots {
                    let _ = writeln!(
                        out,
                        "    (call $host_event (i32.add (local.get {ev_buf}) (i32.const 4)) (i32.load (local.get {ev_buf})))"
                    );
                    return Ok(());
                }
                let _ = writeln!(
                    out,
                    "    (local.set $tmp_i64 (call $kv_load_i64 (i32.const {cnt_p}) (i32.const {cnt_l})))\n    (local.set $tmp_i32 (call $alloc (i32.const 8)))\n    (i64.store (local.get $tmp_i32) (local.get $tmp_i64))\n    (local.set $tmp_i32 (call $key_concat (i32.const {pfx_p}) (i32.const {pfx_l}) (local.get $tmp_i32) (i32.const 8)))\n    (call $kv_set (i32.add (local.get $tmp_i32) (i32.const 4)) (i32.load (local.get $tmp_i32)) (i32.add (local.get {ev_buf}) (i32.const 4)) (i32.load (local.get {ev_buf})))\n    (call $kv_store_i64 (i32.const {cnt_p}) (i32.const {cnt_l}) (i64.add (local.get $tmp_i64) (i64.const 1)))"
                );
                Ok(())
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
            } => {
                self.emit_cond_i64(out, cond, locals, "if condition")?;
                let cond_local = self.alloc_extra_local("if", "i64");
                let _ = writeln!(out, "    (local.set {cond_local})");
                self.emit_revert_guard(out, ret_ty);
                let _ = writeln!(
                    out,
                    "    (if (i64.ne (local.get {cond_local}) (i64.const 0))\n      (then"
                );
                let saved_declared = self.declared_locals.clone();
                for s in then_body {
                    self.emit_stmt(out, s, locals, ret_ty)?;
                }
                self.declared_locals = saved_declared.clone();
                out.push_str("      )\n");
                if !else_body.is_empty() {
                    out.push_str("      (else\n");
                    for s in else_body {
                        self.emit_stmt(out, s, locals, ret_ty)?;
                    }
                    self.declared_locals = saved_declared;
                    out.push_str("      )\n");
                }
                out.push_str("    )\n");
                Ok(())
            }
            Stmt::Defer {
                timestamp,
                gas_limit,
                guard,
                body,
                target,
            } => {
                self.check_can_write_state("defer(...)")?;
                self.uses_deferred = true;

                if let Some(lv) = target {
                    let tty = self.resolve_lvalue_type(lv, locals)?;
                    if !matches!(tty, Type::Timer | Type::Bytes32) {
                        bail!(
                            "defer(...) assignment target must have type `timer` or `bytes32`, found {:?}",
                            tty
                        );
                    }
                }

                // Analyze ONLY lexically-declared free local variables captured by value from
                // enclosing scope (never hoisting forward-declared depth-0 locals declared after `defer`).
                let visible_locals: HashMap<String, Type> = locals
                    .iter()
                    .filter(|(k, _)| self.declared_locals.contains(*k))
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                let captures = collect_deferred_captures(guard.as_ref(), body, &visible_locals)?;
                if captures.len() > 64 {
                    bail!("defer(...) captures {} local variables (maximum 64)", captures.len());
                }

                let defer_index = self.deferred_sites.len() as u32;
                let enclosing_fn = self.current_fn_scope.clone();
                let fn_local_index = self.current_fn_defer_idx;
                self.current_fn_defer_idx = self.current_fn_defer_idx.wrapping_add(1);
                // `FORLICA-008`: Include ordered `(name, type)` capture tuples in continuation opcode
                // domain hashing so renaming or reordering same-typed captured variables across a
                // FIP-1967 proxy upgrade produces a distinct opcode and is caught by `check-upgrade`.
                let capture_sig: String = captures
                    .iter()
                    .map(|(name, ty)| format!("{name}:{}", ty.canonical_fip4()))
                    .collect::<Vec<_>>()
                    .join(",");
                let body_opcode = self.alloc_deferred_opcode(
                    "body",
                    &enclosing_fn,
                    &capture_sig,
                    fn_local_index,
                );
                let guard_opcode = if guard.is_some() {
                    Some(self.alloc_deferred_opcode(
                        "guard",
                        &enclosing_fn,
                        &capture_sig,
                        fn_local_index,
                    ))
                } else {
                    None
                };

                self.deferred_sites.push(DeferredContinuationSpec {
                    index: defer_index,
                    enclosing_fn,
                    fn_local_index,
                    guard_opcode,
                    body_opcode,
                    captures: captures.clone(),
                    guard: guard.clone(),
                    body: body.clone(),
                });

                // Evaluate timestamp -> u64
                let ts_ty = self.emit_expr(out, timestamp, locals, Some(&Type::Uint(64)))?;
                self.emit_coerce(out, &ts_ty, &Type::Uint(64))?;
                let ts_loc = self.alloc_extra_local("def_ts", "i64");
                let _ = writeln!(out, "    (local.set {ts_loc})");
                self.emit_revert_guard(out, ret_ty);

                // Evaluate optional gasLimit -> u64 (0 selects protocol DEFAULT_DEFERRED_GAS_LIMIT)
                let gl_loc = self.alloc_extra_local("def_gl", "i64");
                if let Some(gl_expr) = gas_limit {
                    let gl_ty = self.emit_expr(out, gl_expr, locals, Some(&Type::Uint(64)))?;
                    self.emit_coerce(out, &gl_ty, &Type::Uint(64))?;
                    let _ = writeln!(out, "    (local.set {gl_loc})");
                    self.emit_revert_guard(out, ret_ty);
                } else {
                    let _ = writeln!(out, "    (local.set {gl_loc} (i64.const 0))");
                }

                // Serialize captured locals by value into canonical FIP-4 parameter payload.
                let params_buf = self.alloc_extra_local("def_params", "i32");
                if captures.is_empty() {
                    let _ = writeln!(out, "    (local.set {params_buf} (i32.const 0))");
                } else {
                    let _ = writeln!(
                        out,
                        "    (local.set {params_buf} (call $str_from_raw (i32.const 0) (i32.const 0)))"
                    );
                    for (cap_name, cap_ty) in &captures {
                        self.emit_encode_captured_local(out, &params_buf, cap_name, cap_ty, ret_ty)?;
                    }
                }

                let (has_guard_i32, guard_op_i32) = match guard_opcode {
                    Some(op) => (1i32, op as i32),
                    None => (0i32, 0i32),
                };
                let body_op_i32 = body_opcode as i32;
                let _ = writeln!(
                    out,
                    "    (call $host_deferred (local.get {ts_loc}) (i32.const {has_guard_i32}) (i32.const {guard_op_i32}) (i32.const {body_op_i32}) (local.get {params_buf}) (local.get {gl_loc}))"
                );
                if let Some(lv) = target {
                    let tid_loc = self.alloc_extra_local("def_id", "i32");
                    let _ = writeln!(out, "    (local.set {tid_loc})");
                    self.emit_revert_guard(out, ret_ty);
                    self.emit_store_timer_lvalue(out, lv, &tid_loc, locals, ret_ty)?;
                } else {
                    out.push_str("    (drop)\n");
                    self.emit_revert_guard(out, ret_ty);
                }
                Ok(())
            }
            Stmt::While { cond, body } => {
                let brk = self.next_label("wbrk");
                let lp = self.next_label("wlp");
                let cond_local = self.alloc_extra_local("wcond", "i64");
                let _ = writeln!(out, "    (block {brk}\n      (loop {lp}");
                self.emit_cond_i64(out, cond, locals, "while condition")?;
                let _ = writeln!(out, "        (local.set {cond_local})");
                self.emit_revert_guard(out, ret_ty);
                let _ = writeln!(out, "        (br_if {brk} (i64.eqz (local.get {cond_local})))");
                self.loop_stack.push((brk.clone(), lp.clone()));
                let saved_declared = self.declared_locals.clone();
                for s in body {
                    self.emit_stmt(out, s, locals, ret_ty)?;
                }
                self.declared_locals = saved_declared;
                self.loop_stack.pop();
                self.emit_revert_guard(out, ret_ty);
                let _ = writeln!(out, "        (br {lp})\n      )\n    )");
                Ok(())
            }
            Stmt::DoWhile { body, cond } => {
                let brk = self.next_label("dwbrk");
                let lp = self.next_label("dwlp");
                let cont = self.next_label("dwcont");
                let cond_local = self.alloc_extra_local("dwcond", "i64");
                let _ = writeln!(out, "    (block {brk}\n      (loop {lp}\n        (block {cont}");
                self.loop_stack.push((brk.clone(), cont.clone()));
                let saved_declared = self.declared_locals.clone();
                for s in body {
                    self.emit_stmt(out, s, locals, ret_ty)?;
                }
                self.declared_locals = saved_declared;
                self.loop_stack.pop();
                let _ = writeln!(out, "        )");
                self.emit_revert_guard(out, ret_ty);
                self.emit_cond_i64(out, cond, locals, "do-while condition")?;
                let _ = writeln!(out, "        (local.set {cond_local})");
                self.emit_revert_guard(out, ret_ty);
                let _ = writeln!(out, "        (br_if {lp} (i64.ne (local.get {cond_local}) (i64.const 0)))\n      )\n    )");
                Ok(())
            }
            Stmt::For {
                var,
                start,
                end,
                body,
            } => {
                // Shadowing is checked upfront in `collect_stmt_locals` (`[MEDIUM-R1]`).
                let ivar = self.alloc_extra_local(&format!("for_{var}"), "i64");
                let brk = self.next_label("fbrk");
                let lp = self.next_label("flp");
                let cont = self.next_label("fcont");
                let mut inner_locals = locals.clone();
                inner_locals.insert(var.clone(), Type::Uint(32));
                // Map loop variable name via a dedicated local alias
                let _ = writeln!(
                    out,
                    "    (local.set {ivar} (i64.const {start}))\n    (block {brk}\n      (loop {lp}\n        (br_if {brk} (i64.ge_u (local.get {ivar}) (i64.const {end})))\n        (local.set $l_{var} (local.get {ivar}))\n        (block {cont}"
                );
                self.loop_stack.push((brk.clone(), cont.clone()));
                let saved_declared = self.declared_locals.clone();
                self.declared_locals.insert(var.clone());
                for s in body {
                    self.emit_stmt(out, s, &inner_locals, ret_ty)?;
                }
                self.declared_locals = saved_declared;
                self.loop_stack.pop();
                self.emit_revert_guard(out, ret_ty);
                let _ = writeln!(
                    out,
                    "        )\n        (local.set {ivar} (i64.add (local.get {ivar}) (i64.const 1)))\n        (br {lp})\n      )\n    )"
                );
                Ok(())
            }
            Stmt::GeneralFor {
                init,
                cond,
                post,
                body,
            } => {
                let saved_outer_declared = self.declared_locals.clone();
                if let Some(init_s) = init {
                    // Pass 2 NEW-2: When struct/array lowering wraps multiple loop-init `VarDecl`s
                    // in a synthetic `Stmt::Block`, emit them directly into the `GeneralFor`
                    // scope (bounded by `saved_outer_declared`) instead of immediately restoring
                    // `declared_locals` and dropping them before `defer(...)` in the loop body!
                    if let Stmt::Block(init_stmts) = init_s.as_ref() {
                        for is in init_stmts {
                            self.emit_stmt(out, is, locals, ret_ty)?;
                        }
                    } else {
                        self.emit_stmt(out, init_s, locals, ret_ty)?;
                    }
                }
                let brk = self.next_label("gfbrk");
                let lp = self.next_label("gflp");
                let cont = self.next_label("gfcont");
                let _ = writeln!(out, "    (block {brk}\n      (loop {lp}");
                if let Some(c) = cond {
                    self.emit_cond_i64(out, c, locals, "for-loop condition")?;
                    let cloc = self.alloc_extra_local("gfcond", "i64");
                    let _ = writeln!(out, "        (local.set {cloc})");
                    self.emit_revert_guard(out, ret_ty);
                    let _ = writeln!(out, "        (br_if {brk} (i64.eqz (local.get {cloc})))");
                }
                let _ = writeln!(out, "        (block {cont}");
                self.loop_stack.push((brk.clone(), cont.clone()));
                let saved_loop_declared = self.declared_locals.clone();
                for s in body {
                    self.emit_stmt(out, s, locals, ret_ty)?;
                }
                self.declared_locals = saved_loop_declared;
                self.loop_stack.pop();
                let _ = writeln!(out, "        )");
                self.emit_revert_guard(out, ret_ty);
                if let Some(post_s) = post {
                    self.emit_stmt(out, post_s, locals, ret_ty)?;
                }
                self.declared_locals = saved_outer_declared;
                let _ = writeln!(out, "        (br {lp})\n      )\n    )");
                Ok(())
            }
            Stmt::Break => {
                let (brk, _) = self
                    .loop_stack
                    .last()
                    .ok_or_else(|| anyhow!("`break` used outside of a loop"))?
                    .clone();
                let _ = writeln!(out, "    (br {brk})");
                Ok(())
            }
            Stmt::Continue => {
                let (_, cont) = self
                    .loop_stack
                    .last()
                    .ok_or_else(|| anyhow!("`continue` used outside of a loop"))?
                    .clone();
                let _ = writeln!(out, "    (br {cont})");
                Ok(())
            }
            Stmt::Unchecked(body) => {
                self.unchecked_depth += 1;
                let saved_declared = self.declared_locals.clone();
                for s in body {
                    self.emit_stmt(out, s, locals, ret_ty)?;
                }
                self.declared_locals = saved_declared;
                self.unchecked_depth -= 1;
                Ok(())
            }
            Stmt::Block(body) => {
                let saved_declared = self.declared_locals.clone();
                for s in body {
                    self.emit_stmt(out, s, locals, ret_ty)?;
                }
                self.declared_locals = saved_declared;
                Ok(())
            }
            Stmt::Assert { cond } => {
                let (rp, rl) = self.intern_str("assertion failed");
                self.emit_cond_i64(out, cond, locals, "assert condition")?;
                let cloc = self.alloc_extra_local("asrt", "i64");
                let _ = writeln!(out, "    (local.set {cloc})");
                self.emit_revert_guard(out, ret_ty);
                let _ = writeln!(
                    out,
                    "    (if (i64.eqz (local.get {cloc}))\n      (then\n        (call $set_revert (i32.const {rp}) (i32.const {rl}))"
                );
                if let Some(rt) = ret_ty {
                    self.emit_default_val(out, rt);
                    out.push_str("\n        (return)\n");
                } else {
                    out.push_str("        (return)\n");
                }
                out.push_str("      )\n    )\n");
                Ok(())
            }
            Stmt::Delete(lv) => {
                let target_ty = self.resolve_lvalue_type(lv, locals)?;
                if matches!(target_ty, Type::NoteSet) {
                    bail!("cannot `delete` a `noteset` state variable");
                }
                // `[COMP-M09]` Deleting a local dynamic array clears it to an empty array buffer.
                if matches!(target_ty, Type::Array(_)) {
                    if let LValue::Var(name) = lv {
                        if locals.contains_key(name) {
                            let _ = writeln!(
                                out,
                                "    (local.set $l_{name} (call $str_from_raw (i32.const 0) (i32.const 0)))"
                            );
                            return Ok(());
                        }
                    }
                    bail!("`delete` on non-local array expression is not supported directly");
                }
                let zero_expr = match target_ty {
                    Type::Bool => Expr::BoolLit(false),
                    Type::String => Expr::StrLit(String::new()),
                    Type::Bytes => Expr::HexLit(Vec::new()),
                    Type::Tag40 => Expr::Call {
                        callee: "tag40".into(),
                        args: vec![Expr::IntLit("0".into())],
                    },
                    Type::Bytes40 => Expr::Call {
                        callee: "bytes40".into(),
                        args: vec![Expr::IntLit("0".into())],
                    },
                    Type::Address | Type::Tag32 | Type::Bytes32 | Type::Timer | Type::ContractRef(_) => Expr::Call {
                        callee: "bytes32".into(),
                        args: vec![Expr::IntLit("0".into())],
                    },
                    _ => Expr::IntLit("0".into()),
                };
                self.emit_assign(out, lv, AssignOp::Assign, &zero_expr, locals, ret_ty)
            }
            Stmt::TupleAssign { targets, value } => {
                let vty = self.emit_expr(out, value, locals, None)?;
                let elem_tys = match vty {
                    Type::Tuple(ts) => ts,
                    other => bail!("tuple destructuring requires a tuple expression, found {:?}", other),
                };
                if targets.len() != elem_tys.len() {
                    bail!(
                        "tuple destructuring expects {} target(s), found {}",
                        elem_tys.len(),
                        targets.len()
                    );
                }
                let tup_loc = self.alloc_extra_local("tup", "i32");
                let _ = writeln!(out, "    (local.set {tup_loc})");
                self.emit_revert_guard(out, ret_ty);
                for (i, (tgt, ety)) in targets.iter().zip(elem_tys.iter()).enumerate() {
                    let off = i * 8;
                    match tgt {
                        TupleTarget::Ignore => {}
                        TupleTarget::Decl { ty, name, .. } => {
                            if val_rep(ety) == ValRep::I64 {
                                let _ = writeln!(out, "    (i64.load offset={off} (local.get {tup_loc}))");
                            } else {
                                let _ = writeln!(out, "    (i32.load offset={off} (local.get {tup_loc}))");
                            }
                            self.emit_coerce(out, ety, ty)?;
                            self.emit_revert_guard(out, ret_ty);
                            let _ = writeln!(out, "    (local.set $l_{name})");
                            self.declared_locals.insert(name.clone());
                        }
                        TupleTarget::Existing(lv) => {
                            let lv_ty = self.resolve_lvalue_type(lv, locals)?;
                            let tmp_name = format!("__tassign_{}_{i}", self.label_counter);
                            self.label_counter += 1;
                            let _ = self.alloc_extra_local(&tmp_name, wasm_ty(&lv_ty));
                            // Store directly if simple local or state var (`x` / `this.x`)
                            match lv {
                                LValue::Var(vname) if locals.contains_key(vname) => {
                                    if val_rep(ety) == ValRep::I64 {
                                        let _ = writeln!(out, "    (i64.load offset={off} (local.get {tup_loc}))");
                                    } else {
                                        let _ = writeln!(out, "    (i32.load offset={off} (local.get {tup_loc}))");
                                    }
                                    self.emit_coerce(out, ety, &lv_ty)?;
                                    self.emit_revert_guard(out, ret_ty);
                                    let _ = writeln!(out, "    (local.set $l_{vname})");
                                }
                                LValue::Var(vname) if self.state_vars.contains_key(vname) => {
                                    self.check_can_write_state("state variable write")?;
                                    if let Some(sv) = self.state_vars.get(vname) {
                                        if sv.is_noteset() {
                                            bail!("`{vname}` is a `noteset` and cannot be assigned directly; use `.insert()` / `.nullify()`");
                                        }
                                        // `[COMP-C01]` Block tuple-destructuring writes into `constant` or post-ctor `immutable` vars!
                                        if sv.is_constant || (sv.is_immutable && !self.in_constructor) {
                                            bail!("cannot assign to constant/immutable state variable `{vname}`");
                                        }
                                    }
                                    if val_rep(ety) == ValRep::I64 {
                                        let _ = writeln!(out, "    (i64.load offset={off} (local.get {tup_loc}))");
                                    } else {
                                        let _ = writeln!(out, "    (i32.load offset={off} (local.get {tup_loc}))");
                                    }
                                    self.emit_coerce(out, ety, &lv_ty)?;
                                    let vloc = self.alloc_extra_local("tvw", wasm_ty(&lv_ty));
                                    let _ = writeln!(out, "    (local.set {vloc})");
                                    self.emit_revert_guard(out, ret_ty);
                                    let cond = self.early_exit_cond();
                                    let _ = writeln!(out, "    (if (i32.eqz {cond}) (then");
                                    if self.slots {
                                        let offset = self.push_slot(out, vname)?;
                                        let _ = writeln!(out, "    (local.get {vloc})");
                                        self.write_word(out, &lv_ty, offset)?;
                                    } else {
                                        let _ = writeln!(out, "    (local.get {vloc})");
                                        self.emit_kv_store_for_type(out, vname, &lv_ty)?;
                                    }
                                    out.push_str("    ))\n");
                                }
                                LValue::Member { base, field }
                                    if matches!(base.as_ref(), LValue::Var(b) if b == "this")
                                        && self.state_vars.contains_key(field) =>
                                {
                                    self.check_can_write_state("state variable write")?;
                                    if let Some(sv) = self.state_vars.get(field) {
                                        if sv.is_noteset() {
                                            bail!("`{field}` is a `noteset` and cannot be assigned directly; use `.insert()` / `.nullify()`");
                                        }
                                        if sv.is_constant || (sv.is_immutable && !self.in_constructor) {
                                            bail!("cannot assign to constant/immutable state variable `{field}`");
                                        }
                                    }
                                    if val_rep(ety) == ValRep::I64 {
                                        let _ = writeln!(out, "    (i64.load offset={off} (local.get {tup_loc}))");
                                    } else {
                                        let _ = writeln!(out, "    (i32.load offset={off} (local.get {tup_loc}))");
                                    }
                                    self.emit_coerce(out, ety, &lv_ty)?;
                                    let vloc = self.alloc_extra_local("tvw", wasm_ty(&lv_ty));
                                    let _ = writeln!(out, "    (local.set {vloc})");
                                    self.emit_revert_guard(out, ret_ty);
                                    let cond = self.early_exit_cond();
                                    let _ = writeln!(out, "    (if (i32.eqz {cond}) (then");
                                    if self.slots {
                                        let offset = self.push_slot(out, field)?;
                                        let _ = writeln!(out, "    (local.get {vloc})");
                                        self.write_word(out, &lv_ty, offset)?;
                                    } else {
                                        let _ = writeln!(out, "    (local.get {vloc})");
                                        self.emit_kv_store_for_type(out, field, &lv_ty)?;
                                    }
                                    out.push_str("    ))\n");
                                }
                                _ => bail!("indexed tuple destructuring target not supported; assign to a local first"),
                            }
                        }
                    }
                    self.emit_revert_guard(out, ret_ty);
                }
                Ok(())
            }
            Stmt::TryCatch {
                call,
                returns,
                then_body,
                catch_clauses,
            } => {
                // Execute the external call in non-reverting `catch_err = true` mode!
                let (raw_buf_loc, ret_spec) = self.emit_try_external_call(out, call, locals)?;
                self.emit_revert_guard(out, ret_ty);
                let _ = writeln!(out, "    (if (global.get $try_ok)\n      (then");
                // Decode return values into `returns` params if requested
                if !returns.is_empty() {
                    let expected_tys: Vec<Type> = match &ret_spec {
                        Some(Type::Tuple(ts)) => ts.clone(),
                        Some(t) => vec![t.clone()],
                        None => vec![],
                    };
                    if expected_tys.len() != returns.len() {
                        bail!(
                            "`try ... returns (...)` declared {} variable(s), but external call returns {}",
                            returns.len(),
                            expected_tys.len()
                        );
                    }
                    let cur_loc = self.alloc_extra_local("try_cur", "i32");
                    let end_loc = self.alloc_extra_local("try_end", "i32");
                    let (trail_p, trail_l) = self.intern_str("trailing external return bytes");
                    let _ = writeln!(
                        out,
                        "        (local.set {cur_loc} (i32.add (local.get {raw_buf_loc}) (i32.const 4)))\n        (local.set {end_loc} (i32.add (local.get {cur_loc}) (i32.load (local.get {raw_buf_loc}))))"
                    );
                    for (p, rty) in returns.iter().zip(expected_tys.iter()) {
                        self.emit_decode_fip4_from_cursor(out, &cur_loc, &end_loc, rty)?;
                        self.emit_coerce(out, rty, &p.ty)?;
                        let _ = writeln!(out, "        (local.set $l_{})", p.name);
                        self.emit_revert_guard(out, ret_ty);
                    }
                    // `FORLICA-004`: Reject trailing unconsumed return bytes from external calls.
                    let _ = writeln!(
                        out,
                        "        (if (i32.ne (local.get {cur_loc}) (local.get {end_loc})) (then (call $set_revert (i32.const {trail_p}) (i32.const {trail_l}))))"
                    );
                    self.emit_revert_guard(out, ret_ty);
                }
                let saved_declared = self.declared_locals.clone();
                for p in returns {
                    self.declared_locals.insert(p.name.clone());
                }
                for s in then_body {
                    self.emit_stmt(out, s, locals, ret_ty)?;
                }
                self.declared_locals = saved_declared.clone();
                out.push_str("      )\n      (else\n");
                // `FORLICA-004`: Dispatch to the highest-priority matching structural `CatchClause`
                // (`Error` -> `Bytes` -> `Any`), preserving declared body & binding even when empty!
                let selected = catch_clauses
                    .iter()
                    .find(|c| matches!(c, CatchClause::Error { .. }))
                    .or_else(|| {
                        catch_clauses
                            .iter()
                            .find(|c| matches!(c, CatchClause::Bytes { .. }))
                    })
                    .or_else(|| {
                        catch_clauses
                            .iter()
                            .find(|c| matches!(c, CatchClause::Any { .. }))
                    });
                if let Some(clause) = selected {
                    match clause {
                        CatchClause::Error { var, body } | CatchClause::Bytes { var, body } => {
                            if let Some(v) = var {
                                let _ = writeln!(
                                    out,
                                    "        (local.set $l_{v} (global.get $try_err_buf))"
                                );
                                self.declared_locals.insert(v.clone());
                            }
                            for s in body {
                                self.emit_stmt(out, s, locals, ret_ty)?;
                            }
                            self.declared_locals = saved_declared;
                        }
                        CatchClause::Any { body } => {
                            for s in body {
                                self.emit_stmt(out, s, locals, ret_ty)?;
                            }
                            self.declared_locals = saved_declared;
                        }
                    }
                }
                out.push_str("      )\n    )\n");
                Ok(())
            }
            Stmt::RevertCustom { name, args } => {
                if args.is_empty() {
                    let (rp, rl) = self.intern_str(name);
                    let _ = writeln!(out, "    (call $set_revert (i32.const {rp}) (i32.const {rl}))");
                } else {
                    let open_s = format!("{name}(");
                    let (op_p, op_l) = self.intern_str(&open_s);
                    let (sep_p, sep_l) = self.intern_str(", ");
                    let (cl_p, cl_l) = self.intern_str(")");
                    let (tr_p, tr_l) = self.intern_str("true");
                    let (fa_p, fa_l) = self.intern_str("false");
                    let rbuf = self.alloc_extra_local("rcbuf", "i32");
                    let rarg = self.alloc_extra_local("rcarg", "i32");
                    let _ = writeln!(
                        out,
                        "    (local.set {rbuf} (call $str_from_raw (i32.const {op_p}) (i32.const {op_l})))"
                    );
                    for (idx, arg) in args.iter().enumerate() {
                        if idx > 0 {
                            let _ = writeln!(
                                out,
                                "    (local.set {rbuf} (call $key_concat (i32.add (local.get {rbuf}) (i32.const 4)) (i32.load (local.get {rbuf})) (i32.const {sep_p}) (i32.const {sep_l})))"
                            );
                        }
                        let aty = self.emit_expr(out, arg, locals, None)?;
                        self.emit_revert_guard(out, ret_ty);
                        match aty {
                            Type::Bool => {
                                let _ = writeln!(
                                    out,
                                    "    (if (result i32) (i64.ne (i64.const 0))\n      (then (call $str_from_raw (i32.const {tr_p}) (i32.const {tr_l})))\n      (else (call $str_from_raw (i32.const {fa_p}) (i32.const {fa_l}))))\n    (local.set {rarg})"
                                );
                            }
                            Type::Uint(8..=64) => {
                                let _ = writeln!(out, "    (local.set {rarg} (call $fmt_u64_dec))");
                            }
                            Type::Int(8..=64) => {
                                let _ = writeln!(out, "    (local.set {rarg} (call $fmt_i64_dec))");
                            }
                            Type::Bytes4 | Type::FixedBytes(1..=8) => {
                                let n = match aty {
                                    Type::Bytes4 => 4usize,
                                    Type::FixedBytes(k) => k as usize,
                                    _ => unreachable!(),
                                };
                                let vloc = self.alloc_extra_local("rcfb", "i64");
                                let ploc = self.alloc_extra_local("rcfp", "i32");
                                let _ = writeln!(
                                    out,
                                    "    (local.set {vloc})\n    (local.set {ploc} (call $alloc (i32.const {n})))"
                                );
                                for bi in 0..n {
                                    let sh = (n - 1 - bi) * 8;
                                    let _ = writeln!(
                                        out,
                                        "    (i32.store8 offset={bi} (local.get {ploc}) (i32.wrap_i64 (i64.shr_u (local.get {vloc}) (i64.const {sh}))))"
                                    );
                                }
                                let _ = writeln!(
                                    out,
                                    "    (local.set {rarg} (call $fmt_hex (local.get {ploc}) (i32.const {n})))"
                                );
                            }
                            Type::Uint(72..=256) | Type::Int(72..=256) => {
                                let _ = writeln!(out, "    (local.set {rarg} (call $fmt_u256))");
                            }
                            Type::Tag40 | Type::Bytes40 => {
                                let ploc = self.alloc_extra_local("rcb40", "i32");
                                let _ = writeln!(
                                    out,
                                    "    (local.set {ploc})\n    (local.set {rarg} (call $fmt_hex (local.get {ploc}) (i32.const 40)))"
                                );
                            }
                            Type::Bytes32 | Type::Address | Type::Tag32 | Type::Timer | Type::ContractRef(_) => {
                                let ploc = self.alloc_extra_local("rcb32", "i32");
                                let _ = writeln!(
                                    out,
                                    "    (local.set {ploc})\n    (local.set {rarg} (call $fmt_hex (local.get {ploc}) (i32.const 32)))"
                                );
                            }
                            Type::FixedBytes(n) => {
                                let ploc = self.alloc_extra_local("rcfbn", "i32");
                                let _ = writeln!(
                                    out,
                                    "    (local.set {ploc})\n    (local.set {rarg} (call $fmt_hex (local.get {ploc}) (i32.const {n})))"
                                );
                            }
                            Type::String => {
                                let _ = writeln!(out, "    (local.set {rarg})");
                            }
                            Type::Bytes => {
                                let ploc = self.alloc_extra_local("rcby", "i32");
                                let _ = writeln!(
                                    out,
                                    "    (local.set {ploc})\n    (local.set {rarg} (call $fmt_hex (i32.add (local.get {ploc}) (i32.const 4)) (i32.load (local.get {ploc}))))"
                                );
                            }
                            _ => {
                                let _ = writeln!(out, "    (drop)\n    (local.set {rarg} (call $str_from_raw (i32.const 0) (i32.const 0)))");
                            }
                        }
                        let _ = writeln!(
                            out,
                            "    (local.set {rbuf} (call $key_concat (i32.add (local.get {rbuf}) (i32.const 4)) (i32.load (local.get {rbuf})) (i32.add (local.get {rarg}) (i32.const 4)) (i32.load (local.get {rarg}))))"
                        );
                    }
                    let _ = writeln!(
                        out,
                        "    (local.set {rbuf} (call $key_concat (i32.add (local.get {rbuf}) (i32.const 4)) (i32.load (local.get {rbuf})) (i32.const {cl_p}) (i32.const {cl_l})))\n    (call $set_revert (i32.add (local.get {rbuf}) (i32.const 4)) (i32.load (local.get {rbuf})))"
                    );
                }
                if let Some(rt) = ret_ty {
                    self.emit_default_val(out, rt);
                    out.push_str("\n    (return)\n");
                } else {
                    out.push_str("    (return)\n");
                }
                Ok(())
            }
            Stmt::ModifierPlaceholder => {
                bail!("`_;` placeholder is only valid inside a `modifier` declaration")
            }
            Stmt::CircuitBlock(_) => {
                // `FORLICA-009`: Defense-in-depth — reject any uncompiled `circuit {}` block
                // reaching codegen outside a `shielded` function instead of silently dropping it!
                if !self.in_shielded_fn {
                    bail!("internal error: uncompiled `circuit {{ ... }}` block reached codegen outside a `shielded` function");
                }
                if self.emitted_circuit_verify {
                    bail!("internal error: duplicate `circuit {{ ... }}` block reached codegen");
                }
                let fn_name = self
                    .current_shielded_fn
                    .clone()
                    .ok_or_else(|| anyhow!("missing shielded function name at `circuit {{ ... }}`"))?;
                self.emit_l2_circuit_verify(out, &fn_name, ret_ty)?;
                self.emitted_circuit_verify = true;
                Ok(())
            }
            Stmt::Assembly(yul_block) => {
                self.emit_yul_block(out, yul_block, locals, ret_ty)
            }
            Stmt::Return(opt_expr) => {
                if self.in_deferred_body && opt_expr.is_some() {
                    bail!("`return <expr>;` is forbidden inside a `defer` body; use bare `return;`");
                }
                if let Some(expr) = opt_expr {
                    let ety = self.emit_expr(out, expr, locals, ret_ty)?;
                    if ety == Type::Void {
                        bail!("cannot return a void expression");
                    }
                    if let Some(rt) = ret_ty {
                        self.emit_coerce(out, &ety, rt)?;
                        let rloc = self.alloc_extra_local("ret", wasm_ty(rt));
                        let _ = writeln!(out, "    (local.set {rloc})");
                        self.emit_revert_guard(out, ret_ty);
                        let _ = writeln!(out, "    (return (local.get {rloc}))");
                    } else {
                        out.push_str("    (drop)\n");
                        self.emit_revert_guard(out, ret_ty);
                        out.push_str("    (return)\n");
                    }
                } else {
                    if let Some(rt) = ret_ty {
                        self.emit_default_val(out, rt);
                        out.push('\n');
                    }
                    out.push_str("    (return)\n");
                }
                Ok(())
            }
            Stmt::ExprStmt(expr) => {
                let ety = self.emit_expr(out, expr, locals, None)?;
                if ety != Type::Void {
                    out.push_str("    (drop)\n");
                }
                self.emit_revert_guard(out, ret_ty);
                Ok(())
            }
        }
    }

    fn emit_cond_i64(
        &mut self,
        out: &mut String,
        expr: &Expr,
        locals: &HashMap<String, Type>,
        ctx: &str,
    ) -> Result<()> {
        let cty = self.emit_expr(out, expr, locals, Some(&Type::Bool))?;
        if cty == Type::Timer {
            self.emit_coerce(out, &cty, &Type::Bool)?;
            Ok(())
        } else if cty.is_scalar_int() {
            Ok(())
        } else {
            bail!("{ctx} must be boolean/scalar or timer, found {:?}", cty)
        }
    }

    fn emit_store_timer_lvalue(
        &mut self,
        out: &mut String,
        target: &LValue,
        val_loc: &str,
        locals: &HashMap<String, Type>,
        ret_ty: Option<&Type>,
    ) -> Result<()> {
        match target {
            LValue::Var(name) => {
                if locals.contains_key(name) {
                    let _ = writeln!(out, "    (local.set $l_{name} (local.get {val_loc}))");
                    Ok(())
                } else if let Some(sv) = self.state_vars.get(name).cloned() {
                    self.check_can_write_state("state variable assignment")?;
                    if sv.is_constant || (sv.is_immutable && !self.in_constructor) {
                        bail!("cannot assign to constant/immutable state variable `{name}`");
                    }
                    let _ = writeln!(out, "    (local.get {val_loc})");
                    self.emit_kv_store_for_type(out, name, &sv.ty)?;
                    self.emit_revert_guard(out, ret_ty);
                    Ok(())
                } else {
                    bail!("unknown variable `{name}`")
                }
            }
            LValue::Member { base, field }
                if matches!(base.as_ref(), LValue::Var(b) if b == "this") =>
            {
                let sv = self
                    .state_vars
                    .get(field)
                    .cloned()
                    .ok_or_else(|| anyhow!("unknown state variable `{field}`"))?;
                self.check_can_write_state("state variable assignment")?;
                if sv.is_constant || (sv.is_immutable && !self.in_constructor) {
                    bail!("cannot assign to constant/immutable state variable `{field}`");
                }
                let _ = writeln!(out, "    (local.get {val_loc})");
                self.emit_kv_store_for_type(out, field, &sv.ty)?;
                self.emit_revert_guard(out, ret_ty);
                Ok(())
            }
            LValue::Index { .. } => {
                let (map_name, is_this, indices) = flatten_lvalue_indices(target)?;
                if !is_this {
                    if let Some(Type::Array(inner)) = locals.get(&map_name).cloned() {
                        if indices.len() != 1 || fixed_elem_byte_width(&inner)? != 32 {
                            bail!(
                                "local array defer assignment requires single-index 32-byte element"
                            );
                        }
                        let idx_ty =
                            self.emit_expr(out, &indices[0], locals, Some(&Type::Uint(64)))?;
                        self.emit_coerce(out, &idx_ty, &Type::Uint(64))?;
                        let idx_loc = self.alloc_extra_local("aidx", "i64");
                        let _ = writeln!(out, "    (local.set {idx_loc})");
                        self.emit_revert_guard(out, ret_ty);
                        let (oob_p, oob_l) = self.intern_str("array index out of bounds");
                        let _ = writeln!(
                            out,
                            "    (if (i32.eqz (local.get $l_{map_name}))\n      (then (call $set_revert (i32.const {oob_p}) (i32.const {oob_l})))\n      (else\n        (if (i64.ge_u (local.get {idx_loc}) (i64.extend_i32_u (i32.div_u (i32.load (local.get $l_{map_name})) (i32.const 32))))\n          (then (call $set_revert (i32.const {oob_p}) (i32.const {oob_l})))\n          (else\n            (call $memcpy (i32.add (i32.add (local.get $l_{map_name}) (i32.const 4)) (i32.mul (i32.wrap_i64 (local.get {idx_loc})) (i32.const 32))) (local.get {val_loc}) (i32.const 32))\n          )\n        )\n      )\n    )"
                        );
                        self.emit_revert_guard(out, ret_ty);
                        return Ok(());
                    }
                }
                self.check_can_write_state("mapping assignment")?;
                let sv = self
                    .state_vars
                    .get(&map_name)
                    .cloned()
                    .ok_or_else(|| anyhow!("unknown mapping `{map_name}`"))?;
                if sv.is_noteset() || sv.is_constant {
                    bail!("cannot assign defer timer to noteset/constant `{map_name}`");
                }
                let (key_tys, val_ty) = unwrap_mapping(&sv.ty, indices.len())?;
                self.emit_mapping_key_buf(out, &map_name, &indices, &key_tys, locals)?;
                let key_loc = self.alloc_extra_local("mkey", "i32");
                let _ = writeln!(out, "    (local.set {key_loc})");
                self.emit_revert_guard(out, ret_ty);
                let cond = self.early_exit_cond();
                if self.slots {
                    let _ = writeln!(out, "    (if (i32.eqz {cond}) (then");
                    let _ = writeln!(
                        out,
                        "      (local.get {key_loc})\n      (local.get {val_loc})"
                    );
                    self.write_word(out, &val_ty, 0)?;
                    out.push_str("    ))\n");
                } else {
                    let _ = writeln!(
                        out,
                        "    (if (i32.eqz {cond}) (then\n      (call $kv_set (i32.add (local.get {key_loc}) (i32.const 4)) (i32.load (local.get {key_loc})) (local.get {val_loc}) (i32.const 32))\n    ))"
                    );
                }
                self.emit_revert_guard(out, ret_ty);
                Ok(())
            }
            LValue::Member { field, .. } => {
                bail!("unresolved member defer assignment target `.{field}`")
            }
        }
    }

    fn emit_timer_cancel(
        &mut self,
        out: &mut String,
        receiver: &Expr,
        locals: &HashMap<String, Type>,
    ) -> Result<Type> {
        self.check_can_write_state("timer.cancel()")?;
        self.uses_deferred_cancel = true;
        let cond = self.early_exit_cond();
        let res_loc = self.alloc_extra_local("tcres", "i64");
        let _ = writeln!(out, "    (local.set {res_loc} (i64.const 0))");

        let emit_nonzero_check = |old_loc: &str| {
            format!(
                "(i64.ne (i64.or (i64.or (i64.load (local.get {old_loc})) (i64.load offset=8 (local.get {old_loc}))) (i64.or (i64.load offset=16 (local.get {old_loc})) (i64.load offset=24 (local.get {old_loc})))) (i64.const 0))"
            )
        };

        // 1. Local `timer` variable
        if let Expr::Ident(name) = receiver {
            if matches!(locals.get(name), Some(Type::Timer)) {
                let _ = writeln!(
                    out,
                    "    (local.set {res_loc} (call $host_cancel_deferred (local.get $l_{name})))\n    (if (i32.eqz {cond}) (then (local.set $l_{name} (call $b32_zero))))\n    (local.get {res_loc})"
                );
                return Ok(Type::Bool);
            }
        }

        // 2. State `timer` variable (`_timer` or `this._timer` or lowered struct field `__sf_*`)
        let state_var_name = match receiver {
            Expr::Ident(n) if self.state_vars.contains_key(n) => Some(n.as_str()),
            Expr::Member { object, field }
                if matches!(object.as_ref(), Expr::Ident(o) if o == "this")
                    && self.state_vars.contains_key(field) =>
            {
                Some(field.as_str())
            }
            _ => None,
        };
        if let Some(name) = state_var_name {
            let sv = self.state_vars.get(name).unwrap().clone();
            let old_loc = self.alloc_extra_local("tcold", "i32");
            self.emit_state_var_read(out, name, &sv.ty)?;
            let _ = writeln!(
                out,
                "    (local.set {old_loc})\n    (local.set {res_loc} (call $host_cancel_deferred (local.get {old_loc})))"
            );
            if !sv.is_constant && (!sv.is_immutable || self.in_constructor) {
                let nz = emit_nonzero_check(&old_loc);
                let _ = writeln!(out, "    (if (i32.and (i32.eqz {cond}) {nz}) (then");
                out.push_str("      (call $b32_zero)\n");
                self.emit_kv_store_for_type(out, name, &sv.ty)?;
                out.push_str("    ))\n");
            }
            let _ = writeln!(out, "    (local.get {res_loc})");
            return Ok(Type::Bool);
        }

        // 3. Indexed `timer` (`_timers[k]`, lowered struct map `__sm_*[k]`, lowered storage array `__arrdata_*[i]`, or local `timer[]`)
        if matches!(receiver, Expr::Index { .. }) {
            let (map_name, is_this, indices) = flatten_expr_indices(receiver)?;
            if !is_this {
                if let Some(Type::Array(inner)) = locals.get(&map_name).cloned() {
                    if indices.len() == 1 && *inner == Type::Timer {
                        let idx_ty =
                            self.emit_expr(out, &indices[0], locals, Some(&Type::Uint(64)))?;
                        self.emit_coerce(out, &idx_ty, &Type::Uint(64))?;
                        let idx_loc = self.alloc_extra_local("tcidx", "i64");
                        let ptr_loc = self.alloc_extra_local("tcptr", "i32");
                        let (oob_p, oob_l) = self.intern_str("array index out of bounds");
                        let _ = writeln!(
                            out,
                            "    (local.set {idx_loc})\n    (if (i32.eqz {cond}) (then\n      (if (i32.eqz (local.get $l_{map_name}))\n        (then (call $set_revert (i32.const {oob_p}) (i32.const {oob_l})))\n        (else\n          (if (i64.ge_u (local.get {idx_loc}) (i64.extend_i32_u (i32.div_u (i32.load (local.get $l_{map_name})) (i32.const 32))))\n            (then (call $set_revert (i32.const {oob_p}) (i32.const {oob_l})))\n            (else\n              (local.set {ptr_loc} (i32.add (i32.add (local.get $l_{map_name}) (i32.const 4)) (i32.mul (i32.wrap_i64 (local.get {idx_loc})) (i32.const 32))))\n              (local.set {res_loc} (call $host_cancel_deferred (local.get {ptr_loc})))\n              (if (i32.eqz {cond}) (then (call $memcpy (local.get {ptr_loc}) (call $b32_zero) (i32.const 32))))\n            )\n          )\n        )\n      )\n    ))\n    (local.get {res_loc})"
                        );
                        return Ok(Type::Bool);
                    }
                }
            }
            if let Some(sv) = self.state_vars.get(&map_name).cloned() {
                if !sv.is_noteset() {
                    let (key_tys, val_ty) = unwrap_mapping(&sv.ty, indices.len())?;
                    if val_ty == Type::Timer {
                        self.emit_mapping_key_buf(out, &map_name, &indices, &key_tys, locals)?;
                        let key_loc = self.alloc_extra_local("tcmk", "i32");
                        let old_loc = self.alloc_extra_local("tcold", "i32");
                        let _ = writeln!(out, "    (local.set {key_loc})");
                        let _ = writeln!(out, "    (if (i32.eqz {cond}) (then");
                        let _ = writeln!(out, "      (local.get {key_loc})");
                        self.emit_kv_load_from_keybuf(out, &val_ty)?;
                        let _ = writeln!(
                            out,
                            "      (local.set {old_loc})\n      (local.set {res_loc} (call $host_cancel_deferred (local.get {old_loc})))"
                        );
                        if !sv.is_constant {
                            let nz = emit_nonzero_check(&old_loc);
                            let _ = writeln!(out, "      (if (i32.and (i32.eqz {cond}) {nz}) (then");
                            if self.slots {
                                let _ = writeln!(
                                    out,
                                    "        (local.get {key_loc})\n        (call $b32_zero)"
                                );
                                self.write_word(out, &val_ty, 0)?;
                            } else {
                                let _ = writeln!(
                                    out,
                                    "        (call $kv_set (i32.add (local.get {key_loc}) (i32.const 4)) (i32.load (local.get {key_loc})) (call $b32_zero) (i32.const 32))"
                                );
                            }
                            out.push_str("      ))\n");
                        }
                        out.push_str("    ))\n");
                        let _ = writeln!(out, "    (local.get {res_loc})");
                        return Ok(Type::Bool);
                    }
                }
            }
        }

        // 4. Arbitrary rvalue `timer` expression
        let rty = self.emit_expr(out, receiver, locals, Some(&Type::Timer))?;
        self.emit_coerce(out, &rty, &Type::Timer)?;
        out.push_str("    (call $host_cancel_deferred)\n");
        Ok(Type::Bool)
    }

    fn early_exit_cond(&self) -> &'static str {
        if self.uses_yul {
            "(i32.or (global.get $reverted) (global.get $evm_early_return))"
        } else {
            "(global.get $reverted)"
        }
    }

    fn emit_revert_guard(&mut self, out: &mut String, ret_ty: Option<&Type>) {
        let cond = self.early_exit_cond();
        let _ = writeln!(out, "    (if {cond} (then");
        if let Some(rt) = ret_ty {
            self.emit_default_val(out, rt);
            out.push_str("\n      (return)\n");
        } else {
            out.push_str("      (return)\n");
        }
        out.push_str("    ))\n");
    }

    fn emit_assign(
        &mut self,
        out: &mut String,
        target: &LValue,
        op: AssignOp,
        value: &Expr,
        locals: &HashMap<String, Type>,
        ret_ty: Option<&Type>,
    ) -> Result<()> {
        match target {
            LValue::Var(name) => {
                if let Some(lty) = locals.get(name).cloned() {
                    if op == AssignOp::Assign {
                        let ety = self.emit_expr(out, value, locals, Some(&lty))?;
                        self.emit_coerce(out, &ety, &lty)?;
                    } else if matches!(op, AssignOp::ShlAssign | AssignOp::ShrAssign) {
                        // `[COMP-C04]` Route `<<=` / `>>=` through `emit_shift_code` with u64 shift count!
                        let _ = writeln!(out, "    (local.get $l_{name})");
                        self.emit_shift_rhs(out, value, locals)?;
                        let bop = if op == AssignOp::ShlAssign { BinaryOp::Shl } else { BinaryOp::Shr };
                        self.emit_shift_code(out, bop, &lty)?;
                    } else {
                        let _ = writeln!(out, "    (local.get $l_{name})");
                        let ety = self.emit_expr(out, value, locals, Some(&lty))?;
                        self.emit_coerce(out, &ety, &lty)?;
                        self.emit_compound_op(out, op, &lty)?;
                    }
                    let _ = writeln!(out, "    (local.set $l_{name})");
                    self.emit_revert_guard(out, ret_ty);
                    Ok(())
                } else if let Some(sv) = self.state_vars.get(name).cloned() {
                    self.check_can_write_state("state variable assignment")?;
                    if sv.is_noteset() {
                        bail!("`{name}` is a `noteset` and cannot be assigned directly; use `.insert()` / `.nullify()`");
                    }
                    // `[COMP-C01]` Reject any assignment to `constant`, or to `immutable` outside constructor!
                    if sv.is_constant || (sv.is_immutable && !self.in_constructor) {
                        bail!("cannot assign to constant/immutable state variable `{name}`");
                    }
                    if op == AssignOp::Assign {
                        self.emit_state_var_write(out, name, &sv.ty, value, locals)?;
                    } else if matches!(op, AssignOp::ShlAssign | AssignOp::ShrAssign) {
                        self.emit_state_var_read(out, name, &sv.ty)?;
                        self.emit_shift_rhs(out, value, locals)?;
                        let bop = if op == AssignOp::ShlAssign { BinaryOp::Shl } else { BinaryOp::Shr };
                        self.emit_shift_code(out, bop, &sv.ty)?;
                        self.emit_kv_store_for_type(out, name, &sv.ty)?;
                    } else {
                        self.emit_state_var_read(out, name, &sv.ty)?;
                        let ety = self.emit_expr(out, value, locals, Some(&sv.ty))?;
                        self.emit_coerce(out, &ety, &sv.ty)?;
                        self.emit_compound_op(out, op, &sv.ty)?;
                        self.emit_kv_store_for_type(out, name, &sv.ty)?;
                    }
                    self.emit_revert_guard(out, ret_ty);
                    Ok(())
                } else {
                    bail!("unknown variable `{name}`")
                }
            }
            LValue::Index { .. } => {
                let (map_name, is_this, indices) = flatten_lvalue_indices(target)?;
                if !is_this {
                    if let Some(Type::Bytes) = locals.get(&map_name).cloned() {
                        if indices.len() != 1 || op != AssignOp::Assign {
                            bail!("local bytes assignment only supports single-index `b[i] = val`");
                        }
                        let idx_ty =
                            self.emit_expr(out, &indices[0], locals, Some(&Type::Uint(64)))?;
                        self.emit_coerce(out, &idx_ty, &Type::Uint(64))?;
                        let idx_loc = self.alloc_extra_local("bidx", "i64");
                        let _ = writeln!(out, "    (local.set {idx_loc})");
                        self.emit_revert_guard(out, ret_ty);
                        let vty = self.emit_expr(out, value, locals, Some(&Type::Uint(8)))?;
                        self.emit_coerce(out, &vty, &Type::Uint(8))?;
                        let val_loc = self.alloc_extra_local("bval", "i64");
                        let _ = writeln!(out, "    (local.set {val_loc})");
                        self.emit_revert_guard(out, ret_ty);
                        let (oob_p, oob_l) = self.intern_str("bytes index out of bounds");
                        let _ = writeln!(
                            out,
                            "    (if (i32.or (i32.eqz (local.get $l_{map_name})) (i64.ge_u (local.get {idx_loc}) (i64.extend_i32_u (i32.load (local.get $l_{map_name})))))\n      (then (call $set_revert (i32.const {oob_p}) (i32.const {oob_l})))\n      (else\n        (i32.store8 (i32.add (i32.add (local.get $l_{map_name}) (i32.const 4)) (i32.wrap_i64 (local.get {idx_loc}))) (i32.and (i32.wrap_i64 (local.get {val_loc})) (i32.const 255)))\n      )\n    )"
                        );
                        self.emit_revert_guard(out, ret_ty);
                        return Ok(());
                    }
                    if let Some(Type::Array(inner)) = locals.get(&map_name).cloned() {
                    if indices.len() != 1 || op != AssignOp::Assign {
                        bail!("local array assignment only supports single-index `arr[i] = val`");
                    }
                    let elem_bytes = fixed_elem_byte_width(&inner)?;
                    if elem_bytes != 32 && elem_bytes != 40 {
                        bail!("local array element assignment currently supports 32/40-byte elements (uint256/address/tag40/bytes32/bytes40)");
                    }
                    let idx_ty = self.emit_expr(out, &indices[0], locals, Some(&Type::Uint(64)))?;
                    self.emit_coerce(out, &idx_ty, &Type::Uint(64))?;
                    let idx_loc = self.alloc_extra_local("aidx", "i64");
                    let _ = writeln!(out, "    (local.set {idx_loc})");
                    self.emit_revert_guard(out, ret_ty);
                    let vty = self.emit_expr(out, value, locals, Some(&inner))?;
                    self.emit_coerce(out, &vty, &inner)?;
                    let val_loc = self.alloc_extra_local("aval", "i32");
                    let _ = writeln!(out, "    (local.set {val_loc})");
                    self.emit_revert_guard(out, ret_ty);
                    let (oob_p, oob_l) = self.intern_str("array index out of bounds");
                    let _ = writeln!(
                        out,
                        "    (if (i32.eqz (local.get $l_{map_name}))\n      (then (call $set_revert (i32.const {oob_p}) (i32.const {oob_l})))\n      (else\n        (if (i64.ge_u (local.get {idx_loc}) (i64.extend_i32_u (i32.div_u (i32.load (local.get $l_{map_name})) (i32.const {elem_bytes}))))\n          (then (call $set_revert (i32.const {oob_p}) (i32.const {oob_l})))\n          (else\n            (call $memcpy (i32.add (i32.add (local.get $l_{map_name}) (i32.const 4)) (i32.mul (i32.wrap_i64 (local.get {idx_loc})) (i32.const {elem_bytes}))) (local.get {val_loc}) (i32.const {elem_bytes}))\n          )\n        )\n      )\n    )"
                    );
                    self.emit_revert_guard(out, ret_ty);
                    return Ok(());
                    }
                }
                self.check_can_write_state("mapping assignment")?;
                let sv = self
                    .state_vars
                    .get(&map_name)
                    .cloned()
                    .ok_or_else(|| anyhow!("unknown mapping `{map_name}`"))?;
                if sv.is_noteset() {
                    bail!(
                        "`{map_name}` is a `noteset` and cannot be assigned in plaintext; use `.insert()` / `.nullify()`"
                    );
                }
                if sv.is_constant {
                    bail!("cannot assign to constant/immutable mapping `{map_name}`");
                }
                let (key_tys, val_ty) = unwrap_mapping(&sv.ty, indices.len())?;

                if self.slots {
                    self.emit_mapping_key_buf(out, &map_name, &indices, &key_tys, locals)?;
                    let key_loc = self.alloc_extra_local("mkey", "i32");
                    let _ = writeln!(out, "    (local.set {key_loc})");
                    self.emit_revert_guard(out, ret_ty);
                    if op != AssignOp::Assign {
                        let _ = writeln!(out, "    (local.get {key_loc})");
                        self.read_word(out, &val_ty, 0)?;
                    }
                    if matches!(op, AssignOp::ShlAssign | AssignOp::ShrAssign) {
                        self.emit_shift_rhs(out, value, locals)?;
                        let bop = if op == AssignOp::ShlAssign { BinaryOp::Shl } else { BinaryOp::Shr };
                        self.emit_shift_code(out, bop, &val_ty)?;
                    } else {
                        let ety = self.emit_expr(out, value, locals, Some(&val_ty))?;
                        self.emit_coerce(out, &ety, &val_ty)?;
                        if op != AssignOp::Assign {
                            self.emit_compound_op(out, op, &val_ty)?;
                        }
                    }
                    let val_loc = self.alloc_extra_local("mval", wasm_ty(&val_ty));
                    let _ = writeln!(out, "    (local.set {val_loc})");
                    let cond = self.early_exit_cond();
                    let _ = writeln!(out, "    (if (i32.eqz {cond}) (then");
                    let _ = writeln!(out, "      (local.get {key_loc})\n      (local.get {val_loc})");
                    self.write_word(out, &val_ty, 0)?;
                    out.push_str("    ))\n");
                    self.emit_revert_guard(out, ret_ty);
                    return Ok(());
                }
                // Compute key buffer ONCE (`[FORC-M03]` prevents double-evaluation of side-effecting keys in Legacy mode!)
                self.emit_mapping_key_buf(out, &map_name, &indices, &key_tys, locals)?;
                let mkey_loc = self.alloc_extra_local("mkey", "i32");
                let _ = writeln!(out, "    (local.set {mkey_loc})");
                // Compute new value first, then store in dedicated Wasm local (eliminates `32840` scratch collision `[FORC-C05]`).
                if op == AssignOp::Assign {
                    let ety = self.emit_expr(out, value, locals, Some(&val_ty))?;
                    self.emit_coerce(out, &ety, &val_ty)?;
                } else if matches!(op, AssignOp::ShlAssign | AssignOp::ShrAssign) {
                    let _ = writeln!(out, "    (local.get {mkey_loc})");
                    self.emit_kv_load_from_keybuf(out, &val_ty)?;
                    self.emit_shift_rhs(out, value, locals)?;
                    let bop = if op == AssignOp::ShlAssign { BinaryOp::Shl } else { BinaryOp::Shr };
                    self.emit_shift_code(out, bop, &val_ty)?;
                } else {
                    // Read current mapping value from cached `mkey_loc`
                    let _ = writeln!(out, "    (local.get {mkey_loc})");
                    self.emit_kv_load_from_keybuf(out, &val_ty)?;
                    let ety = self.emit_expr(out, value, locals, Some(&val_ty))?;
                    self.emit_coerce(out, &ety, &val_ty)?;
                    self.emit_compound_op(out, op, &val_ty)?;
                }
                let cond = self.early_exit_cond();
                if val_rep(&val_ty) == ValRep::I64 {
                    let rhs_loc = self.alloc_extra_local("rhs64", "i64");
                    let _ = writeln!(out, "    (local.set {rhs_loc})");
                    self.emit_revert_guard(out, ret_ty);
                    let _ = writeln!(out, "    (local.get {mkey_loc})");
                    out.push_str("    (local.set $tmp_i32)\n");
                    let _ = writeln!(
                        out,
                        "    (if (i32.eqz {cond}) (then\n      (call $kv_store_i64 (i32.add (local.get $tmp_i32) (i32.const 4)) (i32.load (local.get $tmp_i32)) (local.get {rhs_loc}))\n    ))"
                    );
                } else {
                    let rhs_loc = self.alloc_extra_local("rhs32", "i32");
                    let _ = writeln!(out, "    (local.set {rhs_loc})");
                    self.emit_revert_guard(out, ret_ty);
                    let _ = writeln!(out, "    (local.get {mkey_loc})");
                    out.push_str("    (local.set $tmp_i32)\n");
                    if val_ty.is_dynamic() {
                        let _ = writeln!(
                            out,
                            "    (if (i32.eqz {cond}) (then\n      (call $kv_set (i32.add (local.get $tmp_i32) (i32.const 4)) (i32.load (local.get $tmp_i32)) (i32.add (local.get {rhs_loc}) (i32.const 4)) (i32.load (local.get {rhs_loc})))\n    ))"
                        );
                    } else {
                        let _ = writeln!(
                            out,
                            "    (if (i32.eqz {cond}) (then\n      (call $kv_set (i32.add (local.get $tmp_i32) (i32.const 4)) (i32.load (local.get $tmp_i32)) (local.get {rhs_loc}) (i32.const 32))\n    ))"
                        );
                    }
                }
                self.emit_revert_guard(out, ret_ty);
                Ok(())
            }
            LValue::Member { base, field } => {
                if matches!(base.as_ref(), LValue::Var(b) if b == "this") {
                    if let Some(sv) = self.state_vars.get(field).cloned() {
                        self.check_can_write_state("state variable assignment")?;
                        if sv.is_noteset() {
                            bail!("`{field}` is a `noteset` and cannot be assigned directly; use `.insert()` / `.nullify()`");
                        }
                        if sv.is_constant || (sv.is_immutable && !self.in_constructor) {
                            bail!("cannot assign to constant/immutable state variable `{field}`");
                        }
                        if op == AssignOp::Assign {
                            self.emit_state_var_write(out, field, &sv.ty, value, locals)?;
                        } else if matches!(op, AssignOp::ShlAssign | AssignOp::ShrAssign) {
                            self.emit_state_var_read(out, field, &sv.ty)?;
                            self.emit_shift_rhs(out, value, locals)?;
                            let bop = if op == AssignOp::ShlAssign {
                                BinaryOp::Shl
                            } else {
                                BinaryOp::Shr
                            };
                            self.emit_shift_code(out, bop, &sv.ty)?;
                            self.emit_kv_store_for_type(out, field, &sv.ty)?;
                        } else {
                            self.emit_state_var_read(out, field, &sv.ty)?;
                            let ety = self.emit_expr(out, value, locals, Some(&sv.ty))?;
                            self.emit_coerce(out, &ety, &sv.ty)?;
                            self.emit_compound_op(out, op, &sv.ty)?;
                            self.emit_kv_store_for_type(out, field, &sv.ty)?;
                        }
                        self.emit_revert_guard(out, ret_ty);
                        return Ok(());
                    }
                }
                bail!("unresolved member assignment target `.{field}`")
            }
        }
    }

    fn emit_shift_rhs(
        &mut self,
        out: &mut String,
        rhs: &Expr,
        locals: &HashMap<String, Type>,
    ) -> Result<()> {
        let b_ty = self.emit_expr(out, rhs, locals, Some(&Type::Uint(64)))?;
        if b_ty.is_wide_int() {
            let sptr = self.alloc_extra_local("shptr", "i32");
            let _ = writeln!(
                out,
                "    (local.set {sptr})\n    (if (result i64) (i64.ne (i64.or (i64.load offset=8 (local.get {sptr})) (i64.or (i64.load offset=16 (local.get {sptr})) (i64.load offset=24 (local.get {sptr})))) (i64.const 0))\n      (then (i64.const 256))\n      (else (i64.load (local.get {sptr}))))"
            );
        } else {
            self.emit_coerce(out, &b_ty, &Type::Uint(64))?;
        }
        Ok(())
    }

    fn emit_compound_op(&mut self, out: &mut String, op: AssignOp, ty: &Type) -> Result<()> {
        let bin = match op {
            AssignOp::AddAssign => BinaryOp::Add,
            AssignOp::SubAssign => BinaryOp::Sub,
            AssignOp::MulAssign => BinaryOp::Mul,
            AssignOp::DivAssign => BinaryOp::Div,
            AssignOp::ModAssign => BinaryOp::Mod,
            AssignOp::BitAndAssign => BinaryOp::BitAnd,
            AssignOp::BitOrAssign => BinaryOp::BitOr,
            AssignOp::BitXorAssign => BinaryOp::BitXor,
            AssignOp::ShlAssign => BinaryOp::Shl,
            AssignOp::ShrAssign => BinaryOp::Shr,
            AssignOp::Assign => unreachable!(),
        };
        self.emit_binop_code(out, bin, ty)
    }

    fn emit_state_var_read(&mut self, out: &mut String, name: &str, ty: &Type) -> Result<()> {
        if self.slots {
            let offset = self.push_slot(out, name)?;
            return self.read_word(out, ty, offset);
        }
        let key_s = self.state_var_storage_key(name);
        let (kp, kl) = self.intern_str(&key_s);
        if ty.is_scalar_int() {
            let _ = writeln!(
                out,
                "    (call $kv_load_i64 (i32.const {kp}) (i32.const {kl}))"
            );
        } else if ty.is_dynamic() {
            let _ = writeln!(
                out,
                "    (call $kv_load_str (i32.const {kp}) (i32.const {kl}))"
            );
        } else if *ty == Type::Tag40 {
            self.uses_derive_tag40 = true;
            self.uses_b40 = true;
            let _ = writeln!(
                out,
                "    (call $kv_load_b32 (i32.const {kp}) (i32.const {kl}))\n    (call $host_derive_tag40_self)"
            );
        } else {
            let _ = writeln!(
                out,
                "    (call $kv_load_b32 (i32.const {kp}) (i32.const {kl}))"
            );
        }
        Ok(())
    }

    fn emit_state_var_write(
        &mut self,
        out: &mut String,
        name: &str,
        ty: &Type,
        expr: &Expr,
        locals: &HashMap<String, Type>,
    ) -> Result<()> {
        let ety = self.emit_expr(out, expr, locals, Some(ty))?;
        self.emit_coerce(out, &ety, ty)?;
        self.emit_kv_store_for_type(out, name, ty)
    }

    fn emit_kv_store_for_type(&mut self, out: &mut String, name: &str, ty: &Type) -> Result<()> {
        let cond = self.early_exit_cond();
        if self.slots {
            let local = if ty.is_scalar_int() {
                "$tmp_i64"
            } else {
                "$tmp_i32"
            };
            writeln!(out, "    (local.set {local})")?;
            let _ = writeln!(out, "    (if (i32.eqz {cond}) (then");
            let offset = self.push_slot(out, name)?;
            writeln!(out, "    (local.get {local})")?;
            self.write_word(out, ty, offset)?;
            out.push_str("    ))\n");
            return Ok(());
        }
        let key_s = self.state_var_storage_key(name);
        let (kp, kl) = self.intern_str(&key_s);
        if matches!(ty, Type::Bool | Type::Uint(8) | Type::Int(8))
            && self.is_frc20_contract()
            && name == "decimals"
        {
            let _ = writeln!(
                out,
                "    (local.set $tmp_i64)\n    (if (i32.eqz {cond}) (then\n      (local.set $tmp_i32 (call $alloc (i32.const 1)))\n      (i32.store8 (local.get $tmp_i32) (i32.wrap_i64 (local.get $tmp_i64)))\n      (call $kv_set (i32.const {kp}) (i32.const {kl}) (local.get $tmp_i32) (i32.const 1))\n    ))"
            );
            return Ok(());
        }
        if ty.is_scalar_int() {
            let _ = writeln!(
                out,
                "    (local.set $tmp_i64)\n    (if (i32.eqz {cond}) (then\n      (call $kv_store_i64 (i32.const {kp}) (i32.const {kl}) (local.get $tmp_i64))\n    ))"
            );
        } else if ty.is_dynamic() {
            let _ = writeln!(
                out,
                "    (local.set $tmp_i32)\n    (if (i32.eqz {cond}) (then\n      (call $kv_set (i32.const {kp}) (i32.const {kl}) (i32.add (local.get $tmp_i32) (i32.const 4)) (i32.load (local.get $tmp_i32)))\n    ))"
            );
        } else {
            let _ = writeln!(
                out,
                "    (local.set $tmp_i32)\n    (if (i32.eqz {cond}) (then\n      (call $kv_set (i32.const {kp}) (i32.const {kl}) (local.get $tmp_i32) (i32.const 32))\n    ))"
            );
        }
        Ok(())
    }

    /// Emits a key buffer `[u32 len, bytes...]` pointer onto the Wasm stack for a 1D or 2D mapping.
    fn emit_mapping_key_buf(
        &mut self,
        out: &mut String,
        map_name: &str,
        indices: &[Expr],
        key_tys: &[Type],
        locals: &HashMap<String, Type>,
    ) -> Result<()> {
        if self.slots {
            self.push_slot(out, map_name)?;
            for (expr, kty) in indices.iter().zip(key_tys) {
                let ty = self.emit_expr(out, expr, locals, Some(kty))?;
                if &ty != kty
                    && !(ty.is_bytes32_like() && kty.is_bytes32_like())
                    && !matches!((&ty, kty), (Type::Tag40, Type::Tag32))
                {
                    bail!("expected mapping key {:?}, found {:?}", kty, ty);
                }
                self.emit_coerce(out, &ty, kty)?;
                self.map_step(out, kty)?;
            }
            return Ok(());
        }
        let (pfx_s, sep_s) = self.mapping_storage_prefix_and_sep(map_name);
        let (pfx_p, pfx_l) = self.intern_str(&pfx_s);
        // Use a dedicated per-call Wasm local instead of fixed scratch memory `32848 + idx_i*4`
        // so nested mappings like `m[n[x]]` never collide (`[FORC-C05]`).
        let kbuf = self.alloc_extra_local("kbuf", "i32");
        let _ = writeln!(
            out,
            "    (local.set {kbuf} (call $str_from_raw (i32.const {pfx_p}) (i32.const {pfx_l})))"
        );
        let multi_dim = indices.len() > 1;
        for (idx_i, (idx_expr, kty)) in indices.iter().zip(key_tys.iter()).enumerate() {
            if idx_i > 0 && !sep_s.is_empty() {
                let (sep_p, sep_l) = self.intern_str(&sep_s);
                let _ = writeln!(
                    out,
                    "    (local.set {kbuf} (call $key_concat (i32.add (local.get {kbuf}) (i32.const 4)) (i32.load (local.get {kbuf})) (i32.const {sep_p}) (i32.const {sep_l})))"
                );
            }
            let ety = self.emit_expr(out, idx_expr, locals, Some(kty))?;
            self.emit_coerce(out, &ety, kty)?;
            if kty.is_scalar_int() {
                out.push_str("    (local.set $tmp_i64)\n    (local.set $tmp_i32 (call $alloc (i32.const 8)))\n    (i64.store (local.get $tmp_i32) (local.get $tmp_i64))\n");
                let _ = writeln!(
                    out,
                    "    (local.set {kbuf} (call $key_concat (i32.add (local.get {kbuf}) (i32.const 4)) (i32.load (local.get {kbuf})) (local.get $tmp_i32) (i32.const 8)))"
                );
            } else if kty.is_dynamic() {
                out.push_str("    (local.set $tmp_i32)\n");
                if multi_dim {
                    // Length-prefix dynamic keys in multi-dim Legacy mappings (`[FORC-M03]`)
                    // so `m["a:b"]["c"]` never collides with `m["a"]["b:c"]`!
                    let _ = writeln!(
                        out,
                        "    (local.set {kbuf} (call $key_concat (i32.add (local.get {kbuf}) (i32.const 4)) (i32.load (local.get {kbuf})) (local.get $tmp_i32) (i32.add (i32.load (local.get $tmp_i32)) (i32.const 4))))"
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "    (local.set {kbuf} (call $key_concat (i32.add (local.get {kbuf}) (i32.const 4)) (i32.load (local.get {kbuf})) (i32.add (local.get $tmp_i32) (i32.const 4)) (i32.load (local.get $tmp_i32))))"
                    );
                }
            } else {
                out.push_str("    (local.set $tmp_i32)\n");
                let _ = writeln!(
                    out,
                    "    (local.set {kbuf} (call $key_concat (i32.add (local.get {kbuf}) (i32.const 4)) (i32.load (local.get {kbuf})) (local.get $tmp_i32) (i32.const 32)))"
                );
            }
        }
        let _ = writeln!(out, "    (local.get {kbuf})");
        Ok(())
    }

    fn emit_kv_load_from_keybuf(&mut self, out: &mut String, val_ty: &Type) -> Result<()> {
        if self.slots {
            return self.read_word(out, val_ty, 0);
        }
        out.push_str("    (local.set $tmp_i32)\n");
        if val_ty.is_scalar_int() {
            out.push_str("    (call $kv_load_i64 (i32.add (local.get $tmp_i32) (i32.const 4)) (i32.load (local.get $tmp_i32)))\n");
        } else if val_ty.is_dynamic() {
            out.push_str("    (call $kv_load_str (i32.add (local.get $tmp_i32) (i32.const 4)) (i32.load (local.get $tmp_i32)))\n");
        } else if *val_ty == Type::Tag40 {
            self.uses_derive_tag40 = true;
            self.uses_b40 = true;
            out.push_str("    (call $kv_load_b32 (i32.add (local.get $tmp_i32) (i32.const 4)) (i32.load (local.get $tmp_i32)))\n    (call $host_derive_tag40_self)\n");
        } else {
            out.push_str("    (call $kv_load_b32 (i32.add (local.get $tmp_i32) (i32.const 4)) (i32.load (local.get $tmp_i32)))\n");
        }
        Ok(())
    }

    /// Emits range check (when `!unchecked`) or truncation/sign-extension (when `unchecked`) for
    /// any wide integer `Type::Uint(72..=256)` / `Type::Int(72..=256)` (`FORLICA-007`).
    fn emit_wide_width_check(&mut self, out: &mut String, ty: &Type, unchecked: bool) {
        match *ty {
            Type::Uint(256) | Type::Int(256) => {}
            Type::Uint(128) => {
                if unchecked {
                    self.uses_unchecked_wide = true;
                    out.push_str("    (call $u128_mask)\n");
                } else {
                    out.push_str("    (call $u128_check)\n");
                }
            }
            Type::Int(128) => {
                if unchecked {
                    self.uses_unchecked_wide = true;
                    out.push_str("    (call $i128_sext)\n");
                } else {
                    out.push_str("    (call $i128_check)\n");
                }
            }
            Type::Uint(bits) if (72..=248).contains(&bits) => {
                self.uses_nonpow2_wide = true;
                let n = bits / 8;
                if unchecked {
                    let _ = writeln!(out, "    (i32.const {n})\n    (call $u_wide_mask)");
                } else {
                    let _ = writeln!(out, "    (i32.const {n})\n    (call $u_wide_check)");
                }
            }
            Type::Int(bits) if (72..=248).contains(&bits) => {
                self.uses_nonpow2_wide = true;
                let n = bits / 8;
                if unchecked {
                    let _ = writeln!(out, "    (i32.const {n})\n    (call $i_wide_sext)");
                } else {
                    let _ = writeln!(out, "    (i32.const {n})\n    (call $i_wide_check)");
                }
            }
            _ => {}
        }
    }

    fn emit_coerce(&mut self, out: &mut String, from: &Type, to: &Type) -> Result<()> {
        if matches!(from, Type::Void) || matches!(to, Type::Void) {
            bail!("cannot use void expression in value context ({:?} -> {:?})", from, to);
        }
        if matches!(from, Type::Mapping(..)) || matches!(to, Type::Mapping(..)) {
            bail!("cannot coerce mapping types {:?} and {:?}", from, to);
        }
        if matches!(from, Type::NoteSet) || matches!(to, Type::NoteSet) {
            bail!("cannot coerce `noteset` to/from {:?} / {:?}; call `.root()`, `.nextIndex()`, `.epoch()`, `.isValidRoot()`, or `.isNullified()`", from, to);
        }
        // Strictly distinguish dynamic `[u32 len, bytes]` buffers from 32-byte fixed pointers
        // in BOTH Legacy and Slots modes (`[FORC-H05]`).
        if from.is_dynamic() != to.is_dynamic() {
            bail!("cannot coerce {:?} to {:?}", from, to);
        }
        if matches!(from, Type::Array(_)) || matches!(to, Type::Array(_)) {
            if from != to {
                bail!("cannot coerce array type {:?} to {:?}", from, to);
            }
            return Ok(());
        }
        if matches!(from, Type::Tuple(_)) || matches!(to, Type::Tuple(_)) {
            if from != to {
                bail!("cannot coerce tuple type {:?} to {:?}", from, to);
            }
            return Ok(());
        }
        if from == to {
            return Ok(());
        }
        // First-class contract-and-chain-bound `tag40` & raw `bytes40` coercion rules:
        // - `tag40` -> `bytes40`: allowed (zero-copy 40B)
        // - `tag40` -> `tag32`: allowed ONLY for legacy deprecated `tag32` compatibility (first 32B = raw_tag)
        // - `tag40` <-> `address`: FORBIDDEN implicitly (prevents confusing contract addresses with scoped tags)
        // - `bytes40` -> `tag40`: FORBIDDEN implicitly (must call `tag40(x)` / `tag40.fromBytes(x)` for Solid VM checksum verification)
        if from.is_bytes40_like() || to.is_bytes40_like() {
            match (from, to) {
                (Type::Tag40, Type::Bytes40) | (Type::Tag40, Type::Tag32) => return Ok(()),
                (Type::Bytes40, Type::Tag40) => bail!(
                    "cannot implicitly coerce unverified `bytes40` to `tag40`; use `tag40(x)` or `tag40.fromBytes(x)` to verify contract checksum"
                ),
                (Type::Tag40, Type::Address) | (Type::Address, Type::Tag40) => bail!(
                    "cannot implicitly coerce between `tag40` and `address`; use `tag40.forSelf(addr)` or explicit `address(tag)`"
                ),
                _ => bail!("cannot coerce {:?} to {:?}", from, to),
            }
        }
        // FIP-117: `timer -> bool` live consensus truthiness check via `is-deferred-pending`.
        // Returns `true` iff pending and owned by `this`; `false` once fired (incl. OOG/revert/guard-false),
        // cancelled, empty (`bytes32(0)`), or foreign.
        if *from == Type::Timer && *to == Type::Bool {
            self.check_can_read_state("timer truthiness check")?;
            self.uses_deferred_is_pending = true;
            out.push_str("    (call $host_is_deferred_pending)\n");
            return Ok(());
        }
        // `FORLICA-006`: Forbid implicit numeric, bool, or fixed-bytes coercions involving `Timer`
        // or `ContractRef` (only `Timer <-> Bytes32`, `Timer -> Bool`, `ContractRef(A) -> ContractRef(A)`,
        // and `ContractRef <-> Tag32` are permitted implicitly).
        if *from == Type::Timer && !matches!(to, Type::Timer | Type::Bytes32) {
            bail!(
                "cannot implicitly coerce `timer` to {:?}; use an explicit `bytes32(...)` cast",
                to
            );
        }
        if *to == Type::Timer && !matches!(from, Type::Timer | Type::Bytes32) {
            bail!(
                "cannot implicitly coerce {:?} to `timer`; use an explicit `timer(...)` cast",
                from
            );
        }
        if let Type::ContractRef(fa) = from {
            match to {
                Type::ContractRef(tb) => {
                    if fa != tb {
                        bail!("cannot coerce contract reference `{fa}` to unrelated `{tb}`");
                    }
                    return Ok(());
                }
                Type::Address | Type::Tag32 => return Ok(()),
                _ => bail!(
                    "cannot implicitly coerce contract reference `{fa}` to {:?}; cast via `address(...)` first",
                    to
                ),
            }
        }
        if matches!(to, Type::ContractRef(_)) {
            if !matches!(from, Type::Address | Type::Tag32) {
                bail!(
                    "cannot implicitly coerce {:?} to {:?}; use an explicit contract cast",
                    from,
                    to
                );
            }
            return Ok(());
        }
        // Helper for fixed-bytes byte width (`bytes1`..`bytes32`).
        let fixed_bytes_len = |t: &Type| -> Option<u8> {
            match t {
                Type::Bytes4 => Some(4),
                Type::Bytes32 => Some(32),
                Type::FixedBytes(n) => Some(*n),
                _ => None,
            }
        };
        // `[F2]` Solidity-compatible fixed-bytes conversions (big-endian, left-aligned):
        // 1. `bytesN(bytesM)` between scalar fixed-bytes (`1..=8`): left-aligned truncate (`shr_u`) or right-zero-pad (`shl`).
        if let (Some(fn_), Some(tn)) = (fixed_bytes_len(from), fixed_bytes_len(to)) {
            if fn_ <= 8 && tn <= 8 {
                if tn < fn_ {
                    let sh = (fn_ - tn) as u32 * 8;
                    let _ = writeln!(out, "    (i64.const {sh})\n    (i64.shr_u)");
                } else if tn > fn_ {
                    let sh = (tn - fn_) as u32 * 8;
                    let _ = writeln!(out, "    (i64.const {sh})\n    (i64.shl)");
                }
                return Ok(());
            }
            // 2. Wide fixed-bytes (`bytes9..bytes32`) -> scalar fixed-bytes (`bytes1..bytes8`):
            //    left-truncate top `tn` bytes in big-endian byte order!
            if fn_ > 8 && tn <= 8 {
                let p = self.alloc_extra_local("fbp", "i32");
                let acc = self.alloc_extra_local("fba", "i64");
                let _ = writeln!(out, "    (local.set {p})\n    (local.set {acc} (i64.const 0))");
                for i in 0..(tn as usize) {
                    let sh = ((tn as usize) - 1 - i) * 8;
                    let _ = writeln!(
                        out,
                        "    (local.set {acc} (i64.or (local.get {acc}) (i64.shl (i64.load8_u offset={i} (local.get {p})) (i64.const {sh}))))"
                    );
                }
                let _ = writeln!(out, "    (local.get {acc})");
                return Ok(());
            }
            // 3. Scalar fixed-bytes (`bytes1..bytes8`) -> wide fixed-bytes (`bytes9..bytes32`):
            //    store `fn_` big-endian bytes at offsets `0..fn_` of a zeroed 32-byte buffer (right-zero-padded).
            if fn_ <= 8 && tn > 8 {
                let v = self.alloc_extra_local("fbv", "i64");
                let dst = self.alloc_extra_local("fbd", "i32");
                let _ = writeln!(out, "    (local.set {v})\n    (local.set {dst} (call $b32_zero))");
                for i in 0..(fn_ as usize) {
                    let sh = ((fn_ as usize) - 1 - i) * 8;
                    let _ = writeln!(
                        out,
                        "    (i32.store8 offset={i} (local.get {dst}) (i32.wrap_i64 (i64.shr_u (local.get {v}) (i64.const {sh}))))"
                    );
                }
                let _ = writeln!(out, "    (local.get {dst})");
                return Ok(());
            }
            // 4. Wide fixed-bytes -> wide fixed-bytes (`bytes9..bytes32`): copy `min(fn_, tn)` prefix bytes, zero-pad tail.
            let src = self.alloc_extra_local("fbs", "i32");
            let dst = self.alloc_extra_local("fbd", "i32");
            let copy_len = fn_.min(tn);
            let _ = writeln!(
                out,
                "    (local.set {src})\n    (local.set {dst} (call $b32_zero))\n    (call $memcpy (local.get {dst}) (local.get {src}) (i32.const {copy_len}))\n    (local.get {dst})"
            );
            return Ok(());
        }
        // `[F2]` Scalar fixed-bytes (`bytes1..=bytes8` / `bytes4`) -> `tag32` / `ContractRef`:
        // left-aligned big-endian bytes at offsets `0..fn_` (right-zero-padded), matching explicit `tag32(b4)`.
        if matches!(to, Type::Address | Type::Tag32 | Type::Timer | Type::ContractRef(_)) {
            if let Some(fn_) = fixed_bytes_len(from) {
                if fn_ <= 8 {
                    let v = self.alloc_extra_local("fbv", "i64");
                    let dst = self.alloc_extra_local("fbd", "i32");
                    let _ = writeln!(
                        out,
                        "    (local.set {v})\n    (local.set {dst} (call $b32_zero))"
                    );
                    for i in 0..(fn_ as usize) {
                        let sh = ((fn_ as usize) - 1 - i) * 8;
                        let _ = writeln!(
                            out,
                            "    (i32.store8 offset={i} (local.get {dst}) (i32.wrap_i64 (i64.shr_u (local.get {v}) (i64.const {sh}))))"
                        );
                    }
                    let _ = writeln!(out, "    (local.get {dst})");
                    return Ok(());
                }
            }
        }
        // `[F2]` `bytes32` / `address` / `tag32` -> `bytes1..bytes8` / `bytes4`:
        if matches!(from, Type::Address | Type::Tag32 | Type::Timer | Type::ContractRef(_)) {
            if let Some(tn) = fixed_bytes_len(to) {
                if tn <= 8 {
                    let p = self.alloc_extra_local("fbp", "i32");
                    let acc = self.alloc_extra_local("fba", "i64");
                    let _ = writeln!(out, "    (local.set {p})\n    (local.set {acc} (i64.const 0))");
                    for i in 0..(tn as usize) {
                        let sh = ((tn as usize) - 1 - i) * 8;
                        let _ = writeln!(
                            out,
                            "    (local.set {acc} (i64.or (local.get {acc}) (i64.shl (i64.load8_u offset={i} (local.get {p})) (i64.const {sh}))))"
                        );
                    }
                    let _ = writeln!(out, "    (local.get {acc})");
                    return Ok(());
                }
            }
        }
        // [FORC-01] Checked range & sign bounds on ALL narrowing / sign-changing scalar coercions!
        if from.is_scalar_int() && to.is_scalar_int() {
            match (from.is_signed(), to.is_signed()) {
                (false, false) => {
                    let to_max = unsigned_scalar_max(to);
                    if unsigned_scalar_max(from) > to_max {
                        let _ = writeln!(
                            out,
                            "    (i64.const {})\n    (call $u64_range_check)",
                            to_max as i64
                        );
                    }
                }
                (true, false) => {
                    let to_max = unsigned_scalar_max(to);
                    let _ = writeln!(
                        out,
                        "    (i64.const {})\n    (call $i64_to_u_check)",
                        to_max as i64
                    );
                }
                (false, true) => {
                    let Type::Int(to_bits) = *to else { unreachable!() };
                    let (_, to_max) = signed_scalar_bounds(to_bits);
                    if unsigned_scalar_max(from) > to_max as u64 {
                        let _ = writeln!(
                            out,
                            "    (i64.const {to_max})\n    (call $u64_to_i_check)"
                        );
                    }
                }
                (true, true) => {
                    let Type::Int(from_bits) = *from else { unreachable!() };
                    let Type::Int(to_bits) = *to else { unreachable!() };
                    let (fmin, fmax) = signed_scalar_bounds(from_bits);
                    let (tmin, tmax) = signed_scalar_bounds(to_bits);
                    if fmin < tmin || fmax > tmax {
                        let _ = writeln!(
                            out,
                            "    (i64.const {tmin})\n    (i64.const {tmax})\n    (call $i64_range_check)"
                        );
                    }
                }
            }
            return Ok(());
        }
        // [FORC-01] & `FORLICA-001` & `FORLICA-007`:
        // Checked wide-to-wide integer and `bytes32_like` <-> integer coercions!
        if val_rep(from) == val_rep(to) {
            if from.is_wide_int() && to.is_wide_int() {
                match (from.is_signed(), to.is_signed()) {
                    (true, false) => {
                        out.push_str("    (call $b32_nonneg_check)\n");
                        self.emit_wide_width_check(out, to, false);
                    }
                    (false, true) => match *to {
                        Type::Int(256) => out.push_str("    (call $b32_nonneg_check)\n"),
                        Type::Int(128) => out.push_str("    (call $u256_to_i128_check)\n"),
                        Type::Int(bits) => {
                            self.uses_nonpow2_wide = true;
                            let _ = writeln!(
                                out,
                                "    (i32.const {})\n    (call $u256_to_i_wide_check)",
                                bits / 8
                            );
                        }
                        _ => unreachable!(),
                    },
                    (false, false) => {
                        let (Type::Uint(fb), Type::Uint(tb)) = (from, to) else {
                            unreachable!()
                        };
                        if tb < fb {
                            self.emit_wide_width_check(out, to, false);
                        }
                    }
                    (true, true) => {
                        let (Type::Int(fb), Type::Int(tb)) = (from, to) else {
                            unreachable!()
                        };
                        if tb < fb {
                            self.emit_wide_width_check(out, to, false);
                        }
                    }
                }
            } else if from.is_bytes32_like() && to.is_wide_int() {
                // `FORLICA-001`: Reverse big-endian `bytes32`/`tag32`/`bytes9..31` -> LE wide int
                // BEFORE checking width/sign bounds (fixes `uint128(bytes32)` checking wrong half!).
                out.push_str("    (call $b32_rev)\n");
                if let Type::FixedBytes(n) = *from {
                    if n < 32 {
                        self.uses_wide_shift = true;
                        let sh = (32 - n as u32) * 8;
                        let _ = writeln!(out, "    (i64.const {sh})\n    (call $u256_shr)");
                    }
                }
                self.emit_wide_width_check(out, to, false);
            } else if from.is_wide_int() && to.is_bytes32_like() {
                // `FORLICA-001` & `FORLICA-006`: Validate non-negative sign on signed `int -> bytesN`/`bytes32`,
                // then reverse LE wide int -> big-endian `bytes32`/`tag32`/`bytes9..31`.
                if from.is_signed() {
                    out.push_str("    (call $b32_nonneg_check)\n");
                }
                if let Type::FixedBytes(n) = *to {
                    if n < 32 {
                        self.uses_nonpow2_wide = true;
                        self.uses_wide_shift = true;
                        let sh = (32 - n as u32) * 8;
                        let _ = writeln!(
                            out,
                            "    (i32.const {n})\n    (call $u_wide_check)\n    (i64.const {sh})\n    (call $u256_shl)\n    (call $b32_rev)"
                        );
                        return Ok(());
                    }
                }
                out.push_str("    (call $b32_rev)\n");
            } else if from.is_bytes32_like() && to.is_bytes32_like() {
                if let (Type::ContractRef(fa), Type::ContractRef(tb)) = (from, to) {
                    if fa != tb {
                        bail!("cannot coerce contract reference `{fa}` to unrelated `{tb}`");
                    }
                }
                if matches!(
                    from,
                    Type::Address | Type::Tag32 | Type::Bytes32 | Type::Timer | Type::FixedBytes(_)
                ) && matches!(to, Type::ContractRef(_))
                    && !matches!(from, Type::Address | Type::Tag32)
                {
                    bail!(
                        "cannot implicitly coerce {:?} to {:?}; use explicit contract cast",
                        from,
                        to
                    );
                }
                // `Tag32`/`ContractRef` <-> `FixedBytes(9..=31)` prefix copy / right-zero-pad
                if let Type::FixedBytes(n) = *to {
                    if n < 32 {
                        self.uses_nonpow2_wide = true;
                        let _ = writeln!(out, "    (i32.const {n})\n    (call $u_wide_mask)");
                    }
                }
            } else if matches!(
                (from, to),
                (Type::Bytes, Type::Bytes) | (Type::String, Type::String)
            ) {
                return Ok(());
            } else {
                bail!("cannot coerce {:?} to {:?}", from, to);
            }
            return Ok(());
        }
        // [FORC-01] Checked scalar -> wide int OR `bytes32_like` (`FORLICA-001`, `FORLICA-006`)
        if from.is_scalar_int() && (to.is_wide_int() || to.is_bytes32_like()) {
            if from.is_signed() && !to.is_signed() {
                // Reject negative signed scalars when converting to unsigned wide ints OR `bytes9..bytes32`/`tag32`!
                out.push_str("    (i64.const -1)\n    (call $i64_to_u_check)\n    (call $u256_from_u64)\n");
            } else if from.is_signed() {
                out.push_str("    (call $i256_from_i64)\n");
            } else {
                out.push_str("    (call $u256_from_u64)\n");
            }
            if to.is_bytes32_like() {
                if let Type::FixedBytes(n) = *to {
                    if n < 32 {
                        self.uses_wide_shift = true;
                        let sh = (32 - n as u32) * 8;
                        let _ = writeln!(out, "    (i64.const {sh})\n    (call $u256_shl)");
                    }
                }
                out.push_str("    (call $b32_rev)\n");
            }
            return Ok(());
        }
        // [FORC-01] Checked wide int OR `bytes32_like` -> scalar (`FORLICA-001`)
        if (from.is_wide_int() || from.is_bytes32_like()) && to.is_scalar_int() {
            if from.is_bytes32_like() {
                out.push_str("    (call $b32_rev)\n");
                if let Type::FixedBytes(n) = *from {
                    if n < 32 {
                        self.uses_wide_shift = true;
                        let sh = (32 - n as u32) * 8;
                        let _ = writeln!(out, "    (i64.const {sh})\n    (call $u256_shr)");
                    }
                }
            }
            if !from.is_signed() {
                out.push_str("    (call $wide_u_to_u64)\n");
                if !to.is_signed() {
                    let to_max = unsigned_scalar_max(to);
                    if to_max < u64::MAX {
                        let _ = writeln!(
                            out,
                            "    (i64.const {})\n    (call $u64_range_check)",
                            to_max as i64
                        );
                    }
                } else {
                    let Type::Int(to_bits) = *to else { unreachable!() };
                    let (_, to_max) = signed_scalar_bounds(to_bits);
                    let _ = writeln!(
                        out,
                        "    (i64.const {to_max})\n    (call $u64_to_i_check)"
                    );
                }
            } else if !to.is_signed() {
                // [FORC-01] Signed wide (int72..int256) -> unsigned scalar (uint8..uint64/bool/bytes4):
                // Reject negative values via `$b32_nonneg_check`, then verify upper limbs 1..3 == 0 via
                // `$wide_u_to_u64` (so positive values in `[2^63, 2^64 - 1]` succeed for `uint64`!),
                // and range-check against `to_max` for targets narrower than 64 bits.
                out.push_str("    (call $b32_nonneg_check)\n    (call $wide_u_to_u64)\n");
                let to_max = unsigned_scalar_max(to);
                if to_max < u64::MAX {
                    let _ = writeln!(
                        out,
                        "    (i64.const {})\n    (call $u64_range_check)",
                        to_max as i64
                    );
                }
            } else {
                out.push_str("    (call $wide_s_to_i64)\n");
                let Type::Int(to_bits) = *to else { unreachable!() };
                if to_bits < 64 {
                    let (tmin, tmax) = signed_scalar_bounds(to_bits);
                    let _ = writeln!(
                        out,
                        "    (i64.const {tmin})\n    (i64.const {tmax})\n    (call $i64_range_check)"
                    );
                }
            }
            return Ok(());
        }
        bail!("cannot coerce {:?} to {:?}", from, to)
    }

    fn emit_expr(
        &mut self,
        out: &mut String,
        expr: &Expr,
        locals: &HashMap<String, Type>,
        hint: Option<&Type>,
    ) -> Result<Type> {
        match expr {
            Expr::BoolLit(b) => {
                let _ = writeln!(out, "    (i64.const {})", if *b { 1 } else { 0 });
                Ok(Type::Bool)
            }
            Expr::StrLit(s) => {
                let (p, l) = self.intern_str(s);
                let _ = writeln!(
                    out,
                    "    (call $str_from_raw (i32.const {p}) (i32.const {l}))"
                );
                if matches!(hint, Some(Type::Bytes)) {
                    Ok(Type::Bytes)
                } else {
                    Ok(Type::String)
                }
            }
            Expr::HexLit(bytes) => {
                let (p, l) = self.intern_bytes(bytes);
                let _ = writeln!(
                    out,
                    "    (call $str_from_raw (i32.const {p}) (i32.const {l}))"
                );
                Ok(Type::Bytes)
            }
            Expr::IntLit(lit) => {
                let limbs = parse_u256_limbs(lit)?;
                // [FORC-01] Enforce literal width validation in BOTH Legacy and Slots modes,
                // using `width(ty)? * 8 - 1` bits for positive literals targeting signed `Type::Int(n)`.
                if let Some(
                    ty @ (Type::Uint(_) | Type::Int(_) | Type::Bytes4 | Type::Bool | Type::FixedBytes(_)),
                ) = hint
                {
                    let bits = match ty {
                        Type::Bool => 1,
                        Type::Int(_) => width(ty)? * 8 - 1,
                        Type::FixedBytes(n) => (*n as usize) * 8,
                        _ => width(ty)? * 8,
                    };
                    if limbs.iter().enumerate().any(|(i, x)| {
                        let used = bits.saturating_sub(64 * i);
                        used < 64 && (*x >> used) != 0
                    }) {
                        bail!("integer literal `{lit}` exceeds range of {:?}", ty);
                    }
                }
                // `FORLICA-001`: Emit canonical big-endian bytes directly for `bytes32`/`tag32`/`bytes9..31`!
                if let Some(t) = hint {
                    if t.is_bytes32_like() {
                        let be = u256_limbs_to_be_bytes(limbs);
                        let buf = if let Type::FixedBytes(n) = *t {
                            let n = n as usize;
                            let mut aligned = [0u8; 32];
                            aligned[..n].copy_from_slice(&be[(32 - n)..]);
                            aligned
                        } else {
                            be
                        };
                        let (p, _) = self.intern_bytes(&buf);
                        let _ = writeln!(out, "    (i32.const {p})");
                        return Ok(t.clone());
                    }
                }
                let target_wide = match hint {
                    Some(t) if t.is_wide_int() => true,
                    Some(t) if t.is_scalar_int() => false,
                    _ => limbs[1] != 0 || limbs[2] != 0 || limbs[3] != 0,
                };
                if target_wide {
                    let _ = writeln!(
                        out,
                        "    (call $u256_from_limbs (i64.const {}) (i64.const {}) (i64.const {}) (i64.const {}))",
                        limbs[0] as i64, limbs[1] as i64, limbs[2] as i64, limbs[3] as i64
                    );
                    Ok(hint.cloned().unwrap_or(Type::Uint(256)))
                } else {
                    let _ = writeln!(out, "    (i64.const {})", limbs[0] as i64);
                    Ok(hint.cloned().unwrap_or(Type::Uint(64)))
                }
            }
            Expr::Ident(name) => {
                // Canonical FIP-1967 reserved SHA3-256 proxy storage slot constants
                match name.as_str() {
                    "FIP1967_IMPL_SLOT" => {
                        let (p, _) = self.intern_bytes(&fort_crypto::FIP1967_IMPLEMENTATION_SLOT);
                        let _ = writeln!(out, "    (i32.const {p})");
                        return Ok(Type::Bytes32);
                    }
                    "FIP1967_ADMIN_SLOT" => {
                        let (p, _) = self.intern_bytes(&fort_crypto::FIP1967_ADMIN_SLOT);
                        let _ = writeln!(out, "    (i32.const {p})");
                        return Ok(Type::Bytes32);
                    }
                    "FIP1967_TIMELOCK_SLOT" => {
                        let (p, _) = self.intern_bytes(&fort_crypto::FIP1967_TIMELOCK_SLOT);
                        let _ = writeln!(out, "    (i32.const {p})");
                        return Ok(Type::Bytes32);
                    }
                    "FIP1967_FROZEN_SLOT" => {
                        let (p, _) = self.intern_bytes(&fort_crypto::FIP1967_FROZEN_SLOT);
                        let _ = writeln!(out, "    (i32.const {p})");
                        return Ok(Type::Bytes32);
                    }
                    _ => {}
                }
                if let Some(lty) = locals.get(name) {
                    let _ = writeln!(out, "    (local.get $l_{name})");
                    Ok(lty.clone())
                } else if let Some(sv) = self.state_vars.get(name).cloned() {
                    if sv.is_noteset() {
                        bail!("`{name}` is a `noteset` and cannot be read as a bare value; use `.root()`, `.nextIndex()`, `.epoch()`, `.isValidRoot()`, or `.isNullified()`");
                    }
                    self.check_can_read_state("state variable read")?;
                    self.emit_state_var_read(out, name, &sv.ty)?;
                    Ok(sv.ty)
                } else {
                    bail!("unknown identifier `{name}`")
                }
            }
            Expr::Member { object, field } => {
                if let Expr::Ident(obj) = object.as_ref() {
                    match (obj.as_str(), field.as_str()) {
                        ("msg", "sender") | ("msg", "callerTag") => {
                            self.check_can_read_state("msg.sender/callerTag")?;
                            self.uses_caller_tag40 = true;
                            self.uses_b40 = true;
                            out.push_str("    (call $get_caller_tag40)\n");
                            return Ok(Type::Tag40);
                        }
                        ("msg", "attachedCommitment") => {
                            self.check_can_read_state("msg.attachedCommitment")?;
                            self.uses_attached_cm = true;
                            out.push_str("    (call $get_attached_commitment)\n");
                            return Ok(Type::Bytes32);
                        }
                        ("msg", "disclosedValue") => {
                            self.check_can_read_state("msg.disclosedValue")?;
                            self.uses_disclosed_val = true;
                            out.push_str("    (call $get_disclosed_value)\n");
                            return Ok(Type::Uint(128));
                        }
                        ("msg", "value") => {
                            self.check_can_read_state("msg.value")?;
                            self.uses_disclosed_val = true;
                            out.push_str("    (call $get_disclosed_value)\n");
                            return Ok(Type::Uint(256));
                        }
                        ("tx", "origin") => {
                            bail!("`tx.origin` is forbidden on Fortitude (shielded-only post-quantum chain never exposes a persistent origin address; use `msg.sender` or `FIP-114` / `crypto.verifyMlDsa65`)");
                        }
                        ("msg", "hasDisclosedValue") => {
                            self.check_can_read_state("msg.hasDisclosedValue")?;
                            self.uses_disclosed_val = true;
                            out.push_str("    (call $get_has_disclosed_value)\n");
                            return Ok(Type::Bool);
                        }
                        ("msg", "data") => {
                            out.push_str("    (call $str_from_raw (global.get $call_ptr) (global.get $call_len))\n");
                            return Ok(Type::Bytes);
                        }
                        ("msg", "sig") => {
                            out.push_str("    (if (result i64) (i32.ge_u (global.get $call_len) (i32.const 4))\n      (then (i64.extend_i32_u (i32.or (i32.shl (i32.load8_u (global.get $call_ptr)) (i32.const 24)) (i32.or (i32.shl (i32.load8_u offset=1 (global.get $call_ptr)) (i32.const 16)) (i32.or (i32.shl (i32.load8_u offset=2 (global.get $call_ptr)) (i32.const 8)) (i32.load8_u offset=3 (global.get $call_ptr)))))))\n      (else (i64.const 0)))\n");
                            return Ok(Type::Bytes4);
                        }
                        ("this", "address") | ("msg", "contractAddress") => {
                            self.check_can_read_state("this.address")?;
                            out.push_str("    (call $get_contract_address)\n");
                            return Ok(Type::Address);
                        }
                        ("this", sv_name) => {
                            if let Some(sv) = self.state_vars.get(sv_name).cloned() {
                                if sv.is_noteset() {
                                    bail!("`this.{sv_name}` is a `noteset` and cannot be read as a bare value; use `.root()`, `.nextIndex()`, `.epoch()`, `.isValidRoot()`, or `.isNullified()`");
                                }
                                self.check_can_read_state("this.<stateVar>")?;
                                self.emit_state_var_read(out, sv_name, &sv.ty)?;
                                return Ok(sv.ty);
                            }
                        }
                        ("block", "number") => {
                            self.check_can_read_state("block.number")?;
                            out.push_str("    (call $ctx_block_height)\n");
                            return Ok(Type::Uint(64));
                        }
                        ("block", "timestamp") => {
                            self.check_can_read_state("block.timestamp")?;
                            out.push_str("    (call $ctx_block_timestamp)\n");
                            return Ok(Type::Uint(64));
                        }
                        _ => {}
                    }
                    if field == "length" {
                        if let Some(lty) = locals.get(obj.as_str()).cloned() {
                            match lty {
                                Type::Array(inner) => {
                                    let elem_bytes = fixed_elem_byte_width(&inner)?;
                                    let _ = writeln!(
                                        out,
                                        "    (if (result i64) (i32.eqz (local.get $l_{obj}))\n      (then (i64.const 0))\n      (else (i64.extend_i32_u (i32.div_u (i32.load (local.get $l_{obj})) (i32.const {elem_bytes}))))\n    )"
                                    );
                                    return Ok(Type::Uint(64));
                                }
                                Type::Bytes | Type::String => {
                                    let _ = writeln!(
                                        out,
                                        "    (if (result i64) (i32.eqz (local.get $l_{obj}))\n      (then (i64.const 0))\n      (else (i64.extend_i32_u (i32.load (local.get $l_{obj}))))\n    )"
                                    );
                                    return Ok(Type::Uint(64));
                                }
                                _ => {}
                            }
                        } else if let Some(sv) = self.state_vars.get(obj.as_str()).cloned() {
                            if matches!(sv.ty, Type::Bytes | Type::String) {
                                self.check_can_read_state("bytes/string .length")?;
                                self.emit_state_var_read(out, obj, &sv.ty)?;
                                let bl = self.alloc_extra_local("blen", "i32");
                                let _ = writeln!(
                                    out,
                                    "    (local.set {bl})\n    (if (result i64) (i32.eqz (local.get {bl})) (then (i64.const 0)) (else (i64.extend_i32_u (i32.load (local.get {bl})))))"
                                );
                                return Ok(Type::Uint(64));
                            }
                        }
                    }
                    // `IFRC20.transfer.selector`? Handled when `object` is Member below!
                }
                // `bytes(expr).length` or `msg.data.length`
                if field == "length" {
                    // `[MED-2]` O(1) fast-path for `msg.data.length` avoiding bump-heap calldata copy!
                    if let Expr::Member {
                        object: inner_obj,
                        field: inner_field,
                    } = object.as_ref()
                    {
                        if matches!(inner_obj.as_ref(), Expr::Ident(id) if id == "msg")
                            && inner_field == "data"
                        {
                            let _ = writeln!(out, "    (i64.extend_i32_u (global.get $call_len))");
                            return Ok(Type::Uint(64));
                        }
                    }
                    let oty = self.emit_expr(out, object, locals, None)?;
                    if matches!(oty, Type::Bytes | Type::String) {
                        let bl = self.alloc_extra_local("blen", "i32");
                        let _ = writeln!(
                            out,
                            "    (local.set {bl})\n    (if (result i64) (i32.eqz (local.get {bl})) (then (i64.const 0)) (else (i64.extend_i32_u (i32.load (local.get {bl})))))"
                        );
                        return Ok(Type::Uint(64));
                    }
                }
                // Solidity `address(this).balance` -> FIP-115 `custody.balances().freeBalance` (uint256)
                if field == "balance" {
                    let is_self_addr = matches!(
                        object.as_ref(),
                        Expr::Call { callee, args }
                            if callee == "address"
                                && args.len() == 1
                                && matches!(&args[0], Expr::Ident(id) if id == "this")
                    ) || matches!(
                        object.as_ref(),
                        Expr::Member { object: inner, field: f }
                            if matches!(inner.as_ref(), Expr::Ident(id) if id == "this") && f == "address"
                    );
                    if !is_self_addr {
                        bail!("`other.balance` is unavailable on Fortitude (user balances are private shielded notes; only `address(this).balance` / `custody.balances()` is observable)");
                    }
                    if !self.slots {
                        bail!("`address(this).balance` requires `--storage slots` (FIP-115 custody)");
                    }
                    self.check_can_read_state("address(this).balance")?;
                    self.uses_custody = true;
                    out.push_str("    (i32.load offset=16 (call $host_custody_balances))\n");
                    return Ok(Type::Uint(256));
                }
                // `IFRC20.transfer.selector` -> bytes4 FIP-4 selector literal!
                if field == "selector" {
                    if let Expr::Member { object: iface_obj, field: mname } = object.as_ref() {
                        if let Expr::Ident(iname) = iface_obj.as_ref() {
                            if let Some(sig) = self.resolve_external_method_sig(iname, mname) {
                                let pub_params = public_abi_params(&sig);
                                let tys: Vec<Type> = pub_params.iter().map(|p| p.ty.clone()).collect();
                                let sel = u32::from_be_bytes(fip4_selector(&canonical_signature(&sig.name, &tys)));
                                let _ = writeln!(out, "    (i64.const {sel})");
                                return Ok(Type::Bytes4);
                            }
                        }
                    }
                }
                bail!("unsupported member access `.{field}`")
            }
            Expr::Index { .. } => {
                let (map_name, is_this, indices) = flatten_expr_indices(expr)?;
                if !is_this {
                    if let Some(Type::Bytes) = locals.get(&map_name).cloned() {
                    if indices.len() != 1 {
                        bail!("bytes indexing expects 1 index");
                    }
                    let idx_ty = self.emit_expr(out, &indices[0], locals, Some(&Type::Uint(64)))?;
                    self.emit_coerce(out, &idx_ty, &Type::Uint(64))?;
                    let idx_loc = self.alloc_extra_local("bidx", "i64");
                    let (oob_p, oob_l) = self.intern_str("bytes index out of bounds");
                    let _ = writeln!(
                        out,
                        "    (local.set {idx_loc})\n    (if (result i64) (i32.or (i32.eqz (local.get $l_{map_name})) (i64.ge_u (local.get {idx_loc}) (i64.extend_i32_u (i32.load (local.get $l_{map_name})))))\n      (then (call $set_revert (i32.const {oob_p}) (i32.const {oob_l})) (i64.const 0))\n      (else (i64.extend_i32_u (i32.load8_u (i32.add (i32.add (local.get $l_{map_name}) (i32.const 4)) (i32.wrap_i64 (local.get {idx_loc}))))))\n    )"
                    );
                    return Ok(Type::Uint(8));
                }
                if let Some(Type::Array(inner)) = locals.get(&map_name).cloned() {
                    if indices.len() != 1 {
                        bail!("local array indexing expects 1 index");
                    }
                    let elem_bytes = fixed_elem_byte_width(&inner)?;
                    if elem_bytes != 32 && elem_bytes != 40 {
                        bail!("local array indexing currently supports 32/40-byte elements (uint256/address/tag40/bytes32/bytes40)");
                    }
                    let idx_ty = self.emit_expr(out, &indices[0], locals, Some(&Type::Uint(64)))?;
                    self.emit_coerce(out, &idx_ty, &Type::Uint(64))?;
                    let idx_loc = self.alloc_extra_local("ridx", "i64");
                    let out_loc = self.alloc_extra_local("rout", "i32");
                    let (oob_p, oob_l) = self.intern_str("array index out of bounds");
                    let _ = writeln!(
                        out,
                        "    (local.set {idx_loc})\n    (local.set {out_loc} (call $alloc (i32.const {elem_bytes})))\n    (if (i32.eqz (local.get $l_{map_name}))\n      (then (call $set_revert (i32.const {oob_p}) (i32.const {oob_l})))\n      (else\n        (if (i64.ge_u (local.get {idx_loc}) (i64.extend_i32_u (i32.div_u (i32.load (local.get $l_{map_name})) (i32.const {elem_bytes}))))\n          (then (call $set_revert (i32.const {oob_p}) (i32.const {oob_l})))\n          (else\n            (call $memcpy (local.get {out_loc}) (i32.add (i32.add (local.get $l_{map_name}) (i32.const 4)) (i32.mul (i32.wrap_i64 (local.get {idx_loc})) (i32.const {elem_bytes}))) (i32.const {elem_bytes}))\n          )\n        )\n      )\n    )\n    (local.get {out_loc})"
                    );
                    return Ok(*inner);
                    }
                }
                self.check_can_read_state("mapping read")?;
                let sv = self
                    .state_vars
                    .get(&map_name)
                    .cloned()
                    .ok_or_else(|| anyhow!("unknown mapping `{map_name}`"))?;
                if sv.is_noteset() {
                    bail!(
                        "`{map_name}` is a `noteset` and cannot be indexed in plaintext; use `.root()`, `.nextIndex()`, `.isValidRoot()`, `.isNullified()`"
                    );
                }
                let (key_tys, val_ty) = unwrap_mapping(&sv.ty, indices.len())?;
                self.emit_mapping_key_buf(out, &map_name, &indices, &key_tys, locals)?;
                self.emit_kv_load_from_keybuf(out, &val_ty)?;
                Ok(val_ty)
            }
            Expr::Call { callee, args } => {
                // Built-ins: tag32(x) / address(x) / bytes32(x) / uint256(x) / bytes4(x) / sha3(x) / gasleft()
                match callee.as_str() {
                    // Solid VM / Forlica native contract+chain-bound `tag40` & `bytes40` constructors & helpers
                    "tag40" | "tag40.fromBytes" => {
                        if args.len() != 1 {
                            bail!("{callee}() expects exactly 1 argument, got {}", args.len());
                        }
                        self.uses_b40 = true;
                        if callee == "tag40" && matches!(&args[0], Expr::IntLit(s) if s == "0" || s == "0x0" || s == "0x00") {
                            out.push_str("    (call $b40_zero)\n");
                            return Ok(Type::Tag40);
                        }
                        let ety = self.emit_expr(out, &args[0], locals, None)?;
                        let (tp, tl) = self.err_tag40;
                        match ety {
                            Type::Tag40 => return Ok(Type::Tag40),
                            Type::Bytes40 => {
                                self.uses_verify_tag40 = true;
                                let p = self.alloc_extra_local("t40p", "i32");
                                let _ = writeln!(
                                    out,
                                    "    (local.set {p})\n    (if (i32.eqz (call $host_verify_tag40 (local.get {p}) (i32.const 0) (i32.const 0)))\n      (then (call $set_revert (i32.const {tp}) (i32.const {tl}))))\n    (local.get {p})"
                                );
                                return Ok(Type::Tag40);
                            }
                            Type::Bytes => {
                                self.uses_verify_tag40 = true;
                                let b = self.alloc_extra_local("t40b", "i32");
                                let o = self.alloc_extra_local("t40o", "i32");
                                let _ = writeln!(
                                    out,
                                    "    (local.set {b})\n    (local.set {o} (call $b40_zero))\n    (if (i32.ne (i32.load (local.get {b})) (i32.const 40))\n      (then (call $set_revert (i32.const {tp}) (i32.const {tl})))\n      (else\n        (call $memcpy (local.get {o}) (i32.add (local.get {b}) (i32.const 4)) (i32.const 40))\n        (if (i32.eqz (call $host_verify_tag40 (local.get {o}) (i32.const 0) (i32.const 0)))\n          (then (call $set_revert (i32.const {tp}) (i32.const {tl}))))))\n    (local.get {o})"
                                );
                                return Ok(Type::Tag40);
                            }
                            other => bail!("cannot convert {:?} via `{callee}()` (pass `tag40(0)`, `bytes40`, or 40-byte `bytes`; to derive from a 32B address/raw tag use `tag40.forSelf(...)`)", other),
                        }
                    }
                    "bytes40" => {
                        if args.len() != 1 {
                            bail!("bytes40() expects exactly 1 argument, got {}", args.len());
                        }
                        self.uses_b40 = true;
                        if matches!(&args[0], Expr::IntLit(s) if s == "0" || s == "0x0" || s == "0x00") {
                            out.push_str("    (call $b40_zero)\n");
                            return Ok(Type::Bytes40);
                        }
                        let ety = self.emit_expr(out, &args[0], locals, None)?;
                        match ety {
                            Type::Tag40 | Type::Bytes40 => return Ok(Type::Bytes40),
                            Type::Bytes => {
                                let (ep, el) = self.intern_str("bytes40: length must be 40");
                                let b = self.alloc_extra_local("b40b", "i32");
                                let o = self.alloc_extra_local("b40o", "i32");
                                let _ = writeln!(
                                    out,
                                    "    (local.set {b})\n    (local.set {o} (call $b40_zero))\n    (if (i32.ne (i32.load (local.get {b})) (i32.const 40))\n      (then (call $set_revert (i32.const {ep}) (i32.const {el})))\n      (else (call $memcpy (local.get {o}) (i32.add (local.get {b}) (i32.const 4)) (i32.const 40))))\n    (local.get {o})"
                                );
                                return Ok(Type::Bytes40);
                            }
                            other => bail!("cannot cast {:?} to `bytes40`", other),
                        }
                    }
                    "tag40.forSelf" => {
                        if args.len() != 1 {
                            bail!("tag40.forSelf(raw32OrAddress) expects 1 argument");
                        }
                        self.check_can_read_state("tag40.forSelf")?;
                        self.uses_derive_tag40 = true;
                        self.uses_b40 = true;
                        let ety = self.emit_expr(out, &args[0], locals, Some(&Type::Bytes32))?;
                        if !ety.is_bytes32_like() {
                            bail!("tag40.forSelf() requires a 32-byte address or bytes32, found {:?}", ety);
                        }
                        out.push_str("    (call $host_derive_tag40_self)\n");
                        return Ok(Type::Tag40);
                    }
                    "tag40.forContract" => {
                        if args.len() != 2 {
                            bail!("tag40.forContract(raw32OrAddress, targetContract) expects 2 arguments");
                        }
                        self.check_can_read_state("tag40.forContract")?;
                        self.uses_derive_tag40 = true;
                        self.uses_b40 = true;
                        let rty = self.emit_expr(out, &args[0], locals, Some(&Type::Bytes32))?;
                        if !rty.is_bytes32_like() {
                            bail!("tag40.forContract() first argument must be 32-byte address/bytes32, found {:?}", rty);
                        }
                        let tty = self.emit_expr(out, &args[1], locals, Some(&Type::Address))?;
                        if !tty.is_bytes32_like() {
                            bail!("tag40.forContract() target contract must be address/bytes32, found {:?}", tty);
                        }
                        out.push_str("    (i32.const 32)\n    (call $host_derive_tag40)\n");
                        return Ok(Type::Bytes40);
                    }
                    "tag40.verify" => {
                        if args.len() != 1 {
                            bail!("tag40.verify(tag) expects 1 argument");
                        }
                        self.check_can_read_state("tag40.verify")?;
                        self.uses_verify_tag40 = true;
                        let ety = self.emit_expr(out, &args[0], locals, None)?;
                        match ety {
                            Type::Tag40 | Type::Bytes40 => {
                                out.push_str("    (i32.const 0)\n    (i32.const 0)\n    (call $host_verify_tag40)\n    (i64.extend_i32_u)\n");
                                return Ok(Type::Bool);
                            }
                            Type::Bytes => {
                                let b = self.alloc_extra_local("tvb", "i32");
                                let _ = writeln!(
                                    out,
                                    "    (local.set {b})\n    (if (result i64) (i32.ne (i32.load (local.get {b})) (i32.const 40))\n      (then (i64.const 0))\n      (else (i64.extend_i32_u (call $host_verify_tag40 (i32.add (local.get {b}) (i32.const 4)) (i32.const 0) (i32.const 0)))))"
                                );
                                return Ok(Type::Bool);
                            }
                            other => bail!("tag40.verify() expects tag40, bytes40, or bytes, found {:?}", other),
                        }
                    }
                    "tag40.verifyFor" => {
                        if args.len() != 2 {
                            bail!("tag40.verifyFor(tag, targetContract) expects 2 arguments");
                        }
                        self.check_can_read_state("tag40.verifyFor")?;
                        self.uses_verify_tag40 = true;
                        let ety = self.emit_expr(out, &args[0], locals, None)?;
                        let tag_loc = self.alloc_extra_local("tvf_t", "i32");
                        let _ = writeln!(out, "    (local.set {tag_loc})");
                        let tty = self.emit_expr(out, &args[1], locals, Some(&Type::Address))?;
                        if !tty.is_bytes32_like() {
                            bail!("tag40.verifyFor() target contract must be address/bytes32, found {:?}", tty);
                        }
                        let tgt_loc = self.alloc_extra_local("tvf_c", "i32");
                        let _ = writeln!(out, "    (local.set {tgt_loc})");
                        match ety {
                            Type::Tag40 | Type::Bytes40 => {
                                let _ = writeln!(
                                    out,
                                    "    (i64.extend_i32_u (call $host_verify_tag40 (local.get {tag_loc}) (local.get {tgt_loc}) (i32.const 32)))"
                                );
                                return Ok(Type::Bool);
                            }
                            Type::Bytes => {
                                let _ = writeln!(
                                    out,
                                    "    (if (result i64) (i32.ne (i32.load (local.get {tag_loc})) (i32.const 40))\n      (then (i64.const 0))\n      (else (i64.extend_i32_u (call $host_verify_tag40 (i32.add (local.get {tag_loc}) (i32.const 4)) (local.get {tgt_loc}) (i32.const 32)))))"
                                );
                                return Ok(Type::Bool);
                            }
                            other => bail!("tag40.verifyFor() expects tag40, bytes40, or bytes, found {:?}", other),
                        }
                    }
                    // [FORC-C03] & `FORLICA-001`: Big-endian 32-byte casts + strict arity check
                    "tag32" | "address" | "bytes32" | "timer" => {
                        if args.len() != 1 {
                            bail!("{callee}() expects exactly 1 argument, got {}", args.len());
                        }
                        let ret_ty = match callee.as_str() {
                            "bytes32" => Type::Bytes32,
                            "timer" => Type::Timer,
                            "address" => Type::Address,
                            _ => Type::Tag32,
                        };
                        if callee == "address"
                            && matches!(&args[0], Expr::Ident(id) if id == "this")
                        {
                            self.check_can_read_state("address(this)")?;
                            out.push_str("    (call $get_contract_address)\n");
                            return Ok(Type::Address);
                        }
                        if let Expr::IntLit(s) = &args[0] {
                            let limbs = parse_u256_limbs(s)?;
                            let be = u256_limbs_to_be_bytes(limbs);
                            let (p, _) = self.intern_bytes(&be);
                            let _ = writeln!(out, "    (i32.const {p})");
                            return Ok(ret_ty);
                        }
                        let ety = self.emit_expr(out, &args[0], locals, None)?;
                        if matches!(ety, Type::FixedBytes(_) | Type::Bytes4) {
                            self.emit_coerce(out, &ety, &Type::Bytes32)?;
                            return Ok(ret_ty);
                        }
                        match ety {
                            Type::Tag40 | Type::Bytes40 => {
                                // Extract raw 32-byte prefix from 40-byte tag
                                let src = self.alloc_extra_local("t40r", "i32");
                                let dst = self.alloc_extra_local("b32d", "i32");
                                let _ = writeln!(
                                    out,
                                    "    (local.set {src})\n    (local.set {dst} (call $b32_zero))\n    (call $memcpy (local.get {dst}) (local.get {src}) (i32.const 32))\n    (local.get {dst})"
                                );
                            }
                            Type::Address | Type::Tag32 | Type::Bytes32 | Type::Timer | Type::ContractRef(_) => {
                                // Already big-endian 32-byte heap pointer -> pass through
                            }
                            Type::Uint(72..=256) => {
                                // LE 256-bit unsigned integer -> big-endian 32-byte value
                                out.push_str("    (call $b32_rev)\n");
                            }
                            Type::Int(72..=256) => {
                                // `FORLICA-006`: Reject negative signed wide int -> `bytes32`/`tag32`/`timer`.
                                out.push_str("    (call $b32_nonneg_check)\n    (call $b32_rev)\n");
                            }
                            Type::Bool | Type::Uint(8..=64) => {
                                out.push_str("    (call $u256_from_u64)\n    (call $b32_rev)\n");
                            }
                            Type::Int(8..=64) => {
                                // `FORLICA-006`: Reject negative signed scalar int -> `bytes32`/`tag32`/`timer`.
                                out.push_str("    (i64.const -1)\n    (call $i64_to_u_check)\n    (call $u256_from_u64)\n    (call $b32_rev)\n");
                            }
                            other => {
                                bail!("cannot cast {:?} to {}", other, callee);
                            }
                        }
                        return Ok(ret_ty);
                    }
                    "bytes4" | "bool" => {
                        if args.len() != 1 {
                            bail!("{callee}() expects exactly 1 argument, got {}", args.len());
                        }
                        let target = if callee == "bytes4" {
                            Type::Bytes4
                        } else {
                            Type::Bool
                        };
                        let ety = self.emit_expr(out, &args[0], locals, Some(&target))?;
                        self.emit_coerce(out, &ety, &target)?;
                        return Ok(target);
                    }
                    "allocUint256Array" => {
                        if args.len() != 1 {
                            bail!("allocUint256Array expects 1 uint64 length argument");
                        }
                        let lty = self.emit_expr(out, &args[0], locals, Some(&Type::Uint(64)))?;
                        self.emit_coerce(out, &lty, &Type::Uint(64))?;
                        let cnt_loc = self.alloc_extra_local("acnt", "i64");
                        let buf_loc = self.alloc_extra_local("abuf", "i32");
                        let (lim_p, lim_l) = self.intern_str("array allocation exceeds limit");
                        let _ = writeln!(
                            out,
                            "    (local.set {cnt_loc})\n    (if (i64.gt_u (local.get {cnt_loc}) (i64.const 1024))\n      (then\n        (call $set_revert (i32.const {lim_p}) (i32.const {lim_l}))\n        (local.set {buf_loc} (call $alloc (i32.const 4)))\n        (i32.store (local.get {buf_loc}) (i32.const 0))\n      )\n      (else\n        (local.set $tmp_i32 (i32.mul (i32.wrap_i64 (local.get {cnt_loc})) (i32.const 32)))\n        (local.set {buf_loc} (call $alloc (i32.add (i32.const 4) (local.get $tmp_i32))))\n        (i32.store (local.get {buf_loc}) (local.get $tmp_i32))\n      )\n    )\n    (local.get {buf_loc})"
                        );
                        return Ok(Type::Array(Box::new(Type::Uint(256))));
                    }
                    "gasleft" => {
                        if !args.is_empty() {
                            bail!("gasleft() expects 0 arguments, got {}", args.len());
                        }
                        self.check_can_read_state("gasleft()")?;
                        out.push_str("    (call $ctx_gas_remaining)\n");
                        return Ok(Type::Uint(64));
                    }
                    "sha3_pair" => {
                        if args.len() != 2 {
                            bail!("sha3_pair expects 2 32-byte arguments");
                        }
                        let t0 = self.emit_expr(out, &args[0], locals, Some(&Type::Bytes32))?;
                        self.emit_coerce(out, &t0, &Type::Bytes32)?;
                        let t1 = self.emit_expr(out, &args[1], locals, Some(&Type::Bytes32))?;
                        self.emit_coerce(out, &t1, &Type::Bytes32)?;
                        out.push_str("    (call $hash_sha3_pair)\n");
                        return Ok(Type::Bytes32);
                    }
                    "sha3" | "sha3_256" => {
                        if args.len() != 1 {
                            bail!("sha3 expects 1 argument");
                        }
                        let ety = self.emit_expr(out, &args[0], locals, None)?;
                        ensure_hashable_type(&ety, callee)?;
                        if ety.is_dynamic() {
                            out.push_str("    (local.set $tmp_i32)\n    (call $hash_sha3 (i32.add (local.get $tmp_i32) (i32.const 4)) (i32.load (local.get $tmp_i32)))\n");
                        } else if ety.is_scalar_int() {
                            out.push_str("    (local.set $tmp_i64)\n    (local.set $tmp_i32 (call $alloc (i32.const 8)))\n    (i64.store (local.get $tmp_i32) (local.get $tmp_i64))\n    (call $hash_sha3 (local.get $tmp_i32) (i32.const 8))\n");
                        } else if ety.is_bytes40_like() {
                            out.push_str("    (local.set $tmp_i32)\n    (call $hash_sha3 (local.get $tmp_i32) (i32.const 40))\n");
                        } else {
                            out.push_str("    (local.set $tmp_i32)\n    (call $hash_sha3 (local.get $tmp_i32) (i32.const 32))\n");
                        }
                        return Ok(Type::Bytes32);
                    }
                    // Exact Ethereum Keccak-256 (`0x01` domain separator, pure integer-only Wasm)
                    "keccak256" => {
                        if args.len() != 1 {
                            bail!("keccak256 expects 1 argument");
                        }
                        self.uses_keccak256 = true;
                        let ety = self.emit_expr(out, &args[0], locals, None)?;
                        ensure_hashable_type(&ety, "keccak256")?;
                        if ety.is_dynamic() {
                            out.push_str("    (local.set $tmp_i32)\n    (call $hash_keccak256 (i32.add (local.get $tmp_i32) (i32.const 4)) (i32.load (local.get $tmp_i32)))\n");
                        } else if ety.is_scalar_int() {
                            out.push_str("    (local.set $tmp_i64)\n    (local.set $tmp_i32 (call $alloc (i32.const 8)))\n    (i64.store (local.get $tmp_i32) (local.get $tmp_i64))\n    (call $hash_keccak256 (local.get $tmp_i32) (i32.const 8))\n");
                        } else if ety.is_bytes40_like() {
                            out.push_str("    (local.set $tmp_i32)\n    (call $hash_keccak256 (local.get $tmp_i32) (i32.const 40))\n");
                        } else {
                            out.push_str("    (local.set $tmp_i32)\n    (call $hash_keccak256 (local.get $tmp_i32) (i32.const 32))\n");
                        }
                        return Ok(Type::Bytes32);
                    }
                    // FIP-114 Level 1: Native KoalaBear width-16 Poseidon2 algebraic hash
                    "poseidon2" | "crypto.poseidon2" => {
                        if args.len() != 1 {
                            bail!("poseidon2 expects 1 argument");
                        }
                        self.uses_poseidon2_hash = true;
                        let ety = self.emit_expr(out, &args[0], locals, None)?;
                        ensure_hashable_type(&ety, callee)?;
                        if ety.is_dynamic() {
                            out.push_str("    (local.set $tmp_i32)\n    (call $hash_poseidon2 (i32.add (local.get $tmp_i32) (i32.const 4)) (i32.load (local.get $tmp_i32)))\n");
                        } else if ety.is_scalar_int() {
                            out.push_str("    (local.set $tmp_i64)\n    (local.set $tmp_i32 (call $alloc (i32.const 8)))\n    (i64.store (local.get $tmp_i32) (local.get $tmp_i64))\n    (call $hash_poseidon2 (local.get $tmp_i32) (i32.const 8))\n");
                        } else if ety.is_bytes40_like() {
                            out.push_str("    (local.set $tmp_i32)\n    (call $hash_poseidon2 (local.get $tmp_i32) (i32.const 40))\n");
                        } else {
                            out.push_str("    (local.set $tmp_i32)\n    (call $hash_poseidon2 (local.get $tmp_i32) (i32.const 32))\n");
                        }
                        return Ok(Type::Bytes32);
                    }
                    // FIP-114 Level 1: Strict KoalaBear width-16 Poseidon2 2-to-1 Merkle compression
                    "poseidon2Compress" | "crypto.poseidon2Compress" => {
                        if args.len() != 2 {
                            bail!("poseidon2Compress expects 2 32-byte arguments");
                        }
                        self.uses_poseidon2_compress = true;
                        let t0 = self.emit_expr(out, &args[0], locals, Some(&Type::Bytes32))?;
                        self.emit_coerce(out, &t0, &Type::Bytes32)?;
                        let t1 = self.emit_expr(out, &args[1], locals, Some(&Type::Bytes32))?;
                        self.emit_coerce(out, &t1, &Type::Bytes32)?;
                        out.push_str("    (call $hash_poseidon2_compress)\n");
                        return Ok(Type::Bytes32);
                    }
                    // FIP-114 Level 1: Host-metered Plonky3 STARK verification (`zk.verify`)
                    "zkVerify" | "zk.verify" => {
                        if args.len() != 3 {
                            bail!("zk.verify expects 3 arguments: (verifierId, proof, publicInputs)");
                        }
                        self.uses_verify_stark = true;
                        let t0 = self.emit_expr(out, &args[0], locals, Some(&Type::Bytes32))?;
                        self.emit_coerce(out, &t0, &Type::Bytes32)?;
                        let t1 = self.emit_expr(out, &args[1], locals, Some(&Type::Bytes))?;
                        self.emit_coerce(out, &t1, &Type::Bytes)?;
                        let t2 = self.emit_expr(out, &args[2], locals, Some(&Type::Bytes))?;
                        self.emit_coerce(out, &t2, &Type::Bytes)?;
                        out.push_str("    (call $host_verify_stark)\n");
                        return Ok(Type::Bool);
                    }
                    // FIP-114 Level 1: Deterministic shielded payout note emission
                    "emitShieldedOutput" | "shielded.emitNote" => {
                        self.check_can_write_state("shielded.emitNote")?;
                        if args.len() != 4 {
                            bail!("shielded.emitNote expects 4 arguments: (recipientEk, spendPk, value, memo)");
                        }
                        self.uses_emit_shielded = true;
                        let t0 = self.emit_expr(out, &args[0], locals, Some(&Type::Bytes))?;
                        self.emit_coerce(out, &t0, &Type::Bytes)?;
                        let t1 = self.emit_expr(out, &args[1], locals, Some(&Type::Bytes32))?;
                        self.emit_coerce(out, &t1, &Type::Bytes32)?;
                        let vty = self.emit_expr(out, &args[2], locals, Some(&Type::Uint(128)))?;
                        self.emit_coerce(out, &vty, &Type::Uint(128))?;
                        let t3 = self.emit_expr(out, &args[3], locals, Some(&Type::Bytes))?;
                        self.emit_coerce(out, &t3, &Type::Bytes)?;
                        out.push_str("    (call $host_emit_shielded)\n");
                        return Ok(Type::Bytes32);
                    }
                    // FIP-1967: Deterministic bounded-depth delegate execution
                    "delegatecall" | "proxy.delegatecall" => {
                        self.check_can_write_state("delegatecall")?;
                        if args.len() != 2 {
                            bail!("delegatecall expects 2 arguments: (implAddr, payload)");
                        }
                        self.uses_delegate_call = true;
                        let t0 = self.emit_expr(out, &args[0], locals, Some(&Type::Bytes32))?;
                        self.emit_coerce(out, &t0, &Type::Bytes32)?;
                        let t1 = self.emit_expr(out, &args[1], locals, Some(&Type::Bytes))?;
                        self.emit_coerce(out, &t1, &Type::Bytes)?;
                        out.push_str("    (call $host_delegate_call)\n");
                        return Ok(Type::Bytes);
                    }
                    // FIP-1967: Direct 32-byte storage slot load (`sload`) and store (`sstore`)
                    "sload" => {
                        self.check_can_read_state("sload")?;
                        if args.len() != 1 {
                            bail!("sload expects 1 32-byte slot key argument");
                        }
                        let t0 = self.emit_expr(out, &args[0], locals, Some(&Type::Bytes32))?;
                        self.emit_coerce(out, &t0, &Type::Bytes32)?;
                        if self.slots {
                            out.push_str("    (call $get_word)\n");
                        } else {
                            out.push_str("    (i32.const 32)\n    (call $kv_load_b32)\n");
                        }
                        return Ok(Type::Bytes32);
                    }
                    "sstore" => {
                        self.check_can_write_state("sstore")?;
                        if args.len() != 2 {
                            bail!("sstore expects 2 32-byte arguments: (slot, value)");
                        }
                        let t0 = self.emit_expr(out, &args[0], locals, Some(&Type::Bytes32))?;
                        self.emit_coerce(out, &t0, &Type::Bytes32)?;
                        let t1 = self.emit_expr(out, &args[1], locals, Some(&Type::Bytes32))?;
                        self.emit_coerce(out, &t1, &Type::Bytes32)?;
                        let v_loc = self.alloc_extra_local("ssv", "i32");
                        let k_loc = self.alloc_extra_local("ssk", "i32");
                        let _ = writeln!(out, "    (local.set {v_loc})\n    (local.set {k_loc})");
                        let cond = self.early_exit_cond();
                        let _ = writeln!(out, "    (if (i32.eqz {cond}) (then");
                        let _ = writeln!(out, "      (local.get {k_loc})\n      (local.get {v_loc})");
                        if self.slots {
                            out.push_str("      (call $put_word)\n");
                        } else {
                            out.push_str("      (call $kv_store_b32)\n");
                        }
                        out.push_str("    ))\n");
                        return Ok(Type::Void);
                    }
                    // Solidity string <-> bytes casts & concat
                    "bytes" => {
                        if args.len() != 1 {
                            bail!("bytes() cast expects 1 argument");
                        }
                        let ety = self.emit_expr(out, &args[0], locals, Some(&Type::Bytes))?;
                        if matches!(ety, Type::Bytes | Type::String) {
                            return Ok(Type::Bytes);
                        }
                        bail!("cannot cast {:?} to bytes", ety);
                    }
                    "string" => {
                        if args.len() != 1 {
                            bail!("string() cast expects 1 argument");
                        }
                        let ety = self.emit_expr(out, &args[0], locals, Some(&Type::String))?;
                        if matches!(ety, Type::Bytes | Type::String) {
                            return Ok(Type::String);
                        }
                        bail!("cannot cast {:?} to string", ety);
                    }
                    "bytes.concat" | "string.concat" => {
                        let ret_ty = if callee == "string.concat" {
                            Type::String
                        } else {
                            Type::Bytes
                        };
                        let buf = self.alloc_extra_local("cat", "i32");
                        let _ = writeln!(out, "    (local.set {buf} (call $str_from_raw (i32.const 0) (i32.const 0)))");
                        for a in args {
                            let aty = self.emit_expr(out, a, locals, None)?;
                            self.emit_append_packed_bytes(out, &buf, &aty)?;
                        }
                        let _ = writeln!(out, "    (local.get {buf})");
                        return Ok(ret_ty);
                    }
                    // Solidity ABI encoding & decoding (`abi.encode*` / `abi.decode`)
                    "abi.encode" => {
                        let buf = self.alloc_extra_local("abie", "i32");
                        let _ = writeln!(out, "    (local.set {buf} (call $str_from_raw (i32.const 0) (i32.const 0)))");
                        for a in args {
                            let aty = self.emit_expr(out, a, locals, Some(&Type::Uint(256)))?;
                            self.emit_fip4_append_val(out, &buf, &aty)?;
                        }
                        let _ = writeln!(out, "    (local.get {buf})");
                        return Ok(Type::Bytes);
                    }
                    "abi.encodePacked" => {
                        let buf = self.alloc_extra_local("abip", "i32");
                        let _ = writeln!(out, "    (local.set {buf} (call $str_from_raw (i32.const 0) (i32.const 0)))");
                        for a in args {
                            let aty = self.emit_expr(out, a, locals, Some(&Type::Uint(256)))?;
                            self.emit_append_packed_bytes(out, &buf, &aty)?;
                        }
                        let _ = writeln!(out, "    (local.get {buf})");
                        return Ok(Type::Bytes);
                    }
                    "abi.encodeWithSelector" => {
                        if args.is_empty() {
                            bail!("abi.encodeWithSelector requires at least 1 bytes4 selector argument");
                        }
                        let buf = self.alloc_extra_local("abis", "i32");
                        let sty = self.emit_expr(out, &args[0], locals, Some(&Type::Bytes4))?;
                        self.emit_coerce(out, &sty, &Type::Bytes4)?;
                        let sel_loc = self.alloc_extra_local("sel4", "i64");
                        let _ = writeln!(out, "    (local.set {sel_loc})");
                        let _ = writeln!(out, "    (local.set {buf} (call $str_from_raw (i32.const 0) (i32.const 0)))");
                        let _ = writeln!(out, "    (local.get {sel_loc})");
                        self.emit_fip4_append_val(out, &buf, &Type::Bytes4)?;
                        for a in &args[1..] {
                            let aty = self.emit_expr(out, a, locals, Some(&Type::Uint(256)))?;
                            self.emit_fip4_append_val(out, &buf, &aty)?;
                        }
                        let _ = writeln!(out, "    (local.get {buf})");
                        return Ok(Type::Bytes);
                    }
                    "abi.encodeWithSignature" => {
                        if args.is_empty() {
                            bail!("abi.encodeWithSignature requires a string signature argument");
                        }
                        let Expr::StrLit(sig_str) = &args[0] else {
                            bail!("abi.encodeWithSignature first argument must be a string literal");
                        };
                        let param_tys = parse_abi_sig_param_types(sig_str)?;
                        if param_tys.len() != args.len() - 1 {
                            bail!(
                                "abi.encodeWithSignature(\"{sig_str}\") expects {} argument(s), got {}",
                                param_tys.len(),
                                args.len() - 1
                            );
                        }
                        let sel = fip4_selector(sig_str);
                        let (sp, sl) = self.intern_bytes(&sel);
                        let buf = self.alloc_extra_local("abisig", "i32");
                        let _ = writeln!(out, "    (local.set {buf} (call $str_from_raw (i32.const {sp}) (i32.const {sl})))");
                        for (a, pty) in args[1..].iter().zip(param_tys.iter()) {
                            let aty = self.emit_expr(out, a, locals, Some(pty))?;
                            self.emit_coerce(out, &aty, pty)?;
                            self.emit_fip4_append_val(out, &buf, pty)?;
                        }
                        let _ = writeln!(out, "    (local.get {buf})");
                        return Ok(Type::Bytes);
                    }
                    "abi.encodeCall" => {
                        if args.len() != 2 {
                            bail!("abi.encodeCall expects 2 arguments: (Interface.method, (args...))");
                        }
                        let Expr::Member { object: iface_obj, field: mname } = &args[0] else {
                            bail!("abi.encodeCall first arg must be Interface.method");
                        };
                        let Expr::Ident(iname) = iface_obj.as_ref() else {
                            bail!("abi.encodeCall first arg must be Interface.method");
                        };
                        let _ = self.unit.interfaces.iter().any(|i| i.name == *iname);
                        let sig = self
                            .resolve_external_method_sig(iname, mname)
                            .ok_or_else(|| anyhow!("unknown method `{iname}.{mname}` in abi.encodeCall"))?;
                        let call_args: Vec<Expr> = match &args[1] {
                            Expr::Tuple(ts) => ts.clone(),
                            other => vec![other.clone()],
                        };
                        let pub_params = public_abi_params(&sig);
                        if call_args.len() != pub_params.len() {
                            bail!(
                                "abi.encodeCall({iname}.{mname}) expects {} argument(s), got {}",
                                pub_params.len(),
                                call_args.len()
                            );
                        }
                        let ptys: Vec<Type> = pub_params.iter().map(|p| p.ty.clone()).collect();
                        let sel = fip4_selector(&canonical_signature(&sig.name, &ptys));
                        let (sp, sl) = self.intern_bytes(&sel);
                        let buf = self.alloc_extra_local("abicall", "i32");
                        let _ = writeln!(out, "    (local.set {buf} (call $str_from_raw (i32.const {sp}) (i32.const {sl})))");
                        for (i, (a, p)) in call_args.iter().zip(pub_params.iter()).enumerate() {
                            let aty = self.emit_expr(out, a, locals, Some(&p.ty))?;
                            self.emit_coerce(out, &aty, &p.ty)?;
                            // `FORLICA-005`: Only `shielded` signatures encode their trailing `bytes`
                            // proof parameter with a 4-byte `u32` LE length prefix (with ANY param name).
                            // Non-shielded interfaces/functions ALWAYS encode `bytes` with `u16` LE!
                            if sig.is_shielded && i + 1 == pub_params.len() && p.ty == Type::Bytes {
                                self.emit_fip4_append_l2_proof(out, &buf)?;
                            } else {
                                self.emit_fip4_append_val(out, &buf, &p.ty)?;
                            }
                        }
                        let _ = writeln!(out, "    (local.get {buf})");
                        return Ok(Type::Bytes);
                    }
                    "abi.decode" => {
                        if args.len() != 2 {
                            bail!("abi.decode expects 2 arguments: (bytes data, (T1, T2, ...))");
                        }
                        let dty = self.emit_expr(out, &args[0], locals, Some(&Type::Bytes))?;
                        self.emit_coerce(out, &dty, &Type::Bytes)?;
                        let buf_loc = self.alloc_extra_local("dec_buf", "i32");
                        let cur_loc = self.alloc_extra_local("dec_cur", "i32");
                        let end_loc = self.alloc_extra_local("dec_end", "i32");
                        let _ = writeln!(
                            out,
                            "    (local.set {buf_loc})\n    (local.set {cur_loc} (i32.add (local.get {buf_loc}) (i32.const 4)))\n    (local.set {end_loc} (i32.add (local.get {cur_loc}) (i32.load (local.get {buf_loc}))))"
                        );
                        let dec_types = parse_abi_decode_type_expr(&args[1])?;
                        let (trail_p, trail_l) = self.intern_str("trailing ABI decode bytes");
                        if dec_types.len() == 1 {
                            self.emit_decode_fip4_from_cursor(out, &cur_loc, &end_loc, &dec_types[0])?;
                            // `[MED-2]` Reject trailing garbage bytes (matching `execute` calldata decoding).
                            let _ = writeln!(
                                out,
                                "    (if (i32.ne (local.get {cur_loc}) (local.get {end_loc})) (then (call $set_revert (i32.const {trail_p}) (i32.const {trail_l}))))"
                            );
                            return Ok(dec_types.into_iter().next().unwrap());
                        }
                        let tup_loc = self.alloc_extra_local("dec_tup", "i32");
                        let _ = writeln!(out, "    (local.set {tup_loc} (call $alloc (i32.const {})))", dec_types.len() * 8);
                        for (i, dt) in dec_types.iter().enumerate() {
                            let off = i * 8;
                            self.emit_decode_fip4_from_cursor(out, &cur_loc, &end_loc, dt)?;
                            if val_rep(dt) == ValRep::I64 {
                                let vloc = self.alloc_extra_local("dv64", "i64");
                                let _ = writeln!(out, "    (local.set {vloc})\n    (i64.store offset={off} (local.get {tup_loc}) (local.get {vloc}))");
                            } else {
                                let vloc = self.alloc_extra_local("dv32", "i32");
                                let _ = writeln!(out, "    (local.set {vloc})\n    (i32.store offset={off} (local.get {tup_loc}) (local.get {vloc}))");
                            }
                        }
                        let _ = writeln!(
                            out,
                            "    (if (i32.ne (local.get {cur_loc}) (local.get {end_loc})) (then (call $set_revert (i32.const {trail_p}) (i32.const {trail_l}))))"
                        );
                        let _ = writeln!(out, "    (local.get {tup_loc})");
                        return Ok(Type::Tuple(dec_types));
                    }
                    // Protocol V13: Low-level cross-contract `callContract` & `staticCall`
                    "callContract" => {
                        self.check_can_write_state("callContract")?;
                        if args.len() != 3 {
                            bail!("callContract expects 3 arguments: (target, payload, value)");
                        }
                        self.uses_call_contract = true;
                        let t0 = self.emit_expr(out, &args[0], locals, Some(&Type::Address))?;
                        self.emit_coerce(out, &t0, &Type::Address)?;
                        let t1 = self.emit_expr(out, &args[1], locals, Some(&Type::Bytes))?;
                        self.emit_coerce(out, &t1, &Type::Bytes)?;
                        let t2 = self.emit_expr(out, &args[2], locals, Some(&Type::Uint(128)))?;
                        self.emit_coerce(out, &t2, &Type::Uint(128))?;
                        out.push_str("    (i32.const 0)\n    (call $host_call_contract)\n");
                        return Ok(Type::Bytes);
                    }
                    "staticCall" => {
                        self.check_can_read_state("staticCall")?;
                        if args.len() != 2 {
                            bail!("staticCall expects 2 arguments: (target, payload)");
                        }
                        self.uses_static_call = true;
                        let t0 = self.emit_expr(out, &args[0], locals, Some(&Type::Address))?;
                        self.emit_coerce(out, &t0, &Type::Address)?;
                        let t1 = self.emit_expr(out, &args[1], locals, Some(&Type::Bytes))?;
                        self.emit_coerce(out, &t1, &Type::Bytes)?;
                        out.push_str("    (i32.const 0)\n    (call $host_static_call)\n");
                        return Ok(Type::Bytes);
                    }
                    // Protocol V12: `cloneContract(src, salt, initPayload)` & `initCloned(cloned, initPayload)`
                    "cloneContract" => {
                        self.check_can_write_state("cloneContract")?;
                        if args.len() != 3 {
                            bail!("cloneContract expects 3 arguments: (sourceAddr, salt, initPayload)");
                        }
                        self.uses_clone_contract = true;
                        let t0 = self.emit_expr(out, &args[0], locals, Some(&Type::Address))?;
                        self.emit_coerce(out, &t0, &Type::Address)?;
                        let t1 = self.emit_expr(out, &args[1], locals, Some(&Type::Bytes32))?;
                        self.emit_coerce(out, &t1, &Type::Bytes32)?;
                        let t2 = self.emit_expr(out, &args[2], locals, Some(&Type::Bytes))?;
                        self.emit_coerce(out, &t2, &Type::Bytes)?;
                        out.push_str("    (call $host_clone_contract)\n");
                        return Ok(Type::Address);
                    }
                    "initCloned" => {
                        self.check_can_write_state("initCloned")?;
                        if args.len() != 2 {
                            bail!("initCloned expects 2 arguments: (clonedAddr, initPayload)");
                        }
                        self.uses_init_cloned = true;
                        let t0 = self.emit_expr(out, &args[0], locals, Some(&Type::Address))?;
                        self.emit_coerce(out, &t0, &Type::Address)?;
                        let t1 = self.emit_expr(out, &args[1], locals, Some(&Type::Bytes))?;
                        self.emit_coerce(out, &t1, &Type::Bytes)?;
                        out.push_str("    (call $host_init_cloned)\n");
                        return Ok(Type::Bytes);
                    }
                    // PQ Crypto host builtins (`crypto.sha3`, `crypto.blake3`, `crypto.verifyMlDsa*`, `crypto.verifySlhDsa`)
                    "crypto.sha3" => {
                        if args.len() != 1 {
                            bail!("crypto.sha3 expects 1 argument");
                        }
                        let ety = self.emit_expr(out, &args[0], locals, None)?;
                        ensure_hashable_type(&ety, "crypto.sha3")?;
                        if ety.is_dynamic() {
                            out.push_str("    (local.set $tmp_i32)\n    (call $hash_sha3 (i32.add (local.get $tmp_i32) (i32.const 4)) (i32.load (local.get $tmp_i32)))\n");
                        } else if ety.is_scalar_int() {
                            out.push_str("    (local.set $tmp_i64)\n    (local.set $tmp_i32 (call $alloc (i32.const 8)))\n    (i64.store (local.get $tmp_i32) (local.get $tmp_i64))\n    (call $hash_sha3 (local.get $tmp_i32) (i32.const 8))\n");
                        } else if ety.is_bytes40_like() {
                            out.push_str("    (local.set $tmp_i32)\n    (call $hash_sha3 (local.get $tmp_i32) (i32.const 40))\n");
                        } else {
                            out.push_str("    (local.set $tmp_i32)\n    (call $hash_sha3 (local.get $tmp_i32) (i32.const 32))\n");
                        }
                        return Ok(Type::Bytes32);
                    }
                    "crypto.blake3" | "blake3" => {
                        if args.len() != 1 {
                            bail!("crypto.blake3 expects 1 argument");
                        }
                        self.uses_blake3 = true;
                        let ety = self.emit_expr(out, &args[0], locals, None)?;
                        ensure_hashable_type(&ety, callee)?;
                        if ety.is_dynamic() {
                            out.push_str("    (local.set $tmp_i32)\n    (call $hash_blake3 (i32.add (local.get $tmp_i32) (i32.const 4)) (i32.load (local.get $tmp_i32)))\n");
                        } else if ety.is_scalar_int() {
                            out.push_str("    (local.set $tmp_i64)\n    (local.set $tmp_i32 (call $alloc (i32.const 8)))\n    (i64.store (local.get $tmp_i32) (local.get $tmp_i64))\n    (call $hash_blake3 (local.get $tmp_i32) (i32.const 8))\n");
                        } else if ety.is_bytes40_like() {
                            out.push_str("    (local.set $tmp_i32)\n    (call $hash_blake3 (local.get $tmp_i32) (i32.const 40))\n");
                        } else {
                            out.push_str("    (local.set $tmp_i32)\n    (call $hash_blake3 (local.get $tmp_i32) (i32.const 32))\n");
                        }
                        return Ok(Type::Bytes32);
                    }
                    "crypto.verifyMlDsa65" | "crypto.verifyMlDsa87" | "crypto.verifySlhDsa" => {
                        if args.len() != 3 {
                            bail!("{callee} expects 3 arguments: (pk, msg, sig)");
                        }
                        let t0 = self.emit_expr(out, &args[0], locals, Some(&Type::Bytes))?;
                        self.emit_coerce(out, &t0, &Type::Bytes)?;
                        let t1 = self.emit_expr(out, &args[1], locals, Some(&Type::Bytes))?;
                        self.emit_coerce(out, &t1, &Type::Bytes)?;
                        let t2 = self.emit_expr(out, &args[2], locals, Some(&Type::Bytes))?;
                        self.emit_coerce(out, &t2, &Type::Bytes)?;
                        match callee.as_str() {
                            "crypto.verifyMlDsa65" => {
                                self.uses_mldsa65 = true;
                                out.push_str("    (call $host_verify_mldsa65)\n");
                            }
                            "crypto.verifyMlDsa87" => {
                                self.uses_mldsa87 = true;
                                out.push_str("    (call $host_verify_mldsa87)\n");
                            }
                            _ => {
                                self.uses_slh_dsa = true;
                                out.push_str("    (call $host_verify_slh_dsa)\n");
                            }
                        }
                        return Ok(Type::Bool);
                    }
                    // FIP-115 Custody host builtins (`custody.accept`, `custody.balances`, `custody.burn`, Mode B)
                    "custody.accept" => {
                        self.check_can_write_state("custody.accept")?;
                        if !args.is_empty() {
                            bail!("custody.accept() expects 0 arguments");
                        }
                        self.uses_custody = true;
                        out.push_str("    (call $host_custody_accept)\n");
                        return Ok(Type::Uint(128));
                    }
                    "custody.balances" => {
                        self.check_can_read_state("custody.balances")?;
                        if !args.is_empty() {
                            bail!("custody.balances() expects 0 arguments");
                        }
                        self.uses_custody = true;
                        out.push_str("    (call $host_custody_balances)\n");
                        return Ok(Type::Tuple(vec![Type::Uint(128), Type::Uint(128), Type::Uint(128)]));
                    }
                    "custody.burn" => {
                        self.check_can_write_state("custody.burn")?;
                        if args.len() != 1 {
                            bail!("custody.burn(uint128) expects 1 argument");
                        }
                        self.uses_custody = true;
                        let vty = self.emit_expr(out, &args[0], locals, Some(&Type::Uint(128)))?;
                        self.emit_coerce(out, &vty, &Type::Uint(128))?;
                        out.push_str("    (call $host_custody_burn)\n");
                        return Ok(Type::Void);
                    }
                    "custody.emitSealedOutput" => {
                        self.check_can_write_state("custody.emitSealedOutput")?;
                        if args.len() != 2 {
                            bail!("custody.emitSealedOutput(uint128, bytes) expects 2 arguments");
                        }
                        self.uses_custody = true;
                        self.uses_custody_emit_sealed = true;
                        let vty = self.emit_expr(out, &args[0], locals, Some(&Type::Uint(128)))?;
                        self.emit_coerce(out, &vty, &Type::Uint(128))?;
                        let ety = self.emit_expr(out, &args[1], locals, Some(&Type::Bytes))?;
                        self.emit_coerce(out, &ety, &Type::Bytes)?;
                        out.push_str("    (call $host_custody_emit_sealed_output)\n");
                        return Ok(Type::Bytes32);
                    }
                    "custody.acceptNote" => {
                        self.check_can_write_state("custody.acceptNote")?;
                        if !args.is_empty() {
                            bail!("custody.acceptNote() expects 0 arguments");
                        }
                        self.uses_custody_notes = true;
                        out.push_str("    (call $host_custody_accept_note)\n");
                        return Ok(Type::Bytes32);
                    }
                    "custody.forwardNote" => {
                        self.check_can_write_state("custody.forwardNote")?;
                        if args.len() != 3 {
                            bail!("custody.forwardNote(noteCm, target, payload) expects 3 arguments");
                        }
                        self.uses_custody_notes = true;
                        let t0 = self.emit_expr(out, &args[0], locals, Some(&Type::Bytes32))?;
                        self.emit_coerce(out, &t0, &Type::Bytes32)?;
                        let t1 = self.emit_expr(out, &args[1], locals, Some(&Type::Address))?;
                        self.emit_coerce(out, &t1, &Type::Address)?;
                        let t2 = self.emit_expr(out, &args[2], locals, Some(&Type::Bytes))?;
                        self.emit_coerce(out, &t2, &Type::Bytes)?;
                        out.push_str("    (call $host_custody_forward_note)\n");
                        return Ok(Type::Bytes);
                    }
                    _ => {}
                }

                // Typed interface/contract cast: `IFRC20(addr)` or `MyContract(addr)` -> `Type::ContractRef(name)`!
                if args.len() == 1
                    && (self.unit.interfaces.iter().any(|i| i.name == *callee)
                        || self.unit.contracts.iter().any(|c| c.name == *callee))
                {
                    let ety = self.emit_expr(out, &args[0], locals, Some(&Type::Address))?;
                    self.emit_coerce(out, &ety, &Type::Address)?;
                    return Ok(Type::ContractRef(callee.clone()));
                }

                // Integer casts: `uint8..uint256` / `int8..int256` / `uint` / `int` / `u8..u128` / `i8..i128` (`FORLICA-007`)
                if let Some(target) = parse_int_type_name(callee) {
                    if args.len() != 1 {
                        bail!("{callee}() expects exactly 1 argument, got {}", args.len());
                    }
                    let ety = self.emit_expr(out, &args[0], locals, Some(&target))?;
                    self.emit_coerce(out, &ety, &target)?;
                    return Ok(target);
                }

                // Fixed-bytes cast: `bytes1(x)` .. `bytes31(x)`
                if let Some(rest) = callee.strip_prefix("bytes") {
                    if let Ok(n) = rest.parse::<u8>() {
                        if (1..=31).contains(&n) && n != 4 && args.len() == 1 {
                            let target = Type::FixedBytes(n);
                            let ety = self.emit_expr(out, &args[0], locals, Some(&target))?;
                            self.emit_coerce(out, &ety, &target)?;
                            return Ok(target);
                        }
                    }
                }

                // FIP-117 first-class `timer.cancel()` on local/state timer identifier (`_timer.cancel()`)
                if let Some((obj_name, "cancel")) = callee.split_once('.') {
                    let maybe_timer = locals
                        .get(obj_name)
                        .or_else(|| self.state_vars.get(obj_name).map(|s| &s.ty));
                    if matches!(maybe_timer, Some(Type::Timer)) {
                        if !args.is_empty() {
                            bail!("{obj_name}.cancel() expects 0 arguments, got {}", args.len());
                        }
                        return self.emit_timer_cancel(
                            out,
                            &Expr::Ident(obj_name.to_string()),
                            locals,
                        );
                    }
                }

                // Low-level Solidity address calls: `addr.call(data)`, `addr.staticcall(data)`, `addr.delegatecall(data)`
                if let Some((obj_name, method_name)) = callee.split_once('.') {
                    if matches!(method_name, "call" | "staticcall" | "delegatecall") {
                        let maybe_addr = locals
                            .get(obj_name)
                            .or_else(|| self.state_vars.get(obj_name).map(|s| &s.ty))
                            .cloned();
                        if matches!(
                            maybe_addr,
                            Some(Type::Address | Type::Tag32 | Type::Bytes32 | Type::ContractRef(_))
                        ) {
                            let recv = Expr::Ident(obj_name.to_string());
                            return self.emit_low_level_address_call(
                                out,
                                &recv,
                                method_name,
                                None,
                                None,
                                args,
                                locals,
                            );
                        }
                    }
                }

                // Typed external call on a `ContractRef` local/state var: `token.transfer(to, amt)`!
                if let Some((obj_name, method_name)) = callee.split_once('.') {
                    let maybe_cref = locals
                        .get(obj_name)
                        .or_else(|| self.state_vars.get(obj_name).map(|s| &s.ty))
                        .cloned();
                    if let Some(Type::ContractRef(cname)) = maybe_cref {
                        let recv = Expr::Ident(obj_name.to_string());
                        return self.emit_typed_external_call(
                            out,
                            &recv,
                            &cname,
                            method_name,
                            None,
                            None,
                            args,
                            locals,
                            false,
                        );
                    }
                }

                // FIP-114 Level 2: `noteset` first-class methods:
                // `<ns>.root()`, `<ns>.nextIndex()`, `<ns>.epoch()`, `<ns>.isValidRoot(r)`,
                // `<ns>.isNullified(nf)`, `<ns>.nullify(nf)`, `<ns>.insert(leaf)`
                if let Some((obj_name, method_name)) = callee.split_once('.') {
                    if let Some(sv) = self.state_vars.get(obj_name).cloned() {
                        if sv.is_noteset() {
                            return self.emit_noteset_method(out, obj_name, method_name, args, locals);
                        }
                    }
                }

                // Internal/user contract function call
                let sig = self
                    .func_sigs
                    .get(callee)
                    .cloned()
                    .ok_or_else(|| anyhow!("unknown function `{callee}`"))?;
                match self.current_mutability {
                    Mutability::Pure if sig.mutability != Mutability::Pure => {
                        bail!("Pure function cannot call non-Pure function `{callee}`");
                    }
                    Mutability::View
                        if !matches!(sig.mutability, Mutability::View | Mutability::Pure) =>
                    {
                        bail!("View function cannot call state-mutating function `{callee}`");
                    }
                    _ => {}
                }
                // `[AUDIT-M05]`: `shielded` functions take stripped public ABI + trailing zkProof and are external-only.
                if sig.is_shielded {
                    bail!("shielded function `{callee}` can only be called externally");
                }
                if args.len() != sig.params.len() {
                    bail!(
                        "function `{callee}` expects {} arguments, got {}",
                        sig.params.len(),
                        args.len()
                    );
                }
                for (arg, param) in args.iter().zip(sig.params.iter()) {
                    let ety = self.emit_expr(out, arg, locals, Some(&param.ty))?;
                    self.emit_coerce(out, &ety, &param.ty)?;
                    if self.uses_yul {
                        let crt = self.current_ret_ty.clone();
                        self.emit_revert_guard(out, crt.as_ref());
                    }
                }
                let _ = writeln!(out, "    (call $fn_{callee})");
                if self.uses_yul {
                    let crt = self.current_ret_ty.clone();
                    self.emit_revert_guard(out, crt.as_ref());
                }
                Ok(sig.returns.unwrap_or(Type::Void))
            }
            Expr::MethodCall {
                receiver,
                method,
                value_opt,
                gas_opt,
                args,
            } => {
                // Low-level Solidity address calls: `target.call{value: v, gas: g}(data)`, `target.staticcall{gas: g}(data)`, `target.delegatecall{gas: g}(data)`
                let recv_ty = self
                    .infer_expr_type(receiver, locals)
                    .ok_or_else(|| anyhow!("cannot infer receiver type for `.{method}()`"))?;
                if recv_ty == Type::NoteSet {
                    if value_opt.is_some() || gas_opt.is_some() {
                        bail!("noteset.{method}() does not accept call options");
                    }
                    if let Expr::Member { object, field } = receiver.as_ref() {
                        if matches!(object.as_ref(), Expr::Ident(b) if b == "this") {
                            return self.emit_noteset_method(out, field, method, args, locals);
                        }
                    }
                    bail!("`noteset` methods must be called directly on a contract state variable");
                }
                if method == "cancel" && recv_ty == Type::Timer {
                    if value_opt.is_some() || gas_opt.is_some() {
                        bail!("timer.cancel() does not accept call options");
                    }
                    if !args.is_empty() {
                        bail!("timer.cancel() expects 0 arguments, got {}", args.len());
                    }
                    return self.emit_timer_cancel(out, receiver, locals);
                }
                if matches!(method.as_str(), "call" | "staticcall" | "delegatecall")
                    && matches!(
                        recv_ty,
                        Type::Address | Type::Tag32 | Type::Bytes32 | Type::ContractRef(_)
                    )
                {
                    return self.emit_low_level_address_call(
                        out,
                        receiver,
                        method,
                        value_opt.as_deref(),
                        gas_opt.as_deref(),
                        args,
                        locals,
                    );
                }
                // Typed contract/interface method call: `IFRC20(addr).transfer{value: v, gas: g}(to, amt)`!
                let Type::ContractRef(cname) = recv_ty else {
                    bail!(
                        "method call `.{method}()` requires a typed contract/interface handle (e.g. `IFRC20(addr).{method}(...)`), found {:?}",
                        recv_ty
                    );
                };
                self.emit_typed_external_call(
                    out,
                    receiver,
                    &cname,
                    method,
                    value_opt.as_deref(),
                    gas_opt.as_deref(),
                    args,
                    locals,
                    false,
                )
            }
            Expr::NewArray { ty, len } => {
                let lty = self.emit_expr(out, len, locals, Some(&Type::Uint(64)))?;
                self.emit_coerce(out, &lty, &Type::Uint(64))?;
                let cnt_loc = self.alloc_extra_local("ncnt", "i64");
                let buf_loc = self.alloc_extra_local("nbuf", "i32");
                let i_loc = self.alloc_extra_local("ni", "i32");
                let (lim_p, lim_l) = self.intern_str("allocation exceeds limit");
                match ty {
                    Type::Bytes | Type::String => {
                        let max_len = if *ty == Type::Bytes { 262_400 } else { 65_535 };
                        let _ = writeln!(
                            out,
                            "    (local.set {cnt_loc})\n    (if (i64.gt_u (local.get {cnt_loc}) (i64.const {max_len}))\n      (then\n        (call $set_revert (i32.const {lim_p}) (i32.const {lim_l}))\n        (local.set {buf_loc} (call $str_from_raw (i32.const 0) (i32.const 0))))\n      (else\n        (local.set $tmp_i32 (i32.wrap_i64 (local.get {cnt_loc})))\n        (local.set {buf_loc} (call $alloc (i32.add (i32.const 4) (local.get $tmp_i32))))\n        (i32.store (local.get {buf_loc}) (local.get $tmp_i32))\n        (local.set {i_loc} (i32.const 0))\n        (block $nb_d (loop $nb_l (br_if $nb_d (i32.ge_u (local.get {i_loc}) (local.get $tmp_i32))) (i32.store8 (i32.add (i32.add (local.get {buf_loc}) (i32.const 4)) (local.get {i_loc})) (i32.const 0)) (local.set {i_loc} (i32.add (local.get {i_loc}) (i32.const 1))) (br $nb_l)))))\n    (local.get {buf_loc})"
                        );
                        Ok(ty.clone())
                    }
                    Type::Array(inner) => {
                        let elem_bytes = fixed_elem_byte_width(inner)?;
                        let _ = writeln!(
                            out,
                            "    (local.set {cnt_loc})\n    (if (i64.gt_u (local.get {cnt_loc}) (i64.const 1024))\n      (then\n        (call $set_revert (i32.const {lim_p}) (i32.const {lim_l}))\n        (local.set {buf_loc} (call $str_from_raw (i32.const 0) (i32.const 0))))\n      (else\n        (local.set $tmp_i32 (i32.mul (i32.wrap_i64 (local.get {cnt_loc})) (i32.const {elem_bytes})))\n        (local.set {buf_loc} (call $alloc (i32.add (i32.const 4) (local.get $tmp_i32))))\n        (i32.store (local.get {buf_loc}) (local.get $tmp_i32))\n        (local.set {i_loc} (i32.const 0))\n        (block $na_d (loop $na_l (br_if $na_d (i32.ge_u (local.get {i_loc}) (local.get $tmp_i32))) (i32.store8 (i32.add (i32.add (local.get {buf_loc}) (i32.const 4)) (local.get {i_loc})) (i32.const 0)) (local.set {i_loc} (i32.add (local.get {i_loc}) (i32.const 1))) (br $na_l)))))\n    (local.get {buf_loc})"
                        );
                        Ok(ty.clone())
                    }
                    other => bail!("`new {:?}(n)` is only supported for `bytes`, `string`, and `T[]`", other),
                }
            }
            Expr::Ternary {
                cond,
                then_expr,
                else_expr,
            } => {
                self.emit_cond_i64(out, cond, locals, "ternary condition")?;
                let cloc = self.alloc_extra_local("tern", "i64");
                let _ = writeln!(out, "    (local.set {cloc})");
                let t_ty = self.infer_expr_type(then_expr, locals);
                let e_ty = self.infer_expr_type(else_expr, locals);
                let common = match (&t_ty, &e_ty) {
                    (Some(a), Some(b)) => promote_binary_types(a, b)?,
                    (Some(a), None) => a.clone(),
                    (None, Some(b)) => b.clone(),
                    (None, None) => hint.cloned().unwrap_or(Type::Uint(256)),
                };
                let wty = wasm_ty(&common);
                // `FORLICA-008`: Guard BOTH ternary branches against `$reverted` / `$evm_early_return`
                // so neither arm executes if `cond` reverted or triggered Yul `return()`/`stop()`.
                let exit_cond = self.early_exit_cond();
                let _ = writeln!(
                    out,
                    "    (if (result {wty}) (i32.ne {exit_cond} (i32.const 0))\n      (then"
                );
                self.emit_default_val(out, &common);
                let _ = writeln!(
                    out,
                    "\n      )\n      (else\n        (if (result {wty}) (i64.ne (local.get {cloc}) (i64.const 0))\n          (then"
                );
                let a = self.emit_expr(out, then_expr, locals, Some(&common))?;
                self.emit_coerce(out, &a, &common)?;
                out.push_str("          )\n          (else\n");
                let b = self.emit_expr(out, else_expr, locals, Some(&common))?;
                self.emit_coerce(out, &b, &common)?;
                out.push_str("          )\n        )\n      )\n    )\n");
                Ok(common)
            }
            Expr::Tuple(elems) => {
                let tup_loc = self.alloc_extra_local("tup", "i32");
                let _ = writeln!(
                    out,
                    "    (local.set {tup_loc} (call $alloc (i32.const {})))",
                    elems.len().max(1) * 8
                );
                let mut elem_tys = Vec::with_capacity(elems.len());
                let hint_tys = match hint {
                    Some(Type::Tuple(ts)) if ts.len() == elems.len() => Some(ts.as_slice()),
                    _ => None,
                };
                for (i, ex) in elems.iter().enumerate() {
                    let h = hint_tys.map(|ts| &ts[i]);
                    let mut ety = self.emit_expr(out, ex, locals, h)?;
                    if let Some(target_t) = h {
                        self.emit_coerce(out, &ety, target_t)?;
                        ety = target_t.clone();
                    }
                    let off = i * 8;
                    if val_rep(&ety) == ValRep::I64 {
                        let vloc = self.alloc_extra_local("tv64", "i64");
                        let _ = writeln!(
                            out,
                            "    (local.set {vloc})\n    (i64.store offset={off} (local.get {tup_loc}) (local.get {vloc}))"
                        );
                    } else {
                        let vloc = self.alloc_extra_local("tv32", "i32");
                        let _ = writeln!(
                            out,
                            "    (local.set {vloc})\n    (i32.store offset={off} (local.get {tup_loc}) (local.get {vloc}))"
                        );
                    }
                    if self.uses_yul {
                        let crt = self.current_ret_ty.clone();
                        self.emit_revert_guard(out, crt.as_ref());
                    }
                    elem_tys.push(ety);
                }
                let _ = writeln!(out, "    (local.get {tup_loc})");
                Ok(Type::Tuple(elem_tys))
            }
            Expr::Update {
                target,
                inc,
                prefix,
            } => {
                let ty = self.resolve_lvalue_type(target, locals)?;
                if !ty.is_numeric_int() {
                    bail!(
                        "arithmetic operator `{}` is not supported on non-numeric type {:?}",
                        if *inc { "++" } else { "--" },
                        ty
                    );
                }
                let op = if *inc {
                    AssignOp::AddAssign
                } else {
                    AssignOp::SubAssign
                };
                let cur_ret = self.current_ret_ty.clone();
                if let LValue::Index { .. } = target.as_ref() {
                    let (map_name, is_this, indices) = flatten_lvalue_indices(target)?;
                    if is_this || !locals.contains_key(&map_name) {
                        self.check_can_write_state("mapping increment/decrement")?;
                        let sv = self
                            .state_vars
                            .get(&map_name)
                            .cloned()
                            .ok_or_else(|| anyhow!("unknown mapping `{map_name}`"))?;
                        if sv.is_noteset() {
                            bail!(
                                "`{map_name}` is a `noteset` and cannot be incremented/decremented directly"
                            );
                        }
                        if sv.is_constant {
                            bail!("cannot assign to constant/immutable mapping `{map_name}`");
                        }
                        let (key_tys, val_ty) = unwrap_mapping(&sv.ty, indices.len())?;
                        // `FORLICA-009`: evaluate mapping key index ONCE into `key_loc`, reuse for read & write!
                        self.emit_mapping_key_buf(out, &map_name, &indices, &key_tys, locals)?;
                        let key_loc = self.alloc_extra_local("updmkey", "i32");
                        let _ = writeln!(out, "    (local.set {key_loc})");
                        self.emit_revert_guard(out, cur_ret.as_ref());
                        let _ = writeln!(out, "    (local.get {key_loc})");
                        self.emit_kv_load_from_keybuf(out, &val_ty)?;
                        let old_loc = self.alloc_extra_local("updold", wasm_ty(&val_ty));
                        let _ = writeln!(out, "    (local.set {old_loc})");
                        let _ = writeln!(out, "    (local.get {old_loc})");
                        if val_ty.is_scalar_int() {
                            out.push_str("    (i64.const 1)\n");
                        } else {
                            out.push_str("    (call $u256_from_limbs (i64.const 1) (i64.const 0) (i64.const 0) (i64.const 0))\n");
                        }
                        self.emit_compound_op(out, op, &val_ty)?;
                        let new_loc = self.alloc_extra_local("updnew", wasm_ty(&val_ty));
                        let _ = writeln!(out, "    (local.set {new_loc})");
                        self.emit_revert_guard(out, cur_ret.as_ref());
                        let cond = self.early_exit_cond();
                        let _ = writeln!(out, "    (if (i32.eqz {cond}) (then");
                        if self.slots {
                            let _ = writeln!(
                                out,
                                "      (local.get {key_loc})\n      (local.get {new_loc})"
                            );
                            self.write_word(out, &val_ty, 0)?;
                        } else {
                            let _ = writeln!(out, "      (local.set $tmp_i32 (local.get {key_loc}))");
                            if val_rep(&val_ty) == ValRep::I64 {
                                let _ = writeln!(
                                    out,
                                    "      (call $kv_store_i64 (i32.add (local.get $tmp_i32) (i32.const 4)) (i32.load (local.get $tmp_i32)) (local.get {new_loc}))"
                                );
                            } else {
                                let _ = writeln!(
                                    out,
                                    "      (call $kv_set (i32.add (local.get $tmp_i32) (i32.const 4)) (i32.load (local.get $tmp_i32)) (local.get {new_loc}) (i32.const 32))"
                                );
                            }
                        }
                        out.push_str("    ))\n");
                        self.emit_revert_guard(out, cur_ret.as_ref());
                        let ret_loc = if *prefix { new_loc } else { old_loc };
                        let _ = writeln!(out, "    (local.get {ret_loc})");
                        return Ok(val_ty);
                    }
                }
                let one = Expr::IntLit("1".into());
                if *prefix {
                    self.emit_assign(out, target, op, &one, locals, cur_ret.as_ref())?;
                    self.emit_lvalue_read(out, target, locals)
                } else {
                    let old_loc = self.alloc_extra_local("post", wasm_ty(&ty));
                    let _ = self.emit_lvalue_read(out, target, locals)?;
                    let _ = writeln!(out, "    (local.set {old_loc})");
                    self.emit_assign(out, target, op, &one, locals, cur_ret.as_ref())?;
                    let _ = writeln!(out, "    (local.get {old_loc})");
                    Ok(ty)
                }
            }
            Expr::TypeMeta { .. } => {
                bail!("unresolved `type(...)` metadata expression")
            }
            Expr::StructLit { name, .. } => {
                bail!("unresolved struct literal `{name}`")
            }
            Expr::Unary { op, expr } => match op {
                UnaryOp::BitNot => {
                    let ety = self.emit_expr(out, expr, locals, hint)?;
                    if matches!(ety, Type::Timer | Type::ContractRef(_)) {
                        bail!("bitwise `~` is not supported on {:?}", ety);
                    }
                    if ety.is_scalar_int() {
                        let mask = scalar_bit_mask(&ety);
                        if ety.is_signed() {
                            out.push_str("    (i64.xor (i64.const -1))\n");
                        } else {
                            let _ = writeln!(
                                out,
                                "    (i64.xor (i64.const -1))\n    (i64.and (i64.const {}))",
                                mask as i64
                            );
                        }
                        Ok(ety)
                    } else if ety.is_wide_int() || ety.is_bytes32_like() {
                        self.uses_wide_bit = true;
                        out.push_str("    (call $b32_not)\n");
                        if ety.is_wide_int() {
                            self.emit_wide_width_check(out, &ety, true);
                        } else if let Type::FixedBytes(n) = ety {
                            if n < 32 {
                                // `FORLICA-012`: Keep trailing padding bytes `n..32` zeroed on `~bytesN`!
                                self.uses_nonpow2_wide = true;
                                let _ = writeln!(out, "    (i32.const {n})\n    (call $u_wide_mask)");
                            }
                        }
                        Ok(ety)
                    } else {
                        bail!("bitwise `~` not supported on {:?}", ety);
                    }
                }
                UnaryOp::Not => {
                    self.emit_cond_i64(out, expr, locals, "logical `!` operand")?;
                    out.push_str("    (i64.extend_i32_u (i64.eqz))\n");
                    Ok(Type::Bool)
                }
                UnaryOp::Neg => {
                    // Handle negative integer literals including exact signed `MIN` (`[FORC-C04]`)
                    if let Expr::IntLit(lit) = expr.as_ref() {
                        let limbs = parse_u256_limbs(lit)?;
                        let target = match hint {
                            Some(t) if t.is_signed() => t.clone(),
                            Some(t) => bail!("cannot negate integer literal into unsigned type {:?}", t),
                            None => {
                                if limbs[1] != 0
                                    || limbs[2] != 0
                                    || limbs[3] != 0
                                    || limbs[0] > (i64::MAX as u64) + 1
                                {
                                    Type::Int(256)
                                } else {
                                    Type::Int(64)
                                }
                            }
                        };
                        let neg = negate_u256_limbs_checked(limbs, &target)?;
                        if target.is_scalar_int() {
                            let _ = writeln!(out, "    (i64.const {})", neg[0] as i64);
                        } else {
                            let _ = writeln!(
                                out,
                                "    (call $u256_from_limbs (i64.const {}) (i64.const {}) (i64.const {}) (i64.const {}))",
                                neg[0] as i64, neg[1] as i64, neg[2] as i64, neg[3] as i64
                            );
                        }
                        return Ok(target);
                    }
                    let ety = self.emit_expr(out, expr, locals, hint)?;
                    if !ety.is_signed() {
                        bail!("unary `-` requires signed integer type, found {:?}", ety);
                    }
                    match ety {
                        Type::Int(bits @ 8..=64) => {
                            if self.unchecked_depth > 0 {
                                let shift = 64 - bits;
                                let _ = writeln!(
                                    out,
                                    "    (local.set $tmp_i64)\n    (i64.sub (i64.const 0) (local.get $tmp_i64))"
                                );
                                if shift > 0 {
                                    let _ = writeln!(
                                        out,
                                        "    (i64.shl (i64.const {shift}))\n    (i64.shr_s (i64.const {shift}))"
                                    );
                                }
                            } else {
                                let (min_v, _) = signed_scalar_bounds(bits);
                                let _ = writeln!(out, "    (i64.const {min_v})\n    (call $i64_neg)");
                            }
                        }
                        Type::Int(bits @ 72..=256) => {
                            let unchecked = self.unchecked_depth > 0;
                            if unchecked {
                                self.uses_unchecked_wide = true;
                                out.push_str("    (call $i256_neg_wrap)\n");
                            } else {
                                out.push_str("    (call $i256_neg)\n");
                            }
                            if bits < 256 {
                                self.emit_wide_width_check(out, &ety, unchecked);
                            }
                        }
                        _ => bail!("unsupported unary `-` on {:?}", ety),
                    }
                    Ok(ety)
                }
            },
            Expr::Binary { op, lhs, rhs } => {
                // Short-circuiting `&&` and `||` with `$reverted != 0` guard (`[FORC-M02]`, `[FORC-03]`)
                if matches!(op, BinaryOp::And | BinaryOp::Or) {
                    self.emit_cond_i64(out, lhs, locals, "logical operator LHS")?;
                    let lhs_loc = self.alloc_extra_local("sc", "i64");
                    let _ = writeln!(out, "    (local.set {lhs_loc})");
                    let cond = self.early_exit_cond();
                    if *op == BinaryOp::And {
                        let _ = writeln!(
                            out,
                            "    (if (result i64) (i32.and (i32.eqz {cond}) (i64.ne (local.get {lhs_loc}) (i64.const 0)))\n      (then"
                        );
                        self.emit_cond_i64(out, rhs, locals, "logical && RHS")?;
                        out.push_str("        (i64.extend_i32_u (i64.ne (i64.const 0)))\n      )\n      (else (i64.const 0))\n    )\n");
                    } else {
                        let _ = writeln!(
                            out,
                            "    (if (result i64) (i32.or (i32.ne {cond} (i32.const 0)) (i64.ne (local.get {lhs_loc}) (i64.const 0)))\n      (then (i64.const 1))\n      (else"
                        );
                        self.emit_cond_i64(out, rhs, locals, "logical || RHS")?;
                        out.push_str("        (i64.extend_i32_u (i64.ne (i64.const 0)))\n      )\n    )\n");
                    }
                    return Ok(Type::Bool);
                }

                // Infer common type from lhs/rhs/hint while preserving exact declared widths (`[FORC-C04]`)
                let lhs_ty = self.infer_expr_type(lhs, locals);
                let rhs_ty = self.infer_expr_type(rhs, locals);
                if matches!(lhs_ty, Some(Type::Void)) || matches!(rhs_ty, Some(Type::Void)) {
                    bail!("cannot use void expression in binary operation {:?}", op);
                }
                // Shift operators `<<` / `>>`: result has LHS type, RHS is coerced to u64 shift count!
                if matches!(op, BinaryOp::Shl | BinaryOp::Shr) {
                    let target = lhs_ty
                        .clone()
                        .or_else(|| hint.cloned())
                        .unwrap_or(Type::Uint(256));
                    let a_ty = self.emit_expr(out, lhs, locals, Some(&target))?;
                    self.emit_coerce(out, &a_ty, &target)?;
                    if self.uses_yul {
                        let crt = self.current_ret_ty.clone();
                        self.emit_revert_guard(out, crt.as_ref());
                    }
                    let b_ty = self.emit_expr(out, rhs, locals, Some(&Type::Uint(64)))?;
                    if b_ty.is_wide_int() {
                        // Extract low u64 limb (if any upper limb != 0, clamp to 256 so shift yields 0/sign-fill)
                        let sptr = self.alloc_extra_local("shptr", "i32");
                        let _ = writeln!(
                            out,
                            "    (local.set {sptr})\n    (if (result i64) (i64.ne (i64.or (i64.load offset=8 (local.get {sptr})) (i64.or (i64.load offset=16 (local.get {sptr})) (i64.load offset=24 (local.get {sptr})))) (i64.const 0))\n      (then (i64.const 256))\n      (else (i64.load (local.get {sptr}))))"
                        );
                    } else {
                        self.emit_coerce(out, &b_ty, &Type::Uint(64))?;
                    }
                    if self.uses_yul {
                        let crt = self.current_ret_ty.clone();
                        self.emit_revert_guard(out, crt.as_ref());
                    }
                    self.emit_shift_code(out, *op, &target)?;
                    return Ok(target);
                }

                // `FORLICA-006`: Comparison operators (`==`, `!=`, `<`, `<=`, `>`, `>=`) produce
                // `bool` regardless of operand type, so NEVER propagate `hint` (e.g. `Some(Bool)`
                // from `require(100 < 200)`) down to the operands!
                let operand_hint = if matches!(
                    op,
                    BinaryOp::Eq
                        | BinaryOp::Ne
                        | BinaryOp::Lt
                        | BinaryOp::Le
                        | BinaryOp::Gt
                        | BinaryOp::Ge
                ) {
                    None
                } else {
                    hint
                };
                let common = match (&lhs_ty, &rhs_ty) {
                    (Some(a), Some(b)) => promote_binary_types(a, b)?,
                    (Some(a), None) => a.clone(),
                    (None, Some(b)) => b.clone(),
                    (None, None) => operand_hint.cloned().unwrap_or_else(|| {
                        if matches!(lhs.as_ref(), Expr::Unary { op: UnaryOp::Neg, .. })
                            || matches!(rhs.as_ref(), Expr::Unary { op: UnaryOp::Neg, .. })
                        {
                            Type::Int(256)
                        } else {
                            Type::Uint(256)
                        }
                    }),
                };

                let a_ty = self.emit_expr(out, lhs, locals, Some(&common))?;
                self.emit_coerce(out, &a_ty, &common)?;
                if self.uses_yul {
                    let crt = self.current_ret_ty.clone();
                    self.emit_revert_guard(out, crt.as_ref());
                }
                let b_ty = self.emit_expr(out, rhs, locals, Some(&common))?;
                self.emit_coerce(out, &b_ty, &common)?;
                if self.uses_yul {
                    let crt = self.current_ret_ty.clone();
                    self.emit_revert_guard(out, crt.as_ref());
                }

                self.emit_binop_code(out, *op, &common)?;
                if matches!(
                    op,
                    BinaryOp::Eq
                        | BinaryOp::Ne
                        | BinaryOp::Lt
                        | BinaryOp::Le
                        | BinaryOp::Gt
                        | BinaryOp::Ge
                        | BinaryOp::And
                        | BinaryOp::Or
                ) {
                    Ok(Type::Bool)
                } else {
                    Ok(common)
                }
            }
        }
    }

    fn infer_expr_type(&self, expr: &Expr, locals: &HashMap<String, Type>) -> Option<Type> {
        match expr {
            Expr::BoolLit(_) => Some(Type::Bool),
            Expr::StrLit(_) => Some(Type::String),
            Expr::HexLit(_) => Some(Type::Bytes),
            Expr::IntLit(_) => None,
            Expr::Ident(n) => {
                if matches!(
                    n.as_str(),
                    "FIP1967_IMPL_SLOT"
                        | "FIP1967_ADMIN_SLOT"
                        | "FIP1967_TIMELOCK_SLOT"
                        | "FIP1967_FROZEN_SLOT"
                ) {
                    return Some(Type::Bytes32);
                }
                locals
                    .get(n)
                    .cloned()
                    .or_else(|| self.state_vars.get(n).map(|s| s.ty.clone()))
            }
            Expr::Member { object, field } => {
                if let Expr::Ident(o) = object.as_ref() {
                    match (o.as_str(), field.as_str()) {
                        ("msg", "sender") | ("msg", "callerTag") => return Some(Type::Tag40),
                        ("this", "address") | ("msg", "contractAddress") => return Some(Type::Address),
                        ("msg", "attachedCommitment") => return Some(Type::Bytes32),
                        ("msg", "disclosedValue") => return Some(Type::Uint(128)),
                        ("msg", "value") => return Some(Type::Uint(256)),
                        ("msg", "hasDisclosedValue") => return Some(Type::Bool),
                        ("msg", "data") => return Some(Type::Bytes),
                        ("msg", "sig") => return Some(Type::Bytes4),
                        ("block", _) => return Some(Type::Uint(64)),
                        ("this", sv_name) => {
                            if let Some(sv) = self.state_vars.get(sv_name) {
                                return Some(sv.ty.clone());
                            }
                        }
                        _ => {}
                    }
                    if field == "length"
                        && matches!(
                            locals
                                .get(o.as_str())
                                .or_else(|| self.state_vars.get(o.as_str()).map(|s| &s.ty)),
                            Some(Type::Array(_) | Type::Bytes | Type::String)
                        )
                    {
                        return Some(Type::Uint(64));
                    }
                }
                if field == "length" {
                    return Some(Type::Uint(64));
                }
                if field == "balance" {
                    return Some(Type::Uint(256));
                }
                if field == "selector" {
                    return Some(Type::Bytes4);
                }
                None
            }
            Expr::Index { .. } => {
                if let Ok((name, is_this, idxs)) = flatten_expr_indices(expr) {
                    if !is_this {
                        if let Some(Type::Bytes) = locals.get(&name) {
                            if idxs.len() == 1 {
                                return Some(Type::Uint(8));
                            }
                        }
                        if let Some(Type::Array(inner)) = locals.get(&name) {
                            if idxs.len() == 1 {
                                return Some((**inner).clone());
                            }
                        }
                    }
                    if let Some(sv) = self.state_vars.get(&name) {
                        if let Ok((_, vty)) = unwrap_mapping(&sv.ty, idxs.len()) {
                            return Some(vty);
                        }
                    }
                }
                None
            }
            Expr::Call { callee, args } => match callee.as_str() {
                "tag40" | "tag40.forSelf" | "tag40.fromBytes" => Some(Type::Tag40),
                "bytes40" | "tag40.forContract" => Some(Type::Bytes40),
                "tag40.verify" | "tag40.verifyFor" => Some(Type::Bool),
                "address" => Some(Type::Address),
                "tag32" => Some(Type::Tag32),
                "bytes32" => Some(Type::Bytes32),
                "timer" => Some(Type::Timer),
                "uint256" | "uint" => Some(Type::Uint(256)),
                "int256" | "int" => Some(Type::Int(256)),
                "uint128" => Some(Type::Uint(128)),
                "int128" => Some(Type::Int(128)),
                "uint64" | "u64" => Some(Type::Uint(64)),
                "uint32" | "u32" => Some(Type::Uint(32)),
                "uint16" | "u16" => Some(Type::Uint(16)),
                "uint8" | "u8" => Some(Type::Uint(8)),
                "int64" | "i64" => Some(Type::Int(64)),
                "int32" | "i32" => Some(Type::Int(32)),
                "int16" | "i16" => Some(Type::Int(16)),
                "int8" | "i8" => Some(Type::Int(8)),
                "bool" => Some(Type::Bool),
                "bytes4" => Some(Type::Bytes4),
                "bytes" | "bytes.concat" | "abi.encode" | "abi.encodePacked"
                | "abi.encodeWithSelector" | "abi.encodeWithSignature" | "abi.encodeCall"
                | "callContract" | "staticCall" | "initCloned" | "custody.forwardNote" => {
                    Some(Type::Bytes)
                }
                "string" | "string.concat" => Some(Type::String),
                "abi.decode" => args
                    .get(1)
                    .and_then(|e| parse_abi_decode_type_expr(e).ok())
                    .map(|ts| {
                        if ts.len() == 1 {
                            ts.into_iter().next().unwrap()
                        } else {
                            Type::Tuple(ts)
                        }
                    }),
                "cloneContract" => Some(Type::Address),
                "sha3"
                | "sha3_256"
                | "keccak256"
                | "crypto.sha3"
                | "crypto.blake3"
                | "blake3"
                | "sha3_pair"
                | "poseidon2"
                | "crypto.poseidon2"
                | "poseidon2Compress"
                | "crypto.poseidon2Compress"
                | "emitShieldedOutput"
                | "shielded.emitNote"
                | "custody.acceptNote"
                | "sload" => Some(Type::Bytes32),
                "custody.accept" => Some(Type::Uint(128)),
                "custody.balances" => Some(Type::Tuple(vec![
                    Type::Uint(128),
                    Type::Uint(128),
                    Type::Uint(128),
                ])),
                "custody.burn" | "sstore" => Some(Type::Void),
                "zkVerify"
                | "zk.verify"
                | "crypto.verifyMlDsa65"
                | "crypto.verifyMlDsa87"
                | "crypto.verifySlhDsa" => Some(Type::Bool),
                "delegatecall" | "proxy.delegatecall" => Some(Type::Bytes),
                "allocUint256Array" => Some(Type::Array(Box::new(Type::Uint(256)))),
                "gasleft" => Some(Type::Uint(64)),
                other => {
                    if let Some(int_ty) = parse_int_type_name(other) {
                        return Some(int_ty);
                    }
                    if self.unit.interfaces.iter().any(|i| i.name == other)
                        || self.unit.contracts.iter().any(|c| c.name == other)
                    {
                        return Some(Type::ContractRef(other.to_string()));
                    }
                    if let Some(rest) = other.strip_prefix("bytes") {
                        if let Ok(n) = rest.parse::<u8>() {
                            if (1..=31).contains(&n) && n != 4 {
                                return Some(Type::FixedBytes(n));
                            }
                        }
                    }
                    if let Some((obj, method)) = other.split_once('.') {
                        if method == "cancel" {
                            if let Some(Type::Timer) =
                                locals.get(obj).or_else(|| self.state_vars.get(obj).map(|s| &s.ty))
                            {
                                return Some(Type::Bool);
                            }
                        }
                        if matches!(method, "call" | "staticcall" | "delegatecall") {
                            if let Some(Type::Address | Type::Tag32 | Type::Bytes32 | Type::ContractRef(_)) =
                                locals.get(obj).or_else(|| self.state_vars.get(obj).map(|s| &s.ty))
                            {
                                return Some(Type::Tuple(vec![Type::Bool, Type::Bytes]));
                            }
                        }
                        if let Some(Type::ContractRef(cname)) = locals
                            .get(obj)
                            .or_else(|| self.state_vars.get(obj).map(|s| &s.ty))
                        {
                            if let Some(sig) = self.resolve_external_method_sig(cname, method) {
                                return Some(match sig.returns.unwrap_or(Type::Void) {
                                    Type::Tag40 => Type::Bytes40,
                                    other => other,
                                });
                            }
                        }
                        if let Some(sv) = self.state_vars.get(obj) {
                            if sv.is_noteset() {
                                return match method {
                                    "root" | "insert" => Some(Type::Bytes32),
                                    "nextIndex" | "epoch" => Some(Type::Uint(64)),
                                    "isValidRoot" | "isNullified" => Some(Type::Bool),
                                    "nullify" => Some(Type::Void),
                                    _ => None,
                                };
                            }
                        }
                    }
                    self.func_sigs
                        .get(callee)
                        .map(|s| s.returns.clone().unwrap_or(Type::Void))
                }
            },
            Expr::NewArray { ty, .. } => Some(ty.clone()),
            Expr::MethodCall {
                receiver, method, ..
            } => {
                if matches!(self.infer_expr_type(receiver, locals), Some(Type::NoteSet)) {
                    return match method.as_str() {
                        "root" | "insert" => Some(Type::Bytes32),
                        "nextIndex" | "epoch" => Some(Type::Uint(64)),
                        "isValidRoot" | "isNullified" => Some(Type::Bool),
                        "nullify" => Some(Type::Void),
                        _ => None,
                    };
                }
                if method == "cancel" && matches!(self.infer_expr_type(receiver, locals), Some(Type::Timer)) {
                    return Some(Type::Bool);
                }
                if matches!(method.as_str(), "call" | "staticcall" | "delegatecall") {
                    if matches!(
                        self.infer_expr_type(receiver, locals),
                        Some(Type::Address | Type::Tag32 | Type::Bytes32 | Type::ContractRef(_))
                    ) {
                        return Some(Type::Tuple(vec![Type::Bool, Type::Bytes]));
                    }
                }
                if let Some(Type::ContractRef(cname)) = self.infer_expr_type(receiver, locals) {
                    if let Some(sig) = self.resolve_external_method_sig(&cname, method) {
                        return Some(match sig.returns.unwrap_or(Type::Void) {
                            Type::Tag40 => Type::Bytes40,
                            other => other,
                        });
                    }
                }
                None
            }
            Expr::Ternary {
                then_expr,
                else_expr,
                ..
            } => match (
                self.infer_expr_type(then_expr, locals),
                self.infer_expr_type(else_expr, locals),
            ) {
                (Some(a), Some(b)) => promote_binary_types(&a, &b).ok(),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            },
            Expr::Tuple(elems) => {
                let mut ts = Vec::with_capacity(elems.len());
                for ex in elems {
                    ts.push(self.infer_expr_type(ex, locals)?);
                }
                Some(Type::Tuple(ts))
            }
            Expr::Update { target, .. } => self.resolve_lvalue_type(target, locals).ok(),
            Expr::TypeMeta { .. } | Expr::StructLit { .. } => None,
            Expr::Unary {
                op: UnaryOp::Not, ..
            } => Some(Type::Bool),
            Expr::Unary { expr, .. } => self.infer_expr_type(expr, locals),
            Expr::Binary { op, lhs, rhs } => {
                if matches!(
                    op,
                    BinaryOp::Eq
                        | BinaryOp::Ne
                        | BinaryOp::Lt
                        | BinaryOp::Le
                        | BinaryOp::Gt
                        | BinaryOp::Ge
                        | BinaryOp::And
                        | BinaryOp::Or
                ) {
                    Some(Type::Bool)
                } else if matches!(op, BinaryOp::Shl | BinaryOp::Shr) {
                    self.infer_expr_type(lhs, locals)
                } else {
                    match (
                        self.infer_expr_type(lhs, locals),
                        self.infer_expr_type(rhs, locals),
                    ) {
                        (Some(a), Some(b)) => promote_binary_types(&a, &b).ok(),
                        (Some(a), None) => Some(a),
                        (None, Some(b)) => Some(b),
                        (None, None) => None,
                    }
                }
            }
        }
    }

    fn emit_shift_code(&mut self, out: &mut String, op: BinaryOp, ty: &Type) -> Result<()> {
        if matches!(ty, Type::Timer | Type::ContractRef(_)) {
            bail!("shift {:?} is not supported on {:?}", op, ty);
        }
        if ty.is_scalar_int() {
            let bits = scalar_bit_width(ty);
            let mask = scalar_bit_mask(ty);
            let sh_loc = self.alloc_extra_local("sh", "i64");
            let val_loc = self.alloc_extra_local("shv", "i64");
            let _ = writeln!(out, "    (local.set {sh_loc})\n    (local.set {val_loc})");
            match op {
                BinaryOp::Shl => {
                    let _ = writeln!(
                        out,
                        "    (if (result i64) (i64.ge_u (local.get {sh_loc}) (i64.const {bits}))\n      (then (i64.const 0))\n      (else (i64.and (i64.shl (local.get {val_loc}) (local.get {sh_loc})) (i64.const {}))))",
                        mask as i64
                    );
                    if ty.is_signed() && bits < 64 {
                        let sh = 64 - bits;
                        let _ = writeln!(
                            out,
                            "    (i64.shl (i64.const {sh}))\n    (i64.shr_s (i64.const {sh}))"
                        );
                    }
                }
                BinaryOp::Shr => {
                    if ty.is_signed() {
                        let _ = writeln!(
                            out,
                            "    (if (result i64) (i64.ge_u (local.get {sh_loc}) (i64.const {bits}))\n      (then (select (i64.const -1) (i64.const 0) (i64.lt_s (local.get {val_loc}) (i64.const 0))))\n      (else (i64.shr_s (local.get {val_loc}) (local.get {sh_loc}))))"
                        );
                    } else {
                        let _ = writeln!(
                            out,
                            "    (if (result i64) (i64.ge_u (local.get {sh_loc}) (i64.const {bits}))\n      (then (i64.const 0))\n      (else (i64.shr_u (local.get {val_loc}) (local.get {sh_loc}))))"
                        );
                    }
                }
                _ => unreachable!(),
            }
            Ok(())
        } else if ty.is_bytes32_like() {
            // `FORLICA-001`: Big-endian shifts on `bytes32`/`tag32`/`bytes9..31`!
            self.uses_wide_shift = true;
            let sh_loc = self.alloc_extra_local("bsh", "i64");
            let val_loc = self.alloc_extra_local("bshv", "i32");
            let shift_fn = match op {
                BinaryOp::Shl => "$u256_shl",
                BinaryOp::Shr => "$u256_shr",
                _ => unreachable!(),
            };
            let _ = writeln!(
                out,
                "    (local.set {sh_loc})\n    (local.set {val_loc})\n    (call $b32_rev (call {shift_fn} (call $b32_rev (local.get {val_loc})) (local.get {sh_loc})))"
            );
            if let Type::FixedBytes(n) = *ty {
                if n < 32 {
                    self.uses_nonpow2_wide = true;
                    let _ = writeln!(out, "    (i32.const {n})\n    (call $u_wide_mask)");
                }
            }
            Ok(())
        } else if ty.is_wide_int() {
            self.uses_wide_shift = true;
            match op {
                BinaryOp::Shl => {
                    out.push_str("    (call $u256_shl)\n");
                    self.emit_wide_width_check(out, ty, true);
                }
                BinaryOp::Shr => {
                    if ty.is_signed() {
                        out.push_str("    (call $i256_shr)\n");
                    } else {
                        out.push_str("    (call $u256_shr)\n");
                    }
                }
                _ => unreachable!(),
            }
            Ok(())
        } else {
            bail!("shift {:?} not supported on {:?}", op, ty)
        }
    }

    fn emit_binop_code(&mut self, out: &mut String, op: BinaryOp, ty: &Type) -> Result<()> {
        if matches!(
            op,
            BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div | BinaryOp::Mod | BinaryOp::Exp
        ) && !ty.is_numeric_int()
        {
            bail!(
                "arithmetic operator {:?} is not supported on non-numeric type {:?}",
                op,
                ty
            );
        }
        // `FORLICA-006`: Forbid bitwise ops on opaque handle types `Timer`, `ContractRef`, `Tag40`, `Bytes40`.
        if matches!(op, BinaryOp::BitAnd | BinaryOp::BitOr | BinaryOp::BitXor)
            && matches!(ty, Type::Timer | Type::ContractRef(_) | Type::Tag40 | Type::Bytes40)
        {
            bail!("bitwise operator {:?} is not supported on {:?}", op, ty);
        }
        let unchecked = self.unchecked_depth > 0;
        if ty.is_scalar_int() {
            let signed = ty.is_signed();
            let bits = scalar_bit_width(ty);
            let mask = scalar_bit_mask(ty);
            let emit_wrap_sign = |out: &mut String| {
                if signed {
                    if bits < 64 {
                        let sh = 64 - bits;
                        let _ = writeln!(
                            out,
                            "    (i64.shl (i64.const {sh}))\n    (i64.shr_s (i64.const {sh}))"
                        );
                    }
                } else if bits < 64 {
                    let _ = writeln!(out, "    (i64.and (i64.const {}))", mask as i64);
                }
            };
            match op {
                BinaryOp::Add => {
                    if unchecked {
                        out.push_str("    (i64.add)\n");
                        emit_wrap_sign(out);
                    } else if let Type::Int(bits) = ty {
                        let (min_v, max_v) = signed_scalar_bounds(*bits);
                        let _ = writeln!(
                            out,
                            "    (i64.const {min_v})\n    (i64.const {max_v})\n    (call $i64_add)"
                        );
                    } else {
                        let max_v = unsigned_scalar_max(ty);
                        let _ = writeln!(
                            out,
                            "    (i64.const {})\n    (call $u64_add)",
                            max_v as i64
                        );
                    }
                }
                BinaryOp::Sub => {
                    if unchecked {
                        out.push_str("    (i64.sub)\n");
                        emit_wrap_sign(out);
                    } else if let Type::Int(bits) = ty {
                        let (min_v, max_v) = signed_scalar_bounds(*bits);
                        let _ = writeln!(
                            out,
                            "    (i64.const {min_v})\n    (i64.const {max_v})\n    (call $i64_sub)"
                        );
                    } else {
                        out.push_str("    (call $u64_sub)\n");
                    }
                }
                BinaryOp::Mul => {
                    if unchecked {
                        out.push_str("    (i64.mul)\n");
                        emit_wrap_sign(out);
                    } else if let Type::Int(bits) = ty {
                        let (min_v, max_v) = signed_scalar_bounds(*bits);
                        let _ = writeln!(
                            out,
                            "    (i64.const {min_v})\n    (i64.const {max_v})\n    (call $i64_mul)"
                        );
                    } else {
                        let max_v = unsigned_scalar_max(ty);
                        let _ = writeln!(
                            out,
                            "    (i64.const {})\n    (call $u64_mul)",
                            max_v as i64
                        );
                    }
                }
                BinaryOp::Exp => {
                    if signed {
                        bail!("exponentiation `**` requires unsigned integer type");
                    }
                    self.uses_exp = true;
                    if unchecked {
                        let _ = writeln!(out, "    (i64.const {})\n    (call $u64_exp_wrap)", mask as i64);
                    } else {
                        let max_v = unsigned_scalar_max(ty);
                        let _ = writeln!(out, "    (i64.const {})\n    (call $u64_exp)", max_v as i64);
                    }
                }
                BinaryOp::Div => {
                    if let Type::Int(bits) = ty {
                        let (min_v, _) = signed_scalar_bounds(*bits);
                        let _ = writeln!(out, "    (i64.const {min_v})\n    (call $i64_div)");
                    } else {
                        out.push_str("    (call $u64_div)\n");
                    }
                }
                BinaryOp::Mod => {
                    if signed {
                        out.push_str("    (call $i64_rem)\n");
                    } else {
                        out.push_str("    (call $u64_rem)\n");
                    }
                }
                BinaryOp::Eq => out.push_str("    (i64.extend_i32_u (i64.eq))\n"),
                BinaryOp::Ne => out.push_str("    (i64.extend_i32_u (i64.ne))\n"),
                BinaryOp::Lt => {
                    if signed {
                        out.push_str("    (i64.extend_i32_u (i64.lt_s))\n");
                    } else {
                        out.push_str("    (i64.extend_i32_u (i64.lt_u))\n");
                    }
                }
                BinaryOp::Le => {
                    if signed {
                        out.push_str("    (i64.extend_i32_u (i64.le_s))\n");
                    } else {
                        out.push_str("    (i64.extend_i32_u (i64.le_u))\n");
                    }
                }
                BinaryOp::Gt => {
                    if signed {
                        out.push_str("    (i64.extend_i32_u (i64.gt_s))\n");
                    } else {
                        out.push_str("    (i64.extend_i32_u (i64.gt_u))\n");
                    }
                }
                BinaryOp::Ge => {
                    if signed {
                        out.push_str("    (i64.extend_i32_u (i64.ge_s))\n");
                    } else {
                        out.push_str("    (i64.extend_i32_u (i64.ge_u))\n");
                    }
                }
                BinaryOp::And => {
                    out.push_str("    (i64.ne (i64.const 0))\n    (local.set $tmp_i32)\n    (i64.ne (i64.const 0))\n    (i32.and (local.get $tmp_i32))\n    (i64.extend_i32_u)\n");
                }
                BinaryOp::Or => {
                    out.push_str("    (i64.ne (i64.const 0))\n    (local.set $tmp_i32)\n    (i64.ne (i64.const 0))\n    (i32.or (local.get $tmp_i32))\n    (i64.extend_i32_u)\n");
                }
                BinaryOp::BitAnd => out.push_str("    (i64.and)\n"),
                BinaryOp::BitOr => out.push_str("    (i64.or)\n"),
                BinaryOp::BitXor => out.push_str("    (i64.xor)\n"),
                BinaryOp::Shl | BinaryOp::Shr => unreachable!(),
            }
            Ok(())
        } else if ty.is_bytes40_like() {
            self.uses_b40 = true;
            match op {
                BinaryOp::Eq => out.push_str("    (call $b40_eq)\n"),
                BinaryOp::Ne => {
                    out.push_str("    (call $b40_eq)\n    (i64.extend_i32_u (i64.eqz))\n")
                }
                _ => bail!("unsupported binary op {:?} on {:?}", op, ty),
            }
            Ok(())
        } else if ty.is_dynamic() {
            match op {
                BinaryOp::Eq => out.push_str("    (call $str_eq)\n"),
                BinaryOp::Ne => {
                    out.push_str("    (call $str_eq)\n    (i64.extend_i32_u (i64.eqz))\n")
                }
                _ => bail!("unsupported binary op {:?} on string/bytes/array", op),
            }
            Ok(())
        } else {
            // 32-byte wide int (`uint72..uint256`/`int72..int256`) or big-endian `tag32`/`bytes32`/`bytes9..31`
            let signed = ty.is_signed();
            let lt_fn = if ty.is_bytes32_like() {
                if matches!(op, BinaryOp::Lt | BinaryOp::Le | BinaryOp::Gt | BinaryOp::Ge) {
                    self.uses_b32_lt = true;
                }
                "$b32_lt"
            } else if signed {
                "$i256_lt"
            } else {
                "$u256_lt"
            };
            match op {
                BinaryOp::Add => {
                    if unchecked {
                        self.uses_unchecked_wide = true;
                        out.push_str("    (call $u256_add_wrap)\n");
                    } else if signed {
                        out.push_str("    (call $i256_add)\n");
                    } else {
                        out.push_str("    (call $u256_add)\n");
                    }
                    self.emit_wide_width_check(out, ty, unchecked);
                }
                BinaryOp::Sub => {
                    if unchecked {
                        self.uses_unchecked_wide = true;
                        out.push_str("    (call $u256_sub_wrap)\n");
                    } else if signed {
                        out.push_str("    (call $i256_sub)\n");
                    } else {
                        out.push_str("    (call $u256_sub)\n");
                    }
                    self.emit_wide_width_check(out, ty, unchecked);
                }
                BinaryOp::Mul => {
                    if unchecked {
                        self.uses_unchecked_wide = true;
                        out.push_str("    (call $u256_mul_wrap)\n");
                    } else if signed {
                        out.push_str("    (call $i256_mul)\n");
                    } else {
                        out.push_str("    (call $u256_mul)\n");
                    }
                    self.emit_wide_width_check(out, ty, unchecked);
                }
                BinaryOp::Exp => {
                    if signed {
                        bail!("exponentiation `**` requires unsigned integer type");
                    }
                    self.uses_exp = true;
                    if unchecked {
                        self.uses_unchecked_wide = true;
                        out.push_str("    (call $u256_exp_wrap)\n");
                    } else {
                        out.push_str("    (call $u256_exp)\n");
                    }
                    self.emit_wide_width_check(out, ty, unchecked);
                }
                BinaryOp::Div => {
                    if signed {
                        out.push_str("    (call $i256_divmod (i32.const 0))\n");
                    } else {
                        out.push_str("    (call $u256_divmod (i32.const 0))\n");
                    }
                    self.emit_wide_width_check(out, ty, false);
                }
                BinaryOp::Mod => {
                    if signed {
                        out.push_str("    (call $i256_divmod (i32.const 1))\n");
                    } else {
                        out.push_str("    (call $u256_divmod (i32.const 1))\n");
                    }
                    self.emit_wide_width_check(out, ty, false);
                }
                BinaryOp::BitAnd => {
                    self.uses_wide_bit = true;
                    out.push_str("    (call $b32_and)\n");
                }
                BinaryOp::BitOr => {
                    self.uses_wide_bit = true;
                    out.push_str("    (call $b32_or)\n");
                }
                BinaryOp::BitXor => {
                    self.uses_wide_bit = true;
                    out.push_str("    (call $b32_xor)\n");
                }
                BinaryOp::Eq => out.push_str("    (call $b32_eq)\n"),
                BinaryOp::Ne => {
                    out.push_str("    (call $b32_eq)\n    (i64.extend_i32_u (i64.eqz))\n")
                }
                BinaryOp::Lt => {
                    let _ = writeln!(out, "    (call {lt_fn})");
                }
                BinaryOp::Ge => {
                    let _ = writeln!(out, "    (call {lt_fn})\n    (i64.extend_i32_u (i64.eqz))");
                }
                BinaryOp::Gt => {
                    let _ = writeln!(
                        out,
                        "    (local.set $tmp_b)\n    (local.set $tmp_a)\n    (call {lt_fn} (local.get $tmp_b) (local.get $tmp_a))"
                    );
                }
                BinaryOp::Le => {
                    let _ = writeln!(
                        out,
                        "    (local.set $tmp_b)\n    (local.set $tmp_a)\n    (call {lt_fn} (local.get $tmp_b) (local.get $tmp_a))\n    (i64.extend_i32_u (i64.eqz))"
                    );
                }
                _ => bail!("unsupported binary op {:?} on {:?}", op, ty),
            }
            Ok(())
        }
    }

    fn emit_execute(
        &mut self,
        effective_ctor: Option<&ConstructorDecl>,
        err_short: (u32, u32),
        err_unknown: (u32, u32),
        err_trunc: (u32, u32),
        err_trail: (u32, u32),
        err_bool: (u32, u32),
    ) -> Result<String> {
        let mut w = String::new();
        w.push_str(
            r#"  ;; Exported fort:contract@0.1.0 execute(payload: list<u8>) -> result<list<u8>, string>
  (func (export "execute") (param $ptr i32) (param $len i32) (result i32)
    (local $sel i32)
    (local $cur i32)
    (local $end i32)
    (local $slen i32)
    (local $tmp_i32 i32)
    (local $tmp_i64 i64)
    (local $ret_i32 i32)
    (local $ret_i64 i64)
    (local $kbuf i32)
    (global.set $reverted (i32.const 0))
    (global.set $out_ptr (i32.const 0))
    (global.set $out_len (i32.const 0))
    (global.set $call_ptr (local.get $ptr))
    (global.set $call_len (local.get $len))
"#,
        );
        if self.uses_yul {
            w.push_str("    (global.set $evm_mem_base (i32.const 0))\n");
            w.push_str("    (global.set $evm_msize (i32.const 0))\n");
            w.push_str("    (global.set $evm_ret_ptr (i32.const 0))\n");
            w.push_str("    (global.set $evm_ret_len (i32.const 0))\n");
            w.push_str("    (global.set $evm_early_return (i32.const 0))\n");
        }

        let has_fallback = self.contract.fallback.is_some() || self.contract.receive.is_some();
        if has_fallback {
            w.push_str(
                r#"    (local.set $sel (i32.const 0))
    (if (i32.ge_u (local.get $len) (i32.const 4))
      (then
        ;; Big-endian 4-byte FIP-4 selector
        (local.set $sel
          (i32.or
            (i32.or
              (i32.shl (i32.load8_u (local.get $ptr)) (i32.const 24))
              (i32.shl (i32.load8_u offset=1 (local.get $ptr)) (i32.const 16)))
            (i32.or
              (i32.shl (i32.load8_u offset=2 (local.get $ptr)) (i32.const 8))
              (i32.load8_u offset=3 (local.get $ptr)))))
      )
    )
    (local.set $cur (i32.add (local.get $ptr) (i32.const 4)))
    (local.set $end (i32.add (local.get $ptr) (local.get $len)))

    (block $done
"#,
            );
        } else {
            let _ = writeln!(
                w,
                r#"    (if (i32.lt_u (local.get $len) (i32.const 4))
      (then
        (call $set_revert (i32.const {}) (i32.const {}))
        (br_if 0 (i32.const 0))
      )
    )
    (if (global.get $reverted)
      (then
        (i32.store8 (i32.const 32896) (i32.const 1))
        (i32.store (i32.const 32900) (global.get $rev_ptr))
        (i32.store (i32.const 32904) (global.get $rev_len))
        (return (i32.const 32896))
      )
    )
    ;; Big-endian 4-byte FIP-4 selector
    (local.set $sel
      (i32.or
        (i32.or
          (i32.shl (i32.load8_u (local.get $ptr)) (i32.const 24))
          (i32.shl (i32.load8_u offset=1 (local.get $ptr)) (i32.const 16)))
        (i32.or
          (i32.shl (i32.load8_u offset=2 (local.get $ptr)) (i32.const 8))
          (i32.load8_u offset=3 (local.get $ptr)))))
    (local.set $cur (i32.add (local.get $ptr) (i32.const 4)))
    (local.set $end (i32.add (local.get $ptr) (local.get $len)))

    (block $done
"#,
                err_short.0, err_short.1
            );
        }

        let check_no_trailing = |w: &mut String| {
            let _ = writeln!(
                w,
                "        (if (i32.ne (local.get $cur) (local.get $end)) (then (call $set_revert (i32.const {}) (i32.const {})) (br $done)))",
                err_trail.0, err_trail.1
            );
        };

        // 0. Solidity `receive() external payable` dispatch on empty calldata (`len == 0`)
        if let Some(rc) = &self.contract.receive {
            let explicit_accept = rc
                .body
                .as_deref()
                .map(|b| stmts_mention_custody_accept(b, self.contract))
                .unwrap_or(false);
            w.push_str("      (if (i32.eqz (local.get $len)) (then\n");
            if self.slots && !explicit_accept {
                // Bridge Solidity `receive() external payable` automatic value reception to FIP-115 custody!
                self.uses_disclosed_val = true;
                self.uses_custody = true;
                w.push_str("        (if (i64.ne (call $get_has_disclosed_value) (i64.const 0)) (then (drop (call $host_custody_accept))))\n");
            }
            w.push_str("        (if (i32.eqz (global.get $reverted)) (then (call $fn_receive)))\n        (br $done)\n      ))\n");
        }

        // 1. Constructor dispatch (`init(...)` — special-cased opcode 0x00000000, never SHA3-hashed)
        if let Some(ctor) = effective_ctor {
            let tys: Vec<Type> = ctor.params.iter().map(|p| p.ty.clone()).collect();
            let sel = u32::from_be_bytes(fort_crypto::INIT_SELECTOR);
            let _ = writeln!(
                w,
                "      (if (i32.and (i32.ge_u (local.get $len) (i32.const 4)) (i32.eq (local.get $sel) (i32.const {sel}))) (then"
            );
            for (i, ty) in tys.iter().enumerate() {
                self.emit_decode_param(&mut w, ty, 33024 + i * 8, err_trunc, err_bool)?;
            }
            check_no_trailing(&mut w);
            for (i, ty) in tys.iter().enumerate() {
                if val_rep(ty) == ValRep::I64 {
                    let _ = writeln!(w, "        (i64.load (i32.const {}))", 33024 + i * 8);
                } else {
                    let _ = writeln!(w, "        (i32.load (i32.const {}))", 33024 + i * 8);
                }
            }
            w.push_str("        (call $fn_ctor)\n        (br $done)\n      ))\n");
        }

        // 2. Public state variable getters
        for sv in self.contract.state_vars.clone() {
            if sv.visibility != Visibility::Public {
                continue;
            }
            let (keys, ret_ty) = public_getter_signature(&sv);
            let mut leaf_ty = &sv.ty;
            while let Type::Mapping(_, v) = leaf_ty {
                leaf_ty = v;
            }
            let sel = u32::from_be_bytes(fip4_selector(&canonical_signature(&sv.name, &keys)));
            let _ = writeln!(
                w,
                "      (if (i32.and (i32.ge_u (local.get $len) (i32.const 4)) (i32.eq (local.get $sel) (i32.const {sel}))) (then"
            );
            if keys.is_empty() {
                check_no_trailing(&mut w);
                self.emit_state_var_read(&mut w, &sv.name, &sv.ty)?;
            } else {
                for (i, kty) in keys.iter().enumerate() {
                    self.emit_decode_param(&mut w, kty, 33024 + i * 8, err_trunc, err_bool)?;
                }
                check_no_trailing(&mut w);
                if self.slots {
                    self.push_slot(&mut w, &sv.name)?;
                    for (i, kty) in keys.iter().enumerate() {
                        writeln!(
                            w,
                            "    ({}.load (i32.const {}))",
                            wasm_ty(kty),
                            33024 + 8 * i
                        )?;
                        self.map_step(&mut w, kty)?;
                    }
                } else {
                    let (pfx_s, sep_s) = self.mapping_storage_prefix_and_sep(&sv.name);
                    let (pfx_p, pfx_l) = self.intern_str(&pfx_s);
                    let _ = writeln!(
                        w,
                        "        (local.set $kbuf (call $str_from_raw (i32.const {pfx_p}) (i32.const {pfx_l})))"
                    );
                    let multi_dim = keys.len() > 1;
                    for (i, kty) in keys.iter().enumerate() {
                        if i > 0 && !sep_s.is_empty() {
                            let (sep_p, sep_l) = self.intern_str(&sep_s);
                            let _ = writeln!(
                                w,
                                "        (local.set $kbuf (call $key_concat (i32.add (local.get $kbuf) (i32.const 4)) (i32.load (local.get $kbuf)) (i32.const {sep_p}) (i32.const {sep_l})))"
                            );
                        }
                        let slot = 33024 + i * 8;
                        if kty.is_scalar_int() {
                            let _ = writeln!(
                                w,
                                "        (local.set $kbuf (call $key_concat (i32.add (local.get $kbuf) (i32.const 4)) (i32.load (local.get $kbuf)) (i32.const {slot}) (i32.const 8)))"
                            );
                        } else if kty.is_dynamic() {
                            if multi_dim {
                                let _ = writeln!(
                                    w,
                                    "        (local.set $tmp_i32 (i32.load (i32.const {slot})))\n        (local.set $kbuf (call $key_concat (i32.add (local.get $kbuf) (i32.const 4)) (i32.load (local.get $kbuf)) (local.get $tmp_i32) (i32.add (i32.load (local.get $tmp_i32)) (i32.const 4))))"
                                );
                            } else {
                                let _ = writeln!(
                                    w,
                                    "        (local.set $tmp_i32 (i32.load (i32.const {slot})))\n        (local.set $kbuf (call $key_concat (i32.add (local.get $kbuf) (i32.const 4)) (i32.load (local.get $kbuf)) (i32.add (local.get $tmp_i32) (i32.const 4)) (i32.load (local.get $tmp_i32))))"
                                );
                            }
                        } else {
                            let _ = writeln!(
                                w,
                                "        (local.set $kbuf (call $key_concat (i32.add (local.get $kbuf) (i32.const 4)) (i32.load (local.get $kbuf)) (i32.load (i32.const {slot})) (i32.const 32)))"
                            );
                        }
                    }
                    w.push_str("        (local.get $kbuf)\n");
                }
                self.emit_kv_load_from_keybuf(&mut w, leaf_ty)?;
            }
            if *leaf_ty == Type::Timer {
                self.uses_deferred_is_pending = true;
                w.push_str("        (call $host_is_deferred_pending)\n");
            }
            self.emit_encode_return(&mut w, &ret_ty)?;
            w.push_str("        (br $done)\n      ))\n");
        }

        // 3. Explicit external / public functions
        let mut has_supports_iface = false;
        for f in self.contract.functions.clone() {
            if !matches!(f.sig.visibility, Visibility::External | Visibility::Public) {
                continue;
            }
            if f.sig.name == "supportsInterface" {
                has_supports_iface = true;
            }
            let pub_params = public_abi_params(&f.sig);
            let tys: Vec<Type> = pub_params.iter().map(|p| p.ty.clone()).collect();
            let sel = u32::from_be_bytes(fip4_selector(&canonical_signature(&f.sig.name, &tys)));
            let _ = writeln!(
                w,
                "      (if (i32.and (i32.ge_u (local.get $len) (i32.const 4)) (i32.eq (local.get $sel) (i32.const {sel}))) (then"
            );
            for (i, p) in pub_params.iter().enumerate() {
                if f.sig.is_shielded && i + 1 == pub_params.len() && p.ty == Type::Bytes {
                    // `FORLICA-005`: FIP-114 Level 2 trailing `bytes` proof param (with ANY name)
                    // uses a 4-byte u32 LE length prefix (supports >64 KiB KoalaBear STARK proofs).
                    self.emit_decode_l2_proof_param(&mut w, 33024 + i * 8, err_trunc)?;
                } else {
                    self.emit_decode_param(&mut w, &p.ty, 33024 + i * 8, err_trunc, err_bool)?;
                }
            }
            check_no_trailing(&mut w);
            for (i, ty) in tys.iter().enumerate() {
                if val_rep(ty) == ValRep::I64 {
                    let _ = writeln!(w, "        (i64.load (i32.const {}))", 33024 + i * 8);
                } else {
                    let _ = writeln!(w, "        (i32.load (i32.const {}))", 33024 + i * 8);
                }
            }
            let _ = writeln!(w, "        (call $fn_{})", f.sig.name);
            if let Some(rt) = &f.sig.returns {
                if self.uses_yul {
                    let rloc = if val_rep(rt) == ValRep::I64 {
                        "$ret_i64"
                    } else {
                        "$ret_i32"
                    };
                    let _ = writeln!(
                        w,
                        "        (local.set {rloc})\n        (if (i32.eqz (global.get $evm_early_return)) (then\n          (local.get {rloc})"
                    );
                    self.emit_encode_return(&mut w, rt)?;
                    w.push_str("        ))\n");
                } else {
                    self.emit_encode_return(&mut w, rt)?;
                }
            }
            w.push_str("        (br $done)\n      ))\n");
        }

        // 4. Auto-synthesized FRC-165 `supportsInterface(bytes4)` (`0x80ada41b`).
        // `[FORC-M02]` Proxy contracts with `fallback()` forward `supportsInterface` to their
        // implementation unless they explicitly implement `IFRC165`!
        // `FORLICA-012`: Include transitive parent interfaces via `collect_supported_interfaces`.
        let supported_ifaces = collect_supported_interfaces(self.unit, self.contract);
        let explicit_frc165 = supported_ifaces.iter().any(|i| i.name == "IFRC165");
        if !has_supports_iface && !(self.contract.fallback.is_some() && !explicit_frc165) {
            let mut supported_ids: Vec<u32> = vec![0x80ada41b];
            for iface in supported_ifaces {
                let id = u32::from_be_bytes(interface_id_of(iface));
                if !supported_ids.contains(&id) {
                    supported_ids.push(id);
                }
            }
            w.push_str("      (if (i32.and (i32.ge_u (local.get $len) (i32.const 4)) (i32.eq (local.get $sel) (i32.const 0x80ada41b))) (then\n");
            self.emit_decode_param(&mut w, &Type::Bytes4, 33024, err_trunc, err_bool)?;
            check_no_trailing(&mut w);
            w.push_str("        (local.set $ret_i64 (i64.const 0))\n");
            for id in supported_ids {
                let _ = writeln!(
                    w,
                    "        (if (i64.eq (i64.load (i32.const 33024)) (i64.const {id})) (then (local.set $ret_i64 (i64.const 1))))"
                );
            }
            w.push_str("        (local.get $ret_i64)\n");
            self.emit_encode_return(&mut w, &Type::Bool)?;
            w.push_str("        (br $done)\n      ))\n");
        }

        // 4.5. FIP-117 Compiler-Generated Deferred Continuation Opcodes (strictly excluded from public ABI!).
        // Every continuation arm unconditionally verifies `enter-deferred-opcode(op)` and reverts
        // immediately on unauthorized invocation (NEVER falling through to `fallback()`!).
        if !self.deferred_sites.is_empty() {
            let (unauth_p, unauth_l) = self.intern_str("unauthorized deferred opcode invocation");
            for spec in self.deferred_sites.clone() {
                if let Some(g_op) = spec.guard_opcode {
                    let g_op_i32 = g_op as i32;
                    let _ = writeln!(
                        w,
                        "      (if (i32.and (i32.ge_u (local.get $len) (i32.const 4)) (i32.eq (local.get $sel) (i32.const {g_op_i32}))) (then"
                    );
                    let _ = writeln!(
                        w,
                        "        (if (i32.eqz (call $ctx_enter_deferred_opcode (i32.const {g_op_i32}))) (then (call $set_revert (i32.const {unauth_p}) (i32.const {unauth_l})) (br $done)))"
                    );
                    for (i, (_, ty)) in spec.captures.iter().enumerate() {
                        self.emit_decode_param(&mut w, ty, 33024 + i * 8, err_trunc, err_bool)?;
                    }
                    check_no_trailing(&mut w);
                    for (i, (_, ty)) in spec.captures.iter().enumerate() {
                        if val_rep(ty) == ValRep::I64 {
                            let _ = writeln!(w, "        (i64.load (i32.const {}))", 33024 + i * 8);
                        } else {
                            let _ = writeln!(w, "        (i32.load (i32.const {}))", 33024 + i * 8);
                        }
                    }
                    let _ = writeln!(w, "        (call $__defer_guard_{})", spec.index);
                    if self.uses_yul {
                        w.push_str(
                            "        (local.set $ret_i64)\n        (if (i32.eqz (global.get $evm_early_return)) (then\n          (local.get $ret_i64)\n",
                        );
                        self.emit_encode_return(&mut w, &Type::Bool)?;
                        w.push_str("        ))\n");
                    } else {
                        self.emit_encode_return(&mut w, &Type::Bool)?;
                    }
                    w.push_str("        (br $done)\n      ))\n");
                }

                let b_op_i32 = spec.body_opcode as i32;
                let _ = writeln!(
                    w,
                    "      (if (i32.and (i32.ge_u (local.get $len) (i32.const 4)) (i32.eq (local.get $sel) (i32.const {b_op_i32}))) (then"
                );
                let _ = writeln!(
                    w,
                    "        (if (i32.eqz (call $ctx_enter_deferred_opcode (i32.const {b_op_i32}))) (then (call $set_revert (i32.const {unauth_p}) (i32.const {unauth_l})) (br $done)))"
                );
                for (i, (_, ty)) in spec.captures.iter().enumerate() {
                    self.emit_decode_param(&mut w, ty, 33024 + i * 8, err_trunc, err_bool)?;
                }
                check_no_trailing(&mut w);
                for (i, (_, ty)) in spec.captures.iter().enumerate() {
                    if val_rep(ty) == ValRep::I64 {
                        let _ = writeln!(w, "        (i64.load (i32.const {}))", 33024 + i * 8);
                    } else {
                        let _ = writeln!(w, "        (i32.load (i32.const {}))", 33024 + i * 8);
                    }
                }
                let _ = writeln!(w, "        (call $__defer_body_{})", spec.index);
                w.push_str("        (br $done)\n      ))\n");
            }
        }

        // Unknown selector fallback (or FIP-1967 proxy `fallback()` raw-bytes forwarding!)
        if let Some(fb) = self.contract.fallback.clone() {
            w.push_str("      (call $fn_fallback)\n");
            if let Some(rt) = &fb.sig.returns {
                if self.uses_yul {
                    let rloc = if val_rep(rt) == ValRep::I64 {
                        "$ret_i64"
                    } else {
                        "$ret_i32"
                    };
                    let _ = writeln!(
                        w,
                        "      (local.set {rloc})\n      (if (i32.eqz (global.get $evm_early_return)) (then\n        (local.get {rloc})"
                    );
                    if rt.is_dynamic() {
                        w.push_str("        (local.set $ret_i32)\n");
                        w.push_str("        (global.set $out_ptr (i32.add (local.get $ret_i32) (i32.const 4)))\n");
                        w.push_str("        (global.set $out_len (i32.load (local.get $ret_i32)))\n");
                    } else {
                        self.emit_encode_return(&mut w, rt)?;
                    }
                    w.push_str("      ))\n");
                } else if rt.is_dynamic() {
                    // Return raw bytes verbatim without extra ABI length prefix so proxy forwarding is 100% transparent!
                    w.push_str("      (local.set $ret_i32)\n");
                    w.push_str("      (global.set $out_ptr (i32.add (local.get $ret_i32) (i32.const 4)))\n");
                    w.push_str("      (global.set $out_len (i32.load (local.get $ret_i32)))\n");
                } else {
                    self.emit_encode_return(&mut w, rt)?;
                }
            }
            w.push_str("    ) ;; end $done\n");
        } else {
            let _ = writeln!(
                w,
                "      (call $set_revert (i32.const {}) (i32.const {}))\n    ) ;; end $done",
                err_unknown.0, err_unknown.1
            );
        }

        w.push_str(
            r#"
    (if (global.get $reverted)
      (then
        (i32.store8 (i32.const 32896) (i32.const 1))
        (i32.store (i32.const 32900) (global.get $rev_ptr))
        (i32.store (i32.const 32904) (global.get $rev_len))
      )
      (else
        (i32.store8 (i32.const 32896) (i32.const 0))
        (i32.store (i32.const 32900) (global.get $out_ptr))
        (i32.store (i32.const 32904) (global.get $out_len))
      )
    )
    (i32.const 32896)
  )
"#,
        );

        Ok(w)
    }

    fn emit_decode_param(
        &mut self,
        w: &mut String,
        ty: &Type,
        slot: usize,
        err_trunc: (u32, u32),
        err_bool: (u32, u32),
    ) -> Result<()> {
        let check = |w: &mut String, need: usize| {
            let _ = writeln!(
                w,
                "        (if (i32.gt_u (i32.add (local.get $cur) (i32.const {need})) (local.get $end)) (then (call $set_revert (i32.const {}) (i32.const {})) (br $done)))",
                err_trunc.0, err_trunc.1
            );
        };
        // Enforce parameter-slot bounds in BOTH Legacy and Slots modes (`[FORC-C05]`).
        if slot >= 36864 {
            bail!("too many call arguments");
        }
        match ty {
            Type::Bool => {
                check(w, 1);
                let _ = writeln!(
                    w,
                    "        (local.set $tmp_i32 (i32.load8_u (local.get $cur)))\n        (if (i32.gt_u (local.get $tmp_i32) (i32.const 1)) (then (call $set_revert (i32.const {}) (i32.const {})) (br $done)))\n        (i64.store (i32.const {slot}) (i64.extend_i32_u (local.get $tmp_i32)))\n        (local.set $cur (i32.add (local.get $cur) (i32.const 1)))",
                    err_bool.0, err_bool.1
                );
            }
            Type::Uint(8) => {
                check(w, 1);
                let _ = writeln!(
                    w,
                    "        (i64.store (i32.const {slot}) (i64.extend_i32_u (i32.load8_u (local.get $cur))))\n        (local.set $cur (i32.add (local.get $cur) (i32.const 1)))"
                );
            }
            Type::Int(8) => {
                check(w, 1);
                let _ = writeln!(
                    w,
                    "        (i64.store (i32.const {slot}) (i64.load8_s (local.get $cur)))\n        (local.set $cur (i32.add (local.get $cur) (i32.const 1)))"
                );
            }
            Type::Uint(16) => {
                check(w, 2);
                let _ = writeln!(
                    w,
                    "        (i64.store (i32.const {slot}) (i64.load16_u (local.get $cur)))\n        (local.set $cur (i32.add (local.get $cur) (i32.const 2)))"
                );
            }
            Type::Int(16) => {
                check(w, 2);
                let _ = writeln!(
                    w,
                    "        (i64.store (i32.const {slot}) (i64.load16_s (local.get $cur)))\n        (local.set $cur (i32.add (local.get $cur) (i32.const 2)))"
                );
            }
            Type::Uint(32) => {
                check(w, 4);
                let _ = writeln!(
                    w,
                    "        (i64.store (i32.const {slot}) (i64.load32_u (local.get $cur)))\n        (local.set $cur (i32.add (local.get $cur) (i32.const 4)))"
                );
            }
            Type::Int(32) => {
                check(w, 4);
                let _ = writeln!(
                    w,
                    "        (i64.store (i32.const {slot}) (i64.load32_s (local.get $cur)))\n        (local.set $cur (i32.add (local.get $cur) (i32.const 4)))"
                );
            }
            Type::Bytes4 => {
                check(w, 4);
                // Big-endian u32 so `bytes4` matches 0x80ada41b / 0xb03c3088 literals directly!
                let _ = writeln!(
                    w,
                    "        (i64.store (i32.const {slot}) (i64.extend_i32_u (i32.or (i32.or (i32.shl (i32.load8_u (local.get $cur)) (i32.const 24)) (i32.shl (i32.load8_u offset=1 (local.get $cur)) (i32.const 16))) (i32.or (i32.shl (i32.load8_u offset=2 (local.get $cur)) (i32.const 8)) (i32.load8_u offset=3 (local.get $cur))))))\n        (local.set $cur (i32.add (local.get $cur) (i32.const 4)))"
                );
            }
            Type::Uint(64) | Type::Int(64) => {
                check(w, 8);
                let _ = writeln!(
                    w,
                    "        (i64.store (i32.const {slot}) (i64.load (local.get $cur)))\n        (local.set $cur (i32.add (local.get $cur) (i32.const 8)))"
                );
            }
            Type::Uint(bits @ (24 | 40 | 48 | 56)) => {
                let n = (*bits / 8) as usize;
                check(w, n);
                let _ = writeln!(w, "        (local.set $ret_i64 (i64.const 0))");
                for i in 0..n {
                    let sh = i * 8;
                    let _ = writeln!(
                        w,
                        "        (local.set $ret_i64 (i64.or (local.get $ret_i64) (i64.shl (i64.load8_u offset={i} (local.get $cur)) (i64.const {sh}))))"
                    );
                }
                let _ = writeln!(
                    w,
                    "        (i64.store (i32.const {slot}) (local.get $ret_i64))\n        (local.set $cur (i32.add (local.get $cur) (i32.const {n})))"
                );
            }
            Type::Int(bits @ (24 | 40 | 48 | 56)) => {
                let n = (*bits / 8) as usize;
                let s = 64 - *bits;
                check(w, n);
                let _ = writeln!(w, "        (local.set $ret_i64 (i64.const 0))");
                for i in 0..n {
                    let sh = i * 8;
                    let _ = writeln!(
                        w,
                        "        (local.set $ret_i64 (i64.or (local.get $ret_i64) (i64.shl (i64.load8_u offset={i} (local.get $cur)) (i64.const {sh}))))"
                    );
                }
                let _ = writeln!(
                    w,
                    "        (i64.store (i32.const {slot}) (i64.shr_s (i64.shl (local.get $ret_i64) (i64.const {s})) (i64.const {s})))\n        (local.set $cur (i32.add (local.get $cur) (i32.const {n})))"
                );
            }
            Type::Uint(bits @ 72..=248) => {
                let n = (*bits / 8) as usize;
                check(w, n);
                let _ = writeln!(
                    w,
                    "        (local.set $tmp_i32 (call $b32_zero))\n        (call $memcpy (local.get $tmp_i32) (local.get $cur) (i32.const {n}))\n        (i32.store (i32.const {slot}) (local.get $tmp_i32))\n        (local.set $cur (i32.add (local.get $cur) (i32.const {n})))"
                );
            }
            Type::Int(128) => {
                check(w, 16);
                let _ = writeln!(
                    w,
                    "        (local.set $tmp_i32 (call $b32_zero))\n        (call $memcpy (local.get $tmp_i32) (local.get $cur) (i32.const 16))\n        (if (i32.ge_u (i32.load8_u offset=15 (local.get $tmp_i32)) (i32.const 128))\n          (then\n            (i64.store offset=16 (local.get $tmp_i32) (i64.const -1))\n            (i64.store offset=24 (local.get $tmp_i32) (i64.const -1))))\n        (i32.store (i32.const {slot}) (local.get $tmp_i32))\n        (local.set $cur (i32.add (local.get $cur) (i32.const 16)))"
                );
            }
            Type::Int(bits @ 72..=248) => {
                let n = (*bits / 8) as usize;
                self.uses_nonpow2_wide = true;
                check(w, n);
                let _ = writeln!(
                    w,
                    "        (local.set $tmp_i32 (call $b32_zero))\n        (call $memcpy (local.get $tmp_i32) (local.get $cur) (i32.const {n}))\n        (local.set $tmp_i32 (call $i_wide_sext (local.get $tmp_i32) (i32.const {n})))\n        (i32.store (i32.const {slot}) (local.get $tmp_i32))\n        (local.set $cur (i32.add (local.get $cur) (i32.const {n})))"
                );
            }
            Type::Tag40 => {
                // Solid VM native `tag40` contract+chain checksum guard at ABI entry!
                self.uses_verify_tag40 = true;
                self.uses_b40 = true;
                let (tp, tl) = self.err_tag40;
                check(w, 40);
                let _ = writeln!(
                    w,
                    "        (if (i32.eqz (call $host_verify_tag40 (local.get $cur) (i32.const 0) (i32.const 0))) (then (call $set_revert (i32.const {tp}) (i32.const {tl})) (br $done)))\n        (local.set $tmp_i32 (call $b40_zero))\n        (call $memcpy (local.get $tmp_i32) (local.get $cur) (i32.const 40))\n        (i32.store (i32.const {slot}) (local.get $tmp_i32))\n        (local.set $cur (i32.add (local.get $cur) (i32.const 40)))"
                );
            }
            Type::Bytes40 => {
                self.uses_b40 = true;
                check(w, 40);
                let _ = writeln!(
                    w,
                    "        (local.set $tmp_i32 (call $b40_zero))\n        (call $memcpy (local.get $tmp_i32) (local.get $cur) (i32.const 40))\n        (i32.store (i32.const {slot}) (local.get $tmp_i32))\n        (local.set $cur (i32.add (local.get $cur) (i32.const 40)))"
                );
            }
            Type::Uint(256)
            | Type::Int(256)
            | Type::Address
            | Type::Tag32
            | Type::Bytes32
            | Type::Timer
            | Type::ContractRef(_) => {
                check(w, 32);
                let _ = writeln!(
                    w,
                    "        (local.set $tmp_i32 (call $b32_zero))\n        (call $memcpy (local.get $tmp_i32) (local.get $cur) (i32.const 32))\n        (i32.store (i32.const {slot}) (local.get $tmp_i32))\n        (local.set $cur (i32.add (local.get $cur) (i32.const 32)))"
                );
            }
            Type::FixedBytes(n) => {
                let n = *n as usize;
                check(w, n);
                if n <= 8 {
                    let _ = writeln!(w, "        (local.set $ret_i64 (i64.const 0))");
                    for i in 0..n {
                        let sh = (n - 1 - i) * 8;
                        let _ = writeln!(
                            w,
                            "        (local.set $ret_i64 (i64.or (local.get $ret_i64) (i64.shl (i64.load8_u offset={i} (local.get $cur)) (i64.const {sh}))))"
                        );
                    }
                    let _ = writeln!(
                        w,
                        "        (i64.store (i32.const {slot}) (local.get $ret_i64))\n        (local.set $cur (i32.add (local.get $cur) (i32.const {n})))"
                    );
                } else {
                    let _ = writeln!(
                        w,
                        "        (local.set $tmp_i32 (call $b32_zero))\n        (call $memcpy (local.get $tmp_i32) (local.get $cur) (i32.const {n}))\n        (i32.store (i32.const {slot}) (local.get $tmp_i32))\n        (local.set $cur (i32.add (local.get $cur) (i32.const {n})))"
                    );
                }
            }
            Type::String | Type::Bytes => {
                check(w, 2);
                let _ = writeln!(
                    w,
                    "        (local.set $slen (i32.load16_u (local.get $cur)))\n        (local.set $cur (i32.add (local.get $cur) (i32.const 2)))\n        (if (i32.gt_u (i32.add (local.get $cur) (local.get $slen)) (local.get $end)) (then (call $set_revert (i32.const {}) (i32.const {})) (br $done)))\n        (i32.store (i32.const {slot}) (call $str_from_raw (local.get $cur) (local.get $slen)))\n        (local.set $cur (i32.add (local.get $cur) (local.get $slen)))",
                    err_trunc.0, err_trunc.1
                );
            }
            Type::Array(inner) => {
                // FIP-4 dynamic array decoding (`u16 LE count` + `count * elem_bytes`, `[P1-11]`)!
                let elem_bytes = fixed_elem_byte_width(inner)?;
                check(w, 2);
                let _ = writeln!(
                    w,
                    "        (local.set $slen (i32.mul (i32.load16_u (local.get $cur)) (i32.const {elem_bytes})))\n        (local.set $cur (i32.add (local.get $cur) (i32.const 2)))\n        (if (i32.gt_u (i32.add (local.get $cur) (local.get $slen)) (local.get $end)) (then (call $set_revert (i32.const {}) (i32.const {})) (br $done)))",
                    err_trunc.0, err_trunc.1
                );
                if matches!(inner.as_ref(), Type::Tag40) {
                    // Verify every 40-byte `tag40` element in `tag40[]` against `(chain_id, this.address)`!
                    self.uses_verify_tag40 = true;
                    let (tp, tl) = self.err_tag40;
                    let blk = self.next_label("t40a_done");
                    let lp = self.next_label("t40a_lp");
                    let _ = writeln!(
                        w,
                        "        (local.set $tmp_i32 (i32.const 0))\n        (block {blk}\n          (loop {lp}\n            (br_if {blk} (i32.ge_u (local.get $tmp_i32) (local.get $slen)))\n            (if (i32.eqz (call $host_verify_tag40 (i32.add (local.get $cur) (local.get $tmp_i32)) (i32.const 0) (i32.const 0)))\n              (then (call $set_revert (i32.const {tp}) (i32.const {tl})) (br $done)))\n            (local.set $tmp_i32 (i32.add (local.get $tmp_i32) (i32.const 40)))\n            (br {lp})\n          )\n        )"
                    );
                }
                if matches!(inner.as_ref(), Type::Bool) {
                    // [FORC-05] Validate every element byte <= 1 when decoding `bool[]`.
                    let blk = self.next_label("ba_done");
                    let lp = self.next_label("ba_lp");
                    let _ = writeln!(
                        w,
                        "        (local.set $tmp_i32 (i32.const 0))\n        (block {blk}\n          (loop {lp}\n            (br_if {blk} (i32.ge_u (local.get $tmp_i32) (local.get $slen)))\n            (if (i32.gt_u (i32.load8_u (i32.add (local.get $cur) (local.get $tmp_i32))) (i32.const 1))\n              (then (call $set_revert (i32.const {}) (i32.const {})) (br $done)))\n            (local.set $tmp_i32 (i32.add (local.get $tmp_i32) (i32.const 1)))\n            (br {lp})\n          )\n        )",
                        err_bool.0, err_bool.1
                    );
                }
                let _ = writeln!(
                    w,
                    "        (i32.store (i32.const {slot}) (call $str_from_raw (local.get $cur) (local.get $slen)))\n        (local.set $cur (i32.add (local.get $cur) (local.get $slen)))"
                );
            }
            other => bail!("unsupported ABI parameter type {:?}", other),
        }
        Ok(())
    }

    /// Decodes a trailing `FIP-114` Level 2 `zkProof` byte buffer prefixed with a 4-byte `u32 LE`
    /// length (allowing blinded KoalaBear STARK proofs up to `262,400` bytes without overflowing `u16`).
    fn emit_decode_l2_proof_param(
        &mut self,
        w: &mut String,
        slot: usize,
        err_trunc: (u32, u32),
    ) -> Result<()> {
        if slot >= 36864 {
            bail!("too many call arguments");
        }
        let _ = writeln!(
            w,
            "        (if (i32.gt_u (i32.add (local.get $cur) (i32.const 4)) (local.get $end)) (then (call $set_revert (i32.const {}) (i32.const {})) (br $done)))\n        (local.set $slen (i32.load (local.get $cur)))\n        (local.set $cur (i32.add (local.get $cur) (i32.const 4)))\n        (if (i32.or (i32.gt_u (local.get $slen) (i32.const 262400)) (i32.gt_u (i32.add (local.get $cur) (local.get $slen)) (local.get $end))) (then (call $set_revert (i32.const {}) (i32.const {})) (br $done)))\n        (i32.store (i32.const {slot}) (call $str_from_raw (local.get $cur) (local.get $slen)))\n        (local.set $cur (i32.add (local.get $cur) (local.get $slen)))",
            err_trunc.0, err_trunc.1, err_trunc.0, err_trunc.1
        );
        Ok(())
    }

    fn emit_encode_return(&self, w: &mut String, ty: &Type) -> Result<()> {
        match ty {
            Type::Bool | Type::Uint(8) | Type::Int(8) => {
                w.push_str("        (local.set $ret_i64)\n        (local.set $tmp_i32 (call $alloc (i32.const 1)))\n        (i32.store8 (local.get $tmp_i32) (i32.wrap_i64 (local.get $ret_i64)))\n        (global.set $out_ptr (local.get $tmp_i32))\n        (global.set $out_len (i32.const 1))\n");
            }
            Type::Uint(16) | Type::Int(16) => {
                w.push_str("        (local.set $ret_i64)\n        (local.set $tmp_i32 (call $alloc (i32.const 2)))\n        (i64.store16 (local.get $tmp_i32) (local.get $ret_i64))\n        (global.set $out_ptr (local.get $tmp_i32))\n        (global.set $out_len (i32.const 2))\n");
            }
            Type::Uint(32) | Type::Int(32) => {
                w.push_str("        (local.set $ret_i64)\n        (local.set $tmp_i32 (call $alloc (i32.const 4)))\n        (i64.store32 (local.get $tmp_i32) (local.get $ret_i64))\n        (global.set $out_ptr (local.get $tmp_i32))\n        (global.set $out_len (i32.const 4))\n");
            }
            Type::Bytes4 => {
                w.push_str("        (local.set $ret_i64)\n        (local.set $tmp_i32 (call $alloc (i32.const 4)))\n        (i32.store8 (local.get $tmp_i32) (i32.wrap_i64 (i64.shr_u (local.get $ret_i64) (i64.const 24))))\n        (i32.store8 offset=1 (local.get $tmp_i32) (i32.wrap_i64 (i64.shr_u (local.get $ret_i64) (i64.const 16))))\n        (i32.store8 offset=2 (local.get $tmp_i32) (i32.wrap_i64 (i64.shr_u (local.get $ret_i64) (i64.const 8))))\n        (i32.store8 offset=3 (local.get $tmp_i32) (i32.wrap_i64 (local.get $ret_i64)))\n        (global.set $out_ptr (local.get $tmp_i32))\n        (global.set $out_len (i32.const 4))\n");
            }
            Type::Uint(64) | Type::Int(64) => {
                w.push_str("        (local.set $ret_i64)\n        (local.set $tmp_i32 (call $alloc (i32.const 8)))\n        (i64.store (local.get $tmp_i32) (local.get $ret_i64))\n        (global.set $out_ptr (local.get $tmp_i32))\n        (global.set $out_len (i32.const 8))\n");
            }
            Type::Uint(bits @ (24 | 40 | 48 | 56)) | Type::Int(bits @ (24 | 40 | 48 | 56)) => {
                let n = (*bits / 8) as usize;
                let _ = writeln!(
                    w,
                    "        (local.set $ret_i64)\n        (local.set $tmp_i32 (call $alloc (i32.const {n})))"
                );
                for i in 0..n {
                    let sh = i * 8;
                    let _ = writeln!(
                        w,
                        "        (i32.store8 offset={i} (local.get $tmp_i32) (i32.wrap_i64 (i64.shr_u (local.get $ret_i64) (i64.const {sh}))))"
                    );
                }
                let _ = writeln!(
                    w,
                    "        (global.set $out_ptr (local.get $tmp_i32))\n        (global.set $out_len (i32.const {n}))"
                );
            }
            Type::Uint(bits @ 72..=248) | Type::Int(bits @ 72..=248) => {
                let n = (*bits / 8) as usize;
                let _ = writeln!(
                    w,
                    "        (global.set $out_ptr)\n        (global.set $out_len (i32.const {n}))"
                );
            }
            Type::Tag40 | Type::Bytes40 => {
                w.push_str(
                    "        (global.set $out_ptr)\n        (global.set $out_len (i32.const 40))\n",
                );
            }
            Type::Uint(256)
            | Type::Int(256)
            | Type::Address
            | Type::Tag32
            | Type::Bytes32
            | Type::Timer
            | Type::ContractRef(_) => {
                w.push_str(
                    "        (global.set $out_ptr)\n        (global.set $out_len (i32.const 32))\n",
                );
            }
            Type::FixedBytes(n) => {
                let n = *n as usize;
                if n <= 8 {
                    let _ = writeln!(
                        w,
                        "        (local.set $ret_i64)\n        (local.set $tmp_i32 (call $alloc (i32.const {n})))"
                    );
                    for i in 0..n {
                        let sh = (n - 1 - i) * 8;
                        let _ = writeln!(
                            w,
                            "        (i32.store8 offset={i} (local.get $tmp_i32) (i32.wrap_i64 (i64.shr_u (local.get $ret_i64) (i64.const {sh}))))"
                        );
                    }
                    let _ = writeln!(
                        w,
                        "        (global.set $out_ptr (local.get $tmp_i32))\n        (global.set $out_len (i32.const {n}))"
                    );
                } else {
                    let _ = writeln!(
                        w,
                        "        (global.set $out_ptr)\n        (global.set $out_len (i32.const {n}))"
                    );
                }
            }
            Type::Tuple(tys) => {
                // Canonical FIP-4 multi-return encoding: concatenate each element's canonical FIP-4 bytes!
                // Reuse `$kbuf` (already declared as an `i32` local in `execute`) and `$ret_i32` for tuple ptr!
                w.push_str(
                    "        (local.set $ret_i32)\n        (local.set $kbuf (call $str_from_raw (i32.const 0) (i32.const 0)))\n",
                );
                for (i, ety) in tys.iter().enumerate() {
                    let off = i * 8;
                    if val_rep(ety) == ValRep::I64 {
                        let _ = writeln!(w, "        (i64.load offset={off} (local.get $ret_i32))");
                    } else {
                        let _ = writeln!(w, "        (i32.load offset={off} (local.get $ret_i32))");
                    }
                    self.emit_fip4_append_val_in_execute(w, ety)?;
                }
                w.push_str(
                    "        (global.set $out_ptr (i32.add (local.get $kbuf) (i32.const 4)))\n        (global.set $out_len (i32.load (local.get $kbuf)))\n",
                );
            }
            Type::String | Type::Bytes => {
                // FIP-4 dynamic string/bytes output: u16 LE length prefix + raw bytes (`[FORC-02]`)
                let (l16_p, l16_l) = self.err_len16;
                let _ = writeln!(
                    w,
                    "        (local.set $ret_i32)\n        (local.set $slen (i32.load (local.get $ret_i32)))\n        (if (i32.gt_u (local.get $slen) (i32.const 65535)) (then (call $set_revert (i32.const {l16_p}) (i32.const {l16_l})) (br $done)))\n        (local.set $tmp_i32 (call $alloc (i32.add (i32.const 2) (local.get $slen))))\n        (i32.store16 (local.get $tmp_i32) (local.get $slen))\n        (call $memcpy (i32.add (local.get $tmp_i32) (i32.const 2)) (i32.add (local.get $ret_i32) (i32.const 4)) (local.get $slen))\n        (global.set $out_ptr (local.get $tmp_i32))\n        (global.set $out_len (i32.add (i32.const 2) (local.get $slen)))"
                );
            }
            Type::Array(inner) => {
                // FIP-4 dynamic array output: u16 LE element count (= byte_len / elem_bytes) + raw elements (`[P1-11]`, `[FORC-02]`)!
                let elem_bytes = fixed_elem_byte_width(inner)?;
                let (l16_p, l16_l) = self.err_len16;
                let _ = writeln!(
                    w,
                    "        (local.set $ret_i32)\n        (local.set $slen (i32.load (local.get $ret_i32)))\n        (if (i32.gt_u (i32.div_u (local.get $slen) (i32.const {elem_bytes})) (i32.const 65535)) (then (call $set_revert (i32.const {l16_p}) (i32.const {l16_l})) (br $done)))\n        (local.set $tmp_i32 (call $alloc (i32.add (i32.const 2) (local.get $slen))))\n        (i32.store16 (local.get $tmp_i32) (i32.div_u (local.get $slen) (i32.const {elem_bytes})))\n        (call $memcpy (i32.add (local.get $tmp_i32) (i32.const 2)) (i32.add (local.get $ret_i32) (i32.const 4)) (local.get $slen))\n        (global.set $out_ptr (local.get $tmp_i32))\n        (global.set $out_len (i32.add (i32.const 2) (local.get $slen)))"
                );
            }
            other => bail!("unsupported ABI return type {:?}", other),
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // v0.8.0 Helpers: LValue reads, FIP-4 Codec (`abi.encode*`/`decode`), Typed External Calls
    // -----------------------------------------------------------------------

    fn resolve_lvalue_type(&self, lv: &LValue, locals: &HashMap<String, Type>) -> Result<Type> {
        match lv {
            LValue::Var(name) => {
                if let Some(t) = locals.get(name) {
                    Ok(t.clone())
                } else if let Some(sv) = self.state_vars.get(name) {
                    Ok(sv.ty.clone())
                } else {
                    bail!("unknown variable `{name}`")
                }
            }
            LValue::Index { .. } => {
                let (name, is_this, idxs) = flatten_lvalue_indices(lv)?;
                if !is_this {
                    if let Some(Type::Array(inner)) = locals.get(&name) {
                        return Ok((**inner).clone());
                    }
                }
                if let Some(sv) = self.state_vars.get(&name) {
                    let (_, vty) = unwrap_mapping(&sv.ty, idxs.len())?;
                    Ok(vty)
                } else {
                    bail!("unknown indexed target `{name}`")
                }
            }
            LValue::Member { base, field } => {
                if matches!(base.as_ref(), LValue::Var(b) if b == "this") {
                    if let Some(sv) = self.state_vars.get(field) {
                        return Ok(sv.ty.clone());
                    }
                }
                bail!("unresolved member lvalue `.{field}`")
            }
        }
    }

    fn emit_lvalue_read(
        &mut self,
        out: &mut String,
        lv: &LValue,
        locals: &HashMap<String, Type>,
    ) -> Result<Type> {
        match lv {
            LValue::Var(name) => self.emit_expr(out, &Expr::Ident(name.clone()), locals, None),
            LValue::Index { .. } => {
                let (name, is_this, idxs) = flatten_lvalue_indices(lv)?;
                let mut e = if is_this {
                    Expr::Member {
                        object: Box::new(Expr::Ident("this".into())),
                        field: name,
                    }
                } else {
                    Expr::Ident(name)
                };
                for idx in idxs {
                    e = Expr::Index {
                        target: Box::new(e),
                        index: Box::new(idx),
                    };
                }
                self.emit_expr(out, &e, locals, None)
            }
            LValue::Member { base, field } => {
                if matches!(base.as_ref(), LValue::Var(b) if b == "this") {
                    return self.emit_expr(
                        out,
                        &Expr::Member {
                            object: Box::new(Expr::Ident("this".into())),
                            field: field.clone(),
                        },
                        locals,
                        None,
                    );
                }
                bail!("unresolved member lvalue `.{field}`")
            }
        }
    }

    /// Appends raw unprefixed packed bytes of stack-top `ty` onto `buf_loc` (`bytes.concat` / `abi.encodePacked`).
    fn emit_append_packed_bytes(
        &mut self,
        out: &mut String,
        buf_loc: &str,
        ty: &Type,
    ) -> Result<()> {
        match ty {
            Type::String | Type::Bytes => {
                let v = self.alloc_extra_local("pkb", "i32");
                let _ = writeln!(
                    out,
                    "    (local.set {v})\n    (local.set {buf_loc} (call $key_concat (i32.add (local.get {buf_loc}) (i32.const 4)) (i32.load (local.get {buf_loc})) (i32.add (local.get {v}) (i32.const 4)) (i32.load (local.get {v}))))"
                );
            }
            Type::Bool | Type::Uint(8) | Type::Int(8) => {
                let v = self.alloc_extra_local("pk1", "i64");
                let p = self.alloc_extra_local("pkp", "i32");
                let _ = writeln!(
                    out,
                    "    (local.set {v})\n    (local.set {p} (call $alloc (i32.const 1)))\n    (i32.store8 (local.get {p}) (i32.wrap_i64 (local.get {v})))\n    (local.set {buf_loc} (call $key_concat (i32.add (local.get {buf_loc}) (i32.const 4)) (i32.load (local.get {buf_loc})) (local.get {p}) (i32.const 1)))"
                );
            }
            Type::Uint(16) | Type::Int(16) => {
                let v = self.alloc_extra_local("pk2", "i64");
                let p = self.alloc_extra_local("pkp", "i32");
                let _ = writeln!(
                    out,
                    "    (local.set {v})\n    (local.set {p} (call $alloc (i32.const 2)))\n    (i64.store16 (local.get {p}) (local.get {v}))\n    (local.set {buf_loc} (call $key_concat (i32.add (local.get {buf_loc}) (i32.const 4)) (i32.load (local.get {buf_loc})) (local.get {p}) (i32.const 2)))"
                );
            }
            Type::Uint(32) | Type::Int(32) => {
                let v = self.alloc_extra_local("pk4", "i64");
                let p = self.alloc_extra_local("pkp", "i32");
                let _ = writeln!(
                    out,
                    "    (local.set {v})\n    (local.set {p} (call $alloc (i32.const 4)))\n    (i64.store32 (local.get {p}) (local.get {v}))\n    (local.set {buf_loc} (call $key_concat (i32.add (local.get {buf_loc}) (i32.const 4)) (i32.load (local.get {buf_loc})) (local.get {p}) (i32.const 4)))"
                );
            }
            Type::Bytes4 => {
                let v = self.alloc_extra_local("pkb4", "i64");
                let p = self.alloc_extra_local("pkp", "i32");
                let _ = writeln!(
                    out,
                    "    (local.set {v})\n    (local.set {p} (call $alloc (i32.const 4)))\n    (i32.store8 (local.get {p}) (i32.wrap_i64 (i64.shr_u (local.get {v}) (i64.const 24))))\n    (i32.store8 offset=1 (local.get {p}) (i32.wrap_i64 (i64.shr_u (local.get {v}) (i64.const 16))))\n    (i32.store8 offset=2 (local.get {p}) (i32.wrap_i64 (i64.shr_u (local.get {v}) (i64.const 8))))\n    (i32.store8 offset=3 (local.get {p}) (i32.wrap_i64 (local.get {v})))\n    (local.set {buf_loc} (call $key_concat (i32.add (local.get {buf_loc}) (i32.const 4)) (i32.load (local.get {buf_loc})) (local.get {p}) (i32.const 4)))"
                );
            }
            Type::Uint(64) | Type::Int(64) => {
                let v = self.alloc_extra_local("pk8", "i64");
                let p = self.alloc_extra_local("pkp", "i32");
                let _ = writeln!(
                    out,
                    "    (local.set {v})\n    (local.set {p} (call $alloc (i32.const 8)))\n    (i64.store (local.get {p}) (local.get {v}))\n    (local.set {buf_loc} (call $key_concat (i32.add (local.get {buf_loc}) (i32.const 4)) (i32.load (local.get {buf_loc})) (local.get {p}) (i32.const 8)))"
                );
            }
            Type::Uint(bits @ (24 | 40 | 48 | 56)) | Type::Int(bits @ (24 | 40 | 48 | 56)) => {
                let n = (*bits / 8) as usize;
                let v = self.alloc_extra_local("pkn", "i64");
                let p = self.alloc_extra_local("pkp", "i32");
                let _ = writeln!(out, "    (local.set {v})\n    (local.set {p} (call $alloc (i32.const {n})))");
                for i in 0..n {
                    let sh = i * 8;
                    let _ = writeln!(
                        out,
                        "    (i32.store8 offset={i} (local.get {p}) (i32.wrap_i64 (i64.shr_u (local.get {v}) (i64.const {sh}))))"
                    );
                }
                let _ = writeln!(
                    out,
                    "    (local.set {buf_loc} (call $key_concat (i32.add (local.get {buf_loc}) (i32.const 4)) (i32.load (local.get {buf_loc})) (local.get {p}) (i32.const {n})))"
                );
            }
            Type::Uint(bits @ 72..=248) | Type::Int(bits @ 72..=248) => {
                let n = (*bits / 8) as usize;
                let v = self.alloc_extra_local("pkwide", "i32");
                let _ = writeln!(
                    out,
                    "    (local.set {v})\n    (local.set {buf_loc} (call $key_concat (i32.add (local.get {buf_loc}) (i32.const 4)) (i32.load (local.get {buf_loc})) (local.get {v}) (i32.const {n})))"
                );
            }
            Type::Tag40 | Type::Bytes40 => {
                let v = self.alloc_extra_local("pk40", "i32");
                let _ = writeln!(
                    out,
                    "    (local.set {v})\n    (local.set {buf_loc} (call $key_concat (i32.add (local.get {buf_loc}) (i32.const 4)) (i32.load (local.get {buf_loc})) (local.get {v}) (i32.const 40)))"
                );
            }
            Type::Uint(256)
            | Type::Int(256)
            | Type::Address
            | Type::Tag32
            | Type::Bytes32
            | Type::Timer
            | Type::ContractRef(_) => {
                let v = self.alloc_extra_local("pk32", "i32");
                let _ = writeln!(
                    out,
                    "    (local.set {v})\n    (local.set {buf_loc} (call $key_concat (i32.add (local.get {buf_loc}) (i32.const 4)) (i32.load (local.get {buf_loc})) (local.get {v}) (i32.const 32)))"
                );
            }
            Type::FixedBytes(n) => {
                let n = *n as usize;
                if n <= 8 {
                    let v = self.alloc_extra_local("pkfn", "i64");
                    let p = self.alloc_extra_local("pkp", "i32");
                    let _ = writeln!(out, "    (local.set {v})\n    (local.set {p} (call $alloc (i32.const {n})))");
                    for i in 0..n {
                        let sh = (n - 1 - i) * 8;
                        let _ = writeln!(
                            out,
                            "    (i32.store8 offset={i} (local.get {p}) (i32.wrap_i64 (i64.shr_u (local.get {v}) (i64.const {sh}))))"
                        );
                    }
                    let _ = writeln!(
                        out,
                        "    (local.set {buf_loc} (call $key_concat (i32.add (local.get {buf_loc}) (i32.const 4)) (i32.load (local.get {buf_loc})) (local.get {p}) (i32.const {n})))"
                    );
                } else {
                    let v = self.alloc_extra_local("pkf32", "i32");
                    let _ = writeln!(
                        out,
                        "    (local.set {v})\n    (local.set {buf_loc} (call $key_concat (i32.add (local.get {buf_loc}) (i32.const 4)) (i32.load (local.get {buf_loc})) (local.get {v}) (i32.const {n})))"
                    );
                }
            }
            other => bail!("unsupported type {:?} in packed concat/encode", other),
        }
        Ok(())
    }

    /// Appends canonical FIP-4 ABI encoding of stack-top `ty` onto `buf_loc`.
    fn emit_fip4_append_val(&mut self, out: &mut String, buf_loc: &str, ty: &Type) -> Result<()> {
        match ty {
            Type::String | Type::Bytes => {
                let v = self.alloc_extra_local("abid", "i32");
                let hdr = self.alloc_extra_local("abih", "i32");
                let (l16_p, l16_l) = self.err_len16;
                let _ = writeln!(
                    out,
                    "    (local.set {v})\n    (if (i32.gt_u (i32.load (local.get {v})) (i32.const 65535)) (then (call $set_revert (i32.const {l16_p}) (i32.const {l16_l}))))\n    (local.set {hdr} (call $alloc (i32.const 2)))\n    (i32.store16 (local.get {hdr}) (i32.load (local.get {v})))\n    (local.set {buf_loc} (call $key_concat (i32.add (local.get {buf_loc}) (i32.const 4)) (i32.load (local.get {buf_loc})) (local.get {hdr}) (i32.const 2)))\n    (local.set {buf_loc} (call $key_concat (i32.add (local.get {buf_loc}) (i32.const 4)) (i32.load (local.get {buf_loc})) (i32.add (local.get {v}) (i32.const 4)) (i32.load (local.get {v}))))"
                );
                Ok(())
            }
            Type::Array(inner) => {
                let elem_bytes = fixed_elem_byte_width(inner)?;
                let v = self.alloc_extra_local("abia", "i32");
                let cnt = self.alloc_extra_local("abic", "i32");
                let hdr = self.alloc_extra_local("abih", "i32");
                let (l16_p, l16_l) = self.err_len16;
                let _ = writeln!(
                    out,
                    "    (local.set {v})\n    (local.set {cnt} (i32.div_u (i32.load (local.get {v})) (i32.const {elem_bytes})))\n    (if (i32.gt_u (local.get {cnt}) (i32.const 65535)) (then (call $set_revert (i32.const {l16_p}) (i32.const {l16_l}))))\n    (local.set {hdr} (call $alloc (i32.const 2)))\n    (i32.store16 (local.get {hdr}) (local.get {cnt}))\n    (local.set {buf_loc} (call $key_concat (i32.add (local.get {buf_loc}) (i32.const 4)) (i32.load (local.get {buf_loc})) (local.get {hdr}) (i32.const 2)))\n    (local.set {buf_loc} (call $key_concat (i32.add (local.get {buf_loc}) (i32.const 4)) (i32.load (local.get {buf_loc})) (i32.add (local.get {v}) (i32.const 4)) (i32.load (local.get {v}))))"
                );
                Ok(())
            }
            _ => self.emit_append_packed_bytes(out, buf_loc, ty),
        }
    }

    fn emit_fip4_append_l2_proof(&mut self, out: &mut String, buf_loc: &str) -> Result<()> {
        let v = self.alloc_extra_local("abipf", "i32");
        let hdr = self.alloc_extra_local("abiph", "i32");
        let (lpf_p, lpf_l) = self.intern_str("L2 zkProof length exceeds 262400 bytes");
        let _ = writeln!(
            out,
            "    (local.set {v})\n    (if (i32.gt_u (i32.load (local.get {v})) (i32.const 262400)) (then (call $set_revert (i32.const {lpf_p}) (i32.const {lpf_l}))))\n    (local.set {hdr} (call $alloc (i32.const 4)))\n    (i32.store (local.get {hdr}) (i32.load (local.get {v})))\n    (local.set {buf_loc} (call $key_concat (i32.add (local.get {buf_loc}) (i32.const 4)) (i32.load (local.get {buf_loc})) (local.get {hdr}) (i32.const 4)))\n    (local.set {buf_loc} (call $key_concat (i32.add (local.get {buf_loc}) (i32.const 4)) (i32.load (local.get {buf_loc})) (i32.add (local.get {v}) (i32.const 4)) (i32.load (local.get {v}))))"
        );
        Ok(())
    }

    /// Same as `emit_fip4_append_val` using ONLY `execute`'s pre-declared locals (`$kbuf`, `$tmp_i32`, `$ret_i64`, `$slen`).
    fn emit_fip4_append_val_in_execute(&self, w: &mut String, ty: &Type) -> Result<()> {
        match ty {
            Type::Bool | Type::Uint(8) | Type::Int(8) => {
                w.push_str("        (local.set $ret_i64)\n        (local.set $tmp_i32 (call $alloc (i32.const 1)))\n        (i32.store8 (local.get $tmp_i32) (i32.wrap_i64 (local.get $ret_i64)))\n        (local.set $kbuf (call $key_concat (i32.add (local.get $kbuf) (i32.const 4)) (i32.load (local.get $kbuf)) (local.get $tmp_i32) (i32.const 1)))\n");
            }
            Type::Uint(16) | Type::Int(16) => {
                w.push_str("        (local.set $ret_i64)\n        (local.set $tmp_i32 (call $alloc (i32.const 2)))\n        (i64.store16 (local.get $tmp_i32) (local.get $ret_i64))\n        (local.set $kbuf (call $key_concat (i32.add (local.get $kbuf) (i32.const 4)) (i32.load (local.get $kbuf)) (local.get $tmp_i32) (i32.const 2)))\n");
            }
            Type::Uint(32) | Type::Int(32) => {
                w.push_str("        (local.set $ret_i64)\n        (local.set $tmp_i32 (call $alloc (i32.const 4)))\n        (i64.store32 (local.get $tmp_i32) (local.get $ret_i64))\n        (local.set $kbuf (call $key_concat (i32.add (local.get $kbuf) (i32.const 4)) (i32.load (local.get $kbuf)) (local.get $tmp_i32) (i32.const 4)))\n");
            }
            Type::Bytes4 => {
                w.push_str("        (local.set $ret_i64)\n        (local.set $tmp_i32 (call $alloc (i32.const 4)))\n        (i32.store8 (local.get $tmp_i32) (i32.wrap_i64 (i64.shr_u (local.get $ret_i64) (i64.const 24))))\n        (i32.store8 offset=1 (local.get $tmp_i32) (i32.wrap_i64 (i64.shr_u (local.get $ret_i64) (i64.const 16))))\n        (i32.store8 offset=2 (local.get $tmp_i32) (i32.wrap_i64 (i64.shr_u (local.get $ret_i64) (i64.const 8))))\n        (i32.store8 offset=3 (local.get $tmp_i32) (i32.wrap_i64 (local.get $ret_i64)))\n        (local.set $kbuf (call $key_concat (i32.add (local.get $kbuf) (i32.const 4)) (i32.load (local.get $kbuf)) (local.get $tmp_i32) (i32.const 4)))\n");
            }
            Type::Uint(64) | Type::Int(64) => {
                w.push_str("        (local.set $ret_i64)\n        (local.set $tmp_i32 (call $alloc (i32.const 8)))\n        (i64.store (local.get $tmp_i32) (local.get $ret_i64))\n        (local.set $kbuf (call $key_concat (i32.add (local.get $kbuf) (i32.const 4)) (i32.load (local.get $kbuf)) (local.get $tmp_i32) (i32.const 8)))\n");
            }
            Type::Uint(bits @ (24 | 40 | 48 | 56)) | Type::Int(bits @ (24 | 40 | 48 | 56)) => {
                let n = (*bits / 8) as usize;
                let _ = writeln!(
                    w,
                    "        (local.set $ret_i64)\n        (local.set $tmp_i32 (call $alloc (i32.const {n})))"
                );
                for i in 0..n {
                    let sh = i * 8;
                    let _ = writeln!(
                        w,
                        "        (i32.store8 offset={i} (local.get $tmp_i32) (i32.wrap_i64 (i64.shr_u (local.get $ret_i64) (i64.const {sh}))))"
                    );
                }
                let _ = writeln!(
                    w,
                    "        (local.set $kbuf (call $key_concat (i32.add (local.get $kbuf) (i32.const 4)) (i32.load (local.get $kbuf)) (local.get $tmp_i32) (i32.const {n})))"
                );
            }
            Type::Uint(bits @ 72..=248) | Type::Int(bits @ 72..=248) => {
                let n = (*bits / 8) as usize;
                let _ = writeln!(
                    w,
                    "        (local.set $tmp_i32)\n        (local.set $kbuf (call $key_concat (i32.add (local.get $kbuf) (i32.const 4)) (i32.load (local.get $kbuf)) (local.get $tmp_i32) (i32.const {n})))"
                );
            }
            Type::Tag40 | Type::Bytes40 => {
                w.push_str("        (local.set $tmp_i32)\n        (local.set $kbuf (call $key_concat (i32.add (local.get $kbuf) (i32.const 4)) (i32.load (local.get $kbuf)) (local.get $tmp_i32) (i32.const 40)))\n");
            }
            Type::Uint(256)
            | Type::Int(256)
            | Type::Address
            | Type::Tag32
            | Type::Bytes32
            | Type::Timer
            | Type::ContractRef(_) => {
                w.push_str("        (local.set $tmp_i32)\n        (local.set $kbuf (call $key_concat (i32.add (local.get $kbuf) (i32.const 4)) (i32.load (local.get $kbuf)) (local.get $tmp_i32) (i32.const 32)))\n");
            }
            Type::String | Type::Bytes => {
                let (l16_p, l16_l) = self.err_len16;
                let _ = writeln!(
                    w,
                    "        (local.set $tmp_i32)\n        (local.set $slen (i32.load (local.get $tmp_i32)))\n        (if (i32.gt_u (local.get $slen) (i32.const 65535)) (then (call $set_revert (i32.const {l16_p}) (i32.const {l16_l}))))\n        (local.set $cur (call $alloc (i32.const 2)))\n        (i32.store16 (local.get $cur) (local.get $slen))\n        (local.set $kbuf (call $key_concat (i32.add (local.get $kbuf) (i32.const 4)) (i32.load (local.get $kbuf)) (local.get $cur) (i32.const 2)))\n        (local.set $kbuf (call $key_concat (i32.add (local.get $kbuf) (i32.const 4)) (i32.load (local.get $kbuf)) (i32.add (local.get $tmp_i32) (i32.const 4)) (local.get $slen)))"
                );
            }
            Type::FixedBytes(n) => {
                let n = *n as usize;
                if n <= 8 {
                    let _ = writeln!(w, "        (local.set $ret_i64)\n        (local.set $tmp_i32 (call $alloc (i32.const {n})))");
                    for i in 0..n {
                        let sh = (n - 1 - i) * 8;
                        let _ = writeln!(
                            w,
                            "        (i32.store8 offset={i} (local.get $tmp_i32) (i32.wrap_i64 (i64.shr_u (local.get $ret_i64) (i64.const {sh}))))"
                        );
                    }
                    let _ = writeln!(
                        w,
                        "        (local.set $kbuf (call $key_concat (i32.add (local.get $kbuf) (i32.const 4)) (i32.load (local.get $kbuf)) (local.get $tmp_i32) (i32.const {n})))"
                    );
                } else {
                    let _ = writeln!(
                        w,
                        "        (local.set $tmp_i32)\n        (local.set $kbuf (call $key_concat (i32.add (local.get $kbuf) (i32.const 4)) (i32.load (local.get $kbuf)) (local.get $tmp_i32) (i32.const {n})))"
                    );
                }
            }
            other => bail!("unsupported tuple return element type {:?}", other),
        }
        Ok(())
    }

    /// Decodes a canonical FIP-4 value of type `ty` from `(cur_loc..end_loc)` and pushes it onto the stack.
    fn emit_decode_fip4_from_cursor(
        &mut self,
        out: &mut String,
        cur_loc: &str,
        end_loc: &str,
        ty: &Type,
    ) -> Result<()> {
        let (tr_p, tr_l) = self.intern_str("truncated ABI decode buffer");
        let wty = wasm_ty(ty);
        let check_and_push = |out: &mut String, need: usize, body: &str| {
            let _ = writeln!(
                out,
                "    (if (result {wty}) (i32.gt_u (i32.add (local.get {cur_loc}) (i32.const {need})) (local.get {end_loc}))\n      (then\n        (call $set_revert (i32.const {tr_p}) (i32.const {tr_l}))\n        {}\n      )\n      (else\n{body}\n      )\n    )",
                if wty == "i64" { "(i64.const 0)" } else { "(call $b32_zero)" }
            );
        };
        match ty {
            Type::Bool => {
                // `[COMP-H01]` Reject non-canonical bool bytes (> 1) when decoding FIP-4 returns/buffers.
                let (bp, bl) = self.intern_str("invalid bool ABI value");
                let body = format!(
                    "        (local.set $tmp_i64 (i64.load8_u (local.get {cur_loc})))\n        (local.set {cur_loc} (i32.add (local.get {cur_loc}) (i32.const 1)))\n        (if (i64.gt_u (local.get $tmp_i64) (i64.const 1)) (then (call $set_revert (i32.const {bp}) (i32.const {bl})) (local.set $tmp_i64 (i64.const 0))))\n        (local.get $tmp_i64)"
                );
                check_and_push(out, 1, &body);
            }
            Type::Uint(8) => {
                let body = format!(
                    "        (local.set $tmp_i64 (i64.load8_u (local.get {cur_loc})))\n        (local.set {cur_loc} (i32.add (local.get {cur_loc}) (i32.const 1)))\n        (local.get $tmp_i64)"
                );
                check_and_push(out, 1, &body);
            }
            Type::Int(8) => {
                let body = format!(
                    "        (local.set $tmp_i64 (i64.load8_s (local.get {cur_loc})))\n        (local.set {cur_loc} (i32.add (local.get {cur_loc}) (i32.const 1)))\n        (local.get $tmp_i64)"
                );
                check_and_push(out, 1, &body);
            }
            Type::Uint(16) => {
                let body = format!(
                    "        (local.set $tmp_i64 (i64.load16_u (local.get {cur_loc})))\n        (local.set {cur_loc} (i32.add (local.get {cur_loc}) (i32.const 2)))\n        (local.get $tmp_i64)"
                );
                check_and_push(out, 2, &body);
            }
            Type::Int(16) => {
                let body = format!(
                    "        (local.set $tmp_i64 (i64.load16_s (local.get {cur_loc})))\n        (local.set {cur_loc} (i32.add (local.get {cur_loc}) (i32.const 2)))\n        (local.get $tmp_i64)"
                );
                check_and_push(out, 2, &body);
            }
            Type::Uint(32) => {
                let body = format!(
                    "        (local.set $tmp_i64 (i64.load32_u (local.get {cur_loc})))\n        (local.set {cur_loc} (i32.add (local.get {cur_loc}) (i32.const 4)))\n        (local.get $tmp_i64)"
                );
                check_and_push(out, 4, &body);
            }
            Type::Int(32) => {
                let body = format!(
                    "        (local.set $tmp_i64 (i64.load32_s (local.get {cur_loc})))\n        (local.set {cur_loc} (i32.add (local.get {cur_loc}) (i32.const 4)))\n        (local.get $tmp_i64)"
                );
                check_and_push(out, 4, &body);
            }
            Type::Bytes4 => {
                let body = format!(
                    "        (local.set $tmp_i64 (i64.extend_i32_u (i32.or (i32.shl (i32.load8_u (local.get {cur_loc})) (i32.const 24)) (i32.or (i32.shl (i32.load8_u offset=1 (local.get {cur_loc})) (i32.const 16)) (i32.or (i32.shl (i32.load8_u offset=2 (local.get {cur_loc})) (i32.const 8)) (i32.load8_u offset=3 (local.get {cur_loc})))))))\n        (local.set {cur_loc} (i32.add (local.get {cur_loc}) (i32.const 4)))\n        (local.get $tmp_i64)"
                );
                check_and_push(out, 4, &body);
            }
            Type::Uint(64) | Type::Int(64) => {
                let body = format!(
                    "        (local.set $tmp_i64 (i64.load (local.get {cur_loc})))\n        (local.set {cur_loc} (i32.add (local.get {cur_loc}) (i32.const 8)))\n        (local.get $tmp_i64)"
                );
                check_and_push(out, 8, &body);
            }
            Type::Uint(bits @ (24 | 40 | 48 | 56)) => {
                let n = (*bits / 8) as usize;
                let mut expr = "(i64.const 0)".to_string();
                for i in 0..n {
                    let sh = i * 8;
                    let byte_load = format!(
                        "(i64.shl (i64.load8_u offset={i} (local.get {cur_loc})) (i64.const {sh}))"
                    );
                    expr = format!("(i64.or {expr} {byte_load})");
                }
                let body = format!(
                    "        (local.set $tmp_i64 {expr})\n        (local.set {cur_loc} (i32.add (local.get {cur_loc}) (i32.const {n})))\n        (local.get $tmp_i64)"
                );
                check_and_push(out, n, &body);
            }
            Type::Int(bits @ (24 | 40 | 48 | 56)) => {
                let n = (*bits / 8) as usize;
                let s = 64 - *bits;
                let mut expr = "(i64.const 0)".to_string();
                for i in 0..n {
                    let sh = i * 8;
                    let byte_load = format!(
                        "(i64.shl (i64.load8_u offset={i} (local.get {cur_loc})) (i64.const {sh}))"
                    );
                    expr = format!("(i64.or {expr} {byte_load})");
                }
                let body = format!(
                    "        (local.set $tmp_i64 (i64.shr_s (i64.shl {expr} (i64.const {s})) (i64.const {s})))\n        (local.set {cur_loc} (i32.add (local.get {cur_loc}) (i32.const {n})))\n        (local.get $tmp_i64)"
                );
                check_and_push(out, n, &body);
            }
            Type::Uint(bits @ 72..=248) => {
                let n = (*bits / 8) as usize;
                let body = format!(
                    "        (local.set $tmp_i32 (call $b32_zero))\n        (call $memcpy (local.get $tmp_i32) (local.get {cur_loc}) (i32.const {n}))\n        (local.set {cur_loc} (i32.add (local.get {cur_loc}) (i32.const {n})))\n        (local.get $tmp_i32)"
                );
                check_and_push(out, n, &body);
            }
            Type::Int(128) => {
                // `[COMP-C03]` Sign-extend negative `int128` values into upper 16 bytes of 32-byte representation!
                let body = format!(
                    "        (local.set $tmp_i32 (call $b32_zero))\n        (call $memcpy (local.get $tmp_i32) (local.get {cur_loc}) (i32.const 16))\n        (if (i32.ge_u (i32.load8_u offset=15 (local.get $tmp_i32)) (i32.const 128))\n          (then\n            (i64.store offset=16 (local.get $tmp_i32) (i64.const -1))\n            (i64.store offset=24 (local.get $tmp_i32) (i64.const -1))))\n        (local.set {cur_loc} (i32.add (local.get {cur_loc}) (i32.const 16)))\n        (local.get $tmp_i32)"
                );
                check_and_push(out, 16, &body);
            }
            Type::Int(bits @ 72..=248) => {
                let n = (*bits / 8) as usize;
                self.uses_nonpow2_wide = true;
                let body = format!(
                    "        (local.set $tmp_i32 (call $b32_zero))\n        (call $memcpy (local.get $tmp_i32) (local.get {cur_loc}) (i32.const {n}))\n        (local.set $tmp_i32 (call $i_wide_sext (local.get $tmp_i32) (i32.const {n})))\n        (local.set {cur_loc} (i32.add (local.get {cur_loc}) (i32.const {n})))\n        (local.get $tmp_i32)"
                );
                check_and_push(out, n, &body);
            }
            Type::Tag40 => {
                self.uses_verify_tag40 = true;
                self.uses_b40 = true;
                let (tp, tl) = self.err_tag40;
                let body = format!(
                    "        (local.set $tmp_i32 (call $b40_zero))\n        (call $memcpy (local.get $tmp_i32) (local.get {cur_loc}) (i32.const 40))\n        (local.set {cur_loc} (i32.add (local.get {cur_loc}) (i32.const 40)))\n        (if (i32.eqz (call $host_verify_tag40 (local.get $tmp_i32) (i32.const 0) (i32.const 0))) (then (call $set_revert (i32.const {tp}) (i32.const {tl}))))\n        (local.get $tmp_i32)"
                );
                check_and_push(out, 40, &body);
            }
            Type::Bytes40 => {
                self.uses_b40 = true;
                let body = format!(
                    "        (local.set $tmp_i32 (call $b40_zero))\n        (call $memcpy (local.get $tmp_i32) (local.get {cur_loc}) (i32.const 40))\n        (local.set {cur_loc} (i32.add (local.get {cur_loc}) (i32.const 40)))\n        (local.get $tmp_i32)"
                );
                check_and_push(out, 40, &body);
            }
            Type::Uint(256)
            | Type::Int(256)
            | Type::Address
            | Type::Tag32
            | Type::Bytes32
            | Type::Timer
            | Type::ContractRef(_) => {
                let body = format!(
                    "        (local.set $tmp_i32 (call $b32_zero))\n        (call $memcpy (local.get $tmp_i32) (local.get {cur_loc}) (i32.const 32))\n        (local.set {cur_loc} (i32.add (local.get {cur_loc}) (i32.const 32)))\n        (local.get $tmp_i32)"
                );
                check_and_push(out, 32, &body);
            }
            Type::String | Type::Bytes => {
                let sl = self.alloc_extra_local("dsl", "i32");
                let _ = writeln!(
                    out,
                    "    (if (result i32) (i32.gt_u (i32.add (local.get {cur_loc}) (i32.const 2)) (local.get {end_loc}))\n      (then (call $set_revert (i32.const {tr_p}) (i32.const {tr_l})) (call $str_from_raw (i32.const 0) (i32.const 0)))\n      (else\n        (local.set {sl} (i32.load16_u (local.get {cur_loc})))\n        (local.set {cur_loc} (i32.add (local.get {cur_loc}) (i32.const 2)))\n        (if (result i32) (i32.gt_u (i32.add (local.get {cur_loc}) (local.get {sl})) (local.get {end_loc}))\n          (then (call $set_revert (i32.const {tr_p}) (i32.const {tr_l})) (call $str_from_raw (i32.const 0) (i32.const 0)))\n          (else\n            (local.set $tmp_i32 (call $str_from_raw (local.get {cur_loc}) (local.get {sl})))\n            (local.set {cur_loc} (i32.add (local.get {cur_loc}) (local.get {sl})))\n            (local.get $tmp_i32)))))"
                );
            }
            Type::FixedBytes(n) => {
                let n = *n as usize;
                if n <= 8 {
                    let mut expr = "(i64.const 0)".to_string();
                    for i in 0..n {
                        let sh = (n - 1 - i) * 8;
                        let byte_load = format!(
                            "(i64.shl (i64.load8_u offset={i} (local.get {cur_loc})) (i64.const {sh}))"
                        );
                        expr = format!("(i64.or {expr} {byte_load})");
                    }
                    let body = format!(
                        "        (local.set $tmp_i64 {expr})\n        (local.set {cur_loc} (i32.add (local.get {cur_loc}) (i32.const {n})))\n        (local.get $tmp_i64)"
                    );
                    check_and_push(out, n, &body);
                } else {
                    let body = format!(
                        "        (local.set $tmp_i32 (call $b32_zero))\n        (call $memcpy (local.get $tmp_i32) (local.get {cur_loc}) (i32.const {n}))\n        (local.set {cur_loc} (i32.add (local.get {cur_loc}) (i32.const {n})))\n        (local.get $tmp_i32)"
                    );
                    check_and_push(out, n, &body);
                }
            }
            other => bail!("unsupported type {:?} in FIP-4 buffer decode", other),
        }
        Ok(())
    }

    fn resolve_external_method_sig(&self, target_type: &str, method: &str) -> Option<FunctionSig> {
        if let Some(iface) = self.unit.interfaces.iter().find(|i| i.name == target_type) {
            if let Some(f) = iface.functions.iter().find(|f| f.name == method) {
                return Some(f.clone());
            }
        }
        if let Some(c) = self.unit.contracts.iter().find(|c| c.name == target_type) {
            if let Some(f) = c.functions.iter().find(|f| f.sig.name == method) {
                return Some(f.sig.clone());
            }
            if let Some(sv) = c
                .state_vars
                .iter()
                .find(|s| s.name == method && s.visibility == Visibility::Public)
            {
                let (keys, ret) = public_getter_signature(sv);
                return Some(FunctionSig {
                    name: sv.name.clone(),
                    params: keys
                        .into_iter()
                        .enumerate()
                        .map(|(i, ty)| Param {
                            ty,
                            name: format!("k{i}"),
                            is_private: false,
                            is_storage_ref: false,
                        })
                        .collect(),
                    visibility: Visibility::Public,
                    mutability: Mutability::View,
                    returns: Some(ret),
                    return_names: vec![],
                    return_storage_refs: vec![],
                    is_shielded: false,
                    is_virtual: false,
                    is_override: false,
                    override_bases: vec![],
                    modifiers: vec![],
                });
            }
        }
        if method == "supportsInterface" {
            return Some(FunctionSig {
                name: "supportsInterface".into(),
                params: vec![Param {
                    ty: Type::Bytes4,
                    name: "interfaceId".into(),
                    is_private: false,
                    is_storage_ref: false,
                }],
                visibility: Visibility::External,
                mutability: Mutability::View,
                returns: Some(Type::Bool),
                return_names: vec![],
                return_storage_refs: vec![],
                is_shielded: false,
                is_virtual: false,
                is_override: false,
                override_bases: vec![],
                modifiers: vec![],
            });
        }
        None
    }

    fn emit_noteset_method(
        &mut self,
        out: &mut String,
        obj_name: &str,
        method_name: &str,
        args: &[Expr],
        locals: &HashMap<String, Type>,
    ) -> Result<Type> {
        self.uses_shielded_mapping = true;
        self.uses_poseidon2_compress = true;
        let emit_base = |cg: &mut Self, out: &mut String| -> Result<()> {
            if cg.slots {
                let f = cg
                    .layout
                    .iter()
                    .find(|f| f.name == obj_name)
                    .context("missing noteset layout slot")?;
                let _ = writeln!(out, "    (i64.const {})", f.slot);
            } else {
                let pfx = format!("sm:{obj_name}:");
                let (pp, pl) = cg.intern_str(&pfx);
                let _ = writeln!(out, "    (i32.const {pp}) (i32.const {pl})");
            }
            Ok(())
        };
        match method_name {
            "root" => {
                self.check_can_read_state("noteset .root()")?;
                if !args.is_empty() {
                    bail!("{obj_name}.root() expects 0 arguments");
                }
                emit_base(self, out)?;
                out.push_str(if self.slots {
                    "    (call $smap_root)\n"
                } else {
                    "    (call $smap_root_kv)\n"
                });
                Ok(Type::Bytes32)
            }
            "nextIndex" => {
                self.check_can_read_state("noteset .nextIndex()")?;
                if !args.is_empty() {
                    bail!("{obj_name}.nextIndex() expects 0 arguments");
                }
                emit_base(self, out)?;
                out.push_str(if self.slots {
                    "    (call $smap_next_index)\n"
                } else {
                    "    (call $smap_next_index_kv)\n"
                });
                Ok(Type::Uint(64))
            }
            "epoch" => {
                self.check_can_read_state("noteset .epoch()")?;
                if !args.is_empty() {
                    bail!("{obj_name}.epoch() expects 0 arguments");
                }
                emit_base(self, out)?;
                out.push_str(if self.slots {
                    "    (call $smap_epoch)\n"
                } else {
                    "    (call $smap_epoch_kv)\n"
                });
                Ok(Type::Uint(64))
            }
            "isValidRoot" => {
                self.check_can_read_state("noteset .isValidRoot()")?;
                if args.len() != 1 {
                    bail!("{obj_name}.isValidRoot(bytes32) expects 1 argument");
                }
                emit_base(self, out)?;
                let t0 = self.emit_expr(out, &args[0], locals, Some(&Type::Bytes32))?;
                self.emit_coerce(out, &t0, &Type::Bytes32)?;
                out.push_str(if self.slots {
                    "    (call $smap_is_valid_root)\n"
                } else {
                    "    (call $smap_is_valid_root_kv)\n"
                });
                Ok(Type::Bool)
            }
            "isNullified" => {
                self.check_can_read_state("noteset .isNullified()")?;
                if args.len() != 1 {
                    bail!("{obj_name}.isNullified(bytes32) expects 1 argument");
                }
                emit_base(self, out)?;
                let t0 = self.emit_expr(out, &args[0], locals, Some(&Type::Bytes32))?;
                self.emit_coerce(out, &t0, &Type::Bytes32)?;
                out.push_str(if self.slots {
                    "    (call $smap_is_nullified)\n"
                } else {
                    "    (call $smap_is_nullified_kv)\n"
                });
                Ok(Type::Bool)
            }
            "nullify" => {
                self.check_can_write_state("noteset .nullify()")?;
                if args.len() != 1 {
                    bail!("{obj_name}.nullify(bytes32) expects 1 argument");
                }
                emit_base(self, out)?;
                let t0 = self.emit_expr(out, &args[0], locals, Some(&Type::Bytes32))?;
                self.emit_coerce(out, &t0, &Type::Bytes32)?;
                out.push_str(if self.slots {
                    "    (call $smap_nullify)\n"
                } else {
                    "    (call $smap_nullify_kv)\n"
                });
                Ok(Type::Void)
            }
            "insert" => {
                self.check_can_write_state("noteset .insert()")?;
                if args.len() != 1 {
                    bail!("{obj_name}.insert(bytes32) expects 1 argument");
                }
                emit_base(self, out)?;
                let t0 = self.emit_expr(out, &args[0], locals, Some(&Type::Bytes32))?;
                self.emit_coerce(out, &t0, &Type::Bytes32)?;
                out.push_str(if self.slots {
                    "    (call $smap_insert)\n"
                } else {
                    "    (call $smap_insert_kv)\n"
                });
                Ok(Type::Bytes32)
            }
            other => bail!(
                "unknown `noteset` method `{obj_name}.{other}()` \
                 (supported: root, nextIndex, epoch, isValidRoot, isNullified, nullify, insert)"
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_typed_external_call(
        &mut self,
        out: &mut String,
        receiver: &Expr,
        target_type: &str,
        method: &str,
        value_opt: Option<&Expr>,
        gas_opt: Option<&Expr>,
        args: &[Expr],
        locals: &HashMap<String, Type>,
        catch_err: bool,
    ) -> Result<Type> {
        let sig = self
            .resolve_external_method_sig(target_type, method)
            .ok_or_else(|| anyhow!("unknown external method `{target_type}.{method}()`"))?;
        // `[COMP-M03]` Reject attaching value to `view` or `pure` external calls!
        if value_opt.is_some() && matches!(sig.mutability, Mutability::View | Mutability::Pure) {
            bail!(
                "cannot attach `{{value: ...}}` to `{}` external method `{target_type}.{method}()`",
                if sig.mutability == Mutability::View { "view" } else { "pure" }
            );
        }
        let is_static = matches!(sig.mutability, Mutability::View | Mutability::Pure);
        if is_static {
            self.check_can_read_state("external static-call")?;
            if gas_opt.is_some() {
                self.uses_static_call_gas = true;
            } else {
                self.uses_static_call = true;
            }
        } else {
            self.check_can_write_state("external call-contract")?;
            if gas_opt.is_some() {
                self.uses_call_contract_gas = true;
            } else {
                self.uses_call_contract = true;
            }
        }
        let pub_params = public_abi_params(&sig);
        if args.len() != pub_params.len() {
            bail!(
                "`{target_type}.{method}` expects {} argument(s), got {}",
                pub_params.len(),
                args.len()
            );
        }

        // 1. Evaluate receiver contract address (MUST be 32B `address`/`ContractRef`, never `tag40`)
        let rty = self.emit_expr(out, receiver, locals, Some(&Type::Address))?;
        self.emit_coerce(out, &rty, &Type::Address)?;
        let addr_loc = self.alloc_extra_local("ext_addr", "i32");
        let _ = writeln!(out, "    (local.set {addr_loc})");
        if self.uses_yul {
            let crt = self.current_ret_ty.clone();
            self.emit_revert_guard(out, crt.as_ref());
        }

        // 2. Build FIP-4 calldata buffer: `selector(4) || arg0 || arg1 || ...`
        let ptys: Vec<Type> = pub_params.iter().map(|p| p.ty.clone()).collect();
        let sel = fip4_selector(&canonical_signature(&sig.name, &ptys));
        let (sp, sl) = self.intern_bytes(&sel);
        let pl_loc = self.alloc_extra_local("ext_pl", "i32");
        let _ = writeln!(
            out,
            "    (local.set {pl_loc} (call $str_from_raw (i32.const {sp}) (i32.const {sl})))"
        );
        for (i, (a, p)) in args.iter().zip(pub_params.iter()).enumerate() {
            if p.ty == Type::Tag40 {
                // Cross-contract `tag40` safety:
                // - `bytes40` (external tag designated for callee): pass verbatim 40B; callee verifies via Solid VM!
                // - `address` / `ContractRef` (e.g. `this.address`): auto-derive callee-bound `tag40` via Solid VM `derive-tag40(addr, callee)`!
                // - local `tag40` (bound to `this.address`): REJECT at compile time so a caller can NEVER pass a wrong-contract tag!
                let aty = self.emit_expr(out, a, locals, Some(&Type::Bytes40))?;
                if self.uses_yul {
                    let crt = self.current_ret_ty.clone();
                    self.emit_revert_guard(out, crt.as_ref());
                }
                match aty {
                    Type::Bytes40 => {
                        self.emit_fip4_append_val(out, &pl_loc, &Type::Bytes40)?;
                    }
                    Type::Address | Type::ContractRef(_) | Type::Tag32 => {
                        self.uses_derive_tag40 = true;
                        self.uses_b40 = true;
                        let _ = writeln!(
                            out,
                            "    (local.get {addr_loc})\n    (i32.const 32)\n    (call $host_derive_tag40)"
                        );
                        self.emit_fip4_append_val(out, &pl_loc, &Type::Bytes40)?;
                    }
                    Type::Tag40 => bail!(
                        "cannot pass local `tag40` (bound to `this.address`) as argument to `{target_type}.{method}()`; pass a `bytes40` external tag or `tag40.forContract(addr, target)`"
                    ),
                    other => bail!(
                        "expected `bytes40` or `address` for external `tag40` parameter of `{target_type}.{method}()`, found {:?}",
                        other
                    ),
                }
                continue;
            }
            let aty = self.emit_expr(out, a, locals, Some(&p.ty))?;
            self.emit_coerce(out, &aty, &p.ty)?;
            if self.uses_yul {
                let crt = self.current_ret_ty.clone();
                self.emit_revert_guard(out, crt.as_ref());
            }
            // `FORLICA-005`: Only `shielded` signatures encode their trailing `bytes` proof
            // parameter with a 4-byte `u32` LE length prefix (regardless of parameter name).
            if sig.is_shielded && i + 1 == pub_params.len() && p.ty == Type::Bytes {
                self.emit_fip4_append_l2_proof(out, &pl_loc)?;
            } else {
                self.emit_fip4_append_val(out, &pl_loc, &p.ty)?;
            }
        }

        // 3. Emit host `static-call` / `call-contract` (or `*-gas` when `{gas: g}` is specified, `FORLICA-014`)
        let gas_loc = if let Some(ge) = gas_opt {
            let gty = self.emit_expr(out, ge, locals, Some(&Type::Uint(64)))?;
            self.emit_coerce(out, &gty, &Type::Uint(64))?;
            let gl = self.alloc_extra_local("ext_gas", "i64");
            let _ = writeln!(out, "    (local.set {gl})");
            Some(gl)
        } else {
            None
        };
        let catch_flag = if catch_err { 1 } else { 0 };
        let res_buf_loc = self.alloc_extra_local("ext_res", "i32");
        if is_static {
            if let Some(gl) = gas_loc {
                let _ = writeln!(
                    out,
                    "    (local.set {res_buf_loc} (call $host_static_call_gas (local.get {addr_loc}) (local.get {pl_loc}) (local.get {gl}) (i32.const {catch_flag})))"
                );
            } else {
                let _ = writeln!(
                    out,
                    "    (local.set {res_buf_loc} (call $host_static_call (local.get {addr_loc}) (local.get {pl_loc}) (i32.const {catch_flag})))"
                );
            }
        } else {
            let val_loc = self.alloc_extra_local("ext_val", "i32");
            if let Some(ve) = value_opt {
                let vty = self.emit_expr(out, ve, locals, Some(&Type::Uint(128)))?;
                self.emit_coerce(out, &vty, &Type::Uint(128))?;
                let _ = writeln!(out, "    (local.set {val_loc})");
            } else {
                let _ = writeln!(out, "    (local.set {val_loc} (i32.const 0))");
            }
            if let Some(gl) = gas_loc {
                let _ = writeln!(
                    out,
                    "    (local.set {res_buf_loc} (call $host_call_contract_gas (local.get {addr_loc}) (local.get {pl_loc}) (local.get {val_loc}) (local.get {gl}) (i32.const {catch_flag})))"
                );
            } else {
                let _ = writeln!(
                    out,
                    "    (local.set {res_buf_loc} (call $host_call_contract (local.get {addr_loc}) (local.get {pl_loc}) (local.get {val_loc}) (i32.const {catch_flag})))"
                );
            }
        }

        if catch_err {
            // Return raw buffer pointer directly for `Stmt::TryCatch`
            let _ = writeln!(out, "    (local.get {res_buf_loc})");
            return Ok(sig.returns.unwrap_or(Type::Void));
        }

        // 4. Decode returned FIP-4 bytes into `sig.returns` (callee `tag40` becomes `bytes40` verified against callee `addr_loc`)
        let Some(raw_ret_ty) = sig.returns else {
            return Ok(Type::Void);
        };
        let map_ext_ret = |t: &Type| -> Type {
            match t {
                Type::Tag40 => Type::Bytes40,
                Type::Tuple(ts) => Type::Tuple(
                    ts.iter()
                        .map(|x| if *x == Type::Tag40 { Type::Bytes40 } else { x.clone() })
                        .collect(),
                ),
                other => other.clone(),
            }
        };
        let ret_ty = map_ext_ret(&raw_ret_ty);
        let cur_loc = self.alloc_extra_local("ext_cur", "i32");
        let end_loc = self.alloc_extra_local("ext_end", "i32");
        let (trail_p, trail_l) = self.intern_str("trailing external return bytes");
        let _ = writeln!(
            out,
            "    (local.set {cur_loc} (i32.add (local.get {res_buf_loc}) (i32.const 4)))\n    (local.set {end_loc} (i32.add (local.get {cur_loc}) (i32.load (local.get {res_buf_loc}))))"
        );
        if let Type::Tuple(ref elem_tys) = ret_ty {
            let tup_loc = self.alloc_extra_local("ext_tup", "i32");
            let _ = writeln!(
                out,
                "    (local.set {tup_loc} (call $alloc (i32.const {})))",
                elem_tys.len() * 8
            );
            for (i, et) in elem_tys.iter().enumerate() {
                let off = i * 8;
                self.emit_decode_fip4_from_cursor(out, &cur_loc, &end_loc, et)?;
                if val_rep(et) == ValRep::I64 {
                    let vl = self.alloc_extra_local("etv64", "i64");
                    let _ = writeln!(out, "    (local.set {vl})\n    (i64.store offset={off} (local.get {tup_loc}) (local.get {vl}))");
                } else {
                    let vl = self.alloc_extra_local("etv32", "i32");
                    let _ = writeln!(out, "    (local.set {vl})\n    (i32.store offset={off} (local.get {tup_loc}) (local.get {vl}))");
                }
            }
            let _ = writeln!(
                out,
                "    (if (i32.and (i32.eqz (global.get $reverted)) (i32.ne (local.get {cur_loc}) (local.get {end_loc})))\n      (then (call $set_revert (i32.const {trail_p}) (i32.const {trail_l}))))\n    (local.get {tup_loc})"
            );
        } else {
            self.emit_decode_fip4_from_cursor(out, &cur_loc, &end_loc, &ret_ty)?;
            let rloc = self.alloc_extra_local("ext_rv", wasm_ty(&ret_ty));
            let _ = writeln!(
                out,
                "    (local.set {rloc})\n    (if (i32.and (i32.eqz (global.get $reverted)) (i32.ne (local.get {cur_loc}) (local.get {end_loc})))\n      (then (call $set_revert (i32.const {trail_p}) (i32.const {trail_l}))))\n    (local.get {rloc})"
            );
        }
        Ok(ret_ty)
    }

    fn emit_try_external_call(
        &mut self,
        out: &mut String,
        call: &Expr,
        locals: &HashMap<String, Type>,
    ) -> Result<(String, Option<Type>)> {
        let buf_loc = self.alloc_extra_local("try_buf", "i32");
        match call {
            Expr::MethodCall {
                receiver,
                method,
                value_opt,
                gas_opt,
                args,
            } => {
                let recv_ty = self
                    .infer_expr_type(receiver, locals)
                    .ok_or_else(|| anyhow!("cannot infer receiver type in `try` external call"))?;
                let Type::ContractRef(cname) = recv_ty else {
                    bail!("`try` target must be a typed external contract call (e.g. `IFRC20(addr).transfer(...)`)");
                };
                let rty = self.emit_typed_external_call(
                    out,
                    receiver,
                    &cname,
                    method,
                    value_opt.as_deref(),
                    gas_opt.as_deref(),
                    args,
                    locals,
                    true,
                )?;
                let _ = writeln!(out, "    (local.set {buf_loc})");
                Ok((buf_loc, if rty == Type::Void { None } else { Some(rty) }))
            }
            Expr::Call { callee, args } => {
                if let Some((obj, method)) = callee.split_once('.') {
                    if let Some(Type::ContractRef(cname)) = locals
                        .get(obj)
                        .or_else(|| self.state_vars.get(obj).map(|s| &s.ty))
                        .cloned()
                    {
                        let recv = Expr::Ident(obj.to_string());
                        let rty = self.emit_typed_external_call(
                            out, &recv, &cname, method, None, None, args, locals, true,
                        )?;
                        let _ = writeln!(out, "    (local.set {buf_loc})");
                        return Ok((buf_loc, if rty == Type::Void { None } else { Some(rty) }));
                    }
                }
                bail!("`try` target must be a typed external contract call (e.g. `IFRC20(addr).method(...)` or `token.method(...)`)")
            }
            _ => bail!("`try` target must be an external contract call"),
        }
    }

    /// Lowers Solidity low-level address calls (`addr.call{value: v, gas: g}(payload)`, `addr.staticcall{gas: g}(payload)`,
    /// `addr.delegatecall{gas: g}(payload)`) to Fortitude's `call-contract`, `static-call`, and `delegate-call`
    /// host primitives, returning `(bool ok, bytes memory ret)` without reverting the caller on failure.
    #[allow(clippy::too_many_arguments)]
    fn emit_low_level_address_call(
        &mut self,
        out: &mut String,
        receiver: &Expr,
        method: &str,
        value_opt: Option<&Expr>,
        gas_opt: Option<&Expr>,
        args: &[Expr],
        locals: &HashMap<String, Type>,
    ) -> Result<Type> {
        if args.len() != 1 {
            bail!("low-level `.{method}(bytes)` expects exactly 1 bytes calldata argument");
        }
        if method == "staticcall" {
            self.check_can_read_state("staticcall")?;
            if value_opt.is_some() {
                bail!("`staticcall` cannot attach value");
            }
            if gas_opt.is_some() {
                self.uses_static_call_gas = true;
            } else {
                self.uses_static_call = true;
            }
        } else if method == "delegatecall" {
            self.check_can_write_state("delegatecall")?;
            if value_opt.is_some() {
                bail!("`delegatecall` cannot attach value");
            }
            if gas_opt.is_some() {
                self.uses_delegate_call_gas = true;
            } else {
                self.uses_delegate_call = true;
                self.uses_delegate_call_gas = true;
                self.uses_yul_delegatecall = true;
            }
        } else {
            self.check_can_write_state("call")?;
            if gas_opt.is_some() {
                self.uses_call_contract_gas = true;
            } else {
                self.uses_call_contract = true;
            }
        }
        let rty = self.emit_expr(out, receiver, locals, Some(&Type::Address))?;
        self.emit_coerce(out, &rty, &Type::Address)?;
        let tgt_loc = self.alloc_extra_local("lltgt", "i32");
        let _ = writeln!(out, "    (local.set {tgt_loc})");

        let pty = self.emit_expr(out, &args[0], locals, Some(&Type::Bytes))?;
        self.emit_coerce(out, &pty, &Type::Bytes)?;
        let pl_loc = self.alloc_extra_local("llpl", "i32");
        let _ = writeln!(out, "    (local.set {pl_loc})");

        let val_loc = if let Some(vex) = value_opt {
            let vty = self.emit_expr(out, vex, locals, Some(&Type::Uint(128)))?;
            self.emit_coerce(out, &vty, &Type::Uint(128))?;
            let vl = self.alloc_extra_local("llval", "i32");
            let _ = writeln!(out, "    (local.set {vl})");
            Some(vl)
        } else {
            None
        };

        let gas_loc = if let Some(gex) = gas_opt {
            let gty = self.emit_expr(out, gex, locals, Some(&Type::Uint(64)))?;
            self.emit_coerce(out, &gty, &Type::Uint(64))?;
            let gl = self.alloc_extra_local("llgas", "i64");
            let _ = writeln!(out, "    (local.set {gl})");
            Some(gl)
        } else {
            None
        };

        let ret_loc = self.alloc_extra_local("llret", "i32");
        let tup_loc = self.alloc_extra_local("lltup", "i32");
        match method {
            "staticcall" => {
                if let Some(gl) = gas_loc {
                    let _ = writeln!(
                        out,
                        "    (local.set {ret_loc} (call $host_static_call_gas (local.get {tgt_loc}) (local.get {pl_loc}) (local.get {gl}) (i32.const 1)))"
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "    (local.set {ret_loc} (call $host_static_call (local.get {tgt_loc}) (local.get {pl_loc}) (i32.const 1)))"
                    );
                }
            }
            "delegatecall" => {
                if let Some(gl) = gas_loc {
                    let _ = writeln!(
                        out,
                        "    (local.set {ret_loc} (call $host_delegate_call_gas_try (local.get {tgt_loc}) (local.get {pl_loc}) (local.get {gl})))"
                    );
                } else {
                    // Ensure `$host_delegate_call_try` helper is emitted (even without `assembly`)!
                    self.uses_yul = true;
                    self.uses_unchecked_wide = true;
                    let _ = writeln!(
                        out,
                        "    (local.set {ret_loc} (call $host_delegate_call_try (local.get {tgt_loc}) (local.get {pl_loc})))"
                    );
                }
            }
            _ => {
                let v_wat = val_loc
                    .as_deref()
                    .map(|l| format!("(local.get {l})"))
                    .unwrap_or_else(|| "(i32.const 0)".to_string());
                if let Some(gl) = gas_loc {
                    let _ = writeln!(
                        out,
                        "    (local.set {ret_loc} (call $host_call_contract_gas (local.get {tgt_loc}) (local.get {pl_loc}) {v_wat} (local.get {gl}) (i32.const 1)))"
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "    (local.set {ret_loc} (call $host_call_contract (local.get {tgt_loc}) (local.get {pl_loc}) {v_wat} (i32.const 1)))"
                    );
                }
            }
        }
        let _ = writeln!(
            out,
            "    (local.set {tup_loc} (call $alloc (i32.const 16)))\n    (i64.store (local.get {tup_loc}) (i64.extend_i32_u (global.get $try_ok)))\n    (i32.store offset=8 (local.get {tup_loc}) (select (local.get {ret_loc}) (global.get $try_err_buf) (global.get $try_ok)))\n    (local.get {tup_loc})"
        );
        Ok(Type::Tuple(vec![Type::Bool, Type::Bytes]))
    }

    // =========================================================================
    // Inline Yul Assembly (`assembly { ... }`) -> Fortitude Solid IR (WAT)
    // =========================================================================

    fn emit_yul_block(
        &mut self,
        out: &mut String,
        block: &crate::yul::YulBlock,
        outer_locals: &HashMap<String, Type>,
        outer_ret_ty: Option<&Type>,
    ) -> Result<()> {
        self.uses_yul = true;
        self.uses_unchecked_wide = true;
        // `FORLICA-010`: Bridge each referenced outer `bytes`/`string` local ONCE at block entry
        // into a cached EVM memory pointer local, reuse that pointer across all reads/writes,
        // and write back to the Forlica local on exit if the block may mutate EVM memory.
        let mut outer_bytes_vars = Vec::new();
        let mut seen_bytes = HashSet::new();
        yul_stmts_collect_outer_bytes_refs(
            &block.stmts,
            outer_locals,
            &mut outer_bytes_vars,
            &mut seen_bytes,
        );
        let mut yul_bytes_bridges: HashMap<String, String> = HashMap::new();
        for vname in &outer_bytes_vars {
            let ybr = self.alloc_extra_local(&format!("ybr_{vname}"), "i32");
            let _ = writeln!(
                out,
                "    (local.set {ybr} (call $evm_bridge_bytes_in (local.get $l_{vname})))"
            );
            yul_bytes_bridges.insert(vname.clone(), ybr);
        }
        if !outer_bytes_vars.is_empty() {
            self.emit_revert_guard(out, outer_ret_ty);
        }
        let mut yul_scopes: Vec<HashMap<String, String>> = vec![HashMap::new()];
        let mut yul_fns: HashMap<String, (String, usize, usize)> = HashMap::new();
        let mut yul_loops: Vec<(String, String)> = Vec::new();
        self.emit_yul_stmts(
            out,
            &block.stmts,
            outer_locals,
            outer_ret_ty,
            &mut yul_scopes,
            &mut yul_fns,
            &mut yul_loops,
            &yul_bytes_bridges,
            None,
        )?;
        if !outer_bytes_vars.is_empty() && yul_stmts_may_mutate_mem(&block.stmts) {
            out.push_str(
                "    (if (i32.eqz (i32.or (global.get $reverted) (global.get $evm_early_return)))\n      (then\n",
            );
            for vname in &outer_bytes_vars {
                let ybr = &yul_bytes_bridges[vname];
                let _ = writeln!(
                    out,
                    "        (local.set $l_{vname} (call $evm_bridge_bytes_out (local.get {ybr})))"
                );
            }
            out.push_str("      )\n    )\n");
            self.emit_revert_guard(out, outer_ret_ty);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_yul_stmts(
        &mut self,
        out: &mut String,
        stmts: &[crate::yul::YulStmt],
        outer_locals: &HashMap<String, Type>,
        outer_ret_ty: Option<&Type>,
        yul_scopes: &mut Vec<HashMap<String, String>>,
        yul_fns: &mut HashMap<String, (String, usize, usize)>,
        yul_loops: &mut Vec<(String, String)>,
        yul_bytes_bridges: &HashMap<String, String>,
        leave_label: Option<&str>,
    ) -> Result<()> {
        use crate::yul::YulStmt;
        // Pre-register local Yul functions in this block so forward & recursive calls resolve!
        let mut fn_entries: Vec<(usize, String)> = Vec::new();
        for (idx, st) in stmts.iter().enumerate() {
            if let YulStmt::FnDecl {
                name,
                params,
                returns,
                ..
            } = st
            {
                let sym = format!("$yul_fn_{}_{}", self.label_counter + 1, name);
                self.label_counter += 1;
                yul_fns.insert(name.clone(), (sym.clone(), params.len(), returns.len()));
                fn_entries.push((idx, sym));
            }
        }
        // Lower each local Yul function body into `self.yul_funcs_wat`!
        for (idx, sym) in fn_entries {
            if let YulStmt::FnDecl {
                params,
                returns,
                body,
                ..
            } = &stmts[idx]
            {
                self.emit_yul_local_fn(&sym, params, returns, body, yul_fns)?;
            }
        }

        for st in stmts {
            match st {
                YulStmt::FnDecl { .. } => {}
                YulStmt::Block(inner) => {
                    yul_scopes.push(HashMap::new());
                    self.emit_yul_stmts(
                        out,
                        inner,
                        outer_locals,
                        outer_ret_ty,
                        yul_scopes,
                        yul_fns,
                        yul_loops,
                        yul_bytes_bridges,
                        leave_label,
                    )?;
                    yul_scopes.pop();
                }
                YulStmt::VarDecl { names, init } => {
                    let mut locals_allocated = Vec::with_capacity(names.len());
                    for n in names {
                        let wloc = self.alloc_extra_local(&format!("yv_{n}"), "i32");
                        yul_scopes.last_mut().unwrap().insert(n.clone(), wloc.clone());
                        locals_allocated.push(wloc);
                    }
                    if let Some(expr) = init {
                        if names.len() == 1 {
                            self.emit_yul_expr(
                                out,
                                expr,
                                outer_locals,
                                yul_scopes,
                                yul_fns,
                                yul_bytes_bridges,
                                true,
                            )?;
                            let _ = writeln!(out, "    (local.set {})", locals_allocated[0]);
                            self.emit_yul_exit_guard(out, outer_ret_ty, leave_label);
                        } else {
                            // Multi-return Yul function call
                            self.emit_yul_multi_call(
                                out,
                                expr,
                                names.len(),
                                outer_locals,
                                yul_scopes,
                                yul_fns,
                                yul_bytes_bridges,
                            )?;
                            let tup = self.alloc_extra_local("ytup", "i32");
                            let _ = writeln!(out, "    (local.set {tup})");
                            self.emit_yul_exit_guard(out, outer_ret_ty, leave_label);
                            for (i, wloc) in locals_allocated.iter().enumerate() {
                                let _ = writeln!(
                                    out,
                                    "    (local.set {wloc} (i32.load offset={} (local.get {tup})))",
                                    i * 8
                                );
                            }
                        }
                    } else {
                        for wloc in &locals_allocated {
                            let _ = writeln!(out, "    (local.set {wloc} (call $b32_zero))");
                        }
                    }
                }
                YulStmt::Assign { names, value } => {
                    if names.len() == 1 {
                        self.emit_yul_expr(
                            out,
                            value,
                            outer_locals,
                            yul_scopes,
                            yul_fns,
                            yul_bytes_bridges,
                            true,
                        )?;
                        let tmp = self.alloc_extra_local("yass", "i32");
                        let _ = writeln!(out, "    (local.set {tmp})");
                        self.emit_yul_exit_guard(out, outer_ret_ty, leave_label);
                        self.emit_yul_store_var(
                            out,
                            &names[0],
                            &tmp,
                            outer_locals,
                            yul_scopes,
                            yul_bytes_bridges,
                        )?;
                    } else {
                        self.emit_yul_multi_call(
                            out,
                            value,
                            names.len(),
                            outer_locals,
                            yul_scopes,
                            yul_fns,
                            yul_bytes_bridges,
                        )?;
                        let tup = self.alloc_extra_local("ytup", "i32");
                        let _ = writeln!(out, "    (local.set {tup})");
                        self.emit_yul_exit_guard(out, outer_ret_ty, leave_label);
                        for (i, n) in names.iter().enumerate() {
                            let tmp = self.alloc_extra_local("yass", "i32");
                            let _ = writeln!(
                                out,
                                "    (local.set {tmp} (i32.load offset={} (local.get {tup})))",
                                i * 8
                            );
                            self.emit_yul_store_var(
                                out,
                                n,
                                &tmp,
                                outer_locals,
                                yul_scopes,
                                yul_bytes_bridges,
                            )?;
                        }
                    }
                }
                YulStmt::If { cond, body } => {
                    self.emit_yul_expr(
                        out,
                        cond,
                        outer_locals,
                        yul_scopes,
                        yul_fns,
                        yul_bytes_bridges,
                        true,
                    )?;
                    let c = self.alloc_extra_local("yif", "i32");
                    let _ = writeln!(out, "    (local.set {c})");
                    self.emit_yul_exit_guard(out, outer_ret_ty, leave_label);
                    let _ = writeln!(
                        out,
                        "    (if (i32.eqz (call $yul_iszero_i32 (local.get {c})))\n      (then"
                    );
                    yul_scopes.push(HashMap::new());
                    self.emit_yul_stmts(
                        out,
                        body,
                        outer_locals,
                        outer_ret_ty,
                        yul_scopes,
                        yul_fns,
                        yul_loops,
                        yul_bytes_bridges,
                        leave_label,
                    )?;
                    yul_scopes.pop();
                    out.push_str("      )\n    )\n");
                }
                YulStmt::Switch {
                    expr,
                    cases,
                    default,
                } => {
                    self.emit_yul_expr(
                        out,
                        expr,
                        outer_locals,
                        yul_scopes,
                        yul_fns,
                        yul_bytes_bridges,
                        true,
                    )?;
                    let sw = self.alloc_extra_local("ysw", "i32");
                    let _ = writeln!(out, "    (local.set {sw})");
                    self.emit_yul_exit_guard(out, outer_ret_ty, leave_label);
                    let sw_done = self.next_label("ysw_done");
                    let _ = writeln!(out, "    (block {sw_done}");
                    for case in cases {
                        self.emit_yul_literal(out, &case.value)?;
                        let cv = self.alloc_extra_local("ycv", "i32");
                        let _ = writeln!(out, "      (local.set {cv})");
                        let _ = writeln!(
                            out,
                            "      (if (i64.ne (call $b32_eq (local.get {sw}) (local.get {cv})) (i64.const 0)) (then"
                        );
                        yul_scopes.push(HashMap::new());
                        self.emit_yul_stmts(
                            out,
                            &case.body,
                            outer_locals,
                            outer_ret_ty,
                            yul_scopes,
                            yul_fns,
                            yul_loops,
                            yul_bytes_bridges,
                            leave_label,
                        )?;
                        yul_scopes.pop();
                        let _ = writeln!(out, "        (br {sw_done})\n      ))");
                    }
                    if let Some(def_body) = default {
                        yul_scopes.push(HashMap::new());
                        self.emit_yul_stmts(
                            out,
                            def_body,
                            outer_locals,
                            outer_ret_ty,
                            yul_scopes,
                            yul_fns,
                            yul_loops,
                            yul_bytes_bridges,
                            leave_label,
                        )?;
                        yul_scopes.pop();
                    }
                    let _ = writeln!(out, "    ) ;; end {sw_done}");
                }
                YulStmt::For {
                    init,
                    cond,
                    post,
                    body,
                } => {
                    // Per Yul spec, variables declared in `init` are visible in `cond`, `post`, and `body`.
                    yul_scopes.push(HashMap::new());
                    self.emit_yul_stmts(
                        out,
                        init,
                        outer_locals,
                        outer_ret_ty,
                        yul_scopes,
                        yul_fns,
                        yul_loops,
                        yul_bytes_bridges,
                        leave_label,
                    )?;
                    let brk = self.next_label("ybrk");
                    let lp = self.next_label("ylp");
                    let cont = self.next_label("ycont");
                    let _ = writeln!(out, "    (block {brk}\n      (loop {lp}");
                    self.emit_yul_expr(
                        out,
                        cond,
                        outer_locals,
                        yul_scopes,
                        yul_fns,
                        yul_bytes_bridges,
                        true,
                    )?;
                    let c = self.alloc_extra_local("yfc", "i32");
                    let _ = writeln!(out, "        (local.set {c})");
                    self.emit_yul_exit_guard(out, outer_ret_ty, leave_label);
                    let _ = writeln!(
                        out,
                        "        (br_if {brk} (call $yul_iszero_i32 (local.get {c})))\n        (block {cont}"
                    );
                    yul_loops.push((brk.clone(), cont.clone()));
                    yul_scopes.push(HashMap::new());
                    self.emit_yul_stmts(
                        out,
                        body,
                        outer_locals,
                        outer_ret_ty,
                        yul_scopes,
                        yul_fns,
                        yul_loops,
                        yul_bytes_bridges,
                        leave_label,
                    )?;
                    yul_scopes.pop();
                    yul_loops.pop();
                    let _ = writeln!(out, "        ) ;; end {cont}");
                    self.emit_yul_stmts(
                        out,
                        post,
                        outer_locals,
                        outer_ret_ty,
                        yul_scopes,
                        yul_fns,
                        yul_loops,
                        yul_bytes_bridges,
                        leave_label,
                    )?;
                    let _ = writeln!(out, "        (br {lp})\n      )\n    )");
                    yul_scopes.pop();
                }
                YulStmt::Break => {
                    let (brk, _) = yul_loops
                        .last()
                        .ok_or_else(|| anyhow!("Yul `break` outside of `for` loop"))?;
                    let _ = writeln!(out, "    (br {brk})");
                }
                YulStmt::Continue => {
                    let (_, cont) = yul_loops
                        .last()
                        .ok_or_else(|| anyhow!("Yul `continue` outside of `for` loop"))?;
                    let _ = writeln!(out, "    (br {cont})");
                }
                YulStmt::Leave => {
                    let lbl = leave_label
                        .ok_or_else(|| anyhow!("Yul `leave` is only valid inside a Yul `function`"))?;
                    let _ = writeln!(out, "    (br {lbl})");
                }
                YulStmt::ExprStmt(expr) => {
                    let produced = self.emit_yul_expr(
                        out,
                        expr,
                        outer_locals,
                        yul_scopes,
                        yul_fns,
                        yul_bytes_bridges,
                        false,
                    )?;
                    if produced {
                        out.push_str("    (drop)\n");
                    }
                    self.emit_yul_exit_guard(out, outer_ret_ty, leave_label);
                }
            }
        }
        Ok(())
    }

    fn emit_yul_exit_guard(
        &mut self,
        out: &mut String,
        outer_ret_ty: Option<&Type>,
        leave_label: Option<&str>,
    ) {
        if let Some(lbl) = leave_label {
            let _ = writeln!(
                out,
                "    (br_if {lbl} (i32.or (global.get $reverted) (global.get $evm_early_return)))"
            );
            return;
        }
        out.push_str(
            "    (if (i32.or (global.get $reverted) (global.get $evm_early_return))\n      (then\n",
        );
        if let Some(rt) = outer_ret_ty {
            self.emit_default_val(out, rt);
            out.push_str("\n        (return)\n");
        } else {
            out.push_str("        (return)\n");
        }
        out.push_str("      )\n    )\n");
    }

    fn emit_yul_local_fn(
        &mut self,
        sym: &str,
        params: &[String],
        returns: &[String],
        body: &[crate::yul::YulStmt],
        yul_fns: &HashMap<String, (String, usize, usize)>,
    ) -> Result<()> {
        let saved_extras = std::mem::take(&mut self.extra_locals);
        let mut fn_scopes: Vec<HashMap<String, String>> = vec![HashMap::new()];
        let mut params_wat = String::new();
        for p in params {
            let wloc = format!("$yp_{p}");
            let _ = write!(params_wat, " (param {wloc} i32)");
            fn_scopes[0].insert(p.clone(), wloc);
        }
        let mut ret_decls = String::new();
        let mut ret_locs = Vec::new();
        for r in returns {
            let wloc = format!("$yr_{r}");
            let _ = writeln!(ret_decls, "    (local {wloc} i32)");
            fn_scopes[0].insert(r.clone(), wloc.clone());
            ret_locs.push(wloc);
        }
        let leave_lbl = self.next_label("yleave");
        let mut body_wat = String::new();
        for rl in &ret_locs {
            let _ = writeln!(body_wat, "    (local.set {rl} (call $b32_zero))");
        }
        let _ = writeln!(body_wat, "    (block {leave_lbl}");
        let empty_outer = HashMap::new();
        let empty_bridges = HashMap::new();
        let mut inner_fns = yul_fns.clone();
        let mut inner_loops = Vec::new();
        self.emit_yul_stmts(
            &mut body_wat,
            body,
            &empty_outer,
            None,
            &mut fn_scopes,
            &mut inner_fns,
            &mut inner_loops,
            &empty_bridges,
            Some(&leave_lbl),
        )?;
        let _ = writeln!(body_wat, "    )");

        let ret_sig = if returns.is_empty() {
            ""
        } else {
            " (result i32)"
        };
        if returns.len() == 1 {
            let _ = writeln!(body_wat, "    (local.get {})", ret_locs[0]);
        } else if returns.len() > 1 {
            let tup = self.alloc_extra_local("yret_tup", "i32");
            let _ = writeln!(
                body_wat,
                "    (local.set {tup} (call $alloc (i32.const {})))",
                returns.len() * 8
            );
            for (i, rl) in ret_locs.iter().enumerate() {
                let _ = writeln!(
                    body_wat,
                    "    (i32.store offset={} (local.get {tup}) (local.get {rl}))",
                    i * 8
                );
            }
            let _ = writeln!(body_wat, "    (local.get {tup})");
        }

        let fn_extras = std::mem::replace(&mut self.extra_locals, saved_extras);
        let _ = writeln!(self.yul_funcs_wat, "  (func {sym}{params_wat}{ret_sig}");
        self.yul_funcs_wat.push_str(&ret_decls);
        for ex in fn_extras {
            self.yul_funcs_wat.push_str(&ex);
        }
        self.yul_funcs_wat.push_str(&body_wat);
        self.yul_funcs_wat.push_str("  )\n");
        Ok(())
    }

    fn emit_yul_literal(&mut self, out: &mut String, lit: &crate::yul::YulLiteral) -> Result<()> {
        use crate::yul::{yul_bytes_literal_to_u256_limbs, YulLiteral};
        match lit {
            YulLiteral::Int(s) => {
                let limbs = parse_u256_limbs(s)?;
                let _ = writeln!(
                    out,
                    "    (call $u256_from_limbs (i64.const {}) (i64.const {}) (i64.const {}) (i64.const {}))",
                    limbs[0] as i64, limbs[1] as i64, limbs[2] as i64, limbs[3] as i64
                );
            }
            YulLiteral::Bool(b) => {
                let _ = writeln!(
                    out,
                    "    (call $u256_from_u64 (i64.const {}))",
                    if *b { 1 } else { 0 }
                );
            }
            YulLiteral::Str(s) => {
                let limbs = yul_bytes_literal_to_u256_limbs(s.as_bytes())?;
                let _ = writeln!(
                    out,
                    "    (call $u256_from_limbs (i64.const {}) (i64.const {}) (i64.const {}) (i64.const {}))",
                    limbs[0] as i64, limbs[1] as i64, limbs[2] as i64, limbs[3] as i64
                );
            }
            YulLiteral::Hex(b) => {
                let limbs = yul_bytes_literal_to_u256_limbs(b)?;
                let _ = writeln!(
                    out,
                    "    (call $u256_from_limbs (i64.const {}) (i64.const {}) (i64.const {}) (i64.const {}))",
                    limbs[0] as i64, limbs[1] as i64, limbs[2] as i64, limbs[3] as i64
                );
            }
        }
        Ok(())
    }

    fn lookup_yul_var<'b>(scopes: &'b [HashMap<String, String>], name: &str) -> Option<&'b str> {
        for sc in scopes.iter().rev() {
            if let Some(w) = sc.get(name) {
                return Some(w.as_str());
            }
        }
        None
    }

    fn emit_yul_store_var(
        &mut self,
        out: &mut String,
        name: &str,
        val_loc: &str,
        outer_locals: &HashMap<String, Type>,
        yul_scopes: &[HashMap<String, String>],
        yul_bytes_bridges: &HashMap<String, String>,
    ) -> Result<()> {
        if let Some(wloc) = Self::lookup_yul_var(yul_scopes, name) {
            let _ = writeln!(out, "    (local.set {wloc} (local.get {val_loc}))");
            return Ok(());
        }
        if let Some(ty) = outer_locals.get(name) {
            match ty {
                Type::Uint(256) | Type::Int(256) => {
                    let _ = writeln!(out, "    (local.set $l_{name} (local.get {val_loc}))");
                }
                Type::Uint(128) => {
                    let _ = writeln!(
                        out,
                        "    (local.set $l_{name} (call $u128_mask (local.get {val_loc})))"
                    );
                }
                Type::Int(128) => {
                    let _ = writeln!(
                        out,
                        "    (local.set $l_{name} (call $i128_sext (local.get {val_loc})))"
                    );
                }
                Type::Uint(bits @ 72..=248) => {
                    self.uses_nonpow2_wide = true;
                    let n = *bits / 8;
                    let _ = writeln!(
                        out,
                        "    (local.set $l_{name} (call $u_wide_mask (local.get {val_loc}) (i32.const {n})))"
                    );
                }
                Type::Int(bits @ 72..=248) => {
                    self.uses_nonpow2_wide = true;
                    let n = *bits / 8;
                    let _ = writeln!(
                        out,
                        "    (local.set $l_{name} (call $i_wide_sext (local.get {val_loc}) (i32.const {n})))"
                    );
                }
                Type::Address | Type::Tag32 | Type::Bytes32 | Type::Timer | Type::ContractRef(_) => {
                    let _ = writeln!(
                        out,
                        "    (local.set $l_{name} (call $b32_rev (local.get {val_loc})))"
                    );
                }
                Type::FixedBytes(n @ 9..=31) => {
                    // `FORLICA-012`: Keep trailing bytes `n..32` zeroed on Yul assignment to `bytesN`!
                    self.uses_nonpow2_wide = true;
                    let _ = writeln!(
                        out,
                        "    (local.set $l_{name} (call $u_wide_mask (call $b32_rev (local.get {val_loc})) (i32.const {n})))"
                    );
                }
                Type::Bool => {
                    let _ = writeln!(
                        out,
                        "    (local.set $l_{name} (i64.extend_i32_u (i32.eqz (call $yul_iszero_i32 (local.get {val_loc})))))"
                    );
                }
                Type::Uint(8..=64) => {
                    let mask = scalar_bit_mask(ty);
                    let _ = writeln!(
                        out,
                        "    (local.set $l_{name} (i64.and (i64.load (local.get {val_loc})) (i64.const {})))",
                        mask as i64
                    );
                }
                Type::Int(bits @ 8..=64) => {
                    let sh = 64 - bits;
                    if sh == 0 {
                        let _ = writeln!(
                            out,
                            "    (local.set $l_{name} (i64.load (local.get {val_loc})))"
                        );
                    } else {
                        let _ = writeln!(
                            out,
                            "    (local.set $l_{name} (i64.shr_s (i64.shl (i64.load (local.get {val_loc})) (i64.const {sh})) (i64.const {sh})))"
                        );
                    }
                }
                Type::Bytes4 | Type::FixedBytes(1..=8) => {
                    self.uses_wide_shift = true;
                    let n = match ty {
                        Type::Bytes4 => 4usize,
                        Type::FixedBytes(k) => *k as usize,
                        _ => unreachable!(),
                    };
                    let sh = (32 - n) * 8;
                    let mask = scalar_bit_mask(ty);
                    let _ = writeln!(
                        out,
                        "    (local.set $l_{name} (i64.and (i64.load (call $u256_shr (local.get {val_loc}) (i64.const {sh}))) (i64.const {})))",
                        mask as i64
                    );
                }
                Type::Bytes | Type::String => {
                    let _ = writeln!(
                        out,
                        "    (local.set $l_{name} (call $evm_bridge_bytes_out (local.get {val_loc})))"
                    );
                    if let Some(ybr) = yul_bytes_bridges.get(name) {
                        let _ = writeln!(out, "    (local.set {ybr} (local.get {val_loc}))");
                    }
                }
                other => bail!("cannot assign from inline assembly to `{name}` of type {:?}", other),
            }
            return Ok(());
        }
        bail!("unknown variable `{name}` in inline assembly assignment (state variables must be modified via `sstore(var.slot, val)`)")
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_yul_multi_call(
        &mut self,
        out: &mut String,
        expr: &crate::yul::YulExpr,
        expected_rets: usize,
        outer_locals: &HashMap<String, Type>,
        yul_scopes: &[HashMap<String, String>],
        yul_fns: &HashMap<String, (String, usize, usize)>,
        yul_bytes_bridges: &HashMap<String, String>,
    ) -> Result<()> {
        let crate::yul::YulExpr::Call { name, args } = expr else {
            bail!("multi-value assignment in inline assembly requires a Yul function call");
        };
        let Some((sym, nparams, nrets)) = yul_fns.get(name).cloned() else {
            bail!("unknown multi-return Yul function `{name}`");
        };
        if args.len() != nparams || nrets != expected_rets {
            bail!(
                "Yul function `{name}` expects {nparams} arg(s) and returns {nrets} value(s) (got {} arg(s), {expected_rets} target(s))",
                args.len()
            );
        }
        for a in args {
            self.emit_yul_expr(
                out,
                a,
                outer_locals,
                yul_scopes,
                yul_fns,
                yul_bytes_bridges,
                true,
            )?;
        }
        let _ = writeln!(out, "    (call {sym})");
        Ok(())
    }

    /// Emits a Yul expression. Returns `Ok(true)` if it pushed a 32-byte LE word `i32` on the Wasm
    /// stack, or `Ok(false)` for void opcodes (`mstore`, `sstore`, `return`, `revert`, `stop`, `log*`).
    #[allow(clippy::too_many_arguments)]
    fn emit_yul_expr(
        &mut self,
        out: &mut String,
        expr: &crate::yul::YulExpr,
        outer_locals: &HashMap<String, Type>,
        yul_scopes: &[HashMap<String, String>],
        yul_fns: &HashMap<String, (String, usize, usize)>,
        yul_bytes_bridges: &HashMap<String, String>,
        expect_value: bool,
    ) -> Result<bool> {
        use crate::yul::YulExpr;
        match expr {
            YulExpr::Lit(lit) => {
                self.emit_yul_literal(out, lit)?;
                Ok(true)
            }
            YulExpr::Ident(name) => {
                if let Some(wloc) = Self::lookup_yul_var(yul_scopes, name) {
                    let _ = writeln!(out, "    (local.get {wloc})");
                    return Ok(true);
                }
                if let Some(ty) = outer_locals.get(name) {
                    match ty {
                        Type::Uint(72..=256) | Type::Int(72..=256) => {
                            let _ = writeln!(out, "    (local.get $l_{name})");
                        }
                        Type::Address
                        | Type::Tag40
                        | Type::Tag32
                        | Type::Bytes32
                        | Type::Timer
                        | Type::ContractRef(_)
                        | Type::FixedBytes(9..=31) => {
                            let _ = writeln!(out, "    (call $b32_rev (local.get $l_{name}))");
                        }
                        Type::Bool | Type::Uint(8..=64) => {
                            let _ = writeln!(out, "    (call $u256_from_u64 (local.get $l_{name}))");
                        }
                        Type::Int(8..=64) => {
                            let _ = writeln!(out, "    (call $i256_from_i64 (local.get $l_{name}))");
                        }
                        Type::Bytes4 | Type::FixedBytes(1..=8) => {
                            self.uses_wide_shift = true;
                            let n = match ty {
                                Type::Bytes4 => 4usize,
                                Type::FixedBytes(k) => *k as usize,
                                _ => unreachable!(),
                            };
                            let sh = (32 - n) * 8;
                            let _ = writeln!(
                                out,
                                "    (call $u256_shl (call $u256_from_u64 (local.get $l_{name})) (i64.const {sh}))"
                            );
                        }
                        Type::Bytes | Type::String => {
                            if let Some(ybr) = yul_bytes_bridges.get(name) {
                                let _ = writeln!(out, "    (local.get {ybr})");
                            } else {
                                let _ = writeln!(
                                    out,
                                    "    (call $evm_bridge_bytes_in (local.get $l_{name}))"
                                );
                            }
                        }
                        other => bail!(
                            "cannot read outer variable `{name}` of type {:?} in inline assembly",
                            other
                        ),
                    }
                    return Ok(true);
                }
                if let Some(sv) = self.state_vars.get(name) {
                    if sv.is_constant {
                        if let Some(Expr::IntLit(s)) = &sv.init {
                            let limbs = parse_u256_limbs(s)?;
                            let _ = writeln!(
                                out,
                                "    (call $u256_from_limbs (i64.const {}) (i64.const {}) (i64.const {}) (i64.const {}))",
                                limbs[0] as i64, limbs[1] as i64, limbs[2] as i64, limbs[3] as i64
                            );
                            return Ok(true);
                        }
                    }
                    bail!("state variable `{name}` in inline assembly must be accessed via `{name}.slot` and `sload`/`sstore`");
                }
                bail!("unknown identifier `{name}` in inline assembly")
            }
            YulExpr::Member { base, field } => {
                match field.as_str() {
                    "slot" => {
                        if !self.slots {
                            bail!("`{base}.slot` in inline assembly requires `--storage slots`");
                        }
                        let f = self
                            .layout
                            .iter()
                            .find(|f| f.name == *base)
                            .ok_or_else(|| {
                                anyhow!("unknown state variable `{base}` in `{base}.slot`")
                            })?;
                        let _ = writeln!(out, "    (call $u256_from_u64 (i64.const {}))", f.slot);
                        Ok(true)
                    }
                    "offset" => {
                        if !self.slots {
                            bail!("`{base}.offset` in inline assembly requires `--storage slots`");
                        }
                        let f = self
                            .layout
                            .iter()
                            .find(|f| f.name == *base)
                            .ok_or_else(|| {
                                anyhow!("unknown state variable `{base}` in `{base}.offset`")
                            })?;
                        let _ =
                            writeln!(out, "    (call $u256_from_u64 (i64.const {}))", f.offset);
                        Ok(true)
                    }
                    "length" => {
                        if let Some(ybr) = yul_bytes_bridges.get(base) {
                            let _ = writeln!(out, "    (call $yul_mload (local.get {ybr}))");
                            return Ok(true);
                        }
                        if let Some(Type::Bytes | Type::String) = outer_locals.get(base) {
                            let _ = writeln!(
                                out,
                                "    (call $u256_from_u64 (if (result i64) (i32.eqz (local.get $l_{base})) (then (i64.const 0)) (else (i64.extend_i32_u (i32.load (local.get $l_{base}))))))"
                            );
                            return Ok(true);
                        }
                        bail!("unsupported `.length` access on `{base}` in inline assembly")
                    }
                    other => bail!("unsupported member `{base}.{other}` in inline assembly"),
                }
            }
            YulExpr::Call { name, args } => {
                // Local Yul user-defined function call?
                if let Some((sym, nparams, nrets)) = yul_fns.get(name).cloned() {
                    if args.len() != nparams {
                        bail!("Yul function `{name}` expects {nparams} args, got {}", args.len());
                    }
                    if expect_value && nrets != 1 {
                        bail!("Yul function `{name}` returns {nrets} values, expected 1");
                    }
                    for a in args {
                        self.emit_yul_expr(
                            out,
                            a,
                            outer_locals,
                            yul_scopes,
                            yul_fns,
                            yul_bytes_bridges,
                            true,
                        )?;
                    }
                    let _ = writeln!(out, "    (call {sym})");
                    return Ok(nrets > 0);
                }

                let check_arity = |n: usize| -> Result<()> {
                    if args.len() != n {
                        bail!("Yul opcode `{name}` expects {n} argument(s), got {}", args.len());
                    }
                    Ok(())
                };

                // Helper: evaluate all args pushing 32B LE word `i32` pointers onto stack
                let eval_args = |cg: &mut Self, out: &mut String| -> Result<()> {
                    for a in args {
                        cg.emit_yul_expr(
                            out,
                            a,
                            outer_locals,
                            yul_scopes,
                            yul_fns,
                            yul_bytes_bridges,
                            true,
                        )?;
                    }
                    Ok(())
                };

                let produced = match name.as_str() {
                    // --- 256-bit EVM Arithmetic (wrapping mod 2^256; div/mod by 0 == 0) ---
                    "add" => {
                        check_arity(2)?;
                        eval_args(self, out)?;
                        out.push_str("    (call $u256_add_wrap)\n");
                        true
                    }
                    "sub" => {
                        check_arity(2)?;
                        eval_args(self, out)?;
                        out.push_str("    (call $u256_sub_wrap)\n");
                        true
                    }
                    "mul" => {
                        check_arity(2)?;
                        eval_args(self, out)?;
                        out.push_str("    (call $u256_mul_wrap)\n");
                        true
                    }
                    "div" => {
                        check_arity(2)?;
                        eval_args(self, out)?;
                        out.push_str("    (call $yul_div)\n");
                        true
                    }
                    "sdiv" => {
                        check_arity(2)?;
                        eval_args(self, out)?;
                        out.push_str("    (call $yul_sdiv)\n");
                        true
                    }
                    "mod" => {
                        check_arity(2)?;
                        eval_args(self, out)?;
                        out.push_str("    (call $yul_mod)\n");
                        true
                    }
                    "smod" => {
                        check_arity(2)?;
                        eval_args(self, out)?;
                        out.push_str("    (call $yul_smod)\n");
                        true
                    }
                    "addmod" => {
                        check_arity(3)?;
                        eval_args(self, out)?;
                        out.push_str("    (call $yul_addmod)\n");
                        true
                    }
                    "mulmod" => {
                        check_arity(3)?;
                        eval_args(self, out)?;
                        out.push_str("    (call $yul_mulmod)\n");
                        true
                    }
                    "exp" => {
                        check_arity(2)?;
                        self.uses_exp = true;
                        eval_args(self, out)?;
                        out.push_str("    (call $u256_exp_wrap)\n");
                        true
                    }
                    "signextend" => {
                        check_arity(2)?;
                        eval_args(self, out)?;
                        out.push_str("    (call $yul_signextend)\n");
                        true
                    }
                    // --- Comparisons & Bitwise Logic ---
                    "lt" => {
                        check_arity(2)?;
                        eval_args(self, out)?;
                        out.push_str("    (call $u256_from_u64 (call $u256_lt))\n");
                        true
                    }
                    "gt" => {
                        check_arity(2)?;
                        self.emit_yul_expr(
                            out,
                            &args[1],
                            outer_locals,
                            yul_scopes,
                            yul_fns,
                            yul_bytes_bridges,
                            true,
                        )?;
                        self.emit_yul_expr(
                            out,
                            &args[0],
                            outer_locals,
                            yul_scopes,
                            yul_fns,
                            yul_bytes_bridges,
                            true,
                        )?;
                        out.push_str("    (call $u256_from_u64 (call $u256_lt))\n");
                        true
                    }
                    "slt" => {
                        check_arity(2)?;
                        eval_args(self, out)?;
                        out.push_str("    (call $u256_from_u64 (call $i256_lt))\n");
                        true
                    }
                    "sgt" => {
                        check_arity(2)?;
                        self.emit_yul_expr(
                            out,
                            &args[1],
                            outer_locals,
                            yul_scopes,
                            yul_fns,
                            yul_bytes_bridges,
                            true,
                        )?;
                        self.emit_yul_expr(
                            out,
                            &args[0],
                            outer_locals,
                            yul_scopes,
                            yul_fns,
                            yul_bytes_bridges,
                            true,
                        )?;
                        out.push_str("    (call $u256_from_u64 (call $i256_lt))\n");
                        true
                    }
                    "eq" => {
                        check_arity(2)?;
                        eval_args(self, out)?;
                        out.push_str("    (call $u256_from_u64 (call $b32_eq))\n");
                        true
                    }
                    "iszero" => {
                        check_arity(1)?;
                        eval_args(self, out)?;
                        out.push_str("    (call $u256_from_u64 (i64.extend_i32_u (call $yul_iszero_i32)))\n");
                        true
                    }
                    "and" => {
                        check_arity(2)?;
                        self.uses_wide_bit = true;
                        eval_args(self, out)?;
                        out.push_str("    (call $b32_and)\n");
                        true
                    }
                    "or" => {
                        check_arity(2)?;
                        self.uses_wide_bit = true;
                        eval_args(self, out)?;
                        out.push_str("    (call $b32_or)\n");
                        true
                    }
                    "xor" => {
                        check_arity(2)?;
                        self.uses_wide_bit = true;
                        eval_args(self, out)?;
                        out.push_str("    (call $b32_xor)\n");
                        true
                    }
                    "not" => {
                        check_arity(1)?;
                        self.uses_wide_bit = true;
                        eval_args(self, out)?;
                        out.push_str("    (call $b32_not)\n");
                        true
                    }
                    "byte" => {
                        check_arity(2)?;
                        eval_args(self, out)?;
                        out.push_str("    (call $yul_byte)\n");
                        true
                    }
                    // EVM argument order: shl(shift, value), shr(shift, value), sar(shift, value)
                    "shl" | "shr" | "sar" => {
                        check_arity(2)?;
                        self.uses_wide_shift = true;
                        let sh_loc = self.alloc_extra_local("ysh", "i32");
                        let val_loc = self.alloc_extra_local("yshv", "i32");
                        self.emit_yul_expr(
                            out,
                            &args[0],
                            outer_locals,
                            yul_scopes,
                            yul_fns,
                            yul_bytes_bridges,
                            true,
                        )?;
                        let _ = writeln!(out, "    (local.set {sh_loc})");
                        self.emit_yul_expr(
                            out,
                            &args[1],
                            outer_locals,
                            yul_scopes,
                            yul_fns,
                            yul_bytes_bridges,
                            true,
                        )?;
                        let _ = writeln!(out, "    (local.set {val_loc})");
                        let helper = match name.as_str() {
                            "shl" => "$u256_shl",
                            "shr" => "$u256_shr",
                            _ => "$i256_shr",
                        };
                        let _ = writeln!(
                            out,
                            "    (call {helper} (local.get {val_loc}) (select (i64.const 256) (i64.load (local.get {sh_loc})) (i64.ne (i64.or (i64.load offset=8 (local.get {sh_loc})) (i64.or (i64.load offset=16 (local.get {sh_loc})) (i64.load offset=24 (local.get {sh_loc})))) (i64.const 0))))"
                        );
                        true
                    }
                    // --- Hashing (Ethereum Keccak-256 + Fortitude native SHA3-256 & Poseidon2) ---
                    "keccak256" | "sha3" | "poseidon2" => {
                        check_arity(2)?;
                        let off_l = self.alloc_extra_local("yho", "i32");
                        let len_l = self.alloc_extra_local("yhl", "i32");
                        self.emit_yul_expr(
                            out,
                            &args[0],
                            outer_locals,
                            yul_scopes,
                            yul_fns,
                            yul_bytes_bridges,
                            true,
                        )?;
                        let _ = writeln!(out, "    (local.set {off_l})");
                        self.emit_yul_expr(
                            out,
                            &args[1],
                            outer_locals,
                            yul_scopes,
                            yul_fns,
                            yul_bytes_bridges,
                            true,
                        )?;
                        let _ = writeln!(out, "    (local.set {len_l})");
                        let hfn = match name.as_str() {
                            "keccak256" => {
                                self.uses_keccak256 = true;
                                "$hash_keccak256"
                            }
                            "poseidon2" => {
                                self.uses_poseidon2_hash = true;
                                "$hash_poseidon2"
                            }
                            _ => "$hash_sha3",
                        };
                        let oi = self.alloc_extra_local("yhoi", "i32");
                        let li = self.alloc_extra_local("yhli", "i32");
                        let _ = writeln!(
                            out,
                            "    (call $evm_ensure_mem)\n    (local.set {oi} (call $evm_u256_to_off (local.get {off_l})))\n    (local.set {li} (call $evm_u256_to_off (local.get {len_l})))\n    (if (i32.and (i32.eqz (global.get $reverted)) (i32.gt_u (local.get {li}) (i32.const 0))) (then (call $evm_touch (i32.add (local.get {oi}) (local.get {li})))))\n    (if (result i32) (global.get $reverted) (then (call $b32_zero)) (else (call $b32_rev (call {hfn} (i32.add (global.get $evm_mem_base) (local.get {oi})) (local.get {li})))))"
                        );
                        true
                    }
                    // --- Virtual EVM Linear Memory ---
                    "mload" => {
                        check_arity(1)?;
                        eval_args(self, out)?;
                        out.push_str("    (call $yul_mload)\n");
                        true
                    }
                    "mstore" => {
                        check_arity(2)?;
                        eval_args(self, out)?;
                        out.push_str("    (call $yul_mstore)\n");
                        false
                    }
                    "mstore8" => {
                        check_arity(2)?;
                        eval_args(self, out)?;
                        out.push_str("    (call $yul_mstore8)\n");
                        false
                    }
                    "msize" => {
                        check_arity(0)?;
                        out.push_str("    (call $evm_ensure_mem)\n    (call $u256_from_u64 (i64.extend_i32_u (global.get $evm_msize)))\n");
                        true
                    }
                    "mcopy" => {
                        check_arity(3)?;
                        eval_args(self, out)?;
                        out.push_str("    (call $yul_mcopy)\n");
                        false
                    }
                    // --- Persistent & Transient Storage ---
                    "sload" => {
                        self.check_can_read_state("assembly sload")?;
                        check_arity(1)?;
                        eval_args(self, out)?;
                        out.push_str("    (call $yul_sload)\n");
                        true
                    }
                    "sstore" => {
                        self.check_can_write_state("assembly sstore")?;
                        check_arity(2)?;
                        eval_args(self, out)?;
                        out.push_str("    (call $yul_sstore)\n");
                        false
                    }
                    "tload" => {
                        self.check_can_read_state("assembly tload")?;
                        if !self.slots {
                            bail!("assembly `tload` requires `--storage slots` (host-backed EIP-1153 transient storage)");
                        }
                        self.uses_yul_tstorage = true;
                        check_arity(1)?;
                        eval_args(self, out)?;
                        out.push_str("    (call $yul_tload)\n");
                        true
                    }
                    "tstore" => {
                        self.check_can_write_state("assembly tstore")?;
                        if !self.slots {
                            bail!("assembly `tstore` requires `--storage slots` (host-backed EIP-1153 transient storage)");
                        }
                        self.uses_yul_tstorage = true;
                        check_arity(2)?;
                        eval_args(self, out)?;
                        out.push_str("    (call $yul_tstore)\n");
                        false
                    }
                    // --- Calldata & Return Data ---
                    "calldataload" => {
                        check_arity(1)?;
                        eval_args(self, out)?;
                        out.push_str("    (call $yul_calldataload)\n");
                        true
                    }
                    "calldatasize" => {
                        check_arity(0)?;
                        out.push_str("    (call $u256_from_u64 (i64.extend_i32_u (global.get $call_len)))\n");
                        true
                    }
                    "calldatacopy" => {
                        check_arity(3)?;
                        eval_args(self, out)?;
                        out.push_str("    (call $yul_calldatacopy)\n");
                        false
                    }
                    "returndatasize" => {
                        check_arity(0)?;
                        out.push_str("    (call $u256_from_u64 (i64.extend_i32_u (global.get $evm_ret_len)))\n");
                        true
                    }
                    "returndatacopy" => {
                        check_arity(3)?;
                        eval_args(self, out)?;
                        out.push_str("    (call $yul_returndatacopy)\n");
                        false
                    }
                    // --- Control Termination ---
                    "return" => {
                        check_arity(2)?;
                        eval_args(self, out)?;
                        out.push_str("    (call $yul_return)\n");
                        false
                    }
                    "revert" => {
                        check_arity(2)?;
                        eval_args(self, out)?;
                        out.push_str("    (call $yul_revert)\n");
                        false
                    }
                    "stop" => {
                        check_arity(0)?;
                        out.push_str("    (global.set $out_ptr (i32.const 0))\n    (global.set $out_len (i32.const 0))\n    (global.set $evm_early_return (i32.const 1))\n");
                        false
                    }
                    "invalid" => {
                        check_arity(0)?;
                        let (ip, il) = self.intern_str("assembly invalid");
                        let _ = writeln!(out, "    (call $set_revert (i32.const {ip}) (i32.const {il}))");
                        false
                    }
                    "pop" => {
                        check_arity(1)?;
                        eval_args(self, out)?;
                        out.push_str("    (drop)\n");
                        false
                    }
                    // --- Cross-Contract Calls (Fortitude `call-contract-gas`, `static-call-gas`, `delegate-call-gas`) ---
                    "call" => {
                        self.check_can_write_state("assembly call")?;
                        check_arity(7)?;
                        self.uses_call_contract_gas = true;
                        self.uses_yul_call = true;
                        eval_args(self, out)?;
                        out.push_str("    (call $yul_call)\n");
                        true
                    }
                    "staticcall" => {
                        self.check_can_read_state("assembly staticcall")?;
                        check_arity(6)?;
                        self.uses_static_call_gas = true;
                        self.uses_yul_staticcall = true;
                        eval_args(self, out)?;
                        out.push_str("    (call $yul_staticcall)\n");
                        true
                    }
                    "delegatecall" => {
                        self.check_can_write_state("assembly delegatecall")?;
                        check_arity(6)?;
                        self.uses_delegate_call = true;
                        self.uses_delegate_call_gas = true;
                        self.uses_yul_delegatecall = true;
                        eval_args(self, out)?;
                        out.push_str("    (call $yul_delegatecall)\n");
                        true
                    }
                    // --- Execution & Chain Context ---
                    "chainid" => {
                        self.check_can_read_state("assembly chainid()")?;
                        check_arity(0)?;
                        self.uses_chain_id = true;
                        out.push_str("    (call $u256_from_u64 (call $ctx_chain_id))\n");
                        true
                    }
                    "caller" => {
                        self.check_can_read_state("assembly caller()")?;
                        check_arity(0)?;
                        self.uses_caller_tag = true;
                        out.push_str("    (call $b32_rev (call $get_caller_tag))\n");
                        true
                    }
                    "address" => {
                        self.check_can_read_state("assembly address()")?;
                        check_arity(0)?;
                        out.push_str("    (call $b32_rev (call $get_contract_address))\n");
                        true
                    }
                    "callvalue" => {
                        self.check_can_read_state("assembly callvalue()")?;
                        check_arity(0)?;
                        self.uses_disclosed_val = true;
                        out.push_str("    (call $get_disclosed_value)\n");
                        true
                    }
                    "number" => {
                        self.check_can_read_state("assembly number()")?;
                        check_arity(0)?;
                        out.push_str("    (call $u256_from_u64 (call $ctx_block_height))\n");
                        true
                    }
                    "timestamp" => {
                        self.check_can_read_state("assembly timestamp()")?;
                        check_arity(0)?;
                        out.push_str("    (call $u256_from_u64 (call $ctx_block_timestamp))\n");
                        true
                    }
                    "gas" => {
                        self.check_can_read_state("assembly gas()")?;
                        check_arity(0)?;
                        out.push_str("    (call $u256_from_u64 (call $ctx_gas_remaining))\n");
                        true
                    }
                    "selfbalance" => {
                        if !self.slots {
                            bail!("assembly `selfbalance()` requires `--storage slots` (FIP-115 custody)");
                        }
                        self.check_can_read_state("assembly selfbalance()")?;
                        check_arity(0)?;
                        self.uses_custody = true;
                        out.push_str("    (i32.load offset=16 (call $host_custody_balances))\n");
                        true
                    }
                    // --- Events (`log0`..`log4`) ---
                    "log0" | "log1" | "log2" | "log3" | "log4" => {
                        self.check_can_write_state("assembly log")?;
                        if !self.slots {
                            bail!("assembly `{name}()` requires `--storage slots` for receipt events");
                        }
                        let tc: usize = name[3..].parse().unwrap();
                        check_arity(2 + tc)?;
                        self.uses_yul_log = true;
                        self.emit_yul_expr(
                            out,
                            &args[0],
                            outer_locals,
                            yul_scopes,
                            yul_fns,
                            yul_bytes_bridges,
                            true,
                        )?;
                        self.emit_yul_expr(
                            out,
                            &args[1],
                            outer_locals,
                            yul_scopes,
                            yul_fns,
                            yul_bytes_bridges,
                            true,
                        )?;
                        let _ = writeln!(out, "    (i32.const {tc})");
                        for ti in 0..4 {
                            if ti < tc {
                                self.emit_yul_expr(
                                    out,
                                    &args[2 + ti],
                                    outer_locals,
                                    yul_scopes,
                                    yul_fns,
                                    yul_bytes_bridges,
                                    true,
                                )?;
                            } else {
                                out.push_str("    (i32.const 0)\n");
                            }
                        }
                        out.push_str("    (call $yul_log)\n");
                        false
                    }
                    // --- Explicit Actionable Diagnostics for Shielded-Incompatible EVM Opcodes ---
                    "origin" => bail!("EVM `origin()` is forbidden on Fortitude (shielded-only chain never exposes persistent origin addresses; use `caller()` / `msg.sender`)"),
                    "selfdestruct" => bail!("EVM `selfdestruct()` is permanently removed on Fortitude (use `FIP-115` custody payouts or `FIP-1967` `freezeImplementation()`)"),
                    "create" | "create2" => bail!("EVM `{name}()` dynamic bytecode creation is forbidden in Fortitude's deterministic integer-only VM (use `cloneContract(sourceImpl, salt, initPayload)` / `FORTCLN1` or deploy via `FORTDEP1`)"),
                    "balance" => bail!("EVM `balance(addr)` is unavailable on Fortitude because native balances are private shielded notes (use `selfbalance()` / `custody.balances()` for contract custody)"),
                    "extcodesize" | "extcodecopy" | "extcodehash" | "codesize" | "codecopy" => {
                        bail!("EVM `{name}()` raw bytecode inspection is unavailable in Fortitude WASI Preview 2 contracts (use `FRC-165` `supportsInterface` or Fortscan verification metadata)")
                    }
                    "coinbase" | "difficulty" | "prevrandao" | "basefee" | "blobbasefee"
                    | "blobhash" | "blockhash" | "gasprice" | "gaslimit" => {
                        bail!("EVM `{name}()` is not exposed by Fortitude's `solid:chain-ctx/context@0.1.0` host interface (Fortitude uses fixed FIP-100 fees, shielded BFT committees, and deterministic block height/timestamp)")
                    }
                    other => bail!("unsupported Yul opcode or function `{other}` in inline assembly"),
                };

                if expect_value && !produced {
                    bail!("void Yul opcode `{name}()` cannot be used where a value is expected");
                }
                Ok(produced)
            }
        }
    }
}

fn u256_limbs_to_be_bytes(limbs: [u64; 4]) -> [u8; 32] {
    let mut be = [0u8; 32];
    be[0..8].copy_from_slice(&limbs[3].to_be_bytes());
    be[8..16].copy_from_slice(&limbs[2].to_be_bytes());
    be[16..24].copy_from_slice(&limbs[1].to_be_bytes());
    be[24..32].copy_from_slice(&limbs[0].to_be_bytes());
    be
}

fn parse_int_type_name(s: &str) -> Option<Type> {
    match s {
        "uint" => return Some(Type::Uint(256)),
        "int" => return Some(Type::Int(256)),
        "u8" => return Some(Type::Uint(8)),
        "u16" => return Some(Type::Uint(16)),
        "u32" => return Some(Type::Uint(32)),
        "u64" => return Some(Type::Uint(64)),
        "u128" => return Some(Type::Uint(128)),
        "i8" => return Some(Type::Int(8)),
        "i16" => return Some(Type::Int(16)),
        "i32" => return Some(Type::Int(32)),
        "i64" => return Some(Type::Int(64)),
        "i128" => return Some(Type::Int(128)),
        _ => {}
    }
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
    None
}

fn stmts_contain_assembly(stmts: &[Stmt]) -> bool {
    for s in stmts {
        let hit = match s {
            Stmt::Assembly(_) => true,
            Stmt::If {
                then_body,
                else_body,
                ..
            } => stmts_contain_assembly(then_body) || stmts_contain_assembly(else_body),
            Stmt::While { body, .. }
            | Stmt::DoWhile { body, .. }
            | Stmt::For { body, .. }
            | Stmt::Defer { body, .. }
            | Stmt::GeneralFor { body, .. }
            | Stmt::Unchecked(body)
            | Stmt::Block(body) => stmts_contain_assembly(body),
            Stmt::TryCatch {
                then_body,
                catch_clauses,
                ..
            } => {
                stmts_contain_assembly(then_body)
                    || catch_clauses.iter().any(|c| match c {
                        CatchClause::Error { body, .. }
                        | CatchClause::Bytes { body, .. }
                        | CatchClause::Any { body } => stmts_contain_assembly(body),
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

fn contract_contains_assembly(contract: &ContractDecl) -> bool {
    if let Some(ctor) = &contract.constructor {
        if stmts_contain_assembly(&ctor.body) {
            return true;
        }
    }
    if contract.functions.iter().any(|f| {
        f.body
            .as_deref()
            .is_some_and(stmts_contain_assembly)
    }) {
        return true;
    }
    if let Some(rc) = &contract.receive {
        if rc.body.as_deref().is_some_and(stmts_contain_assembly) {
            return true;
        }
    }
    if let Some(fb) = &contract.fallback {
        if fb.body.as_deref().is_some_and(stmts_contain_assembly) {
            return true;
        }
    }
    false
}

fn yul_expr_collect_outer_bytes(
    expr: &crate::yul::YulExpr,
    outer_locals: &HashMap<String, Type>,
    shadowed: &HashSet<String>,
    out: &mut Vec<String>,
    seen: &mut HashSet<String>,
) {
    use crate::yul::YulExpr;
    match expr {
        YulExpr::Lit(_) => {}
        YulExpr::Ident(n) => {
            if !shadowed.contains(n)
                && matches!(outer_locals.get(n), Some(Type::Bytes | Type::String))
                && seen.insert(n.clone())
            {
                out.push(n.clone());
            }
        }
        YulExpr::Member { base, .. } => {
            if !shadowed.contains(base)
                && matches!(outer_locals.get(base), Some(Type::Bytes | Type::String))
                && seen.insert(base.clone())
            {
                out.push(base.clone());
            }
        }
        YulExpr::Call { args, .. } => {
            for a in args {
                yul_expr_collect_outer_bytes(a, outer_locals, shadowed, out, seen);
            }
        }
    }
}

fn yul_stmts_collect_outer_bytes_refs(
    stmts: &[crate::yul::YulStmt],
    outer_locals: &HashMap<String, Type>,
    out: &mut Vec<String>,
    seen: &mut HashSet<String>,
) {
    fn walk(
        stmts: &[crate::yul::YulStmt],
        outer_locals: &HashMap<String, Type>,
        shadowed: &mut HashSet<String>,
        out: &mut Vec<String>,
        seen: &mut HashSet<String>,
    ) {
        use crate::yul::YulStmt;
        for st in stmts {
            match st {
                YulStmt::FnDecl { .. } => {}
                YulStmt::Block(inner) => {
                    let mut child = shadowed.clone();
                    walk(inner, outer_locals, &mut child, out, seen);
                }
                YulStmt::VarDecl { names, init } => {
                    if let Some(e) = init {
                        yul_expr_collect_outer_bytes(e, outer_locals, shadowed, out, seen);
                    }
                    for n in names {
                        shadowed.insert(n.clone());
                    }
                }
                YulStmt::Assign { names, value } => {
                    yul_expr_collect_outer_bytes(value, outer_locals, shadowed, out, seen);
                    for n in names {
                        if !shadowed.contains(n)
                            && matches!(outer_locals.get(n), Some(Type::Bytes | Type::String))
                            && seen.insert(n.clone())
                        {
                            out.push(n.clone());
                        }
                    }
                }
                YulStmt::If { cond, body } => {
                    yul_expr_collect_outer_bytes(cond, outer_locals, shadowed, out, seen);
                    let mut child = shadowed.clone();
                    walk(body, outer_locals, &mut child, out, seen);
                }
                YulStmt::Switch {
                    expr,
                    cases,
                    default,
                } => {
                    yul_expr_collect_outer_bytes(expr, outer_locals, shadowed, out, seen);
                    for c in cases {
                        let mut child = shadowed.clone();
                        walk(&c.body, outer_locals, &mut child, out, seen);
                    }
                    if let Some(d) = default {
                        let mut child = shadowed.clone();
                        walk(d, outer_locals, &mut child, out, seen);
                    }
                }
                YulStmt::For {
                    init,
                    cond,
                    post,
                    body,
                } => {
                    let mut child = shadowed.clone();
                    walk(init, outer_locals, &mut child, out, seen);
                    yul_expr_collect_outer_bytes(cond, outer_locals, &child, out, seen);
                    walk(body, outer_locals, &mut child.clone(), out, seen);
                    walk(post, outer_locals, &mut child, out, seen);
                }
                YulStmt::ExprStmt(e) => {
                    yul_expr_collect_outer_bytes(e, outer_locals, shadowed, out, seen);
                }
                YulStmt::Break | YulStmt::Continue | YulStmt::Leave => {}
            }
        }
    }
    let mut shadowed = HashSet::new();
    walk(stmts, outer_locals, &mut shadowed, out, seen);
}

fn yul_expr_may_mutate_mem(expr: &crate::yul::YulExpr) -> bool {
    use crate::yul::YulExpr;
    match expr {
        YulExpr::Call { name, args } => {
            matches!(
                name.as_str(),
                "mstore"
                    | "mstore8"
                    | "mcopy"
                    | "calldatacopy"
                    | "returndatacopy"
                    | "call"
                    | "staticcall"
                    | "delegatecall"
            ) || args.iter().any(yul_expr_may_mutate_mem)
        }
        _ => false,
    }
}

fn yul_stmts_may_mutate_mem(stmts: &[crate::yul::YulStmt]) -> bool {
    use crate::yul::YulStmt;
    for st in stmts {
        let hit = match st {
            YulStmt::Block(b) | YulStmt::FnDecl { body: b, .. } => yul_stmts_may_mutate_mem(b),
            YulStmt::VarDecl { init: Some(e), .. }
            | YulStmt::Assign { value: e, .. }
            | YulStmt::ExprStmt(e) => yul_expr_may_mutate_mem(e),
            YulStmt::If { cond, body } => {
                yul_expr_may_mutate_mem(cond) || yul_stmts_may_mutate_mem(body)
            }
            YulStmt::Switch {
                expr,
                cases,
                default,
            } => {
                yul_expr_may_mutate_mem(expr)
                    || cases.iter().any(|c| yul_stmts_may_mutate_mem(&c.body))
                    || default
                        .as_deref()
                        .is_some_and(yul_stmts_may_mutate_mem)
            }
            YulStmt::For {
                init,
                cond,
                post,
                body,
            } => {
                yul_stmts_may_mutate_mem(init)
                    || yul_expr_may_mutate_mem(cond)
                    || yul_stmts_may_mutate_mem(post)
                    || yul_stmts_may_mutate_mem(body)
            }
            _ => false,
        };
        if hit {
            return true;
        }
    }
    false
}

fn stmts_mention_custody_accept(stmts: &[Stmt], contract: &ContractDecl) -> bool {
    fn lvalue_has<'a>(
        lv: &LValue,
        contract: &'a ContractDecl,
        visited_fns: &mut HashSet<&'a str>,
    ) -> bool {
        match lv {
            LValue::Var(_) => false,
            LValue::Index { base, index } => {
                lvalue_has(base, contract, visited_fns) || expr_has(index, contract, visited_fns)
            }
            LValue::Member { base, .. } => lvalue_has(base, contract, visited_fns),
        }
    }
    fn expr_has<'a>(
        e: &Expr,
        contract: &'a ContractDecl,
        visited_fns: &mut HashSet<&'a str>,
    ) -> bool {
        match e {
            Expr::Call { callee, args } => {
                if callee == "custody.accept" {
                    return true;
                }
                if args.iter().any(|a| expr_has(a, contract, visited_fns)) {
                    return true;
                }
                // `FORLICA-008`: Traverse internal contract helpers called from `receive()`
                // so `receive() { _onDeposit(); }` does not double-accept attached custody value!
                if !callee.contains('.') {
                    if let Some(cf) = contract
                        .functions
                        .iter()
                        .find(|f| f.sig.name == callee.as_str())
                    {
                        if visited_fns.insert(cf.sig.name.as_str()) {
                            if cf
                                .body
                                .as_deref()
                                .is_some_and(|b| walk_stmts(b, contract, visited_fns))
                            {
                                return true;
                            }
                        }
                    }
                }
                false
            }
            Expr::MethodCall {
                receiver,
                value_opt,
                gas_opt,
                args,
                ..
            } => {
                expr_has(receiver, contract, visited_fns)
                    || value_opt
                        .as_deref()
                        .is_some_and(|v| expr_has(v, contract, visited_fns))
                    || gas_opt
                        .as_deref()
                        .is_some_and(|g| expr_has(g, contract, visited_fns))
                    || args.iter().any(|a| expr_has(a, contract, visited_fns))
            }
            Expr::Member { object, .. } | Expr::Unary { expr: object, .. } => {
                expr_has(object, contract, visited_fns)
            }
            Expr::Index { target, index } => {
                expr_has(target, contract, visited_fns) || expr_has(index, contract, visited_fns)
            }
            Expr::Binary { lhs, rhs, .. } => {
                expr_has(lhs, contract, visited_fns) || expr_has(rhs, contract, visited_fns)
            }
            Expr::Ternary {
                cond,
                then_expr,
                else_expr,
            } => {
                expr_has(cond, contract, visited_fns)
                    || expr_has(then_expr, contract, visited_fns)
                    || expr_has(else_expr, contract, visited_fns)
            }
            Expr::Tuple(es) => es.iter().any(|x| expr_has(x, contract, visited_fns)),
            Expr::StructLit { fields, .. } => fields
                .iter()
                .any(|(_, v)| expr_has(v, contract, visited_fns)),
            Expr::NewArray { len, .. } => expr_has(len, contract, visited_fns),
            Expr::Update { target, .. } => lvalue_has(target, contract, visited_fns),
            _ => false,
        }
    }
    fn walk_stmts<'a>(
        stmts: &[Stmt],
        contract: &'a ContractDecl,
        visited_fns: &mut HashSet<&'a str>,
    ) -> bool {
        for s in stmts {
            let hit = match s {
                Stmt::ExprStmt(e)
                | Stmt::Return(Some(e))
                | Stmt::VarDecl { init: Some(e), .. }
                | Stmt::Require { cond: e, .. }
                | Stmt::Assert { cond: e } => expr_has(e, contract, visited_fns),
                Stmt::Assign { target, value, .. } => {
                    lvalue_has(target, contract, visited_fns)
                        || expr_has(value, contract, visited_fns)
                }
                Stmt::TupleAssign { targets, value } => {
                    expr_has(value, contract, visited_fns)
                        || targets.iter().any(|t| match t {
                            TupleTarget::Existing(lv) => lvalue_has(lv, contract, visited_fns),
                            _ => false,
                        })
                }
                Stmt::Delete(lv) => lvalue_has(lv, contract, visited_fns),
                Stmt::Emit { args, .. } | Stmt::RevertCustom { args, .. } => {
                    args.iter().any(|a| expr_has(a, contract, visited_fns))
                }
                Stmt::If {
                    cond,
                    then_body,
                    else_body,
                } => {
                    expr_has(cond, contract, visited_fns)
                        || walk_stmts(then_body, contract, visited_fns)
                        || walk_stmts(else_body, contract, visited_fns)
                }
                Stmt::While { cond, body } | Stmt::DoWhile { body, cond } => {
                    expr_has(cond, contract, visited_fns)
                        || walk_stmts(body, contract, visited_fns)
                }
                Stmt::For { body, .. } | Stmt::Unchecked(body) | Stmt::Block(body) => {
                    walk_stmts(body, contract, visited_fns)
                }
                Stmt::GeneralFor {
                    init,
                    cond,
                    post,
                    body,
                } => {
                    init.as_deref()
                        .is_some_and(|i| walk_stmts(std::slice::from_ref(i), contract, visited_fns))
                        || cond
                            .as_ref()
                            .is_some_and(|c| expr_has(c, contract, visited_fns))
                        || post.as_deref().is_some_and(|p| {
                            walk_stmts(std::slice::from_ref(p), contract, visited_fns)
                        })
                        || walk_stmts(body, contract, visited_fns)
                }
                Stmt::Defer {
                    timestamp,
                    gas_limit,
                    guard,
                    target,
                    ..
                } => {
                    // Note: `defer` body runs in a future transaction; only synchronous args run in `receive()`.
                    expr_has(timestamp, contract, visited_fns)
                        || gas_limit
                            .as_ref()
                            .is_some_and(|g| expr_has(g, contract, visited_fns))
                        || guard
                            .as_ref()
                            .is_some_and(|g| expr_has(g, contract, visited_fns))
                        || target
                            .as_ref()
                            .is_some_and(|lv| lvalue_has(lv, contract, visited_fns))
                }
                Stmt::TryCatch {
                    call,
                    then_body,
                    catch_clauses,
                    ..
                } => {
                    expr_has(call, contract, visited_fns)
                        || walk_stmts(then_body, contract, visited_fns)
                        || catch_clauses.iter().any(|c| match c {
                            CatchClause::Error { body, .. }
                            | CatchClause::Bytes { body, .. }
                            | CatchClause::Any { body } => walk_stmts(body, contract, visited_fns),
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
    let mut visited = HashSet::new();
    walk_stmts(stmts, contract, &mut visited)
}

fn scalar_bit_width(ty: &Type) -> u16 {
    match ty {
        Type::Bool => 1,
        Type::Uint(b) | Type::Int(b) => *b,
        Type::Bytes4 => 32,
        Type::FixedBytes(n) => (*n as u16) * 8,
        _ => 64,
    }
}

fn scalar_bit_mask(ty: &Type) -> u64 {
    match scalar_bit_width(ty) {
        b if b >= 64 => u64::MAX,
        b => (1u64 << b) - 1,
    }
}

fn ensure_hashable_type(ty: &Type, fn_name: &str) -> Result<()> {
    if matches!(
        ty,
        Type::Void
            | Type::Tuple(_)
            | Type::Array(_)
            | Type::FixedArray(_, _)
            | Type::Mapping(_, _)
            | Type::NoteSet
            | Type::MerklePath(_)
    ) {
        bail!("cannot pass non-hashable type {:?} to `{fn_name}()`", ty);
    }
    Ok(())
}

fn parse_abi_sig_param_types(sig_str: &str) -> Result<Vec<Type>> {
    let open = sig_str
        .find('(')
        .ok_or_else(|| anyhow!("invalid ABI signature `{sig_str}`: missing `(`"))?;
    if !sig_str.ends_with(')') {
        bail!("invalid ABI signature `{sig_str}`: missing trailing `)`");
    }
    let inner = &sig_str[(open + 1)..(sig_str.len() - 1)];
    crate::parser::parse_type_list(inner)
}

fn parse_abi_decode_type_expr(expr: &Expr) -> Result<Vec<Type>> {
    let parse_one = |e: &Expr| -> Result<Type> {
        let Expr::Ident(name) = e else {
            bail!("abi.decode type list must contain type names (e.g. `(uint256, bool)`)");
        };
        if let Some(int_ty) = parse_int_type_name(name) {
            return Ok(int_ty);
        }
        match name.as_str() {
            "bool" => Ok(Type::Bool),
            "bytes4" => Ok(Type::Bytes4),
            "bytes32" => Ok(Type::Bytes32),
            "bytes40" => Ok(Type::Bytes40),
            "tag40" => Ok(Type::Tag40),
            "address" => Ok(Type::Address),
            "timer" => Ok(Type::Timer),
            "tag32" => Ok(Type::Tag32),
            "string" => Ok(Type::String),
            "bytes" => Ok(Type::Bytes),
            other => {
                if let Some(rest) = other.strip_prefix("bytes") {
                    if let Ok(n) = rest.parse::<u8>() {
                        if (1..=31).contains(&n) {
                            return Ok(Type::FixedBytes(n));
                        }
                    }
                }
                bail!("unsupported type `{other}` in abi.decode")
            }
        }
    };
    match expr {
        Expr::Tuple(elems) => elems.iter().map(parse_one).collect(),
        other => Ok(vec![parse_one(other)?]),
    }
}

fn fixed_elem_byte_width(ty: &Type) -> Result<usize> {
    match ty {
        Type::Bool => Ok(1),
        Type::Uint(b) | Type::Int(b) if (8..=256).contains(b) && b % 8 == 0 => {
            Ok((*b / 8) as usize)
        }
        Type::Bytes4 => Ok(4),
        Type::Tag40 | Type::Bytes40 => Ok(40),
        Type::Address | Type::Tag32 | Type::Bytes32 | Type::Timer | Type::ContractRef(_) => Ok(32),
        Type::FixedBytes(n) => Ok(*n as usize),
        other => bail!("unsupported dynamic array element type {:?}", other),
    }
}

fn signed_scalar_bounds(bits: u16) -> (i64, i64) {
    if bits >= 64 {
        (i64::MIN, i64::MAX)
    } else {
        let half = 1i64 << (bits - 1);
        (-half, half - 1)
    }
}

fn unsigned_scalar_max(ty: &Type) -> u64 {
    scalar_bit_mask(ty)
}

fn negate_u256_limbs_checked(limbs: [u64; 4], target: &Type) -> Result<[u64; 4]> {
    if limbs == [0, 0, 0, 0] {
        return Ok([0, 0, 0, 0]);
    }
    let Type::Int(bits) = *target else {
        bail!("expected signed integer type for negative literal");
    };
    if !(8..=256).contains(&bits) || bits % 8 != 0 {
        bail!("unsupported signed integer width int{bits}");
    }
    let bit_idx = (bits - 1) as usize;
    let mut max_mag = [0u64; 4];
    max_mag[bit_idx / 64] = 1u64 << (bit_idx % 64);
    let exceeds = (0..4).rev().find_map(|i| {
        if limbs[i] != max_mag[i] {
            Some(limbs[i] > max_mag[i])
        } else {
            None
        }
    });
    if exceeds == Some(true) {
        bail!("negative integer literal out of range for {:?}", target);
    }
    let mut out = [0u64; 4];
    let mut carry = 1u64;
    for i in 0..4 {
        let inv = !limbs[i];
        let (s, c) = inv.overflowing_add(carry);
        out[i] = s;
        carry = c as u64;
    }
    Ok(out)
}

fn collect_stmt_locals(
    stmts: &[Stmt],
    locals: &mut HashMap<String, Type>,
    decls: &mut String,
) -> Result<()> {
    for s in stmts {
        match s {
            Stmt::VarDecl { ty, name, .. } => {
                if locals.contains_key(name) {
                    bail!("duplicate local variable declaration `{name}`");
                }
                locals.insert(name.clone(), ty.clone());
                let _ = writeln!(decls, "    (local $l_{name} {})", wasm_ty(ty));
            }
            Stmt::TupleAssign { targets, .. } => {
                for t in targets {
                    if let TupleTarget::Decl { ty, name, .. } = t {
                        if locals.contains_key(name) {
                            bail!("duplicate local variable declaration `{name}`");
                        }
                        locals.insert(name.clone(), ty.clone());
                        let _ = writeln!(decls, "    (local $l_{name} {})", wasm_ty(ty));
                    }
                }
            }
            Stmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_stmt_locals(then_body, locals, decls)?;
                collect_stmt_locals(else_body, locals, decls)?;
            }
            Stmt::While { body, .. }
            | Stmt::DoWhile { body, .. }
            | Stmt::Unchecked(body)
            | Stmt::Block(body) => collect_stmt_locals(body, locals, decls)?,
            Stmt::For { var, body, .. } => {
                // `[MEDIUM-R1]`: reject shadowing outer params/locals BEFORE registering the loop var!
                if locals.contains_key(var) {
                    bail!("for-loop variable `{var}` shadows an existing parameter or local variable");
                }
                locals.insert(var.clone(), Type::Uint(32));
                let _ = writeln!(decls, "    (local $l_{var} i64)");
                collect_stmt_locals(body, locals, decls)?;
            }
            Stmt::GeneralFor { init, body, .. } => {
                if let Some(i) = init {
                    collect_stmt_locals(std::slice::from_ref(i.as_ref()), locals, decls)?;
                }
                collect_stmt_locals(body, locals, decls)?;
            }
            Stmt::TryCatch {
                returns,
                then_body,
                catch_clauses,
                ..
            } => {
                for p in returns {
                    if !locals.contains_key(&p.name) {
                        locals.insert(p.name.clone(), p.ty.clone());
                        let _ = writeln!(decls, "    (local $l_{} {})", p.name, wasm_ty(&p.ty));
                    }
                }
                collect_stmt_locals(then_body, locals, decls)?;
                for clause in catch_clauses {
                    match clause {
                        CatchClause::Error { var, body } => {
                            if let Some(ev) = var {
                                if !locals.contains_key(ev) {
                                    locals.insert(ev.clone(), Type::String);
                                    let _ = writeln!(decls, "    (local $l_{ev} i32)");
                                }
                            }
                            collect_stmt_locals(body, locals, decls)?;
                        }
                        CatchClause::Bytes { var, body } => {
                            if let Some(bv) = var {
                                if !locals.contains_key(bv) {
                                    locals.insert(bv.clone(), Type::Bytes);
                                    let _ = writeln!(decls, "    (local $l_{bv} i32)");
                                }
                            }
                            collect_stmt_locals(body, locals, decls)?;
                        }
                        CatchClause::Any { body } => {
                            collect_stmt_locals(body, locals, decls)?;
                        }
                    }
                }
            }
            Stmt::CircuitBlock(_) => {}
            _ => {}
        }
    }
    Ok(())
}

fn flatten_lvalue_indices(lv: &LValue) -> Result<(String, bool, Vec<Expr>)> {
    match lv {
        LValue::Var(n) => Ok((n.clone(), false, Vec::new())),
        LValue::Index { base, index } => {
            let (name, is_this, mut idxs) = flatten_lvalue_indices(base)?;
            idxs.push(index.clone());
            Ok((name, is_this, idxs))
        }
        LValue::Member { base, field } => {
            if matches!(base.as_ref(), LValue::Var(b) if b == "this") {
                Ok((field.clone(), true, Vec::new()))
            } else {
                bail!("unresolved member lvalue `.{field}`")
            }
        }
    }
}

fn flatten_expr_indices(e: &Expr) -> Result<(String, bool, Vec<Expr>)> {
    match e {
        Expr::Ident(n) => Ok((n.clone(), false, Vec::new())),
        Expr::Member { object, field } if matches!(object.as_ref(), Expr::Ident(b) if b == "this") => {
            Ok((field.clone(), true, Vec::new()))
        }
        Expr::Index { target, index } => {
            let (name, is_this, mut idxs) = flatten_expr_indices(target)?;
            idxs.push((**index).clone());
            Ok((name, is_this, idxs))
        }
        _ => bail!("mapping index base must be a state mapping identifier"),
    }
}

fn unwrap_mapping(ty: &Type, depth: usize) -> Result<(Vec<Type>, Type)> {
    let mut keys = Vec::new();
    let mut cur = ty;
    for _ in 0..depth {
        match cur {
            Type::Mapping(k, v) => {
                keys.push((**k).clone());
                cur = v;
            }
            other => bail!("cannot index into non-mapping type {:?}", other),
        }
    }
    Ok((keys, cur.clone()))
}

/// Promotes two binary operand types to their common integer/value type, rejecting
/// mixed signed and unsigned integer operands at compile time (`[FORC-01]`) and never
/// silently truncating wider fixed-bytes (`bytes32`) down to narrower `bytesN` (`bytes16`).
fn promote_binary_types(a: &Type, b: &Type) -> Result<Type> {
    if a == b {
        return Ok(a.clone());
    }
    if matches!((a, b), (Type::Timer, Type::Bool) | (Type::Bool, Type::Timer)) {
        return Ok(Type::Bool);
    }
    if (a.is_signed() && matches!(b, Type::Uint(_)))
        || (b.is_signed() && matches!(a, Type::Uint(_)))
    {
        bail!(
            "cannot mix signed {:?} and unsigned {:?} operands in binary expression; use an explicit cast",
            a,
            b
        );
    }
    if let (Type::ContractRef(a_name), Type::ContractRef(b_name)) = (a, b) {
        if a_name != b_name {
            bail!(
                "cannot compare distinct contract/interface types `{a_name}` and `{b_name}`; cast to `address` first"
            );
        }
    }
    if a.is_bytes40_like() || b.is_bytes40_like() {
        return match (a, b) {
            (Type::Tag40, Type::Tag40) => Ok(Type::Tag40),
            (Type::Bytes40, Type::Bytes40)
            | (Type::Tag40, Type::Bytes40)
            | (Type::Bytes40, Type::Tag40) => Ok(Type::Bytes40),
            (Type::Tag40, Type::Tag32) | (Type::Tag32, Type::Tag40) => Ok(Type::Tag32),
            _ => bail!(
                "incompatible operand types {:?} and {:?} in binary expression (convert via `tag40.forSelf(...)`, `bytes40(...)`, or `bytes32(...)`)",
                a,
                b
            ),
        };
    }
    let fb_width = |t: &Type| -> Option<u8> {
        match t {
            Type::Bytes4 => Some(4),
            Type::Bytes32 | Type::Address | Type::Tag32 | Type::Timer | Type::ContractRef(_) => Some(32),
            Type::FixedBytes(n) => Some(*n),
            _ => None,
        }
    };
    if let (Some(wa), Some(wb)) = (fb_width(a), fb_width(b)) {
        if (*a == Type::Timer || *b == Type::Timer)
            && !matches!(
                (a, b),
                (Type::Timer, Type::Timer)
                    | (Type::Timer, Type::Bytes32)
                    | (Type::Bytes32, Type::Timer)
            )
        {
            bail!("incompatible operand types {:?} and {:?} in binary expression", a, b);
        }
        return if wa == 32 {
            Ok(a.clone())
        } else if wb == 32 {
            Ok(b.clone())
        } else {
            let w = wa.max(wb);
            Ok(if w == 4 {
                Type::Bytes4
            } else {
                Type::FixedBytes(w)
            })
        };
    }
    match (a, b) {
        (Type::Uint(w1), Type::Uint(w2)) => Ok(Type::Uint((*w1).max(*w2))),
        (Type::Int(w1), Type::Int(w2)) => Ok(Type::Int((*w1).max(*w2))),
        (Type::String, Type::String) => Ok(Type::String),
        (Type::Bytes, Type::Bytes) => Ok(Type::Bytes),
        _ => bail!(
            "incompatible operand types {:?} and {:?} in binary expression",
            a,
            b
        ),
    }
}

/// Analyzes free local variables referenced inside a `defer(...)` guard and body, returning them
/// in deterministic sorted order for by-value ABI serialization.
fn collect_deferred_captures(
    guard: Option<&Expr>,
    body: &[Stmt],
    outer_locals: &HashMap<String, Type>,
) -> Result<Vec<(String, Type)>> {
    fn visit_lvalue(
        lv: &LValue,
        outer: &HashMap<String, Type>,
        bound: &HashSet<String>,
        captured: &mut HashSet<String>,
    ) {
        match lv {
            LValue::Var(n) => {
                if !bound.contains(n) && outer.contains_key(n) {
                    captured.insert(n.clone());
                }
            }
            LValue::Index { base, index } => {
                visit_lvalue(base, outer, bound, captured);
                visit_expr(index, outer, bound, captured);
            }
            LValue::Member { base, .. } => {
                if !matches!(base.as_ref(), LValue::Var(b) if b == "this") {
                    visit_lvalue(base, outer, bound, captured);
                }
            }
        }
    }

    fn visit_expr(
        expr: &Expr,
        outer: &HashMap<String, Type>,
        bound: &HashSet<String>,
        captured: &mut HashSet<String>,
    ) {
        match expr {
            Expr::Ident(n) => {
                if !bound.contains(n) && outer.contains_key(n) {
                    captured.insert(n.clone());
                }
            }
            Expr::Member { object, field } => {
                // Pass 2 NEW-3: Do not capture outer locals named `msg`/`block`/`tx` when
                // referencing built-in chain context members (`msg.sender`, `block.timestamp`, etc.),
                // while still capturing `msg` on `msg.length`!
                let is_builtin_ctx = matches!(
                    (object.as_ref(), field.as_str()),
                    (Expr::Ident(o), _) if o == "this"
                ) || matches!(
                    (object.as_ref(), field.as_str()),
                    (
                        Expr::Ident(o),
                        "sender"
                            | "callerTag"
                            | "attachedCommitment"
                            | "disclosedValue"
                            | "value"
                            | "hasDisclosedValue"
                            | "data"
                            | "sig"
                            | "contractAddress"
                    ) if o == "msg"
                ) || matches!(
                    (object.as_ref(), field.as_str()),
                    (Expr::Ident(o), "number" | "timestamp") if o == "block"
                ) || matches!(
                    (object.as_ref(), field.as_str()),
                    (Expr::Ident(o), "origin") if o == "tx"
                );
                if !is_builtin_ctx {
                    visit_expr(object, outer, bound, captured);
                }
            }
            Expr::Index { target, index } => {
                visit_expr(target, outer, bound, captured);
                visit_expr(index, outer, bound, captured);
            }
            Expr::Call { callee, args } => {
                if let Some((obj, _)) = callee.split_once('.') {
                    let is_builtin_call = obj == "this"
                        || matches!(
                            callee.as_str(),
                            "abi.encode"
                                | "abi.encodePacked"
                                | "abi.encodeWithSelector"
                                | "abi.encodeWithSignature"
                                | "abi.encodeCall"
                                | "abi.decode"
                                | "crypto.sha3"
                                | "crypto.blake3"
                                | "crypto.poseidon2"
                                | "crypto.poseidon2Compress"
                                | "crypto.verifyMlDsa65"
                                | "crypto.verifyMlDsa87"
                                | "crypto.verifySlhDsa"
                                | "custody.accept"
                                | "custody.balances"
                                | "custody.burn"
                                | "custody.emitSealedOutput"
                                | "custody.acceptNote"
                                | "custody.forwardNote"
                                | "zk.verify"
                                | "shielded.emitNote"
                                | "proxy.delegatecall"
                                | "bytes.concat"
                                | "string.concat"
                        );
                    if !is_builtin_call && !bound.contains(obj) && outer.contains_key(obj) {
                        captured.insert(obj.to_string());
                    }
                }
                for a in args {
                    visit_expr(a, outer, bound, captured);
                }
            }
            Expr::MethodCall {
                receiver,
                value_opt,
                gas_opt,
                args,
                ..
            } => {
                visit_expr(receiver, outer, bound, captured);
                if let Some(v) = value_opt {
                    visit_expr(v, outer, bound, captured);
                }
                if let Some(g) = gas_opt {
                    visit_expr(g, outer, bound, captured);
                }
                for a in args {
                    visit_expr(a, outer, bound, captured);
                }
            }
            Expr::NewArray { len, .. } => visit_expr(len, outer, bound, captured),
            Expr::StructLit { fields, .. } => {
                for (_, e) in fields {
                    visit_expr(e, outer, bound, captured);
                }
            }
            Expr::Ternary {
                cond,
                then_expr,
                else_expr,
            } => {
                visit_expr(cond, outer, bound, captured);
                visit_expr(then_expr, outer, bound, captured);
                visit_expr(else_expr, outer, bound, captured);
            }
            Expr::Tuple(es) => {
                for e in es {
                    visit_expr(e, outer, bound, captured);
                }
            }
            Expr::Update { target, .. } => visit_lvalue(target, outer, bound, captured),
            Expr::Unary { expr: inner, .. } => visit_expr(inner, outer, bound, captured),
            Expr::Binary { lhs, rhs, .. } => {
                visit_expr(lhs, outer, bound, captured);
                visit_expr(rhs, outer, bound, captured);
            }
            Expr::IntLit(_)
            | Expr::BoolLit(_)
            | Expr::StrLit(_)
            | Expr::HexLit(_)
            | Expr::TypeMeta { .. } => {}
        }
    }

    fn visit_yul_expr(
        expr: &crate::yul::YulExpr,
        outer: &HashMap<String, Type>,
        bound: &HashSet<String>,
        captured: &mut HashSet<String>,
    ) {
        use crate::yul::YulExpr;
        match expr {
            YulExpr::Lit(_) => {}
            YulExpr::Ident(n) => {
                if !bound.contains(n) && outer.contains_key(n) {
                    captured.insert(n.clone());
                }
            }
            YulExpr::Member { base: n, field } => {
                if field == "length" && !bound.contains(n) && outer.contains_key(n) {
                    captured.insert(n.clone());
                }
            }
            YulExpr::Call { args, .. } => {
                for a in args {
                    visit_yul_expr(a, outer, bound, captured);
                }
            }
        }
    }

    fn visit_yul_stmts(
        stmts: &[crate::yul::YulStmt],
        outer: &HashMap<String, Type>,
        bound: &mut HashSet<String>,
        captured: &mut HashSet<String>,
    ) {
        use crate::yul::YulStmt;
        for st in stmts {
            match st {
                YulStmt::FnDecl { .. } | YulStmt::Break | YulStmt::Continue | YulStmt::Leave => {}
                YulStmt::Block(inner) => {
                    let mut b = bound.clone();
                    visit_yul_stmts(inner, outer, &mut b, captured);
                }
                YulStmt::VarDecl { names, init } => {
                    if let Some(e) = init {
                        visit_yul_expr(e, outer, bound, captured);
                    }
                    for n in names {
                        bound.insert(n.clone());
                    }
                }
                YulStmt::Assign { names, value } => {
                    visit_yul_expr(value, outer, bound, captured);
                    for n in names {
                        if !bound.contains(n) && outer.contains_key(n) {
                            captured.insert(n.clone());
                        }
                    }
                }
                YulStmt::If { cond, body } => {
                    visit_yul_expr(cond, outer, bound, captured);
                    let mut b = bound.clone();
                    visit_yul_stmts(body, outer, &mut b, captured);
                }
                YulStmt::Switch {
                    expr,
                    cases,
                    default,
                } => {
                    visit_yul_expr(expr, outer, bound, captured);
                    for c in cases {
                        let mut b = bound.clone();
                        visit_yul_stmts(&c.body, outer, &mut b, captured);
                    }
                    if let Some(d) = default {
                        let mut b = bound.clone();
                        visit_yul_stmts(d, outer, &mut b, captured);
                    }
                }
                YulStmt::For {
                    init,
                    cond,
                    post,
                    body,
                } => {
                    let mut b = bound.clone();
                    visit_yul_stmts(init, outer, &mut b, captured);
                    visit_yul_expr(cond, outer, &b, captured);
                    let mut bb = b.clone();
                    visit_yul_stmts(body, outer, &mut bb, captured);
                    visit_yul_stmts(post, outer, &mut b, captured);
                }
                YulStmt::ExprStmt(e) => visit_yul_expr(e, outer, bound, captured),
            }
        }
    }

    fn visit_stmts(
        stmts: &[Stmt],
        outer: &HashMap<String, Type>,
        bound: &mut HashSet<String>,
        captured: &mut HashSet<String>,
    ) {
        for s in stmts {
            match s {
                Stmt::VarDecl { name, init, .. } => {
                    if let Some(e) = init {
                        visit_expr(e, outer, bound, captured);
                    }
                    bound.insert(name.clone());
                }
                Stmt::Assign { target, value, .. } => {
                    visit_lvalue(target, outer, bound, captured);
                    visit_expr(value, outer, bound, captured);
                }
                Stmt::TupleAssign { targets, value } => {
                    visit_expr(value, outer, bound, captured);
                    for t in targets {
                        match t {
                            TupleTarget::Ignore => {}
                            TupleTarget::Decl { name, .. } => {
                                bound.insert(name.clone());
                            }
                            TupleTarget::Existing(lv) => visit_lvalue(lv, outer, bound, captured),
                        }
                    }
                }
                Stmt::Require { cond, .. } | Stmt::Assert { cond } => {
                    visit_expr(cond, outer, bound, captured);
                }
                Stmt::RevertCustom { args, .. } | Stmt::Emit { args, .. } => {
                    for a in args {
                        visit_expr(a, outer, bound, captured);
                    }
                }
                Stmt::If {
                    cond,
                    then_body,
                    else_body,
                } => {
                    visit_expr(cond, outer, bound, captured);
                    let mut b1 = bound.clone();
                    visit_stmts(then_body, outer, &mut b1, captured);
                    let mut b2 = bound.clone();
                    visit_stmts(else_body, outer, &mut b2, captured);
                }
                Stmt::Defer {
                    timestamp,
                    gas_limit,
                    guard,
                    body,
                    target,
                } => {
                    if let Some(lv) = target {
                        visit_lvalue(lv, outer, bound, captured);
                    }
                    visit_expr(timestamp, outer, bound, captured);
                    if let Some(g) = gas_limit {
                        visit_expr(g, outer, bound, captured);
                    }
                    if let Some(g) = guard {
                        visit_expr(g, outer, bound, captured);
                    }
                    let mut b = bound.clone();
                    visit_stmts(body, outer, &mut b, captured);
                }
                Stmt::While { cond, body } | Stmt::DoWhile { body, cond } => {
                    visit_expr(cond, outer, bound, captured);
                    let mut b = bound.clone();
                    visit_stmts(body, outer, &mut b, captured);
                }
                Stmt::For { var, body, .. } => {
                    let mut b = bound.clone();
                    b.insert(var.clone());
                    visit_stmts(body, outer, &mut b, captured);
                }
                Stmt::GeneralFor {
                    init,
                    cond,
                    post,
                    body,
                } => {
                    let mut b = bound.clone();
                    if let Some(i) = init {
                        visit_stmts(std::slice::from_ref(i.as_ref()), outer, &mut b, captured);
                    }
                    if let Some(c) = cond {
                        visit_expr(c, outer, &b, captured);
                    }
                    if let Some(p) = post {
                        visit_stmts(std::slice::from_ref(p.as_ref()), outer, &mut b, captured);
                    }
                    visit_stmts(body, outer, &mut b, captured);
                }
                Stmt::TryCatch {
                    call,
                    returns,
                    then_body,
                    catch_clauses,
                } => {
                    visit_expr(call, outer, bound, captured);
                    let mut bt = bound.clone();
                    for p in returns {
                        bt.insert(p.name.clone());
                    }
                    visit_stmts(then_body, outer, &mut bt, captured);
                    for cl in catch_clauses {
                        let mut bc = bound.clone();
                        match cl {
                            CatchClause::Error { var, body }
                            | CatchClause::Bytes { var, body } => {
                                if let Some(v) = var {
                                    bc.insert(v.clone());
                                }
                                visit_stmts(body, outer, &mut bc, captured);
                            }
                            CatchClause::Any { body } => {
                                visit_stmts(body, outer, &mut bc, captured);
                            }
                        }
                    }
                }
                Stmt::Delete(lv) => visit_lvalue(lv, outer, bound, captured),
                Stmt::Block(inner) | Stmt::Unchecked(inner) | Stmt::CircuitBlock(inner) => {
                    let mut b = bound.clone();
                    visit_stmts(inner, outer, &mut b, captured);
                }
                Stmt::Return(Some(e)) | Stmt::ExprStmt(e) => visit_expr(e, outer, bound, captured),
                Stmt::Assembly(block) => {
                    let mut b = bound.clone();
                    visit_yul_stmts(&block.stmts, outer, &mut b, captured);
                }
                Stmt::Revert { .. }
                | Stmt::Break
                | Stmt::Continue
                | Stmt::Return(None)
                | Stmt::ModifierPlaceholder => {}
            }
        }
    }

    let mut captured_names = HashSet::new();
    let empty_bound = HashSet::new();
    if let Some(g) = guard {
        visit_expr(g, outer_locals, &empty_bound, &mut captured_names);
    }
    let mut body_bound = HashSet::new();
    visit_stmts(body, outer_locals, &mut body_bound, &mut captured_names);

    let mut names: Vec<String> = captured_names.into_iter().collect();
    names.sort();
    let mut out = Vec::with_capacity(names.len());
    for name in names {
        let ty = outer_locals[&name].clone();
        match &ty {
            Type::Bool
            | Type::Uint(_)
            | Type::Int(_)
            | Type::Bytes4
            | Type::Bytes32
            | Type::Bytes40
            | Type::Tag40
            | Type::Address
            | Type::Timer
            | Type::FixedBytes(_)
            | Type::Tag32
            | Type::ContractRef(_)
            | Type::String
            | Type::Bytes
            | Type::Array(_) => out.push((name, ty)),
            other => bail!(
                "defer(...) cannot capture local variable `{name}` of non-value type {:?}",
                other
            ),
        }
    }
    Ok(out)
}

fn read_uleb128_u32(bytes: &[u8], pos: &mut usize) -> Result<u32> {
    let mut val: u32 = 0;
    let mut shift = 0u32;
    loop {
        let b = *bytes
            .get(*pos)
            .ok_or_else(|| anyhow!("unexpected EOF reading Wasm LEB128"))?;
        *pos += 1;
        let low = (b & 0x7f) as u32;
        if shift >= 32 || (shift == 28 && low > 0x0f) {
            bail!("Wasm LEB128 u32 overflow");
        }
        val |= low << shift;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
    }
}

/// Deterministically strips Wasm `"name"` custom sections from a core Wasm module while
/// preserving all standard sections and non-`name` custom sections byte-for-byte.
pub(crate) fn strip_name_custom_sections(wasm: &[u8]) -> Result<Vec<u8>> {
    if wasm.len() < 8 || &wasm[0..8] != b"\0asm\x01\x00\x00\x00" {
        bail!("expected valid core Wasm module header");
    }
    let mut out = Vec::with_capacity(wasm.len());
    out.extend_from_slice(&wasm[0..8]);
    let mut pos = 8usize;
    while pos < wasm.len() {
        let sec_start = pos;
        let sec_id = wasm[pos];
        pos += 1;
        let sec_len = read_uleb128_u32(wasm, &mut pos)? as usize;
        let sec_end = pos
            .checked_add(sec_len)
            .ok_or_else(|| anyhow!("Wasm section length overflow"))?;
        if sec_end > wasm.len() {
            bail!("Wasm section extends past EOF");
        }
        let mut skip = false;
        if sec_id == 0 {
            let mut name_pos = pos;
            let name_len = read_uleb128_u32(wasm, &mut name_pos)? as usize;
            let name_end = name_pos
                .checked_add(name_len)
                .ok_or_else(|| anyhow!("Wasm custom section name overflow"))?;
            if name_end > sec_end {
                bail!("Wasm custom section name extends past section end");
            }
            if &wasm[name_pos..name_end] == b"name" {
                skip = true;
            }
        }
        if !skip {
            out.extend_from_slice(&wasm[sec_start..sec_end]);
        }
        pos = sec_end;
    }
    Ok(out)
}

#[cfg(test)]
mod codegen_strip_tests {
    use super::strip_name_custom_sections;
    use std::borrow::Cow;
    use wasm_encoder::{CustomSection, Section};

    #[test]
    fn strips_only_name_custom_sections_deterministically() {
        let wat = r#"(module (func $helper (param $x i32) (result i32) (local.get $x)))"#;
        let mut raw = wat::parse_str(wat).unwrap();
        CustomSection {
            name: Cow::Borrowed("keep-me"),
            data: Cow::Borrowed(b"payload"),
        }
        .append_to(&mut raw);
        let stripped_a = strip_name_custom_sections(&raw).unwrap();
        let stripped_b = strip_name_custom_sections(&raw).unwrap();
        assert_eq!(stripped_a, stripped_b);
        assert!(stripped_a.len() < raw.len());
        assert!(stripped_a.windows(7).any(|w| w == b"keep-me"));
        assert!(!stripped_a.windows(6).any(|w| w == b"helper"));
    }
}
