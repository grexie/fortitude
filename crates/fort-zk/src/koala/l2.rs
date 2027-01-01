//! `FIP-114` Level 2 Universal Programmable KoalaBear + Poseidon2-16 ZK-STARK Engine.
//!
//! Compiles bounded deterministic circuit programs (`Fip114Program`, emitted by `forc` for
//! `external shielded` contract functions) into:
//! - A preprocessed `Fip114L2Air` commitment (`FTL2DS01`, exact fixed 556-byte descriptor `<= 4,096 B`)
//! - A deterministic 32-byte `verifier_id = SHA3-256("fort:fip114:l2:verifier:v1:" || desc)`
//! - Deterministic `proof_weight = 1 << (log_rows - 8)` (`8 -> 1, 9 -> 2, 10 -> 4, 11 -> 8`)
//! - Real zero-knowledge blinded Plonky3 FRI STARK proofs (`FTL2PF01` / `FTL2PF02`) using `HidingFriPcs`
//!   (4 random blinding codewords) + `MerkleTreeHidingMmcs` (`LEAF_SALT = 4`, 124-bit per-leaf salts)
//!   + portable RFC 8439 `ChaCha12Rng` with `v0.9.0` hardened standalone FRI (`q = 52`/`54`, `log_blowup = 4`,
//!   `query_pow = 18`, `commit_pow = 16`, `batch_pow = 20`, `ood_pow = 12`: `>= 107.9`-bit proven
//!   Johnson LDR / `~113.69`-bit conjectured soundness under `p3-security` (`PLONKY3-002`), zero trusted setup, compiles
//!   cleanly to both native and `wasm32`!).
//! - Cold sub-few-millisecond on-chain verification (`verify_fip114_l2_cold` / `verify_fip114_l2_cold_v2`)
//!   from a statement-bound `FTL2ST01` or `(chain_id, contract_address)`-bound `FTL2ST02` envelope
//!   without rebuilding the circuit or storing source code on-chain.

use super::hash::{
    bytes32_to_koala_strict, hash_bytes_to_koala, koala_digest_to_bytes32, limbs5_pad8,
    u128_to_limbs5, KoalaDigest, KOALABEAR_MODULUS, KOALA_TREE_DEPTH,
};
use super::prover::{
    make_standalone_stark_config, make_standalone_stark_config_for_protocol, LeafCfg, LeafProof,
    LEAF_CAP_HEIGHT,
};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::{
    GenericPoseidon2LinearLayersKoalaBear, KoalaBear as F,
    KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL as RC_FIN,
    KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL as RC_INIT,
    KOALABEAR_POSEIDON2_RC_16_INTERNAL as RC_INT,
};
use p3_matrix::dense::RowMajorMatrix;
use p3_poseidon2::GenericPoseidon2LinearLayers;
use p3_symmetric::MerkleCap;
use p3_uni_stark::{
    prove_with_preprocessed, setup_preprocessed, verify_with_preprocessed, PreprocessedProverData,
    PreprocessedVerifierKey,
};
use serde::{Deserialize, Serialize};
use sha3::{Digest as Sha3Digest, Sha3_256};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, OnceLock};
use zeroize::Zeroize;

/// Hard `FIP-114` Level 2 consensus ceilings (prevents unbounded prover/verifier DoS).
pub const MIN_L2_LOG_ROWS: usize = 8; // 256 rows
pub const MAX_L2_LOG_ROWS: usize = 11; // 2,048 rows
pub const MAX_L2_PUBLIC_BLOCKS: usize = 16; // 16 × 8 = 128 KoalaBear felts (512 bytes)
pub const MAX_L2_REGS: usize = 8;
pub const MAX_L2_VALS: usize = 8;
pub const MAX_L2_OPS: usize = 256;
pub const MAX_L2_SPONGE_INPUTS: usize = 8;
pub const MAX_L2_PROOF_BYTES: usize = 256 * 1024; // 256 KiB ceiling (<= MAX_STARK_PROOF_BYTES 262,400 B; hardened q = 20 proofs)
pub const L2_CAP_ROOTS: usize = 1 << LEAF_CAP_HEIGHT; // 16 roots × 32B = 512B

/// Wire magic prefixes for `FIP-114` Level 2 artifacts.
pub const L2_DESC_MAGIC: &[u8; 8] = b"FTL2DS01";
pub const L2_STMT_MAGIC: &[u8; 8] = b"FTL2ST01";
/// Protocol V15+ (`ZK-010`) statement envelope automatically binding `(chain_id, contract_address)`
/// directly into the `Fip114L2Air` Fiat-Shamir public values transcript.
pub const L2_STMT_MAGIC_V2: &[u8; 8] = b"FTL2ST02";
pub const L2_PROOF_MAGIC: &[u8; 8] = b"FTL2PF01";
/// Protocol V15+ (`ZK-010`) proof magic paired with `FTL2ST02` domain-bound proofs.
pub const L2_PROOF_MAGIC_V2: &[u8; 8] = b"FTL2PF02";

/// Computes the canonical `ZK-010` domain-binding context digest appended automatically to
/// `Fip114L2Air` public values for `FTL2ST02` / `FTL2PF02` proofs so every L2 proof is
/// cryptographically bound to `(chain_id, contract_address)` even when the circuit omits
/// explicit `this.address`.
pub fn compute_l2_domain_context(chain_id: u64, contract_address: &[u8; 32]) -> KoalaDigest {
    let mut pre = [0u8; 22 + 8 + 32];
    pre[..22].copy_from_slice(b"fort:fip114:l2:ctx:v2:");
    pre[22..30].copy_from_slice(&chain_id.to_le_bytes());
    pre[30..62].copy_from_slice(contract_address);
    hash_bytes_to_koala(&pre)
}

/// Exact fixed byte length of a canonical `FTL2DS01` descriptor (`556 B <= 4,096 B`).
pub const L2_DESCRIPTOR_BYTES: usize = 8 + 1 + 1 + 2 + 32 + L2_CAP_ROOTS * 32; // 556 bytes

const L2_MAIN_W: usize = 156;
const L2_PREP_W: usize = 135;
const ROWS_PER_SLOT: usize = 7;

// Main trace column offsets (156 cols)
const C_ST: usize = 0; // 0..16   : Poseidon2-16 state
const C_MID: usize = 16; // 16..32  : Poseidon2-16 intermediate S-box witness
const C_REG: usize = 32; // 32..96  : 8 × 8-felt persistent digest registers R0..R7
const C_VAL: usize = 96; // 96..136 : 8 × 5-limb range-checked uint128 registers V0..V7
const C_BITS: usize = 136; // 136..152: 8 × (bit, acc) on rows 0..128; carry bits on U128_EQ; s_0..7 on NEQ
const C_MDIR: usize = 152; // 152     : Merkle direction bit in {0, 1}
const C_ACT: usize = 153; // 153     : Constant boolean activity flag in {0, 1}
const C_NEQ_INV: usize = 154; // 154   : Multiplicative inverse witness for AssertNeq
const C_NEQ_DIFF: usize = 155; // 155  : Selected differing lane witness for AssertNeq

// Preprocessed column offsets (135 cols, single-row only)
const P_PH0: usize = 0; // 0..6
const P_CAP_DOM: usize = 6;
const P_CAP_INIT: usize = 7;
const P_SPONGE_CAP: usize = 8;
const P_CONST_VAL: usize = 9;
const P_CONST_LO: usize = 10;
const P_CONST_HI: usize = 11;
const P_LO_FROM_PREV: usize = 12;
const P_HI_FROM_PREV: usize = 13;
const P_LO_FROM_REG: usize = 14; // 14..22 (8)
const P_LO_FROM_VAL: usize = 22; // 22..30 (8)
const P_HI_FROM_REG: usize = 30; // 30..38 (8)
const P_HI_FROM_VAL: usize = 38; // 38..46 (8)
const P_REG_WRITE: usize = 46; // 46..54 (8)
const P_MERKLE_STEP: usize = 54;
const P_PUB_BIND: usize = 55; // 55..71 (16)
const P_PUB_BIND_ACT: usize = 71; // 71..87 (16)
const P_HI_PUB_BIND: usize = 87; // 87..103 (16)
const P_EQ_CHK: usize = 103;
const P_EQ_ACT_CHK: usize = 104;
const P_NEQ_CHK: usize = 105;
const P_ALU_ADD: usize = 106;
const P_ALU_SUB: usize = 107;
const P_ALU_MUL: usize = 108;
const P_ZERO_IF_INACT: usize = 109; // 109..117 (8)
const P_U128_EQ: usize = 117;
const P_U128_COEFF: usize = 118; // 118..126 (8)
const P_U128_CONST: usize = 126;
const P_BIT_START: usize = 127;
const P_BIT_STEP: usize = 128;
const P_BIT_ACTIVE: usize = 129;
const P_LIMB_END0: usize = 130; // 130..135 (5)

/// Deterministic proof weight for a `FIP-114` Level 2 circuit of height `2^log_rows`.
#[inline]
pub const fn l2_proof_weight(log_rows: usize) -> u16 {
    if log_rows < MIN_L2_LOG_ROWS || log_rows > MAX_L2_LOG_ROWS {
        return 0;
    }
    1u16 << (log_rows - MIN_L2_LOG_ROWS)
}

/// Deterministic 32-byte `FIP-114` Level 2 verifier ID (`SHA3-256` over domain + `FTL2DS01` descriptor).
pub fn l2_descriptor_verifier_id(desc_bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"fort:fip114:l2:verifier:v1:");
    h.update(desc_bytes);
    h.finalize().into()
}

/// Source operand for an 8-felt digest lane (`ST[0..8]` or `ST[8..16]`) inside a `Fip114Program`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DigestSrc {
    /// Private witness digest at `witness.digests[idx]`.
    Witness(u16),
    /// Persistent digest register `R[0..8]`.
    Reg(u8),
    /// Public input block `pub_blocks[0..num_public_blocks]`, constrained via `P_PUB_BIND` / `P_HI_PUB_BIND`.
    Pub(u8),
    /// Range-checked 128-bit integer register `V[0..8]` encoded as `limbs5_pad8(V[idx])`.
    Val(u8),
    /// Constant 31-bit KoalaBear scalar `[c, 0, 0, 0, 0, 0, 0, 0]` (`c < KOALABEAR_MODULUS`).
    Const(u32),
    /// Immediately preceding row's `ST[0..8]` output.
    Prev,
}

/// Element-wise KoalaBear field vector ALU operation on `ST[0..8]` and `ST[8..16]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FieldAluOp {
    Add,
    Sub,
    Mul,
}

/// Bounded deterministic instruction in a compiled `FIP-114` Level 2 circuit program.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Fip114Op {
    /// Domain-separated Poseidon2-16 sponge `p2_sponge(dom, inputs)` (`1..=8` blocks).
    Poseidon2Sponge {
        dom: u32,
        inputs: Vec<DigestSrc>,
        out_reg: Option<u8>,
        bind_pub: Option<u8>,
        bind_pub_if_active: Option<u8>,
    },
    /// Strict 2-to-1 Poseidon2-16 Merkle compression `p2_merkle(left, right)`.
    Poseidon2Compress {
        left: DigestSrc,
        right: DigestSrc,
        out_reg: Option<u8>,
        bind_pub: Option<u8>,
    },
    /// Depth-`depth` (`1..=20`) Poseidon2-16 Merkle authentication path from `leaf` using
    /// `witness.merkle_paths[path_idx]`.
    MerklePath {
        leaf: DigestSrc,
        path_idx: u8,
        depth: u8,
        out_reg: Option<u8>,
        bind_pub: Option<u8>,
        bind_pub_if_active: Option<u8>,
    },
    /// Loads `src` into `ST[0..8]` and optionally writes to `out_reg` and/or binds to a public block.
    Move {
        src: DigestSrc,
        out_reg: Option<u8>,
        bind_pub: Option<u8>,
        bind_pub_if_active: Option<u8>,
    },
    /// 8-lane KoalaBear field vector operation `lhs op rhs` (result appears in `ST[0..8]` on next row).
    FieldAlu {
        op: FieldAluOp,
        lhs: DigestSrc,
        rhs: DigestSrc,
        out_reg: Option<u8>,
        bind_pub: Option<u8>,
    },
    /// Asserts 8-felt digest equality `lhs == rhs` (optionally gated by `C_ACT` when `only_if_active`).
    AssertEq {
        lhs: DigestSrc,
        rhs: DigestSrc,
        only_if_active: bool,
    },
    /// Asserts 8-felt digest inequality `lhs != rhs` via one-hot lane selector & multiplicative inverse.
    AssertNeq { lhs: DigestSrc, rhs: DigestSrc },
    /// Asserts `V[val_idx] == 0` whenever `C_ACT == 0`.
    ZeroValIfInactive { val_idx: u8 },
    /// Asserts exact 128-bit integer linear equation over `Z` (zero KoalaBear modular wraparound):
    /// `sum_{k=0..8} coeffs[k] * V[k] + const_limb0 == 0` (`coeffs[k], const_limb0 in {-1, 0, +1}`,
    /// at most 4 `+1` and 4 `-1` terms).
    U128LinearEq { coeffs: [i8; 8], const_limb0: i8 },
}

/// Complete compiled `FIP-114` Level 2 circuit program emitted by `forc` and proved client-side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fip114Program {
    pub name: String,
    pub log_rows: u8,
    pub num_public_blocks: u8,
    pub num_witness_digests: u16,
    pub num_merkle_paths: u8,
    pub ops: Vec<Fip114Op>,
}

impl Fip114Program {
    /// Canonical `SHA3-256` hash of the serialized program IR.
    pub fn program_hash(&self) -> Result<[u8; 32], String> {
        let bytes = postcard::to_allocvec(self).map_err(|e| format!("encode Fip114Program: {e}"))?;
        let mut h = Sha3_256::new();
        h.update(b"fort:fip114:l2:program:v1:");
        h.update(&bytes);
        Ok(h.finalize().into())
    }

    /// Validates all structural, bounds, and consensus DoS constraints on this program.
    pub fn validate(&self) -> Result<usize, String> {
        if self.name.len() > 128 {
            return Err(format!(
                "FIP-114 L2 program name length {} exceeds 128 bytes",
                self.name.len()
            ));
        }
        if self.num_witness_digests > 2048 {
            return Err(format!(
                "FIP-114 L2 num_witness_digests {} exceeds 2048",
                self.num_witness_digests
            ));
        }
        let log_rows = self.log_rows as usize;
        if !(MIN_L2_LOG_ROWS..=MAX_L2_LOG_ROWS).contains(&log_rows) {
            return Err(format!(
                "FIP-114 L2 log_rows {} out of consensus bounds {}..={}",
                log_rows, MIN_L2_LOG_ROWS, MAX_L2_LOG_ROWS
            ));
        }
        let num_pub = self.num_public_blocks as usize;
        if num_pub == 0 || num_pub > MAX_L2_PUBLIC_BLOCKS {
            return Err(format!(
                "FIP-114 L2 num_public_blocks {} out of bounds 1..={}",
                num_pub, MAX_L2_PUBLIC_BLOCKS
            ));
        }
        if self.ops.is_empty() || self.ops.len() > MAX_L2_OPS {
            return Err(format!(
                "FIP-114 L2 op count {} out of bounds 1..={}",
                self.ops.len(),
                MAX_L2_OPS
            ));
        }
        let rows = 1usize << log_rows;
        let mut cursor = 0usize;
        let mut last_out_row: Option<usize> = None;
        let mut used_witness = std::collections::HashSet::<u16>::new();
        let mut used_merkle_paths = std::collections::HashSet::<u8>::new();

        let mut check_src = |src: DigestSrc, allow_prev: bool, prev_ok: bool| -> Result<(), String> {
            match src {
                DigestSrc::Witness(i) => {
                    if i >= self.num_witness_digests {
                        return Err(format!(
                            "witness digest index {i} >= num_witness_digests {}",
                            self.num_witness_digests
                        ));
                    }
                    // `[AUDIT-ZK-H01]`: each `DigestSrc::Witness(i)` maps to an unconstrained cell;
                    // multi-use witnesses MUST be placed in a persistent register `DigestSrc::Reg(k)`.
                    if !used_witness.insert(i) {
                        return Err(format!(
                            "DigestSrc::Witness({i}) referenced more than once; load into a persistent register DigestSrc::Reg(k)"
                        ));
                    }
                }
                DigestSrc::Reg(r) => {
                    if (r as usize) >= MAX_L2_REGS {
                        return Err(format!("register index {r} >= {MAX_L2_REGS}"));
                    }
                }
                DigestSrc::Pub(b) => {
                    if (b as usize) >= num_pub {
                        return Err(format!("public block index {b} >= {num_pub}"));
                    }
                }
                DigestSrc::Val(v) => {
                    if (v as usize) >= MAX_L2_VALS {
                        return Err(format!("u128 val index {v} >= {MAX_L2_VALS}"));
                    }
                }
                DigestSrc::Const(c) => {
                    if c >= KOALABEAR_MODULUS {
                        return Err(format!("const {c:#x} >= KOALABEAR_MODULUS"));
                    }
                }
                DigestSrc::Prev => {
                    if !allow_prev || !prev_ok {
                        return Err("DigestSrc::Prev has no immediately preceding output row".into());
                    }
                }
            }
            Ok(())
        };
        let check_opt_reg = |r: Option<u8>| -> Result<(), String> {
            if let Some(r) = r {
                if (r as usize) >= MAX_L2_REGS {
                    return Err(format!("out_reg {r} >= {MAX_L2_REGS}"));
                }
            }
            Ok(())
        };
        let check_opt_pub = |b: Option<u8>| -> Result<(), String> {
            if let Some(b) = b {
                if (b as usize) >= num_pub {
                    return Err(format!("bind_pub {b} >= {num_pub}"));
                }
            }
            Ok(())
        };
        let check_pair_consts = |a: DigestSrc, b: DigestSrc| -> Result<(), String> {
            if let (DigestSrc::Const(ca), DigestSrc::Const(cb)) = (a, b) {
                if ca != cb {
                    return Err("cannot load two distinct Const values on the same row".into());
                }
            }
            Ok(())
        };

        // `ZK-002` / `ZK-005` / `ZK-009`: Track exact abstract operand provenance across
        // `Move` and `Prev` through the register file so 1-hop or multi-hop indirection
        // (`Move(Val(0) -> Reg(0)); AssertNeq(Reg(0), Const(1 << 27))` or via `Prev`) cannot
        // bypass 26-bit-limb vs raw-31-bit-felt mismatch checks or emit constant tautologies.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        enum SrcProvenance {
            Unknown,
            LimbsVal,
            PubNumeric,
            SmallConst(u32),
            BigConst(u32),
            NonNumeric,
        }
        let mut reg_prov = [SrcProvenance::Unknown; MAX_L2_REGS];
        let mut prev_prov = SrcProvenance::Unknown;
        let resolve_prov = |src: DigestSrc,
                            regs: &[SrcProvenance; MAX_L2_REGS],
                            prev: SrcProvenance|
         -> SrcProvenance {
            match src {
                DigestSrc::Val(_) => SrcProvenance::LimbsVal,
                DigestSrc::Pub(_) => SrcProvenance::PubNumeric,
                DigestSrc::Const(c) if c < (1u32 << 26) => SrcProvenance::SmallConst(c),
                DigestSrc::Const(c) => SrcProvenance::BigConst(c),
                DigestSrc::Reg(r) => regs
                    .get(r as usize)
                    .copied()
                    .unwrap_or(SrcProvenance::Unknown),
                DigestSrc::Prev => prev,
                DigestSrc::Witness(_) => SrcProvenance::NonNumeric,
            }
        };

        for op in &self.ops {
            let prev_ok = last_out_row.is_some_and(|p| p + 1 == cursor);
            match op {
                Fip114Op::Poseidon2Sponge {
                    dom,
                    inputs,
                    out_reg,
                    bind_pub,
                    bind_pub_if_active,
                } => {
                    if *dom >= KOALABEAR_MODULUS {
                        return Err(format!("sponge dom {dom:#x} >= KOALABEAR_MODULUS"));
                    }
                    if inputs.is_empty() || inputs.len() > MAX_L2_SPONGE_INPUTS {
                        return Err(format!(
                            "sponge input count {} out of bounds 1..={MAX_L2_SPONGE_INPUTS}",
                            inputs.len()
                        ));
                    }
                    check_opt_reg(*out_reg)?;
                    check_opt_pub(*bind_pub)?;
                    check_opt_pub(*bind_pub_if_active)?;
                    for (idx, &src) in inputs.iter().enumerate() {
                        check_src(src, idx == 0, prev_ok)?;
                    }
                    if let Some(r) = *out_reg {
                        reg_prov[r as usize] = SrcProvenance::NonNumeric;
                    }
                    prev_prov = SrcProvenance::NonNumeric;
                    let end = cursor + inputs.len() * ROWS_PER_SLOT - 1;
                    last_out_row = Some(end);
                    cursor = end + 1;
                }
                Fip114Op::Poseidon2Compress {
                    left,
                    right,
                    out_reg,
                    bind_pub,
                } => {
                    check_src(*left, true, prev_ok)?;
                    check_src(*right, true, prev_ok)?;
                    check_pair_consts(*left, *right)?;
                    check_opt_reg(*out_reg)?;
                    check_opt_pub(*bind_pub)?;
                    if let Some(r) = *out_reg {
                        reg_prov[r as usize] = SrcProvenance::NonNumeric;
                    }
                    prev_prov = SrcProvenance::NonNumeric;
                    let end = cursor + ROWS_PER_SLOT - 1;
                    last_out_row = Some(end);
                    cursor = end + 1;
                }
                Fip114Op::MerklePath {
                    leaf,
                    path_idx,
                    depth,
                    out_reg,
                    bind_pub,
                    bind_pub_if_active,
                } => {
                    if *path_idx >= self.num_merkle_paths {
                        return Err(format!(
                            "merkle path_idx {} >= num_merkle_paths {}",
                            path_idx, self.num_merkle_paths
                        ));
                    }
                    // `[AUDIT-ZK-H02]`: AIR proves each MerklePath independently; reject duplicate path_idx reuse.
                    if !used_merkle_paths.insert(*path_idx) {
                        return Err(format!(
                            "MerklePath path_idx {path_idx} referenced more than once; each MerklePath proves an independent path"
                        ));
                    }
                    if *depth == 0 || (*depth as usize) > KOALA_TREE_DEPTH {
                        return Err(format!(
                            "merkle depth {} out of bounds 1..={KOALA_TREE_DEPTH}",
                            depth
                        ));
                    }
                    check_src(*leaf, true, prev_ok)?;
                    check_opt_reg(*out_reg)?;
                    check_opt_pub(*bind_pub)?;
                    check_opt_pub(*bind_pub_if_active)?;
                    if let Some(r) = *out_reg {
                        reg_prov[r as usize] = SrcProvenance::NonNumeric;
                    }
                    prev_prov = SrcProvenance::NonNumeric;
                    let end = cursor + (*depth as usize) * ROWS_PER_SLOT;
                    last_out_row = Some(end);
                    cursor = end + 1;
                }
                Fip114Op::Move {
                    src,
                    out_reg,
                    bind_pub,
                    bind_pub_if_active,
                } => {
                    check_src(*src, true, prev_ok)?;
                    check_opt_reg(*out_reg)?;
                    check_opt_pub(*bind_pub)?;
                    check_opt_pub(*bind_pub_if_active)?;
                    let src_p = resolve_prov(*src, &reg_prov, prev_prov);
                    if let Some(r) = *out_reg {
                        reg_prov[r as usize] = src_p;
                    }
                    prev_prov = src_p;
                    last_out_row = Some(cursor);
                    cursor += 1;
                }
                Fip114Op::FieldAlu {
                    lhs,
                    rhs,
                    out_reg,
                    bind_pub,
                    ..
                } => {
                    check_src(*lhs, true, prev_ok)?;
                    check_src(*rhs, true, prev_ok)?;
                    check_pair_consts(*lhs, *rhs)?;
                    check_opt_reg(*out_reg)?;
                    check_opt_pub(*bind_pub)?;
                    if let Some(r) = *out_reg {
                        reg_prov[r as usize] = SrcProvenance::NonNumeric;
                    }
                    prev_prov = SrcProvenance::NonNumeric;
                    last_out_row = Some(cursor + 1);
                    cursor += 2;
                }
                Fip114Op::AssertEq { lhs, rhs, .. } => {
                    check_src(*lhs, true, prev_ok)?;
                    check_src(*rhs, true, prev_ok)?;
                    check_pair_consts(*lhs, *rhs)?;
                    prev_prov = SrcProvenance::Unknown;
                    last_out_row = None;
                    cursor += 1;
                }
                Fip114Op::AssertNeq { lhs, rhs } => {
                    let row = cursor.max(128);
                    let prev_at_row = last_out_row.is_some_and(|p| p + 1 == row);
                    check_src(*lhs, true, prev_at_row)?;
                    check_src(*rhs, true, prev_at_row)?;
                    check_pair_consts(*lhs, *rhs)?;
                    // `[ZK-009]` + `[ZK-005]` + `[ZK-002]`: Resolve provenance across `Move` and
                    // `Prev` so `Move(Val(0) -> Reg(0)); AssertNeq(Reg(0), Const(1 << 27))` and
                    // constant-vs-constant tautologies are unconditionally rejected!
                    let lp = resolve_prov(*lhs, &reg_prov, prev_prov);
                    let rp = resolve_prov(*rhs, &reg_prov, prev_prov);
                    if matches!(
                        (lp, rp),
                        (
                            SrcProvenance::SmallConst(_) | SrcProvenance::BigConst(_),
                            SrcProvenance::SmallConst(_) | SrcProvenance::BigConst(_)
                        )
                    ) {
                        return Err(format!(
                            "ZK-002: AssertNeq cannot compare two constant operands ({lhs:?} vs {rhs:?})"
                        ));
                    }
                    if let (SrcProvenance::LimbsVal, other_p, other_src)
                    | (other_p, SrcProvenance::LimbsVal, other_src) =
                        if lp == SrcProvenance::LimbsVal {
                            (lp, rp, *rhs)
                        } else if rp == SrcProvenance::LimbsVal {
                            (rp, lp, *lhs)
                        } else {
                            (SrcProvenance::Unknown, SrcProvenance::Unknown, *rhs)
                        }
                    {
                        match other_p {
                            SrcProvenance::BigConst(lit) => {
                                return Err(format!(
                                    "ZK-005/ZK-009: AssertNeq cannot compare 26-bit-limbed Val (including via Move/Prev) against raw Const({lit}) >= 2^26 (tautology); encode literal in limbs5 or use U128LinearEq"
                                ));
                            }
                            SrcProvenance::NonNumeric | SrcProvenance::Unknown => {
                                return Err(format!(
                                    "ZK-005: AssertNeq cannot mix 26-bit-limbed Val (including via Move/Prev) with non-numeric operand {other_src:?}"
                                ));
                            }
                            SrcProvenance::LimbsVal
                            | SrcProvenance::PubNumeric
                            | SrcProvenance::SmallConst(_) => {}
                        }
                    }
                    prev_prov = SrcProvenance::Unknown;
                    last_out_row = None;
                    cursor = row + 1;
                }
                Fip114Op::ZeroValIfInactive { val_idx } => {
                    if (*val_idx as usize) >= MAX_L2_VALS {
                        return Err(format!("ZeroValIfInactive val_idx {val_idx} >= {MAX_L2_VALS}"));
                    }
                }
                Fip114Op::U128LinearEq {
                    coeffs,
                    const_limb0,
                } => {
                    if !(-1..=1).contains(const_limb0) {
                        return Err(format!("U128LinearEq const_limb0 {const_limb0} not in -1..=1"));
                    }
                    let mut pos = 0usize;
                    let mut neg = 0usize;
                    for &c in coeffs {
                        match c {
                            1 => pos += 1,
                            -1 => neg += 1,
                            0 => {}
                            other => {
                                return Err(format!("U128LinearEq coeff {other} not in -1..=1"))
                            }
                        }
                    }
                    if pos > 4 || neg > 4 {
                        return Err(format!(
                            "U128LinearEq has {pos} positive and {neg} negative terms (max 4 each)"
                        ));
                    }
                    let row = cursor.max(128);
                    last_out_row = None;
                    cursor = row + 1;
                }
            }
            if cursor >= rows {
                return Err(format!(
                    "FIP-114 L2 program exceeds trace height {rows} (cursor={cursor}; last row must remain unused)"
                ));
            }
        }
        Ok(cursor)
    }
}

/// Private witness supplied on the user's device when proving a `Fip114Program` (auto-zeroized on drop).
#[derive(Debug, Clone)]
pub struct Fip114L2Witness {
    /// Initial values of digest registers `R0..R7` at row 0 (for private witnesses placed in regs).
    pub init_regs: [KoalaDigest; MAX_L2_REGS],
    /// Indexed private digest witnesses consumed by `DigestSrc::Witness(i)`.
    pub digests: Vec<KoalaDigest>,
    /// 8 range-checked `uint128` private/public values `V0..V7`.
    pub values: [u128; MAX_L2_VALS],
    /// Boolean activity flag (`C_ACT` in `{0, 1}`).
    pub active_flag: bool,
    /// Merkle authentication paths `(sibling_is_left, sibling_digest)` for each `MerklePath` op.
    /// Note: `false` => current node is on the left (`p2_merkle(cur, sib)`);
    /// `true` => current node is on the right (`p2_merkle(sib, cur)`).
    pub merkle_paths: Vec<Vec<(bool, KoalaDigest)>>,
}

impl Default for Fip114L2Witness {
    fn default() -> Self {
        Self {
            init_regs: [[F::ZERO; 8]; MAX_L2_REGS],
            digests: Vec::new(),
            values: [0u128; MAX_L2_VALS],
            active_flag: false,
            merkle_paths: Vec::new(),
        }
    }
}

#[inline(never)]
fn zeroize_digest(d: &mut KoalaDigest) {
    for el in d.iter_mut() {
        unsafe {
            core::ptr::write_volatile(el, F::ZERO);
        }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

impl Drop for Fip114L2Witness {
    fn drop(&mut self) {
        for r in &mut self.init_regs {
            zeroize_digest(r);
        }
        for d in &mut self.digests {
            zeroize_digest(d);
        }
        for v in &mut self.values {
            v.zeroize();
        }
        self.active_flag.zeroize();
        for p in &mut self.merkle_paths {
            for (dir, sib) in p {
                dir.zeroize();
                zeroize_digest(sib);
            }
        }
    }
}

/// Decoded compact `FTL2DS01` descriptor (`556` bytes on the wire).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fip114L2Descriptor {
    pub log_rows: u8,
    pub num_public_blocks: u8,
    pub proof_weight: u16,
    pub program_hash: [u8; 32],
    pub preprocessed_cap_roots: [[F; 8]; L2_CAP_ROOTS],
}

/// Compiled `FIP-114` Level 2 artifact containing the descriptor, pinned `verifier_id`,
/// proof weight, and cached `PreprocessedProverData` / `PreprocessedVerifierKey`.
pub struct CompiledL2Circuit {
    pub program: Fip114Program,
    pub descriptor_bytes: Vec<u8>,
    pub verifier_id: [u8; 32],
    pub proof_weight: u16,
    prover_data: PreprocessedProverData<LeafCfg>,
    verifier_key: PreprocessedVerifierKey<LeafCfg>,
}

/// Universal `FIP-114` Level 2 Plonky3 AIR parameterized solely by `(log_rows, num_public_blocks)`
/// and optional automatic `(chain_id, contract_address)` domain-context binding (`FTL2ST02`, `ZK-010`).
#[derive(Clone)]
pub struct Fip114L2Air {
    pub log_rows: usize,
    pub num_public_blocks: usize,
    /// When `true` (`FTL2ST02` / `FTL2PF02`), appends 8 canonical domain-context felts
    /// `compute_l2_domain_context(chain_id, contract_address)` to `public_values` so the Plonky3
    /// Fiat-Shamir transcript cryptographically binds `(chain_id, contract_address)`.
    pub bind_domain_context: bool,
    prep: Option<RowMajorMatrix<F>>,
}

impl Fip114L2Air {
    /// Creates a verifier-only v1 `Fip114L2Air` (no preprocessed trace rebuild needed — uses `vk` cap!).
    pub fn verifier(log_rows: usize, num_public_blocks: usize) -> Self {
        Self::verifier_with_domain_binding(log_rows, num_public_blocks, false)
    }

    /// Creates a verifier-only v2 `Fip114L2Air` (`FTL2ST02` / `FTL2PF02`) with automatic
    /// `(chain_id, contract_address)` domain context binding (`ZK-010`).
    pub fn verifier_v2(log_rows: usize, num_public_blocks: usize) -> Self {
        Self::verifier_with_domain_binding(log_rows, num_public_blocks, true)
    }

    fn verifier_with_domain_binding(
        log_rows: usize,
        num_public_blocks: usize,
        bind_domain_context: bool,
    ) -> Self {
        assert!(
            (MIN_L2_LOG_ROWS..=MAX_L2_LOG_ROWS).contains(&log_rows),
            "Fip114L2Air log_rows {log_rows} out of bounds"
        );
        assert!(
            (1..=MAX_L2_PUBLIC_BLOCKS).contains(&num_public_blocks),
            "Fip114L2Air num_public_blocks {num_public_blocks} out of bounds"
        );
        Self {
            log_rows,
            num_public_blocks,
            bind_domain_context,
            prep: None,
        }
    }

    /// Creates a prover/setup `Fip114L2Air` carrying the compiled preprocessed trace.
    pub fn with_preprocessed(
        log_rows: usize,
        num_public_blocks: usize,
        prep: RowMajorMatrix<F>,
    ) -> Self {
        Self::with_preprocessed_domain_binding(log_rows, num_public_blocks, false, prep)
    }

    /// Creates a prover/setup v2 `Fip114L2Air` (`FTL2ST02` / `FTL2PF02`) carrying the
    /// compiled preprocessed trace with `(chain_id, contract_address)` domain context binding.
    pub fn with_preprocessed_v2(
        log_rows: usize,
        num_public_blocks: usize,
        prep: RowMajorMatrix<F>,
    ) -> Self {
        Self::with_preprocessed_domain_binding(log_rows, num_public_blocks, true, prep)
    }

    fn with_preprocessed_domain_binding(
        log_rows: usize,
        num_public_blocks: usize,
        bind_domain_context: bool,
        prep: RowMajorMatrix<F>,
    ) -> Self {
        assert!(
            (MIN_L2_LOG_ROWS..=MAX_L2_LOG_ROWS).contains(&log_rows),
            "Fip114L2Air log_rows {log_rows} out of bounds"
        );
        assert!(
            (1..=MAX_L2_PUBLIC_BLOCKS).contains(&num_public_blocks),
            "Fip114L2Air num_public_blocks {num_public_blocks} out of bounds"
        );
        assert_eq!(
            p3_matrix::Matrix::width(&prep),
            L2_PREP_W,
            "Fip114L2Air prep width mismatch"
        );
        assert_eq!(
            p3_matrix::Matrix::height(&prep),
            1usize << log_rows,
            "Fip114L2Air prep height mismatch"
        );
        Self {
            log_rows,
            num_public_blocks,
            bind_domain_context,
            prep: Some(prep),
        }
    }
}

#[inline]
fn cube_expr<E: PrimeCharacteristicRing + Clone>(x: E) -> E {
    let x2 = x.clone() * x.clone();
    x2 * x
}

#[inline]
fn i8_to_felt(v: i8) -> F {
    match v {
        1 => F::ONE,
        0 => F::ZERO,
        -1 => F::ZERO - F::ONE,
        _ => unreachable!("checked in -1..=1"),
    }
}

/// Builds the deterministic `2^log_rows × 135` preprocessed trace committing to every instruction,
/// constant, wire routing, and constraint in `program`.
pub fn build_l2_prep_trace(program: &Fip114Program) -> Result<RowMajorMatrix<F>, String> {
    program.validate()?;
    let rows = 1usize << (program.log_rows as usize);
    let mut m = F::zero_vec(rows * L2_PREP_W);

    macro_rules! set {
        ($r:expr, $c:expr, $v:expr) => {
            m[($r) * L2_PREP_W + ($c)] = $v;
        };
    }

    // 1. 8 × 128-bit binary range proof schedule on rows 0..128 (4 × 26-bit + 1 × 24-bit)
    let starts = [0usize, 26, 52, 78, 104];
    let ends = [25usize, 51, 77, 103, 127];
    for r in 0..128 {
        set!(r, P_BIT_ACTIVE, F::ONE);
        if starts.contains(&r) {
            set!(r, P_BIT_START, F::ONE);
        }
        if !ends.contains(&r) {
            set!(r, P_BIT_STEP, F::ONE);
        }
    }
    set!(25, P_LIMB_END0, F::ONE);
    set!(51, P_LIMB_END0 + 1, F::ONE);
    set!(77, P_LIMB_END0 + 2, F::ONE);
    set!(103, P_LIMB_END0 + 3, F::ONE);
    set!(127, P_LIMB_END0 + 4, F::ONE);

    let set_lo_src = |m: &mut [F], r: usize, src: DigestSrc| match src {
        DigestSrc::Witness(_) => {}
        DigestSrc::Reg(k) => m[r * L2_PREP_W + P_LO_FROM_REG + k as usize] = F::ONE,
        DigestSrc::Val(v) => m[r * L2_PREP_W + P_LO_FROM_VAL + v as usize] = F::ONE,
        DigestSrc::Pub(b) => m[r * L2_PREP_W + P_PUB_BIND + b as usize] = F::ONE,
        DigestSrc::Const(c) => {
            m[r * L2_PREP_W + P_CONST_LO] = F::ONE;
            m[r * L2_PREP_W + P_CONST_VAL] = F::from_u32(c);
        }
        DigestSrc::Prev => {
            m[(r - 1) * L2_PREP_W + P_LO_FROM_PREV] = F::ONE;
        }
    };
    let set_hi_src = |m: &mut [F], r: usize, src: DigestSrc| match src {
        DigestSrc::Witness(_) => {}
        DigestSrc::Reg(k) => m[r * L2_PREP_W + P_HI_FROM_REG + k as usize] = F::ONE,
        DigestSrc::Val(v) => m[r * L2_PREP_W + P_HI_FROM_VAL + v as usize] = F::ONE,
        DigestSrc::Pub(b) => m[r * L2_PREP_W + P_HI_PUB_BIND + b as usize] = F::ONE,
        DigestSrc::Const(c) => {
            m[r * L2_PREP_W + P_CONST_HI] = F::ONE;
            m[r * L2_PREP_W + P_CONST_VAL] = F::from_u32(c);
        }
        DigestSrc::Prev => {
            m[(r - 1) * L2_PREP_W + P_HI_FROM_PREV] = F::ONE;
        }
    };
    let set_out_hooks =
        |m: &mut [F], r: usize, out_reg: Option<u8>, bind_pub: Option<u8>, bind_act: Option<u8>| {
            if let Some(reg) = out_reg {
                m[r * L2_PREP_W + P_REG_WRITE + reg as usize] = F::ONE;
            }
            if let Some(b) = bind_pub {
                m[r * L2_PREP_W + P_PUB_BIND + b as usize] = F::ONE;
            }
            if let Some(b) = bind_act {
                m[r * L2_PREP_W + P_PUB_BIND_ACT + b as usize] = F::ONE;
            }
        };

    // 2. Program instruction schedule
    let mut cursor = 0usize;
    for op in &program.ops {
        match op {
            Fip114Op::Poseidon2Sponge {
                dom,
                inputs,
                out_reg,
                bind_pub,
                bind_pub_if_active,
            } => {
                for (idx, &src) in inputs.iter().enumerate() {
                    let r0 = cursor;
                    if idx == 0 {
                        set!(r0, P_CAP_INIT, F::ONE);
                        set!(r0, P_CAP_DOM, F::from_u32(*dom));
                    } else {
                        set!(r0 - 1, P_SPONGE_CAP, F::ONE);
                    }
                    set_lo_src(&mut m, r0, src);
                    for ph in 0..6 {
                        set!(r0 + ph, P_PH0 + ph, F::ONE);
                    }
                    cursor = r0 + ROWS_PER_SLOT;
                }
                set_out_hooks(&mut m, cursor - 1, *out_reg, *bind_pub, *bind_pub_if_active);
            }
            Fip114Op::Poseidon2Compress {
                left,
                right,
                out_reg,
                bind_pub,
            } => {
                let r0 = cursor;
                set_lo_src(&mut m, r0, *left);
                set_hi_src(&mut m, r0, *right);
                for ph in 0..6 {
                    set!(r0 + ph, P_PH0 + ph, F::ONE);
                }
                let r_end = r0 + ROWS_PER_SLOT - 1;
                set_out_hooks(&mut m, r_end, *out_reg, *bind_pub, None);
                cursor = r_end + 1;
            }
            Fip114Op::MerklePath {
                leaf,
                depth,
                out_reg,
                bind_pub,
                bind_pub_if_active,
                ..
            } => {
                let r_pre = cursor;
                set_lo_src(&mut m, r_pre, *leaf);
                set!(r_pre, P_MERKLE_STEP, F::ONE);
                let mut r_end = r_pre;
                for lv in 0..(*depth as usize) {
                    let r0 = r_pre + 1 + lv * ROWS_PER_SLOT;
                    for ph in 0..6 {
                        set!(r0 + ph, P_PH0 + ph, F::ONE);
                    }
                    r_end = r0 + ROWS_PER_SLOT - 1;
                    if lv + 1 < *depth as usize {
                        set!(r_end, P_MERKLE_STEP, F::ONE);
                    }
                }
                set_out_hooks(&mut m, r_end, *out_reg, *bind_pub, *bind_pub_if_active);
                cursor = r_end + 1;
            }
            Fip114Op::Move {
                src,
                out_reg,
                bind_pub,
                bind_pub_if_active,
            } => {
                let r = cursor;
                set_lo_src(&mut m, r, *src);
                set_out_hooks(&mut m, r, *out_reg, *bind_pub, *bind_pub_if_active);
                cursor = r + 1;
            }
            Fip114Op::FieldAlu {
                op: alu_op,
                lhs,
                rhs,
                out_reg,
                bind_pub,
            } => {
                let r = cursor;
                set_lo_src(&mut m, r, *lhs);
                set_hi_src(&mut m, r, *rhs);
                let col = match alu_op {
                    FieldAluOp::Add => P_ALU_ADD,
                    FieldAluOp::Sub => P_ALU_SUB,
                    FieldAluOp::Mul => P_ALU_MUL,
                };
                set!(r, col, F::ONE);
                set_out_hooks(&mut m, r + 1, *out_reg, *bind_pub, None);
                cursor = r + 2;
            }
            Fip114Op::AssertEq {
                lhs,
                rhs,
                only_if_active,
            } => {
                let r = cursor;
                set_lo_src(&mut m, r, *lhs);
                set_hi_src(&mut m, r, *rhs);
                set!(
                    r,
                    if *only_if_active {
                        P_EQ_ACT_CHK
                    } else {
                        P_EQ_CHK
                    },
                    F::ONE
                );
                cursor = r + 1;
            }
            Fip114Op::AssertNeq { lhs, rhs } => {
                let r = cursor.max(128);
                set_lo_src(&mut m, r, *lhs);
                set_hi_src(&mut m, r, *rhs);
                set!(r, P_NEQ_CHK, F::ONE);
                cursor = r + 1;
            }
            Fip114Op::ZeroValIfInactive { val_idx } => {
                set!(0, P_ZERO_IF_INACT + *val_idx as usize, F::ONE);
            }
            Fip114Op::U128LinearEq {
                coeffs,
                const_limb0,
            } => {
                let r = cursor.max(128);
                set!(r, P_U128_EQ, F::ONE);
                for (k, &c) in coeffs.iter().enumerate() {
                    set!(r, P_U128_COEFF + k, i8_to_felt(c));
                }
                set!(r, P_U128_CONST, i8_to_felt(*const_limb0));
                cursor = r + 1;
            }
        }
    }

    Ok(RowMajorMatrix::new(m, L2_PREP_W))
}

fn fill_poseidon2_at_row(trace: &mut [F], r0: usize, init_state: [F; 16]) -> [F; 16] {
    let mut set_row = |r: usize, st: &[F; 16], mid: &[F; 16]| {
        trace[r * L2_MAIN_W + C_ST..r * L2_MAIN_W + C_ST + 16].copy_from_slice(st);
        trace[r * L2_MAIN_W + C_MID..r * L2_MAIN_W + C_MID + 16].copy_from_slice(mid);
    };

    // Phase 0: initial ext_lin + ext round 0 + ext round 1
    let mut st0 = init_state;
    let mut cur = st0;
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut cur);
    for i in 0..16 {
        cur[i] = cube_expr(cur[i] + RC_INIT[0][i]);
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut cur);
    let mid0 = cur;
    for i in 0..16 {
        cur[i] = cube_expr(cur[i] + RC_INIT[1][i]);
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut cur);
    set_row(r0, &st0, &mid0);

    // Phase 1: ext round 2 + ext round 3
    st0 = cur;
    for i in 0..16 {
        cur[i] = cube_expr(cur[i] + RC_INIT[2][i]);
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut cur);
    let mid1 = cur;
    for i in 0..16 {
        cur[i] = cube_expr(cur[i] + RC_INIT[3][i]);
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut cur);
    set_row(r0 + 1, &st0, &mid1);

    // Phase 2: internal rounds 0..10
    st0 = cur;
    let mut mid2 = [F::ZERO; 16];
    for r in 0..10 {
        let y = cube_expr(cur[0] + RC_INT[r]);
        mid2[r] = y;
        cur[0] = y;
        GenericPoseidon2LinearLayersKoalaBear::internal_linear_layer(&mut cur);
    }
    set_row(r0 + 2, &st0, &mid2);

    // Phase 3: internal rounds 10..20
    st0 = cur;
    let mut mid3 = [F::ZERO; 16];
    for r in 0..10 {
        let y = cube_expr(cur[0] + RC_INT[10 + r]);
        mid3[r] = y;
        cur[0] = y;
        GenericPoseidon2LinearLayersKoalaBear::internal_linear_layer(&mut cur);
    }
    set_row(r0 + 3, &st0, &mid3);

    // Phase 4: final ext round 0 + ext round 1
    st0 = cur;
    for i in 0..16 {
        cur[i] = cube_expr(cur[i] + RC_FIN[0][i]);
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut cur);
    let mid4 = cur;
    for i in 0..16 {
        cur[i] = cube_expr(cur[i] + RC_FIN[1][i]);
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut cur);
    set_row(r0 + 4, &st0, &mid4);

    // Phase 5: final ext round 2 + ext round 3
    st0 = cur;
    for i in 0..16 {
        cur[i] = cube_expr(cur[i] + RC_FIN[2][i]);
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut cur);
    let mid5 = cur;
    for i in 0..16 {
        cur[i] = cube_expr(cur[i] + RC_FIN[3][i]);
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut cur);
    set_row(r0 + 5, &st0, &mid5);

    // Row r0 + 6: permutation output
    trace[(r0 + 6) * L2_MAIN_W + C_ST..(r0 + 6) * L2_MAIN_W + C_ST + 16].copy_from_slice(&cur);
    cur
}

/// Executes `program` against `(witness, pub_blocks)`, validates every semantic invariant,
/// and returns the filled `2^log_rows × 156` main execution trace.
pub fn build_l2_main_trace(
    program: &Fip114Program,
    witness: &Fip114L2Witness,
    pub_blocks: &[KoalaDigest],
    strict_check: bool,
) -> Result<RowMajorMatrix<F>, String> {
    program.validate()?;
    if pub_blocks.len() != program.num_public_blocks as usize {
        return Err(format!(
            "expected {} public blocks, got {}",
            program.num_public_blocks,
            pub_blocks.len()
        ));
    }
    if witness.digests.len() < program.num_witness_digests as usize {
        return Err(format!(
            "expected at least {} witness digests, got {}",
            program.num_witness_digests,
            witness.digests.len()
        ));
    }
    if witness.merkle_paths.len() < program.num_merkle_paths as usize {
        return Err(format!(
            "expected at least {} merkle paths, got {}",
            program.num_merkle_paths,
            witness.merkle_paths.len()
        ));
    }

    let rows = 1usize << (program.log_rows as usize);
    let mut m = F::zero_vec(rows * L2_MAIN_W);

    // Populate constant columns (V0..V7, C_ACT) across all rows and R0..R7 initial state.
    let mut val_limbs: [[F; 5]; MAX_L2_VALS] =
        std::array::from_fn(|k| u128_to_limbs5(witness.values[k]));
    let act_f = if witness.active_flag { F::ONE } else { F::ZERO };
    for r in 0..rows {
        let base = r * L2_MAIN_W;
        for k in 0..MAX_L2_VALS {
            m[base + C_VAL + 5 * k..base + C_VAL + 5 * k + 5].copy_from_slice(&val_limbs[k]);
        }
        m[base + C_ACT] = act_f;
    }

    // 8 × 128-bit binary range proof witnesses on rows 0..128.
    let limb_specs = [
        (0usize, 26usize, 0usize),
        (26, 26, 26),
        (52, 26, 52),
        (78, 26, 78),
        (104, 24, 104),
    ];
    for &(row_start, bits, shift) in &limb_specs {
        for vi in 0..MAX_L2_VALS {
            let limb = ((witness.values[vi] >> shift) & ((1u128 << bits) - 1)) as u32;
            let mut acc = 0u32;
            for j in 0..bits {
                let bit = (limb >> (bits - 1 - j)) & 1;
                acc = (acc << 1) | bit;
                let r = row_start + j;
                m[r * L2_MAIN_W + C_BITS + 2 * vi] = F::from_u32(bit);
                m[r * L2_MAIN_W + C_BITS + 2 * vi + 1] = F::from_u32(acc);
            }
        }
    }

    // Track evolving registers row-by-row so `R[k]` is populated accurately across all rows.
    let mut regs = witness.init_regs;
    let mut reg_row_filled = 0usize;
    let propagate_regs = |m: &mut [F], from_r: &mut usize, to_r_incl: usize, regs: &[KoalaDigest; MAX_L2_REGS]| {
        while *from_r <= to_r_incl {
            let base = *from_r * L2_MAIN_W;
            for k in 0..MAX_L2_REGS {
                m[base + C_REG + 8 * k..base + C_REG + 8 * k + 8].copy_from_slice(&regs[k]);
            }
            *from_r += 1;
        }
    };

    let resolve_src = |src: DigestSrc,
                       regs: &[KoalaDigest; MAX_L2_REGS],
                       prev_out: Option<KoalaDigest>|
     -> Result<KoalaDigest, String> {
        Ok(match src {
            DigestSrc::Witness(i) => witness.digests[i as usize],
            DigestSrc::Reg(k) => regs[k as usize],
            DigestSrc::Pub(b) => pub_blocks[b as usize],
            DigestSrc::Val(v) => limbs5_pad8(val_limbs[v as usize]),
            DigestSrc::Const(c) => {
                let mut d = [F::ZERO; 8];
                d[0] = F::from_u32(c);
                d
            }
            DigestSrc::Prev => prev_out.ok_or_else(|| "missing previous output".to_string())?,
        })
    };

    let mut cursor = 0usize;
    let mut prev_out: Option<KoalaDigest> = None;

    for (op_idx, op) in program.ops.iter().enumerate() {
        match op {
            Fip114Op::Poseidon2Sponge {
                dom,
                inputs,
                out_reg,
                bind_pub,
                bind_pub_if_active,
            } => {
                let mut cap = [F::ZERO; 8];
                cap[0] = F::from_u32(*dom);
                let mut out_dig = [F::ZERO; 8];
                for (idx, &src) in inputs.iter().enumerate() {
                    let r0 = cursor;
                    let lo = resolve_src(src, &regs, if idx == 0 { prev_out } else { None })?;
                    let mut st = [F::ZERO; 16];
                    st[0..8].copy_from_slice(&lo);
                    st[8..16].copy_from_slice(&cap);
                    let res = fill_poseidon2_at_row(&mut m, r0, st);
                    out_dig.copy_from_slice(&res[0..8]);
                    cap.copy_from_slice(&res[8..16]);
                    cursor = r0 + ROWS_PER_SLOT;
                }
                let r_end = cursor - 1;
                if strict_check {
                    if let Some(b) = bind_pub {
                        if out_dig != pub_blocks[*b as usize] {
                            return Err(format!(
                                "op {op_idx} Poseidon2Sponge output mismatch against pub[{b}]"
                            ));
                        }
                    }
                    if let Some(b) = bind_pub_if_active {
                        if witness.active_flag && out_dig != pub_blocks[*b as usize] {
                            return Err(format!(
                                "op {op_idx} active Poseidon2Sponge output mismatch against pub[{b}]"
                            ));
                        }
                    }
                }
                propagate_regs(&mut m, &mut reg_row_filled, r_end, &regs);
                if let Some(r) = out_reg {
                    regs[*r as usize] = out_dig;
                }
                prev_out = Some(out_dig);
            }
            Fip114Op::Poseidon2Compress {
                left,
                right,
                out_reg,
                bind_pub,
            } => {
                let r0 = cursor;
                let l = resolve_src(*left, &regs, prev_out)?;
                let r = resolve_src(*right, &regs, prev_out)?;
                let mut st = [F::ZERO; 16];
                st[0..8].copy_from_slice(&l);
                st[8..16].copy_from_slice(&r);
                let res = fill_poseidon2_at_row(&mut m, r0, st);
                let mut out_dig = [F::ZERO; 8];
                out_dig.copy_from_slice(&res[0..8]);
                let r_end = r0 + ROWS_PER_SLOT - 1;
                if strict_check {
                    if let Some(b) = bind_pub {
                        if out_dig != pub_blocks[*b as usize] {
                            return Err(format!(
                                "op {op_idx} Poseidon2Compress output mismatch against pub[{b}]"
                            ));
                        }
                    }
                }
                propagate_regs(&mut m, &mut reg_row_filled, r_end, &regs);
                if let Some(reg) = out_reg {
                    regs[*reg as usize] = out_dig;
                }
                prev_out = Some(out_dig);
                cursor = r_end + 1;
            }
            Fip114Op::MerklePath {
                leaf,
                path_idx,
                depth,
                out_reg,
                bind_pub,
                bind_pub_if_active,
            } => {
                let path = &witness.merkle_paths[*path_idx as usize];
                if path.len() != *depth as usize {
                    return Err(format!(
                        "op {op_idx} MerklePath expected depth {depth}, got {}",
                        path.len()
                    ));
                }
                let r_pre = cursor;
                let mut cur = resolve_src(*leaf, &regs, prev_out)?;
                m[r_pre * L2_MAIN_W + C_ST..r_pre * L2_MAIN_W + C_ST + 8].copy_from_slice(&cur);
                let mut r_end = r_pre;
                for (lv, &(dir, sib)) in path.iter().enumerate() {
                    let r0 = r_pre + 1 + lv * ROWS_PER_SLOT;
                    m[r0 * L2_MAIN_W + C_MDIR] = if dir { F::ONE } else { F::ZERO };
                    let mut st = [F::ZERO; 16];
                    if !dir {
                        st[0..8].copy_from_slice(&cur);
                        st[8..16].copy_from_slice(&sib);
                    } else {
                        st[0..8].copy_from_slice(&sib);
                        st[8..16].copy_from_slice(&cur);
                    }
                    let res = fill_poseidon2_at_row(&mut m, r0, st);
                    cur.copy_from_slice(&res[0..8]);
                    r_end = r0 + ROWS_PER_SLOT - 1;
                }
                if strict_check {
                    if let Some(b) = bind_pub {
                        if cur != pub_blocks[*b as usize] {
                            return Err(format!(
                                "op {op_idx} MerklePath root mismatch against pub[{b}]"
                            ));
                        }
                    }
                    if let Some(b) = bind_pub_if_active {
                        if witness.active_flag && cur != pub_blocks[*b as usize] {
                            return Err(format!(
                                "op {op_idx} active MerklePath root mismatch against pub[{b}]"
                            ));
                        }
                    }
                }
                propagate_regs(&mut m, &mut reg_row_filled, r_end, &regs);
                if let Some(reg) = out_reg {
                    regs[*reg as usize] = cur;
                }
                prev_out = Some(cur);
                cursor = r_end + 1;
            }
            Fip114Op::Move {
                src,
                out_reg,
                bind_pub,
                bind_pub_if_active,
            } => {
                let r = cursor;
                let lo = resolve_src(*src, &regs, prev_out)?;
                m[r * L2_MAIN_W + C_ST..r * L2_MAIN_W + C_ST + 8].copy_from_slice(&lo);
                if strict_check {
                    if let Some(b) = bind_pub {
                        if lo != pub_blocks[*b as usize] {
                            return Err(format!("op {op_idx} Move mismatch against pub[{b}]"));
                        }
                    }
                    if let Some(b) = bind_pub_if_active {
                        if witness.active_flag && lo != pub_blocks[*b as usize] {
                            return Err(format!(
                                "op {op_idx} active Move mismatch against pub[{b}]"
                            ));
                        }
                    }
                }
                propagate_regs(&mut m, &mut reg_row_filled, r, &regs);
                if let Some(reg) = out_reg {
                    regs[*reg as usize] = lo;
                }
                prev_out = Some(lo);
                cursor = r + 1;
            }
            Fip114Op::FieldAlu {
                op: alu_op,
                lhs,
                rhs,
                out_reg,
                bind_pub,
            } => {
                let r = cursor;
                let a = resolve_src(*lhs, &regs, prev_out)?;
                let b = resolve_src(*rhs, &regs, prev_out)?;
                m[r * L2_MAIN_W + C_ST..r * L2_MAIN_W + C_ST + 8].copy_from_slice(&a);
                m[r * L2_MAIN_W + C_ST + 8..r * L2_MAIN_W + C_ST + 16].copy_from_slice(&b);
                let out: KoalaDigest = std::array::from_fn(|i| match alu_op {
                    FieldAluOp::Add => a[i] + b[i],
                    FieldAluOp::Sub => a[i] - b[i],
                    FieldAluOp::Mul => a[i] * b[i],
                });
                m[(r + 1) * L2_MAIN_W + C_ST..(r + 1) * L2_MAIN_W + C_ST + 8].copy_from_slice(&out);
                if strict_check {
                    if let Some(pb) = bind_pub {
                        if out != pub_blocks[*pb as usize] {
                            return Err(format!("op {op_idx} FieldAlu mismatch against pub[{pb}]"));
                        }
                    }
                }
                propagate_regs(&mut m, &mut reg_row_filled, r + 1, &regs);
                if let Some(reg) = out_reg {
                    regs[*reg as usize] = out;
                }
                prev_out = Some(out);
                cursor = r + 2;
            }
            Fip114Op::AssertEq {
                lhs,
                rhs,
                only_if_active,
            } => {
                let r = cursor;
                let a = resolve_src(*lhs, &regs, prev_out)?;
                let b = resolve_src(*rhs, &regs, prev_out)?;
                if strict_check && (!*only_if_active || witness.active_flag) && a != b {
                    return Err(format!("op {op_idx} AssertEq failed"));
                }
                m[r * L2_MAIN_W + C_ST..r * L2_MAIN_W + C_ST + 8].copy_from_slice(&a);
                m[r * L2_MAIN_W + C_ST + 8..r * L2_MAIN_W + C_ST + 16].copy_from_slice(&b);
                propagate_regs(&mut m, &mut reg_row_filled, r, &regs);
                prev_out = None;
                cursor = r + 1;
            }
            Fip114Op::AssertNeq { lhs, rhs } => {
                let r = cursor.max(128);
                let a = resolve_src(*lhs, &regs, prev_out)?;
                let b = resolve_src(*rhs, &regs, prev_out)?;
                m[r * L2_MAIN_W + C_ST..r * L2_MAIN_W + C_ST + 8].copy_from_slice(&a);
                m[r * L2_MAIN_W + C_ST + 8..r * L2_MAIN_W + C_ST + 16].copy_from_slice(&b);
                let mut found = None;
                for i in 0..8 {
                    let d = a[i] - b[i];
                    if d != F::ZERO {
                        found = Some((i, d));
                        break;
                    }
                }
                match found {
                    Some((i, d)) => {
                        m[r * L2_MAIN_W + C_BITS + i] = F::ONE;
                        m[r * L2_MAIN_W + C_NEQ_DIFF] = d;
                        m[r * L2_MAIN_W + C_NEQ_INV] = d.inverse();
                    }
                    None => {
                        if strict_check {
                            return Err(format!("op {op_idx} AssertNeq failed: digests are equal"));
                        }
                        m[r * L2_MAIN_W + C_BITS] = F::ONE;
                        m[r * L2_MAIN_W + C_NEQ_DIFF] = F::ZERO;
                        m[r * L2_MAIN_W + C_NEQ_INV] = F::ZERO;
                    }
                }
                propagate_regs(&mut m, &mut reg_row_filled, r, &regs);
                prev_out = None;
                cursor = r + 1;
            }
            Fip114Op::ZeroValIfInactive { val_idx } => {
                if strict_check && !witness.active_flag && witness.values[*val_idx as usize] != 0 {
                    return Err(format!(
                        "op {op_idx} ZeroValIfInactive failed: V[{val_idx}] != 0 while inactive"
                    ));
                }
            }
            Fip114Op::U128LinearEq {
                coeffs,
                const_limb0,
            } => {
                let r = cursor.max(128);
                // Compute exact signed carries limb-by-limb over i64 (supports full u128::MAX!).
                let mut prev_carry: i64 = 0;
                for j in 0..5 {
                    let mut acc: i64 = prev_carry + if j == 0 { *const_limb0 as i64 } else { 0 };
                    for (k, &c) in coeffs.iter().enumerate() {
                        if c != 0 {
                            acc += (c as i64) * (val_limbs[k][j].as_canonical_u32() as i64);
                        }
                    }
                    if j < 4 {
                        let base = 1i64 << 26;
                        if acc % base != 0 {
                            if strict_check {
                                return Err(format!(
                                    "op {op_idx} U128LinearEq violated at limb {j} (residual={acc})"
                                ));
                            }
                            prev_carry = (acc / base).clamp(-3, 3);
                        } else {
                            let c = acc / base;
                            if !(-3..=3).contains(&c) {
                                if strict_check {
                                    return Err(format!(
                                        "op {op_idx} U128LinearEq carry {c} out of range -3..=3"
                                    ));
                                }
                                prev_carry = c.clamp(-3, 3);
                            } else {
                                prev_carry = c;
                            }
                        }
                        let (cp, cn) = if prev_carry >= 0 {
                            (prev_carry as u32, 0u32)
                        } else {
                            (0u32, (-prev_carry) as u32)
                        };
                        m[r * L2_MAIN_W + C_BITS + 4 * j] = F::from_u32(cp & 1);
                        m[r * L2_MAIN_W + C_BITS + 4 * j + 1] = F::from_u32((cp >> 1) & 1);
                        m[r * L2_MAIN_W + C_BITS + 4 * j + 2] = F::from_u32(cn & 1);
                        m[r * L2_MAIN_W + C_BITS + 4 * j + 3] = F::from_u32((cn >> 1) & 1);
                    } else if acc != 0 && strict_check {
                        return Err(format!(
                            "op {op_idx} U128LinearEq violated at top limb 4 (residual={acc})"
                        ));
                    }
                }
                propagate_regs(&mut m, &mut reg_row_filled, r, &regs);
                prev_out = None;
                cursor = r + 1;
            }
        }
    }

    propagate_regs(&mut m, &mut reg_row_filled, rows - 1, &regs);
    // Wipe transient secret registers & value limbs on stack (`[AUDIT-ZK-M04]`).
    for r in &mut regs {
        zeroize_digest(r);
    }
    for vl in &mut val_limbs {
        for f in vl.iter_mut() {
            // SAFETY: volatile zero-write prevents dead-store elimination of witness limbs.
            unsafe { std::ptr::write_volatile(f, F::ZERO) };
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    Ok(RowMajorMatrix::new(m, L2_MAIN_W))
}

impl BaseAir<F> for Fip114L2Air {
    fn width(&self) -> usize {
        L2_MAIN_W
    }
    fn preprocessed_width(&self) -> usize {
        L2_PREP_W
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        self.prep.clone()
    }
    fn preprocessed_next_row_columns(&self) -> Vec<usize> {
        vec![]
    }
    fn num_public_values(&self) -> usize {
        self.num_public_blocks * 8 + if self.bind_domain_context { 8 } else { 0 }
    }
}

#[inline(never)]
fn eval_l2_ext_phase<AB: AirBuilder<F = F>>(
    builder: &mut AB,
    local: &[AB::Expr],
    next: &[AB::Expr],
    sel: AB::Expr,
    rc0: &[F; 16],
    rc1: &[F; 16],
    initial_lin: bool,
) {
    let mut s: [AB::Expr; 16] = std::array::from_fn(|i| local[C_ST + i].clone());
    if initial_lin {
        GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut s);
    }
    for i in 0..16 {
        s[i] = cube_expr(s[i].clone() + AB::Expr::from(rc0[i]));
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut s);
    for i in 0..16 {
        builder.assert_zero(sel.clone() * (s[i].clone() - local[C_MID + i].clone()));
    }
    let mut m: [AB::Expr; 16] = std::array::from_fn(|i| local[C_MID + i].clone());
    for i in 0..16 {
        m[i] = cube_expr(m[i].clone() + AB::Expr::from(rc1[i]));
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut m);
    for i in 0..16 {
        builder.assert_zero(sel.clone() * (m[i].clone() - next[C_ST + i].clone()));
    }
}

#[inline(never)]
fn eval_l2_int_phase<AB: AirBuilder<F = F>>(
    builder: &mut AB,
    local: &[AB::Expr],
    next: &[AB::Expr],
    sel: AB::Expr,
    rc: &[F],
) {
    let mut s: [AB::Expr; 16] = std::array::from_fn(|i| local[C_ST + i].clone());
    for r in 0..10 {
        let x = s[0].clone() + AB::Expr::from(rc[r]);
        let y = local[C_MID + r].clone();
        builder.assert_zero(sel.clone() * (cube_expr(x) - y.clone()));
        s[0] = y;
        GenericPoseidon2LinearLayersKoalaBear::internal_linear_layer(&mut s);
    }
    for i in 0..16 {
        builder.assert_zero(sel.clone() * (s[i].clone() - next[C_ST + i].clone()));
    }
}

impl<AB: AirBuilder<F = F>> Air<AB> for Fip114L2Air {
    fn eval(&self, builder: &mut AB) {
        let local: Vec<AB::Expr> = builder
            .main()
            .current_slice()
            .iter()
            .cloned()
            .map(Into::into)
            .collect();
        let next: Vec<AB::Expr> = builder
            .main()
            .next_slice()
            .iter()
            .cloned()
            .map(Into::into)
            .collect();
        let p: Vec<AB::Expr> = builder
            .preprocessed()
            .current_slice()
            .iter()
            .cloned()
            .map(Into::into)
            .collect();
        let pv: Vec<AB::Expr> = builder
            .public_values()
            .iter()
            .copied()
            .map(Into::into)
            .collect();
        let expected_pv_len =
            self.num_public_blocks * 8 + if self.bind_domain_context { 8 } else { 0 };
        assert_eq!(pv.len(), expected_pv_len);

        let one = AB::Expr::ONE;
        let two = AB::Expr::from_u32(2);
        let act = local[C_ACT].clone();

        // 1. Exact Poseidon2-16 (6-phase degree-4 permutation)
        eval_l2_ext_phase(builder, &local, &next, p[P_PH0].clone(), &RC_INIT[0], &RC_INIT[1], true);
        eval_l2_ext_phase(builder, &local, &next, p[P_PH0 + 1].clone(), &RC_INIT[2], &RC_INIT[3], false);
        eval_l2_int_phase(builder, &local, &next, p[P_PH0 + 2].clone(), &RC_INT[0..10]);
        eval_l2_int_phase(builder, &local, &next, p[P_PH0 + 3].clone(), &RC_INT[10..20]);
        eval_l2_ext_phase(builder, &local, &next, p[P_PH0 + 4].clone(), &RC_FIN[0], &RC_FIN[1], false);
        eval_l2_ext_phase(builder, &local, &next, p[P_PH0 + 5].clone(), &RC_FIN[2], &RC_FIN[3], false);

        // 2. Persistent register, value, and activity-flag propagation (when_transition, deg <= 3)
        {
            let mut tr = builder.when_transition();
            tr.assert_zero(next[C_ACT].clone() - local[C_ACT].clone());
            for c in C_VAL..(C_VAL + MAX_L2_VALS * 5) {
                tr.assert_zero(next[c].clone() - local[c].clone());
            }
            for reg in 0..MAX_L2_REGS {
                let w = p[P_REG_WRITE + reg].clone();
                let hold = one.clone() - w.clone();
                let base = C_REG + 8 * reg;
                for i in 0..8 {
                    tr.assert_zero(hold.clone() * (next[base + i].clone() - local[base + i].clone()));
                    tr.assert_zero(w.clone() * (next[base + i].clone() - local[C_ST + i].clone()));
                }
            }
        }

        // Row-0 invariants: C_ACT boolean
        builder.when_first_row().assert_bool(act.clone());

        // 3. Capacity, constant, register, value, prev, and Merkle routing
        builder.assert_zero(p[P_CAP_INIT].clone() * (local[C_ST + 8].clone() - p[P_CAP_DOM].clone()));
        for i in 1..8 {
            builder.assert_zero(p[P_CAP_INIT].clone() * local[C_ST + 8 + i].clone());
        }
        builder.assert_zero(p[P_CONST_LO].clone() * (local[C_ST].clone() - p[P_CONST_VAL].clone()));
        builder.assert_zero(p[P_CONST_HI].clone() * (local[C_ST + 8].clone() - p[P_CONST_VAL].clone()));
        for i in 1..8 {
            builder.assert_zero(p[P_CONST_LO].clone() * local[C_ST + i].clone());
            builder.assert_zero(p[P_CONST_HI].clone() * local[C_ST + 8 + i].clone());
        }
        for i in 0..8 {
            builder.assert_zero(
                p[P_SPONGE_CAP].clone() * (next[C_ST + 8 + i].clone() - local[C_ST + 8 + i].clone()),
            );
            builder.assert_zero(
                p[P_LO_FROM_PREV].clone() * (next[C_ST + i].clone() - local[C_ST + i].clone()),
            );
            builder.assert_zero(
                p[P_HI_FROM_PREV].clone() * (next[C_ST + 8 + i].clone() - local[C_ST + i].clone()),
            );
        }
        for reg in 0..MAX_L2_REGS {
            let lo_sel = p[P_LO_FROM_REG + reg].clone();
            let hi_sel = p[P_HI_FROM_REG + reg].clone();
            let base = C_REG + 8 * reg;
            for i in 0..8 {
                builder.assert_zero(lo_sel.clone() * (local[C_ST + i].clone() - local[base + i].clone()));
                builder.assert_zero(
                    hi_sel.clone() * (local[C_ST + 8 + i].clone() - local[base + i].clone()),
                );
            }
        }
        for v in 0..MAX_L2_VALS {
            let lo_sel = p[P_LO_FROM_VAL + v].clone();
            let hi_sel = p[P_HI_FROM_VAL + v].clone();
            let zero_inact = p[P_ZERO_IF_INACT + v].clone();
            let base = C_VAL + 5 * v;
            for i in 0..8 {
                let limb = if i < 5 {
                    local[base + i].clone()
                } else {
                    AB::Expr::ZERO
                };
                builder.assert_zero(lo_sel.clone() * (local[C_ST + i].clone() - limb.clone()));
                builder.assert_zero(hi_sel.clone() * (local[C_ST + 8 + i].clone() - limb));
            }
            for j in 0..5 {
                builder.assert_zero(
                    zero_inact.clone() * (one.clone() - act.clone()) * local[base + j].clone(),
                );
            }
        }

        // Merkle step routing (dir bit in next[C_MDIR])
        let dn = next[C_MDIR].clone();
        builder.assert_zero(p[P_MERKLE_STEP].clone() * dn.clone() * (one.clone() - dn.clone()));
        for i in 0..8 {
            builder.assert_zero(
                p[P_MERKLE_STEP].clone()
                    * (one.clone() - dn.clone())
                    * (next[C_ST + i].clone() - local[C_ST + i].clone()),
            );
            builder.assert_zero(
                p[P_MERKLE_STEP].clone()
                    * dn.clone()
                    * (next[C_ST + 8 + i].clone() - local[C_ST + i].clone()),
            );
        }

        // 4. Direct public block binding (unconditional, active-gated, and high-lane)
        for b in 0..self.num_public_blocks {
            let s_lo = p[P_PUB_BIND + b].clone();
            let s_act = p[P_PUB_BIND_ACT + b].clone();
            let s_hi = p[P_HI_PUB_BIND + b].clone();
            for i in 0..8 {
                let pi = pv[b * 8 + i].clone();
                builder.assert_zero(s_lo.clone() * (local[C_ST + i].clone() - pi.clone()));
                builder.assert_zero(
                    s_act.clone() * act.clone() * (local[C_ST + i].clone() - pi.clone()),
                );
                builder.assert_zero(s_hi.clone() * (local[C_ST + 8 + i].clone() - pi));
            }
        }

        // 5. Digest equality, inequality (lane-selector + inverse), and vector field ALU
        for i in 0..8 {
            let a = local[C_ST + i].clone();
            let b = local[C_ST + 8 + i].clone();
            let diff = a.clone() - b.clone();
            builder.assert_zero(p[P_EQ_CHK].clone() * diff.clone());
            builder.assert_zero(p[P_EQ_ACT_CHK].clone() * act.clone() * diff.clone());
            builder.assert_zero(p[P_ALU_ADD].clone() * (next[C_ST + i].clone() - (a.clone() + b.clone())));
            builder.assert_zero(p[P_ALU_SUB].clone() * (next[C_ST + i].clone() - diff));
            builder.assert_zero(p[P_ALU_MUL].clone() * (next[C_ST + i].clone() - a * b));
        }

        let neq_sel = p[P_NEQ_CHK].clone();
        let mut s_sum = AB::Expr::ZERO;
        let mut weighted_diff = AB::Expr::ZERO;
        for i in 0..8 {
            let si = local[C_BITS + i].clone();
            builder.assert_zero(neq_sel.clone() * si.clone() * (one.clone() - si.clone()));
            s_sum += si.clone();
            weighted_diff += si * (local[C_ST + i].clone() - local[C_ST + 8 + i].clone());
        }
        builder.assert_zero(neq_sel.clone() * (s_sum - one.clone()));
        builder.assert_zero(neq_sel.clone() * (local[C_NEQ_DIFF].clone() - weighted_diff));
        builder.assert_zero(
            neq_sel * (local[C_NEQ_DIFF].clone() * local[C_NEQ_INV].clone() - one.clone()),
        );

        // 6. 8 × 128-bit binary range proofs (rows 0..128)
        for vi in 0..MAX_L2_VALS {
            let bit = local[C_BITS + 2 * vi].clone();
            let acc = local[C_BITS + 2 * vi + 1].clone();
            let nbit = next[C_BITS + 2 * vi].clone();
            let nacc = next[C_BITS + 2 * vi + 1].clone();
            builder.assert_zero(p[P_BIT_ACTIVE].clone() * bit.clone() * (one.clone() - bit.clone()));
            builder.assert_zero(p[P_BIT_START].clone() * (acc.clone() - bit));
            builder.assert_zero(p[P_BIT_STEP].clone() * (nacc - (two.clone() * acc + nbit)));
        }
        for j in 0..5 {
            let sel = p[P_LIMB_END0 + j].clone();
            for vi in 0..MAX_L2_VALS {
                builder.assert_zero(
                    sel.clone() * (local[C_BITS + 2 * vi + 1].clone() - local[C_VAL + 5 * vi + j].clone()),
                );
            }
        }

        // 7. Programmable exact 128-bit integer linear equations over Z (rows >= 128)
        let ueq = p[P_U128_EQ].clone();
        let base26 = AB::Expr::from_u32(1 << 26);
        for i in 0..16 {
            let cb = local[C_BITS + i].clone();
            builder.assert_zero(ueq.clone() * cb.clone() * (one.clone() - cb));
        }
        let signed_carry = |j: usize| -> AB::Expr {
            let cp = local[C_BITS + 4 * j].clone() + two.clone() * local[C_BITS + 4 * j + 1].clone();
            let cn =
                local[C_BITS + 4 * j + 2].clone() + two.clone() * local[C_BITS + 4 * j + 3].clone();
            cp - cn
        };
        for j in 0..5 {
            let mut eq_expr = if j == 0 {
                p[P_U128_CONST].clone()
            } else {
                signed_carry(j - 1)
            };
            for k in 0..MAX_L2_VALS {
                eq_expr += p[P_U128_COEFF + k].clone() * local[C_VAL + 5 * k + j].clone();
            }
            if j < 4 {
                eq_expr -= base26.clone() * signed_carry(j);
            }
            builder.assert_zero(ueq.clone() * eq_expr);
        }
    }
}

/// Encodes a `Fip114L2Descriptor` into its canonical fixed 556-byte `FTL2DS01` wire format.
pub fn encode_l2_descriptor(desc: &Fip114L2Descriptor) -> Result<Vec<u8>, String> {
    let lr = desc.log_rows as usize;
    let expected_weight = l2_proof_weight(lr);
    if expected_weight == 0 || desc.proof_weight != expected_weight {
        return Err("invalid FTL2DS01 log_rows or proof_weight".into());
    }
    if desc.num_public_blocks == 0 || (desc.num_public_blocks as usize) > MAX_L2_PUBLIC_BLOCKS {
        return Err("invalid FTL2DS01 num_public_blocks".into());
    }
    let mut out = Vec::with_capacity(L2_DESCRIPTOR_BYTES);
    out.extend_from_slice(L2_DESC_MAGIC);
    out.push(desc.log_rows);
    out.push(desc.num_public_blocks);
    out.extend_from_slice(&desc.proof_weight.to_le_bytes());
    out.extend_from_slice(&desc.program_hash);
    for root in &desc.preprocessed_cap_roots {
        out.extend_from_slice(&koala_digest_to_bytes32(root));
    }
    debug_assert_eq!(out.len(), L2_DESCRIPTOR_BYTES);
    Ok(out)
}

/// Strictly decodes a 556-byte `FTL2DS01` descriptor (rejecting non-canonical KoalaBear felts or invalid bounds).
pub fn decode_l2_descriptor(bytes: &[u8]) -> Result<Fip114L2Descriptor, String> {
    if bytes.len() != L2_DESCRIPTOR_BYTES {
        return Err(format!(
            "invalid FTL2DS01 descriptor length {} (expected {L2_DESCRIPTOR_BYTES})",
            bytes.len()
        ));
    }
    if !bytes.starts_with(L2_DESC_MAGIC) {
        return Err("wrong FTL2DS01 descriptor magic".into());
    }
    let log_rows = bytes[8];
    let num_public_blocks = bytes[9];
    let proof_weight = u16::from_le_bytes([bytes[10], bytes[11]]);
    let expected_weight = l2_proof_weight(log_rows as usize);
    if expected_weight == 0 || proof_weight != expected_weight {
        return Err(format!(
            "invalid FTL2DS01 log_rows={log_rows} / proof_weight={proof_weight}"
        ));
    }
    if num_public_blocks == 0 || (num_public_blocks as usize) > MAX_L2_PUBLIC_BLOCKS {
        return Err(format!(
            "invalid FTL2DS01 num_public_blocks={num_public_blocks}"
        ));
    }
    let mut program_hash = [0u8; 32];
    program_hash.copy_from_slice(&bytes[12..44]);
    let mut roots = [[F::ZERO; 8]; L2_CAP_ROOTS];
    for (i, slot) in roots.iter_mut().enumerate() {
        let off = 44 + i * 32;
        let arr: [u8; 32] = bytes[off..off + 32].try_into().unwrap();
        *slot = bytes32_to_koala_strict(&arr)?;
    }
    Ok(Fip114L2Descriptor {
        log_rows,
        num_public_blocks,
        proof_weight,
        program_hash,
        preprocessed_cap_roots: roots,
    })
}

/// Encodes a statement-bound `FTL2ST01` public inputs envelope for `solid:crypto-pq/primitives::verify-stark`.
pub fn encode_l2_statement_envelope(
    descriptor_bytes: &[u8],
    pub_blocks: &[KoalaDigest],
) -> Result<Vec<u8>, String> {
    let desc = decode_l2_descriptor(descriptor_bytes)?;
    if pub_blocks.len() != desc.num_public_blocks as usize {
        return Err(format!(
            "expected {} public blocks for FTL2ST01, got {}",
            desc.num_public_blocks,
            pub_blocks.len()
        ));
    }
    let mut out = Vec::with_capacity(8 + L2_DESCRIPTOR_BYTES + pub_blocks.len() * 32);
    out.extend_from_slice(L2_STMT_MAGIC);
    out.extend_from_slice(descriptor_bytes);
    for blk in pub_blocks {
        out.extend_from_slice(&koala_digest_to_bytes32(blk));
    }
    Ok(out)
}

/// Strictly decodes an `FTL2ST01` statement envelope into `(desc_slice, parsed_desc, pub_felts)`.
pub fn decode_l2_statement_envelope(
    bytes: &[u8],
) -> Result<(&[u8], Fip114L2Descriptor, Vec<F>), String> {
    if bytes.len() < 8 + L2_DESCRIPTOR_BYTES {
        return Err("FTL2ST01 envelope too short".into());
    }
    if !bytes.starts_with(L2_STMT_MAGIC) {
        return Err("wrong FTL2ST01 magic".into());
    }
    let desc_slice = &bytes[8..8 + L2_DESCRIPTOR_BYTES];
    let desc = decode_l2_descriptor(desc_slice)?;
    let expected_len = 8 + L2_DESCRIPTOR_BYTES + (desc.num_public_blocks as usize) * 32;
    if bytes.len() != expected_len {
        return Err(format!(
            "FTL2ST01 length {} != expected {expected_len}",
            bytes.len()
        ));
    }
    let mut felts = Vec::with_capacity((desc.num_public_blocks as usize) * 8);
    let mut off = 8 + L2_DESCRIPTOR_BYTES;
    for _ in 0..desc.num_public_blocks {
        let arr: [u8; 32] = bytes[off..off + 32].try_into().unwrap();
        let dig = bytes32_to_koala_strict(&arr)?;
        felts.extend_from_slice(&dig);
        off += 32;
    }
    Ok((desc_slice, desc, felts))
}

/// Encodes a statement-bound `FTL2ST02` public inputs envelope (`ZK-010`) carrying
/// `(chain_id, contract_address, FTL2DS01 descriptor, pub_blocks)`.
pub fn encode_l2_statement_envelope_v2(
    descriptor_bytes: &[u8],
    chain_id: u64,
    contract_address: &[u8; 32],
    pub_blocks: &[KoalaDigest],
) -> Result<Vec<u8>, String> {
    let desc = decode_l2_descriptor(descriptor_bytes)?;
    if pub_blocks.len() != desc.num_public_blocks as usize {
        return Err(format!(
            "expected {} public blocks for FTL2ST02, got {}",
            desc.num_public_blocks,
            pub_blocks.len()
        ));
    }
    let total = 8usize
        .checked_add(8)
        .and_then(|v| v.checked_add(32))
        .and_then(|v| v.checked_add(L2_DESCRIPTOR_BYTES))
        .and_then(|v| v.checked_add(pub_blocks.len().checked_mul(32)?))
        .ok_or_else(|| "FTL2ST02 envelope length overflow".to_string())?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(L2_STMT_MAGIC_V2);
    out.extend_from_slice(&chain_id.to_le_bytes());
    out.extend_from_slice(contract_address);
    out.extend_from_slice(descriptor_bytes);
    for blk in pub_blocks {
        out.extend_from_slice(&koala_digest_to_bytes32(blk));
    }
    Ok(out)
}

/// Strictly decodes an `FTL2ST02` statement envelope into
/// `(desc_slice, parsed_desc, chain_id, contract_address, pub_felts_with_domain_context)`.
pub fn decode_l2_statement_envelope_v2(
    bytes: &[u8],
) -> Result<(&[u8], Fip114L2Descriptor, u64, [u8; 32], Vec<F>), String> {
    let header_len = 8 + 8 + 32; // magic(8) + chain_id(8) + contract_address(32) = 48
    if bytes.len() < header_len + L2_DESCRIPTOR_BYTES {
        return Err("FTL2ST02 envelope too short".into());
    }
    if !bytes.starts_with(L2_STMT_MAGIC_V2) {
        return Err("wrong FTL2ST02 magic".into());
    }
    let chain_id = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
    let contract_address: [u8; 32] = bytes[16..48].try_into().unwrap();
    let desc_slice = &bytes[header_len..header_len + L2_DESCRIPTOR_BYTES];
    let desc = decode_l2_descriptor(desc_slice)?;
    let expected_len = header_len
        .checked_add(L2_DESCRIPTOR_BYTES)
        .and_then(|v| v.checked_add((desc.num_public_blocks as usize).checked_mul(32)?))
        .ok_or_else(|| "FTL2ST02 expected length overflow".to_string())?;
    if bytes.len() != expected_len {
        return Err(format!(
            "FTL2ST02 length {} != expected {expected_len}",
            bytes.len()
        ));
    }
    let mut felts = Vec::with_capacity((desc.num_public_blocks as usize + 1) * 8);
    let mut off = header_len + L2_DESCRIPTOR_BYTES;
    for _ in 0..desc.num_public_blocks {
        let arr: [u8; 32] = bytes[off..off + 32].try_into().unwrap();
        let dig = bytes32_to_koala_strict(&arr)?;
        felts.extend_from_slice(&dig);
        off += 32;
    }
    let ctx = compute_l2_domain_context(chain_id, &contract_address);
    felts.extend_from_slice(&ctx);
    Ok((desc_slice, desc, chain_id, contract_address, felts))
}

/// Encodes a `LeafProof` into a canonical non-malleable `FTL2PF01` wire envelope.
pub fn encode_l2_proof(proof: &LeafProof) -> Result<Vec<u8>, String> {
    encode_l2_proof_with_magic(proof, L2_PROOF_MAGIC)
}

/// Encodes a domain-bound `LeafProof` into a canonical non-malleable `FTL2PF02` wire envelope (`ZK-010`).
pub fn encode_l2_proof_v2(proof: &LeafProof) -> Result<Vec<u8>, String> {
    encode_l2_proof_with_magic(proof, L2_PROOF_MAGIC_V2)
}

fn encode_l2_proof_with_magic(proof: &LeafProof, magic: &[u8; 8]) -> Result<Vec<u8>, String> {
    let body = postcard::to_allocvec(proof).map_err(|e| format!("encode L2 proof: {e}"))?;
    let total = magic
        .len()
        .checked_add(body.len())
        .ok_or_else(|| "L2 proof length overflow".to_string())?;
    if total > MAX_L2_PROOF_BYTES {
        return Err(format!(
            "L2 proof size {total} exceeds MAX_L2_PROOF_BYTES {MAX_L2_PROOF_BYTES}"
        ));
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(magic);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Strictly decodes a canonical `FTL2PF01` wire envelope (rejecting trailing or non-canonical bytes).
pub fn decode_l2_proof(bytes: &[u8]) -> Result<LeafProof, String> {
    decode_l2_proof_with_magic(bytes, L2_PROOF_MAGIC)
}

/// Strictly decodes a canonical `FTL2PF02` domain-bound wire envelope (`ZK-010`).
pub fn decode_l2_proof_v2(bytes: &[u8]) -> Result<LeafProof, String> {
    decode_l2_proof_with_magic(bytes, L2_PROOF_MAGIC_V2)
}

fn decode_l2_proof_with_magic(bytes: &[u8], magic: &[u8; 8]) -> Result<LeafProof, String> {
    if bytes.len() <= magic.len() || bytes.len() > MAX_L2_PROOF_BYTES {
        return Err(format!("invalid L2 proof length {}", bytes.len()));
    }
    let body = bytes
        .strip_prefix(magic)
        .ok_or_else(|| "wrong L2 proof magic".to_string())?;
    let proof: LeafProof =
        postcard::from_bytes(body).map_err(|e| format!("decode L2 proof: {e}"))?;
    let canonical =
        postcard::to_allocvec(&proof).map_err(|e| format!("re-encode L2 proof: {e}"))?;
    if canonical != body {
        return Err("non-canonical L2 proof encoding".into());
    }
    Ok(proof)
}

/// Compiles a `Fip114Program` into its deterministic `FTL2DS01` descriptor, `verifier_id`,
/// `proof_weight`, and preprocessed prover/verifier keys for `protocol_version`.
pub fn compile_l2_program_for_protocol(
    program: &Fip114Program,
    protocol_version: u32,
) -> Result<CompiledL2Circuit, String> {
    let prep_trace = build_l2_prep_trace(program)?;
    let log_rows = program.log_rows as usize;
    let num_pub = program.num_public_blocks as usize;
    let air = Fip114L2Air::with_preprocessed(log_rows, num_pub, prep_trace);
    let (cfg, _, _, _) = make_standalone_stark_config_for_protocol([0u8; 32], protocol_version);
    let (prover_data, verifier_key) = setup_preprocessed(&cfg, &air, log_rows)
        .map_err(|e| format!("FIP-114 L2 setup_preprocessed failed: {e:?}"))?
        .ok_or_else(|| "FIP-114 L2 AIR must produce preprocessed columns".to_string())?;

    let cap_roots = verifier_key.commitment.roots();
    if cap_roots.len() != L2_CAP_ROOTS {
        return Err(format!(
            "unexpected L2 preprocessed cap root count {} != {L2_CAP_ROOTS}",
            cap_roots.len()
        ));
    }
    let mut roots_arr = [[F::ZERO; 8]; L2_CAP_ROOTS];
    roots_arr.copy_from_slice(cap_roots);

    let proof_weight = l2_proof_weight(log_rows);
    let desc = Fip114L2Descriptor {
        log_rows: program.log_rows,
        num_public_blocks: program.num_public_blocks,
        proof_weight,
        program_hash: program.program_hash()?,
        preprocessed_cap_roots: roots_arr,
    };
    let descriptor_bytes = encode_l2_descriptor(&desc)?;
    let verifier_id = l2_descriptor_verifier_id(&descriptor_bytes);

    Ok(CompiledL2Circuit {
        program: program.clone(),
        descriptor_bytes,
        verifier_id,
        proof_weight,
        prover_data,
        verifier_key,
    })
}

/// Compiles a `Fip114Program` into its deterministic `FTL2DS01` descriptor, `verifier_id`,
/// `proof_weight`, and preprocessed prover/verifier keys.
pub fn compile_l2_program(program: &Fip114Program) -> Result<CompiledL2Circuit, String> {
    compile_l2_program_for_protocol(program, 17)
}

impl CompiledL2Circuit {
    /// Generates a real ZK-blinded `FTL2PF01` proof using fresh random `zk_seed`.
    pub fn prove(
        &self,
        witness: &Fip114L2Witness,
        pub_blocks: &[KoalaDigest],
        zk_seed: [u8; 32],
    ) -> Result<Vec<u8>, String> {
        self.prove_for_protocol(witness, pub_blocks, zk_seed, 17)
    }

    /// Generates a real ZK-blinded `FTL2PF01` proof parameterized by `protocol_version` (`G2.1`).
    pub fn prove_for_protocol(
        &self,
        witness: &Fip114L2Witness,
        pub_blocks: &[KoalaDigest],
        mut zk_seed: [u8; 32],
        protocol_version: u32,
    ) -> Result<Vec<u8>, String> {
        if zk_seed == [0u8; 32] {
            return Err("zk_seed must be non-zero random entropy".into());
        }
        let seed = zeroize::Zeroizing::new(zk_seed);
        zk_seed.zeroize();
        let trace = build_l2_main_trace(&self.program, witness, pub_blocks, true)?;
        let mut pvs = Vec::with_capacity(pub_blocks.len() * 8);
        for b in pub_blocks {
            pvs.extend_from_slice(b);
        }
        let (cfg, _, _, _) = make_standalone_stark_config_for_protocol(*seed, protocol_version);
        drop(seed);
        let prep_trace = build_l2_prep_trace(&self.program)?;
        let air = Fip114L2Air::with_preprocessed(
            self.program.log_rows as usize,
            self.program.num_public_blocks as usize,
            prep_trace,
        );
        let proof = prove_with_preprocessed(&cfg, &air, trace, &pvs, Some(&self.prover_data))
            .map_err(|e| format!("FIP-114 L2 prove failed: {e:?}"))?;
        let wire = encode_l2_proof(&proof)?;
        // Self-verify against cached vk before returning!
        let verify_air = Fip114L2Air::verifier(
            self.program.log_rows as usize,
            self.program.num_public_blocks as usize,
        );
        verify_with_preprocessed(
            l2_verifier_cfg_for_protocol(protocol_version),
            &verify_air,
            &proof,
            &pvs,
            Some(&self.verifier_key),
        )
        .map_err(|e| format!("FIP-114 L2 self-verify failed: {e:?}"))?;
        Ok(wire)
    }

    /// Generates a real ZK-blinded `FTL2PF02` proof cryptographically bound to
    /// `(chain_id, contract_address)` via `compute_l2_domain_context` (`ZK-010`).
    pub fn prove_v2(
        &self,
        witness: &Fip114L2Witness,
        pub_blocks: &[KoalaDigest],
        chain_id: u64,
        contract_address: &[u8; 32],
        zk_seed: [u8; 32],
    ) -> Result<Vec<u8>, String> {
        self.prove_v2_for_protocol(witness, pub_blocks, chain_id, contract_address, zk_seed, 17)
    }

    /// Generates a real ZK-blinded `FTL2PF02` proof parameterized by `protocol_version` (`G2.1`).
    pub fn prove_v2_for_protocol(
        &self,
        witness: &Fip114L2Witness,
        pub_blocks: &[KoalaDigest],
        chain_id: u64,
        contract_address: &[u8; 32],
        mut zk_seed: [u8; 32],
        protocol_version: u32,
    ) -> Result<Vec<u8>, String> {
        if zk_seed == [0u8; 32] {
            return Err("zk_seed must be non-zero random entropy".into());
        }
        let seed = zeroize::Zeroizing::new(zk_seed);
        zk_seed.zeroize();
        let trace = build_l2_main_trace(&self.program, witness, pub_blocks, true)?;
        let mut pvs = Vec::with_capacity((pub_blocks.len() + 1) * 8);
        for b in pub_blocks {
            pvs.extend_from_slice(b);
        }
        let ctx = compute_l2_domain_context(chain_id, contract_address);
        pvs.extend_from_slice(&ctx);
        let (cfg, _, _, _) = make_standalone_stark_config_for_protocol(*seed, protocol_version);
        drop(seed);
        let prep_trace = build_l2_prep_trace(&self.program)?;
        let air = Fip114L2Air::with_preprocessed_v2(
            self.program.log_rows as usize,
            self.program.num_public_blocks as usize,
            prep_trace,
        );
        let proof = prove_with_preprocessed(&cfg, &air, trace, &pvs, Some(&self.prover_data))
            .map_err(|e| format!("FIP-114 L2 v2 prove failed: {e:?}"))?;
        let wire = encode_l2_proof_v2(&proof)?;
        let verify_air = Fip114L2Air::verifier_v2(
            self.program.log_rows as usize,
            self.program.num_public_blocks as usize,
        );
        verify_with_preprocessed(
            l2_verifier_cfg_for_protocol(protocol_version),
            &verify_air,
            &proof,
            &pvs,
            Some(&self.verifier_key),
        )
        .map_err(|e| format!("FIP-114 L2 v2 self-verify failed: {e:?}"))?;
        Ok(wire)
    }

    /// Builds the `(chain_id, contract_address)`-bound `FTL2ST02` envelope for `pub_blocks` (`ZK-010`).
    pub fn statement_envelope_v2(
        &self,
        chain_id: u64,
        contract_address: &[u8; 32],
        pub_blocks: &[KoalaDigest],
    ) -> Result<Vec<u8>, String> {
        encode_l2_statement_envelope_v2(&self.descriptor_bytes, chain_id, contract_address, pub_blocks)
    }

    /// Unchecked prover helper for negative/adversarial soundness tests only.
    #[cfg(test)]
    pub(crate) fn prove_unchecked(
        &self,
        witness: &Fip114L2Witness,
        pub_blocks: &[KoalaDigest],
        zk_seed: [u8; 32],
    ) -> Result<Vec<u8>, String> {
        let trace = build_l2_main_trace(&self.program, witness, pub_blocks, false)?;
        let mut pvs = Vec::with_capacity(pub_blocks.len() * 8);
        for b in pub_blocks {
            pvs.extend_from_slice(b);
        }
        let (cfg, _, _, _) = make_standalone_stark_config(zk_seed);
        let prep_trace = build_l2_prep_trace(&self.program)?;
        let air = Fip114L2Air::with_preprocessed(
            self.program.log_rows as usize,
            self.program.num_public_blocks as usize,
            prep_trace,
        );
        let proof = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            prove_with_preprocessed(&cfg, &air, trace, &pvs, Some(&self.prover_data))
        })) {
            Ok(res) => res.map_err(|e| format!("FIP-114 L2 unchecked prove failed: {e:?}"))?,
            Err(_) => {
                return Err(
                    "debug_assertions check_constraints rejected unsatisfied L2 trace".into(),
                );
            }
        };
        encode_l2_proof(&proof)
    }

    /// Builds the statement-bound `FTL2ST01` envelope for `pub_blocks`.
    pub fn statement_envelope(&self, pub_blocks: &[KoalaDigest]) -> Result<Vec<u8>, String> {
        encode_l2_statement_envelope(&self.descriptor_bytes, pub_blocks)
    }
}

/// Bounded cold-verifier cache keyed by `verifier_id` so repeated on-chain `zk.verify` calls
/// skip reconstructing `PreprocessedVerifierKey` and `LeafCfg`.
const L2_VK_CACHE_CAP: usize = 64;

struct CachedL2Verifier {
    log_rows: usize,
    num_public_blocks: usize,
    vk: PreprocessedVerifierKey<LeafCfg>,
}

struct L2VkCache {
    map: HashMap<[u8; 32], Arc<CachedL2Verifier>>,
    order: VecDeque<[u8; 32]>,
}

static L2_VK_CACHE: OnceLock<Mutex<L2VkCache>> = OnceLock::new();
static L2_VERIFIER_CFG: OnceLock<LeafCfg> = OnceLock::new();
static L2_VERIFIER_CFG_V16: OnceLock<LeafCfg> = OnceLock::new();

#[allow(dead_code)]
fn l2_verifier_cfg() -> &'static LeafCfg {
    l2_verifier_cfg_for_protocol(17)
}

fn l2_verifier_cfg_for_protocol(protocol_version: u32) -> &'static LeafCfg {
    if protocol_version >= 17 {
        L2_VERIFIER_CFG.get_or_init(|| make_standalone_stark_config_for_protocol([0u8; 32], 17).0)
    } else {
        L2_VERIFIER_CFG_V16
            .get_or_init(|| make_standalone_stark_config_for_protocol([0u8; 32], 16).0)
    }
}

fn lookup_l2_vk(verifier_id: &[u8; 32]) -> Option<Arc<CachedL2Verifier>> {
    let cache = L2_VK_CACHE.get_or_init(|| {
        Mutex::new(L2VkCache {
            map: HashMap::new(),
            order: VecDeque::new(),
        })
    });
    if let Ok(mut g) = cache.lock() {
        if let Some(hit) = g.map.get(verifier_id).cloned() {
            // True LRU promotion on hit (`[AUDIT-ZK-L01]`).
            if let Some(pos) = g.order.iter().position(|k| k == verifier_id) {
                g.order.remove(pos);
            }
            g.order.push_back(*verifier_id);
            return Some(hit);
        }
    }
    None
}

fn build_l2_vk(desc: &Fip114L2Descriptor) -> Arc<CachedL2Verifier> {
    let log_rows = desc.log_rows as usize;
    let vk = PreprocessedVerifierKey::<LeafCfg> {
        width: L2_PREP_W,
        // `LeafCfg` uses `HidingFriPcs` (`is_zk() == 1`), so extended degree_bits == log_rows + 1.
        degree_bits: log_rows + 1,
        commitment: MerkleCap::new(desc.preprocessed_cap_roots.to_vec()),
    };
    Arc::new(CachedL2Verifier {
        log_rows,
        num_public_blocks: desc.num_public_blocks as usize,
        vk,
    })
}

fn insert_l2_vk(verifier_id: [u8; 32], entry: Arc<CachedL2Verifier>) {
    let cache = L2_VK_CACHE.get_or_init(|| {
        Mutex::new(L2VkCache {
            map: HashMap::new(),
            order: VecDeque::new(),
        })
    });
    if let Ok(mut g) = cache.lock() {
        if !g.map.contains_key(&verifier_id) {
            while g.map.len() >= L2_VK_CACHE_CAP {
                if let Some(old) = g.order.pop_front() {
                    g.map.remove(&old);
                } else {
                    break;
                }
            }
            g.order.push_back(verifier_id);
            g.map.insert(verifier_id, entry);
        }
    }
}

/// Cold on-chain `FIP-114` Level 2 STARK verification (`solid:crypto-pq/primitives::verify-stark`).
///
/// Enforces Protocol V17 (`q = 54`); use [`verify_fip114_l2_cold_for_protocol`] for `< V17` replay (`q = 52`).
pub fn verify_fip114_l2_cold(
    verifier_id: &[u8; 32],
    proof_bytes: &[u8],
    public_inputs: &[u8],
) -> Result<u16, String> {
    verify_fip114_l2_cold_for_protocol(verifier_id, proof_bytes, public_inputs, 17)
}

/// Protocol-version-aware cold `FIP-114` Level 2 STARK verification (`G2.1`: `< 17` uses `q = 52`, `>= 17` uses `q = 54`).
pub fn verify_fip114_l2_cold_for_protocol(
    verifier_id: &[u8; 32],
    proof_bytes: &[u8],
    public_inputs: &[u8],
    protocol_version: u32,
) -> Result<u16, String> {
    let (desc_slice, desc, pvs) = decode_l2_statement_envelope(public_inputs)?;
    if l2_descriptor_verifier_id(desc_slice) != *verifier_id {
        return Err("FTL2ST01 descriptor hash does not match verifier_id".into());
    }
    let proof = decode_l2_proof(proof_bytes)?;
    let (cached, was_hit) = match lookup_l2_vk(verifier_id) {
        Some(hit) => (hit, true),
        None => (build_l2_vk(&desc), false),
    };
    if proof.degree_bits != cached.vk.degree_bits {
        return Err(format!(
            "FTL2PF01 degree_bits {} != descriptor expected {}",
            proof.degree_bits, cached.vk.degree_bits
        ));
    }
    let air = Fip114L2Air::verifier(cached.log_rows, cached.num_public_blocks);
    verify_with_preprocessed(
        l2_verifier_cfg_for_protocol(protocol_version),
        &air,
        &proof,
        &pvs,
        Some(&cached.vk),
    )
    .map_err(|e| format!("FIP-114 L2 STARK verify failed: {e:?}"))?;
    // Only populate the LRU cache AFTER full cryptographic verification succeeds (`[AUDIT-ZK-L01]`)!
    if !was_hit {
        insert_l2_vk(*verifier_id, cached);
    }
    Ok(desc.proof_weight)
}

/// Cold on-chain `FIP-114` Level 2 `v2` STARK verification (`FTL2ST02` + `FTL2PF02`, `ZK-010`).
///
/// Enforces Protocol V17 (`q = 54`); use [`verify_fip114_l2_cold_v2_for_protocol`] for `< V17` replay (`q = 52`).
pub fn verify_fip114_l2_cold_v2(
    verifier_id: &[u8; 32],
    proof_bytes: &[u8],
    public_inputs: &[u8],
    expected_chain_id: u64,
    expected_contract_address: &[u8; 32],
) -> Result<u16, String> {
    verify_fip114_l2_cold_v2_for_protocol(
        verifier_id,
        proof_bytes,
        public_inputs,
        expected_chain_id,
        expected_contract_address,
        17,
    )
}

/// Protocol-version-aware cold `FIP-114` Level 2 `v2` STARK verification (`G2.1`: `< 17` uses `q = 52`, `>= 17` uses `q = 54`).
pub fn verify_fip114_l2_cold_v2_for_protocol(
    verifier_id: &[u8; 32],
    proof_bytes: &[u8],
    public_inputs: &[u8],
    expected_chain_id: u64,
    expected_contract_address: &[u8; 32],
    protocol_version: u32,
) -> Result<u16, String> {
    let (desc_slice, desc, chain_id, contract_address, pvs) =
        decode_l2_statement_envelope_v2(public_inputs)?;
    if chain_id != expected_chain_id {
        return Err(format!(
            "FTL2ST02 chain_id {chain_id} != expected {expected_chain_id}"
        ));
    }
    if &contract_address != expected_contract_address {
        return Err("FTL2ST02 contract_address does not match calling contract".into());
    }
    if l2_descriptor_verifier_id(desc_slice) != *verifier_id {
        return Err("FTL2ST02 descriptor hash does not match verifier_id".into());
    }
    let proof = decode_l2_proof_v2(proof_bytes)?;
    let (cached, was_hit) = match lookup_l2_vk(verifier_id) {
        Some(hit) => (hit, true),
        None => (build_l2_vk(&desc), false),
    };
    if proof.degree_bits != cached.vk.degree_bits {
        return Err(format!(
            "FTL2PF02 degree_bits {} != descriptor expected {}",
            proof.degree_bits, cached.vk.degree_bits
        ));
    }
    let air = Fip114L2Air::verifier_v2(cached.log_rows, cached.num_public_blocks);
    verify_with_preprocessed(
        l2_verifier_cfg_for_protocol(protocol_version),
        &air,
        &proof,
        &pvs,
        Some(&cached.vk),
    )
    .map_err(|e| format!("FIP-114 L2 v2 STARK verify failed: {e:?}"))?;
    if !was_hit {
        insert_l2_vk(*verifier_id, cached);
    }
    Ok(desc.proof_weight)
}

/// Canonical `FIP-103` Mode B0 zero-note authenticated `caller_tag` circuit name.
pub const CALLER_TAG_AUTH_PROGRAM_NAME: &str = "fort:fip103:mode-b0:caller-tag:v1";

/// Returns the deterministic 256-row `FIP-114` Level 2 circuit proving knowledge of `spend_key`
/// and `tag_salt` producing `caller_tag = P2Sponge(DOM_CALLER_TAG, [sk, P2Sponge(DOM_TAG_CTX, [target_contract, tag_salt])])`
/// bound to `pub_inputs_digest`, without requiring any unspent shielded note in the note Merkle tree.
pub fn caller_tag_auth_l2_program() -> Fip114Program {
    Fip114Program {
        name: CALLER_TAG_AUTH_PROGRAM_NAME.to_string(),
        log_rows: MIN_L2_LOG_ROWS as u8,
        num_public_blocks: 3, // [target_contract, caller_tag, pub_inputs_digest]
        num_witness_digests: 2, // [spend_key, tag_salt]
        num_merkle_paths: 0,
        ops: vec![
            Fip114Op::Poseidon2Sponge {
                dom: super::hash::DOM_TAG_CTX,
                inputs: vec![DigestSrc::Pub(0), DigestSrc::Witness(1)],
                out_reg: Some(0),
                bind_pub: None,
                bind_pub_if_active: None,
            },
            Fip114Op::Poseidon2Sponge {
                dom: super::hash::DOM_CALLER_TAG,
                inputs: vec![DigestSrc::Witness(0), DigestSrc::Reg(0)],
                out_reg: None,
                bind_pub: Some(1),
                bind_pub_if_active: None,
            },
            // Explicitly bind `pub_inputs_digest` (`Pub(2)`) onto the AIR trace & Fiat-Shamir inputs.
            Fip114Op::Move {
                src: DigestSrc::Pub(2),
                out_reg: None,
                bind_pub: None,
                bind_pub_if_active: None,
            },
        ],
    }
}

static CALLER_TAG_AUTH_CIRCUIT: OnceLock<CompiledL2Circuit> = OnceLock::new();

/// Returns the cached compiled `FIP-103` Mode B0 `caller_tag` ownership circuit (256 rows, weight 1).
pub fn compiled_caller_tag_auth_circuit() -> &'static CompiledL2Circuit {
    CALLER_TAG_AUTH_CIRCUIT.get_or_init(|| {
        compile_l2_program(&caller_tag_auth_l2_program())
            .expect("canonical FIP-103 Mode B0 caller_tag circuit must compile")
    })
}

/// Generates a real blinded 256-row KoalaBear Plonky3 FRI STARK (`FTL2PF01`) proving ownership
/// of `caller_tag` for `target_contract` bound to `pub_inputs_digest` with zero input notes.
pub fn prove_koala_caller_tag_auth(
    spend_key_digest: KoalaDigest,
    tag_salt: KoalaDigest,
    target_contract: KoalaDigest,
    caller_tag: KoalaDigest,
    pub_inputs_digest: KoalaDigest,
    zk_seed: [u8; 32],
) -> Result<Vec<u8>, String> {
    prove_koala_caller_tag_auth_for_protocol(
        spend_key_digest,
        tag_salt,
        target_contract,
        caller_tag,
        pub_inputs_digest,
        zk_seed,
        17,
    )
}

/// Protocol-version-aware Mode B0 `caller_tag` STARK prover (`G2.1`).
pub fn prove_koala_caller_tag_auth_for_protocol(
    spend_key_digest: KoalaDigest,
    tag_salt: KoalaDigest,
    target_contract: KoalaDigest,
    caller_tag: KoalaDigest,
    pub_inputs_digest: KoalaDigest,
    zk_seed: [u8; 32],
    protocol_version: u32,
) -> Result<Vec<u8>, String> {
    let circuit = compiled_caller_tag_auth_circuit();
    let witness = Fip114L2Witness {
        init_regs: [[F::ZERO; 8]; MAX_L2_REGS],
        digests: vec![spend_key_digest, tag_salt],
        values: [0u128; MAX_L2_VALS],
        active_flag: true,
        merkle_paths: vec![],
    };
    let pub_blocks = [target_contract, caller_tag, pub_inputs_digest];
    circuit.prove_for_protocol(&witness, &pub_blocks, zk_seed, protocol_version)
}

/// Cold-verifies a `FIP-103` Mode B0 `FTL2PF01` proof against the pinned canonical circuit
/// descriptor and `[target_contract, caller_tag, pub_inputs_digest]`.
pub fn verify_koala_caller_tag_auth(
    proof_bytes: &[u8],
    target_contract: KoalaDigest,
    caller_tag: KoalaDigest,
    pub_inputs_digest: KoalaDigest,
) -> Result<(), String> {
    verify_koala_caller_tag_auth_for_protocol(
        proof_bytes,
        target_contract,
        caller_tag,
        pub_inputs_digest,
        17,
    )
}

/// Protocol-version-aware cold verifier for `FIP-103` Mode B0 `FTL2PF01` proofs (`G2.1`).
pub fn verify_koala_caller_tag_auth_for_protocol(
    proof_bytes: &[u8],
    target_contract: KoalaDigest,
    caller_tag: KoalaDigest,
    pub_inputs_digest: KoalaDigest,
    protocol_version: u32,
) -> Result<(), String> {
    let circuit = compiled_caller_tag_auth_circuit();
    let stmt = circuit.statement_envelope(&[target_contract, caller_tag, pub_inputs_digest])?;
    verify_fip114_l2_cold_for_protocol(&circuit.verifier_id, proof_bytes, &stmt, protocol_version)?;
    Ok(())
}

/// Extracts `proof_weight` from an `FTL2ST01` or `FTL2ST02` statement envelope BEFORE verification
/// so `fort-vm` can meter deterministic proof-weight fuel upfront (`FIP-114` L2 / `FIP-100`).
pub fn peek_l2_proof_weight(public_inputs: &[u8]) -> Option<u16> {
    if public_inputs.starts_with(L2_STMT_MAGIC) {
        if public_inputs.len() < 8 + L2_DESCRIPTOR_BYTES {
            return None;
        }
        let desc_slice = &public_inputs[8..8 + L2_DESCRIPTOR_BYTES];
        return decode_l2_descriptor(desc_slice).ok().map(|d| d.proof_weight);
    }
    if public_inputs.starts_with(L2_STMT_MAGIC_V2) {
        let off = 8 + 8 + 32;
        if public_inputs.len() < off + L2_DESCRIPTOR_BYTES {
            return None;
        }
        let desc_slice = &public_inputs[off..off + L2_DESCRIPTOR_BYTES];
        return decode_l2_descriptor(desc_slice).ok().map(|d| d.proof_weight);
    }
    None
}

/// Convenience helper: compiles `program`, proves `(witness, pub_blocks)` under `FTL2ST02`/`FTL2PF02`
/// bound to `(chain_id, contract_address)` (`ZK-010`).
pub fn prove_fip114_l2_v2(
    program: &Fip114Program,
    witness: &Fip114L2Witness,
    pub_blocks: &[KoalaDigest],
    chain_id: u64,
    contract_address: &[u8; 32],
    zk_seed: [u8; 32],
) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>, [u8; 32]), String> {
    prove_fip114_l2_v2_for_protocol(
        program,
        witness,
        pub_blocks,
        chain_id,
        contract_address,
        zk_seed,
        17,
    )
}

/// Protocol-version-aware `prove_fip114_l2_v2` (`G2.1`).
pub fn prove_fip114_l2_v2_for_protocol(
    program: &Fip114Program,
    witness: &Fip114L2Witness,
    pub_blocks: &[KoalaDigest],
    chain_id: u64,
    contract_address: &[u8; 32],
    mut zk_seed: [u8; 32],
    protocol_version: u32,
) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>, [u8; 32]), String> {
    let seed = zeroize::Zeroizing::new(zk_seed);
    zk_seed.zeroize();
    let compiled = compile_l2_program_for_protocol(program, protocol_version)?;
    let proof = compiled.prove_v2_for_protocol(
        witness,
        pub_blocks,
        chain_id,
        contract_address,
        *seed,
        protocol_version,
    )?;
    let stmt = compiled.statement_envelope_v2(chain_id, contract_address, pub_blocks)?;
    Ok((proof, stmt, compiled.descriptor_bytes, compiled.verifier_id))
}

/// Convenience helper: compiles `program`, proves `(witness, pub_blocks)`, and returns
/// `(proof_bytes, statement_envelope, descriptor_bytes, verifier_id)`.
pub fn prove_fip114_l2(
    program: &Fip114Program,
    witness: &Fip114L2Witness,
    pub_blocks: &[KoalaDigest],
    zk_seed: [u8; 32],
) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>, [u8; 32]), String> {
    prove_fip114_l2_for_protocol(program, witness, pub_blocks, zk_seed, 17)
}

/// Protocol-version-aware `prove_fip114_l2` (`G2.1`).
pub fn prove_fip114_l2_for_protocol(
    program: &Fip114Program,
    witness: &Fip114L2Witness,
    pub_blocks: &[KoalaDigest],
    mut zk_seed: [u8; 32],
    protocol_version: u32,
) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>, [u8; 32]), String> {
    let seed = zeroize::Zeroizing::new(zk_seed);
    zk_seed.zeroize();
    let compiled = compile_l2_program_for_protocol(program, protocol_version)?;
    let proof = compiled.prove_for_protocol(witness, pub_blocks, *seed, protocol_version)?;
    let stmt = compiled.statement_envelope(pub_blocks)?;
    Ok((proof, stmt, compiled.descriptor_bytes, compiled.verifier_id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::koala::hash::{
        bytes32_to_koala_hashed, p2_merkle, p2_sponge, DOM_FRC34_ENTRY, DOM_FRC34_MAP,
        DOM_FRC34_NF, DOM_FRC34_OWNER, DOM_SPEND_PK,
    };

    fn sample_digest(seed: u32) -> KoalaDigest {
        std::array::from_fn(|i| F::from_u32(seed * 131 + i as u32 + 7))
    }

    #[test]
    fn fip114_l2_preimage_and_alu_prove_verify_and_reject_tampering() {
        // Simple shielded circuit: prove knowledge of secret `sk` such that
        // `p2_sponge(DOM_SPEND_PK, [sk]) == pub[0]` AND `sk + witness[0] == pub[1]`!
        let prog = Fip114Program {
            name: "preimage_alu".into(),
            log_rows: 8,
            num_public_blocks: 2,
            num_witness_digests: 1,
            num_merkle_paths: 0,
            ops: vec![
                Fip114Op::Poseidon2Sponge {
                    dom: DOM_SPEND_PK,
                    inputs: vec![DigestSrc::Reg(0)],
                    out_reg: None,
                    bind_pub: Some(0),
                    bind_pub_if_active: None,
                },
                Fip114Op::FieldAlu {
                    op: FieldAluOp::Add,
                    lhs: DigestSrc::Reg(0),
                    rhs: DigestSrc::Witness(0),
                    out_reg: None,
                    bind_pub: Some(1),
                },
            ],
        };
        let compiled = compile_l2_program(&prog).expect("compile L2 preimage circuit");
        assert_eq!(compiled.descriptor_bytes.len(), L2_DESCRIPTOR_BYTES);
        assert_eq!(compiled.proof_weight, 1);

        let sk = sample_digest(42);
        let mask = sample_digest(99);
        let pk = p2_sponge(DOM_SPEND_PK, &[sk]);
        let sum: KoalaDigest = std::array::from_fn(|i| sk[i] + mask[i]);

        let mut w = Fip114L2Witness::default();
        w.init_regs[0] = sk;
        w.digests.push(mask);

        let proof = compiled.prove(&w, &[pk, sum], [0x17; 32]).unwrap();
        let stmt = compiled.statement_envelope(&[pk, sum]).unwrap();

        let weight = verify_fip114_l2_cold(&compiled.verifier_id, &proof, &stmt)
            .expect("cold verify must pass");
        assert_eq!(weight, 1);

        // Wrong public output MUST fail!
        let mut bad_pk = pk;
        bad_pk[0] += F::ONE;
        let bad_stmt = compiled.statement_envelope(&[bad_pk, sum]).unwrap();
        assert!(verify_fip114_l2_cold(&compiled.verifier_id, &proof, &bad_stmt).is_err());

        // Swapped verifier_id MUST fail!
        let mut bad_vid = compiled.verifier_id;
        bad_vid[0] ^= 1;
        assert!(verify_fip114_l2_cold(&bad_vid, &proof, &stmt).is_err());

        // Trailing malleable byte MUST fail!
        let mut trailing = proof.clone();
        trailing.push(0x00);
        assert!(verify_fip114_l2_cold(&compiled.verifier_id, &trailing, &stmt).is_err());

        // Zero zk_seed MUST fail!
        assert!(compiled.prove(&w, &[pk, sum], [0u8; 32]).is_err());
    }

    #[test]
    fn fip114_l2_frc34_shielded_map_transfer_soundness_and_theft_rejection() {
        // Full FRC-34 2-in/2-out depth-20 shielded map transfer circuit:
        // Public blocks:
        //   0: contract_addr
        //   1: anchor_root
        //   2: nf0
        //   3: nf1
        //   4: out_cm0
        //   5: out_cm1
        //   6: aux_hash
        // Private witness:
        //   R0 = owner_sk
        //   V0 = val_in0, V1 = val_in1, V2 = val_out0, V3 = val_out1
        //   C_ACT = active1
        //   digests[0..12] = tweak0, map0, slot0, blind0, tweak1, map1, slot1, blind1,
        //                    out_map0, out_slot0, out_stealth0, out_blind0,
        //                    out_map1, out_slot1, out_stealth1, out_blind1 (16 digests)
        let prog = Fip114Program {
            name: "frc34_shielded_transfer".into(),
            log_rows: 10, // 1,024 rows
            num_public_blocks: 7,
            num_witness_digests: 16,
            num_merkle_paths: 2,
            ops: vec![
                // Inactive input 1 MUST have value 0!
                Fip114Op::ZeroValIfInactive { val_idx: 1 },
                // R2 = owner_pk = P2(DOM_SPEND_PK, [R0])
                Fip114Op::Poseidon2Sponge {
                    dom: DOM_SPEND_PK,
                    inputs: vec![DigestSrc::Reg(0)],
                    out_reg: Some(2),
                    bind_pub: None,
                    bind_pub_if_active: None,
                },
                // Input 0: stealth0 -> R3, map_tag0 -> R4, cm0 -> R5, nf0 == pub[2] -> R6, merkle0 == pub[1]
                Fip114Op::Poseidon2Sponge {
                    dom: DOM_FRC34_OWNER,
                    inputs: vec![DigestSrc::Reg(2), DigestSrc::Witness(0)],
                    out_reg: Some(3),
                    bind_pub: None,
                    bind_pub_if_active: None,
                },
                Fip114Op::Poseidon2Sponge {
                    dom: DOM_FRC34_MAP,
                    inputs: vec![DigestSrc::Pub(0), DigestSrc::Witness(1), DigestSrc::Witness(2)],
                    out_reg: Some(4),
                    bind_pub: None,
                    bind_pub_if_active: None,
                },
                Fip114Op::Poseidon2Sponge {
                    dom: DOM_FRC34_ENTRY,
                    inputs: vec![
                        DigestSrc::Reg(4),
                        DigestSrc::Reg(3),
                        DigestSrc::Val(0),
                        DigestSrc::Witness(3),
                    ],
                    out_reg: Some(5),
                    bind_pub: None,
                    bind_pub_if_active: None,
                },
                Fip114Op::Poseidon2Sponge {
                    dom: DOM_FRC34_NF,
                    inputs: vec![DigestSrc::Pub(0), DigestSrc::Reg(0), DigestSrc::Reg(5)],
                    out_reg: Some(6),
                    bind_pub: Some(2),
                    bind_pub_if_active: None,
                },
                Fip114Op::MerklePath {
                    leaf: DigestSrc::Reg(5),
                    path_idx: 0,
                    depth: KOALA_TREE_DEPTH as u8,
                    out_reg: None,
                    bind_pub: Some(1),
                    bind_pub_if_active: None,
                },
                // Input 1 (gated by C_ACT): stealth1 -> R3, map_tag1 -> R4, cm1 -> R5, nf1 == pub[3] -> R7, merkle1 == pub[1] if active
                Fip114Op::Poseidon2Sponge {
                    dom: DOM_FRC34_OWNER,
                    inputs: vec![DigestSrc::Reg(2), DigestSrc::Witness(4)],
                    out_reg: Some(3),
                    bind_pub: None,
                    bind_pub_if_active: None,
                },
                Fip114Op::Poseidon2Sponge {
                    dom: DOM_FRC34_MAP,
                    inputs: vec![DigestSrc::Pub(0), DigestSrc::Witness(5), DigestSrc::Witness(6)],
                    out_reg: Some(4),
                    bind_pub: None,
                    bind_pub_if_active: None,
                },
                Fip114Op::Poseidon2Sponge {
                    dom: DOM_FRC34_ENTRY,
                    inputs: vec![
                        DigestSrc::Reg(4),
                        DigestSrc::Reg(3),
                        DigestSrc::Val(1),
                        DigestSrc::Witness(7),
                    ],
                    out_reg: Some(5),
                    bind_pub: None,
                    bind_pub_if_active: None,
                },
                Fip114Op::Poseidon2Sponge {
                    dom: DOM_FRC34_NF,
                    inputs: vec![DigestSrc::Pub(0), DigestSrc::Reg(0), DigestSrc::Reg(5)],
                    out_reg: Some(7),
                    bind_pub: Some(3),
                    bind_pub_if_active: None,
                },
                Fip114Op::MerklePath {
                    leaf: DigestSrc::Reg(5),
                    path_idx: 1,
                    depth: KOALA_TREE_DEPTH as u8,
                    out_reg: None,
                    bind_pub: None,
                    bind_pub_if_active: Some(1),
                },
                // Output 0: out_cm0 == pub[4]
                Fip114Op::Poseidon2Sponge {
                    dom: DOM_FRC34_MAP,
                    inputs: vec![DigestSrc::Pub(0), DigestSrc::Witness(8), DigestSrc::Witness(9)],
                    out_reg: Some(4),
                    bind_pub: None,
                    bind_pub_if_active: None,
                },
                Fip114Op::Poseidon2Sponge {
                    dom: DOM_FRC34_ENTRY,
                    inputs: vec![
                        DigestSrc::Reg(4),
                        DigestSrc::Witness(10),
                        DigestSrc::Val(2),
                        DigestSrc::Witness(11),
                    ],
                    out_reg: None,
                    bind_pub: Some(4),
                    bind_pub_if_active: None,
                },
                // Output 1: out_cm1 == pub[5]
                Fip114Op::Poseidon2Sponge {
                    dom: DOM_FRC34_MAP,
                    inputs: vec![DigestSrc::Pub(0), DigestSrc::Witness(12), DigestSrc::Witness(13)],
                    out_reg: Some(4),
                    bind_pub: None,
                    bind_pub_if_active: None,
                },
                Fip114Op::Poseidon2Sponge {
                    dom: DOM_FRC34_ENTRY,
                    inputs: vec![
                        DigestSrc::Reg(4),
                        DigestSrc::Witness(14),
                        DigestSrc::Val(3),
                        DigestSrc::Witness(15),
                    ],
                    out_reg: None,
                    bind_pub: Some(5),
                    bind_pub_if_active: None,
                },
                // Bind aux_hash (pub[6]) explicitly on trace
                Fip114Op::Move {
                    src: DigestSrc::Pub(6),
                    out_reg: None,
                    bind_pub: None,
                    bind_pub_if_active: None,
                },
                // Enforce nf0 != nf1 AND exact 128-bit conservation V0 + V1 == V2 + V3
                Fip114Op::AssertNeq {
                    lhs: DigestSrc::Reg(6),
                    rhs: DigestSrc::Reg(7),
                },
                Fip114Op::U128LinearEq {
                    coeffs: [1, 1, -1, -1, 0, 0, 0, 0],
                    const_limb0: 0,
                },
            ],
        };

        let compiled = compile_l2_program(&prog).expect("compile FRC-34 transfer circuit");
        assert_eq!(compiled.proof_weight, 4);

        let contract_addr = bytes32_to_koala_hashed(&[0x34; 32]);
        let alice_sk = sample_digest(1);
        let alice_pk = p2_sponge(DOM_SPEND_PK, &[alice_sk]);
        let bob_sk = sample_digest(2);
        let bob_pk = p2_sponge(DOM_SPEND_PK, &[bob_sk]);

        let tweak0 = sample_digest(10);
        let map0 = [F::ZERO; 8];
        let slot0 = sample_digest(11);
        let blind0 = sample_digest(12);
        let stealth0 = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, tweak0]);
        let mtag0 = p2_sponge(DOM_FRC34_MAP, &[contract_addr, map0, slot0]);
        let cm0 = p2_sponge(
            DOM_FRC34_ENTRY,
            &[mtag0, stealth0, limbs5_pad8(u128_to_limbs5(1_000)), blind0],
        );
        let nf0 = p2_sponge(DOM_FRC34_NF, &[contract_addr, alice_sk, cm0]);

        let mut path0 = Vec::with_capacity(KOALA_TREE_DEPTH);
        let mut cur = cm0;
        for lv in 0..KOALA_TREE_DEPTH {
            let sib = sample_digest(200 + lv as u32);
            let dir = (lv & 1) == 1;
            cur = if !dir { p2_merkle(cur, sib) } else { p2_merkle(sib, cur) };
            path0.push((dir, sib));
        }
        let anchor_root = cur;

        // Inactive input 1 with fresh dummy blinding
        let tweak1 = sample_digest(20);
        let map1 = [F::ZERO; 8];
        let slot1 = [F::ZERO; 8];
        let blind1 = sample_digest(21);
        let stealth1 = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, tweak1]);
        let mtag1 = p2_sponge(DOM_FRC34_MAP, &[contract_addr, map1, slot1]);
        let cm1 = p2_sponge(
            DOM_FRC34_ENTRY,
            &[mtag1, stealth1, limbs5_pad8(u128_to_limbs5(0)), blind1],
        );
        let nf1 = p2_sponge(DOM_FRC34_NF, &[contract_addr, alice_sk, cm1]);
        let path1 = vec![(false, [F::ZERO; 8]); KOALA_TREE_DEPTH];

        // Outputs: 400 to Bob in map 0, 600 change to Alice in a private vault map!
        let out_map0 = [F::ZERO; 8];
        let out_slot0 = [F::ZERO; 8];
        let out_stealth0 = p2_sponge(DOM_FRC34_OWNER, &[bob_pk, sample_digest(30)]);
        let out_blind0 = sample_digest(31);
        let out_mtag0 = p2_sponge(DOM_FRC34_MAP, &[contract_addr, out_map0, out_slot0]);
        let out_cm0 = p2_sponge(
            DOM_FRC34_ENTRY,
            &[out_mtag0, out_stealth0, limbs5_pad8(u128_to_limbs5(400)), out_blind0],
        );

        let out_map1 = sample_digest(40); // private vault sub-map!
        let out_slot1 = sample_digest(41);
        let out_stealth1 = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, sample_digest(42)]);
        let out_blind1 = sample_digest(43);
        let out_mtag1 = p2_sponge(DOM_FRC34_MAP, &[contract_addr, out_map1, out_slot1]);
        let out_cm1 = p2_sponge(
            DOM_FRC34_ENTRY,
            &[out_mtag1, out_stealth1, limbs5_pad8(u128_to_limbs5(600)), out_blind1],
        );
        let aux_hash = sample_digest(99);

        let mut w = Fip114L2Witness::default();
        w.init_regs[0] = alice_sk;
        w.values[0] = 1_000;
        w.values[1] = 0;
        w.values[2] = 400;
        w.values[3] = 600;
        w.active_flag = false;
        w.digests = vec![
            tweak0, map0, slot0, blind0, tweak1, map1, slot1, blind1, out_map0, out_slot0,
            out_stealth0, out_blind0, out_map1, out_slot1, out_stealth1, out_blind1,
        ];
        w.merkle_paths = vec![path0, path1];

        let pubs = [contract_addr, anchor_root, nf0, nf1, out_cm0, out_cm1, aux_hash];
        let proof = compiled.prove(&w, &pubs, [0x77; 32]).expect("Alice transfer prove");
        let stmt = compiled.statement_envelope(&pubs).unwrap();
        assert_eq!(
            verify_fip114_l2_cold(&compiled.verifier_id, &proof, &stmt).unwrap(),
            4
        );

        // ADVERSARIAL TEST 1: Bob tries to spend Alice's note using Bob's spend_sk!
        let mut thief_w = w.clone();
        thief_w.init_regs[0] = bob_sk;
        assert!(compiled.prove(&thief_w, &pubs, [0x88; 32]).is_err());
        if let Ok(bad_pf) = compiled.prove_unchecked(&thief_w, &pubs, [0x88; 32]) {
            assert!(
                verify_fip114_l2_cold(&compiled.verifier_id, &bad_pf, &stmt).is_err(),
                "Bob's forged proof MUST be cryptographically rejected!"
            );
        } else {
            assert!(cfg!(debug_assertions));
        }

        // ADVERSARIAL TEST 2: Value inflation (+1 token out of thin air) MUST fail cryptographically!
        let mut infl_w = w.clone();
        infl_w.values[2] = 401;
        let infl_out_cm0 = p2_sponge(
            DOM_FRC34_ENTRY,
            &[out_mtag0, out_stealth0, limbs5_pad8(u128_to_limbs5(401)), out_blind0],
        );
        let infl_pubs = [
            contract_addr,
            anchor_root,
            nf0,
            nf1,
            infl_out_cm0,
            out_cm1,
            aux_hash,
        ];
        let infl_stmt = compiled.statement_envelope(&infl_pubs).unwrap();
        if let Ok(infl_pf) = compiled.prove_unchecked(&infl_w, &infl_pubs, [0x89; 32]) {
            assert!(
                verify_fip114_l2_cold(&compiled.verifier_id, &infl_pf, &infl_stmt).is_err(),
                "inflated value proof MUST fail cryptographically!"
            );
        } else {
            assert!(cfg!(debug_assertions));
        }

        // ADVERSARIAL TEST 3: Duplicate nullifier (nf0 == nf1) MUST fail cryptographically!
        let mut dup_w = w.clone();
        dup_w.active_flag = true;
        dup_w.values[1] = 1_000;
        dup_w.values[2] = 1_400;
        dup_w.digests[4] = tweak0;
        dup_w.digests[5] = map0;
        dup_w.digests[6] = slot0;
        dup_w.digests[7] = blind0;
        dup_w.merkle_paths[1] = w.merkle_paths[0].clone();
        let dup_out_cm0 = p2_sponge(
            DOM_FRC34_ENTRY,
            &[out_mtag0, out_stealth0, limbs5_pad8(u128_to_limbs5(1_400)), out_blind0],
        );
        let dup_pubs = [
            contract_addr,
            anchor_root,
            nf0,
            nf0,
            dup_out_cm0,
            out_cm1,
            aux_hash,
        ];
        let dup_stmt = compiled.statement_envelope(&dup_pubs).unwrap();
        if let Ok(dup_pf) = compiled.prove_unchecked(&dup_w, &dup_pubs, [0x8A; 32]) {
            assert!(
                verify_fip114_l2_cold(&compiled.verifier_id, &dup_pf, &dup_stmt).is_err(),
                "duplicate nullifier proof MUST fail AssertNeq!"
            );
        } else {
            assert!(cfg!(debug_assertions));
        }
    }

    #[test]
    fn fip114_l2_validate_rejects_duplicate_witness_and_merkle_path_reuse() {
        // `[AUDIT-ZK-H01]`: referencing DigestSrc::Witness(0) twice MUST be rejected!
        let dup_wit = Fip114Program {
            name: "dup_wit".into(),
            log_rows: 8,
            num_public_blocks: 1,
            num_witness_digests: 1,
            num_merkle_paths: 0,
            ops: vec![Fip114Op::Poseidon2Sponge {
                dom: DOM_SPEND_PK,
                inputs: vec![DigestSrc::Witness(0), DigestSrc::Witness(0)],
                out_reg: None,
                bind_pub: Some(0),
                bind_pub_if_active: None,
            }],
        };
        assert!(
            dup_wit.validate().is_err(),
            "duplicate DigestSrc::Witness(0) MUST be rejected"
        );

        // `[AUDIT-ZK-H02]`: referencing MerklePath path_idx 0 twice MUST be rejected!
        let dup_mp = Fip114Program {
            name: "dup_mp".into(),
            log_rows: 8,
            num_public_blocks: 2,
            num_witness_digests: 2,
            num_merkle_paths: 1,
            ops: vec![
                Fip114Op::MerklePath {
                    leaf: DigestSrc::Witness(0),
                    path_idx: 0,
                    depth: 2,
                    out_reg: None,
                    bind_pub: Some(0),
                    bind_pub_if_active: None,
                },
                Fip114Op::MerklePath {
                    leaf: DigestSrc::Witness(1),
                    path_idx: 0,
                    depth: 2,
                    out_reg: None,
                    bind_pub: Some(1),
                    bind_pub_if_active: None,
                },
            ],
        };
        assert!(
            dup_mp.validate().is_err(),
            "duplicate MerklePath path_idx 0 MUST be rejected"
        );

        // `[ZK-009]`: AssertNeq comparing Val against Const(>= 2^26) MUST be rejected!
        let zk009_tautology = Fip114Program {
            name: "zk009_val_neq_const".into(),
            log_rows: 8,
            num_public_blocks: 1,
            num_witness_digests: 0,
            num_merkle_paths: 0,
            ops: vec![Fip114Op::AssertNeq {
                lhs: DigestSrc::Val(0),
                rhs: DigestSrc::Const(100_000_000),
            }],
        };
        assert!(
            zk009_tautology
                .validate()
                .unwrap_err()
                .contains("ZK-009"),
            "ZK-009: Val != Const(100_000_000) tautology must be rejected by Fip114Program::validate"
        );
        // Literals < 2^26 remain valid!
        let zk009_small = Fip114Program {
            name: "zk009_val_neq_small".into(),
            log_rows: 8,
            num_public_blocks: 1,
            num_witness_digests: 0,
            num_merkle_paths: 0,
            ops: vec![Fip114Op::AssertNeq {
                lhs: DigestSrc::Val(0),
                rhs: DigestSrc::Const((1u32 << 26) - 1),
            }],
        };
        assert!(zk009_small.validate().is_ok());

        // `[ZK-005]`: Indirect Move(Const(>= 2^26), r) -> AssertNeq(Val, Reg(r)) MUST be rejected!
        let zk005_indirect = Fip114Program {
            name: "zk005_indirect_const_reg".into(),
            log_rows: 8,
            num_public_blocks: 1,
            num_witness_digests: 0,
            num_merkle_paths: 0,
            ops: vec![
                Fip114Op::Move {
                    src: DigestSrc::Const(1u32 << 26),
                    out_reg: Some(0),
                    bind_pub: None,
                    bind_pub_if_active: None,
                },
                Fip114Op::AssertNeq {
                    lhs: DigestSrc::Val(0),
                    rhs: DigestSrc::Reg(0),
                },
            ],
        };
        assert!(
            zk005_indirect.validate().unwrap_err().contains("ZK-005"),
            "ZK-005: indirect Move(Const >= 2^26) -> AssertNeq(Val, Reg) must be rejected"
        );

        // `[ZK-002]`: 1-hop `Move(Val(0) -> Reg(0)); AssertNeq(Reg(0), Const(1 << 27))` MUST be rejected!
        let zk002_move_val_reg = Fip114Program {
            name: "zk002_move_val_reg_big_const".into(),
            log_rows: 8,
            num_public_blocks: 1,
            num_witness_digests: 0,
            num_merkle_paths: 0,
            ops: vec![
                Fip114Op::Move {
                    src: DigestSrc::Val(0),
                    out_reg: Some(0),
                    bind_pub: None,
                    bind_pub_if_active: None,
                },
                Fip114Op::AssertNeq {
                    lhs: DigestSrc::Reg(0),
                    rhs: DigestSrc::Const(1u32 << 27),
                },
            ],
        };
        let err_reg = zk002_move_val_reg.validate().unwrap_err();
        assert!(
            err_reg.contains("ZK-009") || err_reg.contains("ZK-005"),
            "ZK-002: Move(Val(0) -> Reg(0)); AssertNeq(Reg(0), Const(1 << 27)) must fail, got: {err_reg}"
        );

        // `[ZK-002]`: Multi-hop `Move(Val(0) -> Reg(0)); Move(Const(1 << 27) -> Reg(1)); AssertNeq(Reg(0), Reg(1))`
        let zk002_two_regs = Fip114Program {
            name: "zk002_two_regs_tautology".into(),
            log_rows: 8,
            num_public_blocks: 1,
            num_witness_digests: 0,
            num_merkle_paths: 0,
            ops: vec![
                Fip114Op::Move {
                    src: DigestSrc::Val(0),
                    out_reg: Some(0),
                    bind_pub: None,
                    bind_pub_if_active: None,
                },
                Fip114Op::Move {
                    src: DigestSrc::Const(1u32 << 27),
                    out_reg: Some(1),
                    bind_pub: None,
                    bind_pub_if_active: None,
                },
                Fip114Op::AssertNeq {
                    lhs: DigestSrc::Reg(0),
                    rhs: DigestSrc::Reg(1),
                },
            ],
        };
        assert!(
            zk002_two_regs.validate().is_err(),
            "ZK-002: two-register Val vs BigConst tautology must be rejected"
        );

        // `[ZK-002]`: Constant-vs-constant via `Move` MUST be rejected!
        let zk002_const_const = Fip114Program {
            name: "zk002_const_const".into(),
            log_rows: 8,
            num_public_blocks: 1,
            num_witness_digests: 0,
            num_merkle_paths: 0,
            ops: vec![
                Fip114Op::Move {
                    src: DigestSrc::Const(5),
                    out_reg: Some(0),
                    bind_pub: None,
                    bind_pub_if_active: None,
                },
                Fip114Op::AssertNeq {
                    lhs: DigestSrc::Reg(0),
                    rhs: DigestSrc::Const(7),
                },
            ],
        };
        assert!(
            zk002_const_const.validate().unwrap_err().contains("ZK-002"),
            "ZK-002: constant-vs-constant AssertNeq via Move must be rejected"
        );
    }

    #[test]
    fn zk010_ftl2st02_binds_chain_id_and_contract_address_without_manual_this_address() {
        // Minimal circuit with ZERO explicit `this.address` or `chain_id` constraints:
        // FTL2ST02 + FTL2PF02 MUST still reject cross-instance and cross-chain replay!
        let prog = Fip114Program {
            name: "minimal_no_addr".into(),
            log_rows: 8,
            num_public_blocks: 1,
            num_witness_digests: 0,
            num_merkle_paths: 0,
            ops: vec![Fip114Op::Poseidon2Sponge {
                dom: DOM_SPEND_PK,
                inputs: vec![DigestSrc::Reg(0)],
                out_reg: None,
                bind_pub: Some(0),
                bind_pub_if_active: None,
            }],
        };
        let sk = sample_digest(77);
        let pk = p2_sponge(DOM_SPEND_PK, &[sk]);
        let mut w = Fip114L2Witness::default();
        w.init_regs[0] = sk;

        let contract_a = [0xAAu8; 32];
        let contract_b = [0xBBu8; 32];
        let (proof, stmt_a, _desc, vid) =
            prove_fip114_l2_v2(&prog, &w, &[pk], 4314, &contract_a, [0x42u8; 32]).unwrap();
        assert_eq!(peek_l2_proof_weight(&stmt_a), Some(1));
        assert_eq!(
            verify_fip114_l2_cold_v2(&vid, &proof, &stmt_a, 4314, &contract_a).unwrap(),
            1
        );

        // 1. Replaying proof on Instance B with original stmt_a fails contract_address check.
        assert!(verify_fip114_l2_cold_v2(&vid, &proof, &stmt_a, 4314, &contract_b).is_err());

        // 2. Re-wrapping proof in a forged FTL2ST02 envelope claiming contract_b STILL fails
        //    cryptographically because domain_context is in the Fiat-Shamir public values!
        let compiled = compile_l2_program(&prog).unwrap();
        let forged_stmt_b = compiled
            .statement_envelope_v2(4314, &contract_b, &[pk])
            .unwrap();
        assert!(verify_fip114_l2_cold_v2(&vid, &proof, &forged_stmt_b, 4314, &contract_b).is_err());

        // 3. Cross-chain replay (4314 -> 4134) with forged envelope ALSO fails cryptographically!
        let forged_stmt_mainnet = compiled
            .statement_envelope_v2(4134, &contract_a, &[pk])
            .unwrap();
        assert!(
            verify_fip114_l2_cold_v2(&vid, &proof, &forged_stmt_mainnet, 4134, &contract_a)
                .is_err()
        );
    }

    #[test]
    fn g2_1_l2_v16_vs_v17_protocol_isolation() {
        let prog = Fip114Program {
            name: "g2_1_l2_isolation".into(),
            log_rows: 8,
            num_public_blocks: 1,
            num_witness_digests: 0,
            num_merkle_paths: 0,
            ops: vec![Fip114Op::Poseidon2Sponge {
                dom: DOM_SPEND_PK,
                inputs: vec![DigestSrc::Reg(0)],
                out_reg: None,
                bind_pub: Some(0),
                bind_pub_if_active: None,
            }],
        };
        let sk = sample_digest(91);
        let pk = p2_sponge(DOM_SPEND_PK, &[sk]);
        let mut w = Fip114L2Witness::default();
        w.init_regs[0] = sk;

        let (pf16, st16, _, vid16) =
            prove_fip114_l2_v2_for_protocol(&prog, &w, &[pk], 4314, &[0xCC; 32], [0x51; 32], 16)
                .unwrap();
        assert_eq!(
            verify_fip114_l2_cold_v2_for_protocol(&vid16, &pf16, &st16, 4314, &[0xCC; 32], 16)
                .unwrap(),
            1
        );
        assert!(
            verify_fip114_l2_cold_v2_for_protocol(&vid16, &pf16, &st16, 4314, &[0xCC; 32], 17)
                .is_err(),
            "V16 q=52 L2 proof MUST be rejected under protocol=17 (q=54)"
        );

        let (pf17, st17, _, vid17) =
            prove_fip114_l2_v2_for_protocol(&prog, &w, &[pk], 4314, &[0xCC; 32], [0x52; 32], 17)
                .unwrap();
        assert_eq!(
            verify_fip114_l2_cold_v2_for_protocol(&vid17, &pf17, &st17, 4314, &[0xCC; 32], 17)
                .unwrap(),
            1
        );
        assert!(
            verify_fip114_l2_cold_v2_for_protocol(&vid17, &pf17, &st17, 4314, &[0xCC; 32], 16)
                .is_err(),
            "V17 q=54 L2 proof MUST be rejected under protocol=16 (q=52)"
        );
    }
}
