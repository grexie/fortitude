//! Clean JSON-over-linear-memory WebAssembly ABI (`wasm32-unknown-unknown`) so `libfortitude`
//! and `honeypot.grexie.com` execute the exact same Rust `fort-zk` v0.5.0 KoalaBear + Poseidon2
//! Plonky3 STARK prover and algebraic hash functions client-side with zero JS drift.

use crate::koala::{
    bytes32_to_koala_hashed, bytes32_to_koala_strict, compile_l2_program,
    hash_bytes_to_koala_bytes32, koala_asset_id_to_digest,
    koala_compute_value_commitment_for_asset_bytes, koala_derive_caller_tag_bytes,
    koala_derive_spend_pk_bytes, koala_derive_stealth_tweak, koala_digest_to_bytes32,
    koala_empty_subtree_hashes, koala_merkle_hash_bytes32_strict, koala_tag_salt_to_digest,
    koala_target_contract_to_digest, limbs5_pad8, p2_sponge, p2_sponge_v2,
    prove_koala_shielded_leaf, try_koala_compute_note_commitment_bytes,
    try_koala_compute_nullifier_bytes, try_koala_derive_stealth_pk_hash_bytes, u128_to_limbs5,
    verify_fip114_l2_cold, verify_fip114_l2_cold_v2, verify_koala_shielded_leaf, Fip114L2Witness,
    Fip114Program, KoalaDigest, KoalaOutputNote, KoalaPublic, KoalaSpendInput, KoalaWitness,
    KOALABEAR_MODULUS, KOALA_TREE_DEPTH, L2_DESCRIPTOR_BYTES, MAX_L2_PROOF_BYTES,
    MAX_L2_PUBLIC_BLOCKS, MAX_L2_REGS, MAX_L2_SPONGE_INPUTS, MAX_L2_VALS,
};
use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::KoalaBear;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[derive(Debug, Serialize, Deserialize)]
pub struct WasmSpendInput {
    pub active: bool,
    pub spend_key_hex: String,
    pub shared_secret_hex: String,
    pub value: String, // decimal u128 string
    pub blinding_hex: String,
    /// Depth-20 Merkle path: `[[sibling_is_right, sibling_hex], ...]`
    pub siblings: Vec<(bool, String)>,
}

impl Drop for WasmSpendInput {
    fn drop(&mut self) {
        self.active.zeroize();
        self.spend_key_hex.zeroize();
        self.shared_secret_hex.zeroize();
        self.value.zeroize();
        self.blinding_hex.zeroize();
        for (dir, sib) in &mut self.siblings {
            dir.zeroize();
            sib.zeroize();
        }
    }
}
impl ZeroizeOnDrop for WasmSpendInput {}

#[derive(Debug, Serialize, Deserialize)]
pub struct WasmOutputNote {
    pub value: String,
    pub stealth_pk_hash_hex: String,
    pub blinding_hex: String,
}

impl Drop for WasmOutputNote {
    fn drop(&mut self) {
        self.value.zeroize();
        self.stealth_pk_hash_hex.zeroize();
        self.blinding_hex.zeroize();
    }
}
impl ZeroizeOnDrop for WasmOutputNote {}

#[derive(Debug, Serialize, Deserialize)]
pub struct WasmProveRequest {
    pub inputs: [WasmSpendInput; 2],
    pub outputs: [WasmOutputNote; 2],
    pub anchor_root_hex: String,
    pub nullifiers_hex: [String; 2],
    pub output_commitments_hex: [String; 2],
    pub attached_value: String,
    pub attached_value_blinding_hex: String,
    pub attached_value_commitment_hex: String,
    pub fee: String,
    pub asset_id_hex: String,
    pub target_contract_hex: String,
    pub tag_salt_hex: Option<String>,
    pub caller_tag_hex: String,
    pub disclosed_value: Option<String>,
    #[serde(default)]
    pub has_mode_b_deposit: bool,
    pub pub_inputs_digest_hex: String,
    pub zk_blinding_seed_hex: String,
}

impl Drop for WasmProveRequest {
    fn drop(&mut self) {
        self.anchor_root_hex.zeroize();
        for nf in &mut self.nullifiers_hex {
            nf.zeroize();
        }
        for cm in &mut self.output_commitments_hex {
            cm.zeroize();
        }
        self.attached_value.zeroize();
        self.attached_value_blinding_hex.zeroize();
        self.attached_value_commitment_hex.zeroize();
        self.fee.zeroize();
        self.asset_id_hex.zeroize();
        self.target_contract_hex.zeroize();
        if let Some(s) = &mut self.tag_salt_hex {
            s.zeroize();
        }
        self.caller_tag_hex.zeroize();
        if let Some(s) = &mut self.disclosed_value {
            s.zeroize();
        }
        self.has_mode_b_deposit.zeroize();
        self.pub_inputs_digest_hex.zeroize();
        self.zk_blinding_seed_hex.zeroize();
    }
}
impl ZeroizeOnDrop for WasmProveRequest {}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op")]
pub enum WasmHashOp {
    DeriveSpendPk {
        spend_key_hex: String,
    },
    DeriveStealthPkHash {
        spend_pk_hex: String,
        shared_secret_hex: String,
        blinding_hex: String,
    },
    NoteCommitment {
        value: String,
        stealth_pk_hash_hex: String,
        asset_id_hex: String,
        blinding_hex: String,
    },
    Nullifier {
        spend_key_hex: String,
        commitment_hex: String,
    },
    ValueCommitment {
        value: String,
        blinding_hex: String,
        #[serde(default)]
        asset_id_hex: Option<String>,
    },
    CallerTag {
        spend_key_hex: String,
        target_contract_hex: String,
        ephemeral_salt_hex: Option<String>,
    },
    /// FIP-114 Level 1/2: KoalaBear width-16 Poseidon2 algebraic sponge hash over arbitrary bytes (<= 64 KiB).
    Poseidon2HashBytes {
        data_hex: String,
    },
    /// FIP-114 Level 1/2: Strict 2-to-1 KoalaBear Poseidon2-16 Merkle compression.
    Poseidon2Compress {
        left_hex: String,
        right_hex: String,
    },
    /// FIP-114 Level 2: Domain-separated Poseidon2-16 algebraic sponge over 1..=8 canonical KoalaBear digests.
    Poseidon2Sponge {
        domain: u32,
        inputs_hex: Vec<String>,
    },
    /// `ZK-007`: Length-framed v2 domain-separated Poseidon2-16 sponge over 0..=8 canonical KoalaBear digests.
    Poseidon2SpongeV2 {
        domain: u32,
        inputs_hex: Vec<String>,
    },
    /// FIP-114 Level 2: Canonical 5-limb (26-bit each) + 3-zero-padded 32B encoding of a u128 integer.
    U128ToLimbs5Pad8 {
        value: String,
    },
    /// FIP-114 Level 2: Canonical depth-0..=20 KoalaBear empty Merkle subtree hashes (21 x 32B concatenated).
    EmptySubtreeHashes,
}

impl Drop for WasmHashOp {
    fn drop(&mut self) {
        match self {
            WasmHashOp::DeriveSpendPk { spend_key_hex } => spend_key_hex.zeroize(),
            WasmHashOp::DeriveStealthPkHash {
                spend_pk_hex,
                shared_secret_hex,
                blinding_hex,
            } => {
                spend_pk_hex.zeroize();
                shared_secret_hex.zeroize();
                blinding_hex.zeroize();
            }
            WasmHashOp::NoteCommitment {
                value,
                stealth_pk_hash_hex,
                asset_id_hex,
                blinding_hex,
            } => {
                value.zeroize();
                stealth_pk_hash_hex.zeroize();
                asset_id_hex.zeroize();
                blinding_hex.zeroize();
            }
            WasmHashOp::Nullifier {
                spend_key_hex,
                commitment_hex,
            } => {
                spend_key_hex.zeroize();
                commitment_hex.zeroize();
            }
            WasmHashOp::ValueCommitment {
                value,
                blinding_hex,
                asset_id_hex,
            } => {
                value.zeroize();
                blinding_hex.zeroize();
                if let Some(a) = asset_id_hex {
                    a.zeroize();
                }
            }
            WasmHashOp::CallerTag {
                spend_key_hex,
                target_contract_hex,
                ephemeral_salt_hex,
            } => {
                spend_key_hex.zeroize();
                target_contract_hex.zeroize();
                if let Some(s) = ephemeral_salt_hex {
                    s.zeroize();
                }
            }
            WasmHashOp::Poseidon2HashBytes { data_hex } => data_hex.zeroize(),
            WasmHashOp::Poseidon2Compress {
                left_hex,
                right_hex,
            } => {
                left_hex.zeroize();
                right_hex.zeroize();
            }
            WasmHashOp::Poseidon2Sponge { inputs_hex, .. }
            | WasmHashOp::Poseidon2SpongeV2 { inputs_hex, .. } => {
                for s in inputs_hex {
                    s.zeroize();
                }
            }
            WasmHashOp::U128ToLimbs5Pad8 { value } => value.zeroize(),
            WasmHashOp::EmptySubtreeHashes => {}
        }
    }
}
impl ZeroizeOnDrop for WasmHashOp {}

fn decode_hex32(h: &str) -> Result<[u8; 32], String> {
    let s = h.trim();
    let s = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    if s.len() != 64 {
        return Err("expected exactly 32 bytes (64 hex chars)".to_string());
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(s, &mut out).map_err(|e| format!("hex: {e}"))?;
    Ok(out)
}

fn parse_u128(s: &str) -> Result<u128, String> {
    s.trim()
        .parse::<u128>()
        .map_err(|e| format!("invalid u128 '{s}': {e}"))
}

fn strict_koala(h: &str) -> Result<KoalaDigest, String> {
    let b = decode_hex32(h)?;
    bytes32_to_koala_strict(&b)
}

/// Executes a JSON hash operation request (usable from both native Rust tests and Browser Wasm).
pub fn exec_hash_op_json(req_json: &str) -> String {
    let res: Result<String, String> = (|| {
        let op: WasmHashOp = serde_json::from_str(req_json).map_err(|e| e.to_string())?;
        let out: Vec<u8> = match op {
            WasmHashOp::DeriveSpendPk { ref spend_key_hex } => {
                let sk = Zeroizing::new(decode_hex32(spend_key_hex)?);
                koala_derive_spend_pk_bytes(&sk).to_vec()
            }
            WasmHashOp::DeriveStealthPkHash {
                ref spend_pk_hex,
                ref shared_secret_hex,
                ref blinding_hex,
            } => {
                let ss = Zeroizing::new(decode_hex32(shared_secret_hex)?);
                let bl = Zeroizing::new(decode_hex32(blinding_hex)?);
                try_koala_derive_stealth_pk_hash_bytes(&decode_hex32(spend_pk_hex)?, &ss, &bl)?
                    .to_vec()
            }
            WasmHashOp::NoteCommitment {
                ref value,
                ref stealth_pk_hash_hex,
                ref asset_id_hex,
                ref blinding_hex,
            } => {
                let bl = Zeroizing::new(decode_hex32(blinding_hex)?);
                try_koala_compute_note_commitment_bytes(
                    parse_u128(value)?,
                    &decode_hex32(stealth_pk_hash_hex)?,
                    &decode_hex32(asset_id_hex)?,
                    &bl,
                )?
                .to_vec()
            }
            WasmHashOp::Nullifier {
                ref spend_key_hex,
                ref commitment_hex,
            } => {
                let sk = Zeroizing::new(decode_hex32(spend_key_hex)?);
                try_koala_compute_nullifier_bytes(&sk, &decode_hex32(commitment_hex)?)?.to_vec()
            }
            WasmHashOp::ValueCommitment {
                ref value,
                ref blinding_hex,
                ref asset_id_hex,
            } => {
                let asset_id = match asset_id_hex {
                    Some(h) if !h.trim().is_empty() => decode_hex32(h)?,
                    _ => [0u8; 32],
                };
                let bl = Zeroizing::new(decode_hex32(blinding_hex)?);
                koala_compute_value_commitment_for_asset_bytes(&asset_id, parse_u128(value)?, &bl)
                    .to_vec()
            }
            WasmHashOp::CallerTag {
                ref spend_key_hex,
                ref target_contract_hex,
                ref ephemeral_salt_hex,
            } => {
                let sk = Zeroizing::new(decode_hex32(spend_key_hex)?);
                let salt_b = match ephemeral_salt_hex {
                    Some(h) if !h.trim().is_empty() => Some(Zeroizing::new(decode_hex32(h)?)),
                    _ => None,
                };
                koala_derive_caller_tag_bytes(
                    &sk,
                    &decode_hex32(target_contract_hex)?,
                    salt_b.as_deref(),
                )
                .to_vec()
            }
            WasmHashOp::Poseidon2HashBytes { ref data_hex } => {
                let s = data_hex.trim();
                let s = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
                if s.len() > 65_536 * 2 {
                    return Err("Poseidon2HashBytes input exceeds 65536 bytes".into());
                }
                let raw = Zeroizing::new(hex::decode(s).map_err(|e| format!("data_hex: {e}"))?);
                hash_bytes_to_koala_bytes32(&raw).to_vec()
            }
            WasmHashOp::Poseidon2Compress {
                ref left_hex,
                ref right_hex,
            } => {
                koala_merkle_hash_bytes32_strict(
                    &decode_hex32(left_hex)?,
                    &decode_hex32(right_hex)?,
                )?
                .to_vec()
            }
            WasmHashOp::Poseidon2Sponge {
                domain,
                ref inputs_hex,
            } => {
                if domain >= KOALABEAR_MODULUS {
                    return Err(format!(
                        "Poseidon2Sponge domain {domain} >= KOALABEAR_MODULUS"
                    ));
                }
                // `[AUDIT-ZK-M01]`: reject empty input to eliminate empty-vs-zero-block collision.
                if inputs_hex.is_empty() || inputs_hex.len() > MAX_L2_SPONGE_INPUTS {
                    return Err(format!(
                        "Poseidon2Sponge input count {} out of bounds 1..={MAX_L2_SPONGE_INPUTS}",
                        inputs_hex.len()
                    ));
                }
                let mut blocks = Vec::with_capacity(inputs_hex.len());
                for h in inputs_hex {
                    blocks.push(strict_koala(h)?);
                }
                koala_digest_to_bytes32(&p2_sponge(domain, &blocks)).to_vec()
            }
            WasmHashOp::Poseidon2SpongeV2 {
                domain,
                ref inputs_hex,
            } => {
                if domain >= KOALABEAR_MODULUS {
                    return Err(format!(
                        "Poseidon2SpongeV2 domain {domain} >= KOALABEAR_MODULUS"
                    ));
                }
                if inputs_hex.len() > MAX_L2_SPONGE_INPUTS {
                    return Err(format!(
                        "Poseidon2SpongeV2 input count {} exceeds {MAX_L2_SPONGE_INPUTS}",
                        inputs_hex.len()
                    ));
                }
                let mut blocks = Vec::with_capacity(inputs_hex.len());
                for h in inputs_hex {
                    blocks.push(strict_koala(h)?);
                }
                koala_digest_to_bytes32(&p2_sponge_v2(domain, &blocks)).to_vec()
            }
            WasmHashOp::U128ToLimbs5Pad8 { ref value } => {
                let v = parse_u128(value)?;
                koala_digest_to_bytes32(&limbs5_pad8(u128_to_limbs5(v))).to_vec()
            }
            WasmHashOp::EmptySubtreeHashes => {
                let zeros = koala_empty_subtree_hashes();
                let mut out = Vec::with_capacity(zeros.len() * 32);
                for z in &zeros {
                    out.extend_from_slice(&koala_digest_to_bytes32(z));
                }
                out
            }
        };
        Ok(hex::encode(out))
    })();
    match res {
        Ok(hex_out) => serde_json::json!({ "ok": true, "hex": hex_out }).to_string(),
        Err(e) => serde_json::json!({ "ok": false, "error": e }).to_string(),
    }
}

/// Executes a JSON STARK prove request, returning `{"ok":true,"proof_hex":"..."}`.
pub fn exec_prove_json(req_json: &str) -> String {
    let res: Result<String, String> = (|| {
        let req: WasmProveRequest = serde_json::from_str(req_json).map_err(|e| e.to_string())?;
        let sk_raw = Zeroizing::new(decode_hex32(&req.inputs[0].spend_key_hex)?);
        if req.inputs[1].active || !req.inputs[1].spend_key_hex.trim().is_empty() {
            let sk1_raw = Zeroizing::new(decode_hex32(&req.inputs[1].spend_key_hex)?);
            if *sk1_raw != *sk_raw {
                return Err("inputs[1].spend_key_hex must match inputs[0].spend_key_hex".into());
            }
        }
        let parse_inp = |w: &WasmSpendInput| -> Result<KoalaSpendInput, String> {
            if w.siblings.len() != KOALA_TREE_DEPTH {
                return Err(format!(
                    "expected {} Merkle siblings, got {}",
                    KOALA_TREE_DEPTH,
                    w.siblings.len()
                ));
            }
            let ss_raw = Zeroizing::new(decode_hex32(&w.shared_secret_hex)?);
            let blind_raw = Zeroizing::new(decode_hex32(&w.blinding_hex)?);
            let mut merkle_siblings = [(false, [KoalaBear::ZERO; 8]); KOALA_TREE_DEPTH];
            for (i, (sibling_is_right, h)) in w.siblings.iter().enumerate() {
                merkle_siblings[i] = (!*sibling_is_right, strict_koala(h)?);
            }
            Ok(KoalaSpendInput {
                active: w.active,
                value: parse_u128(&w.value)?,
                tweak: koala_derive_stealth_tweak(&ss_raw, &blind_raw),
                blinding: bytes32_to_koala_hashed(&blind_raw),
                merkle_siblings,
            })
        };
        let parse_out = |w: &WasmOutputNote| -> Result<KoalaOutputNote, String> {
            let blind_raw = Zeroizing::new(decode_hex32(&w.blinding_hex)?);
            Ok(KoalaOutputNote {
                owner_pk: strict_koala(&w.stealth_pk_hash_hex)?,
                value: parse_u128(&w.value)?,
                blinding: bytes32_to_koala_hashed(&blind_raw),
            })
        };

        let att_val = parse_u128(&req.attached_value)?;
        let att_blind_raw = Zeroizing::new(decode_hex32(&req.attached_value_blinding_hex)?);
        let fee = parse_u128(&req.fee)?;
        let salt_raw = match &req.tag_salt_hex {
            Some(h) if !h.trim().is_empty() => Some(Zeroizing::new(decode_hex32(h)?)),
            _ => None,
        };
        let witness = KoalaWitness {
            spend_key: bytes32_to_koala_hashed(&sk_raw),
            inputs: [parse_inp(&req.inputs[0])?, parse_inp(&req.inputs[1])?],
            outputs: [parse_out(&req.outputs[0])?, parse_out(&req.outputs[1])?],
            fee,
            attached_value: att_val,
            attached_blinding: bytes32_to_koala_hashed(&att_blind_raw),
            tag_salt: koala_tag_salt_to_digest(salt_raw.as_deref()),
        };

        let disc_opt = match &req.disclosed_value {
            Some(s) if !s.trim().is_empty() => Some(parse_u128(s)?),
            _ => None,
        };
        let pub_inputs = KoalaPublic {
            anchor_root: strict_koala(&req.anchor_root_hex)?,
            nf0: strict_koala(&req.nullifiers_hex[0])?,
            nf1: strict_koala(&req.nullifiers_hex[1])?,
            out_cm0: strict_koala(&req.output_commitments_hex[0])?,
            out_cm1: strict_koala(&req.output_commitments_hex[1])?,
            val_cm: strict_koala(&req.attached_value_commitment_hex)?,
            caller_tag: strict_koala(&req.caller_tag_hex)?,
            asset_id: koala_asset_id_to_digest(&decode_hex32(&req.asset_id_hex)?),
            target_contract: koala_target_contract_to_digest(&decode_hex32(&req.target_contract_hex)?),
            fee_limbs: u128_to_limbs5(fee),
            has_disclosed_value: if disc_opt.is_some() {
                KoalaBear::ONE
            } else {
                KoalaBear::ZERO
            },
            disclosed_limbs: u128_to_limbs5(disc_opt.unwrap_or(0)),
            pub_inputs_digest: bytes32_to_koala_hashed(&decode_hex32(&req.pub_inputs_digest_hex)?),
            has_mode_b_deposit: if req.has_mode_b_deposit || (disc_opt.is_none() && att_val > 0) {
                KoalaBear::ONE
            } else {
                KoalaBear::ZERO
            },
        };

        let zk_seed = Zeroizing::new(decode_hex32(&req.zk_blinding_seed_hex)?);
        if *zk_seed == [0u8; 32] {
            return Err("zk_blinding_seed_hex must be non-zero random entropy".into());
        }
        let proof_bytes = prove_koala_shielded_leaf(&witness, &pub_inputs, *zk_seed)?;
        verify_koala_shielded_leaf(&proof_bytes, &pub_inputs)?;
        Ok(hex::encode(proof_bytes))
    })();
    match res {
        Ok(proof_hex) => serde_json::json!({ "ok": true, "proof_hex": proof_hex }).to_string(),
        Err(e) => serde_json::json!({ "ok": false, "error": e }).to_string(),
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct WasmL2ProveRequest {
    pub program: Fip114Program,
    /// Optional initial register digests (up to 8 × 32B hex).
    #[serde(default)]
    pub init_regs_hex: Vec<String>,
    /// Witness digests (32B hex, canonical KoalaBear digests).
    #[serde(default)]
    pub digests_hex: Vec<String>,
    /// Range-checked uint128 witness values (up to 8 decimal strings).
    #[serde(default)]
    pub values: Vec<String>,
    #[serde(default)]
    pub active_flag: bool,
    /// Merkle paths: `[[(sibling_is_left, sibling_hex), ...], ...]`.
    #[serde(default)]
    pub merkle_paths: Vec<Vec<(bool, String)>>,
    /// Public blocks (32B canonical KoalaBear hex).
    pub public_blocks_hex: Vec<String>,
    pub zk_blinding_seed_hex: String,
    /// Optional `ZK-010` domain-bound `FTL2ST02`/`FTL2PF02` chain ID (must be paired with `contract_address_hex`).
    #[serde(default)]
    pub chain_id: Option<u64>,
    /// Optional `ZK-010` domain-bound `FTL2ST02`/`FTL2PF02` 32B contract address hex.
    #[serde(default)]
    pub contract_address_hex: Option<String>,
}

impl Drop for WasmL2ProveRequest {
    fn drop(&mut self) {
        for r in &mut self.init_regs_hex {
            r.zeroize();
        }
        for d in &mut self.digests_hex {
            d.zeroize();
        }
        for v in &mut self.values {
            v.zeroize();
        }
        self.active_flag.zeroize();
        for p in &mut self.merkle_paths {
            for (dir, sib) in p {
                dir.zeroize();
                sib.zeroize();
            }
        }
        for b in &mut self.public_blocks_hex {
            b.zeroize();
        }
        self.zk_blinding_seed_hex.zeroize();
        if let Some(c) = &mut self.contract_address_hex {
            c.zeroize();
        }
    }
}
impl ZeroizeOnDrop for WasmL2ProveRequest {}

#[derive(Debug, Serialize, Deserialize)]
pub struct WasmL2VerifyRequest {
    pub verifier_id_hex: String,
    pub proof_hex: String,
    pub statement_envelope_hex: String,
    /// Optional `ZK-010` expected `chain_id` for `FTL2ST02`/`FTL2PF02` domain-bound verification.
    #[serde(default)]
    pub chain_id: Option<u64>,
    /// Optional `ZK-010` expected 32B contract address hex for `FTL2ST02`/`FTL2PF02` verification.
    #[serde(default)]
    pub contract_address_hex: Option<String>,
}

impl Drop for WasmL2VerifyRequest {
    fn drop(&mut self) {
        self.verifier_id_hex.zeroize();
        self.proof_hex.zeroize();
        self.statement_envelope_hex.zeroize();
        if let Some(c) = &mut self.contract_address_hex {
            c.zeroize();
        }
    }
}
impl ZeroizeOnDrop for WasmL2VerifyRequest {}

/// Executes a `FIP-114` Level 2 programmable circuit STARK prove request (native & Browser Wasm).
pub fn exec_l2_prove_json(req_json: &str) -> String {
    let res: Result<serde_json::Value, String> = (|| {
        let req: WasmL2ProveRequest = serde_json::from_str(req_json).map_err(|e| e.to_string())?;
        // Validate program bounds BEFORE allocating witness vectors (`[AUDIT-ZK-M02]`).
        req.program.validate()?;
        if req.init_regs_hex.len() > MAX_L2_REGS {
            return Err(format!("init_regs_hex len exceeds {MAX_L2_REGS}"));
        }
        if req.values.len() > MAX_L2_VALS {
            return Err(format!("values len exceeds {MAX_L2_VALS}"));
        }
        if req.digests_hex.len() > req.program.num_witness_digests as usize {
            return Err(format!(
                "digests_hex len {} exceeds program num_witness_digests {}",
                req.digests_hex.len(),
                req.program.num_witness_digests
            ));
        }
        if req.merkle_paths.len() > req.program.num_merkle_paths as usize {
            return Err(format!(
                "merkle_paths len {} exceeds program num_merkle_paths {}",
                req.merkle_paths.len(),
                req.program.num_merkle_paths
            ));
        }
        if req.public_blocks_hex.len() != req.program.num_public_blocks as usize {
            return Err(format!(
                "public_blocks_hex len {} != program num_public_blocks {}",
                req.public_blocks_hex.len(),
                req.program.num_public_blocks
            ));
        }
        let mut witness = Fip114L2Witness::default();
        for (i, h) in req.init_regs_hex.iter().enumerate() {
            witness.init_regs[i] = strict_koala(h)?;
        }
        for h in &req.digests_hex {
            witness.digests.push(strict_koala(h)?);
        }
        for (i, s) in req.values.iter().enumerate() {
            witness.values[i] = parse_u128(s)?;
        }
        witness.active_flag = req.active_flag;
        for path in &req.merkle_paths {
            if path.len() > KOALA_TREE_DEPTH {
                return Err(format!(
                    "merkle path depth {} exceeds {KOALA_TREE_DEPTH}",
                    path.len()
                ));
            }
            let mut p = Vec::with_capacity(path.len());
            for (dir, sib_hex) in path {
                p.push((*dir, strict_koala(sib_hex)?));
            }
            witness.merkle_paths.push(p);
        }
        let mut pub_blocks = Vec::with_capacity(req.public_blocks_hex.len());
        for h in &req.public_blocks_hex {
            pub_blocks.push(strict_koala(h)?);
        }
        let zk_seed = Zeroizing::new(decode_hex32(&req.zk_blinding_seed_hex)?);
        if *zk_seed == [0u8; 32] {
            return Err("zk_blinding_seed_hex must be non-zero random entropy".into());
        }
        let compiled = compile_l2_program(&req.program)?;
        let (proof, stmt) = match (req.chain_id, req.contract_address_hex.as_deref()) {
            (Some(cid), Some(addr_hex)) => {
                let addr = decode_hex32(addr_hex)?;
                let pf = compiled.prove_v2(&witness, &pub_blocks, cid, &addr, *zk_seed)?;
                let st = compiled.statement_envelope_v2(cid, &addr, &pub_blocks)?;
                (pf, st)
            }
            (None, None) => {
                let pf = compiled.prove(&witness, &pub_blocks, *zk_seed)?;
                let st = compiled.statement_envelope(&pub_blocks)?;
                (pf, st)
            }
            _ => {
                return Err(
                    "WasmL2ProveRequest must specify both chain_id and contract_address_hex, or neither"
                        .into(),
                );
            }
        };
        Ok(serde_json::json!({
            "ok": true,
            "verifier_id_hex": hex::encode(compiled.verifier_id),
            "descriptor_hex": hex::encode(compiled.descriptor_bytes),
            "proof_weight": compiled.proof_weight,
            "proof_hex": hex::encode(proof),
            "statement_envelope_hex": hex::encode(stmt),
        }))
    })();
    match res {
        Ok(v) => v.to_string(),
        Err(e) => serde_json::json!({ "ok": false, "error": e }).to_string(),
    }
}

/// Executes a `FIP-114` Level 2 cold verification request (native & Browser Wasm).
pub fn exec_l2_verify_json(req_json: &str) -> String {
    let res: Result<u16, String> = (|| {
        let req: WasmL2VerifyRequest =
            serde_json::from_str(req_json).map_err(|e| e.to_string())?;
        let vid = decode_hex32(&req.verifier_id_hex)?;
        let pf_s = req.proof_hex.trim();
        let pf_s = pf_s.strip_prefix("0x").or_else(|| pf_s.strip_prefix("0X")).unwrap_or(pf_s);
        if pf_s.len() > MAX_L2_PROOF_BYTES * 2 {
            return Err(format!("proof_hex exceeds {MAX_L2_PROOF_BYTES} bytes"));
        }
        // Account for FTL2ST02's 40-byte (chain_id + contract_address) header as well.
        let max_stmt_bytes = 8 + 8 + 32 + L2_DESCRIPTOR_BYTES + MAX_L2_PUBLIC_BLOCKS * 32;
        let st_s = req.statement_envelope_hex.trim();
        let st_s = st_s.strip_prefix("0x").or_else(|| st_s.strip_prefix("0X")).unwrap_or(st_s);
        if st_s.len() > max_stmt_bytes * 2 {
            return Err(format!(
                "statement_envelope_hex exceeds {max_stmt_bytes} bytes"
            ));
        }
        let proof = hex::decode(pf_s).map_err(|e| format!("proof_hex: {e}"))?;
        let stmt = hex::decode(st_s).map_err(|e| format!("statement_envelope_hex: {e}"))?;
        match (req.chain_id, req.contract_address_hex.as_deref()) {
            (Some(cid), Some(addr_hex)) => {
                let addr = decode_hex32(addr_hex)?;
                verify_fip114_l2_cold_v2(&vid, &proof, &stmt, cid, &addr)
            }
            (None, None) => verify_fip114_l2_cold(&vid, &proof, &stmt),
            _ => Err(
                "WasmL2VerifyRequest must specify both chain_id and contract_address_hex, or neither"
                    .into(),
            ),
        }
    })();
    match res {
        Ok(weight) => serde_json::json!({ "ok": true, "proof_weight": weight }).to_string(),
        Err(e) => serde_json::json!({ "ok": false, "error": e }).to_string(),
    }
}

#[allow(dead_code)]
fn _keep_link(d: &KoalaDigest) -> [u8; 32] {
    koala_digest_to_bytes32(d)
}

#[cfg(target_arch = "wasm32")]
mod wasm_exports {
    use super::*;
    use std::alloc::{alloc, dealloc, Layout};
    use std::sync::atomic::{AtomicUsize, Ordering};

    const MAX_WASM_IO_BYTES: usize = 4 * 1024 * 1024;
    static LAST_OUT_PTR: AtomicUsize = AtomicUsize::new(0);
    static LAST_OUT_LEN: AtomicUsize = AtomicUsize::new(0);

    unsafe fn volatile_wipe(ptr: *mut u8, len: usize) {
        for i in 0..len {
            std::ptr::write_volatile(ptr.add(i), 0u8);
        }
        std::sync::atomic::compiler_fence(Ordering::SeqCst);
    }

    #[no_mangle]
    pub extern "C" fn fort_zk_alloc(len: usize) -> *mut u8 {
        if len == 0 || len > MAX_WASM_IO_BYTES {
            return std::ptr::null_mut();
        }
        let Ok(layout) = Layout::from_size_align(len, 8) else {
            return std::ptr::null_mut();
        };
        unsafe { alloc(layout) }
    }

    #[no_mangle]
    pub extern "C" fn fort_zk_dealloc(ptr: *mut u8, len: usize) {
        if ptr.is_null() || len == 0 || len > MAX_WASM_IO_BYTES {
            return;
        }
        let Ok(layout) = Layout::from_size_align(len, 8) else {
            return;
        };
        if LAST_OUT_PTR.load(Ordering::SeqCst) == ptr as usize
            && LAST_OUT_LEN.load(Ordering::SeqCst) == len
        {
            LAST_OUT_PTR.store(0, Ordering::SeqCst);
            LAST_OUT_LEN.store(0, Ordering::SeqCst);
        }
        unsafe {
            volatile_wipe(ptr, len);
            dealloc(ptr, layout);
        }
    }

    #[no_mangle]
    pub extern "C" fn fort_zk_out_ptr() -> usize {
        LAST_OUT_PTR.load(Ordering::SeqCst)
    }

    #[no_mangle]
    pub extern "C" fn fort_zk_out_len() -> usize {
        LAST_OUT_LEN.load(Ordering::SeqCst)
    }

    fn write_out(s: String) -> usize {
        let prev_ptr = LAST_OUT_PTR.swap(0, Ordering::SeqCst);
        let prev_len = LAST_OUT_LEN.swap(0, Ordering::SeqCst);
        if prev_ptr != 0 && prev_len != 0 && prev_len <= MAX_WASM_IO_BYTES {
            if let Ok(layout) = Layout::from_size_align(prev_len, 8) {
                unsafe {
                    volatile_wipe(prev_ptr as *mut u8, prev_len);
                    dealloc(prev_ptr as *mut u8, layout);
                }
            }
        }
        let mut bytes = s.into_bytes();
        let len = bytes.len();
        if len == 0 || len > MAX_WASM_IO_BYTES {
            bytes.zeroize();
            return 0;
        }
        let ptr = fort_zk_alloc(len);
        if ptr.is_null() {
            bytes.zeroize();
            return 0;
        }
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, len);
        }
        bytes.zeroize();
        LAST_OUT_PTR.store(ptr as usize, Ordering::SeqCst);
        LAST_OUT_LEN.store(len, Ordering::SeqCst);
        len
    }

    fn read_input_slice<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], &'static str> {
        if len == 0 {
            return Ok(&[]);
        }
        if len > MAX_WASM_IO_BYTES {
            return Err("input exceeds MAX_WASM_IO_BYTES");
        }
        if ptr.is_null() {
            return Err("null input pointer");
        }
        Ok(unsafe { std::slice::from_raw_parts(ptr, len) })
    }

    fn read_input_utf8<'a>(ptr: *const u8, len: usize) -> Result<&'a str, &'static str> {
        let slice = read_input_slice(ptr, len)?;
        std::str::from_utf8(slice).map_err(|_| "invalid UTF-8 input")
    }

    #[no_mangle]
    pub extern "C" fn fort_zk_hash_op(ptr: *const u8, len: usize) -> usize {
        match read_input_utf8(ptr, len) {
            Ok(req) => write_out(exec_hash_op_json(req)),
            Err(msg) => write_out(serde_json::json!({ "ok": false, "error": msg }).to_string()),
        }
    }

    #[no_mangle]
    pub extern "C" fn fort_zk_prove(ptr: *const u8, len: usize) -> usize {
        match read_input_utf8(ptr, len) {
            Ok(req) => write_out(exec_prove_json(req)),
            Err(msg) => write_out(serde_json::json!({ "ok": false, "error": msg }).to_string()),
        }
    }

    #[no_mangle]
    pub extern "C" fn fort_zk_prove_l2(ptr: *const u8, len: usize) -> usize {
        match read_input_utf8(ptr, len) {
            Ok(req) => write_out(exec_l2_prove_json(req)),
            Err(msg) => write_out(serde_json::json!({ "ok": false, "error": msg }).to_string()),
        }
    }

    #[no_mangle]
    pub extern "C" fn fort_zk_verify_l2(ptr: *const u8, len: usize) -> usize {
        match read_input_utf8(ptr, len) {
            Ok(req) => write_out(exec_l2_verify_json(req)),
            Err(msg) => write_out(serde_json::json!({ "ok": false, "error": msg }).to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wasm_hash_op_supports_asset_id_and_rejects_non_koala_spend_pk() {
        let blind = hex::encode([0x11u8; 32]);
        let native_req = serde_json::json!({
            "op": "ValueCommitment",
            "value": "1000",
            "blinding_hex": blind,
        })
        .to_string();
        let native_res: serde_json::Value =
            serde_json::from_str(&exec_hash_op_json(&native_req)).unwrap();
        assert_eq!(native_res["ok"], true);

        let custom_asset = hex::encode([0x22u8; 32]);
        let custom_req = serde_json::json!({
            "op": "ValueCommitment",
            "value": "1000",
            "blinding_hex": blind,
            "asset_id_hex": custom_asset,
        })
        .to_string();
        let custom_res: serde_json::Value =
            serde_json::from_str(&exec_hash_op_json(&custom_req)).unwrap();
        assert_eq!(custom_res["ok"], true);
        assert_ne!(native_res["hex"], custom_res["hex"]);
        assert_eq!(
            custom_res["hex"].as_str().unwrap(),
            hex::encode(koala_compute_value_commitment_for_asset_bytes(
                &[0x22u8; 32],
                1000,
                &[0x11u8; 32]
            ))
        );

        // Non-KoalaBear spend_pk MUST be rejected by DeriveStealthPkHash
        let mut bad_spk = [0u8; 32];
        bad_spk[0..4].copy_from_slice(&crate::koala::KOALABEAR_MODULUS.to_le_bytes());
        let bad_req = serde_json::json!({
            "op": "DeriveStealthPkHash",
            "spend_pk_hex": hex::encode(bad_spk),
            "shared_secret_hex": hex::encode([0x33u8; 32]),
            "blinding_hex": hex::encode([0x44u8; 32]),
        })
        .to_string();
        let bad_res: serde_json::Value =
            serde_json::from_str(&exec_hash_op_json(&bad_req)).unwrap();
        assert_eq!(bad_res["ok"], false);
    }

    #[test]
    fn wasm_prove_rejects_mismatched_spend_key_and_zero_blinding_seed() {
        let zero_hex = hex::encode([0u8; 32]);
        let sk0 = hex::encode([0x11u8; 32]);
        let sk1 = hex::encode([0x22u8; 32]);
        let sibs: Vec<(bool, String)> = (0..KOALA_TREE_DEPTH)
            .map(|_| (true, zero_hex.clone()))
            .collect();
        let mk_req = |in1_sk: &str, zk_seed: &str| {
            serde_json::json!({
                "inputs": [
                    {
                        "active": true,
                        "spend_key_hex": sk0,
                        "shared_secret_hex": hex::encode([0x33u8; 32]),
                        "value": "100",
                        "blinding_hex": hex::encode([0x44u8; 32]),
                        "siblings": sibs,
                    },
                    {
                        "active": true,
                        "spend_key_hex": in1_sk,
                        "shared_secret_hex": hex::encode([0x55u8; 32]),
                        "value": "0",
                        "blinding_hex": hex::encode([0x66u8; 32]),
                        "siblings": sibs,
                    }
                ],
                "outputs": [
                    { "value": "50", "stealth_pk_hash_hex": zero_hex, "blinding_hex": hex::encode([0x77u8; 32]) },
                    { "value": "50", "stealth_pk_hash_hex": zero_hex, "blinding_hex": hex::encode([0x88u8; 32]) }
                ],
                "anchor_root_hex": zero_hex,
                "nullifiers_hex": [zero_hex, zero_hex],
                "output_commitments_hex": [zero_hex, zero_hex],
                "attached_value": "0",
                "attached_value_blinding_hex": hex::encode([0x99u8; 32]),
                "attached_value_commitment_hex": zero_hex,
                "fee": "0",
                "asset_id_hex": zero_hex,
                "target_contract_hex": zero_hex,
                "tag_salt_hex": null,
                "caller_tag_hex": zero_hex,
                "disclosed_value": null,
                "pub_inputs_digest_hex": hex::encode([0xAAu8; 32]),
                "zk_blinding_seed_hex": zk_seed,
            })
            .to_string()
        };

        // 1. Mismatched inputs[1].spend_key_hex MUST fail immediately
        let resp1: serde_json::Value =
            serde_json::from_str(&exec_prove_json(&mk_req(&sk1, &hex::encode([0xBBu8; 32]))))
                .unwrap();
        assert_eq!(resp1["ok"], false);
        assert!(resp1["error"]
            .as_str()
            .unwrap()
            .contains("spend_key_hex must match"));

        // 2. Zero zk_blinding_seed_hex MUST fail
        let resp2: serde_json::Value =
            serde_json::from_str(&exec_prove_json(&mk_req(&sk0, &zero_hex))).unwrap();
        assert_eq!(resp2["ok"], false);
        assert!(resp2["error"]
            .as_str()
            .unwrap()
            .contains("zk_blinding_seed_hex must be non-zero"));
    }

    #[test]
    fn wasm_l2_hash_ops_and_prove_verify_roundtrip() {
        use crate::koala::{DigestSrc, Fip114Op, DOM_SPEND_PK};

        // 1. EmptySubtreeHashes returns 21 x 32 bytes
        let ez: serde_json::Value = serde_json::from_str(&exec_hash_op_json(
            r#"{"op":"EmptySubtreeHashes"}"#,
        ))
        .unwrap();
        assert_eq!(ez["ok"], true);
        assert_eq!(ez["hex"].as_str().unwrap().len(), 21 * 64);

        // 2. Poseidon2HashBytes + Poseidon2Sponge + U128ToLimbs5Pad8
        let sk_hex: serde_json::Value = serde_json::from_str(&exec_hash_op_json(&serde_json::json!({
            "op": "Poseidon2HashBytes",
            "data_hex": hex::encode(b"wasm-l2-test-sk"),
        }).to_string()))
        .unwrap();
        assert_eq!(sk_hex["ok"], true);
        let sk_s = sk_hex["hex"].as_str().unwrap().to_string();

        let pk_hex: serde_json::Value = serde_json::from_str(&exec_hash_op_json(&serde_json::json!({
            "op": "Poseidon2Sponge",
            "domain": DOM_SPEND_PK,
            "inputs_hex": [sk_s],
        }).to_string()))
        .unwrap();
        assert_eq!(pk_hex["ok"], true);
        let pk_s = pk_hex["hex"].as_str().unwrap().to_string();

        let limbs_res: serde_json::Value = serde_json::from_str(&exec_hash_op_json(
            r#"{"op":"U128ToLimbs5Pad8","value":"1234567890"}"#,
        ))
        .unwrap();
        assert_eq!(limbs_res["ok"], true);

        // 3. Full FIP-114 L2 prove + cold verify via JSON ABI
        let prog = Fip114Program {
            name: "wasm_l2_test".into(),
            log_rows: 8,
            num_public_blocks: 1,
            num_witness_digests: 0,
            num_merkle_paths: 0,
            ops: vec![Fip114Op::Poseidon2Sponge {
                dom: DOM_SPEND_PK,
                inputs: vec![DigestSrc::Reg(0)],
                out_reg: Some(1),
                bind_pub: Some(0),
                bind_pub_if_active: None,
            }],
        };
        let prove_req = serde_json::json!({
            "program": prog,
            "init_regs_hex": [sk_s],
            "digests_hex": [],
            "values": [],
            "active_flag": false,
            "merkle_paths": [],
            "public_blocks_hex": [pk_s],
            "zk_blinding_seed_hex": hex::encode([0x77u8; 32]),
        })
        .to_string();
        let p_out: serde_json::Value =
            serde_json::from_str(&exec_l2_prove_json(&prove_req)).unwrap();
        assert_eq!(p_out["ok"], true, "l2 prove failed: {p_out}");
        assert_eq!(p_out["proof_weight"], 1);

        let verify_req = serde_json::json!({
            "verifier_id_hex": p_out["verifier_id_hex"],
            "proof_hex": p_out["proof_hex"],
            "statement_envelope_hex": p_out["statement_envelope_hex"],
        })
        .to_string();
        let v_out: serde_json::Value =
            serde_json::from_str(&exec_l2_verify_json(&verify_req)).unwrap();
        assert_eq!(v_out["ok"], true, "l2 verify failed: {v_out}");
        assert_eq!(v_out["proof_weight"], 1);
    }
}
