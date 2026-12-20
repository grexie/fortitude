//! Clean JSON-over-linear-memory WebAssembly ABI (`wasm32-unknown-unknown`) so `libfortitude`
//! and `demo.fortitude.grexie.com` execute the exact same Rust `fort-zk` Winterfell STARK prover
//! and Rescue-Prime `Rp64_256` hash functions client-side with zero JS re-implementation drift.

use crate::air::ShieldedStarkPublicInputs;
use crate::hash::{
    asset_id_to_felts, bytes32_to_felts_hashed, bytes32_to_felts_strict,
    compute_note_commitment_bytes, compute_nullifier_bytes, compute_value_commitment_bytes,
    derive_caller_tag_bytes, derive_spend_pk_bytes, derive_stealth_pk_hash_bytes,
    derive_stealth_tweak_felts, felts_to_bytes32, tag_salt_to_felts, target_contract_to_felts,
    u128_to_limbs, Felt4, SHIELDED_TREE_DEPTH,
};
use crate::prover::{
    prove_shielded_stark, verify_shielded_stark, OutputNoteWitness, ShieldedStarkWitness,
    SpendInputWitness,
};
use serde::{Deserialize, Serialize};
use winterfell::math::FieldElement;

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

#[derive(Debug, Serialize, Deserialize)]
pub struct WasmOutputNote {
    pub value: String,
    pub stealth_pk_hash_hex: String,
    pub blinding_hex: String,
}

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
    pub pub_inputs_digest_hex: String,
    pub zk_blinding_seed_hex: String,
}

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
    },
    CallerTag {
        spend_key_hex: String,
        target_contract_hex: String,
        ephemeral_salt_hex: Option<String>,
    },
}

fn decode_hex32(h: &str) -> Result<[u8; 32], String> {
    let raw = hex::decode(h.trim().trim_start_matches("0x")).map_err(|e| format!("hex: {e}"))?;
    raw.try_into()
        .map_err(|_| "expected exactly 32 bytes (64 hex chars)".to_string())
}

fn parse_u128(s: &str) -> Result<u128, String> {
    s.trim()
        .parse::<u128>()
        .map_err(|e| format!("invalid u128 '{s}': {e}"))
}

fn strict_felt4(h: &str) -> Result<Felt4, String> {
    let b = decode_hex32(h)?;
    bytes32_to_felts_strict(&b)
}

/// Executes a JSON hash operation request (usable from both native Rust tests and Browser Wasm).
pub fn exec_hash_op_json(req_json: &str) -> String {
    let res: Result<String, String> = (|| {
        let op: WasmHashOp = serde_json::from_str(req_json).map_err(|e| e.to_string())?;
        let out = match op {
            WasmHashOp::DeriveSpendPk { spend_key_hex } => {
                derive_spend_pk_bytes(&decode_hex32(&spend_key_hex)?)
            }
            WasmHashOp::DeriveStealthPkHash {
                spend_pk_hex,
                shared_secret_hex,
                blinding_hex,
            } => derive_stealth_pk_hash_bytes(
                &decode_hex32(&spend_pk_hex)?,
                &decode_hex32(&shared_secret_hex)?,
                &decode_hex32(&blinding_hex)?,
            ),
            WasmHashOp::NoteCommitment {
                value,
                stealth_pk_hash_hex,
                asset_id_hex,
                blinding_hex,
            } => compute_note_commitment_bytes(
                parse_u128(&value)?,
                &decode_hex32(&stealth_pk_hash_hex)?,
                &decode_hex32(&asset_id_hex)?,
                &decode_hex32(&blinding_hex)?,
            ),
            WasmHashOp::Nullifier {
                spend_key_hex,
                commitment_hex,
            } => compute_nullifier_bytes(
                &decode_hex32(&spend_key_hex)?,
                &decode_hex32(&commitment_hex)?,
            ),
            WasmHashOp::ValueCommitment {
                value,
                blinding_hex,
            } => compute_value_commitment_bytes(parse_u128(&value)?, &decode_hex32(&blinding_hex)?),
            WasmHashOp::CallerTag {
                spend_key_hex,
                target_contract_hex,
                ephemeral_salt_hex,
            } => {
                let salt_b = match ephemeral_salt_hex {
                    Some(h) if !h.trim().is_empty() => Some(decode_hex32(&h)?),
                    _ => None,
                };
                derive_caller_tag_bytes(
                    &decode_hex32(&spend_key_hex)?,
                    &decode_hex32(&target_contract_hex)?,
                    salt_b.as_ref(),
                )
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
        let parse_inp = |w: &WasmSpendInput| -> Result<SpendInputWitness, String> {
            if w.siblings.len() != SHIELDED_TREE_DEPTH {
                return Err(format!(
                    "expected {} Merkle siblings, got {}",
                    SHIELDED_TREE_DEPTH,
                    w.siblings.len()
                ));
            }
            let sk_raw = decode_hex32(&w.spend_key_hex)?;
            let ss_raw = decode_hex32(&w.shared_secret_hex)?;
            let blind_raw = decode_hex32(&w.blinding_hex)?;
            let mut merkle_siblings = [(false, [winterfell::math::fields::f64::BaseElement::ZERO; 4]); SHIELDED_TREE_DEPTH];
            for (i, (is_right, h)) in w.siblings.iter().enumerate() {
                merkle_siblings[i] = (*is_right, strict_felt4(h)?);
            }
            Ok(SpendInputWitness {
                active: w.active,
                spend_key: bytes32_to_felts_hashed(&sk_raw),
                stealth_tweak: derive_stealth_tweak_felts(&ss_raw, &blind_raw),
                value: parse_u128(&w.value)?,
                blinding: bytes32_to_felts_hashed(&blind_raw),
                merkle_siblings,
            })
        };
        let parse_out = |w: &WasmOutputNote| -> Result<OutputNoteWitness, String> {
            let blind_raw = decode_hex32(&w.blinding_hex)?;
            Ok(OutputNoteWitness {
                value: parse_u128(&w.value)?,
                stealth_pk_hash: strict_felt4(&w.stealth_pk_hash_hex)?,
                blinding: bytes32_to_felts_hashed(&blind_raw),
            })
        };

        let att_val = parse_u128(&req.attached_value)?;
        let att_blind_raw = decode_hex32(&req.attached_value_blinding_hex)?;
        let salt_raw = match &req.tag_salt_hex {
            Some(h) if !h.trim().is_empty() => Some(decode_hex32(h)?),
            _ => None,
        };
        let witness = ShieldedStarkWitness {
            inputs: [parse_inp(&req.inputs[0])?, parse_inp(&req.inputs[1])?],
            outputs: [parse_out(&req.outputs[0])?, parse_out(&req.outputs[1])?],
            attached_value: att_val,
            attached_value_blinding: bytes32_to_felts_hashed(&att_blind_raw),
            tag_salt: tag_salt_to_felts(salt_raw.as_ref()),
            zk_blinding_seed: decode_hex32(&req.zk_blinding_seed_hex)?,
        };

        let disc_opt = match &req.disclosed_value {
            Some(s) if !s.trim().is_empty() => Some(parse_u128(s)?),
            _ => None,
        };
        let pub_inputs = ShieldedStarkPublicInputs {
            anchor_root: strict_felt4(&req.anchor_root_hex)?,
            nullifiers: [
                strict_felt4(&req.nullifiers_hex[0])?,
                strict_felt4(&req.nullifiers_hex[1])?,
            ],
            output_commitments: [
                strict_felt4(&req.output_commitments_hex[0])?,
                strict_felt4(&req.output_commitments_hex[1])?,
            ],
            attached_value_commitment: strict_felt4(&req.attached_value_commitment_hex)?,
            fee_limbs: u128_to_limbs(parse_u128(&req.fee)?),
            asset_id: asset_id_to_felts(&decode_hex32(&req.asset_id_hex)?),
            target_contract: target_contract_to_felts(&decode_hex32(&req.target_contract_hex)?),
            caller_tag: strict_felt4(&req.caller_tag_hex)?,
            has_disclosed_value: disc_opt.is_some(),
            disclosed_limbs: u128_to_limbs(disc_opt.unwrap_or(0)),
            pub_inputs_digest: bytes32_to_felts_hashed(&decode_hex32(&req.pub_inputs_digest_hex)?),
        };

        let proof_bytes = prove_shielded_stark(&witness, &pub_inputs)?;
        // Self-verify before returning so a buggy caller fails fast client-side
        verify_shielded_stark(&proof_bytes, &pub_inputs)?;
        Ok(hex::encode(proof_bytes))
    })();
    match res {
        Ok(proof_hex) => serde_json::json!({ "ok": true, "proof_hex": proof_hex }).to_string(),
        Err(e) => serde_json::json!({ "ok": false, "error": e }).to_string(),
    }
}

/// Ensures `felts_to_bytes32` stays linked in wasm builds.
#[allow(dead_code)]
fn _keep_link(f: &Felt4) -> [u8; 32] {
    felts_to_bytes32(f)
}

// ================================================================================================
// C-ABI WebAssembly Exports (`wasm32-unknown-unknown`) — zero wasm-bindgen CLI dependency!
// ================================================================================================

#[cfg(target_arch = "wasm32")]
mod wasm_exports {
    use super::*;
    use std::alloc::{alloc, dealloc, Layout};

    static mut LAST_OUT_PTR: usize = 0;
    static mut LAST_OUT_LEN: usize = 0;

    #[no_mangle]
    pub extern "C" fn fort_zk_alloc(len: usize) -> *mut u8 {
        if len == 0 {
            return std::ptr::null_mut();
        }
        let layout = Layout::from_size_align(len, 8).unwrap();
        unsafe { alloc(layout) }
    }

    #[no_mangle]
    pub extern "C" fn fort_zk_dealloc(ptr: *mut u8, len: usize) {
        if ptr.is_null() || len == 0 {
            return;
        }
        let layout = Layout::from_size_align(len, 8).unwrap();
        unsafe { dealloc(ptr, layout) }
    }

    #[no_mangle]
    pub extern "C" fn fort_zk_out_ptr() -> usize {
        unsafe { LAST_OUT_PTR }
    }

    #[no_mangle]
    pub extern "C" fn fort_zk_out_len() -> usize {
        unsafe { LAST_OUT_LEN }
    }

    fn write_out(s: String) -> usize {
        let bytes = s.into_bytes();
        let len = bytes.len();
        let ptr = fort_zk_alloc(len);
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, len);
            LAST_OUT_PTR = ptr as usize;
            LAST_OUT_LEN = len;
        }
        len
    }

    #[no_mangle]
    pub extern "C" fn fort_zk_hash_op(ptr: *const u8, len: usize) -> usize {
        let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
        let req = std::str::from_utf8(slice).unwrap_or("");
        write_out(exec_hash_op_json(req))
    }

    #[no_mangle]
    pub extern "C" fn fort_zk_prove(ptr: *const u8, len: usize) -> usize {
        let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
        let req = std::str::from_utf8(slice).unwrap_or("");
        write_out(exec_prove_json(req))
    }
}
