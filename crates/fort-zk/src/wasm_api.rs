//! Clean JSON-over-linear-memory WebAssembly ABI (`wasm32-unknown-unknown`) so `libfortitude`
//! and `honeypot.grexie.com` execute the exact same Rust `fort-zk` v0.5.0 KoalaBear + Poseidon2
//! Plonky3 STARK prover and algebraic hash functions client-side with zero JS drift.

use crate::koala::{
    bytes32_to_koala_hashed, bytes32_to_koala_strict, koala_asset_id_to_digest,
    koala_compute_value_commitment_for_asset_bytes, koala_derive_caller_tag_bytes,
    koala_derive_spend_pk_bytes, koala_derive_stealth_tweak, koala_digest_to_bytes32,
    koala_tag_salt_to_digest, koala_target_contract_to_digest, prove_koala_shielded_leaf,
    try_koala_compute_note_commitment_bytes, try_koala_compute_nullifier_bytes,
    try_koala_derive_stealth_pk_hash_bytes, u128_to_limbs5, verify_koala_shielded_leaf,
    KoalaDigest, KoalaOutputNote, KoalaPublic, KoalaSpendInput, KoalaWitness, KOALA_TREE_DEPTH,
};
use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::KoalaBear;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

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
        #[serde(default)]
        asset_id_hex: Option<String>,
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

fn strict_koala(h: &str) -> Result<KoalaDigest, String> {
    let b = decode_hex32(h)?;
    bytes32_to_koala_strict(&b)
}

/// Executes a JSON hash operation request (usable from both native Rust tests and Browser Wasm).
pub fn exec_hash_op_json(req_json: &str) -> String {
    let res: Result<String, String> = (|| {
        let op: WasmHashOp = serde_json::from_str(req_json).map_err(|e| e.to_string())?;
        let out = match op {
            WasmHashOp::DeriveSpendPk { spend_key_hex } => {
                koala_derive_spend_pk_bytes(&decode_hex32(&spend_key_hex)?)
            }
            WasmHashOp::DeriveStealthPkHash {
                spend_pk_hex,
                shared_secret_hex,
                blinding_hex,
            } => try_koala_derive_stealth_pk_hash_bytes(
                &decode_hex32(&spend_pk_hex)?,
                &decode_hex32(&shared_secret_hex)?,
                &decode_hex32(&blinding_hex)?,
            )?,
            WasmHashOp::NoteCommitment {
                value,
                stealth_pk_hash_hex,
                asset_id_hex,
                blinding_hex,
            } => try_koala_compute_note_commitment_bytes(
                parse_u128(&value)?,
                &decode_hex32(&stealth_pk_hash_hex)?,
                &decode_hex32(&asset_id_hex)?,
                &decode_hex32(&blinding_hex)?,
            )?,
            WasmHashOp::Nullifier {
                spend_key_hex,
                commitment_hex,
            } => try_koala_compute_nullifier_bytes(
                &decode_hex32(&spend_key_hex)?,
                &decode_hex32(&commitment_hex)?,
            )?,
            WasmHashOp::ValueCommitment {
                value,
                blinding_hex,
                asset_id_hex,
            } => {
                let asset_id = match asset_id_hex {
                    Some(h) if !h.trim().is_empty() => decode_hex32(&h)?,
                    _ => [0u8; 32],
                };
                koala_compute_value_commitment_for_asset_bytes(
                    &asset_id,
                    parse_u128(&value)?,
                    &decode_hex32(&blinding_hex)?,
                )
            }
            WasmHashOp::CallerTag {
                spend_key_hex,
                target_contract_hex,
                ephemeral_salt_hex,
            } => {
                let salt_b = match ephemeral_salt_hex {
                    Some(h) if !h.trim().is_empty() => Some(decode_hex32(&h)?),
                    _ => None,
                };
                koala_derive_caller_tag_bytes(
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

#[allow(dead_code)]
fn _keep_link(d: &KoalaDigest) -> [u8; 32] {
    koala_digest_to_bytes32(d)
}

#[cfg(target_arch = "wasm32")]
mod wasm_exports {
    use super::*;
    use std::alloc::{alloc, dealloc, Layout};
    use std::sync::atomic::{AtomicUsize, Ordering};

    static LAST_OUT_PTR: AtomicUsize = AtomicUsize::new(0);
    static LAST_OUT_LEN: AtomicUsize = AtomicUsize::new(0);

    #[no_mangle]
    pub extern "C" fn fort_zk_alloc(len: usize) -> *mut u8 {
        if len == 0 {
            return std::ptr::null_mut();
        }
        let Ok(layout) = Layout::from_size_align(len, 8) else {
            return std::ptr::null_mut();
        };
        unsafe { alloc(layout) }
    }

    #[no_mangle]
    pub extern "C" fn fort_zk_dealloc(ptr: *mut u8, len: usize) {
        if ptr.is_null() || len == 0 {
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
        unsafe { dealloc(ptr, layout) }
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
        if prev_ptr != 0 && prev_len != 0 {
            if let Ok(layout) = Layout::from_size_align(prev_len, 8) {
                unsafe { dealloc(prev_ptr as *mut u8, layout) };
            }
        }
        let bytes = s.into_bytes();
        let len = bytes.len();
        if len == 0 {
            return 0;
        }
        let ptr = fort_zk_alloc(len);
        if ptr.is_null() {
            return 0;
        }
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, len);
        }
        LAST_OUT_PTR.store(ptr as usize, Ordering::SeqCst);
        LAST_OUT_LEN.store(len, Ordering::SeqCst);
        len
    }

    fn read_input_slice<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], &'static str> {
        if len == 0 {
            return Ok(&[]);
        }
        if ptr.is_null() {
            return Err("null input pointer");
        }
        Ok(unsafe { std::slice::from_raw_parts(ptr, len) })
    }

    #[no_mangle]
    pub extern "C" fn fort_zk_hash_op(ptr: *const u8, len: usize) -> usize {
        let slice = match read_input_slice(ptr, len) {
            Ok(s) => s,
            Err(msg) => {
                return write_out(serde_json::json!({ "ok": false, "error": msg }).to_string())
            }
        };
        let req = std::str::from_utf8(slice).unwrap_or("");
        write_out(exec_hash_op_json(req))
    }

    #[no_mangle]
    pub extern "C" fn fort_zk_prove(ptr: *const u8, len: usize) -> usize {
        let slice = match read_input_slice(ptr, len) {
            Ok(s) => s,
            Err(msg) => {
                return write_out(serde_json::json!({ "ok": false, "error": msg }).to_string())
            }
        };
        let req = std::str::from_utf8(slice).unwrap_or("");
        write_out(exec_prove_json(req))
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
}
