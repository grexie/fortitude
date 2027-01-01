//! Privacy-preserving bulk note synchronization, local KoalaBear Merkle tree construction,
//! randomized shielded tx building, and v2/v1 note envelope helpers
//! (`PRIVACY-001`, `PRIVACY-002`, `PRIVACY-007`, `PRIVACY-008`, `PQ-005`, `PQ-009`, `PQ-010`).
//!
//! Zero single-item RPC leaks:
//! - NEVER queries `/note-path/{leaf_index}`.
//! - NEVER queries `/notes?from={leaf_index}&limit=1`.
//! - NEVER queries `/nullifier/{nf}`.
//! Instead, syncs note commitments in fixed bulk pages (`GET /notes?from=0&limit=1000`, ...)
//! and computes every Merkle path and anchor root strictly client-side via `NoteCommitmentTree`.

use crate::cli_http::http_get_json;
use anyhow::{anyhow, bail, ensure, Context, Result};
use fort_crypto::{
    compute_value_commitment, random_bytes, randomize_shielded_outputs, randomize_spend_inputs,
    validate_stealth_pk_hash_distinct_from_spend_pk, Address,
    EncryptedNote, NoteMerklePath, ShieldedNote, ShieldedPaymentAddress, ShieldedWallet,
    SpendWitness, StarkShieldedEngine,
};
use fort_node::{ShieldedTxBody, TxBody, TxEnvelope, TxKind, TxWitness};
use fort_state::{NoteCommitmentTree, ShieldedNoteRecord};
use std::collections::HashSet;
use std::path::Path;

/// Fixed bulk page size for privacy-preserving note sync (`PRIVACY-001`).
pub const BULK_NOTES_PAGE_SIZE: usize = 1000;

/// Maximum historical note-root window accepted by Fortitude consensus (`PRIVACY-007`).
pub const MAX_HISTORICAL_ANCHOR_WINDOW: usize = 1024;

/// Standardized default shielded `gas_price` matching `libfortitude` / `honeypot` (`PRIVACY-007`),
/// eliminating client-software fingerprinting (`100` vs `1_000_000`).
pub const STANDARD_SHIELDED_GAS_PRICE: u128 = 1_000_000;

/// Attempts to open an `EncryptedNote` using `v2` (`PQ-009`, chain- and commitment-bound AEAD)
/// first, falling back seamlessly to legacy `v1` `ShieldedWallet::try_open_note`.
pub fn open_note_compat(
    wallet: &ShieldedWallet,
    chain_id: u64,
    expected_commitment: &[u8; 32],
    encrypted: &EncryptedNote,
) -> Option<ShieldedNote> {
    if let Some(note) = encrypted.try_open_v2(
        &wallet.viewing_key,
        &wallet.spend_pk(),
        chain_id,
        expected_commitment,
    ) {
        return Some(note);
    }
    wallet.try_open_note(expected_commitment, encrypted)
}

/// Seals a shielded note using `EncryptedNote::seal_v2` (explicit `--note-v2` opt-in, `PQ-009`)
/// or default `v1` `EncryptedNote::seal` (universally compatible with `libfortitude`/Honeypot wallets),
/// verifying `PQ-005` stealth key separation (`stealth_pk_hash != spend_pk`).
pub fn seal_note_for_recipient(
    recipient: &ShieldedPaymentAddress,
    chain_id: u64,
    value: u128,
    asset_id: [u8; 32],
    memo: &[u8],
    use_v2: bool,
) -> Result<(ShieldedNote, EncryptedNote)> {
    let (note, enc) = if use_v2 {
        EncryptedNote::seal_v2(recipient, chain_id, value, asset_id, memo)?
    } else {
        EncryptedNote::seal(recipient, value, asset_id, memo)?
    };
    validate_stealth_pk_hash_distinct_from_spend_pk(&note.stealth_pk_hash, &recipient.spend_pk)?;
    Ok((note, enc))
}

/// Resolves `--to-address` from EITHER a canonical FIP-118 `forts3:` (`ML-KEM-1024`) payment
/// address string OR a JSON file containing a `ShieldedPaymentAddress`, and seals a fresh spendable
/// note (`FIP-118`, `PRIVACY-002`, `PQ-005`, `PQ-009`). Legacy `forts2:` / `forts1:` prefixes are
/// rejected to enforce the single-KEM-per-epoch anonymity-set rule.
pub fn seal_recipient_input(
    to_input: &str,
    chain_id: u64,
    value: u128,
    asset_id: [u8; 32],
    memo: &[u8],
    use_v2: bool,
) -> Result<(ShieldedNote, EncryptedNote)> {
    let trimmed = to_input.trim();
    if trimmed.starts_with("forts3:") || trimmed.starts_with("forts2:") || trimmed.starts_with("forts1:") {
        let recipient = ShieldedPaymentAddress::from_shielded_str(trimmed)?;
        return seal_note_for_recipient(&recipient, chain_id, value, asset_id, memo, use_v2);
    }
    let path = Path::new(trimmed);
    let raw = std::fs::read(path)
        .with_context(|| format!("failed to read recipient ShieldedPaymentAddress file '{trimmed}' (or pass a forts3:... address)"))?;
    let recipient: ShieldedPaymentAddress = serde_json::from_slice(&raw)
        .with_context(|| format!("invalid ShieldedPaymentAddress JSON in '{trimmed}'"))?;
    recipient.validate_active_v16_keys()?;
    seal_note_for_recipient(&recipient, chain_id, value, asset_id, memo, use_v2)
}

/// Syncs ALL note records in the current epoch via fixed bulk pages (`GET /notes?from=0&limit=1000`,
/// `from=1000&limit=1000`, ...) and builds the full `NoteCommitmentTree` strictly locally (`PRIVACY-001`).
///
/// Guarantees ZERO `/note-path/{idx}` and ZERO single-leaf `/notes?from={idx}&limit=1` probes.
pub async fn sync_note_tree_bulk(rpc: &str) -> Result<(NoteCommitmentTree, Vec<ShieldedNoteRecord>)> {
    let base = rpc.trim_end_matches('/');
    let mut records: Vec<ShieldedNoteRecord> = Vec::new();
    let mut cursor = 0u64;
    loop {
        let url = format!("{base}/notes?from={cursor}&limit={BULK_NOTES_PAGE_SIZE}");
        let val = http_get_json(&url).await?;
        let page: Vec<ShieldedNoteRecord> = serde_json::from_value(val)
            .context("invalid ShieldedNoteRecord array from bulk /notes")?;
        if page.is_empty() {
            break;
        }
        let page_len = page.len();
        let next_cursor = page
            .last()
            .map(|r| r.leaf_index.saturating_add(1))
            .unwrap_or(cursor.saturating_add(page_len as u64));
        records.extend(page);
        if page_len < BULK_NOTES_PAGE_SIZE || next_cursor <= cursor {
            break;
        }
        cursor = next_cursor;
    }

    // Verify contiguous 0-based leaf indexing before building the local Merkle tree.
    for (expected_idx, rec) in records.iter().enumerate() {
        ensure!(
            rec.leaf_index == expected_idx as u64,
            "PRIVACY-001: non-contiguous note leaf_index {} at position {expected_idx} during bulk sync",
            rec.leaf_index
        );
    }

    let commitments: Vec<[u8; 32]> = records.iter().map(|r| r.commitment).collect();
    let tree = NoteCommitmentTree::from_leaves_fast(commitments);
    Ok((tree, records))
}

/// Parses a 32-byte hex root string (with optional `0x` prefix).
fn parse_hex32(s: &str) -> Option<[u8; 32]> {
    let raw = hex::decode(s.trim().trim_start_matches("0x").trim_start_matches("0X")).ok()?;
    <[u8; 32]>::try_from(raw).ok()
}

/// Fetches recent valid historical note roots (within the 1,024-root consensus window) using ONLY
/// non-leaf-identifying endpoints (`/note-roots`, `/status`, or trailing `/block/{h}?header_only=true`)
/// so anchor randomization (`PRIVACY-007`) never leaks which note leaf is being spent (`PRIVACY-001`).
pub async fn fetch_recent_historical_note_roots(rpc: &str) -> Vec<[u8; 32]> {
    fn push_root(roots: &mut Vec<[u8; 32]>, seen: &mut HashSet<[u8; 32]>, r: [u8; 32]) {
        if r != [0u8; 32] && seen.insert(r) && roots.len() < MAX_HISTORICAL_ANCHOR_WINDOW {
            roots.push(r);
        }
    }

    let base = rpc.trim_end_matches('/');
    let mut roots: Vec<[u8; 32]> = Vec::new();
    let mut seen: HashSet<[u8; 32]> = HashSet::new();

    // 1. Optional bulk `/note-roots` endpoint if exposed by node.
    if let Ok(val) = http_get_json(&format!("{base}/note-roots")).await {
        let arr_opt = val
            .as_array()
            .or_else(|| val.get("note_roots").and_then(|v| v.as_array()))
            .or_else(|| val.get("known_note_roots").and_then(|v| v.as_array()));
        if let Some(arr) = arr_opt {
            for item in arr.iter().rev().take(MAX_HISTORICAL_ANCHOR_WINDOW) {
                if let Some(r) = item.as_str().and_then(parse_hex32) {
                    push_root(&mut roots, &mut seen, r);
                }
            }
            if !roots.is_empty() {
                return roots;
            }
        }
    }

    // 2. Fallback: `/status` (`known_note_roots` if present, plus trailing up to 16 recent block headers).
    if let Ok(st) = http_get_json(&format!("{base}/status")).await {
        if let Some(arr) = st
            .get("known_note_roots")
            .or_else(|| st.get("note_roots"))
            .and_then(|v| v.as_array())
        {
            for item in arr.iter().rev().take(MAX_HISTORICAL_ANCHOR_WINDOW) {
                if let Some(r) = item.as_str().and_then(parse_hex32) {
                    push_root(&mut roots, &mut seen, r);
                }
            }
        }
        if let Some(tip_r) = st.get("note_root").and_then(|v| v.as_str()).and_then(parse_hex32) {
            push_root(&mut roots, &mut seen, tip_r);
        }
        let tip_h = st.get("height").and_then(|v| v.as_u64()).unwrap_or(0);
        if tip_h > 1 && roots.len() < 2 {
            let start_h = tip_h.saturating_sub(15).max(1);
            for h in (start_h..=tip_h).rev() {
                if let Ok(blk) = http_get_json(&format!("{base}/block/{h}?header_only=true")).await {
                    if let Some(nr) = blk
                        .pointer("/header/note_root")
                        .and_then(|v| v.as_str())
                        .and_then(parse_hex32)
                    {
                        push_root(&mut roots, &mut seen, nr);
                    }
                }
            }
        }
    }
    roots
}

/// Selects a CSPRNG-randomized historical anchor root & matching local `NoteMerklePath` for
/// `leaf_index` from `known_historical_roots` within the 1,024-root consensus window (`PRIVACY-007`).
///
/// Falls back cleanly to the current tip root (`records.len()`) when `known_historical_roots` is
/// empty or only matches the tip root.
pub fn select_randomized_historical_anchor(
    records: &[ShieldedNoteRecord],
    leaf_index: u64,
    known_historical_roots: &[[u8; 32]],
) -> Result<([u8; 32], NoteMerklePath)> {
    let idx = leaf_index as usize;
    ensure!(
        idx < records.len(),
        "note leaf {leaf_index} out of bounds for {} records",
        records.len()
    );
    let commitments: Vec<[u8; 32]> = records.iter().map(|r| r.commitment).collect();

    // Limit historical-root lookup set to the valid 1,024-root window.
    let allowed: HashSet<[u8; 32]> = known_historical_roots
        .iter()
        .take(MAX_HISTORICAL_ANCHOR_WINDOW)
        .copied()
        .filter(|r| *r != [0u8; 32])
        .collect();

    if allowed.len() >= 2 {
        // Incrementally append leaves and capture every prefix length k > leaf_index whose
        // root is present in `allowed`.
        let mut inc_tree = NoteCommitmentTree::new();
        let mut candidates: Vec<(usize, [u8; 32])> = Vec::new();
        for (i, &cm) in commitments.iter().enumerate() {
            let _ = inc_tree.append(cm);
            if i >= idx {
                let r = inc_tree.root();
                if allowed.contains(&r) {
                    candidates.push((i + 1, r));
                }
            }
        }
        if !candidates.is_empty() {
            let rand_word = u64::from_le_bytes(random_bytes::<8>()?);
            let pick = (rand_word as usize) % candidates.len();
            let (chosen_len, chosen_root) = candidates[pick];
            let chosen_tree = NoteCommitmentTree::from_leaves_fast(commitments[..chosen_len].to_vec());
            let merkle_path = chosen_tree
                .merkle_path(leaf_index)
                .ok_or_else(|| anyhow!("failed to build historical Merkle path for leaf {leaf_index}"))?;
            ensure!(
                chosen_tree.root() == chosen_root && merkle_path.compute_root(&commitments[idx]) == chosen_root,
                "historical Merkle path root verification failed for leaf {leaf_index}"
            );
            return Ok((chosen_root, merkle_path));
        }
    }

    // Fallback cleanly to current tip root.
    let tree = NoteCommitmentTree::from_leaves_fast(commitments);
    let anchor_root = tree.root();
    let merkle_path = tree
        .merkle_path(leaf_index)
        .ok_or_else(|| anyhow!("failed to build local Merkle path for leaf {leaf_index}"))?;
    ensure!(
        merkle_path.compute_root(&records[idx].commitment) == anchor_root,
        "local Merkle path root verification failed for leaf {leaf_index}"
    );
    Ok((anchor_root, merkle_path))
}

/// Syncs bulk notes, builds the local `NoteCommitmentTree`, opens `leaf_index` privately on-device,
/// and computes `(spend_note, local_merkle_path, anchor_root)` with randomized historical anchor
/// selection (`PRIVACY-007`) and ZERO `/note-path/` RPC queries (`PRIVACY-001`).
pub async fn sync_and_prepare_spend_leaf(
    rpc: &str,
    wallet: &ShieldedWallet,
    chain_id: u64,
    leaf_index: u64,
) -> Result<(ShieldedNote, NoteMerklePath, [u8; 32])> {
    let (_tree, records) = sync_note_tree_bulk(rpc).await?;
    let rec = records
        .get(leaf_index as usize)
        .ok_or_else(|| anyhow!("note leaf {leaf_index} not found in synced tree ({} leaves)", records.len()))?;
    let spend_note = open_note_compat(wallet, chain_id, &rec.commitment, &rec.encrypted_note)
        .ok_or_else(|| anyhow!("wallet does not own note leaf {leaf_index}"))?;
    let historical_roots = fetch_recent_historical_note_roots(rpc).await;
    let (anchor_root, merkle_path) =
        select_randomized_historical_anchor(&records, leaf_index, &historical_roots)?;
    Ok((spend_note, merkle_path, anchor_root))
}

/// Syncs bulk notes from `from=0&limit=1000` (never leaking an offset!), locates `target_commitment`,
/// opens it locally, and returns `(leaf_index, note, local_merkle_path, anchor_root)` with
/// randomized historical anchor selection (`PRIVACY-001`, `PRIVACY-007`).
pub async fn sync_and_find_commitment(
    rpc: &str,
    wallet: &ShieldedWallet,
    chain_id: u64,
    target_commitment: &[u8; 32],
) -> Result<(u64, ShieldedNote, NoteMerklePath, [u8; 32])> {
    let (_tree, records) = sync_note_tree_bulk(rpc).await?;
    let rec = records
        .iter()
        .find(|r| &r.commitment == target_commitment)
        .ok_or_else(|| anyhow!("target note commitment {} not yet in note tree", hex::encode(target_commitment)))?;
    let note = open_note_compat(wallet, chain_id, &rec.commitment, &rec.encrypted_note)
        .ok_or_else(|| anyhow!("wallet cannot decrypt target note at leaf {}", rec.leaf_index))?;
    let historical_roots = fetch_recent_historical_note_roots(rpc).await;
    let (anchor_root, merkle_path) =
        select_randomized_historical_anchor(&records, rec.leaf_index, &historical_roots)?;
    Ok((rec.leaf_index, note, merkle_path, anchor_root))
}

fn parse_nullifier_value(val: &serde_json::Value) -> Option<[u8; 32]> {
    if let Some(hex_s) = val.as_str() {
        let raw = hex::decode(hex_s.trim_start_matches("0x").trim_start_matches("0X")).ok()?;
        return <[u8; 32]>::try_from(raw).ok();
    }
    if let Some(arr) = val.as_array() {
        if arr.len() == 32 {
            let mut out = [0u8; 32];
            for (i, v) in arr.iter().enumerate() {
                out[i] = u8::try_from(v.as_u64()?).ok()?;
            }
            return Some(out);
        }
    }
    None
}

fn receipt_committed_shielded(receipt: &serde_json::Value) -> bool {
    if receipt
        .get("success")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        return true;
    }
    match receipt.get("gas_paid") {
        Some(serde_json::Value::Number(n)) => n.as_u64().unwrap_or(0) > 0,
        Some(serde_json::Value::String(s)) => s.parse::<u128>().unwrap_or(0) > 0,
        _ => false,
    }
}

fn block_entry_height(blk: &serde_json::Value) -> Option<u64> {
    blk.get("height")
        .and_then(|v| v.as_u64())
        .or_else(|| blk.pointer("/header/height").and_then(|v| v.as_u64()))
}

fn extract_block_nullifiers(blk: &serde_json::Value, spent: &mut HashSet<[u8; 32]>) {
    if let Some(nfs) = blk.get("nullifiers").and_then(|v| v.as_array()) {
        for nf_val in nfs {
            if let Some(arr) = parse_nullifier_value(nf_val) {
                spent.insert(arr);
            }
        }
        return;
    }
    if let Some(txs) = blk.get("txs").and_then(|v| v.as_array()) {
        let receipts = blk.get("receipts").and_then(|v| v.as_array());
        for (idx, tx) in txs.iter().enumerate() {
            // `NETWORK-002`: When full-block receipts are present, exclude pre-execution
            // rejected transactions (`!success && gas_paid == 0`) whose nullifiers were
            // never committed to state.
            if let Some(rcpts) = receipts {
                if !rcpts.get(idx).is_some_and(receipt_committed_shielded) {
                    continue;
                }
            }
            let nfs_opt = tx
                .pointer("/kind/Shielded/nullifiers")
                .or_else(|| tx.pointer("/body/kind/Shielded/nullifiers"))
                .and_then(|v| v.as_array());
            if let Some(nfs) = nfs_opt {
                for nf_val in nfs {
                    if let Some(arr) = parse_nullifier_value(nf_val) {
                        spent.insert(arr);
                    }
                }
            }
        }
    }
}

/// Collects spent nullifiers in bulk using batched `GET /blocks?from=...&to=...`
/// (`fields=nullifiers` up to 1,000 blocks/request when supported, falling back cleanly
/// to `witnesses=false` 50-block batches with adaptive halving on 413) — zero per-note
/// `/nullifier/{nf}` RPC probes (`PRIVACY-001`, `QS-4`, `NETWORK-002`).
pub async fn collect_spent_nullifiers_bulk(
    rpc: &str,
    from_height: u64,
    to_height: u64,
) -> Result<HashSet<[u8; 32]>> {
    let base = rpc.trim_end_matches('/');
    let mut spent = HashSet::new();
    let start = from_height.max(1);
    if to_height < start {
        return Ok(spent);
    }

    let mut cursor = start;
    let mut use_nullifiers_projection = true;
    let mut batch_size: u64 = 1000;

    while cursor <= to_height {
        let end = cursor.saturating_add(batch_size.saturating_sub(1)).min(to_height);
        let url = if use_nullifiers_projection {
            format!("{base}/blocks?from={cursor}&to={end}&fields=nullifiers")
        } else {
            format!("{base}/blocks?from={cursor}&to={end}&witnesses=false")
        };

        match http_get_json(&url).await {
            Ok(resp) => {
                if let Some(blocks) = resp.get("blocks").and_then(|v| v.as_array()) {
                    // `NETWORK-002`: Never silently skip missing/truncated blocks!
                    ensure!(
                        !blocks.is_empty(),
                        "NETWORK-002: RPC /blocks returned 0 blocks for range {cursor}..={end} (truncated or incomplete nullifier sync)"
                    );
                    // Older nodes ignore unknown query params and return full block objects; detect and clamp batch size.
                    if use_nullifiers_projection
                        && blocks
                            .first()
                            .is_some_and(|b| b.get("nullifiers").is_none())
                    {
                        use_nullifiers_projection = false;
                        batch_size = 50;
                    }
                    let mut expected_h = cursor;
                    for blk in blocks {
                        let Some(h) = block_entry_height(blk) else {
                            bail!(
                                "NETWORK-002: RPC /blocks entry missing height while syncing range {cursor}..={end}"
                            );
                        };
                        ensure!(
                            h == expected_h,
                            "NETWORK-002: RPC /blocks height discontinuity: expected block {expected_h}, got {h}"
                        );
                        extract_block_nullifiers(blk, &mut spent);
                        expected_h = expected_h.saturating_add(1);
                    }
                    // Advance only through the contiguous blocks actually received (never skipping a truncated tail!).
                    cursor = expected_h;
                    continue;
                }
                // Fallback if a custom mock does not return a `blocks` array
                let blk = http_get_json(&format!("{base}/block/{cursor}")).await?;
                if let Some(h) = block_entry_height(&blk) {
                    ensure!(
                        h == cursor,
                        "NETWORK-002: RPC /block/{cursor} returned mismatched height {h}"
                    );
                }
                extract_block_nullifiers(&blk, &mut spent);
                cursor = cursor.saturating_add(1);
            }
            Err(err) => {
                let msg = err.to_string();
                if use_nullifiers_projection && (msg.contains("400") || msg.contains("413") || msg.contains("exceeds maximum")) {
                    use_nullifiers_projection = false;
                    batch_size = 50;
                    continue;
                }
                if batch_size > 1 && (msg.contains("413") || msg.contains("too large") || msg.contains("exceeds maximum")) {
                    batch_size = (batch_size / 2).max(1);
                    continue;
                }
                if batch_size == 1 {
                    let blk = http_get_json(&format!("{base}/block/{cursor}")).await?;
                    if let Some(h) = block_entry_height(&blk) {
                        ensure!(
                            h == cursor,
                            "NETWORK-002: RPC /block/{cursor} returned mismatched height {h}"
                        );
                    }
                    extract_block_nullifiers(&blk, &mut spent);
                    cursor = cursor.saturating_add(1);
                    continue;
                }
                return Err(err);
            }
        }
    }
    Ok(spent)
}

/// Parameters for constructing a randomized, privacy-hardened shielded transaction (`PRIVACY-007`).
pub struct ShieldedTxBuildParams<'a> {
    pub wallet: &'a ShieldedWallet,
    pub chain_id: u64,
    pub genesis_hash: [u8; 32],
    pub anchor_root: [u8; 32],
    pub spend_inputs: [SpendWitness; 2],
    pub outputs: [(ShieldedNote, EncryptedNote); 2],
    pub attached_value: u128,
    pub disclosed_value: Option<u128>,
    pub fee: u128,
    pub gas_limit: u64,
    pub gas_price: u128,
    pub target_contract: Option<Address>,
    pub deploy_salt: Option<[u8; 32]>,
    pub tag_salt: Option<[u8; 32]>,
    pub payload: Vec<u8>,
}

/// Builds and STARK-proves a shielded transaction with CSPRNG-randomized output ordering
/// (`randomize_shielded_outputs`) and input ordering (`randomize_spend_inputs`), eliminating
/// deterministic `[recipient, change]` slot fingerprinting (`PRIVACY-007`), under V17 defaults.
pub fn build_randomized_shielded_tx(params: ShieldedTxBuildParams<'_>) -> Result<TxEnvelope> {
    build_randomized_shielded_tx_for_protocol(params, 17)
}

/// Protocol-version-aware variant of [`build_randomized_shielded_tx`] (`G2.1` / `PQ-010`).
pub fn build_randomized_shielded_tx_for_protocol(
    params: ShieldedTxBuildParams<'_>,
    protocol_version: u32,
) -> Result<TxEnvelope> {
    let [in_a, in_b] = params.spend_inputs;
    let ([sw0, sw1], _swapped_in) = randomize_spend_inputs(in_a, in_b)?;
    let nf0 = params.wallet.nullifier_for(&sw0.note);
    let nf1 = params.wallet.nullifier_for(&sw1.note);

    let [out_a, out_b] = params.outputs;
    let ([note0, note1], [enc0, enc1], _swapped_out) =
        randomize_shielded_outputs(out_a, out_b)?;

    let val_blinding = random_bytes::<32>()?;
    let val_cm = compute_value_commitment(params.attached_value, &val_blinding);
    let scope_addr = params.target_contract.unwrap_or(Address::ZERO);
    let caller_tag = params.wallet.derive_caller_tag(&scope_addr, params.tag_salt);

    let body = TxBody {
        chain_id: params.chain_id,
        gas_limit: params.gas_limit,
        gas_price: params.gas_price,
        read_set: vec![],
        write_set: vec![],
        kind: TxKind::Shielded(ShieldedTxBody {
            anchor_root: params.anchor_root,
            nullifiers: vec![nf0, nf1],
            output_commitments: vec![note0.commitment(), note1.commitment()],
            encrypted_notes: vec![enc0, enc1],
            attached_value_commitment: val_cm,
            disclosed_value: params.disclosed_value,
            has_mode_b_deposit: false,
            fee: params.fee,
            caller_tag,
            target_contract: params.target_contract,
            deploy_salt: params.deploy_salt,
            payload: params.payload,
            fee_sponsor: None,
        }),
    };
    let pub_inputs = body
        .shielded_public_inputs_for_protocol(params.genesis_hash, protocol_version)
        .ok_or_else(|| anyhow!("failed to build shielded public inputs"))?;
    let proof = StarkShieldedEngine::prove_for_protocol(
        params.wallet,
        &[sw0, sw1],
        &[note0, note1],
        params.attached_value,
        &val_blinding,
        params.tag_salt,
        &pub_inputs,
        protocol_version,
    )?;
    Ok(TxEnvelope {
        body,
        witness: TxWitness::Shielded(proof),
    })
}

/// `PQ-005`: Single-open `O_NOFOLLOW` + `fstat` secret file reader (zero TOCTOU between
/// symlink/mode checks and reading bytes!).
pub(crate) fn read_secret_file_bytes(
    path: &Path,
    label: &str,
) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    use std::io::Read;
    use zeroize::Zeroizing;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(target_os = "macos")]
        {
            opts.custom_flags(0x0100); // O_NOFOLLOW
        }
        #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
        {
            opts.custom_flags(0o100000); // O_NOFOLLOW on ARM/AArch64 Linux
        }
        #[cfg(all(
            target_os = "linux",
            not(any(target_arch = "aarch64", target_arch = "arm"))
        ))]
        {
            opts.custom_flags(0o400000); // O_NOFOLLOW on x86_64/other Linux
        }
    }
    let mut file = opts.open(path).with_context(|| {
        format!(
            "PRIVACY-004/PQ-005: failed to open {label} {} without following symlinks",
            path.display()
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = file.metadata().with_context(|| {
            format!(
                "PRIVACY-004/PQ-005: failed to fstat {label} {}",
                path.display()
            )
        })?;
        ensure!(
            meta.file_type().is_file(),
            "PRIVACY-004/PQ-005: {label} {} must be a regular file (symlinks/FIFOs rejected)",
            path.display()
        );
        let mode = meta.permissions().mode() & 0o777;
        ensure!(
            mode & 0o077 == 0,
            "PRIVACY-004/PQ-005: refusing to read {label} {} with permissive mode {:04o}; run `chmod 0600 {}`",
            path.display(),
            mode,
            path.display()
        );
    }
    let mut buf = Zeroizing::new(Vec::new());
    file.read_to_end(&mut buf)
        .with_context(|| format!("failed to read {label} {}", path.display()))?;
    Ok(buf)
}

/// Loads a 32-byte seed from `--seed-file` (single-open `O_NOFOLLOW` + `fstat` `0600` check!),
/// `--seed-stdin`, or a fallback hex string (`NETWORK-016` / `PQ-005`), returning zeroized raw bytes.
pub fn load_seed_bytes_secure(
    seed_file: Option<&Path>,
    seed_stdin: bool,
    seed_hex_opt: Option<&str>,
    argv_flag_name: &str,
) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>> {
    use zeroize::Zeroizing;
    let sources = usize::from(seed_file.is_some())
        + usize::from(seed_stdin)
        + usize::from(seed_hex_opt.is_some_and(|s| !s.trim().is_empty()));
    if sources == 0 {
        return Ok(None);
    }
    if sources > 1 {
        bail!("specify at most one seed input source (--seed-file, --seed-stdin, or env/seed-hex)");
    }
    if let Some(path) = seed_file {
        let raw_bytes = read_secret_file_bytes(path, "seed file")?;
        let raw = Zeroizing::new(
            String::from_utf8(raw_bytes.to_vec())
                .with_context(|| format!("seed file {} must be valid UTF-8", path.display()))?,
        );
        let clean = raw.trim().trim_start_matches("0x").trim_start_matches("0X");
        let bytes = Zeroizing::new(hex::decode(clean).context("invalid hex in --seed-file")?);
        return Ok(Some(bytes));
    }
    if seed_stdin {
        use std::io::Read;
        let mut buf = Zeroizing::new(String::new());
        std::io::stdin()
            .take(256)
            .read_to_string(&mut buf)
            .context("failed to read seed hex from stdin")?;
        let clean = buf.trim().trim_start_matches("0x").trim_start_matches("0X");
        let bytes = Zeroizing::new(hex::decode(clean).context("invalid hex on stdin")?);
        return Ok(Some(bytes));
    }
    if let Some(sh) = seed_hex_opt {
        let trimmed = sh.trim();
        if !trimmed.is_empty() {
            let passed_on_argv = std::env::args().any(|a| {
                a == argv_flag_name || a.starts_with(&format!("{argv_flag_name}="))
            });
            if passed_on_argv {
                eprintln!(
                    "DEPRECATION / SECURITY WARNING (NETWORK-016): `{argv_flag_name}` passed via CLI argv \
                     is exposed in process listings (`ps aux`) and shell history! Use `--seed-file` (mode 0600), \
                     `--seed-stdin`, or an environment variable instead."
                );
            }
            let clean = trimmed.trim_start_matches("0x").trim_start_matches("0X");
            let bytes = Zeroizing::new(
                hex::decode(clean).with_context(|| format!("invalid hex in {argv_flag_name}"))?,
            );
            return Ok(Some(bytes));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use fort_crypto::{ShieldedProofVerifier, StarkShieldedEngine, NATIVE_FORT_ASSET_ID};
    use http_body_util::Full;
    use std::sync::{Arc, Mutex};

    #[tokio::test]
    async fn privacy001_bulk_note_sync_emits_zero_single_item_or_note_path_probes() {
        let alice = ShieldedWallet::generate().unwrap();
        let bob = ShieldedWallet::generate().unwrap();

        // Populate 5 notes in mock RPC; Alice owns leaf #3 (v2 encrypted note!)
        let mut records = Vec::new();
        let mut commitments = Vec::new();
        for idx in 0..5u64 {
            let (note, enc) = if idx == 3 {
                EncryptedNote::seal_v2(
                    &alice.payment_address(),
                    4314,
                    500_000_000_000,
                    NATIVE_FORT_ASSET_ID,
                    b"alice-v2",
                )
                .unwrap()
            } else {
                EncryptedNote::seal(
                    &bob.payment_address(),
                    100_000,
                    NATIVE_FORT_ASSET_ID,
                    b"bob-decoy",
                )
                .unwrap()
            };
            let cm = note.commitment();
            commitments.push(cm);
            records.push(ShieldedNoteRecord {
                leaf_index: idx,
                commitment: cm,
                encrypted_note: enc,
            });
        }
        let expected_tree = NoteCommitmentTree::from_leaves_fast(commitments);
        let records_arc = Arc::new(records);
        let captured_requests: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let reqs_srv = captured_requests.clone();
        let recs_srv = records_arc.clone();
        let server_task = tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let reqs_c = reqs_srv.clone();
                let recs_c = recs_srv.clone();
                tokio::spawn(async move {
                    let io = hyper_util::rt::TokioIo::new(stream);
                    let svc = hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                        let reqs_c = reqs_c.clone();
                        let recs_c = recs_c.clone();
                        async move {
                            let pq = req
                                .uri()
                                .path_and_query()
                                .map(|x| x.as_str().to_string())
                                .unwrap_or_default();
                            reqs_c.lock().unwrap().push(pq.clone());
                            if req.uri().path() == "/notes" {
                                let query = req.uri().query().unwrap_or("");
                                let mut from = 0usize;
                                let mut limit = 100usize;
                                for kv in query.split('&') {
                                    if let Some(v) = kv.strip_prefix("from=") {
                                        from = v.parse().unwrap_or(0);
                                    } else if let Some(v) = kv.strip_prefix("limit=") {
                                        limit = v.parse().unwrap_or(100);
                                    }
                                }
                                let slice: Vec<_> =
                                    recs_c.iter().skip(from).take(limit).cloned().collect();
                                let body = serde_json::to_vec(&slice).unwrap();
                                return Ok::<_, std::convert::Infallible>(
                                    hyper::Response::builder()
                                        .status(200)
                                        .header("content-type", "application/json")
                                        .body(Full::new(Bytes::from(body)))
                                        .unwrap(),
                                );
                            }
                            Ok(hyper::Response::builder()
                                .status(404)
                                .body(Full::new(Bytes::from_static(b"{}")))
                                .unwrap())
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, svc)
                        .await;
                });
            }
        });

        let rpc = format!("http://{addr}");
        let (spend_note, merkle_path, anchor_root) =
            sync_and_prepare_spend_leaf(&rpc, &alice, 4314, 3)
                .await
                .unwrap();

        assert_eq!(spend_note.value, 500_000_000_000);
        assert_eq!(anchor_root, expected_tree.root());
        assert_eq!(merkle_path, expected_tree.merkle_path(3).unwrap());

        // Verify ZERO targeted /note-path/, /nullifier/, or single-leaf /notes?from=3&limit=1 probes!
        let reqs = captured_requests.lock().unwrap().clone();
        assert!(!reqs.is_empty());
        assert!(reqs.iter().any(|r| r == "/notes?from=0&limit=1000"));
        for r in &reqs {
            assert!(
                !r.contains("/note-path/"),
                "PRIVACY-001 violation: emitted forbidden /note-path/ query: {r}"
            );
            assert!(
                !r.contains("/nullifier/"),
                "PRIVACY-001 violation: emitted forbidden /nullifier/ query: {r}"
            );
            assert!(
                !r.contains("limit=1&") && !r.ends_with("limit=1"),
                "PRIVACY-001 violation: emitted single-item limit=1 query: {r}"
            );
            assert!(
                r == "/notes?from=0&limit=1000"
                    || r == "/note-roots"
                    || r == "/status"
                    || (r.starts_with("/block/") && r.ends_with("?header_only=true")),
                "PRIVACY-001 violation: unexpected non-bulk RPC query: {r}"
            );
        }

        // Build and prove a real shielded tx using the locally computed Merkle path!
        let (out_recip, enc_recip) = seal_recipient_input(
            &bob.payment_address().to_forts3().unwrap(),
            4314,
            100_000_000_000,
            NATIVE_FORT_ASSET_ID,
            b"private-send",
            true,
        )
        .unwrap();
        let (out_chg, enc_chg) = seal_note_for_recipient(
            &alice.payment_address(),
            4314,
            350_000_000_000,
            NATIVE_FORT_ASSET_ID,
            b"change",
            true,
        )
        .unwrap();
        let (dummy, _) = alice.dummy_spend().unwrap();
        let genesis_hash = fort_node::default_genesis_hash(4314);
        let env = build_randomized_shielded_tx(ShieldedTxBuildParams {
            wallet: &alice,
            chain_id: 4314,
            genesis_hash,
            anchor_root,
            spend_inputs: [SpendWitness::real(spend_note, merkle_path), dummy],
            outputs: [(out_recip, enc_recip), (out_chg, enc_chg)],
            attached_value: 0,
            disclosed_value: None,
            fee: 50_000_000_000,
            gas_limit: 200_000,
            gas_price: STANDARD_SHIELDED_GAS_PRICE,
            target_contract: None,
            deploy_salt: None,
            tag_salt: Some(random_bytes::<32>().unwrap()),
            payload: vec![],
        })
        .unwrap();
        let pub_in = env.body.shielded_public_inputs(genesis_hash).unwrap();
        let TxWitness::Shielded(ref proof) = env.witness else {
            panic!("expected shielded proof");
        };
        assert!(StarkShieldedEngine.verify(&pub_in, proof));
        assert_eq!(env.body.gas_price, STANDARD_SHIELDED_GAS_PRICE);

        server_task.abort();
    }

    #[test]
    fn privacy002_007_008_and_pq009_010_cli_privacy_primitives() {
        let master = [0x5Au8; 32];
        let w_v2 = ShieldedWallet::from_master_seed_v2(&master).unwrap();
        let w_v1 = ShieldedWallet::from_master_seed(&master).unwrap();
        assert_ne!(w_v2.spend_key, w_v1.spend_key);

        // PRIVACY-008: Two aliases derive distinct unlinkable ML-DSA-65 ownerPk keys.
        let alias1 = w_v2.derive_alias_identity_key(b"alice.fort").unwrap();
        let alias2 = w_v2.derive_alias_identity_key(b"dao.fort").unwrap();
        assert_ne!(alias1.pubkey, alias2.pubkey);
        assert_ne!(alias1.pubkey, w_v2.identity_key.pubkey);

        // PQ-009 + PRIVACY-002 + FIP-118: seal_recipient_input with forts3: opens via open_note_compat on v4 & v3.
        let forts3 = w_v2.payment_address().to_forts3().unwrap();
        let (n_v2, e_v2) =
            seal_recipient_input(&forts3, 4314, 12345, NATIVE_FORT_ASSET_ID, b"v2", true).unwrap();
        assert_eq!(open_note_compat(&w_v2, 4314, &n_v2.commitment(), &e_v2), Some(n_v2.clone()));
        assert!(open_note_compat(&w_v2, 4134, &n_v2.commitment(), &e_v2).is_none());

        let (n_v1, e_v1) =
            seal_recipient_input(&forts3, 4314, 67890, NATIVE_FORT_ASSET_ID, b"v1", false).unwrap();
        assert_eq!(open_note_compat(&w_v2, 4314, &n_v1.commitment(), &e_v1), Some(n_v1));

        // PRIVACY-007: Output ordering is statistically randomized across 100 trials.
        let mut recip_at_slot0 = 0usize;
        for _ in 0..100 {
            let (nr, er) = EncryptedNote::seal(&w_v2.payment_address(), 10, NATIVE_FORT_ASSET_ID, b"r").unwrap();
            let (nc, ec) = EncryptedNote::seal(&w_v2.payment_address(), 20, NATIVE_FORT_ASSET_ID, b"c").unwrap();
            let cm_r = nr.commitment();
            let ([o0, _o1], _, _) = randomize_shielded_outputs((nr, er), (nc, ec)).unwrap();
            if o0.commitment() == cm_r {
                recip_at_slot0 += 1;
            }
        }
        assert!(
            (20..=80).contains(&recip_at_slot0),
            "PRIVACY-007: expected uniform randomization, got {recip_at_slot0}/100 at slot 0"
        );
    }

    #[test]
    fn network016_seed_file_rejects_world_readable_and_accepts_0600() {
        let dir = std::env::temp_dir().join(format!(
            "fort-seed-file-test-{}",
            hex::encode(random_bytes::<8>().unwrap())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("seed.hex");
        std::fs::write(&path, "11".repeat(32)).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(
                load_seed_bytes_secure(Some(&path), false, None, "--seed-hex").is_err(),
                "NETWORK-016: 0644 seed file MUST be rejected"
            );
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        let loaded = load_seed_bytes_secure(Some(&path), false, None, "--seed-hex")
            .unwrap()
            .unwrap();
        assert_eq!(loaded.as_slice(), &[0x11u8; 32]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn privacy007_historical_anchor_randomization_selects_valid_prefix_roots_and_falls_back_cleanly() {
        let alice = ShieldedWallet::generate().unwrap();
        let mut records = Vec::new();
        let mut inc_tree = NoteCommitmentTree::new();
        let mut prefix_roots = Vec::new();
        for idx in 0..5u64 {
            let (note, enc) = EncryptedNote::seal(
                &alice.payment_address(),
                1000 + idx as u128,
                NATIVE_FORT_ASSET_ID,
                b"hist",
            )
            .unwrap();
            let cm = note.commitment();
            let _ = inc_tree.append(cm);
            prefix_roots.push(inc_tree.root());
            records.push(ShieldedNoteRecord {
                leaf_index: idx,
                commitment: cm,
                encrypted_note: enc,
            });
        }
        // Historical anchors recorded at blocks ending at leaves 2, 4, and 5 (tip).
        let historical = vec![prefix_roots[1], prefix_roots[3], prefix_roots[4]];
        let mut picked_roots = HashSet::new();
        for _ in 0..60 {
            let (anchor, mp) =
                select_randomized_historical_anchor(&records, 1, &historical).unwrap();
            assert!(historical.contains(&anchor));
            assert_eq!(mp.compute_root(&records[1].commitment), anchor);
            picked_roots.insert(anchor);
        }
        assert!(
            picked_roots.len() >= 2,
            "PRIVACY-007: expected randomized historical anchor selection across valid prefix roots, got only {} distinct root(s)",
            picked_roots.len()
        );

        // Leaf 4 only exists in prefix_roots[4]; earlier roots MUST NEVER be selected for leaf 4!
        let (anchor4, mp4) =
            select_randomized_historical_anchor(&records, 4, &historical).unwrap();
        assert_eq!(anchor4, prefix_roots[4]);
        assert_eq!(mp4.compute_root(&records[4].commitment), prefix_roots[4]);

        // Empty historical roots falls back cleanly to tip root.
        let (fallback_root, fallback_mp) =
            select_randomized_historical_anchor(&records, 1, &[]).unwrap();
        assert_eq!(fallback_root, prefix_roots[4]);
        assert_eq!(mp4.compute_root(&records[4].commitment), prefix_roots[4]);
        assert_eq!(fallback_mp.compute_root(&records[1].commitment), prefix_roots[4]);
    }

    #[test]
    fn qs4_extract_block_nullifiers_supports_compact_and_full_block_shapes() {
        let mut spent = HashSet::new();
        let nf1 = [0x11u8; 32];
        let nf2 = [0x22u8; 32];
        let nf3 = [0x33u8; 32];

        // Compact `GET /blocks?fields=nullifiers` projection
        let compact = serde_json::json!({
            "height": 10,
            "nullifiers": [format!("0x{}", hex::encode(nf1))]
        });
        extract_block_nullifiers(&compact, &mut spent);
        assert!(spent.contains(&nf1));

        // Standard `GET /blocks?witnesses=false` TxBody shape
        let body_shape = serde_json::json!({
            "header": { "height": 11 },
            "txs": [{
                "kind": {
                    "Shielded": {
                        "nullifiers": [format!("0x{}", hex::encode(nf2))]
                    }
                }
            }]
        });
        extract_block_nullifiers(&body_shape, &mut spent);
        assert!(spent.contains(&nf2));

        // Full `TxEnvelope` byte-array shape
        let env_shape = serde_json::json!({
            "txs": [{
                "body": {
                    "kind": {
                        "Shielded": {
                            "nullifiers": [nf3.to_vec()]
                        }
                    }
                }
            }]
        });
        extract_block_nullifiers(&env_shape, &mut spent);
        assert!(spent.contains(&nf3));
        assert_eq!(spent.len(), 3);
    }
}
