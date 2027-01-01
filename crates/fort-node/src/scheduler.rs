//! Parallel Transaction Scheduler & Deterministic Block Executor.
//!
//! Execution pipeline per block:
//! 1. **Parallel Pre-Verification:** Batch-verifies all ML-DSA-65 / ML-DSA-87 / SLH-DSA signatures
//!    and `ShieldedProof`s concurrently across CPU cores via `rayon` BEFORE Wasm VM execution.
//! 2. **Conflict-Free Wave Partitioning:** Groups transactions with disjoint state footprints
//!    (`read_set`, `write_set`, target contract, public accounts, nullifiers) into parallel waves.
//! 3. **Concurrent Pooled `.cwasm` Execution:** Executes all transactions in a wave concurrently
//!    across pooled `solid-core` Wasmtime slots (`futures::future::join_all`), enforcing strict
//!    `AccessScope` (`[C-03]`) and balance-checked contract shielded payouts (`[C-02]`), then
//!    merging their `StateWriteBatch`es deterministically in canonical tx order.
//! 4. **Single-Commit Pipelined State Root:** Commits `BlockOverlay` once per block to produce
//!    verifiable `state_root`, `accounts_root`, `note_root`, and `nullifier_root`.

use crate::fee::LocalFeeMarket;
use crate::types::{
    ProposerTipNote, TxEnvelope, TxKind, TxReceipt, TxWitness, CONTRACT_DEPLOY_BASE_GAS,
    MAX_TX_GAS, NATIVE_TRANSFER_FLAT_GAS, SHIELDED_TRANSFER_FLAT_GAS,
};
use anyhow::Result;
use fort_crypto::{
    verify_signature, Address, PqFuelSchedule, ShieldedPaymentAddress, SigAlg,
    StarkShieldedEngine,
};
use fort_state::{
    block_timestamp_to_due_slot, AccessScope, BlockOverlay, ContractCustodyState,
    DeferredEventLog, DeferredExecutionReceipt, StateProvider, StateRoots, StateSnapshot,
    StateWriteBatch, DEFERRED_FEE_PER_FUEL, MAX_DEFERRED_GAS_PER_BLOCK, MAX_DEFERRED_PER_BLOCK,
};
use fort_vm::{ChainCallContext, FortVm, VmStatus};
use futures::future::join_all;
use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
enum ResourceKey {
    Account(Address),
    ContractStorage(Address, Vec<u8>),
    ContractWhole(Address),
    ContractWholeRead(Address),
    Nullifier([u8; 32]),
    /// Serializes concurrent FIP-103 transactions sharing the same sponsor across waves (`[NODE-C02]`).
    Sponsor([u8; 32]),
    /// Global sponsor-table lock (`MONETARY-001`): writes acquired whenever a tx can mutate
    /// `L1_SPONSOR_REG` (via `FORT103F`/`FORT103R` or `FortitudeGrantsDAO`) so no `Restricted`
    /// sponsored tx (`reads: AllSponsors`) can execute in the same wave.
    AllSponsors,
    /// Serializes contract deployments against contract calls and `delegate-call` account reads (`[VM-01]`).
    DeploymentBarrier,
}

struct TxFootprint {
    reads: HashSet<ResourceKey>,
    writes: HashSet<ResourceKey>,
}

fn compute_footprint(tx: &TxEnvelope) -> TxFootprint {
    let mut reads = HashSet::new();
    let mut writes = HashSet::new();

    for rk in &tx.body.read_set {
        if rk.key.is_empty() {
            reads.insert(ResourceKey::ContractWholeRead(rk.contract));
        } else {
            reads.insert(ResourceKey::ContractStorage(rk.contract, rk.key.clone()));
        }
    }
    for wk in &tx.body.write_set {
        if wk.key.is_empty() || wk.key == fort_state::custody_state_key(&wk.contract) {
            writes.insert(ResourceKey::ContractWhole(wk.contract));
            writes.insert(ResourceKey::Account(wk.contract));
        } else {
            writes.insert(ResourceKey::ContractStorage(wk.contract, wk.key.clone()));
            reads.insert(ResourceKey::Account(wk.contract));
            let (sys_addr, sys_key) = fort_state::pending_creator_init_key(&wk.contract);
            reads.insert(ResourceKey::ContractStorage(sys_addr, sys_key));
        }
        // `MONETARY-001`: Any declared write touching `L1_SPONSOR_REG` or `FortitudeGrantsDAO`
        // MUST acquire global `DeploymentBarrier` + `AllSponsors` write locks (and Pool 1..=4
        // `FORT101V` vesting locks for `GrantsDAO`), closing cross-contract `FORT103R`/`FORT103F`
        // wave races under `Restricted`/`RestrictedMulti` scopes!
        if fort_state::is_fip103_sponsor_registry(&wk.contract) {
            writes.insert(ResourceKey::DeploymentBarrier);
            writes.insert(ResourceKey::AllSponsors);
        }
        if fort_state::treasury::is_monetary_policy_chain(tx.body.chain_id)
            && fort_state::is_fip116_grants_dao_address(tx.body.chain_id, &wk.contract)
        {
            writes.insert(ResourceKey::DeploymentBarrier);
            writes.insert(ResourceKey::AllSponsors);
            let reg_addr = fort_state::treasury::grexie_authority_registry_address_for_chain(
                tx.body.chain_id,
            );
            let bty_addr =
                fort_state::treasury::bug_bounty_proxy_address_for_chain(tx.body.chain_id);
            reads.insert(ResourceKey::Account(reg_addr));
            reads.insert(ResourceKey::ContractWholeRead(reg_addr));
            writes.insert(ResourceKey::Account(bty_addr));
            writes.insert(ResourceKey::ContractWhole(bty_addr));
            for role in 1u8..=4 {
                let v_addr = fort_state::treasury::vesting_contract_address_for_chain(
                    tx.body.chain_id,
                    role,
                );
                writes.insert(ResourceKey::Account(v_addr));
                writes.insert(ResourceKey::ContractWhole(v_addr));
            }
        }
        if fort_state::treasury::is_monetary_policy_chain(tx.body.chain_id)
            && fort_state::is_fip120_bug_bounty_address(tx.body.chain_id, &wk.contract)
        {
            let reg_addr = fort_state::treasury::grexie_authority_registry_address_for_chain(
                tx.body.chain_id,
            );
            let dao_addr = fort_state::treasury::dao_treasury_address_for_chain(tx.body.chain_id);
            let v3_addr =
                fort_state::treasury::vesting_contract_address_for_chain(tx.body.chain_id, 3);
            writes.insert(ResourceKey::DeploymentBarrier);
            reads.insert(ResourceKey::Account(reg_addr));
            reads.insert(ResourceKey::ContractWholeRead(reg_addr));
            writes.insert(ResourceKey::Account(v3_addr));
            writes.insert(ResourceKey::ContractWhole(v3_addr));
            writes.insert(ResourceKey::Account(dao_addr));
            writes.insert(ResourceKey::ContractWhole(dao_addr));
        }
        if fort_state::treasury::is_monetary_policy_chain(tx.body.chain_id)
            && fort_state::is_grexie_authority_registry_address(tx.body.chain_id, &wk.contract)
        {
            writes.insert(ResourceKey::DeploymentBarrier);
            writes.insert(ResourceKey::Account(wk.contract));
            writes.insert(ResourceKey::ContractWhole(wk.contract));
        }
    }

    match &tx.body.kind {
        TxKind::Shielded(s) => {
            for nf in &s.nullifiers {
                writes.insert(ResourceKey::Nullifier(*nf));
            }
            if let Some(ref sp) = s.fee_sponsor {
                writes.insert(ResourceKey::Sponsor(sp.sponsor_id));
                // `MONETARY-001`: Sponsored txs read-lock global `AllSponsors` so they still
                // parallelize with each other across distinct sponsors while serializing strictly
                // behind any tx mutating `L1_SPONSOR_REG` or `GrantsDAO`.
                reads.insert(ResourceKey::AllSponsors);
            }
            if s.deploy_salt.is_some() {
                // Contract deployment serializes cleanly against any delegate-call / contract call (`[VM-01]`).
                writes.insert(ResourceKey::DeploymentBarrier);
            }
            if let Some(target) = s.target_contract {
                reads.insert(ResourceKey::DeploymentBarrier);
                // `FIP-101` / `FIP-116`: Canonical `FortitudeGrantsDAO` auto-claims outstanding
                // vesting from Pools 1..=4, and can bridge into `L1_SPONSOR_REG`, so serialize against
                // direct `TreasuryVesting` calls and sponsored transactions (`MONETARY-001`).
                if fort_state::treasury::is_monetary_policy_chain(tx.body.chain_id) {
                    let cid = tx.body.chain_id;
                    let reg_addr =
                        fort_state::treasury::grexie_authority_registry_address_for_chain(cid);
                    let bty_addr = fort_state::treasury::bug_bounty_proxy_address_for_chain(cid);
                    let dao_addr = fort_state::treasury::dao_treasury_address_for_chain(cid);
                    let v0_addr = fort_state::treasury::vesting_contract_address_for_chain(cid, 0);
                    let v3_addr = fort_state::treasury::vesting_contract_address_for_chain(cid, 3);
                    let liq_addr = fort_state::treasury::liquidity_pool_address_for_chain(cid);
                    let adv_addr = fort_state::treasury::advisory_pool_address_for_chain(cid);
                    let inv_addr = fort_state::treasury::investor_pool_address_for_chain(cid);
                    if target == dao_addr {
                        writes.insert(ResourceKey::DeploymentBarrier);
                        writes.insert(ResourceKey::AllSponsors);
                        reads.insert(ResourceKey::Account(reg_addr));
                        reads.insert(ResourceKey::ContractWholeRead(reg_addr));
                        writes.insert(ResourceKey::Account(bty_addr));
                        writes.insert(ResourceKey::ContractWhole(bty_addr));
                        for role in 1u8..=4 {
                            let v_addr =
                                fort_state::treasury::vesting_contract_address_for_chain(cid, role);
                            writes.insert(ResourceKey::Account(v_addr));
                            writes.insert(ResourceKey::ContractWhole(v_addr));
                        }
                    } else if target == bty_addr {
                        writes.insert(ResourceKey::DeploymentBarrier);
                        reads.insert(ResourceKey::Account(reg_addr));
                        reads.insert(ResourceKey::ContractWholeRead(reg_addr));
                        writes.insert(ResourceKey::Account(v3_addr));
                        writes.insert(ResourceKey::ContractWhole(v3_addr));
                        writes.insert(ResourceKey::Account(dao_addr));
                        writes.insert(ResourceKey::ContractWhole(dao_addr));
                    } else if target == reg_addr {
                        writes.insert(ResourceKey::DeploymentBarrier);
                        writes.insert(ResourceKey::Account(reg_addr));
                        writes.insert(ResourceKey::ContractWhole(reg_addr));
                    } else if target == v3_addr {
                        writes.insert(ResourceKey::Account(bty_addr));
                        writes.insert(ResourceKey::ContractWhole(bty_addr));
                        writes.insert(ResourceKey::Account(dao_addr));
                        writes.insert(ResourceKey::ContractWhole(dao_addr));
                    } else if target == v0_addr
                        || target == liq_addr
                        || target == adv_addr
                        || target == inv_addr
                    {
                        reads.insert(ResourceKey::Account(reg_addr));
                        reads.insert(ResourceKey::ContractWholeRead(reg_addr));
                    }
                }
                if fort_state::is_fip103_sponsor_registry(&target) {
                    writes.insert(ResourceKey::DeploymentBarrier);
                    writes.insert(ResourceKey::AllSponsors);
                    if let Ok(parsed) = fort_state::parse_fip103_sponsor_fund_payload_v2(&s.payload)
                    {
                        writes.insert(ResourceKey::Sponsor(parsed.sponsor_id));
                    } else if let Ok(parsed) =
                        fort_state::parse_fip103_sponsor_reclaim_payload(&s.payload)
                    {
                        writes.insert(ResourceKey::Sponsor(parsed.sponsor_id));
                        writes.insert(ResourceKey::Account(parsed.target_contract));
                        writes.insert(ResourceKey::ContractWhole(parsed.target_contract));
                    }
                }
                // Protocol V12 creator-only `init` (0x00000000): always serialize reads/writes on
                // `(Address::ZERO, pending_creator_init_key(target))` so two `init` calls (or an
                // `init` + post-init call) with disjoint FIP-2930 access lists never race in the same wave.
                let (sys_addr, sys_key) = fort_state::pending_creator_init_key(&target);
                reads.insert(ResourceKey::ContractStorage(sys_addr, sys_key.clone()));
                let is_init_call =
                    s.payload.len() >= 4 && s.payload[..4] == fort_crypto::INIT_SELECTOR;
                if is_init_call {
                    writes.insert(ResourceKey::ContractStorage(sys_addr, sys_key));
                    writes.insert(ResourceKey::ContractWhole(target));
                    writes.insert(ResourceKey::Account(target));
                }
                for rk in &tx.body.read_set {
                    if rk.contract != target {
                        reads.insert(ResourceKey::Account(rk.contract));
                    }
                }
                // If caller attached disclosed value or declared FIP-115 custody write key,
                // serialize exclusively on `target` (`[C-02]`, `FIP-115` §3.3).
                let has_custody_write = s.disclosed_value.unwrap_or(0) > 0
                    || s.has_mode_b_deposit
                    || tx.body.write_set.iter().any(|k| {
                        k.contract == target && k.key == fort_state::custody_state_key(&target)
                    });
                if has_custody_write {
                    writes.insert(ResourceKey::Account(target));
                    writes.insert(ResourceKey::ContractWhole(target));
                }
                // If caller declared explicit read/write sets, schedule concurrently on disjoint keys
                // (enforced strictly at runtime via `AccessScope::Restricted` — `[C-03]`).
                // Otherwise conservatively lock the contract's whole storage, `DeploymentBarrier`,
                // and `AllSponsors` (`MONETARY-001`: unrestricted calls may cross-call
                // `L1_SPONSOR_REG` / `FortitudeGrantsDAO` or V12 `clone-contract` / `init-cloned`).
                if tx.body.read_set.is_empty() && tx.body.write_set.is_empty() {
                    writes.insert(ResourceKey::DeploymentBarrier);
                    writes.insert(ResourceKey::AllSponsors);
                    writes.insert(ResourceKey::ContractWhole(target));
                    writes.insert(ResourceKey::Account(target));
                } else {
                    reads.insert(ResourceKey::Account(target));
                }
            }
        }
        TxKind::Public(p) => {
            if let Some(sender) = p.sender {
                writes.insert(ResourceKey::Account(sender));
            } else if let TxWitness::PqSig { pubkey, .. } = &tx.witness {
                writes.insert(ResourceKey::Account(Address::from_pubkey(pubkey)));
            }
            if let Some(to) = p.to {
                // `execute_public_tx` executes contract code whenever `to_acct.code_hash.is_some()`
                // even with empty calldata, so all `to: Some(_)` public txs wait behind `DeploymentBarrier` (`[VM-01]`).
                reads.insert(ResourceKey::DeploymentBarrier);
                if fort_state::treasury::is_monetary_policy_chain(tx.body.chain_id) {
                    let cid = tx.body.chain_id;
                    let reg_addr =
                        fort_state::treasury::grexie_authority_registry_address_for_chain(cid);
                    let bty_addr = fort_state::treasury::bug_bounty_proxy_address_for_chain(cid);
                    let dao_addr = fort_state::treasury::dao_treasury_address_for_chain(cid);
                    let v0_addr = fort_state::treasury::vesting_contract_address_for_chain(cid, 0);
                    let v3_addr = fort_state::treasury::vesting_contract_address_for_chain(cid, 3);
                    let liq_addr = fort_state::treasury::liquidity_pool_address_for_chain(cid);
                    let adv_addr = fort_state::treasury::advisory_pool_address_for_chain(cid);
                    let inv_addr = fort_state::treasury::investor_pool_address_for_chain(cid);
                    if to == dao_addr {
                        writes.insert(ResourceKey::DeploymentBarrier);
                        writes.insert(ResourceKey::AllSponsors);
                        reads.insert(ResourceKey::Account(reg_addr));
                        reads.insert(ResourceKey::ContractWholeRead(reg_addr));
                        writes.insert(ResourceKey::Account(bty_addr));
                        writes.insert(ResourceKey::ContractWhole(bty_addr));
                        for role in 1u8..=4 {
                            let v_addr =
                                fort_state::treasury::vesting_contract_address_for_chain(cid, role);
                            writes.insert(ResourceKey::Account(v_addr));
                            writes.insert(ResourceKey::ContractWhole(v_addr));
                        }
                    } else if to == bty_addr {
                        writes.insert(ResourceKey::DeploymentBarrier);
                        reads.insert(ResourceKey::Account(reg_addr));
                        reads.insert(ResourceKey::ContractWholeRead(reg_addr));
                        writes.insert(ResourceKey::Account(v3_addr));
                        writes.insert(ResourceKey::ContractWhole(v3_addr));
                        writes.insert(ResourceKey::Account(dao_addr));
                        writes.insert(ResourceKey::ContractWhole(dao_addr));
                    } else if to == reg_addr {
                        writes.insert(ResourceKey::DeploymentBarrier);
                        writes.insert(ResourceKey::Account(reg_addr));
                        writes.insert(ResourceKey::ContractWhole(reg_addr));
                    } else if to == v3_addr {
                        writes.insert(ResourceKey::Account(bty_addr));
                        writes.insert(ResourceKey::ContractWhole(bty_addr));
                        writes.insert(ResourceKey::Account(dao_addr));
                        writes.insert(ResourceKey::ContractWhole(dao_addr));
                    } else if to == v0_addr
                        || to == liq_addr
                        || to == adv_addr
                        || to == inv_addr
                    {
                        reads.insert(ResourceKey::Account(reg_addr));
                        reads.insert(ResourceKey::ContractWholeRead(reg_addr));
                    }
                }
                if fort_state::is_fip103_sponsor_registry(&to) {
                    writes.insert(ResourceKey::DeploymentBarrier);
                    writes.insert(ResourceKey::AllSponsors);
                }
                for rk in &tx.body.read_set {
                    if rk.contract != to {
                        reads.insert(ResourceKey::Account(rk.contract));
                    }
                }
                if p.data.is_empty() || p.value > 0 {
                    // Native value transfer or value-bearing call mutates target balance.
                    writes.insert(ResourceKey::Account(to));
                    // FORLICA-016 & MONETARY-001: `execute_public_tx` runs contract code even on
                    // empty calldata whenever `to_acct.code_hash.is_some()`, so lock
                    // `DeploymentBarrier` + `AllSponsors` + `ContractWhole(to)` when unrestricted!
                    if tx.body.read_set.is_empty() && tx.body.write_set.is_empty() {
                        writes.insert(ResourceKey::DeploymentBarrier);
                        writes.insert(ResourceKey::AllSponsors);
                        writes.insert(ResourceKey::ContractWhole(to));
                    }
                } else if tx.body.read_set.is_empty() && tx.body.write_set.is_empty() {
                    // Unrestricted contract call locks target storage, account, barrier & sponsors conservatively (`[HIGH-05]`, `MONETARY-001`).
                    writes.insert(ResourceKey::DeploymentBarrier);
                    writes.insert(ResourceKey::AllSponsors);
                    writes.insert(ResourceKey::ContractWhole(to));
                    writes.insert(ResourceKey::Account(to));
                } else {
                    // Zero-value key-scoped contract call only reads target contract metadata.
                    reads.insert(ResourceKey::Account(to));
                }
            } else {
                // Public contract deployment serializes cleanly against any delegate-call / contract call (`[VM-01]`).
                writes.insert(ResourceKey::DeploymentBarrier);
            }
        }
        TxKind::System(sys) => {
            // Protocol V13 fee-free consensus maintenance txs serialize deterministically behind DeploymentBarrier
            // and lock the sender's system-tx rate-limit slot.
            writes.insert(ResourceKey::DeploymentBarrier);
            writes.insert(ResourceKey::Account(sys.sender));
        }
    }

    TxFootprint { reads, writes }
}

/// Partitions a list of transaction indices into conflict-free parallel execution waves
/// in single-pass `O(N * K)` time (eliminating quadratic rescanning on hot targets — `[P1-12]`),
/// preserving strict deterministic ordering for every conflicting pair of transactions.
pub fn partition_parallel_waves(txs: &[TxEnvelope]) -> Vec<Vec<usize>> {
    if txs.is_empty() {
        return Vec::new();
    }
    let mut waves: Vec<Vec<usize>> = Vec::new();
    // Watermark maps track the latest wave index (1-based; 0 = none yet) that read/wrote each resource.
    let mut last_write: HashMap<ResourceKey, usize> = HashMap::new();
    let mut last_read: HashMap<ResourceKey, usize> = HashMap::new();
    let mut contract_last_whole_write: HashMap<Address, usize> = HashMap::new();
    let mut contract_last_whole_read: HashMap<Address, usize> = HashMap::new();
    let mut contract_last_key_write: HashMap<Address, usize> = HashMap::new();
    let mut contract_last_key_read: HashMap<Address, usize> = HashMap::new();

    for (idx, tx) in txs.iter().enumerate() {
        let fp = compute_footprint(tx);
        let mut earliest_wave_1based: usize = 1;

        for r in &fp.reads {
            if let Some(&w) = last_write.get(r) {
                earliest_wave_1based = earliest_wave_1based.max(w + 1);
            }
            match r {
                ResourceKey::ContractStorage(c, _) => {
                    if let Some(&w) = contract_last_whole_write.get(c) {
                        earliest_wave_1based = earliest_wave_1based.max(w + 1);
                    }
                }
                ResourceKey::ContractWholeRead(c) => {
                    if let Some(&w) = contract_last_whole_write.get(c) {
                        earliest_wave_1based = earliest_wave_1based.max(w + 1);
                    }
                    if let Some(&w) = contract_last_key_write.get(c) {
                        earliest_wave_1based = earliest_wave_1based.max(w + 1);
                    }
                }
                _ => {}
            }
        }

        for w_key in &fp.writes {
            if let Some(&w) = last_write.get(w_key) {
                earliest_wave_1based = earliest_wave_1based.max(w + 1);
            }
            if let Some(&r) = last_read.get(w_key) {
                earliest_wave_1based = earliest_wave_1based.max(r + 1);
            }
            match w_key {
                ResourceKey::ContractWhole(c) => {
                    if let Some(&w) = contract_last_key_write.get(c) {
                        earliest_wave_1based = earliest_wave_1based.max(w + 1);
                    }
                    if let Some(&r) = contract_last_key_read.get(c) {
                        earliest_wave_1based = earliest_wave_1based.max(r + 1);
                    }
                    if let Some(&r) = contract_last_whole_read.get(c) {
                        earliest_wave_1based = earliest_wave_1based.max(r + 1);
                    }
                    if let Some(&w) = contract_last_whole_write.get(c) {
                        earliest_wave_1based = earliest_wave_1based.max(w + 1);
                    }
                }
                ResourceKey::ContractStorage(c, _) => {
                    if let Some(&w) = contract_last_whole_write.get(c) {
                        earliest_wave_1based = earliest_wave_1based.max(w + 1);
                    }
                    if let Some(&r) = contract_last_whole_read.get(c) {
                        earliest_wave_1based = earliest_wave_1based.max(r + 1);
                    }
                }
                _ => {}
            }
        }

        let wave_idx = earliest_wave_1based - 1;
        if wave_idx >= waves.len() {
            waves.resize_with(wave_idx + 1, Vec::new);
        }
        waves[wave_idx].push(idx);

        // Update watermarks in O(K) — each transaction is visited EXACTLY ONCE!
        for r in fp.reads {
            match &r {
                ResourceKey::ContractStorage(c, _) => {
                    let e = contract_last_key_read.entry(*c).or_insert(0);
                    *e = (*e).max(earliest_wave_1based);
                }
                ResourceKey::ContractWholeRead(c) => {
                    let e = contract_last_whole_read.entry(*c).or_insert(0);
                    *e = (*e).max(earliest_wave_1based);
                }
                _ => {}
            }
            let e = last_read.entry(r).or_insert(0);
            *e = (*e).max(earliest_wave_1based);
        }
        for w_key in fp.writes {
            match &w_key {
                ResourceKey::ContractWhole(c) => {
                    let e = contract_last_whole_write.entry(*c).or_insert(0);
                    *e = (*e).max(earliest_wave_1based);
                }
                ResourceKey::ContractStorage(c, _) => {
                    let e = contract_last_key_write.entry(*c).or_insert(0);
                    *e = (*e).max(earliest_wave_1based);
                }
                _ => {}
            }
            let e = last_write.entry(w_key).or_insert(0);
            *e = (*e).max(earliest_wave_1based);
        }
    }

    waves
}

pub(crate) fn build_access_scope(env: &TxEnvelope, contract_addr: Address) -> AccessScope {
    if env.body.read_set.is_empty() && env.body.write_set.is_empty() {
        return AccessScope::Unrestricted;
    }
    let has_cross_write = env
        .body
        .write_set
        .iter()
        .any(|sk| sk.contract != contract_addr);
    let has_wildcard = env
        .body
        .read_set
        .iter()
        .chain(env.body.write_set.iter())
        .any(|sk| sk.key.is_empty());
    let has_cross_read_keys = env
        .body
        .read_set
        .iter()
        .any(|sk| sk.contract != contract_addr && !sk.key.is_empty());
    if has_cross_write || has_wildcard || has_cross_read_keys {
        let mut reads_by_contract: BTreeMap<Address, BTreeSet<Vec<u8>>> = BTreeMap::new();
        let mut writes_by_contract: BTreeMap<Address, BTreeSet<Vec<u8>>> = BTreeMap::new();
        let mut delegate_targets = BTreeSet::new();
        let mut static_call_targets = BTreeSet::new();
        let mut call_targets = BTreeSet::new();
        for sk in &env.body.read_set {
            reads_by_contract
                .entry(sk.contract)
                .or_default()
                .insert(sk.key.clone());
            if sk.contract != contract_addr {
                delegate_targets.insert(sk.contract);
                static_call_targets.insert(sk.contract);
            }
        }
        for sk in &env.body.write_set {
            writes_by_contract
                .entry(sk.contract)
                .or_default()
                .insert(sk.key.clone());
            if sk.contract != contract_addr {
                call_targets.insert(sk.contract);
                static_call_targets.insert(sk.contract);
            }
        }
        return AccessScope::RestrictedMulti {
            reads_by_contract,
            writes_by_contract,
            delegate_targets,
            static_call_targets,
            call_targets,
        };
    }
    let reads: BTreeSet<Vec<u8>> = env
        .body
        .read_set
        .iter()
        .filter(|sk| sk.contract == contract_addr)
        .map(|sk| sk.key.clone())
        .collect();
    let writes: BTreeSet<Vec<u8>> = env
        .body
        .write_set
        .iter()
        .filter(|sk| sk.contract == contract_addr)
        .map(|sk| sk.key.clone())
        .collect();
    let delegate_targets: BTreeSet<Address> = env
        .body
        .read_set
        .iter()
        .filter(|sk| sk.contract != contract_addr)
        .map(|sk| sk.contract)
        .collect();
    AccessScope::Restricted {
        reads,
        writes,
        delegate_targets,
    }
}

/// Protocol-versioned proposer priority tip settlement policy (`[A16]`).
#[derive(Debug, Clone)]
pub enum ProposerTipPolicy<'a> {
    /// Historical Protocol V1–V5 rule: credit proposer's public `Account.balance` (replay compatibility only).
    LegacyPublicAccount,
    /// Protocol V6+ block production: mint 1 verified shielded note to `Some(addr)` OR burn 100% if `None`.
    V6Produce(Option<&'a ShieldedPaymentAddress>),
    /// Protocol V6+ follower/replay validation: verify supplied `Some(tip_note)` against exact `priority_tips`
    /// OR burn 100% if `None`.
    V6Verify(Option<&'a ProposerTipNote>),
}

/// Result of executing a full block of transactions.
#[derive(Debug, Clone)]
pub struct BlockExecutionOutput {
    pub roots: StateRoots,
    pub receipts: Vec<TxReceipt>,
    pub total_base_fee_burned: u128,
    pub total_priority_tips: u128,
    /// Verifiable Protocol V6+ shielded proposer tip note minted in this block (`None` on V1–V5 or burn-only V6).
    pub proposer_tip_note: Option<ProposerTipNote>,
    pub parallel_waves: usize,
    pub max_wave_width: usize,
    pub gas_by_target: BTreeMap<Address, u64>,
    /// Per-treasury `FIP-101` vesting releases settled in this block (`[grexie, ecosystem, community, security]`).
    pub vesting_releases: [u128; 5],
    /// Cumulative native FORT permanently burned via `FIP-115` `burn-custody`/`burn-from-bucket` in this block.
    pub total_contract_burned: u128,
    /// Aggregate native FORT accepted into `FIP-115` contract custody in this block.
    pub total_custody_credit: u128,
    /// Aggregate native FORT leaving `FIP-115` contract custody (shielded payouts + contract burns) in this block.
    pub total_custody_debit: u128,
    /// Aggregate native FORT newly funded into `FIP-103` sponsor budgets in this block (`MONETARY-008`).
    pub total_sponsor_funded: u128,
    /// Aggregate native FORT spent or reclaimed from `FIP-103` sponsor budgets in this block (`MONETARY-008`).
    pub total_sponsor_debited: u128,
    /// Aggregate native FORT newly escrowed into `FIP-117` deferred execution slots in this block (`v0.8.8`).
    pub total_deferred_escrowed: u128,
    /// Aggregate native FORT released from `FIP-117` deferred escrow during Phase 0 execution in this block (`v0.8.8`).
    pub total_deferred_released: u128,
    /// Deterministic Phase 0 execution receipts for consumed `FIP-117` deferred entries (`v0.8.8`).
    pub deferred_receipts: Vec<DeferredExecutionReceipt>,
}

/// Canonical base fee floor shared identically between mempool admission and block execution:
/// - `fixed_resource_fees == false` (`V1..=V10`): `FIP-1559` local fee market (`base_fee * gas`).
/// - `fixed_resource_fees == true` (`V11+`): `FIP-100` `fixed-fort-v1` deterministic rates scaled
///   by local hotspot multiplier (`10_000` bps = `1.0x`, `MONETARY-013`).
pub fn required_shielded_base_fee(
    fixed_resource_fees: bool,
    local_base_fee: u128,
    gas_limit: u64,
    pq_fuel: u64,
    s: &crate::types::ShieldedTxBody,
) -> Result<u128> {
    required_shielded_base_fee_with_hotspot_for_protocol(
        crate::upgrade::PROTOCOL_VERSION_V18_095,
        fixed_resource_fees,
        local_base_fee,
        10_000,
        gas_limit,
        pq_fuel,
        s,
    )
}

pub fn required_shielded_base_fee_for_protocol(
    protocol_version: u32,
    fixed_resource_fees: bool,
    local_base_fee: u128,
    gas_limit: u64,
    pq_fuel: u64,
    s: &crate::types::ShieldedTxBody,
) -> Result<u128> {
    required_shielded_base_fee_with_hotspot_for_protocol(
        protocol_version,
        fixed_resource_fees,
        local_base_fee,
        10_000,
        gas_limit,
        pq_fuel,
        s,
    )
}

pub fn required_shielded_base_fee_with_hotspot(
    fixed_resource_fees: bool,
    local_base_fee: u128,
    hotspot_multiplier_bps: u128,
    gas_limit: u64,
    pq_fuel: u64,
    s: &crate::types::ShieldedTxBody,
) -> Result<u128> {
    required_shielded_base_fee_with_hotspot_for_protocol(
        crate::upgrade::PROTOCOL_VERSION_V18_095,
        fixed_resource_fees,
        local_base_fee,
        hotspot_multiplier_bps,
        gas_limit,
        pq_fuel,
        s,
    )
}

pub fn required_shielded_base_fee_with_hotspot_for_protocol(
    protocol_version: u32,
    fixed_resource_fees: bool,
    local_base_fee: u128,
    hotspot_multiplier_bps: u128,
    gas_limit: u64,
    pq_fuel: u64,
    s: &crate::types::ShieldedTxBody,
) -> Result<u128> {
    if fixed_resource_fees {
        let op = if s.target_contract.is_none() && s.deploy_salt.is_none() {
            crate::economics::Operation::ShieldedTransfer
        } else if s.deploy_salt.is_some() {
            let raw_len = s.payload.len();
            let max_deploy_bytes = fort_vm::max_deploy_code_bytes_for_protocol(protocol_version);
            let code_bytes = if raw_len > max_deploy_bytes
                && s.payload.starts_with(b"FORTDEP1")
                && raw_len <= max_deploy_bytes + 40
            {
                (raw_len - 40) as u64
            } else {
                raw_len as u64
            };
            crate::economics::Operation::ContractDeploy { code_bytes }
        } else {
            crate::economics::Operation::ContractCall {
                fuel_limit: gas_limit,
            }
        };
        let base = crate::economics::fixed_base_fee_for_protocol(protocol_version, op)?;
        let mult = hotspot_multiplier_bps.max(10_000);
        if mult == 10_000 {
            Ok(base)
        } else {
            Ok(base.saturating_mul(mult).div_ceil(10_000))
        }
    } else {
        let min_gas = if s.target_contract.is_none() && s.deploy_salt.is_none() {
            SHIELDED_TRANSFER_FLAT_GAS
                .saturating_add(pq_fuel)
                .min(gas_limit)
        } else if s.deploy_salt.is_some() {
            CONTRACT_DEPLOY_BASE_GAS
                .saturating_add(pq_fuel)
                .saturating_add((s.payload.len() as u64).saturating_mul(20))
                .min(gas_limit)
        } else {
            gas_limit
        };
        Ok(local_base_fee.saturating_mul(min_gas as u128))
    }
}

/// Pre-verified auth metadata for a single transaction.
#[derive(Debug, Clone)]
pub struct PreVerifyOutcome {
    pub valid: bool,
    pub reason: Option<String>,
    pub pq_fuel: u64,
    pub public_sender: Option<Address>,
}

/// Batch-verifies all PQ signatures & Plonky3 KoalaBear FRI ZK-STARK shielded proofs concurrently
/// across host CPU cores, enforcing v3 sender binding (`[P1-05]`), strict STARK verification
/// (`[P0-01]`, `[A05]`), and Protocol V5+ network-level shielded-only privacy (`[P0-14]`).
pub fn parallel_pre_verify(
    txs: &[TxEnvelope],
    expected_chain_id: u64,
    expected_genesis_hash: [u8; 32],
    pq_fuel: &PqFuelSchedule,
    max_tx_gas: u64,
    allow_shielded: bool,
    shielded_only: bool,
) -> Vec<PreVerifyOutcome> {
    parallel_pre_verify_with_policy(
        txs,
        expected_chain_id,
        expected_genesis_hash,
        pq_fuel,
        max_tx_gas,
        allow_shielded,
        shielded_only,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn parallel_pre_verify_with_policy(
    txs: &[TxEnvelope],
    expected_chain_id: u64,
    expected_genesis_hash: [u8; 32],
    pq_fuel: &PqFuelSchedule,
    max_tx_gas: u64,
    allow_shielded: bool,
    shielded_only: bool,
    allow_fee_sponsorship: bool,
) -> Vec<PreVerifyOutcome> {
    parallel_pre_verify_full(
        txs,
        expected_chain_id,
        expected_genesis_hash,
        pq_fuel,
        max_tx_gas,
        allow_shielded,
        shielded_only,
        allow_fee_sponsorship,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn parallel_pre_verify_full(
    txs: &[TxEnvelope],
    expected_chain_id: u64,
    expected_genesis_hash: [u8; 32],
    pq_fuel: &PqFuelSchedule,
    max_tx_gas: u64,
    allow_shielded: bool,
    shielded_only: bool,
    allow_fee_sponsorship: bool,
    allow_fip115_custody: bool,
) -> Vec<PreVerifyOutcome> {
    parallel_pre_verify_full_for_protocol(
        txs,
        expected_chain_id,
        expected_genesis_hash,
        pq_fuel,
        max_tx_gas,
        allow_shielded,
        shielded_only,
        allow_fee_sponsorship,
        allow_fip115_custody,
        16,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn parallel_pre_verify_full_for_protocol(
    txs: &[TxEnvelope],
    expected_chain_id: u64,
    expected_genesis_hash: [u8; 32],
    pq_fuel: &PqFuelSchedule,
    max_tx_gas: u64,
    allow_shielded: bool,
    shielded_only: bool,
    allow_fee_sponsorship: bool,
    allow_fip115_custody: bool,
    protocol_version: u32,
) -> Vec<PreVerifyOutcome> {
    parallel_pre_verify_with_seals_for_protocol(
        txs,
        expected_chain_id,
        expected_genesis_hash,
        pq_fuel,
        max_tx_gas,
        allow_shielded,
        shielded_only,
        allow_fee_sponsorship,
        allow_fip115_custody,
        0,
        protocol_version,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn parallel_pre_verify_with_seals(
    txs: &[TxEnvelope],
    expected_chain_id: u64,
    expected_genesis_hash: [u8; 32],
    pq_fuel: &PqFuelSchedule,
    max_tx_gas: u64,
    allow_shielded: bool,
    shielded_only: bool,
    allow_fee_sponsorship: bool,
    allow_fip115_custody: bool,
    batch_sealed_shielded_count: usize,
) -> Vec<PreVerifyOutcome> {
    parallel_pre_verify_with_seals_for_protocol(
        txs,
        expected_chain_id,
        expected_genesis_hash,
        pq_fuel,
        max_tx_gas,
        allow_shielded,
        shielded_only,
        allow_fee_sponsorship,
        allow_fip115_custody,
        batch_sealed_shielded_count,
        16,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn parallel_pre_verify_with_seals_for_protocol(
    txs: &[TxEnvelope],
    expected_chain_id: u64,
    expected_genesis_hash: [u8; 32],
    pq_fuel: &PqFuelSchedule,
    max_tx_gas: u64,
    allow_shielded: bool,
    shielded_only: bool,
    allow_fee_sponsorship: bool,
    allow_fip115_custody: bool,
    batch_sealed_shielded_count: usize,
    protocol_version: u32,
) -> Vec<PreVerifyOutcome> {
    let verifier = StarkShieldedEngine;
    let gas_cap = max_tx_gas.min(MAX_TX_GAS).max(1);
    // `[CRIT-01]` Batch-sealed shielded txs MUST occupy the contiguous prefix `0..batch_sealed_shielded_count`.
    // Stripped-witness exemption is strictly bound to `tx_idx < batch_sealed_shielded_count`.
    txs.par_iter()
        .enumerate()
        .map(|(tx_idx, env)| {
            let is_covered_by_batch_seal = tx_idx < batch_sealed_shielded_count
                && matches!(env.body.kind, TxKind::Shielded(_));
            if env.body.chain_id != expected_chain_id {
                return PreVerifyOutcome {
                    valid: false,
                    reason: Some(format!(
                        "chain_id mismatch: got {}, expected {}",
                        env.body.chain_id, expected_chain_id
                    )),
                    pq_fuel: 0,
                    public_sender: None,
                };
            }
            if env.body.gas_limit == 0 || env.body.gas_limit > gas_cap {
                return PreVerifyOutcome {
                    valid: false,
                    reason: Some(format!(
                        "gas_limit {} out of bounds (1..={gas_cap})",
                        env.body.gas_limit
                    )),
                    pq_fuel: 0,
                    public_sender: None,
                };
            }
            match (&env.body.kind, &env.witness) {
                (TxKind::Shielded(s), TxWitness::Shielded(proof)) => {
                    if !allow_shielded {
                        return PreVerifyOutcome {
                            valid: false,
                            reason: Some("shielded transactions are disabled by node configuration".into()),
                            pq_fuel: 0,
                            public_sender: None,
                        };
                    }
                    if s.target_contract == Some(Address::ZERO) {
                        return PreVerifyOutcome {
                            valid: false,
                            reason: Some(
                                "shielded target_contract cannot be Address::ZERO (NODE-H03)".into(),
                            ),
                            pq_fuel: 0,
                            public_sender: None,
                        };
                    }
                    if s.has_mode_b_deposit && s.disclosed_value.is_some() {
                        return PreVerifyOutcome {
                            valid: false,
                            reason: Some(
                                "FIP-115 Mode B deposit is mutually exclusive with disclosed_value"
                                    .into(),
                            ),
                            pq_fuel: 0,
                            public_sender: None,
                        };
                    }
                    if s.has_mode_b_deposit {
                        if !allow_fip115_custody {
                            return PreVerifyOutcome {
                                valid: false,
                                reason: Some(
                                    "FIP-115 Mode B hidden deposit requires FIP-115 custody activation"
                                        .into(),
                                ),
                                pq_fuel: 0,
                                public_sender: None,
                            };
                        }
                        if s.deploy_salt.is_some() || s.target_contract.is_none() {
                            return PreVerifyOutcome {
                                valid: false,
                                reason: Some(
                                    "FIP-115 Mode B hidden deposit requires an existing deployed contract target"
                                        .into(),
                                ),
                                pq_fuel: 0,
                                public_sender: None,
                            };
                        }
                    }
                    if shielded_only && s.disclosed_value.unwrap_or(0) > 0 {
                        if !allow_fip115_custody {
                            return PreVerifyOutcome {
                                valid: false,
                                reason: Some(
                                    "positive disclosed_value on shielded transactions is prohibited at protocol v5+ (P0-14)"
                                        .into(),
                                ),
                                pq_fuel: 0,
                                public_sender: None,
                            };
                        }
                        if s.deploy_salt.is_some() || s.target_contract.is_none() {
                            return PreVerifyOutcome {
                                valid: false,
                                reason: Some(
                                    "FIP-115 positive attached_value requires an existing deployed contract target (no deploys/EOAs)"
                                        .into(),
                                ),
                                pq_fuel: 0,
                                public_sender: None,
                            };
                        }
                        if let Some(target) = s.target_contract {
                            if fort_state::is_fip101_vesting_contract(&target) {
                                return PreVerifyOutcome {
                                    valid: false,
                                    reason: Some(
                                        "FIP-101 vesting contracts are forbidden as FIP-115 custody targets"
                                            .into(),
                                    ),
                                    pq_fuel: 0,
                                    public_sender: None,
                                };
                            }
                        }
                    }
                    if let Some(ref sponsor) = s.fee_sponsor {
                        if !allow_fee_sponsorship {
                            return PreVerifyOutcome {
                                valid: false,
                                reason: Some(
                                    "FIP-103 fee sponsorship is inactive at this protocol version"
                                        .into(),
                                ),
                                pq_fuel: 0,
                                public_sender: None,
                            };
                        }
                        if s.fee != 0 {
                            return PreVerifyOutcome {
                                valid: false,
                                reason: Some(
                                    "sponsored transaction must set user fee = 0 (single-payer invariant)"
                                        .into(),
                                ),
                                pq_fuel: 0,
                                public_sender: None,
                            };
                        }
                        if s.target_contract.is_none() || s.deploy_salt.is_some() {
                            return PreVerifyOutcome {
                                valid: false,
                                reason: Some(
                                    "sponsored transaction requires a contract call target".into(),
                                ),
                                pq_fuel: 0,
                                public_sender: None,
                            };
                        }
                        // `PQ-004`: Verify sponsor authorization against the protocol-version-aware
                        // `unsigned_sponsored_body_digest_for_protocol` (absorbing `kem_alg` on V17+).
                        let Some(unsigned_digest) =
                            env.body.unsigned_sponsored_body_digest_for_protocol(protocol_version)
                        else {
                            return PreVerifyOutcome {
                                valid: false,
                                reason: Some("missing unsigned sponsored body digest".into()),
                                pq_fuel: 0,
                                public_sender: None,
                            };
                        };
                        if sponsor.sig_alg != fort_crypto::SigAlg::MlDsa65 {
                            return PreVerifyOutcome {
                                valid: false,
                                reason: Some("FIP-103 sponsor signature must use ML-DSA-65".into()),
                                pq_fuel: 0,
                                public_sender: None,
                            };
                        }
                        if !sponsor.verify(expected_chain_id, expected_genesis_hash, &unsigned_digest) {
                            return PreVerifyOutcome {
                                valid: false,
                                reason: Some("invalid FIP-103 sponsor authorization signature".into()),
                                pq_fuel: pq_fuel.ml_dsa_65_verify,
                                public_sender: None,
                            };
                        }
                        if sponsor.target_scope.is_some() && sponsor.target_scope != s.target_contract {
                            return PreVerifyOutcome {
                                valid: false,
                                reason: Some("FIP-103 sponsor target_scope mismatch".into()),
                                pq_fuel: pq_fuel.ml_dsa_65_verify,
                                public_sender: None,
                            };
                        }
                        // Zero-note sponsored calls (`nullifiers.is_empty() && output_commitments.is_empty()`):
                        // - **Mode A (`caller_tag == [0u8; 32]`):** Unauthenticated onboarding call without user STARK,
                        //   strictly forbidden from invoking reserved Protocol V12 creator-only `init` (`0x00000000`).
                        // - **Mode B0 (`caller_tag != [0u8; 32]`):** Authenticated zero-note call carrying a real 256-row
                        //   KoalaBear FRI STARK (`version: 4`) proving knowledge of `spend_key` for `caller_tag`,
                        //   enabling 0-FORT wallets to interact with caller-authenticated contracts (e.g. Grants DAO).
                        if s.nullifiers.is_empty() && s.output_commitments.is_empty() {
                            if !s.encrypted_notes.is_empty() {
                                return PreVerifyOutcome {
                                    valid: false,
                                    reason: Some("output_commitments / encrypted_notes length mismatch".into()),
                                    pq_fuel: pq_fuel.ml_dsa_65_verify,
                                    public_sender: None,
                                };
                            }
                            if s.disclosed_value.is_some()
                                || s.has_mode_b_deposit
                                || s.attached_value_commitment != [0u8; 32]
                            {
                                return PreVerifyOutcome {
                                    valid: false,
                                    reason: Some("zero-note sponsored onboarding must not attach value".into()),
                                    pq_fuel: pq_fuel.ml_dsa_65_verify,
                                    public_sender: None,
                                };
                            }
                            if s.caller_tag == [0u8; 32] {
                                if s.payload.len() >= 4 && s.payload[..4] == fort_crypto::INIT_SELECTOR {
                                    return PreVerifyOutcome {
                                        valid: false,
                                        reason: Some("FIP-103 Mode A zero-note sponsored call cannot invoke creator init (0x00000000)".into()),
                                        pq_fuel: pq_fuel.ml_dsa_65_verify,
                                        public_sender: None,
                                    };
                                }
                                if env.body.gas_limit <= pq_fuel.ml_dsa_65_verify {
                                    return PreVerifyOutcome {
                                        valid: false,
                                        reason: Some(format!(
                                            "gas_limit {} must exceed PQ verification fuel {}",
                                            env.body.gas_limit, pq_fuel.ml_dsa_65_verify
                                        )),
                                        pq_fuel: pq_fuel.ml_dsa_65_verify,
                                        public_sender: None,
                                    };
                                }
                                return PreVerifyOutcome {
                                    valid: true,
                                    reason: None,
                                    pq_fuel: pq_fuel.ml_dsa_65_verify,
                                    public_sender: None,
                                };
                            } else {
                                let mode_b0_pq_cost = pq_fuel
                                    .shielded_proof_verify
                                    .saturating_add(pq_fuel.ml_dsa_65_verify);
                                if env.body.gas_limit <= mode_b0_pq_cost {
                                    return PreVerifyOutcome {
                                        valid: false,
                                        reason: Some(format!(
                                            "gas_limit {} must exceed Mode B0 PQ verification fuel {}",
                                            env.body.gas_limit, mode_b0_pq_cost
                                        )),
                                        pq_fuel: mode_b0_pq_cost,
                                        public_sender: None,
                                    };
                                }
                                if proof.version != fort_crypto::SHIELDED_CALLER_TAG_PROOF_VERSION {
                                    return PreVerifyOutcome {
                                        valid: false,
                                        reason: Some(
                                            "FIP-103 zero-note sponsored call with non-zero caller_tag requires Mode B0 STARK proof (version 4)"
                                                .into(),
                                        ),
                                        pq_fuel: mode_b0_pq_cost,
                                        public_sender: None,
                                    };
                                }
                                let Some(pub_inputs) = env
                                    .body
                                    .shielded_public_inputs_for_protocol(
                                        expected_genesis_hash,
                                        protocol_version,
                                    )
                                else {
                                    return PreVerifyOutcome {
                                        valid: false,
                                        reason: Some("missing shielded public inputs".into()),
                                        pq_fuel: mode_b0_pq_cost,
                                        public_sender: None,
                                    };
                                };
                                let ok = verifier.verify_caller_tag_for_protocol(
                                    &pub_inputs,
                                    proof,
                                    protocol_version,
                                );
                                return PreVerifyOutcome {
                                    valid: ok,
                                    reason: if ok {
                                        None
                                    } else {
                                        Some(
                                            "invalid FIP-103 Mode B0 caller_tag KoalaBear STARK proof"
                                                .into(),
                                        )
                                    },
                                    pq_fuel: mode_b0_pq_cost,
                                    public_sender: None,
                                };
                            }
                        }
                    }
                    let shielded_pq_cost = if s.fee_sponsor.is_some() {
                        pq_fuel
                            .shielded_proof_verify
                            .saturating_add(pq_fuel.ml_dsa_65_verify)
                    } else {
                        pq_fuel.shielded_proof_verify
                    };
                    if env.body.gas_limit <= shielded_pq_cost {
                        return PreVerifyOutcome {
                            valid: false,
                            reason: Some(format!(
                                "gas_limit {} must exceed shielded PQ verification fuel {}",
                                env.body.gas_limit, shielded_pq_cost
                            )),
                            pq_fuel: shielded_pq_cost,
                            public_sender: None,
                        };
                    }
                    if s.output_commitments.len() != s.encrypted_notes.len() {
                        return PreVerifyOutcome {
                            valid: false,
                            reason: Some(
                                "output_commitments / encrypted_notes length mismatch".into(),
                            ),
                            pq_fuel: shielded_pq_cost,
                            public_sender: None,
                        };
                    }
                    // `PQ-006` / `FIP-118` §3 Single-KEM-Per-Epoch Anonymity-Set Rule: every newly
                    // created shielded note MUST carry the sole active KEM permitted for
                    // `protocol_version` (`ML-KEM-768` for `< 16`, `ML-KEM-1024` for `>= 16`).
                    for (idx, enc) in s.encrypted_notes.iter().enumerate() {
                        if let Err(e) =
                            enc.validate_canonical_wire_sizes_for_protocol(protocol_version)
                        {
                            return PreVerifyOutcome {
                                valid: false,
                                reason: Some(format!(
                                    "FIP-118/PQ-006: encrypted_notes[{idx}] rejected: {e}"
                                )),
                                pq_fuel: shielded_pq_cost,
                                public_sender: None,
                            };
                        }
                    }
                    // Grok MONETARY-005: Reject duplicate output_commitments within a single transaction!
                    if let Err(e) =
                        fort_crypto::validate_unique_output_commitments(&s.output_commitments)
                    {
                        return PreVerifyOutcome {
                            valid: false,
                            reason: Some(format!("MONETARY-005: {e}")),
                            pq_fuel: shielded_pq_cost,
                            public_sender: None,
                        };
                    }
                    // Reject duplicate nullifiers within a single transaction.
                    let mut seen_nf = HashSet::with_capacity(s.nullifiers.len());
                    for nf in &s.nullifiers {
                        if !seen_nf.insert(*nf) {
                            return PreVerifyOutcome {
                                valid: false,
                                reason: Some("duplicate nullifier in transaction".into()),
                                pq_fuel: shielded_pq_cost,
                                public_sender: None,
                            };
                        }
                    }
                    let Some(pub_inputs) = env
                        .body
                        .shielded_public_inputs_for_protocol(expected_genesis_hash, protocol_version)
                    else {
                        return PreVerifyOutcome {
                            valid: false,
                            reason: Some("missing shielded public inputs".into()),
                            pq_fuel: shielded_pq_cost,
                            public_sender: None,
                        };
                    };
                    let ok = if is_covered_by_batch_seal && proof.stark_proof.is_empty() {
                        // ZK-001: Enforce sealed-batch invariants even for stripped leaf witnesses!
                        proof.version == 3
                            && pub_inputs
                                .validate_sealed_batch_tx_invariants_for_protocol(
                                    &s.encrypted_notes,
                                    pq_fuel,
                                    protocol_version,
                                )
                                .is_ok()
                    } else {
                        proof.version == fort_crypto::SHIELDED_STARK_PROOF_VERSION
                            && pub_inputs.nullifiers.len() == 2
                            && pub_inputs.output_commitments.len() == 2
                            && fort_crypto::validate_shielded_tx_commitments(
                                &pub_inputs.nullifiers,
                                &pub_inputs.output_commitments,
                            )
                            .is_ok()
                            && pub_inputs.to_koala_inputs().ok().is_some_and(|koala_pub| {
                                fort_crypto::verify_koala_shielded_leaf_for_protocol(
                                    &proof.stark_proof,
                                    &koala_pub,
                                    protocol_version,
                                )
                                .is_ok()
                            })
                    };
                    // FORLICA-016: Always return `shielded_pq_cost` (including `ml_dsa_65_verify` for sponsored txs)!
                    PreVerifyOutcome {
                        valid: ok,
                        reason: if ok {
                            None
                        } else {
                            Some("invalid PQ FRI ZK-STARK shielded proof".into())
                        },
                        pq_fuel: shielded_pq_cost,
                        public_sender: None,
                    }
                }
                (
                    TxKind::Public(pub_body),
                    TxWitness::PqSig {
                        sig_alg,
                        pubkey,
                        signature,
                    },
                ) => {
                    if shielded_only {
                        return PreVerifyOutcome {
                            valid: false,
                            reason: Some(
                                "non-anonymous public transactions are disabled at protocol v5+ (P0-14)"
                                    .into(),
                            ),
                            pq_fuel: 0,
                            public_sender: None,
                        };
                    }
                    let cost = match sig_alg {
                        SigAlg::MlDsa65 => pq_fuel.ml_dsa_65_verify,
                        SigAlg::MlDsa87 => pq_fuel.ml_dsa_87_verify,
                        SigAlg::SlhDsaShake128f => pq_fuel.slh_dsa_verify,
                    };
                    if env.body.gas_limit <= cost {
                        return PreVerifyOutcome {
                            valid: false,
                            reason: Some(format!(
                                "gas_limit {} must exceed PQ signature fuel {}",
                                env.body.gas_limit, cost
                            )),
                            pq_fuel: cost,
                            public_sender: None,
                        };
                    }
                    let derived_sender = Address::from_pubkey(pubkey);
                    if let Some(declared) = pub_body.sender {
                        if declared != derived_sender {
                            return PreVerifyOutcome {
                                valid: false,
                                reason: Some(format!(
                                    "public tx sender {} does not match witness pubkey address {}",
                                    declared.to_bech32m(),
                                    derived_sender.to_bech32m()
                                )),
                                pq_fuel: cost,
                                public_sender: Some(derived_sender),
                            };
                        }
                    }
                    let hash = env.body.tx_hash();
                    let ok = verify_signature(*sig_alg, pubkey, &hash, signature);
                    PreVerifyOutcome {
                        valid: ok,
                        reason: if ok {
                            None
                        } else {
                            Some(format!("invalid {} signature", sig_alg.as_str()))
                        },
                        pq_fuel: cost,
                        public_sender: Some(derived_sender),
                    }
                }
                (
                    TxKind::System(sys),
                    TxWitness::PqSig {
                        sig_alg,
                        pubkey,
                        signature,
                    },
                ) => {
                    if *sig_alg != SigAlg::MlDsa65 {
                        return PreVerifyOutcome {
                            valid: false,
                            reason: Some("TxKind::System requires ML-DSA-65 signature".into()),
                            pq_fuel: 0,
                            public_sender: None,
                        };
                    }
                    if env.body.gas_price != 0 {
                        return PreVerifyOutcome {
                            valid: false,
                            reason: Some("TxKind::System must have gas_price == 0 (fee-free)".into()),
                            pq_fuel: 0,
                            public_sender: None,
                        };
                    }
                    let derived_sender = Address::from_pubkey(pubkey);
                    if sys.sender != derived_sender {
                        return PreVerifyOutcome {
                            valid: false,
                            reason: Some("TxKind::System sender does not match ML-DSA-65 pubkey".into()),
                            pq_fuel: 0,
                            public_sender: Some(derived_sender),
                        };
                    }
                    let cost = pq_fuel.ml_dsa_65_verify;
                    if env.body.gas_limit < cost {
                        return PreVerifyOutcome {
                            valid: false,
                            reason: Some("TxKind::System gas_limit below ML-DSA-65 verification fuel".into()),
                            pq_fuel: cost,
                            public_sender: Some(derived_sender),
                        };
                    }
                    let hash = env.body.tx_hash();
                    let ok = verify_signature(*sig_alg, pubkey, &hash, signature);
                    PreVerifyOutcome {
                        valid: ok,
                        reason: if ok {
                            None
                        } else {
                            Some("invalid ML-DSA-65 TxKind::System signature".into())
                        },
                        pq_fuel: cost,
                        public_sender: Some(derived_sender),
                    }
                }
                _ => PreVerifyOutcome {
                    valid: false,
                    reason: Some("transaction body / witness kind mismatch".into()),
                    pq_fuel: 0,
                    public_sender: None,
                },
            }
        })
        .collect()
}

struct SingleTxOutcome {
    tx_index: usize,
    receipt: TxReceipt,
    write_batch: Option<StateWriteBatch>,
    hotspot_target: Option<Address>,
}

struct ExecutedTx {
    outcome: SingleTxOutcome,
    contract_burned: u128,
    custody_credit: u128,
    custody_debit: u128,
    sponsor_funded: u128,
    sponsor_debited: u128,
    deferred_escrowed: u128,
    deferred_cancelled_fort: u128,
    touched_deferred_queue: bool,
}

impl From<SingleTxOutcome> for ExecutedTx {
    fn from(outcome: SingleTxOutcome) -> Self {
        Self {
            outcome,
            contract_burned: 0,
            custody_credit: 0,
            custody_debit: 0,
            sponsor_funded: 0,
            sponsor_debited: 0,
            deferred_escrowed: 0,
            deferred_cancelled_fort: 0,
            touched_deferred_queue: false,
        }
    }
}

/// Read-only `StateProvider` adapter over an in-block `StateSnapshot` so V13 consensus system
/// transaction handlers (`BeaconEngine`, `EpochEngine`, `Fip106AdmissionEngine`, `ArchiveService`,
/// `PorAuditEngine`) execute deterministically against the exact pre-wave overlay state and emit
/// pure staged `StateWriteBatch` mutations (`MONETARY-001`).
struct SnapshotStateProvider {
    snapshot: StateSnapshot,
}

impl StateProvider for SnapshotStateProvider {
    fn get_account(&self, address: &Address) -> Result<Option<fort_state::Account>> {
        Ok(Some(self.snapshot.get_account(address)?))
    }
    fn get_storage(&self, contract: &Address, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.snapshot.get_storage(contract, key)
    }
    fn get_code(&self, code_hash: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        self.snapshot.get_code(code_hash)
    }
    fn has_nullifier(&self, _nullifier: &[u8; 32]) -> Result<bool> {
        Ok(false)
    }
    fn is_known_note_root(&self, _root: &[u8; 32]) -> Result<bool> {
        Ok(false)
    }
    fn note_merkle_path(&self, _leaf_index: u64) -> Result<Option<fort_crypto::NoteMerklePath>> {
        Ok(None)
    }
    fn list_notes(&self, _from_index: u64, _limit: usize) -> Result<Vec<fort_state::ShieldedNoteRecord>> {
        Ok(Vec::new())
    }
    fn state_roots(&self) -> Result<StateRoots> {
        Ok(StateRoots::default())
    }
    fn preview_batch_roots(&self, _batch: &StateWriteBatch) -> Result<StateRoots> {
        anyhow::bail!("SnapshotStateProvider is read-only")
    }
    fn commit_batch(&self, _batch: StateWriteBatch) -> Result<StateRoots> {
        anyhow::bail!("SnapshotStateProvider is read-only; stage batches instead")
    }
    fn get_chain_meta(&self) -> Result<fort_state::ChainMeta> {
        Ok(fort_state::ChainMeta::default())
    }
    fn commit_chain_meta(&self, _meta: fort_state::ChainMeta) -> Result<()> {
        anyhow::bail!("SnapshotStateProvider is read-only")
    }
    fn certificate_index(&self) -> Result<fort_state::provider::CertificateIndex> {
        Ok(fort_state::provider::CertificateIndex::default())
    }
    fn mark_reconciled(&self, _height: u64) -> Result<()> {
        anyhow::bail!("SnapshotStateProvider is read-only")
    }
    fn export_snapshot(&self) -> Result<fort_state::FullStateSnapshot> {
        anyhow::bail!("SnapshotStateProvider cannot export snapshots")
    }
    fn import_snapshot_verified(
        &self,
        _snapshot: fort_state::FullStateSnapshot,
        _expected_roots: StateRoots,
        _expected_manifest_hash: Option<[u8; 32]>,
    ) -> Result<StateRoots> {
        anyhow::bail!("SnapshotStateProvider cannot import snapshots")
    }
    fn get_sponsor_budget(&self, sponsor_id: &[u8; 32]) -> Result<Option<fort_state::SponsorBudget>> {
        self.snapshot.get_sponsor_budget(sponsor_id)
    }
    fn get_sponsor_budget_meta(
        &self,
        sponsor_id: &[u8; 32],
    ) -> Result<Option<fort_state::SponsorBudgetMeta>> {
        self.snapshot.get_sponsor_budget_meta(sponsor_id)
    }
    fn get_custody_state(&self, contract: &Address) -> Result<Option<fort_state::ContractCustodyState>> {
        self.snapshot.get_custody_state(contract)
    }
    fn get_custody_bucket(
        &self,
        contract: &Address,
        bucket_id: &[u8; 32],
    ) -> Result<Option<fort_state::ReservedBucket>> {
        self.snapshot.get_custody_bucket(contract, bucket_id)
    }
    fn get_custody_note(
        &self,
        contract: &Address,
        note_cm: &[u8; 32],
    ) -> Result<Option<fort_state::CustodyNoteRecord>> {
        self.snapshot.get_custody_note(contract, note_cm)
    }
    fn has_sponsor_nonce(&self, _sponsor_id: &[u8; 32], _nonce: u64) -> Result<bool> {
        Ok(false)
    }
    fn get_sponsor_epoch(&self, sponsor_id: &[u8; 32]) -> Result<u64> {
        self.snapshot.get_sponsor_epoch(sponsor_id)
    }
}

/// Deterministically executes a block of signed transactions and commits state once at the end.
#[allow(clippy::too_many_arguments)]
pub async fn execute_block(
    chain_id: u64,
    genesis_hash: [u8; 32],
    block_height: u64,
    block_timestamp_ms: u64,
    proposer: Address,
    txs: &[TxEnvelope],
    provider: Arc<dyn StateProvider>,
    vm: &FortVm,
    fee_market: &LocalFeeMarket,
    max_tx_gas: u64,
    allow_shielded: bool,
    shielded_only: bool,
) -> Result<BlockExecutionOutput> {
    let (out, batch) = execute_block_staged(
        chain_id,
        genesis_hash,
        block_height,
        block_timestamp_ms,
        proposer,
        txs,
        provider.clone(),
        vm,
        fee_market,
        max_tx_gas,
        allow_shielded,
        shielded_only,
        ProposerTipPolicy::LegacyPublicAccount,
    )
    .await?;
    provider.commit_batch(batch)?;
    Ok(out)
}

/// Deterministically executes a block into a staged `StateWriteBatch` WITHOUT committing to disk
/// or RAM yet (`[P0-03]`), returning both the exact previewed `BlockExecutionOutput` (including all
/// 4 Merkle roots) and the `StateWriteBatch` so callers can verify headers and attach `ChainMeta`
/// + `block_record` for a single crash-safe atomic SQLite commit.
#[allow(clippy::too_many_arguments)]
pub async fn execute_block_staged(
    chain_id: u64,
    genesis_hash: [u8; 32],
    block_height: u64,
    block_timestamp_ms: u64,
    proposer: Address,
    txs: &[TxEnvelope],
    provider: Arc<dyn StateProvider>,
    vm: &FortVm,
    fee_market: &LocalFeeMarket,
    max_tx_gas: u64,
    allow_shielded: bool,
    shielded_only: bool,
    tip_policy: ProposerTipPolicy<'_>,
) -> Result<(BlockExecutionOutput, StateWriteBatch)> {
    execute_block_staged_with_sponsorship(
        chain_id,
        genesis_hash,
        block_height,
        block_timestamp_ms,
        proposer,
        txs,
        provider,
        vm,
        fee_market,
        max_tx_gas,
        allow_shielded,
        shielded_only,
        false,
        tip_policy,
    )
    .await
}

/// Computes effective FIP-103 `epoch_spent`, resetting to `0` when `cur_epoch > last_epoch` (`[A15]`).
pub fn effective_sponsor_epoch_spent(
    budget: &fort_state::SponsorBudget,
    last_epoch: u64,
    cur_epoch: u64,
) -> u128 {
    if cur_epoch > last_epoch {
        0
    } else {
        budget.epoch_spent
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn execute_block_staged_with_sponsorship(
    chain_id: u64,
    genesis_hash: [u8; 32],
    block_height: u64,
    block_timestamp_ms: u64,
    proposer: Address,
    txs: &[TxEnvelope],
    provider: Arc<dyn StateProvider>,
    vm: &FortVm,
    fee_market: &LocalFeeMarket,
    max_tx_gas: u64,
    allow_shielded: bool,
    shielded_only: bool,
    allow_fee_sponsorship: bool,
    tip_policy: ProposerTipPolicy<'_>,
) -> Result<(BlockExecutionOutput, StateWriteBatch)> {
    execute_block_staged_with_sponsorship_epoch(
        chain_id,
        genesis_hash,
        block_height,
        block_timestamp_ms,
        proposer,
        txs,
        provider,
        vm,
        fee_market,
        max_tx_gas,
        allow_shielded,
        shielded_only,
        allow_fee_sponsorship,
        12_000,
        tip_policy,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn execute_block_staged_with_sponsorship_epoch(
    chain_id: u64,
    genesis_hash: [u8; 32],
    block_height: u64,
    block_timestamp_ms: u64,
    proposer: Address,
    txs: &[TxEnvelope],
    provider: Arc<dyn StateProvider>,
    vm: &FortVm,
    fee_market: &LocalFeeMarket,
    max_tx_gas: u64,
    allow_shielded: bool,
    shielded_only: bool,
    allow_fee_sponsorship: bool,
    sponsor_epoch_blocks: u64,
    tip_policy: ProposerTipPolicy<'_>,
) -> Result<(BlockExecutionOutput, StateWriteBatch)> {
    execute_block_staged_with_policy(
        chain_id,
        genesis_hash,
        block_height,
        block_timestamp_ms,
        proposer,
        txs,
        provider,
        vm,
        fee_market,
        max_tx_gas,
        allow_shielded,
        shielded_only,
        allow_fee_sponsorship,
        sponsor_epoch_blocks,
        false,
        false,
        tip_policy,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn execute_block_staged_with_policy(
    chain_id: u64,
    genesis_hash: [u8; 32],
    block_height: u64,
    block_timestamp_ms: u64,
    proposer: Address,
    txs: &[TxEnvelope],
    provider: Arc<dyn StateProvider>,
    vm: &FortVm,
    fee_market: &LocalFeeMarket,
    max_tx_gas: u64,
    allow_shielded: bool,
    shielded_only: bool,
    allow_fee_sponsorship: bool,
    sponsor_epoch_blocks: u64,
    fixed_resource_fees: bool,
    allow_fip115_custody: bool,
    tip_policy: ProposerTipPolicy<'_>,
) -> Result<(BlockExecutionOutput, StateWriteBatch)> {
    execute_block_staged_with_seals(
        chain_id,
        genesis_hash,
        block_height,
        block_timestamp_ms,
        proposer,
        txs,
        provider,
        vm,
        fee_market,
        max_tx_gas,
        allow_shielded,
        shielded_only,
        allow_fee_sponsorship,
        sponsor_epoch_blocks,
        fixed_resource_fees,
        allow_fip115_custody,
        tip_policy,
        0,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn execute_block_staged_with_seals(
    chain_id: u64,
    genesis_hash: [u8; 32],
    block_height: u64,
    block_timestamp_ms: u64,
    proposer: Address,
    txs: &[TxEnvelope],
    provider: Arc<dyn StateProvider>,
    vm: &FortVm,
    fee_market: &LocalFeeMarket,
    max_tx_gas: u64,
    allow_shielded: bool,
    shielded_only: bool,
    allow_fee_sponsorship: bool,
    sponsor_epoch_blocks: u64,
    fixed_resource_fees: bool,
    allow_fip115_custody: bool,
    tip_policy: ProposerTipPolicy<'_>,
    batch_sealed_shielded_count: usize,
) -> Result<(BlockExecutionOutput, StateWriteBatch)> {
    execute_block_staged_with_seals_and_hashes(
        chain_id,
        genesis_hash,
        block_height,
        block_timestamp_ms,
        proposer,
        txs,
        provider,
        vm,
        fee_market,
        max_tx_gas,
        allow_shielded,
        shielded_only,
        allow_fee_sponsorship,
        sponsor_epoch_blocks,
        fixed_resource_fees,
        allow_fip115_custody,
        tip_policy,
        batch_sealed_shielded_count,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn execute_block_staged_with_seals_and_hashes(
    chain_id: u64,
    genesis_hash: [u8; 32],
    block_height: u64,
    block_timestamp_ms: u64,
    proposer: Address,
    txs: &[TxEnvelope],
    provider: Arc<dyn StateProvider>,
    vm: &FortVm,
    fee_market: &LocalFeeMarket,
    max_tx_gas: u64,
    allow_shielded: bool,
    shielded_only: bool,
    allow_fee_sponsorship: bool,
    sponsor_epoch_blocks: u64,
    fixed_resource_fees: bool,
    allow_fip115_custody: bool,
    tip_policy: ProposerTipPolicy<'_>,
    batch_sealed_shielded_count: usize,
    precomputed_tx_hashes: Option<Vec<[u8; 32]>>,
) -> Result<(BlockExecutionOutput, StateWriteBatch)> {
    execute_block_staged_with_committee(
        chain_id,
        genesis_hash,
        block_height,
        block_timestamp_ms,
        proposer,
        txs,
        provider,
        vm,
        fee_market,
        max_tx_gas,
        allow_shielded,
        shielded_only,
        allow_fee_sponsorship,
        sponsor_epoch_blocks,
        fixed_resource_fees,
        allow_fip115_custody,
        tip_policy,
        batch_sealed_shielded_count,
        precomputed_tx_hashes,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn execute_block_staged_with_committee(
    chain_id: u64,
    genesis_hash: [u8; 32],
    block_height: u64,
    block_timestamp_ms: u64,
    proposer: Address,
    txs: &[TxEnvelope],
    provider: Arc<dyn StateProvider>,
    vm: &FortVm,
    fee_market: &LocalFeeMarket,
    max_tx_gas: u64,
    allow_shielded: bool,
    shielded_only: bool,
    allow_fee_sponsorship: bool,
    sponsor_epoch_blocks: u64,
    fixed_resource_fees: bool,
    allow_fip115_custody: bool,
    tip_policy: ProposerTipPolicy<'_>,
    batch_sealed_shielded_count: usize,
    precomputed_tx_hashes: Option<Vec<[u8; 32]>>,
    bootstrap_committee: Option<&[Address]>,
) -> Result<(BlockExecutionOutput, StateWriteBatch)> {
    // `ZK-005`: Always bind the block's exact `(chain_id, genesis_hash)` into the `FortVm` handle
    // so Mode B `CustodyTransformAir` v2, `verify-stark`, and `FORT103F` PoP NEVER see defaults!
    let bound_vm = vm.clone().with_chain_context(chain_id, genesis_hash);
    let vm = &bound_vm;
    // Hard consensus gate (`[P0-14]` & `FIP-115` §2.1): when `shielded_only` is active (Protocol V5+),
    // ANY block containing a non-anonymous `TxKind::Public` transaction or unauthorized positive
    // `disclosed_value` MUST fail validation completely leaving ledger state 100% unchanged!
    if shielded_only {
        for (idx, env) in txs.iter().enumerate() {
            match &env.body.kind {
                TxKind::Public(_) => {
                    anyhow::bail!(
                        "block {block_height} tx #{idx} violates protocol v5+ shielded-only rule: non-anonymous public transactions are prohibited (P0-14)"
                    );
                }
                TxKind::Shielded(s) if s.disclosed_value.unwrap_or(0) > 0 => {
                    if !allow_fip115_custody {
                        anyhow::bail!(
                            "block {block_height} tx #{idx} violates protocol v5+ shielded-only rule: positive disclosed_value is prohibited (P0-14)"
                        );
                    }
                    let Some(target) = s.target_contract else {
                        anyhow::bail!(
                            "block {block_height} tx #{idx} violates FIP-115: positive attached_value requires target_contract"
                        );
                    };
                    if s.deploy_salt.is_some() || target == Address::ZERO {
                        anyhow::bail!(
                            "block {block_height} tx #{idx} violates FIP-115: positive attached_value forbidden on deploy or zero address"
                        );
                    }
                    if fort_state::is_fip101_vesting_contract(&target) {
                        anyhow::bail!(
                            "block {block_height} tx #{idx} violates FIP-115: FIP-101 vesting contracts cannot accept custody"
                        );
                    }
                }
                TxKind::Shielded(s) if s.fee_sponsor.is_some() && !allow_fee_sponsorship => {
                    anyhow::bail!(
                        "block {block_height} tx #{idx} violates protocol gate: FIP-103 fee sponsorship is inactive at this protocol version"
                    );
                }
                TxKind::Shielded(_) => {}
                TxKind::System(_) => {
                    if !vm.v13_l3_composability() {
                        anyhow::bail!(
                            "block {block_height} tx #{idx} uses TxKind::System before Protocol V13 activation"
                        );
                    }
                }
            }
        }
    } else {
        for (idx, env) in txs.iter().enumerate() {
            if matches!(env.body.kind, TxKind::System(_)) && !vm.v13_l3_composability() {
                anyhow::bail!(
                    "block {block_height} tx #{idx} uses TxKind::System before Protocol V13 activation"
                );
            }
        }
    }
    // `[AUD-SCHED-01]` Enforce hard per-block cap on fee-free `TxKind::System` transactions so
    // system maintenance txs can never censor user shielded traffic!
    let system_tx_count = txs
        .iter()
        .filter(|e| matches!(e.body.kind, TxKind::System(_)))
        .count();
    if system_tx_count > MAX_SYSTEM_TXS_PER_BLOCK {
        anyhow::bail!(
            "block {block_height} contains {system_tx_count} TxKind::System txs exceeding cap {MAX_SYSTEM_TXS_PER_BLOCK}"
        );
    }

    // Planetary III fast path: for large pure-shielded payment blocks (zero Wasm / zero contracts /
    // zero fee sponsors / zero disclosed custody), offload the entire pre-verify, conflict-free
    // execution, receipt construction, proposer tip settlement, and SMT/note-tree staging onto a
    // blocking worker thread so Tokio async HTTP acceptors & BFT timers NEVER starve during
    // 16k–65k tx Tier-64 blocks! Bit-for-bit identical to the wave scheduler below.
    let allow_deferred_execution = vm.v15_features();
    let has_due_deferred = allow_deferred_execution
        && !provider
            .list_due_deferred(
                block_timestamp_to_due_slot(block_timestamp_ms),
                1,
                MAX_DEFERRED_GAS_PER_BLOCK,
            )?
            .is_empty();

    let all_pure_shielded = !has_due_deferred
        && txs.len() >= 64
        && txs.iter().all(|env| {
            matches!(
                &env.body.kind,
                TxKind::Shielded(s)
                    if s.target_contract.is_none()
                        && s.deploy_salt.is_none()
                        && s.fee_sponsor.is_none()
                        && s.disclosed_value.unwrap_or(0) == 0
                        && !s.has_mode_b_deposit
            )
        });
    if all_pure_shielded {
        enum OwnedTipPolicy {
            LegacyPublicAccount,
            V6Produce(Option<fort_crypto::ShieldedPaymentAddress>),
            V6Verify(Option<ProposerTipNote>),
        }
        let owned_tip = match tip_policy {
            ProposerTipPolicy::LegacyPublicAccount => OwnedTipPolicy::LegacyPublicAccount,
            ProposerTipPolicy::V6Produce(a) => OwnedTipPolicy::V6Produce(a.cloned()),
            ProposerTipPolicy::V6Verify(n) => OwnedTipPolicy::V6Verify(n.cloned()),
        };
        let txs_owned = txs.to_vec();
        let pq_fuel = vm.pq_fuel().clone();
        let base_fee = fee_market.base_fee_for(None);
        let provider_c = provider.clone();
        let pre_verify_proto = if vm.protocol_version() == 0 {
            16
        } else {
            vm.protocol_version()
        };
        return tokio::task::spawn_blocking(move || -> Result<(BlockExecutionOutput, StateWriteBatch)> {
            use rayon::prelude::*;
            let pre_verified = parallel_pre_verify_with_seals_for_protocol(
                &txs_owned,
                chain_id,
                genesis_hash,
                &pq_fuel,
                max_tx_gas,
                allow_shielded,
                shielded_only,
                allow_fee_sponsorship,
                allow_fip115_custody,
                batch_sealed_shielded_count,
                pre_verify_proto,
            );
            let tx_hashes: Vec<[u8; 32]> = match precomputed_tx_hashes {
                Some(h) if h.len() == txs_owned.len() => h,
                _ => txs_owned.par_iter().map(|e| e.tx_hash()).collect(),
            };
            let mut batch = StateWriteBatch::default();
            batch.nullifiers.reserve(txs_owned.len() * 2);
            batch.new_notes.reserve(txs_owned.len() * 2);
            let mut used_nfs: HashSet<[u8; 32]> = HashSet::with_capacity(txs_owned.len() * 2);
            let mut seen_cms: HashSet<[u8; 32]> = HashSet::with_capacity(txs_owned.len() * 2);
            let mut known_roots_cache: HashMap<[u8; 32], bool> = HashMap::new();
            let mut receipts: Vec<TxReceipt> = Vec::with_capacity(txs_owned.len());
            let mut total_base_fee_burned: u128 = 0;
            let mut total_priority_tips: u128 = 0;

            for (tx_idx, (env, pre)) in txs_owned.iter().zip(pre_verified.iter()).enumerate() {
                let tx_hash = tx_hashes[tx_idx];
                if !pre.valid {
                    receipts.push(TxReceipt {
                        tx_hash,
                        block_height,
                        tx_index: tx_idx as u32,
                        success: false,
                        status: pre
                            .reason
                            .clone()
                            .unwrap_or_else(|| "invalid signature".into()),
                        fuel_consumed: pre.pq_fuel,
                        gas_paid: 0,
                        base_fee_burned: 0,
                        priority_tip: 0,
                        deployed_contract: None,
                        events: vec![],
                        output: Vec::new(),
                    });
                    continue;
                }
                let TxKind::Shielded(s) = &env.body.kind else {
                    unreachable!();
                };
                // FORLICA-016: Propagate state I/O error with `?` instead of `.unwrap_or(false)`!
                let anchor_ok = if let Some(&cached) = known_roots_cache.get(&s.anchor_root) {
                    cached
                } else {
                    let ok = provider_c.is_known_note_root(&s.anchor_root)?;
                    known_roots_cache.insert(s.anchor_root, ok);
                    ok
                };
                let mut stateful_err: Option<String> = None;
                if !anchor_ok {
                    stateful_err = Some("unknown shielded anchor_root".to_string());
                } else {
                    for nf in &s.nullifiers {
                        if used_nfs.contains(nf) || provider_c.has_nullifier(nf)? {
                            stateful_err = Some(
                                "shielded note double-spend (nullifier already spent)".to_string(),
                            );
                            break;
                        }
                    }
                    // Grok MONETARY-005: Reject duplicate output_commitments (both in-block AND historical!).
                    if stateful_err.is_none() {
                        for cm in &s.output_commitments {
                            if seen_cms.contains(cm) || provider_c.has_note_commitment(cm)? {
                                stateful_err = Some(
                                    "MONETARY-005: duplicate shielded output_commitment"
                                        .to_string(),
                                );
                                break;
                            }
                        }
                    }
                }
                if let Some(err_msg) = stateful_err {
                    receipts.push(TxReceipt {
                        tx_hash,
                        block_height,
                        tx_index: tx_idx as u32,
                        success: false,
                        status: err_msg,
                        fuel_consumed: pre.pq_fuel,
                        gas_paid: 0,
                        base_fee_burned: 0,
                        priority_tip: 0,
                        deployed_contract: None,
                        events: vec![],
                        output: Vec::new(),
                    });
                    continue;
                }
                let fuel = SHIELDED_TRANSFER_FLAT_GAS.saturating_add(pre.pq_fuel);
                let min_fee_needed = match required_shielded_base_fee(
                    fixed_resource_fees,
                    base_fee,
                    env.body.gas_limit,
                    pre.pq_fuel,
                    s,
                ) {
                    Ok(v) => v,
                    Err(_) => {
                        let out = rejected_underfunded_shielded(
                            tx_idx,
                            tx_hash,
                            block_height,
                            fuel,
                            s.fee,
                            u128::MAX,
                        );
                        receipts.push(out.receipt);
                        continue;
                    }
                };
                if s.fee < min_fee_needed {
                    let out = rejected_underfunded_shielded(
                        tx_idx,
                        tx_hash,
                        block_height,
                        fuel,
                        s.fee,
                        min_fee_needed,
                    );
                    receipts.push(out.receipt);
                    continue;
                }
                if fuel > env.body.gas_limit {
                    // `MONETARY-013`: Do NOT settle output notes on a failed `OutOfFuel` shielded tx!
                    receipts.push(TxReceipt {
                        tx_hash,
                        block_height,
                        tx_index: tx_idx as u32,
                        success: false,
                        status: "OutOfFuel (below flat shielded transfer gas)".into(),
                        fuel_consumed: env.body.gas_limit,
                        gas_paid: 0,
                        base_fee_burned: 0,
                        priority_tip: 0,
                        deployed_contract: None,
                        events: vec![],
                        output: Vec::new(),
                    });
                    continue;
                }
                let burned = min_fee_needed.min(s.fee);
                let tip = s.fee.saturating_sub(burned);
                total_base_fee_burned = total_base_fee_burned.saturating_add(burned);
                total_priority_tips = total_priority_tips.saturating_add(tip);
                for nf in &s.nullifiers {
                    used_nfs.insert(*nf);
                    batch.nullifiers.push(*nf);
                }
                for (cm, enc) in s.output_commitments.iter().zip(s.encrypted_notes.iter()) {
                    seen_cms.insert(*cm);
                    batch.new_notes.push((*cm, enc.clone()));
                }
                receipts.push(TxReceipt {
                    tx_hash,
                    block_height,
                    tx_index: tx_idx as u32,
                    success: true,
                    status: "Success".into(),
                    fuel_consumed: fuel,
                    gas_paid: s.fee,
                    base_fee_burned: burned,
                    priority_tip: tip,
                    deployed_contract: None,
                    events: vec![],
                    output: Vec::new(),
                });
            }

            let mut settled_proposer_tip_note: Option<ProposerTipNote> = None;
            match owned_tip {
                OwnedTipPolicy::LegacyPublicAccount => {
                    if total_priority_tips > 0 {
                        let mut proposer_acct = provider_c
                            .get_account(&proposer)?
                            .unwrap_or_default();
                        proposer_acct.balance =
                            proposer_acct.balance.saturating_add(total_priority_tips);
                        batch.accounts.insert(proposer, proposer_acct);
                    }
                }
                OwnedTipPolicy::V6Produce(maybe_addr) => {
                    if total_priority_tips > 0 {
                        if let Some(addr) = maybe_addr {
                            let tip_note = ProposerTipNote::seal(&addr, total_priority_tips)?;
                            batch
                                .new_notes
                                .push((tip_note.commitment, tip_note.encrypted_note.clone()));
                            settled_proposer_tip_note = Some(tip_note);
                        } else {
                            total_base_fee_burned =
                                total_base_fee_burned.saturating_add(total_priority_tips);
                            total_priority_tips = 0;
                        }
                    }
                }
                OwnedTipPolicy::V6Verify(maybe_tip_note) => {
                    if total_priority_tips == 0 {
                        if maybe_tip_note.is_some() {
                            anyhow::bail!(
                                "protocol v6 block {block_height} attached proposer_tip_note with zero priority tips"
                            );
                        }
                    } else if let Some(tip_note) = maybe_tip_note {
                        if !tip_note.verify_value_for_protocol(total_priority_tips, pre_verify_proto) {
                            anyhow::bail!(
                                "protocol v6+ block {block_height} proposer_tip_note invalid or violates active KEM (total_priority_tips={total_priority_tips})"
                            );
                        }
                        batch
                            .new_notes
                            .push((tip_note.commitment, tip_note.encrypted_note.clone()));
                        settled_proposer_tip_note = Some(tip_note);
                    } else {
                        total_base_fee_burned =
                            total_base_fee_burned.saturating_add(total_priority_tips);
                        total_priority_tips = 0;
                    }
                }
            }

            let roots = provider_c.preview_batch_roots_staged(&mut batch)?;
            let n = txs_owned.len();
            Ok((
                BlockExecutionOutput {
                    roots,
                    receipts,
                    total_base_fee_burned,
                    total_priority_tips,
                    proposer_tip_note: settled_proposer_tip_note,
                    parallel_waves: 1,
                    max_wave_width: n,
                    gas_by_target: BTreeMap::new(),
                    vesting_releases: [0u128; 5],
                    total_contract_burned: 0,
                    total_custody_credit: 0,
                    total_custody_debit: 0,
                    total_sponsor_funded: 0,
                    total_sponsor_debited: 0,
                    total_deferred_escrowed: 0,
                    total_deferred_released: 0,
                    deferred_receipts: Vec::new(),
                },
                batch,
            ))
        })
        .await
        .map_err(|e| anyhow::anyhow!("pure-shielded block execution worker panicked: {e}"))?;
    }

    // Stage 1: Parallel PQ signature & KoalaBear FRI STARK proof pre-verification on host threads.
    let pre_verify_proto = if vm.protocol_version() == 0 {
        16
    } else {
        vm.protocol_version()
    };
    let pre_verified = parallel_pre_verify_with_seals_for_protocol(
        txs,
        chain_id,
        genesis_hash,
        vm.pq_fuel(),
        max_tx_gas,
        allow_shielded,
        shielded_only,
        allow_fee_sponsorship,
        allow_fip115_custody,
        batch_sealed_shielded_count,
        pre_verify_proto,
    );

    // Stage 2: Partition into conflict-free parallel execution waves.
    let waves = partition_parallel_waves(txs);
    let parallel_waves = waves.len();
    let max_wave_width = waves.iter().map(|w| w.len()).max().unwrap_or(0);

    let mut overlay = BlockOverlay::new(provider.clone());
    let mut receipts_map: BTreeMap<usize, TxReceipt> = BTreeMap::new();
    // STORAGE-003: Collect new notes keyed by canonical `tx_index` so multi-wave parallel execution
    // ALWAYS appends notes into `BlockOverlay` in strict canonical `tx_index` order!
    let mut new_notes_by_tx: BTreeMap<usize, Vec<([u8; 32], fort_crypto::EncryptedNote)>> =
        BTreeMap::new();
    let mut seen_block_commitments: HashSet<[u8; 32]> = HashSet::new();
    let mut gas_by_target: BTreeMap<Address, u64> = BTreeMap::new();
    let mut total_base_fee_burned: u128 = 0;
    let mut total_priority_tips: u128 = 0;
    let mut total_contract_burned: u128 = 0;
    let mut total_custody_credit: u128 = 0;
    let mut total_custody_debit: u128 = 0;
    let mut total_sponsor_funded: u128 = 0;
    let mut total_sponsor_debited: u128 = 0;
    let mut total_deferred_escrowed: u128 = 0;
    let mut total_deferred_released: u128 = 0;
    let mut deferred_receipts: Vec<DeferredExecutionReceipt> = Vec::new();

    // Phase 0 (Protocol V15+, FIP-117): Deterministic Reserved-Slot Deferred Execution & Bounded
    // Missed-Slot Catch-Up BEFORE any user transactions execute in parallel waves.
    if allow_deferred_execution {
        let due_slot = block_timestamp_to_due_slot(block_timestamp_ms);
        let due_entries =
            overlay.list_due_deferred(due_slot, MAX_DEFERRED_PER_BLOCK, MAX_DEFERRED_GAS_PER_BLOCK)?;
        for entry in due_entries {
            let snap = overlay.snapshot();
            let d_res = vm
                .execute_deferred_entry(&entry, block_height, block_timestamp_ms, snap.clone())
                .await?;

            // Exact-once removal: entry is unconditionally consumed even on guard=false, revert, trap, or OOF.
            let mut entry_batch = StateWriteBatch::default();
            entry_batch.deferred_updates.insert(entry.key(), None);
            total_deferred_released = total_deferred_released.saturating_add(entry.prepaid_fort);

            let fuel_used = d_res.fuel_consumed.min(entry.gas_limit);
            let used_fort = u128::from(fuel_used)
                .saturating_mul(DEFERRED_FEE_PER_FUEL)
                .min(entry.prepaid_fort);
            let unused_fort = entry.prepaid_fort.saturating_sub(used_fort);

            let mut final_body_succeeded = d_res.body_succeeded;
            let mut final_revert_reason = d_res.revert_reason.clone();
            let mut receipt_events: Vec<DeferredEventLog> = Vec::new();

            if final_body_succeeded {
                let mut body_batch = d_res.write_batch.unwrap_or_default();
                let mut conservation_ok = d_res
                    .legacy_root_emitted_total
                    .checked_add(d_res.custody_emitted_total)
                    == Some(d_res.emitted_value_total);

                // Reject duplicate shielded note commitments (`MONETARY-005`).
                if conservation_ok {
                    let mut entry_seen_cms = HashSet::new();
                    for (cm, _) in &body_batch.new_notes {
                        if !entry_seen_cms.insert(*cm)
                            || seen_block_commitments.contains(cm)
                            || overlay.has_note_commitment(cm)?
                        {
                            conservation_ok = false;
                            final_revert_reason =
                                Some("MONETARY-005: duplicate shielded note commitment in deferred body".into());
                            break;
                        }
                    }
                }

                if conservation_ok && !d_res.custody_final_balances.is_empty() {
                    let is_vesting_target =
                        fort_state::is_fip101_vesting_contract(&entry.effective_contract);
                    let mut sum_prev: Option<u128> = Some(0);
                    let mut sum_final: Option<u128> = Some(0);
                    let mut accts_to_update = Vec::with_capacity(d_res.custody_final_balances.len());
                    for (&c_addr, &final_bal) in &d_res.custody_final_balances {
                        let pre_acct = if let Some(cloned) = body_batch.accounts.get(&c_addr) {
                            cloned.clone()
                        } else {
                            snap.get_account(&c_addr)?
                        };
                        sum_prev = sum_prev.and_then(|s| s.checked_add(pre_acct.balance));
                        sum_final = sum_final.and_then(|s| s.checked_add(final_bal));
                        let mut updated = pre_acct;
                        updated.balance = final_bal;
                        accts_to_update.push((c_addr, updated));
                    }
                    if is_vesting_target
                        && !d_res
                            .custody_final_balances
                            .contains_key(&entry.effective_contract)
                    {
                        let lhs = sum_prev
                            .and_then(|s| s.checked_add(d_res.vesting_forwarded_total))
                            .and_then(|s| s.checked_add(d_res.sponsor_custody_reclaimed));
                        let rhs = sum_final
                            .and_then(|s| s.checked_add(d_res.custody_emitted_total))
                            .and_then(|v| v.checked_add(d_res.custody_burned))
                            .and_then(|v| v.checked_add(d_res.sponsor_custody_funded))
                            .and_then(|v| v.checked_add(d_res.deferred_custody_prepaid_fort));
                        let root_acct = snap.get_account(&entry.effective_contract)?;
                        let root_debit = d_res
                            .vesting_forwarded_total
                            .checked_add(d_res.legacy_root_emitted_total);
                        if lhs != rhs
                            || lhs.is_none()
                            || root_debit.is_none_or(|d| root_acct.balance < d)
                        {
                            conservation_ok = false;
                            final_revert_reason = Some(
                                "FIP-117: deferred vesting child custody conservation violated"
                                    .into(),
                            );
                        } else {
                            let mut updated_vesting = root_acct;
                            updated_vesting.balance =
                                updated_vesting.balance.saturating_sub(root_debit.unwrap());
                            body_batch
                                .accounts
                                .insert(entry.effective_contract, updated_vesting);
                            for (c_addr, updated) in accts_to_update {
                                body_batch.accounts.insert(c_addr, updated);
                            }
                        }
                    } else {
                        let lhs = sum_prev
                            .and_then(|s| s.checked_add(d_res.vesting_forwarded_total))
                            .and_then(|s| s.checked_add(d_res.sponsor_custody_reclaimed));
                        let rhs = sum_final
                            .and_then(|s| s.checked_add(d_res.emitted_value_total))
                            .and_then(|v| v.checked_add(d_res.custody_burned))
                            .and_then(|v| v.checked_add(d_res.sponsor_custody_funded))
                            .and_then(|v| v.checked_add(d_res.deferred_custody_prepaid_fort));
                        if lhs != rhs || lhs.is_none() {
                            conservation_ok = false;
                            final_revert_reason = Some(
                                "FIP-117: deferred body custody conservation invariant violated"
                                    .into(),
                            );
                        } else {
                            let claimed_sum: Option<u128> = d_res
                                .vesting_claimed_by_contract
                                .values()
                                .try_fold(0u128, |acc, &v| acc.checked_add(v));
                            if claimed_sum != Some(d_res.vesting_forwarded_total) {
                                conservation_ok = false;
                                final_revert_reason = Some(
                                    "FIP-117: deferred DAO vesting claim total mismatch".into(),
                                );
                            } else {
                                let mut vesting_debits =
                                    Vec::with_capacity(d_res.vesting_claimed_by_contract.len());
                                for (&v_addr, &claimed) in &d_res.vesting_claimed_by_contract {
                                    let mut v_acct = snap.get_account(&v_addr)?;
                                    if v_acct.balance < claimed {
                                        conservation_ok = false;
                                        final_revert_reason = Some(
                                            "FIP-117: insufficient vesting balance for deferred DAO pull"
                                                .into(),
                                        );
                                        break;
                                    }
                                    v_acct.balance -= claimed;
                                    vesting_debits.push((v_addr, v_acct));
                                }
                                if conservation_ok {
                                    for (v_addr, v_acct) in vesting_debits {
                                        body_batch.accounts.insert(v_addr, v_acct);
                                    }
                                    for (c_addr, updated) in accts_to_update {
                                        body_batch.accounts.insert(c_addr, updated);
                                    }
                                }
                            }
                        }
                    }
                } else if conservation_ok {
                    if d_res.sponsor_custody_funded > 0
                        || d_res.sponsor_custody_reclaimed > 0
                        || d_res.deferred_custody_prepaid_fort > 0
                        || !d_res.vesting_claimed_by_contract.is_empty()
                    {
                        conservation_ok = false;
                        final_revert_reason =
                            Some("FIP-117: deferred custody/sponsor mutation without custody_final_balances".into());
                    } else if d_res.emitted_value_total > 0 {
                        let mut updated = snap.get_account(&entry.effective_contract)?;
                        if updated.balance < d_res.emitted_value_total {
                            conservation_ok = false;
                            final_revert_reason =
                                Some("FIP-117: insufficient contract balance for deferred payout".into());
                        } else {
                            updated.balance -= d_res.emitted_value_total;
                            body_batch.accounts.insert(entry.effective_contract, updated);
                        }
                    }
                }

                if conservation_ok {
                    for (cm, _) in &body_batch.new_notes {
                        seen_block_commitments.insert(*cm);
                        overlay.record_seen_note_commitment(*cm);
                    }
                    let is_vesting = fort_state::is_fip101_vesting_contract(&entry.effective_contract);
                    let contract_burned = d_res
                        .custody_burned
                        .saturating_add(d_res.mode_b_custody_burned);
                    let custody_credit = if !is_vesting {
                        d_res
                            .vesting_forwarded_total
                            .saturating_add(d_res.sponsor_custody_reclaimed)
                    } else {
                        d_res
                            .vesting_forwarded_total
                            .saturating_add(d_res.sponsor_custody_reclaimed)
                    };
                    let custody_debit = if !is_vesting {
                        d_res
                            .emitted_value_total
                            .saturating_add(d_res.custody_burned)
                            .saturating_add(d_res.sponsor_custody_funded)
                            .saturating_add(d_res.deferred_custody_prepaid_fort)
                    } else {
                        d_res
                            .custody_emitted_total
                            .saturating_add(d_res.custody_burned)
                            .saturating_add(d_res.sponsor_custody_funded)
                            .saturating_add(d_res.deferred_custody_prepaid_fort)
                    };
                    total_contract_burned = total_contract_burned.saturating_add(contract_burned);
                    total_custody_credit = total_custody_credit.saturating_add(custody_credit);
                    total_custody_debit = total_custody_debit.saturating_add(custody_debit);
                    total_sponsor_funded =
                        total_sponsor_funded.saturating_add(d_res.sponsor_custody_funded);
                    total_sponsor_debited =
                        total_sponsor_debited.saturating_add(d_res.sponsor_custody_reclaimed);
                    total_deferred_escrowed =
                        total_deferred_escrowed.saturating_add(d_res.deferred_custody_prepaid_fort);
                    total_deferred_released =
                        total_deferred_released.saturating_add(d_res.deferred_cancelled_fort);
                    total_base_fee_burned =
                        total_base_fee_burned.saturating_add(d_res.deferred_cancelled_fort);
                    receipt_events = d_res
                        .events
                        .into_iter()
                        .map(|raw| {
                            let (emitter, inner) = fort_vm::slots::unwrap_event_emitter(&raw);
                            DeferredEventLog {
                                contract: emitter.unwrap_or(entry.effective_contract),
                                topic: "forlica".to_string(),
                                data: inner.to_vec(),
                            }
                        })
                        .collect();
                    entry_batch.merge(body_batch);
                } else {
                    final_body_succeeded = false;
                }
            }

            // Apply entry consumption + (if succeeded) body mutations BEFORE crediting unused prepaid FORT!
            overlay.apply_tx_batch(entry_batch);

            // Credit unused prepaid FORT (`DEFERRED-001` Option 1):
            // - Under V17+ hardening (`vm.v17_features()`):
            //   * Wallet/sponsor-funded outer timers (`!entry.funded_from_custody`) AND all
            //     pre-V17 entries (`!entry.v17_entry`, whose `entry_commitment()` does not bind
            //     `funded_from_custody`) ALWAYS burn 100% of `entry.prepaid_fort` into
            //     `total_base_fee_burned` (`unused_credited_custody = 0`).
            //   * V17+ nested timers funded from contract custody (`entry.v17_entry && entry.funded_from_custody`)
            //     refund `unused_fort` back into the non-vesting FIP-115 contract's free custody.
            // - Under V15/V16 historical replay (`!vm.v17_features()`): preserve pre-V17 behavior.
            let allow_unused_custody_refund = if vm.v17_features() {
                entry.v17_entry && entry.funded_from_custody
            } else {
                true
            };
            let (fee_burned, unused_credited_custody) = if allow_unused_custody_refund
                && unused_fort > 0
                && !fort_state::is_fip101_vesting_contract(&entry.effective_contract)
            {
                let mut acct = overlay.get_account(&entry.effective_contract)?;
                let existing_cs = overlay.get_custody_state(&entry.effective_contract)?;
                if existing_cs.is_some() || (acct.code_hash.is_some() && acct.balance == 0) {
                    let next_bal = acct
                        .balance
                        .checked_add(unused_fort)
                        .ok_or_else(|| anyhow::anyhow!("FIP-117 unused custody balance overflow"))?;
                    let mut cs = existing_cs.unwrap_or(ContractCustodyState {
                        custody_balance: acct.balance,
                        reserved_total: 0,
                        active_bucket_count: 0,
                    });
                    cs.custody_balance = cs
                        .custody_balance
                        .checked_add(unused_fort)
                        .ok_or_else(|| anyhow::anyhow!("FIP-117 unused custody_balance overflow"))?;
                    acct.balance = next_bal;
                    let mut credit_batch = StateWriteBatch::default();
                    credit_batch.accounts.insert(entry.effective_contract, acct);
                    credit_batch
                        .custody_updates
                        .insert(entry.effective_contract, cs);
                    overlay.apply_tx_batch(credit_batch);
                    total_custody_credit = total_custody_credit.saturating_add(unused_fort);
                    (used_fort, unused_fort)
                } else {
                    (entry.prepaid_fort, 0)
                }
            } else {
                (entry.prepaid_fort, 0)
            };

            total_base_fee_burned = total_base_fee_burned.saturating_add(fee_burned);
            deferred_receipts.push(DeferredExecutionReceipt {
                defer_id: entry.defer_id,
                target_slot: entry.target_slot,
                seq: entry.seq,
                effective_contract: entry.effective_contract,
                guard_executed: d_res.guard_executed,
                guard_passed: d_res.guard_passed,
                body_executed: d_res.body_executed,
                body_succeeded: final_body_succeeded,
                revert_reason: final_revert_reason,
                fuel_consumed: fuel_used,
                fee_burned,
                unused_credited_custody,
                events: receipt_events,
            });
        }
    }

    // FIP-117 Cross-Wave Serializability Checkpoint:
    // If multi-wave execution experiences a cross-wave deferred queue ordering inversion
    // (a lower `tx_index` in wave `w > 0` interacts with the deferred queue after a higher
    // `tx_index` in an earlier wave already touched/mutated it), we deterministically roll back
    // to this exact post-Phase-0 checkpoint and execute `0..txs.len()` in strict canonical order.
    let phase0_checkpoint = if allow_deferred_execution && waves.len() > 1 {
        Some((
            overlay.clone(),
            seen_block_commitments.clone(),
            total_base_fee_burned,
            total_priority_tips,
            total_contract_burned,
            total_custody_credit,
            total_custody_debit,
            total_sponsor_funded,
            total_sponsor_debited,
            total_deferred_escrowed,
            total_deferred_released,
        ))
    } else {
        None
    };

    let mut max_deferred_mutator_tx_idx: Option<usize> = None;
    let mut max_deferred_toucher_tx_idx: Option<usize> = None;
    let mut cross_wave_deferred_conflict = false;

    // Stage 3: Execute each wave concurrently against its immutable snapshot, then apply in order.
    'wave_loop: for (wave_idx, wave) in waves.into_iter().enumerate() {
        let snapshot = overlay.snapshot();
        // Count how many txs in this wave touch each target contract so concurrent key-sharded
        // calls cannot race to withdraw from the same contract's `Account.balance` (`[C-02]`).
        let mut wave_target_counts: HashMap<Address, usize> = HashMap::new();
        for &tx_idx in &wave {
            match &txs[tx_idx].body.kind {
                TxKind::Shielded(s) => {
                    if let Some(target) = s.target_contract {
                        *wave_target_counts.entry(target).or_insert(0) += 1;
                    }
                }
                TxKind::Public(p) => {
                    if let Some(to) = p.to {
                        *wave_target_counts.entry(to).or_insert(0) += 1;
                    }
                }
                TxKind::System(_) => {}
            }
        }

        // Precompute per-tx stateful validation errors and exclusivity flags against `snapshot`.
        let mut wave_prep: Vec<(usize, Option<String>, bool)> = Vec::with_capacity(wave.len());
        let mut wave_seen_cms: HashSet<[u8; 32]> = HashSet::new();
        for &tx_idx in &wave {
            let env = &txs[tx_idx];
            let pre = &pre_verified[tx_idx];

            let mut stateful_err: Option<String> = None;
            if pre.valid {
                if let TxKind::Shielded(s) = &env.body.kind {
                    if let Some(ref sp) = s.fee_sponsor {
                        let ref_height = block_height.saturating_sub(1);
                        if sp.expiry_height <= ref_height || sp.expiry_height > ref_height.saturating_add(64) {
                            stateful_err = Some(format!(
                                "FIP-103 sponsor expiry_height {} outside ({ref_height}, {}]",
                                sp.expiry_height,
                                ref_height.saturating_add(64)
                            ));
                        } else if overlay.has_sponsor_nonce(&sp.sponsor_id, sp.sponsor_nonce)? {
                            stateful_err = Some("FIP-103 sponsor nonce already consumed".to_string());
                        } else if let Some(budget) = overlay.get_sponsor_budget(&sp.sponsor_id)? {
                            let cur_ep = block_height / sponsor_epoch_blocks.max(1);
                            let last_ep = overlay.get_sponsor_epoch(&sp.sponsor_id)?;
                            let eff_spent = effective_sponsor_epoch_spent(&budget, last_ep, cur_ep);
                            if let Some(meta) = overlay.get_sponsor_budget_meta(&sp.sponsor_id)? {
                                if meta.is_expired(block_timestamp_ms) {
                                    stateful_err = Some("DAO-001: FIP-103 sponsor budget expired".to_string());
                                } else if meta.target_contract.is_some()
                                    && s.target_contract != meta.target_contract
                                {
                                    stateful_err = Some(
                                        "DAO-001: FIP-103 sponsor budget target_contract mismatch"
                                            .to_string(),
                                    );
                                }
                            }
                            if stateful_err.is_none() && sp.max_sponsored_fee > budget.max_fee_per_tx {
                                stateful_err = Some(format!(
                                    "FIP-103 max_sponsored_fee {} exceeds sponsor cap {}",
                                    sp.max_sponsored_fee, budget.max_fee_per_tx
                                ));
                            } else if stateful_err.is_none()
                                && sp.max_sponsored_fee > budget.remaining_budget
                            {
                                stateful_err = Some("FIP-103 insufficient sponsor remaining budget".to_string());
                            } else if stateful_err.is_none()
                                && eff_spent.saturating_add(sp.max_sponsored_fee)
                                    > budget.max_spend_per_epoch
                            {
                                stateful_err = Some("FIP-103 sponsor epoch spending cap exceeded".to_string());
                            }
                        } else {
                            stateful_err = Some("FIP-103 unknown sponsor_id".to_string());
                        }
                    }
                    if stateful_err.is_none() && (!s.nullifiers.is_empty() || s.fee_sponsor.is_none()) {
                        if !overlay.is_known_note_root(&s.anchor_root)? {
                            stateful_err = Some("unknown shielded anchor_root".to_string());
                        } else {
                            for nf in &s.nullifiers {
                                if overlay.has_nullifier(nf)? {
                                    stateful_err = Some(
                                        "shielded note double-spend (nullifier already spent)"
                                            .to_string(),
                                    );
                                    break;
                                }
                            }
                        }
                    }
                    // Grok MONETARY-005: Reject duplicate output_commitments (in-block AND historical!).
                    if stateful_err.is_none() {
                        for cm in &s.output_commitments {
                            if seen_block_commitments.contains(cm)
                                || !wave_seen_cms.insert(*cm)
                                || overlay.has_note_commitment(cm)?
                            {
                                stateful_err = Some(
                                    "MONETARY-005: duplicate shielded output_commitment"
                                        .to_string(),
                                );
                                break;
                            }
                        }
                    }
                }
            }

            let target_exclusive = match &env.body.kind {
                TxKind::Shielded(s) => s
                    .target_contract
                    .map(|c| wave_target_counts.get(&c).copied().unwrap_or(0) <= 1)
                    .unwrap_or(true),
                TxKind::Public(p) => p
                    .to
                    .map(|c| wave_target_counts.get(&c).copied().unwrap_or(0) <= 1)
                    .unwrap_or(true),
                TxKind::System(_) => true,
            };
            wave_prep.push((tx_idx, stateful_err, target_exclusive));
        }

        // FORLICA-015: Execute wave concurrently; if ANY tx hits an internal VM / Wasmtime pooling
        // exhaustion error, deterministically retry the entire wave sequentially (`concurrency = 1`)
        // against the exact same `snapshot`, propagating `Err` if sequential execution also fails
        // (NEVER committing nondeterministic `"VmError"` receipts!).
        let futs: Vec<_> = wave_prep
            .iter()
            .map(|(tx_idx, stateful_err, target_exclusive)| {
                execute_single_tx(
                    *tx_idx,
                    chain_id,
                    genesis_hash,
                    block_height,
                    block_timestamp_ms,
                    allow_fee_sponsorship,
                    sponsor_epoch_blocks,
                    fixed_resource_fees,
                    &txs[*tx_idx],
                    &pre_verified[*tx_idx],
                    stateful_err.clone(),
                    *target_exclusive,
                    snapshot.clone(),
                    vm,
                    fee_market,
                    bootstrap_committee,
                )
            })
            .collect();
        let par_results: Vec<Result<ExecutedTx>> = join_all(futs).await;
        let mut outcomes: Vec<ExecutedTx> = if par_results.iter().all(|r| r.is_ok()) {
            par_results.into_iter().map(|r| r.unwrap()).collect()
        } else if wave_prep.len() > 1 {
            tracing::warn!(
                block_height,
                wave_len = wave_prep.len(),
                "FORLICA-015: parallel wave encountered internal VM/pool error; retrying wave deterministically with concurrency=1"
            );
            let mut seq_outcomes = Vec::with_capacity(wave_prep.len());
            for (tx_idx, stateful_err, target_exclusive) in &wave_prep {
                let res = execute_single_tx(
                    *tx_idx,
                    chain_id,
                    genesis_hash,
                    block_height,
                    block_timestamp_ms,
                    allow_fee_sponsorship,
                    sponsor_epoch_blocks,
                    fixed_resource_fees,
                    &txs[*tx_idx],
                    &pre_verified[*tx_idx],
                    stateful_err.clone(),
                    *target_exclusive,
                    snapshot.clone(),
                    vm,
                    fee_market,
                    bootstrap_committee,
                )
                .await?;
                seq_outcomes.push(res);
            }
            seq_outcomes
        } else {
            let mut seq_outcomes = Vec::with_capacity(1);
            for r in par_results {
                seq_outcomes.push(r?);
            }
            seq_outcomes
        };

        // Apply outcomes in strict canonical tx_index order for bit-for-bit determinism!
        outcomes.sort_by_key(|o| o.outcome.tx_index);

        let wave_prep_map: HashMap<usize, (Option<String>, bool)> = wave_prep
            .into_iter()
            .map(|(idx, err, excl)| (idx, (err, excl)))
            .collect();
        let mut wave_deferred_dirty = false;
        let mut wave_mutated_sponsors: HashMap<[u8; 32], usize> = HashMap::new();

        for mut executed in outcomes {
            // FIP-117 Parallel Wave Race Elimination + MONETARY-007 Same-Wave Note Collision Guard:
            // If an earlier tx in this parallel wave scheduled a deferred entry AND this tx
            // touched the deferred queue, OR if this tx emitted a shielded note commitment that
            // collides with an earlier tx's note in this same wave, deterministically re-execute
            // ONLY this tx against the fresh post-earlier-tx `overlay.snapshot()` (which already
            // carries `record_seen_note_commitment` for all earlier notes in the block)!
            let same_wave_note_collision = executed.outcome.write_batch.as_ref().is_some_and(|b| {
                b.new_notes
                    .iter()
                    .any(|(cm, _)| seen_block_commitments.contains(cm))
            });
            if (executed.touched_deferred_queue && wave_deferred_dirty) || same_wave_note_collision {
                let tx_idx = executed.outcome.tx_index;
                let (mut stateful_err, target_exclusive) = wave_prep_map
                    .get(&tx_idx)
                    .cloned()
                    .unwrap_or((None, true));
                // MONETARY-007: Re-check outer `output_commitments` against already-applied
                // earlier txs in this wave/block (e.g. earlier tx VM-emitted a note matching
                // this tx's `output_commitments`) so stale `wave_prep` `None` NEVER lets a
                // duplicate commitment pass into `ordered_notes_batch` and abort block assembly!
                if stateful_err.is_none() {
                    if let TxKind::Shielded(ref s) = txs[tx_idx].body.kind {
                        for cm in &s.output_commitments {
                            if seen_block_commitments.contains(cm)
                                || overlay.has_note_commitment(cm)?
                            {
                                stateful_err = Some(
                                    "MONETARY-005: duplicate shielded output_commitment"
                                        .to_string(),
                                );
                                break;
                            }
                        }
                    }
                }
                executed = execute_single_tx(
                    tx_idx,
                    chain_id,
                    genesis_hash,
                    block_height,
                    block_timestamp_ms,
                    allow_fee_sponsorship,
                    sponsor_epoch_blocks,
                    fixed_resource_fees,
                    &txs[tx_idx],
                    &pre_verified[tx_idx],
                    stateful_err,
                    target_exclusive,
                    overlay.snapshot(),
                    vm,
                    fee_market,
                    bootstrap_committee,
                )
                .await?;
            }

            let executed_mutated_deferred = executed
                .outcome
                .write_batch
                .as_ref()
                .is_some_and(|b| !b.deferred_updates.is_empty());

            // FIP-117 Cross-Wave Serializability Check (Hazard A & Hazard B):
            // If wave_idx > 0 and this tx interacts with the deferred queue out of canonical
            // `tx_index` order relative to a higher-index tx from an earlier wave, fall back
            // to strict sequential canonical execution from the post-Phase-0 checkpoint.
            if wave_idx > 0 {
                let tx_idx = executed.outcome.tx_index;
                let hazard_a = executed.touched_deferred_queue
                    && max_deferred_mutator_tx_idx.is_some_and(|m| m > tx_idx);
                let hazard_b = executed_mutated_deferred
                    && max_deferred_toucher_tx_idx.is_some_and(|m| m > tx_idx);
                if hazard_a || hazard_b {
                    cross_wave_deferred_conflict = true;
                    break 'wave_loop;
                }
            }

            if executed_mutated_deferred {
                wave_deferred_dirty = true;
                max_deferred_mutator_tx_idx = Some(
                    max_deferred_mutator_tx_idx
                        .map_or(executed.outcome.tx_index, |m| m.max(executed.outcome.tx_index)),
                );
            }
            if executed.touched_deferred_queue || executed_mutated_deferred {
                max_deferred_toucher_tx_idx = Some(
                    max_deferred_toucher_tx_idx
                        .map_or(executed.outcome.tx_index, |m| m.max(executed.outcome.tx_index)),
                );
            }
            total_contract_burned =
                total_contract_burned.saturating_add(executed.contract_burned);
            total_custody_credit =
                total_custody_credit.saturating_add(executed.custody_credit);
            total_custody_debit =
                total_custody_debit.saturating_add(executed.custody_debit);
            total_sponsor_funded =
                total_sponsor_funded.saturating_add(executed.sponsor_funded);
            total_sponsor_debited =
                total_sponsor_debited.saturating_add(executed.sponsor_debited);
            total_deferred_escrowed =
                total_deferred_escrowed.saturating_add(executed.deferred_escrowed);
            total_deferred_released =
                total_deferred_released.saturating_add(executed.deferred_cancelled_fort);
            total_base_fee_burned =
                total_base_fee_burned.saturating_add(executed.deferred_cancelled_fort);
            let outcome = executed.outcome;
            if let Some(target) = outcome.hotspot_target {
                *gas_by_target.entry(target).or_insert(0) = gas_by_target
                    .get(&target)
                    .copied()
                    .unwrap_or(0)
                    .saturating_add(outcome.receipt.fuel_consumed);
            }
            total_base_fee_burned =
                total_base_fee_burned.saturating_add(outcome.receipt.base_fee_burned);
            total_priority_tips =
                total_priority_tips.saturating_add(outcome.receipt.priority_tip);

            if let Some(mut batch) = outcome.write_batch {
                // `MONETARY-001`: Defense-in-depth post-wave check rejecting concurrent mutations to
                // the same `sponsor_id` across two txs executing inside the same parallel wave.
                for sponsor_id in batch.sponsor_updates.keys() {
                    if let Some(prev_tx) = wave_mutated_sponsors.insert(*sponsor_id, outcome.tx_index)
                    {
                        anyhow::bail!(
                            "MONETARY-001: parallel wave serialized invariant violated — duplicate sponsor_updates {} across tx #{prev_tx} and tx #{}",
                            hex::encode(sponsor_id),
                            outcome.tx_index
                        );
                    }
                }
                // STORAGE-003 + MONETARY-007: Defer `new_notes` until after all waves finish so notes
                // append in strict ascending canonical `tx_index` order, while recording every accepted
                // commitment into `overlay` immediately so subsequent waves & re-executions see them!
                let tx_notes = std::mem::take(&mut batch.new_notes);
                if !tx_notes.is_empty() {
                    for (cm, _) in &tx_notes {
                        seen_block_commitments.insert(*cm);
                        overlay.record_seen_note_commitment(*cm);
                    }
                    new_notes_by_tx.insert(outcome.tx_index, tx_notes);
                }
                overlay.apply_tx_batch(batch);
            }
            receipts_map.insert(outcome.tx_index, outcome.receipt);
        }
    }

    // Deterministic sequential fallback whenever parallel waves had a cross-wave FIP-117
    // deferred queue ordering inversion (`HIGH-01`). Guarantees 100% canonical serializability!
    if cross_wave_deferred_conflict {
        if let Some((
            saved_overlay,
            saved_seen_block_commitments,
            saved_base_fee_burned,
            saved_priority_tips,
            saved_contract_burned,
            saved_custody_credit,
            saved_custody_debit,
            saved_sponsor_funded,
            saved_sponsor_debited,
            saved_deferred_escrowed,
            saved_deferred_released,
        )) = phase0_checkpoint
        {
            overlay = saved_overlay;
            seen_block_commitments = saved_seen_block_commitments;
            total_base_fee_burned = saved_base_fee_burned;
            total_priority_tips = saved_priority_tips;
            total_contract_burned = saved_contract_burned;
            total_custody_credit = saved_custody_credit;
            total_custody_debit = saved_custody_debit;
            total_sponsor_funded = saved_sponsor_funded;
            total_sponsor_debited = saved_sponsor_debited;
            total_deferred_escrowed = saved_deferred_escrowed;
            total_deferred_released = saved_deferred_released;
            receipts_map.clear();
            new_notes_by_tx.clear();
            gas_by_target.clear();

            for tx_idx in 0..txs.len() {
                let env = &txs[tx_idx];
                let pre = &pre_verified[tx_idx];
                let mut stateful_err: Option<String> = None;
                if pre.valid {
                    if let TxKind::Shielded(s) = &env.body.kind {
                        if let Some(ref sp) = s.fee_sponsor {
                            let ref_height = block_height.saturating_sub(1);
                            if sp.expiry_height <= ref_height
                                || sp.expiry_height > ref_height.saturating_add(64)
                            {
                                stateful_err = Some(format!(
                                    "FIP-103 sponsor expiry_height {} outside ({ref_height}, {}]",
                                    sp.expiry_height,
                                    ref_height.saturating_add(64)
                                ));
                            } else if overlay.has_sponsor_nonce(&sp.sponsor_id, sp.sponsor_nonce)? {
                                stateful_err =
                                    Some("FIP-103 sponsor nonce already consumed".to_string());
                            } else if let Some(budget) =
                                overlay.get_sponsor_budget(&sp.sponsor_id)?
                            {
                                let cur_ep = block_height / sponsor_epoch_blocks.max(1);
                                let last_ep = overlay.get_sponsor_epoch(&sp.sponsor_id)?;
                                let eff_spent =
                                    effective_sponsor_epoch_spent(&budget, last_ep, cur_ep);
                                if let Some(meta) =
                                    overlay.get_sponsor_budget_meta(&sp.sponsor_id)?
                                {
                                    if meta.is_expired(block_timestamp_ms) {
                                        stateful_err = Some(
                                            "DAO-001: FIP-103 sponsor budget expired".to_string(),
                                        );
                                    } else if meta.target_contract.is_some()
                                        && s.target_contract != meta.target_contract
                                    {
                                        stateful_err = Some(
                                            "DAO-001: FIP-103 sponsor budget target_contract mismatch"
                                                .to_string(),
                                        );
                                    }
                                }
                                if stateful_err.is_none()
                                    && sp.max_sponsored_fee > budget.max_fee_per_tx
                                {
                                    stateful_err = Some(format!(
                                        "FIP-103 max_sponsored_fee {} exceeds sponsor cap {}",
                                        sp.max_sponsored_fee, budget.max_fee_per_tx
                                    ));
                                } else if stateful_err.is_none()
                                    && sp.max_sponsored_fee > budget.remaining_budget
                                {
                                    stateful_err = Some(
                                        "FIP-103 insufficient sponsor remaining budget".to_string(),
                                    );
                                } else if stateful_err.is_none()
                                    && eff_spent.saturating_add(sp.max_sponsored_fee)
                                        > budget.max_spend_per_epoch
                                {
                                    stateful_err = Some(
                                        "FIP-103 sponsor epoch spending cap exceeded".to_string(),
                                    );
                                }
                            } else {
                                stateful_err = Some("FIP-103 unknown sponsor_id".to_string());
                            }
                        }
                        if stateful_err.is_none()
                            && (!s.nullifiers.is_empty() || s.fee_sponsor.is_none())
                        {
                            if !overlay.is_known_note_root(&s.anchor_root)? {
                                stateful_err = Some("unknown shielded anchor_root".to_string());
                            } else {
                                for nf in &s.nullifiers {
                                    if overlay.has_nullifier(nf)? {
                                        stateful_err = Some(
                                            "shielded note double-spend (nullifier already spent)"
                                                .to_string(),
                                        );
                                        break;
                                    }
                                }
                            }
                        }
                        if stateful_err.is_none() {
                            let mut tx_seen_cms: HashSet<[u8; 32]> = HashSet::new();
                            for cm in &s.output_commitments {
                                if seen_block_commitments.contains(cm)
                                    || !tx_seen_cms.insert(*cm)
                                    || overlay.has_note_commitment(cm)?
                                {
                                    stateful_err = Some(
                                        "MONETARY-005: duplicate shielded output_commitment"
                                            .to_string(),
                                    );
                                    break;
                                }
                            }
                        }
                    }
                }
                let executed = execute_single_tx(
                    tx_idx,
                    chain_id,
                    genesis_hash,
                    block_height,
                    block_timestamp_ms,
                    allow_fee_sponsorship,
                    sponsor_epoch_blocks,
                    fixed_resource_fees,
                    env,
                    pre,
                    stateful_err,
                    true,
                    overlay.snapshot(),
                    vm,
                    fee_market,
                    bootstrap_committee,
                )
                .await?;
                total_contract_burned =
                    total_contract_burned.saturating_add(executed.contract_burned);
                total_custody_credit =
                    total_custody_credit.saturating_add(executed.custody_credit);
                total_custody_debit =
                    total_custody_debit.saturating_add(executed.custody_debit);
                total_sponsor_funded =
                    total_sponsor_funded.saturating_add(executed.sponsor_funded);
                total_sponsor_debited =
                    total_sponsor_debited.saturating_add(executed.sponsor_debited);
                total_deferred_escrowed =
                    total_deferred_escrowed.saturating_add(executed.deferred_escrowed);
                total_deferred_released =
                    total_deferred_released.saturating_add(executed.deferred_cancelled_fort);
                total_base_fee_burned =
                    total_base_fee_burned.saturating_add(executed.deferred_cancelled_fort);
                let outcome = executed.outcome;
                if let Some(target) = outcome.hotspot_target {
                    *gas_by_target.entry(target).or_insert(0) = gas_by_target
                        .get(&target)
                        .copied()
                        .unwrap_or(0)
                        .saturating_add(outcome.receipt.fuel_consumed);
                }
                total_base_fee_burned =
                    total_base_fee_burned.saturating_add(outcome.receipt.base_fee_burned);
                total_priority_tips =
                    total_priority_tips.saturating_add(outcome.receipt.priority_tip);
                if let Some(mut batch) = outcome.write_batch {
                    let tx_notes = std::mem::take(&mut batch.new_notes);
                    if !tx_notes.is_empty() {
                        for (cm, _) in &tx_notes {
                            seen_block_commitments.insert(*cm);
                            overlay.record_seen_note_commitment(*cm);
                        }
                        new_notes_by_tx.insert(outcome.tx_index, tx_notes);
                    }
                    overlay.apply_tx_batch(batch);
                }
                receipts_map.insert(outcome.tx_index, outcome.receipt);
            }
        }
    }

    // STORAGE-003: Append all transaction notes into `BlockOverlay` in strict ascending `tx_index` order!
    if !new_notes_by_tx.is_empty() {
        let mut ordered_notes_batch = StateWriteBatch::default();
        for (_tx_idx, notes) in new_notes_by_tx {
            ordered_notes_batch.new_notes.extend(notes);
        }
        overlay.apply_tx_batch(ordered_notes_batch);
    }

    // Settle collected priority tips according to protocol version (`[A16]`):
    // - V1–V5 (`LegacyPublicAccount`): historical replay compatibility (credits proposer public balance).
    // - V6+ (`V6Produce` / `V6Verify`): ZERO public account balance increase! Either mints exactly ONE
    //   independently verifiable shielded proposer reward note (`ProposerTipNote`) OR deterministically
    //   burns 100% of `total_priority_tips` into `total_base_fee_burned`.
    let mut settled_proposer_tip_note: Option<ProposerTipNote> = None;
    match tip_policy {
        ProposerTipPolicy::LegacyPublicAccount => {
            if total_priority_tips > 0 {
                let mut proposer_acct = overlay.get_account(&proposer)?;
                proposer_acct.balance = proposer_acct.balance.saturating_add(total_priority_tips);
                let mut tip_batch = StateWriteBatch::default();
                tip_batch.accounts.insert(proposer, proposer_acct);
                overlay.apply_tx_batch(tip_batch);
            }
        }
        ProposerTipPolicy::V6Produce(maybe_shielded_addr) => {
            if total_priority_tips > 0 {
                if let Some(addr) = maybe_shielded_addr {
                    let tip_note = ProposerTipNote::seal(addr, total_priority_tips)?;
                    let mut tip_batch = StateWriteBatch::default();
                    tip_batch
                        .new_notes
                        .push((tip_note.commitment, tip_note.encrypted_note.clone()));
                    overlay.apply_tx_batch(tip_batch);
                    settled_proposer_tip_note = Some(tip_note);
                } else {
                    // Deterministic 100% burn when no shielded proposer destination is configured.
                    total_base_fee_burned =
                        total_base_fee_burned.saturating_add(total_priority_tips);
                    total_priority_tips = 0;
                }
            }
        }
        ProposerTipPolicy::V6Verify(maybe_tip_note) => {
            if total_priority_tips == 0 {
                if maybe_tip_note.is_some() {
                    anyhow::bail!(
                        "protocol v6 block {block_height} attached proposer_tip_note with zero priority tips"
                    );
                }
            } else if let Some(tip_note) = maybe_tip_note {
                if !tip_note.verify_value_for_protocol(total_priority_tips, pre_verify_proto) {
                    anyhow::bail!(
                        "protocol v6+ block {block_height} proposer_tip_note invalid or violates active KEM (total_priority_tips={total_priority_tips})"
                    );
                }
                let mut tip_batch = StateWriteBatch::default();
                tip_batch
                    .new_notes
                    .push((tip_note.commitment, tip_note.encrypted_note.clone()));
                overlay.apply_tx_batch(tip_batch);
                settled_proposer_tip_note = Some(tip_note.clone());
            } else {
                // No proposer tip note attached -> deterministic 100% burn under V6.
                total_base_fee_burned = total_base_fee_burned.saturating_add(total_priority_tips);
                total_priority_tips = 0;
            }
        }
    }

    // Stage 4: Preview exact resulting Merkle roots WITHOUT committing yet (`[P0-03]`)!
    let mut batch = overlay.into_batch();
    let mut vesting_releases = [0u128; 5];
    if fort_state::treasury::is_monetary_policy_chain(chain_id) {
        for role_idx in 0..5usize {
            let v_addr = fort_state::treasury::vesting_contract_address_for_chain(
                chain_id,
                role_idx as u8,
            );
            if let Some(next_acct) = batch.accounts.get(&v_addr) {
                let prev_balance = provider
                    .get_account(&v_addr)?
                    .map(|a| a.balance)
                    .unwrap_or(0);
                if next_acct.balance < prev_balance {
                    vesting_releases[role_idx] = prev_balance - next_acct.balance;
                }
            }
        }
    }
    let roots = provider.preview_batch_roots_staged(&mut batch)?;
    let receipts: Vec<TxReceipt> = receipts_map.into_values().collect();

    Ok((
        BlockExecutionOutput {
            roots,
            receipts,
            total_base_fee_burned,
            total_priority_tips,
            proposer_tip_note: settled_proposer_tip_note,
            parallel_waves,
            max_wave_width,
            gas_by_target,
            vesting_releases,
            total_contract_burned,
            total_custody_credit,
            total_custody_debit,
            total_sponsor_funded,
            total_sponsor_debited,
            total_deferred_escrowed,
            total_deferred_released,
            deferred_receipts,
        },
        batch,
    ))
}

#[allow(clippy::too_many_arguments)]
async fn execute_single_tx(
    tx_index: usize,
    chain_id: u64,
    genesis_hash: [u8; 32],
    block_height: u64,
    block_timestamp_ms: u64,
    allow_fee_sponsorship: bool,
    sponsor_epoch_blocks: u64,
    fixed_resource_fees: bool,
    env: &TxEnvelope,
    pre: &PreVerifyOutcome,
    stateful_err: Option<String>,
    target_exclusive: bool,
    snapshot: StateSnapshot,
    vm: &FortVm,
    fee_market: &LocalFeeMarket,
    bootstrap_committee: Option<&[Address]>,
) -> Result<ExecutedTx> {
    let tx_hash = env.tx_hash();

    if !pre.valid {
        return Ok(SingleTxOutcome {
            tx_index,
            receipt: TxReceipt {
                tx_hash,
                block_height,
                tx_index: tx_index as u32,
                success: false,
                status: pre
                    .reason
                    .clone()
                    .unwrap_or_else(|| "invalid signature".into()),
                fuel_consumed: pre.pq_fuel,
                gas_paid: 0,
                base_fee_burned: 0,
                priority_tip: 0,
                deployed_contract: None,
                events: vec![],
                output: Vec::new(),
            },
            write_batch: None,
            hotspot_target: None,
        }
        .into());
    }

    if let Some(err_msg) = stateful_err {
        return Ok(SingleTxOutcome {
            tx_index,
            receipt: TxReceipt {
                tx_hash,
                block_height,
                tx_index: tx_index as u32,
                success: false,
                status: err_msg,
                fuel_consumed: pre.pq_fuel,
                gas_paid: 0,
                base_fee_burned: 0,
                priority_tip: 0,
                deployed_contract: None,
                events: vec![],
                output: Vec::new(),
            },
            write_batch: None,
            hotspot_target: None,
        }
        .into());
    }

    match &env.body.kind {
        TxKind::Shielded(s) => {
            execute_shielded_tx(
                tx_index,
                tx_hash,
                chain_id,
                genesis_hash,
                block_height,
                block_timestamp_ms,
                allow_fee_sponsorship,
                sponsor_epoch_blocks,
                fixed_resource_fees,
                env,
                s,
                pre.pq_fuel,
                target_exclusive,
                snapshot,
                vm,
                fee_market,
            )
            .await
        }
        TxKind::Public(p) => {
            let sender = pre.public_sender.unwrap_or(Address::ZERO);
            execute_public_tx(
                tx_index,
                tx_hash,
                block_height,
                block_timestamp_ms,
                env,
                p,
                sender,
                pre.pq_fuel,
                target_exclusive,
                snapshot,
                vm,
                fee_market,
            )
            .await
        }
        TxKind::System(sys) => {
            let pubkey = match &env.witness {
                TxWitness::PqSig { pubkey, .. } => pubkey.as_slice(),
                _ => &[],
            };
            Ok(execute_system_tx(
                tx_index,
                tx_hash,
                chain_id,
                genesis_hash,
                block_height,
                vm.protocol_version(),
                vm.v16_features(),
                vm.v17_features(),
                sys,
                pubkey,
                snapshot,
                bootstrap_committee,
            )
            .into())
        }
    }
}

/// Durable rate-limit & sequence namespace for Protocol V13 fee-free `TxKind::System`.
pub fn system_tx_registry_address() -> Address {
    Address(fort_crypto::sha3_256(b"fort:v13:system-tx:registry:v1"))
}

/// Maximum fee-free `TxKind::System` transactions admitted per `(sender, epoch)` (`FIP-100`).
pub const MAX_SYSTEM_TXS_PER_EPOCH_PER_SENDER: u64 = 64;
/// Maximum `TxKind::System` transactions permitted in a single block (prevents block censorship!).
pub const MAX_SYSTEM_TXS_PER_BLOCK: usize = 16;

/// Unified canonical epoch index for block `height` (`1`-indexed: heights `1..=bpe` -> epoch `1`).
pub fn epoch_for_block_height(height: u64, blocks_per_epoch: u64) -> u64 {
    if height == 0 {
        0
    } else {
        ((height - 1) / blocks_per_epoch.max(1)) + 1
    }
}

/// Shared synchronized active consensus epoch (`last_settled_epoch + 1`) read identically by
/// `scheduler.rs` (`execute_system_tx`) and `node.rs` (`stage_post_exec_subsystems`) so both
/// fresh V13 chains and mid-chain upgraded networks agree on the exact epoch number even on
/// epoch-boundary blocks (`MONETARY-001` / `CONSENSUS-012`).
pub fn current_consensus_epoch(
    provider: Arc<dyn StateProvider>,
    chain_id: u64,
    block_height: u64,
    blocks_per_epoch: u64,
) -> u64 {
    let eng = crate::epoch::EpochEngine::new(
        provider,
        crate::epoch::EpochConfig {
            chain_id,
            blocks_per_epoch: blocks_per_epoch.max(1),
            ..Default::default()
        },
    );
    match eng.load_state() {
        Ok(st) => st.last_settled_epoch.saturating_add(1),
        Err(_) => epoch_for_block_height(block_height, blocks_per_epoch),
    }
}

/// Hard cap on newly registered non-committee storage providers per epoch (`Grok NETWORK-001` Sybil guard).
pub const MAX_NEW_PROVIDERS_PER_EPOCH: u64 = 32;

#[allow(clippy::too_many_arguments)]
fn execute_system_tx(
    tx_index: usize,
    tx_hash: [u8; 32],
    chain_id: u64,
    genesis_hash: [u8; 32],
    block_height: u64,
    protocol_version: u32,
    v16_hardening: bool,
    v17_hardening: bool,
    sys: &crate::types::SystemTxBody,
    sender_pubkey: &[u8],
    snapshot: StateSnapshot,
    bootstrap_committee: Option<&[Address]>,
) -> SingleTxOutcome {
    let reject = |status: String| SingleTxOutcome {
        tx_index,
        receipt: TxReceipt {
            tx_hash,
            block_height,
            tx_index: tx_index as u32,
            success: false,
            status,
            fuel_consumed: 0,
            gas_paid: 0,
            base_fee_burned: 0,
            priority_tip: 0,
            deployed_contract: None,
            events: vec![],
            output: Vec::new(),
        },
        write_batch: None,
        hotspot_target: None,
    };

    // CONSENSUS-006: Always reject cross-genesis SystemTx; require explicit genesis_hash at V16+!
    if let Some(gh) = sys.genesis_hash {
        if gh != genesis_hash {
            return reject(
                "CONSENSUS-006: TxKind::System genesis_hash does not match active network".into(),
            );
        }
    } else if v16_hardening {
        return reject(
            "CONSENSUS-006: Protocol V16+ requires TxKind::System genesis_hash binding".into(),
        );
    }

    let reg = system_tx_registry_address();
    let mut seq_key = Vec::with_capacity(36);
    seq_key.extend_from_slice(b"seq:");
    seq_key.extend_from_slice(sys.sender.as_bytes());

    let mut epoch_cnt_key = Vec::with_capacity(44);
    epoch_cnt_key.extend_from_slice(b"cnt:");
    epoch_cnt_key.extend_from_slice(sys.sender.as_bytes());
    epoch_cnt_key.extend_from_slice(&sys.epoch.to_le_bytes());

    let epoch_cfg = crate::epoch::EpochConfig {
        chain_id,
        ..Default::default()
    };
    let bpe = epoch_cfg.blocks_per_epoch.max(1);
    let snap_prov_ep: Arc<dyn StateProvider> = Arc::new(SnapshotStateProvider {
        snapshot: snapshot.clone(),
    });
    let current_epoch = current_consensus_epoch(snap_prov_ep, chain_id, block_height, bpe);
    // MONETARY-001 + Grok NETWORK-001: Bind `sys.epoch` to the current chain epoch so an attacker
    // cannot bypass `MAX_SYSTEM_TXS_PER_EPOCH_PER_SENDER` by varying arbitrary future `sys.epoch`!
    if sys.epoch != current_epoch {
        return reject(format!(
            "rejected: system tx epoch {} != current chain epoch {current_epoch}",
            sys.epoch
        ));
    }

    let prev_seq = snapshot
        .get_storage(&reg, &seq_key)
        .ok()
        .flatten()
        .and_then(|v| v.try_into().ok().map(u64::from_le_bytes));
    if let Some(prev) = prev_seq {
        if sys.seq <= prev {
            return reject(format!(
                "rejected: system tx seq {} must be > previous seq {prev}",
                sys.seq
            ));
        }
    }

    let epoch_cnt = snapshot
        .get_storage(&reg, &epoch_cnt_key)
        .ok()
        .flatten()
        .and_then(|v| v.try_into().ok().map(u64::from_le_bytes))
        .unwrap_or(0);
    if epoch_cnt >= MAX_SYSTEM_TXS_PER_EPOCH_PER_SENDER {
        return reject(format!(
            "rejected: system tx epoch rate limit exceeded ({MAX_SYSTEM_TXS_PER_EPOCH_PER_SENDER})"
        ));
    }

    // MONETARY-001: Route EVERY `SystemTxAction` variant to its real staged consensus handler
    // backed by `SnapshotStateProvider` (ZERO no-op stubs!), enforcing provider/committee authorization
    // on all maintenance actions (`Grok NETWORK-001`, `CONSENSUS-006`).
    let snap_provider: Arc<dyn StateProvider> = Arc::new(SnapshotStateProvider { snapshot });
    let epoch_eng = crate::epoch::EpochEngine::new(snap_provider.clone(), epoch_cfg);
    let beacon_eng = crate::beacon::BeaconEngine::new(snap_provider.clone(), genesis_hash);
    let porep_eng =
        crate::porep::Fip106AdmissionEngine::new_for_network(snap_provider.clone(), chain_id, genesis_hash);
    let archive_svc = crate::archive_service::ArchiveService::new(snap_provider.clone());
    let por_eng = crate::por::PorAuditEngine::new(snap_provider.clone());
    let prover_eng = crate::prover_network::ProverNetworkEngine::new(snap_provider.clone());

    let epoch_state = epoch_eng.load_state().unwrap_or_default();
    let active_committee_addrs: Vec<Address> = {
        let from_meta: Vec<Address> = snap_provider
            .get_chain_meta_ext()
            .ok()
            .and_then(|m| m.active_committee)
            .map(|c| c.seats.into_iter().map(|s| s.validator).collect())
            .unwrap_or_default();
        if !from_meta.is_empty() {
            from_meta
        } else if let Some(boot) = bootstrap_committee.filter(|b| !b.is_empty()) {
            // `CONSENSUS-003` / `CAN-009`: Align Epoch-0 beacon & committee eligibility with the
            // active genesis bootstrap committee (minus any excluded equivocators) before the
            // first `ChainMetaExt.active_committee` snapshot is persisted!
            let excluded: std::collections::HashSet<Address> = snap_provider
                .get_chain_meta()
                .ok()
                .map(|m| m.excluded_validators.into_iter().collect())
                .unwrap_or_default();
            boot.iter()
                .copied()
                .filter(|a| !excluded.contains(a))
                .collect()
        } else {
            Vec::new()
        }
    };
    let beacon_committee: Vec<Address> = if !active_committee_addrs.is_empty() {
        active_committee_addrs.clone()
    } else {
        // `CONSENSUS-006`: In Epoch-0 fallback before `meta_ext.active_committee` is first persisted,
        // restrict beacon participation to non-equivocated providers with active sealed sectors
        // whenever any sealed sectors exist (preventing free 0-sector Epoch-0 registrants from biasing).
        let sealed_counts = epoch_state.active_sector_counts_by_provider();
        let sealed_providers: Vec<Address> = epoch_state
            .providers
            .values()
            .filter(|p| !p.equivocated && sealed_counts.get(&p.provider_id).copied().unwrap_or(0) > 0)
            .map(|p| p.address)
            .collect();
        if !sealed_providers.is_empty() {
            sealed_providers
        } else {
            epoch_state
                .providers
                .values()
                .filter(|p| !p.equivocated)
                .map(|p| p.address)
                .collect()
        }
    };

    let sender_registered = epoch_state
        .providers
        .values()
        .any(|p| p.address == sys.sender && !p.equivocated);
    let sender_in_committee = active_committee_addrs.contains(&sys.sender);
    let derived_sender_pid = crate::porep::derive_provider_id(sender_pubkey);

    let is_self_auth_action = matches!(
        sys.action,
        crate::types::SystemTxAction::RegisterValidator { .. }
            | crate::types::SystemTxAction::RegisterProverPayoutAddress { .. }
            | crate::types::SystemTxAction::ClaimProverEscrow { .. }
    );
    if !is_self_auth_action && !sender_registered && !sender_in_committee {
        return reject(format!(
            "rejected (NETWORK-001/MONETARY-001): sender {} is not a registered non-equivocated validator/provider",
            sys.sender.to_bech32m()
        ));
    }

    let action_result: Result<StateWriteBatch> = (|| -> Result<StateWriteBatch> {
        use crate::types::SystemTxAction;
        match &sys.action {
            SystemTxAction::RegisterValidator {
                operator_id,
                reward_payment_address,
            } => {
                anyhow::ensure!(
                    *operator_id != [0u8; 32],
                    "RegisterValidator operator_id must be non-zero"
                );
                anyhow::ensure!(
                    !reward_payment_address.is_empty(),
                    "RegisterValidator requires non-empty shielded reward_payment_address"
                );
                let valid_addr = std::str::from_utf8(reward_payment_address)
                    .ok()
                    .and_then(|s| fort_crypto::ShieldedPaymentAddress::from_forts3(s).ok())
                    .or_else(|| {
                        serde_json::from_slice::<fort_crypto::ShieldedPaymentAddress>(
                            reward_payment_address,
                        )
                        .ok()
                    })
                    .filter(|a| {
                        if v16_hardening {
                            a.validate_active_v16_keys().is_ok()
                        } else {
                            a.kem_alg == fort_crypto::KemAlg::MlKem768
                                && a.validate_public_keys().is_ok()
                        }
                    });
                anyhow::ensure!(
                    valid_addr.is_some(),
                    "RegisterValidator reward_payment_address must be a valid FIP-118 {} address",
                    if v16_hardening { "ML-KEM-1024 forts3:" } else { "ML-KEM-768" }
                );
                // `Grok NETWORK-001`: Enforce strict per-epoch cap on new unregistered provider registrations
                // to stop 0-FORT Sybil provider table bloat!
                let mut reg_cnt_key = Vec::with_capacity(16);
                reg_cnt_key.extend_from_slice(b"reg_cnt:");
                reg_cnt_key.extend_from_slice(&current_epoch.to_le_bytes());
                let prev_reg_cnt = snap_provider
                    .get_storage(&reg, &reg_cnt_key)?
                    .and_then(|v| v.try_into().ok().map(u64::from_le_bytes))
                    .unwrap_or(0);
                if !sender_registered && !sender_in_committee {
                    anyhow::ensure!(
                        prev_reg_cnt < MAX_NEW_PROVIDERS_PER_EPOCH,
                        "NETWORK-001: per-epoch new RegisterValidator limit ({MAX_NEW_PROVIDERS_PER_EPOCH}) reached"
                    );
                }
                let (_pid, mut b) = epoch_eng.stage_register_provider(
                    sys.sender,
                    *operator_id,
                    sender_pubkey.to_vec(),
                    reward_payment_address.clone(),
                )?;
                if !sender_registered && !sender_in_committee {
                    b.storage.insert(
                        (reg, reg_cnt_key),
                        Some(prev_reg_cnt.saturating_add(1).to_le_bytes().to_vec()),
                    );
                }
                Ok(b)
            }
            SystemTxAction::PreCommitSector {
                record,
                claimed_pc_id,
                proof_bytes,
                porep_signature,
                ..
            } => {
                anyhow::ensure!(
                    record.provider_pubkey.as_slice() == sender_pubkey,
                    "PreCommitSector provider_pubkey does not match system tx sender"
                );
                let batch_proof: fort_crypto::KoalaSdrBatchProof =
                    postcard::from_bytes(proof_bytes).map_err(|e| {
                        anyhow::anyhow!("STORAGE-001: PreCommitSector requires FTSEAL03 KoalaSdrBatchProof postcard payload: {e}")
                    })?;
                let beacon_summary = beacon_eng.load_summary()?;
                // `STORAGE-001`: During active epoch `current_epoch = last_settled_epoch + 1`,
                // `current_epoch`'s beacon does NOT finalize until end-of-epoch settlement!
                // Bind V17 `PreCommitSector` to the latest finalized beacon epoch:
                // - If `current_epoch` itself is already `Finalized`, accept it;
                // - Otherwise when `last_settled_epoch > 0`, require `beacon_eng.load_epoch(last_settled_epoch)`
                //   to be `Finalized` with non-zero `beacon_value`;
                // - On Epoch 1 (`last_settled_epoch == 0`), bind to the non-stalled genesis beacon seed.
                let last_settled_epoch = current_epoch.saturating_sub(1);
                let expected_b0 = if v17_hardening {
                    let cur_b = beacon_eng.load_epoch(current_epoch)?;
                    if cur_b.status == crate::beacon::BeaconStatus::Finalized
                        && cur_b.beacon_value != [0u8; 32]
                    {
                        cur_b.beacon_value
                    } else if last_settled_epoch > 0 {
                        let settled_b = beacon_eng.load_epoch(last_settled_epoch)?;
                        anyhow::ensure!(
                            settled_b.status == crate::beacon::BeaconStatus::Finalized
                                && settled_b.beacon_value != [0u8; 32],
                            "STORAGE-001: PreCommitSector requires a finalized beacon at epoch {last_settled_epoch} (got {:?})",
                            settled_b.status
                        );
                        settled_b.beacon_value
                    } else {
                        anyhow::ensure!(
                            !beacon_summary.latest_stalled
                                && beacon_summary.latest_beacon != [0u8; 32],
                            "STORAGE-001: PreCommitSector at epoch 1 requires non-stalled genesis chain beacon"
                        );
                        beacon_summary.latest_beacon
                    }
                } else {
                    anyhow::ensure!(
                        !beacon_summary.latest_stalled && beacon_summary.latest_beacon != [0u8; 32],
                        "STORAGE-007: PreCommitSector requires a finalized non-stalled chain beacon"
                    );
                    beacon_summary.latest_beacon
                };
                let meta_now = snap_provider.get_chain_meta().unwrap_or_default();
                anyhow::ensure!(
                    record.reg_anchor != [0u8; 32]
                        && (meta_now.last_block_hash == [0u8; 32]
                            || record.reg_anchor == meta_now.last_block_hash
                            || snap_provider.is_known_note_root(&record.reg_anchor).unwrap_or(false)),
                    "STORAGE-007: PreCommitSector reg_anchor does not bind to a known chain state anchor"
                );
                let (_entry, b) = porep_eng.stage_precommit_koala_sdr_for_protocol(
                    record,
                    *claimed_pc_id,
                    &batch_proof,
                    proof_bytes,
                    porep_signature,
                    Some((block_height, current_epoch, expected_b0)),
                    bpe,
                    v17_hardening,
                    protocol_version,
                )?;
                Ok(b)
            }
            SystemTxAction::ProveCommitSector {
                pc_id,
                beacon_1,
                proof_bytes,
                porep_signature,
                ..
            } => {
                let batch_proof: fort_crypto::KoalaSdrBatchProof =
                    postcard::from_bytes(proof_bytes).map_err(|e| {
                        anyhow::anyhow!("STORAGE-001: ProveCommitSector requires FTSEAL03 KoalaSdrBatchProof postcard payload: {e}")
                    })?;
                if v17_hardening {
                    let pre_entry = porep_eng
                        .get_entry(pc_id)?
                        .ok_or_else(|| anyhow::anyhow!("unknown precommit_id"))?;
                    // `STORAGE-001`: Unify `ProveCommitSector` challenge epoch strictly onto
                    // consensus-settled epochs (never raw `height / bpe` which diverges on mid-chain
                    // upgrades and points at the still-open epoch!).
                    // A sector precommitted in `reg_epoch` with `min_delay >= bpe` uses the finalized
                    // beacon from epoch `reg_epoch + (min_delay / bpe - 1)` (at minimum `reg_epoch`,
                    // which finalizes at the end of `reg_epoch` strictly after `beacon_0`!).
                    let delay_epochs = (pre_entry.record.min_delay / bpe.max(1)).max(1);
                    let mut challenge_epoch = pre_entry
                        .record
                        .reg_epoch
                        .saturating_add(delay_epochs.saturating_sub(1));
                    let mut chal_beacon = beacon_eng.load_epoch(challenge_epoch)?;
                    // If `PreCommitSector` bound to an already-finalized `reg_epoch` beacon (e.g. direct
                    // unit-test setup), advance to the immediately following finalized epoch `reg_epoch + 1`.
                    if chal_beacon.status == crate::beacon::BeaconStatus::Finalized
                        && chal_beacon.beacon_value == pre_entry.record.beacon_0
                    {
                        challenge_epoch = challenge_epoch.saturating_add(1);
                        chal_beacon = beacon_eng.load_epoch(challenge_epoch)?;
                    }
                    anyhow::ensure!(
                        chal_beacon.status == crate::beacon::BeaconStatus::Finalized
                            && chal_beacon.beacon_value != [0u8; 32],
                        "STORAGE-001: ProveCommitSector post-challenge epoch {challenge_epoch} beacon is {:?}, must be Finalized",
                        chal_beacon.status
                    );
                    anyhow::ensure!(
                        *beacon_1 == chal_beacon.beacon_value
                            && *beacon_1 != pre_entry.record.beacon_0,
                        "STORAGE-001: ProveCommitSector beacon_1 must match finalized challenge-epoch {challenge_epoch} beacon and differ from beacon_0"
                    );
                } else {
                    let beacon_summary = beacon_eng.load_summary()?;
                    anyhow::ensure!(
                        *beacon_1 == beacon_summary.latest_beacon && !beacon_summary.latest_stalled,
                        "ProveCommitSector beacon_1 does not match finalized chain randomness beacon"
                    );
                }
                let (entry, mut b) = porep_eng.stage_prove_commit_koala_sdr_for_protocol(
                    *pc_id,
                    block_height,
                    *beacon_1,
                    &batch_proof,
                    proof_bytes,
                    porep_signature,
                    protocol_version,
                )?;
                let (_sec, ep_b) = epoch_eng.stage_activate_sector(
                    entry.pc_id,
                    entry.provider_id,
                    entry.record.comm_r,
                    entry.record.kind,
                    current_epoch,
                )?;
                b.storage.extend(ep_b.storage);
                Ok(b)
            }
            SystemTxAction::SubmitPoSt {
                pc_id,
                epoch,
                cohort,
                response_bytes,
            } => {
                let brec = beacon_eng.load_epoch(*epoch)?;
                anyhow::ensure!(
                    brec.status == crate::beacon::BeaconStatus::Finalized,
                    "MONETARY-003: SubmitPoSt epoch {epoch} beacon is {:?}, must be Finalized",
                    brec.status
                );
                let seed =
                    crate::epoch::derive_post_challenge_seed(&brec.beacon_value, *epoch, *cohort, pc_id);
                let idxs = crate::post_pipeline::derive_fip107_region_indices(&seed, 0x7F_FFFF)
                    .ok_or_else(|| anyhow::anyhow!("FIP-107 region index derivation failed"))?;
                epoch_eng.stage_submit_post_verified_for_protocol(
                    *pc_id,
                    *epoch,
                    *cohort,
                    response_bytes,
                    &idxs,
                    Some(genesis_hash),
                    Some(brec.beacon_value),
                    v17_hardening,
                )
            }
            SystemTxAction::DeclareRecovery { pc_id, .. } => {
                epoch_eng.stage_declare_recovery(*pc_id, sys.sender)
            }
            SystemTxAction::SubmitRetrievalAudit { receipt_bytes } => {
                let (receipt, chunk_resp): (
                    crate::por::RetrievalAuditReceipt,
                    Option<crate::por::PorChunkResponse>,
                ) = postcard::from_bytes(receipt_bytes)
                    .or_else(|_| serde_json::from_slice(receipt_bytes))
                    .map_err(|e| anyhow::anyhow!("invalid SubmitRetrievalAudit payload: {e}"))?;
                anyhow::ensure!(
                    receipt.challenge.epoch == current_epoch,
                    "MONETARY-007: SubmitRetrievalAudit challenge epoch {} != active epoch {}",
                    receipt.challenge.epoch,
                    current_epoch
                );
                // `MONETARY-007`: Enforce challenge response timeout window on Failed receipts!
                let epoch_start_h = receipt
                    .challenge
                    .epoch
                    .saturating_sub(1)
                    .saturating_mul(bpe)
                    .saturating_add(1);
                let (_strikes, b) = por_eng.stage_submit_receipt_at_height(
                    &receipt,
                    chunk_resp.as_ref(),
                    &archive_svc,
                    &epoch_eng,
                    Some((block_height, epoch_start_h, 10)),
                )?;
                Ok(b)
            }
            SystemTxAction::SubmitArchiveAppeal {
                segment_id,
                shard_index,
                challenger,
                reason,
            } => {
                anyhow::ensure!(
                    *challenger == sys.sender,
                    "SubmitArchiveAppeal challenger must match system tx sender"
                );
                let committee_set: std::collections::BTreeSet<Address> =
                    active_committee_addrs.iter().copied().collect();
                let (_appeal, b) = por_eng.stage_submit_appeal_verified(
                    *segment_id,
                    *shard_index,
                    *challenger,
                    reason.clone(),
                    &archive_svc,
                    &epoch_eng,
                    current_epoch,
                    &committee_set,
                )?;
                Ok(b)
            }
            SystemTxAction::RegisterArchiveSegment {
                segment_id,
                start_height,
                end_height,
                manifest_hash,
                shard_roots,
                compressed_len,
                shard_len,
                chunks_per_shard,
                segment_root,
            } => {
                // `STORAGE-006`: Gate archive segment registration strictly to active committee
                // members (or registered validators when committee is empty) AND reject empty/zero metadata!
                if !active_committee_addrs.is_empty() {
                    anyhow::ensure!(
                        sender_in_committee,
                        "STORAGE-006: RegisterArchiveSegment restricted to active BFT committee"
                    );
                }
                anyhow::ensure!(
                    *start_height > 0 && *start_height <= *end_height && *end_height < block_height,
                    "RegisterArchiveSegment height range invalid"
                );
                anyhow::ensure!(
                    *manifest_hash != [0u8; 32] && *segment_root != [0u8; 32],
                    "STORAGE-006: RegisterArchiveSegment requires non-zero manifest_hash and segment_root"
                );
                anyhow::ensure!(
                    *compressed_len > 0 && *shard_len > 0 && *chunks_per_shard > 0,
                    "STORAGE-006: RegisterArchiveSegment requires non-zero compressed_len/shard_len/chunks_per_shard"
                );
                anyhow::ensure!(
                    shard_roots.iter().all(|r| *r != [0u8; 32]),
                    "STORAGE-006: RegisterArchiveSegment requires all 10 shard_roots to be non-zero"
                );
                let chunk_size = crate::archive_service::DEFAULT_ARCHIVE_CHUNK_BYTES as u32;
                let expected_chunks = (*shard_len).div_ceil(u64::from(chunk_size));
                anyhow::ensure!(
                    u64::from(*chunks_per_shard) == expected_chunks,
                    "STORAGE-006: RegisterArchiveSegment chunks_per_shard {} != expected {expected_chunks}",
                    chunks_per_shard
                );
                let expected_id = crate::archive_service::compute_segment_id(
                    chain_id,
                    *start_height,
                    *end_height,
                    manifest_hash,
                );
                anyhow::ensure!(
                    expected_id == *segment_id,
                    "RegisterArchiveSegment segment_id mismatch"
                );
                let rec = crate::archive_service::ArchiveSegmentRecord {
                    segment_id: *segment_id,
                    chain_id,
                    start_height: *start_height,
                    end_height: *end_height,
                    compressed_len: *compressed_len,
                    shard_len: *shard_len,
                    chunk_size,
                    chunks_per_shard: *chunks_per_shard,
                    manifest_hash: *manifest_hash,
                    shard_roots: *shard_roots,
                    confirmed_shards: BTreeMap::new(),
                    por_verified_shards: BTreeSet::new(),
                    pruned_local: false,
                    segment_root: *segment_root,
                };
                let (_st, b) = archive_svc.stage_register_segment(rec)?;
                Ok(b)
            }
            SystemTxAction::ConfirmShardRepair {
                segment_id,
                shard_index,
                provider_id,
                shard_root,
            } => {
                anyhow::ensure!(
                    derived_sender_pid == *provider_id,
                    "ConfirmShardRepair provider_id must match system tx sender pubkey"
                );
                let (_seg, b) = archive_svc.stage_confirm_shard_placement_verified(
                    segment_id,
                    *shard_index,
                    provider_id,
                    shard_root,
                    &epoch_eng,
                    &porep_eng,
                )?;
                Ok(b)
            }
            SystemTxAction::BeaconCommit { epoch, commitment } => {
                // `CONSENSUS-006`: Always pass active committee / registered providers (NEVER `None`!).
                anyhow::ensure!(
                    !beacon_committee.is_empty(),
                    "CONSENSUS-006: BeaconCommit requires a non-empty committee/provider set"
                );
                let wcfg = crate::beacon::BeaconWindowConfig::default();
                let (_rec, b) = beacon_eng.stage_submit_commit_with_policy(
                    *epoch,
                    sys.sender,
                    *commitment,
                    Some(block_height),
                    Some(wcfg),
                    Some(&beacon_committee),
                )?;
                Ok(b)
            }
            SystemTxAction::BeaconReveal { epoch, secret } => {
                anyhow::ensure!(
                    !beacon_committee.is_empty(),
                    "CONSENSUS-006: BeaconReveal requires a non-empty committee/provider set"
                );
                let wcfg = crate::beacon::BeaconWindowConfig::default();
                let (_rec, b) = beacon_eng.stage_submit_reveal_with_policy(
                    *epoch,
                    sys.sender,
                    sender_pubkey,
                    *secret,
                    Some(block_height),
                    Some(wcfg),
                    Some(&beacon_committee),
                )?;
                Ok(b)
            }
            SystemTxAction::RegisterProverPayoutAddress {
                prover_payout,
                forts2_address,
            } => {
                anyhow::ensure!(
                    *prover_payout == derived_sender_pid || *prover_payout == sys.sender.0,
                    "MONETARY-004: RegisterProverPayoutAddress must be signed by the prover owning prover_payout"
                );
                // NETWORK-001: Cap new prover payout registrations per epoch (matching RegisterValidator)
                // so zero-fee SystemTx cannot bloat prover registry storage unboundedly!
                let already_registered = prover_eng
                    .get_prover_payout_address(prover_payout)
                    .ok()
                    .flatten()
                    .is_some();
                let mut prover_reg_cnt_key = Vec::with_capacity(24);
                prover_reg_cnt_key.extend_from_slice(b"prover_reg_cnt:");
                prover_reg_cnt_key.extend_from_slice(&current_epoch.to_le_bytes());
                let prev_prover_reg_cnt = snap_provider
                    .get_storage(&reg, &prover_reg_cnt_key)?
                    .and_then(|v| v.try_into().ok().map(u64::from_le_bytes))
                    .unwrap_or(0);
                if !already_registered && !sender_registered && !sender_in_committee {
                    anyhow::ensure!(
                        prev_prover_reg_cnt < MAX_NEW_PROVIDERS_PER_EPOCH,
                        "NETWORK-001: per-epoch new RegisterProverPayoutAddress limit ({MAX_NEW_PROVIDERS_PER_EPOCH}) reached"
                    );
                }
                let mut b = prover_eng.stage_register_prover_payout_address(*prover_payout, forts2_address)?;
                if !already_registered && !sender_registered && !sender_in_committee {
                    b.storage.insert(
                        (reg, prover_reg_cnt_key),
                        Some(prev_prover_reg_cnt.saturating_add(1).to_le_bytes().to_vec()),
                    );
                }
                Ok(b)
            }
            SystemTxAction::ClaimProverEscrow { prover_payout } => {
                anyhow::ensure!(
                    *prover_payout == derived_sender_pid || *prover_payout == sys.sender.0,
                    "MONETARY-004: ClaimProverEscrow must be signed by the prover owning prover_payout"
                );
                let (_amt, b) = prover_eng.stage_claim_prover_escrow(*prover_payout, block_height)?;
                Ok(b)
            }
        }
    })();

    let mut batch = match action_result {
        Ok(b) => b,
        Err(e) => return reject(format!("rejected: {e}")),
    };
    batch
        .storage
        .insert((reg, seq_key), Some(sys.seq.to_le_bytes().to_vec()));
    batch.storage.insert(
        (reg, epoch_cnt_key),
        Some(epoch_cnt.saturating_add(1).to_le_bytes().to_vec()),
    );
    SingleTxOutcome {
        tx_index,
        receipt: TxReceipt {
            tx_hash,
            block_height,
            tx_index: tx_index as u32,
            success: true,
            status: "ok:system".into(),
            fuel_consumed: 0,
            gas_paid: 0,
            base_fee_burned: 0,
            priority_tip: 0,
            deployed_contract: None,
            events: vec![],
            output: Vec::new(),
        },
        write_batch: Some(batch),
        hotspot_target: None,
    }
}

fn rejected_underfunded_shielded(
    tx_index: usize,
    tx_hash: [u8; 32],
    block_height: u64,
    fuel: u64,
    fee: u128,
    min_fee_needed: u128,
) -> SingleTxOutcome {
    SingleTxOutcome {
        tx_index,
        receipt: TxReceipt {
            tx_hash,
            block_height,
            tx_index: tx_index as u32,
            success: false,
            status: format!("insufficient shielded fee: {fee} < {min_fee_needed}"),
            fuel_consumed: fuel,
            gas_paid: 0,
            base_fee_burned: 0,
            priority_tip: 0,
            deployed_contract: None,
            events: vec![],
            output: Vec::new(),
        },
        write_batch: None,
        hotspot_target: None,
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_shielded_tx(
    tx_index: usize,
    tx_hash: [u8; 32],
    chain_id: u64,
    genesis_hash: [u8; 32],
    block_height: u64,
    block_timestamp_ms: u64,
    allow_fee_sponsorship: bool,
    sponsor_epoch_blocks: u64,
    fixed_resource_fees: bool,
    env: &TxEnvelope,
    s: &crate::types::ShieldedTxBody,
    pq_fuel: u64,
    target_exclusive: bool,
    snapshot: StateSnapshot,
    vm: &FortVm,
    fee_market: &LocalFeeMarket,
) -> Result<ExecutedTx> {
    let target = s.target_contract;
    let base_fee = fee_market.base_fee_for(target);
    let hotspot_bps = fee_market.hotspot_multiplier_bps(target);

    // MONETARY-007: Defense-in-depth duplicate shielded output_commitment guard against live
    // snapshot state (covers pure transfer, deploy, contract call, FORT103F/R, and fee-only burn).
    {
        let mut seen_own = HashSet::with_capacity(s.output_commitments.len());
        for cm in &s.output_commitments {
            if !seen_own.insert(*cm) || snapshot.has_note_commitment(cm).unwrap_or(true) {
                return Ok(SingleTxOutcome {
                    tx_index,
                    receipt: TxReceipt {
                        tx_hash,
                        block_height,
                        tx_index: tx_index as u32,
                        success: false,
                        status: "Rejected: MONETARY-005: duplicate shielded output_commitment"
                            .into(),
                        fuel_consumed: 0,
                        gas_paid: 0,
                        base_fee_burned: 0,
                        priority_tip: 0,
                        deployed_contract: None,
                        events: vec![],
                        output: Vec::new(),
                    },
                    write_batch: None,
                    hotspot_target: target,
                }
                .into());
            }
        }
    }

    // Case 1: Pure shielded FORT transfer (no contract call, no deploy) — skips Wasm VM!
    if target.is_none() && s.deploy_salt.is_none() {
        let fuel = SHIELDED_TRANSFER_FLAT_GAS.saturating_add(pq_fuel);
        let min_fee_needed = match required_shielded_base_fee_with_hotspot(
            fixed_resource_fees,
            base_fee,
            hotspot_bps,
            env.body.gas_limit,
            pq_fuel,
            s,
        ) {
            Ok(v) => v,
            Err(_) => {
                return Ok(rejected_underfunded_shielded(
                    tx_index,
                    tx_hash,
                    block_height,
                    fuel,
                    s.fee,
                    u128::MAX,
                )
                .into());
            }
        };
        if s.fee < min_fee_needed {
            return Ok(rejected_underfunded_shielded(
                tx_index,
                tx_hash,
                block_height,
                fuel,
                s.fee,
                min_fee_needed,
            )
            .into());
        }
        if fuel > env.body.gas_limit {
            // `MONETARY-013`: Do NOT settle output notes on failed `OutOfFuel` shielded transfers!
            return Ok(SingleTxOutcome {
                tx_index,
                receipt: TxReceipt {
                    tx_hash,
                    block_height,
                    tx_index: tx_index as u32,
                    success: false,
                    status: "OutOfFuel (below flat shielded transfer gas)".into(),
                    fuel_consumed: env.body.gas_limit,
                    gas_paid: 0,
                    base_fee_burned: 0,
                    priority_tip: 0,
                    deployed_contract: None,
                    events: vec![],
                    output: Vec::new(),
                },
                write_batch: None,
                hotspot_target: target,
            }
            .into());
        }

        let burned = min_fee_needed.min(s.fee);
        let tip = s.fee.saturating_sub(burned);
        let mut batch = StateWriteBatch::default();
        batch.nullifiers.extend(s.nullifiers.iter().copied());
        for (cm, enc) in s
            .output_commitments
            .iter()
            .zip(s.encrypted_notes.iter())
        {
            batch.new_notes.push((*cm, enc.clone()));
        }

        return Ok(SingleTxOutcome {
            tx_index,
            receipt: TxReceipt {
                tx_hash,
                block_height,
                tx_index: tx_index as u32,
                success: true,
                status: "Success".into(),
                fuel_consumed: fuel,
                gas_paid: s.fee,
                base_fee_burned: burned,
                priority_tip: tip,
                deployed_contract: None,
                events: vec![],
                output: Vec::new(),
            },
            write_batch: Some(batch),
            hotspot_target: None,
        }
        .into());
    }

    // Case 2: Anonymous contract deployment (`deploy_salt.is_some()`, zero deployer address exposed!)
    if let Some(salt) = s.deploy_salt {
        let fuel = CONTRACT_DEPLOY_BASE_GAS
            .saturating_add(pq_fuel)
            .saturating_add((s.payload.len() as u64).saturating_mul(20));
        // Enforce upfront shielded base-fee coverage BEFORE compiling bytecode (`[C-04]`).
        let min_fee_needed = match required_shielded_base_fee_with_hotspot_for_protocol(
            vm.protocol_version(),
            fixed_resource_fees,
            base_fee,
            hotspot_bps,
            env.body.gas_limit,
            pq_fuel,
            s,
        ) {
            Ok(v) => v,
            Err(_) => {
                return Ok(rejected_underfunded_shielded(
                    tx_index,
                    tx_hash,
                    block_height,
                    pq_fuel,
                    s.fee,
                    u128::MAX,
                )
                .into());
            }
        };
        if s.fee < min_fee_needed {
            return Ok(rejected_underfunded_shielded(
                tx_index,
                tx_hash,
                block_height,
                pq_fuel,
                s.fee,
                min_fee_needed,
            )
            .into());
        }
        let burned_override = if fixed_resource_fees {
            Some(min_fee_needed)
        } else {
            None
        };
        if fuel > env.body.gas_limit {
            // `MONETARY-013`: Do NOT settle output notes on failed `OutOfFuel` shielded deploy!
            return Ok(SingleTxOutcome {
                tx_index,
                receipt: TxReceipt {
                    tx_hash,
                    block_height,
                    tx_index: tx_index as u32,
                    success: false,
                    status: "OutOfFuel (deploy)".into(),
                    fuel_consumed: env.body.gas_limit,
                    gas_paid: 0,
                    base_fee_burned: 0,
                    priority_tip: 0,
                    deployed_contract: None,
                    events: vec![],
                    output: Vec::new(),
                },
                write_batch: None,
                hotspot_target: None,
            }
            .into());
        }
        // Protocol V12: Support `FORTCLN1` (copy code from existing contract address) and
        // `FORTDEP1` (creator-only `init` lock) envelopes, plus deploy-address collision protection.
        let v12_clone_init = vm.v12_clone_init();
        let deploy_res: Result<(Address, [u8; 32], Option<Vec<u8>>, Option<[u8; 32]>)> =
            (|| -> Result<(Address, [u8; 32], Option<Vec<u8>>, Option<[u8; 32]>)> {
                if v12_clone_init && s.payload.starts_with(b"FORTCLN1") {
                    anyhow::ensure!(
                        s.payload.len() == 72,
                        "FORTCLN1 clone deploy payload must be exactly 72 bytes"
                    );
                    let mut src_raw = [0u8; 32];
                    src_raw.copy_from_slice(&s.payload[8..40]);
                    let mut creator_tag = [0u8; 32];
                    creator_tag.copy_from_slice(&s.payload[40..72]);
                    let src_addr = Address(src_raw);
                    anyhow::ensure!(
                        src_addr != Address::ZERO,
                        "cannot clone code from zero address"
                    );
                    anyhow::ensure!(
                        !fort_state::is_fip101_vesting_contract(&src_addr),
                        "cannot clone code from immutable FIP-101 vesting contract"
                    );
                    let src_acct = snapshot.get_account(&src_addr)?;
                    let Some(code_hash) = src_acct.code_hash else {
                        anyhow::bail!("clone source contract has no deployed code");
                    };
                    anyhow::ensure!(
                        snapshot.get_code(&code_hash)?.is_some(),
                        "clone source contract code bytes missing"
                    );
                    let contract_addr = Address::derive_contract(&s.caller_tag, &salt, &code_hash);
                    anyhow::ensure!(
                        snapshot.get_account(&contract_addr)?.code_hash.is_none(),
                        "contract address already deployed"
                    );
                    let lock = (creator_tag != [0u8; 32]).then_some(creator_tag);
                    Ok((contract_addr, code_hash, None, lock))
                } else if v12_clone_init && s.payload.starts_with(b"FORTDEP1") {
                    anyhow::ensure!(
                        s.payload.len() > 40,
                        "FORTDEP1 deploy envelope missing bytecode"
                    );
                    let mut creator_tag = [0u8; 32];
                    creator_tag.copy_from_slice(&s.payload[8..40]);
                    let prepared = vm.prepare_contract_onchain(&s.payload[40..])?;
                    let contract_addr =
                        Address::derive_contract(&s.caller_tag, &salt, &prepared.code_hash);
                    anyhow::ensure!(
                        snapshot.get_account(&contract_addr)?.code_hash.is_none(),
                        "contract address already deployed"
                    );
                    let lock = (creator_tag != [0u8; 32]).then_some(creator_tag);
                    Ok((
                        contract_addr,
                        prepared.code_hash,
                        Some(prepared.component_bytes),
                        lock,
                    ))
                } else {
                    // On-chain deploy rejects raw `.wat` and enforces pre-parse size limits (`[M-03]`).
                    let prepared = vm.prepare_contract_onchain(&s.payload)?;
                    let contract_addr =
                        Address::derive_contract(&s.caller_tag, &salt, &prepared.code_hash);
                    if v12_clone_init {
                        anyhow::ensure!(
                            snapshot.get_account(&contract_addr)?.code_hash.is_none(),
                            "contract address already deployed"
                        );
                    }
                    Ok((
                        contract_addr,
                        prepared.code_hash,
                        Some(prepared.component_bytes),
                        None,
                    ))
                }
            })();

        match deploy_res {
            Ok((contract_addr, code_hash, maybe_bytes, maybe_creator_lock)) => {
                let burned = if fixed_resource_fees {
                    min_fee_needed.min(s.fee)
                } else {
                    base_fee.saturating_mul(fuel as u128).min(s.fee)
                };
                let tip = s.fee.saturating_sub(burned);

                let mut batch = StateWriteBatch::default();
                batch.nullifiers.extend(s.nullifiers.iter().copied());
                for (cm, enc) in s
                    .output_commitments
                    .iter()
                    .zip(s.encrypted_notes.iter())
                {
                    batch.new_notes.push((*cm, enc.clone()));
                }
                if let Some(component_bytes) = maybe_bytes {
                    batch.code.insert(code_hash, component_bytes);
                }
                let mut acct = snapshot.get_account(&contract_addr).unwrap_or_default();
                acct.code_hash = Some(code_hash);
                batch.accounts.insert(contract_addr, acct);
                if let Some(creator_tag) = maybe_creator_lock {
                    let (sys_addr, sys_key) = fort_state::pending_creator_init_key(&contract_addr);
                    batch
                        .storage
                        .insert((sys_addr, sys_key), Some(creator_tag.to_vec()));
                }

                return Ok(SingleTxOutcome {
                    tx_index,
                    receipt: TxReceipt {
                        tx_hash,
                        block_height,
                        tx_index: tx_index as u32,
                        success: true,
                        status: "Deployed".into(),
                        fuel_consumed: fuel,
                        gas_paid: s.fee,
                        base_fee_burned: burned,
                        priority_tip: tip,
                        deployed_contract: Some(contract_addr),
                        events: vec![],
                        output: Vec::new(),
                    },
                    write_batch: Some(batch),
                    hotspot_target: Some(contract_addr),
                }
                .into());
            }
            Err(e) => {
                return Ok(failed_shielded_with_burn(
                    tx_index,
                    tx_hash,
                    block_height,
                    &format!("DeployRejected: {e}"),
                    fuel,
                    s.fee,
                    base_fee,
                    burned_override,
                    s,
                    None,
                )
                .into());
            }
        }
    }

    // Case 3: Anonymous smart-contract invocation (ZERO caller address exposed!)
    let contract_addr = target.expect("target checked above");
    // Enforce upfront base-fee coverage (from user `s.fee` OR FIP-103 sponsor ceiling) BEFORE entering Wasmtime (`[C-04]`, `[A15]`).
    let min_fee_needed = match required_shielded_base_fee_with_hotspot(
        fixed_resource_fees,
        base_fee,
        hotspot_bps,
        env.body.gas_limit,
        pq_fuel,
        s,
    ) {
        Ok(v) => v,
        Err(_) => {
            return Ok(rejected_underfunded_shielded(
                tx_index,
                tx_hash,
                block_height,
                pq_fuel,
                s.fee,
                u128::MAX,
            )
            .into());
        }
    };
    let sponsor_ctx = if let Some(ref sp) = s.fee_sponsor {
        let Some(budget) = snapshot.get_sponsor_budget(&sp.sponsor_id).ok().flatten() else {
            return Ok(rejected_underfunded_shielded(tx_index, tx_hash, block_height, pq_fuel, 0, min_fee_needed).into());
        };
        if let Some(meta) = snapshot.get_sponsor_budget_meta(&sp.sponsor_id).ok().flatten() {
            if meta.is_expired(block_timestamp_ms) {
                return Ok(SingleTxOutcome {
                    tx_index,
                    receipt: TxReceipt {
                        tx_hash,
                        block_height,
                        tx_index: tx_index as u32,
                        success: false,
                        status: "DAO-001: FIP-103 sponsor budget expired".into(),
                        fuel_consumed: pq_fuel,
                        gas_paid: 0,
                        base_fee_burned: 0,
                        priority_tip: 0,
                        deployed_contract: None,
                        events: vec![],
                        output: Vec::new(),
                    },
                    write_batch: None,
                    hotspot_target: Some(contract_addr),
                }
                .into());
            }
            if meta.target_contract.is_some() && s.target_contract != meta.target_contract {
                return Ok(SingleTxOutcome {
                    tx_index,
                    receipt: TxReceipt {
                        tx_hash,
                        block_height,
                        tx_index: tx_index as u32,
                        success: false,
                        status: "DAO-001: FIP-103 sponsor budget target_contract mismatch".into(),
                        fuel_consumed: pq_fuel,
                        gas_paid: 0,
                        base_fee_burned: 0,
                        priority_tip: 0,
                        deployed_contract: None,
                        events: vec![],
                        output: Vec::new(),
                    },
                    write_batch: None,
                    hotspot_target: Some(contract_addr),
                }
                .into());
            }
        }
        let cur_ep = block_height / sponsor_epoch_blocks.max(1);
        let last_ep = snapshot.get_sponsor_epoch(&sp.sponsor_id).unwrap_or(0);
        let eff_spent = effective_sponsor_epoch_spent(&budget, last_ep, cur_ep);
        if sp.max_sponsored_fee < min_fee_needed
            || min_fee_needed > budget.max_fee_per_tx
            || budget.remaining_budget < min_fee_needed
            || eff_spent.saturating_add(min_fee_needed) > budget.max_spend_per_epoch
        {
            return Ok(rejected_underfunded_shielded(
                tx_index,
                tx_hash,
                block_height,
                pq_fuel,
                sp.max_sponsored_fee
                    .min(budget.max_fee_per_tx)
                    .min(budget.remaining_budget),
                min_fee_needed,
            )
            .into());
        }
        Some((sp.clone(), budget, cur_ep, eff_spent))
    } else {
        if s.fee < min_fee_needed {
            return Ok(rejected_underfunded_shielded(
                tx_index,
                tx_hash,
                block_height,
                pq_fuel,
                s.fee,
                min_fee_needed,
            )
            .into());
        }
        None
    };

    let compute_sponsor_actual_fee = |fuel: u64| -> u128 {
        if fixed_resource_fees {
            // MONETARY-013: Debit FIP-103 sponsors based on actual `fuel` consumed (scaled by hotspot_bps),
            // never charging unused `gas_limit` headroom!
            let actual_op_fee = crate::economics::fixed_base_fee(
                crate::economics::Operation::ContractCall {
                    fuel_limit: fuel.clamp(1, env.body.gas_limit),
                },
            )
            .unwrap_or(min_fee_needed);
            let mult = hotspot_bps.max(10_000);
            let scaled = if mult == 10_000 {
                actual_op_fee
            } else {
                actual_op_fee.saturating_mul(mult).div_ceil(10_000)
            };
            scaled.min(min_fee_needed)
        } else {
            base_fee.saturating_mul(fuel as u128)
        }
    };

    let failed_sponsored_or_shielded = |status: String, fuel: u64| -> ExecutedTx {
        let is_oof = status.starts_with("OutOfFuel");
        if let Some((ref sp, ref budget, cur_ep, eff_spent)) = sponsor_ctx {
            let computed_base = compute_sponsor_actual_fee(fuel);
            let actual_fee = computed_base
                .min(sp.max_sponsored_fee)
                .min(budget.max_fee_per_tx)
                .min(budget.remaining_budget)
                .min(budget.max_spend_per_epoch.saturating_sub(eff_spent));
            let mut next_budget = budget.clone();
            next_budget.remaining_budget = next_budget.remaining_budget.saturating_sub(actual_fee);
            next_budget.epoch_spent = eff_spent.saturating_add(actual_fee);
            let mut fee_only_batch = StateWriteBatch::default();
            fee_only_batch.sponsor_updates.insert(sp.sponsor_id, next_budget);
            fee_only_batch.sponsor_epoch_updates.insert(sp.sponsor_id, cur_ep);
            fee_only_batch.sponsor_nonces.push((sp.sponsor_id, sp.sponsor_nonce));
            if !is_oof && s.disclosed_value.unwrap_or(0) == 0 && !s.has_mode_b_deposit {
                fee_only_batch.nullifiers.extend(s.nullifiers.iter().copied());
                for (cm, enc) in s.output_commitments.iter().zip(s.encrypted_notes.iter()) {
                    fee_only_batch.new_notes.push((*cm, enc.clone()));
                }
            }
            ExecutedTx {
                outcome: SingleTxOutcome {
                    tx_index,
                    receipt: TxReceipt {
                        tx_hash,
                        block_height,
                        tx_index: tx_index as u32,
                        success: false,
                        status,
                        fuel_consumed: fuel,
                        gas_paid: actual_fee,
                        base_fee_burned: actual_fee,
                        priority_tip: 0,
                        deployed_contract: None,
                        events: vec![],
                        output: Vec::new(),
                    },
                    write_batch: Some(fee_only_batch),
                    hotspot_target: Some(contract_addr),
                },
                contract_burned: 0,
                custody_credit: 0,
                custody_debit: 0,
                sponsor_funded: 0,
                sponsor_debited: actual_fee,
                deferred_escrowed: 0,
                deferred_cancelled_fort: 0,
                touched_deferred_queue: false,
            }
        } else if is_oof || s.disclosed_value.unwrap_or(0) > 0 || s.has_mode_b_deposit {
            SingleTxOutcome {
                tx_index,
                receipt: TxReceipt {
                    tx_hash,
                    block_height,
                    tx_index: tx_index as u32,
                    success: false,
                    status,
                    fuel_consumed: fuel,
                    gas_paid: 0,
                    base_fee_burned: 0,
                    priority_tip: 0,
                    deployed_contract: None,
                    events: vec![],
                    output: Vec::new(),
                },
                write_batch: None,
                hotspot_target: Some(contract_addr),
            }
            .into()
        } else {
            let burned_override = if fixed_resource_fees {
                Some(min_fee_needed)
            } else {
                None
            };
            failed_shielded_with_burn(
                tx_index,
                tx_hash,
                block_height,
                &status,
                fuel,
                s.fee,
                base_fee,
                burned_override,
                s,
                Some(contract_addr),
            )
            .into()
        }
    };

    // Case 3a: Native Layer 1 `FIP-103` Sponsor Registry Precompile (`FORT103F` / `FORT103R`, `MONETARY-008`)
    if fort_state::is_fip103_sponsor_registry(&contract_addr) {
        if !allow_fee_sponsorship {
            return Ok(failed_sponsored_or_shielded("Fip103SponsorRegistryInactive".into(), pq_fuel));
        }
        if s.fee_sponsor.is_some() {
            return Ok(failed_sponsored_or_shielded("SponsorFundCannotBeSponsored".into(), pq_fuel));
        }
        let total_fuel = pq_fuel.saturating_add(50_000);
        if total_fuel > env.body.gas_limit {
            return Ok(failed_sponsored_or_shielded("OutOfFuel".into(), env.body.gas_limit));
        }
        // Handle `FORT103R` unspent sponsor budget reclamation back to target contract custody (`DAO-001`, `MONETARY-008`).
        if s.payload.starts_with(fort_state::FIP103_SPONSOR_RECLAIM_MAGIC) {
            if s.disclosed_value.unwrap_or(0) != 0 || s.has_mode_b_deposit {
                return Ok(failed_sponsored_or_shielded(
                    "MONETARY-008: FORT103R reclaim must not attach value".into(),
                    total_fuel,
                ));
            }
            let reclaim = match fort_state::parse_fip103_sponsor_reclaim_payload(&s.payload) {
                Ok(r) => r,
                Err(e) => {
                    return Ok(failed_sponsored_or_shielded(
                        format!("InvalidSponsorReclaimPayload: {e}"),
                        pq_fuel,
                    ));
                }
            };
            let existing_meta = match snapshot.get_sponsor_budget_meta(&reclaim.sponsor_id) {
                Ok(m) => m,
                Err(e) => return Ok(failed_sponsored_or_shielded(format!("StateError: {e}"), total_fuel)),
            };
            // `DAO-001` / `MONETARY-008`: Contract-funded sponsor budgets MUST reclaim exclusively
            // via the originating `funder_contract` (`FORT103R` host bridge), never via top-level EOA!
            if existing_meta
                .as_ref()
                .is_some_and(|m| m.funder_contract.is_some())
            {
                return Ok(failed_sponsored_or_shielded(
                    "DAO-001: contract-funded sponsor budget must reclaim via originating funder_contract".into(),
                    total_fuel,
                ));
            }
            let existing_admin = match snapshot.get_storage(&contract_addr, &reclaim.sponsor_id) {
                Ok(a) => a,
                Err(e) => return Ok(failed_sponsored_or_shielded(format!("StateError: {e}"), total_fuel)),
            };
            let admin_ok = existing_admin.as_deref() == Some(s.caller_tag.as_slice())
                || existing_meta
                    .as_ref()
                    .and_then(|m| m.admin_tag)
                    .is_some_and(|t| t == s.caller_tag);
            if !admin_ok {
                return Ok(failed_sponsored_or_shielded(
                    "MONETARY-008: FORT103R reclaim restricted to sponsor admin".into(),
                    total_fuel,
                ));
            }
            let Some(mut prev) = snapshot.get_sponsor_budget(&reclaim.sponsor_id).ok().flatten() else {
                return Ok(failed_sponsored_or_shielded("UnknownSponsorBudget".into(), total_fuel));
            };
            let target_acct = match snapshot.get_account(&reclaim.target_contract) {
                Ok(a) => a,
                Err(e) => return Ok(failed_sponsored_or_shielded(format!("StateError: {e}"), total_fuel)),
            };
            // `MONETARY-008`: Reclaim target MUST be a deployed non-vesting FIP-115 contract!
            if target_acct.code_hash.is_none()
                || fort_state::is_fip101_vesting_contract(&reclaim.target_contract)
            {
                return Ok(failed_sponsored_or_shielded(
                    "MONETARY-008: FORT103R target must be a deployed non-vesting FIP-115 contract".into(),
                    total_fuel,
                ));
            }
            let reclaimed = prev.remaining_budget;
            prev.remaining_budget = 0;
            let mut batch = StateWriteBatch::default();
            batch.nullifiers.extend(s.nullifiers.iter().copied());
            for (cm, enc) in s.output_commitments.iter().zip(s.encrypted_notes.iter()) {
                batch.new_notes.push((*cm, enc.clone()));
            }
            batch.sponsor_updates.insert(reclaim.sponsor_id, prev);
            // `MONETARY-008`: Atomically credit BOTH `Account.balance` AND `ContractCustodyState.custody_balance`
            // so reclaiming into a FIP-115 contract NEVER bricks its custody conservation!
            let snap_prov = SnapshotStateProvider {
                snapshot: snapshot.clone(),
            };
            if let Err(e) = fort_state::credit_custody_reclaim_in_batch(
                &snap_prov,
                &mut batch,
                &reclaim.target_contract,
                reclaimed,
            ) {
                return Ok(failed_sponsored_or_shielded(
                    format!("MONETARY-008: FORT103R custody credit failed: {e}"),
                    total_fuel,
                ));
            }
            let burned = if fixed_resource_fees {
                min_fee_needed.min(s.fee)
            } else {
                base_fee.saturating_mul(total_fuel as u128).min(s.fee)
            };
            let tip = s.fee.saturating_sub(burned);
            return Ok(ExecutedTx {
                outcome: SingleTxOutcome {
                    tx_index,
                    receipt: TxReceipt {
                        tx_hash,
                        block_height,
                        tx_index: tx_index as u32,
                        success: true,
                        status: "Success".into(),
                        fuel_consumed: total_fuel,
                        gas_paid: s.fee,
                        base_fee_burned: burned,
                        priority_tip: tip,
                        deployed_contract: None,
                        events: vec![],
                        output: fort_state::encode_fip103_reclaim_return(reclaimed).to_vec(),
                    },
                    write_batch: Some(batch),
                    hotspot_target: Some(contract_addr),
                },
                contract_burned: 0,
                custody_credit: reclaimed,
                custody_debit: 0,
                sponsor_funded: 0,
                sponsor_debited: reclaimed,
                deferred_escrowed: 0,
                deferred_cancelled_fort: 0,
                touched_deferred_queue: false,
            });
        }

        let deposit = s.disclosed_value.unwrap_or(0);
        if deposit == 0 || s.has_mode_b_deposit {
            return Ok(failed_sponsored_or_shielded("SponsorFundRequiresDisclosedValue".into(), pq_fuel));
        }
        let parsed = match fort_state::parse_fip103_sponsor_fund_payload_v2(&s.payload) {
            Ok(p) => p,
            Err(e) => {
                return Ok(failed_sponsored_or_shielded(format!("InvalidSponsorFundPayload: {e}"), pq_fuel));
            }
        };
        let existing_budget = match snapshot.get_sponsor_budget(&parsed.sponsor_id) {
            Ok(b) => b,
            Err(e) => return Ok(failed_sponsored_or_shielded(format!("StateError: {e}"), total_fuel)),
        };
        let existing_meta = match snapshot.get_sponsor_budget_meta(&parsed.sponsor_id) {
            Ok(m) => m,
            Err(e) => return Ok(failed_sponsored_or_shielded(format!("StateError: {e}"), total_fuel)),
        };
        let existing_admin = match snapshot.get_storage(&contract_addr, &parsed.sponsor_id) {
            Ok(a) => a,
            Err(e) => return Ok(failed_sponsored_or_shielded(format!("StateError: {e}"), total_fuel)),
        };
        let mut batch = StateWriteBatch::default();
        let next_budget = match existing_budget {
            Some(prev) => {
                // `DAO-002` & `MONETARY-002`:
                // 1. Unconditionally REJECT top-level EOA deposits into or takeover of any active
                //    contract-funded sponsor budget (`funder_contract.is_some()`).
                // 2. For a reclaimed contract-funded sponsor slot (`funder_contract.is_none()` and
                //    `last_funder_contract.is_some()`), prevent 1-wei EOA squatting/lockout by
                //    strictly requiring `remaining_budget == 0` AND a valid ML-DSA-65 Proof-of-Possession
                //    proving cryptographic ownership of `sponsor_id`'s private key!
                let mut reclaiming_contract_slot = false;
                if let Some(ref prev_meta) = existing_meta {
                    if prev_meta.funder_contract.is_some() {
                        return Ok(failed_sponsored_or_shielded(
                            "DAO-002: top-level FORT103F cannot deposit into or take over a contract-funded sponsor budget (reclaim via contract FORT103R first)".into(),
                            total_fuel,
                        ));
                    }
                    if prev_meta.last_funder_contract.is_some() {
                        if prev.remaining_budget > 0 {
                            return Ok(failed_sponsored_or_shielded(
                                "MONETARY-002: cannot transition non-zero contract-funded sponsor slot to EOA".into(),
                                total_fuel,
                            ));
                        }
                        let Some((ref pk, ref sig)) = parsed.pop else {
                            return Ok(failed_sponsored_or_shielded(
                                "MONETARY-002: EOA FORT103F cannot take over reclaimed contract-funded sponsor slot without ML-DSA-65 Proof-of-Possession".into(),
                                total_fuel,
                            ));
                        };
                        if let Err(e) = fort_crypto::verify_fip103_sponsor_pop(
                            chain_id,
                            &genesis_hash,
                            &parsed.sponsor_id,
                            pk,
                            &s.caller_tag,
                            parsed.max_fee_per_tx,
                            parsed.max_spend_per_epoch,
                            parsed.target_contract,
                            sig,
                        ) {
                            return Ok(failed_sponsored_or_shielded(format!("{e}"), total_fuel));
                        }
                        reclaiming_contract_slot = true;
                    }
                }
                if reclaiming_contract_slot {
                    let Some(next_rem) = prev.remaining_budget.checked_add(deposit) else {
                        return Ok(failed_sponsored_or_shielded("SponsorBudgetOverflow".into(), total_fuel));
                    };
                    batch.storage.insert(
                        (contract_addr, parsed.sponsor_id.to_vec()),
                        Some(s.caller_tag.to_vec()),
                    );
                    batch.sponsor_meta_updates.insert(
                        parsed.sponsor_id,
                        Some(fort_state::SponsorBudgetMeta {
                            funder_contract: None,
                            last_funder_contract: None,
                            admin_tag: Some(s.caller_tag),
                            target_contract: parsed.target_contract,
                            expires_at_ms: parsed.expires_at_ms,
                            pop_verified: true,
                        }),
                    );
                    fort_state::SponsorBudget {
                        sponsor_id: parsed.sponsor_id,
                        remaining_budget: next_rem,
                        max_fee_per_tx: parsed.max_fee_per_tx,
                        max_spend_per_epoch: parsed.max_spend_per_epoch,
                        epoch_spent: 0,
                    }
                } else {
                    let Some(next_rem) = prev.remaining_budget.checked_add(deposit) else {
                        return Ok(failed_sponsored_or_shielded("SponsorBudgetOverflow".into(), total_fuel));
                    };
                    let is_admin = existing_admin
                        .as_deref()
                        .map(|a| a == s.caller_tag.as_slice())
                        .unwrap_or(false)
                        || existing_meta
                            .as_ref()
                            .and_then(|m| m.admin_tag)
                            .is_some_and(|t| t == s.caller_tag);
                    let meta_changed = existing_meta.as_ref().is_some_and(|m| {
                        parsed.target_contract != m.target_contract
                            || parsed.expires_at_ms != m.expires_at_ms
                    });
                    let caps_changed = parsed.max_fee_per_tx != prev.max_fee_per_tx
                        || parsed.max_spend_per_epoch != prev.max_spend_per_epoch
                        || meta_changed;
                    if caps_changed {
                        if !is_admin {
                            return Ok(failed_sponsored_or_shielded(
                                "MONETARY-008: non-admin top-up cannot modify sponsor caps or metadata".into(),
                                total_fuel,
                            ));
                        }
                        // MONETARY-008: Admin cap/meta updates MUST present valid ML-DSA-65 PoP!
                        let Some((ref pk, ref sig)) = parsed.pop else {
                            return Ok(failed_sponsored_or_shielded(
                                "MONETARY-008: FORT103F cap/metadata update requires ML-DSA-65 Proof-of-Possession".into(),
                                total_fuel,
                            ));
                        };
                        if let Err(e) = fort_crypto::verify_fip103_sponsor_pop(
                            chain_id,
                            &genesis_hash,
                            &parsed.sponsor_id,
                            pk,
                            &s.caller_tag,
                            parsed.max_fee_per_tx,
                            parsed.max_spend_per_epoch,
                            parsed.target_contract,
                            sig,
                        ) {
                            return Ok(failed_sponsored_or_shielded(format!("{e}"), total_fuel));
                        }
                        batch.sponsor_meta_updates.insert(
                            parsed.sponsor_id,
                            Some(fort_state::SponsorBudgetMeta {
                                funder_contract: None,
                                last_funder_contract: existing_meta
                                    .as_ref()
                                    .and_then(|m| m.last_funder_contract),
                                admin_tag: Some(s.caller_tag),
                                target_contract: parsed.target_contract,
                                expires_at_ms: parsed.expires_at_ms,
                                pop_verified: true,
                            }),
                        );
                    }
                    fort_state::SponsorBudget {
                        sponsor_id: parsed.sponsor_id,
                        remaining_budget: next_rem,
                        max_fee_per_tx: if is_admin { parsed.max_fee_per_tx } else { prev.max_fee_per_tx },
                        max_spend_per_epoch: if is_admin {
                            parsed.max_spend_per_epoch
                        } else {
                            prev.max_spend_per_epoch
                        },
                        epoch_spent: prev.epoch_spent,
                    }
                }
            }
            None => {
                // MONETARY-008: Initial sponsor registration MUST present ML-DSA-65 Proof-of-Possession
                // proving ownership of `sponsor_id`'s private key (blocks 1-unit front-run lockout)
                // AND persist `SponsorBudgetMeta` (`admin_tag`, `target_contract`, `expires_at_ms`, `pop_verified: true`)!
                let Some((ref pk, ref sig)) = parsed.pop else {
                    return Ok(failed_sponsored_or_shielded(
                        "MONETARY-008: FORT103F initial sponsor registration requires ML-DSA-65 Proof-of-Possession".into(),
                        total_fuel,
                    ));
                };
                if let Err(e) = fort_crypto::verify_fip103_sponsor_pop(
                    chain_id,
                    &genesis_hash,
                    &parsed.sponsor_id,
                    pk,
                    &s.caller_tag,
                    parsed.max_fee_per_tx,
                    parsed.max_spend_per_epoch,
                    parsed.target_contract,
                    sig,
                ) {
                    return Ok(failed_sponsored_or_shielded(format!("{e}"), total_fuel));
                }
                batch
                    .storage
                    .insert((contract_addr, parsed.sponsor_id.to_vec()), Some(s.caller_tag.to_vec()));
                batch.sponsor_meta_updates.insert(
                    parsed.sponsor_id,
                    Some(fort_state::SponsorBudgetMeta {
                        funder_contract: None,
                        last_funder_contract: None,
                        admin_tag: Some(s.caller_tag),
                        target_contract: parsed.target_contract,
                        expires_at_ms: parsed.expires_at_ms,
                        pop_verified: true,
                    }),
                );
                fort_state::SponsorBudget {
                    sponsor_id: parsed.sponsor_id,
                    remaining_budget: deposit,
                    max_fee_per_tx: parsed.max_fee_per_tx,
                    max_spend_per_epoch: parsed.max_spend_per_epoch,
                    epoch_spent: 0,
                }
            }
        };
        batch.nullifiers.extend(s.nullifiers.iter().copied());
        for (cm, enc) in s.output_commitments.iter().zip(s.encrypted_notes.iter()) {
            batch.new_notes.push((*cm, enc.clone()));
        }
        batch.sponsor_updates.insert(parsed.sponsor_id, next_budget.clone());
        let burned = if fixed_resource_fees {
            min_fee_needed.min(s.fee)
        } else {
            base_fee.saturating_mul(total_fuel as u128).min(s.fee)
        };
        let tip = s.fee.saturating_sub(burned);
        let mut ev = Vec::with_capacity(8 + 32 + 16 + 16);
        ev.extend_from_slice(b"FORT103F");
        ev.extend_from_slice(&parsed.sponsor_id);
        ev.extend_from_slice(&deposit.to_le_bytes());
        ev.extend_from_slice(&next_budget.remaining_budget.to_le_bytes());
        return Ok(ExecutedTx {
            outcome: SingleTxOutcome {
                tx_index,
                receipt: TxReceipt {
                    tx_hash,
                    block_height,
                    tx_index: tx_index as u32,
                    success: true,
                    status: "Success".into(),
                    fuel_consumed: total_fuel,
                    gas_paid: s.fee,
                    base_fee_burned: burned,
                    priority_tip: tip,
                    deployed_contract: None,
                    events: vec![ev],
                    output: next_budget.remaining_budget.to_le_bytes().to_vec(),
                },
                write_batch: Some(batch),
                hotspot_target: Some(contract_addr),
            },
            contract_burned: 0,
            custody_credit: 0,
            custody_debit: 0,
            sponsor_funded: deposit,
            sponsor_debited: 0,
            deferred_escrowed: 0,
            deferred_cancelled_fort: 0,
            touched_deferred_queue: false,
        });
    }

    let contract_acct = match snapshot.get_account(&contract_addr) {
        Ok(a) => a,
        Err(e) => {
            return Ok(failed_sponsored_or_shielded(format!("StateError: {e}"), pq_fuel));
        }
    };
    let Some(code_hash) = contract_acct.code_hash else {
        return Ok(failed_sponsored_or_shielded("ContractNotFound".into(), pq_fuel));
    };
    let Some(code_bytes) = snapshot.get_code(&code_hash).ok().flatten() else {
        return Ok(failed_sponsored_or_shielded("ContractCodeMissing".into(), pq_fuel));
    };

    // Protocol V12: Universal host-level creator/copier guard on special-cased `init` opcode `0x00000000`.
    let is_init_opcode =
        s.payload.len() >= 4 && s.payload[..4] == fort_crypto::INIT_SELECTOR;
    let (sys_init_addr, sys_init_key) = fort_state::pending_creator_init_key(&contract_addr);
    let pending_creator_init = snapshot
        .get_storage(&sys_init_addr, &sys_init_key)
        .ok()
        .flatten();
    if vm.v12_clone_init() {
        if is_init_opcode {
            // MONETARY-010: Narrow Mode A rejection strictly to unauthenticated `caller_tag == [0; 32]`
            // so STARK-authenticated FIP-103 Mode B0 calls (proving `caller_tag` ownership) CAN invoke `init`!
            if s.fee_sponsor.is_some() && s.nullifiers.is_empty() && s.caller_tag == [0u8; 32] {
                return Ok(failed_sponsored_or_shielded(
                    "init (0x00000000) cannot be invoked by FIP-103 Mode A zero-note call".into(),
                    pq_fuel,
                ));
            }
            match pending_creator_init {
                Some(ref expected_creator) if s.caller_tag.as_slice() == expected_creator.as_slice() => {}
                Some(_) => {
                    return Ok(failed_sponsored_or_shielded(
                        "init (0x00000000) restricted to contract creator".into(),
                        pq_fuel,
                    ));
                }
                None => {
                    return Ok(failed_sponsored_or_shielded(
                        "init (0x00000000) blocked: contract is not awaiting creator initialization".into(),
                        pq_fuel,
                    ));
                }
            }
        } else if pending_creator_init.is_some() {
            return Ok(failed_sponsored_or_shielded(
                "contract awaiting creator init (0x00000000)".into(),
                pq_fuel,
            ));
        }
    }

    if pq_fuel >= env.body.gas_limit {
        return Ok(failed_sponsored_or_shielded("OutOfFuel".into(), env.body.gas_limit));
    }

    let vm_gas_limit = env.body.gas_limit - pq_fuel;
    let attached_value = s.disclosed_value.unwrap_or(0);
    let is_vesting_target = fort_state::is_fip101_vesting_contract(&contract_addr);
    // Payout budget (`[C-02]`, `[VM-AUD-02]`): under Protocol V11+ (`FIP-115`), NEVER include
    // unaccepted `attached_value` in legacy `payout_budget`; `attached_value` becomes spendable
    // only after explicit `accept-custody()`.
    let payout_budget = if vm.v11_fip115() && !is_vesting_target {
        if target_exclusive {
            contract_acct.balance
        } else {
            0
        }
    } else if target_exclusive {
        contract_acct.balance.saturating_add(attached_value)
    } else {
        attached_value
    };
    let access_scope = build_access_scope(env, contract_addr);

    let ctx = ChainCallContext {
        block_height,
        block_timestamp: block_timestamp_ms,
        tx_hash,
        caller_tag: s.caller_tag,
        contract_address: contract_addr,
        attached_value_commitment: s.attached_value_commitment,
        disclosed_value: s.disclosed_value,
        has_mode_b_deposit: s.has_mode_b_deposit,
    };

    match vm
        .execute_contract_with_tx_context(
            code_hash,
            &code_bytes,
            ctx,
            s.payload.clone(),
            vm_gas_limit,
            snapshot.clone(),
            access_scope,
            payout_budget,
            s.fee_sponsor.is_some(),
            &s.output_commitments,
        )
        .await
    {
        Ok(res) => {
            let total_fuel = pq_fuel.saturating_add(res.fuel_consumed);
            let touched_deferred = res.touched_deferred_queue;
            let failed_post_vm = |status: String, fuel: u64| -> ExecutedTx {
                let mut fail = failed_sponsored_or_shielded(status, fuel);
                fail.touched_deferred_queue = touched_deferred;
                fail
            };
            match res.status {
                VmStatus::Success(output) => {
                    let mut batch = res.write_batch.unwrap_or_default();
                    // MONETARY-007: Belt-and-suspenders check ensuring VM-emitted notes never
                    // collide with outer tx `output_commitments`, duplicates, or snapshot state!
                    let mut tx_note_cms: HashSet<[u8; 32]> =
                        s.output_commitments.iter().copied().collect();
                    for (cm, _) in &batch.new_notes {
                        if !tx_note_cms.insert(*cm)
                            || snapshot.has_note_commitment(cm).unwrap_or(true)
                        {
                            return Ok(failed_post_vm(
                                "MONETARY-005: duplicate shielded note commitment emitted by contract"
                                    .into(),
                                total_fuel,
                            ));
                        }
                    }
                    if is_init_opcode && pending_creator_init.is_some() {
                        batch.storage.insert((sys_init_addr, sys_init_key), None);
                    }
                    batch.nullifiers.extend(s.nullifiers.iter().copied());
                    for (cm, enc) in s
                        .output_commitments
                        .iter()
                        .zip(s.encrypted_notes.iter())
                    {
                        batch.new_notes.push((*cm, enc.clone()));
                    }
                    // Apply verified contract balance delta (`[C-02]`, `FIP-115`, `[VM-AUD-02]`,
                    // `DAO-001`, `MONETARY-009`, V13 multi-contract):
                    // Read exact disjoint emission totals (`legacy_root_emitted_total` vs
                    // `custody_emitted_total`) and `FORT103F`/`FORT103R` sponsor bridge deltas
                    // (`sponsor_custody_funded` / `sponsor_custody_reclaimed`) directly from VM output.
                    if res
                        .legacy_root_emitted_total
                        .checked_add(res.custody_emitted_total)
                        != Some(res.emitted_value_total)
                    {
                        return Ok(failed_post_vm(
                            "MONETARY-009: disjoint emitted totals diverge from emitted_value_total"
                                .into(),
                            total_fuel,
                        ));
                    }
                    if !res.custody_final_balances.is_empty() {
                        let mut sum_prev: Option<u128> = Some(0);
                        let mut sum_final: Option<u128> = Some(0);
                        let mut accts_to_update =
                            Vec::with_capacity(res.custody_final_balances.len());
                        for (&c_addr, &final_bal) in &res.custody_final_balances {
                            let pre_acct = if c_addr == contract_addr {
                                contract_acct.clone()
                            } else if let Some(cloned) = batch.accounts.get(&c_addr) {
                                cloned.clone()
                            } else {
                                match snapshot.get_account(&c_addr) {
                                    Ok(a) => a,
                                    Err(e) => {
                                        return Ok(failed_post_vm(
                                            format!(
                                                "FIP-115 multi-contract account lookup failed: {e}"
                                            ),
                                            total_fuel,
                                        ));
                                    }
                                }
                            };
                            sum_prev = sum_prev.and_then(|s| s.checked_add(pre_acct.balance));
                            sum_final = sum_final.and_then(|s| s.checked_add(final_bal));
                            let mut updated = pre_acct;
                            updated.balance = final_bal;
                            accts_to_update.push((c_addr, updated));
                        }
                        if is_vesting_target
                            && !res.custody_final_balances.contains_key(&contract_addr)
                        {
                            // Exact Mode A child custody conservation (`MONETARY-009` + `DAO-001`):
                            //   sum_prev + accepted + vesting_forwarded + sponsor_reclaimed
                            //   == sum_final + custody_emitted_total + custody_burned + sponsor_funded
                            let lhs = sum_prev
                                .and_then(|s| s.checked_add(res.custody_accepted_amount))
                                .and_then(|s| s.checked_add(res.vesting_forwarded_total))
                                .and_then(|s| s.checked_add(res.sponsor_custody_reclaimed));
                            let rhs = sum_final
                                .and_then(|s| s.checked_add(res.custody_emitted_total))
                                .and_then(|v| v.checked_add(res.custody_burned))
                                .and_then(|v| v.checked_add(res.sponsor_custody_funded));
                            if lhs != rhs || lhs.is_none() {
                                return Ok(failed_post_vm(
                                    "MONETARY-009: FIP-115 child custody conservation violated"
                                        .into(),
                                    total_fuel,
                                ));
                            }
                            let root_debit = res
                                .vesting_forwarded_total
                                .checked_add(res.legacy_root_emitted_total);
                            if root_debit.is_none_or(|d| contract_acct.balance < d) {
                                return Ok(failed_post_vm(
                                    "FIP-101 vesting cross-contract release conservation violated"
                                        .into(),
                                    total_fuel,
                                ));
                            }
                            let mut updated_vesting = contract_acct;
                            updated_vesting.balance =
                                updated_vesting.balance.saturating_sub(root_debit.unwrap());
                            batch.accounts.insert(contract_addr, updated_vesting);
                        } else {
                            // Exact Mode A custody conservation (`FIP-115` + `DAO-001`):
                            //   sum_prev + accepted + vesting_forwarded + sponsor_reclaimed
                            //   == sum_final + emitted_value_total + custody_burned + sponsor_funded
                            let lhs = sum_prev
                                .and_then(|s| s.checked_add(res.custody_accepted_amount))
                                .and_then(|s| s.checked_add(res.vesting_forwarded_total))
                                .and_then(|s| s.checked_add(res.sponsor_custody_reclaimed));
                            let rhs = sum_final
                                .and_then(|s| s.checked_add(res.emitted_value_total))
                                .and_then(|v| v.checked_add(res.custody_burned))
                                .and_then(|v| v.checked_add(res.sponsor_custody_funded));
                            if lhs != rhs || lhs.is_none() {
                                return Ok(failed_post_vm(
                                    "FIP-115 custody balance conservation invariant violated"
                                        .into(),
                                    total_fuel,
                                ));
                            }
                            // Apply per-vesting-contract balance debits for transparent DAO auto-claims (`FIP-101`/`FIP-116`).
                            let claimed_sum: Option<u128> = res
                                .vesting_claimed_by_contract
                                .values()
                                .try_fold(0u128, |acc, &v| acc.checked_add(v));
                            if claimed_sum != Some(res.vesting_forwarded_total) {
                                return Ok(failed_post_vm(
                                    "FIP-116: DAO vesting claim total diverges from vesting_forwarded_total"
                                        .into(),
                                    total_fuel,
                                ));
                            }
                            for (&v_addr, &claimed) in &res.vesting_claimed_by_contract {
                                let mut v_acct = match snapshot.get_account(&v_addr) {
                                    Ok(a) => a,
                                    Err(e) => {
                                        return Ok(failed_post_vm(
                                            format!("FIP-116 vesting account lookup failed: {e}"),
                                            total_fuel,
                                        ));
                                    }
                                };
                                if v_acct.balance < claimed {
                                    return Ok(failed_post_vm(
                                        "FIP-116: insufficient FIP-101 vesting balance for DAO pull"
                                            .into(),
                                        total_fuel,
                                    ));
                                }
                                v_acct.balance -= claimed;
                                batch.accounts.insert(v_addr, v_acct);
                            }
                        }
                        for (c_addr, updated) in accts_to_update {
                            batch.accounts.insert(c_addr, updated);
                        }
                    } else {
                        if res.sponsor_custody_funded > 0
                            || res.sponsor_custody_reclaimed > 0
                            || !res.vesting_claimed_by_contract.is_empty()
                        {
                            return Ok(failed_post_vm(
                                "DAO-001: sponsor custody bridge mutated without custody_final_balances"
                                    .into(),
                                total_fuel,
                            ));
                        }
                        if attached_value > 0 || res.emitted_value_total > 0 {
                            let mut updated_contract = contract_acct;
                            updated_contract.balance = updated_contract
                                .balance
                                .saturating_add(attached_value)
                                .saturating_sub(res.emitted_value_total);
                            batch.accounts.insert(contract_addr, updated_contract);
                        }
                    }
                    let is_vesting = fort_state::is_fip101_vesting_contract(&contract_addr);
                    let contract_burned = res
                        .custody_burned
                        .saturating_add(res.mode_b_custody_burned);
                    // `DAO-001` + `MONETARY-009`: Exact Mode A custody credit/debit accounting:
                    // - `FORT103R` (`sponsor_custody_reclaimed`) moves FORT from L1 sponsor budgets -> custody.
                    // - `FORT103F` (`sponsor_custody_funded`) moves FORT from custody -> L1 sponsor budgets.
                    // - Disjoint `custody_emitted_total` always debits custody even on vesting-forwarded calls.
                    let custody_credit = if !is_vesting {
                        res.custody_accepted_amount
                            .saturating_add(res.vesting_forwarded_total)
                            .saturating_add(res.sponsor_custody_reclaimed)
                    } else {
                        res.vesting_forwarded_total
                            .saturating_add(res.sponsor_custody_reclaimed)
                    };
                    let custody_debit = if !is_vesting {
                        res.emitted_value_total
                            .saturating_add(res.custody_burned)
                            .saturating_add(res.sponsor_custody_funded)
                    } else {
                        res.custody_emitted_total
                            .saturating_add(res.custody_burned)
                            .saturating_add(res.sponsor_custody_funded)
                    };
                    let (gas_paid, burned, tip, sponsor_fee_debited) =
                        if let Some((ref sp, ref budget, cur_ep, eff_spent)) = sponsor_ctx {
                            let computed_base = compute_sponsor_actual_fee(total_fuel);
                            let actual_fee = computed_base
                                .min(sp.max_sponsored_fee)
                                .min(budget.max_fee_per_tx)
                                .min(budget.remaining_budget)
                                .min(budget.max_spend_per_epoch.saturating_sub(eff_spent));
                            // `DAO-001`: Merge against post-VM `batch.sponsor_updates` if the contract
                            // topped up (`FORT103F`) or reclaimed (`FORT103R`) `sp.sponsor_id` during
                            // execution so we NEVER clobber overlay mutations with stale pre-tx `budget`!
                            let mut next_budget = batch
                                .sponsor_updates
                                .get(&sp.sponsor_id)
                                .cloned()
                                .unwrap_or_else(|| budget.clone());
                            if next_budget.remaining_budget < actual_fee {
                                return Ok(failed_post_vm(
                                    "DAO-001: post-execution sponsor budget insufficient for tx fee"
                                        .into(),
                                    total_fuel,
                                ));
                            }
                            next_budget.remaining_budget -= actual_fee;
                            next_budget.epoch_spent = eff_spent.saturating_add(actual_fee);
                            batch.sponsor_updates.insert(sp.sponsor_id, next_budget);
                            batch.sponsor_epoch_updates.insert(sp.sponsor_id, cur_ep);
                            batch.sponsor_nonces.push((sp.sponsor_id, sp.sponsor_nonce));
                            (actual_fee, actual_fee, 0, actual_fee)
                        } else {
                            let burned = if fixed_resource_fees {
                                min_fee_needed.min(s.fee)
                            } else {
                                base_fee.saturating_mul(total_fuel as u128).min(s.fee)
                            };
                            let tip = s.fee.saturating_sub(burned);
                            (s.fee, burned, tip, 0)
                        };
                    if burned < res.deferred_wallet_prepaid_fort {
                        return Ok(failed_post_vm(
                            "FIP-117: effective base fee insufficient to fund deferred execution escrow"
                                .into(),
                            total_fuel,
                        ));
                    }
                    let net_burned = burned - res.deferred_wallet_prepaid_fort;
                    let sponsor_funded = res.sponsor_custody_funded;
                    let sponsor_debited = sponsor_fee_debited
                        .saturating_add(res.sponsor_custody_reclaimed);
                    Ok(ExecutedTx {
                        outcome: SingleTxOutcome {
                            tx_index,
                            receipt: TxReceipt {
                                tx_hash,
                                block_height,
                                tx_index: tx_index as u32,
                                success: true,
                                status: "Success".into(),
                                fuel_consumed: total_fuel,
                                gas_paid,
                                base_fee_burned: net_burned,
                                priority_tip: tip,
                                deployed_contract: None,
                                events: res.events,
                                output,
                            },
                            write_batch: Some(batch),
                            hotspot_target: Some(contract_addr),
                        },
                        contract_burned,
                        custody_credit,
                        custody_debit,
                        sponsor_funded,
                        sponsor_debited,
                        deferred_escrowed: res.deferred_wallet_prepaid_fort,
                        deferred_cancelled_fort: res.deferred_cancelled_fort,
                        touched_deferred_queue: res.touched_deferred_queue,
                    })
                }
                other => {
                    let mut fail = failed_sponsored_or_shielded(format!("{other:?}"), total_fuel);
                    fail.touched_deferred_queue = res.touched_deferred_queue;
                    Ok(fail)
                }
            }
        }
        // FORLICA-015: NEVER commit Wasmtime pooling exhaustion or internal VM errors as a
        // nondeterministic `"VmError"` receipt — propagate `Err` so the wave retries sequentially
        // (or aborts block staging cleanly)!
        Err(e) => Err(anyhow::anyhow!(
            "FORLICA-015: internal VM error executing shielded tx #{tx_index} at height {block_height}: {e}"
        )),
    }
}

#[allow(clippy::too_many_arguments)]
fn failed_shielded_with_burn(
    tx_index: usize,
    tx_hash: [u8; 32],
    block_height: u64,
    status: &str,
    fuel_consumed: u64,
    fee: u128,
    base_fee: u128,
    burned_override: Option<u128>,
    s: &crate::types::ShieldedTxBody,
    hotspot_target: Option<Address>,
) -> SingleTxOutcome {
    let burned = burned_override
        .unwrap_or_else(|| base_fee.saturating_mul(fuel_consumed as u128))
        .min(fee);
    let tip = fee.saturating_sub(burned);
    // Record nullifiers & user's change notes so fee is paid and failing tx cannot be replayed,
    // while keeping ALL contract storage writes & contract-emitted notes 100% REVERTED!
    let mut fee_only_batch = StateWriteBatch::default();
    fee_only_batch.nullifiers.extend(s.nullifiers.iter().copied());
    for (cm, enc) in s
        .output_commitments
        .iter()
        .zip(s.encrypted_notes.iter())
    {
        fee_only_batch.new_notes.push((*cm, enc.clone()));
    }
    SingleTxOutcome {
        tx_index,
        receipt: TxReceipt {
            tx_hash,
            block_height,
            tx_index: tx_index as u32,
            success: false,
            status: status.to_string(),
            fuel_consumed,
            gas_paid: fee,
            base_fee_burned: burned,
            priority_tip: tip,
            deployed_contract: None,
            events: vec![],
            output: Vec::new(),
        },
        write_batch: Some(fee_only_batch),
        hotspot_target,
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_public_tx(
    tx_index: usize,
    tx_hash: [u8; 32],
    block_height: u64,
    block_timestamp_ms: u64,
    env: &TxEnvelope,
    p: &crate::types::PublicTxBody,
    sender: Address,
    pq_fuel: u64,
    target_exclusive: bool,
    snapshot: StateSnapshot,
    vm: &FortVm,
    fee_market: &LocalFeeMarket,
) -> Result<ExecutedTx> {
    let mut sender_acct = snapshot.get_account(&sender).unwrap_or_default();
    if p.nonce != sender_acct.nonce {
        return Ok(SingleTxOutcome {
            tx_index,
            receipt: TxReceipt {
                tx_hash,
                block_height,
                tx_index: tx_index as u32,
                success: false,
                status: format!(
                    "invalid nonce: got {}, expected {}",
                    p.nonce, sender_acct.nonce
                ),
                fuel_consumed: pq_fuel,
                gas_paid: 0,
                base_fee_burned: 0,
                priority_tip: 0,
                deployed_contract: None,
                events: vec![],
                output: Vec::new(),
            },
            write_batch: None,
            hotspot_target: p.to,
        }
        .into());
    }

    let base_fee = fee_market.base_fee_for(p.to);
    if env.body.gas_price < base_fee {
        return Ok(SingleTxOutcome {
            tx_index,
            receipt: TxReceipt {
                tx_hash,
                block_height,
                tx_index: tx_index as u32,
                success: false,
                status: format!(
                    "gas_price {} below local base_fee {}",
                    env.body.gas_price, base_fee
                ),
                fuel_consumed: pq_fuel,
                gas_paid: 0,
                base_fee_burned: 0,
                priority_tip: 0,
                deployed_contract: None,
                events: vec![],
                output: Vec::new(),
            },
            write_batch: None,
            hotspot_target: p.to,
        }
        .into());
    }

    let max_gas_cost = (env.body.gas_limit as u128).saturating_mul(env.body.gas_price);
    let total_needed = max_gas_cost.saturating_add(p.value);
    if sender_acct.balance < total_needed {
        return Ok(SingleTxOutcome {
            tx_index,
            receipt: TxReceipt {
                tx_hash,
                block_height,
                tx_index: tx_index as u32,
                success: false,
                status: "insufficient balance for value + max gas".into(),
                fuel_consumed: pq_fuel,
                gas_paid: 0,
                base_fee_burned: 0,
                priority_tip: 0,
                deployed_contract: None,
                events: vec![],
                output: Vec::new(),
            },
            write_batch: None,
            hotspot_target: p.to,
        }
        .into());
    }

    // 1. Contract deployment (`to == None`).
    if p.to.is_none() {
        let fuel = CONTRACT_DEPLOY_BASE_GAS
            .saturating_add(pq_fuel)
            .saturating_add((p.data.len() as u64).saturating_mul(20));
        let (gas_paid, burned, tip) =
            fee_market.split_fee(None, fuel.min(env.body.gas_limit), env.body.gas_price);
        sender_acct.nonce += 1;
        sender_acct.balance = sender_acct.balance.saturating_sub(gas_paid);

        if fuel > env.body.gas_limit {
            let mut batch = StateWriteBatch::default();
            batch.accounts.insert(sender, sender_acct);
            return Ok(SingleTxOutcome {
                tx_index,
                receipt: TxReceipt {
                    tx_hash,
                    block_height,
                    tx_index: tx_index as u32,
                    success: false,
                    status: "OutOfFuel (deploy)".into(),
                    fuel_consumed: env.body.gas_limit,
                    gas_paid,
                    base_fee_burned: burned,
                    priority_tip: tip,
                    deployed_contract: None,
                    events: vec![],
                    output: Vec::new(),
                },
                write_batch: Some(batch),
                hotspot_target: None,
            }
            .into());
        }

        // On-chain deploy rejects raw `.wat` text and enforces pre-parse size limits (`[M-03]`).
        return Ok(match vm.prepare_contract_onchain(&p.data) {
            Ok(prepared) => {
                let mut salt = [0u8; 32];
                salt[..8].copy_from_slice(&p.nonce.to_le_bytes());
                let contract_addr =
                    Address::derive_contract(sender.as_bytes(), &salt, &prepared.code_hash);
                let mut batch = StateWriteBatch::default();
                sender_acct.balance = sender_acct.balance.saturating_sub(p.value);
                batch.accounts.insert(sender, sender_acct);
                let mut c_acct = snapshot.get_account(&contract_addr).unwrap_or_default();
                c_acct.code_hash = Some(prepared.code_hash);
                c_acct.balance = c_acct.balance.saturating_add(p.value);
                batch.accounts.insert(contract_addr, c_acct);
                batch
                    .code
                    .insert(prepared.code_hash, prepared.component_bytes);
                SingleTxOutcome {
                    tx_index,
                    receipt: TxReceipt {
                        tx_hash,
                        block_height,
                        tx_index: tx_index as u32,
                        success: true,
                        status: "Deployed".into(),
                        fuel_consumed: fuel,
                        gas_paid,
                        base_fee_burned: burned,
                        priority_tip: tip,
                        deployed_contract: Some(contract_addr),
                        events: vec![],
                        output: Vec::new(),
                    },
                    write_batch: Some(batch),
                    hotspot_target: Some(contract_addr),
                }
            }
            Err(e) => {
                let mut batch = StateWriteBatch::default();
                batch.accounts.insert(sender, sender_acct);
                SingleTxOutcome {
                    tx_index,
                    receipt: TxReceipt {
                        tx_hash,
                        block_height,
                        tx_index: tx_index as u32,
                        success: false,
                        status: format!("DeployRejected: {e}"),
                        fuel_consumed: fuel,
                        gas_paid,
                        base_fee_burned: burned,
                        priority_tip: tip,
                        deployed_contract: None,
                        events: vec![],
                        output: Vec::new(),
                    },
                    write_batch: Some(batch),
                    hotspot_target: None,
                }
            }
        }
        .into());
    }

    let to = p.to.unwrap();
    let to_acct = snapshot.get_account(&to).unwrap_or_default();

    // 2. Native FORT transfer (target has no contract code): skips Wasm VM completely!
    if to_acct.code_hash.is_none() {
        let fuel = NATIVE_TRANSFER_FLAT_GAS.saturating_add(pq_fuel);
        let (gas_paid, burned, tip) =
            fee_market.split_fee(Some(to), fuel.min(env.body.gas_limit), env.body.gas_price);
        sender_acct.nonce += 1;
        sender_acct.balance = sender_acct.balance.saturating_sub(gas_paid);

        let mut batch = StateWriteBatch::default();
        if fuel > env.body.gas_limit {
            batch.accounts.insert(sender, sender_acct);
            return Ok(SingleTxOutcome {
                tx_index,
                receipt: TxReceipt {
                    tx_hash,
                    block_height,
                    tx_index: tx_index as u32,
                    success: false,
                    status: "OutOfFuel".into(),
                    fuel_consumed: env.body.gas_limit,
                    gas_paid,
                    base_fee_burned: burned,
                    priority_tip: tip,
                    deployed_contract: None,
                    events: vec![],
                    output: Vec::new(),
                },
                write_batch: Some(batch),
                hotspot_target: Some(to),
            }
            .into());
        }

        sender_acct.balance = sender_acct.balance.saturating_sub(p.value);
        if to == sender {
            sender_acct.balance = sender_acct.balance.saturating_add(p.value);
            batch.accounts.insert(sender, sender_acct);
        } else {
            let mut dest = to_acct;
            dest.balance = dest.balance.saturating_add(p.value);
            batch.accounts.insert(sender, sender_acct);
            batch.accounts.insert(to, dest);
        }
        return Ok(SingleTxOutcome {
            tx_index,
            receipt: TxReceipt {
                tx_hash,
                block_height,
                tx_index: tx_index as u32,
                success: true,
                status: "Success".into(),
                fuel_consumed: fuel,
                gas_paid,
                base_fee_burned: burned,
                priority_tip: tip,
                deployed_contract: None,
                events: vec![],
                output: Vec::new(),
            },
            write_batch: Some(batch),
            hotspot_target: Some(to),
        }
        .into());
    }

    // 3. Public contract invocation (still passes hashed caller_tag to `solid:chain-ctx`!).
    if pq_fuel >= env.body.gas_limit {
        let (gas_paid, burned, tip) =
            fee_market.split_fee(Some(to), env.body.gas_limit, env.body.gas_price);
        sender_acct.nonce += 1;
        sender_acct.balance = sender_acct.balance.saturating_sub(gas_paid);
        let mut batch = StateWriteBatch::default();
        batch.accounts.insert(sender, sender_acct);
        return Ok(SingleTxOutcome {
            tx_index,
            receipt: TxReceipt {
                tx_hash,
                block_height,
                tx_index: tx_index as u32,
                success: false,
                status: "OutOfFuel".into(),
                fuel_consumed: env.body.gas_limit,
                gas_paid,
                base_fee_burned: burned,
                priority_tip: tip,
                deployed_contract: None,
                events: vec![],
                output: Vec::new(),
            },
            write_batch: Some(batch),
            hotspot_target: Some(to),
        }
        .into());
    }
    let code_hash = to_acct.code_hash.unwrap();
    let code_bytes = snapshot.get_code(&code_hash).ok().flatten().unwrap_or_default();
    let vm_gas_limit = env.body.gas_limit - pq_fuel;

    let caller_tag = {
        let mut buf = Vec::with_capacity(80);
        buf.extend_from_slice(b"fort:pub-calltag:v1:");
        buf.extend_from_slice(sender.as_bytes());
        buf.extend_from_slice(to.as_bytes());
        fort_crypto::sha3_256(&buf)
    };
    let val_cm = fort_crypto::compute_value_commitment(p.value, &[0u8; 32]);
    let ctx = ChainCallContext {
        block_height,
        block_timestamp: block_timestamp_ms,
        tx_hash,
        caller_tag,
        contract_address: to,
        attached_value_commitment: val_cm,
        disclosed_value: Some(p.value),
        has_mode_b_deposit: false,
    };

    let access_scope = build_access_scope(env, to);
    let payout_budget = if to == sender {
        // Self-call: reserve max_gas_cost so emitted payouts can never spend gas funds (`[M-04]`).
        sender_acct.balance.saturating_sub(max_gas_cost)
    } else if target_exclusive {
        to_acct.balance.saturating_add(p.value)
    } else {
        p.value
    };

    let vm_res = vm
        .execute_contract(
            code_hash,
            &code_bytes,
            ctx,
            p.data.clone(),
            vm_gas_limit,
            snapshot.clone(),
            access_scope,
            payout_budget,
        )
        .await;

    match vm_res {
        Ok(res) => {
            let total_fuel = pq_fuel.saturating_add(res.fuel_consumed);
            let (gas_paid, burned, tip) =
                fee_market.split_fee(Some(to), total_fuel, env.body.gas_price);
            sender_acct.nonce += 1;
            sender_acct.balance = sender_acct.balance.saturating_sub(gas_paid);

            match res.status {
                VmStatus::Success(output) => {
                    if !res.vesting_claimed_by_contract.is_empty() {
                        let mut batch = StateWriteBatch::default();
                        batch.accounts.insert(sender, sender_acct);
                        return Ok(ExecutedTx {
                            outcome: SingleTxOutcome {
                                tx_index,
                                receipt: TxReceipt {
                                    tx_hash,
                                    block_height,
                                    tx_index: tx_index as u32,
                                    success: false,
                                    status: "FIP-116: DAO vesting auto-claim requires shielded transaction".into(),
                                    fuel_consumed: total_fuel,
                                    gas_paid,
                                    base_fee_burned: burned,
                                    priority_tip: tip,
                                    deployed_contract: None,
                                    events: vec![],
                                    output: Vec::new(),
                                },
                                write_batch: Some(batch),
                                hotspot_target: Some(to),
                            },
                            contract_burned: 0,
                            custody_credit: 0,
                            custody_debit: 0,
                            sponsor_funded: 0,
                            sponsor_debited: 0,
                            deferred_escrowed: 0,
                            deferred_cancelled_fort: 0,
                            touched_deferred_queue: res.touched_deferred_queue,
                        });
                    }
                    let prepaid = res.deferred_wallet_prepaid_fort;
                    if gas_paid < prepaid {
                        let mut batch = StateWriteBatch::default();
                        batch.accounts.insert(sender, sender_acct);
                        return Ok(ExecutedTx {
                            outcome: SingleTxOutcome {
                                tx_index,
                                receipt: TxReceipt {
                                    tx_hash,
                                    block_height,
                                    tx_index: tx_index as u32,
                                    success: false,
                                    status: "FIP-117: paid tx gas insufficient to fund deferred execution escrow".into(),
                                    fuel_consumed: total_fuel,
                                    gas_paid,
                                    base_fee_burned: burned,
                                    priority_tip: tip,
                                    deployed_contract: None,
                                    events: vec![],
                                    output: Vec::new(),
                                },
                                write_batch: Some(batch),
                                hotspot_target: Some(to),
                            },
                            contract_burned: 0,
                            custody_credit: 0,
                            custody_debit: 0,
                            sponsor_funded: 0,
                            sponsor_debited: 0,
                            deferred_escrowed: 0,
                            deferred_cancelled_fort: 0,
                            touched_deferred_queue: res.touched_deferred_queue,
                        });
                    }
                    let (net_burned, net_tip) = if burned >= prepaid {
                        (burned - prepaid, tip)
                    } else {
                        (0, tip - (prepaid - burned))
                    };
                    let mut batch = res.write_batch.unwrap_or_default();
                    if to == sender {
                        // Self-call (`[M-04]`): update `sender_acct` in place so gas deduction &
                        // nonce increment are NEVER clobbered by stale `to_acct`!
                        sender_acct.balance =
                            sender_acct.balance.saturating_sub(res.emitted_value_total);
                        batch.accounts.insert(sender, sender_acct);
                    } else {
                        sender_acct.balance = sender_acct.balance.saturating_sub(p.value);
                        let mut dest = to_acct;
                        dest.balance = dest
                            .balance
                            .saturating_add(p.value)
                            .saturating_sub(res.emitted_value_total);
                        batch.accounts.insert(sender, sender_acct);
                        batch.accounts.insert(to, dest);
                    }
                    Ok(ExecutedTx {
                        outcome: SingleTxOutcome {
                            tx_index,
                            receipt: TxReceipt {
                                tx_hash,
                                block_height,
                                tx_index: tx_index as u32,
                                success: true,
                                status: "Success".into(),
                                fuel_consumed: total_fuel,
                                gas_paid,
                                base_fee_burned: net_burned,
                                priority_tip: net_tip,
                                deployed_contract: None,
                                events: res.events,
                                output,
                            },
                            write_batch: Some(batch),
                            hotspot_target: Some(to),
                        },
                        contract_burned: 0,
                        custody_credit: 0,
                        custody_debit: 0,
                        sponsor_funded: 0,
                        sponsor_debited: 0,
                        deferred_escrowed: prepaid,
                        deferred_cancelled_fort: res.deferred_cancelled_fort,
                        touched_deferred_queue: res.touched_deferred_queue,
                    })
                }
                other => {
                    // REVERT ON TRAP / OutOfFuel: discard all contract storage writes & value transfer,
                    // while STILL deducting gas paid & incrementing nonce!
                    let mut batch = StateWriteBatch::default();
                    batch.accounts.insert(sender, sender_acct);
                    Ok(ExecutedTx {
                        outcome: SingleTxOutcome {
                            tx_index,
                            receipt: TxReceipt {
                                tx_hash,
                                block_height,
                                tx_index: tx_index as u32,
                                success: false,
                                status: format!("{other:?}"),
                                fuel_consumed: total_fuel,
                                gas_paid,
                                base_fee_burned: burned,
                                priority_tip: tip,
                                deployed_contract: None,
                                events: vec![],
                                output: Vec::new(),
                            },
                            write_batch: Some(batch),
                            hotspot_target: Some(to),
                        },
                        contract_burned: 0,
                        custody_credit: 0,
                        custody_debit: 0,
                        sponsor_funded: 0,
                        sponsor_debited: 0,
                        deferred_escrowed: 0,
                        deferred_cancelled_fort: 0,
                        touched_deferred_queue: res.touched_deferred_queue,
                    })
                }
            }
        }
        // FORLICA-015: Never commit internal VM / Wasmtime pooling exhaustion as `"VmError"`.
        Err(e) => Err(anyhow::anyhow!(
            "FORLICA-015: internal VM error executing public tx #{tx_index} at height {block_height}: {e}"
        )),
    }
}

#[cfg(test)]
mod vm01_scheduler_tests {
    use super::*;
    use crate::types::{PublicTxBody, StateKey, TxBody};

    #[test]
    fn deployment_serializes_against_delegate_call_and_populates_delegate_targets() {
        let proxy_addr = Address([0x11; 32]);
        let impl_addr = Address([0x22; 32]);
        let sender_a = Address([0xaa; 32]);
        let sender_b = Address([0xbb; 32]);

        let deploy_tx = TxEnvelope {
            body: TxBody {
                chain_id: 4314,
                gas_limit: 500_000,
                gas_price: 100,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Public(PublicTxBody {
                    sender: Some(sender_a),
                    nonce: 0,
                    to: None,
                    value: 0,
                    data: vec![0x00, 0x61, 0x73, 0x6d],
                }),
            },
            witness: TxWitness::PqSig {
                sig_alg: SigAlg::MlDsa65,
                pubkey: vec![],
                signature: vec![],
            },
        };

        let delegate_tx = TxEnvelope {
            body: TxBody {
                chain_id: 4314,
                gas_limit: 500_000,
                gas_price: 100,
                read_set: vec![
                    StateKey {
                        contract: proxy_addr,
                        key: vec![1],
                    },
                    StateKey {
                        contract: impl_addr,
                        key: vec![],
                    },
                ],
                write_set: vec![StateKey {
                    contract: proxy_addr,
                    key: vec![2],
                }],
                kind: TxKind::Public(PublicTxBody {
                    sender: Some(sender_b),
                    nonce: 0,
                    to: Some(proxy_addr),
                    value: 0,
                    data: vec![1, 2, 3, 4],
                }),
            },
            witness: TxWitness::PqSig {
                sig_alg: SigAlg::MlDsa65,
                pubkey: vec![],
                signature: vec![],
            },
        };

        // Deployment and delegate-call must be partitioned into separate waves (`[VM-01]`).
        let waves = partition_parallel_waves(&[deploy_tx, delegate_tx.clone()]);
        assert_eq!(waves.len(), 2);
        assert_eq!(waves[0], vec![0]);
        assert_eq!(waves[1], vec![1]);

        // AccessScope must include `impl_addr` in `delegate_targets` (`[VM-01]`).
        match build_access_scope(&delegate_tx, proxy_addr) {
            AccessScope::Restricted {
                reads,
                writes,
                delegate_targets,
            } => {
                assert!(reads.contains(&vec![1]));
                assert!(writes.contains(&vec![2]));
                assert!(delegate_targets.contains(&impl_addr));
                assert!(!delegate_targets.contains(&proxy_addr));
            }
            AccessScope::RestrictedMulti {
                delegate_targets, ..
            } => {
                assert!(delegate_targets.contains(&impl_addr));
                assert!(!delegate_targets.contains(&proxy_addr));
            }
            AccessScope::Unrestricted => panic!("expected Restricted access scope"),
        }
    }

    #[test]
    fn empty_calldata_public_call_waits_behind_deployment_barrier() {
        let sender_a = Address([0x11; 32]);
        let sender_b = Address([0x22; 32]);
        let target_contract = Address([0x33; 32]);

        let deploy_tx = TxEnvelope {
            body: TxBody {
                chain_id: 4314,
                gas_limit: 500_000,
                gas_price: 100,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Public(PublicTxBody {
                    sender: Some(sender_a),
                    nonce: 0,
                    to: None,
                    value: 0,
                    data: vec![0x00, 0x61, 0x73, 0x6d],
                }),
            },
            witness: TxWitness::PqSig {
                sig_alg: SigAlg::MlDsa65,
                pubkey: vec![],
                signature: vec![],
            },
        };

        let empty_calldata_tx = TxEnvelope {
            body: TxBody {
                chain_id: 4314,
                gas_limit: 100_000,
                gas_price: 100,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Public(PublicTxBody {
                    sender: Some(sender_b),
                    nonce: 0,
                    to: Some(target_contract),
                    value: 1,
                    data: vec![],
                }),
            },
            witness: TxWitness::PqSig {
                sig_alg: SigAlg::MlDsa65,
                pubkey: vec![],
                signature: vec![],
            },
        };

        let waves = partition_parallel_waves(&[deploy_tx, empty_calldata_tx]);
        assert_eq!(waves.len(), 2);
        assert_eq!(waves[0], vec![0]);
        assert_eq!(waves[1], vec![1]);
    }

    #[test]
    fn monetary_001_l1_sponsor_reg_write_and_sponsored_tx_partition_into_distinct_waves() {
        let contract_c0 = Address([0xC0; 32]);
        let sponsor_id = [0x55; 32];
        let l1_reg = fort_state::fip103_sponsor_registry_address();
        let tx0_reclaim = TxEnvelope {
            body: TxBody {
                chain_id: 4314,
                gas_limit: 500_000,
                gas_price: 0,
                read_set: vec![],
                write_set: vec![
                    crate::types::StateKey {
                        contract: contract_c0,
                        key: vec![],
                    },
                    crate::types::StateKey {
                        contract: l1_reg,
                        key: vec![],
                    },
                ],
                kind: TxKind::Shielded(crate::types::ShieldedTxBody {
                    nullifiers: vec![[0x01; 32]],
                    output_commitments: vec![[0x02; 32]],
                    encrypted_notes: vec![],
                    anchor_root: [0x03; 32],
                    fee: 0,
                    caller_tag: [0; 32],
                    target_contract: Some(contract_c0),
                    deploy_salt: None,
                    payload: vec![1, 2, 3, 4],
                    attached_value_commitment: [0; 32],
                    disclosed_value: None,
                    has_mode_b_deposit: false,
                    fee_sponsor: None,
                }),
            },
            witness: TxWitness::Shielded(fort_crypto::ShieldedProof {
                version: 1,
                stark_proof: vec![],
            }),
        };
        let tx1_sponsored = TxEnvelope {
            body: TxBody {
                chain_id: 4314,
                gas_limit: 500_000,
                gas_price: 0,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Shielded(crate::types::ShieldedTxBody {
                    nullifiers: vec![],
                    output_commitments: vec![[0x04; 32]],
                    encrypted_notes: vec![],
                    anchor_root: [0; 32],
                    fee: 0,
                    caller_tag: [0; 32],
                    target_contract: None,
                    deploy_salt: None,
                    payload: vec![],
                    attached_value_commitment: [0; 32],
                    disclosed_value: None,
                    has_mode_b_deposit: false,
                    fee_sponsor: Some(crate::types::FeeSponsorAuth {
                        sponsor_id,
                        profile: [0; 32],
                        sponsor_nonce: 1,
                        max_sponsored_fee: 1000,
                        expiry_height: 10,
                        target_scope: None,
                        sig_alg: fort_crypto::SigAlg::MlDsa65,
                        sponsor_pubkey: vec![],
                        sponsor_signature: vec![],
                    }),
                }),
            },
            witness: TxWitness::Shielded(fort_crypto::ShieldedProof {
                version: 1,
                stark_proof: vec![],
            }),
        };
        let tx2_other_sponsor = TxEnvelope {
            body: TxBody {
                chain_id: 4314,
                gas_limit: 500_000,
                gas_price: 0,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Shielded(crate::types::ShieldedTxBody {
                    nullifiers: vec![],
                    output_commitments: vec![[0x05; 32]],
                    encrypted_notes: vec![],
                    anchor_root: [0; 32],
                    fee: 0,
                    caller_tag: [0; 32],
                    target_contract: None,
                    deploy_salt: None,
                    payload: vec![],
                    attached_value_commitment: [0; 32],
                    disclosed_value: None,
                    has_mode_b_deposit: false,
                    fee_sponsor: Some(crate::types::FeeSponsorAuth {
                        sponsor_id: [0x66; 32],
                        profile: [0; 32],
                        sponsor_nonce: 1,
                        max_sponsored_fee: 1000,
                        expiry_height: 10,
                        target_scope: None,
                        sig_alg: fort_crypto::SigAlg::MlDsa65,
                        sponsor_pubkey: vec![],
                        sponsor_signature: vec![],
                    }),
                }),
            },
            witness: TxWitness::Shielded(fort_crypto::ShieldedProof {
                version: 1,
                stark_proof: vec![],
            }),
        };

        // tx0 (writing L1_SPONSOR_REG under RestrictedMulti) and tx1 (sponsored by S) MUST NOT share a wave!
        let waves = partition_parallel_waves(&[tx0_reclaim, tx1_sponsored.clone()]);
        assert_eq!(
            waves.len(),
            2,
            "MONETARY-001: RestrictedMulti L1_SPONSOR_REG write and sponsored tx must be in separate waves"
        );
        // Meanwhile two txs using DIFFERENT sponsors still run concurrently in Wave 0!
        let parallel_waves = partition_parallel_waves(&[tx1_sponsored, tx2_other_sponsor]);
        assert_eq!(parallel_waves.len(), 1);
    }
}
