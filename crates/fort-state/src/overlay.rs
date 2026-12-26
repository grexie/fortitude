use crate::custody::{
    is_fip101_vesting_contract, BucketState, ContractCustodyState, RebalanceOp, ReservedBucket,
    MAX_BUCKETS_PER_CONTRACT, MAX_EXTENSION_WINDOW, MAX_REBALANCE_OPS, MIN_BUCKET_AMOUNT,
};
use crate::provider::{StateProvider, StateWriteBatch};
use crate::trie::Account;
use anyhow::{bail, ensure, Result};
use fort_crypto::{Address, EncryptedNote};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// Read-only view of committed state + in-progress block overlay used by parallel transaction waves.
pub struct BlockOverlay {
    base: Arc<dyn StateProvider>,
    pending: StateWriteBatch,
    pending_nullifiers: BTreeSet<[u8; 32]>,
}

impl BlockOverlay {
    pub fn new(base: Arc<dyn StateProvider>) -> Self {
        Self {
            base,
            pending: StateWriteBatch::default(),
            pending_nullifiers: BTreeSet::new(),
        }
    }

    pub fn base(&self) -> &Arc<dyn StateProvider> {
        &self.base
    }

    pub fn get_account(&self, addr: &Address) -> Result<Account> {
        if let Some(a) = self.pending.accounts.get(addr) {
            return Ok(a.clone());
        }
        Ok(self.base.get_account(addr)?.unwrap_or_default())
    }

    pub fn get_storage(&self, contract: &Address, key: &[u8]) -> Result<Option<Vec<u8>>> {
        if let Some(entry) = self.pending.storage.get(&(*contract, key.to_vec())) {
            return Ok(entry.clone());
        }
        self.base.get_storage(contract, key)
    }

    pub fn get_code(&self, code_hash: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        if let Some(bytes) = self.pending.code.get(code_hash) {
            return Ok(Some(bytes.clone()));
        }
        self.base.get_code(code_hash)
    }

    pub fn has_nullifier(&self, nf: &[u8; 32]) -> Result<bool> {
        if self.pending_nullifiers.contains(nf) {
            return Ok(true);
        }
        self.base.has_nullifier(nf)
    }

    pub fn is_known_note_root(&self, root: &[u8; 32]) -> Result<bool> {
        self.base.is_known_note_root(root)
    }

    pub fn get_sponsor_budget(
        &self,
        sponsor_id: &[u8; 32],
    ) -> Result<Option<crate::provider::SponsorBudget>> {
        if let Some(b) = self.pending.sponsor_updates.get(sponsor_id) {
            return Ok(Some(b.clone()));
        }
        self.base.get_sponsor_budget(sponsor_id)
    }

    pub fn get_sponsor_epoch(&self, sponsor_id: &[u8; 32]) -> Result<u64> {
        if let Some(&ep) = self.pending.sponsor_epoch_updates.get(sponsor_id) {
            return Ok(ep);
        }
        self.base.get_sponsor_epoch(sponsor_id)
    }

    pub fn has_sponsor_nonce(&self, sponsor_id: &[u8; 32], nonce: u64) -> Result<bool> {
        if self
            .pending
            .sponsor_nonces
            .iter()
            .any(|(id, n)| id == sponsor_id && *n == nonce)
        {
            return Ok(true);
        }
        self.base.has_sponsor_nonce(sponsor_id, nonce)
    }

    pub fn get_custody_state(&self, contract: &Address) -> Result<Option<ContractCustodyState>> {
        if let Some(cs) = self.pending.custody_updates.get(contract) {
            return Ok(Some(cs.clone()));
        }
        self.base.get_custody_state(contract)
    }

    pub fn get_custody_bucket(
        &self,
        contract: &Address,
        bucket_id: &[u8; 32],
    ) -> Result<Option<ReservedBucket>> {
        if let Some(b) = self.pending.bucket_updates.get(&(*contract, *bucket_id)) {
            return Ok(Some(b.clone()));
        }
        self.base.get_custody_bucket(contract, bucket_id)
    }

    /// Creates an immutable zero-copy `Arc`-backed snapshot for concurrent parallel wave execution (`[P-03]`).
    pub fn snapshot(&self) -> StateSnapshot {
        StateSnapshot {
            base: self.base.clone(),
            overlay: Arc::new(SnapshotOverlay {
                accounts: self.pending.accounts.clone(),
                storage: self.pending.storage.clone(),
                code: self.pending.code.clone(),
                sponsors: self.pending.sponsor_updates.clone(),
                sponsor_epochs: self.pending.sponsor_epoch_updates.clone(),
                custody_states: self.pending.custody_updates.clone(),
                custody_buckets: self.pending.bucket_updates.clone(),
            }),
        }
    }

    /// Applies an accepted transaction's write batch into this block overlay.
    pub fn apply_tx_batch(&mut self, batch: StateWriteBatch) {
        for nf in &batch.nullifiers {
            self.pending_nullifiers.insert(*nf);
        }
        self.pending.merge(batch);
    }

    /// Consumes this block overlay and commits all accumulated writes once to the underlying trie/DB.
    pub fn commit(self) -> Result<crate::provider::StateRoots> {
        self.base.commit_batch(self.pending)
    }

    /// Consumes this block overlay and returns the staged write batch without committing yet (`[P0-03]`).
    pub fn into_batch(self) -> StateWriteBatch {
        self.pending
    }
}

#[derive(Clone, Default)]
struct SnapshotOverlay {
    accounts: BTreeMap<Address, Account>,
    storage: BTreeMap<(Address, Vec<u8>), Option<Vec<u8>>>,
    code: BTreeMap<[u8; 32], Vec<u8>>,
    sponsors: BTreeMap<[u8; 32], crate::provider::SponsorBudget>,
    sponsor_epochs: BTreeMap<[u8; 32], u64>,
    custody_states: BTreeMap<Address, ContractCustodyState>,
    custody_buckets: BTreeMap<(Address, [u8; 32]), ReservedBucket>,
}

/// Immutable read snapshot shared safely (`Send + Sync`) via `Arc` across concurrent pooled
/// Wasmtime slots during a parallel execution wave (`O(1)` clone — `[P-03]`).
#[derive(Clone)]
pub struct StateSnapshot {
    base: Arc<dyn StateProvider>,
    overlay: Arc<SnapshotOverlay>,
}

impl StateSnapshot {
    pub fn from_provider(base: Arc<dyn StateProvider>) -> Self {
        Self {
            base,
            overlay: Arc::new(SnapshotOverlay::default()),
        }
    }

    pub fn get_storage(&self, contract: &Address, key: &[u8]) -> Result<Option<Vec<u8>>> {
        if let Some(entry) = self.overlay.storage.get(&(*contract, key.to_vec())) {
            return Ok(entry.clone());
        }
        self.base.get_storage(contract, key)
    }

    pub fn get_account(&self, addr: &Address) -> Result<Account> {
        if let Some(a) = self.overlay.accounts.get(addr) {
            return Ok(a.clone());
        }
        Ok(self.base.get_account(addr)?.unwrap_or_default())
    }

    pub fn get_code(&self, code_hash: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        if let Some(bytes) = self.overlay.code.get(code_hash) {
            return Ok(Some(bytes.clone()));
        }
        self.base.get_code(code_hash)
    }

    pub fn get_sponsor_budget(
        &self,
        sponsor_id: &[u8; 32],
    ) -> Result<Option<crate::provider::SponsorBudget>> {
        if let Some(b) = self.overlay.sponsors.get(sponsor_id) {
            return Ok(Some(b.clone()));
        }
        self.base.get_sponsor_budget(sponsor_id)
    }

    pub fn get_sponsor_epoch(&self, sponsor_id: &[u8; 32]) -> Result<u64> {
        if let Some(&ep) = self.overlay.sponsor_epochs.get(sponsor_id) {
            return Ok(ep);
        }
        self.base.get_sponsor_epoch(sponsor_id)
    }

    pub fn get_custody_state(&self, contract: &Address) -> Result<Option<ContractCustodyState>> {
        if let Some(cs) = self.overlay.custody_states.get(contract) {
            return Ok(Some(cs.clone()));
        }
        self.base.get_custody_state(contract)
    }

    pub fn get_custody_bucket(
        &self,
        contract: &Address,
        bucket_id: &[u8; 32],
    ) -> Result<Option<ReservedBucket>> {
        if let Some(b) = self.overlay.custody_buckets.get(&(*contract, *bucket_id)) {
            return Ok(Some(b.clone()));
        }
        self.base.get_custody_bucket(contract, bucket_id)
    }
}

/// Storage access policy enforced by `TxOverlay` during parallel wave execution (`[C-03]`).
#[derive(Debug, Clone)]
pub enum AccessScope {
    /// Transaction locked `ContractWhole(contract)` (serialized safely against other calls on this contract).
    Unrestricted,
    /// Transaction declared explicit `read_set` / `write_set` / `delegate_targets` for parallel
    /// key-level concurrency; any read outside `reads ∪ writes`, any write/delete outside `writes`,
    /// or any cross-contract `delegate-call` outside `delegate_targets` traps & reverts!
    Restricted {
        reads: BTreeSet<Vec<u8>>,
        writes: BTreeSet<Vec<u8>>,
        delegate_targets: BTreeSet<Address>,
    },
}

/// Per-transaction transactional KV, `FIP-115` custody/bucket, and shielded-output overlay with
/// atomic revert-on-trap semantics, strict `AccessScope` enforcement (`[C-03]`), and contract
/// payout value conservation (`[C-02]`).
pub struct TxOverlay {
    contract: Address,
    snapshot: StateSnapshot,
    access_scope: AccessScope,
    payout_budget: u128,
    emitted_value_total: u128,
    emit_seq: u32,
    writes: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    emitted_notes: Vec<([u8; 32], EncryptedNote)>,
    // FIP-115 host-enforced custody & bucket overlay (`v0.7.0`, Protocol V11)
    attached_value: u128,
    target_exclusive: bool,
    fip115_active: bool,
    custody_accepted: bool,
    custody_accepted_amount: u128,
    custody_burned: u128,
    custody_state: Option<ContractCustodyState>,
    custody_dirty: bool,
    bucket_writes: BTreeMap<[u8; 32], ReservedBucket>,
    // Protocol V12: contract-to-contract code cloning & copier-only init state
    cloned_accounts: BTreeMap<Address, Account>,
    extra_storage: BTreeMap<(Address, Vec<u8>), Option<Vec<u8>>>,
}

/// Rollback checkpoint for nested `FIP-1967` `delegate-call` / V12 `clone-contract` frames inside a single transaction.
#[derive(Clone)]
pub struct TxOverlayCheckpoint {
    emitted_value_total: u128,
    emit_seq: u32,
    writes: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    emitted_notes_len: usize,
    custody_accepted: bool,
    custody_accepted_amount: u128,
    custody_burned: u128,
    custody_state: Option<ContractCustodyState>,
    custody_dirty: bool,
    bucket_writes: BTreeMap<[u8; 32], ReservedBucket>,
    cloned_accounts: BTreeMap<Address, Account>,
    extra_storage: BTreeMap<(Address, Vec<u8>), Option<Vec<u8>>>,
}

/// Summary returned by `TxOverlay::into_write_batch_with_custody`.
pub struct TxOverlayCommit {
    pub batch: StateWriteBatch,
    pub emitted_value_total: u128,
    pub custody_accepted_amount: u128,
    pub custody_burned: u128,
    pub custody_final_balance: Option<u128>,
}

impl TxOverlay {
    pub fn new(contract: Address, snapshot: StateSnapshot) -> Self {
        Self::new_scoped(contract, snapshot, AccessScope::Unrestricted, 0)
    }

    pub fn new_scoped(
        contract: Address,
        snapshot: StateSnapshot,
        access_scope: AccessScope,
        payout_budget: u128,
    ) -> Self {
        let target_exclusive = matches!(access_scope, AccessScope::Unrestricted);
        Self {
            contract,
            snapshot,
            access_scope,
            payout_budget,
            emitted_value_total: 0,
            emit_seq: 0,
            writes: BTreeMap::new(),
            emitted_notes: Vec::new(),
            attached_value: 0,
            target_exclusive,
            fip115_active: false,
            custody_accepted: false,
            custody_accepted_amount: 0,
            custody_burned: 0,
            custody_state: None,
            custody_dirty: false,
            bucket_writes: BTreeMap::new(),
            cloned_accounts: BTreeMap::new(),
            extra_storage: BTreeMap::new(),
        }
    }

    /// Configures `FIP-115` attached shielded value and exclusive-wave flag for this invocation.
    pub fn with_fip115_context(mut self, attached_value: u128, target_exclusive: bool) -> Self {
        self.attached_value = attached_value;
        self.target_exclusive = target_exclusive;
        self
    }

    /// Marks whether Protocol V11+ (`FIP-115`) custody accounting is active on this call (`[VM-AUD-02]`).
    pub fn with_fip115_active(mut self, active: bool) -> Self {
        self.fip115_active = active;
        self
    }

    /// Captures a deterministic savepoint before entering a nested `FIP-1967` `delegate-call` or V12 `clone-contract`.
    pub fn checkpoint(&self) -> TxOverlayCheckpoint {
        TxOverlayCheckpoint {
            emitted_value_total: self.emitted_value_total,
            emit_seq: self.emit_seq,
            writes: self.writes.clone(),
            emitted_notes_len: self.emitted_notes.len(),
            custody_accepted: self.custody_accepted,
            custody_accepted_amount: self.custody_accepted_amount,
            custody_burned: self.custody_burned,
            custody_state: self.custody_state.clone(),
            custody_dirty: self.custody_dirty,
            bucket_writes: self.bucket_writes.clone(),
            cloned_accounts: self.cloned_accounts.clone(),
            extra_storage: self.extra_storage.clone(),
        }
    }

    /// Atomically restores all storage writes, `FIP-115` custody/bucket state, V12 cloned contracts,
    /// and emitted shielded notes to a prior savepoint if a nested frame reverts or traps.
    pub fn rollback(&mut self, cp: TxOverlayCheckpoint) {
        self.emitted_value_total = cp.emitted_value_total;
        self.emit_seq = cp.emit_seq;
        self.writes = cp.writes;
        self.emitted_notes.truncate(cp.emitted_notes_len);
        self.custody_accepted = cp.custody_accepted;
        self.custody_accepted_amount = cp.custody_accepted_amount;
        self.custody_burned = cp.custody_burned;
        self.custody_state = cp.custody_state;
        self.custody_dirty = cp.custody_dirty;
        self.bucket_writes = cp.bucket_writes;
        self.cloned_accounts = cp.cloned_accounts;
        self.extra_storage = cp.extra_storage;
    }

    /// Reads an account, checking in-tx V12 cloned contracts before falling back to the base snapshot.
    pub fn get_account_with_overlay(&self, addr: &Address) -> Result<Account> {
        if let Some(a) = self.cloned_accounts.get(addr) {
            return Ok(a.clone());
        }
        self.snapshot.get_account(addr)
    }

    /// Reads a storage entry for an arbitrary `(addr, key)` (used by host for V12 system keys),
    /// checking in-tx overlay writes before falling back to the base snapshot.
    pub fn get_extra_storage(&self, addr: &Address, key: &[u8]) -> Result<Option<Vec<u8>>> {
        if let Some(v) = self.extra_storage.get(&(*addr, key.to_vec())) {
            return Ok(v.clone());
        }
        self.snapshot.get_storage(addr, key)
    }

    /// Records a newly cloned contract account in the current transaction overlay.
    pub fn insert_cloned_account(&mut self, addr: Address, acct: Account) {
        self.cloned_accounts.insert(addr, acct);
    }

    /// Records a host-owned or child-contract storage write in the current transaction overlay.
    pub fn insert_extra_storage(&mut self, addr: Address, key: Vec<u8>, val: Option<Vec<u8>>) {
        self.extra_storage.insert((addr, key), val);
    }

    /// Merges a successful child cloned-contract `init` batch into this parent overlay atomically.
    pub fn merge_child_clone_batch(&mut self, child_batch: StateWriteBatch) {
        for (addr, acct) in child_batch.accounts {
            self.cloned_accounts.insert(addr, acct);
        }
        for (k, v) in child_batch.storage {
            self.extra_storage.insert(k, v);
        }
    }

    pub fn snapshot(&self) -> &StateSnapshot {
        &self.snapshot
    }

    /// Returns a read-only `StateSnapshot` overlaid with this transaction's pending cloned accounts,
    /// extra storage, and contract storage writes so child `clone-contract`/`init-cloned` frames
    /// can inspect contracts created earlier in the same transaction.
    pub fn snapshot_with_clones(&self) -> StateSnapshot {
        if self.cloned_accounts.is_empty()
            && self.extra_storage.is_empty()
            && self.writes.is_empty()
        {
            return self.snapshot.clone();
        }
        let mut ov = (*self.snapshot.overlay).clone();
        for (addr, acct) in &self.cloned_accounts {
            ov.accounts.insert(*addr, acct.clone());
        }
        for (k, v) in &self.extra_storage {
            ov.storage.insert(k.clone(), v.clone());
        }
        for (k, v) in &self.writes {
            ov.storage.insert((self.contract, k.clone()), v.clone());
        }
        StateSnapshot {
            base: self.snapshot.base.clone(),
            overlay: Arc::new(ov),
        }
    }

    pub fn next_emit_seq(&mut self) -> u32 {
        let s = self.emit_seq;
        self.emit_seq = self.emit_seq.saturating_add(1);
        s
    }

    pub fn peek_emit_seq(&self) -> u32 {
        self.emit_seq
    }

    pub fn advance_emit_seq(&mut self) {
        self.emit_seq = self.emit_seq.saturating_add(1);
    }

    pub fn access_scope(&self) -> &AccessScope {
        &self.access_scope
    }

    pub fn attached_value(&self) -> u128 {
        self.attached_value
    }

    pub fn custody_accepted(&self) -> bool {
        self.custody_accepted
    }

    pub fn custody_accepted_amount(&self) -> u128 {
        self.custody_accepted_amount
    }

    pub fn custody_burned(&self) -> u128 {
        self.custody_burned
    }

    pub fn payout_budget_remaining(&self) -> u128 {
        if let Ok(Some(cs)) = self.peek_existing_custody_state() {
            return cs.free_balance().unwrap_or(0);
        }
        self.payout_budget.saturating_sub(self.emitted_value_total)
    }

    pub fn can_emit_value(&self, value: u128) -> bool {
        if let Ok(Some(cs)) = self.peek_existing_custody_state() {
            return cs.free_balance().is_ok_and(|free| value <= free);
        }
        self.emitted_value_total
            .checked_add(value)
            .is_some_and(|total| total <= self.payout_budget)
    }

    pub fn contract(&self) -> Address {
        self.contract
    }

    pub fn emitted_value_total(&self) -> u128 {
        self.emitted_value_total
    }

    fn check_read_allowed(&self, key: &[u8]) -> Result<()> {
        if let AccessScope::Restricted { reads, writes, .. } = &self.access_scope {
            if !reads.contains(key) && !writes.contains(key) {
                bail!(
                    "undeclared storage read on key 0x{} outside transaction read_set/write_set",
                    hex::encode(key)
                );
            }
        }
        Ok(())
    }

    /// Check even a no-op SSTORE against the scheduler's declared footprint.
    pub fn check_write_allowed(&self, key: &[u8]) -> Result<()> {
        if let AccessScope::Restricted { writes, .. } = &self.access_scope {
            if !writes.contains(key) {
                bail!(
                    "undeclared storage write on key 0x{} outside transaction write_set",
                    hex::encode(key)
                );
            }
        }
        Ok(())
    }

    pub fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.check_read_allowed(key)?;
        if let Some(v) = self.writes.get(key) {
            return Ok(v.clone());
        }
        self.snapshot.get_storage(&self.contract, key)
    }

    /// A slot restored to its pre-call value no longer needs a persistent write.
    pub fn discard_write(&mut self, key: &[u8]) -> Result<()> {
        self.check_write_allowed(key)?;
        self.writes.remove(key);
        Ok(())
    }

    pub fn set(&mut self, key: Vec<u8>, value: Vec<u8>) -> Result<()> {
        self.check_write_allowed(&key)?;
        self.writes.insert(key, Some(value));
        Ok(())
    }

    pub fn delete(&mut self, key: Vec<u8>) -> Result<()> {
        self.check_write_allowed(&key)?;
        self.writes.insert(key, None);
        Ok(())
    }

    // -------------------------------------------------------------------------
    // FIP-115 Host-Enforced Shielded Custody & Exclusive Reservation Buckets
    // -------------------------------------------------------------------------

    fn ensure_custody_allowed(&self, mutating: bool) -> Result<()> {
        ensure!(
            !is_fip101_vesting_contract(&self.contract),
            "FIP-101 vesting contracts are strictly forbidden as FIP-115 custody targets"
        );
        if mutating {
            ensure!(
                self.target_exclusive,
                "FIP-115 custody mutation requires an exclusive execution wave (target_exclusive)"
            );
        }
        Ok(())
    }

    fn peek_existing_custody_state(&self) -> Result<Option<ContractCustodyState>> {
        if let Some(ref cs) = self.custody_state {
            return Ok(Some(cs.clone()));
        }
        self.snapshot.get_custody_state(&self.contract)
    }

    fn load_custody_state_mut(&mut self) -> Result<&mut ContractCustodyState> {
        if self.custody_state.is_none() {
            let cs = match self.snapshot.get_custody_state(&self.contract)? {
                Some(existing) => existing,
                None => {
                    let acct = self.snapshot.get_account(&self.contract)?;
                    // `[VM-AUD-02]` Defense-in-depth: subtract any already-emitted shielded value
                    // in this tx so lazy initialization can NEVER restore spent balance!
                    let net_bal = acct
                        .balance
                        .checked_sub(self.emitted_value_total)
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "FIP-115 custody conservation error: emitted {} exceeds initial balance {}",
                                self.emitted_value_total,
                                acct.balance
                            )
                        })?;
                    ContractCustodyState {
                        custody_balance: net_bal,
                        reserved_total: 0,
                        active_bucket_count: 0,
                    }
                }
            };
            cs.validate()?;
            self.custody_state = Some(cs);
        }
        Ok(self.custody_state.as_mut().expect("loaded above"))
    }

    pub fn custody_balances(&self) -> Result<(u128, u128, u128)> {
        self.ensure_custody_allowed(false)?;
        let cs = match self.peek_existing_custody_state()? {
            Some(c) => c,
            None => {
                let acct = self.snapshot.get_account(&self.contract)?;
                ContractCustodyState {
                    custody_balance: acct.balance,
                    reserved_total: 0,
                    active_bucket_count: 0,
                }
            }
        };
        let free = cs.free_balance()?;
        Ok((cs.custody_balance, cs.reserved_total, free))
    }

    /// `FIP-115` `accept-custody()`: credits `attached_value` into `custody_balance` at most once
    /// per top-level call tree (`FIP-115` §2.1).
    pub fn accept_custody(&mut self) -> Result<u128> {
        self.ensure_custody_allowed(true)?;
        ensure!(!self.custody_accepted, "custody already accepted in this call");
        let amt = self.attached_value;
        let cs = self.load_custody_state_mut()?;
        cs.custody_balance = cs
            .custody_balance
            .checked_add(amt)
            .ok_or_else(|| anyhow::anyhow!("custody_balance overflow"))?;
        self.custody_accepted = true;
        self.custody_accepted_amount = amt;
        self.custody_dirty = true;
        Ok(amt)
    }

    /// `FIP-115` `burn-custody(value)`: burns `value` from `free_balance` into `FIP-104` `total_contract_burned`.
    pub fn burn_custody(&mut self, value: u128) -> Result<()> {
        self.ensure_custody_allowed(true)?;
        ensure!(value > 0, "burn-custody value must be > 0");
        let cs = self.load_custody_state_mut()?;
        let free = cs.free_balance()?;
        ensure!(
            value <= free,
            "insufficient free_balance for burn-custody: requested {value}, free {free}"
        );
        cs.custody_balance = cs
            .custody_balance
            .checked_sub(value)
            .ok_or_else(|| anyhow::anyhow!("custody_balance underflow"))?;
        self.custody_burned = self
            .custody_burned
            .checked_add(value)
            .ok_or_else(|| anyhow::anyhow!("custody_burned overflow"))?;
        self.custody_dirty = true;
        Ok(())
    }

    /// `FIP-115` `emit-sealed-output`: debits `value` from `free_balance` and buffers a verified note.
    pub fn emit_from_free_custody(
        &mut self,
        value: u128,
        commitment: [u8; 32],
        encrypted_note: EncryptedNote,
    ) -> Result<()> {
        self.ensure_custody_allowed(true)?;
        ensure!(value > 0, "payout value must be > 0");
        let cs = self.load_custody_state_mut()?;
        let free = cs.free_balance()?;
        ensure!(
            value <= free,
            "insufficient free_balance for shielded payout: requested {value}, free {free}"
        );
        cs.custody_balance = cs
            .custody_balance
            .checked_sub(value)
            .ok_or_else(|| anyhow::anyhow!("custody_balance underflow"))?;
        self.emitted_value_total = self
            .emitted_value_total
            .checked_add(value)
            .ok_or_else(|| anyhow::anyhow!("emitted_value_total overflow"))?;
        self.emitted_notes.push((commitment, encrypted_note));
        self.custody_dirty = true;
        Ok(())
    }

    pub fn get_bucket(&self, bucket_id: &[u8; 32]) -> Result<Option<ReservedBucket>> {
        self.ensure_custody_allowed(false)?;
        if let Some(b) = self.bucket_writes.get(bucket_id) {
            return Ok(Some(b.clone()));
        }
        self.snapshot.get_custody_bucket(&self.contract, bucket_id)
    }

    pub fn reserve_bucket(
        &mut self,
        bucket_id: [u8; 32],
        owner_id: [u8; 32],
        beneficiary_id: [u8; 32],
        amount: u128,
        acceptance_expiry: u64,
        block_height: u64,
    ) -> Result<u64> {
        self.ensure_custody_allowed(true)?;
        ensure!(
            amount >= MIN_BUCKET_AMOUNT,
            "bucket amount {amount} below MIN_BUCKET_AMOUNT {MIN_BUCKET_AMOUNT}"
        );
        ensure!(
            acceptance_expiry > block_height,
            "acceptance_expiry ({acceptance_expiry}) must be strictly greater than current block_height ({block_height})"
        );
        ensure!(
            self.get_bucket(&bucket_id)?.is_none(),
            "bucket already exists; use recycle-bucket after close-bucket"
        );
        let cs = self.load_custody_state_mut()?;
        ensure!(
            cs.active_bucket_count < MAX_BUCKETS_PER_CONTRACT,
            "contract active_bucket_count reached MAX_BUCKETS_PER_CONTRACT ({MAX_BUCKETS_PER_CONTRACT})"
        );
        let free = cs.free_balance()?;
        ensure!(
            amount <= free,
            "insufficient free_balance for reserve-bucket: requested {amount}, free {free}"
        );
        cs.reserved_total = cs
            .reserved_total
            .checked_add(amount)
            .ok_or_else(|| anyhow::anyhow!("reserved_total overflow"))?;
        cs.active_bucket_count = cs
            .active_bucket_count
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("active_bucket_count overflow"))?;
        let bucket = ReservedBucket {
            bucket_id,
            epoch: 1,
            owner_id,
            beneficiary_id,
            balance: amount,
            encumbered_balance: 0,
            acceptance_expiry,
            final_reclaim_height: acceptance_expiry,
            state: BucketState::Active,
        };
        bucket.validate()?;
        self.bucket_writes.insert(bucket_id, bucket);
        self.custody_dirty = true;
        Ok(1)
    }

    pub fn resize_bucket(
        &mut self,
        bucket_id: [u8; 32],
        new_amount: u128,
        new_acceptance_expiry: Option<u64>,
        block_height: u64,
    ) -> Result<()> {
        self.ensure_custody_allowed(true)?;
        let mut bucket = self
            .get_bucket(&bucket_id)?
            .ok_or_else(|| anyhow::anyhow!("bucket not found"))?;
        ensure!(bucket.state != BucketState::Closed, "cannot resize Closed bucket");

        if let Some(next_exp) = new_acceptance_expiry {
            ensure!(
                next_exp >= bucket.acceptance_expiry,
                "new_acceptance_expiry ({next_exp}) cannot decrease below {}",
                bucket.acceptance_expiry
            );
            bucket.acceptance_expiry = next_exp;
            if bucket.final_reclaim_height < next_exp {
                bucket.final_reclaim_height = next_exp;
            }
            if next_exp > block_height && bucket.state == BucketState::Draining {
                bucket.state = BucketState::Active;
            }
        }

        let cs = self.load_custody_state_mut()?;
        if new_amount > bucket.balance {
            let delta = new_amount - bucket.balance;
            let free = cs.free_balance()?;
            ensure!(
                delta <= free,
                "insufficient free_balance for bucket expansion: requested {delta}, free {free}"
            );
            cs.reserved_total = cs
                .reserved_total
                .checked_add(delta)
                .ok_or_else(|| anyhow::anyhow!("reserved_total overflow"))?;
            bucket.balance = new_amount;
        } else if new_amount < bucket.balance {
            let delta = bucket.balance - new_amount;
            let unencumbered = bucket.unencumbered_balance()?;
            ensure!(
                delta <= unencumbered,
                "contraction {delta} exceeds unencumbered balance {unencumbered}"
            );
            cs.reserved_total = cs
                .reserved_total
                .checked_sub(delta)
                .ok_or_else(|| anyhow::anyhow!("reserved_total underflow"))?;
            bucket.balance = new_amount;
        }
        bucket.validate()?;
        self.bucket_writes.insert(bucket_id, bucket);
        self.custody_dirty = true;
        Ok(())
    }

    pub fn encumber_bucket(
        &mut self,
        bucket_id: [u8; 32],
        add_encumbered: u128,
        new_final_reclaim: u64,
        block_height: u64,
    ) -> Result<()> {
        self.ensure_custody_allowed(true)?;
        let mut bucket = self
            .get_bucket(&bucket_id)?
            .ok_or_else(|| anyhow::anyhow!("bucket not found"))?;
        ensure!(bucket.state != BucketState::Closed, "cannot encumber Closed bucket");
        // `[VM-AUD-08]` Enforce FIP-115 §2.3 & FRC-134 §4.2:
        // - An active encumbrance (`encumbered_balance > 0`) cannot be extended or added at/after its terminal `final_reclaim_height`.
        // - An unencumbered bucket may still register its initial encumbrance during the post-expiry grace window
        //   as long as `new_final_reclaim > block_height` and `new_final_reclaim <= acceptance_expiry + MAX_EXTENSION_WINDOW`.
        if bucket.encumbered_balance > 0 {
            ensure!(
                block_height < bucket.final_reclaim_height,
                "cannot encumber bucket at or after terminal final_reclaim_height ({block_height} >= {})",
                bucket.final_reclaim_height
            );
        }
        ensure!(
            add_encumbered > 0 || new_final_reclaim > bucket.final_reclaim_height,
            "encumber-bucket must add encumbrance or advance final_reclaim_height"
        );
        ensure!(
            new_final_reclaim >= bucket.final_reclaim_height,
            "new_final_reclaim ({new_final_reclaim}) must be >= current ({})",
            bucket.final_reclaim_height
        );
        ensure!(
            new_final_reclaim > block_height,
            "new_final_reclaim ({new_final_reclaim}) must exceed current block_height ({block_height})"
        );
        let max_reclaim = bucket
            .acceptance_expiry
            .saturating_add(MAX_EXTENSION_WINDOW);
        ensure!(
            new_final_reclaim <= max_reclaim,
            "new_final_reclaim ({new_final_reclaim}) exceeds MAX_EXTENSION_WINDOW ceiling ({max_reclaim})"
        );
        let next_enc = bucket
            .encumbered_balance
            .checked_add(add_encumbered)
            .ok_or_else(|| anyhow::anyhow!("encumbered_balance overflow"))?;
        ensure!(
            next_enc <= bucket.balance,
            "encumbered_balance ({next_enc}) cannot exceed bucket balance ({})",
            bucket.balance
        );
        bucket.encumbered_balance = next_enc;
        bucket.final_reclaim_height = new_final_reclaim;
        bucket.validate()?;
        self.bucket_writes.insert(bucket_id, bucket);
        self.custody_dirty = true;
        Ok(())
    }

    pub fn unencumber_bucket(
        &mut self,
        bucket_id: [u8; 32],
        sub_encumbered: u128,
    ) -> Result<()> {
        self.ensure_custody_allowed(true)?;
        let mut bucket = self
            .get_bucket(&bucket_id)?
            .ok_or_else(|| anyhow::anyhow!("bucket not found"))?;
        ensure!(
            bucket.state != BucketState::Closed,
            "cannot unencumber Closed bucket"
        );
        bucket.encumbered_balance = bucket
            .encumbered_balance
            .checked_sub(sub_encumbered)
            .ok_or_else(|| anyhow::anyhow!("sub_encumbered exceeds encumbered_balance"))?;
        bucket.validate()?;
        self.bucket_writes.insert(bucket_id, bucket);
        self.custody_dirty = true;
        Ok(())
    }

    /// `FIP-115` `expire-encumbrance`: clears unclaimed `encumbered_balance` strictly once
    /// `block_height >= final_reclaim_height` (resolving Invariant 4 vs Invariant 5 cleanly).
    pub fn expire_encumbrance(
        &mut self,
        bucket_id: [u8; 32],
        block_height: u64,
    ) -> Result<u128> {
        self.ensure_custody_allowed(true)?;
        let mut bucket = self
            .get_bucket(&bucket_id)?
            .ok_or_else(|| anyhow::anyhow!("bucket not found"))?;
        ensure!(
            bucket.state != BucketState::Closed,
            "cannot expire encumbrance on Closed bucket"
        );
        ensure!(
            block_height >= bucket.final_reclaim_height,
            "final_reclaim_height not reached: current {block_height} < {}",
            bucket.final_reclaim_height
        );
        let cleared = bucket.encumbered_balance;
        bucket.encumbered_balance = 0;
        bucket.state = BucketState::Draining;
        bucket.validate()?;
        self.bucket_writes.insert(bucket_id, bucket);
        self.custody_dirty = true;
        Ok(cleared)
    }

    /// Debits `value` from `bucket_id` (consuming `from_encumbered <= value` from `encumbered_balance`)
    /// and appends the verified shielded note `(commitment, encrypted_note)`.
    pub fn payout_from_bucket(
        &mut self,
        bucket_id: [u8; 32],
        value: u128,
        from_encumbered: u128,
        commitment: [u8; 32],
        encrypted_note: EncryptedNote,
    ) -> Result<()> {
        self.ensure_custody_allowed(true)?;
        ensure!(value > 0, "bucket payout value must be > 0");
        ensure!(
            from_encumbered <= value,
            "from_encumbered ({from_encumbered}) cannot exceed payout value ({value})"
        );
        let mut bucket = self
            .get_bucket(&bucket_id)?
            .ok_or_else(|| anyhow::anyhow!("bucket not found"))?;
        ensure!(bucket.state != BucketState::Closed, "cannot pay out from Closed bucket");
        ensure!(
            from_encumbered <= bucket.encumbered_balance,
            "from_encumbered ({from_encumbered}) exceeds bucket encumbered_balance ({})",
            bucket.encumbered_balance
        );
        let from_unencumbered = value - from_encumbered;
        let unencumbered = bucket.unencumbered_balance()?;
        ensure!(
            from_unencumbered <= unencumbered,
            "unencumbered debit ({from_unencumbered}) exceeds bucket unencumbered balance ({unencumbered})"
        );
        let cs = self.load_custody_state_mut()?;
        bucket.balance = bucket
            .balance
            .checked_sub(value)
            .ok_or_else(|| anyhow::anyhow!("bucket balance underflow"))?;
        bucket.encumbered_balance = bucket
            .encumbered_balance
            .checked_sub(from_encumbered)
            .ok_or_else(|| anyhow::anyhow!("bucket encumbered_balance underflow"))?;
        cs.reserved_total = cs
            .reserved_total
            .checked_sub(value)
            .ok_or_else(|| anyhow::anyhow!("reserved_total underflow"))?;
        cs.custody_balance = cs
            .custody_balance
            .checked_sub(value)
            .ok_or_else(|| anyhow::anyhow!("custody_balance underflow"))?;
        self.emitted_value_total = self
            .emitted_value_total
            .checked_add(value)
            .ok_or_else(|| anyhow::anyhow!("emitted_value_total overflow"))?;
        bucket.validate()?;
        self.emitted_notes.push((commitment, encrypted_note));
        self.bucket_writes.insert(bucket_id, bucket);
        self.custody_dirty = true;
        Ok(())
    }

    pub fn burn_from_bucket(
        &mut self,
        bucket_id: [u8; 32],
        value: u128,
        from_encumbered: u128,
    ) -> Result<()> {
        self.ensure_custody_allowed(true)?;
        ensure!(value > 0, "bucket burn value must be > 0");
        ensure!(
            from_encumbered <= value,
            "from_encumbered ({from_encumbered}) cannot exceed burn value ({value})"
        );
        let mut bucket = self
            .get_bucket(&bucket_id)?
            .ok_or_else(|| anyhow::anyhow!("bucket not found"))?;
        ensure!(bucket.state != BucketState::Closed, "cannot burn from Closed bucket");
        ensure!(
            from_encumbered <= bucket.encumbered_balance,
            "from_encumbered ({from_encumbered}) exceeds bucket encumbered_balance ({})",
            bucket.encumbered_balance
        );
        let from_unencumbered = value - from_encumbered;
        let unencumbered = bucket.unencumbered_balance()?;
        ensure!(
            from_unencumbered <= unencumbered,
            "unencumbered burn ({from_unencumbered}) exceeds bucket unencumbered balance ({unencumbered})"
        );
        let cs = self.load_custody_state_mut()?;
        bucket.balance = bucket
            .balance
            .checked_sub(value)
            .ok_or_else(|| anyhow::anyhow!("bucket balance underflow"))?;
        bucket.encumbered_balance = bucket
            .encumbered_balance
            .checked_sub(from_encumbered)
            .ok_or_else(|| anyhow::anyhow!("bucket encumbered_balance underflow"))?;
        cs.reserved_total = cs
            .reserved_total
            .checked_sub(value)
            .ok_or_else(|| anyhow::anyhow!("reserved_total underflow"))?;
        cs.custody_balance = cs
            .custody_balance
            .checked_sub(value)
            .ok_or_else(|| anyhow::anyhow!("custody_balance underflow"))?;
        self.custody_burned = self
            .custody_burned
            .checked_add(value)
            .ok_or_else(|| anyhow::anyhow!("custody_burned overflow"))?;
        bucket.validate()?;
        self.bucket_writes.insert(bucket_id, bucket);
        self.custody_dirty = true;
        Ok(())
    }

    pub fn release_bucket_to_free(
        &mut self,
        bucket_id: [u8; 32],
        value: u128,
    ) -> Result<()> {
        self.ensure_custody_allowed(true)?;
        ensure!(value > 0, "release value must be > 0");
        let mut bucket = self
            .get_bucket(&bucket_id)?
            .ok_or_else(|| anyhow::anyhow!("bucket not found"))?;
        ensure!(bucket.state != BucketState::Closed, "cannot release Closed bucket");
        let unencumbered = bucket.unencumbered_balance()?;
        ensure!(
            value <= unencumbered,
            "release amount ({value}) exceeds unencumbered balance ({unencumbered})"
        );
        let cs = self.load_custody_state_mut()?;
        bucket.balance = bucket
            .balance
            .checked_sub(value)
            .ok_or_else(|| anyhow::anyhow!("bucket balance underflow"))?;
        cs.reserved_total = cs
            .reserved_total
            .checked_sub(value)
            .ok_or_else(|| anyhow::anyhow!("reserved_total underflow"))?;
        bucket.validate()?;
        self.bucket_writes.insert(bucket_id, bucket);
        self.custody_dirty = true;
        Ok(())
    }

    /// Atomically executes `1..=MAX_REBALANCE_OPS` contractions/expansions; contractions execute
    /// before expansions so released liquidity funds expansions in the same batch, duplicate
    /// `bucket_id` entries are rejected, and any error rolls back the entire batch (`FIP-115` §2.4).
    pub fn rebalance_buckets_batch(
        &mut self,
        ops: &[RebalanceOp],
        block_height: u64,
    ) -> Result<()> {
        self.ensure_custody_allowed(true)?;
        ensure!(!ops.is_empty(), "rebalance-buckets-batch requires >= 1 op");
        ensure!(
            ops.len() <= MAX_REBALANCE_OPS,
            "rebalance-buckets-batch op count {} exceeds MAX_REBALANCE_OPS ({MAX_REBALANCE_OPS})",
            ops.len()
        );
        let mut seen = BTreeSet::new();
        for op in ops {
            ensure!(op.delta > 0, "rebalance op delta must be > 0");
            ensure!(
                seen.insert(op.bucket_id),
                "duplicate bucket_id in rebalance-buckets-batch"
            );
        }
        let cp = self.checkpoint();
        let res = (|| -> Result<()> {
            // Phase 1: contractions (bucket -> free_balance) so released funds cover expansions.
            for op in ops.iter().filter(|o| !o.is_expand) {
                let bucket = self
                    .get_bucket(&op.bucket_id)?
                    .ok_or_else(|| anyhow::anyhow!("rebalance bucket not found"))?;
                let new_amount = bucket
                    .balance
                    .checked_sub(op.delta)
                    .ok_or_else(|| anyhow::anyhow!("rebalance contraction underflow"))?;
                self.resize_bucket(
                    op.bucket_id,
                    new_amount,
                    op.new_acceptance_expiry,
                    block_height,
                )?;
            }
            // Phase 2: expansions (free_balance -> bucket).
            for op in ops.iter().filter(|o| o.is_expand) {
                let bucket = self
                    .get_bucket(&op.bucket_id)?
                    .ok_or_else(|| anyhow::anyhow!("rebalance bucket not found"))?;
                let new_amount = bucket
                    .balance
                    .checked_add(op.delta)
                    .ok_or_else(|| anyhow::anyhow!("rebalance expansion overflow"))?;
                self.resize_bucket(
                    op.bucket_id,
                    new_amount,
                    op.new_acceptance_expiry,
                    block_height,
                )?;
            }
            Ok(())
        })();
        if res.is_err() {
            self.rollback(cp);
        }
        res
    }

    pub fn close_bucket(&mut self, bucket_id: [u8; 32]) -> Result<()> {
        self.ensure_custody_allowed(true)?;
        let mut bucket = self
            .get_bucket(&bucket_id)?
            .ok_or_else(|| anyhow::anyhow!("bucket not found"))?;
        ensure!(bucket.state != BucketState::Closed, "bucket is already Closed");
        ensure!(
            bucket.balance == 0 && bucket.encumbered_balance == 0,
            "cannot close bucket with non-zero balance ({}) or encumbered_balance ({})",
            bucket.balance,
            bucket.encumbered_balance
        );
        let cs = self.load_custody_state_mut()?;
        cs.active_bucket_count = cs
            .active_bucket_count
            .checked_sub(1)
            .ok_or_else(|| anyhow::anyhow!("active_bucket_count underflow"))?;
        bucket.state = BucketState::Closed;
        bucket.validate()?;
        self.bucket_writes.insert(bucket_id, bucket);
        self.custody_dirty = true;
        Ok(())
    }

    pub fn recycle_bucket(
        &mut self,
        bucket_id: [u8; 32],
        owner_id: [u8; 32],
        beneficiary_id: [u8; 32],
        amount: u128,
        acceptance_expiry: u64,
        block_height: u64,
    ) -> Result<u64> {
        self.ensure_custody_allowed(true)?;
        ensure!(
            amount >= MIN_BUCKET_AMOUNT,
            "recycled bucket amount {amount} below MIN_BUCKET_AMOUNT {MIN_BUCKET_AMOUNT}"
        );
        ensure!(
            acceptance_expiry > block_height,
            "acceptance_expiry ({acceptance_expiry}) must be strictly greater than block_height ({block_height})"
        );
        let prev = self
            .get_bucket(&bucket_id)?
            .ok_or_else(|| anyhow::anyhow!("cannot recycle non-existent bucket"))?;
        ensure!(
            prev.state == BucketState::Closed && prev.balance == 0 && prev.encumbered_balance == 0,
            "bucket must be Closed with zero balance before recycle-bucket"
        );
        let next_epoch = prev
            .epoch
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("bucket epoch overflow at u64::MAX"))?;
        let cs = self.load_custody_state_mut()?;
        ensure!(
            cs.active_bucket_count < MAX_BUCKETS_PER_CONTRACT,
            "contract active_bucket_count reached MAX_BUCKETS_PER_CONTRACT ({MAX_BUCKETS_PER_CONTRACT})"
        );
        let free = cs.free_balance()?;
        ensure!(
            amount <= free,
            "insufficient free_balance for recycle-bucket: requested {amount}, free {free}"
        );
        cs.reserved_total = cs
            .reserved_total
            .checked_add(amount)
            .ok_or_else(|| anyhow::anyhow!("reserved_total overflow"))?;
        cs.active_bucket_count = cs
            .active_bucket_count
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("active_bucket_count overflow"))?;
        let recycled = ReservedBucket {
            bucket_id,
            epoch: next_epoch,
            owner_id,
            beneficiary_id,
            balance: amount,
            encumbered_balance: 0,
            acceptance_expiry,
            final_reclaim_height: acceptance_expiry,
            state: BucketState::Active,
        };
        recycled.validate()?;
        self.bucket_writes.insert(bucket_id, recycled);
        self.custody_dirty = true;
        Ok(next_epoch)
    }

    /// Number of contracts cloned within this transaction overlay (`[VM-AUD-07]`).
    pub fn cloned_account_count(&self) -> usize {
        self.cloned_accounts.len()
    }

    /// Emits a balance-checked shielded output note backed by `free_balance` (when `FIP-115` custody
    /// is active on non-vesting contracts) or legacy `payout_budget` (`[C-02]`, `[VM-AUD-02]`).
    pub fn emit_shielded_output(
        &mut self,
        value: u128,
        commitment: [u8; 32],
        encrypted_note: EncryptedNote,
    ) -> Result<()> {
        // Under Protocol V11+ (`FIP-115`), ALWAYS route non-vesting contracts through `free_balance`
        // custody accounting so legacy `emit-shielded-output` can NEVER bypass `accept-custody()`
        // or spend `reserved_total` (`[VM-AUD-02]`)!
        if (self.fip115_active && !crate::is_fip101_vesting_contract(&self.contract))
            || self.peek_existing_custody_state()?.is_some()
        {
            return self.emit_from_free_custody(value, commitment, encrypted_note);
        }
        let next_total = self
            .emitted_value_total
            .checked_add(value)
            .ok_or_else(|| anyhow::anyhow!("shielded payout value overflow"))?;
        if next_total > self.payout_budget {
            bail!(
                "insufficient contract balance for shielded payout: requested {next_total}, budget {}",
                self.payout_budget
            );
        }
        self.emitted_value_total = next_total;
        self.emitted_notes.push((commitment, encrypted_note));
        Ok(())
    }

    /// Converts all buffered writes, `FIP-115` custody/bucket updates, and emitted shielded notes
    /// into a `StateWriteBatch` on success.
    pub fn into_write_batch_with_custody(self) -> TxOverlayCommit {
        let mut batch = StateWriteBatch::default();
        for (k, v) in self.writes {
            batch.storage.insert((self.contract, k), v);
        }
        for (k, v) in self.extra_storage {
            batch.storage.insert(k, v);
        }
        for (addr, acct) in self.cloned_accounts {
            batch.accounts.insert(addr, acct);
        }
        batch.new_notes = self.emitted_notes;
        let custody_final_balance = if self.custody_dirty {
            if let Some(cs) = self.custody_state {
                let bal = cs.custody_balance;
                batch.custody_updates.insert(self.contract, cs);
                Some(bal)
            } else {
                None
            }
        } else {
            None
        };
        for (bid, bucket) in self.bucket_writes {
            batch.bucket_updates.insert((self.contract, bid), bucket);
        }
        TxOverlayCommit {
            batch,
            emitted_value_total: self.emitted_value_total,
            custody_accepted_amount: self.custody_accepted_amount,
            custody_burned: self.custody_burned,
            custody_final_balance,
        }
    }

    /// Converts all buffered writes & emitted shielded notes into a `StateWriteBatch` on success,
    /// returning `(batch, total_shielded_value_emitted)`.
    pub fn into_write_batch(self) -> (StateWriteBatch, u128) {
        let c = self.into_write_batch_with_custody();
        (c.batch, c.emitted_value_total)
    }
}
