use crate::custody::{
    custody_state_key, is_fip101_vesting_contract, BucketState, ContractCustodyState,
    CustodyNoteRecord, RebalanceOp, ReservedBucket, MAX_BUCKETS_PER_CONTRACT, MAX_EXTENSION_WINDOW,
    MAX_REBALANCE_OPS, MIN_BUCKET_AMOUNT,
};
use crate::provider::{
    FeeSponsorBudget, SponsorBudget, SponsorBudgetMeta, StateProvider, StateWriteBatch,
};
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
    pending_note_commitments: BTreeSet<[u8; 32]>,
}

impl BlockOverlay {
    pub fn new(base: Arc<dyn StateProvider>) -> Self {
        Self {
            base,
            pending: StateWriteBatch::default(),
            pending_nullifiers: BTreeSet::new(),
            pending_note_commitments: BTreeSet::new(),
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

    pub fn has_note_commitment(&self, commitment: &[u8; 32]) -> Result<bool> {
        if self.pending_note_commitments.contains(commitment) {
            return Ok(true);
        }
        self.base.has_note_commitment(commitment)
    }

    pub fn is_known_note_root(&self, root: &[u8; 32]) -> Result<bool> {
        self.base.is_known_note_root(root)
    }

    pub fn get_sponsor_budget(
        &self,
        sponsor_id: &[u8; 32],
    ) -> Result<Option<SponsorBudget>> {
        if let Some(b) = self.pending.sponsor_updates.get(sponsor_id) {
            return Ok(Some(b.clone()));
        }
        self.base.get_sponsor_budget(sponsor_id)
    }

    pub fn get_sponsor_budget_meta(
        &self,
        sponsor_id: &[u8; 32],
    ) -> Result<Option<SponsorBudgetMeta>> {
        if let Some(m) = self.pending.sponsor_meta_updates.get(sponsor_id) {
            return Ok(m.clone());
        }
        self.base.get_sponsor_budget_meta(sponsor_id)
    }

    pub fn get_fee_sponsor_budget(
        &self,
        sponsor_id: &[u8; 32],
    ) -> Result<Option<FeeSponsorBudget>> {
        let Some(budget) = self.get_sponsor_budget(sponsor_id)? else {
            return Ok(None);
        };
        let meta = self
            .get_sponsor_budget_meta(sponsor_id)?
            .unwrap_or_default();
        Ok(Some(FeeSponsorBudget::from_parts(budget, meta)))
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

    pub fn get_custody_note(
        &self,
        contract: &Address,
        note_cm: &[u8; 32],
    ) -> Result<Option<CustodyNoteRecord>> {
        if let Some(entry) = self.pending.custody_note_updates.get(&(*contract, *note_cm)) {
            return Ok(entry.clone());
        }
        self.base.get_custody_note(contract, note_cm)
    }

    pub fn has_spent_custody_note(&self, note_cm: &[u8; 32]) -> Result<bool> {
        if self.pending.spent_custody_notes.contains(note_cm) {
            return Ok(true);
        }
        self.base.has_spent_custody_note(note_cm)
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
                sponsor_meta: self.pending.sponsor_meta_updates.clone(),
                sponsor_epochs: self.pending.sponsor_epoch_updates.clone(),
                custody_states: self.pending.custody_updates.clone(),
                custody_buckets: self.pending.bucket_updates.clone(),
                custody_notes: self.pending.custody_note_updates.clone(),
                spent_custody_notes: self.pending.spent_custody_notes.iter().copied().collect(),
                note_commitments: self.pending_note_commitments.clone(),
            }),
        }
    }

    /// Applies an accepted transaction's write batch into this block overlay.
    pub fn apply_tx_batch(&mut self, batch: StateWriteBatch) {
        for nf in &batch.nullifiers {
            self.pending_nullifiers.insert(*nf);
        }
        for (cm, _) in &batch.new_notes {
            self.pending_note_commitments.insert(*cm);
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
    sponsors: BTreeMap<[u8; 32], SponsorBudget>,
    sponsor_meta: BTreeMap<[u8; 32], Option<SponsorBudgetMeta>>,
    sponsor_epochs: BTreeMap<[u8; 32], u64>,
    custody_states: BTreeMap<Address, ContractCustodyState>,
    custody_buckets: BTreeMap<(Address, [u8; 32]), ReservedBucket>,
    custody_notes: BTreeMap<(Address, [u8; 32]), Option<CustodyNoteRecord>>,
    spent_custody_notes: BTreeSet<[u8; 32]>,
    note_commitments: BTreeSet<[u8; 32]>,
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
    ) -> Result<Option<SponsorBudget>> {
        if let Some(b) = self.overlay.sponsors.get(sponsor_id) {
            return Ok(Some(b.clone()));
        }
        self.base.get_sponsor_budget(sponsor_id)
    }

    pub fn get_sponsor_budget_meta(
        &self,
        sponsor_id: &[u8; 32],
    ) -> Result<Option<SponsorBudgetMeta>> {
        if let Some(m) = self.overlay.sponsor_meta.get(sponsor_id) {
            return Ok(m.clone());
        }
        self.base.get_sponsor_budget_meta(sponsor_id)
    }

    pub fn get_fee_sponsor_budget(
        &self,
        sponsor_id: &[u8; 32],
    ) -> Result<Option<FeeSponsorBudget>> {
        let Some(budget) = self.get_sponsor_budget(sponsor_id)? else {
            return Ok(None);
        };
        let meta = self
            .get_sponsor_budget_meta(sponsor_id)?
            .unwrap_or_default();
        Ok(Some(FeeSponsorBudget::from_parts(budget, meta)))
    }

    pub fn has_note_commitment(&self, commitment: &[u8; 32]) -> Result<bool> {
        if self.overlay.note_commitments.contains(commitment) {
            return Ok(true);
        }
        self.base.has_note_commitment(commitment)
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

    pub fn get_custody_note(
        &self,
        contract: &Address,
        note_cm: &[u8; 32],
    ) -> Result<Option<CustodyNoteRecord>> {
        if let Some(entry) = self.overlay.custody_notes.get(&(*contract, *note_cm)) {
            return Ok(entry.clone());
        }
        self.base.get_custody_note(contract, note_cm)
    }

    pub fn has_spent_custody_note(&self, note_cm: &[u8; 32]) -> Result<bool> {
        if self.overlay.spent_custody_notes.contains(note_cm) {
            return Ok(true);
        }
        self.base.has_spent_custody_note(note_cm)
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
    /// Protocol V13 multi-contract restricted scope supporting `FIP-114` Level 3 `call-contract`
    /// and `static-call` with per-contract key sets (an empty `Vec::new()` key is a whole-contract wildcard).
    RestrictedMulti {
        reads_by_contract: BTreeMap<Address, BTreeSet<Vec<u8>>>,
        writes_by_contract: BTreeMap<Address, BTreeSet<Vec<u8>>>,
        delegate_targets: BTreeSet<Address>,
        static_call_targets: BTreeSet<Address>,
        call_targets: BTreeSet<Address>,
    },
}

impl AccessScope {
    pub fn allows_read(&self, root_contract: &Address, active: &Address, key: &[u8]) -> bool {
        match self {
            AccessScope::Unrestricted => true,
            AccessScope::Restricted { reads, writes, .. } => {
                active == root_contract && (reads.contains(key) || writes.contains(key))
            }
            AccessScope::RestrictedMulti {
                reads_by_contract,
                writes_by_contract,
                ..
            } => {
                let in_reads = reads_by_contract
                    .get(active)
                    .is_some_and(|s| s.contains(&Vec::new()) || s.contains(key));
                let in_writes = writes_by_contract
                    .get(active)
                    .is_some_and(|s| s.contains(&Vec::new()) || s.contains(key));
                in_reads || in_writes
            }
        }
    }

    pub fn allows_write(&self, root_contract: &Address, active: &Address, key: &[u8]) -> bool {
        match self {
            AccessScope::Unrestricted => true,
            AccessScope::Restricted { writes, .. } => {
                active == root_contract && writes.contains(key)
            }
            AccessScope::RestrictedMulti {
                writes_by_contract, ..
            } => writes_by_contract
                .get(active)
                .is_some_and(|s| s.contains(&Vec::new()) || s.contains(key)),
        }
    }

    pub fn allows_delegate(&self, impl_addr: &Address) -> bool {
        match self {
            AccessScope::Unrestricted => true,
            AccessScope::Restricted {
                delegate_targets, ..
            }
            | AccessScope::RestrictedMulti {
                delegate_targets, ..
            } => delegate_targets.contains(impl_addr),
        }
    }

    pub fn allows_static_call(&self, target: &Address) -> bool {
        match self {
            AccessScope::Unrestricted => true,
            AccessScope::Restricted {
                delegate_targets, ..
            } => delegate_targets.contains(target),
            AccessScope::RestrictedMulti {
                static_call_targets,
                call_targets,
                ..
            } => static_call_targets.contains(target) || call_targets.contains(target),
        }
    }

    pub fn allows_call(&self, target: &Address) -> bool {
        match self {
            AccessScope::Unrestricted => true,
            AccessScope::Restricted { .. } => false,
            AccessScope::RestrictedMulti { call_targets, .. } => call_targets.contains(target),
        }
    }

    pub fn is_contract_exclusive(&self, contract: &Address) -> bool {
        match self {
            AccessScope::Unrestricted => true,
            AccessScope::Restricted { writes, .. } => {
                writes.contains(custody_state_key(contract).as_slice())
            }
            AccessScope::RestrictedMulti {
                writes_by_contract, ..
            } => writes_by_contract.get(contract).is_some_and(|s| {
                s.contains(&Vec::new()) || s.contains(custody_state_key(contract).as_slice())
            }),
        }
    }
}

/// Frame-local custody/context state saved before entering a nested V13 `call-contract` / `static-call`
/// and restored upon returning to the caller frame.
#[derive(Clone)]
pub struct FrameCustodySavepoint {
    contract: Address,
    attached_value: u128,
    custody_accepted: bool,
    custody_accepted_amount: u128,
    attached_custody_val_cm: Option<[u8; 32]>,
    custody_note_consumed: bool,
    read_only: bool,
    is_top_level_frame: bool,
    target_exclusive: bool,
}

/// Per-transaction transactional multi-contract KV, `FIP-115` Mode A & Mode B custody/bucket, and
/// shielded-output overlay with atomic revert-on-trap semantics, strict `AccessScope` enforcement (`[C-03]`),
/// and contract payout value conservation (`[C-02]`).
pub struct TxOverlay {
    root_contract: Address,
    contract: Address,
    snapshot: StateSnapshot,
    access_scope: AccessScope,
    payout_budget: u128,
    emitted_value_total: u128,
    /// Legacy non-custody emissions from `root_contract` only (excludes child FIP-115 custody emissions — `MONETARY-009`).
    legacy_root_emitted_total: u128,
    /// `FIP-115` Mode A custody/bucket emissions across root and child contracts (disjoint from `legacy_root_emitted_total` — `MONETARY-009`).
    custody_emitted_total: u128,
    /// Total value forwarded directly from an immutable `FIP-101` vesting contract to a `FIP-116` DAO contract.
    vesting_forwarded_total: u128,
    emit_seq: u32,
    storage_writes: BTreeMap<(Address, Vec<u8>), Option<Vec<u8>>>,
    emitted_notes: Vec<([u8; 32], EncryptedNote)>,
    emitted_note_commitments: BTreeSet<[u8; 32]>,
    // FIP-103 / DAO-001 contract-to-L1 sponsor budget overlay
    sponsor_updates: BTreeMap<[u8; 32], SponsorBudget>,
    sponsor_meta_updates: BTreeMap<[u8; 32], Option<SponsorBudgetMeta>>,
    sponsor_custody_funded: u128,
    sponsor_custody_reclaimed: u128,
    // FIP-115 host-enforced Mode A custody & bucket overlay (`v0.7.0` V11 + V13 multi-contract)
    attached_value: u128,
    target_exclusive: bool,
    fip115_active: bool,
    is_top_level_frame: bool,
    read_only: bool,
    /// Sticky isolation flag inside V12 cloned-init frames preventing custody/payout drops on merge (`[CRIT-04]`).
    in_cloned_init: bool,
    custody_accepted: bool,
    custody_accepted_amount: u128,
    top_level_custody_accepted_amount: u128,
    /// Mode A explicit-amount custody burns (`burn-custody` / `burn-from-bucket`).
    custody_burned: u128,
    /// Mode B hidden-amount `CustodyNote` STARK burns (never debited from Mode A `total_contract_custody` — `[CRIT-01]`).
    mode_b_custody_burned: u128,
    custody_states: BTreeMap<Address, ContractCustodyState>,
    custody_dirty: BTreeSet<Address>,
    bucket_writes: BTreeMap<(Address, [u8; 32]), ReservedBucket>,
    // FIP-115 Mode B hidden-amount CustodyNote overlay (`v0.8.0`, Protocol V13)
    attached_custody_val_cm: Option<[u8; 32]>,
    custody_note_consumed: bool,
    custody_note_updates: BTreeMap<(Address, [u8; 32]), Option<CustodyNoteRecord>>,
    spent_custody_notes: BTreeSet<[u8; 32]>,
    // Protocol V12: contract-to-contract code cloning & copier-only init state
    cloned_accounts: BTreeMap<Address, Account>,
}

/// Rollback checkpoint for nested `FIP-1967` `delegate-call`, V12 `clone-contract`, and V13 `call-contract` frames.
#[derive(Clone)]
pub struct TxOverlayCheckpoint {
    emitted_value_total: u128,
    legacy_root_emitted_total: u128,
    custody_emitted_total: u128,
    vesting_forwarded_total: u128,
    emit_seq: u32,
    storage_writes: BTreeMap<(Address, Vec<u8>), Option<Vec<u8>>>,
    emitted_notes_len: usize,
    sponsor_updates: BTreeMap<[u8; 32], SponsorBudget>,
    sponsor_meta_updates: BTreeMap<[u8; 32], Option<SponsorBudgetMeta>>,
    sponsor_custody_funded: u128,
    sponsor_custody_reclaimed: u128,
    custody_accepted: bool,
    custody_accepted_amount: u128,
    top_level_custody_accepted_amount: u128,
    custody_burned: u128,
    mode_b_custody_burned: u128,
    custody_states: BTreeMap<Address, ContractCustodyState>,
    custody_dirty: BTreeSet<Address>,
    bucket_writes: BTreeMap<(Address, [u8; 32]), ReservedBucket>,
    custody_note_consumed: bool,
    custody_note_updates: BTreeMap<(Address, [u8; 32]), Option<CustodyNoteRecord>>,
    spent_custody_notes: BTreeSet<[u8; 32]>,
    cloned_accounts: BTreeMap<Address, Account>,
}

/// Summary returned by `TxOverlay::into_write_batch_with_custody`.
pub struct TxOverlayCommit {
    pub batch: StateWriteBatch,
    /// Sum of `legacy_root_emitted_total + custody_emitted_total` (retained for backward compatibility).
    pub emitted_value_total: u128,
    /// Disjoint legacy non-custody emissions from `root_contract` ONLY (`MONETARY-009`).
    /// For `FIP-101` vesting contracts, debit `V.balance` strictly by `vesting_forwarded_total + legacy_root_emitted_total`.
    pub legacy_root_emitted_total: u128,
    /// Disjoint `FIP-115` Mode A custody/bucket emissions across root and child contracts (`MONETARY-009`).
    /// Unconditionally included in `FIP-104` `custody_debit` even when the top-level caller is a vesting contract.
    pub custody_emitted_total: u128,
    /// Total principal forwarded atomically from an immutable `FIP-101` vesting contract into `FIP-115` custody (`FIP-116`).
    pub vesting_forwarded_total: u128,
    pub custody_accepted_amount: u128,
    /// Mode A explicit custody burn (debited from Mode A `total_contract_custody` and added to `total_contract_burned`).
    pub custody_burned: u128,
    /// Mode B hidden-amount `CustodyNote` burn (added to `total_contract_burned` ONLY — `[CRIT-01]`).
    pub mode_b_custody_burned: u128,
    /// Total Mode A contract custody debited into L1 `FORT103F` `SponsorBudget`s during this tx (`DAO-001`).
    pub sponsor_custody_funded: u128,
    /// Total unspent L1 `FORT103R` `SponsorBudget` balance reclaimed back into contract custody (`DAO-001`).
    pub sponsor_custody_reclaimed: u128,
    pub custody_final_balance: Option<u128>,
    /// All contracts whose Mode A `custody_balance` was modified in this transaction (`v0.8.0` V13 multi-contract).
    pub custody_final_balances: BTreeMap<Address, u128>,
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
            root_contract: contract,
            contract,
            snapshot,
            access_scope,
            payout_budget,
            emitted_value_total: 0,
            legacy_root_emitted_total: 0,
            custody_emitted_total: 0,
            vesting_forwarded_total: 0,
            emit_seq: 0,
            storage_writes: BTreeMap::new(),
            emitted_notes: Vec::new(),
            emitted_note_commitments: BTreeSet::new(),
            sponsor_updates: BTreeMap::new(),
            sponsor_meta_updates: BTreeMap::new(),
            sponsor_custody_funded: 0,
            sponsor_custody_reclaimed: 0,
            attached_value: 0,
            target_exclusive,
            fip115_active: false,
            is_top_level_frame: true,
            read_only: false,
            in_cloned_init: false,
            custody_accepted: false,
            custody_accepted_amount: 0,
            top_level_custody_accepted_amount: 0,
            custody_burned: 0,
            mode_b_custody_burned: 0,
            custody_states: BTreeMap::new(),
            custody_dirty: BTreeSet::new(),
            bucket_writes: BTreeMap::new(),
            attached_custody_val_cm: None,
            custody_note_consumed: false,
            custody_note_updates: BTreeMap::new(),
            spent_custody_notes: BTreeSet::new(),
            cloned_accounts: BTreeMap::new(),
        }
    }

    /// Configures `FIP-115` attached shielded value and exclusive-wave flag for this invocation.
    pub fn with_fip115_context(mut self, attached_value: u128, target_exclusive: bool) -> Self {
        self.attached_value = attached_value;
        self.target_exclusive = target_exclusive;
        self
    }

    /// Configures optional `FIP-115` Mode B hidden `attached_value_commitment` (when `disclosed_value == None`).
    pub fn with_mode_b_attached_val_cm(mut self, val_cm: Option<[u8; 32]>) -> Self {
        self.attached_custody_val_cm = val_cm;
        self
    }

    /// Marks whether Protocol V11+ (`FIP-115`) custody accounting is active on this call (`[VM-AUD-02]`).
    pub fn with_fip115_active(mut self, active: bool) -> Self {
        self.fip115_active = active;
        self
    }

    /// Marks this overlay as an isolated V12 cloned-init subtree (`[CRIT-04]`): blocks `call-contract`,
    /// `forward-custody-note`, and all custody/payout mutations across the entire subtree.
    pub fn with_cloned_init_isolation(mut self) -> Self {
        self.in_cloned_init = true;
        self
    }

    pub fn is_in_cloned_init(&self) -> bool {
        self.in_cloned_init
    }

    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    pub fn attached_custody_val_cm(&self) -> Option<[u8; 32]> {
        self.attached_custody_val_cm
    }

    pub fn custody_note_consumed(&self) -> bool {
        self.custody_note_consumed
    }

    /// Pushes a nested V13 `call-contract` / `static-call` frame, switching `active_contract`
    /// and frame-local custody acceptance state while sharing uncommitted multi-contract state.
    pub fn push_call_frame(
        &mut self,
        target: Address,
        forwarded_mode_a_value: u128,
        forwarded_mode_b_val_cm: Option<[u8; 32]>,
        read_only: bool,
    ) -> FrameCustodySavepoint {
        let save = FrameCustodySavepoint {
            contract: self.contract,
            attached_value: self.attached_value,
            custody_accepted: self.custody_accepted,
            custody_accepted_amount: self.custody_accepted_amount,
            attached_custody_val_cm: self.attached_custody_val_cm,
            custody_note_consumed: self.custody_note_consumed,
            read_only: self.read_only,
            is_top_level_frame: self.is_top_level_frame,
            target_exclusive: self.target_exclusive,
        };
        let child_exclusive = !self.in_cloned_init && self.access_scope.is_contract_exclusive(&target);
        self.contract = target;
        self.attached_value = forwarded_mode_a_value;
        self.custody_accepted = false;
        self.custody_accepted_amount = 0;
        self.attached_custody_val_cm = forwarded_mode_b_val_cm;
        self.custody_note_consumed = false;
        self.read_only = self.read_only || read_only;
        self.is_top_level_frame = false;
        self.target_exclusive = child_exclusive;
        save
    }

    /// Restores the caller's frame-local context after a nested V13 `call-contract` / `static-call` returns.
    pub fn pop_call_frame(&mut self, save: FrameCustodySavepoint) {
        self.contract = save.contract;
        self.attached_value = save.attached_value;
        self.custody_accepted = save.custody_accepted;
        self.custody_accepted_amount = save.custody_accepted_amount;
        self.attached_custody_val_cm = save.attached_custody_val_cm;
        self.custody_note_consumed = save.custody_note_consumed;
        self.read_only = save.read_only;
        self.is_top_level_frame = save.is_top_level_frame;
        self.target_exclusive = save.target_exclusive;
    }

    /// Debits `value` from the current contract's Mode A `free_balance` (or from an immutable
    /// `FIP-101` vesting contract's prefunded `payout_budget`) prior to forwarding it to a callee
    /// via V13 `call-contract` (rolled back atomically if the callee reverts or fails to call `accept-custody()`).
    pub fn debit_for_forward(&mut self, value: u128) -> Result<()> {
        ensure!(!self.read_only, "static-call: value forwarding forbidden in read-only context");
        ensure!(value > 0, "forwarded custody value must be > 0");
        if is_fip101_vesting_contract(&self.contract) {
            ensure!(
                !self.in_cloned_init && self.is_top_level_frame && self.target_exclusive,
                "FIP-101 vesting cross-contract release requires top-level exclusive execution"
            );
            let next_spent = self
                .legacy_root_emitted_total
                .checked_add(self.vesting_forwarded_total)
                .and_then(|s| s.checked_add(value))
                .ok_or_else(|| anyhow::anyhow!("vesting forward value overflow"))?;
            ensure!(
                next_spent <= self.payout_budget,
                "insufficient vesting balance for DAO forward: requested {next_spent}, budget {}",
                self.payout_budget
            );
            self.vesting_forwarded_total = self
                .vesting_forwarded_total
                .checked_add(value)
                .ok_or_else(|| anyhow::anyhow!("vesting_forwarded_total overflow"))?;
            return Ok(());
        }
        self.ensure_custody_allowed(true)?;
        let cs = self.load_custody_state_mut()?;
        let free = cs.free_balance()?;
        ensure!(
            value <= free,
            "insufficient free_balance for cross-contract forwarding: requested {value}, free {free}"
        );
        cs.custody_balance = cs
            .custody_balance
            .checked_sub(value)
            .ok_or_else(|| anyhow::anyhow!("custody_balance underflow"))?;
        self.custody_dirty.insert(self.contract);
        Ok(())
    }

    /// Captures a deterministic savepoint before entering a nested `delegate-call`, `clone-contract`, or `call-contract`.
    pub fn checkpoint(&self) -> TxOverlayCheckpoint {
        TxOverlayCheckpoint {
            emitted_value_total: self.emitted_value_total,
            legacy_root_emitted_total: self.legacy_root_emitted_total,
            custody_emitted_total: self.custody_emitted_total,
            vesting_forwarded_total: self.vesting_forwarded_total,
            emit_seq: self.emit_seq,
            storage_writes: self.storage_writes.clone(),
            emitted_notes_len: self.emitted_notes.len(),
            sponsor_updates: self.sponsor_updates.clone(),
            sponsor_meta_updates: self.sponsor_meta_updates.clone(),
            sponsor_custody_funded: self.sponsor_custody_funded,
            sponsor_custody_reclaimed: self.sponsor_custody_reclaimed,
            custody_accepted: self.custody_accepted,
            custody_accepted_amount: self.custody_accepted_amount,
            top_level_custody_accepted_amount: self.top_level_custody_accepted_amount,
            custody_burned: self.custody_burned,
            mode_b_custody_burned: self.mode_b_custody_burned,
            custody_states: self.custody_states.clone(),
            custody_dirty: self.custody_dirty.clone(),
            bucket_writes: self.bucket_writes.clone(),
            custody_note_consumed: self.custody_note_consumed,
            custody_note_updates: self.custody_note_updates.clone(),
            spent_custody_notes: self.spent_custody_notes.clone(),
            cloned_accounts: self.cloned_accounts.clone(),
        }
    }

    /// Atomically restores all multi-contract storage writes, `FIP-115` Mode A & Mode B custody/bucket state,
    /// `FIP-103` sponsor bridge updates, V12 cloned contracts, and emitted shielded notes to a prior savepoint
    /// if a nested frame reverts or traps.
    pub fn rollback(&mut self, cp: TxOverlayCheckpoint) {
        self.emitted_value_total = cp.emitted_value_total;
        self.legacy_root_emitted_total = cp.legacy_root_emitted_total;
        self.custody_emitted_total = cp.custody_emitted_total;
        self.vesting_forwarded_total = cp.vesting_forwarded_total;
        self.emit_seq = cp.emit_seq;
        self.storage_writes = cp.storage_writes;
        for (cm, _) in self.emitted_notes.drain(cp.emitted_notes_len..) {
            self.emitted_note_commitments.remove(&cm);
        }
        self.sponsor_updates = cp.sponsor_updates;
        self.sponsor_meta_updates = cp.sponsor_meta_updates;
        self.sponsor_custody_funded = cp.sponsor_custody_funded;
        self.sponsor_custody_reclaimed = cp.sponsor_custody_reclaimed;
        self.custody_accepted = cp.custody_accepted;
        self.custody_accepted_amount = cp.custody_accepted_amount;
        self.top_level_custody_accepted_amount = cp.top_level_custody_accepted_amount;
        self.custody_burned = cp.custody_burned;
        self.mode_b_custody_burned = cp.mode_b_custody_burned;
        self.custody_states = cp.custody_states;
        self.custody_dirty = cp.custody_dirty;
        self.bucket_writes = cp.bucket_writes;
        self.custody_note_consumed = cp.custody_note_consumed;
        self.custody_note_updates = cp.custody_note_updates;
        self.spent_custody_notes = cp.spent_custody_notes;
        self.cloned_accounts = cp.cloned_accounts;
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
        if let Some(v) = self.storage_writes.get(&(*addr, key.to_vec())) {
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
        self.storage_writes.insert((addr, key), val);
    }

    /// Merges a successful child cloned-contract `init` batch into this parent overlay atomically.
    pub fn merge_child_clone_batch(&mut self, child_batch: StateWriteBatch) {
        for (addr, acct) in child_batch.accounts {
            self.cloned_accounts.insert(addr, acct);
        }
        for (k, v) in child_batch.storage {
            self.storage_writes.insert(k, v);
        }
    }

    pub fn snapshot(&self) -> &StateSnapshot {
        &self.snapshot
    }

    /// Returns a read-only `StateSnapshot` overlaid with this transaction's pending cloned accounts
    /// and multi-contract storage/custody writes so child `clone-contract`/`init-cloned` frames
    /// can inspect contracts created earlier in the same transaction.
    pub fn snapshot_with_clones(&self) -> StateSnapshot {
        if self.cloned_accounts.is_empty()
            && self.storage_writes.is_empty()
            && self.custody_states.is_empty()
            && self.bucket_writes.is_empty()
            && self.custody_note_updates.is_empty()
            && self.spent_custody_notes.is_empty()
            && self.sponsor_updates.is_empty()
            && self.sponsor_meta_updates.is_empty()
            && self.emitted_note_commitments.is_empty()
        {
            return self.snapshot.clone();
        }
        let mut ov = (*self.snapshot.overlay).clone();
        for (addr, acct) in &self.cloned_accounts {
            ov.accounts.insert(*addr, acct.clone());
        }
        for (k, v) in &self.storage_writes {
            ov.storage.insert(k.clone(), v.clone());
        }
        for (addr, cs) in &self.custody_states {
            ov.custody_states.insert(*addr, cs.clone());
        }
        for (k, b) in &self.bucket_writes {
            ov.custody_buckets.insert(*k, b.clone());
        }
        for (k, v) in &self.custody_note_updates {
            ov.custody_notes.insert(*k, v.clone());
        }
        for cm in &self.spent_custody_notes {
            ov.spent_custody_notes.insert(*cm);
        }
        for (id, b) in &self.sponsor_updates {
            ov.sponsors.insert(*id, b.clone());
        }
        for (id, m) in &self.sponsor_meta_updates {
            ov.sponsor_meta.insert(*id, m.clone());
        }
        for cm in &self.emitted_note_commitments {
            ov.note_commitments.insert(*cm);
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

    pub fn mode_b_custody_burned(&self) -> u128 {
        self.mode_b_custody_burned
    }

    pub fn payout_budget_remaining(&self) -> u128 {
        if self.in_cloned_init {
            return 0;
        }
        if let Ok(Some(cs)) = self.peek_existing_custody_state() {
            return cs.free_balance().unwrap_or(0);
        }
        if self.fip115_active && !is_fip101_vesting_contract(&self.contract) {
            return self
                .get_account_with_overlay(&self.contract)
                .map(|a| a.balance)
                .unwrap_or(0);
        }
        if !self.is_top_level_frame {
            return 0;
        }
        self.payout_budget.saturating_sub(
            self.legacy_root_emitted_total
                .saturating_add(self.vesting_forwarded_total),
        )
    }

    pub fn can_emit_value(&self, value: u128) -> bool {
        if self.in_cloned_init {
            return false;
        }
        if let Ok(Some(cs)) = self.peek_existing_custody_state() {
            return cs.free_balance().is_ok_and(|free| value <= free);
        }
        if self.fip115_active && !is_fip101_vesting_contract(&self.contract) {
            return self
                .get_account_with_overlay(&self.contract)
                .is_ok_and(|a| value <= a.balance);
        }
        if !self.is_top_level_frame {
            return false;
        }
        self.legacy_root_emitted_total
            .checked_add(self.vesting_forwarded_total)
            .and_then(|s| s.checked_add(value))
            .is_some_and(|total| total <= self.payout_budget)
    }

    pub fn contract(&self) -> Address {
        self.contract
    }

    pub fn emitted_value_total(&self) -> u128 {
        self.emitted_value_total
    }

    pub fn legacy_root_emitted_total(&self) -> u128 {
        self.legacy_root_emitted_total
    }

    pub fn custody_emitted_total(&self) -> u128 {
        self.custody_emitted_total
    }

    pub fn sponsor_custody_funded(&self) -> u128 {
        self.sponsor_custody_funded
    }

    pub fn sponsor_custody_reclaimed(&self) -> u128 {
        self.sponsor_custody_reclaimed
    }

    fn ensure_note_commitment_unique(&self, commitment: &[u8; 32]) -> Result<()> {
        ensure!(
            !self.emitted_note_commitments.contains(commitment)
                && !self.snapshot.has_note_commitment(commitment)?,
            "MONETARY-005: duplicate shielded note commitment 0x{} rejected",
            hex::encode(commitment)
        );
        Ok(())
    }

    pub fn get_sponsor_budget(&self, sponsor_id: &[u8; 32]) -> Result<Option<SponsorBudget>> {
        if let Some(b) = self.sponsor_updates.get(sponsor_id) {
            return Ok(Some(b.clone()));
        }
        self.snapshot.get_sponsor_budget(sponsor_id)
    }

    pub fn get_sponsor_budget_meta(
        &self,
        sponsor_id: &[u8; 32],
    ) -> Result<Option<SponsorBudgetMeta>> {
        if let Some(m) = self.sponsor_meta_updates.get(sponsor_id) {
            return Ok(m.clone());
        }
        self.snapshot.get_sponsor_budget_meta(sponsor_id)
    }

    pub fn get_fee_sponsor_budget(
        &self,
        sponsor_id: &[u8; 32],
    ) -> Result<Option<FeeSponsorBudget>> {
        let Some(budget) = self.get_sponsor_budget(sponsor_id)? else {
            return Ok(None);
        };
        let meta = self
            .get_sponsor_budget_meta(sponsor_id)?
            .unwrap_or_default();
        Ok(Some(FeeSponsorBudget::from_parts(budget, meta)))
    }

    /// Atomically bridges `amount` from the active contract's `FIP-115` `free_balance` into a
    /// target-contract-scoped, expiry-enforced, funder-owned L1 `FORT103F` `FeeSponsorBudget` (`DAO-001`).
    /// Delegates to `fund_sponsor_budget_from_custody_with_pop(..., false)` so `pop_verified` is
    /// NEVER fabricated without an actual verified ML-DSA-65 Proof-of-Possession (`MONETARY-008`).
    #[allow(clippy::too_many_arguments)]
    pub fn fund_sponsor_budget_from_custody(
        &mut self,
        sponsor_id: [u8; 32],
        amount: u128,
        max_fee_per_tx: u128,
        max_spend_per_epoch: u128,
        target_contract: Option<Address>,
        expires_at_ms: u64,
        block_ms: u64,
    ) -> Result<FeeSponsorBudget> {
        self.fund_sponsor_budget_from_custody_with_pop(
            sponsor_id,
            amount,
            max_fee_per_tx,
            max_spend_per_epoch,
            target_contract,
            expires_at_ms,
            block_ms,
            false,
        )
    }

    /// Atomically bridges `amount` from the active contract's `FIP-115` `free_balance` into a
    /// target-contract-scoped, expiry-enforced, funder-owned L1 `FORT103F` `FeeSponsorBudget`
    /// (`DAO-001`, `MONETARY-008`), recording the truthful `pop_verified` attestation result
    /// (`prev_meta.pop_verified || pop_verified` on top-up, `pop_verified` on creation).
    /// Preserves 1-for-1 supply conservation: `custody_balance -= amount`, `unspent_sponsor_budgets += amount`.
    #[allow(clippy::too_many_arguments)]
    pub fn fund_sponsor_budget_from_custody_with_pop(
        &mut self,
        sponsor_id: [u8; 32],
        amount: u128,
        max_fee_per_tx: u128,
        max_spend_per_epoch: u128,
        target_contract: Option<Address>,
        expires_at_ms: u64,
        block_ms: u64,
        pop_verified: bool,
    ) -> Result<FeeSponsorBudget> {
        self.ensure_custody_allowed(true)?;
        ensure!(sponsor_id != [0u8; 32], "sponsor_id cannot be all-zero");
        ensure!(amount > 0, "sponsor funding amount must be > 0");
        ensure!(max_fee_per_tx > 0, "max_fee_per_tx must be > 0");
        ensure!(
            max_spend_per_epoch >= max_fee_per_tx,
            "max_spend_per_epoch must be >= max_fee_per_tx"
        );
        if expires_at_ms > 0 {
            ensure!(
                expires_at_ms > block_ms,
                "sponsor expires_at_ms ({expires_at_ms}) must be > current block_ms ({block_ms})"
            );
        }

        let caller_contract = self.contract;
        let existing_budget = self.get_sponsor_budget(&sponsor_id)?;
        let existing_meta = self.get_sponsor_budget_meta(&sponsor_id)?;
        let (next_budget, next_meta) = match existing_budget {
            Some(prev) => {
                let prev_meta = existing_meta.unwrap_or_default();
                ensure!(
                    prev_meta.funder_contract == Some(caller_contract),
                    "DAO-001: sponsor_id already owned by a different funder"
                );
                if prev_meta.target_contract.is_some() && target_contract.is_some() {
                    ensure!(
                        prev_meta.target_contract == target_contract,
                        "DAO-001: cannot change target_contract of existing sponsor budget"
                    );
                }
                let next_rem = prev
                    .remaining_budget
                    .checked_add(amount)
                    .ok_or_else(|| anyhow::anyhow!("sponsor remaining_budget overflow"))?;
                (
                    SponsorBudget {
                        sponsor_id,
                        remaining_budget: next_rem,
                        max_fee_per_tx,
                        max_spend_per_epoch,
                        epoch_spent: prev.epoch_spent,
                    },
                    SponsorBudgetMeta {
                        funder_contract: Some(caller_contract),
                        admin_tag: prev_meta.admin_tag,
                        target_contract: target_contract.or(prev_meta.target_contract),
                        expires_at_ms: if expires_at_ms > 0 {
                            expires_at_ms
                        } else {
                            prev_meta.expires_at_ms
                        },
                        pop_verified: prev_meta.pop_verified || pop_verified,
                    },
                )
            }
            None => (
                SponsorBudget {
                    sponsor_id,
                    remaining_budget: amount,
                    max_fee_per_tx,
                    max_spend_per_epoch,
                    epoch_spent: 0,
                },
                SponsorBudgetMeta {
                    funder_contract: Some(caller_contract),
                    admin_tag: None,
                    target_contract,
                    expires_at_ms,
                    pop_verified,
                },
            ),
        };

        let cs = self.load_custody_state_mut()?;
        let free = cs.free_balance()?;
        ensure!(
            amount <= free,
            "insufficient free_balance for FORT103F custody bridge: requested {amount}, free {free}"
        );
        cs.custody_balance = cs
            .custody_balance
            .checked_sub(amount)
            .ok_or_else(|| anyhow::anyhow!("custody_balance underflow"))?;
        self.custody_dirty.insert(caller_contract);
        self.sponsor_updates.insert(sponsor_id, next_budget.clone());
        self.sponsor_meta_updates
            .insert(sponsor_id, Some(next_meta.clone()));
        self.sponsor_custody_funded = self
            .sponsor_custody_funded
            .checked_add(amount)
            .ok_or_else(|| anyhow::anyhow!("sponsor_custody_funded overflow"))?;
        Ok(FeeSponsorBudget::from_parts(next_budget, next_meta))
    }

    /// Atomically reclaims unspent L1 `FORT103R` sponsor balance back into `self.contract`'s
    /// `FIP-115` `custody_balance` (`DAO-001`). Enforces `funder_contract == Some(self.contract)`,
    /// matching `target_contract`, and `force_revoke || (expires_at_ms > 0 && block_ms >= expires_at_ms)`.
    pub fn reclaim_sponsor_budget_to_custody(
        &mut self,
        sponsor_id: [u8; 32],
        target_contract: Address,
        block_ms: u64,
        force_revoke: bool,
    ) -> Result<u128> {
        self.ensure_custody_allowed(true)?;
        let caller_contract = self.contract;
        let mut budget = self
            .get_sponsor_budget(&sponsor_id)?
            .ok_or_else(|| anyhow::anyhow!("DAO-001: sponsor budget not found for reclaim"))?;
        let meta = self
            .get_sponsor_budget_meta(&sponsor_id)?
            .ok_or_else(|| anyhow::anyhow!("DAO-001: sponsor budget has no funder metadata"))?;
        ensure!(
            meta.funder_contract == Some(caller_contract),
            "DAO-001: only funder_contract may reclaim sponsor budget via FORT103R"
        );
        if let Some(scoped_target) = meta.target_contract {
            ensure!(
                scoped_target == target_contract,
                "DAO-001: FORT103R target_contract mismatch"
            );
        }
        ensure!(
            force_revoke || (meta.expires_at_ms > 0 && block_ms >= meta.expires_at_ms),
            "DAO-001: sponsor budget has not yet expired ({block_ms} < {})",
            meta.expires_at_ms
        );
        let reclaimed = budget.remaining_budget;
        budget.remaining_budget = 0;
        if reclaimed > 0 {
            let cs = self.load_custody_state_mut()?;
            cs.custody_balance = cs
                .custody_balance
                .checked_add(reclaimed)
                .ok_or_else(|| anyhow::anyhow!("custody_balance overflow on FORT103R reclaim"))?;
            self.custody_dirty.insert(caller_contract);
            self.sponsor_custody_reclaimed = self
                .sponsor_custody_reclaimed
                .checked_add(reclaimed)
                .ok_or_else(|| anyhow::anyhow!("sponsor_custody_reclaimed overflow"))?;
        }
        self.sponsor_updates.insert(sponsor_id, budget);
        Ok(reclaimed)
    }

    fn check_read_allowed(&self, key: &[u8]) -> Result<()> {
        if !self.access_scope.allows_read(&self.root_contract, &self.contract, key) {
            bail!(
                "undeclared storage read on key 0x{} outside transaction read_set/write_set",
                hex::encode(key)
            );
        }
        Ok(())
    }

    /// Check even a no-op SSTORE against the scheduler's declared footprint.
    pub fn check_write_allowed(&self, key: &[u8]) -> Result<()> {
        ensure!(
            !self.read_only,
            "static-call: storage write forbidden in read-only context"
        );
        if !self.access_scope.allows_write(&self.root_contract, &self.contract, key) {
            bail!(
                "undeclared storage write on key 0x{} outside transaction write_set",
                hex::encode(key)
            );
        }
        Ok(())
    }

    pub fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.check_read_allowed(key)?;
        if let Some(v) = self.storage_writes.get(&(self.contract, key.to_vec())) {
            return Ok(v.clone());
        }
        self.snapshot.get_storage(&self.contract, key)
    }

    /// A slot restored to its pre-call value no longer needs a persistent write.
    pub fn discard_write(&mut self, key: &[u8]) -> Result<()> {
        self.check_write_allowed(key)?;
        self.storage_writes.remove(&(self.contract, key.to_vec()));
        Ok(())
    }

    pub fn set(&mut self, key: Vec<u8>, value: Vec<u8>) -> Result<()> {
        self.check_write_allowed(&key)?;
        self.storage_writes.insert((self.contract, key), Some(value));
        Ok(())
    }

    pub fn delete(&mut self, key: Vec<u8>) -> Result<()> {
        self.check_write_allowed(&key)?;
        self.storage_writes.insert((self.contract, key), None);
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
                !self.in_cloned_init,
                "FIP-115 custody mutation forbidden inside isolated cloned-init frame"
            );
            ensure!(
                !self.read_only,
                "static-call: FIP-115 custody mutation forbidden in read-only context"
            );
            ensure!(
                self.target_exclusive,
                "FIP-115 custody mutation requires an exclusive execution wave (target_exclusive)"
            );
        }
        Ok(())
    }

    fn peek_existing_custody_state(&self) -> Result<Option<ContractCustodyState>> {
        if let Some(cs) = self.custody_states.get(&self.contract) {
            return Ok(Some(cs.clone()));
        }
        self.snapshot.get_custody_state(&self.contract)
    }

    fn load_custody_state_mut(&mut self) -> Result<&mut ContractCustodyState> {
        let addr = self.contract;
        if !self.custody_states.contains_key(&addr) {
            let cs = match self.snapshot.get_custody_state(&addr)? {
                Some(existing) => existing,
                None => {
                    let acct = self.get_account_with_overlay(&addr)?;
                    // `[VM-AUD-02]` Defense-in-depth: subtract any already-emitted shielded value
                    // when lazily initializing the root contract so spent balance is never restored!
                    let prior_emitted = if addr == self.root_contract {
                        self.legacy_root_emitted_total
                    } else {
                        0
                    };
                    let net_bal = acct
                        .balance
                        .checked_sub(prior_emitted)
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "FIP-115 custody conservation error: emitted {} exceeds initial balance {}",
                                prior_emitted,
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
            self.custody_states.insert(addr, cs);
        }
        Ok(self.custody_states.get_mut(&addr).expect("loaded above"))
    }

    pub fn custody_balances(&self) -> Result<(u128, u128, u128)> {
        self.ensure_custody_allowed(false)?;
        let cs = match self.peek_existing_custody_state()? {
            Some(c) => c,
            None => {
                let acct = self.get_account_with_overlay(&self.contract)?;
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
    /// per call frame (`FIP-115` §2.1, and mutually exclusive with Mode B `accept-custody-note`).
    pub fn accept_custody(&mut self) -> Result<u128> {
        self.ensure_custody_allowed(true)?;
        ensure!(!self.custody_accepted, "custody already accepted in this call");
        ensure!(
            !self.custody_note_consumed,
            "attached value already consumed as FIP-115 Mode B CustodyNote"
        );
        let amt = self.attached_value;
        let cs = self.load_custody_state_mut()?;
        cs.custody_balance = cs
            .custody_balance
            .checked_add(amt)
            .ok_or_else(|| anyhow::anyhow!("custody_balance overflow"))?;
        self.custody_accepted = true;
        self.custody_accepted_amount = amt;
        if self.is_top_level_frame {
            self.top_level_custody_accepted_amount = amt;
        }
        self.custody_dirty.insert(self.contract);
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
        self.custody_dirty.insert(self.contract);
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
        self.ensure_note_commitment_unique(&commitment)?;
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
        self.custody_emitted_total = self
            .custody_emitted_total
            .checked_add(value)
            .ok_or_else(|| anyhow::anyhow!("custody_emitted_total overflow"))?;
        self.emitted_note_commitments.insert(commitment);
        self.emitted_notes.push((commitment, encrypted_note));
        self.custody_dirty.insert(self.contract);
        Ok(())
    }

    pub fn get_bucket(&self, bucket_id: &[u8; 32]) -> Result<Option<ReservedBucket>> {
        self.ensure_custody_allowed(false)?;
        if let Some(b) = self.bucket_writes.get(&(self.contract, *bucket_id)) {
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
        self.bucket_writes.insert((self.contract, bucket_id), bucket);
        self.custody_dirty.insert(self.contract);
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
        self.bucket_writes.insert((self.contract, bucket_id), bucket);
        self.custody_dirty.insert(self.contract);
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
        self.bucket_writes.insert((self.contract, bucket_id), bucket);
        self.custody_dirty.insert(self.contract);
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
        self.bucket_writes.insert((self.contract, bucket_id), bucket);
        self.custody_dirty.insert(self.contract);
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
        self.bucket_writes.insert((self.contract, bucket_id), bucket);
        self.custody_dirty.insert(self.contract);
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
        self.ensure_note_commitment_unique(&commitment)?;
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
        self.custody_emitted_total = self
            .custody_emitted_total
            .checked_add(value)
            .ok_or_else(|| anyhow::anyhow!("custody_emitted_total overflow"))?;
        bucket.validate()?;
        self.emitted_note_commitments.insert(commitment);
        self.emitted_notes.push((commitment, encrypted_note));
        self.bucket_writes.insert((self.contract, bucket_id), bucket);
        self.custody_dirty.insert(self.contract);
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
        self.bucket_writes.insert((self.contract, bucket_id), bucket);
        self.custody_dirty.insert(self.contract);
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
        self.bucket_writes.insert((self.contract, bucket_id), bucket);
        self.custody_dirty.insert(self.contract);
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
        self.bucket_writes.insert((self.contract, bucket_id), bucket);
        self.custody_dirty.insert(self.contract);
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
        self.bucket_writes.insert((self.contract, bucket_id), recycled);
        self.custody_dirty.insert(self.contract);
        Ok(next_epoch)
    }

    // -------------------------------------------------------------------------
    // FIP-115 Mode B Hidden-Amount CustodyNote Operations (`v0.8.0`, Protocol V13)
    // -------------------------------------------------------------------------

    pub fn get_custody_note(&self, note_cm: &[u8; 32]) -> Result<Option<CustodyNoteRecord>> {
        self.ensure_custody_allowed(false)?;
        if let Some(entry) = self.custody_note_updates.get(&(self.contract, *note_cm)) {
            return Ok(entry.clone());
        }
        self.snapshot.get_custody_note(&self.contract, note_cm)
    }

    pub fn has_spent_custody_note(&self, note_cm: &[u8; 32]) -> Result<bool> {
        if self.spent_custody_notes.contains(note_cm) {
            return Ok(true);
        }
        self.snapshot.has_spent_custody_note(note_cm)
    }

    /// Materializes the current frame's hidden `attached_custody_val_cm` into a live `CustodyNoteRecord`.
    pub fn accept_custody_note(
        &mut self,
        note_cm: [u8; 32],
        block_height: u64,
    ) -> Result<CustodyNoteRecord> {
        self.ensure_custody_allowed(true)?;
        ensure!(
            !self.custody_accepted,
            "attached value already accepted via Mode A accept-custody()"
        );
        ensure!(
            !self.custody_note_consumed,
            "attached value commitment already consumed in this call"
        );
        let val_cm = self
            .attached_custody_val_cm
            .ok_or_else(|| anyhow::anyhow!("no hidden Mode B attached_value_commitment on this frame"))?;
        ensure!(
            !self.has_spent_custody_note(&note_cm)?,
            "Mode B CustodyNote commitment already spent"
        );
        ensure!(
            self.get_custody_note(&note_cm)?.is_none(),
            "Mode B CustodyNote commitment already exists"
        );
        let rec = CustodyNoteRecord {
            note_cm,
            contract: self.contract,
            val_cm,
            created_height: block_height,
        };
        self.custody_note_consumed = true;
        self.custody_note_updates
            .insert((self.contract, note_cm), Some(rec.clone()));
        Ok(rec)
    }

    /// Consumes a live Mode B `CustodyNote` owned by `self.contract` (e.g., before `forward-custody-note`).
    pub fn consume_custody_note(&mut self, note_cm: &[u8; 32]) -> Result<CustodyNoteRecord> {
        self.ensure_custody_allowed(true)?;
        let rec = self
            .get_custody_note(note_cm)?
            .ok_or_else(|| anyhow::anyhow!("Mode B CustodyNote not found for active contract"))?;
        ensure!(
            !self.has_spent_custody_note(note_cm)?,
            "Mode B CustodyNote already spent"
        );
        self.custody_note_updates
            .insert((self.contract, *note_cm), None);
        self.spent_custody_notes.insert(*note_cm);
        Ok(rec)
    }

    /// Atomically applies a STARK-verified Mode B `CustodyTransformAir` state transition:
    /// spends `in_note_cms` (+ optional unaccepted frame `attached_custody_val_cm`), creates
    /// `out_records`, appends hidden-value `out_user_notes` into `note_tree`, and adds `burn_amount`
    /// to `FIP-104` `custody_burned`.
    pub fn apply_custody_note_transform(
        &mut self,
        in_note_cms: &[[u8; 32]],
        consume_attached: bool,
        out_records: Vec<CustodyNoteRecord>,
        out_user_notes: Vec<([u8; 32], EncryptedNote)>,
        burn_amount: u128,
    ) -> Result<()> {
        self.ensure_custody_allowed(true)?;
        if consume_attached {
            ensure!(
                !self.custody_accepted,
                "attached value already accepted via Mode A accept-custody()"
            );
            ensure!(
                !self.custody_note_consumed,
                "attached value commitment already consumed in this call"
            );
            ensure!(
                self.attached_custody_val_cm.is_some(),
                "consume_attached=true but frame has no hidden Mode B attached_value_commitment"
            );
        }
        let cp = self.checkpoint();
        let res = (|| -> Result<()> {
            for cm in in_note_cms {
                self.consume_custody_note(cm)?;
            }
            if consume_attached {
                self.custody_note_consumed = true;
            }
            for rec in out_records {
                ensure!(rec.contract == self.contract, "out CustodyNote contract mismatch");
                ensure!(
                    !self.has_spent_custody_note(&rec.note_cm)?,
                    "output CustodyNote commitment already spent"
                );
                ensure!(
                    self.get_custody_note(&rec.note_cm)?.is_none(),
                    "duplicate output CustodyNote commitment"
                );
                self.custody_note_updates
                    .insert((self.contract, rec.note_cm), Some(rec));
            }
            for (cm, enc) in out_user_notes {
                self.ensure_note_commitment_unique(&cm)?;
                self.emitted_note_commitments.insert(cm);
                self.emitted_notes.push((cm, enc));
            }
            if burn_amount > 0 {
                self.mode_b_custody_burned = self
                    .mode_b_custody_burned
                    .checked_add(burn_amount)
                    .ok_or_else(|| anyhow::anyhow!("mode_b_custody_burned overflow"))?;
            }
            Ok(())
        })();
        if res.is_err() {
            self.rollback(cp);
        }
        res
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
        ensure!(
            !self.in_cloned_init,
            "shielded payout forbidden inside isolated cloned-init frame"
        );
        if (self.fip115_active && !crate::is_fip101_vesting_contract(&self.contract))
            || self.peek_existing_custody_state()?.is_some()
        {
            return self.emit_from_free_custody(value, commitment, encrypted_note);
        }
        ensure!(
            self.is_top_level_frame,
            "legacy payout_budget fallback forbidden in nested call-contract frame (CRIT-03)"
        );
        self.ensure_note_commitment_unique(&commitment)?;
        let next_legacy = self
            .legacy_root_emitted_total
            .checked_add(value)
            .ok_or_else(|| anyhow::anyhow!("legacy_root_emitted_total overflow"))?;
        let next_combined = next_legacy
            .checked_add(self.vesting_forwarded_total)
            .ok_or_else(|| anyhow::anyhow!("shielded payout combined overflow"))?;
        if next_combined > self.payout_budget {
            bail!(
                "insufficient contract balance for shielded payout: requested {next_combined}, budget {}",
                self.payout_budget
            );
        }
        self.emitted_value_total = self
            .emitted_value_total
            .checked_add(value)
            .ok_or_else(|| anyhow::anyhow!("shielded payout value overflow"))?;
        self.legacy_root_emitted_total = next_legacy;
        self.emitted_note_commitments.insert(commitment);
        self.emitted_notes.push((commitment, encrypted_note));
        Ok(())
    }

    /// Converts all buffered multi-contract writes, `FIP-115` Mode A & Mode B custody/bucket updates,
    /// `FIP-103` sponsor bridge updates, and emitted shielded notes into a `StateWriteBatch` on success.
    pub fn into_write_batch_with_custody(self) -> TxOverlayCommit {
        let mut batch = StateWriteBatch::default();
        for (k, v) in self.storage_writes {
            batch.storage.insert(k, v);
        }
        for (addr, acct) in self.cloned_accounts {
            batch.accounts.insert(addr, acct);
        }
        batch.new_notes = self.emitted_notes;
        for (id, b) in self.sponsor_updates {
            batch.sponsor_updates.insert(id, b);
        }
        for (id, m) in self.sponsor_meta_updates {
            batch.sponsor_meta_updates.insert(id, m);
        }
        let mut custody_final_balances = BTreeMap::new();
        for addr in &self.custody_dirty {
            if let Some(cs) = self.custody_states.get(addr) {
                custody_final_balances.insert(*addr, cs.custody_balance);
                batch.custody_updates.insert(*addr, cs.clone());
            }
        }
        let custody_final_balance = custody_final_balances.get(&self.root_contract).copied();
        for ((addr, bid), bucket) in self.bucket_writes {
            batch.bucket_updates.insert((addr, bid), bucket);
        }
        for (k, v) in self.custody_note_updates {
            batch.custody_note_updates.insert(k, v);
        }
        batch
            .spent_custody_notes
            .extend(self.spent_custody_notes.into_iter());
        TxOverlayCommit {
            batch,
            emitted_value_total: self.emitted_value_total,
            legacy_root_emitted_total: self.legacy_root_emitted_total,
            custody_emitted_total: self.custody_emitted_total,
            vesting_forwarded_total: self.vesting_forwarded_total,
            custody_accepted_amount: self.top_level_custody_accepted_amount,
            custody_burned: self.custody_burned,
            mode_b_custody_burned: self.mode_b_custody_burned,
            sponsor_custody_funded: self.sponsor_custody_funded,
            sponsor_custody_reclaimed: self.sponsor_custody_reclaimed,
            custody_final_balance,
            custody_final_balances,
        }
    }

    /// Converts all buffered writes & emitted shielded notes into a `StateWriteBatch` on success,
    /// returning `(batch, total_shielded_value_emitted)`.
    pub fn into_write_batch(self) -> (StateWriteBatch, u128) {
        let c = self.into_write_batch_with_custody();
        (c.batch, c.emitted_value_total)
    }
}
