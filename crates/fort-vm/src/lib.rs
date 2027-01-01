//! Deterministic integer-only Chain Mode VM (`fort-vm`) built on `solid-core` + `solid-pkg`.
//!
//! Security & Determinism Guarantees:
//! - Strict integer-only allow-list & bounded-memory gate via `solid_core::validate_chain_wasm`
//! - Pre-parse bytecode size cap & binary-only on-chain deployment (`[M-03]`)
//! - Bounded `.cwasm` / `InstancePre` hot cache (`MAX_CACHED_CONTRACTS`, `[M-04]`)
//! - Deterministic pooling-slot concurrency semaphore (`[M-01]`)
//! - Zero ambient authority: exposes ONLY `solid:chain-state`, `solid:crypto-pq`, and `solid:chain-ctx`
//! - Strict `AccessScope` enforcement (`[C-03]`) & balance-checked shielded payouts (`[C-02]`)
//! - Atomic revert-on-trap & revert-on-OutOfFuel semantics while preserving exact `fuel_consumed`

pub mod custody;
pub mod deferred;
pub mod host;
pub mod proxy;
pub mod slots;

pub use host::{
    ChainCallContext, ContractCallState, FortHostExtension, StorageMode, MAX_RETURN_DATA_BYTES,
    MAX_STARK_PROOF_BYTES, MAX_STORAGE_KEY_BYTES, MAX_STORAGE_VALUE_BYTES,
};
pub use proxy::{
    bounty_registry_slot, is_immutable_genesis_contract, is_immutable_vesting_contract,
    min_genesis_proxy_upgrade_timelock_ms, proxy_upgrade_eta_slot, MAX_DELEGATE_DEPTH,
    MAX_DELEGATE_PAYLOAD_BYTES, MAX_DELEGATE_PAYLOAD_BYTES_V18, PROXY_ADMIN_SLOT,
    PROXY_FROZEN_SLOT, PROXY_IMPLEMENTATION_SLOT, PROXY_TIMELOCK_SLOT,
};

use anyhow::{bail, Context, Result};
use fort_crypto::{sha3_256, PqFuelSchedule};
use fort_state::{AccessScope, StateFuelSchedule, StateSnapshot, StateWriteBatch, TxOverlay};
use serde::{Deserialize, Serialize};
use solid_core::{ChainConfig, SolidEngine, Supervisor, WorkerState};
use solid_pkg::{SolidArtifact, SOLID_MAGIC};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, RwLock};
use tokio::sync::Semaphore;
use wasmtime::component::{Component, InstancePre};
use wasmtime::Trap;

/// Typed internal error raised when Wasmtime's pooling allocator exhausts capacity (`FORLICA-015`).
/// MUST NEVER be converted into a guest `VmStatus::Trapped` or committed as a failed `"VmError"` receipt!
#[derive(Debug, Clone)]
pub struct PoolExhaustedError(pub String);

impl std::fmt::Display for PoolExhaustedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "internal VM pooling capacity exhausted: {}", self.0)
    }
}

impl std::error::Error for PoolExhaustedError {}

/// Typed fatal error raised when the underlying `StateProvider` returns a storage I/O error
/// (`Grok SOLID-002`: never exposed as a guest-catchable failure).
#[derive(Debug, Clone)]
pub struct StorageIoError(pub String);

impl std::fmt::Display for StorageIoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "fatal state storage I/O error: {}", self.0)
    }
}

impl std::error::Error for StorageIoError {}

/// Fixed canonical host trap categories returned deterministically across platforms (`Grok SOLID-002`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostTrapCode {
    ReadOnlyWrite,
    UndeclaredStorageAccess,
    InvalidFip4Header,
    ProtocolVersionRequired,
    EventLimit,
    SizeLimit,
    InvalidWord,
    OutOfFuel,
    HostError,
}

/// Deterministic typed host trap error preventing raw Wasmtime backtraces from crossing
/// the consensus boundary into guest callers (`Grok SOLID-002`).
#[derive(Debug, Clone)]
pub struct HostTrapError {
    pub code: HostTrapCode,
    pub detail: &'static str,
}

impl HostTrapError {
    pub const fn new(code: HostTrapCode, detail: &'static str) -> Self {
        Self { code, detail }
    }

    pub const fn read_only_write() -> Self {
        Self {
            code: HostTrapCode::ReadOnlyWrite,
            detail: "static-call: storage write forbidden in read-only context",
        }
    }
}

impl std::fmt::Display for HostTrapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.detail)
    }
}

impl std::error::Error for HostTrapError {}

/// Returns `true` iff `err` represents Wasmtime pooling allocator exhaustion (`FORLICA-015`).
/// Callers (e.g. `fort-node/src/scheduler.rs`) MUST abort / retry block execution instead of
/// committing a `"VmError"` transaction receipt!
pub fn is_pool_exhausted_error(err: &anyhow::Error) -> bool {
    err.downcast_ref::<PoolExhaustedError>().is_some()
        || err
            .chain()
            .any(|cause| cause.downcast_ref::<PoolExhaustedError>().is_some())
}

/// Returns `true` iff `err` represents a fatal underlying storage I/O error (`Grok SOLID-002`).
pub fn is_storage_io_error(err: &anyhow::Error) -> bool {
    err.downcast_ref::<StorageIoError>().is_some()
        || err
            .chain()
            .any(|cause| cause.downcast_ref::<StorageIoError>().is_some())
}

/// Checks whether a Wasmtime error raised strictly during `instantiate_async` (before any guest
/// code executes) is a pooling allocator capacity exhaustion fault (`FORLICA-015`).
pub(crate) fn is_instantiate_pool_error(err: &wasmtime::Error) -> bool {
    if err.downcast_ref::<PoolExhaustedError>().is_some()
        || err
            .chain()
            .any(|c| c.downcast_ref::<PoolExhaustedError>().is_some())
    {
        return true;
    }
    let msg = format!("{err:#}");
    msg.contains("maximum concurrent")
        || msg.contains("pooling allocator")
        || msg.contains("pooling capacity")
        || msg.contains("allocation limit")
        || msg.contains("failed to allocate")
}

/// Extracts a typed fatal VM error (`PoolExhaustedError` or `StorageIoError`) that bubbled out
/// of a nested hostcall so it is NEVER downgraded to a guest trap or revert (`FORLICA-015`, `SOLID-002`).
pub(crate) fn extract_fatal_vm_error(err: &wasmtime::Error) -> Option<anyhow::Error> {
    for cause in err.chain() {
        if let Some(pe) = cause.downcast_ref::<PoolExhaustedError>() {
            return Some(anyhow::Error::new(pe.clone()));
        }
        if let Some(se) = cause.downcast_ref::<StorageIoError>() {
            return Some(anyhow::Error::new(se.clone()));
        }
    }
    None
}

/// Maps an `anyhow::Error` returned by a nested `FortVm::execute_*_frame` into a `wasmtime::Error`
/// while preserving typed `PoolExhaustedError` and `StorageIoError` across async host frames.
pub(crate) fn map_nested_vm_err(err: anyhow::Error) -> wasmtime::Error {
    for cause in err.chain() {
        if let Some(pe) = cause.downcast_ref::<PoolExhaustedError>() {
            return wasmtime::Error::new(pe.clone());
        }
        if let Some(se) = cause.downcast_ref::<StorageIoError>() {
            return wasmtime::Error::new(se.clone());
        }
    }
    wasmtime::Error::new(HostTrapError::new(
        HostTrapCode::HostError,
        "trap:host-error",
    ))
}

/// Classifies any non-fatal Wasmtime execution error into a fixed, platform-independent
/// deterministic `(is_out_of_fuel, canonical_code)` pair (`Grok SOLID-002`).
/// NEVER exposes raw Wasmtime backtraces or inspects arbitrary diagnostic text substrings!
pub(crate) fn classify_guest_trap(err: &wasmtime::Error, out_of_fuel: bool) -> (bool, &'static str) {
    if out_of_fuel {
        return (true, "out of fuel");
    }
    for cause in err.chain() {
        if let Some(h) = cause.downcast_ref::<HostTrapError>() {
            return if h.code == HostTrapCode::OutOfFuel {
                (true, "out of fuel")
            } else {
                (false, h.detail)
            };
        }
        if let Some(trap) = cause.downcast_ref::<Trap>() {
            return match trap {
                Trap::OutOfFuel => (true, "out of fuel"),
                Trap::UnreachableCodeReached => (false, "trap:unreachable"),
                Trap::MemoryOutOfBounds => (false, "trap:memory-oob"),
                Trap::TableOutOfBounds => (false, "trap:table-oob"),
                Trap::IntegerOverflow => (false, "trap:int-overflow"),
                Trap::IntegerDivisionByZero => (false, "trap:div-by-zero"),
                Trap::StackOverflow => (false, "trap:stack-overflow"),
                Trap::IndirectCallToNull | Trap::BadSignature => (false, "trap:indirect-call"),
                _ => (false, "trap:wasm-trap"),
            };
        }
    }
    (false, "trap:host-error")
}

/// Maximum number of precompiled contracts kept hot in native memory (`[M-04]`).
pub const MAX_CACHED_CONTRACTS: usize = 1024;
const WASM_BINARY_MAGIC: &[u8; 4] = b"\0asm";

/// Inclusive Protocol V7–V17 historical contract deployment cap (64 KiB = `65_536` bytes).
pub const MAX_DEPLOY_CODE_BYTES_V17: usize = 64 * 1024;
/// Inclusive Protocol V18+ contract deployment cap (128 KiB = `131_072` bytes).
pub const MAX_DEPLOY_CODE_BYTES_V18: usize = 128 * 1024;
/// Active Protocol V18+ inclusive limit for both the submitted artifact and portable component.
/// Contract state, call data and pre-existing code are outside this check.
pub const MAX_DEPLOY_CODE_BYTES: usize = MAX_DEPLOY_CODE_BYTES_V18;

/// Returns the deterministic consensus deployment bytecode cap for `protocol_version`:
/// - `V18+` (`>= 18`): `131_072` bytes (`128 KiB`)
/// - `V7..=V17` (`< 18`): `65_536` bytes (`64 KiB`, preserving exact historical replay)
pub const fn max_deploy_code_bytes_for_protocol(protocol_version: u32) -> usize {
    if protocol_version >= 18 {
        MAX_DEPLOY_CODE_BYTES_V18
    } else {
        MAX_DEPLOY_CODE_BYTES_V17
    }
}
/// Hard per-hostcall Component Model lifting cap (`SOLID-001` defense-in-depth alongside lazy
/// `WasmList` lifting). Generously above `MAX_STARK_PROOF_BYTES` (512 KiB) while preventing any
/// hostcall across all interfaces from lifting > 2 MiB of host RAM from guest linear memory.
pub const MAX_HOSTCALL_LIFT_BYTES: usize = 2 * 1024 * 1024;

/// Inspects a WebAssembly Component's top-level imports via `wasmparser` to detect its
/// storage interface mode (`"slots"` or `"kv"`), matching `FortVm`'s exact linking rules
/// without compiling or executing the component.
pub fn detect_component_storage_mode(component_bytes: &[u8]) -> Option<&'static str> {
    use wasmparser::{Encoding, Parser, Payload};

    let mut depth = 0usize;
    let mut saw_component = false;
    let mut uses_slots = false;
    let mut uses_kv = false;

    for payload in Parser::new(0).parse_all(component_bytes) {
        let payload = payload.ok()?;
        match payload {
            Payload::Version { encoding, .. } if depth == 0 => {
                if encoding != Encoding::Component {
                    return None;
                }
                saw_component = true;
            }
            Payload::ComponentSection { .. } | Payload::ModuleSection { .. } => {
                depth += 1;
            }
            Payload::End(_) => {
                depth = depth.saturating_sub(1);
            }
            Payload::ComponentImportSection(reader) if depth == 0 => {
                for import in reader {
                    let import = import.ok()?;
                    let name = import.name.0;
                    if name == slots::INTERFACE {
                        uses_slots = true;
                    } else if name.split('@').next() == Some("solid:chain-state/kv") {
                        uses_kv = true;
                    }
                }
            }
            _ => {}
        }
    }
    if !saw_component {
        return None;
    }
    match (uses_slots, uses_kv) {
        (true, false) => Some("slots"),
        (false, true) => Some("kv"),
        _ => None,
    }
}

pub fn check_deploy_code_size(input: &[u8]) -> Result<()> {
    check_deploy_code_size_for_protocol(18, input)
}

pub fn check_deploy_code_size_for_protocol(protocol_version: u32, input: &[u8]) -> Result<()> {
    let max_bytes = max_deploy_code_bytes_for_protocol(protocol_version);
    if input.len() > max_bytes {
        bail!("contract payload exceeds {max_bytes} bytes");
    }
    // A .solid envelope contains its component verbatim. A raw core module can
    // grow when wrapped. Invalid binaries still fail the normal VM preparation.
    if input.starts_with(WASM_BINARY_MAGIC) {
        if let Ok(component) = solid_pkg::ensure_component(input) {
            if component.len() > max_bytes {
                bail!("wrapped contract component exceeds {max_bytes} bytes");
            }
        }
    }
    Ok(())
}

/// Validated, precompiled contract ready for deployment & zero-JIT execution.
#[derive(Debug, Clone)]
pub struct PreparedContract {
    pub code_hash: [u8; 32],
    /// Canonical portable `wasip2` component bytes (stored in state DB).
    pub component_bytes: Vec<u8>,
    /// Target-specific precompiled `.cwasm` bytes for zero-JIT hot restarts.
    pub cwasm_bytes: Vec<u8>,
}

struct CachedContract {
    instance_pre: InstancePre<WorkerState>,
    cwasm_bytes: Vec<u8>,
    storage_mode: StorageMode,
}

// A compiled V7/V8/V9/V11/V12/V13/V15 component must never make a new import linkable in older protocol replay.
type CacheKey = ([u8; 32], bool, bool, bool, bool, bool, bool, bool);

#[derive(Default)]
struct BoundedContractCache {
    map: HashMap<CacheKey, Arc<CachedContract>>,
    order: VecDeque<CacheKey>,
}

impl BoundedContractCache {
    fn get(&self, key: &CacheKey) -> Option<Arc<CachedContract>> {
        self.map.get(key).cloned()
    }

    fn contains(&self, key: &CacheKey) -> bool {
        self.map.contains_key(key)
    }

    fn insert(&mut self, key: CacheKey, val: Arc<CachedContract>) {
        if !self.map.contains_key(&key) {
            while self.map.len() >= MAX_CACHED_CONTRACTS {
                if let Some(oldest) = self.order.pop_front() {
                    self.map.remove(&oldest);
                } else {
                    break;
                }
            }
            self.order.push_back(key);
        }
        self.map.insert(key, val);
    }
}

/// Terminal status of a single smart-contract transaction execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VmStatus {
    /// Contract returned `Ok(output_bytes)` (or completed `run()`). State writes committed.
    Success(Vec<u8>),
    /// Contract returned explicit `Err(reason)`. All state writes & emitted notes reverted.
    Reverted(String),
    /// Contract exhausted its fuel budget. All state writes & emitted notes reverted; gas still paid.
    OutOfFuel,
    /// Contract trapped (e.g., `unreachable`, undeclared storage access, OOB). Reverted; gas still paid.
    Trapped(String),
}

impl VmStatus {
    pub fn is_success(&self) -> bool {
        matches!(self, VmStatus::Success(_))
    }
}

/// Complete deterministic execution result returned by `FortVm::execute_contract`.
#[derive(Debug, Clone)]
pub struct VmExecutionResult {
    /// Successful V7 receipt events in emission order, never contract state.
    pub events: Vec<Vec<u8>>,
    pub status: VmStatus,
    pub fuel_consumed: u64,
    /// `Some(batch)` iff `status.is_success()`, `None` on revert / trap / OutOfFuel.
    pub write_batch: Option<StateWriteBatch>,
    /// Total shielded payout value emitted by the contract on success (deducted from contract balance).
    pub emitted_value_total: u128,
    /// Disjoint legacy non-custody emissions from root contract only (`MONETARY-009`).
    pub legacy_root_emitted_total: u128,
    /// Disjoint `FIP-115` Mode A custody/bucket emissions across root and child contracts (`MONETARY-009`).
    pub custody_emitted_total: u128,
    /// Total prefunded principal forwarded atomically from an immutable `FIP-101` vesting contract (`FIP-116`).
    pub vesting_forwarded_total: u128,
    /// Per-vesting-contract principal pulled directly by canonical `FIP-116` `FortitudeGrantsDAO` (`v0.8.9`).
    pub vesting_claimed_by_contract: BTreeMap<fort_crypto::Address, u128>,
    /// Total shielded `attached_value` accepted into `FIP-115` custody during this call (`v0.7.0`).
    pub custody_accepted_amount: u128,
    /// Total native FORT permanently burned via `FIP-115` Mode A `burn-custody`/`burn-from-bucket` (`v0.7.0`).
    pub custody_burned: u128,
    /// Total native FORT permanently burned via `FIP-115` Mode B `transform-custody-notes` (`v0.8.0`, `[CRIT-01]`).
    pub mode_b_custody_burned: u128,
    /// Total Mode A contract custody debited into L1 `FORT103F` sponsor budgets (`DAO-001`).
    pub sponsor_custody_funded: u128,
    /// Total unspent L1 `FORT103R` sponsor budget reclaimed back into contract custody (`DAO-001`).
    pub sponsor_custody_reclaimed: u128,
    /// Total atomic FORT carved from outer tx base fee into `FIP-117` deferred escrow (`v0.8.8`).
    pub deferred_wallet_prepaid_fort: u128,
    /// Total atomic FORT debited from contract `FIP-115` free custody into `FIP-117` deferred escrow (`v0.8.8`).
    pub deferred_custody_prepaid_fort: u128,
    /// Total previously-committed `FIP-117` prepaid escrow released & burned via `cancel-deferred` (`timer.cancel()`).
    pub deferred_cancelled_fort: u128,
    /// Sticky flag indicating this tx attempted to schedule a future `FIP-117` deferred execution.
    pub touched_deferred_queue: bool,
    /// Count of committed future `FIP-117` deferred executions scheduled by this tx.
    pub scheduled_deferred_count: usize,
    /// Updated `ContractCustodyState.custody_balance` when `FIP-115` custody state was mutated (`v0.7.0`).
    pub custody_final_balance: Option<u128>,
    /// All contracts whose Mode A `custody_balance` was modified in this transaction (`v0.8.0`, V13 multi-contract).
    pub custody_final_balances: BTreeMap<fort_crypto::Address, u128>,
}

impl VmExecutionResult {
    fn failed_with_deferred_touch(
        status: VmStatus,
        fuel_consumed: u64,
        touched_deferred_queue: bool,
    ) -> Self {
        Self {
            events: vec![],
            status,
            fuel_consumed,
            write_batch: None,
            emitted_value_total: 0,
            legacy_root_emitted_total: 0,
            custody_emitted_total: 0,
            vesting_forwarded_total: 0,
            vesting_claimed_by_contract: BTreeMap::new(),
            custody_accepted_amount: 0,
            custody_burned: 0,
            mode_b_custody_burned: 0,
            sponsor_custody_funded: 0,
            sponsor_custody_reclaimed: 0,
            deferred_wallet_prepaid_fort: 0,
            deferred_custody_prepaid_fort: 0,
            deferred_cancelled_fort: 0,
            touched_deferred_queue,
            scheduled_deferred_count: 0,
            custody_final_balance: None,
            custody_final_balances: BTreeMap::new(),
        }
    }
}

/// Complete deterministic result returned by `FortVm::execute_deferred_entry` during Phase 0 consensus dispatch (`FIP-117`).
#[derive(Debug, Clone)]
pub struct DeferredVmResult {
    pub guard_executed: bool,
    pub guard_passed: bool,
    pub body_executed: bool,
    pub body_succeeded: bool,
    pub revert_reason: Option<String>,
    pub fuel_consumed: u64,
    pub events: Vec<Vec<u8>>,
    pub write_batch: Option<StateWriteBatch>,
    pub emitted_value_total: u128,
    pub legacy_root_emitted_total: u128,
    pub custody_emitted_total: u128,
    pub vesting_forwarded_total: u128,
    pub vesting_claimed_by_contract: BTreeMap<fort_crypto::Address, u128>,
    pub custody_burned: u128,
    pub mode_b_custody_burned: u128,
    pub sponsor_custody_funded: u128,
    pub sponsor_custody_reclaimed: u128,
    pub deferred_custody_prepaid_fort: u128,
    pub deferred_cancelled_fort: u128,
    pub scheduled_deferred_count: usize,
    pub custody_final_balances: BTreeMap<fort_crypto::Address, u128>,
}

/// Deterministic integer-only smart-contract VM wrapping `solid-core`'s Chain Mode.
#[derive(Clone)]
pub struct FortVm {
    engine: SolidEngine,
    supervisor: Supervisor,
    supervisor_v13: Supervisor,
    host_ext: FortHostExtension,
    slot_storage: bool,
    v8_features: bool,
    v9_fip114_l2: bool,
    v11_fip115: bool,
    v12_clone_init: bool,
    v13_l3_composability: bool,
    v15_features: bool,
    v16_features: bool,
    v17_features: bool,
    v18_features: bool,
    protocol_version: u32,
    chain_id: u64,
    genesis_hash: [u8; 32],
    max_bytecode_bytes: usize,
    slot_semaphore: Arc<Semaphore>,
    cache: Arc<RwLock<BoundedContractCache>>,
}

impl FortVm {
    pub fn new(
        mut chain_config: ChainConfig,
        state_fuel: StateFuelSchedule,
        pq_fuel: PqFuelSchedule,
    ) -> Result<Self> {
        let max_bytecode_bytes = chain_config.max_bytecode_bytes;
        // Reserve `MAX_DELEGATE_DEPTH + 1` pool instances per top-level permit (`[VM-C01]`, `[VM-AUD-04]`,
        // `FORLICA-015` / `SOLID-001`) and ensure core-instance/memory/table/stack pool ceilings strictly
        // match `ChainConfig`'s per-component validation caps across all concurrent permits.
        let slots_per_call = (MAX_DELEGATE_DEPTH as usize) + 1;
        let core_per_comp = chain_config.max_core_instances_per_component.max(4);
        let mem_per_comp = chain_config.max_memories_per_component.max(4);
        let tbl_per_comp = chain_config.max_tables_per_component.max(4);
        if let Some(ref mut p) = chain_config.pooling {
            if (p.total_component_instances as usize) < slots_per_call {
                p.total_component_instances = slots_per_call as u32;
            }
            let min_core_slots = p.total_component_instances.saturating_mul(core_per_comp);
            let min_mem_slots = p.total_component_instances.saturating_mul(mem_per_comp);
            let min_tbl_slots = p.total_component_instances.saturating_mul(tbl_per_comp);
            let min_stack_slots = p
                .total_component_instances
                .saturating_mul(core_per_comp.max(2));
            if p.total_core_instances < min_core_slots {
                p.total_core_instances = min_core_slots;
            }
            if p.total_memories < min_mem_slots {
                p.total_memories = min_mem_slots;
            }
            if p.total_tables < min_tbl_slots {
                p.total_tables = min_tbl_slots;
            }
            if p.total_stacks < min_stack_slots {
                p.total_stacks = min_stack_slots;
            }
        }
        let pool_slots = chain_config
            .pooling
            .as_ref()
            .map(|p| p.total_component_instances.max(1) as usize)
            .unwrap_or(64);
        let top_level_permits = (pool_slots / slots_per_call).max(1);

        let engine = SolidEngine::new_chain_mode(chain_config)
            .context("failed to initialize solid-core Chain Mode engine")?;
        let supervisor =
            Supervisor::new_chain(engine.clone()).context("failed to create Chain Mode supervisor")?;
        let supervisor_v13 = Supervisor::new_chain(engine.clone())
            .context("failed to create Chain Mode V13 supervisor")?;
        let host_ext = FortHostExtension {
            state_fuel: state_fuel.clone(),
            pq_fuel: pq_fuel.clone(),
            v13_l3_composability: false,
        };
        let host_ext_v13 = FortHostExtension {
            state_fuel,
            pq_fuel,
            v13_l3_composability: true,
        };
        supervisor.add_extension(Arc::new(host_ext.clone()));
        supervisor_v13.add_extension(Arc::new(host_ext_v13));

        Ok(Self {
            engine,
            supervisor,
            supervisor_v13,
            host_ext,
            slot_storage: false,
            v8_features: false,
            v9_fip114_l2: false,
            v11_fip115: false,
            v12_clone_init: false,
            v13_l3_composability: false,
            v15_features: false,
            v16_features: false,
            v17_features: false,
            v18_features: false,
            protocol_version: 0,
            chain_id: 4314,
            genesis_hash: [0u8; 32],
            max_bytecode_bytes,
            slot_semaphore: Arc::new(Semaphore::new(top_level_permits)),
            cache: Arc::new(RwLock::new(BoundedContractCache::default())),
        })
    }

    pub fn with_defaults() -> Result<Self> {
        // Live Chain 4314 Rust `wasm32-wasip2` contracts (`tFRC20`, `treasury-vesting`,
        // `fir1-token`, `counter-contract`) emit standard `memory.copy` / `memory.fill`
        // for `memcpy`/`memset`. Keep `allow_bulk_memory(true)` while enforcing `SOLID-15`
        // static caps (`max_memory_bytes = 16 MiB`, `max_table_elements = 10_000`,
        // `InstanceSection`/`ComponentInstanceSection` multipliers, and `TableFill`/`TableCopy`
        // rejection).
        let cfg = ChainConfig::default().with_allow_bulk_memory(true);
        let cfg = if cfg.max_bytecode_bytes < MAX_DEPLOY_CODE_BYTES_V18 {
            cfg.with_max_bytecode_bytes(MAX_DEPLOY_CODE_BYTES_V18)
        } else {
            cfg
        };
        Self::new(
            cfg,
            StateFuelSchedule::default(),
            PqFuelSchedule::default(),
        )
    }

    /// Convenience constructor with Protocol V8 (`v0.5.0`: V7 slots + FIP-114 Level 1 + FIP-1967) enabled.
    pub fn with_v8_defaults() -> Result<Self> {
        Ok(Self::with_defaults()?.for_protocol(8))
    }

    /// Convenience constructor with Protocol V9 (`v0.5.3`: FIP-114 Level 2 programmable circuits) enabled.
    pub fn with_v9_defaults() -> Result<Self> {
        Ok(Self::with_defaults()?.for_protocol(9))
    }

    /// Convenience constructor with Protocol V11 (`v0.7.0`: FIP-115 general shielded custody) enabled.
    pub fn with_v11_defaults() -> Result<Self> {
        Ok(Self::with_defaults()?.for_protocol(11))
    }

    /// Convenience constructor with Protocol V12 (`v0.7.1`: contract code-copying & creator-only init) enabled.
    pub fn with_v12_defaults() -> Result<Self> {
        Ok(Self::with_defaults()?.for_protocol(12))
    }

    /// Convenience constructor with Protocol V13 (`v0.8.0`: FIP-114 L3 cross-contract calls & FIP-115 Mode B) enabled.
    pub fn with_v13_defaults() -> Result<Self> {
        Ok(Self::with_defaults()?.for_protocol(13))
    }

    /// Convenience constructor with Protocol V15 (`v0.8.8`: FIP-117 deferred execution, FTL2ST02,
    /// Mode B v2 ctx hash, EIP-150 63/64 gas reserve, and L1 FORT103F/R precompile bridge) enabled.
    pub fn with_v15_defaults() -> Result<Self> {
        Ok(Self::with_defaults()?.for_protocol(15))
    }

    /// Convenience constructor with Protocol V16 (`v0.8.9`: audit hardening — MONETARY-008, CONSENSUS-010) enabled.
    pub fn with_v16_defaults() -> Result<Self> {
        Ok(Self::with_defaults()?.for_protocol(16))
    }

    /// Convenience constructor with Protocol V17 (`v0.9.0`: audit remediation hardening) enabled.
    pub fn with_v17_defaults() -> Result<Self> {
        Ok(Self::with_defaults()?.for_protocol(17))
    }

    /// Convenience constructor with Protocol V18 (`v0.9.5`: 128 KiB deploy cap, FIP-119 Liquidity
    /// Pool, P2-5 Pool 4 sponsor isolation, host FIP-1967 DAO upgrade guard) enabled.
    pub fn with_v18_defaults() -> Result<Self> {
        Ok(Self::with_defaults()?.for_protocol(18))
    }

    /// Configures the consensus `chain_id` exposed to `verify-stark` (`ZK-010`), `chain-id()`,
    /// Mode B `CustodyTransformAir` v2 (`ZK-005`), and `FORT103F` PoP verification (`MONETARY-008`).
    pub fn with_chain_id(mut self, chain_id: u64) -> Self {
        self.chain_id = chain_id;
        self
    }

    /// Configures the consensus `genesis_hash` bound into Mode B v2 custody transforms (`ZK-005`)
    /// and `FORT103F` PoP verification (`MONETARY-008`).
    pub fn with_genesis_hash(mut self, genesis_hash: [u8; 32]) -> Self {
        self.genesis_hash = genesis_hash;
        self
    }

    /// Configures both `(chain_id, genesis_hash)` on this `FortVm` view.
    pub fn with_chain_context(mut self, chain_id: u64, genesis_hash: [u8; 32]) -> Self {
        self.chain_id = chain_id;
        self.genesis_hash = genesis_hash;
        self
    }

    /// Node callers derive the version from the consensus schedule for this block.
    /// A cheap view shares the engine, bounded cache and concurrency semaphore.
    pub fn for_protocol(&self, version: u32) -> Self {
        let mut vm = self.clone();
        vm.slot_storage = version >= 7;
        vm.v8_features = version >= 8;
        vm.v9_fip114_l2 = version >= 9;
        vm.v11_fip115 = version >= 11;
        vm.v12_clone_init = version >= 12;
        vm.v13_l3_composability = version >= 13;
        vm.v15_features = version >= 15;
        vm.v16_features = version >= 16;
        vm.v17_features = version >= 17;
        vm.v18_features = version >= 18;
        vm.protocol_version = version;
        if version >= 7 {
            vm.max_bytecode_bytes = max_deploy_code_bytes_for_protocol(version);
        }
        vm
    }

    /// Returns the active contract bytecode deployment size cap for this `FortVm` view.
    pub fn max_bytecode_bytes(&self) -> usize {
        self.max_bytecode_bytes
    }

    /// Returns `true` when Protocol V15 (`v0.8.8` FIP-117 & security remediations) is active.
    pub fn v15_features(&self) -> bool {
        self.v15_features
    }

    /// Returns `true` when Protocol V16 (`v0.8.9` audit hardening) is active.
    pub fn v16_features(&self) -> bool {
        self.v16_features
    }

    /// Returns `true` when Protocol V17 (`v0.9.0` audit remediation hardening) is active.
    pub fn v17_features(&self) -> bool {
        self.v17_features
    }

    /// Returns `true` when Protocol V18 (`v0.9.5` 128 KiB deploy cap & P2-5 isolation) is active.
    pub fn v18_features(&self) -> bool {
        self.v18_features
    }

    /// Returns the consensus protocol version configured on this `FortVm` view (`0` for unversioned default).
    pub fn protocol_version(&self) -> u32 {
        self.protocol_version
    }

    pub fn chain_id(&self) -> u64 {
        self.chain_id
    }

    pub fn genesis_hash(&self) -> [u8; 32] {
        self.genesis_hash
    }

    /// Returns `true` when Protocol V12 (`v0.7.1`: code-copying & creator-only init) is active.
    pub fn v11_fip115(&self) -> bool {
        self.v11_fip115
    }

    pub fn v12_clone_init(&self) -> bool {
        self.v12_clone_init
    }

    pub fn v13_l3_composability(&self) -> bool {
        self.v13_l3_composability
    }

    pub fn engine(&self) -> &SolidEngine {
        &self.engine
    }

    pub fn supervisor(&self) -> &Supervisor {
        &self.supervisor
    }

    pub fn pq_fuel(&self) -> &PqFuelSchedule {
        &self.host_ext.pq_fuel
    }

    pub fn state_fuel(&self) -> &StateFuelSchedule {
        &self.host_ext.state_fuel
    }

    /// On-chain deployment validation (`[M-03]`): enforces `max_bytecode_bytes` BEFORE parsing
    /// and accepts binary `.solid` envelopes or binary `.wasm` only (rejects raw `.wat` text).
    pub fn prepare_contract_onchain(&self, input: &[u8]) -> Result<PreparedContract> {
        // Allow small envelope header overhead on top of max_bytecode_bytes for `.solid`.
        let max_envelope = self.max_bytecode_bytes.saturating_add(4096);
        if input.len() > max_envelope {
            bail!(
                "contract payload size {} exceeds maximum {} bytes",
                input.len(),
                max_envelope
            );
        }
        let is_solid = input.len() >= SOLID_MAGIC.len() && &input[..SOLID_MAGIC.len()] == SOLID_MAGIC;
        let is_wasm =
            input.len() >= WASM_BINARY_MAGIC.len() && &input[..WASM_BINARY_MAGIC.len()] == WASM_BINARY_MAGIC;
        if !is_solid && !is_wasm {
            bail!("on-chain contract deployment requires binary .solid or .wasm bytecode (raw .wat text is rejected)");
        }
        self.prepare_contract(input)
    }

    /// Decodes a `.solid` envelope, `.wasm` component/module, or `.wat` text (for CLI/local dev),
    /// enforces the pre-parse size cap and integer-only + bounded-memory validation gate,
    /// precompiles once to `.cwasm`, and caches the resulting `InstancePre`.
    pub fn prepare_contract(&self, input: &[u8]) -> Result<PreparedContract> {
        let max_envelope = self.max_bytecode_bytes.saturating_add(4096);
        if input.len() > max_envelope {
            bail!(
                "contract input size {} exceeds maximum {} bytes",
                input.len(),
                max_envelope
            );
        }

        let component_bytes =
            if input.len() >= SOLID_MAGIC.len() && &input[..SOLID_MAGIC.len()] == SOLID_MAGIC {
                let artifact = SolidArtifact::from_bytes(input)
                    .context("failed to decode .solid contract envelope")?;
                artifact.component_bytes
            } else {
                let artifact = SolidArtifact::build_from_bytes(input, "fort-contract", None, None)
                    .context("failed to parse contract .wat/.wasm into Solid component")?;
                artifact.component_bytes
            };

        self.engine
            .validate_chain_component(&component_bytes)
            .context("contract rejected by Fortitude integer-only Chain Mode validation gate")?;

        let code_hash = sha3_256(&component_bytes);
        let cached = self.compile_and_cache(code_hash, &component_bytes)?;

        Ok(PreparedContract {
            code_hash,
            component_bytes,
            cwasm_bytes: cached.cwasm_bytes.clone(),
        })
    }

    fn compile_and_cache(
        &self,
        code_hash: [u8; 32],
        component_bytes: &[u8],
    ) -> Result<Arc<CachedContract>> {
        let key = (
            code_hash,
            self.slot_storage,
            self.v8_features,
            self.v9_fip114_l2,
            self.v11_fip115,
            self.v12_clone_init,
            self.v13_l3_composability,
            self.v15_features,
        );
        if let Some(existing) = self.cache.read().unwrap().get(&key) {
            return Ok(existing);
        }

        let compiled = self
            .engine
            .compile_chain_component(component_bytes)
            .context("chain mode component compilation failed")?;
        let cwasm_bytes = self
            .engine
            .serialize_component(&compiled)
            .context("failed to serialize .cwasm precompiled artifact")?;

        // SAFETY: `cwasm_bytes` was just produced locally by `self.engine.serialize_component`.
        let hot_component: Component = unsafe {
            self.engine
                .deserialize_component(&cwasm_bytes)
                .context("failed to deserialize .cwasm artifact")?
        };

        let active_supervisor = if self.v13_l3_composability {
            &self.supervisor_v13
        } else {
            &self.supervisor
        };
        let mut linker = active_supervisor
            .build_chain_linker()
            .context("failed to build zero-ambient-authority chain linker")?;
        let ty = hot_component.component_type();
        let imports = || ty.imports(self.engine.engine()).map(|(name, _)| name);
        let uses_slots = imports().any(|name| name == slots::INTERFACE);
        let uses_kv = imports().any(|name| name.split('@').next() == Some("solid:chain-state/kv"));
        let uses_custody = imports().any(|name| name == custody::INTERFACE);
        let uses_custody_notes = imports().any(|name| name == custody::NOTES_INTERFACE);
        let uses_deferred = imports().any(|name| name == deferred::INTERFACE);
        if self.slot_storage && uses_slots {
            if uses_kv {
                bail!("a slot contract cannot also import legacy key-value storage");
            }
            slots::link(&mut linker)?;
        }
        if self.v11_fip115 && uses_custody {
            custody::link(&mut linker)?;
        }
        if self.v13_l3_composability && uses_custody_notes {
            custody::link_custody_notes(&mut linker)?;
        }
        if self.v15_features && uses_deferred {
            deferred::link(&mut linker)?;
        }
        let storage_mode = if uses_slots {
            StorageMode::Slots
        } else if uses_kv {
            StorageMode::Kv
        } else {
            StorageMode::None
        };
        let instance_pre = linker.instantiate_pre(&hot_component).map_err(|e| {
            anyhow::anyhow!("failed to pre-instantiate component against chain host interfaces: {e}")
        })?;

        let entry = Arc::new(CachedContract {
            instance_pre,
            cwasm_bytes,
            storage_mode,
        });
        self.cache.write().unwrap().insert(key, entry.clone());
        Ok(entry)
    }

    pub fn is_cached(&self, code_hash: &[u8; 32]) -> bool {
        self.cache.read().unwrap().contains(&(
            *code_hash,
            self.slot_storage,
            self.v8_features,
            self.v9_fip114_l2,
            self.v11_fip115,
            self.v12_clone_init,
            self.v13_l3_composability,
            self.v15_features,
        ))
    }

    /// Executes a nested `FIP-1967` `delegate-call` frame in a child `Store` sharing the caller's
    /// `TxOverlay` and `slots::Journal` (rolled back atomically by the caller on error/trap).
    ///
    /// Concurrency capacity for up to `MAX_DELEGATE_DEPTH` nested frames is pre-reserved by the
    /// parent's top-level `slot_semaphore` permit (`[VM-C01]`), eliminating nondeterministic
    /// pool-saturation errors. Any internal pool/engine fault propagates as `Err(anyhow::Error)`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn execute_delegate_frame(
        &self,
        code_hash: [u8; 32],
        component_bytes: &[u8],
        ctx: ChainCallContext,
        payload: Vec<u8>,
        gas_limit: u64,
        overlay: TxOverlay,
        journal: Option<slots::Journal>,
        delegate_depth: u8,
        caller_storage_mode: StorageMode,
        is_init_frame: bool,
        in_deferred_context: bool,
        deferred_phase_funding: bool,
        deferred_authorized_opcode: Option<u32>,
        deferred_inline_depth: u8,
    ) -> Result<(
        std::result::Result<Vec<u8>, String>,
        TxOverlay,
        Option<slots::Journal>,
        u64,
        bool,
        StorageMode,
    )> {
        let cached = match self.compile_and_cache(code_hash, component_bytes) {
            Ok(c) => c,
            Err(e) => {
                return Ok((
                    Err(format!("delegate-call target compilation failed: {e}")),
                    overlay,
                    journal,
                    0,
                    false,
                    caller_storage_mode,
                ));
            }
        };
        // Reject cross-mode `kv` <-> `slots` delegation cleanly (`[VM-C02]`).
        if (caller_storage_mode == StorageMode::Kv && cached.storage_mode == StorageMode::Slots)
            || (caller_storage_mode == StorageMode::Slots && cached.storage_mode == StorageMode::Kv)
        {
            return Ok((
                Err(format!(
                    "delegate-call storage mode mismatch: caller uses {:?} but target uses {:?}",
                    caller_storage_mode, cached.storage_mode
                )),
                overlay,
                journal,
                0,
                false,
                caller_storage_mode,
            ));
        }
        let child_storage_mode = if caller_storage_mode == StorageMode::None {
            cached.storage_mode
        } else {
            caller_storage_mode
        };

        let contract_addr = ctx.contract_address;
        let snapshot_clone = overlay.snapshot().clone();
        let vm_clone = self.clone();
        // Build the empty Store FIRST so on `Err(e)` the original `overlay` & `journal` are
        // returned completely UNMODIFIED (`[VM-C02]`).
        let mut store = match self.supervisor.build_chain_store(gas_limit, |_| {}) {
            Ok(mut s) => {
                s.set_hostcall_fuel(MAX_HOSTCALL_LIFT_BYTES);
                s
            }
            Err(e) => {
                return Ok((
                    Err(format!("delegate-call store init failed: {e}")),
                    overlay,
                    journal,
                    0,
                    false,
                    caller_storage_mode,
                ));
            }
        };
        store.data_mut().insert_extension(ContractCallState {
            ctx,
            overlay,
            delegate_depth,
            v8_features: self.v8_features,
            v9_fip114_l2: self.v9_fip114_l2,
            v11_fip115: self.v11_fip115,
            v12_clone_init: self.v12_clone_init,
            v13_l3_composability: self.v13_l3_composability,
            v15_features: self.v15_features,
            v16_features: self.v16_features,
            v17_features: self.v17_features,
            v18_features: self.v18_features,
            protocol_version: self.protocol_version,
            chain_id: self.chain_id,
            genesis_hash: self.genesis_hash,
            is_init_frame,
            vm_handle: Some(vm_clone),
            storage_mode: child_storage_mode,
            in_deferred_context,
            deferred_phase_funding,
            deferred_authorized_opcode,
            deferred_opcode_entered: deferred_authorized_opcode.is_none(),
            deferred_inline_depth,
        });
        if let Some(j) = journal {
            store.data_mut().insert_extension(j);
        } else if self.slot_storage {
            store.data_mut().insert_extension(slots::Journal::default());
        }

        let instance = match cached.instance_pre.instantiate_async(&mut store).await {
            Ok(inst) => inst,
            Err(err) => {
                if is_instantiate_pool_error(&err) {
                    // Internal pool fault MUST NOT surface as a nondeterministic guest `Ok(Err(...))` (`FORLICA-015`).
                    return Err(anyhow::Error::new(PoolExhaustedError(format!(
                        "delegate-call instantiate: {err:#}"
                    ))));
                }
                if let Some(fatal) = extract_fatal_vm_error(&err) {
                    return Err(fatal);
                }
                let remaining = store.get_fuel().unwrap_or(0);
                let fuel_used = gas_limit.saturating_sub(remaining);
                let out_overlay = std::mem::replace(
                    &mut store
                        .data_mut()
                        .get_extension_mut::<ContractCallState>()
                        .expect("ContractCallState present")
                        .overlay,
                    TxOverlay::new(contract_addr, snapshot_clone),
                );
                let out_journal = store.data().get_extension::<slots::Journal>().cloned();
                let (is_oof, code) = classify_guest_trap(&err, store.data().out_of_fuel);
                return Ok((
                    Err(code.to_string()),
                    out_overlay,
                    out_journal,
                    fuel_used,
                    is_oof,
                    caller_storage_mode,
                ));
            }
        };

        let exec_res: wasmtime::Result<std::result::Result<Vec<u8>, String>> = async {
            if let Ok(func) = instance
                .get_typed_func::<(Vec<u8>,), (std::result::Result<Vec<u8>, String>,)>(
                    &mut store,
                    "execute",
                )
            {
                let (res,) = func.call_async(&mut store, (payload,)).await?;
                Ok(res)
            } else if let Ok(func) = instance.get_typed_func::<(), ()>(&mut store, "run") {
                func.call_async(&mut store, ()).await?;
                Ok(Ok(Vec::new()))
            } else {
                Err(wasmtime::Error::new(HostTrapError::new(
                    HostTrapCode::HostError,
                    "delegate-call target exports neither `execute` nor `run`",
                )))
            }
        }
        .await;

        let remaining = store.get_fuel().unwrap_or(0);
        let fuel_used = gas_limit.saturating_sub(remaining);
        let effective_storage_mode = store
            .data()
            .get_extension::<ContractCallState>()
            .map(|s| s.storage_mode)
            .unwrap_or(child_storage_mode);
        let out_overlay = std::mem::replace(
            &mut store
                .data_mut()
                .get_extension_mut::<ContractCallState>()
                .expect("ContractCallState present")
                .overlay,
            TxOverlay::new(contract_addr, snapshot_clone),
        );
        let out_journal = store.data().get_extension::<slots::Journal>().cloned();

        Ok(match exec_res {
            Ok(Ok(bytes)) => (Ok(bytes), out_overlay, out_journal, fuel_used, false, effective_storage_mode),
            Ok(Err(reason)) => (Err(reason), out_overlay, out_journal, fuel_used, false, caller_storage_mode),
            Err(err) => {
                if let Some(fatal) = extract_fatal_vm_error(&err) {
                    return Err(fatal);
                }
                let (is_oof, code) = classify_guest_trap(&err, store.data().out_of_fuel);
                (
                    Err(code.to_string()),
                    out_overlay,
                    out_journal,
                    fuel_used,
                    is_oof,
                    caller_storage_mode,
                )
            }
        })
    }

    /// Executes a Protocol V13 (`FIP-114` Level 3) cross-contract call (`call-contract` or `static-call`)
    /// in the target contract's own storage namespace with atomic child savepoint & custody frame tracking.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn execute_call_frame(
        &self,
        code_hash: [u8; 32],
        component_bytes: &[u8],
        child_ctx: ChainCallContext,
        payload: Vec<u8>,
        gas_limit: u64,
        mut overlay: TxOverlay,
        journal: Option<slots::Journal>,
        delegate_depth: u8,
        forwarded_value: u128,
        forwarded_val_cm: Option<[u8; 32]>,
        read_only: bool,
        deferred_phase_funding: bool,
        deferred_inline_depth: u8,
    ) -> Result<(
        std::result::Result<Vec<u8>, String>,
        TxOverlay,
        Option<slots::Journal>,
        u64,
        bool,
    )> {
        let cached = match self.compile_and_cache(code_hash, component_bytes) {
            Ok(c) => c,
            Err(e) => {
                return Ok((
                    Err(format!("call-contract target compilation failed: {e}")),
                    overlay,
                    journal,
                    0,
                    false,
                ));
            }
        };

        let target_addr = child_ctx.contract_address;
        let snapshot_clone = overlay.snapshot().clone();
        let vm_clone = self.clone();
        let mut store = match self.supervisor.build_chain_store(gas_limit, |_| {}) {
            Ok(mut s) => {
                s.set_hostcall_fuel(MAX_HOSTCALL_LIFT_BYTES);
                s
            }
            Err(e) => {
                return Ok((
                    Err(format!("call-contract store init failed: {e}")),
                    overlay,
                    journal,
                    0,
                    false,
                ));
            }
        };

        let frame_save =
            overlay.push_call_frame(target_addr, forwarded_value, forwarded_val_cm, read_only);
        store.data_mut().insert_extension(ContractCallState {
            ctx: child_ctx,
            overlay,
            delegate_depth,
            v8_features: self.v8_features,
            v9_fip114_l2: self.v9_fip114_l2,
            v11_fip115: self.v11_fip115,
            v12_clone_init: self.v12_clone_init,
            v13_l3_composability: self.v13_l3_composability,
            v15_features: self.v15_features,
            v16_features: self.v16_features,
            v17_features: self.v17_features,
            v18_features: self.v18_features,
            protocol_version: self.protocol_version,
            chain_id: self.chain_id,
            genesis_hash: self.genesis_hash,
            is_init_frame: false,
            vm_handle: Some(vm_clone),
            storage_mode: cached.storage_mode,
            in_deferred_context: false,
            deferred_phase_funding,
            deferred_authorized_opcode: None,
            deferred_opcode_entered: true,
            deferred_inline_depth,
        });
        if let Some(j) = journal {
            store.data_mut().insert_extension(j);
        } else if self.slot_storage {
            store.data_mut().insert_extension(slots::Journal::default());
        }

        let instance = match cached.instance_pre.instantiate_async(&mut store).await {
            Ok(inst) => inst,
            Err(err) => {
                if is_instantiate_pool_error(&err) {
                    return Err(anyhow::Error::new(PoolExhaustedError(format!(
                        "call-contract instantiate: {err:#}"
                    ))));
                }
                if let Some(fatal) = extract_fatal_vm_error(&err) {
                    return Err(fatal);
                }
                let remaining = store.get_fuel().unwrap_or(0);
                let fuel_used = gas_limit.saturating_sub(remaining);
                let mut out_overlay = std::mem::replace(
                    &mut store
                        .data_mut()
                        .get_extension_mut::<ContractCallState>()
                        .expect("ContractCallState present")
                        .overlay,
                    TxOverlay::new(target_addr, snapshot_clone),
                );
                out_overlay.pop_call_frame(frame_save);
                let out_journal = store.data().get_extension::<slots::Journal>().cloned();
                let (is_oof, code) = classify_guest_trap(&err, store.data().out_of_fuel);
                return Ok((
                    Err(code.to_string()),
                    out_overlay,
                    out_journal,
                    fuel_used,
                    is_oof,
                ));
            }
        };

        let exec_res: wasmtime::Result<std::result::Result<Vec<u8>, String>> = async {
            if let Ok(func) = instance
                .get_typed_func::<(Vec<u8>,), (std::result::Result<Vec<u8>, String>,)>(
                    &mut store,
                    "execute",
                )
            {
                let (res,) = func.call_async(&mut store, (payload,)).await?;
                Ok(res)
            } else if let Ok(func) = instance.get_typed_func::<(), ()>(&mut store, "run") {
                func.call_async(&mut store, ()).await?;
                Ok(Ok(Vec::new()))
            } else {
                Err(wasmtime::Error::new(HostTrapError::new(
                    HostTrapCode::HostError,
                    "call-contract target exports neither `execute` nor `run`",
                )))
            }
        }
        .await;

        let remaining = store.get_fuel().unwrap_or(0);
        let fuel_used = gas_limit.saturating_sub(remaining);
        let mut out_overlay = std::mem::replace(
            &mut store
                .data_mut()
                .get_extension_mut::<ContractCallState>()
                .expect("ContractCallState present")
                .overlay,
            TxOverlay::new(target_addr, snapshot_clone),
        );
        let child_accepted_mode_a = out_overlay.custody_accepted();
        let child_consumed_mode_b = out_overlay.custody_note_consumed();
        out_overlay.pop_call_frame(frame_save);
        let out_journal = store.data().get_extension::<slots::Journal>().cloned();

        Ok(match exec_res {
            Ok(Ok(bytes)) => {
                if forwarded_value > 0 && !child_accepted_mode_a {
                    (
                        Err(
                            "call-contract child returned Ok without calling accept-custody() for forwarded value"
                                .to_string(),
                        ),
                        out_overlay,
                        out_journal,
                        fuel_used,
                        false,
                    )
                } else if forwarded_val_cm.is_some() && !child_consumed_mode_b {
                    (
                        Err(
                            "forward-custody-note child returned Ok without calling accept-custody-note()"
                                .to_string(),
                        ),
                        out_overlay,
                        out_journal,
                        fuel_used,
                        false,
                    )
                } else {
                    (Ok(bytes), out_overlay, out_journal, fuel_used, false)
                }
            }
            Ok(Err(reason)) => (Err(reason), out_overlay, out_journal, fuel_used, false),
            Err(err) => {
                if let Some(fatal) = extract_fatal_vm_error(&err) {
                    return Err(fatal);
                }
                let (is_oof, code) = classify_guest_trap(&err, store.data().out_of_fuel);
                (
                    Err(code.to_string()),
                    out_overlay,
                    out_journal,
                    fuel_used,
                    is_oof,
                )
            }
        })
    }

    /// Executes an isolated child `init(...)` frame on a newly copied contract (`Protocol V12`)
    /// with `ctx.caller_tag == copying_contract_address` and its own storage overlay.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn execute_cloned_init_frame(
        &self,
        code_hash: [u8; 32],
        component_bytes: &[u8],
        child_ctx: ChainCallContext,
        init_payload: Vec<u8>,
        gas_limit: u64,
        snapshot: StateSnapshot,
        delegate_depth: u8,
    ) -> Result<(
        std::result::Result<Vec<u8>, String>,
        Option<StateWriteBatch>,
        Vec<Vec<u8>>,
        u64,
        bool,
    )> {
        let cached = self.compile_and_cache(code_hash, component_bytes)?;
        let child_addr = child_ctx.contract_address;
        // Disable mutating FIP-115 custody/payout & cross-contract calls inside isolated cloned-init
        // frames so child custody/notes can never be silently dropped on parent merge (`[CRIT-04]`).
        let child_overlay = TxOverlay::new(child_addr, snapshot.clone())
            .with_fip115_context(0, false)
            .with_cloned_init_isolation();
        let vm_clone = self.clone();
        let mut store = self
            .supervisor
            .build_chain_store(gas_limit, |state| {
                state.insert_extension(ContractCallState {
                    ctx: child_ctx,
                    overlay: child_overlay,
                    delegate_depth,
                    v8_features: self.v8_features,
                    v9_fip114_l2: self.v9_fip114_l2,
                    v11_fip115: self.v11_fip115,
                    v12_clone_init: self.v12_clone_init,
                    v13_l3_composability: self.v13_l3_composability,
                    v15_features: self.v15_features,
            v16_features: self.v16_features,
                    v17_features: self.v17_features,
                    v18_features: self.v18_features,
                    protocol_version: self.protocol_version,
                    chain_id: self.chain_id,
                    genesis_hash: self.genesis_hash,
                    is_init_frame: true,
                    vm_handle: Some(vm_clone),
                    storage_mode: cached.storage_mode,
                    in_deferred_context: false,
                    deferred_phase_funding: false,
                    deferred_authorized_opcode: None,
                    deferred_opcode_entered: true,
                    deferred_inline_depth: 0,
                });
                if self.slot_storage {
                    state.insert_extension(slots::Journal::with_root(child_addr));
                }
            })
            .context("cloned init store init failed")?;
        store.set_hostcall_fuel(MAX_HOSTCALL_LIFT_BYTES);

        let instance = match cached.instance_pre.instantiate_async(&mut store).await {
            Ok(inst) => inst,
            Err(err) => {
                if is_instantiate_pool_error(&err) {
                    return Err(anyhow::Error::new(PoolExhaustedError(format!(
                        "cloned init instantiate: {err:#}"
                    ))));
                }
                if let Some(fatal) = extract_fatal_vm_error(&err) {
                    return Err(fatal);
                }
                let fuel_used = gas_limit.saturating_sub(store.get_fuel().unwrap_or(0));
                let (is_oof, code) = classify_guest_trap(&err, store.data().out_of_fuel);
                return Ok((Err(code.to_string()), None, vec![], fuel_used, is_oof));
            }
        };

        let exec_res: wasmtime::Result<std::result::Result<Vec<u8>, String>> = async {
            if let Ok(func) = instance
                .get_typed_func::<(Vec<u8>,), (std::result::Result<Vec<u8>, String>,)>(
                    &mut store,
                    "execute",
                )
            {
                let (res,) = func.call_async(&mut store, (init_payload,)).await?;
                Ok(res)
            } else if let Ok(func) = instance.get_typed_func::<(), ()>(&mut store, "run") {
                func.call_async(&mut store, ()).await?;
                Ok(Ok(Vec::new()))
            } else {
                Err(wasmtime::Error::new(HostTrapError::new(
                    HostTrapCode::HostError,
                    "cloned contract exports neither `execute` nor `run`",
                )))
            }
        }
        .await;

        let fuel_used = gas_limit.saturating_sub(store.get_fuel().unwrap_or(0));
        match exec_res {
            Ok(Ok(out)) if out.len() <= MAX_RETURN_DATA_BYTES => {
                let child_events = store
                    .data()
                    .get_extension::<slots::Journal>()
                    .map(|j| j.events.clone())
                    .unwrap_or_default();
                let overlay = std::mem::replace(
                    &mut store
                        .data_mut()
                        .get_extension_mut::<ContractCallState>()
                        .expect("ContractCallState present")
                        .overlay,
                    TxOverlay::new(child_addr, snapshot),
                );
                let commit = overlay.into_write_batch_with_custody();
                Ok((Ok(out), Some(commit.batch), child_events, fuel_used, false))
            }
            // NEW-01: Return raw `Ok(out)` (without pre-truncating) so `clone-contract`/`init-cloned`
            // charge `host_copy_fuel(out.len())` BEFORE rejecting `out.len() > MAX_RETURN_DATA_BYTES`!
            Ok(Ok(out)) => Ok((Ok(out), None, vec![], fuel_used, false)),
            Ok(Err(reason)) => Ok((Err(reason), None, vec![], fuel_used, false)),
            Err(err) => {
                if let Some(fatal) = extract_fatal_vm_error(&err) {
                    return Err(fatal);
                }
                let (is_oof, code) = classify_guest_trap(&err, store.data().out_of_fuel);
                Ok((Err(code.to_string()), None, vec![], fuel_used, is_oof))
            }
        }
    }

    /// Executes a deployed contract deterministically in an isolated pooled Wasmtime slot,
    /// bounded by `slot_semaphore` (`[M-01]`), `access_scope` (`[C-03]`), and `payout_budget` (`[C-02]`).
    #[allow(clippy::too_many_arguments)]
    pub async fn execute_contract(
        &self,
        code_hash: [u8; 32],
        component_bytes: &[u8],
        ctx: ChainCallContext,
        payload: Vec<u8>,
        gas_limit: u64,
        snapshot: StateSnapshot,
        access_scope: AccessScope,
        payout_budget: u128,
    ) -> Result<VmExecutionResult> {
        self.execute_contract_with_tx_context(
            code_hash,
            component_bytes,
            ctx,
            payload,
            gas_limit,
            snapshot,
            access_scope,
            payout_budget,
            false,
            &[],
        )
        .await
    }

    /// Extended contract executor passing outer tx sponsorship flag (`MONETARY-008`) and outer
    /// tx output commitments (`MONETARY-007`) directly into `TxOverlay`.
    #[allow(clippy::too_many_arguments)]
    pub async fn execute_contract_with_tx_context(
        &self,
        code_hash: [u8; 32],
        component_bytes: &[u8],
        ctx: ChainCallContext,
        payload: Vec<u8>,
        gas_limit: u64,
        snapshot: StateSnapshot,
        access_scope: AccessScope,
        payout_budget: u128,
        is_sponsored_tx: bool,
        own_output_commitments: &[[u8; 32]],
    ) -> Result<VmExecutionResult> {
        let cached = self.compile_and_cache(code_hash, component_bytes)?;
        let _slot_permit = self
            .slot_semaphore
            .acquire()
            .await
            .map_err(|_| anyhow::anyhow!("VM slot semaphore closed"))?;

        let contract_addr = ctx.contract_address;
        let attached_value = ctx.disclosed_value.unwrap_or(0);
        let ctx_has_mode_b_deposit = ctx.has_mode_b_deposit;
        let mode_b_val_cm = if self.v13_l3_composability
            && ctx_has_mode_b_deposit
            && ctx.disclosed_value.is_none()
            && ctx.attached_value_commitment != [0u8; 32]
        {
            Some(ctx.attached_value_commitment)
        } else {
            None
        };
        let target_exclusive = access_scope.is_contract_exclusive(&contract_addr);
        let overlay = TxOverlay::new_scoped(contract_addr, snapshot, access_scope, payout_budget)
            .with_fip115_context(attached_value, target_exclusive)
            .with_mode_b_attached_val_cm(mode_b_val_cm)
            .with_fip115_active(self.v11_fip115)
            .with_deferred_context(self.chain_id, ctx.tx_hash, ctx.block_height)
            .with_v16_deferred_hardening(self.v16_features)
            .with_v17_deferred_hardening(self.v17_features)
            .with_sponsored_tx(is_sponsored_tx)
            .with_seen_note_commitments(own_output_commitments);

        let vm_clone = self.clone();
        let storage_mode = cached.storage_mode;
        let mut store = self
            .supervisor
            .build_chain_store(gas_limit, |state| {
                state.insert_extension(ContractCallState {
                    ctx,
                    overlay,
                    delegate_depth: 0,
                    v8_features: self.v8_features,
                    v9_fip114_l2: self.v9_fip114_l2,
                    v11_fip115: self.v11_fip115,
                    v12_clone_init: self.v12_clone_init,
                    v13_l3_composability: self.v13_l3_composability,
                    v15_features: self.v15_features,
            v16_features: self.v16_features,
                    v17_features: self.v17_features,
                    v18_features: self.v18_features,
                    protocol_version: self.protocol_version,
                    chain_id: self.chain_id,
                    genesis_hash: self.genesis_hash,
                    is_init_frame: payload.len() >= 4 && payload[..4] == fort_crypto::INIT_SELECTOR,
                    vm_handle: Some(vm_clone),
                    storage_mode,
                    in_deferred_context: false,
                    deferred_phase_funding: false,
                    deferred_authorized_opcode: None,
                    deferred_opcode_entered: true,
                    deferred_inline_depth: 0,
                });
                if self.slot_storage {
                    state.insert_extension(slots::Journal::with_root(contract_addr));
                }
            })
            .context("failed to build isolated chain store")?;
        store.set_hostcall_fuel(MAX_HOSTCALL_LIFT_BYTES);

        let instance = match cached.instance_pre.instantiate_async(&mut store).await {
            Ok(inst) => inst,
            Err(err) => {
                if is_instantiate_pool_error(&err) {
                    return Err(anyhow::Error::new(PoolExhaustedError(format!(
                        "top-level instantiate: {err:#}"
                    ))));
                }
                if let Some(fatal) = extract_fatal_vm_error(&err) {
                    return Err(fatal);
                }
                let remaining = store.get_fuel().unwrap_or(0);
                let fuel_consumed = gas_limit.saturating_sub(remaining);
                let (is_oof, code) = classify_guest_trap(&err, store.data().out_of_fuel);
                let status = if is_oof {
                    VmStatus::OutOfFuel
                } else {
                    VmStatus::Trapped(code.to_string())
                };
                // NEW-02: Preserve `touched_deferred_queue` if a Wasm `(start ...)` section
                // called `deferred(...)` before trapping during `instantiate_async`!
                let touched_deferred = store
                    .data()
                    .get_extension::<ContractCallState>()
                    .is_some_and(|st| st.overlay.touched_deferred_queue());
                return Ok(VmExecutionResult::failed_with_deferred_touch(
                    status,
                    fuel_consumed,
                    touched_deferred,
                ));
            }
        };

        let exec_res: wasmtime::Result<std::result::Result<Vec<u8>, String>> = async {
            if let Ok(func) = instance
                .get_typed_func::<(Vec<u8>,), (std::result::Result<Vec<u8>, String>,)>(
                    &mut store,
                    "execute",
                )
            {
                let (res,) = func.call_async(&mut store, (payload,)).await?;
                Ok(res)
            } else if let Ok(func) = instance.get_typed_func::<(), ()>(&mut store, "run") {
                func.call_async(&mut store, ()).await?;
                Ok(Ok(Vec::new()))
            } else {
                Err(wasmtime::Error::new(HostTrapError::new(
                    HostTrapCode::HostError,
                    "contract component exports neither `execute` nor `run`",
                )))
            }
        }
        .await;

        let remaining = store.get_fuel().unwrap_or(0);
        let fuel_consumed = gas_limit.saturating_sub(remaining);

        match exec_res {
            Ok(Ok(output)) => {
                let touched_before_return_check = store
                    .data()
                    .get_extension::<ContractCallState>()
                    .is_some_and(|st| st.overlay.touched_deferred_queue());
                if output.len() > MAX_RETURN_DATA_BYTES {
                    return Ok(VmExecutionResult::failed_with_deferred_touch(
                        VmStatus::Trapped(format!(
                            "return data size {} exceeds limit {}",
                            output.len(),
                            MAX_RETURN_DATA_BYTES
                        )),
                        fuel_consumed,
                        touched_before_return_check,
                    ));
                }

                let overlay = std::mem::replace(
                    &mut store
                        .data_mut()
                        .get_extension_mut::<ContractCallState>()
                        .expect("ContractCallState present")
                        .overlay,
                    TxOverlay::new(
                        contract_addr,
                        StateSnapshot::from_provider(Arc::new(
                            fort_state::MemoryStateProvider::new(),
                        )),
                    ),
                );
                let touched_deferred = overlay.touched_deferred_queue();
                // FIP-115 §2.1 Mandatory Explicit Acceptance (No Trapped Funds):
                // If Protocol V11 is active and attached_value > 0 was NOT accepted via `accept-custody()`,
                // the entire top-level call MUST revert atomically!
                if self.v11_fip115 && attached_value > 0 && !overlay.custody_accepted() {
                    return Ok(VmExecutionResult::failed_with_deferred_touch(
                        VmStatus::Reverted(
                            "FIP-115: positive attached shielded value was not accepted via accept-custody()"
                                .to_string(),
                        ),
                        fuel_consumed,
                        touched_deferred,
                    ));
                }
                // `[CRIT-2]` FIP-115 Mode B Mandatory Explicit Acceptance (No Trapped Hidden Deposits):
                // When the STARK proof declares `has_mode_b_deposit == true`, the target contract MUST
                // explicitly accept/consume the attached hidden commitment; otherwise revert atomically!
                if self.v13_l3_composability
                    && ctx_has_mode_b_deposit
                    && !overlay.custody_note_consumed()
                {
                    return Ok(VmExecutionResult::failed_with_deferred_touch(
                        VmStatus::Reverted(
                            "FIP-115 Mode B: attached hidden value was not accepted".to_string(),
                        ),
                        fuel_consumed,
                        touched_deferred,
                    ));
                }
                let commit = overlay.into_write_batch_with_custody();
                // FIP-117-01 & DEFERRED-002: Exclude wallet-escrowed deferred fuel (and V17+ surcharge
                // overhead fuel) from EIP-3529 refund base so storage clears can NEVER subsidize or
                // dip below prepaid escrow!
                let deferred_prepaid_fuel = u64::try_from(
                    commit.deferred_wallet_prepaid_fort / fort_state::DEFERRED_FEE_PER_FUEL,
                )
                .unwrap_or(u64::MAX);
                let surcharge_fuel = if self.v17_features {
                    commit.deferred_surcharge_fuel
                } else {
                    0
                };
                let execution_fuel = fuel_consumed
                    .saturating_sub(deferred_prepaid_fuel)
                    .saturating_sub(surcharge_fuel);
                let refund = store
                    .data()
                    .get_extension::<slots::Journal>()
                    .map_or(0, |journal| journal.refund(execution_fuel));
                Ok(VmExecutionResult {
                    events: store.data_mut().get_extension_mut::<slots::Journal>()
                        .map(|j| std::mem::take(&mut j.events)).unwrap_or_default(),
                    status: VmStatus::Success(output),
                    fuel_consumed: fuel_consumed.saturating_sub(refund),
                    write_batch: Some(commit.batch),
                    emitted_value_total: commit.emitted_value_total,
                    legacy_root_emitted_total: commit.legacy_root_emitted_total,
                    custody_emitted_total: commit.custody_emitted_total,
                    vesting_forwarded_total: commit.vesting_forwarded_total,
                    vesting_claimed_by_contract: commit.vesting_claimed_by_contract,
                    custody_accepted_amount: commit.custody_accepted_amount,
                    custody_burned: commit.custody_burned,
                    mode_b_custody_burned: commit.mode_b_custody_burned,
                    sponsor_custody_funded: commit.sponsor_custody_funded,
                    sponsor_custody_reclaimed: commit.sponsor_custody_reclaimed,
                    deferred_wallet_prepaid_fort: commit.deferred_wallet_prepaid_fort,
                    deferred_custody_prepaid_fort: commit.deferred_custody_prepaid_fort,
                    deferred_cancelled_fort: commit.deferred_cancelled_fort,
                    touched_deferred_queue: commit.touched_deferred_queue,
                    scheduled_deferred_count: commit.scheduled_deferred_count,
                    custody_final_balance: commit.custody_final_balance,
                    custody_final_balances: commit.custody_final_balances,
                })
            }
            Ok(Err(mut reason)) => {
                // `[HIGH-01]` Cap revert reason length so malicious contracts cannot bloat TxReceipt.status
                const MAX_REVERT_REASON_BYTES: usize = 1_024;
                if reason.len() > MAX_REVERT_REASON_BYTES {
                    let mut end = MAX_REVERT_REASON_BYTES;
                    while !reason.is_char_boundary(end) {
                        end = end.saturating_sub(1);
                    }
                    reason.truncate(end);
                }
                let touched_deferred = store
                    .data()
                    .get_extension::<ContractCallState>()
                    .is_some_and(|st| st.overlay.touched_deferred_queue());
                Ok(VmExecutionResult::failed_with_deferred_touch(
                    VmStatus::Reverted(reason),
                    fuel_consumed,
                    touched_deferred,
                ))
            }
            Err(err) => {
                // `[FORLICA-015]` `[SOLID-002]` Propagate typed pooling exhaustion and storage I/O
                // errors as fatal `Err(anyhow::Error)` — NEVER commit them as guest `VmStatus::Trapped`!
                if let Some(fatal) = extract_fatal_vm_error(&err) {
                    return Err(fatal);
                }
                let touched_deferred = store
                    .data()
                    .get_extension::<ContractCallState>()
                    .is_some_and(|st| st.overlay.touched_deferred_queue());
                let (is_oof, code) = classify_guest_trap(&err, store.data().out_of_fuel);
                let status = if is_oof {
                    VmStatus::OutOfFuel
                } else {
                    VmStatus::Trapped(code.to_string())
                };
                Ok(VmExecutionResult::failed_with_deferred_touch(
                    status,
                    fuel_consumed,
                    touched_deferred,
                ))
            }
        }
    }

    /// Executes an inline `FIP-117` deferred frame (`timestamp <= block.timestamp`) inside the
    /// active transaction's overlay and gas meter, authorizing ONLY `authorized_opcode`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn execute_deferred_inline_frame(
        &self,
        code_hash: [u8; 32],
        component_bytes: &[u8],
        inline_ctx: ChainCallContext,
        payload: Vec<u8>,
        gas_limit: u64,
        mut overlay: TxOverlay,
        journal: Option<slots::Journal>,
        delegate_depth: u8,
        authorized_opcode: u32,
        read_only: bool,
        deferred_phase_funding: bool,
        deferred_inline_depth: u8,
    ) -> Result<(
        std::result::Result<Vec<u8>, String>,
        TxOverlay,
        Option<slots::Journal>,
        u64,
        bool,
    )> {
        let cached = match self.compile_and_cache(code_hash, component_bytes) {
            Ok(c) => c,
            Err(e) => {
                return Ok((
                    Err(format!("FIP-117 inline defer compilation failed: {e}")),
                    overlay,
                    journal,
                    0,
                    false,
                ));
            }
        };

        let target_addr = inline_ctx.contract_address;
        let snapshot_clone = overlay.snapshot().clone();
        let vm_clone = self.clone();
        let mut store = match self.supervisor.build_chain_store(gas_limit, |_| {}) {
            Ok(mut s) => {
                s.set_hostcall_fuel(MAX_HOSTCALL_LIFT_BYTES);
                s
            }
            Err(e) => {
                return Ok((
                    Err(format!("FIP-117 inline defer store init failed: {e}")),
                    overlay,
                    journal,
                    0,
                    false,
                ));
            }
        };

        let frame_save = overlay.push_call_frame(target_addr, 0, None, read_only);
        store.data_mut().insert_extension(ContractCallState {
            ctx: inline_ctx,
            overlay,
            delegate_depth,
            v8_features: self.v8_features,
            v9_fip114_l2: self.v9_fip114_l2,
            v11_fip115: self.v11_fip115,
            v12_clone_init: self.v12_clone_init,
            v13_l3_composability: self.v13_l3_composability,
            v15_features: self.v15_features,
            v16_features: self.v16_features,
            v17_features: self.v17_features,
            v18_features: self.v18_features,
            protocol_version: self.protocol_version,
            chain_id: self.chain_id,
            genesis_hash: self.genesis_hash,
            is_init_frame: false,
            vm_handle: Some(vm_clone),
            storage_mode: cached.storage_mode,
            in_deferred_context: true,
            deferred_phase_funding,
            deferred_authorized_opcode: Some(authorized_opcode),
            deferred_opcode_entered: false,
            deferred_inline_depth,
        });
        if let Some(j) = journal {
            store.data_mut().insert_extension(j);
        } else if self.slot_storage {
            store.data_mut().insert_extension(slots::Journal::with_root(target_addr));
        }

        let instance = match cached.instance_pre.instantiate_async(&mut store).await {
            Ok(inst) => inst,
            Err(err) => {
                if is_instantiate_pool_error(&err) {
                    return Err(anyhow::Error::new(PoolExhaustedError(format!(
                        "inline defer instantiate: {err:#}"
                    ))));
                }
                if let Some(fatal) = extract_fatal_vm_error(&err) {
                    return Err(fatal);
                }
                let remaining = store.get_fuel().unwrap_or(0);
                let fuel_used = gas_limit.saturating_sub(remaining);
                let mut out_overlay = std::mem::replace(
                    &mut store
                        .data_mut()
                        .get_extension_mut::<ContractCallState>()
                        .expect("ContractCallState present")
                        .overlay,
                    TxOverlay::new(target_addr, snapshot_clone),
                );
                out_overlay.pop_call_frame(frame_save);
                let out_journal = store.data().get_extension::<slots::Journal>().cloned();
                let (is_oof, code) = classify_guest_trap(&err, store.data().out_of_fuel);
                return Ok((
                    Err(code.to_string()),
                    out_overlay,
                    out_journal,
                    fuel_used,
                    is_oof,
                ));
            }
        };

        let exec_res: wasmtime::Result<std::result::Result<Vec<u8>, String>> = async {
            if let Ok(func) = instance
                .get_typed_func::<(Vec<u8>,), (std::result::Result<Vec<u8>, String>,)>(
                    &mut store,
                    "execute",
                )
            {
                let (res,) = func.call_async(&mut store, (payload,)).await?;
                Ok(res)
            } else {
                Err(wasmtime::Error::new(HostTrapError::new(
                    HostTrapCode::HostError,
                    "FIP-117 deferred target does not export `execute`",
                )))
            }
        }
        .await;

        let remaining = store.get_fuel().unwrap_or(0);
        let fuel_used = gas_limit.saturating_sub(remaining);
        let mut out_overlay = std::mem::replace(
            &mut store
                .data_mut()
                .get_extension_mut::<ContractCallState>()
                .expect("ContractCallState present")
                .overlay,
            TxOverlay::new(target_addr, snapshot_clone),
        );
        out_overlay.pop_call_frame(frame_save);
        let out_journal = store.data().get_extension::<slots::Journal>().cloned();

        Ok(match exec_res {
            Ok(Ok(bytes)) => (Ok(bytes), out_overlay, out_journal, fuel_used, false),
            Ok(Err(reason)) => (Err(reason), out_overlay, out_journal, fuel_used, false),
            Err(err) => {
                if let Some(fatal) = extract_fatal_vm_error(&err) {
                    return Err(fatal);
                }
                let (is_oof, code) = classify_guest_trap(&err, store.data().out_of_fuel);
                (Err(code.to_string()), out_overlay, out_journal, fuel_used, is_oof)
            }
        })
    }

    /// Executes a single Phase 0 `FIP-117` consensus deferred execution entry back-to-back:
    /// optional guard in VM-enforced `view` (`read_only = true`) context followed immediately
    /// (with zero intervening state transitions) by the body in `external` context.
    pub async fn execute_deferred_entry(
        &self,
        entry: &fort_state::DeferredExecution,
        block_height: u64,
        block_timestamp: u64,
        snapshot: StateSnapshot,
    ) -> Result<DeferredVmResult> {
        anyhow::ensure!(
            self.v15_features,
            "FIP-117 deferred execution requires protocol version >= 15"
        );
        let failed = |guard_executed, guard_passed, body_executed, revert_reason, fuel_consumed| {
            DeferredVmResult {
                guard_executed,
                guard_passed,
                body_executed,
                body_succeeded: false,
                revert_reason,
                fuel_consumed,
                events: vec![],
                write_batch: None,
                emitted_value_total: 0,
                legacy_root_emitted_total: 0,
                custody_emitted_total: 0,
                vesting_forwarded_total: 0,
                vesting_claimed_by_contract: BTreeMap::new(),
                custody_burned: 0,
                mode_b_custody_burned: 0,
                sponsor_custody_funded: 0,
                sponsor_custody_reclaimed: 0,
                deferred_custody_prepaid_fort: 0,
                deferred_cancelled_fort: 0,
                scheduled_deferred_count: 0,
                custody_final_balances: BTreeMap::new(),
            }
        };

        let _slot_permit = self
            .slot_semaphore
            .acquire()
            .await
            .map_err(|_| anyhow::anyhow!("VM slot semaphore closed"))?;

        let effective_contract = entry.effective_contract;
        let acct = snapshot.get_account(&effective_contract)?;
        let Some(code_hash) = acct.code_hash else {
            return Ok(failed(
                false,
                false,
                false,
                Some("effective contract has no deployed code".to_string()),
                0,
            ));
        };
        let Some(component_bytes) = snapshot.get_code(&code_hash)? else {
            return Ok(failed(
                false,
                false,
                false,
                Some("effective contract code bytes missing".to_string()),
                0,
            ));
        };
        let cached = match self.compile_and_cache(code_hash, &component_bytes) {
            Ok(c) => c,
            Err(e) => {
                return Ok(failed(
                    false,
                    false,
                    false,
                    Some(format!("effective contract compilation failed: {e}")),
                    0,
                ));
            }
        };

        let base_ctx = ChainCallContext {
            block_height,
            block_timestamp,
            tx_hash: entry.defer_id,
            caller_tag: effective_contract.0,
            contract_address: effective_contract,
            attached_value_commitment: [0u8; 32],
            disclosed_value: None,
            has_mode_b_deposit: false,
        };

        let mut guard_executed = false;
        let mut guard_passed = true;
        let mut guard_fuel_used = 0u64;

        // 1. Optional Guard (`read_only = true` view context)
        if let Some(guard_op) = entry.guard_opcode {
            guard_executed = true;
            let mut g_payload = Vec::with_capacity(4 + entry.parameters.len());
            g_payload.extend_from_slice(&guard_op.to_be_bytes());
            g_payload.extend_from_slice(&entry.parameters);

            let mut guard_overlay =
                TxOverlay::new_scoped(effective_contract, snapshot.clone(), AccessScope::Unrestricted, 0)
                    .with_fip115_context(0, true)
                    .with_fip115_active(self.v11_fip115)
                    .with_deferred_context(self.chain_id, entry.defer_id, block_height);
            let _save = guard_overlay.push_call_frame(effective_contract, 0, None, true);

            let vm_clone = self.clone();
            let storage_mode = cached.storage_mode;
            let mut g_store = self
                .supervisor
                .build_chain_store(entry.gas_limit, |state| {
                    state.insert_extension(ContractCallState {
                        ctx: base_ctx.clone(),
                        overlay: guard_overlay,
                        delegate_depth: 0,
                        v8_features: self.v8_features,
                        v9_fip114_l2: self.v9_fip114_l2,
                        v11_fip115: self.v11_fip115,
                        v12_clone_init: self.v12_clone_init,
                        v13_l3_composability: self.v13_l3_composability,
                        v15_features: self.v15_features,
                        v16_features: self.v16_features,
                        v17_features: self.v17_features,
                        v18_features: self.v18_features,
                        protocol_version: self.protocol_version,
                        chain_id: self.chain_id,
                        genesis_hash: self.genesis_hash,
                        is_init_frame: false,
                        vm_handle: Some(vm_clone),
                        storage_mode,
                        in_deferred_context: true,
                        deferred_phase_funding: true,
                        deferred_authorized_opcode: Some(guard_op),
                        deferred_opcode_entered: false,
                        deferred_inline_depth: 0,
                    });
                    if self.slot_storage {
                        state.insert_extension(slots::Journal::with_root(effective_contract));
                    }
                })
                .context("failed to build deferred guard chain store")?;
            g_store.set_hostcall_fuel(MAX_HOSTCALL_LIFT_BYTES);

            let g_inst = match cached.instance_pre.instantiate_async(&mut g_store).await {
                Ok(inst) => inst,
                Err(err) => {
                    if is_instantiate_pool_error(&err) {
                        return Err(anyhow::Error::new(PoolExhaustedError(format!(
                            "deferred guard instantiate: {err:#}"
                        ))));
                    }
                    if let Some(fatal) = extract_fatal_vm_error(&err) {
                        return Err(fatal);
                    }
                    let used = entry.gas_limit.saturating_sub(g_store.get_fuel().unwrap_or(0));
                    let (_is_oof, code) = classify_guest_trap(&err, g_store.data().out_of_fuel);
                    return Ok(failed(true, false, false, Some(code.to_string()), used));
                }
            };

            let g_exec: wasmtime::Result<std::result::Result<Vec<u8>, String>> = async {
                if let Ok(func) = g_inst
                    .get_typed_func::<(Vec<u8>,), (std::result::Result<Vec<u8>, String>,)>(
                        &mut g_store,
                        "execute",
                    )
                {
                    let (res,) = func.call_async(&mut g_store, (g_payload,)).await?;
                    Ok(res)
                } else {
                    Err(wasmtime::Error::new(HostTrapError::new(
                        HostTrapCode::HostError,
                        "deferred contract does not export `execute`",
                    )))
                }
            }
            .await;

            let guard_ret_copy = host::host_copy_fuel(match &g_exec {
                Ok(Ok(out)) => out.len(),
                Ok(Err(reason)) => reason.len(),
                Err(_) => 0,
            });
            let guard_fuel_unclamped = entry
                .gas_limit
                .saturating_sub(g_store.get_fuel().unwrap_or(0))
                .saturating_add(guard_ret_copy);
            guard_fuel_used = guard_fuel_unclamped.min(entry.gas_limit);
            if guard_fuel_unclamped > entry.gas_limit {
                return Ok(failed(
                    true,
                    false,
                    false,
                    Some("out of fuel".to_string()),
                    entry.gas_limit,
                ));
            }

            match g_exec {
                Ok(Ok(out)) if out.as_slice() == [1u8] => {
                    guard_passed = true;
                }
                Ok(Ok(out)) if out.as_slice() == [0u8] => {
                    return Ok(failed(true, false, false, None, guard_fuel_used));
                }
                Ok(Ok(_)) => {
                    return Ok(failed(
                        true,
                        false,
                        false,
                        Some("deferred guard returned non-boolean output".to_string()),
                        guard_fuel_used,
                    ));
                }
                Ok(Err(mut reason)) => {
                    const MAX_REVERT_REASON_BYTES: usize = 1_024;
                    if reason.len() > MAX_REVERT_REASON_BYTES {
                        let mut end = MAX_REVERT_REASON_BYTES;
                        while !reason.is_char_boundary(end) {
                            end = end.saturating_sub(1);
                        }
                        reason.truncate(end);
                    }
                    return Ok(failed(true, false, false, Some(reason), guard_fuel_used));
                }
                Err(err) => {
                    if let Some(fatal) = extract_fatal_vm_error(&err) {
                        return Err(fatal);
                    }
                    let (_is_oof, code) = classify_guest_trap(&err, g_store.data().out_of_fuel);
                    return Ok(failed(
                        true,
                        false,
                        false,
                        Some(code.to_string()),
                        guard_fuel_used,
                    ));
                }
            }
        }

        // 2. Body (`external` context) immediately after guard with ZERO intervening state transitions.
        let body_gas_limit = entry.gas_limit.saturating_sub(guard_fuel_used);
        if body_gas_limit == 0 {
            return Ok(failed(
                guard_executed,
                guard_passed,
                true,
                Some("out of fuel".to_string()),
                entry.gas_limit,
            ));
        }

        let mut b_payload = Vec::with_capacity(4 + entry.parameters.len());
        b_payload.extend_from_slice(&entry.body_opcode.to_be_bytes());
        b_payload.extend_from_slice(&entry.parameters);

        let body_overlay = TxOverlay::new_scoped(
            effective_contract,
            snapshot,
            AccessScope::Unrestricted,
            acct.balance,
        )
        .with_fip115_context(0, true)
        .with_fip115_active(self.v11_fip115)
        .with_deferred_context(self.chain_id, entry.defer_id, block_height)
        .with_v16_deferred_hardening(self.v16_features)
        .with_v17_deferred_hardening(self.v17_features);

        let vm_clone = self.clone();
        let storage_mode = cached.storage_mode;
        let mut b_store = self
            .supervisor
            .build_chain_store(body_gas_limit, |state| {
                state.insert_extension(ContractCallState {
                    ctx: base_ctx,
                    overlay: body_overlay,
                    delegate_depth: 0,
                    v8_features: self.v8_features,
                    v9_fip114_l2: self.v9_fip114_l2,
                    v11_fip115: self.v11_fip115,
                    v12_clone_init: self.v12_clone_init,
                    v13_l3_composability: self.v13_l3_composability,
                    v15_features: self.v15_features,
            v16_features: self.v16_features,
                    v17_features: self.v17_features,
                    v18_features: self.v18_features,
                    protocol_version: self.protocol_version,
                    chain_id: self.chain_id,
                    genesis_hash: self.genesis_hash,
                    is_init_frame: false,
                    vm_handle: Some(vm_clone),
                    storage_mode,
                    in_deferred_context: true,
                    deferred_phase_funding: true,
                    deferred_authorized_opcode: Some(entry.body_opcode),
                    deferred_opcode_entered: false,
                    deferred_inline_depth: 0,
                });
                if self.slot_storage {
                    state.insert_extension(slots::Journal::with_root(effective_contract));
                }
            })
            .context("failed to build deferred body chain store")?;
        b_store.set_hostcall_fuel(MAX_HOSTCALL_LIFT_BYTES);

        let b_inst = match cached.instance_pre.instantiate_async(&mut b_store).await {
            Ok(inst) => inst,
            Err(err) => {
                if is_instantiate_pool_error(&err) {
                    return Err(anyhow::Error::new(PoolExhaustedError(format!(
                        "deferred body instantiate: {err:#}"
                    ))));
                }
                if let Some(fatal) = extract_fatal_vm_error(&err) {
                    return Err(fatal);
                }
                let body_used = body_gas_limit.saturating_sub(b_store.get_fuel().unwrap_or(0));
                let total_used = guard_fuel_used.saturating_add(body_used).min(entry.gas_limit);
                let (_is_oof, code) = classify_guest_trap(&err, b_store.data().out_of_fuel);
                return Ok(failed(
                    guard_executed,
                    guard_passed,
                    true,
                    Some(code.to_string()),
                    total_used,
                ));
            }
        };

        let b_exec: wasmtime::Result<std::result::Result<Vec<u8>, String>> = async {
            if let Ok(func) = b_inst
                .get_typed_func::<(Vec<u8>,), (std::result::Result<Vec<u8>, String>,)>(
                    &mut b_store,
                    "execute",
                )
            {
                let (res,) = func.call_async(&mut b_store, (b_payload,)).await?;
                Ok(res)
            } else {
                Err(wasmtime::Error::new(HostTrapError::new(
                    HostTrapCode::HostError,
                    "deferred contract does not export `execute`",
                )))
            }
        }
        .await;

        let body_ret_copy = host::host_copy_fuel(match &b_exec {
            Ok(Ok(out)) => out.len(),
            Ok(Err(reason)) => reason.len(),
            Err(_) => 0,
        });
        let body_fuel_unclamped = body_gas_limit
            .saturating_sub(b_store.get_fuel().unwrap_or(0))
            .saturating_add(body_ret_copy);
        let body_fuel_raw = body_fuel_unclamped.min(body_gas_limit);
        if body_fuel_unclamped > body_gas_limit {
            return Ok(failed(
                guard_executed,
                guard_passed,
                true,
                Some("out of fuel".to_string()),
                entry.gas_limit,
            ));
        }
        match b_exec {
            Ok(Ok(out)) => {
                if out.len() > MAX_RETURN_DATA_BYTES {
                    let total_used = guard_fuel_used
                        .saturating_add(body_fuel_raw)
                        .min(entry.gas_limit);
                    return Ok(failed(
                        guard_executed,
                        guard_passed,
                        true,
                        Some(format!(
                            "return data size {} exceeds limit {}",
                            out.len(),
                            MAX_RETURN_DATA_BYTES
                        )),
                        total_used,
                    ));
                }
                let events = b_store
                    .data_mut()
                    .get_extension_mut::<slots::Journal>()
                    .map(|j| std::mem::take(&mut j.events))
                    .unwrap_or_default();
                let overlay = std::mem::replace(
                    &mut b_store
                        .data_mut()
                        .get_extension_mut::<ContractCallState>()
                        .expect("ContractCallState present")
                        .overlay,
                    TxOverlay::new(
                        effective_contract,
                        StateSnapshot::from_provider(Arc::new(
                            fort_state::MemoryStateProvider::new(),
                        )),
                    ),
                );
                let commit = overlay.into_write_batch_with_custody();
                let refund_base = if self.v17_features {
                    body_fuel_raw.saturating_sub(commit.deferred_surcharge_fuel)
                } else {
                    body_fuel_raw
                };
                let refund = b_store
                    .data()
                    .get_extension::<slots::Journal>()
                    .map_or(0, |j| j.refund(refund_base));
                let body_fuel_net = body_fuel_raw.saturating_sub(refund);
                let total_used = guard_fuel_used
                    .saturating_add(body_fuel_net)
                    .min(entry.gas_limit);
                Ok(DeferredVmResult {
                    guard_executed,
                    guard_passed,
                    body_executed: true,
                    body_succeeded: true,
                    revert_reason: None,
                    fuel_consumed: total_used,
                    events,
                    write_batch: Some(commit.batch),
                    emitted_value_total: commit.emitted_value_total,
                    legacy_root_emitted_total: commit.legacy_root_emitted_total,
                    custody_emitted_total: commit.custody_emitted_total,
                    vesting_forwarded_total: commit.vesting_forwarded_total,
                    vesting_claimed_by_contract: commit.vesting_claimed_by_contract,
                    custody_burned: commit.custody_burned,
                    mode_b_custody_burned: commit.mode_b_custody_burned,
                    sponsor_custody_funded: commit.sponsor_custody_funded,
                    sponsor_custody_reclaimed: commit.sponsor_custody_reclaimed,
                    deferred_custody_prepaid_fort: commit.deferred_custody_prepaid_fort,
                    deferred_cancelled_fort: commit.deferred_cancelled_fort,
                    scheduled_deferred_count: commit.scheduled_deferred_count,
                    custody_final_balances: commit.custody_final_balances,
                })
            }
            Ok(Err(mut reason)) => {
                const MAX_REVERT_REASON_BYTES: usize = 1_024;
                if reason.len() > MAX_REVERT_REASON_BYTES {
                    let mut end = MAX_REVERT_REASON_BYTES;
                    while !reason.is_char_boundary(end) {
                        end = end.saturating_sub(1);
                    }
                    reason.truncate(end);
                }
                let total_used = guard_fuel_used
                    .saturating_add(body_fuel_raw)
                    .min(entry.gas_limit);
                Ok(failed(
                    guard_executed,
                    guard_passed,
                    true,
                    Some(reason),
                    total_used,
                ))
            }
            Err(err) => {
                if let Some(fatal) = extract_fatal_vm_error(&err) {
                    return Err(fatal);
                }
                let total_used = guard_fuel_used
                    .saturating_add(body_fuel_raw)
                    .min(entry.gas_limit);
                let (_is_oof, code) = classify_guest_trap(&err, b_store.data().out_of_fuel);
                Ok(failed(
                    guard_executed,
                    guard_passed,
                    true,
                    Some(code.to_string()),
                    total_used,
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fort_crypto::Address;
    use fort_state::{MemoryStateProvider, StateProvider};

    #[tokio::test]
    async fn rejects_float_contract_and_runs_integer_contract_deterministically() {
        let vm = FortVm::with_defaults().unwrap();

        let bad_wat = br#"
        (module
          (memory (export "memory") 1 2)
          (func (export "run")
            f64.const 3.14
            drop))
        "#;
        assert!(vm.prepare_contract(bad_wat).is_err());

        // On-chain deploy rejects raw WAT text (`[M-03]`).
        let good_wat = br#"
        (module
          (memory (export "memory") 1 2)
          (func (export "run")
            (local $i i64)
            (local $sum i64)
            (loop $l
              (local.set $sum (i64.add (local.get $sum) (local.get $i)))
              (local.set $i (i64.add (local.get $i) (i64.const 1)))
              (br_if $l (i64.lt_u (local.get $i) (i64.const 50))))))
        "#;
        assert!(vm.prepare_contract_onchain(good_wat).is_err());

        let prepared = vm.prepare_contract(good_wat).unwrap();
        assert!(vm.is_cached(&prepared.code_hash));
        assert!(!prepared.cwasm_bytes.is_empty());

        let provider = Arc::new(MemoryStateProvider::new());
        let snap = StateSnapshot::from_provider(provider);
        let ctx = ChainCallContext {
            block_height: 1,
            block_timestamp: 1_700_000_000_000,
            tx_hash: [0x01; 32],
            caller_tag: [0x11; 32],
            contract_address: Address([0x22; 32]),
            attached_value_commitment: [0u8; 32],
            disclosed_value: None,
            has_mode_b_deposit: false,
        };

        let r1 = vm
            .execute_contract(
                prepared.code_hash,
                &prepared.component_bytes,
                ctx.clone(),
                vec![],
                1_000_000,
                snap.clone(),
                AccessScope::Unrestricted,
                0,
            )
            .await
            .unwrap();
        let r2 = vm
            .execute_contract(
                prepared.code_hash,
                &prepared.component_bytes,
                ctx,
                vec![],
                1_000_000,
                snap,
                AccessScope::Unrestricted,
                0,
            )
            .await
            .unwrap();

        assert!(r1.status.is_success());
        assert_eq!(r1.fuel_consumed, r2.fuel_consumed);
        assert!(r1.fuel_consumed > 0);
    }

    #[tokio::test]
    async fn out_of_fuel_returns_none_write_batch() {
        let vm = FortVm::with_defaults().unwrap();
        let infinite_wat = br#"
        (module
          (memory (export "memory") 1 2)
          (func (export "run")
            (loop $inf
              br $inf)))
        "#;
        let prepared = vm.prepare_contract(infinite_wat).unwrap();
        let provider = Arc::new(MemoryStateProvider::new());
        let ctx = ChainCallContext {
            block_height: 1,
            block_timestamp: 1_700_000_000_000,
            tx_hash: [0x02; 32],
            caller_tag: [0x33; 32],
            contract_address: Address([0x44; 32]),
            attached_value_commitment: [0u8; 32],
            disclosed_value: None,
            has_mode_b_deposit: false,
        };

        let res = vm
            .execute_contract(
                prepared.code_hash,
                &prepared.component_bytes,
                ctx,
                vec![],
                50_000,
                StateSnapshot::from_provider(provider.clone()),
                AccessScope::Unrestricted,
                0,
            )
            .await
            .unwrap();

        assert_eq!(res.status, VmStatus::OutOfFuel);
        assert!(res.write_batch.is_none());
        assert!(res.fuel_consumed > 0);
        assert_eq!(
            provider.get_storage(&Address([0x44; 32]), b"any").unwrap(),
            None
        );
    }

    #[test]
    fn vm_c01_h03_semaphore_reserves_delegate_depth_and_stark_cap_matches_outer_seal() {
        assert_eq!(MAX_STARK_PROOF_BYTES, 512 * 1024 + 256);
        assert!(MAX_STARK_PROOF_BYTES >= 278_520);
        let vm = FortVm::with_v8_defaults().unwrap();
        assert_eq!(vm.state_fuel().emit_note_cost, 40_000);
        // Top-level semaphore permits are capped so every concurrent top-level call
        // has `MAX_DELEGATE_DEPTH + 1` exclusive pool slots reserved (`[VM-C01]`).
        let permits = vm.slot_semaphore.available_permits();
        assert!(permits >= 1);
        assert!(permits * ((MAX_DELEGATE_DEPTH as usize) + 1) <= 1024);
    }
}
