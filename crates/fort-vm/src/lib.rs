//! Deterministic integer-only Chain Mode VM (`fort-vm`) built on `solid-core` + `solid-pkg`.
//!
//! Features:
//! - Integer-only validation gate via `solid_core::validate_chain_wasm` (rejects `f32.*`, `f64.*`,
//!   float locals/globals/params, SIMD/relaxed-SIMD, threads, unbounded memory, oversized bytecode)
//! - Zero-JIT hot path: precompiles validated `.wasm` / `.wat` / `.solid` contracts once to `.cwasm`
//!   and caches `InstancePre<WorkerState>` across pooled Wasmtime slots
//! - Zero ambient authority: exposes ONLY `solid:chain-state`, `solid:crypto-pq`, and `solid:chain-ctx`
//! - Atomic revert-on-trap & revert-on-OutOfFuel semantics while preserving exact `fuel_consumed`

pub mod host;

pub use host::{ChainCallContext, ContractCallState, FortHostExtension};

use anyhow::{Context, Result};
use fort_crypto::{sha3_256, PqFuelSchedule};
use fort_state::{StateFuelSchedule, StateSnapshot, StateWriteBatch, TxOverlay};
use serde::{Deserialize, Serialize};
use solid_core::{ChainConfig, SolidEngine, Supervisor, WorkerState};
use solid_pkg::{SolidArtifact, SOLID_MAGIC};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use wasmtime::component::{Component, InstancePre};
use wasmtime::Trap;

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
    /// Contract trapped (e.g., `unreachable`, integer divide-by-zero, OOB memory). Reverted; gas still paid.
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
    pub status: VmStatus,
    pub fuel_consumed: u64,
    /// `Some(batch)` iff `status.is_success()`, `None` on revert / trap / OutOfFuel.
    pub write_batch: Option<StateWriteBatch>,
}

/// Deterministic integer-only smart-contract VM wrapping `solid-core`'s Chain Mode.
#[derive(Clone)]
pub struct FortVm {
    engine: SolidEngine,
    supervisor: Supervisor,
    host_ext: FortHostExtension,
    cache: Arc<RwLock<HashMap<[u8; 32], Arc<CachedContract>>>>,
}

impl FortVm {
    pub fn new(
        chain_config: ChainConfig,
        state_fuel: StateFuelSchedule,
        pq_fuel: PqFuelSchedule,
    ) -> Result<Self> {
        let engine = SolidEngine::new_chain_mode(chain_config)
            .context("failed to initialize solid-core Chain Mode engine")?;
        let supervisor =
            Supervisor::new_chain(engine.clone()).context("failed to create Chain Mode supervisor")?;
        let host_ext = FortHostExtension {
            state_fuel,
            pq_fuel,
        };
        supervisor.add_extension(Arc::new(host_ext.clone()));

        Ok(Self {
            engine,
            supervisor,
            host_ext,
            cache: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    pub fn with_defaults() -> Result<Self> {
        Self::new(
            ChainConfig::default(),
            StateFuelSchedule::default(),
            PqFuelSchedule::default(),
        )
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

    /// Decodes a `.solid` envelope, `.wasm` component/module, or `.wat` text, enforces the
    /// integer-only + bounded-memory validation gate, precompiles once to `.cwasm`, and caches
    /// the resulting `InstancePre` for zero-JIT pooled execution.
    pub fn prepare_contract(&self, input: &[u8]) -> Result<PreparedContract> {
        let component_bytes = if input.len() >= SOLID_MAGIC.len() && &input[..SOLID_MAGIC.len()] == SOLID_MAGIC {
            let artifact = SolidArtifact::from_bytes(input)
                .context("failed to decode .solid contract envelope")?;
            artifact.component_bytes
        } else {
            // Parses `.wat` or `.wasm` and wraps core modules into a `wasip2` Component if needed.
            let artifact = SolidArtifact::build_from_bytes(input, "fort-contract", None, None)
                .context("failed to parse contract .wat/.wasm into Solid component")?;
            artifact.component_bytes
        };

        // 1. Enforce deterministic integer-only & bounded-memory validation gate!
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
        if let Some(existing) = self.cache.read().unwrap().get(&code_hash) {
            return Ok(existing.clone());
        }

        // Compile & serialize `.cwasm` once, then deserialize via the pooled engine for hot path.
        let compiled = self
            .engine
            .compile_chain_component(component_bytes)
            .context("chain mode component compilation failed")?;
        let cwasm_bytes = self
            .engine
            .serialize_component(&compiled)
            .context("failed to serialize .cwasm precompiled artifact")?;

        // SAFETY: `cwasm_bytes` was just produced by `self.engine.serialize_component`.
        let hot_component: Component = unsafe {
            self.engine
                .deserialize_component(&cwasm_bytes)
                .context("failed to deserialize .cwasm artifact")?
        };

        let linker = self
            .supervisor
            .build_chain_linker()
            .context("failed to build zero-ambient-authority chain linker")?;
        let instance_pre = linker
            .instantiate_pre(&hot_component)
            .map_err(|e| anyhow::anyhow!("failed to pre-instantiate component against chain host interfaces: {e}"))?;

        let entry = Arc::new(CachedContract {
            instance_pre,
            cwasm_bytes,
        });
        self.cache.write().unwrap().insert(code_hash, entry.clone());
        Ok(entry)
    }

    /// Returns whether `code_hash` is already warm in the `.cwasm` cache.
    pub fn is_cached(&self, code_hash: &[u8; 32]) -> bool {
        self.cache.read().unwrap().contains_key(code_hash)
    }

    /// Executes a deployed contract deterministically in an isolated pooled Wasmtime slot.
    ///
    /// - On success: returns `VmStatus::Success(output)` and `Some(StateWriteBatch)`.
    /// - On revert, `OutOfFuel`, or trap: discards `TxOverlay` (zero state mutations!) and
    ///   returns `write_batch: None` along with exact `fuel_consumed` so gas is still deducted.
    pub async fn execute_contract(
        &self,
        code_hash: [u8; 32],
        component_bytes: &[u8],
        ctx: ChainCallContext,
        payload: Vec<u8>,
        gas_limit: u64,
        snapshot: StateSnapshot,
    ) -> Result<VmExecutionResult> {
        let cached = self.compile_and_cache(code_hash, component_bytes)?;
        let contract_addr = ctx.contract_address;
        let overlay = TxOverlay::new(contract_addr, snapshot);

        let mut store = self
            .supervisor
            .build_chain_store(gas_limit, |state| {
                state.insert_extension(ContractCallState { ctx, overlay });
            })
            .context("failed to build isolated chain store")?;

        let exec_res: wasmtime::Result<std::result::Result<Vec<u8>, String>> = async {
            let instance = cached.instance_pre.instantiate_async(&mut store).await?;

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
                Err(wasmtime::Error::msg(
                    "contract component exports neither `execute` nor `run`",
                ))
            }
        }
        .await;

        let remaining = store.get_fuel().unwrap_or(0);
        let fuel_consumed = gas_limit.saturating_sub(remaining);

        match exec_res {
            Ok(Ok(output)) => {
                // Extract & commit the transaction's state overlay.
                let overlay = std::mem::replace(
                    &mut store
                        .data_mut()
                        .get_extension_mut::<ContractCallState>()
                        .expect("ContractCallState present")
                        .overlay,
                    TxOverlay::new(
                        contract_addr,
                        StateSnapshot::from_provider(Arc::new(fort_state::MemoryStateProvider::new())),
                    ),
                );
                Ok(VmExecutionResult {
                    status: VmStatus::Success(output),
                    fuel_consumed,
                    write_batch: Some(overlay.into_write_batch()),
                })
            }
            Ok(Err(reason)) => {
                // Explicit revert: drop overlay (no state writes committed), charge fuel.
                Ok(VmExecutionResult {
                    status: VmStatus::Reverted(reason),
                    fuel_consumed,
                    write_batch: None,
                })
            }
            Err(err) => {
                // Trap or OutOfFuel: drop overlay (no state writes committed), charge fuel.
                let status = if store.data().out_of_fuel {
                    VmStatus::OutOfFuel
                } else if let Some(trap) = err.downcast_ref::<Trap>() {
                    match trap {
                        Trap::OutOfFuel => VmStatus::OutOfFuel,
                        other => VmStatus::Trapped(other.to_string()),
                    }
                } else {
                    let msg = err.to_string();
                    if msg.contains("all fuel consumed") || msg.contains("OutOfFuel") {
                        VmStatus::OutOfFuel
                    } else {
                        VmStatus::Trapped(msg)
                    }
                };
                Ok(VmExecutionResult {
                    status,
                    fuel_consumed,
                    write_batch: None,
                })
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

        // 1. Float contract MUST be rejected at deploy/prepare time.
        let bad_wat = br#"
        (module
          (memory (export "memory") 1 2)
          (func (export "run")
            f64.const 3.14
            drop))
        "#;
        assert!(vm.prepare_contract(bad_wat).is_err());

        // 2. Integer-only contract succeeds, caches .cwasm, and produces identical fuel twice!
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
        let prepared = vm.prepare_contract(good_wat).unwrap();
        assert!(vm.is_cached(&prepared.code_hash));
        assert!(!prepared.cwasm_bytes.is_empty());

        let provider = Arc::new(MemoryStateProvider::new());
        let snap = StateSnapshot::from_provider(provider);
        let ctx = ChainCallContext {
            block_height: 1,
            block_timestamp: 1_700_000_000_000,
            caller_tag: [0x11; 32],
            contract_address: Address([0x22; 32]),
            attached_value_commitment: [0u8; 32],
            disclosed_value: None,
        };

        let r1 = vm
            .execute_contract(
                prepared.code_hash,
                &prepared.component_bytes,
                ctx.clone(),
                vec![],
                1_000_000,
                snap.clone(),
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
            caller_tag: [0x33; 32],
            contract_address: Address([0x44; 32]),
            attached_value_commitment: [0u8; 32],
            disclosed_value: None,
        };

        let res = vm
            .execute_contract(
                prepared.code_hash,
                &prepared.component_bytes,
                ctx,
                vec![],
                50_000,
                StateSnapshot::from_provider(provider.clone()),
            )
            .await
            .unwrap();

        assert_eq!(res.status, VmStatus::OutOfFuel);
        assert!(res.write_batch.is_none());
        assert!(res.fuel_consumed > 0);
        // Provider state untouched!
        assert_eq!(provider.get_storage(&Address([0x44; 32]), b"any").unwrap(), None);
    }
}
