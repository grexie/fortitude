//! FIP-117: Host implementation of `solid:chain-ctx/deferred@0.1.0` (`v0.8.8`, Protocol V15).
//!
//! Links exclusively when Protocol V15+ (`v15_features == true`) is active so historical V1–V14
//! replay can never instantiate deferred-importing bytecode.

use crate::host::{clamp_revert_reason, host_copy_fuel};
use crate::proxy::MAX_DELEGATE_DEPTH;
use crate::{
    map_nested_vm_err, slots, ChainCallContext, ContractCallState, HostTrapCode, HostTrapError,
    StorageIoError, MAX_RETURN_DATA_BYTES,
};
use fort_state::{
    ScheduleDeferredError, TxOverlay, DEFAULT_DEFERRED_GAS_LIMIT, DEFERRED_SCHEDULE_OVERHEAD_FUEL,
    FUEL_DEFERRED_CANCEL, FUEL_DEFERRED_ENTER_OPCODE, FUEL_DEFERRED_IN_CONTEXT,
    FUEL_DEFERRED_IS_PENDING, MAX_DEFERRED_GAS_LIMIT, MAX_DEFERRED_INLINE_DEPTH,
    MAX_DEFERRED_PARAMS_BYTES, MIN_DEFERRED_GAS_LIMIT,
};
use solid_core::{consume_host_fuel, WorkerState};
use wasmtime::component::Linker;

pub const INTERFACE: &str = "solid:chain-ctx/deferred@0.1.0";
/// Base host fuel charged for inline `defer(timestamp <= block.timestamp)` dispatch.
const FUEL_DEFERRED_INLINE_DISPATCH: u64 = 5_000;

/// Registers `solid:chain-ctx/deferred@0.1.0` onto a Protocol V15+ chain linker.
pub fn link(linker: &mut Linker<WorkerState>) -> anyhow::Result<()> {
    let mut inst = linker.instance(INTERFACE)?;

    // `in-deferred-context: func() -> bool`
    inst.func_wrap(
        "in-deferred-context",
        |mut store, (): ()| -> wasmtime::Result<(bool,)> {
            consume_host_fuel(&mut store, FUEL_DEFERRED_IN_CONTEXT)?;
            let st = store
                .data()
                .get_extension::<ContractCallState>()
                .ok_or_else(|| {
                    wasmtime::Error::new(HostTrapError::new(
                        HostTrapCode::HostError,
                        "missing ContractCallState",
                    ))
                })?;
            if !st.v15_features {
                return Err(wasmtime::Error::new(HostTrapError::new(
                    HostTrapCode::ProtocolVersionRequired,
                    "FIP-117 deferred execution requires protocol version >= 15",
                )));
            }
            Ok((st.in_deferred_context,))
        },
    )?;

    // `enter-deferred-opcode: func(opcode: u32) -> bool`
    // Single-entry VM authorization gate called unconditionally at the prologue of every
    // compiler-generated deferred guard/body continuation opcode.
    inst.func_wrap(
        "enter-deferred-opcode",
        |mut store, (opcode,): (u32,)| -> wasmtime::Result<(bool,)> {
            consume_host_fuel(&mut store, FUEL_DEFERRED_ENTER_OPCODE)?;
            let st = store
                .data_mut()
                .get_extension_mut::<ContractCallState>()
                .ok_or_else(|| {
                    wasmtime::Error::new(HostTrapError::new(
                        HostTrapCode::HostError,
                        "missing ContractCallState",
                    ))
                })?;
            if !st.v15_features {
                return Err(wasmtime::Error::new(HostTrapError::new(
                    HostTrapCode::ProtocolVersionRequired,
                    "FIP-117 deferred execution requires protocol version >= 15",
                )));
            }
            if st.in_deferred_context
                && !st.deferred_opcode_entered
                && st.deferred_authorized_opcode == Some(opcode)
            {
                st.deferred_opcode_entered = true;
                Ok((true,))
            } else {
                Ok((false,))
            }
        },
    )?;

    // `deferred: func(timestamp: u64, guard-opcode: option<u32>, body-opcode: u32, parameters: list<u8>, gas-limit: u64) -> result<list<u8>, string>`
    inst.func_wrap_async(
        "deferred",
        |store,
         (timestamp, guard_opcode, body_opcode, parameters, gas_limit): (
            u64,
            Option<u32>,
            u32,
            Vec<u8>,
            u64,
        )| {
            Box::new(exec_deferred_host(
                store,
                timestamp,
                guard_opcode,
                body_opcode,
                parameters,
                gas_limit,
            ))
        },
    )?;

    // `cancel-deferred: func(defer-id: list<u8>) -> result<bool, string>`
    inst.func_wrap(
        "cancel-deferred",
        |mut store, (defer_id_bytes,): (Vec<u8>,)| -> wasmtime::Result<(Result<bool, String>,)> {
            consume_host_fuel(
                &mut store,
                FUEL_DEFERRED_CANCEL.saturating_add(host_copy_fuel(defer_id_bytes.len())),
            )?;
            let st = store
                .data_mut()
                .get_extension_mut::<ContractCallState>()
                .ok_or_else(|| {
                    wasmtime::Error::new(HostTrapError::new(
                        HostTrapCode::HostError,
                        "missing ContractCallState",
                    ))
                })?;
            if !st.v15_features {
                return Err(wasmtime::Error::new(HostTrapError::new(
                    HostTrapCode::ProtocolVersionRequired,
                    "FIP-117 deferred execution requires protocol version >= 15",
                )));
            }
            if st.overlay.is_read_only() {
                return Err(wasmtime::Error::new(HostTrapError::read_only_write()));
            }
            if defer_id_bytes.len() != 32 {
                return Ok((Err(format!(
                    "FIP-117: cancel-deferred expects 32-byte defer_id, got {} bytes",
                    defer_id_bytes.len()
                )),));
            }
            let mut id = [0u8; 32];
            id.copy_from_slice(&defer_id_bytes);
            match st.overlay.cancel_deferred(id) {
                Ok(cancelled) => Ok((Ok(cancelled),)),
                Err(ScheduleDeferredError::Policy(msg)) => Ok((Err(msg),)),
                Err(ScheduleDeferredError::StorageIo(msg)) => {
                    Err(wasmtime::Error::new(StorageIoError(msg)))
                }
            }
        },
    )?;

    // `is-deferred-pending: func(defer-id: list<u8>) -> bool`
    inst.func_wrap(
        "is-deferred-pending",
        |mut store, (defer_id_bytes,): (Vec<u8>,)| -> wasmtime::Result<(bool,)> {
            consume_host_fuel(
                &mut store,
                FUEL_DEFERRED_IS_PENDING.saturating_add(host_copy_fuel(defer_id_bytes.len())),
            )?;
            let st = store
                .data_mut()
                .get_extension_mut::<ContractCallState>()
                .ok_or_else(|| {
                    wasmtime::Error::new(HostTrapError::new(
                        HostTrapCode::HostError,
                        "missing ContractCallState",
                    ))
                })?;
            if !st.v15_features {
                return Err(wasmtime::Error::new(HostTrapError::new(
                    HostTrapCode::ProtocolVersionRequired,
                    "FIP-117 deferred execution requires protocol version >= 15",
                )));
            }
            if defer_id_bytes.len() != 32 {
                return Ok((false,));
            }
            let mut id = [0u8; 32];
            id.copy_from_slice(&defer_id_bytes);
            match st.overlay.is_deferred_pending(id) {
                Ok(pending) => Ok((pending,)),
                Err(ScheduleDeferredError::Policy(_)) => Ok((false,)),
                Err(ScheduleDeferredError::StorageIo(msg)) => {
                    Err(wasmtime::Error::new(StorageIoError(msg)))
                }
            }
        },
    )?;

    Ok(())
}

async fn exec_deferred_host(
    mut store: wasmtime::StoreContextMut<'_, WorkerState>,
    timestamp: u64,
    guard_opcode: Option<u32>,
    body_opcode: u32,
    parameters: Vec<u8>,
    gas_limit: u64,
) -> wasmtime::Result<(std::result::Result<Vec<u8>, String>,)> {
    let (
        v15,
        v16,
        read_only,
        in_cloned_init,
        ctx,
        delegate_depth,
        deferred_phase_funding,
        deferred_inline_depth,
        vm_handle,
    ) = {
        let st = store
            .data()
            .get_extension::<ContractCallState>()
            .ok_or_else(|| {
                wasmtime::Error::new(HostTrapError::new(
                    HostTrapCode::HostError,
                    "missing ContractCallState",
                ))
            })?;
        (
            st.v15_features,
            st.v16_features,
            st.overlay.is_read_only(),
            st.overlay.is_in_cloned_init(),
            st.ctx.clone(),
            st.delegate_depth,
            st.deferred_phase_funding,
            st.deferred_inline_depth,
            st.vm_handle.clone(),
        )
    };

    if !v15 {
        return Err(wasmtime::Error::new(HostTrapError::new(
            HostTrapCode::ProtocolVersionRequired,
            "FIP-117 deferred execution requires protocol version >= 15",
        )));
    }
    // FIP-117-04: Meter host argument copy upfront (propagating OutOfFuel via `?`) and enforce
    // `read_only` trap BEFORE any guest-catchable parameter/opcode validation returns.
    consume_host_fuel(&mut store, 50u64.saturating_add(host_copy_fuel(parameters.len())))?;
    if read_only {
        return Err(wasmtime::Error::new(HostTrapError::read_only_write()));
    }
    if parameters.len() > MAX_DEFERRED_PARAMS_BYTES {
        return Ok((Err(format!(
            "FIP-117: deferred parameters ({}) exceed limit ({MAX_DEFERRED_PARAMS_BYTES})",
            parameters.len()
        )),));
    }
    if in_cloned_init {
        return Ok((Err(
            "FIP-117: deferred scheduling forbidden inside cloned-init context".to_string(),
        ),));
    }
    if body_opcode == 0 {
        return Ok((Err(
            "FIP-117: deferred body_opcode must be non-zero".to_string(),
        ),));
    }
    if guard_opcode == Some(0) {
        return Ok((Err(
            "FIP-117: deferred guard_opcode must be non-zero".to_string(),
        ),));
    }
    if guard_opcode == Some(body_opcode) {
        return Ok((Err(
            "FIP-117: deferred guard_opcode and body_opcode must be distinct".to_string(),
        ),));
    }

    // -------------------------------------------------------------------------
    // Case 1: Inline Execution (`timestamp <= block.timestamp`)
    // Runs immediately on the current transaction/frame gas meter with optional
    // VM-enforced `view` guard followed immediately by `external` body.
    // -------------------------------------------------------------------------
    if timestamp <= ctx.block_timestamp {
        // FORLICA-007 (Protocol V16+): When `gas_limit > 0`, validate it against canonical
        // FIP-117 bounds and enforce it as a hard cap on the inline guard+body execution budget.
        if v16 && gas_limit > 0 && !(MIN_DEFERRED_GAS_LIMIT..=MAX_DEFERRED_GAS_LIMIT).contains(&gas_limit) {
            return Ok((Err(format!(
                "FIP-117: inline deferred gas_limit ({gas_limit}) outside [{MIN_DEFERRED_GAS_LIMIT}, {MAX_DEFERRED_GAS_LIMIT}]"
            )),));
        }
        consume_host_fuel(&mut store, FUEL_DEFERRED_INLINE_DISPATCH)?;
        if deferred_inline_depth >= MAX_DEFERRED_INLINE_DEPTH {
            return Ok((Err(format!(
                "FIP-117: max inline defer depth ({MAX_DEFERRED_INLINE_DEPTH}) exceeded"
            )),));
        }
        if delegate_depth >= MAX_DELEGATE_DEPTH {
            return Ok((Err(format!(
                "FIP-117: call depth limit ({MAX_DELEGATE_DEPTH}) exceeded for inline defer"
            )),));
        }
        let Some(vm) = vm_handle else {
            return Ok((Err(
                "FIP-117: VM handle unavailable for inline deferred execution".to_string(),
            ),));
        };

        let effective_contract = ctx.contract_address;
        let (code_hash, component_bytes) = {
            let st = store
                .data()
                .get_extension::<ContractCallState>()
                .ok_or_else(|| {
                    wasmtime::Error::new(HostTrapError::new(
                        HostTrapCode::HostError,
                        "missing ContractCallState",
                    ))
                })?;
            let acct = st
                .overlay
                .get_account_with_overlay(&effective_contract)
                .map_err(|e| wasmtime::Error::new(StorageIoError(e.to_string())))?;
            let Some(ch) = acct.code_hash else {
                return Ok((Err(
                    "FIP-117: effective contract has no deployed code".to_string(),
                ),));
            };
            let Some(bytes) = st
                .overlay
                .snapshot()
                .get_code(&ch)
                .map_err(|e| wasmtime::Error::new(StorageIoError(e.to_string())))?
            else {
                return Ok((Err(
                    "FIP-117: effective contract code bytes missing".to_string(),
                ),));
            };
            (ch, bytes)
        };

        let inline_ctx = ChainCallContext {
            block_height: ctx.block_height,
            block_timestamp: ctx.block_timestamp,
            tx_hash: ctx.tx_hash,
            caller_tag: effective_contract.0,
            contract_address: effective_contract,
            attached_value_commitment: [0u8; 32],
            disclosed_value: None,
            has_mode_b_deposit: false,
        };

        let (mut cur_overlay, orig_journal) = {
            let st = store
                .data_mut()
                .get_extension_mut::<ContractCallState>()
                .ok_or_else(|| {
                    wasmtime::Error::new(HostTrapError::new(
                        HostTrapCode::HostError,
                        "missing ContractCallState",
                    ))
                })?;
            let dummy = TxOverlay::new(effective_contract, st.overlay.snapshot().clone());
            let ov = std::mem::replace(&mut st.overlay, dummy);
            let j = store.data().get_extension::<slots::Journal>().cloned();
            (ov, j)
        };

        let outer_remaining_fuel = store.get_fuel().unwrap_or(0);
        let inline_budget = if v16 && gas_limit > 0 {
            outer_remaining_fuel.min(gas_limit)
        } else {
            outer_remaining_fuel
        };
        let capped_by_gas_limit = v16 && gas_limit > 0 && gas_limit < outer_remaining_fuel;
        let mut remaining_fuel = inline_budget;
        let mut total_child_fuel = 0u64;

        // NEW-05: Fail fast with OutOfFuel before launching any 0-fuel inline child frame.
        if remaining_fuel == 0 {
            let st = store
                .data_mut()
                .get_extension_mut::<ContractCallState>()
                .expect("ContractCallState present");
            st.overlay = cur_overlay;
            let _ = consume_host_fuel(&mut store, 1);
            return Err(wasmtime::Error::new(HostTrapError::new(
                HostTrapCode::OutOfFuel,
                "out of fuel",
            )));
        }

        // 1a. Optional guard in strict VM-enforced `view` (`read_only = true`) context.
        if let Some(g_op) = guard_opcode {
            let mut g_payload = Vec::with_capacity(4 + parameters.len());
            g_payload.extend_from_slice(&g_op.to_be_bytes());
            g_payload.extend_from_slice(&parameters);
            let g_cp = cur_overlay.checkpoint();
            let (g_res, mut returned_ov, _returned_j, g_fuel, g_oof) = vm
                .execute_deferred_inline_frame(
                    code_hash,
                    &component_bytes,
                    inline_ctx.clone(),
                    g_payload,
                    remaining_fuel,
                    cur_overlay,
                    orig_journal.clone(),
                    delegate_depth + 1,
                    g_op,
                    true,
                    deferred_phase_funding,
                    deferred_inline_depth + 1,
                )
                .await
                .map_err(map_nested_vm_err)?;
            // Guard is strictly read-only; roll back overlay and discard guard journal
            // (matching Phase 0 `execute_deferred_entry` where guard & body use isolated journals).
            returned_ov.rollback(g_cp);
            cur_overlay = returned_ov;
            // NEW-01: Meter raw lifted return data (both Ok and Err) BEFORE inspection/discard!
            let g_ret_copy = host_copy_fuel(match &g_res {
                Ok(out) => out.len(),
                Err(reason) => reason.len(),
            });
            let g_total_fuel = g_fuel.saturating_add(g_ret_copy);
            let g_copy_oof = g_total_fuel > remaining_fuel;
            total_child_fuel = total_child_fuel.saturating_add(g_total_fuel);
            remaining_fuel = remaining_fuel.saturating_sub(g_total_fuel);

            if g_oof || g_copy_oof {
                let st = store
                    .data_mut()
                    .get_extension_mut::<ContractCallState>()
                    .expect("ContractCallState present");
                st.overlay = cur_overlay;
                if capped_by_gas_limit {
                    // FORLICA-007: Inline defer exceeded its explicit `gasLimit` while outer tx
                    // still has fuel -> charge only up to `inline_budget` and return clean Err!
                    consume_host_fuel(&mut store, total_child_fuel.min(inline_budget))?;
                    return Ok((Err(
                        "FIP-117: inline deferred execution exceeded gas_limit".to_string(),
                    ),));
                }
                // FIP-117-02: Drain all remaining store fuel so WorkerState::out_of_fuel = true
                // and raise typed `HostTrapCode::OutOfFuel` (never swallowed by nested guards!).
                let rem = store.get_fuel().unwrap_or(0);
                let _ = consume_host_fuel(&mut store, rem.saturating_add(1));
                return Err(wasmtime::Error::new(HostTrapError::new(
                    HostTrapCode::OutOfFuel,
                    "out of fuel",
                )));
            }
            let guard_passed = matches!(g_res, Ok(ref out) if out.as_slice() == [1u8]);
            if !guard_passed {
                let st = store
                    .data_mut()
                    .get_extension_mut::<ContractCallState>()
                    .expect("ContractCallState present");
                st.overlay = cur_overlay;
                consume_host_fuel(&mut store, total_child_fuel)?;
                // Guard evaluated to false (or reverted) -> discard body cleanly!
                return Ok((Ok(Vec::new()),));
            }
            if remaining_fuel == 0 {
                let st = store
                    .data_mut()
                    .get_extension_mut::<ContractCallState>()
                    .expect("ContractCallState present");
                st.overlay = cur_overlay;
                if capped_by_gas_limit {
                    consume_host_fuel(&mut store, total_child_fuel.min(inline_budget))?;
                    return Ok((Err(
                        "FIP-117: inline deferred execution exceeded gas_limit".to_string(),
                    ),));
                }
                let rem = store.get_fuel().unwrap_or(0);
                let _ = consume_host_fuel(&mut store, rem.saturating_add(1));
                return Err(wasmtime::Error::new(HostTrapError::new(
                    HostTrapCode::OutOfFuel,
                    "out of fuel",
                )));
            }
        }

        // 1b. Body in `external` (`read_only = false`) context immediately after guard.
        let mut b_payload = Vec::with_capacity(4 + parameters.len());
        b_payload.extend_from_slice(&body_opcode.to_be_bytes());
        b_payload.extend_from_slice(&parameters);
        let b_cp = cur_overlay.checkpoint();
        let (b_res, mut returned_ov, returned_j, b_fuel, b_oof) = vm
            .execute_deferred_inline_frame(
                code_hash,
                &component_bytes,
                inline_ctx,
                b_payload,
                remaining_fuel,
                cur_overlay,
                orig_journal.clone(),
                delegate_depth + 1,
                body_opcode,
                false,
                deferred_phase_funding,
                deferred_inline_depth + 1,
            )
            .await
            .map_err(map_nested_vm_err)?;
        // NEW-01: Measure raw lifted return data BEFORE rewriting oversized `Ok(out)` into `Err(...)`!
        let b_ret_copy = host_copy_fuel(match &b_res {
            Ok(out) => out.len(),
            Err(reason) => reason.len(),
        });
        let b_total_fuel = b_fuel.saturating_add(b_ret_copy);
        let b_copy_oof = b_total_fuel > remaining_fuel;
        total_child_fuel = total_child_fuel.saturating_add(b_total_fuel);

        let b_res = match b_res {
            Ok(out) if out.len() > MAX_RETURN_DATA_BYTES => Err(format!(
                "return data size {} exceeds limit {}",
                out.len(),
                MAX_RETURN_DATA_BYTES
            )),
            other => other,
        };
        let body_ok = !b_oof && !b_copy_oof && b_res.is_ok();
        if !body_ok {
            returned_ov.rollback(b_cp);
        }
        {
            let st = store
                .data_mut()
                .get_extension_mut::<ContractCallState>()
                .expect("ContractCallState present");
            st.overlay = returned_ov;
        }
        if body_ok {
            if let Some(j) = returned_j {
                if let Some(slot_j) = store.data_mut().get_extension_mut::<slots::Journal>() {
                    *slot_j = j;
                }
            }
        } else if let Some(j) = orig_journal {
            if let Some(slot_j) = store.data_mut().get_extension_mut::<slots::Journal>() {
                *slot_j = j;
            }
        }

        if b_oof || b_copy_oof {
            if capped_by_gas_limit {
                consume_host_fuel(&mut store, total_child_fuel.min(inline_budget))?;
                return Ok((Err(
                    "FIP-117: inline deferred execution exceeded gas_limit".to_string(),
                ),));
            }
            let rem = store.get_fuel().unwrap_or(0);
            let _ = consume_host_fuel(&mut store, rem.saturating_add(1));
            return Err(wasmtime::Error::new(HostTrapError::new(
                HostTrapCode::OutOfFuel,
                "out of fuel",
            )));
        }
        match b_res {
            Ok(_) => {
                consume_host_fuel(&mut store, total_child_fuel)?;
                return Ok((Ok(Vec::new()),));
            }
            Err(reason) => {
                consume_host_fuel(&mut store, total_child_fuel)?;
                return Ok((Err(clamp_revert_reason(reason)),));
            }
        }
    }

    // -------------------------------------------------------------------------
    // Case 2: Future Consensus-Committed Scheduling (`timestamp > block.timestamp`)
    // -------------------------------------------------------------------------
    let eff_gas = if gas_limit == 0 {
        DEFAULT_DEFERRED_GAS_LIMIT
    } else {
        gas_limit
    };
    if !(MIN_DEFERRED_GAS_LIMIT..=MAX_DEFERRED_GAS_LIMIT).contains(&eff_gas) {
        return Ok((Err(format!(
            "FIP-117: deferred gas_limit ({eff_gas}) outside [{MIN_DEFERRED_GAS_LIMIT}, {MAX_DEFERRED_GAS_LIMIT}]"
        )),));
    }

    // Gas liability enforcement (FIP-117-07):
    // 1. Charge scheduling overhead upfront.
    consume_host_fuel(&mut store, DEFERRED_SCHEDULE_OVERHEAD_FUEL)?;
    // 2. For wallet-originated tx (`!deferred_phase_funding`), verify remaining outer tx fuel
    //    covers `eff_gas` BEFORE touching the queue so underfunded callers atomically trap `OutOfFuel`,
    //    while only actually deducting `eff_gas` once `schedule_deferred` succeeds (so slot-full
    //    rejections never burn up to 8M fuel without creating escrow!).
    if !deferred_phase_funding && store.get_fuel().unwrap_or(0) < eff_gas {
        consume_host_fuel(&mut store, eff_gas)?;
    }

    let (sched_res, pre_cp) = {
        let st = store
            .data_mut()
            .get_extension_mut::<ContractCallState>()
            .ok_or_else(|| {
                wasmtime::Error::new(HostTrapError::new(
                    HostTrapCode::HostError,
                    "missing ContractCallState",
                ))
            })?;
        let cp = st.overlay.checkpoint();
        let res = st.overlay.schedule_deferred_v2(
            timestamp,
            ctx.block_timestamp,
            guard_opcode,
            body_opcode,
            parameters,
            eff_gas,
            deferred_phase_funding,
        );
        (res, cp)
    };
    match sched_res {
        Ok((defer_id, surcharge_fuel)) => {
            // `CONSENSUS-010`: Deduct non-refundable holding-horizon + occupancy surcharge fuel
            // (plus `eff_gas` for wallet-funded defers) atomically; roll back on OutOfFuel!
            let total_charge = if deferred_phase_funding {
                surcharge_fuel
            } else {
                eff_gas.saturating_add(surcharge_fuel)
            };
            if total_charge > 0 {
                if let Err(err) = consume_host_fuel(&mut store, total_charge) {
                    if let Some(st) = store.data_mut().get_extension_mut::<ContractCallState>() {
                        st.overlay.rollback(pre_cp);
                    }
                    return Err(err);
                }
            }
            Ok((Ok(defer_id.to_vec()),))
        }
        Err(ScheduleDeferredError::Policy(msg)) => Ok((Err(msg),)),
        Err(ScheduleDeferredError::StorageIo(msg)) => {
            Err(wasmtime::Error::new(StorageIoError(msg)))
        }
    }
}
