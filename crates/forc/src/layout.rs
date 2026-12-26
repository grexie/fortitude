//! Forlica V7 persistent field layout. Offsets start at the low end of a slot.
use crate::ast::{ContractDecl, Type};
use anyhow::{bail, ensure, Result};
use serde::Serialize;
use std::collections::HashSet;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Field {
    pub name: String,
    pub slot: u64,
    pub offset: usize,
    pub ty: String,
}

/// Storage-layout upgrade hazard detected by `forc check-upgrade` (`FIP-1967`, `v0.7.0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LayoutConflict {
    pub field: String,
    pub reason: String,
}

/// Compares two V7 slot-storage layouts (`old` -> `new`) for `FIP-1967` proxy upgrade safety.
///
/// Rules:
/// - Every existing field in `old` MUST remain present at the exact same `(slot, offset)` with the
///   exact same canonical type `ty`.
/// - Append-only new fields placed strictly AFTER the last occupied byte of `old` are allowed.
/// - Inserting a new field into a slot/offset previously occupied by `old` is rejected.
pub fn check_upgrade_layout(old: &[Field], new: &[Field]) -> Vec<LayoutConflict> {
    let mut conflicts = Vec::new();
    for (idx, prev) in old.iter().enumerate() {
        match new.get(idx) {
            None => conflicts.push(LayoutConflict {
                field: prev.name.clone(),
                reason: format!(
                    "removed state variable (was at slot {}, offset {}, type `{}`)",
                    prev.slot, prev.offset, prev.ty
                ),
            }),
            Some(cur) => {
                if cur.slot != prev.slot || cur.offset != prev.offset {
                    conflicts.push(LayoutConflict {
                        field: prev.name.clone(),
                        reason: format!(
                            "storage position shifted from (slot {}, offset {}) to (slot {}, offset {}) [now `{}`]",
                            prev.slot, prev.offset, cur.slot, cur.offset, cur.name
                        ),
                    });
                } else if cur.ty != prev.ty {
                    conflicts.push(LayoutConflict {
                        field: prev.name.clone(),
                        reason: format!(
                            "storage type changed at (slot {}, offset {}) from `{}` to `{}`",
                            prev.slot, prev.offset, prev.ty, cur.ty
                        ),
                    });
                } else if cur.name != prev.name {
                    conflicts.push(LayoutConflict {
                        field: prev.name.clone(),
                        reason: format!(
                            "field renamed or replaced at (slot {}, offset {}) from `{}` to `{}`",
                            prev.slot, prev.offset, prev.name, cur.name
                        ),
                    });
                }
            }
        }
    }
    if let Some(last_old) = old.last() {
        // `[FORC-L01]` Account for multi-slot `shielded mapping` (9 slots) so appended fields
        // cannot collide with slots `last_old.slot + 1 .. last_old.slot + 8`!
        let mut prev_pos = if last_old.ty.starts_with("shielded mapping") {
            (last_old.slot.saturating_add(8), 31)
        } else {
            (last_old.slot, last_old.offset)
        };
        for extra in new.iter().skip(old.len()) {
            let cur_pos = (extra.slot, extra.offset);
            if cur_pos <= prev_pos {
                conflicts.push(LayoutConflict {
                    field: extra.name.clone(),
                    reason: format!(
                        "appended field overlaps existing storage at (slot {}, offset {})",
                        extra.slot, extra.offset
                    ),
                });
            }
            prev_pos = if extra.ty.starts_with("shielded mapping") {
                (extra.slot.saturating_add(8), 31)
            } else {
                cur_pos
            };
        }
    }
    conflicts
}

pub fn words(contract: &ContractDecl) -> Result<Vec<Field>> {
    let mut names = HashSet::new();
    let mut slot = 0;
    let mut offset = 0;
    let mut fields = Vec::new();
    for sv in &contract.state_vars {
        ensure!(
            names.insert(&sv.name),
            "duplicate state variable {}",
            sv.name
        );
        if sv.is_shielded {
            // `shielded mapping` reserves 9 full 32-byte slots (`v0.7.0` 64-root ring-buffer + epoch rollover):
            //   base + 0: root (bytes32)
            //   base + 1: nextIndex (uint64, 0..=2^20 within active epoch)
            //   base + 2: ringValidCount (mapping bytes32 => uint64, O(1) refcount for 64-root ring)
            //   base + 3: nullifiers (mapping bytes32 => bool)
            //   base + 4: frontier (mapping uint64 => bytes32)
            //   base + 5: ringCursor (uint64, monotonic active ring writes; slot = cursor & 63)
            //   base + 6: ringSlots (mapping uint64 => bytes32, 64-entry circular root buffer)
            //   base + 7: epoch (uint64, incremented on automatic 2^20 leaf rollover)
            //   base + 8: archivedRoots (mapping bytes32 => bool, permanent final roots of prior epochs)
            if offset > 0 {
                slot += 1;
                offset = 0;
            }
            fields.push(Field {
                name: sv.name.clone(),
                slot,
                offset: 0,
                ty: format!("shielded {}", sv.ty.canonical_fip4()),
            });
            slot += 9;
            continue;
        }
        let mut ty = &sv.ty;
        let mut depth = 0;
        while let Type::Mapping(k, v) = ty {
            width(k)?;
            ty = v;
            depth += 1;
        }
        ensure!(depth <= 480, "too many mapping indices");
        let value_size = if matches!(ty, Type::String | Type::Bytes) {
            32
        } else {
            width(ty)?
        };
        let len = if depth > 0 { 32 } else { value_size };
        if offset + len > 32 {
            slot += 1;
            offset = 0;
        }
        fields.push(Field {
            name: sv.name.clone(),
            slot,
            offset,
            ty: sv.ty.canonical_fip4(),
        });
        offset += len;
    }
    Ok(fields)
}

pub(super) fn width(ty: &Type) -> Result<usize> {
    Ok(match ty {
        Type::Uint(n) | Type::Int(n) if matches!(n, 8 | 16 | 32 | 64 | 128 | 256) => {
            (*n / 8) as usize
        }
        Type::Bytes4 => 4,
        Type::Bool => 1,
        Type::Bytes32 | Type::Tag32 => 32,
        _ => bail!("unsupported slot field or mapping key: {:?}", ty),
    })
}
