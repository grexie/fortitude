//! Forlica V7 persistent field layout. Offsets start at the low end of a slot.
use crate::ast::{ContractDecl, Type};
use anyhow::{bail, ensure, Result};
use serde::Serialize;
use std::collections::HashSet;

#[derive(Debug, Clone, Serialize)]
pub struct Field {
    pub name: String,
    pub slot: u64,
    pub offset: usize,
    pub ty: String,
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
