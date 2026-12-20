//! FIP-4 4-byte SHA3-256 selector & FRC-165 interface ID computation + JSON ABI generation.

use crate::ast::*;
use fort_crypto::{fip4_selector, frc165_interface_id};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct AbiEntry {
    pub kind: String,
    pub name: String,
    pub signature: String,
    pub selector: String,
    pub inputs: Vec<AbiParam>,
    pub outputs: Vec<AbiParam>,
    pub mutability: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AbiParam {
    pub name: String,
    #[serde(rename = "type")]
    pub ty: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ContractAbi {
    pub compiler: String,
    pub contract: String,
    pub interface_ids: Vec<(String, String)>,
    pub entries: Vec<AbiEntry>,
}

pub fn canonical_signature(name: &str, param_types: &[Type]) -> String {
    let args: Vec<String> = param_types.iter().map(|t| t.canonical_fip4()).collect();
    format!("{name}({})", args.join(","))
}

pub fn selector_of(name: &str, param_types: &[Type]) -> [u8; 4] {
    fip4_selector(&canonical_signature(name, param_types))
}

pub fn interface_id_of(iface: &InterfaceDecl) -> [u8; 4] {
    let sigs: Vec<String> = iface
        .functions
        .iter()
        .map(|f| {
            let tys: Vec<Type> = f.params.iter().map(|p| p.ty.clone()).collect();
            canonical_signature(&f.name, &tys)
        })
        .collect();
    let refs: Vec<&str> = sigs.iter().map(|s| s.as_str()).collect();
    frc165_interface_id(&refs)
}

/// Flattens a public state variable into its synthesized getter signature (matching Solidity/Forlica).
/// - `uint256 public totalSupply` -> `totalSupply() -> uint256`
/// - `mapping(tag32 => uint256) public balanceOf` -> `balanceOf(tag32) -> uint256`
/// - `mapping(tag32 => mapping(tag32 => uint256)) public allowance` -> `allowance(tag32,tag32) -> uint256`
pub fn public_getter_signature(sv: &StateVarDecl) -> (Vec<Type>, Type) {
    let mut keys = Vec::new();
    let mut cur = &sv.ty;
    while let Type::Mapping(k, v) = cur {
        keys.push((**k).clone());
        cur = v;
    }
    (keys, cur.clone())
}

/// Verifies that `contract` implements EVERY method declared in each base interface in `contract.bases`
/// before advertising its FRC-165 interface ID (`[P1-07]`).
pub fn verify_interface_conformance(unit: &SourceUnit, contract: &ContractDecl) -> anyhow::Result<()> {
    let mut implemented_sigs = std::collections::HashSet::new();
    // Auto-synthesized FRC-165
    implemented_sigs.insert("supportsInterface(bytes4)".to_string());
    for sv in &contract.state_vars {
        if sv.visibility == Visibility::Public {
            let (keys, _) = public_getter_signature(sv);
            implemented_sigs.insert(canonical_signature(&sv.name, &keys));
        }
    }
    for f in &contract.functions {
        if matches!(f.sig.visibility, Visibility::External | Visibility::Public) {
            let tys: Vec<Type> = f.sig.params.iter().map(|p| p.ty.clone()).collect();
            implemented_sigs.insert(canonical_signature(&f.sig.name, &tys));
        }
    }
    for base in &contract.bases {
        if let Some(iface) = unit.interfaces.iter().find(|i| &i.name == base) {
            for f in &iface.functions {
                let tys: Vec<Type> = f.params.iter().map(|p| p.ty.clone()).collect();
                let sig = canonical_signature(&f.name, &tys);
                if !implemented_sigs.contains(&sig) {
                    anyhow::bail!(
                        "contract `{}` declares `is {}` but does not implement `{}`",
                        contract.name,
                        base,
                        sig
                    );
                }
            }
        }
    }
    Ok(())
}

pub fn build_contract_abi(unit: &SourceUnit, contract: &ContractDecl) -> ContractAbi {
    let mut entries = Vec::new();

    if let Some(ctor) = &contract.constructor {
        let tys: Vec<Type> = ctor.params.iter().map(|p| p.ty.clone()).collect();
        let sig = canonical_signature("init", &tys);
        let sel = fip4_selector(&sig);
        entries.push(AbiEntry {
            kind: "constructor".into(),
            name: "init".into(),
            signature: sig,
            selector: format!("0x{}", hex::encode(sel)),
            inputs: ctor
                .params
                .iter()
                .map(|p| AbiParam {
                    name: p.name.clone(),
                    ty: p.ty.canonical_fip4(),
                })
                .collect(),
            outputs: vec![],
            mutability: "mutable".into(),
        });
    }

    // Public state variable getters
    for sv in &contract.state_vars {
        if sv.visibility != Visibility::Public {
            continue;
        }
        let (keys, ret) = public_getter_signature(sv);
        let sig = canonical_signature(&sv.name, &keys);
        let sel = fip4_selector(&sig);
        entries.push(AbiEntry {
            kind: "function".into(),
            name: sv.name.clone(),
            signature: sig,
            selector: format!("0x{}", hex::encode(sel)),
            inputs: keys
                .iter()
                .enumerate()
                .map(|(i, t)| AbiParam {
                    name: format!("key{i}"),
                    ty: t.canonical_fip4(),
                })
                .collect(),
            outputs: vec![AbiParam {
                name: String::new(),
                ty: ret.canonical_fip4(),
            }],
            mutability: "view".into(),
        });
    }

    // Explicit external / public functions
    let mut has_supports_iface = false;
    for f in &contract.functions {
        if !matches!(f.sig.visibility, Visibility::External | Visibility::Public) {
            continue;
        }
        if f.sig.name == "supportsInterface" {
            has_supports_iface = true;
        }
        let tys: Vec<Type> = f.sig.params.iter().map(|p| p.ty.clone()).collect();
        let sig = canonical_signature(&f.sig.name, &tys);
        let sel = fip4_selector(&sig);
        entries.push(AbiEntry {
            kind: "function".into(),
            name: f.sig.name.clone(),
            signature: sig,
            selector: format!("0x{}", hex::encode(sel)),
            inputs: f
                .sig
                .params
                .iter()
                .map(|p| AbiParam {
                    name: p.name.clone(),
                    ty: p.ty.canonical_fip4(),
                })
                .collect(),
            outputs: f
                .sig
                .returns
                .iter()
                .map(|r| AbiParam {
                    name: String::new(),
                    ty: r.canonical_fip4(),
                })
                .collect(),
            mutability: match f.sig.mutability {
                Mutability::View => "view",
                Mutability::Pure => "pure",
                Mutability::Payable => "payable",
                Mutability::Mutable => "mutable",
            }
            .into(),
        });
    }

    // Compute FRC-165 interface IDs for all declared base interfaces
    let mut interface_ids = Vec::new();
    interface_ids.push(("IFRC165".into(), "0x80ada41b".into()));
    for base in &contract.bases {
        if let Some(iface) = unit.interfaces.iter().find(|i| &i.name == base) {
            if base != "IFRC165" {
                let id = interface_id_of(iface);
                interface_ids.push((base.clone(), format!("0x{}", hex::encode(id))));
            }
        }
    }

    if !has_supports_iface {
        entries.push(AbiEntry {
            kind: "function".into(),
            name: "supportsInterface".into(),
            signature: "supportsInterface(bytes4)".into(),
            selector: "0x80ada41b".into(),
            inputs: vec![AbiParam {
                name: "interfaceId".into(),
                ty: "bytes4".into(),
            }],
            outputs: vec![AbiParam {
                name: String::new(),
                ty: "bool".into(),
            }],
            mutability: "view".into(),
        });
    }

    ContractAbi {
        compiler: format!("forc {}", env!("CARGO_PKG_VERSION")),
        contract: contract.name.clone(),
        interface_ids,
        entries,
    }
}
