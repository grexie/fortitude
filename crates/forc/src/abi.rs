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
    /// `FORLICA-005`: Explicit `FIP-114` Level 2 shielded metadata for ABI consumers.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub shielded: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AbiParam {
    pub name: String,
    #[serde(rename = "type")]
    pub ty: String,
}

/// Public on-chain FIP-4 ABI parameters for a function:
/// - Regular functions return all parameters verbatim.
/// - `FIP-114` Level 2 `shielded` functions strip all `private` witness parameters (which NEVER
///   leave the user's device) and ensure a trailing `bytes zkProof` parameter is present.
pub fn public_abi_params(sig: &FunctionSig) -> Vec<Param> {
    if !sig.is_shielded {
        return sig.params.clone();
    }
    let mut pub_params: Vec<Param> = sig
        .params
        .iter()
        .filter(|p| !p.is_private)
        .cloned()
        .collect();
    // `FORLICA-005`: A `shielded` function's trailing `bytes` parameter IS the FIP-114 L2 STARK
    // proof transport parameter regardless of its identifier name (`zkProof`, `proof`, etc.).
    // If omitted, synthesize the canonical trailing `bytes zkProof` parameter.
    let has_trailing_proof = pub_params.last().is_some_and(|p| p.ty == Type::Bytes);
    if !has_trailing_proof {
        pub_params.push(Param {
            ty: Type::Bytes,
            name: "zkProof".into(),
            is_private: false,
            is_storage_ref: false,
        });
    }
    pub_params
}

#[derive(Debug, Clone, Serialize)]
pub struct ShieldedCircuitAbi {
    pub function_name: String,
    pub signature: String,
    pub selector: String,
    pub verifier_id: String,
    pub descriptor_hex: String,
    pub log_rows: u8,
    pub proof_weight: u16,
    pub num_public_blocks: u8,
    pub public_bindings: Vec<String>,
    pub private_params: Vec<AbiParam>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeferredOpcodeAbi {
    pub enclosing_function: String,
    pub fn_local_index: u32,
    pub capture_types: Vec<String>,
    /// `FORLICA-008`: Ordered `(name, canonical_type)` capture tuples for strict upgrade diffing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub captures: Vec<(String, String)>,
    pub body_opcode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guard_opcode: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ContractAbi {
    pub compiler: String,
    pub contract: String,
    pub interface_ids: Vec<(String, String)>,
    pub entries: Vec<AbiEntry>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub circuits: Vec<ShieldedCircuitAbi>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub deferred_opcodes: Vec<DeferredOpcodeAbi>,
}

pub fn canonical_signature(name: &str, param_types: &[Type]) -> String {
    let args: Vec<String> = param_types.iter().map(|t| t.canonical_fip4()).collect();
    format!("{name}({})", args.join(","))
}

pub fn selector_of(name: &str, param_types: &[Type]) -> [u8; 4] {
    fip4_selector(&canonical_signature(name, param_types))
}

pub fn interface_id_of(iface: &InterfaceDecl) -> [u8; 4] {
    // EIP-165 / FRC-165: an inherited interface's ID is the XOR of its OWN declared function
    // selectors (not its parent interfaces', which are advertised separately via supportsInterface).
    // An empty child marker interface (`interface IChild is IParent {}`) MUST return `0x00000000`.
    let fns = if !iface.bases.is_empty() || !iface.own_functions.is_empty() {
        &iface.own_functions
    } else {
        &iface.functions
    };
    let sigs: Vec<String> = fns
        .iter()
        .map(|f| {
            let pub_params = public_abi_params(f);
            let tys: Vec<Type> = pub_params.iter().map(|p| p.ty.clone()).collect();
            canonical_signature(&f.name, &tys)
        })
        .collect();
    let refs: Vec<&str> = sigs.iter().map(|s| s.as_str()).collect();
    frc165_interface_id(&refs)
}

/// Collects all interfaces implemented by `contract`, including transitively inherited parent interfaces.
pub fn collect_supported_interfaces<'a>(
    unit: &'a SourceUnit,
    contract: &ContractDecl,
) -> Vec<&'a InterfaceDecl> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::<String>::new();
    let mut queue: std::collections::VecDeque<String> = contract.bases.iter().cloned().collect();
    while let Some(name) = queue.pop_front() {
        if !seen.insert(name.clone()) {
            continue;
        }
        if let Some(iface) = unit.interfaces.iter().find(|i| i.name == name) {
            out.push(iface);
            for parent in &iface.bases {
                if !seen.contains(parent) {
                    queue.push_back(parent.clone());
                }
            }
        }
    }
    out
}

/// Flattens a public state variable into its synthesized getter signature (matching Solidity/Forlica).
/// - `uint256 public totalSupply` -> `totalSupply() -> uint256`
/// - `mapping(tag32 => uint256) public balanceOf` -> `balanceOf(tag32) -> uint256`
/// - `mapping(tag32 => mapping(tag32 => uint256)) public allowance` -> `allowance(tag32,tag32) -> uint256`
/// - `timer public _timer` -> `_timer() -> bool` (live pending status via `is-deferred-pending`)
/// - `mapping(tag32 => timer) public timers` -> `timers(tag32) -> bool`
pub fn public_getter_signature(sv: &StateVarDecl) -> (Vec<Type>, Type) {
    let mut keys = Vec::new();
    let mut cur = &sv.ty;
    while let Type::Mapping(k, v) = cur {
        keys.push((**k).clone());
        cur = v;
    }
    let ret = if *cur == Type::Timer {
        Type::Bool
    } else {
        cur.clone()
    };
    (keys, ret)
}

/// Verifies that `contract` implements EVERY method declared in each base interface in `contract.bases`
/// with matching return types, compatible mutability, and known base declarations before advertising
/// its FRC-165 interface ID (`[P1-07]`, `[FORC-M03]`).
pub fn verify_interface_conformance(unit: &SourceUnit, contract: &ContractDecl) -> anyhow::Result<()> {
    let mut implemented: std::collections::HashMap<String, (Option<Type>, Mutability, bool)> =
        std::collections::HashMap::new();
    // Auto-synthesized FRC-165
    implemented.insert(
        "supportsInterface(bytes4)".to_string(),
        (Some(Type::Bool), Mutability::View, false),
    );
    for sv in &contract.state_vars {
        if sv.visibility == Visibility::Public {
            let (keys, ret) = public_getter_signature(sv);
            implemented.insert(
                canonical_signature(&sv.name, &keys),
                (Some(ret), Mutability::View, false),
            );
        }
    }
    for f in &contract.functions {
        if matches!(f.sig.visibility, Visibility::External | Visibility::Public) {
            let pub_params = public_abi_params(&f.sig);
            let tys: Vec<Type> = pub_params.iter().map(|p| p.ty.clone()).collect();
            implemented.insert(
                canonical_signature(&f.sig.name, &tys),
                (f.sig.returns.clone(), f.sig.mutability.clone(), f.sig.is_shielded),
            );
        }
    }
    for base in &contract.bases {
        let Some(iface) = unit.interfaces.iter().find(|i| &i.name == base) else {
            anyhow::bail!(
                "contract `{}` declares `is {}`, but interface `{}` is not declared",
                contract.name,
                base,
                base
            );
        };
        for f in &iface.functions {
            let pub_params = public_abi_params(f);
            let tys: Vec<Type> = pub_params.iter().map(|p| p.ty.clone()).collect();
            let sig = canonical_signature(&f.name, &tys);
            let Some((impl_ret, impl_mut, impl_shielded)) = implemented.get(&sig) else {
                anyhow::bail!(
                    "contract `{}` declares `is {}` but does not implement `{}`",
                    contract.name,
                    base,
                    sig
                );
            };
            // `FORLICA-005`: A `shielded` interface method MUST be implemented as `shielded`.
            // For backward compatibility with legacy FRC-{34,734,3455,2634,4634} interfaces whose
            // declarations omitted `shielded` but explicitly declare trailing `bytes zkProof`,
            // allow a `shielded` contract method to satisfy that legacy interface method.
            if f.is_shielded && !*impl_shielded {
                anyhow::bail!(
                    "contract `{}` method `{}` must be declared `shielded` to implement `{}.{}`",
                    contract.name,
                    sig,
                    base,
                    f.name
                );
            }
            if !f.is_shielded
                && *impl_shielded
                && !f
                    .params
                    .last()
                    .is_some_and(|p| p.ty == Type::Bytes && p.name == "zkProof")
            {
                anyhow::bail!(
                    "contract `{}` method `{}` is `shielded`, but interface `{}.{}` is not declared `shielded` (add `shielded` to the interface declaration)",
                    contract.name,
                    sig,
                    base,
                    f.name
                );
            }
            if impl_ret != &f.returns {
                anyhow::bail!(
                    "contract `{}` method `{}` return type {:?} does not match interface `{}` return type {:?}",
                    contract.name,
                    sig,
                    impl_ret,
                    base,
                    f.returns
                );
            }
            let mut_ok = match f.mutability {
                Mutability::Pure => *impl_mut == Mutability::Pure,
                Mutability::View => matches!(impl_mut, Mutability::View | Mutability::Pure),
                Mutability::Payable => *impl_mut == Mutability::Payable,
                Mutability::Mutable => matches!(
                    impl_mut,
                    Mutability::Mutable | Mutability::View | Mutability::Pure
                ),
            };
            if !mut_ok {
                anyhow::bail!(
                    "contract `{}` method `{}` mutability {:?} is incompatible with interface `{}` mutability {:?}",
                    contract.name,
                    sig,
                    impl_mut,
                    base,
                    f.mutability
                );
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
        let sel = fort_crypto::INIT_SELECTOR;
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
            shielded: false,
        });
    } else if contract.state_vars.iter().any(|sv| sv.init.is_some()) {
        // Synthesized default constructor `init()` for state-var initializers (`[FORC-H04]`, Protocol V12).
        let sig = "init()".to_string();
        let sel = fort_crypto::INIT_SELECTOR;
        entries.push(AbiEntry {
            kind: "constructor".into(),
            name: "init".into(),
            signature: sig,
            selector: format!("0x{}", hex::encode(sel)),
            inputs: vec![],
            outputs: vec![],
            mutability: "mutable".into(),
            shielded: false,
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
            shielded: false,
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
        let pub_params = public_abi_params(&f.sig);
        let tys: Vec<Type> = pub_params.iter().map(|p| p.ty.clone()).collect();
        let sig = canonical_signature(&f.sig.name, &tys);
        let sel = fip4_selector(&sig);
        entries.push(AbiEntry {
            kind: if f.sig.is_shielded {
                "shielded_function"
            } else {
                "function"
            }
            .into(),
            name: f.sig.name.clone(),
            signature: sig,
            selector: format!("0x{}", hex::encode(sel)),
            inputs: pub_params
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
            shielded: f.sig.is_shielded,
        });
    }

    // Compute FRC-165 interface IDs for all declared and transitively inherited base interfaces
    let mut interface_ids = Vec::new();
    interface_ids.push(("IFRC165".into(), "0x80ada41b".into()));
    for iface in collect_supported_interfaces(unit, contract) {
        if iface.name != "IFRC165" {
            let id = interface_id_of(iface);
            interface_ids.push((iface.name.clone(), format!("0x{}", hex::encode(id))));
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
            shielded: false,
        });
    }

    ContractAbi {
        compiler: format!("forc {}", env!("CARGO_PKG_VERSION")),
        contract: contract.name.clone(),
        interface_ids,
        entries,
        circuits: Vec::new(),
        deferred_opcodes: Vec::new(),
    }
}
