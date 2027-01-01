//! **Forlica (`forc`)** — Solidity-inspired deterministic, integer-only smart contract compiler
//! for the Fortitude (`FORT`) blockchain.
//!
//! Compiles `.for` source files directly into validated WASI Preview 2 Component Model `.wasm`
//! and `.solid` artifacts targeting `fort:contract@0.1.0`, with:
//! - Strict integer-only type system (`uint8`..`uint256`, `int8`..`int256`, zero floating-point!)
//! - 1-for-1 reproducible **FIP-4** 4-byte `SHA3-256` method selectors
//! - Automatic **FRC-165** `supportsInterface(bytes4)` introspection
//! - Privacy-preserving `tag32` caller identities (`msg.sender` -> `solid:chain-ctx::caller-tag()`)

pub mod abi;
pub mod ast;
pub mod circuit;
pub mod codegen;
pub mod layout;
pub mod lexer;
pub mod preprocess;
pub mod v080_wat;
pub mod yul;

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum StorageTarget {
    /// Reproduce the pre-V7 byte layout for existing contracts and Chain 4080.
    Legacy,
    /// Draft V7, for new deployments only.
    Slots,
}
pub mod parser;

use abi::{build_contract_abi, ContractAbi};
use anyhow::Result;
use solid_pkg::SolidArtifact;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct CompileOutput {
    pub layout: Vec<layout::Field>,
    pub contract_name: String,
    pub wat: String,
    pub component_wasm: Vec<u8>,
    pub solid_bytes: Vec<u8>,
    pub abi: ContractAbi,
    /// `FIP-114` Level 2 compiled KoalaBear STARK circuit artifacts (one per `shielded external` fn).
    pub circuits: Vec<circuit::CompiledForlicaCircuit>,
}

/// Compile a Forlica (`.for`) source string into a deployable WASI P2 `.wasm` component,
/// `.solid` envelope, WAT disassembly, and FIP-4 JSON ABI.
///
/// If `contract_name` is `None`, compiles the last `contract` declared in the source file
/// (matching `solc` convention when interfaces precede the concrete contract).
pub fn compile_source(src: &str, contract_name: Option<&str>) -> Result<CompileOutput> {
    compile_for(src, contract_name, StorageTarget::Legacy)
}

pub fn compile_for(
    src: &str,
    contract_name: Option<&str>,
    target: StorageTarget,
) -> Result<CompileOutput> {
    compile_for_with_imports(src, None, &[], contract_name, target)
}

/// Compile a Forlica (`.for`) source string with multi-file `import` resolution relative to
/// `source_path` and optional `-I` `include_dirs`.
pub fn compile_for_with_imports(
    src: &str,
    source_path: Option<&Path>,
    include_dirs: &[PathBuf],
    contract_name: Option<&str>,
    target: StorageTarget,
) -> Result<CompileOutput> {
    let mut unit = preprocess::load_with_imports(src, source_path, include_dirs)?;
    let contract = preprocess::resolve_and_lower(&mut unit, contract_name)?;

    abi::verify_interface_conformance(&unit, &contract)?;
    let circuits = circuit::compile_contract_circuits_with_unit(&unit, &contract)?;
    let mut abi = build_contract_abi(&unit, &contract);
    for c in &circuits {
        if let Some(f) = contract.functions.iter().find(|f| f.sig.name == c.function_name) {
            abi.circuits.push(c.to_abi(f));
        }
    }
    let layout = if target == StorageTarget::Slots {
        layout::words(&contract)?
    } else {
        vec![]
    };
    let gen = codegen::generate_for(&unit, &contract, target, &layout, &circuits)?;
    abi.deferred_opcodes = gen.deferred_opcodes;
    let solid_bytes =
        SolidArtifact::build_from_bytes(&gen.component_wasm, &contract.name, None, None)?
            .to_bytes()?;

    if target == StorageTarget::Slots
        && (gen.component_wasm.len() > fort_vm::MAX_DEPLOY_CODE_BYTES_V18
            || solid_bytes.len() > fort_vm::MAX_DEPLOY_CODE_BYTES_V18)
    {
        anyhow::bail!(
            "Slots deployment exceeds {} bytes (wasm={}, solid={})",
            fort_vm::MAX_DEPLOY_CODE_BYTES_V18,
            gen.component_wasm.len(),
            solid_bytes.len()
        );
    }
    Ok(CompileOutput {
        layout,
        contract_name: contract.name.clone(),
        wat: gen.wat,
        component_wasm: gen.component_wasm,
        solid_bytes,
        abi,
        circuits,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use fort_crypto::fip4_selector;
    use fort_crypto::{PqKeypair, SigAlg};
    use fort_node::{
        FortNode, NodeConfig, PublicTxBody, TxBody, TxEnvelope, TxKind, DEFAULT_CHAIN_ID,
    };
    use fort_state::MemoryStateProvider;
    use fort_vm::FortVm;
    use std::sync::Arc;

    const FRC20_FORLICA: &str = r#"
pragma forlica ^0.1.0;

interface IFRC165 {
    function supportsInterface(bytes4 interfaceId) external view returns (bool);
}

interface IFRC20 {
    event Transfer(tag32 indexed from, tag32 indexed to, uint256 value);
    event Approval(tag32 indexed owner, tag32 indexed spender, uint256 value);

    function name() external view returns (string memory);
    function symbol() external view returns (string memory);
    function decimals() external view returns (uint8);
    function iconUrl() external view returns (string memory);
    function totalSupply() external view returns (uint256);
    function balanceOf(tag32 owner) external view returns (uint256);
    function transfer(tag32 to, uint256 amount) external returns (bool);
    function approve(tag32 spender, uint256 amount) external returns (bool);
    function allowance(tag32 owner, tag32 spender) external view returns (uint256);
    function transferFrom(tag32 from, tag32 to, uint256 amount) external returns (bool);
}

contract FRC20 is IFRC20, IFRC165 {
    string public name;
    string public symbol;
    uint8 public decimals;
    string public iconUrl;
    uint256 public totalSupply;

    mapping(tag32 => uint256) public balanceOf;
    mapping(tag32 => mapping(tag32 => uint256)) public allowance;

    constructor(
        string memory _name,
        string memory _symbol,
        uint8 _decimals,
        string memory _iconUrl,
        uint256 _initialSupply,
        tag32 _initialHolder
    ) {
        name = _name;
        symbol = _symbol;
        decimals = _decimals;
        iconUrl = _iconUrl;
        totalSupply = _initialSupply;
        balanceOf[_initialHolder] = _initialSupply;
        emit Transfer(tag32(0), _initialHolder, _initialSupply);
    }

    function transfer(tag32 to, uint256 amount) external returns (bool) {
        tag32 sender = msg.sender;
        require(balanceOf[sender] >= amount, "FRC20: insufficient balance");
        balanceOf[sender] -= amount;
        balanceOf[to] += amount;
        emit Transfer(sender, to, amount);
        return true;
    }

    function approve(tag32 spender, uint256 amount) external returns (bool) {
        tag32 sender = msg.sender;
        allowance[sender][spender] = amount;
        emit Approval(sender, spender, amount);
        return true;
    }

    function transferFrom(tag32 from, tag32 to, uint256 amount) external returns (bool) {
        tag32 spender = msg.sender;
        require(allowance[from][spender] >= amount, "FRC20: insufficient allowance");
        require(balanceOf[from] >= amount, "FRC20: insufficient balance");
        allowance[from][spender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        emit Transfer(from, to, amount);
        return true;
    }
}
"#;

    #[test]
    fn rejects_floating_point_source_at_lex_time() {
        let bad_lit = "pragma forlica ^0.1.0; contract Bad { uint256 x = 1.5; }";
        assert!(compile_source(bad_lit, None).is_err());

        let bad_ty = "pragma forlica ^0.1.0; contract Bad { f64 x; }";
        assert!(compile_source(bad_ty, None).is_err());
    }

    #[tokio::test]
    async fn compiles_frc20_forlica_and_executes_on_fort_node() {
        let out = compile_source(FRC20_FORLICA, None).expect("compile FRC20.for");

        // Verify exact FRC-165 interface ID (`0xb03c3088`) & FIP-4 selectors in ABI!
        assert!(out
            .abi
            .interface_ids
            .iter()
            .any(|(n, id)| n == "IFRC20" && id == "0xb03c3088"));

        // Verify compiled component passes FortVm's strict integer-only Chain Mode gate!
        let vm = FortVm::with_defaults().unwrap();
        let _prepared = vm
            .prepare_contract(&out.solid_bytes)
            .expect("Forlica component must pass FortVm integer-only validation gate");

        // Deploy & execute end-to-end on a live FortNode (using legacy_v4 for fast unit-test dispatch)!
        let mut cfg = NodeConfig::devnet_default().unwrap();
        cfg.protocol_schedule = fort_node::ProtocolSchedule::legacy_v4();
        let node = FortNode::new(cfg, Arc::new(MemoryStateProvider::new()), vm);
        let alice = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let bob = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        node.credit_genesis_account(alice.address(), 1_000_000_000_000)
            .unwrap();

        // 1. Deploy compiled FRC20.for `.solid` contract
        let deploy = TxEnvelope::sign_public(
            TxBody {
                chain_id: DEFAULT_CHAIN_ID,
                gas_limit: 5_000_000,
                gas_price: 100,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Public(PublicTxBody {
                    sender: None,
                    nonce: 0,
                    to: None,
                    value: 0,
                    data: out.solid_bytes.clone(),
                }),
            },
            &alice,
        )
        .unwrap();
        node.submit_tx(deploy).unwrap();
        let b1 = node.produce_block_now().await.unwrap();
        let contract = b1.receipts[0]
            .deployed_contract
            .expect("deployed FRC20.for");

        let alice_tag = fort_crypto::derive_public_caller_tag(&alice.address(), &contract);
        let bob_tag = fort_crypto::derive_public_caller_tag(&bob.address(), &contract);

        // 2. Call constructor `init(string,string,u8,string,uint256,tag32)` with 1,000 * 10^18 initial supply!
        let mut init_pl = Vec::new();
        init_pl.extend_from_slice(&fip4_selector(
            "init(string,string,u8,string,uint256,tag32)",
        ));
        for s in ["Forlica Token", "FORC"] {
            init_pl.extend_from_slice(&(s.len() as u16).to_le_bytes());
            init_pl.extend_from_slice(s.as_bytes());
        }
        init_pl.push(18u8);
        let icon = "https://fortitude.grexie.com/tokens/tfrc20.svg";
        init_pl.extend_from_slice(&(icon.len() as u16).to_le_bytes());
        init_pl.extend_from_slice(icon.as_bytes());
        let initial_supply: u128 = 1_000_000_000_000_000_000_000; // 1,000 * 10^18
        init_pl.extend_from_slice(&initial_supply.to_le_bytes());
        init_pl.extend_from_slice(&[0u8; 16]);
        init_pl.extend_from_slice(&alice_tag);

        let tx_init = TxEnvelope::sign_public(
            TxBody {
                chain_id: DEFAULT_CHAIN_ID,
                gas_limit: 2_000_000,
                gas_price: 100,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Public(PublicTxBody {
                    sender: None,
                    nonce: 1,
                    to: Some(contract),
                    value: 0,
                    data: init_pl,
                }),
            },
            &alice,
        )
        .unwrap();
        node.submit_tx(tx_init).unwrap();
        let b2 = node.produce_block_now().await.unwrap();
        assert!(
            b2.receipts[0].success,
            "init failed: {}",
            b2.receipts[0].status
        );

        // 3. Transfer 250 * 10^18 from Alice to Bob using `transfer(tag32,uint256)` (`0x3b1f033a`)!
        let transfer_amt: u128 = 250_000_000_000_000_000_000;
        let mut xfer_pl = Vec::from(fip4_selector("transfer(tag32,uint256)"));
        xfer_pl.extend_from_slice(&bob_tag);
        xfer_pl.extend_from_slice(&transfer_amt.to_le_bytes());
        xfer_pl.extend_from_slice(&[0u8; 16]);

        let tx_xfer = TxEnvelope::sign_public(
            TxBody {
                chain_id: DEFAULT_CHAIN_ID,
                gas_limit: 2_000_000,
                gas_price: 100,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Public(PublicTxBody {
                    sender: None,
                    nonce: 2,
                    to: Some(contract),
                    value: 0,
                    data: xfer_pl,
                }),
            },
            &alice,
        )
        .unwrap();
        node.submit_tx(tx_xfer).unwrap();
        let b3 = node.produce_block_now().await.unwrap();
        assert!(
            b3.receipts[0].success,
            "transfer failed: {}",
            b3.receipts[0].status
        );
        assert_eq!(b3.receipts[0].output, vec![1u8]);

        // 4. Query `supportsInterface(0xb03c3088)`, `name()`, `decimals()`, `iconUrl()`, and `balanceOf(bob)`!
        let mut sup_pl = Vec::from(fip4_selector("supportsInterface(bytes4)"));
        sup_pl.extend_from_slice(&[0xb0, 0x3c, 0x30, 0x88]);
        let mut bal_pl = Vec::from(fip4_selector("balanceOf(tag32)"));
        bal_pl.extend_from_slice(&bob_tag);

        for (i, payload) in [
            sup_pl,
            Vec::from(fip4_selector("name()")),
            Vec::from(fip4_selector("decimals()")),
            Vec::from(fip4_selector("iconUrl()")),
            bal_pl,
        ]
        .into_iter()
        .enumerate()
        {
            let q = TxEnvelope::sign_public(
                TxBody {
                    chain_id: DEFAULT_CHAIN_ID,
                    gas_limit: 1_000_000,
                    gas_price: 100,
                    read_set: vec![],
                    write_set: vec![],
                    kind: TxKind::Public(PublicTxBody {
                        sender: None,
                        nonce: 3 + i as u64,
                        to: Some(contract),
                        value: 0,
                        data: payload,
                    }),
                },
                &alice,
            )
            .unwrap();
            node.submit_tx(q).unwrap();
        }
        let b4 = node.produce_block_now().await.unwrap();
        assert_eq!(
            b4.receipts[0].output,
            vec![1u8],
            "FRC-165 must return true for 0xb03c3088"
        );
        assert_eq!(&b4.receipts[1].output[2..], b"Forlica Token");
        assert_eq!(b4.receipts[2].output, vec![18u8]);
        assert_eq!(&b4.receipts[3].output[2..], icon.as_bytes());
        let mut expected_bob = [0u8; 32];
        expected_bob[..16].copy_from_slice(&transfer_amt.to_le_bytes());
        assert_eq!(b4.receipts[4].output, expected_bob);

        // [P1-07] Verify canonical FRC-20 storage key parity (`m:name`, `m:sym`, `m:dec`, `b:<tag32>`)
        // AND read-only `call_contract_readonly` match 1-for-1 with the contract getters!
        assert_eq!(
            node.get_storage(&contract, b"m:name").unwrap().as_deref(),
            Some(b"Forlica Token".as_slice())
        );
        assert_eq!(
            node.get_storage(&contract, b"m:dec").unwrap().as_deref(),
            Some(&[18u8][..])
        );
        let mut bob_key = b"b:".to_vec();
        bob_key.extend_from_slice(&bob_tag);
        assert_eq!(
            node.get_storage(&contract, &bob_key).unwrap().as_deref(),
            Some(expected_bob.as_slice())
        );
        let mut bal_call = Vec::from(fip4_selector("balanceOf(tag32)"));
        bal_call.extend_from_slice(&bob_tag);
        let ro_out = node
            .call_contract_readonly(contract, [0u8; 32], bal_call)
            .await
            .expect("read-only balanceOf");
        assert_eq!(ro_out, expected_bob);

        // [P1-07] Verify typed event log `for:log:<seq>` includes event name + ALL ABI arguments (from, to, amount)!
        let mut log0_key = b"for:log:".to_vec();
        log0_key.extend_from_slice(&0u64.to_le_bytes());
        let log0 = node
            .get_storage(&contract, &log0_key)
            .unwrap()
            .expect("Transfer event log must be stored");
        // Format: u16 name_len(8) + "Transfer"(8) + u8 argc(3) + from(32) + to(32) + value(32) = 107 bytes!
        assert_eq!(log0.len(), 2 + 8 + 1 + 32 + 32 + 32);
        assert_eq!(&log0[2..10], b"Transfer");
        assert_eq!(log0[10], 3);
    }

    #[test]
    fn parses_ifrc1155_arrays_and_rejects_incomplete_interface_impl() {
        // [P1-07] IFRC1155 dynamic array parameters MUST parse cleanly!
        let ifrc1155 = r#"
pragma forlica ^0.1.0;
interface IFRC1155 {
    function balanceOf(tag32 account, uint256 id) external view returns (uint256);
    function balanceOfBatch(tag32[] memory accounts, uint256[] memory ids) external view returns (uint256[] memory);
    function setApprovalForAll(tag32 operator, bool approved) external returns (bool);
}
"#;
        let unit = parser::parse(ifrc1155).expect("IFRC1155 array syntax must parse");
        assert_eq!(unit.interfaces[0].functions.len(), 3);

        // [P1-07] Declaring `is IFRC20` without implementing required methods MUST fail compile!
        let incomplete = r#"
pragma forlica ^0.1.0;
interface IFRC20 {
    function name() external view returns (string memory);
    function transfer(tag32 to, uint256 amount) external returns (bool);
}
contract FakeToken is IFRC20 {
    string public name;
}
"#;
        let err = compile_source(incomplete, None).unwrap_err().to_string();
        assert!(
            err.contains("transfer(tag32,uint256)"),
            "unexpected error: {err}"
        );

        // [P1-11] Dynamic array `uint256[]` parameter & return MUST compile to valid integer-only `.solid`!
        let batch_src = r#"
pragma forlica ^0.1.0;
contract BatchEcho {
    function echoAmounts(uint256[] memory amounts) external pure returns (uint256[] memory) {
        return amounts;
    }
}
"#;
        let compiled = compile_source(batch_src, None).expect("uint256[] ABI must compile");
        let vm = FortVm::with_defaults().unwrap();
        vm.prepare_contract(&compiled.solid_bytes)
            .expect("compiled uint256[] contract must pass FortVm gate");
    }
}
