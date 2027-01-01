//! End-to-End `v0.5.3` `FIP-114` Level 2 & Hardened Private Shielded FRC Suite Integration Tests:
//! - Compiles and validates hardened `FRC34.for`, `FRC734.for`, `FRC3455.for`, `FRC2634.for`, `FRC4634.for`
//! - Verifies ZERO `solid:chain-ctx/context::caller-tag` Wasm imports across all 5 private standards
//! - Verifies all 5 compiled `.solid` artifacts pass `FortVm`'s integer-only gate and fit `<= 64 KiB`
//! - Verifies Protocol V8 charges exact V8 `verify_stark_cost` and returns `false` (no rolling-upgrade trap!)
//!   while Protocol V9 verifies `FTL2ST01` & meters `proof_weight` fuel
//! - Executes real Plonky3 KoalaBear + Poseidon2-16 ZK-STARK proofs across every lifecycle operation
//! - Verifies EVERY pre-deployment audit remediation: mint/yield/deposit replay rejection, URI front-run
//!   rejection, cross-chain `domainSeparator` enforcement, owner-bound permits with private deadlines,
//!   isolated KV map creation/update without spoofing or forking, duplicate output rejection, asymmetric
//!   vault virtual offsets + redemption claims, compiler soundness rejections, and 3-validator Chain `4314`
//!   in-place V8 -> V9 signaling upgrade preserving blocks `1..=9`!

use forc::{
    circuit::{CompiledForlicaCircuit, PrivateBinding, PublicBinding},
    compile_for, StorageTarget,
};
use fort_crypto::{
    compile_l2_program, fip4_selector, hash_bytes_to_koala_bytes32, koala_digest_to_bytes32,
    koala_empty_subtree_hashes, koala_merkle_hash_bytes32_strict, sha3_256, Address,
    Fip114L2Witness, DOM_FRC2634_CONSUME_NF, DOM_FRC2634_NF, DOM_FRC2634_PERMIT,
    DOM_FRC2634_SPEND, DOM_FRC2634_SPENDER, DOM_FRC3455_ENTRY, DOM_FRC3455_MINT_NF,
    DOM_FRC3455_NF, DOM_FRC34_ENTRY, DOM_FRC34_KV, DOM_FRC34_KV_INIT, DOM_FRC34_MAP,
    DOM_FRC34_MINT_NF, DOM_FRC34_NF, DOM_FRC34_OWNER, DOM_FRC4634_CLAIM, DOM_FRC4634_CLAIM_NF,
    DOM_FRC4634_DEPOSIT_NF, DOM_FRC4634_NF, DOM_FRC4634_SHARE, DOM_FRC4634_YIELD_NF, DOM_FRC734_NF,
    DOM_FRC734_NFT,
    DOM_SPEND_PK, KOALA_TREE_DEPTH,
};
use fort_state::{
    AccessScope, Account, MemoryStateProvider, StateProvider, StateSnapshot, StateWriteBatch,
};
use fort_vm::{ChainCallContext, FortVm, VmExecutionResult, VmStatus, MAX_DEPLOY_CODE_BYTES};
use fort_zk::koala::{
    bytes32_to_koala_hashed, bytes32_to_koala_strict, limbs5_pad8, p2_sponge, u128_to_limbs5,
    KoalaDigest,
};
use std::collections::HashMap;
use std::sync::Arc;

const TEST_CHAIN_ID: u64 = 4314;

fn test_genesis_hash() -> [u8; 32] {
    fort_node::default_genesis_hash(TEST_CHAIN_ID)
}

/// Exact client-side depth-20 KoalaBear Poseidon2-16 incremental Merkle tree mirroring
/// `forc`'s on-chain `shielded mapping` tree bit-for-bit.
struct ClientShieldedTree {
    leaves: Vec<[u8; 32]>,
    zeros: [[u8; 32]; KOALA_TREE_DEPTH + 1],
}

impl ClientShieldedTree {
    fn new() -> Self {
        let z = koala_empty_subtree_hashes();
        let zeros = std::array::from_fn(|i| koala_digest_to_bytes32(&z[i]));
        Self {
            leaves: Vec::new(),
            zeros,
        }
    }

    fn insert(&mut self, leaf: [u8; 32]) -> usize {
        let idx = self.leaves.len();
        self.leaves.push(leaf);
        idx
    }

    fn root(&self) -> [u8; 32] {
        if self.leaves.is_empty() {
            return self.zeros[KOALA_TREE_DEPTH];
        }
        let mut level = self.leaves.clone();
        for lv in 0..KOALA_TREE_DEPTH {
            let mut next = Vec::with_capacity(level.len().div_ceil(2));
            let mut i = 0;
            while i < level.len() {
                let left = level[i];
                let right = if i + 1 < level.len() {
                    level[i + 1]
                } else {
                    self.zeros[lv]
                };
                next.push(koala_merkle_hash_bytes32_strict(&left, &right).unwrap());
                i += 2;
            }
            level = next;
        }
        level[0]
    }

    fn merkle_path(&self, leaf_idx: usize) -> Vec<(bool, KoalaDigest)> {
        assert!(leaf_idx < self.leaves.len());
        let mut level = self.leaves.clone();
        let mut pos = leaf_idx;
        let mut path = Vec::with_capacity(KOALA_TREE_DEPTH);
        for lv in 0..KOALA_TREE_DEPTH {
            let is_right = (pos & 1) == 1;
            let sib_pos = if is_right { pos - 1 } else { pos + 1 };
            let sib_bytes = if sib_pos < level.len() {
                level[sib_pos]
            } else {
                self.zeros[lv]
            };
            path.push((is_right, bytes32_to_koala_strict(&sib_bytes).unwrap()));
            let mut next = Vec::with_capacity(level.len().div_ceil(2));
            let mut i = 0;
            while i < level.len() {
                let left = level[i];
                let right = if i + 1 < level.len() {
                    level[i + 1]
                } else {
                    self.zeros[lv]
                };
                next.push(koala_merkle_hash_bytes32_strict(&left, &right).unwrap());
                i += 2;
            }
            level = next;
            pos >>= 1;
        }
        path
    }
}

fn d_hash(tag: &[u8]) -> KoalaDigest {
    let h = sha3_256(tag);
    bytes32_to_koala_hashed(&h)
}

fn d_bytes(d: &KoalaDigest) -> [u8; 32] {
    koala_digest_to_bytes32(d)
}

/// Computes the exact on-chain
/// `domainSeparator = crypto.poseidon2Compress(crypto.poseidon2Compress(crypto.poseidon2(this.address), crypto.poseidon2(chainId)), crypto.poseidon2(genesisHash))`.
fn compute_domain_sep(
    addr: Address,
    chain_id: u64,
    genesis_hash: [u8; 32],
) -> ([u8; 32], KoalaDigest) {
    let a = hash_bytes_to_koala_bytes32(addr.as_bytes());
    let c = hash_bytes_to_koala_bytes32(&chain_id.to_le_bytes());
    let g = hash_bytes_to_koala_bytes32(&genesis_hash);
    let base_dom = koala_merkle_hash_bytes32_strict(&a, &c).unwrap();
    let ds = koala_merkle_hash_bytes32_strict(&base_dom, &g).unwrap();
    (ds, bytes32_to_koala_strict(&ds).unwrap())
}

fn push_fip4_bytes(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u16).to_le_bytes());
    buf.extend_from_slice(data);
}

fn push_l2_proof(buf: &mut Vec<u8>, proof: &[u8]) {
    buf.extend_from_slice(&(proof.len() as u32).to_le_bytes());
    buf.extend_from_slice(proof);
}

fn read_example(name: &str) -> String {
    let path = format!("{}/../../examples/forlica/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("failed to read {path}: {e}"))
}

fn prove_forlica_circuit(
    circ: &CompiledForlicaCircuit,
    contract_addr: Address,
    priv_digests: &HashMap<&str, KoalaDigest>,
    priv_u128s: &HashMap<&str, u128>,
    priv_bools: &HashMap<&str, bool>,
    priv_paths: &HashMap<&str, Vec<(bool, KoalaDigest)>>,
    pub_digests: &HashMap<&str, [u8; 32]>,
    pub_u128s: &HashMap<&str, u128>,
    pub_u64s: &HashMap<&str, u64>,
    zk_seed: [u8; 32],
) -> Result<Vec<u8>, String> {
    let mut w = Fip114L2Witness::default();
    let max_wd = circ
        .private_bindings
        .iter()
        .filter_map(|b| match b {
            PrivateBinding::WitnessDigest { witness_idx, .. } => Some(*witness_idx as usize + 1),
            _ => None,
        })
        .max()
        .unwrap_or(0);
    w.digests = vec![[p3_field::PrimeCharacteristicRing::ZERO; 8]; max_wd];

    let max_mp = circ
        .private_bindings
        .iter()
        .filter_map(|b| match b {
            PrivateBinding::MerklePath20 { path_idx, .. } => Some(*path_idx as usize + 1),
            _ => None,
        })
        .max()
        .unwrap_or(0);
    w.merkle_paths = vec![Vec::new(); max_mp];

    for pb in &circ.private_bindings {
        match pb {
            PrivateBinding::InitReg { name, reg_idx } => {
                w.init_regs[*reg_idx as usize] = *priv_digests
                    .get(name.as_str())
                    .ok_or_else(|| format!("missing private InitReg `{name}`"))?;
            }
            PrivateBinding::WitnessDigest { name, witness_idx } => {
                w.digests[*witness_idx as usize] = *priv_digests
                    .get(name.as_str())
                    .ok_or_else(|| format!("missing private WitnessDigest `{name}`"))?;
            }
            PrivateBinding::Uint128Val { name, val_idx } => {
                if let Some(pname) = name.strip_prefix("__pub_") {
                    let v = pub_u128s
                        .get(pname)
                        .copied()
                        .or_else(|| pub_u64s.get(pname).map(|&x| x as u128))
                        .ok_or_else(|| format!("missing public numeric `{pname}`"))?;
                    w.values[*val_idx as usize] = v;
                } else {
                    w.values[*val_idx as usize] = *priv_u128s
                        .get(name.as_str())
                        .ok_or_else(|| format!("missing private uint128 `{name}`"))?;
                }
            }
            PrivateBinding::ActiveBool { name } => {
                w.active_flag = *priv_bools
                    .get(name.as_str())
                    .ok_or_else(|| format!("missing private bool `{name}`"))?;
            }
            PrivateBinding::MerklePath20 { name, path_idx } => {
                w.merkle_paths[*path_idx as usize] = priv_paths
                    .get(name.as_str())
                    .ok_or_else(|| format!("missing private merkle20 `{name}`"))?
                    .clone();
            }
        }
    }

    let mut pub_blocks = Vec::with_capacity(circ.public_bindings.len());
    for b in &circ.public_bindings {
        let dig = match b {
            PublicBinding::ContractAddress => bytes32_to_koala_hashed(contract_addr.as_bytes()),
            PublicBinding::CanonicalDigest { param_name } => {
                let raw = pub_digests
                    .get(param_name.as_str())
                    .ok_or_else(|| format!("missing public canonical bytes32 `{param_name}`"))?;
                bytes32_to_koala_strict(raw)?
            }
            PublicBinding::HashedBytes32 { param_name } => {
                let raw = pub_digests
                    .get(param_name.as_str())
                    .ok_or_else(|| format!("missing public hashed bytes32 `{param_name}`"))?;
                bytes32_to_koala_hashed(raw)
            }
            PublicBinding::HashedDynamic { param_name } => {
                let raw = pub_digests
                    .get(param_name.as_str())
                    .ok_or_else(|| format!("missing public hashed dynamic `{param_name}`"))?;
                bytes32_to_koala_strict(raw)?
            }
            PublicBinding::Uint128Limbs { param_name } => {
                let v = *pub_u128s
                    .get(param_name.as_str())
                    .ok_or_else(|| format!("missing public uint128 `{param_name}`"))?;
                limbs5_pad8(u128_to_limbs5(v))
            }
            PublicBinding::ScalarU64Limbs { param_name } => {
                let v = *pub_u64s
                    .get(param_name.as_str())
                    .ok_or_else(|| format!("missing public u64 `{param_name}`"))?;
                limbs5_pad8(u128_to_limbs5(v as u128))
            }
        };
        pub_blocks.push(dig);
    }

    let compiled = compile_l2_program(&circ.program)?;
    assert_eq!(hex::encode(compiled.verifier_id), circ.verifier_id_hex);
    compiled.prove_v2_for_protocol(&w, &pub_blocks, TEST_CHAIN_ID, contract_addr.as_bytes(), zk_seed, 9)
}

struct ContractHarness {
    vm: FortVm,
    provider: Arc<MemoryStateProvider>,
    addr: Address,
    code_hash: [u8; 32],
    component: Vec<u8>,
    height: u64,
}

impl ContractHarness {
    fn deploy(
        vm: FortVm,
        provider: Arc<MemoryStateProvider>,
        addr: Address,
        solid_bytes: &[u8],
    ) -> Self {
        let prep = vm.prepare_contract(solid_bytes).expect("prepare contract");
        let mut batch = StateWriteBatch::default();
        batch.code.insert(prep.code_hash, prep.component_bytes.clone());
        batch.accounts.insert(
            addr,
            Account {
                code_hash: Some(prep.code_hash),
                ..Default::default()
            },
        );
        provider.commit_batch(batch).unwrap();
        Self {
            vm,
            provider,
            addr,
            code_hash: prep.code_hash,
            component: prep.component_bytes,
            height: 10,
        }
    }

    async fn call(&mut self, payload: Vec<u8>, random_caller_tag: [u8; 32]) -> VmExecutionResult {
        let ctx = ChainCallContext {
            block_height: self.height,
            block_timestamp: 1_750_000_000 + self.height,
            caller_tag: random_caller_tag,
            contract_address: self.addr,
            tx_hash: [0u8; 32],
            attached_value_commitment: [0u8; 32],
            disclosed_value: None,
            has_mode_b_deposit: false,
        };
        let snap = StateSnapshot::from_provider(self.provider.clone() as Arc<dyn StateProvider>);
        let res = self
            .vm
            .execute_contract(
                self.code_hash,
                &self.component,
                ctx,
                payload,
                10_000_000,
                snap,
                AccessScope::Unrestricted,
                0,
            )
            .await
            .expect("vm execution");
        if res.status.is_success() {
            if let Some(wb) = res.write_batch.clone() {
                self.provider.commit_batch(wb).unwrap();
            }
        }
        res
    }

    async fn view(&mut self, payload: Vec<u8>) -> Vec<u8> {
        let res = self.call(payload, [0u8; 32]).await;
        match res.status {
            VmStatus::Success(out) => out,
            other => panic!("view call failed: {other:?}"),
        }
    }
}

#[test]
fn forc_l2_rejects_unsafe_circuit_constructs_and_audit_soundness_hazards() {
    // 1. Unbounded `while` inside circuit MUST fail
    let bad_while = r#"
        contract Bad {
            function f(private bytes32 sk, bytes32 pk, bytes memory zkProof) external shielded returns (bool) {
                circuit {
                    while (true) {}
                    require(poseidon2(DOM_SPEND_PK, sk) == pk);
                }
                return true;
            }
        }
    "#;
    assert!(compile_for(bad_while, None, StorageTarget::Slots).is_err());

    // 2. Ambient state read inside circuit MUST fail
    let bad_state = r#"
        contract Bad {
            bytes32 private secret;
            function f(private bytes32 sk, bytes32 pk, bytes memory zkProof) external shielded returns (bool) {
                circuit {
                    require(poseidon2(DOM_SPEND_PK, secret) == pk);
                }
                return true;
            }
        }
    "#;
    assert!(compile_for(bad_state, None, StorageTarget::Slots).is_err());

    // 3. msg.callerTag inside circuit MUST fail
    let bad_caller = r#"
        contract Bad {
            function f(private bytes32 sk, bytes32 pk, bytes memory zkProof) external shielded returns (bool) {
                circuit {
                    require(poseidon2(DOM_SPEND_PK, msg.callerTag) == pk);
                }
                return true;
            }
        }
    "#;
    assert!(compile_for(bad_caller, None, StorageTarget::Slots).is_err());

    // 4. Plaintext indexing of `noteset` MUST fail
    let bad_smap = r#"
        contract Bad {
            noteset private balances;
            function leak(bytes32 k) external view returns (uint128) {
                return balances[k];
            }
        }
    "#;
    assert!(compile_for(bad_smap, None, StorageTarget::Slots).is_err());

    // 5. `[AUDIT-CRIT-02]`: uint128 multiplication or literal >= 2 MUST NOT fall back to FieldAlu!
    let bad_mul = r#"
        contract Bad {
            function f(private uint128 a, private uint128 b, uint128 c, bytes memory zkProof) external shielded returns (bool) {
                circuit {
                    require(a * b == c);
                }
                return true;
            }
        }
    "#;
    assert!(
        compile_for(bad_mul, None, StorageTarget::Slots).is_err(),
        "uint128 multiplication inside circuit MUST be rejected"
    );

    let bad_lit = r#"
        contract Bad {
            function f(private uint128 a, uint128 c, bytes memory zkProof) external shielded returns (bool) {
                circuit {
                    require(a + 2 == c);
                }
                return true;
            }
        }
    "#;
    assert!(
        compile_for(bad_lit, None, StorageTarget::Slots).is_err(),
        "uint128 literal >= 2 inside circuit MUST be rejected"
    );

    // 6. `[AUDIT-CRIT-03]`: reusing same `private merkle20` across two merkleRoot() calls MUST fail!
    let bad_merkle_reuse = r#"
        contract Bad {
            function f(private bytes32 a, private bytes32 b, private merkle20 path, bytes32 r0, bytes32 r1, bytes memory zkProof) external shielded returns (bool) {
                circuit {
                    require(merkleRoot(a, path) == r0);
                    require(merkleRoot(b, path) == r1);
                }
                return true;
            }
        }
    "#;
    assert!(
        compile_for(bad_merkle_reuse, None, StorageTarget::Slots).is_err(),
        "reusing private merkle20 across two merkleRoot() calls MUST be rejected"
    );

    // 7. `[AUDIT-H01]`: duplicate parameter names across private/public params MUST fail!
    let bad_dup_param = r#"
        contract Bad {
            function f(private bytes32 x, bytes32 x, bytes memory zkProof) external shielded returns (bool) {
                circuit {
                    require(poseidon2(DOM_SPEND_PK, x) == x);
                }
                return true;
            }
        }
    "#;
    assert!(compile_for(bad_dup_param, None, StorageTarget::Slots).is_err());

    // 8. `[AUDIT-H03]`: nested `circuit { ... }` inside `if` or `constructor` MUST fail!
    let bad_nested = r#"
        contract Bad {
            function f(private bytes32 sk, bytes32 pk, bool flag, bytes memory zkProof) external shielded returns (bool) {
                if (flag) {
                    circuit {
                        require(poseidon2(DOM_SPEND_PK, sk) == pk);
                    }
                }
                return true;
            }
        }
    "#;
    assert!(compile_for(bad_nested, None, StorageTarget::Slots).is_err());

    // 9. `[AUDIT-M04]`: `private` constructor parameter MUST fail!
    let bad_ctor = r#"
        contract Bad {
            constructor(private bytes32 secret) {}
        }
    "#;
    assert!(compile_for(bad_ctor, None, StorageTarget::Slots).is_err());

    // 10. `[AUDIT-L02]`: `merkle20` as state variable MUST fail!
    let bad_mvar = r#"
        contract Bad {
            merkle20 private p;
        }
    "#;
    assert!(compile_for(bad_mvar, None, StorageTarget::Slots).is_err());

    // 11. `[AUDIT-M05]`: internal call to `shielded` function MUST fail!
    let bad_internal = r#"
        contract Bad {
            function s(private bytes32 sk, bytes32 pk, bytes memory zkProof) external shielded returns (bool) {
                circuit {
                    require(poseidon2(DOM_SPEND_PK, sk) == pk);
                }
                return true;
            }
            function caller(bytes32 pk, bytes memory pf) external returns (bool) {
                return s(pk, pf);
            }
        }
    "#;
    assert!(compile_for(bad_internal, None, StorageTarget::Slots).is_err());

    // 12. `[MEDIUM-R1]`: public `for` loop MUST compile cleanly while shadowing an outer param MUST fail!
    let good_pub_for = r#"
        contract GoodFor {
            function sum4() external pure returns (uint64) {
                uint64 acc = 0;
                for (uint32 i = 0; i < 4; i += 1) {
                    acc = acc + uint64(i);
                }
                return acc;
            }
        }
    "#;
    compile_for(good_pub_for, None, StorageTarget::Slots)
        .expect("valid public for-loop MUST compile cleanly");
    let bad_shadow_for = r#"
        contract BadFor {
            function f(uint32 i) external pure returns (uint32) {
                for (uint32 i = 0; i < 4; i += 1) {
                    require(i < 10);
                }
                return i;
            }
        }
    "#;
    assert!(
        compile_for(bad_shadow_for, None, StorageTarget::Slots).is_err(),
        "for-loop variable shadowing an outer param MUST be rejected"
    );

    // 13. `[MEDIUM-R2]`: nested circuit `for` loops declaring same temp name MUST bind inner temp, not outer!
    let nested_for_circuit = r#"
        contract NestedCircuitFor {
            function f(private bytes32 a, private bytes32 b, bytes32 out, bytes memory zkProof) external shielded returns (bool) {
                circuit {
                    for (uint32 i = 0; i < 1; i += 1) {
                        bytes32 t = poseidon2(DOM_SPEND_PK, a);
                        for (uint32 j = 0; j < 1; j += 1) {
                            bytes32 t = poseidon2(DOM_SPEND_PK, b);
                            require(t == out);
                        }
                        require(t != out);
                    }
                }
                return true;
            }
        }
    "#;
    let nf_out = compile_for(nested_for_circuit, None, StorageTarget::Slots)
        .expect("nested circuit for-loop with shadowed inner temp MUST compile");
    let prog_dbg = format!("{:?}", nf_out.circuits[0].program.ops);
    // Ensure two distinct Poseidon2Sponge outputs are constrained differently (AssertEq vs AssertNeq on different regs!)
    assert!(prog_dbg.contains("AssertEq") && prog_dbg.contains("AssertNeq"));

    // 14. `[LOW-R1]`: deeply nested empty circuit `for` loops MUST be rejected by step budget!
    let empty_spin = r#"
        contract Spin {
            function f(private bytes32 a, bytes32 pk, bytes memory zkProof) external shielded returns (bool) {
                circuit {
                    for (uint32 a0 = 0; a0 < 20; a0 += 1) {
                        for (uint32 a1 = 0; a1 < 20; a1 += 1) {
                            for (uint32 a2 = 0; a2 < 20; a2 += 1) {
                            }
                        }
                    }
                    require(poseidon2(DOM_SPEND_PK, a) == pk);
                }
                return true;
            }
        }
    "#;
    assert!(
        compile_for(empty_spin, None, StorageTarget::Slots).is_err(),
        "deeply nested empty circuit for-loops MUST be rejected by step budget"
    );

    // 15. `[LOW-R2]`: composite `merkle20[]` and event `merkle20` MUST be rejected!
    let bad_merkle_arr = r#"
        contract BadArr {
            event BadEv(merkle20 p);
            merkle20[] private arr;
        }
    "#;
    assert!(
        compile_for(bad_merkle_arr, None, StorageTarget::Slots).is_err(),
        "composite merkle20[] and event merkle20 MUST be rejected"
    );
}

#[test]
fn all_five_private_frc_standards_compile_under_64kib_and_never_import_caller_tag() {
    let vm = FortVm::with_v9_defaults().unwrap();
    let files = [
        ("FRC34.for", "FRC34", 5usize),
        ("FRC734.for", "FRC734", 3usize),
        ("FRC3455.for", "FRC3455", 4usize),
        ("FRC2634.for", "FRC2634", 3usize),
        ("FRC4634.for", "FRC4634", 5usize),
    ];
    for (file, contract_name, expected_circuits) in files {
        let src = read_example(file);
        let out = compile_for(&src, Some(contract_name), StorageTarget::Slots)
            .unwrap_or_else(|e| panic!("failed to compile {file}: {e}"));
        assert!(
            out.solid_bytes.len() <= MAX_DEPLOY_CODE_BYTES,
            "{contract_name} .solid size {} exceeds 64 KiB!",
            out.solid_bytes.len()
        );
        assert_eq!(out.circuits.len(), expected_circuits);
        // PRIVACY INVARIANT: ZERO `caller-tag` import anywhere in the compiled Wasm component!
        assert!(
            !out.wat.contains("\"caller-tag\""),
            "{contract_name} MUST NEVER import solid:chain-ctx/context::caller-tag!"
        );
        // Passes FortVm strict integer-only gate + Component Model instantiation check
        vm.prepare_contract(&out.solid_bytes)
            .unwrap_or_else(|e| panic!("{contract_name} failed FortVm prepare_contract: {e}"));

        let (iface_name, iface_id) = out
            .abi
            .interface_ids
            .iter()
            .find(|(n, _)| n.as_str() != "IFRC165")
            .expect("standard interface");
        println!(
            "PRIVATE_FRC {:8} iface={}:{} wasm={}B solid={}B circuits={}",
            contract_name,
            iface_name,
            iface_id,
            out.component_wasm.len(),
            out.solid_bytes.len(),
            out.circuits.len()
        );
        for c in &out.circuits {
            println!(
                "  circuit {:24} sel={} log_rows={} weight={} pubs={} vid={}",
                c.function_name,
                c.selector,
                c.log_rows,
                c.proof_weight,
                c.num_public_blocks,
                c.verifier_id_hex
            );
        }
    }
}

#[tokio::test]
async fn frc34_end_to_end_shielded_maps_privacy_theft_prevention_and_audit_fixes() {
    let out = compile_for(&read_example("FRC34.for"), Some("FRC34"), StorageTarget::Slots).unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let addr = Address([0x34; 32]);
    let genesis_hash = test_genesis_hash();
    let (domain_sep_bytes, domain_sep_d) = compute_domain_sep(addr, TEST_CHAIN_ID, genesis_hash);
    let mut h = ContractHarness::deploy(
        FortVm::with_v9_defaults().unwrap(),
        provider.clone(),
        addr,
        &out.solid_bytes,
    );

    let minter_sk = d_hash(b"frc34-minter-sk");
    let minter_comm = p2_sponge(DOM_SPEND_PK, &[minter_sk]);
    let alice_sk = d_hash(b"frc34-alice-sk");
    let alice_pk = p2_sponge(DOM_SPEND_PK, &[alice_sk]);
    let bob_sk = d_hash(b"frc34-bob-sk");
    let bob_pk = p2_sponge(DOM_SPEND_PK, &[bob_sk]);
    let zero_d: KoalaDigest = [p3_field::PrimeCharacteristicRing::ZERO; 8];

    // 1. Initialize FRC34 with _chainId = 4314 and _genesisHash
    let mut init_pl = Vec::from(fip4_selector(
        "init(string,string,u8,string,bytes32,uint128,u64,bytes32)",
    ));
    push_fip4_bytes(&mut init_pl, b"Shielded Fortitude Dollar");
    push_fip4_bytes(&mut init_pl, b"sUSD");
    init_pl.push(6);
    push_fip4_bytes(&mut init_pl, b"https://fortitude.grexie.com/frc34.svg");
    init_pl.extend_from_slice(&d_bytes(&minter_comm));
    init_pl.extend_from_slice(&1_000_000_000u128.to_le_bytes());
    init_pl.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_pl.extend_from_slice(&genesis_hash);
    let r_init = h.call(init_pl, [0x01; 32]).await;
    assert!(r_init.status.is_success(), "init failed: {:?}", r_init.status);
    assert_eq!(
        h.view(fip4_selector("domainSeparator()").to_vec()).await.as_slice(),
        &domain_sep_bytes
    );

    let mut tree = ClientShieldedTree::new();
    let mut kv_tree = ClientShieldedTree::new();

    // 2. Shielded Mint 1,000 sUSD to Alice (with unique mintNf!)
    let mint_nonce0 = d_hash(b"mint-nonce-0");
    let mint_nf0 = p2_sponge(DOM_FRC34_MINT_NF, &[domain_sep_d, minter_sk, mint_nonce0]);
    let alice_tweak0 = d_hash(b"alice-tweak-0");
    let alice_stealth0 = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, alice_tweak0]);
    let alice_blind0 = d_hash(b"alice-blind-0");
    let mtag_default = p2_sponge(DOM_FRC34_MAP, &[domain_sep_d, zero_d, zero_d]);
    let cm_alice0 = p2_sponge(
        DOM_FRC34_ENTRY,
        &[mtag_default, alice_stealth0, limbs5_pad8(u128_to_limbs5(1_000)), alice_blind0],
    );
    let decoy_stealth = d_hash(b"decoy-stealth-0");
    let decoy_blind = d_hash(b"decoy-blind-0");
    let cm_decoy0 = p2_sponge(
        DOM_FRC34_ENTRY,
        &[mtag_default, decoy_stealth, limbs5_pad8(u128_to_limbs5(0)), decoy_blind],
    );
    let enc_mint = b"mlkem768-ciphertext-mint-alice-1000".to_vec();
    let aux_mint = hash_bytes_to_koala_bytes32(&enc_mint);

    let c_mint = out.circuits.iter().find(|c| c.function_name == "shieldedMint").unwrap();
    let mint_proof = prove_forlica_circuit(
        c_mint,
        addr,
        &HashMap::from([
            ("minterSk", minter_sk),
            ("mintNonce", mint_nonce0),
            ("outMap0", zero_d),
            ("outSlot0", zero_d),
            ("outStealth0", alice_stealth0),
            ("outBlind0", alice_blind0),
            ("outMap1", zero_d),
            ("outSlot1", zero_d),
            ("outStealth1", decoy_stealth),
            ("outBlind1", decoy_blind),
        ]),
        &HashMap::from([("valOut0", 1_000u128), ("valOut1", 0u128)]),
        &HashMap::new(),
        &HashMap::new(),
        &HashMap::from([
            ("domainSep", domain_sep_bytes),
            ("minterComm", d_bytes(&minter_comm)),
            ("mintNf", d_bytes(&mint_nf0)),
            ("outCm0", d_bytes(&cm_alice0)),
            ("outCm1", d_bytes(&cm_decoy0)),
            ("auxHash", aux_mint),
        ]),
        &HashMap::from([("amount", 1_000u128)]),
        &HashMap::new(),
        [0x11; 32],
    )
    .expect("prove shieldedMint");

    let mut mint_pl = Vec::from(fip4_selector(
        "shieldedMint(bytes32,uint128,bytes32,bytes32,bytes32,bytes32,bytes32,bytes,bytes)",
    ));
    mint_pl.extend_from_slice(&domain_sep_bytes);
    mint_pl.extend_from_slice(&1_000u128.to_le_bytes());
    mint_pl.extend_from_slice(&d_bytes(&minter_comm));
    mint_pl.extend_from_slice(&d_bytes(&mint_nf0));
    mint_pl.extend_from_slice(&d_bytes(&cm_alice0));
    mint_pl.extend_from_slice(&d_bytes(&cm_decoy0));
    mint_pl.extend_from_slice(&aux_mint);
    push_fip4_bytes(&mut mint_pl, &enc_mint);
    push_l2_proof(&mut mint_pl, &mint_proof);

    // PROTOCOL V8 PARITY CHECK (`[AUDIT-CRIT-01]`): under V8, FTL2ST01 MUST charge exact V8 fuel
    // and return `false` (`VmStatus::Reverted("...invalid shielded proof...")`) — NEVER trap!
    let vm_v8 = FortVm::with_v8_defaults().unwrap();
    let r_v8 = vm_v8
        .execute_contract(
            h.code_hash,
            &h.component,
            ChainCallContext {
                block_height: 9,
                block_timestamp: 1_750_000_009,
                caller_tag: [0x02; 32],
                contract_address: addr,
                tx_hash: [0u8; 32],
                attached_value_commitment: [0u8; 32],
                disclosed_value: None,
                has_mode_b_deposit: false,
            },
            mint_pl.clone(),
            10_000_000,
            StateSnapshot::from_provider(provider.clone() as Arc<dyn StateProvider>),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert!(
        matches!(r_v8.status, VmStatus::Reverted(ref s) if s.contains("invalid shielded proof")),
        "Protocol V8 MUST return false (Reverted) cleanly without trapping, got {:?}",
        r_v8.status
    );
    assert!(
        r_v8.fuel_consumed >= fort_crypto::PqFuelSchedule::default().verify_stark_cost(mint_proof.len()),
        "Protocol V8 MUST charge full verify_stark_cost before returning false!"
    );

    // Execute real V9 shieldedMint
    let r_mint = h.call(mint_pl.clone(), [0x03; 32]).await;
    assert!(r_mint.status.is_success(), "V9 shieldedMint failed: {:?}", r_mint.status);
    let idx_alice0 = tree.insert(d_bytes(&cm_alice0));
    let _idx_decoy0 = tree.insert(d_bytes(&cm_decoy0));

    // `[CRIT-01]` REPLAY AUDIT: replaying the EXACT valid shieldedMint tx MUST REVERT!
    let r_mint_replay = h.call(mint_pl.clone(), [0x04; 32]).await;
    assert!(
        matches!(
            r_mint_replay.status,
            VmStatus::Reverted(ref s)
                if s.contains("nullifier already spent") || s.contains("commitment already exists")
        ),
        "shieldedMint replay MUST revert, got {:?}",
        r_mint_replay.status
    );

    // `[HIGH-01]` CROSS-CHAIN REPLAY AUDIT: proof generated for chain 9999 MUST REVERT on chain 4314!
    let (wrong_ds_bytes, wrong_ds_d) = compute_domain_sep(addr, 9999, genesis_hash);
    let wrong_nf = p2_sponge(DOM_FRC34_MINT_NF, &[wrong_ds_d, minter_sk, d_hash(b"wrong-chain-n")]);
    let wrong_mtag = p2_sponge(DOM_FRC34_MAP, &[wrong_ds_d, zero_d, zero_d]);
    let wrong_cm0 = p2_sponge(
        DOM_FRC34_ENTRY,
        &[wrong_mtag, alice_stealth0, limbs5_pad8(u128_to_limbs5(500)), alice_blind0],
    );
    let wrong_cm1 = p2_sponge(
        DOM_FRC34_ENTRY,
        &[wrong_mtag, decoy_stealth, limbs5_pad8(u128_to_limbs5(0)), decoy_blind],
    );
    let wrong_pf = prove_forlica_circuit(
        c_mint,
        addr,
        &HashMap::from([
            ("minterSk", minter_sk),
            ("mintNonce", d_hash(b"wrong-chain-n")),
            ("outMap0", zero_d),
            ("outSlot0", zero_d),
            ("outStealth0", alice_stealth0),
            ("outBlind0", alice_blind0),
            ("outMap1", zero_d),
            ("outSlot1", zero_d),
            ("outStealth1", decoy_stealth),
            ("outBlind1", decoy_blind),
        ]),
        &HashMap::from([("valOut0", 500u128), ("valOut1", 0u128)]),
        &HashMap::new(),
        &HashMap::new(),
        &HashMap::from([
            ("domainSep", wrong_ds_bytes),
            ("minterComm", d_bytes(&minter_comm)),
            ("mintNf", d_bytes(&wrong_nf)),
            ("outCm0", d_bytes(&wrong_cm0)),
            ("outCm1", d_bytes(&wrong_cm1)),
            ("auxHash", aux_mint),
        ]),
        &HashMap::from([("amount", 500u128)]),
        &HashMap::new(),
        [0x12; 32],
    )
    .unwrap();
    let mut wrong_pl = Vec::from(fip4_selector(
        "shieldedMint(bytes32,uint128,bytes32,bytes32,bytes32,bytes32,bytes32,bytes,bytes)",
    ));
    wrong_pl.extend_from_slice(&wrong_ds_bytes);
    wrong_pl.extend_from_slice(&500u128.to_le_bytes());
    wrong_pl.extend_from_slice(&d_bytes(&minter_comm));
    wrong_pl.extend_from_slice(&d_bytes(&wrong_nf));
    wrong_pl.extend_from_slice(&d_bytes(&wrong_cm0));
    wrong_pl.extend_from_slice(&d_bytes(&wrong_cm1));
    wrong_pl.extend_from_slice(&aux_mint);
    push_fip4_bytes(&mut wrong_pl, &enc_mint);
    push_l2_proof(&mut wrong_pl, &wrong_pf);
    let r_wrong_chain = h.call(wrong_pl, [0x05; 32]).await;
    assert!(
        matches!(r_wrong_chain.status, VmStatus::Reverted(ref s) if s.contains("domain mismatch")),
        "cross-chain domainSeparator MUST revert, got {:?}",
        r_wrong_chain.status
    );

    // 3. Shielded Transfer: Alice moves 400 to her private sub-map + 600 to Bob (zero wallet addresses!)
    let anchor1 = tree.root();
    let nf0 = p2_sponge(DOM_FRC34_NF, &[domain_sep_d, alice_sk, cm_alice0]);
    let dt1 = d_hash(b"dummy-t1");
    let db1 = d_hash(b"dummy-b1");
    let ds1 = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, dt1]);
    let dcm1 = p2_sponge(DOM_FRC34_ENTRY, &[mtag_default, ds1, limbs5_pad8(u128_to_limbs5(0)), db1]);
    let nf1 = p2_sponge(DOM_FRC34_NF, &[domain_sep_d, alice_sk, dcm1]);

    let vault_map = d_hash(b"alice-private-vault-map");
    let vault_slot = d_hash(b"savings-bucket");
    let mtag_vault = p2_sponge(DOM_FRC34_MAP, &[domain_sep_d, vault_map, vault_slot]);
    let a_t_v = d_hash(b"alice-vault-tweak");
    let a_s_v = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, a_t_v]);
    let a_b_v = d_hash(b"alice-vault-blind");
    let cm_vault = p2_sponge(
        DOM_FRC34_ENTRY,
        &[mtag_vault, a_s_v, limbs5_pad8(u128_to_limbs5(400)), a_b_v],
    );
    let bob_t = d_hash(b"bob-tweak");
    let bob_s = p2_sponge(DOM_FRC34_OWNER, &[bob_pk, bob_t]);
    let bob_b = d_hash(b"bob-blind");
    let cm_bob = p2_sponge(
        DOM_FRC34_ENTRY,
        &[mtag_default, bob_s, limbs5_pad8(u128_to_limbs5(600)), bob_b],
    );
    let enc_x = b"mlkem768-alice-vault-and-bob".to_vec();
    let aux_x = hash_bytes_to_koala_bytes32(&enc_x);
    let c_xfer = out.circuits.iter().find(|c| c.function_name == "shieldedTransfer").unwrap();

    // THEFT CHECK: Bob CANNOT prove spending Alice's note!
    assert!(prove_forlica_circuit(
        c_xfer,
        addr,
        &HashMap::from([
            ("spendSk", bob_sk),
            ("tweak0", alice_tweak0),
            ("map0", zero_d),
            ("slot0", zero_d),
            ("blind0", alice_blind0),
            ("tweak1", dt1),
            ("map1", zero_d),
            ("slot1", zero_d),
            ("blind1", db1),
            ("outMap0", vault_map),
            ("outSlot0", vault_slot),
            ("outStealth0", a_s_v),
            ("outBlind0", a_b_v),
            ("outMap1", zero_d),
            ("outSlot1", zero_d),
            ("outStealth1", bob_s),
            ("outBlind1", bob_b),
        ]),
        &HashMap::from([("valIn0", 1_000u128), ("valIn1", 0u128), ("valOut0", 400u128), ("valOut1", 600u128)]),
        &HashMap::from([("active1", false)]),
        &HashMap::from([
            ("path0", tree.merkle_path(idx_alice0)),
            ("path1", vec![(false, zero_d); KOALA_TREE_DEPTH]),
        ]),
        &HashMap::from([
            ("domainSep", domain_sep_bytes),
            ("anchorRoot", anchor1),
            ("nf0", d_bytes(&nf0)),
            ("nf1", d_bytes(&nf1)),
            ("outCm0", d_bytes(&cm_vault)),
            ("outCm1", d_bytes(&cm_bob)),
            ("auxHash", aux_x),
        ]),
        &HashMap::new(),
        &HashMap::new(),
        [0x21; 32],
    )
    .is_err());

    let x_pf = prove_forlica_circuit(
        c_xfer,
        addr,
        &HashMap::from([
            ("spendSk", alice_sk),
            ("tweak0", alice_tweak0),
            ("map0", zero_d),
            ("slot0", zero_d),
            ("blind0", alice_blind0),
            ("tweak1", dt1),
            ("map1", zero_d),
            ("slot1", zero_d),
            ("blind1", db1),
            ("outMap0", vault_map),
            ("outSlot0", vault_slot),
            ("outStealth0", a_s_v),
            ("outBlind0", a_b_v),
            ("outMap1", zero_d),
            ("outSlot1", zero_d),
            ("outStealth1", bob_s),
            ("outBlind1", bob_b),
        ]),
        &HashMap::from([("valIn0", 1_000u128), ("valIn1", 0u128), ("valOut0", 400u128), ("valOut1", 600u128)]),
        &HashMap::from([("active1", false)]),
        &HashMap::from([
            ("path0", tree.merkle_path(idx_alice0)),
            ("path1", vec![(false, zero_d); KOALA_TREE_DEPTH]),
        ]),
        &HashMap::from([
            ("domainSep", domain_sep_bytes),
            ("anchorRoot", anchor1),
            ("nf0", d_bytes(&nf0)),
            ("nf1", d_bytes(&nf1)),
            ("outCm0", d_bytes(&cm_vault)),
            ("outCm1", d_bytes(&cm_bob)),
            ("auxHash", aux_x),
        ]),
        &HashMap::new(),
        &HashMap::new(),
        [0x22; 32],
    )
    .unwrap();
    let mut x_pl = Vec::from(fip4_selector(
        "shieldedTransfer(bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes,bytes)",
    ));
    x_pl.extend_from_slice(&domain_sep_bytes);
    x_pl.extend_from_slice(&anchor1);
    x_pl.extend_from_slice(&d_bytes(&nf0));
    x_pl.extend_from_slice(&d_bytes(&nf1));
    x_pl.extend_from_slice(&d_bytes(&cm_vault));
    x_pl.extend_from_slice(&d_bytes(&cm_bob));
    x_pl.extend_from_slice(&aux_x);
    push_fip4_bytes(&mut x_pl, &enc_x);
    push_l2_proof(&mut x_pl, &x_pf);
    let r_x = h.call(x_pl.clone(), [0x06; 32]).await;
    assert!(r_x.status.is_success(), "shieldedTransfer failed: {:?}", r_x.status);
    tree.insert(d_bytes(&cm_vault));
    tree.insert(d_bytes(&cm_bob));
    assert_eq!(h.view(fip4_selector("merkleRoot()").to_vec()).await.as_slice(), &tree.root());

    // 4. `[CRIT-08]` ISOLATED WALLET-PRIVATE SHIELDED KV MAP (`shieldedMapCreate` -> `shieldedMapUpdate`):
    //    - Leaves `entries.nextLeafIndex()` completely untouched (4)!
    //    - Deterministic `initNf` forbids creating/forking the same `(wallet, mapId, slotKey)` twice!
    let kv_map = d_hash(b"alice-prefs-map");
    let kv_slot = d_hash(b"limit");
    let kv_mtag = p2_sponge(DOM_FRC34_MAP, &[domain_sep_d, kv_map, kv_slot]);
    let kv_t0 = d_hash(b"kv-t0");
    let kv_s0 = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, kv_t0]);
    let kv_v0 = d_hash(b"val-100");
    let kv_b0 = d_hash(b"kv-b0");
    let kv_init_nf = p2_sponge(DOM_FRC34_KV_INIT, &[domain_sep_d, alice_sk, kv_mtag]);
    let kv_cm0 = p2_sponge(DOM_FRC34_KV, &[kv_mtag, kv_s0, kv_v0, kv_b0]);
    let enc_kv0 = b"mlkem768-kv-create".to_vec();
    let aux_kv0 = hash_bytes_to_koala_bytes32(&enc_kv0);
    let c_kvc = out.circuits.iter().find(|c| c.function_name == "shieldedMapCreate").unwrap();
    let kvc_pf = prove_forlica_circuit(
        c_kvc,
        addr,
        &HashMap::from([
            ("spendSk", alice_sk),
            ("mapId", kv_map),
            ("slotKey", kv_slot),
            ("newTweak", kv_t0),
            ("newValHash", kv_v0),
            ("newBlind", kv_b0),
        ]),
        &HashMap::new(),
        &HashMap::new(),
        &HashMap::new(),
        &HashMap::from([
            ("domainSep", domain_sep_bytes),
            ("initNf", d_bytes(&kv_init_nf)),
            ("newCm", d_bytes(&kv_cm0)),
            ("auxHash", aux_kv0),
        ]),
        &HashMap::new(),
        &HashMap::new(),
        [0x31; 32],
    )
    .unwrap();
    let mut kvc_pl = Vec::from(fip4_selector(
        "shieldedMapCreate(bytes32,bytes32,bytes32,bytes32,bytes,bytes)",
    ));
    kvc_pl.extend_from_slice(&domain_sep_bytes);
    kvc_pl.extend_from_slice(&d_bytes(&kv_init_nf));
    kvc_pl.extend_from_slice(&d_bytes(&kv_cm0));
    kvc_pl.extend_from_slice(&aux_kv0);
    push_fip4_bytes(&mut kvc_pl, &enc_kv0);
    push_l2_proof(&mut kvc_pl, &kvc_pf);
    assert!(h.call(kvc_pl.clone(), [0x07; 32]).await.status.is_success());
    let kv_idx0 = kv_tree.insert(d_bytes(&kv_cm0));
    // Fungible token tree untouched (still 4 leaves!), isolated kvEntries has 1 leaf!
    assert_eq!(
        u64::from_le_bytes(h.view(fip4_selector("nextLeafIndex()").to_vec()).await.try_into().unwrap()),
        4
    );
    assert_eq!(
        u64::from_le_bytes(h.view(fip4_selector("kvNextLeafIndex()").to_vec()).await.try_into().unwrap()),
        1
    );
    // Double-create / fork same slot MUST revert!
    assert!(matches!(
        h.call(kvc_pl, [0x08; 32]).await.status,
        VmStatus::Reverted(ref s)
            if s.contains("nullifier already spent") || s.contains("commitment already exists")
    ));

    // Update existing KV slot (unconditional Merkle proof + prevNf nullified!)
    let kv_anchor = kv_tree.root();
    let kv_prev_nf = p2_sponge(DOM_FRC34_NF, &[domain_sep_d, alice_sk, kv_cm0]);
    let kv_t1 = d_hash(b"kv-t1");
    let kv_s1 = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, kv_t1]);
    let kv_v1 = d_hash(b"val-200");
    let kv_b1 = d_hash(b"kv-b1");
    let kv_cm1 = p2_sponge(DOM_FRC34_KV, &[kv_mtag, kv_s1, kv_v1, kv_b1]);
    let enc_kv1 = b"mlkem768-kv-update".to_vec();
    let aux_kv1 = hash_bytes_to_koala_bytes32(&enc_kv1);
    let c_kvu = out.circuits.iter().find(|c| c.function_name == "shieldedMapUpdate").unwrap();
    let kvu_pf = prove_forlica_circuit(
        c_kvu,
        addr,
        &HashMap::from([
            ("spendSk", alice_sk),
            ("mapId", kv_map),
            ("slotKey", kv_slot),
            ("prevTweak", kv_t0),
            ("prevValHash", kv_v0),
            ("prevBlind", kv_b0),
            ("newTweak", kv_t1),
            ("newValHash", kv_v1),
            ("newBlind", kv_b1),
        ]),
        &HashMap::new(),
        &HashMap::new(),
        &HashMap::from([("prevPath", kv_tree.merkle_path(kv_idx0))]),
        &HashMap::from([
            ("domainSep", domain_sep_bytes),
            ("anchorRoot", kv_anchor),
            ("prevNf", d_bytes(&kv_prev_nf)),
            ("newCm", d_bytes(&kv_cm1)),
            ("auxHash", aux_kv1),
        ]),
        &HashMap::new(),
        &HashMap::new(),
        [0x32; 32],
    )
    .unwrap();
    let mut kvu_pl = Vec::from(fip4_selector(
        "shieldedMapUpdate(bytes32,bytes32,bytes32,bytes32,bytes32,bytes,bytes)",
    ));
    kvu_pl.extend_from_slice(&domain_sep_bytes);
    kvu_pl.extend_from_slice(&kv_anchor);
    kvu_pl.extend_from_slice(&d_bytes(&kv_prev_nf));
    kvu_pl.extend_from_slice(&d_bytes(&kv_cm1));
    kvu_pl.extend_from_slice(&aux_kv1);
    push_fip4_bytes(&mut kvu_pl, &enc_kv1);
    push_l2_proof(&mut kvu_pl, &kvu_pf);
    assert!(h.call(kvu_pl, [0x09; 32]).await.status.is_success());
    kv_tree.insert(d_bytes(&kv_cm1));
    assert_eq!(h.view(fip4_selector("kvMerkleRoot()").to_vec()).await.as_slice(), &kv_tree.root());

    // 5. PRIVACY STORAGE AUDIT: ZERO wallet secrets or spend_pks in ANY storage key/value!
    let snap = provider.export_snapshot().unwrap();
    let forbidden = [d_bytes(&alice_sk), d_bytes(&alice_pk), d_bytes(&bob_sk), d_bytes(&bob_pk), d_bytes(&minter_sk)];
    for (caddr, k, v) in &snap.storage {
        if *caddr != addr {
            continue;
        }
        for secret in &forbidden {
            assert!(!k.windows(32).any(|w| w == secret), "SECRET LEAKED IN STORAGE KEY!");
            assert!(!v.windows(32).any(|w| w == secret), "SECRET LEAKED IN STORAGE VALUE!");
        }
    }
}

#[tokio::test]
async fn frc734_frc3455_frc2634_and_frc4634_hardened_end_to_end_zk_lifecycles() {
    let provider = Arc::new(MemoryStateProvider::new());
    let zero_d: KoalaDigest = [p3_field::PrimeCharacteristicRing::ZERO; 8];
    let minter_sk = d_hash(b"suite-minter-sk");
    let minter_pk = p2_sponge(DOM_SPEND_PK, &[minter_sk]);
    let alice_sk = d_hash(b"suite-alice-sk");
    let alice_pk = p2_sponge(DOM_SPEND_PK, &[alice_sk]);
    let bob_sk = d_hash(b"suite-bob-sk");
    let bob_pk = p2_sponge(DOM_SPEND_PK, &[bob_sk]);
    let genesis_hash = test_genesis_hash();

    // ======================== 1. FRC-734 (Private NFT) ========================
    {
        let out = compile_for(&read_example("FRC734.for"), Some("FRC734"), StorageTarget::Slots).unwrap();
        let addr = Address([0x73; 32]);
        let (ds_b, ds_d) = compute_domain_sep(addr, TEST_CHAIN_ID, genesis_hash);
        let mut h = ContractHarness::deploy(FortVm::with_v9_defaults().unwrap(), provider.clone(), addr, &out.solid_bytes);

        let mut init = Vec::from(fip4_selector("init(string,string,string,bytes32,u64,bytes32)"));
        push_fip4_bytes(&mut init, b"Shielded Artifacts");
        push_fip4_bytes(&mut init, b"sART");
        push_fip4_bytes(&mut init, b"https://fortitude.grexie.com/nft.svg");
        init.extend_from_slice(&d_bytes(&minter_pk));
        init.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
        init.extend_from_slice(&genesis_hash);
        assert!(h.call(init, [0x10; 32]).await.status.is_success());

        let mut tree = ClientShieldedTree::new();
        let tok_id = d_hash(b"nft-token-1");
        let meta_h = d_hash(b"ipfs://artifact-1");
        let a_t = d_hash(b"nft-a-t");
        let a_s = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, a_t]);
        let a_b = d_hash(b"nft-a-b");
        let cm_in = p2_sponge(DOM_FRC734_NFT, &[ds_d, tok_id, a_s, meta_h, a_b]);
        let uri = b"ipfs://artifact-1".to_vec();
        let enc_m = b"mlkem768-nft-mint".to_vec();
        let aux_m = koala_merkle_hash_bytes32_strict(
            &hash_bytes_to_koala_bytes32(&uri),
            &hash_bytes_to_koala_bytes32(&enc_m),
        )
        .unwrap();
        let c_m = out.circuits.iter().find(|c| c.function_name == "shieldedMintNFT").unwrap();
        let pf_m = prove_forlica_circuit(
            c_m,
            addr,
            &HashMap::from([("minterSk", minter_sk), ("outStealth", a_s), ("metaHash", meta_h), ("outBlind", a_b)]),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::from([
                ("domainSep", ds_b),
                ("minterComm", d_bytes(&minter_pk)),
                ("tokenIdHash", d_bytes(&tok_id)),
                ("outCm", d_bytes(&cm_in)),
                ("auxHash", aux_m),
            ]),
            &HashMap::new(),
            &HashMap::new(),
            [0x41; 32],
        )
        .unwrap();

        // `[CRIT-05]` URI FRONT-RUN AUDIT: swapping `uri` to phishing URL MUST REVERT!
        let mut hijack_pl = Vec::from(fip4_selector(
            "shieldedMintNFT(bytes32,bytes32,bytes32,bytes32,string,bytes32,bytes,bytes)",
        ));
        hijack_pl.extend_from_slice(&ds_b);
        hijack_pl.extend_from_slice(&d_bytes(&minter_pk));
        hijack_pl.extend_from_slice(&d_bytes(&tok_id));
        hijack_pl.extend_from_slice(&d_bytes(&cm_in));
        push_fip4_bytes(&mut hijack_pl, b"https://phishing.evil/nft");
        hijack_pl.extend_from_slice(&aux_m);
        push_fip4_bytes(&mut hijack_pl, &enc_m);
        push_l2_proof(&mut hijack_pl, &pf_m);
        assert!(matches!(
            h.call(hijack_pl, [0x11; 32]).await.status,
            VmStatus::Reverted(ref s) if s.contains("auxHash mismatch")
        ));

        let mut pl_m = Vec::from(fip4_selector(
            "shieldedMintNFT(bytes32,bytes32,bytes32,bytes32,string,bytes32,bytes,bytes)",
        ));
        pl_m.extend_from_slice(&ds_b);
        pl_m.extend_from_slice(&d_bytes(&minter_pk));
        pl_m.extend_from_slice(&d_bytes(&tok_id));
        pl_m.extend_from_slice(&d_bytes(&cm_in));
        push_fip4_bytes(&mut pl_m, &uri);
        pl_m.extend_from_slice(&aux_m);
        push_fip4_bytes(&mut pl_m, &enc_m);
        push_l2_proof(&mut pl_m, &pf_m);
        assert!(h.call(pl_m, [0x12; 32]).await.status.is_success());
        let idx0 = tree.insert(d_bytes(&cm_in));

        // Transfer NFT privately Alice -> Bob, then Bob burns NFT (`totalMinted == 1`, `totalBurned == 1`)!
        let root0 = tree.root();
        let nf0 = p2_sponge(DOM_FRC734_NF, &[ds_d, alice_sk, cm_in]);
        let b_t = d_hash(b"nft-b-t");
        let b_s = p2_sponge(DOM_FRC34_OWNER, &[bob_pk, b_t]);
        let b_b = d_hash(b"nft-b-b");
        let cm_bob = p2_sponge(DOM_FRC734_NFT, &[ds_d, tok_id, b_s, meta_h, b_b]);
        let enc_x = b"mlkem768-nft-xfer".to_vec();
        let aux_x = hash_bytes_to_koala_bytes32(&enc_x);
        let c_x = out.circuits.iter().find(|c| c.function_name == "shieldedTransferNFT").unwrap();
        let pf_x = prove_forlica_circuit(
            c_x,
            addr,
            &HashMap::from([
                ("spendSk", alice_sk),
                ("tokenIdHash", tok_id),
                ("metaHash", meta_h),
                ("tweakIn", a_t),
                ("blindIn", a_b),
                ("outStealth", b_s),
                ("outBlind", b_b),
            ]),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::from([("pathIn", tree.merkle_path(idx0))]),
            &HashMap::from([
                ("domainSep", ds_b),
                ("anchorRoot", root0),
                ("nf", d_bytes(&nf0)),
                ("outCm", d_bytes(&cm_bob)),
                ("auxHash", aux_x),
            ]),
            &HashMap::new(),
            &HashMap::new(),
            [0x42; 32],
        )
        .unwrap();
        let mut pl_x = Vec::from(fip4_selector(
            "shieldedTransferNFT(bytes32,bytes32,bytes32,bytes32,bytes32,bytes,bytes)",
        ));
        pl_x.extend_from_slice(&ds_b);
        pl_x.extend_from_slice(&root0);
        pl_x.extend_from_slice(&d_bytes(&nf0));
        pl_x.extend_from_slice(&d_bytes(&cm_bob));
        pl_x.extend_from_slice(&aux_x);
        push_fip4_bytes(&mut pl_x, &enc_x);
        push_l2_proof(&mut pl_x, &pf_x);
        assert!(h.call(pl_x, [0x13; 32]).await.status.is_success());
        let idx1 = tree.insert(d_bytes(&cm_bob));

        let root1 = tree.root();
        let nf_burn = p2_sponge(DOM_FRC734_NF, &[ds_d, bob_sk, cm_bob]);
        let aux_burn = hash_bytes_to_koala_bytes32(b"burn-nft-1");
        let c_b = out.circuits.iter().find(|c| c.function_name == "shieldedBurnNFT").unwrap();
        let pf_b = prove_forlica_circuit(
            c_b,
            addr,
            &HashMap::from([
                ("spendSk", bob_sk),
                ("tokenIdHash", tok_id),
                ("metaHash", meta_h),
                ("tweakIn", b_t),
                ("blindIn", b_b),
            ]),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::from([("pathIn", tree.merkle_path(idx1))]),
            &HashMap::from([
                ("domainSep", ds_b),
                ("anchorRoot", root1),
                ("nf", d_bytes(&nf_burn)),
                ("auxHash", aux_burn),
            ]),
            &HashMap::new(),
            &HashMap::new(),
            [0x43; 32],
        )
        .unwrap();
        let mut pl_b = Vec::from(fip4_selector(
            "shieldedBurnNFT(bytes32,bytes32,bytes32,bytes32,bytes)",
        ));
        pl_b.extend_from_slice(&ds_b);
        pl_b.extend_from_slice(&root1);
        pl_b.extend_from_slice(&d_bytes(&nf_burn));
        pl_b.extend_from_slice(&aux_burn);
        push_l2_proof(&mut pl_b, &pf_b);
        assert!(h.call(pl_b, [0x14; 32]).await.status.is_success());
        assert_eq!(u64::from_le_bytes(h.view(fip4_selector("totalMinted()").to_vec()).await.try_into().unwrap()), 1);
        assert_eq!(u64::from_le_bytes(h.view(fip4_selector("totalBurned()").to_vec()).await.try_into().unwrap()), 1);
    }

    // ======================== 2. FRC-3455 (Private Multi-Token Batch) ========================
    {
        let out = compile_for(&read_example("FRC3455.for"), Some("FRC3455"), StorageTarget::Slots).unwrap();
        let addr = Address([0x35; 32]);
        let (ds_b, ds_d) = compute_domain_sep(addr, TEST_CHAIN_ID, genesis_hash);
        let mut h = ContractHarness::deploy(FortVm::with_v9_defaults().unwrap(), provider.clone(), addr, &out.solid_bytes);

        let mut init = Vec::from(fip4_selector("init(string,string,string,bytes32,u64,bytes32)"));
        push_fip4_bytes(&mut init, b"Shielded Multi-Asset");
        push_fip4_bytes(&mut init, b"sMULTI");
        push_fip4_bytes(&mut init, b"https://fortitude.grexie.com/multi.svg");
        init.extend_from_slice(&d_bytes(&minter_pk));
        init.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
        init.extend_from_slice(&genesis_hash);
        assert!(h.call(init, [0x20; 32]).await.status.is_success());

        let mut tree = ClientShieldedTree::new();
        let class_a = d_hash(b"class-gold");
        let class_b = d_hash(b"class-silver");
        let c_mint = out.circuits.iter().find(|c| c.function_name == "shieldedMintClass").unwrap();

        let ta = d_hash(b"3455-ta");
        let sa = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, ta]);
        let ba = d_hash(b"3455-ba");
        let cm_a = p2_sponge(DOM_FRC3455_ENTRY, &[ds_d, class_a, sa, limbs5_pad8(u128_to_limbs5(100)), ba]);
        let cm_a_dec = p2_sponge(DOM_FRC3455_ENTRY, &[ds_d, class_a, zero_d, limbs5_pad8(u128_to_limbs5(0)), d_hash(b"dec-a")]);
        let nfa = p2_sponge(DOM_FRC3455_MINT_NF, &[ds_d, minter_sk, d_hash(b"mn-a")]);
        let uri_a = b"https://fortitude.grexie.com/gold.json".to_vec();
        let enc_a = b"mlkem768-mint-gold".to_vec();
        let aux_a = koala_merkle_hash_bytes32_strict(
            &hash_bytes_to_koala_bytes32(&uri_a),
            &hash_bytes_to_koala_bytes32(&enc_a),
        )
        .unwrap();
        let pf_a = prove_forlica_circuit(
            c_mint,
            addr,
            &HashMap::from([
                ("minterSk", minter_sk),
                ("mintNonce", d_hash(b"mn-a")),
                ("outStealth0", sa),
                ("outBlind0", ba),
                ("outStealth1", zero_d),
                ("outBlind1", d_hash(b"dec-a")),
            ]),
            &HashMap::from([("valOut0", 100u128), ("valOut1", 0u128)]),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::from([
                ("domainSep", ds_b),
                ("minterComm", d_bytes(&minter_pk)),
                ("mintNf", d_bytes(&nfa)),
                ("tokenClassHash", d_bytes(&class_a)),
                ("outCm0", d_bytes(&cm_a)),
                ("outCm1", d_bytes(&cm_a_dec)),
                ("auxHash", aux_a),
            ]),
            &HashMap::from([("amount", 100u128)]),
            &HashMap::new(),
            [0x51; 32],
        )
        .unwrap();
        let mut pl_a = Vec::from(fip4_selector(
            "shieldedMintClass(bytes32,bytes32,bytes32,bytes32,uint128,string,bytes32,bytes32,bytes32,bytes,bytes)",
        ));
        pl_a.extend_from_slice(&ds_b);
        pl_a.extend_from_slice(&d_bytes(&minter_pk));
        pl_a.extend_from_slice(&d_bytes(&nfa));
        pl_a.extend_from_slice(&d_bytes(&class_a));
        pl_a.extend_from_slice(&100u128.to_le_bytes());
        push_fip4_bytes(&mut pl_a, &uri_a);
        pl_a.extend_from_slice(&d_bytes(&cm_a));
        pl_a.extend_from_slice(&d_bytes(&cm_a_dec));
        pl_a.extend_from_slice(&aux_a);
        push_fip4_bytes(&mut pl_a, &enc_a);
        push_l2_proof(&mut pl_a, &pf_a);
        assert!(h.call(pl_a.clone(), [0x21; 32]).await.status.is_success());
        let idx_a = tree.insert(d_bytes(&cm_a));
        tree.insert(d_bytes(&cm_a_dec));
        // `[CRIT-02]` replay MUST revert!
        assert!(matches!(
            h.call(pl_a, [0x22; 32]).await.status,
            VmStatus::Reverted(ref s)
                if s.contains("nullifier already spent") || s.contains("commitment already exists")
        ));

        let tb = d_hash(b"3455-tb");
        let sb = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, tb]);
        let bb = d_hash(b"3455-bb");
        let cm_b = p2_sponge(DOM_FRC3455_ENTRY, &[ds_d, class_b, sb, limbs5_pad8(u128_to_limbs5(50)), bb]);
        let cm_b_dec = p2_sponge(DOM_FRC3455_ENTRY, &[ds_d, class_b, zero_d, limbs5_pad8(u128_to_limbs5(0)), d_hash(b"dec-b")]);
        let nfb = p2_sponge(DOM_FRC3455_MINT_NF, &[ds_d, minter_sk, d_hash(b"mn-b")]);
        let uri_b = b"https://fortitude.grexie.com/silver.json".to_vec();
        let enc_b = b"mlkem768-mint-silver".to_vec();
        let aux_b = koala_merkle_hash_bytes32_strict(
            &hash_bytes_to_koala_bytes32(&uri_b),
            &hash_bytes_to_koala_bytes32(&enc_b),
        )
        .unwrap();
        let pf_b = prove_forlica_circuit(
            c_mint,
            addr,
            &HashMap::from([
                ("minterSk", minter_sk),
                ("mintNonce", d_hash(b"mn-b")),
                ("outStealth0", sb),
                ("outBlind0", bb),
                ("outStealth1", zero_d),
                ("outBlind1", d_hash(b"dec-b")),
            ]),
            &HashMap::from([("valOut0", 50u128), ("valOut1", 0u128)]),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::from([
                ("domainSep", ds_b),
                ("minterComm", d_bytes(&minter_pk)),
                ("mintNf", d_bytes(&nfb)),
                ("tokenClassHash", d_bytes(&class_b)),
                ("outCm0", d_bytes(&cm_b)),
                ("outCm1", d_bytes(&cm_b_dec)),
                ("auxHash", aux_b),
            ]),
            &HashMap::from([("amount", 50u128)]),
            &HashMap::new(),
            [0x52; 32],
        )
        .unwrap();
        let mut pl_b = Vec::from(fip4_selector(
            "shieldedMintClass(bytes32,bytes32,bytes32,bytes32,uint128,string,bytes32,bytes32,bytes32,bytes,bytes)",
        ));
        pl_b.extend_from_slice(&ds_b);
        pl_b.extend_from_slice(&d_bytes(&minter_pk));
        pl_b.extend_from_slice(&d_bytes(&nfb));
        pl_b.extend_from_slice(&d_bytes(&class_b));
        pl_b.extend_from_slice(&50u128.to_le_bytes());
        push_fip4_bytes(&mut pl_b, &uri_b);
        pl_b.extend_from_slice(&d_bytes(&cm_b));
        pl_b.extend_from_slice(&d_bytes(&cm_b_dec));
        pl_b.extend_from_slice(&aux_b);
        push_fip4_bytes(&mut pl_b, &enc_b);
        push_l2_proof(&mut pl_b, &pf_b);
        assert!(h.call(pl_b, [0x23; 32]).await.status.is_success());
        let idx_b = tree.insert(d_bytes(&cm_b));
        tree.insert(d_bytes(&cm_b_dec));

        // Atomic 2-class batch transfer (Gold: 100 -> 60+40, Silver: 50 -> 20+30) in ONE STARK!
        let root_ab = tree.root();
        let xnf_a = p2_sponge(DOM_FRC3455_NF, &[ds_d, alice_sk, cm_a]);
        let xnf_b = p2_sponge(DOM_FRC3455_NF, &[ds_d, alice_sk, cm_b]);
        let ba0 = d_hash(b"ba0");
        let ba1 = d_hash(b"ba1");
        let bb0 = d_hash(b"bb0");
        let bb1 = d_hash(b"bb1");
        let sb0 = p2_sponge(DOM_FRC34_OWNER, &[bob_pk, d_hash(b"bt0")]);
        let sb1 = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, d_hash(b"at1")]);
        let cm_a0 = p2_sponge(DOM_FRC3455_ENTRY, &[ds_d, class_a, sb0, limbs5_pad8(u128_to_limbs5(60)), ba0]);
        let cm_a1 = p2_sponge(DOM_FRC3455_ENTRY, &[ds_d, class_a, sb1, limbs5_pad8(u128_to_limbs5(40)), ba1]);
        let cm_b0 = p2_sponge(DOM_FRC3455_ENTRY, &[ds_d, class_b, sb0, limbs5_pad8(u128_to_limbs5(20)), bb0]);
        let cm_b1 = p2_sponge(DOM_FRC3455_ENTRY, &[ds_d, class_b, sb1, limbs5_pad8(u128_to_limbs5(30)), bb1]);
        let enc_bat = b"mlkem768-batch2".to_vec();
        let aux_bat = hash_bytes_to_koala_bytes32(&enc_bat);
        let c_bat = out.circuits.iter().find(|c| c.function_name == "shieldedTransferBatch2").unwrap();
        let pf_bat = prove_forlica_circuit(
            c_bat,
            addr,
            &HashMap::from([
                ("spendSk", alice_sk),
                ("classA", class_a),
                ("classB", class_b),
                ("tweakA", ta),
                ("blindA", ba),
                ("outStealthA0", sb0),
                ("outBlindA0", ba0),
                ("outStealthA1", sb1),
                ("outBlindA1", ba1),
                ("tweakB", tb),
                ("blindB", bb),
                ("outStealthB0", sb0),
                ("outBlindB0", bb0),
                ("outStealthB1", sb1),
                ("outBlindB1", bb1),
            ]),
            &HashMap::from([
                ("valInA", 100u128),
                ("valOutA0", 60u128),
                ("valOutA1", 40u128),
                ("valInB", 50u128),
                ("valOutB0", 20u128),
                ("valOutB1", 30u128),
            ]),
            &HashMap::new(),
            &HashMap::from([
                ("pathA", tree.merkle_path(idx_a)),
                ("pathB", tree.merkle_path(idx_b)),
            ]),
            &HashMap::from([
                ("domainSep", ds_b),
                ("anchorRoot", root_ab),
                ("nfA", d_bytes(&xnf_a)),
                ("nfB", d_bytes(&xnf_b)),
                ("outCmA0", d_bytes(&cm_a0)),
                ("outCmA1", d_bytes(&cm_a1)),
                ("outCmB0", d_bytes(&cm_b0)),
                ("outCmB1", d_bytes(&cm_b1)),
                ("auxHash", aux_bat),
            ]),
            &HashMap::new(),
            &HashMap::new(),
            [0x53; 32],
        )
        .unwrap();
        let mut pl_bat = Vec::from(fip4_selector(
            "shieldedTransferBatch2(bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes,bytes)",
        ));
        pl_bat.extend_from_slice(&ds_b);
        pl_bat.extend_from_slice(&root_ab);
        pl_bat.extend_from_slice(&d_bytes(&xnf_a));
        pl_bat.extend_from_slice(&d_bytes(&xnf_b));
        pl_bat.extend_from_slice(&d_bytes(&cm_a0));
        pl_bat.extend_from_slice(&d_bytes(&cm_a1));
        pl_bat.extend_from_slice(&d_bytes(&cm_b0));
        pl_bat.extend_from_slice(&d_bytes(&cm_b1));
        pl_bat.extend_from_slice(&aux_bat);
        push_fip4_bytes(&mut pl_bat, &enc_bat);
        push_l2_proof(&mut pl_bat, &pf_bat);
        assert!(h.call(pl_bat, [0x24; 32]).await.status.is_success());
    }

    // ======================== 3. FRC-2634 (Private Gasless Permit) ========================
    {
        let out = compile_for(&read_example("FRC2634.for"), Some("FRC2634"), StorageTarget::Slots).unwrap();
        let addr = Address([0x26; 32]);
        let (ds_b, ds_d) = compute_domain_sep(addr, TEST_CHAIN_ID, genesis_hash);
        let mut h = ContractHarness::deploy(FortVm::with_v9_defaults().unwrap(), provider.clone(), addr, &out.solid_bytes);

        let mut init = Vec::from(fip4_selector("init(u64,bytes32)"));
        init.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
        init.extend_from_slice(&genesis_hash);
        assert!(h.call(init, [0x30; 32]).await.status.is_success());

        let mut tree = ClientShieldedTree::new();
        let salt = d_hash(b"permit-salt-1");
        let pnonce = d_hash(b"permit-nonce-1");
        let owner_cm = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, salt]);
        let spender_cm = p2_sponge(DOM_FRC2634_SPENDER, &[bob_pk, salt]);
        let permit_nf = p2_sponge(DOM_FRC2634_NF, &[ds_d, alice_sk, pnonce]);
        let deadline = 500u64;
        let permit_cm = p2_sponge(
            DOM_FRC2634_PERMIT,
            &[
                ds_d,
                owner_cm,
                spender_cm,
                limbs5_pad8(u128_to_limbs5(10_000)),
                limbs5_pad8(u128_to_limbs5(deadline as u128)),
                salt,
            ],
        );
        let enc_p = b"mlkem768-permit-to-bob".to_vec();
        let aux_p = hash_bytes_to_koala_bytes32(&enc_p);
        let c_p = out.circuits.iter().find(|c| c.function_name == "shieldedPermit").unwrap();
        let pf_p = prove_forlica_circuit(
            c_p,
            addr,
            &HashMap::from([
                ("ownerSk", alice_sk),
                ("permitSalt", salt),
                ("spenderPk", bob_pk),
                ("permitNonce", pnonce),
            ]),
            &HashMap::from([("valueCap", 10_000u128)]),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::from([
                ("domainSep", ds_b),
                ("ownerCommit", d_bytes(&owner_cm)),
                ("permitNf", d_bytes(&permit_nf)),
                ("permitCm", d_bytes(&permit_cm)),
                ("auxHash", aux_p),
            ]),
            &HashMap::new(),
            &HashMap::from([("deadlineHeight", deadline)]),
            [0x61; 32],
        )
        .unwrap();
        let mut pl_p = Vec::from(fip4_selector(
            "shieldedPermit(bytes32,bytes32,bytes32,bytes32,u64,bytes32,bytes,bytes)",
        ));
        pl_p.extend_from_slice(&ds_b);
        pl_p.extend_from_slice(&d_bytes(&owner_cm));
        pl_p.extend_from_slice(&d_bytes(&permit_nf));
        pl_p.extend_from_slice(&d_bytes(&permit_cm));
        pl_p.extend_from_slice(&deadline.to_le_bytes());
        pl_p.extend_from_slice(&aux_p);
        push_fip4_bytes(&mut pl_p, &enc_p);
        push_l2_proof(&mut pl_p, &pf_p);
        assert!(h.call(pl_p, [0x31; 32]).await.status.is_success());
        let idx_p = tree.insert(d_bytes(&permit_cm));

        // Bob consumes permit hiding exact `deadline = 500` via `minBlock = 10, deadlineSlack = 490`,
        // AND cryptographically committing `spendAmount = 6_500` + `owner_cm` into `spendCommit`!
        let root_p = tree.root();
        let consume_nf = p2_sponge(DOM_FRC2634_CONSUME_NF, &[ds_d, permit_cm, salt]);
        let spend_blind = d_hash(b"spend-blind-1");
        let spend_cm = p2_sponge(
            DOM_FRC2634_SPEND,
            &[ds_d, owner_cm, limbs5_pad8(u128_to_limbs5(6_500)), spend_blind],
        );
        let min_block = 10u64;
        let enc_c = b"mlkem768-consume-receipt".to_vec();
        let aux_c = hash_bytes_to_koala_bytes32(&enc_c);
        let c_c = out.circuits.iter().find(|c| c.function_name == "shieldedConsumePermit").unwrap();
        let pf_c = prove_forlica_circuit(
            c_c,
            addr,
            &HashMap::from([
                ("spenderSk", bob_sk),
                ("ownerCommit", owner_cm),
                ("permitSalt", salt),
                ("spendBlind", spend_blind),
            ]),
            &HashMap::from([
                ("valueCap", 10_000u128),
                ("spendAmount", 6_500u128),
                ("remainingCap", 3_500u128),
                ("deadlineHeight", deadline as u128),
                ("deadlineSlack", (deadline - min_block) as u128),
            ]),
            &HashMap::new(),
            &HashMap::from([("permitPath", tree.merkle_path(idx_p))]),
            &HashMap::from([
                ("domainSep", ds_b),
                ("anchorRoot", root_p),
                ("consumeNf", d_bytes(&consume_nf)),
                ("spendCommit", d_bytes(&spend_cm)),
                ("auxHash", aux_c),
            ]),
            &HashMap::new(),
            &HashMap::from([("minBlock", min_block)]),
            [0x62; 32],
        )
        .unwrap();
        let mut pl_c = Vec::from(fip4_selector(
            "shieldedConsumePermit(bytes32,bytes32,bytes32,bytes32,u64,bytes32,bytes,bytes)",
        ));
        pl_c.extend_from_slice(&ds_b);
        pl_c.extend_from_slice(&root_p);
        pl_c.extend_from_slice(&d_bytes(&consume_nf));
        pl_c.extend_from_slice(&d_bytes(&spend_cm));
        pl_c.extend_from_slice(&min_block.to_le_bytes());
        pl_c.extend_from_slice(&aux_c);
        push_fip4_bytes(&mut pl_c, &enc_c);
        push_l2_proof(&mut pl_c, &pf_c);
        assert!(h.call(pl_c.clone(), [0x32; 32]).await.status.is_success());
        assert_eq!(u64::from_le_bytes(h.view(fip4_selector("totalPermitsConsumed()").to_vec()).await.try_into().unwrap()), 1);
        // Replay consumption MUST revert!
        assert!(matches!(
            h.call(pl_c, [0x33; 32]).await.status,
            VmStatus::Reverted(ref s)
                if s.contains("nullifier already spent")
                    || s.contains("commitment already exists")
                    || s.contains("already consumed")
        ));

        // `[FRC-005 / Adv FRC-010]` Register a second permit, revoke via `shieldedRevokePermit`,
        // verify `consumedSpendCommit(revokeNf) == bytes32(0)` (never mutated by revoke), and
        // verify subsequent `shieldedConsumePermit` on the revoked permit reverts!
        let salt2 = d_hash(b"permit-salt-2");
        let pnonce2 = d_hash(b"permit-nonce-2");
        let owner_cm2 = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, salt2]);
        let spender_cm2 = p2_sponge(DOM_FRC2634_SPENDER, &[bob_pk, salt2]);
        let permit_nf2 = p2_sponge(DOM_FRC2634_NF, &[ds_d, alice_sk, pnonce2]);
        let permit_cm2 = p2_sponge(
            DOM_FRC2634_PERMIT,
            &[
                ds_d,
                owner_cm2,
                spender_cm2,
                limbs5_pad8(u128_to_limbs5(5_000)),
                limbs5_pad8(u128_to_limbs5(deadline as u128)),
                salt2,
            ],
        );
        let aux_p2 = hash_bytes_to_koala_bytes32(b"mlkem768-permit-2");
        let pf_p2 = prove_forlica_circuit(
            c_p,
            addr,
            &HashMap::from([
                ("ownerSk", alice_sk),
                ("permitSalt", salt2),
                ("spenderPk", bob_pk),
                ("permitNonce", pnonce2),
            ]),
            &HashMap::from([("valueCap", 5_000u128)]),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::from([
                ("domainSep", ds_b),
                ("ownerCommit", d_bytes(&owner_cm2)),
                ("permitNf", d_bytes(&permit_nf2)),
                ("permitCm", d_bytes(&permit_cm2)),
                ("auxHash", aux_p2),
            ]),
            &HashMap::new(),
            &HashMap::from([("deadlineHeight", deadline)]),
            [0x63; 32],
        )
        .unwrap();
        let mut pl_p2 = Vec::from(fip4_selector(
            "shieldedPermit(bytes32,bytes32,bytes32,bytes32,u64,bytes32,bytes,bytes)",
        ));
        pl_p2.extend_from_slice(&ds_b);
        pl_p2.extend_from_slice(&d_bytes(&owner_cm2));
        pl_p2.extend_from_slice(&d_bytes(&permit_nf2));
        pl_p2.extend_from_slice(&d_bytes(&permit_cm2));
        pl_p2.extend_from_slice(&deadline.to_le_bytes());
        pl_p2.extend_from_slice(&aux_p2);
        push_fip4_bytes(&mut pl_p2, b"mlkem768-permit-2");
        push_l2_proof(&mut pl_p2, &pf_p2);
        assert!(h.call(pl_p2, [0x34; 32]).await.status.is_success());
        let idx_p2 = tree.insert(d_bytes(&permit_cm2));

        let root_rev = tree.root();
        let revoke_nf = p2_sponge(DOM_FRC2634_CONSUME_NF, &[ds_d, permit_cm2, salt2]);
        let aux_rev = hash_bytes_to_koala_bytes32(b"revoke-permit-2");
        let c_rev = out.circuits.iter().find(|c| c.function_name == "shieldedRevokePermit").unwrap();
        let pf_rev = prove_forlica_circuit(
            c_rev,
            addr,
            &HashMap::from([
                ("ownerSk", alice_sk),
                ("permitSalt", salt2),
                ("spenderCommit", spender_cm2),
            ]),
            &HashMap::from([("valueCap", 5_000u128), ("deadlineHeight", deadline as u128)]),
            &HashMap::new(),
            &HashMap::from([("permitPath", tree.merkle_path(idx_p2))]),
            &HashMap::from([
                ("domainSep", ds_b),
                ("anchorRoot", root_rev),
                ("revokeNf", d_bytes(&revoke_nf)),
                ("auxHash", aux_rev),
            ]),
            &HashMap::new(),
            &HashMap::new(),
            [0x64; 32],
        )
        .unwrap();
        let mut pl_rev = Vec::from(fip4_selector(
            "shieldedRevokePermit(bytes32,bytes32,bytes32,bytes32,bytes)",
        ));
        pl_rev.extend_from_slice(&ds_b);
        pl_rev.extend_from_slice(&root_rev);
        pl_rev.extend_from_slice(&d_bytes(&revoke_nf));
        pl_rev.extend_from_slice(&aux_rev);
        push_l2_proof(&mut pl_rev, &pf_rev);
        assert!(h.call(pl_rev, [0x35; 32]).await.status.is_success());
        assert_eq!(
            u64::from_le_bytes(h.view(fip4_selector("totalPermitsRevoked()").to_vec()).await.try_into().unwrap()),
            1
        );
        let mut csc_q = Vec::from(fip4_selector("consumedSpendCommit(bytes32)"));
        csc_q.extend_from_slice(&d_bytes(&revoke_nf));
        assert_eq!(
            h.view(csc_q).await,
            vec![0u8; 32],
            "consumedSpendCommit(revokeNf) MUST remain bytes32(0) after revoke"
        );
        let mut null_q = Vec::from(fip4_selector("isNullified(bytes32)"));
        null_q.extend_from_slice(&d_bytes(&revoke_nf));
        assert_eq!(h.view(null_q).await, vec![1u8]);

        // Attempting to consume the revoked permit MUST revert!
        let spend_blind2 = d_hash(b"spend-blind-2");
        let spend_cm2 = p2_sponge(
            DOM_FRC2634_SPEND,
            &[ds_d, owner_cm2, limbs5_pad8(u128_to_limbs5(1_000)), spend_blind2],
        );
        let aux_c2 = hash_bytes_to_koala_bytes32(b"consume-revoked");
        let pf_c2 = prove_forlica_circuit(
            c_c,
            addr,
            &HashMap::from([
                ("spenderSk", bob_sk),
                ("ownerCommit", owner_cm2),
                ("permitSalt", salt2),
                ("spendBlind", spend_blind2),
            ]),
            &HashMap::from([
                ("valueCap", 5_000u128),
                ("spendAmount", 1_000u128),
                ("remainingCap", 4_000u128),
                ("deadlineHeight", deadline as u128),
                ("deadlineSlack", (deadline - min_block) as u128),
            ]),
            &HashMap::new(),
            &HashMap::from([("permitPath", tree.merkle_path(idx_p2))]),
            &HashMap::from([
                ("domainSep", ds_b),
                ("anchorRoot", root_rev),
                ("consumeNf", d_bytes(&revoke_nf)),
                ("spendCommit", d_bytes(&spend_cm2)),
                ("auxHash", aux_c2),
            ]),
            &HashMap::new(),
            &HashMap::from([("minBlock", min_block)]),
            [0x65; 32],
        )
        .unwrap();
        let mut pl_c2 = Vec::from(fip4_selector(
            "shieldedConsumePermit(bytes32,bytes32,bytes32,bytes32,u64,bytes32,bytes,bytes)",
        ));
        pl_c2.extend_from_slice(&ds_b);
        pl_c2.extend_from_slice(&root_rev);
        pl_c2.extend_from_slice(&d_bytes(&revoke_nf));
        pl_c2.extend_from_slice(&d_bytes(&spend_cm2));
        pl_c2.extend_from_slice(&min_block.to_le_bytes());
        pl_c2.extend_from_slice(&aux_c2);
        push_fip4_bytes(&mut pl_c2, b"consume-revoked");
        push_l2_proof(&mut pl_c2, &pf_c2);
        assert!(matches!(
            h.call(pl_c2, [0x36; 32]).await.status,
            VmStatus::Reverted(ref s) if s.contains("nullifier already spent")
        ), "consuming a revoked permit MUST revert on shared lifecycle nullifier");
    }

    // ======================== 4. FRC-4634 (Private Tokenized Vault) ========================
    {
        let out = compile_for(&read_example("FRC4634.for"), Some("FRC4634"), StorageTarget::Slots).unwrap();
        let addr = Address([0x46; 32]);
        let (ds_b, ds_d) = compute_domain_sep(addr, TEST_CHAIN_ID, genesis_hash);
        let mut h = ContractHarness::deploy(FortVm::with_v9_defaults().unwrap(), provider.clone(), addr, &out.solid_bytes);

        let asset_addr = d_bytes(&d_hash(b"frc34-underlying-asset"));
        let mut init = Vec::from(fip4_selector("init(string,string,u8,string,bytes32,bytes32,u64,bytes32)"));
        push_fip4_bytes(&mut init, b"Shielded Yield Vault");
        push_fip4_bytes(&mut init, b"svFORT");
        init.push(6);
        push_fip4_bytes(&mut init, b"https://fortitude.grexie.com/vault.svg");
        init.extend_from_slice(&asset_addr);
        init.extend_from_slice(&d_bytes(&minter_pk));
        init.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
        init.extend_from_slice(&genesis_hash);
        assert!(h.call(init, [0x40; 32]).await.status.is_success());

        // Deposit 10,000 assets -> asymmetric virtual offsets (1000 shares / 1 asset) yield 10,000,000 shares!
        let mut tree = ClientShieldedTree::new();
        let dep_nonce = d_hash(b"dep-nonce-1");
        let dep_nf = p2_sponge(
            DOM_FRC4634_DEPOSIT_NF,
            &[ds_d, minter_sk, limbs5_pad8(u128_to_limbs5(10_000)), dep_nonce],
        );
        let ta = d_hash(b"v-a-t");
        let sa = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, ta]);
        let ba = d_hash(b"v-a-b");
        let shares_minted = 10_000_000u128;
        let cm_a = p2_sponge(DOM_FRC4634_SHARE, &[ds_d, zero_d, sa, limbs5_pad8(u128_to_limbs5(shares_minted)), ba]);
        let cm_d = p2_sponge(DOM_FRC4634_SHARE, &[ds_d, zero_d, zero_d, limbs5_pad8(u128_to_limbs5(0)), d_hash(b"v-d-b")]);
        let enc_d = b"mlkem768-vault-deposit".to_vec();
        let aux_d = hash_bytes_to_koala_bytes32(&enc_d);
        let c_dep = out.circuits.iter().find(|c| c.function_name == "shieldedDeposit").unwrap();
        let pf_d = prove_forlica_circuit(
            c_dep,
            addr,
            &HashMap::from([
                ("stewardSk", minter_sk),
                ("depositNonce", dep_nonce),
                ("outMap0", zero_d),
                ("outStealth0", sa),
                ("outBlind0", ba),
                ("outMap1", zero_d),
                ("outStealth1", zero_d),
                ("outBlind1", d_hash(b"v-d-b")),
            ]),
            &HashMap::from([("valOut0", shares_minted), ("valOut1", 0u128)]),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::from([
                ("domainSep", ds_b),
                ("stewardComm", d_bytes(&minter_pk)),
                ("depositNf", d_bytes(&dep_nf)),
                ("shareCm0", d_bytes(&cm_a)),
                ("shareCm1", d_bytes(&cm_d)),
                ("auxHash", aux_d),
            ]),
            &HashMap::from([
                ("assets", 10_000u128),
                ("sharesOut", shares_minted),
                ("minSharesOut", 9_900_000u128),
            ]),
            &HashMap::new(),
            [0x71; 32],
        )
        .unwrap();
        // `[REAUDIT-CRIT-01]` Mutating `assets` or `minSharesOut` on a valid steward deposit proof MUST fail STARK verification!
        let mut pl_d_tamper_assets = Vec::from(fip4_selector(
            "shieldedDeposit(bytes32,bytes32,bytes32,uint128,uint128,uint128,bytes32,bytes32,bytes32,bytes,bytes)",
        ));
        pl_d_tamper_assets.extend_from_slice(&ds_b);
        pl_d_tamper_assets.extend_from_slice(&d_bytes(&minter_pk));
        pl_d_tamper_assets.extend_from_slice(&d_bytes(&dep_nf));
        pl_d_tamper_assets.extend_from_slice(&999_999_999u128.to_le_bytes()); // tampered assets!
        pl_d_tamper_assets.extend_from_slice(&shares_minted.to_le_bytes());
        pl_d_tamper_assets.extend_from_slice(&9_900_000u128.to_le_bytes());
        pl_d_tamper_assets.extend_from_slice(&d_bytes(&cm_a));
        pl_d_tamper_assets.extend_from_slice(&d_bytes(&cm_d));
        pl_d_tamper_assets.extend_from_slice(&aux_d);
        push_fip4_bytes(&mut pl_d_tamper_assets, &enc_d);
        push_l2_proof(&mut pl_d_tamper_assets, &pf_d);
        assert!(matches!(
            h.call(pl_d_tamper_assets, [0x40; 32]).await.status,
            VmStatus::Reverted(_)
        ), "mutating assets on shieldedDeposit MUST fail STARK verification");

        let mut pl_d_tamper_min = Vec::from(fip4_selector(
            "shieldedDeposit(bytes32,bytes32,bytes32,uint128,uint128,uint128,bytes32,bytes32,bytes32,bytes,bytes)",
        ));
        pl_d_tamper_min.extend_from_slice(&ds_b);
        pl_d_tamper_min.extend_from_slice(&d_bytes(&minter_pk));
        pl_d_tamper_min.extend_from_slice(&d_bytes(&dep_nf));
        pl_d_tamper_min.extend_from_slice(&10_000u128.to_le_bytes());
        pl_d_tamper_min.extend_from_slice(&shares_minted.to_le_bytes());
        pl_d_tamper_min.extend_from_slice(&0u128.to_le_bytes()); // tampered minSharesOut!
        pl_d_tamper_min.extend_from_slice(&d_bytes(&cm_a));
        pl_d_tamper_min.extend_from_slice(&d_bytes(&cm_d));
        pl_d_tamper_min.extend_from_slice(&aux_d);
        push_fip4_bytes(&mut pl_d_tamper_min, &enc_d);
        push_l2_proof(&mut pl_d_tamper_min, &pf_d);
        assert!(matches!(
            h.call(pl_d_tamper_min, [0x40; 32]).await.status,
            VmStatus::Reverted(_)
        ), "mutating minSharesOut on shieldedDeposit MUST fail STARK verification");
        let mut pl_d = Vec::from(fip4_selector(
            "shieldedDeposit(bytes32,bytes32,bytes32,uint128,uint128,uint128,bytes32,bytes32,bytes32,bytes,bytes)",
        ));
        pl_d.extend_from_slice(&ds_b);
        pl_d.extend_from_slice(&d_bytes(&minter_pk));
        pl_d.extend_from_slice(&d_bytes(&dep_nf));
        pl_d.extend_from_slice(&10_000u128.to_le_bytes());
        pl_d.extend_from_slice(&shares_minted.to_le_bytes());
        pl_d.extend_from_slice(&9_900_000u128.to_le_bytes()); // minSharesOut slippage bound
        pl_d.extend_from_slice(&d_bytes(&cm_a));
        pl_d.extend_from_slice(&d_bytes(&cm_d));
        pl_d.extend_from_slice(&aux_d);
        push_fip4_bytes(&mut pl_d, &enc_d);
        push_l2_proof(&mut pl_d, &pf_d);
        assert!(h.call(pl_d.clone(), [0x41; 32]).await.status.is_success());
        let idx_a = tree.insert(d_bytes(&cm_a));
        tree.insert(d_bytes(&cm_d));
        // `[CRIT-04]` deposit replay MUST revert!
        assert!(matches!(
            h.call(pl_d, [0x42; 32]).await.status,
            VmStatus::Reverted(ref s)
                if s.contains("nullifier already spent") || s.contains("commitment already exists")
        ));

        // Accrue 3,000 yield with unique `yieldNf` (totalAssets = 13,000)
        let y_nonce = d_hash(b"yield-nonce-1");
        let y_nf = p2_sponge(
            DOM_FRC4634_YIELD_NF,
            &[ds_d, minter_sk, limbs5_pad8(u128_to_limbs5(3_000)), y_nonce],
        );
        let aux_y = hash_bytes_to_koala_bytes32(b"epoch-1-yield");
        let c_y = out.circuits.iter().find(|c| c.function_name == "shieldedAccrueYield").unwrap();
        let pf_y = prove_forlica_circuit(
            c_y,
            addr,
            &HashMap::from([("stewardSk", minter_sk), ("yieldNonce", y_nonce)]),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::from([
                ("domainSep", ds_b),
                ("stewardComm", d_bytes(&minter_pk)),
                ("yieldNf", d_bytes(&y_nf)),
                ("auxHash", aux_y),
            ]),
            &HashMap::from([("yieldAssets", 3_000u128)]),
            &HashMap::new(),
            [0x72; 32],
        )
        .unwrap();
        let mut pl_y = Vec::from(fip4_selector(
            "shieldedAccrueYield(bytes32,bytes32,bytes32,uint128,bytes32,bytes)",
        ));
        pl_y.extend_from_slice(&ds_b);
        pl_y.extend_from_slice(&d_bytes(&minter_pk));
        pl_y.extend_from_slice(&d_bytes(&y_nf));
        pl_y.extend_from_slice(&3_000u128.to_le_bytes());
        pl_y.extend_from_slice(&aux_y);
        push_l2_proof(&mut pl_y, &pf_y);
        assert!(h.call(pl_y.clone(), [0x43; 32]).await.status.is_success());
        // `[CRIT-03]` yield replay MUST revert!
        assert!(matches!(
            h.call(pl_y, [0x44; 32]).await.status,
            VmStatus::Reverted(ref s)
                if s.contains("nullifier already spent") || s.contains("commitment already exists")
        ));

        // Redeem 4,000,000 shares (40% of Alice's shares) -> floor(4_000_000 * 13_001 / 10_001_000) = 5,199 assets!
        // (Compare: 40% of 13,000 = 5,200; asymmetric virtual offset traps ONLY <= 1 wei vs 473 wei before!)
        let root_r = tree.root();
        let nf0_r = p2_sponge(DOM_FRC4634_NF, &[ds_d, alice_sk, cm_a]);
        let dt_r = d_hash(b"v-dt");
        let db_r = d_hash(b"v-db");
        let ds_r = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, dt_r]);
        let dcm_r = p2_sponge(DOM_FRC4634_SHARE, &[ds_d, zero_d, ds_r, limbs5_pad8(u128_to_limbs5(0)), db_r]);
        let nf1_r = p2_sponge(DOM_FRC4634_NF, &[ds_d, alice_sk, dcm_r]);
        let ch_s = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, d_hash(b"v-ch-t")]);
        let ch_b = d_hash(b"v-ch-b");
        let ch_cm = p2_sponge(DOM_FRC4634_SHARE, &[ds_d, zero_d, ch_s, limbs5_pad8(u128_to_limbs5(6_000_000)), ch_b]);
        let claim_sk = d_hash(b"claim-secret-1");
        let claim_nonce = d_hash(b"claim-nonce-1");
        let claim_cm = p2_sponge(DOM_FRC4634_CLAIM, &[ds_d, claim_sk, claim_nonce]);
        let enc_r = b"mlkem768-redeem".to_vec();
        let aux_r = hash_bytes_to_koala_bytes32(&enc_r);
        let c_r = out.circuits.iter().find(|c| c.function_name == "shieldedRedeem").unwrap();
        let pf_r = prove_forlica_circuit(
            c_r,
            addr,
            &HashMap::from([
                ("spendSk", alice_sk),
                ("map0", zero_d),
                ("tweak0", ta),
                ("blind0", ba),
                ("map1", zero_d),
                ("tweak1", dt_r),
                ("blind1", db_r),
                ("changeMap", zero_d),
                ("changeStealth", ch_s),
                ("changeBlind", ch_b),
            ]),
            &HashMap::from([("valIn0", 10_000_000u128), ("valIn1", 0u128), ("valChange", 6_000_000u128)]),
            &HashMap::from([("active1", false)]),
            &HashMap::from([
                ("path0", tree.merkle_path(idx_a)),
                ("path1", vec![(false, zero_d); KOALA_TREE_DEPTH]),
            ]),
            &HashMap::from([
                ("domainSep", ds_b),
                ("anchorRoot", root_r),
                ("nf0", d_bytes(&nf0_r)),
                ("nf1", d_bytes(&nf1_r)),
                ("changeCm", d_bytes(&ch_cm)),
                ("claimCommitment", d_bytes(&claim_cm)),
                ("auxHash", aux_r),
            ]),
            &HashMap::from([("sharesToRedeem", 4_000_000u128), ("minAssetsOut", 5_199u128)]),
            &HashMap::new(),
            [0x73; 32],
        )
        .unwrap();
        let mut pl_r = Vec::from(fip4_selector(
            "shieldedRedeem(bytes32,bytes32,bytes32,bytes32,bytes32,uint128,uint128,bytes32,bytes32,bytes,bytes)",
        ));
        pl_r.extend_from_slice(&ds_b);
        pl_r.extend_from_slice(&root_r);
        pl_r.extend_from_slice(&d_bytes(&nf0_r));
        pl_r.extend_from_slice(&d_bytes(&nf1_r));
        pl_r.extend_from_slice(&d_bytes(&ch_cm));
        pl_r.extend_from_slice(&4_000_000u128.to_le_bytes());
        pl_r.extend_from_slice(&5_199u128.to_le_bytes());
        pl_r.extend_from_slice(&d_bytes(&claim_cm));
        pl_r.extend_from_slice(&aux_r);
        push_fip4_bytes(&mut pl_r, &enc_r);
        push_l2_proof(&mut pl_r, &pf_r);
        let res_r = h.call(pl_r, [0x45; 32]).await;
        let VmStatus::Success(out_r) = res_r.status else {
            panic!("shieldedRedeem failed: {:?}", res_r.status);
        };
        let assets_out = u128::from_le_bytes(out_r.try_into().unwrap());
        assert_eq!(assets_out, 5_199, "asymmetric virtual offset MUST return 5199 (<= 1 wei rounding)");

        // `[HIGH-02]` + `FRC-004` COMPLETE REDEMPTION CLAIM (`shieldedClaimRedemption`) + double-claim rejection!
        let claim_nf = p2_sponge(DOM_FRC4634_CLAIM_NF, &[ds_d, claim_sk, claim_cm, nf0_r]);
        let enc_cl = b"mlkem768-payout-receipt".to_vec();
        let aux_cl = hash_bytes_to_koala_bytes32(&enc_cl);
        let c_cl = out.circuits.iter().find(|c| c.function_name == "shieldedClaimRedemption").unwrap();
        let pf_cl = prove_forlica_circuit(
            c_cl,
            addr,
            &HashMap::from([("claimSecret", claim_sk), ("claimNonce", claim_nonce)]),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::from([
                ("domainSep", ds_b),
                ("redeemNf0", d_bytes(&nf0_r)),
                ("claimCommitment", d_bytes(&claim_cm)),
                ("claimNf", d_bytes(&claim_nf)),
                ("auxHash", aux_cl),
            ]),
            &HashMap::new(),
            &HashMap::new(),
            [0x74; 32],
        )
        .unwrap();
        let mut pl_cl = Vec::from(fip4_selector(
            "shieldedClaimRedemption(bytes32,bytes32,bytes32,bytes32,bytes32,bytes,bytes)",
        ));
        pl_cl.extend_from_slice(&ds_b);
        pl_cl.extend_from_slice(&d_bytes(&nf0_r));
        pl_cl.extend_from_slice(&d_bytes(&claim_cm));
        pl_cl.extend_from_slice(&d_bytes(&claim_nf));
        pl_cl.extend_from_slice(&aux_cl);
        push_fip4_bytes(&mut pl_cl, &enc_cl);
        push_l2_proof(&mut pl_cl, &pf_cl);
        let res_cl = h.call(pl_cl.clone(), [0x46; 32]).await;
        let VmStatus::Success(out_cl) = res_cl.status else {
            panic!("shieldedClaimRedemption failed: {:?}", res_cl.status);
        };
        assert_eq!(u128::from_le_bytes(out_cl.try_into().unwrap()), 5_199);
        // Second claim MUST revert!
        assert!(matches!(
            h.call(pl_cl, [0x47; 32]).await.status,
            VmStatus::Reverted(ref s) if s.contains("unknown claim")
        ));

        // `[REAUDIT-MED-01]` + `claimKey(claimCommitment, nf0)` anti-frontrun binding:
        // A different `nf0_r2` with the same `claim_cm` cannot grief `(claim_cm, nf0_r)` because
        // `claimKey` is scoped to `(claim_cm, nf0)`, and claiming `(claim_cm, nf0_r2)` MUST still
        // revert because `claim_nf` is bound to `claim_cm` and already nullified!
        let idx_ch = tree.insert(d_bytes(&ch_cm));
        let root_r2 = tree.root();
        let nf0_r2 = p2_sponge(DOM_FRC4634_NF, &[ds_d, alice_sk, ch_cm]);
        let dt_r2 = d_hash(b"v-dt2");
        let db_r2 = d_hash(b"v-db2");
        let ds_r2 = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, dt_r2]);
        let dcm_r2 = p2_sponge(DOM_FRC4634_SHARE, &[ds_d, zero_d, ds_r2, limbs5_pad8(u128_to_limbs5(0)), db_r2]);
        let nf1_r2 = p2_sponge(DOM_FRC4634_NF, &[ds_d, alice_sk, dcm_r2]);
        let ch2_s = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, d_hash(b"v-ch2-t")]);
        let ch2_b = d_hash(b"v-ch2-b");
        let ch2_cm = p2_sponge(DOM_FRC4634_SHARE, &[ds_d, zero_d, ch2_s, limbs5_pad8(u128_to_limbs5(5_000_000)), ch2_b]);
        let pf_r2 = prove_forlica_circuit(
            c_r,
            addr,
            &HashMap::from([
                ("spendSk", alice_sk),
                ("map0", zero_d),
                ("tweak0", d_hash(b"v-ch-t")),
                ("blind0", ch_b),
                ("map1", zero_d),
                ("tweak1", dt_r2),
                ("blind1", db_r2),
                ("changeMap", zero_d),
                ("changeStealth", ch2_s),
                ("changeBlind", ch2_b),
            ]),
            &HashMap::from([("valIn0", 6_000_000u128), ("valIn1", 0u128), ("valChange", 5_000_000u128)]),
            &HashMap::from([("active1", false)]),
            &HashMap::from([
                ("path0", tree.merkle_path(idx_ch)),
                ("path1", vec![(false, zero_d); KOALA_TREE_DEPTH]),
            ]),
            &HashMap::from([
                ("domainSep", ds_b),
                ("anchorRoot", root_r2),
                ("nf0", d_bytes(&nf0_r2)),
                ("nf1", d_bytes(&nf1_r2)),
                ("changeCm", d_bytes(&ch2_cm)),
                ("claimCommitment", d_bytes(&claim_cm)), // REUSED already-claimed commitment!
                ("auxHash", aux_r),
            ]),
            &HashMap::from([("sharesToRedeem", 1_000_000u128), ("minAssetsOut", 1u128)]),
            &HashMap::new(),
            [0x75; 32],
        )
        .unwrap();
        let mut pl_r2 = Vec::from(fip4_selector(
            "shieldedRedeem(bytes32,bytes32,bytes32,bytes32,bytes32,uint128,uint128,bytes32,bytes32,bytes,bytes)",
        ));
        pl_r2.extend_from_slice(&ds_b);
        pl_r2.extend_from_slice(&root_r2);
        pl_r2.extend_from_slice(&d_bytes(&nf0_r2));
        pl_r2.extend_from_slice(&d_bytes(&nf1_r2));
        pl_r2.extend_from_slice(&d_bytes(&ch2_cm));
        pl_r2.extend_from_slice(&1_000_000u128.to_le_bytes());
        pl_r2.extend_from_slice(&1u128.to_le_bytes());
        pl_r2.extend_from_slice(&d_bytes(&claim_cm));
        pl_r2.extend_from_slice(&aux_r);
        push_fip4_bytes(&mut pl_r2, &enc_r);
        push_l2_proof(&mut pl_r2, &pf_r2);
        assert!(h.call(pl_r2, [0x48; 32]).await.status.is_success());

        // `FRC-004`: Because `claimNf` binds `redeemNf0`, `(claim_cm, nf0_r2)` has its own distinct
        // nullifier `claim_nf2 != claim_nf`:
        // 1. Replaying `claim_nf` (from `nf0_r`) against `nf0_r2` MUST fail circuit verification.
        // 2. Claiming `(claim_cm, nf0_r2)` with its own `claim_nf2` MUST succeed (no griefing DoS),
        //    and a second claim of `(claim_cm, nf0_r2)` MUST revert!
        let claim_nf2 = p2_sponge(DOM_FRC4634_CLAIM_NF, &[ds_d, claim_sk, claim_cm, nf0_r2]);
        assert_ne!(claim_nf2, claim_nf, "FRC-004: distinct redeemNf0 must derive distinct claimNf");
        let pf_cl2 = prove_forlica_circuit(
            c_cl,
            addr,
            &HashMap::from([("claimSecret", claim_sk), ("claimNonce", claim_nonce)]),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::from([
                ("domainSep", ds_b),
                ("redeemNf0", d_bytes(&nf0_r2)),
                ("claimCommitment", d_bytes(&claim_cm)),
                ("claimNf", d_bytes(&claim_nf2)),
                ("auxHash", aux_cl),
            ]),
            &HashMap::new(),
            &HashMap::new(),
            [0x76; 32],
        )
        .unwrap();
        // Cross-redeemNf0 replay of old `claim_nf` with `pf_cl2` MUST revert on invalid proof!
        let mut pl_cl2_bad = Vec::from(fip4_selector(
            "shieldedClaimRedemption(bytes32,bytes32,bytes32,bytes32,bytes32,bytes,bytes)",
        ));
        pl_cl2_bad.extend_from_slice(&ds_b);
        pl_cl2_bad.extend_from_slice(&d_bytes(&nf0_r2));
        pl_cl2_bad.extend_from_slice(&d_bytes(&claim_cm));
        pl_cl2_bad.extend_from_slice(&d_bytes(&claim_nf));
        pl_cl2_bad.extend_from_slice(&aux_cl);
        push_fip4_bytes(&mut pl_cl2_bad, &enc_cl);
        push_l2_proof(&mut pl_cl2_bad, &pf_cl2);
        assert!(
            matches!(h.call(pl_cl2_bad, [0x49; 32]).await.status, VmStatus::Reverted(_)),
            "FRC-004: replaying claimNf across different redeemNf0 must revert"
        );
        // Valid claim with `claim_nf2` succeeds once, then reverts on second attempt!
        let mut pl_cl2 = Vec::from(fip4_selector(
            "shieldedClaimRedemption(bytes32,bytes32,bytes32,bytes32,bytes32,bytes,bytes)",
        ));
        pl_cl2.extend_from_slice(&ds_b);
        pl_cl2.extend_from_slice(&d_bytes(&nf0_r2));
        pl_cl2.extend_from_slice(&d_bytes(&claim_cm));
        pl_cl2.extend_from_slice(&d_bytes(&claim_nf2));
        pl_cl2.extend_from_slice(&aux_cl);
        push_fip4_bytes(&mut pl_cl2, &enc_cl);
        push_l2_proof(&mut pl_cl2, &pf_cl2);
        assert!(
            h.call(pl_cl2.clone(), [0x4a; 32]).await.status.is_success(),
            "FRC-004: second redemption reusing claimCommitment must remain claimable via distinct claimNf2"
        );
        assert!(
            matches!(
                h.call(pl_cl2, [0x4b; 32]).await.status,
                VmStatus::Reverted(ref s) if s.contains("unknown claim") || s.contains("nullifier already spent")
            ),
            "FRC-004: second claim of (claim_cm, nf0_r2) must revert"
        );
    }
}

#[tokio::test]
async fn fort_node_v8_to_v9_in_place_signaling_upgrade_and_live_frc34_shielded_tx() {
    use fort_crypto::{
        compute_value_commitment, EncryptedNote, PqKeypair, ShieldedWallet, SigAlg, SpendWitness,
        StarkShieldedEngine, NATIVE_FORT_ASSET_ID,
    };
    use fort_node::{
        default_genesis_hash, FortNode, NodeConfig, ProtocolSchedule, ShieldedTxBody,
        SignedReadinessVote, TxBody, TxEnvelope, TxKind, TxWitness, FINAL_TESTNET_CHAIN_ID,
    };

    let v1 = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let v2 = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let v3 = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let trusted = vec![v1.address(), v2.address(), v3.address()];

    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.chain_id = FINAL_TESTNET_CHAIN_ID;
    cfg.genesis_hash = default_genesis_hash(FINAL_TESTNET_CHAIN_ID);
    cfg.validator_key = v1.clone();
    cfg.trusted_validators = trusted;
    cfg.protocol_schedule = ProtocolSchedule::for_chain(FINAL_TESTNET_CHAIN_ID);
    cfg.allow_shielded = true;

    let provider = Arc::new(MemoryStateProvider::new());
    let node = FortNode::new(cfg, provider.clone(), FortVm::with_defaults().unwrap());

    let wallet = ShieldedWallet::from_master_seed_with_kem(
        &[0xA5; 32],
        fort_crypto::KemAlg::MlKem768,
    )
    .unwrap();
    let decoy_addr = ShieldedWallet::from_master_seed_with_kem(
        &[0xD0; 32],
        fort_crypto::KemAlg::MlKem768,
    )
    .unwrap()
    .payment_address();
    let (mut cur_note, mut cur_idx, _) = node
        .mint_genesis_shielded_note(&wallet.payment_address(), 500_000_000_000u128, b"v053-genesis")
        .unwrap();

    for expected_h in 1..=9u64 {
        let blk = node.produce_block_now().await.unwrap();
        assert_eq!(blk.header.height, expected_h);
        assert_eq!(blk.header.protocol_version, 8);
    }

    let gh = Some(default_genesis_hash(FINAL_TESTNET_CHAIN_ID));
    let vote1 = SignedReadinessVote::sign_with_genesis(FINAL_TESTNET_CHAIN_ID, gh, 9, 9, &v1).unwrap();
    let vote2 = SignedReadinessVote::sign_with_genesis(FINAL_TESTNET_CHAIN_ID, gh, 9, 9, &v2).unwrap();
    let vote3 = SignedReadinessVote::sign_with_genesis(FINAL_TESTNET_CHAIN_ID, gh, 9, 9, &v3).unwrap();
    assert!(node.record_readiness_vote(vote1).unwrap());
    assert!(node.record_readiness_vote(vote2).unwrap());
    assert!(node.record_readiness_vote(vote3).unwrap());

    let blk10 = node.produce_block_now().await.unwrap();
    assert_eq!(blk10.header.height, 10);
    assert_eq!(blk10.header.protocol_version, 9);

    let genesis_hash = default_genesis_hash(FINAL_TESTNET_CHAIN_ID);
    macro_rules! submit_shielded {
        ($target:expr, $deploy_salt:expr, $payload:expr, $gas_limit:expr, $fee:expr) => {{
            let anchor_root = provider.state_roots().unwrap().note_root;
            let path = provider.note_merkle_path(cur_idx).unwrap().unwrap();
            let change_val = cur_note.value.checked_sub($fee).unwrap();
            let (out_change, enc_change) = EncryptedNote::seal(
                &wallet.payment_address(),
                change_val,
                NATIVE_FORT_ASSET_ID,
                b"v9-change",
            )
            .unwrap();
            let (out_decoy, enc_decoy) =
                EncryptedNote::seal(&decoy_addr, 0, NATIVE_FORT_ASSET_ID, &[]).unwrap();
            let (dummy_sw, nf1) = wallet.dummy_spend().unwrap();
            let nf0 = wallet.nullifier_for(&cur_note);
            let val_blind = [0x42u8; 32];
            let val_cm = compute_value_commitment(0, &val_blind);
            let tag_salt = fort_crypto::random_bytes::<32>().unwrap();
            let caller_tag = wallet.derive_caller_tag(&$target.unwrap_or(Address::ZERO), Some(tag_salt));
            let body = TxBody {
                chain_id: FINAL_TESTNET_CHAIN_ID,
                gas_limit: $gas_limit,
                gas_price: 100,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Shielded(ShieldedTxBody {
                    anchor_root,
                    nullifiers: vec![nf0, nf1],
                    output_commitments: vec![out_change.commitment(), out_decoy.commitment()],
                    encrypted_notes: vec![enc_change, enc_decoy],
                    attached_value_commitment: val_cm,
                    disclosed_value: None,
                    has_mode_b_deposit: false,
                    fee: $fee,
                    caller_tag,
                    target_contract: $target,
                    deploy_salt: $deploy_salt,
                    payload: $payload,
                    fee_sponsor: None,
                }),
            };
            let pub_inputs = body
                .shielded_public_inputs_for_protocol(genesis_hash, 9)
                .unwrap();
            let proof = StarkShieldedEngine::prove_for_protocol(
                &wallet,
                &[SpendWitness::real(cur_note.clone(), path), dummy_sw],
                &[out_change.clone(), out_decoy],
                0,
                &val_blind,
                Some(tag_salt),
                &pub_inputs,
                9,
            )
            .unwrap();
            let env = TxEnvelope { body, witness: TxWitness::Shielded(proof) };
            let tx_hash = node.submit_tx(env).unwrap();
            let blk = node.produce_block_now().await.unwrap();
            assert_eq!(blk.header.protocol_version, 9);
            let receipt = blk.receipts.iter().find(|r| r.tx_hash == tx_hash).cloned().unwrap();
            assert!(receipt.success, "shielded tx failed: {}", receipt.status);
            let count = provider.list_notes(0, usize::MAX).unwrap().len() as u64;
            cur_note = out_change;
            cur_idx = count - 2;
            receipt
        }};
    }

    let out = compile_for(&read_example("FRC34.for"), Some("FRC34"), StorageTarget::Slots).unwrap();
    let dep_rcpt = submit_shielded!(None::<Address>, Some([0x99u8; 32]), out.solid_bytes.clone(), 5_000_000u64, 1_000_000_000u128);
    let frc34_addr = dep_rcpt.deployed_contract.unwrap();
    let (ds_b, ds_d) = compute_domain_sep(frc34_addr, FINAL_TESTNET_CHAIN_ID, genesis_hash);

    let minter_sk = d_hash(b"v9-minter-sk");
    let minter_pk = p2_sponge(DOM_SPEND_PK, &[minter_sk]);
    let mut init_pl = Vec::from(fip4_selector("init(string,string,u8,string,bytes32,uint128,u64,bytes32)"));
    push_fip4_bytes(&mut init_pl, b"Shielded Private Token");
    push_fip4_bytes(&mut init_pl, b"sPRV");
    init_pl.push(6);
    push_fip4_bytes(&mut init_pl, b"https://fortitude.grexie.com/frc34.svg");
    init_pl.extend_from_slice(&d_bytes(&minter_pk));
    init_pl.extend_from_slice(&1_000_000_000u128.to_le_bytes());
    init_pl.extend_from_slice(&FINAL_TESTNET_CHAIN_ID.to_le_bytes());
    init_pl.extend_from_slice(&genesis_hash);
    let _ = submit_shielded!(Some(frc34_addr), None, init_pl, 3_000_000u64, 1_000_000_000u128);

    let alice_sk = d_hash(b"v9-alice-sk");
    let alice_pk = p2_sponge(DOM_SPEND_PK, &[alice_sk]);
    let zero_d: KoalaDigest = [p3_field::PrimeCharacteristicRing::ZERO; 8];
    let mn0 = d_hash(b"v9-mn0");
    let mnf0 = p2_sponge(DOM_FRC34_MINT_NF, &[ds_d, minter_sk, mn0]);
    let t0 = d_hash(b"v9-t0");
    let s0 = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, t0]);
    let b0 = d_hash(b"v9-b0");
    let m0 = p2_sponge(DOM_FRC34_MAP, &[ds_d, zero_d, zero_d]);
    let cm0 = p2_sponge(DOM_FRC34_ENTRY, &[m0, s0, limbs5_pad8(u128_to_limbs5(5_000)), b0]);
    let b1 = d_hash(b"v9-b1");
    let cm1 = p2_sponge(DOM_FRC34_ENTRY, &[m0, zero_d, limbs5_pad8(u128_to_limbs5(0)), b1]);
    let enc_m = b"mlkem768-v9-mint".to_vec();
    let aux_m = hash_bytes_to_koala_bytes32(&enc_m);
    let c_mint = out.circuits.iter().find(|c| c.function_name == "shieldedMint").unwrap();
    let mint_pf = prove_forlica_circuit(
        c_mint,
        frc34_addr,
        &HashMap::from([
            ("minterSk", minter_sk),
            ("mintNonce", mn0),
            ("outMap0", zero_d),
            ("outSlot0", zero_d),
            ("outStealth0", s0),
            ("outBlind0", b0),
            ("outMap1", zero_d),
            ("outSlot1", zero_d),
            ("outStealth1", zero_d),
            ("outBlind1", b1),
        ]),
        &HashMap::from([("valOut0", 5_000u128), ("valOut1", 0u128)]),
        &HashMap::new(),
        &HashMap::new(),
        &HashMap::from([
            ("domainSep", ds_b),
            ("minterComm", d_bytes(&minter_pk)),
            ("mintNf", d_bytes(&mnf0)),
            ("outCm0", d_bytes(&cm0)),
            ("outCm1", d_bytes(&cm1)),
            ("auxHash", aux_m),
        ]),
        &HashMap::from([("amount", 5_000u128)]),
        &HashMap::new(),
        [0xE1; 32],
    )
    .unwrap();
    let mut mint_pl = Vec::from(fip4_selector(
        "shieldedMint(bytes32,uint128,bytes32,bytes32,bytes32,bytes32,bytes32,bytes,bytes)",
    ));
    mint_pl.extend_from_slice(&ds_b);
    mint_pl.extend_from_slice(&5_000u128.to_le_bytes());
    mint_pl.extend_from_slice(&d_bytes(&minter_pk));
    mint_pl.extend_from_slice(&d_bytes(&mnf0));
    mint_pl.extend_from_slice(&d_bytes(&cm0));
    mint_pl.extend_from_slice(&d_bytes(&cm1));
    mint_pl.extend_from_slice(&aux_m);
    push_fip4_bytes(&mut mint_pl, &enc_m);
    push_l2_proof(&mut mint_pl, &mint_pf);
    let mint_rcpt = submit_shielded!(Some(frc34_addr), None, mint_pl, 5_000_000u64, 1_000_000_000u128);
    let _ = (cur_note, cur_idx);
    let mut tree = ClientShieldedTree::new();
    tree.insert(d_bytes(&cm0));
    tree.insert(d_bytes(&cm1));
    let onchain_root = node
        .call_contract_readonly(frc34_addr, [0u8; 32], fip4_selector("merkleRoot()").to_vec())
        .await
        .unwrap();
    assert_eq!(onchain_root.as_slice(), &tree.root());
    println!("V9_HARDENED_UPGRADE_OK height={} mint_fuel={}", node.latest_height(), mint_rcpt.fuel_consumed);
}

#[tokio::test]
async fn v070_fip114_l2_shielded_mapping_64_root_ring_buffer_and_epoch_rollover() {
    let src = r#"
contract RingRolloverTest {
    noteset private notes;

    function pushLeaf(bytes32 leaf) external returns (bytes32) {
        return notes.insert(leaf);
    }

    function curRoot() external view returns (bytes32) {
        return notes.root();
    }

    function curNextIndex() external view returns (uint64) {
        return notes.nextIndex();
    }

    function curEpoch() external view returns (uint64) {
        return notes.epoch();
    }

    function validRoot(bytes32 r) external view returns (bool) {
        return notes.isValidRoot(r);
    }
}
"#;
    for target in [StorageTarget::Slots, StorageTarget::Legacy] {
        let compiled = compile_for(src, None, target).expect("compile RingRolloverTest");
        let vm = FortVm::with_v9_defaults().unwrap();
        let provider = Arc::new(MemoryStateProvider::new());
        let contract = Address([0x77; 32]);
        let mut h = ContractHarness::deploy(vm, provider.clone(), contract, &compiled.solid_bytes);

        let sel_push = fip4_selector("pushLeaf(bytes32)");
        let sel_valid = fip4_selector("validRoot(bytes32)");
        let sel_idx = fip4_selector("curNextIndex()");
        let sel_ep = fip4_selector("curEpoch()");
        let sel_root = fip4_selector("curRoot()");

        // 1. Insert 70 leaves and verify bounded 64-root ring-buffer eviction:
        //    roots[0..6] (first 6) MUST be evicted, roots[6..70] (latest 64) MUST remain valid!
        let mut roots: Vec<[u8; 32]> = Vec::new();
        for i in 0u64..70 {
            let leaf = hash_bytes_to_koala_bytes32(&format!("ring-leaf-{i}").into_bytes());
            let mut pl = Vec::from(sel_push);
            pl.extend_from_slice(&leaf);
            let ret = h.view(pl).await;
            assert_eq!(ret.len(), 32);
            let mut r = [0u8; 32];
            r.copy_from_slice(&ret);
            roots.push(r);
        }
        for i in 0..6 {
            let mut pl = Vec::from(sel_valid);
            pl.extend_from_slice(&roots[i]);
            let ret = h.view(pl).await;
            assert_eq!(ret, vec![0u8], "target={target:?} root[{i}] should be evicted after 70 inserts");
        }
        for i in 6..70 {
            let mut pl = Vec::from(sel_valid);
            pl.extend_from_slice(&roots[i]);
            let ret = h.view(pl).await;
            assert_eq!(ret, vec![1u8], "target={target:?} root[{i}] should stay valid inside 64-root ring");
        }
        let ep0 = u64::from_le_bytes(h.view(sel_ep.to_vec()).await.try_into().unwrap());
        let idx70 = u64::from_le_bytes(h.view(sel_idx.to_vec()).await.try_into().unwrap());
        assert_eq!(ep0, 0);
        assert_eq!(idx70, 70);

        // 2. Simulate reaching the 2^20 (1,048,576) leaf boundary by advancing nextIndex to 1,048,576,
        //    then inserting a new leaf — verifying automatic epoch rollover (epoch 0 -> 1, nextIndex -> 1)
        //    and permanent retention of epoch 0's final root even after 66 MORE inserts in epoch 1!
        let epoch0_final_root = roots[69];
        let mut bump = StateWriteBatch::default();
        match target {
            StorageTarget::Slots => {
                let mut idx_key = [0u8; 32];
                idx_key[31] = 1;
                let mut cur_word = provider
                    .get_storage(&contract, &idx_key)
                    .unwrap()
                    .expect("nextIndex slot exists");
                assert_eq!(cur_word.len(), 32);
                if &cur_word[24..32] == &70u64.to_le_bytes() {
                    cur_word[24..32].copy_from_slice(&1_048_576u64.to_le_bytes());
                } else {
                    let mut be = [0u8; 32];
                    be[24..32].copy_from_slice(&1_048_576u64.to_be_bytes());
                    cur_word = be.to_vec();
                }
                bump.storage.insert((contract, idx_key.to_vec()), Some(cur_word));
            }
            StorageTarget::Legacy => {
                bump.storage.insert(
                    (contract, b"sm:notes:i".to_vec()),
                    Some(1_048_576u64.to_le_bytes().to_vec()),
                );
            }
        }
        provider.commit_batch(bump).unwrap();
        assert_eq!(
            u64::from_le_bytes(h.view(sel_idx.to_vec()).await.try_into().unwrap()),
            1_048_576
        );

        // Insert leaf 0 of Epoch 1: MUST roll over automatically without reverting!
        let ep1_leaf0 = hash_bytes_to_koala_bytes32(b"epoch1-leaf-0");
        let mut pl_ep1 = Vec::from(sel_push);
        pl_ep1.extend_from_slice(&ep1_leaf0);
        let ep1_root0 = h.view(pl_ep1).await;
        let mut expected_ep1_tree = ClientShieldedTree::new();
        expected_ep1_tree.insert(ep1_leaf0);
        assert_eq!(
            ep1_root0.as_slice(),
            &expected_ep1_tree.root(),
            "target={target:?} epoch 1 root0 must match fresh single-leaf tree (zero stale frontier bleed!)"
        );
        assert_eq!(
            u64::from_le_bytes(h.view(sel_ep.to_vec()).await.try_into().unwrap()),
            1,
            "epoch must increment to 1 on rollover"
        );
        assert_eq!(
            u64::from_le_bytes(h.view(sel_idx.to_vec()).await.try_into().unwrap()),
            1,
            "nextIndex must reset to 1 after first epoch-1 insert"
        );

        // Insert 66 MORE leaves in Epoch 1 (flushing the entire 64-root ring buffer!)
        // and verify epoch0_final_root STILL returns validRoot == true permanently!
        for j in 1u64..=66 {
            let leaf = hash_bytes_to_koala_bytes32(&format!("epoch1-leaf-{j}").into_bytes());
            expected_ep1_tree.insert(leaf);
            let mut pl = Vec::from(sel_push);
            pl.extend_from_slice(&leaf);
            h.view(pl).await;
        }
        assert_eq!(
            h.view(sel_root.to_vec()).await.as_slice(),
            &expected_ep1_tree.root(),
            "target={target:?} epoch 1 multi-insert tree must match client tree bit-for-bit"
        );
        // Epoch 0 final root MUST remain permanently archived & valid even after 67 epoch-1 inserts!
        let mut pl_arch = Vec::from(sel_valid);
        pl_arch.extend_from_slice(&epoch0_final_root);
        assert_eq!(
            h.view(pl_arch).await,
            vec![1u8],
            "target={target:?} archived epoch-0 final root must stay permanently valid"
        );
        // Non-final epoch-0 root[68] MUST have been evicted from the 64-root ring buffer!
        let mut pl_evicted = Vec::from(sel_valid);
        pl_evicted.extend_from_slice(&roots[68]);
        assert_eq!(
            h.view(pl_evicted).await,
            vec![0u8],
            "target={target:?} non-final epoch-0 intermediate root must age out of ring buffer"
        );
    }
}

#[tokio::test]
async fn frc005_cross_genesis_replay_rejected_across_all_five_shielded_frc_contracts() {
    let gh1 = test_genesis_hash();
    let gh2 = [0x99u8; 32];
    assert_ne!(gh1, gh2);
    let zero_d: KoalaDigest = [p3_field::PrimeCharacteristicRing::ZERO; 8];
    let minter_sk = d_hash(b"cg-minter-sk");
    let minter_pk = p2_sponge(DOM_SPEND_PK, &[minter_sk]);
    let alice_sk = d_hash(b"cg-alice-sk");
    let alice_pk = p2_sponge(DOM_SPEND_PK, &[alice_sk]);
    let bob_sk = d_hash(b"cg-bob-sk");
    let bob_pk = p2_sponge(DOM_SPEND_PK, &[bob_sk]);

    // 1. FRC34 cross-genesis replay (same addr, same chainId = 4314, gh1 -> gh2)
    {
        let out = compile_for(&read_example("FRC34.for"), Some("FRC34"), StorageTarget::Slots).unwrap();
        let addr = Address([0xA1; 32]);
        let (ds1_b, ds1_d) = compute_domain_sep(addr, TEST_CHAIN_ID, gh1);
        let mut h1 = ContractHarness::deploy(FortVm::with_v9_defaults().unwrap(), Arc::new(MemoryStateProvider::new()), addr, &out.solid_bytes);
        let mut h2 = ContractHarness::deploy(FortVm::with_v9_defaults().unwrap(), Arc::new(MemoryStateProvider::new()), addr, &out.solid_bytes);

        let build_init = |gh: [u8; 32]| {
            let mut p = Vec::from(fip4_selector("init(string,string,u8,string,bytes32,uint128,u64,bytes32)"));
            push_fip4_bytes(&mut p, b"T");
            push_fip4_bytes(&mut p, b"T");
            p.push(6);
            push_fip4_bytes(&mut p, b"https://t");
            p.extend_from_slice(&d_bytes(&minter_pk));
            p.extend_from_slice(&1_000_000u128.to_le_bytes());
            p.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
            p.extend_from_slice(&gh);
            p
        };
        assert!(h1.call(build_init(gh1), [0x01; 32]).await.status.is_success());
        assert!(h2.call(build_init(gh2), [0x01; 32]).await.status.is_success());

        let mtag = p2_sponge(DOM_FRC34_MAP, &[ds1_d, zero_d, zero_d]);
        let s0 = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, d_hash(b"cg-34-t0")]);
        let b0 = d_hash(b"cg-34-b0");
        let b1 = d_hash(b"cg-34-b1");
        let cm0 = p2_sponge(DOM_FRC34_ENTRY, &[mtag, s0, limbs5_pad8(u128_to_limbs5(100)), b0]);
        let cm1 = p2_sponge(DOM_FRC34_ENTRY, &[mtag, zero_d, limbs5_pad8(u128_to_limbs5(0)), b1]);
        let nf = p2_sponge(DOM_FRC34_MINT_NF, &[ds1_d, minter_sk, d_hash(b"cg-34-n")]);
        let enc = b"cg-enc".to_vec();
        let aux = hash_bytes_to_koala_bytes32(&enc);
        let c = out.circuits.iter().find(|c| c.function_name == "shieldedMint").unwrap();
        let pf = prove_forlica_circuit(
            c,
            addr,
            &HashMap::from([
                ("minterSk", minter_sk),
                ("mintNonce", d_hash(b"cg-34-n")),
                ("outMap0", zero_d),
                ("outSlot0", zero_d),
                ("outStealth0", s0),
                ("outBlind0", b0),
                ("outMap1", zero_d),
                ("outSlot1", zero_d),
                ("outStealth1", zero_d),
                ("outBlind1", b1),
            ]),
            &HashMap::from([("valOut0", 100u128), ("valOut1", 0u128)]),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::from([
                ("domainSep", ds1_b),
                ("minterComm", d_bytes(&minter_pk)),
                ("mintNf", d_bytes(&nf)),
                ("outCm0", d_bytes(&cm0)),
                ("outCm1", d_bytes(&cm1)),
                ("auxHash", aux),
            ]),
            &HashMap::from([("amount", 100u128)]),
            &HashMap::new(),
            [0x81; 32],
        )
        .unwrap();
        let mut pl = Vec::from(fip4_selector("shieldedMint(bytes32,uint128,bytes32,bytes32,bytes32,bytes32,bytes32,bytes,bytes)"));
        pl.extend_from_slice(&ds1_b);
        pl.extend_from_slice(&100u128.to_le_bytes());
        pl.extend_from_slice(&d_bytes(&minter_pk));
        pl.extend_from_slice(&d_bytes(&nf));
        pl.extend_from_slice(&d_bytes(&cm0));
        pl.extend_from_slice(&d_bytes(&cm1));
        pl.extend_from_slice(&aux);
        push_fip4_bytes(&mut pl, &enc);
        push_l2_proof(&mut pl, &pf);
        assert!(h1.call(pl.clone(), [0x02; 32]).await.status.is_success());
        assert!(matches!(h2.call(pl, [0x02; 32]).await.status, VmStatus::Reverted(ref s) if s.contains("domain mismatch")));
    }

    // 2. FRC734 cross-genesis replay
    {
        let out = compile_for(&read_example("FRC734.for"), Some("FRC734"), StorageTarget::Slots).unwrap();
        let addr = Address([0xA2; 32]);
        let (ds1_b, ds1_d) = compute_domain_sep(addr, TEST_CHAIN_ID, gh1);
        let mut h1 = ContractHarness::deploy(FortVm::with_v9_defaults().unwrap(), Arc::new(MemoryStateProvider::new()), addr, &out.solid_bytes);
        let mut h2 = ContractHarness::deploy(FortVm::with_v9_defaults().unwrap(), Arc::new(MemoryStateProvider::new()), addr, &out.solid_bytes);

        let build_init = |gh: [u8; 32]| {
            let mut p = Vec::from(fip4_selector("init(string,string,string,bytes32,u64,bytes32)"));
            push_fip4_bytes(&mut p, b"N");
            push_fip4_bytes(&mut p, b"N");
            push_fip4_bytes(&mut p, b"https://n");
            p.extend_from_slice(&d_bytes(&minter_pk));
            p.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
            p.extend_from_slice(&gh);
            p
        };
        assert!(h1.call(build_init(gh1), [0x01; 32]).await.status.is_success());
        assert!(h2.call(build_init(gh2), [0x01; 32]).await.status.is_success());

        let tok = d_hash(b"cg-734-tok");
        let meta = d_hash(b"ipfs://cg");
        let s0 = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, d_hash(b"cg-734-t")]);
        let b0 = d_hash(b"cg-734-b");
        let cm = p2_sponge(DOM_FRC734_NFT, &[ds1_d, tok, s0, meta, b0]);
        let uri = b"ipfs://cg".to_vec();
        let enc = b"cg-734-enc".to_vec();
        let aux = koala_merkle_hash_bytes32_strict(&hash_bytes_to_koala_bytes32(&uri), &hash_bytes_to_koala_bytes32(&enc)).unwrap();
        let c = out.circuits.iter().find(|c| c.function_name == "shieldedMintNFT").unwrap();
        let pf = prove_forlica_circuit(
            c,
            addr,
            &HashMap::from([("minterSk", minter_sk), ("outStealth", s0), ("metaHash", meta), ("outBlind", b0)]),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::from([
                ("domainSep", ds1_b),
                ("minterComm", d_bytes(&minter_pk)),
                ("tokenIdHash", d_bytes(&tok)),
                ("outCm", d_bytes(&cm)),
                ("auxHash", aux),
            ]),
            &HashMap::new(),
            &HashMap::new(),
            [0x82; 32],
        )
        .unwrap();
        let mut pl = Vec::from(fip4_selector("shieldedMintNFT(bytes32,bytes32,bytes32,bytes32,string,bytes32,bytes,bytes)"));
        pl.extend_from_slice(&ds1_b);
        pl.extend_from_slice(&d_bytes(&minter_pk));
        pl.extend_from_slice(&d_bytes(&tok));
        pl.extend_from_slice(&d_bytes(&cm));
        push_fip4_bytes(&mut pl, &uri);
        pl.extend_from_slice(&aux);
        push_fip4_bytes(&mut pl, &enc);
        push_l2_proof(&mut pl, &pf);
        assert!(h1.call(pl.clone(), [0x02; 32]).await.status.is_success());
        assert!(matches!(h2.call(pl, [0x02; 32]).await.status, VmStatus::Reverted(ref s) if s.contains("domain mismatch")));
    }

    // 3. FRC3455 cross-genesis replay
    {
        let out = compile_for(&read_example("FRC3455.for"), Some("FRC3455"), StorageTarget::Slots).unwrap();
        let addr = Address([0xA3; 32]);
        let (ds1_b, ds1_d) = compute_domain_sep(addr, TEST_CHAIN_ID, gh1);
        let mut h1 = ContractHarness::deploy(FortVm::with_v9_defaults().unwrap(), Arc::new(MemoryStateProvider::new()), addr, &out.solid_bytes);
        let mut h2 = ContractHarness::deploy(FortVm::with_v9_defaults().unwrap(), Arc::new(MemoryStateProvider::new()), addr, &out.solid_bytes);

        let build_init = |gh: [u8; 32]| {
            let mut p = Vec::from(fip4_selector("init(string,string,string,bytes32,u64,bytes32)"));
            push_fip4_bytes(&mut p, b"M");
            push_fip4_bytes(&mut p, b"M");
            push_fip4_bytes(&mut p, b"https://m");
            p.extend_from_slice(&d_bytes(&minter_pk));
            p.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
            p.extend_from_slice(&gh);
            p
        };
        assert!(h1.call(build_init(gh1), [0x01; 32]).await.status.is_success());
        assert!(h2.call(build_init(gh2), [0x01; 32]).await.status.is_success());

        let cls = d_hash(b"cg-3455-cls");
        let s0 = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, d_hash(b"cg-3455-t")]);
        let b0 = d_hash(b"cg-3455-b0");
        let b1 = d_hash(b"cg-3455-b1");
        let cm0 = p2_sponge(DOM_FRC3455_ENTRY, &[ds1_d, cls, s0, limbs5_pad8(u128_to_limbs5(50)), b0]);
        let cm1 = p2_sponge(DOM_FRC3455_ENTRY, &[ds1_d, cls, zero_d, limbs5_pad8(u128_to_limbs5(0)), b1]);
        let nf = p2_sponge(DOM_FRC3455_MINT_NF, &[ds1_d, minter_sk, d_hash(b"cg-3455-n")]);
        let uri = b"https://m/cls.json".to_vec();
        let enc = b"cg-3455-enc".to_vec();
        let aux = koala_merkle_hash_bytes32_strict(&hash_bytes_to_koala_bytes32(&uri), &hash_bytes_to_koala_bytes32(&enc)).unwrap();
        let c = out.circuits.iter().find(|c| c.function_name == "shieldedMintClass").unwrap();
        let pf = prove_forlica_circuit(
            c,
            addr,
            &HashMap::from([
                ("minterSk", minter_sk),
                ("mintNonce", d_hash(b"cg-3455-n")),
                ("outStealth0", s0),
                ("outBlind0", b0),
                ("outStealth1", zero_d),
                ("outBlind1", b1),
            ]),
            &HashMap::from([("valOut0", 50u128), ("valOut1", 0u128)]),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::from([
                ("domainSep", ds1_b),
                ("minterComm", d_bytes(&minter_pk)),
                ("mintNf", d_bytes(&nf)),
                ("tokenClassHash", d_bytes(&cls)),
                ("outCm0", d_bytes(&cm0)),
                ("outCm1", d_bytes(&cm1)),
                ("auxHash", aux),
            ]),
            &HashMap::from([("amount", 50u128)]),
            &HashMap::new(),
            [0x83; 32],
        )
        .unwrap();
        let mut pl = Vec::from(fip4_selector("shieldedMintClass(bytes32,bytes32,bytes32,bytes32,uint128,string,bytes32,bytes32,bytes32,bytes,bytes)"));
        pl.extend_from_slice(&ds1_b);
        pl.extend_from_slice(&d_bytes(&minter_pk));
        pl.extend_from_slice(&d_bytes(&nf));
        pl.extend_from_slice(&d_bytes(&cls));
        pl.extend_from_slice(&50u128.to_le_bytes());
        push_fip4_bytes(&mut pl, &uri);
        pl.extend_from_slice(&d_bytes(&cm0));
        pl.extend_from_slice(&d_bytes(&cm1));
        pl.extend_from_slice(&aux);
        push_fip4_bytes(&mut pl, &enc);
        push_l2_proof(&mut pl, &pf);
        assert!(h1.call(pl.clone(), [0x02; 32]).await.status.is_success());
        assert!(matches!(h2.call(pl, [0x02; 32]).await.status, VmStatus::Reverted(ref s) if s.contains("domain mismatch")));
    }

    // 4. FRC2634 cross-genesis replay
    {
        let out = compile_for(&read_example("FRC2634.for"), Some("FRC2634"), StorageTarget::Slots).unwrap();
        let addr = Address([0xA4; 32]);
        let (ds1_b, ds1_d) = compute_domain_sep(addr, TEST_CHAIN_ID, gh1);
        let mut h1 = ContractHarness::deploy(FortVm::with_v9_defaults().unwrap(), Arc::new(MemoryStateProvider::new()), addr, &out.solid_bytes);
        let mut h2 = ContractHarness::deploy(FortVm::with_v9_defaults().unwrap(), Arc::new(MemoryStateProvider::new()), addr, &out.solid_bytes);

        let build_init = |gh: [u8; 32]| {
            let mut p = Vec::from(fip4_selector("init(u64,bytes32)"));
            p.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
            p.extend_from_slice(&gh);
            p
        };
        assert!(h1.call(build_init(gh1), [0x01; 32]).await.status.is_success());
        assert!(h2.call(build_init(gh2), [0x01; 32]).await.status.is_success());

        let salt = d_hash(b"cg-2634-salt");
        let pnonce = d_hash(b"cg-2634-pn");
        let owner_cm = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, salt]);
        let spender_cm = p2_sponge(DOM_FRC2634_SPENDER, &[bob_pk, salt]);
        let nf = p2_sponge(DOM_FRC2634_NF, &[ds1_d, alice_sk, pnonce]);
        let deadline = 500u64;
        let cm = p2_sponge(DOM_FRC2634_PERMIT, &[ds1_d, owner_cm, spender_cm, limbs5_pad8(u128_to_limbs5(100)), limbs5_pad8(u128_to_limbs5(deadline as u128)), salt]);
        let enc = b"cg-2634-enc".to_vec();
        let aux = hash_bytes_to_koala_bytes32(&enc);
        let c = out.circuits.iter().find(|c| c.function_name == "shieldedPermit").unwrap();
        let pf = prove_forlica_circuit(
            c,
            addr,
            &HashMap::from([("ownerSk", alice_sk), ("permitSalt", salt), ("spenderPk", bob_pk), ("permitNonce", pnonce)]),
            &HashMap::from([("valueCap", 100u128)]),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::from([("domainSep", ds1_b), ("ownerCommit", d_bytes(&owner_cm)), ("permitNf", d_bytes(&nf)), ("permitCm", d_bytes(&cm)), ("auxHash", aux)]),
            &HashMap::new(),
            &HashMap::from([("deadlineHeight", deadline)]),
            [0x84; 32],
        )
        .unwrap();
        let mut pl = Vec::from(fip4_selector("shieldedPermit(bytes32,bytes32,bytes32,bytes32,u64,bytes32,bytes,bytes)"));
        pl.extend_from_slice(&ds1_b);
        pl.extend_from_slice(&d_bytes(&owner_cm));
        pl.extend_from_slice(&d_bytes(&nf));
        pl.extend_from_slice(&d_bytes(&cm));
        pl.extend_from_slice(&deadline.to_le_bytes());
        pl.extend_from_slice(&aux);
        push_fip4_bytes(&mut pl, &enc);
        push_l2_proof(&mut pl, &pf);
        assert!(h1.call(pl.clone(), [0x02; 32]).await.status.is_success());
        assert!(matches!(h2.call(pl, [0x02; 32]).await.status, VmStatus::Reverted(ref s) if s.contains("domain mismatch")));
    }

    // 5. FRC4634 cross-genesis replay
    {
        let out = compile_for(&read_example("FRC4634.for"), Some("FRC4634"), StorageTarget::Slots).unwrap();
        let addr = Address([0xA5; 32]);
        let (ds1_b, ds1_d) = compute_domain_sep(addr, TEST_CHAIN_ID, gh1);
        let mut h1 = ContractHarness::deploy(FortVm::with_v9_defaults().unwrap(), Arc::new(MemoryStateProvider::new()), addr, &out.solid_bytes);
        let mut h2 = ContractHarness::deploy(FortVm::with_v9_defaults().unwrap(), Arc::new(MemoryStateProvider::new()), addr, &out.solid_bytes);

        let asset_addr = d_bytes(&d_hash(b"cg-4634-asset"));
        let build_init = |gh: [u8; 32]| {
            let mut p = Vec::from(fip4_selector("init(string,string,u8,string,bytes32,bytes32,u64,bytes32)"));
            push_fip4_bytes(&mut p, b"V");
            push_fip4_bytes(&mut p, b"V");
            p.push(6);
            push_fip4_bytes(&mut p, b"https://v");
            p.extend_from_slice(&asset_addr);
            p.extend_from_slice(&d_bytes(&minter_pk));
            p.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
            p.extend_from_slice(&gh);
            p
        };
        assert!(h1.call(build_init(gh1), [0x01; 32]).await.status.is_success());
        assert!(h2.call(build_init(gh2), [0x01; 32]).await.status.is_success());

        let dep_nonce = d_hash(b"cg-4634-dn");
        let nf = p2_sponge(DOM_FRC4634_DEPOSIT_NF, &[ds1_d, minter_sk, limbs5_pad8(u128_to_limbs5(1_000)), dep_nonce]);
        let sa = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, d_hash(b"cg-4634-t")]);
        let ba = d_hash(b"cg-4634-b0");
        let bd = d_hash(b"cg-4634-b1");
        let cm0 = p2_sponge(DOM_FRC4634_SHARE, &[ds1_d, zero_d, sa, limbs5_pad8(u128_to_limbs5(1_000_000)), ba]);
        let cm1 = p2_sponge(DOM_FRC4634_SHARE, &[ds1_d, zero_d, zero_d, limbs5_pad8(u128_to_limbs5(0)), bd]);
        let enc = b"cg-4634-enc".to_vec();
        let aux = hash_bytes_to_koala_bytes32(&enc);
        let c = out.circuits.iter().find(|c| c.function_name == "shieldedDeposit").unwrap();
        let pf = prove_forlica_circuit(
            c,
            addr,
            &HashMap::from([
                ("stewardSk", minter_sk),
                ("depositNonce", dep_nonce),
                ("outMap0", zero_d),
                ("outStealth0", sa),
                ("outBlind0", ba),
                ("outMap1", zero_d),
                ("outStealth1", zero_d),
                ("outBlind1", bd),
            ]),
            &HashMap::from([("valOut0", 1_000_000u128), ("valOut1", 0u128)]),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::from([("domainSep", ds1_b), ("stewardComm", d_bytes(&minter_pk)), ("depositNf", d_bytes(&nf)), ("shareCm0", d_bytes(&cm0)), ("shareCm1", d_bytes(&cm1)), ("auxHash", aux)]),
            &HashMap::from([("assets", 1_000u128), ("sharesOut", 1_000_000u128), ("minSharesOut", 1_000_000u128)]),
            &HashMap::new(),
            [0x85; 32],
        )
        .unwrap();
        let mut pl = Vec::from(fip4_selector("shieldedDeposit(bytes32,bytes32,bytes32,uint128,uint128,uint128,bytes32,bytes32,bytes32,bytes,bytes)"));
        pl.extend_from_slice(&ds1_b);
        pl.extend_from_slice(&d_bytes(&minter_pk));
        pl.extend_from_slice(&d_bytes(&nf));
        pl.extend_from_slice(&1_000u128.to_le_bytes());
        pl.extend_from_slice(&1_000_000u128.to_le_bytes());
        pl.extend_from_slice(&1_000_000u128.to_le_bytes());
        pl.extend_from_slice(&d_bytes(&cm0));
        pl.extend_from_slice(&d_bytes(&cm1));
        pl.extend_from_slice(&aux);
        push_fip4_bytes(&mut pl, &enc);
        push_l2_proof(&mut pl, &pf);
        assert!(h1.call(pl.clone(), [0x02; 32]).await.status.is_success());
        assert!(matches!(h2.call(pl, [0x02; 32]).await.status, VmStatus::Reverted(ref s) if s.contains("domain mismatch")));
    }
}
