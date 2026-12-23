# Contract storage for Protocol V7/V8 (Active on Chain 4314)

A token holder occupies its own entry. Adding a holder never enlarges deployed code. The 65,536-byte deployment check covers the submitted artifact and wrapped component. It places no quota on holders, mappings or accumulated state. Each call must fit the transaction fuel budget and declared access scope.

## Version and compatibility

The block's protocol schedule selects the VM interface for proposal, verified import, replay and local calls. The compiled cache separates pre-V7 instances. Historical retired Chain 4080 V6 remained on its legacy interface; active Chain 4314 (Protocol V8, `v0.5.1`) enables the opt-in Wasm import `solid:chain-state/slots@0.1.0` defined in [chain-state.wit](wit/deps/chain-state/chain-state.wit). A slot component cannot simultaneously import the legacy key-value API (nor cross-mode `delegate-call` between `kv` and `slots`). Legacy Wasm, including existing Forlica outputs, retains its original keys, byte order, limits and fuel accounting. No existing token balance or treasury is rewritten.

This implements persistent storage semantics within Fortitude's Wasm call frame (alongside active V8 `FIP-1967` homogeneous `delegate-call`). It does not provide an EVM bytecode interpreter, Ethereum RPC compatibility, a Solidity compiler, arbitrary cross-contract calls or a change to Fortitude's state commitments. Forlica supports `--storage slots --layout layout.json` for active V7/V8 deployments on Chain 4314; review field types and offsets carefully before deployment, and keep `--storage legacy` only when reproducing legacy KV contract bytecode.

## Slot layout

Each slot contract has a separate sparse map from 32-byte keys to 32-byte words. All slot arguments are exactly 32 bytes. Integers use big-endian encoding. An absent slot loads as zero. Writing zero clears the entry. A store followed by restoring the original word leaves no write. The host enforces scope even for a no-op. Failed calls drop pending writes and credits.

Use permanent base slot numbers and publish the layout with each release. For a fixed-width mapping key K and parent slot P use `mapping-slot(K,P) = keccak256(K || P)`. Encode an unsigned integer left-padded with zeroes. A tag32 is already a full word. Derive an allowance by applying the same operation for the owner and then the spender. Dynamic mapping keys and array fields are rejected. See [Forlica](specs/FORLICA.md) for field packing, the initialization flag, short and long bytes, and receipt events. The selector hash for FIP-4 is unchanged.

Never reorder existing fields, change their types or reuse a retired base. A legacy FRC-20 balance at `b:<tag32>` is a separate 32-byte little-endian value. Moving to slots requires an explicit successor migration with a finalized snapshot, identity/tag mapping, verified balance and supply reconciliation, allowance policy and rollback plan. Forwarding a call to new code without a migration cannot reinterpret old balances.

## Accounting

| Operation | Fuel |
| --- | ---: |
| First load in a call | 2,100 |
| Warm load or unchanged store | 100 |
| First-touch store surcharge | 2,100 |
| Clean zero to nonzero | 20,000 |
| Clean nonzero changed | 2,900 |
| Already modified slot changed | 100 |
| Hash two words for a mapping location | 42 |

A store with at most 2,300 fuel remaining fails. A clean nonzero slot cleared earns 4,800 refund units. Undoing a clear reverses the credit. Restoring a modified slot earns 19,900 for an originally zero slot or 2,800 otherwise. Refunds only reduce successful VM fuel consumed and cannot exceed one fifth of gross VM fuel. They never extend executable fuel or pay out FORT. These rules adapt [EIP-2200](https://eips.ethereum.org/EIPS/eip-2200), [EIP-2929](https://eips.ethereum.org/EIPS/eip-2929) and [EIP-3529](https://eips.ethereum.org/EIPS/eip-3529). The fixed FORT quote for a declared budget and the live V6 fee schedule are unchanged.

## State implementation and checks

The provider shares immutable trie branches across previews and candidates. It updates the live raw key-value map only after the SQLite commit succeeds. This removes copying every balance of a hot token at each preview and commit. Other costs remain, including per-contract indices, active notes, the live RAM cache, snapshot construction and disk growth.

Run the workspace test suite and `FORT_LARGE_TOKEN_MAP=1 cargo test --release --locked -p fort-acceptance-tests --test token_holders -- --nocapture` after building the example token Wasm. This preloads 100,000 balances in the legacy contract, executes three transfers including a new holder sending back, then reopens SQLite and checks every balance and the roots. The slot test in `crates/forc/tests/slots.rs` separately exercises an actual Wasm component with the new host import.


## Reproducing the compiler checks

Run `cargo test --release --locked -p forc --test forlica_v7 -- --nocapture` and `cargo test --release --locked -p forc --test slots`. The first suite compiles the reference FRC-20, calls it through Wasmtime, verifies underlying slots, handles failed payment and event paths, exercises packed scalars and dynamic bytes, and checks a shared receipt vector. The second uses a handwritten component to isolate the host. Test the SDK digest before authorizing a V7 wallet. Contract events are public and carry no automatic privacy guarantee.
