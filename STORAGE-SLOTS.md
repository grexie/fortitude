# Contract storage for Protocol V7–V18 (Active on Chain 4314)

A token holder occupies its own entry. Adding a holder never enlarges deployed code. Under **Protocol `V18` (`v0.9.5`)**, `MAX_DEPLOY_CODE_BYTES` is **`131,072` bytes (`128 KiB`)** covering the submitted artifact and wrapped component (so `FortitudeGrantsDAO` and complex governance/DeFi contracts compile cleanly as single auditable contracts without multi-facet drift), while historical **`V7`–`V17`** blocks retain the **`65,536`-byte (`64 KiB`)** deployment check for deterministic replay. It places no quota on holders, mappings or accumulated state. Each call must fit the transaction fuel budget and declared access scope.

## Version and compatibility

The block's protocol schedule selects the VM interface and active deploy ceiling for proposal, verified import, replay and local calls. The compiled cache separates pre-V7 instances. Historical retired Chain 4080 V6 remained on its legacy interface; active Chain 4314 (Protocol `V8`–`V18`, `v0.9.5`) enables the opt-in Wasm import `solid:chain-state/slots@0.1.0` defined in [chain-state.wit](wit/deps/chain-state/chain-state.wit). A slot component cannot simultaneously import the legacy key-value API (nor cross-mode `delegate-call` between `kv` and `slots`). Legacy Wasm, including existing Forlica outputs, retains its original keys, byte order, limits and fuel accounting. No existing token balance or treasury is rewritten.

This implements persistent storage semantics within Fortitude's Wasm call frame (alongside active `FIP-1967` homogeneous `delegate-call` and host-backed `tload`/`tstore` transient storage). It does not provide an EVM bytecode interpreter, Ethereum RPC compatibility, a Solidity compiler, or a change to Fortitude's state commitments. Forlica supports `--storage slots --layout layout.json` for active `V7`–`V18` deployments on Chain 4314; review field types and offsets carefully before deployment, and keep `--storage legacy` only when reproducing legacy KV contract bytecode.

## Slot layout

Each slot contract has a separate sparse map from 32-byte keys to 32-byte words. All slot arguments are exactly 32 bytes. Integers use big-endian encoding. An absent slot loads as zero. Writing zero clears the entry. A store followed by restoring the original word leaves no write. The host enforces scope even for a no-op. Failed calls drop pending writes and credits.

Use permanent base slot numbers and publish the layout with each release. For a fixed-width mapping key K and parent slot P use `mapping-slot(K,P) = keccak256(K || P)`. Encode an unsigned integer left-padded with zeroes. A tag32 is already a full word. Derive an allowance by applying the same operation for the owner and then the spender. Dynamic mapping keys and array fields are rejected. See [Forlica](specs/FORLICA.md) for field packing, the initialization flag, short and long bytes, and receipt events. The selector hash for FIP-4 is unchanged.

Never reorder existing fields, change their types or reuse a retired base. A legacy FRC-20 balance at `b:<tag32>` is a separate 32-byte little-endian value. Moving to slots requires an explicit successor migration with a finalized snapshot, identity/tag mapping, verified balance and supply reconciliation, allowance policy and rollback plan. Forwarding a call to new code without a migration cannot reinterpret old balances.

## Block-0 `FIP-1967` System Proxies, Host Slot Guards & `FIP-120` Layouts (`V18`)

Under Protocol **`V18` (`v0.9.5`)**, `MAX_DELEGATE_PAYLOAD_BYTES_V18` is **`524,288` bytes (`512 KiB`)** (vs. `65,536` B in `V8`–`V17`), and the L1 precompile (`0x06e1b3bc...`) exposes **`FORTCODE`** (`"FORTCODE" || target_addr[32]`) for on-chain candidate code-hash pinning. All Block-0 upgradeable system proxies (`DaoUpgradeProxy`, `FortitudeBugBountyProxy`, and `GrexieAuthorityRegistryProxy`) share the four host-guarded NIST `SHA3-256` [`FIP-1967`](specs/FIP-1967.md) control slots — completely disjoint from Forlica sequential base slots `0, 1, 2, ...` and Keccak-256 mapping slots `keccak256(K || P)`:

| `FIP-1967` Reserved Slot | `SHA3-256` Key | Exact 32-Byte Slot Hex |
|---|---|---|
| `FIP1967_IMPL_SLOT` | `SHA3-256("fort:proxy:implementation:v1:")` | `0xfe7c99be731411eb58a65c947ea865090a5e34b1e3d6959f7e5d84b8edf03519` |
| `FIP1967_ADMIN_SLOT` | `SHA3-256("fort:proxy:admin:v1:")` | `0x70201c2c8c39f0b5ac9f790a5c9eed007b20c99749661eb6bc3ab4a3401af2a2` |
| `FIP1967_TIMELOCK_SLOT` | `SHA3-256("fort:proxy:timelock:v1:")` | `0x6e6fcbd3e908eab4f3e2e65f65f4483e77eb5530435d2b14190478d64de5895d` |
| `FIP1967_FROZEN_SLOT` | `SHA3-256("fort:proxy:frozen:v1:")` | `0xece557f6641d26d67fc18891f477db653fcc31062af743d0ad087058ceca3bd8` |

### `FortitudeBugBountyProxy` (`FIP-120`) Storage Layout Contract
- **Deterministic Addresses:** Mainnet `4134` `fort1ja9y5gvgepeukplu5p9s2lwfag47m57u9erugzt69tzsswwcjtjq5a5g96` / Maranaia `4314` `fort14u9kp22prsuqd2q6vrau5dpfpvd4du896ypn5rccmsuq9dezds5seykwre` (bare implementation `FortitudeBugBountyPayout` locked at Block `0`).
- **Reserved Host-Guarded Proxy Control Slots:** Uses the 4 host-guarded `FIP-1967` slots above (`FIP1967_IMPL_SLOT` -> `FortitudeBugBountyPayout`, `FIP1967_TIMELOCK_SLOT` -> `30d` Mainnet / `1h` Maranaia pending upgrade), **`PROXY_UPGRADE_ETA_SLOT` (`SHA3-256("fort:proxy:upgrade-eta:v1:")`)**, and immutable **`BOUNTY_REGISTRY_SLOT` (`SHA3-256("fort:proxy:bounty-registry:v1:")`)** pinning `GrexieAuthorityRegistryProxy` so no upgrade can ever repoint its authority registry.
- **Append-Only Implementation State (`slots` mode):** Stores chain/genesis binding (`chainId`, `genesisHash`, `genesisMs`, `daoProxy`), dual-bucket `FIP-115` custody accounting (`preMainnetBalance`, `postMainnetBalance`, `preMainnetReserved`, `postMainnetReserved`, `_trackedCustody`, `totalPaid`, `totalVestingCredited`, `totalTopUps`), unified `backendPubKey` (`1,952` B `ML-DSA-65`) + `rewardTableVersion`, irreversible pre-mainnet cutover & rollover state (`preMainnetImportFinalized`, `preMainnetRolledOver`, `preMainnetTotalReports`, `preMainnetImportNonce`, `preMainnetAnchorCount`, `preMainnetAnchoredReports`, `resolvedPreMainnetReports`, `preMainnetManifestUrl`, `preMainnetManifestHash`), post-mainnet anchor counters & mappings, versioned reward-table bounds (`_rtMin`, `_rtMax`), pending epoch-bound reward-table / upgrade / backend-key slots, researcher `ML-DSA-65` payee amendments (`_amendPayee`, `_amendSeq`), pre-mainnet closure tracking (`_preResolved`, `_preResKind`), payout & contributor tip state/disclosure mappings (`MAX_PRE_MAINNET_TIP_FORT = 10,000 FORT`, `MAX_POST_MAINNET_TIP_FORT = 5,000 FORT`), and reentrancy guard `_entered`. Every future implementation upgrade MUST append strictly at unused higher slots and pass `forc check-upgrade` + `FORTCODE` code-hash verification.

### `GrexieAuthorityRegistryProxy` (`FIP-120` §11) Storage Layout Contract
- **Deterministic Addresses:** Mainnet `4134` `fort12wvfpwlpfy7xt8cq4444jwk3y0xj4k5s208mrdm4hyl5a6rj7qqsdjjz5c` / Maranaia `4314` `fort19x42eyx3wuur2sk8p5a32h8dzxva76k5nstjylprpz8jlnam8fwsqm2jm8` (bare implementation `GrexieAuthorityRegistry` locked at Block `0`, `0 FORT` custody).
- **Reserved Host-Guarded Proxy Control Slots:** Uses the 4 host-guarded `FIP-1967` slots above (`FIP1967_IMPL_SLOT` -> `GrexieAuthorityRegistry`, `FIP1967_TIMELOCK_SLOT` -> `1`-of-`3` recovery-multisig-only `30d` Mainnet / `1h` Maranaia pending upgrade) plus host-guarded **`PROXY_UPGRADE_ETA_SLOT` (`SHA3-256("fort:proxy:upgrade-eta:v1:")`)**.
- **Pinned Slot `0` & Append-Only Implementation State (`slots` mode):** **Slot `0` (`_devTreasuryDest`) is permanently pinned** for host-level Role `0` `TreasuryVesting` release resolution (`1,601`-byte canonical `FIP-118` `forts3:` record `spend_pk(32) || kem_alg(1 = 0x02) || viewing_ek(1568)` — MUST NEVER be reordered; falls back to Block-0 keys when undeployed or empty, fails closed on malformed bytes). Subsequent append-only slots store chain/genesis binding (`chainId`, `genesisHash`, `initialized`), optional `ML-DSA-65` recovery set (`recoveryThreshold`, `recoveryKeyCount`, `_recKeys`), monotonic epochs/nonces (`globalEpoch`, `recoverySetEpoch`, `proposalNonce`, `proposalCount`, `activeUpgradeProposalId`), per-target operational mappings (`defaultOpRaw`, `_opRaw`, `_opEpoch`, `_opHasEntry`, `_recCallerRaw`), proposal fields (`PK_SET_ENTRY = 1`..`PK_ROTATE_RECOVERY_TAGS = 9`, `PS_PENDING = 1`..`PS_AWAITING_QUORUM = 4`), and appended native `tag40` recovery multisig storage (`recoveryTagsInitialized`, `recoveryTagThreshold = 1`, `recoveryEmergencyThreshold = 2`, `recoveryTagCount = 3`, `_recTags`, `_pApprovalMask`, `_pApprovalCount`, `_pRequiredApprovals`, `_pNewEmThreshold`, `_authTagCancel`, `_pCancelMask`, `_pCancelCount`). Every future implementation upgrade MUST preserve Slot `0` and all existing base slots, append strictly at unused higher slots, and pass `forc check-upgrade` + `FORTCODE` verification.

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
