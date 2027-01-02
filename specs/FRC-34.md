# FRC-34: Fully Shielded-Map Fungible Token Standard (`FIP-114` Level 2)

- **Number:** FRC-34
- **Category:** Application / Private Token Standard
- **Public Analog:** `FRC-20` / `ERC-20` (upgraded to full zero-knowledge privacy with shielded sub-maps)
- **FRC-165 Interface ID:** `0x8aca7b37`
- **Requires:** `FIP-114` Level 2 (`FTL2ST02` automatic `(chain_id, this.address)` domain binding in `v0.9.0` / V17; `MAX_L2_PROOF_BYTES = 262,144`)
- **Status:** Active Reference (`v0.9.5` — `examples/forlica/FRC34.for`)
- **Normative Conventions:** The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, `SHOULD NOT`, `RECOMMENDED`, `MAY`, and `OPTIONAL` in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

## Abstract
**FRC-34** is Fortitude's canonical fully shielded fungible token standard built on **`FIP-114` Level 2**. Unlike `FRC-20`, an `FRC-34` contract **never imports `solid:chain-ctx/context::caller-tag`**, never stores or inspects any wallet address, and hides sender addresses, recipient addresses, transfer amounts, and balances from both the contract and the validation network.

In addition to private 2-in / 2-out fungible balances, `FRC-34` provides **shielded maps** (`entries` for fungible balance partitions across arbitrary `(mapId, slotKey)` pairs, plus an isolated `kvEntries` Merkle tree for arbitrary per-wallet private key-value state):
- **Same-Wallet Access & Partitioning:** A wallet derives unlinkable one-time stealth owners `stealth = P2Sponge(DOM_FRC34_OWNER, ownerPk, tweak)` from its KoalaBear spend secret `spendSk` (`ownerPk = P2Sponge(DOM_SPEND_PK, spendSk)`), allowing the same wallet to access, partition, transfer, burn, and update its own funds and private KV entries across arbitrary `(mapId, slotKey)` namespaces without exposing any linkable identifier on-chain.
- **Cross-Wallet Isolation (Theft Prevention):** Every spend and map update proves knowledge of `spendSk` opening the exact committed `stealth` owner inside the Merkle leaf and derives a deterministic nullifier `nf = P2Sponge(DOM_FRC34_NF, domainSep, spendSk, entryCm)`. No other wallet can forge a proof or access another wallet's funds or map entries.

## Domain Separators (`< KOALABEAR_MODULUS`)
| Constant | Hex Value | Purpose |
|---|---|---|
| `DOM_SPEND_PK` | `0x4654_0101` | `ownerPk = P2Sponge(DOM_SPEND_PK, spendSk)` |
| `DOM_FRC34_OWNER` | `0x4654_3401` | `stealth = P2Sponge(DOM_FRC34_OWNER, ownerPk, tweak)` |
| `DOM_FRC34_MAP` | `0x4654_3402` | `mapTag = P2Sponge(DOM_FRC34_MAP, domainSep, mapId, slotKey)` |
| `DOM_FRC34_ENTRY` | `0x4654_3403` | `entryCm = P2Sponge(DOM_FRC34_ENTRY, mapTag, stealth, limbs5(value), blinding)` |
| `DOM_FRC34_NF` | `0x4654_3404` | `nf = P2Sponge(DOM_FRC34_NF, domainSep, spendSk, entryCm)` |
| `DOM_FRC34_KV` | `0x4654_3405` | `kvCm = P2Sponge(DOM_FRC34_KV, mapTag, stealth, valHash, blinding)` |
| `DOM_FRC34_MINT_NF` | `0x4654_3407` | `mintNf = P2Sponge(DOM_FRC34_MINT_NF, domainSep, minterSk, mintNonce)` |
| `DOM_FRC34_KV_INIT` | `0x4654_3408` | `initNf = P2Sponge(DOM_FRC34_KV_INIT, domainSep, spendSk, mapTag)` |

All proofs bind `domainSeparator = P2Compress(P2Hash(this.address), P2Hash(chainId_u64_le))` inside the STARK circuit, preventing cross-contract and cross-chain proof replay.

## Core Interface & Method Selectors (`FIP-4`)

### Constructor (`init`)
| Selector | Canonical Signature | Arguments |
|---|---|---|
| `0x00000000` (V12; legacy pre-V12 `0xe9aa7164`) | `init(string,string,u8,string,bytes32,uint128,u64)` | `name`, `symbol`, `decimals`, `iconUrl`, `minterCommitment`, `maxSupply`, `chainId` |

### View & Shielded External Methods (`IFRC34 = 0x8aca7b37`)
| Selector | Canonical Signature | Mutating | Circuit Weight / `verifier_id` |
|---|---|---|---|
| `0x07ba2a17` | `name()` | Read | — |
| `0x231782d8` | `symbol()` | Read | — |
| `0x5d1fb5f9` | `decimals()` | Read | — |
| `0x2ad397d8` | `iconUrl()` | Read | — |
| `0x91e6d412` | `domainSeparator()` | Read | — |
| `0x1f1881f8` | `totalSupply()` | Read | — |
| `0x01060343` | `maxSupply()` | Read | — |
| `0xc3b4ed91` | `minterCommitment()` | Read | — |
| `0xa3d1fc15` | `merkleRoot()` | Read | — |
| `0x073aea23` | `nextLeafIndex()` | Read | — |
| `0xa959384a` | `isValidRoot(bytes32)` | Read | — |
| `0x6839cee2` | `isNullified(bytes32)` | Read | — |
| `0x9d4a8a2a` | `kvMerkleRoot()` | Read | — |
| `0xf32da26e` | `kvNextLeafIndex()` | Read | — |
| `0x2f795916` | `isValidKvRoot(bytes32)` | Read | — |
| `0x9b3fae70` | `isKvNullified(bytes32)` | Read | — |
| `0x43c13bd5` | `shieldedMint(bytes32,uint128,bytes32,bytes32,bytes32,bytes32,bytes32,bytes,bytes)` | Write | `w=1` (`log_rows=8`), `a9f1f0eb758b77b00688206bf121e61b191f652940660d9366115ed4c602ce3b` |
| `0xa713f86c` | `shieldedTransfer(bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes,bytes)` | Write | `w=4` (`log_rows=10`), `29efd24e035942ce96d4fddc1dec090b5ada5743b3cf3be37a17143b56271547` |
| `0x104c58b4` | `shieldedBurn(bytes32,bytes32,bytes32,bytes32,bytes32,uint128,bytes32,bytes,bytes)` | Write | `w=4` (`log_rows=10`), `eb6b5926a9ae0fe2cf57f7eae0c2b4627c24bfa582f0609ebbc2b323f3ffd93f` |
| `0xe671e96f` | `shieldedMapCreate(bytes32,bytes32,bytes32,bytes32,bytes,bytes)` | Write | `w=1` (`log_rows=8`), `a3be4bb671c6fd143157bad00ab4214bfd87be2ac33b8b6bebb6a0494b874b2f` |
| `0x38a2073f` | `shieldedMapUpdate(bytes32,bytes32,bytes32,bytes32,bytes32,bytes,bytes)` | Write | `w=2` (`log_rows=9`), `13c1c3848a952ac6c0c258c50f4acce71271aae6e56f708daf7139e73df2c88e` |
| `0x80ada41b` | `supportsInterface(bytes4)` | Read | Returns `true` for `0x80ada41b` and `0x8aca7b37` |

## Security Invariants
1. **Zero Wallet Address Exposure:** Reference contract `examples/forlica/FRC34.for` compiles to `28,473 B` `.solid` (`<= 64 KiB`) and MUST NOT import `caller-tag` from Wasm.
2. **Value Conservation:** `shieldedTransfer` MUST prove `valIn0 + valIn1 == valOut0 + valOut1` in exact 128-bit binary-decomposed arithmetic (`U128LinearEq`); inactive dummy inputs MUST be forced to `0` via `require_zero_if_inactive`.
3. **Replay & Duplicate Protection:** `shieldedMint` MUST consume a unique `mintNf` derived from `minterSk` + `mintNonce`; all 2-output operations MUST enforce `outCm0 != outCm1` and `nf0 != nf1`.
4. **Isolated Shielded KV Tree:** `kvEntries` MUST be stored in a completely separate `noteset` tree from `entries`. Creating a KV entry (`shieldedMapCreate`) binds `newStealth` to the creator's `ownerPk` and consumes deterministic `DOM_FRC34_KV_INIT` nullifier; updating (`shieldedMapUpdate`) unconditionally proves Merkle inclusion in `kvEntries`.
5. **Encrypted Note Integrity:** Every mutating call MUST bind `auxHash == crypto.poseidon2(encryptedNotes)` inside the STARK statement so relayers cannot strip or tamper with `ML-KEM-1024` (`forts3:` V16+; legacy `ML-KEM-768` pre-V16) encrypted note payloads.

> **Canonical `verifier_id` & `FTL2ST02` Note (`FRC-002`, `ZK-010`):** In `forc >= 0.8.7`, `Fip114Program.name` canonicalizes to `IFRC34::<fnName>` regardless of concrete contract name (so every conforming `IFRC34` token shares identical verifier IDs), and `FTL2ST02` automatically binds `(chain_id, this.address)` in the host verification context. The verifier IDs in the table above correspond to historical Protocol V9 (`FTL2ST01`); run `forc --circuits` (`forc >= 0.8.7`) for `v0.8.7` `FTL2ST02` verifier IDs.

## Historical Pre-`v0.8.7` Testnet Reference Deployment (Chain `4314`, Protocol V9)
> **Deployment Note (`DOCS-004`):** The address below reflects historical pre-`v0.8.7` Protocol V9 verification; post-`v0.8.7` Maranaia deployments will be published in [FIXTURES.json](./FIXTURES.json).
- **Historical Contract Address:** `fort1fu3yqgffr2puun0emvrups8jmdj4fan9ratqg4vz6js3fgc0q65skg89ds` (`sPRV` / Shielded Private Token, `28,473 B` `.solid`)
- **Deploy Tx:** `677f1807360594ff3a65bc88188a7bdf360d89c722c5074f194f2dec2f0e921a`
- **Init Tx:** `8c14343865841787620b626e2a2815a266b7fa3afa242c59c0db0ab225252a86`
- **Live ZK-Proven Transactions:**
  - `shieldedMint`: `a651d6c6e7af62a1cba09ff9786e1df74637175bdc0a5f81bb5e1e5297dfbae2`
  - `shieldedTransfer` (private sub-map + peer transfer): `25d3c1b4c521448e9ac3da7b3e3fe781b7768b4a91038cd6d43eccee2921c218`
  - `shieldedMapCreate`: `e76d7095faf1b6d0de20f65db31031c1677cb95f7772b8cb033d9b1e43d25f21`
  - `shieldedMapUpdate`: `93ffcd96a40cc5ea872b8cf8130b6565f12abf6753d2404db51dce4406277324`
