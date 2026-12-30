// SPDX-License-Identifier: MIT
pragma forlica ^0.1.0;

/// @title FRC-165 Standard Interface Detection
interface IFRC165 {
    function supportsInterface(bytes4 interfaceId) external view returns (bool);
}

/// @title FRC-34 Fully Shielded-Map Fungible Token Standard (FIP-114 Level 2)
/// @notice Zero wallet addresses or caller tags ever appear in calldata, storage, or events.
///         The compiled Wasm component does NOT even import `solid:chain-ctx/context::caller-tag`.
///         Every proof is domain-separated by `(this.address, chainId)` via `domainSeparator`
///         (preventing cross-chain and cross-contract replay), every mint is uniquely nullified,
///         and wallet-private KV maps live in an isolated depth-20 Merkle tree (`kvEntries`)
///         with single-creation uniqueness so no wallet can spoof, fork, or DoS another wallet.
interface IFRC34 {
    event ShieldedMint(bytes32 indexed mintNf, bytes32 outCm0, bytes32 outCm1, uint128 amount, bytes32 auxHash, bytes encryptedNotes);
    event ShieldedTransfer(bytes32 indexed nf0, bytes32 indexed nf1, bytes32 outCm0, bytes32 outCm1, bytes32 auxHash, bytes encryptedNotes);
    event ShieldedBurn(bytes32 indexed nf0, bytes32 indexed nf1, bytes32 changeCm, uint128 burnAmount, bytes32 auxHash, bytes encryptedNotes);
    event ShieldedMapCreated(bytes32 indexed initNf, bytes32 indexed newCm, bytes32 auxHash, bytes encryptedEntry);
    event ShieldedMapUpdated(bytes32 indexed prevNf, bytes32 indexed newCm, bytes32 auxHash, bytes encryptedEntry);

    function name() external view returns (string memory);
    function symbol() external view returns (string memory);
    function decimals() external view returns (uint8);
    function iconUrl() external view returns (string memory);
    function domainSeparator() external view returns (bytes32);
    function totalSupply() external view returns (uint128);
    function maxSupply() external view returns (uint128);
    function minterCommitment() external view returns (bytes32);
    function merkleRoot() external view returns (bytes32);
    function nextLeafIndex() external view returns (uint64);
    function isValidRoot(bytes32 root) external view returns (bool);
    function isNullified(bytes32 nullifier) external view returns (bool);
    function kvMerkleRoot() external view returns (bytes32);
    function kvNextLeafIndex() external view returns (uint64);
    function isValidKvRoot(bytes32 root) external view returns (bool);
    function isKvNullified(bytes32 nullifier) external view returns (bool);

    function shieldedMint(
        bytes32 domainSep,
        uint128 amount,
        bytes32 minterComm,
        bytes32 mintNf,
        bytes32 outCm0,
        bytes32 outCm1,
        bytes32 auxHash,
        bytes memory encryptedNotes,
        bytes memory zkProof
    ) external returns (bool);

    function shieldedTransfer(
        bytes32 domainSep,
        bytes32 anchorRoot,
        bytes32 nf0,
        bytes32 nf1,
        bytes32 outCm0,
        bytes32 outCm1,
        bytes32 auxHash,
        bytes memory encryptedNotes,
        bytes memory zkProof
    ) external returns (bool);

    function shieldedBurn(
        bytes32 domainSep,
        bytes32 anchorRoot,
        bytes32 nf0,
        bytes32 nf1,
        bytes32 changeCm,
        uint128 burnAmount,
        bytes32 auxHash,
        bytes memory encryptedNotes,
        bytes memory zkProof
    ) external returns (bool);

    function shieldedMapCreate(
        bytes32 domainSep,
        bytes32 initNf,
        bytes32 newCm,
        bytes32 auxHash,
        bytes memory encryptedEntry,
        bytes memory zkProof
    ) external returns (bool);

    function shieldedMapUpdate(
        bytes32 domainSep,
        bytes32 anchorRoot,
        bytes32 prevNf,
        bytes32 newCm,
        bytes32 auxHash,
        bytes memory encryptedEntry,
        bytes memory zkProof
    ) external returns (bool);
}

/// @title Reference FRC-34 Implementation in Forlica (.for)
/// @notice Compiles via:
///   `forc build examples/forlica/FRC34.for --storage slots --solid frc34.solid --abi frc34.abi.json --circuits frc34.zkcirc.json`
contract FRC34 is IFRC34, IFRC165 {
    string public name;
    string public symbol;
    uint8 public decimals;
    string public iconUrl;
    bytes32 public domainSeparator;
    bytes32 public genesisHash;
    uint128 public totalSupply;
    uint128 public maxSupply;
    bytes32 public minterCommitment;

    /// Depth-20 KoalaBear Poseidon2-16 shielded balance commitment tree + historical roots + nullifier set.
    noteset private entries;

    /// Isolated depth-20 KoalaBear Poseidon2-16 wallet-private keyed KV commitment tree (`DOM_FRC34_KV`).
    /// Strictly separated from `entries` so KV writes can never exhaust the token balance tree.
    noteset private kvEntries;
    mapping(bytes32 => bool) private seenCommitments;
    mapping(bytes32 => bool) private seenKvCommitments;

    constructor(
        string memory _name,
        string memory _symbol,
        uint8 _decimals,
        string memory _iconUrl,
        bytes32 _minterCommitment,
        uint128 _maxSupply,
        uint64 _chainId,
        bytes32 _genesisHash
    ) {
        require(_minterCommitment != bytes32(0), "FRC34: zero minter commitment");
        require(_maxSupply > 0, "FRC34: zero maxSupply");
        require(_chainId > 0, "FRC34: zero chainId");
        require(_genesisHash != bytes32(0), "FRC34: zero genesisHash");
        name = _name;
        symbol = _symbol;
        decimals = _decimals;
        iconUrl = _iconUrl;
        genesisHash = _genesisHash;
        bytes32 baseDom = crypto.poseidon2Compress(
            crypto.poseidon2(this.address),
            crypto.poseidon2(_chainId)
        );
        domainSeparator = crypto.poseidon2Compress(baseDom, crypto.poseidon2(_genesisHash));
        minterCommitment = _minterCommitment;
        maxSupply = _maxSupply;
        totalSupply = 0;
    }

    function merkleRoot() external view returns (bytes32) {
        return entries.root();
    }

    function nextLeafIndex() external view returns (uint64) {
        return entries.nextIndex();
    }

    function isValidRoot(bytes32 root) external view returns (bool) {
        return entries.isValidRoot(root);
    }

    function isNullified(bytes32 nullifier) external view returns (bool) {
        return entries.isNullified(nullifier);
    }

    function kvMerkleRoot() external view returns (bytes32) {
        return kvEntries.root();
    }

    function kvNextLeafIndex() external view returns (uint64) {
        return kvEntries.nextIndex();
    }

    function isValidKvRoot(bytes32 root) external view returns (bool) {
        return kvEntries.isValidRoot(root);
    }

    function isKvNullified(bytes32 nullifier) external view returns (bool) {
        return kvEntries.isNullified(nullifier);
    }

    /// @notice Mints `amount` into two distinct shielded map entries without revealing the minter's
    ///         or recipient's wallet address. Replay-protected via unique `mintNf` and `domainSep`.
    function shieldedMint(
        private bytes32 minterSk,
        private bytes32 mintNonce,
        private bytes32 outMap0,
        private bytes32 outSlot0,
        private bytes32 outStealth0,
        private bytes32 outBlind0,
        private uint128 valOut0,
        private bytes32 outMap1,
        private bytes32 outSlot1,
        private bytes32 outStealth1,
        private bytes32 outBlind1,
        private uint128 valOut1,
        bytes32 domainSep,
        uint128 amount,
        bytes32 minterComm,
        bytes32 mintNf,
        bytes32 outCm0,
        bytes32 outCm1,
        bytes32 auxHash,
        bytes memory encryptedNotes,
        bytes memory zkProof
    ) external shielded returns (bool) {
        circuit {
            require(poseidon2(DOM_SPEND_PK, minterSk) == minterComm);
            require(poseidon2(DOM_FRC34_MINT_NF, domainSep, minterSk, mintNonce) == mintNf);

            bytes32 mtag0 = poseidon2(DOM_FRC34_MAP, domainSep, outMap0, outSlot0);
            require(poseidon2(DOM_FRC34_ENTRY, mtag0, outStealth0, valOut0, outBlind0) == outCm0);

            bytes32 mtag1 = poseidon2(DOM_FRC34_MAP, domainSep, outMap1, outSlot1);
            require(poseidon2(DOM_FRC34_ENTRY, mtag1, outStealth1, valOut1, outBlind1) == outCm1);

            require(amount == valOut0 + valOut1);
            bind(auxHash);
        }

        require(domainSeparator != bytes32(0) && domainSep == domainSeparator, "FRC34: domain mismatch");
        require(amount > 0, "FRC34: zero mint");
        require(minterComm == minterCommitment, "FRC34: invalid minter");
        require(outCm0 != outCm1, "FRC34: duplicate output");
        require(!seenCommitments[outCm0] && !seenCommitments[outCm1], "FRC34: commitment already exists");
        require(auxHash == crypto.poseidon2(encryptedNotes), "FRC34: auxHash mismatch");
        uint128 nextSupply = totalSupply + amount;
        require(nextSupply <= maxSupply, "FRC34: maxSupply exceeded");

        entries.nullify(mintNf);
        totalSupply = nextSupply;
        seenCommitments[outCm0] = true;
        seenCommitments[outCm1] = true;
        entries.insert(outCm0);
        entries.insert(outCm1);
        emit ShieldedMint(mintNf, outCm0, outCm1, amount, auxHash, encryptedNotes);
        return true;
    }

    /// @notice Fully private 2-in / 2-out shielded transfer & shielded sub-map move.
    ///         Allows the owning wallet (`spendSk`) to access, merge, split, move across private
    ///         `(mapId, slotKey)` buckets, or send funds to another wallet while completely hiding
    ///         all wallet addresses, map keys, and amounts from the contract and validators.
    ///         Cryptographically prevents any other wallet from spending owned funds.
    function shieldedTransfer(
        private bytes32 spendSk,
        private bool active1,
        private bytes32 tweak0,
        private bytes32 map0,
        private bytes32 slot0,
        private bytes32 blind0,
        private uint128 valIn0,
        private merkle20 path0,
        private bytes32 tweak1,
        private bytes32 map1,
        private bytes32 slot1,
        private bytes32 blind1,
        private uint128 valIn1,
        private merkle20 path1,
        private bytes32 outMap0,
        private bytes32 outSlot0,
        private bytes32 outStealth0,
        private bytes32 outBlind0,
        private uint128 valOut0,
        private bytes32 outMap1,
        private bytes32 outSlot1,
        private bytes32 outStealth1,
        private bytes32 outBlind1,
        private uint128 valOut1,
        bytes32 domainSep,
        bytes32 anchorRoot,
        bytes32 nf0,
        bytes32 nf1,
        bytes32 outCm0,
        bytes32 outCm1,
        bytes32 auxHash,
        bytes memory encryptedNotes,
        bytes memory zkProof
    ) external shielded returns (bool) {
        circuit {
            require_zero_if_inactive(active1, valIn1);
            bytes32 ownerPk = poseidon2(DOM_SPEND_PK, spendSk);

            // Input 0 (always active): prove ownership via spendSk + Merkle inclusion + nullifier
            bytes32 stealth0 = poseidon2(DOM_FRC34_OWNER, ownerPk, tweak0);
            bytes32 mtag0 = poseidon2(DOM_FRC34_MAP, domainSep, map0, slot0);
            bytes32 cm0 = poseidon2(DOM_FRC34_ENTRY, mtag0, stealth0, valIn0, blind0);
            bytes32 compNf0 = poseidon2(DOM_FRC34_NF, domainSep, spendSk, cm0);
            require(compNf0 == nf0);
            require(merkleRoot(cm0, path0) == anchorRoot);

            // Input 1 (optional, gated by active1): prove ownership + nullifier + conditional Merkle inclusion
            bytes32 stealth1 = poseidon2(DOM_FRC34_OWNER, ownerPk, tweak1);
            bytes32 mtag1 = poseidon2(DOM_FRC34_MAP, domainSep, map1, slot1);
            bytes32 cm1 = poseidon2(DOM_FRC34_ENTRY, mtag1, stealth1, valIn1, blind1);
            bytes32 compNf1 = poseidon2(DOM_FRC34_NF, domainSep, spendSk, cm1);
            require(compNf1 == nf1);
            require_if(active1, merkleRoot(cm1, path1) == anchorRoot);

            // Output 0 & Output 1 shielded map entries
            bytes32 outMtag0 = poseidon2(DOM_FRC34_MAP, domainSep, outMap0, outSlot0);
            require(poseidon2(DOM_FRC34_ENTRY, outMtag0, outStealth0, valOut0, outBlind0) == outCm0);

            bytes32 outMtag1 = poseidon2(DOM_FRC34_MAP, domainSep, outMap1, outSlot1);
            require(poseidon2(DOM_FRC34_ENTRY, outMtag1, outStealth1, valOut1, outBlind1) == outCm1);

            require(compNf0 != compNf1);
            require(valIn0 + valIn1 == valOut0 + valOut1);
            bind(auxHash);
        }

        require(domainSeparator != bytes32(0) && domainSep == domainSeparator, "FRC34: domain mismatch");
        require(entries.isValidRoot(anchorRoot), "FRC34: unknown anchor root");
        require(nf0 != nf1, "FRC34: duplicate nullifier");
        require(outCm0 != outCm1, "FRC34: duplicate output");
        require(!seenCommitments[outCm0] && !seenCommitments[outCm1], "FRC34: commitment already exists");
        require(auxHash == crypto.poseidon2(encryptedNotes), "FRC34: auxHash mismatch");

        entries.nullify(nf0);
        entries.nullify(nf1);
        seenCommitments[outCm0] = true;
        seenCommitments[outCm1] = true;
        entries.insert(outCm0);
        entries.insert(outCm1);
        emit ShieldedTransfer(nf0, nf1, outCm0, outCm1, auxHash, encryptedNotes);
        return true;
    }

    /// @notice Burns `burnAmount` from owned shielded entries and returns shielded change without
    ///         exposing the burner's wallet address.
    function shieldedBurn(
        private bytes32 spendSk,
        private bool active1,
        private bytes32 tweak0,
        private bytes32 map0,
        private bytes32 slot0,
        private bytes32 blind0,
        private uint128 valIn0,
        private merkle20 path0,
        private bytes32 tweak1,
        private bytes32 map1,
        private bytes32 slot1,
        private bytes32 blind1,
        private uint128 valIn1,
        private merkle20 path1,
        private bytes32 changeMap,
        private bytes32 changeSlot,
        private bytes32 changeStealth,
        private bytes32 changeBlind,
        private uint128 valChange,
        bytes32 domainSep,
        bytes32 anchorRoot,
        bytes32 nf0,
        bytes32 nf1,
        bytes32 changeCm,
        uint128 burnAmount,
        bytes32 auxHash,
        bytes memory encryptedNotes,
        bytes memory zkProof
    ) external shielded returns (bool) {
        circuit {
            require_zero_if_inactive(active1, valIn1);
            bytes32 ownerPk = poseidon2(DOM_SPEND_PK, spendSk);

            bytes32 stealth0 = poseidon2(DOM_FRC34_OWNER, ownerPk, tweak0);
            bytes32 mtag0 = poseidon2(DOM_FRC34_MAP, domainSep, map0, slot0);
            bytes32 cm0 = poseidon2(DOM_FRC34_ENTRY, mtag0, stealth0, valIn0, blind0);
            bytes32 compNf0 = poseidon2(DOM_FRC34_NF, domainSep, spendSk, cm0);
            require(compNf0 == nf0);
            require(merkleRoot(cm0, path0) == anchorRoot);

            bytes32 stealth1 = poseidon2(DOM_FRC34_OWNER, ownerPk, tweak1);
            bytes32 mtag1 = poseidon2(DOM_FRC34_MAP, domainSep, map1, slot1);
            bytes32 cm1 = poseidon2(DOM_FRC34_ENTRY, mtag1, stealth1, valIn1, blind1);
            bytes32 compNf1 = poseidon2(DOM_FRC34_NF, domainSep, spendSk, cm1);
            require(compNf1 == nf1);
            require_if(active1, merkleRoot(cm1, path1) == anchorRoot);

            bytes32 chMtag = poseidon2(DOM_FRC34_MAP, domainSep, changeMap, changeSlot);
            require(poseidon2(DOM_FRC34_ENTRY, chMtag, changeStealth, valChange, changeBlind) == changeCm);

            require(compNf0 != compNf1);
            require(valIn0 + valIn1 == valChange + burnAmount);
            bind(auxHash);
        }

        require(domainSeparator != bytes32(0) && domainSep == domainSeparator, "FRC34: domain mismatch");
        require(burnAmount > 0, "FRC34: zero burn");
        require(totalSupply >= burnAmount, "FRC34: insufficient supply");
        require(entries.isValidRoot(anchorRoot), "FRC34: unknown anchor root");
        require(nf0 != nf1, "FRC34: duplicate nullifier");
        require(!seenCommitments[changeCm], "FRC34: commitment already exists");
        require(auxHash == crypto.poseidon2(encryptedNotes), "FRC34: auxHash mismatch");

        entries.nullify(nf0);
        entries.nullify(nf1);
        seenCommitments[changeCm] = true;
        entries.insert(changeCm);
        totalSupply -= burnAmount;
        emit ShieldedBurn(nf0, nf1, changeCm, burnAmount, auxHash, encryptedNotes);
        return true;
    }

    /// @notice Initializes a brand-new wallet-private keyed shielded map slot ONCE per `(spendSk, mapId, slotKey)`
    ///         inside the isolated `kvEntries` tree. Enforces `newStealth = poseidon2(DOM_FRC34_OWNER, ownerPk, newTweak)`
    ///         and nullifies deterministic `initNf = poseidon2(DOM_FRC34_KV_INIT, domainSep, spendSk, mtag)` so no
    ///         other wallet can spoof entries under a victim's `ownerPk` and no slot can be forked into two live entries.
    function shieldedMapCreate(
        private bytes32 spendSk,
        private bytes32 mapId,
        private bytes32 slotKey,
        private bytes32 newTweak,
        private bytes32 newValHash,
        private bytes32 newBlind,
        bytes32 domainSep,
        bytes32 initNf,
        bytes32 newCm,
        bytes32 auxHash,
        bytes memory encryptedEntry,
        bytes memory zkProof
    ) external shielded returns (bool) {
        circuit {
            bytes32 ownerPk = poseidon2(DOM_SPEND_PK, spendSk);
            bytes32 mtag = poseidon2(DOM_FRC34_MAP, domainSep, mapId, slotKey);
            bytes32 newStealth = poseidon2(DOM_FRC34_OWNER, ownerPk, newTweak);
            require(poseidon2(DOM_FRC34_KV_INIT, domainSep, spendSk, mtag) == initNf);
            require(poseidon2(DOM_FRC34_KV, mtag, newStealth, newValHash, newBlind) == newCm);
            bind(auxHash);
        }

        require(domainSeparator != bytes32(0) && domainSep == domainSeparator, "FRC34: domain mismatch");
        require(auxHash == crypto.poseidon2(encryptedEntry), "FRC34: auxHash mismatch");
        require(!seenKvCommitments[newCm], "FRC34: kv commitment already exists");
        seenKvCommitments[newCm] = true;
        kvEntries.nullify(initNf);
        kvEntries.insert(newCm);
        emit ShieldedMapCreated(initNf, newCm, auxHash, encryptedEntry);
        return true;
    }

    /// @notice Mutates an EXISTING wallet-private shielded map slot in `kvEntries` by unconditionally proving
    ///         ownership (`spendSk`), Merkle inclusion in `kvEntries`, and nullifying `prevNf` before inserting `newCm`.
    function shieldedMapUpdate(
        private bytes32 spendSk,
        private bytes32 mapId,
        private bytes32 slotKey,
        private bytes32 prevTweak,
        private bytes32 prevValHash,
        private bytes32 prevBlind,
        private merkle20 prevPath,
        private bytes32 newTweak,
        private bytes32 newValHash,
        private bytes32 newBlind,
        bytes32 domainSep,
        bytes32 anchorRoot,
        bytes32 prevNf,
        bytes32 newCm,
        bytes32 auxHash,
        bytes memory encryptedEntry,
        bytes memory zkProof
    ) external shielded returns (bool) {
        circuit {
            bytes32 ownerPk = poseidon2(DOM_SPEND_PK, spendSk);
            bytes32 mtag = poseidon2(DOM_FRC34_MAP, domainSep, mapId, slotKey);
            bytes32 prevStealth = poseidon2(DOM_FRC34_OWNER, ownerPk, prevTweak);
            bytes32 prevCm = poseidon2(DOM_FRC34_KV, mtag, prevStealth, prevValHash, prevBlind);
            require(poseidon2(DOM_FRC34_NF, domainSep, spendSk, prevCm) == prevNf);
            require(merkleRoot(prevCm, prevPath) == anchorRoot);

            bytes32 newStealth = poseidon2(DOM_FRC34_OWNER, ownerPk, newTweak);
            require(poseidon2(DOM_FRC34_KV, mtag, newStealth, newValHash, newBlind) == newCm);
            bind(auxHash);
        }

        require(domainSeparator != bytes32(0) && domainSep == domainSeparator, "FRC34: domain mismatch");
        require(kvEntries.isValidRoot(anchorRoot), "FRC34: unknown kv anchor root");
        require(auxHash == crypto.poseidon2(encryptedEntry), "FRC34: auxHash mismatch");
        require(!seenKvCommitments[newCm], "FRC34: kv commitment already exists");
        seenKvCommitments[newCm] = true;
        kvEntries.nullify(prevNf);
        kvEntries.insert(newCm);
        emit ShieldedMapUpdated(prevNf, newCm, auxHash, encryptedEntry);
        return true;
    }
}
