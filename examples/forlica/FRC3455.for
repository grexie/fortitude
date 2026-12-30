// SPDX-License-Identifier: MIT
pragma forlica ^0.1.0;

/// @title FRC-165 Standard Interface Detection
interface IFRC165 {
    function supportsInterface(bytes4 interfaceId) external view returns (bool);
}

/// @title FRC-3455 Private Multi-Token Batch Integer Standard (FIP-114 Level 2)
/// @notice Fully shielded multi-class fungible & non-fungible token standard mirroring FRC-1155
///         with atomic integer-only multi-class batch transfers, unique mint nullifiers,
///         cryptographically bound immutable class URIs, cross-chain domain separation, and
///         zero wallet address leakage.
interface IFRC3455 {
    event ShieldedClassMint(bytes32 indexed mintNf, bytes32 indexed tokenClassHash, bytes32 outCm0, bytes32 outCm1, uint128 amount, bytes32 auxHash, bytes encryptedNotes);
    event ShieldedSingleTransfer(bytes32 indexed nf0, bytes32 indexed nf1, bytes32 outCm0, bytes32 outCm1, bytes32 auxHash, bytes encryptedNotes);
    event ShieldedBatchTransfer(bytes32 indexed nfA, bytes32 indexed nfB, bytes32 outCmA0, bytes32 outCmA1, bytes32 outCmB0, bytes32 outCmB1, bytes32 auxHash, bytes encryptedNotes);
    event ShieldedClassBurn(bytes32 indexed tokenClassHash, bytes32 nf0, bytes32 nf1, bytes32 changeCm, uint128 burnAmount, bytes32 auxHash, bytes encryptedNotes);

    function name() external view returns (string memory);
    function symbol() external view returns (string memory);
    function iconUrl() external view returns (string memory);
    function domainSeparator() external view returns (bytes32);
    function minterCommitment() external view returns (bytes32);
    function totalSupplyOf(bytes32 tokenClassHash) external view returns (uint128);
    function uri(bytes32 tokenClassHash) external view returns (string memory);
    function merkleRoot() external view returns (bytes32);
    function nextLeafIndex() external view returns (uint64);
    function isValidRoot(bytes32 root) external view returns (bool);
    function isNullified(bytes32 nullifier) external view returns (bool);

    function shieldedMintClass(
        bytes32 domainSep,
        bytes32 minterComm,
        bytes32 mintNf,
        bytes32 tokenClassHash,
        uint128 amount,
        string memory classUri,
        bytes32 outCm0,
        bytes32 outCm1,
        bytes32 auxHash,
        bytes memory encryptedNotes,
        bytes memory zkProof
    ) external returns (bool);

    function shieldedTransferSingle(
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

    function shieldedTransferBatch2(
        bytes32 domainSep,
        bytes32 anchorRoot,
        bytes32 nfA,
        bytes32 nfB,
        bytes32 outCmA0,
        bytes32 outCmA1,
        bytes32 outCmB0,
        bytes32 outCmB1,
        bytes32 auxHash,
        bytes memory encryptedNotes,
        bytes memory zkProof
    ) external returns (bool);

    function shieldedBurnClass(
        bytes32 domainSep,
        bytes32 anchorRoot,
        bytes32 tokenClassHash,
        bytes32 nf0,
        bytes32 nf1,
        bytes32 changeCm,
        uint128 burnAmount,
        bytes32 auxHash,
        bytes memory encryptedNotes,
        bytes memory zkProof
    ) external returns (bool);
}

/// @title Reference FRC-3455 Private Multi-Token Batch Contract in Forlica (.for)
contract FRC3455 is IFRC3455, IFRC165 {
    string public name;
    string public symbol;
    string public iconUrl;
    bytes32 public domainSeparator;
    bytes32 public genesisHash;
    bytes32 public minterCommitment;

    noteset private balances;
    mapping(bytes32 => uint128) public totalSupplyOf;
    mapping(bytes32 => string) private classUris;
    mapping(bytes32 => bool) private classUriSet;
    mapping(bytes32 => bool) private seenCommitments;

    constructor(
        string memory _name,
        string memory _symbol,
        string memory _iconUrl,
        bytes32 _minterCommitment,
        uint64 _chainId,
        bytes32 _genesisHash
    ) {
        require(_minterCommitment != bytes32(0), "FRC3455: zero minter commitment");
        require(_chainId > 0, "FRC3455: zero chainId");
        require(_genesisHash != bytes32(0), "FRC3455: zero genesisHash");
        name = _name;
        symbol = _symbol;
        iconUrl = _iconUrl;
        genesisHash = _genesisHash;
        bytes32 baseDom = crypto.poseidon2Compress(
            crypto.poseidon2(this.address),
            crypto.poseidon2(_chainId)
        );
        domainSeparator = crypto.poseidon2Compress(baseDom, crypto.poseidon2(_genesisHash));
        minterCommitment = _minterCommitment;
    }

    function uri(bytes32 tokenClassHash) external view returns (string memory) {
        return classUris[tokenClassHash];
    }

    function merkleRoot() external view returns (bytes32) {
        return balances.root();
    }

    function nextLeafIndex() external view returns (uint64) {
        return balances.nextIndex();
    }

    function isValidRoot(bytes32 root) external view returns (bool) {
        return balances.isValidRoot(root);
    }

    function isNullified(bytes32 nullifier) external view returns (bool) {
        return balances.isNullified(nullifier);
    }

    /// @notice Mints `amount` integer units of `tokenClassHash` into two distinct shielded balance
    ///         commitments. Replay-protected via `mintNf` and binds `classUri` + `encryptedNotes` in `auxHash`.
    function shieldedMintClass(
        private bytes32 minterSk,
        private bytes32 mintNonce,
        private bytes32 outStealth0,
        private bytes32 outBlind0,
        private uint128 valOut0,
        private bytes32 outStealth1,
        private bytes32 outBlind1,
        private uint128 valOut1,
        bytes32 domainSep,
        bytes32 minterComm,
        bytes32 mintNf,
        bytes32 tokenClassHash,
        uint128 amount,
        string memory classUri,
        bytes32 outCm0,
        bytes32 outCm1,
        bytes32 auxHash,
        bytes memory encryptedNotes,
        bytes memory zkProof
    ) external shielded returns (bool) {
        circuit {
            require(poseidon2(DOM_SPEND_PK, minterSk) == minterComm);
            require(poseidon2(DOM_FRC3455_MINT_NF, domainSep, minterSk, mintNonce) == mintNf);
            require(
                poseidon2(DOM_FRC3455_ENTRY, domainSep, tokenClassHash, outStealth0, valOut0, outBlind0) == outCm0
            );
            require(
                poseidon2(DOM_FRC3455_ENTRY, domainSep, tokenClassHash, outStealth1, valOut1, outBlind1) == outCm1
            );
            require(amount == valOut0 + valOut1);
            bind(auxHash);
        }

        require(domainSeparator != bytes32(0) && domainSep == domainSeparator, "FRC3455: domain mismatch");
        require(tokenClassHash != bytes32(0), "FRC3455: zero tokenClass");
        require(amount > 0, "FRC3455: zero mint");
        require(minterComm == minterCommitment, "FRC3455: invalid minter");
        require(outCm0 != outCm1, "FRC3455: duplicate output");
        require(!seenCommitments[outCm0] && !seenCommitments[outCm1], "FRC3455: commitment already exists");
        require(
            auxHash == crypto.poseidon2Compress(crypto.poseidon2(classUri), crypto.poseidon2(encryptedNotes)),
            "FRC3455: auxHash mismatch"
        );

        balances.nullify(mintNf);
        totalSupplyOf[tokenClassHash] += amount;
        if (!classUriSet[tokenClassHash]) {
            classUris[tokenClassHash] = classUri;
            classUriSet[tokenClassHash] = true;
        }
        seenCommitments[outCm0] = true;
        seenCommitments[outCm1] = true;
        balances.insert(outCm0);
        balances.insert(outCm1);
        emit ShieldedClassMint(mintNf, tokenClassHash, outCm0, outCm1, amount, auxHash, encryptedNotes);
        return true;
    }

    /// @notice Private 2-in / 2-out transfer within a single HIDDEN token class `tokenClass`.
    ///         Enforces exact integer conservation within `tokenClass` (impossible to transmute
    ///         between token classes!) while hiding token class, amounts, and wallet addresses.
    function shieldedTransferSingle(
        private bytes32 spendSk,
        private bytes32 tokenClass,
        private bool active1,
        private bytes32 tweak0,
        private bytes32 blind0,
        private uint128 valIn0,
        private merkle20 path0,
        private bytes32 tweak1,
        private bytes32 blind1,
        private uint128 valIn1,
        private merkle20 path1,
        private bytes32 outStealth0,
        private bytes32 outBlind0,
        private uint128 valOut0,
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

            bytes32 stealth0 = poseidon2(DOM_FRC34_OWNER, ownerPk, tweak0);
            bytes32 cm0 = poseidon2(DOM_FRC3455_ENTRY, domainSep, tokenClass, stealth0, valIn0, blind0);
            bytes32 compNf0 = poseidon2(DOM_FRC3455_NF, domainSep, spendSk, cm0);
            require(compNf0 == nf0);
            require(merkleRoot(cm0, path0) == anchorRoot);

            bytes32 stealth1 = poseidon2(DOM_FRC34_OWNER, ownerPk, tweak1);
            bytes32 cm1 = poseidon2(DOM_FRC3455_ENTRY, domainSep, tokenClass, stealth1, valIn1, blind1);
            bytes32 compNf1 = poseidon2(DOM_FRC3455_NF, domainSep, spendSk, cm1);
            require(compNf1 == nf1);
            require_if(active1, merkleRoot(cm1, path1) == anchorRoot);

            require(
                poseidon2(DOM_FRC3455_ENTRY, domainSep, tokenClass, outStealth0, valOut0, outBlind0) == outCm0
            );
            require(
                poseidon2(DOM_FRC3455_ENTRY, domainSep, tokenClass, outStealth1, valOut1, outBlind1) == outCm1
            );
            require(compNf0 != compNf1);
            require(valIn0 + valIn1 == valOut0 + valOut1);
            bind(auxHash);
        }

        require(domainSeparator != bytes32(0) && domainSep == domainSeparator, "FRC3455: domain mismatch");
        require(balances.isValidRoot(anchorRoot), "FRC3455: unknown anchor root");
        require(nf0 != nf1, "FRC3455: duplicate nullifier");
        require(outCm0 != outCm1, "FRC3455: duplicate output");
        require(!seenCommitments[outCm0] && !seenCommitments[outCm1], "FRC3455: commitment already exists");
        require(auxHash == crypto.poseidon2(encryptedNotes), "FRC3455: auxHash mismatch");

        balances.nullify(nf0);
        balances.nullify(nf1);
        seenCommitments[outCm0] = true;
        seenCommitments[outCm1] = true;
        balances.insert(outCm0);
        balances.insert(outCm1);
        emit ShieldedSingleTransfer(nf0, nf1, outCm0, outCm1, auxHash, encryptedNotes);
        return true;
    }

    /// @notice Atomic 2-class multi-token batch transfer verified in ONE single FIP-114 L2 STARK!
    ///         Independently enforces exact 128-bit integer conservation on hidden `classA`
    ///         (`valInA == valOutA0 + valOutA1`) AND hidden `classB` (`valInB == valOutB0 + valOutB1`).
    function shieldedTransferBatch2(
        private bytes32 spendSk,
        private bytes32 classA,
        private bytes32 classB,
        private bytes32 tweakA,
        private bytes32 blindA,
        private uint128 valInA,
        private merkle20 pathA,
        private bytes32 outStealthA0,
        private bytes32 outBlindA0,
        private uint128 valOutA0,
        private bytes32 outStealthA1,
        private bytes32 outBlindA1,
        private uint128 valOutA1,
        private bytes32 tweakB,
        private bytes32 blindB,
        private uint128 valInB,
        private merkle20 pathB,
        private bytes32 outStealthB0,
        private bytes32 outBlindB0,
        private uint128 valOutB0,
        private bytes32 outStealthB1,
        private bytes32 outBlindB1,
        private uint128 valOutB1,
        bytes32 domainSep,
        bytes32 anchorRoot,
        bytes32 nfA,
        bytes32 nfB,
        bytes32 outCmA0,
        bytes32 outCmA1,
        bytes32 outCmB0,
        bytes32 outCmB1,
        bytes32 auxHash,
        bytes memory encryptedNotes,
        bytes memory zkProof
    ) external shielded returns (bool) {
        circuit {
            bytes32 ownerPk = poseidon2(DOM_SPEND_PK, spendSk);

            // Class A spend + 2 outputs
            bytes32 stealthA = poseidon2(DOM_FRC34_OWNER, ownerPk, tweakA);
            bytes32 cmA = poseidon2(DOM_FRC3455_ENTRY, domainSep, classA, stealthA, valInA, blindA);
            bytes32 compNfA = poseidon2(DOM_FRC3455_NF, domainSep, spendSk, cmA);
            require(compNfA == nfA);
            require(merkleRoot(cmA, pathA) == anchorRoot);
            require(
                poseidon2(DOM_FRC3455_ENTRY, domainSep, classA, outStealthA0, valOutA0, outBlindA0) == outCmA0
            );
            require(
                poseidon2(DOM_FRC3455_ENTRY, domainSep, classA, outStealthA1, valOutA1, outBlindA1) == outCmA1
            );

            // Class B spend + 2 outputs
            bytes32 stealthB = poseidon2(DOM_FRC34_OWNER, ownerPk, tweakB);
            bytes32 cmB = poseidon2(DOM_FRC3455_ENTRY, domainSep, classB, stealthB, valInB, blindB);
            bytes32 compNfB = poseidon2(DOM_FRC3455_NF, domainSep, spendSk, cmB);
            require(compNfB == nfB);
            require(merkleRoot(cmB, pathB) == anchorRoot);
            require(
                poseidon2(DOM_FRC3455_ENTRY, domainSep, classB, outStealthB0, valOutB0, outBlindB0) == outCmB0
            );
            require(
                poseidon2(DOM_FRC3455_ENTRY, domainSep, classB, outStealthB1, valOutB1, outBlindB1) == outCmB1
            );

            require(compNfA != compNfB);
            require(valInA == valOutA0 + valOutA1);
            require(valInB == valOutB0 + valOutB1);
            bind(auxHash);
        }

        require(domainSeparator != bytes32(0) && domainSep == domainSeparator, "FRC3455: domain mismatch");
        require(balances.isValidRoot(anchorRoot), "FRC3455: unknown anchor root");
        require(nfA != nfB, "FRC3455: duplicate nullifier");
        require(
            outCmA0 != outCmA1 && outCmA0 != outCmB0 && outCmA0 != outCmB1
                && outCmA1 != outCmB0 && outCmA1 != outCmB1 && outCmB0 != outCmB1,
            "FRC3455: duplicate output"
        );
        require(
            !seenCommitments[outCmA0] && !seenCommitments[outCmA1]
                && !seenCommitments[outCmB0] && !seenCommitments[outCmB1],
            "FRC3455: commitment already exists"
        );
        require(auxHash == crypto.poseidon2(encryptedNotes), "FRC3455: auxHash mismatch");

        balances.nullify(nfA);
        balances.nullify(nfB);
        seenCommitments[outCmA0] = true;
        seenCommitments[outCmA1] = true;
        seenCommitments[outCmB0] = true;
        seenCommitments[outCmB1] = true;
        balances.insert(outCmA0);
        balances.insert(outCmA1);
        balances.insert(outCmB0);
        balances.insert(outCmB1);
        emit ShieldedBatchTransfer(nfA, nfB, outCmA0, outCmA1, outCmB0, outCmB1, auxHash, encryptedNotes);
        return true;
    }

    /// @notice Burns `burnAmount` integer units of `tokenClassHash` privately, returning change.
    function shieldedBurnClass(
        private bytes32 spendSk,
        private bool active1,
        private bytes32 tweak0,
        private bytes32 blind0,
        private uint128 valIn0,
        private merkle20 path0,
        private bytes32 tweak1,
        private bytes32 blind1,
        private uint128 valIn1,
        private merkle20 path1,
        private bytes32 changeStealth,
        private bytes32 changeBlind,
        private uint128 valChange,
        bytes32 domainSep,
        bytes32 anchorRoot,
        bytes32 tokenClassHash,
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
            bytes32 cm0 = poseidon2(DOM_FRC3455_ENTRY, domainSep, tokenClassHash, stealth0, valIn0, blind0);
            bytes32 compNf0 = poseidon2(DOM_FRC3455_NF, domainSep, spendSk, cm0);
            require(compNf0 == nf0);
            require(merkleRoot(cm0, path0) == anchorRoot);

            bytes32 stealth1 = poseidon2(DOM_FRC34_OWNER, ownerPk, tweak1);
            bytes32 cm1 = poseidon2(DOM_FRC3455_ENTRY, domainSep, tokenClassHash, stealth1, valIn1, blind1);
            bytes32 compNf1 = poseidon2(DOM_FRC3455_NF, domainSep, spendSk, cm1);
            require(compNf1 == nf1);
            require_if(active1, merkleRoot(cm1, path1) == anchorRoot);

            require(
                poseidon2(DOM_FRC3455_ENTRY, domainSep, tokenClassHash, changeStealth, valChange, changeBlind) == changeCm
            );
            require(compNf0 != compNf1);
            require(valIn0 + valIn1 == valChange + burnAmount);
            bind(auxHash);
        }

        require(domainSeparator != bytes32(0) && domainSep == domainSeparator, "FRC3455: domain mismatch");
        require(burnAmount > 0, "FRC3455: zero burn");
        require(totalSupplyOf[tokenClassHash] >= burnAmount, "FRC3455: insufficient class supply");
        require(balances.isValidRoot(anchorRoot), "FRC3455: unknown anchor root");
        require(nf0 != nf1, "FRC3455: duplicate nullifier");
        require(!seenCommitments[changeCm], "FRC3455: commitment already exists");
        require(auxHash == crypto.poseidon2(encryptedNotes), "FRC3455: auxHash mismatch");

        balances.nullify(nf0);
        balances.nullify(nf1);
        seenCommitments[changeCm] = true;
        balances.insert(changeCm);
        totalSupplyOf[tokenClassHash] -= burnAmount;
        emit ShieldedClassBurn(tokenClassHash, nf0, nf1, changeCm, burnAmount, auxHash, encryptedNotes);
        return true;
    }
}
