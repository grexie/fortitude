// SPDX-License-Identifier: MIT
pragma forlica ^0.8.0;

/// @title FRC-135: Fortitude Short Receiving Alias Registry (`forta1`)
/// @notice Maps deterministic 32-byte checksummed aliases (`forta1...` Bech32m) to full
///         shielded `forts3` receiving addresses (`FIP-118` ML-KEM-1024) with zero L1 consensus changes.
///
/// Ownership model & security hardening (`Adv FRC-006` / `Adv DAO-015` / `FORLICA-001`):
/// - Funded / FIP-103 Mode B self-registration (`register`, `msg.sender != bytes32(0)`):
///   authenticated natively via Fortitude's STARK-proven, contract-scoped anonymous `caller_tag`
///   (`ownerKind = 1`), with ownership transfer supported via `transferOwnership`.
/// - Delegated / cross-network / first-send registration (`registerFor`, `msg.sender != bytes32(0)`):
///   a funded caller pays L1 gas directly on behalf of a recipient. Ownership is bound strictly to
///   `ownerPkHash = SHA3-256("fort:frc135:pk:v1:" || ownerPk)` after verifying an ML-DSA-65
///   proof-of-possession signature bound to `(chainId, genesisHash, this.address, pkHash, authNonce, deadline, sha3(fullForts3))`.
/// - Zero-balance FIP-103 Mode A sponsored onboarding (`registerSponsored`, `msg.sender == bytes32(0)`):
///   enforces multi-layer anti-Sybil rate limits (`FRC-003`): per-block global cap (`maxSponsoredPerBlock`),
///   sub-epoch burst cap (`SPONSOR_SUB_EPOCHS`), per-epoch global cap (`maxSponsoredPerEpoch`),
///   per-`pkHash` per-epoch cap (max 1), and per-`forts3Hash` per-epoch cap (max 1).
/// - All ML-DSA-65 signatures strictly require positive deadlines (`deadline > 0 && block.number <= deadline`),
///   bind `genesisHash`, and use per-alias nonces (`aliasAuthNonce[shortAddress]`) on post-registration
///   operations (`rotateSigned`, `revokeSigned`, `claimCallerTagOwnership`, `rotateOwnerPk`) so distinct
///   aliases never contend on a shared nonce.
/// - PRIVACY GUIDANCE (`DAO-015`): Wallets SHOULD generate a dedicated per-alias ML-DSA-65 keypair
///   rather than reusing a primary wallet key, avoiding linkage across aliases and external protocols.
contract FRC135AliasRegistry {
    uint8 public constant STATUS_NONE = 0;
    uint8 public constant STATUS_ACTIVE = 1;
    uint8 public constant STATUS_REVOKED = 2;

    uint8 public constant OWNER_CALLER_TAG = 1;
    uint8 public constant OWNER_MLDSA65_PKHASH = 2;

    uint256 public constant FORTS3_PUBLIC_LEN = 1601; // 1B kem_alg (0x02) + 32B KoalaBear spend_pk + 1568B ML-KEM-1024 viewing_ek
    uint8 public constant KEM_ALG_MLKEM1024 = 2;
    uint64 public constant KOALABEAR_PRIME = 2130706433; // 2^31 - 2^24 + 1 (0x7f000001)
    uint256 public constant MLDSA65_PK_LEN = 1952;
    uint256 public constant MLDSA65_SIG_LEN = 3309;
    uint64 public constant MAX_SPONSORED_PER_BLOCK = 2;
    uint64 public constant SPONSOR_SUB_EPOCHS = 10;

    uint64 public chainId;
    bytes32 public genesisHash;
    uint64 public sponsorEpochBlocks;
    uint64 public maxSponsoredPerEpoch;
    mapping(uint64 => uint64) public sponsoredCountInEpoch;
    mapping(bytes32 => mapping(uint64 => uint64)) public sponsoredCountByPkInEpoch;
    mapping(uint64 => uint64) public sponsoredCountInBlock;
    mapping(uint64 => uint64) public sponsoredCountInSubEpoch;
    mapping(bytes32 => mapping(uint64 => uint64)) public sponsoredCountByForts3InEpoch;

    mapping(bytes32 => bytes) private _receivingAddress;
    mapping(bytes32 => bytes32) private _owner;
    mapping(bytes32 => uint8) private _ownerKind;
    mapping(bytes32 => uint64) private _registrationNonce;
    mapping(bytes32 => uint64) private _createdAt;
    mapping(bytes32 => uint8) private _status;

    mapping(bytes32 => uint64) private _callerNonce;
    mapping(bytes32 => uint64) private _pkAuthNonce;
    mapping(bytes32 => uint64) private _aliasAuthNonce;
    mapping(bytes32 => bytes32) private _pendingOwner;

    event AliasRegistered(
        bytes32 indexed shortAddress,
        bytes32 indexed owner,
        uint8 ownerKind,
        uint64 registrationNonce,
        uint64 createdAt
    );
    event AliasRotated(bytes32 indexed shortAddress, bytes32 indexed owner);
    event AliasRevoked(bytes32 indexed shortAddress, bytes32 indexed owner);
    event AliasOwnershipClaimed(bytes32 indexed shortAddress, bytes32 indexed newCallerTag);
    event AliasOwnershipProposed(bytes32 indexed shortAddress, bytes32 indexed currentOwner, bytes32 indexed pendingOwner);
    event AliasOwnershipTransferred(bytes32 indexed shortAddress, bytes32 indexed previousOwner, bytes32 indexed newOwner);
    event AliasOwnerPkRotated(bytes32 indexed shortAddress, bytes32 indexed previousPkHash, bytes32 indexed newPkHash);

    constructor(
        uint64 _chainId,
        bytes32 _genesisHash,
        uint64 _sponsorEpochBlocks,
        uint64 _maxSponsoredPerEpoch
    ) {
        require(_chainId != 0, "FRC135: zero chainId");
        require(_genesisHash != bytes32(0), "FRC135: zero genesisHash");
        chainId = _chainId;
        genesisHash = _genesisHash;
        sponsorEpochBlocks = _sponsorEpochBlocks;
        maxSponsoredPerEpoch = _maxSponsoredPerEpoch;
    }

    /// @notice Registers a new deterministic `forta1` short alias authenticated by `msg.sender`
    ///         (standard shielded tx or FIP-103 Mode B sponsored tx with STARK-proven caller_tag).
    /// @param forts3Public Exact 1,601-byte raw `kem_alg[1](0x02) || spend_pk[32] || viewing_ek[1568]` payload.
    /// @param forts3Checksum Exact 4-byte `SHA3-256("fort:forts3:v1:" || forts3Public)[0..4]` checksum.
    function register(bytes memory forts3Public, bytes4 forts3Checksum) external returns (bytes32) {
        tag40 caller = msg.sender;
        require(caller != tag40(0), "FRC135: zero caller_tag (use registerSponsored)");
        _validateForts3(forts3Public, forts3Checksum);
        bytes32 callerRaw = bytes32(caller);

        uint64 nonce = _callerNonce[callerRaw];
        _callerNonce[callerRaw] = nonce + 1;

        bytes32 shortAddr = _deriveShortAddress(callerRaw, block.timestamp, nonce);
        require(_status[shortAddr] == STATUS_NONE, "FRC135: alias collision");

        _receivingAddress[shortAddr] = abi.encodePacked(forts3Public, forts3Checksum);
        _owner[shortAddr] = callerRaw;
        _ownerKind[shortAddr] = OWNER_CALLER_TAG;
        _registrationNonce[shortAddr] = nonce;
        _createdAt[shortAddr] = block.timestamp;
        _status[shortAddr] = STATUS_ACTIVE;

        emit AliasRegistered(shortAddr, callerRaw, OWNER_CALLER_TAG, nonce, block.timestamp);
        return shortAddr;
    }

    /// @notice Registers a deterministic `forta1` short alias on behalf of a recipient, paid for
    ///         by a funded caller (`msg.sender != 0`). Requires a positive `deadline` and binds
    ///         `genesisHash` in the ML-DSA-65 proof-of-possession signature.
    function registerFor(
        bytes memory forts3Public,
        bytes4 forts3Checksum,
        uint64 deadline,
        bytes memory ownerPk,
        bytes memory sig
    ) external returns (bytes32) {
        require(msg.sender != tag40(0), "FRC135: funded caller required (use registerSponsored)");
        return _registerPkOwned(
            forts3Public,
            forts3Checksum,
            deadline,
            ownerPk,
            sig,
            "fort:frc135:register-for:v2:",
            false
        );
    }

    /// @notice Zero-balance FIP-103 Mode A sponsored registration (`msg.sender == 0` strictly enforced).
    ///         Enforces BOTH the global per-epoch quota (`maxSponsoredPerEpoch`) AND a per-`pkHash`
    ///         cap of 1 sponsored registration per epoch (`DAO-015`).
    function registerSponsored(
        bytes memory forts3Public,
        bytes4 forts3Checksum,
        uint64 deadline,
        bytes memory ownerPk,
        bytes memory sig
    ) external returns (bytes32) {
        // `[HIGH-5]` Strictly restrict Mode A free-quota endpoint to Mode A (`msg.sender == 0`).
        require(msg.sender == tag40(0), "FRC135: Mode A only (use registerFor)");
        return _registerPkOwned(
            forts3Public,
            forts3Checksum,
            deadline,
            ownerPk,
            sig,
            "fort:frc135:register-sponsored:v2:",
            true
        );
    }

    function _registerPkOwned(
        bytes memory forts3Public,
        bytes4 forts3Checksum,
        uint64 deadline,
        bytes memory ownerPk,
        bytes memory sig,
        string memory domainSep,
        bool enforceSponsorQuota
    ) internal returns (bytes32) {
        // `[DAO-015]` Strictly require positive, unexpired deadlines (no never-expiring signatures!).
        require(deadline > 0 && block.number <= deadline, "FRC135: invalid or expired deadline");
        _validateForts3(forts3Public, forts3Checksum);
        require(ownerPk.length == MLDSA65_PK_LEN, "FRC135: invalid ML-DSA-65 pk");
        require(sig.length == MLDSA65_SIG_LEN, "FRC135: invalid ML-DSA-65 sig");

        bytes memory fullForts3 = abi.encodePacked(forts3Public, forts3Checksum);
        bytes32 forts3Hash = sha3(fullForts3);
        bytes32 pkHash = sha3(abi.encodePacked("fort:frc135:pk:v1:", ownerPk));

        if (enforceSponsorQuota) {
            require(sponsorEpochBlocks > 0 && maxSponsoredPerEpoch > 0, "FRC135: Mode A disabled");
            uint64 blockCap = maxSponsoredPerBlock();
            uint64 blockUsed = sponsoredCountInBlock[block.number];
            require(blockUsed < blockCap, "FRC135: sponsor block quota exceeded");
            uint64 ep = block.number / sponsorEpochBlocks;
            uint64 used = sponsoredCountInEpoch[ep];
            require(used < maxSponsoredPerEpoch, "FRC135: sponsor epoch quota exceeded");
            if (sponsorEpochBlocks >= SPONSOR_SUB_EPOCHS) {
                uint64 subLen = sponsorEpochBlocks / SPONSOR_SUB_EPOCHS;
                uint64 subEp = block.number / subLen;
                uint64 subCap = ((maxSponsoredPerEpoch - 1) / SPONSOR_SUB_EPOCHS) + 1;
                uint64 subUsed = sponsoredCountInSubEpoch[subEp];
                require(subUsed < subCap, "FRC135: sponsor window quota exceeded");
                sponsoredCountInSubEpoch[subEp] = subUsed + 1;
            }
            uint64 pkUsed = sponsoredCountByPkInEpoch[pkHash][ep];
            require(pkUsed == 0, "FRC135: pk already sponsored in epoch");
            uint64 forts3Used = sponsoredCountByForts3InEpoch[forts3Hash][ep];
            require(forts3Used == 0, "FRC135: forts3 already sponsored in epoch");
            sponsoredCountInBlock[block.number] = blockUsed + 1;
            sponsoredCountInEpoch[ep] = used + 1;
            sponsoredCountByPkInEpoch[pkHash][ep] = pkUsed + 1;
            sponsoredCountByForts3InEpoch[forts3Hash][ep] = forts3Used + 1;
        }

        uint64 authNonce = _pkAuthNonce[pkHash];
        bytes32 signMsg = sha3(
            abi.encodePacked(
                domainSep,
                chainId,
                genesisHash,
                this.address,
                pkHash,
                authNonce,
                deadline,
                forts3Hash
            )
        );
        require(
            crypto.verifyMlDsa65(ownerPk, abi.encodePacked(signMsg), sig),
            "FRC135: invalid PoP signature"
        );
        _pkAuthNonce[pkHash] = authNonce + 1;

        bytes32 shortAddr = _deriveShortAddress(pkHash, block.timestamp, authNonce);
        require(_status[shortAddr] == STATUS_NONE, "FRC135: alias collision");

        _receivingAddress[shortAddr] = fullForts3;
        _owner[shortAddr] = pkHash;
        _ownerKind[shortAddr] = OWNER_MLDSA65_PKHASH;
        _registrationNonce[shortAddr] = authNonce;
        _createdAt[shortAddr] = block.timestamp;
        _status[shortAddr] = STATUS_ACTIVE;

        emit AliasRegistered(shortAddr, pkHash, OWNER_MLDSA65_PKHASH, authNonce, block.timestamp);
        return shortAddr;
    }

    /// @notice Resolves an active short alias to its canonical 1,605-byte raw `forts3` payload
    ///         (`kem_alg[1](0x02) || spend_pk[32] || viewing_ek[1568] || checksum[4]`).
    ///         Reverts if the alias does not exist or has been permanently revoked.
    function resolve(bytes32 shortAddress) external view returns (bytes memory) {
        require(_status[shortAddress] == STATUS_ACTIVE, "FRC135: alias inactive");
        return _receivingAddress[shortAddress];
    }

    /// @notice Rotates the receiving `forts3` address for a caller-tag-owned alias.
    function rotate(
        bytes32 shortAddress,
        bytes memory newForts3Public,
        bytes4 newForts3Checksum
    ) external {
        require(_status[shortAddress] == STATUS_ACTIVE, "FRC135: alias inactive");
        require(_ownerKind[shortAddress] == OWNER_CALLER_TAG, "FRC135: use rotateSigned");
        bytes32 callerRaw = bytes32(msg.sender);
        require(msg.sender != tag40(0) && callerRaw == _owner[shortAddress], "FRC135: not owner");
        _validateForts3(newForts3Public, newForts3Checksum);

        _receivingAddress[shortAddress] = abi.encodePacked(newForts3Public, newForts3Checksum);
        emit AliasRotated(shortAddress, callerRaw);
    }

    /// @notice Permanently revokes a caller-tag-owned alias. Revoked aliases can never be reused.
    function revoke(bytes32 shortAddress) external {
        require(_status[shortAddress] == STATUS_ACTIVE, "FRC135: alias inactive");
        require(_ownerKind[shortAddress] == OWNER_CALLER_TAG, "FRC135: use revokeSigned");
        bytes32 callerRaw = bytes32(msg.sender);
        require(msg.sender != tag40(0) && callerRaw == _owner[shortAddress], "FRC135: not owner");

        _status[shortAddress] = STATUS_REVOKED;
        delete _receivingAddress[shortAddress];
        delete _pendingOwner[shortAddress];
        emit AliasRevoked(shortAddress, callerRaw);
    }

    /// @notice `[FRC-006]` Step 1 of two-step ownership transfer for a caller-tag-owned alias.
    function proposeOwnership(bytes32 shortAddress, tag40 newOwner) external {
        require(_status[shortAddress] == STATUS_ACTIVE, "FRC135: alias inactive");
        require(_ownerKind[shortAddress] == OWNER_CALLER_TAG, "FRC135: use rotateOwnerPk");
        bytes32 callerRaw = bytes32(msg.sender);
        require(msg.sender != tag40(0) && callerRaw == _owner[shortAddress], "FRC135: not owner");
        bytes32 next = bytes32(newOwner);
        require(newOwner != tag40(0) && next != callerRaw, "FRC135: invalid new owner");
        _pendingOwner[shortAddress] = next;
        emit AliasOwnershipProposed(shortAddress, callerRaw, next);
    }

    /// @notice `[FRC-006]` Step 2 of two-step ownership transfer: pending caller-tag owner accepts control.
    function acceptOwnership(bytes32 shortAddress) external {
        require(_status[shortAddress] == STATUS_ACTIVE, "FRC135: alias inactive");
        require(_ownerKind[shortAddress] == OWNER_CALLER_TAG, "FRC135: use rotateOwnerPk");
        bytes32 callerRaw = bytes32(msg.sender);
        require(msg.sender != tag40(0) && callerRaw == _pendingOwner[shortAddress], "FRC135: not pending owner");
        bytes32 prev = _owner[shortAddress];
        _owner[shortAddress] = callerRaw;
        _pendingOwner[shortAddress] = bytes32(0);
        emit AliasOwnershipTransferred(shortAddress, prev, callerRaw);
    }

    /// @notice Rotates an ML-DSA-65-owned alias via signed authorization using per-alias `aliasAuthNonce`
    ///         and positive `deadline` bound to `genesisHash`.
    function rotateSigned(
        bytes32 shortAddress,
        bytes memory newForts3Public,
        bytes4 newForts3Checksum,
        uint64 expectedNonce,
        uint64 deadline,
        bytes memory ownerPk,
        bytes memory sig
    ) external {
        require(deadline > 0 && block.number <= deadline, "FRC135: invalid or expired deadline");
        require(sig.length == MLDSA65_SIG_LEN, "FRC135: invalid ML-DSA-65 sig");
        require(_status[shortAddress] == STATUS_ACTIVE, "FRC135: alias inactive");
        require(_ownerKind[shortAddress] == OWNER_MLDSA65_PKHASH, "FRC135: not pk-owned");
        _validateForts3(newForts3Public, newForts3Checksum);
        bytes32 pkHash = _verifyAliasPkAuth(shortAddress, ownerPk, expectedNonce);

        bytes memory fullNewForts3 = abi.encodePacked(newForts3Public, newForts3Checksum);
        bytes32 signMsg = sha3(
            abi.encodePacked(
                "fort:frc135:rotate:v2:",
                chainId,
                genesisHash,
                this.address,
                shortAddress,
                expectedNonce,
                deadline,
                sha3(fullNewForts3)
            )
        );
        require(
            crypto.verifyMlDsa65(ownerPk, abi.encodePacked(signMsg), sig),
            "FRC135: invalid rotate signature"
        );
        _aliasAuthNonce[shortAddress] = expectedNonce + 1;
        _receivingAddress[shortAddress] = fullNewForts3;
        emit AliasRotated(shortAddress, pkHash);
    }

    /// @notice Permanently revokes an ML-DSA-65-owned alias via signed authorization using per-alias
    ///         `aliasAuthNonce` and positive `deadline` bound to `genesisHash`.
    function revokeSigned(
        bytes32 shortAddress,
        uint64 expectedNonce,
        uint64 deadline,
        bytes memory ownerPk,
        bytes memory sig
    ) external {
        require(deadline > 0 && block.number <= deadline, "FRC135: invalid or expired deadline");
        require(sig.length == MLDSA65_SIG_LEN, "FRC135: invalid ML-DSA-65 sig");
        require(_status[shortAddress] == STATUS_ACTIVE, "FRC135: alias inactive");
        require(_ownerKind[shortAddress] == OWNER_MLDSA65_PKHASH, "FRC135: not pk-owned");
        bytes32 pkHash = _verifyAliasPkAuth(shortAddress, ownerPk, expectedNonce);

        bytes32 signMsg = sha3(
            abi.encodePacked(
                "fort:frc135:revoke:v2:",
                chainId,
                genesisHash,
                this.address,
                shortAddress,
                expectedNonce,
                deadline
            )
        );
        require(
            crypto.verifyMlDsa65(ownerPk, abi.encodePacked(signMsg), sig),
            "FRC135: invalid revoke signature"
        );
        _aliasAuthNonce[shortAddress] = expectedNonce + 1;
        _status[shortAddress] = STATUS_REVOKED;
        delete _receivingAddress[shortAddress];
        emit AliasRevoked(shortAddress, pkHash);
    }

    /// @notice `[DAO-015]` Rotates the governing ML-DSA-65 key of an `OWNER_MLDSA65_PKHASH` alias.
    ///         Requires BOTH current-key authorization (`sig`) AND new-key proof-of-possession (`newOwnerSig`)
    ///         so an alias can never be stranded on an unowned or malformed public key hash.
    function rotateOwnerPk(
        bytes32 shortAddress,
        bytes memory newOwnerPk,
        bytes memory newOwnerSig,
        uint64 expectedNonce,
        uint64 deadline,
        bytes memory ownerPk,
        bytes memory sig
    ) external {
        require(deadline > 0 && block.number <= deadline, "FRC135: invalid or expired deadline");
        require(newOwnerPk.length == MLDSA65_PK_LEN, "FRC135: invalid new ML-DSA-65 pk");
        require(newOwnerSig.length == MLDSA65_SIG_LEN, "FRC135: invalid new ML-DSA-65 sig");
        require(sig.length == MLDSA65_SIG_LEN, "FRC135: invalid ML-DSA-65 sig");
        require(_status[shortAddress] == STATUS_ACTIVE, "FRC135: alias inactive");
        require(_ownerKind[shortAddress] == OWNER_MLDSA65_PKHASH, "FRC135: not pk-owned");
        bytes32 oldPkHash = _verifyAliasPkAuth(shortAddress, ownerPk, expectedNonce);
        bytes32 newPkHash = sha3(abi.encodePacked("fort:frc135:pk:v1:", newOwnerPk));
        require(newPkHash != oldPkHash, "FRC135: same owner pk");

        bytes32 authMsg = sha3(
            abi.encodePacked(
                "fort:frc135:rotate-pk:v2:",
                chainId,
                genesisHash,
                this.address,
                shortAddress,
                newPkHash,
                expectedNonce,
                deadline
            )
        );
        require(
            crypto.verifyMlDsa65(ownerPk, abi.encodePacked(authMsg), sig),
            "FRC135: invalid rotateOwnerPk signature"
        );
        bytes32 popMsg = sha3(
            abi.encodePacked(
                "fort:frc135:rotate-pk-pop:v2:",
                chainId,
                genesisHash,
                this.address,
                shortAddress,
                oldPkHash,
                newPkHash,
                expectedNonce,
                deadline
            )
        );
        require(
            crypto.verifyMlDsa65(newOwnerPk, abi.encodePacked(popMsg), newOwnerSig),
            "FRC135: invalid new owner PoP signature"
        );
        _aliasAuthNonce[shortAddress] = expectedNonce + 1;
        _owner[shortAddress] = newPkHash;
        emit AliasOwnerPkRotated(shortAddress, oldPkHash, newPkHash);
    }

    /// @notice Upgrades an ML-DSA-65-owned sponsored alias to native `msg.sender` caller-tag ownership
    ///         once the wallet holds a shielded note and can invoke with a non-zero `caller_tag`.
    function claimCallerTagOwnership(
        bytes32 shortAddress,
        uint64 expectedNonce,
        uint64 deadline,
        bytes memory ownerPk,
        bytes memory sig
    ) external {
        require(deadline > 0 && block.number <= deadline, "FRC135: invalid or expired deadline");
        require(sig.length == MLDSA65_SIG_LEN, "FRC135: invalid ML-DSA-65 sig");
        tag40 caller = msg.sender;
        require(caller != tag40(0), "FRC135: zero caller_tag");
        bytes32 callerRaw = bytes32(caller);
        require(_status[shortAddress] == STATUS_ACTIVE, "FRC135: alias inactive");
        require(_ownerKind[shortAddress] == OWNER_MLDSA65_PKHASH, "FRC135: already caller-tag owned");
        _verifyAliasPkAuth(shortAddress, ownerPk, expectedNonce);

        bytes32 signMsg = sha3(
            abi.encodePacked(
                "fort:frc135:claim-caller-tag:v2:",
                chainId,
                genesisHash,
                this.address,
                shortAddress,
                callerRaw,
                expectedNonce,
                deadline
            )
        );
        require(
            crypto.verifyMlDsa65(ownerPk, abi.encodePacked(signMsg), sig),
            "FRC135: invalid claim signature"
        );
        _aliasAuthNonce[shortAddress] = expectedNonce + 1;
        _owner[shortAddress] = callerRaw;
        _ownerKind[shortAddress] = OWNER_CALLER_TAG;
        emit AliasOwnershipClaimed(shortAddress, callerRaw);
    }

    function maxSponsoredPerBlock() public view returns (uint64) {
        if (sponsorEpochBlocks == 0 || maxSponsoredPerEpoch == 0) {
            return 0;
        }
        uint64 cap = maxSponsoredPerEpoch / sponsorEpochBlocks;
        if (cap == 0) {
            cap = 1;
        }
        if (cap > MAX_SPONSORED_PER_BLOCK) {
            cap = MAX_SPONSORED_PER_BLOCK;
        }
        return cap;
    }

    function pkAuthNonce(bytes32 pkHash) external view returns (uint64) {
        return _pkAuthNonce[pkHash];
    }

    function aliasAuthNonce(bytes32 shortAddress) external view returns (uint64) {
        return _aliasAuthNonce[shortAddress];
    }

    function callerNonce(bytes32 caller) external view returns (uint64) {
        return _callerNonce[caller];
    }

    function getAlias(bytes32 shortAddress)
        external
        view
        returns (bytes32 owner, uint8 ownerKind, uint64 regNonce, uint64 createdAt, uint8 status)
    {
        return (
            _owner[shortAddress],
            _ownerKind[shortAddress],
            _registrationNonce[shortAddress],
            _createdAt[shortAddress],
            _status[shortAddress]
        );
    }

    function isActive(bytes32 shortAddress) external view returns (bool) {
        return _status[shortAddress] == STATUS_ACTIVE;
    }

    function supportsInterface(bytes4 interfaceId) external pure returns (bool) {
        return interfaceId == 0x80ada41b || interfaceId == 0xfcee43e3;
    }

    /// @dev Validates canonical 1,601-byte raw `forts3` public material + 4-byte SHA3 checksum (`FIP-118`):
    ///      `kem_alg[0] (0x02) || spend_pk[1..33] || viewing_ek[33..1601]` and `SHA3-256("fort:forts3:v1:" || forts3Public)[0..4]`.
    ///      Uses big-endian `bytes4(h)` truncation (100% invariant to `FORLICA-001` uint256 endianness).
    function _validateForts3(bytes memory forts3Public, bytes4 forts3Checksum) internal pure {
        require(forts3Public.length == FORTS3_PUBLIC_LEN, "FRC135: forts3Public must be 1601 bytes");
        require(uint8(forts3Public[0]) == KEM_ALG_MLKEM1024, "FRC135: forts3 kem_alg must be 0x02 (ML-KEM-1024)");

        // Verify all 8 little-endian u32 limbs of spend_pk are canonical KoalaBear field elements
        // and that spend_pk is not all-zero.
        uint64 nonZeroOr = 0;
        for (uint256 limb = 0; limb < 8; limb = limb + 1) {
            uint256 off = 1 + limb * 4;
            uint64 v = uint64(uint8(forts3Public[off]))
                | (uint64(uint8(forts3Public[off + 1])) << 8)
                | (uint64(uint8(forts3Public[off + 2])) << 16)
                | (uint64(uint8(forts3Public[off + 3])) << 24);
            require(v < KOALABEAR_PRIME, "FRC135: non-canonical KoalaBear spend_pk limb");
            nonZeroOr = nonZeroOr | v;
        }
        require(nonZeroOr != 0, "FRC135: zero spend_pk");

        // `[FRC-006]` Verify all 1,024 12-bit coefficients in ML-KEM-1024 viewing_ek[0..1536] satisfy < 3329 (FIPS 203).
        for (uint256 pair = 0; pair < 512; pair = pair + 1) {
            uint256 off = 33 + pair * 3;
            uint16 b0 = uint16(uint8(forts3Public[off]));
            uint16 b1 = uint16(uint8(forts3Public[off + 1]));
            uint16 b2 = uint16(uint8(forts3Public[off + 2]));
            uint16 c0 = b0 | ((b1 & 0x0f) << 8);
            uint16 c1 = (b1 >> 4) | (b2 << 4);
            require(c0 < 3329 && c1 < 3329, "FRC135: invalid ML-KEM-1024 viewing_ek coeff");
        }

        // Verify exact 4-byte forts3 checksum via canonical big-endian prefix truncation `bytes4(h)`.
        bytes32 h = sha3(abi.encodePacked("fort:forts3:v1:", forts3Public));
        require(bytes4(h) == forts3Checksum, "FRC135: invalid forts3 checksum");
    }

    function _verifyAliasPkAuth(
        bytes32 shortAddress,
        bytes memory ownerPk,
        uint64 expectedNonce
    ) internal view returns (bytes32) {
        require(ownerPk.length == MLDSA65_PK_LEN, "FRC135: invalid ML-DSA-65 pk");
        bytes32 pkHash = sha3(abi.encodePacked("fort:frc135:pk:v1:", ownerPk));
        require(pkHash == _owner[shortAddress], "FRC135: pk does not match owner");
        require(expectedNonce == _aliasAuthNonce[shortAddress], "FRC135: bad alias auth nonce");
        return pkHash;
    }

    /// @dev Deterministic 32-byte checksummed alias derivation (100% invariant to `FORLICA-001`):
    ///      digest        = SHA3-256("fort:frc135:alias:v2:" || chain_id_le || genesis_hash || contract_address || owner_id || timestamp_le || nonce_le)
    ///      identifier    = bytes28(digest)              (first 28 bytes, big-endian prefix)
    ///      checksum      = bytes4(SHA3-256(identifier)) (first 4 bytes, big-endian prefix)
    ///      short_address = identifier || checksum       (32 bytes)
    function _deriveShortAddress(
        bytes32 ownerId,
        uint64 ts,
        uint64 nonce
    ) internal view returns (bytes32) {
        bytes32 digest = sha3(
            abi.encodePacked(
                "fort:frc135:alias:v2:",
                chainId,
                genesisHash,
                this.address,
                ownerId,
                ts,
                nonce
            )
        );
        bytes28 id28 = bytes28(digest);
        bytes4 csum4 = bytes4(sha3(abi.encodePacked(id28)));
        return abi.decode(abi.encodePacked(id28, csum4), (bytes32));
    }
}
