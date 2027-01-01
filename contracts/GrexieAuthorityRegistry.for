// SPDX-License-Identifier: Apache-2.0
pragma forlica ^0.9.0;

interface IRegistryProxiable {
    function proxiableUUID() external view returns (bytes32);
}

/// @title GrexieAuthorityRegistry (`v0.9.5` / Protocol V18)
/// @notice Single canonical on-chain authority & operational key registry behind
///         `GrexieAuthorityRegistryProxy`, serving all 6 Grexie-privileged genesis surfaces:
///         1. Role 0 `grexie_treasury` (host reads live `devTreasuryDestination` from slot 0)
///         2. `GrexieAuthorityRegistryProxy`
///         3. `FortitudeBugBountyProxy` (`FIP-120`)
///         4. `FortitudeLiquidityPool` (`FIP-119`)
///         5. `GrexieAdvisoryPool` & `GrexieInvestorPool` (`GrexieVestingPool`)
///         6. `FortitudeGrantsDAO` (`FIP-116`)
///
/// Security invariants:
/// - Slot 0 (`_devTreasuryDest`) is pinned permanently for host-level Role 0 release resolution.
/// - Per-contract entries validate `(chainId, targetContract)` `tag40` checksums via Solid VM
///   `tag40.verifyFor` — failing closed (`false`) on unset/mismatched/cross-contract/cross-chain tags.
/// - Only the `M`-of-`N` ML-DSA-65 recovery set can propose/cancel authority changes, recovery-set
///   rotations, or registry upgrades (`30d` Mainnet `4134` / `1h` Maranaia `4314`).
/// - Full-quorum `N`-of-`N` (`N > 0`) recovery set may propose emergency operational key or
///   `devTreasuryDestination` rotation (`48h` Mainnet / `10m` Maranaia) — strictly forbidden from
///   altering recovery set, timelocks, or upgrading the registry!
/// - Operational keys can NEVER propose/execute authority changes, rotate recovery set, upgrade
///   the registry, or cancel/delay recovery proposals.
/// - `recoveryThreshold == 0` (`recoveryKeyCount == 0`) makes the registry strictly immutable
///   (default for Mainnet `4134` until explicitly populated at `v1.0.0` genesis ceremony).
contract GrexieAuthorityRegistry {
    // --- Proposal Kinds ---
    uint8 private constant PK_SET_ENTRY = 1;
    uint8 private constant PK_REMOVE_ENTRY = 2;
    uint8 private constant PK_SET_DEFAULT_OP = 3;
    uint8 private constant PK_SET_DEV_DEST = 4;
    uint8 private constant PK_ROTATE_RECOVERY = 5;
    uint8 private constant PK_UPGRADE_REGISTRY = 6;
    uint8 private constant PK_EMERGENCY_ROTATE_OP = 7;
    uint8 private constant PK_EMERGENCY_ROTATE_DEV_DEST = 8;
    uint8 private constant PK_ROTATE_RECOVERY_TAGS = 9;

    // --- Proposal States ---
    uint8 private constant PS_PENDING = 1;
    uint8 private constant PS_EXECUTED = 2;
    uint8 private constant PS_CANCELLED = 3;
    uint8 private constant PS_AWAITING_QUORUM = 4;

    // --- Locked Timelock Constants ---
    uint64 private constant MAINNET_NORMAL_TIMELOCK_MS = 2592000000;    // 30d
    uint64 private constant TESTNET_NORMAL_TIMELOCK_MS = 3600000;       // 1h
    uint64 private constant MAINNET_EMERGENCY_TIMELOCK_MS = 172800000;  // 48h
    uint64 private constant TESTNET_EMERGENCY_TIMELOCK_MS = 600000;     // 10m

    // =========================================================================
    // PINNED SLOT 0 — HOST ROLE-0 `devTreasuryDestination` (DO NOT REORDER!)
    // Exact 1,601 bytes: `spend_pk(32) || kem_alg(1 = 0x02) || viewing_ek(1568)`.
    // =========================================================================
    bytes private _devTreasuryDest;

    // =========================================================================
    // Core Registry State (Slots 1+)
    // =========================================================================
    uint64 public chainId;
    bytes32 public genesisHash;
    bool public initialized;
    uint8 public recoveryThreshold;
    uint8 public recoveryKeyCount;
    uint64 public globalEpoch;
    uint64 public recoverySetEpoch;
    uint64 public proposalNonce;
    uint64 public proposalCount;
    uint64 public activeUpgradeProposalId;
    bytes32 public defaultOpRaw;

    mapping(uint8 => bytes) private _recKeys;

    mapping(address => bytes32) private _opRaw;
    mapping(address => uint64) private _opEpoch;
    mapping(address => bool) private _opHasEntry;
    mapping(address => bytes32) private _recCallerRaw;

    mapping(uint64 => uint8) private _pKind;
    mapping(uint64 => uint8) private _pState;
    mapping(uint64 => address) private _pTarget;
    mapping(uint64 => bytes32) private _pNewRaw;
    mapping(uint64 => bytes) private _pNewBytes;
    mapping(uint64 => uint8) private _pNewThreshold;
    mapping(uint64 => bytes32) private _pCodeHash;
    mapping(uint64 => uint64) private _pProposedAt;
    mapping(uint64 => uint64) private _pExecuteAfter;
    mapping(uint64 => bool) private _pEmergency;
    mapping(uint64 => uint64) private _pRecEpoch;
    mapping(uint64 => string) private _pReason;

    mapping(bytes32 => bool) private _usedRecoveryCancel;

    // --- Native Honeypot `tag40` Recovery Multisig (Appended Storage) ---
    bool public recoveryTagsInitialized;
    uint8 public recoveryTagThreshold;
    uint8 public recoveryEmergencyThreshold;
    uint8 public recoveryTagCount;
    mapping(uint8 => bytes32) private _recTags;
    mapping(uint64 => uint256) private _pApprovalMask;
    mapping(uint64 => uint8) private _pApprovalCount;
    mapping(uint64 => uint8) private _pRequiredApprovals;
    mapping(uint64 => uint8) private _pNewEmThreshold;
    mapping(bytes32 => bool) private _authTagCancel;
    mapping(uint64 => uint256) private _pCancelMask;
    mapping(uint64 => uint8) private _pCancelCount;

    event AuthorityChangeProposed(
        uint64 indexed proposalId,
        uint8 kind,
        address indexed targetContract,
        bytes32 newRaw,
        uint64 executeAfter,
        bool emergency,
        string reason
    );
    event AuthorityChangeApproved(
        uint64 indexed proposalId,
        uint8 signerIdx,
        uint8 approvalCount,
        uint8 requiredApprovals
    );
    event AuthorityChangeQuorumReached(uint64 indexed proposalId, uint64 executeAfter);
    event AuthorityChangeCancelVoted(
        uint64 indexed proposalId,
        uint8 signerIdx,
        uint8 cancelCount,
        uint8 requiredCancels
    );
    event AuthorityChangeCancelled(uint64 indexed proposalId, string reason);
    event AuthorityChangeExecuted(
        uint64 indexed proposalId,
        uint8 kind,
        address indexed targetContract,
        bytes32 newRaw,
        uint64 newEpoch
    );
    event RecoveryExternalCancelAuthorized(
        address indexed consumerContract,
        bytes32 indexed actionDigest
    );
    event ExternalCancelAuthorizedByTag(
        address indexed consumerContract,
        bytes32 indexed actionDigest,
        uint8 signerIdx
    );
    event Upgraded(bytes32 indexed implementation);

    function _r(bool ok) internal pure {
        require(ok, "GAR");
    }

    function _l1() internal pure returns (address) {
        return address(bytes32(0x06e1b3bcad723b6dc1ac0fdd62184577f3996f9c8144bb19e163c2ea8317b627));
    }

    function _upgradeEtaSlot() internal pure returns (bytes32) {
        return sha3("fort:proxy:upgrade-eta:v1:");
    }

    /// @notice Bare implementation lock: passing `_lockMode == 0` permanently locks direct calls
    ///         to the bare implementation contract while leaving proxy storage uninitialized.
    constructor(uint64 _lockMode) {
        if (_lockMode == 0) {
            _r(sload(FIP1967_IMPL_SLOT) == bytes32(0) && !initialized);
            initialized = true;
            chainId = 18446744073709551615;
            genesisHash = bytes32(uint256(1));
        }
    }

    function proxiableUUID() external view returns (bytes32) {
        _r(sload(FIP1967_IMPL_SLOT) == bytes32(0));
        return FIP1967_IMPL_SLOT;
    }

    function implementation() external view returns (address) {
        return address(sload(FIP1967_IMPL_SLOT));
    }

    // =========================================================================
    // 1. Block-0 Initialization
    // =========================================================================

    /// @notice Once-only Block-0 genesis initialization via `GrexieAuthorityRegistryProxy`.
    ///         `_packedEntries`: tightly concatenated `count * 72` bytes of
    ///           `contractAddr(32B) || opTag40(40B)`.
    ///         `_packedRecoveryKeys`: tightly concatenated `N * 1952` bytes of ML-DSA-65 pubkeys
    ///           (`N == 0 && _recoveryThreshold == 0` => immutable / no recovery set).
    function initGenesis(
        uint64 _chainId,
        bytes memory _devDest,
        bytes memory _packedEntries,
        uint8 _recoveryThreshold,
        bytes memory _packedRecoveryKeys
    ) external {
        _r(sload(FIP1967_IMPL_SLOT) != bytes32(0) && sload(FIP1967_ADMIN_SLOT) == bytes32(this.address));
        _r(!initialized && _chainId != 0);
        _validateForts3Dest(_devDest);
        _validateRecoverySet(_recoveryThreshold, _packedRecoveryKeys);

        uint64 elen = _packedEntries.length;
        _r(elen > 0 && (elen % 72) == 0);
        uint64 count = elen / 72;
        _r(count <= 32);

        initialized = true;
        chainId = _chainId;
        globalEpoch = 1;
        recoverySetEpoch = 1;
        _devTreasuryDest = _devDest;

        uint64 i = 0;
        while (i < count) {
            uint64 off = i * 72;
            bytes memory addrBuf = _slice(_packedEntries, off, 32);
            bytes memory tagBuf = _slice(_packedEntries, off + 32, 40);
            address target = abi.decode(addrBuf, (address));
            bytes40 opTag = bytes40(tagBuf);
            bytes32 raw = bytes32(opTag);
            _r(target != address(0) && raw != bytes32(0) && !_opHasEntry[target]);
            _r(tag40.verifyFor(opTag, target));
            _opRaw[target] = raw;
            _opEpoch[target] = 1;
            _opHasEntry[target] = true;
            i = i + 1;
        }

        _applyRecoverySet(_recoveryThreshold, _packedRecoveryKeys);
    }

    /// @notice Once-only Block-0 genesis initialization of hardware-backed Honeypot recovery `tag40`s
    ///         (strictly before `initWithGenesis` locks `genesisHash`).
    ///         `_packedRecoveryTag40s`: tightly concatenated `N * 40` bytes of `tag40`s scoped to
    ///         `this.address`, strictly distinct from each other AND from the registry operational key.
    function initRecoveryTags(
        uint8 _normalThreshold,
        uint8 _emergencyThreshold,
        bytes memory _packedRecoveryTag40s
    ) external {
        _r(initialized && genesisHash == bytes32(0) && !recoveryTagsInitialized);
        _r(isOperational(bytes40(tag40.forSelf(this.address)), bytes40(msg.sender)));
        _validateRecoveryTagSet(_normalThreshold, _emergencyThreshold, _packedRecoveryTag40s);
        recoveryTagsInitialized = true;
        _applyRecoveryTagSet(_normalThreshold, _emergencyThreshold, _packedRecoveryTag40s);
    }

    /// @notice Stage 3 Block-0 binding of canonical `GenesisDocument::canonical_hash()`.
    function initWithGenesis(bytes32 _genesisHash) external {
        _r(initialized && genesisHash == bytes32(0) && _genesisHash != bytes32(0));
        _r(isOperational(bytes40(tag40.forSelf(this.address)), bytes40(msg.sender)));
        genesisHash = _genesisHash;
    }

    // =========================================================================
    // 2. Live Read API (Callable via `staticCall` by Every Consuming Contract)
    // =========================================================================

    function authorityOf(bytes40 contractTag) public view returns (bytes40) {
        address target = address(bytes32(contractTag));
        if (target == address(0) || !_opHasEntry[target]) return bytes40(0);
        if (!tag40.verifyFor(contractTag, target)) return bytes40(0);
        bytes32 raw = _opRaw[target];
        if (raw == bytes32(0)) return bytes40(0);
        return tag40.forContract(raw, target);
    }

    function isOperational(bytes40 contractTag, bytes40 caller) public view returns (bool) {
        address target = address(bytes32(contractTag));
        if (target == address(0) || !_opHasEntry[target]) return false;
        if (!tag40.verifyFor(contractTag, target)) return false;
        if (!tag40.verifyFor(caller, target)) return false;
        bytes32 expected = _opRaw[target];
        if (expected == bytes32(0)) return false;
        return bytes32(caller) == expected;
    }

    function isRecovery(bytes40 contractTag, bytes40 caller) external view returns (bool) {
        address target = address(bytes32(contractTag));
        if (target == address(0)) return false;
        if (!tag40.verifyFor(contractTag, target)) return false;
        if (!tag40.verifyFor(caller, target)) return false;
        if (target == this.address && recoveryTagCount > 0) {
            if (_findRecoveryTagIndex(bytes32(caller)) < recoveryTagCount) {
                return true;
            }
        }
        bytes32 expected = _recCallerRaw[target];
        if (expected == bytes32(0)) return false;
        return bytes32(caller) == expected;
    }

    function recoveryTagConfig() external view returns (uint8, uint8, uint8) {
        return (recoveryTagThreshold, recoveryEmergencyThreshold, recoveryTagCount);
    }

    function recoveryTagAt(uint8 idx) external view returns (bytes40) {
        _r(idx < recoveryTagCount);
        return tag40.forContract(_recTags[idx], this.address);
    }

    function proposalApprovalStatus(uint64 id) external view returns (uint8, uint8, uint8, uint256) {
        _r(id >= 1 && id <= proposalCount);
        return (_pState[id], _pApprovalCount[id], _pRequiredApprovals[id], _pApprovalMask[id]);
    }

    function authorityEpochOf(bytes40 contractTag) external view returns (uint64) {
        address target = address(bytes32(contractTag));
        if (target == address(0) || !_opHasEntry[target]) return 0;
        if (!tag40.verifyFor(contractTag, target)) return 0;
        return _opEpoch[target];
    }

    function devTreasuryDestination() external view returns (bytes memory) {
        return _devTreasuryDest;
    }

    function verifyRecoverySignatures(
        bytes32 digest,
        bytes memory signerIndices,
        bytes memory packedSigs,
        bool requireFullQuorum
    ) public view returns (bool) {
        return _verifyRecoveryQuorum(digest, signerIndices, packedSigs, requireFullQuorum);
    }

    function recoveryConfig() external view returns (uint8, uint8, uint64, uint64) {
        return (recoveryThreshold, recoveryKeyCount, recoverySetEpoch, globalEpoch);
    }

    function recoveryKeyAt(uint8 idx) external view returns (bytes memory) {
        _r(idx < recoveryKeyCount);
        return _recKeys[idx];
    }

    function getProposal(uint64 id)
        external
        view
        returns (
            uint8,
            uint8,
            address,
            bytes32,
            uint8,
            bytes32,
            uint64,
            uint64,
            bool,
            string memory
        )
    {
        _r(id >= 1 && id <= proposalCount);
        return (
            _pKind[id],
            _pState[id],
            _pTarget[id],
            _pNewRaw[id],
            _pNewThreshold[id],
            _pCodeHash[id],
            _pProposedAt[id],
            _pExecuteAfter[id],
            _pEmergency[id],
            _pReason[id]
        );
    }

    // =========================================================================
    // 3. Recovery-Set-Only Proposals, Emergency Rotation & Execution
    // =========================================================================

    function proposeAuthorityChange(
        uint8 kind,
        address targetContract,
        bytes40 newTag,
        bytes memory newBytes,
        uint8 newThreshold,
        string memory reason,
        bytes memory signerIndices,
        bytes memory packedSigs
    ) external returns (uint64) {
        _r(initialized && genesisHash != bytes32(0));
        _r(recoveryThreshold > 0 && recoveryKeyCount > 0);
        _r(kind >= PK_SET_ENTRY && kind <= PK_UPGRADE_REGISTRY);
        _chkText(reason, 1, 512);

        bytes32 newRaw = bytes32(0);
        bytes32 codeHash = bytes32(0);

        if (kind == PK_SET_ENTRY) {
            _r(targetContract != address(0) && tag40.verifyFor(newTag, targetContract));
            newRaw = bytes32(newTag);
            _r(newRaw != bytes32(0));
            _r(newBytes.length == 0 && newThreshold == 0);
        } else if (kind == PK_REMOVE_ENTRY) {
            _r(targetContract != address(0) && _opHasEntry[targetContract]);
            _r(bytes32(newTag) == bytes32(0) && newBytes.length == 0 && newThreshold == 0);
        } else if (kind == PK_SET_DEFAULT_OP) {
            _r(targetContract == address(0) && newBytes.length == 0 && newThreshold == 0);
            newRaw = bytes32(newTag);
            _r(newRaw != bytes32(0));
        } else if (kind == PK_SET_DEV_DEST) {
            _r(targetContract == address(0) && bytes32(newTag) == bytes32(0) && newThreshold == 0);
            _validateForts3Dest(newBytes);
        } else if (kind == PK_ROTATE_RECOVERY) {
            _r(targetContract == address(0) && bytes32(newTag) == bytes32(0));
            _validateRecoverySet(newThreshold, newBytes);
        } else if (kind == PK_UPGRADE_REGISTRY) {
            _r(activeUpgradeProposalId == 0);
            _r(targetContract != address(0) && targetContract != this.address);
            _r(bytes32(targetContract) != sload(FIP1967_IMPL_SLOT));
            _r(bytes32(newTag) == bytes32(0) && newBytes.length == 0 && newThreshold == 0);
            _chkProxiable(targetContract);
            codeHash = _codeHash(targetContract);
        }

        bytes32 payloadHash = sha3(
            abi.encodePacked(targetContract, bytes32(newTag), newThreshold, codeHash, sha3(newBytes), sha3(bytes(reason)))
        );
        uint64 nonce = proposalNonce;
        bytes32 digest = sha3(
            abi.encodePacked("fort:grexie:auth:v1:", chainId, genesisHash, this.address, kind, nonce, payloadHash)
        );
        _r(_verifyRecoveryQuorum(digest, signerIndices, packedSigs, false));

        proposalNonce = nonce + 1;
        uint64 id = proposalCount + 1;
        proposalCount = id;
        uint64 eta = block.timestamp + _normalTimelockMs();

        _pKind[id] = kind;
        _pState[id] = PS_PENDING;
        _pTarget[id] = targetContract;
        _pNewRaw[id] = newRaw;
        if (newBytes.length > 0) {
            _pNewBytes[id] = newBytes;
        }
        _pNewThreshold[id] = newThreshold;
        _pCodeHash[id] = codeHash;
        _pProposedAt[id] = block.timestamp;
        _pExecuteAfter[id] = eta;
        _pEmergency[id] = false;
        _pRecEpoch[id] = recoverySetEpoch;
        _pReason[id] = reason;

        if (kind == PK_UPGRADE_REGISTRY) {
            activeUpgradeProposalId = id;
            sstore(FIP1967_TIMELOCK_SLOT, bytes32(targetContract));
            sstore(_upgradeEtaSlot(), bytes32(uint256(eta)));
        }

        emit AuthorityChangeProposed(id, kind, targetContract, newRaw, eta, false, reason);
        return id;
    }

    /// @notice Full-quorum (`N`-of-`N`, `N > 0`) emergency rotation (`48h` Mainnet / `10m` Maranaia).
    ///         STRICTLY limited to rotating a per-contract operational key (`PK_EMERGENCY_ROTATE_OP = 7`)
    ///         or `devTreasuryDestination` (`PK_EMERGENCY_ROTATE_DEV_DEST = 8`). Never permits
    ///         recovery-set changes, timelock changes, or registry upgrades!
    function proposeEmergencyRotation(
        uint8 kind,
        address targetContract,
        bytes40 newTag,
        bytes memory newDevDest,
        string memory reason,
        bytes memory signerIndices,
        bytes memory packedSigs
    ) external returns (uint64) {
        _r(initialized && genesisHash != bytes32(0));
        _r(recoveryThreshold > 0 && recoveryKeyCount > 0);
        _r(kind == PK_EMERGENCY_ROTATE_OP || kind == PK_EMERGENCY_ROTATE_DEV_DEST);
        _chkText(reason, 1, 512);

        bytes32 newRaw = bytes32(0);
        if (kind == PK_EMERGENCY_ROTATE_OP) {
            _r(targetContract != address(0) && tag40.verifyFor(newTag, targetContract));
            newRaw = bytes32(newTag);
            _r(newRaw != bytes32(0) && newDevDest.length == 0);
            if (targetContract == this.address) {
                _r(_findRecoveryTagIndex(newRaw) >= recoveryTagCount);
            }
        } else {
            _r(targetContract == address(0) && bytes32(newTag) == bytes32(0));
            _validateForts3Dest(newDevDest);
        }

        bytes32 payloadHash = sha3(
            abi.encodePacked(targetContract, bytes32(newTag), sha3(newDevDest), sha3(bytes(reason)))
        );
        uint64 nonce = proposalNonce;
        bytes32 digest = sha3(
            abi.encodePacked("fort:grexie:auth:v1:", chainId, genesisHash, this.address, kind, nonce, payloadHash)
        );
        _r(_verifyRecoveryQuorum(digest, signerIndices, packedSigs, true));

        proposalNonce = nonce + 1;
        uint64 id = proposalCount + 1;
        proposalCount = id;
        uint64 eta = block.timestamp + _emergencyTimelockMs();

        _pKind[id] = kind;
        _pState[id] = PS_PENDING;
        _pTarget[id] = targetContract;
        _pNewRaw[id] = newRaw;
        if (newDevDest.length > 0) {
            _pNewBytes[id] = newDevDest;
        }
        _pProposedAt[id] = block.timestamp;
        _pExecuteAfter[id] = eta;
        _pEmergency[id] = true;
        _pRecEpoch[id] = recoverySetEpoch;
        _pReason[id] = reason;

        emit AuthorityChangeProposed(id, kind, targetContract, newRaw, eta, true, reason);
        return id;
    }

    /// @notice Permissionless execution once a recovery-approved proposal's timelock has elapsed.
    function executeAuthorityChange(uint64 proposalId) external {
        _r(proposalId >= 1 && proposalId <= proposalCount);
        _r(_pState[proposalId] == PS_PENDING);
        _r(_pRecEpoch[proposalId] == recoverySetEpoch);
        _r(_pExecuteAfter[proposalId] > 0 && block.timestamp >= _pExecuteAfter[proposalId]);

        _pState[proposalId] = PS_EXECUTED;
        uint8 kind = _pKind[proposalId];
        address tgt = _pTarget[proposalId];
        bytes32 nr = _pNewRaw[proposalId];
        uint64 nextGlobal = globalEpoch + 1;
        globalEpoch = nextGlobal;
        uint64 reportedEpoch = nextGlobal;

        if (kind == PK_SET_ENTRY || kind == PK_EMERGENCY_ROTATE_OP) {
            if (tgt == this.address) {
                _r(_findRecoveryTagIndex(nr) >= recoveryTagCount);
            }
            _opRaw[tgt] = nr;
            _opHasEntry[tgt] = true;
            uint64 nextEp = _opEpoch[tgt] + 1;
            _opEpoch[tgt] = nextEp;
            reportedEpoch = nextEp;
        } else if (kind == PK_REMOVE_ENTRY) {
            _opRaw[tgt] = bytes32(0);
            _opHasEntry[tgt] = false;
            uint64 nextEp = _opEpoch[tgt] + 1;
            _opEpoch[tgt] = nextEp;
            reportedEpoch = nextEp;
        } else if (kind == PK_SET_DEFAULT_OP) {
            defaultOpRaw = nr;
        } else if (kind == PK_SET_DEV_DEST || kind == PK_EMERGENCY_ROTATE_DEV_DEST) {
            _devTreasuryDest = _pNewBytes[proposalId];
        } else if (kind == PK_ROTATE_RECOVERY) {
            recoverySetEpoch = recoverySetEpoch + 1;
            _applyRecoverySet(_pNewThreshold[proposalId], _pNewBytes[proposalId]);
            if (activeUpgradeProposalId != 0) {
                uint64 uid = activeUpgradeProposalId;
                _pState[uid] = PS_CANCELLED;
                activeUpgradeProposalId = 0;
                sstore(FIP1967_TIMELOCK_SLOT, bytes32(0));
                sstore(_upgradeEtaSlot(), bytes32(0));
                emit AuthorityChangeCancelled(uid, "recovery_set_rotated");
            }
        } else if (kind == PK_ROTATE_RECOVERY_TAGS) {
            _validateRecoveryTagSet(
                _pNewThreshold[proposalId],
                _pNewEmThreshold[proposalId],
                _pNewBytes[proposalId]
            );
            recoverySetEpoch = recoverySetEpoch + 1;
            _applyRecoveryTagSet(
                _pNewThreshold[proposalId],
                _pNewEmThreshold[proposalId],
                _pNewBytes[proposalId]
            );
            if (activeUpgradeProposalId != 0) {
                uint64 uid = activeUpgradeProposalId;
                _pState[uid] = PS_CANCELLED;
                activeUpgradeProposalId = 0;
                sstore(FIP1967_TIMELOCK_SLOT, bytes32(0));
                sstore(_upgradeEtaSlot(), bytes32(0));
                emit AuthorityChangeCancelled(uid, "recovery_tags_rotated");
            }
        } else if (kind == PK_UPGRADE_REGISTRY) {
            _r(activeUpgradeProposalId == proposalId);
            _r(sload(FIP1967_TIMELOCK_SLOT) == bytes32(tgt));
            _chkProxiable(tgt);
            _r(_codeHash(tgt) == _pCodeHash[proposalId]);
            sstore(FIP1967_IMPL_SLOT, bytes32(tgt));
            sstore(FIP1967_TIMELOCK_SLOT, bytes32(0));
            sstore(_upgradeEtaSlot(), bytes32(0));
            activeUpgradeProposalId = 0;
            emit Upgraded(bytes32(tgt));
        } else {
            _r(false);
        }

        emit AuthorityChangeExecuted(proposalId, kind, tgt, nr, reportedEpoch);
    }

    /// @notice Recovery-set-only cancellation of any pending proposal. Operational keys can NEVER
    ///         cancel or delay any recovery proposal.
    function cancelAuthorityChange(
        uint64 proposalId,
        string memory reason,
        bytes memory signerIndices,
        bytes memory packedSigs
    ) external {
        _r(proposalId >= 1 && proposalId <= proposalCount);
        uint8 st = _pState[proposalId];
        _r(st == PS_AWAITING_QUORUM || st == PS_PENDING);
        _chkText(reason, 1, 512);

        bytes32 digest = sha3(
            abi.encodePacked(
                "fort:grexie:auth:cancel:v1:",
                chainId,
                genesisHash,
                this.address,
                proposalId,
                sha3(bytes(reason))
            )
        );
        _r(_verifyRecoveryQuorum(digest, signerIndices, packedSigs, false));

        _pState[proposalId] = PS_CANCELLED;
        if (_pKind[proposalId] == PK_UPGRADE_REGISTRY && activeUpgradeProposalId == proposalId) {
            activeUpgradeProposalId = 0;
            sstore(FIP1967_TIMELOCK_SLOT, bytes32(0));
            sstore(_upgradeEtaSlot(), bytes32(0));
        }
        emit AuthorityChangeCancelled(proposalId, reason);
    }

    /// @notice Direct recovery-set cancellation helper callable by consuming contracts
    ///         (`FortitudeBugBountyProxy`, `FortitudeGrantsDAO`) to cancel operational actions.
    function verifyAndRecordRecoveryCancel(
        bytes32 actionDigest,
        bytes memory signerIndices,
        bytes memory packedSigs
    ) external returns (bool) {
        _r(initialized && genesisHash != bytes32(0) && actionDigest != bytes32(0));
        bytes32 callerAddr = bytes32(msg.sender);
        _r(callerAddr != bytes32(0));
        bytes32 digest = sha3(
            abi.encodePacked(
                "fort:grexie:auth:ext-cancel:v1:",
                chainId,
                genesisHash,
                this.address,
                callerAddr,
                actionDigest
            )
        );
        _r(!_usedRecoveryCancel[digest]);
        _r(_verifyRecoveryQuorum(digest, signerIndices, packedSigs, false));
        _usedRecoveryCancel[digest] = true;
        emit RecoveryExternalCancelAuthorized(address(callerAddr), actionDigest);
        return true;
    }

    // =========================================================================
    // 3b. Native Hardware-Backed Honeypot `tag40` Recovery Multisig
    //     - Normal (`30d` Mainnet / `1h` Maranaia): `recoveryTagThreshold`-of-`N` (`1`-of-`3`)
    //     - Emergency (`48h` Mainnet / `10m` Maranaia): `recoveryEmergencyThreshold`-of-`N` (`2`-of-`3`)
    // =========================================================================

    function proposeAuthorityChangeByTag(
        uint8 kind,
        address targetContract,
        bytes40 newTag,
        bytes memory newBytes,
        uint8 newNormalThreshold,
        uint8 newEmergencyThreshold,
        string memory reason
    ) external returns (uint64) {
        uint8 idx = _requireRecoveryTag();
        _r((kind >= PK_SET_ENTRY && kind <= PK_UPGRADE_REGISTRY) || kind == PK_ROTATE_RECOVERY_TAGS);
        _chkText(reason, 1, 512);

        bytes32 newRaw = bytes32(0);
        bytes32 codeHash = bytes32(0);

        if (kind == PK_SET_ENTRY) {
            _r(targetContract != address(0) && tag40.verifyFor(newTag, targetContract));
            newRaw = bytes32(newTag);
            _r(newRaw != bytes32(0) && newBytes.length == 0 && newNormalThreshold == 0 && newEmergencyThreshold == 0);
            if (targetContract == this.address) {
                _r(_findRecoveryTagIndex(newRaw) >= recoveryTagCount);
            }
        } else if (kind == PK_REMOVE_ENTRY) {
            _r(targetContract != address(0) && _opHasEntry[targetContract]);
            _r(bytes32(newTag) == bytes32(0) && newBytes.length == 0 && newNormalThreshold == 0 && newEmergencyThreshold == 0);
        } else if (kind == PK_SET_DEFAULT_OP) {
            _r(targetContract == address(0) && newBytes.length == 0 && newNormalThreshold == 0 && newEmergencyThreshold == 0);
            newRaw = bytes32(newTag);
            _r(newRaw != bytes32(0));
        } else if (kind == PK_SET_DEV_DEST) {
            _r(targetContract == address(0) && bytes32(newTag) == bytes32(0) && newNormalThreshold == 0 && newEmergencyThreshold == 0);
            _validateForts3Dest(newBytes);
        } else if (kind == PK_ROTATE_RECOVERY) {
            _r(targetContract == address(0) && bytes32(newTag) == bytes32(0) && newEmergencyThreshold == 0);
            _validateRecoverySet(newNormalThreshold, newBytes);
        } else if (kind == PK_ROTATE_RECOVERY_TAGS) {
            _r(targetContract == address(0) && bytes32(newTag) == bytes32(0));
            _validateRecoveryTagSet(newNormalThreshold, newEmergencyThreshold, newBytes);
        } else if (kind == PK_UPGRADE_REGISTRY) {
            _r(activeUpgradeProposalId == 0);
            _r(targetContract != address(0) && targetContract != this.address);
            _r(bytes32(targetContract) != sload(FIP1967_IMPL_SLOT));
            _r(bytes32(newTag) == bytes32(0) && newBytes.length == 0 && newNormalThreshold == 0 && newEmergencyThreshold == 0);
            _chkProxiable(targetContract);
            codeHash = _codeHash(targetContract);
        }

        proposalNonce = proposalNonce + 1;
        uint64 id = proposalCount + 1;
        proposalCount = id;
        uint8 req = recoveryTagThreshold;
        bool reached = req <= 1;
        uint64 eta = reached ? (block.timestamp + _normalTimelockMs()) : 0;

        _pKind[id] = kind;
        _pState[id] = reached ? PS_PENDING : PS_AWAITING_QUORUM;
        _pTarget[id] = targetContract;
        _pNewRaw[id] = newRaw;
        if (newBytes.length > 0) {
            _pNewBytes[id] = newBytes;
        }
        _pNewThreshold[id] = newNormalThreshold;
        _pNewEmThreshold[id] = newEmergencyThreshold;
        _pCodeHash[id] = codeHash;
        _pProposedAt[id] = block.timestamp;
        _pExecuteAfter[id] = eta;
        _pEmergency[id] = false;
        _pRecEpoch[id] = recoverySetEpoch;
        _pReason[id] = reason;
        _pApprovalMask[id] = uint256(1) << idx;
        _pApprovalCount[id] = 1;
        _pRequiredApprovals[id] = req;

        if (reached && kind == PK_UPGRADE_REGISTRY) {
            activeUpgradeProposalId = id;
            sstore(FIP1967_TIMELOCK_SLOT, bytes32(targetContract));
            sstore(_upgradeEtaSlot(), bytes32(uint256(eta)));
        }

        emit AuthorityChangeProposed(id, kind, targetContract, newRaw, eta, false, reason);
        emit AuthorityChangeApproved(id, idx, 1, req);
        if (reached) {
            emit AuthorityChangeQuorumReached(id, eta);
        }
        return id;
    }

    function proposeEmergencyRotationByTag(
        uint8 kind,
        address targetContract,
        bytes40 newTag,
        bytes memory newDevDest,
        string memory reason
    ) external returns (uint64) {
        uint8 idx = _requireRecoveryTag();
        _r(kind == PK_EMERGENCY_ROTATE_OP || kind == PK_EMERGENCY_ROTATE_DEV_DEST);
        _chkText(reason, 1, 512);

        bytes32 newRaw = bytes32(0);
        if (kind == PK_EMERGENCY_ROTATE_OP) {
            _r(targetContract != address(0) && tag40.verifyFor(newTag, targetContract));
            newRaw = bytes32(newTag);
            _r(newRaw != bytes32(0) && newDevDest.length == 0);
            if (targetContract == this.address) {
                _r(_findRecoveryTagIndex(newRaw) >= recoveryTagCount);
            }
        } else {
            _r(targetContract == address(0) && bytes32(newTag) == bytes32(0));
            _validateForts3Dest(newDevDest);
        }

        proposalNonce = proposalNonce + 1;
        uint64 id = proposalCount + 1;
        proposalCount = id;
        uint8 req = recoveryEmergencyThreshold;
        bool reached = req <= 1;
        uint64 eta = reached ? (block.timestamp + _emergencyTimelockMs()) : 0;

        _pKind[id] = kind;
        _pState[id] = reached ? PS_PENDING : PS_AWAITING_QUORUM;
        _pTarget[id] = targetContract;
        _pNewRaw[id] = newRaw;
        if (newDevDest.length > 0) {
            _pNewBytes[id] = newDevDest;
        }
        _pProposedAt[id] = block.timestamp;
        _pExecuteAfter[id] = eta;
        _pEmergency[id] = true;
        _pRecEpoch[id] = recoverySetEpoch;
        _pReason[id] = reason;
        _pApprovalMask[id] = uint256(1) << idx;
        _pApprovalCount[id] = 1;
        _pRequiredApprovals[id] = req;

        emit AuthorityChangeProposed(id, kind, targetContract, newRaw, eta, true, reason);
        emit AuthorityChangeApproved(id, idx, 1, req);
        if (reached) {
            emit AuthorityChangeQuorumReached(id, eta);
        }
        return id;
    }

    function approveAuthorityChangeByTag(uint64 proposalId) external {
        uint8 idx = _requireRecoveryTag();
        _r(proposalId >= 1 && proposalId <= proposalCount);
        uint8 st = _pState[proposalId];
        _r((st == PS_AWAITING_QUORUM || st == PS_PENDING) && _pRecEpoch[proposalId] == recoverySetEpoch);

        uint256 bit = uint256(1) << idx;
        uint256 mask = _pApprovalMask[proposalId];
        _r((mask & bit) == 0);

        uint8 nextCnt = _pApprovalCount[proposalId] + 1;
        uint8 req = _pRequiredApprovals[proposalId];
        _pApprovalMask[proposalId] = mask | bit;
        _pApprovalCount[proposalId] = nextCnt;
        emit AuthorityChangeApproved(proposalId, idx, nextCnt, req);

        if (st == PS_AWAITING_QUORUM && nextCnt >= req) {
            uint64 eta = block.timestamp + (_pEmergency[proposalId] ? _emergencyTimelockMs() : _normalTimelockMs());
            _pState[proposalId] = PS_PENDING;
            _pExecuteAfter[proposalId] = eta;
            if (_pKind[proposalId] == PK_UPGRADE_REGISTRY) {
                _r(activeUpgradeProposalId == 0);
                address tgt = _pTarget[proposalId];
                _chkProxiable(tgt);
                _r(_codeHash(tgt) == _pCodeHash[proposalId]);
                activeUpgradeProposalId = proposalId;
                sstore(FIP1967_TIMELOCK_SLOT, bytes32(tgt));
                sstore(_upgradeEtaSlot(), bytes32(uint256(eta)));
            }
            emit AuthorityChangeQuorumReached(proposalId, eta);
        }
    }

    function cancelAuthorityChangeByTag(uint64 proposalId, string memory reason) external {
        uint8 idx = _requireRecoveryTag();
        _r(proposalId >= 1 && proposalId <= proposalCount);
        uint8 st = _pState[proposalId];
        _r(st == PS_AWAITING_QUORUM || st == PS_PENDING);
        _chkText(reason, 1, 512);

        uint256 bit = uint256(1) << idx;
        uint256 cmask = _pCancelMask[proposalId];
        _r((cmask & bit) == 0);

        uint8 nextCancel = _pCancelCount[proposalId] + 1;
        _pCancelMask[proposalId] = cmask | bit;
        _pCancelCount[proposalId] = nextCancel;

        uint8 reqCancels = (
            _pApprovalCount[proposalId] >= recoveryEmergencyThreshold ||
            _pRequiredApprovals[proposalId] >= recoveryEmergencyThreshold
        ) ? recoveryEmergencyThreshold : 1;

        emit AuthorityChangeCancelVoted(proposalId, idx, nextCancel, reqCancels);

        if (nextCancel >= reqCancels) {
            _pState[proposalId] = PS_CANCELLED;
            if (_pKind[proposalId] == PK_UPGRADE_REGISTRY && activeUpgradeProposalId == proposalId) {
                activeUpgradeProposalId = 0;
                sstore(FIP1967_TIMELOCK_SLOT, bytes32(0));
                sstore(_upgradeEtaSlot(), bytes32(0));
            }
            emit AuthorityChangeCancelled(proposalId, reason);
        }
    }

    /// @notice Authorizes one-time external cancellation of an operational action in a consuming
    ///         contract (`FortitudeBugBountyProxy` or `FortitudeGrantsDAO`) from a pinned recovery passkey.
    function authorizeExternalCancelByTag(address consumerContract, bytes32 actionDigest) external {
        uint8 idx = _requireRecoveryTag();
        _r(consumerContract != address(0) && actionDigest != bytes32(0));
        bytes32 k = _tcKey(consumerContract, actionDigest);
        _authTagCancel[k] = true;
        emit ExternalCancelAuthorizedByTag(consumerContract, actionDigest, idx);
    }

    /// @notice Consumes a prior `authorizeExternalCancelByTag` authorization for `msg.sender`.
    function consumeExternalCancelByTag(bytes32 actionDigest) external returns (bool) {
        bytes32 callerAddr = bytes32(msg.sender);
        _r(initialized && genesisHash != bytes32(0) && callerAddr != bytes32(0) && actionDigest != bytes32(0));
        bytes32 k = _tcKey(address(callerAddr), actionDigest);
        _r(_authTagCancel[k]);
        _authTagCancel[k] = false;
        emit RecoveryExternalCancelAuthorized(address(callerAddr), actionDigest);
        return true;
    }

    // =========================================================================
    // 4. Internal Verification & Validation Helpers
    // =========================================================================

    function _normalTimelockMs() internal view returns (uint64) {
        return chainId == 4134 ? MAINNET_NORMAL_TIMELOCK_MS : TESTNET_NORMAL_TIMELOCK_MS;
    }

    function _emergencyTimelockMs() internal view returns (uint64) {
        return chainId == 4134 ? MAINNET_EMERGENCY_TIMELOCK_MS : TESTNET_EMERGENCY_TIMELOCK_MS;
    }

    function _verifyRecoveryQuorum(
        bytes32 digest,
        bytes memory signerIndices,
        bytes memory packedSigs,
        bool requireFullQuorum
    ) internal view returns (bool) {
        uint8 n = recoveryKeyCount;
        uint8 m = recoveryThreshold;
        if (n == 0 || m == 0 || m > n) return false;
        uint64 cnt = signerIndices.length;
        uint64 needed = requireFullQuorum ? uint64(n) : uint64(m);
        if (cnt < needed || cnt > uint64(n)) return false;
        if (packedSigs.length != cnt * 3309) return false;

        uint256 seenMask = 0;
        bytes memory msgBytes = abi.encodePacked(digest);
        uint64 i = 0;
        while (i < cnt) {
            uint8 idx = uint8(signerIndices[i]);
            if (idx >= n) return false;
            uint256 bit = uint256(1) << idx;
            if ((seenMask & bit) != 0) return false;
            seenMask = seenMask | bit;

            bytes memory pk = _recKeys[idx];
            if (pk.length != 1952) return false;
            bytes memory sig = _slice(packedSigs, i * 3309, 3309);
            if (!crypto.verifyMlDsa65(pk, msgBytes, sig)) return false;
            i = i + 1;
        }
        return true;
    }

    function _validateRecoverySet(uint8 threshold, bytes memory packedKeys) internal pure {
        uint64 klen = packedKeys.length;
        if (threshold == 0) {
            _r(klen == 0);
            return;
        }
        _r(klen > 0 && (klen % 1952) == 0);
        uint64 n = klen / 1952;
        _r(n <= 15 && uint64(threshold) >= 1 && uint64(threshold) <= n);

        // Enforce all N recovery pubkeys are strictly distinct (O(N^2), N <= 15).
        bytes32[] memory hashes = new bytes32[](n);
        uint64 i = 0;
        while (i < n) {
            bytes32 h = sha3(_slice(packedKeys, i * 1952, 1952));
            uint64 j = 0;
            while (j < i) {
                _r(hashes[j] != h);
                j = j + 1;
            }
            hashes[i] = h;
            i = i + 1;
        }
    }

    function _applyRecoverySet(uint8 threshold, bytes memory packedKeys) internal {
        uint8 oldN = recoveryKeyCount;
        uint8 c = 0;
        while (c < oldN) {
            _recKeys[c] = "";
            c = c + 1;
        }
        uint8 n = uint8(packedKeys.length / 1952);
        recoveryThreshold = threshold;
        recoveryKeyCount = n;
        uint8 i = 0;
        while (i < n) {
            _recKeys[i] = _slice(packedKeys, uint64(i) * 1952, 1952);
            i = i + 1;
        }
    }

    function _tcKey(address consumerContract, bytes32 actionDigest) internal pure returns (bytes32) {
        return sha3(abi.encodePacked("tc:", consumerContract, actionDigest));
    }

    function _findRecoveryTagIndex(bytes32 raw) internal view returns (uint8) {
        if (raw == bytes32(0)) return 255;
        uint8 n = recoveryTagCount;
        uint8 i = 0;
        while (i < n) {
            if (_recTags[i] == raw) return i;
            i = i + 1;
        }
        return 255;
    }

    function _requireRecoveryTag() internal view returns (uint8) {
        _r(initialized && genesisHash != bytes32(0));
        _r(recoveryTagCount > 0 && recoveryTagThreshold > 0);
        bytes40 caller = bytes40(msg.sender);
        _r(tag40.verifyFor(caller, this.address));
        uint8 idx = _findRecoveryTagIndex(bytes32(caller));
        _r(idx < recoveryTagCount);
        return idx;
    }

    function _validateRecoveryTagSet(
        uint8 normalThreshold,
        uint8 emergencyThreshold,
        bytes memory packedTags
    ) internal view {
        uint64 tlen = packedTags.length;
        if (normalThreshold == 0) {
            _r(emergencyThreshold == 0 && tlen == 0);
            return;
        }
        _r(tlen > 0 && (tlen % 40) == 0);
        uint64 n = tlen / 40;
        _r(n <= 15 && uint64(normalThreshold) >= 1 && normalThreshold <= emergencyThreshold && uint64(emergencyThreshold) <= n);

        bytes32 opSelf = _opRaw[this.address];
        bytes32[] memory raws = new bytes32[](n);
        uint64 i = 0;
        while (i < n) {
            bytes40 t = bytes40(_slice(packedTags, i * 40, 40));
            _r(tag40.verifyFor(t, this.address));
            bytes32 raw = bytes32(t);
            _r(raw != bytes32(0) && raw != opSelf);
            uint64 j = 0;
            while (j < i) {
                _r(raws[j] != raw);
                j = j + 1;
            }
            raws[i] = raw;
            i = i + 1;
        }
    }

    function _applyRecoveryTagSet(
        uint8 normalThreshold,
        uint8 emergencyThreshold,
        bytes memory packedTags
    ) internal {
        uint8 oldN = recoveryTagCount;
        uint8 c = 0;
        while (c < oldN) {
            _recTags[c] = bytes32(0);
            c = c + 1;
        }
        uint8 n = uint8(packedTags.length / 40);
        recoveryTagThreshold = normalThreshold;
        recoveryEmergencyThreshold = emergencyThreshold;
        recoveryTagCount = n;
        uint8 i = 0;
        while (i < n) {
            bytes40 t = bytes40(_slice(packedTags, uint64(i) * 40, 40));
            _recTags[i] = bytes32(t);
            i = i + 1;
        }
    }

    function _validateForts3Dest(bytes memory d) internal pure {
        _r(d.length == 1601 && uint8(d[32]) == 2);
        bool nonzero = false;
        uint64 i = 0;
        while (i < 32) {
            uint32 le = uint32(uint8(d[i]))
                | (uint32(uint8(d[i + 1])) << 8)
                | (uint32(uint8(d[i + 2])) << 16)
                | (uint32(uint8(d[i + 3])) << 24);
            _r(le < 2130706433);
            if (le != 0) nonzero = true;
            i = i + 4;
        }
        _r(nonzero);
        uint64 j = 33;
        while (j < 1569) {
            uint16 b0 = uint16(uint8(d[j]));
            uint16 b1 = uint16(uint8(d[j + 1]));
            uint16 b2 = uint16(uint8(d[j + 2]));
            uint16 c0 = b0 | ((b1 & 0x0f) << 8);
            uint16 c1 = (b1 >> 4) | (b2 << 4);
            _r(c0 < 3329 && c1 < 3329);
            j = j + 3;
        }
    }

    function _chkProxiable(address impl) internal view {
        _r(impl != address(0) && impl != this.address);
        bytes memory rt = staticCall(impl, abi.encodeWithSelector(IRegistryProxiable.proxiableUUID.selector));
        _r(rt.length == 32 && abi.decode(rt, (bytes32)) == FIP1967_IMPL_SLOT);
    }

    function _codeHash(address target) internal view returns (bytes32) {
        bytes memory rt = staticCall(_l1(), abi.encodePacked("FORTCODE", bytes32(target)));
        _r(rt.length == 32);
        bytes32 h = abi.decode(rt, (bytes32));
        _r(h != bytes32(0));
        return h;
    }

    function _chkText(string memory s, uint64 minLen, uint64 maxLen) internal pure {
        bytes memory b = bytes(s);
        uint64 len = b.length;
        _r(len >= minLen && len <= maxLen);
        bool nonWs = false;
        uint64 i = 0;
        while (i < len) {
            uint8 c = uint8(b[i]);
            _r((c >= 32 && c != 127) || c == 9 || c == 10 || c == 13);
            if (c != 32 && c != 9 && c != 10 && c != 13) nonWs = true;
            i = i + 1;
        }
        _r(nonWs);
    }

    function _slice(bytes memory src, uint64 start, uint64 len) internal pure returns (bytes memory) {
        _r(start + len <= src.length);
        bytes memory out = new bytes(len);
        uint64 i = 0;
        while (i < len) {
            out[i] = src[start + i];
            i = i + 1;
        }
        return out;
    }
}
