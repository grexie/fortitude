// SPDX-License-Identifier: Apache-2.0
pragma forlica ^0.9.0;

interface IBountyImplProxiable {
    function proxiableUUID() external view returns (bytes32);
}

interface IGrexieAuthorityRegistry {
    function isOperational(bytes40 contractTag, bytes40 caller) external view returns (bool);
    function authorityEpochOf(bytes40 contractTag) external view returns (uint64);
    function verifyAndRecordRecoveryCancel(
        bytes32 actionDigest,
        bytes memory signerIndices,
        bytes memory packedSigs
    ) external returns (bool);
    function consumeExternalCancelByTag(bytes32 actionDigest) external returns (bool);
}

/// @title FortitudeBugBountyPayout (`FIP-120`, `v0.9.5` / Protocol V18)
/// @notice Upgradeable bug bounty treasury implementation behind `FortitudeBugBountyProxy`:
///         - Funded by Protocol V18 host-enforced **30% Pool 3 split** (`2,100,000 FORT` lifetime:
///           `210,000 FORT` at Block 0 split 50/50 into `105,000 FORT` pre-mainnet + `105,000 FORT`
///           post-mainnet buckets, plus `94,500 FORT/yr` linear vesting directly into post-mainnet,
///           and permissionless voluntary `topUpPostMainnet()` deposits).
///         - Reads `GrexieAuthorityRegistryProxy` LIVE via `staticCall` (`isOperational` +
///           `authorityEpochOf`) on every privileged call — NEVER caches Grexie Treasury address,
///           fails closed on registry failure, and protects its immutable registry pointer in host-guarded
///           `BOUNTY_REGISTRY_SLOT`.
///         - Pre-mainnet import ("flick the switch") via `importPreMainnetAnchors` (BlockTSA SHA-512
///           digests + SHA3-256 Fortitude Merkle roots + optional award commitments) + one-time
///           irreversible `finalizePreMainnetImport`, plus post-mainnet `anchorReports`.
///         - Unified ML-DSA-65 backend signatures + researcher ML-DSA-65 `amendPayee`.
///         - Two-approval payout lifecycle (`schedulePayout` -> `authorizeBatch` -> `publishPayout`
///           -> `claimPayout`) with `7d` Mainnet / `10m` Maranaia queued payout timelock, `30d`
///           pending expiry, FIP-119 4-field disclosure + commitment opening before claim, severity
///           bands up to `5,000 FORT` Critical with ZERO rolling or per-claimant caps, versioned
///           reward tables (`30d` Mainnet / `1h` Maranaia), Treasury-only upgrades (`30d`/`1h`, ZERO
///           DAO/G1/public veto), pre-mainnet rollover (earlier of all resolved or 180d preserving
///           reserved funds), and `7d`/`10m` backend key rotation.
contract FortitudeBugBountyPayout {
    // --- Severities ---
    uint8 private constant SEV_INFO = 1;
    uint8 private constant SEV_LOW = 2;
    uint8 private constant SEV_MEDIUM = 3;
    uint8 private constant SEV_HIGH = 4;
    uint8 private constant SEV_CRITICAL = 5;

    // --- Payout States ---
    uint8 private constant PO_PENDING = 1;
    uint8 private constant PO_QUEUED = 2;
    uint8 private constant PO_CLAIMED = 3;
    uint8 private constant PO_CANCELLED = 4;
    uint8 private constant PO_EXPIRED = 5;

    // --- Locked Timelock Constants ---
    uint64 private constant MAINNET_LONG_TL_MS = 2592000000;   // 30d
    uint64 private constant TESTNET_LONG_TL_MS = 3600000;      // 1h
    uint64 private constant MAINNET_SHORT_TL_MS = 604800000;   // 7d
    uint64 private constant TESTNET_SHORT_TL_MS = 600000;      // 10m
    uint64 private constant PENDING_EXPIRY_MS = 2592000000;    // 30d
    uint64 private constant ROLLOVER_180D_MS = 15552000000;    // 180d

    uint128 private constant FORT = 1000000000000000000;
    uint128 private constant MAX_PRE_MAINNET_TIP_FORT = 10000000000000000000000;  // 10,000 FORT
    uint128 private constant MAX_POST_MAINNET_TIP_FORT = 5000000000000000000000;  // 5,000 FORT

    // =========================================================================
    // Persistent Proxy Storage
    // =========================================================================
    uint64 public chainId;
    bytes32 public genesisHash;
    uint64 public genesisMs;
    address public daoProxy;

    uint128 public preMainnetBalance;
    uint128 public postMainnetBalance;
    uint128 public preMainnetReserved;
    uint128 public postMainnetReserved;
    uint128 private _trackedCustody;
    uint128 public totalPaid;
    uint128 public totalVestingCredited;
    uint128 public totalTopUps;

    bytes public backendPubKey;
    uint64 public rewardTableVersion;

    // --- Pre-Mainnet Import & Rollover ---
    bool public preMainnetImportFinalized;
    bool public preMainnetRolledOver;
    uint32 public preMainnetTotalReports;
    uint64 public preMainnetImportNonce;
    uint64 public preMainnetAnchorCount;
    uint64 public preMainnetAnchoredReports;
    uint64 public resolvedPreMainnetReports;
    string public preMainnetManifestUrl;
    bytes32 public preMainnetManifestHash;

    // --- Post-Mainnet Anchoring ---
    uint64 public postMainnetAnchorNonce;
    uint64 public postMainnetAnchorCount;
    uint64 public postMainnetAnchoredReports;

    // --- Anchors ---
    mapping(bytes32 => bool) private _ancExists;
    mapping(bytes32 => bool) private _ancIsPre;
    mapping(bytes32 => uint64) private _ancTs;
    mapping(bytes32 => uint32) private _ancCount;
    mapping(bytes32 => uint64) private _ancRtVer;
    mapping(bytes32 => bytes) private _ancBlockTsa;
    mapping(bytes32 => bytes32) private _ancAwardCm;

    // --- Reward Tables: key = sha3("rt:", ver, isPre?1:0, severity) ---
    mapping(bytes32 => uint128) private _rtMin;
    mapping(bytes32 => uint128) private _rtMax;

    // --- Pending Reward Table Change ---
    bool public pendingRewardTableActive;
    uint64 public pendingRewardTableEta;
    uint64 private _pendRtEpoch;
    bytes private _pendRtBands;

    // --- Pending Proxy Upgrade ---
    bool public pendingUpgradeActive;
    address public pendingUpgradeImpl;
    bytes32 public pendingUpgradeCodeHash;
    uint64 public pendingUpgradeEta;
    uint32 public pendingUpgradeLayoutVersion;
    uint64 private _pendUpgEpoch;

    // --- Pending Backend Key Rotation ---
    bool public pendingBackendKeyActive;
    uint64 public pendingBackendKeyEta;
    uint64 private _pendBkEpoch;
    bytes private _pendBkKey;

    // --- Researcher ML-DSA-65 Payee Amendments (keyed by (reportCm, amendKeyHash)) ---
    mapping(bytes32 => bytes32) private _amendPayee;
    mapping(bytes32 => uint64) private _amendSeq;

    // --- Pre-Mainnet Resolution Tracking ---
    mapping(bytes32 => bool) private _preResolved;
    mapping(bytes32 => uint8) private _preResKind;

    // --- Payouts ---
    uint64 public payoutCount;
    uint64 public nextBatchNonce;
    mapping(bytes32 => bool) private _reportPaid;
    mapping(bytes32 => uint64) private _reportActivePayout;
    mapping(bytes32 => bytes32) private _repInitPayee;
    mapping(bytes32 => bytes32) private _repAmendKeyHash;

    // --- Discretionary Contributor Tips ---
    uint64 public tipCount;
    uint64 public nextTipBatchNonce;
    mapping(uint64 => bool) private _usedTipNonce;
    mapping(uint64 => uint8) private _tipState;
    mapping(uint64 => uint8) private _tipBucket;
    mapping(uint64 => uint128) private _tipAmount;
    mapping(uint64 => bytes32) private _tipReport;
    mapping(uint64 => bytes32) private _tipRecipient;
    mapping(uint64 => uint64) private _tipExpiresAt;
    mapping(uint64 => uint64) private _tipExecuteAfter;
    mapping(uint64 => string) private _tipName;
    mapping(uint64 => string) private _tipReason;
    mapping(uint64 => string) private _tipUrl;
    mapping(uint64 => bytes32) private _tipRatHash;

    mapping(uint64 => uint8) private _poState;
    mapping(uint64 => bool) private _poIsPre;
    mapping(uint64 => uint8) private _poSeverity;
    mapping(uint64 => uint128) private _poAmount;
    mapping(uint64 => bytes32) private _poAnchor;
    mapping(uint64 => bytes32) private _poReport;
    mapping(uint64 => bytes32) private _poContentCm;
    mapping(uint64 => bytes32) private _poInitPayeeCm;
    mapping(uint64 => bytes32) private _poAmendKeyHash;
    mapping(uint64 => bytes32) private _poSchedPayeeCm;
    mapping(uint64 => uint64) private _poCreatedAt;
    mapping(uint64 => uint64) private _poExpiresAt;
    mapping(uint64 => uint64) private _poExecuteAfter;
    mapping(uint64 => bool) private _poPublished;
    mapping(uint64 => string) private _poName;
    mapping(uint64 => string) private _poReason;
    mapping(uint64 => string) private _poUrl;
    mapping(uint64 => bytes32) private _poRatHash;
    mapping(uint64 => string) private _poFixRef;

    bool private _entered;

    // --- Events ---
    event BountyToppedUp(address indexed caller, uint8 bucket, uint128 amount, bool fromDao);
    event BountyVestingSynced(uint128 credited);
    event BountyTipPending(
        uint64 indexed tipId,
        bytes32 indexed reportCommitment,
        bytes32 indexed recipientCommitment,
        uint8 bucket,
        uint128 amount,
        uint64 expiresAt,
        string recipientName,
        string reason,
        string rationaleUrl,
        bytes32 rationaleHash
    );
    event BountyTipQueued(
        uint64 indexed tipId,
        bytes32 indexed recipientCommitment,
        uint128 amount,
        uint64 executeAfter,
        uint64 batchNonce
    );
    event BountyTipCancelled(uint64 indexed tipId, string reason);
    event BountyTipExpired(uint64 indexed tipId);
    event BountyTipClaimed(
        uint64 indexed tipId,
        bytes32 indexed recipientCommitment,
        uint8 bucket,
        uint128 amount
    );
    event PreMainnetAnchorImported(
        bytes32 indexed root,
        uint64 timestampMs,
        uint32 count,
        bytes32 blocktsaSha3,
        bytes32 awardCommitment
    );
    event PreMainnetImportFinalized(uint32 totalReports, string manifestUrl, bytes32 manifestHash);
    event ReportsAnchored(bytes32 indexed root, uint32 count, uint64 timestampMs, uint64 rewardTableVersion);
    event PayeeAmended(
        bytes32 indexed reportCommitment,
        bytes32 indexed amendmentKeyHash,
        bytes32 newPayeeCommitment,
        uint64 seq
    );
    event PayoutPending(
        uint64 indexed payoutId,
        bytes32 indexed anchorRoot,
        bytes32 indexed reportCommitment,
        bool isPreMainnet,
        uint8 severity,
        uint128 amount,
        bytes32 payeeCommitment,
        uint64 expiresAt
    );
    event PayoutQueued(
        uint64 indexed payoutId,
        bytes32 indexed reportCommitment,
        uint128 amount,
        uint64 executeAfter,
        uint64 batchNonce
    );
    event PayoutCancelled(uint64 indexed payoutId, string reason);
    event PayoutExpired(uint64 indexed payoutId);
    event BountyPublished(
        uint64 indexed payoutId,
        bytes32 indexed reportCommitment,
        uint8 severity,
        uint128 amount,
        string recipientName,
        string reason,
        string rationaleUrl,
        bytes32 rationaleHash,
        string fixReference
    );
    event PayoutClaimed(
        uint64 indexed payoutId,
        bytes32 indexed reportCommitment,
        uint128 amount,
        bool isPreMainnet
    );
    event BountyRewardTableScheduled(uint64 indexed nextVersion, uint64 executeAfter, bytes32 bandsHash);
    event BountyRewardTableRevoked(uint64 indexed targetVersion, string reason);
    event BountyRewardTableActivated(uint64 indexed version);
    event BountyUpgradeScheduled(
        address indexed newImpl,
        bytes32 codeHash,
        uint64 executeAfter,
        uint32 layoutVersion,
        string sourceUrl,
        string summary,
        string auditUrl
    );
    event BountyUpgradeRevoked(address indexed newImpl, string reason);
    event BountyUpgraded(address indexed newImpl, bytes32 codeHash, uint32 layoutVersion);
    event BackendKeyRotationScheduled(bytes32 indexed newKeyHash, uint64 executeAfter);
    event BackendKeyRotationCancelled(string reason);
    event BackendKeyRotated(bytes32 indexed newKeyHash);
    event PreMainnetReportClosed(bytes32 indexed reportCommitment, uint8 resolutionKind, uint64 totalResolved);
    event BountyPreMainnetRollover(uint128 movedToPostMainnet, uint128 preservedReserved, uint64 timestampMs);

    modifier nonReentrant() {
        _r(!_entered);
        _entered = true;
        _;
        _entered = false;
    }

    function _r(bool ok) internal pure {
        require(ok, "FBB");
    }

    function _l1() internal pure returns (address) {
        return address(bytes32(0x06e1b3bcad723b6dc1ac0fdd62184577f3996f9c8144bb19e163c2ea8317b627));
    }

    function _regSlot() internal pure returns (bytes32) {
        return sha3("fort:proxy:bounty-registry:v1:");
    }

    function _upgradeEtaSlot() internal pure returns (bytes32) {
        return sha3("fort:proxy:upgrade-eta:v1:");
    }

    constructor(uint64 _lockMode) {
        if (_lockMode == 0) {
            _r(sload(FIP1967_IMPL_SLOT) == bytes32(0) && chainId == 0);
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

    function authorityRegistry() public view returns (address) {
        return address(sload(_regSlot()));
    }

    // =========================================================================
    // 1. Block-0 Initialization & Custody Sync
    // =========================================================================

    function initProxyCore(
        uint64 _chainId,
        address _registry,
        address _daoProxy,
        uint64 _genesisMs,
        uint128 _preMainnetInit,
        uint128 _postMainnetInit,
        bytes memory _backendPubKey
    ) external {
        _r(sload(FIP1967_IMPL_SLOT) != bytes32(0) && sload(FIP1967_ADMIN_SLOT) == bytes32(this.address));
        _r(chainId == 0 && _chainId != 0 && _registry != address(0) && _backendPubKey.length == 1952);
        uint128 totInit = _preMainnetInit + _postMainnetInit;
        (uint128 cTot, , ) = custody.balances();
        _r(cTot >= totInit);

        sstore(_regSlot(), bytes32(_registry));
        chainId = _chainId;
        daoProxy = _daoProxy != address(0) ? _daoProxy : _defaultDaoForChain(_chainId);
        genesisMs = _genesisMs;
        preMainnetBalance = _preMainnetInit;
        postMainnetBalance = _postMainnetInit;
        _trackedCustody = totInit;
        backendPubKey = _backendPubKey;
        rewardTableVersion = 0;

        // Reward Table v0 — Pre-Mainnet
        _setBand(0, true, SEV_INFO, 10 * FORT, 20 * FORT);
        _setBand(0, true, SEV_LOW, 40 * FORT, 150 * FORT);
        _setBand(0, true, SEV_MEDIUM, 200 * FORT, 600 * FORT);
        _setBand(0, true, SEV_HIGH, 800 * FORT, 2000 * FORT);
        _setBand(0, true, SEV_CRITICAL, 2500 * FORT, 5000 * FORT);

        // Reward Table v0 — Post-Mainnet
        _setBand(0, false, SEV_INFO, 0, 0);
        _setBand(0, false, SEV_LOW, 20 * FORT, 75 * FORT);
        _setBand(0, false, SEV_MEDIUM, 100 * FORT, 300 * FORT);
        _setBand(0, false, SEV_HIGH, 800 * FORT, 2000 * FORT);
        _setBand(0, false, SEV_CRITICAL, 2500 * FORT, 5000 * FORT);
    }

    function initWithGenesis(bytes32 _genesisHash) external {
        _r(chainId != 0 && genesisHash == bytes32(0) && _genesisHash != bytes32(0));
        _requireTreasury();
        genesisHash = _genesisHash;
    }

    receive() external payable nonReentrant {
        _syncCustodyDelta();
        uint128 v = custody.accept();
        _r(v > 0);
        postMainnetBalance = postMainnetBalance + v;
        _trackedCustody = _trackedCustody + v;
        totalTopUps = totalTopUps + v;
        bool fromDao = (daoProxy != address(0) && bytes32(msg.sender) == bytes32(daoProxy));
        emit BountyToppedUp(address(bytes32(msg.sender)), 1, v, fromDao);
    }

    function topUpPostMainnet() external nonReentrant returns (uint128) {
        _syncCustodyDelta();
        uint128 v = custody.accept();
        _r(v > 0);
        postMainnetBalance = postMainnetBalance + v;
        _trackedCustody = _trackedCustody + v;
        totalTopUps = totalTopUps + v;
        bool fromDao = (daoProxy != address(0) && bytes32(msg.sender) == bytes32(daoProxy));
        emit BountyToppedUp(address(bytes32(msg.sender)), 1, v, fromDao);
        return v;
    }

    /// @notice Accepts native FORT top-ups from Fortitude Grants DAO (or permissionless callers
    ///         for `bucket == 1` post-mainnet). `bucket == 0` (pre-mainnet) is restricted to
    ///         `daoProxy` and strictly forbidden once `preMainnetRolledOver == true`.
    ///         This contract has ZERO outflow path back to the DAO!
    function topUpFromDao(uint8 bucket) external nonReentrant returns (uint128) {
        _syncCustodyDelta();
        _r(bucket <= 1);
        bool fromDao = (daoProxy != address(0) && bytes32(msg.sender) == bytes32(daoProxy));
        if (bucket == 0) {
            _r(fromDao && !preMainnetRolledOver);
        }
        uint128 v = custody.accept();
        _r(v > 0);
        if (bucket == 0) {
            preMainnetBalance = preMainnetBalance + v;
        } else {
            postMainnetBalance = postMainnetBalance + v;
        }
        _trackedCustody = _trackedCustody + v;
        totalTopUps = totalTopUps + v;
        emit BountyToppedUp(address(bytes32(msg.sender)), bucket, v, fromDao);
        return v;
    }

    /// @notice Permissionlessly pulls newly vested Role 3 `30%` bounty share directly from the
    ///         protocol host (`FORT101V(3)`) without touching Grants DAO code, crediting
    ///         `postMainnetBalance`.
    function syncBountyVesting() external nonReentrant returns (uint128) {
        uint128 beforeTracked = _trackedCustody;
        callContract(_l1(), abi.encodePacked("FORT101V", uint8(3)), 0);
        _syncCustodyDelta();
        uint128 delta = _trackedCustody - beforeTracked;
        if (delta > 0) {
            emit BountyVestingSynced(delta);
        }
        return delta;
    }

    // =========================================================================
    // 2. Pre-Mainnet Import ("Flick the Switch") & Post-Mainnet Anchoring
    // =========================================================================

    /// @notice Imports pre-mainnet BlockTSA-timestamped SHA3-256 Merkle roots (`rewardTableVersion = 0`).
    ///         `packedAnchors`: `count(u16 LE)` followed by `count` (`1..=32`) records of `140` bytes each:
    ///         `root(32B) || timestampMs(u64 LE, 8B) || reportCount(u32 LE, 4B) || blocktsaSha512(64B) || awardCommitment(32B)`.
    function importPreMainnetAnchors(bytes memory packedAnchors, bytes memory backendSig) external {
        _requireTreasury();
        _r(genesisHash != bytes32(0) && !preMainnetImportFinalized);
        _r(packedAnchors.length >= 142 && ((packedAnchors.length - 2) % 140) == 0);
        uint64 count = uint64(_readU16(packedAnchors, 0));
        _r(count >= 1 && count <= 32 && packedAnchors.length == 2 + count * 140);

        uint64 nonce = preMainnetImportNonce;
        bytes32 digest = sha3(
            abi.encodePacked(
                "fort:bounty:import:v1:",
                chainId,
                genesisHash,
                this.address,
                nonce,
                sha3(packedAnchors)
            )
        );
        _requireBackendSig(digest, backendSig);
        preMainnetImportNonce = nonce + 1;

        uint64 i = 0;
        while (i < count) {
            uint64 off = 2 + i * 140;
            bytes32 root = abi.decode(_slice(packedAnchors, off, 32), (bytes32));
            uint64 tsMs = _readU64(packedAnchors, off + 32);
            uint32 repCnt = _readU32(packedAnchors, off + 40);
            bytes memory tsa = _slice(packedAnchors, off + 44, 64);
            bytes32 awardCm = abi.decode(_slice(packedAnchors, off + 108, 32), (bytes32));

            _r(root != bytes32(0) && tsMs > 0 && repCnt > 0 && !_ancExists[root]);
            _r(_isNonZeroBytes(tsa));

            _ancExists[root] = true;
            _ancIsPre[root] = true;
            _ancTs[root] = tsMs;
            _ancCount[root] = repCnt;
            _ancRtVer[root] = 0;
            _ancBlockTsa[root] = tsa;
            _ancAwardCm[root] = awardCm;

            preMainnetAnchorCount = preMainnetAnchorCount + 1;
            preMainnetAnchoredReports = preMainnetAnchoredReports + uint64(repCnt);

            emit PreMainnetAnchorImported(root, tsMs, repCnt, sha3(tsa), awardCm);
            i = i + 1;
        }
    }

    /// @notice One-time irreversible pre-mainnet cutover ("flick the switch").
    function finalizePreMainnetImport(
        uint32 totalPreMainnetReports,
        string memory manifestUrl,
        bytes32 manifestHash,
        bytes memory backendSig
    ) external {
        _requireTreasury();
        _r(genesisHash != bytes32(0) && !preMainnetImportFinalized && manifestHash != bytes32(0));
        _chkText(manifestUrl, 1, 512, false);

        bytes32 digest = sha3(
            abi.encodePacked(
                "fort:bounty:finalize-import:v1:",
                chainId,
                genesisHash,
                this.address,
                totalPreMainnetReports,
                sha3(bytes(manifestUrl)),
                manifestHash
            )
        );
        _requireBackendSig(digest, backendSig);

        preMainnetImportFinalized = true;
        preMainnetTotalReports = totalPreMainnetReports;
        preMainnetManifestUrl = manifestUrl;
        preMainnetManifestHash = manifestHash;
        emit PreMainnetImportFinalized(totalPreMainnetReports, manifestUrl, manifestHash);
    }

    /// @notice Anchors a post-mainnet report batch root at the current `rewardTableVersion`.
    function anchorReports(bytes32 root, uint32 count, bytes memory backendSig) external {
        _r(genesisHash != bytes32(0) && root != bytes32(0) && count > 0 && !_ancExists[root]);
        uint64 nonce = postMainnetAnchorNonce;
        bytes32 digest = sha3(
            abi.encodePacked(
                "fort:bounty:anchor:v1:",
                chainId,
                genesisHash,
                this.address,
                nonce,
                root,
                count
            )
        );
        _requireBackendSig(digest, backendSig);
        postMainnetAnchorNonce = nonce + 1;

        uint64 ver = rewardTableVersion;
        _ancExists[root] = true;
        _ancIsPre[root] = false;
        _ancTs[root] = block.timestamp;
        _ancCount[root] = count;
        _ancRtVer[root] = ver;
        postMainnetAnchorCount = postMainnetAnchorCount + 1;
        postMainnetAnchoredReports = postMainnetAnchoredReports + uint64(count);
        emit ReportsAnchored(root, count, block.timestamp, ver);
    }

    // =========================================================================
    // 3. Researcher ML-DSA-65 Payee Amendment
    // =========================================================================

    function amendPayee(
        bytes32 reportCommitment,
        bytes32 newPayeeCommitment,
        uint64 seq,
        bytes memory amendmentPubKey,
        bytes memory researcherMlDsaSig
    ) external {
        _r(genesisHash != bytes32(0) && reportCommitment != bytes32(0) && newPayeeCommitment != bytes32(0));
        _r(amendmentPubKey.length == 1952 && researcherMlDsaSig.length == 3309);

        bytes32 keyHash = sha3(amendmentPubKey);
        bytes32 ak = _amendKey(reportCommitment, keyHash);
        _r(seq > _amendSeq[ak]);

        bytes32 digest = sha3(
            abi.encodePacked(
                "fort:bounty:amend:v1:",
                chainId,
                genesisHash,
                this.address,
                reportCommitment,
                newPayeeCommitment,
                seq
            )
        );
        _r(crypto.verifyMlDsa65(amendmentPubKey, abi.encodePacked(digest), researcherMlDsaSig));

        _amendSeq[ak] = seq;
        _amendPayee[ak] = newPayeeCommitment;
        emit PayeeAmended(reportCommitment, keyHash, newPayeeCommitment, seq);
    }

    // =========================================================================
    // 4. Two-Approval Payout Lifecycle (Schedule -> AuthorizeBatch -> Publish -> Claim)
    // =========================================================================

    function schedulePayout(
        bytes32 anchorRoot,
        bytes32 reportCommitment,
        bytes32[] memory merkleProof,
        uint64 leafIndex,
        bool isPreMainnet,
        uint8 severity,
        uint128 amount,
        bytes32 contentCommitment,
        bytes32 initialPayeeCommitment,
        bytes32 amendmentKeyHash,
        bytes32 reportSalt,
        bytes memory backendSig
    ) external nonReentrant returns (uint64) {
        _syncCustodyDelta();
        _r(genesisHash != bytes32(0) && _ancExists[anchorRoot] && _ancIsPre[anchorRoot] == isPreMainnet);
        if (isPreMainnet) {
            _r(preMainnetImportFinalized);
        }
        _r(_ancTs[anchorRoot] < block.timestamp);
        _r(severity >= SEV_INFO && severity <= SEV_CRITICAL && amount > 0);
        _r(!_reportPaid[reportCommitment] && _reportActivePayout[reportCommitment] == 0);
        _r(contentCommitment != bytes32(0) && initialPayeeCommitment != bytes32(0));

        uint64 chainBinding = isPreMainnet ? 0 : chainId;
        bytes32 expectedRep = sha3(
            abi.encodePacked(
                "fort:bounty:report:v1:",
                chainBinding,
                contentCommitment,
                initialPayeeCommitment,
                amendmentKeyHash,
                reportSalt
            )
        );
        _r(expectedRep == reportCommitment);
        _r(_verifyMerkle(anchorRoot, reportCommitment, merkleProof, leafIndex));

        uint64 rtVer = _ancRtVer[anchorRoot];
        bytes32 rk = _rtKey(rtVer, isPreMainnet, severity);
        uint128 minAmt = _rtMin[rk];
        uint128 maxAmt = _rtMax[rk];
        _r(maxAmt > 0 && amount >= minAmt && amount <= maxAmt);

        if (isPreMainnet) {
            _r(preMainnetBalance >= preMainnetReserved + amount);
        } else {
            _r(postMainnetBalance >= postMainnetReserved + amount);
        }

        bytes32 effPayee = _resolvePayeeCommitment(reportCommitment, initialPayeeCommitment, amendmentKeyHash);
        uint64 id = payoutCount + 1;

        bytes32 payoutHash = sha3(
            abi.encodePacked(
                "fort:bounty:schedule:v1:",
                chainId,
                genesisHash,
                this.address,
                id,
                anchorRoot,
                reportCommitment,
                isPreMainnet ? uint8(1) : uint8(0),
                severity,
                amount,
                effPayee
            )
        );
        _requireBackendSig(payoutHash, backendSig);

        payoutCount = id;
        if (isPreMainnet) {
            preMainnetReserved = preMainnetReserved + amount;
        } else {
            postMainnetReserved = postMainnetReserved + amount;
        }
        uint64 expAt = block.timestamp + PENDING_EXPIRY_MS;

        _reportActivePayout[reportCommitment] = id;
        _repInitPayee[reportCommitment] = initialPayeeCommitment;
        _repAmendKeyHash[reportCommitment] = amendmentKeyHash;
        _poState[id] = PO_PENDING;
        _poIsPre[id] = isPreMainnet;
        _poSeverity[id] = severity;
        _poAmount[id] = amount;
        _poAnchor[id] = anchorRoot;
        _poReport[id] = reportCommitment;
        _poContentCm[id] = contentCommitment;
        _poInitPayeeCm[id] = initialPayeeCommitment;
        _poAmendKeyHash[id] = amendmentKeyHash;
        _poSchedPayeeCm[id] = effPayee;
        _poCreatedAt[id] = block.timestamp;
        _poExpiresAt[id] = expAt;

        emit PayoutPending(id, anchorRoot, reportCommitment, isPreMainnet, severity, amount, effPayee, expAt);
        return id;
    }

    function withdrawPending(uint64 payoutId, bytes memory backendSig) external nonReentrant {
        _r(payoutId >= 1 && payoutId <= payoutCount && _poState[payoutId] == PO_PENDING);
        bytes32 digest = sha3(
            abi.encodePacked("fort:bounty:withdraw:v1:", chainId, genesisHash, this.address, payoutId)
        );
        _requireBackendSig(digest, backendSig);
        _releasePayoutReservation(payoutId, PO_CANCELLED);
        emit PayoutCancelled(payoutId, "backend_withdrawn");
    }

    function expirePendingPayout(uint64 payoutId) external nonReentrant {
        _r(payoutId >= 1 && payoutId <= payoutCount && _poState[payoutId] == PO_PENDING);
        _r(block.timestamp >= _poExpiresAt[payoutId]);
        _releasePayoutReservation(payoutId, PO_EXPIRED);
        emit PayoutExpired(payoutId);
    }

    /// @notice Atomic second-approval batch authorization by Grexie Treasury + Backend ML-DSA-65 sig.
    ///         `packedPayoutIds`: tightly concatenated `u64 LE` IDs (`1..=64`, strictly distinct).
    function authorizeBatch(
        bytes memory packedPayoutIds,
        uint64 batchNonce,
        bytes memory backendSig
    ) external nonReentrant {
        _syncCustodyDelta();
        _requireTreasury();
        _r(genesisHash != bytes32(0) && batchNonce == nextBatchNonce);
        uint64 plen = packedPayoutIds.length;
        _r(plen >= 8 && (plen % 8) == 0);
        uint64 count = plen / 8;
        _r(count <= 64);

        bytes32 batchHash = sha3(
            abi.encodePacked(
                "fort:bounty:batch:v1:",
                chainId,
                genesisHash,
                this.address,
                batchNonce,
                sha3(packedPayoutIds)
            )
        );
        _requireBackendSig(batchHash, backendSig);
        nextBatchNonce = batchNonce + 1;

        uint64 eta = block.timestamp + _shortTimelockMs();
        uint128 preBatchSum = 0;
        uint128 postBatchSum = 0;

        uint64 i = 0;
        while (i < count) {
            uint64 pid = _readU64(packedPayoutIds, i * 8);
            _r(pid >= 1 && pid <= payoutCount && _poState[pid] == PO_PENDING);
            _r(block.timestamp < _poExpiresAt[pid]);

            bool isPre = _poIsPre[pid];
            if (isPre) {
                _r(preMainnetImportFinalized);
            }
            uint128 amt = _poAmount[pid];
            uint64 rtVer = _ancRtVer[_poAnchor[pid]];
            bytes32 rk = _rtKey(rtVer, isPre, _poSeverity[pid]);
            _r(_rtMax[rk] > 0 && amt >= _rtMin[rk] && amt <= _rtMax[rk]);

            if (isPre) {
                preBatchSum = preBatchSum + amt;
            } else {
                postBatchSum = postBatchSum + amt;
            }

            // Transitioning to PO_QUEUED inside the loop guarantees duplicate IDs in the same
            // batch atomically fail `_poState[pid] == PO_PENDING` and roll back the entire batch!
            _poState[pid] = PO_QUEUED;
            _poExecuteAfter[pid] = eta;
            emit PayoutQueued(pid, _poReport[pid], amt, eta, batchNonce);
            i = i + 1;
        }
        _r(preBatchSum <= preMainnetReserved && preMainnetReserved <= preMainnetBalance);
        _r(postBatchSum <= postMainnetReserved && postMainnetReserved <= postMainnetBalance);
    }

    /// @notice Per-item cancellation of a pending or queued payout by:
    ///         - `authMode == 0`: Grexie Treasury (live registry operational key)
    ///         - `authMode == 1`: Unified Backend ML-DSA-65 signature (`authData = sig`)
    ///         - `authMode == 2`: Recovery Set (`authData = signerIndices`, `recoverySigs = packedSigs`)
    ///         NEVER callable by DAO, G1, or public veto!
    function cancelPayout(
        uint64 payoutId,
        string memory reason,
        uint8 authMode,
        bytes memory authData,
        bytes memory recoverySigs
    ) external nonReentrant {
        _r(payoutId >= 1 && payoutId <= payoutCount);
        uint8 st = _poState[payoutId];
        _r(st == PO_PENDING || st == PO_QUEUED);
        _chkText(reason, 1, 512, true);

        if (authMode == 0) {
            _requireTreasury();
        } else if (authMode == 1) {
            bytes32 digest = sha3(
                abi.encodePacked(
                    "fort:bounty:cancel:v1:",
                    chainId,
                    genesisHash,
                    this.address,
                    payoutId,
                    sha3(bytes(reason))
                )
            );
            _requireBackendSig(digest, authData);
        } else if (authMode == 2) {
            bytes32 actionDigest = sha3(abi.encodePacked("bounty:cancel:", payoutId, sha3(bytes(reason))));
            _r(_verifyRecoveryCancel(actionDigest, authData, recoverySigs));
        } else {
            _r(false);
        }

        _releasePayoutReservation(payoutId, PO_CANCELLED);
        emit PayoutCancelled(payoutId, reason);
    }

    /// @notice Mandatory public disclosure + report commitment opening BEFORE a queued payout can be claimed.
    function publishPayout(
        uint64 payoutId,
        string memory recipientName,
        string memory reason,
        string memory rationaleUrl,
        bytes32 rationaleHash,
        uint8 severity,
        string memory fixReference,
        bytes memory finding,
        bytes32 contentSalt,
        bytes32 encryptedBlobHash,
        bytes32 payeeCommitment,
        bytes32 amendmentKeyHash,
        bytes32 salt,
        bytes memory backendSig
    ) external {
        _requireTreasury();
        _r(payoutId >= 1 && payoutId <= payoutCount && _poState[payoutId] == PO_QUEUED && !_poPublished[payoutId]);
        _r(severity == _poSeverity[payoutId]);

        string memory effName = bytes(recipientName).length == 0 ? "anonymous researcher" : recipientName;
        _validateDisclosure(effName, reason, rationaleUrl, rationaleHash);
        _chkText(fixReference, 1, 256, false);

        bytes32 contentCm = sha3(
            abi.encodePacked("fort:bounty:content:v1:", finding, contentSalt, encryptedBlobHash)
        );
        uint64 chainBinding = _poIsPre[payoutId] ? 0 : chainId;
        bytes32 repCm = sha3(
            abi.encodePacked(
                "fort:bounty:report:v1:",
                chainBinding,
                contentCm,
                payeeCommitment,
                amendmentKeyHash,
                salt
            )
        );
        _r(contentCm == _poContentCm[payoutId] && repCm == _poReport[payoutId]);
        _r(payeeCommitment == _poInitPayeeCm[payoutId] && amendmentKeyHash == _poAmendKeyHash[payoutId]);

        bytes32 digest = sha3(
            abi.encodePacked(
                "fort:bounty:publish:v1:",
                chainId,
                genesisHash,
                this.address,
                payoutId,
                repCm,
                rationaleHash,
                sha3(bytes(fixReference))
            )
        );
        _requireBackendSig(digest, backendSig);

        _poPublished[payoutId] = true;
        _poName[payoutId] = effName;
        _poReason[payoutId] = reason;
        _poUrl[payoutId] = rationaleUrl;
        _poRatHash[payoutId] = rationaleHash;
        _poFixRef[payoutId] = fixReference;

        emit BountyPublished(
            payoutId,
            repCm,
            severity,
            _poAmount[payoutId],
            effName,
            reason,
            rationaleUrl,
            rationaleHash,
            fixReference
        );
    }

    /// @notice Confidential payout claim after timelock elapsed AND public disclosure published.
    ///         Supports two front-run-proof claimant proof formats:
    ///         - 32 bytes (`payeeSalt`): proves `msg.sender` tag40 matches `sha3("fort:bounty:payee:tag:v1:", bytes32(msg.sender), payeeSalt)`
    ///         - 5,293 bytes (`pk(1952) || sig(3309) || payeeSalt(32)`): proves ML-DSA-65 ownership matching
    ///           `sha3("fort:bounty:payee:pk:v1:", sha3(pk), payeeSalt)` with `sig` binding `sha3(sealedEnvelope)`.
    function claimPayout(
        uint64 payoutId,
        bytes memory sealedEnvelope,
        bytes memory claimantProof
    ) external nonReentrant returns (uint128) {
        _syncCustodyDelta();
        _r(payoutId >= 1 && payoutId <= payoutCount && _poState[payoutId] == PO_QUEUED);
        _r(block.timestamp >= _poExecuteAfter[payoutId] && _poPublished[payoutId]);
        _r(sealedEnvelope.length == 1813);

        bytes32 repCm = _poReport[payoutId];
        _r(!_reportPaid[repCm]);

        bytes32 effPayee = _resolvePayeeCommitment(repCm, _poInitPayeeCm[payoutId], _poAmendKeyHash[payoutId]);
        _r(_verifyClaimantProof(payoutId, effPayee, sealedEnvelope, claimantProof));

        uint128 amt = _poAmount[payoutId];
        bool isPre = _poIsPre[payoutId];

        _poState[payoutId] = PO_CLAIMED;
        _reportPaid[repCm] = true;
        _reportActivePayout[repCm] = 0;

        if (isPre) {
            preMainnetReserved = preMainnetReserved - amt;
            preMainnetBalance = preMainnetBalance - amt;
            if (!_preResolved[repCm]) {
                _preResolved[repCm] = true;
                _preResKind[repCm] = 1;
                resolvedPreMainnetReports = resolvedPreMainnetReports + 1;
            }
        } else {
            postMainnetReserved = postMainnetReserved - amt;
            postMainnetBalance = postMainnetBalance - amt;
        }
        totalPaid = totalPaid + amt;
        _trackedCustody = _trackedCustody - amt;

        custody.emitSealedOutput(amt, sealedEnvelope);
        emit PayoutClaimed(payoutId, repCm, amt, isPre);
        return amt;
    }

    // =========================================================================
    // 4b. Discretionary Contributor Tips (Linked to Report OR Standalone)
    // =========================================================================

    /// @notice Permissionless cryptographic opening registration for an anchored report's payee
    ///         fields so linked `scheduleTip` calls can verify payee ownership even prior to
    ///         `schedulePayout`.
    function registerReportOpening(
        bytes32 reportCommitment,
        bool isPreMainnet,
        bytes32 contentCommitment,
        bytes32 initialPayeeCommitment,
        bytes32 amendmentKeyHash,
        bytes32 reportSalt
    ) external {
        _r(reportCommitment != bytes32(0) && contentCommitment != bytes32(0) && initialPayeeCommitment != bytes32(0));
        uint64 chainBinding = isPreMainnet ? 0 : chainId;
        bytes32 expectedRep = sha3(
            abi.encodePacked(
                "fort:bounty:report:v1:",
                chainBinding,
                contentCommitment,
                initialPayeeCommitment,
                amendmentKeyHash,
                reportSalt
            )
        );
        _r(expectedRep == reportCommitment);
        _repInitPayee[reportCommitment] = initialPayeeCommitment;
        _repAmendKeyHash[reportCommitment] = amendmentKeyHash;
    }

    /// @notice Schedules a discretionary contributor tip (in addition to any finding payout, never
    ///         consuming or blocking a report's payout cap). Requires valid FIP-119 4-field public
    ///         disclosure and unified ML-DSA-65 backend signature.
    function scheduleTip(
        bytes32 reportCommitmentOrZero,
        bytes32[] memory proof,
        uint64 leafIndex,
        bytes32 anchorRoot,
        bytes32 recipientCommitment,
        uint8 bucket,
        uint128 amount,
        uint64 tipNonce,
        string memory recipientName,
        string memory reason,
        string memory rationaleUrl,
        bytes32 rationaleHash,
        bytes memory backendSig
    ) external nonReentrant returns (uint64) {
        _syncCustodyDelta();
        _r(genesisHash != bytes32(0) && recipientCommitment != bytes32(0));
        _r(bucket <= 1);
        uint128 maxTip = (bucket == 0) ? MAX_PRE_MAINNET_TIP_FORT : MAX_POST_MAINNET_TIP_FORT;
        _r(amount > 0 && amount <= maxTip && !_usedTipNonce[tipNonce]);

        string memory effName = bytes(recipientName).length == 0 ? "anonymous researcher" : recipientName;
        _validateDisclosure(effName, reason, rationaleUrl, rationaleHash);

        if (bucket == 0) {
            _r(preMainnetImportFinalized);
            _r(!preMainnetRolledOver && preMainnetBalance >= preMainnetReserved + amount);
        } else {
            _r(postMainnetBalance >= postMainnetReserved + amount);
        }

        if (reportCommitmentOrZero != bytes32(0)) {
            _r(_ancExists[anchorRoot] && _ancTs[anchorRoot] < block.timestamp);
            if (_ancIsPre[anchorRoot]) {
                _r(preMainnetImportFinalized);
            }
            _r(_verifyMerkle(anchorRoot, reportCommitmentOrZero, proof, leafIndex));
            bytes32 initPayee = _repInitPayee[reportCommitmentOrZero];
            _r(initPayee != bytes32(0));
            bytes32 expectedPayee = _resolvePayeeCommitment(
                reportCommitmentOrZero,
                initPayee,
                _repAmendKeyHash[reportCommitmentOrZero]
            );
            _r(recipientCommitment == expectedPayee);
        }

        bytes32 tipHash = sha3(
            abi.encodePacked(
                "fort:bounty:tip:v1:",
                chainId,
                genesisHash,
                this.address,
                reportCommitmentOrZero,
                recipientCommitment,
                bucket,
                amount,
                tipNonce,
                sha3(bytes(effName)),
                sha3(bytes(reason)),
                sha3(bytes(rationaleUrl)),
                rationaleHash
            )
        );
        _requireBackendSig(tipHash, backendSig);

        _usedTipNonce[tipNonce] = true;
        uint64 tid = tipCount + 1;
        tipCount = tid;
        if (bucket == 0) {
            preMainnetReserved = preMainnetReserved + amount;
        } else {
            postMainnetReserved = postMainnetReserved + amount;
        }
        uint64 expAt = block.timestamp + PENDING_EXPIRY_MS;

        _tipState[tid] = PO_PENDING;
        _tipBucket[tid] = bucket;
        _tipAmount[tid] = amount;
        _tipReport[tid] = reportCommitmentOrZero;
        _tipRecipient[tid] = recipientCommitment;
        _tipExpiresAt[tid] = expAt;
        _tipName[tid] = effName;
        _tipReason[tid] = reason;
        _tipUrl[tid] = rationaleUrl;
        _tipRatHash[tid] = rationaleHash;

        emit BountyTipPending(
            tid,
            reportCommitmentOrZero,
            recipientCommitment,
            bucket,
            amount,
            expAt,
            effName,
            reason,
            rationaleUrl,
            rationaleHash
        );
        return tid;
    }

    function withdrawPendingTip(uint64 tipId, bytes memory backendSig) external nonReentrant {
        _r(tipId >= 1 && tipId <= tipCount && _tipState[tipId] == PO_PENDING);
        bytes32 digest = sha3(
            abi.encodePacked("fort:bounty:tip-withdraw:v1:", chainId, genesisHash, this.address, tipId)
        );
        _requireBackendSig(digest, backendSig);
        _releaseTipReservation(tipId, PO_CANCELLED);
        emit BountyTipCancelled(tipId, "backend_withdrawn");
    }

    function expirePendingTip(uint64 tipId) external nonReentrant {
        _r(tipId >= 1 && tipId <= tipCount && _tipState[tipId] == PO_PENDING);
        _r(block.timestamp >= _tipExpiresAt[tipId]);
        _releaseTipReservation(tipId, PO_EXPIRED);
        emit BountyTipExpired(tipId);
    }

    /// @notice Atomic second-approval batch authorization for pending contributor tips.
    ///         `packedTipIds`: tightly concatenated `u64 LE` tip IDs (`1..=64`, strictly distinct).
    function authorizeTipBatch(
        bytes memory packedTipIds,
        uint64 batchNonce,
        bytes memory backendSig
    ) external nonReentrant {
        _syncCustodyDelta();
        _requireTreasury();
        _r(genesisHash != bytes32(0) && batchNonce == nextTipBatchNonce);
        uint64 plen = packedTipIds.length;
        _r(plen >= 8 && (plen % 8) == 0);
        uint64 count = plen / 8;
        _r(count <= 64);

        bytes32 tipBatchHash = sha3(
            abi.encodePacked(
                "fort:bounty:tip-batch:v1:",
                chainId,
                genesisHash,
                this.address,
                batchNonce,
                sha3(packedTipIds)
            )
        );
        _requireBackendSig(tipBatchHash, backendSig);
        nextTipBatchNonce = batchNonce + 1;

        uint64 eta = block.timestamp + _shortTimelockMs();
        uint64 i = 0;
        while (i < count) {
            uint64 tid = _readU64(packedTipIds, i * 8);
            _r(tid >= 1 && tid <= tipCount && _tipState[tid] == PO_PENDING);
            _r(block.timestamp < _tipExpiresAt[tid]);
            uint8 tb = _tipBucket[tid];
            if (tb == 0) {
                _r(preMainnetImportFinalized);
            }
            uint128 maxTip = (tb == 0) ? MAX_PRE_MAINNET_TIP_FORT : MAX_POST_MAINNET_TIP_FORT;
            _r(_tipAmount[tid] > 0 && _tipAmount[tid] <= maxTip);

            _tipState[tid] = PO_QUEUED;
            _tipExecuteAfter[tid] = eta;
            emit BountyTipQueued(tid, _tipRecipient[tid], _tipAmount[tid], eta, batchNonce);
            i = i + 1;
        }
        _r(preMainnetReserved <= preMainnetBalance && postMainnetReserved <= postMainnetBalance);
    }

    function cancelTip(
        uint64 tipId,
        string memory reason,
        uint8 authMode,
        bytes memory authData,
        bytes memory recoverySigs
    ) external nonReentrant {
        _r(tipId >= 1 && tipId <= tipCount);
        uint8 st = _tipState[tipId];
        _r(st == PO_PENDING || st == PO_QUEUED);
        _chkText(reason, 1, 512, true);

        if (authMode == 0) {
            _requireTreasury();
        } else if (authMode == 1) {
            bytes32 digest = sha3(
                abi.encodePacked(
                    "fort:bounty:tip-cancel:v1:",
                    chainId,
                    genesisHash,
                    this.address,
                    tipId,
                    sha3(bytes(reason))
                )
            );
            _requireBackendSig(digest, authData);
        } else if (authMode == 2) {
            bytes32 ad = sha3(abi.encodePacked("bounty:tip-cancel:", tipId, sha3(bytes(reason))));
            _r(_verifyRecoveryCancel(ad, authData, recoverySigs));
        } else {
            _r(false);
        }

        _releaseTipReservation(tipId, PO_CANCELLED);
        emit BountyTipCancelled(tipId, reason);
    }

    function claimTip(
        uint64 tipId,
        bytes memory sealedEnvelope,
        bytes memory claimantProof
    ) external nonReentrant returns (uint128) {
        _syncCustodyDelta();
        _r(tipId >= 1 && tipId <= tipCount && _tipState[tipId] == PO_QUEUED);
        _r(block.timestamp >= _tipExecuteAfter[tipId] && sealedEnvelope.length == 1813);

        bytes32 recip = _tipRecipient[tipId];
        bytes32 rep = _tipReport[tipId];
        if (rep != bytes32(0) && _repInitPayee[rep] != bytes32(0)) {
            recip = _resolvePayeeCommitment(rep, _repInitPayee[rep], _repAmendKeyHash[rep]);
        }
        _r(_verifyTipClaimantProof(tipId, recip, sealedEnvelope, claimantProof));

        uint128 amt = _tipAmount[tipId];
        uint8 bucket = _tipBucket[tipId];
        uint128 maxTip = (bucket == 0) ? MAX_PRE_MAINNET_TIP_FORT : MAX_POST_MAINNET_TIP_FORT;
        _r(amt > 0 && amt <= maxTip);
        _tipState[tipId] = PO_CLAIMED;

        if (bucket == 0) {
            preMainnetReserved = preMainnetReserved - amt;
            preMainnetBalance = preMainnetBalance - amt;
        } else {
            postMainnetReserved = postMainnetReserved - amt;
            postMainnetBalance = postMainnetBalance - amt;
        }
        totalPaid = totalPaid + amt;
        _trackedCustody = _trackedCustody - amt;

        custody.emitSealedOutput(amt, sealedEnvelope);
        emit BountyTipClaimed(tipId, recip, bucket, amt);
        return amt;
    }

    // =========================================================================
    // 5. Versioned Reward Tables, Upgrades, Backend Key Rotation & Rollover
    // =========================================================================

    /// @notice Schedules a new reward table (`30d` Mainnet / `1h` Maranaia, Treasury-only via registry).
    ///         `packedBands`: exact `320` bytes = `10` pairs of `(min: u128 LE, max: u128 LE)`:
    ///         first 5 pairs = Pre-Mainnet `Info..Critical`, next 5 pairs = Post-Mainnet `Info..Critical`.
    function scheduleRewardTable(bytes memory packedBands) external {
        _requireTreasury();
        _r(genesisHash != bytes32(0) && !pendingRewardTableActive && packedBands.length == 320);

        uint64 i = 0;
        while (i < 10) {
            uint128 mn = _readU128(packedBands, i * 32);
            uint128 mx = _readU128(packedBands, i * 32 + 16);
            _r(mn <= mx);
            if (i == 4 || i == 9) {
                _r(mx > 0); // Critical band must remain positive
            }
            i = i + 1;
        }

        uint64 eta = block.timestamp + _longTimelockMs();
        pendingRewardTableActive = true;
        pendingRewardTableEta = eta;
        _pendRtEpoch = _treasuryEpoch();
        _pendRtBands = packedBands;
        emit BountyRewardTableScheduled(rewardTableVersion + 1, eta, sha3(packedBands));
    }

    function revokeRewardTable(
        string memory reason,
        bytes memory recoveryIndices,
        bytes memory recoverySigs
    ) external {
        _r(pendingRewardTableActive);
        _chkText(reason, 1, 512, true);
        if (recoveryIndices.length > 0) {
            bytes32 ad = sha3(abi.encodePacked("bounty:revoke-rt:", rewardTableVersion + 1, sha3(bytes(reason))));
            _r(_verifyRecoveryCancel(ad, recoveryIndices, recoverySigs));
        } else if (_treasuryEpoch() == _pendRtEpoch) {
            _requireTreasury();
        }
        pendingRewardTableActive = false;
        pendingRewardTableEta = 0;
        _pendRtBands = "";
        emit BountyRewardTableRevoked(rewardTableVersion + 1, reason);
    }

    function executeRewardTable() external {
        _r(pendingRewardTableActive && block.timestamp >= pendingRewardTableEta);
        _r(_treasuryEpoch() == _pendRtEpoch);

        uint64 nextVer = rewardTableVersion + 1;
        bytes memory b = _pendRtBands;
        uint64 i = 0;
        while (i < 5) {
            uint8 sev = uint8(i + 1);
            _setBand(nextVer, true, sev, _readU128(b, i * 32), _readU128(b, i * 32 + 16));
            _setBand(nextVer, false, sev, _readU128(b, (i + 5) * 32), _readU128(b, (i + 5) * 32 + 16));
            i = i + 1;
        }
        rewardTableVersion = nextVer;
        pendingRewardTableActive = false;
        pendingRewardTableEta = 0;
        _pendRtBands = "";
        emit BountyRewardTableActivated(nextVer);
    }

    /// @notice Treasury-only proxy upgrade scheduling (`30d` Mainnet / `1h` Maranaia, ZERO DAO/G1/public veto).
    function scheduleUpgrade(
        address newImpl,
        string memory sourceUrl,
        string memory summary,
        string memory auditUrl,
        uint32 layoutVersion
    ) external {
        _requireTreasury();
        _r(genesisHash != bytes32(0) && !pendingUpgradeActive);
        _r(newImpl != address(0) && newImpl != this.address && bytes32(newImpl) != sload(FIP1967_IMPL_SLOT));
        _chkText(sourceUrl, 1, 512, false);
        _chkText(summary, 1, 512, true);
        _r(bytes(auditUrl).length <= 512);
        _chkProxiable(newImpl);
        bytes32 ch = _codeHash(newImpl);

        uint64 eta = block.timestamp + _longTimelockMs();
        sstore(FIP1967_TIMELOCK_SLOT, bytes32(newImpl));
        sstore(_upgradeEtaSlot(), bytes32(uint256(eta)));

        pendingUpgradeActive = true;
        pendingUpgradeImpl = newImpl;
        pendingUpgradeCodeHash = ch;
        pendingUpgradeEta = eta;
        pendingUpgradeLayoutVersion = layoutVersion;
        _pendUpgEpoch = _treasuryEpoch();

        emit BountyUpgradeScheduled(newImpl, ch, eta, layoutVersion, sourceUrl, summary, auditUrl);
    }

    function revokeUpgrade(
        string memory reason,
        bytes memory recoveryIndices,
        bytes memory recoverySigs
    ) external {
        _r(pendingUpgradeActive);
        _chkText(reason, 1, 512, true);
        address tgt = pendingUpgradeImpl;
        if (recoveryIndices.length > 0) {
            bytes32 ad = sha3(abi.encodePacked("bounty:revoke-upg:", tgt, sha3(bytes(reason))));
            _r(_verifyRecoveryCancel(ad, recoveryIndices, recoverySigs));
        } else if (_treasuryEpoch() == _pendUpgEpoch) {
            _requireTreasury();
        }
        pendingUpgradeActive = false;
        pendingUpgradeImpl = address(0);
        pendingUpgradeCodeHash = bytes32(0);
        pendingUpgradeEta = 0;
        sstore(FIP1967_TIMELOCK_SLOT, bytes32(0));
        sstore(_upgradeEtaSlot(), bytes32(0));
        emit BountyUpgradeRevoked(tgt, reason);
    }

    function executeUpgrade() external {
        _r(pendingUpgradeActive && block.timestamp >= pendingUpgradeEta);
        _r(_treasuryEpoch() == _pendUpgEpoch);
        address ni = pendingUpgradeImpl;
        bytes32 pinned = pendingUpgradeCodeHash;
        uint32 lv = pendingUpgradeLayoutVersion;
        _r(sload(FIP1967_TIMELOCK_SLOT) == bytes32(ni));
        _chkProxiable(ni);
        _r(_codeHash(ni) == pinned);

        sstore(FIP1967_IMPL_SLOT, bytes32(ni));
        sstore(FIP1967_TIMELOCK_SLOT, bytes32(0));
        sstore(_upgradeEtaSlot(), bytes32(0));
        pendingUpgradeActive = false;
        pendingUpgradeImpl = address(0);
        pendingUpgradeCodeHash = bytes32(0);
        pendingUpgradeEta = 0;
        emit BountyUpgraded(ni, pinned, lv);
    }

    function scheduleBackendKeyRotation(bytes memory newBackendPubKey) external {
        _requireTreasury();
        _r(genesisHash != bytes32(0) && !pendingBackendKeyActive && newBackendPubKey.length == 1952);
        _r(sha3(newBackendPubKey) != sha3(backendPubKey));

        uint64 eta = block.timestamp + _shortTimelockMs();
        pendingBackendKeyActive = true;
        pendingBackendKeyEta = eta;
        _pendBkEpoch = _treasuryEpoch();
        _pendBkKey = newBackendPubKey;
        emit BackendKeyRotationScheduled(sha3(newBackendPubKey), eta);
    }

    function cancelBackendKeyRotation(
        string memory reason,
        bytes memory recoveryIndices,
        bytes memory recoverySigs
    ) external {
        _r(pendingBackendKeyActive);
        _chkText(reason, 1, 512, true);
        if (recoveryIndices.length > 0) {
            bytes32 ad = sha3(abi.encodePacked("bounty:cancel-bk:", sha3(_pendBkKey), sha3(bytes(reason))));
            _r(_verifyRecoveryCancel(ad, recoveryIndices, recoverySigs));
        } else if (_treasuryEpoch() == _pendBkEpoch) {
            _requireTreasury();
        }
        pendingBackendKeyActive = false;
        pendingBackendKeyEta = 0;
        _pendBkKey = "";
        emit BackendKeyRotationCancelled(reason);
    }

    function executeBackendKeyRotation() external {
        _r(pendingBackendKeyActive && block.timestamp >= pendingBackendKeyEta);
        _r(_treasuryEpoch() == _pendBkEpoch);
        bytes memory nk = _pendBkKey;
        backendPubKey = nk;
        pendingBackendKeyActive = false;
        pendingBackendKeyEta = 0;
        _pendBkKey = "";
        emit BackendKeyRotated(sha3(nk));
    }

    function closePreMainnetReport(
        bytes32 reportCommitment,
        uint8 resolutionKind,
        bytes memory backendSig
    ) external {
        _requireTreasury();
        _r(genesisHash != bytes32(0) && preMainnetImportFinalized);
        _r(reportCommitment != bytes32(0) && resolutionKind >= 1 && resolutionKind <= 4);
        _r(!_preResolved[reportCommitment] && _reportActivePayout[reportCommitment] == 0);
        bytes32 digest = sha3(
            abi.encodePacked(
                "fort:bounty:close-pre:v1:",
                chainId,
                genesisHash,
                this.address,
                reportCommitment,
                resolutionKind
            )
        );
        _requireBackendSig(digest, backendSig);
        _preResolved[reportCommitment] = true;
        _preResKind[reportCommitment] = resolutionKind;
        resolvedPreMainnetReports = resolvedPreMainnetReports + 1;
        emit PreMainnetReportClosed(reportCommitment, resolutionKind, resolvedPreMainnetReports);
    }

    /// @notice Permissionless one-time pre-mainnet rollover at the earlier of:
    ///         (1) `preMainnetImportFinalized && resolvedPreMainnetReports >= preMainnetTotalReports`, or
    ///         (2) `block.timestamp >= genesisMs + 180d`.
    ///         Strictly preserves all reserved pre-mainnet funds for pending/queued payouts!
    function rolloverPreMainnet() external nonReentrant returns (uint128) {
        _syncCustodyDelta();
        _r(!preMainnetRolledOver);
        bool allResolved = preMainnetImportFinalized
            && resolvedPreMainnetReports >= uint64(preMainnetTotalReports);
        bool deadlineHit = block.timestamp >= genesisMs + ROLLOVER_180D_MS;
        _r(allResolved || deadlineHit);

        uint128 unreserved = preMainnetBalance - preMainnetReserved;
        preMainnetBalance = preMainnetReserved;
        postMainnetBalance = postMainnetBalance + unreserved;
        preMainnetRolledOver = true;

        emit BountyPreMainnetRollover(unreserved, preMainnetReserved, block.timestamp);
        return unreserved;
    }

    // =========================================================================
    // 6. Read-Only Views
    // =========================================================================

    function bucketBalances() external view returns (uint128, uint128, uint128, uint128, uint128, uint128) {
        (uint128 cTot, , ) = custody.balances();
        uint128 unsynced = cTot > _trackedCustody ? (cTot - _trackedCustody) : 0;
        uint128 effPost = postMainnetBalance + unsynced;
        uint128 preAvail = preMainnetBalance > preMainnetReserved ? (preMainnetBalance - preMainnetReserved) : 0;
        uint128 postAvail = effPost > postMainnetReserved ? (effPost - postMainnetReserved) : 0;
        return (preMainnetBalance, preMainnetReserved, preAvail, effPost, postMainnetReserved, postAvail);
    }

    function getRewardBand(uint64 version, bool isPreMainnet, uint8 severity) external view returns (uint128, uint128) {
        bytes32 k = _rtKey(version, isPreMainnet, severity);
        return (_rtMin[k], _rtMax[k]);
    }

    function getAnchor(bytes32 root) external view returns (bool, bool, uint64, uint32, uint64, bytes32) {
        return (_ancExists[root], _ancIsPre[root], _ancTs[root], _ancCount[root], _ancRtVer[root], _ancAwardCm[root]);
    }

    function getAnchorBlockTsa(bytes32 root) external view returns (bytes memory) {
        return _ancBlockTsa[root];
    }

    function latestPayeeAmendment(bytes32 reportCommitment, bytes32 amendmentKeyHash) external view returns (bytes32, uint64) {
        bytes32 ak = _amendKey(reportCommitment, amendmentKeyHash);
        return (_amendPayee[ak], _amendSeq[ak]);
    }

    function getPayout(uint64 payoutId)
        external
        view
        returns (uint8, bool, uint8, uint128, bytes32, bytes32, bytes32, uint64, uint64, bool)
    {
        _r(payoutId >= 1 && payoutId <= payoutCount);
        return (
            _poState[payoutId],
            _poIsPre[payoutId],
            _poSeverity[payoutId],
            _poAmount[payoutId],
            _poAnchor[payoutId],
            _poReport[payoutId],
            _poSchedPayeeCm[payoutId],
            _poExpiresAt[payoutId],
            _poExecuteAfter[payoutId],
            _poPublished[payoutId]
        );
    }

    function getPayoutDisclosure(uint64 payoutId)
        external
        view
        returns (string memory, string memory, string memory, bytes32, string memory)
    {
        _r(payoutId >= 1 && payoutId <= payoutCount && _poPublished[payoutId]);
        return (_poName[payoutId], _poReason[payoutId], _poUrl[payoutId], _poRatHash[payoutId], _poFixRef[payoutId]);
    }

    function isReportPaid(bytes32 reportCommitment) external view returns (bool) {
        return _reportPaid[reportCommitment];
    }

    function getTip(uint64 tipId)
        external
        view
        returns (uint8, uint8, uint128, bytes32, bytes32, uint64, uint64)
    {
        _r(tipId >= 1 && tipId <= tipCount);
        return (
            _tipState[tipId],
            _tipBucket[tipId],
            _tipAmount[tipId],
            _tipReport[tipId],
            _tipRecipient[tipId],
            _tipExpiresAt[tipId],
            _tipExecuteAfter[tipId]
        );
    }

    function getTipDisclosure(uint64 tipId)
        external
        view
        returns (string memory, string memory, string memory, bytes32)
    {
        _r(tipId >= 1 && tipId <= tipCount);
        return (_tipName[tipId], _tipReason[tipId], _tipUrl[tipId], _tipRatHash[tipId]);
    }

    // =========================================================================
    // 7. Internal Registry, Crypto, Merkle & Disclosure Helpers
    // =========================================================================

    function _requireTreasury() internal view {
        address reg = authorityRegistry();
        _r(reg != address(0));
        bytes memory rt = staticCall(
            reg,
            abi.encodeWithSelector(
                IGrexieAuthorityRegistry.isOperational.selector,
                bytes40(tag40.forSelf(this.address)),
                bytes40(msg.sender)
            )
        );
        _r(rt.length == 1 && abi.decode(rt, (bool)));
    }

    function _treasuryEpoch() internal view returns (uint64) {
        address reg = authorityRegistry();
        _r(reg != address(0));
        bytes memory rt = staticCall(
            reg,
            abi.encodeWithSelector(
                IGrexieAuthorityRegistry.authorityEpochOf.selector,
                bytes40(tag40.forSelf(this.address))
            )
        );
        _r(rt.length == 8);
        return abi.decode(rt, (uint64));
    }

    function _verifyRecoveryCancel(
        bytes32 actionDigest,
        bytes memory signerIndices,
        bytes memory packedSigs
    ) internal returns (bool) {
        address reg = authorityRegistry();
        _r(reg != address(0));
        if (
            packedSigs.length == 0
                && (signerIndices.length == 0 || (signerIndices.length == 1 && uint8(signerIndices[0]) == 255))
        ) {
            return IGrexieAuthorityRegistry(reg).consumeExternalCancelByTag(actionDigest);
        }
        return IGrexieAuthorityRegistry(reg).verifyAndRecordRecoveryCancel(actionDigest, signerIndices, packedSigs);
    }

    function _requireBackendSig(bytes32 digest, bytes memory sig) internal view {
        _r(backendPubKey.length == 1952 && sig.length == 3309);
        _r(crypto.verifyMlDsa65(backendPubKey, abi.encodePacked(digest), sig));
    }

    function _syncCustodyDelta() internal {
        (uint128 cTot, , ) = custody.balances();
        if (cTot > _trackedCustody) {
            uint128 delta = cTot - _trackedCustody;
            postMainnetBalance = postMainnetBalance + delta;
            _trackedCustody = cTot;
            totalVestingCredited = totalVestingCredited + delta;
        }
    }

    function _releasePayoutReservation(uint64 payoutId, uint8 nextState) internal {
        uint128 amt = _poAmount[payoutId];
        bool isPre = _poIsPre[payoutId];
        _poState[payoutId] = nextState;
        _reportActivePayout[_poReport[payoutId]] = 0;
        if (isPre) {
            preMainnetReserved = preMainnetReserved - amt;
            if (preMainnetRolledOver) {
                preMainnetBalance = preMainnetBalance - amt;
                postMainnetBalance = postMainnetBalance + amt;
            }
        } else {
            postMainnetReserved = postMainnetReserved - amt;
        }
    }

    function _releaseTipReservation(uint64 tipId, uint8 nextState) internal {
        uint128 amt = _tipAmount[tipId];
        uint8 bucket = _tipBucket[tipId];
        _tipState[tipId] = nextState;
        if (bucket == 0) {
            preMainnetReserved = preMainnetReserved - amt;
            if (preMainnetRolledOver) {
                preMainnetBalance = preMainnetBalance - amt;
                postMainnetBalance = postMainnetBalance + amt;
            }
        } else {
            postMainnetReserved = postMainnetReserved - amt;
        }
    }

    function _verifyTipClaimantProof(
        uint64 tipId,
        bytes32 expectedPayeeCm,
        bytes memory sealedEnvelope,
        bytes memory proof
    ) internal view returns (bool) {
        if (proof.length == 32) {
            if (msg.sender == tag40(0)) return false;
            return sha3(abi.encodePacked("fort:bounty:payee:tag:v1:", bytes32(msg.sender), proof)) == expectedPayeeCm;
        }
        if (proof.length == 5293) {
            bytes memory pk = _slice(proof, 0, 1952);
            bytes memory sig = _slice(proof, 1952, 3309);
            bytes memory salt = _slice(proof, 5261, 32);
            if (sha3(abi.encodePacked("fort:bounty:payee:pk:v1:", sha3(pk), salt)) != expectedPayeeCm) {
                return false;
            }
            bytes32 dg = sha3(
                abi.encodePacked(
                    "fort:bounty:tip-claim:v1:",
                    chainId,
                    genesisHash,
                    this.address,
                    tipId,
                    sha3(sealedEnvelope)
                )
            );
            return crypto.verifyMlDsa65(pk, abi.encodePacked(dg), sig);
        }
        return false;
    }

    function _defaultDaoForChain(uint64 cid) internal pure returns (address) {
        if (cid == 4134) {
            return address(bytes32(0x84d1022989611c4515fb92e0dc061a9efab99757958e3ec1d1fc8e84bbd464d1));
        }
        if (cid == 4314) {
            return address(bytes32(0x250e3f457ef3c158637245363d1c2f43730a0365333679b8d63e1a9e7bba7572));
        }
        return address(0);
    }

    function _resolvePayeeCommitment(
        bytes32 reportCommitment,
        bytes32 initialPayeeCommitment,
        bytes32 amendmentKeyHash
    ) internal view returns (bytes32) {
        if (amendmentKeyHash != bytes32(0)) {
            bytes32 ak = _amendKey(reportCommitment, amendmentKeyHash);
            if (_amendSeq[ak] > 0) {
                return _amendPayee[ak];
            }
        }
        return initialPayeeCommitment;
    }

    function _verifyClaimantProof(
        uint64 payoutId,
        bytes32 expectedPayeeCm,
        bytes memory sealedEnvelope,
        bytes memory proof
    ) internal view returns (bool) {
        if (proof.length == 32) {
            if (msg.sender == tag40(0)) return false;
            return sha3(abi.encodePacked("fort:bounty:payee:tag:v1:", bytes32(msg.sender), proof)) == expectedPayeeCm;
        }
        if (proof.length == 5293) {
            bytes memory pk = _slice(proof, 0, 1952);
            bytes memory sig = _slice(proof, 1952, 3309);
            bytes memory salt = _slice(proof, 5261, 32);
            if (sha3(abi.encodePacked("fort:bounty:payee:pk:v1:", sha3(pk), salt)) != expectedPayeeCm) {
                return false;
            }
            bytes32 dg = sha3(
                abi.encodePacked(
                    "fort:bounty:claim:v1:",
                    chainId,
                    genesisHash,
                    this.address,
                    payoutId,
                    sha3(sealedEnvelope)
                )
            );
            return crypto.verifyMlDsa65(pk, abi.encodePacked(dg), sig);
        }
        return false;
    }

    function _verifyMerkle(
        bytes32 root,
        bytes32 leaf,
        bytes32[] memory proof,
        uint64 leafIndex
    ) internal pure returns (bool) {
        bytes32 cur = leaf;
        uint64 n = proof.length;
        uint64 i = 0;
        while (i < n) {
            bytes32 sib = proof[i];
            if (((leafIndex >> i) & 1) == 0) {
                cur = sha3(abi.encodePacked("fort:bounty:node:v1:", cur, sib));
            } else {
                cur = sha3(abi.encodePacked("fort:bounty:node:v1:", sib, cur));
            }
            i = i + 1;
        }
        return cur == root;
    }

    function _longTimelockMs() internal view returns (uint64) {
        return chainId == 4134 ? MAINNET_LONG_TL_MS : TESTNET_LONG_TL_MS;
    }

    function _shortTimelockMs() internal view returns (uint64) {
        return chainId == 4134 ? MAINNET_SHORT_TL_MS : TESTNET_SHORT_TL_MS;
    }

    function _rtKey(uint64 ver, bool isPre, uint8 sev) internal pure returns (bytes32) {
        return sha3(abi.encodePacked("rt:", ver, isPre ? uint8(1) : uint8(0), sev));
    }

    function _amendKey(bytes32 repCm, bytes32 keyHash) internal pure returns (bytes32) {
        return sha3(abi.encodePacked("am:", repCm, keyHash));
    }

    function _setBand(uint64 ver, bool isPre, uint8 sev, uint128 mn, uint128 mx) internal {
        bytes32 k = _rtKey(ver, isPre, sev);
        _rtMin[k] = mn;
        _rtMax[k] = mx;
    }

    function _chkProxiable(address impl) internal view {
        _r(impl != address(0) && impl != this.address);
        bytes memory rt = staticCall(impl, abi.encodeWithSelector(IBountyImplProxiable.proxiableUUID.selector));
        _r(rt.length == 32 && abi.decode(rt, (bytes32)) == FIP1967_IMPL_SLOT);
    }

    function _codeHash(address target) internal view returns (bytes32) {
        bytes memory rt = staticCall(_l1(), abi.encodePacked("FORTCODE", bytes32(target)));
        _r(rt.length == 32);
        bytes32 h = abi.decode(rt, (bytes32));
        _r(h != bytes32(0));
        return h;
    }

    function _isNonZeroBytes(bytes memory b) internal pure returns (bool) {
        uint64 i = 0;
        uint64 n = b.length;
        while (i < n) {
            if (uint8(b[i]) != 0) return true;
            i = i + 1;
        }
        return false;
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

    function _readU16(bytes memory b, uint64 off) internal pure returns (uint16) {
        return uint16(uint8(b[off])) | (uint16(uint8(b[off + 1])) << 8);
    }

    function _readU32(bytes memory b, uint64 off) internal pure returns (uint32) {
        return uint32(uint8(b[off]))
            | (uint32(uint8(b[off + 1])) << 8)
            | (uint32(uint8(b[off + 2])) << 16)
            | (uint32(uint8(b[off + 3])) << 24);
    }

    function _readU64(bytes memory b, uint64 off) internal pure returns (uint64) {
        return uint64(_readU32(b, off)) | (uint64(_readU32(b, off + 4)) << 32);
    }

    function _readU128(bytes memory b, uint64 off) internal pure returns (uint128) {
        return uint128(_readU64(b, off)) | (uint128(_readU64(b, off + 8)) << 64);
    }

    // --- FIP-119 4-Field Disclosure & Commit-Pinned GitHub Blob URL Validation ---

    function _validateDisclosure(
        string memory name,
        string memory reason,
        string memory url,
        bytes32 ratHash
    ) internal pure {
        _r(ratHash != bytes32(0));
        _chkText(name, 1, 128, false);
        _chkText(reason, 1, 512, true);
        _validateGithubBlobUrl(bytes(url));
    }

    function _chkText(string memory s, uint64 minLen, uint64 maxLen, bool allowNl) internal pure {
        bytes memory b = bytes(s);
        uint64 len = b.length;
        _r(len >= minLen && len <= maxLen);
        bool nonWs = false;
        uint64 i = 0;
        while (i < len) {
            uint8 c = uint8(b[i]);
            if (allowNl) {
                _r((c >= 32 && c != 127) || c == 9 || c == 10 || c == 13);
                if (c != 32 && c != 9 && c != 10 && c != 13) nonWs = true;
            } else {
                _r(c >= 32 && c != 127);
                if (c != 32) nonWs = true;
            }
            i = i + 1;
        }
        _r(nonWs);
    }

    function _validateGithubBlobUrl(bytes memory u) internal pure {
        uint64 len = u.length;
        _r(len >= 70 && len <= 512);
        uint64 i = 0;
        while (i < len) {
            uint8 c = uint8(u[i]);
            _r(c >= 33 && c <= 126 && c != 63 && c != 35 && c != 92);
            i = i + 1;
        }
        bytes memory pfx = bytes("https://github.com/");
        i = 0;
        while (i < 19) {
            _r(u[i] == pfx[i]);
            i = i + 1;
        }
        uint64 ownerStart = 19;
        uint64 slash1 = ownerStart;
        while (slash1 < len && uint8(u[slash1]) != 47) {
            _r(_isIdentChar(uint8(u[slash1])));
            slash1 = slash1 + 1;
        }
        _r(slash1 < len);
        uint64 ownerLen = slash1 - ownerStart;
        _r(ownerLen >= 1 && ownerLen <= 39 && !_isDotSegment(u, ownerStart, ownerLen));

        uint64 repoStart = slash1 + 1;
        uint64 slash2 = repoStart;
        while (slash2 < len && uint8(u[slash2]) != 47) {
            _r(_isIdentChar(uint8(u[slash2])));
            slash2 = slash2 + 1;
        }
        _r(slash2 < len);
        uint64 repoLen = slash2 - repoStart;
        _r(repoLen >= 1 && repoLen <= 100 && !_isDotSegment(u, repoStart, repoLen));

        _r(slash2 + 47 < len);
        _r(
            uint8(u[slash2]) == 47 &&
            uint8(u[slash2 + 1]) == 98 &&
            uint8(u[slash2 + 2]) == 108 &&
            uint8(u[slash2 + 3]) == 111 &&
            uint8(u[slash2 + 4]) == 98 &&
            uint8(u[slash2 + 5]) == 47
        );
        uint64 shaStart = slash2 + 6;
        uint64 k = 0;
        while (k < 40) {
            uint8 h = uint8(u[shaStart + k]);
            _r((h >= 48 && h <= 57) || (h >= 97 && h <= 102));
            k = k + 1;
        }
        _r(uint8(u[shaStart + 40]) == 47);

        uint64 pathStart = shaStart + 41;
        _r(pathStart < len && uint8(u[len - 1]) != 47);
        uint64 segStart = pathStart;
        uint64 j = pathStart;
        while (j <= len) {
            if (j == len || uint8(u[j]) == 47) {
                uint64 segLen = j - segStart;
                _r(segLen >= 1 && !_isDotSegment(u, segStart, segLen));
                segStart = j + 1;
            }
            j = j + 1;
        }
    }

    function _isIdentChar(uint8 c) internal pure returns (bool) {
        return
            (c >= 48 && c <= 57) ||
            (c >= 65 && c <= 90) ||
            (c >= 97 && c <= 122) ||
            c == 45 ||
            c == 46 ||
            c == 95;
    }

    function _isDotSegment(bytes memory u, uint64 start, uint64 segLen) internal pure returns (bool) {
        if (segLen == 1 && uint8(u[start]) == 46) return true;
        if (segLen == 2 && uint8(u[start]) == 46 && uint8(u[start + 1]) == 46) return true;
        return false;
    }
}
