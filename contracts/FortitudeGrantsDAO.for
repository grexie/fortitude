// SPDX-License-Identifier: MIT
pragma forlica ^0.8.0;

/// @title FIP-116: Fortitude Grants DAO v0.9.5 (Protocol V18)
/// @notice Hardened single-contract Grants DAO under Protocol V18's 128 KiB deployment ceiling:
///         - P0-2 (G1): Bounded Grexie bootstrap authority with mandatory 7-day fixed timelock,
///           4-field commit-pinned public disclosure, > 1/3 non-Grexie public veto + 30d cooldown,
///           pending-revocation claim freeze, immediate Grexie veto during bootstrap, and instant
///           irreversible sunset/renounce cancelling all pending bootstrap actions.
///         - P0-3: Hardened Tier 4 FIP-1967 upgrades (k == 5) & freeze (k == 6) with fixed 30d
///           Mainnet (4134) / 1h Maranaia (4314) timelock, > 1/3 non-Grexie public veto, symmetric
///           lock & cancellation lifecycle, code-hash pinning via FORTCODE, and lifecycle events.
///         - P1-1 (G2): Deterministic decay-adjusted per-voter history, paged snapshot & voting-end
///           tally engine with O(20) water-filling concentration cap (zero syncDecayedReputation bias).
///         - P1-2 (G3): 7-day queue deadline, 14-day execution expiry, unavoidable 3-day renewed
///           veto window when execution is delayed > 24h after eta, and idempotent expireProposal.
///         - P1-3 (G4): Bounded 2-cycle milestone disputes, fresh Cycle 1 reviewers, 2% challenger
///           bonds (10..=200 FORT) in separate bondEscrow, bond slashing/refunds, terminal outcomes.
///         - P2-1..P2-6: Rolling 30d 20% Grexie rep-reduction cap, extended _noSelf + FRC-135 alias
///           linkage on votes/vetoes/milestones, proportional >= 100 FORT milestone R_grant +
///           180d per-applicant allocation caps, 180d reclaimExpiredGrant clawback, Pool 4 global
///           unique sponsor_id binding, and 180d DAO moderator term expiry.

interface IDaoProxiable {
    function proxiableUUID() external view returns (bytes32);
}

interface IFRC135AliasRegistry {
    function getAlias(bytes32 shortAddress)
        external
        view
        returns (bytes32 owner, uint8 ownerKind, uint64 regNonce, uint64 createdAt, uint8 status);
}

interface IGrexieAuthorityRegistry {
    function authorityOf(bytes40 contractTag) external view returns (bytes40);
    function isOperational(bytes40 contractTag, bytes40 caller) external view returns (bool);
    function authorityEpochOf(bytes40 contractTag) external view returns (uint64);
    function verifyAndRecordRecoveryCancel(
        bytes32 actionDigest,
        bytes memory signerIndices,
        bytes memory packedSigs
    ) external returns (bool);
    function consumeExternalCancelByTag(bytes32 actionDigest) external returns (bool);
}

interface IBugBountyTopUp {
    function topUpFromDao(uint8 bucket) external returns (uint128);
}

contract FortitudeGrantsDAO {
    // --- Existing FIP-1967 events ---
    event Upgraded(bytes32 indexed implementation);
    event ImplementationFrozen(bytes32 indexed implementation);

    // --- G1: Bounded Bootstrap Authority events ---
    event BootstrapActionScheduled(
        uint64 indexed actionId,
        uint8 kind,
        uint64 targetId,
        tag40 targetTag,
        uint128 amount,
        string targetName,
        string reason,
        string rationaleUrl,
        bytes32 rationaleHash,
        uint64 executeAfter,
        uint64 expiresAt
    );
    event BootstrapActionExecuted(uint64 indexed actionId, uint8 kind, uint64 targetId, tag40 targetTag);
    event BootstrapActionCancelled(uint64 indexed actionId, string reason);
    event BootstrapActionVetoed(uint64 indexed actionId, uint64 vetoWeight, uint64 snapshotPower);
    event AuthorityVetoed(uint64 indexed proposalId, string reason);
    event BootstrapEnded(uint64 endedAt, tag40 caller);

    // --- P0-3: Upgrade & Freeze lifecycle events ---
    event DaoUpgradeScheduled(
        uint64 indexed proposalId,
        bytes32 currentImpl,
        bytes32 newImpl,
        bytes32 newCodeHash,
        uint64 scheduledAt,
        uint64 executeAfter
    );
    event DaoFreezeScheduled(
        uint64 indexed proposalId,
        bytes32 currentImpl,
        bytes32 currentCodeHash,
        uint64 scheduledAt,
        uint64 executeAfter
    );
    event DaoUpgradeCancelled(uint64 indexed proposalId, string reason);

    // --- G3: Expiry & Delayed Execution Renewed Veto events ---
    event DelayedExecutionVetoWindowOpened(uint64 indexed proposalId, uint64 renewedVetoEndsAt);
    event ProposalExpired(uint64 indexed proposalId);

    // --- G4: Bounded Milestone Dispute & Challenger Bond events ---
    event MilestoneChallenged(
        uint64 indexed grantId,
        uint8 milestoneIdx,
        uint8 cycle,
        tag40 challenger,
        uint64 weight,
        uint128 bond,
        uint64 cumulativeWeight,
        uint64 snapshotPower
    );
    event MilestoneReopened(uint64 indexed grantId, uint8 milestoneIdx);
    event MilestoneDisputeOpened(uint64 indexed grantId, uint8 milestoneIdx, uint64 disputeProposalId);
    event MilestoneDisputeClosed(
        uint64 indexed grantId,
        uint8 milestoneIdx,
        uint128 returnedEscrow,
        uint128 preservedClaimable
    );
    event ChallengeBondsSlashed(uint64 indexed grantId, uint8 milestoneIdx, uint8 poolId, uint128 amount);
    event ChallengeBondsRefundable(uint64 indexed grantId, uint8 milestoneIdx, uint128 totalAmount);
    event ChallengeBondRefunded(uint64 indexed grantId, uint8 milestoneIdx, tag40 challenger, uint128 amount);

    // --- P2-4: 180-Day Grant Escrow Clawback event ---
    event GrantEscrowReclaimed(uint64 indexed grantId, uint128 returnedAmount, uint128 preservedClaimable);

    // --- FIP-120 & Smart-Contract Split Delivery events ---
    event DaoBountyTopUpExecuted(uint64 indexed proposalId, uint8 poolId, uint8 bucket, uint128 amount);
    event GrantClaimedSplit(
        uint64 indexed grantId,
        address contractRecipient,
        uint16 contractShareBps,
        uint128 walletAmount,
        uint128 contractAmount
    );

    // --- Constants ---
    uint8 private constant POOL_SPONSORED = 4;
    uint8 private constant ST_VOTE = 1;
    uint8 private constant ST_QUEUE = 2;
    uint8 private constant ST_AWARD = 3;
    uint8 private constant ST_DONE = 4;
    uint8 private constant ST_REJ = 5;
    uint8 private constant ST_VETO = 6;
    uint8 private constant ST_REV = 7;

    uint8 private constant BK_AWARD = 1;
    uint8 private constant BK_REVOKE = 2;
    uint8 private constant BK_SET_REP = 3;
    uint8 private constant BK_SET_QCAP = 4;
    uint8 private constant BK_SET_GOV = 5;
    uint8 private constant BK_ADD_MOD = 6;
    uint8 private constant BK_UNBLACKLIST = 7;
    uint8 private constant BK_TRANSFER_AUTH = 8;
    uint8 private constant BK_BRIDGE_P4 = 9;
    uint8 private constant BK_RECORD_P4_USAGE = 10;
    uint8 private constant BK_SET_ALIAS_REG = 11;

    uint8 private constant BA_PENDING = 1;
    uint8 private constant BA_EXECUTED = 2;
    uint8 private constant BA_CANCELLED = 3;
    uint8 private constant BA_VETOED = 4;

    uint8 private constant MS_BOND_REFUNDABLE = 1;
    uint8 private constant MS_BOND_SLASHED = 2;

    uint16 private constant BPS = 10000;
    uint64 private constant HOUR_MS = 3600000;
    uint64 private constant DAY_MS = 86400000;
    uint64 private constant WEEK_MS = 604800000;
    uint64 private constant EXEC_DEADLINE_MS = 1209600000; // 14d
    uint64 private constant RENEW_VETO_MS = 259200000;     // 3d
    uint64 private constant COOLDOWN_30D_MS = 2592000000;  // 30d
    uint64 private constant QTR_MS = 7776000000;           // 90d
    uint64 private constant BOOT_MAX_MS = 15552000000;     // 180d
    uint64 private constant MAX_CLIFF_MS = 157680000000;   // 5y
    uint64 private constant MAX_VEST_MS = 630720000000;    // 20y
    uint64 private constant MAX_P4_MS = 31536000000;       // 365d
    uint64 private constant INLINE_SCAN_LIMIT = 128;
    uint256 private constant MASK64 = 18446744073709551615;

    uint128 private constant F10   = 10000000000000000000;
    uint128 private constant F100  = 100000000000000000000;
    uint128 private constant F200  = 200000000000000000000;
    uint128 private constant F10K  = 10000000000000000000000;
    uint128 private constant F40K  = 40000000000000000000000;
    uint128 private constant F50K  = 50000000000000000000000;
    uint128 private constant F60K  = 60000000000000000000000;
    uint128 private constant F75K  = 75000000000000000000000;
    uint128 private constant F105K = 105000000000000000000000;
    uint128 private constant F147K = 147000000000000000000000;
    uint128 private constant F150K = 150000000000000000000000;
    uint128 private constant F180K = 180000000000000000000000;
    uint128 private constant F350K = 350000000000000000000000;
    uint128 private constant F441K = 441000000000000000000000;
    uint128 private constant F540K = 540000000000000000000000;
    uint128 private constant F1M   = 1000000000000000000000000;

    // =========================================================================
    // PRESERVED STORAGE SLOTS 0..66 (EXACT v0.9.0 / v0.9.4 LAYOUT — DO NOT ALTER)
    // =========================================================================

    // --- Governance configuration (slots 0..6) ---
    uint64 public chainId;
    bytes32 public genesisHash;
    tag40 public grantAuthority;
    tag40 private _pendAuth;
    bool public bootstrapMode;
    uint64 public bootstrapSunsetMs;
    uint64 public votingPeriodMs;
    uint64 public timelockMs;
    uint16 public quorumBps;
    uint16 public approvalBps;
    uint64 private _totPow;
    uint64 private _qualVoters;
    uint64 private _pVT;  // legacy v0.9.4 slot preserved
    uint64 private _pQAE; // legacy v0.9.4 slot preserved
    uint64 private _pEta; // legacy v0.9.4 slot preserved

    // --- Ring-fenced treasury custody & rolling caps (slots 7..12) ---
    mapping(uint8 => uint128) public poolAvailable;
    mapping(uint8 => uint128) private _pAlloc;
    mapping(uint8 => uint128) private _pClaim;
    mapping(uint8 => uint128) private _pQCap;
    mapping(uint8 => mapping(uint64 => uint128)) private _pBkt;
    uint128 private _escrow;

    // --- Open participant & forts3 registry (slots 12..27) ---
    uint64 public participantCount;
    mapping(uint64 => tag40) private _pAt;
    // _pR[a]: reg(1) | slash(1<<1) | valBps(14<<2) | granBps(14<<16) | revBps(14<<30) | units(20<<44)
    mapping(tag40 => uint64) private _pR;
    mapping(tag40 => uint64) private _pRegAt;
    mapping(tag40 => uint64) private _pUpdAt;
    mapping(tag40 => uint64) private _pTrkPow;
    mapping(tag40 => uint64) private _pPrevBase;
    mapping(tag40 => uint64) private _pChgAt;
    mapping(tag40 => string) private _pHandle;
    mapping(tag40 => string) private _pUri;
    mapping(tag40 => bytes32) private _pSpk;
    mapping(tag40 => bytes) private _pVek;
    mapping(tag40 => bytes32) private _pDisp;
    mapping(bytes32 => tag40) public tagByDisplayAddr;
    mapping(bytes32 => tag40) private _spkOwner;
    mapping(bytes32 => uint8) private _spkFl; // bit0=bl, bit1=slash, bits2..7=activeProps

    // --- Grant proposals & vesting (slots 28..43) ---
    uint64 public proposalCount;
    // _prC[id]: pool(3) | st(3<<3) | upf(14<<6) | ms(4<<20) | msOk(4<<24) | awWk(16<<28) | vCnt(20<<44)
    mapping(uint64 => uint64) private _prC;
    mapping(uint64 => tag40) private _prApp;
    mapping(uint64 => string) private _prTitle;
    mapping(uint64 => string) private _prUri;
    mapping(uint64 => bytes32) private _prHash;
    mapping(uint64 => uint128) private _prReq;
    mapping(uint64 => uint128) private _prClm;
    mapping(uint64 => uint64) private _prCliff;
    mapping(uint64 => uint64) private _prVest;
    mapping(uint64 => uint64) private _prCrt;
    mapping(uint64 => uint64) private _prEnd;
    mapping(uint64 => uint64) private _prEta;
    mapping(uint64 => uint64) private _prVst;
    mapping(uint64 => uint64) private _prSnapP;
    mapping(uint64 => uint64) private _prSnapC; // q(14)|a(14<<14)|tlSec(32<<28)|cap(1<<60)

    // --- Milestones, voting & disputes (slots 44..54) ---
    mapping(uint64 => uint64) private _msS; // cnt(8) | ep(8<<8) | readyAt(48<<16)
    mapping(bytes32 => bool) private _bk;
    mapping(uint64 => uint64) private _prY;
    mapping(uint64 => uint64) private _prN;
    mapping(uint64 => uint64) private _prA;
    mapping(uint64 => uint64) private _prV;
    mapping(uint64 => uint64) private _msRnd;
    mapping(uint64 => uint64) private _msChW;
    mapping(tag40 => uint8) private _govAct;
    mapping(uint64 => tag40) private _govOwn;
    mapping(uint64 => uint64) private _govP; // kind(4) | vb(14<<4) | rb(14<<18) | su(20<<32)

    // --- Pool 4 sponsorship & L1 FORT103F bridge (slots 55..59) ---
    mapping(uint64 => bytes32) private _prSc;
    mapping(uint64 => uint128) private _prFee;
    mapping(uint64 => uint128) private _prEp;
    mapping(bytes32 => uint64) private _scM; // fl(8) | pid(56<<8)
    mapping(bytes32 => bytes32) private _scSid;

    // --- Moderators (slot 60) ---
    mapping(tag40 => uint8) private _mod;

    // --- Active voter index & milestone challenge snapshots (slots 61..66) ---
    tag40 private _initAuth;
    mapping(uint64 => tag40) private _vAt;
    mapping(tag40 => uint64) private _vIdx;
    mapping(uint64 => uint64) private _msSnapT;
    mapping(uint64 => uint64) private _msSnapP;
    mapping(uint64 => uint64) private _msSnapM;

    // =========================================================================
    // v0.9.5 APPENDED STORAGE (STRICTLY AFTER SLOT 66 `_msSnapM`)
    // =========================================================================

    // --- G1: Bounded Bootstrap Authority ---
    bool private _bootRetired;
    uint64 private _bootEpoch;
    uint64 public bootstrapActionCount;
    mapping(uint64 => uint8) private _baKind;
    mapping(uint64 => uint8) private _baState;
    mapping(uint64 => uint64) private _baBootEpoch;
    mapping(uint64 => uint64) private _baTargetId;
    mapping(uint64 => tag40) private _baTag;
    mapping(uint64 => uint128) private _baAmount;
    mapping(uint64 => uint64) private _baParam1;
    mapping(uint64 => uint64) private _baParam2;
    mapping(uint64 => bytes32) private _baExtraHash;
    mapping(uint64 => bytes32) private _baExtraHash2;
    mapping(uint64 => bytes) private _baSpk;
    mapping(uint64 => bytes) private _baSsig;
    mapping(uint64 => string) private _baTargetName;
    mapping(uint64 => string) private _baReason;
    mapping(uint64 => string) private _baUrl;
    mapping(uint64 => bytes32) private _baRatHash;
    mapping(uint64 => uint64) private _baSchedAt;
    mapping(uint64 => uint64) private _baExecAfter;
    mapping(uint64 => uint64) private _baExpiresAt;
    mapping(uint64 => uint64) private _baSnapId;
    mapping(uint64 => uint64) private _baVetoW;
    mapping(uint64 => bytes32) private _baFp;
    mapping(bytes32 => uint64) private _vetoCooldown;
    mapping(uint64 => uint64) private _grantRevBootId;
    mapping(uint64 => uint64) private _prPendBootAw;

    // --- P2-1: Rolling 30-day 20% Grexie reputation-reduction cap ---
    mapping(uint64 => uint64) private _bootRepRedDay;
    uint64 private _bootRedBase;

    // --- P0-3: Upgrade / Freeze code-hash pinning ---
    mapping(uint64 => bytes32) private _prCodeHash;

    // --- G2: Deterministic Per-Voter History & Paged Snapshot / Tally Engine ---
    uint64 private _allVoterCount;
    mapping(uint64 => tag40) private _allVoters;
    mapping(tag40 => bool) private _allVoterSeen;
    mapping(tag40 => uint64) private _pHistLen;
    mapping(bytes32 => uint256) private _pHist;

    uint64 private _snapCount;
    mapping(uint64 => uint64) private _snTs;
    mapping(uint64 => bool) private _snStrictLt;
    mapping(uint64 => uint64) private _snTotalVoters;
    mapping(uint64 => uint64) private _snCursor;
    mapping(uint64 => bool) private _snDone;
    mapping(uint64 => uint64) private _snAllCnt;
    mapping(uint64 => uint64) private _snAllSum;
    mapping(uint64 => uint64) private _snAllEff;
    mapping(uint64 => uint64) private _snAllCap;
    mapping(uint64 => uint64) private _snNgCnt;
    mapping(uint64 => uint64) private _snNgSum;
    mapping(uint64 => uint64) private _snNgEff;
    mapping(uint64 => uint64) private _snNgCap;
    mapping(bytes32 => uint256) private _snTopW;

    mapping(uint64 => uint64) private _prCrtSnap;
    mapping(uint64 => uint64) private _prEndSnap;
    mapping(uint64 => uint64) private _prVoteCnt;
    mapping(bytes32 => tag40) private _prVoteVoter;
    mapping(bytes32 => uint8) private _prVoteChoice;
    mapping(uint64 => uint64) private _prTallyCur;
    mapping(uint64 => bool) private _prTallyDone;
    mapping(uint64 => uint64) private _prTallyY;
    mapping(uint64 => uint64) private _prTallyN;
    mapping(uint64 => uint64) private _prTallyA;
    mapping(uint64 => uint64) private _prVetoSnapP;
    mapping(uint64 => uint64) private _prVetoSnapCap;

    // --- G3: Proposal Expiry, Renewed 3d Veto Window & Idempotent Slot Release ---
    mapping(uint64 => bool) private _prExpired;
    mapping(uint64 => uint64) private _prRenewEnd;
    mapping(uint64 => bool) private _prSlotRel;

    // --- G4: Bounded Milestone Disputes, Challenger Bonds & Preserved Claimables ---
    uint128 public bondEscrow;
    mapping(uint64 => uint64) private _msSnapId;
    mapping(uint64 => uint64) private _grantActiveDispute;
    mapping(bytes32 => uint128) private _msTotalBond;
    mapping(bytes32 => uint8) private _msBondStatus;
    mapping(bytes32 => uint128) private _msChallengerBond;
    mapping(bytes32 => bool) private _msChallengerClaimed;
    mapping(uint64 => bool) private _prGrantClosed;
    mapping(uint64 => uint128) private _prFrozenClaimable;
    mapping(uint64 => bool) private _prGrantSlotRel;

    // --- P2-2: Optional FRC-135 Alias Registry ---
    address public aliasRegistry;
    mapping(tag40 => bytes32) private _pAlias;

    // --- P2-3: Proportional Milestone R_grant & 180d Applicant Cap ---
    mapping(uint64 => uint64) private _prRepCredited;
    mapping(bytes32 => mapping(uint64 => uint128)) private _appBkt;
    mapping(bytes32 => uint8) private _appActGrants;

    // --- P2-5: Pool 4 Global Permanent Sponsor ID Binding ---
    mapping(bytes32 => uint64) private _sidToGrant;

    // --- P2-6: 180-Day DAO Moderator Term Expiry ---
    mapping(tag40 => uint64) private _modExp;

    // --- v0.9.5 Wave 2: GrexieAuthorityRegistry, Bounty Top-Up & Grant Contract Split ---
    address public authorityRegistry;
    address public bugBountyProxy;
    mapping(uint64 => uint64) private _baAuthEpoch;
    mapping(uint64 => address) private _prSplitTarget;
    mapping(uint64 => uint16) private _prSplitBps;
    mapping(uint64 => bytes) private _prSplitData;
    bool private _claimLock;

    // =========================================================================
    // Constructors & Initialization
    // =========================================================================

    constructor(
        uint64 _chainId,
        uint64 _votingPeriodMs,
        uint64 _timelockMs,
        uint16 _quorumBps,
        uint16 _approvalBps
    ) {
        if (_chainId == 0) {
            _r(sload(FIP1967_IMPL_SLOT) == bytes32(0) && chainId == 0 && genesisHash == bytes32(0));
            chainId = 18446744073709551615;
            genesisHash = bytes32(uint256(1));
            sstore(_selfSlot(), bytes32(this.address));
        } else {
            if (sload(FIP1967_IMPL_SLOT) == bytes32(0)) {
                sstore(_selfSlot(), bytes32(this.address));
            }
            _initCore(_chainId, bytes32(0), _votingPeriodMs, _timelockMs, _quorumBps, _approvalBps);
        }
    }

    function initProxyCore(
        uint64 _chainId,
        uint64 _votingPeriodMs,
        uint64 _timelockMs,
        uint16 _quorumBps,
        uint16 _approvalBps
    ) external {
        _r(sload(FIP1967_IMPL_SLOT) != bytes32(0) && sload(FIP1967_ADMIN_SLOT) == bytes32(this.address));
        _initCore(_chainId, bytes32(0), _votingPeriodMs, _timelockMs, _quorumBps, _approvalBps);
    }

    /// @notice Pre-genesis binding of custom `authorityRegistry` and `bugBountyProxy` addresses
    ///         (used on synthetic test chains; Mainnet 4134 & Maranaia 4314 auto-bind canonical addresses).
    function initAuthorityConfig(address _reg, address _bounty) external {
        _r(genesisHash == bytes32(0) && _reg != address(0));
        _r(authorityRegistry == address(0) || _regIsOperational(msg.sender));
        authorityRegistry = _reg;
        if (_bounty != address(0)) {
            bugBountyProxy = _bounty;
        }
    }

    function initWithGenesis(
        uint64 _chainId,
        bytes32 _genesisHash,
        uint64 _votingPeriodMs,
        uint64 _timelockMs,
        uint16 _quorumBps,
        uint16 _approvalBps
    ) external {
        _r(_genesisHash != bytes32(0) && genesisHash == bytes32(0));
        if (chainId == 0) {
            _initCore(_chainId, _genesisHash, _votingPeriodMs, _timelockMs, _quorumBps, _approvalBps);
        } else {
            _r(_regIsOperational(msg.sender) && _chainId == chainId);
            genesisHash = _genesisHash;
        }
    }

    function _initCore(
        uint64 _chainId,
        bytes32 _genesisHash,
        uint64 _votingPeriodMs,
        uint64 _timelockMs,
        uint16 _quorumBps,
        uint16 _approvalBps
    ) internal {
        _r(chainId == 0 && _chainId != 0 && msg.sender != tag40(0) && !_bootRetired);
        chainId = _chainId;
        genesisHash = _genesisHash;
        _chkGov(_votingPeriodMs, _timelockMs, _quorumBps, _approvalBps);

        address defReg = _defaultRegForChain(_chainId);
        if (defReg != address(0)) authorityRegistry = defReg;
        address defBty = _defaultBountyForChain(_chainId);
        if (defBty != address(0)) bugBountyProxy = defBty;

        grantAuthority = msg.sender;
        bootstrapMode = true;
        bootstrapSunsetMs = block.timestamp + BOOT_MAX_MS;
        votingPeriodMs = _votingPeriodMs;
        timelockMs = _timelockMs;
        quorumBps = _quorumBps;
        approvalBps = _approvalBps;

        (uint128 initCust, , ) = custody.balances();
        if (initCust > 0) {
            poolAvailable[3] = poolAvailable[3] + initCust;
        }

        _pR[msg.sender] = 28329604324416;
        _pUpdAt[msg.sender] = block.timestamp;
        _pTrkPow[msg.sender] = 10000;
        _totPow = 10000;
        _qualVoters = 1;
        _initAuth = msg.sender;
        _vAt[0] = msg.sender;
        _vIdx[msg.sender] = 1;
        _regVoter(msg.sender);
        _pushHist(msg.sender, block.timestamp, block.timestamp, 10000, false);
    }

    function currentGrantAuthority() external view returns (tag40) {
        return _regAuthority();
    }

    // =========================================================================
    // 1. Treasury, Bounded Bootstrap Authority (G1) & Authority Retirement
    // =========================================================================

    function totalActiveVotingPower() external view returns (uint128) {
        (uint64 allEff, , , ) = _computeLiveEff(_liveTs());
        return uint128(allEff);
    }

    function fundPool(uint8 poolId) external returns (uint128) {
        _r(poolId >= 1 && poolId <= 4);
        uint128 v = custody.accept();
        _r(v > 0);
        poolAvailable[poolId] = poolAvailable[poolId] + v;
        return v;
    }

    // --- G1: Disclosed 7-Day Fixed-Timelock Grexie Bootstrap Entrypoints ---

    function _sb(
        uint8 kind,
        uint64 targetId,
        tag40 targetTag,
        uint128 amount,
        uint64 param1,
        uint64 param2,
        bytes32 extraHash,
        string memory targetName,
        string memory reason,
        string memory rationaleUrl,
        bytes32 rationaleHash
    ) internal returns (uint64) {
        _rba();
        return _schedBoot(kind, targetId, targetTag, amount, param1, param2, extraHash, bytes32(0), "", "", targetName, reason, rationaleUrl, rationaleHash);
    }

    function scheduleBootstrapAction(
        uint8 kind,
        uint64 targetId,
        tag40 targetTag,
        uint128 amount,
        uint64 param1,
        uint64 param2,
        bytes32 extraHash,
        string memory targetName,
        string memory reason,
        string memory rationaleUrl,
        bytes32 rationaleHash
    ) external returns (uint64) {
        _r(kind >= BK_AWARD && kind <= BK_SET_ALIAS_REG && kind != BK_BRIDGE_P4 && kind != BK_TRANSFER_AUTH);
        return _sb(kind, targetId, targetTag, amount, param1, param2, extraHash, targetName, reason, rationaleUrl, rationaleHash);
    }

    function authorityAwardGrant(uint64 id, string memory tn, string memory rs, string memory ru, bytes32 rh) external returns (uint64) {
        return _sb(BK_AWARD, id, _prApp[id], _prReq[id], 0, 0, bytes32(0), tn, rs, ru, rh);
    }

    function revokeGrant(uint64 id, bool fs, string memory tn, string memory rs, string memory ru, bytes32 rh) external returns (uint64) {
        return _sb(BK_REVOKE, id, _prApp[id], 0, fs ? 1 : 0, 0, bytes32(0), tn, rs, ru, rh);
    }

    function setReputation(tag40 a, uint16 vb, uint64 su, uint16 rb, string memory tn, string memory rs, string memory ru, bytes32 rh) external returns (uint64) {
        return _sb(BK_SET_REP, 0, a, 0, uint64(vb) | (uint64(rb) << 16), su, bytes32(0), tn, rs, ru, rh);
    }

    function slashValidatorStanding(tag40 a, string memory tn, string memory rs, string memory ru, bytes32 rh) external returns (uint64) {
        return _sb(BK_SET_REP, 0, a, 0, 0, 0, bytes32(0), tn, rs, ru, rh);
    }

    function setPoolQuarterlyCap(uint8 poolId, uint128 cap, string memory tn, string memory rs, string memory ru, bytes32 rh) external returns (uint64) {
        return _sb(BK_SET_QCAP, uint64(poolId), tag40(0), cap, 0, 0, bytes32(0), tn, rs, ru, rh);
    }

    function setGovernanceParams(uint64 v, uint64 t, uint16 q, uint16 a, string memory tn, string memory rs, string memory ru, bytes32 rh) external returns (uint64) {
        return _sb(BK_SET_GOV, 0, tag40(0), 0, v | (t << 32), uint64(q) | (uint64(a) << 16), bytes32(0), tn, rs, ru, rh);
    }

    function scheduleSetModerator(tag40 a, string memory tn, string memory rs, string memory ru, bytes32 rh) external returns (uint64) {
        return _sb(BK_ADD_MOD, 0, a, 0, 0, 0, bytes32(0), tn, rs, ru, rh);
    }

    function scheduleUnblacklist(tag40 a, bytes32 d, string memory tn, string memory rs, string memory ru, bytes32 rh) external returns (uint64) {
        return _sb(BK_UNBLACKLIST, 0, a, 0, 0, 0, d, tn, rs, ru, rh);
    }

    function _noDirectAuth() internal pure {
        revert("use GrexieAuthorityRegistry");
    }

    function scheduleTransferGrantAuthority(tag40, string memory, string memory, string memory, bytes32) external pure returns (uint64) {
        _noDirectAuth();
    }

    function scheduleBridgePool4ToL1(bytes32 tg, bytes32 sid, bytes memory spk, bytes memory ssig, string memory tn, string memory rs, string memory ru, bytes32 rh) external returns (uint64) {
        _rba();
        uint64 m = _scM[tg];
        uint64 id = m >> 8;
        uint128 rm = (m & 0xFF) == 1 ? (_prReq[id] - _prClm[id]) : 0;
        return _schedBoot(BK_BRIDGE_P4, id, _prApp[id], rm, 0, 0, tg, sid, spk, ssig, tn, rs, ru, rh);
    }

    function recordSponsoredUsage(bytes32 tg, uint128 d, string memory tn, string memory rs, string memory ru, bytes32 rh) external returns (uint64) {
        uint64 m = _scM[tg];
        uint64 id = m >> 8;
        return _sb(BK_RECORD_P4_USAGE, id, _prApp[id], d, 0, 0, tg, tn, rs, ru, rh);
    }

    function scheduleSetAliasRegistry(address reg, string memory tn, string memory rs, string memory ru, bytes32 rh) external returns (uint64) {
        return _sb(BK_SET_ALIAS_REG, 0, tag40(0), 0, 0, 0, bytes32(reg), tn, rs, ru, rh);
    }

    function transferGrantAuthority(tag40) external pure {
        _noDirectAuth();
    }

    function acceptGrantAuthority(uint64) external pure {
        _noDirectAuth();
    }

    /// @notice Direct recovery-set cancellation of any pending G1 bootstrap action via `GrexieAuthorityRegistry`.
    function recoveryCancelBootstrapAction(
        uint64 actionId,
        string memory reason,
        bytes memory signerIndices,
        bytes memory packedSigs
    ) external {
        _r(actionId >= 1 && actionId <= bootstrapActionCount && _baState[actionId] == BA_PENDING);
        _chkText(reason, 1, 512, true);
        address reg = _regAddr();
        _r(reg != address(0));
        bytes32 ad = sha3(abi.encodePacked("dao:cancel-boot:", actionId, sha3(bytes(reason))));
        if (signerIndices.length == 0 && packedSigs.length == 0) {
            _r(IGrexieAuthorityRegistry(reg).consumeExternalCancelByTag(ad));
        } else {
            _r(IGrexieAuthorityRegistry(reg).verifyAndRecordRecoveryCancel(ad, signerIndices, packedSigs));
        }
        _cancelBoot(actionId, reason);
    }

    function advanceBootstrapSnapshot(uint64 actionId, uint64 maxSteps) external returns (bool) {
        _r(_bootActionAlive(actionId));
        uint64 sid = _baSnapId[actionId];
        _r(sid > 0);
        return _advanceSnap(sid, maxSteps);
    }

    function executeBootstrapAction(uint64 actionId) external {
        _execBoot(actionId);
    }

    function cancelBootstrapAction(uint64 actionId) external {
        _rba();
        _r(_baState[actionId] == BA_PENDING && _baBootEpoch[actionId] == _bootEpoch);
        _cancelBoot(actionId, "authority_cancelled");
    }

    function authorityVetoBootstrapAction(uint64 actionId, string memory reason) external {
        _rba();
        _chkText(reason, 1, 512, true);
        _r(_baState[actionId] == BA_PENDING && _baBootEpoch[actionId] == _bootEpoch);
        _cancelBoot(actionId, reason);
    }

    function expireBootstrapAction(uint64 actionId) external {
        _r(actionId >= 1 && actionId <= bootstrapActionCount);
        _r(_baState[actionId] == BA_PENDING);
        bool dead = !_bootActionAlive(actionId);
        if (!dead && _baKind[actionId] == BK_AWARD) {
            uint64 pid = _baTargetId[actionId];
            uint64 st = (_prC[pid] >> 3) & 7;
            if (isProposalExpired(pid) || (st != ST_VOTE && st != ST_QUEUE)) {
                dead = true;
            }
        }
        _r(dead);
        _cancelBoot(actionId, "expired");
    }

    function publicVetoBootstrapAction(uint64 actionId) external {
        _r(_bootActionAlive(actionId));
        tag40 v = msg.sender;
        _r(!_isGrexieIdentity(v));
        uint64 sid = _baSnapId[actionId];
        if (!_snDone[sid] && _allVoterCount <= INLINE_SCAN_LIMIT) {
            _advanceSnap(sid, INLINE_SCAN_LIMIT);
        }
        _r(_snDone[sid]);
        _dedupVoter(10, actionId, v);

        uint64 snapPow = _snNgEff[sid];
        uint64 snapCap = _snNgCap[sid];
        _r(snapPow > 0);
        uint64 snapRaw = _rawPowAtTs(v, _baSchedAt[actionId], false);
        uint64 curRaw = _rawPowAtTs(v, block.timestamp, false);
        // P2-1: Participant whose OWN reputation would be reduced may use pre-change snapshot weight!
        bool selfReduced = false;
        if (_baKind[actionId] == BK_SET_REP && _sameIdentity(v, _baTag[actionId])) {
            uint64 targetNewPow = _baParam2[actionId] * (_baParam1[actionId] & 0xFFFF);
            if (targetNewPow < snapRaw) {
                selfReduced = true;
            }
        }
        uint64 raw = selfReduced ? snapRaw : (curRaw < snapRaw ? curRaw : snapRaw);
        uint64 pw = _capWith(raw, snapCap);
        _r(pw > 0);
        _touch(v);

        uint64 nv = _baVetoW[actionId] + pw;
        _baVetoW[actionId] = nv;
        if (nv * 3 > snapPow) {
            _baState[actionId] = BA_VETOED;
            _clearBootLinks(actionId);
            _vetoCooldown[_baFp[actionId]] = block.timestamp + COOLDOWN_30D_MS;
            emit BootstrapActionVetoed(actionId, nv, snapPow);
        }
    }

    /// @notice Immediate Grexie veto during bootstrap (first 180d) over any voting/queued DAO proposal
    ///         (including k == 5 upgrades and k == 6 freezes). Cannot reverse executed awards.
    function authorityVetoProposal(uint64 id, string memory reason) external {
        _rba();
        _r(id >= 1 && id <= proposalCount);
        _chkText(reason, 1, 512, true);
        uint64 c = _prC[id];
        uint64 st = (c >> 3) & 7;
        _r((st == ST_VOTE || st == ST_QUEUE) && !isProposalExpired(id));
        _prC[id] = _setSt(c, ST_VETO);
        if ((c & 7) == 0) {
            uint8 gk = uint8(_govP[id] & 15);
            if (gk == 5 || gk == 6) {
                emit DaoUpgradeCancelled(id, reason);
            }
        }
        _cancelLinkedBootAward(id, "authority_vetoed");
        _relSlot(id);
        emit AuthorityVetoed(id, reason);
    }

    function enablePermissionlessDaoMode() external { _ret(); }
    function renounceGrantAuthority() external { _ret(); }

    // =========================================================================
    // 2. Open Registration, ML-DSA-65 Display PoP & Optional FRC-135 Alias Link
    // =========================================================================

    function registerParticipant(
        string memory h,
        string memory u,
        bytes32 d,
        bytes32 s,
        bytes memory v,
        uint32 c,
        bytes32 ct,
        private bytes32 spendSk,
        private bytes32 tagSalt,
        bytes memory zkProof
    ) external shielded {
        circuit {
            require(poseidon2(DOM_SPEND_PK, spendSk) == s);
            bytes32 tctx = poseidon2(0x46540106, this.address, tagSalt);
            require(poseidon2(0x46540107, spendSk, tctx) == ct);
            bind(h);
            bind(u);
            bind(d);
            bind(v);
            bind(c);
        }
        tag40 m = msg.sender;
        _r(ct == bytes32(m) && m != tag40(0) && d == bytes32(0) && bytes(h).length > 0 && bytes(h).length <= 64 && bytes(u).length <= 256);
        _setRecv(m, s, v, c);

        uint64 r = _pR[m];
        if ((r & 1) == 0) {
            uint64 i = participantCount;
            _pAt[i] = m;
            participantCount = i + 1;
            _pR[m] = r | 1;
            _pRegAt[m] = block.timestamp;
        }
        _pHandle[m] = h;
        _pUri[m] = u;
    }

    function linkDisplayAddress(bytes32 d, bytes memory pk, bytes memory sig) external {
        tag40 m = msg.sender;
        _r((_pR[m] & 1) != 0 && d != bytes32(0) && pk.length == 1952 && sig.length == 3309);
        if (_regIsOperational(m)) {
            _bk[_fk(240, 0, d)] = false;
        } else {
            _r(!_bk[_fk(240, 0, d)] && !isProposalBlacklisted(m));
        }
        _r(sha3(abi.encodePacked("fort:addr:v1:", pk)) == d);
        bytes32 dg = sha3(abi.encodePacked("fort:grants:pop:v2:", chainId, genesisHash, this.address, bytes32(m), d));
        _r(crypto.verifyMlDsa65(pk, abi.encodePacked(dg), sig));
        tag40 pr = tagByDisplayAddr[d];
        _r(pr == tag40(0) || pr == m);
        bytes32 od = _pDisp[m];
        if (od != bytes32(0) && od != d) tagByDisplayAddr[od] = tag40(0);
        _pDisp[m] = d;
        tagByDisplayAddr[d] = m;
    }

    /// @notice Links an active FRC-135 alias to the caller for cross-tag identity conflict checks (P2-2).
    function linkAlias(bytes32 shortAddr, bytes memory pk, bytes memory sig) external {
        tag40 m = msg.sender;
        address reg = aliasRegistry;
        _r(reg != address(0) && shortAddr != bytes32(0) && (_pR[m] & 1) != 0);
        (bytes32 owner, uint8 ownerKind, , , uint8 status) = IFRC135AliasRegistry(reg).getAlias(shortAddr);
        _r(status == 1 && owner != bytes32(0));
        if (ownerKind == 1) {
            _r(owner == bytes32(m));
        } else if (ownerKind == 2) {
            _r(pk.length == 1952 && sha3(abi.encodePacked("fort:frc135:pk:v1:", pk)) == owner);
            if (_pDisp[m] != bytes32(0) && sha3(abi.encodePacked("fort:addr:v1:", pk)) == _pDisp[m]) {
                // Already proved possession of this ML-DSA-65 key via linkDisplayAddress
            } else {
                _r(sig.length == 3309);
                bytes32 dg = sha3(abi.encodePacked("fort:grants:alias:v1:", chainId, genesisHash, this.address, bytes32(m), shortAddr));
                _r(crypto.verifyMlDsa65(pk, abi.encodePacked(dg), sig));
            }
        } else {
            _r(false);
        }
        _pAlias[m] = shortAddr;
    }

    function updateReceivingAddress(
        bytes32 s,
        bytes memory v,
        uint32 c,
        bytes32 ct,
        private bytes32 spendSk,
        private bytes32 tagSalt,
        bytes memory zkProof
    ) external shielded {
        circuit {
            require(poseidon2(DOM_SPEND_PK, spendSk) == s);
            bytes32 tctx = poseidon2(0x46540106, this.address, tagSalt);
            require(poseidon2(0x46540107, spendSk, tctx) == ct);
            bind(v);
            bind(c);
        }
        tag40 m = msg.sender;
        _r(ct == bytes32(m) && (_pR[m] & 1) != 0);
        _setRecv(m, s, v, c);
    }

    // =========================================================================
    // 3. Reputation, Activity Renewal, Moderators & DAO Governance Actions
    // =========================================================================

    /// @notice Legacy compatibility view/poke; NEVER mutates history checkpoints or affects quorum/tally (G2).
    function syncDecayedReputation(tag40 a) public returns (uint128) {
        return uint128(_rawPowAtTs(a, block.timestamp, false));
    }

    function refreshMyActivity() external {
        _r(_touch(msg.sender));
    }

    function proposeGovAction(uint8 k, tag40 t, uint16 vb, uint64 su, uint16 rb) external returns (uint64) {
        _r(_rawPowAtTs(msg.sender, block.timestamp, false) > 0 && t != tag40(0) && _govAct[msg.sender] < 2);
        if (k == 5) {
            bytes32 cur = sload(FIP1967_IMPL_SLOT);
            bytes32 ni = bytes32(t);
            _r(vb == 0 && su == 0 && rb == 0 && cur != bytes32(0) && ni != cur && sload(FIP1967_ADMIN_SLOT) == bytes32(this.address) && sload(FIP1967_FROZEN_SLOT) == bytes32(0) && sload(FIP1967_TIMELOCK_SLOT) == bytes32(0));
            _r(block.timestamp >= _vetoCooldown[_upgFp(5, ni)]);
            _chkProx(ni);
            _r(_codeHash(ni) != bytes32(0));
        } else if (k == 6) {
            bytes32 cur = sload(FIP1967_IMPL_SLOT);
            _r(vb == 0 && su == 0 && rb == 0 && cur != bytes32(0) && bytes32(t) == cur && sload(FIP1967_ADMIN_SLOT) == bytes32(this.address) && sload(FIP1967_FROZEN_SLOT) == bytes32(0) && sload(FIP1967_TIMELOCK_SLOT) == bytes32(0));
            _r(block.timestamp >= _vetoCooldown[_upgFp(6, cur)]);
            _r(_codeHash(cur) != bytes32(0));
        } else if (k == 7) {
            _r(vb == 0 && su == 0 && rb == 0);
        } else {
            _r((k == 1 && vb <= BPS && rb <= BPS && su <= 1000000) || (k == 2 && vb <= 1 && !_isGrexieIdentity(t)));
        }
        if (k == 1 && vb > 0 && su > 0 && _allVoterCount <= INLINE_SCAN_LIMIT) {
            (uint64 activeCnt, uint64 rawSum) = _liveActiveRaw(block.timestamp);
            if (activeCnt >= 5) {
                uint64 np = su * uint64(vb);
                uint64 op = _rawPowAtTs(t, block.timestamp, false);
                if (np > op) {
                    uint64 dv = activeCnt >= 20 ? 20 : 5;
                    _r(np * dv <= rawSum - op + np);
                }
            }
        }
        _touch(msg.sender);
        return _newGov(k, t, vb, su, rb);
    }

    function proposeBountyTopUp(uint8 poolId, uint128 amount, uint8 bucket) external returns (uint64) {
        _r(_rawPowAtTs(msg.sender, block.timestamp, false) > 0 && _govAct[msg.sender] < 2);
        uint8 pid = poolId == 0 ? 3 : poolId;
        _r(pid >= 1 && pid <= 3 && bucket <= 1 && amount > 0 && amount <= _aCap(pid));
        address bty = bugBountyProxy != address(0) ? bugBountyProxy : _defaultBountyForChain(chainId);
        _r(bty != address(0) && _codeHash(bytes32(bty)) != bytes32(0));
        _touch(msg.sender);
        uint64 id = _newGov(8, tag40.forSelf(bty), uint16(pid), 0, uint16(bucket));
        _prReq[id] = amount;
        (uint16 sq, uint16 sa, uint64 stl) = _tierCfg(amount);
        uint64 csid = _prCrtSnap[id];
        _prSnapC[id] = _mkSnap(sq, sa, stl, _snDone[csid] ? _cmFromCnt(_snAllCnt[csid]) : 0);
        return id;
    }

    function govUpdateReputation(uint64 id) external {
        _execGov(id);
    }

    function isModerator(tag40 a) public view returns (bool) {
        uint8 m = _mod[a];
        if (m == 2) return block.timestamp < _modExp[a];
        return m == 1 && _ib();
    }

    function moderatorExpiry(tag40 a) external view returns (uint64) {
        if (_mod[a] == 2) return _modExp[a];
        if (_mod[a] == 1 && _ib()) return bootstrapSunsetMs;
        return 0;
    }

    /// @notice Protective-only immediate removal of a bootstrap moderator (`en == false`).
    ///         Appointing a moderator (`en == true`) MUST use `scheduleSetModerator` (7-day timelock, G1).
    function setModerator(tag40 a, bool en) external {
        _rba();
        _r(!en && a != tag40(0) && !_isGrexieIdentity(a));
        if (_mod[a] == 1) _mod[a] = 0;
    }

    /// @notice Immediate protective blacklist addition (`bl == true`) by authority or active moderator.
    ///         Blacklist removal (`bl == false`) by authority MUST use `scheduleUnblacklist` (7-day timelock, G1).
    function setProposalBlacklist(tag40 a, bool bl) external {
        _r(a != tag40(0));
        if (!bl) {
            _r(!_ia() && isModerator(msg.sender));
        }
        _bl(a, _pDisp[a], bl);
    }

    function setDisplayAddrProposalBlacklist(bytes32 d, bool bl) external {
        tag40 curAuth = _regAuthority();
        _r(d != bytes32(0) && (curAuth == tag40(0) || d != _pDisp[curAuth]));
        if (!bl) {
            _r(!_ia() && isModerator(msg.sender));
        }
        _bl(tagByDisplayAddr[d], d, bl);
    }

    function isProposalBlacklisted(tag40 a) public view returns (bool) {
        if (_bk[_fk(241, 0, bytes32(a))]) return true;
        bytes32 d = _pDisp[a];
        if (d != bytes32(0) && _bk[_fk(240, 0, d)]) return true;
        bytes32 s = _pSpk[a];
        return s != bytes32(0) && ((_spkFl[s] & 1) != 0);
    }

    function effectiveVotingPower(tag40 a) public view returns (uint128) {
        return uint128(_rawPowAtTs(a, _liveTs(), false));
    }

    // =========================================================================
    // 4. Open Grant Applications
    // =========================================================================

    function submitProposal(
        uint8 p,
        string memory t,
        string memory u,
        bytes32 h,
        uint128 amt,
        uint16 upf,
        uint64 cl,
        uint64 vs,
        uint8 ms,
        bytes32 sc,
        uint128 fee,
        uint128 ep
    ) external returns (uint64) {
        return _submitCore(p, t, u, h, amt, upf, cl, vs, ms, sc, fee, ep, address(0), 0, "");
    }

    function submitProposalWithSplit(
        uint8 p,
        string memory t,
        string memory u,
        bytes32 h,
        uint128 amt,
        uint16 upf,
        uint64 cl,
        uint64 vs,
        uint8 ms,
        bytes32 sc,
        uint128 fee,
        uint128 ep,
        address contractRecipient,
        uint16 contractShareBps,
        bytes memory contractCalldata
    ) external returns (uint64) {
        return _submitCore(p, t, u, h, amt, upf, cl, vs, ms, sc, fee, ep, contractRecipient, contractShareBps, contractCalldata);
    }

    function getProposalContractSplit(uint64 id) external view returns (address, uint16, bytes memory) {
        _r(id >= 1 && id <= proposalCount);
        return (_prSplitTarget[id], _prSplitBps[id], _prSplitData[id]);
    }

    function _submitCore(
        uint8 p,
        string memory t,
        string memory u,
        bytes32 h,
        uint128 amt,
        uint16 upf,
        uint64 cl,
        uint64 vs,
        uint8 ms,
        bytes32 sc,
        uint128 fee,
        uint128 ep,
        address splitTarget,
        uint16 splitBps,
        bytes memory splitData
    ) internal returns (uint64) {
        tag40 a = msg.sender;
        bytes32 s = _pSpk[a];
        uint8 fl = _spkFl[s];
        _r((_pR[a] & 3) == 1 && s != bytes32(0) && (fl & 3) == 0 && !isProposalBlacklisted(a) && (fl >> 2) < 2 && p >= 1 && p <= 4 && bytes(t).length > 0 && bytes(t).length <= 160 && bytes(u).length <= 512 && amt > 0 && amt <= (p == 1 ? F150K : (p == 2 ? F75K : (p == 3 ? F105K : F40K))) && ms >= 1 && ms <= 12);

        if (splitBps == 0) {
            _r(splitTarget == address(0) && splitData.length == 0);
        } else {
            _r(p != POOL_SPONSORED && splitBps <= BPS && splitTarget != address(0) && splitTarget != this.address && splitTarget != _l1());
            _r(splitData.length <= 256);
            if (splitData.length >= 4) {
                _r(uint8(splitData[0]) != 0 || uint8(splitData[1]) != 0 || uint8(splitData[2]) != 0 || uint8(splitData[3]) != 0);
            }
            if (chainId == 4134 || chainId == 4314) {
                string memory vp = chainId == 4134 ? "fort:4134:fip101:vesting:v1:" : "fort:4314:fip101:vesting:v1:";
                for (uint8 vi = 0; vi < 5; vi = vi + 1) {
                    _r(bytes32(splitTarget) != sha3(abi.encodePacked(vp, vi)));
                }
            }
            _r(_codeHash(bytes32(splitTarget)) != bytes32(0));
        }

        uint8 tr = amt > F50K ? 2 : (amt > F10K ? 1 : 0);
        uint16 tu = 4000 - uint16(tr) * 1000;
        uint8 tm = 1 + tr;
        (uint16 sq, uint16 sa, uint64 stl) = _tierCfg(amt);
        _r(upf <= tu);
        if (p == POOL_SPONSORED) {
            _r(sc != bytes32(0) && upf == 0 && cl == 0 && vs <= MAX_P4_MS && fee > 0 && ep >= fee);
        } else {
            _r(ms >= tm && cl <= MAX_CLIFF_MS && vs <= MAX_VEST_MS);
        }

        _pullV(p);
        uint64 id = proposalCount + 1;
        proposalCount = id;
        _spkFl[s] = fl + 4;

        _prC[id] = uint64(p) | (uint64(ST_VOTE) << 3) | (uint64(upf) << 6) | (uint64(ms) << 20);
        _prApp[id] = a;
        _prTitle[id] = t;
        _prUri[id] = u;
        _prHash[id] = h;
        _prReq[id] = amt;
        _prCliff[id] = cl;
        _prVest[id] = vs;
        if (splitBps > 0) {
            _prSplitTarget[id] = splitTarget;
            _prSplitBps[id] = splitBps;
            if (splitData.length > 0) {
                _prSplitData[id] = splitData;
            }
        }
        uint64 nowTs = block.timestamp;
        _prCrt[id] = nowTs;
        _prEnd[id] = nowTs + votingPeriodMs;
        uint64 csid = _startSnap(nowTs, false);
        _prCrtSnap[id] = csid;
        if (_snDone[csid]) {
            _prSnapP[id] = _snAllEff[csid];
        }
        _prSnapC[id] = _mkSnap(sq, sa, stl, _snDone[csid] ? _cmFromCnt(_snAllCnt[csid]) : 0);

        if (p == POOL_SPONSORED) {
            _prSc[id] = sc;
            _prFee[id] = fee;
            _prEp[id] = ep;
        }
        return id;
    }

    // =========================================================================
    // 5. Voting, Paged Voting-End Tally (G2), Expiry & Renewed Veto (G3), Award
    // =========================================================================

    function castVote(uint64 id, uint8 ch) external {
        uint64 c = _prC[id];
        _r(((c >> 3) & 7) == ST_VOTE && !isProposalExpired(id) && block.timestamp < _prEnd[id] && ch >= 1 && ch <= 3);
        tag40 v = msg.sender;
        bytes32 vk = _fk(0, id, bytes32(v));
        _r(!_bk[vk]);
        _noSelf(v, id);
        uint64 curRaw = _rawPowAtTs(v, block.timestamp, false);
        _r(curRaw > 0);

        _bk[vk] = true;
        uint64 vIdx = _prVoteCnt[id];
        _prVoteVoter[_vk(id, vIdx)] = v;
        _prVoteChoice[_vk(id, vIdx)] = ch;
        _prVoteCnt[id] = vIdx + 1;
        _prC[id] = c + (uint64(1) << 44);
        _touch(v);
    }

    /// @notice Permissionless paged creation-snapshot helper for large (>128) voter sets.
    function advanceProposalSnapshot(uint64 id, uint64 maxSteps) external returns (bool) {
        _r(id >= 1 && id <= proposalCount);
        uint64 sid = _prCrtSnap[id];
        _r(sid > 0);
        bool done = _advanceSnap(sid, maxSteps);
        if (done) {
            _prSnapP[id] = _snAllEff[sid];
        }
        return done;
    }

    /// @notice Permissionless paged voting-end snapshot & ballot tally at fixed `_prEnd[id]` (G2).
    ///         Must reach 100% completion before `queueProposal(id)` can finalize!
    function advanceProposalTally(uint64 id, uint64 maxSteps) external returns (bool) {
        uint64 c = _prC[id];
        _r(((c >> 3) & 7) == ST_VOTE && block.timestamp >= _prEnd[id] && !isProposalExpired(id));
        _r(maxSteps > 0);
        return _advancePropTally(id, maxSteps);
    }

    function queueProposal(uint64 id) external {
        uint64 c = _prC[id];
        _r(((c >> 3) & 7) == ST_VOTE && block.timestamp >= _prEnd[id] && !isProposalExpired(id));

        if (!_prTallyDone[id]) {
            if (_allVoterCount <= INLINE_SCAN_LIMIT && _prVoteCnt[id] <= INLINE_SCAN_LIMIT) {
                _r(_advancePropTally(id, INLINE_SCAN_LIMIT + 1));
            } else {
                _r(false); // Large voter/ballot set: finish advanceProposalTally(id, maxSteps) first!
            }
        }

        uint64 endSid = _prEndSnap[id];
        _r(endSid > 0 && _snDone[endSid] && _prTallyDone[id]);
        uint64 dn = _snAllEff[endSid];
        uint64 y = _prTallyY[id];
        uint64 n = _prTallyN[id];
        uint64 ab = _prTallyA[id];
        uint64 pt = y + n + ab;

        // Publish authoritative voting-end snapshot & capped tallies
        _prSnapP[id] = dn;
        _prVetoSnapP[id] = _snNgEff[endSid];
        _prVetoSnapCap[id] = _snNgCap[endSid];
        _prY[id] = y;
        _prN[id] = n;
        _prA[id] = ab;

        uint64 sc = _prSnapC[id];
        uint64 sq = sc & 0x3FFF;
        uint64 sa = (sc >> 14) & 0x3FFF;
        uint64 stl = ((sc >> 28) & 0xFFFFFFFF) * 1000;

        if (dn > 0 && pt * 10000 >= dn * sq && (y + n > 0) && y * 10000 > (y + n) * sa) {
            if ((c & 7) == 0) {
                uint8 gk = uint8(_govP[id] & 15);
                if (gk == 5 || gk == 6) {
                    // Fix frozen-DAO _govAct slot leak: cleanly reject if already frozen!
                    if (sload(FIP1967_FROZEN_SLOT) != bytes32(0)) {
                        _prC[id] = _setSt(c, ST_REJ);
                        _relSlot(id);
                        emit DaoUpgradeCancelled(id, "frozen");
                        return;
                    }
                    _r(sload(FIP1967_TIMELOCK_SLOT) == bytes32(0));
                    bytes32 cur = sload(FIP1967_IMPL_SLOT);
                    bytes32 tgt = bytes32(_prApp[id]);
                    if (gk == 5) {
                        _r(cur != bytes32(0) && tgt != cur);
                        _chkProx(tgt);
                    } else {
                        _r(cur != bytes32(0) && tgt == cur);
                    }
                    bytes32 ch = _codeHash(tgt);
                    _prCodeHash[id] = ch;
                    sstore(FIP1967_TIMELOCK_SLOT, tgt);
                    sstore(_pendUpdIdSlot(), bytes32(uint256(id)));
                    uint64 etaTs = block.timestamp + stl;
                    _prC[id] = _setSt(c, ST_QUEUE);
                    _prEta[id] = etaTs;
                    if (gk == 5) {
                        emit DaoUpgradeScheduled(id, cur, tgt, ch, block.timestamp, etaTs);
                    } else {
                        emit DaoFreezeScheduled(id, cur, ch, block.timestamp, etaTs);
                    }
                    return;
                }
            }
            _prC[id] = _setSt(c, ST_QUEUE);
            _prEta[id] = block.timestamp + stl;
        } else {
            _prC[id] = _setSt(c, ST_REJ);
            _cancelLinkedBootAward(id, "dao_rejected");
            _relSlot(id);
        }
    }

    function vetoProposal(uint64 id) external {
        uint64 c = _prC[id];
        _r(((c >> 3) & 7) == ST_QUEUE && !isProposalExpired(id));
        tag40 v = msg.sender;
        _r(!_isGrexieIdentity(v));
        _noSelf(v, id);
        _dedupVoter(1, id, v);

        uint64 snapPow = _prVetoSnapP[id];
        uint64 snapCap = _prVetoSnapCap[id];
        _r(snapPow > 0);
        uint64 snapRaw = _rawPowAtTs(v, _prEnd[id], true);
        uint64 curRaw = _rawPowAtTs(v, block.timestamp, false);
        uint64 raw = curRaw < snapRaw ? curRaw : snapRaw;
        uint64 pw = _capWith(raw, snapCap);
        _r(pw > 0);
        _touch(v);

        uint64 nv = _prV[id] + pw;
        _prV[id] = nv;
        if (nv * 3 > snapPow) {
            _prC[id] = _setSt(c, ST_VETO);
            if ((c & 7) == 0) {
                uint8 gk = uint8(_govP[id] & 15);
                if (gk == 5 || gk == 6) {
                    _vetoCooldown[_upgFp(gk, bytes32(_prApp[id]))] = block.timestamp + COOLDOWN_30D_MS;
                    emit DaoUpgradeCancelled(id, "public_veto");
                }
            }
            _cancelLinkedBootAward(id, "dao_vetoed");
            _relSlot(id);
        }
    }

    function finalizeAndAward(uint64 id) external {
        uint64 c = _prC[id];
        if ((c & 7) == 0) {
            _execGov(id);
            return;
        }
        _r(((c >> 3) & 7) == ST_QUEUE && !isProposalExpired(id) && block.timestamp >= _prEta[id]);
        if (!_checkDelayedVetoWindow(id)) {
            return;
        }
        _award(id, c);
    }

    /// @notice Permissionless terminal cleanup of expired voting or queued proposals (G3). Idempotent.
    function expireProposal(uint64 id) external {
        _r(id >= 1 && id <= proposalCount);
        if (_prExpired[id]) {
            return;
        }
        _r(isProposalExpired(id));
        _expireNow(id);
    }

    function isProposalExpired(uint64 id) public view returns (bool) {
        if (_prExpired[id]) return true;
        uint64 c = _prC[id];
        uint64 st = (c >> 3) & 7;
        if (st == ST_VOTE) {
            uint64 endTs = _prEnd[id];
            return endTs > 0 && block.timestamp > endTs + WEEK_MS;
        }
        if (st == ST_QUEUE) {
            uint64 eta = _prEta[id];
            if (eta == 0) return false;
            if (block.timestamp > eta + EXEC_DEADLINE_MS) return true;
            uint64 re = _prRenewEnd[id];
            if (re > 0 && re > eta + EXEC_DEADLINE_MS) return true;
        }
        return false;
    }

    function _award(uint64 id, uint64 c) internal {
        uint8 p = uint8(c & 7);
        _pullV(p);
        uint128 amt = _prReq[id];
        uint128 pa = poolAvailable[p];
        uint64 w = block.timestamp / WEEK_MS;
        _r(pa >= amt && _rSum(p, w, 13) + amt <= _qCap(p) && _rSum(p, w, 52) + amt <= _aCap(p));

        // P2-3: Enforce max 2 concurrently active grants & <= 150k FORT / 180d per applicant identity!
        bytes32 spk = _pSpk[_prApp[id]];
        _r(spk != bytes32(0) && _appActGrants[spk] < 2 && _appSum26(spk, w) + amt <= F150K);
        _appBkt[spk][w] = _appBkt[spk][w] + amt;
        _appActGrants[spk] = _appActGrants[spk] + 1;

        _pBkt[p][w] = _pBkt[p][w] + amt;
        poolAvailable[p] = pa - amt;
        _pAlloc[p] = _pAlloc[p] + amt;
        _prC[id] = _setSt(c, ST_AWARD) | ((w & 0xFFFF) << 28);
        _prVst[id] = block.timestamp;
        _escrow = _escrow + amt;
        _prPendBootAw[id] = 0;

        (uint128 ht, , ) = custody.balances();
        _r(ht >= _escrow + bondEscrow);

        if (p == POOL_SPONSORED) {
            bytes32 tg = _prSc[id];
            _r((_scM[tg] & 1) == 0);
            _scM[tg] = 1 | (id << 8);
        }
    }

    // =========================================================================
    // 6. Bounded Milestone Disputes (G4), Challenger Bonds, Vesting & Clawback
    // =========================================================================

    function requiredChallengeBond(uint64 id) public view returns (uint128) {
        uint64 c = _prC[id];
        uint8 mt = uint8((c >> 20) & 0xF);
        uint128 tot = _prReq[id];
        if (tot == 0) return F10;
        uint128 tranche = mt > 0 ? (tot / uint128(mt)) : tot;
        uint128 b = uint128((uint256(tranche) * 200) / 10000);
        if (b < F10) b = F10;
        if (b > F200) b = F200;
        return b;
    }

    function approveMilestone(uint64 id) external {
        uint64 c = _prC[id];
        uint8 p = uint8(c & 7);
        _r(((c >> 3) & 7) == ST_AWARD && p >= 1 && p != POOL_SPONSORED && !_prGrantClosed[id]);
        uint64 st = _msS[id];
        if ((st >> 16) > 0 && block.timestamp >= (st >> 16)) {
            c = _settleUnchallengedMilestone(id, c);
            st = 0;
        }
        tag40 m = msg.sender;
        uint64 r = _pR[m];
        bytes32 s = _pSpk[m];
        _r((r & 2) == 0 && (s == bytes32(0) || (_spkFl[s] & 2) == 0) && (_ia() || (((r >> 30) & 0x3FFF) >= 5000 && block.timestamp < _pUpdAt[m] + QTR_MS * 2)));
        _noSelf(m, id);

        uint8 cur = uint8((c >> 24) & 0xF);
        uint8 ep = uint8((st >> 8) & 0xFF);
        uint8 cnt = uint8(st & 0xFF);
        _r(cur < uint8((c >> 20) & 0xF) && (st >> 16) == 0 && ep < 2 && cnt < 2);

        // Key WITHOUT `ep` so Cycle 0 reviewers CANNOT re-approve in Cycle 1 (requires 2 fresh reviewers)!
        bytes32 ak = _fk((uint64(1) << 56) | uint64(cur), id, bytes32(m));
        _r(!_bk[ak]);

        _bk[ak] = true;
        _touch(m);
        cnt = cnt + 1;
        uint64 rd = 0;
        if (cnt >= 2) {
            uint64 sid = _startSnap(block.timestamp, false);
            _msSnapId[id] = sid;
            _msSnapT[id] = block.timestamp;
            if (_snDone[sid]) {
                rd = block.timestamp + WEEK_MS;
                _msSnapP[id] = _snAllEff[sid];
                _msSnapM[id] = _snAllCap[sid];
            }
        }
        _msS[id] = uint64(cnt) | (uint64(ep) << 8) | (rd << 16);
    }

    function advanceMilestoneSnapshot(uint64 id, uint64 maxSteps) external returns (bool) {
        uint64 c = _prC[id];
        _r(((c >> 3) & 7) == ST_AWARD && !_prGrantClosed[id]);
        uint64 st = _msS[id];
        uint64 sid = _msSnapId[id];
        _r(uint8(st & 0xFF) >= 2 && (st >> 16) == 0 && sid > 0);
        bool done = _advanceSnap(sid, maxSteps);
        if (done) {
            uint64 rd = block.timestamp + WEEK_MS;
            _msSnapP[id] = _snAllEff[sid];
            _msSnapM[id] = _snAllCap[sid];
            _msS[id] = (st & 0xFFFF) | (rd << 16);
        }
        return done;
    }

    function challengeMilestone(uint64 id) external {
        uint64 c = _prC[id];
        uint8 p = uint8(c & 7);
        // Fix [MEDIUM-3]: strictly require active awarded non-closed grant!
        _r(((c >> 3) & 7) == ST_AWARD && p >= 1 && p != POOL_SPONSORED && !_prGrantClosed[id]);
        uint64 st = _msS[id];
        uint64 rd = st >> 16;
        uint8 ep = uint8((st >> 8) & 0xFF);
        _r(rd > 0 && block.timestamp < rd && ep < 2);
        uint8 cur = uint8((c >> 24) & 0xF);
        tag40 ch = msg.sender;
        // Apply _noSelf and block approving reviewers of milestone `cur` from challenging it!
        _noSelf(ch, id);
        _r(!_bk[_fk((uint64(1) << 56) | uint64(cur), id, bytes32(ch))]);

        // Fix [HIGH-1]: include `ep` in dedup key so honest Cycle 0 challengers can challenge in Cycle 1!
        bytes32 ck = _fk((uint64(2) << 56) | uint64(cur) | (uint64(ep) << 8), id, bytes32(ch));
        _r(!_bk[ck]);

        // G4: Require exact challenger bond (2% of milestone tranche, min 10 / max 200 FORT) in separate bondEscrow!
        uint128 reqBond = requiredChallengeBond(id);
        uint128 paid = custody.accept();
        _r(paid == reqBond);

        uint64 sid = _msSnapId[id];
        _r(sid > 0 && _snDone[sid]);
        uint64 dn = _snAllEff[sid];
        uint64 cap = _snAllCap[sid];
        uint64 pw = _capWith(_rawPowAtTs(ch, _msSnapT[id], false), cap);
        _r(pw > 0 && dn > 0);

        bondEscrow = bondEscrow + paid;
        bytes32 msk = _mbKey(id, cur);
        _msTotalBond[msk] = _msTotalBond[msk] + paid;
        bytes32 cbk = _mbChallengerKey(id, cur, ch);
        _msChallengerBond[cbk] = _msChallengerBond[cbk] + paid;

        _bk[ck] = true;
        _touch(ch);
        uint64 nc = _msChW[id] + pw;
        emit MilestoneChallenged(id, cur, ep, ch, pw, paid, nc, dn);

        if (nc * 10 >= dn) {
            _msChW[id] = 0;
            _msSnapId[id] = 0;
            _msSnapT[id] = 0;
            _msSnapP[id] = 0;
            _msSnapM[id] = 0;
            if (ep == 0) {
                _msS[id] = uint64(1) << 8;
                emit MilestoneReopened(id, cur);
            } else {
                _msS[id] = uint64(2) << 8;
                uint64 dispId = _newGov(3, _prApp[id], uint16(cur), id, 0);
                _grantActiveDispute[id] = dispId;
                emit MilestoneDisputeOpened(id, cur, dispId);
            }
        } else {
            _msChW[id] = nc;
        }
    }

    /// @notice Permissionlessly finalizes an elapsed unchallenged milestone window and unlocks any
    ///         sub-threshold challenger bonds for refund (G4).
    function finalizeMilestone(uint64 id) external {
        uint64 c = _prC[id];
        uint8 p = uint8(c & 7);
        _r(((c >> 3) & 7) == ST_AWARD && p >= 1 && p != POOL_SPONSORED && !_prGrantClosed[id]);
        uint64 rd = _msS[id] >> 16;
        _r(rd > 0 && block.timestamp >= rd);
        _settleUnchallengedMilestone(id, c);
    }

    /// @notice Confidential withdrawal of refunded challenger bonds via OS-CSPRNG 1,813B envelope (G4).
    function claimChallengeBondRefund(
        uint64 grantId,
        uint8 milestoneIdx,
        bytes memory sealedEnvelope
    ) external returns (uint128) {
        bytes32 msk = _mbKey(grantId, milestoneIdx);
        _r(_msBondStatus[msk] == MS_BOND_REFUNDABLE);
        tag40 ch = msg.sender;
        bytes32 cbk = _mbChallengerKey(grantId, milestoneIdx, ch);
        uint128 refund = _msChallengerBond[cbk];
        _r(refund > 0 && !_msChallengerClaimed[cbk]);
        _chkSealedEnv(ch, sealedEnvelope);

        _msChallengerClaimed[cbk] = true;
        _msChallengerBond[cbk] = 0;
        bondEscrow = bondEscrow - refund;
        custody.emitSealedOutput(refund, sealedEnvelope);
        emit ChallengeBondRefunded(grantId, milestoneIdx, ch, refund);
        return refund;
    }

    function _markBondsRefundable(uint64 id, uint8 cur) internal {
        bytes32 msk = _mbKey(id, cur);
        uint128 tb = _msTotalBond[msk];
        if (tb > 0 && _msBondStatus[msk] == 0) {
            _msBondStatus[msk] = MS_BOND_REFUNDABLE;
            emit ChallengeBondsRefundable(id, cur, tb);
        }
    }

    function _clrMs(uint64 id) internal {
        _msS[id] = 0;
        _msChW[id] = 0;
        _msSnapId[id] = 0;
        _msSnapT[id] = 0;
        _msSnapP[id] = 0;
        _msSnapM[id] = 0;
    }

    function _settleUnchallengedMilestone(uint64 id, uint64 c) internal returns (uint64) {
        _markBondsRefundable(id, uint8((c >> 24) & 0xF));
        return _finMs(id, c);
    }

    function _finMs(uint64 id, uint64 c) internal returns (uint64) {
        _clrMs(id);
        c = c + (uint64(1) << 24);
        _prC[id] = c;

        // P2-3: Proportional milestone R_grant credit with >= 100 FORT cumulative delivered floor!
        uint128 tot = _prReq[id];
        uint8 mt = uint8((c >> 20) & 0xF);
        uint8 newMd = uint8((c >> 24) & 0xF);
        uint128 cumDeliv = mt > 0 ? uint128((uint256(tot) * uint256(newMd)) / uint256(mt)) : 0;
        if (cumDeliv >= F100) {
            uint64 targetCred = uint64((uint256(cumDeliv) * 1500) / uint256(F10K));
            if (targetCred > 3000) targetCred = 3000; // per-grant cap prevents single-grant monopoly
            uint64 already = _prRepCredited[id];
            if (targetCred > already) {
                uint64 delta = targetCred - already;
                _prRepCredited[id] = targetCred;
                tag40 rec = _prApp[id];
                uint64 r = _pR[rec];
                uint64 g = ((r >> 16) & 0x3FFF) + delta;
                if (g > BPS) g = BPS;
                _pR[rec] = (r ^ (((r >> 16) & 0x3FFF) << 16)) | (g << 16);
            }
        }
        return c;
    }

    function _computeEarnedClaimable(uint64 id, uint64 c) internal view returns (uint128) {
        uint128 tot = _prReq[id];
        uint128 clm = _prClm[id];
        uint64 st = _prVst[id];
        uint64 nowTs = block.timestamp;
        if (clm >= tot || nowTs < st) return 0;

        uint128 upf = uint128((uint256(tot) * uint256((c >> 6) & 0x3FFF)) / 10000);
        uint64 ce = st + _prCliff[id];
        uint64 vd = _prVest[id];
        uint128 tv = upf;
        if (nowTs >= ce) {
            if (vd == 0 || (nowTs - ce) >= vd) tv = tot;
            else tv = upf + uint128((uint256(tot - upf) * uint256(nowTs - ce)) / uint256(vd));
        }

        uint8 mt = uint8((c >> 20) & 0xF);
        uint8 md = uint8((c >> 24) & 0xF);
        uint64 rd = _msS[id] >> 16;
        if (rd > 0 && nowTs >= rd && md < mt) md = md + 1;
        uint128 mu = mt > 0 ? uint128((uint256(tot) * uint256(md)) / uint256(mt)) : 0;
        uint128 mc = mu > upf ? mu : upf;
        uint128 vs = tv < mc ? tv : mc;
        return vs <= clm ? 0 : (vs - clm);
    }

    function claimableGrant(uint64 id) public view returns (uint128) {
        uint64 c = _prC[id];
        uint8 p = uint8(c & 7);
        if (((c >> 3) & 7) != ST_AWARD || p == 0 || p == POOL_SPONSORED) return 0;
        if (_prGrantClosed[id]) return _prFrozenClaimable[id];
        return _computeEarnedClaimable(id, c);
    }

    /// @notice Confidential grant payout (`PRIVACY-001` / `FIP-115` / `FIP-118` / `PQ-005`) with
    ///         optional smart-contract reward split delivery (`submitProposalWithSplit`).
    ///         Frozen while a Grexie revocation bootstrap action for `id` is pending (G1).
    function claimGrantVested(uint64 id, uint128 amount, bytes memory sealedEnvelope) external returns (uint128) {
        _r(!_claimLock);
        _claimLock = true;

        uint64 c = _prC[id];
        uint8 p = uint8(c & 7);
        tag40 rec = _prApp[id];
        _r(((c >> 3) & 7) == ST_AWARD && p >= 1 && p != POOL_SPONSORED && msg.sender == rec);
        // G1: Claims frozen while a Grexie revocation action for this grant is pending!
        _r(!_isGrantRevokeFrozen(id));

        uint128 nc = _prClm[id] + amount;
        if (_prGrantClosed[id]) {
            uint128 frozen = _prFrozenClaimable[id];
            _r(amount > 0 && amount <= frozen);
            _prFrozenClaimable[id] = frozen - amount;
            if (frozen == amount) _prC[id] = _setSt(c, ST_DONE);
        } else {
            uint64 rd = _msS[id] >> 16;
            if (rd > 0 && block.timestamp >= rd) c = _settleUnchallengedMilestone(id, c);
            uint128 d = _computeEarnedClaimable(id, c);
            _r(amount > 0 && amount <= d);
            if (nc == _prReq[id]) {
                _prC[id] = _setSt(c, ST_DONE);
                _relSlot(id);
                _relGrantSlot(id);
            }
        }
        _prClm[id] = nc;
        _escrow = _escrow - amount;
        _pClm(p, amount);
        _disburseGrant(id, rec, amount, sealedEnvelope);
        _claimLock = false;
        return amount;
    }

    function _disburseGrant(uint64 id, tag40 rec, uint128 amount, bytes memory sealedEnvelope) internal {
        uint16 sbps = _prSplitBps[id];
        if (sbps == 0) {
            _chkSealedEnv(rec, sealedEnvelope);
            custody.emitSealedOutput(amount, sealedEnvelope);
            return;
        }
        uint128 contractPart = (amount / 10000) * uint128(sbps) + ((amount % 10000) * uint128(sbps)) / 10000;
        uint128 walletPart = amount - contractPart;
        if (walletPart > 0) {
            _chkSealedEnv(rec, sealedEnvelope);
            custody.emitSealedOutput(walletPart, sealedEnvelope);
        } else {
            _r(sealedEnvelope.length == 0);
        }
        address tgt = _prSplitTarget[id];
        if (contractPart > 0) {
            callContract(tgt, _prSplitData[id], contractPart);
        }
        emit GrantClaimedSplit(id, tgt, sbps, walletPart, contractPart);
    }

    function grantClawbackDeadline(uint64 id) public view returns (uint64) {
        uint64 st = _prVst[id];
        if (st == 0) return 0;
        return st + _prCliff[id] + _prVest[id] + BOOT_MAX_MS;
    }

    /// @notice P2-4: Permissionless 180-day post-vesting grant escrow clawback.
    ///         Preserves already-earned claimable funds for the grantee while returning strictly
    ///         unearned escrow back to `poolAvailable[p]` once and releasing applicant slots.
    function reclaimExpiredGrant(uint64 id) external returns (uint128) {
        uint64 c = _prC[id];
        uint8 p = uint8(c & 7);
        _r(((c >> 3) & 7) == ST_AWARD && p >= 1 && p != POOL_SPONSORED && !_prGrantClosed[id]);
        _r(block.timestamp >= grantClawbackDeadline(id));

        // Must not reclaim while an active non-expired final dispute (k == 3) is running
        uint64 dispId = _grantActiveDispute[id];
        if (dispId != 0) {
            uint64 dc = _prC[dispId];
            uint64 dst = (dc >> 3) & 7;
            _r(!((dst == ST_VOTE || dst == ST_QUEUE) && !isProposalExpired(dispId)));
        }

        // Settle any elapsed unchallenged milestone window before computing earned amount
        uint64 rd = _msS[id] >> 16;
        if (rd > 0 && block.timestamp >= rd) {
            c = _settleUnchallengedMilestone(id, c);
        }

        (uint128 returnedAmt, uint128 preserved) = _closeGrantPreserveClaimable(id, c);
        emit GrantEscrowReclaimed(id, returnedAmt, preserved);
        return returnedAmt;
    }

    function voteRevokeGrant(uint64 id, bool fs) external returns (uint64) {
        uint64 c = _prC[id];
        _r((c & 7) != 0 && ((c >> 3) & 7) == ST_AWARD && _rawPowAtTs(msg.sender, block.timestamp, false) > 0 && _govAct[msg.sender] < 2);
        _touch(msg.sender);
        return _newGov(4, _prApp[id], fs ? 1 : 0, id, 0);
    }

    function _rev(uint64 id, bool fs) internal {
        uint64 c = _prC[id];
        _r(((c >> 3) & 7) == ST_AWARD);
        uint8 p = uint8(c & 7);
        uint8 cur = uint8((c >> 24) & 0xF);

        // Fix [MEDIUM-3] & G4: clear active milestone state and mark any outstanding challenger bonds refundable!
        _clrMs(id);
        _grantActiveDispute[id] = 0;
        _markBondsRefundable(id, cur);

        uint128 u = _prGrantClosed[id] ? _prFrozenClaimable[id] : (_prReq[id] - _prClm[id]);
        _prFrozenClaimable[id] = 0;
        _prGrantClosed[id] = true;

        if (p == POOL_SPONSORED) {
            bytes32 stg = _prSc[id];
            u = _p4Rec(stg, _scM[stg], ST_REV);
        } else {
            _prC[id] = _setSt(c, ST_REV);
            if (u > 0) {
                _escrow = _escrow - u;
                _retP(p, (c >> 28) & 0xFFFF, u);
                _retAppBkt(_pSpk[_prApp[id]], (c >> 28) & 0xFFFF, u);
            }
            _relSlot(id);
            _relGrantSlot(id);
        }

        tag40 rec = _prApp[id];
        uint64 r = _pR[rec];
        if (fs) {
            _pPrevBase[rec] = 0;
            _pR[rec] = (r & 1) | 2;
            bytes32 s = _pSpk[rec];
            if (s != bytes32(0)) _spkFl[s] = _spkFl[s] | 2;
            _setTP(rec, 0);
            _regVoter(rec);
            _pushHist(rec, block.timestamp, block.timestamp, 0, true);
        } else {
            uint64 g = (r >> 16) & 0x3FFF;
            uint64 ng = g > 2500 ? (g - 2500) : 0;
            _pR[rec] = (r ^ (g << 16)) | (ng << 16);
        }
    }

    // =========================================================================
    // 7. Pool 4: Smart Contract Sponsorship & L1 FORT103F Bridge (P2-5)
    // =========================================================================

    /// @notice Grantee's own immediate Pool 4 bridge of an already-awarded grant.
    ///         Grexie-triggered bridging MUST use `scheduleBridgePool4ToL1` (7-day timelock, G1).
    function bridgePool4ToL1(bytes32 tg, bytes32 sid, bytes memory spk, bytes memory ssig) external {
        uint64 m = _scM[tg];
        uint64 id = m >> 8;
        _r(msg.sender == _prApp[id]);
        _bridgeP4(tg, sid, spk, ssig);
    }

    function _bridgeP4(bytes32 tg, bytes32 sid, bytes memory spk, bytes memory ssig) internal {
        uint64 m = _scM[tg];
        uint64 id = m >> 8;
        uint64 ex = _scExp(id);
        // P2-5: Global permanent sponsor_id uniqueness & clean target binding!
        _r((m & 0xFF) == 1 && sid != bytes32(0) && _sidToGrant[sid] == 0 && _scSid[tg] == bytes32(0) && block.timestamp < ex);
        _r(spk.length == 1952 && ssig.length == 3309 && sha3(abi.encodePacked("fort:fip103:sponsor-id:v1:", spk)) == sid);
        uint128 rm = _prReq[id] - _prClm[id];
        _r(rm > 0);
        _escrow = _escrow - rm;
        _scM[tg] = 3 | (id << 8);
        _scSid[tg] = sid;
        _sidToGrant[sid] = id;
        callContract(_l1(), abi.encodePacked("FORT103F", sid, _prFee[id], _prEp[id], tg, ex, bytes1(0xa0), bytes1(0x07), spk, bytes1(0xed), bytes1(0x0c), ssig), rm);
    }

    function reclaimExpiredSponsorship(bytes32 tg) external returns (uint128) {
        uint64 m = _scM[tg];
        _r((m & 1) != 0 && block.timestamp >= _scExp(m >> 8));
        return _p4Rec(tg, m, ST_DONE);
    }

    function _p4Rec(bytes32 tg, uint64 m, uint8 st) internal returns (uint128) {
        uint64 id = m >> 8;
        uint128 ap = _prReq[id];
        uint128 ps = _prClm[id];
        uint128 rm = ap - ps;

        _scM[tg] = id << 8;
        uint128 sur = 0;
        if ((m & 2) != 0) {
            bytes32 sid = _scSid[tg];
            _r(sid != bytes32(0) && _sidToGrant[sid] == id);
            bytes memory rt = callContract(_l1(), abi.encodePacked("FORT103R", sid, tg), 0);
            uint128 lr = abi.decode(rt, (uint128));
            _scSid[tg] = bytes32(0); // clear active tg pointer; _sidToGrant[sid] stays permanent!
            if (lr > rm) {
                sur = lr - rm;
            } else {
                uint128 tb = ap - lr;
                if (tb > ps) {
                    _prClm[id] = tb;
                    _pClm(POOL_SPONSORED, tb - ps);
                }
                rm = lr;
            }
        } else if (rm > 0) {
            _escrow = _escrow - rm;
        }
        uint64 c = _prC[id];
        _prC[id] = _setSt(c, st);
        if (rm > 0) {
            _retP(POOL_SPONSORED, (c >> 28) & 0xFFFF, rm);
            _retAppBkt(_pSpk[_prApp[id]], (c >> 28) & 0xFFFF, rm);
        }
        if (sur > 0) poolAvailable[POOL_SPONSORED] = poolAvailable[POOL_SPONSORED] + sur;
        _relSlot(id);
        _relGrantSlot(id);
        return rm + sur;
    }

    // =========================================================================
    // 8. Public Read Views
    // =========================================================================

    function participantAt(uint64 i) external view returns (tag40) {
        _r(i < participantCount);
        return _pAt[i];
    }

    function getParticipant(tag40 a)
        external
        view
        returns (bool, string memory, string memory, bytes32, uint64, uint16, uint64, uint16, uint16, uint128, bool)
    {
        uint64 r = _pR[a];
        return (
            (r & 1) != 0, _pHandle[a], _pUri[a], _pSpk[a], _pRegAt[a],
            uint16((r >> 2) & 0x3FFF), r >> 44, uint16((r >> 16) & 0x3FFF),
            uint16((r >> 30) & 0x3FFF), uint128(_rawPowAtTs(a, _liveTs(), false)), (r & 2) != 0
        );
    }

    function getProposal(uint64 id)
        external
        view
        returns (uint8, uint8, tag40, tag40, string memory, string memory, bytes32, uint128, uint128)
    {
        uint64 c = _prC[id];
        tag40 a = _prApp[id];
        return (uint8(c & 7), uint8((c >> 3) & 7), a, a, _prTitle[id], _prUri[id], _prHash[id], _prReq[id], _prClm[id]);
    }

    function getProposalVesting(uint64 id)
        external
        view
        returns (uint16, uint64, uint64, uint8, uint8, uint64, uint64, uint64, uint64, uint128)
    {
        uint64 c = _prC[id];
        return (
            uint16((c >> 6) & 0x3FFF), _prCliff[id], _prVest[id],
            uint8((c >> 20) & 0xF), uint8((c >> 24) & 0xF), _prCrt[id],
            _prEnd[id], _prEta[id], _prVst[id], claimableGrant(id)
        );
    }

    function getProposalVotes(uint64 id)
        external
        view
        returns (uint128, uint128, uint128, uint128, uint32)
    {
        return (uint128(_prY[id]), uint128(_prN[id]), uint128(_prA[id]), uint128(_prV[id]), uint32(_prC[id] >> 44));
    }

    function getProposalTally(uint64 id)
        external
        view
        returns (bool, bool, uint64, uint64, uint64, uint64, uint64, uint64, uint64)
    {
        uint64 endSid = _prEndSnap[id];
        bool snapDone = endSid > 0 && _snDone[endSid];
        return (
            snapDone,
            _prTallyDone[id],
            snapDone ? _snAllEff[endSid] : _prSnapP[id],
            snapDone ? _snNgEff[endSid] : _prVetoSnapP[id],
            snapDone ? _snAllCap[endSid] : 0,
            _prTallyDone[id] ? _prTallyY[id] : _prY[id],
            _prTallyDone[id] ? _prTallyN[id] : _prN[id],
            _prTallyDone[id] ? _prTallyA[id] : _prA[id],
            _prVoteCnt[id]
        );
    }

    function getGrantStatus(uint64 id)
        external
        view
        returns (bool, uint64, bool, uint128, uint64, uint64, uint64, bool)
    {
        return (
            isProposalExpired(id),
            _prRenewEnd[id],
            _prGrantClosed[id],
            _prFrozenClaimable[id],
            grantClawbackDeadline(id),
            _grantActiveDispute[id],
            _grantRevBootId[id],
            _isGrantRevokeFrozen(id)
        );
    }

    function getBootstrapAction(uint64 actionId)
        external
        view
        returns (uint8, uint8, uint64, tag40, uint128, uint64, uint64, uint64, uint64, uint64, bool)
    {
        uint64 sid = _baSnapId[actionId];
        return (
            _baKind[actionId],
            _baState[actionId],
            _baTargetId[actionId],
            _baTag[actionId],
            _baAmount[actionId],
            _baSchedAt[actionId],
            _baExecAfter[actionId],
            _baExpiresAt[actionId],
            _baVetoW[actionId],
            sid > 0 && _snDone[sid] ? _snNgEff[sid] : 0,
            _bootActionAlive(actionId)
        );
    }

    function getBootstrapActionDisclosure(uint64 actionId)
        external
        view
        returns (string memory, string memory, string memory, bytes32)
    {
        return (_baTargetName[actionId], _baReason[actionId], _baUrl[actionId], _baRatHash[actionId]);
    }

    function getCustodyAccounting()
        external
        view
        returns (uint128, uint128, uint128, uint128)
    {
        (uint128 ht, , ) = custody.balances();
        uint128 pSum = poolAvailable[1] + poolAvailable[2] + poolAvailable[3] + poolAvailable[4];
        return (ht, pSum, _escrow, bondEscrow);
    }

    function getMilestoneBondState(uint64 grantId, uint8 milestoneIdx, tag40 challenger)
        external
        view
        returns (uint8, uint128, uint128, bool)
    {
        bytes32 msk = _mbKey(grantId, milestoneIdx);
        bytes32 cbk = _mbChallengerKey(grantId, milestoneIdx, challenger);
        return (_msBondStatus[msk], _msTotalBond[msk], _msChallengerBond[cbk], _msChallengerClaimed[cbk]);
    }

    function getApplicantAllocation180d(tag40 a) external view returns (uint128, uint8) {
        bytes32 spk = _pSpk[a];
        if (spk == bytes32(0)) return (0, 0);
        return (_appSum26(spk, block.timestamp / WEEK_MS), _appActGrants[spk]);
    }

    function getPoolAccounting(uint8 p)
        external
        view
        returns (uint128, uint128, uint128, uint128, uint128)
    {
        return (poolAvailable[p], _pAlloc[p], _pClaim[p], _qCap(p), _rSum(p, block.timestamp / WEEK_MS, 13));
    }

    function getSponsoredContract(bytes32 tg)
        external
        view
        returns (bool, uint64, uint128, uint128, uint128, uint128, uint64)
    {
        uint64 m = _scM[tg];
        uint64 id = m >> 8;
        return ((m & 1) != 0, id, _prReq[id], _prClm[id], _prFee[id], _prEp[id], _scExp(id));
    }

    function getProposalSponsorship(uint64 id) external view returns (bytes32, uint128, uint128) {
        return (_prSc[id], _prFee[id], _prEp[id]);
    }

    function sponsorIdGrant(bytes32 sid) external view returns (uint64) {
        return _sidToGrant[sid];
    }

    function bootstrapRetired() external view returns (bool) {
        return _bootRetired;
    }

    function proxiableUUID() external view returns (bytes32) {
        _r(sload(FIP1967_IMPL_SLOT) == bytes32(0) && sload(_selfSlot()) == bytes32(this.address));
        return FIP1967_IMPL_SLOT;
    }

    function implementation() external view returns (bytes32) {
        return sload(FIP1967_IMPL_SLOT);
    }

    function pendingImplementation() external view returns (bytes32) {
        return sload(FIP1967_TIMELOCK_SLOT);
    }

    function pendingUpgradeCodeHash(uint64 proposalId) external view returns (bytes32) {
        return _prCodeHash[proposalId];
    }

    function isFrozen() external view returns (bool) {
        return sload(FIP1967_FROZEN_SLOT) != bytes32(0);
    }

    function supportsInterface(bytes4 id) external pure returns (bool) {
        return id == 0x80ada41b || id == 0x46495074;
    }

    // =========================================================================
    // Internal Bootstrap Action Lifecycle (G1)
    // =========================================================================

    function _schedBoot(
        uint8 kind,
        uint64 targetId,
        tag40 targetTag,
        uint128 amount,
        uint64 param1,
        uint64 param2,
        bytes32 extraHash,
        bytes32 extraHash2,
        bytes memory spk,
        bytes memory ssig,
        string memory targetName,
        string memory reason,
        string memory rationaleUrl,
        bytes32 rationaleHash
    ) internal returns (uint64) {
        _validateDisclosure(targetName, reason, rationaleUrl, rationaleHash);
        uint64 nowTs = block.timestamp;
        uint64 execAfter = nowTs + WEEK_MS;
        uint64 effTargetId = targetId;
        tag40 effTag = targetTag;
        uint128 effAmt = amount;

        if (kind == BK_AWARD) {
            uint64 c = _prC[targetId];
            uint64 st = (c >> 3) & 7;
            _r(targetId >= 1 && targetId <= proposalCount && (c & 7) != 0 && (st == ST_VOTE || st == ST_QUEUE) && !isProposalExpired(targetId));
            uint64 prevAw = _prPendBootAw[targetId];
            _r(prevAw == 0 || !_bootActionAlive(prevAw));
            if (st == ST_QUEUE && _prEta[targetId] > execAfter) {
                execAfter = _prEta[targetId];
            }
            effTag = _prApp[targetId];
            effAmt = _prReq[targetId];
        } else if (kind == BK_REVOKE) {
            uint64 c = _prC[targetId];
            _r(targetId >= 1 && targetId <= proposalCount && (c & 7) != 0 && ((c >> 3) & 7) == ST_AWARD);
            _r(!_isGrantRevokeFrozen(targetId));
            effTag = _prApp[targetId];
        } else if (kind == BK_SET_REP) {
            uint16 vb = uint16(param1 & 0xFFFF);
            uint16 rb = uint16((param1 >> 16) & 0xFFFF);
            _r(targetTag != tag40(0) && vb <= BPS && rb <= BPS && param2 <= 10);
            if (_isGrexieIdentity(targetTag)) {
                _r(param2 * uint64(vb) <= _rawPowAtTs(targetTag, nowTs, false));
            }
        } else if (kind == BK_SET_QCAP) {
            uint8 pid = uint8(targetId);
            _r(pid >= 1 && pid <= 4 && amount > 0 && amount <= _aCap(pid));
        } else if (kind == BK_SET_GOV) {
            _chkGov(param1 & 0xFFFFFFFF, param1 >> 32, uint16(param2 & 0xFFFF), uint16((param2 >> 16) & 0xFFFF));
        } else if (kind == BK_ADD_MOD) {
            _r(targetTag != tag40(0) && !_isGrexieIdentity(targetTag) && _mod[targetTag] == 0);
        } else if (kind == BK_UNBLACKLIST) {
            _r(targetTag != tag40(0) || extraHash != bytes32(0));
        } else if (kind == BK_BRIDGE_P4) {
            uint64 m = _scM[extraHash];
            uint64 gid = m >> 8;
            uint64 ex = _scExp(gid);
            _r((m & 0xFF) == 1 && extraHash2 != bytes32(0) && _sidToGrant[extraHash2] == 0 && _scSid[extraHash] == bytes32(0) && execAfter < ex);
            _r(spk.length == 1952 && ssig.length == 3309 && sha3(abi.encodePacked("fort:fip103:sponsor-id:v1:", spk)) == extraHash2);
            effTargetId = gid;
            effTag = _prApp[gid];
            effAmt = _prReq[gid] - _prClm[gid];
            _r(effAmt > 0);
        } else if (kind == BK_RECORD_P4_USAGE) {
            uint64 m = _scM[extraHash];
            uint64 gid = m >> 8;
            _r((m & 3) == 1 && amount > 0 && _prClm[gid] + amount <= _prReq[gid] && execAfter < _scExp(gid));
            effTargetId = gid;
            effTag = _prApp[gid];
        } else if (kind == BK_SET_ALIAS_REG) {
            _r(extraHash != bytes32(0));
        } else {
            _r(false);
        }

        bytes32 fp = sha3(abi.encodePacked("boot:fp:", kind, effTargetId, effTag, effAmt, param1, param2, extraHash, extraHash2));
        _r(nowTs >= _vetoCooldown[fp]);

        uint64 aid = bootstrapActionCount + 1;
        bootstrapActionCount = aid;
        uint64 expAt = execAfter + EXEC_DEADLINE_MS;

        _baKind[aid] = kind;
        _baState[aid] = BA_PENDING;
        _baBootEpoch[aid] = _bootEpoch;
        _baAuthEpoch[aid] = _regEpoch();
        _baTargetId[aid] = effTargetId;
        _baTag[aid] = effTag;
        _baAmount[aid] = effAmt;
        _baParam1[aid] = param1;
        _baParam2[aid] = param2;
        _baExtraHash[aid] = extraHash;
        _baExtraHash2[aid] = extraHash2;
        if (kind == BK_BRIDGE_P4) {
            _baSpk[aid] = spk;
            _baSsig[aid] = ssig;
        }
        _baTargetName[aid] = targetName;
        _baReason[aid] = reason;
        _baUrl[aid] = rationaleUrl;
        _baRatHash[aid] = rationaleHash;
        _baSchedAt[aid] = nowTs;
        _baExecAfter[aid] = execAfter;
        _baExpiresAt[aid] = expAt;
        _baFp[aid] = fp;
        _baSnapId[aid] = _startSnap(nowTs, false);

        if (kind == BK_AWARD) {
            _prPendBootAw[effTargetId] = aid;
        } else if (kind == BK_REVOKE) {
            _grantRevBootId[effTargetId] = aid;
        }

        emit BootstrapActionScheduled(
            aid,
            kind,
            effTargetId,
            effTag,
            effAmt,
            targetName,
            reason,
            rationaleUrl,
            rationaleHash,
            execAfter,
            expAt
        );
        return aid;
    }

    function _execBoot(uint64 actionId) internal {
        _r(_bootActionAlive(actionId));
        _r(block.timestamp >= _baExecAfter[actionId]);
        uint64 sid = _baSnapId[actionId];
        if (!_snDone[sid] && _allVoterCount <= INLINE_SCAN_LIMIT) {
            _advanceSnap(sid, INLINE_SCAN_LIMIT);
        }
        _r(_snDone[sid]);

        _baState[actionId] = BA_EXECUTED;
        _clearBootLinks(actionId);

        uint8 kind = _baKind[actionId];
        uint64 tid = _baTargetId[actionId];
        tag40 tgt = _baTag[actionId];
        uint128 amt = _baAmount[actionId];
        uint64 p1 = _baParam1[actionId];
        uint64 p2 = _baParam2[actionId];

        if (kind == BK_AWARD) {
            uint64 c = _prC[tid];
            uint64 st = (c >> 3) & 7;
            _r((c & 7) != 0 && (st == ST_VOTE || st == ST_QUEUE) && !isProposalExpired(tid));
            _award(tid, c);
        } else if (kind == BK_REVOKE) {
            _rev(tid, p1 != 0);
        } else if (kind == BK_SET_REP) {
            uint16 vb = uint16(p1 & 0xFFFF);
            uint16 rb = uint16((p1 >> 16) & 0xFFFF);
            uint64 su = p2;
            uint64 curRaw = _rawPowAtTs(tgt, block.timestamp, false);
            bool sl = (_pR[tgt] & 2) != 0;
            uint64 newPow = (!sl && vb > 0 && su > 0) ? (su * uint64(vb)) : 0;
            // P2-1: Rolling 30-day 20% cumulative Grexie reputation-reduction cap on independent voters!
            if (newPow < curRaw && !_isGrexieIdentity(tgt)) {
                uint64 delta = curRaw - newPow;
                uint64 curDay = block.timestamp / DAY_MS;
                uint64 prior30d = _sumRed30d(curDay);
                uint64 liveSum = 0;
                if (_allVoterCount <= INLINE_SCAN_LIMIT) {
                    (, liveSum) = _liveActiveRaw(block.timestamp);
                } else {
                    liveSum = _snAllSum[sid];
                }
                uint64 dynBase = liveSum + prior30d;
                if (dynBase < curRaw) dynBase = curRaw;
                uint64 base = _bootRedBase;
                if (prior30d == 0 || base == 0) {
                    base = dynBase;
                    _bootRedBase = base;
                } else if (dynBase < base) {
                    base = dynBase;
                }
                _r((prior30d + delta) * 5 <= base);
                _bootRepRedDay[curDay] = _bootRepRedDay[curDay] + delta;
            }
            _setRep(tgt, vb, su, rb, true, sid);
        } else if (kind == BK_SET_QCAP) {
            uint8 pid = uint8(tid);
            _r(pid >= 1 && pid <= 4 && amt > 0 && amt <= _aCap(pid));
            _pQCap[pid] = amt;
        } else if (kind == BK_SET_GOV) {
            uint64 v = p1 & 0xFFFFFFFF;
            uint64 t = p1 >> 32;
            uint16 q = uint16(p2 & 0xFFFF);
            uint16 a = uint16((p2 >> 16) & 0xFFFF);
            _chkGov(v, t, q, a);
            votingPeriodMs = v;
            timelockMs = t;
            quorumBps = q;
            approvalBps = a;
        } else if (kind == BK_ADD_MOD) {
            _r(tgt != tag40(0) && !_isGrexieIdentity(tgt));
            if (_mod[tgt] == 0) _mod[tgt] = 1;
        } else if (kind == BK_UNBLACKLIST) {
            _blApply(tgt, _baExtraHash[actionId], false);
        } else if (kind == BK_BRIDGE_P4) {
            _bridgeP4(_baExtraHash[actionId], _baExtraHash2[actionId], _baSpk[actionId], _baSsig[actionId]);
        } else if (kind == BK_RECORD_P4_USAGE) {
            bytes32 tg = _baExtraHash[actionId];
            uint64 m = _scM[tg];
            uint64 gid = m >> 8;
            uint128 ns = _prClm[gid] + amt;
            _r((m & 3) == 1 && block.timestamp < _scExp(gid) && amt > 0 && ns <= _prReq[gid]);
            _prClm[gid] = ns;
            _pClm(POOL_SPONSORED, amt);
            _escrow = _escrow - amt;
            custody.burn(amt);
        } else if (kind == BK_SET_ALIAS_REG) {
            aliasRegistry = address(_baExtraHash[actionId]);
        } else {
            _r(false);
        }

        emit BootstrapActionExecuted(actionId, kind, tid, tgt);
    }

    function _bootActionAlive(uint64 actionId) internal view returns (bool) {
        if (actionId == 0 || actionId > bootstrapActionCount) return false;
        if (_baState[actionId] != BA_PENDING) return false;
        if (_baBootEpoch[actionId] != _bootEpoch) return false;
        if (!_ib()) return false;
        if (_baAuthEpoch[actionId] != _regEpoch()) return false;
        if (block.timestamp >= _baExpiresAt[actionId]) return false;
        return true;
    }

    function _isGrantRevokeFrozen(uint64 grantId) internal view returns (bool) {
        uint64 aid = _grantRevBootId[grantId];
        return aid != 0 && _bootActionAlive(aid);
    }

    function _clearBootLinks(uint64 actionId) internal {
        uint8 kind = _baKind[actionId];
        uint64 tid = _baTargetId[actionId];
        if (kind == BK_REVOKE && _grantRevBootId[tid] == actionId) {
            _grantRevBootId[tid] = 0;
        } else if (kind == BK_AWARD && _prPendBootAw[tid] == actionId) {
            _prPendBootAw[tid] = 0;
        }
    }

    function _cancelBoot(uint64 actionId, string memory reason) internal {
        _baState[actionId] = BA_CANCELLED;
        _clearBootLinks(actionId);
        emit BootstrapActionCancelled(actionId, reason);
    }

    function _cancelLinkedBootAward(uint64 proposalId, string memory reason) internal {
        uint64 aid = _prPendBootAw[proposalId];
        if (aid != 0 && _baState[aid] == BA_PENDING) {
            _cancelBoot(aid, reason);
        }
    }

    function _sumRed30d(uint64 curDay) internal view returns (uint64) {
        uint64 s = 0;
        uint64 i = 0;
        while (i < 30) {
            if (curDay < i) break;
            s = s + _bootRepRedDay[curDay - i];
            i = i + 1;
        }
        return s;
    }

    // =========================================================================
    // Internal Snapshot, Water-Filling & Voting-End Tally Engine (G2)
    // =========================================================================

    function _syncLegacyVoters() internal {
        if (_allVoterCount == 0 && _qualVoters > 0) {
            uint64 n = _qualVoters;
            uint64 i = 0;
            while (i < n) {
                tag40 v = _vAt[i];
                if (v != tag40(0) && !_allVoterSeen[v]) {
                    uint64 idx = _allVoterCount;
                    _allVoters[idx] = v;
                    _allVoterSeen[v] = true;
                    _allVoterCount = idx + 1;
                }
                i = i + 1;
            }
        }
    }

    function _regVoter(tag40 a) internal {
        _syncLegacyVoters();
        if (a != tag40(0) && !_allVoterSeen[a]) {
            uint64 idx = _allVoterCount;
            _allVoters[idx] = a;
            _allVoterSeen[a] = true;
            _allVoterCount = idx + 1;
        }
    }

    function _hk(tag40 a, uint64 idx) internal pure returns (bytes32) {
        return sha3(abi.encodePacked("ph:", a, idx));
    }

    function _vk(uint64 id, uint64 idx) internal pure returns (bytes32) {
        return sha3(abi.encodePacked("pv:", id, idx));
    }

    function _topKey(uint64 sid, uint8 side, uint64 wIdx) internal pure returns (bytes32) {
        return sha3(abi.encodePacked("st:", sid, side, wIdx));
    }

    function _pushHist(tag40 a, uint64 changeTs, uint64 decayAnchor, uint64 basePow, bool slashed) internal {
        uint256 word = uint256(changeTs)
            | (uint256(decayAnchor) << 64)
            | (uint256(basePow) << 128)
            | (slashed ? (uint256(1) << 192) : uint256(0));
        uint64 len = _pHistLen[a];
        if (len > 0) {
            bytes32 lk = _hk(a, len - 1);
            uint64 lastTs = uint64(_pHist[lk] & MASK64);
            if (lastTs == changeTs) {
                _pHist[lk] = word;
                return;
            }
        }
        _pHist[_hk(a, len)] = word;
        _pHistLen[a] = len + 1;
    }

    function _rawPowAtTs(tag40 a, uint64 ts, bool strictLt) internal view returns (uint64) {
        if (a == tag40(0)) return 0;
        uint64 hLen = _pHistLen[a];
        if (hLen == 0) {
            // Upgrade compatibility fallback for pre-v0.9.5 voters
            uint64 r = _pR[a];
            if ((r & 2) != 0) return 0;
            uint64 bp = (r >> 44) * ((r >> 2) & 0x3FFF);
            uint64 ua = _pUpdAt[a];
            if (bp == 0 || ua == 0) return 0;
            if (strictLt ? (ua >= ts) : (ua > ts)) return 0;
            return _dec(bp, ua, ts);
        }
        uint256 w0 = _pHist[_hk(a, 0)];
        uint64 ts0 = uint64(w0 & MASK64);
        if (strictLt ? (ts0 >= ts) : (ts0 > ts)) return 0;

        uint64 lo = 0;
        uint64 hi = hLen - 1;
        while (lo < hi) {
            uint64 mid = (lo + hi + 1) >> 1;
            uint64 mts = uint64(_pHist[_hk(a, mid)] & MASK64);
            if (strictLt ? (mts < ts) : (mts <= ts)) {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        uint256 w = lo == 0 ? w0 : _pHist[_hk(a, lo)];
        if (((w >> 192) & 1) != 0) return 0;
        uint64 bp2 = uint64((w >> 128) & MASK64);
        if (bp2 == 0) return 0;
        uint64 ua2 = uint64((w >> 64) & MASK64);
        return _dec(bp2, ua2, ts);
    }

    function _startSnap(uint64 ts, bool strictLt) internal returns (uint64) {
        _syncLegacyVoters();
        uint64 sid = _snapCount + 1;
        _snapCount = sid;
        _snTs[sid] = ts;
        _snStrictLt[sid] = strictLt;
        uint64 tot = _allVoterCount;
        _snTotalVoters[sid] = tot;
        if (tot <= INLINE_SCAN_LIMIT) {
            _advanceSnap(sid, INLINE_SCAN_LIMIT + 1);
        }
        return sid;
    }

    function _loadTop19(uint64 sid, uint8 side) internal view returns (uint256[] memory) {
        uint256[] memory arr = new uint256[](19);
        uint64 w = 0;
        while (w < 5) {
            uint256 word = _snTopW[_topKey(sid, side, w)];
            if (word != 0) {
                uint64 base = w * 4;
                arr[base] = word & MASK64;
                if (base + 1 < 19) arr[base + 1] = (word >> 64) & MASK64;
                if (base + 2 < 19) arr[base + 2] = (word >> 128) & MASK64;
                if (base + 3 < 19) arr[base + 3] = (word >> 192) & MASK64;
            }
            w = w + 1;
        }
        return arr;
    }

    function _storeTop19(uint64 sid, uint8 side, uint256[] memory arr) internal {
        uint64 w = 0;
        while (w < 5) {
            uint64 base = w * 4;
            uint256 word = arr[base] & MASK64;
            if (base + 1 < 19) word = word | ((arr[base + 1] & MASK64) << 64);
            if (base + 2 < 19) word = word | ((arr[base + 2] & MASK64) << 128);
            if (base + 3 < 19) word = word | ((arr[base + 3] & MASK64) << 192);
            _snTopW[_topKey(sid, side, w)] = word;
            w = w + 1;
        }
    }

    function _insertTop19(uint256[] memory arr, uint64 val) internal pure {
        uint256 v = uint256(val);
        if (v <= arr[18]) return;
        uint64 pos = 18;
        while (pos > 0 && v > arr[pos - 1]) {
            arr[pos] = arr[pos - 1];
            pos = pos - 1;
        }
        arr[pos] = v;
    }

    function _waterFill(uint64 cnt, uint64 rawSum, uint256[] memory top) internal pure returns (uint64, uint64) {
        if (cnt < 5 || rawSum == 0) {
            return (rawSum, 18446744073709551615);
        }
        uint64 dv = cnt >= 20 ? 20 : 5;
        uint64 k = 0;
        uint64 u = rawSum;
        uint64 cp = rawSum / dv;
        while (k < dv - 1) {
            uint64 tk = uint64(top[k] & MASK64);
            if (tk <= cp) break;
            u = u - tk;
            k = k + 1;
            cp = u / (dv - k);
        }
        return (u + k * cp, cp);
    }

    function _advanceSnap(uint64 sid, uint64 maxSteps) internal returns (bool) {
        if (_snDone[sid]) return true;
        _r(maxSteps > 0);
        uint64 cur = _snCursor[sid];
        uint64 tot = _snTotalVoters[sid];
        uint64 ts = _snTs[sid];
        bool strictLt = _snStrictLt[sid];

        uint64 allCnt = _snAllCnt[sid];
        uint64 allSum = _snAllSum[sid];
        uint64 ngCnt = _snNgCnt[sid];
        uint64 ngSum = _snNgSum[sid];

        uint256[] memory topAll = cur > 0 ? _loadTop19(sid, 0) : new uint256[](19);
        uint256[] memory topNg = cur > 0 ? _loadTop19(sid, 1) : new uint256[](19);

        tag40 ga = _regAuthority();
        tag40 ia = _initAuth;
        bytes32 gaSpk = ga != tag40(0) ? _pSpk[ga] : bytes32(0);
        bytes32 gaDisp = ga != tag40(0) ? _pDisp[ga] : bytes32(0);
        bytes32 iaSpk = ia != tag40(0) ? _pSpk[ia] : bytes32(0);
        bytes32 iaDisp = ia != tag40(0) ? _pDisp[ia] : bytes32(0);
        bool chkLink = gaSpk != bytes32(0) || gaDisp != bytes32(0) || iaSpk != bytes32(0) || iaDisp != bytes32(0) || aliasRegistry != address(0);

        uint64 end = cur + maxSteps;
        if (end > tot) end = tot;
        uint64 i = cur;
        while (i < end) {
            tag40 a = _allVoters[i];
            uint64 p = _rawPowAtTs(a, ts, strictLt);
            if (p > 0) {
                allCnt = allCnt + 1;
                allSum = allSum + p;
                if (uint256(p) > topAll[18]) _insertTop19(topAll, p);

                bool isG = (a == ga && ga != tag40(0)) || (a == ia && ia != tag40(0));
                if (!isG && chkLink) {
                    isG = _isGrexieIdentity(a);
                }
                if (!isG) {
                    ngCnt = ngCnt + 1;
                    ngSum = ngSum + p;
                    if (uint256(p) > topNg[18]) _insertTop19(topNg, p);
                }
            }
            i = i + 1;
        }

        _snCursor[sid] = end;
        _snAllCnt[sid] = allCnt;
        _snAllSum[sid] = allSum;
        _snNgCnt[sid] = ngCnt;
        _snNgSum[sid] = ngSum;

        if (end >= tot) {
            (uint64 allEff, uint64 allCap) = _waterFill(allCnt, allSum, topAll);
            (uint64 ngEff, uint64 ngCap) = _waterFill(ngCnt, ngSum, topNg);
            _snAllEff[sid] = allEff;
            _snAllCap[sid] = allCap;
            _snNgEff[sid] = ngEff;
            _snNgCap[sid] = ngCap;
            _snDone[sid] = true;
            return true;
        } else {
            _storeTop19(sid, 0, topAll);
            _storeTop19(sid, 1, topNg);
            return false;
        }
    }

    function _advancePropTally(uint64 id, uint64 maxSteps) internal returns (bool) {
        if (_prTallyDone[id]) return true;
        _syncLegacyVoters();
        uint64 endSid = _prEndSnap[id];
        if (endSid == 0) {
            uint64 sid = _snapCount + 1;
            _snapCount = sid;
            _snTs[sid] = _prEnd[id];
            _snStrictLt[sid] = true;
            _snTotalVoters[sid] = _allVoterCount;
            _prEndSnap[id] = sid;
            endSid = sid;
        }
        if (!_snDone[endSid]) {
            bool snapDone = _advanceSnap(endSid, maxSteps);
            if (!snapDone) return false;
            if (_prVoteCnt[id] > INLINE_SCAN_LIMIT) return false;
        }
        uint64 vTot = _prVoteCnt[id];
        uint64 vCur = _prTallyCur[id];
        uint64 endTs = _prEnd[id];
        uint64 cap = _snAllCap[endSid];

        uint64 y = _prTallyY[id];
        uint64 n = _prTallyN[id];
        uint64 ab = _prTallyA[id];

        uint64 vEnd = vCur + maxSteps;
        if (vEnd > vTot) vEnd = vTot;
        uint64 j = vCur;
        while (j < vEnd) {
            bytes32 bkey = _vk(id, j);
            tag40 voter = _prVoteVoter[bkey];
            uint8 ch = _prVoteChoice[bkey];
            uint64 pw = _capWith(_rawPowAtTs(voter, endTs, true), cap);
            if (pw > 0) {
                if (ch == 1) y = y + pw;
                else if (ch == 2) n = n + pw;
                else ab = ab + pw;
            }
            j = j + 1;
        }
        _prTallyCur[id] = vEnd;
        _prTallyY[id] = y;
        _prTallyN[id] = n;
        _prTallyA[id] = ab;
        if (vEnd >= vTot) {
            _prTallyDone[id] = true;
            return true;
        }
        return false;
    }

    function _computeLiveEff(uint64 ts) internal view returns (uint64, uint64, uint64, uint64) {
        bool useLegacy = _allVoterCount == 0 && _qualVoters > 0;
        uint64 tot = useLegacy ? _qualVoters : _allVoterCount;
        uint64 allCnt = 0;
        uint64 allSum = 0;
        uint256[] memory topAll = new uint256[](19);
        uint64 i = 0;
        while (i < tot) {
            tag40 v = useLegacy ? _vAt[i] : _allVoters[i];
            uint64 p = _rawPowAtTs(v, ts, false);
            if (p > 0) {
                allCnt = allCnt + 1;
                allSum = allSum + p;
                if (uint256(p) > topAll[18]) _insertTop19(topAll, p);
            }
            i = i + 1;
        }
        (uint64 allEff, uint64 allCap) = _waterFill(allCnt, allSum, topAll);
        return (allEff, allCap, allCnt, allSum);
    }

    function _liveActiveRaw(uint64 ts) internal view returns (uint64, uint64) {
        bool useLegacy = _allVoterCount == 0 && _qualVoters > 0;
        uint64 tot = useLegacy ? _qualVoters : _allVoterCount;
        uint64 cnt = 0;
        uint64 sum = 0;
        uint64 i = 0;
        while (i < tot) {
            tag40 v = useLegacy ? _vAt[i] : _allVoters[i];
            uint64 p = _rawPowAtTs(v, ts, false);
            if (p > 0) {
                cnt = cnt + 1;
                sum = sum + p;
            }
            i = i + 1;
        }
        return (cnt, sum);
    }

    function _capWith(uint64 raw, uint64 cap) internal pure returns (uint64) {
        return raw > cap ? cap : raw;
    }

    function _cmFromCnt(uint64 cnt) internal pure returns (uint64) {
        return cnt >= 20 ? 2 : (cnt >= 5 ? 1 : 0);
    }

    // =========================================================================
    // Internal Expiry (G3), Dispute Closure (G4), Identity (P2-2) & Core Helpers
    // =========================================================================

    function _checkDelayedVetoWindow(uint64 id) internal returns (bool) {
        uint64 eta = _prEta[id];
        uint64 nowTs = block.timestamp;
        if (nowTs <= eta + DAY_MS) {
            return true; // Within 24h grace window -> execute directly
        }
        uint64 re = _prRenewEnd[id];
        if (re == 0) {
            uint64 newEnd = nowTs + RENEW_VETO_MS;
            if (newEnd > eta + EXEC_DEADLINE_MS) {
                // Not enough time left before 14d execution deadline -> expire immediately!
                _expireNow(id);
                return false;
            }
            _prRenewEnd[id] = newEnd;
            emit DelayedExecutionVetoWindowOpened(id, newEnd);
            return false;
        }
        _r(nowTs >= re && nowTs <= eta + EXEC_DEADLINE_MS);
        return true;
    }

    function _expireNow(uint64 id) internal {
        _prExpired[id] = true;
        uint64 c = _prC[id];
        uint64 st = (c >> 3) & 7;
        if (st == ST_VOTE || st == ST_QUEUE) {
            _prC[id] = _setSt(c, ST_REJ);
            if ((c & 7) == 0) {
                uint8 gk = uint8(_govP[id] & 15);
                if (gk == 5 || gk == 6) {
                    emit DaoUpgradeCancelled(id, "expired");
                }
            }
            _cancelLinkedBootAward(id, "dao_expired");
            _relSlot(id);
        }
        emit ProposalExpired(id);
    }

    function _closeGrantPreserveClaimable(uint64 id, uint64 c) internal returns (uint128, uint128) {
        _markBondsRefundable(id, uint8((c >> 24) & 0xF));
        uint128 earned = _computeEarnedClaimable(id, c);
        uint128 rem = _prReq[id] - _prClm[id];
        uint128 unearned = rem > earned ? (rem - earned) : 0;

        _clrMs(id);
        _grantActiveDispute[id] = 0;

        _prGrantClosed[id] = true;
        _prFrozenClaimable[id] = earned;
        if (unearned > 0) {
            _escrow = _escrow - unearned;
            _retP(uint8(c & 7), (c >> 28) & 0xFFFF, unearned);
            _retAppBkt(_pSpk[_prApp[id]], (c >> 28) & 0xFFFF, unearned);
        }
        if (earned == 0) {
            _prC[id] = _setSt(c, ST_DONE);
        }
        _relSlot(id);
        _relGrantSlot(id);
        return (unearned, earned);
    }

    function _sameIdentity(tag40 a, tag40 b) internal view returns (bool) {
        if (a == tag40(0) || b == tag40(0)) return false;
        if (a == b) return true;
        bytes32 sa = _pSpk[a];
        if (sa != bytes32(0) && sa == _pSpk[b]) return true;
        bytes32 da = _pDisp[a];
        if (da != bytes32(0) && da == _pDisp[b]) return true;
        address reg = aliasRegistry;
        if (reg != address(0)) {
            bytes32 aa = _pAlias[a];
            bytes32 ab = _pAlias[b];
            if (aa != bytes32(0) && ab != bytes32(0)) {
                if (aa == ab) return true;
                (bytes32 oa, , , , uint8 sta) = IFRC135AliasRegistry(reg).getAlias(aa);
                (bytes32 ob, , , , uint8 stb) = IFRC135AliasRegistry(reg).getAlias(ab);
                if (sta == 1 && stb == 1 && oa != bytes32(0) && oa == ob) return true;
            }
        }
        return false;
    }

    function _isGrexieIdentity(tag40 a) internal view returns (bool) {
        if (a == tag40(0)) return false;
        if (_regIsOperational(a)) return true;
        tag40 liveAuth = _regAuthority();
        if (liveAuth != tag40(0) && _sameIdentity(a, liveAuth)) return true;
        if (_initAuth != tag40(0) && _sameIdentity(a, _initAuth)) return true;
        if (grantAuthority != tag40(0) && _sameIdentity(a, grantAuthority)) return true;
        return false;
    }

    function _noSelf(tag40 m, uint64 id) internal view {
        uint64 c = _prC[id];
        tag40 rc;
        if ((c & 7) != 0) {
            rc = _prApp[id];
        } else {
            uint64 gp = _govP[id];
            uint8 gk = uint8(gp & 15);
            if (gk == 1 || gk == 2) {
                rc = _prApp[id];
            } else if (gk == 3 || gk == 4) {
                rc = _prApp[gp >> 32];
            } else {
                return; // k == 5/6/7 target contract addresses, not participants
            }
        }
        _r(!_sameIdentity(m, rc));
    }

    function _setRep(tag40 a, uint16 vb, uint64 su, uint16 rb, bool boot, uint64 snapSid) internal {
        _r(a != tag40(0) && vb <= BPS && rb <= BPS && su <= 1000000);
        uint64 r = _pR[a];
        bool sl = (r & 2) != 0;
        uint64 np = (!sl && vb > 0 && su > 0) ? (su * uint64(vb)) : 0;
        uint64 op = _rawPowAtTs(a, block.timestamp, false);
        if (boot) {
            _r((!_isGrexieIdentity(a) || np <= op) && su <= 10);
        }
        if (np > op) {
            uint64 activeCnt = 0;
            uint64 rawSum = 0;
            if (_allVoterCount <= INLINE_SCAN_LIMIT) {
                (activeCnt, rawSum) = _liveActiveRaw(block.timestamp);
            } else if (snapSid > 0 && _snDone[snapSid]) {
                activeCnt = _snAllCnt[snapSid];
                rawSum = _snAllSum[snapSid];
            }
            if (activeCnt >= 5) {
                uint64 dv = activeCnt >= 20 ? 20 : 5;
                _r(np * dv <= rawSum - op + np);
            }
        }
        uint64 nt = block.timestamp;
        _snapUpd(a, np, op, nt);
        _pR[a] = (r & 0x3FFF0003) | (uint64(vb) << 2) | (sl ? 0 : (uint64(rb) << 30)) | (su << 44);
        _pUpdAt[a] = nt;
        _setTP(a, np);
        _regVoter(a);
        _pushHist(a, nt, nt, np, sl);
    }

    function _newGov(uint8 k, tag40 t, uint16 vb, uint64 su, uint16 rb) internal returns (uint64) {
        uint64 id = proposalCount + 1;
        proposalCount = id;
        uint64 nt = block.timestamp;
        uint16 sq = quorumBps;
        uint16 sa = approvalBps;
        uint64 stl = timelockMs;
        if (k == 1 || k == 7) {
            if (sq < 5000) sq = 5000;
            if (sa < 7500) sa = 7500;
            if (chainId == 4134 && stl < COOLDOWN_30D_MS) stl = COOLDOWN_30D_MS;
        } else if (k == 5 || k == 6) {
            // P0-3 locked decision #2: Mainnet (4134) fixed 30d; Maranaia (4314) fixed 1h!
            if (sq < 5000) sq = 5000;
            if (sa < 7500) sa = 7500;
            if (chainId == 4134) {
                stl = COOLDOWN_30D_MS;
            } else if (chainId == 4314) {
                stl = HOUR_MS;
            } else if (stl < COOLDOWN_30D_MS) {
                stl = COOLDOWN_30D_MS;
            }
        } else if (k == 4) {
            if (sq < 3500) sq = 3500;
            if (sa < 6667) sa = 6667;
            if (chainId == 4134 && stl < 21 * DAY_MS) stl = 21 * DAY_MS;
        }
        _prC[id] = uint64(ST_VOTE) << 3;
        _prApp[id] = t;
        _prCrt[id] = nt;
        _prEnd[id] = nt + votingPeriodMs;
        uint64 csid = _startSnap(nt, false);
        _prCrtSnap[id] = csid;
        if (_snDone[csid]) {
            _prSnapP[id] = _snAllEff[csid];
        }
        _prSnapC[id] = _mkSnap(sq, sa, stl, _snDone[csid] ? _cmFromCnt(_snAllCnt[csid]) : 0);
        _govP[id] = uint64(k) | (uint64(vb) << 4) | (uint64(rb) << 18) | (su << 32);
        if (k != 3) {
            _govAct[msg.sender] = _govAct[msg.sender] + 1;
            _govOwn[id] = msg.sender;
        }
        return id;
    }

    function _execGov(uint64 id) internal {
        uint64 c = _prC[id];
        _r((c & 7) == 0 && ((c >> 3) & 7) == ST_QUEUE && !isProposalExpired(id) && block.timestamp >= _prEta[id]);
        if (!_checkDelayedVetoWindow(id)) {
            return;
        }

        _prC[id] = _setSt(c, ST_DONE);
        if (!_prSlotRel[id]) {
            _prSlotRel[id] = true;
            tag40 ow = _govOwn[id];
            if (ow != tag40(0)) {
                if (_govAct[ow] > 0) _govAct[ow] = _govAct[ow] - 1;
                _govOwn[id] = tag40(0);
            }
        }

        uint64 gp = _govP[id];
        uint8 k = uint8(gp & 15);
        uint16 vb = uint16((gp >> 4) & 0x3FFF);
        uint16 rb = uint16((gp >> 18) & 0x3FFF);
        uint64 su = gp >> 32;

        if (k == 1) {
            _setRep(_prApp[id], vb, su, rb, false, _prEndSnap[id]);
        } else if (k == 2) {
            // P2-6: 180-day term expiry on DAO-elected moderators!
            if (vb != 0) {
                _mod[_prApp[id]] = 2;
                _modExp[_prApp[id]] = block.timestamp + BOOT_MAX_MS;
            } else {
                _mod[_prApp[id]] = 0;
                _modExp[_prApp[id]] = 0;
            }
        } else if (k == 3) {
            uint64 gc = _prC[su];
            _grantActiveDispute[su] = 0;
            if (((gc >> 3) & 7) == ST_AWARD && ((_msS[su] >> 8) & 0xFF) == 2 && !_prGrantClosed[su]) {
                uint8 cur = uint8((gc >> 24) & 0xF);
                bytes32 msk = _mbKey(su, cur);
                uint128 sb = _msTotalBond[msk];
                if (sb > 0 && _msBondStatus[msk] == 0) {
                    _msBondStatus[msk] = MS_BOND_SLASHED;
                    bondEscrow = bondEscrow - sb;
                    uint8 gpPool = uint8(gc & 7);
                    poolAvailable[gpPool] = poolAvailable[gpPool] + sb;
                    emit ChallengeBondsSlashed(su, cur, gpPool, sb);
                }
                _finMs(su, gc);
            }
        } else if (k == 4) {
            uint64 gc = _prC[su];
            if (((gc >> 3) & 7) == ST_AWARD) _rev(su, vb != 0);
        } else if (k == 5) {
            bytes32 ni = bytes32(_prApp[id]);
            _r(sload(FIP1967_IMPL_SLOT) != bytes32(0) && sload(FIP1967_ADMIN_SLOT) == bytes32(this.address) && sload(FIP1967_FROZEN_SLOT) == bytes32(0));
            _r(sload(FIP1967_TIMELOCK_SLOT) == ni && sload(_pendUpdIdSlot()) == bytes32(uint256(id)));
            _chkProx(ni);
            bytes32 pinned = _prCodeHash[id];
            _r(pinned != bytes32(0) && _codeHash(ni) == pinned);
            sstore(FIP1967_IMPL_SLOT, ni);
            sstore(FIP1967_TIMELOCK_SLOT, bytes32(0));
            sstore(_pendUpdIdSlot(), bytes32(0));
            emit Upgraded(ni);
        } else if (k == 6) {
            bytes32 cur = sload(FIP1967_IMPL_SLOT);
            _r(cur != bytes32(0) && bytes32(_prApp[id]) == cur && sload(FIP1967_ADMIN_SLOT) == bytes32(this.address) && sload(FIP1967_FROZEN_SLOT) == bytes32(0));
            _r(sload(FIP1967_TIMELOCK_SLOT) == cur && sload(_pendUpdIdSlot()) == bytes32(uint256(id)));
            bytes32 pinned = _prCodeHash[id];
            _r(pinned != bytes32(0) && _codeHash(cur) == pinned);
            sstore(FIP1967_FROZEN_SLOT, bytes32(uint256(1)));
            sstore(FIP1967_TIMELOCK_SLOT, bytes32(0));
            sstore(_pendUpdIdSlot(), bytes32(0));
            emit ImplementationFrozen(cur);
        } else if (k == 7) {
            aliasRegistry = address(bytes32(_prApp[id]));
        } else if (k == 8) {
            uint8 pid = uint8(vb);
            uint8 bkt = uint8(rb);
            uint128 amt = _prReq[id];
            _r(pid >= 1 && pid <= 3 && bkt <= 1 && amt > 0);
            _pullV(pid);
            uint64 w = block.timestamp / WEEK_MS;
            _r(poolAvailable[pid] >= amt && _rSum(pid, w, 13) + amt <= _qCap(pid) && _rSum(pid, w, 52) + amt <= _aCap(pid));
            poolAvailable[pid] = poolAvailable[pid] - amt;
            _pBkt[pid][w] = _pBkt[pid][w] + amt;
            _pClaim[pid] = _pClaim[pid] + amt;
            address bty = address(bytes32(_prApp[id]));
            _r(bty != address(0));
            callContract(bty, abi.encodeWithSelector(IBugBountyTopUp.topUpFromDao.selector, bkt), amt);
            emit DaoBountyTopUpExecuted(id, pid, bkt, amt);
        }
    }

    function _relSlot(uint64 id) internal {
        if (_prSlotRel[id]) return;
        _prSlotRel[id] = true;

        if ((_prC[id] & 7) == 0) {
            tag40 ow = _govOwn[id];
            if (ow != tag40(0)) {
                if (_govAct[ow] > 0) _govAct[ow] = _govAct[ow] - 1;
                _govOwn[id] = tag40(0);
            }
            uint64 gp = _govP[id];
            uint8 gk = uint8(gp & 15);
            if (gk == 3) {
                // G4: Final dispute rejected / vetoed / expired -> TERMINAL closure, NEVER reopens!
                uint64 sid = gp >> 32;
                uint8 cur = uint8((gp >> 4) & 0xFF);
                _grantActiveDispute[sid] = 0;
                _markBondsRefundable(sid, cur);
                uint64 gc = _prC[sid];
                if (((gc >> 3) & 7) == ST_AWARD && !_prGrantClosed[sid]) {
                    (uint128 returnedAmt, uint128 preserved) = _closeGrantPreserveClaimable(sid, gc);
                    emit MilestoneDisputeClosed(sid, cur, returnedAmt, preserved);
                }
            } else if ((gk == 5 || gk == 6) && sload(_pendUpdIdSlot()) == bytes32(uint256(id))) {
                sstore(FIP1967_TIMELOCK_SLOT, bytes32(0));
                sstore(_pendUpdIdSlot(), bytes32(0));
            }
            return;
        }
        bytes32 s = _pSpk[_prApp[id]];
        uint8 fl = _spkFl[s];
        if (s != bytes32(0) && fl >= 4) _spkFl[s] = fl - 4;
    }

    function _relGrantSlot(uint64 id) internal {
        if (_prGrantSlotRel[id]) return;
        _prGrantSlotRel[id] = true;
        bytes32 spk = _pSpk[_prApp[id]];
        if (spk != bytes32(0) && _appActGrants[spk] > 0) {
            _appActGrants[spk] = _appActGrants[spk] - 1;
        }
    }

    function _ret() internal {
        _r(!_bootRetired && bootstrapMode && (_regIsOperational(msg.sender) || block.timestamp >= bootstrapSunsetMs));
        bootstrapMode = false;
        bootstrapSunsetMs = block.timestamp;
        grantAuthority = tag40(0);
        _pendAuth = tag40(0);
        _bootRetired = true;
        _bootEpoch = _bootEpoch + 1; // Instantly invalidates ALL pending bootstrap actions & claim freezes!
        _pEta = 0;
        _pVT = 0;
        _pQAE = 0;
        emit BootstrapEnded(block.timestamp, msg.sender);
    }

    // =========================================================================
    // Compact Utility, Live Registry & Disclosure Validation Helpers
    // =========================================================================

    function _dedupVoter(uint64 base, uint64 id, tag40 v) internal {
        bytes32 kTag = _fk(base, id, bytes32(v));
        _r(!_bk[kTag]);
        _bk[kTag] = true;
        bytes32 vs = _pSpk[v];
        if (vs != bytes32(0)) {
            bytes32 kSpk = _fk(base + 1, id, vs);
            _r(!_bk[kSpk]);
            _bk[kSpk] = true;
        }
        bytes32 vd = _pDisp[v];
        if (vd != bytes32(0)) {
            bytes32 kDisp = _fk(base + 2, id, vd);
            _r(!_bk[kDisp]);
            _bk[kDisp] = true;
        }
    }

    function _tierCfg(uint128 amt) internal view returns (uint16, uint16, uint64) {
        uint8 tr = amt > F50K ? 2 : (amt > F10K ? 1 : 0);
        uint16 sq = quorumBps;
        uint16 sa = approvalBps;
        uint64 stl = timelockMs;
        if (tr > 0) {
            uint16 mq = tr == 2 ? 3500 : 2500;
            uint16 ma = tr == 2 ? 6667 : 6000;
            uint64 mt = (tr == 2 ? 21 : 14) * DAY_MS;
            if (sq < mq) sq = mq;
            if (sa < ma) sa = ma;
            if (chainId == 4134 && stl < mt) stl = mt;
        }
        return (sq, sa, stl);
    }

    function _defaultRegForChain(uint64 cid) internal pure returns (address) {
        if (cid == 4134) return address(bytes32(0x539890bbe1493c659f00ad6b593ad123cd2ada9053cfb1b775b93f4ee872f001));
        if (cid == 4314) return address(bytes32(0x29aaac90d177383542c70d3b155ced1199df6ad49c17227c23088f2fcfbb3a5d));
        return address(0);
    }

    function _defaultBountyForChain(uint64 cid) internal pure returns (address) {
        if (cid == 4134) return address(bytes32(0x974a4a2188c873cb07fca04b057dc9ea2bedd3dc2e47c4097a2ac50839d892e4));
        if (cid == 4314) return address(bytes32(0xaf0b60a9411c3806a81a60fbca34290b1b56f0e5d1033a0f18dc3802b7226c29));
        return address(0);
    }

    function _regAddr() internal view returns (address) {
        address r = authorityRegistry;
        return r != address(0) ? r : _defaultRegForChain(chainId);
    }

    function _selfB40() internal view returns (bytes40) {
        return bytes40(tag40.forSelf(this.address));
    }

    function _regIsOperational(tag40 caller) internal view returns (bool) {
        if (caller == tag40(0)) return false;
        address reg = _regAddr();
        if (reg == address(0)) return false;
        bytes memory rt = staticCall(reg, abi.encodeWithSelector(IGrexieAuthorityRegistry.isOperational.selector, _selfB40(), bytes40(caller)));
        return rt.length == 1 && abi.decode(rt, (bool));
    }

    function _regAuthority() internal view returns (tag40) {
        address reg = _regAddr();
        if (reg == address(0)) return tag40(0);
        bytes memory rt = staticCall(reg, abi.encodeWithSelector(IGrexieAuthorityRegistry.authorityOf.selector, _selfB40()));
        if (rt.length != 40) return tag40(0);
        bytes40 raw = bytes40(rt);
        return bytes32(raw) == bytes32(0) ? tag40(0) : tag40(raw);
    }

    function _regEpoch() internal view returns (uint64) {
        address reg = _regAddr();
        _r(reg != address(0));
        bytes memory rt = staticCall(reg, abi.encodeWithSelector(IGrexieAuthorityRegistry.authorityEpochOf.selector, _selfB40()));
        _r(rt.length == 8);
        return abi.decode(rt, (uint64));
    }

    function _r(bool ok) internal pure { require(ok, "G"); }
    function _selfSlot() internal pure returns (bytes32) { return sha3("fort:proxy:dao-self:v1:"); }
    function _pendUpdIdSlot() internal pure returns (bytes32) { return sha3("fort:proxy:dao-pend-id:v1:"); }
    function _upgFp(uint8 k, bytes32 tgt) internal pure returns (bytes32) { return sha3(abi.encodePacked("upg:fp:", k, tgt)); }
    function _mbKey(uint64 gid, uint8 mIdx) internal pure returns (bytes32) { return sha3(abi.encodePacked("mb:", gid, mIdx)); }
    function _mbChallengerKey(uint64 gid, uint8 mIdx, tag40 ch) internal pure returns (bytes32) { return sha3(abi.encodePacked("mbc:", gid, mIdx, ch)); }

    function _chkProx(bytes32 ni) internal view {
        _r(ni != bytes32(0) && ni != bytes32(this.address));
        bytes memory r = staticCall(address(ni), abi.encodeWithSelector(IDaoProxiable.proxiableUUID.selector));
        _r(r.length == 32 && abi.decode(r, (bytes32)) == FIP1967_IMPL_SLOT);
    }

    function _codeHash(bytes32 a) internal view returns (bytes32) {
        bytes memory rt = staticCall(_l1(), abi.encodePacked("FORTCODE", a));
        _r(rt.length == 32);
        bytes32 h = abi.decode(rt, (bytes32));
        _r(h != bytes32(0));
        return h;
    }

    function _l1() internal pure returns (address) { return address(bytes32(0x06e1b3bcad723b6dc1ac0fdd62184577f3996f9c8144bb19e163c2ea8317b627)); }

    function _pullV(uint8 p) internal {
        bytes memory rt = callContract(_l1(), abi.encodePacked("FORT101V", p), 0);
        if (rt.length == 16) poolAvailable[p] = poolAvailable[p] + abi.decode(rt, (uint128));
    }

    function _pClm(uint8 p, uint128 d) internal { _pAlloc[p] = _pAlloc[p] - d; _pClaim[p] = _pClaim[p] + d; }
    function _setSt(uint64 c, uint8 st) internal pure returns (uint64) { return (c ^ (c & 56)) | (uint64(st) << 3); }
    function _ib() internal view returns (bool) { return !_bootRetired && bootstrapMode && block.timestamp < bootstrapSunsetMs && _regAuthority() != tag40(0); }
    function _liveTs() internal view returns (uint64) { if (block.timestamp > 0) return block.timestamp; return bootstrapSunsetMs > BOOT_MAX_MS ? (bootstrapSunsetMs - BOOT_MAX_MS) : 0; }
    function _ia() internal view returns (bool) { return _ib() && _regIsOperational(msg.sender); }
    function _rba() internal view { _r(_ia()); }
    function _fk(uint64 k, uint64 id, bytes32 w) internal pure returns (bytes32) { return sha3(abi.encodePacked(k, id, w)); }
    function _aCap(uint8 p) internal pure returns (uint128) { return p == 1 ? F1M : (p == 2 ? F540K : (p == 3 ? F441K : F180K)); }
    function _qCap(uint8 p) internal view returns (uint128) { uint128 q = _pQCap[p]; return q > 0 ? q : (p == 1 ? F350K : (p == 2 ? F180K : (p == 3 ? F147K : F60K))); }
    function _scExp(uint64 id) internal view returns (uint64) { uint64 s = _prVst[id]; if (s == 0) return 0; uint64 d = _prVest[id]; return s + (d > 0 ? d : QTR_MS); }

    function _chkGov(uint64 v, uint64 t, uint16 q, uint16 a) internal view {
        uint64 mt = chainId == 4134 ? WEEK_MS : (3 * DAY_MS);
        _r(v >= DAY_MS && v <= COOLDOWN_30D_MS && t >= mt && t <= COOLDOWN_30D_MS && q >= 1000 && q <= 8000 && a >= 5000 && a <= 9000);
    }

    function _bl(tag40 a, bytes32 d, bool b) internal {
        tag40 c = msg.sender;
        _r(c != tag40(0) && (_ia() || isModerator(c)));
        if (a != tag40(0)) {
            bool im = isModerator(a);
            _r(!_isGrexieIdentity(a) && (!im || _ia()));
            if (b && im && _mod[a] == 1) _mod[a] = 0;
        }
        _blApply(a, d, b);
    }

    function _blApply(tag40 a, bytes32 d, bool b) internal {
        if (a != tag40(0)) {
            _bk[_fk(241, 0, bytes32(a))] = b;
            bytes32 s = _pSpk[a];
            if (s != bytes32(0)) {
                uint8 fl = _spkFl[s];
                _spkFl[s] = b ? (fl | 1) : (fl & 254);
            }
        }
        if (d != bytes32(0)) _bk[_fk(240, 0, d)] = b;
    }

    function _chkSealedEnv(tag40 rec, bytes memory sealedEnvelope) internal view {
        _r(sealedEnvelope.length == 1813);
        bytes32 spk = _pSpk[rec];
        if (spk != bytes32(0)) {
            bytes memory sp = abi.encodePacked(spk);
            uint64 i = 0;
            bool eq = true;
            while (i < 32) {
                if (sealedEnvelope[i] != sp[i]) { eq = false; break; }
                i = i + 1;
            }
            _r(!eq);
        }
    }

    function _setRecv(tag40 m, bytes32 s, bytes memory v, uint32 c) internal {
        _r(v.length == 1568 && s != bytes32(0));
        bytes memory sb = abi.encodePacked(s);
        for (uint64 i = 0; i < 32; i = i + 4) {
            uint32 le = uint32(uint8(sb[i])) | (uint32(uint8(sb[i + 1])) << 8) | (uint32(uint8(sb[i + 2])) << 16) | (uint32(uint8(sb[i + 3])) << 24);
            _r(le < 2130706433);
        }
        for (uint64 j = 0; j < 1536; j = j + 3) {
            uint16 b0 = uint16(uint8(v[j]));
            uint16 b1 = uint16(uint8(v[j + 1]));
            uint16 b2 = uint16(uint8(v[j + 2]));
            uint16 c0 = b0 | ((b1 & 0x0f) << 8);
            uint16 c1 = (b1 >> 4) | (b2 << 4);
            _r(c0 < 3329 && c1 < 3329);
        }
        bytes memory cs = abi.encodePacked(sha3(abi.encodePacked("fort:forts3:v1:", bytes1(0x02), s, v)));
        _r((uint32(uint8(cs[0])) | (uint32(uint8(cs[1])) << 8) | (uint32(uint8(cs[2])) << 16) | (uint32(uint8(cs[3])) << 24)) == c);

        tag40 ow = _spkOwner[s];
        _r((_spkFl[s] & 3) == 0 && (ow == tag40(0) || ow == m));
        _pVek[m] = v;
        bytes32 os = _pSpk[m];
        if (os != bytes32(0) && os != s) {
            _r((_spkFl[os] >> 2) == 0);
            _spkOwner[os] = tag40(0);
        }
        _pSpk[m] = s;
        _spkOwner[s] = m;
    }

    function _setTP(tag40 a, uint64 np) internal {
        uint64 op = _pTrkPow[a];
        if (op == 0 && np > 0) {
            _vAt[_qualVoters] = a;
            _qualVoters = _qualVoters + 1;
            _vIdx[a] = _qualVoters;
        } else if (op > 0 && np == 0 && _qualVoters > 0) {
            uint64 idx1 = _vIdx[a];
            if (idx1 > 0) {
                uint64 last = _qualVoters - 1;
                if (idx1 - 1 != last) {
                    tag40 lv = _vAt[last];
                    _vAt[idx1 - 1] = lv;
                    _vIdx[lv] = idx1;
                }
                _vAt[last] = tag40(0);
                _vIdx[a] = 0;
            }
            _qualVoters = _qualVoters - 1;
        }
        _pTrkPow[a] = np;
        _totPow = _totPow - op + np;
    }

    function _dec(uint64 bp, uint64 u, uint64 ts) internal pure returns (uint64) {
        if (bp == 0 || ts <= u) return bp;
        uint64 e = ts - u;
        if (e <= QTR_MS) return bp;
        if (e >= QTR_MS * 2) return 0;
        return (bp * ((QTR_MS * 2 - e) / 1000)) / (QTR_MS / 1000);
    }

    function _snapUpd(tag40 a, uint64 np, uint64 pe, uint64 nt) internal {
        uint64 pb = _pPrevBase[a];
        uint64 nb = pb;
        if (np > pe) {
            uint64 ca = _pChgAt[a];
            if (ca == 0 || nt >= ca + votingPeriodMs + timelockMs || pe < pb) nb = pe;
            _pChgAt[a] = nt;
        } else if (np < pb) {
            nb = np;
        }
        if (nb != pb) _pPrevBase[a] = nb;
    }

    function _mkSnap(uint16 sq, uint16 sa, uint64 stl, uint64 cm) internal pure returns (uint64) {
        return uint64(sq) | (uint64(sa) << 14) | ((stl / 1000) << 28) | (cm << 60);
    }

    function _touch(tag40 a) internal returns (bool) {
        uint64 r = _pR[a];
        if ((r & 2) != 0) return false;
        uint64 nt = block.timestamp;
        uint64 ua = _pUpdAt[a];
        uint64 u = r >> 44;
        uint64 vb = (r >> 2) & 0x3FFF;
        uint64 bp = u * vb;
        uint64 pe = _dec(bp, ua, nt);
        if (pe == 0) {
            if (bp > 0) _setTP(a, 0);
            if (bp == 0 && ((r >> 30) & 0x3FFF) >= 5000 && nt < ua + QTR_MS * 2) {
                if (nt > ua) {
                    uint64 rq = (nt - ua) / QTR_MS;
                    if (rq >= 1) _pUpdAt[a] = ua + rq * QTR_MS;
                }
                return true;
            }
            return false;
        }
        uint64 nv = pe / u;
        uint64 np = u * nv;
        if (np == 0) { _setTP(a, 0); return false; }
        if (nv < vb) {
            _pR[a] = (r ^ (vb << 2)) | (nv << 2);
            uint64 newUa = ua;
            if (nt > ua) {
                uint64 q = (nt - ua) / QTR_MS;
                if (q >= 1) {
                    newUa = ua + q * QTR_MS;
                    _pUpdAt[a] = newUa;
                }
            }
            _regVoter(a);
            _pushHist(a, nt, newUa, np, false);
        }
        _setTP(a, np);
        return true;
    }

    function _rSum(uint8 p, uint64 eb, uint64 n) internal view returns (uint128) {
        uint128 s = 0;
        uint64 i = 0;
        while (i < n) {
            if (eb < i) break;
            s = s + _pBkt[p][eb - i];
            i = i + 1;
        }
        return s;
    }

    function _appSum26(bytes32 spk, uint64 eb) internal view returns (uint128) {
        uint128 s = 0;
        uint64 i = 0;
        while (i < 26) {
            if (eb < i) break;
            s = s + _appBkt[spk][eb - i];
            i = i + 1;
        }
        return s;
    }

    function _retP(uint8 p, uint64 aw, uint128 a) internal {
        _pAlloc[p] = _pAlloc[p] - a;
        poolAvailable[p] = poolAvailable[p] + a;
        uint128 w = _pBkt[p][aw];
        _pBkt[p][aw] = w > a ? (w - a) : 0;
    }

    function _retAppBkt(bytes32 spk, uint64 aw, uint128 a) internal {
        if (spk == bytes32(0)) return;
        uint128 w = _appBkt[spk][aw];
        _appBkt[spk][aw] = w > a ? (w - a) : 0;
    }

    // --- 4-Field Public Disclosure & Commit-Pinned GitHub URL Validator (matching FortitudeLiquidityPool.for) ---

    function _validateDisclosure(
        string memory targetName,
        string memory reason,
        string memory rationaleUrl,
        bytes32 rationaleHash
    ) internal pure {
        _r(rationaleHash != bytes32(0));
        _chkText(targetName, 1, 128, false);
        _chkText(reason, 1, 512, true);
        _validateGithubBlobUrl(bytes(rationaleUrl));
    }

    function _chkText(string memory s, uint64 minLen, uint64 maxLen, bool allowNewlines) internal pure {
        bytes memory b = bytes(s);
        uint64 len = b.length;
        _r(len >= minLen && len <= maxLen);
        bool nonWs = false;
        uint64 i = 0;
        while (i < len) {
            uint8 c = uint8(b[i]);
            bool ws = c == 9 || c == 10 || c == 13;
            _r((c >= 32 && c != 127) || (allowNewlines && ws));
            if (c != 32 && !ws) nonWs = true;
            i = i + 1;
        }
        _r(nonWs);
    }

    function _parseUrlSeg(bytes memory u, uint64 start, uint64 maxLen) internal pure returns (uint64) {
        uint64 len = u.length;
        uint64 p = start;
        while (p < len && uint8(u[p]) != 47) {
            uint8 c = uint8(u[p]);
            _r((c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c == 45 || c == 46 || c == 95);
            p = p + 1;
        }
        uint64 sl = p - start;
        _r(p < len && sl >= 1 && sl <= maxLen && !_isDotSegment(u, start, sl));
        return p;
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
        uint64 slash1 = _parseUrlSeg(u, 19, 39);
        uint64 slash2 = _parseUrlSeg(u, slash1 + 1, 100);
        _r(slash2 + 47 < len);
        bytes memory blob = bytes("/blob/");
        i = 0;
        while (i < 6) {
            _r(u[slash2 + i] == blob[i]);
            i = i + 1;
        }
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

    function _isDotSegment(bytes memory u, uint64 start, uint64 segLen) internal pure returns (bool) {
        if (segLen == 1 && uint8(u[start]) == 46) return true;
        if (segLen == 2 && uint8(u[start]) == 46 && uint8(u[start + 1]) == 46) return true;
        return false;
    }
}
