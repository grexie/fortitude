// SPDX-License-Identifier: MIT
pragma forlica ^0.8.0;

/// @title FIP-116: Fortitude Grants DAO, Reputation-Weighted Voting, Per-Grant Vesting &
///        DAO-Approved Smart Contract Sponsorship Registry
/// @notice Implements Fortitude's 30% ring-fenced Grants DAO (15% Ecosystem, 5% Community Adoption,
///         5% Security & Research, 5% Sponsored Transaction Pool) on Maranaia Testnet (Chain 4314)
///         and Mainnet (Chain 4134):
///         - Grexie initializes as the Initial Grant Authority during bootstrap (`bootstrapMode = true`)
///           with explicit transition to pure permissionless storage-weighted DAO governance.
///         - Anyone can register with a validated KoalaBear `forts2:` Honeypot shielded receiving address
///           and submit grant proposals with explicit per-grant vesting terms (upfront %, cliff,
///           linear vesting duration, and milestone count).
///         - Anyone with positive non-transferable, time-decaying reputation (`effectiveVotingPower > 0`)
///           can vote (`YES` / `NO` / `ABSTAIN`) or trigger the `> 1/3` emergency veto brake.
///         - Awarded grants (Pools 1-3) vest deterministically by `block.timestamp` and disburse
///           directly into recipients' Honeypot shielded wallets via `shielded.emitNote`.
///         - Pool 4 awards non-extractable `FIP-103` sponsored-transaction grants strictly from
///           already-vested funds via the on-chain DAO-Approved Smart Contract Sponsorship Registry.
contract FortitudeGrantsDAO {
    // --- Ring-fenced DAO pools (FIP-101 / FIP-116) ---
    uint8 public constant POOL_ECOSYSTEM = 1;  // 15M FORT (15%, 20y vesting)
    uint8 public constant POOL_COMMUNITY = 2;  //  5M FORT ( 5%, 20y vesting)
    uint8 public constant POOL_SECURITY  = 3;  //  5M FORT ( 5%, 20y vesting)
    uint8 public constant POOL_SPONSORED = 4;  //  5M FORT ( 5%, 20y vesting, non-extractable)

    // --- Proposal lifecycle states ---
    uint8 public constant STATUS_NONE      = 0;
    uint8 public constant STATUS_VOTING    = 1;
    uint8 public constant STATUS_QUEUED    = 2;
    uint8 public constant STATUS_AWARDED   = 3;
    uint8 public constant STATUS_COMPLETED = 4;
    uint8 public constant STATUS_REJECTED  = 5;
    uint8 public constant STATUS_VETOED    = 6;
    uint8 public constant STATUS_REVOKED   = 7;

    // --- Vote choices ---
    uint8 public constant VOTE_YES     = 1;
    uint8 public constant VOTE_NO      = 2;
    uint8 public constant VOTE_ABSTAIN = 3;

    // --- Bounds & constants ---
    uint16 public constant BPS_DENOM = 10000;
    uint16 public constant MAX_UPFRONT_BPS = 4000; // <= 40% upfront unlock per FIP-116
    uint8 public constant MAX_MILESTONES = 12;
    uint64 public constant QUARTER_MS = 7776000000; // 90 days in ms
    uint64 public constant REP_FRESH_MS = 7776000000; // 90 days full freshness + 90 days linear decay
    uint64 public constant KOALABEAR_PRIME = 2130706433; // 2^31 - 2^24 + 1
    uint256 public constant VIEWING_EK_LEN = 1184;

    // --- Governance configuration ---
    uint64 public chainId;
    tag32 public grantAuthority;
    bool public bootstrapMode;
    uint64 public votingPeriodMs;
    uint64 public timelockMs;
    uint16 public quorumBps;
    uint16 public approvalBps;
    uint128 public totalActiveVotingPower;

    // --- Ring-fenced treasury custody accounting (FIP-115 backed) ---
    mapping(uint8 => uint128) public poolAvailable;
    mapping(uint8 => uint128) public poolAllocated;
    mapping(uint8 => uint128) public poolClaimed;
    mapping(uint8 => uint128) public poolQuarterlyCap;
    mapping(uint8 => uint64) public poolQuarterIndex;
    mapping(uint8 => uint128) public poolQuarterSpent;

    // --- Open participant & Honeypot forts2: receiving registry ---
    uint64 public participantCount;
    mapping(uint64 => tag32) private _participantAt;
    mapping(tag32 => bool) public isRegistered;
    mapping(tag32 => string) private _partHandle;
    mapping(tag32 => string) private _partProfileUri;
    mapping(tag32 => bytes32) private _partSpendPk;
    mapping(tag32 => bytes) private _partViewingEk;
    mapping(tag32 => bytes4) private _partChecksum;
    mapping(tag32 => uint64) private _partRegisteredAt;
    mapping(tag32 => bytes32) private _partDisplayAddr;
    mapping(bytes32 => tag32) public tagByDisplayAddr;

    // --- Three-dimensional sound reputation (R_val, R_grant, R_rev) ---
    mapping(tag32 => uint16) public repValidatorBps;  // 0..=10000 attenuation (<= 1.0x, Sybil split-invariant)
    mapping(tag32 => uint64) public repStorageUnits;  // linear in verified sectors (>= 1 for active voters)
    mapping(tag32 => uint16) public repGranteeBps;    // 0..=10000 delivery track record (0 voting power)
    mapping(tag32 => uint16) public repReviewerBps;   // 0..=10000 milestone reviewer standing
    mapping(tag32 => uint64) public repUpdatedAt;
    mapping(tag32 => bool) public repFraudSlashed;
    mapping(tag32 => uint128) private _trackedPower;

    // --- Grant proposals & per-grant vesting terms ---
    uint64 public proposalCount;
    mapping(uint64 => uint8) private _propPool;
    mapping(uint64 => uint8) private _propStatus;
    mapping(uint64 => tag32) private _propApplicant;
    mapping(uint64 => tag32) private _propRecipient;
    mapping(uint64 => string) private _propTitle;
    mapping(uint64 => string) private _propSpecUri;
    mapping(uint64 => bytes32) private _propSpecHash;
    mapping(uint64 => uint128) private _propRequested;
    mapping(uint64 => uint128) private _propClaimed;
    mapping(uint64 => uint16) private _propUpfrontBps;
    mapping(uint64 => uint64) private _propCliffMs;
    mapping(uint64 => uint64) private _propVestingMs;
    mapping(uint64 => uint8) private _propMilestones;
    mapping(uint64 => uint8) private _propApprovedMilestones;
    mapping(uint64 => uint64) private _propCreatedAt;
    mapping(uint64 => uint64) private _propVotingEndsAt;
    mapping(uint64 => uint64) private _propTimelockEta;
    mapping(uint64 => uint64) private _propVestingStartAt;

    // --- Voting & emergency veto state ---
    mapping(uint64 => uint128) private _propYes;
    mapping(uint64 => uint128) private _propNo;
    mapping(uint64 => uint128) private _propAbstain;
    mapping(uint64 => uint128) private _propVeto;
    mapping(uint64 => uint32) private _propVoterCount;
    mapping(uint64 => mapping(tag32 => uint8)) public voteOf;
    mapping(uint64 => mapping(tag32 => bool)) public vetoedBy;

    // --- Pool 4: DAO-Approved Smart Contract Sponsorship Registry ---
    mapping(uint64 => bytes32) private _propSponsoredContract;
    mapping(uint64 => uint128) private _propMaxFeePerTx;
    mapping(uint64 => uint128) private _propMaxSpendPerEpoch;
    mapping(bytes32 => bool) private _scActive;
    mapping(bytes32 => uint64) private _scProposalId;
    mapping(bytes32 => uint128) private _scApproved;
    mapping(bytes32 => uint128) private _scSpent;
    mapping(bytes32 => uint128) private _scMaxFeePerTx;
    mapping(bytes32 => uint128) private _scMaxSpendPerEpoch;
    mapping(bytes32 => uint64) private _scExpiresAt;

    // --- Mainnet Anti-Spam Governance: Delegated Moderators & Proposal Blacklist ---
    mapping(tag32 => bool) public isModerator;
    mapping(tag32 => bool) public proposalBlacklisted;
    mapping(bytes32 => bool) public displayAddrProposalBlacklisted;

    // --- Events ---
    event AuthorityUpdated(tag32 indexed newAuthority, bool bootstrapMode);
    event ModeratorUpdated(tag32 indexed account, bool enabled);
    event ProposalBlacklistUpdated(tag32 indexed account, bytes32 indexed displayAddr, bool blacklisted);
    event PoolFunded(uint8 indexed poolId, uint128 amount, uint128 newAvailable);
    event ParticipantRegistered(tag32 indexed account, string handle, bytes32 spendPk);
    event ReceivingAddressUpdated(tag32 indexed account, bytes32 newSpendPk);
    event ReputationUpdated(
        tag32 indexed account,
        uint16 validatorBps,
        uint64 storageUnits,
        uint16 reviewerBps,
        uint128 newVotingPower
    );
    event ProposalSubmitted(
        uint64 indexed proposalId,
        uint8 indexed poolId,
        tag32 indexed applicant,
        uint128 requestedAmount,
        uint16 upfrontBps,
        uint64 cliffDurationMs,
        uint64 vestingDurationMs,
        uint8 milestoneCount
    );
    event VoteCast(uint64 indexed proposalId, tag32 indexed voter, uint8 choice, uint128 weight);
    event ProposalQueued(uint64 indexed proposalId, uint64 timelockEta);
    event ProposalVetoed(uint64 indexed proposalId, uint128 vetoWeight);
    event GrantAwarded(uint64 indexed proposalId, uint8 indexed poolId, tag32 indexed recipient, uint128 amount);
    event MilestoneApproved(uint64 indexed proposalId, uint8 approvedMilestones, tag32 indexed reviewer);
    event GrantVestedClaimed(uint64 indexed proposalId, tag32 indexed recipient, uint128 amount, bytes32 noteCm);
    event GrantRevoked(uint64 indexed proposalId, uint128 reclaimedAmount, bool fraudSlash);
    event SponsoredContractRegistered(
        bytes32 indexed targetContract,
        uint64 indexed proposalId,
        uint128 approvedAllocation,
        uint64 expiresAt
    );
    event SponsoredUsageRecorded(bytes32 indexed targetContract, uint128 delta, uint128 totalSpent);
    event SponsoredAllowanceReclaimed(bytes32 indexed targetContract, uint128 reclaimed);

    modifier onlyAuthority() {
        require(msg.sender != bytes32(0) && msg.sender == grantAuthority, "GrantsDAO: not authority");
        _;
    }

    /// @notice Initializes the Fortitude Grants DAO with the deployer (Grexie on Maranaia bootstrap)
    ///         as the initial grant authority and initial reputation seed.
    constructor(
        uint64 _chainId,
        uint64 _votingPeriodMs,
        uint64 _timelockMs,
        uint16 _quorumBps,
        uint16 _approvalBps
    ) {
        require(_chainId != 0, "GrantsDAO: zero chainId");
        require(msg.sender != bytes32(0), "GrantsDAO: zero deployer");
        require(_votingPeriodMs > 0, "GrantsDAO: zero voting period");
        require(_quorumBps <= BPS_DENOM && _approvalBps <= BPS_DENOM, "GrantsDAO: bad bps");

        chainId = _chainId;
        grantAuthority = msg.sender;
        bootstrapMode = true;
        votingPeriodMs = _votingPeriodMs;
        timelockMs = _timelockMs;
        quorumBps = _quorumBps;
        approvalBps = _approvalBps;

        // Seed Grexie initial authority with baseline reputation (10000 bps x 1 unit)
        repValidatorBps[msg.sender] = BPS_DENOM;
        repStorageUnits[msg.sender] = 1;
        repReviewerBps[msg.sender] = BPS_DENOM;
        repUpdatedAt[msg.sender] = block.timestamp;
        _trackedPower[msg.sender] = uint128(BPS_DENOM);
        totalActiveVotingPower = uint128(BPS_DENOM);

        emit AuthorityUpdated(msg.sender, true);
    }

    // =========================================================================
    // 1. Treasury Custody Funding & Ring-Fenced Pool Controls
    // =========================================================================

    /// @notice Deposits attached shielded FORT (`FIP-115` Mode A) into a specific ring-fenced
    ///         already-vested DAO pool (`1..=4`). Anyone (or a vesting feed) may fund a pool.
    function fundPool(uint8 poolId) external returns (uint128) {
        require(poolId >= POOL_ECOSYSTEM && poolId <= POOL_SPONSORED, "GrantsDAO: bad poolId");
        uint128 received = custody.accept();
        require(received > 0, "GrantsDAO: zero deposit");
        uint128 nextAvail = poolAvailable[poolId] + received;
        poolAvailable[poolId] = nextAvail;
        emit PoolFunded(poolId, received, nextAvail);
        return received;
    }

    function setPoolQuarterlyCap(uint8 poolId, uint128 cap) external onlyAuthority {
        require(poolId >= POOL_ECOSYSTEM && poolId <= POOL_SPONSORED, "GrantsDAO: bad poolId");
        poolQuarterlyCap[poolId] = cap;
    }

    function setGovernanceParams(
        uint64 _votingPeriodMs,
        uint64 _timelockMs,
        uint16 _quorumBps,
        uint16 _approvalBps
    ) external onlyAuthority {
        require(_votingPeriodMs > 0, "GrantsDAO: zero voting period");
        require(_quorumBps <= BPS_DENOM && _approvalBps <= BPS_DENOM, "GrantsDAO: bad bps");
        votingPeriodMs = _votingPeriodMs;
        timelockMs = _timelockMs;
        quorumBps = _quorumBps;
        approvalBps = _approvalBps;
    }

    /// @notice Transfers initial grant authority (e.g. from Grexie to a storage-weighted committee).
    function transferGrantAuthority(tag32 newAuthority) external onlyAuthority {
        require(newAuthority != bytes32(0), "GrantsDAO: zero authority");
        grantAuthority = newAuthority;
        emit AuthorityUpdated(newAuthority, bootstrapMode);
    }

    /// @notice Permanently disables bootstrap authority ratification so awards execute strictly
    ///         through reputation/storage-weighted voting + execution timelock.
    function enablePermissionlessDaoMode() external onlyAuthority {
        bootstrapMode = false;
        emit AuthorityUpdated(grantAuthority, false);
    }

    // =========================================================================
    // 2. Open Participant Registration & Honeypot forts2: Address Validation
    // =========================================================================

    /// @notice Open registration for anyone holding a Honeypot wallet. Validates canonical
    ///         KoalaBear `spendPk` (32B) + `ML-KEM-768` `viewingEk` (1184B) + 4-byte `forts2` checksum
    ///         and indexes `fortDisplayAddr` (optional connected `fort1...` 32B digest) for instant UI lookup.
    function registerParticipant(
        string memory handle,
        string memory profileUri,
        bytes32 fortDisplayAddr,
        bytes32 spendPk,
        bytes memory viewingEk,
        bytes4 forts2Checksum
    ) external {
        tag32 caller = msg.sender;
        require(caller != bytes32(0), "GrantsDAO: zero caller");
        require(bytes(handle).length > 0 && bytes(handle).length <= 64, "GrantsDAO: bad handle");
        _validateForts2(spendPk, viewingEk, forts2Checksum);

        if (fortDisplayAddr != bytes32(0)) {
            tag32 prevOwner = tagByDisplayAddr[fortDisplayAddr];
            require(prevOwner == bytes32(0) || prevOwner == caller, "GrantsDAO: display addr already linked");
            bytes32 oldDisplay = _partDisplayAddr[caller];
            if (oldDisplay != bytes32(0) && oldDisplay != fortDisplayAddr) {
                tagByDisplayAddr[oldDisplay] = bytes32(0);
            }
            _partDisplayAddr[caller] = fortDisplayAddr;
            tagByDisplayAddr[fortDisplayAddr] = caller;
        }

        if (!isRegistered[caller]) {
            uint64 idx = participantCount;
            _participantAt[idx] = caller;
            participantCount = idx + 1;
            isRegistered[caller] = true;
            _partRegisteredAt[caller] = block.timestamp;
        }
        _partHandle[caller] = handle;
        _partProfileUri[caller] = profileUri;
        _partSpendPk[caller] = spendPk;
        _partViewingEk[caller] = viewingEk;
        _partChecksum[caller] = forts2Checksum;

        emit ParticipantRegistered(caller, handle, spendPk);
    }

    /// @notice Rotates the caller's Honeypot `forts2:` shielded receiving address for future grant claims.
    function updateReceivingAddress(
        bytes32 spendPk,
        bytes memory viewingEk,
        bytes4 forts2Checksum
    ) external {
        tag32 caller = msg.sender;
        require(isRegistered[caller], "GrantsDAO: not registered");
        _validateForts2(spendPk, viewingEk, forts2Checksum);
        _partSpendPk[caller] = spendPk;
        _partViewingEk[caller] = viewingEk;
        _partChecksum[caller] = forts2Checksum;
        emit ReceivingAddressUpdated(caller, spendPk);
    }

    // =========================================================================
    // 3. Sound Multi-Dimensional Reputation Model
    // =========================================================================

    /// @notice Sets objective validator standing (`<= 10000` bps attenuation), linear storage units,
    ///         and milestone reviewer standing. Callable by Initial Grant Authority (Grexie on
    ///         Maranaia bootstrap) or delegated storage-proof oracle.
    function setReputation(
        tag32 account,
        uint16 validatorBps,
        uint64 storageUnits,
        uint16 reviewerBps
    ) external onlyAuthority {
        require(account != bytes32(0), "GrantsDAO: zero account");
        require(validatorBps <= BPS_DENOM && reviewerBps <= BPS_DENOM, "GrantsDAO: bps > 10000");

        uint128 oldPower = _trackedPower[account];
        uint128 newPower = 0;
        if (!repFraudSlashed[account] && validatorBps > 0 && storageUnits > 0) {
            newPower = uint128(storageUnits) * uint128(validatorBps);
        }

        repValidatorBps[account] = validatorBps;
        repStorageUnits[account] = storageUnits;
        repReviewerBps[account] = reviewerBps;
        repUpdatedAt[account] = block.timestamp;
        _trackedPower[account] = newPower;
        totalActiveVotingPower = totalActiveVotingPower - oldPower + newPower;

        emit ReputationUpdated(account, validatorBps, storageUnits, reviewerBps, newPower);
    }

    /// @notice Immediately zeroes voting standing on proven equivocation / severe misconduct.
    function slashValidatorStanding(tag32 account) external onlyAuthority {
        uint128 oldPower = _trackedPower[account];
        repValidatorBps[account] = 0;
        repStorageUnits[account] = 0;
        repReviewerBps[account] = 0;
        _trackedPower[account] = 0;
        totalActiveVotingPower = totalActiveVotingPower - oldPower;
        emit ReputationUpdated(account, 0, 0, 0, 0);
    }

    /// @notice Grants or revokes delegated moderation privileges (Bootstrap Grant Authority only).
    function setModerator(tag32 account, bool enabled) external onlyAuthority {
        require(account != bytes32(0), "GrantsDAO: zero account");
        require(account != grantAuthority, "GrantsDAO: is authority");
        isModerator[account] = enabled;
        emit ModeratorUpdated(account, enabled);
    }

    /// @notice Blacklists or unblacklists a DAO participant tag from submitting new proposals.
    ///         Moderators cannot blacklist/unblacklist other moderators or Grant Authority;
    ///         Grant Authority can blacklist any moderator (auto-revoking their role) except themselves.
    function setProposalBlacklist(tag32 account, bool blacklisted) external {
        tag32 caller = msg.sender;
        require(caller == grantAuthority || isModerator[caller], "GrantsDAO: not moderator or authority");
        require(account != bytes32(0), "GrantsDAO: zero account");
        require(account != grantAuthority, "GrantsDAO: cannot blacklist authority");
        require(!isModerator[account] || caller == grantAuthority, "GrantsDAO: cannot moderate moderator");
        if (blacklisted && isModerator[account]) {
            isModerator[account] = false;
            emit ModeratorUpdated(account, false);
        }
        proposalBlacklisted[account] = blacklisted;
        bytes32 disp = _partDisplayAddr[account];
        if (disp != bytes32(0)) {
            displayAddrProposalBlacklisted[disp] = blacklisted;
        }
        emit ProposalBlacklistUpdated(account, disp, blacklisted);
    }

    /// @notice Blacklists or unblacklists a `fort1...` display address hash (`bytes32`) from
    ///         submitting new proposals — effective even before registration and across re-links.
    function setDisplayAddrProposalBlacklist(bytes32 displayAddr, bool blacklisted) external {
        tag32 caller = msg.sender;
        require(caller == grantAuthority || isModerator[caller], "GrantsDAO: not moderator or authority");
        require(displayAddr != bytes32(0), "GrantsDAO: zero display addr");
        require(displayAddr != _partDisplayAddr[grantAuthority], "GrantsDAO: cannot blacklist authority");
        tag32 linked = tagByDisplayAddr[displayAddr];
        if (linked != bytes32(0)) {
            require(linked != grantAuthority, "GrantsDAO: cannot blacklist authority");
            require(!isModerator[linked] || caller == grantAuthority, "GrantsDAO: cannot moderate moderator");
            if (blacklisted && isModerator[linked]) {
                isModerator[linked] = false;
                emit ModeratorUpdated(linked, false);
            }
        }
        displayAddrProposalBlacklisted[displayAddr] = blacklisted;
        if (linked != bytes32(0)) {
            proposalBlacklisted[linked] = blacklisted;
        }
        emit ProposalBlacklistUpdated(linked, displayAddr, blacklisted);
    }

    /// @notice Returns true if `account` (or its linked `fort1...` display address) is blacklisted
    ///         from issuing new grant proposals.
    function isProposalBlacklisted(tag32 account) public view returns (bool) {
        if (proposalBlacklisted[account]) return true;
        bytes32 disp = _partDisplayAddr[account];
        return disp != bytes32(0) && displayAddrProposalBlacklisted[disp];
    }

    /// @notice Computes effective non-transferable, time-decaying voting power in exact integers.
    ///         `validatorBps <= 10000` guarantees Sybil non-amplification across split keys.
    function effectiveVotingPower(tag32 account) public view returns (uint128) {
        if (repFraudSlashed[account]) return 0;
        uint16 vBps = repValidatorBps[account];
        uint64 units = repStorageUnits[account];
        if (vBps == 0 || units == 0) return 0;

        uint128 basePower = uint128(units) * uint128(vBps);
        uint64 updated = repUpdatedAt[account];
        uint64 nowTs = block.timestamp;
        if (nowTs <= updated) return basePower;
        uint64 elapsed = nowTs - updated;
        if (elapsed <= REP_FRESH_MS) return basePower;
        if (elapsed >= REP_FRESH_MS * 2) return 0;

        uint64 remaining = (REP_FRESH_MS * 2) - elapsed;
        return (basePower * uint128(remaining)) / uint128(REP_FRESH_MS);
    }

    // =========================================================================
    // 4. Open Grant Applications (With Explicit Per-Grant Vesting Terms)
    // =========================================================================

    /// @notice Anyone registered may propose a grant application with explicit vesting terms
    ///         (upfront unlock bps, cliff duration, linear vesting duration, milestone count)
    ///         and optional Pool 4 Smart Contract Sponsorship Registry parameters.
    function submitProposal(
        uint8 poolId,
        string memory title,
        string memory specUri,
        bytes32 specHash,
        uint128 requestedAmount,
        uint16 upfrontBps,
        uint64 cliffDurationMs,
        uint64 vestingDurationMs,
        uint8 milestoneCount,
        bytes32 sponsoredContract,
        uint128 maxFeePerTx,
        uint128 maxSpendPerEpoch
    ) external returns (uint64) {
        tag32 applicant = msg.sender;
        require(isRegistered[applicant], "GrantsDAO: register first");
        require(!repFraudSlashed[applicant], "GrantsDAO: fraud slashed");
        require(!isProposalBlacklisted(applicant), "GrantsDAO: proposal blacklisted");
        require(poolId >= POOL_ECOSYSTEM && poolId <= POOL_SPONSORED, "GrantsDAO: bad poolId");
        require(bytes(title).length > 0 && bytes(title).length <= 160, "GrantsDAO: bad title");
        require(requestedAmount > 0, "GrantsDAO: zero amount");
        require(upfrontBps <= MAX_UPFRONT_BPS, "GrantsDAO: upfront > 40%");
        require(milestoneCount >= 1 && milestoneCount <= MAX_MILESTONES, "GrantsDAO: milestones 1..12");
        if (poolId == POOL_SPONSORED) {
            require(sponsoredContract != bytes32(0), "GrantsDAO: missing sponsored contract");
            require(upfrontBps == 0, "GrantsDAO: sponsored pool has 0 upfront payout");
        }

        uint64 pid = proposalCount + 1;
        proposalCount = pid;

        _propPool[pid] = poolId;
        _propStatus[pid] = STATUS_VOTING;
        _propApplicant[pid] = applicant;
        _propRecipient[pid] = applicant;
        _propTitle[pid] = title;
        _propSpecUri[pid] = specUri;
        _propSpecHash[pid] = specHash;
        _propRequested[pid] = requestedAmount;
        _propUpfrontBps[pid] = upfrontBps;
        _propCliffMs[pid] = cliffDurationMs;
        _propVestingMs[pid] = vestingDurationMs;
        _propMilestones[pid] = milestoneCount;
        _propCreatedAt[pid] = block.timestamp;
        _propVotingEndsAt[pid] = block.timestamp + votingPeriodMs;

        if (poolId == POOL_SPONSORED) {
            _propSponsoredContract[pid] = sponsoredContract;
            _propMaxFeePerTx[pid] = maxFeePerTx;
            _propMaxSpendPerEpoch[pid] = maxSpendPerEpoch;
        }

        emit ProposalSubmitted(
            pid,
            poolId,
            applicant,
            requestedAmount,
            upfrontBps,
            cliffDurationMs,
            vestingDurationMs,
            milestoneCount
        );
        return pid;
    }

    // =========================================================================
    // 5. Reputation-Based Voting, Timelock, >1/3 Veto & Award Execution
    // =========================================================================

    /// @notice Anyone with positive reputation (`effectiveVotingPower > 0`) may vote once per proposal.
    ///         Dissenting votes (`NO` / `ABSTAIN`) never reduce voter reputation.
    function castVote(uint64 proposalId, uint8 choice) external {
        require(_propStatus[proposalId] == STATUS_VOTING, "GrantsDAO: not voting");
        require(block.timestamp < _propVotingEndsAt[proposalId], "GrantsDAO: voting ended");
        require(choice >= VOTE_YES && choice <= VOTE_ABSTAIN, "GrantsDAO: bad choice");

        tag32 voter = msg.sender;
        require(voteOf[proposalId][voter] == 0, "GrantsDAO: already voted");
        uint128 power = effectiveVotingPower(voter);
        require(power > 0, "GrantsDAO: no voting reputation");

        voteOf[proposalId][voter] = choice;
        _propVoterCount[proposalId] = _propVoterCount[proposalId] + 1;
        if (choice == VOTE_YES) {
            _propYes[proposalId] = _propYes[proposalId] + power;
        } else if (choice == VOTE_NO) {
            _propNo[proposalId] = _propNo[proposalId] + power;
        } else {
            _propAbstain[proposalId] = _propAbstain[proposalId] + power;
        }
        emit VoteCast(proposalId, voter, choice, power);
    }

    /// @notice Closes voting and queues passing proposals into the mandatory execution timelock.
    function queueProposal(uint64 proposalId) external {
        require(_propStatus[proposalId] == STATUS_VOTING, "GrantsDAO: not voting");
        require(block.timestamp >= _propVotingEndsAt[proposalId], "GrantsDAO: voting still open");

        uint128 yesW = _propYes[proposalId];
        uint128 noW = _propNo[proposalId];
        uint128 partW = yesW + noW + _propAbstain[proposalId];
        uint128 denom = totalActiveVotingPower;

        bool quorumOk = denom > 0 && (partW * uint128(BPS_DENOM) >= denom * uint128(quorumBps));
        bool approvedOk = (yesW + noW > 0) && (yesW * uint128(BPS_DENOM) > (yesW + noW) * uint128(approvalBps));

        if (quorumOk && approvedOk) {
            uint64 eta = block.timestamp + timelockMs;
            _propStatus[proposalId] = STATUS_QUEUED;
            _propTimelockEta[proposalId] = eta;
            emit ProposalQueued(proposalId, eta);
        } else {
            _propStatus[proposalId] = STATUS_REJECTED;
        }
    }

    /// @notice `> 1/3` reputation-weighted emergency veto brake during execution timelock.
    function vetoProposal(uint64 proposalId) external {
        require(_propStatus[proposalId] == STATUS_QUEUED, "GrantsDAO: not queued");
        require(block.timestamp < _propTimelockEta[proposalId], "GrantsDAO: timelock passed");

        tag32 voter = msg.sender;
        require(!vetoedBy[proposalId][voter], "GrantsDAO: already vetoed");
        uint128 power = effectiveVotingPower(voter);
        require(power > 0, "GrantsDAO: no voting reputation");

        vetoedBy[proposalId][voter] = true;
        uint128 newVeto = _propVeto[proposalId] + power;
        _propVeto[proposalId] = newVeto;

        if (newVeto * 3 > totalActiveVotingPower) {
            _propStatus[proposalId] = STATUS_VETOED;
            emit ProposalVetoed(proposalId, newVeto);
        }
    }

    /// @notice Permissionless award finalization after timelock expiry without veto.
    function finalizeAndAward(uint64 proposalId) external {
        require(_propStatus[proposalId] == STATUS_QUEUED, "GrantsDAO: not queued");
        require(block.timestamp >= _propTimelockEta[proposalId], "GrantsDAO: timelock active");
        _executeAward(proposalId);
    }

    /// @notice Initial Grant Authority (Grexie on Maranaia bootstrap) ratification for active or
    ///         queued proposals. Disabled permanently once `enablePermissionlessDaoMode()` runs.
    function authorityAwardGrant(uint64 proposalId) external onlyAuthority {
        require(bootstrapMode, "GrantsDAO: bootstrap mode disabled");
        uint8 st = _propStatus[proposalId];
        require(st == STATUS_VOTING || st == STATUS_QUEUED, "GrantsDAO: invalid status");
        _executeAward(proposalId);
    }

    function _executeAward(uint64 proposalId) internal {
        uint8 poolId = _propPool[proposalId];
        uint128 amt = _propRequested[proposalId];

        // Strictly allocate ONLY from already-vested pool balance!
        require(poolAvailable[poolId] >= amt, "GrantsDAO: insufficient vested pool funds");

        // Enforce rolling 90-day quarterly expenditure limit when configured
        uint128 qCap = poolQuarterlyCap[poolId];
        if (qCap > 0) {
            uint64 curQ = block.timestamp / QUARTER_MS;
            if (curQ > poolQuarterIndex[poolId]) {
                poolQuarterIndex[poolId] = curQ;
                poolQuarterSpent[poolId] = 0;
            }
            uint128 nextSpent = poolQuarterSpent[poolId] + amt;
            require(nextSpent <= qCap, "GrantsDAO: quarterly cap exceeded");
            poolQuarterSpent[poolId] = nextSpent;
        }

        poolAvailable[poolId] = poolAvailable[poolId] - amt;
        poolAllocated[poolId] = poolAllocated[poolId] + amt;
        _propStatus[proposalId] = STATUS_AWARDED;
        _propVestingStartAt[proposalId] = block.timestamp;

        if (poolId == POOL_SPONSORED) {
            bytes32 target = _propSponsoredContract[proposalId];
            require(!_scActive[target], "GrantsDAO: contract already sponsored");
            uint64 dur = _propVestingMs[proposalId];
            uint64 exp = dur > 0 ? (block.timestamp + dur) : (block.timestamp + QUARTER_MS);
            _scActive[target] = true;
            _scProposalId[target] = proposalId;
            _scApproved[target] = amt;
            _scSpent[target] = 0;
            _scMaxFeePerTx[target] = _propMaxFeePerTx[proposalId];
            _scMaxSpendPerEpoch[target] = _propMaxSpendPerEpoch[proposalId];
            _scExpiresAt[target] = exp;
            emit SponsoredContractRegistered(target, proposalId, amt, exp);
        }

        emit GrantAwarded(proposalId, poolId, _propRecipient[proposalId], amt);
    }

    // =========================================================================
    // 6. Milestones, Per-Grant Vesting & Shielded Honeypot Payouts
    // =========================================================================

    /// @notice Approves the next deliverable milestone on an awarded grant.
    ///         Enforces conflict-of-interest recusal (recipient cannot self-approve).
    function approveMilestone(uint64 proposalId) external {
        require(_propStatus[proposalId] == STATUS_AWARDED, "GrantsDAO: not awarded");
        tag32 caller = msg.sender;
        require(
            caller == grantAuthority || repReviewerBps[caller] >= 5000,
            "GrantsDAO: not reviewer or authority"
        );
        require(caller != _propRecipient[proposalId], "GrantsDAO: self-approval forbidden");

        uint8 cur = _propApprovedMilestones[proposalId];
        uint8 total = _propMilestones[proposalId];
        require(cur < total, "GrantsDAO: all milestones approved");
        cur = cur + 1;
        _propApprovedMilestones[proposalId] = cur;

        // Accrue progressive Grantee Delivery Reputation (R_grant <= 10000, zero voting power)
        tag32 rec = _propRecipient[proposalId];
        uint16 curRep = repGranteeBps[rec];
        uint16 nextRep = curRep + 1500;
        if (nextRep > BPS_DENOM) nextRep = BPS_DENOM;
        repGranteeBps[rec] = nextRep;

        emit MilestoneApproved(proposalId, cur, caller);
    }

    /// @notice Computes the exact claimable vested native FORT base units for an awarded grant
    ///         honoring upfront %, cliff duration, linear vesting duration, and milestone gate.
    function claimableGrant(uint64 proposalId) public view returns (uint128) {
        if (_propStatus[proposalId] != STATUS_AWARDED) return 0;
        if (_propPool[proposalId] == POOL_SPONSORED) return 0;

        uint128 total = _propRequested[proposalId];
        uint128 claimed = _propClaimed[proposalId];
        if (claimed >= total) return 0;

        uint64 start = _propVestingStartAt[proposalId];
        uint64 nowTs = block.timestamp;
        if (nowTs < start) return 0;

        uint128 upfront = (total * uint128(_propUpfrontBps[proposalId])) / uint128(BPS_DENOM);
        uint64 cliffEnd = start + _propCliffMs[proposalId];
        uint64 vestDur = _propVestingMs[proposalId];

        uint128 timeVested = upfront;
        if (nowTs >= cliffEnd) {
            if (vestDur == 0) {
                timeVested = total;
            } else {
                uint64 elapsed = nowTs - cliffEnd;
                if (elapsed >= vestDur) {
                    timeVested = total;
                } else {
                    uint128 rem = total - upfront;
                    timeVested = upfront + (rem * uint128(elapsed)) / uint128(vestDur);
                }
            }
        }

        // Apply milestone gating when milestoneCount > 1
        uint8 msTotal = _propMilestones[proposalId];
        uint128 msCap = total;
        if (msTotal > 1) {
            uint8 msDone = _propApprovedMilestones[proposalId];
            uint128 msUnlocked = (total * uint128(msDone)) / uint128(msTotal);
            msCap = msUnlocked > upfront ? msUnlocked : upfront;
        }

        uint128 vested = timeVested < msCap ? timeVested : msCap;
        if (vested <= claimed) return 0;
        return vested - claimed;
    }

    /// @notice Claims all currently vested FORT for an awarded grant directly into the recipient's
    ///         registered Honeypot `forts2:` shielded wallet via `shielded.emitNote`.
    function claimGrantVested(uint64 proposalId) external returns (uint128) {
        require(_propStatus[proposalId] == STATUS_AWARDED, "GrantsDAO: not awarded");
        uint8 poolId = _propPool[proposalId];
        require(poolId != POOL_SPONSORED, "GrantsDAO: sponsored pool is non-extractable");

        tag32 rec = _propRecipient[proposalId];
        require(msg.sender == rec, "GrantsDAO: not grant recipient");

        uint128 due = claimableGrant(proposalId);
        require(due > 0, "GrantsDAO: nothing claimable yet");

        bytes32 spendPk = _partSpendPk[rec];
        bytes memory viewingEk = _partViewingEk[rec];
        require(viewingEk.length == VIEWING_EK_LEN, "GrantsDAO: missing forts2 address");

        // Checks-effects-interactions
        uint128 newClaimed = _propClaimed[proposalId] + due;
        _propClaimed[proposalId] = newClaimed;
        poolAllocated[poolId] = poolAllocated[poolId] - due;
        poolClaimed[poolId] = poolClaimed[poolId] + due;
        if (newClaimed == _propRequested[proposalId]) {
            _propStatus[proposalId] = STATUS_COMPLETED;
        }

        bytes32 noteCm = shielded.emitNote(viewingEk, spendPk, due, "FIP-116 Grant");
        emit GrantVestedClaimed(proposalId, rec, due, noteCm);
        return due;
    }

    /// @notice Revokes an abandoned or fraudulent grant, reclaiming 100% of unvested/unclaimed
    ///         funds back into the originating ring-fenced pool and slashing grantee reputation.
    function revokeGrant(uint64 proposalId, bool fraudSlash) external onlyAuthority {
        require(_propStatus[proposalId] == STATUS_AWARDED, "GrantsDAO: not awarded");
        uint8 poolId = _propPool[proposalId];
        uint128 unclaimed = _propRequested[proposalId] - _propClaimed[proposalId];

        if (poolId == POOL_SPONSORED) {
            bytes32 target = _propSponsoredContract[proposalId];
            if (_scActive[target]) {
                unclaimed = _scApproved[target] - _scSpent[target];
                _scActive[target] = false;
            }
        }

        _propStatus[proposalId] = STATUS_REVOKED;
        if (unclaimed > 0) {
            poolAllocated[poolId] = poolAllocated[poolId] - unclaimed;
            poolAvailable[poolId] = poolAvailable[poolId] + unclaimed;
        }

        tag32 rec = _propRecipient[proposalId];
        if (fraudSlash) {
            repGranteeBps[rec] = 0;
            repFraudSlashed[rec] = true;
            uint128 oldPower = _trackedPower[rec];
            if (oldPower > 0) {
                _trackedPower[rec] = 0;
                totalActiveVotingPower = totalActiveVotingPower - oldPower;
            }
        } else {
            uint16 cur = repGranteeBps[rec];
            repGranteeBps[rec] = cur > 2500 ? (cur - 2500) : 0;
        }

        emit GrantRevoked(proposalId, unclaimed, fraudSlash);
    }

    // =========================================================================
    // 7. Pool 4: DAO-Approved Smart Contract Sponsorship Registry Operations
    // =========================================================================

    /// @notice Records verified sponsored fee usage against a DAO-registered smart contract.
    function recordSponsoredUsage(bytes32 targetContract, uint128 spentDelta) external onlyAuthority {
        require(_scActive[targetContract], "GrantsDAO: contract not active");
        require(block.timestamp < _scExpiresAt[targetContract], "GrantsDAO: sponsorship expired");
        uint128 nextSpent = _scSpent[targetContract] + spentDelta;
        require(nextSpent <= _scApproved[targetContract], "GrantsDAO: exceeds grant allocation");

        _scSpent[targetContract] = nextSpent;
        uint64 pid = _scProposalId[targetContract];
        _propClaimed[pid] = nextSpent;
        poolAllocated[POOL_SPONSORED] = poolAllocated[POOL_SPONSORED] - spentDelta;
        poolClaimed[POOL_SPONSORED] = poolClaimed[POOL_SPONSORED] + spentDelta;

        emit SponsoredUsageRecorded(targetContract, spentDelta, nextSpent);
    }

    /// @notice Permissionlessly reclaims unused sponsorship allocation back to Pool 4 after expiry.
    function reclaimExpiredSponsorship(bytes32 targetContract) external returns (uint128) {
        require(_scActive[targetContract], "GrantsDAO: not active");
        require(block.timestamp >= _scExpiresAt[targetContract], "GrantsDAO: not expired");

        uint128 rem = _scApproved[targetContract] - _scSpent[targetContract];
        uint64 pid = _scProposalId[targetContract];
        _scActive[targetContract] = false;
        _propStatus[pid] = STATUS_COMPLETED;

        if (rem > 0) {
            poolAllocated[POOL_SPONSORED] = poolAllocated[POOL_SPONSORED] - rem;
            poolAvailable[POOL_SPONSORED] = poolAvailable[POOL_SPONSORED] + rem;
        }
        emit SponsoredAllowanceReclaimed(targetContract, rem);
        return rem;
    }

    // =========================================================================
    // 8. Public Read Views (For grants.fortitude.grexie.com & Honeypot)
    // =========================================================================

    function participantAt(uint64 index) external view returns (tag32) {
        require(index < participantCount, "GrantsDAO: index out of bounds");
        return _participantAt[index];
    }

    function getParticipant(tag32 account)
        external
        view
        returns (
            bool registered,
            string memory handle,
            string memory profileUri,
            bytes32 spendPk,
            uint64 registeredAt,
            uint16 validatorBps,
            uint64 storageUnits,
            uint16 granteeBps,
            uint16 reviewerBps,
            uint128 votingPower,
            bool fraudSlashed
        )
    {
        return (
            isRegistered[account],
            _partHandle[account],
            _partProfileUri[account],
            _partSpendPk[account],
            _partRegisteredAt[account],
            repValidatorBps[account],
            repStorageUnits[account],
            repGranteeBps[account],
            repReviewerBps[account],
            effectiveVotingPower(account),
            repFraudSlashed[account]
        );
    }

    function getProposal(uint64 proposalId)
        external
        view
        returns (
            uint8 poolId,
            uint8 status,
            tag32 applicant,
            tag32 recipient,
            string memory title,
            string memory specUri,
            bytes32 specHash,
            uint128 requestedAmount,
            uint128 claimedAmount
        )
    {
        return (
            _propPool[proposalId],
            _propStatus[proposalId],
            _propApplicant[proposalId],
            _propRecipient[proposalId],
            _propTitle[proposalId],
            _propSpecUri[proposalId],
            _propSpecHash[proposalId],
            _propRequested[proposalId],
            _propClaimed[proposalId]
        );
    }

    function getProposalVesting(uint64 proposalId)
        external
        view
        returns (
            uint16 upfrontBps,
            uint64 cliffDurationMs,
            uint64 vestingDurationMs,
            uint8 milestoneCount,
            uint8 approvedMilestones,
            uint64 createdAt,
            uint64 votingEndsAt,
            uint64 timelockEta,
            uint64 vestingStartAt,
            uint128 claimableNow
        )
    {
        return (
            _propUpfrontBps[proposalId],
            _propCliffMs[proposalId],
            _propVestingMs[proposalId],
            _propMilestones[proposalId],
            _propApprovedMilestones[proposalId],
            _propCreatedAt[proposalId],
            _propVotingEndsAt[proposalId],
            _propTimelockEta[proposalId],
            _propVestingStartAt[proposalId],
            claimableGrant(proposalId)
        );
    }

    function getProposalVotes(uint64 proposalId)
        external
        view
        returns (
            uint128 yesWeight,
            uint128 noWeight,
            uint128 abstainWeight,
            uint128 vetoWeight,
            uint32 voterCount
        )
    {
        return (
            _propYes[proposalId],
            _propNo[proposalId],
            _propAbstain[proposalId],
            _propVeto[proposalId],
            _propVoterCount[proposalId]
        );
    }

    function getPoolAccounting(uint8 poolId)
        external
        view
        returns (
            uint128 available,
            uint128 allocated,
            uint128 claimed,
            uint128 quarterlyCap,
            uint128 quarterSpent
        )
    {
        return (
            poolAvailable[poolId],
            poolAllocated[poolId],
            poolClaimed[poolId],
            poolQuarterlyCap[poolId],
            poolQuarterSpent[poolId]
        );
    }

    function getSponsoredContract(bytes32 targetContract)
        external
        view
        returns (
            bool active,
            uint64 proposalId,
            uint128 approvedAllocation,
            uint128 spentAmount,
            uint128 maxFeePerTx,
            uint128 maxSpendPerEpoch,
            uint64 expiresAt
        )
    {
        return (
            _scActive[targetContract],
            _scProposalId[targetContract],
            _scApproved[targetContract],
            _scSpent[targetContract],
            _scMaxFeePerTx[targetContract],
            _scMaxSpendPerEpoch[targetContract],
            _scExpiresAt[targetContract]
        );
    }

    function getProposalSponsorship(uint64 proposalId)
        external
        view
        returns (bytes32 sponsoredContract, uint128 maxFeePerTx, uint128 maxSpendPerEpoch)
    {
        return (
            _propSponsoredContract[proposalId],
            _propMaxFeePerTx[proposalId],
            _propMaxSpendPerEpoch[proposalId]
        );
    }

    function supportsInterface(bytes4 interfaceId) external pure returns (bool) {
        return interfaceId == 0x80ada41b || interfaceId == 0x46495074;
    }

    // =========================================================================
    // Internal KoalaBear forts2: validation (matching FIP-101 / FRC-135)
    // =========================================================================

    function _validateForts2(
        bytes32 spendPk,
        bytes memory viewingEk,
        bytes4 forts2Checksum
    ) internal pure {
        require(viewingEk.length == VIEWING_EK_LEN, "GrantsDAO: viewingEk must be 1184 bytes");
        uint256 spkVal = uint256(spendPk);
        require(spkVal != 0, "GrantsDAO: zero spendPk");

        // Verify all 8 little-endian u32 limbs of spendPk are strictly < KoalaBear prime
        for (uint256 limb = 0; limb < 8; limb = limb + 1) {
            uint64 v = uint64((spkVal >> (limb * 32)) & 0xFFFFFFFF);
            require(v < KOALABEAR_PRIME, "GrantsDAO: non-canonical KoalaBear spendPk");
        }

        bytes32 h = sha3(abi.encodePacked("fort:forts2:v1:", spendPk, viewingEk));
        uint256 hv = uint256(h);
        uint32 expectedBe = (uint32(hv & 0xFF) << 24)
            | (uint32((hv >> 8) & 0xFF) << 16)
            | (uint32((hv >> 16) & 0xFF) << 8)
            | uint32((hv >> 24) & 0xFF);
        require(bytes4(expectedBe) == forts2Checksum, "GrantsDAO: invalid forts2 checksum");
    }
}
