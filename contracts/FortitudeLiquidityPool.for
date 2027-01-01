// SPDX-License-Identifier: Apache-2.0
pragma forlica ^0.9.0;

/// @title FRC-165 Standard Interface Detection
interface IFRC165 {
    function supportsInterface(bytes4 interfaceId) external view returns (bool);
}

/// @title Minimal FRC-20 Interface for Restricted On-Chain LP Token Custody
interface IFRC20 {
    function balanceOf(tag40 owner) external view returns (uint256);
    function approve(tag40 spender, uint256 amount) external returns (bool);
}

/// @title Canonical GrexieAuthorityRegistry Read Interface
interface IGrexieAuthorityRegistry {
    function authorityOf(bytes40 contractTag) external view returns (bytes40);
    function isOperational(bytes40 contractTag, bytes40 caller) external view returns (bool);
}

/// @title IFortitudeLiquidityPool — FIP-119 Immutable Genesis Liquidity Pool Interface
interface IFortitudeLiquidityPool {
    function initWithGenesis(bytes32 _genesisHash) external;
    function issueAndWithdraw(
        uint8 kind,
        string memory venue,
        string memory recipientName,
        string memory reason,
        string memory rationaleUrl,
        bytes32 rationaleHash,
        uint128 amount,
        bytes memory sealedEnvelope
    ) external returns (uint64);
    function issueToRecipient(
        uint8 kind,
        string memory venue,
        uint8 destKind,
        bytes32 destId,
        string memory recipientName,
        string memory reason,
        string memory rationaleUrl,
        bytes32 rationaleHash,
        uint128 amount
    ) external returns (uint64);
    function bindRecipientWallet(address recipientAddr, bytes memory pk, bytes memory sig) external;
    function claimIssuance(uint64 id, uint128 amount, bytes memory sealedEnvelope) external returns (uint128);
    function bindAndClaimIssuance(
        uint64 id,
        bytes memory pk,
        bytes memory sig,
        uint128 amount,
        bytes memory sealedEnvelope
    ) external returns (uint128);
    function cancelUnclaimedIssuance(uint64 id) external returns (uint128);
    function returnFort(uint64 issuanceId) external returns (uint128);
    function registerIssuanceLpToken(uint64 issuanceId, address lpToken) external;
    function returnLpTokens(uint64 issuanceId, address lpToken) external returns (uint256);
    function redeemLpPosition(
        uint64 issuanceId,
        address lpToken,
        address router,
        bytes memory redeemCalldata
    ) external returns (uint128);
    function availableFort() external view returns (uint128);
    function poolInfo()
        external
        view
        returns (uint64, bytes32, tag40, uint128, uint128, uint128, uint128, uint128, uint128, uint64);
    function getIssuance(uint64 id)
        external
        view
        returns (uint8, uint8, bytes32, uint128, uint128, uint128, uint128, uint64, bool);
    function getIssuanceDisclosure(uint64 id)
        external
        view
        returns (string memory, string memory, string memory, string memory, bytes32);
    function getIssuanceLpHolding(uint64 id, address lpToken) external view returns (bool, uint256);
    function boundTagOf(address recipientAddr) external view returns (tag40);
    function listIssuances(uint64 offset, uint64 limit) external view returns (bytes memory);
}

/// @title FortitudeLiquidityPool (FIP-119)
/// @notice Permanently immutable, non-upgradable Block-0 FIP-119 / FIP-115 Genesis Liquidity Pool
///         (500,000 FORT carved out of Grexie Development Treasury's 10M share, immediate at genesis).
///         - Pinned `issuer` (`tag40`) bound at Block 0; zero admin transfer, upgrade, mint, sweep,
///           or undisclosed withdrawal paths.
///         - Every single outflow MUST pass full 4-field public disclosure validation on-chain:
///           (1) `recipientName` (1..=128 bytes, non-empty, non-whitespace-only, no control chars),
///           (2) `reason` (1..=512 bytes, non-empty, non-whitespace-only, no control chars),
///           (3) `rationaleUrl` (<= 512 bytes, strictly `https://github.com/<owner>/<repo>/blob/<40-lower-hex>/<path>`),
///           (4) `rationaleHash` (non-zero SHA3-256 `bytes32` of the rationale document).
///         - Supports both direct issuer withdrawal (`issueAndWithdraw`, `destKind = 2`) and
///           recipient-bound claims (`issueToRecipient`, `destKind = 0` `fort1...` ML-DSA-65 bound
///           or `destKind = 1` direct `tag40` scoped to this pool) plus cancellation of strictly
///           unclaimed allocations (`cancelUnclaimedIssuance`).
///         - Supports permissionless FORT returns (`returnFort`) and restricted on-chain FRC-20 LP
///           custody (`registerIssuanceLpToken`, `returnLpTokens`, `redeemLpPosition`) where returned
///           FORT can ONLY leave the pool via a new fully disclosed issuance and LP tokens can NEVER
///           be transferred out to the issuer.
contract FortitudeLiquidityPool is IFortitudeLiquidityPool, IFRC165 {
    // General issuance kinds (no venue-specific identifiers hardcoded).
    uint8 private constant KIND_MM_LOAN = 1;
    uint8 private constant KIND_CEX_LIQUIDITY = 2;
    uint8 private constant KIND_DEX_LIQUIDITY = 3;
    uint8 private constant KIND_OTHER_BRIDGE = 4;

    uint8 private constant DEST_ADDRESS = 0;
    uint8 private constant DEST_TAG = 1;
    uint8 private constant DEST_DIRECT_ISSUER = 2;

    uint64 public chainId;
    bytes32 public genesisHash;
    address public authorityRegistry;
    uint128 public poolCap;
    uint128 public totalDisbursed;
    uint128 public totalReserved;
    uint128 public totalReturnedFort;
    uint128 public totalCancelled;
    uint64 public issuanceCount;

    bool private _entered;
    bool private _redeeming;

    mapping(uint64 => uint8) private _iKind;
    mapping(uint64 => uint8) private _iDestKind;
    mapping(uint64 => bytes32) private _iDestId;
    mapping(uint64 => uint128) private _iAmount;
    mapping(uint64 => uint128) private _iClaimed;
    mapping(uint64 => uint128) private _iReturnedFort;
    mapping(uint64 => uint128) private _iCancelledAmt;
    mapping(uint64 => uint64) private _iIssuedAtMs;
    mapping(uint64 => bool) private _iCancelled;

    mapping(uint64 => string) private _iVenue;
    mapping(uint64 => string) private _iRecipientName;
    mapping(uint64 => string) private _iReason;
    mapping(uint64 => string) private _iRationaleUrl;
    mapping(uint64 => bytes32) private _iRationaleHash;

    mapping(address => tag40) private _boundTag;
    mapping(tag40 => address) private _boundAddr;

    mapping(bytes32 => bool) private _iLpReg;
    mapping(bytes32 => uint256) private _iLpBal;
    mapping(address => uint256) private _lpTotalTracked;

    event LiquidityIssued(
        uint64 indexed issuanceId,
        uint8 kind,
        uint8 destKind,
        bytes32 indexed destId,
        uint128 amount,
        bytes32 rationaleHash,
        string venue,
        string recipientName,
        string reason,
        string rationaleUrl
    );
    event IssuanceClaimed(
        uint64 indexed issuanceId,
        tag40 indexed callerTag,
        uint128 amount,
        uint128 totalClaimed
    );
    event IssuanceCancelled(uint64 indexed issuanceId, uint128 returnedToAvailable);
    event RecipientBound(address indexed recipientAddr, tag40 indexed callerTag);
    event LiquidityReturned(uint64 indexed issuanceId, address indexed asset, uint256 amount);
    event IssuanceLpTokenRegistered(uint64 indexed issuanceId, address indexed lpToken);
    event LpPositionRedeemed(
        uint64 indexed issuanceId,
        address indexed lpToken,
        address indexed router,
        uint256 lpSpent,
        uint128 fortReturned
    );

    modifier nonReentrant() {
        _r(!_entered);
        _entered = true;
        _;
        _entered = false;
    }

    function _r(bool ok) internal pure {
        require(ok, "FLP");
    }

    constructor(uint64 _chainId, address _authorityRegistry, uint128 _poolCap) {
        _r(_chainId != 0 && _authorityRegistry != address(0) && _poolCap > 0);
        chainId = _chainId;
        authorityRegistry = _authorityRegistry;
        poolCap = _poolCap;
    }

    function _requireIssuer() internal view {
        address reg = authorityRegistry;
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

    function issuer() public view returns (tag40) {
        address reg = authorityRegistry;
        if (reg == address(0)) return tag40(0);
        bytes memory rt = staticCall(
            reg,
            abi.encodeWithSelector(
                IGrexieAuthorityRegistry.authorityOf.selector,
                bytes40(tag40.forSelf(this.address))
            )
        );
        if (rt.length != 40) return tag40(0);
        bytes40 raw = bytes40(rt);
        if (bytes32(raw) == bytes32(0)) return tag40(0);
        return tag40(raw);
    }

    /// @notice Stage 3 Block-0 binding of canonical `GenesisDocument::canonical_hash()` so
    ///         ML-DSA-65 wallet-binding PoP signatures cannot replay across chains or resets.
    function initWithGenesis(bytes32 _genesisHash) external {
        _requireIssuer();
        _r(_genesisHash != bytes32(0) && genesisHash == bytes32(0));
        genesisHash = _genesisHash;
    }

    /// @notice Accepts native FORT returned by a DEX router strictly inside `redeemLpPosition`.
    ///         Direct FORT repayments MUST call `returnFort(issuanceId)` so every return is
    ///         attributed to an on-chain issuance record.
    receive() external payable {
        _r(_redeeming);
        uint128 v = custody.accept();
        _r(v > 0);
    }

    // =========================================================================
    // 1. Disclosed Outflows (Issuer Only — Zero Undisclosed Withdrawal Paths)
    // =========================================================================

    /// @notice Direct sealed withdrawal by the pinned issuer with mandatory 4-field public disclosure.
    ///         Records the issuance as immediately claimed (`destKind = 2`) and emits `LiquidityIssued`.
    function issueAndWithdraw(
        uint8 kind,
        string memory venue,
        string memory recipientName,
        string memory reason,
        string memory rationaleUrl,
        bytes32 rationaleHash,
        uint128 amount,
        bytes memory sealedEnvelope
    ) external nonReentrant returns (uint64) {
        _requireIssuer();
        tag40 caller = msg.sender;
        _r(genesisHash != bytes32(0) && sealedEnvelope.length == 1813);
        _validateDisclosure(kind, venue, recipientName, reason, rationaleUrl, rationaleHash);
        uint128 avail = availableFort();
        _r(amount > 0 && amount <= avail);

        uint64 id = _recordIssuance(
            kind,
            DEST_DIRECT_ISSUER,
            bytes32(caller),
            venue,
            recipientName,
            reason,
            rationaleUrl,
            rationaleHash,
            amount,
            amount
        );
        totalDisbursed = totalDisbursed + amount;

        custody.emitSealedOutput(amount, sealedEnvelope);
        emit LiquidityIssued(
            id,
            kind,
            DEST_DIRECT_ISSUER,
            bytes32(caller),
            amount,
            rationaleHash,
            venue,
            recipientName,
            reason,
            rationaleUrl
        );
        return id;
    }

    /// @notice Recipient-bound liquidity allocation with mandatory 4-field public disclosure.
    ///         `destKind == 0`: `destId` is a `fort1...` ML-DSA-65 address (recipient proves ownership).
    ///         `destKind == 1`: `destId` is a pool-scoped `bytes32(tag40)` caller tag (direct claim).
    function issueToRecipient(
        uint8 kind,
        string memory venue,
        uint8 destKind,
        bytes32 destId,
        string memory recipientName,
        string memory reason,
        string memory rationaleUrl,
        bytes32 rationaleHash,
        uint128 amount
    ) external nonReentrant returns (uint64) {
        _requireIssuer();
        _r(genesisHash != bytes32(0));
        _r((destKind == DEST_ADDRESS || destKind == DEST_TAG) && destId != bytes32(0));
        _validateDisclosure(kind, venue, recipientName, reason, rationaleUrl, rationaleHash);
        uint128 avail = availableFort();
        _r(amount > 0 && amount <= avail);

        uint64 id = _recordIssuance(
            kind,
            destKind,
            destId,
            venue,
            recipientName,
            reason,
            rationaleUrl,
            rationaleHash,
            amount,
            0
        );
        totalReserved = totalReserved + amount;

        emit LiquidityIssued(
            id,
            kind,
            destKind,
            destId,
            amount,
            rationaleHash,
            venue,
            recipientName,
            reason,
            rationaleUrl
        );
        return id;
    }

    /// @notice Cancels the strictly unclaimed portion of a recipient-bound issuance, returning
    ///         only unclaimed FORT back to `availableFort()`. Never claws back already-claimed FORT.
    function cancelUnclaimedIssuance(uint64 id) external nonReentrant returns (uint128) {
        _requireIssuer();
        _r(id >= 1 && id <= issuanceCount && !_iCancelled[id]);
        _r(_iDestKind[id] == DEST_ADDRESS || _iDestKind[id] == DEST_TAG);
        uint128 unclaimed = _iAmount[id] - _iClaimed[id];
        _r(unclaimed > 0);

        _iCancelled[id] = true;
        _iCancelledAmt[id] = unclaimed;
        totalReserved = totalReserved - unclaimed;
        totalCancelled = totalCancelled + unclaimed;

        emit IssuanceCancelled(id, unclaimed);
        return unclaimed;
    }

    // =========================================================================
    // 2. Recipient Wallet Binding & Confidential Claims
    // =========================================================================

    function bindRecipientWallet(
        address recipientAddr,
        bytes memory pk,
        bytes memory sig
    ) external {
        _verifyAndBind(recipientAddr, pk, sig);
    }

    function claimIssuance(
        uint64 id,
        uint128 amount,
        bytes memory sealedEnvelope
    ) external nonReentrant returns (uint128) {
        return _claim(id, amount, sealedEnvelope);
    }

    function bindAndClaimIssuance(
        uint64 id,
        bytes memory pk,
        bytes memory sig,
        uint128 amount,
        bytes memory sealedEnvelope
    ) external nonReentrant returns (uint128) {
        _r(id >= 1 && id <= issuanceCount && _iDestKind[id] == DEST_ADDRESS);
        _verifyAndBind(address(_iDestId[id]), pk, sig);
        return _claim(id, amount, sealedEnvelope);
    }

    function _verifyAndBind(
        address recipientAddr,
        bytes memory pk,
        bytes memory sig
    ) internal {
        tag40 caller = msg.sender;
        _r(genesisHash != bytes32(0) && recipientAddr != address(0) && caller != tag40(0));
        _r(pk.length == 1952 && sig.length == 3309);
        _r(sha3(abi.encodePacked("fort:addr:v1:", pk)) == bytes32(recipientAddr));

        bytes32 dg = sha3(
            abi.encodePacked(
                "fort:flp:bind:v1:",
                chainId,
                genesisHash,
                this.address,
                bytes32(caller),
                recipientAddr
            )
        );
        bytes memory hexDg = _hex32(dg);
        _r(crypto.verifyMlDsa65(pk, abi.encodePacked("fort:msg:v1:fort:flp:bind:v1:", hexDg), sig));

        tag40 prevTag = _boundTag[recipientAddr];
        _r(prevTag == tag40(0) || prevTag == caller);
        address prevAddr = _boundAddr[caller];
        _r(prevAddr == address(0) || prevAddr == recipientAddr);

        _boundTag[recipientAddr] = caller;
        _boundAddr[caller] = recipientAddr;
        emit RecipientBound(recipientAddr, caller);
    }

    function _claim(
        uint64 id,
        uint128 amount,
        bytes memory sealedEnvelope
    ) internal returns (uint128) {
        _r(id >= 1 && id <= issuanceCount && !_iCancelled[id] && sealedEnvelope.length == 1813);
        tag40 caller = msg.sender;
        _r(caller != tag40(0));
        uint8 dk = _iDestKind[id];
        bytes32 did = _iDestId[id];
        if (dk == DEST_TAG) {
            _r(bytes32(caller) == did);
        } else if (dk == DEST_ADDRESS) {
            _r(_boundTag[address(did)] == caller);
        } else {
            _r(false);
        }

        uint128 rem = _iAmount[id] - _iClaimed[id];
        _r(amount > 0 && amount <= rem);

        uint128 nextClaimed = _iClaimed[id] + amount;
        _iClaimed[id] = nextClaimed;
        totalDisbursed = totalDisbursed + amount;
        totalReserved = totalReserved - amount;

        custody.emitSealedOutput(amount, sealedEnvelope);
        emit IssuanceClaimed(id, caller, amount, nextClaimed);
        return amount;
    }

    // =========================================================================
    // 3. Permissionless FORT Returns & Restricted On-Chain FRC-20 LP Custody
    // =========================================================================

    /// @notice Permissionlessly returns native FORT to the pool against an active disbursed issuance.
    ///         Returned FORT enters host-enforced FIP-115 custody and can ONLY leave via a brand-new
    ///         fully disclosed issuance.
    function returnFort(uint64 issuanceId) external nonReentrant returns (uint128) {
        _r(genesisHash != bytes32(0) && issuanceId >= 1 && issuanceId <= issuanceCount);
        _r(_iClaimed[issuanceId] > 0);
        uint128 accepted = custody.accept();
        _r(accepted > 0);

        uint128 nextIssRet = _iReturnedFort[issuanceId] + accepted;
        _r(nextIssRet >= _iReturnedFort[issuanceId]);
        _iReturnedFort[issuanceId] = nextIssRet;

        uint128 nextTotRet = totalReturnedFort + accepted;
        _r(nextTotRet >= totalReturnedFort);
        totalReturnedFort = nextTotRet;

        emit LiquidityReturned(issuanceId, address(0), uint256(accepted));
        return accepted;
    }

    /// @notice Registers an on-chain FRC-20 LP token address associated with a disbursed issuance.
    function registerIssuanceLpToken(uint64 issuanceId, address lpToken) external {
        _requireIssuer();
        _r(genesisHash != bytes32(0));
        _r(issuanceId >= 1 && issuanceId <= issuanceCount && _iClaimed[issuanceId] > 0);
        _r(lpToken != address(0) && lpToken != this.address);
        bytes32 k = _lpKey(issuanceId, lpToken);
        _r(!_iLpReg[k]);
        _iLpReg[k] = true;
        emit IssuanceLpTokenRegistered(issuanceId, lpToken);
    }

    /// @notice Permissionlessly records FRC-20 LP tokens transferred to this pool for a registered
    ///         issuance by measuring the net `IFRC20(lpToken).balanceOf(this.address)` increase.
    function returnLpTokens(uint64 issuanceId, address lpToken) external nonReentrant returns (uint256) {
        _r(genesisHash != bytes32(0) && issuanceId >= 1 && issuanceId <= issuanceCount);
        bytes32 k = _lpKey(issuanceId, lpToken);
        _r(_iLpReg[k]);

        uint256 liveBal = IFRC20(lpToken).balanceOf(this.address);
        uint256 prevTotal = _lpTotalTracked[lpToken];
        _r(liveBal > prevTotal);
        uint256 delta = liveBal - prevTotal;

        _lpTotalTracked[lpToken] = liveBal;
        _iLpBal[k] = _iLpBal[k] + delta;

        emit LiquidityReturned(issuanceId, lpToken, delta);
        return delta;
    }

    /// @notice Redeems a registered FRC-20 LP position back into native FORT held in pool custody.
    ///         Temporarily approves strictly the issuance's tracked LP balance to `router` (`router != lpToken`),
    ///         invokes `callContract(router, redeemCalldata, 0)` while `receive()` accepts returned FORT,
    ///         immediately revokes LP approval to `0`, and enforces strictly positive net native FORT gain
    ///         and bounded LP spend (`0 < lpSpent <= tracked`). Never transfers LP tokens to the issuer.
    function redeemLpPosition(
        uint64 issuanceId,
        address lpToken,
        address router,
        bytes memory redeemCalldata
    ) external nonReentrant returns (uint128) {
        _requireIssuer();
        _r(genesisHash != bytes32(0));
        _r(issuanceId >= 1 && issuanceId <= issuanceCount);
        _r(lpToken != address(0) && lpToken != this.address);
        _r(router != address(0) && router != this.address && router != lpToken);
        _r(redeemCalldata.length >= 4);

        bytes32 k = _lpKey(issuanceId, lpToken);
        _r(_iLpReg[k]);
        uint256 tracked = _iLpBal[k];
        _r(tracked > 0);

        uint256 lpBefore = IFRC20(lpToken).balanceOf(this.address);
        _r(lpBefore >= tracked && lpBefore >= _lpTotalTracked[lpToken]);
        (uint128 fortBefore, , ) = custody.balances();

        _redeeming = true;
        _r(IFRC20(lpToken).approve(router, tracked));
        callContract(router, redeemCalldata, 0);
        _r(IFRC20(lpToken).approve(router, 0));
        _redeeming = false;

        uint256 lpAfter = IFRC20(lpToken).balanceOf(this.address);
        _r(lpAfter < lpBefore);
        uint256 lpSpent = lpBefore - lpAfter;
        _r(lpSpent > 0 && lpSpent <= tracked);

        (uint128 fortAfter, , ) = custody.balances();
        _r(fortAfter > fortBefore);
        uint128 netFort = fortAfter - fortBefore;

        _iLpBal[k] = tracked - lpSpent;
        _lpTotalTracked[lpToken] = _lpTotalTracked[lpToken] - lpSpent;

        uint128 nextIssRet = _iReturnedFort[issuanceId] + netFort;
        _r(nextIssRet >= _iReturnedFort[issuanceId]);
        _iReturnedFort[issuanceId] = nextIssRet;

        uint128 nextTotRet = totalReturnedFort + netFort;
        _r(nextTotRet >= totalReturnedFort);
        totalReturnedFort = nextTotRet;

        emit LiquidityReturned(issuanceId, address(0), uint256(netFort));
        emit LpPositionRedeemed(issuanceId, lpToken, router, lpSpent, netFort);
        return netFort;
    }

    // =========================================================================
    // 4. Public Read-Only Views
    // =========================================================================

    function availableFort() public view returns (uint128) {
        (uint128 cTot, uint128 cRes, uint128 cFree) = custody.balances();
        if (cTot < cRes || cFree <= totalReserved) {
            return 0;
        }
        return cFree - totalReserved;
    }

    function poolInfo()
        external
        view
        returns (uint64, bytes32, tag40, uint128, uint128, uint128, uint128, uint128, uint128, uint64)
    {
        return (
            chainId,
            genesisHash,
            issuer(),
            poolCap,
            availableFort(),
            totalDisbursed,
            totalReserved,
            totalReturnedFort,
            totalCancelled,
            issuanceCount
        );
    }

    function getIssuance(uint64 id)
        external
        view
        returns (uint8, uint8, bytes32, uint128, uint128, uint128, uint128, uint64, bool)
    {
        _r(id >= 1 && id <= issuanceCount);
        return (
            _iKind[id],
            _iDestKind[id],
            _iDestId[id],
            _iAmount[id],
            _iClaimed[id],
            _iReturnedFort[id],
            _iCancelledAmt[id],
            _iIssuedAtMs[id],
            _iCancelled[id]
        );
    }

    function getIssuanceDisclosure(uint64 id)
        external
        view
        returns (string memory, string memory, string memory, string memory, bytes32)
    {
        _r(id >= 1 && id <= issuanceCount);
        return (
            _iVenue[id],
            _iRecipientName[id],
            _iReason[id],
            _iRationaleUrl[id],
            _iRationaleHash[id]
        );
    }

    function getIssuanceLpHolding(uint64 id, address lpToken) external view returns (bool, uint256) {
        if (id == 0 || id > issuanceCount || lpToken == address(0)) {
            return (false, 0);
        }
        bytes32 k = _lpKey(id, lpToken);
        return (_iLpReg[k], _iLpBal[k]);
    }

    function boundTagOf(address recipientAddr) external view returns (tag40) {
        return _boundTag[recipientAddr];
    }

    /// @notice Paginated batch view returning up to 25 issuances in one RPC `/call`.
    ///         Header: `totalCount(u64 LE, 8B) || returnedCount(u32 LE, 4B)`.
    ///         Per record: `id(8B) || kind(1B) || destKind(1B) || destId(32B) || amount(16B) ||
    ///         claimed(16B) || returnedFort(16B) || cancelledAmt(16B) || issuedAtMs(8B) ||
    ///         cancelled(1B) || rationaleHash(32B) || venueLen(1B) || venue || nameLen(1B) ||
    ///         recipientName || urlLen(u16 LE, 2B) || rationaleUrl`.
    function listIssuances(uint64 offset, uint64 limit) external view returns (bytes memory) {
        uint64 total = issuanceCount;
        uint64 lim = limit > 25 ? 25 : limit;
        if (offset >= total || lim == 0) {
            return abi.encodePacked(total, uint32(0));
        }
        uint64 end = offset + lim;
        if (end > total) {
            end = total;
        }
        uint32 count = uint32(end - offset);
        bytes memory out = abi.encodePacked(total, count);
        uint64 id = offset + 1;
        while (id <= end) {
            bytes memory vb = bytes(_iVenue[id]);
            bytes memory nb = bytes(_iRecipientName[id]);
            bytes memory ub = bytes(_iRationaleUrl[id]);
            uint8 vl = uint8(vb.length);
            uint8 nl = uint8(nb.length);
            uint16 ul = uint16(ub.length);
            uint8 cFlag = _iCancelled[id] ? 1 : 0;
            out = abi.encodePacked(
                out,
                id,
                _iKind[id],
                _iDestKind[id],
                _iDestId[id],
                _iAmount[id],
                _iClaimed[id],
                _iReturnedFort[id],
                _iCancelledAmt[id],
                _iIssuedAtMs[id],
                cFlag,
                _iRationaleHash[id],
                vl,
                vb,
                nl,
                nb,
                ul,
                ub
            );
            id = id + 1;
        }
        return out;
    }

    // =========================================================================
    // 5. Internal Disclosure Validation & Helpers
    // =========================================================================

    function _recordIssuance(
        uint8 kind,
        uint8 destKind,
        bytes32 destId,
        string memory venue,
        string memory recipientName,
        string memory reason,
        string memory rationaleUrl,
        bytes32 rationaleHash,
        uint128 amount,
        uint128 initialClaimed
    ) internal returns (uint64) {
        uint64 id = issuanceCount + 1;
        issuanceCount = id;

        _iKind[id] = kind;
        _iDestKind[id] = destKind;
        _iDestId[id] = destId;
        _iAmount[id] = amount;
        _iClaimed[id] = initialClaimed;
        _iReturnedFort[id] = 0;
        _iCancelledAmt[id] = 0;
        _iIssuedAtMs[id] = block.timestamp;
        _iCancelled[id] = false;

        _iVenue[id] = venue;
        _iRecipientName[id] = recipientName;
        _iReason[id] = reason;
        _iRationaleUrl[id] = rationaleUrl;
        _iRationaleHash[id] = rationaleHash;
        return id;
    }

    function _validateDisclosure(
        uint8 kind,
        string memory venue,
        string memory recipientName,
        string memory reason,
        string memory rationaleUrl,
        bytes32 rationaleHash
    ) internal pure {
        _r(kind >= KIND_MM_LOAN && kind <= KIND_OTHER_BRIDGE);
        _r(rationaleHash != bytes32(0));

        // Optional venue: 0..=64 bytes, no control chars
        bytes memory vb = bytes(venue);
        uint64 vLen = vb.length;
        _r(vLen <= 64);
        uint64 i = 0;
        while (i < vLen) {
            uint8 vc = uint8(vb[i]);
            _r(vc >= 32 && vc != 127);
            i = i + 1;
        }

        // 1. recipientName: 1..=128 bytes, non-empty, non-whitespace-only, no control chars
        bytes memory nb = bytes(recipientName);
        uint64 nLen = nb.length;
        _r(nLen >= 1 && nLen <= 128);
        bool nameNonWs = false;
        i = 0;
        while (i < nLen) {
            uint8 nc = uint8(nb[i]);
            _r(nc >= 32 && nc != 127);
            if (nc != 32) {
                nameNonWs = true;
            }
            i = i + 1;
        }
        _r(nameNonWs);

        // 2. reason: 1..=512 bytes, non-empty, non-whitespace-only, no control chars (except \t/\n/\r)
        bytes memory rsb = bytes(reason);
        uint64 rLen = rsb.length;
        _r(rLen >= 1 && rLen <= 512);
        bool reasonNonWs = false;
        i = 0;
        while (i < rLen) {
            uint8 rc = uint8(rsb[i]);
            _r((rc >= 32 && rc != 127) || rc == 9 || rc == 10 || rc == 13);
            if (rc != 32 && rc != 9 && rc != 10 && rc != 13) {
                reasonNonWs = true;
            }
            i = i + 1;
        }
        _r(reasonNonWs);

        // 3. rationaleUrl: strictly `https://github.com/<owner>/<repo>/blob/<40-lower-hex>/<path>`
        _validateGithubBlobUrl(bytes(rationaleUrl));
    }

    function _validateGithubBlobUrl(bytes memory u) internal pure {
        uint64 len = u.length;
        // Minimum length: "https://github.com/" (19) + "a" (1) + "/" (1) + "b" (1) + "/blob/" (6) + 40 hex + "/" (1) + "c" (1) = 70
        _r(len >= 70 && len <= 512);

        // Printable non-whitespace ASCII only; forbid `?`, `#`, `\`
        uint64 i = 0;
        while (i < len) {
            uint8 c = uint8(u[i]);
            _r(c >= 33 && c <= 126 && c != 63 && c != 35 && c != 92);
            i = i + 1;
        }

        // Exact prefix: "https://github.com/"
        bytes memory pfx = bytes("https://github.com/");
        i = 0;
        while (i < 19) {
            _r(u[i] == pfx[i]);
            i = i + 1;
        }

        // Parse <owner>
        uint64 ownerStart = 19;
        uint64 slash1 = ownerStart;
        while (slash1 < len && uint8(u[slash1]) != 47) {
            _r(_isIdentChar(uint8(u[slash1])));
            slash1 = slash1 + 1;
        }
        _r(slash1 < len);
        uint64 ownerLen = slash1 - ownerStart;
        _r(ownerLen >= 1 && ownerLen <= 39);
        _r(!_isDotSegment(u, ownerStart, ownerLen));

        // Parse <repo>
        uint64 repoStart = slash1 + 1;
        uint64 slash2 = repoStart;
        while (slash2 < len && uint8(u[slash2]) != 47) {
            _r(_isIdentChar(uint8(u[slash2])));
            slash2 = slash2 + 1;
        }
        _r(slash2 < len);
        uint64 repoLen = slash2 - repoStart;
        _r(repoLen >= 1 && repoLen <= 100);
        _r(!_isDotSegment(u, repoStart, repoLen));

        // Exact "/blob/" + 40 lower hex + "/" + at least 1 path char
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

        // Validate <path>: non-empty, no trailing slash, no empty `//`, no `.` or `..` segments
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
        if (segLen == 1 && uint8(u[start]) == 46) {
            return true;
        }
        if (segLen == 2 && uint8(u[start]) == 46 && uint8(u[start + 1]) == 46) {
            return true;
        }
        return false;
    }

    function _lpKey(uint64 issuanceId, address lpToken) internal pure returns (bytes32) {
        return sha3(abi.encodePacked("flp:lp:", issuanceId, lpToken));
    }

    function _hex32(bytes32 x) internal pure returns (bytes memory) {
        bytes memory src = abi.encodePacked(x);
        bytes memory out = "";
        uint64 i = 0;
        while (i < 32) {
            uint8 b = uint8(src[i]);
            uint8 hi = b >> 4;
            uint8 lo = b & 15;
            uint8 chHi = hi < 10 ? (48 + hi) : (87 + hi);
            uint8 chLo = lo < 10 ? (48 + lo) : (87 + lo);
            out = abi.encodePacked(out, bytes1(chHi), bytes1(chLo));
            i = i + 1;
        }
        return out;
    }
}
