// SPDX-License-Identifier: Apache-2.0
pragma forlica ^0.9.0;

/// @title GrexieVestingPool
/// @notice Immutable, non-upgradable Block-0 FIP-101 / FIP-115 vesting pool instantiated at two
///         physically ring-fenced L1 custody addresses:
///         1. Grexie Advisory Pool (5% of Grexie Treasury = 500,000 FORT):
///            - 0% initial payment, 30-day cliff on Mainnet 4134 (0-day cliff on Maranaia 4314),
///              4-year (1,460-day) linear vesting from the timestamp each advisor grant is added.
///            - `revocable = true`: Grexie may remove an advisor grant, freezing its already-vested
///              balance permanently while returning strictly unvested FORT to the pool.
///         2. Grexie Investor Pool (10% of Grexie Treasury = 1,000,000 FORT):
///            - 0% initial payment, 30-day cliff on Mainnet 4134 (0-day cliff on Maranaia 4314),
///              180-day linear vesting from the timestamp each investor grant is added.
///            - `revocable = false`: Strictly irrevocable once added (`removeBeneficiary` reverts).
///         All beneficiary and admin tags use native Solid VM / Forlica `tag40` (`ft1...` Base36),
///         enforcing 64-bit `(chainId, this.address)` checksum verification on-chain so tags from
///         another pool, contract, or chain can NEVER be misallocated. Neither pool exposes any
///         admin withdrawal/sweep function; 100% of prefunded custody is permanently ring-fenced
///         for confidential beneficiary claims (`custody.emitSealedOutput`).
interface IGrexieAuthorityRegistry {
    function authorityOf(bytes40 contractTag) external view returns (bytes40);
    function isOperational(bytes40 contractTag, bytes40 caller) external view returns (bool);
}

contract GrexieVestingPool {
    uint128 private constant MIN_CLAIM_DUST = 1000000000000; // 10^-6 FORT

    uint64 public chainId;
    bytes32 public genesisHash;
    address public authorityRegistry;
    uint128 public poolCap;
    uint64 public cliffMs;
    uint64 public termMs;
    bool public revocable;
    uint128 public totalAllocated;
    uint128 public totalClaimed;
    uint64 public grantCount;

    mapping(uint64 => uint8) private _gKind;
    mapping(uint64 => bytes32) private _gBen;
    mapping(uint64 => uint128) private _gAlloc;
    mapping(uint64 => uint128) private _gClaimed;
    mapping(uint64 => uint64) private _gStartMs;
    mapping(uint64 => uint64) private _gRemovedMs;
    mapping(uint64 => uint128) private _gFrozenVested;
    mapping(uint64 => bool) private _gRemoved;
    mapping(uint64 => string) private _gLabel;

    mapping(bytes32 => uint64) private _bCount;
    mapping(bytes32 => uint64) private _bGrantAt;

    mapping(address => tag40) private _boundTag;
    mapping(tag40 => address) private _boundAddr;

    event BeneficiaryAdded(
        uint64 indexed grantId,
        uint8 idKind,
        bytes32 indexed beneficiaryId,
        uint128 allocation,
        uint64 startMs
    );
    event BeneficiaryRemoved(
        uint64 indexed grantId,
        uint128 frozenVested,
        uint128 returnedUnvested,
        uint64 removedAtMs
    );
    event BeneficiaryBound(address indexed beneficiaryAddr, tag40 indexed callerTag);
    event VestedClaimed(
        uint64 indexed grantId,
        tag40 indexed callerTag,
        uint128 amount,
        uint128 totalGrantClaimed
    );
    event AdminTransferStarted(tag40 indexed currentAdmin, tag40 indexed pendingAdmin);
    event AdminTransferred(tag40 indexed previousAdmin, tag40 indexed newAdmin);

    function _r(bool ok) internal pure {
        require(ok, "GVP");
    }

    constructor(
        uint64 _chainId,
        address _authorityRegistry,
        uint128 _poolCap,
        uint64 _cliffMs,
        uint64 _termMs,
        bool _revocable
    ) {
        _r(_chainId != 0 && _authorityRegistry != address(0) && _poolCap > 0 && _termMs > 0 && _cliffMs <= _termMs);
        chainId = _chainId;
        authorityRegistry = _authorityRegistry;
        poolCap = _poolCap;
        cliffMs = _cliffMs;
        termMs = _termMs;
        revocable = _revocable;
    }

    function _requireAdmin() internal view {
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

    function admin() public view returns (tag40) {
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

    function pendingAdmin() external pure returns (tag40) {
        return tag40(0);
    }

    /// @notice Stage 3 Block-0 binding of canonical `GenesisDocument::canonical_hash()` so
    ///         ML-DSA-65 wallet-binding PoP signatures cannot replay across chains or resets.
    function initWithGenesis(bytes32 _genesisHash) external {
        _requireAdmin();
        _r(_genesisHash != bytes32(0) && genesisHash == bytes32(0));
        genesisHash = _genesisHash;
    }

    // =========================================================================
    // 1. Admin Management (Delegated Exclusively to GrexieAuthorityRegistry)
    // =========================================================================

    function transferAdmin(tag40) external pure {
        revert("GrexieVestingPool: authority rotation moved to GrexieAuthorityRegistry");
    }

    function acceptAdmin() external pure {
        revert("GrexieVestingPool: authority rotation moved to GrexieAuthorityRegistry");
    }

    /// @notice Allocate a new tranche starting at `block.timestamp` to a `fort1...` ML-DSA-65 account address.
    ///         Increasing an existing beneficiary creates a new independent grant starting from the increase timestamp.
    function addByAddress(
        address beneficiaryAddr,
        uint128 allocation,
        string memory label
    ) external returns (uint64) {
        _requireAdmin();
        _r(genesisHash != bytes32(0) && beneficiaryAddr != address(0));
        return _addOne(0, bytes32(beneficiaryAddr), allocation, label);
    }

    /// @notice Allocate a new tranche starting at `block.timestamp` directly by contract+chain-bound `tag40` (`ft1...`).
    ///         Solid VM automatically verifies `beneficiaryTag` against `(chainId, this.address)` at ABI entry.
    function addByTag(
        tag40 beneficiaryTag,
        uint128 allocation,
        string memory label
    ) external returns (uint64) {
        _requireAdmin();
        _r(genesisHash != bytes32(0) && beneficiaryTag != tag40(0));
        return _addOne(1, bytes32(beneficiaryTag), allocation, label);
    }

    /// @notice Atomically add up to 50 beneficiaries/increases in one transaction (Google Sheets / CSV batch import).
    ///         Packed binary record format (repeated tightly):
    ///         - `idKind == 0` (`fort1...`): `0x00(1B) || address(32B) || allocation(u128 LE, 16B) || labelLen(1B <= 64) || labelBytes`
    ///         - `idKind == 1` (`ft1...` tag40): `0x01(1B) || tag40(40B) || allocation(u128 LE, 16B) || labelLen(1B <= 64) || labelBytes`
    ///         Every `idKind == 1` row is checksum-verified on-chain via Solid VM `tag40.fromBytes` against `(chainId, this.address)`.
    ///         Reverts atomically if any row is malformed, mismatched to another pool/chain, or exceeds `poolCap`.
    function addBeneficiariesBatch(bytes memory packed) external returns (uint64) {
        _requireAdmin();
        _r(genesisHash != bytes32(0));
        uint64 n = packed.length;
        _r(n > 0);
        uint64 pos = 0;
        uint64 added = 0;
        while (pos < n) {
            _r(added < 50 && pos + 1 <= n);
            uint8 idKind = uint8(packed[pos]);
            pos = pos + 1;
            bytes32 benId = bytes32(0);
            if (idKind == 0) {
                _r(pos + 49 <= n);
                bytes memory id32Buf = _slice(packed, pos, 32);
                benId = abi.decode(id32Buf, (bytes32));
                pos = pos + 32;
            } else if (idKind == 1) {
                _r(pos + 57 <= n);
                bytes memory id40Buf = _slice(packed, pos, 40);
                tag40 verifiedTag = tag40.fromBytes(id40Buf);
                _r(verifiedTag != tag40(0));
                benId = bytes32(verifiedTag);
                pos = pos + 40;
            } else {
                _r(false);
            }
            bytes memory amtBuf = _slice(packed, pos, 16);
            uint64 lblLen = uint64(uint8(packed[pos + 16]));
            pos = pos + 17;
            _r(lblLen <= 64 && pos + lblLen <= n);
            bytes memory lblBuf = _slice(packed, pos, lblLen);
            pos = pos + lblLen;

            uint128 alloc = abi.decode(amtBuf, (uint128));
            _addOne(idKind, benId, alloc, string(lblBuf));
            added = added + 1;
        }
        return added;
    }

    function _addOne(
        uint8 idKind,
        bytes32 beneficiaryId,
        uint128 allocation,
        string memory label
    ) internal returns (uint64) {
        _r(idKind <= 1 && beneficiaryId != bytes32(0) && allocation >= MIN_CLAIM_DUST && bytes(label).length <= 64);
        uint128 nextAlloc = totalAllocated + allocation;
        _r(nextAlloc >= totalAllocated && nextAlloc <= poolCap);
        (uint128 cTot, uint128 cRes, uint128 cFree) = custody.balances();
        _r(cTot >= cRes && cFree >= nextAlloc - totalClaimed);

        uint64 id = grantCount + 1;
        grantCount = id;
        totalAllocated = nextAlloc;

        uint64 nowMs = block.timestamp;
        _gKind[id] = idKind;
        _gBen[id] = beneficiaryId;
        _gAlloc[id] = allocation;
        _gClaimed[id] = 0;
        _gStartMs[id] = nowMs;
        _gRemovedMs[id] = 0;
        _gFrozenVested[id] = 0;
        _gRemoved[id] = false;
        _gLabel[id] = label;

        bytes32 bk = _benKey(idKind, beneficiaryId);
        uint64 idx = _bCount[bk];
        _bCount[bk] = idx + 1;
        _bGrantAt[_benIdxKey(idKind, beneficiaryId, idx)] = id;

        emit BeneficiaryAdded(id, idKind, beneficiaryId, allocation, nowMs);
        return id;
    }

    /// @notice Remove an active advisor grant (ONLY permitted when `revocable == true`).
    ///         Already-vested FORT is frozen permanently and remains withdrawable by the advisor;
    ///         strictly unvested FORT is returned to the unallocated pool for reallocation.
    function removeBeneficiary(uint64 id) external returns (uint128) {
        _requireAdmin();
        _r(revocable && id >= 1 && id <= grantCount && !_gRemoved[id]);
        uint128 v = vestedOf(id);
        uint128 clm = _gClaimed[id];
        if (v < clm) {
            v = clm;
        }
        uint128 alloc = _gAlloc[id];
        uint128 unvested = alloc - v;

        _gRemoved[id] = true;
        _gRemovedMs[id] = block.timestamp;
        _gFrozenVested[id] = v;
        totalAllocated = totalAllocated - unvested;

        emit BeneficiaryRemoved(id, v, unvested, block.timestamp);
        return unvested;
    }

    // =========================================================================
    // 2. Beneficiary Wallet Binding & Confidential Withdrawals
    // =========================================================================

    function bindBeneficiaryWallet(
        address beneficiaryAddr,
        bytes memory pk,
        bytes memory sig
    ) external {
        _verifyAndBind(beneficiaryAddr, pk, sig);
    }

    /// @notice Confidential withdrawal for a bound `fort1...` beneficiary or direct `tag40` grant.
    ///         Disburses via caller-sealed 1,813-byte FIP-118 ML-KEM-1024 envelope (`custody.emitSealedOutput`).
    function claimVested(
        uint64 id,
        uint128 amount,
        bytes memory sealedEnvelope
    ) external returns (uint128) {
        return _claim(id, amount, sealedEnvelope);
    }

    /// @notice Atomically verifies ML-DSA-65 ownership of a `fort1...` beneficiary address and
    ///         claims vested FORT in a single transaction (first-withdrawal UX on vesting portal).
    function bindAndClaimVested(
        uint64 id,
        bytes memory pk,
        bytes memory sig,
        uint128 amount,
        bytes memory sealedEnvelope
    ) external returns (uint128) {
        _r(id >= 1 && id <= grantCount && _gKind[id] == 0);
        _verifyAndBind(address(_gBen[id]), pk, sig);
        return _claim(id, amount, sealedEnvelope);
    }

    function _verifyAndBind(
        address beneficiaryAddr,
        bytes memory pk,
        bytes memory sig
    ) internal {
        tag40 caller = msg.sender;
        _r(genesisHash != bytes32(0) && beneficiaryAddr != address(0) && caller != tag40(0));
        _r(pk.length == 1952 && sig.length == 3309);
        _r(sha3(abi.encodePacked("fort:addr:v1:", pk)) == bytes32(beneficiaryAddr));

        bytes32 dg = sha3(
            abi.encodePacked(
                "fort:pool:bind:v1:",
                chainId,
                genesisHash,
                this.address,
                bytes32(caller),
                beneficiaryAddr
            )
        );
        bytes memory hexDg = _hex32(dg);
        _r(crypto.verifyMlDsa65(pk, abi.encodePacked("fort:msg:v1:fort:pool:bind:v1:", hexDg), sig));

        tag40 prevTag = _boundTag[beneficiaryAddr];
        _r(prevTag == tag40(0) || prevTag == caller);
        address prevAddr = _boundAddr[caller];
        _r(prevAddr == address(0) || prevAddr == beneficiaryAddr);

        _boundTag[beneficiaryAddr] = caller;
        _boundAddr[caller] = beneficiaryAddr;
        emit BeneficiaryBound(beneficiaryAddr, caller);
    }

    function _claim(
        uint64 id,
        uint128 amount,
        bytes memory sealedEnvelope
    ) internal returns (uint128) {
        _r(id >= 1 && id <= grantCount && sealedEnvelope.length == 1813);
        tag40 caller = msg.sender;
        _r(caller != tag40(0));
        uint8 k = _gKind[id];
        bytes32 ben = _gBen[id];
        if (k == 1) {
            _r(bytes32(caller) == ben);
        } else {
            _r(_boundTag[address(ben)] == caller);
        }

        uint128 avail = claimableOf(id);
        _r(amount > 0 && amount <= avail);
        _r(amount >= MIN_CLAIM_DUST || amount == avail);

        uint128 nextClaimed = _gClaimed[id] + amount;
        _gClaimed[id] = nextClaimed;
        totalClaimed = totalClaimed + amount;

        custody.emitSealedOutput(amount, sealedEnvelope);
        emit VestedClaimed(id, caller, amount, nextClaimed);
        return amount;
    }

    // =========================================================================
    // 3. Public Read-Only Views
    // =========================================================================

    function vestedOf(uint64 id) public view returns (uint128) {
        if (id == 0 || id > grantCount) return 0;
        if (_gRemoved[id]) return _gFrozenVested[id];
        uint64 st = _gStartMs[id];
        uint64 nowMs = block.timestamp;
        if (nowMs <= st) return 0;
        uint64 elapsed = nowMs - st;
        if (cliffMs > 0 && elapsed < cliffMs) return 0;
        if (elapsed >= termMs) return _gAlloc[id];
        return (_gAlloc[id] * uint128(elapsed)) / uint128(termMs);
    }

    function claimableOf(uint64 id) public view returns (uint128) {
        uint128 v = vestedOf(id);
        uint128 c = _gClaimed[id];
        return v <= c ? 0 : (v - c);
    }

    function poolInfo()
        external
        view
        returns (
            uint64,
            bytes32,
            tag40,
            tag40,
            uint128,
            uint64,
            uint64,
            bool,
            uint128,
            uint128,
            uint64
        )
    {
        return (
            chainId,
            genesisHash,
            admin(),
            tag40(0),
            poolCap,
            cliffMs,
            termMs,
            revocable,
            totalAllocated,
            totalClaimed,
            grantCount
        );
    }

    function getGrant(uint64 id)
        external
        view
        returns (
            uint8,
            bytes32,
            uint128,
            uint128,
            uint64,
            uint64,
            uint128,
            bool,
            string memory
        )
    {
        _r(id >= 1 && id <= grantCount);
        return (
            _gKind[id],
            _gBen[id],
            _gAlloc[id],
            _gClaimed[id],
            _gStartMs[id],
            _gRemovedMs[id],
            _gFrozenVested[id],
            _gRemoved[id],
            _gLabel[id]
        );
    }

    function boundTagOf(address beneficiaryAddr) external view returns (tag40) {
        return _boundTag[beneficiaryAddr];
    }

    function beneficiaryGrantCount(uint8 idKind, bytes32 beneficiaryRaw) external view returns (uint64) {
        return _bCount[_benKey(idKind, beneficiaryRaw)];
    }

    function beneficiaryGrantAt(
        uint8 idKind,
        bytes32 beneficiaryRaw,
        uint64 idx
    ) external view returns (uint64) {
        _r(idx < _bCount[_benKey(idKind, beneficiaryRaw)]);
        return _bGrantAt[_benIdxKey(idKind, beneficiaryRaw, idx)];
    }

    /// @notice Paginated batch view returning up to 50 grants (with live vested & claimable amounts)
    ///         in a single RPC `/call` for spreadsheet management & roster browsing.
    ///         Binary layout:
    ///         `totalGrantCount(u64 LE, 8B) || returnedCount(u32 LE, 4B)` followed by `returnedCount` records:
    ///         `grantId(8B) || idKind(1B) || beneficiaryRaw(32B) || allocation(16B) || claimed(16B) ||
    ///          vestedNow(16B) || claimableNow(16B) || startMs(8B) || removedAtMs(8B) ||
    ///          frozenVested(16B) || removed(1B) || labelLen(1B) || labelBytes(labelLen)`.
    function listGrants(uint64 offset, uint64 limit) external view returns (bytes memory) {
        uint64 total = grantCount;
        uint64 lim = limit > 50 ? 50 : limit;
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
            uint128 v = vestedOf(id);
            uint128 clm = _gClaimed[id];
            uint128 av = v <= clm ? 0 : (v - clm);
            bytes memory lbl = bytes(_gLabel[id]);
            uint8 ll = uint8(lbl.length);
            uint8 rem = _gRemoved[id] ? 1 : 0;
            out = abi.encodePacked(
                out,
                id,
                _gKind[id],
                _gBen[id],
                _gAlloc[id],
                clm,
                v,
                av,
                _gStartMs[id],
                _gRemovedMs[id],
                _gFrozenVested[id],
                rem,
                ll,
                lbl
            );
            id = id + 1;
        }
        return out;
    }

    // =========================================================================
    // 4. Internal Helpers
    // =========================================================================

    function _slice(bytes memory src, uint64 start, uint64 len) internal pure returns (bytes memory) {
        require(start + len <= src.length, "GVP: slice OOB");
        bytes memory out = new bytes(len);
        uint64 i = 0;
        while (i < len) {
            out[i] = src[start + i];
            i = i + 1;
        }
        return out;
    }

    function _benKey(uint8 idKind, bytes32 beneficiaryId) internal pure returns (bytes32) {
        return sha3(abi.encodePacked("gvp:ben:", idKind, beneficiaryId));
    }

    function _benIdxKey(uint8 idKind, bytes32 beneficiaryId, uint64 idx) internal pure returns (bytes32) {
        return sha3(abi.encodePacked("gvp:bga:", idKind, beneficiaryId, idx));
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
