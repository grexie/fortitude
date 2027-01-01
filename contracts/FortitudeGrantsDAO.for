// SPDX-License-Identifier: MIT
pragma forlica ^0.8.0;

/// @title FIP-116: Fortitude Grants DAO v0.9.4 — Hardened Governance, Rolling Caps,
///        Multi-Reviewer Milestones, ML-DSA-65 Display PoP, Confidential Caller-Sealed Payouts,
///        Pool 4 L1 FORT103F Bridge & Self-Governed FIP-1967 Tier 4 UUPS Upgradeability
/// @notice Grant claims (`claimGrantVested(uint64,uint128,bytes)`) disburse strictly via confidential
///         off-chain OS-CSPRNG caller-sealed `custody.emitSealedOutput` envelopes (`PRIVACY-001` /
///         `FIP-115` / `PQ-005`), eliminating deterministic on-chain KEM seeds completely.
interface IDaoProxiable {
    function proxiableUUID() external view returns (bytes32);
}

contract FortitudeGrantsDAO {
    event Upgraded(bytes32 indexed implementation);
    event ImplementationFrozen(bytes32 indexed implementation);

    uint8 private constant POOL_SPONSORED = 4;
    uint8 private constant ST_VOTE = 1;
    uint8 private constant ST_QUEUE = 2;
    uint8 private constant ST_AWARD = 3;
    uint8 private constant ST_DONE = 4;
    uint8 private constant ST_REJ = 5;
    uint8 private constant ST_VETO = 6;
    uint8 private constant ST_REV = 7;

    uint16 private constant BPS = 10000;
    uint64 private constant HOUR_MS = 3600000;
    uint64 private constant DAY_MS = 86400000;
    uint64 private constant WEEK_MS = 604800000;
    uint64 private constant QTR_MS = 7776000000;
    uint64 private constant BOOT_MAX_MS = 15552000000; // 180d
    uint64 private constant MAX_CLIFF_MS = 157680000000; // 5y
    uint64 private constant MAX_VEST_MS = 630720000000; // 20y
    uint64 private constant MAX_P4_MS = 31536000000; // 365d
    uint128 private constant F10K  = 10000000000000000000000;
    uint128 private constant F40K  = 40000000000000000000000;
    uint128 private constant F50K  = 50000000000000000000000;
    uint128 private constant F60K  = 60000000000000000000000;
    uint128 private constant F75K  = 75000000000000000000000;
    uint128 private constant F150K = 150000000000000000000000;
    uint128 private constant F180K = 180000000000000000000000;
    uint128 private constant F210K = 210000000000000000000000;
    uint128 private constant F350K = 350000000000000000000000;
    uint128 private constant F540K = 540000000000000000000000;
    uint128 private constant F630K = 630000000000000000000000;
    uint128 private constant F1M   = 1000000000000000000000000;

    // --- Governance configuration ---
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
    uint64 private _pVT;  // vMs(32) | tlMs(32<<32)
    uint64 private _pQAE; // q(16) | a(16<<16)
    uint64 private _pEta;

    // --- Ring-fenced treasury custody & rolling caps ---
    mapping(uint8 => uint128) public poolAvailable;
    mapping(uint8 => uint128) private _pAlloc;
    mapping(uint8 => uint128) private _pClaim;
    mapping(uint8 => uint128) private _pQCap;
    mapping(uint8 => mapping(uint64 => uint128)) private _pBkt;
    uint128 private _escrow;

    // --- Open participant & forts2 registry ---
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

    // --- Grant proposals & vesting ---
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

    // --- Milestones, voting & disputes ---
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

    // --- Pool 4 sponsorship & L1 FORT103F bridge ---
    mapping(uint64 => bytes32) private _prSc;
    mapping(uint64 => uint128) private _prFee;
    mapping(uint64 => uint128) private _prEp;
    mapping(bytes32 => uint64) private _scM; // fl(8) | pid(56<<8)
    mapping(bytes32 => bytes32) private _scSid;

    // --- Moderators & blacklist (1=bootstrap mod auto-expiring at sunset, 2=DAO-elected mod) ---
    mapping(tag40 => uint8) private _mod;

    // --- Active voter index & milestone challenge snapshots (DAO-004 / DAO-005) ---
    tag40 private _initAuth;
    mapping(uint64 => tag40) private _vAt;
    mapping(tag40 => uint64) private _vIdx;
    mapping(uint64 => uint64) private _msSnapT;
    mapping(uint64 => uint64) private _msSnapP;
    mapping(uint64 => uint64) private _msSnapM;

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
            _r(msg.sender == grantAuthority && _chainId == chainId);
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
        _r(chainId == 0 && _chainId != 0 && msg.sender != tag40(0));
        chainId = _chainId;
        genesisHash = _genesisHash;
        _chkGov(_votingPeriodMs, _timelockMs, _quorumBps, _approvalBps);

        grantAuthority = msg.sender;
        bootstrapMode = true;
        bootstrapSunsetMs = block.timestamp + BOOT_MAX_MS;
        votingPeriodMs = _votingPeriodMs;
        timelockMs = _timelockMs;
        quorumBps = _quorumBps;
        approvalBps = _approvalBps;

        _pR[msg.sender] = 28329604324416;
        _pUpdAt[msg.sender] = block.timestamp;
        _pTrkPow[msg.sender] = 10000;
        _totPow = 10000;
        _qualVoters = 1;
        _initAuth = msg.sender;
        _vAt[0] = msg.sender;
        _vIdx[msg.sender] = 1;
    }

    // =========================================================================
    // 1. Treasury, Timelocked Params & Authority Retirement
    // =========================================================================

    function totalActiveVotingPower() external view returns (uint128) {
        return uint128(_effTot());
    }

    function fundPool(uint8 poolId) external returns (uint128) {
        _r(poolId >= 1 && poolId <= 4);
        uint128 v = custody.accept();
        _r(v > 0);
        poolAvailable[poolId] = poolAvailable[poolId] + v;
        return v;
    }

    function setPoolQuarterlyCap(uint8 poolId, uint128 cap) external {
        _rba();
        _r(poolId >= 1 && poolId <= 4 && cap > 0 && cap <= _aCap(poolId));
        _pQCap[poolId] = cap;
    }

    function setGovernanceParams(uint64 v, uint64 t, uint16 q, uint16 a) external {
        _rba();
        _chkGov(v, t, q, a);
        _pVT = v | (t << 32);
        _pQAE = uint64(q) | (uint64(a) << 16);
        _pEta = block.timestamp + timelockMs;
    }

    function executeGovernanceParams() external {
        uint64 e = _pEta;
        _r(_ib() && e > 0 && block.timestamp >= e);
        _pEta = 0;
        uint64 vt = _pVT;
        uint64 qa = _pQAE;
        votingPeriodMs = vt & 0xFFFFFFFF;
        timelockMs = vt >> 32;
        quorumBps = uint16(qa & 0xFFFF);
        approvalBps = uint16(qa >> 16);
    }

    function transferGrantAuthority(tag40 n) external {
        _r(_ib() && n != tag40(0));
        if (msg.sender == grantAuthority) { _pendAuth = n; }
        else { _r(msg.sender == _pendAuth && n == msg.sender); grantAuthority = n; _pendAuth = tag40(0); }
    }

    function enablePermissionlessDaoMode() external { _ret(); }
    function renounceGrantAuthority() external { _ret(); }

    // =========================================================================
    // 2. Open Registration & ML-DSA-65 Display PoP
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
        if (m == grantAuthority) {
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
    // 3. Reputation, Decay Sync, Activity Renewal & DAO Governance Actions
    // =========================================================================

    function setReputation(tag40 a, uint16 vb, uint64 su, uint16 rb) public {
        _rba();
        _setRep(a, vb, su, rb, true);
    }

    function _setRep(tag40 a, uint16 vb, uint64 su, uint16 rb, bool boot) internal {
        _r(a != tag40(0) && vb <= BPS && rb <= BPS && su <= 1000000);
        uint64 r = _pR[a];
        bool sl = (r & 2) != 0;
        uint64 np = (!sl && vb > 0 && su > 0) ? (su * uint64(vb)) : 0;
        uint64 op = _pTrkPow[a];
        if (boot) {
            _r((a != grantAuthority || np <= op) && su <= 10);
        }
        if (np > op && _qualVoters >= 5) {
            uint64 dv = _qualVoters >= 20 ? 20 : 5;
            _r(np * dv <= _totPow - op + np);
        }
        uint64 nt = block.timestamp;
        _snapUpd(a, np, _effR(r, a), nt);
        _pR[a] = (r & 0x3FFF0003) | (uint64(vb) << 2) | (sl ? 0 : (uint64(rb) << 30)) | (su << 44);
        _pUpdAt[a] = nt;
        _setTP(a, np);
    }

    function slashValidatorStanding(tag40 a) external { setReputation(a, 0, 0, 0); }

    function syncDecayedReputation(tag40 a) public returns (uint128) {
        return uint128(_sy(a));
    }

    function refreshMyActivity() external {
        _r(_touch(msg.sender));
    }

    function proposeGovAction(uint8 k, tag40 t, uint16 vb, uint64 su, uint16 rb) external returns (uint64) {
        _r(_effR(_pR[msg.sender], msg.sender) > 0 && t != tag40(0) && _govAct[msg.sender] < 2);
        if (k == 5) {
            bytes32 cur = sload(FIP1967_IMPL_SLOT);
            bytes32 ni = bytes32(t);
            _r(vb == 0 && su == 0 && rb == 0 && cur != bytes32(0) && ni != cur && sload(FIP1967_ADMIN_SLOT) == bytes32(this.address) && sload(FIP1967_FROZEN_SLOT) == bytes32(0) && sload(FIP1967_TIMELOCK_SLOT) == bytes32(0));
            _chkProx(ni);
        } else if (k == 6) {
            bytes32 cur = sload(FIP1967_IMPL_SLOT);
            _r(vb == 0 && su == 0 && rb == 0 && cur != bytes32(0) && bytes32(t) == cur && sload(FIP1967_ADMIN_SLOT) == bytes32(this.address) && sload(FIP1967_FROZEN_SLOT) == bytes32(0));
        } else {
            _r((k == 1 && vb <= BPS && rb <= BPS && su <= 1000000) || (k == 2 && vb <= 1 && t != grantAuthority));
        }
        if (k == 1 && vb > 0 && su > 0 && _qualVoters >= 5) {
            uint64 np = su * uint64(vb);
            uint64 op = _pTrkPow[t];
            if (np > op) {
                uint64 dv = _qualVoters >= 20 ? 20 : 5;
                _r(np * dv <= _totPow - op + np);
            }
        }
        _touch(msg.sender);
        return _newGov(k, t, vb, su, rb);
    }

    function govUpdateReputation(uint64 id) external {
        _execGov(id);
    }

    function isModerator(tag40 a) public view returns (bool) {
        uint8 m = _mod[a];
        return m == 2 || (m == 1 && _ib());
    }

    function setModerator(tag40 a, bool en) external {
        _rba();
        _r(a != tag40(0) && a != grantAuthority);
        uint8 m = _mod[a];
        if (en && m == 0) _mod[a] = 1;
        else if (!en && m == 1) _mod[a] = 0;
    }

    function setProposalBlacklist(tag40 a, bool bl) external {
        _r(a != tag40(0));
        _bl(a, _pDisp[a], bl);
    }

    function setDisplayAddrProposalBlacklist(bytes32 d, bool bl) external {
        _r(d != bytes32(0) && d != _pDisp[grantAuthority]);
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
        return uint128(_effR(_pR[a], a));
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
        tag40 a = msg.sender;
        bytes32 s = _pSpk[a];
        uint8 fl = _spkFl[s];
        _r((_pR[a] & 3) == 1 && s != bytes32(0) && (fl & 3) == 0 && !isProposalBlacklisted(a) && (fl >> 2) < 2 && p >= 1 && p <= 4 && bytes(t).length > 0 && bytes(t).length <= 160 && bytes(u).length <= 512 && amt > 0 && amt <= (p == 2 ? F75K : (p == 4 ? F40K : F150K)) && ms >= 1 && ms <= 12);

        uint8 tr = amt > F50K ? 2 : (amt > F10K ? 1 : 0);
        uint16 tu = 4000 - uint16(tr) * 1000;
        uint8 tm = 1 + tr;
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
        _r(upf <= tu);
        if (p == POOL_SPONSORED) {
            _r(sc != bytes32(0) && upf == 0 && cl == 0 && vs <= MAX_P4_MS && fee > 0 && ep >= fee);
        } else {
            _r(ms >= tm && cl <= MAX_CLIFF_MS && vs <= MAX_VEST_MS);
        }

        _sy(a);
        if (grantAuthority != tag40(0)) _sy(grantAuthority);
        if (_initAuth != tag40(0)) _sy(_initAuth);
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
        uint64 nowTs = block.timestamp;
        _prCrt[id] = nowTs;
        _prEnd[id] = nowTs + votingPeriodMs;
        _prSnapP[id] = _effTot();
        _prSnapC[id] = _mkSnap(sq, sa, stl);

        if (p == POOL_SPONSORED) {
            _prSc[id] = sc;
            _prFee[id] = fee;
            _prEp[id] = ep;
        }
        return id;
    }

    // =========================================================================
    // 5. Voting, Timelock, Veto & Award
    // =========================================================================

    function castVote(uint64 id, uint8 ch) external {
        uint64 c = _prC[id];
        _r(((c >> 3) & 7) == ST_VOTE && block.timestamp < _prEnd[id] && ch >= 1 && ch <= 3);
        tag40 v = msg.sender;
        bytes32 vk = _fk(0, id, bytes32(v));
        _r(!_bk[vk]);
        _noSelf(v, id);
        uint64 pw = _capPow(id, v);
        _r(pw > 0);

        _bk[vk] = true;
        _prC[id] = c + (uint64(1) << 44);
        if (ch == 1) _prY[id] = _prY[id] + pw;
        else if (ch == 2) _prN[id] = _prN[id] + pw;
        else _prA[id] = _prA[id] + pw;
        _touch(v);
    }

    function queueProposal(uint64 id) external {
        uint64 c = _prC[id];
        _r(((c >> 3) & 7) == ST_VOTE && block.timestamp >= _prEnd[id]);
        _sy(msg.sender);
        _sy(_prApp[id]);
        uint64 y = _prY[id];
        uint64 n = _prN[id];
        uint64 pt = y + n + _prA[id];
        uint64 dn = _prSnapP[id];
        uint64 sc = _prSnapC[id];
        uint64 sq = sc & 0x3FFF;
        uint64 sa = (sc >> 14) & 0x3FFF;
        uint64 stl = ((sc >> 28) & 0xFFFFFFFF) * 1000;

        if (dn > 0 && pt * 10000 >= dn * sq && (y + n > 0) && y * 10000 > (y + n) * sa) {
            if ((c & 7) == 0 && (_govP[id] & 15) == 5) {
                _r(sload(FIP1967_FROZEN_SLOT) == bytes32(0) && sload(FIP1967_TIMELOCK_SLOT) == bytes32(0));
                sstore(FIP1967_TIMELOCK_SLOT, bytes32(_prApp[id]));
                sstore(_pendUpdIdSlot(), bytes32(uint256(id)));
            }
            _prC[id] = _setSt(c, ST_QUEUE);
            _prEta[id] = block.timestamp + stl;
        } else {
            _prC[id] = _setSt(c, ST_REJ);
            _relSlot(id);
        }
    }

    function vetoProposal(uint64 id) external {
        uint64 c = _prC[id];
        _r(((c >> 3) & 7) == ST_QUEUE && block.timestamp < _prEta[id]);
        bytes32 k = _fk(1, id, bytes32(msg.sender));
        _r(!_bk[k]);
        uint64 pw = _capPow(id, msg.sender);
        _r(pw > 0);
        _bk[k] = true;
        _touch(msg.sender);
        uint64 nv = _prV[id] + pw;
        _prV[id] = nv;
        if (nv * 3 > _prSnapP[id]) {
            _prC[id] = _setSt(c, ST_VETO);
            _relSlot(id);
        }
    }

    function finalizeAndAward(uint64 id) external {
        uint64 c = _prC[id];
        if ((c & 7) == 0) { _execGov(id); return; }
        _r(((c >> 3) & 7) == ST_QUEUE && block.timestamp >= _prEta[id]);
        _sy(msg.sender);
        _award(id, c);
    }

    function authorityAwardGrant(uint64 id) external {
        _rba();
        uint64 c = _prC[id];
        uint64 st = (c >> 3) & 7;
        _r((c & 7) != 0 && (st == ST_VOTE || st == ST_QUEUE));
        _award(id, c);
    }

    function _award(uint64 id, uint64 c) internal {
        uint8 p = uint8(c & 7);
        _pullV(p);
        uint128 amt = _prReq[id];
        uint128 pa = poolAvailable[p];
        uint64 w = block.timestamp / WEEK_MS;
        _r(pa >= amt && _rSum(p, w, 13) + amt <= _qCap(p) && _rSum(p, w, 52) + amt <= _aCap(p));
        _pBkt[p][w] = _pBkt[p][w] + amt;
        poolAvailable[p] = pa - amt;
        _pAlloc[p] = _pAlloc[p] + amt;
        _prC[id] = _setSt(c, ST_AWARD) | ((w & 0xFFFF) << 28);
        _prVst[id] = block.timestamp;
        _escrow = _escrow + amt;

        (uint128 ht, , ) = custody.balances();
        _r(ht >= _escrow);

        if (p == POOL_SPONSORED) {
            bytes32 tg = _prSc[id];
            _r((_scM[tg] & 1) == 0);
            _scM[tg] = 1 | (id << 8);
        }
    }

    // =========================================================================
    // 6. Milestones, Challenge Window, Vesting & Revocation
    // =========================================================================

    

    function approveMilestone(uint64 id) external {
        uint64 c = _prC[id];
        uint8 p = uint8(c & 7);
        _r(((c >> 3) & 7) == ST_AWARD && p >= 1 && p != POOL_SPONSORED);
        uint64 st = _msS[id];
        if ((st >> 16) > 0 && block.timestamp >= (st >> 16)) { c = _finMs(id, c); st = 0; }
        tag40 m = msg.sender;
        uint64 r = _pR[m];
        bytes32 s = _pSpk[m];
        _r((r & 2) == 0 && (s == bytes32(0) || (_spkFl[s] & 2) == 0) && (_ia() || (((r >> 30) & 0x3FFF) >= 5000 && block.timestamp < _pUpdAt[m] + QTR_MS * 2)));
        _noSelf(m, id);

        uint8 cur = uint8((c >> 24) & 0xF);
        uint8 ep = uint8((st >> 8) & 0xFF);
        _r(cur < uint8((c >> 20) & 0xF) && (st >> 16) == 0 && ep < 2);
        bytes32 ak = _fk((uint64(1) << 56) | uint64(cur) | (uint64(ep) << 8) | (_msRnd[id] << 16), id, bytes32(m));
        _r(!_bk[ak]);

        uint8 cnt = uint8(st & 0xFF);

        _bk[ak] = true;
        _touch(m);
        cnt = cnt + 1;
        uint64 rd = 0;
        if (cnt >= 2) {
            if (grantAuthority != tag40(0)) _sy(grantAuthority);
            if (_initAuth != tag40(0)) _sy(_initAuth);
            rd = block.timestamp + WEEK_MS;
            _msSnapT[id] = block.timestamp;
            _msSnapP[id] = _effTot();
            _msSnapM[id] = _cm();
        }
        _msS[id] = uint64(cnt) | (uint64(ep) << 8) | (rd << 16);
    }

    function challengeMilestone(uint64 id) external {
        uint64 c = _prC[id];
        uint64 st = _msS[id];
        uint64 rd = st >> 16;
        uint8 ep = uint8((st >> 8) & 0xFF);
        _r(rd > 0 && block.timestamp < rd && ep < 2);
        uint8 cur = uint8((c >> 24) & 0xF);
        bytes32 ck = _fk((uint64(2) << 56) | uint64(cur) | (_msRnd[id] << 16), id, bytes32(msg.sender));
        _r(!_bk[ck]);
        uint64 dn = _msSnapP[id];
        uint64 pw = _capPowAt(_msSnapT[id], dn, _msSnapM[id], msg.sender);
        _r(pw > 0 && dn > 0);
        _bk[ck] = true;
        _touch(msg.sender);
        uint64 nc = _msChW[id] + pw;
        if (nc * 10 >= dn) {
            _msChW[id] = 0;
            if (ep == 0) {
                _msS[id] = uint64(1) << 8;
            } else {
                _msS[id] = uint64(2) << 8;
                _newGov(3, _prApp[id], 0, id, 0);
            }
        } else {
            _msChW[id] = nc;
        }
    }

    function _finMs(uint64 id, uint64 c) internal returns (uint64) {
        _msS[id] = 0;
        _msChW[id] = 0;
        _msSnapT[id] = 0;
        _msSnapP[id] = 0;
        _msSnapM[id] = 0;
        c = c + (uint64(1) << 24);
        _prC[id] = c;
        tag40 rec = _prApp[id];
        uint64 r = _pR[rec];
        uint64 g = ((r >> 16) & 0x3FFF) + 1500;
        if (g > BPS) g = BPS;
        _pR[rec] = (r ^ (((r >> 16) & 0x3FFF) << 16)) | (g << 16);
        return c;
    }

    function claimableGrant(uint64 id) public view returns (uint128) {
        uint64 c = _prC[id];
        uint8 p = uint8(c & 7);
        if (((c >> 3) & 7) != ST_AWARD || p == 0 || p == POOL_SPONSORED) return 0;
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

    /// @notice Confidential grant payout (`PRIVACY-001` / `FIP-115` / `FIP-118` / `PQ-005`).
    ///         The grantee seals a fresh 1,813-byte FIP-118 ML-KEM-1024 output note off-chain for an exact
    ///         `amount <= claimableGrant(id)` using OS CSPRNG randomness and a one-time
    ///         `stealth_pk_hash` (`custody.emitSealedOutput`), guaranteeing the AEAD plaintext value
    ///         matches the on-chain note commitment even while linear vesting advances across blocks.
    function claimGrantVested(uint64 id, uint128 amount, bytes memory sealedEnvelope) external returns (uint128) {
        uint64 c = _prC[id];
        uint8 p = uint8(c & 7);
        tag40 rec = _prApp[id];
        _r(((c >> 3) & 7) == ST_AWARD && p >= 1 && p != POOL_SPONSORED && msg.sender == rec);
        _r(sealedEnvelope.length == 1813);
        bytes memory sp = abi.encodePacked(_pSpk[rec]);
        uint64 i = 0;
        bool eq = true;
        while (i < 32) {
            if (sealedEnvelope[i] != sp[i]) { eq = false; break; }
            i = i + 1;
        }
        _r(!eq);
        uint64 rd = _msS[id] >> 16;
        if (rd > 0 && block.timestamp >= rd) c = _finMs(id, c);
        uint128 d = claimableGrant(id);
        _r(amount > 0 && amount <= d);

        uint128 nc = _prClm[id] + amount;
        _prClm[id] = nc;
        _escrow = _escrow - amount;
        _pClm(p, amount);
        if (nc == _prReq[id]) {
            _prC[id] = _setSt(c, ST_DONE);
            _relSlot(id);
        }
        custody.emitSealedOutput(amount, sealedEnvelope);
        return amount;
    }

    function revokeGrant(uint64 id, bool fs) external { _rba(); _rev(id, fs); }

    function voteRevokeGrant(uint64 id, bool fs) external returns (uint64) {
        uint64 c = _prC[id];
        _r((c & 7) != 0 && ((c >> 3) & 7) == ST_AWARD && _effR(_pR[msg.sender], msg.sender) > 0 && _govAct[msg.sender] < 2);
        _touch(msg.sender);
        return _newGov(4, _prApp[id], fs ? 1 : 0, id, 0);
    }

    function _rev(uint64 id, bool fs) internal {
        uint64 c = _prC[id];
        _r(((c >> 3) & 7) == ST_AWARD);
        uint8 p = uint8(c & 7);
        uint128 u = _prReq[id] - _prClm[id];

        if (p == POOL_SPONSORED) {
            bytes32 stg = _prSc[id]; u = _p4Rec(stg, _scM[stg], ST_REV);
        } else {
            _prC[id] = _setSt(c, ST_REV);
            if (u > 0) { _escrow = _escrow - u; _retP(p, (c >> 28) & 0xFFFF, u); }
            _relSlot(id);
        }

        tag40 rec = _prApp[id];
        uint64 r = _pR[rec];
        if (fs) {
            _pPrevBase[rec] = 0;
            _pR[rec] = (r & 1) | 2; // keep isReg, set fraudSlashed, zero all bps & units
            bytes32 s = _pSpk[rec];
            if (s != bytes32(0)) _spkFl[s] = _spkFl[s] | 2;
            _setTP(rec, 0);
        } else {
            uint64 g = (r >> 16) & 0x3FFF;
            uint64 ng = g > 2500 ? (g - 2500) : 0;
            _pR[rec] = (r ^ (g << 16)) | (ng << 16);
        }
    }

    // =========================================================================
    // 7. Pool 4: Smart Contract Sponsorship & L1 FORT103F Bridge
    // =========================================================================

    function bridgePool4ToL1(bytes32 tg, bytes32 sid, bytes memory spk, bytes memory ssig) external {
        uint64 m = _scM[tg];
        uint64 id = m >> 8;
        uint64 ex = _scExp(id);
        _r((m & 0xFF) == 1 && sid != bytes32(0) && block.timestamp < ex && (msg.sender == _prApp[id] || _ia()));
        _r(spk.length == 1952 && ssig.length == 3309 && sha3(abi.encodePacked("fort:fip103:sponsor-id:v1:", spk)) == sid);
        uint128 rm = _prReq[id] - _prClm[id];
        _r(rm > 0);
        _escrow = _escrow - rm;
        _scM[tg] = 3 | (id << 8);
        _scSid[tg] = sid;
        callContract(_l1(), abi.encodePacked("FORT103F", sid, _prFee[id], _prEp[id], tg, ex, bytes1(0xa0), bytes1(0x07), spk, bytes1(0xed), bytes1(0x0c), ssig), rm);
    }

    function recordSponsoredUsage(bytes32 tg, uint128 d) external {
        _rba();
        uint64 m = _scM[tg];
        uint64 id = m >> 8;
        uint128 ns = _prClm[id] + d;
        _r((m & 3) == 1 && block.timestamp < _scExp(id) && d > 0 && ns <= _prReq[id]);
        _prClm[id] = ns;
        _pClm(POOL_SPONSORED, d);
        _escrow = _escrow - d;
        custody.burn(d);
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
            bytes memory rt = callContract(_l1(), abi.encodePacked("FORT103R", _scSid[tg], tg), 0);
            uint128 lr = abi.decode(rt, (uint128));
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
        if (rm > 0) _retP(POOL_SPONSORED, (c >> 28) & 0xFFFF, rm);
        if (sur > 0) poolAvailable[POOL_SPONSORED] = poolAvailable[POOL_SPONSORED] + sur;
        _relSlot(id);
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
            uint16((r >> 30) & 0x3FFF), uint128(_effR(r, a)), (r & 2) != 0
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

    function isFrozen() external view returns (bool) {
        return sload(FIP1967_FROZEN_SLOT) != bytes32(0);
    }

    function supportsInterface(bytes4 id) external pure returns (bool) {
        return id == 0x80ada41b || id == 0x46495074;
    }

    // =========================================================================
    // Compact Internal Helpers
    // =========================================================================

    function _r(bool ok) internal pure { require(ok, "G"); }
    function _selfSlot() internal pure returns (bytes32) { return sha3("fort:proxy:dao-self:v1:"); }
    function _pendUpdIdSlot() internal pure returns (bytes32) { return sha3("fort:proxy:dao-pend-id:v1:"); }
    function _chkProx(bytes32 ni) internal view {
        _r(ni != bytes32(0) && ni != bytes32(this.address));
        bytes memory r = staticCall(address(ni), abi.encodeWithSelector(IDaoProxiable.proxiableUUID.selector));
        _r(r.length == 32 && abi.decode(r, (bytes32)) == FIP1967_IMPL_SLOT);
    }
    function _l1() internal pure returns (address) { return address(bytes32(0x06e1b3bcad723b6dc1ac0fdd62184577f3996f9c8144bb19e163c2ea8317b627)); }
    function _pullV(uint8 p) internal {
        bytes memory rt = callContract(_l1(), abi.encodePacked("FORT101V", p), 0);
        if (rt.length == 16) poolAvailable[p] = poolAvailable[p] + abi.decode(rt, (uint128));
    }
    function _pClm(uint8 p, uint128 d) internal { _pAlloc[p] = _pAlloc[p] - d; _pClaim[p] = _pClaim[p] + d; }
    function _setSt(uint64 c, uint8 st) internal pure returns (uint64) { return (c ^ (c & 56)) | (uint64(st) << 3); }
    function _ib() internal view returns (bool) { return bootstrapMode && grantAuthority != tag40(0) && block.timestamp < bootstrapSunsetMs; }
    function _ia() internal view returns (bool) { return _ib() && msg.sender == grantAuthority; }
    function _rba() internal view { _r(_ia()); }
    function _fk(uint64 k, uint64 id, bytes32 w) internal pure returns (bytes32) { return sha3(abi.encodePacked(k, id, w)); }
    function _aCap(uint8 p) internal pure returns (uint128) { return p == 1 ? F1M : (p == 2 ? F540K : (p == 3 ? F630K : F180K)); }
    function _qCap(uint8 p) internal view returns (uint128) { uint128 q = _pQCap[p]; return q > 0 ? q : (p == 1 ? F350K : (p == 2 ? F180K : (p == 3 ? F210K : F60K))); }
    function _scExp(uint64 id) internal view returns (uint64) { uint64 s = _prVst[id]; if (s == 0) return 0; uint64 d = _prVest[id]; return s + (d > 0 ? d : QTR_MS); }

    function _ret() internal {
        _r(grantAuthority != tag40(0) && (msg.sender == grantAuthority || block.timestamp >= bootstrapSunsetMs));
        bootstrapMode = false;
        bootstrapSunsetMs = block.timestamp;
        grantAuthority = tag40(0);
        _pendAuth = tag40(0);
        _pEta = 0;
        _pVT = 0;
        _pQAE = 0;
    }

    function _chkGov(uint64 v, uint64 t, uint16 q, uint16 a) internal view {
        uint64 mt = chainId == 4134 ? (7 * DAY_MS) : (3 * DAY_MS);
        _r(v >= DAY_MS && v <= 30 * DAY_MS && t >= mt && t <= 30 * DAY_MS && q >= 1000 && q <= 8000 && a >= 5000 && a <= 9000);
    }

    function _bl(tag40 a, bytes32 d, bool b) internal {
        tag40 c = msg.sender;
        _r(c != tag40(0) && (_ia() || isModerator(c)));
        if (a != tag40(0)) {
            bool im = isModerator(a);
            _r(a != grantAuthority && (!im || _ia()));
            if (b && im && _mod[a] == 1) _mod[a] = 0;
            _bk[_fk(241, 0, bytes32(a))] = b;
            bytes32 s = _pSpk[a];
            if (s != bytes32(0)) {
                uint8 fl = _spkFl[s];
                _spkFl[s] = b ? (fl | 1) : (fl & 254);
            }
        }
        if (d != bytes32(0)) _bk[_fk(240, 0, d)] = b;
    }

    function _setRecv(tag40 m, bytes32 s, bytes memory v, uint32 c) internal {
        _r(v.length == 1568 && s != bytes32(0));
        bytes memory sb = abi.encodePacked(s);
        for (uint64 i = 0; i < 32; i = i + 4) {
            uint32 le = uint32(uint8(sb[i])) | (uint32(uint8(sb[i + 1])) << 8) | (uint32(uint8(sb[i + 2])) << 16) | (uint32(uint8(sb[i + 3])) << 24);
            _r(le < 2130706433);
        }
        // `[DAO-006]` Verify all 1,024 12-bit polynomial coefficients in ML-KEM-1024 viewingEk[0..1536] satisfy < 3329 (FIPS 203 §7.2).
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

    function _noSelf(tag40 m, uint64 id) internal view {
        tag40 rc = _prApp[id];
        bytes32 cs = _pSpk[m];
        _r(m != rc && (cs == bytes32(0) || cs != _pSpk[rc]));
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

    function _effTot() internal view returns (uint64) {
        uint64 cm = _cm();
        if (cm == 0) return _totPow;
        uint64 dv = cm >= 2 ? 20 : 5;
        uint64 n = _qualVoters;
        uint64 cp = _totPow / dv;
        uint64 step = 0;
        while (step < dv) {
            uint64 k = 0;
            uint64 u = 0;
            uint64 i = 0;
            while (i < n) {
                uint64 p = _pTrkPow[_vAt[i]];
                if (p > cp) k = k + 1;
                else u = u + p;
                i = i + 1;
            }
            if (k == 0) return u;
            if (k >= dv) return u + k * cp;
            uint64 ncp = u / (dv - k);
            if (ncp >= cp) return u + k * cp;
            cp = ncp;
            step = step + 1;
        }
        return _totPow;
    }

    function _dec(uint64 bp, uint64 u, uint64 ts) internal pure returns (uint64) {
        if (bp == 0 || ts <= u) return bp;
        uint64 e = ts - u;
        if (e <= QTR_MS) return bp;
        if (e >= QTR_MS * 2) return 0;
        return (bp * ((QTR_MS * 2 - e) / 1000)) / (QTR_MS / 1000);
    }

    function _effR(uint64 r, tag40 a) internal view returns (uint64) {
        if ((r & 2) != 0) return 0;
        return _dec((r >> 44) * ((r >> 2) & 0x3FFF), _pUpdAt[a], block.timestamp);
    }

    function _sy(tag40 a) internal returns (uint64) {
        uint64 e = _effR(_pR[a], a);
        if (e != _pTrkPow[a]) _setTP(a, e);
        return e;
    }

    function _cm() internal view returns (uint64) {
        return _qualVoters >= 20 ? 2 : (_qualVoters >= 5 ? 1 : 0);
    }

    function _apCap(uint64 pw, uint64 tot, uint64 cm) internal pure returns (uint64) {
        if (cm > 0) {
            uint64 cp = tot / (cm >= 2 ? 20 : 5);
            if (pw > cp) pw = cp;
        }
        return pw;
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

    function _mkSnap(uint16 sq, uint16 sa, uint64 stl) internal view returns (uint64) {
        return uint64(sq) | (uint64(sa) << 14) | ((stl / 1000) << 28) | (_cm() << 60);
    }

    function _newGov(uint8 k, tag40 t, uint16 vb, uint64 su, uint16 rb) internal returns (uint64) {
        if (grantAuthority != tag40(0)) _sy(grantAuthority);
        if (_initAuth != tag40(0)) _sy(_initAuth);
        uint64 id = proposalCount + 1;
        proposalCount = id;
        uint64 nt = block.timestamp;
        uint16 sq = quorumBps;
        uint16 sa = approvalBps;
        uint64 stl = timelockMs;
        if (k == 1) {
            if (sq < 5000) sq = 5000;
            if (sa < 7500) sa = 7500;
            if (chainId == 4134 && stl < 30 * DAY_MS) stl = 30 * DAY_MS;
        } else if (k == 5 || k == 6) {
            if (sq < 5000) sq = 5000;
            if (sa < 7500) sa = 7500;
            if (chainId == 4134) {
                if (stl < 30 * DAY_MS) stl = 30 * DAY_MS;
            } else if (chainId == 4314) {
                stl = HOUR_MS;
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
        _prSnapP[id] = _effTot();
        _prSnapC[id] = _mkSnap(sq, sa, stl);
        _govP[id] = uint64(k) | (uint64(vb) << 4) | (uint64(rb) << 18) | (su << 32);
        if (k != 3) {
            _govAct[msg.sender] = _govAct[msg.sender] + 1;
            _govOwn[id] = msg.sender;
        }
        return id;
    }

    function _execGov(uint64 id) internal {
        uint64 c = _prC[id];
        _r((c & 7) == 0 && ((c >> 3) & 7) == ST_QUEUE && block.timestamp >= _prEta[id]);
        _sy(msg.sender);
        _prC[id] = _setSt(c, ST_DONE);
        tag40 ow = _govOwn[id];
        if (ow != tag40(0)) {
            if (_govAct[ow] > 0) _govAct[ow] = _govAct[ow] - 1;
            _govOwn[id] = tag40(0);
        }
        uint64 gp = _govP[id];
        uint8 k = uint8(gp & 15);
        uint16 vb = uint16((gp >> 4) & 0x3FFF);
        uint16 rb = uint16((gp >> 18) & 0x3FFF);
        uint64 su = gp >> 32;
        if (k == 1) _setRep(_prApp[id], vb, su, rb, false);
        else if (k == 2) _mod[_prApp[id]] = vb != 0 ? 2 : 0;
        else if (k == 3) {
            uint64 gc = _prC[su];
            if (((gc >> 3) & 7) == ST_AWARD && ((_msS[su] >> 8) & 0xFF) == 2) _finMs(su, gc);
        } else if (k == 4) {
            uint64 gc = _prC[su];
            if (((gc >> 3) & 7) == ST_AWARD) _rev(su, vb != 0);
        } else if (k == 5) {
            bytes32 ni = bytes32(_prApp[id]);
            _r(sload(FIP1967_IMPL_SLOT) != bytes32(0) && sload(FIP1967_ADMIN_SLOT) == bytes32(this.address) && sload(FIP1967_FROZEN_SLOT) == bytes32(0));
            _chkProx(ni);
            sstore(FIP1967_IMPL_SLOT, ni);
            sstore(FIP1967_TIMELOCK_SLOT, bytes32(0));
            sstore(_pendUpdIdSlot(), bytes32(0));
            emit Upgraded(ni);
        } else if (k == 6) {
            bytes32 cur = sload(FIP1967_IMPL_SLOT);
            _r(cur != bytes32(0) && sload(FIP1967_ADMIN_SLOT) == bytes32(this.address) && sload(FIP1967_FROZEN_SLOT) == bytes32(0));
            sstore(FIP1967_FROZEN_SLOT, bytes32(uint256(1)));
            sstore(FIP1967_TIMELOCK_SLOT, bytes32(0));
            sstore(_pendUpdIdSlot(), bytes32(0));
            emit ImplementationFrozen(cur);
        }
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
            if (nt > ua) {
                uint64 q = (nt - ua) / QTR_MS;
                if (q >= 1) _pUpdAt[a] = ua + q * QTR_MS;
            }
        }
        _setTP(a, np);
        return true;
    }

    function _capPowAt(uint64 st, uint64 snp, uint64 cm, tag40 v) internal view returns (uint64) {
        uint64 r = _pR[v];
        if ((r & 2) != 0) return 0;
        uint64 pw = _dec((r >> 44) * ((r >> 2) & 0x3FFF), _pUpdAt[v], st);
        if (_pChgAt[v] > st && _pPrevBase[v] < pw) pw = _pPrevBase[v];
        return pw == 0 ? 0 : _apCap(pw, snp, cm);
    }

    function _capPow(uint64 id, tag40 v) internal view returns (uint64) {
        return _capPowAt(_prCrt[id], _prSnapP[id], _prSnapC[id] >> 60, v);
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

    function _retP(uint8 p, uint64 aw, uint128 a) internal {
        _pAlloc[p] = _pAlloc[p] - a;
        poolAvailable[p] = poolAvailable[p] + a;
        uint128 w = _pBkt[p][aw];
        _pBkt[p][aw] = w > a ? (w - a) : 0;
    }

    function _relSlot(uint64 id) internal {
        if ((_prC[id] & 7) == 0) {
            tag40 ow = _govOwn[id];
            if (ow != tag40(0)) {
                if (_govAct[ow] > 0) _govAct[ow] = _govAct[ow] - 1;
                _govOwn[id] = tag40(0);
            }
            uint64 gp = _govP[id];
            uint8 gk = uint8(gp & 15);
            if (gk == 3) {
                uint64 sid = gp >> 32;
                _msS[sid] = 0;
                _msChW[sid] = 0;
                _msSnapT[sid] = 0;
                _msSnapP[sid] = 0;
                _msSnapM[sid] = 0;
                _msRnd[sid] = _msRnd[sid] + 1;
            } else if (gk == 5 && sload(_pendUpdIdSlot()) == bytes32(uint256(id))) {
                sstore(FIP1967_TIMELOCK_SLOT, bytes32(0));
                sstore(_pendUpdIdSlot(), bytes32(0));
            }
            return;
        }
        bytes32 s = _pSpk[_prApp[id]];
        uint8 fl = _spkFl[s];
        if (s != bytes32(0) && fl >= 4) _spkFl[s] = fl - 4;
    }

}
