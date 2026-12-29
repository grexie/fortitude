// SPDX-License-Identifier: MIT
pragma forlica ^0.8.0;

/// @title FIP-4337 Post-Quantum Account Abstraction Reference Account
/// @notice Smart account governed by a WebAuthn PRF v1 derived owner `callerTag` (or ML-DSA-65
///         `ownerPkHash` for permissionless `EntryPoint.handleSignedOp` bundling) with:
///         - Chain- and genesis-bound signed UserOp digests covering `callValue`, `target`,
///           `callDigest`, `nonce`, and `deadline` (`Grok FRC-001` / `Adv FRC-004`),
///         - Target-, selector-, and value-capped session keys (`Grok FRC-002`),
///         - Timelocked guardian recovery that atomically revokes `sessionEpoch`, `entryPoint`,
///           `_pendingOpDigest`, AND `ownerPkHash` (`Grok FRC-002`),
///         - Native `FIP-103` paymaster and `FIP-115` custody compatibility.
interface IFIP4337Account {
    event SessionKeyGranted(tag32 indexed sessionKey, bytes32 indexed target, bytes4 allowedSelector, uint128 maxValue, uint64 expiryBlock);
    event SessionKeyRevoked(tag32 indexed sessionKey);
    event Executed(bytes32 indexed target, uint64 nonce, bytes32 callDigest);
    event RecoveryProposed(tag32 indexed newOwner, uint64 activateBlock);
    event OwnerRecovered(tag32 indexed previousOwner, tag32 indexed newOwner);

    function owner() external view returns (tag32);
    function guardian() external view returns (tag32);
    function chainId() external view returns (uint64);
    function genesisHash() external view returns (bytes32);
    function nonce() external view returns (uint64);
    function sessionExpiry(tag32 sessionKey) external view returns (uint64);
    function grantSessionKey(tag32 sessionKey, bytes32 allowedTarget, uint64 durationBlocks) external returns (bool);
    function grantScopedSessionKey(tag32 sessionKey, bytes32 allowedTarget, bytes4 allowedSelector, uint128 maxValue, uint64 durationBlocks) external returns (bool);
    function revokeSessionKey(tag32 sessionKey) external returns (bool);
    function executeDelegate(bytes32 target, bytes memory payload, uint64 expectedNonce) external returns (bytes memory);
    function executeCall(tag32 target, bytes memory payload, uint128 value, uint64 expectedNonce) external returns (bytes memory);
    function validateUserOp(tag32 signer, tag32 target, uint128 callValue, bytes32 callDigest, bytes4 callSelector, uint64 expectedNonce) external returns (bool);
    function validateSignedUserOp(bytes memory ownerPk, bytes memory sig, tag32 target, uint128 callValue, bytes32 callDigest, uint64 expectedNonce, uint64 deadline) external returns (bool);
    function proposeRecovery(tag32 newOwner, uint64 delayBlocks) external returns (uint64);
    function finalizeRecovery() external returns (bool);
    function cancelRecovery() external returns (bool);
}

contract AAAccount is IFIP4337Account {
    tag32 public owner;
    tag32 public guardian;
    uint64 public chainId;
    bytes32 public genesisHash;
    uint64 public nonce;
    tag32 public pendingOwner;
    uint64 public recoveryActivateBlock;
    uint64 public sessionEpoch;
    tag32 public entryPoint;
    bytes32 public ownerPkHash;
    bytes32 private _pendingOpDigest;

    mapping(tag32 => uint64) public sessionExpiry;
    mapping(tag32 => bytes32) public sessionTarget;
    mapping(tag32 => uint64) public sessionKeyEpoch;
    mapping(tag32 => bytes4) public sessionSelector;
    mapping(tag32 => uint128) public sessionMaxValue;

    constructor(tag32 initialOwner, tag32 initialGuardian, uint64 _chainId, bytes32 _genesisHash) {
        require(initialOwner != tag32(0), "AA: zero owner");
        require(_chainId > 0, "AA: zero chainId");
        require(_genesisHash != bytes32(0), "AA: zero genesisHash");
        owner = initialOwner;
        guardian = initialGuardian;
        chainId = _chainId;
        genesisHash = _genesisHash;
        nonce = 0;
        sessionEpoch = 1;
    }

    function _requireOwner() internal view {
        require(msg.sender != tag32(0) && msg.sender == owner, "AA: only owner");
    }

    function _extractSelector(bytes memory data) internal pure returns (bytes4) {
        if (data.length < 4) {
            return bytes4(0);
        }
        uint32 s = (uint32(uint8(data[0])) << 24)
            | (uint32(uint8(data[1])) << 16)
            | (uint32(uint8(data[2])) << 8)
            | uint32(uint8(data[3]));
        return bytes4(s);
    }

    /// @notice Grants a zero-value (`maxValue = 0`) target-scoped session key.
    function grantSessionKey(tag32 sessionKey, bytes32 allowedTarget, uint64 durationBlocks) external returns (bool) {
        return _grantSessionKey(sessionKey, allowedTarget, bytes4(0), 0, durationBlocks);
    }

    /// @notice Grants a target-, selector-, and native-FORT value-capped session key (`Grok FRC-002`).
    function grantScopedSessionKey(
        tag32 sessionKey,
        bytes32 allowedTarget,
        bytes4 allowedSelector,
        uint128 maxValue,
        uint64 durationBlocks
    ) external returns (bool) {
        return _grantSessionKey(sessionKey, allowedTarget, allowedSelector, maxValue, durationBlocks);
    }

    function _grantSessionKey(
        tag32 sessionKey,
        bytes32 allowedTarget,
        bytes4 allowedSelector,
        uint128 maxValue,
        uint64 durationBlocks
    ) internal returns (bool) {
        _requireOwner();
        require(sessionKey != tag32(0), "AA: zero session key");
        require(allowedTarget != bytes32(0), "AA: zero target");
        // `[CONTRACT-H03]` Prevent session keys from self-targeting the account (which could call admin methods).
        require(allowedTarget != bytes32(this.address), "AA: cannot target self");
        require(durationBlocks > 0, "AA: zero duration");
        uint64 expiry = block.number + durationBlocks;
        sessionExpiry[sessionKey] = expiry;
        sessionTarget[sessionKey] = allowedTarget;
        sessionKeyEpoch[sessionKey] = sessionEpoch;
        sessionSelector[sessionKey] = allowedSelector;
        sessionMaxValue[sessionKey] = maxValue;
        emit SessionKeyGranted(sessionKey, allowedTarget, allowedSelector, maxValue, expiry);
        return true;
    }

    function revokeSessionKey(tag32 sessionKey) external returns (bool) {
        _requireOwner();
        sessionExpiry[sessionKey] = 0;
        sessionTarget[sessionKey] = bytes32(0);
        sessionKeyEpoch[sessionKey] = 0;
        sessionSelector[sessionKey] = bytes4(0);
        sessionMaxValue[sessionKey] = 0;
        emit SessionKeyRevoked(sessionKey);
        return true;
    }

    /// `[AA-C01]` Restrict raw `delegatecall` strictly to `owner` (never session keys!) so a
    /// restricted session key cannot overwrite `owner`/`guardian`/`sessionEpoch` storage slots.
    function executeDelegate(bytes32 target, bytes memory payload, uint64 expectedNonce) external returns (bytes memory) {
        _requireOwner();
        require(target != bytes32(0), "AA: zero target");
        require(expectedNonce == nonce, "AA: invalid nonce");
        nonce = nonce + 1;
        bytes memory res = delegatecall(target, payload);
        emit Executed(target, expectedNonce, sha3(payload));
        return res;
    }

    function setGuardian(tag32 nextGuardian) external returns (bool) {
        _requireOwner();
        guardian = nextGuardian;
        return true;
    }

    function setEntryPoint(tag32 ep) external returns (bool) {
        _requireOwner();
        entryPoint = ep;
        return true;
    }

    /// `[CRIT-1]` Register an ML-DSA-65 owner public-key hash for bundler-compatible `handleSignedOp`
    /// verification independent of Fortitude's contract-scoped `caller_tag`.
    function setOwnerPkHash(bytes32 pkHash) external returns (bool) {
        _requireOwner();
        require(pkHash != bytes32(0), "AA: zero pkHash");
        ownerPkHash = pkHash;
        return true;
    }

    /// @notice Explicitly revoke the ML-DSA-65 signing key without triggering guardian recovery.
    function clearOwnerPkHash() external returns (bool) {
        _requireOwner();
        ownerPkHash = bytes32(0);
        return true;
    }

    /// `[CONTRACT-H03]` Allow funding the smart account via FIP-115 Mode A custody.
    function receiveCustody() external payable returns (uint128) {
        uint128 received = custody.accept();
        require(received > 0, "AA: zero deposit");
        return received;
    }

    /// `[CONTRACT-C01]` Checks non-zero owner or active target-/selector-/value-scoped session key ONLY.
    function _isAuthorizedSigner(tag32 signer, tag32 target, uint128 value, bytes4 selector) internal view returns (bool) {
        if (signer == tag32(0)) {
            return false;
        }
        if (signer == owner) {
            return true;
        }
        if (sessionKeyEpoch[signer] == sessionEpoch
            && sessionExpiry[signer] >= block.number
            && sessionTarget[signer] == bytes32(target))
        {
            if (value > sessionMaxValue[signer]) {
                return false;
            }
            bytes4 allowedSel = sessionSelector[signer];
            if (allowedSel != bytes4(0) && selector != allowedSel) {
                return false;
            }
            return true;
        }
        return false;
    }

    /// Protocol V13 (`FIP-114` Level 3): Scoped cross-contract `call-contract` execution for
    /// `owner`, configured `FIP-4337` `entryPoint` (with pre-validated op digest & nonce), or an
    /// active target-/selector-/value-scoped session key.
    function executeCall(tag32 target, bytes memory payload, uint128 value, uint64 expectedNonce) external returns (bytes memory) {
        require(msg.sender != tag32(0), "AA: zero caller");
        require(target != tag32(0), "AA: zero target");
        bytes32 callDigest = sha3(payload);
        if (entryPoint != tag32(0) && msg.sender == entryPoint) {
            // `[CONTRACT-H01]` Nonce & full op digest were already validated in `validate*` before `try/catch`.
            require(expectedNonce + 1 == nonce, "AA: nonce not validated");
            bytes32 expectedDigest = sha3(abi.encode(target, value, callDigest, expectedNonce));
            require(_pendingOpDigest != bytes32(0) && _pendingOpDigest == expectedDigest, "AA: op digest mismatch");
            _pendingOpDigest = bytes32(0);
        } else {
            require(expectedNonce == nonce, "AA: invalid nonce");
            bytes4 sel = _extractSelector(payload);
            require(_isAuthorizedSigner(msg.sender, target, value, sel), "AA: unauthorized caller or target");
            nonce = nonce + 1;
        }
        bytes memory res = callContract(target, payload, value);
        emit Executed(bytes32(target), expectedNonce, callDigest);
        return res;
    }

    /// `FIP-4337` EntryPoint validation hook for contract-address signers (`msg.sender` invariant across
    /// contracts). Atomically pins `(target, callValue, callDigest, expectedNonce)` and consumes `nonce`
    /// BEFORE `EntryPoint` enters `try/catch`. EOA wallets with contract-scoped caller tags MUST use
    /// `validateSignedUserOp` via `EntryPoint.handleSignedOp` or call `executeCall` directly.
    function validateUserOp(
        tag32 signer,
        tag32 target,
        uint128 callValue,
        bytes32 callDigest,
        bytes4 callSelector,
        uint64 expectedNonce
    ) external returns (bool) {
        require(msg.sender != tag32(0) && entryPoint != tag32(0) && msg.sender == entryPoint, "AA: only entryPoint");
        if (target == tag32(0) || expectedNonce != nonce) {
            return false;
        }
        if (!_isAuthorizedSigner(signer, target, callValue, callSelector)) {
            return false;
        }
        _pendingOpDigest = sha3(abi.encode(target, callValue, callDigest, expectedNonce));
        nonce = nonce + 1;
        return true;
    }

    /// `[Grok FRC-001 / Adv FRC-004 / PQ-001]` Bundler-compatible `FIP-4337` ML-DSA-65 UserOp validation hook.
    /// Enforces `deadline > 0 && block.number <= deadline`, verifies `sha3(ownerPk) == ownerPkHash`,
    /// and verifies a packed domain-separated ML-DSA-65 signature (`specs/FIP-4337.md` §2) binding EVERY
    /// execution field:
    /// `sha3(abi.encodePacked("fort:fip4337:userop:v2", chainId, genesisHash, entryPoint, this.address, target, callValue, callDigest, expectedNonce, deadline))`.
    function validateSignedUserOp(
        bytes memory ownerPk,
        bytes memory sig,
        tag32 target,
        uint128 callValue,
        bytes32 callDigest,
        uint64 expectedNonce,
        uint64 deadline
    ) external returns (bool) {
        require(msg.sender != tag32(0) && entryPoint != tag32(0) && msg.sender == entryPoint, "AA: only entryPoint");
        require(deadline > 0 && block.number <= deadline, "AA: invalid or expired deadline");
        if (ownerPkHash == bytes32(0) || target == tag32(0) || expectedNonce != nonce) {
            return false;
        }
        if (ownerPk.length != 1952 || sig.length != 3309) {
            return false;
        }
        if (sha3(ownerPk) != ownerPkHash) {
            return false;
        }
        bytes32 opHash = sha3(abi.encodePacked(
            "fort:fip4337:userop:v2",
            chainId,
            genesisHash,
            entryPoint,
            this.address,
            target,
            callValue,
            callDigest,
            expectedNonce,
            deadline
        ));
        if (!crypto.verifyMlDsa65(ownerPk, abi.encodePacked(opHash), sig)) {
            return false;
        }
        _pendingOpDigest = sha3(abi.encode(target, callValue, callDigest, expectedNonce));
        nonce = nonce + 1;
        return true;
    }

    /// `[AA-H01]` Enforce minimum 24h recovery timelock (288,000 blocks at 300ms/block).
    function proposeRecovery(tag32 newOwner, uint64 delayBlocks) external returns (uint64) {
        require(msg.sender != tag32(0) && guardian != tag32(0) && msg.sender == guardian, "AA: only guardian");
        require(newOwner != tag32(0), "AA: zero new owner");
        require(delayBlocks >= 288000, "AA: delay below 24h minimum");
        uint64 activateAt = block.number + delayBlocks;
        pendingOwner = newOwner;
        recoveryActivateBlock = activateAt;
        emit RecoveryProposed(newOwner, activateAt);
        return activateAt;
    }

    function cancelRecovery() external returns (bool) {
        require(msg.sender != tag32(0), "AA: zero caller");
        require(msg.sender == owner || (guardian != tag32(0) && msg.sender == guardian), "AA: unauthorized");
        pendingOwner = tag32(0);
        recoveryActivateBlock = 0;
        return true;
    }

    function finalizeRecovery() external returns (bool) {
        require(pendingOwner != tag32(0), "AA: no pending recovery");
        require(block.number >= recoveryActivateBlock, "AA: recovery timelock active");
        tag32 prev = owner;
        tag32 next = pendingOwner;
        owner = next;
        pendingOwner = tag32(0);
        recoveryActivateBlock = 0;
        sessionEpoch = sessionEpoch + 1;
        // `[Grok FRC-002 / CONTRACT-H03]` Clear stale EntryPoint, pending op digest, AND compromised ownerPkHash!
        entryPoint = tag32(0);
        ownerPkHash = bytes32(0);
        _pendingOpDigest = bytes32(0);
        emit OwnerRecovered(prev, next);
        return true;
    }
}
