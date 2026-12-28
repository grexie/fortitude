// SPDX-License-Identifier: MIT
pragma forlica ^0.1.0;

/// @title FIP-4337 Post-Quantum Account Abstraction Reference Account
/// @notice Smart account governed by a WebAuthn PRF v1 derived owner `callerTag` with
///         replay-protected nonces, time-bounded target-scoped session keys, timelocked
///         guardian recovery, and native `FIP-103` paymaster compatibility.
interface IFIP4337Account {
    event SessionKeyGranted(tag32 indexed sessionKey, bytes32 indexed target, uint64 expiryBlock);
    event SessionKeyRevoked(tag32 indexed sessionKey);
    event Executed(bytes32 indexed target, uint64 nonce, bytes32 callDigest);
    event RecoveryProposed(tag32 indexed newOwner, uint64 activateBlock);
    event OwnerRecovered(tag32 indexed previousOwner, tag32 indexed newOwner);

    function owner() external view returns (tag32);
    function guardian() external view returns (tag32);
    function nonce() external view returns (uint64);
    function sessionExpiry(tag32 sessionKey) external view returns (uint64);
    function grantSessionKey(tag32 sessionKey, bytes32 allowedTarget, uint64 durationBlocks) external returns (bool);
    function revokeSessionKey(tag32 sessionKey) external returns (bool);
    function executeDelegate(bytes32 target, bytes memory payload, uint64 expectedNonce) external returns (bytes memory);
    function executeCall(tag32 target, bytes memory payload, uint128 value, uint64 expectedNonce) external returns (bytes memory);
    function validateUserOp(tag32 signer, tag32 target, uint64 expectedNonce) external returns (bool);
    function proposeRecovery(tag32 newOwner, uint64 delayBlocks) external returns (uint64);
    function finalizeRecovery() external returns (bool);
    function cancelRecovery() external returns (bool);
}

contract AAAccount is IFIP4337Account {
    tag32 public owner;
    tag32 public guardian;
    uint64 public nonce;
    tag32 public pendingOwner;
    uint64 public recoveryActivateBlock;
    uint64 public sessionEpoch;
    tag32 public entryPoint;
    bytes32 public ownerPkHash;

    mapping(tag32 => uint64) public sessionExpiry;
    mapping(tag32 => bytes32) public sessionTarget;
    mapping(tag32 => uint64) public sessionKeyEpoch;

    constructor(tag32 initialOwner, tag32 initialGuardian) {
        require(initialOwner != tag32(0), "AA: zero owner");
        owner = initialOwner;
        guardian = initialGuardian;
        nonce = 0;
        sessionEpoch = 1;
    }

    function grantSessionKey(tag32 sessionKey, bytes32 allowedTarget, uint64 durationBlocks) external returns (bool) {
        require(msg.sender == owner, "AA: only owner");
        require(sessionKey != tag32(0), "AA: zero session key");
        require(allowedTarget != bytes32(0), "AA: zero target");
        // `[CONTRACT-H03]` Prevent session keys from self-targeting the account (which could call admin methods).
        require(allowedTarget != bytes32(this.address), "AA: cannot target self");
        require(durationBlocks > 0, "AA: zero duration");
        uint64 expiry = block.number + durationBlocks;
        sessionExpiry[sessionKey] = expiry;
        sessionTarget[sessionKey] = allowedTarget;
        sessionKeyEpoch[sessionKey] = sessionEpoch;
        emit SessionKeyGranted(sessionKey, allowedTarget, expiry);
        return true;
    }

    function revokeSessionKey(tag32 sessionKey) external returns (bool) {
        require(msg.sender == owner, "AA: only owner");
        sessionExpiry[sessionKey] = 0;
        sessionTarget[sessionKey] = bytes32(0);
        sessionKeyEpoch[sessionKey] = 0;
        emit SessionKeyRevoked(sessionKey);
        return true;
    }

    /// `[AA-C01]` Restrict raw `delegatecall` strictly to `owner` (never session keys!) so a
    /// restricted session key cannot overwrite `owner`/`guardian`/`sessionEpoch` storage slots.
    function executeDelegate(bytes32 target, bytes memory payload, uint64 expectedNonce) external returns (bytes memory) {
        require(target != bytes32(0), "AA: zero target");
        require(expectedNonce == nonce, "AA: invalid nonce");
        require(msg.sender == owner, "AA: only owner may delegatecall");
        nonce = nonce + 1;
        bytes memory res = delegatecall(target, payload);
        emit Executed(target, expectedNonce, sha3(payload));
        return res;
    }

    function setGuardian(tag32 nextGuardian) external returns (bool) {
        require(msg.sender == owner, "AA: only owner");
        guardian = nextGuardian;
        return true;
    }

    function setEntryPoint(tag32 ep) external returns (bool) {
        require(msg.sender == owner, "AA: only owner");
        entryPoint = ep;
        return true;
    }

    /// `[CRIT-1]` Register an ML-DSA-65 owner public-key hash for bundler-compatible `handleSignedOp`
    /// verification independent of Fortitude's contract-scoped `caller_tag`.
    function setOwnerPkHash(bytes32 pkHash) external returns (bool) {
        require(msg.sender == owner, "AA: only owner");
        require(pkHash != bytes32(0), "AA: zero pkHash");
        ownerPkHash = pkHash;
        return true;
    }

    /// `[CONTRACT-H03]` Allow funding the smart account via FIP-115 Mode A custody.
    function receiveCustody() external payable returns (uint128) {
        uint128 received = custody.accept();
        require(received > 0, "AA: zero deposit");
        return received;
    }

    /// `[CONTRACT-C01]` Checks owner or active target-scoped session key ONLY (never `entryPoint`).
    function _isAuthorizedSigner(tag32 signer, tag32 target) internal view returns (bool) {
        if (signer == owner) {
            return true;
        }
        if (sessionKeyEpoch[signer] == sessionEpoch
            && sessionExpiry[signer] >= block.number
            && sessionTarget[signer] == bytes32(target))
        {
            return true;
        }
        return false;
    }

    /// Protocol V13 (`FIP-114` Level 3): Scoped cross-contract `call-contract` execution for
    /// `owner`, configured `FIP-4337` `entryPoint` (with pre-validated nonce), or an active
    /// target-scoped session key!
    function executeCall(tag32 target, bytes memory payload, uint128 value, uint64 expectedNonce) external returns (bytes memory) {
        require(target != tag32(0), "AA: zero target");
        if (entryPoint != tag32(0) && msg.sender == entryPoint) {
            // `[CONTRACT-H01]` Nonce was already consumed in `validateUserOp` before `try/catch`.
            require(expectedNonce + 1 == nonce, "AA: nonce not validated");
        } else {
            require(expectedNonce == nonce, "AA: invalid nonce");
            require(_isAuthorizedSigner(msg.sender, target), "AA: unauthorized caller or target");
            nonce = nonce + 1;
        }
        bytes memory res = callContract(target, payload, value);
        emit Executed(bytes32(target), expectedNonce, sha3(payload));
        return res;
    }

    /// `FIP-4337` EntryPoint validation hook: verifies signer (owner or active target-scoped session key)
    /// and atomically consumes `nonce` BEFORE `EntryPoint` enters `try/catch` (`[CONTRACT-H01]`).
    function validateUserOp(tag32 signer, tag32 target, uint64 expectedNonce) external returns (bool) {
        require(entryPoint != tag32(0) && msg.sender == entryPoint, "AA: only entryPoint");
        if (expectedNonce != nonce) {
            return false;
        }
        if (!_isAuthorizedSigner(signer, target)) {
            return false;
        }
        nonce = nonce + 1;
        return true;
    }

    /// `[CRIT-1]` Bundler-compatible `FIP-4337` ML-DSA-65 UserOp validation hook.
    /// Verifies `sha3(ownerPk) == ownerPkHash`, `block.number <= deadline`, and a domain-separated
    /// ML-DSA-65 signature bound to `(entryPoint, this.address, target, callDigest, expectedNonce, deadline)`.
    function validateSignedUserOp(
        bytes memory ownerPk,
        bytes memory sig,
        tag32 target,
        bytes32 callDigest,
        uint64 expectedNonce,
        uint64 deadline
    ) external returns (bool) {
        require(entryPoint != tag32(0) && msg.sender == entryPoint, "AA: only entryPoint");
        if (ownerPkHash == bytes32(0) || expectedNonce != nonce || block.number > deadline) {
            return false;
        }
        if (ownerPk.length != 1952 || sig.length != 3309) {
            return false;
        }
        if (sha3(ownerPk) != ownerPkHash) {
            return false;
        }
        bytes32 opHash = sha3(abi.encode(
            "fort:fip4337:userop:v1",
            entryPoint,
            this.address,
            target,
            callDigest,
            expectedNonce,
            deadline
        ));
        if (!crypto.verifyMlDsa65(ownerPk, abi.encode(opHash), sig)) {
            return false;
        }
        nonce = nonce + 1;
        return true;
    }

    /// `[AA-H01]` Enforce minimum 24h recovery timelock (288,000 blocks at 300ms/block).
    function proposeRecovery(tag32 newOwner, uint64 delayBlocks) external returns (uint64) {
        require(guardian != tag32(0) && msg.sender == guardian, "AA: only guardian");
        require(newOwner != tag32(0), "AA: zero new owner");
        require(delayBlocks >= 288000, "AA: delay below 24h minimum");
        uint64 activateAt = block.number + delayBlocks;
        pendingOwner = newOwner;
        recoveryActivateBlock = activateAt;
        emit RecoveryProposed(newOwner, activateAt);
        return activateAt;
    }

    function cancelRecovery() external returns (bool) {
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
        // `[CONTRACT-H03]` Clear compromised/stale EntryPoint upon owner recovery.
        entryPoint = tag32(0);
        emit OwnerRecovered(prev, next);
        return true;
    }
}
