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
        emit OwnerRecovered(prev, next);
        return true;
    }
}
