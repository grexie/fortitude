// SPDX-License-Identifier: MIT
pragma forlica ^0.8.0;

/// @title Minimal FIP-4337 Smart Account Interface called by EntryPoint
interface IAAAccount {
    function validateUserOp(tag32 signer, tag32 target, uint64 expectedNonce) external returns (bool);
    function validateSignedUserOp(bytes memory ownerPk, bytes memory sig, tag32 target, bytes32 callDigest, uint64 expectedNonce, uint64 deadline) external returns (bool);
    function executeCall(tag32 target, bytes memory payload, uint128 value, uint64 expectedNonce) external returns (bytes memory);
}

/// @title FIP-4337 EntryPoint (`v0.8.0`, Protocol V13)
/// @notice Coordinates post-quantum Account Abstraction UserOperations over `FIP-114` Level 3
///         cross-contract calls with isolated `try`/`catch` execution, replay protection, and
///         optional `FIP-115` paymaster deposit accounting.
contract EntryPoint {
    struct UserOperation {
        tag32 sender;
        tag32 signer;
        tag32 target;
        uint64 nonce;
        uint128 callValue;
        uint128 maxFee;
        bytes callData;
    }

    event UserOperationEvent(tag32 indexed sender, tag32 indexed target, uint64 nonce, bool success);
    event UserOperationReverted(tag32 indexed sender, uint64 nonce, string reason);
    event Deposited(tag32 indexed account, uint128 amount);
    event Withdrawn(tag32 indexed account, uint128 amount, bytes32 noteCommitment);

    mapping(tag32 => uint128) public deposits;
    uint64 public totalOpsHandled;

    /// Credit paymaster/account fee sponsorship deposit via FIP-115 host custody (`accept-custody()`).
    function depositTo(tag32 account) external payable returns (uint128) {
        require(account != tag32(0), "EP: zero account");
        uint128 received = custody.accept();
        require(received > 0, "EP: zero deposit");
        deposits[account] += received;
        emit Deposited(account, received);
        return deposits[account];
    }

    /// `[CONTRACT-H02]` Withdraw credited FIP-115 sponsorship balance to a shielded note owned by `msg.sender`.
    function withdrawTo(bytes memory recipientEk, bytes32 recipientSpendPk, uint128 amount) external returns (bytes32) {
        require(amount > 0, "EP: zero withdraw");
        require(deposits[msg.sender] >= amount, "EP: insufficient deposit");
        deposits[msg.sender] -= amount;
        bytes32 cm = emitShieldedOutput(recipientEk, recipientSpendPk, amount, "");
        emit Withdrawn(msg.sender, amount, cm);
        return cm;
    }

    /// Validates and executes a single UserOperation via typed `IAAAccount(sender)` cross-contract calls.
    /// Reverts if validation fails; catches execution reverts cleanly via `try`/`catch` so the account
    /// nonce (already consumed during `validateUserOp`) stays consumed and the event is logged cleanly.
    function handleOp(
        tag32 sender,
        tag32 signer,
        tag32 target,
        uint64 opNonce,
        uint128 callValue,
        bytes memory callData
    ) external returns (bool) {
        // `[CONTRACT-C01]` Authenticate caller against claimed `signer` so third parties cannot spoof
        // an account owner or session key through `EntryPoint`.
        require(msg.sender == signer, "EP: unauthorized signer");
        UserOperation memory op = UserOperation({
            sender: sender,
            signer: signer,
            target: target,
            nonce: opNonce,
            callValue: callValue,
            maxFee: 0,
            callData: callData
        });
        require(op.sender != tag32(0) && op.target != tag32(0), "EP: zero address");
        bool valid = IAAAccount(op.sender).validateUserOp(op.signer, op.target, op.nonce);
        require(valid, "EP: AA validation failed");

        totalOpsHandled += 1;
        try IAAAccount(op.sender).executeCall(op.target, op.callData, op.callValue, op.nonce) returns (bytes memory out) {
            // `out` intentionally captured to prove full return-bytes decoding inside try/catch
            require(out.length >= 0, "EP: unreachable");
            emit UserOperationEvent(op.sender, op.target, op.nonce, true);
            return true;
        } catch Error(string memory reason) {
            emit UserOperationReverted(op.sender, op.nonce, reason);
            emit UserOperationEvent(op.sender, op.target, op.nonce, false);
            return false;
        }
    }

    /// @notice `[CRIT-1]` Permissionless bundler-compatible UserOperation entry point.
    /// @dev Authenticates the operation via ML-DSA-65 signature verification inside `AAAccount.validateSignedUserOp`
    ///      (independent of Fortitude's contract-scoped `caller_tag`), allowing any third-party bundler or
    ///      paymaster to submit signed UserOperations on behalf of `sender`.
    function handleSignedOp(
        tag32 sender,
        bytes memory ownerPk,
        bytes memory sig,
        tag32 target,
        uint64 opNonce,
        uint64 deadline,
        uint128 callValue,
        bytes memory callData
    ) external returns (bool) {
        require(sender != tag32(0) && target != tag32(0), "EP: zero address");
        bool valid = IAAAccount(sender).validateSignedUserOp(
            ownerPk,
            sig,
            target,
            sha3(callData),
            opNonce,
            deadline
        );
        require(valid, "EP: signed AA validation failed");

        totalOpsHandled += 1;
        try IAAAccount(sender).executeCall(target, callData, callValue, opNonce) returns (bytes memory out) {
            require(out.length >= 0, "EP: unreachable");
            emit UserOperationEvent(sender, target, opNonce, true);
            return true;
        } catch Error(string memory reason) {
            emit UserOperationReverted(sender, opNonce, reason);
            emit UserOperationEvent(sender, target, opNonce, false);
            return false;
        }
    }
}
