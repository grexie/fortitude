// SPDX-License-Identifier: MIT
pragma forlica ^0.8.0;

/// @title Minimal FIP-4337 Smart Account Interface called by EntryPoint
interface IAAAccount {
    function validateUserOp(
        tag32 signer,
        tag32 target,
        uint128 callValue,
        bytes32 callDigest,
        bytes4 callSelector,
        uint64 expectedNonce
    ) external returns (bool);

    function validateSignedUserOp(
        bytes memory ownerPk,
        bytes memory sig,
        tag32 target,
        uint128 callValue,
        bytes32 callDigest,
        uint64 expectedNonce,
        uint64 deadline
    ) external returns (bool);

    function executeCall(
        tag32 target,
        bytes memory payload,
        uint128 value,
        uint64 expectedNonce
    ) external returns (bytes memory);
}

/// @title FIP-4337 EntryPoint (`v0.8.7`, Protocol V13+)
/// @notice Coordinates post-quantum Account Abstraction UserOperations over `FIP-114` Level 3
///         cross-contract calls with isolated `try`/`catch` execution, full `callValue` + chain
///         signature binding, and confidential `FIP-115` `custody.emitSealedOutput` withdrawals.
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

    /// Credit paymaster/account fee sponsorship deposit via FIP-115 host custody (`accept-custody()`).
    function depositTo(tag32 account) external payable returns (uint128) {
        require(account != tag32(0), "EP: zero account");
        uint128 received = custody.accept();
        require(received > 0, "EP: zero deposit");
        deposits[account] += received;
        emit Deposited(account, received);
        return deposits[account];
    }

    /// @notice Withdraws credited FIP-115 sponsorship balance to a confidential caller-sealed note
    ///         via `custody.emitSealedOutput` (`Adv FRC-004` / `PRIVACY-001`), keeping recipient
    ///         keys and memo hidden from observers who know the recipient's public key.
    /// @param amount Exact native FORT base units to withdraw (MUST match `sealedEnvelope` note value).
    /// @param sealedEnvelope Canonical 1,813-byte FIP-115 / FIP-118 sealed note envelope
    ///        (`stealth_pk_hash[32] || blinding[32] || kem_alg[1]=0x02 || kem_ct[1568] || aead_ct[180]`).
    function withdrawTo(uint128 amount, bytes memory sealedEnvelope) external returns (bytes32) {
        require(msg.sender != tag32(0), "EP: zero caller");
        require(amount > 0, "EP: zero withdraw");
        require(deposits[msg.sender] >= amount, "EP: insufficient deposit");
        deposits[msg.sender] -= amount;
        bytes32 cm = custody.emitSealedOutput(amount, sealedEnvelope);
        emit Withdrawn(msg.sender, amount, cm);
        return cm;
    }

    /// @notice Validates and executes a single UserOperation from a **contract-address signer**
    ///         (whose `msg.sender` is its canonical contract address on both `EntryPoint` and `AAAccount`).
    /// @dev EOA wallets have distinct contract-scoped `caller_tag`s on `EntryPoint` vs `AAAccount`,
    ///      so EOAs MUST submit UserOperations via `handleSignedOp` (ML-DSA-65 signed) or call
    ///      `AAAccount.executeCall` directly (`Adv FRC-004` / `Grok FRC-002`).
    function handleOp(
        tag32 sender,
        tag32 signer,
        tag32 target,
        uint64 opNonce,
        uint128 callValue,
        bytes memory callData
    ) external returns (bool) {
        require(msg.sender != tag32(0), "EP: zero caller");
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
        bytes32 callDigest = sha3(op.callData);
        bytes4 callSelector = _extractSelector(op.callData);
        bool valid = IAAAccount(op.sender).validateUserOp(
            op.signer,
            op.target,
            op.callValue,
            callDigest,
            callSelector,
            op.nonce
        );
        require(valid, "EP: AA validation failed");

        totalOpsHandled += 1;
        try IAAAccount(op.sender).executeCall(op.target, op.callData, op.callValue, op.nonce) returns (bytes memory out) {
            require(out.length >= 0, "EP: unreachable");
            emit UserOperationEvent(op.sender, op.target, op.nonce, true);
            return true;
        } catch Error(string memory reason) {
            emit UserOperationReverted(op.sender, op.nonce, reason);
            emit UserOperationEvent(op.sender, op.target, op.nonce, false);
            return false;
        }
    }

    /// @notice `[Grok FRC-001 / Adv FRC-004]` Permissionless bundler-compatible UserOperation entry point.
    /// @dev Authenticates the operation via ML-DSA-65 signature verification inside
    ///      `AAAccount.validateSignedUserOp` covering `(chainId, genesisHash, entryPoint, sender,
    ///      target, callValue, sha3(callData), opNonce, deadline)` — independent of Fortitude's
    ///      contract-scoped `caller_tag` — preventing bundler `callValue` tampering and cross-chain replay.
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
            callValue,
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
