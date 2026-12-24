// SPDX-License-Identifier: MIT
pragma forlica ^0.1.0;

/// @title FRC-165 Standard Interface Detection
interface IFRC165 {
    function supportsInterface(bytes4 interfaceId) external view returns (bool);
}

/// @title FRC-2634 Private Gasless Permit Interface (FIP-114 Level 2)
/// @notice Fully shielded gasless delegation & spend permit standard mirroring FRC-2612.
///         - Cross-chain & cross-contract replay protected via `domainSeparator` bound in every circuit.
///         - Owner identity (`ownerCommit`) is cryptographically bound inside `permitCm` AND `spendCommit`.
///         - Distinct nullifier domains (`DOM_FRC2634_NF` vs `DOM_FRC2634_CONSUME_NF`) prevent domain collision.
///         - Exact `deadlineHeight` remains PRIVATE on consumption via `deadlineHeight == minBlock + deadlineSlack`
///           with on-chain `minBlock >= block.number`, preventing registration-to-consumption correlation leaks!
interface IFRC2634 {
    event ShieldedPermitRegistered(bytes32 indexed permitNf, bytes32 indexed permitCm, uint64 deadlineHeight, bytes32 auxHash, bytes encryptedPermit);
    event ShieldedPermitConsumed(bytes32 indexed consumeNf, bytes32 indexed spendCommit, uint64 minBlock, bytes32 auxHash, bytes encryptedReceipt);

    function domainSeparator() external view returns (bytes32);
    function merkleRoot() external view returns (bytes32);
    function nextLeafIndex() external view returns (uint64);
    function isValidRoot(bytes32 root) external view returns (bool);
    function isNullified(bytes32 nullifier) external view returns (bool);
    function permitDeadline(bytes32 permitCm) external view returns (uint64);
    function totalPermitsConsumed() external view returns (uint64);

    function shieldedPermit(
        bytes32 domainSep,
        bytes32 ownerCommit,
        bytes32 permitNf,
        bytes32 permitCm,
        uint64 deadlineHeight,
        bytes32 auxHash,
        bytes memory encryptedPermit,
        bytes memory zkProof
    ) external returns (bool);

    function shieldedConsumePermit(
        bytes32 domainSep,
        bytes32 anchorRoot,
        bytes32 consumeNf,
        bytes32 spendCommit,
        uint64 minBlock,
        bytes32 auxHash,
        bytes memory encryptedReceipt,
        bytes memory zkProof
    ) external returns (bool);
}

/// @title Reference FRC-2634 Private Gasless Permit Contract in Forlica (.for)
contract FRC2634 is IFRC2634, IFRC165 {
    bytes32 public domainSeparator;
    uint64 public totalPermitsConsumed;

    shielded mapping(bytes32 => bytes32) private permits;
    mapping(bytes32 => uint64) public permitDeadline;

    constructor(uint64 _chainId) {
        require(_chainId > 0, "FRC2634: zero chainId");
        domainSeparator = crypto.poseidon2Compress(
            crypto.poseidon2(this.address),
            crypto.poseidon2(_chainId)
        );
        totalPermitsConsumed = 0;
    }

    function merkleRoot() external view returns (bytes32) {
        return permits.root();
    }

    function nextLeafIndex() external view returns (uint64) {
        return permits.nextIndex();
    }

    function isValidRoot(bytes32 root) external view returns (bool) {
        return permits.isValidRoot(root);
    }

    function isNullified(bytes32 nullifier) external view returns (bool) {
        return permits.isNullified(nullifier);
    }

    /// @notice Registers a gasless off-chain owner permit submitted by ANY relayer.
    ///         Binds `domainSep`, `ownerCommit`, `spenderCommit`, hidden `valueCap`, and `deadlineHeight`
    ///         inside `permitCm`, nullifies unique `permitNf`, and rejects duplicate `permitCm`.
    shielded external function shieldedPermit(
        private bytes32 ownerSk,
        private bytes32 permitSalt,
        private bytes32 spenderPk,
        private bytes32 permitNonce,
        private uint128 valueCap,
        bytes32 domainSep,
        bytes32 ownerCommit,
        bytes32 permitNf,
        bytes32 permitCm,
        uint64 deadlineHeight,
        bytes32 auxHash,
        bytes memory encryptedPermit,
        bytes memory zkProof
    ) returns (bool) {
        circuit {
            bytes32 ownerPk = poseidon2(DOM_SPEND_PK, ownerSk);
            require(poseidon2(DOM_FRC34_OWNER, ownerPk, permitSalt) == ownerCommit);
            bytes32 spenderCommit = poseidon2(DOM_FRC2634_SPENDER, spenderPk, permitSalt);
            require(poseidon2(DOM_FRC2634_NF, domainSep, ownerSk, permitNonce) == permitNf);
            require(
                poseidon2(DOM_FRC2634_PERMIT, domainSep, ownerCommit, spenderCommit, valueCap, deadlineHeight, permitSalt) == permitCm
            );
            bind(auxHash);
        }

        require(domainSeparator != bytes32(0) && domainSep == domainSeparator, "FRC2634: domain mismatch");
        require(deadlineHeight > 0 && block.number <= deadlineHeight, "FRC2634: permit expired");
        require(permitDeadline[permitCm] == 0, "FRC2634: duplicate permit");
        require(auxHash == crypto.poseidon2(encryptedPermit), "FRC2634: auxHash mismatch");

        permits.nullify(permitNf);
        permits.insert(permitCm);
        permitDeadline[permitCm] = deadlineHeight;
        emit ShieldedPermitRegistered(permitNf, permitCm, deadlineHeight, auxHash, encryptedPermit);
        return true;
    }

    /// @notice Consumes an active shielded permit privately without revealing `ownerCommit`,
    ///         `spenderSk`, `spendAmount`, or exact `deadlineHeight`.
    ///         - Proves `spendAmount <= valueCap` over Z and binds `(ownerCommit, spendAmount, spendBlind)` into `spendCommit`.
    ///         - Proves `minBlock <= deadlineHeight` over Z while checking `minBlock >= block.number` on-chain.
    ///         - Uses dedicated `DOM_FRC2634_CONSUME_NF` disjoint from registration `DOM_FRC2634_NF`.
    shielded external function shieldedConsumePermit(
        private bytes32 spenderSk,
        private bytes32 ownerCommit,
        private bytes32 permitSalt,
        private bytes32 spendBlind,
        private uint128 valueCap,
        private uint128 spendAmount,
        private uint128 remainingCap,
        private uint128 deadlineHeight,
        private uint128 deadlineSlack,
        private merkle20 permitPath,
        bytes32 domainSep,
        bytes32 anchorRoot,
        bytes32 consumeNf,
        bytes32 spendCommit,
        uint64 minBlock,
        bytes32 auxHash,
        bytes memory encryptedReceipt,
        bytes memory zkProof
    ) returns (bool) {
        circuit {
            bytes32 spenderPk = poseidon2(DOM_SPEND_PK, spenderSk);
            bytes32 spenderCommit = poseidon2(DOM_FRC2634_SPENDER, spenderPk, permitSalt);
            bytes32 permitCm = poseidon2(
                DOM_FRC2634_PERMIT,
                domainSep,
                ownerCommit,
                spenderCommit,
                valueCap,
                deadlineHeight,
                permitSalt
            );
            require(poseidon2(DOM_FRC2634_CONSUME_NF, domainSep, spenderSk, permitCm) == consumeNf);
            require(merkleRoot(permitCm, permitPath) == anchorRoot);
            require(poseidon2(DOM_FRC2634_SPEND, domainSep, ownerCommit, spendAmount, spendBlind) == spendCommit);
            require(valueCap == spendAmount + remainingCap);
            require(deadlineHeight == minBlock + deadlineSlack);
            bind(auxHash);
        }

        require(domainSeparator != bytes32(0) && domainSep == domainSeparator, "FRC2634: domain mismatch");
        require(minBlock >= block.number, "FRC2634: permit expired");
        require(permits.isValidRoot(anchorRoot), "FRC2634: unknown anchor root");
        require(auxHash == crypto.poseidon2(encryptedReceipt), "FRC2634: auxHash mismatch");

        permits.nullify(consumeNf);
        totalPermitsConsumed += 1;
        emit ShieldedPermitConsumed(consumeNf, spendCommit, minBlock, auxHash, encryptedReceipt);
        return true;
    }
}
