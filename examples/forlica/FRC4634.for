// SPDX-License-Identifier: MIT
pragma forlica ^0.1.0;

/// @title FRC-165 Standard Interface Detection
interface IFRC165 {
    function supportsInterface(bytes4 interfaceId) external view returns (bool);
}

/// @title FRC-4634 Private Tokenized Vault Standard (FIP-114 Level 2)
/// @notice Fully shielded tokenized yield vault mirroring FRC-4626 with:
///         - Asymmetric inflation-resistant virtual offsets (`virtualSharesOffset = 1000`, `virtualAssetsOffset = 1`)
///           so rounding favors the vault without trapping user yield in virtual shares.
///         - Steward-attested custody deposits & yield accruals protected by unique nullifiers (`depositNf`, `yieldNf`)
///           and cross-chain `domainSeparator` binding.
///         - Circuit-bound slippage protection on BOTH deposits (`minSharesOut`) AND redemptions
///           (`minAssetsOut`, `Adv FRC-007`) preventing front-run exchange-rate dilution.
///         - Complete private redemption lifecycle (`shieldedRedeem` -> `shieldedClaimRedemption`) with
///           strict 1-to-1 unique `claimCommitment` and zero wallet address leakage.
/// @dev CUSTODIAL TRUST BOUNDARY WARNING (`Adv FRC-007` / `Grok FRC-004`):
///      This pure Protocol V9 (`FIP-114` Level 2) reference contract holds NO underlying token
///      balances on-chain: `shieldedDeposit` and `shieldedAccrueYield` rely on `stewardCommitment`
///      attestations, and `shieldedClaimRedemption` emits a settlement receipt without transferring
///      underlying assets directly. Production self-custodial shielded vaults MUST back `totalAssets`
///      with on-chain `FIP-115` custody (`custody.accept()` / `custody.emitSealedOutput()`) or an
///      `IFRC34Escrow` asset vault rather than relying on a single steward key.
interface IFRC4634 {
    event ShieldedDeposit(bytes32 indexed depositNf, uint128 assets, uint128 shares, bytes32 shareCm0, bytes32 shareCm1, bytes32 auxHash, bytes encryptedNotes);
    event ShieldedShareTransfer(bytes32 indexed nf0, bytes32 indexed nf1, bytes32 outCm0, bytes32 outCm1, bytes32 auxHash, bytes encryptedNotes);
    event ShieldedRedeem(bytes32 indexed nf0, bytes32 indexed nf1, bytes32 changeCm, uint128 sharesBurned, uint128 assetsOut, bytes32 claimCommitment, bytes32 auxHash, bytes encryptedNotes);
    event ShieldedRedemptionClaimed(bytes32 indexed claimCommitment, bytes32 indexed claimNf, uint128 assetsClaimed, bytes32 auxHash, bytes encryptedPayout);
    event ShieldedYieldAccrued(bytes32 indexed yieldNf, uint128 yieldAssets, uint128 newTotalAssets, bytes32 auxHash);

    function name() external view returns (string memory);
    function symbol() external view returns (string memory);
    function decimals() external view returns (uint8);
    function iconUrl() external view returns (string memory);
    function domainSeparator() external view returns (bytes32);
    function asset() external view returns (bytes32);
    function totalAssets() external view returns (uint128);
    function totalShares() external view returns (uint128);
    function virtualSharesOffset() external view returns (uint128);
    function virtualAssetsOffset() external view returns (uint128);
    function stewardCommitment() external view returns (bytes32);
    function convertToShares(uint256 assets) external view returns (uint256);
    function convertToAssets(uint256 shares) external view returns (uint256);
    function merkleRoot() external view returns (bytes32);
    function nextLeafIndex() external view returns (uint64);
    function isValidRoot(bytes32 root) external view returns (bool);
    function isNullified(bytes32 nullifier) external view returns (bool);
    function redeemClaimAssets(bytes32 claimCommitment) external view returns (uint128);

    function shieldedDeposit(
        bytes32 domainSep,
        bytes32 stewardComm,
        bytes32 depositNf,
        uint128 assets,
        uint128 sharesOut,
        uint128 minSharesOut,
        bytes32 shareCm0,
        bytes32 shareCm1,
        bytes32 auxHash,
        bytes memory encryptedNotes,
        bytes memory zkProof
    ) external returns (uint128);

    function shieldedTransferShares(
        bytes32 domainSep,
        bytes32 anchorRoot,
        bytes32 nf0,
        bytes32 nf1,
        bytes32 outCm0,
        bytes32 outCm1,
        bytes32 auxHash,
        bytes memory encryptedNotes,
        bytes memory zkProof
    ) external returns (bool);

    function shieldedRedeem(
        bytes32 domainSep,
        bytes32 anchorRoot,
        bytes32 nf0,
        bytes32 nf1,
        bytes32 changeCm,
        uint128 sharesToRedeem,
        uint128 minAssetsOut,
        bytes32 claimCommitment,
        bytes32 auxHash,
        bytes memory encryptedNotes,
        bytes memory zkProof
    ) external returns (uint128);

    function shieldedClaimRedemption(
        bytes32 domainSep,
        bytes32 redeemNf0,
        bytes32 claimCommitment,
        bytes32 claimNf,
        bytes32 auxHash,
        bytes memory encryptedPayout,
        bytes memory zkProof
    ) external returns (uint128);

    function shieldedAccrueYield(
        bytes32 domainSep,
        bytes32 stewardComm,
        bytes32 yieldNf,
        uint128 yieldAssets,
        bytes32 auxHash,
        bytes memory zkProof
    ) external returns (bool);
}

/// @title Reference FRC-4634 Private Tokenized Vault Contract in Forlica (.for)
contract FRC4634 is IFRC4634, IFRC165 {
    string public name;
    string public symbol;
    uint8 public decimals;
    string public iconUrl;
    bytes32 public domainSeparator;
    bytes32 public genesisHash;
    bytes32 public asset;
    uint128 public totalAssets;
    uint128 public totalShares;
    uint128 public virtualSharesOffset;
    uint128 public virtualAssetsOffset;
    bytes32 public stewardCommitment;

    noteset private shareBalances;
    mapping(bytes32 => uint128) public redeemClaimAssets;
    mapping(bytes32 => bool) private usedClaimCommitments;
    mapping(bytes32 => bool) private seenCommitments;

    constructor(
        string memory _name,
        string memory _symbol,
        uint8 _decimals,
        string memory _iconUrl,
        bytes32 _asset,
        bytes32 _stewardCommitment,
        uint64 _chainId,
        bytes32 _genesisHash
    ) {
        require(_asset != bytes32(0), "FRC4634: zero asset");
        require(_stewardCommitment != bytes32(0), "FRC4634: zero steward");
        require(_chainId > 0, "FRC4634: zero chainId");
        require(_genesisHash != bytes32(0), "FRC4634: zero genesisHash");
        name = _name;
        symbol = _symbol;
        decimals = _decimals;
        iconUrl = _iconUrl;
        genesisHash = _genesisHash;
        bytes32 baseDom = crypto.poseidon2Compress(
            crypto.poseidon2(this.address),
            crypto.poseidon2(_chainId)
        );
        domainSeparator = crypto.poseidon2Compress(baseDom, crypto.poseidon2(_genesisHash));
        asset = _asset;
        stewardCommitment = _stewardCommitment;
        // Asymmetric OpenZeppelin-style virtual offsets: full 1000x inflation resistance, <= 1 wei trapped yield!
        virtualSharesOffset = 1000;
        virtualAssetsOffset = 1;
        totalAssets = 0;
        totalShares = 0;
    }

    function merkleRoot() external view returns (bytes32) {
        return shareBalances.root();
    }

    function nextLeafIndex() external view returns (uint64) {
        return shareBalances.nextIndex();
    }

    function isValidRoot(bytes32 root) external view returns (bool) {
        return shareBalances.isValidRoot(root);
    }

    function isNullified(bytes32 nullifier) external view returns (bool) {
        return shareBalances.isNullified(nullifier);
    }

    /// @notice Exact integer share conversion (rounds DOWN favoring the vault; inflation-resistant via asymmetric virtual offset).
    function convertToShares(uint256 assets) external view returns (uint256) {
        return (assets * (uint256(totalShares) + uint256(virtualSharesOffset))) / (uint256(totalAssets) + uint256(virtualAssetsOffset));
    }

    /// @notice Exact integer asset conversion (rounds DOWN favoring the vault; inflation-resistant via asymmetric virtual offset).
    function convertToAssets(uint256 shares) external view returns (uint256) {
        return (shares * (uint256(totalAssets) + uint256(virtualAssetsOffset))) / (uint256(totalShares) + uint256(virtualSharesOffset));
    }

    /// @notice Custodian-attested deposit minting `sharesOut` shielded vault shares into two distinct private
    ///         share commitments without revealing depositor or custodian wallet addresses.
    ///         - Enforces custodian backing (`stewardSk` -> `stewardCommitment`) and replay protection (`depositNf`).
    ///         - Enforces slippage bounds `minSharesOut <= sharesOut <= expected` so concurrent yield/deposits
    ///           do not front-run grief legitimate depositors.
    function shieldedDeposit(
        private bytes32 stewardSk,
        private bytes32 depositNonce,
        private bytes32 outMap0,
        private bytes32 outStealth0,
        private bytes32 outBlind0,
        private uint128 valOut0,
        private bytes32 outMap1,
        private bytes32 outStealth1,
        private bytes32 outBlind1,
        private uint128 valOut1,
        bytes32 domainSep,
        bytes32 stewardComm,
        bytes32 depositNf,
        uint128 assets,
        uint128 sharesOut,
        uint128 minSharesOut,
        bytes32 shareCm0,
        bytes32 shareCm1,
        bytes32 auxHash,
        bytes memory encryptedNotes,
        bytes memory zkProof
    ) external shielded returns (uint128) {
        circuit {
            require(poseidon2(DOM_SPEND_PK, stewardSk) == stewardComm);
            require(poseidon2(DOM_FRC4634_DEPOSIT_NF, domainSep, stewardSk, assets, depositNonce) == depositNf);
            require(
                poseidon2(DOM_FRC4634_SHARE, domainSep, outMap0, outStealth0, valOut0, outBlind0) == shareCm0
            );
            require(
                poseidon2(DOM_FRC4634_SHARE, domainSep, outMap1, outStealth1, valOut1, outBlind1) == shareCm1
            );
            require(sharesOut == valOut0 + valOut1);
            bind(minSharesOut);
            bind(auxHash);
        }

        require(domainSeparator != bytes32(0) && domainSep == domainSeparator, "FRC4634: domain mismatch");
        require(stewardComm == stewardCommitment, "FRC4634: invalid steward");
        require(assets > 0, "FRC4634: zero deposit");
        require(sharesOut > 0, "FRC4634: zero shares");
        require(shareCm0 != shareCm1, "FRC4634: duplicate share commitment");
        require(!seenCommitments[shareCm0] && !seenCommitments[shareCm1], "FRC4634: commitment already exists");
        require(auxHash == crypto.poseidon2(encryptedNotes), "FRC4634: auxHash mismatch");
        uint256 num = uint256(sharesOut) * (uint256(totalAssets) + uint256(virtualAssetsOffset));
        uint256 den = uint256(totalShares) + uint256(virtualSharesOffset);
        uint256 actualAssets256 = (num + den - 1) / den;
        require(actualAssets256 > 0 && actualAssets256 <= uint256(assets), "FRC4634: slippage exceeded");
        uint256 expected = (uint256(assets) * den) / (uint256(totalAssets) + uint256(virtualAssetsOffset));
        require(expected >= uint256(minSharesOut) && sharesOut >= minSharesOut, "FRC4634: slippage exceeded");

        uint128 actualAssets = uint128(actualAssets256);
        uint128 nextAssets = totalAssets + actualAssets;
        uint128 nextShares = totalShares + sharesOut;
        require(nextAssets <= 1329227995784915872903807060280344576, "FRC4634: asset cap");
        require(nextShares <= 1329227995784915872903807060280344576, "FRC4634: share cap");

        shareBalances.nullify(depositNf);
        totalAssets = nextAssets;
        totalShares = nextShares;
        seenCommitments[shareCm0] = true;
        seenCommitments[shareCm1] = true;
        shareBalances.insert(shareCm0);
        shareBalances.insert(shareCm1);
        emit ShieldedDeposit(depositNf, actualAssets, sharesOut, shareCm0, shareCm1, auxHash, encryptedNotes);
        return sharesOut;
    }

    /// @notice Fully private 2-in / 2-out vault share transfer & shielded sub-map move.
    function shieldedTransferShares(
        private bytes32 spendSk,
        private bool active1,
        private bytes32 map0,
        private bytes32 tweak0,
        private bytes32 blind0,
        private uint128 valIn0,
        private merkle20 path0,
        private bytes32 map1,
        private bytes32 tweak1,
        private bytes32 blind1,
        private uint128 valIn1,
        private merkle20 path1,
        private bytes32 outMap0,
        private bytes32 outStealth0,
        private bytes32 outBlind0,
        private uint128 valOut0,
        private bytes32 outMap1,
        private bytes32 outStealth1,
        private bytes32 outBlind1,
        private uint128 valOut1,
        bytes32 domainSep,
        bytes32 anchorRoot,
        bytes32 nf0,
        bytes32 nf1,
        bytes32 outCm0,
        bytes32 outCm1,
        bytes32 auxHash,
        bytes memory encryptedNotes,
        bytes memory zkProof
    ) external shielded returns (bool) {
        circuit {
            require_zero_if_inactive(active1, valIn1);
            bytes32 ownerPk = poseidon2(DOM_SPEND_PK, spendSk);

            bytes32 stealth0 = poseidon2(DOM_FRC34_OWNER, ownerPk, tweak0);
            bytes32 cm0 = poseidon2(DOM_FRC4634_SHARE, domainSep, map0, stealth0, valIn0, blind0);
            bytes32 compNf0 = poseidon2(DOM_FRC4634_NF, domainSep, spendSk, cm0);
            require(compNf0 == nf0);
            require(merkleRoot(cm0, path0) == anchorRoot);

            bytes32 stealth1 = poseidon2(DOM_FRC34_OWNER, ownerPk, tweak1);
            bytes32 cm1 = poseidon2(DOM_FRC4634_SHARE, domainSep, map1, stealth1, valIn1, blind1);
            bytes32 compNf1 = poseidon2(DOM_FRC4634_NF, domainSep, spendSk, cm1);
            require(compNf1 == nf1);
            require_if(active1, merkleRoot(cm1, path1) == anchorRoot);

            require(
                poseidon2(DOM_FRC4634_SHARE, domainSep, outMap0, outStealth0, valOut0, outBlind0) == outCm0
            );
            require(
                poseidon2(DOM_FRC4634_SHARE, domainSep, outMap1, outStealth1, valOut1, outBlind1) == outCm1
            );
            require(compNf0 != compNf1);
            require(valIn0 + valIn1 == valOut0 + valOut1);
            bind(auxHash);
        }

        require(domainSeparator != bytes32(0) && domainSep == domainSeparator, "FRC4634: domain mismatch");
        require(shareBalances.isValidRoot(anchorRoot), "FRC4634: unknown anchor root");
        require(nf0 != nf1, "FRC4634: duplicate nullifier");
        require(outCm0 != outCm1, "FRC4634: duplicate output");
        require(!seenCommitments[outCm0] && !seenCommitments[outCm1], "FRC4634: commitment already exists");
        require(auxHash == crypto.poseidon2(encryptedNotes), "FRC4634: auxHash mismatch");

        shareBalances.nullify(nf0);
        shareBalances.nullify(nf1);
        seenCommitments[outCm0] = true;
        seenCommitments[outCm1] = true;
        shareBalances.insert(outCm0);
        shareBalances.insert(outCm1);
        emit ShieldedShareTransfer(nf0, nf1, outCm0, outCm1, auxHash, encryptedNotes);
        return true;
    }

    /// @notice Redeems `sharesToRedeem` owned shielded vault shares for underlying assets without
    ///         revealing the shareholder's wallet address, enforcing circuit-bound `minAssetsOut`
    ///         slippage protection (`Adv FRC-007`) and binding a strict 1-to-1 unique `claimCommitment`.
    function shieldedRedeem(
        private bytes32 spendSk,
        private bool active1,
        private bytes32 map0,
        private bytes32 tweak0,
        private bytes32 blind0,
        private uint128 valIn0,
        private merkle20 path0,
        private bytes32 map1,
        private bytes32 tweak1,
        private bytes32 blind1,
        private uint128 valIn1,
        private merkle20 path1,
        private bytes32 changeMap,
        private bytes32 changeStealth,
        private bytes32 changeBlind,
        private uint128 valChange,
        bytes32 domainSep,
        bytes32 anchorRoot,
        bytes32 nf0,
        bytes32 nf1,
        bytes32 changeCm,
        uint128 sharesToRedeem,
        uint128 minAssetsOut,
        bytes32 claimCommitment,
        bytes32 auxHash,
        bytes memory encryptedNotes,
        bytes memory zkProof
    ) external shielded returns (uint128) {
        circuit {
            require_zero_if_inactive(active1, valIn1);
            bytes32 ownerPk = poseidon2(DOM_SPEND_PK, spendSk);

            bytes32 stealth0 = poseidon2(DOM_FRC34_OWNER, ownerPk, tweak0);
            bytes32 cm0 = poseidon2(DOM_FRC4634_SHARE, domainSep, map0, stealth0, valIn0, blind0);
            bytes32 compNf0 = poseidon2(DOM_FRC4634_NF, domainSep, spendSk, cm0);
            require(compNf0 == nf0);
            require(merkleRoot(cm0, path0) == anchorRoot);

            bytes32 stealth1 = poseidon2(DOM_FRC34_OWNER, ownerPk, tweak1);
            bytes32 cm1 = poseidon2(DOM_FRC4634_SHARE, domainSep, map1, stealth1, valIn1, blind1);
            bytes32 compNf1 = poseidon2(DOM_FRC4634_NF, domainSep, spendSk, cm1);
            require(compNf1 == nf1);
            require_if(active1, merkleRoot(cm1, path1) == anchorRoot);

            require(
                poseidon2(DOM_FRC4634_SHARE, domainSep, changeMap, changeStealth, valChange, changeBlind) == changeCm
            );
            require(compNf0 != compNf1);
            require(valIn0 + valIn1 == valChange + sharesToRedeem);
            bind(minAssetsOut);
            bind(claimCommitment);
            bind(auxHash);
        }

        require(domainSeparator != bytes32(0) && domainSep == domainSeparator, "FRC4634: domain mismatch");
        require(sharesToRedeem > 0, "FRC4634: zero redeem");
        require(claimCommitment != bytes32(0), "FRC4634: zero claim");
        bytes32 claimKey = crypto.poseidon2Compress(claimCommitment, nf0);
        require(!usedClaimCommitments[claimKey], "FRC4634: claim already used");
        require(redeemClaimAssets[claimKey] == 0, "FRC4634: duplicate claim");
        require(totalShares >= sharesToRedeem, "FRC4634: insufficient shares");
        require(shareBalances.isValidRoot(anchorRoot), "FRC4634: unknown anchor root");
        require(nf0 != nf1, "FRC4634: duplicate nullifier");
        require(!seenCommitments[changeCm], "FRC4634: commitment already exists");
        require(auxHash == crypto.poseidon2(encryptedNotes), "FRC4634: auxHash mismatch");

        uint256 out256 = (uint256(sharesToRedeem) * (uint256(totalAssets) + uint256(virtualAssetsOffset))) / (uint256(totalShares) + uint256(virtualSharesOffset));
        require(out256 > 0, "FRC4634: zero assets out");
        uint128 assetsOut = uint128(out256);
        require(assetsOut >= minAssetsOut, "FRC4634: slippage exceeded");
        require(totalAssets >= assetsOut, "FRC4634: insufficient assets");

        shareBalances.nullify(nf0);
        shareBalances.nullify(nf1);
        seenCommitments[changeCm] = true;
        shareBalances.insert(changeCm);
        totalShares -= sharesToRedeem;
        totalAssets -= assetsOut;
        usedClaimCommitments[claimKey] = true;
        redeemClaimAssets[claimKey] = assetsOut;
        emit ShieldedRedeem(nf0, nf1, changeCm, sharesToRedeem, assetsOut, claimCommitment, auxHash, encryptedNotes);
        return assetsOut;
    }

    /// @notice Completes a redemption by proving knowledge of `claimSecret` matching `claimCommitment`,
    ///         nullifying `claimNf = poseidon2(DOM_FRC4634_CLAIM_NF, domainSep, claimSecret, claimCommitment, redeemNf0)`,
    ///         clearing `redeemClaimAssets[poseidon2(claimCommitment, redeemNf0)]`,
    ///         and emitting the encrypted settlement receipt without ever exposing the claimant's wallet address.
    function shieldedClaimRedemption(
        private bytes32 claimSecret,
        private bytes32 claimNonce,
        bytes32 domainSep,
        bytes32 redeemNf0,
        bytes32 claimCommitment,
        bytes32 claimNf,
        bytes32 auxHash,
        bytes memory encryptedPayout,
        bytes memory zkProof
    ) external shielded returns (uint128) {
        circuit {
            require(poseidon2(DOM_FRC4634_CLAIM, domainSep, claimSecret, claimNonce) == claimCommitment);
            require(poseidon2(DOM_FRC4634_CLAIM_NF, domainSep, claimSecret, claimCommitment, redeemNf0) == claimNf);
            bind(auxHash);
        }

        require(domainSeparator != bytes32(0) && domainSep == domainSeparator, "FRC4634: domain mismatch");
        bytes32 claimKey = crypto.poseidon2Compress(claimCommitment, redeemNf0);
        uint128 owed = redeemClaimAssets[claimKey];
        require(owed > 0, "FRC4634: unknown claim");
        require(auxHash == crypto.poseidon2(encryptedPayout), "FRC4634: auxHash mismatch");

        shareBalances.nullify(claimNf);
        redeemClaimAssets[claimKey] = 0;
        emit ShieldedRedemptionClaimed(claimCommitment, claimNf, owed, auxHash, encryptedPayout);
        return owed;
    }

    /// @notice Credits yield to the vault via replay-protected, domain-separated shielded steward proof.
    function shieldedAccrueYield(
        private bytes32 stewardSk,
        private bytes32 yieldNonce,
        bytes32 domainSep,
        bytes32 stewardComm,
        bytes32 yieldNf,
        uint128 yieldAssets,
        bytes32 auxHash,
        bytes memory zkProof
    ) external shielded returns (bool) {
        circuit {
            require(poseidon2(DOM_SPEND_PK, stewardSk) == stewardComm);
            require(poseidon2(DOM_FRC4634_YIELD_NF, domainSep, stewardSk, yieldAssets, yieldNonce) == yieldNf);
            bind(auxHash);
        }

        require(domainSeparator != bytes32(0) && domainSep == domainSeparator, "FRC4634: domain mismatch");
        require(yieldAssets > 0, "FRC4634: zero yield");
        require(stewardComm == stewardCommitment, "FRC4634: invalid steward");
        uint128 nextAssets = totalAssets + yieldAssets;
        require(nextAssets <= 1329227995784915872903807060280344576, "FRC4634: asset cap");

        shareBalances.nullify(yieldNf);
        totalAssets = nextAssets;
        emit ShieldedYieldAccrued(yieldNf, yieldAssets, totalAssets, auxHash);
        return true;
    }
}
