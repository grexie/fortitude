// SPDX-License-Identifier: MIT
pragma forlica ^0.1.0;

/// @title FRC-165 Standard Interface Detection
interface IFRC165 {
    function supportsInterface(bytes4 interfaceId) external view returns (bool);
}

/// @title FRC-734 Private Non-Fungible Token (NFT) Standard (FIP-114 Level 2)
/// @notice Fully shielded NFT standard mirroring FRC-721 without exposing owner or recipient
///         wallet addresses to either the contract or the validation network.
///         `isTokenMinted` / `tokenURI` track ever-minted status to preserve burn privacy,
///         `totalMinted` is monotonically increasing, and `totalBurned` tracks cumulative burns.
interface IFRC734 {
    event ShieldedNFTMint(bytes32 indexed tokenIdHash, bytes32 indexed outCm, bytes32 auxHash, bytes encryptedNote);
    event ShieldedNFTTransfer(bytes32 indexed nf, bytes32 indexed outCm, bytes32 auxHash, bytes encryptedNote);
    event ShieldedNFTBurn(bytes32 indexed nf, bytes32 auxHash);

    function name() external view returns (string memory);
    function symbol() external view returns (string memory);
    function iconUrl() external view returns (string memory);
    function domainSeparator() external view returns (bytes32);
    function totalMinted() external view returns (uint64);
    function totalBurned() external view returns (uint64);
    function minterCommitment() external view returns (bytes32);
    function merkleRoot() external view returns (bytes32);
    function nextLeafIndex() external view returns (uint64);
    function isValidRoot(bytes32 root) external view returns (bool);
    function isNullified(bytes32 nullifier) external view returns (bool);
    function isTokenMinted(bytes32 tokenIdHash) external view returns (bool);
    function tokenURI(bytes32 tokenIdHash) external view returns (string memory);

    function shieldedMintNFT(
        bytes32 domainSep,
        bytes32 minterComm,
        bytes32 tokenIdHash,
        bytes32 outCm,
        string memory uri,
        bytes32 auxHash,
        bytes memory encryptedNote,
        bytes memory zkProof
    ) external returns (bool);

    function shieldedTransferNFT(
        bytes32 domainSep,
        bytes32 anchorRoot,
        bytes32 nf,
        bytes32 outCm,
        bytes32 auxHash,
        bytes memory encryptedNote,
        bytes memory zkProof
    ) external returns (bool);

    function shieldedBurnNFT(
        bytes32 domainSep,
        bytes32 anchorRoot,
        bytes32 nf,
        bytes32 auxHash,
        bytes memory zkProof
    ) external returns (bool);
}

/// @title Reference FRC-734 Private NFT Contract in Forlica (.for)
contract FRC734 is IFRC734, IFRC165 {
    string public name;
    string public symbol;
    string public iconUrl;
    bytes32 public domainSeparator;
    bytes32 public genesisHash;
    uint64 public totalMinted;
    uint64 public totalBurned;
    bytes32 public minterCommitment;

    noteset private ownership;
    mapping(bytes32 => bool) private mintedTokens;
    mapping(bytes32 => string) private tokenUris;
    mapping(bytes32 => bool) private seenCommitments;

    constructor(
        string memory _name,
        string memory _symbol,
        string memory _iconUrl,
        bytes32 _minterCommitment,
        uint64 _chainId,
        bytes32 _genesisHash
    ) {
        require(_minterCommitment != bytes32(0), "FRC734: zero minter commitment");
        require(_chainId > 0, "FRC734: zero chainId");
        require(_genesisHash != bytes32(0), "FRC734: zero genesisHash");
        name = _name;
        symbol = _symbol;
        iconUrl = _iconUrl;
        genesisHash = _genesisHash;
        bytes32 baseDom = crypto.poseidon2Compress(
            crypto.poseidon2(this.address),
            crypto.poseidon2(_chainId)
        );
        domainSeparator = crypto.poseidon2Compress(baseDom, crypto.poseidon2(_genesisHash));
        minterCommitment = _minterCommitment;
        totalMinted = 0;
        totalBurned = 0;
    }

    function merkleRoot() external view returns (bytes32) {
        return ownership.root();
    }

    function nextLeafIndex() external view returns (uint64) {
        return ownership.nextIndex();
    }

    function isValidRoot(bytes32 root) external view returns (bool) {
        return ownership.isValidRoot(root);
    }

    function isNullified(bytes32 nullifier) external view returns (bool) {
        return ownership.isNullified(nullifier);
    }

    function isTokenMinted(bytes32 tokenIdHash) external view returns (bool) {
        return mintedTokens[tokenIdHash];
    }

    function tokenURI(bytes32 tokenIdHash) external view returns (string memory) {
        require(mintedTokens[tokenIdHash], "FRC734: unminted token");
        return tokenUris[tokenIdHash];
    }

    /// @notice Mints a unique indivisible NFT into the shielded ownership tree without revealing
    ///         either the minter's or the recipient's wallet address. Binds both `uri` and
    ///         `encryptedNote` into `auxHash` so relayers/front-runners cannot hijack `tokenURI`.
    function shieldedMintNFT(
        private bytes32 minterSk,
        private bytes32 outStealth,
        private bytes32 metaHash,
        private bytes32 outBlind,
        bytes32 domainSep,
        bytes32 minterComm,
        bytes32 tokenIdHash,
        bytes32 outCm,
        string memory uri,
        bytes32 auxHash,
        bytes memory encryptedNote,
        bytes memory zkProof
    ) external shielded returns (bool) {
        circuit {
            require(poseidon2(DOM_SPEND_PK, minterSk) == minterComm);
            require(
                poseidon2(DOM_FRC734_NFT, domainSep, tokenIdHash, outStealth, metaHash, outBlind) == outCm
            );
            bind(auxHash);
        }

        require(domainSeparator != bytes32(0) && domainSep == domainSeparator, "FRC734: domain mismatch");
        require(minterComm == minterCommitment, "FRC734: invalid minter");
        require(tokenIdHash != bytes32(0), "FRC734: zero tokenId");
        require(!mintedTokens[tokenIdHash], "FRC734: duplicate tokenId");
        require(!seenCommitments[outCm], "FRC734: commitment already exists");
        require(
            auxHash == crypto.poseidon2Compress(crypto.poseidon2(uri), crypto.poseidon2(encryptedNote)),
            "FRC734: auxHash mismatch"
        );

        mintedTokens[tokenIdHash] = true;
        tokenUris[tokenIdHash] = uri;
        totalMinted += 1;
        seenCommitments[outCm] = true;
        ownership.insert(outCm);
        emit ShieldedNFTMint(tokenIdHash, outCm, auxHash, encryptedNote);
        return true;
    }

    /// @notice Transfers a unique NFT privately while hiding the owner address, recipient address,
    ///         AND which `tokenIdHash` moved — while cryptographically preserving the exact same
    ///         `(tokenIdHash, metaHash)` from input commitment to output commitment!
    function shieldedTransferNFT(
        private bytes32 spendSk,
        private bytes32 tokenIdHash,
        private bytes32 metaHash,
        private bytes32 tweakIn,
        private bytes32 blindIn,
        private merkle20 pathIn,
        private bytes32 outStealth,
        private bytes32 outBlind,
        bytes32 domainSep,
        bytes32 anchorRoot,
        bytes32 nf,
        bytes32 outCm,
        bytes32 auxHash,
        bytes memory encryptedNote,
        bytes memory zkProof
    ) external shielded returns (bool) {
        circuit {
            bytes32 ownerPk = poseidon2(DOM_SPEND_PK, spendSk);
            bytes32 stealthIn = poseidon2(DOM_FRC34_OWNER, ownerPk, tweakIn);
            bytes32 inCm = poseidon2(DOM_FRC734_NFT, domainSep, tokenIdHash, stealthIn, metaHash, blindIn);
            require(poseidon2(DOM_FRC734_NF, domainSep, spendSk, inCm) == nf);
            require(merkleRoot(inCm, pathIn) == anchorRoot);
            require(
                poseidon2(DOM_FRC734_NFT, domainSep, tokenIdHash, outStealth, metaHash, outBlind) == outCm
            );
            bind(auxHash);
        }

        require(domainSeparator != bytes32(0) && domainSep == domainSeparator, "FRC734: domain mismatch");
        require(ownership.isValidRoot(anchorRoot), "FRC734: unknown anchor root");
        require(!seenCommitments[outCm], "FRC734: commitment already exists");
        require(auxHash == crypto.poseidon2(encryptedNote), "FRC734: auxHash mismatch");
        ownership.nullify(nf);
        seenCommitments[outCm] = true;
        ownership.insert(outCm);
        emit ShieldedNFTTransfer(nf, outCm, auxHash, encryptedNote);
        return true;
    }

    /// @notice Permanently burns an owned shielded NFT without exposing owner address or tokenId.
    function shieldedBurnNFT(
        private bytes32 spendSk,
        private bytes32 tokenIdHash,
        private bytes32 metaHash,
        private bytes32 tweakIn,
        private bytes32 blindIn,
        private merkle20 pathIn,
        bytes32 domainSep,
        bytes32 anchorRoot,
        bytes32 nf,
        bytes32 auxHash,
        bytes memory zkProof
    ) external shielded returns (bool) {
        circuit {
            bytes32 ownerPk = poseidon2(DOM_SPEND_PK, spendSk);
            bytes32 stealthIn = poseidon2(DOM_FRC34_OWNER, ownerPk, tweakIn);
            bytes32 inCm = poseidon2(DOM_FRC734_NFT, domainSep, tokenIdHash, stealthIn, metaHash, blindIn);
            require(poseidon2(DOM_FRC734_NF, domainSep, spendSk, inCm) == nf);
            require(merkleRoot(inCm, pathIn) == anchorRoot);
            bind(auxHash);
        }

        require(domainSeparator != bytes32(0) && domainSep == domainSeparator, "FRC734: domain mismatch");
        require(totalMinted > totalBurned, "FRC734: zero active supply");
        require(ownership.isValidRoot(anchorRoot), "FRC734: unknown anchor root");
        ownership.nullify(nf);
        totalBurned += 1;
        emit ShieldedNFTBurn(nf, auxHash);
        return true;
    }
}
