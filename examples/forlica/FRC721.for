// SPDX-License-Identifier: MIT
pragma forlica ^0.8.0;

/// @title FRC-165 Standard Interface Detection
interface IFRC165 {
    function supportsInterface(bytes4 interfaceId) external view returns (bool);
}

/// @title FRC-721 Fortitude Non-Fungible Token Standard (`0x7e275a3a`)
interface IFRC721 {
    event Transfer(tag32 indexed from, tag32 indexed to, uint256 indexed tokenId);
    event Approval(tag32 indexed owner, tag32 indexed approved, uint256 indexed tokenId);
    event ApprovalForAll(tag32 indexed owner, tag32 indexed operator, bool approved);

    function balanceOf(tag32 owner) external view returns (uint256);
    function ownerOf(uint256 tokenId) external view returns (tag32);
    function transferFrom(tag32 from, tag32 to, uint256 tokenId) external returns (bool);
    function approve(tag32 approved, uint256 tokenId) external returns (bool);
    function getApproved(uint256 tokenId) external view returns (tag32);
    function setApprovalForAll(tag32 operator, bool approved) external returns (bool);
    function isApprovedForAll(tag32 owner, tag32 operator) external view returns (bool);
    function tokenURI(uint256 tokenId) external view returns (string memory);
}

/// @title IFRC721Receiver — Contract Callback for Safe / Single-Tx Push NFT Transfers
/// @notice Enables contract-scoped EOA push transfers (`safeTransferFrom` / `transferAndCall`)
///         without cross-contract `approve` caller-tag mismatch.
interface IFRC721Receiver {
    function onFRC721Received(
        tag32 operator,
        tag32 from,
        uint256 tokenId,
        bytes memory data
    ) external returns (bytes4);
}

/// @title IFRC721Push — Optional Safe / Push Transfer Extension for FRC-721
interface IFRC721Push {
    function safeTransferFrom(tag32 from, tag32 to, uint256 tokenId, bytes memory data) external returns (bool);
    function transferAndCall(tag32 to, uint256 tokenId, bytes memory data) external returns (bool);
}

/// @title Reference FRC-721 NFT Contract in Forlica
/// @notice Hardened against FIP-103 Mode A zero-caller sentinel collisions (`Astra FRC-001`):
///         rejects `msg.sender == tag32(0)` on all state-mutating paths and requires
///         `getApproved[tokenId] != tag32(0)` before matching an approved delegate.
contract FRC721 is IFRC721, IFRC721Push, IFRC165 {
    string public name;
    string public symbol;
    string public iconUrl;
    tag32 public minter;

    mapping(tag32 => uint256) public balanceOf;
    mapping(uint256 => tag32) public ownerOf;
    mapping(uint256 => tag32) public getApproved;
    mapping(tag32 => mapping(tag32 => bool)) public isApprovedForAll;
    mapping(uint256 => string) public tokenURI;

    constructor(string memory _name, string memory _symbol, string memory _iconUrl) {
        require(msg.sender != tag32(0), "FRC721: zero minter");
        name = _name;
        symbol = _symbol;
        iconUrl = _iconUrl;
        minter = msg.sender;
    }

    function mint(tag32 to, uint256 tokenId, string memory uri) external returns (bool) {
        require(msg.sender != tag32(0) && msg.sender == minter, "FRC721: only minter");
        require(to != tag32(0), "FRC721: mint to zero");
        require(ownerOf[tokenId] == tag32(0), "FRC721: already minted");
        ownerOf[tokenId] = to;
        balanceOf[to] += 1;
        tokenURI[tokenId] = uri;
        emit Transfer(tag32(0), to, tokenId);
        return true;
    }

    function approve(tag32 approved, uint256 tokenId) external returns (bool) {
        require(msg.sender != tag32(0), "FRC721: zero caller");
        tag32 owner = ownerOf[tokenId];
        require(owner != tag32(0), "FRC721: nonexistent token");
        require(msg.sender == owner || isApprovedForAll[owner][msg.sender], "FRC721: not authorized");
        // `approved == tag32(0)` is permitted solely to revoke an existing approval;
        // `_transfer` explicitly rejects `approved == tag32(0)` and `msg.sender == tag32(0)`.
        getApproved[tokenId] = approved;
        emit Approval(owner, approved, tokenId);
        return true;
    }

    function setApprovalForAll(tag32 operator, bool approved) external returns (bool) {
        require(msg.sender != tag32(0), "FRC721: zero caller");
        require(operator != tag32(0), "FRC721: zero operator");
        require(operator != msg.sender, "FRC721: approve to caller");
        isApprovedForAll[msg.sender][operator] = approved;
        emit ApprovalForAll(msg.sender, operator, approved);
        return true;
    }

    function _transfer(tag32 from, tag32 to, uint256 tokenId) internal {
        require(msg.sender != tag32(0), "FRC721: zero caller");
        tag32 owner = ownerOf[tokenId];
        require(owner != tag32(0), "FRC721: nonexistent token");
        require(owner == from, "FRC721: wrong from");
        require(to != tag32(0), "FRC721: transfer to zero");
        tag32 approved = getApproved[tokenId];
        require(
            msg.sender == owner
                || (approved != tag32(0) && approved == msg.sender)
                || isApprovedForAll[owner][msg.sender],
            "FRC721: not authorized"
        );
        getApproved[tokenId] = tag32(0);
        balanceOf[from] -= 1;
        balanceOf[to] += 1;
        ownerOf[tokenId] = to;
        emit Transfer(from, to, tokenId);
    }

    function transferFrom(tag32 from, tag32 to, uint256 tokenId) external returns (bool) {
        _transfer(from, to, tokenId);
        return true;
    }

    /// @notice Transfers `tokenId` and unconditionally invokes `IFRC721Receiver(to).onFRC721Received`
    ///         (CEI order) whenever `to` is a deployed contract, even when `data.length == 0` (`FRC-003`).
    ///         Transfers to EOAs (no deployed code) succeed when `data.length == 0`, whereas non-empty
    ///         `data` strictly requires a contract implementing `IFRC721Receiver`.
    function safeTransferFrom(tag32 from, tag32 to, uint256 tokenId, bytes memory data) external returns (bool) {
        _transfer(from, to, tokenId);
        try IFRC721Receiver(to).onFRC721Received(msg.sender, from, tokenId, data) returns (bytes4 magic) {
            require(magic == IFRC721Receiver.onFRC721Received.selector, "FRC721: receiver rejected");
        } catch Error(string memory reason) {
            require(
                data.length == 0 && sha3(reason) == sha3("call-contract target has no deployed code"),
                "FRC721: receiver rejected"
            );
        }
        return true;
    }

    /// @notice Single-transaction EOA push-transfer + callback (no separate `approve` needed under
    ///         Fortitude's per-contract scoped `caller_tag` model).
    function transferAndCall(tag32 to, uint256 tokenId, bytes memory data) external returns (bool) {
        _transfer(msg.sender, to, tokenId);
        bytes4 magic = IFRC721Receiver(to).onFRC721Received(msg.sender, msg.sender, tokenId, data);
        require(magic == IFRC721Receiver.onFRC721Received.selector, "FRC721: receiver rejected");
        return true;
    }
}
