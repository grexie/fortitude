// SPDX-License-Identifier: MIT
pragma forlica ^0.1.0;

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

/// @title Reference FRC-721 NFT Contract in Forlica
contract FRC721 is IFRC721, IFRC165 {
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
        name = _name;
        symbol = _symbol;
        iconUrl = _iconUrl;
        minter = msg.sender;
    }

    function mint(tag32 to, uint256 tokenId, string memory uri) external returns (bool) {
        require(msg.sender == minter, "FRC721: only minter");
        require(to != tag32(0), "FRC721: mint to zero");
        require(ownerOf[tokenId] == tag32(0), "FRC721: already minted");
        ownerOf[tokenId] = to;
        balanceOf[to] += 1;
        tokenURI[tokenId] = uri;
        emit Transfer(tag32(0), to, tokenId);
        return true;
    }

    function approve(tag32 approved, uint256 tokenId) external returns (bool) {
        tag32 owner = ownerOf[tokenId];
        require(owner != tag32(0), "FRC721: nonexistent token");
        require(msg.sender == owner || isApprovedForAll[owner][msg.sender], "FRC721: not authorized");
        getApproved[tokenId] = approved;
        emit Approval(owner, approved, tokenId);
        return true;
    }

    function setApprovalForAll(tag32 operator, bool approved) external returns (bool) {
        require(operator != msg.sender, "FRC721: approve to caller");
        isApprovedForAll[msg.sender][operator] = approved;
        emit ApprovalForAll(msg.sender, operator, approved);
        return true;
    }

    function transferFrom(tag32 from, tag32 to, uint256 tokenId) external returns (bool) {
        tag32 owner = ownerOf[tokenId];
        require(owner != tag32(0), "FRC721: nonexistent token");
        require(owner == from, "FRC721: wrong from");
        require(to != tag32(0), "FRC721: transfer to zero");
        require(
            msg.sender == owner || getApproved[tokenId] == msg.sender || isApprovedForAll[owner][msg.sender],
            "FRC721: not authorized"
        );
        getApproved[tokenId] = tag32(0);
        balanceOf[from] -= 1;
        balanceOf[to] += 1;
        ownerOf[tokenId] = to;
        emit Transfer(from, to, tokenId);
        return true;
    }
}
