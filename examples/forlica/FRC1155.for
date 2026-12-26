// SPDX-License-Identifier: MIT
pragma forlica ^0.1.0;

/// @title FRC-165 Standard Interface Detection
interface IFRC165 {
    function supportsInterface(bytes4 interfaceId) external view returns (bool);
}

/// @title FRC-1155 Multi-Token Batch Standard (`0x08726523`)
interface IFRC1155 {
    event TransferSingle(tag32 indexed operator, tag32 indexed from, tag32 indexed to, uint256 id, uint256 value);
    event ApprovalForAll(tag32 indexed account, tag32 indexed operator, bool approved);

    function balanceOf(tag32 account, uint256 id) external view returns (uint256);
    function balanceOfBatch(tag32[] memory accounts, uint256[] memory ids) external view returns (uint256[] memory);
    function setApprovalForAll(tag32 operator, bool approved) external returns (bool);
    function isApprovedForAll(tag32 account, tag32 operator) external view returns (bool);
    function safeTransferFrom(tag32 from, tag32 to, uint256 id, uint256 amount, bytes memory data) external returns (bool);
    function safeBatchTransferFrom(tag32 from, tag32 to, uint256[] memory ids, uint256[] memory amounts, bytes memory data) external returns (bool);
    function uri(uint256 id) external view returns (string memory);
}

/// @title Reference FRC-1155 Multi-Token Contract in Forlica
contract FRC1155 is IFRC1155, IFRC165 {
    string public baseUri;
    tag32 public minter;

    mapping(tag32 => mapping(uint256 => uint256)) public balanceOf;
    mapping(tag32 => mapping(tag32 => bool)) public isApprovedForAll;
    mapping(uint256 => string) public tokenUris;

    constructor(string memory _baseUri) {
        baseUri = _baseUri;
        minter = msg.sender;
    }

    function mint(tag32 to, uint256 id, uint256 amount, string memory tokenUri) external returns (bool) {
        require(msg.sender == minter, "FRC1155: only minter");
        require(to != tag32(0), "FRC1155: mint to zero");
        balanceOf[to][id] += amount;
        tokenUris[id] = tokenUri;
        emit TransferSingle(msg.sender, tag32(0), to, id, amount);
        return true;
    }

    function uri(uint256 id) external view returns (string memory) {
        return tokenUris[id];
    }

    function balanceOfBatch(tag32[] memory accounts, uint256[] memory ids) external view returns (uint256[] memory) {
        uint64 n = accounts.length;
        require(n == ids.length, "FRC1155: length mismatch");
        uint256[] memory out = allocUint256Array(n);
        uint64 i = 0;
        while (i < n) {
            out[i] = balanceOf[accounts[i]][ids[i]];
            i += 1;
        }
        return out;
    }

    function setApprovalForAll(tag32 operator, bool approved) external returns (bool) {
        require(operator != msg.sender, "FRC1155: approve to caller");
        isApprovedForAll[msg.sender][operator] = approved;
        emit ApprovalForAll(msg.sender, operator, approved);
        return true;
    }

    function safeTransferFrom(tag32 from, tag32 to, uint256 id, uint256 amount, bytes memory data) external returns (bool) {
        require(to != tag32(0), "FRC1155: transfer to zero");
        require(msg.sender == from || isApprovedForAll[from][msg.sender], "FRC1155: not authorized");
        require(balanceOf[from][id] >= amount, "FRC1155: insufficient balance");
        balanceOf[from][id] -= amount;
        balanceOf[to][id] += amount;
        emit TransferSingle(msg.sender, from, to, id, amount);
        return true;
    }

    function safeBatchTransferFrom(tag32 from, tag32 to, uint256[] memory ids, uint256[] memory amounts, bytes memory data) external returns (bool) {
        require(to != tag32(0), "FRC1155: transfer to zero");
        require(msg.sender == from || isApprovedForAll[from][msg.sender], "FRC1155: not authorized");
        uint64 n = ids.length;
        require(n == amounts.length, "FRC1155: length mismatch");
        uint64 i = 0;
        while (i < n) {
            uint256 id = ids[i];
            uint256 amt = amounts[i];
            require(balanceOf[from][id] >= amt, "FRC1155: insufficient balance");
            balanceOf[from][id] -= amt;
            balanceOf[to][id] += amt;
            emit TransferSingle(msg.sender, from, to, id, amt);
            i += 1;
        }
        return true;
    }
}
