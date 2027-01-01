// SPDX-License-Identifier: MIT
pragma forlica ^0.8.0;

/// @title FRC-165 Standard Interface Detection
interface IFRC165 {
    function supportsInterface(bytes4 interfaceId) external view returns (bool);
}

/// @title FRC-1155 Multi-Token Batch Standard (tag40-native)
interface IFRC1155 {
    event TransferSingle(tag40 indexed operator, tag40 indexed from, tag40 indexed to, uint256 id, uint256 value);
    event TransferBatch(tag40 indexed operator, tag40 indexed from, tag40 indexed to, uint256[] ids, uint256[] values);
    event ApprovalForAll(tag40 indexed account, tag40 indexed operator, bool approved);

    function balanceOf(tag40 account, uint256 id) external view returns (uint256);
    function balanceOfBatch(tag40[] memory accounts, uint256[] memory ids) external view returns (uint256[] memory);
    function setApprovalForAll(tag40 operator, bool approved) external returns (bool);
    function isApprovedForAll(tag40 account, tag40 operator) external view returns (bool);
    function safeTransferFrom(tag40 from, tag40 to, uint256 id, uint256 amount, bytes memory data) external returns (bool);
    function safeBatchTransferFrom(tag40 from, tag40 to, uint256[] memory ids, uint256[] memory amounts, bytes memory data) external returns (bool);
    function uri(uint256 id) external view returns (string memory);
}

/// @title IFRC1155Receiver — Contract Receiver Hook Interface for FRC-1155 Push Transfers
interface IFRC1155Receiver {
    function onFRC1155Received(
        bytes40 operator,
        bytes40 from,
        uint256 id,
        uint256 value,
        bytes memory data
    ) external returns (bytes4);

    function onFRC1155BatchReceived(
        bytes40 operator,
        bytes40 from,
        uint256[] memory ids,
        uint256[] memory values,
        bytes memory data
    ) external returns (bytes4);
}

/// @title IFRC1155Push — Single-Tx Push-Transfer Extension for Contract-Scoped EOAs
interface IFRC1155Push {
    function transferAndCall(address to, uint256 id, uint256 amount, bytes memory data) external returns (bool);
    function batchTransferAndCall(address to, uint256[] memory ids, uint256[] memory amounts, bytes memory data) external returns (bool);
}

/// @title Reference FRC-1155 Multi-Token Contract in Forlica
/// @notice Hardened with native `tag40` checksum verification, immutable per-id `tokenUris`, atomic
///         `TransferBatch` events, zero-caller guards, and real `IFRC1155Receiver` callbacks.
contract FRC1155 is IFRC1155, IFRC1155Push, IFRC165 {
    string public baseUri;
    tag40 public minter;

    mapping(tag40 => mapping(uint256 => uint256)) public balanceOf;
    mapping(tag40 => mapping(tag40 => bool)) public isApprovedForAll;
    mapping(uint256 => string) public tokenUris;
    mapping(uint256 => bool) private tokenUriSet;

    constructor(string memory _baseUri) {
        require(msg.sender != tag40(0), "FRC1155: zero minter");
        baseUri = _baseUri;
        minter = msg.sender;
    }

    function mint(tag40 to, uint256 id, uint256 amount, string memory tokenUri) external returns (bool) {
        require(msg.sender != tag40(0) && msg.sender == minter, "FRC1155: only minter");
        require(to != tag40(0), "FRC1155: mint to zero");
        balanceOf[to][id] += amount;
        // Immutable URI once set on first mint (`FRC-004`).
        if (!tokenUriSet[id]) {
            tokenUris[id] = tokenUri;
            tokenUriSet[id] = true;
        }
        emit TransferSingle(msg.sender, tag40(0), to, id, amount);
        return true;
    }

    function uri(uint256 id) external view returns (string memory) {
        return tokenUris[id];
    }

    function balanceOfBatch(tag40[] memory accounts, uint256[] memory ids) external view returns (uint256[] memory) {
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

    function setApprovalForAll(tag40 operator, bool approved) external returns (bool) {
        require(msg.sender != tag40(0), "FRC1155: zero caller");
        require(operator != tag40(0), "FRC1155: zero operator");
        require(operator != msg.sender, "FRC1155: approve to caller");
        isApprovedForAll[msg.sender][operator] = approved;
        emit ApprovalForAll(msg.sender, operator, approved);
        return true;
    }

    function _transferSingle(tag40 from, tag40 to, uint256 id, uint256 amount) internal {
        require(msg.sender != tag40(0), "FRC1155: zero caller");
        require(from != tag40(0), "FRC1155: transfer from zero");
        require(to != tag40(0), "FRC1155: transfer to zero");
        require(msg.sender == from || isApprovedForAll[from][msg.sender], "FRC1155: not authorized");
        require(balanceOf[from][id] >= amount, "FRC1155: insufficient balance");
        balanceOf[from][id] -= amount;
        balanceOf[to][id] += amount;
        emit TransferSingle(msg.sender, from, to, id, amount);
    }

    function _transferBatch(tag40 from, tag40 to, uint256[] memory ids, uint256[] memory amounts) internal {
        require(msg.sender != tag40(0), "FRC1155: zero caller");
        require(from != tag40(0), "FRC1155: transfer from zero");
        require(to != tag40(0), "FRC1155: transfer to zero");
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
            i += 1;
        }
        emit TransferBatch(msg.sender, from, to, ids, amounts);
    }

    /// @notice Transfers `amount` of `id` from `from` to `to` and unconditionally invokes
    ///         `IFRC1155Receiver(address(to)).onFRC1155Received` (CEI order) whenever `address(to)`
    ///         is a deployed contract, even when `data.length == 0` (`FRC-003`).
    function safeTransferFrom(tag40 from, tag40 to, uint256 id, uint256 amount, bytes memory data) external returns (bool) {
        _transferSingle(from, to, id, amount);
        try IFRC1155Receiver(address(to)).onFRC1155Received(bytes40(msg.sender), bytes40(from), id, amount, data) returns (bytes4 magic) {
            require(magic == IFRC1155Receiver.onFRC1155Received.selector, "FRC1155: receiver rejected");
        } catch Error(string memory reason) {
            require(
                data.length == 0 && sha3(reason) == sha3("call-contract target has no deployed code"),
                "FRC1155: receiver rejected"
            );
        }
        return true;
    }

    /// @notice Atomically transfers a batch of `(ids, amounts)`, emits `TransferBatch`, and
    ///         unconditionally invokes `IFRC1155Receiver(address(to)).onFRC1155BatchReceived` whenever
    ///         `address(to)` is a deployed contract, even when `data.length == 0` (`FRC-003`).
    function safeBatchTransferFrom(tag40 from, tag40 to, uint256[] memory ids, uint256[] memory amounts, bytes memory data) external returns (bool) {
        _transferBatch(from, to, ids, amounts);
        try IFRC1155Receiver(address(to)).onFRC1155BatchReceived(bytes40(msg.sender), bytes40(from), ids, amounts, data) returns (bytes4 magic) {
            require(magic == IFRC1155Receiver.onFRC1155BatchReceived.selector, "FRC1155: batch receiver rejected");
        } catch Error(string memory reason) {
            require(
                data.length == 0 && sha3(reason) == sha3("call-contract target has no deployed code"),
                "FRC1155: batch receiver rejected"
            );
        }
        return true;
    }

    /// @notice Unconditional push-transfer + `onFRC1155Received` hook for single-tx EOA contract deposits.
    function transferAndCall(address to, uint256 id, uint256 amount, bytes memory data) external returns (bool) {
        require(to != address(0), "FRC1155: transfer to zero");
        _transferSingle(msg.sender, tag40.forSelf(to), id, amount);
        bytes4 magic = IFRC1155Receiver(to).onFRC1155Received(bytes40(msg.sender), bytes40(msg.sender), id, amount, data);
        require(magic == IFRC1155Receiver.onFRC1155Received.selector, "FRC1155: receiver rejected");
        return true;
    }

    /// @notice Unconditional batch push-transfer + `onFRC1155BatchReceived` hook for single-tx EOA deposits.
    function batchTransferAndCall(address to, uint256[] memory ids, uint256[] memory amounts, bytes memory data) external returns (bool) {
        require(to != address(0), "FRC1155: transfer to zero");
        _transferBatch(msg.sender, tag40.forSelf(to), ids, amounts);
        bytes4 magic = IFRC1155Receiver(to).onFRC1155BatchReceived(bytes40(msg.sender), bytes40(msg.sender), ids, amounts, data);
        require(magic == IFRC1155Receiver.onFRC1155BatchReceived.selector, "FRC1155: batch receiver rejected");
        return true;
    }
}
