// SPDX-License-Identifier: MIT
pragma forlica ^0.8.0;

/// @title FRC-165 Standard Interface Detection
interface IFRC165 {
    function supportsInterface(bytes4 interfaceId) external view returns (bool);
}

/// @title FRC-20 Fortitude Fungible Token Standard (tag40-native, uint256, SVG iconUrl, no core faucet)
interface IFRC20 {
    event Transfer(tag40 indexed from, tag40 indexed to, uint256 value);
    event Approval(tag40 indexed owner, tag40 indexed spender, uint256 value);

    function name() external view returns (string memory);
    function symbol() external view returns (string memory);
    function decimals() external view returns (uint8);
    function iconUrl() external view returns (string memory);
    function totalSupply() external view returns (uint256);
    function balanceOf(tag40 owner) external view returns (uint256);
    function transfer(tag40 to, uint256 amount) external returns (bool);
    function approve(tag40 spender, uint256 amount) external returns (bool);
    function allowance(tag40 owner, tag40 spender) external view returns (uint256);
    function transferFrom(tag40 from, tag40 to, uint256 amount) external returns (bool);
}

/// @title IFRC20Receiver — Atomic Push-Deposit Callback for Per-Contract Scoped Caller Tags
/// @notice `from` is passed as `bytes40` because it is a `tag40` checksummed for the calling
///         token contract, not for the receiver contract.
interface IFRC20Receiver {
    function onFRC20Received(bytes40 from, uint256 amount, bytes memory data) external returns (bytes4);
}

/// @title IFRC20Push — Single-Transaction Push Transfer Extension (`transferAndCall`)
/// @notice `to` is the target receiver contract's canonical 32-byte `address` (`fort1...`).
interface IFRC20Push {
    function transferAndCall(address to, uint256 amount, bytes memory data) external returns (bool);
}

/// @title Reference FRC-20 Implementation in Forlica (.for)
/// @notice Standard, non-custodial, unfreezable base FRC-20 token (admin freeze switches belong in
///         explicit opt-in extensions, never in the base reference token; see `FRC-009`).
///         Uses native Solid VM `tag40` (`ft1...` Base36) so any wrong-contract or wrong-chain
///         recipient tag automatically reverts at ABI entry before state mutation.
///         Implements `IFRC20Push.transferAndCall` -> `IFRC20Receiver.onFRC20Received` (`0x150b7a02`)
///         for single-tx EOA deposits into `FRC4626Vault` and DeFi routers under Fortitude's
///         per-contract scoped `caller_tag` model (`FRC-004`).
/// @dev Compiles via `forc build examples/forlica/FRC20.for --solid frc20.solid --abi frc20.abi.json`
contract FRC20 is IFRC20, IFRC20Push, IFRC165 {
    bytes4 private constant FRC20_RECEIVER_OK = bytes4(0x150b7a02);

    string public name;
    string public symbol;
    uint8 public decimals;
    string public iconUrl;
    uint256 public totalSupply;

    mapping(tag40 => uint256) public balanceOf;
    mapping(tag40 => mapping(tag40 => uint256)) public allowance;

    constructor(
        string memory _name,
        string memory _symbol,
        uint8 _decimals,
        string memory _iconUrl,
        uint256 _initialSupply,
        tag40 _initialHolder
    ) {
        require(_initialHolder != tag40(0), "FRC20: zero initial holder");
        name = _name;
        symbol = _symbol;
        decimals = _decimals;
        iconUrl = _iconUrl;
        totalSupply = _initialSupply;
        balanceOf[_initialHolder] = _initialSupply;
        emit Transfer(tag40(0), _initialHolder, _initialSupply);
    }

    function transfer(tag40 to, uint256 amount) external returns (bool) {
        tag40 sender = msg.sender;
        require(sender != tag40(0), "FRC20: zero caller");
        require(to != tag40(0), "FRC20: zero recipient");
        require(balanceOf[sender] >= amount, "FRC20: insufficient balance");
        balanceOf[sender] -= amount;
        balanceOf[to] += amount;
        emit Transfer(sender, to, amount);
        return true;
    }

    function approve(tag40 spender, uint256 amount) external returns (bool) {
        tag40 sender = msg.sender;
        require(sender != tag40(0), "FRC20: zero caller");
        require(spender != tag40(0), "FRC20: zero spender");
        allowance[sender][spender] = amount;
        emit Approval(sender, spender, amount);
        return true;
    }

    function transferFrom(tag40 from, tag40 to, uint256 amount) external returns (bool) {
        tag40 spender = msg.sender;
        require(spender != tag40(0), "FRC20: zero caller");
        require(from != tag40(0), "FRC20: zero sender");
        require(to != tag40(0), "FRC20: zero recipient");
        require(allowance[from][spender] >= amount, "FRC20: insufficient allowance");
        require(balanceOf[from] >= amount, "FRC20: insufficient balance");
        allowance[from][spender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        emit Transfer(from, to, amount);
        return true;
    }

    /// @notice Transfers `amount` to contract `to` and atomically invokes
    ///         `IFRC20Receiver(to).onFRC20Received(bytes40(msg.sender), amount, data)` in CEI order.
    function transferAndCall(address to, uint256 amount, bytes memory data) external returns (bool) {
        tag40 sender = msg.sender;
        require(sender != tag40(0), "FRC20: zero caller");
        require(to != address(0), "FRC20: zero recipient");
        require(balanceOf[sender] >= amount, "FRC20: insufficient balance");
        tag40 toTag = tag40.forSelf(to);
        balanceOf[sender] -= amount;
        balanceOf[toTag] += amount;
        emit Transfer(sender, toTag, amount);
        bytes4 magic = IFRC20Receiver(to).onFRC20Received(bytes40(sender), amount, data);
        require(magic == FRC20_RECEIVER_OK, "FRC20: receiver rejected");
        return true;
    }
}
