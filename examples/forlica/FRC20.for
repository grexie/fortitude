// SPDX-License-Identifier: MIT
pragma forlica ^0.1.0;

/// @title FRC-165 Standard Interface Detection
interface IFRC165 {
    function supportsInterface(bytes4 interfaceId) external view returns (bool);
}

/// @title FRC-20 Fortitude Fungible Token Standard (uint256, SVG iconUrl, no core faucet)
interface IFRC20 {
    event Transfer(tag32 indexed from, tag32 indexed to, uint256 value);
    event Approval(tag32 indexed owner, tag32 indexed spender, uint256 value);

    function name() external view returns (string memory);
    function symbol() external view returns (string memory);
    function decimals() external view returns (uint8);
    function iconUrl() external view returns (string memory);
    function totalSupply() external view returns (uint256);
    function balanceOf(tag32 owner) external view returns (uint256);
    function transfer(tag32 to, uint256 amount) external returns (bool);
    function approve(tag32 spender, uint256 amount) external returns (bool);
    function allowance(tag32 owner, tag32 spender) external view returns (uint256);
    function transferFrom(tag32 from, tag32 to, uint256 amount) external returns (bool);
}

/// @title Reference FRC-20 Implementation in Forlica (.for)
/// @notice Compiles via `forc build examples/forlica/FRC20.for --solid frc20.solid --abi frc20.abi.json`
contract FRC20 is IFRC20, IFRC165 {
    string public name;
    string public symbol;
    uint8 public decimals;
    string public iconUrl;
    uint256 public totalSupply;
    tag32 public owner;
    bool public frozen;

    mapping(tag32 => uint256) public balanceOf;
    mapping(tag32 => mapping(tag32 => uint256)) public allowance;

    constructor(
        string memory _name,
        string memory _symbol,
        uint8 _decimals,
        string memory _iconUrl,
        uint256 _initialSupply,
        tag32 _initialHolder
    ) {
        require(_initialHolder != tag32(0), "FRC20: zero initial holder");
        name = _name;
        symbol = _symbol;
        decimals = _decimals;
        iconUrl = _iconUrl;
        totalSupply = _initialSupply;
        owner = msg.sender;
        frozen = false;
        balanceOf[_initialHolder] = _initialSupply;
        emit Transfer(tag32(0), _initialHolder, _initialSupply);
    }

    function freeze() external returns (bool) {
        require(msg.sender == owner, "FRC20: only owner");
        frozen = true;
        return true;
    }

    function unfreeze() external returns (bool) {
        require(msg.sender == owner, "FRC20: only owner");
        frozen = false;
        return true;
    }

    function transfer(tag32 to, uint256 amount) external returns (bool) {
        require(!frozen, "FRC20: frozen");
        require(to != tag32(0), "FRC20: zero recipient");
        tag32 sender = msg.sender;
        require(balanceOf[sender] >= amount, "FRC20: insufficient balance");
        balanceOf[sender] -= amount;
        balanceOf[to] += amount;
        emit Transfer(sender, to, amount);
        return true;
    }

    function approve(tag32 spender, uint256 amount) external returns (bool) {
        require(!frozen, "FRC20: frozen");
        tag32 sender = msg.sender;
        allowance[sender][spender] = amount;
        emit Approval(sender, spender, amount);
        return true;
    }

    function transferFrom(tag32 from, tag32 to, uint256 amount) external returns (bool) {
        require(!frozen, "FRC20: frozen");
        require(to != tag32(0), "FRC20: zero recipient");
        tag32 spender = msg.sender;
        require(allowance[from][spender] >= amount, "FRC20: insufficient allowance");
        require(balanceOf[from] >= amount, "FRC20: insufficient balance");
        allowance[from][spender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        emit Transfer(from, to, amount);
        return true;
    }
}
