// SPDX-License-Identifier: MIT
pragma forlica ^0.1.0;

/// @title FRC-165 Standard Interface Detection
interface IFRC165 {
    function supportsInterface(bytes4 interfaceId) external view returns (bool);
}

/// @title FRC-20 Fungible Share Interface (`0xb03c3088`)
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

/// @title FRC-4626 Tokenized Vault Standard (`0x8f78cd9b`)
interface IFRC4626 {
    event Deposit(tag32 indexed sender, tag32 indexed owner, uint256 assets, uint256 shares);
    event Withdraw(tag32 indexed sender, tag32 indexed receiver, tag32 indexed owner, uint256 assets, uint256 shares);

    function asset() external view returns (tag32);
    function totalAssets() external view returns (uint256);
    function convertToShares(uint256 assets) external view returns (uint256);
    function convertToAssets(uint256 shares) external view returns (uint256);
    function deposit(uint256 assets, tag32 receiver) external returns (uint256);
    function mint(uint256 shares, tag32 receiver) external returns (uint256);
    function withdraw(uint256 assets, tag32 receiver, tag32 owner) external returns (uint256);
    function redeem(uint256 shares, tag32 receiver, tag32 owner) external returns (uint256);
}

/// @title Reference FRC-4626 Tokenized Vault in Forlica (integer-only uint256 math)
/// @notice Uses +1 virtual share/asset offset and vault-favoring rounding direction
///         (floor on deposit/redeem, ceil on mint/withdraw) to mitigate inflation attacks.
contract FRC4626 is IFRC4626, IFRC20, IFRC165 {
    string public name;
    string public symbol;
    uint8 public decimals;
    string public iconUrl;
    tag32 public asset;
    tag32 public yieldManager;
    uint256 public totalSupply;
    uint256 public totalAssets;

    mapping(tag32 => uint256) public balanceOf;
    mapping(tag32 => mapping(tag32 => uint256)) public allowance;

    constructor(
        string memory _name,
        string memory _symbol,
        uint8 _decimals,
        string memory _iconUrl,
        tag32 _asset
    ) {
        require(_asset != tag32(0), "FRC4626: zero asset");
        name = _name;
        symbol = _symbol;
        decimals = _decimals;
        iconUrl = _iconUrl;
        asset = _asset;
        yieldManager = msg.sender;
        totalSupply = 0;
        totalAssets = 0;
    }

    function accrueYield(uint256 yieldAssets) external returns (bool) {
        require(msg.sender == yieldManager, "FRC4626: only manager");
        totalAssets += yieldAssets;
        return true;
    }

    /// @notice Floor conversion with asymmetric 1000:1 virtual offset (`[FRC4626-L01]`) resisting first-depositor inflation.
    function convertToShares(uint256 assets) external view returns (uint256) {
        return (assets * (totalSupply + 1000)) / (totalAssets + 1);
    }

    /// @notice Floor conversion: floor(shares * (totalAssets + 1) / (totalSupply + 1000))
    function convertToAssets(uint256 shares) external view returns (uint256) {
        return (shares * (totalAssets + 1)) / (totalSupply + 1000);
    }

    /// `[FRC4626-C01]` Accounting-only vault requires authorized `yieldManager` (custodian) to credit deposits.
    function deposit(uint256 assets, tag32 receiver) external returns (uint256) {
        require(msg.sender == yieldManager, "FRC4626: only custodian");
        require(receiver != tag32(0), "FRC4626: zero receiver");
        require(assets > 0, "FRC4626: zero assets");
        uint256 shares = (assets * (totalSupply + 1000)) / (totalAssets + 1);
        require(shares > 0, "FRC4626: zero shares");
        totalAssets += assets;
        totalSupply += shares;
        balanceOf[receiver] += shares;
        emit Transfer(tag32(0), receiver, shares);
        emit Deposit(msg.sender, receiver, assets, shares);
        return shares;
    }

    /// @notice Mint exact `shares` charging ceil(shares * (totalAssets + 1) / (totalSupply + 1000)) assets.
    function mint(uint256 shares, tag32 receiver) external returns (uint256) {
        require(msg.sender == yieldManager, "FRC4626: only custodian");
        require(receiver != tag32(0), "FRC4626: zero receiver");
        require(shares > 0, "FRC4626: zero shares");
        uint256 num = shares * (totalAssets + 1);
        uint256 den = totalSupply + 1000;
        uint256 assets = (num + den - 1) / den;
        totalAssets += assets;
        totalSupply += shares;
        balanceOf[receiver] += shares;
        emit Transfer(tag32(0), receiver, shares);
        emit Deposit(msg.sender, receiver, assets, shares);
        return assets;
    }

    /// @notice Withdraw exact `assets` burning ceil(assets * (totalSupply + 1000) / (totalAssets + 1)) shares.
    function withdraw(uint256 assets, tag32 receiver, tag32 owner) external returns (uint256) {
        require(receiver != tag32(0), "FRC4626: zero receiver");
        require(assets > 0 && assets <= totalAssets, "FRC4626: invalid assets");
        uint256 num = assets * (totalSupply + 1000);
        uint256 den = totalAssets + 1;
        uint256 shares = (num + den - 1) / den;
        require(shares > 0 && balanceOf[owner] >= shares, "FRC4626: insufficient shares");
        if (msg.sender != owner) {
            require(allowance[owner][msg.sender] >= shares, "FRC4626: insufficient allowance");
            allowance[owner][msg.sender] -= shares;
        }
        balanceOf[owner] -= shares;
        totalSupply -= shares;
        totalAssets -= assets;
        emit Transfer(owner, tag32(0), shares);
        emit Withdraw(msg.sender, receiver, owner, assets, shares);
        return shares;
    }

    function redeem(uint256 shares, tag32 receiver, tag32 owner) external returns (uint256) {
        require(receiver != tag32(0), "FRC4626: zero receiver");
        require(shares > 0 && balanceOf[owner] >= shares, "FRC4626: insufficient shares");
        uint256 assets = (shares * (totalAssets + 1)) / (totalSupply + 1000);
        require(assets > 0, "FRC4626: zero assets");
        require(assets <= totalAssets, "FRC4626: insufficient liquidity");
        if (msg.sender != owner) {
            require(allowance[owner][msg.sender] >= shares, "FRC4626: insufficient allowance");
            allowance[owner][msg.sender] -= shares;
        }
        balanceOf[owner] -= shares;
        totalSupply -= shares;
        totalAssets -= assets;
        emit Transfer(owner, tag32(0), shares);
        emit Withdraw(msg.sender, receiver, owner, assets, shares);
        return assets;
    }

    function transfer(tag32 to, uint256 amount) external returns (bool) {
        require(to != tag32(0), "FRC4626: transfer to zero");
        require(balanceOf[msg.sender] >= amount, "FRC4626: insufficient balance");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        emit Transfer(msg.sender, to, amount);
        return true;
    }

    function approve(tag32 spender, uint256 amount) external returns (bool) {
        require(spender != tag32(0), "FRC4626: approve to zero");
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    function transferFrom(tag32 from, tag32 to, uint256 amount) external returns (bool) {
        require(to != tag32(0), "FRC4626: transfer to zero");
        require(allowance[from][msg.sender] >= amount, "FRC4626: insufficient allowance");
        require(balanceOf[from] >= amount, "FRC4626: insufficient balance");
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        emit Transfer(from, to, amount);
        return true;
    }
}
