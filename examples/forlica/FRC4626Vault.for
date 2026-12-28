// SPDX-License-Identifier: MIT
pragma forlica ^0.8.0;

/// @title FRC-165 Standard Interface Detection
interface IFRC165 {
    function supportsInterface(bytes4 interfaceId) external view returns (bool);
}

/// @title FRC-20 Fungible Token Interface (`0xb03c3088`)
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

/// @title Protocol V13 Composable FRC-4626 Vault (`FIP-114` Level 3 Cross-Contract Calls)
/// @notice Directly pulls and pushes underlying `IFRC20(asset)` tokens using typed V13
///         `call-contract` and queries live vault liquidity via `static-call` (`balanceOf`),
///         with 1000:1 virtual share/asset offset and vault-favoring rounding.
contract FRC4626Vault is IFRC4626, IFRC20, IFRC165 {
    string public name;
    string public symbol;
    uint8 public decimals;
    string public iconUrl;
    tag32 public asset;
    uint256 public totalSupply;
    bool private _entered;

    mapping(tag32 => uint256) public balanceOf;
    mapping(tag32 => mapping(tag32 => uint256)) public allowance;

    modifier nonReentrant() {
        require(!_entered, "FRC4626: reentrant");
        _entered = true;
        _;
        _entered = false;
    }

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
        totalSupply = 0;
    }

    function totalAssets() public view returns (uint256) {
        return IFRC20(asset).balanceOf(this.address);
    }

    function convertToShares(uint256 assets) public view returns (uint256) {
        uint256 ta = totalAssets();
        return (assets * (totalSupply + 1000)) / (ta + 1);
    }

    function convertToAssets(uint256 shares) public view returns (uint256) {
        uint256 ta = totalAssets();
        return (shares * (ta + 1)) / (totalSupply + 1000);
    }

    /// @notice Deposits `assets` of the underlying `IFRC20` token and mints vault shares to `receiver`.
    /// @dev On Fortitude, EOA `msg.sender` (`caller_tag`) is contract-scoped (`Poseidon2(spend_key, contract)`),
    ///      so `msg.sender` on `FRC4626Vault` differs from the same EOA's `msg.sender` on `IFRC20(asset)`.
    ///      Use `deposit()` from composable contract callers (such as `FIP-4337` `AAAccount` or a router,
    ///      whose `msg.sender` is its canonical contract address on every contract), or use the push-style
    ///      `onTokenDeposit()` callback invoked directly by `IFRC20(asset)` for single-step EOA deposits.
    function deposit(uint256 assets, tag32 receiver) external nonReentrant returns (uint256) {
        require(receiver != tag32(0), "FRC4626: zero receiver");
        require(assets > 0, "FRC4626: zero assets");
        // `[CONTRACT-H04]` Measure actual received delta for fee-on-transfer safety under `nonReentrant`.
        uint256 balBefore = totalAssets();
        require(IFRC20(asset).transferFrom(msg.sender, this.address, assets), "FRC4626: transferFrom failed");
        uint256 balAfter = totalAssets();
        require(balAfter > balBefore, "FRC4626: zero received");
        uint256 received = balAfter - balBefore;
        uint256 shares = (received * (totalSupply + 1000)) / (balBefore + 1);
        require(shares > 0, "FRC4626: zero shares");
        totalSupply += shares;
        balanceOf[receiver] += shares;
        emit Transfer(tag32(0), receiver, shares);
        emit Deposit(msg.sender, receiver, received, shares);
        return shares;
    }

    function mint(uint256 shares, tag32 receiver) external nonReentrant returns (uint256) {
        require(receiver != tag32(0), "FRC4626: zero receiver");
        require(shares > 0, "FRC4626: zero shares");
        uint256 ta = totalAssets();
        uint256 num = shares * (ta + 1);
        uint256 den = totalSupply + 1000;
        uint256 assets = (num + den - 1) / den;
        require(IFRC20(asset).transferFrom(msg.sender, this.address, assets), "FRC4626: transferFrom failed");
        uint256 balAfter = totalAssets();
        require(balAfter >= ta + assets, "FRC4626: short transfer");
        totalSupply += shares;
        balanceOf[receiver] += shares;
        emit Transfer(tag32(0), receiver, shares);
        emit Deposit(msg.sender, receiver, assets, shares);
        return assets;
    }

    /// @notice `[CRIT-1]` Push-style deposit callback for EOA callers with contract-scoped `caller_tag`s.
    /// @dev Callable ONLY by the underlying `asset` contract immediately after transferring `assets`
    ///      into `this.address` (e.g. via `transferAndCall`), avoiding cross-contract `caller_tag` mismatch.
    function onTokenDeposit(tag32 assetSender, uint256 assets, tag32 receiver) external nonReentrant returns (uint256) {
        require(msg.sender == asset, "FRC4626: only asset");
        require(receiver != tag32(0), "FRC4626: zero receiver");
        require(assets > 0, "FRC4626: zero assets");
        uint256 balAfter = totalAssets();
        require(balAfter >= assets, "FRC4626: assets not received");
        uint256 balBefore = balAfter - assets;
        uint256 shares = (assets * (totalSupply + 1000)) / (balBefore + 1);
        require(shares > 0, "FRC4626: zero shares");
        totalSupply += shares;
        balanceOf[receiver] += shares;
        emit Transfer(tag32(0), receiver, shares);
        emit Deposit(assetSender, receiver, assets, shares);
        return shares;
    }

    function withdraw(uint256 assets, tag32 receiver, tag32 owner) external nonReentrant returns (uint256) {
        require(receiver != tag32(0), "FRC4626: zero receiver");
        require(receiver != this.address, "FRC4626: receiver is vault");
        uint256 ta = totalAssets();
        require(assets > 0 && assets <= ta, "FRC4626: invalid assets");
        uint256 num = assets * (totalSupply + 1000);
        uint256 den = ta + 1;
        uint256 shares = (num + den - 1) / den;
        require(shares > 0 && balanceOf[owner] >= shares, "FRC4626: insufficient shares");
        if (msg.sender != owner) {
            require(allowance[owner][msg.sender] >= shares, "FRC4626: insufficient allowance");
            allowance[owner][msg.sender] -= shares;
        }
        balanceOf[owner] -= shares;
        totalSupply -= shares;
        require(IFRC20(asset).transfer(receiver, assets), "FRC4626: transfer failed");
        emit Transfer(owner, tag32(0), shares);
        emit Withdraw(msg.sender, receiver, owner, assets, shares);
        return shares;
    }

    function redeem(uint256 shares, tag32 receiver, tag32 owner) external nonReentrant returns (uint256) {
        require(receiver != tag32(0), "FRC4626: zero receiver");
        require(receiver != this.address, "FRC4626: receiver is vault");
        require(shares > 0 && balanceOf[owner] >= shares, "FRC4626: insufficient shares");
        uint256 assets = convertToAssets(shares);
        require(assets > 0, "FRC4626: zero assets");
        if (msg.sender != owner) {
            require(allowance[owner][msg.sender] >= shares, "FRC4626: insufficient allowance");
            allowance[owner][msg.sender] -= shares;
        }
        balanceOf[owner] -= shares;
        totalSupply -= shares;
        require(IFRC20(asset).transfer(receiver, assets), "FRC4626: transfer failed");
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
