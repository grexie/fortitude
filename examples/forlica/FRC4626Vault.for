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

/// @title IFRC20Receiver — Canonical Push-Deposit Callback Interface (`FRC-004` / `FRC-2634`)
interface IFRC20Receiver {
    function onFRC20Received(tag32 from, uint256 amount, bytes memory data) external returns (bytes4);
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
/// @notice Self-custodial tokenized vault over standard non-fee-on-transfer `IFRC20(asset)` tokens with:
///         - Standardized `IFRC20Receiver.onFRC20Received` push deposits (called by `FRC20.transferAndCall`
///           or `IFRC2634ScopedPermit.consumeScopedPermitAndCall`) measuring true received balance delta
///           against `trackedAssets`. (Requires standard non-FoT `IFRC20` assets unless callers call
///           `syncAssets()` before deposits; fee-on-transfer tokens are NOT supported with unsynced yield.)
///         - Full `previewDeposit`/`previewMint`/`previewWithdraw`/`previewRedeem` and `max*` views
///           matching executed vault-favoring rounding (floor on deposit/redeem, ceil on mint/withdraw)
///           with overflow-safe `uint128` deposit/mint ceilings (`FRC-007`).
///         - Asymmetric 1000:1 virtual share/asset offset (`decimals = asset.decimals() + 3`),
///           reentrancy lock, and zero-caller guards.
/// @dev IDENTITY SCOPING ON FORTITUDE:
///      Because EOA `msg.sender` is contract-scoped (`Poseidon2(spend_key, contract)`):
///      - EOA deposits MUST use `IFRC20Push(asset).transferAndCall(vault, assets, abi.encode(vaultReceiverTag))`
///        (or `abi.encode(vaultReceiverTag, minSharesOut)` for slippage protection) or
///        `IFRC2634ScopedPermit(asset).consumeScopedPermitAndCall(...)`, invoking `onFRC20Received`.
///      - Composable contract callers (`AAAccount`, routers) whose `msg.sender == contractAddress` on both
///        `asset` and `vault` may use `deposit()` / `mint()` directly after `approve()`.
///      - On `withdraw(assets, receiver, owner)` and `redeem(shares, receiver, owner)`:
///        `owner` is the **vault-scoped** share holder tag, whereas **`receiver` MUST be the recipient's
///        `asset`-scoped `tag32`** (or a canonical contract address). Passing a vault-scoped EOA tag as
///        `receiver` will strand underlying tokens on `IFRC20(asset)`!
contract FRC4626Vault is IFRC4626, IFRC20, IFRC20Receiver, IFRC165 {
    bytes4 private constant FRC20_RECEIVER_OK = bytes4(0x150b7a02);
    uint256 private constant MAX_SAFE_U128 = 340282366920938463463374607431768211455; // type(uint128).max

    string public name;
    string public symbol;
    uint8 public decimals;
    string public iconUrl;
    tag32 public asset;
    uint256 public totalSupply;
    uint256 public trackedAssets;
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
        uint8 assetDec = IFRC20(_asset).decimals();
        require(assetDec <= 33, "FRC4626: asset decimals overflow");
        uint8 enforcedDec = assetDec + 3;
        require(_decimals == 0 || _decimals == assetDec || _decimals == enforcedDec, "FRC4626: bad decimals");
        name = _name;
        symbol = _symbol;
        decimals = enforcedDec;
        iconUrl = _iconUrl;
        asset = _asset;
        totalSupply = 0;
        trackedAssets = 0;
    }

    function totalAssets() public view returns (uint256) {
        return IFRC20(asset).balanceOf(this.address);
    }

    /// @notice Synchronizes `trackedAssets` with live `IFRC20(asset).balanceOf(this.address)`
    ///         after direct yield donations so subsequent fee-on-transfer push deltas stay exact.
    function syncAssets() external nonReentrant returns (uint256) {
        uint256 live = totalAssets();
        trackedAssets = live;
        return live;
    }

    function convertToShares(uint256 assets) public view returns (uint256) {
        uint256 ta = totalAssets();
        return (assets * (totalSupply + 1000)) / (ta + 1);
    }

    function convertToAssets(uint256 shares) public view returns (uint256) {
        uint256 ta = totalAssets();
        return (shares * (ta + 1)) / (totalSupply + 1000);
    }

    /// @notice Exact floor preview matching `deposit(assets, receiver)` for non-fee-on-transfer tokens.
    function previewDeposit(uint256 assets) public view returns (uint256) {
        return convertToShares(assets);
    }

    /// @notice Exact ceil preview matching `mint(shares, receiver)` bit-for-bit.
    function previewMint(uint256 shares) public view returns (uint256) {
        if (shares == 0) {
            return 0;
        }
        uint256 ta = totalAssets();
        uint256 num = shares * (ta + 1);
        uint256 den = totalSupply + 1000;
        return (num + den - 1) / den;
    }

    /// @notice Exact ceil preview matching `withdraw(assets, receiver, owner)` bit-for-bit.
    function previewWithdraw(uint256 assets) public view returns (uint256) {
        if (assets == 0) {
            return 0;
        }
        uint256 ta = totalAssets();
        uint256 num = assets * (totalSupply + 1000);
        uint256 den = ta + 1;
        return (num + den - 1) / den;
    }

    /// @notice Exact floor preview matching `redeem(shares, receiver, owner)` bit-for-bit.
    function previewRedeem(uint256 shares) public view returns (uint256) {
        return convertToAssets(shares);
    }

    function maxDeposit(tag32 _receiver) external view returns (uint256) {
        if (_receiver == tag32(0) || _receiver == this.address) {
            return 0;
        }
        uint256 denom = totalSupply + 1000;
        uint256 head = type(uint256).max / denom;
        return head < MAX_SAFE_U128 ? head : MAX_SAFE_U128;
    }

    function maxMint(tag32 _receiver) external view returns (uint256) {
        if (_receiver == tag32(0) || _receiver == this.address) {
            return 0;
        }
        uint256 denom = totalAssets() + 1;
        uint256 head = type(uint256).max / denom;
        return head < MAX_SAFE_U128 ? head : MAX_SAFE_U128;
    }

    function maxWithdraw(tag32 owner) external view returns (uint256) {
        uint256 ta = totalAssets();
        uint256 a = convertToAssets(balanceOf[owner]);
        return a < ta ? a : ta;
    }

    function maxRedeem(tag32 owner) external view returns (uint256) {
        return balanceOf[owner];
    }

    /// @notice Pull-style deposit for composable contract callers (`AAAccount`, routers).
    ///         EOAs with contract-scoped caller tags MUST push via `IFRC20Push(asset).transferAndCall`
    ///         or `IFRC2634ScopedPermit(asset).consumeScopedPermitAndCall` -> `onFRC20Received`.
    function deposit(uint256 assets, tag32 receiver) external nonReentrant returns (uint256) {
        require(msg.sender != tag32(0), "FRC4626: zero caller");
        require(receiver != tag32(0), "FRC4626: zero receiver");
        require(receiver != this.address, "FRC4626: receiver is vault");
        require(assets > 0, "FRC4626: zero assets");
        // Measure actual received delta for fee-on-transfer safety under `nonReentrant`.
        uint256 balBefore = totalAssets();
        require(IFRC20(asset).transferFrom(msg.sender, this.address, assets), "FRC4626: transferFrom failed");
        uint256 balAfter = totalAssets();
        require(balAfter > balBefore, "FRC4626: zero received");
        uint256 received = balAfter - balBefore;
        uint256 shares = (received * (totalSupply + 1000)) / (balBefore + 1);
        require(shares > 0, "FRC4626: zero shares");
        trackedAssets = balAfter;
        totalSupply += shares;
        balanceOf[receiver] += shares;
        emit Transfer(tag32(0), receiver, shares);
        emit Deposit(msg.sender, receiver, received, shares);
        return shares;
    }

    /// @notice Pull-style exact-share mint for composable contract callers (`AAAccount`, routers).
    function mint(uint256 shares, tag32 receiver) external nonReentrant returns (uint256) {
        require(msg.sender != tag32(0), "FRC4626: zero caller");
        require(receiver != tag32(0), "FRC4626: zero receiver");
        require(receiver != this.address, "FRC4626: receiver is vault");
        require(shares > 0, "FRC4626: zero shares");
        uint256 ta = totalAssets();
        uint256 num = shares * (ta + 1);
        uint256 den = totalSupply + 1000;
        uint256 assets = (num + den - 1) / den;
        require(IFRC20(asset).transferFrom(msg.sender, this.address, assets), "FRC4626: transferFrom failed");
        uint256 balAfter = totalAssets();
        require(balAfter >= ta + assets, "FRC4626: short transfer");
        trackedAssets = balAfter;
        totalSupply += shares;
        balanceOf[receiver] += shares;
        emit Transfer(tag32(0), receiver, shares);
        emit Deposit(msg.sender, receiver, assets, shares);
        return assets;
    }

    /// @notice Canonical `IFRC20Receiver` push-deposit callback for contract-scoped EOA wallets.
    /// @dev Callable ONLY by `asset` immediately after crediting tokens into `this.address`
    ///      (via `FRC20.transferAndCall` or `IFRC2634ScopedPermit.consumeScopedPermitAndCall`).
    ///      - Measures real balance delta `balAfter - trackedAssets` and bounds credited deposit to
    ///        `received = min(balAfter - trackedAssets, amount)`, preventing both phantom-deposit
    ///        minting and theft of prior direct yield donations!
    ///      - `data` MUST be either:
    ///        * 32 bytes: `abi.encode(tag32 vaultReceiverTag)` (minSharesOut = 0)
    ///        * 64 bytes: `abi.encode(tag32 vaultReceiverTag, uint256 minSharesOut)`
    function onFRC20Received(tag32 from, uint256 amount, bytes memory data) external nonReentrant returns (bytes4) {
        require(msg.sender == asset, "FRC4626: only asset");
        require(amount > 0, "FRC4626: zero assets");
        tag32 receiver = tag32(0);
        uint256 minSharesOut = 0;
        if (data.length == 32) {
            receiver = abi.decode(data, (tag32));
        } else if (data.length == 64) {
            (tag32 decReceiver, uint256 decMin) = abi.decode(data, (tag32, uint256));
            receiver = decReceiver;
            minSharesOut = decMin;
        } else {
            revert("FRC4626: invalid callback data");
        }
        require(receiver != tag32(0), "FRC4626: zero receiver");
        require(receiver != this.address, "FRC4626: receiver is vault");

        uint256 balAfter = totalAssets();
        require(balAfter > trackedAssets, "FRC4626: zero received");
        uint256 delta = balAfter - trackedAssets;
        uint256 received = delta < amount ? delta : amount;
        require(received > 0, "FRC4626: zero received");
        uint256 balBefore = balAfter - received;

        uint256 shares = (received * (totalSupply + 1000)) / (balBefore + 1);
        require(shares > 0, "FRC4626: zero shares");
        require(shares >= minSharesOut, "FRC4626: slippage exceeded");

        trackedAssets = balAfter;
        totalSupply += shares;
        balanceOf[receiver] += shares;
        emit Transfer(tag32(0), receiver, shares);
        emit Deposit(from, receiver, received, shares);
        return FRC20_RECEIVER_OK;
    }

    /// @notice Withdraws exact `assets` to **`asset`-scoped `receiver`**, burning ceil-rounded shares from `owner`.
    /// @dev IMPORTANT: For EOA wallets, `receiver` MUST be the recipient's `IFRC20(asset)`-scoped `tag32`
    ///      (NOT their vault-scoped `msg.sender`), otherwise the transferred tokens cannot be spent on `asset`!
    function withdraw(uint256 assets, tag32 receiver, tag32 owner) external nonReentrant returns (uint256) {
        require(msg.sender != tag32(0), "FRC4626: zero caller");
        require(owner != tag32(0), "FRC4626: zero owner");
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
        trackedAssets = totalAssets();
        emit Transfer(owner, tag32(0), shares);
        emit Withdraw(msg.sender, receiver, owner, assets, shares);
        return shares;
    }

    /// @notice Redeems exact `shares` from `owner`, transferring floor-rounded `assets` to **`asset`-scoped `receiver`**.
    /// @dev IMPORTANT: For EOA wallets, `receiver` MUST be the recipient's `IFRC20(asset)`-scoped `tag32`!
    function redeem(uint256 shares, tag32 receiver, tag32 owner) external nonReentrant returns (uint256) {
        require(msg.sender != tag32(0), "FRC4626: zero caller");
        require(owner != tag32(0), "FRC4626: zero owner");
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
        trackedAssets = totalAssets();
        emit Transfer(owner, tag32(0), shares);
        emit Withdraw(msg.sender, receiver, owner, assets, shares);
        return assets;
    }

    function transfer(tag32 to, uint256 amount) external returns (bool) {
        require(msg.sender != tag32(0), "FRC4626: zero caller");
        require(to != tag32(0), "FRC4626: transfer to zero");
        require(balanceOf[msg.sender] >= amount, "FRC4626: insufficient balance");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        emit Transfer(msg.sender, to, amount);
        return true;
    }

    function approve(tag32 spender, uint256 amount) external returns (bool) {
        require(msg.sender != tag32(0), "FRC4626: zero caller");
        require(spender != tag32(0), "FRC4626: approve to zero");
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    function transferFrom(tag32 from, tag32 to, uint256 amount) external returns (bool) {
        require(msg.sender != tag32(0), "FRC4626: zero caller");
        require(from != tag32(0), "FRC4626: transfer from zero");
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
