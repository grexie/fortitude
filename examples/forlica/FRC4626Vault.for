// SPDX-License-Identifier: MIT
pragma forlica ^0.8.0;

/// @title FRC-165 Standard Interface Detection
interface IFRC165 {
    function supportsInterface(bytes4 interfaceId) external view returns (bool);
}

/// @title FRC-20 Fungible Share Interface (tag40-native)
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

/// @title IFRC20Receiver — Canonical Push-Deposit Callback Interface (`FRC-004` / `FRC-2634`)
interface IFRC20Receiver {
    function onFRC20Received(bytes40 from, uint256 amount, bytes memory data) external returns (bytes4);
}

/// @title FRC-4626 Tokenized Vault Standard (tag40-native)
interface IFRC4626 {
    event Deposit(bytes40 indexed sender, tag40 indexed owner, uint256 assets, uint256 shares);
    event Withdraw(tag40 indexed sender, bytes40 indexed receiver, tag40 indexed owner, uint256 assets, uint256 shares);

    function asset() external view returns (address);
    function totalAssets() external view returns (uint256);
    function convertToShares(uint256 assets) external view returns (uint256);
    function convertToAssets(uint256 shares) external view returns (uint256);
    function deposit(uint256 assets, tag40 receiver) external returns (uint256);
    function mint(uint256 shares, tag40 receiver) external returns (uint256);
    function withdraw(uint256 assets, bytes40 receiver, tag40 owner) external returns (uint256);
    function redeem(uint256 shares, bytes40 receiver, tag40 owner) external returns (uint256);
}

/// @title Protocol V13 Composable FRC-4626 Vault (`FIP-114` Level 3 Cross-Contract Calls, `tag40`-Native)
/// @notice Self-custodial tokenized vault over standard non-fee-on-transfer `IFRC20(asset)` tokens with:
///         - Standardized `IFRC20Receiver.onFRC20Received` push deposits (called by `FRC20.transferAndCall`
///           or `IFRC2634ScopedPermit.consumeScopedPermitAndCall`) measuring true received balance delta
///           against `trackedAssets`.
///         - Native Solid VM `tag40` (`ft1...` Base36) contract+chain checksum verification:
///           * `receiver` in `deposit`/`mint`/`onFRC20Received` is verified against `(chainId, vault)`.
///           * `receiver` in `withdraw`/`redeem` is passed as `bytes40` and verified on arrival by
///             `IFRC20(asset).transfer(...)` against `(chainId, asset)`, permanently eliminating the
///             cross-contract stranded-funds footgun!
///         - Full `previewDeposit`/`previewMint`/`previewWithdraw`/`previewRedeem` and `max*` views
///           matching executed vault-favoring rounding (floor on deposit/redeem, ceil on mint/withdraw)
///           with overflow-safe `uint128` deposit/mint ceilings (`FRC-007`).
///         - Asymmetric 1000:1 virtual share/asset offset (`decimals = asset.decimals() + 3`),
///           reentrancy lock, and zero-caller guards.
contract FRC4626Vault is IFRC4626, IFRC20, IFRC20Receiver, IFRC165 {
    bytes4 private constant FRC20_RECEIVER_OK = bytes4(0x150b7a02);
    uint256 private constant MAX_SAFE_U128 = 340282366920938463463374607431768211455; // type(uint128).max

    string public name;
    string public symbol;
    uint8 public decimals;
    string public iconUrl;
    address public asset;
    uint256 public totalSupply;
    uint256 public trackedAssets;
    bool private _entered;

    mapping(tag40 => uint256) public balanceOf;
    mapping(tag40 => mapping(tag40 => uint256)) public allowance;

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
        address _asset
    ) {
        require(_asset != address(0), "FRC4626: zero asset");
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
    ///         after direct yield donations so subsequent push deltas stay exact.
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

    function maxDeposit(tag40 _receiver) external view returns (uint256) {
        if (_receiver == tag40(0) || _receiver == tag40.forSelf(this.address)) {
            return 0;
        }
        uint256 denom = totalSupply + 1000;
        uint256 head = type(uint256).max / denom;
        return head < MAX_SAFE_U128 ? head : MAX_SAFE_U128;
    }

    function maxMint(tag40 _receiver) external view returns (uint256) {
        if (_receiver == tag40(0) || _receiver == tag40.forSelf(this.address)) {
            return 0;
        }
        uint256 denom = totalAssets() + 1;
        uint256 head = type(uint256).max / denom;
        return head < MAX_SAFE_U128 ? head : MAX_SAFE_U128;
    }

    function maxWithdraw(tag40 owner) external view returns (uint256) {
        uint256 ta = totalAssets();
        uint256 a = convertToAssets(balanceOf[owner]);
        return a < ta ? a : ta;
    }

    function maxRedeem(tag40 owner) external view returns (uint256) {
        return balanceOf[owner];
    }

    /// @notice Pull-style deposit for composable contract callers (`AAAccount`, routers).
    ///         EOAs with contract-scoped caller tags MUST push via `IFRC20Push(asset).transferAndCall`
    ///         or `IFRC2634ScopedPermit(asset).consumeScopedPermitAndCall` -> `onFRC20Received`.
    function deposit(uint256 assets, tag40 receiver) external nonReentrant returns (uint256) {
        require(msg.sender != tag40(0), "FRC4626: zero caller");
        require(receiver != tag40(0), "FRC4626: zero receiver");
        require(receiver != tag40.forSelf(this.address), "FRC4626: receiver is vault");
        require(assets > 0, "FRC4626: zero assets");
        uint256 balBefore = totalAssets();
        bytes40 callerAssetTag = tag40.forContract(bytes32(msg.sender), asset);
        require(IFRC20(asset).transferFrom(callerAssetTag, this.address, assets), "FRC4626: transferFrom failed");
        uint256 balAfter = totalAssets();
        require(balAfter > balBefore, "FRC4626: zero received");
        uint256 received = balAfter - balBefore;
        uint256 shares = (received * (totalSupply + 1000)) / (balBefore + 1);
        require(shares > 0, "FRC4626: zero shares");
        trackedAssets = balAfter;
        totalSupply += shares;
        balanceOf[receiver] += shares;
        emit Transfer(tag40(0), receiver, shares);
        emit Deposit(bytes40(msg.sender), receiver, received, shares);
        return shares;
    }

    /// @notice Pull-style exact-share mint for composable contract callers (`AAAccount`, routers).
    function mint(uint256 shares, tag40 receiver) external nonReentrant returns (uint256) {
        require(msg.sender != tag40(0), "FRC4626: zero caller");
        require(receiver != tag40(0), "FRC4626: zero receiver");
        require(receiver != tag40.forSelf(this.address), "FRC4626: receiver is vault");
        require(shares > 0, "FRC4626: zero shares");
        uint256 ta = totalAssets();
        uint256 num = shares * (ta + 1);
        uint256 den = totalSupply + 1000;
        uint256 assets = (num + den - 1) / den;
        bytes40 callerAssetTag = tag40.forContract(bytes32(msg.sender), asset);
        require(IFRC20(asset).transferFrom(callerAssetTag, this.address, assets), "FRC4626: transferFrom failed");
        uint256 balAfter = totalAssets();
        require(balAfter >= ta + assets, "FRC4626: short transfer");
        trackedAssets = balAfter;
        totalSupply += shares;
        balanceOf[receiver] += shares;
        emit Transfer(tag40(0), receiver, shares);
        emit Deposit(bytes40(msg.sender), receiver, assets, shares);
        return assets;
    }

    /// @notice Canonical `IFRC20Receiver` push-deposit callback for contract-scoped EOA wallets.
    /// @dev Callable ONLY by `asset` immediately after crediting tokens into `this.address`.
    ///      - `data` MUST be either:
    ///        * 40 bytes: `abi.encode(tag40 vaultReceiverTag)` (minSharesOut = 0)
    ///        * 72 bytes: `abi.encode(tag40 vaultReceiverTag, uint256 minSharesOut)`
    ///      - Solid VM automatically checksum-verifies `vaultReceiverTag` against `(chainId, vault)`
    ///        during `abi.decode(data, (tag40, ...))`, reverting on wrong-contract/wrong-chain tags.
    function onFRC20Received(bytes40 from, uint256 amount, bytes memory data) external nonReentrant returns (bytes4) {
        require(msg.sender == tag40.forSelf(asset), "FRC4626: only asset");
        require(amount > 0, "FRC4626: zero assets");
        tag40 receiver = tag40(0);
        uint256 minSharesOut = 0;
        if (data.length == 40) {
            receiver = abi.decode(data, (tag40));
        } else if (data.length == 72) {
            (tag40 decReceiver, uint256 decMin) = abi.decode(data, (tag40, uint256));
            receiver = decReceiver;
            minSharesOut = decMin;
        } else {
            revert("FRC4626: invalid callback data");
        }
        require(receiver != tag40(0), "FRC4626: zero receiver");
        require(receiver != tag40.forSelf(this.address), "FRC4626: receiver is vault");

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
        emit Transfer(tag40(0), receiver, shares);
        emit Deposit(from, receiver, received, shares);
        return FRC20_RECEIVER_OK;
    }

    /// @notice Withdraws exact `assets` to **`asset`-scoped `receiver` (`bytes40`)**, burning ceil-rounded
    ///         shares from `owner`. Solid VM inside `IFRC20(asset).transfer` enforces `receiver`'s 64-bit
    ///         checksum against `(chainId, asset)`, reverting if a vault-scoped tag is mistakenly supplied.
    function withdraw(uint256 assets, bytes40 receiver, tag40 owner) external nonReentrant returns (uint256) {
        require(msg.sender != tag40(0), "FRC4626: zero caller");
        require(owner != tag40(0), "FRC4626: zero owner");
        require(receiver != bytes40(0), "FRC4626: zero receiver");
        require(receiver != tag40.forContract(this.address, asset), "FRC4626: receiver is vault");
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
        emit Transfer(owner, tag40(0), shares);
        emit Withdraw(msg.sender, receiver, owner, assets, shares);
        return shares;
    }

    /// @notice Redeems exact `shares` from `owner`, transferring floor-rounded `assets` to
    ///         **`asset`-scoped `receiver` (`bytes40`)**, verified on-chain by `IFRC20(asset)`.
    function redeem(uint256 shares, bytes40 receiver, tag40 owner) external nonReentrant returns (uint256) {
        require(msg.sender != tag40(0), "FRC4626: zero caller");
        require(owner != tag40(0), "FRC4626: zero owner");
        require(receiver != bytes40(0), "FRC4626: zero receiver");
        require(receiver != tag40.forContract(this.address, asset), "FRC4626: receiver is vault");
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
        emit Transfer(owner, tag40(0), shares);
        emit Withdraw(msg.sender, receiver, owner, assets, shares);
        return assets;
    }

    function transfer(tag40 to, uint256 amount) external returns (bool) {
        require(msg.sender != tag40(0), "FRC4626: zero caller");
        require(to != tag40(0), "FRC4626: transfer to zero");
        require(balanceOf[msg.sender] >= amount, "FRC4626: insufficient balance");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        emit Transfer(msg.sender, to, amount);
        return true;
    }

    function approve(tag40 spender, uint256 amount) external returns (bool) {
        require(msg.sender != tag40(0), "FRC4626: zero caller");
        require(spender != tag40(0), "FRC4626: approve to zero");
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    function transferFrom(tag40 from, tag40 to, uint256 amount) external returns (bool) {
        require(msg.sender != tag40(0), "FRC4626: zero caller");
        require(from != tag40(0), "FRC4626: transfer from zero");
        require(to != tag40(0), "FRC4626: transfer to zero");
        require(allowance[from][msg.sender] >= amount, "FRC4626: insufficient allowance");
        require(balanceOf[from] >= amount, "FRC4626: insufficient balance");
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        emit Transfer(from, to, amount);
        return true;
    }
}
