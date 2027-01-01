// SPDX-License-Identifier: MIT
pragma forlica ^0.8.0;

/// @title FIP-1967 Standard Initializable Guard (Forlica Stdlib, tag40-native)
/// @notice Prevents re-initialization of proxied implementations and allows locking
///         bare implementation contracts via `disableInitializers()`.
/// @dev All privileged mutations strictly reject anonymous zero callers (`msg.sender == tag40(0)`),
///      eliminating FIP-103 Mode A sentinel-collision takeovers on uninitialized proxies.
interface IInitializable {
    event Initialized(uint64 version);

    function initializedVersion() external view returns (uint64);
    function isInitialized() external view returns (bool);
}

contract Initializable is IInitializable {
    uint64 public initializedVersion;
    bool public initializersDisabled;
    tag40 public owner;
    tag40 public deployer;

    constructor() {
        require(msg.sender != tag40(0), "Initializable: zero deployer");
        deployer = msg.sender;
        initializersDisabled = true;
        initializedVersion = 18446744073709551615;
    }

    function isInitialized() external view returns (bool) {
        return initializedVersion > 0;
    }

    /// @notice One-time initializer (MUST be invoked atomically via proxy constructor `initData`,
    ///         or by the proxy admin stored in `FIP1967_ADMIN_SLOT`).
    function initialize(tag40 initialOwner) external returns (bool) {
        require(msg.sender != tag40(0), "Initializable: zero caller");
        require(!initializersDisabled, "Initializable: disabled");
        require(initializedVersion == 0, "Initializable: already initialized");
        require(initialOwner != tag40(0), "Initializable: zero owner");
        bytes32 adminSlot = sload(FIP1967_ADMIN_SLOT);
        bytes32 initDeployer = sload(sha3("fort:proxy:init-deployer:v1:"));
        require(
            adminSlot != bytes32(0)
                && (bytes32(msg.sender) == adminSlot
                    || (initDeployer != bytes32(0) && bytes32(msg.sender) == initDeployer)),
            "Initializable: only proxy admin"
        );
        initializedVersion = 1;
        owner = initialOwner;
        emit Initialized(1);
        return true;
    }

    /// @notice Strictly owner-gated upgrade re-initializer for already-initialized proxies.
    function reinitialize(uint64 version) external returns (bool) {
        require(msg.sender != tag40(0), "Initializable: zero caller");
        require(!initializersDisabled, "Initializable: disabled");
        require(initializedVersion > 0, "Initializable: not initialized");
        require(owner != tag40(0) && msg.sender == owner, "Initializable: only owner");
        require(version > initializedVersion, "Initializable: version not increasing");
        initializedVersion = version;
        emit Initialized(version);
        return true;
    }

    /// @notice Irreversibly locks this bare implementation contract against direct initialization.
    ///         Only the contract owner (once initialized, non-zero) or the bare implementation deployer
    ///         (where `constructor()` set `deployer`, never set on an uninitialized proxy) may lock.
    function disableInitializers() external returns (bool) {
        require(msg.sender != tag40(0), "Initializable: zero caller");
        require(
            (owner != tag40(0) && msg.sender == owner)
                || (initializedVersion == 0 && deployer != tag40(0) && msg.sender == deployer),
            "Initializable: unauthorized"
        );
        initializersDisabled = true;
        initializedVersion = 18446744073709551615;
        return true;
    }
}
