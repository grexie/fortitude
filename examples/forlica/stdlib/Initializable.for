// SPDX-License-Identifier: MIT
pragma forlica ^0.1.0;

/// @title FIP-1967 Standard Initializable Guard (Forlica Stdlib)
/// @notice Prevents re-initialization of proxied implementations and allows locking
///         bare implementation contracts via `disableInitializers()`.
interface IInitializable {
    event Initialized(uint64 version);

    function initializedVersion() external view returns (uint64);
    function isInitialized() external view returns (bool);
}

contract Initializable is IInitializable {
    uint64 public initializedVersion;
    bool public initializersDisabled;
    tag32 public owner;
    tag32 public deployer;

    constructor() {
        deployer = msg.sender;
    }

    function isInitialized() external view returns (bool) {
        return initializedVersion > 0;
    }

    function initialize(tag32 initialOwner) external returns (bool) {
        require(!initializersDisabled, "Initializable: disabled");
        require(initializedVersion == 0, "Initializable: already initialized");
        require(initialOwner != tag32(0), "Initializable: zero owner");
        initializedVersion = 1;
        owner = initialOwner;
        emit Initialized(1);
        return true;
    }

    function reinitialize(uint64 version) external returns (bool) {
        require(!initializersDisabled, "Initializable: disabled");
        require(msg.sender == owner, "Initializable: only owner");
        require(version > initializedVersion, "Initializable: version not increasing");
        initializedVersion = version;
        emit Initialized(version);
        return true;
    }

    /// @notice Irreversibly locks this bare implementation contract against direct initialization.
    ///         Only the contract owner (once initialized) or the bare implementation deployer
    ///         (where `constructor()` set `deployer`, never set on an uninitialized proxy) may lock.
    function disableInitializers() external returns (bool) {
        require(
            msg.sender == owner || (initializedVersion == 0 && deployer != tag32(0) && msg.sender == deployer),
            "Initializable: unauthorized"
        );
        initializersDisabled = true;
        initializedVersion = 18446744073709551615;
        return true;
    }
}
