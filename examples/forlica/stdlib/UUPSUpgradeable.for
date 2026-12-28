// SPDX-License-Identifier: MIT
pragma forlica ^0.1.0;

/// @title FIP-1967 UUPS Upgradeable Base & Forwarding Proxy (Forlica Stdlib)
/// @notice Uses canonical NIST SHA3-256 reserved slots (`FIP1967_IMPL_SLOT`, `FIP1967_ADMIN_SLOT`,
///         `FIP1967_TIMELOCK_SLOT`, `FIP1967_FROZEN_SLOT`) with optional timelocked upgrades and
///         irreversible immutability freeze.
interface IFIP1967UUPS {
    event Upgraded(bytes32 indexed implementation);
    event UpgradeProposed(bytes32 indexed pendingImplementation, uint64 activateHeight);
    event AdminChanged(tag32 indexed previousAdmin, tag32 indexed newAdmin);
    event ImplementationFrozen(bytes32 indexed implementation);

    function implementation() external view returns (bytes32);
    function admin() external view returns (tag32);
    function isFrozen() external view returns (bool);
    function upgradeTo(bytes32 newImpl) external returns (bool);
    function proposeUpgrade(bytes32 newImpl, uint64 delayBlocks) external returns (uint64);
    function executeUpgrade() external returns (bool);
    function changeAdmin(tag32 newAdmin) external returns (bool);
    function freezeImplementation() external returns (bool);
}

/// @title Minimal UUPS Forwarding Proxy (`FIP-1967`)
contract UUPSProxy {
    constructor(bytes32 initialImpl, tag32 initialAdmin) {
        require(initialImpl != bytes32(0), "UUPSProxy: zero impl");
        require(initialAdmin != tag32(0), "UUPSProxy: zero admin");
        sstore(FIP1967_IMPL_SLOT, initialImpl);
        sstore(FIP1967_ADMIN_SLOT, bytes32(initialAdmin));
    }

    fallback() external returns (bytes memory) {
        bytes32 impl = sload(FIP1967_IMPL_SLOT);
        require(impl != bytes32(0), "UUPSProxy: impl not set");
        return delegatecall(impl, msg.data);
    }
}

/// @title Reference UUPS Upgradeable Logic Contract (`FIP-1967`)
contract UUPSUpgradeable is IFIP1967UUPS {
    uint64 public initializedVersion;
    uint64 public pendingActivateHeight;
    uint256 public value;

    /// `[PROXY-M01]` Lock bare implementation contract on deployment so it cannot be taken over directly.
    constructor() {
        initializedVersion = 18446744073709551615;
    }

    function initialize(tag32 initialAdmin, uint256 initialValue) external returns (bool) {
        require(initializedVersion == 0, "UUPS: already initialized");
        require(initialAdmin != tag32(0), "UUPS: zero admin");
        bytes32 existingAdmin = sload(FIP1967_ADMIN_SLOT);
        // `[PROXY-M01]` Require call through an initialized proxy (`FIP1967_ADMIN_SLOT` set by proxy constructor).
        require(existingAdmin != bytes32(0) && bytes32(msg.sender) == existingAdmin, "UUPS: only proxy admin");
        initializedVersion = 1;
        value = initialValue;
        sstore(FIP1967_ADMIN_SLOT, bytes32(initialAdmin));
        return true;
    }

    function implementation() external view returns (bytes32) {
        return sload(FIP1967_IMPL_SLOT);
    }

    function admin() external view returns (tag32) {
        return tag32(sload(FIP1967_ADMIN_SLOT));
    }

    function isFrozen() external view returns (bool) {
        return sload(FIP1967_FROZEN_SLOT) != bytes32(0);
    }

    function setValue(uint256 nextValue) external returns (bool) {
        require(bytes32(msg.sender) == sload(FIP1967_ADMIN_SLOT), "UUPS: only admin");
        value = nextValue;
        return true;
    }

    function upgradeTo(bytes32 newImpl) external returns (bool) {
        require(bytes32(msg.sender) == sload(FIP1967_ADMIN_SLOT), "UUPS: only admin");
        require(sload(FIP1967_FROZEN_SLOT) == bytes32(0), "UUPS: frozen");
        require(sload(FIP1967_TIMELOCK_SLOT) == bytes32(0), "UUPS: timelock pending");
        require(newImpl != bytes32(0), "UUPS: zero impl");
        require(newImpl != this.address, "UUPS: self impl");
        sstore(FIP1967_IMPL_SLOT, newImpl);
        pendingActivateHeight = 0;
        emit Upgraded(newImpl);
        return true;
    }

    function proposeUpgrade(bytes32 newImpl, uint64 delayBlocks) external returns (uint64) {
        require(bytes32(msg.sender) == sload(FIP1967_ADMIN_SLOT), "UUPS: only admin");
        require(sload(FIP1967_FROZEN_SLOT) == bytes32(0), "UUPS: frozen");
        require(newImpl != bytes32(0), "UUPS: zero impl");
        require(newImpl != this.address, "UUPS: self impl");
        require(delayBlocks > 0, "UUPS: zero delay");
        uint64 activateAt = block.number + delayBlocks;
        sstore(FIP1967_TIMELOCK_SLOT, newImpl);
        pendingActivateHeight = activateAt;
        emit UpgradeProposed(newImpl, activateAt);
        return activateAt;
    }

    function executeUpgrade() external returns (bool) {
        require(bytes32(msg.sender) == sload(FIP1967_ADMIN_SLOT), "UUPS: only admin");
        require(sload(FIP1967_FROZEN_SLOT) == bytes32(0), "UUPS: frozen");
        bytes32 pending = sload(FIP1967_TIMELOCK_SLOT);
        require(pending != bytes32(0), "UUPS: no pending upgrade");
        require(block.number >= pendingActivateHeight, "UUPS: timelock active");
        sstore(FIP1967_IMPL_SLOT, pending);
        sstore(FIP1967_TIMELOCK_SLOT, bytes32(0));
        pendingActivateHeight = 0;
        emit Upgraded(pending);
        return true;
    }

    function changeAdmin(tag32 newAdmin) external returns (bool) {
        bytes32 cur = sload(FIP1967_ADMIN_SLOT);
        require(bytes32(msg.sender) == cur, "UUPS: only admin");
        require(newAdmin != tag32(0), "UUPS: zero admin");
        sstore(FIP1967_ADMIN_SLOT, bytes32(newAdmin));
        emit AdminChanged(tag32(cur), newAdmin);
        return true;
    }

    function freezeImplementation() external returns (bool) {
        require(bytes32(msg.sender) == sload(FIP1967_ADMIN_SLOT), "UUPS: only admin");
        bytes32 impl = sload(FIP1967_IMPL_SLOT);
        require(impl != bytes32(0), "UUPS: zero impl");
        sstore(FIP1967_FROZEN_SLOT, bytes32(uint256(1)));
        sstore(FIP1967_TIMELOCK_SLOT, bytes32(0));
        pendingActivateHeight = 0;
        emit ImplementationFrozen(impl);
        return true;
    }
}
