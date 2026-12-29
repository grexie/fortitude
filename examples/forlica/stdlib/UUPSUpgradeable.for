// SPDX-License-Identifier: MIT
pragma forlica ^0.1.0;

/// @title FIP-1967 UUPS Upgradeable Base & Forwarding Proxy (Forlica Stdlib)
/// @notice Uses canonical NIST SHA3-256 reserved slots (`FIP1967_IMPL_SLOT`, `FIP1967_ADMIN_SLOT`,
///         `FIP1967_TIMELOCK_SLOT`, `FIP1967_FROZEN_SLOT`, plus dedicated
///         `SHA3-256("fort:proxy:timelock-height:v1:")` for `pendingActivateHeight`) so upgrade
///         timelock metadata consumes ZERO sequential storage slots and never collides with derived
///         contract state across upgrades.
interface IFIP1967UUPS {
    event Upgraded(bytes32 indexed implementation);
    event UpgradeProposed(bytes32 indexed pendingImplementation, uint64 activateHeight);
    event UpgradeCancelled(bytes32 indexed cancelledImplementation);
    event AdminChanged(tag32 indexed previousAdmin, tag32 indexed newAdmin);
    event ImplementationFrozen(bytes32 indexed implementation);

    function implementation() external view returns (bytes32);
    function admin() external view returns (tag32);
    function isFrozen() external view returns (bool);
    function pendingImplementation() external view returns (bytes32);
    function pendingActivateHeight() external view returns (uint64);
    function upgradeTo(bytes32 newImpl) external returns (bool);
    function proposeUpgrade(bytes32 newImpl, uint64 delayBlocks) external returns (uint64);
    function cancelUpgrade() external returns (bool);
    function executeUpgrade() external returns (bool);
    function changeAdmin(tag32 newAdmin) external returns (bool);
    function freezeImplementation() external returns (bool);
}

/// @title Minimal UUPS Forwarding Proxy (`FIP-1967`)
/// @notice Supports atomic constructor `initData` delegation and blocks self-implementation bricking.
contract UUPSProxy {
    constructor(bytes32 initialImpl, tag32 initialAdmin, bytes memory initData) {
        require(initialImpl != bytes32(0), "UUPSProxy: zero impl");
        require(initialImpl != bytes32(this.address), "UUPSProxy: self impl");
        require(initialAdmin != tag32(0), "UUPSProxy: zero admin");
        sstore(FIP1967_IMPL_SLOT, initialImpl);
        sstore(FIP1967_ADMIN_SLOT, bytes32(initialAdmin));
        if (initData.length > 0) {
            delegatecall(initialImpl, initData);
        }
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
    uint256 public value;

    /// `[PROXY-M01]` Lock bare implementation contract on deployment so it cannot be taken over directly.
    constructor() {
        initializedVersion = 18446744073709551615;
    }

    /// @dev Dedicated SHA3-256 storage slot for timelock activation height (`FIP1967_TIMELOCK_HEIGHT_SLOT`).
    ///      Uses ZERO sequential storage slots so derived contracts cannot collide across upgrades.
    function _timelockHeightSlot() internal pure returns (bytes32) {
        return sha3("fort:proxy:timelock-height:v1:");
    }

    function _requireAdmin() internal view returns (bytes32) {
        bytes32 cur = sload(FIP1967_ADMIN_SLOT);
        require(msg.sender != tag32(0) && cur != bytes32(0) && bytes32(msg.sender) == cur, "UUPS: only admin");
        return cur;
    }

    function initialize(tag32 initialAdmin, uint256 initialValue) external returns (bool) {
        require(initializedVersion == 0, "UUPS: already initialized");
        require(initialAdmin != tag32(0), "UUPS: zero admin");
        bytes32 existingAdmin = sload(FIP1967_ADMIN_SLOT);
        // `[PROXY-M01]` Require call through an initialized proxy (`FIP1967_ADMIN_SLOT` set by proxy constructor).
        require(
            msg.sender != tag32(0) && existingAdmin != bytes32(0) && bytes32(msg.sender) == existingAdmin,
            "UUPS: only proxy admin"
        );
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

    function pendingImplementation() external view returns (bytes32) {
        return sload(FIP1967_TIMELOCK_SLOT);
    }

    function pendingActivateHeight() external view returns (uint64) {
        return uint64(uint256(sload(_timelockHeightSlot())));
    }

    function setValue(uint256 nextValue) external returns (bool) {
        _requireAdmin();
        value = nextValue;
        return true;
    }

    function upgradeTo(bytes32 newImpl) external returns (bool) {
        _requireAdmin();
        require(sload(FIP1967_FROZEN_SLOT) == bytes32(0), "UUPS: frozen");
        require(sload(FIP1967_TIMELOCK_SLOT) == bytes32(0), "UUPS: timelock pending");
        require(newImpl != bytes32(0), "UUPS: zero impl");
        require(newImpl != bytes32(this.address), "UUPS: self impl");
        sstore(FIP1967_IMPL_SLOT, newImpl);
        sstore(_timelockHeightSlot(), bytes32(0));
        emit Upgraded(newImpl);
        return true;
    }

    function proposeUpgrade(bytes32 newImpl, uint64 delayBlocks) external returns (uint64) {
        _requireAdmin();
        require(sload(FIP1967_FROZEN_SLOT) == bytes32(0), "UUPS: frozen");
        // Require explicit cancellation before replacing a pending timelocked upgrade.
        require(sload(FIP1967_TIMELOCK_SLOT) == bytes32(0), "UUPS: upgrade already pending");
        require(newImpl != bytes32(0), "UUPS: zero impl");
        require(newImpl != bytes32(this.address), "UUPS: self impl");
        require(delayBlocks > 0, "UUPS: zero delay");
        uint64 activateAt = block.number + delayBlocks;
        sstore(FIP1967_TIMELOCK_SLOT, newImpl);
        sstore(_timelockHeightSlot(), bytes32(uint256(activateAt)));
        emit UpgradeProposed(newImpl, activateAt);
        return activateAt;
    }

    function cancelUpgrade() external returns (bool) {
        _requireAdmin();
        bytes32 pending = sload(FIP1967_TIMELOCK_SLOT);
        require(pending != bytes32(0), "UUPS: no pending upgrade");
        sstore(FIP1967_TIMELOCK_SLOT, bytes32(0));
        sstore(_timelockHeightSlot(), bytes32(0));
        emit UpgradeCancelled(pending);
        return true;
    }

    function executeUpgrade() external returns (bool) {
        _requireAdmin();
        require(sload(FIP1967_FROZEN_SLOT) == bytes32(0), "UUPS: frozen");
        bytes32 pending = sload(FIP1967_TIMELOCK_SLOT);
        require(pending != bytes32(0), "UUPS: no pending upgrade");
        uint64 activateAt = uint64(uint256(sload(_timelockHeightSlot())));
        require(block.number >= activateAt, "UUPS: timelock active");
        sstore(FIP1967_IMPL_SLOT, pending);
        sstore(FIP1967_TIMELOCK_SLOT, bytes32(0));
        sstore(_timelockHeightSlot(), bytes32(0));
        emit Upgraded(pending);
        return true;
    }

    function changeAdmin(tag32 newAdmin) external returns (bool) {
        bytes32 cur = _requireAdmin();
        require(newAdmin != tag32(0), "UUPS: zero admin");
        sstore(FIP1967_ADMIN_SLOT, bytes32(newAdmin));
        emit AdminChanged(tag32(cur), newAdmin);
        return true;
    }

    function freezeImplementation() external returns (bool) {
        _requireAdmin();
        bytes32 impl = sload(FIP1967_IMPL_SLOT);
        require(impl != bytes32(0), "UUPS: zero impl");
        sstore(FIP1967_FROZEN_SLOT, bytes32(uint256(1)));
        sstore(FIP1967_TIMELOCK_SLOT, bytes32(0));
        sstore(_timelockHeightSlot(), bytes32(0));
        emit ImplementationFrozen(impl);
        return true;
    }
}
