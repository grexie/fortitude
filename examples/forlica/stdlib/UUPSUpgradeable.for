// SPDX-License-Identifier: MIT
pragma forlica ^0.8.0;

/// @title FIP-1967 UUPS Upgradeable Base & Forwarding Proxy (Forlica Stdlib, tag40-native)
/// @notice Uses canonical NIST SHA3-256 reserved slots (`FIP1967_IMPL_SLOT`, `FIP1967_ADMIN_SLOT`,
///         `FIP1967_TIMELOCK_SLOT`, `FIP1967_FROZEN_SLOT`, plus dedicated
///         `SHA3-256("fort:proxy:timelock-height:v1:")` for `pendingActivateHeight`) so upgrade
///         timelock metadata consumes ZERO sequential storage slots and never collides with derived
///         contract state across upgrades.
interface IFIP1967UUPS {
    event Upgraded(address indexed implementation);
    event UpgradeProposed(address indexed pendingImplementation, uint64 activateHeight);
    event UpgradeCancelled(address indexed cancelledImplementation);
    event AdminProposed(tag40 indexed currentAdmin, tag40 indexed pendingAdmin);
    event AdminChanged(tag40 indexed previousAdmin, tag40 indexed newAdmin);
    event ImplementationFrozen(address indexed implementation);

    function implementation() external view returns (address);
    function admin() external view returns (tag40);
    function pendingAdmin() external view returns (tag40);
    function isFrozen() external view returns (bool);
    function minUpgradeDelay() external view returns (uint64);
    function pendingImplementation() external view returns (address);
    function pendingActivateHeight() external view returns (uint64);
    function proxiableUUID() external view returns (bytes32);
    function proposeUpgrade(address newImpl, uint64 delayBlocks) external returns (uint64);
    function cancelUpgrade() external returns (bool);
    function executeUpgrade() external returns (bool);
    function proposeAdmin(tag40 newAdmin) external returns (bool);
    function acceptAdmin() external returns (bool);
    function freezeImplementation() external returns (bool);
}

/// @title Minimal UUPS Forwarding Proxy (`FIP-1967`, tag40-native)
/// @notice Supports deployer-triggered atomic constructor `initData` delegation and blocks
///         self-implementation and non-proxiable implementation bricking.
contract UUPSProxy {
    constructor(address initialImpl, tag40 initialAdmin, bytes memory initData) {
        require(initialImpl != address(0), "UUPSProxy: zero impl");
        require(initialImpl != this.address, "UUPSProxy: self impl");
        require(initialAdmin != tag40(0), "UUPSProxy: zero admin");
        bytes memory uuidRes = staticCall(
            initialImpl,
            abi.encodeWithSelector(IFIP1967UUPS.proxiableUUID.selector)
        );
        require(uuidRes.length == 32 && abi.decode(uuidRes, (bytes32)) == FIP1967_IMPL_SLOT, "UUPSProxy: not proxiable");
        bytes memory supRes = staticCall(
            initialImpl,
            abi.encodeWithSelector(bytes4(0x80ada41b), type(IFIP1967UUPS).interfaceId)
        );
        require(supRes.length == 1 && abi.decode(supRes, (bool)), "UUPSProxy: missing IFIP1967UUPS");
        sstore(FIP1967_IMPL_SLOT, bytes32(initialImpl));
        sstore(FIP1967_ADMIN_SLOT, bytes32(initialAdmin));
        if (initData.length > 0) {
            bytes32 initSlot = sha3("fort:proxy:init-deployer:v1:");
            sstore(initSlot, bytes32(msg.sender));
            delegatecall(bytes32(initialImpl), initData);
            sstore(initSlot, bytes32(0));
        }
    }

    fallback() external returns (bytes memory) {
        bytes32 impl = sload(FIP1967_IMPL_SLOT);
        require(impl != bytes32(0), "UUPSProxy: impl not set");
        return delegatecall(impl, msg.data);
    }
}

/// @title Reference UUPS Upgradeable Logic Contract (`FIP-1967`, tag40-native)
contract UUPSUpgradeable is IFIP1967UUPS {
    uint64 public constant DEFAULT_MIN_UPGRADE_DELAY = 1;
    uint64 public initializedVersion;
    uint256 public value;

    /// `[PROXY-M01]` Lock bare implementation contract on deployment so it cannot be taken over directly.
    constructor() {
        initializedVersion = 18446744073709551615;
        sstore(_selfSlot(), bytes32(this.address));
    }

    /// @dev Dedicated SHA3-256 storage slots (`FIP-1967`) consuming ZERO sequential slots.
    function _selfSlot() internal pure returns (bytes32) {
        return sha3("fort:proxy:uups-self:v1:");
    }

    /// `[FORLICA-009]` Reject calls executed through a `delegatecall` proxy context.
    modifier notDelegated() {
        require(sload(FIP1967_IMPL_SLOT) == bytes32(0), "UUPS: must not be called through delegatecall");
        bytes32 selfAddr = sload(_selfSlot());
        require(
            selfAddr == bytes32(0) || selfAddr == bytes32(this.address),
            "UUPS: must not be called through delegatecall"
        );
        _;
    }

    function _timelockHeightSlot() internal pure returns (bytes32) {
        return sha3("fort:proxy:timelock-height:v1:");
    }

    function _pendingAdminSlot() internal pure returns (bytes32) {
        return sha3("fort:proxy:pending-admin:v1:");
    }

    function _minDelaySlot() internal pure returns (bytes32) {
        return sha3("fort:proxy:min-upgrade-delay:v1:");
    }

    function _initDeployerSlot() internal pure returns (bytes32) {
        return sha3("fort:proxy:init-deployer:v1:");
    }

    function _requireAdmin() internal view returns (bytes32) {
        bytes32 cur = sload(FIP1967_ADMIN_SLOT);
        require(msg.sender != tag40(0) && cur != bytes32(0) && bytes32(msg.sender) == cur, "UUPS: only admin");
        return cur;
    }

    function _verifyProxiableImpl(address newImpl) internal view {
        require(newImpl != address(0), "UUPS: zero impl");
        require(newImpl != this.address, "UUPS: self impl");
        bytes memory uuidRes = staticCall(
            newImpl,
            abi.encodeWithSelector(IFIP1967UUPS.proxiableUUID.selector)
        );
        require(
            uuidRes.length == 32 && abi.decode(uuidRes, (bytes32)) == FIP1967_IMPL_SLOT,
            "UUPS: not ERC1822 proxiable"
        );
        bytes memory supRes = staticCall(
            newImpl,
            abi.encodeWithSelector(bytes4(0x80ada41b), type(IFIP1967UUPS).interfaceId)
        );
        require(supRes.length == 1 && abi.decode(supRes, (bool)), "UUPS: missing IFIP1967UUPS");
    }

    function _initCommon(tag40 initialAdmin, uint256 initialValue, uint64 delayBlocks) internal {
        require(initializedVersion == 0, "UUPS: already initialized");
        require(initialAdmin != tag40(0), "UUPS: zero admin");
        require(delayBlocks >= DEFAULT_MIN_UPGRADE_DELAY, "UUPS: zero min delay");
        bytes32 existingAdmin = sload(FIP1967_ADMIN_SLOT);
        bytes32 initDeployer = sload(_initDeployerSlot());
        require(
            msg.sender != tag40(0)
                && existingAdmin != bytes32(0)
                && (bytes32(msg.sender) == existingAdmin
                    || (initDeployer != bytes32(0) && bytes32(msg.sender) == initDeployer)),
            "UUPS: only proxy admin"
        );
        initializedVersion = 1;
        value = initialValue;
        sstore(_minDelaySlot(), bytes32(uint256(delayBlocks)));
        sstore(FIP1967_ADMIN_SLOT, bytes32(initialAdmin));
    }

    function initialize(tag40 initialAdmin, uint256 initialValue) external returns (bool) {
        _initCommon(initialAdmin, initialValue, DEFAULT_MIN_UPGRADE_DELAY);
        return true;
    }

    function initializeWithDelay(
        tag40 initialAdmin,
        uint256 initialValue,
        uint64 delayBlocks
    ) external returns (bool) {
        _initCommon(initialAdmin, initialValue, delayBlocks);
        return true;
    }

    function implementation() external view returns (address) {
        return address(sload(FIP1967_IMPL_SLOT));
    }

    function admin() external view returns (tag40) {
        return tag40.forSelf(sload(FIP1967_ADMIN_SLOT));
    }

    function pendingAdmin() external view returns (tag40) {
        return tag40.forSelf(sload(_pendingAdminSlot()));
    }

    function isFrozen() external view returns (bool) {
        return sload(FIP1967_FROZEN_SLOT) != bytes32(0);
    }

    function minUpgradeDelay() public view returns (uint64) {
        uint64 d = uint64(uint256(sload(_minDelaySlot())));
        if (d == 0) {
            return DEFAULT_MIN_UPGRADE_DELAY;
        }
        return d;
    }

    function pendingImplementation() external view returns (address) {
        return address(sload(FIP1967_TIMELOCK_SLOT));
    }

    function pendingActivateHeight() external view returns (uint64) {
        return uint64(uint256(sload(_timelockHeightSlot())));
    }

    function proxiableUUID() external view notDelegated returns (bytes32) {
        return FIP1967_IMPL_SLOT;
    }

    function setValue(uint256 nextValue) external returns (bool) {
        _requireAdmin();
        value = nextValue;
        return true;
    }

    function proposeUpgrade(address newImpl, uint64 delayBlocks) external returns (uint64) {
        _requireAdmin();
        require(sload(FIP1967_FROZEN_SLOT) == bytes32(0), "UUPS: frozen");
        // Require explicit cancellation before replacing a pending timelocked upgrade.
        require(sload(FIP1967_TIMELOCK_SLOT) == bytes32(0), "UUPS: upgrade already pending");
        require(delayBlocks >= minUpgradeDelay(), "UUPS: delay below minimum");
        _verifyProxiableImpl(newImpl);
        uint64 activateAt = block.number + delayBlocks;
        sstore(FIP1967_TIMELOCK_SLOT, bytes32(newImpl));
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
        emit UpgradeCancelled(address(pending));
        return true;
    }

    function executeUpgrade() external returns (bool) {
        _requireAdmin();
        require(sload(FIP1967_FROZEN_SLOT) == bytes32(0), "UUPS: frozen");
        bytes32 pending = sload(FIP1967_TIMELOCK_SLOT);
        require(pending != bytes32(0), "UUPS: no pending upgrade");
        uint64 activateAt = uint64(uint256(sload(_timelockHeightSlot())));
        require(block.number >= activateAt, "UUPS: timelock active");
        _verifyProxiableImpl(address(pending));
        sstore(FIP1967_IMPL_SLOT, pending);
        sstore(FIP1967_TIMELOCK_SLOT, bytes32(0));
        sstore(_timelockHeightSlot(), bytes32(0));
        emit Upgraded(address(pending));
        return true;
    }

    function proposeAdmin(tag40 newAdmin) external returns (bool) {
        bytes32 cur = _requireAdmin();
        require(newAdmin != tag40(0), "UUPS: zero admin");
        sstore(_pendingAdminSlot(), bytes32(newAdmin));
        emit AdminProposed(tag40.forSelf(cur), newAdmin);
        return true;
    }

    function acceptAdmin() external returns (bool) {
        bytes32 pending = sload(_pendingAdminSlot());
        require(
            msg.sender != tag40(0) && pending != bytes32(0) && bytes32(msg.sender) == pending,
            "UUPS: only pending admin"
        );
        bytes32 prev = sload(FIP1967_ADMIN_SLOT);
        sstore(FIP1967_ADMIN_SLOT, pending);
        sstore(_pendingAdminSlot(), bytes32(0));
        emit AdminChanged(tag40.forSelf(prev), tag40.forSelf(pending));
        return true;
    }

    function freezeImplementation() external returns (bool) {
        _requireAdmin();
        bytes32 impl = sload(FIP1967_IMPL_SLOT);
        require(impl != bytes32(0), "UUPS: zero impl");
        sstore(FIP1967_FROZEN_SLOT, bytes32(uint256(1)));
        sstore(FIP1967_TIMELOCK_SLOT, bytes32(0));
        sstore(_timelockHeightSlot(), bytes32(0));
        emit ImplementationFrozen(address(impl));
        return true;
    }
}
