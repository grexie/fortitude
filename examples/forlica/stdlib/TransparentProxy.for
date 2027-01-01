// SPDX-License-Identifier: MIT
pragma forlica ^0.8.0;

/// @title FIP-1967 Transparent Admin Proxy Interface (Selector Reference Only, tag40-native)
/// @notice Declares canonical FIP-4 selectors for admin operations handled strictly inside
///         `TransparentProxy.fallback()` when `msg.sender == admin`.
interface ITransparentProxy {
    event Upgraded(address indexed implementation);
    event AdminProposed(tag40 indexed currentAdmin, tag40 indexed pendingAdmin);
    event AdminChanged(tag40 indexed previousAdmin, tag40 indexed newAdmin);
    event ImplementationFrozen(address indexed implementation);

    function implementation() external view returns (address);
    function admin() external view returns (tag40);
    function pendingAdmin() external view returns (tag40);
    function isFrozen() external view returns (bool);
    function upgradeTo(address newImpl) external returns (bool);
    function upgradeToAndCall(address newImpl, bytes memory data) external returns (bytes memory);
    function proposeAdmin(tag40 newAdmin) external returns (bool);
    function acceptAdmin() external returns (bool);
    function freezeImplementation() external returns (bool);
}

/// @title FIP-1967 Transparent Admin Proxy (Forlica Stdlib, tag40-native)
/// @notice True transparent proxy: exposes ZERO external dispatch selectors ahead of `fallback()`.
contract TransparentProxy {
    event Upgraded(address indexed implementation);
    event AdminProposed(tag40 indexed currentAdmin, tag40 indexed pendingAdmin);
    event AdminChanged(tag40 indexed previousAdmin, tag40 indexed newAdmin);
    event ImplementationFrozen(address indexed implementation);

    constructor(address initialImpl, tag40 initialAdmin, bytes memory initData) {
        require(initialImpl != address(0), "TransparentProxy: zero impl");
        require(initialImpl != this.address, "TransparentProxy: self impl");
        require(initialAdmin != tag40(0), "TransparentProxy: zero admin");
        sstore(FIP1967_IMPL_SLOT, bytes32(initialImpl));
        sstore(FIP1967_ADMIN_SLOT, bytes32(initialAdmin));
        if (initData.length > 0) {
            bytes32 initSlot = _initDeployerSlot();
            sstore(initSlot, bytes32(msg.sender));
            delegatecall(bytes32(initialImpl), initData);
            sstore(initSlot, bytes32(0));
        }
    }

    function _pendingAdminSlot() internal pure returns (bytes32) {
        return sha3("fort:proxy:pending-admin:v1:");
    }

    function _initDeployerSlot() internal pure returns (bytes32) {
        return sha3("fort:proxy:init-deployer:v1:");
    }

    function _handleAdminCall() internal returns (bytes memory) {
        bytes4 sel = msg.sig;
        if (sel == ITransparentProxy.implementation.selector) {
            require(msg.data.length == 4, "TransparentProxy: bad calldata");
            return abi.encode(address(sload(FIP1967_IMPL_SLOT)));
        }
        if (sel == ITransparentProxy.admin.selector) {
            require(msg.data.length == 4, "TransparentProxy: bad calldata");
            return abi.encode(tag40.forSelf(sload(FIP1967_ADMIN_SLOT)));
        }
        if (sel == ITransparentProxy.pendingAdmin.selector) {
            require(msg.data.length == 4, "TransparentProxy: bad calldata");
            return abi.encode(tag40.forSelf(sload(_pendingAdminSlot())));
        }
        if (sel == ITransparentProxy.isFrozen.selector) {
            require(msg.data.length == 4, "TransparentProxy: bad calldata");
            return abi.encode(sload(FIP1967_FROZEN_SLOT) != bytes32(0));
        }
        if (sel == ITransparentProxy.upgradeTo.selector) {
            (bytes4 _s0, address newImpl0) = abi.decode(msg.data, (bytes4, address));
            require(_s0 == sel, "TransparentProxy: bad selector");
            require(sload(FIP1967_FROZEN_SLOT) == bytes32(0), "TransparentProxy: frozen");
            require(newImpl0 != address(0), "TransparentProxy: zero impl");
            require(newImpl0 != this.address, "TransparentProxy: self impl");
            sstore(FIP1967_IMPL_SLOT, bytes32(newImpl0));
            emit Upgraded(newImpl0);
            return abi.encode(true);
        }
        if (sel == ITransparentProxy.upgradeToAndCall.selector) {
            (bytes4 _s1, address newImpl1, bytes memory data) = abi.decode(msg.data, (bytes4, address, bytes));
            require(_s1 == sel, "TransparentProxy: bad selector");
            require(sload(FIP1967_FROZEN_SLOT) == bytes32(0), "TransparentProxy: frozen");
            require(newImpl1 != address(0), "TransparentProxy: zero impl");
            require(newImpl1 != this.address, "TransparentProxy: self impl");
            sstore(FIP1967_IMPL_SLOT, bytes32(newImpl1));
            emit Upgraded(newImpl1);
            if (data.length > 0) {
                bytes memory res = delegatecall(bytes32(newImpl1), data);
                return abi.encode(res);
            }
            return abi.encode(hex"");
        }
        if (sel == ITransparentProxy.proposeAdmin.selector) {
            (bytes4 _s2, tag40 newAdmin) = abi.decode(msg.data, (bytes4, tag40));
            require(_s2 == sel, "TransparentProxy: bad selector");
            require(newAdmin != tag40(0), "TransparentProxy: zero admin");
            bytes32 cur = sload(FIP1967_ADMIN_SLOT);
            sstore(_pendingAdminSlot(), bytes32(newAdmin));
            emit AdminProposed(tag40.forSelf(cur), newAdmin);
            return abi.encode(true);
        }
        if (sel == ITransparentProxy.freezeImplementation.selector) {
            require(msg.data.length == 4, "TransparentProxy: bad calldata");
            bytes32 impl = sload(FIP1967_IMPL_SLOT);
            require(impl != bytes32(0), "TransparentProxy: zero impl");
            sstore(FIP1967_FROZEN_SLOT, bytes32(uint256(1)));
            emit ImplementationFrozen(address(impl));
            return abi.encode(true);
        }
        revert("TransparentProxy: admin cannot fallback");
    }

    fallback() external returns (bytes memory) {
        bytes32 adminSlot = sload(FIP1967_ADMIN_SLOT);
        if (msg.sender != tag40(0) && adminSlot != bytes32(0) && bytes32(msg.sender) == adminSlot) {
            return _handleAdminCall();
        }
        bytes32 pendingSlot = sload(_pendingAdminSlot());
        if (
            msg.sender != tag40(0)
                && pendingSlot != bytes32(0)
                && bytes32(msg.sender) == pendingSlot
                && msg.sig == ITransparentProxy.acceptAdmin.selector
        ) {
            require(msg.data.length == 4, "TransparentProxy: bad calldata");
            sstore(FIP1967_ADMIN_SLOT, pendingSlot);
            sstore(_pendingAdminSlot(), bytes32(0));
            emit AdminChanged(tag40.forSelf(adminSlot), tag40.forSelf(pendingSlot));
            return abi.encode(true);
        }
        bytes32 impl = sload(FIP1967_IMPL_SLOT);
        require(impl != bytes32(0), "TransparentProxy: impl not set");
        return delegatecall(impl, msg.data);
    }
}
