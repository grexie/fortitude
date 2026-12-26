// SPDX-License-Identifier: MIT
pragma forlica ^0.1.0;

/// @title FIP-1967 Transparent Admin Proxy (Forlica Stdlib)
/// @notice Separates admin lifecycle controls (`upgradeTo`, `changeAdmin`, `freezeImplementation`)
///         from user traffic routed cleanly via `fallback()` `delegatecall`.
interface ITransparentProxy {
    event Upgraded(bytes32 indexed implementation);
    event AdminChanged(tag32 indexed previousAdmin, tag32 indexed newAdmin);
    event ImplementationFrozen(bytes32 indexed implementation);

    function implementation() external view returns (bytes32);
    function admin() external view returns (tag32);
    function isFrozen() external view returns (bool);
    function upgradeTo(bytes32 newImpl) external returns (bool);
    function changeAdmin(tag32 newAdmin) external returns (bool);
    function freezeImplementation() external returns (bool);
}

contract TransparentProxy is ITransparentProxy {
    constructor(bytes32 initialImpl, tag32 initialAdmin) {
        require(initialImpl != bytes32(0), "TransparentProxy: zero impl");
        require(initialAdmin != tag32(0), "TransparentProxy: zero admin");
        sstore(FIP1967_IMPL_SLOT, initialImpl);
        sstore(FIP1967_ADMIN_SLOT, bytes32(initialAdmin));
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

    function upgradeTo(bytes32 newImpl) external returns (bool) {
        require(bytes32(msg.sender) == sload(FIP1967_ADMIN_SLOT), "TransparentProxy: only admin");
        require(sload(FIP1967_FROZEN_SLOT) == bytes32(0), "TransparentProxy: frozen");
        require(newImpl != bytes32(0), "TransparentProxy: zero impl");
        require(newImpl != this.address, "TransparentProxy: self impl");
        sstore(FIP1967_IMPL_SLOT, newImpl);
        emit Upgraded(newImpl);
        return true;
    }

    function changeAdmin(tag32 newAdmin) external returns (bool) {
        bytes32 cur = sload(FIP1967_ADMIN_SLOT);
        require(bytes32(msg.sender) == cur, "TransparentProxy: only admin");
        require(newAdmin != tag32(0), "TransparentProxy: zero admin");
        sstore(FIP1967_ADMIN_SLOT, bytes32(newAdmin));
        emit AdminChanged(tag32(cur), newAdmin);
        return true;
    }

    function freezeImplementation() external returns (bool) {
        require(bytes32(msg.sender) == sload(FIP1967_ADMIN_SLOT), "TransparentProxy: only admin");
        bytes32 impl = sload(FIP1967_IMPL_SLOT);
        require(impl != bytes32(0), "TransparentProxy: zero impl");
        sstore(FIP1967_FROZEN_SLOT, bytes32(uint256(1)));
        emit ImplementationFrozen(impl);
        return true;
    }

    fallback() external returns (bytes memory) {
        require(bytes32(msg.sender) != sload(FIP1967_ADMIN_SLOT), "TransparentProxy: admin cannot fallback");
        bytes32 impl = sload(FIP1967_IMPL_SLOT);
        require(impl != bytes32(0), "TransparentProxy: impl not set");
        return delegatecall(impl, msg.data);
    }
}
