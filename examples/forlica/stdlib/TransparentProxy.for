// SPDX-License-Identifier: MIT
pragma forlica ^0.1.0;

/// @title FIP-1967 Transparent Admin Proxy Interface (Selector Reference Only)
/// @notice Declares canonical FIP-4 selectors for admin operations handled strictly inside
///         `TransparentProxy.fallback()` when `msg.sender == admin`.
interface ITransparentProxy {
    event Upgraded(bytes32 indexed implementation);
    event AdminProposed(tag32 indexed currentAdmin, tag32 indexed pendingAdmin);
    event AdminChanged(tag32 indexed previousAdmin, tag32 indexed newAdmin);
    event ImplementationFrozen(bytes32 indexed implementation);

    function implementation() external view returns (bytes32);
    function admin() external view returns (tag32);
    function pendingAdmin() external view returns (tag32);
    function isFrozen() external view returns (bool);
    function upgradeTo(bytes32 newImpl) external returns (bool);
    function upgradeToAndCall(bytes32 newImpl, bytes memory data) external returns (bytes memory);
    function proposeAdmin(tag32 newAdmin) external returns (bool);
    function acceptAdmin() external returns (bool);
    function freezeImplementation() external returns (bool);
}

/// @title FIP-1967 Transparent Admin Proxy (Forlica Stdlib)
/// @notice True transparent proxy: exposes ZERO external dispatch selectors ahead of `fallback()`.
///         - Constructor atomically executes optional `initData` via `delegatecall` so proxied
///           `Initializable` implementations are NEVER left uninitialized across transactions.
///         - When `msg.sender == admin` (non-zero), `fallback()` dispatches ONLY admin lifecycle
///           selectors (`implementation`, `admin`, `pendingAdmin`, `isFrozen`, `upgradeTo`,
///           `upgradeToAndCall`, `proposeAdmin`, `freezeImplementation`) and reverts on any other
///           selector.
///         - Two-step `proposeAdmin`/`acceptAdmin` prevents accidental admin bricking; `acceptAdmin()`
///           is handled directly when `msg.sender == pendingAdmin`.
///         - For ALL non-admin callers (even on colliding selectors such as `admin()` or
///           `implementation()`), `fallback()` delegates transparently to `FIP1967_IMPL_SLOT`.
contract TransparentProxy {
    event Upgraded(bytes32 indexed implementation);
    event AdminProposed(tag32 indexed currentAdmin, tag32 indexed pendingAdmin);
    event AdminChanged(tag32 indexed previousAdmin, tag32 indexed newAdmin);
    event ImplementationFrozen(bytes32 indexed implementation);

    constructor(bytes32 initialImpl, tag32 initialAdmin, bytes memory initData) {
        require(initialImpl != bytes32(0), "TransparentProxy: zero impl");
        require(initialImpl != bytes32(this.address), "TransparentProxy: self impl");
        require(initialAdmin != tag32(0), "TransparentProxy: zero admin");
        sstore(FIP1967_IMPL_SLOT, initialImpl);
        sstore(FIP1967_ADMIN_SLOT, bytes32(initialAdmin));
        if (initData.length > 0) {
            bytes32 initSlot = _initDeployerSlot();
            sstore(initSlot, bytes32(msg.sender));
            delegatecall(initialImpl, initData);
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
            return abi.encode(sload(FIP1967_IMPL_SLOT));
        }
        if (sel == ITransparentProxy.admin.selector) {
            require(msg.data.length == 4, "TransparentProxy: bad calldata");
            return abi.encode(tag32(sload(FIP1967_ADMIN_SLOT)));
        }
        if (sel == ITransparentProxy.pendingAdmin.selector) {
            require(msg.data.length == 4, "TransparentProxy: bad calldata");
            return abi.encode(tag32(sload(_pendingAdminSlot())));
        }
        if (sel == ITransparentProxy.isFrozen.selector) {
            require(msg.data.length == 4, "TransparentProxy: bad calldata");
            return abi.encode(sload(FIP1967_FROZEN_SLOT) != bytes32(0));
        }
        if (sel == ITransparentProxy.upgradeTo.selector) {
            (bytes4 _s0, bytes32 newImpl0) = abi.decode(msg.data, (bytes4, bytes32));
            require(_s0 == sel, "TransparentProxy: bad selector");
            require(sload(FIP1967_FROZEN_SLOT) == bytes32(0), "TransparentProxy: frozen");
            require(newImpl0 != bytes32(0), "TransparentProxy: zero impl");
            require(newImpl0 != bytes32(this.address), "TransparentProxy: self impl");
            sstore(FIP1967_IMPL_SLOT, newImpl0);
            emit Upgraded(newImpl0);
            return abi.encode(true);
        }
        if (sel == ITransparentProxy.upgradeToAndCall.selector) {
            (bytes4 _s1, bytes32 newImpl1, bytes memory data) = abi.decode(msg.data, (bytes4, bytes32, bytes));
            require(_s1 == sel, "TransparentProxy: bad selector");
            require(sload(FIP1967_FROZEN_SLOT) == bytes32(0), "TransparentProxy: frozen");
            require(newImpl1 != bytes32(0), "TransparentProxy: zero impl");
            require(newImpl1 != bytes32(this.address), "TransparentProxy: self impl");
            sstore(FIP1967_IMPL_SLOT, newImpl1);
            emit Upgraded(newImpl1);
            if (data.length > 0) {
                bytes memory res = delegatecall(newImpl1, data);
                return abi.encode(res);
            }
            return abi.encode(hex"");
        }
        if (sel == ITransparentProxy.proposeAdmin.selector) {
            (bytes4 _s2, tag32 newAdmin) = abi.decode(msg.data, (bytes4, tag32));
            require(_s2 == sel, "TransparentProxy: bad selector");
            require(newAdmin != tag32(0), "TransparentProxy: zero admin");
            bytes32 cur = sload(FIP1967_ADMIN_SLOT);
            sstore(_pendingAdminSlot(), bytes32(newAdmin));
            emit AdminProposed(tag32(cur), newAdmin);
            return abi.encode(true);
        }
        if (sel == ITransparentProxy.freezeImplementation.selector) {
            require(msg.data.length == 4, "TransparentProxy: bad calldata");
            bytes32 impl = sload(FIP1967_IMPL_SLOT);
            require(impl != bytes32(0), "TransparentProxy: zero impl");
            sstore(FIP1967_FROZEN_SLOT, bytes32(uint256(1)));
            emit ImplementationFrozen(impl);
            return abi.encode(true);
        }
        revert("TransparentProxy: admin cannot fallback");
    }

    fallback() external returns (bytes memory) {
        bytes32 adminSlot = sload(FIP1967_ADMIN_SLOT);
        if (msg.sender != tag32(0) && adminSlot != bytes32(0) && bytes32(msg.sender) == adminSlot) {
            return _handleAdminCall();
        }
        bytes32 pendingSlot = sload(_pendingAdminSlot());
        if (
            msg.sender != tag32(0)
                && pendingSlot != bytes32(0)
                && bytes32(msg.sender) == pendingSlot
                && msg.sig == ITransparentProxy.acceptAdmin.selector
        ) {
            require(msg.data.length == 4, "TransparentProxy: bad calldata");
            sstore(FIP1967_ADMIN_SLOT, pendingSlot);
            sstore(_pendingAdminSlot(), bytes32(0));
            emit AdminChanged(tag32(adminSlot), tag32(pendingSlot));
            return abi.encode(true);
        }
        bytes32 impl = sload(FIP1967_IMPL_SLOT);
        require(impl != bytes32(0), "TransparentProxy: impl not set");
        return delegatecall(impl, msg.data);
    }
}
