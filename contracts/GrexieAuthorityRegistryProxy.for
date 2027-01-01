// SPDX-License-Identifier: Apache-2.0
pragma forlica ^0.9.0;

interface IProxiableUUID {
    function proxiableUUID() external view returns (bytes32);
}

/// @title FIP-1967 Minimal Immutable Forwarding Proxy for GrexieAuthorityRegistry (`v0.9.5`)
/// @notice Installed at `grexie_authority_registry_address_for_chain(chain_id)` at Block 0.
///         Binds `FIP1967_ADMIN_SLOT` strictly to `this.address` and forwards all calls via
///         `delegatecall`. Protected by `fort-vm` host slot guards enforcing immutable admin,
///         matching `FIP1967_TIMELOCK_SLOT`, and minimum `30d` Mainnet / `1h` Maranaia upgrade ETA.
contract GrexieAuthorityRegistryProxy {
    constructor(address initialImpl, bytes memory initData) {
        require(sload(FIP1967_IMPL_SLOT) == bytes32(0), "GARP: initialized");
        require(initialImpl != address(0), "GARP: zero impl");
        require(initialImpl != this.address, "GARP: self impl");
        bytes memory uuidRes = staticCall(
            initialImpl,
            abi.encodeWithSelector(IProxiableUUID.proxiableUUID.selector)
        );
        require(
            uuidRes.length == 32 && abi.decode(uuidRes, (bytes32)) == FIP1967_IMPL_SLOT,
            "GARP: not proxiable"
        );
        sstore(FIP1967_IMPL_SLOT, bytes32(initialImpl));
        sstore(FIP1967_ADMIN_SLOT, bytes32(this.address));
        if (initData.length > 0) {
            delegatecall(bytes32(initialImpl), initData);
        }
    }

    fallback() external returns (bytes memory) {
        bytes32 impl = sload(FIP1967_IMPL_SLOT);
        require(impl != bytes32(0) && impl != bytes32(this.address), "GARP: invalid impl");
        return delegatecall(impl, msg.data);
    }
}
