// SPDX-License-Identifier: MIT
pragma forlica ^0.8.0;

interface IDaoProxiable {
    function proxiableUUID() external view returns (bytes32);
}

/// @title FIP-1967 Minimal Immutable Forwarding Proxy for Fortitude Grants DAO (`FIP-116` §6)
/// @notice Installed at `dao_treasury_address_for_chain(chain_id)` at Block 0 genesis.
///         Binds `FIP1967_ADMIN_SLOT` strictly to `this.address` (self-governed by the DAO's
///         own Tier 4 upgrade governance — never Grexie, an EOA, or a multisig). Exposes zero
///         external selectors ahead of `fallback()` so no selector can collide with any
///         `FortitudeGrantsDAO` implementation.
contract DaoUpgradeProxy {
    constructor(address initialImpl, bytes memory initData) {
        require(sload(FIP1967_IMPL_SLOT) == bytes32(0), "DaoUpgradeProxy: already initialized");
        require(initialImpl != address(0), "DaoUpgradeProxy: zero impl");
        require(initialImpl != this.address, "DaoUpgradeProxy: self impl");
        bytes memory uuidRes = staticCall(
            initialImpl,
            abi.encodeWithSelector(IDaoProxiable.proxiableUUID.selector)
        );
        require(
            uuidRes.length == 32 && abi.decode(uuidRes, (bytes32)) == FIP1967_IMPL_SLOT,
            "DaoUpgradeProxy: not proxiable"
        );
        sstore(FIP1967_IMPL_SLOT, bytes32(initialImpl));
        sstore(FIP1967_ADMIN_SLOT, bytes32(this.address));
        if (initData.length > 0) {
            delegatecall(bytes32(initialImpl), initData);
        }
    }

    fallback() external returns (bytes memory) {
        bytes32 impl = sload(FIP1967_IMPL_SLOT);
        require(impl != bytes32(0) && impl != bytes32(this.address), "DaoUpgradeProxy: invalid impl");
        return delegatecall(impl, msg.data);
    }
}
