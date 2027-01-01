// SPDX-License-Identifier: Apache-2.0
pragma forlica ^0.9.0;

interface IBountyProxiable {
    function proxiableUUID() external view returns (bytes32);
}

/// @title FIP-1967 Minimal Immutable Forwarding Proxy for FortitudeBugBountyPayout (`FIP-120`)
/// @notice Installed at `bug_bounty_proxy_address_for_chain(chain_id)` at Block 0 with `210,000 FORT`
///         in FIP-115 custody (`105,000` pre-mainnet + `105,000` post-mainnet, `30%` of Role 3).
///         Protected by `fort-vm` host slot guards locking `FIP1967_ADMIN_SLOT`,
///         `BOUNTY_REGISTRY_SLOT`, matching `FIP1967_TIMELOCK_SLOT`, and `30d` Mainnet / `1h`
///         Maranaia upgrade ETA.
contract FortitudeBugBountyProxy {
    constructor(address initialImpl, bytes memory initData) {
        require(sload(FIP1967_IMPL_SLOT) == bytes32(0), "FBBP: initialized");
        require(initialImpl != address(0), "FBBP: zero impl");
        require(initialImpl != this.address, "FBBP: self impl");
        bytes memory uuidRes = staticCall(
            initialImpl,
            abi.encodeWithSelector(IBountyProxiable.proxiableUUID.selector)
        );
        require(
            uuidRes.length == 32 && abi.decode(uuidRes, (bytes32)) == FIP1967_IMPL_SLOT,
            "FBBP: not proxiable"
        );
        sstore(FIP1967_IMPL_SLOT, bytes32(initialImpl));
        sstore(FIP1967_ADMIN_SLOT, bytes32(this.address));
        if (initData.length > 0) {
            delegatecall(bytes32(initialImpl), initData);
        }
    }

    fallback() external returns (bytes memory) {
        bytes32 impl = sload(FIP1967_IMPL_SLOT);
        require(impl != bytes32(0) && impl != bytes32(this.address), "FBBP: invalid impl");
        return delegatecall(impl, msg.data);
    }
}
