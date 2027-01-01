// SPDX-License-Identifier: MIT
pragma forlica ^0.8.0;

/// @title Replayable On-Chain FIP-108 Archive Segment Registry (tag40-native)
/// @notice Records immutable `ArchiveSegmentManifest` digests on-chain so any unseeded
///         follower replaying blocks reproduces the exact same `storage_root` & `accounts_root`.
contract ArchiveRegistry {
    tag40 public registrar;
    mapping(bytes32 => bytes32) public manifests;

    constructor(tag40 _registrar) {
        require(_registrar != tag40(0), "ArchiveRegistry: zero registrar");
        registrar = _registrar;
    }

    function registerSegment(bytes32 segmentKey, bytes32 manifestDigest) external returns (bool) {
        require(msg.sender != tag40(0) && msg.sender == registrar, "ArchiveRegistry: unauthorized registrar");
        require(segmentKey != bytes32(0), "ArchiveRegistry: zero segment key");
        require(manifestDigest != bytes32(0), "ArchiveRegistry: zero manifest digest");
        require(manifests[segmentKey] == bytes32(0), "ArchiveRegistry: already registered");
        manifests[segmentKey] = manifestDigest;
        return true;
    }
}
