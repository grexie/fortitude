//! Fortitude (`FORT`) v0.1.2 node: parallel transaction scheduler, witness-separated PoA block producer,
//! consensus upgradeability, stateless S3 Requester-Pays block archival, quorum state-sync,
//! local fee market, ML-KEM-768 P2P transport, rate-limited JSON-RPC, and testnet faucet.

pub mod archive;
pub mod faucet;
pub use fort_state::treasury::MAINNET_CHAIN_ID;
pub mod economics;
pub mod fee;
pub mod node;
pub mod p2p;
pub mod packed;
pub mod history;
pub mod porep;
pub mod post_pipeline;
pub mod post_window;
pub mod reference_data;
pub mod rpc;
pub mod scheduler;
pub mod sync;
pub mod types;
pub mod upgrade;

pub use archive::{
    build_fip108_manifest_v2, build_sigv4_s3_request, cauchy_decode_6_10, cauchy_encode_6_10,
    compress_fip108_deterministic_v1, compute_fip108_manifest_digest, decode_archived_block_gz,
    decompress_fip108_deterministic_v1, encode_archived_block_gz, fetch_archived_block_from_s3,
    fetch_archived_chain_range, fip111_repair_registry_address, fip113_build_chunk_proof,
    fip113_merkle_root_chunks, load_archive_dir, verify_certified_archive_range_fresh,
    verify_fip113_chunk_proof, verify_smt_proof_hashed, ArchiveAppealRecord, ArchiveChunkProof,
    ArchiveRepairCoordinator, BlockArchiver, CertifiedArchiveRangeResponse, Fip108ManifestParams,
    NoopArchiver, PruningFloorState, S3ArchiveConfig, S3RequesterPaysArchiver,
    ShardRepairJob, ShardSealConfirmation, VerifiedShardPlacement,
};
pub use porep::{
    derive_fip106_challenge_indices, derive_fip106_challenge_indices_masked, derive_provider_id,
    encode_precommit_unsigned_body, encode_provecommit_unsigned_body, fip106_registry_address,
    fip106_storage_seal_profile_v2, porep_hash, Fip106AdmissionEngine, Fip106SectorEntry,
    Fip106SectorRecord, Fip106SectorStatus,
};
pub use post_pipeline::{
    classify_post_audit_window, derive_fip107_region_indices, octary_hash8,
    verify_fip107_response_bytes, verify_region_schedule_seed, PostAuditOutcome,
    PostAuditPipeline, PostPipelineStats, PostVerifyJob, DEFAULT_MAX_QUEUE_BYTES,
    DEFAULT_MAX_QUEUE_ITEMS, FIP107_BODY_BYTES, FIP107_OPENING_BYTES, FIP107_RESPONSE_BYTES,
    FIP107_SIG_BYTES,
};
pub use faucet::{FaucetConfig, FaucetRequest, FaucetResponse, TestnetFaucet};
pub use fee::LocalFeeMarket;
pub use node::{
    BlockEvent, BlockProducerHandle, FortNode, NodeConfig, SignerStatusSummary,
    DEFAULT_MAX_MEMPOOL_BYTES,
};
pub use p2p::{
    finalize_p2p_handshake, initiate_p2p_handshake, respond_p2p_handshake,
    CompactBlockAnnouncement, P2pAccept, P2pFrame, P2pHello, P2pSessionKey, P2pTransportChannel,
    MAX_P2P_FRAME_BYTES,
};
pub use rpc::{start_rpc_server, RpcQueueConfig, RpcServerHandle};
pub use scheduler::{
    effective_sponsor_epoch_spent, execute_block, execute_block_staged,
    execute_block_staged_with_sponsorship, execute_block_staged_with_sponsorship_epoch,
    parallel_pre_verify, parallel_pre_verify_with_policy, partition_parallel_waves,
    BlockExecutionOutput, PreVerifyOutcome, ProposerTipPolicy,
};
pub use sync::{
    bootstrap_from_archive, bootstrap_from_quorum, bootstrap_from_quorum_with_archive,
    relay_tx_to_peer, relay_upgrade_vote_to_peer, start_sync_server,
    start_sync_server_with_upstream, DeltaSyncBundle, FinalityCertificate, StateCheckpoint,
    StateSyncBundle, SyncServerHandle,
};
pub use types::{
    compute_list_root, default_genesis_hash, Block, BlockHeader, FeeSponsorAuth, ProposerTipNote,
    PublicTxBody, ShieldedTxBody, StateKey, TxBody, TxEnvelope, TxKind, TxReceipt, TxWitness,
    CONTRACT_DEPLOY_BASE_GAS, DEFAULT_CHAIN_ID, FINAL_TESTNET_CHAIN_ID,
    LEGACY_TESTNET_4080_CHAIN_ID, MAX_TX_GAS, MAX_TX_SERIALIZED_BYTES, NATIVE_TRANSFER_FLAT_GAS,
    SHIELDED_TRANSFER_FLAT_GAS,
};
pub use upgrade::{
    ProtocolParams, ProtocolSchedule, SignedReadinessVote, UpgradeActivation, PROTOCOL_VERSION_V1,
    PROTOCOL_VERSION_V2_TESTNET, PROTOCOL_VERSION_V3_020, PROTOCOL_VERSION_V4_030,
    PROTOCOL_VERSION_V5_040, PROTOCOL_VERSION_V6_042, PROTOCOL_VERSION_V7_DRAFT_SPONSORED,
    PROTOCOL_VERSION_V8_050_KOALA, PROTOCOL_VERSION_V9_FIP114_L2,
    PROTOCOL_VERSION_V10_PROOF_NETWORK,
};
