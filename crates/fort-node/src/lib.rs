//! Fortitude (`FORT`) v0.8.0 node: parallel transaction scheduler, witness-separated PoA block producer,
//! consensus upgradeability, stateless S3 Requester-Pays block archival, quorum state-sync,
//! local fee market, ML-KEM-768 P2P transport, rate-limited JSON-RPC, and testnet faucet.

pub mod archive;
pub mod archive_service;
pub mod beacon;
pub mod bft;
pub mod bft_engine;
pub mod committee;
pub mod epoch;
pub mod faucet;
pub use fort_state::treasury::MAINNET_CHAIN_ID;
pub mod economics;
pub mod fee;
pub mod metrics;
pub mod node;
pub mod p2p;
pub mod p2p_net;
pub mod packed;
pub mod history;
pub mod por;
pub mod porep;
pub mod post_pipeline;
pub mod post_window;
pub mod prover_network;
pub mod reference_data;
pub mod remote_signer;
pub mod rpc;
pub mod scheduler;
pub mod snapshot;
pub mod sync;
pub mod types;
pub mod upgrade;

pub use archive::{
    build_fip108_manifest_v2, build_sigv4_s3_request, build_sigv4_s3_request_ex, cauchy_decode_6_10,
    cauchy_encode_6_10, compress_fip108_deterministic_v1, compute_fip108_manifest_digest,
    decode_archived_block_gz, decompress_fip108_deterministic_v1, encode_archived_block_gz,
    fetch_archived_block_from_s3, fetch_archived_chain_range, fip111_repair_registry_address,
    fip113_build_chunk_proof, fip113_merkle_root_chunks, load_archive_dir,
    verify_certified_archive_range_fresh, verify_fip113_chunk_proof, verify_smt_proof_hashed,
    ArchiveAppealRecord, ArchiveChunkProof, ArchiveRepairCoordinator, BlockArchiver,
    CertifiedArchiveRangeResponse, Fip108ManifestParams, NoopArchiver, PruningFloorState,
    S3ArchiveConfig, S3RequesterPaysArchiver, ShardRepairJob, ShardSealConfirmation,
    VerifiedShardPlacement,
};
pub use archive_service::{
    archive_service_registry_address, compute_segment_id, package_blocks_to_erasure_segment,
    reconstruct_segment_from_shards, ArchiveRegistryState, ArchiveSegmentRecord, ArchiveService,
    PackagedArchiveSegment, ARCHIVE_DATA_SHARDS, ARCHIVE_TOTAL_SHARDS, DEFAULT_ARCHIVE_CHUNK_BYTES,
};
pub use beacon::{
    beacon_registry_address, compute_beacon_commitment, derive_epoch_beacon, BeaconEngine,
    BeaconEpochRecord, BeaconStateSummary, BeaconStatus,
};
pub use committee::{
    compute_weighted_committee_root, has_weighted_supermajority, select_weighted_committee,
    weighted_deterministic_proposer, SelectedCommittee, StorageCandidate, WeightedSeat,
    MAX_COMMITTEE_SEATS, MAX_OPERATOR_WEIGHT_BPS, MIN_OPERATORS_FOR_WEIGHTED_CAP,
};
pub use epoch::{
    epoch_registry_address, sector_cohort, EpochConfig, EpochConsensusState, EpochEngine,
    EpochSettlementReceipt, EpochWorkWeights, MintedRewardNote, PendingRewardLiability,
    ProviderConsensusRecord, RewardPillar, SectorPostRecord, SectorPostStatus,
};
pub use por::{
    derive_por_challenge, por_registry_address, PorArchiveAppeal, PorAuditEngine, PorChallenge,
    PorChunkResponse, PorRegistryState, RetrievalAuditReceipt,
};
pub use porep::{
    derive_fip106_challenge_indices, derive_fip106_challenge_indices_masked, derive_provider_id,
    encode_precommit_unsigned_body, encode_provecommit_unsigned_body,
    fip106_koala_reserved_comm_d, fip106_koala_sdr_seal_profile_v3,
    fip106_koala_storage_seal_profile_v2, fip106_registry_address, fip106_storage_seal_profile_v2,
    porep_hash, AcAssignmentRecord, Fip106AdmissionEngine, Fip106SectorEntry, Fip106SectorRecord,
    Fip106SectorStatus,
};
pub use remote_signer::{RemoteHttpSigner, RemoteSignerConfig};
pub use prover_network::{
    compute_batch_seal_root, compute_batch_seals_root, compute_block_batch_id,
    compute_block_seal_context, compute_mempool_seal_context, extract_shielded_koala_publics,
    prover_registry_address, ProverNetworkEngine, ProverNetworkState, ProverWorker,
    ProverWorkerConfig, SealedBatch, MAX_BATCH_SEALS_PER_BLOCK,
};
pub use post_pipeline::{
    classify_post_audit_window, derive_fip107_region_indices, octary_hash8,
    verify_fip107_response_bytes, verify_region_schedule_seed, PostAuditOutcome,
    PostAuditPipeline, PostPipelineStats, PostVerifyJob, DEFAULT_MAX_QUEUE_BYTES,
    DEFAULT_MAX_QUEUE_ITEMS, FIP107_BODY_BYTES, FIP107_OPENING_BYTES, FIP107_RESPONSE_BYTES,
    FIP107_SIG_BYTES,
};
pub use bft::{
    active_bft_committee, compute_committee_root, compute_evidence_root, deterministic_proposer,
    BftVote, BftVoteType, EquivocationEvidence, QuorumCertificate, TimeoutCertificate,
    ValidatorSignature,
};
pub use bft_engine::{
    BftEngine, BftEngineConfig, BftInboundMsg, BftOutboundMsg, BftProposalEnvelope,
    BftRuntimeStats,
};
pub use faucet::{FaucetConfig, FaucetRequest, FaucetResponse, TestnetFaucet};
pub use fee::LocalFeeMarket;
pub use metrics::{
    render_prometheus_metrics, start_bootstrap_health_probe, start_metrics_server,
    MetricsServerHandle,
};
pub use node::{
    BlockEvent, BlockProducerHandle, FortNode, GenesisPoolAdminTags, GenesisV18AuthorityConfig,
    NodeConfig,
    SignerStatusSummary, StagedBlockProposal, DEFAULT_MAX_MEMPOOL_BYTES, MAX_EVIDENCE_PER_BLOCK,
};
pub use p2p::{
    finalize_p2p_handshake, finalize_p2p_rekey, initiate_p2p_handshake, initiate_p2p_rekey,
    respond_p2p_handshake, respond_p2p_rekey, CompactBlockAnnouncement, P2pAccept, P2pChunkFrame,
    P2pFrame, P2pHello, P2pMessage, P2pRekeyAck, P2pRekeyInit, P2pSessionKey, P2pTransportChannel,
    MAX_P2P_FRAME_BYTES, MAX_P2P_STREAM_REASSEMBLY_BYTES, P2P_CHUNK_PAYLOAD_BYTES,
};
pub use p2p_net::{
    spawn_bft_p2p_runner, BftP2pRunnerHandle, P2pConfig, P2pHandle, P2pStats, PeerPlane,
    SnapshotP2pResponder,
};
pub use rpc::{start_rpc_server, RpcQueueConfig, RpcServerHandle};
pub use scheduler::{
    effective_sponsor_epoch_spent, execute_block, execute_block_staged,
    execute_block_staged_with_policy, execute_block_staged_with_seals,
    execute_block_staged_with_sponsorship,
    execute_block_staged_with_sponsorship_epoch, parallel_pre_verify, parallel_pre_verify_full,
    parallel_pre_verify_with_policy, partition_parallel_waves, required_shielded_base_fee,
    required_shielded_base_fee_for_protocol, required_shielded_base_fee_with_hotspot,
    required_shielded_base_fee_with_hotspot_for_protocol, BlockExecutionOutput, PreVerifyOutcome,
    ProposerTipPolicy,
};
pub use snapshot::{
    backfill_history_and_certs_from_p2p, sync_chunked_snapshot_from_http,
    sync_chunked_snapshot_from_p2p, verify_snapshot_chunk, CachedSnapshotRelay,
    ChunkedSnapshotManifest, PinnedSnapshotStore, SnapshotChunkPayload,
    DEFAULT_SNAPSHOT_CHUNK_BYTES, SNAPSHOT_MAGIC,
};
pub use sync::{
    bootstrap_from_archive, bootstrap_from_quorum, bootstrap_from_quorum_with_archive,
    relay_tx_to_peer, relay_upgrade_vote_to_peer, start_readonly_history_sync_server,
    start_sync_server, start_sync_server_with_upstream, DeltaSyncBundle, FinalityCertificate,
    StateCheckpoint, StateSyncBundle, SyncServerHandle,
};
pub use types::{
    compute_list_root, default_genesis_hash, Block, BlockHeader, FeeSponsorAuth, ProposerTipNote,
    PublicTxBody, ShieldedTxBody, StateKey, SystemTxAction, SystemTxBody, TxBody, TxEnvelope,
    TxKind, TxReceipt, TxWitness, CONTRACT_DEPLOY_BASE_GAS, DEFAULT_CHAIN_ID,
    FINAL_TESTNET_CHAIN_ID, LEGACY_TESTNET_4080_CHAIN_ID, MAX_TX_GAS, MAX_TX_SERIALIZED_BYTES,
    NATIVE_TRANSFER_FLAT_GAS, SHIELDED_TRANSFER_FLAT_GAS,
};
pub use upgrade::{
    effective_quorum_threshold, strict_bft_quorum, ProtocolParams, ProtocolSchedule,
    SignedReadinessVote, UpgradeActivation, PROTOCOL_VERSION_V1, PROTOCOL_VERSION_V2_TESTNET,
    PROTOCOL_VERSION_V3_020, PROTOCOL_VERSION_V4_030, PROTOCOL_VERSION_V5_040,
    PROTOCOL_VERSION_V6_042, PROTOCOL_VERSION_V7_DRAFT_SPONSORED, PROTOCOL_VERSION_V8_050_KOALA,
    PROTOCOL_VERSION_V9_FIP114_L2, PROTOCOL_VERSION_V10_BFT, PROTOCOL_VERSION_V10_PROOF_NETWORK,
    PROTOCOL_VERSION_V11_GENESIS_ECON, PROTOCOL_VERSION_V12_CLONE_INIT,
    PROTOCOL_VERSION_V12_PROOF_NETWORK, PROTOCOL_VERSION_V13_080, PROTOCOL_VERSION_V14_083,
    PROTOCOL_VERSION_V15_088, PROTOCOL_VERSION_V16_089, PROTOCOL_VERSION_V17_090,
    PROTOCOL_VERSION_V18_095,
};
