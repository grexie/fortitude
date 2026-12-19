//! Fortitude (`FORT`) node: parallel transaction scheduler, witness-separated PoA block producer,
//! local fee market, ML-KEM-768 P2P handshake, and bounded-queue JSON-RPC / REST server.

pub mod fee;
pub mod node;
pub mod p2p;
pub mod rpc;
pub mod scheduler;
pub mod types;

pub use fee::LocalFeeMarket;
pub use node::{BlockProducerHandle, FortNode, NodeConfig};
pub use p2p::{
    finalize_p2p_handshake, initiate_p2p_handshake, respond_p2p_handshake, P2pAccept, P2pHello,
    P2pSessionKey,
};
pub use rpc::{start_rpc_server, RpcQueueConfig, RpcServerHandle};
pub use scheduler::{
    execute_block, parallel_pre_verify, partition_parallel_waves, BlockExecutionOutput,
    PreVerifyOutcome,
};
pub use types::{
    compute_list_root, default_genesis_hash, Block, BlockHeader, PublicTxBody, ShieldedTxBody,
    StateKey, TxBody, TxEnvelope, TxKind, TxReceipt, TxWitness, CONTRACT_DEPLOY_BASE_GAS,
    DEFAULT_CHAIN_ID, MAX_TX_GAS, MAX_TX_SERIALIZED_BYTES, NATIVE_TRANSFER_FLAT_GAS,
    SHIELDED_TRANSFER_FLAT_GAS,
};
