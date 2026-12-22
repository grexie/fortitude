//! Operator-only, one-shot retirement of the original Chain 4080 mint.
//! No HTTP entry point, arbitrary call data, destination or amount.
use anyhow::{ensure, Context, Result};
use fort_crypto::{Address, ShieldedWallet};
use fort_node::{FortNode, TxEnvelope, TxKind};
use std::io::Write;
use std::path::Path;

const CONTRACT: &str = "fort1assyks8gg5rctwatmgpr385d2gqx3ytqw6ymw34pudnnsf3admtqpkww5r";
const GENESIS: &str = "e8896c7584fc1d12fbca2f0710035c8e7207bb75cb21b1171036609b87fdd05f";
const CODE: &str = "431cb73ed35dc58ff036d582622f05dde122d7fbb1bcaa049286d5491a426ccf";
const ROOT_36: &str = "259febf3c33e9c2a782f9440bf07f6f308c0c4edf8d1fc1987559bc30ac8fb1e";
pub const FEE: u128 = 20_000_000;

pub fn payload() -> Vec<u8> {
    let mut data = fort_crypto::fip4_selector("configureFaucet(uint256,u64)").to_vec();
    data.extend([0; 32]);
    data.extend(2u64.to_le_bytes());
    data
}

fn word(base_units: u128) -> [u8; 32] {
    let mut bytes = [0; 32];
    bytes[..16].copy_from_slice(&base_units.to_le_bytes());
    bytes
}

// Bind the one-time permission to the precise independently reviewed snapshot.
// A different head before submission requires a fresh review.
pub fn pending(node: &FortNode, wallet: &ShieldedWallet, contract: Address) -> Result<bool> {
    ensure!(node.chain_id() == 4080 && hex::encode(node.genesis_hash()) == GENESIS);
    ensure!(contract.to_bech32m() == CONTRACT);
    ensure!(
        node.get_account(&contract)?
            .code_hash
            .map(hex::encode)
            .as_deref()
            == Some(CODE)
    );
    let read = |key: &[u8]| {
        node.get_storage(&contract, key)?
            .context("missing token state")
    };
    let amount = read(b"f:amt")?;
    if amount == word(0) {
        return Ok(false);
    }
    let cert = node
        .latest_finality_certificate()
        .context("missing quorum proof")?;
    ensure!(node.rpc_ready() && node.latest_height() == 36 && cert.height == 36);
    ensure!(cert.verify(
        4080,
        node.genesis_hash(),
        Some(node.trusted_validators()),
        2
    ));
    ensure!(node.state_roots()? == cert.roots && hex::encode(cert.roots.state_root) == ROOT_36);
    let admin = wallet.derive_caller_tag(&contract, None);
    ensure!(read(b"m:admin")? == admin);
    ensure!(read(b"f:cd")? == 2u64.to_le_bytes());
    let unit = 10u128.pow(18);
    ensure!(amount == word(1_000 * unit));
    ensure!(read(b"m:supply")? == word(1_012_000 * unit));
    ensure!(read(&[&b"b:"[..], &admin].concat())? == word(1_000_000 * unit));
    Ok(true)
}

fn reserve(path: &Path, hash: &[u8; 32]) -> Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .context("migration already reserved or journal unavailable, check finality manually")?;
    writeln!(file, "{}", hex::encode(hash))?;
    file.sync_all()?;
    #[cfg(unix)]
    std::fs::File::open(path.parent().context("missing journal directory")?)?.sync_all()?;
    Ok(())
}

pub async fn submit_once(tx: &TxEnvelope, journal: &Path, peer: &str) -> Result<()> {
    let TxKind::Shielded(call) = &tx.body.kind else {
        anyhow::bail!("expected shielded call")
    };
    ensure!(tx.body.chain_id == 4080 && call.fee == FEE && call.payload == payload());
    ensure!(call.target_contract == Some(Address::parse(CONTRACT)?));
    ensure!(call.disclosed_value.is_none() && call.fee_sponsor.is_none());
    let hash = tx.tx_hash();
    reserve(&journal.with_extension("disable-mint-4080"), &hash)?;
    tracing::info!(tx_hash=%hex::encode(hash), "Reserved Chain 4080 mint retirement");
    // Any uncertain outcome requires read-only receipt reconciliation. No retries.
    fort_node::relay_tx_to_peer(peer, tx)
        .await
        .map_err(|_| anyhow::anyhow!("check mint retirement receipt"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_legacy_call_and_single_use_fence() {
        assert_eq!(Address::parse(CONTRACT).unwrap().to_bech32m(), CONTRACT);
        assert_eq!(hex::encode(fort_node::default_genesis_hash(4080)), GENESIS);
        let p = payload();
        assert_eq!(&p[..4], &[0x05, 0x2d, 0x98, 0x8e]);
        assert_eq!(&p[4..36], &[0; 32]);
        assert_eq!(&p[36..], &2u64.to_le_bytes());
        let path =
            std::env::temp_dir().join(hex::encode(fort_crypto::random_bytes::<16>().unwrap()));
        reserve(&path, &[1; 32]).unwrap();
        assert!(reserve(&path, &[2; 32]).is_err());
        assert_eq!(
            std::fs::read_to_string(&path).unwrap().trim(),
            "01".repeat(32)
        );
        std::fs::remove_file(path).unwrap();
    }
}
