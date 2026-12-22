//! Offline import and retrieval of the original signed 4080 history.
//! Does not connect to a peer, mutate the source, execute blocks or change retention.
use anyhow::{ensure, Context, Result};
use fort_crypto::Address;
use fort_node::{
    archive_reader::{ArchiveHead, BoundedReader},
    compress_fip108_deterministic_v1, decompress_fip108_deterministic_v1, default_genesis_hash,
    packed,
    types::compute_list_root,
    Block, FinalityCertificate,
};
use std::{
    env,
    fs::{self, File},
    io::{Read, Write},
    path::Path,
};

const END: u64 = 38;
const DOMAIN: &[u8] = b"FORTEX01";
const CERT_MAX: usize = 512 * 1024;
fn read_file(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    ensure!(
        path.symlink_metadata()?.is_file(),
        "expected a regular file"
    );
    File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= limit, "oversize input");
    Ok(bytes)
}
fn verify(h: u64, b: &Block, c: Option<&FinalityCertificate>) -> Result<()> {
    // Reviewed roster and historical checkpoints are independent of the imported files.
    let roster: [Address; 3] = serde_json::from_str(
        r#"["fort1gx2thk34x9a55pddp5j4jqs38knz4wd2n48me3lapwax39t9wz8s4gnkd3","fort12h3t87w2c8rp8e65rcfjdp7c4r422d684wulc9d7ss6r4lwlhy2s7slhwa","fort1h3wsw3jddwd2wu9n8mld4ynr4em46nuux5cj7avarxz3l0tgy7tqx4amkk"]"#,
    )?;
    let header = &b.header;
    ensure!(header.chain_id == 4080 && header.height == h && (1..=END).contains(&h));
    ensure!(
        roster.contains(&header.proposer) && header.verify_proposer_sig(),
        "block signer"
    );
    ensure!(
        header.txs_root
            == compute_list_root(&b.txs.iter().map(|t| t.tx_hash()).collect::<Vec<_>>())
    );
    ensure!(
        header.receipts_root
            == compute_list_root(&b.receipts.iter().map(|r| r.digest()).collect::<Vec<_>>())
    );
    ensure!(
        b.receipts.len() == b.txs.len()
            && b.receipts
                .iter()
                .zip(&b.txs)
                .enumerate()
                .all(|(i, (r, t))| r.tx_index == i as u32
                    && r.block_height == h
                    && r.tx_hash == t.tx_hash())
    );
    ensure!(
        c.is_some() == matches!(h, 3 | 10 | 20..=38),
        "wrong checkpoint coverage"
    );
    if let Some(cert) = c {
        ensure!(
            cert.height == h && cert.verify(4080, default_genesis_hash(4080), Some(&roster), 2),
            "quorum"
        );
        ensure!(
            cert.block_hash == header.block_hash()
                && cert.roots.state_root == header.state_root
                && cert.roots.note_root == header.note_root
                && cert.roots.accounts_root == header.accounts_root
                && cert.roots.nullifier_root == header.nullifier_root
        );
        ensure!(
            fort_node::archive_reader::matches_export_pin(cert),
            "checkpoint differs from 4080 release"
        );
    }
    Ok(())
}
fn unpack(h: u64, bytes: &[u8]) -> Result<(Block, Option<FinalityCertificate>)> {
    let rest = bytes.strip_prefix(DOMAIN).context("format")?;
    let n = u32::from_le_bytes(rest.get(..4).context("length")?.try_into()?) as usize;
    ensure!(n <= CERT_MAX && n + 4 < rest.len());
    let cert = if n == 0 {
        None
    } else {
        Some(serde_json::from_slice(
            &decompress_fip108_deterministic_v1(&rest[4..4 + n], CERT_MAX)?,
        )?)
    };
    let block = packed::decode_archive(&rest[4 + n..])?;
    verify(h, &block, cert.as_ref())?;
    Ok((block, cert))
}
fn import(src: &Path, dir: &Path) -> Result<()> {
    ensure!(dir.is_absolute(), "use an absolute destination");
    fs::create_dir(dir)?;
    let mut head = ArchiveHead::new(4080, default_genesis_hash(4080));
    let mut parent = [0; 32];
    let mut block_bytes = 0;
    let mut cert_bytes = 0;
    for h in 1..=END {
        let b: Block = serde_json::from_slice(&read_file(
            &src.join(format!("block-{h}.json")),
            packed::ARCHIVE_LIMIT,
        )?)?;
        ensure!(b.header.parent_hash == parent, "chain mismatch at {h}");
        parent = b.header.block_hash();
        let cert: Option<FinalityCertificate> = if matches!(h, 3 | 10 | 20..=38) {
            Some(serde_json::from_slice(&read_file(
                &src.join(format!("finality/{h}.json")),
                CERT_MAX,
            )?)?)
        } else {
            None
        };
        let data = if let Some(ref c) = cert {
            compress_fip108_deterministic_v1(&serde_json::to_vec(c)?)?
        } else {
            vec![]
        };
        let packed = packed::encode_archive(b.clone())?;
        block_bytes += packed.len();
        cert_bytes += data.len();
        let mut frame = DOMAIN.to_vec();
        frame.extend(u32::try_from(data.len())?.to_le_bytes());
        frame.extend(data);
        frame.extend(packed);
        ensure!(unpack(h, &frame)? == (b, cert), "lossy import");
        head.append_verified(dir, h, &frame)?;
    }
    let digest = head.digest();
    let mut reader = BoundedReader::new(head.clone(), dir.to_owned(), 0)?;
    for h in 1..=END {
        unpack(h, &reader.get(h)?)?;
    }
    let pending = dir.join(".pending-head");
    let mut f = File::options()
        .write(true)
        .create_new(true)
        .open(&pending)?;
    f.write_all(&head.encode())?;
    f.sync_all()?;
    drop(f);
    fs::hard_link(&pending, dir.join("head"))?;
    fs::remove_file(pending)?;
    File::open(dir)?.sync_all()?;
    eprintln!("38 blocks {block_bytes} bytes, 21 certificates {cert_bytes} bytes, verified before publication");
    println!("{}", hex::encode(digest));
    Ok(())
}
fn main() -> Result<()> {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.as_slice(){
  [mode,src,dst] if mode=="import"=>import(Path::new(src),Path::new(dst)),
  [mode,dir,pin,cap,heights @ ..] if mode=="get" && !heights.is_empty()=>{
    let root=Path::new(dir);
    let mut digest=[0;32];
    hex::decode_to_slice(pin,&mut digest)?;
    let head=ArchiveHead::open(4080,default_genesis_hash(4080),END,digest,&read_file(&root.join("head"),2360)?)?;
    let mut reader=BoundedReader::new(head,root.to_owned(),cap.parse()?)?;
    let mut out=std::io::stdout().lock();
    let mut peak=0;
    for height in heights {
      let h=height.parse()?;
      let record=unpack(h,&reader.get(h)?)?;
      peak=peak.max(reader.cached_bytes());
      serde_json::to_writer(&mut out,&record)?;
      writeln!(out)?;
    }
    eprintln!("peak cached {peak} bytes, cap {cap}");
    Ok(())
  }
  _=>anyhow::bail!("import EXPORT NEW_ABSOLUTE_DIRECTORY | get DIRECTORY PIN CAP_BYTES HEIGHT [HEIGHT ...]"),
 }
}
