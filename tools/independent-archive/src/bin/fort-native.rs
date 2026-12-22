//! Bounded synthetic measurements only. Never reads private keys or checkpoints.
use anyhow::{bail, ensure, Result};
use fort_archive_independent::genesis::native::{
    assemble, descriptors, issue, measure, pack_fast, produce, CAP, INPUT_CAP,
};
use std::{
    env,
    fs::{File, OpenOptions},
    io::{Read, Write},
};

fn load(path: &str, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= limit);
    Ok(bytes)
}

fn save(path: &str, bytes: &[u8]) -> Result<()> {
    let mut f = OpenOptions::new().write(true).create_new(true).open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

fn pin(text: &str) -> Result<[u8; 32]> {
    let mut digest = [0; 32];
    hex::decode_to_slice(text, &mut digest)?;
    Ok(digest)
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    match args.as_slice() {
        [cmd] if cmd == "descriptors" => print!("{}", descriptors()?),
        [cmd, n, path] if cmd=="produce" || cmd=="issue" => {
            let n=n.parse()?;
            let p=if cmd=="produce"{produce(n)?}else{issue(n)?};
            save(path, &p.bytes)?;
            println!("{} {} {}", hex::encode(p.pin), p.height, hex::encode(p.state));
        }
        [cmd,digest,h,path,out] if cmd=="assemble"=>{
            let bytes=assemble(pin(digest)?,h.parse()?,&load(path,INPUT_CAP)?)?;
            save(out,&bytes)?;
        }
        [cmd, digest, h, path, out] if cmd == "pack-fast" => {
            let bytes = pack_fast(pin(digest)?, h.parse()?, &load(path,CAP)?)?;
            save(out, &bytes)?;
        }
        [cmd, digest, h, path] if cmd == "replay" => {
            let state = measure(pin(digest)?, h.parse()?, &load(path,CAP)?)?;
            println!("{}", hex::encode(state));
        }
        _ => bail!(concat!(
            "produce or issue N NEW_FILE | assemble PIN HEIGHT JOB NEW_FILE | replay PIN HEIGHT FILE | ",
            "pack-fast PIN HEIGHT FILE NEW_FILE | descriptors"
        )),
    }
    Ok(())
}
