//! Portable public snapshot. No operator keys or vote reservations are exported.
//! Bootstrap verifies the complete chain before appending to the existing journal.
use crate::{
    Result,
    journal::{Journal, require_suite04},
    valid_hash,
    validator::{Progress, Replica},
    vault::Enrollment,
};
use data_encoding::HEXLOWER;
use serde_json::Value;
use sha3::{Digest, Sha3_256};
use std::{
    fs::{File, OpenOptions},
    io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    path::Path,
};

const MAGIC: &[u8] = b"OTH/SNAPSHOT/18\0";
const MAX_BLOCKS: u64 = 1_000_000;
const MAX_BLOCK: usize = 4 * 1024 * 1024;
fn header(h: &Progress) -> Vec<u8> {
    [
        MAGIC,
        h.genesis.as_bytes(),
        &h.height.to_be_bytes(),
        h.tip.as_bytes(),
    ]
    .concat()
}
pub fn export(journal: &mut Journal, path: &Path) -> Result<Value> {
    let h = journal.progress()?;
    if h.height > MAX_BLOCKS {
        return Err("Devnet snapshot count exceeded".into());
    }
    let mut out = BufWriter::new(OpenOptions::new().create_new(true).write(true).open(path)?);
    let mut sum = Sha3_256::new();
    let mut write = |raw: &[u8]| -> Result<()> {
        sum.update(raw);
        out.write_all(raw)?;
        Ok(())
    };
    write(&header(&h))?;
    for height in 1..=h.height {
        let bytes = serde_json::to_vec(&journal.block(height)?)?;
        if bytes.len() > MAX_BLOCK {
            return Err("Oversized archive entry".into());
        }
        write(&(bytes.len() as u32).to_be_bytes())?;
        write(&bytes)?;
    }
    out.flush()?;
    out.get_ref().sync_all()?;
    Ok(serde_json::json!({"head":h,"digest":HEXLOWER.encode(&sum.finalize())}))
}
fn frame(file: &mut impl Read) -> Result<Vec<u8>> {
    let mut size = [0; 4];
    file.read_exact(&mut size)?;
    let n = u32::from_be_bytes(size) as usize;
    if !(1..=MAX_BLOCK).contains(&n) {
        return Err("Invalid snapshot entry".into());
    }
    let mut bytes = vec![0; n];
    file.read_exact(&mut bytes)?;
    Ok(bytes)
}
pub fn import(journal: &mut Journal, cfg: &Enrollment, path: &Path, pin: &str) -> Result<Progress> {
    if !valid_hash(pin) {
        return Err("Snapshot digest pin required".into());
    }
    let source = File::open(path)?;
    source.try_lock_shared().map_err(|_| "Snapshot in use")?;
    let mut file = BufReader::new(source);
    let mut bytes = vec![0; MAGIC.len() + 136];
    file.read_exact(&mut bytes)?;
    let k = MAGIC.len() + 64;
    let count = u64::from_be_bytes(bytes[k..k + 8].try_into()?);
    let local = journal.progress()?;
    if !bytes.starts_with(MAGIC)
        || &bytes[MAGIC.len()..k] != cfg.pin.as_bytes()
        || count < local.height
        || count > MAX_BLOCKS
    {
        return Err("Snapshot for another network or unsupported height".into());
    }
    let mut sum = Sha3_256::new().chain_update(&bytes);
    let mut replica = Replica::from_genesis(&cfg.pin, cfg.genesis.clone())?;
    let mut frames = Vec::new();
    for h in 1..=count {
        let raw = frame(&mut file)?;
        sum.update((raw.len() as u32).to_be_bytes());
        sum.update(&raw);
        let block: Value = serde_json::from_slice(&raw)?;
        require_suite04(&block)?;
        if serde_json::to_vec(&block)? != raw {
            return Err("Noncanonical snapshot row".into());
        }
        let next = replica.commit(block)?;
        if h == local.height && next.tip != local.tip {
            return Err("Snapshot forks the local journal".into());
        }
        frames.push(Sha3_256::digest(raw));
    }
    if file.read(&mut [0])? != 0
        || bytes != header(&replica.progress()?)
        || HEXLOWER.encode(&sum.finalize()) != pin
    {
        return Err("Snapshot integrity check failed".into());
    }
    // Retrying a failed disk append always starts from the last durable certificate.
    // Each row is matched to the authenticated first pass before applying it.
    file.seek(SeekFrom::Start(bytes.len() as u64))?;
    for (i, hash) in frames.into_iter().enumerate() {
        let raw = frame(&mut file)?;
        if Sha3_256::digest(&raw) != hash {
            return Err("Snapshot changed on disk".into());
        }
        if i as u64 >= local.height {
            journal.commit(serde_json::from_slice(&raw)?)?;
        }
    }
    journal.progress()
}
