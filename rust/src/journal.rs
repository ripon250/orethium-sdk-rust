//! Single-writer append-only vote journal. A failed append permanently stops
//! voting until the operator recovers the journal. Never truncate an ambiguous
//! tail, sign first, or rebuild a missing journal from the network.
use crate::{
    HybridSigningKey, Result,
    validator::{Progress, Replica},
    vault::{self, Enrollment},
    verify::{verify_envelope, vote_message},
};
#[path = "frames.rs"]
mod frames;
use data_encoding::BASE64;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha3::{Digest, Sha3_256};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
};

const MAX_ENTRY: usize = 4 * 1024 * 1024;
pub(crate) fn require_suite04(candidate: &Value) -> Result<()> {
    for tx in candidate["txs"].as_array().ok_or("Missing transactions")? {
        for (field, size) in [("publicKey", 2001usize), ("signature", 38974usize)] {
            let wire = tx[field].as_str().ok_or("Expected signed transaction")?;
            if wire.len() != size.div_ceil(3) * 4
                || BASE64.decode(wire.as_bytes())?.first() != Some(&4)
            {
                return Err("Standalone operator requires Suite 04".into());
            }
        }
    }
    Ok(())
}
fn header(seat: u8, commitment: &str) -> Vec<u8> {
    format!("OTH/JOURNAL/1/{seat}/{commitment}\n").into_bytes()
}
pub(crate) fn initialize(dir: &Path, seat: u8, commitment: &str) -> Result<()> {
    vault::create(&dir.join("votes.oth"), &header(seat, commitment))
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, tag = "entry", rename_all = "camelCase")]
enum Record {
    Permit {
        target: Value,
        signature: String,
    },
    Reserve {
        proposal: Value,
        proposer: u8,
        eligible: Vec<u8>,
    },
    Finalize {
        block: Value,
    },
}
// A worker may pack a prospective final record and compute its checksum.
// It has no journal handle and cannot append or advance the durable head.
struct EncodedRecord {
    previous: [u8; 32],
    bytes: Vec<u8>,
    sum: [u8; 32],
}
impl EncodedRecord {
    fn new(record: &Record, previous: [u8; 32]) -> Result<Self> {
        let bytes = serde_json::to_vec(record)?;
        if bytes.len() > MAX_ENTRY {
            return Err("Journal limit exceeded".into());
        }
        let bytes = frames::pack(bytes)?;
        let sum = Self::hash(previous, &bytes);
        Ok(Self {
            previous,
            bytes,
            sum,
        })
    }
    fn hash(previous: [u8; 32], bytes: &[u8]) -> [u8; 32] {
        Sha3_256::new()
            .chain_update(previous)
            .chain_update(bytes)
            .finalize()
            .into()
    }
}
struct Log {
    file: File,
    checksum: [u8; 32],
    offset: u64,
    fault: bool,
}
impl Log {
    fn next(&mut self) -> Result<Option<(u64, Record)>> {
        let start = self.offset;
        let mut size = [0u8; 4];
        if self.file.read(&mut size[..1])? == 0 {
            return Ok(None);
        }
        self.file.read_exact(&mut size[1..])?;
        let count = u32::from_be_bytes(size) as usize;
        if !(1..=MAX_ENTRY).contains(&count) {
            return Err("Invalid journal frame".into());
        }
        let mut bytes = vec![0; count];
        self.file.read_exact(&mut bytes)?;
        let mut sum = [0u8; 32];
        self.file.read_exact(&mut sum)?;
        if sum != self.hash(&bytes) {
            return Err("Journal checksum mismatch".into());
        }
        self.checksum = sum;
        self.offset += 36 + count as u64;
        let raw = frames::unpack(&bytes, MAX_ENTRY)?;
        Ok(Some((start, serde_json::from_slice(&raw)?)))
    }
    fn hash(&self, bytes: &[u8]) -> [u8; 32] {
        EncodedRecord::hash(self.checksum, bytes)
    }
    fn append(&mut self, record: &Record) -> Result<u64> {
        let frame = EncodedRecord::new(record, self.checksum)?;
        self.append_encoded(frame)
    }
    fn append_encoded(&mut self, frame: EncodedRecord) -> Result<u64> {
        let EncodedRecord {
            previous,
            bytes,
            sum,
        } = frame;
        if self.fault || previous != self.checksum {
            return Err("Unhealthy storage or changed journal head".into());
        }
        let start = self.offset;
        self.fault = true;
        if self.file.seek(SeekFrom::End(0))? != start {
            return Err("Unexpected journal length".into());
        }
        self.file.write_all(&(bytes.len() as u32).to_be_bytes())?;
        self.file.write_all(&bytes)?;
        self.file.write_all(&sum)?;
        self.file.sync_all()?;
        self.offset += 36 + bytes.len() as u64;
        self.checksum = sum;
        self.fault = false;
        Ok(start)
    }
}

fn signer_key(replica: &Replica, seat: u8) -> Result<Vec<u8>> {
    let state = replica.state();
    let keys = state["operators"]
        .as_array()
        .and_then(|v| v.last())
        .map_or(&state["validatorKeys"], |row| &row["roster"]["keys"]);
    Ok(BASE64.decode(
        keys[usize::from(seat - 1)]
            .as_str()
            .ok_or("Missing operator")?
            .as_bytes(),
    )?)
}
fn permit_message(id: u8, replica: &Replica, target: &Value) -> Result<Vec<u8>> {
    let h = replica.progress()?;
    let roster: crate::execution::Handoff = serde_json::from_value(target.clone())?;
    let next_time = replica.state()["timestamp"]
        .as_u64()
        .ok_or("Invalid state time")?
        + 1;
    crate::execution::apply_candidate(
        replica.state(),
        &[],
        h.height + 1,
        next_time,
        Some(&roster),
    )?;
    Ok(serde_json::to_vec(&(
        "OTH/operator/permit/18",
        id,
        h.genesis,
        h.tip,
        h.height,
        target,
    ))?)
}

// This is a bounded hint. The caller reads the original block and checks the
// transaction ID again. Rebuild only from the certified replay at startup.
type Recent = std::collections::VecDeque<(String, u64, usize)>;
fn remember(recent: &mut Recent, block: &Value) {
    if let (Some(height), Some(txs)) = (block["height"].as_u64(), block["txs"].as_array()) {
        for (position, tx) in txs.iter().enumerate() {
            if let Some(id) = tx["id"].as_str() {
                if recent.len() == 8192 {
                    recent.pop_front();
                }
                recent.push_back((id.to_string(), height, position));
            }
        }
    }
}
pub(crate) struct Journal {
    recent: Recent,
    replica: Replica,
    seat: u8,
    log: Log,
    pending: Option<Value>,
    permit: Option<Value>,
    // Store record positions instead of retaining every full certificate in RAM.
    blocks: Vec<(u64, [u8; 32])>,
}
/// Only returned after the exact proposal has passed execution and acquired
/// its durable lock. Borrow the journal until the local signature is checked.
pub(crate) struct ReservedVote<'a> {
    journal: &'a Journal,
    signer: &'a HybridSigningKey,
    public: Vec<u8>,
    hash: String,
}
impl ReservedVote<'_> {
    pub(crate) fn sign(self) -> Result<Value> {
        let id = self.journal.seat;
        let msg = vote_message(id, &self.hash);
        let sig = self.signer.sign_envelope(&msg)?;
        verify_envelope(&self.public, &msg, &sig)?;
        Ok(json!({"id":id,"signature":BASE64.encode(&sig)}))
    }
}
impl Journal {
    pub fn open(dir: &Path, seat: u8, cfg: &Enrollment) -> Result<Self> {
        if seat == 0 || usize::from(seat) > cfg.transport_keys.len() {
            return Err("Invalid voting identity".into());
        }
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(dir.join("votes.oth"))?;
        file.try_lock().map_err(|_| "Journal already in use")?;
        let expected = header(seat, &cfg.identity_pin(dir, seat)?);
        let mut first = vec![0; expected.len()];
        file.read_exact(&mut first)?;
        if first != expected {
            return Err("Journal identity mismatch".into());
        }
        let mut log = Log {
            file,
            offset: first.len() as u64,
            checksum: Sha3_256::digest(first).into(),
            fault: false,
        };
        let mut replica = Replica::from_genesis(&cfg.pin, cfg.genesis.clone())?;
        let mut pending: Option<Value> = None;
        let mut permit: Option<Value> = None;
        let mut blocks = Vec::new();
        let mut recent = Recent::new();
        loop {
            let previous = log.checksum;
            let Some((position, entry)) = log.next()? else {
                break;
            };
            match entry {
                Record::Permit { target, signature } => {
                    if pending.is_some() || permit.is_some() {
                        return Err("Duplicate handoff permit".into());
                    }
                    let msg = permit_message(seat, &replica, &target)?;
                    let key = signer_key(&replica, seat)?;
                    let bytes = BASE64.decode(signature.as_bytes())?;
                    verify_envelope(&key, &msg, &bytes)?;
                    permit = Some(target);
                }
                Record::Reserve {
                    proposal,
                    proposer,
                    eligible,
                } => {
                    require_suite04(&proposal)?;
                    if proposal.get("handoff") != permit.as_ref() {
                        return Err("Unauthorized stored proposal".into());
                    }
                    if pending.is_some() || !eligible.contains(&seat) {
                        return Err("Invalid or conflicting vote reservation".into());
                    }
                    let time = proposal["timestamp"]
                        .as_u64()
                        .ok_or("Missing reservation time")?;
                    replica.prepare_proposal(proposer, &eligible, &[], proposal.clone(), time)?;
                    pending = Some(proposal);
                }
                Record::Finalize { block } => {
                    require_suite04(&block)?;
                    remember(&mut recent, &block);
                    replica.commit(block)?;
                    blocks.push((position, previous));
                    pending = None;
                    permit = None;
                }
            }
        }
        Ok(Self {
            replica,
            seat,
            log,
            pending,
            permit,
            blocks,
            recent,
        })
    }

    pub fn active(&self, cfg: &Enrollment) -> Result<bool> {
        let state = self.reader()?.state();
        let last = state["operators"].as_array().and_then(|rows| rows.last());
        Ok(match last {
            Some(row) => {
                row["roster"]["commitment"] == cfg.commitment()?
                    && row["roster"]["keys"] == json!(cfg.keys()?)
                    && row["roster"]["operatorCheckins"].as_bool().unwrap_or(false)
                        == cfg.operator_checkins
                    && row["roster"]
                        .get("retained")
                        .map_or(cfg.retained.is_empty(), |ids| ids == &json!(cfg.retained))
            }
            None => cfg.successors.is_empty(),
        })
    }
    pub fn permit(&self) -> Option<&Value> {
        self.permit.as_ref()
    }

    pub fn check_permit(
        &self,
        cfg: &Enrollment,
        signer: &HybridSigningKey,
        target: &Enrollment,
    ) -> Result<(Value, Vec<u8>)> {
        if self.pending.is_some()
            || self.permit.is_some()
            || !self.active(cfg)?
            || signer_key(self.reader()?, self.seat)? != signer.public_key()
        {
            return Err("Refusing handoff permit".into());
        }
        cfg.check_successor(target)?;
        let roster = serde_json::to_value(crate::execution::Handoff {
            commitment: target.commitment()?,
            keys: target.successors.clone(),
            operator_checkins: target.operator_checkins,
            retained: target.retained.clone(),
        })?;
        let msg = permit_message(self.seat, self.reader()?, &roster)?;
        Ok((roster, msg))
    }
    pub fn authorize(
        &mut self,
        cfg: &Enrollment,
        signer: &HybridSigningKey,
        target: &Enrollment,
    ) -> Result<Value> {
        let (roster, msg) = self.check_permit(cfg, signer, target)?;
        let sig = signer.sign_envelope(&msg)?;
        verify_envelope(&signer.public_key(), &msg, &sig)?;
        self.log.append(&Record::Permit {
            target: roster.clone(),
            signature: BASE64.encode(&sig),
        })?;
        self.permit = Some(roster);
        Ok(
            json!({"seat":self.seat,"parent":self.progress()?.tip,"commitment":target.commitment()?}),
        )
    }
    pub fn reader(&self) -> Result<&Replica> {
        if self.log.fault {
            return Err("Storage error requires offline recovery".into());
        }
        Ok(&self.replica)
    }
    pub fn progress(&self) -> Result<Progress> {
        self.reader()?.progress()
    }
    pub(crate) fn propose(
        &mut self,
        head: &Progress,
        txs: &[Value],
        handoff: Option<&Value>,
        now: u64,
    ) -> Result<Value> {
        self.reader()?;
        self.replica.propose(head, txs, handoff, now)
    }
    pub fn pending(&self) -> Option<&Value> {
        self.pending.as_ref()
    }
    pub fn block(&mut self, height: u64) -> Result<Value> {
        let idx = usize::try_from(height.checked_sub(1).ok_or("Genesis has no certificate")?)?;
        let &(pos, prev) = self.blocks.get(idx).ok_or("Unknown block height")?;
        self.reader()?;
        let (offset, checksum) = (self.log.offset, self.log.checksum);
        self.log.fault = true;
        self.log.file.seek(SeekFrom::Start(pos))?;
        self.log.offset = pos;
        self.log.checksum = prev;
        let Some((_, Record::Finalize { block })) = self.log.next()? else {
            return Err("Invalid archive index".into());
        };
        if block["height"] != height {
            return Err("Archive height mismatch".into());
        }
        self.log.offset = offset;
        self.log.checksum = checksum;
        self.log.fault = false;
        Ok(block)
    }
    pub fn vote(
        &mut self,
        signer: &HybridSigningKey,
        proposer: u8,
        eligible: &[u8],
        locks: &[u8],
        candidate: &Value,
        now: u64,
    ) -> Result<Value> {
        self.reserve_vote(signer, proposer, eligible, locks, candidate, now)?
            .sign()
    }
    pub(crate) fn reserve_vote<'a>(
        &'a mut self,
        signer: &'a HybridSigningKey,
        proposer: u8,
        eligible: &[u8],
        locks: &[u8],
        candidate: &Value,
        now: u64,
    ) -> Result<ReservedVote<'a>> {
        if !eligible.contains(&self.seat) {
            return Err("Local voter absent".into());
        }
        // Check before persisting a reservation. A valid signature by a key
        // belonging to some other seat cannot authorize a local vote.
        let public = signer.public_key();
        if signer_key(self.reader()?, self.seat)? != public
            || candidate.get("handoff") != self.permit.as_ref()
        {
            return Err("Vote signer does not match enrolled seat".into());
        }
        require_suite04(candidate)?;
        let (hash, _) =
            self.replica
                .prepare_proposal(proposer, eligible, locks, candidate.clone(), now)?;
        if let Some(old) = &self.pending {
            if old != candidate {
                return Err("Conflicting vote at reserved height".into());
            }
        } else {
            let row = Record::Reserve {
                proposal: candidate.clone(),
                proposer,
                eligible: eligible.to_vec(),
            };
            self.log.append(&row)?;
            self.pending = Some(candidate.clone());
        }
        Ok(ReservedVote {
            journal: self,
            signer,
            public,
            hash,
        })
    }
    // Restore the exact, locally verified proposal from the durable vote
    // reservation. Never build a block from partial peer-supplied fields.
    // The ordinary commit path still checks every signature and fsyncs.
    pub(crate) fn seal(&mut self, hash: &str, votes: Vec<Value>) -> Result<Progress> {
        let mut block = self
            .pending
            .as_ref()
            .filter(|p| p["hash"] == hash)
            .ok_or("Missing matching reservation")?
            .clone();
        block["votes"] = Value::Array(votes);
        self.commit(block)
    }
    pub fn commit(&mut self, block: Value) -> Result<Progress> {
        require_suite04(&block)?;
        self.reader()?;
        let previous = self.log.checksum;
        let record = Record::Finalize {
            block: block.clone(),
        };
        let index = &mut self.blocks;
        let log = &mut self.log;
        let progress = std::thread::scope(|scope| {
            // One optional worker per locked journal, only for large batches.
            // Serialization can overlap verification, but even a complete
            // frame is dropped on any error before the persistence callback.
            let worker = if block["txs"].as_array().is_some_and(|rows| rows.len() >= 8) {
                std::thread::Builder::new()
                    .stack_size(4 << 20)
                    .spawn_scoped(scope, || EncodedRecord::new(&record, previous))
                    .ok()
            } else {
                None
            };
            self.replica.commit_durable(&block, || {
                let pos = match worker {
                    Some(job) => log
                        .append_encoded(job.join().map_err(|_| "Journal encoding interrupted")??)?,
                    None => log.append(&record)?,
                };
                index.push((pos, previous));
                Ok(())
            })
        })?;
        self.pending = None;
        self.permit = None;
        remember(&mut self.recent, &block);
        Ok(progress)
    }
    pub(crate) fn locate(&self, id: &str) -> Option<(u64, usize)> {
        self.recent
            .iter()
            .rev()
            .find(|entry| entry.0 == id)
            .map(|(_, h, p)| (*h, *p))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{execution, mesh, verify::digest};
    use data_encoding::HEXLOWER;
    use rand::{TryRng, rngs::SysRng};
    use std::{fs, path::PathBuf};
    use zeroize::Zeroizing;

    const LIVE: &[u8] = &[1, 2, 3, 4];

    struct Fixture {
        dir: PathBuf,
        cfg: Enrollment,
        voters: Vec<HybridSigningKey>,
        payment: Value,
        treasury: HybridSigningKey,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_file(self.path());
            let _ = fs::remove_dir(&self.dir);
        }
    }

    impl Fixture {
        fn new() -> Result<Self> {
            let voters = (0..4)
                .map(|_| HybridSigningKey::generate())
                .collect::<Result<Vec<_>>>()?;
            let keys: Vec<_> = voters
                .iter()
                .map(|k| BASE64.encode(&k.public_key()))
                .collect();
            let mut transport_keys = Vec::new();
            for _ in &keys {
                let mut seed = Zeroizing::new([0u8; 32]);
                SysRng.try_fill_bytes(seed.as_mut())?;
                transport_keys.push(mesh::transport_public_key(&seed)?);
            }
            let treasury = HybridSigningKey::generate()?;
            let genesis = execution::genesis(&treasury.address()?, &keys)?;
            let pin = digest(
                "GENESIS",
                &json!({"keys": keys, "block": {
                    "height":0, "timestamp":0, "prevHash":"0".repeat(64),
                    "txs":[], "stateRoot":execution::state_root(&genesis)?
                }}),
            )?;
            let payment = treasury.sign_transfer(
                genesis["network"].as_str().unwrap(),
                1,
                &voters[0].address()?,
                42,
                "Journal test",
            )?;
            let cfg = Enrollment {
                genesis,
                pin,
                first_port: 24000,
                transport_keys,
                hosts: vec![],
                successors: vec![],
                operator_checkins: false,
                retained: vec![],
            };
            let mut nonce = [0u8; 16];
            SysRng.try_fill_bytes(&mut nonce)?;
            let dir = std::env::temp_dir().join(format!("oth-journal-{}", HEXLOWER.encode(&nonce)));
            fs::create_dir(&dir)?;
            let f = Self {
                dir,
                cfg,
                voters,
                payment,
                treasury,
            };
            initialize(&f.dir, 1, &f.cfg.commitment()?)?;
            Ok(f)
        }

        fn path(&self) -> PathBuf {
            self.dir.join("votes.oth")
        }
        fn open(&self) -> Result<Journal> {
            Journal::open(&self.dir, 1, &self.cfg)
        }

        fn proposal(&self, time: u64) -> Result<Value> {
            let next = execution::apply_block(
                &self.cfg.genesis,
                std::slice::from_ref(&self.payment),
                1,
                time,
            )?;
            let mut p = json!({"height":1,"timestamp":time,"prevHash":self.cfg.pin,
                "txs":[self.payment],"stateRoot":execution::state_root(&next)?});
            p["hash"] = json!(digest("BLOCK", &p)?);
            Ok(p)
        }

        fn certify(&self, proposal: &Value, local: Value) -> Result<Value> {
            let mut votes = vec![local];
            for id in [2u8, 3] {
                let msg = vote_message(id, proposal["hash"].as_str().unwrap());
                let sig = self.voters[usize::from(id - 1)].sign_envelope(&msg)?;
                votes.push(json!({"id":id,"signature":BASE64.encode(&sig)}));
            }
            let mut block = proposal.clone();
            block["votes"] = Value::Array(votes);
            Ok(block)
        }
    }

    #[test]
    fn missing_or_foreign_journal_is_never_initialized_on_open() -> Result<()> {
        let f = Fixture::new()?;
        let header = fs::read(f.path())?;
        let writer = f.open()?;
        assert!(f.open().is_err(), "second writer accepted");
        drop(writer);
        assert!(Journal::open(&f.dir, 2, &f.cfg).is_err());
        let mut other = f.cfg.clone();
        other.first_port += 1;
        assert!(Journal::open(&f.dir, 1, &other).is_err());
        assert!(initialize(&f.dir, 1, &f.cfg.commitment()?).is_err());
        assert_eq!(fs::read(f.path())?, header);
        fs::remove_file(f.path())?;
        assert!(f.open().is_err());
        assert!(!f.path().exists());
        Ok(())
    }

    #[test]
    fn only_the_enrolled_signer_can_reserve_a_vote() -> Result<()> {
        let f = Fixture::new()?;
        let mut journal = f.open()?;
        let initial = journal.log.offset;
        let proposal = f.proposal(1)?;
        assert!(
            journal
                .vote(&f.voters[1], 1, LIVE, &[], &proposal, 1)
                .is_err()
        );
        assert!(
            journal
                .vote(&f.voters[0], 2, &[2, 3, 4], &[], &proposal, 1)
                .is_err()
        );
        assert!(journal.pending().is_none());
        assert_eq!(journal.log.file.metadata()?.len(), initial);
        Ok(())
    }

    #[test]
    fn crash_after_sync_before_signing_preserves_lock_until_verified_finality() -> Result<()> {
        let f = Fixture::new()?;
        let proposal = f.proposal(1)?;
        let other = f.proposal(2)?;
        let mut first = f.open()?;
        // Both proposals are independently valid at this height.
        first
            .reader()?
            .check_proposal(1, LIVE, &[], other.clone(), 2)?;
        first.log.append(&Record::Reserve {
            proposal: proposal.clone(),
            proposer: 1,
            eligible: LIVE.to_vec(),
        })?;
        let reserved = first.log.offset;
        // Simulate a crash at the durable write boundary, before publishing
        // in-memory pending state and before generating the signature.
        drop(first);
        let mut recovered = f.open()?;
        assert_eq!(recovered.pending(), Some(&proposal));
        assert!(
            recovered
                .vote(&f.voters[0], 1, LIVE, &[], &other, 2)
                .is_err()
        );
        let vote = recovered.vote(&f.voters[0], 1, LIVE, &[], &proposal, 2)?;
        assert_eq!(
            recovered.log.offset, reserved,
            "retry wrote a duplicate lock"
        );
        let block = f.certify(&proposal, vote)?;
        let mut insufficient = block.clone();
        insufficient["votes"].as_array_mut().unwrap().pop();
        assert!(recovered.commit(insufficient).is_err());
        assert_eq!(recovered.pending(), Some(&proposal));
        assert_eq!(recovered.log.offset, reserved);
        assert_eq!(recovered.commit(block.clone())?.height, 1);
        assert!(recovered.pending().is_none());
        drop(recovered);
        let mut replayed = f.open()?;
        assert_eq!(replayed.progress()?.tip, block["hash"]);
        assert_eq!(replayed.block(1)?, block);
        assert!(replayed.pending().is_none());
        assert!(
            replayed
                .vote(&f.voters[0], 1, LIVE, &[], &other, 2)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn replay_rejects_a_second_reservation_even_with_valid_checksums() -> Result<()> {
        let f = Fixture::new()?;
        let mut journal = f.open()?;
        journal.vote(&f.voters[0], 1, LIVE, &[], &f.proposal(1)?, 1)?;
        // Write an otherwise valid row using the low-level storage interface.
        // Replay must enforce the voting rule in addition to the checksum.
        journal.log.append(&Record::Reserve {
            proposal: f.proposal(2)?,
            proposer: 1,
            eligible: LIVE.to_vec(),
        })?;
        drop(journal);
        let before = fs::read(f.path())?;
        let error = f.open().err().expect("conflicting reservations accepted");
        assert!(error.to_string().contains("conflicting vote reservation"));
        assert_eq!(fs::read(f.path())?, before);
        Ok(())
    }

    #[test]
    fn failed_finalization_write_never_advances_the_head_or_unblocks_voting() -> Result<()> {
        let f = Fixture::new()?;
        let mut journal = f.open()?;
        let proposal = f.proposal(1)?;
        let vote = journal.vote(&f.voters[0], 1, LIVE, &[], &proposal, 1)?;
        let block = f.certify(&proposal, vote)?;
        // Force an unexpected tail between verification and persistence.
        journal.log.file.set_len(journal.log.offset + 1)?;
        assert!(journal.commit(block).is_err());
        assert_eq!(journal.replica.progress()?.height, 0);
        assert_eq!(journal.pending(), Some(&proposal));
        assert!(journal.blocks.is_empty());
        assert!(journal.progress().is_err());
        assert!(
            journal
                .vote(&f.voters[0], 1, LIVE, &[], &proposal, 1)
                .is_err()
        );
        drop(journal);
        assert!(f.open().is_err());
        Ok(())
    }

    #[test]
    fn torn_frames_corrupt_bytes_and_invalid_lengths_are_never_repaired_silently() -> Result<()> {
        let f = Fixture::new()?;
        let mut journal = f.open()?;
        let start = journal.log.offset as usize;
        journal.vote(&f.voters[0], 1, LIVE, &[], &f.proposal(1)?, 1)?;
        drop(journal);
        let full = fs::read(f.path())?;
        let end = full.len();
        for cut in [
            0,
            start - 1,
            start + 1,
            start + 3,
            start + 4,
            end - 33,
            end - 32,
            end - 1,
        ] {
            fs::write(f.path(), &full[..cut])?;
            assert!(f.open().is_err(), "accepted truncated journal at {cut}");
            assert_eq!(fs::read(f.path())?, &full[..cut]);
        }
        for index in [0, start + 4, end - 1] {
            let mut damaged = full.clone();
            damaged[index] ^= 1;
            fs::write(f.path(), &damaged)?;
            assert!(f.open().is_err(), "accepted changed byte at {index}");
            assert_eq!(fs::read(f.path())?, damaged);
        }
        for size in [0u32, MAX_ENTRY as u32 + 1, u32::MAX] {
            let mut damaged = full.clone();
            damaged[start..start + 4].copy_from_slice(&size.to_be_bytes());
            fs::write(f.path(), &damaged)?;
            assert!(f.open().is_err());
        }
        fs::write(f.path(), &full)?;
        assert_eq!(f.open()?.pending(), Some(&f.proposal(1)?));
        Ok(())
    }

    fn mutate_signature(record: &mut Value, offset: usize) -> Result<()> {
        let mut bytes = BASE64.decode(record["signature"].as_str().unwrap().as_bytes())?;
        bytes[offset] ^= 1;
        record["signature"] = json!(BASE64.encode(&bytes));
        Ok(())
    }

    #[test]
    fn staged_successor_checks_election_and_every_hybrid_vote_before_seal() -> Result<()> {
        let f = Fixture::new()?;
        let mut journal = f.open()?;
        let parent = journal.progress()?;
        let p = journal.propose(&parent, std::slice::from_ref(&f.payment), None, 1)?;
        assert_eq!(p, f.proposal(1)?);
        let hash = p["hash"].as_str().unwrap();
        assert!(journal.seal(hash, vec![]).is_err());
        assert!(journal.vote(&f.voters[0], 2, LIVE, &[], &p, 1).is_err());
        assert!(journal.pending().is_none());
        let vote = journal.vote(&f.voters[0], 1, LIVE, &[], &p, 1)?;
        let block = f.certify(&p, vote)?;
        let votes = block["votes"].as_array().unwrap();
        assert!(journal.seal(&"a".repeat(64), votes.clone()).is_err());
        assert!(journal.seal(hash, votes[..2].to_vec()).is_err());
        for offset in [1, 38973] {
            let mut changed = votes.clone();
            mutate_signature(&mut changed[2], offset)?;
            assert!(journal.seal(hash, changed).is_err());
        }
        assert_eq!(journal.pending(), Some(&p));
        assert_eq!(journal.progress()?.tip, parent.tip);
        drop(journal);
        let mut reopened = f.open()?;
        assert_eq!(reopened.seal(hash, votes.clone())?.tip, hash);
        assert!(reopened.pending().is_none());
        assert!(reopened.seal(hash, votes.clone()).is_err());
        assert!(
            reopened
                .propose(&parent, std::slice::from_ref(&f.payment), None, 2)
                .is_err()
        );
        drop(reopened);
        assert_eq!(f.open()?.block(1)?, block);
        Ok(())
    }

    #[test]
    fn valid_quorum_cannot_reuse_a_prepared_state_with_changed_wallet_signatures() -> Result<()> {
        let f = Fixture::new()?;
        let mut journal = f.open()?;
        let p = f.proposal(1)?;
        let vote = journal.vote(&f.voters[0], 1, LIVE, &[], &p, 1)?;
        for offset in [1, 38973] {
            let mut changed = p.clone();
            mutate_signature(&mut changed["txs"][0], offset)?;
            changed.as_object_mut().unwrap().remove("hash");
            let hash = digest("BLOCK", &changed)?;
            changed["hash"] = json!(hash);
            let sig = f.voters[0].sign_envelope(&vote_message(1, &hash))?;
            let alternate = f.certify(&changed, json!({"id":1,"signature":BASE64.encode(&sig)}))?;
            assert!(journal.commit(alternate).is_err());
            assert_eq!(journal.progress()?.height, 0);
            assert_eq!(journal.pending(), Some(&p));
            journal.vote(&f.voters[0], 1, LIVE, &[], &p, 1)?;
        }
        assert_eq!(journal.commit(f.certify(&p, vote)?)?.height, 1);
        Ok(())
    }

    #[test]
    fn interrupted_reservation_survives_without_issuing_a_vote() -> Result<()> {
        let f = Fixture::new()?;
        let p = f.proposal(1)?;
        let mut journal = f.open()?;
        {
            let _unissued = journal.reserve_vote(&f.voters[0], 1, LIVE, &[], &p, 1)?;
        }
        drop(journal);
        let mut recovered = f.open()?;
        assert_eq!(recovered.pending(), Some(&p));
        assert!(
            recovered
                .vote(&f.voters[0], 1, LIVE, &[], &f.proposal(2)?, 2)
                .is_err()
        );
        let vote = recovered.vote(&f.voters[0], 1, LIVE, &[], &p, 2)?;
        assert_eq!(recovered.commit(f.certify(&p, vote)?)?.height, 1);
        Ok(())
    }

    #[test]
    fn parallel_record_encoding_cannot_publish_invalid_votes_or_stale_frames() -> Result<()> {
        let f = Fixture::new()?;
        let mut journal = f.open()?;
        let mut txs = vec![f.payment.clone()];
        for nonce in 2..=8 {
            txs.push(f.treasury.sign_transfer(
                f.cfg.genesis["network"].as_str().unwrap(),
                nonce,
                &f.voters[0].address()?,
                42,
                "Journal batch",
            )?);
        }
        let proposal = journal.propose(&journal.progress()?, &txs, None, 1)?;
        let before = journal.log.checksum;
        let local = journal.vote(&f.voters[0], 1, LIVE, &[], &proposal, 1)?;
        let block = f.certify(&proposal, local)?;
        let stale = EncodedRecord::new(
            &Record::Finalize {
                block: block.clone(),
            },
            before,
        )?;
        let size = fs::metadata(f.path())?.len();
        assert!(journal.log.append_encoded(stale).is_err());
        for offset in [1, 38973] {
            let mut bad = block.clone();
            mutate_signature(&mut bad["votes"][2], offset)?;
            assert!(journal.commit(bad).is_err());
            assert_eq!(journal.pending(), Some(&proposal));
            assert_eq!(fs::metadata(f.path())?.len(), size);
            assert_eq!(journal.progress()?.height, 0);
        }
        let head = journal.commit(block.clone())?;
        assert_eq!(head.transactions, 8);
        assert_eq!(head.votes, 3);
        drop(journal);
        let mut reopened = f.open()?;
        assert_eq!(reopened.progress()?.tip, head.tip);
        assert_eq!(reopened.block(1)?, block);
        Ok(())
    }
}
