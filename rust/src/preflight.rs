//! Offline coordination for separately administered validators. The readiness
//! domain is distinct from both permits and votes. A report has no authority
//! to replace the local journal, open a lock or authorize a block.
use crate::{
    Result,
    journal::Journal,
    quorum_for, valid_hash,
    validator::Progress,
    vault::{self, Enrollment, Identity},
    verify::verify_envelope,
};
use data_encoding::BASE64;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs::File,
    io::{ErrorKind, Read},
    path::{Path, PathBuf},
};

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Position {
    height: u64,
    tip: String,
    state_root: String,
}
impl From<Progress> for Position {
    fn from(h: Progress) -> Self {
        Self {
            height: h.height,
            tip: h.tip,
            state_root: h.state_root,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Report {
    seat: u8,
    genesis: String,
    current: String,
    target: String,
    challenge: String,
    head: Position,
    signature: String,
}
impl Report {
    fn message(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&(
            "OTH/operator/readiness/19",
            self.seat,
            &self.genesis,
            &self.current,
            &self.target,
            &self.challenge,
            &self.head,
        ))?)
    }
}

pub(super) struct Plan<'a> {
    cfg: &'a Enrollment,
    target: &'a Enrollment,
    challenge: &'a str,
    directory: &'a Path,
}
impl<'a> Plan<'a> {
    pub fn new(
        cfg: &'a Enrollment,
        target: &'a Enrollment,
        challenge: &'a str,
        directory: &'a Path,
    ) -> Result<Self> {
        cfg.check_successor(target)?;
        if !directory.is_dir() || !valid_hash(challenge) || challenge.bytes().all(|c| c == b'0') {
            return Err(
                "Supply an existing reports directory and a fresh 32-byte hex challenge".into(),
            );
        }
        Ok(Self {
            cfg,
            target,
            challenge,
            directory,
        })
    }
    fn path(&self, seat: u8) -> PathBuf {
        self.directory.join(format!("seat-{seat}.json"))
    }
    pub fn attest(&self, key: &Identity, log: &Journal) -> Result<Value> {
        log.check_permit(self.cfg, &key.signer, self.target)?;
        let mut row = Report {
            seat: key.id,
            genesis: self.cfg.pin.clone(),
            current: self.cfg.commitment()?,
            target: self.target.commitment()?,
            challenge: self.challenge.to_owned(),
            head: log.progress()?.into(),
            signature: String::new(),
        };
        let message = row.message()?;
        let sig = key.signer.sign_envelope(&message)?;
        verify_envelope(&key.signer.public_key(), &message, &sig)?;
        row.signature = BASE64.encode(&sig);
        vault::create(&self.path(key.id), &serde_json::to_vec(&row)?)?;
        Ok(json!({"seat":row.seat,"head":row.head,"target":row.target,"authorized":false}))
    }
    pub fn verify(&self, local: Option<(u8, Progress)>) -> Result<Value> {
        let current = self.cfg.commitment()?;
        let target = self.target.commitment()?;
        let keys = self.cfg.keys()?;
        let quorum = usize::from(quorum_for(keys.len())?);
        let local_seat = local.as_ref().map(|(id, _)| *id);
        let mut head = local.map(|(_, h)| Position::from(h));
        let mut seats = Vec::new();
        for (i, key) in keys.iter().enumerate() {
            let id = (i + 1) as u8;
            let file = match File::open(self.path(id)) {
                Ok(f) => f,
                Err(err) if err.kind() == ErrorKind::NotFound => continue,
                Err(err) => return Err(err.into()),
            };
            let metadata = file.metadata()?;
            if !metadata.is_file() || metadata.len() > 65536 {
                return Err("Invalid readiness report file".into());
            }
            let report: Report = serde_json::from_reader(file.take(65537))?;
            if report.seat != id
                || report.genesis != self.cfg.pin
                || report.current != current
                || report.target != target
                || report.challenge != self.challenge
                || !valid_hash(&report.head.state_root)
                || !valid_hash(&report.head.tip)
                || report.signature.len() != 51968
                || head.as_ref().is_some_and(|h| h != &report.head)
            {
                return Err(
                    "Readiness report did not match this seat, plan or certified head".into(),
                );
            }
            let sig = BASE64.decode(report.signature.as_bytes())?;
            if BASE64.encode(&sig) != report.signature {
                return Err("Noncanonical readiness signature".into());
            }
            verify_envelope(&BASE64.decode(key.as_bytes())?, &report.message()?, &sig)?;
            head = Some(report.head);
            seats.push(id);
        }
        if seats.len() < quorum || local_seat.is_some_and(|id| !seats.contains(&id)) {
            return Err("Readiness requires an agreeing quorum including the signing seat".into());
        }
        Ok(
            json!({"current":current,"target":target,"head":head,"quorum":quorum,"seats":seats,
            "challenge":self.challenge,"authorized":false}),
        )
    }
}
