//! Independent local certificate checker. This does not execute the ledger.

use super::{
    Account, CHAIN_ID, Client, PREMINE, Result, SUPPLY, Status, UNITS_PER_OTH, quorum_for,
    valid_address, valid_hash,
};
use data_encoding::{BASE64, HEXLOWER, HEXUPPER};
use ml_dsa::{
    EncodedVerifyingKey, MlDsa65, Signature, Verifier, VerifyingKey,
    pkcs8::{DecodePublicKey, EncodePublicKey},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha3::{Digest, Sha3_256};
use slh_dsa::{Sha2_128s, Sha2_192f};
use std::collections::{BTreeMap, BTreeSet};

#[path = "validator.rs"]
pub mod validator;

const PREFIX: &str = "ORETHIUM/LOCAL-QUORUM/1/";
const MAX_SAFE: u64 = 9_007_199_254_740_991;
type PublicKey = VerifyingKey<MlDsa65>;
type SlhKey = slh_dsa::VerifyingKey<Sha2_128s>;
const ML_KEY: usize = 1952;
const SLH_KEY: usize = 32;
const ML_SIG: usize = 3309;
const SLH_SIG: usize = 7856;
const FAST_KEY: usize = 48;
const FAST_SIG: usize = 35664;
const MAX_SIG_B64: usize = (1 + ML_SIG + FAST_SIG).div_ceil(3) * 4;

// Bonded seats stay fixed. The operator for each seat can change only by
// certificate. Signed vote bytes include the seat and candidate block hash.
struct ValidatorKey {
    ml: PublicKey,
    slh: Option<SecondKey>,
}

enum SecondKey {
    Small(SlhKey),
    Fast(slh_dsa::VerifyingKey<Sha2_192f>),
}

impl SecondKey {
    fn decode(tag: u8, raw: &[u8]) -> Result<Self> {
        match tag {
            3 if raw.len() == SLH_KEY => Ok(Self::Small(
                SlhKey::try_from(raw).map_err(|_| "Invalid SLH-DSA-SHA2-128s public key")?,
            )),
            4 if raw.len() == FAST_KEY => Ok(Self::Fast(
                slh_dsa::VerifyingKey::<Sha2_192f>::try_from(raw)
                    .map_err(|_| "Invalid SLH-DSA-SHA2-192f public key")?,
            )),
            _ => Err("Unknown hybrid tag or key length".into()),
        }
    }
    fn tag(&self) -> u8 {
        match self {
            Self::Small(_) => 3,
            Self::Fast(_) => 4,
        }
    }
    fn signature_size(&self) -> usize {
        match self {
            Self::Small(_) => SLH_SIG,
            Self::Fast(_) => FAST_SIG,
        }
    }
    fn verify(&self, message: &[u8], sig: &[u8]) -> Result<()> {
        match self {
            Self::Small(key) => verify_slh_key(key, message, sig),
            Self::Fast(key) => {
                let parsed = slh_dsa::Signature::<Sha2_192f>::try_from(sig)
                    .map_err(|_| "Invalid SLH-DSA-SHA2-192f signature encoding")?;
                key.verify(message, &parsed)
                    .map_err(|_| "Invalid SLH-DSA-SHA2-192f signature".into())
            }
        }
    }
}

impl ValidatorKey {
    fn suite(&self) -> u8 {
        self.slh.as_ref().map_or(0, SecondKey::tag)
    }
}

#[derive(Debug)]
pub struct Verification {
    pub genesis: String,
    pub tip: String,
    pub height: u64,
    pub transactions: u64,
    pub votes: u64,
    pub pinned: bool,
}

#[derive(Deserialize)]
struct Committee {
    keys: Vec<String>,
    genesis: Value,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Block {
    height: u64,
    hash: String,
    prev_hash: String,
    timestamp: u64,
    state_root: String,
    txs: Vec<Value>,
    votes: Vec<Vote>,
    #[serde(default, deserialize_with = "parse_handoff")]
    handoff: Option<crate::execution::Handoff>,
}

fn parse_handoff<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<crate::execution::Handoff>, D::Error> {
    crate::execution::Handoff::deserialize(d).map(Some)
}

impl Block {
    fn body(&self) -> Value {
        let mut body = json!({
            "height": self.height, "prevHash": self.prev_hash,
            "timestamp": self.timestamp, "stateRoot": self.state_root, "txs": self.txs,
        });
        if let Some(h) = &self.handoff {
            body["handoff"] = json!(h);
        }
        body
    }

    fn check_limits(&self, committee: u8) -> Result<()> {
        let mut payments = 0;
        let mut bounded = committee == 4;
        let mut settlement = false;
        for tx in &self.txs {
            let a = &tx["action"];
            let kind = a["type"].as_str();
            if matches!(kind, Some("atomicTransfer" | "atomicPayout")) {
                bounded = true;
                let part = a["part"].as_u64().ok_or("Missing part index")?;
                let parts = a["parts"].as_u64().ok_or("Missing part count")?;
                let until = a["until"].as_u64().ok_or("Missing plan expiry")?;
                let previous = a["prevHeight"].as_u64().ok_or("Missing prior block")?;
                if part >= parts
                    || previous >= self.height
                    || until <= self.timestamp
                    || until - self.timestamp > 3_600_000
                {
                    return Err("Invalid atomic payment link or expiry".into());
                }
                if part == parts - 1 {
                    if settlement {
                        return Err("Only one atomic plan can settle per block".into());
                    }
                    settlement = true;
                }
            }
            match kind {
                Some("multiTransfer" | "atomicPayout") => {
                    payments += a["payments"]
                        .as_array()
                        .ok_or("Missing payment list")?
                        .len();
                    bounded = true;
                }
                Some("createSafe" | "withdrawSafe" | "createToken" | "publish") => bounded = true,
                _ => {}
            }
        }
        if payments > 4096 || (bounded && serde_json::to_vec(&self.txs)?.len() > 3 * 1024 * 1024) {
            return Err("Block exceeds payment count or encoded size limit".into());
        }
        Ok(())
    }
}

#[derive(Deserialize)]
struct Vote {
    id: u8,
    signature: String,
}

// Numeric v1 fields are safe integers and object keys use ASCII. Sorting
// keys explicitly also preserves the format if another crate enables
// serde_json's preserve_order feature in the same workspace.
pub(crate) fn canonical(value: &Value) -> Result<Vec<u8>> {
    fn check(v: &Value) -> bool {
        match v {
            Value::Object(map) => map
                .iter()
                .all(|(key, value)| key.is_ascii() && check(value)),
            Value::Array(items) => items.iter().all(check),
            Value::Number(n) => n.as_i64().is_some_and(|i| i.unsigned_abs() <= MAX_SAFE),
            _ => true,
        }
    }
    if !check(value) {
        return Err("Unsupported field name or numeric representation".into());
    }
    let mut sorted = value.clone();
    sorted.sort_all_objects();
    Ok(serde_json::to_vec(&sorted)?)
}

pub(crate) fn digest(domain: &str, value: &Value) -> Result<String> {
    let bytes = Sha3_256::new()
        .chain_update(format!("{PREFIX}{domain}\0"))
        .chain_update(canonical(value)?)
        .finalize();
    Ok(HEXLOWER.encode(&bytes))
}

fn parse_key(encoded: &str) -> Result<PublicKey> {
    if encoded.len() > 2732 {
        return Err("Unexpected public key length".into());
    }
    let bytes = BASE64.decode(encoded.as_bytes())?;
    let key = PublicKey::from_public_key_der(&bytes).map_err(|_| "Expected ML-DSA-65 SPKI")?;
    let der = key
        .to_public_key_der()
        .map_err(|_| "Cannot re-encode key")?;
    if BASE64.encode(der.as_bytes()) != encoded {
        return Err("Noncanonical public key".into());
    }
    Ok(key)
}

fn check_signature(key: &PublicKey, data: &[u8], signature: &str) -> Result<()> {
    if signature.len() != 4412 {
        return Err("Unexpected signature length".into());
    }
    let bytes = BASE64.decode(signature.as_bytes())?;
    if bytes.len() != 3309 || BASE64.encode(&bytes) != signature {
        return Err("Noncanonical signature".into());
    }
    verify_ml(key, data, &bytes)
}

fn verify_ml(key: &PublicKey, data: &[u8], bytes: &[u8]) -> Result<()> {
    let parsed = Signature::<MlDsa65>::try_from(bytes)
        .map_err(|_| "Invalid ML-DSA-65 signature encoding")?;
    key.verify(data, &parsed)
        .map_err(|_| "Invalid ML-DSA-65 signature".into())
}

fn raw_ml(raw: &[u8]) -> Result<PublicKey> {
    let bytes = EncodedVerifyingKey::<MlDsa65>::try_from(raw)
        .map_err(|_| "Invalid ML-DSA-65 public key length")?;
    Ok(PublicKey::decode(&bytes))
}

pub(crate) fn verify_slh(raw: &[u8], message: &[u8], sig: &[u8]) -> Result<()> {
    let key = SlhKey::try_from(raw).map_err(|_| "Invalid SLH-DSA-SHA2-128s public key")?;
    verify_slh_key(&key, message, sig)
}

fn verify_slh_key(key: &SlhKey, message: &[u8], sig: &[u8]) -> Result<()> {
    let parsed = slh_dsa::Signature::<Sha2_128s>::try_from(sig)
        .map_err(|_| "Invalid SLH-DSA-SHA2-128s signature encoding")?;
    key.verify(message, &parsed)
        .map_err(|_| "Invalid SLH-DSA-SHA2-128s signature".into())
}

pub(crate) fn validate_committee(keys: &[String]) -> Result<()> {
    let committee = validator_keys(keys)?;
    if !committee.iter().all(|key| key.suite() == 4) {
        return Err("Native validation requires a Suite 04 committee".into());
    }
    Ok(())
}

fn validator_keys(keys: &[String]) -> Result<Vec<ValidatorKey>> {
    quorum_for(keys.len())?;
    if keys.iter().collect::<BTreeSet<_>>().len() != keys.len() {
        return Err("Duplicate validator key".into());
    }
    let mut out = Vec::with_capacity(keys.len());
    let mut unique_ml = BTreeSet::new();
    let mut unique_slh = BTreeSet::new();
    for encoded in keys {
        if encoded.len() > 2700 {
            return Err("Oversized validator key".into());
        }
        let bytes = BASE64.decode(encoded.as_bytes())?;
        if BASE64.encode(&bytes) != *encoded {
            return Err("Noncanonical validator key".into());
        }
        let key = match bytes.first() {
            Some(0x30) => ValidatorKey {
                ml: parse_key(encoded)?,
                slh: None,
            },
            Some(3 | 4) if bytes.len() > 1 + ML_KEY => {
                let (ml, slh) = bytes[1..].split_at(ML_KEY);
                if !unique_ml.insert(ml.to_vec()) || !unique_slh.insert(slh.to_vec()) {
                    return Err("Validator key component reused".into());
                }
                ValidatorKey {
                    ml: raw_ml(ml)?,
                    slh: Some(SecondKey::decode(bytes[0], slh)?),
                }
            }
            _ => return Err("Unsupported validator suite".into()),
        };
        if keys.len() == 7 && key.suite() != 4 {
            return Err("Seven-seat testnet requires hybrid suite 04".into());
        }
        if out
            .first()
            .is_some_and(|first: &ValidatorKey| first.suite() != key.suite())
        {
            return Err("Mixed validator suites".into());
        }
        out.push(key);
    }
    Ok(out)
}

fn verify_hybrid(ml: &PublicKey, slh: &SecondKey, message: &[u8], sig: &[u8]) -> Result<()> {
    if sig.len() != ML_SIG + slh.signature_size() {
        return Err("Invalid hybrid signature length".into());
    }
    let (ml_sig, slh_sig) = sig.split_at(ML_SIG);
    verify_ml(ml, message, ml_sig)?;
    slh.verify(message, slh_sig)
}

pub(crate) fn verify_envelope(public: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    if public.len() != 1 + ML_KEY + FAST_KEY
        || signature.len() != 1 + ML_SIG + FAST_SIG
        || public[0] != 4
        || signature[0] != 4
    {
        return Err("Both Suite 04 signature components are required".into());
    }
    let (ml, slh) = public[1..].split_at(ML_KEY);
    verify_hybrid(
        &raw_ml(ml)?,
        &SecondKey::decode(4, slh)?,
        message,
        &signature[1..],
    )
}

pub(crate) fn vote_message(seat: u8, hash: &str) -> Vec<u8> {
    format!("{PREFIX}VOTE\0{seat}\0{hash}").into_bytes()
}

// Wallet identifiers include the encoding byte.
fn verify_wallet(public: &str, message: &[u8], signature: &str) -> Result<String> {
    if public.len() > 2732 || signature.len() > MAX_SIG_B64 {
        return Err("Oversized public key or signature".into());
    }
    let pk = BASE64.decode(public.as_bytes())?;
    if BASE64.encode(&pk) != public {
        return Err("Noncanonical wallet key".into());
    }
    let (&tag, raw) = pk.split_first().ok_or("Missing public key")?;
    if tag == 0x30 {
        check_signature(&parse_key(public)?, message, signature)?;
    } else {
        let bytes = BASE64.decode(signature.as_bytes())?;
        if BASE64.encode(&bytes) != signature || bytes.first() != Some(&tag) {
            return Err("Noncanonical or mismatched wallet signature".into());
        }
        let sig = &bytes[1..];
        match tag {
            1 if raw.len() == ML_KEY && sig.len() == ML_SIG => {
                verify_ml(&raw_ml(raw)?, message, sig)?
            }
            2 if raw.len() == SLH_KEY && sig.len() == SLH_SIG => verify_slh(raw, message, sig)?,
            3 | 4 if raw.len() > ML_KEY => {
                let (ml, slh) = raw.split_at(ML_KEY);
                let key = SecondKey::decode(tag, slh)?;
                verify_hybrid(&raw_ml(ml)?, &key, message, sig)?;
            }
            0xff => return Err("Reserved wallet encoding".into()),
            _ => return Err("Unknown wallet encoding or incorrect length".into()),
        }
    }
    crate::transfer::address_from_bytes(&pk)
}

/// Verify the transaction envelope, identifier and signature. Key rotation
/// means the current authority over 'from' must be checked by a full node.
pub fn verify_transaction(tx: &Value) -> Result<()> {
    authenticated_signer(tx).map(|_| ())
}

fn check_memo(a: &Value) -> Result<()> {
    if let Some(memo) = a.get("memo")
        && !memo.as_str().is_some_and(crate::transfer::valid_memo)
    {
        return Err("Invalid payment memo".into());
    }
    Ok(())
}

fn check_payments(from: &str, a: &Value) -> Result<()> {
    let rows = a["payments"].as_array().ok_or("Missing payment list")?;
    let fields = a.as_object().ok_or("Invalid payment list")?;
    if !(1..=2048).contains(&rows.len())
        || !fields.keys().all(|k| {
            matches!(k.as_str(), "type" | "payments" | "network" | "memo")
                || (a["type"] == "atomicPayout"
                    && matches!(
                        k.as_str(),
                        "plan" | "part" | "parts" | "until" | "prevHeight"
                    ))
        })
    {
        return Err("Invalid payment fields or batch size".into());
    }
    check_memo(a)?;
    let mut unique = BTreeSet::new();
    let mut total = 0;
    for row in rows {
        let to = read_address(&row["to"])?;
        if !row.as_object().is_some_and(|m| m.len() == 2) || to == from || !unique.insert(to) {
            return Err("Invalid or repeated payment destination".into());
        }
        let units = row["amount"].as_u64().ok_or("Invalid payment amount")?;
        if units == 0 || units > SUPPLY - total {
            return Err("Payment outside the supply bound".into());
        }
        total += units;
    }
    Ok(())
}

/// Return the address derived from the verified wallet public key. This can
/// differ from the account in the envelope when a controller has rotated.
pub fn authenticated_signer(tx: &Value) -> Result<String> {
    if tx.as_object().is_none_or(|map| map.len() != 7)
        || tx["chainId"] != CHAIN_ID
        || !tx["from"].as_str().is_some_and(valid_address)
        || !tx["nonce"]
            .as_u64()
            .is_some_and(|n| (1..=MAX_SAFE).contains(&n))
        || !tx["action"]["type"].is_string()
    {
        return Err("Invalid transaction envelope".into());
    }
    let public_key = tx["publicKey"].as_str().ok_or("Missing public key")?;
    let sig = tx["signature"].as_str().ok_or("Missing signature")?;
    let action = &tx["action"];
    if matches!(
        action["type"].as_str(),
        Some("transfer" | "atomicTransfer" | "relay")
    ) {
        check_memo(action)?;
        if tx["from"] == read_address(&action["to"])?
            || !action["amount"]
                .as_u64()
                .is_some_and(|n| (1..=SUPPLY).contains(&n))
        {
            return Err("Invalid payment destination or amount".into());
        }
    }
    if matches!(
        action["type"].as_str(),
        Some("atomicTransfer" | "atomicPayout")
    ) {
        let limit = if action["type"] == "atomicPayout" {
            32
        } else {
            4096
        };
        let parts = action["parts"].as_u64().ok_or("Missing part count")?;
        let part = action["part"].as_u64().ok_or("Missing part index")?;
        let previous = action["prevHeight"]
            .as_u64()
            .ok_or("Missing previous height")?;
        if !(2..=limit).contains(&parts)
            || part >= parts
            || previous > MAX_SAFE
            || (part == 0 && previous != 0)
            || !action["plan"].as_str().is_some_and(valid_hash)
            || !action["until"]
                .as_u64()
                .is_some_and(|n| (1..=MAX_SAFE).contains(&n))
            || public_key.len() > 2732
            || !matches!(BASE64.decode(public_key.as_bytes())?.first(), Some(3 | 4))
        {
            return Err("Invalid atomic payment header or missing hybrid key".into());
        }
    }
    let payload = json!({
        "chainId": CHAIN_ID, "from": tx["from"], "nonce": tx["nonce"],
        "action": tx["action"], "publicKey": public_key,
    });
    let mut bytes = b"OTH/v1/transaction\0".to_vec();
    bytes.extend(canonical(&payload)?);
    let hash = Sha3_256::new()
        .chain_update(b"OTH/v1/id\0")
        .chain_update(&bytes)
        .finalize();
    let cap = if tx["action"]["type"] == "reportDoubleVote" {
        786432
    } else if tx["action"]["type"] == "publish" {
        if public_key.len() > 2732
            || !matches!(BASE64.decode(public_key.as_bytes())?.first(), Some(3 | 4))
        {
            return Err("Publishing requires a hybrid signature".into());
        }
        2064 * 1024
    } else if matches!(
        action["type"].as_str(),
        Some("multiTransfer" | "atomicPayout")
    ) {
        if public_key.len() > 2732
            || !matches!(BASE64.decode(public_key.as_bytes())?.first(), Some(3 | 4))
        {
            return Err("Multi-transfer requires a hybrid signature".into());
        }
        check_payments(tx["from"].as_str().ok_or("Missing sender")?, &tx["action"])?;
        256 * 1024
    } else if tx["action"]["type"] == "createToken" {
        140 * 1024
    } else if tx["action"]["type"] == "createSafe" || tx["action"]["type"] == "withdrawSafe" {
        // Client::verify checks the separate SLH authorization against the
        // original deposit key while traversing the pinned block sequence.
        if public_key.len() > 2732 || BASE64.decode(public_key.as_bytes())?.first() == Some(&2) {
            return Err("Savings requires an ML-DSA wallet component".into());
        }
        20 * 1024
    } else {
        8192
    };
    if bytes.len() > cap || tx["id"] != HEXUPPER.encode(&hash) {
        return Err("Transaction ID or size mismatch".into());
    }
    verify_wallet(public_key, &bytes, sig)
}

fn verify_votes(block: &Block, keys: &[ValidatorKey]) -> Result<()> {
    let threshold = usize::from(quorum_for(keys.len())?);
    if !(threshold..=keys.len()).contains(&block.votes.len()) {
        return Err("Vote count outside committee quorum bounds".into());
    }
    let mut seen = BTreeSet::new();
    for vote in &block.votes {
        if !(1..=keys.len()).contains(&usize::from(vote.id)) || !seen.insert(vote.id) {
            return Err("Unexpected validator ID or duplicate vote".into());
        }
        let message = format!("{PREFIX}VOTE\0{}\0{}", vote.id, block.hash);
        let key = &keys[vote.id as usize - 1];
        if let Some(slh) = &key.slh {
            if vote.signature.len() != (1 + ML_SIG + slh.signature_size()).div_ceil(3) * 4 {
                return Err("Expected a hybrid validator signature".into());
            }
            let bytes = BASE64.decode(vote.signature.as_bytes())?;
            if bytes.first() != Some(&slh.tag()) || BASE64.encode(&bytes) != vote.signature {
                return Err("Invalid hybrid vote encoding".into());
            }
            verify_hybrid(&key.ml, slh, message.as_bytes(), &bytes[1..])?;
        } else {
            check_signature(&key.ml, message.as_bytes(), &vote.signature)?;
        }
    }
    Ok(())
}

// Reconstruct who may authorize each account without relying on current
// account RPC responses. Abort verification on the first invalid action.
const DAY: u64 = 86_400_000;

#[derive(Clone)]
struct Standby {
    id: String,
    backup: String,
    created_at: u64,
    ready_at: Option<u64>,
    incident: Option<Incident>,
}

#[derive(Clone)]
struct Incident {
    id: String,
    claim_at: u64,
    ends_at: u64,
    vetoed: bool,
}

#[derive(Default, Clone)]
struct Authority {
    nonce: u64,
    controller: Option<String>,
    min_suite: u8,
    rotation: Option<(String, u64)>,
    guardians: BTreeSet<String>,
    threshold: usize,
    ballots: BTreeMap<String, String>,
    approved: Option<(String, u64)>,
    standby: Option<Standby>,
}

impl Authority {
    fn frozen(&self, now: u64) -> bool {
        self.standby
            .as_ref()
            .and_then(|s| s.incident.as_ref())
            .is_some_and(|i| now < i.ends_at)
    }
    fn backup(&self) -> Option<&str> {
        self.standby.as_ref().map(|s| s.backup.as_str())
    }
    fn retire_roles(&mut self, changed: &str, now: u64) {
        if self.guardians.remove(changed) {
            self.ballots.remove(changed);
            if self.guardians.len() < self.threshold {
                self.reset_recovery();
            } else if self.approved.as_ref().is_some_and(|(key, _)| {
                self.ballots.values().filter(|vote| *vote == key).count() < self.threshold
            }) {
                self.approved = None;
            }
        }
        if self.backup() == Some(changed) {
            if let Some(incident) = self.standby.as_mut().and_then(|s| s.incident.as_mut())
                && now < incident.ends_at
            {
                incident.vetoed = true;
            } else {
                self.standby = None;
            }
        }
    }
    fn reset_recovery(&mut self) {
        self.ballots.clear();
        self.approved = None;
    }
    fn check_suite(&self, tag: u8) -> Result<()> {
        if tag < self.min_suite {
            return Err("Account signature downgrade".into());
        }
        Ok(())
    }
    fn bind(&mut self, tag: u8) -> Result<()> {
        self.check_suite(tag)?;
        if matches!(tag, 3 | 4) {
            self.min_suite = tag;
        }
        Ok(())
    }
}

#[derive(Clone)]
struct Permission {
    sponsor: bool,
    owner: String,
    agent: String,
    start: u64,
    expiry: u64,
    period: u64,
    current: u64,
    limit: u64,
    spent: u64,
}

#[derive(Default, Clone)]
struct ControlBook {
    accounts: BTreeMap<String, Authority>,
    permits: BTreeMap<String, Permission>,
}

fn read_address(value: &Value) -> Result<&str> {
    value
        .as_str()
        .filter(|s| valid_address(s))
        .ok_or_else(|| "Invalid authority address".into())
}

impl ControlBook {
    fn key<'a>(&'a self, id: &'a str) -> &'a str {
        self.accounts
            .get(id)
            .and_then(|acc| acc.controller.as_deref())
            .unwrap_or(id)
    }

    fn guardian_key(&self, target: &Authority, key: &str) -> bool {
        target
            .guardians
            .iter()
            .any(|g| g == key || self.key(g) == key)
    }

    fn independent(&self, owner: &str, list: &BTreeSet<String>) -> Result<()> {
        let backup = self.accounts.get(owner).and_then(Authority::backup);
        let reserved = |id: &str| id == owner || id == self.key(owner) || Some(id) == backup;
        let mut keys = BTreeSet::new();
        for id in list {
            let key = self.key(id);
            if reserved(id) || reserved(key) || !keys.insert(key) {
                return Err("Guardians must have independent controlling keys".into());
            }
        }
        Ok(())
    }

    fn change_controller(
        &mut self,
        owner: &str,
        key: &str,
        tag: u8,
        now: u64,
        keep_guardians: bool,
    ) -> Result<()> {
        let target = self.accounts.get(owner).ok_or("Missing owner")?;
        if self.guardian_key(target, key) {
            return Err("Guardian key cannot replace the controller".into());
        }
        let target = self.accounts.get_mut(owner).ok_or("Missing owner")?;
        target.bind(tag)?;
        target.controller = Some(key.to_owned());
        target.rotation = None;
        target.standby = None;
        target.reset_recovery();
        if !keep_guardians {
            target.guardians.clear();
            target.threshold = 0;
        }
        for account in self.accounts.values_mut() {
            account.retire_roles(owner, now);
        }
        self.permits.retain(|_, permit| permit.owner != owner);
        Ok(())
    }

    fn apply(&mut self, tx: &Value, signer: &str, tag: u8, now: u64, committee: u8) -> Result<()> {
        if committee == 4 && !matches!(tag, 3 | 4) {
            return Err("This committee requires hybrid wallet signatures".into());
        }
        let from = read_address(&tx["from"])?;
        let a = &tx["action"];
        let kind = a["type"].as_str().ok_or("Missing action type")?;
        let account = self.accounts.entry(from.to_owned()).or_default();
        if account.controller.as_deref().unwrap_or(from) != signer {
            return Err("Signer does not control the account".into());
        }
        if tx["nonce"].as_u64() != Some(account.nonce + 1) {
            return Err("Non-consecutive account nonce".into());
        }
        account.bind(tag)?;
        account.nonce += 1;
        if account.frozen(now)
            && !matches!(
                kind,
                "cancelOrder"
                    | "shieldCancel"
                    | "shieldVeto"
                    | "shieldRemove"
                    | "revoke"
                    | "revokeToken"
                    | "revokeSponsor"
                    | "cancelRecovery"
                    | "cancelRotation"
                    | "cancelPayment"
            )
        {
            return Err("Emergency suspension is active".into());
        }
        if kind.starts_with("shield") && !matches!(tag, 3 | 4) {
            return Err("Shield requires a hybrid signer".into());
        }
        let fields = |count: usize| -> Result<()> {
            if !a.as_object().is_some_and(|m| m.len() == count + 2) {
                return Err("Unsupported account control fields".into());
            }
            Ok(())
        };
        match kind {
            "rotate" => {
                fields(1)?;
                let new_key = read_address(&a["newKey"])?;
                let account = &self.accounts[from];
                if new_key == signer
                    || self.guardian_key(account, new_key)
                    || account.backup() == Some(new_key)
                {
                    return Err("Replacement must be a separate, non-guardian key".into());
                }
                self.accounts.get_mut(from).ok_or("Missing owner")?.rotation = Some((
                    new_key.to_owned(),
                    now.checked_add(DAY).ok_or("Rotation expiry overflow")?,
                ));
            }
            "cancelRotation" => {
                fields(0)?;
                account.rotation.take().ok_or("No pending rotation")?;
            }
            "guardians" => {
                fields(2)?;
                let list = a["guardians"].as_array().ok_or("Missing guardian list")?;
                let limit = a["threshold"]
                    .as_u64()
                    .ok_or("Invalid guardian threshold")?;
                if list.len() > 8
                    || !(list.is_empty() && limit == 0 || (2..=list.len() as u64).contains(&limit))
                {
                    return Err("Invalid guardian threshold or count".into());
                }
                let mut guardians = BTreeSet::new();
                for guardian in list {
                    let id = read_address(guardian)?;
                    if id == from || id == signer || !guardians.insert(id.to_owned()) {
                        return Err("Duplicate or self-referential guardian".into());
                    }
                }
                self.independent(from, &guardians)?;
                let account = self.accounts.get_mut(from).ok_or("Missing owner")?;
                account.guardians = guardians;
                account.threshold = limit as usize;
                account.reset_recovery();
            }
            "recover" => {
                fields(2)?;
                let owner = read_address(&a["owner"])?;
                let new_key = read_address(&a["newKey"])?;
                let target = self.accounts.get(owner).ok_or("No registered guardians")?;
                self.independent(owner, &target.guardians)?;
                target.check_suite(tag)?;
                if !target.guardians.contains(from)
                    || target.threshold < 2
                    || target.guardians.len() < target.threshold
                    || self.guardian_key(target, new_key)
                    || target.backup() == Some(new_key)
                    || target.controller.as_deref().unwrap_or(owner) == new_key
                    || target.approved.is_some()
                    || target.ballots.get(from).is_some_and(|key| key == new_key)
                {
                    return Err("Invalid guardian ballot".into());
                }
                let target = self.accounts.get_mut(owner).ok_or("Missing owner")?;
                target.ballots.insert(from.to_owned(), new_key.to_owned());
                if target
                    .ballots
                    .values()
                    .filter(|key| key.as_str() == new_key)
                    .count()
                    >= target.threshold
                {
                    target.approved = Some((
                        new_key.to_owned(),
                        now.checked_add(DAY).ok_or("Recovery timestamp overflow")?,
                    ));
                }
            }
            "cancelRecovery" => {
                fields(0)?;
                if account.ballots.is_empty() {
                    return Err("No pending recovery".into());
                }
                account.reset_recovery();
            }
            "acceptRotation" | "claim" => {
                fields(1)?;
                let owner = read_address(&a["owner"])?;
                let target = self.accounts.get(owner).ok_or("No account authorization")?;
                if target.frozen(now) || target.backup() == Some(signer) {
                    return Err("Suspended account or standby conflict".into());
                }
                if kind == "acceptRotation" {
                    if !target
                        .rotation
                        .as_ref()
                        .is_some_and(|(key, expiry)| signer == key && now < *expiry)
                    {
                        return Err("Invalid or expired key rotation".into());
                    }
                } else {
                    if !target
                        .approved
                        .as_ref()
                        .is_some_and(|(key, ready)| signer == key && now >= *ready)
                    {
                        return Err("Unapproved or premature recovery".into());
                    }
                    self.independent(owner, &target.guardians)?;
                    if target.threshold < 2
                        || target
                            .guardians
                            .iter()
                            .filter(|id| target.ballots.get(*id).is_some_and(|vote| vote == signer))
                            .count()
                            < target.threshold
                    {
                        return Err("Claim needs independent active approvals".into());
                    }
                }
                self.change_controller(owner, signer, tag, now, kind == "acceptRotation")?;
            }
            "shieldNominate" => {
                fields(1)?;
                let backup = read_address(&a["backup"])?;
                let target = &self.accounts[from];
                if target.standby.is_some()
                    || from == backup
                    || signer == backup
                    || self.key(backup) != backup
                    || self.guardian_key(target, backup)
                    || target.ballots.values().any(|vote| vote == backup)
                    || target
                        .rotation
                        .as_ref()
                        .is_some_and(|(key, expiry)| key == backup && now < *expiry)
                {
                    return Err("Invalid or overlapping standby key".into());
                }
                self.accounts.get_mut(from).ok_or("Missing owner")?.standby = Some(Standby {
                    id: tx["id"].as_str().ok_or("Missing nomination ID")?.to_owned(),
                    backup: backup.to_owned(),
                    created_at: now,
                    ready_at: None,
                    incident: None,
                });
            }
            "shieldEnroll" | "shieldFreeze" | "shieldRecover" => {
                fields(2)?;
                let owner = read_address(&a["owner"])?;
                let target = self.accounts.get(owner).ok_or("Missing standby owner")?;
                if tag != 4
                    || from != signer
                    || owner == signer
                    || self.key(owner) == signer
                    || target.backup() != Some(signer)
                    || self.guardian_key(target, signer)
                {
                    return Err("Invalid standby authority".into());
                }
                let target = self
                    .accounts
                    .get_mut(owner)
                    .ok_or("Missing standby owner")?;
                let role = target.standby.as_mut().ok_or("Missing nomination")?;
                let id = a["id"].as_str().ok_or("Missing standby reference")?;
                if kind == "shieldEnroll" {
                    if role.id != id || role.ready_at.is_some() || now >= role.created_at + DAY {
                        return Err("Invalid standby enrollment".into());
                    }
                    role.ready_at = Some(now + DAY);
                } else if kind == "shieldFreeze" {
                    if role.id != id
                        || role.incident.is_some()
                        || !role.ready_at.is_some_and(|ready| now >= ready)
                    {
                        return Err("Invalid or premature emergency freeze".into());
                    }
                    role.incident = Some(Incident {
                        id: tx["id"].as_str().ok_or("Missing freeze ID")?.to_owned(),
                        claim_at: now + DAY,
                        ends_at: now + 2 * DAY,
                        vetoed: false,
                    });
                    target.rotation = None;
                    target.reset_recovery();
                } else {
                    let incident = role.incident.as_ref().ok_or("Missing incident")?;
                    if incident.id != id
                        || incident.vetoed
                        || now < incident.claim_at
                        || now >= incident.ends_at
                    {
                        return Err("Invalid or premature standby recovery".into());
                    }
                    self.change_controller(owner, signer, tag, now, false)?;
                }
            }
            "shieldVeto" => {
                fields(1)?;
                let incident = account
                    .standby
                    .as_mut()
                    .and_then(|s| s.incident.as_mut())
                    .ok_or("Missing incident")?;
                if a["id"] != incident.id || incident.vetoed || now >= incident.ends_at {
                    return Err("Inactive standby incident".into());
                }
                incident.vetoed = true;
            }
            "shieldRetire" => {
                fields(1)?;
                if !account.standby.as_ref().is_some_and(|s| a["id"] == s.id) {
                    return Err("Missing standby nomination".into());
                }
                account.standby = None;
            }
            "grant" | "sponsor" => {
                let sponsor = kind == "sponsor";
                let agent = read_address(&a[if sponsor { "beneficiary" } else { "agent" }])?;
                let expiry = a["expiresAt"].as_u64().ok_or("Missing permission expiry")?;
                let limit = a["amount"].as_u64().ok_or("Missing permission amount")?;
                let period = match a.get("periodMs") {
                    Some(v) if !sponsor => v.as_u64().ok_or("Invalid permission period")?,
                    Some(_) => return Err("Recurring sponsorship is unsupported".into()),
                    None => 0,
                };
                if agent == from
                    || expiry <= now
                    || expiry - now > 365 * DAY
                    || period > 365 * DAY
                    || !(1..=SUPPLY).contains(&limit)
                    || (sponsor && limit < 1000)
                    || (!sponsor && read_address(&a["to"])? == from)
                {
                    return Err("Invalid spending permission".into());
                }
                let id = tx["id"].as_str().ok_or("Missing permission ID")?;
                self.permits.insert(
                    id.to_owned(),
                    Permission {
                        sponsor,
                        owner: from.to_owned(),
                        agent: agent.to_owned(),
                        start: now,
                        expiry,
                        period,
                        current: 0,
                        limit,
                        spent: 0,
                    },
                );
            }
            "revoke" | "revokeSponsor" => {
                let id = a["id"].as_str().ok_or("Missing permission ID")?;
                let permit = self.permits.remove(id).ok_or("Unknown permission")?;
                if permit.owner != from || permit.sponsor != (kind == "revokeSponsor") {
                    return Err("Invalid permission revocation".into());
                }
            }
            "transferFromToken" => {
                let owner = read_address(&a["owner"])?;
                let payer = self.accounts.get(owner).ok_or("Unknown token owner")?;
                if payer.frozen(now) {
                    return Err("Debited account is suspended".into());
                }
                payer.check_suite(tag)?;
            }
            "spend" | "relay" => {
                let id = a["id"].as_str().ok_or("Missing permission ID")?;
                let permit = self.permits.get_mut(id).ok_or("Unknown permission")?;
                if permit.agent != from
                    || permit.sponsor != (kind == "relay")
                    || permit.expiry <= now
                {
                    return Err("Unauthorized or expired spending permission".into());
                }
                let payer = self
                    .accounts
                    .get(&permit.owner)
                    .ok_or("Unknown permission owner")?;
                if payer.frozen(now) {
                    return Err("Debited account is suspended".into());
                }
                payer.check_suite(tag)?;
                let period = (now - permit.start).checked_div(permit.period).unwrap_or(0);
                if permit.current != period {
                    permit.current = period;
                    permit.spent = 0;
                }
                let charge = if permit.sponsor {
                    1000
                } else {
                    a["amount"].as_u64().ok_or("Invalid grant debit")?
                };
                if charge == 0 || charge > permit.limit - permit.spent {
                    return Err("Permission budget exceeded".into());
                }
                permit.spent += charge;
            }
            _ => {}
        }
        Ok(())
    }
}

type CheckedEnrollment = (Status, String, Vec<ValidatorKey>, Vec<String>);
impl Client {
    /// Bind the reported network and roster to a trusted genesis. Use verify
    /// to check all non-genesis certificates and transaction signatures.
    pub fn status_pinned(&self, trusted_genesis: &str) -> Result<Status> {
        Ok(self.enrollment(Some(trusted_genesis))?.0)
    }

    /// Check the endpoint's enrollment before querying it. The account is an
    /// RPC response and carries no independent state inclusion proof.
    pub fn account_pinned(&self, address: &str, trusted_genesis: &str) -> Result<Account> {
        if !valid_address(address) {
            return Err("Invalid OTH address or checksum".into());
        }
        self.status_pinned(trusted_genesis)?;
        self.account(address)
    }

    fn enrollment(&self, trusted_genesis: Option<&str>) -> Result<CheckedEnrollment> {
        if trusted_genesis.is_some_and(|s| !valid_hash(s)) {
            return Err("Expected a lowercase 64-digit hexadecimal genesis hash".into());
        }
        let status = self.status()?;
        let committee: Committee = self.get("committee")?;
        let state = &committee.genesis;
        let count = status.seats();
        if committee.keys.len() != count {
            return Err("Status and committee sizes differ".into());
        }
        let domain = match (count, state.get("profile")) {
            (4, None) => "OTH/EMISSION/3",
            (7, Some(p)) if p == "testnet" => "OTH/EMISSION/3/testnet/7/v1",
            _ => return Err("Unexpected genesis profile".into()),
        };
        let keys = validator_keys(&committee.keys)?;
        let mut enrollment = vec![String::from(domain), status.treasury.clone()];
        enrollment.extend(committee.keys.iter().cloned());
        let network = HEXLOWER.encode(&Sha3_256::digest(serde_json::to_vec(&enrollment)?));
        let reserve = 50_000_000 * UNITS_PER_OTH;
        let bond = 10_000 * UNITS_PER_OTH;
        let treasury = PREMINE - reserve - count as u64 * bond;
        if state["network"] != network
            || status.network != network
            || state["validatorKeys"] != json!(committee.keys)
            || state["chainId"] != CHAIN_ID
            || state["supply"] != SUPPLY
            || state["height"] != 0
            || state["timestamp"] != 0
            || state["treasury"] != status.treasury
            || state["issued"] != PREMINE
            || state["accounts"][&status.treasury]["balance"] != treasury
            || !state["accounts"].as_object().is_some_and(|m| m.len() == 1)
            || state["accounts"][&status.treasury]["nonce"] != 0
            || !state["accounts"][&status.treasury]["controller"].is_null()
            || !state["accounts"][&status.treasury]["rotation"].is_null()
            || !state["accounts"][&status.treasury]["recovery"].is_null()
            || state["accounts"][&status.treasury]["guardians"] != json!([])
            || state["accounts"][&status.treasury]["threshold"] != 0
            || state["economy"]["mined"] != 0
            || state["economy"].get("startedAt") != Some(&Value::Null)
            || state["economy"]["reserve"] != reserve
            || state["economy"]["fee"] != 1000
            || !state["economy"]["validators"].as_array().is_some_and(|vs| {
                vs.len() == count
                    && vs
                        .iter()
                        .enumerate()
                        .all(|(i, v)| v["id"] == (i + 1) as u64 && v["selfStake"] == bond)
            })
        {
            return Err("Unexpected genesis parameters".into());
        }
        if status
            .validator_suite
            .is_some_and(|suite| suite != keys[0].suite())
        {
            return Err("Committee does not match advertised validator suite".into());
        }
        for (index, key) in committee.keys.iter().enumerate() {
            let encoded = BASE64.decode(key.as_bytes())?;
            let address = crate::transfer::address_from_bytes(&encoded)?;
            if status
                .validators
                .iter()
                .find(|v| usize::from(v.id) == index + 1)
                .is_some_and(|v| HEXLOWER.encode(&Sha3_256::digest(&encoded)) != v.identity)
                || state["economy"]["validators"][index]["address"] != address
                || address == status.treasury
            {
                return Err("Validator key mismatch".into());
            }
        }
        let first: Block = self.get("block/0")?;
        let expected = digest(
            "GENESIS",
            &json!({"block": first.body(), "keys": committee.keys}),
        )?;
        if first.height != 0
            || first.timestamp != 0
            || first.prev_hash != "0".repeat(64)
            || !first.txs.is_empty()
            || !first.votes.is_empty()
            || first.state_root != digest("STATE", state)?
            || first.hash != expected
            || status
                .genesis
                .as_deref()
                .is_some_and(|hash| hash != expected)
            || (status.height == 0 && status.tip != expected)
            || trusted_genesis.is_some_and(|s| s != expected)
        {
            return Err("Genesis commitment or trusted pin mismatch".into());
        }
        Ok((status, first.hash, keys, committee.keys))
    }

    /// Check certificate and transaction signatures from genesis through the
    /// tip recorded at the start. With no independent genesis pin this checks
    /// consistency only, because the node supplies both keys and blocks.
    pub fn verify(&self, trusted_genesis: Option<&str>) -> Result<Verification> {
        let (status, genesis, mut keys, original) = self.enrollment(trusted_genesis)?;
        let mut history = None;
        let network = status.network;
        let mut result = Verification {
            genesis: genesis.clone(),
            tip: genesis,
            height: status.height,
            votes: 0,
            transactions: 0,
            pinned: trusted_genesis.is_some(),
        };
        let mut previous_timestamp = 0;
        let mut safes = crate::protected::SafeKeys::default();
        let mut controllers = ControlBook::default();
        for height in 1..=status.height {
            let block: Block = self.get(&format!("block/{height}"))?;
            if block.height != height
                || block.prev_hash != result.tip
                || block.timestamp <= previous_timestamp
                || block.timestamp >= MAX_SAFE - 365 * DAY
                || block.txs.len() > 4096
                || !valid_hash(&block.state_root)
                || block.hash != digest("BLOCK", &block.body())?
            {
                return Err(format!("Block commitment or link mismatch at height {height}").into());
            }
            block.check_limits(keys[0].suite())?;
            verify_votes(&block, &keys).map_err(|e| format!("Block {height}: {e}"))?;
            for tx in &block.txs {
                if tx["action"]["network"] != network {
                    return Err("Transaction belongs to another installation".into());
                }
                let signer = authenticated_signer(tx)
                    .map_err(|e| format!("Transaction in block {height}: {e}"))?;
                let bytes = BASE64.decode(
                    tx["publicKey"]
                        .as_str()
                        .ok_or("Missing public key")?
                        .as_bytes(),
                )?;
                let tag = match bytes.first() {
                    Some(0x30) => 0,
                    Some(tag @ 1..=4) => *tag,
                    _ => return Err("Unsupported wallet suite".into()),
                };
                controllers
                    .apply(tx, &signer, tag, block.timestamp, keys[0].suite())
                    .map_err(|e| format!("Account authorization in block {height}: {e}"))?;
                safes
                    .check(tx, &signer, &network)
                    .map_err(|e| format!("Savings proof in block {height}: {e}"))?;
            }
            if let Some(h) = &block.handoff {
                if !block.txs.is_empty()
                    || h.keys.len() != keys.len()
                    || keys[0].suite() != 4
                    || !valid_hash(&h.commitment)
                {
                    return Err("Invalid operator handoff".into());
                }
                if history.is_none() {
                    history = Some(crate::execution::OperatorHistory::new(
                        &original,
                        &status.treasury,
                    )?);
                }
                history
                    .as_mut()
                    .ok_or("Missing committee")?
                    .rotate(h, &status.treasury)?;
                keys = validator_keys(&h.keys)?;
            }
            previous_timestamp = block.timestamp;
            result.votes += block.votes.len() as u64;
            result.transactions += block.txs.len() as u64;
            result.tip = block.hash;
        }
        if result.tip != status.tip {
            return Err("Final commitment differs from reported tip".into());
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_keys_are_canonical() {
        let input = json!({"z": [{"ý": 3}], "a": 1});
        assert!(canonical(&input).is_err());
        let input = json!({"z": [{"y": 3, "a": "π"}], "a": 1});
        assert_eq!(
            canonical(&input).unwrap(),
            r#"{"a":1,"z":[{"a":"π","y":3}]}"#.as_bytes()
        );
        assert!(canonical(&json!({"fee": 0.1})).is_err());
    }

    #[test]
    fn malformed_envelopes_fail_closed() {
        for value in [Value::Null, json!([]), json!({}), json!({"from": "OTH"})] {
            assert!(verify_transaction(&value).is_err());
        }
        assert!(parse_key("YQ==").is_err());
    }

    #[test]
    fn atomic_block_limits_reject_multiple_settlements_or_invalid_timing() {
        let settle = json!({"action":{"type":"atomicTransfer","part":1,"parts":2,"until":3600009,"prevHeight":1}});
        let mut block = Block {
            handoff: None,
            height: 2,
            hash: "a".repeat(64),
            prev_hash: "b".repeat(64),
            timestamp: 9,
            state_root: "c".repeat(64),
            txs: vec![settle.clone()],
            votes: Vec::new(),
        };
        block.check_limits(4).unwrap();
        let mut payout = settle.clone();
        payout["action"]["type"] = json!("atomicPayout");
        payout["action"]["payments"] = json!([{"to":address(5),"amount":1}]);
        block.txs.push(payout);
        assert!(block.check_limits(4).is_err());
        block.txs[1]["action"]["part"] = json!(0);
        block.txs[1]["action"]["prevHeight"] = json!(0);
        block.check_limits(4).unwrap();
        for (key, bad) in [
            ("prevHeight", 2),
            ("until", 9),
            ("until", 3600010),
            ("parts", 0),
        ] {
            block.txs = vec![settle.clone()];
            block.txs[0]["action"][key] = json!(bad);
            assert!(block.check_limits(4).is_err());
        }
    }

    #[test]
    fn tagged_ml_key_and_signature_bind_the_exact_encoding() {
        use ml_dsa::{Generate, Keypair, Signer, SigningKey};
        let key = SigningKey::<MlDsa65>::try_generate_from_rng(&mut rand::rngs::SysRng).unwrap();
        let message = b"disposable OTH verification fixture";
        let mut tagged_key = vec![1];
        tagged_key.extend_from_slice(&key.verifying_key().encode());
        let encoded = BASE64.encode(&tagged_key);
        let mut signed = vec![1];
        signed.extend_from_slice(&key.sign(message).encode());
        let signature = BASE64.encode(&signed);
        let signer = verify_wallet(&encoded, message, &signature).unwrap();
        assert!(valid_address(&signer));
        assert_ne!(signer, crate::signing_address(&key).unwrap());
        assert!(verify_wallet(&encoded, b"different", &signature).is_err());
        signed[0] = 0xff;
        assert!(verify_wallet(&encoded, message, &BASE64.encode(&signed)).is_err());
        tagged_key[0] = 0xff;
        assert!(
            verify_wallet(
                &BASE64.encode(&tagged_key),
                message,
                &BASE64.encode(&signed)
            )
            .is_err()
        );
    }

    #[test]
    fn partial_or_unknown_envelopes_fail_before_signature_verification() {
        for tag in [0, 2, 3, 4, 0xff] {
            let short = BASE64.encode(&[tag, 0]);
            assert!(verify_wallet(&short, b"", &short).is_err());
        }
        let mut hybrid = vec![0; 1985];
        hybrid[0] = 3;
        let mut partial = vec![0; 3310];
        partial[0] = 3;
        assert!(verify_wallet(&BASE64.encode(&hybrid), b"", &BASE64.encode(&partial)).is_err());
    }

    fn address(index: u32) -> String {
        crate::transfer::address_from_bytes(&index.to_be_bytes()).unwrap()
    }

    #[test]
    fn batch_payments_have_a_unique_positive_bounded_recipient_list() {
        let sender = address(0);
        let rows: Vec<_> = (1..=2048)
            .map(|n| json!({"amount":n,"to":address(n)}))
            .collect();
        let mut a = json!({"type":"multiTransfer","payments":rows,"memo":"Test"});
        check_payments(&sender, &a).unwrap();
        a["memo"] = json!("a\u{200b}b");
        assert!(check_payments(&sender, &a).is_err());
        a["memo"] = json!("");
        a["payments"]
            .as_array_mut()
            .unwrap()
            .push(json!({"amount":1,"to":address(2049)}));
        assert!(check_payments(&sender, &a).is_err());
        for bad in [
            json!([]),
            json!([rows[0], rows[0]]),
            json!([{"amount":1,"to":sender}]),
            json!([{"amount":SUPPLY,"to":address(4)},rows[0]]),
            json!([{"amount":0,"to":address(9)}]),
        ] {
            a["payments"] = bad;
            assert!(check_payments(&sender, &a).is_err());
        }
    }

    // Fixtures follow the last accepted transaction of this sender. Building a
    // candidate or rejecting one must never advance the account sequence.
    fn control_tx(book: &ControlBook, from: &str, mut action: Value) -> Value {
        let last = book.accounts.get(from).map_or(0, |entry| entry.nonce);
        let sequence = crate::next_transaction_sequence(last).unwrap();
        action["network"] = json!("1".repeat(64));
        json!({"from":from,"nonce":sequence,"action":action,"id":format!("test{sequence}")})
    }

    fn control(book: &mut ControlBook, account: &str, action: Value, time: u64) -> Result<()> {
        let signer = book.key(account).to_owned();
        book.apply(&control_tx(book, account, action), &signer, 4, time, 4)
    }

    #[test]
    fn sender_sequence_advances_only_after_acceptance() {
        let [owner, other] = [41, 42].map(address);
        let mut book = ControlBook::default();
        let spend = || json!({"type":"transfer"});
        let tx = control_tx(&book, &owner, spend());
        assert_eq!(tx["nonce"], 1);
        assert!(book.apply(&tx, &other, 4, 1, 4).is_err());
        assert_eq!(control_tx(&book, &owner, spend()), tx);
        book.apply(&tx, &owner, 4, 1, 4).unwrap();
        assert!(book.apply(&tx, &owner, 4, 2, 4).is_err());
        assert_eq!(control_tx(&book, &owner, spend())["nonce"], 2);
        assert_eq!(control_tx(&book, &other, spend())["nonce"], 1);
    }

    #[test]
    fn delegated_token_debits_preserve_the_owners_suite() {
        let [owner, agent, recipient] = [61, 62, 63].map(address);
        let mut book = ControlBook::default();
        let approval = json!({"type":"approveToken","spender":agent,"symbol":"OTK",
            "amount":100,"expiresAt":200,"expected":0});
        control(&mut book, &owner, approval, 1).unwrap();
        let action = json!({"type":"transferFromToken","owner":owner,"symbol":"OTK",
            "to":recipient,"amount":100,"expected":1});
        let tx = control_tx(&book, &agent, action);
        assert!(book.clone().apply(&tx, &agent, 3, 2, 4).is_err());
        book.apply(&tx, &agent, 4, 2, 4).unwrap();
    }

    #[test]
    fn registered_keys_prevent_overlapping_recovery_and_standby_roles() {
        let [o, a, b, c] = [11, 12, 13, 14].map(address);
        let mut book = ControlBook::default();
        control(&mut book, &a, json!({"type":"rotate","newKey":b}), 1).unwrap();
        control(&mut book, &b, json!({"type":"acceptRotation","owner":a}), 2).unwrap();
        let register =
            |x: &str, y: &str| json!({"type":"guardians","guardians":[x,y],"threshold":2});
        assert!(control(&mut book.clone(), &o, register(&a, &b), 3).is_err());
        assert!(control(&mut book.clone(), &b, register(&a, &c), 3).is_err());
        let standby = json!({"type":"shieldNominate","backup":b});
        let mut nominated = book.clone();
        control(&mut nominated, &o, standby.clone(), 3).unwrap();
        assert!(control(&mut nominated, &o, register(&a, &c), 4).is_err());
        control(&mut book, &o, register(&a, &c), 3).unwrap();
        assert!(control(&mut book.clone(), &o, standby, 4).is_err());
        assert!(
            control(
                &mut book.clone(),
                &o,
                json!({"type":"rotate","newKey":b}),
                4
            )
            .is_err()
        );
        assert!(
            control(
                &mut book,
                &c,
                json!({"type":"recover","owner":o,"newKey":b}),
                4
            )
            .is_err()
        );
    }

    #[test]
    fn rotations_retire_guardian_votes_without_reducing_the_required_quorum() {
        let [o, a, b, c, key] = [21, 22, 23, 24, 25].map(address);
        let mut book = ControlBook::default();
        let ballot = json!({"type":"recover","owner":o,"newKey":key});
        let claim = json!({"type":"claim","owner":o});
        control(
            &mut book,
            &o,
            json!({"type":"guardians","guardians":[a,b,c],"threshold":2}),
            1,
        )
        .unwrap();
        control(&mut book, &a, ballot.clone(), 2).unwrap();
        control(&mut book, &b, ballot.clone(), 3).unwrap();
        assert!(book.accounts[&o].approved.is_some());
        control(&mut book, &a, json!({"type":"rotate","newKey":b}), 4).unwrap();
        control(&mut book, &b, json!({"type":"acceptRotation","owner":a}), 5).unwrap();
        assert!(!book.accounts[&o].guardians.contains(&a));
        assert_eq!(book.accounts[&o].threshold, 2);
        assert_eq!(book.accounts[&o].ballots.len(), 1);
        assert!(book.accounts[&o].approved.is_none());
        assert!(control(&mut book.clone(), &a, ballot.clone(), 6).is_err());
        assert!(control(&mut book.clone(), &key, claim.clone(), DAY + 3).is_err());
        control(&mut book, &c, ballot, 6).unwrap();
        assert!(control(&mut book.clone(), &key, claim.clone(), DAY + 5).is_err());
        control(&mut book, &key, claim, DAY + 6).unwrap();
        assert_eq!(book.key(&o), key);
    }

    #[test]
    fn standby_recovery_observes_veto_and_retires_external_guardian_roles() {
        let [o, a, b, backup, key] = [31, 32, 33, 34, 35].map(address);
        let mut book = ControlBook::default();
        control(
            &mut book,
            &a,
            json!({"type":"guardians","guardians":[o,b],"threshold":2}),
            1,
        )
        .unwrap();
        control(
            &mut book,
            &o,
            json!({"type":"recover","owner":a,"newKey":key}),
            2,
        )
        .unwrap();
        control(
            &mut book,
            &o,
            json!({"type":"shieldNominate","backup":backup}),
            3,
        )
        .unwrap();
        let action = |kind: &str| json!({"type":kind,"owner":o,"id":"test2"});
        let enroll = action("shieldEnroll");
        assert!(
            book.clone()
                .apply(
                    &control_tx(&book, &backup, enroll.clone()),
                    &backup,
                    3,
                    4,
                    4
                )
                .is_err()
        );
        control(&mut book, &backup, enroll, 4).unwrap();
        assert!(control(&mut book.clone(), &backup, action("shieldFreeze"), DAY + 3).is_err());
        control(&mut book, &backup, action("shieldFreeze"), DAY + 4).unwrap();
        assert!(control(&mut book.clone(), &o, json!({"type":"transfer"}), DAY + 5).is_err());
        let mut veto = book.clone();
        control(
            &mut veto,
            &o,
            json!({"type":"shieldVeto","id":"test2"}),
            DAY + 5,
        )
        .unwrap();
        assert!(control(&mut veto, &backup, action("shieldRecover"), 2 * DAY + 4).is_err());
        assert!(
            control(
                &mut book.clone(),
                &backup,
                action("shieldRecover"),
                2 * DAY + 3
            )
            .is_err()
        );
        control(&mut book, &backup, action("shieldRecover"), 2 * DAY + 4).unwrap();
        assert_eq!(book.key(&o), backup);
        assert!(!book.accounts[&a].guardians.contains(&o));
        assert_eq!(book.accounts[&a].threshold, 2);
        assert!(book.accounts[&a].ballots.is_empty());
    }

    #[test]
    fn key_rotation_requires_both_signers_and_preserves_policy() {
        let owner = address(1);
        let replacement = address(2);
        let mut book = ControlBook::default();
        let rotate = control_tx(&book, &owner, json!({"type":"rotate","newKey":replacement}));
        let accept = control_tx(
            &book,
            &replacement,
            json!({"type":"acceptRotation","owner":owner}),
        );
        assert!(book.clone().apply(&rotate, &owner, 1, 8, 4).is_err());
        assert!(book.clone().apply(&rotate, &replacement, 3, 8, 4).is_err());
        book.apply(&rotate, &owner, 3, 8, 4).unwrap();
        assert!(book.clone().apply(&rotate, &owner, 3, 8, 4).is_err());
        assert!(
            book.clone()
                .apply(&accept, &replacement, 4, DAY + 8, 4)
                .is_err()
        );
        book.apply(&accept, &replacement, 4, DAY + 7, 4).unwrap();
        let spend = control_tx(&book, &owner, json!({"type":"transfer"}));
        assert!(book.clone().apply(&spend, &owner, 3, DAY + 9, 4).is_err());
        assert!(
            book.clone()
                .apply(&spend, &replacement, 3, DAY + 9, 4)
                .is_err()
        );
        book.apply(&spend, &replacement, 4, DAY + 9, 4).unwrap();
        let back = control_tx(&book, &owner, json!({"type":"rotate","newKey":owner}));
        book.apply(&back, &replacement, 4, DAY + 10, 4).unwrap();
        let accept_back = control_tx(
            &book,
            &owner,
            json!({"type":"acceptRotation","owner":owner}),
        );
        assert!(book.apply(&accept_back, &owner, 3, DAY + 11, 4).is_err());
    }

    #[test]
    fn guardian_recovery_observes_distinct_ballots_delay_and_fast_floor() {
        let [owner, first, second, new_key] = [1, 2, 3, 4].map(address);
        let mut book = ControlBook::default();
        book.apply(
            &control_tx(
                &book,
                &owner,
                json!({"type":"guardians","guardians":[first,second],"threshold":2}),
            ),
            &owner,
            4,
            50,
            4,
        )
        .unwrap();
        let ballot = json!({"type":"recover","owner":owner,"newKey":new_key});
        let first_vote = control_tx(&book, &first, ballot.clone());
        let second_vote = control_tx(&book, &second, ballot.clone());
        let claim = control_tx(&book, &new_key, json!({"type":"claim","owner":owner}));
        assert!(book.clone().apply(&first_vote, &first, 3, 100, 4).is_err());
        book.apply(&first_vote, &first, 4, 100, 4).unwrap();
        assert!(
            book.clone()
                .apply(&control_tx(&book, &first, ballot), &first, 4, 101, 4)
                .is_err()
        );
        assert!(
            book.clone()
                .apply(&claim, &new_key, 4, DAY + 200, 4)
                .is_err()
        );
        book.apply(&second_vote, &second, 4, 200, 4).unwrap();
        assert!(
            book.clone()
                .apply(&claim, &new_key, 4, DAY + 199, 4)
                .is_err()
        );
        assert!(
            book.clone()
                .apply(&claim, &new_key, 3, DAY + 200, 4)
                .is_err()
        );
        book.apply(&claim, &new_key, 4, DAY + 200, 4).unwrap();
        book.apply(
            &control_tx(&book, &owner, json!({"type":"transfer"})),
            &new_key,
            4,
            DAY + 201,
            4,
        )
        .unwrap();
    }

    #[test]
    fn grants_and_fee_sponsors_retain_the_owners_signature_floor() {
        let [owner, agent, to] = [1, 2, 3].map(address);
        for (policy, usage) in [
            (
                json!({"type":"grant","agent":agent,"to":to,"amount":1000,"expiresAt":120}),
                "spend",
            ),
            (
                json!({"type":"sponsor","beneficiary":agent,"amount":1000,"expiresAt":120}),
                "relay",
            ),
        ] {
            let mut book = ControlBook::default();
            book.apply(&control_tx(&book, &owner, policy), &owner, 4, 90, 4)
                .unwrap();
            let use_permit = json!({"type":usage,"id":"test1","amount":1000});
            let tx = control_tx(&book, &agent, use_permit.clone());
            assert!(book.clone().apply(&tx, &agent, 3, 100, 4).is_err());
            assert!(book.clone().apply(&tx, &agent, 4, 120, 4).is_err());
            book.apply(&tx, &agent, 4, 100, 4).unwrap();
            assert!(
                book.apply(&control_tx(&book, &agent, use_permit), &agent, 4, 110, 4)
                    .is_err()
            );
        }
    }

    #[test]
    fn emergency_freeze_also_suspends_delegated_debits_until_expiry() {
        let [owner, agent, to, backup] = [1, 2, 3, 4].map(address);
        let expiry = 10 * DAY;
        for (permission, kind) in [
            (
                json!({"type":"grant","agent":agent,"to":to,"amount":1000,"expiresAt":expiry}),
                "spend",
            ),
            (
                json!({"type":"sponsor","beneficiary":agent,"amount":1000,"expiresAt":expiry}),
                "relay",
            ),
        ] {
            let mut book = ControlBook::default();
            control(&mut book, &owner, permission, 1).unwrap();
            control(
                &mut book,
                &owner,
                json!({"type":"shieldNominate","backup":backup}),
                2,
            )
            .unwrap();
            let role = |t: &str| json!({"type":t,"owner":owner,"id":"test2"});
            control(&mut book, &backup, role("shieldEnroll"), 3).unwrap();
            control(&mut book, &backup, role("shieldFreeze"), DAY + 3).unwrap();
            let mut usage = json!({"type":kind,"id":"test1","amount":1000});
            if kind == "relay" {
                usage["to"] = json!(to);
            }
            let token = json!({"type":"transferFromToken","owner":owner,"symbol":"OTK","to":to,
                "amount":100,"expected":1});
            assert!(control(&mut book.clone(), &agent, token.clone(), 3 * DAY + 2).is_err());
            control(&mut book.clone(), &agent, token, 3 * DAY + 3).unwrap();
            assert!(control(&mut book.clone(), &agent, usage.clone(), 3 * DAY + 2).is_err());
            control(&mut book, &agent, usage, 3 * DAY + 3).unwrap();
        }
    }

    #[test]
    fn validator_enrollment_requires_one_consistent_suite() {
        use ml_dsa::{Generate, Keypair, Signer, SigningKey};
        let fixture: [_; 4] = std::array::from_fn(|_| {
            SigningKey::<MlDsa65>::try_generate_from_rng(&mut rand::rngs::SysRng).unwrap()
        });
        let mut mixed: [_; 4] = std::array::from_fn(|i| {
            let k = &fixture[i];
            let mut bytes = vec![3];
            bytes.extend_from_slice(&k.verifying_key().encode());
            bytes.extend_from_slice(&[i as u8; SLH_KEY]);
            BASE64.encode(&bytes)
        });
        let keys = validator_keys(&mixed).unwrap();
        let mut fast = mixed.clone();
        for (i, entry) in fast.iter_mut().enumerate() {
            let mut bytes = BASE64.decode(entry.as_bytes()).unwrap();
            bytes[0] = 4;
            bytes.resize(1 + ML_KEY + FAST_KEY, i as u8);
            *entry = BASE64.encode(&bytes);
        }
        let fast_keys = validator_keys(&fast).unwrap();
        assert_eq!(fast_keys[0].suite(), 4);
        assert_eq!(MAX_SIG_B64, 51968);
        let mut mismatch = fast.clone();
        mismatch[0] = mixed[0].clone();
        assert!(validator_keys(&mismatch).is_err());
        let mut bad_sig = vec![0; 38974];
        bad_sig[0] = 3;
        assert!(verify_wallet(&fast[0], b"", &BASE64.encode(&bad_sig)).is_err());
        bad_sig[0] = 4;
        assert!(verify_wallet(&mixed[0], b"", &BASE64.encode(&bad_sig)).is_err());
        let original = BASE64.decode(mixed[0].as_bytes()).unwrap();
        let last = BASE64.decode(mixed[3].as_bytes()).unwrap();
        for range in [1..1 + ML_KEY, 1 + ML_KEY..1 + ML_KEY + SLH_KEY] {
            let mut reused = last.clone();
            reused[range.clone()].copy_from_slice(&original[range]);
            mixed[3] = BASE64.encode(&reused);
            assert!(validator_keys(&mixed).is_err());
        }
        let first = &fixture[0];
        let hash = "a".repeat(64);
        let legacy = first
            .sign(format!("{PREFIX}VOTE\0{}\0{}", 1, hash).as_bytes())
            .encode();
        let block = Block {
            handoff: None,
            height: 1,
            hash,
            prev_hash: "b".repeat(64),
            timestamp: 1,
            state_root: "c".repeat(64),
            txs: vec![],
            votes: (1..=3)
                .map(|id| Vote {
                    id,
                    signature: BASE64.encode(&legacy),
                })
                .collect(),
        };
        assert!(verify_votes(&block, &keys).is_err());
        mixed[3] = BASE64.encode(
            first
                .verifying_key()
                .to_public_key_der()
                .unwrap()
                .as_bytes(),
        );
        assert!(validator_keys(&mixed).is_err());
        let mut ml = vec![1];
        ml.extend_from_slice(&first.verifying_key().encode());
        mixed[3] = BASE64.encode(&ml);
        assert!(validator_keys(&mixed).is_err());
        let mut slh = vec![2];
        slh.extend_from_slice(&[1; SLH_KEY]);
        mixed[3] = BASE64.encode(&slh);
        assert!(validator_keys(&mixed).is_err());
        mixed[3] = mixed[0].clone();
        assert!(validator_keys(&mixed).is_err());
    }

    #[test]
    fn three_distinct_votes_are_required_and_bound_to_the_block() {
        use ml_dsa::{Generate, Keypair, Signer, SigningKey};
        let mut block = Block {
            handoff: None,
            height: 1,
            hash: "a".repeat(64),
            prev_hash: "b".repeat(64),
            timestamp: 1,
            state_root: "c".repeat(64),
            txs: vec![],
            votes: vec![],
        };
        let keys = (1..=4)
            .map(|id| {
                let signing =
                    SigningKey::<MlDsa65>::try_generate_from_rng(&mut rand::rngs::SysRng).unwrap();
                let message = format!("{PREFIX}VOTE\0{id}\0{}", block.hash);
                let signature = signing.sign(message.as_bytes()).encode();
                block.votes.push(Vote {
                    id,
                    signature: BASE64.encode(&signature),
                });
                ValidatorKey {
                    ml: signing.verifying_key(),
                    slh: None,
                }
            })
            .collect::<Vec<_>>();
        verify_votes(&block, &keys).unwrap();
        block.votes.pop();
        verify_votes(&block, &keys).unwrap();
        block.votes[2].id = 2;
        assert!(verify_votes(&block, &keys).is_err());
        block.votes[2].id = 3;
        block.hash = "d".repeat(64);
        assert!(verify_votes(&block, &keys).is_err());
        block.hash = "a".repeat(64);
        block.votes.pop();
        assert!(verify_votes(&block, &keys).is_err());
    }
}
