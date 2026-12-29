//! Native execution for the Suite 04 OTH ledger.
//!
//! A caller must start at a trusted genesis and authenticate the chain of
//! certificates. A valid state root alone does not establish finality. The
//! typed snapshot rejects unimplemented policies rather than losing them when
//! serializing the next state. Transactions execute on a private candidate.
use crate::{
    CHAIN_ID, ERA_COUNT, HALVING_SLOTS, PREMINE, Result, SUPPLY, UNITS_PER_OTH,
    authenticated_signer, cumulative_budget, era_boundaries, next_transaction_sequence, quorum_for,
    transfer::address_from_bytes,
    valid_address, valid_hash,
    verify::{canonical, validate_committee},
};
use data_encoding::{BASE64, HEXLOWER};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha3::{Digest, Sha3_256};
use std::collections::{BTreeMap, BTreeSet};

#[path = "accounts.rs"]
mod accounts;
#[path = "assets.rs"]
mod assets;
#[path = "contracts.rs"]
mod contracts;
#[path = "evidence.rs"]
mod evidence;
#[path = "registry.rs"]
mod registry;

fn string<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    v[key]
        .as_str()
        .ok_or_else(|| "Expected string field".into())
}

fn address<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    let addr = string(v, key)?;
    check(valid_address(addr), "Invalid address")?;
    Ok(addr)
}

fn label(value: &str, max: usize) -> bool {
    !value.is_empty() && value.encode_utf16().count() <= max && crate::transfer::valid_memo(value)
}

fn accumulate(balance: &mut u64, value: u64) -> Result<()> {
    *balance = balance
        .checked_add(value)
        .filter(|n| *n <= MAX_SAFE)
        .ok_or("Unsafe cumulative value")?;
    Ok(())
}

fn deadline(v: &Value, key: &str, now: u64) -> Result<u64> {
    let end = number(v, key)?;
    check(
        end > now && end <= now + 365 * DAY,
        "Invalid validity window",
    )?;
    Ok(end)
}

fn credit(accounts: &mut BTreeMap<String, Account>, to: &str, amount: u64, now: u64) -> Result<()> {
    check(valid_address(to), "Invalid recipient")?;
    let a = accounts.entry(to.to_owned()).or_default();
    a.touch(now);
    add(&mut a.balance, amount)
}

fn present<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Option<Value>, D::Error> {
    Value::deserialize(d).map(Some)
}

const DAY: u64 = 86_400_000;
const MAX_SAFE: u64 = 9_007_199_254_740_991;
const EPOCH: u64 = 10;
const RESERVE: u64 = 50_000_000 * UNITS_PER_OTH;
const BOND: u64 = 10_000 * UNITS_PER_OTH;
const REWARD: u64 = 25 * UNITS_PER_OTH;
const MAX_BLOCK_BYTES: usize = 3 * 1024 * 1024;

fn check(ok: bool, why: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(why.into()) }
}

fn add(total: &mut u64, units: u64) -> Result<()> {
    *total = total
        .checked_add(units)
        .filter(|v| *v <= SUPPLY)
        .ok_or("OTH amount overflow")?;
    Ok(())
}

fn subtract(total: &mut u64, units: u64) -> Result<()> {
    *total = total
        .checked_sub(units)
        .ok_or("Insufficient OTH or delegation")?;
    Ok(())
}

fn is_id(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
}

#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Account {
    balance: u64,
    staked: u64,
    nonce: u64,
    day: u64,
    spent_today: u64,
    daily_limit: u64,
    pending_limit: Option<Limit>,
    controller: Option<String>,
    guardians: Vec<String>,
    threshold: u64,
    recovery: Option<accounts::Recovery>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    rotation: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    shield: Option<accounts::shield::Shield>,
    #[serde(skip_serializing_if = "Option::is_none")]
    require_hybrid: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    require_fast: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    delegations: Option<BTreeMap<String, Delegation>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rewards: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mined: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    paid_requests: Option<BTreeMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    publishing: Option<registry::Publishing>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_note_height: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    settled_invoices: Option<BTreeMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pending_batch: Option<Batch>,
}

impl Account {
    fn touch(&mut self, timestamp: u64) {
        let today = timestamp / DAY;
        if self.day != today {
            self.day = today;
            self.spent_today = 0;
        }
        if let Some(pending) = &self.pending_limit
            && pending.ready_at <= timestamp
        {
            self.daily_limit = pending.amount;
            self.pending_limit = None;
        }
    }

    fn debit(&mut self, units: u64) -> Result<()> {
        subtract(&mut self.balance, units)?;
        self.record_daily(units)
    }

    fn record_daily(&mut self, units: u64) -> Result<()> {
        let total = self
            .spent_today
            .checked_add(units)
            .ok_or("Daily debit overflow")?;
        check(
            self.daily_limit == 0 || total <= self.daily_limit,
            "Daily limit exceeded",
        )?;
        self.spent_today = total.min(SUPPLY);
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Limit {
    amount: u64,
    ready_at: u64,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Delegation {
    amount: u64,
    active: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Validator {
    id: u8,
    address: String,
    self_stake: u64,
    delegated: u64,
    active: u64,
    rewards: u64,
    score: i64,
    slashed: u64,
}

impl Validator {
    fn weight(&self) -> u64 {
        self.self_stake + self.active
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Participation {
    start: Option<u64>,
    members: Vec<u8>,
    anchor: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Economy {
    mined: u64,
    started_at: Option<u64>,
    epoch_length: u64,
    epoch: u64,
    epoch_reward: u64,
    reserve: u64,
    distributed: u64,
    claimed: u64,
    fee: u64,
    fees: u64,
    evidence: BTreeMap<String, evidence::Evidence>,
    validators: Vec<Validator>,
    #[serde(skip_serializing_if = "Option::is_none")]
    participation: Option<Participation>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct State {
    chain_id: String,
    network: String,
    validator_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    operators: Vec<OperatorEpoch>,
    treasury: String,
    supply: u64,
    issued: u64,
    height: u64,
    timestamp: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    profile: Option<String>,
    accounts: BTreeMap<String, Account>,
    economy: Economy,
    tokens: BTreeMap<String, assets::Token>,
    nfts: BTreeMap<String, assets::Nft>,
    pools: BTreeMap<String, assets::Pool>,
    proposals: BTreeMap<String, accounts::Proposal>,
    grants: BTreeMap<String, accounts::Grant>,
    contracts: BTreeMap<String, contracts::Contract>,
    multisigs: BTreeMap<String, accounts::Vault>,
    payments: BTreeMap<String, accounts::Instruction>,
    sponsorships: BTreeMap<String, accounts::Sponsorship>,
    #[serde(skip_serializing_if = "Option::is_none")]
    names: Option<BTreeMap<String, registry::Name>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    certificates: Option<BTreeMap<String, registry::Certificate>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    changes: Option<BTreeMap<String, registry::Change>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    difficulty: Option<registry::Difficulty>,
    #[serde(skip_serializing_if = "Option::is_none")]
    payout_upgrade: Option<registry::Upgrade>,
    #[serde(skip_serializing_if = "Option::is_none")]
    streams: Option<BTreeMap<String, assets::commerce::Stream>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    milestones: Option<BTreeMap<String, assets::commerce::Milestone>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    limit_orders: Option<BTreeMap<String, assets::commerce::Order>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    shield_sends: Option<BTreeMap<String, accounts::shield::SendRecord>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    safes: Option<BTreeMap<String, accounts::Safe>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    escrows: Option<BTreeMap<String, Escrow>>,
}

fn network(treasury: &str, keys: &[String]) -> Result<String> {
    let domain = if keys.len() == 7 {
        "OTH/EMISSION/3/testnet/7/v1"
    } else {
        "OTH/EMISSION/3"
    };
    let mut row = vec![domain, treasury];
    row.extend(keys.iter().map(String::as_str));
    Ok(HEXLOWER.encode(&Sha3_256::digest(serde_json::to_vec(&row)?)))
}

/// An operator transition changes the keys responsible for signing a fixed
/// set of bonded seats. The underlying stake owners and network ID stay fixed.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Handoff {
    pub keys: Vec<String>,
    pub commitment: String,
    #[serde(
        default,
        skip_serializing_if = "std::ops::Not::not",
        rename = "operatorCheckins",
        deserialize_with = "operator_checkins"
    )]
    pub operator_checkins: bool,
    // Absence preserves the full-rotation wire format. An empty, explicit
    // list could otherwise change the JSON without changing the block hash.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "retained_ids"
    )]
    pub retained: Vec<u8>,
}

pub(crate) fn operator_checkins<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<bool, D::Error> {
    if !bool::deserialize(d)? {
        return Err(serde::de::Error::custom("Unexpected attendance policy"));
    }
    Ok(true)
}

pub(crate) fn retained_ids<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Vec<u8>, D::Error> {
    let ids = Vec::<u8>::deserialize(d)?;
    if ids.is_empty() || ids.len() > 6 || ids[0] == 0 || ids.windows(2).any(|w| w[0] >= w[1]) {
        return Err(serde::de::Error::custom("Invalid retained seat list"));
    }
    Ok(ids)
}

/// Share the exact same signing-key history rules between execution and the
/// certificate-only reader. A retained key is never removed and re-added.
pub(crate) struct OperatorHistory {
    ml: BTreeSet<Vec<u8>>,
    slh: BTreeSet<Vec<u8>>,
    commitments: BTreeSet<String>,
    previous: Vec<String>,
    operator_checkins: bool,
}
impl OperatorHistory {
    pub fn new(keys: &[String], treasury: &str) -> Result<Self> {
        let mut history = Self {
            ml: BTreeSet::new(),
            slh: BTreeSet::new(),
            commitments: BTreeSet::new(),
            previous: vec![],
            operator_checkins: false,
        };
        history.include(keys, &[], treasury)?;
        Ok(history)
    }
    fn include(&mut self, keys: &[String], retained: &[u8], treasury: &str) -> Result<()> {
        validate_committee(keys)?;
        for (i, k) in keys.iter().enumerate() {
            let same = self.previous.get(i) == Some(k);
            check(
                retained.contains(&((i + 1) as u8)) == same,
                "Retained seat must keep exactly its prior hybrid key",
            )?;
            if same {
                continue;
            }
            let bytes = BASE64.decode(k.as_bytes())?;
            check(
                address_from_bytes(&bytes)? != treasury,
                "Treasury cannot operate an active seat",
            )?;
            check(
                self.ml.insert(bytes[1..1953].to_vec()) && self.slh.insert(bytes[1953..].to_vec()),
                "Operator key component reused across epochs",
            )?;
        }
        self.previous = keys.to_vec();
        Ok(())
    }
    pub fn rotate(&mut self, next: &Handoff, treasury: &str) -> Result<()> {
        let n = self.previous.len();
        check(
            self.commitments.len() < 64
                && valid_hash(&next.commitment)
                && self.commitments.insert(next.commitment.clone())
                && next.keys.len() == n
                && (next.operator_checkins
                    || (!self.operator_checkins && next.retained.is_empty()))
                && next.retained.len() < n
                && next
                    .retained
                    .iter()
                    .all(|&id| id > 0 && usize::from(id) <= n)
                && next.retained.windows(2).all(|w| w[0] < w[1]),
            "Invalid or redundant operator rotation",
        )?;
        self.operator_checkins = next.operator_checkins;
        self.include(&next.keys, &next.retained, treasury)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OperatorEpoch {
    height: u64,
    roster: Handoff,
}

impl State {
    fn signing_keys(&self, height: u64) -> &[String] {
        self.operators
            .iter()
            .rev()
            .find(|e| e.height < height)
            .map_or(&self.validator_keys, |e| &e.roster.keys)
    }
    fn check_operators(&self) -> Result<()> {
        if self.operators.is_empty() {
            return Ok(());
        }
        check(
            self.operators.len() <= 64,
            "Operator history exceeds Devnet limit",
        )?;
        let mut history = OperatorHistory::new(&self.validator_keys, &self.treasury)?;
        let mut first = 0;
        for epoch in &self.operators {
            check(
                epoch.height > first && epoch.height <= self.height,
                "Invalid operator checkpoint",
            )?;
            history.rotate(&epoch.roster, &self.treasury)?;
            first = epoch.height;
        }
        Ok(())
    }
}

pub(crate) fn apply_candidate(
    previous: &Value,
    txs: &[Value],
    height: u64,
    timestamp: u64,
    handoff: Option<&Handoff>,
) -> Result<Value> {
    if let Some(roster) = handoff {
        check(txs.is_empty(), "Handoff requires a dedicated block")?;
        let mut state = State::read(previous)?;
        state.begin(height, timestamp)?;
        state.refresh_grants();
        state.operators.push(OperatorEpoch {
            height,
            roster: roster.clone(),
        });
        state.finish()?;
        Ok(serde_json::to_value(state)?)
    } else {
        apply_block(previous, txs, height, timestamp)
    }
}

/// Construct the exact unissued-mining genesis for an enrolled four- or
/// seven-seat network. The supplied key order fixes validator identifiers.
pub fn genesis(treasury: &str, keys: &[String]) -> Result<Value> {
    validate_committee(keys)?;
    check(valid_address(treasury), "Invalid treasury")?;
    let mut validators = Vec::new();
    for (index, key) in keys.iter().enumerate() {
        let address = address_from_bytes(&BASE64.decode(key.as_bytes())?)?;
        check(address != treasury, "Treasury cannot be a validator")?;
        validators.push(Validator {
            id: (index + 1) as u8,
            address,
            self_stake: BOND,
            delegated: 0,
            active: 0,
            rewards: 0,
            score: 0,
            slashed: 0,
        });
    }
    let account = Account {
        balance: PREMINE - RESERVE - keys.len() as u64 * BOND,
        ..Default::default()
    };
    let mut state = json!({
        "chainId":CHAIN_ID,"treasury":treasury,"network":network(treasury,keys)?,
        "validatorKeys":keys,"height":0,"timestamp":0,"supply":SUPPLY,"issued":PREMINE,
        "accounts":{(treasury):account},"tokens":{},"nfts":{},"pools":{},"proposals":{},
        "grants":{},"contracts":{},"multisigs":{},"payments":{},"sponsorships":{},
        "economy":{"epochLength":EPOCH,"epoch":0,"epochReward":REWARD,"reserve":RESERVE,
            "distributed":0,"claimed":0,"fee":1000,"fees":0,"mined":0,"startedAt":null,
            "evidence":{},"validators":validators}
    });
    if keys.len() == 7 {
        state["profile"] = json!("testnet");
    }
    Ok(state)
}

/// Domain-separated hash of the canonical state, matching network/protocol.mjs.
/// Invoice memo keys may be Unicode. Sort keys by JavaScript's UTF-16 ordering.
pub fn state_root(value: &Value) -> Result<String> {
    fn stream(hash: &mut Sha3_256, value: &Value) -> Result<()> {
        match value {
            Value::Object(map) => {
                let mut keys: Vec<_> = map.keys().collect();
                if keys.iter().any(|s| !s.is_ascii()) {
                    keys.sort_unstable_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
                } else {
                    keys.sort_unstable();
                }
                hash.update(b"{");
                for (i, key) in keys.into_iter().enumerate() {
                    if i > 0 {
                        hash.update(b",");
                    }
                    hash.update(serde_json::to_vec(key)?);
                    hash.update(b":");
                    stream(hash, &map[key])?;
                }
                hash.update(b"}");
            }
            Value::Array(items) => {
                hash.update(b"[");
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        hash.update(b",");
                    }
                    stream(hash, item)?;
                }
                hash.update(b"]");
            }
            _ => hash.update(canonical(value)?),
        }
        Ok(())
    }
    let mut hash = Sha3_256::new();
    hash.update(b"ORETHIUM/LOCAL-QUORUM/1/STATE\0");
    stream(&mut hash, value)?;
    Ok(HEXLOWER.encode(&hash.finalize()))
}

/// Slot rounding is cumulative, preventing fractional issuance drift across
/// the 25 two-year eras. Unclaimed budget expires at the final anniversary.
fn emission(start: u64, now: u64) -> Result<(u64, u64)> {
    check(start <= now && now <= MAX_SAFE, "Invalid issuance clock")?;
    let boundaries = era_boundaries(start);
    check(
        boundaries[ERA_COUNT as usize] <= 8_640_000_000_000_000,
        "Invalid issuance calendar",
    )?;
    let index = boundaries[1..].partition_point(|t| *t <= now);
    if index == ERA_COUNT as usize {
        return Ok((SUPPLY - PREMINE, 0));
    }
    let before = cumulative_budget(index as u8);
    let budget = cumulative_budget(index as u8 + 1) - before;
    let open = 1 + u128::from(now - boundaries[index]) * u128::from(HALVING_SLOTS)
        / u128::from(boundaries[index + 1] - boundaries[index]);
    let released = (u128::from(budget) * open).div_ceil(u128::from(HALVING_SLOTS)) as u64;
    Ok((before + released, budget.div_ceil(HALVING_SLOTS)))
}

impl State {
    fn read(value: &Value) -> Result<Self> {
        let state = Self::deserialize(value)?;
        check(
            serde_json::to_value(&state)? == *value,
            "Noncanonical native ledger snapshot",
        )?;
        state.validate()?;
        if state.height == 0 {
            check(
                *value == genesis(&state.treasury, &state.validator_keys)?,
                "Unexpected genesis allocation",
            )?;
        }
        Ok(state)
    }

    fn validate(&self) -> Result<()> {
        let e = &self.economy;
        let count = self.validator_keys.len();
        validate_committee(&self.validator_keys)?;
        check(
            self.chain_id == CHAIN_ID
                && self.supply == SUPPLY
                && self.issued <= SUPPLY
                && self.network == network(&self.treasury, &self.validator_keys)?
                && valid_address(&self.treasury)
                && self.accounts.contains_key(&self.treasury)
                && e.validators.len() == count
                && self.profile.as_deref() == (count == 7).then_some("testnet"),
            "Unexpected chain or committee",
        )?;
        self.check_operators()?;
        self.check_evidence()?;
        check(
            self.height <= MAX_SAFE
                && self.timestamp < MAX_SAFE - 365 * DAY
                && e.epoch == self.height / EPOCH
                && e.epoch_length == EPOCH
                && e.epoch_reward == REWARD
                && e.fee == 1000
                && e.fees <= MAX_SAFE
                && e.fees.is_multiple_of(e.fee)
                && e.distributed <= RESERVE
                && e.reserve == RESERVE - e.distributed
                && e.claimed <= e.distributed,
            "Invalid epoch, fee or reserve",
        )?;
        let unlocked = match (self.height, e.started_at) {
            (0, None) => 0,
            (h, Some(start)) if h > 0 && start > 0 && (h != 1 || start == self.timestamp) => {
                emission(start, self.timestamp)?.0
            }
            _ => return Err("Invalid issuance start".into()),
        };
        check(
            e.mined <= unlocked && self.issued == PREMINE + e.mined,
            "Incorrect issuance",
        )?;
        if let Some(p) = &e.participation {
            let quorum = usize::from(quorum_for(count)?);
            check(
                valid_hash(&p.anchor)
                    && p.members
                        .iter()
                        .all(|id| (1..=count).contains(&usize::from(*id)))
                    && p.members.iter().collect::<BTreeSet<_>>().len() == p.members.len()
                    && match p.start {
                        None => p.members.len() < quorum,
                        Some(start) => {
                            start > 0
                                && (start <= e.epoch
                                    || (start == e.epoch + 1 && p.members.len() >= quorum))
                        }
                    },
                "Invalid participation period",
            )?;
        }
        let (mut total, mut pending, mut mined) = (e.reserve, 0, 0);
        let mut bonds = vec![(0, 0); count];
        for (addr, a) in &self.accounts {
            check(
                valid_address(addr)
                    && a.nonce <= MAX_SAFE
                    && a.require_hybrid == (a.nonce > 0).then_some(true)
                    && a.require_fast.is_none_or(|flag| flag && a.nonce > 0)
                    && a.daily_limit <= SUPPLY
                    && a.day <= self.timestamp / DAY
                    && a.spent_today <= SUPPLY
                    && a.pending_limit
                        .as_ref()
                        .is_none_or(|p| p.amount <= SUPPLY && p.ready_at <= MAX_SAFE)
                    && (addr != &self.treasury || a.mined.is_none()),
                "Unsupported account policy or balance",
            )?;
            if let Some(batch) = &a.pending_batch {
                batch.validate(addr, a, self)?;
            }
            if let Some(claims) = &a.settled_invoices {
                for (reference, id) in claims {
                    let (units, memo) =
                        reference.split_once('/').ok_or("Missing invoice amount")?;
                    let units: u64 = units.parse()?;
                    check(
                        (1..=SUPPLY).contains(&units)
                            && is_id(id)
                            && crate::transfer::valid_memo(memo)
                            && (invoice(memo) || registry::request_ref(memo))
                            && *reference == format!("{units}/{memo}"),
                        "Invalid settled invoice",
                    )?;
                }
            }
            let mut staked = 0;
            for (key, d) in a.delegations.iter().flatten() {
                let id = key.parse::<usize>()?;
                check(
                    (1..=count).contains(&id)
                        && key == &id.to_string()
                        && d.active <= d.amount
                        && d.amount > 0,
                    "Invalid delegation",
                )?;
                add(&mut bonds[id - 1].0, d.amount)?;
                add(&mut bonds[id - 1].1, d.active)?;
                add(&mut staked, d.amount)?;
            }
            check(a.staked == staked, "Inconsistent bonded amount")?;
            add(&mut total, a.balance)?;
            add(&mut total, staked)?;
            add(&mut pending, a.rewards.unwrap_or_default())?;
            add(&mut mined, a.mined.unwrap_or_default())?;
        }
        let mut scores = 0i64;
        for (i, v) in e.validators.iter().enumerate() {
            check(
                usize::from(v.id) == i + 1
                    && v.address != self.treasury
                    && v.address
                        == address_from_bytes(&BASE64.decode(self.validator_keys[i].as_bytes())?)?
                    && v.self_stake > 0
                    && v.self_stake <= BOND
                    && v.slashed == BOND - v.self_stake
                    && v.score.unsigned_abs() <= MAX_SAFE
                    && (v.delegated, v.active) == bonds[i],
                "Invalid validator bond or identity",
            )?;
            scores += v.score;
            add(&mut total, v.self_stake)?;
            add(&mut pending, v.rewards)?;
        }
        for (id, escrow) in self.escrows.iter().flatten() {
            add(&mut total, escrow.held(id, self)?)?;
        }
        self.check_accounts(&mut total)?;
        self.check_registry(&mut total)?;
        self.check_shield(&mut total)?;
        self.check_assets(&mut total)?;
        self.check_contracts()?;
        add(&mut total, pending)?;
        check(
            scores == 0
                && total == self.issued
                && pending == e.distributed - e.claimed
                && mined == e.mined,
            "Supply, score or reward invariant violated",
        )
    }
}

/// Reject unsupported fields, inconsistent monetary totals and invalid enrollment.
pub fn validate_state(value: &Value) -> Result<()> {
    State::read(value).map(|_| ())
}

fn rank(validators: &[Validator]) -> Result<Vec<u8>> {
    let mut scores = Vec::new();
    for v in validators {
        let next = v.score + v.weight() as i64;
        check(
            next.unsigned_abs() <= MAX_SAFE,
            "Leader score outside safe integer range",
        )?;
        scores.push((-next, v.id));
    }
    scores.sort_unstable();
    Ok(scores.into_iter().map(|(_, id)| id).collect())
}

/// Return the complete weighted schedule, independent of live peer reachability.
pub fn leader_order(previous: &Value) -> Result<Vec<u8>> {
    rank(&State::read(previous)?.economy.validators)
}

impl State {
    fn begin(&mut self, height: u64, timestamp: u64) -> Result<()> {
        check(
            height == self.height + 1
                && height <= MAX_SAFE
                && timestamp > self.timestamp
                && timestamp < MAX_SAFE - 365 * DAY,
            "Unexpected height or timestamp",
        )?;
        self.height = height;
        self.timestamp = timestamp;
        for a in self.accounts.values_mut() {
            if a.pending_batch
                .as_ref()
                .is_some_and(|p| p.until <= timestamp)
            {
                a.pending_batch = None;
            }
        }
        let e = &mut self.economy;
        if height == 1 {
            e.started_at = Some(timestamp);
        }
        let leader = rank(&e.validators)?[0];
        let bonded = e.validators.iter().map(Validator::weight).sum::<u64>();
        for v in &mut e.validators {
            v.score += v.weight() as i64 - if v.id == leader { bonded as i64 } else { 0 };
        }
        if !height.is_multiple_of(EPOCH) {
            return Ok(());
        }
        // Hash the common boundary input before changing check-in membership,
        // epoch and balances. The previous anchor participates in that hash.
        let mut attended = None;
        if let Some(p) = &e.participation {
            if let Some(start) = p.start {
                if e.epoch >= start {
                    attended = Some(p.members.clone());
                }
                let anchor = state_root(&serde_json::to_value(&*self)?)?;
                self.economy.participation = Some(Participation {
                    start: Some(start),
                    members: Vec::new(),
                    anchor,
                });
            } else {
                e.participation = None;
            }
        }
        let e = &mut self.economy;
        e.epoch += 1;
        let budget = REWARD.min(e.reserve);
        let mut accrue = |id: u8, stake: u64| -> Result<u64> {
            if attended.as_ref().is_some_and(|ids| !ids.contains(&id)) {
                return Ok(0);
            }
            let due = (u128::from(budget) * u128::from(stake) / u128::from(bonded)) as u64;
            subtract(&mut e.reserve, due)?;
            add(&mut e.distributed, due)?;
            Ok(due)
        };
        for v in &mut e.validators {
            add(&mut v.rewards, accrue(v.id, v.self_stake)?)?;
        }
        for a in self.accounts.values_mut() {
            for (key, d) in a.delegations.iter().flatten() {
                let due = accrue(key.parse()?, d.active)?;
                if due > 0 {
                    add(a.rewards.get_or_insert(0), due)?;
                }
            }
        }
        Ok(())
    }

    fn finish(&mut self) -> Result<()> {
        if self.height.is_multiple_of(EPOCH) {
            for v in &mut self.economy.validators {
                v.active = v.delegated;
            }
            for a in self.accounts.values_mut() {
                for d in a.delegations.iter_mut().flat_map(|map| map.values_mut()) {
                    d.active = d.amount;
                }
            }
        }
        self.retarget();
        self.settle_holders()?;
        self.validate()
    }

    fn participate(&mut self, tx: &Value, a: &Value) -> Result<()> {
        let n = seat(a, self.economy.validators.len())?;
        // Historical v1 certificates checked the genesis bond owner. After an
        // explicit operator-policy transition, attendance follows the *active*
        // key at this height. Reward ownership and slashing liability stay put.
        let current = self
            .operators
            .last()
            .is_some_and(|epoch| epoch.roster.operator_checkins);
        let (key, policy) = if current {
            (&self.signing_keys(self.height)[n], "checkin-v2")
        } else {
            (&self.validator_keys[n], "checkin-v1")
        };
        check(
            *key == tx["publicKey"]
                && address_from_bytes(&BASE64.decode(key.as_bytes())?)? == tx["from"]
                && a["policy"] == policy,
            "Attendance signer does not match active seat",
        )?;
        let e = &mut self.economy;
        let id = (n + 1) as u8;
        let p = e.participation.get_or_insert_with(|| Participation {
            start: None,
            members: Vec::new(),
            anchor: self.network.clone(),
        });
        check(
            !self.height.is_multiple_of(EPOCH)
                && a["anchor"] == p.anchor
                && a["epoch"] == e.epoch
                && !p.members.contains(&id),
            "Invalid validator check-in",
        )?;
        p.members.push(id);
        if p.start.is_none() && p.members.len() >= usize::from(quorum_for(e.validators.len())?) {
            p.start = Some(e.epoch + 1);
        }
        Ok(())
    }

    fn execute(&mut self, tx: &Value, epoch: u64, signer: String) -> Result<()> {
        let key = tx["publicKey"].as_str().ok_or("Missing public key")?;
        let version = BASE64
            .decode(key.as_bytes())?
            .first()
            .copied()
            .ok_or("Missing suite tag")?;
        let from = tx["from"].as_str().ok_or("Missing sender")?;
        let id = tx["id"].as_str().ok_or("Missing id")?;
        let action = &tx["action"];
        check(
            matches!(version, 3 | 4)
                && self.controller(from) == signer
                && action["network"] == self.network,
            "Hybrid sender or installation mismatch",
        )?;
        let limited_payouts = self.limited_payouts();
        let owner = self.accounts.entry(from.to_owned()).or_default();
        owner.touch(self.timestamp);
        let sequence = next_transaction_sequence(owner.nonce)?;
        check(
            tx["nonce"] == sequence && (owner.require_fast.is_none() || version == 4),
            "Nonce mismatch or signature downgrade",
        )?;
        owner.require_hybrid = Some(true);
        if version == 4 {
            owner.require_fast = Some(true);
        }
        owner.nonce = sequence;
        let kind = action["type"].as_str().ok_or("Missing action")?;
        if !matches!(kind, "atomicTransfer" | "atomicPayout") {
            owner.pending_batch = None;
        }
        self.guard(kind, action, from, version)?;
        let owner = self.accounts.get_mut(from).ok_or("Missing payer")?;
        match kind {
            kind if kind.starts_with("shield") => self.shield_action(tx, &signer, version)?,
            "transfer" | "multiTransfer" | "atomicTransfer" | "atomicPayout" => {
                let mut contents = action.clone();
                let map = contents.as_object_mut().ok_or("Invalid payment")?;
                map.remove("network");
                let settlement = if matches!(kind, "atomicTransfer" | "atomicPayout") {
                    let parts = number(action, "parts")?;
                    let part = number(action, "part")?;
                    let until = number(action, "until")?;
                    let prev = number(action, "prevHeight")?;
                    let plan = action["plan"].as_str().ok_or("Missing plan")?;
                    let multiple = kind == "atomicPayout";
                    check(
                        part < parts
                            && prev < self.height
                            && until > self.timestamp
                            && until <= self.timestamp + 3_600_000,
                        "Invalid atomic window",
                    )?;
                    for field in ["parts", "part", "until", "prevHeight", "plan"] {
                        map.remove(field);
                    }
                    map.insert(
                        "type".into(),
                        json!(if multiple {
                            "multiTransfer"
                        } else {
                            "transfer"
                        }),
                    );
                    let item = Payment::parse(id, &contents, from, limited_payouts)?;
                    if part == 0 {
                        check(prev == 0, "Invalid first payment link")?;
                        owner.pending_batch = Some(Batch {
                            plan: plan.to_owned(),
                            parts,
                            kind: kind.to_owned(),
                            until,
                            signer,
                            version,
                            height: self.height,
                            total: 0,
                            items: Vec::new(),
                        });
                    }
                    let batch = owner
                        .pending_batch
                        .as_mut()
                        .ok_or("Missing atomic prefix")?;
                    check(
                        batch.plan == plan
                            && batch.kind == kind
                            && batch.version == version
                            && batch.parts == parts
                            && batch.until == until
                            && batch.items.len() as u64 == part
                            && prev
                                == if batch.height == self.height {
                                    0
                                } else {
                                    batch.height
                                },
                        "Atomic sequence mismatch",
                    )?;
                    batch.height = self.height;
                    add(&mut batch.total, item.total()?)?;
                    check(
                        batch.total <= owner.balance,
                        "Insufficient atomic payment balance",
                    )?;
                    batch.items.push(item);
                    if part + 1 != parts {
                        return Ok(());
                    }
                    check(
                        batch.commitment()? == batch.plan,
                        "Atomic commitment mismatch",
                    )?;
                    let mut destinations = BTreeSet::new();
                    if multiple {
                        for item in &batch.items {
                            for row in item.rows() {
                                check(destinations.insert(row.to), "Duplicate atomic recipient")?;
                            }
                        }
                    }
                    owner
                        .pending_batch
                        .take()
                        .ok_or("Missing atomic payment")?
                        .items
                } else {
                    vec![Payment::parse(id, &contents, from, limited_payouts)?]
                };
                let mut sent = 0;
                for item in &settlement {
                    owner.guard_rows(&item.rows(), self.timestamp)?;
                    add(&mut sent, item.total()?)?;
                }
                owner.debit(sent)?;
                for item in settlement {
                    for row in item.rows() {
                        let receiver = self.accounts.entry(row.to).or_default();
                        receiver.touch(self.timestamp);
                        add(&mut receiver.balance, row.amount)?;
                        if let Some(memo) = item.memo().filter(|m| invoice(m)) {
                            let paid = receiver.settled_invoices.get_or_insert_with(BTreeMap::new);
                            check(
                                paid.insert(format!("{}/{memo}", row.amount), item.id.clone())
                                    .is_none(),
                                "Invoice already settled",
                            )?;
                        }
                    }
                }
            }
            "stake" | "unstake" => {
                fields(action, &["amount", "validator"])?;
                let amount = amount(action)?;
                let index = seat(action, self.economy.validators.len())?;
                let v = &mut self.economy.validators[index];
                let entries = owner.delegations.get_or_insert_with(BTreeMap::new);
                let key = v.id.to_string();
                let d = entries.entry(key.clone()).or_default();
                if kind == "stake" {
                    subtract(&mut owner.balance, amount)?;
                    add(&mut owner.staked, amount)?;
                    add(&mut v.delegated, amount)?;
                    add(&mut d.amount, amount)?;
                } else {
                    subtract(&mut d.amount, amount)?;
                    subtract(&mut v.delegated, amount)?;
                    let removed = d.active.saturating_sub(d.amount);
                    subtract(&mut d.active, removed)?;
                    subtract(&mut v.active, removed)?;
                    if d.amount == 0 {
                        entries.remove(&key);
                    }
                    subtract(&mut owner.staked, amount)?;
                    add(&mut owner.balance, amount)?;
                }
            }
            "participate" => {
                fields(action, &["validator", "policy", "epoch", "anchor"])?;
                check(action.get("validator").is_some(), "Missing validator ID")?;
                self.participate(tx, action)?;
            }
            "claimRewards" => {
                fields(action, &[])?;
                let mut due = owner.rewards.replace(0).unwrap_or_default();
                if let Some(v) = self
                    .economy
                    .validators
                    .iter_mut()
                    .find(|v| v.address == from)
                {
                    add(&mut due, std::mem::take(&mut v.rewards))?;
                }
                check(due > 0, "No rewards available")?;
                add(&mut owner.balance, due)?;
                add(&mut self.economy.claimed, due)?;
            }
            "reportDoubleVote" => self.report_double_vote(from, action)?,
            "mine" => {
                fields(action, &["epoch", "solution"])?;
                let solution = u32::try_from(number(action, "solution")?)?;
                check(
                    from != self.treasury
                        && number(action, "epoch")? == epoch
                        && crate::miner::valid_proof(
                            &self.network,
                            from,
                            sequence,
                            epoch,
                            solution,
                            self.difficulty.as_ref().map_or(18, |d| d.bits),
                        )?,
                    "Invalid mining proof, claimant or epoch",
                )?;
                let e = &mut self.economy;
                let (unlocked, nominal) =
                    emission(e.started_at.ok_or("Missing mining anchor")?, self.timestamp)?;
                let reward = nominal.min(
                    unlocked
                        .checked_sub(e.mined)
                        .ok_or("Mining schedule exceeded")?,
                );
                check(reward > 0, "No released mining budget")?;
                add(&mut self.issued, reward)?;
                add(&mut e.mined, reward)?;
                if let Some(d) = &mut self.difficulty {
                    accumulate(&mut d.claims, 1)?;
                }
                add(owner.mined.get_or_insert(0), reward)?;
                add(&mut owner.balance, reward)?;
            }
            "limit" => {
                fields(action, &["amount"])?;
                let limit = number(action, "amount")?;
                check(limit <= SUPPLY, "Daily limit exceeds supply")?;
                if owner.daily_limit > 0 && (limit == 0 || limit > owner.daily_limit) {
                    owner.pending_limit = Some(Limit {
                        amount: limit,
                        ready_at: self.timestamp + DAY,
                    });
                } else {
                    owner.pending_limit = None;
                    owner.daily_limit = limit;
                }
            }
            "createEscrow" => {
                fields(action, &["amount", "to", "unlockAt", "expiresAt"])?;
                let to = action["to"].as_str().ok_or("Missing escrow recipient")?;
                let amount = amount(action)?;
                owner.debit(amount)?;
                let record = Escrow {
                    id: id.to_owned(),
                    from: from.to_owned(),
                    to: to.to_owned(),
                    amount,
                    created_at: self.timestamp,
                    unlock_at: number(action, "unlockAt")?,
                    expires_at: number(action, "expiresAt")?,
                    status: "locked".to_owned(),
                    settled_at: None,
                    settlement: None,
                };
                let escrows = self.escrows.get_or_insert_with(BTreeMap::new);
                check(
                    escrows.insert(id.to_owned(), record).is_none(),
                    "Duplicate escrow",
                )?;
            }
            "claimEscrow" | "refundEscrow" => {
                fields(action, &["id"])?;
                let lock = action["id"].as_str().ok_or("Missing escrow id")?;
                let record = self
                    .escrows
                    .as_mut()
                    .and_then(|m| m.get_mut(lock))
                    .ok_or("Unknown escrow")?;
                check(record.status == "locked", "Escrow already settled")?;
                if kind == "claimEscrow" {
                    check(
                        from == record.to
                            && self.timestamp >= record.unlock_at
                            && self.timestamp < record.expires_at,
                        "Escrow claim unavailable",
                    )?;
                    record.status = "claimed".to_owned();
                } else {
                    check(
                        from == record.from && self.timestamp >= record.expires_at,
                        "Refund unavailable",
                    )?;
                    record.status = "refunded".to_owned();
                }
                record.settled_at = Some(self.timestamp);
                record.settlement = Some(id.to_owned());
                add(&mut owner.balance, record.amount)?;
            }
            "fundStream" | "claimStream" | "fundMilestone" | "releaseMilestone"
            | "refundMilestone" | "swapRoute" | "placeOrder" | "fillOrder" | "cancelOrder"
            | "addLiquidity" | "removeLiquidity" => {
                self.commerce_action(kind, action, from, id, version)?
            }
            "publish" | "registerName" | "renewName" | "offerName" | "cancelName"
            | "acceptName" | "sendName" | "certifyFile" | "revokeFile" | "requestPay"
            | "sealedNote" | "proposeChange" | "voteChange" | "fundService" | "upgradePayouts"
            | "fundProposal" | "proposeTarget" | "executeChange" => {
                self.registry_action(kind, action, from, id)?
            }
            "deploy" | "call" => self.contract_action(kind, action, from)?,
            "createToken" | "sendToken" | "approveToken" | "transferFromToken" | "revokeToken"
            | "burnToken" | "lockToken" | "unlockToken" | "issueNft" | "transferNft"
            | "createPool" | "swap" => self.asset_action(kind, action, from, id, version)?,
            _ => self.account_action(tx, &signer, version)?,
        }
        Ok(())
    }
}

fn number(action: &Value, key: &str) -> Result<u64> {
    action[key]
        .as_u64()
        .filter(|v| *v <= MAX_SAFE)
        .ok_or_else(|| "Expected a safe unsigned integer".into())
}

fn amount(action: &Value) -> Result<u64> {
    let value = number(action, "amount")?;
    check((1..=SUPPLY).contains(&value), "Amount outside supply")?;
    Ok(value)
}

fn fields(action: &Value, permitted: &[&str]) -> Result<()> {
    check(
        action.as_object().is_some_and(|obj| {
            obj.keys().all(|k| {
                matches!(k.as_str(), "type" | "network") || permitted.contains(&k.as_str())
            })
        }),
        "Unexpected action field",
    )
}

fn seat(action: &Value, count: usize) -> Result<usize> {
    let id = if action.get("validator").is_none() {
        1
    } else {
        number(action, "validator")?
    };
    check((1..=count as u64).contains(&id), "Invalid validator seat")?;
    Ok(id as usize - 1)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Escrow {
    id: String,
    from: String,
    to: String,
    amount: u64,
    created_at: u64,
    unlock_at: u64,
    expires_at: u64,
    status: String,
    settled_at: Option<u64>,
    settlement: Option<String>,
}

impl Escrow {
    fn held(&self, id: &str, state: &State) -> Result<u64> {
        check(
            is_id(id)
                && id == self.id
                && state.accounts.contains_key(&self.from)
                && valid_address(&self.to)
                && self.from != self.to
                && (1..=state.issued).contains(&self.amount)
                && self.created_at <= state.timestamp
                && self.created_at < self.unlock_at
                && self.unlock_at < self.expires_at
                && self.expires_at - self.created_at <= 365 * DAY,
            "Invalid escrow",
        )?;
        match (self.status.as_str(), self.settled_at, &self.settlement) {
            ("locked", None, None) => Ok(self.amount),
            (status, Some(at), Some(s))
                if at <= state.timestamp
                    && is_id(s)
                    && s != id
                    && ((status == "claimed"
                        && at >= self.unlock_at
                        && at < self.expires_at
                        && state.accounts.contains_key(&self.to))
                        || (status == "refunded" && at >= self.expires_at)) =>
            {
                Ok(0)
            }
            _ => Err("Invalid escrow settlement".into()),
        }
    }
}

fn invoice(memo: &str) -> bool {
    let hex = |bytes: &[u8]| {
        bytes
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    };
    let bytes = memo.as_bytes();
    if bytes.len() >= 9
        && bytes[bytes.len() - 9] == b'-'
        && hex(&bytes[bytes.len() - 8..])
        && memo.encode_utf16().count() <= 89
    {
        return true;
    }
    if bytes.len() < 40 {
        return false;
    }
    let (prefix, id) = bytes.split_at(bytes.len() - 36);
    (prefix == b"OTH-" || prefix == b"INV-" || prefix.ends_with(b"-INV-"))
        && id.iter().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                *b == b'-'
            } else {
                hex(&[*b])
            }
        })
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Row {
    to: String,
    amount: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase", deny_unknown_fields)]
enum Body {
    Transfer {
        to: String,
        amount: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        memo: Option<String>,
    },
    MultiTransfer {
        payments: Vec<Row>,
        #[serde(skip_serializing_if = "Option::is_none")]
        memo: Option<String>,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Payment {
    id: String,
    action: Body,
}

impl Payment {
    fn parse(id: &str, value: &Value, from: &str, testnet: bool) -> Result<Self> {
        let item = Self {
            id: id.to_owned(),
            action: Body::deserialize(value)?,
        };
        check(
            serde_json::to_value(&item.action)? == *value,
            "Noncanonical payment body",
        )?;
        item.validate(from, testnet)?;
        Ok(item)
    }

    fn rows(&self) -> Vec<Row> {
        match &self.action {
            Body::Transfer { to, amount, .. } => vec![Row {
                to: to.clone(),
                amount: *amount,
            }],
            Body::MultiTransfer { payments, .. } => payments.clone(),
        }
    }

    fn memo(&self) -> Option<&str> {
        match &self.action {
            Body::Transfer { memo, .. } | Body::MultiTransfer { memo, .. } => memo.as_deref(),
        }
    }

    fn validate(&self, from: &str, testnet: bool) -> Result<()> {
        let rows = self.rows();
        check(
            is_id(&self.id)
                && self.memo().is_none_or(crate::transfer::valid_memo)
                && !rows.is_empty()
                && rows.len() <= if testnet { 512 } else { 2048 },
            "Invalid payment list or memo",
        )?;
        let mut seen = BTreeSet::new();
        for row in rows {
            check(
                valid_address(&row.to) && row.amount > 0 && row.to != from && seen.insert(row.to),
                "Invalid or repeated recipient",
            )?;
        }
        Ok(())
    }

    fn total(&self) -> Result<u64> {
        let mut total = 0;
        for row in self.rows() {
            add(&mut total, row.amount)?;
        }
        Ok(total)
    }

    fn commitment(&self) -> Value {
        match &self.action {
            Body::Transfer { to, amount, memo } => json!(["transfer", to, amount, memo]),
            Body::MultiTransfer { payments, memo } => json!([
                "multiTransfer",
                payments
                    .iter()
                    .map(|p| json!([p.to, p.amount]))
                    .collect::<Vec<_>>(),
                memo
            ]),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Batch {
    plan: String,
    parts: u64,
    #[serde(rename = "type")]
    kind: String,
    until: u64,
    signer: String,
    version: u8,
    height: u64,
    total: u64,
    items: Vec<Payment>,
}

impl Batch {
    fn validate(&self, from: &str, account: &Account, state: &State) -> Result<()> {
        let payout = self.kind == "atomicPayout";
        check(
            (payout || self.kind == "atomicTransfer")
                && valid_hash(&self.plan)
                && self.signer == account.controller.as_deref().unwrap_or(from)
                && self.version == if account.require_fast.is_some() { 4 } else { 3 }
                && self.until > state.timestamp
                && self.until <= state.timestamp + 3_600_000
                && self.height > 0
                && self.height <= state.height
                && !self.items.is_empty()
                && self.items.len() as u64 <= account.nonce
                && (self.items.len() as u64) < self.parts
                && self.parts <= if payout { 32 } else { 4096 },
            "Invalid pending batch",
        )?;
        let mut total = 0;
        for item in &self.items {
            check(
                payout == matches!(item.action, Body::MultiTransfer { .. }),
                "Atomic body mismatch",
            )?;
            item.validate(from, state.limited_payouts())?;
            add(&mut total, item.total()?)?;
        }
        check(
            total == self.total && total <= account.balance,
            "Invalid atomic balance",
        )
    }

    fn commitment(&self) -> Result<String> {
        let rows = self
            .items
            .iter()
            .map(Payment::commitment)
            .collect::<Vec<_>>();
        Ok(HEXLOWER.encode(
            &Sha3_256::new()
                .chain_update(b"OTH/atomic/v1\0")
                .chain_update(serde_json::to_vec(&rows)?)
                .finalize(),
        ))
    }
}

fn check_list(txs: &[Value]) -> Result<()> {
    check(txs.len() <= 4096, "Oversized transaction list")?;
    let mut bytes = 2;
    let (mut payouts, mut settlements, mut claims) = (0usize, 0, 0);
    for (i, tx) in txs.iter().enumerate() {
        bytes += usize::from(i > 0) + serde_json::to_vec(tx)?.len();
        check(bytes <= MAX_BLOCK_BYTES, "Proposal exceeds 3 MiB")?;
        let a = &tx["action"];
        if a["type"] == "mine" {
            claims += 1;
        }
        if a["type"] == "multiTransfer" || a["type"] == "atomicPayout" {
            payouts += a["payments"].as_array().ok_or("Missing payments")?.len();
        }
        if (a["type"] == "atomicTransfer" || a["type"] == "atomicPayout")
            && number(a, "part")? + 1 == number(a, "parts")?
        {
            settlements += 1;
        }
        check(
            payouts <= 4096 && settlements <= 1 && claims <= 1,
            "Block execution limit exceeded",
        )?;
    }
    Ok(())
}

// Only signature checks are independent. Replay their results in input order
// so a later bad signature never masks an earlier rejected state transition.
fn verify_all(txs: &[Value]) -> Result<Vec<Result<String>>> {
    let workers = std::thread::available_parallelism()
        .map_or(1, usize::from)
        .min(4)
        .min(txs.len());
    let verify = |batch: &[Value]| batch.iter().map(authenticated_signer).collect::<Vec<_>>();
    if workers < 2 {
        return Ok(verify(txs));
    }
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for batch in txs.chunks(txs.len().div_ceil(workers)) {
            handles.push(
                std::thread::Builder::new()
                    .stack_size(4 * 1024 * 1024)
                    .spawn_scoped(scope, move || verify(batch))?,
            );
        }
        let mut signers = Vec::with_capacity(txs.len());
        for handle in handles {
            signers.extend(
                handle
                    .join()
                    .map_err(|_| "Transaction verifier interrupted")?,
            );
        }
        Ok(signers)
    })
}

/// Validate and execute one proposed block atomically against its authenticated
/// parent. This function never mutates the parent or skips a rejected action.
pub fn apply_block(previous: &Value, txs: &[Value], height: u64, timestamp: u64) -> Result<Value> {
    check_list(txs)?;
    let mut state = State::read(previous)?;
    let epoch = state.economy.epoch;
    state.begin(height, timestamp)?;
    state.refresh_grants();
    for (tx, signer) in txs.iter().zip(verify_all(txs)?) {
        state.execute(tx, epoch, signer?)?;
    }
    state.finish()?;
    Ok(serde_json::to_value(state)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::HybridSigningKey;

    #[test]
    fn genesis_and_signed_payments_fail_closed() -> Result<()> {
        let payer = HybridSigningKey::generate()?;
        let treasury = payer.address()?;
        let keys = (0..4)
            .map(|_| Ok(BASE64.encode(&HybridSigningKey::generate()?.public_key())))
            .collect::<Result<Vec<_>>>()?;
        let initial = genesis(&treasury, &keys)?;
        let destination = initial["economy"]["validators"][0]["address"]
            .as_str()
            .unwrap();
        let network = initial["network"].as_str().unwrap();
        let payment = payer.sign_transfer(network, 1, destination, 42, "Native transfer")?;
        let before = state_root(&initial)?;
        assert_eq!(leader_order(&initial)?, [1, 2, 3, 4]);
        assert!(apply_block(&initial, &[], 2, 1).is_err());
        assert!(apply_block(&initial, &[], 1, 0).is_err());
        assert!(apply_block(&initial, &[payment.clone(), payment.clone()], 1, 1).is_err());
        assert_eq!(state_root(&initial)?, before);
        let after = apply_block(&initial, std::slice::from_ref(&payment), 1, 1)?;
        assert_eq!(after["accounts"][destination]["balance"], 42);
        assert_eq!(after["accounts"][&treasury]["nonce"], 1);
        assert_eq!(after["accounts"][&treasury]["requireFast"], true);
        assert_eq!(after["issued"], PREMINE);
        assert_eq!(leader_order(&after)?, [2, 3, 4, 1]);
        assert!(apply_block(&after, &[payment], 2, 2).is_err());
        for (pointer, replacement) in [
            ("/issued".to_owned(), json!(PREMINE + 1)),
            ("/economy/reserve".to_owned(), json!(RESERVE - 1)),
            ("/economy/validators/0/delegated".to_owned(), json!(1)),
            (
                format!("/accounts/{treasury}/controller"),
                json!(destination),
            ),
            (format!("/accounts/{treasury}/nonce"), json!(u64::MAX)),
            (format!("/accounts/{destination}/balance"), json!(u64::MAX)),
            ("/validatorKeys/0".to_owned(), json!(keys[1])),
        ] {
            let mut invalid = after.clone();
            *invalid.pointer_mut(&pointer).unwrap() = replacement;
            assert!(validate_state(&invalid).is_err(), "{pointer}");
        }
        let mut shielded = after.clone();
        shielded["accounts"][&treasury]["shield"] = json!({"restricted":true});
        assert!(apply_block(&shielded, &[], 2, 2).is_err());
        let mut changed = after;
        changed["difficulty"] = json!({"bits":20});
        assert!(validate_state(&changed).is_err());
        Ok(())
    }

    #[test]
    fn boundaries_preserve_unpaid_supply_and_end_at_year_fifty() -> Result<()> {
        let start = 1_709_164_800_000; // 29 February 2024 UTC
        let dates = era_boundaries(start);
        let first = emission(start, start)?;
        assert_eq!(first, (3_802_570_652, 3_802_570_652));
        for i in 1..=ERA_COUNT {
            let date = dates[usize::from(i)];
            let closed = emission(start, date - 1)?;
            assert_eq!(closed.0, cumulative_budget(i));
            let next = emission(start, date)?;
            assert!(next.0 >= closed.0 && next.1 <= closed.1);
            assert_eq!(next.1 == 0, i == ERA_COUNT);
        }
        assert_eq!(emission(start, dates[25])?, (SUPPLY - PREMINE, 0));
        assert!(emission(start, start - 1).is_err());
        assert!(emission(MAX_SAFE, MAX_SAFE).is_err());
        Ok(())
    }

    #[test]
    fn invoices_match_wire_rules_and_canonical_utf16_order() -> Result<()> {
        assert!(invoice("✨-deadbeef"));
        assert!(!invoice("✨-DEADBEEF"));
        assert!(!invoice(&format!("{}-deadbeef", "✨".repeat(81))));
        assert!(invoice("INV-12345678-aaaa-4321-aaaa-0123456789ab"));
        assert!(!invoice("xOTH-12345678-aaaa-4321-aaaa-0123456789ab"));
        // UTF-16 sorts the supplementary character before U+E000.
        let value = json!({"\u{e000}":"last","\u{10000}":"first"});
        let expected = Sha3_256::new()
            .chain_update(b"ORETHIUM/LOCAL-QUORUM/1/STATE\0")
            .chain_update("{\"\u{10000}\":\"first\",\"\u{e000}\":\"last\"}")
            .finalize();
        assert_eq!(state_root(&value)?, HEXLOWER.encode(&expected));
        assert!(state_root(&json!({"unsafe":MAX_SAFE+1})).is_err());
        Ok(())
    }

    #[test]
    fn rejects_multiple_claims_settlements_and_oversize_proposals() {
        let mine = json!({"action":{"type":"mine"}});
        assert!(check_list(&[mine.clone(), mine]).is_err());
        let settle = json!({"action":{"type":"atomicTransfer","parts":2,"part":1}});
        assert!(check_list(&[settle.clone(), settle]).is_err());
        assert!(check_list(&vec![Value::Null; 4097]).is_err());
        let oversized = json!({"data":"a".repeat(MAX_BLOCK_BYTES)});
        assert!(check_list(&[oversized]).is_err());
    }
}

#[cfg(test)]
mod operator_history_tests {
    use super::*;
    use crate::HybridSigningKey;

    #[test]
    fn partial_rotation_requires_exact_continuity_and_never_recycles_keys() -> Result<()> {
        let treasury = HybridSigningKey::generate()?.address()?;
        for n in [4, 7] {
            let original = (0..n)
                .map(|_| Ok(BASE64.encode(&HybridSigningKey::generate()?.public_key())))
                .collect::<Result<Vec<_>>>()?;
            let genesis = genesis(&treasury, &original)?;
            let mut change = Handoff {
                keys: original.clone(),
                commitment: "a".repeat(64),
                operator_checkins: true,
                retained: (2..=n).collect(),
            };
            let apply = |v: &Handoff| apply_candidate(&genesis, &[], 1, 1, Some(v));
            assert!(
                apply(&change).is_err(),
                "an unchanged roster is not a rotation"
            );
            change.keys[0] = BASE64.encode(&HybridSigningKey::generate()?.public_key());
            let after = apply(&change)?;
            let next = State::read(&after)?;
            assert_eq!(next.signing_keys(1), original);
            assert_eq!(next.signing_keys(2), change.keys);
            // The normal per-block leader score advances in both cases.
            let baseline = apply_block(&genesis, &[], 1, 1)?;
            assert_eq!(after["economy"], baseline["economy"]);
            for bad in [
                vec![],
                vec![1],
                vec![2, 2],
                vec![0, 2, 3],
                vec![2, 3, n + 1],
            ] {
                let mut mismatch = change.clone();
                mismatch.retained = bad;
                assert!(apply(&mismatch).is_err());
            }
            let mut swapped = change.clone();
            swapped.keys.swap(1, 2);
            swapped.retained.drain(0..2);
            assert!(
                apply(&swapped).is_err(),
                "moving retained keys to other seats"
            );
            change.commitment = "b".repeat(64);
            change.keys[0] = original[0].clone();
            assert!(
                apply_candidate(&after, &[], 2, 2, Some(&change)).is_err(),
                "retired key reactivation"
            );
            let mut malformed = json!(change);
            malformed["retained"] = json!([]);
            assert!(serde_json::from_value::<Handoff>(malformed).is_err());
            let mut downgrade = Handoff {
                keys: (0..n)
                    .map(|_| Ok(BASE64.encode(&HybridSigningKey::generate()?.public_key())))
                    .collect::<Result<Vec<_>>>()?,
                commitment: "d".repeat(64),
                retained: vec![],
                operator_checkins: false,
            };
            assert!(apply_candidate(&after, &[], 2, 2, Some(&downgrade)).is_err());
            downgrade.operator_checkins = true;
            assert!(apply_candidate(&after, &[], 2, 2, Some(&downgrade)).is_ok());
        }
        Ok(())
    }

    #[test]
    fn handoff_preserves_bonds_and_indexes_signing_keys_by_evidence_height() -> Result<()> {
        let account = HybridSigningKey::generate()?;
        let fresh = || {
            (0..4)
                .map(|_| Ok(BASE64.encode(&HybridSigningKey::generate()?.public_key())))
                .collect::<Result<Vec<_>>>()
        };
        let original = fresh()?;
        let genesis = genesis(&account.address()?, &original)?;
        let keys = fresh()?;
        let mut handoff = Handoff {
            keys: keys.clone(),
            commitment: "c".repeat(64),
            operator_checkins: false,
            retained: vec![],
        };
        let next = apply_candidate(&genesis, &[], 1, 1, Some(&handoff))?;
        assert_eq!(
            next["operators"][0]["roster"],
            json!({"commitment":handoff.commitment,"keys":keys})
        );
        let state = State::read(&next)?;
        assert_eq!(state.signing_keys(1), original);
        assert_eq!(state.signing_keys(2), keys);
        assert_eq!(genesis["network"], next["network"]);
        assert_eq!(
            genesis["economy"]["validators"][0]["address"],
            next["economy"]["validators"][0]["address"]
        );
        assert!(
            apply_candidate(&next, &[], 2, 2, Some(&handoff)).is_err(),
            "reused key"
        );
        assert!(
            apply_candidate(&genesis, &[Value::Null], 1, 1, Some(&handoff)).is_err(),
            "extra actions"
        );
        handoff.keys[0] = BASE64.encode(&account.public_key());
        assert!(
            apply_candidate(&genesis, &[], 1, 1, Some(&handoff)).is_err(),
            "treasury reuse"
        );
        for range in [1..1953, 1953..2001] {
            let mut bytes = BASE64.decode(keys[0].as_bytes())?;
            let old = BASE64.decode(original[3].as_bytes())?;
            bytes[range.clone()].copy_from_slice(&old[range]);
            handoff.keys[0] = BASE64.encode(&bytes);
            assert!(
                apply_candidate(&genesis, &[], 1, 1, Some(&handoff)).is_err(),
                "partial key reuse"
            );
        }
        Ok(())
    }
}
