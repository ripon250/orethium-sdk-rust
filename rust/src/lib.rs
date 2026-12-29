//! Local validator client and offline transfer signing. Amounts are integer micro-OTH.

#[cfg(feature = "node")]
pub mod cluster;
pub mod execution;
#[cfg(feature = "node")]
mod journal;
#[cfg(feature = "node")]
mod mesh;
pub mod miner;
#[cfg(feature = "node")]
pub mod node;
#[cfg(feature = "node")]
pub mod pool;
pub mod rpc;
mod transfer;
#[cfg(feature = "node")]
mod vault;
mod views;
pub mod wallet;
pub use transfer::{HybridSigningKey, next_transaction_sequence, sign_transfer, signing_address};
mod verify;
pub use verify::validator;
pub use verify::{Verification, authenticated_signer, verify_transaction};
mod protected;

use data_encoding::BASE32_NOPAD;
use serde::{Deserialize, de::DeserializeOwned};
use sha3::{Digest, Sha3_256};
use std::{collections::BTreeSet, error::Error, time::Duration};

pub const CHAIN_ID: &str = "orethium-local-1";
pub const DEFAULT_PORT: u16 = 19748;
pub const UNITS_PER_OTH: u64 = 1_000_000;
pub const SUPPLY: u64 = 1_000_000_000 * UNITS_PER_OTH;
pub const PREMINE: u64 = 200_000_000 * UNITS_PER_OTH;
pub const ERA_COUNT: u8 = 25;
pub const ERA_YEARS: u8 = 2;
pub const HALVING_SLOTS: u64 = 105_192;
pub const REWARD_SLOTS: u64 = ERA_COUNT as u64 * HALVING_SLOTS;
pub type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

// Each field starts with an uppercase letter. Digits never change parity.
fn mixed_base32(bytes: &[u8]) -> String {
    let mut uppercase = true;
    BASE32_NOPAD
        .encode(bytes)
        .chars()
        .map(|ch| {
            if !ch.is_ascii_alphabetic() {
                return ch;
            }
            let letter = if uppercase {
                ch
            } else {
                ch.to_ascii_lowercase()
            };
            uppercase = !uppercase;
            letter
        })
        .collect()
}

/// Validate the exact mixed-case OTH address, including its independent
/// six-character checksum. Never normalize account strings before signing.
pub fn valid_address(address: &str) -> bool {
    if !address.is_ascii()
        || address.len() != 61
        || !address.starts_with("OTH")
        || !address.bytes().any(|b| b.is_ascii_lowercase())
    {
        return false;
    }
    let (body, checksum) = address.split_at(55);
    let payload = &body[3..];
    // The decoder expects uppercase. Compare the canonical encoded result
    // against the original spelling before using the body in the checksum.
    let Ok(bytes) = BASE32_NOPAD.decode(payload.to_ascii_uppercase().as_bytes()) else {
        return false;
    };
    if bytes.len() != 32 || mixed_base32(&bytes) != payload {
        return false;
    }
    let digest = Sha3_256::new()
        .chain_update(b"OTH/v1/checksum\0")
        .chain_update(body)
        .finalize();
    &mixed_base32(&digest)[..6] == checksum
}

/// Parses unsigned decimal OTH at the local chain's six-decimal precision.
/// Rejects values outside the entire local supply. Never rounds fractions.
pub fn parse_oth(text: &str) -> Result<u64> {
    let (whole, fraction) = match text.split_once('.') {
        Some((_, "")) => return Err("Missing fractional digits".into()),
        Some(pair) => pair,
        None => (text, ""),
    };
    if whole.is_empty()
        || !whole.bytes().all(|b| b.is_ascii_digit())
        || !fraction.bytes().all(|b| b.is_ascii_digit())
        || fraction.len() > 6
    {
        return Err("Expected a nonnegative number with at most six decimal places".into());
    }
    let whole: u64 = whole.parse()?;
    if whole > SUPPLY / UNITS_PER_OTH {
        return Err("Amount exceeds the OTH supply".into());
    }
    let mut units = whole * UNITS_PER_OTH;
    if !fraction.is_empty() {
        units += fraction.parse::<u64>()? * 10_u64.pow(6 - fraction.len() as u32);
    }
    if units > SUPPLY {
        return Err("Amount exceeds the OTH supply".into());
    }
    Ok(units)
}

pub fn format_oth(units: u64) -> String {
    let whole = units / UNITS_PER_OTH;
    let fraction = units % UNITS_PER_OTH;
    if fraction == 0 {
        return whole.to_string();
    }
    format!("{whole}.{fraction:06}")
        .trim_end_matches('0')
        .to_owned()
}

#[derive(Debug, Deserialize)]
pub struct Validator {
    pub id: u8,
    pub height: u64,
    pub online: bool,
    pub identity: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub network: String,
    pub chain_id: String,
    #[serde(default = "devnet_profile")]
    pub profile: String,
    pub genesis: Option<String>,
    pub validator_count: Option<usize>,
    #[serde(default)]
    pub gateway: bool,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub validator_suite: Option<u8>,
    pub height: u64,
    pub tip: String,
    pub supply: u64,
    pub issued: u64,
    pub emission: Emission,
    pub decimals: u8,
    pub treasury: String,
    pub quorum: u8,
    pub validators: Vec<Validator>,
}

/// Projection at the supplied node time. A later block can change eligibility.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Emission {
    pub cap: u64,
    pub premine: u64,
    pub mineable: u64,
    pub issued: u64,
    pub mined: u64,
    pub remaining: u64,
    pub unlocked: u64,
    pub available: u64,
    pub reward: u64,
    pub nominal_reward: u64,
    pub era: u8,
    pub era_years: u8,
    pub slot: u64,
    pub slot_ms: u64,
    pub halving_slots: u64,
    pub started_at: u64,
    pub as_of: u64,
    pub ends_at: u64,
    pub next_unlock_at: Option<u64>,
    pub next_halving_at: Option<u64>,
    pub closed: bool,
    pub can_mine: bool,
}

// Cumulative budgets round down once. Multiplying a micro-OTH amount by
// the era weight or slot index requires wider intermediates than u64.
fn cumulative_budget(completed_eras: u8) -> u64 {
    let denominator = (1u128 << ERA_COUNT) - 1;
    let weight = denominator - ((1u128 << (ERA_COUNT - completed_eras)) - 1);
    (u128::from(SUPPLY - PREMINE) * weight / denominator) as u64
}

fn leap_year(year: u64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

// Unix timestamps here are nonnegative. Reduce to one Gregorian cycle,
// identify the original day of the year, then project each anniversary
// independently. An initial Feb 29 becomes Feb 28 only in common years.
fn era_boundaries(started_at: u64) -> [u64; ERA_COUNT as usize + 1] {
    const DAY: u64 = 86_400_000;
    const CYCLE: u64 = 146_097;
    let days = started_at / DAY;
    let mut year = 1970 + (days / CYCLE) * 400;
    let mut ordinal = days % CYCLE;
    let year_length = |y| 365 + u64::from(leap_year(y));
    while ordinal >= year_length(year) {
        ordinal -= year_length(year);
        year += 1;
    }
    let anchor_leap = u64::from(leap_year(year));
    let mut january = started_at - ordinal * DAY;
    let mut boundaries = [started_at; ERA_COUNT as usize + 1];
    for boundary in &mut boundaries[1..] {
        for _ in 0..ERA_YEARS {
            january += year_length(year) * DAY;
            year += 1;
        }
        let day = if ordinal < 59 {
            ordinal
        } else {
            ordinal - anchor_leap + u64::from(leap_year(year))
        };
        *boundary = january + day * DAY;
    }
    boundaries
}

impl Emission {
    /// Recompute the slot, release and reward at the supplied node time.
    /// A status projection is not a certificate for the time or the issuance.
    pub fn consistent(&self) -> bool {
        if self.cap != SUPPLY
            || self.premine != PREMINE
            || self.mineable != SUPPLY - PREMINE
            || self.mined > self.unlocked
            || self.unlocked > self.mineable
            || self.era_years != ERA_YEARS
            || self.halving_slots != HALVING_SLOTS
            || self.started_at > self.as_of
            || self.as_of > 9_007_199_254_740_991
            || self.ends_at > 8_640_000_000_000_000
            || self.closed != (self.as_of >= self.ends_at)
        {
            return false;
        }
        let boundaries = era_boundaries(self.started_at);
        if self.ends_at != boundaries[ERA_COUNT as usize] {
            return false;
        }
        let index = boundaries[1..]
            .partition_point(|end| *end <= self.as_of)
            .min(ERA_COUNT as usize - 1);
        let era = index as u8 + 1;
        let start = boundaries[index];
        let end = boundaries[index + 1];
        let duration = u128::from(end - start);
        let open = if self.closed {
            HALVING_SLOTS
        } else {
            1 + (u128::from(self.as_of - start) * u128::from(HALVING_SLOTS) / duration) as u64
        };
        let boundary =
            |k: u64| start + (u128::from(k) * duration).div_ceil(u128::from(HALVING_SLOTS)) as u64;
        let slot = index as u64 * HALVING_SLOTS + open;
        let prior = cumulative_budget(era - 1);
        let budget = cumulative_budget(era) - prior;
        let released =
            (u128::from(budget) * u128::from(open)).div_ceil(u128::from(HALVING_SLOTS)) as u64;
        if self.slot != slot
            || self.slot_ms != boundary(open) - boundary(open - 1)
            || self.era != era
            || self.unlocked != prior + released
            || self.next_unlock_at != (self.unlocked < self.mineable).then_some(boundary(open))
            || self.next_halving_at != (era < ERA_COUNT).then_some(end)
        {
            return false;
        }
        let available = if self.closed {
            0
        } else {
            self.unlocked - self.mined
        };
        let nominal = if self.closed {
            0
        } else {
            budget.div_ceil(HALVING_SLOTS)
        };
        self.issued == self.premine + self.mined
            && self.remaining == self.mineable - self.mined
            && self.available == available
            && self.nominal_reward == nominal
            && self.reward == nominal.min(available)
            && self.can_mine == (self.reward > 0)
    }
}

fn devnet_profile() -> String {
    "devnet".to_owned()
}

fn quorum_for(count: usize) -> Result<u8> {
    match count {
        4 => Ok(3),
        7 => Ok(5),
        _ => Err("Unknown committee size".into()),
    }
}

impl Status {
    /// The size of the enrolled committee, independent of connected peers.
    pub fn seats(&self) -> usize {
        self.validator_count.unwrap_or(self.validators.len())
    }

    fn check_committee(&self) -> Result<()> {
        let count = self.seats();
        let delegated = self.gateway || self.read_only;
        if self.quorum != quorum_for(count)?
            || self
                .genesis
                .as_deref()
                .is_some_and(|hash| !valid_hash(hash) || (self.height == 0 && hash != self.tip))
            || ((delegated || count == 7)
                && (self.genesis.is_none() || self.validator_count.is_none()))
            || match self.profile.as_str() {
                "devnet" => count != 4 || !matches!(self.validator_suite, None | Some(0 | 3 | 4)),
                "testnet" => count != 7 || self.validator_suite != Some(4),
                _ => true,
            }
        {
            return Err("Inconsistent committee profile, quorum, genesis or suite".into());
        }
        // A gateway or reader advertises the committee size, but may not
        // observe individual validators. Never infer votes from its providers.
        if delegated && self.validators.is_empty() {
            return Ok(());
        }
        let mut ids = BTreeSet::new();
        let mut identities = BTreeSet::new();
        if self.validators.len() != count
            || self.validators.iter().any(|v| {
                !(1..=count).contains(&usize::from(v.id))
                    || !ids.insert(v.id)
                    || !valid_hash(&v.identity)
                    || !identities.insert(&v.identity)
            })
        {
            return Err("Inconsistent validator roster".into());
        }
        Ok(())
    }

    /// Only counts reported validator rows. An empty roster means unknown readiness.
    pub fn ready_validators(&self) -> usize {
        self.validators
            .iter()
            .filter(|v| v.online && v.height == self.height)
            .count()
    }
}

#[derive(Deserialize)]
pub struct Account {
    #[serde(default)]
    pub rewards: u64,
    #[serde(default)]
    pub mined: u64,
    pub address: String,
    pub balance: u64,
    pub staked: u64,
    pub nonce: u64,
}

// An accidental debug log should not correlate a queried address with its holdings.
impl std::fmt::Debug for Account {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Account { details hidden }")
    }
}

pub struct Client {
    port: u16,
    agent: ureq::Agent,
}

impl Default for Client {
    fn default() -> Self {
        Self::new(DEFAULT_PORT)
    }
}

impl Client {
    /// The endpoint is restricted to IPv4 loopback. Redirects and proxies are disabled.
    pub fn new(port: u16) -> Self {
        Self::with_timeout(port, Duration::from_secs(10))
    }

    fn with_timeout(port: u16, timeout: Duration) -> Self {
        let agent = ureq::Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .timeout_global(Some(timeout))
            .build()
            .new_agent();
        Self { port, agent }
    }

    fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        let url = format!("http://127.0.0.1:{}/api/{}", self.port, path);
        let mut reply = self
            .agent
            .get(url)
            .header("Accept", "application/json")
            .call()?;
        if reply.status() != 200 {
            return Err(format!(
                "Unexpected response from the local node: {}",
                reply.status()
            )
            .into());
        }
        // A staged 32-part payout can include 31 * 2,048 recipients on the
        // sender's account before the final part settles. Keep other RPCs at
        // 4 MiB, and allow up to 8 MiB for the bounded account query.
        let limit = if path.starts_with("account/") { 8 } else { 4 };
        let body = reply
            .body_mut()
            .with_config()
            .limit(limit * 1024 * 1024)
            .read_to_vec()?;
        Ok(serde_json::from_slice(&body)?)
    }

    pub fn status(&self) -> Result<Status> {
        let s: Status = self.get("status")?;
        s.check_committee()?;
        if !valid_hash(&s.network)
            || s.chain_id != CHAIN_ID
            || s.height > 9_007_199_254_740_991
            || s.supply != SUPPLY
            || s.issued != s.emission.issued
            || !s.emission.consistent()
            || s.decimals != 6
            || !valid_address(&s.treasury)
            || !valid_hash(&s.tip)
        {
            return Err("Unexpected chain parameters".into());
        }
        Ok(s)
    }

    /// The local node reports zeros for an unused valid address.
    pub fn account(&self, address: &str) -> Result<Account> {
        if !valid_address(address) {
            return Err("Invalid OTH address or checksum".into());
        }
        let account: Account = self.get(&format!("account/{address}"))?;
        if account.address != address
            || account.nonce > 9_007_199_254_740_991
            || account.mined > SUPPLY - PREMINE
            || account.rewards > 50_000_000 * UNITS_PER_OTH
            || account
                .balance
                .checked_add(account.staked)
                .is_none_or(|sum| sum > SUPPLY)
        {
            return Err("Inconsistent account response".into());
        }
        Ok(account)
    }
}

fn valid_hash(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_reads_accept_a_large_pending_plan_but_remain_bounded() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        let address = "OTHXpOqJe6KmCb6CbJi2T4qOxQiMoT277eF3x4AwF6tWcRnDyFuNpQaKq3Y6d";
        let row = format!(r#"{{"to":"{address}","amount":1}}"#);
        let test = |rows: usize| {
            let body = format!(
                r#"{{"address":"{address}","nonce":31,"balance":100000,"staked":0,"pendingBatch":{{"items":[{}]}}}}"#,
                vec![row.as_str(); rows].join(",")
            );
            assert!(body.len() > 4 * 1024 * 1024);
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = std::thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                socket
                    .set_write_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut request = [0; 4096];
                let read = socket.read(&mut request).unwrap();
                assert!(read > 0);
                // An oversized response can be rejected before the last write.
                let _ = write!(
                    socket,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
            });
            let result = Client::new(port).account(address);
            server.join().unwrap();
            result
        };
        assert_eq!(test(31 * 2048).unwrap().nonce, 31);
        assert!(test(60 * 2048).is_err());
    }

    fn first_slot() -> Emission {
        Emission {
            cap: SUPPLY,
            premine: PREMINE,
            mineable: SUPPLY - PREMINE,
            issued: PREMINE,
            mined: 0,
            remaining: SUPPLY - PREMINE,
            unlocked: 3_802_570_652,
            available: 3_802_570_652,
            reward: 3_802_570_652,
            nominal_reward: 3_802_570_652,
            era: 1,
            era_years: 2,
            slot: 1,
            slot_ms: 599_590,
            halving_slots: 105_192,
            started_at: 5,
            as_of: 599_594,
            ends_at: 1_577_836_800_005,
            next_unlock_at: Some(599_595),
            next_halving_at: Some(63_072_000_005),
            closed: false,
            can_mine: true,
        }
    }

    fn gateway_status() -> Status {
        Status {
            network: "1".repeat(64),
            chain_id: CHAIN_ID.to_owned(),
            profile: "testnet".to_owned(),
            genesis: Some("2".repeat(64)),
            validator_count: Some(7),
            validator_suite: Some(4),
            gateway: true,
            read_only: false,
            height: 0,
            tip: "2".repeat(64),
            supply: SUPPLY,
            issued: PREMINE,
            emission: first_slot(),
            decimals: 6,
            treasury: "OTHXpOqJe6KmCb6CbJi2T4qOxQiMoT277eF3x4AwF6tWcRnDyFuNpQaKq3Y6d".to_owned(),
            quorum: 5,
            validators: vec![],
        }
    }

    #[test]
    fn gateways_must_advertise_a_complete_profile_and_correct_threshold() {
        let s = gateway_status();
        s.check_committee().unwrap();
        assert_eq!(s.seats(), 7);
        let changes: &[fn(&mut Status)] = &[
            |s| s.genesis = None,
            |s| s.genesis = Some("0".repeat(64)),
            |s| s.gateway = false,
            |s| s.validator_suite = Some(3),
            |s| s.validator_count = Some(6),
            |s| s.validator_count = None,
            |s| s.profile = "devnet".to_owned(),
            |s| s.quorum = 4,
        ];
        for change in changes {
            let mut changed = gateway_status();
            change(&mut changed);
            assert!(changed.check_committee().is_err());
        }
        let mut reader = gateway_status();
        reader.read_only = true;
        reader.gateway = false;
        reader.check_committee().unwrap();
        reader.profile = "devnet".to_owned();
        reader.validator_count = Some(4);
        reader.quorum = 3;
        reader.check_committee().unwrap();
    }

    #[test]
    fn validator_readiness_does_not_change_committee_size_or_quorum() {
        let mut s = gateway_status();
        s.validators = (1..=7)
            .map(|id| Validator {
                id,
                height: 0,
                online: id <= 4,
                identity: format!("{id:064x}"),
            })
            .collect();
        s.check_committee().unwrap();
        assert_eq!(s.ready_validators(), 4);
        assert_eq!(s.quorum, 5);
        s.validators[6].id = 1;
        assert!(s.check_committee().is_err());
        s.validators.pop();
        assert!(s.check_committee().is_err());
        s.validators.truncate(4);
        s.gateway = false;
        s.validator_count = None;
        s.profile = "devnet".to_owned();
        s.quorum = 3;
        s.check_committee().unwrap();
        s.validators[3].identity = s.validators[0].identity.clone();
        assert!(s.check_committee().is_err());
    }

    #[test]
    fn leap_day_anniversaries_preserve_the_original_anchor() {
        // 2028-02-29 14:25:03.700 UTC, then 2030, 2032 and 2078.
        let dates = era_boundaries(1_835_447_103_700);
        assert_eq!(dates[1], 1_898_519_103_700);
        assert_eq!(dates[2], 1_961_677_503_700);
        assert_eq!(dates[25], 3_413_283_903_700);
        // 2096-02-29 12:00:30.123 UTC through the common year 2100.
        let century = era_boundaries(3_981_355_230_123);
        assert_eq!(century[1], 4_044_427_230_123);
        assert_eq!(century[2], 4_107_499_230_123);
        assert_eq!(century[4], 4_233_729_630_123);
        // March 1 stays March 1 in a leap year.
        assert_eq!(era_boundaries(59 * 86_400_000)[1], 790 * 86_400_000);
    }

    #[test]
    fn slot_status_rejects_bad_calendar_fields_and_overflows() {
        assert!(first_slot().consistent());
        let changes: &[fn(&mut Emission)] = &[
            |m| m.as_of += 1,
            |m| m.as_of = 4,
            |m| m.started_at = u64::MAX,
            |m| m.as_of = u64::MAX,
            |m| m.ends_at = u64::MAX,
            |m| m.era = 0,
            |m| m.era = u8::MAX,
            |m| m.era_years = 4,
            |m| m.halving_slots = 0,
            |m| m.slot_ms = 0,
            |m| m.slot = u64::MAX,
            |m| m.next_unlock_at = None,
            |m| m.next_halving_at = Some(63_072_000_006),
            |m| m.nominal_reward = 16_777_216,
            |m| m.unlocked += 1,
        ];
        for change in changes {
            let mut m = first_slot();
            change(&mut m);
            assert!(!m.consistent());
        }
    }

    #[test]
    fn exhausted_budget_and_carried_funds_use_the_current_era() {
        let mut m = first_slot();
        m.issued += m.unlocked;
        m.mined = m.unlocked;
        m.remaining -= m.unlocked;
        m.available = 0;
        m.reward = 0;
        m.can_mine = false;
        assert!(m.consistent());
        // First slot in the second era, with all prior releases unclaimed.
        let mut m = first_slot();
        m.as_of = 63_072_000_005;
        m.slot = 105_193;
        m.slot_ms = 600_411;
        m.era = 2;
        m.next_unlock_at = Some(63_072_600_416);
        m.next_halving_at = Some(126_230_400_005);
        m.nominal_reward = 1_901_285_326;
        m.reward = m.nominal_reward;
        m.unlocked = 400_000_011_920_929 + m.reward;
        m.available = m.unlocked;
        assert!(m.consistent());
        m.reward = 3_802_570_652;
        assert!(!m.consistent());
    }

    #[test]
    fn final_mining_unit_and_cutoff() {
        let mut m = Emission {
            cap: SUPPLY,
            premine: PREMINE,
            mineable: SUPPLY - PREMINE,
            issued: SUPPLY - 1,
            mined: SUPPLY - PREMINE - 1,
            remaining: 1,
            unlocked: SUPPLY - PREMINE,
            available: 1,
            reward: 1,
            nominal_reward: 227,
            era: 25,
            era_years: 2,
            slot: 2_629_800,
            slot_ms: 599_589,
            halving_slots: 105_192,
            started_at: 5,
            as_of: 1_577_836_800_004,
            ends_at: 1_577_836_800_005,
            next_unlock_at: None,
            next_halving_at: None,
            closed: false,
            can_mine: true,
        };
        assert!(m.consistent());
        m.closed = true;
        assert!(!m.consistent());
        m.available = 0;
        m.reward = 0;
        m.nominal_reward = 0;
        m.can_mine = false;
        assert!(!m.consistent());
        m.as_of = m.ends_at;
        assert!(m.consistent());
        m.mined = u64::MAX;
        assert!(!m.consistent());
    }

    #[test]
    fn exact_amounts() {
        for (text, units) in [
            ("0", 0),
            ("0.000001", 1),
            ("0.5", 500_000),
            ("1.00009", 1_000_090),
            ("999999999.999999", SUPPLY - 1),
            ("1000000000", SUPPLY),
        ] {
            assert_eq!(parse_oth(text).unwrap(), units);
            assert_eq!(format_oth(units), text);
        }
        assert_eq!(parse_oth("0001.020000").unwrap(), 1_020_000);
    }

    #[test]
    fn refuses_rounded_negative_or_excess_amounts() {
        for text in [
            "",
            " ",
            "1 ",
            "+0",
            "1.",
            ".3",
            "1.2.3",
            "1e3",
            "1,000",
            "-0.1",
            "0.0000001",
            "1000000000.000001",
            "999999999999999999999999999999",
        ] {
            assert!(parse_oth(text).is_err(), "{text}");
        }
    }

    #[test]
    fn accepts_node_address_and_rejects_typos() {
        let address = "OTHXpOqJe6KmCb6CbJi2T4qOxQiMoT277eF3x4AwF6tWcRnDyFuNpQaKq3Y6d";
        assert!(valid_address(address));
        assert!(!valid_address(&address.to_ascii_lowercase()));
        assert!(!valid_address(&address.to_ascii_uppercase()));
        assert!(!valid_address(&address.replace("Kq3Y6d", "Kq3Y6e")));
        assert!(!valid_address(&address.replace("XpO", "Xp0")));
        assert!(!valid_address(&address.replace("XpO", "Xé")));
        assert!(!valid_address(&address[1..]));
        for (i, ch) in address.bytes().enumerate() {
            if ch.is_ascii_alphabetic() {
                let mut changed = address.as_bytes().to_vec();
                changed[i] ^= 0x20;
                assert!(
                    !valid_address(std::str::from_utf8(&changed).unwrap()),
                    "case changed at {i}"
                );
            }
        }
    }

    #[test]
    fn digits_do_not_toggle_and_checksum_restarts_in_uppercase() {
        // An odd count of letters in the payload forces an independent restart.
        let odd = format!("OTH2{}AMsB6dC", "Aa".repeat(25));
        let digits = format!("OTH27{}2Vp6Qp", "Aa".repeat(25));
        assert!(valid_address(&odd));
        assert!(valid_address(&digits));
        assert!(!valid_address(&odd.replace("MsB6dC", "mSb6Dc")));
        assert!(!valid_address(&digits.replace("2Vp6Qp", "2vP6qP")));

        // Reject an incorrectly cased body even when its checksum was
        // recomputed over that exact body and independently cased correctly.
        let wrong = format!("OTH27{}BkClZj", "A".repeat(50));
        assert!(!valid_address(&wrong));

        // The wire format requires both letter cases even when most symbols are digits.
        let no_lowercase = format!("OTH{}2537A35346J", "2".repeat(47));
        assert!(!valid_address(&no_lowercase));
    }
}
