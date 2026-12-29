//! Issued assets and the constant-product market. Money inside a pool,
// outstanding lock, or holder vault is counted once in the supply check.
use super::*;
#[path = "commerce.rs"]
pub(super) mod commerce;
#[path = "asset_profile.rs"]
mod profile;

type Balances = BTreeMap<String, u64>;
type Allowances = BTreeMap<String, BTreeMap<String, Allowance>>;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Nft {
    id: String,
    owner: String,
    creator: String,
    name: String,
    uri: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Pool {
    symbol: String,
    owner: String,
    oth: u64,
    token: u64,
    fee_bps: u64,
    creator_fee_bps: u64,
    tiered: bool,
    supply: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    positions: Option<commerce::Positions>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Allowance {
    revision: u64,
    limit: u64,
    remaining: u64,
    starts_at: u64,
    expires_at: u64,
    revoked: bool,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Lock {
    owner: String,
    amount: u64,
    created_at: u64,
    unlock_at: u64,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Fee {
    height: u64,
    tx_id: String,
    amount: u64,
    fee_milli_pct: u64,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Payout {
    height: u64,
    total: u64,
    recipients: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    tx_id: Option<String>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Token {
    symbol: String,
    name: String,
    owner: String,
    supply: u64,
    balances: Balances,
    profile: BTreeMap<String, String>,
    tiered: bool,
    creator_fee_bps: u64,
    fee_policy: Value,
    creator_fees: u64,
    fee_paid: Balances,
    fee_vault: u64,
    holder_snapshot: Balances,
    last_payout: Option<Payout>,
    last_fee: Option<Fee>,
    #[serde(skip_serializing_if = "Option::is_none")]
    initial_supply: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    burned: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    allowances: Option<Allowances>,
    #[serde(skip_serializing_if = "Option::is_none")]
    locks: Option<BTreeMap<String, Lock>>,
}
fn symbol_valid(s: &str) -> bool {
    s != "OTH"
        && (2..=12).contains(&s.len())
        && s.as_bytes()[0].is_ascii_uppercase()
        && s.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}
fn uri_valid(s: &str) -> bool {
    s.is_empty()
        || (s.len() <= 256
            && s.strip_prefix("https://")
                .or_else(|| s.strip_prefix("ipfs://"))
                .is_some_and(|v| {
                    v.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
                        && v.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b".:/_?&=%#~+-".contains(&b))
                }))
}
pub(super) fn positive(v: &Value, key: &str) -> Result<u64> {
    let n = number(v, key)?;
    check(n > 0, "Expected a positive amount")?;
    Ok(n)
}
fn scaled(a: u64, b: u64, denom: u64) -> u64 {
    (u128::from(a) * u128::from(b) / u128::from(denom)) as u64
}

fn policy<'a>(v: &'a Value, owner: &'a str) -> Result<Vec<(&'a str, u64)>> {
    let fields = v.as_object().ok_or("Invalid fee policy")?.len();
    match string(v, "mode")? {
        "creator" if fields == 1 => Ok(vec![(owner, 10_000)]),
        "holders" if fields == 1 => Ok(vec![]),
        "charity" => {
            let recipient = address(v, "charity")?;
            let named = v.get("name").is_some();
            check(
                recipient != owner && fields == 2 + usize::from(named),
                "Invalid charity",
            )?;
            if named {
                let name = string(v, "name")?;
                check(
                    label(name, 64) && !name.contains(['<', '>']),
                    "Invalid charity label",
                )?;
            }
            Ok(vec![(recipient, 10_000)])
        }
        "split" if fields == 2 => {
            let shares = v["shares"].as_array().ok_or("Missing fee split")?;
            check((2..=8).contains(&shares.len()), "Invalid split size")?;
            let mut seen = BTreeSet::new();
            let mut result = Vec::new();
            let mut sum = 0;
            for share in shares {
                let recipient = address(share, "address")?;
                let bps = positive(share, "bps")?;
                check(
                    bps <= 10_000
                        && share.as_object().is_some_and(|s| s.len() == 2)
                        && seen.insert(recipient),
                    "Invalid split share",
                )?;
                result.push((recipient, bps));
                sum += bps;
            }
            check(sum == 10_000, "Split must total 100%")?;
            Ok(result)
        }
        _ => Err("Unknown fee policy".into()),
    }
}

impl Allowance {
    fn revoke(&mut self) -> Result<()> {
        check(!self.revoked, "Already revoked")?;
        self.remaining = 0;
        self.revoked = true;
        accumulate(&mut self.revision, 1)
    }
}

impl Token {
    pub(super) fn debit(&mut self, owner: &str, n: u64) -> Result<()> {
        check(n > 0, "Expected positive quantity")?;
        subtract(self.balances.get_mut(owner).ok_or("No token balance")?, n)
    }
    pub(super) fn deposit(&mut self, to: &str, n: u64) -> Result<()> {
        check(valid_address(to) && n > 0, "Invalid token transfer")?;
        accumulate(self.balances.entry(to.into()).or_default(), n)
    }
    fn check_issued(
        &self,
        state: &State,
        pool: Option<&Pool>,
        symbol: &str,
        held: u64,
    ) -> Result<()> {
        let original = self.initial_supply.unwrap_or(self.supply);
        check(
            symbol_valid(symbol)
                && self.symbol == symbol
                && state.accounts.contains_key(&self.owner)
                && label(&self.name, 40)
                && !self.name.contains(['<', '>'])
                && (1..=MAX_SAFE).contains(&original)
                && self.supply <= original
                && match (self.initial_supply, self.burned) {
                    (None, None) => true,
                    (Some(_), Some(b)) => b > 0 && b == original - self.supply,
                    _ => false,
                },
            "Invalid token issuance or burn",
        )?;
        profile::validate(&self.profile)?;
        for (owner, panel) in self.allowances.iter().flatten() {
            check(
                state.accounts.contains_key(owner),
                "Missing allowance owner",
            )?;
            for (spender, r) in panel {
                check(
                    spender != owner
                        && valid_address(spender)
                        && (1..=MAX_SAFE).contains(&r.revision)
                        && (1..=original).contains(&r.limit)
                        && r.remaining <= r.limit
                        && (!r.revoked || r.remaining == 0)
                        && r.starts_at <= state.timestamp
                        && r.expires_at > r.starts_at
                        && r.expires_at - r.starts_at <= 365 * DAY,
                    "Invalid token allowance",
                )?;
            }
        }
        let mut supply = pool.map_or(0, |p| p.token);
        accumulate(&mut supply, held)?;
        for (id, l) in self.locks.iter().flatten() {
            check(
                is_id(id)
                    && state.accounts.contains_key(&l.owner)
                    && l.amount > 0
                    && l.created_at <= state.timestamp
                    && l.unlock_at > l.created_at
                    && l.unlock_at - l.created_at <= 365 * DAY,
                "Invalid token lock",
            )?;
            accumulate(&mut supply, l.amount)?;
        }
        for (id, amount) in &self.balances {
            check(valid_address(id), "Invalid holder")?;
            accumulate(&mut supply, *amount)?;
        }
        check(supply == self.supply, "Token supply mismatch")?;
        let shares = policy(&self.fee_policy, &self.owner)?;
        let holders = shares.is_empty();
        check(
            self.creator_fee_bps <= 500
                && (!self.tiered || self.creator_fee_bps == 0)
                && self.creator_fees <= MAX_SAFE
                && self.fee_vault <= self.creator_fees
                && (holders || (self.fee_vault == 0 && self.holder_snapshot.is_empty()))
                && (self.creator_fees == 0
                    || (pool.is_some() && (self.tiered || self.creator_fee_bps > 0))),
            "Invalid creator fee settings",
        )?;
        let mut weight = 0;
        for (addr, n) in &self.holder_snapshot {
            check(
                valid_address(addr) && addr != &state.treasury && *n > 0,
                "Invalid holder snapshot",
            )?;
            accumulate(&mut weight, *n)?;
        }
        let mut paid = 0;
        for (addr, n) in &self.fee_paid {
            check(
                state.accounts.contains_key(addr)
                    && *n > 0
                    && if holders {
                        addr != &state.treasury
                    } else {
                        shares.iter().any(|(a, _)| *a == addr)
                    },
                "Invalid recorded fee",
            )?;
            accumulate(&mut paid, *n)?;
        }
        check(
            weight <= original && paid == self.creator_fees - self.fee_vault,
            "Invalid fee accounting",
        )?;
        check(
            match &self.last_fee {
                None => self.creator_fees == 0,
                Some(f) => {
                    (1..=state.height).contains(&f.height)
                        && is_id(&f.tx_id)
                        && (1..=self.creator_fees).contains(&f.amount)
                        && if self.tiered {
                            f.fee_milli_pct <= 950
                        } else {
                            f.fee_milli_pct == self.creator_fee_bps * 10
                        }
                }
            },
            "Invalid last fee",
        )?;
        check(
            match &self.last_payout {
                None => paid == 0,
                Some(p) => {
                    (1..=state.height).contains(&p.height)
                        && (1..=paid).contains(&p.total)
                        && (1..=self.fee_paid.len()).contains(&p.recipients)
                        && if holders {
                            p.height.is_multiple_of(EPOCH) && p.tx_id.is_none()
                        } else {
                            self.last_fee.as_ref().is_some_and(|f| {
                                p.tx_id.as_ref() == Some(&f.tx_id)
                                    && p.height == f.height
                                    && p.total == f.amount
                            })
                        }
                }
            },
            "Invalid last payout",
        )
    }

    fn pay(
        &mut self,
        accounts: &mut BTreeMap<String, Account>,
        to: &str,
        n: u64,
        now: u64,
    ) -> Result<()> {
        accumulate(self.fee_paid.entry(to.into()).or_default(), n)?;
        credit(accounts, to, n, now)
    }

    fn collect(
        &mut self,
        accounts: &mut BTreeMap<String, Account>,
        fee: Fee,
        now: u64,
    ) -> Result<()> {
        if fee.amount == 0 {
            return Ok(());
        }
        accumulate(&mut self.creator_fees, fee.amount)?;
        let shares = policy(&self.fee_policy, &self.owner)?;
        if shares.is_empty() {
            add(&mut self.fee_vault, fee.amount)?;
        } else {
            let mut remainder = fee.amount;
            let mut parts = vec![];
            for (addr, share) in shares {
                let product = u128::from(fee.amount) * u128::from(share);
                let due = (product / 10_000) as u64;
                remainder -= due;
                parts.push((product % 10_000, addr.to_owned(), due));
            }
            // Stable sort preserves the signed order when remainders tie.
            parts.sort_by_key(|(r, _, _)| std::cmp::Reverse(*r));
            let mut recipients = 0;
            for (i, (_, addr, due)) in parts.into_iter().enumerate() {
                let units = due + u64::from((i as u64) < remainder);
                if units > 0 {
                    self.pay(accounts, &addr, units, now)?;
                    recipients += 1;
                }
            }
            self.last_payout = Some(Payout {
                height: fee.height,
                total: fee.amount,
                recipients,
                tx_id: Some(fee.tx_id.clone()),
            });
        }
        self.last_fee = Some(fee);
        Ok(())
    }
}

// Whole-OTH fully diluted value thresholds, shared with web/tiers.js.
const TIERS: &[(u128, u64)] = &[
    (420, 950),
    (1470, 900),
    (2460, 850),
    (3440, 800),
    (4420, 750),
    (9820, 700),
    (14740, 650),
    (19650, 600),
    (24560, 550),
    (29470, 500),
    (34380, 450),
    (39300, 400),
    (44210, 350),
    (49120, 300),
    (54030, 275),
    (58940, 250),
    (63860, 225),
    (68770, 200),
    (73681, 175),
    (78590, 150),
    (83500, 125),
    (88400, 100),
    (93330, 75),
    (98240, 50),
];

impl Pool {
    fn checked_rate(&self, a: &Value) -> Result<u64> {
        if !self.tiered {
            check(
                a.get("maxCreatorFeeMilliPct").is_none(),
                "No ceiling on fixed fee",
            )?;
            return Ok(self.creator_fee_bps * 10);
        }
        check(self.token > 0, "Empty pool")?;
        let fdv = u128::from(self.supply) * u128::from(self.oth)
            / (u128::from(self.token) * u128::from(UNITS_PER_OTH));
        let rate = TIERS
            .iter()
            .rev()
            .find(|(bound, _)| fdv >= *bound)
            .map_or(300, |(_, rate)| *rate);
        let cap = number(a, "maxCreatorFeeMilliPct")?;
        check(cap <= 950 && rate <= cap, "Creator fee exceeds ceiling")?;
        Ok(rate)
    }
}

impl State {
    pub(super) fn retire_allowances(&mut self, owner: &str) -> Result<()> {
        for t in self.tokens.values_mut() {
            if let Some(panel) = t.allowances.as_mut().and_then(|a| a.get_mut(owner)) {
                for r in panel.values_mut().filter(|r| !r.revoked) {
                    r.revoke()?;
                }
            }
        }
        Ok(())
    }
    pub(super) fn settle_holders(&mut self) -> Result<()> {
        if !self.height.is_multiple_of(EPOCH) {
            return Ok(());
        }
        for t in self
            .tokens
            .values_mut()
            .filter(|t| t.fee_policy["mode"] == "holders")
        {
            let mut weights = Vec::new();
            let mut sum = 0;
            let previous = std::mem::take(&mut t.holder_snapshot);
            for (addr, n) in &t.balances {
                if *n == 0 || addr == &self.treasury {
                    continue;
                }
                t.holder_snapshot.insert(addr.clone(), *n);
                let w = (*n).min(previous.get(addr).copied().unwrap_or_default());
                if w > 0 {
                    accumulate(&mut sum, w)?;
                    weights.push((addr.clone(), w));
                }
            }
            if sum == 0 || t.fee_vault == 0 {
                continue;
            }
            let mut total = 0;
            let mut recipients = 0;
            for (addr, w) in weights {
                let due = scaled(t.fee_vault, w, sum);
                if due > 0 {
                    t.pay(&mut self.accounts, &addr, due, self.timestamp)?;
                    add(&mut total, due)?;
                    recipients += 1;
                }
            }
            if total > 0 {
                subtract(&mut t.fee_vault, total)?;
                t.last_payout = Some(Payout {
                    height: self.height,
                    total,
                    recipients,
                    tx_id: None,
                });
            }
        }
        Ok(())
    }
    pub(super) fn check_assets(&self, total: &mut u64) -> Result<()> {
        let held = self.check_commerce(total)?;
        for (id, n) in &self.nfts {
            check(
                is_id(id)
                    && id == &n.id
                    && valid_address(&n.owner)
                    && self.accounts.contains_key(&n.creator)
                    && label(&n.name, 40)
                    && uri_valid(&n.uri),
                "Invalid collectible",
            )?;
        }
        for (symbol, p) in &self.pools {
            let t = self.tokens.get(symbol).ok_or("Missing pool token")?;
            check(
                p.symbol == *symbol
                    && p.owner == t.owner
                    && p.supply == t.supply
                    && p.oth > 0
                    && p.token > 0
                    && p.fee_bps == 30
                    && p.creator_fee_bps == t.creator_fee_bps
                    && p.tiered == t.tiered,
                "Pool inconsistent with issuance",
            )?;
            add(total, p.oth)?;
        }
        for (symbol, t) in &self.tokens {
            t.check_issued(
                self,
                self.pools.get(symbol),
                symbol,
                held.get(symbol).copied().unwrap_or_default(),
            )?;
            add(total, t.fee_vault)?;
        }
        Ok(())
    }

    pub(super) fn asset_action(
        &mut self,
        kind: &str,
        a: &Value,
        from: &str,
        id: &str,
        version: u8,
    ) -> Result<()> {
        let now = self.timestamp;
        if kind == "issueNft" {
            fields(a, &["name", "uri"])?;
            let uri = if a["uri"].is_null() {
                ""
            } else {
                string(a, "uri")?
            };
            let name = string(a, "name")?;
            check(label(name, 40) && uri_valid(uri), "Invalid collectible")?;
            self.nfts.insert(
                id.into(),
                Nft {
                    id: id.into(),
                    owner: from.into(),
                    creator: from.into(),
                    name: name.into(),
                    uri: uri.into(),
                },
            );
            return Ok(());
        }
        if kind == "transferNft" {
            fields(a, &["id", "to"])?;
            let n = self
                .nfts
                .get_mut(string(a, "id")?)
                .ok_or("Unknown collectible")?;
            let to = address(a, "to")?;
            check(
                n.owner == from && from != to,
                "Invalid collectible transfer",
            )?;
            n.owner = to.into();
            return Ok(());
        }
        let symbol = string(a, "symbol")?;
        if kind == "createToken" {
            fields(
                a,
                &[
                    "symbol",
                    "name",
                    "supply",
                    "profile",
                    "creatorFeeBps",
                    "tiered",
                    "feePolicy",
                ],
            )?;
            let name = string(a, "name")?;
            check(
                symbol_valid(symbol)
                    && !self.tokens.contains_key(symbol)
                    && label(name, 40)
                    && !name.contains(['<', '>']),
                "Invalid or duplicate issuance",
            )?;
            let supply = positive(a, "supply")?;
            let tiered = if a.get("tiered").is_some() {
                a["tiered"].as_bool().ok_or("Invalid fee mode")?
            } else {
                false
            };
            let creator_fee_bps = if a.get("creatorFeeBps").is_some() {
                number(a, "creatorFeeBps")?
            } else {
                0
            };
            check(
                creator_fee_bps <= 500 && (!tiered || creator_fee_bps == 0),
                "Invalid creator fee",
            )?;
            let fee_policy = a
                .get("feePolicy")
                .cloned()
                .unwrap_or_else(|| json!({"mode":"creator"}));
            policy(&fee_policy, from)?;
            let mut profile = a
                .get("profile")
                .map(BTreeMap::<String, String>::deserialize)
                .transpose()?
                .unwrap_or_default();
            profile::validate(&profile)?;
            profile.retain(|_, s| !s.is_empty());
            self.tokens.insert(
                symbol.into(),
                Token {
                    symbol: symbol.into(),
                    name: name.into(),
                    owner: from.into(),
                    supply,
                    balances: BTreeMap::from([(from.into(), supply)]),
                    profile,
                    tiered,
                    creator_fee_bps,
                    fee_policy,
                    creator_fees: 0,
                    fee_paid: Balances::new(),
                    fee_vault: 0,
                    holder_snapshot: Balances::new(),
                    last_payout: None,
                    last_fee: None,
                    initial_supply: None,
                    burned: None,
                    allowances: None,
                    locks: None,
                },
            );
            return Ok(());
        }
        if kind == "transferFromToken" {
            self.authorized(address(a, "owner")?, version)?;
        }
        let t = self.tokens.get_mut(symbol).ok_or("Unknown issued token")?;
        match kind {
            "sendToken" => {
                fields(a, &["symbol", "to", "amount"])?;
                let units = positive(a, "amount")?;
                let to = address(a, "to")?;
                check(to != from, "Self transfer")?;
                t.debit(from, units)?;
                t.deposit(to, units)?;
            }
            "approveToken" | "revokeToken" | "transferFromToken" => {
                let (owner, spender) = if kind == "transferFromToken" {
                    (address(a, "owner")?, from)
                } else {
                    (from, address(a, "spender")?)
                };
                let expected = number(a, "expected")?;
                let panel = t
                    .allowances
                    .get_or_insert_with(BTreeMap::new)
                    .entry(owner.into())
                    .or_default();
                check(
                    owner != spender && panel.get(spender).map_or(0, |r| r.revision) == expected,
                    "Stale or invalid token allowance",
                )?;
                if kind == "approveToken" {
                    fields(a, &["symbol", "spender", "amount", "expiresAt", "expected"])?;
                    let units = positive(a, "amount")?;
                    check(
                        units <= t.balances.get(owner).copied().unwrap_or_default(),
                        "Allowance exceeds balance",
                    )?;
                    panel.insert(
                        spender.into(),
                        Allowance {
                            revision: expected + 1,
                            limit: units,
                            remaining: units,
                            starts_at: now,
                            expires_at: deadline(a, "expiresAt", now)?,
                            revoked: false,
                        },
                    );
                } else {
                    let r = panel.get_mut(spender).ok_or("No allowance")?;
                    if kind == "revokeToken" {
                        fields(a, &["symbol", "spender", "expected"])?;
                        r.revoke()?;
                    } else {
                        fields(a, &["symbol", "owner", "to", "amount", "expected"])?;
                        let units = positive(a, "amount")?;
                        let to = address(a, "to")?;
                        check(
                            !r.revoked && r.expires_at > now && owner != to,
                            "Invalid authorized transfer",
                        )?;
                        subtract(&mut r.remaining, units)?;
                        accumulate(&mut r.revision, 1)?;
                        t.debit(owner, units)?;
                        t.deposit(to, units)?;
                    }
                }
            }
            "burnToken" => {
                fields(a, &["symbol", "amount"])?;
                let units = positive(a, "amount")?;
                t.debit(from, units)?;
                t.initial_supply.get_or_insert(t.supply);
                accumulate(t.burned.get_or_insert(0), units)?;
                subtract(&mut t.supply, units)?;
                if let Some(p) = self.pools.get_mut(symbol) {
                    p.supply = t.supply;
                }
            }
            "lockToken" => {
                fields(a, &["symbol", "amount", "unlockAt"])?;
                let amount = positive(a, "amount")?;
                t.debit(from, amount)?;
                let lock = Lock {
                    owner: from.into(),
                    amount,
                    created_at: now,
                    unlock_at: deadline(a, "unlockAt", now)?,
                };
                check(
                    t.locks
                        .get_or_insert_with(BTreeMap::new)
                        .insert(id.into(), lock)
                        .is_none(),
                    "Duplicate token lock",
                )?;
            }
            "unlockToken" => {
                fields(a, &["symbol", "id"])?;
                let lock = string(a, "id")?;
                let r = t
                    .locks
                    .as_mut()
                    .and_then(|m| m.remove(lock))
                    .ok_or("Unknown token lock")?;
                check(
                    r.owner == from && r.unlock_at <= now,
                    "Unauthorized or early release",
                )?;
                t.deposit(from, r.amount)?;
            }
            "createPool" => {
                fields(a, &["symbol", "oth", "token"])?;
                check(
                    t.owner == from && !self.pools.contains_key(symbol),
                    "Only issuer can create one pool",
                )?;
                let oth = positive(a, "oth")?;
                let token = positive(a, "token")?;
                self.accounts
                    .get_mut(from)
                    .ok_or("Missing issuer")?
                    .debit(oth)?;
                t.debit(from, token)?;
                self.pools.insert(
                    symbol.into(),
                    Pool {
                        symbol: symbol.into(),
                        owner: from.into(),
                        oth,
                        token,
                        fee_bps: 30,
                        creator_fee_bps: t.creator_fee_bps,
                        tiered: t.tiered,
                        supply: t.supply,
                        positions: None,
                    },
                );
            }
            "swap" => {
                fields(
                    a,
                    &[
                        "symbol",
                        "side",
                        "amount",
                        "minOut",
                        "expiresAt",
                        "maxCreatorFeeMilliPct",
                    ],
                )?;
                let pool = self.pools.get_mut(symbol).ok_or("Unknown market")?;
                let rate = pool.checked_rate(a)?;
                let units = positive(a, "amount")?;
                let buy = match string(a, "side")? {
                    "buy" => true,
                    "sell" => false,
                    _ => return Err("Invalid market side".into()),
                };
                let (reserve_in, reserve_out) = if buy {
                    (pool.oth, pool.token)
                } else {
                    (pool.token, pool.oth)
                };
                let pool_in = if buy {
                    units - scaled(units, rate, 100_000)
                } else {
                    units
                };
                let net = u128::from(pool_in) * 9970;
                let pool_out = (u128::from(reserve_out) * net
                    / (u128::from(reserve_in) * 10_000 + net))
                    as u64;
                let amount = if buy {
                    units - pool_in
                } else {
                    scaled(pool_out, rate, 100_000)
                };
                let out = if buy { pool_out } else { pool_out - amount };
                check(
                    number(a, "expiresAt")? > now && out >= positive(a, "minOut")?,
                    "Expired swap or insufficient output",
                )?;
                let acc = self.accounts.get_mut(from).ok_or("Missing trader")?;
                if buy {
                    acc.debit(units)?;
                    t.deposit(from, out)?;
                    add(&mut pool.oth, pool_in)?;
                    subtract(&mut pool.token, out)?;
                } else {
                    t.debit(from, units)?;
                    add(&mut acc.balance, out)?;
                    accumulate(&mut pool.token, units)?;
                    subtract(&mut pool.oth, pool_out)?;
                }
                t.collect(
                    &mut self.accounts,
                    Fee {
                        height: self.height,
                        tx_id: id.into(),
                        amount,
                        fee_milli_pct: rate,
                    },
                    now,
                )?;
            }
            _ => return Err("Unknown token action".into()),
        }
        Ok(())
    }
}
