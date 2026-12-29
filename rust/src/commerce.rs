//! Escrow-backed orders, liquidity shares, vesting and staged payments.
use super::*;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Positions {
    total: u64,
    balances: Balances,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(in crate::execution) struct Order {
    maker: String,
    symbol: String,
    side: String,
    oth: u64,
    token: u64,
    expires_at: u64,
    max_creator_fee_milli_pct: u64,
    height: u64,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(in crate::execution) struct Stream {
    id: String,
    from: String,
    to: String,
    amount: u64,
    reference: String,
    created_at: u64,
    symbol: String,
    starts_at: u64,
    cliff_at: u64,
    ends_at: u64,
    claimed: u64,
    last_claim_at: Option<u64>,
    last_claim: Option<String>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    id: String,
    at: u64,
    amount: u64,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(in crate::execution) struct Milestone {
    id: String,
    from: String,
    to: String,
    amount: u64,
    reference: String,
    created_at: u64,
    stages: u64,
    expires_at: u64,
    releases: Vec<Receipt>,
    refund: Option<Receipt>,
}
fn reference(s: &str) -> bool {
    label(s, 64) && s.trim() == s && !s.contains(['<', '>'])
}
fn bound(a: &Value, key: &str) -> Result<u64> {
    let n = positive(a, key)?;
    check(n <= SUPPLY, "Market limit outside range")?;
    Ok(n)
}
fn expiry(a: &Value, now: u64) -> Result<u64> {
    let end = deadline(a, "expiresAt", now)?;
    check(end - now <= 30 * DAY, "Market deadline exceeds 30 days")?;
    Ok(end)
}
impl Stream {
    fn vested(&self, at: u64) -> u64 {
        if at < self.cliff_at {
            0
        } else if at >= self.ends_at {
            self.amount
        } else {
            scaled(
                self.amount,
                at - self.starts_at,
                self.ends_at - self.starts_at,
            )
        }
    }
}
impl Pool {
    fn market_rate(&self, cap: u64) -> Result<u64> {
        let rate = if self.tiered {
            self.checked_rate(&json!({"maxCreatorFeeMilliPct":950}))?
        } else {
            self.checked_rate(&json!({}))?
        };
        check(
            rate <= cap && cap <= 5000,
            "Market creator fee exceeds signed maximum",
        )?;
        Ok(rate)
    }
}

impl State {
    pub(super) fn check_commerce(&self, total: &mut u64) -> Result<Balances> {
        let mut held = Balances::new();
        let mut ids = BTreeSet::new();
        let mut accept = |id: &str| is_id(id) && ids.insert(id.to_owned());
        for (id, s) in self.streams.iter().flatten() {
            let original = if s.symbol == "OTH" {
                self.issued
            } else {
                let t = self.tokens.get(&s.symbol).ok_or("Unknown vesting asset")?;
                t.initial_supply.unwrap_or(t.supply)
            };
            check(
                accept(id)
                    && s.id == *id
                    && self.accounts.contains_key(&s.from)
                    && valid_address(&s.to)
                    && s.from != s.to
                    && reference(&s.reference)
                    && (1..=original).contains(&s.amount)
                    && s.created_at <= self.timestamp
                    && s.created_at <= s.starts_at
                    && s.starts_at <= s.cliff_at
                    && s.cliff_at <= s.ends_at
                    && s.starts_at < s.ends_at
                    && s.ends_at - s.created_at <= 365 * DAY,
                "Invalid stream funding",
            )?;
            check(
                match (&s.last_claim, s.last_claim_at) {
                    (None, None) => s.claimed == 0,
                    (Some(key), Some(at)) => {
                        accept(key)
                            && s.claimed > 0
                            && at <= self.timestamp
                            && s.claimed == s.vested(at)
                            && self.accounts.contains_key(&s.to)
                    }
                    _ => false,
                },
                "Invalid stream receipt",
            )?;
            if s.symbol == "OTH" {
                add(total, s.amount - s.claimed)?;
            } else {
                accumulate(
                    held.entry(s.symbol.clone()).or_default(),
                    s.amount - s.claimed,
                )?;
            }
        }
        for (id, m) in self.milestones.iter().flatten() {
            check(
                accept(id)
                    && m.id == *id
                    && self.accounts.contains_key(&m.from)
                    && valid_address(&m.to)
                    && m.from != m.to
                    && reference(&m.reference)
                    && (1..=self.issued).contains(&m.amount)
                    && m.created_at <= self.timestamp
                    && m.expires_at > m.created_at
                    && m.expires_at - m.created_at <= 365 * DAY
                    && (1..=24).contains(&m.stages)
                    && m.stages <= m.amount
                    && m.releases.len() as u64 <= m.stages,
                "Invalid milestones",
            )?;
            let mut paid = 0;
            let mut last = m.created_at;
            for (i, r) in m.releases.iter().enumerate() {
                let due = scaled(m.amount, i as u64 + 1, m.stages);
                check(
                    accept(&r.id)
                        && r.amount == due - paid
                        && r.at >= last
                        && r.at < m.expires_at
                        && r.at <= self.timestamp
                        && self.accounts.contains_key(&m.to),
                    "Invalid stage receipt",
                )?;
                paid = due;
                last = r.at;
            }
            if let Some(r) = &m.refund {
                check(
                    accept(&r.id)
                        && r.amount > 0
                        && r.amount == m.amount - paid
                        && r.at >= m.expires_at
                        && r.at <= self.timestamp,
                    "Invalid milestone refund",
                )?;
            } else {
                add(total, m.amount - paid)?;
            }
        }
        for (id, o) in self.limit_orders.iter().flatten() {
            check(
                is_id(id)
                    && self.accounts.contains_key(&o.maker)
                    && self.pools.contains_key(&o.symbol)
                    && (1..=SUPPLY).contains(&o.oth)
                    && (1..=SUPPLY).contains(&o.token)
                    && o.max_creator_fee_milli_pct <= 5000
                    && (1..=self.height).contains(&o.height)
                    && (1..=self.timestamp + 30 * DAY).contains(&o.expires_at),
                "Invalid order escrow",
            )?;
            match o.side.as_str() {
                "buy" => add(total, o.oth)?,
                "sell" => accumulate(held.entry(o.symbol.clone()).or_default(), o.token)?,
                _ => return Err("Invalid order side".into()),
            }
        }
        for p in self.pools.values() {
            if let Some(pos) = &p.positions {
                let mut sum = 0;
                for (addr, n) in &pos.balances {
                    check(valid_address(addr), "Invalid liquidity owner")?;
                    accumulate(&mut sum, *n)?;
                }
                check(
                    pos.total == sum && pos.balances.get(&p.owner).is_some_and(|v| *v >= 1_000_000),
                    "Inconsistent pool positions",
                )?;
            }
        }
        Ok(held)
    }

    fn trade_route(&mut self, a: &Value, from: &str, id: &str, version: u8) -> Result<()> {
        fields(
            a,
            &[
                "symbol",
                "outputSymbol",
                "amount",
                "minBridge",
                "minOut",
                "expiresAt",
                "sellFeeCap",
                "buyFeeCap",
            ],
        )?;
        let first = string(a, "symbol")?;
        let second = string(a, "outputSymbol")?;
        let deadline = deadline(a, "expiresAt", self.timestamp)?;
        check(
            first != second && deadline - self.timestamp <= 3_600_000,
            "Invalid route or deadline",
        )?;
        let units = positive(a, "amount")?;
        let mut staged = json!({"type":"swap","symbol":first,"side":"sell","amount":units,"minOut":positive(a,"minBridge")?,"expiresAt":deadline});
        let mut buy = json!({"type":"swap","symbol":second,"side":"buy","minOut":positive(a,"minOut")?,"expiresAt":deadline});
        let mut bridge = 0;
        for (symbol, field, leg) in [
            (first, "sellFeeCap", &mut staged),
            (second, "buyFeeCap", &mut buy),
        ] {
            let p = self.pools.get(symbol).ok_or("Unknown route pool")?;
            let cap = number(a, field)?;
            let rate = p.market_rate(cap)?;
            if p.tiered {
                check(cap <= 950, "Invalid route ceiling")?;
                leg["maxCreatorFeeMilliPct"] = json!(cap);
            }
            if symbol == first {
                let net = u128::from(units) * 9970;
                let gross = (u128::from(p.oth) * net / (u128::from(p.token) * 10_000 + net)) as u64;
                bridge = gross - scaled(gross, rate, 100_000);
            }
        }
        // The intermediate amount is determined solely by the quote, even
        // if the sender also receives part of the creator fee.
        buy["amount"] = json!(bridge);
        self.asset_action("swap", &staged, from, id, version)?;
        self.asset_action("swap", &buy, from, id, version)
    }

    pub(in crate::execution) fn commerce_action(
        &mut self,
        kind: &str,
        a: &Value,
        from: &str,
        id: &str,
        version: u8,
    ) -> Result<()> {
        let now = self.timestamp;
        match kind {
            "swapRoute" => self.trade_route(a, from, id, version)?,
            "fundStream" | "fundMilestone" => {
                let to = address(a, "to")?;
                let amount = positive(a, "amount")?;
                let reference = string(a, "reference")?;
                check(
                    from != to && super::commerce::reference(reference),
                    "Invalid agreement",
                )?;
                if kind == "fundStream" {
                    fields(
                        a,
                        &[
                            "reference",
                            "to",
                            "symbol",
                            "amount",
                            "startsAt",
                            "cliffAt",
                            "endsAt",
                        ],
                    )?;
                    let symbol = string(a, "symbol")?;
                    let s = Stream {
                        id: id.into(),
                        from: from.into(),
                        to: to.into(),
                        amount,
                        reference: reference.into(),
                        created_at: now,
                        symbol: symbol.into(),
                        starts_at: number(a, "startsAt")?,
                        cliff_at: number(a, "cliffAt")?,
                        ends_at: deadline(a, "endsAt", now)?,
                        claimed: 0,
                        last_claim_at: None,
                        last_claim: None,
                    };
                    check(
                        now <= s.starts_at
                            && s.starts_at <= s.cliff_at
                            && s.cliff_at <= s.ends_at
                            && s.starts_at < s.ends_at,
                        "Invalid vesting period",
                    )?;
                    if symbol == "OTH" {
                        self.current(from)?.debit(amount)?;
                    } else {
                        self.tokens
                            .get_mut(symbol)
                            .ok_or("Unknown vesting asset")?
                            .debit(from, amount)?;
                    }
                    check(
                        self.streams
                            .get_or_insert_default()
                            .insert(id.into(), s)
                            .is_none(),
                        "Duplicate stream",
                    )?;
                } else {
                    fields(a, &["reference", "to", "amount", "stages", "expiresAt"])?;
                    let stages = positive(a, "stages")?;
                    check(stages <= 24 && stages <= amount, "Invalid stage count")?;
                    self.current(from)?.debit(amount)?;
                    let m = Milestone {
                        id: id.into(),
                        from: from.into(),
                        to: to.into(),
                        amount,
                        reference: reference.into(),
                        created_at: now,
                        stages,
                        expires_at: deadline(a, "expiresAt", now)?,
                        releases: vec![],
                        refund: None,
                    };
                    check(
                        self.milestones
                            .get_or_insert_default()
                            .insert(id.into(), m)
                            .is_none(),
                        "Duplicate milestone",
                    )?;
                }
            }
            "claimStream" => {
                fields(a, &["id"])?;
                let key = string(a, "id")?;
                let s = self
                    .streams
                    .as_mut()
                    .and_then(|m| m.get_mut(key))
                    .ok_or("Unknown stream")?;
                let earned = s.vested(now);
                check(
                    s.to == from && earned > s.claimed,
                    "Nothing vested for sender",
                )?;
                let due = earned - s.claimed;
                if s.symbol == "OTH" {
                    credit(&mut self.accounts, from, due, now)?;
                } else {
                    self.tokens
                        .get_mut(&s.symbol)
                        .ok_or("Unknown vesting asset")?
                        .deposit(from, due)?;
                }
                s.claimed = earned;
                s.last_claim_at = Some(now);
                s.last_claim = Some(id.into());
            }
            "releaseMilestone" | "refundMilestone" => {
                let key = string(a, "id")?;
                let m = self
                    .milestones
                    .as_mut()
                    .and_then(|m| m.get_mut(key))
                    .ok_or("Unknown milestone")?;
                let n = m.releases.len() as u64;
                check(
                    m.from == from && m.refund.is_none() && n < m.stages,
                    "Unauthorized or closed agreement",
                )?;
                let paid = scaled(m.amount, n, m.stages);
                if kind == "releaseMilestone" {
                    fields(a, &["id", "stage"])?;
                    check(
                        now < m.expires_at && number(a, "stage")? == n + 1,
                        "Deadline passed or stage out of order",
                    )?;
                    let amount = scaled(m.amount, n + 1, m.stages) - paid;
                    credit(&mut self.accounts, &m.to, amount, now)?;
                    m.releases.push(Receipt {
                        id: id.into(),
                        at: now,
                        amount,
                    });
                } else {
                    fields(a, &["id"])?;
                    check(now >= m.expires_at, "Milestone has not expired")?;
                    let amount = m.amount - paid;
                    credit(&mut self.accounts, from, amount, now)?;
                    m.refund = Some(Receipt {
                        id: id.into(),
                        at: now,
                        amount,
                    });
                }
            }
            "addLiquidity" | "removeLiquidity" => {
                fields(a, &["symbol", "shares", "oth", "token", "expiresAt"])?;
                expiry(a, now)?;
                let symbol = string(a, "symbol")?;
                let p = self.pools.get_mut(symbol).ok_or("Unknown pool")?;
                let t = self.tokens.get_mut(symbol).ok_or("Unknown asset")?;
                let pos = p.positions.get_or_insert_with(|| Positions {
                    total: 1_000_000,
                    balances: BTreeMap::from([(p.owner.clone(), 1_000_000)]),
                });
                let shares = positive(a, "shares")?;
                let deposit = kind == "addLiquidity";
                let quote = |reserve: u64| -> Result<u64> {
                    let n = u128::from(reserve) * u128::from(shares);
                    let d = u128::from(pos.total);
                    let q = u64::try_from(if deposit { n.div_ceil(d) } else { n / d })?;
                    check((1..=SUPPLY).contains(&q), "Position outside bounds")?;
                    Ok(q)
                };
                let (oth, token) = (quote(p.oth)?, quote(p.token)?);
                let balance = pos.balances.entry(from.into()).or_default();
                if deposit {
                    check(
                        oth <= bound(a, "oth")? && token <= bound(a, "token")?,
                        "Deposit exceeds limit",
                    )?;
                    self.accounts
                        .get_mut(from)
                        .ok_or("No liquidity provider")?
                        .debit(oth)?;
                    t.debit(from, token)?;
                    add(&mut p.oth, oth)?;
                    accumulate(&mut p.token, token)?;
                    accumulate(&mut pos.total, shares)?;
                    accumulate(balance, shares)?;
                } else {
                    check(
                        oth >= bound(a, "oth")? && token >= bound(a, "token")?,
                        "Withdrawal below minimum",
                    )?;
                    subtract(balance, shares)?;
                    subtract(&mut pos.total, shares)?;
                    check(
                        pos.total >= 1_000_000 && (p.owner != from || *balance >= 1_000_000),
                        "Initial liquidity is locked",
                    )?;
                    subtract(&mut p.oth, oth)?;
                    subtract(&mut p.token, token)?;
                    credit(&mut self.accounts, from, oth, now)?;
                    t.deposit(from, token)?;
                }
            }
            "placeOrder" => {
                fields(
                    a,
                    &[
                        "symbol",
                        "side",
                        "token",
                        "oth",
                        "expiresAt",
                        "maxCreatorFeeMilliPct",
                    ],
                )?;
                let symbol = string(a, "symbol")?;
                let side = string(a, "side")?;
                let cap = number(a, "maxCreatorFeeMilliPct")?;
                self.pools
                    .get(symbol)
                    .ok_or("Unknown market")?
                    .market_rate(cap)?;
                let token = bound(a, "token")?;
                let oth = bound(a, "oth")?;
                let t = self.tokens.get_mut(symbol).ok_or("No token")?;
                check(token <= t.supply, "Insufficient issued supply")?;
                match side {
                    "buy" => self.current(from)?.debit(oth)?,
                    "sell" => t.debit(from, token)?,
                    _ => return Err("Unsupported side".into()),
                }
                let order = Order {
                    maker: from.into(),
                    symbol: symbol.into(),
                    side: side.into(),
                    oth,
                    token,
                    expires_at: expiry(a, now)?,
                    max_creator_fee_milli_pct: cap,
                    height: self.height,
                };
                let book = self.limit_orders.get_or_insert_default();
                check(
                    book.len() < 4096 && book.insert(id.into(), order).is_none(),
                    "Order book full or duplicate",
                )?;
            }
            "fillOrder" | "cancelOrder" => {
                let key = string(a, "id")?;
                let order = self
                    .limit_orders
                    .as_mut()
                    .and_then(|m| m.remove(key))
                    .ok_or("Unknown order")?;
                self.current(&order.maker)?;
                let t = self
                    .tokens
                    .get_mut(&order.symbol)
                    .ok_or("Missing order token")?;
                let bid = order.side == "buy";
                if kind == "cancelOrder" {
                    fields(a, &["id"])?;
                    check(
                        order.maker == from || now >= order.expires_at,
                        "Only maker can cancel before expiry",
                    )?;
                    if bid {
                        credit(&mut self.accounts, &order.maker, order.oth, now)?;
                    } else {
                        t.deposit(&order.maker, order.token)?;
                    }
                } else {
                    fields(
                        a,
                        &[
                            "id",
                            "symbol",
                            "side",
                            "oth",
                            "token",
                            "maxCreatorFeeMilliPct",
                            "expiresAt",
                        ],
                    )?;
                    check(
                        from != order.maker
                            && expiry(a, now)? <= order.expires_at
                            && a["symbol"] == order.symbol
                            && a["side"] == order.side
                            && number(a, "oth")? == order.oth
                            && number(a, "token")? == order.token,
                        "Changed, expired or self-filled order",
                    )?;
                    let rate = self
                        .pools
                        .get(&order.symbol)
                        .ok_or("Unknown market")?
                        .market_rate(number(a, "maxCreatorFeeMilliPct")?)?;
                    check(
                        rate <= order.max_creator_fee_milli_pct,
                        "Creator fee exceeds maker cap",
                    )?;
                    let fee = scaled(order.oth, rate, 100_000);
                    if bid {
                        t.debit(from, order.token)?;
                    } else {
                        self.accounts
                            .get_mut(from)
                            .ok_or("Unknown buyer")?
                            .debit(order.oth)?;
                    }
                    t.deposit(if bid { &order.maker } else { from }, order.token)?;
                    credit(
                        &mut self.accounts,
                        if bid { from } else { &order.maker },
                        order.oth - fee,
                        now,
                    )?;
                    t.collect(
                        &mut self.accounts,
                        Fee {
                            height: self.height,
                            tx_id: id.into(),
                            amount: fee,
                            fee_milli_pct: rate,
                        },
                        now,
                    )?;
                }
            }
            _ => return Err("Unknown commerce instruction".into()),
        }
        Ok(())
    }
}
