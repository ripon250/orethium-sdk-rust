//! Account policies, transfers authorized by third parties and governance.
//! Transaction authentication is complete before these transitions run.
//! Delegated debits still enforce the owner's enrolled signature policy.
use super::*;
#[path = "shield.rs"]
pub(super) mod shield;
use crate::protected::SafeKeys;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Grant {
    id: String,
    owner: String,
    agent: String,
    to: String,
    limit: u64,
    spent: u64,
    starts_at: u64,
    period_ms: u64,
    period: u64,
    total_spent: u64,
    expires_at: u64,
    revoked: bool,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Sponsorship {
    id: String,
    sponsor: String,
    beneficiary: String,
    limit: u64,
    spent: u64,
    expires_at: u64,
    revoked: bool,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Proposal {
    id: String,
    title: String,
    author: String,
    yes: u64,
    no: u64,
    votes: BTreeMap<String, bool>,
    ends_at: u64,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Vault {
    id: String,
    creator: String,
    members: Vec<String>,
    threshold: usize,
    balance: u64,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Instruction {
    id: String,
    vault: String,
    proposer: String,
    to: String,
    amount: u64,
    approvals: Vec<String>,
    signers: Vec<String>,
    expires_at: u64,
    status: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Safe {
    id: String,
    owner: String,
    key: String,
    amount: u64,
    balance: u64,
    created_at: u64,
}
#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Recovery {
    new_key: String,
    approvals: Vec<String>,
    ballots: BTreeMap<String, String>,
    ready_at: Option<u64>,
}

// Group in enrollment order. Equal-sized groups keep the first guardian's
// choice. A guardian may change their ballot until someone reaches quorum.
fn tally(a: &Account, ballots: BTreeMap<String, String>, now: u64) -> Option<Recovery> {
    if a.guardians.len() < a.threshold as usize {
        return None;
    }
    let mut groups: Vec<(String, Vec<String>)> = vec![];
    for id in &a.guardians {
        if let Some(key) = ballots.get(id) {
            if let Some((_, ids)) = groups.iter_mut().find(|(k, _)| k == key) {
                ids.push(id.clone());
            } else {
                groups.push((key.clone(), vec![id.clone()]));
            }
        }
    }
    groups.sort_by_key(|(_, ids)| std::cmp::Reverse(ids.len()));
    let (new_key, approvals) = groups.into_iter().next()?;
    let previous = a
        .recovery
        .as_ref()
        .filter(|r| r.new_key == new_key)
        .and_then(|r| r.ready_at);
    let ready_at =
        (approvals.len() >= a.threshold as usize).then_some(previous.unwrap_or(now + DAY));
    Some(Recovery {
        new_key,
        approvals,
        ballots,
        ready_at,
    })
}

fn unique(list: &[String]) -> bool {
    list.iter().all(|a| valid_address(a))
        && list.iter().collect::<BTreeSet<_>>().len() == list.len()
}
fn members(a: &Value, key: &str) -> Result<Vec<String>> {
    let list = Vec::<String>::deserialize(&a[key])?;
    check(
        list.len() <= 8 && unique(&list),
        "Invalid or repeated member",
    )?;
    Ok(list)
}

impl State {
    /// Controllers are keys, never recursive account references.
    pub(super) fn controller<'a>(&'a self, owner: &'a str) -> &'a str {
        self.accounts
            .get(owner)
            .and_then(|a| a.controller.as_deref())
            .unwrap_or(owner)
    }
    pub(super) fn authorized(&self, owner: &str, version: u8) -> Result<()> {
        let account = self.accounts.get(owner).ok_or("Unknown owner")?;
        check(
            matches!(version, 3 | 4) && (account.require_fast.is_none() || version == 4),
            "Owner requires stronger hybrid policy",
        )
    }
    pub(super) fn current(&mut self, id: &str) -> Result<&mut Account> {
        let acc = self.accounts.get_mut(id).ok_or("Missing account")?;
        acc.touch(self.timestamp);
        Ok(acc)
    }
    fn independent(&self, owner: &str, list: &[String]) -> bool {
        let current = self.controller(owner);
        let mut seen = BTreeSet::new();
        list.iter().all(|id| {
            let key = self.controller(id);
            id != owner
                && id != current
                && key != owner
                && key != current
                && seen.insert(key)
                && self
                    .accounts
                    .get(owner)
                    .is_none_or(|a| a.backup() != Some(id.as_str()) && a.backup() != Some(key))
        })
    }
    fn guardian_key(&self, owner: &Account, key: &str) -> bool {
        owner
            .guardians
            .iter()
            .any(|id| id == key || self.controller(id) == key)
    }
    pub(super) fn refresh_grants(&mut self) {
        for g in self
            .grants
            .values_mut()
            .filter(|g| !g.revoked && g.period_ms > 0)
        {
            let period = (self.timestamp.min(g.expires_at - 1) - g.starts_at) / g.period_ms;
            if period != g.period {
                g.spent = 0;
                g.period = period;
            }
        }
    }
    pub(super) fn check_accounts(&self, total: &mut u64) -> Result<()> {
        for (addr, a) in &self.accounts {
            check(
                a.controller
                    .as_ref()
                    .is_none_or(|key| valid_address(key) && a.rotation.is_some() && a.nonce > 0)
                    && a.guardians.len() <= 8
                    && unique(&a.guardians)
                    && self.independent(addr, &a.guardians)
                    && ((a.threshold == 0 && a.guardians.is_empty())
                        || (2..=8).contains(&a.threshold)),
                "Invalid controller or guardian policy",
            )?;
            if let Some(p) = a.rotation.as_ref().filter(|p| !p.is_null()) {
                check(
                    p.as_object().is_some_and(|o| o.len() == 2)
                        && address(p, "newKey")? != self.controller(addr)
                        && (1..=self.timestamp + DAY).contains(&number(p, "expiresAt")?),
                    "Invalid rotation request",
                )?;
            }
            if let Some(r) = &a.recovery {
                check(
                    r.ballots
                        .iter()
                        .all(|(k, v)| a.guardians.contains(k) && valid_address(v))
                        && r.ready_at
                            .is_none_or(|t| t > 0 && t <= self.timestamp + DAY)
                        && tally(a, r.ballots.clone(), self.timestamp).as_ref() == Some(r),
                    "Invalid recovery ballot",
                )?;
            }
        }
        for (id, s) in self.safes.iter().flatten() {
            check(
                is_id(id)
                    && id == &s.id
                    && self.accounts.contains_key(&s.owner)
                    && valid_hash(&s.key)
                    && (1..=self.issued).contains(&s.amount)
                    && s.balance <= s.amount
                    && s.created_at <= self.timestamp,
                "Invalid savings deposit",
            )?;
            add(total, s.balance)?;
        }
        for (id, v) in &self.multisigs {
            check(
                is_id(id)
                    && id == &v.id
                    && (2..=8).contains(&v.members.len())
                    && unique(&v.members)
                    && v.members.contains(&v.creator)
                    && self.accounts.contains_key(&v.creator)
                    && (2..=v.members.len()).contains(&v.threshold),
                "Invalid multisignature vault",
            )?;
            add(total, v.balance)?;
        }
        for (id, p) in &self.payments {
            let v = self
                .multisigs
                .get(&p.vault)
                .ok_or("Missing payment vault")?;
            check(
                is_id(id)
                    && id == &p.id
                    && p.approvals.first() == Some(&p.proposer)
                    && valid_address(&p.to)
                    && (1..=SUPPLY).contains(&p.amount)
                    && unique(&p.approvals)
                    && unique(&p.signers)
                    && p.approvals.len() == p.signers.len()
                    && p.approvals.iter().all(|m| v.members.contains(m))
                    && (1..=self.timestamp + 7 * DAY).contains(&p.expires_at)
                    && match p.status.as_str() {
                        "executed" => p.approvals.len() == v.threshold,
                        "pending" | "cancelled" => p.approvals.len() < v.threshold,
                        _ => false,
                    },
                "Invalid vault payment",
            )?;
        }
        for (id, p) in &self.proposals {
            let yes = p.votes.values().filter(|v| **v).count() as u64;
            check(
                is_id(id)
                    && id == &p.id
                    && self.accounts.contains_key(&p.author)
                    && label(&p.title, 100)
                    && (1..=self.timestamp + 7 * DAY).contains(&p.ends_at)
                    && p.votes.keys().all(|id| self.accounts.contains_key(id))
                    && p.yes == yes
                    && p.no == p.votes.len() as u64 - yes,
                "Invalid proposal tally",
            )?;
        }
        for (id, g) in &self.grants {
            check(
                is_id(id)
                    && id == &g.id
                    && self.accounts.contains_key(&g.owner)
                    && valid_address(&g.agent)
                    && valid_address(&g.to)
                    && g.agent != g.owner
                    && g.to != g.owner
                    && (1..=SUPPLY).contains(&g.limit)
                    && g.spent <= g.limit
                    && g.total_spent >= g.spent
                    && g.total_spent <= MAX_SAFE
                    && g.starts_at <= self.timestamp
                    && g.expires_at > g.starts_at
                    && g.expires_at - g.starts_at <= 365 * DAY
                    && g.period_ms <= 365 * DAY
                    && g.period <= MAX_SAFE
                    && (g.revoked
                        || g.period
                            == (self.timestamp.min(g.expires_at - 1) - g.starts_at)
                                .checked_div(g.period_ms)
                                .unwrap_or(0)),
                "Invalid agent grant",
            )?;
        }
        let mut paid = 0;
        for (id, s) in &self.sponsorships {
            check(
                is_id(id)
                    && id == &s.id
                    && self.accounts.contains_key(&s.sponsor)
                    && s.sponsor != self.treasury
                    && valid_address(&s.beneficiary)
                    && s.sponsor != s.beneficiary
                    && (self.economy.fee..=SUPPLY).contains(&s.limit)
                    && s.spent <= s.limit
                    && s.spent.is_multiple_of(self.economy.fee)
                    && (1..=self.timestamp + 365 * DAY).contains(&s.expires_at),
                "Invalid sponsorship",
            )?;
            accumulate(&mut paid, s.spent)?;
        }
        check(paid == self.economy.fees, "Inconsistent relay fees")
    }

    fn change_controller(&mut self, owner: &str, replacement: &str, version: u8) -> Result<()> {
        self.authorized(owner, version)?;
        check(
            !self.guardian_key(&self.accounts[owner], replacement),
            "Guardian cannot become controller",
        )?;
        let a = self.current(owner)?;
        a.controller = Some(replacement.into());
        a.require_hybrid = Some(true);
        if version == 4 {
            a.require_fast = Some(true);
        }
        a.recovery = None;
        a.rotation = Some(Value::Null);
        a.pending_limit = None;
        a.pending_batch = None;
        self.retire_shield(owner);
        for acc in self.accounts.values_mut() {
            if acc.guardians.iter().any(|id| id == owner) {
                acc.guardians.retain(|g| g != owner);
                if let Some(r) = &acc.recovery {
                    let mut ballots = r.ballots.clone();
                    ballots.remove(owner);
                    acc.recovery = tally(acc, ballots, self.timestamp);
                }
            }
        }
        self.retire_allowances(owner)?;
        for p in self.payments.values_mut() {
            if p.status == "pending"
                && self.timestamp < p.expires_at
                && p.approvals.iter().any(|id| id == owner)
            {
                p.status = "cancelled".into();
            }
        }
        for g in self.grants.values_mut().filter(|g| g.owner == owner) {
            g.revoked = true;
        }
        for s in self
            .sponsorships
            .values_mut()
            .filter(|s| s.sponsor == owner)
        {
            s.revoked = true;
        }
        Ok(())
    }

    pub(super) fn account_action(&mut self, tx: &Value, signer: &str, version: u8) -> Result<()> {
        let from = string(tx, "from")?;
        let id = string(tx, "id")?;
        let a = &tx["action"];
        let kind = string(a, "type")?;
        let now = self.timestamp;
        match kind {
            "createSafe" | "withdrawSafe" => {
                let units = amount(a)?;
                if kind == "createSafe" {
                    fields(a, &["amount", "key", "proof"])?;
                    SafeKeys::default().check(tx, signer, &self.network)?;
                    self.current(from)?.debit(units)?;
                    let record = Safe {
                        id: id.into(),
                        owner: from.into(),
                        key: string(a, "key")?.into(),
                        amount: units,
                        balance: units,
                        created_at: now,
                    };
                    check(
                        self.safes
                            .get_or_insert_with(BTreeMap::new)
                            .insert(id.into(), record)
                            .is_none(),
                        "Duplicate safe",
                    )?;
                } else {
                    fields(a, &["id", "to", "amount", "proof"])?;
                    let vault = string(a, "id")?;
                    let s = self
                        .safes
                        .as_mut()
                        .and_then(|m| m.get_mut(vault))
                        .ok_or("Unknown safe")?;
                    SafeKeys::existing(vault, &s.owner, &s.key).check(tx, signer, &self.network)?;
                    subtract(&mut s.balance, units)?;
                    self.current(from)?.record_daily(units)?;
                    credit(&mut self.accounts, address(a, "to")?, units, now)?;
                }
            }
            "guardians" => {
                fields(a, &["guardians", "threshold"])?;
                let list = members(a, "guardians")?;
                let threshold = number(a, "threshold")?;
                check(
                    ((threshold == 0 && list.is_empty())
                        || (2..=list.len() as u64).contains(&threshold))
                        && self.independent(from, &list),
                    "Invalid guardian threshold or signing keys",
                )?;
                let acc = self.current(from)?;
                acc.guardians = list;
                acc.threshold = threshold;
                acc.recovery = None;
            }
            "rotate" => {
                fields(a, &["newKey"])?;
                let key = address(a, "newKey")?;
                check(
                    key != signer
                        && self.accounts[from].backup() != Some(key)
                        && !self.guardian_key(&self.accounts[from], key),
                    "Invalid replacement key",
                )?;
                self.current(from)?.rotation = Some(json!({"newKey":key,"expiresAt":now+DAY}));
            }
            "cancelRotation" => {
                fields(a, &[])?;
                let acc = self.current(from)?;
                check(
                    acc.rotation.as_ref().is_some_and(|v| !v.is_null()),
                    "No pending rotation",
                )?;
                acc.rotation = Some(Value::Null);
            }
            "recover" => {
                fields(a, &["owner", "newKey"])?;
                let owner = address(a, "owner")?;
                let key = address(a, "newKey")?;
                self.authorized(owner, version)?;
                let acc = &self.accounts[owner];
                check(
                    acc.guardians.iter().any(|id| id == from)
                        && acc.threshold >= 2
                        && acc.guardians.len() >= acc.threshold as usize
                        && self.independent(owner, &acc.guardians)
                        && self.controller(owner) != key
                        && acc.backup() != Some(key)
                        && !self.guardian_key(acc, key)
                        && acc.recovery.as_ref().is_none_or(|r| r.ready_at.is_none()),
                    "Recovery authorization rejected",
                )?;
                let mut ballots = acc
                    .recovery
                    .as_ref()
                    .map(|r| r.ballots.clone())
                    .unwrap_or_default();
                check(
                    ballots.insert(from.into(), key.into()).as_deref() != Some(key),
                    "Repeated ballot",
                )?;
                let recovery = tally(acc, ballots, now);
                self.current(owner)?.recovery = recovery;
            }
            "cancelRecovery" => {
                fields(a, &[])?;
                check(
                    self.current(from)?.recovery.take().is_some(),
                    "No pending recovery",
                )?;
            }
            "claim" | "acceptRotation" => {
                fields(a, &["owner"])?;
                let owner = address(a, "owner")?;
                let acc = self
                    .accounts
                    .get(owner)
                    .ok_or("Unknown controlled account")?;
                if kind == "claim" {
                    let r = acc.recovery.as_ref().ok_or("No recovery")?;
                    check(
                        r.new_key == signer
                            && r.ready_at.is_some_and(|t| t <= now)
                            && acc.threshold >= 2
                            && self.independent(owner, &acc.guardians)
                            && r.approvals.len() >= acc.threshold as usize,
                        "Recovery quorum or delay unmet",
                    )?;
                } else {
                    let p = acc.rotation.as_ref().ok_or("No rotation")?;
                    check(
                        p["newKey"] == signer && number(p, "expiresAt")? > now,
                        "Rotation authorization expired or invalid",
                    )?;
                }
                check(
                    acc.backup() != Some(signer),
                    "Standby cannot replace controller directly",
                )?;
                self.change_controller(owner, signer, version)?;
                if kind == "claim" {
                    let acc = self.current(owner)?;
                    acc.guardians.clear();
                    acc.threshold = 0;
                }
            }
            "propose" | "vote" => {
                let acc = &self.accounts[from];
                check(
                    acc.balance > 0 || acc.staked > 0,
                    "Governance requires funding",
                )?;
                if kind == "propose" {
                    fields(a, &["title"])?;
                    let title = string(a, "title")?;
                    check(label(title, 100), "Invalid proposal")?;
                    self.proposals.insert(
                        id.into(),
                        Proposal {
                            id: id.into(),
                            title: title.into(),
                            author: from.into(),
                            yes: 0,
                            no: 0,
                            votes: BTreeMap::new(),
                            ends_at: now + 7 * DAY,
                        },
                    );
                } else {
                    fields(a, &["id", "yes"])?;
                    let yes = a["yes"].as_bool().ok_or("Missing vote")?;
                    let p = self
                        .proposals
                        .get_mut(string(a, "id")?)
                        .ok_or("No proposal")?;
                    check(
                        now < p.ends_at && p.votes.insert(from.into(), yes).is_none(),
                        "Voting closed or duplicate vote",
                    )?;
                    if yes {
                        p.yes += 1;
                    } else {
                        p.no += 1;
                    }
                }
            }
            "grant" => {
                fields(a, &["agent", "to", "amount", "expiresAt", "periodMs"])?;
                let agent = address(a, "agent")?;
                let to = address(a, "to")?;
                let period_ms = if a.get("periodMs").is_some() {
                    number(a, "periodMs")?
                } else {
                    0
                };
                check(
                    agent != from && to != from && period_ms <= 365 * DAY,
                    "Invalid grant",
                )?;
                self.grants.insert(
                    id.into(),
                    Grant {
                        id: id.into(),
                        owner: from.into(),
                        agent: agent.into(),
                        to: to.into(),
                        limit: amount(a)?,
                        spent: 0,
                        starts_at: now,
                        period_ms,
                        period: 0,
                        total_spent: 0,
                        expires_at: deadline(a, "expiresAt", now)?,
                        revoked: false,
                    },
                );
            }
            "spend" => {
                fields(a, &["id", "amount"])?;
                let units = amount(a)?;
                let g = self.grants.get_mut(string(a, "id")?).ok_or("No grant")?;
                check(
                    g.agent == from
                        && !g.revoked
                        && g.expires_at > now
                        && units <= g.limit - g.spent,
                    "Grant unauthorized, expired or exhausted",
                )?;
                g.spent += units;
                accumulate(&mut g.total_spent, units)?;
                let (owner, to) = (g.owner.clone(), g.to.clone());
                self.authorized(&owner, version)?;
                self.current(&owner)?.debit(units)?;
                credit(&mut self.accounts, &to, units, now)?;
            }
            "revoke" => {
                fields(a, &["id"])?;
                let g = self.grants.get_mut(string(a, "id")?).ok_or("No grant")?;
                check(g.owner == from && !g.revoked, "Invalid grant revocation")?;
                g.revoked = true;
            }
            "sponsor" => {
                fields(a, &["beneficiary", "amount", "expiresAt"])?;
                let beneficiary = address(a, "beneficiary")?;
                let limit = amount(a)?;
                check(
                    beneficiary != from && from != self.treasury && limit >= self.economy.fee,
                    "Invalid sponsorship",
                )?;
                self.sponsorships.insert(
                    id.into(),
                    Sponsorship {
                        id: id.into(),
                        sponsor: from.into(),
                        beneficiary: beneficiary.into(),
                        limit,
                        spent: 0,
                        expires_at: deadline(a, "expiresAt", now)?,
                        revoked: false,
                    },
                );
            }
            "revokeSponsor" => {
                fields(a, &["id"])?;
                let s = self
                    .sponsorships
                    .get_mut(string(a, "id")?)
                    .ok_or("No sponsorship")?;
                check(
                    s.sponsor == from && !s.revoked,
                    "Invalid sponsor revocation",
                )?;
                s.revoked = true;
            }
            "relay" => {
                fields(a, &["id", "amount", "to", "memo"])?;
                let fee = self.economy.fee;
                let s = self
                    .sponsorships
                    .get_mut(string(a, "id")?)
                    .ok_or("No sponsorship")?;
                check(
                    s.beneficiary == from
                        && !s.revoked
                        && s.expires_at > now
                        && fee <= s.limit - s.spent,
                    "Sponsorship authorization rejected",
                )?;
                s.spent += fee;
                let sponsor = s.sponsor.clone();
                self.authorized(&sponsor, version)?;
                self.current(&sponsor)?.debit(fee)?;
                credit(&mut self.accounts, &self.treasury, fee, now)?;
                accumulate(&mut self.economy.fees, fee)?;
                let to = address(a, "to")?;
                let units = amount(a)?;
                check(to != from, "Self-payment")?;
                self.current(from)?.debit(units)?;
                credit(&mut self.accounts, to, units, now)?;
                if a.get("memo").is_some() {
                    let memo = string(a, "memo")?;
                    check(crate::transfer::valid_memo(memo), "Invalid relay memo")?;
                    if invoice(memo) {
                        let claims = self
                            .current(to)?
                            .settled_invoices
                            .get_or_insert_with(BTreeMap::new);
                        check(
                            claims
                                .insert(format!("{units}/{memo}"), id.into())
                                .is_none(),
                            "Already paid invoice",
                        )?;
                    }
                }
            }
            "createMultisig" => {
                fields(a, &["members", "threshold", "amount"])?;
                let members = members(a, "members")?;
                let threshold = usize::try_from(number(a, "threshold")?)?;
                check(
                    (2..=members.len()).contains(&threshold)
                        && members.iter().any(|m| m == from)
                        && members
                            .iter()
                            .map(|m| self.controller(m))
                            .collect::<BTreeSet<_>>()
                            .len()
                            == members.len(),
                    "Invalid members or threshold",
                )?;
                let balance = amount(a)?;
                self.current(from)?.debit(balance)?;
                self.multisigs.insert(
                    id.into(),
                    Vault {
                        id: id.into(),
                        creator: from.into(),
                        members,
                        threshold,
                        balance,
                    },
                );
            }
            "fundMultisig" => {
                fields(a, &["id", "amount"])?;
                let units = amount(a)?;
                self.current(from)?.debit(units)?;
                let v = self
                    .multisigs
                    .get_mut(string(a, "id")?)
                    .ok_or("Unknown vault")?;
                add(&mut v.balance, units)?;
            }
            "proposePayment" => {
                fields(a, &["vault", "to", "amount"])?;
                let v = self
                    .multisigs
                    .get(string(a, "vault")?)
                    .ok_or("Unknown vault")?;
                let amount = amount(a)?;
                check(
                    v.members.iter().any(|m| m == from) && amount <= v.balance,
                    "Unauthorized or underfunded payment",
                )?;
                self.payments.insert(
                    id.into(),
                    Instruction {
                        id: id.into(),
                        vault: v.id.clone(),
                        proposer: from.into(),
                        to: address(a, "to")?.into(),
                        amount,
                        approvals: vec![from.into()],
                        signers: vec![signer.into()],
                        expires_at: now + 7 * DAY,
                        status: "pending".into(),
                    },
                );
            }
            "approvePayment" | "cancelPayment" => {
                fields(a, &["id"])?;
                let p = self
                    .payments
                    .get_mut(string(a, "id")?)
                    .ok_or("Unknown payment")?;
                check(
                    p.status == "pending" && p.expires_at > now,
                    "Expired or closed payment",
                )?;
                if kind == "cancelPayment" {
                    check(p.proposer == from, "Only proposer can cancel")?;
                    p.status = "cancelled".into();
                } else {
                    let v = self.multisigs.get_mut(&p.vault).ok_or("Missing vault")?;
                    check(
                        v.members.iter().any(|m| m == from)
                            && !p.approvals.iter().any(|m| m == from)
                            && !p.signers.iter().any(|m| m == signer),
                        "Duplicate or unauthorized member signature",
                    )?;
                    p.approvals.push(from.into());
                    p.signers.push(signer.into());
                    if p.approvals.len() == v.threshold {
                        subtract(&mut v.balance, p.amount)?;
                        credit(&mut self.accounts, &p.to, p.amount, now)?;
                        p.status = "executed".into();
                    }
                }
            }
            _ => return Err("Unsupported action in native execution".into()),
        }
        Ok(())
    }
}
