//! Account-level delay, contact and standby policies. The guard runs on
//! primary and delegated spending paths, before any asset leaves custody.
use super::*;

#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(in crate::execution) struct Shield {
    contacts: BTreeMap<String, u64>,
    restricted: bool,
    exit: Option<Exit>,
    standby: Option<Standby>,
    incident: Option<Incident>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Exit {
    id: String,
    ready_at: u64,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Standby {
    id: String,
    backup: String,
    created_at: u64,
    ready_at: Option<u64>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Incident {
    id: String,
    claim_at: u64,
    ends_at: u64,
    vetoed: bool,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(in crate::execution) struct SendRecord {
    id: String,
    from: String,
    to: String,
    amount: u64,
    created_at: u64,
    release_at: u64,
    status: String,
    settled_at: Option<u64>,
    settlement: Option<String>,
}

impl Account {
    pub(super) fn backup(&self) -> Option<&str> {
        self.shield
            .as_ref()?
            .standby
            .as_ref()
            .map(|s| s.backup.as_str())
    }
    fn frozen(&self, now: u64) -> bool {
        self.shield
            .as_ref()
            .and_then(|p| p.incident.as_ref())
            .is_some_and(|i| i.ends_at > now)
    }
    fn restricted(&self) -> bool {
        self.shield.as_ref().is_some_and(|p| p.restricted)
    }
    fn target(&self, to: &str, now: u64) -> Result<()> {
        if self.restricted() {
            check(
                self.shield
                    .as_ref()
                    .and_then(|p| p.contacts.get(to))
                    .is_some_and(|t| *t <= now),
                "Inactive or untrusted recipient",
            )?;
        }
        Ok(())
    }
    pub(in crate::execution) fn guard_rows(&self, rows: &[Row], now: u64) -> Result<()> {
        for row in rows {
            self.target(&row.to, now)?;
        }
        Ok(())
    }
}
impl State {
    pub(super) fn retire_shield(&mut self, owner: &str) {
        for (addr, a) in &mut self.accounts {
            let Some(p) = &mut a.shield else { continue };
            if addr == owner {
                p.contacts.clear();
                p.exit = None;
                p.standby = None;
                p.incident = None;
            } else if p.standby.as_ref().is_some_and(|s| s.backup == owner) {
                if let Some(i) = p.incident.as_mut().filter(|i| i.ends_at > self.timestamp) {
                    i.vetoed = true;
                } else {
                    p.standby = None;
                    p.incident = None;
                }
            }
        }
    }
    pub(in crate::execution) fn check_shield(&self, total: &mut u64) -> Result<()> {
        let now = self.timestamp;
        for (addr, a) in &self.accounts {
            let Some(p) = &a.shield else { continue };
            check(
                a.require_hybrid == Some(true)
                    && p.contacts.len() <= 32
                    && p.contacts.iter().all(|(to, ready)| {
                        valid_address(to) && to != addr && (DAY..=now + DAY).contains(ready)
                    })
                    && p.exit.as_ref().is_none_or(|e| {
                        p.restricted && is_id(&e.id) && (DAY..=now + DAY).contains(&e.ready_at)
                    }),
                "Invalid trusted contacts",
            )?;
            if let Some(s) = &p.standby {
                check(
                    is_id(&s.id)
                        && valid_address(&s.backup)
                        && s.backup != *addr
                        && a.controller.as_ref() != Some(&s.backup)
                        && s.created_at <= now
                        && s.ready_at.is_none_or(|r| {
                            r >= s.created_at + DAY && r < s.created_at + 2 * DAY && r <= now + DAY
                        }),
                    "Invalid standby key",
                )?;
            }
            if let Some(i) = &p.incident {
                let ready = p
                    .standby
                    .as_ref()
                    .and_then(|s| s.ready_at)
                    .ok_or("No active standby")?;
                check(
                    is_id(&i.id)
                        && i.claim_at >= ready + DAY
                        && i.claim_at <= now + DAY
                        && i.ends_at == i.claim_at + DAY,
                    "Invalid incident",
                )?;
            }
        }
        for (id, s) in self.shield_sends.iter().flatten() {
            check(
                is_id(id)
                    && s.id == *id
                    && self.accounts.contains_key(&s.from)
                    && valid_address(&s.to)
                    && s.from != s.to
                    && (1..=self.issued).contains(&s.amount)
                    && s.created_at <= now
                    && s.release_at > s.created_at
                    && (30_000..=30 * DAY).contains(&(s.release_at - s.created_at)),
                "Invalid protected payment",
            )?;
            match (s.status.as_str(), s.settled_at, &s.settlement) {
                ("pending", None, None) => add(total, s.amount)?,
                (status, Some(at), Some(tx))
                    if is_id(tx)
                        && tx != id
                        && (s.created_at..=now).contains(&at)
                        && ((status == "cancelled" && at < s.release_at)
                            || (status == "released"
                                && at >= s.release_at
                                && self.accounts.contains_key(&s.to))) =>
                {
                    ()
                }
                _ => return Err("Invalid Shield settlement".into()),
            }
        }
        Ok(())
    }

    pub(in crate::execution) fn guard(
        &self,
        kind: &str,
        a: &Value,
        from: &str,
        version: u8,
    ) -> Result<()> {
        let now = self.timestamp;
        let sender = &self.accounts[from];
        if sender.frozen(now) {
            check(
                matches!(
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
                ),
                "Emergency suspension active",
            )?;
        }
        if sender.restricted() {
            match kind {
                "transfer" | "atomicTransfer" | "sendName" | "sendToken" | "transferNft"
                | "relay" | "shieldSend" | "createEscrow" | "withdrawSafe" | "fundStream"
                | "fundMilestone" | "grant" | "requestPay" | "offerName" | "fundService"
                | "fundProposal" => sender.target(address(a, "to")?, now)?,
                "multiTransfer" | "atomicPayout" => {
                    for row in a["payments"].as_array().ok_or("Missing payments")? {
                        sender.target(address(row, "to")?, now)?;
                    }
                }
                "shieldAdd" | "shieldRemove" | "shieldTrusted" | "shieldCancel"
                | "shieldRelease" | "shieldNominate" | "shieldEnroll" | "shieldFreeze"
                | "shieldVeto" | "shieldRetire" | "shieldRecover" | "limit" | "revoke"
                | "revokeSponsor" | "revokeToken" | "cancelRecovery" | "guardians" | "recover"
                | "claim" | "cancelRotation" | "rotate" | "acceptRotation" | "claimRewards"
                | "participate" | "reportDoubleVote" | "mine" | "stake" | "unstake"
                | "createSafe" | "claimEscrow" | "refundEscrow" | "claimStream"
                | "refundMilestone" | "releaseMilestone" | "unlockToken" | "cancelPayment"
                | "transferFromToken" | "spend" | "propose" | "vote" | "proposeChange"
                | "voteChange" | "cancelOrder" | "executeChange" | "upgradePayouts"
                | "proposeTarget" | "publish" | "certifyFile" | "revokeFile" | "registerName"
                | "acceptName" | "renewName" | "createToken" | "issueNft" | "sealedNote"
                | "cancelName" => (),
                _ => return Err("Action forbidden in contact-only mode".into()),
            }
        }
        let (owner, to) = match kind {
            "spend" => {
                let g = self.grants.get(string(a, "id")?).ok_or("No grant")?;
                (g.owner.as_str(), Some(g.to.as_str()))
            }
            "transferFromToken" => (address(a, "owner")?, Some(address(a, "to")?)),
            "relay" => (
                self.sponsorships
                    .get(string(a, "id")?)
                    .ok_or("No sponsorship")?
                    .sponsor
                    .as_str(),
                None,
            ),
            "acceptRotation" | "claim" => {
                return check(
                    self.accounts
                        .get(address(a, "owner")?)
                        .is_some_and(|o| !o.frozen(now)),
                    "Suspended controller",
                );
            }
            _ => return Ok(()),
        };
        self.authorized(owner, version)?;
        let payer = &self.accounts[owner];
        check(!payer.frozen(now), "Debited account suspended")?;
        match to {
            Some(to) => payer.target(to, now),
            None => check(!payer.restricted(), "Restricted sponsor"),
        }
    }

    pub(in crate::execution) fn shield_action(
        &mut self,
        tx: &Value,
        signer: &str,
        version: u8,
    ) -> Result<()> {
        let from = string(tx, "from")?;
        let id = string(tx, "id")?;
        let a = &tx["action"];
        let kind = string(a, "type")?;
        let now = self.timestamp;
        match kind {
            "shieldSend" => {
                fields(a, &["to", "amount", "delayMs"])?;
                let to = address(a, "to")?;
                let amount = amount(a)?;
                let delay = number(a, "delayMs")?;
                check(
                    to != from && (30_000..=30 * DAY).contains(&delay),
                    "Invalid delayed payment",
                )?;
                self.current(from)?.debit(amount)?;
                let row = SendRecord {
                    id: id.into(),
                    from: from.into(),
                    to: to.into(),
                    amount,
                    created_at: now,
                    release_at: now + delay,
                    status: "pending".into(),
                    settled_at: None,
                    settlement: None,
                };
                check(
                    self.shield_sends
                        .get_or_insert_with(BTreeMap::new)
                        .insert(id.into(), row)
                        .is_none(),
                    "Duplicate delayed transfer",
                )?;
            }
            "shieldCancel" | "shieldRelease" => {
                fields(a, &["id"])?;
                let key = string(a, "id")?;
                let r = self
                    .shield_sends
                    .as_mut()
                    .and_then(|s| s.get_mut(key))
                    .ok_or("Unknown delayed transfer")?;
                check(r.status == "pending", "Already settled")?;
                if kind == "shieldCancel" {
                    check(
                        r.from == from && now < r.release_at,
                        "Cancellation window closed",
                    )?;
                    r.status = "cancelled".into();
                    credit(&mut self.accounts, from, r.amount, now)?;
                } else {
                    check(
                        (r.to == from || r.from == from) && now >= r.release_at,
                        "Unauthorized or premature release",
                    )?;
                    r.status = "released".into();
                    credit(&mut self.accounts, &r.to, r.amount, now)?;
                }
                r.settled_at = Some(now);
                r.settlement = Some(id.into());
            }
            "shieldAdd" | "shieldRemove" => {
                fields(a, &["to"])?;
                let to = address(a, "to")?;
                check(to != from, "Self contact")?;
                let p = self.current(from)?.shield.get_or_insert_default();
                if kind == "shieldAdd" {
                    check(
                        p.contacts.len() < 32 && p.contacts.insert(to.into(), now + DAY).is_none(),
                        "Duplicate contact or capacity reached",
                    )?;
                } else {
                    check(p.contacts.remove(to).is_some(), "Unknown contact")?;
                }
            }
            "shieldTrusted" => {
                let mode = string(a, "mode")?;
                let p = self.current(from)?.shield.get_or_insert_default();
                match mode {
                    "enable" => {
                        fields(a, &["mode"])?;
                        check(
                            !p.restricted && p.contacts.values().any(|at| *at <= now),
                            "No active contact",
                        )?;
                        p.restricted = true;
                    }
                    "schedule" => {
                        fields(a, &["mode"])?;
                        check(p.restricted && p.exit.is_none(), "Invalid exit request")?;
                        p.exit = Some(Exit {
                            id: id.into(),
                            ready_at: now + DAY,
                        });
                    }
                    "cancel" | "disable" => {
                        fields(a, &["mode", "id"])?;
                        let e = p.exit.take().ok_or("Missing exit request")?;
                        check(e.id == string(a, "id")?, "Stale exit")?;
                        if mode == "disable" {
                            check(e.ready_at <= now, "Waiting period active")?;
                            p.restricted = false;
                        }
                    }
                    _ => return Err("Invalid restriction mode".into()),
                }
            }
            "shieldNominate" => {
                fields(a, &["backup"])?;
                let backup = address(a, "backup")?;
                let acc = &self.accounts[from];
                check(
                    acc.backup().is_none()
                        && backup != from
                        && backup != signer
                        && self.controller(backup) == backup
                        && !self.guardian_key(acc, backup)
                        && acc
                            .recovery
                            .as_ref()
                            .is_none_or(|r| r.ballots.values().all(|k| k != backup))
                        && acc.rotation.as_ref().is_none_or(|p| {
                            p["newKey"] != backup
                                || p["expiresAt"].as_u64().is_none_or(|t| t <= now)
                        }),
                    "Invalid standby nomination",
                )?;
                self.current(from)?.shield.get_or_insert_default().standby = Some(Standby {
                    id: id.into(),
                    backup: backup.into(),
                    created_at: now,
                    ready_at: None,
                });
            }
            "shieldEnroll" | "shieldFreeze" | "shieldRecover" => {
                fields(a, &["owner", "id"])?;
                let owner = address(a, "owner")?;
                let key = string(a, "id")?;
                let acc = self.accounts.get(owner).ok_or("Unknown owner")?;
                check(
                    version == 4
                        && from == signer
                        && signer != owner
                        && self.controller(owner) != signer
                        && acc.backup() == Some(signer)
                        && !self.guardian_key(acc, signer),
                    "Independent suite 04 standby required",
                )?;
                let acc = self.accounts.get_mut(owner).ok_or("Unknown standby")?;
                let p = acc.shield.as_mut().ok_or("No Shield policy")?;
                let s = p.standby.as_mut().ok_or("No nomination")?;
                if kind == "shieldEnroll" {
                    check(
                        key == s.id && s.ready_at.is_none() && now < s.created_at + DAY,
                        "Standby nomination expired or accepted",
                    )?;
                    s.ready_at = Some(now + DAY);
                } else if kind == "shieldFreeze" {
                    check(
                        key == s.id && s.ready_at.is_some_and(|t| t <= now) && p.incident.is_none(),
                        "Standby inactive or already used",
                    )?;
                    p.incident = Some(Incident {
                        id: id.into(),
                        claim_at: now + DAY,
                        ends_at: now + 2 * DAY,
                        vetoed: false,
                    });
                    p.exit = None;
                    acc.pending_limit = None;
                    acc.rotation = Some(Value::Null);
                    acc.recovery = None;
                } else {
                    let i = p.incident.as_ref().ok_or("Missing incident")?;
                    check(
                        i.id == key && !i.vetoed && i.claim_at <= now && now < i.ends_at,
                        "Inactive or vetoed recovery",
                    )?;
                    self.change_controller(owner, signer, version)?;
                    let a = self.current(owner)?;
                    a.guardians.clear();
                    a.threshold = 0;
                }
            }
            "shieldVeto" | "shieldRetire" => {
                fields(a, &["id"])?;
                let key = string(a, "id")?;
                let p = self.current(from)?.shield.as_mut().ok_or("No protection")?;
                if kind == "shieldVeto" {
                    let i = p.incident.as_mut().ok_or("Missing incident")?;
                    check(
                        i.id == key && !i.vetoed && i.ends_at > now,
                        "No active veto",
                    )?;
                    i.vetoed = true;
                } else {
                    check(
                        p.standby.as_ref().is_some_and(|s| s.id == key),
                        "No matching standby",
                    )?;
                    p.standby = None;
                    p.incident = None;
                }
            }
            _ => return Err("Unsupported Shield action".into()),
        }
        Ok(())
    }
}
