//! Registry, publication commitments and stake-snapshot council decisions.
use super::*;
use assets::positive;
use sha2::{Digest as _, Sha256};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Publishing {
    window: u64,
    bytes: u64,
    posts: u64,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Offer {
    to: String,
    until: u64,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Name {
    owner: String,
    revision: String,
    until: u64,
    offer: Option<Offer>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Certificate {
    issuer: String,
    height: u64,
    created_at: u64,
    title: String,
    digest: String,
    size: u64,
    kind: String,
    version: u64,
    previous: Option<String>,
    next: Option<String>,
    revoked_at: Option<u64>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Difficulty {
    pub(super) bits: u8,
    pub(super) claims: u64,
    started_at: u64,
    starts_epoch: u64,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Upgrade {
    id: String,
    height: u64,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    id: String,
    height: u64,
    outcome: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Change {
    author: String,
    height: u64,
    title: String,
    summary: String,
    category: String,
    digest: String,
    closes: u64,
    review_at: u64,
    weights: BTreeMap<String, u64>,
    total: u64,
    ballots: BTreeMap<String, bool>,
    yes: u64,
    no: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    terms: Option<Terms>,
    #[serde(skip_serializing_if = "Option::is_none")]
    settled: Option<Decision>,
}
// Serialization order is the original signed JSON.stringify order. Do not
// canonicalize these terms like an ordinary transaction.
#[derive(Serialize, Deserialize)]
#[serde(tag = "rule", deny_unknown_fields)]
enum Terms {
    #[serde(rename = "escrow-grant-v1")]
    Grant {
        #[serde(skip_serializing_if = "Option::is_none")]
        role: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        evidence: Option<String>,
        to: String,
        amount: u64,
    },
    #[serde(rename = "adaptive-mining-v1")]
    Adaptive {},
    #[serde(rename = "payout-limit-v1")]
    Payout { before: u64, after: u64 },
}
impl Terms {
    fn digest(&self, network: &str) -> Result<String> {
        let bytes = serde_json::to_vec(&("OTH/COUNCIL/1", network, self))?;
        Ok(HEXLOWER.encode(&Sha256::digest(bytes)))
    }
}

fn valid_name(name: &str) -> bool {
    let Some(n) = name.strip_suffix(".oth") else {
        return false;
    };
    (3..=24).contains(&n.len())
        && n.as_bytes()[0].is_ascii_lowercase()
        && n.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && !matches!(
            n,
            "admin"
                | "orethium"
                | "treasury"
                | "wallet"
                | "official"
                | "faucet"
                | "validator"
                | "security"
                | "support"
                | "exchange"
                | "devnet"
                | "genesis"
                | "explorer"
                | "governance"
                | "recovery"
                | "root"
                | "null"
                | "undefined"
        )
}
pub(super) fn request_ref(s: &str) -> bool {
    (4..=48).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn summary_valid(s: &str) -> bool {
    !s.trim().is_empty()
        && s.encode_utf16().count() <= 480
        && s.chars()
            .all(|c| crate::transfer::valid_memo(&format!("a{c}")))
}

fn publish(a: &Value, acc: &mut Account, height: u64) -> Result<()> {
    fields(
        a,
        &[
            "kind",
            "title",
            "caption",
            "mime",
            "digest",
            "size",
            "data",
            "recipient",
        ],
    )?;
    if a.get("recipient").is_some() {
        address(a, "recipient")?;
    }
    let kind = string(a, "kind")?;
    let size = positive(a, "size")?;
    let limit = match kind {
        "text" => 6400,
        "image" => 384 * 1024,
        "video" => 1536 * 1024,
        _ => return Err("Invalid publication kind".into()),
    };
    let title = string(a, "title")?;
    let caption = string(a, "caption")?;
    let printable = |s: &str| {
        !s.chars()
            .any(|c| matches!(c as u32,0..=9|11..=31|127..=159|0x202a..=0x202e|0x2066..=0x2069))
    };
    check(
        size <= limit
            && printable(title)
            && printable(caption)
            && !title.trim_matches([' ', '\u{feff}']).trim().is_empty()
            && !title.contains('\n')
            && title.encode_utf16().count() <= 80
            && caption.encode_utf16().count() <= 1600,
        "Invalid publication metadata",
    )?;
    let data = string(a, "data")?;
    let bytes = if kind == "text" {
        check(
            data.is_empty()
                && !caption
                    .trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}')
                    .is_empty(),
            "Blank publication",
        )?;
        caption.as_bytes().to_owned()
    } else {
        BASE64.decode(data.as_bytes())?
    };
    check(
        bytes.len() as u64 == size
            && HEXLOWER.encode(&Sha256::digest(&bytes)) == string(a, "digest")?,
        "Digest or length mismatch",
    )?;
    check(
        match (kind, string(a, "mime")?) {
            ("text", "text/plain") => true,
            ("image", "image/png") => {
                bytes.starts_with(b"\x89PNG\r\n\x1a\n") && bytes.get(12..16) == Some(b"IHDR")
            }
            ("image", "image/jpeg") => {
                bytes.starts_with(b"\xff\xd8\xff") && bytes.ends_with(b"\xff\xd9")
            }
            ("image", "image/webp") => {
                bytes.starts_with(b"RIFF") && bytes.get(8..15) == Some(b"WEBPVP8")
            }
            ("video", "video/mp4") => bytes.len() >= 16 && bytes.get(4..8) == Some(b"ftyp"),
            ("video", "video/webm") => {
                bytes.starts_with(b"\x1a\x45\xdf\xa3")
                    && bytes.windows(4).take(4096).any(|s| s == b"webm")
            }
            _ => false,
        },
        "Unsupported media",
    )?;
    let window = (height - 1) / 256;
    let p = acc.publishing.get_or_insert(Publishing {
        window,
        bytes: 0,
        posts: 0,
    });
    if p.window != window {
        *p = Publishing {
            window,
            bytes: 0,
            posts: 0,
        };
    }
    p.posts += 1;
    p.bytes += size;
    check(
        p.posts <= 64 && p.bytes <= 8 * 1024 * 1024,
        "Publication quota exceeded",
    )
}

impl State {
    pub(super) fn limited_payouts(&self) -> bool {
        self.profile.is_some()
            && self
                .payout_upgrade
                .as_ref()
                .is_none_or(|u| self.height < u.height)
    }

    pub(super) fn retarget(&mut self) {
        let Some(d) = &mut self.difficulty else {
            return;
        };
        if !self.height.is_multiple_of(EPOCH) || self.economy.epoch < d.starts_epoch {
            return;
        }
        if self.economy.epoch > d.starts_epoch {
            let elapsed = (self.timestamp - d.started_at).max(1000);
            if d.claims * 10_000 > elapsed * 2 {
                d.bits = (d.bits + 1).min(22);
            } else if d.claims * 20_000 < elapsed {
                d.bits = (d.bits - 1).max(18);
            }
        }
        d.started_at = self.timestamp;
        d.claims = 0;
    }
    pub(super) fn check_registry(&self, total: &mut u64) -> Result<()> {
        let now = self.timestamp;
        let mut adaptive = false;
        for acc in self.accounts.values() {
            check(
                acc.last_note_height
                    .is_none_or(|h| (1..=self.height).contains(&h))
                    && acc.publishing.as_ref().is_none_or(|p| {
                        self.height > 0
                            && p.window <= (self.height - 1) / 256
                            && (1..=64).contains(&p.posts)
                            && p.bytes >= p.posts
                            && p.bytes <= 8 * 1024 * 1024
                    })
                    && acc
                        .paid_requests
                        .as_ref()
                        .is_none_or(|m| m.len() <= 4096 && m.values().all(|id| is_id(id))),
                "Invalid publication or request history",
            )?;
        }
        for (name, r) in self.names.iter().flatten() {
            check(
                valid_name(name)
                    && self.accounts.contains_key(&r.owner)
                    && is_id(&r.revision)
                    && r.until <= MAX_SAFE
                    && r.offer.as_ref().is_none_or(|o| {
                        o.to != r.owner && valid_address(&o.to) && o.until <= r.until
                    }),
                "Invalid name registration",
            )?;
        }
        for (id, c) in self.certificates.iter().flatten() {
            check(
                is_id(id)
                    && self.accounts.contains_key(&c.issuer)
                    && (1..=self.height).contains(&c.height)
                    && c.created_at <= now
                    && label(&c.title, 72)
                    && valid_hash(&c.digest)
                    && (1..=1 << 31).contains(&c.size)
                    && matches!(
                        c.kind.as_str(),
                        "image" | "video" | "document" | "software" | "audio" | "other"
                    )
                    && (1..=8192).contains(&c.version)
                    && c.revoked_at
                        .is_none_or(|t| (c.created_at..=now).contains(&t))
                    && match &c.previous {
                        None => c.version == 1,
                        Some(prev) => self
                            .certificates
                            .as_ref()
                            .and_then(|m| m.get(prev))
                            .is_some_and(|p| {
                                p.next.as_ref() == Some(id)
                                    && p.issuer == c.issuer
                                    && p.version == c.version - 1
                                    && p.digest != c.digest
                            }),
                    },
                "Invalid certificate",
            )?;
        }
        for (id, c) in self.changes.iter().flatten() {
            check(
                is_id(id)
                    && self.accounts.contains_key(&c.author)
                    && (1..=self.height).contains(&c.height)
                    && label(&c.title, 72)
                    && summary_valid(&c.summary)
                    && matches!(
                        c.category.as_str(),
                        "protocol" | "treasury" | "grants" | "security" | "community"
                    )
                    && valid_hash(&c.digest)
                    && c.closes <= now + 7 * DAY
                    && c.review_at == c.closes + 2 * DAY
                    && (1..=4096).contains(&c.weights.len()),
                "Invalid proposal",
            )?;
            let mut weight = 0;
            let (mut yes, mut no) = (0, 0);
            for (addr, w) in &c.weights {
                check(
                    self.accounts.contains_key(addr) && *w > 0,
                    "Invalid stake snapshot",
                )?;
                add(&mut weight, *w)?;
                if let Some(b) = c.ballots.get(addr) {
                    add(if *b { &mut yes } else { &mut no }, *w)?;
                }
            }
            check(
                weight == c.total
                    && yes == c.yes
                    && no == c.no
                    && c.ballots.keys().all(|k| c.weights.contains_key(k)),
                "Invalid stake tally",
            )?;
            if let Some(terms) = &c.terms {
                check(
                    terms.digest(&self.network)? == c.digest,
                    "Council terms changed",
                )?;
                let outcome = c.settled.as_ref().map(|d| d.outcome.as_str());
                if let Some(d) = &c.settled {
                    check(
                        now >= c.review_at
                            && is_id(&d.id)
                            && (c.height..=self.height).contains(&d.height),
                        "Invalid decision",
                    )?;
                }
                match terms {
                    Terms::Grant {
                        role,
                        evidence,
                        to,
                        amount,
                    } => {
                        check(
                            c.category == "grants"
                                && valid_address(to)
                                && to != &c.author
                                && (1..=SUPPLY).contains(amount)
                                && match (role, evidence) {
                                    (Some(role), Some(hash)) => {
                                        valid_hash(hash)
                                            && matches!(
                                                role.as_str(),
                                                "archive"
                                                    | "rpc"
                                                    | "pool"
                                                    | "explorer"
                                                    | "snapshot"
                                                    | "validator"
                                            )
                                    }
                                    (None, None) => true,
                                    _ => false,
                                },
                            "Invalid service grant",
                        )?;
                        if let Some(o) = outcome {
                            check(
                                o == if (yes + no) * 3 >= weight && yes > no {
                                    "released"
                                } else {
                                    "refunded"
                                },
                                "Incorrect grant outcome",
                            )?;
                        } else {
                            add(total, *amount)?;
                        }
                    }
                    Terms::Adaptive {} | Terms::Payout { .. } => {
                        check(c.category == "protocol", "Invalid protocol changes")?;
                        if let Terms::Payout { before, after } = terms {
                            check(
                                *before == 512 && *after == 2048 && self.profile.is_some(),
                                "Invalid payout change",
                            )?;
                        }
                        if let Some(o) = outcome {
                            check(
                                if yes * 3 >= weight * 2 {
                                    matches!(o, "scheduled" | "superseded")
                                } else {
                                    o == "declined"
                                },
                                "Invalid upgrade decision",
                            )?;
                            if o == "scheduled" {
                                match terms {
                                    Terms::Adaptive {} => {
                                        check(!adaptive, "Repeated upgrade")?;
                                        adaptive = true;
                                    }
                                    Terms::Payout { .. } => check(
                                        self.payout_upgrade.as_ref().is_some_and(|u| {
                                            u.id == *id
                                                && c.settled
                                                    .as_ref()
                                                    .is_some_and(|s| u.height == s.height + 1)
                                        }),
                                        "Invalid payout activation",
                                    )?,
                                    _ => return Err("Unknown upgrade".into()),
                                }
                            }
                        }
                    }
                }
            } else {
                check(c.settled.is_none(), "Cannot execute advisory motion")?;
            }
        }
        check(
            self.difficulty.is_some() == adaptive
                && self.difficulty.as_ref().is_none_or(|d| {
                    (18..=22).contains(&d.bits)
                        && d.claims <= 20
                        && d.started_at <= now
                        && (1..=self.economy.epoch + 1).contains(&d.starts_epoch)
                }),
            "Invalid difficulty",
        )?;
        if let Some(u) = &self.payout_upgrade {
            let c = self
                .changes
                .as_ref()
                .and_then(|m| m.get(&u.id))
                .ok_or("Unknown payout motion")?;
            check(
                matches!(c.terms, Some(Terms::Payout { .. }))
                    && c.settled.as_ref().is_some_and(|s| s.outcome == "scheduled"),
                "Unscheduled payout change",
            )?;
        }
        Ok(())
    }

    fn propose_change(&mut self, kind: &str, a: &Value, from: &str, id: &str) -> Result<()> {
        let terms = match kind {
            "fundService" | "fundProposal" => {
                let (role, evidence) = if kind == "fundService" {
                    fields(a, &["title", "summary", "role", "evidence", "to", "amount"])?;
                    (
                        Some(string(a, "role")?.into()),
                        Some(string(a, "evidence")?.into()),
                    )
                } else {
                    fields(a, &["title", "summary", "to", "amount"])?;
                    (None, None)
                };
                Some(Terms::Grant {
                    role,
                    evidence,
                    to: address(a, "to")?.into(),
                    amount: amount(a)?,
                })
            }
            "upgradePayouts" => {
                fields(a, &["title", "summary"])?;
                check(
                    self.profile.is_some() && self.payout_upgrade.is_none(),
                    "Payout change unavailable",
                )?;
                Some(Terms::Payout {
                    before: 512,
                    after: 2048,
                })
            }
            "proposeTarget" => {
                fields(a, &["title", "summary"])?;
                check(self.difficulty.is_none(), "Already active")?;
                Some(Terms::Adaptive {})
            }
            "proposeChange" => {
                fields(a, &["title", "summary", "category", "digest"])?;
                None
            }
            _ => return Err("Unknown council proposal".into()),
        };
        let (category, digest) = if let Some(t) = &terms {
            let category = if let Terms::Grant { amount, .. } = t {
                self.current(from)?.debit(*amount)?;
                "grants"
            } else {
                "protocol"
            };
            (category.to_owned(), t.digest(&self.network)?)
        } else {
            (string(a, "category")?.into(), string(a, "digest")?.into())
        };
        let mut weights = BTreeMap::new();
        let mut total = 0;
        for (addr, acc) in &self.accounts {
            let weight = acc
                .delegations
                .iter()
                .flat_map(|m| m.values())
                .map(|d| d.active)
                .sum::<u64>();
            if weight > 0 {
                weights.insert(addr.clone(), weight);
                add(&mut total, weight)?;
            }
        }
        check(
            !weights.is_empty() && weights.len() <= 4096,
            "Active delegators required",
        )?;
        let c = Change {
            author: from.into(),
            height: self.height,
            title: string(a, "title")?.into(),
            summary: string(a, "summary")?.into(),
            category,
            digest,
            closes: self.timestamp + 7 * DAY,
            review_at: self.timestamp + 9 * DAY,
            weights,
            total,
            ballots: BTreeMap::new(),
            yes: 0,
            no: 0,
            terms,
            settled: None,
        };
        let m = self.changes.get_or_insert_default();
        check(
            m.len() < 128 && m.insert(id.into(), c).is_none(),
            "Council full or duplicate motion",
        )
    }

    fn execute_change(&mut self, a: &Value, id: &str) -> Result<()> {
        fields(a, &["id"])?;
        let key = string(a, "id")?;
        let c = self
            .changes
            .as_mut()
            .and_then(|m| m.get_mut(key))
            .ok_or("Unknown proposal")?;
        check(
            c.settled.is_none() && self.timestamp >= c.review_at,
            "Already settled or in review",
        )?;
        let outcome = match c.terms.as_ref().ok_or("Advisory proposal")? {
            Terms::Grant { to, amount, .. } => {
                let passed = (c.yes + c.no) * 3 >= c.total && c.yes > c.no;
                credit(
                    &mut self.accounts,
                    if passed { to } else { &c.author },
                    *amount,
                    self.timestamp,
                )?;
                if passed { "released" } else { "refunded" }
            }
            _ if c.yes * 3 < c.total * 2 => "declined",
            Terms::Payout { .. } => {
                if self.payout_upgrade.is_some() {
                    "superseded"
                } else {
                    self.payout_upgrade = Some(Upgrade {
                        id: key.into(),
                        height: self.height + 1,
                    });
                    "scheduled"
                }
            }
            Terms::Adaptive {} => {
                if self.difficulty.is_some() {
                    "superseded"
                } else {
                    self.difficulty = Some(Difficulty {
                        bits: 18,
                        claims: 0,
                        started_at: self.timestamp,
                        starts_epoch: self.economy.epoch + 1,
                    });
                    "scheduled"
                }
            }
        };
        c.settled = Some(Decision {
            id: id.into(),
            height: self.height,
            outcome: outcome.into(),
        });
        Ok(())
    }

    pub(super) fn registry_action(
        &mut self,
        kind: &str,
        a: &Value,
        from: &str,
        id: &str,
    ) -> Result<()> {
        let now = self.timestamp;
        let height = self.height;
        if matches!(
            kind,
            "registerName"
                | "certifyFile"
                | "sealedNote"
                | "proposeChange"
                | "fundProposal"
                | "fundService"
                | "upgradePayouts"
                | "proposeTarget"
        ) {
            check(
                self.accounts[from].balance >= UNITS_PER_OTH,
                "Insufficient registry funding",
            )?;
        }
        match kind {
            "publish" => publish(a, self.current(from)?, height)?,
            "proposeChange" | "fundProposal" | "fundService" | "upgradePayouts"
            | "proposeTarget" => self.propose_change(kind, a, from, id)?,
            "executeChange" => self.execute_change(a, id)?,
            "voteChange" => {
                fields(a, &["id", "yes"])?;
                let key = string(a, "id")?;
                let yes = a["yes"].as_bool().ok_or("Expected ballot")?;
                let c = self
                    .changes
                    .as_mut()
                    .and_then(|m| m.get_mut(key))
                    .ok_or("Unknown motion")?;
                let weight = *c.weights.get(from).ok_or("No active stake at snapshot")?;
                check(
                    c.closes > now && c.ballots.insert(from.into(), yes).is_none(),
                    "Closed or duplicate ballot",
                )?;
                add(if yes { &mut c.yes } else { &mut c.no }, weight)?;
            }
            "sealedNote" => {
                fields(a, &["to", "iv", "ciphertext"])?;
                let iv = string(a, "iv")?;
                let ciphertext = string(a, "ciphertext")?;
                check(
                    address(a, "to")? != from
                        && iv.len() == 16
                        && BASE64.decode(iv.as_bytes())?.len() == 12
                        && ciphertext.len() <= 2752
                        && (17..=2064).contains(&BASE64.decode(ciphertext.as_bytes())?.len()),
                    "Invalid sealed note",
                )?;
                let acc = self.current(from)?;
                check(
                    acc.last_note_height.is_none_or(|h| h < height),
                    "Only one note per sender per block",
                )?;
                acc.last_note_height = Some(height);
            }
            "certifyFile" => {
                fields(a, &["title", "digest", "size", "kind", "previous"])?;
                let digest = string(a, "digest")?;
                let files = self.certificates.get_or_insert_default();
                check(files.len() < 8192, "Certificate registry full")?;
                let (previous, version) = if a.get("previous").is_some() {
                    let before = string(a, "previous")?;
                    let old = files.get_mut(before).ok_or("Missing earlier version")?;
                    check(
                        old.issuer == from
                            && old.next.is_none()
                            && old.revoked_at.is_none()
                            && old.digest != digest,
                        "Invalid predecessor",
                    )?;
                    old.next = Some(id.into());
                    (Some(before.into()), old.version + 1)
                } else {
                    (None, 1)
                };
                files.insert(
                    id.into(),
                    Certificate {
                        issuer: from.into(),
                        height,
                        created_at: now,
                        title: string(a, "title")?.into(),
                        digest: digest.into(),
                        size: positive(a, "size")?,
                        kind: string(a, "kind")?.into(),
                        version,
                        previous,
                        next: None,
                        revoked_at: None,
                    },
                );
            }
            "revokeFile" => {
                fields(a, &["id"])?;
                let key = string(a, "id")?;
                let file = self
                    .certificates
                    .as_mut()
                    .and_then(|m| m.get_mut(key))
                    .ok_or("Unknown certificate")?;
                check(
                    file.issuer == from && file.revoked_at.is_none(),
                    "Only issuer may revoke live record",
                )?;
                file.revoked_at = Some(now);
            }
            "requestPay" => {
                fields(a, &["to", "amount", "reference", "expiresAt"])?;
                let to = address(a, "to")?;
                let n = amount(a)?;
                let reference = string(a, "reference")?;
                check(
                    to != from
                        && request_ref(reference)
                        && deadline(a, "expiresAt", now)? <= now + DAY,
                    "Invalid payment request",
                )?;
                let key = if invoice(reference) {
                    format!("{to}/{reference}/{n}")
                } else {
                    format!("{to}/{reference}")
                };
                let payer = self.current(from)?;
                let requests = payer.paid_requests.get_or_insert_default();
                check(
                    requests.len() < 4096 && requests.insert(key, id.into()).is_none(),
                    "Duplicate request or quota reached",
                )?;
                payer.debit(n)?;
                credit(&mut self.accounts, to, n, now)?;
                check(
                    self.current(to)?
                        .settled_invoices
                        .get_or_insert_default()
                        .insert(format!("{n}/{reference}"), id.into())
                        .is_none(),
                    "Already paid request",
                )?;
            }
            "registerName" | "renewName" | "offerName" | "cancelName" | "acceptName"
            | "sendName" => {
                let name = string(a, "name")?;
                check(valid_name(name), "Invalid name")?;
                let names = self.names.get_or_insert_default();
                if matches!(kind, "registerName" | "acceptName") {
                    check(
                        names
                            .values()
                            .filter(|r| r.owner == from && r.until > now)
                            .count()
                            < 8,
                        "Name limit exceeded",
                    )?;
                }
                if kind == "registerName" {
                    fields(a, &["name"])?;
                    check(
                        names
                            .get(name)
                            .map_or(names.len() < 4096, |n| n.until <= now),
                        "Unavailable name",
                    )?;
                    names.insert(
                        name.into(),
                        Name {
                            owner: from.into(),
                            revision: id.into(),
                            until: now + 365 * DAY,
                            offer: None,
                        },
                    );
                    return Ok(());
                }
                let n = names.get_mut(name).ok_or("Unknown name")?;
                check(
                    n.until > now && n.revision == string(a, "revision")?,
                    "Stale registration",
                )?;
                if kind == "sendName" {
                    fields(a, &["name", "revision", "to", "amount"])?;
                    let to = address(a, "to")?;
                    check(n.owner == to && to != from, "Wrong recipient")?;
                    let units = amount(a)?;
                    self.current(from)?.debit(units)?;
                    return credit(&mut self.accounts, to, units, now);
                }
                if kind == "acceptName" {
                    fields(a, &["name", "revision"])?;
                    check(
                        n.offer
                            .as_ref()
                            .is_some_and(|o| o.to == from && o.until > now),
                        "No current offer",
                    )?;
                    n.owner = from.into();
                    n.offer = None;
                } else {
                    check(n.owner == from, "Only owner may change registration")?;
                    match kind {
                        "offerName" => {
                            fields(a, &["name", "revision", "to"])?;
                            let to = address(a, "to")?;
                            check(from != to, "Self offer")?;
                            n.offer = Some(Offer {
                                to: to.into(),
                                until: n.until.min(now + DAY),
                            });
                        }
                        "renewName" => {
                            fields(a, &["name", "revision"])?;
                            check(n.until - now <= 30 * DAY, "Renewal window not open")?;
                            n.until += 365 * DAY;
                            n.offer = None;
                        }
                        _ => {
                            fields(a, &["name", "revision"])?;
                            check(n.offer.take().is_some(), "No offer to cancel")?;
                        }
                    }
                }
                n.revision = id.into();
            }
            _ => return Err("Unknown registry action".into()),
        }
        Ok(())
    }
}
