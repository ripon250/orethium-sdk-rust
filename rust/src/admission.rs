//! Optional offline checks before the ordinary operator handoff permit.
//! Endorsements and incoming-seat proofs are separate from block votes.
//! No key is exported. Every seat replays its own journal and independently
//! derives the stake commitments from the same certified parent.
use super::now;
use crate::{
    Result,
    execution::{self, Handoff},
    journal::Journal,
    quorum_for, valid_hash,
    vault::{self, Enrollment, Identity},
    verify::verify_envelope,
};
use data_encoding::{BASE64, HEXLOWER};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{ErrorKind, Read},
    path::{Path, PathBuf},
};

const WINDOW_MS: u64 = 86_400_000;
const MAX_MOTION: u64 = 1024 * 1024;
const MAX_REPORT: u64 = 65_536;
const MAX_PLAN: u64 = 8192;

// No directory enumeration, JSON extensions or caller-provided report names.
fn read(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > limit {
        return Err("Invalid governance file or size".into());
    }
    let mut data = Vec::with_capacity(meta.len() as usize);
    File::open(path)?.take(limit + 1).read_to_end(&mut data)?;
    if data.len() as u64 != meta.len() {
        return Err("Governance file changed".into());
    }
    Ok(data)
}
fn sha256(bytes: &[u8]) -> String {
    HEXLOWER.encode(&Sha256::digest(bytes))
}

fn weights(state: &Value, n: usize) -> Result<Vec<u64>> {
    let rows = state["economy"]["validators"]
        .as_array()
        .filter(|v| v.len() == n)
        .ok_or("Invalid stake table")?;
    rows.iter()
        .enumerate()
        .map(|(i, row)| {
            let own = row["selfStake"]
                .as_u64()
                .filter(|&amount| amount > 0)
                .ok_or("No self bond")?;
            let active = row["active"].as_u64().ok_or("Invalid active delegation")?;
            if row["id"] != i + 1
                || row["delegated"]
                    .as_u64()
                    .is_none_or(|amount| amount < active)
            {
                return Err("Unordered or inconsistent stake".into());
            }
            own.checked_add(active)
                .ok_or_else(|| "Invalid stake weight".into())
        })
        .collect()
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Plan {
    version: u8,
    genesis: String,
    current: String,
    target: String,
    height: u64,
    tip: String,
    state_root: String,
    challenge: String,
    issued_at: u64,
    expires_at: u64,
    motion_sha256: String,
    retained: Vec<u8>,
    active_weights: Vec<u64>,
    projected_weights: Vec<u64>,
}
impl Plan {
    fn validate_time(&self, at: u64) -> Result<()> {
        if self.issued_at > at
            || at >= self.expires_at
            || self.issued_at.checked_add(WINDOW_MS) != Some(self.expires_at)
        {
            return Err("Admission plan expired or not yet valid".into());
        }
        Ok(())
    }
    fn derive(
        current: &Enrollment,
        target: &Enrollment,
        log: &Journal,
        challenge: &str,
        issued_at: u64,
        motion: &Path,
    ) -> Result<Self> {
        current.check_successor(target)?;
        if !valid_hash(challenge)
            || challenge.bytes().all(|b| b == b'0')
            || !log.active(current)?
            || log.active(target)?
            || log.pending().is_some()
            || log.permit().is_some()
        {
            return Err("Admission requires a fresh challenge and an unlocked current head".into());
        }
        let n = current.transport_keys.len();
        for cfg in [current, target] {
            if cfg.hosts.iter().collect::<BTreeSet<_>>().len() != n {
                return Err("Governed rosters require distinct private endpoints per seat".into());
            }
        }
        let h = log.progress()?;
        let state = log.reader()?.state();
        let handoff = Handoff {
            keys: target.successors.clone(),
            commitment: target.commitment()?,
            operator_checkins: target.operator_checkins,
            retained: target.retained.clone(),
        };
        // Replay the real handoff rules, including the operator key history
        // and any delegation activation at the epoch boundary.
        let next_time = state["timestamp"]
            .as_u64()
            .and_then(|t| t.checked_add(1))
            .ok_or("Invalid parent time")?;
        let next = execution::apply_candidate(
            state,
            &[],
            h.height.checked_add(1).ok_or("Invalid height")?,
            next_time,
            Some(&handoff),
        )?;
        let plan = Self {
            version: 22,
            genesis: h.genesis,
            current: current.commitment()?,
            target: handoff.commitment,
            height: h.height,
            tip: h.tip,
            state_root: h.state_root,
            challenge: challenge.to_owned(),
            issued_at,
            expires_at: issued_at
                .checked_add(WINDOW_MS)
                .ok_or("Invalid admission window")?,
            motion_sha256: sha256(&read(motion, MAX_MOTION)?),
            retained: target.retained.clone(),
            active_weights: weights(state, n)?,
            projected_weights: weights(&next, n)?,
        };
        plan.validate_time(now()?)?;
        Ok(plan)
    }
    fn verify(
        &self,
        current: &Enrollment,
        target: &Enrollment,
        pin: &str,
        reports: &Path,
        authorizing_seat: Option<u8>,
    ) -> Result<Value> {
        let old = current.keys()?;
        let new = target.keys()?;
        let mut incumbent = BTreeSet::new();
        let mut incoming = BTreeSet::new();
        for (i, public) in old.iter().enumerate() {
            let id = (i + 1) as u8;
            if Report::verify(reports, Role::Incumbent, id, pin, public)? {
                incumbent.insert(id);
            }
            let offered = Report::verify(reports, Role::Incoming, id, pin, &new[i])?;
            if self.retained.contains(&id) == offered {
                return Err("Expected exactly one acceptance for each incoming seat".into());
            }
            if offered {
                incoming.insert(id);
            }
        }
        if authorizing_seat.is_some_and(|id| !incumbent.contains(&id)) {
            return Err("Local endorsement required".into());
        }
        let tally = tally(
            &incumbent,
            &self.retained,
            &self.active_weights,
            &self.projected_weights,
        )?;
        self.validate_time(now()?)?;
        Ok(
            json!({"planSHA256":pin,"target":self.target,"tip":self.tip,"height":self.height,
            "incumbents":incumbent,"incoming":incoming,"tally":tally,"authorized":false,
            "physicalIndependenceVerified":false,"publicLaunch":false}),
        )
    }
}

// Count each authenticated, incumbent seat once. Prospective entrants cannot
// sign on behalf of current stake. Checked arithmetic never rounds a two-thirds tie up.
fn tally(approved: &BTreeSet<u8>, retained: &[u8], before: &[u64], after: &[u64]) -> Result<Value> {
    let n = before.len();
    let quorum = usize::from(quorum_for(n)?);
    if n != after.len()
        || retained.len() >= n
        || retained.windows(2).any(|w| w[0] >= w[1])
        || approved
            .iter()
            .chain(retained)
            .any(|&id| id == 0 || usize::from(id) > n)
        || approved.len() < quorum
    {
        return Err("Insufficient current seats or invalid tally".into());
    }
    // Every replacement acceptance has already been checked. Only endorsed
    // retained seats are counted towards readiness of the resulting roster.
    let ready = n - retained.len() + retained.iter().filter(|id| approved.contains(id)).count();
    if ready < quorum {
        return Err("Insufficient successor readiness".into());
    }
    let sum = |stake: &[u64]| -> Result<Value> {
        let mut total = 0u64;
        let mut signed = 0u64;
        for (i, &amount) in stake.iter().enumerate() {
            if amount == 0 {
                return Err("Unbonded seat".into());
            }
            total = total.checked_add(amount).ok_or("Stake total overflow")?;
            if approved.contains(&((i + 1) as u8)) {
                signed = signed.checked_add(amount).ok_or("Endorsement overflow")?;
            }
        }
        if u128::from(signed) * 3 <= u128::from(total) * 2 {
            return Err("Require more than two thirds of active and projected stake".into());
        }
        Ok(json!({"signed":signed,"total":total}))
    };
    Ok(json!({"quorum":quorum,"readySeats":ready,"current":sum(before)?,"projected":sum(after)?}))
}

#[derive(Serialize, Deserialize, Copy, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
enum Role {
    Incumbent,
    Incoming,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Report {
    seat: u8,
    role: Role,
    plan: String,
    signature: String,
}
impl Report {
    fn path(dir: &Path, role: Role, id: u8) -> PathBuf {
        let label = match role {
            Role::Incumbent => "endorse",
            Role::Incoming => "accept",
        };
        dir.join(format!("{label}-{id}.json"))
    }
    fn bytes(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&(
            "OTH/operator/admission/22",
            self.role,
            self.seat,
            &self.plan,
        ))?)
    }
    fn sign(dir: &Path, role: Role, key: &Identity, pin: &str, plan: &Plan) -> Result<Value> {
        if role == Role::Incoming && plan.retained.contains(&key.id) {
            return Err("Retained seats cannot accept as entrants".into());
        }
        let mut row = Self {
            seat: key.id,
            role,
            plan: pin.into(),
            signature: String::new(),
        };
        let bytes = row.bytes()?;
        let signature = key.signer.sign_envelope(&bytes)?;
        verify_envelope(&key.signer.public_key(), &bytes, &signature)?;
        row.signature = BASE64.encode(&signature);
        plan.validate_time(now()?)?;
        vault::create(&Self::path(dir, role, key.id), &serde_json::to_vec(&row)?)?;
        Ok(
            json!({"seat":row.seat,"role":role,"planSHA256":pin,"authorized":false,"publicLaunch":false}),
        )
    }
    fn verify(dir: &Path, role: Role, seat: u8, pin: &str, public: &str) -> Result<bool> {
        let path = Self::path(dir, role, seat);
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e.into()),
            Ok(_) => {}
        }
        let row: Self = serde_json::from_slice(&read(&path, MAX_REPORT)?)?;
        if row.seat != seat || row.role != role || row.plan != pin || row.signature.len() != 51_968
        {
            return Err("Wrong admission proof context".into());
        }
        let sig = BASE64.decode(row.signature.as_bytes())?;
        let key = BASE64.decode(public.as_bytes())?;
        if key.first() != Some(&4)
            || sig.first() != Some(&4)
            || BASE64.encode(&sig) != row.signature
        {
            return Err("Noncanonical Suite 04 proof".into());
        }
        verify_envelope(&key, &row.bytes()?, &sig)?;
        Ok(true)
    }
}

pub(super) fn command(args: &[String]) -> Result<Value> {
    let [op, dir, pin, next, next_pin, tail @ ..] = args else {
        return Err("Missing roster pins".into());
    };
    let dir = Path::new(dir);
    let next = Path::new(next);
    let current = Enrollment::load(dir, pin)?;
    let target = Enrollment::load(next, next_pin)?;
    current.check_successor(&target)?;
    let (local, cfg) = if op == "accept-seat" {
        (next, &target)
    } else {
        (dir, &current)
    };
    let key = vault::open(local, cfg, &vault::read_password()?)?;
    let mut journal = Journal::open(local, key.id, cfg)?;
    if op == "admission-plan" {
        let [challenge, motion, output] = tail else {
            return Err("Supply challenge, motion and output".into());
        };
        let plan = Plan::derive(
            &current,
            &target,
            &journal,
            challenge,
            now()?,
            Path::new(motion),
        )?;
        let bytes = serde_json::to_vec(&plan)?;
        vault::create(Path::new(output), &bytes)?;
        return Ok(
            json!({"planSHA256":sha256(&bytes),"plan":plan,"authorized":false,"publicLaunch":false}),
        );
    }
    let [file, digest, motion, directory] = tail else {
        return Err("Supply plan, digest, motion and reports directory".into());
    };
    let reports = Path::new(directory);
    let bytes = read(Path::new(file), MAX_PLAN)?;
    if !fs::symlink_metadata(reports)?.is_dir() || !valid_hash(digest) || sha256(&bytes) != *digest
    {
        return Err("Invalid reports directory or plan digest".into());
    }
    let plan: Plan = serde_json::from_slice(&bytes)?;
    plan.validate_time(now()?)?;
    if plan
        != Plan::derive(
            &current,
            &target,
            &journal,
            &plan.challenge,
            plan.issued_at,
            Path::new(motion),
        )?
    {
        return Err("Admission plan does not match local replay or motion".into());
    }
    match op.as_str() {
        "endorse" => Report::sign(reports, Role::Incumbent, &key, digest, &plan),
        "accept-seat" => Report::sign(reports, Role::Incoming, &key, digest, &plan),
        "governance" => plan.verify(&current, &target, digest, reports, None),
        "authorize-governed" => {
            let mut verified = plan.verify(&current, &target, digest, reports, Some(key.id))?;
            // The existing durable permit path repeats signer and roster
            // checks while we still hold the same exclusive journal lock.
            verified["permit"] = journal.authorize(&current, &key.signer, &target)?;
            verified["authorized"] = json!(true);
            Ok(verified)
        }
        _ => Err("Unknown admission operation".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn queued_delegation_waits_for_activation_and_cannot_replace_an_existing_bond() {
        let mut state =
            json!({"economy":{"validators":[{"id":1,"selfStake":10,"active":2,"delegated":7}]}});
        assert_eq!(weights(&state, 1).unwrap(), [12]);
        state["economy"]["validators"][0]["active"] = json!(7);
        assert_eq!(weights(&state, 1).unwrap(), [17]);
        state["economy"]["validators"][0]["active"] = json!(8);
        assert!(weights(&state, 1).is_err());
        state["economy"]["validators"][0]["active"] = json!(7);
        state["economy"]["validators"][0]["selfStake"] = json!(0);
        assert!(weights(&state, 1).is_err());
    }
    #[test]
    fn independently_require_seat_and_active_stake_quorums_on_both_sides() {
        let yes = BTreeSet::from([1, 2, 3]);
        assert!(tally(&yes, &[1, 2, 3], &[1; 4], &[1; 4]).is_ok());
        assert!(tally(&yes, &[], &[2, 1, 1, 2], &[1; 4]).is_err());
        assert!(tally(&yes, &[1, 3], &[1; 4], &[1, 1, 1, 100]).is_err());
        assert!(
            tally(
                &BTreeSet::from([1, 2]),
                &[],
                &[100, 100, 1, 1],
                &[100, 100, 1, 1]
            )
            .is_err()
        );
        assert!(tally(&yes, &[1, 1, 2], &[1; 4], &[1; 4]).is_err());
        assert!(tally(&yes, &[], &[u64::MAX; 4], &[1; 4]).is_err());
        let seven = BTreeSet::from([1, 2, 3, 4, 7]);
        assert!(tally(&seven, &[1, 2, 3, 4, 5, 6], &[1; 7], &[1; 7]).is_ok());
        assert!(tally(&seven, &[1, 2, 3, 4, 5, 6], &[1; 7], &[1, 1, 1, 1, 5, 5, 1]).is_err());
    }
}
