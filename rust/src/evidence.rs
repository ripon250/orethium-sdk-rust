//! A slash requires two independently authenticated votes by the enrolled
//! seat, bound to different complete block bodies at a single past height.
use super::*;
use crate::verify::{digest, verify_envelope, vote_message};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Evidence {
    validator: u8,
    height: u64,
    penalty: u64,
    reporter: String,
    hashes: [String; 2],
}

fn checked_vote(record: &str, id: u8, key: &[u8], committee: usize) -> Result<(u64, String)> {
    check(record.len() <= 384 * 1024, "Oversized evidence")?;
    let block: Value = serde_json::from_str(record)?;
    let height = assets::positive(&block, "height")?;
    let timestamp = assets::positive(&block, "timestamp")?;
    let hash = string(&block, "hash")?;
    let prev = string(&block, "prevHash")?;
    let root = string(&block, "stateRoot")?;
    let votes = block["votes"].as_array().ok_or("Missing evidence votes")?;
    check(
        valid_hash(hash)
            && valid_hash(prev)
            && valid_hash(root)
            && block["txs"].is_array()
            && votes.len() <= committee,
        "Invalid signed evidence header",
    )?;
    let mut body = json!({"height":height,"timestamp":timestamp,"prevHash":prev,"stateRoot":root,"txs":block["txs"]});
    if let Some(handoff) = block.get("handoff") {
        body["handoff"] = handoff.clone();
    }
    check(
        digest("BLOCK", &body)? == hash,
        "Evidence block digest mismatch",
    )?;
    let mut matches = votes.iter().filter(|v| v["id"] == id);
    let vote = matches.next().ok_or("Missing validator vote")?;
    check(matches.next().is_none(), "Duplicate evidence vote")?;
    let signature = BASE64.decode(string(vote, "signature")?.as_bytes())?;
    verify_envelope(key, &vote_message(id, hash), &signature)?;
    Ok((height, hash.into()))
}

impl State {
    pub(super) fn report_double_vote(&mut self, reporter: &str, a: &Value) -> Result<()> {
        fields(a, &["validator", "first", "second"])?;
        number(a, "validator")?;
        let n = self.validator_keys.len();
        let i = seat(a, n)?;
        let id = (i + 1) as u8;
        let first = string(a, "first")?;
        check(first.len() <= 384 * 1024, "Oversized evidence")?;
        let reference: Value = serde_json::from_str(first)?;
        let epoch_height = assets::positive(&reference, "height")?;
        let key = BASE64.decode(self.signing_keys(epoch_height)[i].as_bytes())?;
        let (height, first) = checked_vote(string(a, "first")?, id, &key, n)?;
        let (other, second) = checked_vote(string(a, "second")?, id, &key, n)?;
        check(
            height == other && height < self.height && first != second,
            "Expected two different votes at the same past height",
        )?;
        let reference = format!("{id}:{height}");
        let e = &mut self.economy;
        let v = &mut e.validators[i];
        let penalty = v.self_stake / 10;
        check(
            penalty > 0 && !e.evidence.contains_key(&reference),
            "Duplicate evidence or insufficient bond",
        )?;
        subtract(&mut v.self_stake, penalty)?;
        add(&mut v.slashed, penalty)?;
        // The penalty is a protocol credit and does not touch spending day.
        add(
            &mut self
                .accounts
                .get_mut(&self.treasury)
                .ok_or("Missing treasury")?
                .balance,
            penalty,
        )?;
        let mut hashes = [first, second];
        hashes.sort();
        e.evidence.insert(
            reference,
            Evidence {
                validator: id,
                height,
                penalty,
                reporter: reporter.into(),
                hashes,
            },
        );
        Ok(())
    }

    pub(super) fn check_evidence(&self) -> Result<()> {
        let e = &self.economy;
        let mut penalties = vec![Vec::new(); e.validators.len()];
        for (key, r) in &e.evidence {
            let id = usize::from(r.validator);
            check(
                (1..=e.validators.len()).contains(&id)
                    && key == &format!("{id}:{}", r.height)
                    && r.height > 0
                    && r.height < self.height
                    && self.accounts.contains_key(&r.reporter)
                    && r.hashes.iter().all(|h| valid_hash(h))
                    && r.hashes[0] < r.hashes[1],
                "Invalid penalty record",
            )?;
            penalties[id - 1].push(r.penalty);
        }
        for (v, records) in e.validators.iter().zip(&mut penalties) {
            // Penalties only decrease as the remaining self-bond shrinks.
            // Snapshot map order need not equal the order of adjudication.
            records.sort_unstable_by(|a, b| b.cmp(a));
            let mut bond = BOND;
            for amount in records {
                check(
                    *amount > 0 && *amount == bond / 10,
                    "Inconsistent penalty schedule",
                )?;
                bond -= *amount;
            }
            check(bond == v.self_stake, "Missing penalty evidence")?;
        }
        Ok(())
    }
}
