//! Authenticated observations are advisory. Only the journal can authorize a
//! local signature, and only a verified certificate may move a tip or clear
//! a reservation. Neither this report nor an RPC caller can release a lock.
use super::{Info, Seat};
use crate::{
    Result, execution,
    journal::Journal,
    vault::{Enrollment, Identity},
};
use data_encoding::BASE64;
use serde_json::{Value, json};
use std::collections::BTreeMap;

type Pin = Option<String>;

/// Sign only a fixed attendance action derived from the locked local journal.
/// No payload, nonce, sender or destination is accepted from a network caller.
pub(super) fn attendance(log: &Journal, cfg: &Enrollment, key: &Identity) -> Result<Value> {
    if !log.active(cfg)? || log.pending().is_some() || log.permit().is_some() {
        return Err("Attendance requires an active seat with a clear journal".into());
    }
    let state = log.reader()?.state();
    let head = log.progress()?;
    let from = key.signer.address()?;
    let nonce =
        crate::next_transaction_sequence(state["accounts"][&from]["nonce"].as_u64().unwrap_or(0))?;
    let economy = &state["economy"];
    let anchor = economy["participation"]["anchor"]
        .as_str()
        .unwrap_or(&head.network);
    let tx = json!({
        "chainId":crate::CHAIN_ID, "from":from, "nonce":nonce,
        "publicKey":BASE64.encode(&key.signer.public_key()),
        "action":{"network":head.network, "type":"participate", "validator":key.id,
            "policy":if cfg.operator_checkins {"checkin-v2"} else {"checkin-v1"},
            "epoch":economy["epoch"], "anchor":anchor}
    });
    let mut msg = b"OTH/v1/transaction\0".to_vec();
    msg.extend(crate::verify::canonical(&tx)?);
    let signature = key.signer.sign_envelope(&msg)?;
    let tx = crate::transfer::complete_transfer(tx, &msg, &signature)?;
    let time = state["timestamp"].as_u64().ok_or("Missing parent time")? + 1;
    execution::apply_block(
        state,
        std::slice::from_ref(&tx),
        head.height + 1,
        time.max(super::now()?),
    )?;
    Ok(tx)
}

#[derive(Default)]
pub(super) struct Support {
    // Separate free voters by *their own* persisted handoff commitment.
    free: BTreeMap<Pin, usize>,
    locked: BTreeMap<(String, Pin), usize>,
}

impl Support {
    pub fn observe(&mut self, info: &Info) {
        if let Some(hash) = &info.held {
            *self
                .locked
                .entry((hash.clone(), info.permit.clone()))
                .or_default() += 1;
        } else {
            *self.free.entry(info.permit.clone()).or_default() += 1;
        }
    }
    pub fn unlocked(&self, permit: &Pin) -> usize {
        self.free.get(permit).copied().unwrap_or_default()
    }
    pub fn candidates(&self, quorum: usize) -> Vec<(String, Pin, usize)> {
        let mut groups = self
            .locked
            .iter()
            .filter(|((_, pin), count)| self.unlocked(pin) + **count >= quorum)
            .map(|((hash, pin), count)| (hash.clone(), pin.clone(), *count))
            .collect::<Vec<_>>();
        // BTreeMap gives a deterministic digest tie-break for matching counts.
        groups.sort_by_key(|(_, _, count)| std::cmp::Reverse(*count));
        groups
    }
}

impl Seat {
    pub(super) fn peer_health(&self) -> Result<Value> {
        let _round = self
            .round
            .try_lock()
            .map_err(|_| "Another local round is active")?;
        let local = self.info()?;
        let mut observed = BTreeMap::from([(self.id, local.clone())]);
        for session in self.peers() {
            observed.insert(session.channel.peer(), session.info);
        }
        let guard = self.chain()?;
        let head = guard.progress()?;
        if head.tip != local.tip {
            return Err("Certified head changed during the probe, retry".into());
        }
        let active = guard.active(&self.cfg)?;
        let threshold = self.quorum()?;
        let mut support = Support::default();
        let mut synced = Vec::new();
        let mut rows = Vec::new();
        for id in 1..=self.cfg.transport_keys.len() as u8 {
            let Some(info) = observed.get(&id) else {
                rows.push(json!({"id":id,"status":"unreachable"}));
                continue;
            };
            let status = if info.height > head.height {
                "ahead"
            } else if info.height < head.height {
                "behind"
            } else if info.tip != head.tip {
                "differentTip"
            } else if !active {
                "inactive"
            } else {
                support.observe(info);
                synced.push(id);
                "synced"
            };
            rows.push(
                json!({"id":id,"status":status,"height":info.height,"tip":info.tip,
                "reservation":info.held,"permit":info.permit}),
            );
        }
        let candidates = support
            .candidates(threshold)
            .into_iter()
            .map(|(hash, pin, count)| {
                json!({"hash":hash,"permit":pin,"held":count,
                "unlocked":support.unlocked(&pin)})
            })
            .collect::<Vec<_>>();
        let permit = support
            .free
            .iter()
            .find_map(|(pin, &n)| if n >= threshold { pin.as_deref() } else { None });
        Ok(json!({
            "seat":self.id, "commitment":self.cfg.commitment()?, "head":head, "active":active,
            "quorum":threshold, "synced":synced, "peers":rows, "advisory":true,
            "availableForNewBatch":support.unlocked(&None),
            "handoffWithQuorum":permit, "reservationCandidates":candidates
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn conflicting_permits_cannot_inflate_reservation_support() {
        let mut support = Support::default();
        let info = Info {
            height: 5,
            tip: "a".repeat(64),
            held: Some("b".repeat(64)),
            permit: None,
        };
        support.observe(&info);
        support.observe(&Info {
            held: None,
            ..info.clone()
        });
        support.observe(&Info {
            held: None,
            permit: Some("c".repeat(64)),
            ..info.clone()
        });
        assert!(support.candidates(3).is_empty());
        support.observe(&Info { held: None, ..info });
        assert_eq!(support.candidates(3), vec![("b".repeat(64), None, 1)]);
    }
}
