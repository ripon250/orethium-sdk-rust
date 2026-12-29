//! Suite 04 replica. Verify a certificate and re-execute its transitions before
//! publishing a new head. The host authenticates live peers and persists vote
//! locks. This process has no signing keys and never manufactures votes.

use super::{
    Block, Client, Committee, DAY, MAX_SAFE, Result, ValidatorKey, digest, quorum_for,
    valid_address, valid_hash, validator_keys, verify_votes,
};
use crate::execution::{apply_candidate, leader_order, state_root, validate_state};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    io::{self, BufRead, Read, Write},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const SKEW_MS: u64 = 30_000;
const FRAME_LIMIT: usize = 4 * 1024 * 1024;

/// A progress report contains only public commitments, counters and seat IDs.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Progress {
    pub genesis: String,
    pub network: String,
    pub tip: String,
    pub state_root: String,
    pub height: u64,
    pub votes: u64,
    pub transactions: u64,
    pub leader_order: Vec<u8>,
}

/// Live proposals carry a peer identity through the authenticated transport.
/// Historical certificates bind each voter and block hash, but do not sign
/// the vote order. Never infer the authenticated proposer from votes[0].
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Proposal {
    height: u64,
    hash: String,
    prev_hash: String,
    timestamp: u64,
    state_root: String,
    txs: Vec<Value>,
    #[serde(default, deserialize_with = "super::parse_handoff")]
    handoff: Option<crate::execution::Handoff>,
}

impl From<Proposal> for Block {
    fn from(p: Proposal) -> Self {
        Self {
            height: p.height,
            hash: p.hash,
            prev_hash: p.prev_hash,
            timestamp: p.timestamp,
            state_root: p.state_root,
            txs: p.txs,
            votes: vec![],
            handoff: p.handoff,
        }
    }
}

/// Distinct members of the enrolled committee, never a quorum computed from
/// the number of peers that happen to be reachable.
fn members(ids: &[u8], count: usize) -> Result<BTreeSet<u8>> {
    let set = ids.iter().copied().collect::<BTreeSet<_>>();
    if set.len() != ids.len() || set.iter().any(|&id| id == 0 || usize::from(id) > count) {
        return Err("Duplicate or unknown validator seat".into());
    }
    Ok(set)
}

fn check_election(
    order: &[u8],
    proposer: u8,
    eligible: &[u8],
    locks: &[u8],
    timestamp: u64,
    now: u64,
) -> Result<()> {
    let count = order.len();
    let quorum = usize::from(quorum_for(count)?);
    let live = members(eligible, count)?;
    if live.len() < quorum || order.iter().find(|id| live.contains(id)) != Some(&proposer) {
        return Err("Missing quorum or incorrect proposer for live committee".into());
    }
    let held = members(locks, count)?;
    if !held.is_subset(&live) || timestamp > now.saturating_add(SKEW_MS) {
        return Err("Unknown lock holder or future proposal".into());
    }
    if timestamp.saturating_add(SKEW_MS) < now && held.len() < quorum - count / 3 {
        return Err("Stale proposal requires matching authenticated vote locks".into());
    }
    Ok(())
}

// Private, single-use execution result. Only this replica can produce it from
// its current parent. Never accept state supplied by a peer, the wallet or a
// disk checkpoint. Keep the full transaction values, including both signatures,
// so even a matching identifier alone can never select a cached result.
struct Prepared {
    proposal: Block,
    next: Value,
}

impl Prepared {
    fn matches(&self, block: &Block) -> bool {
        let p = &self.proposal;
        block.handoff.is_none()
            && p.handoff.is_none()
            && block.hash == p.hash
            && block.prev_hash == p.prev_hash
            && block.height == p.height
            && block.timestamp == p.timestamp
            && block.state_root == p.state_root
            && block.txs == p.txs
    }
}

/// In-memory state can only be initialized at pinned genesis. Reopen by
/// replaying the certified archive, never by trusting an unverified snapshot.
pub struct Replica {
    keys: Vec<ValidatorKey>,
    state: Value,
    head: Progress,
    pub(crate) recent: Option<crate::rpc::Recent>,
    prepared: Option<Prepared>,
    timestamp: u64,
}

impl Replica {
    pub fn from_genesis(pin: &str, state: Value) -> Result<Self> {
        if !valid_hash(pin) || state["height"] != 0 || state["timestamp"] != 0 {
            return Err("Expected pinned genesis at height zero".into());
        }
        validate_state(&state)?;
        let encoded: Vec<String> = serde_json::from_value(state["validatorKeys"].clone())
            .map_err(|_| "Missing validator enrollment")?;
        let keys = validator_keys(&encoded)?;
        if keys.iter().any(|key| key.suite() != 4) {
            return Err("Native replica requires Suite 04 validators".into());
        }
        let root = state_root(&state)?;
        let genesis = digest(
            "GENESIS",
            &json!({
                "keys":encoded, "block":{
                    "height":0, "timestamp":0, "prevHash":"0".repeat(64), "txs":[], "stateRoot":root
                }
            }),
        )?;
        if genesis != pin {
            return Err("Trusted genesis pin mismatch".into());
        }
        let head = Progress {
            genesis: genesis.clone(),
            network: state["network"]
                .as_str()
                .ok_or("Missing genesis network")?
                .to_owned(),
            tip: genesis,
            state_root: root,
            height: 0,
            votes: 0,
            transactions: 0,
            leader_order: leader_order(&state)?,
        };
        Ok(Self {
            keys,
            state,
            head,
            recent: None,
            prepared: None,
            timestamp: 0,
        })
    }

    /// Connect using an independently supplied pin. Even if an endpoint
    /// changes between reads, the genesis body must reproduce this pin.
    pub fn connect(client: &Client, pin: &str) -> Result<Self> {
        if !valid_hash(pin) {
            return Err("Expected a lowercase hexadecimal genesis pin".into());
        }
        let committee: Committee = client.get("committee")?;
        if committee.genesis["validatorKeys"] != json!(committee.keys) {
            return Err("Committee and genesis keys differ".into());
        }
        Self::from_genesis(pin, committee.genesis)
    }

    pub fn state(&self) -> &Value {
        &self.state
    }

    pub fn progress(&self) -> Result<Progress> {
        Ok(self.head.clone())
    }

    /// Return only the public balance and nonce projection, never the
    /// controller, policy or authority records of this account.
    pub fn account(&self, address: &str) -> Result<Value> {
        if !valid_address(address) {
            return Err("Invalid OTH address or checksum".into());
        }
        let row = &self.state["accounts"][address];
        let mut out = json!({"address":address});
        for name in ["balance", "staked", "nonce", "rewards", "mined"] {
            out[name] = json!(row[name].as_u64().unwrap_or(0));
        }
        Ok(out)
    }

    fn check_header(&self, block: &Block) -> Result<()> {
        if self.head.height.checked_add(1) != Some(block.height)
            || block.prev_hash != self.head.tip
            || block.timestamp <= self.timestamp
            || block.timestamp >= MAX_SAFE - 365 * DAY
            || block.txs.len() > 4096
            || !valid_hash(&block.state_root)
            || !valid_hash(&block.hash)
            || block.hash != digest("BLOCK", &block.body())?
        {
            return Err("Invalid block link, height, timestamp or commitment".into());
        }
        block.check_limits(4)
    }

    fn execute(&self, block: &Block) -> Result<Value> {
        let next = apply_candidate(
            &self.state,
            &block.txs,
            block.height,
            block.timestamp,
            block.handoff.as_ref(),
        )?;
        if state_root(&next)? != block.state_root {
            return Err("Native execution disagrees with proposed state root".into());
        }
        Ok(next)
    }

    /// Check a live proposal before its host acquires the persistent vote lock.
    /// The trusted caller must supply authenticated peer identities and only
    /// locks matching this candidate's exact parent, height and hash.
    pub fn check_proposal(
        &self,
        proposer: u8,
        eligible: &[u8],
        locks: &[u8],
        body: Value,
        now: u64,
    ) -> Result<(String, String)> {
        let block = self.inspect(proposer, eligible, locks, body, now)?;
        self.execute(&block)?;
        Ok((block.hash, block.state_root))
    }

    fn inspect(
        &self,
        proposer: u8,
        eligible: &[u8],
        locks: &[u8],
        body: Value,
        now: u64,
    ) -> Result<Block> {
        let proposal: Proposal =
            serde_json::from_value(body).map_err(|_| "Invalid unsigned proposal fields")?;
        let block = Block::from(proposal);
        check_election(
            &self.head.leader_order,
            proposer,
            eligible,
            locks,
            block.timestamp,
            now,
        )?;
        self.check_header(&block)?;
        Ok(block)
    }

    // Validate election and time on every attempt, even for a repeated
    // proposal. A cache hit replaces only deterministic execution, never the
    // reservation, signer authorization, quorum or certificate checks.
    pub(crate) fn prepare_proposal(
        &mut self,
        proposer: u8,
        eligible: &[u8],
        locks: &[u8],
        body: Value,
        now: u64,
    ) -> Result<(String, String)> {
        let block = self.inspect(proposer, eligible, locks, body, now)?;
        let result = (block.hash.clone(), block.state_root.clone());
        if self.prepared.as_ref().is_none_or(|p| !p.matches(&block)) {
            let next = self.execute(&block)?;
            self.prepared = block.handoff.is_none().then_some(Prepared {
                proposal: block,
                next,
            });
        }
        Ok(result)
    }

    /// Produce a local proposal under the journal lock. The same private
    /// successor can be reused at reservation and finality. Only ordinary
    /// transaction blocks are staged. Roster changes always execute afresh.
    #[cfg(feature = "node")]
    pub(crate) fn propose(
        &mut self,
        head: &Progress,
        txs: &[Value],
        handoff: Option<&Value>,
        now: u64,
    ) -> Result<Value> {
        if self.head.tip != head.tip || self.head.height != head.height {
            return Err("Proposal parent changed".into());
        }
        let height = head.height.checked_add(1).ok_or("Height overflow")?;
        let timestamp = now.max(self.timestamp.saturating_add(1));
        let transition = handoff.cloned().map(serde_json::from_value).transpose()?;
        let next = apply_candidate(&self.state, txs, height, timestamp, transition.as_ref())?;
        let mut block = Block {
            height,
            timestamp,
            txs: txs.to_vec(),
            prev_hash: head.tip.clone(),
            hash: String::new(),
            state_root: state_root(&next)?,
            votes: vec![],
            handoff: transition,
        };
        let mut body = block.body();
        // A handoff must retain the precise representation approved by the
        // operator. Deserialization may otherwise omit a default-valued field.
        if let Some(change) = handoff {
            body["handoff"] = change.clone();
        }
        block.hash = digest("BLOCK", &body)?;
        body["hash"] = json!(block.hash);
        self.check_header(&block)?;
        self.prepared = block.handoff.is_none().then_some(Prepared {
            proposal: block,
            next,
        });
        Ok(body)
    }

    /// Commit a certified successor. No local clock or live peer availability
    /// enters replay. A rejected block leaves all published state unchanged.
    pub fn commit(&mut self, block: Value) -> Result<Progress> {
        let block: Block =
            serde_json::from_value(block).map_err(|_| "Malformed certified block")?;
        self.commit_block(block)
    }

    fn commit_block(&mut self, block: Block) -> Result<Progress> {
        self.commit_inner(block, || Ok(()))
    }

    /// The journal writer runs after certificate and state verification, before
    /// the new head becomes visible. Any write failure leaves this replica unchanged.
    #[cfg(feature = "node")]
    pub(crate) fn commit_durable(
        &mut self,
        value: &Value,
        persist: impl FnOnce() -> Result<()>,
    ) -> Result<Progress> {
        self.commit_inner(serde_json::from_value(value.clone())?, persist)
    }

    fn commit_inner(
        &mut self,
        block: Block,
        persist: impl FnOnce() -> Result<()>,
    ) -> Result<Progress> {
        self.check_header(&block)?;
        verify_votes(&block, &self.keys)?;
        let next = match self.prepared.take() {
            Some(p) if p.matches(&block) => {
                if state_root(&p.next)? != block.state_root {
                    return Err("Prepared state commitment mismatch".into());
                }
                p.next
            }
            _ => self.execute(&block)?,
        };
        let head = Progress {
            height: block.height,
            tip: block.hash,
            state_root: block.state_root,
            votes: self
                .head
                .votes
                .checked_add(block.votes.len() as u64)
                .ok_or("Vote count overflow")?,
            transactions: self
                .head
                .transactions
                .checked_add(block.txs.len() as u64)
                .ok_or("Transaction count overflow")?,
            leader_order: leader_order(&next)?,
            ..self.head.clone()
        };
        let successor = block
            .handoff
            .as_ref()
            .map(|h| validator_keys(&h.keys))
            .transpose()?;
        persist()?;
        if let Some(keys) = successor {
            self.keys = keys;
        }
        // Reader indexing is opt-in and only observes a certified, executed,
        // durably accepted block. No lookup data participates in consensus.
        if let Some(recent) = &mut self.recent {
            recent.record(&head, block.timestamp, block.votes.len(), &block.txs);
        }
        self.timestamp = block.timestamp;
        self.state = next;
        self.head = head;
        self.progress()
    }

    /// Incrementally fetch a fixed target height. A server cannot rewind the
    /// current head, substitute a different branch or skip a pruned gap.
    pub fn sync(&mut self, client: &Client) -> Result<Progress> {
        let target = client.status_pinned(&self.head.genesis)?;
        if target.network != self.head.network
            || target.validator_suite != Some(4)
            || target.seats() != self.keys.len()
            || target.height < self.head.height
            || (target.height == self.head.height && target.tip != self.head.tip)
        {
            return Err("Replica source changed network, suite or certified history".into());
        }
        while self.head.height < target.height {
            let height = self.head.height + 1;
            let block: Block = client.get(&format!("block/{height}"))?;
            if height == target.height && block.hash != target.tip {
                return Err("Final block does not match advertised tip".into());
            }
            self.commit_block(block)
                .map_err(|e| format!("Native validation stopped at block {height}: {e}"))?;
        }
        if self.state["issued"] != target.issued {
            return Err("Reported issuance differs from certified state".into());
        }
        self.progress()
    }
}

/// Check the current tip once or continue following certified successors.
pub fn run(client: &Client, pin: &str, watch: bool) -> Result<()> {
    let mut replica = Replica::connect(client, pin)?;
    let mut reported = None;
    let mut output = io::stdout().lock();
    loop {
        let progress = replica.sync(client)?;
        if reported != Some(progress.height) {
            emit(&mut output, &success(&progress)?)?;
            reported = Some(progress.height);
        }
        if !watch {
            return Ok(());
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "camelCase", deny_unknown_fields)]
enum Command {
    Init {
        state: Value,
    },
    Commit {
        block: Value,
    },
    Prepare {
        proposer: u8,
        eligible: Vec<u8>,
        #[serde(default)]
        locks: Vec<u8>,
        block: Value,
    },
    Status {},
    Account {
        address: String,
    },
}

fn success(progress: &Progress) -> Result<Value> {
    let mut reply = serde_json::to_value(progress)?;
    reply["ok"] = Value::Bool(true);
    Ok(reply)
}

fn request(replica: &mut Option<Replica>, pin: &str, raw: &[u8]) -> Result<Value> {
    let command: Command = serde_json::from_slice(raw).map_err(|_| "Malformed replica command")?;
    if let Command::Init { state } = command {
        if replica.is_some() {
            return Err("Replica already initialized".into());
        }
        let initialized = Replica::from_genesis(pin, state)?;
        let reply = success(&initialized.head)?;
        *replica = Some(initialized);
        return Ok(reply);
    }
    let replica = replica
        .as_mut()
        .ok_or("Initialize replica with pinned genesis first")?;
    match command {
        Command::Init { .. } => Err("Unexpected init command".into()),
        Command::Status {} => success(&replica.head),
        Command::Account { address } => {
            let mut reply = success(&replica.head)?;
            reply["account"] = replica.account(&address)?;
            Ok(reply)
        }
        Command::Commit { block } => success(&replica.commit(block)?),
        Command::Prepare {
            proposer,
            eligible,
            locks,
            block,
        } => {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)?
                .as_millis()
                .try_into()?;
            let (hash, root) = replica.prepare_proposal(proposer, &eligible, &locks, block, now)?;
            let mut reply = success(&replica.head)?;
            reply["candidate"] = Value::String(hash);
            reply["candidateRoot"] = Value::String(root);
            Ok(reply)
        }
    }
}

fn emit(output: &mut impl Write, reply: &Value) -> Result<()> {
    serde_json::to_writer(&mut *output, reply)?;
    output.write_all(b"\n")?;
    output.flush()?;
    Ok(())
}

fn frames(input: &mut impl BufRead, output: &mut impl Write, pin: &str) -> Result<()> {
    let mut replica = None;
    let mut raw = Vec::new();
    loop {
        raw.clear();
        let len = input
            .by_ref()
            .take((FRAME_LIMIT + 1) as u64)
            .read_until(b'\n', &mut raw)?;
        if len == 0 {
            return Ok(());
        }
        if len > FRAME_LIMIT || raw.last() != Some(&b'\n') {
            return Err("Oversized or unterminated replica frame".into());
        }
        let reply = request(&mut replica, pin, &raw)
            .unwrap_or_else(|err| json!({"ok":false, "error":err.to_string()}));
        emit(output, &reply)?;
    }
}

/// Bounded, line-oriented local IPC for a parent that owns enrollment and
/// authenticated peer transport. No network listener or secret key input.
pub fn serve(pin: &str) -> Result<()> {
    if !valid_hash(pin) {
        return Err("Invalid genesis pin".into());
    }
    frames(&mut io::stdin().lock(), &mut io::stdout().lock(), pin)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ranked_fallback_requires_full_seat_quorum() {
        let order = [3, 1, 2, 4];
        let check = |leader, peers: &[u8]| check_election(&order, leader, peers, &[], 100, 100);
        assert!(check(3, &[1, 2, 3, 4]).is_ok());
        assert!(check(1, &[4, 2, 1]).is_ok());
        assert!(check(1, &[4, 2, 1, 3]).is_err());
        assert!(check(1, &[1, 2]).is_err());
        assert!(check(1, &[1, 2, 2]).is_err());
        assert!(check(1, &[1, 2, 5]).is_err());
        assert!(check(1, &[0, 1, 2]).is_err());
    }

    #[test]
    fn vote_recovery_requires_distinct_matching_locks() {
        for n in [4u8, 7] {
            let order: Vec<_> = (1..=n).collect();
            let check = |locks: &[u8], timestamp| {
                check_election(&order, 1, &order, locks, timestamp, 50_000)
            };
            let needed = usize::from(quorum_for(order.len()).unwrap()) - order.len() / 3;
            assert!(check(&[], 20_000).is_ok());
            assert!(check(&[], 80_000).is_ok());
            assert!(check(&order, 80_001).is_err());
            assert!(check(&order[..needed], 19_999).is_ok());
            assert!(check(&order[..needed - 1], 19_999).is_err());
            assert!(check(&vec![1; needed], 19_999).is_err());
            assert!(
                check_election(&order, 1, &order[..order.len() - 1], &[n], 20_000, 50_000).is_err()
            );
        }
    }

    #[test]
    fn untrusted_frames_are_bounded_and_do_not_echo_invalid_data() {
        let mut output = Vec::new();
        let mut commands = &br#"{"op":"status","extra":"do-not-echo"}
{"op":"status"}
"#[..];
        frames(&mut commands, &mut output, "").unwrap();
        let text = String::from_utf8(output).unwrap();
        assert!(!text.contains("do-not-echo"));
        assert_eq!(text.matches("\"ok\":false").count(), 2);
        assert!(frames(&mut &b"{}"[..], &mut Vec::new(), "").is_err());
        assert!(frames(&mut &vec![b' '; FRAME_LIMIT + 1][..], &mut Vec::new(), "").is_err());
    }
}
