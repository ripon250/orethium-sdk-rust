//! Standalone, privately enrolled validator. Every seat owns an encrypted identity,
//! independent journal and verifier. Peer sockets and the JSON service are separate.
#[cfg(test)]
use crate::verify::digest;
use crate::{
    HybridSigningKey, Result, execution,
    journal::Journal,
    mesh::{Channel, Mesh, PeerFrame},
    quorum_for,
    validator::Progress,
    vault::{self, Enrollment},
    verify::{verify_envelope, vote_message},
};
use data_encoding::BASE64;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    io::{self, Write},
    net::{TcpListener, TcpStream},
    path::Path,
    sync::{Arc, Mutex, MutexGuard},
    thread,
    time::{SystemTime, UNIX_EPOCH},
};
#[path = "admission.rs"]
mod admission;
#[path = "checkpoint.rs"]
mod checkpoint;
#[path = "http.rs"]
pub(crate) mod http;
#[path = "preflight.rs"]
mod preflight;
#[path = "readiness.rs"]
mod readiness;

fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}

struct Seat {
    cfg: Enrollment,
    id: u8,
    signer: Arc<HybridSigningKey>,
    mesh: Mesh,
    chain: Mutex<Journal>,
    round: Mutex<()>,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Info {
    height: u64,
    tip: String,
    held: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    permit: Option<String>,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "camelCase", deny_unknown_fields)]
enum Call {
    Head,
    Block { height: u64 },
    Reserved,
    Permit,
    Vote { candidate: Value, eligible: Vec<u8> },
    Commit { block: Value },
    Seal { hash: String, votes: Vec<Value> },
    Forward { txs: Vec<Value> },
    Recover,
    Handoff { commitment: String },
}

struct Session {
    channel: Channel,
    info: Info,
}
fn ask(channel: &mut Channel, job: Value) -> Result<Value> {
    channel.send(&job)?;
    reply(channel)
}
fn reply(channel: &mut Channel) -> Result<Value> {
    let mut answer = channel.receive()?;
    if answer.get("result").is_none() {
        return Err("Peer declined the request".into());
    }
    Ok(answer["result"].take())
}

// Each worker validates both vote components against its own authenticated
// channel identity. No transport flags enter a block or a signing message.
fn checked_vote(vote: Value, id: u8, hash: &str, keys: &[String]) -> Result<Value> {
    if vote["id"] != id || id == 0 {
        return Err("Wrong voting seat".into());
    }
    let sig = vote["signature"]
        .as_str()
        .filter(|s| s.len() == 51_968)
        .ok_or("Missing Suite 04 vote")?;
    let bytes = BASE64.decode(sig.as_bytes())?;
    if bytes.first() != Some(&4) || BASE64.encode(&bytes) != sig {
        return Err("Invalid vote encoding".into());
    }
    let public = keys.get(usize::from(id) - 1).ok_or("Unknown voter")?;
    verify_envelope(
        &BASE64.decode(public.as_bytes())?,
        &vote_message(id, hash),
        &bytes,
    )?;
    Ok(vote)
}
fn request_votes(
    peers: &mut [Session],
    frame: &PeerFrame,
    hash: &str,
    keys: &[String],
) -> Vec<(u8, Value)> {
    exchange_using(peers, |channel| {
        channel.send_frame(frame)?;
        checked_vote(reply(channel)?, channel.peer(), hash, keys)
    })
}

// Bound fan-out by the enrolled committee size. Each worker owns a separate
// authenticated socket and results stay in the original peer order.
fn exchange(peers: &mut [Session], request: &Value) -> Vec<(u8, Value)> {
    exchange_using(peers, |channel| ask(channel, request.clone()))
}
fn exchange_using(
    peers: &mut [Session],
    request: impl Fn(&mut Channel) -> Result<Value> + Sync,
) -> Vec<(u8, Value)> {
    let request = &request;
    thread::scope(|scope| {
        peers
            .iter_mut()
            .filter_map(|s| {
                thread::Builder::new()
                    .stack_size(8 << 20)
                    .spawn_scoped(scope, move || {
                        let id = s.channel.peer();
                        request(&mut s.channel).ok().map(|v| (id, v))
                    })
                    .ok()
            })
            .collect::<Vec<_>>()
            .into_iter()
            .filter_map(|join| join.join().ok()?)
            .collect()
    })
}
// Only peers that returned a verified vote and advertised support for
// compact finalization can already have the complete reserved proposal.
// Other peers receive the original block. Retry that original format once
// if the reservation is unavailable or the acknowledgement does not match.
fn send_certificate(
    block: &Value,
    compact: bool,
    mut post: impl FnMut(Value) -> Result<Value>,
) -> Result<Value> {
    if compact
        && let Ok(report) = post(json!({"op":"seal","hash":block["hash"],"votes":block["votes"]}))
        && report["tip"] == block["hash"]
        && report["height"] == block["height"]
    {
        return Ok(report);
    }
    post(json!({"op":"commit","block":block}))
}

impl Seat {
    fn chain(&self) -> Result<MutexGuard<'_, Journal>> {
        self.chain.lock().map_err(|_| "Journal unavailable".into())
    }
    fn info(&self) -> Result<Info> {
        let chain = self.chain()?;
        let h = chain.progress()?;
        Ok(Info {
            height: h.height,
            tip: h.tip,
            held: chain
                .pending()
                .and_then(|v| v["hash"].as_str().map(String::from)),
            permit: chain
                .permit()
                .and_then(|v| v["commitment"].as_str().map(String::from)),
        })
    }
    fn quorum(&self) -> Result<usize> {
        Ok(usize::from(quorum_for(self.cfg.transport_keys.len())?))
    }
    fn probe(&self, id: u8) -> Result<Session> {
        let mut channel = self
            .mesh
            .connect_host(self.cfg.host(id), self.cfg.peer(id), id)?;
        let info: Info = serde_json::from_value(ask(&mut channel, json!({"op":"head"}))?)?;
        if !crate::valid_hash(&info.tip)
            || info.held.as_deref().is_some_and(|h| !crate::valid_hash(h))
            || info
                .permit
                .as_deref()
                .is_some_and(|h| !crate::valid_hash(h))
        {
            return Err("Invalid peer observation".into());
        }
        Ok(Session { channel, info })
    }
    fn peers(&self) -> Vec<Session> {
        thread::scope(|scope| {
            (1..=self.cfg.transport_keys.len() as u8)
                .filter(|id| *id != self.id)
                .filter_map(|id| {
                    thread::Builder::new()
                        .stack_size(8 << 20)
                        .spawn_scoped(scope, move || self.probe(id))
                        .ok()
                })
                .collect::<Vec<_>>()
                .into_iter()
                .filter_map(|join| join.join().ok()?.ok())
                .collect()
        })
    }
    fn pull(&self, peers: &mut [Session]) -> Result<Progress> {
        peers.sort_by_key(|s| std::cmp::Reverse(s.info.height));
        let mut budget = 128;
        for s in peers.iter_mut() {
            let target = s.info.height;
            while budget > 0 {
                let h = self.chain()?.progress()?.height;
                if h >= target {
                    break;
                }
                budget -= 1;
                let Ok(block) = ask(&mut s.channel, json!({"op":"block","height":h+1})) else {
                    break;
                };
                if block["height"] != h + 1 || (target == h + 1 && block["hash"] != s.info.tip) {
                    break;
                }
                let mut c = self.chain()?;
                if c.progress()?.height != h {
                    continue;
                }
                if c.commit(block).is_err() {
                    break;
                }
            }
        }
        self.chain()?.progress()
    }
    fn sync(&self) -> Result<Progress> {
        let _guard = self
            .round
            .try_lock()
            .map_err(|_| "Another local round is active")?;
        self.pull(&mut self.peers())
    }
    fn locks(&self, candidate: &Value) -> Result<Vec<u8>> {
        let timestamp = candidate["timestamp"]
            .as_u64()
            .ok_or("Missing block time")?;
        if timestamp.saturating_add(29_000) >= now()? {
            return Ok(vec![]);
        }
        // An old proposal may be retried only on evidence from the actual
        // authenticated lock owners. Never trust another node's list of locks.
        let own = self.info()?;
        let mut held = Vec::new();
        if own.held.as_deref().is_some_and(|h| candidate["hash"] == h) {
            held.push(self.id)
        }
        for session in self.peers() {
            if session.info.tip == own.tip
                && session
                    .info
                    .held
                    .as_deref()
                    .is_some_and(|h| candidate["hash"] == h)
            {
                held.push(session.channel.peer())
            }
        }
        Ok(held)
    }
    fn accept_vote(&self, proposer: u8, eligible: &[u8], candidate: &Value) -> Result<Value> {
        if candidate.get("handoff").is_none()
            && candidate["txs"].as_array().is_none_or(Vec::is_empty)
        {
            return Err("Empty or invalid candidate".into());
        }
        let head = self.chain()?.progress()?;
        for &higher in head.leader_order.iter().take_while(|&&id| id != proposer) {
            if higher == self.id || self.probe(higher).is_ok_and(|p| p.info.tip == head.tip) {
                return Err("A higher-priority validator is available".into());
            }
        }
        let locks = self.locks(candidate)?;
        let mut journal = self.chain()?;
        // Retained signing keys cannot be used by an old mesh after handoff.
        // Hold the journal lock through the activity check and reservation.
        if !journal.active(&self.cfg)? {
            return Err("Inactive voting roster".into());
        }
        let mut vote = journal.vote(&self.signer, proposer, eligible, &locks, candidate, now()?)?;
        // Transport capability only. It is excluded from the vote record.
        vote["compactCommit"] = json!(true);
        Ok(vote)
    }
    fn dispatch(&self, peer: u8, call: Call) -> Result<Value> {
        match call {
            Call::Head => Ok(serde_json::to_value(self.info()?)?),
            Call::Block { height } => self.chain()?.block(height),
            Call::Reserved => Ok(self.chain()?.pending().cloned().unwrap_or(Value::Null)),
            Call::Permit => Ok(self.chain()?.permit().cloned().unwrap_or(Value::Null)),
            Call::Vote {
                candidate,
                eligible,
            } => self.accept_vote(peer, &eligible, &candidate),
            Call::Commit { block } => Ok(serde_json::to_value(self.chain()?.commit(block)?)?),
            Call::Seal { hash, votes } => {
                Ok(serde_json::to_value(self.chain()?.seal(&hash, votes)?)?)
            }
            Call::Forward { txs } => self.propose(txs, false),
            Call::Recover => self.consensus(vec![], false, None),
            Call::Handoff { commitment } => self.consensus(vec![], false, Some(commitment)),
        }
    }
    fn serve_peer(&self, socket: TcpStream) -> Result<()> {
        let source = socket.peer_addr()?.ip();
        let mut link = self.mesh.accept(socket)?;
        let pinned = self.cfg.host(link.peer());
        if source != pinned && !(source.is_loopback() && pinned.is_loopback()) {
            return Err("Unenrolled operator source IP".into());
        }
        for _ in 0..136 {
            let request = link.receive()?;
            let reply = match self.dispatch(link.peer(), serde_json::from_value(request)?) {
                Ok(result) => json!({"result":result}),
                Err(_) => json!({"error":"request rejected"}),
            };
            link.send(&reply)?;
        }
        Ok(())
    }
    fn candidate(&self, head: &Progress, txs: &[Value], handoff: Option<&Value>) -> Result<Value> {
        self.chain()?.propose(head, txs, handoff, now()?)
    }
    fn propose(&self, txs: Vec<Value>, forward: bool) -> Result<Value> {
        if txs.is_empty() || txs.len() > 4096 || serde_json::to_vec(&txs)?.len() > 3 * 1024 * 1024 {
            return Err("Invalid batch size".into());
        }
        self.consensus(txs, forward, None)
    }
    // If this proposer did not authorize the target, never choose its contents
    // from a single response. Obtain matching public proposals from a quorum
    // of the enrolled channels. Each voter still checks its own durable permit.
    fn relay_target(&self, peers: &mut [Session], pin: &str, threshold: usize) -> Result<Value> {
        let mut matching = Vec::new();
        for (id, target) in exchange(peers, &json!({"op":"permit"})) {
            if peers
                .iter()
                .any(|s| s.channel.peer() == id && s.info.permit.as_deref() == Some(pin))
                && target["commitment"] == pin
                && serde_json::to_vec(&target)?.len() <= 32 * 1024
                && serde_json::from_value::<execution::Handoff>(target.clone()).is_ok()
            {
                matching.push(target);
            }
        }
        matching
            .iter()
            .find(|candidate| {
                matching.iter().filter(|target| target == candidate).count() >= threshold
            })
            .cloned()
            .ok_or_else(|| "Missing quorum of matching handoff targets".into())
    }
    fn consensus(&self, txs: Vec<Value>, forward: bool, target: Option<String>) -> Result<Value> {
        let recovering = txs.is_empty() && target.is_none();
        let _round = self
            .round
            .try_lock()
            .map_err(|_| "Another local round is active")?;
        let mut peers = self.peers();
        let head = self.pull(&mut peers)?;
        if !self.chain()?.active(&self.cfg)? {
            return Err("This operator roster is inactive".into());
        }
        peers.retain(|s| s.info.tip == head.tip && s.info.height == head.height);
        let mut eligible = vec![self.id];
        eligible.extend(peers.iter().map(|s| s.channel.peer()));
        let threshold = self.quorum()?;
        if eligible.len() < threshold {
            return Err("No synchronized quorum".into());
        }
        let proposer = *head
            .leader_order
            .iter()
            .find(|id| eligible.contains(id))
            .ok_or("No lead")?;
        if proposer != self.id {
            if !forward {
                return Err("Another seat is the proposer".into());
            }
            let lead = peers
                .iter_mut()
                .find(|s| s.channel.peer() == proposer)
                .ok_or("Lead unavailable")?;
            let job = if let Some(pin) = &target {
                json!({"op":"handoff","commitment":pin})
            } else if recovering {
                json!({"op":"recover"})
            } else {
                json!({"op":"forward","txs":txs})
            };
            let certificate = ask(&mut lead.channel, job)?;
            if (!recovering && certificate["txs"] != json!(txs))
                || target
                    .as_ref()
                    .is_some_and(|pin| certificate["handoff"]["commitment"] != *pin)
            {
                return Err("Unrelated receipt".into());
            }
            let mut chain = self.chain()?;
            if certificate["height"] != head.height + 1 || certificate["prevHash"] != head.tip {
                return Err("Unexpected receipt position".into());
            }
            if chain.progress()?.height == head.height {
                chain.commit(certificate.clone())?;
            }
            // Report only the locally verified certificate from the journal.
            let archived = chain.block(head.height + 1)?;
            if archived["hash"] != certificate["hash"]
                || archived["txs"] != certificate["txs"]
                || archived.get("handoff") != certificate.get("handoff")
            {
                return Err("Receipt is not on the local chain".into());
            }
            return Ok(archived);
        }

        let own = self.info()?;
        if own.tip != head.tip {
            return Err("The parent changed before recovery".into());
        }
        let (pending, permit) = {
            let guard = self.chain()?;
            (guard.pending().cloned(), guard.permit().cloned())
        };
        let mut support = readiness::Support::default();
        support.observe(&own);
        for session in &peers {
            support.observe(&session.info);
        }
        // A proposer can relay a quorum's matching reservations even when
        // its own reservation or permit forbids contributing a vote.
        let mut selected = None;
        for (hash, pin, votes) in support.candidates(threshold) {
            if !recovering && pin != target {
                continue;
            }
            let mut body = pending.as_ref().filter(|p| p["hash"] == hash).cloned();
            for owner in peers
                .iter_mut()
                .filter(|p| p.info.held.as_ref() == Some(&hash) && p.info.permit == pin)
            {
                if body.is_some() {
                    break;
                }
                if let Ok(p) = ask(&mut owner.channel, json!({"op":"reserved"}))
                    && p["hash"] == hash
                    && p["prevHash"] == head.tip
                    && let Some(time) = p["timestamp"].as_u64()
                    && crate::journal::require_suite04(&p).is_ok()
                    // Check the original commitment before considering a
                    // refresh. Real-time election checks still run at vote.
                    && self.chain()?.reader()?.check_proposal(self.id, &eligible, &[], p.clone(), time).is_ok()
                {
                    body = Some(p)
                }
            }
            let Some(body) = body else { continue };
            if (!recovering && body["txs"] != json!(txs))
                || body.get("handoff").and_then(|h| h["commitment"].as_str()) != pin.as_deref()
            {
                continue;
            }
            let time = body["timestamp"].as_u64().ok_or("Missing held timestamp")?;
            if time > now()?.saturating_add(30_000) {
                continue;
            }
            if time.saturating_add(29_000) < now()?
                && votes < threshold - self.cfg.transport_keys.len() / 3
            {
                // An isolated stale lock cannot authorize old timestamps.
                // Only enough *unlocked* operators may vote for a fresh time.
                if support.unlocked(&pin) < threshold {
                    continue;
                }
                let batch = body["txs"]
                    .as_array()
                    .ok_or("Invalid pending transaction list")?;
                let Ok(fresh) = self.candidate(&head, batch, body.get("handoff")) else {
                    continue;
                };
                selected = Some(fresh);
            } else {
                selected = Some(body);
            }
            break;
        }
        let mut body = match selected {
            Some(v) => v,
            None if recovering => return Err("No independently recoverable proposal".into()),
            None if support.unlocked(&target) >= threshold => {
                let change = match &target {
                    None => None,
                    Some(_) if own.permit == target => {
                        Some(permit.clone().ok_or("Missing authorized target")?)
                    }
                    Some(pin) => Some(self.relay_target(&mut peers, pin, threshold)?),
                };
                self.candidate(&head, &txs, change.as_ref())?
            }
            None => return Err("Resolve existing reservations before another batch".into()),
        };
        if body.get("handoff").is_none() && body["txs"].as_array().is_none_or(Vec::is_empty) {
            return Err("Cannot recover an empty proposal".into());
        }
        let hash = body["hash"].as_str().ok_or("No commitment")?.to_owned();
        let mut votes = Vec::new();
        let mut compact = std::collections::BTreeSet::new();
        let locks = self.locks(&body)?;
        let keys = self.cfg.keys()?;
        let proposal =
            PeerFrame::encode(&json!({"op":"vote","candidate":body,"eligible":eligible}))?;
        let remote = if pending.as_ref().is_none_or(|p| p == &body)
            && permit.as_ref() == body.get("handoff")
        {
            let (local, remote) = thread::scope(|scope| -> Result<_> {
                let mut guard = self.chain()?;
                if !guard.active(&self.cfg)? {
                    return Err("Inactive proposal roster".into());
                }
                let reservation =
                    guard.reserve_vote(&self.signer, self.id, &eligible, &locks, &body, now()?)?;
                // A reservation has already been fsynced at this point. Exchange
                // the validated proposal while producing our own vote. Release
                // the lock immediately after signing, before waiting on any peer.
                let collecting = thread::Builder::new()
                    .stack_size(4 << 20)
                    .spawn_scoped(scope, || request_votes(&mut peers, &proposal, &hash, &keys))?;
                let local = reservation.sign();
                drop(guard);
                let remote = collecting
                    .join()
                    .map_err(|_| "Vote collection interrupted")?;
                Ok((local?, remote))
            })?;
            votes.push(local);
            remote
        } else {
            self.chain()?.reader()?.check_proposal(
                self.id,
                &eligible,
                &locks,
                body.clone(),
                now()?,
            )?;
            request_votes(&mut peers, &proposal, &hash, &keys)
        };
        for (id, mut vote) in remote {
            if vote["compactCommit"] == true {
                compact.insert(id);
            }
            votes.push(json!({"id":id,"signature":vote["signature"].take()}));
        }
        if votes.len() < threshold {
            return Err("Certificate incomplete. Retry the exact signed batch".into());
        }
        body["votes"] = json!(votes);
        self.chain()?.commit(body.clone())?;
        exchange_using(&mut peers, |channel| {
            send_certificate(&body, compact.contains(&channel.peer()), |request| {
                ask(channel, request)
            })
        });
        Ok(body)
    }
}

fn serve(path: &Path, cfg: Enrollment, identity: vault::Identity) -> Result<()> {
    let id = identity.id;
    if id == 0 {
        return Err("Treasury cannot operate a validator".into());
    }
    let signer = Arc::new(identity.signer);
    let mesh = Mesh::new(
        &cfg.commitment()?,
        id,
        &cfg.keys()?,
        signer.clone(),
        &identity.transport,
        &cfg.transport_keys,
    )?;
    let chain = Journal::open(path, id, &cfg)?;
    if !chain.active(&cfg)? {
        return Err("Operator roster is inactive, bootstrap the authorized checkpoint".into());
    }
    let peer = TcpListener::bind((cfg.host(id), cfg.peer(id)))?;
    let api = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, cfg.api(id)))?;
    let service = Arc::new(Seat {
        cfg,
        id,
        signer,
        mesh,
        chain: Mutex::new(chain),
        round: Mutex::new(()),
    });
    let other = service.clone();
    thread::Builder::new()
        .name("peer-service".into())
        .spawn(move || {
            if http::listen(peer, other, true).is_err() {
                std::process::exit(1);
            }
        })?;
    let head = service.sync()?;
    if !service.chain()?.active(&service.cfg)? {
        return Err("This operator retired during catch-up".into());
    }
    println!(
        "{}",
        json!({"ready":true,"seat":id,"genesis":head.genesis,"height":head.height,"port":service.cfg.api(id),"peerPort":service.cfg.peer(id)})
    );
    io::stdout().flush()?;
    http::listen(api, service, false)
}

/// Submit only a batch that locally executes against the pinned archive. Check
/// the actual receipt and both signatures of each voter before returning it.
pub fn submit(port: u16, genesis: &str, txs: Vec<Value>) -> Result<Progress> {
    use crate::{Client, validator::Replica};
    let client = Client::with_timeout(port, std::time::Duration::from_secs(45));
    let mut replica = Replica::connect(&client, genesis)?;
    replica.sync(&client)?;
    submit_verified(&mut replica, port, txs)
}

/// Operate on a previously synchronized replica. The response is an untrusted
/// block until the full certificate and post-state have been verified.
pub(crate) fn submit_verified(
    replica: &mut crate::validator::Replica,
    port: u16,
    txs: Vec<Value>,
) -> Result<Progress> {
    let head = replica.progress()?;
    let client = crate::Client::with_timeout(port, std::time::Duration::from_secs(45));
    if txs.is_empty() || txs.len() > 4096 || serde_json::to_vec(&txs)?.len() > 3 * 1024 * 1024 {
        return Err("Invalid transaction count or size".into());
    }
    let method = json!({"jsonrpc":"2.0","method":"oth_submit","id":1,"params":[txs]});
    crate::journal::require_suite04(&json!({"txs":txs}))?;
    let timestamp = now()?.max(
        replica.state()["timestamp"]
            .as_u64()
            .ok_or("Missing clock")?
            .saturating_add(1),
    );
    execution::apply_block(replica.state(), &txs, head.height + 1, timestamp)?;
    let mut response = client
        .agent
        .post(format!("http://127.0.0.1:{port}/rpc"))
        .header("Content-Type", "application/json")
        .send(serde_json::to_vec(&method)?)?;
    let bytes = response
        .body_mut()
        .with_config()
        .limit(4 * 1024 * 1024)
        .read_to_vec()?;
    let mut receipt: Value = serde_json::from_slice(&bytes)?;
    if response.status() != 200
        || receipt["jsonrpc"] != "2.0"
        || receipt["id"] != 1
        || receipt.get("error").is_some()
        || receipt["result"]["txs"] != json!(txs)
    {
        return Err("No matching certificate. Reconcile the original IDs before retrying".into());
    }
    replica.commit(receipt["result"].take())
}

pub fn command(args: &[String]) -> Result<()> {
    let result = match args {
        [op, ..]
            if matches!(
                op.as_str(),
                "admission-plan" | "endorse" | "accept-seat" | "governance" | "authorize-governed"
            ) =>
        {
            admission::command(args)?
        }
        [op, path, id, ip] if op == "register" => vault::register(
            Path::new(path),
            id.parse()?,
            ip.parse()?,
            &vault::read_password()?,
        )?,
        [op, path, base, treasury, manifest] if op == "assemble" => vault::assemble(
            Path::new(path),
            base.parse()?,
            treasury,
            Path::new(manifest),
            None,
        )?,
        [op, path, base, old, pin, manifest] if op == "successor" => {
            let cfg = Enrollment::load(Path::new(old), pin)?;
            vault::assemble(
                Path::new(path),
                base.parse()?,
                "",
                Path::new(manifest),
                Some(&cfg),
            )?
        }
        [op, path, old, pin, manifest] if op == "replace" => {
            let cfg = Enrollment::load(Path::new(old), pin)?;
            vault::replace(Path::new(path), &cfg, Path::new(manifest))?
        }
        [op, path, roster, pin] if op == "enroll" => {
            let cfg = Enrollment::load(Path::new(roster), pin)?;
            vault::enroll(Path::new(path), &cfg, &vault::read_password()?)?
        }
        [op, path, pin, output] if op == "snapshot" => {
            let dir = Path::new(path);
            let cfg = Enrollment::load(dir, pin)?;
            let key = vault::open(dir, &cfg, &vault::read_password()?)?;
            let mut log = Journal::open(dir, key.id, &cfg)?;
            checkpoint::export(&mut log, Path::new(output))?
        }
        [op, path, pin] if op == "checkin" => {
            let dir = Path::new(path);
            let cfg = Enrollment::load(dir, pin)?;
            let identity = vault::open(dir, &cfg, &vault::read_password()?)?;
            let log = Journal::open(dir, identity.id, &cfg)?;
            readiness::attendance(&log, &cfg, &identity)?
        }
        [op, path, pin, roster, next, challenge, reports]
            if matches!(op.as_str(), "attest" | "preflight" | "authorize-checked") =>
        {
            let dir = Path::new(path);
            let cfg = Enrollment::load(dir, pin)?;
            let target = Enrollment::load(Path::new(roster), next)?;
            let plan = preflight::Plan::new(&cfg, &target, challenge, Path::new(reports))?;
            if op == "preflight" {
                plan.verify(None)?
            } else {
                let key = vault::open(dir, &cfg, &vault::read_password()?)?;
                let mut log = Journal::open(dir, key.id, &cfg)?;
                if op == "attest" {
                    plan.attest(&key, &log)?
                } else {
                    plan.verify(Some((key.id, log.progress()?)))?;
                    log.authorize(&cfg, &key.signer, &target)?
                }
            }
        }
        [op, path, pin, file, digest]
            if matches!(op.as_str(), "bootstrap" | "authorize" | "adopt") =>
        {
            let dir = Path::new(path);
            let cfg = Enrollment::load(dir, pin)?;
            let key = vault::open(dir, &cfg, &vault::read_password()?)?;
            let mut log = Journal::open(dir, key.id, &cfg)?;
            if op == "bootstrap" {
                serde_json::to_value(checkpoint::import(&mut log, &cfg, Path::new(file), digest)?)?
            } else {
                let target = Enrollment::load(Path::new(file), digest)?;
                if op == "adopt" {
                    cfg.adopt(dir, &target, key.id, &log)?
                } else {
                    log.authorize(&cfg, &key.signer, &target)?
                }
            }
        }
        [op, port, pin] if op == "submit" => {
            use std::io::Read;
            let mut bytes = Vec::new();
            io::stdin()
                .lock()
                .take(3 * 1024 * 1024 + 4097)
                .read_to_end(&mut bytes)?;
            if bytes.len() > 3 * 1024 * 1024 + 4096 {
                return Err("Oversized signed input".into());
            }
            let batch = match serde_json::from_slice(&bytes)? {
                Value::Array(txs) => txs,
                single @ Value::Object(_) => vec![single],
                _ => {
                    return Err(
                        "Pass a signed transaction or array of transactions on stdin".into(),
                    );
                }
            };
            serde_json::to_value(submit(port.parse()?, pin, batch)?)?
        }
        [op, path, count, base] if op == "init" => vault::init(
            Path::new(path),
            count.parse()?,
            base.parse()?,
            &vault::read_password()?,
        )?,
        [op, path, pin, flag] if op == "serve" && flag == "--supervised" => {
            let dir = Path::new(path);
            let cfg = Enrollment::load(dir, pin)?;
            let password = vault::read_password()?;
            crate::cluster::watch_parent()?;
            let identity = vault::open(dir, &cfg, &password)?;
            drop(password);
            return serve(dir, cfg, identity);
        }
        [op, path, pin] if op == "serve" || op == "inspect" => {
            let dir = Path::new(path);
            let cfg = Enrollment::load(dir, pin)?;
            let identity = vault::open(dir, &cfg, &vault::read_password()?)?;
            if op == "serve" {
                return serve(dir, cfg, identity);
            }
            let journal = Journal::open(dir, identity.id, &cfg)?;
            json!({"head":journal.progress()?,"reserved":journal.pending().is_some(),"active":journal.active(&cfg)?,"handoff":journal.permit().map(|p|&p["commitment"])})
        }
        [op, path, pin, sequence, to, amount] if op == "sign" => {
            let dir = Path::new(path);
            let cfg = Enrollment::load(dir, pin)?;
            let key = vault::open(dir, &cfg, &vault::read_password()?)?;
            if key.id != 0 {
                return Err("A voting key cannot be used as the test treasury".into());
            }
            key.signer.sign_transfer(
                cfg.genesis["network"].as_str().ok_or("No network")?,
                sequence.parse()?,
                to,
                amount.parse()?,
                "",
            )?
        }
        _ => return Err("Invalid node arguments. See oth help".into()),
    };
    println!("{result}");
    Ok(())
}

#[cfg(test)]
#[path = "recovery.rs"]
mod recovery;

#[cfg(test)]
mod compact_tests {
    use super::*;

    #[test]
    fn vote_worker_binds_the_authenticated_seat_hash_and_both_components() -> Result<()> {
        let key = HybridSigningKey::generate()?;
        let keys = vec![BASE64.encode(&key.public_key())];
        let hash = "b".repeat(64);
        let raw = key.sign_envelope(&vote_message(1, &hash))?;
        let vote = json!({"id":1,"signature":BASE64.encode(&raw),"compactCommit":true});
        assert_eq!(checked_vote(vote.clone(), 1, &hash, &keys)?, vote);
        assert!(checked_vote(vote.clone(), 0, &hash, &keys).is_err());
        assert!(checked_vote(vote.clone(), 2, &hash, &keys).is_err());
        assert!(checked_vote(vote.clone(), 1, &"a".repeat(64), &keys).is_err());
        for offset in [0, 1, 38973] {
            let mut edited = raw.clone();
            edited[offset] ^= 1;
            let mut invalid = vote.clone();
            invalid["signature"] = json!(BASE64.encode(&edited));
            assert!(checked_vote(invalid, 1, &hash, &keys).is_err());
        }
        Ok(())
    }

    #[test]
    fn commit_compatibility_and_missing_reservation_fallback() -> Result<()> {
        let block = json!({"hash":"e".repeat(64),"height":6,"txs":[{"signature":"A".repeat(51_968)}],"votes":[{"id":1}]});
        let ack = json!({"tip":block["hash"],"height":6});
        let full = json!({"op":"commit","block":block});
        let seal = json!({"op":"seal","hash":block["hash"],"votes":block["votes"]});
        assert!(serde_json::to_vec(&seal)?.len() < serde_json::to_vec(&full)?.len());
        let mut calls = vec![];
        send_certificate(&block, false, |message| {
            calls.push(message);
            Ok(ack.clone())
        })?;
        assert_eq!(calls, std::slice::from_ref(&full));
        calls.clear();
        send_certificate(&block, true, |message| {
            calls.push(message);
            Ok(ack.clone())
        })?;
        assert_eq!(calls, std::slice::from_ref(&seal));
        for rejected in [
            None,
            Some(json!({"tip":block["hash"],"height":5})),
            Some(json!({"tip":"wrong","height":6})),
        ] {
            calls.clear();
            send_certificate(&block, true, |message| {
                calls.push(message);
                if calls.len() == 1 {
                    rejected.clone().ok_or("No reservation".into())
                } else {
                    Ok(ack.clone())
                }
            })?;
            assert_eq!(calls, [seal.clone(), full.clone()]);
        }
        let mut extra = seal;
        extra["txs"] = block["txs"].clone();
        assert!(serde_json::from_value::<Call>(extra).is_err());
        Ok(())
    }
}
