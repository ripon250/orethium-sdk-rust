//! Single-operator, ephemeral development pool. Only signed, paired claim and
//! payout transactions cross the validator boundary. No signing keys here.
use crate::{
    CHAIN_ID, Client, Result, miner, next_transaction_sequence,
    node::{self, http},
    valid_address, valid_hash,
    validator::Replica,
};
use data_encoding::HEXLOWER;
use rand::{TryRng, rngs::SysRng};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{File, OpenOptions},
    io::{Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const RANGE: u32 = 65_536;
const LIMIT: usize = 160 * 1024;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Worker {
    name: String,
    token_sha256: String,
    payout: String,
    share_bits: u8,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Config {
    format: String,
    genesis: String,
    from: String,
    operator_sha256: String,
    workers: Vec<Worker>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Role {
    Operator,
    Worker(usize),
}

impl Config {
    fn parse(bytes: &[u8], pin: &str) -> Result<Self> {
        let cfg: Config =
            serde_json::from_slice(bytes).map_err(|_| "Invalid pool configuration")?;
        if cfg.format != "OTH-NATIVE-POOL-1"
            || !valid_hash(pin)
            || cfg.genesis != pin
            || !valid_address(&cfg.from)
            || !valid_hash(&cfg.operator_sha256)
            || !(1..=64).contains(&cfg.workers.len())
        {
            return Err("Invalid pool identity, roster or enrollment".into());
        }
        let mut names = BTreeSet::new();
        let mut credentials = BTreeSet::from([&cfg.operator_sha256]);
        for w in &cfg.workers {
            if !(1..=32).contains(&w.name.len())
                || !w
                    .name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                || !names.insert(&w.name)
                || !valid_hash(&w.token_sha256)
                || !credentials.insert(&w.token_sha256)
                || !valid_address(&w.payout)
                || w.payout == cfg.from
                || !(13..=16).contains(&w.share_bits)
            {
                return Err("Invalid or duplicate worker identity, target or credential".into());
            }
        }
        Ok(cfg)
    }

    fn role(&self, bearer: &str) -> Option<Role> {
        let token = bearer.strip_prefix("Bearer ")?;
        if !valid_hash(token) {
            return None;
        }
        let digest = HEXLOWER.encode(&Sha256::digest(token.as_bytes()));
        if digest == self.operator_sha256 {
            return Some(Role::Operator);
        }
        self.workers
            .iter()
            .position(|w| w.token_sha256 == digest)
            .map(Role::Worker)
    }
}

#[derive(Deserialize, PartialEq, Clone)]
#[serde(deny_unknown_fields)]
struct Packet {
    round: String,
    start: u32,
    shares: Vec<u32>,
}

#[derive(Default)]
struct WorkLog {
    pending: Option<u32>,
    last: Option<Packet>,
    shares: u64,
    units: u64,
}
struct Round {
    id: String,
    network: String,
    sequence: u64,
    epoch: u64,
    bits: u8,
    next: u64,
    winner: Option<u32>,
    logs: Vec<WorkLog>,
}
impl Round {
    fn new(cfg: &Config, network: &str, sequence: u64, epoch: u64, bits: u8) -> Result<Self> {
        let seed = miner::challenge(network, &cfg.from, sequence, epoch, bits)?;
        Ok(Self {
            id: HEXLOWER.encode(&seed),
            network: network.to_owned(),
            sequence,
            epoch,
            bits,
            next: 0,
            winner: None,
            logs: cfg.workers.iter().map(|_| WorkLog::default()).collect(),
        })
    }

    fn issue(&mut self, cfg: &Config, index: usize) -> Result<Value> {
        if self.winner.is_some() {
            return Err("Round closed".into());
        }
        let w = &cfg.workers[index];
        let pending = &mut self.logs[index].pending;
        let start = match pending {
            Some(start) => *start,
            None => {
                let current = u32::try_from(self.next).map_err(|_| "Work space exhausted")?;
                *pending = Some(current);
                self.next += u64::from(RANGE);
                current
            }
        };
        let mut value = json!({"format":"OTH-POOL-1","network":self.network,"from":cfg.from,
            "nonce":self.sequence,"epoch":self.epoch,"worker":w.name,"payout":w.payout,
            "round":self.id,"start":start,"count":RANGE});
        if self.bits > 18 {
            value["networkBits"] = json!(self.bits)
        }
        if w.share_bits > 13 {
            value["format"] = json!("OTH-POOL-2");
            value["shareBits"] = json!(w.share_bits);
        }
        Ok(value)
    }

    fn accept(&mut self, cfg: &Config, index: usize, packet: Packet) -> Result<Value> {
        let log = &mut self.logs[index];
        let bits = cfg.workers[index].share_bits;
        let repeated = log.last.as_ref() == Some(&packet);
        if !repeated
            && (self.winner.is_some()
                || packet.round != self.id
                || log.pending != Some(packet.start)
                || packet.shares.len() > 256)
        {
            return Err("Inactive or mismatched ticket".into());
        }
        // Verify only submitted candidates, using the same consensus challenge
        // and big-endian candidate encoding as the existing native miner.
        let mut input = [0; 36];
        input[..32].copy_from_slice(&miner::challenge(
            &self.network,
            &cfg.from,
            self.sequence,
            self.epoch,
            self.bits,
        )?);
        let mut last = None;
        let mut solution = None;
        for &candidate in &packet.shares {
            if candidate / RANGE != packet.start / RANGE
                || last.is_some_and(|n| n >= candidate)
                || solution.is_some()
            {
                return Err("Invalid candidate order, duplicate or interval".into());
            }
            let zeros = miner::prefix_zeros(&mut input, candidate);
            if zeros < u32::from(bits) {
                return Err("Invalid share".into());
            }
            if zeros >= u32::from(self.bits) {
                solution = Some(candidate)
            }
            last = Some(candidate);
        }
        let units = (packet.shares.len() as u64) << (bits - 13);
        let ack = json!({"round":self.id,"start":packet.start,"shareBits":bits,
            "accepted":packet.shares.len(),"units":units,"solution":solution});
        if !repeated {
            log.pending = None;
            log.shares += packet.shares.len() as u64;
            log.units += units;
            log.last = Some(packet);
            self.winner = solution;
        }
        Ok(ack)
    }

    fn orders(&self, cfg: &Config, reward: u64) -> Result<[Value; 2]> {
        let solution = self.winner.ok_or("No winning ticket")?;
        let mut counts = BTreeMap::new();
        for (w, log) in cfg.workers.iter().zip(&self.logs) {
            if log.units > 0 {
                *counts.entry(w.payout.as_str()).or_insert(0u64) += log.units
            }
        }
        let order = |nonce, action: Value| {
            json!({"format":"OTH-REQUEST-1","chainId":CHAIN_ID,
            "from":cfg.from,"nonce":nonce,"action":action})
        };
        Ok([
            order(
                self.sequence,
                json!({"type":"mine","network":self.network,"epoch":self.epoch,"solution":solution}),
            ),
            order(
                next_transaction_sequence(self.sequence)?,
                json!({"type":"multiTransfer","network":self.network,
                "payments":split(counts,reward)?,"memo":format!("OTH pool {}",self.id)}),
            ),
        ])
    }
}

// The same largest-remainder and ASCII tie break as the TypeScript coordinator.
// u128 avoids precision loss when multiplying large micro-OTH values by weights.
fn split(counts: BTreeMap<&str, u64>, reward: u64) -> Result<Vec<Value>> {
    let total: u128 = counts.values().map(|&n| u128::from(n)).sum();
    if total == 0 || reward == 0 || reward > crate::SUPPLY {
        return Err("Invalid pool totals".into());
    }
    let mut rows: Vec<_> = counts
        .into_iter()
        .map(|(to, n)| {
            let amount = u128::from(n) * u128::from(reward);
            (
                std::cmp::Reverse(amount % total),
                to,
                (amount / total) as u64,
            )
        })
        .collect();
    rows.sort_unstable();
    let leftover = reward - rows.iter().map(|row| row.2).sum::<u64>();
    for row in rows.iter_mut().take(leftover as usize) {
        row.2 += 1
    }
    Ok(rows
        .into_iter()
        .filter(|row| row.2 > 0)
        .map(|(_, to, amount)| json!({"to":to,"amount":amount}))
        .collect())
}

// Decode the complete transaction structure once. Untyped JSON values would
// silently collapse duplicate fields before comparing the approved intent.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Payment {
    to: String,
    amount: u64,
}
#[derive(Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "camelCase", deny_unknown_fields)]
enum Action {
    Mine {
        network: String,
        epoch: u64,
        solution: u32,
    },
    MultiTransfer {
        network: String,
        payments: Vec<Payment>,
        memo: String,
    },
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Signed {
    chain_id: String,
    from: String,
    nonce: u64,
    public_key: String,
    id: String,
    signature: String,
    action: Action,
}
#[derive(Deserialize)]
#[serde(tag = "method", rename_all = "camelCase", deny_unknown_fields)]
enum Call {
    Status {},
    Job {},
    Submit {
        packet: Packet,
    },
    Orders {},
    Settle {
        tip: String,
        transactions: Box<[Signed; 2]>,
    },
}

fn verify_pair(orders: &[Value; 2], signed: &[Signed; 2]) -> Result<Vec<Value>> {
    let txs = vec![
        serde_json::to_value(&signed[0])?,
        serde_json::to_value(&signed[1])?,
    ];
    crate::journal::require_suite04(&json!({"txs":txs}))?;
    for (tx, order) in txs.iter().zip(orders) {
        for name in ["chainId", "from", "nonce", "action"] {
            if tx[name] != order[name] {
                return Err("Unexpected claim or payout".into());
            }
        }
        if crate::authenticated_signer(tx)? != order["from"] {
            return Err("Only a direct claimant signature is accepted".into());
        }
    }
    Ok(txs)
}

struct Service {
    cfg: Config,
    source: Client,
    replica: Replica,
    round: Option<Round>,
    uncertain: bool,
    receipt: Value,
}

impl Service {
    fn request(&mut self, role: Role, call: Call) -> Result<Value> {
        let head = self.replica.sync(&self.source)?;
        let account = self.replica.account(&self.cfg.from)?;
        let state = self.replica.state();
        let emission = http::emission(state)?;
        let reward = emission["reward"].as_u64().ok_or("Missing emission")?;
        let epoch = state["economy"]["epoch"].as_u64().ok_or("Missing epoch")?;
        let bits = u8::try_from(state["difficulty"]["bits"].as_u64().unwrap_or(18))?;
        let seq = next_transaction_sequence(account["nonce"].as_u64().ok_or("Missing nonce")?)?;
        // Recheck account and chain every time. An external transaction or epoch
        // change invalidates every outstanding assignment on this challenge.
        if !self.uncertain
            && self.round.as_ref().is_none_or(|r| {
                r.network != head.network || r.sequence != seq || r.epoch != epoch || r.bits != bits
            })
        {
            self.round = Some(Round::new(&self.cfg, &head.network, seq, epoch, bits)?);
        }
        let round = self.round.as_mut().ok_or("Missing round")?;
        let ready = !self.uncertain
            && account["balance"] == 0
            && reward > 0
            && emission["nominalReward"] == reward;
        if matches!(call, Call::Status {}) {
            let workers: Vec<_> = self
                .cfg
                .workers
                .iter()
                .zip(&round.logs)
                .enumerate()
                .filter(|(i, _)| role == Role::Operator || role == Role::Worker(*i))
                .map(|(_, (w, log))| {
                    json!({"name":w.name,"payout":w.payout,"shareBits":w.share_bits,
                    "shares":log.shares,"units":log.units,"pending":log.pending})
                })
                .collect();
            return Ok(
                json!({"head":head,"source":self.source.port,"from":self.cfg.from,
                "round":round.id,"bits":bits,"epoch":epoch,"assigned":round.next/u64::from(RANGE),
                "workers":workers,"solved":round.winner.is_some(),"reward":reward,
                "nextUnlockAt":emission["nextUnlockAt"],"balance":account["balance"],
                "canIssue":ready && round.winner.is_none() && round.next<=u64::from(u32::MAX),
                "reconcile":self.uncertain,"lastSettlement":self.receipt}),
            );
        }
        if !ready {
            return Err("No full slot or account not ready".into());
        }
        match (role, call) {
            (Role::Worker(i), Call::Job {}) => round.issue(&self.cfg, i),
            (Role::Worker(i), Call::Submit { packet }) => round.accept(&self.cfg, i, packet),
            (Role::Operator, Call::Orders {}) => Ok(json!({"round":round.id,"tip":head.tip,
                "reward":reward,"orders":round.orders(&self.cfg,reward)?})),
            (Role::Operator, Call::Settle { tip, transactions }) if tip == head.tip => {
                let txs = verify_pair(&round.orders(&self.cfg, reward)?, &transactions)?;
                // Keep both IDs before sending. A connection failure may follow
                // a successful commit. Do not unlock another broadcast on error.
                self.receipt = json!({"round":round.id,"claim":txs[0]["id"],"payout":txs[1]["id"],
                    "previousTip":tip,"reward":reward,"payments":txs[1]["action"]["payments"],
                    "confirmed":false});
                self.uncertain = true;
                let approved = node::submit_verified(&mut self.replica, self.source.port, txs)?;
                let after = self.replica.account(&self.cfg.from)?;
                if after["balance"] != 0
                    || after["nonce"] != transactions[1].nonce
                    || after["mined"].as_u64()
                        != account["mined"]
                            .as_u64()
                            .and_then(|n| n.checked_add(reward))
                {
                    return Err("Unexpected settlement outcome".into());
                }
                self.receipt["head"] = json!(approved);
                self.receipt["confirmed"] = json!(true);
                self.uncertain = false;
                Ok(self.receipt.clone())
            }
            _ => Err("Wrong role or stale review".into()),
        }
    }
}

fn receive(socket: &mut TcpStream, service: &mut Service) -> Result<(u16, Value)> {
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut header = Zeroizing::new([0u8; 4096]);
    let mut used = 0;
    let frame = loop {
        socket.set_read_timeout(Some(deadline.saturating_duration_since(Instant::now())))?;
        let n = socket.read(&mut header[used..])?;
        if n == 0 {
            return Err("Missing or oversized header".into());
        }
        used += n;
        if let Some(frame) = http::parse(&header[..used], socket.local_addr()?.port())? {
            break frame;
        }
    };
    if frame.path != "/rpc" || frame.size > LIMIT || used - frame.start > frame.size {
        return Err("Unexpected pool framing".into());
    }
    let mut fields = [httparse::EMPTY_HEADER; 32];
    let mut req = httparse::Request::new(&mut fields);
    if !req.parse(&header[..frame.start])?.is_complete() {
        return Err("Missing authentication header".into());
    }
    let role = req
        .headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("authorization"))
        .and_then(|h| std::str::from_utf8(h.value).ok())
        .and_then(|value| service.cfg.role(value));
    // Drain even an unauthorized, bounded body before responding. Closing a socket
    // with unread data can discard the HTTP status on Windows.
    let mut body = vec![0; frame.size];
    let mut offset = used - frame.start;
    body[..offset].copy_from_slice(&header[frame.start..used]);
    while offset < body.len() {
        socket.set_read_timeout(Some(deadline.saturating_duration_since(Instant::now())))?;
        let n = socket.read(&mut body[offset..])?;
        if n == 0 {
            return Err("Missing pool body".into());
        }
        offset += n;
    }
    let Some(role) = role else {
        return Ok((403, json!({"error":"Invalid pool credential"})));
    };
    let call: Call = serde_json::from_slice(&body)?;
    match service.request(role, call) {
        Ok(result) => Ok((200, json!({"result":result}))),
        Err(_) if service.uncertain => Ok((
            503,
            json!({"error":"Unconfirmed settlement. Reconcile IDs before restarting.","receipt":service.receipt}),
        )),
        Err(_) => Ok((
            400,
            json!({"error":"Check source, role, work, budget and current tip with status"}),
        )),
    }
}

/// Print only the public digest. Use a fresh file in a private directory for
/// each worker and the operator. No token goes on the command line.
fn credential(path: &str) -> Result<()> {
    let mut random = Zeroizing::new([0u8; 32]);
    SysRng.try_fill_bytes(random.as_mut())?;
    let token = Zeroizing::new(HEXLOWER.encode(random.as_ref()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(token.as_bytes())?;
    file.sync_all()?;
    println!("{}", HEXLOWER.encode(&Sha256::digest(token.as_bytes())));
    Ok(())
}

pub fn command(args: &[String]) -> Result<()> {
    if let [op, file] = args
        && op == "credential"
    {
        return credential(file);
    }
    let [op, pin, port, listen, file] = args else {
        return Err(
            "Use pool serve GENESIS_PIN SOURCE_PORT LISTEN_PORT CONFIG or pool credential FILE"
                .into(),
        );
    };
    let source_port = port.parse::<u16>()?;
    let bind_port = listen.parse::<u16>()?;
    if op != "serve"
        || source_port == 0
        || source_port == bind_port
        || source_port.to_string() != *port
        || bind_port.to_string() != *listen
    {
        return Err("Use distinct loopback ports".into());
    }
    let config = File::open(file)?;
    let meta = config.metadata()?;
    if !meta.is_file() || meta.len() > 32768 {
        return Err("Expected a small pool configuration".into());
    }
    let mut bytes = Vec::new();
    config.take(32769).read_to_end(&mut bytes)?;
    if bytes.len() > 32768 {
        return Err("Oversized configuration".into());
    }
    let cfg = Config::parse(&bytes, pin)?;
    let source = Client::with_timeout(source_port, Duration::from_secs(3));
    let mut replica = Replica::connect(&source, pin)?;
    let head = replica.sync(&source)?;
    if replica.state()["treasury"] == cfg.from || replica.account(&cfg.from)?["balance"] != 0 {
        return Err("Use a dedicated empty, non-treasury claimant".into());
    }
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, bind_port))?;
    let mut service = Service {
        cfg,
        source,
        replica,
        round: None,
        uncertain: false,
        receipt: Value::Null,
    };
    println!(
        "{}",
        json!({"ready":true,"port":listener.local_addr()?.port(),"head":head,"workers":service.cfg.workers.len()})
    );
    // One owner for assignments and finality, with bounded local reads. No
    // background retry or remotely requested mining on this service.
    for socket in listener.incoming() {
        let mut socket = socket?;
        let (status, value) = receive(&mut socket, &mut service)
            .unwrap_or_else(|_| (400, json!({"error":"Invalid pool request"})));
        let _ = http::respond(&mut socket, status, value);
    }
    Err("Pool listener stopped".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    const CLAIM: &str = "OTHWwI4cOsWgJp7KsWr5PxUyIfYo4JyX64sUnYhFuErC7fKy7WuAuNqHsRbLg";
    const PAY: &str = "OTHYg4Mq2PsXpT36oUyFkO2qQ6tMa4U7hLyNzYqQcDgYxQpHkZkYvAqC6aCr7";

    fn fixture() -> Value {
        let hash = |s: &str| HEXLOWER.encode(&Sha256::digest(s.as_bytes()));
        json!({"format":"OTH-NATIVE-POOL-1","genesis":"2".repeat(64),"from":CLAIM,
        "operatorSha256":hash(&"a".repeat(64)),"workers":[
          {"name":"CPU","payout":PAY,"tokenSha256":hash(&"b".repeat(64)),"shareBits":13},
          {"name":"GPU","payout":PAY,"tokenSha256":hash(&"c".repeat(64)),"shareBits":16}
        ]})
    }
    fn parse(raw: Value) -> Result<Config> {
        Config::parse(&serde_json::to_vec(&raw)?, &"2".repeat(64))
    }
    fn solve(job: &Value) -> Result<Packet> {
        Ok(serde_json::from_value(miner::solve_ticket(
            &serde_json::to_vec(job)?,
            1,
            &AtomicBool::new(false),
        )?)?)
    }

    #[test]
    fn config_pins_identity_and_separates_roles() -> Result<()> {
        let cfg = parse(fixture())?;
        assert_eq!(
            cfg.role(&format!("Bearer {}", "b".repeat(64))),
            Some(Role::Worker(0))
        );
        assert_eq!(
            cfg.role(&format!("Bearer {}", "a".repeat(64))),
            Some(Role::Operator)
        );
        assert_eq!(cfg.role(&format!("Bearer {}", cfg.operator_sha256)), None);
        assert_eq!(cfg.role("Bearer "), None);
        for (field, value) in [
            ("/from", json!(PAY)),
            ("/genesis", json!("3".repeat(64))),
            ("/workers/0/tokenSha256", json!(cfg.operator_sha256)),
            ("/workers/0/name", json!("GPU")),
            ("/workers/0/shareBits", json!(17)),
            ("/workers/0/payout", json!(CLAIM)),
        ] {
            let mut v = fixture();
            *v.pointer_mut(field).unwrap() = value;
            assert!(parse(v).is_err());
        }
        for bad in [
            r#"{"method":"job","token":"bad"}"#,
            r#"{"method":"job","method":"status"}"#,
            r#"{"method":"submit","packet":{"start":0,"start":65536,"round":"r","shares":[]}}"#,
        ] {
            assert!(serde_json::from_str::<Call>(bad).is_err());
        }
        Ok(())
    }

    #[test]
    fn mixed_targets_retries_and_exact_claim() -> Result<()> {
        let cfg = parse(fixture())?;
        // The first claim follows the empty account's last confirmed transaction.
        let sequence = next_transaction_sequence(0)?;
        let mut round = Round::new(&cfg, &"1".repeat(64), sequence, 0, 18)?;
        let first = round.issue(&cfg, 0)?;
        assert_eq!(first, round.issue(&cfg, 0)?);
        assert_eq!(first["format"], "OTH-POOL-1");
        assert!(first.get("networkBits").is_none());
        let second = round.issue(&cfg, 1)?;
        assert_eq!(second["start"], RANGE);
        assert_eq!(second["shareBits"], 16);
        let response = solve(&first)?;
        assert!(round.accept(&cfg, 1, response.clone()).is_err());
        let mut duplicate = response.clone();
        assert!(!duplicate.shares.is_empty());
        duplicate.shares.push(duplicate.shares[0]);
        assert!(round.accept(&cfg, 0, duplicate).is_err());
        let mut stale = response.clone();
        stale.round = "0".repeat(64);
        assert!(round.accept(&cfg, 0, stale).is_err());
        let ack = round.accept(&cfg, 0, response.clone())?;
        assert_eq!(ack, round.accept(&cfg, 0, response)?);
        assert_eq!(ack["accepted"], round.logs[0].shares);
        let packet = solve(&second)?;
        let units = packet.shares.len() as u64 * 8;
        let ack = round.accept(&cfg, 1, packet)?;
        assert_eq!(ack["units"], units);
        let third = round.issue(&cfg, 0)?;
        assert_eq!(third["start"], 2 * RANGE);
        let correct = solve(&third)?;
        let mut beyond = correct.clone();
        beyond.shares.push(173416);
        assert!(round.accept(&cfg, 0, beyond).is_err());
        assert_eq!(round.accept(&cfg, 0, correct)?["solution"], 173415);
        assert!(round.issue(&cfg, 1).is_err());
        let orders = round.orders(&cfg, 313)?;
        assert_eq!(orders[0]["action"]["solution"], 173415);
        assert_eq!(
            orders[1]["action"]["payments"],
            json!([{"to":PAY,"amount":313}])
        );
        assert_eq!(orders[1]["nonce"], next_transaction_sequence(sequence)?);
        Ok(())
    }

    #[test]
    fn exact_split_and_assignment_boundary() -> Result<()> {
        let result = split(BTreeMap::from([(PAY, 1), (CLAIM, 1)]), 5)?;
        assert_eq!(
            json!(result),
            json!([{"to":CLAIM,"amount":3},{"to":PAY,"amount":2}])
        );
        assert_eq!(
            json!(split(BTreeMap::from([(PAY, 1), (CLAIM, 8)]), 1)?),
            json!([{"to":CLAIM,"amount":1}])
        );
        let cfg = parse(fixture())?;
        let sequence = next_transaction_sequence(0)?;
        let mut r = Round::new(&cfg, &"1".repeat(64), sequence, 0, 22)?;
        r.next = (1u64 << 32) - u64::from(RANGE);
        let final_job = r.issue(&cfg, 0)?;
        assert_eq!(final_job["networkBits"], 22);
        assert_eq!(final_job["start"], u32::MAX - RANGE + 1);
        assert!(r.issue(&cfg, 1).is_err());
        Ok(())
    }
}
