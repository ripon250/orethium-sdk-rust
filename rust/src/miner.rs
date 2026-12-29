//! Opt-in CPU work for OTH-WORK-1, OTH-POOL-1/2 and the paired Devnet wallet.
//! This process returns candidates. It cannot sign claims, request payments,
//! renew wallet sessions or choose a different payout account.
use crate::{Client, PREMINE, Result, SUPPLY, valid_address, valid_hash};
use data_encoding::HEXLOWER;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::Read,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    thread,
    time::{Duration, Instant},
};

const SAFE: u64 = 9_007_199_254_740_991;
const END: u64 = 1 << 32;
const TICKET: u32 = 65_536;
const MAX_THREADS: usize = 64;

fn baseline() -> u8 {
    18
}

// The canonical wire format omits networkBits at the baseline target.
fn higher<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<u8, D::Error> {
    match u8::deserialize(d)? {
        n @ 19..=22 => Ok(n),
        _ => Err(serde::de::Error::custom("Invalid optional target")),
    }
}

fn share_target<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Option<u8>, D::Error> {
    match u8::deserialize(d)? {
        n @ 14..=16 => Ok(Some(n)),
        _ => Err(serde::de::Error::custom("Invalid share target")),
    }
}

/// Parsed public work. The account sequence is distinct from the 32-bit
/// candidate index. No incoming request controls CPU allocation.
#[derive(Deserialize, Serialize, PartialEq, Eq, Clone)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Work {
    format: String,
    network: String,
    from: String,
    nonce: u64,
    epoch: u64,
    #[serde(
        default = "baseline",
        deserialize_with = "higher",
        skip_serializing_if = "is_baseline"
    )]
    network_bits: u8,
}

fn is_baseline(bits: &u8) -> bool {
    *bits == baseline()
}

pub(crate) fn challenge(
    network: &str,
    from: &str,
    nonce: u64,
    epoch: u64,
    bits: u8,
) -> Result<[u8; 32]> {
    if !valid_hash(network)
        || !valid_address(from)
        || !(1..=SAFE).contains(&nonce)
        || epoch > SAFE
        || !(18..=22).contains(&bits)
    {
        return Err("Invalid mining challenge".into());
    }
    let body = format!("OTH/MINE/1\n{network}\n{from}\n{nonce}\n{epoch}");
    Ok(Sha256::digest(body.as_bytes()).into())
}

pub(crate) fn prefix_zeros(input: &mut [u8; 36], solution: u32) -> u32 {
    input[32..].copy_from_slice(&solution.to_be_bytes());
    let hash = Sha256::digest(*input);
    u32::from_be_bytes([hash[0], hash[1], hash[2], hash[3]]).leading_zeros()
}

/// Verify a single candidate using the parent epoch and consensus difficulty.
/// Pool contribution targets are never valid network targets.
pub fn valid_proof(
    network: &str,
    from: &str,
    nonce: u64,
    epoch: u64,
    solution: u32,
    bits: u8,
) -> Result<bool> {
    let seed = challenge(network, from, nonce, epoch, bits)?;
    let mut input = [0u8; 36];
    input[..32].copy_from_slice(&seed);
    Ok(prefix_zeros(&mut input, solution) >= u32::from(bits))
}

fn check_threads(threads: usize) -> Result<()> {
    if !(1..=MAX_THREADS).contains(&threads) {
        return Err("Select 1 to 64 CPU threads".into());
    }
    Ok(())
}

struct Search {
    seed: [u8; 32],
    target: u8,
    share: u8,
}

impl Search {
    // Each thread covers a disjoint strided sequence, using u64 endpoints
    // so the final candidate (u32::MAX) never wraps. Once a solution appears,
    // only lower indices finish. This reproduces the pool's first-hit rule.
    fn run(&self, start: u32, count: u64, threads: usize, stop: &AtomicBool) -> Result<Vec<u32>> {
        check_threads(threads)?;
        let first = u64::from(start);
        if count == 0 || count > END - first {
            return Err("Candidate range is out of bounds".into());
        }
        let best = AtomicU64::new(END);
        let abort = AtomicBool::new(false);
        let mut hits = Vec::new();
        thread::scope(|scope| -> Result<()> {
            let mut handles = Vec::new();
            for i in 0..threads {
                let lo = first + i as u64;
                let hi = first + count;
                if lo >= hi || stop.load(Ordering::Relaxed) {
                    break;
                }
                let cutoff = &best;
                let cancelled = &abort;
                let handle = thread::Builder::new().spawn_scoped(scope, move || {
                    let mut input = [0u8; 36];
                    input[..32].copy_from_slice(&self.seed);
                    let mut found = Vec::new();
                    for n in (lo..hi).step_by(threads) {
                        if n >= cutoff.load(Ordering::Relaxed)
                            || stop.load(Ordering::Relaxed)
                            || cancelled.load(Ordering::Relaxed)
                        {
                            break;
                        }
                        let bits = prefix_zeros(&mut input, n as u32);
                        if bits >= u32::from(self.share) {
                            found.push(n as u32);
                        }
                        if bits >= u32::from(self.target) {
                            cutoff.fetch_min(n, Ordering::Relaxed);
                            break;
                        }
                    }
                    found
                });
                match handle {
                    Ok(h) => handles.push(h),
                    Err(_) => {
                        abort.store(true, Ordering::Relaxed);
                        return Err("CPU worker creation failed".into());
                    }
                }
            }
            for handle in handles {
                hits.extend(handle.join().map_err(|_| "Mining worker failed")?);
            }
            Ok(())
        })?;
        if stop.load(Ordering::Relaxed) {
            return Err("Mining cancelled".into());
        }
        hits.retain(|&n| u64::from(n) <= best.load(Ordering::Relaxed));
        hits.sort_unstable();
        Ok(hits)
    }
}

impl Work {
    /// Arguments for web/gpu.js scan(hex,start,count,bits). Only the public
    /// challenge, batch interval and network target are sent to the device.
    pub fn gpu_job(&self, start: u32, count: u32) -> Result<Value> {
        if !(1..=TICKET).contains(&count) {
            return Err("Expected 1 to 65536 GPU candidates".into());
        }
        let scan = self.search()?;
        Ok(
            json!({"hex":HEXLOWER.encode(&scan.seed),"start":start,"count":count,"bits":scan.target}),
        )
    }

    /// A GPU is an untrusted accelerator. Verify the solution against the
    /// original job and exact wrapping u32 interval before returning it.
    pub fn verify_gpu(&self, start: u32, count: u32, solution: u32) -> Result<()> {
        if !(1..=TICKET).contains(&count) || solution.wrapping_sub(start) >= count {
            return Err("GPU solution outside requested interval".into());
        }
        let scan = self.search()?;
        let mut input = [0u8; 36];
        input[..32].copy_from_slice(&scan.seed);
        if prefix_zeros(&mut input, solution) < u32::from(scan.target) {
            return Err("GPU candidate fails network target".into());
        }
        Ok(())
    }

    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > 2048 {
            return Err("Mining job exceeds 2048 bytes".into());
        }
        let work: Work = serde_json::from_slice(bytes).map_err(|_| "Invalid work envelope")?;
        work.search()?;
        Ok(work)
    }

    fn search(&self) -> Result<Search> {
        if self.format != "OTH-WORK-1" {
            return Err("Expected solo work".into());
        }
        let seed = challenge(
            &self.network,
            &self.from,
            self.nonce,
            self.epoch,
            self.network_bits,
        )?;
        Ok(Search {
            seed,
            target: self.network_bits,
            share: self.network_bits,
        })
    }

    /// Returns the earliest valid index in the requested range. An exhausted
    /// range returns None. Cancellation never returns a partial result.
    pub fn search_range(
        &self,
        start: u32,
        count: u64,
        threads: usize,
        stop: &AtomicBool,
    ) -> Result<Option<u32>> {
        Ok(self
            .search()?
            .run(start, count, threads, stop)?
            .first()
            .copied())
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Ticket {
    format: String,
    network: String,
    from: String,
    nonce: u64,
    epoch: u64,
    #[serde(default = "baseline", deserialize_with = "higher")]
    network_bits: u8,
    #[serde(default, deserialize_with = "share_target")]
    share_bits: Option<u8>,
    worker: String,
    payout: String,
    round: String,
    start: u32,
    count: u32,
}

/// Produce the ordered share packet consumed by the existing pool worker.
/// No bearer token, payout control or network access is required.
pub fn solve_ticket(bytes: &[u8], threads: usize, stop: &AtomicBool) -> Result<Value> {
    if bytes.len() > 2048 {
        return Err("Pool ticket exceeds 2048 bytes".into());
    }
    let t: Ticket = serde_json::from_slice(bytes).map_err(|_| "Invalid pool ticket")?;
    let share = match (t.format.as_str(), t.share_bits) {
        ("OTH-POOL-1", None) => 13,
        ("OTH-POOL-2", Some(bits)) => bits,
        _ => return Err("Pool format and target mismatch".into()),
    };
    let seed = challenge(&t.network, &t.from, t.nonce, t.epoch, t.network_bits)?;
    if !valid_address(&t.payout)
        || t.payout == t.from
        || !(1..=32).contains(&t.worker.len())
        || !t
            .worker
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        || t.count != TICKET
        || !t.start.is_multiple_of(TICKET)
        || t.round != HEXLOWER.encode(&seed)
    {
        return Err("Invalid pool assignment".into());
    }
    let shares = Search {
        seed,
        target: t.network_bits,
        share,
    }
    .run(t.start, u64::from(t.count), threads, stop)?;
    if shares.len() > 256 {
        return Err("Pool share packet limit reached".into());
    }
    Ok(json!({"round": t.round, "start": t.start, "shares":shares}))
}

// The pairing token is a short-lived worker capability, never a signing key.
// Do not derive Debug or Serialize on the credential or log relay responses.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pair {
    format: String,
    network: String,
    from: String,
    port: u16,
    token: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Reply {
    #[serde(deserialize_with = "Option::deserialize")]
    job: Option<Work>,
    claims: u64,
    earned: u64,
    next_unlock_at: Option<u64>,
}

enum Relay {
    State(Reply),
    Stale,
    Closed,
}

impl Pair {
    fn parse(data: &[u8]) -> Result<Self> {
        if data.len() > 2048 {
            return Err("Pairing exceeds 2048 bytes".into());
        }
        let pair: Self = serde_json::from_slice(data).map_err(|_| "Malformed miner pairing")?;
        if !matches!(pair.format.as_str(), "OTH-PAIR-1" | "OTH-PAIR-2")
            || pair.port < 1024
            || !valid_hash(&pair.network)
            || !valid_hash(&pair.token)
            || !valid_address(&pair.from)
        {
            return Err("Invalid miner pairing".into());
        }
        Ok(pair)
    }

    fn check_reply(&self, bytes: &[u8]) -> Result<Reply> {
        let reply: Reply =
            serde_json::from_slice(bytes).map_err(|_| "Malformed mining response")?;
        if reply.earned > SUPPLY - PREMINE
            || reply.claims > reply.earned
            || (reply.claims == 0 && reply.earned != 0)
            || reply
                .next_unlock_at
                .is_some_and(|t| t > 8_640_000_000_000_000)
        {
            return Err("Inconsistent mining response".into());
        }
        if let Some(job) = &reply.job {
            if job.network != self.network || job.from != self.from {
                return Err("Work differs from the paired network or recipient".into());
            }
            job.search()?;
        }
        Ok(reply)
    }

    fn validate_node(&self, node: &Client, genesis: &str) -> Result<crate::Status> {
        let status = node.status_pinned(genesis)?;
        if status.network != self.network
            || status.validator_suite != Some(4)
            || status.read_only
            || match self.format.as_str() {
                "OTH-PAIR-1" => status.gateway || status.profile != "devnet",
                "OTH-PAIR-2" => !status.gateway,
                _ => true,
            }
            || status.treasury == self.from
        {
            return Err("Expected the paired Suite 04 Devnet and a non-treasury recipient".into());
        }
        Ok(status)
    }

    fn request(&self, node: &Client, candidate: Option<(&Work, u32)>) -> Result<Relay> {
        let payload = match candidate {
            None => json!({"token":self.token}),
            Some((job, solution)) => {
                json!({"token":self.token, "nonce":job.nonce, "epoch":job.epoch, "solution":solution})
            }
        };
        // Client::new disables redirects and proxy discovery. No endpoint or
        // path is ever accepted from an imported file or response.
        let result = node
            .agent
            .post(format!("http://127.0.0.1:{}/api/mining/worker", self.port))
            .header("Content-Type", "application/json")
            .send(serde_json::to_vec(&payload)?);
        let mut response = match result {
            Ok(r) if r.status() == 200 => r,
            Err(ureq::Error::StatusCode(403)) => return Ok(Relay::Closed),
            Err(ureq::Error::StatusCode(409)) if candidate.is_some() => return Ok(Relay::Stale),
            _ => return Err("Local mining relay unavailable or request declined".into()),
        };
        let bytes = response
            .body_mut()
            .with_config()
            .limit(4096)
            .read_to_vec()
            .map_err(|_| "Invalid mining reply size")?;
        Ok(Relay::State(self.check_reply(&bytes)?))
    }
}

/// Events contain no pairing token, account data, balances or private keys.
/// Submitted means the wallet can now check the candidate, not finality.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    Searching,
    Waiting,
    Submitted,
    Refreshed,
    Ended,
}

/// Run only when explicitly requested. The existing wallet is the sole signer
/// and independently validates the nonce, proof and recipient. Cancelling an
/// SDK session stops new submissions. An in-flight claim can still settle.
pub fn mine_paired(
    data: &[u8],
    genesis: &str,
    threads: usize,
    stop: &AtomicBool,
    mut notify: impl FnMut(Event),
) -> Result<()> {
    check_threads(threads)?;
    let pair = Pair::parse(data)?;
    if stop.load(Ordering::Relaxed) {
        notify(Event::Ended);
        return Ok(());
    }
    let node = Client::new(pair.port);
    // Check the pinned enrollment before disclosing the worker token.
    let initial = pair.validate_node(&node, genesis)?;
    if initial.emission.closed || initial.emission.remaining == 0 {
        notify(Event::Ended);
        return Ok(());
    }
    let mut active: Option<Work> = None;
    let mut cursor = 0u64;
    let mut paired = false;
    let mut waiting = false;
    while !stop.load(Ordering::Relaxed) {
        let report = match pair.request(&node, None)? {
            Relay::Closed if paired => break,
            Relay::Closed => return Err("Pairing expired or revoked".into()),
            Relay::Stale => return Err("Unexpected stale reply".into()),
            Relay::State(report) => report,
        };
        paired = true;
        let Some(job) = report.job else {
            if !waiting {
                notify(Event::Waiting);
                waiting = true;
            }
            // The wallet may be signing a proof or waiting for a reward slot.
            // Do not hash while there is no eligible work.
            for _ in 0..10 {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                thread::sleep(Duration::from_millis(100));
            }
            continue;
        };
        if active.as_ref() != Some(&job) || waiting {
            let state = pair.validate_node(&node, genesis)?;
            if state.emission.closed || state.emission.remaining == 0 {
                break;
            }
            if !state.emission.can_mine {
                thread::sleep(Duration::from_millis(250));
                continue;
            }
            active = Some(job.clone());
            cursor = 0;
            waiting = false;
            notify(Event::Searching);
        }
        let started = Instant::now();
        // Re-poll at least once per slice on changes to nonce, target or epoch.
        // A bounded slice also keeps stale work from burning a full CPU round.
        loop {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            if cursor == END {
                return Err("All candidate indices exhausted for this job".into());
            }
            let n = (END - cursor).min(131_072 * threads.min(8) as u64);
            let result = job.search_range(cursor as u32, n, threads, stop);
            if stop.load(Ordering::Relaxed) {
                break;
            }
            if let Some(solution) = result? {
                // Recheck public work immediately before submitting. The
                // relay also rejects a stale target in the final POST race.
                let fresh = match pair.request(&node, None)? {
                    Relay::Closed => {
                        notify(Event::Ended);
                        return Ok(());
                    }
                    Relay::State(reply) => reply.job,
                    Relay::Stale => None,
                };
                if fresh.as_ref() != Some(&job) {
                    active = None;
                    notify(Event::Refreshed);
                    break;
                }
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                match pair.request(&node, Some((&job, solution)))? {
                    Relay::Closed => {
                        notify(Event::Ended);
                        return Ok(());
                    }
                    Relay::Stale => {
                        active = None;
                        notify(Event::Refreshed);
                    }
                    Relay::State(reply) if reply.job.is_none() => {
                        notify(Event::Submitted);
                        active = None;
                    }
                    _ => return Err("Unexpected candidate acknowledgment".into()),
                }
                thread::sleep(Duration::from_millis(250));
                break;
            }
            cursor += n;
            if started.elapsed() >= Duration::from_millis(650) {
                break;
            }
        }
    }
    notify(Event::Ended);
    Ok(())
}

fn paired_work(data: &[u8], genesis: &str) -> Result<(Pair, Client, Work)> {
    let pair = Pair::parse(data)?;
    let node = Client::new(pair.port);
    let state = pair.validate_node(&node, genesis)?;
    if !state.emission.can_mine {
        return Err("No reward available".into());
    }
    match pair.request(&node, None)? {
        Relay::State(Reply {
            job: Some(work), ..
        }) => Ok((pair, node, work)),
        _ => Err("No active work in this pairing".into()),
    }
}

/// Export a single public ticket, never the relay capability.
pub fn gpu_work(data: &[u8], genesis: &str) -> Result<Work> {
    Ok(paired_work(data, genesis)?.2)
}

/// The paired wallet retains authority to approve and sign the claim.
pub fn return_gpu(
    data: &[u8],
    genesis: &str,
    job: &Work,
    start: u32,
    count: u32,
    solution: u32,
) -> Result<()> {
    job.verify_gpu(start, count, solution)?;
    let (pair, node, fresh) = paired_work(data, genesis)?;
    if &fresh != job {
        return Err("Stale GPU job or different wallet".into());
    }
    match pair.request(&node, Some((job, solution)))? {
        Relay::State(Reply { job: None, .. }) => Ok(()),
        _ => Err("GPU submission expired or pairing changed".into()),
    }
}

fn input(path: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err("Expected a regular mining file".into());
    }
    file.take(2049).read_to_end(&mut out)?;
    if out.len() > 2048 {
        return Err("Mining input exceeds 2048 bytes".into());
    }
    Ok(out)
}

/// CLI entry point. No work begins on import, startup, status or pairing.
pub fn command(command: &str, args: &[String]) -> Result<()> {
    let stop = AtomicBool::new(false);
    match (command, args) {
        ("gpu-job", [path, genesis]) => {
            println!(
                "{}",
                serde_json::to_string(&gpu_work(&input(path)?, genesis)?)?
            );
            Ok(())
        }
        ("gpu-job", [path, start, count]) => {
            println!(
                "{}",
                Work::parse(&input(path)?)?.gpu_job(start.parse()?, count.parse()?)?
            );
            Ok(())
        }
        ("gpu-verify", [path, start, count, solution]) => {
            Work::parse(&input(path)?)?.verify_gpu(
                start.parse()?,
                count.parse()?,
                solution.parse()?,
            )?;
            println!("VALID GPU PROOF");
            Ok(())
        }
        ("gpu-return", [pair, genesis, path, start, count, solution]) => {
            return_gpu(
                &input(pair)?,
                genesis,
                &Work::parse(&input(path)?)?,
                start.parse()?,
                count.parse()?,
                solution.parse()?,
            )?;
            println!("CANDIDATE RETURNED TO WALLET");
            Ok(())
        }
        ("mine", [path, genesis, threads]) => {
            let data = input(path)?;
            mine_paired(&data, genesis, threads.parse()?, &stop, |event| {
                eprintln!(
                    "{}",
                    match event {
                        Event::Searching => "Mining for paired wallet. Ctrl+C stops this worker.",
                        Event::Waiting => "Waiting for wallet or reward slot. CPU work paused.",
                        Event::Submitted =>
                            "Candidate returned. The wallet verifies and signs the claim.",
                        Event::Refreshed => "Stale work discarded.",
                        Event::Ended => "Mining session ended.",
                    }
                );
            })
        }
        ("proof", [path, threads]) => {
            let bytes = input(path)?;
            let threads = threads.parse()?;
            let output = if let Ok(job) = Work::parse(&bytes) {
                let solution = job
                    .search_range(0, END, threads, &stop)?
                    .ok_or("No proof found")?;
                json!({"nonce":job.nonce, "epoch":job.epoch, "solution":solution})
            } else {
                solve_ticket(&bytes, threads, &stop)?
            };
            println!("{output}");
            Ok(())
        }
        _ => Err("Unexpected mining arguments. Run oth --help.".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Public cross-implementation test vector from miners/proof.test.mjs.
    const ADDRESS: &str = "OTHWwI4cOsWgJp7KsWr5PxUyIfYo4JyX64sUnYhFuErC7fKy7WuAuNqHsRbLg";
    const PAYOUT: &str = "OTHYg4Mq2PsXpT36oUyFkO2qQ6tMa4U7hLyNzYqQcDgYxQpHkZkYvAqC6aCr7";

    fn work() -> Value {
        json!({"format":"OTH-WORK-1","from":ADDRESS,"network":"1".repeat(64),"nonce":1,"epoch":0})
    }

    fn pair() -> Value {
        json!({"format":"OTH-PAIR-1","network":"1".repeat(64),"from":ADDRESS,"port":19748,"token":"a".repeat(64)})
    }

    #[test]
    fn gpu_proof_requires_original_job_interval_and_network_target() {
        let job = Work::parse(work().to_string().as_bytes()).unwrap();
        assert_eq!(serde_json::to_value(&job).unwrap(), work());
        assert!(job.gpu_job(0, 0).is_err());
        assert!(job.gpu_job(0, 65537).is_err());
        assert_eq!(job.gpu_job(173415, 1).unwrap()["bits"], 18);
        assert!(job.verify_gpu(173415, 1, 173415).is_ok());
        assert!(job.verify_gpu(173414, 1, 173415).is_err());
        assert!(job.verify_gpu(173415, 2, 173416).is_err());
        let mut higher = work();
        higher["networkBits"] = json!(22);
        let high = Work::parse(higher.to_string().as_bytes()).unwrap();
        assert!(high.verify_gpu(173415, 1, 173415).is_err());
        assert_eq!(serde_json::to_value(high).unwrap(), higher);
    }

    #[test]
    fn node_vector_matches_and_binds_the_complete_challenge() {
        // The wire nonce is a public account sequence. Parse the Node ticket
        // once and change one field at a time around its known solution.
        let job = Work::parse(work().to_string().as_bytes()).unwrap();
        let sequence = job.nonce;
        let epoch = job.epoch;
        let target = job.network_bits;
        let verify = |seq, period, proof, bits| {
            valid_proof(&job.network, &job.from, seq, period, proof, bits)
        };
        assert!(verify(sequence, epoch, 173415, target).unwrap());
        for proof in [0, 173414, 173416, u32::MAX] {
            assert!(!verify(sequence, epoch, proof, target).unwrap());
        }
        assert!(!verify(sequence + 1, epoch, 173415, target).unwrap());
        assert!(!verify(sequence, epoch + 1, 173415, target).unwrap());
        assert!(!verify(sequence, epoch, 173415, 22).unwrap());
        for b in [0, 13, 17, 23, 255] {
            assert!(verify(sequence, epoch, 173415, b).is_err());
        }
        assert!(verify(sequence, SAFE + 1, 173415, target).is_err());
        assert_eq!(sequence, 1);
        assert!(verify(sequence - 1, epoch, 173415, target).is_err());
        assert!(verify(SAFE + sequence, epoch, 173415, target).is_err());
    }

    #[test]
    fn worker_partitions_check_endpoints_and_cancel_without_partial_results() {
        let stop = AtomicBool::new(false);
        let job = Work::parse(work().to_string().as_bytes()).unwrap();
        for t in [1, 2, 3, 7] {
            assert_eq!(job.search_range(173410, 5, t, &stop).unwrap(), None);
            assert_eq!(job.search_range(173410, 6, t, &stop).unwrap(), Some(173415));
            assert_eq!(job.search_range(173415, 1, t, &stop).unwrap(), Some(173415));
        }
        assert_eq!(job.search_range(u32::MAX, 1, 1, &stop).unwrap(), None);
        for (start, count, threads) in [
            (0, 0, 1),
            (0, 1, 0),
            (0, 1, 65),
            (1, END, 1),
            (u32::MAX, 2, 1),
        ] {
            assert!(job.search_range(start, count, threads, &stop).is_err());
        }
        stop.store(true, Ordering::Relaxed);
        assert!(job.search_range(0, END, 4, &stop).is_err());
    }

    #[test]
    fn rejects_noncanonical_inputs_and_credential_confusion() {
        let raw = work().to_string();
        for v in [json!(null), json!(18), json!(23), json!("19"), json!(19.5)] {
            let mut bad = work();
            bad["networkBits"] = v;
            assert!(Work::parse(bad.to_string().as_bytes()).is_err());
        }
        assert!(Work::parse(raw.replace("\"epoch\":0", "\"epoch\":-0").as_bytes()).is_err());
        assert!(
            Work::parse(
                raw.replace("\"epoch\":0", "\"epoch\":0,\"epoch\":1")
                    .as_bytes()
            )
            .is_err()
        );
        assert!(Work::parse(pair().to_string().as_bytes()).is_err());
        assert!(Work::parse(&[0; 2049]).is_err());
        assert!(Pair::parse(raw.as_bytes()).is_err());
        for (field, value) in [
            ("host", json!("example.invalid")),
            ("port", json!(1023)),
            ("token", json!("x")),
            ("from", json!(ADDRESS.to_uppercase())),
        ] {
            let mut bad = pair();
            bad[field] = value;
            assert!(Pair::parse(bad.to_string().as_bytes()).is_err());
        }
    }

    #[test]
    fn relay_requires_matching_recipient_and_network() {
        let p = Pair::parse(pair().to_string().as_bytes()).unwrap();
        let valid = json!({"job":work(),"claims":0,"earned":0});
        let parse = |v: &Value| p.check_reply(v.to_string().as_bytes());
        assert!(parse(&valid).is_ok());
        assert!(
            parse(&json!({"job":null,"claims":1,"earned":3802570652u64,"nextUnlockAt":null}))
                .is_ok()
        );
        for bad in [
            json!({"claims":0,"earned":0}),
            json!({"job":null,"claims":1,"earned":0}),
            json!({"job":null,"claims":0,"earned":1}),
            json!({"job":null,"claims":0,"earned":0,"secret":0}),
        ] {
            assert!(parse(&bad).is_err());
        }
        for (field, value) in [
            ("from", json!(PAYOUT)),
            ("network", json!("2".repeat(64))),
            ("format", json!("OTH-POOL-1")),
            ("epoch", json!(SAFE + 1)),
        ] {
            let mut bad = valid.clone();
            bad["job"][field] = value;
            assert!(parse(&bad).is_err());
        }
    }

    #[test]
    fn cancelled_pairing_does_not_contact_the_node() {
        let stop = AtomicBool::new(true);
        let mut events = Vec::new();
        mine_paired(
            pair().to_string().as_bytes(),
            &"f".repeat(64),
            2,
            &stop,
            |e| events.push(e),
        )
        .unwrap();
        assert_eq!(events, vec![Event::Ended]);
    }

    #[test]
    fn pool_range_returns_ordered_shares_and_stops_at_solution() {
        let stop = AtomicBool::new(false);
        let mut t = work();
        let job = Work::parse(t.to_string().as_bytes()).unwrap();
        let seed = challenge(
            &job.network,
            &job.from,
            job.nonce,
            job.epoch,
            job.network_bits,
        )
        .unwrap();
        for (key, value) in [
            ("format", json!("OTH-POOL-1")),
            ("count", json!(TICKET)),
            ("start", json!(131072)),
            ("payout", json!(PAYOUT)),
            ("worker", json!("A-1")),
            ("round", json!(HEXLOWER.encode(&seed))),
        ] {
            t[key] = value;
        }
        let solve = |t: &Value| solve_ticket(t.to_string().as_bytes(), 3, &stop);
        let shares = solve(&t).unwrap();
        assert_eq!(shares["shares"].as_array().unwrap().last().unwrap(), 173415);
        for (field, value) in [
            ("shareBits", json!(null)),
            ("shareBits", json!(15)),
            ("round", json!("0".repeat(64))),
            ("payout", json!(ADDRESS)),
            ("count", json!(TICKET - 1)),
            ("worker", json!("a/1")),
            ("start", json!(1)),
        ] {
            let mut bad = t.clone();
            bad[field] = value;
            assert!(solve(&bad).is_err());
        }
    }
}
