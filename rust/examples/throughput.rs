//! Run from rust/ with cargo run --locked --release --example throughput.
//! Each sample starts from the same unmodified genesis. No RPC or ledger writes.
use data_encoding::BASE64;
use orethium_local::{
    HybridSigningKey, Result,
    execution::{apply_block, genesis},
    verify_transaction,
};
use std::{
    thread,
    time::{Duration, Instant},
};

const TRANSFERS: u64 = 32;
const TRIALS: usize = 5;

fn report(label: &str, mut times: [Duration; TRIALS]) {
    let millis = times.map(|d| format!("{:.3}", d.as_secs_f64() * 1_000.0));
    times.sort_unstable();
    let median = times[TRIALS / 2].as_secs_f64();
    println!(
        "{label}\n  Batch times (ms) [{}]\n  Median {:.3} ms for {TRANSFERS} transfers, {:.2} transfers/s",
        millis.join(", "),
        median * 1_000.0,
        TRANSFERS as f64 / median
    );
}

fn main() -> Result<()> {
    if cfg!(debug_assertions) {
        return Err("Run this benchmark with --release".into());
    }
    let treasury = HybridSigningKey::generate()?;
    let sender = treasury.address()?;
    let recipient = HybridSigningKey::generate()?.address()?;
    let validators = (0..4)
        .map(|_| Ok(BASE64.encode(&HybridSigningKey::generate()?.public_key())))
        .collect::<Result<Vec<_>>>()?;
    let parent = genesis(&sender, &validators)?;
    let network = parent["network"]
        .as_str()
        .ok_or("Missing genesis network")?;

    let mut signing = [Duration::ZERO; TRIALS];
    let mut verification = signing;
    let mut execution = signing;
    // Warm all three paths once. Each subsequent sample signs the same
    // ordered payments afresh with independently randomized signatures.
    for trial in 0..=TRIALS {
        let start = Instant::now();
        let txs = (1..=TRANSFERS)
            .map(|nonce| treasury.sign_transfer(network, nonce, &recipient, 1, ""))
            .collect::<Result<Vec<_>>>()?;
        let signed = start.elapsed();

        let start = Instant::now();
        for tx in &txs {
            verify_transaction(tx)?;
        }
        let verified = start.elapsed();

        let start = Instant::now();
        let next = apply_block(&parent, &txs, 1, 1)?;
        let applied = start.elapsed();
        if next["accounts"][&sender]["nonce"] != TRANSFERS
            || next["accounts"][&recipient]["balance"] != TRANSFERS
            || next["height"] != 1
        {
            return Err("Unexpected execution result".into());
        }
        if trial > 0 {
            signing[trial - 1] = signed;
            verification[trial - 1] = verified;
            execution[trial - 1] = applied;
        }
    }

    println!(
        "Orethium {} | {} {} | {} available hardware threads",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH,
        thread::available_parallelism().map_or(1, usize::from)
    );
    println!(
        "Local release benchmark | 1 warm-up, {TRIALS} measured batches | one sender, one recipient"
    );
    println!("Each transfer has one Suite 04 envelope (ML-DSA-65 + SLH-DSA-SHA2-192f).");
    report(
        "Wallet sign_transfer, one thread, including self-verification",
        signing,
    );
    report(
        "verify_transaction, one thread, both signatures",
        verification,
    );
    report(
        "apply_block, up to four verification workers plus ordered state transitions",
        execution,
    );
    println!(
        "Separate in-memory timings. Excludes key generation, RPC, peer links, consensus, state-root hashing and durable storage. No network TPS measured."
    );
    Ok(())
}
