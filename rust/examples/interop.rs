//! Test helper only. The hybrid key pair is created and discarded locally.
//! The legacy test path reads 32 ephemeral random bytes from the test pipe.
use ml_dsa::{MlDsa65, Seed, SigningKey};
use std::io::Read;
fn main() -> orethium_local::Result<()> {
    let args = std::env::args().collect::<Vec<_>>();
    // Both modes create an unused sender for this run.
    let first = orethium_local::next_transaction_sequence(0)?;
    if args.len() == 4 && args[1] == "--hybrid" {
        let key = orethium_local::HybridSigningKey::generate()?;
        let tx = key.sign_transfer(&args[2], first, &args[3], 1_000_004, "Offline Rust hybrid")?;
        if tx["from"] != key.address()? {
            return Err("Hybrid signer address mismatch".into());
        }
        println!("{}", tx);
        return Ok(());
    }
    if args.len() != 3 {
        return Err("Pass [--hybrid] NETWORK RECIPIENT".into());
    }
    let mut seed = [0u8; 32];
    std::io::stdin().read_exact(&mut seed)?;
    let key = SigningKey::<MlDsa65>::from_seed(&Seed::from(seed));
    seed.fill(0);
    let tx =
        orethium_local::sign_transfer(&key, &args[1], first, &args[2], 1_000_003, "Rust to Node")?;
    println!("{}", tx);
    Ok(())
}
