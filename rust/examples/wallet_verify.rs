//! Test helper for envelope-check.mjs. Only public envelopes enter this pipe.
use orethium_local::{Result, authenticated_signer};
use serde_json::Value;
use std::io::Read;

fn main() -> Result<()> {
    let mut body = String::new();
    std::io::stdin().take(1_048_576).read_to_string(&mut body)?;
    let cases: Vec<Value> = serde_json::from_str(&body)?;
    let results: Vec<_> = cases
        .iter()
        .map(|tx| authenticated_signer(tx).ok())
        .collect();
    println!("{}", serde_json::to_string(&results)?);
    Ok(())
}
