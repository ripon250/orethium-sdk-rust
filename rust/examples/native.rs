//! Differential test driver. Accept one disposable public fixture on stdin.
//! Neither a production node nor a certificate verifier.
use orethium_local::{
    Result,
    execution::{apply_block, genesis, leader_order, state_root},
};
use serde::Deserialize;
use serde_json::Value;
use std::io::{self, Read};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    treasury: String,
    keys: Vec<String>,
    root: String,
    blocks: Vec<Step>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Step {
    timestamp: u64,
    txs: Vec<Value>,
    root: String,
    order: Vec<u8>,
    reject: Vec<Vec<Value>>,
}

fn main() -> Result<()> {
    const MAX_INPUT: u64 = 16 * 1024 * 1024;
    let mut input = Vec::new();
    io::stdin()
        .lock()
        .take(MAX_INPUT + 1)
        .read_to_end(&mut input)?;
    if input.len() as u64 > MAX_INPUT {
        return Err("Fixture exceeds 16 MiB".into());
    }
    let fixture: Fixture = serde_json::from_slice(&input)?;
    let mut state = genesis(&fixture.treasury, &fixture.keys)?;
    if state_root(&state)? != fixture.root || fixture.blocks.is_empty() {
        return Err("Different genesis or empty replay".into());
    }
    let mut rejected = 0;
    for (index, step) in fixture.blocks.iter().enumerate() {
        let height = index as u64 + 1;
        if leader_order(&state)? != step.order {
            return Err(format!("Leader order mismatch at height {height}").into());
        }
        for candidate in &step.reject {
            if apply_block(&state, candidate, height, step.timestamp).is_ok() {
                return Err(format!("Invalid proposal accepted at height {height}").into());
            }
            rejected += 1;
        }
        let next = apply_block(&state, &step.txs, height, step.timestamp)?;
        if state_root(&next)? != step.root {
            return Err(format!("Different state root at height {height}").into());
        }
        state = next;
    }
    println!(
        "PASS {} seats, {} state roots and leader orders, {} rejected proposals",
        fixture.keys.len(),
        fixture.blocks.len(),
        rejected
    );
    Ok(())
}
