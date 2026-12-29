//! Bounded queries against the same locked, certified view as the validator.
//! Caller-supplied pagination never causes a whole-chain scan.
use super::Seat;
use crate::views::{brief, involved, state_query, transaction_id};
use crate::{Result, valid_address};
use serde_json::{Value, json};

pub(super) fn extra(node: &Seat, method: &str, params: &[Value]) -> Result<Value> {
    let mut chain = node.chain()?;
    let head = chain.progress()?;
    match (method, params) {
        ("oth_getTransaction", [Value::String(id), rest @ ..])
            if transaction_id(id) && rest.len() <= 1 =>
        {
            let (height, position) = if let Some(h) = rest.first() {
                (h.as_u64().filter(|n| *n > 0).ok_or("Invalid height")?, None)
            } else if let Some((h, p)) = chain.locate(id) {
                (h, Some(p))
            } else {
                return Ok(json!({"head":head,"status":"outsideRecentIndex","receipt":null}));
            };
            let block = chain.block(height)?;
            let txs = block["txs"].as_array().ok_or("Missing block entries")?;
            let index = position.or_else(|| txs.iter().position(|tx| tx["id"] == *id));
            let receipt = if let Some(i) = index {
                let tx = txs
                    .get(i)
                    .filter(|tx| tx["id"] == *id)
                    .ok_or("Receipt index mismatch")?;
                Some(
                    json!({"height":height,"block":block["hash"],"timestamp":block["timestamp"],
                    "index":i,"transaction":tx,"votes":block["votes"].as_array().map(Vec::len)}),
                )
            } else {
                None
            };
            Ok(
                json!({"head":head,"status":if receipt.is_some(){"finalized"}else{"absentAtHeight"},"receipt":receipt}),
            )
        }
        ("oth_getActivity", [Value::String(addr), h]) if valid_address(addr) => {
            let height = h.as_u64().filter(|n| *n > 0).ok_or("Invalid height")?;
            let block = chain.block(height)?;
            let rows: Vec<_> = block["txs"]
                .as_array()
                .ok_or("Missing transactions")?
                .iter()
                .enumerate()
                .filter(|(_, tx)| involved(tx, addr))
                .map(|(i, tx)| brief(tx, i))
                .collect();
            Ok(json!({"head":head,"height":height,"block":block["hash"],"transactions":rows}))
        }
        _ => state_query(chain.reader()?, method, params),
    }
}
