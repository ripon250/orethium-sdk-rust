//! A bounded, in-memory explorer view. Index complete certified blocks only.
//! The retained addresses make batched payments discoverable without storing
//! signatures, keys, attachment bodies or arbitrary wallet metadata.
use crate::{
    Result, valid_address,
    validator::Progress,
    views::{brief, transaction_id},
};
use serde_json::{Value, json};
use std::collections::VecDeque;
const BLOCKS: usize = 128;
const TRANSFERS: usize = 8192;
const RECIPIENTS: usize = 32768;

struct Entry {
    header: Value,
    rows: Vec<(Value, Vec<String>)>,
    recipients: usize,
}

#[derive(Default)]
pub(crate) struct Recent {
    blocks: VecDeque<Entry>,
    transactions: usize,
    recipients: usize,
}

impl Recent {
    pub(crate) fn record(&mut self, head: &Progress, timestamp: u64, votes: usize, txs: &[Value]) {
        let mut rows = Vec::with_capacity(txs.len());
        let mut recipients = 0;
        for (i, tx) in txs.iter().enumerate() {
            let mut addresses = Vec::new();
            if let Some(payments) = tx["action"]["payments"].as_array() {
                for payment in payments {
                    if let Some(address) = payment["to"].as_str() {
                        recipients += 1;
                        if recipients > RECIPIENTS {
                            // Never represent a partial index as a complete block.
                            *self = Self::default();
                            return;
                        }
                        addresses.push(address.to_owned());
                    }
                }
            }
            rows.push((brief(tx, i), addresses));
        }
        let header = json!({"height":head.height,"hash":head.tip,"timestamp":timestamp,
            "votes":votes,"transactions":rows.len(),"stateRoot":head.state_root});
        self.transactions += rows.len();
        self.recipients += recipients;
        self.blocks.push_front(Entry {
            header,
            rows,
            recipients,
        });
        while self.blocks.len() > BLOCKS
            || self.transactions > TRANSFERS
            || self.recipients > RECIPIENTS
        {
            if let Some(last) = self.blocks.pop_back() {
                self.transactions -= last.rows.len();
                self.recipients -= last.recipients;
            } else {
                break;
            }
        }
    }
    pub(super) fn query(&self, head: &Progress, method: &str, params: &[Value]) -> Result<Value> {
        let oldest = self.blocks.back().map(|entry| &entry.header["height"]);
        match (method, params) {
            ("oth_recentBlocks", [limit]) => {
                let n = limit
                    .as_u64()
                    .filter(|n| (1..=50).contains(n))
                    .ok_or("Expected 1 to 50")?;
                let blocks: Vec<_> = self
                    .blocks
                    .iter()
                    .take(n as usize)
                    .map(|e| &e.header)
                    .collect();
                Ok(json!({"head":head,"oldest":oldest,"blocks":blocks}))
            }
            ("oth_reconcileTransfers", [Value::Array(ids)]) => {
                use std::collections::BTreeMap;
                if !(1..=28).contains(&ids.len()) {
                    return Err("Invalid batch size".into());
                }
                let mut wanted = BTreeMap::new();
                let mut receipts = Vec::with_capacity(ids.len());
                for (idx, value) in ids.iter().enumerate() {
                    let id = value
                        .as_str()
                        .filter(|id| transaction_id(id))
                        .ok_or("Invalid ID")?;
                    if wanted.insert(id, idx).is_some() {
                        return Err("Duplicate ID".into());
                    }
                    receipts.push(json!({"id":id,"status":"outsideRecentIndex","summary":null}));
                }
                // One traversal, in-memory, against a single certified tip.
                for entry in &self.blocks {
                    for (row, _) in &entry.rows {
                        if let Some(idx) = row["id"].as_str().and_then(|id| wanted.remove(id)) {
                            receipts[idx] = json!({"id":row["id"],"status":"finalized",
                                "block":entry.header,"summary":row});
                        }
                    }
                    if wanted.is_empty() {
                        break;
                    }
                }
                Ok(json!({"head":head,"oldest":oldest,"receipts":receipts}))
            }
            ("oth_getReceiptSummary", [Value::String(id)]) if transaction_id(id) => {
                for entry in &self.blocks {
                    if let Some((tx, _)) = entry.rows.iter().find(|(row, _)| row["id"] == *id) {
                        return Ok(json!({"head":head,"status":"finalized","oldest":oldest,
                            "block":entry.header,"summary":tx}));
                    }
                }
                Ok(
                    json!({"head":head,"status":"outsideRecentIndex","oldest":oldest,"summary":null}),
                )
            }
            ("oth_getActivity", [Value::String(address), height]) if valid_address(address) => {
                let h = height
                    .as_u64()
                    .filter(|h| *h > 0 && *h <= head.height)
                    .ok_or("Invalid block")?;
                let Some(entry) = self.blocks.iter().find(|entry| entry.header["height"] == h)
                else {
                    return Ok(
                        json!({"head":head,"status":"outsideRecentIndex","oldest":oldest,"transactions":null}),
                    );
                };
                let rows: Vec<_> = entry
                    .rows
                    .iter()
                    .filter(|(row, addresses)| {
                        row["to"] == *address
                            || row["from"] == *address
                            || addresses.contains(address)
                    })
                    .map(|(row, _)| row)
                    .collect();
                Ok(
                    json!({"head":head,"status":"indexed","oldest":oldest,"height":h,
                "block":entry.header["hash"],"transactions":rows}),
                )
            }
            _ => Err("Invalid history request".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn progress(height: u64) -> Progress {
        Progress {
            genesis: "a".repeat(64),
            tip: "b".repeat(64),
            network: "c".repeat(64),
            state_root: "d".repeat(64),
            height,
            leader_order: vec![1, 2, 3, 4],
            votes: 4,
            transactions: height,
        }
    }
    #[test]
    fn bounded_receipts_preserve_unknown_status_and_redact_private_fields() -> Result<()> {
        let mut history = Recent::default();
        let id = "F0".repeat(32);
        let tx = json!({"id":id,"signature":"omit","publicKey":"omit","action":{"type":"publish","data":"omit"}});
        let head = progress(1);
        history.record(&head, 10, 4, &[tx]);
        let receipt = history.query(&head, "oth_getReceiptSummary", &[json!(id)])?;
        assert_eq!(receipt["status"], "finalized");
        assert!(!receipt.to_string().contains("omit"));
        for h in 2..=129 {
            history.record(&progress(h), h * 10, 4, &[]);
        }
        let head = progress(129);
        let expired = history.query(&head, "oth_getReceiptSummary", &[json!(id)])?;
        assert_eq!(expired["status"], "outsideRecentIndex");
        assert_eq!(expired["oldest"], 2);
        assert_eq!(history.transactions, 0);
        let page = history.query(&head, "oth_recentBlocks", &[json!(2)])?;
        assert_eq!(page["blocks"][1]["height"], 128);
        for n in [json!(0), json!("2"), json!(51), json!(-1), json!(1.3)] {
            assert!(history.query(&head, "oth_recentBlocks", &[n]).is_err());
        }
        Ok(())
    }
    #[test]
    fn transfer_budget_evicts_whole_blocks() {
        let mut history = Recent::default();
        let tx = json!({"id":"AB".repeat(32),"action":{"payments":[{"to":"a"},{"to":"b"}]}});
        for h in 1..=3 {
            history.record(&progress(h), h, 4, &vec![tx.clone(); 3000]);
        }
        assert_eq!(history.blocks.len(), 2);
        assert_eq!(history.transactions, 6000);
        assert_eq!(history.recipients, 12000);
    }
}
