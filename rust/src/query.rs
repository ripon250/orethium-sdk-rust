//! Bounded queries against the same locked, certified view as the validator.
//! Caller-supplied pagination never causes a whole-chain scan.
use super::Seat;
use crate::{Result, valid_address};
use data_encoding::BASE64;
use serde_json::{Value, json};

fn transaction_id(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
}
fn involved(tx: &Value, address: &str) -> bool {
    let action = &tx["action"];
    tx["from"] == address
        || action["to"] == address
        || action["payments"]
            .as_array()
            .is_some_and(|rows| rows.iter().any(|row| row["to"] == address))
}
fn brief(tx: &Value, index: usize) -> Value {
    let a = &tx["action"];
    json!({"index":index,"id":tx["id"],"type":a["type"],"from":tx["from"],
    "nonce":tx["nonce"],"to":a["to"],"amount":a["amount"],"symbol":a["symbol"]})
}
fn limit(v: &Value) -> Result<usize> {
    let n = v
        .as_u64()
        .filter(|n| (1..=100).contains(n))
        .ok_or("Page limit must be between 1 and 100")?;
    Ok(n as usize)
}
fn list_tokens(state: &Value, account: Option<&str>, after: &str, limit: usize) -> Result<Value> {
    let tokens = state["tokens"]
        .as_object()
        .ok_or("Missing token registry")?;
    if !after.is_empty() && !tokens.contains_key(after) {
        return Err("Unknown token cursor".into());
    }
    let mut rows = Vec::new();
    let mut next = None;
    let mut last = "";
    for (symbol, asset) in tokens.iter().filter(|(s, _)| s.as_str() > after) {
        let balance = account.and_then(|addr| asset["balances"][addr].as_u64());
        if account.is_some() && balance.unwrap_or(0) == 0 {
            continue;
        }
        if rows.len() == limit {
            next = Some(last);
            break;
        }
        rows.push(
            json!({"symbol":symbol,"name":asset["name"],"owner":asset["owner"],
             "supply":asset["supply"],"balance":balance,"creatorFeeBps":asset["creatorFeeBps"]}),
        );
        last = symbol;
    }
    Ok(json!({"rows":rows,"next":next}))
}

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
        ("oth_listTokens", [Value::String(cursor), n]) => Ok(
            json!({"head":head,"tokens":list_tokens(chain.reader()?.state(),None,cursor,limit(n)?)?}),
        ),
        ("oth_portfolio", [Value::String(addr), Value::String(cursor), n])
            if valid_address(addr) =>
        {
            let reader = chain.reader()?;
            Ok(json!({"head":head,"account":reader.account(addr)?,
              "tokens":list_tokens(reader.state(),Some(addr),cursor,limit(n)?)?}))
        }
        ("oth_getStake", [] | [_]) => {
            let state = chain.reader()?.state();
            let economy = &state["economy"];
            let latest = state["operators"]
                .as_array()
                .and_then(|epochs| epochs.last());
            let keys = latest.map_or(&state["validatorKeys"], |row| &row["roster"]["keys"]);
            let delegator = match params.first() {
                Some(Value::String(address)) if valid_address(address) => {
                    Some(&state["accounts"][address])
                }
                Some(_) => return Err("Invalid staking address".into()),
                None => None,
            };
            let mut seats = Vec::new();
            for (i, record) in economy["validators"]
                .as_array()
                .ok_or("Missing seat balances")?
                .iter()
                .enumerate()
            {
                let bytes =
                    BASE64.decode(keys[i].as_str().ok_or("Missing operator")?.as_bytes())?;
                let signer = crate::transfer::address_from_bytes(&bytes)?;
                let active = record["active"]
                    .as_u64()
                    .ok_or("Missing active delegation")?;
                let bond = record["selfStake"].as_u64().ok_or("Missing bond")?;
                let delegated = record["delegated"].as_u64().ok_or("Missing delegation")?;
                let mut row = json!({"id":record["id"], "bondOwner":record["address"], "operator":signer,
                    "selfStake":bond, "delegated":delegated, "active":active,
                    "queued":delegated.checked_sub(active).ok_or("Invalid active delegation")?,
                    "proposerWeight":bond.checked_add(active).ok_or("Stake overflow")?,
                    "slashed":record["slashed"], "ownerRewards":record["rewards"]});
                if let Some(account) = delegator {
                    let d = &account["delegations"][(i + 1).to_string()];
                    row["position"] = json!({"delegated":d["amount"].as_u64().unwrap_or(0),
                        "active":d["active"].as_u64().unwrap_or(0)});
                }
                seats.push(row);
            }
            Ok(json!({"head":head,"seats":seats, "quorum":node.quorum()?,
                "epoch":economy["epoch"], "epochLength":economy["epochLength"],
                "epochReward":economy["epochReward"], "reserve":economy["reserve"],
                "participation":economy["participation"],
                "operatorCheckins":latest.is_some_and(|row| row["roster"]["operatorCheckins"] == true),
                "delegatorRewards":delegator.map(|account| account["rewards"].as_u64().unwrap_or(0))}))
        }
        ("oth_getValidators", []) => {
            let state = chain.reader()?.state();
            Ok(
                json!({"head":head,"suite":4,"requiredSignatures":["ML-DSA-65","SLH-DSA-SHA2-192f"],
              "seats":node.cfg.transport_keys.len(),"quorum":node.quorum()?,
              "transitions":state["operators"].as_array().map_or(0,Vec::len),"publicLaunch":false}),
            )
        }
        _ => Err("Unknown method or invalid parameters".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_token_pagination_and_owned_assets() -> Result<()> {
        let state = json!({"tokens":{"AA":{"balances":{"x":0}},"BB":{"balances":{"x":6}},"CC":{"balances":{"x":5}}}});
        let page = list_tokens(&state, Some("x"), "", 1)?;
        assert_eq!(page["next"], "BB");
        assert_eq!(page["rows"][0]["balance"], 6);
        let final_page = list_tokens(&state, Some("x"), "BB", 1)?;
        assert_eq!(final_page["rows"][0]["symbol"], "CC");
        assert!(final_page["next"].is_null());
        assert!(list_tokens(&state, None, "??", 1).is_err());
        for n in [json!(101), json!(0), json!(1.5), json!("1")] {
            assert!(limit(&n).is_err());
        }
        Ok(())
    }
    #[test]
    fn batch_recipient_activity_is_exact() {
        let tx = json!({"from":"s","action":{"payments":[{"to":"a"},{"to":"b"}]}});
        assert!(involved(&tx, "a") && involved(&tx, "s"));
        assert!(!involved(&tx, "A"));
        assert!(transaction_id(&"0F".repeat(32)));
        assert!(!transaction_id(&"0f".repeat(32)));
    }
}
