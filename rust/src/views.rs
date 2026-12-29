//! Projections shared by the standalone replica and validator RPC servers.
//! The transport must hold its snapshot lock through the entire query.
use crate::{Result, valid_address, validator::Replica};
use data_encoding::BASE64;
use serde_json::{Value, json};

pub(crate) fn transaction_id(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
}
#[cfg(any(test, feature = "node"))]
pub(crate) fn involved(tx: &Value, address: &str) -> bool {
    let action = &tx["action"];
    tx["from"] == address
        || action["to"] == address
        || action["payments"]
            .as_array()
            .is_some_and(|rows| rows.iter().any(|row| row["to"] == address))
}
pub(crate) fn brief(tx: &Value, index: usize) -> Value {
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

pub(crate) fn state_query(reader: &Replica, method: &str, params: &[Value]) -> Result<Value> {
    let head = reader.progress()?;
    let count = head.leader_order.len();
    match (method, params) {
        ("oth_getAccounts", [Value::Array(addresses)]) if (1..=16).contains(&addresses.len()) => {
            let mut seen = std::collections::BTreeSet::new();
            let mut accounts = Vec::with_capacity(addresses.len());
            for address in addresses {
                let key = address
                    .as_str()
                    .filter(|key| seen.insert(*key))
                    .ok_or("Expected distinct addresses")?;
                accounts.push(reader.account(key)?);
            }
            Ok(json!({"head":head,"accounts":accounts}))
        }
        ("oth_getToken", [Value::String(symbol)]) if (2..=12).contains(&symbol.len()) => {
            let token = &reader.state()["tokens"][symbol];
            if token.is_null() {
                return Err("Unknown symbol".into());
            }
            Ok(
                json!({"head":head,"token":{"symbol":symbol,"name":token["name"],"owner":token["owner"],
                "supply":token["supply"],"creatorFeeBps":token["creatorFeeBps"],"feeVault":token["feeVault"]}}),
            )
        }
        ("oth_getContract", [Value::String(id)]) if id.len() <= 128 => {
            let contract = &reader.state()["contracts"][id];
            if contract.is_null() {
                return Err("Unknown contract".into());
            }
            Ok(
                json!({"head":head,"contract":{"id":id,"name":contract["name"],"owner":contract["owner"],
                "calls":contract["calls"],"value":contract["value"],"lastCaller":contract["lastCaller"]}}),
            )
        }
        ("oth_listNfts", [Value::String(owner), Value::String(after), n])
            if valid_address(owner) =>
        {
            let registry = reader.state()["nfts"]
                .as_object()
                .ok_or("Missing NFT registry")?;
            let limit = limit(n)?;
            if !after.is_empty()
                && registry
                    .get(after)
                    .is_none_or(|item| item["owner"] != *owner)
            {
                return Err("Invalid NFT cursor".into());
            }
            let mut rows = Vec::new();
            let mut next = None;
            let mut last = "";
            for (id, item) in registry
                .iter()
                .filter(|(id, item)| *id > after && item["owner"] == *owner)
            {
                if rows.len() == limit {
                    next = Some(last);
                    break;
                }
                rows.push(
                    json!({"id":id,"name":item["name"],"owner":owner,"creator":item["creator"]}),
                );
                last = id;
            }
            Ok(json!({"head":head,"nfts":{"rows":rows,"next":next}}))
        }
        ("oth_listTokens", [Value::String(cursor), n]) => {
            Ok(json!({"head":head,"tokens":list_tokens(reader.state(),None,cursor,limit(n)?)?}))
        }
        ("oth_portfolio", [Value::String(addr), Value::String(cursor), n])
            if valid_address(addr) =>
        {
            Ok(json!({"head":head,"account":reader.account(addr)?,
              "tokens":list_tokens(reader.state(),Some(addr),cursor,limit(n)?)?}))
        }
        ("oth_getStake", [] | [_]) => {
            let state = reader.state();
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
            Ok(
                json!({"head":head,"seats":seats, "quorum":crate::quorum_for(count)?,
                "epoch":economy["epoch"], "epochLength":economy["epochLength"],
                "epochReward":economy["epochReward"], "reserve":economy["reserve"],
                "participation":economy["participation"],
                "operatorCheckins":latest.is_some_and(|row| row["roster"]["operatorCheckins"] == true),
                "delegatorRewards":delegator.map(|account| account["rewards"].as_u64().unwrap_or(0))}),
            )
        }
        ("oth_getValidators", []) => {
            let state = reader.state();
            Ok(
                json!({"head":head,"suite":4,"requiredSignatures":["ML-DSA-65","SLH-DSA-SHA2-192f"],
              "seats":count,"quorum":crate::quorum_for(count)?,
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
