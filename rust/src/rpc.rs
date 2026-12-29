//! Bounded local JSON-RPC. A source supplies data, never the trusted genesis.
//! Every state response is produced by the Rust certificate and execution engine.
use crate::{Client, Result, valid_address, valid_hash, validator::Replica};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::io::{self, BufRead, Read, Write};

#[cfg(feature = "node")]
#[path = "reader.rs"]
mod gateway;
#[cfg(feature = "node")]
pub use gateway::reader;

const REQUEST_LIMIT: u64 = 2048;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Query {
    jsonrpc: String,
    id: u32,
    method: String,
    #[serde(default)]
    params: Vec<String>,
}

fn ports(list: &str) -> Result<Vec<u16>> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for raw in list.split(',') {
        let port: u16 = raw.parse()?;
        if port == 0 || port.to_string() != raw || !seen.insert(port) || out.len() >= 4 {
            return Err("Supply one to four distinct loopback ports".into());
        }
        out.push(port);
    }
    Ok(out)
}

/// Each source is a local node or an authenticated peer's local gateway.
/// State survives failover. A lagging source cannot undo any accepted block.
struct Sources {
    clients: Vec<Client>,
    replica: Replica,
    pin: String,
}

impl Sources {
    fn new(pin: &str, list: &str) -> Result<Self> {
        if !valid_hash(pin) {
            return Err("Provide an independent genesis hash".into());
        }
        // Bound loopback stalls per HTTP exchange. Pinned enrollment makes
        // several requests before we can move to the next archive.
        let clients: Vec<_> = ports(list)?
            .into_iter()
            .map(|port| Client::with_timeout(port, std::time::Duration::from_secs(2)))
            .collect();
        let replica = clients
            .iter()
            .find_map(|client| Replica::connect(client, pin).ok())
            .ok_or("No source with the trusted genesis")?;
        Ok(Self {
            clients,
            replica,
            pin: pin.to_owned(),
        })
    }

    fn refresh(&mut self) -> Result<()> {
        let progress = self.replica.progress()?;
        let mut peers = Vec::new();
        for (idx, client) in self.clients.iter().enumerate() {
            if let Ok(status) = client.status_pinned(&self.pin)
                && status.validator_suite == Some(4)
                && status.network == progress.network
                && status.height >= progress.height
                && (status.height != progress.height || status.tip == progress.tip)
            {
                peers.push((status.height, idx));
            }
        }
        peers.sort_by_key(|(height, _)| std::cmp::Reverse(*height));
        for (_, idx) in peers {
            if self.replica.sync(&self.clients[idx]).is_ok() {
                return Ok(());
            }
        }
        Err("No synchronized source".into())
    }

    fn request(&mut self, frame: &[u8]) -> Value {
        let Ok(query) = serde_json::from_slice::<Query>(frame) else {
            return failure(None, -32600, "Invalid request");
        };
        let id = Some(query.id);
        if query.jsonrpc != "2.0" {
            return failure(id, -32600, "JSON-RPC 2.0 required");
        }
        let address = match (query.method.as_str(), query.params.as_slice()) {
            ("oth_getHead" | "oth_getSupply", []) => None,
            ("oth_getAccount", [address]) if valid_address(address) => Some(address),
            ("oth_getHead" | "oth_getSupply" | "oth_getAccount", _) => {
                return failure(id, -32602, "Invalid parameters");
            }
            _ => return failure(id, -32601, "Unknown method"),
        };
        if self.refresh().is_err() {
            return failure(id, -32001, "No verified source at the current tip");
        }
        let Ok(progress) = self.replica.progress() else {
            return failure(id, -32002, "No verified head");
        };
        let mut result = json!({"head":progress});
        if let Some(address) = address {
            let Ok(row) = self.replica.account(address) else {
                return failure(id, -32602, "Invalid account");
            };
            result["account"] = row;
        } else if query.method == "oth_getSupply" {
            let state = self.replica.state();
            result["supply"] = json!({"cap":state["supply"],"issued":state["issued"],"decimals":6});
        }
        json!({"jsonrpc":"2.0","id":id,"result":result})
    }
}

fn failure(id: Option<u32>, code: i32, message: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
}

/// One request per line. No fallback to unverified status or account endpoints.
pub fn serve(pin: &str, list: &str) -> Result<()> {
    let mut source = Sources::new(pin, list)?;
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    loop {
        let mut frame = Vec::new();
        let n = input
            .by_ref()
            .take(REQUEST_LIMIT + 1)
            .read_until(b'\n', &mut frame)?;
        if n == 0 {
            return Ok(());
        }
        if n as u64 > REQUEST_LIMIT || frame.last() != Some(&b'\n') {
            return Err("Oversized or incomplete RPC frame".into());
        }
        serde_json::to_writer(&mut output, &source.request(&frame))?;
        output.write_all(b"\n")?;
        output.flush()?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_distinct_local_ports() {
        assert_eq!(ports("19748,19749").unwrap(), vec![19748, 19749]);
        for bad in [
            "",
            "00",
            "0",
            "1,1",
            "1,2,3,4,5",
            "080",
            "+80",
            "65536",
            "localhost:80",
            "80\n",
        ] {
            assert!(ports(bad).is_err());
        }
    }
    #[test]
    fn reject_untrusted_parameters() {
        for bad in [
            r#"{"jsonrpc":"2.0","method":"oth_getHead","id":1,"id":2}"#,
            r#"{"jsonrpc":"2.0","method":"oth_getHead","id":0,"url":"http://example.invalid"}"#,
            r#"{"jsonrpc":"2.0","method":"oth_getHead","id":-1}"#,
        ] {
            assert!(serde_json::from_str::<Query>(bad).is_err());
        }
    }
}
