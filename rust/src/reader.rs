//! Independent, read-only by default HTTP and WebSocket gateway. A single replica per
//! process ensures all connections share one monotonically verified history.
use super::{REQUEST_LIMIT, Sources, ports};
use crate::{Result, node::http, validator::Progress};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    io::{ErrorKind, Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

struct Reader {
    source: Sources,
    last_stream_refresh: Option<Instant>,
}
type Shared = Arc<Mutex<Reader>>;
struct Permit(Arc<AtomicUsize>);
impl Drop for Permit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Reader {
    fn stream_head(&mut self) -> Result<Progress> {
        // Multiple clients share a refresh, including clients sending pings.
        if self
            .last_stream_refresh
            .is_none_or(|t| t.elapsed() >= Duration::from_millis(250))
        {
            self.last_stream_refresh = None;
            self.source.refresh()?;
            self.last_stream_refresh = Some(Instant::now());
        }
        self.source.replica.progress()
    }
}

#[derive(Deserialize)]
struct Envelope {
    id: u32,
}

/// Reject unrecognized fields and forwarding secrets. This endpoint only
/// accepts already signed, ordinary Suite 04 transfers. Wallets are never loaded.
fn relay(source: &mut Sources, query: super::Query) -> Value {
    submit(source, query, false)
}

/// The browser and operator gateway share the same verified submit path.
/// The legacy transfer-only method keeps its original action restrictions.
pub(super) fn submit(source: &mut Sources, query: super::Query, actions: bool) -> Value {
    let id = Some(query.id);
    let bad = || {
        super::failure(
            id,
            -32602,
            "Expected a verified tip and 1 to 48 signed transactions",
        )
    };
    let [Value::String(tip), Value::Array(rows)] = query.params.as_slice() else {
        return bad();
    };
    if query.jsonrpc != "2.0"
        || !crate::valid_hash(tip)
        || !(1..=48).contains(&rows.len())
        || rows.iter().any(|tx| {
            if actions {
                !matches!(
                    tx["action"]["type"].as_str(),
                    Some(
                        "transfer"
                            | "multiTransfer"
                            | "stake"
                            | "unstake"
                            | "claimRewards"
                            | "sendToken"
                            | "mine"
                    )
                )
            } else {
                tx["action"]["type"] != "transfer"
            }
        })
    {
        return bad();
    }
    let Ok(port) = source.refresh() else {
        return super::failure(id, -32001, "No synchronized source");
    };
    let Ok(head) = source.replica.progress() else {
        return super::failure(id, -32002, "No verified head");
    };
    // The preflight pin is not a signed timelock. Never retry on another
    // upstream when the outcome is unknown, including a concurrent new block.
    if &head.tip != tip {
        return super::failure(id, -32003, "Stale preflight tip");
    }
    let ids: Vec<_> = rows.iter().map(|tx| tx["id"].clone()).collect();
    match crate::node::submit_verified(&mut source.replica, port, rows.clone()) {
        Ok(next) => {
            json!({"jsonrpc":"2.0","id":id,"result":{"head":next,"previousTip":tip,"ids":ids}})
        }
        Err(_) => super::failure(
            id,
            -32004,
            "Unconfirmed. Reconcile original IDs before retrying",
        ),
    }
}
/// Translate a small fixed set of GET routes into the very same verified
/// queries as the JSON-RPC reader. Never proxy arbitrary URLs or methods.
fn projection(shared: &Shared, path: &str) -> Result<(u16, Value)> {
    let (method, params) = match path {
        "/api/head" => ("oth_getHead", json!([])),
        "/api/supply" => ("oth_getSupply", json!([])),
        "/api/validators" => ("oth_getValidators", json!([])),
        "/api/mining" => ("oth_getMining", json!([])),
        "/api/blocks" => ("oth_recentBlocks", json!([25])),
        "/api/tokens" => ("oth_listTokens", json!(["", 25])),
        _ => {
            let Some((kind, id)) = path.strip_prefix("/api/").and_then(|p| p.split_once('/'))
            else {
                return Ok((404, json!({"error":"Unknown read endpoint"})));
            };
            match kind {
                "receipt" if crate::views::transaction_id(id) => {
                    ("oth_getReceiptSummary", json!([id]))
                }
                "account" if crate::valid_address(id) => ("oth_getAccount", json!([id])),
                "portfolio" if crate::valid_address(id) => ("oth_portfolio", json!([id, "", 25])),
                _ => return Ok((404, json!({"error":"Unknown read endpoint"}))),
            }
        }
    };
    let request =
        serde_json::to_vec(&json!({"jsonrpc":"2.0","method":method,"params":params,"id":1}))?;
    let mut state = shared.lock().map_err(|_| "Replica unavailable")?;
    state.last_stream_refresh = None;
    let mut response = state.source.request(&request);
    if response["error"].is_object() || !response["result"]["head"].is_object() {
        return Ok((503, json!({"error":"Verified read unavailable"})));
    }
    Ok((200, response["result"].take()))
}

fn receive(socket: &mut TcpStream, shared: &Shared, writable: bool) -> Result<(u16, Value)> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut bytes = [0u8; 4096];
    let mut used = 0;
    let port = socket.local_addr()?.port();
    let header = loop {
        socket.set_read_timeout(Some(deadline.saturating_duration_since(Instant::now())))?;
        let count = socket.read(&mut bytes[used..])?;
        if count == 0 {
            return Err("Incomplete reader request".into());
        }
        used += count;
        if let Some(header) = http::parse(&bytes[..used], port)? {
            break header;
        }
    };
    if used - header.start > header.size {
        return Err("Unframed request".into());
    }
    if let Some(key) = header.websocket {
        let _ = http::stream_heads(socket, &key, || {
            shared
                .lock()
                .map_err(|_| "Replica unavailable")?
                .stream_head()
        });
        return Ok((101, Value::Null));
    }
    if header.path != "/rpc" {
        return projection(shared, &header.path);
    }
    if header.size >= REQUEST_LIMIT as usize && (!writable || header.size > 3 * 1024 * 1024) {
        // Always discard rejected payloads within the HTTP framing and time
        // limits. Closing the socket with unread bytes can reset it on Windows
        // before the caller receives the 413. No JSON or replica state is used.
        let mut left = header.size - (used - header.start);
        while left > 0 {
            socket.set_read_timeout(Some(deadline.saturating_duration_since(Instant::now())))?;
            let chunk = left.min(bytes.len());
            let count = socket.read(&mut bytes[..chunk])?;
            if count == 0 {
                break;
            }
            left -= count;
        }
        return Err(std::io::Error::from(ErrorKind::FileTooLarge).into());
    }
    let mut body = Vec::from(&bytes[header.start..used]);
    while body.len() < header.size {
        socket.set_read_timeout(Some(deadline.saturating_duration_since(Instant::now())))?;
        let chunk = (header.size - body.len()).min(bytes.len());
        let count = socket.read(&mut bytes[..chunk])?;
        if count == 0 {
            return Err("Truncated JSON".into());
        }
        body.extend_from_slice(&bytes[..count]);
    }
    let Envelope { id } = serde_json::from_slice(&body)?;
    let mut state = shared.lock().map_err(|_| "Replica unavailable")?;
    state.last_stream_refresh = None;
    let reply = if writable
        && let Ok(q) = serde_json::from_slice::<super::Query>(&body)
        && matches!(
            q.method.as_str(),
            "oth_submitVerified" | "oth_submitActions"
        ) {
        if q.method == "oth_submitActions" {
            submit(&mut state.source, q, true)
        } else {
            relay(&mut state.source, q)
        }
    } else if body.len() >= REQUEST_LIMIT as usize {
        return Err(std::io::Error::from(ErrorKind::FileTooLarge).into());
    } else {
        state.source.request(&body)
    };
    if !reply["id"].is_null() && reply["id"] != id {
        return Err("Mismatched reply".into());
    }
    Ok((200, reply))
}

fn serve(mut socket: TcpStream, shared: Shared, writable: bool) -> Result<()> {
    let (status, value) = receive(&mut socket, &shared, writable).unwrap_or_else(|error| {
        let status = match error
            .downcast_ref::<std::io::Error>()
            .map(std::io::Error::kind)
        {
            Some(ErrorKind::PermissionDenied) => 403,
            Some(ErrorKind::FileTooLarge) => 413,
            Some(ErrorKind::Unsupported) => 415,
            _ => 400,
        };
        (status, json!({"error":"Rejected reader request"}))
    });
    http::respond(&mut socket, status, value)
}

/// Bind only after enrollment and replay. A zero port asks the OS for a port.
/// The sole stdout record is the ready signal for a supervising application.
pub fn reader(args: &[String]) -> Result<()> {
    run(args, false)
}

pub fn writer(args: &[String]) -> Result<()> {
    run(args, true)
}

fn run(args: &[String], writable: bool) -> Result<()> {
    // Supervisors keep stdin open for the lifetime of the listener. The
    // standalone command deliberately works with a closed terminal stdin.
    let supervised = args.last().is_some_and(|arg| arg == "--supervised");
    let args = if supervised {
        &args[..args.len() - 1]
    } else {
        args
    };
    let [pin, list, port] = args else {
        return Err("Expected GENESIS_PIN SOURCE_PORTS LISTEN_PORT".into());
    };
    let local: u16 = port.parse()?;
    let upstream = ports(list)?;
    if local.to_string() != *port || upstream.contains(&local) {
        return Err("Invalid reader port".into());
    }
    if supervised {
        thread::Builder::new()
            .name("reader-parent".into())
            .spawn(|| {
                let mut byte = [0u8; 1];
                match std::io::stdin().read(&mut byte) {
                    Ok(0) => std::process::exit(0),
                    _ => std::process::exit(1),
                }
            })?;
    }
    let mut source = Sources::new(pin, list)?;
    source.refresh()?;
    let head = source.replica.progress()?;
    if head.genesis != *pin {
        return Err("Unexpected genesis".into());
    }
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, local))?;
    let bound = listener.local_addr()?.port();
    if upstream.contains(&bound) {
        return Err("Reader overlaps an upstream".into());
    }
    let state = Arc::new(Mutex::new(Reader {
        source,
        last_stream_refresh: None,
    }));
    let mut ready = json!({"port":bound,"genesis":pin});
    if writable {
        ready["writable"] = json!(true);
    }
    println!("{ready}");
    std::io::stdout().flush()?;
    let busy = Arc::new(AtomicUsize::new(0));
    for connection in listener.incoming() {
        let socket = match connection {
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            other => other?,
        };
        if !socket.peer_addr()?.ip().is_loopback() {
            continue;
        }
        let permit = Permit(busy.clone());
        if busy.fetch_add(1, Ordering::AcqRel) >= 16 {
            continue;
        }
        let shared = state.clone();
        thread::Builder::new().stack_size(8 << 20).spawn(move || {
            let _permit = permit;
            let _ = serve(socket, shared, writable);
        })?;
    }
    Err("Reader stopped".into())
}
