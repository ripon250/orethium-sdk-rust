//! Loopback JSON-RPC with a small, explicit HTTP subset. No browser origins,
//! unframed bodies, credential endpoints, redirects or persistent connections.
use super::{Seat, now};
use crate::{
    CHAIN_ID, ERA_COUNT, ERA_YEARS, HALVING_SLOTS, PREMINE, Result, SUPPLY, cumulative_budget,
    era_boundaries, execution,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

#[path = "query.rs"]
mod query;
const MAX_BODY: usize = 3 * 1024 * 1024 + 4096;
const MAX_HEADER: usize = 8192;
struct Lease(Arc<AtomicUsize>);
impl Drop for Lease {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}
pub(super) fn listen(listener: TcpListener, node: Arc<Seat>, peer: bool) -> Result<()> {
    let busy = Arc::new(AtomicUsize::new(0));
    for connection in listener.incoming() {
        let stream = match connection {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        let Ok(std::net::SocketAddr::V4(remote)) = stream.peer_addr() else {
            continue;
        };
        if (!peer && !remote.ip().is_loopback())
            || (peer && !remote.ip().is_loopback() && !node.cfg.hosts.contains(remote.ip()))
        {
            continue;
        }
        let permit = Lease(busy.clone());
        if busy.fetch_add(1, Ordering::AcqRel) >= if peer { 24 } else { 8 } {
            continue;
        }
        let node = node.clone();
        thread::Builder::new().stack_size(8 << 20).spawn(move || {
            let _permit = permit;
            if peer {
                let _ = node.serve_peer(stream);
            } else {
                let _ = serve(stream, &node);
            }
        })?;
    }
    Err("Listener closed".into())
}

pub(crate) fn emission(state: &Value) -> Result<Value> {
    let now = now()?.max(state["timestamp"].as_u64().ok_or("Missing timestamp")?);
    let start = state["economy"]["startedAt"].as_u64().unwrap_or(now);
    let boundaries = era_boundaries(start);
    let index = boundaries[1..]
        .partition_point(|&end| end <= now)
        .min(ERA_COUNT as usize - 1);
    let era = index as u8 + 1;
    let end = boundaries[index + 1];
    let base = boundaries[index];
    let duration = u128::from(end - base);
    let total = u128::from(HALVING_SLOTS);
    let closed = now >= boundaries[ERA_COUNT as usize];
    let open = if closed {
        HALVING_SLOTS
    } else {
        1 + (u128::from(now - base) * total / duration) as u64
    };
    let boundary = |i: u64| base + (u128::from(i) * duration).div_ceil(total) as u64;
    let prior = cumulative_budget(era - 1);
    let budget = cumulative_budget(era) - prior;
    let unlocked = prior + (u128::from(budget) * u128::from(open)).div_ceil(total) as u64;
    let issued = state["issued"].as_u64().ok_or("Missing supply")?;
    let mined = issued.checked_sub(PREMINE).ok_or("Invalid issuance")?;
    let available = if closed {
        0
    } else {
        unlocked
            .checked_sub(mined)
            .ok_or("Mining budget exceeded")?
    };
    let nominal = if closed {
        0
    } else {
        budget.div_ceil(HALVING_SLOTS)
    };
    let reward = nominal.min(available);
    Ok(
        json!({"cap":SUPPLY,"premine":PREMINE,"mineable":SUPPLY-PREMINE,"issued":issued,"remaining":SUPPLY-issued,
        "mined":mined,"unlocked":unlocked,"available":available,"reward":reward,"nominalReward":nominal,
        "era":era,"eraYears":ERA_YEARS,"slot":index as u64*HALVING_SLOTS+open,"slotMs":boundary(open)-boundary(open-1),
        "halvingSlots":HALVING_SLOTS,"startedAt":start,"asOf":now,"endsAt":boundaries[ERA_COUNT as usize],
        "nextUnlockAt":(unlocked<SUPPLY-PREMINE).then_some(boundary(open)),"nextHalvingAt":(era<ERA_COUNT).then_some(end),
        "closed":closed,"canMine":reward>0}),
    )
}
fn get(node: &Seat, path: &str) -> Result<Value> {
    let mut chain = node.chain()?;
    let reader = chain.reader()?;
    let state = reader.state();
    let head = reader.progress()?;
    let count = node.cfg.transport_keys.len();
    match path {
        "/api/committee" => Ok(json!({"keys":node.cfg.genesis_keys()?,"genesis":node.cfg.genesis})),
        "/api/status" => Ok(
            json!({"chainId":CHAIN_ID,"genesis":head.genesis,"network":head.network,"tip":head.tip,
            "height":head.height,"stateRoot":head.state_root,"validatorCount":count,"validatorSuite":4,
            "profile":if count==4{"devnet"}else{"testnet"},"gateway":true,"validators":[],"quorum":node.quorum()?,
            "treasury":state["treasury"],"supply":SUPPLY,"issued":state["issued"],"emission":emission(state)?,
            "decimals":6,"nativeSeat":node.id,"active":chain.active(&node.cfg)?,"enrollment":node.cfg.commitment()?,"publicLaunch":false,"reserved":chain.pending().is_some()}),
        ),
        "/api/block/0" => Ok(
            json!({"height":0,"prevHash":"0".repeat(64),"timestamp":0,"votes":[],"txs":[],
            "hash":node.cfg.pin,"stateRoot":execution::state_root(&node.cfg.genesis)?}),
        ),
        _ if path.starts_with("/api/block/") => chain.block(path[11..].parse()?),
        _ if path.starts_with("/api/account/") => reader.account(&path[13..]),
        _ => Err("Unknown resource".into()),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    jsonrpc: String,
    id: u32,
    method: String,
    #[serde(default)]
    params: Vec<Value>,
}
fn query(node: &Seat, r: &Request) -> Result<Value> {
    match (r.method.as_str(), r.params.as_slice()) {
        ("oth_handoff", [Value::String(commitment)]) if crate::valid_hash(commitment) => {
            node.consensus(vec![], true, Some(commitment.clone()))
        }
        ("oth_getOperators", []) => {
            let guard = node.chain()?;
            let state = guard.reader()?.state();
            let latest = state["operators"].as_array().and_then(|rows| rows.last());
            let keys = latest.map_or(&state["validatorKeys"], |row| &row["roster"]["keys"]);
            Ok(json!({
                "head":guard.progress()?,
                "active":guard.active(&node.cfg)?,
                "keys":keys,
                "handoffHeight":latest.map_or(0,|row|row["height"].as_u64().unwrap_or(0)),
                "commitment":latest.map_or_else(|| node.cfg.commitment(), |row|Ok(row["roster"]["commitment"].as_str().ok_or("Missing roster pin")?.to_owned()))?
            }))
        }
        ("oth_getPeerHealth", []) => node.peer_health(),
        ("oth_recover", []) => node.consensus(vec![], true, None),
        ("oth_sync", []) => Ok(json!({"head":node.sync()?})),
        ("oth_submit", [Value::Array(txs)]) => node.propose(txs.to_vec(), true),
        ("oth_getBlock", [Value::Number(n)]) if n.as_u64() == Some(0) => get(node, "/api/block/0"),
        ("oth_getBlock", [Value::Number(n)]) => {
            node.chain()?.block(n.as_u64().ok_or("Invalid height")?)
        }
        ("oth_getHead", []) => Ok(json!({"head":node.chain()?.progress()?})),
        ("oth_getSupply", []) => {
            let guard = node.chain()?;
            let r = guard.reader()?;
            Ok(
                json!({"head":r.progress()?,"supply":{"cap":SUPPLY,"issued":r.state()["issued"],"decimals":6}}),
            )
        }
        ("oth_getAccount", [Value::String(addr)]) => {
            let guard = node.chain()?;
            let r = guard.reader()?;
            Ok(json!({"head":r.progress()?,"account":r.account(addr)?}))
        }
        ("oth_getMining", []) => {
            let guard = node.chain()?;
            let r = guard.reader()?;
            let state = r.state();
            Ok(json!({"head":r.progress()?,"emission":emission(state)?,
                "epoch":state["economy"]["epoch"],"bits":state["difficulty"]["bits"].as_u64().unwrap_or(18)}))
        }
        _ => query::extra(node, &r.method, &r.params),
    }
}

pub(crate) struct Header {
    pub(crate) start: usize,
    pub(crate) size: usize,
    pub(crate) path: String,
    pub(crate) websocket: Option<String>,
}
pub(crate) fn parse(input: &[u8], port: u16) -> Result<Option<Header>> {
    let mut fields = [httparse::EMPTY_HEADER; 32];
    let mut req = httparse::Request::new(&mut fields);
    let httparse::Status::Complete(offset) = req.parse(input).map_err(|_| "Malformed request")?
    else {
        return Ok(None);
    };
    if req.version != Some(1) || !input[..offset].ends_with(b"\r\n\r\n") {
        return Err("Expected HTTP/1.1".into());
    }
    let path = req.path.ok_or("Missing path")?;
    let mut seen = std::collections::BTreeSet::new();
    let mut size = None;
    let mut json = false;
    let mut host = false;
    let mut connection = false;
    let mut upgrade = false;
    let mut version = false;
    let mut key = None;
    for field in req.headers.iter() {
        let name = field.name.to_ascii_lowercase();
        if !seen.insert(name.clone()) {
            return Err("Duplicate header".into());
        }
        let value = std::str::from_utf8(field.value)?;
        match name.as_str() {
            "origin"
            | "transfer-encoding"
            | "content-encoding"
            | "expect"
            | "proxy-authorization"
            | "forwarded"
            | "x-forwarded-for"
            | "sec-fetch-site" => {
                return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied).into());
            }
            "upgrade" => upgrade = value.eq_ignore_ascii_case("websocket"),
            "connection" => connection = value.eq_ignore_ascii_case("upgrade"),
            "sec-websocket-version" => version = value == "13",
            "sec-websocket-key" => {
                let decoded = data_encoding::BASE64.decode(value.as_bytes())?;
                if decoded.len() != 16 || data_encoding::BASE64.encode(&decoded) != value {
                    return Err("Invalid WebSocket key".into());
                }
                key = Some(value.to_owned());
            }
            "host" => host = value == format!("127.0.0.1:{port}"),
            "content-type" => {
                json = matches!(
                    value.to_ascii_lowercase().as_str(),
                    "application/json"
                        | "application/json; charset=utf-8"
                        | "application/json;charset=utf-8"
                )
            }
            "content-length" => {
                if !value.bytes().all(|x| x.is_ascii_digit()) {
                    return Err("Invalid content length".into());
                }
                size = Some(value.parse::<usize>()?);
            }
            _ => {}
        }
    }
    if !host {
        return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied).into());
    }
    if path != "/ws"
        && (seen.contains("upgrade")
            || seen.iter().any(|k| k.starts_with("sec-websocket-"))
            || connection)
    {
        return Err("Unexpected upgrade".into());
    }
    match req.method {
        Some("GET")
            if path == "/ws"
                && upgrade
                && connection
                && version
                && key.is_some()
                && size.is_none()
                && !seen.contains("content-type")
                && !seen.contains("sec-websocket-protocol") => {}
        Some("POST")
            if path == "/rpc" && json && size.is_some_and(|s| (1..=MAX_BODY).contains(&s)) => {}
        Some("POST") if path == "/rpc" && !json => {
            return Err(std::io::Error::from(std::io::ErrorKind::Unsupported).into());
        }
        Some("POST") if path == "/rpc" => {
            return Err(std::io::Error::from(std::io::ErrorKind::FileTooLarge).into());
        }
        Some("GET") if path.starts_with("/api/") && size.unwrap_or(0) == 0 => {}
        _ => return Err("Unsupported route or framing".into()),
    }
    Ok(Some(Header {
        start: offset,
        size: size.unwrap_or(0),
        path: path.to_owned(),
        websocket: key,
    }))
}

fn receive(stream: &mut TcpStream, node: &Seat) -> Result<(u16, Value)> {
    let deadline = Instant::now() + Duration::from_secs(6);
    let mut header = [0; MAX_HEADER];
    let mut used = 0;
    let Header {
        start,
        size,
        path,
        websocket,
    } = loop {
        stream.set_read_timeout(Some(deadline.saturating_duration_since(Instant::now())))?;
        let n = stream.read(&mut header[used..])?;
        if n == 0 {
            return Err("Truncated request".into());
        }
        used += n;
        if let Some(v) = parse(&header[..used], node.cfg.api(node.id))? {
            break v;
        }
    };
    if used - start > size {
        return Err("Unframed request".into());
    }
    if let Some(key) = websocket {
        // The head feed is read-only. There is no RPC or signing path on this socket.
        let _ = stream_heads(stream, &key, || node.chain()?.progress());
        return Ok((101, Value::Null));
    }
    if size == 0 {
        return Ok(match get(node, &path) {
            Ok(v) => (200, v),
            Err(_) => (404, json!({"error":"Unavailable resource"})),
        });
    }
    let mut bytes = vec![0; size];
    bytes[..used - start].copy_from_slice(&header[start..used]);
    let mut filled = used - start;
    while filled < size {
        stream.set_read_timeout(Some(deadline.saturating_duration_since(Instant::now())))?;
        let n = stream.read(&mut bytes[filled..])?;
        if n == 0 {
            return Err("Short request".into());
        }
        filled += n;
    }
    let request: Request = serde_json::from_slice(&bytes)?;
    if request.jsonrpc != "2.0" {
        return Err("Expected JSON RPC 2.0".into());
    }
    let id = request.id;
    let reply = match query(node, &request) {
        Ok(result) => json!({"jsonrpc":"2.0","id":id,"result":result}),
        Err(_) => {
            json!({"jsonrpc":"2.0","id":id,"error":{"code":-32000,"message":"Request rejected. Check the method, signed data and synchronized quorum."}})
        }
    };
    Ok((200, reply))
}

pub(crate) fn stream_heads(
    stream: &mut TcpStream,
    key: &str,
    mut current: impl FnMut() -> Result<crate::validator::Progress>,
) -> Result<()> {
    use std::sync::OnceLock;
    use tungstenite::{
        Message, WebSocket,
        handshake::derive_accept_key,
        protocol::{Role, WebSocketConfig},
    };
    static WATCHERS: OnceLock<Arc<AtomicUsize>> = OnceLock::new();
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let lease = Lease(
        WATCHERS
            .get_or_init(|| Arc::new(AtomicUsize::new(0)))
            .clone(),
    );
    if lease.0.fetch_add(1, Ordering::AcqRel) >= 4 {
        stream.write_all(
            b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
        )?;
        return Ok(());
    }
    write!(
        stream,
        "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {}\r\n\r\n",
        derive_accept_key(key.as_bytes())
    )?;
    stream.set_read_timeout(Some(Duration::from_millis(200)))?;
    let config = WebSocketConfig::default()
        .max_frame_size(Some(2048))
        .max_message_size(Some(2048));
    let mut ws = WebSocket::from_raw_socket(stream, Role::Server, Some(config));
    let mut reported = None;
    let mut ping = Instant::now();
    let mut pong = Instant::now();
    loop {
        let head = current()?;
        if reported != Some(head.height) {
            reported = Some(head.height);
            let notice = json!({"jsonrpc":"2.0","method":"oth_head","params":{"head":head}});
            ws.send(Message::Text(notice.to_string().into()))?;
        }
        if ping.elapsed() >= Duration::from_secs(15) {
            ws.send(Message::Ping(vec![18].into()))?;
            ping = Instant::now();
        }
        if pong.elapsed() > Duration::from_secs(45) {
            break;
        }
        match ws.read() {
            Ok(Message::Pong(payload)) if payload.as_ref() == [18] => pong = Instant::now(),
            Ok(Message::Ping(_)) => ws.flush()?,
            Ok(Message::Close(_)) => {
                ws.flush()?;
                return Ok(());
            }
            Err(tungstenite::Error::Io(e))
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(e) => return Err(e.into()),
            _ => break,
        }
    }
    ws.close(None)?;
    Ok(())
}

fn serve(mut socket: TcpStream, node: &Seat) -> Result<()> {
    let (status, value) = receive(&mut socket, node)
        .unwrap_or_else(|_| (400, json!({"error":"Invalid loopback request"})));
    respond(&mut socket, status, value)
}
pub(crate) fn respond(socket: &mut TcpStream, status: u16, value: Value) -> Result<()> {
    if status == 101 {
        return Ok(());
    }
    let bytes = serde_json::to_vec(&value)?;
    socket.set_write_timeout(Some(Duration::from_secs(5)))?;
    let reason = match status {
        200 => "OK",
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Content Too Large",
        415 => "Unsupported Media Type",
        503 => "Service Unavailable",
        _ => "Bad Request",
    };
    write!(
        socket,
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'none'\r\nConnection: close\r\n\r\n",
        bytes.len()
    )?;
    socket.write_all(&bytes)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn websocket_only_accepts_strict_loopback_upgrades() {
        let input = "GET /ws HTTP/1.1\r\nHost: 127.0.0.1:19800\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: AQIDBAUGBwgJCgsMDQ4PEA==\r\nSec-WebSocket-Version: 13\r\n\r\n";
        assert!(
            parse(input.as_bytes(), 19800)
                .unwrap()
                .unwrap()
                .websocket
                .is_some()
        );
        for (old, new) in [
            ("GET /ws", "GET /api/status"),
            ("GET /ws", "POST /ws"),
            ("127.0.0.1", "10.0.0.4"),
            ("Upgrade: websocket", "Upgrade: other"),
            ("Version: 13", "Version: 12"),
            ("Version: 13", "Version: 13\r\nOrigin: null"),
            ("Version: 13", "Version: 13\r\nContent-Length: 0"),
            ("Version: 13", "Version: 13\r\nSec-WebSocket-Version: 13"),
            ("AQID", "AB"),
        ] {
            assert!(parse(input.replace(old, new).as_bytes(), 19800).is_err());
        }
    }
    #[test]
    fn strict_framing() {
        let request=b"POST /rpc HTTP/1.1\r\nHost: 127.0.0.1:19800\r\nContent-Type: application/json\r\nContent-Length: 2\r\n";
        let frame = |extra: &str| [&request[..], extra.as_bytes(), b"\r\n"].concat();
        assert!(parse(&frame(""), 19800).unwrap().is_some());
        assert!(parse(&frame(""), 19801).is_err());
        for extra in [
            "Origin: null",
            "Sec-Fetch-Site: cross-site",
            "Transfer-Encoding: chunked",
            "Content-Length: 2",
            "Host: 127.0.0.1:19800",
        ] {
            assert!(parse(&frame(&format!("{extra}\r\n")), 19800).is_err());
        }
    }
}
