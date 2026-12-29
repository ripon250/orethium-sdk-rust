//! Local wallet portal. Keys never cross the browser boundary. The host serves
//! a closed list of compiled assets and independently replays its pinned network.
//! A paired worker can only propose a proof for the exact active wallet job.
use super::{Query, Sources, gateway, ports};
use crate::{Result, miner, next_transaction_sequence, node::http, valid_address};
use data_encoding::HEXLOWER;
use rand::{TryRng, rngs::SysRng};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    io::{Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

const LEASE: Duration = Duration::from_secs(60);
const MAX: usize = 3 * 1024 * 1024;
fn capability() -> Result<String> {
    let mut bytes = [0; 32];
    SysRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| "System entropy unavailable")?;
    Ok(HEXLOWER.encode(&bytes))
}
struct Pair {
    owner: String,
    worker: String,
    address: String,
    seen: Instant,
    // Only keep a candidate while its full public work descriptor matches.
    pending: Option<(Value, u32)>,
    claims: u64,
    earned: u64,
}
struct Portal {
    sources: Sources,
    pair: Option<Pair>,
    port: u16,
}
#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum Worker {
    Poll {
        token: String,
    },
    Candidate {
        token: String,
        nonce: u64,
        epoch: u64,
        solution: u32,
    },
}
fn challenge(job: &Value) -> Result<String> {
    let bits = job["networkBits"].as_u64().unwrap_or(18);
    Ok(HEXLOWER.encode(&miner::challenge(
        job["network"].as_str().ok_or("Network")?,
        job["from"].as_str().ok_or("Address")?,
        job["nonce"].as_u64().ok_or("Nonce")?,
        job["epoch"].as_u64().ok_or("Epoch")?,
        bits.try_into()?,
    )?))
}
fn work(sources: &Sources, address: &str) -> Result<(Value, Value)> {
    let replica = &sources.replica;
    let state = replica.state();
    if state["treasury"] == address || !valid_address(address) {
        return Err("Use a wallet account".into());
    }
    let emission = http::emission(state)?;
    if emission["canMine"] != true {
        return Ok((Value::Null, emission));
    }
    let sequence = next_transaction_sequence(
        replica.account(address)?["nonce"]
            .as_u64()
            .ok_or("Missing nonce")?,
    )?;
    let mut job = json!({"format":"OTH-WORK-1","from":address,"network":state["network"],"epoch":state["economy"]["epoch"],"nonce":sequence});
    let bits = state["difficulty"]["bits"].as_u64().unwrap_or(18);
    if bits != 18 {
        job["networkBits"] = json!(bits)
    }
    Ok((job, emission))
}
impl Portal {
    fn expire(&mut self) {
        if self
            .pair
            .as_ref()
            .is_some_and(|p| p.seen.elapsed() >= LEASE)
        {
            self.pair = None;
        }
    }
    fn worker(&mut self, request: Worker) -> Result<(u16, Value)> {
        self.expire();
        let token = match &request {
            Worker::Poll { token } | Worker::Candidate { token, .. } => token,
        };
        let Some(pair) = self.pair.as_mut().filter(|p| &p.worker == token) else {
            return Ok((403, Value::Null));
        };
        self.sources.refresh()?;
        let (mut job, emission) = work(&self.sources, &pair.address)?;
        if pair.pending.as_ref().is_some_and(|(old, _)| old != &job) {
            pair.pending = None
        }
        if let Worker::Candidate {
            nonce,
            epoch,
            solution,
            ..
        } = request
        {
            if pair.pending.is_some() || job["nonce"] != nonce || job["epoch"] != epoch {
                return Ok((409, Value::Null));
            }
            if !miner::valid_proof(
                job["network"].as_str().ok_or("Network")?,
                &pair.address,
                nonce,
                epoch,
                solution,
                job["networkBits"].as_u64().unwrap_or(18).try_into()?,
            )? {
                return Ok((400, Value::Null));
            }
            pair.pending = Some((job.clone(), solution));
        }
        if pair.pending.is_some() {
            job = Value::Null;
        }
        Ok((
            200,
            json!({"job":job,"claims":pair.claims,"earned":pair.earned,"nextUnlockAt":emission["nextUnlockAt"]}),
        ))
    }
    fn registration(&mut self, path: &str) -> Result<Value> {
        let port = self.sources.refresh()?;
        let source = self
            .sources
            .clients
            .iter()
            .find(|c| c.port == port)
            .ok_or("Missing source")?;
        match path {
            "/api/committee" => source.get("committee"),
            "/api/block/0" => source.get("block/0"),
            "/api/status" => {
                let state = self.sources.replica.state();
                let head = self.sources.replica.progress()?;
                let seats = head.leader_order.len();
                Ok(
                    json!({"chainId":crate::CHAIN_ID,"genesis":head.genesis,"network":head.network,
                    "tip":head.tip,"height":head.height,"validatorCount":seats,"validatorSuite":4,
                    "profile":if seats==4{"devnet"}else{"testnet"},"gateway":true,"validators":[],
                    "quorum":crate::quorum_for(seats)?,"treasury":state["treasury"],"supply":crate::SUPPLY,
                    "issued":state["issued"],"emission":http::emission(state)?,"decimals":6,"publicLaunch":false}),
                )
            }
            _ => Err("Unsupported endpoint".into()),
        }
    }
    fn rpc(&mut self, body: &[u8]) -> Result<Value> {
        let q: Query = serde_json::from_slice(body)?;
        if q.jsonrpc != "2.0" {
            return Err("JSON-RPC version".into());
        }
        let id = q.id;
        self.expire();
        if q.method == "oth_submitActions" {
            let mine = q
                .params
                .get(1)
                .and_then(Value::as_array)
                .filter(|a| a.len() == 1)
                .and_then(|a| a.first())
                .filter(|tx| tx["action"]["type"] == "mine")
                .and_then(|tx| tx["from"].as_str())
                .map(str::to_owned);
            let before = mine
                .as_ref()
                .and_then(|a| self.sources.replica.account(a).ok())
                .and_then(|a| a["mined"].as_u64());
            let reply = gateway::submit(&mut self.sources, q, true);
            if reply.get("result").is_some()
                && let (Some(address), Some(before), Some(pair)) = (mine, before, &mut self.pair)
                && address == pair.address
            {
                let mined = self.sources.replica.account(&address)?["mined"]
                    .as_u64()
                    .ok_or("Missing mined amount")?;
                pair.claims += 1;
                pair.earned += mined.checked_sub(before).ok_or("Unexpected reward")?;
                pair.pending = None;
            }
            return Ok(reply);
        }
        if body.len() >= super::REQUEST_LIMIT as usize {
            return Err("Query too large".into());
        }
        let result = match (q.method.as_str(), q.params.as_slice()) {
            ("oth_openWorker", [Value::String(address)]) if self.pair.is_none() => {
                self.sources.refresh()?;
                work(&self.sources, address)?;
                let pair = Pair {
                    address: address.clone(),
                    owner: capability()?,
                    worker: capability()?,
                    seen: Instant::now(),
                    pending: None,
                    claims: 0,
                    earned: 0,
                };
                let payload = json!({"owner":pair.owner,"file":{"format":"OTH-PAIR-2","from":address,
                    "network":self.sources.replica.progress()?.network,"token":pair.worker,"port":self.port}});
                self.pair = Some(pair);
                payload
            }
            ("oth_closeWorker", [Value::String(owner)])
                if self.pair.as_ref().is_some_and(|p| &p.owner == owner) =>
            {
                self.pair = None;
                json!(true)
            }
            ("oth_walletJob", [Value::String(address), Value::String(owner)]) => {
                self.sources.refresh()?;
                let (job, emission) = work(&self.sources, address)?;
                let solution = if !owner.is_empty() {
                    let pair = self
                        .pair
                        .as_mut()
                        .filter(|p| &p.owner == owner && &p.address == address)
                        .ok_or("Expired pair")?;
                    pair.seen = Instant::now();
                    if pair.pending.as_ref().is_some_and(|(old, _)| old != &job) {
                        pair.pending = None
                    }
                    pair.pending.as_ref().map(|(_, n)| *n)
                } else {
                    None
                };
                let hex = if job.is_null() {
                    None
                } else {
                    Some(challenge(&job)?)
                };
                json!({"job":job,"solution":solution,"challenge":hex,"head":self.sources.replica.progress()?,"emission":emission})
            }
            _ => return Ok(self.sources.request(body)),
        };
        Ok(json!({"jsonrpc":"2.0","id":id,"result":result}))
    }
}

struct Frame {
    path: String,
    offset: usize,
    size: usize,
}
fn parse(raw: &[u8], port: u16) -> Result<Option<Frame>> {
    let mut headers = [httparse::EMPTY_HEADER; 48];
    let mut req = httparse::Request::new(&mut headers);
    let httparse::Status::Complete(offset) = req.parse(raw)? else {
        return Ok(None);
    };
    if req.version != Some(1) || !raw[..offset].ends_with(b"\r\n\r\n") {
        return Err("Expected HTTP/1.1".into());
    }
    let path = req.path.ok_or("Missing route")?;
    let host = format!("127.0.0.1:{port}");
    let expected = format!("http://{host}");
    let mut unique = BTreeSet::new();
    let mut size = None;
    let mut origin = false;
    let mut same = false;
    let mut browser = false;
    let mut marker = false;
    let mut json = false;
    for field in req.headers.iter() {
        let name = field.name.to_ascii_lowercase();
        let value = std::str::from_utf8(field.value)?;
        if !unique.insert(name.clone()) {
            return Err("Duplicate field".into());
        }
        match name.as_str() {
            "host" if value != host => return Err("Wrong authority".into()),
            "origin" if value == expected => origin = true,
            "origin"
            | "transfer-encoding"
            | "content-encoding"
            | "expect"
            | "upgrade"
            | "forwarded"
            | "x-forwarded-for"
            | "proxy-authorization" => return Err("Forbidden header".into()),
            "sec-fetch-site" => {
                browser = true;
                same = value == "same-origin";
                if !same && value != "none" {
                    return Err("Cross-origin fetch".into());
                }
            }
            "sec-fetch-dest" if matches!(value, "iframe" | "object" | "embed") => {
                return Err("Embedded page".into());
            }
            "x-oth-portal" => marker = value == "1",
            "content-type" => json = value.eq_ignore_ascii_case("application/json"),
            "content-length" => {
                let n = value.parse::<usize>()?;
                if n.to_string() != value {
                    return Err("Length format".into());
                }
                size = Some(n)
            }
            _ => {}
        }
    }
    if !unique.contains("host") {
        return Err("Missing authority".into());
    }
    match (req.method, path, size) {
        (
            Some("GET"),
            "/" | "/portal.css" | "/portal.js" | "/crypto.js" | "/pow-worker.js",
            None | Some(0),
        ) => {}
        (Some("GET"), "/api/status" | "/api/committee" | "/api/block/0", None | Some(0))
            if !origin && !browser => {}
        (Some("POST"), "/rpc", Some(1..=MAX)) if json && origin && marker && same => {}
        (Some("POST"), "/api/mining/worker", Some(1..=1024))
            if json && !origin && !browser && !marker => {}
        _ => return Err("Unsupported request".into()),
    }
    Ok(Some(Frame {
        path: path.into(),
        offset,
        size: size.unwrap_or(0),
    }))
}
fn serve(socket: &mut TcpStream, shared: &Mutex<Portal>) -> Result<()> {
    let port = socket.local_addr()?.port();
    let deadline = Instant::now() + Duration::from_secs(6);
    let mut buf = [0; 8192];
    let mut end = 0;
    let frame = loop {
        socket.set_read_timeout(Some(deadline.saturating_duration_since(Instant::now())))?;
        let n = socket.read(&mut buf[end..])?;
        if n == 0 {
            return Err("Truncated headers".into());
        }
        end += n;
        if let Some(f) = parse(&buf[..end], port)? {
            break f;
        }
    };
    if end - frame.offset > frame.size {
        return Err("Unframed request".into());
    }
    let asset = match frame.path.as_str() {
        "/" => Some(("text/html", include_str!("portal.html"))),
        "/portal.css" => Some(("text/css", include_str!("portal.css"))),
        "/portal.js" => Some(("text/javascript", include_str!("../../web/portal.js"))),
        "/crypto.js" => Some(("text/javascript", include_str!("../../web/crypto.js"))),
        "/pow-worker.js" => Some(("text/javascript", include_str!("../../web/pow-worker.js"))),
        _ => None,
    };
    if let Some((mime, data)) = asset {
        socket.set_write_timeout(Some(Duration::from_secs(6)))?;
        write!(
            socket,
            "HTTP/1.1 200 OK\r\nContent-Type: {mime}; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nCross-Origin-Opener-Policy: same-origin\r\nContent-Security-Policy: default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; worker-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\n\r\n",
            data.len()
        )?;
        return Ok(socket.write_all(data.as_bytes())?);
    }
    let mut body = vec![0; frame.size];
    body[..end - frame.offset].copy_from_slice(&buf[frame.offset..end]);
    socket.set_read_timeout(Some(deadline.saturating_duration_since(Instant::now())))?;
    socket.read_exact(&mut body[end - frame.offset..])?;
    let (status, value) = {
        let mut app = shared.lock().map_err(|_| "Service unavailable")?;
        match frame.path.as_str() {
            "/rpc" => (200, app.rpc(&body)?),
            "/api/mining/worker" => app.worker(serde_json::from_slice(&body)?)?,
            path => (200, app.registration(path)?),
        }
    };
    http::respond(socket, status, value)
}

struct Permit(Arc<AtomicUsize>);
impl Drop for Permit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}
pub fn portal(args: &[String]) -> Result<()> {
    let supervised = args.last().is_some_and(|a| a == "--supervised");
    let args = if supervised {
        &args[..args.len() - 1]
    } else {
        args
    };
    let [pin, list, port] = args else {
        return Err("Expected GENESIS_PIN SOURCE_PORTS LISTEN_PORT".into());
    };
    let local = port.parse::<u16>()?;
    if local.to_string() != *port || ports(list)?.contains(&local) || (1..1024).contains(&local) {
        return Err("Invalid portal port".into());
    }
    let mut sources = Sources::new(pin, list)?;
    sources.refresh()?;
    let head = sources.replica.progress()?;
    if head.genesis != *pin {
        return Err("Wrong genesis".into());
    }
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, local))?;
    let port = listener.local_addr()?.port();
    if supervised {
        crate::cluster::watch_parent()?
    }
    let shared = Arc::new(Mutex::new(Portal {
        sources,
        pair: None,
        port,
    }));
    println!(
        "{}",
        json!({"port":port,"genesis":pin,"network":head.network,"publicLaunch":false,"suite":4})
    );
    std::io::stdout().flush()?;
    let busy = Arc::new(AtomicUsize::new(0));
    for conn in listener.incoming() {
        let Ok(mut stream) = conn else { continue };
        let permit = Permit(busy.clone());
        if busy.fetch_add(1, Ordering::AcqRel) >= 12 || !stream.peer_addr()?.ip().is_loopback() {
            continue;
        }
        let portal = shared.clone();
        thread::Builder::new().stack_size(8 << 20).spawn(move || {
            let _permit = permit;
            if serve(&mut stream, &portal).is_err() {
                let _ = http::respond(&mut stream, 400, json!({"error":"Portal request rejected"}));
            }
        })?;
    }
    Err("Portal stopped".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_same_origin_browser_requests_can_operate_the_wallet() {
        let req = "POST /rpc HTTP/1.1\r\nHost: 127.0.0.1:19099\r\nOrigin: http://127.0.0.1:19099\r\nSec-Fetch-Site: same-origin\r\nX-OTH-Portal: 1\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n";
        assert!(parse(req.as_bytes(), 19099).unwrap().is_some());
        for (a, b) in [
            ("same-origin", "same-site"),
            ("Origin: http", "Origin: https"),
            ("Host: 127", "Host: 128"),
            ("Content-Length: 2", "Content-Length: 4000000"),
            ("/rpc", "/api/mining/worker"),
            ("X-OTH-Portal: 1", "X-OTH-Portal: 2"),
            ("X-OTH-Portal: 1", "Transfer-Encoding: chunked"),
            ("Host:", "Host: example\r\nHost:"),
        ] {
            assert!(parse(req.replace(a, b).as_bytes(), 19099).is_err());
        }
    }
    #[test]
    fn workers_never_send_addresses_or_signing_material() {
        assert!(serde_json::from_str::<Worker>(r#"{"token":"a","from":"b"}"#).is_err());
        assert!(serde_json::from_str::<Worker>(r#"{"token":"a","epoch":0,"nonce":1}"#).is_err());
        assert!(
            serde_json::from_str::<Worker>(r#"{"token":"a","epoch":0,"nonce":1,"solution":1}"#)
                .is_ok()
        );
    }
}
