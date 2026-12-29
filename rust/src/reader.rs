//! Independent, read-only HTTP and WebSocket gateway. A single replica per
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

fn receive(socket: &mut TcpStream, shared: &Shared) -> Result<(u16, Value)> {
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
        return Ok((404, json!({"error":"Use POST /rpc"})));
    }
    if header.size >= REQUEST_LIMIT as usize {
        return Err(std::io::Error::from(ErrorKind::FileTooLarge).into());
    }
    let mut body = Vec::from(&bytes[header.start..used]);
    while body.len() < header.size {
        socket.set_read_timeout(Some(deadline.saturating_duration_since(Instant::now())))?;
        let count = socket.read(&mut bytes[..header.size - body.len()])?;
        if count == 0 {
            return Err("Truncated JSON".into());
        }
        body.extend_from_slice(&bytes[..count]);
    }
    let Envelope { id } = serde_json::from_slice(&body)?;
    let mut state = shared.lock().map_err(|_| "Replica unavailable")?;
    state.last_stream_refresh = None;
    let reply = state.source.request(&body);
    if !reply["id"].is_null() && reply["id"] != id {
        return Err("Mismatched reply".into());
    }
    Ok((200, reply))
}

fn serve(mut socket: TcpStream, shared: Shared) -> Result<()> {
    let (status, value) = receive(&mut socket, &shared).unwrap_or_else(|error| {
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
    // Supervisors keep stdin open for the lifetime of the listener. The
    // standalone command deliberately works with a closed terminal stdin.
    let supervised = args.last().is_some_and(|arg| arg == "--supervised");
    let args = if supervised {
        &args[..args.len() - 1]
    } else {
        args
    };
    let [pin, list, port] = args else {
        return Err("reader GENESIS_PIN SOURCE_PORTS LISTEN_PORT".into());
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
    println!("{}", json!({"port":bound,"genesis":pin}));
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
            let _ = serve(socket, shared);
        })?;
    }
    Err("Reader stopped".into())
}
