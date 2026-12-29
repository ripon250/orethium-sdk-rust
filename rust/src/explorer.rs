//! Strictly read-only loopback HTML. One verified replica supplies every
//! figure in a response. The page never contacts a node or loads a script.
use super::{Sources, ports};
use crate::{Result, validator::Replica};
use data_encoding::BASE64;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fmt::Write as _,
    io::{self, Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

const CSS: &str = r#"
:root{color-scheme:dark;--navy:#08101f;--ink:#f1f5ff;--muted:#a6bad3;--gold:#ffd384;--teal:#68efda;--line:#273953}
*{box-sizing:border-box}
body{margin:0;color:var(--ink);font:14px/1.55 ui-monospace,Consolas,monospace;background:radial-gradient(ellipse at 80% 0,#102e3e,transparent 46%),var(--navy);min-height:100vh}
main{max-width:1180px;margin:auto;padding:30px clamp(16px,4vw,54px)}
header,nav,.brand,.section-title,.meta{display:flex;align-items:center;gap:14px}
header,.section-title{justify-content:space-between}
.brand{letter-spacing:.13em;font:600 19px/1.1 system-ui,sans-serif}
.brand:before{content:"";width:32px;height:35px;background:linear-gradient(145deg,#fff1ba,#ec9c35);clip-path:polygon(50% 0,100% 25%,100% 75%,50% 100%,0 75%,0 25%,50% 0,50% 19%,16% 36%,16% 64%,50% 81%,84% 64%,84% 36%,50% 19%)}
a{padding:10px 16px;border-radius:10px;text-decoration:none;background:var(--gold);color:#231a0f;font-weight:600;transition:background .2s}
a:hover,a:focus-visible{background:#fff1bd;outline:2px solid var(--teal);outline-offset:4px}
p,h1,h2,dl,dd{margin:0}
.label,h2,th,dt,nav,a{font-size:12px;font-weight:500;letter-spacing:.08em}
.label,h2,nav{color:var(--teal)}
.hero,article,.history{position:relative;overflow:hidden;border:1px solid var(--line);border-radius:18px;background:linear-gradient(125deg,#14233a,#0e172b)}
.hero{margin:28px 0 15px;padding:clamp(20px,4vw,38px);isolation:isolate;background:linear-gradient(115deg,#16243a 10%,#102837 72%,#172139)}
.hero:before{content:"";position:absolute;z-index:-1;inset:0;background:repeating-radial-gradient(ellipse 45% 130% at 100% 80%,transparent 0 24px,#67ebd61c 25px 26px);mask-image:linear-gradient(90deg,transparent 20%,#000)}
h1{font:400 clamp(38px,6vw,66px)/1.18 system-ui,sans-serif;font-variant-numeric:tabular-nums;margin:10px 0 15px;letter-spacing:-.04em}
h1 span{color:var(--gold);font-weight:500;overflow-wrap:anywhere}
.meta{color:var(--muted);flex-wrap:wrap;gap:8px 22px}
.meta b{font-weight:500;color:var(--ink)}
.tip{border-top:1px solid #3d546b;padding-top:14px;margin-top:19px;display:flex;align-items:baseline;gap:16px}
code{color:#c4d8ec;overflow-wrap:anywhere;font:13px/1.55 ui-monospace,Consolas,monospace}
.grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:15px}
article{padding:22px}
article:nth-child(2) h2,.gold{color:var(--gold)}
.metric{margin:9px 0 13px;font:500 clamp(19px,2.05vw,26px)/1.25 system-ui,sans-serif;font-variant-numeric:tabular-nums;overflow-wrap:anywhere}
small{font-size:12px;color:var(--muted)}
article p:last-child{font-size:12px;color:#b6c7dc}
.history{margin-top:16px;background:#0e192c}
.section-title{padding:20px 22px}
table{border-collapse:collapse;width:100%;text-align:left;table-layout:fixed}
th,td{border-top:1px solid var(--line);padding:13px 22px}
th{color:var(--muted);background:#121f34}
th:first-child{width:17%}th:nth-child(2){width:20%}th:nth-child(4),th:last-child{width:13%}
td{overflow-wrap:anywhere}td:first-child{color:var(--gold)}td:last-child{color:var(--teal)}
tbody tr:hover{background:#162942}
td code{display:block;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
details{padding:18px 22px;border-top:1px solid var(--line)}
summary{color:var(--teal);cursor:pointer;font-size:12px;letter-spacing:.08em}
dl{display:grid;grid-template-columns:max-content minmax(0,1fr);gap:9px 24px;margin-top:16px}dt{color:var(--muted)}
footer{color:var(--muted);font-size:11px;letter-spacing:.06em;padding:24px 0}
@media(max-width:820px){.grid{grid-template-columns:1fr}.tip{display:block}.metric{font-size:24px}.brand{font-size:16px}.meta{font-size:12px}nav span,.section-title small{display:none}th,td{padding:10px;font-size:12px}th:nth-child(2),td:nth-child(2){display:none}th:first-child{width:22%}th:nth-child(4){width:13%}th:last-child{width:20%}dl{display:block}dd{margin:5px 0 12px}}
@media(max-width:410px){.brand{gap:8px;font-size:14px}.brand:before{width:25px;height:28px}a{padding:8px 10px}th,td{padding:9px 6px;font-size:11px}h1{font-size:33px}}
"#;

fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
fn coins(value: &Value) -> Result<String> {
    let units = value.as_u64().ok_or("Missing amount")?;
    let whole = (units / crate::UNITS_PER_OTH).to_string();
    let mut out = String::new();
    for (i, ch) in whole.chars().enumerate() {
        if i != 0 && (whole.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    let remainder = units % crate::UNITS_PER_OTH;
    if remainder > 0 {
        out.push_str(format!(".{remainder:06}").trim_end_matches('0'));
    }
    Ok(out)
}
fn number(v: &Value) -> Result<u64> {
    v.as_u64().ok_or_else(|| "Missing number".into())
}

fn page(replica: &Replica) -> Result<String> {
    let head = replica.progress()?;
    let state = replica.state();
    let supply = crate::node::http::emission(state)?;
    let history = replica
        .recent
        .as_ref()
        .ok_or("No verified history index")?
        .query(&head, "oth_recentBlocks", &[json!(12)])?;
    let mut rows = String::new();
    for block in history["blocks"].as_array().ok_or("Missing history")? {
        let hash = escape(block["hash"].as_str().ok_or("Missing commitment")?);
        let time = number(&block["timestamp"])? / 1000;
        write!(
            rows,
            r#"<tr><td>#{}</td><td>{:02}:{:02}:{:02}</td><td><code title="{hash}">{hash}</code></td><td>{}</td><td>{}</td></tr>"#,
            number(&block["height"])?,
            (time / 3600) % 24,
            (time / 60) % 60,
            time % 60,
            number(&block["transactions"])?,
            number(&block["votes"])?
        )?;
    }
    if rows.is_empty() {
        rows.push_str(r#"<tr><td colspan="5">NO RECENT CERTIFICATES</td></tr>"#);
    }
    let seats = head.leader_order.len();
    let quorum = crate::quorum_for(seats)?;
    let next = head.leader_order.first().ok_or("Empty committee")?;
    Ok(format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>ORETHIUM · VERIFIED EXPLORER</title><style>{CSS}</style></head><body><main>
<header><div class="brand">ORETHIUM</div><nav><span>PRIVATE NETWORK</span><a href="/">REFRESH ↻</a></nav></header>
<section class="hero"><p class="label">● VERIFIED HEAD &nbsp; / &nbsp; LOCAL EXPLORER</p>
<h1>BLOCK <span>#<span id="height">{height}</span></span></h1>
<div class="meta"><span><b>{transactions}</b> {tx_label}</span><span><b>{votes}</b> VOTES</span><span><b>{epoch}</b> EPOCH</span></div>
<div class="tip"><span class="label">TIP</span> <code id="tip">{tip}</code></div></section>
<div class="grid">
<article><h2>COMMITTEE</h2><p class="metric">{quorum} OF {seats} <small>QUORUM</small></p><p>NEXT LEAD · V{next:02}</p></article>
<article><h2>ISSUED SUPPLY</h2><p class="metric">{issued} <small>OTH</small></p><p>CAP · {cap} OTH</p></article>
<article><h2>MINING · ERA {era} / {eras}</h2><p class="metric">{mined} <small>OTH MINED</small></p><p>PROJECTED REWARD · {reward} OTH</p></article>
</div>
<section class="history"><div class="section-title"><h2>RECENT BLOCKS</h2><small>LATEST 12 · VERIFIED LOCALLY</small></div>
<table aria-label="Recently certified blocks"><thead><tr><th>BLOCK</th><th>TIME UTC</th><th>BLOCK HASH</th><th>TX</th><th>VOTES</th></tr></thead><tbody>{rows}</tbody></table>
<details><summary>VERIFICATION DETAILS</summary><dl>
<dt>GENESIS</dt><dd><code>{genesis}</code></dd>
<dt>STATE ROOT</dt><dd><code>{root}</code></dd>
<dt>NETWORK</dt><dd><code>{network}</code></dd>
<dt>SUITE 04</dt><dd>ML-DSA-65 + SLH-DSA-SHA2-192F</dd>
</dl></details></section>
<footer>READ-ONLY SNAPSHOT · REFRESH TO VERIFY NEW BLOCKS · TEST OTH ONLY</footer>
</main></body></html>"#,
        height = head.height,
        transactions = head.transactions,
        tx_label = if head.transactions == 1 {
            "TRANSACTION"
        } else {
            "TRANSACTIONS"
        },
        votes = head.votes,
        epoch = number(&state["economy"]["epoch"])?,
        tip = escape(&head.tip),
        genesis = escape(&head.genesis),
        root = escape(&head.state_root),
        network = escape(&head.network),
        issued = coins(&supply["issued"])?,
        cap = coins(&supply["cap"])?,
        era = number(&supply["era"])?,
        eras = crate::ERA_COUNT,
        mined = coins(&supply["mined"])?,
        reward = coins(&supply["reward"])?
    ))
}

type RequestResult = std::result::Result<(), u16>;
fn validate(raw: &[u8], port: u16) -> RequestResult {
    let mut headers = [httparse::EMPTY_HEADER; 48];
    let mut req = httparse::Request::new(&mut headers);
    if req.parse(raw) != Ok(httparse::Status::Complete(raw.len()))
        || !raw.ends_with(b"\r\n\r\n")
        || !raw.starts_with(b"GET / HTTP/1.1\r\n")
        || req.version != Some(1)
        || req.method != Some("GET")
        || req.path != Some("/")
    {
        return Err(400);
    }
    let mut seen = BTreeSet::new();
    let authority = format!("127.0.0.1:{port}");
    for h in req.headers {
        let name = h.name.to_ascii_lowercase();
        if !seen.insert(name.clone()) {
            return Err(400);
        }
        let v = std::str::from_utf8(h.value).map_err(|_| 400u16)?;
        match name.as_str() {
            "host" if v != authority => return Err(403),
            "origin"
            | "referer"
            | "authorization"
            | "proxy-authorization"
            | "forwarded"
            | "x-forwarded-host" => return Err(403),
            "sec-fetch-site" if !matches!(v, "none" | "same-origin") => return Err(403),
            "sec-fetch-dest" if v != "document" => return Err(403),
            "sec-fetch-mode" if v != "navigate" => return Err(403),
            "content-length" | "transfer-encoding" | "upgrade" | "expect" | "trailer"
            | "content-type" => return Err(400),
            _ => {}
        }
    }
    if !seen.contains("host") {
        return Err(403);
    }
    Ok(())
}
fn request(socket: &mut TcpStream, port: u16) -> RequestResult {
    let deadline = Instant::now() + Duration::from_secs(4);
    let mut bytes = [0u8; 8192];
    let mut used = 0;
    loop {
        socket
            .set_read_timeout(Some(deadline.saturating_duration_since(Instant::now())))
            .map_err(|_| 400u16)?;
        let n = socket.read(&mut bytes[used..]).map_err(|_| 400u16)?;
        if n == 0 {
            return Err(400);
        }
        used += n;
        if bytes[..used].windows(4).any(|s| s == b"\r\n\r\n") {
            return validate(&bytes[..used], port);
        }
        if used == bytes.len() {
            return Err(400);
        }
    }
}

fn response(status: u16, body: &str) -> String {
    let reason = match status {
        200 => "OK",
        403 => "Forbidden",
        503 => "Service Unavailable",
        _ => "Bad Request",
    };
    let css = BASE64.encode(&Sha256::digest(CSS.as_bytes()));
    format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nX-Frame-Options: DENY\r\nCross-Origin-Resource-Policy: same-origin\r\nCross-Origin-Opener-Policy: same-origin\r\nContent-Security-Policy: default-src 'none'; style-src 'sha256-{css}'; script-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'; connect-src 'none'\r\n\r\n{body}",
        body.len()
    )
}
fn snapshot(shared: &Mutex<Sources>) -> Result<String> {
    let mut source = shared.lock().map_err(|_| "Replica unavailable")?;
    source.refresh()?;
    page(&source.replica)
}
fn serve(mut socket: TcpStream, port: u16, shared: Arc<Mutex<Sources>>) -> Result<()> {
    let output = match request(&mut socket, port) {
        Err(status) => response(status, "Request rejected"),
        Ok(()) => match snapshot(&shared) {
            Ok(html) => response(200, &html),
            Err(_) => response(503, "Verified source unavailable"),
        },
    };
    socket.set_write_timeout(Some(Duration::from_secs(4)))?;
    socket.write_all(output.as_bytes())?;
    Ok(())
}

pub fn explorer(args: &[String]) -> Result<()> {
    let supervised = args.last().is_some_and(|s| s == "--supervised");
    let args = if supervised {
        &args[..args.len() - 1]
    } else {
        args
    };
    let [pin, list, port] = args else {
        return Err("Expected GENESIS_PIN SOURCE_PORTS LISTEN_PORT".into());
    };
    let upstream = ports(list)?;
    let local: u16 = port.parse()?;
    if local.to_string() != *port || upstream.contains(&local) {
        return Err("Invalid explorer port".into());
    }
    if supervised {
        crate::cluster::watch_parent()?;
    }
    let mut source = Sources::new(pin, list)?;
    source.refresh()?;
    if source.replica.progress()?.genesis != *pin {
        return Err("Unexpected genesis".into());
    }
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, local))?;
    let bound = listener.local_addr()?.port();
    if upstream.contains(&bound) {
        return Err("Explorer overlaps an upstream".into());
    }
    let shared = Arc::new(Mutex::new(source));
    println!(
        "{}",
        json!({"port":bound,"genesis":pin,"explorer":true,"writable":false})
    );
    io::stdout().flush()?;
    for incoming in listener.incoming() {
        let socket = match incoming {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            other => other?,
        };
        // Only the listener clones this handle. Each request drops its one
        // reference on exit, including malformed or abandoned connections.
        if Arc::strong_count(&shared) > 8 || !socket.peer_addr()?.ip().is_loopback() {
            continue;
        }
        let state = shared.clone();
        thread::Builder::new().stack_size(8 << 20).spawn(move || {
            let _ = serve(socket, bound, state);
        })?;
    }
    Err("Explorer stopped".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn document_navigation_only() {
        let valid = "GET / HTTP/1.1\r\nHost: 127.0.0.1:18473\r\n";
        let check = |extra: &str| validate(format!("{valid}{extra}\r\n").as_bytes(), 18473);
        assert_eq!(check(""), Ok(()));
        assert_eq!(
            check(
                "Sec-Fetch-Site: none\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: document\r\n"
            ),
            Ok(())
        );
        for bad in [
            "Origin: null",
            "Sec-Fetch-Site: cross-site",
            "Sec-Fetch-Site: same-site",
            "Sec-Fetch-Mode: cors",
            "Sec-Fetch-Dest: iframe",
            "Referer: https://outside.invalid/",
        ] {
            assert_eq!(check(&format!("{bad}\r\n")), Err(403));
        }
        for bad in [
            "Host: 127.0.0.1:18473",
            "Content-Length: 0",
            "Transfer-Encoding: chunked",
            "Upgrade: websocket",
        ] {
            assert_eq!(check(&format!("{bad}\r\n")), Err(400));
        }
        for path in [
            "POST /",
            "GET /?id=1",
            "GET /rpc",
            "GET /ws",
            "GET http://127.0.0.1:18473/",
        ] {
            assert!(
                validate(
                    format!("{path} HTTP/1.1\r\nHost: 127.0.0.1:18473\r\n\r\n").as_bytes(),
                    18473
                )
                .is_err()
            );
        }
        assert_eq!(
            validate(b"GET / HTTP/1.1\r\nHost: localhost:18473\r\n\r\n", 18473),
            Err(403)
        );
        assert_eq!(
            validate(format!("{valid}\r\njunk").as_bytes(), 18473),
            Err(400)
        );
    }
    #[test]
    fn html_safety_and_exact_amounts() -> Result<()> {
        assert_eq!(escape("<&>\"'"), "&lt;&amp;&gt;&quot;&#39;");
        assert_eq!(coins(&json!(1))?, "0.000001");
        assert_eq!(coins(&json!(1_000_000_000_000_000u64))?, "1,000,000,000");
        assert_eq!(coins(&json!(30_450_000))?, "30.45");
        let html = response(200, "✓");
        for directive in [
            "script-src 'none'",
            "frame-ancestors 'none'",
            "default-src 'none'",
            "style-src 'sha256-",
            "Cache-Control: no-store",
            "Content-Length: 3",
        ] {
            assert!(html.contains(directive));
        }
        assert!(!html.contains("unsafe-inline") && !html.contains("Access-Control-Allow-Origin"));
        Ok(())
    }
}
