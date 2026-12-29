//! Single-machine Devnet only. Each process owns its journal, vault and votes.
//! Parent pipes tie the lifetime of children to the supervisor on every OS.
use crate::{
    Result, node,
    vault::{self, Enrollment},
};
use serde_json::{Value, json};
use std::{
    env,
    io::{self, BufRead, BufReader, Read, Write},
    path::Path,
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::Duration,
};

pub(crate) fn watch_parent() -> Result<()> {
    thread::Builder::new()
        .name("validator-parent".into())
        .spawn(|| {
            // No commands are accepted on this channel. A closed pipe, an error or
            // a byte past the password all terminate the supervised child.
            let _ = io::stdin().read(&mut [0]);
            std::process::exit(0);
        })?;
    Ok(())
}

struct Seat(Child);
impl Drop for Seat {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(dir: &Path, pin: &str, id: u8, secret: &[u8]) -> Result<Seat> {
    let mut cmd = Command::new(env::current_exe()?);
    cmd.env_clear();
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
        cmd.env(
            "SystemRoot",
            env::var_os("SystemRoot").ok_or("SystemRoot required")?,
        );
    }
    let mut seat = Seat(
        cmd.args(["node", "serve"])
            .arg(dir.join(format!("seat-{id}")))
            .args([pin, "--supervised"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?,
    );
    let input = seat.0.stdin.as_mut().ok_or("Missing seat channel")?;
    input.write_all(secret)?;
    input.write_all(b"\n")?;
    input.flush()?;
    Ok(seat)
}

fn readiness(mut seats: Vec<Seat>, cfg: &Enrollment) -> Result<Vec<Seat>> {
    let (send, recv) = mpsc::channel();
    for (idx, seat) in seats.iter_mut().enumerate() {
        let stdout = seat.0.stdout.take().ok_or("Missing readiness channel")?;
        let ready = send.clone();
        thread::Builder::new()
            .name("validator-ready".into())
            .spawn(move || {
                let mut line = Vec::new();
                let reader = BufReader::new(stdout);
                if reader.take(4096).read_until(b'\n', &mut line).is_ok() && line.ends_with(b"\n") {
                    let _ = ready.send((idx, serde_json::from_slice::<Value>(&line)));
                }
            })?;
    }
    drop(send);
    let deadline = std::time::Instant::now() + Duration::from_secs(90);
    for _ in 0..seats.len() {
        let (idx, message) = recv
            .recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))
            .map_err(|_| "Validator startup failed. Check the vault, ports, locks and journal.")?;
        let id = (idx + 1) as u8;
        let hello = message?;
        if hello["ready"] != true
            || hello["seat"] != id
            || hello["genesis"] != cfg.pin
            || hello["port"] != cfg.api(id)
            || hello["peerPort"] != cfg.peer(id)
        {
            return Err("Unexpected validator readiness".into());
        }
    }
    Ok(seats)
}

fn local(dir: &Path, pin: &str) -> Result<Enrollment> {
    let cfg = Enrollment::load(dir, pin)?;
    if !cfg.hosts.is_empty()
        || !cfg.successors.is_empty()
        || cfg.operator_checkins
        || !cfg.retained.is_empty()
    {
        return Err("Only local node init enrollments are supported".into());
    }
    Ok(cfg)
}

fn serve(dir: &Path, pin: &str, supervised: bool) -> Result<()> {
    let cfg = local(dir, pin)?;
    let secret = vault::read_password()?;
    let (tx, rx) = mpsc::channel();
    if supervised {
        thread::Builder::new()
            .name("cluster-parent".into())
            .spawn(move || {
                let _ = io::stdin().read(&mut [0]);
                let _ = tx.send(());
            })?;
    }
    let count = cfg.transport_keys.len();
    let mut children = Vec::with_capacity(count);
    for id in 1..=count as u8 {
        children.push(start(dir, pin, id, &secret)?);
    }
    drop(secret);
    let mut seats = readiness(children, &cfg)?;
    if supervised && rx.try_recv().is_ok() {
        return Ok(());
    }
    for seat in &mut seats {
        if seat.0.try_wait()?.is_some() {
            return Err("Validator exited before readiness".into());
        }
    }
    println!(
        "{}",
        json!({"ready":true,"commitment":pin,"genesis":cfg.pin,"network":cfg.genesis["network"],"seats":count,"rpcPort":cfg.api(1)})
    );
    io::stdout().flush()?;
    let quorum = count * 2 / 3 + 1;
    let mut active = count;
    loop {
        thread::sleep(Duration::from_millis(200));
        if supervised && rx.try_recv().is_ok() {
            return Ok(());
        }
        let mut live = 0;
        for seat in &mut seats {
            live += usize::from(seat.0.try_wait()?.is_none());
        }
        if live < quorum {
            return Err("Local validator quorum lost".into());
        }
        if live != active {
            eprintln!("Remaining local validator processes: {live}/{count}");
            active = live;
        }
    }
}

fn fund(dir: &Path, pin: &str, address: &str, sequence: &str) -> Result<()> {
    let cfg = local(dir, pin)?;
    let seq = sequence.parse::<u64>()?;
    if !crate::valid_address(address)
        || seq == 0
        || seq.to_string() != sequence
        || cfg.genesis["treasury"] == address
    {
        return Err("Invalid destination or treasury sequence".into());
    }
    let identity = vault::open(&dir.join("treasury"), &cfg, &vault::read_password()?)?;
    if identity.id != 0 || identity.signer.address()? != cfg.genesis["treasury"] {
        return Err("Wrong treasury vault".into());
    }
    let tx = identity.signer.sign_transfer(
        cfg.genesis["network"].as_str().ok_or("Missing network")?,
        seq,
        address,
        1_000_000_000,
        "",
    )?;
    drop(identity);
    let id = tx["id"].clone();
    eprintln!("Reconcile this transaction ID before retrying: {id}");
    let head = node::submit(cfg.api(1), &cfg.pin, vec![tx])?;
    println!("{}", json!({"id":id,"head":head,"amount":1_000_000_000}));
    Ok(())
}

/// Compare separately replayed histories at a quiet tip. The ports are local
/// observation points, not evidence of independent hardware or ownership.
fn audit(dir: &Path, pin: &str) -> Result<()> {
    let cfg = local(dir, pin)?;
    let count = cfg.transport_keys.len();
    let mut expected = None;
    for seat in 1..=count as u8 {
        let client = crate::Client::with_timeout(cfg.api(seat), Duration::from_secs(15));
        let mut replica = crate::validator::Replica::connect(&client, &cfg.pin)?;
        let head = replica.sync(&client)?;
        let state = replica.state();
        let issued = state["issued"].as_u64().ok_or("Missing issuance")?;
        let mined = state["economy"]["mined"]
            .as_u64()
            .ok_or("Missing reward counter")?;
        if state["supply"] != crate::SUPPLY
            || issued > crate::SUPPLY
            || issued.checked_sub(crate::PREMINE) != Some(mined)
            || crate::execution::state_root(state)? != head.state_root
        {
            return Err("Invalid replayed supply or root".into());
        }
        let result = json!({"head":head,"issued":issued,"mined":mined,"cap":crate::SUPPLY});
        if expected.as_ref().is_some_and(|v| v != &result) {
            return Err("Archives differ or the tip moved during replay".into());
        }
        expected = Some(result);
    }
    println!(
        "{}",
        json!({"scope":"local","archives":count,"suite":4,"commitment":pin,
        "snapshot":expected.ok_or("No archives")?,"publicLaunch":false})
    );
    Ok(())
}

pub fn command(args: &[String]) -> Result<()> {
    match args {
        [op, path, pin] if op == "audit" => audit(Path::new(path), pin),
        [op, path, pin] if op == "serve" => serve(Path::new(path), pin, false),
        [op, path, pin, flag] if op == "serve" && flag == "--supervised" => {
            serve(Path::new(path), pin, true)
        }
        [op, path, pin, to, seq] if op == "fund" => fund(Path::new(path), pin, to, seq),
        _ => Err("Invalid cluster arguments. See oth help".into()),
    }
}
