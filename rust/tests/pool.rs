//! Disposable local HTTP pool to four independently replayed native archives.
#![cfg(feature = "node")]
use data_encoding::HEXLOWER;
use orethium_local::{
    Client, HybridSigningKey, Result, miner, validator::Replica, wallet::DeviceOrder,
};
use rand::{TryRng, rngs::SysRng};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{atomic::AtomicBool, mpsc},
    time::Duration,
};
use zeroize::Zeroizing;

fn random() -> Result<Zeroizing<String>> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    SysRng.try_fill_bytes(bytes.as_mut())?;
    Ok(Zeroizing::new(HEXLOWER.encode(bytes.as_ref())))
}
struct Directory(PathBuf);
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn launch(dir: &Directory, args: &[&str], pass: Option<&str>) -> Result<Server> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_oth"));
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    let mut child = Server(
        cmd.args(args)
            .current_dir(&dir.0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?,
    );
    if let Some(pass) = pass {
        writeln!(child.0.stdin.as_mut().unwrap(), "{pass}")?;
    }
    Ok(child)
}

fn ready(child: &mut Server) -> Result<Value> {
    let output = child.0.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let _ = BufReader::new(output).read_line(&mut line);
        let _ = tx.send(line);
    });
    let v: Value = serde_json::from_str(&rx.recv_timeout(Duration::from_secs(90))?)?;
    assert_eq!(v["ready"], true);
    Ok(v)
}

#[test]
fn local_pool_finalizes_exact_hybrid_claim_and_distribution() -> Result<()> {
    let root = std::env::temp_dir().join(format!("oth-native-pool-{}", random()?.as_str()));
    fs::create_dir(&root)?;
    let dir = Directory(root);
    let pass = random()?;
    let base = (0..64)
        .find_map(|_| {
            let port = 20_000 + (SysRng.try_next_u32().ok()? % 24_000) as u16;
            let mut leases = Vec::new();
            for i in 0..4 {
                leases.push(TcpListener::bind(("127.0.0.1", port + i)).ok()?);
                leases.push(TcpListener::bind(("127.0.0.1", port + 10 + i)).ok()?);
            }
            Some(port)
        })
        .ok_or("No test ports")?;
    let mut init = launch(
        &dir,
        &["node", "init", "net", "4", &base.to_string()],
        Some(&pass),
    )?;
    drop(init.0.stdin.take());
    assert!(init.0.wait()?.success());
    let enrollment: Value = serde_json::from_reader(init.0.stdout.take().unwrap())?;
    let pin = enrollment["genesis"].as_str().unwrap();
    let mut cluster = launch(
        &dir,
        &[
            "cluster",
            "serve",
            "net",
            enrollment["commitment"].as_str().unwrap(),
            "--supervised",
        ],
        Some(&pass),
    )?;
    let live = ready(&mut cluster)?;
    assert_eq!(live["genesis"], pin);

    let operator = random()?;
    let worker = random()?;
    let digest = |s: &str| HEXLOWER.encode(&Sha256::digest(s.as_bytes()));
    let claimant = HybridSigningKey::generate()?;
    let from = claimant.address()?;
    let payout = HybridSigningKey::generate()?.address()?;
    let cfg = json!({"format":"OTH-NATIVE-POOL-1","genesis":pin,"from":from,"operatorSha256":digest(&operator),
        "workers":[{"name":"cpu","tokenSha256":digest(&worker),"payout":payout,"shareBits":14}]});
    fs::write(dir.0.join("pool.json"), serde_json::to_vec(&cfg)?)?;
    let mut pool = launch(
        &dir,
        &[
            "pool",
            "serve",
            pin,
            &(base + 10).to_string(),
            "0",
            "pool.json",
        ],
        None,
    )?;
    let port = ready(&mut pool)?["port"].as_u64().unwrap();
    let agent = ureq::Agent::config_builder()
        .proxy(None)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(60)))
        .build()
        .new_agent();
    let call = |key: &str, req: Value, status: u16| -> Result<Value> {
        let mut response = agent
            .post(format!("http://127.0.0.1:{port}/rpc"))
            .header("Authorization", format!("Bearer {key}"))
            .header("Content-Type", "application/json")
            .send(serde_json::to_vec(&req)?)
            .map_err(|_| {
                format!(
                    "Pool transport error at {} expected {}",
                    req["method"], status
                )
            })?;
        assert_eq!(
            response.status().as_u16(),
            status,
            "Pool method {}",
            req["method"]
        );
        let mut result: Value = serde_json::from_slice(&response.body_mut().read_to_vec()?)?;
        Ok(result["result"].take())
    };
    call(random()?.as_str(), json!({"method":"status"}), 403)?;
    call(&worker, json!({"method":"orders"}), 400)?;
    call(&operator, json!({"method":"job"}), 400)?;
    let mut solved = false;
    for _ in 0..128 {
        let job = call(&worker, json!({"method":"job"}), 200)?;
        assert_eq!(job["format"], "OTH-POOL-2");
        assert_eq!(job["payout"], payout);
        assert_eq!(job["from"], from);
        let packet = miner::solve_ticket(&serde_json::to_vec(&job)?, 2, &AtomicBool::new(false))?;
        let ack = call(&worker, json!({"method":"submit","packet":packet}), 200)?;
        assert_eq!(ack["units"], ack["accepted"].as_u64().unwrap() * 2);
        if !ack["solution"].is_null() {
            solved = true;
            break;
        }
    }
    assert!(solved);
    let review = call(&operator, json!({"method":"orders"}), 200)?;
    let mut transactions = Vec::new();
    for order in review["orders"].as_array().unwrap() {
        let request: DeviceOrder = serde_json::from_value(order.clone())?;
        let displayed = request.review(&from)?;
        transactions.push(request.approve(&claimant, &displayed)?);
    }
    let submit = json!({"method":"settle","tip":review["tip"],"transactions":transactions});
    let mut bad = submit.clone();
    bad["transactions"][1]["action"]["payments"][0]["amount"] = json!(1);
    call(&operator, bad, 400)?;
    call(&worker, submit.clone(), 400)?;
    let receipt = call(&operator, submit.clone(), 200)?;
    assert_eq!(receipt["confirmed"], true);
    assert_eq!(receipt["claim"], transactions[0]["id"]);
    assert_eq!(receipt["payout"], transactions[1]["id"]);
    call(&operator, submit, 400)?;
    for seat in 0..4 {
        let client = Client::new(base + 10 + seat);
        let mut replica = Replica::connect(&client, pin)?;
        let head = replica.sync(&client)?;
        assert_eq!(head.transactions, 2);
        assert_eq!(head.tip, receipt["head"]["tip"]);
        assert_eq!(replica.account(&from)?["balance"], 0);
        assert_eq!(replica.account(&payout)?["balance"], receipt["reward"]);
        assert_eq!(replica.account(&from)?["mined"], receipt["reward"]);
    }
    drop(pool);
    drop(cluster.0.stdin.take());
    assert!(cluster.0.wait()?.success());
    Ok(())
}
