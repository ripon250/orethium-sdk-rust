//! Private, disposable rehearsal. All identities are freshly registered.
//! Each validator owns its own process, journal, password and loopback alias.
#![cfg(feature = "node")]

use data_encoding::{BASE64, HEXLOWER};
use rand::{TryRng, rngs::SysRng};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::mpsc,
    time::Duration,
};
use zeroize::Zeroizing;

fn secret() -> String {
    let mut entropy = Zeroizing::new([0u8; 32]);
    SysRng.try_fill_bytes(entropy.as_mut()).unwrap();
    HEXLOWER.encode(entropy.as_slice())
}

struct Trial {
    root: PathBuf,
    passwords: Vec<Zeroizing<String>>,
    port: u16,
}
impl Drop for Trial {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}
struct Servers(Vec<Child>);
impl Drop for Servers {
    fn drop(&mut self) {
        for child in &mut self.0 {
            let _ = child.kill();
        }
        for child in &mut self.0 {
            let _ = child.wait();
        }
    }
}

impl Trial {
    fn start() -> Self {
        let root = std::env::temp_dir().join(format!("oth-private-{}", secret()));
        fs::create_dir(&root).unwrap();
        let passwords = (0..7).map(|_| Zeroizing::new(secret())).collect();
        let port = (0..64)
            .find_map(|_| {
                let base = 20000 + (SysRng.try_next_u32().unwrap() % 24000) as u16;
                let mut probes = Vec::new();
                for i in 1..=4 {
                    probes.push(TcpListener::bind((format!("127.0.0.{i}"), base + i - 1)).ok()?);
                    probes.push(TcpListener::bind(("127.0.0.1", base + i + 9)).ok()?);
                }
                Some(base)
            })
            .expect("Free private port range");
        Self {
            root,
            passwords,
            port,
        }
    }

    fn spawn(&self, index: usize, args: &[&str]) -> Child {
        let mut command = Command::new(env!("CARGO_BIN_EXE_oth"));
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x08000000);
        }
        let mut proc = command
            .current_dir(&self.root)
            .arg("node")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let _ = writeln!(
            proc.stdin.take().unwrap(),
            "{}",
            self.passwords[index].as_str()
        );
        proc
    }
    fn run(&self, idx: usize, args: &[&str], expected: bool) -> Value {
        let out = self.spawn(idx, args).wait_with_output().unwrap();
        // A child may handle credentials. Never include arguments or process
        // output in a panic, even for deliberately rejected test operations.
        assert_eq!(
            out.status.success(),
            expected,
            "Unexpected node exit status"
        );
        if expected {
            serde_json::from_slice(&out.stdout).unwrap()
        } else {
            Value::Null
        }
    }
    fn serve(&self, ids: &[usize], pin: &str) -> Servers {
        let mut servers = Servers(Vec::new());
        for &id in ids {
            servers
                .0
                .push(self.spawn(id, &["serve", &format!("seat-{id}"), pin]));
        }
        for child in &mut servers.0 {
            let output = child.stdout.take().unwrap();
            let (sender, receiver) = mpsc::channel();
            std::thread::spawn(move || {
                let mut line = String::new();
                let _ = BufReader::new(output).read_line(&mut line);
                let _ = sender.send(line);
            });
            let line = receiver.recv_timeout(Duration::from_secs(45)).unwrap();
            let row: Value = serde_json::from_str(&line).expect("server readiness");
            assert_eq!(row["ready"], true);
        }
        servers
    }
    fn rpc(&self, seat: u16, method: &str, params: Value) -> Value {
        let agent = ureq::Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(45)))
            .build()
            .new_agent();
        let request = json!({"jsonrpc":"2.0","id":1,"method":method,"params":params});
        let response = agent
            .post(format!("http://127.0.0.1:{}/rpc", self.port + seat + 9))
            .header("Content-Type", "application/json")
            .send(serde_json::to_vec(&request).unwrap())
            .unwrap()
            .body_mut()
            .with_config()
            .limit(4 * 1024 * 1024)
            .read_to_vec()
            .unwrap();
        let value: Value = serde_json::from_slice(&response).unwrap();
        assert!(value.get("error").is_none(), "Unexpected test RPC error");
        value["result"].clone()
    }
}

#[test]
fn admission_replays_each_vault_and_activates_only_after_handoff() {
    let t = Trial::start();
    let register = |dir: usize, id: usize| {
        t.run(
            dir,
            &[
                "register",
                &format!("seat-{dir}"),
                &id.to_string(),
                &format!("127.0.0.{dir}"),
            ],
            true,
        )
    };
    let treasury = t.run(0, &["register", "seat-0", "0", "127.0.0.1"], true);
    let account = register(6, 0);
    let address = account["treasury"].as_str().unwrap();
    let old = (1..=4).map(|id| register(id, id)).collect::<Vec<_>>();
    fs::write(t.root.join("voters"), serde_json::to_vec(&old).unwrap()).unwrap();
    let current = t.run(
        0,
        &[
            "assemble",
            "current",
            &t.port.to_string(),
            treasury["treasury"].as_str().unwrap(),
            "voters",
        ],
        true,
    );
    let pin = current["commitment"].as_str().unwrap();
    for id in 0..=4 {
        t.run(id, &["enroll", &format!("seat-{id}"), "current", pin], true);
    }
    let candidate = register(5, 4);
    fs::write(
        t.root.join("replacement"),
        serde_json::to_vec(&[candidate]).unwrap(),
    )
    .unwrap();
    let next = t.run(0, &["replace", "next", "current", pin, "replacement"], true);
    let target = next["commitment"].as_str().unwrap();
    t.run(5, &["enroll", "seat-5", "next", target], true);
    let pay = |nonce: &str| t.run(0, &["sign", "seat-0", pin, nonce, address, "101"], true);
    {
        let _cluster = t.serve(&[1, 2, 3, 4], pin);
        assert_eq!(t.rpc(1, "oth_submit", json!([[pay("1")]]))["height"], 1);
    }
    let motion = t.root.join("motion");
    fs::write(&motion, b"Rotate seat four under the pinned target").unwrap();
    fs::create_dir(t.root.join("reports")).unwrap();
    let create = |challenge: &str, ok: bool| {
        t.run(
            1,
            &[
                "admission-plan",
                "seat-1",
                pin,
                "next",
                target,
                challenge,
                "motion",
                "plan",
            ],
            ok,
        )
    };
    create(&"0".repeat(64), false);
    let plan = create(&secret(), true);
    let digest = plan["planSHA256"].as_str().unwrap();
    assert_eq!(plan["plan"]["height"], 1);
    let execute = |id: usize, op: &str, ok: bool| {
        let seat = format!("seat-{id}");
        let (dir, new) = if id == 5 {
            ("current", seat.as_str())
        } else {
            (seat.as_str(), "next")
        };
        t.run(
            id,
            &[
                op, dir, pin, new, target, "plan", digest, "motion", "reports",
            ],
            ok,
        )
    };
    // Even an independently re-pinned document fails if its timing, stake
    // or parent contradict local replay. Rejection cannot leave a report.
    for edit in [
        json!({"issuedAt":1,"expiresAt":86_400_001}),
        json!({"expiresAt":plan["plan"]["expiresAt"].as_u64().unwrap()+1}),
        json!({"activeWeights":[1,1,1,1]}),
        json!({"stateRoot":secret()}),
        json!({"extra":true}),
    ] {
        let mut changed = plan["plan"].clone();
        for (name, value) in edit.as_object().unwrap() {
            changed[name] = value.clone();
        }
        let encoded = serde_json::to_vec(&changed).unwrap();
        let altered_pin = HEXLOWER.encode(&Sha256::digest(&encoded));
        fs::write(t.root.join("altered"), encoded).unwrap();
        t.run(
            1,
            &[
                "endorse",
                "seat-1",
                pin,
                "next",
                target,
                "altered",
                &altered_pin,
                "motion",
                "reports",
            ],
            false,
        );
        assert!(!t.root.join("reports/endorse-1.json").exists());
    }
    // A fresh entrant cannot attest to a parent it has never replayed.
    execute(5, "accept-seat", false);
    let prior = t.run(1, &["snapshot", "seat-1", pin, "prior"], true);
    t.run(
        5,
        &[
            "bootstrap",
            "seat-5",
            target,
            "prior",
            prior["digest"].as_str().unwrap(),
        ],
        true,
    );
    let before = fs::read(t.root.join("seat-1/votes.oth")).unwrap();
    fs::write(&motion, b"A different motion").unwrap();
    execute(5, "accept-seat", false);
    fs::write(&motion, b"Rotate seat four under the pinned target").unwrap();
    execute(1, "endorse", true);
    execute(1, "endorse", false);
    execute(2, "endorse", true);
    execute(5, "accept-seat", true);
    execute(1, "governance", false);
    execute(3, "endorse", true);
    let acceptance = t.root.join("reports/accept-4.json");
    let original = fs::read(&acceptance).unwrap();
    fs::remove_file(&acceptance).unwrap();
    execute(1, "authorize-governed", false);
    for offset in [1, 3310] {
        let mut report: Value = serde_json::from_slice(&original).unwrap();
        let mut bytes = BASE64
            .decode(report["signature"].as_str().unwrap().as_bytes())
            .unwrap();
        bytes[offset] ^= 1;
        report["signature"] = json!(BASE64.encode(&bytes));
        fs::write(&acceptance, serde_json::to_vec(&report).unwrap()).unwrap();
        execute(1, "authorize-governed", false);
    }
    for change in [
        json!({"role":"incumbent"}),
        json!({"seat":2}),
        json!({"plan":secret()}),
        json!({"x":0}),
    ] {
        let mut row: Value = serde_json::from_slice(&original).unwrap();
        for (name, value) in change.as_object().unwrap() {
            row[name] = value.clone();
        }
        fs::write(&acceptance, serde_json::to_vec(&row).unwrap()).unwrap();
        execute(1, "governance", false);
    }
    fs::write(&acceptance, &original).unwrap();
    let tally = execute(1, "governance", true);
    assert_eq!(tally["authorized"], false);
    assert_eq!(tally["incumbents"], json!([1, 2, 3]));
    assert_eq!(tally["incoming"], json!([4]));
    assert_eq!(tally["tally"]["quorum"], 3);
    assert_eq!(tally["tally"]["current"]["signed"], 30_000_000_000u64);
    assert_eq!(tally["tally"]["projected"]["total"], 40_000_000_000u64);
    assert_eq!(before, fs::read(t.root.join("seat-1/votes.oth")).unwrap());
    execute(4, "authorize-governed", false);
    for i in 1..=3 {
        assert_eq!(execute(i, "authorize-governed", true)["authorized"], true);
    }
    execute(1, "authorize-governed", false);
    {
        let _cluster = t.serve(&[1, 2, 3, 4], pin);
        let result = t.rpc(2, "oth_handoff", json!([target]));
        assert_eq!(result["height"], 2);
        assert_eq!(result["votes"].as_array().unwrap().len(), 3);
        assert_eq!(result["handoff"]["commitment"], target);
    }
    assert_eq!(t.run(4, &["inspect", "seat-4", pin], true)["active"], false);
    let checkpoint = t.run(1, &["snapshot", "seat-1", pin, "post"], true);
    t.run(
        5,
        &[
            "bootstrap",
            "seat-5",
            target,
            "post",
            checkpoint["digest"].as_str().unwrap(),
        ],
        true,
    );
    for id in 1..=3 {
        t.run(
            id,
            &["adopt", &format!("seat-{id}"), pin, "next", target],
            true,
        );
    }
    {
        // The retired operator and original seat one are both offline.
        let _cluster = t.serve(&[2, 3, 5], target);
        let block = t.rpc(4, "oth_submit", json!([[pay("2")]]));
        assert_eq!(block["height"], 3);
        assert_eq!(block["votes"].as_array().unwrap().len(), 3);
        for id in [2, 3, 4] {
            let row = t.rpc(id, "oth_getAccount", json!([address]));
            assert_eq!(row["account"]["balance"], 202);
            assert_eq!(row["head"]["tip"], block["hash"]);
        }
    }
}
