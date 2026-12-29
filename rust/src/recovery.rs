//! Fault tests for authenticated reservation recovery. All identities and
//! transport keys are fresh and only loopback sockets are used.
use super::*;
use rand::{TryRng, rngs::SysRng};
use std::{
    fs,
    net::Ipv4Addr,
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use zeroize::Zeroizing;

struct Temp(PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        // Remove only the explicitly created files, even on assertion failures.
        for id in 1..=4 {
            let dir = self.0.join(id.to_string());
            let _ = fs::remove_file(dir.join("votes.oth"));
            let _ = fs::remove_dir(dir);
        }
        let _ = fs::remove_dir(&self.0);
    }
}
fn bind() -> Result<(u16, Vec<TcpListener>)> {
    for _ in 0..48 {
        let mut bytes = [0; 2];
        SysRng.try_fill_bytes(&mut bytes)?;
        let base = u16::from_le_bytes(bytes) % 20_000 + 20_000;
        if let Ok(set) = (0..4)
            .map(|n| TcpListener::bind((Ipv4Addr::LOCALHOST, base + n)))
            .collect::<std::io::Result<Vec<_>>>()
        {
            return Ok((base, set));
        }
    }
    Err("No local four-seat range".into())
}
struct Servers {
    end: Arc<AtomicBool>,
    readers: Vec<thread::JoinHandle<()>>,
}
impl Drop for Servers {
    fn drop(&mut self) {
        self.end.store(true, Ordering::Release);
        for reader in self.readers.drain(..) {
            let _ = reader.join();
        }
    }
}
fn listen(nodes: &[Arc<Seat>], sockets: Vec<TcpListener>) -> Result<Servers> {
    let mut servers = Servers {
        end: Arc::new(AtomicBool::new(false)),
        readers: vec![],
    };
    for (node, socket) in nodes.iter().zip(sockets) {
        let service = node.clone();
        let stop = servers.end.clone();
        socket.set_nonblocking(true)?;
        servers.readers.push(thread::spawn(move || {
            let mut workers = vec![];
            while !stop.load(Ordering::Acquire) {
                if let Ok((socket, _)) = socket.accept() {
                    let service = service.clone();
                    let worker = thread::Builder::new()
                        .stack_size(8 << 20)
                        .spawn(move || {
                            let _ = service.serve_peer(socket);
                        })
                        .unwrap();
                    workers.push(worker);
                } else {
                    thread::sleep(Duration::from_millis(3));
                }
            }
            for worker in workers {
                worker.join().unwrap()
            }
        }));
    }
    Ok(servers)
}
fn locked(n: &Seat, leader: u8, p: &Value) -> Result<()> {
    let timestamp = p["timestamp"].as_u64().unwrap();
    n.chain()?
        .vote(&n.signer, leader, &[1, 2, 3, 4], &[], p, timestamp)?;
    Ok(())
}

#[test]
fn stale_minority_and_split_votes_recover_without_resigning_other_blocks() -> Result<()> {
    let mut nonce = [0; 16];
    SysRng.try_fill_bytes(&mut nonce)?;
    let scratch = std::env::temp_dir().join(format!(
        "oth-recovery-{}",
        data_encoding::HEXLOWER.encode(&nonce)
    ));
    fs::create_dir(&scratch)?;
    let tmp = Temp(scratch);
    let (first_port, listeners) = bind()?;
    let owner = HybridSigningKey::generate()?;
    let mut signers = vec![];
    let mut seeds = vec![];
    let mut keys = vec![];
    let mut transport_keys = vec![];
    for _ in 0..4 {
        let signer = Arc::new(HybridSigningKey::generate()?);
        let mut seed = Zeroizing::new([0u8; 32]);
        SysRng.try_fill_bytes(seed.as_mut())?;
        keys.push(BASE64.encode(&signer.public_key()));
        transport_keys.push(crate::mesh::transport_public_key(&seed)?);
        seeds.push(seed);
        signers.push(signer);
    }
    let genesis = execution::genesis(&owner.address()?, &keys)?;
    let pin = digest(
        "GENESIS",
        &json!({"keys":keys,"block":{"height":0,"timestamp":0,
        "prevHash":"0".repeat(64),"txs":[],"stateRoot":execution::state_root(&genesis)?}}),
    )?;
    let cfg = Enrollment {
        genesis,
        pin,
        first_port,
        transport_keys,
        hosts: vec![],
        successors: vec![],
    };
    let pin = cfg.commitment()?;
    let mut nodes = vec![];
    for (i, signer) in signers.into_iter().enumerate() {
        let id = (i + 1) as u8;
        let path = tmp.0.join(id.to_string());
        fs::create_dir(&path)?;
        crate::journal::initialize(&path, id, &pin)?;
        let chain = Mutex::new(Journal::open(&path, id, &cfg)?);
        let mesh = Mesh::new(
            &pin,
            id,
            &keys,
            signer.clone(),
            &seeds[i],
            &cfg.transport_keys,
        )?;
        nodes.push(Arc::new(Seat {
            cfg: cfg.clone(),
            id,
            signer,
            mesh,
            chain,
            round: Mutex::new(()),
        }));
    }
    let services = listen(&nodes, listeners)?;
    let get = |id: u8| &nodes[usize::from(id - 1)];
    let to = get(1).signer.address()?;
    let propose = |head: &Progress, amount: u64, time: u64| -> Result<Value> {
        let height = head.height + 1;
        let tx = owner.sign_transfer(&head.network, height, &to, amount, "")?;
        let n = get(head.leader_order[0]);
        let next = execution::apply_block(
            n.chain()?.reader()?.state(),
            std::slice::from_ref(&tx),
            height,
            time,
        )?;
        let mut p = json!({"height":height,"timestamp":time,"prevHash":head.tip,"txs":[tx],
            "stateRoot":execution::state_root(&next)?});
        p["hash"] = json!(digest("BLOCK", &p)?);
        Ok(p)
    };
    let h = get(1).chain()?.progress()?;
    let leader = h.leader_order[0];
    let stale = propose(&h, 1, now()? - 60_000)?;
    locked(get(leader), leader, &stale)?;
    let recovered = get(leader).consensus(vec![], false, None)?;
    assert_ne!(recovered["hash"], stale["hash"]);
    assert_eq!(recovered["txs"], stale["txs"]);
    let excludes = |receipt: &Value, id: u8| {
        receipt["votes"]
            .as_array()
            .unwrap()
            .iter()
            .all(|v| v["id"] != id)
    };
    assert!(excludes(&recovered, leader));

    // A leader signed a different valid candidate from its followers. It can
    // relay the quorum-supported receipt but may not contribute a new vote.
    let head = get(1).chain()?.progress()?;
    let order = &head.leader_order;
    let time = now()?;
    let a = propose(&head, 2, time)?;
    let b = propose(&head, 3, time)?;
    locked(get(order[0]), order[0], &a)?;
    for &id in &order[1..3] {
        locked(get(id), order[0], &b)?;
    }
    let recovered = get(order[0]).consensus(vec![], false, None)?;
    assert_eq!(recovered["hash"], b["hash"]);
    assert!(excludes(&recovered, order[0]));

    // If neither digest can reach quorum, fail closed. Replaying a journal
    // must preserve the exact original reservation on every seat.
    let head = get(1).chain()?.progress()?;
    let order = &head.leader_order;
    let time = now()?;
    let x = propose(&head, 4, time)?;
    let y = propose(&head, 5, time)?;
    for (i, &id) in order.iter().enumerate() {
        locked(get(id), order[0], if i < 2 { &x } else { &y })?;
    }
    assert!(get(order[0]).consensus(vec![], false, None).is_err());
    drop(services);
    drop(nodes);
    for (i, id) in order.iter().enumerate() {
        let journal = Journal::open(&tmp.0.join(id.to_string()), *id, &cfg)?;
        assert_eq!(journal.progress()?.height, 2);
        assert_eq!(journal.pending(), Some(if i < 2 { &x } else { &y }));
    }
    Ok(())
}
