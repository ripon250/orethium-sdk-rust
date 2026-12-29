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
        for id in 1..=7 {
            let dir = self.0.join(id.to_string());
            let _ = fs::remove_file(dir.join("votes.oth"));
            let _ = fs::remove_dir(dir);
        }
        let _ = fs::remove_dir(&self.0);
    }
}
fn bind(count: usize) -> Result<(u16, Vec<TcpListener>)> {
    for _ in 0..48 {
        let mut bytes = [0; 2];
        SysRng.try_fill_bytes(&mut bytes)?;
        let base = u16::from_le_bytes(bytes) % 20_000 + 20_000;
        if let Ok(set) = (0..count as u16)
            .map(|n| TcpListener::bind((Ipv4Addr::LOCALHOST, base + n)))
            .collect::<std::io::Result<Vec<_>>>()
        {
            return Ok((base, set));
        }
    }
    Err("No local seat range".into())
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
    let eligible: Vec<u8> = (1..=n.cfg.transport_keys.len() as u8).collect();
    n.chain()?
        .vote(&n.signer, leader, &eligible, &[], p, timestamp)?;
    Ok(())
}

#[test]
fn stale_minority_and_split_votes_recover_without_resigning_other_blocks() -> Result<()> {
    exercise_recovery(4)
}

#[test]
fn seven_seats_recover_with_five_votes_and_halt_on_four_three_split() -> Result<()> {
    exercise_recovery(7)
}

fn exercise_recovery(count: usize) -> Result<()> {
    let mut nonce = [0; 16];
    SysRng.try_fill_bytes(&mut nonce)?;
    let scratch = std::env::temp_dir().join(format!(
        "oth-recovery-{}",
        data_encoding::HEXLOWER.encode(&nonce)
    ));
    fs::create_dir(&scratch)?;
    let tmp = Temp(scratch);
    let (first_port, listeners) = bind(count)?;
    let owner = HybridSigningKey::generate()?;
    let mut signers = vec![];
    let mut seeds = vec![];
    let mut keys = vec![];
    let mut transport_keys = vec![];
    for _ in 0..count {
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
        operator_checkins: false,
        retained: vec![],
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
    let quorum = usize::from(quorum_for(count)?);
    let minority = count - quorum;
    for &id in &order[..minority] {
        locked(get(id), order[0], &a)?;
    }
    for &id in &order[minority..quorum] {
        locked(get(id), order[0], &b)?;
    }
    let report = get(order[0]).peer_health()?;
    assert_eq!(report["reservationCandidates"].as_array().unwrap().len(), 1);
    assert_eq!(report["reservationCandidates"][0]["hash"], b["hash"]);
    let recovered = get(order[0]).consensus(vec![], false, None)?;
    assert_eq!(recovered["hash"], b["hash"]);
    assert_eq!(recovered["votes"].as_array().unwrap().len(), quorum);
    for &id in &order[..minority] {
        assert!(excludes(&recovered, id));
    }

    // A conflicting minority permit does not allow this proposer to sign an
    // ordinary batch. A matching majority can still finish its own proposal.
    let head = get(1).chain()?.progress()?;
    let order = &head.leader_order;
    let mut target = cfg.clone();
    target.operator_checkins = true;
    target.successors = cfg.keys()?;
    target.successors[0] = BASE64.encode(&HybridSigningKey::generate()?.public_key());
    let mut transport = Zeroizing::new([0; 32]);
    SysRng.try_fill_bytes(transport.as_mut())?;
    target.transport_keys[0] = crate::mesh::transport_public_key(&transport)?;
    target.retained = (2..=count as u8).collect();
    for &id in &order[..minority] {
        get(id).chain()?.authorize(&cfg, &get(id).signer, &target)?;
    }
    let ordinary = propose(&head, 6, now()?)?;
    locked(get(order[minority]), order[0], &ordinary)?;
    let leader = get(order[0]);
    let report = leader.peer_health()?;
    assert_eq!(report["availableForNewBatch"], quorum - 1);
    assert!(
        leader
            .consensus(vec![], false, Some(target.commitment()?))
            .is_err()
    );
    for &id in &order[..minority] {
        assert!(get(id).chain()?.permit().is_some());
    }
    let recovered = leader.consensus(vec![], false, None)?;
    assert_eq!(recovered["hash"], ordinary["hash"]);
    assert_eq!(recovered["votes"].as_array().unwrap().len(), quorum);
    for &id in &order[..minority] {
        assert!(excludes(&recovered, id));
    }

    // If neither digest can reach quorum, fail closed. Replaying a journal
    // must preserve the exact original reservation on every seat.
    let head = get(1).chain()?.progress()?;
    let order = &head.leader_order;
    let time = now()?;
    let x = propose(&head, 4, time)?;
    let y = propose(&head, 5, time)?;
    for (i, &id) in order.iter().enumerate() {
        locked(get(id), order[0], if i < quorum - 1 { &x } else { &y })?;
    }
    assert!(get(order[0]).consensus(vec![], false, None).is_err());
    let report = get(order[0]).peer_health()?;
    assert_eq!(report["availableForNewBatch"], 0);
    assert_eq!(report["reservationCandidates"], json!([]));
    drop(services);
    drop(nodes);
    for (i, id) in order.iter().enumerate() {
        let journal = Journal::open(&tmp.0.join(id.to_string()), *id, &cfg)?;
        assert_eq!(journal.progress()?.height, 3);
        assert_eq!(
            journal.pending(),
            Some(if i < quorum - 1 { &x } else { &y })
        );
    }
    Ok(())
}
