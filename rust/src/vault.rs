//! Local operator key containers. No password, seed or decrypted object crosses the RPC boundary.
use crate::{
    HybridSigningKey, Result, execution, mesh, quorum_for, validator::Replica, verify::digest,
    wallet::key_from_seed,
};
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use argon2::{Algorithm, Argon2, Params, Version};
use data_encoding::BASE64;
use rand::{TryRng, rngs::SysRng};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{self, BufRead, IsTerminal, Read, Write},
    net::Ipv4Addr,
    path::Path,
};
use zeroize::Zeroizing;

const HEADER: &[u8] = b"OTH/SEAT/1\0";
pub(crate) const KEY_BYTES: usize = 104;
const MATERIAL: usize = KEY_BYTES + 32;

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Enrollment {
    pub genesis: Value,
    pub pin: String,
    pub first_port: u16,
    pub transport_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<Ipv4Addr>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub successors: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "std::ops::Not::not",
        deserialize_with = "execution::operator_checkins"
    )]
    pub operator_checkins: bool,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "execution::retained_ids"
    )]
    pub retained: Vec<u8>,
}
impl Enrollment {
    pub fn commitment(&self) -> Result<String> {
        digest("NATIVE-ENROLLMENT", &serde_json::to_value(self)?)
    }
    pub fn host(&self, id: u8) -> Ipv4Addr {
        self.hosts
            .get(usize::from(id.saturating_sub(1)))
            .copied()
            .unwrap_or(Ipv4Addr::LOCALHOST)
    }
    pub fn keys(&self) -> Result<Vec<String>> {
        if !self.successors.is_empty() {
            return Ok(self.successors.clone());
        }
        self.genesis_keys()
    }
    pub fn genesis_keys(&self) -> Result<Vec<String>> {
        Ok(serde_json::from_value(
            self.genesis["validatorKeys"].clone(),
        )?)
    }
    fn read_config(path: &Path) -> Result<Self> {
        let file = File::open(path)?;
        if file.metadata()?.len() > 65536 {
            return Err("Oversized committee".into());
        }
        Ok(serde_json::from_reader(file.take(65537))?)
    }
    pub fn load(dir: &Path, expected: &str) -> Result<Self> {
        if !crate::valid_hash(expected) {
            return Err("Invalid enrollment commitment".into());
        }
        let next = dir.join(format!("committee-{expected}.json"));
        let cfg = Self::read_config(&if next.try_exists()? {
            next
        } else {
            dir.join("committee.json")
        })?;
        if cfg.commitment()? != expected {
            return Err("Wrong enrollment commitment".into());
        }
        let keys = cfg.keys()?;
        crate::verify::validate_committee(&keys)?;
        let genesis_keys = cfg.genesis_keys()?;
        if keys.len() != genesis_keys.len()
            || (cfg.successors.is_empty() && cfg.operator_checkins)
            || (!cfg.retained.is_empty() && !cfg.operator_checkins)
            || (!cfg.retained.is_empty()
                && (cfg.successors.is_empty()
                    || cfg.retained.len() >= keys.len()
                    || cfg.retained.iter().any(|&id| usize::from(id) > keys.len())))
            || (!cfg.hosts.is_empty()
                && (cfg.hosts.len() != keys.len()
                    || cfg.hosts.iter().any(|ip| !private_endpoint(*ip))))
        {
            return Err("Invalid operator roster".into());
        }
        quorum_for(keys.len())?;
        validate_ports(cfg.first_port, keys.len())?;
        if cfg.transport_keys.len() != keys.len()
            || cfg.transport_keys.iter().collect::<BTreeSet<_>>().len() != keys.len()
        {
            return Err("Invalid transport enrollment".into());
        }
        for k in &cfg.transport_keys {
            let bytes = mesh::decode_pin(k)?;
            if bytes.len() != 44 || BASE64.encode(&bytes) != *k {
                return Err("Noncanonical transport key".into());
            }
        }
        let treasury = cfg.genesis["treasury"].as_str().ok_or("Missing treasury")?;
        if cfg.genesis != execution::genesis(treasury, &genesis_keys)? {
            return Err("Unexpected genesis allocation".into());
        }
        Replica::from_genesis(&cfg.pin, cfg.genesis.clone())?;
        Ok(cfg)
    }
    // Both the encrypted vault and the append-only journal stay bound to the
    // *original* enrollment throughout uninterrupted service. Never re-seal or
    // clone the signing key to install a later committee.
    pub fn identity_pin(&self, dir: &Path, id: u8) -> Result<String> {
        if !self.retained.contains(&id) {
            return self.commitment();
        }
        let original = Self::read_config(&dir.join("committee.json"))?;
        let i = usize::from(id.checked_sub(1).ok_or("Not a voter")?);
        if original.pin != self.pin
            || original.retained.contains(&id)
            || original.keys()?.get(i) != self.keys()?.get(i)
            || original.transport_keys.get(i) != self.transport_keys.get(i)
            || original.host(id) != self.host(id)
        {
            return Err("Original operator identity required".into());
        }
        original.commitment()
    }
    pub fn check_successor(&self, target: &Self) -> Result<()> {
        let previous = self.keys()?;
        if target.pin != self.pin
            || !target.operator_checkins
            || target.genesis != self.genesis
            || previous.len() != target.successors.len()
            || target.transport_keys.len() != previous.len()
            || target.retained.len() >= previous.len()
            || (!target.retained.is_empty() && target.first_port != self.first_port)
        {
            return Err("Wrong successor network, port or seat count".into());
        }
        for (i, key) in previous.iter().enumerate() {
            let id = (i + 1) as u8;
            if target.retained.contains(&id) {
                if target.successors[i] != *key
                    || target.host(id) != self.host(id)
                    || target.transport_keys[i] != self.transport_keys[i]
                {
                    return Err("Retained identity or endpoint changed".into());
                }
            } else if self.transport_keys.contains(&target.transport_keys[i])
                || previous.contains(&target.successors[i])
            {
                return Err("Replacement requires fresh signing and transport keys".into());
            }
        }
        Ok(())
    }
    pub fn adopt(
        &self,
        dir: &Path,
        target: &Self,
        id: u8,
        journal: &crate::journal::Journal,
    ) -> Result<Value> {
        self.check_successor(target)?;
        if !target.retained.contains(&id)
            || self.identity_pin(dir, id)? != target.identity_pin(dir, id)?
            || !journal.active(target)?
            || journal.pending().is_some()
            || journal.permit().is_some()
        {
            return Err("Adoption requires a retained seat and the certified handoff".into());
        }
        let pin = target.commitment()?;
        create(
            &dir.join(format!("committee-{pin}.json")),
            &serde_json::to_vec(target)?,
        )?;
        Ok(json!({"seat":id,"commitment":pin,"head":journal.progress()?}))
    }
    pub fn peer(&self, id: u8) -> u16 {
        self.first_port + u16::from(id) - 1
    }
    pub fn api(&self, id: u8) -> u16 {
        self.peer(id) + 10
    }
}

fn validate_ports(port: u16, count: usize) -> Result<()> {
    if port < 1024 || usize::from(port) + 10 + count > 65536 {
        return Err("Invalid loopback port range".into());
    }
    Ok(())
}
pub(crate) fn read_password() -> Result<Zeroizing<Vec<u8>>> {
    if io::stdin().is_terminal() {
        return Err(
            "Pipe a fresh passphrase from a trusted secret manager via standard input".into(),
        );
    }
    let mut secret = Zeroizing::new(Vec::with_capacity(1026));
    io::stdin()
        .lock()
        .take(1026)
        .read_until(b'\n', &mut secret)?;
    if secret.ends_with(b"\n") {
        secret.pop();
    }
    if secret.ends_with(b"\r") {
        secret.pop();
    }
    if !(20..=1024).contains(&secret.len()) || secret.contains(&0) {
        return Err("Require 20 to 1024 passphrase bytes".into());
    }
    Ok(secret)
}

fn cipher(pass: &[u8], salt: &[u8]) -> Result<Aes256Gcm> {
    let mut key = Zeroizing::new([0u8; 32]);
    let params =
        Params::new(65536, 3, 1, Some(key.len())).map_err(|_| "Invalid password parameters")?;
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(pass, salt, key.as_mut())
        .map_err(|_| "Vault derivation failed")?;
    Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| "Vault key unavailable".into())
}
fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>> {
    let mut b = Zeroizing::new([0; N]);
    SysRng
        .try_fill_bytes(b.as_mut())
        .map_err(|_| "System entropy unavailable")?;
    Ok(b)
}
pub(crate) fn create(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut f = options.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}
fn directory(path: &Path) -> Result<()> {
    let builder = fs::DirBuilder::new();
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::DirBuilderExt;
        let mut b = builder;
        b.mode(0o700);
        b
    };
    builder.create(path)?;
    Ok(())
}
fn seal(data: &[u8], pass: &[u8], seat: u8, commitment: &str) -> Result<Vec<u8>> {
    let salt = random::<16>()?;
    let iv = random::<12>()?;
    let aad = format!("OTH/VAULT/1/{commitment}/{seat}");
    let encrypted = cipher(pass, salt.as_ref())?
        .encrypt(
            Nonce::from_slice(iv.as_ref()),
            Payload {
                msg: data,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| "Vault sealing failed")?;
    Ok([HEADER, &[seat], salt.as_ref(), iv.as_ref(), &encrypted].concat())
}
pub(crate) struct Identity {
    pub id: u8,
    pub signer: HybridSigningKey,
    pub transport: Zeroizing<[u8; 32]>,
}
pub(crate) fn open(dir: &Path, cfg: &Enrollment, pass: &[u8]) -> Result<Identity> {
    let mut raw = Vec::new();
    File::open(dir.join("identity.oth"))?
        .take(512)
        .read_to_end(&mut raw)?;
    if raw.len() != HEADER.len() + 1 + 16 + 12 + MATERIAL + 16 || !raw.starts_with(HEADER) {
        return Err("Invalid identity header".into());
    }
    let b = &raw[HEADER.len()..];
    let seat = b[0];
    if usize::from(seat) > cfg.transport_keys.len() {
        return Err("Invalid validator seat".into());
    }
    let aad = format!("OTH/VAULT/1/{}/{seat}", cfg.identity_pin(dir, seat)?);
    let key = Zeroizing::new(
        cipher(pass, &b[1..17])?
            .decrypt(
                Nonce::from_slice(&b[17..29]),
                Payload {
                    msg: &b[29..],
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| "Cannot unlock identity")?,
    );
    let signer = key_from_seed(&key[..KEY_BYTES])?;
    let mut transport = Zeroizing::new([0u8; 32]);
    transport.copy_from_slice(&key[KEY_BYTES..]);
    if seat == 0 {
        if cfg.genesis["treasury"] != signer.address()? {
            return Err("Wrong treasury".into());
        }
    } else {
        let index = usize::from(seat) - 1;
        if cfg.keys()?[index] != BASE64.encode(&signer.public_key())
            || mesh::transport_public_key(&transport)? != cfg.transport_keys[index]
        {
            return Err("Identity mismatch".into());
        }
    }
    Ok(Identity {
        id: seat,
        signer,
        transport,
    })
}

/// Creates an isolated development committee, not a public enrollment ceremony.
pub(crate) fn init(dir: &Path, count: usize, base: u16, pass: &[u8]) -> Result<Value> {
    quorum_for(count)?;
    validate_ports(base, count)?;
    let mut material = Vec::new();
    let mut public = Vec::new();
    let mut transports = Vec::new();
    let treasury = random::<MATERIAL>()?;
    let account = key_from_seed(&treasury[..KEY_BYTES])?.address()?;
    material.push(treasury);
    for _ in 0..count {
        let bytes = random::<MATERIAL>()?;
        let signer = key_from_seed(&bytes[..KEY_BYTES])?;
        public.push(BASE64.encode(&signer.public_key()));
        transports.push(mesh::transport_public_key(
            (&bytes[KEY_BYTES..]).try_into()?,
        )?);
        material.push(bytes);
    }
    let genesis = execution::genesis(&account, &public)?;
    let pin = digest(
        "GENESIS",
        &json!({"keys":public,"block":{"height":0,"timestamp":0,"prevHash":"0".repeat(64),"txs":[],"stateRoot":execution::state_root(&genesis)?}}),
    )?;
    Replica::from_genesis(&pin, genesis.clone())?;
    let roster = Enrollment {
        genesis,
        pin,
        first_port: base,
        transport_keys: transports,
        hosts: vec![],
        successors: vec![],
        operator_checkins: false,
        retained: vec![],
    };
    let commitment = roster.commitment()?;
    let config = serde_json::to_vec(&roster)?;
    directory(dir)?;
    for (seat, bytes) in material.into_iter().enumerate() {
        let name = if seat == 0 {
            "treasury".to_owned()
        } else {
            format!("seat-{seat}")
        };
        let path = dir.join(name);
        directory(&path)?;
        create(
            &path.join("identity.oth"),
            &seal(bytes.as_ref(), pass, seat as u8, &commitment)?,
        )?;
        create(&path.join("committee.json"), &config)?;
        if seat != 0 {
            crate::journal::initialize(&path, seat as u8, &commitment)?;
        }
    }
    create(&dir.join("committee.json"), &config)?;
    Ok(
        json!({"commitment":commitment,"genesis":roster.pin,"treasury":account,"network":roster.genesis["network"],"seats":count,"peerPort":base,"rpcPort":base+10}),
    )
}

pub(crate) fn private_endpoint(ip: Ipv4Addr) -> bool {
    (ip.is_private() || ip.is_loopback()) && !matches!(ip.octets()[3], 0 | 255)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    id: u8,
    ip: Ipv4Addr,
    key: String,
    transport: String,
    proof: String,
}
impl Registration {
    fn message(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&(
            "OTH/operator/enroll/18",
            self.id,
            self.ip,
            &self.key,
            &self.transport,
        ))?)
    }
    fn check(&self, id: u8) -> Result<()> {
        if self.id != id
            || !private_endpoint(self.ip)
            || self.key.len() != 2668
            || self.proof.len() != 51968
        {
            return Err("Bad registration order, IP or key size".into());
        }
        mesh::decode_pin(&self.transport)?;
        let key = BASE64.decode(self.key.as_bytes())?;
        let proof = BASE64.decode(self.proof.as_bytes())?;
        if key.first() != Some(&4) || BASE64.encode(&proof) != self.proof {
            return Err("Registration requires Suite 04".into());
        }
        crate::verify::verify_envelope(&key, &self.message()?, &proof)
    }
}

/// Generate a local key. Only the public registration leaves the operator.
pub(crate) fn register(dir: &Path, id: u8, ip: Ipv4Addr, pass: &[u8]) -> Result<Value> {
    if id > 7 || !private_endpoint(ip) {
        return Err("Use a private IPv4 address and seat 0..7".into());
    }
    let data = random::<MATERIAL>()?;
    let signer = key_from_seed(&data[..KEY_BYTES])?;
    let public = if id == 0 {
        json!({"treasury":signer.address()?})
    } else {
        let mut r = Registration {
            id,
            ip,
            key: BASE64.encode(&signer.public_key()),
            transport: mesh::transport_public_key((&data[KEY_BYTES..]).try_into()?)?,
            proof: String::new(),
        };
        r.proof = BASE64.encode(&signer.sign_envelope(&r.message()?)?);
        r.check(id)?;
        serde_json::to_value(&r)?
    };
    let pin = digest("OPERATOR-REGISTRATION", &public)?;
    directory(dir)?;
    create(
        &dir.join("enrollment.oth"),
        &seal(data.as_ref(), pass, id, &pin)?,
    )?;
    create(
        &dir.join("registration.json"),
        &serde_json::to_vec(&public)?,
    )?;
    Ok(public)
}

fn registrations(list: &Path) -> Result<Vec<Registration>> {
    let file = File::open(list)?;
    if file.metadata()?.len() > 512 * 1024 {
        return Err("Oversized registrations".into());
    }
    Ok(serde_json::from_reader(file.take(512 * 1024 + 1))?)
}

/// A sparse update contains only the fresh registrations. Copy untouched
/// seats exclusively from the independently pinned roster, never the manifest.
pub(crate) fn replace(dir: &Path, old: &Enrollment, list: &Path) -> Result<Value> {
    let entries = registrations(list)?;
    let n = old.transport_keys.len();
    if entries.is_empty() || entries.len() >= n {
        return Err("Select at least one but fewer than all seats".into());
    }
    let mut target = old.clone();
    target.operator_checkins = true;
    target.successors = old.keys()?;
    target.hosts = (1..=n as u8).map(|id| old.host(id)).collect();
    target.retained = (1..=n as u8).collect();
    let mut previous = 0;
    for entry in entries {
        if entry.id <= previous || usize::from(entry.id) > n {
            return Err("Use distinct, ascending replacement IDs within this roster".into());
        }
        entry.check(entry.id)?;
        previous = entry.id;
        let i = usize::from(entry.id) - 1;
        target.successors[i] = entry.key;
        target.transport_keys[i] = entry.transport;
        target.hosts[i] = entry.ip;
        target.retained.retain(|&seat| seat != entry.id);
    }
    old.check_successor(&target)?;
    write_roster(dir, &target)
}

pub(crate) fn assemble(
    dir: &Path,
    base: u16,
    treasury: &str,
    list: &Path,
    prior: Option<&Enrollment>,
) -> Result<Value> {
    let entries = registrations(list)?;
    quorum_for(entries.len())?;
    validate_ports(base, entries.len())?;
    let mut transport_keys = Vec::new();
    let mut public = Vec::new();
    let mut hosts = Vec::new();
    for (i, entry) in entries.into_iter().enumerate() {
        entry.check((i + 1) as u8)?;
        hosts.push(entry.ip);
        transport_keys.push(entry.transport);
        public.push(entry.key);
    }
    let (genesis, pin, successors) = if let Some(cfg) = prior {
        (cfg.genesis.clone(), cfg.pin.clone(), public)
    } else {
        let genesis = execution::genesis(treasury, &public)?;
        let pin = digest(
            "GENESIS",
            &json!({"keys":public,"block":{"height":0,"timestamp":0,
            "prevHash":"0".repeat(64),"txs":[],"stateRoot":execution::state_root(&genesis)?}}),
        )?;
        (genesis, pin, vec![])
    };
    let roster = Enrollment {
        genesis,
        pin,
        first_port: base,
        transport_keys,
        hosts,
        operator_checkins: prior.is_some(),
        successors,
        retained: vec![],
    };
    if let Some(old) = prior {
        old.check_successor(&roster)?;
    }
    write_roster(dir, &roster)
}
fn write_roster(dir: &Path, roster: &Enrollment) -> Result<Value> {
    crate::verify::validate_committee(&roster.keys()?)?;
    let commitment = roster.commitment()?;
    directory(dir)?;
    create(&dir.join("committee.json"), &serde_json::to_vec(&roster)?)?;
    Enrollment::load(dir, &commitment)?;
    Ok(
        json!({"commitment":commitment,"genesis":roster.pin,"network":roster.genesis["network"],
        "seats":roster.transport_keys.len(),"retained":roster.retained,"successor":!roster.successors.is_empty()}),
    )
}

pub(crate) fn enroll(dir: &Path, cfg: &Enrollment, pass: &[u8]) -> Result<Value> {
    let public: Value =
        serde_json::from_reader(File::open(dir.join("registration.json"))?.take(65536))?;
    let registration = digest("OPERATOR-REGISTRATION", &public)?;
    let mut raw = Vec::new();
    File::open(dir.join("enrollment.oth"))?
        .take(512)
        .read_to_end(&mut raw)?;
    if raw.len() != HEADER.len() + 1 + 16 + 12 + MATERIAL + 16 || !raw.starts_with(HEADER) {
        return Err("Invalid enrollment".into());
    }
    let b = &raw[HEADER.len()..];
    let seat = b[0];
    if cfg.retained.contains(&seat) {
        return Err("Retained seats must adopt in their existing journal".into());
    }
    let aad = format!("OTH/VAULT/1/{registration}/{seat}");
    let data = Zeroizing::new(
        cipher(pass, &b[1..17])?
            .decrypt(
                Nonce::from_slice(&b[17..29]),
                Payload {
                    msg: &b[29..],
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| "Cannot open registration")?,
    );
    let signer = key_from_seed(&data[..KEY_BYTES])?;
    if seat == 0 {
        if cfg.genesis["treasury"] != signer.address()? || !cfg.successors.is_empty() {
            return Err("Wrong treasury".into());
        }
    } else {
        let entry: Registration = serde_json::from_value(public)?;
        entry.check(seat)?;
        let i = usize::from(seat) - 1;
        if cfg.keys()?.get(i) != Some(&entry.key)
            || cfg.transport_keys.get(i) != Some(&entry.transport)
            || cfg.host(seat) != entry.ip
            || BASE64.encode(&signer.public_key()) != entry.key
            || mesh::transport_public_key((&data[KEY_BYTES..]).try_into()?)? != entry.transport
        {
            return Err("Local registration does not match target enrollment".into());
        }
    }
    let pin = cfg.commitment()?;
    let sealed = seal(&data, pass, seat, &pin)?;
    create(&dir.join("identity.oth"), &sealed)?;
    create(&dir.join("committee.json"), &serde_json::to_vec(cfg)?)?;
    if seat > 0 {
        crate::journal::initialize(dir, seat, &pin)?
    }
    std::fs::remove_file(dir.join("enrollment.oth"))?;
    Ok(json!({"commitment":pin,"genesis":cfg.pin,"seat":seat}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn peer_registration_rejects_public_wildcard_multicast_and_link_local() {
        for ip in [
            "0.0.0.0",
            "203.0.113.12",
            "169.254.169.254",
            "224.0.0.1",
            "100.64.0.2",
            "172.32.1.1",
            "192.168.1.255",
        ] {
            assert!(!private_endpoint(ip.parse().unwrap()));
        }
        for ip in ["127.0.0.1", "10.0.1.2", "192.168.3.7", "172.28.0.4"] {
            assert!(private_endpoint(ip.parse().unwrap()));
        }
    }
}
