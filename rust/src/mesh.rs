//! Local validator links. TLS 1.3 carries one strictly pinned RFC 7250 identity
//! per seat. Both ends must then prove Suite 04 possession on this exact TLS
//! connection before either receives a Channel. No transport key can cast a vote.

use crate::{HybridSigningKey, Result, valid_hash, verify};
use data_encoding::BASE64;
use ed25519_dalek::{
    Signer as _, SigningKey, VerifyingKey,
    pkcs8::{DecodePublicKey, EncodePublicKey},
};
use rustls::{
    CertificateError, CipherSuite, ClientConfig, ClientConnection, CommonState,
    DigitallySignedStruct, DistinguishedName, Error as TlsError, NamedGroup, ProtocolVersion,
    ServerConfig, ServerConnection, SignatureAlgorithm, SignatureScheme, StreamOwned,
    client::{
        AlwaysResolvesClientRawPublicKeys, Resumption,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::{CryptoProvider, WebPkiSupportedAlgorithms, verify_tls13_signature_with_raw_key},
    pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime},
    server::{
        AlwaysResolvesServerRawPublicKeys, NoServerSessionStorage,
        danger::{ClientCertVerified, ClientCertVerifier},
    },
    sign::{self, CertifiedKey},
    version::TLS13,
};
use serde_json::Value;
use sha3::{Digest, Sha3_256};
use std::{
    collections::BTreeSet,
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream},
    sync::Arc,
    time::{Duration, Instant},
};

const PROTOCOL: &[u8] = b"orethium-devnet/17";
const HOST: &str = "validator.orethium.invalid";
const KX: NamedGroup = NamedGroup::X25519MLKEM768;
const SUITE: CipherSuite = CipherSuite::TLS13_AES_256_GCM_SHA384;
const FRAME_LIMIT: usize = 5 * 1024 * 1024;
const AUTH_BYTES: usize = 38_974;
const AUTH_DEADLINE: Duration = Duration::from_secs(10);
const IO_DEADLINE: Duration = Duration::from_secs(15);
// Loopback gets a short timeout. A dead Windows listener can otherwise
// consume several seconds per priority probe before a replacement can vote.
const CONNECT_LIMIT: Duration = Duration::from_millis(350);

/// Public DER SubjectPublicKeyInfo for a separate vault-generated TLS key.
pub fn transport_public_key(seed: &[u8; 32]) -> Result<String> {
    let key = SigningKey::from_bytes(seed);
    Ok(BASE64.encode(key.verifying_key().to_public_key_der()?.as_bytes()))
}

pub(crate) fn decode_pin(text: &str) -> Result<Vec<u8>> {
    if text.len() != 60 {
        return Err("Invalid transport public key length".into());
    }
    let bytes = BASE64.decode(text.as_bytes())?;
    let key = VerifyingKey::from_public_key_der(&bytes)?;
    if key.is_weak() || BASE64.encode(key.to_public_key_der()?.as_bytes()) != text {
        return Err("Expected a canonical Ed25519 transport identity".into());
    }
    Ok(bytes)
}

/// Delegate CertificateVerify to Dalek directly. Keep the zeroizing key behind
/// an Arc instead of serializing a second private copy into a PKCS#8 buffer.
#[derive(Clone)]
struct TlsSigner(Arc<SigningKey>);

impl std::fmt::Debug for TlsSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TLS transport signer")
    }
}

impl sign::SigningKey for TlsSigner {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn sign::Signer>> {
        offered
            .contains(&SignatureScheme::ED25519)
            .then(|| Box::new(self.clone()) as Box<dyn sign::Signer>)
    }
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ED25519
    }
}

impl sign::Signer for TlsSigner {
    fn sign(&self, message: &[u8]) -> std::result::Result<Vec<u8>, TlsError> {
        self.0
            .try_sign(message)
            .map(|signature| signature.to_bytes().to_vec())
            .map_err(|_| TlsError::General("TLS transport signing failed".into()))
    }
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

/// A raw public key has no issuer, hostname or X.509 validity period. Trust
/// comes from the exact enrollment and proof of possession. Check the pin and
/// use rustls/webpki to verify CertificateVerify separately in both directions.
#[derive(Debug)]
struct Pins {
    allowed: Vec<Vec<u8>>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl Pins {
    fn require(
        &self,
        key: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
    ) -> std::result::Result<(), TlsError> {
        if !chain.is_empty() || !self.allowed.iter().any(|p| p.as_slice() == key.as_ref()) {
            return Err(TlsError::InvalidCertificate(
                CertificateError::UnknownIssuer,
            ));
        }
        Ok(())
    }

    fn signature(
        &self,
        message: &[u8],
        key: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        self.require(key, &[])?;
        if signature.scheme != SignatureScheme::ED25519 {
            return Err(TlsError::InvalidCertificate(CertificateError::BadSignature));
        }
        verify_tls13_signature_with_raw_key(
            message,
            &SubjectPublicKeyInfoDer::from(key.as_ref()),
            signature,
            &self.algorithms,
        )
    }
}

macro_rules! require_tls13 {
    () => {
        fn requires_raw_public_keys(&self) -> bool {
            true
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![SignatureScheme::ED25519]
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
            Err(TlsError::General("TLS 1.3 required".into()))
        }
        fn verify_tls13_signature(
            &self,
            message: &[u8],
            key: &CertificateDer<'_>,
            signature: &DigitallySignedStruct,
        ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
            self.signature(message, key, signature)
        }
    };
}

impl ServerCertVerifier for Pins {
    require_tls13!();

    fn verify_server_cert(
        &self,
        key: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        _: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        if name.to_str() != HOST || !ocsp.is_empty() {
            return Err(TlsError::InvalidCertificate(CertificateError::BadEncoding));
        }
        self.require(key, chain)?;
        Ok(ServerCertVerified::assertion())
    }
}

impl ClientCertVerifier for Pins {
    require_tls13!();

    fn client_auth_mandatory(&self) -> bool {
        true
    }
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        key: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> std::result::Result<ClientCertVerified, TlsError> {
        self.require(key, chain)?;
        Ok(ClientCertVerified::assertion())
    }
}

/// Absolute deadlines apply across all fragments of a handshake or frame.
/// A peer sending one byte per timeout cannot reserve a worker indefinitely.
struct Deadline {
    stream: TcpStream,
    end: Instant,
}

impl Deadline {
    fn new(stream: TcpStream) -> Result<Self> {
        for addr in [stream.peer_addr()?, stream.local_addr()?] {
            if !matches!(addr.ip(),IpAddr::V4(ip) if crate::vault::private_endpoint(ip)) {
                return Err("Native Devnet requires enrolled private IPv4 links".into());
            }
        }
        stream.set_nonblocking(false)?;
        stream.set_nodelay(true)?;
        Ok(Self {
            stream,
            end: Instant::now() + AUTH_DEADLINE,
        })
    }

    fn remaining(&self) -> io::Result<Duration> {
        self.end
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| io::ErrorKind::TimedOut.into())
    }
}

impl Read for Deadline {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.remaining()?))?;
        self.stream.read(bytes)
    }
}

impl Write for Deadline {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.remaining()?))?;
        self.stream.write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

trait Duplex: Read + Write {}
impl<T: Read + Write> Duplex for T {}

enum Wire {
    Incoming(StreamOwned<ServerConnection, Deadline>),
    Outgoing(StreamOwned<ClientConnection, Deadline>),
}

impl Wire {
    fn stream(&mut self) -> &mut dyn Duplex {
        match self {
            Self::Incoming(s) => s,
            Self::Outgoing(s) => s,
        }
    }

    fn frame(&mut self) -> &mut dyn Duplex {
        let deadline = Instant::now() + IO_DEADLINE;
        match self {
            Self::Incoming(s) => s.sock.end = deadline,
            Self::Outgoing(s) => s.sock.end = deadline,
        }
        self.stream()
    }
}

/// A single bounded serialization for the same immutable proposal on several
/// independently authenticated channels. Never construct one from raw wire bytes.
pub(crate) struct PeerFrame(Vec<u8>);
impl PeerFrame {
    pub(crate) fn encode(message: &Value) -> Result<Self> {
        let bytes = serde_json::to_vec(message)?;
        if bytes.len() > FRAME_LIMIT {
            return Err("Oversized peer frame".into());
        }
        Ok(Self(bytes))
    }
}

/// A channel is returned only after authentication. A partial, oversized or
/// malformed frame poisons the connection, so bytes cannot be reinterpreted.
pub struct Channel {
    peer: u8,
    wire: Option<Wire>,
}

impl Channel {
    pub fn peer(&self) -> u8 {
        self.peer
    }

    pub fn send(&mut self, message: &Value) -> Result<()> {
        let frame = PeerFrame::encode(message).inspect_err(|_| self.wire = None)?;
        self.send_frame(&frame)
    }
    pub(crate) fn send_frame(&mut self, message: &PeerFrame) -> Result<()> {
        let mut wire = self.wire.take().ok_or("Closed peer channel")?;
        let bytes = &message.0;
        let frame = wire.frame();
        frame.write_all(&u32::try_from(bytes.len())?.to_be_bytes())?;
        frame.write_all(bytes)?;
        frame.flush()?;
        self.wire = Some(wire);
        Ok(())
    }

    pub fn receive(&mut self) -> Result<Value> {
        let mut wire = self.wire.take().ok_or("Closed peer channel")?;
        let frame = wire.frame();
        let mut len = [0; 4];
        frame.read_exact(&mut len)?;
        let size = u32::from_be_bytes(len) as usize;
        if !(1..=FRAME_LIMIT).contains(&size) {
            return Err("Invalid peer frame size".into());
        }
        let mut bytes = vec![0; size];
        frame.read_exact(&mut bytes)?;
        let message: Value = serde_json::from_slice(&bytes)?;
        if serde_json::to_vec(&message)? != bytes {
            return Err("Noncanonical peer JSON".into());
        }
        self.wire = Some(wire);
        Ok(message)
    }
}

/// Both directions share one immutable enrollment. TLS names never resolve
/// through DNS. Socket addresses and seat numbers are untrusted routing hints.
pub struct Mesh {
    seat: u8,
    keys: Vec<Vec<u8>>,
    pins: Vec<Vec<u8>>,
    signer: Arc<HybridSigningKey>,
    roster: [u8; 32],
    server: Arc<ServerConfig>,
    clients: Vec<Arc<ClientConfig>>,
}

fn provider() -> Result<Arc<CryptoProvider>> {
    let mut p = rustls_pure::provider();
    p.kx_groups.retain(|g| g.name() == KX);
    p.cipher_suites.retain(|s| s.suite() == SUITE);
    if p.kx_groups.len() != 1 || p.cipher_suites.len() != 1 {
        return Err("Hybrid TLS provider unavailable".into());
    }
    Ok(Arc::new(p))
}

impl Mesh {
    pub fn new(
        pin: &str,
        seat: u8,
        keys: &[String],
        signer: Arc<HybridSigningKey>,
        tls_seed: &[u8; 32],
        tls_keys: &[String],
    ) -> Result<Self> {
        verify::validate_committee(keys)?;
        if !valid_hash(pin)
            || seat == 0
            || usize::from(seat) > keys.len()
            || tls_keys.len() != keys.len()
            || tls_keys.iter().collect::<BTreeSet<_>>().len() != keys.len()
        {
            return Err("Invalid peer enrollment".into());
        }
        let me = usize::from(seat - 1);
        if BASE64.encode(&signer.public_key()) != keys[me]
            || transport_public_key(tls_seed)? != tls_keys[me]
        {
            return Err("Local identities do not match the enrolled seat".into());
        }
        let pins = tls_keys
            .iter()
            .map(|s| decode_pin(s))
            .collect::<Result<Vec<_>>>()?;
        let keys: Vec<_> = keys
            .iter()
            .map(|s| BASE64.decode(s.as_bytes()))
            .collect::<std::result::Result<_, _>>()?;
        let mut digest = Sha3_256::new()
            .chain_update(b"OTH/v1/native-roster\0")
            .chain_update(pin.as_bytes());
        for (key, tls) in keys.iter().zip(&pins) {
            // Both representations have fixed validated lengths.
            digest.update(key);
            digest.update(tls);
        }
        let roster = digest.finalize().into();
        let provider = provider()?;
        let algorithms = provider.signature_verification_algorithms;
        let tls = Arc::new(TlsSigner(Arc::new(SigningKey::from_bytes(tls_seed))));
        let identity = Arc::new(CertifiedKey::new(
            vec![CertificateDer::from(pins[me].clone())],
            tls,
        ));
        let allowed = pins
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != me)
            .map(|(_, v)| v.clone())
            .collect();
        let mut server = ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&TLS13])?
            .with_client_cert_verifier(Arc::new(Pins {
                allowed,
                algorithms,
            }))
            .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(
                identity.clone(),
            )));
        server.alpn_protocols = vec![PROTOCOL.to_vec()];
        server.send_tls13_tickets = 0;
        server.session_storage = Arc::new(NoServerSessionStorage {});
        let mut clients = Vec::new();
        for peer in &pins {
            // RFC 7250 requires a pin verifier instead of the X.509 builder.
            let mut config = ClientConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[&TLS13])?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(Pins {
                    allowed: vec![peer.clone()],
                    algorithms,
                }))
                .with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(
                    identity.clone(),
                )));
            config.alpn_protocols = vec![PROTOCOL.to_vec()];
            config.resumption = Resumption::disabled();
            clients.push(Arc::new(config));
        }
        Ok(Self {
            seat,
            keys,
            pins,
            signer,
            roster,
            server: Arc::new(server),
            clients,
        })
    }

    fn identify(&self, tls: &CommonState) -> Result<u8> {
        if tls.is_handshaking()
            || tls.protocol_version() != Some(ProtocolVersion::TLSv1_3)
            || tls.negotiated_key_exchange_group().map(|g| g.name()) != Some(KX)
            || tls.negotiated_cipher_suite().map(|c| c.suite()) != Some(SUITE)
            || tls.alpn_protocol() != Some(PROTOCOL)
        {
            return Err("Required hybrid TLS settings were not negotiated".into());
        }
        let Some([peer]) = tls.peer_certificates() else {
            return Err("Missing transport key".into());
        };
        let i = self
            .pins
            .iter()
            .position(|pin| pin.as_slice() == peer.as_ref())
            .ok_or("Unknown transport key")?;
        let seat = u8::try_from(i + 1)?;
        if seat == self.seat {
            return Err("A validator cannot peer with itself".into());
        }
        Ok(seat)
    }

    #[cfg(test)]
    pub fn connect(&self, port: u16, expected: u8) -> Result<Channel> {
        self.connect_host(Ipv4Addr::LOCALHOST, port, expected)
    }
    pub fn connect_host(&self, host: Ipv4Addr, port: u16, expected: u8) -> Result<Channel> {
        if !crate::vault::private_endpoint(host) {
            return Err("Unapproved host".into());
        }
        if port == 0
            || expected == self.seat
            || expected == 0
            || usize::from(expected) > self.keys.len()
        {
            return Err("Invalid destination seat or port".into());
        }
        let addr = SocketAddr::from((host, port));
        let deadline = if host.is_loopback() {
            CONNECT_LIMIT
        } else {
            Duration::from_millis(1200)
        };
        let mut sock = Deadline::new(TcpStream::connect_timeout(&addr, deadline)?)?;
        let mut tls = ClientConnection::new(
            self.clients[usize::from(expected - 1)].clone(),
            ServerName::try_from(HOST)?,
        )?;
        tls.complete_io(&mut sock)?;
        let peer = self.identify(&tls)?;
        if peer != expected {
            return Err("Unexpected validator seat".into());
        }
        let binding =
            tls.export_keying_material([0; 32], b"EXPORTER-Channel-Binding", Some(&[]))?;
        let mut wire = Wire::Outgoing(StreamOwned::new(tls, sock));
        let mut sig = vec![0; AUTH_BYTES];
        let stream = wire.stream();
        stream.read_exact(&mut sig)?;
        self.verify(peer, self.seat, peer, &binding, &sig)?;
        stream.write_all(&self.prove(self.seat, peer, &binding)?)?;
        stream.flush()?;
        let mut accepted = [0; 1];
        stream.read_exact(&mut accepted)?;
        if accepted != [1] {
            return Err("Peer rejected Suite 04 authentication".into());
        }
        Ok(Channel {
            peer,
            wire: Some(wire),
        })
    }

    pub fn accept(&self, stream: TcpStream) -> Result<Channel> {
        let mut sock = Deadline::new(stream)?;
        let mut tls = ServerConnection::new(self.server.clone())?;
        tls.complete_io(&mut sock)?;
        let peer = self.identify(&tls)?;
        let binding =
            tls.export_keying_material([0; 32], b"EXPORTER-Channel-Binding", Some(&[]))?;
        let mut wire = Wire::Incoming(StreamOwned::new(tls, sock));
        let stream = wire.stream();
        stream.write_all(&self.prove(peer, self.seat, &binding)?)?;
        stream.flush()?;
        let mut sig = vec![0; AUTH_BYTES];
        stream.read_exact(&mut sig)?;
        self.verify(peer, peer, self.seat, &binding, &sig)?;
        stream.write_all(&[1])?;
        stream.flush()?;
        Ok(Channel {
            peer,
            wire: Some(wire),
        })
    }

    fn message(&self, signing_seat: u8, caller: u8, listener: u8, binding: &[u8; 32]) -> Vec<u8> {
        // RFC 9266 channel binding plus fixed-size identities and roles.
        let mut msg = b"OTH/v1/native-peer/17\0".to_vec();
        msg.extend_from_slice(&self.roster);
        msg.extend_from_slice(&[caller, listener, signing_seat]);
        msg.extend_from_slice(binding);
        msg
    }

    fn prove(&self, caller: u8, listener: u8, binding: &[u8; 32]) -> Result<Vec<u8>> {
        self.signer
            .sign_envelope(&self.message(self.seat, caller, listener, binding))
    }

    fn verify(
        &self,
        peer: u8,
        caller: u8,
        listener: u8,
        binding: &[u8; 32],
        signature: &[u8],
    ) -> Result<()> {
        verify::verify_envelope(
            &self.keys[usize::from(peer - 1)],
            &self.message(peer, caller, listener, binding),
            signature,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{TryRng, rngs::SysRng};
    use serde_json::json;
    use std::{net::TcpListener, thread};
    use zeroize::Zeroizing;

    fn random() -> [u8; 32] {
        let mut bytes = [0; 32];
        SysRng.try_fill_bytes(&mut bytes).unwrap();
        bytes
    }

    struct Fixture {
        keys: Vec<String>,
        pins: Vec<String>,
        signers: Vec<Arc<HybridSigningKey>>,
        seeds: Vec<Zeroizing<[u8; 32]>>,
        genesis: String,
    }

    impl Fixture {
        fn new() -> Self {
            let signers: Vec<_> = (0..4)
                .map(|_| Arc::new(HybridSigningKey::generate().unwrap()))
                .collect();
            let seeds: Vec<_> = (0..4).map(|_| Zeroizing::new(random())).collect();
            let pins = seeds
                .iter()
                .map(|seed| transport_public_key(seed).unwrap())
                .collect();
            let keys = signers
                .iter()
                .map(|s| BASE64.encode(&s.public_key()))
                .collect();
            Self {
                keys,
                pins,
                seeds,
                signers,
                genesis: data_encoding::HEXLOWER.encode(&random()),
            }
        }

        fn seat(&self, id: u8) -> Result<Mesh> {
            let i = usize::from(id - 1);
            Mesh::new(
                &self.genesis,
                id,
                &self.keys,
                self.signers[i].clone(),
                &self.seeds[i],
                &self.pins,
            )
        }
    }

    fn open() -> (Channel, Channel) {
        let roster = Fixture::new();
        let a = roster.seat(1).unwrap();
        let b = roster.seat(2).unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let worker = thread::spawn(move || b.accept(listener.accept().unwrap().0));
        let caller = a.connect(port, 2).unwrap();
        (caller, worker.join().unwrap().unwrap())
    }

    #[test]
    fn hybrid_transport_preserves_certificate_sized_frames_and_seat_identity() {
        let provider = provider().unwrap();
        assert_eq!(provider.kx_groups.len(), 1);
        assert_eq!(provider.kx_groups[0].name(), KX);
        assert_eq!(provider.cipher_suites.len(), 1);
        assert_eq!(provider.cipher_suites[0].suite(), SUITE);
        let (mut a, mut b) = open();
        assert_eq!((a.peer(), b.peer()), (2, 1));
        let worker = thread::spawn(move || {
            let received = b.receive().unwrap();
            assert_eq!(received["votes"].as_str().unwrap().len(), 4 * 1024 * 1024);
            b.send(&json!({"ack":1})).unwrap();
        });
        a.send(&json!({"votes":"x".repeat(4*1024*1024)})).unwrap();
        assert_eq!(a.receive().unwrap(), json!({"ack":1}));
        worker.join().unwrap();
    }

    #[test]
    fn binding_rejects_reflection_replay_and_each_damaged_signature() {
        let f = Fixture::new();
        let (a, b) = (f.seat(1).unwrap(), f.seat(2).unwrap());
        let exporter = random();
        let signature = a.prove(1, 2, &exporter).unwrap();
        b.verify(1, 1, 2, &exporter, &signature).unwrap();
        assert!(b.verify(1, 2, 1, &exporter, &signature).is_err());
        assert!(b.verify(1, 1, 2, &random(), &signature).is_err());
        assert!(b.verify(2, 1, 2, &exporter, &signature).is_err());
        for i in [0, 1, AUTH_BYTES - 1] {
            let mut changed = signature.clone();
            changed[i] ^= 1;
            assert!(b.verify(1, 1, 2, &exporter, &changed).is_err());
        }
    }

    #[test]
    fn authenticated_session_handles_a_full_sync_round() {
        let (mut client, mut server) = open();
        let worker = thread::spawn(move || {
            for height in 1..=136 {
                assert_eq!(
                    server.receive().unwrap(),
                    json!({"op":"block","height":height})
                );
                server.send(&json!({"result":{"height":height}})).unwrap();
            }
        });
        for height in 1..=136 {
            client.send(&json!({"op":"block","height":height})).unwrap();
            assert_eq!(
                client.receive().unwrap(),
                json!({"result":{"height":height}})
            );
        }
        worker.join().unwrap();
    }

    #[test]
    fn wrong_roster_genesis_and_transport_identity_never_open_channels() {
        let mut f = Fixture::new();
        let a = f.seat(1).unwrap();
        assert!(a.connect(1, 1).is_err());
        assert!(a.connect(1, 0).is_err());
        assert!(a.connect(1, 5).is_err());
        for scenario in 0..3 {
            let mut other = f.seat(2).unwrap();
            let mut expected = 2;
            match scenario {
                0 => expected = 3,
                1 => {
                    f.genesis = data_encoding::HEXLOWER.encode(&random());
                    other = f.seat(2).unwrap();
                }
                _ => {
                    let replacement = Fixture::new();
                    other = replacement.seat(2).unwrap();
                }
            }
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let port = listener.local_addr().unwrap().port();
            let worker = thread::spawn(move || other.accept(listener.accept().unwrap().0));
            assert!(a.connect(port, expected).is_err());
            assert!(worker.join().unwrap().is_err());
        }
        f.pins.swap(0, 1);
        assert!(f.seat(1).is_err());
        f.pins[0] = f.pins[1].clone();
        assert!(f.seat(2).is_err());
    }

    #[test]
    fn a_pinned_tls_key_alone_does_not_authorize_either_direction() {
        let f = Fixture::new();
        for wrong_caller in [false, true] {
            let (mut a, mut b) = (f.seat(1).unwrap(), f.seat(2).unwrap());
            // Foreign Suite 04 signer behind an otherwise valid TLS identity.
            if wrong_caller {
                a.signer = f.signers[2].clone();
            } else {
                b.signer = f.signers[2].clone();
            }
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let port = listener.local_addr().unwrap().port();
            let worker = thread::spawn(move || b.accept(listener.accept().unwrap().0));
            assert!(a.connect(port, 2).is_err());
            assert!(worker.join().unwrap().is_err());
        }
    }

    #[test]
    fn plaintext_and_expired_deadlines_are_rejected_before_readiness() {
        let b = Fixture::new().seat(2).unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut plain = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        plain.write_all(b"plain public test data").unwrap();
        plain.shutdown(std::net::Shutdown::Write).unwrap();
        assert!(b.accept(listener.accept().unwrap().0).is_err());
        let _other = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let mut socket = Deadline::new(listener.accept().unwrap().0).unwrap();
        socket.end = Instant::now();
        assert_eq!(
            socket.read(&mut [0; 1]).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[test]
    fn forbidden_frame_lengths_and_duplicate_fields_close_link() {
        for data in [
            vec![0, 0, 0, 0],
            u32::MAX.to_be_bytes().to_vec(),
            [13u32.to_be_bytes().as_slice(), br#"{"a":1,"a":2}"#].concat(),
        ] {
            let (mut a, mut b) = open();
            let stream = a.wire.as_mut().unwrap().frame();
            stream.write_all(&data).unwrap();
            stream.flush().unwrap();
            assert!(b.receive().is_err());
            assert!(b.wire.is_none());
            assert!(b.send(&Value::Null).is_err());
        }
    }
}
