//! Offline transfer signing for the 0x04 committee and compatibility networks.
//! No private material is serialized or sent to RPC.
use crate::{
    CHAIN_ID, Result, SUPPLY, mixed_base32, valid_address, valid_hash, verify::canonical,
    verify_transaction,
};
use data_encoding::{BASE64, HEXUPPER};
use ml_dsa::{
    Generate, Keypair, MlDsa65, Signer, SigningKey, pkcs8::EncodePublicKey,
    signature::RandomizedSigner,
};
use rand::{
    SeedableRng,
    rngs::{StdRng, SysRng},
};
use serde_json::{Value, json};
use sha3::{Digest, Sha3_256};
use slh_dsa::Sha2_192f;

// The wire field named "nonce" is a consecutive public transaction counter.
// It is unrelated to the fresh cryptographic randomness required by the signers.
const MAX_SEQUENCE: u64 = 9_007_199_254_740_991;

/// Return the next representable transaction sequence after the sender's
/// last confirmed counter. A new, unused account has confirmed zero actions.
/// Never reuse a stale response for concurrent or retried submissions.
pub fn next_transaction_sequence(last_confirmed: u64) -> Result<u64> {
    if last_confirmed >= MAX_SEQUENCE {
        return Err("Account transaction sequence exhausted".into());
    }
    Ok(last_confirmed + 1)
}

/// A local ML-DSA-65 and SLH-DSA-SHA2-192f signing pair. Deliberately
/// excludes Debug, serialization and automatic copies of the private keys.
pub struct HybridSigningKey {
    ml: SigningKey<MlDsa65>,
    slh: slh_dsa::SigningKey<Sha2_192f>,
}

impl HybridSigningKey {
    /// Disposable key generation. Applications needing persistence can supply
    /// already backed up keys to from_keys. No backup file is created here.
    pub fn generate() -> Result<Self> {
        let ml = SigningKey::try_generate_from_rng(&mut SysRng)
            .map_err(|_| "Operating system randomness unavailable")?;
        // SLH's public constructor takes an infallible cryptographic RNG.
        // Seed it separately, with a fallible read from the system source.
        let mut rng = StdRng::try_from_rng(&mut SysRng)
            .map_err(|_| "Operating system randomness unavailable")?;
        let slh = slh_dsa::SigningKey::new(&mut rng);
        Ok(Self::from_keys(ml, slh))
    }

    /// Take ownership of two independently provisioned RustCrypto keys.
    pub fn from_keys(ml: SigningKey<MlDsa65>, slh: slh_dsa::SigningKey<Sha2_192f>) -> Self {
        Self { ml, slh }
    }

    /// Public wire bytes, including the 0x04 version byte.
    pub fn public_key(&self) -> Vec<u8> {
        let mut public = Vec::with_capacity(2001);
        public.push(4);
        public.extend_from_slice(&self.ml.verifying_key().encode());
        public.extend_from_slice(&self.slh.verifying_key().to_bytes());
        public
    }

    /// Case-sensitive address of this exact key bundle.
    pub fn address(&self) -> Result<String> {
        address_from_bytes(&self.public_key())
    }

    /// Sign a direct transfer from this address. The caller supplies an
    /// authenticated installation ID, next transaction sequence and integer micro-OTH.
    pub fn sign_transfer(
        &self,
        network: &str,
        sequence: u64,
        to: &str,
        amount: u64,
        memo: &str,
    ) -> Result<Value> {
        let public = self.public_key();
        let (tx, message) = transfer_payload(&public, network, sequence, to, amount, memo)?;
        let signed = self.sign_envelope(&message)?;
        complete_transfer(tx, &message, &signed)
    }

    /// Internal protocol operations supply a fixed, disjoint domain prefix.
    /// This primitive is deliberately not exposed to wallet callers or RPC.
    pub(crate) fn sign_envelope(&self, message: &[u8]) -> Result<Vec<u8>> {
        let ml = self
            .ml
            .expanded_key()
            .try_sign_with_rng(&mut SysRng, message)
            .map_err(|_| "ML-DSA-65 signing failed")?;
        let slh = self
            .slh
            .try_sign_with_rng(&mut SysRng, message)
            .map_err(|_| "SLH-DSA-SHA2-192f signing failed")?;
        let mut signed = Vec::with_capacity(38974);
        signed.push(4);
        signed.extend_from_slice(&ml.encode());
        signed.extend_from_slice(&slh.to_bytes());
        Ok(signed)
    }
}

pub fn signing_address(key: &SigningKey<MlDsa65>) -> Result<String> {
    let der = key
        .verifying_key()
        .to_public_key_der()
        .map_err(|_| "Invalid ML-DSA public key")?;
    address_from_bytes(der.as_bytes())
}

pub(crate) fn address_from_bytes(public_key: &[u8]) -> Result<String> {
    let digest = Sha3_256::new()
        .chain_update(b"OTH/v1/address\0")
        .chain_update(public_key)
        .finalize();
    let body = format!("OTH{}", mixed_base32(&digest));
    let check = Sha3_256::new()
        .chain_update(b"OTH/v1/checksum\0")
        .chain_update(&body)
        .finalize();
    let out = format!("{}{}", body, &mixed_base32(&check)[..6]);
    if !valid_address(&out) {
        return Err("Noncanonical address".into());
    }
    Ok(out)
}

pub fn sign_transfer(
    key: &SigningKey<MlDsa65>,
    network: &str,
    sequence: u64,
    to: &str,
    amount: u64,
    memo: &str,
) -> Result<Value> {
    let der = key
        .verifying_key()
        .to_public_key_der()
        .map_err(|_| "Missing key")?;
    let (tx, message) = transfer_payload(der.as_bytes(), network, sequence, to, amount, memo)?;
    let signed = key
        .try_sign(&message)
        .map_err(|_| "Transfer signing failed")?;
    complete_transfer(tx, &message, &signed.encode())
}

// Match ledger/index.mjs text() for both offline signing and payment batches.
// Rust is_control covers Cc only. These additional Unicode 17 ranges cover
// Cf, Zl and Zp as recognized by the node. Count UTF-16 code units like JS.
pub(crate) fn valid_memo(memo: &str) -> bool {
    memo.is_empty()
        || (memo.encode_utf16().count() <= 120
            && !memo.trim().is_empty()
            && !memo.chars().any(|c| {
                c.is_control()
                    || matches!(c as u32,
                        0xad | 0x600..=0x605 | 0x61c | 0x6dd | 0x70f | 0x890..=0x891 | 0x8e2 |
                        0x180e | 0x200b..=0x200f | 0x2028..=0x202e | 0x2060..=0x2064 |
                        0x2066..=0x206f | 0xfeff | 0xfff9..=0xfffb | 0x110bd | 0x110cd |
                        0x13430..=0x1343f | 0x1bca0..=0x1bca3 | 0x1d173..=0x1d17a |
                        0xe0001 | 0xe0020..=0xe007f
                    )
            }))
}

fn transfer_payload(
    public: &[u8],
    network: &str,
    sequence: u64,
    to: &str,
    amount: u64,
    memo: &str,
) -> Result<(Value, Vec<u8>)> {
    let from = address_from_bytes(public)?;
    if !valid_hash(network)
        || !valid_address(to)
        || from == to
        || amount == 0
        || amount > SUPPLY
        || !(1..=MAX_SEQUENCE).contains(&sequence)
        || !valid_memo(memo)
    {
        return Err("Invalid transfer".into());
    }
    let tx = json!({"chainId":CHAIN_ID,"from":from,"nonce":sequence,"publicKey":BASE64.encode(public),"action":{"type":"transfer","to":to,"amount":amount,"memo":memo,"network":network}});
    let mut message = b"OTH/v1/transaction\0".to_vec();
    message.extend(canonical(&tx)?);
    Ok((tx, message))
}

pub(crate) fn complete_transfer(mut tx: Value, message: &[u8], signature: &[u8]) -> Result<Value> {
    let digest = Sha3_256::new()
        .chain_update(b"OTH/v1/id\0")
        .chain_update(message)
        .finalize();
    tx["id"] = json!(HEXUPPER.encode(&digest));
    tx["signature"] = json!(BASE64.encode(signature));
    verify_transaction(&tx)?;
    Ok(tx)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn transaction_sequence_preserves_wire_limits_and_never_wraps() {
        let recipient = address_from_bytes(b"recipient").unwrap();
        let network = "d".repeat(64);
        let payload = |seq| transfer_payload(b"sender", &network, seq, &recipient, 1, "");
        for last in [0, 1, 92, MAX_SEQUENCE - 1] {
            let next = next_transaction_sequence(last).unwrap();
            assert_eq!(next, last + 1);
            let (tx, _) = payload(next).unwrap();
            assert_eq!(tx["nonce"], next);
            assert!(tx.get("sequence").is_none());
        }
        for exhausted in [MAX_SEQUENCE, MAX_SEQUENCE + 1, u64::MAX] {
            assert!(next_transaction_sequence(exhausted).is_err());
        }
        for invalid in [0, MAX_SEQUENCE + 1, u64::MAX] {
            assert!(payload(invalid).is_err());
        }
    }

    #[test]
    fn transfer_payload_matches_the_ledger_unicode_memo_rules() {
        let recipient = address_from_bytes(b"recipient").unwrap();
        let network = "a".repeat(64);
        let first = next_transaction_sequence(0).unwrap();
        let accepted =
            |memo: &str| transfer_payload(b"sender", &network, first, &recipient, 1, memo).is_ok();
        assert!(accepted(""));
        assert!(accepted("Café π • OTH"));
        assert!(accepted(&"🎁".repeat(60)));
        assert!(!accepted(&"🎁".repeat(61)));
        for value in [
            "   ",
            "a\nb",
            "a\u{200b}b",
            "a\u{2028}b",
            "a\u{2029}b",
            "a\u{e0001}b",
        ] {
            assert!(!accepted(value), "invalid memo {value:?}");
        }
    }

    #[test]
    fn hybrid_192f_transfer_binds_both_signatures_and_the_sender() {
        let a = HybridSigningKey::generate().unwrap();
        let b = HybridSigningKey::generate().unwrap();
        let sender = a.address().unwrap();
        let recipient = b.address().unwrap();
        let public = a.public_key();
        assert_eq!(public[0], 4);
        assert_eq!(public.len(), 2001);
        assert_ne!(sender, recipient);
        assert_ne!(&public[1..1953], &b.public_key()[1..1953]);
        assert_ne!(&public[1953..], &b.public_key()[1953..]);
        let network = "d".repeat(64);
        let first = next_transaction_sequence(0).unwrap();
        let tx = a
            .sign_transfer(&network, first, &recipient, 1_000_003, "Local hybrid • 04")
            .unwrap();
        assert_eq!(crate::authenticated_signer(&tx).unwrap(), sender);
        assert_eq!(tx["from"], sender);
        assert_eq!(tx["publicKey"], BASE64.encode(&public));
        let signature = BASE64
            .decode(tx["signature"].as_str().unwrap().as_bytes())
            .unwrap();
        assert_eq!(signature[0], 4);
        assert_eq!(signature.len(), 38974);
        for index in [0, 1, 3310] {
            let mut altered = tx.clone();
            let mut wrong = signature.clone();
            wrong[index] ^= 1;
            altered["signature"] = json!(BASE64.encode(&wrong));
            assert!(verify_transaction(&altered).is_err());
        }
        assert!(a.sign_transfer(&network, first, &sender, 1, "").is_err());
        assert!(a.sign_transfer(&network, 0, &recipient, 1, "").is_err());
        assert!(
            a.sign_transfer(&network, u64::MAX, &recipient, 1, "")
                .is_err()
        );
        assert!(
            a.sign_transfer(&network, first, &recipient, SUPPLY + 1, "")
                .is_err()
        );
        assert!(
            a.sign_transfer("missing", first, &recipient, 1, "")
                .is_err()
        );
    }
    #[test]
    fn offline_transfer_signature_and_fields() {
        let a = SigningKey::try_generate_from_rng(&mut SysRng).unwrap();
        let b = SigningKey::try_generate_from_rng(&mut SysRng).unwrap();
        let recipient = signing_address(&b).unwrap();
        let first = next_transaction_sequence(0).unwrap();
        let mut t = sign_transfer(
            &a,
            &"b".repeat(64),
            first,
            &recipient,
            1_000_003,
            "Rust fixture",
        )
        .unwrap();
        assert_eq!(t["action"]["to"], recipient);
        verify_transaction(&t).unwrap();
        t["action"]["amount"] = json!(3);
        assert!(verify_transaction(&t).is_err());
        assert!(sign_transfer(&a, "", first, &recipient, 1, "").is_err());
        assert!(sign_transfer(&a, &"a".repeat(64), first, &recipient, 0, "").is_err());
    }
}
