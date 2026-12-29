//! Device-neutral, offline, Suite 04 transfer signer. The platform supplies
//! the unlocked bytes for one call and retains responsibility for its vault.
//! No networking, filesystem access, generic message signing or seed export.
use crate::{
    CHAIN_ID, HybridSigningKey, Result, SUPPLY, authenticated_signer, format_oth,
    next_transaction_sequence, transfer::valid_memo, valid_address, valid_hash,
};
use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use ml_dsa::{MlDsa65, SigningKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha3::{Digest, Sha3_256};
use slh_dsa::Sha2_192f;
use zeroize::{Zeroize, Zeroizing};

pub const SEED_BYTES: usize = 104;
pub const EXPORT_BYTES: usize = 211;
pub const MAX_REQUEST: usize = 4096;
pub const MAX_REPLY: usize = 65536;

/// Decode the same 32 + 72 random bytes as the browser wallet. Callers must
/// securely generate this material and erase the input buffer after use.
pub fn key_from_seed(seed: &[u8]) -> Result<HybridSigningKey> {
    if seed.len() != SEED_BYTES {
        return Err("Incorrect Suite 04 seed length".into());
    }
    let mut xi = ml_dsa::Seed::try_from(&seed[..32]).map_err(|_| "Invalid ML-DSA seed")?;
    let ml = SigningKey::<MlDsa65>::from_seed(&xi);
    xi.as_mut_slice().zeroize();
    // RustCrypto's deterministic FIPS 205 keygen entry point expects the
    // three N-byte inputs in SK.seed, SK.prf, PK.seed order. Width is fixed
    // above, before calling the constructor.
    let slh = slh_dsa::SigningKey::<Sha2_192f>::slh_keygen_internal(
        &seed[32..56],
        &seed[56..80],
        &seed[80..104],
    );
    Ok(HybridSigningKey::from_keys(ml, slh))
}

fn open(secret: &[u8]) -> Result<HybridSigningKey> {
    if secret.len() == SEED_BYTES {
        return key_from_seed(secret);
    }
    // Exact OTHSK1.04 base64url format including the bound checksum address.
    // Use borrowed bytes throughout so no private key string is allocated.
    if secret.len() != EXPORT_BYTES || !secret.starts_with(b"OTHSK1.04.") || secret[149] != b'.' {
        return Err("Invalid wallet export".into());
    }
    let mut seed = Zeroizing::new([0u8; SEED_BYTES]);
    let count = BASE64URL_NOPAD
        .decode_mut(&secret[10..149], &mut *seed)
        .map_err(|_| "Invalid private encoding")?;
    let key = key_from_seed(&seed[..count])?;
    if key.address()?.as_bytes() != &secret[150..] {
        return Err("Private export has a different address".into());
    }
    Ok(key)
}

/// All values are supplied by the trusted host. Amounts use micro-OTH.
/// The network pin, balance and committed sequence must come from a verified
/// source. The limit comes from a local policy. A payment URI may set only
/// recipient, amount and memo.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TransferReview {
    pub network: String,
    pub from: String,
    pub to: String,
    pub amount: u64,
    pub confirmed_sequence: u64,
    pub available: u64,
    pub limit: u64,
    pub memo: String,
}

impl TransferReview {
    pub fn review(&self) -> Result<Value> {
        if !valid_hash(&self.network)
            || !valid_address(&self.from)
            || !valid_address(&self.to)
            || self.from == self.to
            || !valid_memo(&self.memo)
            || self.amount == 0
            || self.amount > self.available
            || self.amount > self.limit
            || self.available > SUPPLY
            || self.limit > SUPPLY
        {
            return Err("Invalid transfer or wallet limit".into());
        }
        let sequence = next_transaction_sequence(self.confirmed_sequence)?;
        let mut digest = Sha3_256::new();
        digest.update(b"OTH/v1/device-review/04\0");
        digest.update(serde_json::to_vec(self)?);
        Ok(json!({
            "chainId":CHAIN_ID, "suite":4, "network":self.network, "from":self.from,
            "to":self.to, "amount":self.amount, "displayOTH":format_oth(self.amount),
            "memo":self.memo, "sequence":sequence, "remaining":self.available-self.amount,
            "limit":self.limit, "reviewId":HEXLOWER.encode(&digest.finalize()),
        }))
    }

    /// Call only after the user approves the displayed review. The digest
    /// detects request edits and is not a replacement for user consent.
    pub fn approve(&self, key: &HybridSigningKey, reviewed_id: &str) -> Result<Value> {
        let display = self.review()?;
        if display["reviewId"] != reviewed_id || key.address()? != self.from {
            return Err("Review or unlocked account mismatch".into());
        }
        let signed = key.sign_transfer(
            &self.network,
            next_transaction_sequence(self.confirmed_sequence)?,
            &self.to,
            self.amount,
            &self.memo,
        )?;
        if authenticated_signer(&signed)? != self.from {
            return Err("Signature mismatch".into());
        }
        Ok(signed)
    }
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "camelCase", deny_unknown_fields)]
enum Request {
    Address {},
    Review {
        payment: TransferReview,
    },
    Sign {
        payment: TransferReview,
        #[serde(rename = "reviewId")]
        review_id: String,
    },
}

/// Narrow bytes-only entry point for the desktop and mobile bindings.
/// The caller erases its own unlocked input upon return.
pub fn request(secret: &[u8], bytes: &[u8]) -> Result<Vec<u8>> {
    if bytes.is_empty() || bytes.len() > MAX_REQUEST {
        return Err("Invalid wallet request size".into());
    }
    let req: Request = serde_json::from_slice(bytes).map_err(|_| "Invalid device request")?;
    let value = match req {
        Request::Address {} => json!({"suite":4,"address":open(secret)?.address()?}),
        Request::Review { payment } if secret.is_empty() => payment.review()?,
        Request::Sign { payment, review_id } => payment.approve(&open(secret)?, &review_id)?,
        _ => return Err("Review does not require unlocking".into()),
    };
    let bytes = serde_json::to_vec(&value)?;
    if bytes.len() > MAX_REPLY {
        return Err("Unexpected wallet reply size".into());
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify_transaction;
    use rand::{TryRng, rngs::SysRng};

    fn seed() -> Zeroizing<[u8; SEED_BYTES]> {
        let mut s = Zeroizing::new([0u8; SEED_BYTES]);
        SysRng.try_fill_bytes(&mut *s).unwrap();
        s
    }
    fn fixture(key: &HybridSigningKey) -> TransferReview {
        TransferReview {
            from: key.address().unwrap(),
            to: HybridSigningKey::generate().unwrap().address().unwrap(),
            confirmed_sequence: 11,
            network: "2".repeat(64),
            amount: 1_000_029,
            available: 1_600_000,
            limit: 1_500_000,
            memo: "Device transfer".to_owned(),
        }
    }
    #[test]
    fn canonical_browser_export_needs_both_seeds_and_address() {
        let raw = seed();
        let a = key_from_seed(&*raw).unwrap();
        let address = a.address().unwrap();
        let mut export = Zeroizing::new([0u8; EXPORT_BYTES]);
        export[..10].copy_from_slice(b"OTHSK1.04.");
        BASE64URL_NOPAD.encode_mut(&*raw, &mut export[10..149]);
        export[149] = b'.';
        export[150..].copy_from_slice(address.as_bytes());
        assert_eq!(open(&*export).unwrap().public_key(), a.public_key());
        for at in [9, 10, 132, 149, 165] {
            export[at] ^= 1;
            assert!(open(&*export).is_err());
            export[at] ^= 1;
        }
        assert!(open(&export[1..]).is_err());
        assert!(open(&raw[..32]).is_err());
    }
    #[test]
    fn change_after_review_or_account_switch_cannot_sign() {
        let key = HybridSigningKey::generate().unwrap();
        let mut order = fixture(&key);
        let view = order.review().unwrap();
        assert_eq!(view["displayOTH"], "1.000029");
        let id = view["reviewId"].as_str().unwrap();
        assert!(
            order
                .approve(&HybridSigningKey::generate().unwrap(), id)
                .is_err()
        );
        let tx = order.approve(&key, id).unwrap();
        verify_transaction(&tx).unwrap();
        assert_eq!(tx["nonce"], 12);
        order.amount += 1;
        assert!(order.approve(&key, id).is_err());
        order.amount -= 1;
        order.network = "d".repeat(64);
        assert!(order.approve(&key, id).is_err());
        order.limit = 1;
        assert!(order.review().is_err());
        order.limit = SUPPLY;
        order.available = 0;
        assert!(order.review().is_err());
    }
    #[test]
    fn request_rejects_extra_fields_downgrade_and_duplicate_keys() {
        let raw = seed();
        for input in [
            r#"{"op":"address","suite":3}"#,
            r#"{"op":"address","op":"address"}"#,
            r#"{"op":"sign","message":"arbitrary"}"#,
            r#"{"op":"export"}"#,
        ] {
            assert!(request(&*raw, input.as_bytes()).is_err());
        }
        let out = request(&*raw, br#"{"op":"address"}"#).unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&out).unwrap()["suite"], 4);
    }
}
