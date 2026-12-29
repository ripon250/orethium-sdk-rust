//! Device-neutral, offline, Suite 04 transfer signer. The platform supplies
//! the unlocked bytes for one call and retains responsibility for its vault.
//! No networking, filesystem access, generic message signing or seed export.
use crate::{
    CHAIN_ID, HybridSigningKey, Result, SUPPLY, authenticated_signer, format_oth,
    next_transaction_sequence, transfer::valid_memo, valid_address, valid_hash,
};
use data_encoding::{BASE64, BASE64URL_NOPAD, HEXLOWER};
use ml_dsa::{MlDsa65, SigningKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha3::{Digest, Sha3_256};
use slh_dsa::Sha2_192f;
use std::{collections::BTreeSet, fmt::Write};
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

/// Typed offline requests accepted by the native encrypted wallet. Deserialize
/// directly from bounded JSON bytes so duplicates cannot be silently overwritten.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeviceOrder {
    format: String,
    chain_id: String,
    from: String,
    nonce: u64,
    action: DeviceAction,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Destination {
    to: String,
    amount: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "camelCase", deny_unknown_fields)]
enum DeviceAction {
    Mine {
        network: String,
        epoch: u64,
        solution: u32,
    },
    Transfer {
        network: String,
        to: String,
        amount: u64,
        #[serde(default)]
        memo: String,
    },
    MultiTransfer {
        network: String,
        payments: Vec<Destination>,
        #[serde(default)]
        memo: String,
    },
    Stake {
        network: String,
        validator: u8,
        amount: u64,
    },
    Unstake {
        network: String,
        validator: u8,
        amount: u64,
    },
    ClaimRewards {
        network: String,
    },
    SendToken {
        network: String,
        symbol: String,
        to: String,
        amount: u64,
    },
    RevokeToken {
        network: String,
        symbol: String,
        spender: String,
        expected: u64,
    },
    UnlockToken {
        network: String,
        symbol: String,
        id: String,
    },
    TransferNft {
        network: String,
        id: String,
        to: String,
    },
    ClaimEscrow {
        network: String,
        id: String,
    },
    RefundEscrow {
        network: String,
        id: String,
    },
    ClaimStream {
        network: String,
        id: String,
    },
    RefundMilestone {
        network: String,
        id: String,
    },
    CancelOrder {
        network: String,
        id: String,
    },
    Revoke {
        network: String,
        id: String,
    },
    RevokeSponsor {
        network: String,
        id: String,
    },
    ShieldCancel {
        network: String,
        id: String,
    },
    ShieldVeto {
        network: String,
        id: String,
    },
    ShieldRetire {
        network: String,
        id: String,
    },
    RevokeFile {
        network: String,
        id: String,
    },

    Vote {
        network: String,
        id: String,
        yes: bool,
    },
    VoteChange {
        network: String,
        id: String,
        yes: bool,
    },
    ShieldAdd {
        network: String,
        to: String,
    },
    ShieldRemove {
        network: String,
        to: String,
    },
    ShieldSend {
        network: String,
        to: String,
        amount: u64,
        #[serde(rename = "delayMs")]
        delay_ms: u64,
    },
    CreateEscrow {
        network: String,
        to: String,
        amount: u64,
        #[serde(rename = "unlockAt")]
        unlock_at: u64,
        #[serde(rename = "expiresAt")]
        expires_at: u64,
    },
    LockToken {
        network: String,
        symbol: String,
        amount: u64,
        #[serde(rename = "unlockAt")]
        unlock_at: u64,
    },
    CancelPayment {
        network: String,
        id: String,
    },
    CancelRotation {
        network: String,
    },
    CancelRecovery {
        network: String,
    },
}

fn issued_symbol(symbol: &str) -> bool {
    symbol != "OTH"
        && (2..=12).contains(&symbol.len())
        && symbol.as_bytes()[0].is_ascii_uppercase()
        && symbol
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

fn transaction_id(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
}

// ID-only instructions refer to ledger state the offline device cannot
// inspect. Include the complete ID and a distinct verb in every review.
fn reference_review(id: &str, intent: &str) -> Result<String> {
    if !transaction_id(id) {
        return Err("Invalid referenced transaction".into());
    }
    Ok(format!("{intent}\n\nREFERENCE TRANSACTION\n{id}"))
}

const MILLISECONDS_PER_DAY: u64 = 86_400_000;
const MAX_SAFE_TIMESTAMP: u64 = 9_007_199_254_740_991;

impl DeviceOrder {
    /// An offline review is a statement of intent. It cannot attest to the
    /// network ID, balances, validator identities, asset metadata or nonce.
    pub fn review(&self, vault_address: &str) -> Result<String> {
        if self.format != "OTH-REQUEST-1"
            || self.chain_id != CHAIN_ID
            || self.from != vault_address
            || !valid_address(&self.from)
        {
            return Err("Invalid offline order or account".into());
        }
        next_transaction_sequence(self.nonce.checked_sub(1).ok_or("Missing next nonce")?)?;
        let recipient = |to: &str| valid_address(to) && self.from != to;
        let units = |amount: u64| (1..=SUPPLY).contains(&amount);
        let (network, details) = match &self.action {
            DeviceAction::Mine {
                network,
                epoch,
                solution,
            } => {
                if *epoch > 9_007_199_254_740_991 {
                    return Err("Invalid mining epoch".into());
                }
                (
                    network,
                    format!(
                        "CLAIM MINING REWARD FOR THIS ACCOUNT\nEPOCH  {epoch}\nPROOF  {solution}\nVALIDATORS CHECK THE PROOF AND AVAILABLE REWARD."
                    ),
                )
            }
            DeviceAction::Transfer {
                network,
                to,
                amount,
                memo,
            } => {
                if !recipient(to) || !units(*amount) || !valid_memo(memo) {
                    return Err("Invalid OTH transfer".into());
                }
                (
                    network,
                    format!(
                        "{} OTH\n\nRECIPIENT\n{to}\n\nPUBLIC MEMO  {}",
                        format_oth(*amount),
                        serde_json::to_string(memo)?
                    ),
                )
            }
            DeviceAction::MultiTransfer {
                network,
                payments,
                memo,
            } => {
                if !(1..=64).contains(&payments.len()) || !valid_memo(memo) {
                    return Err("Invalid offline batch".into());
                }
                let mut seen = BTreeSet::new();
                let mut total = 0;
                let mut rows = String::new();
                for (index, row) in payments.iter().enumerate() {
                    if !recipient(&row.to)
                        || !seen.insert(&row.to)
                        || !units(row.amount)
                        || row.amount > SUPPLY - total
                    {
                        return Err("Invalid offline payment row".into());
                    }
                    total += row.amount;
                    writeln!(
                        rows,
                        "\n{:02}   {} OTH\n{}",
                        index + 1,
                        format_oth(row.amount),
                        row.to
                    )?;
                }
                (
                    network,
                    format!(
                        "{} OTH TOTAL\n{} RECIPIENTS\n{rows}\nPUBLIC MEMO  {}",
                        format_oth(total),
                        payments.len(),
                        serde_json::to_string(memo)?
                    ),
                )
            }
            DeviceAction::Stake {
                network,
                validator,
                amount,
            }
            | DeviceAction::Unstake {
                network,
                validator,
                amount,
            } => {
                if !(1..=7).contains(validator) || !units(*amount) {
                    return Err("Invalid delegation".into());
                }
                let label = if matches!(self.action, DeviceAction::Stake { .. }) {
                    "STAKE · BOND TO VALIDATOR"
                } else {
                    "UNSTAKE · RETURN TO YOUR BALANCE"
                };
                (
                    network,
                    format!(
                        "{label}\n{} OTH\nVALIDATOR  V{validator:02}",
                        format_oth(*amount)
                    ),
                )
            }
            DeviceAction::ClaimRewards { network } => (
                network,
                "CLAIM ALL AVAILABLE STAKING REWARDS\nCREDIT TO YOUR OWN BALANCE".to_owned(),
            ),
            DeviceAction::SendToken {
                network,
                symbol,
                to,
                amount,
            } => {
                if !recipient(to) || !units(*amount) || !issued_symbol(symbol) {
                    return Err("Invalid issued-token payment".into());
                }
                (
                    network,
                    format!(
                        "SEND ISSUED TOKEN  {symbol}\n{amount} ATOMIC UNITS\nVERIFY TOKEN AND DECIMALS ON YOUR NODE\n\nRECIPIENT\n{to}"
                    ),
                )
            }
            DeviceAction::RevokeToken {
                network,
                symbol,
                spender,
                expected,
            } => {
                if !recipient(spender)
                    || !issued_symbol(symbol)
                    || !(1..9_007_199_254_740_991).contains(expected)
                {
                    return Err("Invalid token allowance revocation".into());
                }
                (
                    network,
                    format!(
                        "REVOKE TOKEN ALLOWANCE  {symbol}\nREVISION  {expected}\n\nSPENDER\n{spender}"
                    ),
                )
            }
            DeviceAction::UnlockToken {
                network,
                symbol,
                id,
            } => {
                if !issued_symbol(symbol) || !transaction_id(id) {
                    return Err("Invalid token lock".into());
                }
                (
                    network,
                    format!("RELEASE MATURED {symbol} TO YOUR BALANCE\n\nLOCK TRANSACTION\n{id}"),
                )
            }
            DeviceAction::TransferNft { network, id, to } => {
                if !recipient(to) || !transaction_id(id) {
                    return Err("Invalid collectible payment".into());
                }
                (
                    network,
                    format!("TRANSFER NFT OWNERSHIP\n\nISSUE TRANSACTION\n{id}\n\nRECIPIENT\n{to}"),
                )
            }
            DeviceAction::ClaimEscrow { network, id } => (
                network,
                reference_review(
                    id,
                    "CLAIM MATURED ESCROW\nVERIFY THE BENEFICIARY AND AMOUNT",
                )?,
            ),
            DeviceAction::RefundEscrow { network, id } => (
                network,
                reference_review(
                    id,
                    "REFUND EXPIRED ESCROW\nVERIFY THE REFUND WINDOW AND AMOUNT",
                )?,
            ),
            DeviceAction::ClaimStream { network, id } => (
                network,
                reference_review(
                    id,
                    "CLAIM VESTED STREAM BALANCE\nVERIFY THE ASSET AND ACCRUED UNITS",
                )?,
            ),
            DeviceAction::RefundMilestone { network, id } => (
                network,
                reference_review(
                    id,
                    "REFUND EXPIRED MILESTONE\nVERIFY THE UNRELEASED BALANCE",
                )?,
            ),
            DeviceAction::CancelOrder { network, id } => (
                network,
                reference_review(
                    id,
                    "CANCEL LIMIT ORDER\nVERIFY THE MARKET AND RETURN OF RESERVED FUNDS",
                )?,
            ),
            DeviceAction::Revoke { network, id } => (
                network,
                reference_review(
                    id,
                    "REVOKE AGENT GRANT\nVERIFY THE AGENT AND SPENDING AUTHORITY",
                )?,
            ),
            DeviceAction::RevokeSponsor { network, id } => (
                network,
                reference_review(id, "REVOKE FEE SPONSORSHIP\nVERIFY THE SPONSORED ACCOUNT")?,
            ),
            DeviceAction::ShieldCancel { network, id } => (
                network,
                reference_review(
                    id,
                    "CANCEL DELAYED PAYMENT\nVERIFY THAT THE RELEASE TIME HAS NOT PASSED",
                )?,
            ),
            DeviceAction::ShieldVeto { network, id } => (
                network,
                reference_review(
                    id,
                    "VETO EMERGENCY RECOVERY\nBLOCK THE PENDING STANDBY TAKEOVER",
                )?,
            ),
            DeviceAction::ShieldRetire { network, id } => (
                network,
                reference_review(
                    id,
                    "RETIRE STANDBY KEY\nREMOVE THIS STANDBY RECOVERY AUTHORITY",
                )?,
            ),
            DeviceAction::RevokeFile { network, id } => (
                network,
                reference_review(
                    id,
                    "REVOKE FILE CERTIFICATE\nTHE ORIGINAL CERTIFICATE REMAINS ON THE LEDGER",
                )?,
            ),

            DeviceAction::Vote { network, id, yes }
            | DeviceAction::VoteChange { network, id, yes } => {
                let ballot = if matches!(self.action, DeviceAction::VoteChange { .. }) {
                    "STAKE-WEIGHTED CHANGE"
                } else {
                    "PROPOSAL"
                };
                let choice = if *yes { "YES" } else { "NO" };
                (
                    network,
                    reference_review(
                        id,
                        &format!(
                            "VOTE {choice} ON {ballot}\nVERIFY THE PROPOSAL AND REVIEW PERIOD"
                        ),
                    )?,
                )
            }
            DeviceAction::ShieldAdd { network, to }
            | DeviceAction::ShieldRemove { network, to } => {
                if !recipient(to) {
                    return Err("Invalid Shield contact".into());
                }
                let intent = if matches!(self.action, DeviceAction::ShieldAdd { .. }) {
                    "ADD SHIELD CONTACT\nTRUST AFTER 24 HOURS"
                } else {
                    "REMOVE SHIELD CONTACT"
                };
                (network, format!("{intent}\n\nCONTACT\n{to}"))
            }
            DeviceAction::ShieldSend {
                network,
                to,
                amount,
                delay_ms,
            } => {
                if !recipient(to)
                    || !units(*amount)
                    || !(30_000..=30 * MILLISECONDS_PER_DAY).contains(delay_ms)
                {
                    return Err("Invalid delayed payment".into());
                }
                (
                    network,
                    format!(
                        "RESERVE {} OTH FOR DELAYED PAYMENT\nRELEASE DELAY  {delay_ms} MS\nCANCEL ONLY BEFORE RELEASE\n\nRECIPIENT\n{to}",
                        format_oth(*amount)
                    ),
                )
            }
            DeviceAction::CreateEscrow {
                network,
                to,
                amount,
                unlock_at,
                expires_at,
            } => {
                if !recipient(to)
                    || !units(*amount)
                    || *unlock_at == 0
                    || unlock_at >= expires_at
                    || *expires_at > MAX_SAFE_TIMESTAMP
                    // Creation must strictly precede unlock, and the ledger
                    // limits total time from creation to expiry to one year.
                    || expires_at - unlock_at >= 365 * MILLISECONDS_PER_DAY
                {
                    return Err("Invalid escrow amount, recipient or window".into());
                }
                (
                    network,
                    format!(
                        "CREATE ESCROW FOR {} OTH\nUNLOCK  {unlock_at} UNIX MS\nEXPIRES  {expires_at} UNIX MS\nVERIFY FUTURE WINDOW ON YOUR NODE\n\nBENEFICIARY\n{to}",
                        format_oth(*amount)
                    ),
                )
            }
            DeviceAction::LockToken {
                network,
                symbol,
                amount,
                unlock_at,
            } => {
                if !issued_symbol(symbol)
                    || !units(*amount)
                    || !(1..=MAX_SAFE_TIMESTAMP).contains(unlock_at)
                {
                    return Err("Invalid issued-token lock".into());
                }
                (
                    network,
                    format!(
                        "LOCK ISSUED TOKEN  {symbol}\n{amount} ATOMIC UNITS\nUNLOCK  {unlock_at} UNIX MS\nVERIFY FUTURE WINDOW AND DECIMALS ON YOUR NODE"
                    ),
                )
            }
            DeviceAction::CancelPayment { network, id } => {
                if !transaction_id(id) {
                    return Err("Invalid payment request".into());
                }
                (
                    network,
                    format!("CANCEL YOUR PENDING MULTISIG PAYMENT\n\nREQUEST TRANSACTION\n{id}"),
                )
            }
            DeviceAction::CancelRotation { network } => (
                network,
                "CANCEL PENDING KEY ROTATION\nKEEP CURRENT ACCOUNT CONTROLLER".to_owned(),
            ),
            DeviceAction::CancelRecovery { network } => (
                network,
                "CANCEL PENDING ACCOUNT RECOVERY\nKEEP CURRENT ACCOUNT CONTROLLER".to_owned(),
            ),
        };
        if !valid_hash(network) {
            return Err("Invalid network ID".into());
        }
        Ok(format!(
            "{details}\n\nFROM\n{}\n\nNETWORK\n{network}\n\nNEXT NONCE  {}\n\nOFFLINE DEVNET · VERIFY EVERY FIELD AND FUNDS ON YOUR NODE.",
            self.from, self.nonce
        ))
    }

    /// Sign only a previously displayed, validated action with the matching
    /// Suite 04 vault. The host must bind consent to the original request bytes.
    pub fn approve(&self, key: &HybridSigningKey, reviewed: &str) -> Result<Value> {
        if self.review(&key.address()?)? != reviewed {
            return Err("Offline review mismatch".into());
        }
        let tx = json!({"chainId": CHAIN_ID, "from": self.from, "nonce": self.nonce,
            "publicKey": BASE64.encode(&key.public_key()), "action": self.action});
        let mut message = b"OTH/v1/transaction\0".to_vec();
        message.extend(crate::verify::canonical(&tx)?);
        let signed = key.sign_envelope(&message)?;
        let tx = crate::transfer::complete_transfer(tx, &message, &signed)?;
        if authenticated_signer(&tx)? != self.from {
            return Err("Signature mismatch".into());
        }
        Ok(tx)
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

    #[test]
    fn mining_approval_is_bound_to_account_epoch_nonce_and_proof() -> Result<()> {
        let key = HybridSigningKey::generate()?;
        let from = key.address()?;
        let order = |epoch: u64, solution: u64, nonce: u64| {
            serde_json::from_value::<DeviceOrder>(json!({
                "format":"OTH-REQUEST-1","chainId":CHAIN_ID,"from":from,"nonce":nonce,
                "action":{"type":"mine","network":"a".repeat(64),"epoch":epoch,"solution":solution}
            }))
        };
        let request = order(0, 77, 1)?;
        let review = request.review(&from)?;
        assert!(review.contains("EPOCH  0\nPROOF  77"));
        assert!(order(0, 1 << 32, 1).is_err());
        assert!(order(1 << 53, 77, 1)?.review(&from).is_err());
        assert!(order(1, 77, 1)?.approve(&key, &review).is_err());
        assert!(order(0, 78, 1)?.approve(&key, &review).is_err());
        assert!(order(0, 77, 2)?.approve(&key, &review).is_err());
        assert!(
            request
                .review(&HybridSigningKey::generate()?.address()?)
                .is_err()
        );
        let signed = request.approve(&key, &review)?;
        assert_eq!(authenticated_signer(&signed)?, from);
        Ok(())
    }

    #[test]
    fn device_batch_maximum_requires_the_exact_account_and_review() {
        let key = HybridSigningKey::generate().unwrap();
        let from = key.address().unwrap();
        let rows: Vec<Value> = (0u8..65)
            .map(|index| {
                let to = crate::transfer::address_from_bytes(&[index]).unwrap();
                json!({"to": to, "amount": 1})
            })
            .collect();
        let order = |n| {
            serde_json::from_value::<DeviceOrder>(json!({
                "format": "OTH-REQUEST-1", "chainId": CHAIN_ID, "from": from,
                "nonce": 1, "action": {"type": "multiTransfer", "payments": &rows[..n],
                    "network": "b".repeat(64), "memo": "Payroll"}
            }))
            .unwrap()
        };
        assert!(order(65).review(&from).is_err());
        let batch = order(64);
        let text = batch.review(&from).unwrap();
        assert!(text.starts_with("0.000064 OTH TOTAL\n64 RECIPIENTS"));
        for row in rows.iter().take(64) {
            assert!(text.contains(row["to"].as_str().unwrap()));
        }
        assert!(
            batch
                .approve(&HybridSigningKey::generate().unwrap(), &text)
                .is_err()
        );
        assert!(
            batch
                .approve(&key, &order(63).review(&from).unwrap())
                .is_err()
        );
        let tx = batch.approve(&key, &text).unwrap();
        assert_eq!(tx["action"]["payments"].as_array().unwrap().len(), 64);
        assert_eq!(authenticated_signer(&tx).unwrap(), from);
        assert!(serde_json::to_vec(&tx).unwrap().len() < MAX_REPLY);
    }
}
