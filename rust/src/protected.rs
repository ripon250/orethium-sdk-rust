//! Recreate the public savings intent from each signed action in block order.
//! The full node still owns balance, spending-policy and controller checks.
use crate::{CHAIN_ID, Result, SUPPLY, valid_address, valid_hash, verify::verify_slh};
use data_encoding::HEXLOWER;
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Default)]
pub(crate) struct SafeKeys(BTreeMap<String, (String, String)>);

impl SafeKeys {
    /// Rehydrate an enrolled savings key from an authenticated parent ledger.
    pub(crate) fn existing(id: &str, owner: &str, key: &str) -> Self {
        Self(BTreeMap::from([(
            id.to_owned(),
            (owner.to_owned(), key.to_owned()),
        )]))
    }

    pub(crate) fn check(&mut self, tx: &Value, signer: &str, network: &str) -> Result<()> {
        let a = &tx["action"];
        let kind = match a["type"].as_str() {
            Some(k @ ("createSafe" | "withdrawSafe")) => k,
            _ => return Ok(()),
        };
        let owner = tx["from"].as_str().ok_or("Missing owner")?;
        let nonce = tx["nonce"].as_u64().ok_or("Missing owner nonce")?;
        let amount = a["amount"]
            .as_u64()
            .filter(|n| (1..=SUPPLY).contains(n))
            .ok_or("Invalid savings amount")?;
        let fields = a.as_object().ok_or("Missing safe action")?.len();
        let (key, binding) = if kind == "createSafe" {
            let key = a["key"].as_str().ok_or("Missing savings public key")?;
            if fields != 5 || !valid_hash(key) {
                return Err("Invalid savings deposit".into());
            }
            (key.to_owned(), format!("slh_public_key={key}"))
        } else {
            let id = a["id"].as_str().ok_or("Missing original deposit ID")?;
            let (holder, key) = self.0.get(id).ok_or("Unknown savings deposit")?;
            let to = a["to"].as_str().ok_or("Missing recipient")?;
            if fields != 6 || owner != holder || !valid_address(to) {
                return Err("Invalid savings withdrawal".into());
            }
            (key.clone(), format!("vault={id}\nrecipient={to}"))
        };
        let message = format!(
            "OTH/SAFE/1\nchain={CHAIN_ID}\nauthorization=ML-DSA-65+SLH-DSA-SHA2-128s\n\
             network={network}\naccount={owner}\nsigner={signer}\nnonce={nonce}\n\
             action={kind}\namount_micro_OTH={amount}\n{binding}"
        );
        let proof = a["proof"]
            .as_str()
            .filter(|s| s.len() == 15712)
            .ok_or("Invalid savings proof length")?;
        verify_slh(
            &HEXLOWER.decode(key.as_bytes())?,
            message.as_bytes(),
            &HEXLOWER.decode(proof.as_bytes())?,
        )?;
        if kind == "createSafe" {
            let id = tx["id"].as_str().ok_or("Missing deposit ID")?;
            if self
                .0
                .insert(id.to_owned(), (owner.to_owned(), key))
                .is_some()
            {
                return Err("Duplicate savings deposit".into());
            }
        }
        Ok(())
    }
}
