//! Journal-only, lossless packing of long, canonical Base64 fields. Checksums
//! cover the stored frame. The original JSON goes to the normal consensus
//! verifier. An old JSON record is readable without migration. No signing
//! domain, network message or in-memory transaction changes.
use crate::Result;
use data_encoding::BASE64;
use std::{borrow::Cow, collections::HashMap};

const HEADER: &[u8] = b"\xffOTH\x01";
const BLOB: u8 = 0xff;
const REF: u8 = 0xfe;
const MAX_REFS: usize = 4096;
const MIN_BINARY: usize = 128;
const MAX_BINARY: usize = 65535;

pub(super) fn pack(raw: Vec<u8>) -> Result<Vec<u8>> {
    if !raw.is_ascii() {
        // Valid UTF-8 cannot contain either reserved byte.
        std::str::from_utf8(&raw)?;
    }
    let mut out = Vec::with_capacity(raw.len());
    out.extend_from_slice(HEADER);
    let mut fields = HashMap::<&[u8], u16>::new();
    let mut last = 0;
    let mut start = 0;
    for (i, &c) in raw.iter().enumerate() {
        if c != b'"' {
            continue;
        }
        let part = &raw[start..i];
        if part.len() >= MIN_BINARY.div_ceil(3) * 4
            && part.len() <= MAX_BINARY.div_ceil(3) * 4
            && part.len().is_multiple_of(4)
            && fields.len() < MAX_REFS
        {
            if let Some(id) = fields.get(part) {
                out.extend_from_slice(&raw[last..start]);
                out.push(REF);
                out.extend_from_slice(&id.to_be_bytes());
                last = i;
            } else if let Ok(bytes) = BASE64.decode(part)
                && (MIN_BINARY..=MAX_BINARY).contains(&bytes.len())
                && BASE64.encode(&bytes).as_bytes() == part
            {
                out.extend_from_slice(&raw[last..start]);
                out.push(BLOB);
                out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
                out.extend_from_slice(&bytes);
                fields.insert(part, fields.len() as u16);
                last = i;
            }
        }
        start = i + 1;
    }
    if last == 0 {
        return Ok(raw);
    }
    out.extend_from_slice(&raw[last..]);
    Ok(if out.len() < raw.len() { out } else { raw })
}

pub(super) fn unpack(stored: &[u8], limit: usize) -> Result<Cow<'_, [u8]>> {
    if stored.len() > limit {
        return Err("Oversized record".into());
    }
    let Some(mut input) = stored.strip_prefix(HEADER) else {
        if stored.first() == Some(&BLOB) {
            return Err("Unknown journal encoding".into());
        }
        return Ok(Cow::Borrowed(stored));
    };
    let mut out = Vec::with_capacity(stored.len());
    let mut refs = Vec::<std::ops::Range<usize>>::new();
    while !input.is_empty() {
        let i = input
            .iter()
            .position(|&v| v == BLOB || v == REF)
            .unwrap_or(input.len());
        if i > limit - out.len() {
            return Err("Expanded journal limit".into());
        }
        out.extend_from_slice(&input[..i]);
        input = &input[i..];
        if input.is_empty() {
            break;
        }
        let [tag, hi, lo, rest @ ..] = input else {
            return Err("Truncated binary header".into());
        };
        let n = u16::from_be_bytes([*hi, *lo]) as usize;
        if *tag == REF {
            let range = refs.get(n).ok_or("Unknown binary reference")?.clone();
            if range.len() > limit - out.len() {
                return Err("Expanded journal limit".into());
            }
            out.extend_from_within(range);
            input = rest;
        } else {
            if !(MIN_BINARY..=rest.len()).contains(&n)
                || refs.len() >= MAX_REFS
                || BASE64.encode_len(n) > limit - out.len()
            {
                return Err("Invalid binary length".into());
            }
            let start = out.len();
            out.extend_from_slice(BASE64.encode(&rest[..n]).as_bytes());
            refs.push(start..out.len());
            input = &rest[n..];
        }
    }
    if refs.is_empty() {
        return Err("Empty packed frame".into());
    }
    Ok(Cow::Owned(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn frame_roundtrip_including_binary_markers_and_unicode() -> Result<()> {
        let key = BASE64.encode(&[0xfe; 2001]);
        let signature = BASE64.encode(&[0xff; 38974]);
        let payment = serde_json::json!({"key":key, "signature":signature,"memo":"টাকা \"hello\""});
        let json = serde_json::to_vec(&vec![payment; 8])?;
        let frame = pack(json.clone())?;
        assert!(frame.len() < json.len() / 5);
        assert_eq!(&*unpack(&frame, json.len())?, json);
        assert!(unpack(&frame, json.len() - 1).is_err());
        assert_eq!(&*unpack(&json, json.len())?, json);
        Ok(())
    }
    #[test]
    fn malformed_lengths_and_references_fail_closed() {
        for suffix in [
            &[REF, 0, 0][..],
            &[BLOB],
            &[BLOB, 0, 1, 0],
            &[BLOB, 255, 255],
            &[0],
        ] {
            assert!(unpack(&[HEADER, suffix].concat(), 4096).is_err());
        }
        assert!(unpack(b"\xffOTH\x02", 4096).is_err());
    }
    #[test]
    fn non_binary_records_keep_the_original_encoding() -> Result<()> {
        let raw = serde_json::to_vec(&serde_json::json!({"memo":"@".repeat(1500)}))?;
        assert_eq!(pack(raw.clone())?, raw);
        Ok(())
    }
}
