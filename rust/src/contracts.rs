//! Interpreter for the network's closed WASM-v1 grammar. The fixed module
//! framing and opcode whitelist exclude imports, memory and control flow.
use super::*;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Contract {
    id: String,
    name: String,
    owner: String,
    code: String,
    value: i32,
    calls: u64,
    last_caller: Option<String>,
}

fn contract_id(owner: &str, code: &str, name: &str) -> Result<String> {
    check(
        !name.is_empty()
            && name.len() <= 40
            && name.trim() == name
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b" _-".contains(&b)),
        "Invalid contract name",
    )?;
    let payload = serde_json::to_vec(&["orethium/wasm/v1", owner, code, name])?;
    Ok(format!(
        "CTR_{}",
        data_encoding::HEXUPPER.encode(&Sha3_256::digest(payload))
    ))
}

fn constant(bytes: &mut std::slice::Iter<'_, u8>) -> Result<i32> {
    let mut previous = 0u8;
    let mut n = 0i64;
    for i in 0..5 {
        let b = *bytes.next().ok_or("Truncated i32")?;
        n |= i64::from(b & 127) << (i * 7);
        if b & 128 == 0 {
            check(
                i == 0 || !((b == 0 && previous & 64 == 0) || (b == 127 && previous & 64 != 0)),
                "Nonminimal i32",
            )?;
            if b & 64 != 0 {
                n |= -1i64 << ((i + 1) * 7);
            }
            return Ok(i32::try_from(n)?);
        }
        previous = b;
    }
    Err("Oversized i32".into())
}

const HEADER:&[u8]=b"\0asm\x01\0\0\0\x01\x07\x01\x60\x02\x7f\x7f\x01\x7f\x03\x02\x01\0\x07\x08\x01\x04step\0\0\x0a";
fn step(code: &str, previous: i32, input: i32) -> Result<i32> {
    check(code.len() <= 684, "Contract exceeds module limit")?;
    let file = BASE64.decode(code.as_bytes())?;
    let body = file.strip_prefix(HEADER).ok_or("Unsupported module ABI")?;
    check(
        (6..=99).contains(&body.len())
            && body[0] as usize == body.len() - 1
            && body[1] == 1
            && body[2] as usize == body.len() - 3
            && body[3] == 0
            && body.last() == Some(&11),
        "Invalid WASM framing",
    )?;
    let mut bytes = body[4..body.len() - 1].iter();
    let mut stack = Vec::<i32>::with_capacity(16);
    let mut count = 0;
    while let Some(&op) = bytes.next() {
        count += 1;
        check(count <= 32, "Instruction limit exceeded")?;
        let value = match op {
            0x20 => match bytes.next() {
                Some(0) => previous,
                Some(1) => input,
                _ => return Err("Unknown local".into()),
            },
            0x41 => constant(&mut bytes)?,
            0x45 => i32::from(stack.pop().ok_or("Missing operand")? == 0),
            0x1b => {
                let cond = stack.pop().ok_or("Missing condition")?;
                let b = stack.pop().ok_or("Missing second selection")?;
                let a = stack.pop().ok_or("Missing first selection")?;
                if cond != 0 { a } else { b }
            }
            _ => {
                let b = stack.pop().ok_or("Missing right operand")?;
                let a = stack.pop().ok_or("Missing left operand")?;
                match op {
                    0x46 => i32::from(a == b),
                    0x47 => i32::from(a != b),
                    0x48 => i32::from(a < b),
                    0x4a => i32::from(a > b),
                    0x4c => i32::from(a <= b),
                    0x4e => i32::from(a >= b),
                    0x6a => a.wrapping_add(b),
                    0x6b => a.wrapping_sub(b),
                    0x6c => a.wrapping_mul(b),
                    _ => return Err("Unsupported WASM instruction".into()),
                }
            }
        };
        check(stack.len() < 16, "Operand stack limit exceeded")?;
        stack.push(value);
    }
    check(stack.len() == 1, "Contract must return one i32")?;
    Ok(stack[0])
}

impl State {
    pub(super) fn check_contracts(&self) -> Result<()> {
        for (id, c) in &self.contracts {
            check(
                id == &c.id
                    && self.accounts.contains_key(&c.owner)
                    && c.calls <= MAX_SAFE
                    && id == &contract_id(&c.owner, &c.code, &c.name)?
                    && match &c.last_caller {
                        None => c.calls == 0 && c.value == 0,
                        Some(last) => c.calls > 0 && self.accounts.contains_key(last),
                    },
                "Invalid contract deployment",
            )?;
            step(&c.code, 0, 0)?;
        }
        Ok(())
    }

    pub(super) fn contract_action(&mut self, kind: &str, a: &Value, from: &str) -> Result<()> {
        if kind == "deploy" {
            fields(a, &["name", "code"])?;
            let code = string(a, "code")?;
            let name = string(a, "name")?;
            let id = contract_id(from, code, name)?;
            step(code, 0, 0)?;
            let c = Contract {
                id: id.clone(),
                owner: from.into(),
                code: code.into(),
                name: name.into(),
                calls: 0,
                value: 0,
                last_caller: None,
            };
            check(self.contracts.insert(id, c).is_none(), "Duplicate contract")?;
        } else {
            fields(a, &["id", "input"])?;
            let input = i32::try_from(a["input"].as_i64().ok_or("Missing i32 input")?)?;
            let c = self
                .contracts
                .get_mut(string(a, "id")?)
                .ok_or("Unknown contract")?;
            c.value = step(&c.code, c.value, input)?;
            accumulate(&mut c.calls, 1)?;
            c.last_caller = Some(from.into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn run(body: &[u8]) -> Result<i32> {
        let n = body.len() as u8;
        let bytes = [HEADER, &[n + 4, 1, n + 2, 0], body, &[11]].concat();
        step(&BASE64.encode(&bytes), i32::MAX, 1)
    }
    #[test]
    fn wasm_bounds_and_canonical_constants() -> Result<()> {
        assert_eq!(run(&[32, 0, 32, 1, 106])?, i32::MIN);
        assert_eq!(run(&[65, 0x7f])?, -1);
        assert_eq!(run(&[65, 128, 128, 128, 128, 120])?, i32::MIN);
        for expr in [
            &[65, 128, 0][..],
            &[65, 128, 128, 128, 128, 8],
            &[65, 128],
            &[32, 2],
            &[32, 1, 106],
            &[32, 1, 0x10],
            &[32, 0, 32, 1],
        ] {
            assert!(run(expr).is_err());
        }
        let mut expr = vec![32, 1];
        expr.extend([0x45; 32]);
        assert!(run(&expr).is_err());
        let expr = [32, 0].repeat(17);
        assert!(run(&expr).is_err());
        Ok(())
    }
}
