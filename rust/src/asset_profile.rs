//! Validation only. Validators never load a remote URL or decode image pixels.
use super::*;

pub(super) fn validate(profile: &BTreeMap<String, String>) -> Result<()> {
    for (field, value) in profile {
        match field.as_str() {
            "description" => {
                check(
                    value.encode_utf16().count() <= 280
                        && !value.contains(['<', '>'])
                        && value
                            .chars()
                            .all(|c| c == '\n' || crate::transfer::valid_memo(&format!("a{c}"))),
                    "Invalid token description",
                )?;
            }
            "logo" | "banner" => {
                if !value.is_empty() {
                    image(field == "logo", value)?;
                }
            }
            "website" | "x" | "telegram" | "discord" => {
                if !value.is_empty() {
                    link(field, value)?;
                }
            }
            _ => return Err("Unexpected token profile field".into()),
        }
    }
    Ok(())
}

fn link(field: &str, value: &str) -> Result<()> {
    let raw = value
        .strip_prefix("https://")
        .ok_or("Profile link must use HTTPS")?;
    check(
        value.len() <= 240
            && raw.bytes().all(|b| {
                b.is_ascii_graphic() && !matches!(b, b'"' | b'\'' | b'<' | b'>' | b'\\' | 96)
            }),
        "Invalid link syntax",
    )?;
    for (i, b) in raw.bytes().enumerate() {
        if b == b'%' {
            check(
                raw.as_bytes()
                    .get(i + 1..i + 3)
                    .is_some_and(|v| v.iter().all(u8::is_ascii_hexdigit)),
                "Invalid link escape",
            )?;
        }
    }
    let host = raw
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let labels: Vec<_> = host.split('.').collect();
    // Do not accept encoded hostnames until URL normalization is available.
    check(
        labels.len() >= 2
            && labels
                .last()
                .is_some_and(|s| s.len() >= 2 && s.bytes().all(|b| b.is_ascii_alphabetic()))
            && labels.iter().all(|s| {
                (1..=63).contains(&s.len())
                    && !s.starts_with('-')
                    && !s.ends_with('-')
                    && !s.starts_with("xn--")
                    && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            }),
        "Invalid website host",
    )?;
    let site = host.strip_prefix("www.").unwrap_or(&host);
    let allowed = match field {
        "website" => return Ok(()),
        "x" => matches!(site, "x.com" | "twitter.com"),
        "telegram" => matches!(site, "t.me" | "telegram.me"),
        "discord" => matches!(site, "discord.gg" | "discord.com"),
        _ => false,
    };
    let path = raw[host.len()..]
        .split(['?', '#'])
        .next()
        .unwrap_or_default();
    check(
        allowed
            && path.starts_with('/')
            && path.len() > 1
            && !path.starts_with("//")
            && !path.split('/').any(|segment| {
                matches!(
                    segment.to_ascii_lowercase().replace("%2e", ".").as_str(),
                    "." | ".."
                )
            }),
        "Invalid social link",
    )
}

fn le(bytes: &[u8]) -> u32 {
    bytes
        .iter()
        .rev()
        .fold(0u32, |a, b| (a << 8) | u32::from(*b))
}
fn chunk<'a>(src: &mut &'a [u8], tag: &[u8]) -> Result<&'a [u8]> {
    check(src.len() >= 8 && src.starts_with(tag), "Invalid WebP chunk")?;
    let n = le(&src[4..8]) as usize;
    check(n > 0 && n <= src.len() - 8, "Invalid WebP size")?;
    let data = &src[8..8 + n];
    *src = &src[8 + n..];
    if n % 2 == 1 {
        *src = src.strip_prefix(&[0]).ok_or("Missing image padding")?;
    }
    Ok(data)
}

fn image(logo: bool, value: &str) -> Result<()> {
    let (limit, max_width, max_height) = if logo {
        (24 * 1024, 512, 512)
    } else {
        (72 * 1024, 1600, 900)
    };
    let data = value
        .strip_prefix("data:image/webp;base64,")
        .ok_or("WebP image required")?;
    check(data.len() <= 4 * limit / 3, "Artwork exceeds limit")?;
    let bytes = BASE64.decode(data.as_bytes())?;
    check(
        (26..=limit).contains(&bytes.len())
            && bytes.starts_with(b"RIFF")
            && le(&bytes[4..8]) as usize == bytes.len() - 8
            && &bytes[8..12] == b"WEBP",
        "Invalid WebP wrapper",
    )?;
    let mut src = &bytes[12..];
    let mut canvas = None;
    let mut alpha = false;
    if src.starts_with(b"VP8X") {
        let ext = chunk(&mut src, b"VP8X")?;
        check(
            ext.len() == 10 && le(&ext[..4]) & !0x30 == 0,
            "Unapproved WebP extensions",
        )?;
        canvas = Some((1 + le(&ext[4..7]), 1 + le(&ext[7..10])));
        if ext[0] & 32 != 0 {
            let color = chunk(&mut src, b"ICCP")?;
            check(
                (128..=4096).contains(&color.len())
                    && le(&color[..4]).swap_bytes() as usize == color.len()
                    && &color[36..40] == b"acsp",
                "Invalid ICC profile",
            )?;
        }
        alpha = ext[0] & 16 != 0;
    }
    let (width, height) = if src.starts_with(b"VP8L") {
        let frame = chunk(&mut src, b"VP8L")?;
        check(
            frame.len() > 5 && frame[0] == 0x2f && frame[4] & 0xe0 == 0,
            "Invalid lossless frame",
        )?;
        let bits = le(&frame[1..5]);
        (1 + (bits & 0x3fff), 1 + ((bits >> 14) & 0x3fff))
    } else {
        if alpha {
            let mask = chunk(&mut src, b"ALPH")?;
            check(mask.len() >= 2 && mask[0] & 0xe2 == 0, "Invalid alpha mask")?;
        }
        let frame = chunk(&mut src, b"VP8 ")?;
        check(
            frame.len() > 10
                && frame[0] & 0x19 == 0x10
                && frame[3..6] == [0x9d, 1, 42]
                && (le(&frame[..3]) >> 5) < (frame.len() - 10) as u32,
            "Invalid lossy frame",
        )?;
        (le(&frame[6..8]), le(&frame[8..10]))
    };
    check(
        src.is_empty()
            && canvas.is_none_or(|c| c == (width, height))
            && (1..=max_width).contains(&width)
            && (1..=max_height).contains(&height),
        "Invalid image dimensions or trailing data",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_profile_parsing() {
        assert!(link("x", "https://www.x.com/orethium_qt").is_ok());
        for invalid in [
            "https://x.com@other.net/path",
            "https://x.com/..",
            "https://x.com/a%",
            "https://x.com.evil.net/demo",
            "http://x.com/test",
        ] {
            assert!(link("x", invalid).is_err());
        }
        assert!(image(true, "data:image/webp;base64,AAAA").is_err());
    }
}
