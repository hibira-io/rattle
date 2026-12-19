//! Hex, unpadded URL-safe base64, and the URL encodings that the protocol
//! signs.

const HEX: [u8; 16] = [
    b'0', b'1', b'2', b'3', b'4', b'5', b'6', b'7', b'8', b'9', b'a', b'b', b'c', b'd', b'e', b'f',
];

/// Lowercase hex.
pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 15) as usize] as char);
    }
    out
}

fn hex_value(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        _ => None,
    }
}

/// The bytes of a hex string, or `None` if it isn't one.
pub fn unhex(text: &str) -> Option<Vec<u8>> {
    let digits = text.as_bytes();
    if digits.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(digits.len() / 2);
    let mut i = 0;
    while i < digits.len() {
        let high = hex_value(digits[i])?;
        let low = hex_value(digits[i + 1])?;
        out.push(high * 16 + low);
        i += 2;
    }
    Some(out)
}

const BASE64URL: [u8; 64] = [
    b'A', b'B', b'C', b'D', b'E', b'F', b'G', b'H', b'I', b'J', b'K', b'L', b'M', b'N', b'O', b'P',
    b'Q', b'R', b'S', b'T', b'U', b'V', b'W', b'X', b'Y', b'Z', b'a', b'b', b'c', b'd', b'e', b'f',
    b'g', b'h', b'i', b'j', b'k', b'l', b'm', b'n', b'o', b'p', b'q', b'r', b's', b't', b'u', b'v',
    b'w', b'x', b'y', b'z', b'0', b'1', b'2', b'3', b'4', b'5', b'6', b'7', b'8', b'9', b'-', b'_',
];

/// Unpadded URL-safe base64 (RFC 4648, section 5).
pub fn base64url(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 4 / 3 + 4);
    let mut i = 0;
    while i < bytes.len() {
        let rest = bytes.len() - i;
        let b0 = bytes[i] as u32;
        let b1 = if rest > 1 { bytes[i + 1] as u32 } else { 0 };
        let b2 = if rest > 2 { bytes[i + 2] as u32 } else { 0 };
        let group = (b0 << 16) | (b1 << 8) | b2;
        out.push(BASE64URL[((group >> 18) & 63) as usize] as char);
        out.push(BASE64URL[((group >> 12) & 63) as usize] as char);
        if rest > 1 {
            out.push(BASE64URL[((group >> 6) & 63) as usize] as char);
        }
        if rest > 2 {
            out.push(BASE64URL[(group & 63) as usize] as char);
        }
        i += 3;
    }
    out
}

fn base64url_value(digit: u8) -> Option<u32> {
    match digit {
        b'A'..=b'Z' => Some((digit - b'A') as u32),
        b'a'..=b'z' => Some((digit - b'a') as u32 + 26),
        b'0'..=b'9' => Some((digit - b'0') as u32 + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// The bytes of unpadded URL-safe base64, or `None`. Like Go's
/// `RawURLEncoding`, it refuses padding and stray low bits.
pub fn unbase64url(text: &str) -> Option<Vec<u8>> {
    let digits = text.as_bytes();
    if digits.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(digits.len() * 3 / 4);
    let mut i = 0;
    while i < digits.len() {
        let rest = digits.len() - i;
        let mut group = 0u32;
        let take = if rest < 4 { rest } else { 4 };
        for j in 0..4 {
            let value = if j < take { base64url_value(digits[i + j])? } else { 0 };
            group = (group << 6) | value;
        }
        out.push((group >> 16) as u8);
        if take > 2 {
            out.push((group >> 8) as u8);
        } else if group & 0xffff != 0 {
            return None;
        }
        if take > 3 {
            out.push(group as u8);
        } else if take == 3 && group & 0xff != 0 {
            return None;
        }
        i += 4;
    }
    Some(out)
}

fn push_escaped(out: &mut String, text: &str, keep: fn(u8) -> bool, space_as_plus: bool) {
    for &byte in text.as_bytes() {
        if keep(byte) {
            out.push(byte as char);
        } else if space_as_plus && byte == b' ' {
            out.push('+');
        } else {
            out.push('%');
            out.push(HEX_UPPER[(byte >> 4) as usize] as char);
            out.push(HEX_UPPER[(byte & 15) as usize] as char);
        }
    }
}

const HEX_UPPER: [u8; 16] = [
    b'0', b'1', b'2', b'3', b'4', b'5', b'6', b'7', b'8', b'9', b'A', b'B', b'C', b'D', b'E', b'F',
];

fn form_safe(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'*' || byte == b'-' || byte == b'.' || byte == b'_'
}

/// `application/x-www-form-urlencoded`, as the WHATWG URL standard writes it.
pub fn form_encode(out: &mut String, text: &str) {
    push_escaped(out, text, form_safe, true);
}

fn path_safe(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'$' | b'&' | b'+' | b',' | b':' | b'=' | b'@')
}

/// One path segment, as Go's `url.PathEscape` writes it.
pub fn path_segment(out: &mut String, text: &str) {
    push_escaped(out, text, path_safe, false);
}

/// The text of a form-encoded value: `+` is a space and `%XX` a byte.
pub fn form_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let byte = bytes[i];
        if byte == b'+' {
            out.push(b' ');
            i += 1;
        } else if byte == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let high = hex_value(bytes[i + 1])?;
            let low = hex_value(bytes[i + 2])?;
            out.push(high * 16 + low);
            i += 3;
        } else {
            out.push(byte);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// The value of `name` in a form-encoded body such as
/// `socket_id=1.2&channel_name=private-a`.
pub fn form_value(body: &str, name: &str) -> Option<String> {
    for pair in body.split('&') {
        let (key, value) = match pair.find('=') {
            Some(at) => (&pair[..at], &pair[at + 1..]),
            None => (pair, ""),
        };
        if form_decode(key)?.as_str() == name {
            return form_decode(value);
        }
    }
    None
}
