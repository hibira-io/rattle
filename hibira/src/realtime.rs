//! Channel authorization, user sign-in and webhook verification, for the
//! endpoints that pusher-js and Hibira call on your server.

use crate::encoding::{hex, unhex};
use crate::error::Error;
use crate::hmac::{hmac_sha256, verify};
use crate::json::{self, quote, Value};

/// The auth for a private or presence channel subscription: the JSON body
/// to return from your auth endpoint. `channel_data` is the presence member,
/// such as `{"user_id":"1","user_info":{"name":"Ann"}}`.
pub fn authorize_channel(
    key: &str,
    secret: &str,
    socket_id: &str,
    channel: &str,
    channel_data: Option<&str>,
) -> Result<String, Error> {
    check_socket_id(socket_id)?;
    let mut message = String::new();
    message.push_str(socket_id);
    message.push(':');
    message.push_str(channel);
    if let Some(data) = channel_data {
        message.push(':');
        message.push_str(data);
    }
    let auth = signed(key, secret, message.as_str());
    let mut out = String::from("{\"auth\":");
    quote(&mut out, auth.as_str());
    if let Some(data) = channel_data {
        out.push_str(",\"channel_data\":");
        quote(&mut out, data);
    }
    out.push('}');
    Ok(out)
}

/// The reply to pusher-js `signin()`. `user_data` is the user's JSON, with
/// at least an `id`.
pub fn authenticate_user(key: &str, secret: &str, socket_id: &str, user_data: &str) -> Result<String, Error> {
    check_socket_id(socket_id)?;
    let mut message = String::new();
    message.push_str(socket_id);
    message.push_str("::user::");
    message.push_str(user_data);
    let auth = signed(key, secret, message.as_str());
    let mut out = String::from("{\"auth\":");
    quote(&mut out, auth.as_str());
    out.push_str(",\"user_data\":");
    quote(&mut out, user_data);
    out.push('}');
    Ok(out)
}

/// "key:hex(HMAC-SHA256(secret, message))".
pub fn signed(key: &str, secret: &str, message: &str) -> String {
    let mut auth = String::from(key);
    auth.push(':');
    auth.push_str(hex(&hmac_sha256(secret.as_bytes(), message.as_bytes())).as_str());
    auth
}

/// Whether `socket_id` is two runs of digits around a dot, as Hibira gives.
pub fn check_socket_id(socket_id: &str) -> Result<(), Error> {
    let bytes = socket_id.as_bytes();
    let mut dots = 0;
    let mut run = 0;
    let mut ok = !bytes.is_empty();
    for &byte in bytes {
        if byte == b'.' {
            dots += 1;
            if run == 0 {
                ok = false;
            }
            run = 0;
        } else if byte.is_ascii_digit() {
            run += 1;
        } else {
            ok = false;
        }
    }
    if ok && dots == 1 && run > 0 {
        Ok(())
    } else {
        let mut what = String::from("socket_id ");
        quote(&mut what, socket_id);
        Err(Error::Invalid(what))
    }
}

/// A verified webhook delivery.
#[derive(Debug, Clone, PartialEq)]
pub struct Webhook {
    pub time_ms: i64,
    pub events: Vec<WebhookEvent>,
}

/// One webhook event, such as `channel_occupied` or `member_added`.
#[derive(Debug, Clone, PartialEq)]
pub struct WebhookEvent {
    pub name: String,
    pub channel: Option<String>,
    pub event: Option<String>,
    pub data: Option<String>,
    pub socket_id: Option<String>,
    pub user_id: Option<String>,
}

/// Checks a webhook's `X-Pusher-Key` and `X-Pusher-Signature` (hex
/// HMAC-SHA256 of the raw body) and parses it. Returns `None` when anything
/// is wrong, so an unsigned or altered body never comes back.
pub fn verify_webhook(
    key: &str,
    secret: &str,
    header_key: Option<&str>,
    header_signature: Option<&str>,
    body: &[u8],
) -> Option<Webhook> {
    if !webhook_signed(key, secret, header_key, header_signature, body) {
        return None;
    }
    let root = json::parse(body)?;
    let time_ms = root.get("time_ms")?.as_i64()?;
    let mut events = Vec::new();
    match root.get("events")? {
        Value::List(items) => {
            for item in items.iter() {
                events.push(WebhookEvent {
                    name: item.get("name")?.as_text()?.to_string(),
                    channel: text_of(item, "channel"),
                    event: text_of(item, "event"),
                    data: text_of(item, "data"),
                    socket_id: text_of(item, "socket_id"),
                    user_id: text_of(item, "user_id"),
                });
            }
        }
        _ => return None,
    }
    Some(Webhook { time_ms, events })
}

/// Only the signature check of [`verify_webhook`], for a body that you
/// parse yourself.
pub fn webhook_signed(
    key: &str,
    secret: &str,
    header_key: Option<&str>,
    header_signature: Option<&str>,
    body: &[u8],
) -> bool {
    let (Some(header_key), Some(header_signature)) = (header_key, header_signature) else {
        return false;
    };
    if header_key != key || secret.is_empty() {
        return false;
    }
    match unhex(header_signature) {
        Some(tag) => verify(secret.as_bytes(), body, tag.as_slice()),
        None => false,
    }
}

fn text_of(item: &Value, name: &str) -> Option<String> {
    match item.get(name) {
        Some(value) => value.as_text().map(|text| text.to_string()),
        None => None,
    }
}
