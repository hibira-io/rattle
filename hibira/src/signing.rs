//! Signing for the Channels-protocol HTTP API (auth_version 1.0), for a
//! request that you send with your own HTTP client.

use crate::encoding::{form_encode, hex};
use crate::hmac::hmac_sha256;
use crate::md5;

/// The signed query string of an HTTP API request: `query`, then
/// auth_key, auth_timestamp, auth_version, body_md5 (when there is a body)
/// and auth_signature, where auth_signature is
/// hex(HMAC-SHA256(secret, "METHOD\npath\nsorted k=v&...")).
///
/// `path` is the decoded request path, such as `/apps/123/events`.
pub fn signed_query(
    method: &str,
    path: &str,
    query: &[(&str, &str)],
    body: Option<&[u8]>,
    key: &str,
    secret: &str,
    timestamp: u64,
) -> String {
    let mut params: Vec<(String, String)> = Vec::new();
    for &(name, value) in query.iter() {
        params.push((name.to_string(), value.to_string()));
    }
    params.push(("auth_key".to_string(), key.to_string()));
    params.push(("auth_timestamp".to_string(), timestamp.to_string()));
    params.push(("auth_version".to_string(), "1.0".to_string()));
    if let Some(body) = body {
        params.push(("body_md5".to_string(), hex(&md5::digest(body))));
    }
    params.sort();
    let mut signed = method.to_ascii_uppercase();
    signed.push('\n');
    signed.push_str(path);
    signed.push('\n');
    let mut first = true;
    for (name, value) in params.iter() {
        if !first {
            signed.push('&');
        }
        first = false;
        signed.push_str(name.as_str());
        signed.push('=');
        signed.push_str(value.as_str());
    }
    let signature = hex(&hmac_sha256(secret.as_bytes(), signed.as_bytes()));
    let mut out = String::new();
    for (name, value) in params.iter() {
        form_encode(&mut out, name.as_str());
        out.push('=');
        form_encode(&mut out, value.as_str());
        out.push('&');
    }
    out.push_str("auth_signature=");
    out.push_str(signature.as_str());
    out
}
