//! Hibira Live Chat verified visitors.

use crate::encoding::hex;
use crate::hmac::hmac_sha256;

/// The Live Chat widget script.
pub const SCRIPT_URL: &str = "https://api.hibira.io/live-chat/w/v1.js";

/// hex(HMAC-SHA256(identity secret, user ID)): the widget's `data-user-hash`.
pub fn user_hash(identity_secret: &str, user_id: &str) -> String {
    hex(&hmac_sha256(identity_secret.as_bytes(), user_id.as_bytes()))
}

/// The widget's `<script>` tag for a signed-in visitor, HTML-escaped, or ""
/// without a workspace. Leave `user` as `None` for anonymous visitors.
pub fn script_tag(workspace: &str, identity_secret: &str, user: Option<(&str, Option<&str>, Option<&str>)>) -> String {
    if workspace.is_empty() {
        return String::new();
    }
    let mut out = String::from("<script async");
    attribute(&mut out, "src", SCRIPT_URL);
    attribute(&mut out, "data-workspace", workspace);
    if let Some((id, name, email)) = user {
        if !identity_secret.is_empty() && !id.is_empty() {
            attribute(&mut out, "data-user-id", id);
            attribute(&mut out, "data-user-hash", user_hash(identity_secret, id).as_str());
            if let Some(name) = name {
                if !name.is_empty() {
                    attribute(&mut out, "data-user-name", name);
                }
            }
            if let Some(email) = email {
                if !email.is_empty() {
                    attribute(&mut out, "data-user-email", email);
                }
            }
        }
    }
    out.push_str("></script>");
    out
}

fn attribute(out: &mut String, name: &str, value: &str) {
    out.push(' ');
    out.push_str(name);
    out.push_str("=\"");
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            c => out.push(c),
        }
    }
    out.push('"');
}
