//! Hibira waiting rooms: check the signed passes that visitors bring back
//! from the hosted queue, and decide what to do with each request.
//!
//! A visitor without a valid pass goes to the hosted waiting page (a request
//! other than GET or HEAD gets a 403). The `?hibira_pass=...` that a visitor
//! brings back is checked, stored in the HttpOnly cookie `hibira_wr_<room>`
//! and taken out of the URL. This matches the Rust crate, the Go module and
//! `@hibira-io/waiting-room/server`.

use crate::encoding::{base64url, form_decode, form_encode, hex, path_segment, unbase64url};
use crate::error::Error;
use crate::hmac::{hmac_sha256, verify as verify_tag};
use crate::json::{self, Value};

/// Serves the hosted waiting page.
pub const DEFAULT_HOST: &str = "https://ws.hibira.io";
const PASS_PURPOSE: &str = "hibira-waitroom-pass.";
const USER_PURPOSE: &str = "hibira-waitroom-user.";
const PARAM: &str = "hibira_pass";
const MAX_PASS_LEN: usize = 1024;

/// The JSON body of a [`Decision::Deny`] response.
pub const DENY_BODY: &str = "{\"error\":\"waiting_room\",\"message\":\"join the waiting room first\"}";

/// A verified waiting room pass.
#[derive(Debug, Clone, PartialEq)]
pub struct Pass {
    pub app_id: String,
    pub room: String,
    /// The visitor's queue number.
    pub number: i64,
    /// The queue ticket's ID: record it to allow one checkout per number.
    pub ticket_id: String,
    /// The signed user ID, in rooms with one place per signed-in customer.
    pub user_id: Option<String>,
    pub issued_at: i64,
    pub expires_at: i64,
}

/// Checks a pass: `base64url(claims) "." base64url(HMAC-SHA256(secret,
/// "hibira-waitroom-pass." + base64url(claims)))`. Returns `None` when it is
/// missing, forged, expired, or for another room or app. `secrets` may hold
/// the old and the new secret during a rotation. `room` and `app_id` are
/// checked when they aren't empty. `now` is in Unix seconds.
pub fn verify(pass: &str, secrets: &[&str], room: &str, app_id: &str, now: i64) -> Option<Pass> {
    if secrets.is_empty() || pass.is_empty() || pass.len() > MAX_PASS_LEN {
        return None;
    }
    let dot = pass.find('.')?;
    let payload = &pass[..dot];
    let signature = &pass[dot + 1..];
    if payload.is_empty() {
        return None;
    }
    let tag = unbase64url(signature)?;
    if tag.len() != 32 {
        return None;
    }
    let mut message = String::from(PASS_PURPOSE);
    message.push_str(payload);
    let mut signed = false;
    for &secret in secrets.iter() {
        if !secret.is_empty() && verify_tag(secret.as_bytes(), message.as_bytes(), tag.as_slice()) {
            signed = true;
        }
    }
    if !signed {
        return None;
    }
    let claims = json::parse(unbase64url(payload)?.as_slice())?;
    if claims.get("v")?.as_i64()? != 1 {
        return None;
    }
    let expires_at = claims.get("exp")?.as_i64()?;
    if now >= expires_at {
        return None;
    }
    let pass = Pass {
        app_id: text_or_empty(&claims, "app"),
        room: text_or_empty(&claims, "room"),
        number: number_or_zero(&claims, "n"),
        ticket_id: text_or_empty(&claims, "tid"),
        user_id: match claims.get("sub") {
            Some(Value::Text(text)) => Some(text.clone()),
            _ => None,
        },
        issued_at: number_or_zero(&claims, "iat"),
        expires_at,
    };
    if !room.is_empty() && room != pass.room.as_str() {
        return None;
    }
    if !app_id.is_empty() && app_id != pass.app_id.as_str() {
        return None;
    }
    Some(pass)
}

fn text_or_empty(claims: &Value, name: &str) -> String {
    match claims.get(name) {
        Some(Value::Text(text)) => text.clone(),
        _ => String::new(),
    }
}

fn number_or_zero(claims: &Value, name: &str) -> i64 {
    match claims.get(name) {
        Some(value) => value.as_i64().unwrap_or(0),
        None => 0,
    }
}

/// Signs a user token for rooms with one place per signed-in customer: the
/// same user ID gets the same place in every browser. `user_id` is 1 to 128
/// bytes without "."; `ttl_secs` is capped at 7 days (0 means 1 hour).
pub fn sign_user(secret: &str, room: &str, user_id: &str, ttl_secs: u64, now: i64) -> Result<String, Error> {
    if user_id.is_empty() || user_id.len() > 128 || user_id.contains('.') {
        return Err(Error::Invalid(String::from("user_id must be 1 to 128 characters without \".\"")));
    }
    let ttl = if ttl_secs == 0 { 3600 } else if ttl_secs > 7 * 24 * 3600 { 7 * 24 * 3600 } else { ttl_secs };
    let expires = now + ttl as i64;
    let mut message = String::from(USER_PURPOSE);
    message.push_str(room);
    message.push('.');
    message.push_str(user_id);
    message.push('.');
    message.push_str(expires.to_string().as_str());
    let tag = hmac_sha256(secret.as_bytes(), message.as_bytes());
    let mut out = String::from(user_id);
    out.push('.');
    out.push_str(expires.to_string().as_str());
    out.push('.');
    out.push_str(hex(&tag).as_str());
    Ok(out)
}

/// The hosted waiting page for a room. `host` defaults to [`DEFAULT_HOST`]
/// when empty, and empty `lang`, `return_url` and `user` are left out.
pub fn waiting_room_url(app_key: &str, room: &str, host: &str, lang: &str, return_url: &str, user: &str) -> String {
    let mut base = if host.is_empty() { DEFAULT_HOST } else { host };
    while base.ends_with('/') {
        base = &base[..base.len() - 1];
    }
    let mut url = String::from(base);
    url.push_str("/wait/");
    path_segment(&mut url, app_key);
    url.push('/');
    path_segment(&mut url, room);
    let mut first = true;
    for (name, value) in [("lang", lang), ("return", return_url), ("user", user)] {
        if value.is_empty() {
            continue;
        }
        url.push(if first { '?' } else { '&' });
        first = false;
        form_encode(&mut url, name);
        url.push('=');
        form_encode(&mut url, value);
    }
    url
}

/// What to do with a request.
#[derive(Debug, Clone, PartialEq)]
pub enum Decision {
    /// Serve the page.
    Allow(Pass),
    /// Answer 302 to `location` with `Cache-Control: no-store`, setting
    /// `set_cookie` when there is one.
    Redirect { location: String, set_cookie: Option<String>, pass: Option<Pass> },
    /// Answer 403 with [`DENY_BODY`]: a request other than GET or HEAD
    /// without a pass.
    Deny,
}

/// Protects pages with one waiting room.
#[derive(Debug, Clone)]
pub struct Guard {
    pub app_key: String,
    /// The app secret; give the old and the new one during a rotation.
    pub secrets: Vec<String>,
    pub room: String,
    /// When not empty, must match the pass.
    pub app_id: String,
    /// Defaults to [`DEFAULT_HOST`] when empty.
    pub host: String,
    pub lang: String,
    /// Defaults to `hibira_wr_<room>` when empty.
    pub cookie_name: String,
}

/// The parts of a request that a [`Guard`] reads.
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    pub method: &'a str,
    /// The `Host` header.
    pub host: &'a str,
    pub path: &'a str,
    /// The query without its `?`, or "".
    pub query: &'a str,
    /// The `Cookie` header, or "".
    pub cookies: &'a str,
    /// Whether the visitor used HTTPS, also through a proxy.
    pub https: bool,
    /// A [`sign_user`] token for the signed-in customer, or "".
    pub user: &'a str,
}

impl Guard {
    pub fn new(app_key: &str, secret: &str, room: &str) -> Guard {
        Guard {
            app_key: String::from(app_key),
            secrets: vec![String::from(secret)],
            room: String::from(room),
            app_id: String::new(),
            host: String::new(),
            lang: String::new(),
            cookie_name: String::new(),
        }
    }

    /// The pass cookie's name.
    pub fn cookie_name(&self) -> String {
        if self.cookie_name.is_empty() {
            let mut name = String::from("hibira_wr_");
            name.push_str(self.room.as_str());
            name
        } else {
            self.cookie_name.clone()
        }
    }

    fn check(&self, pass: &str, now: i64) -> Option<Pass> {
        let mut secrets: Vec<&str> = Vec::new();
        for secret in self.secrets.iter() {
            secrets.push(secret.as_str());
        }
        verify(pass, secrets.as_slice(), self.room.as_str(), self.app_id.as_str(), now)
    }

    /// Decides what to do with a request at `now`, in Unix seconds.
    pub fn decide(&self, request: &Request<'_>, now: i64) -> Decision {
        let scheme = if request.https { "https" } else { "http" };
        let host = if request.host.is_empty() { "localhost" } else { request.host };
        let mut from_queue: Option<String> = None;
        let mut kept = String::new();
        if !request.query.is_empty() {
            for pair in request.query.split('&') {
                if pair.is_empty() {
                    continue;
                }
                let (name, value) = match pair.find('=') {
                    Some(at) => (&pair[..at], &pair[at + 1..]),
                    None => (pair, ""),
                };
                let (Some(name), Some(value)) = (form_decode(name), form_decode(value)) else {
                    continue;
                };
                if name.as_str() == PARAM {
                    if from_queue.is_none() {
                        from_queue = Some(value);
                    }
                } else {
                    if !kept.is_empty() {
                        kept.push('&');
                    }
                    form_encode(&mut kept, name.as_str());
                    kept.push('=');
                    form_encode(&mut kept, value.as_str());
                }
            }
        }
        let mut here = String::from(scheme);
        here.push_str("://");
        here.push_str(host);
        here.push_str(request.path);
        if !kept.is_empty() {
            here.push('?');
            here.push_str(kept.as_str());
        }

        if let Some(token) = from_queue {
            if !token.is_empty() {
                if let Some(pass) = self.check(token.as_str(), now) {
                    let max_age = if pass.expires_at - now > 1 { pass.expires_at - now } else { 1 };
                    let mut cookie = self.cookie_name();
                    cookie.push('=');
                    cookie.push_str(token.as_str());
                    cookie.push_str("; Path=/; Max-Age=");
                    cookie.push_str(max_age.to_string().as_str());
                    cookie.push_str("; HttpOnly; SameSite=Lax");
                    if request.https {
                        cookie.push_str("; Secure");
                    }
                    return Decision::Redirect { location: here, set_cookie: Some(cookie), pass: Some(pass) };
                }
            }
        }
        let name = self.cookie_name();
        for part in request.cookies.split(';') {
            let part = part.trim();
            if let Some(at) = part.find('=') {
                if &part[..at] == name.as_str() {
                    let mut value = &part[at + 1..];
                    if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
                        value = &value[1..value.len() - 1];
                    }
                    if let Some(pass) = self.check(value, now) {
                        return Decision::Allow(pass);
                    }
                }
            }
        }
        if request.method != "GET" && request.method != "HEAD" {
            return Decision::Deny;
        }
        Decision::Redirect {
            location: waiting_room_url(
                self.app_key.as_str(),
                self.room.as_str(),
                self.host.as_str(),
                self.lang.as_str(),
                here.as_str(),
                request.user,
            ),
            set_cookie: None,
            pass: None,
        }
    }
}

/// Signs a pass, as the hosted queue does. For tests and for your own
/// tooling: real passes come from Hibira.
pub fn sign_pass(secret: &str, claims_json: &str) -> String {
    let payload = base64url(claims_json.as_bytes());
    let mut message = String::from(PASS_PURPOSE);
    message.push_str(payload.as_str());
    let tag = hmac_sha256(secret.as_bytes(), message.as_bytes());
    let mut out = payload;
    out.push('.');
    out.push_str(base64url(&tag).as_str());
    out
}
