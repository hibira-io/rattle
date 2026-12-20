//! Hibira for Rattle: the server side of the Pusher protocol and of Hibira's
//! waiting rooms and Live Chat, with no network code.
//!
//! - [`realtime`]: private and presence channel auth, pusher-js `signin()`,
//!   and webhook verification.
//! - [`waiting_room`]: verify the signed passes that visitors bring back, and
//!   decide what to do with each request.
//! - [`livechat`]: the hash for verified Live Chat visitors.
//! - [`signing`]: the signed query of an HTTP API request, such as
//!   publishing an event, for the HTTP client of your choice.
//!
//! Everything runs on the standard library alone, so Rattle proves the whole
//! crate free of undefined behavior.

pub mod encoding;
pub mod error;
pub mod hmac;
pub mod json;
pub mod livechat;
pub mod md5;
pub mod realtime;
pub mod sha256;
pub mod signing;
pub mod waiting_room;

#[cfg(test)]
mod tests;

pub use error::Error;

/// An app's credentials, from the Hibira console. Its `Debug` hides the
/// secret.
#[derive(Clone)]
pub struct Config {
    pub app_id: String,
    pub key: String,
    pub secret: String,
    /// The WebSocket host on the app page, such as `ws.hibira.io`.
    pub host: String,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Config {{ app_id: {:?}, key: {:?}, secret: \"…\", host: {:?} }}", self.app_id, self.key, self.host)
    }
}

impl Config {
    /// Reads `HIBIRA_APP_ID`, `HIBIRA_KEY`, `HIBIRA_SECRET` and
    /// `HIBIRA_HOST` (default `ws.hibira.io`).
    pub fn from_env() -> Result<Config, Error> {
        Ok(Config {
            app_id: required("HIBIRA_APP_ID")?,
            key: required("HIBIRA_KEY")?,
            secret: required("HIBIRA_SECRET")?,
            host: match std::env::var("HIBIRA_HOST") {
                Ok(host) if !host.is_empty() => host,
                _ => String::from("ws.hibira.io"),
            },
        })
    }

    /// See [`realtime::authorize_channel`].
    pub fn authorize_channel(&self, socket_id: &str, channel: &str, channel_data: Option<&str>) -> Result<String, Error> {
        realtime::authorize_channel(self.key.as_str(), self.secret.as_str(), socket_id, channel, channel_data)
    }

    /// See [`realtime::authenticate_user`].
    pub fn authenticate_user(&self, socket_id: &str, user_data: &str) -> Result<String, Error> {
        realtime::authenticate_user(self.key.as_str(), self.secret.as_str(), socket_id, user_data)
    }

    /// See [`realtime::verify_webhook`].
    pub fn verify_webhook(&self, header_key: Option<&str>, header_signature: Option<&str>, body: &[u8]) -> Option<realtime::Webhook> {
        realtime::verify_webhook(self.key.as_str(), self.secret.as_str(), header_key, header_signature, body)
    }

    /// A guard for one waiting room of this app.
    pub fn waiting_room(&self, room: &str) -> waiting_room::Guard {
        let mut guard = waiting_room::Guard::new(self.key.as_str(), self.secret.as_str(), room);
        guard.app_id = self.app_id.clone();
        guard
    }

    /// The signed query for `POST /apps/<id>/events` with this JSON body.
    pub fn signed_events_query(&self, body: &[u8], timestamp: u64) -> String {
        let mut path = String::from("/apps/");
        path.push_str(self.app_id.as_str());
        path.push_str("/events");
        signing::signed_query("POST", path.as_str(), &[], Some(body), self.key.as_str(), self.secret.as_str(), timestamp)
    }
}

fn required(name: &str) -> Result<String, Error> {
    match std::env::var(name) {
        Ok(value) if !value.is_empty() => Ok(value),
        _ => Err(Error::Missing(String::from(name))),
    }
}
