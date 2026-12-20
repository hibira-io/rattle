//! A small HTTP server for pusher-js and Hibira webhooks, on the standard
//! library alone. Run it behind your HTTPS proxy:
//!
//! - `POST /pusher/auth`: private and presence channels. Presence members
//!   get the `X-User-Id` header as their ID, which your proxy sets after it
//!   signs the visitor in.
//! - `POST /pusher/user-auth`: pusher-js `signin()`, also from `X-User-Id`.
//! - `POST /hibira/webhooks`: verified webhooks, printed.
//!
//! `HIBIRA_APP_ID`, `HIBIRA_KEY` and `HIBIRA_SECRET` come from the app page,
//! and `PORT` defaults to 8080.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};

use hibira::encoding::form_value;
use hibira::json::quote;
use hibira::Config;

fn main() {
    let config = match Config::from_env() {
        Ok(config) => config,
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(1);
        }
    };
    let port = std::env::var("PORT").unwrap_or_else(|_| String::from("8080"));
    let mut address = String::from("127.0.0.1:");
    address.push_str(port.as_str());
    let listener = match TcpListener::bind(address.as_str()) {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!("can't listen on {address}: {error}");
            std::process::exit(1);
        }
    };
    println!("listening on http://{address}");
    for stream in listener.incoming() {
        if let Ok(stream) = stream {
            serve(&config, stream);
        }
    }
}

struct Request {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        for (key, value) in self.headers.iter() {
            if key.as_str().eq_ignore_ascii_case(name) {
                return Some(value.as_str());
            }
        }
        None
    }
}

const MAX_REQUEST: usize = 1 << 20;

fn read_request(stream: &mut TcpStream) -> Option<Request> {
    let mut data: Vec<u8> = Vec::new();
    let mut buffer = [0u8; 4096];
    let head_end = loop {
        let count = stream.read(&mut buffer).ok()?;
        if count == 0 {
            return None;
        }
        for i in 0..count {
            data.push(buffer[i]);
        }
        if let Some(end) = find(data.as_slice(), b"\r\n\r\n") {
            break end;
        }
        if data.len() > MAX_REQUEST {
            return None;
        }
    };
    let head = String::from_utf8(data[..head_end].to_vec()).ok()?;
    let mut lines = head.as_str().split("\r\n");
    let first = lines.next()?;
    let mut parts = first.split(' ');
    let method = String::from(parts.next()?);
    let target = parts.next()?;
    let path = match target.find('?') {
        Some(at) => String::from(&target[..at]),
        None => String::from(target),
    };
    let mut headers = Vec::new();
    for line in lines {
        if let Some(at) = line.find(':') {
            headers.push((String::from(line[..at].trim()), String::from(line[at + 1..].trim())));
        }
    }
    let mut request = Request { method, path, headers, body: data[head_end + 4..].to_vec() };
    let length: usize = match request.header("content-length") {
        Some(text) => text.parse().ok()?,
        None => 0,
    };
    if length > MAX_REQUEST {
        return None;
    }
    while request.body.len() < length {
        let count = stream.read(&mut buffer).ok()?;
        if count == 0 {
            return None;
        }
        for i in 0..count {
            request.body.push(buffer[i]);
        }
    }
    request.body.truncate(length);
    Some(request)
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if haystack.len() < needle.len() {
        return None;
    }
    for start in 0..=haystack.len() - needle.len() {
        if &haystack[start..start + needle.len()] == needle {
            return Some(start);
        }
    }
    None
}

fn respond(stream: &mut TcpStream, status: &str, body: &str) {
    let mut out = String::from("HTTP/1.1 ");
    out.push_str(status);
    out.push_str("\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: ");
    out.push_str(body.len().to_string().as_str());
    out.push_str("\r\n\r\n");
    out.push_str(body);
    let _ = stream.write_all(out.as_bytes());
}

fn serve(config: &Config, mut stream: TcpStream) {
    let Some(request) = read_request(&mut stream) else {
        respond(&mut stream, "400 Bad Request", "{\"error\":\"bad request\"}");
        return;
    };
    if request.method.as_str() != "POST" {
        respond(&mut stream, "405 Method Not Allowed", "{\"error\":\"use POST\"}");
        return;
    }
    let form = String::from_utf8(request.body.clone()).unwrap_or_default();
    let socket_id = form_value(form.as_str(), "socket_id").unwrap_or_default();
    let user = request.header("x-user-id").unwrap_or("");
    match request.path.as_str() {
        "/pusher/auth" => {
            let channel = form_value(form.as_str(), "channel_name").unwrap_or_default();
            let answer = if channel.as_str().starts_with("presence-") {
                if user.is_empty() {
                    respond(&mut stream, "403 Forbidden", "{\"error\":\"sign in first\"}");
                    return;
                }
                let mut member = String::from("{\"user_id\":");
                quote(&mut member, user);
                member.push('}');
                config.authorize_channel(socket_id.as_str(), channel.as_str(), Some(member.as_str()))
            } else if channel.as_str().starts_with("private-") {
                config.authorize_channel(socket_id.as_str(), channel.as_str(), None)
            } else {
                respond(&mut stream, "403 Forbidden", "{\"error\":\"not a private or presence channel\"}");
                return;
            };
            match answer {
                Ok(body) => respond(&mut stream, "200 OK", body.as_str()),
                Err(_) => respond(&mut stream, "400 Bad Request", "{\"error\":\"bad socket_id\"}"),
            }
        }
        "/pusher/user-auth" => {
            if user.is_empty() {
                respond(&mut stream, "403 Forbidden", "{\"error\":\"sign in first\"}");
                return;
            }
            let mut data = String::from("{\"id\":");
            quote(&mut data, user);
            data.push('}');
            match config.authenticate_user(socket_id.as_str(), data.as_str()) {
                Ok(body) => respond(&mut stream, "200 OK", body.as_str()),
                Err(_) => respond(&mut stream, "400 Bad Request", "{\"error\":\"bad socket_id\"}"),
            }
        }
        "/hibira/webhooks" => {
            match config.verify_webhook(request.header("x-pusher-key"), request.header("x-pusher-signature"), request.body.as_slice()) {
                Some(hook) => {
                    for event in hook.events.iter() {
                        println!("{} {}", event.name, event.channel.clone().unwrap_or_default());
                    }
                    respond(&mut stream, "200 OK", "{}");
                }
                None => respond(&mut stream, "401 Unauthorized", "{\"error\":\"bad signature\"}"),
            }
        }
        _ => respond(&mut stream, "404 Not Found", "{\"error\":\"not found\"}"),
    }
}
