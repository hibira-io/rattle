# Hibira for Rattle

The server side of [Hibira](https://hibira.io) in [Rattle](https://github.com/anthropics/rattle),
the Rust-like language whose compiler proves programs down to the machine code.

- **Realtime** (Pusher protocol): authorize private and presence channels, answer
  pusher-js `signin()`, and verify webhooks.
- **Waiting rooms**: verify the signed passes that visitors bring back from the
  hosted queue, and decide for each request whether to serve it, send the visitor
  to the queue, or refuse it.
- **Live Chat**: the hash for verified visitors, and the widget's script tag.
- **HTTP API signing**: the signed query of a request such as publishing an
  event, for the HTTP client of your choice.

Everything runs on Rattle's standard library alone, with SHA-256, HMAC-SHA256,
MD5, base64url and JSON written here. There is no network code and no foreign
code. The sources are in Rattle's Rust dialect, so a Rattle build can prove the
whole crate free of undefined behavior, and CI does that on every change.

> Rattle is a research preview from Anthropic, and only targets x86-64 Linux.
> Use this crate to try Rattle on a real protocol, and use the
> [Rust crate](https://github.com/hibira-io/rust) in production.

## Using an AI coding assistant?

Add the [Hibira MCP server](https://hibira.io/guides) to Claude Code, Cursor or
Codex: `setup_project` creates the app and its env values, and
`get_integration_guide` gives the assistant the steps.

## Set up

Rattle has no package registry yet, so this repository pins a Rattle commit in
`RATTLE_COMMIT` and depends on it as a local Bazel module.

```sh
tools/setup.sh               # check out Rattle and download its compiler
tools/setup.sh --bootstrap   # or build the compiler (4 to 6 hours, 32 GiB)
bazel build //hibira/... //examples/...   # compile and prove
bazel test //hibira:hibira_test
```

You need x86-64 Linux with AVX2, gcc and [Bazelisk](https://bazel.build/install/bazelisk)
as `bazel`. To use the crate from your own Bazel module, depend on `rattle` the
same way and add `//hibira` from this repository to your `deps`.

`tools/rustc-check.sh` runs the tests with an ordinary Rust toolchain, since the
sources are in Rattle's Rust dialect. It checks the answers in seconds.

Set the app's credentials from the Hibira console:

```sh
HIBIRA_APP_ID=123
HIBIRA_KEY=...
HIBIRA_SECRET=...     # server only
```

## Realtime

```rust
let config = hibira::Config::from_env()?;

// POST /pusher/auth: socket_id and channel_name from the form body
let body = config.authorize_channel(socket_id, "private-orders", None)?;
let body = config.authorize_channel(socket_id, "presence-room", Some("{\"user_id\":\"7\"}"))?;

// pusher-js signin()
let body = config.authenticate_user(socket_id, "{\"id\":\"7\"}")?;

// webhooks: the raw body and the X-Pusher-Key / X-Pusher-Signature headers
if let Some(hook) = config.verify_webhook(key_header, signature_header, body) {
    for event in hook.events.iter() { /* channel_occupied, member_added, ... */ }
}
```

`verify_webhook` returns `None` for a missing, wrong or altered signature, and
compares tags in a time that doesn't depend on where they differ.

## Waiting rooms

Create a room in the Hibira console (or with the MCP `set_waiting_room` tool),
then ask the guard about each request to the pages it protects.

```rust
use hibira::waiting_room::{Decision, Request};

let guard = config.waiting_room("presale");
let request = Request { method: "GET", host, path, query, cookies, https: true, user: "" };
match guard.decide(&request, now) {
    Decision::Allow(pass) => { /* serve the page; pass.number is the queue number */ }
    Decision::Redirect { location, set_cookie, .. } => { /* 302 with Cache-Control: no-store */ }
    Decision::Deny => { /* 403 with waiting_room::DENY_BODY */ }
}
```

`waiting_room::verify` checks a single pass, and `waiting_room::sign_user` signs a
user token for rooms with one place per signed-in customer.

## Live Chat verified visitors

```rust
let hash = hibira::livechat::user_hash(identity_secret, user_id);
let tag = hibira::livechat::script_tag(workspace, identity_secret, Some((user_id, Some(name), None)));
```

## Publishing events

Rattle's library has no TLS yet, so send the request with your own client or
through a local HTTPS proxy. The crate signs it:

```rust
let body = b"{\"name\":\"order.shipped\",\"channels\":[\"orders\"],\"data\":\"{}\"}";
let query = config.signed_events_query(body, unix_seconds);
// POST https://api.hibira.io/apps/<app_id>/events?<query>, Content-Type: application/json
```

## Example

[`examples/auth_server`](examples/auth_server/src/main.rs) is a small HTTP server
for `/pusher/auth`, `/pusher/user-auth` and `/hibira/webhooks`, on Rattle's TCP
sockets. Run it behind your HTTPS proxy:

```sh
HIBIRA_APP_ID=123 HIBIRA_KEY=... HIBIRA_SECRET=... bazel run //examples/auth_server
```

## Proofs

Every change is compiled and proved by the `prove` workflow, with a compiler that
the `rattle` workflow bootstraps on GitHub's runners. The functional contracts
come next:

| Part | Status |
|---|---|
| The whole crate | Proved free of undefined behavior by every build |
| `sha256::digest` | Next: returns `Sha256.digest` of `specs-draft/Sha256.antt`, which follows FIPS 180-4 |
| `hmac::hmac_sha256` | Next: returns `Hmac.hmac` of `specs-draft/Hmac.antt` (RFC 2104) |
| `hmac::verify` | Next: `true` exactly when the tag is that HMAC |
| `verify_webhook`, `waiting_room::verify` | Next: `Some` only for a body or pass signed with the secret |

The specs in `specs-draft/` are checked against Python's `hashlib` and `hmac` on
many lengths, but not yet by AnTT.

## 中文摘要

這是 Hibira 的 Rattle 伺服器端套件。Rattle 是 Anthropic 的研究預覽語言，語法像 Rust，編譯器會一路證明到機器碼。套件包含：私人與 presence 頻道授權、pusher-js `signin()`、webhook 驗證、等候室通行證驗證、Live Chat 訪客 hash，以及 HTTP API 簽章。SHA-256、HMAC、MD5、base64url 和 JSON 都自己實作，沒有網路和外部程式碼，CI 每次都用 Rattle 編譯並證明整個套件沒有未定義行為。SHA-256 和 HMAC 的功能正確性證明是下一步。Rattle 目前只支援 x86-64 Linux，也沒有套件倉庫，正式環境請用 [Rust 套件](https://github.com/hibira-io/rust)。

## License

MIT
