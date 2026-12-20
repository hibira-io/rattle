//! Known answers: the FIPS, RFC and Pusher test vectors, and values that the
//! Rust crate `hibira` 0.3 gives for the same inputs.

use crate::encoding::{base64url, hex, unbase64url, unhex};
use crate::waiting_room::{sign_pass, sign_user, verify, waiting_room_url, Decision, Guard, Request};
use crate::{hmac, livechat, md5, realtime, sha256, signing};

#[test]
fn sha256_known_answers() {
    assert!(hex(&sha256::digest(b"")).as_str() == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    assert!(hex(&sha256::digest(b"abc")).as_str() == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    assert!(
        hex(&sha256::digest(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")).as_str()
            == "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    let million = vec![b'a'; 1_000_000];
    assert!(hex(&sha256::digest(million.as_slice())).as_str() == "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
}

#[test]
fn sha256_in_parts() {
    let mut hash = sha256::Sha256::new();
    hash.update(b"abcdbcdecdefdefgefghfghighij");
    hash.update(b"hijkijkljklmklmnlmnomnopnopq");
    assert!(hex(&hash.finish()).as_str() == "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
}

#[test]
fn hmac_rfc4231() {
    let key = [0x0bu8; 20];
    assert!(
        hex(&hmac::hmac_sha256(&key, b"Hi There")).as_str()
            == "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
    assert!(
        hex(&hmac::hmac_sha256(b"Jefe", b"what do ya want for nothing?")).as_str()
            == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
    let long_key = [0xaau8; 131];
    assert!(
        hex(&hmac::hmac_sha256(&long_key, b"Test Using Larger Than Block-Size Key - Hash Key First")).as_str()
            == "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
    );
}

#[test]
fn md5_known_answers() {
    assert!(hex(&md5::digest(b"")).as_str() == "d41d8cd98f00b204e9800998ecf8427e");
    assert!(hex(&md5::digest(b"abc")).as_str() == "900150983cd24fb0d6963f7d28e17f72");
    assert!(
        hex(&md5::digest(b"12345678901234567890123456789012345678901234567890123456789012345678901234567890")).as_str()
            == "57edf4a22be3c955ac49da2e2107b67a"
    );
}

#[test]
fn base64url_round_trip() {
    for length in 0..40 {
        let mut bytes = Vec::new();
        for i in 0..length {
            bytes.push((i * 37 + 11) as u8);
        }
        let text = base64url(bytes.as_slice());
        assert!(unbase64url(text.as_str()) == Some(bytes));
    }
    assert!(base64url(b"hi?").as_str() == "aGk_");
    assert!(unbase64url("aGk=").is_none());
    assert!(unbase64url("aGl").is_none());
    assert!(unhex("0aFf") == Some(vec![10, 255]));
    assert!(unhex("0g").is_none());
}

#[test]
fn private_channel() {
    let auth = realtime::authorize_channel("key", "secret", "123.456", "private-orders", None).unwrap();
    assert!(auth.as_str() == "{\"auth\":\"key:5da6f1be7e02330572533045c44dd3f66505254316baa0c37f7bb29884ecb010\"}");
}

#[test]
fn presence_channel() {
    let member = "{\"user_id\":\"7\",\"user_info\":{\"name\":\"Ann \\\"A\\\"\"}}";
    let auth = realtime::authorize_channel("key", "secret", "123.456", "presence-room", Some(member)).unwrap();
    assert!(
        auth.as_str()
            == "{\"auth\":\"key:e1c0227e55e39484c6fc722dc15b106f09b5f204ecfe9a76ced3f6ef4eaad1bf\",\"channel_data\":\"{\\\"user_id\\\":\\\"7\\\",\\\"user_info\\\":{\\\"name\\\":\\\"Ann \\\\\\\"A\\\\\\\"\\\"}}\"}"
    );
}

#[test]
fn user_signin() {
    let auth = realtime::authenticate_user("key", "secret", "123.456", "{\"id\":\"7\"}").unwrap();
    assert!(
        auth.as_str()
            == "{\"auth\":\"key:f4175c645b815521ff782da651c86650ad8bb8c13b9eedef7587bb1886419b53\",\"user_data\":\"{\\\"id\\\":\\\"7\\\"}\"}"
    );
}

#[test]
fn bad_socket_ids() {
    for id in ["", "1", "1.", ".1", "1.2.3", "a.1", "1 .2", "1.2\n"] {
        assert!(realtime::authorize_channel("key", "secret", id, "private-a", None).is_err());
    }
}

#[test]
fn webhooks() {
    let body = b"{\"time_ms\":1700000000000,\"events\":[{\"name\":\"channel_occupied\",\"channel\":\"orders\"}]}";
    let signature = "28f848fcec88847cf9328533443022d22b0fd7d4b9f72e48b8970dd719ac916f";
    let hook = realtime::verify_webhook("key", "secret", Some("key"), Some(signature), body).unwrap();
    assert!(hook.time_ms == 1700000000000);
    assert!(hook.events.len() == 1);
    assert!(hook.events[0].name.as_str() == "channel_occupied");
    assert!(hook.events[0].channel == Some(String::from("orders")));

    assert!(realtime::verify_webhook("key", "secret", Some("other"), Some(signature), body).is_none());
    assert!(realtime::verify_webhook("key", "wrong", Some("key"), Some(signature), body).is_none());
    assert!(realtime::verify_webhook("key", "secret", Some("key"), None, body).is_none());
    assert!(realtime::verify_webhook("key", "secret", Some("key"), Some("zz"), body).is_none());
    let mut altered = body.to_vec();
    altered[20] = b'9';
    assert!(realtime::verify_webhook("key", "secret", Some("key"), Some(signature), altered.as_slice()).is_none());
}

#[test]
fn live_chat_hash() {
    assert!(livechat::user_hash("idsecret", "user-42").as_str() == "b609fe79fe41557cc10d9d75961b0752fa4186cc8f7d9e6a47f4b40fbdf0f202");
    let tag = livechat::script_tag("ws_1", "idsecret", Some(("user-42", Some("Ann <A>"), None)));
    assert!(tag.as_str().contains("data-user-hash=\"b609fe79fe41557cc10d9d75961b0752fa4186cc8f7d9e6a47f4b40fbdf0f202\""));
    assert!(tag.as_str().contains("data-user-name=\"Ann &lt;A&gt;\""));
    assert!(livechat::script_tag("", "idsecret", None).is_empty());
}

#[test]
fn signed_api_query() {
    let query = signing::signed_query(
        "post",
        "/apps/123/events",
        &[],
        Some(b"{\"name\":\"e\",\"channels\":[\"a\"],\"data\":\"{}\"}"),
        "key",
        "secret",
        1700000000,
    );
    assert!(
        query.as_str()
            == "auth_key=key&auth_timestamp=1700000000&auth_version=1.0&body_md5=26decf294e47037c3dc66ae3038b3275&auth_signature=86cd770d076ff917e2597620a60236b1abd8ff621187d0755ffe4e98d473b295"
    );
}

#[test]
fn user_tokens() {
    let token = sign_user("secret", "presale", "u 1", 600, 1700000000).unwrap();
    assert!(token.as_str() == "u 1.1700000600.2564efc31a232873cf07d87176a9751257f430ca3532948f3477407b36384aca");
    assert!(sign_user("secret", "presale", "a.b", 600, 0).is_err());
    assert!(sign_user("secret", "presale", "", 600, 0).is_err());
}

#[test]
fn waiting_page_url() {
    let url = waiting_room_url("key 1", "pre/sale", "", "zh-TW", "https://shop.example/drop?x=1&y=2", "");
    assert!(url.as_str() == "https://ws.hibira.io/wait/key%201/pre%2Fsale?lang=zh-TW&return=https%3A%2F%2Fshop.example%2Fdrop%3Fx%3D1%26y%3D2");
}

const CLAIMS: &str = "{\"v\":1,\"app\":\"123\",\"room\":\"presale\",\"n\":42,\"tid\":\"t_1\",\"iat\":1700000000,\"exp\":1700000600}";

#[test]
fn passes() {
    let pass = sign_pass("secret", CLAIMS);
    let ok = verify(pass.as_str(), &["secret"], "presale", "123", 1700000100).unwrap();
    assert!(ok.number == 42 && ok.ticket_id.as_str() == "t_1" && ok.user_id.is_none());
    assert!(verify(pass.as_str(), &["old", "secret"], "", "", 1700000100).is_some());
    assert!(verify(pass.as_str(), &["wrong"], "presale", "123", 1700000100).is_none());
    assert!(verify(pass.as_str(), &["secret"], "other", "123", 1700000100).is_none());
    assert!(verify(pass.as_str(), &["secret"], "presale", "999", 1700000100).is_none());
    assert!(verify(pass.as_str(), &["secret"], "presale", "123", 1700000600).is_none());
    assert!(verify(pass.as_str(), &[], "presale", "123", 1700000100).is_none());
    let forged = sign_pass("secret", "{\"v\":1,\"room\":\"presale\",\"exp\":9999999999}");
    let mut swapped = String::from(&forged.as_str()[..forged.as_str().find('.').unwrap()]);
    swapped.push_str(&pass.as_str()[pass.as_str().find('.').unwrap()..]);
    assert!(verify(swapped.as_str(), &["secret"], "presale", "", 1700000100).is_none());
}

#[test]
fn guard() {
    let mut guard = Guard::new("key", "secret", "presale");
    guard.app_id = String::from("123");
    let pass = sign_pass("secret", CLAIMS);
    let mut query = String::from("a=1&hibira_pass=");
    query.push_str(pass.as_str());
    let request = Request { method: "GET", host: "shop.example", path: "/drop", query: query.as_str(), cookies: "", https: true, user: "" };
    match guard.decide(&request, 1700000100) {
        Decision::Redirect { location, set_cookie: Some(cookie), pass: Some(_) } => {
            assert!(location.as_str() == "https://shop.example/drop?a=1");
            assert!(cookie.as_str().starts_with("hibira_wr_presale="));
            assert!(cookie.as_str().ends_with("; Path=/; Max-Age=500; HttpOnly; SameSite=Lax; Secure"));
        }
        _ => panic!("expected a redirect that sets the cookie"),
    }
    let mut cookies = String::from("other=1; hibira_wr_presale=");
    cookies.push_str(pass.as_str());
    let request = Request { method: "POST", host: "shop.example", path: "/buy", query: "", cookies: cookies.as_str(), https: true, user: "" };
    assert!(matches!(guard.decide(&request, 1700000100), Decision::Allow(_)));
    let request = Request { method: "POST", host: "shop.example", path: "/buy", query: "", cookies: "", https: true, user: "" };
    assert!(guard.decide(&request, 1700000100) == Decision::Deny);
    let request = Request { method: "GET", host: "shop.example", path: "/drop", query: "", cookies: "", https: false, user: "" };
    match guard.decide(&request, 1700000100) {
        Decision::Redirect { location, set_cookie: None, pass: None } => {
            assert!(location.as_str() == "https://ws.hibira.io/wait/key/presale?return=http%3A%2F%2Fshop.example%2Fdrop");
        }
        _ => panic!("expected the waiting page"),
    }
}
