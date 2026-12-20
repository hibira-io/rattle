//! HMAC-SHA256 (RFC 2104) and a comparison that takes the same time for
//! every pair of tags of one length.

use crate::sha256::{self, Sha256, BLOCK};

/// HMAC-SHA256 of `message` under `key`.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > BLOCK {
        let short = sha256::digest(key);
        for i in 0..32 {
            block[i] = short[i];
        }
    } else {
        for i in 0..key.len() {
            block[i] = key[i];
        }
    }
    let mut inner_pad = [0u8; 64];
    let mut outer_pad = [0u8; 64];
    for i in 0..BLOCK {
        inner_pad[i] = block[i] ^ 0x36;
        outer_pad[i] = block[i] ^ 0x5c;
    }
    let mut inner = Sha256::new();
    inner.update(&inner_pad);
    inner.update(message);
    let inner_hash = inner.finish();
    let mut outer = Sha256::new();
    outer.update(&outer_pad);
    outer.update(&inner_hash);
    outer.finish()
}

/// Whether two byte strings are equal. Its time depends only on their
/// lengths, not on where they differ.
pub fn same(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for i in 0..left.len() {
        difference |= left[i] ^ right[i];
    }
    difference == 0
}

/// Whether `tag` is the HMAC-SHA256 of `message` under `key`.
pub fn verify(key: &[u8], message: &[u8], tag: &[u8]) -> bool {
    let expected = hmac_sha256(key, message);
    same(&expected, tag)
}
