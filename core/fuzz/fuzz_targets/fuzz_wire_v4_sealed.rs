#![no_main]

//! Fuzz target for Wire v4 sealed-sender opening (P-AB RT-11):
//! arbitrary sealed boxes / JSON encodings must fail closed, never panic.

use libfuzzer_sys::fuzz_target;
use sibna_core::wire_v4::{open_sender, SealedSenderBox, SealedSenderJson};
use x25519_dalek::StaticSecret;

fuzz_target!(|data: &[u8]| {
    if data.len() < 44 {
        return;
    }
    let mut eph_pub = [0u8; 32];
    eph_pub.copy_from_slice(&data[0..32]);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&data[32..44]);
    let bx = SealedSenderBox {
        eph_pub,
        nonce,
        ct: data[44..].to_vec(),
    };
    let priv_key = StaticSecret::from([7u8; 32]);
    let token = [0x11u8; 32];
    let msg_id = [0x22u8; 16];
    let recipient_ed = [0x33u8; 32];
    let _ = open_sender(&bx, &priv_key, &token, &msg_id, b"payload", &recipient_ed);

    // JSON layer: arbitrary strings must not panic to_box.
    let json = SealedSenderJson {
        eph_pub: String::from_utf8_lossy(&data[..32.min(data.len())]).into_owned(),
        nonce: String::from_utf8_lossy(&data[32..44.min(data.len())]).into_owned(),
        ct: String::from_utf8_lossy(&data[44..]).into_owned(),
    };
    let _ = json.to_box();
});
