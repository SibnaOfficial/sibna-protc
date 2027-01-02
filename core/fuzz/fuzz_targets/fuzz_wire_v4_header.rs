#![no_main]

//! Fuzz target for the Wire v4 header transform + session decrypt trial
//! walk (P-AB RT-11): arbitrary wire bytes through a v4-configured
//! session must fail closed without panic, hang, or state corruption
//! beyond the documented trial semantics.

use libfuzzer_sys::fuzz_target;
use sibna_core::ratchet::DoubleRatchetSession;
use sibna_core::wire_v4::header_v4_decrypt;
use sibna_core::{Config, HandshakeRole};
use x25519_dalek::{PublicKey, StaticSecret};

fuzz_target!(|data: &[u8]| {
    // Pure transform level.
    let _ = header_v4_decrypt(data, &[0x42u8; 32]);

    if data.len() < 96 {
        return;
    }
    let shared_secret: [u8; 32] = match data[..32].try_into() {
        Ok(k) => k,
        Err(_) => return,
    };
    if shared_secret.iter().all(|&b| b == 0) {
        return;
    }
    let local_bytes: [u8; 32] = match data[32..64].try_into() {
        Ok(k) => k,
        Err(_) => return,
    };
    let remote_bytes: [u8; 32] = match data[64..96].try_into() {
        Ok(k) => k,
        Err(_) => return,
    };
    let cfg = Config {
        enable_header_encryption_v4: true,
        require_safety_numbers: false,
        ..Default::default()
    };
    let bob = match DoubleRatchetSession::from_shared_secret(
        &shared_secret,
        StaticSecret::from(remote_bytes),
        PublicKey::from(&StaticSecret::from(local_bytes)),
        cfg,
        HandshakeRole::Responder,
    ) {
        Ok(s) => s,
        Err(_) => return,
    };
    // Arbitrary trailing bytes as a v4 message (trial walk exercised).
    let _ = bob.decrypt(&data[96..], b"fuzz_ad");
    // Full-buffer variant (header parse paths).
    let _ = bob.decrypt(data, b"fuzz_ad");
});
