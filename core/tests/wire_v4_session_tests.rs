//! Wire v4 session integration (spec §7): encrypted-header ratchet
//! roundtrip incl. out-of-order delivery and DH rotation, mirroring the
//! Python `DoubleRatchet` v4 mode exactly (same derivations).

use sibna_core::handshake::HandshakeRole;
use sibna_core::ratchet::DoubleRatchetSession;
use sibna_core::Config;
use x25519_dalek::{PublicKey, StaticSecret};

fn v4_config() -> Config {
    Config {
        enable_header_encryption_v4: true,
        require_safety_numbers: false,
        ..Default::default()
    }
}

#[test]
fn v4_session_roundtrip_out_of_order_and_rotation() {
    let shared = [0x42u8; 32];
    let alice_eph = StaticSecret::from([1u8; 32]);
    let bob_spk = StaticSecret::from([2u8; 32]);
    let bob_spk_pub = PublicKey::from(&bob_spk);

    let alice = DoubleRatchetSession::from_shared_secret(
        &shared,
        alice_eph.clone(),
        bob_spk_pub,
        v4_config(),
        HandshakeRole::Initiator,
    )
    .unwrap();
    let bob = DoubleRatchetSession::from_shared_secret(
        &shared,
        bob_spk,
        PublicKey::from(&alice_eph),
        v4_config(),
        HandshakeRole::Responder,
    )
    .unwrap();

    let cts: Vec<Vec<u8>> = (0..3)
        .map(|i| alice.encrypt(format!("m{i}").as_bytes(), b"").unwrap())
        .collect();
    // v4 wire: dh_pub plaintext (32), counters encrypted (not visible).
    assert_ne!(&cts[0][32..56], &[0u8; 24][..]);

    assert_eq!(bob.decrypt(&cts[2], b"").unwrap(), b"m2");
    assert_eq!(bob.decrypt(&cts[0], b"").unwrap(), b"m0");
    assert_eq!(bob.decrypt(&cts[1], b"").unwrap(), b"m1");

    // Rotation: bob replies on a fresh sending chain; alice steps; replies again.
    let reply = bob.encrypt(b"reply", b"").unwrap();
    assert_eq!(alice.decrypt(&reply, b"").unwrap(), b"reply");
    let after = alice.encrypt(b"after-rotation", b"").unwrap();
    assert_eq!(bob.decrypt(&after, b"").unwrap(), b"after-rotation");
}

#[test]
fn v4_decrypts_python_generated_vector() {
    // Ciphertext produced by the Python SDK (same fixed keys/secret):
    // cross-implementation interop for the v4 header scheme (spec §7).
    let py_ct = hex::decode(
        "a4e09292b651c278b9772c569f5fa9bb13d906b46ab68c9df9dc2b4409f8a209\
         9a9dbc0c8a0ef012b214ecbd436bfc28e24b521d50bc208a500a99a8a4d83cdc5097914089\
         5644783bab1a13ffb1659a97d08fe300000000000000000339386b000000000000000000000\
         0002f82ebadd6ec8b7ce42d0aac8d5c512bb65e1e5aa0a15acded03b7609ef221bf1293d91dea3dfd5ae01534a222",
    )
    .unwrap();
    let shared = [0x42u8; 32];
    let eph_pub = PublicKey::from(&StaticSecret::from([1u8; 32]));
    let bob = DoubleRatchetSession::from_shared_secret(
        &shared,
        StaticSecret::from([2u8; 32]),
        eph_pub,
        v4_config(),
        HandshakeRole::Responder,
    )
    .unwrap();
    assert_eq!(bob.decrypt(&py_ct, b"").unwrap(), b"python-to-rust-v4");
}

#[test]
fn v3_plaintext_session_unaffected() {
    // Default config: header stays plaintext (v3 wire unchanged).
    let shared = [0x43u8; 32];
    let alice_eph = StaticSecret::from([3u8; 32]);
    let bob_spk = StaticSecret::from([4u8; 32]);
    let alice = DoubleRatchetSession::from_shared_secret(
        &shared,
        alice_eph.clone(),
        PublicKey::from(&bob_spk),
        Config::default(),
        HandshakeRole::Initiator,
    )
    .unwrap();
    let bob = DoubleRatchetSession::from_shared_secret(
        &shared,
        bob_spk,
        PublicKey::from(&alice_eph),
        Config::default(),
        HandshakeRole::Responder,
    )
    .unwrap();
    let ct = alice.encrypt(b"v3-plain", b"").unwrap();
    assert_eq!(bob.decrypt(&ct, b"").unwrap(), b"v3-plain");
}
