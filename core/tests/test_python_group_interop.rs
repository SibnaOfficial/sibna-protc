//! Cross-implementation group messaging test: Rust <-> Python (runtime fixtures).
//!
//! Order of execution (driven by run_interop.sh / run_interop.ps1):
//!   1. Python: write sibna_py_group.json (distribution + message fixtures)
//!   2. Rust:   read it, install via process_key_distribution, decrypt and
//!      verify; then write sibna_rust_group.json with fresh Rust fixtures
//!   3. Python: read sibna_rust_group.json, install and decrypt

use serde_json::Value;
use sibna_core::group::{GroupMessage, GroupSession, SenderKey, SenderKeyMessage};
use std::fs;
use std::path::PathBuf;
use x25519_dalek::{PublicKey, StaticSecret};

const GROUP_ID: [u8; 32] = [0x11u8; 32];
const SENDER_ED_SEED: [u8; 32] = [0x22u8; 32];
const RECIPIENT_X_SEED: [u8; 32] = [0x44u8; 32];
const CHAIN_KEY: [u8; 32] = [0x55u8; 32];
const PLAINTEXT: &[u8] = b"group interop runtime fixture";

fn tmp_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(name)
}

fn read_fixture(name: &str) -> Value {
    let path = tmp_path(name);
    let raw = fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!("fixture {name} missing ({e}); run Python generation step first")
    });
    serde_json::from_str(&raw).expect("fixture must be valid JSON")
}

fn hex_bytes(v: &Value, key: &str) -> Vec<u8> {
    hex::decode(v[key].as_str().expect("hex field")).expect("valid hex")
}

#[test]
#[ignore = "runtime interop: requires Python-generated fixture (run_interop.ps1/sh steps 5-7); Phase 0 F8 isolation fix"]
fn test_rust_decrypts_python_group_fixture() {
    let fixture = read_fixture("sibna_py_group.json");
    let dist = SenderKeyMessage::from_bytes(&hex_bytes(&fixture, "distribution_bytes"))
        .expect("parse python distribution");
    let msg = GroupMessage::from_bytes(&hex_bytes(&fixture, "message_bytes"))
        .expect("parse python group message");
    let sender_pub: [u8; 32] = hex_bytes(&fixture, "sender_pub")
        .try_into()
        .expect("sender pub 32 bytes");
    let recipient_seed: [u8; 32] = hex_bytes(&fixture, "recipient_x_seed")
        .try_into()
        .expect("recipient seed 32 bytes");

    let recipient_secret = StaticSecret::from(recipient_seed);
    let mut receiver = GroupSession::new(GROUP_ID, 1000);
    receiver
        .process_key_distribution(
            &dist,
            &recipient_secret,
            &PublicKey::from(dist.ephemeral_public_key),
            Some(&sender_pub),
        )
        .expect("rust must install python distribution");
    let plaintext = receiver
        .decrypt(&msg, &sender_pub)
        .expect("rust must decrypt python message");
    assert_eq!(plaintext, hex_bytes(&fixture, "plaintext_hex"));
}

#[test]
#[ignore = "runtime interop: part of run_interop.ps1/sh steps 5-7 (writes fixture for Python); Phase 0 F8 isolation fix"]
fn test_rust_writes_group_fixture_for_python() {
    use ed25519_dalek::SigningKey;
    let signer = SigningKey::from_bytes(&SENDER_ED_SEED);
    let sender_pub = signer.verifying_key().to_bytes();
    let recipient_secret = StaticSecret::from(RECIPIENT_X_SEED);
    let recipient_pub = PublicKey::from(&recipient_secret);

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut session = GroupSession::new(GROUP_ID, 1000);
    session.set_signing_key(SENDER_ED_SEED);
    session.our_sender_key = Some(SenderKey {
        chain_key: CHAIN_KEY.to_vec(),
        message_number: 0,
        expiration: Some(now + 7 * 86400),
        created_at: now,
        key_id: 1,
    });
    let dists = session
        .create_key_distribution(sender_pub, &SENDER_ED_SEED, &[*recipient_pub.as_bytes()])
        .expect("create distribution");
    let msg = session.encrypt(PLAINTEXT).expect("encrypt");

    // Self-check with the recipient session before handing off to Python.
    let mut receiver = GroupSession::new(GROUP_ID, 1000);
    receiver
        .process_key_distribution(
            &dists[0],
            &recipient_secret,
            &PublicKey::from(dists[0].ephemeral_public_key),
            Some(&sender_pub),
        )
        .expect("install own distribution");
    assert_eq!(receiver.decrypt(&msg, &sender_pub).unwrap(), PLAINTEXT);

    let fixture = serde_json::json!({
        "distribution_bytes": hex::encode(dists[0].to_bytes()),
        "message_bytes": hex::encode(msg.to_bytes().unwrap()),
        "sender_pub": hex::encode(sender_pub),
        "recipient_x_seed": hex::encode(RECIPIENT_X_SEED),
        "plaintext_hex": hex::encode(PLAINTEXT),
    });
    fs::write(
        tmp_path("sibna_rust_group.json"),
        serde_json::to_string(&fixture).unwrap(),
    )
    .unwrap();
}
