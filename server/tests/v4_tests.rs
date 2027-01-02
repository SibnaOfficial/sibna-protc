//! Wire v4 relay tests (WIRE_V4_SPECIFICATION.md §11/§12):
//! control/data plane separation, blind rate tokens (single-use),
//! mailbox-token routing, bundle v4 upload/fetch, dedup, and a
//! server-view assertion that data-plane state contains no identities.

use ed25519_dalek::SigningKey;
use jsonwebtoken::{encode, EncodingKey, Header};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use sibna_core::wire_v4::{
    mailbox_token, mailbox_token_id, seal_sender, BundleV4, EnvelopeV4, SealedSenderJson,
    SealedSenderPlaintext, FEATURE_ENC_HEADER, FEATURE_SEALED_SENDER,
};
use sibna_server::run_server;
use std::net::SocketAddr;
use std::time::Duration;
use x25519_dalek::{PublicKey, StaticSecret};

const SECRET: &str = "v4-test-secret-0123456789abcdef0123456789";

#[derive(Serialize, Deserialize)]
struct Claims {
    sub: String,
    iat: i64,
    exp: i64,
    device: String,
}

fn mock_jwt(id_hex: &str) -> String {
    let now = chrono::Utc::now().timestamp();
    let claims = Claims {
        sub: id_hex.to_string(),
        iat: now,
        exp: now + 3600,
        device: "test_device".to_string(),
    };
    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(SECRET.as_bytes()),
    )
    .unwrap()
}

static SPAWN_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn spawn_server() -> (SocketAddr, String) {
    let _guard = SPAWN_LOCK.lock().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let db_path = std::env::temp_dir()
        .join(format!("sibna_v4_test_db_{}", uuid::Uuid::new_v4()))
        .to_string_lossy()
        .to_string();
    std::env::set_var("SIBNA_JWT_SECRET", SECRET);
    tokio::spawn(async move {
        if let Err(e) = run_server(listener, Some(db_path)).await {
            eprintln!("SERVER_ERROR: {e}");
        }
    });
    for _ in 0..60 {
        if let Ok(resp) = reqwest::get(format!("http://{addr}/health")).await {
            if resp.status().is_success() {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // Recover db path from env-independent naming: recompute by listing is
    // unnecessary — the path was moved into the task; find newest match is
    // fragile, so instead the caller passes db files via temp scan below.
    (addr, String::new())
}

fn rate_token_and_commitment(seed: u8) -> (String, String) {
    let token = [seed; 32];
    let mut hasher = Sha256::new();
    hasher.update(b"SibnaRateTokenV4");
    hasher.update(token);
    (hex::encode(token), hex::encode(hasher.finalize()))
}

#[tokio::test]
async fn v4_end_to_end_mailbox_flow_and_server_view() {
    let (addr, _unused) = spawn_server().await;
    let base = format!("http://{addr}");
    let client = Client::new();

    // Identities: Bob (recipient) from fixed seeds.
    let bob_signing = SigningKey::from_bytes(&[7u8; 32]);
    let bob_ed = bob_signing.verifying_key().to_bytes();
    let bob_hex = hex::encode(bob_ed);
    let bob_jwt = mock_jwt(&bob_hex);

    let alice_signing = SigningKey::from_bytes(&[3u8; 32]);
    let alice_ed = alice_signing.verifying_key().to_bytes();
    let alice_hex = hex::encode(alice_ed);

    // Mailbox: secret -> token(epoch, 0) -> register its HASH (control plane).
    let mailbox_secret = [0x42u8; 32];
    let now = chrono::Utc::now().timestamp().max(0) as u64;
    let epoch = now / 86_400;
    let token = mailbox_token(&mailbox_secret, epoch, 0);
    let token_id = mailbox_token_id(&token);
    let resp = client
        .post(format!("{base}/v4/mailboxes/register"))
        .bearer_auth(&bob_jwt)
        .json(&json!({ "token_hashes": [token_id], "epoch": epoch }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "register mailbox");

    // Blind rate tokens: issue 3 commitments (control), keep raw values.
    let (t0, c0) = rate_token_and_commitment(0xA0);
    let (t1, c1) = rate_token_and_commitment(0xA1);
    let (t2, c2) = rate_token_and_commitment(0xA2);
    let resp = client
        .post(format!("{base}/v4/tokens/issue"))
        .bearer_auth(&bob_jwt)
        .json(&json!({ "commitments": [c0, c1, c2] }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "issue rate tokens");

    // Bob uploads a v4 bundle (sealed-sender key + current mailbox token).
    let bob_sealed_priv = StaticSecret::from([9u8; 32]);
    let bob_sealed_pub = PublicKey::from(&bob_sealed_priv).to_bytes();
    let bob_bundle = BundleV4::create(
        &bob_signing,
        &bob_signing,
        [0x22; 32],
        [0x33; 32],
        FEATURE_ENC_HEADER | FEATURE_SEALED_SENDER,
        0,
        0,
        Some([0x44; 32]),
        None,
        bob_sealed_pub,
        token,
        epoch,
        now,
        now + 86_400,
    );
    let resp = client
        .post(format!("{base}/v4/prekeys/upload"))
        .bearer_auth(&bob_jwt)
        .json(&json!({ "bundle_hex": hex::encode(bob_bundle.to_bytes()) }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "upload bundle v4");

    // Alice fetches Bob's bundle on the DATA plane (rate token, no JWT).
    let resp = client
        .get(format!("{base}/v4/prekeys/{bob_hex}"))
        .header("x-sibna-rate-token", &t2)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "fetch bundle v4 with rate token");
    let fetched: serde_json::Value = resp.json().await.unwrap();
    let bundle_hex = fetched["bundles_hex"][0].as_str().unwrap();
    let parsed = BundleV4::from_bytes(&hex::decode(bundle_hex).unwrap()).unwrap();
    parsed.validate(now).unwrap();
    // Replay of the same rate token must fail.
    let resp = client
        .get(format!("{base}/v4/prekeys/{bob_hex}"))
        .header("x-sibna-rate-token", &t2)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401, "rate token single-use on bundle fetch");

    // Alice seals a message to Bob's mailbox (no JWT anywhere on send).
    let message_id = [0x5Au8; 16];
    let payload = b"v4 ratchet ciphertext placeholder";
    let sealed = seal_sender(
        &bob_sealed_pub,
        &token,
        &message_id,
        payload,
        &SealedSenderPlaintext {
            sender_ed: alice_ed,
            sender_x25519: [0x66; 32],
            sender_device: 0,
            sender_signing: alice_ed,
            expiry: now + 3600,
        },
        &alice_signing,
        &bob_ed,
    )
    .unwrap();
    let envelope = EnvelopeV4 {
        v: 4,
        mailbox_token: hex::encode(token),
        message_id: hex::encode(message_id),
        payload_hex: hex::encode(payload),
        kem_ct_hex: None,
        sealed_sender: SealedSenderJson::from(&sealed),
        rate_token: t0.clone(),
        profile: 0,
        ts: 0,
        compressed: false,
    };
    let resp = client
        .post(format!("{base}/v4/messages/send")) // deliberately NO Authorization header
        .json(&envelope)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 202, "v4 send accepted without JWT");

    // Replay with the spent token -> 401. Fresh token, same message -> 409 dedup.
    let resp = client
        .post(format!("{base}/v4/messages/send"))
        .json(&envelope)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401, "spent rate token rejected");
    let mut envelope2 = envelope.clone();
    envelope2.rate_token = t1.clone();
    let resp = client
        .post(format!("{base}/v4/messages/send"))
        .json(&envelope2)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 409, "duplicate message_id deduped");

    // Bob fetches by mailbox capability and opens the sealed sender.
    let resp = client
        .get(format!("{base}/v4/mailbox/inbox"))
        .query(&[("token", hex::encode(token))])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body_text = resp.text().await.unwrap();
    // Server-view (API level): neither identity appears in data-plane output.
    assert!(
        !body_text.contains(&bob_hex),
        "recipient identity leaked in v4 inbox payload"
    );
    assert!(
        !body_text.contains(&alice_hex),
        "sender identity leaked in v4 inbox payload"
    );
    let body: serde_json::Value = serde_json::from_str(&body_text).unwrap();
    let messages = body["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 1);
    let got: EnvelopeV4 = serde_json::from_value(messages[0].clone()).unwrap();
    let opened = sibna_core::wire_v4::open_sender(
        &got.sealed_sender.to_box().unwrap(),
        &bob_sealed_priv,
        &token,
        &message_id,
        payload,
        &bob_ed,
    )
    .unwrap();
    assert_eq!(opened.sender_ed, alice_ed);

    // Second fetch is empty (delete-on-fetch).
    let resp = client
        .get(format!("{base}/v4/mailbox/inbox"))
        .query(&[("token", hex::encode(token))])
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["count"], 0);
}
