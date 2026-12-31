//! Cover-traffic end-to-end test: a dummy (is_dummy=true) envelope signed
//! with the relay canonical form must be authenticated (real JWT
//! challenge-response via RelayClient), accepted by the server, and queued
//! for the recipient — identical handling to real traffic.

use sibna_core::transport::RelayClient;
use sibna_core::{Config, SecureContext};
use sibna_server::run_server;

const SECRET: &str = "cover-traffic-test-secret-0123456789ab";

async fn spawn_server() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let db_path = std::env::temp_dir()
        .join(format!("sibna_cover_db_{}", uuid::Uuid::new_v4()))
        .to_string_lossy()
        .to_string();
    std::env::set_var("SIBNA_JWT_SECRET", SECRET);
    tokio::spawn(async move {
        let _ = run_server(listener, Some(db_path)).await;
    });
    let url = format!("http://{}", addr);
    let client = reqwest::Client::new();
    for _ in 0..60 {
        if let Ok(r) = client.get(format!("{}/health", url)).send().await {
            if r.status().is_success() {
                break;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    url
}

#[tokio::test]
async fn cover_dummy_envelope_accepted_and_queued() {
    let url = spawn_server().await;

    let ctx = SecureContext::new(Config::default(), None).unwrap();
    ctx.generate_identity().unwrap();
    let identity = ctx.get_identity().unwrap();
    let id_hex = hex::encode(identity.ed25519_public);

    // Real JWT authentication through RelayClient (domain-separated sign).
    let relay = RelayClient::new(&url, None).unwrap();
    relay.authenticate(&identity).await.expect("authenticate");
    assert!(relay.has_auth_token());

    // Build a dummy envelope exactly like manager::send_dummy_to_relay.
    let mut env = sibna_core::metadata::SignedEnvelope {
        recipient_id: id_hex.clone(),
        payload_hex: "aabbcc".repeat(4),
        sender_id: id_hex.clone(),
        timestamp: chrono::Utc::now().timestamp(),
        message_id: hex::encode(rand::random::<[u8; 16]>()),
        signature_hex: String::new(),
        compressed: false,
        is_dummy: true,
    };
    let payload = env.signing_payload();
    env.signature_hex = hex::encode(identity.sign(&payload).unwrap());
    let json = serde_json::to_string(&env).unwrap();

    relay
        .send_envelope(&json)
        .await
        .expect("server must accept dummy envelope (canonical signature + JWT)");

    // Fetch the recipient inbox with a manually proven JWT and verify the
    // dummy payload arrived intact.
    let client = reqwest::Client::new();
    let chall: serde_json::Value = client
        .post(format!("{}/v1/auth/challenge", url))
        .json(&serde_json::json!({"identity_key_hex": id_hex}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let challenge_hex = chall["challenge_hex"].as_str().unwrap().to_string();
    let mut signed = b"SibnaAuthChallenge_v1\x00".to_vec();
    signed.extend_from_slice(&hex::decode(&challenge_hex).unwrap());
    let sig = identity.sign(&signed).unwrap();
    let tok: serde_json::Value = client
        .post(format!("{}/v1/auth/prove", url))
        .json(&serde_json::json!({
            "identity_key_hex": id_hex,
            "challenge_hex": challenge_hex,
            "signature_hex": hex::encode(sig),
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let token = tok["token"].as_str().unwrap();

    let inbox: serde_json::Value = client
        .get(format!("{}/v1/messages/inbox", url))
        .query(&[("identity_key_hex", &id_hex)])
        .header("Authorization", format!("Bearer {}", token))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let msgs = inbox["messages"].as_array().expect("messages array");
    assert!(
        msgs.iter().any(|m| m["payload_hex"] == "aabbcc".repeat(4)),
        "dummy payload must be queued, got: {}",
        inbox
    );
}
