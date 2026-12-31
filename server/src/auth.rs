//! Authentication Layer — JWT Challenge-Response
//!
//! Zero-trust identity binding: clients prove they own the Ed25519 key
//! by signing a server-issued challenge. No passwords stored.
//!
//! # Security Fixes
//! N-03: Challenge is stored ONLY as HMAC-SHA256(challenge_hex, jwt_secret)
//!       plus expiry — the plaintext challenge is never persisted, so a
//!       DB read cannot recover live challenges to forge proofs.
//! A-01: Every prove attempt burns the pending challenge (one attempt per
//!       challenge), and the client signs a domain-separated payload
//!       (`SibnaAuthChallenge_v1\0 || challenge_bytes`) so a signature
//!       harvested from another raw-signing context cannot be replayed.

use crate::{enforce_rate_limit, AppState};
use axum::extract::ConnectInfo;
use axum::{extract::State, http::StatusCode, response::IntoResponse, Json};
use chrono::Utc;
use ed25519_dalek::Verifier;
use ed25519_dalek::{Signature, VerifyingKey};
use hmac::{Hmac, Mac};
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::net::SocketAddr;
use subtle::ConstantTimeEq;
use tracing::warn;

/// Domain separator for the auth challenge signature. The client signs
/// `AUTH_CHALLENGE_DOMAIN || challenge_bytes` with its identity key —
/// never the raw challenge — preventing cross-protocol signature reuse
/// against the shared Ed25519 identity key.
pub const AUTH_CHALLENGE_DOMAIN: &[u8] = b"SibnaAuthChallenge_v1\x00";

/// JWT claims
#[derive(Serialize, Deserialize, Clone)]
pub struct Claims {
    /// Subject (identity key hex)
    pub sub: String,
    /// Issued at (unix seconds)
    pub iat: i64,
    /// Expiry (unix seconds)
    pub exp: i64,
    /// Device fingerprint
    pub device: String,
}

/// Request: register/get challenge
#[derive(Deserialize)]
pub struct RegisterRequest {
    /// Hex-encoded Ed25519 public key (32 bytes)
    pub identity_key_hex: String,
    /// Optional device label
    #[allow(dead_code)]
    pub device_label: Option<String>,
}

/// Response to register
#[derive(Serialize)]
pub struct ChallengeResponse {
    /// Random 32-byte challenge (hex), client must sign with identity key
    pub challenge_hex: String,
    /// 60-second TTL
    pub expires_in: u64,
}

/// Request: prove challenge
#[derive(Deserialize)]
pub struct ProveRequest {
    pub identity_key_hex: String,
    pub challenge_hex: String,
    /// Ed25519 signature over challenge bytes (hex)
    pub signature_hex: String,
}

/// Response: JWT token
#[derive(Serialize)]
pub struct TokenResponse {
    pub token: String,
    pub expires_in: u64,
}

/// POST /v1/auth/challenge — issue a random challenge
pub async fn challenge_handler(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    State(state): State<AppState>,
    Json(req): Json<RegisterRequest>,
) -> impl IntoResponse {
    // Rate limit the challenge endpoint
    if let Err(r) = enforce_rate_limit(
        &state.rt.limiter,
        "auth_challenge",
        &addr,
        &req.identity_key_hex,
    ) {
        return r;
    }

    // Validate identity key format (64 hex chars = 32-byte Ed25519 key)
    // BEFORE it is used as a rate-limit/DB key (audit H5).
    if req.identity_key_hex.len() != 64
        || !req.identity_key_hex.chars().all(|c| c.is_ascii_hexdigit())
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid identity_key length"})),
        )
            .into_response();
    }

    // Generate 32-byte challenge
    let mut challenge = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut challenge);
    let challenge_hex = hex::encode(challenge);

    let db_key = format!("challenge:{}", req.identity_key_hex);
    let expires_at = Utc::now().timestamp() + 60;

    // FIX N-03: store ONLY an HMAC-SHA256 of the challenge keyed by the
    // JWT secret, plus expiry. The plaintext challenge is never written
    // to the DB: if the redb is read by an attacker they cannot recover
    // live challenge bytes and forge a proof.
    let mut mac = Hmac::<Sha256>::new_from_slice(state.rt.jwt_secret.as_bytes())
        .expect("HMAC accepts keys of any length");
    mac.update(challenge_hex.as_bytes());
    let challenge_mac = hex::encode(mac.finalize().into_bytes());

    let value = format!("{}:{}", challenge_mac, expires_at);
    state
        .db
        .tree_challenges
        .insert(db_key.as_bytes(), value.as_bytes())
        .ok();

    (
        StatusCode::OK,
        Json(ChallengeResponse {
            challenge_hex,
            expires_in: 60,
        }),
    )
        .into_response()
}

/// POST /v1/auth/prove — verify signature, issue JWT
pub async fn prove_handler(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    State(state): State<AppState>,
    Json(req): Json<ProveRequest>,
) -> impl IntoResponse {
    // Rate limit the prove endpoint
    if let Err(r) = enforce_rate_limit(
        &state.rt.limiter,
        "auth_prove",
        &addr,
        &req.identity_key_hex,
    ) {
        return r;
    }

    // 1. Look up the challenge — and BURN it immediately (audit A-01).
    // One challenge = one prove attempt: any outcome (success, bad
    // signature, expired, malformed) consumes it, so an attacker cannot
    // brute-force signatures or replay a captured proof.
    let db_key = format!("challenge:{}", req.identity_key_hex);
    let stored = match state.db.tree_challenges.remove(db_key.as_bytes()) {
        Ok(Some(v)) => {
            let v: Vec<u8> = v;
            String::from_utf8_lossy(&v).to_string()
        }
        _ => return (StatusCode::UNAUTHORIZED, "No pending challenge").into_response(),
    };

    // Stored format: "{challenge_mac_hex}:{expires_at}" — HMAC only.
    let parts: Vec<&str> = stored.splitn(2, ':').collect();
    if parts.len() != 2 {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Bad challenge format").into_response();
    }
    let (stored_mac_hex, expires_str) = (parts[0], parts[1]);

    let expires_at: i64 = match expires_str.parse() {
        Ok(v) => v,
        Err(_) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, "Bad challenge format").into_response();
        }
    };
    if Utc::now().timestamp() > expires_at {
        return (StatusCode::UNAUTHORIZED, "Challenge expired").into_response();
    }

    // 2. Verify the submitted challenge matches the stored HMAC
    // (constant-time). The DB never held the plaintext challenge.
    let stored_mac_bytes = match hex::decode(stored_mac_hex) {
        Ok(b) => b,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Challenge integrity error",
            )
                .into_response();
        }
    };
    let mut mac = Hmac::<Sha256>::new_from_slice(state.rt.jwt_secret.as_bytes())
        .expect("HMAC accepts any key length");
    mac.update(req.challenge_hex.as_bytes());
    let computed_mac_bytes = mac.finalize().into_bytes();
    if computed_mac_bytes.ct_eq(&stored_mac_bytes[..]).unwrap_u8() == 0 {
        return (StatusCode::UNAUTHORIZED, "Challenge mismatch").into_response();
    }

    let req_challenge_bytes = match hex::decode(&req.challenge_hex) {
        Ok(b) if b.len() == 32 => b,
        _ => return (StatusCode::BAD_REQUEST, "Invalid challenge hex").into_response(),
    };

    // 3. Decode identity key and signature
    let key_bytes = match hex::decode(&req.identity_key_hex) {
        Ok(b) if b.len() == 32 => b,
        _ => return (StatusCode::BAD_REQUEST, "Invalid identity_key hex").into_response(),
    };

    let sig_bytes = match hex::decode(&req.signature_hex) {
        Ok(b) if b.len() == 64 => b,
        _ => return (StatusCode::BAD_REQUEST, "Invalid signature hex").into_response(),
    };

    // Use proper try_into() error handling instead of unwrap_or with a
    // zero-array fallback — a zero key would silently pass format checks but
    // would never match, leaking timing information and causing confusing errors.
    let key_arr: [u8; 32] = match key_bytes.as_slice().try_into() {
        Ok(a) => a,
        Err(_) => return (StatusCode::BAD_REQUEST, "Invalid identity key length").into_response(),
    };
    let verifying_key = match VerifyingKey::from_bytes(&key_arr) {
        Ok(k) => k,
        Err(_) => return (StatusCode::BAD_REQUEST, "Invalid Ed25519 public key").into_response(),
    };

    let sig_arr: [u8; 64] = match sig_bytes.as_slice().try_into() {
        Ok(a) => a,
        Err(_) => return (StatusCode::BAD_REQUEST, "Invalid signature length").into_response(),
    };
    let signature = Signature::from_bytes(&sig_arr);

    // 3. Verify the Ed25519 signature over the DOMAIN-SEPARATED payload
    // (audit A-01): clients sign `AUTH_CHALLENGE_DOMAIN || challenge`,
    // never the raw challenge, so signatures cannot be transplanted
    // from other contexts that sign raw bytes.
    let mut signed_payload =
        Vec::with_capacity(AUTH_CHALLENGE_DOMAIN.len() + req_challenge_bytes.len());
    signed_payload.extend_from_slice(AUTH_CHALLENGE_DOMAIN);
    signed_payload.extend_from_slice(&req_challenge_bytes);

    if verifying_key.verify(&signed_payload, &signature).is_err() {
        warn!(
            "AUTH_PROVE: signature verification failed for {}",
            req.identity_key_hex
                .get(..16)
                .unwrap_or(&req.identity_key_hex)
        );
        return (StatusCode::UNAUTHORIZED, "Signature verification failed").into_response();
    }

    // 4. Challenge already burned at lookup (one-time use, any outcome).

    // 5. Issue JWT (24h expiry)
    let now = Utc::now().timestamp();
    let claims = Claims {
        sub: req.identity_key_hex.clone(),
        iat: now,
        exp: now + 86400,
        device: "default".to_string(),
    };

    let secret = state.rt.jwt_secret.as_bytes();
    let token = match encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(secret),
    ) {
        Ok(t) => t,
        Err(_) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to issue token").into_response()
        }
    };

    (
        StatusCode::OK,
        Json(TokenResponse {
            token,
            expires_in: 86400,
        }),
    )
        .into_response()
}

/// Validate a Bearer token from Authorization header
pub fn validate_jwt(token: &str, secret: &str) -> Option<Claims> {
    let validation = Validation::new(Algorithm::HS256);
    decode::<Claims>(
        token,
        &DecodingKey::from_secret(secret.as_bytes()),
        &validation,
    )
    .ok()
    .map(|d| d.claims)
}
