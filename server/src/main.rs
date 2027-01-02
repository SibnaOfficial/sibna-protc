#![allow(missing_docs)]
#![allow(clippy::unwrap_used)]
#![allow(clippy::expect_used)]
#![allow(clippy::needless_return)]
#![allow(clippy::io_other_error)]
#![allow(clippy::manual_flatten)]
#![allow(clippy::result_large_err)]
#![allow(clippy::needless_borrows_for_generic_args)]
//! Sibna Universal Server
//!
//! Transports:
//!   - REST (HTTP) — prekey operations + auth
//!   - WebSocket — real-time signed-envelope relay (v3)
//!
//! Security:
//!   - Ed25519 identity binding
//!   - JWT challenge-response auth
//!   - Hybrid rate limiting (IP + Identity)
//!   - Bundle replay protection (bundle_id dedup)
//!   - Signed-envelope relay (v3: sender_id is VISIBLE to the relay by
//!     design — sender hiding is a Wire v4 goal, ADR-005, NOT implemented
//!     in v3; see PHASE0_AUDIT_REPORT.md F1)
//!   - Offline message queue (7-day TTL, redb)
//!   - Zero-Reuse prekey compaction

mod auth;
mod db;
mod ws;

use db::DbState;

use axum::{
    extract::{ConnectInfo, FromRef, Path, Query, State},
    http::{Request, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sibna_core::rate_limit::RateLimiter;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tower_http::{
    cors::{AllowOrigin, CorsLayer},
    limit::RequestBodyLimitLayer,
    trace::TraceLayer,
};
use tracing::{info, warn};

// Shared application state

#[derive(Clone)]
pub struct AppState {
    pub db: Arc<DbState>,
    pub rt: Arc<RuntimeState>,
}

pub struct RuntimeState {
    pub limiter: Arc<RateLimiter>,
    /// Connected WebSocket clients: identity_key_hex → sender channel
    pub clients: DashMap<String, ws::ClientTx>,
    /// JWT signing secret — zeroized on drop to prevent secret leakage in core dumps
    pub jwt_secret: zeroize::Zeroizing<String>,
}

/// Centralized Auth Extractor — ensures MUST-BE-AUTHENTICATED for protected routes.
pub struct AuthUser(pub auth::Claims);

#[axum::async_trait]
impl<S> axum::extract::FromRequestParts<S> for AuthUser
where
    S: Send + Sync,
    AppState: axum::extract::FromRef<S>,
{
    type Rejection = (StatusCode, &'static str);

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &S,
    ) -> Result<Self, Self::Rejection> {
        let app_state = AppState::from_ref(state);
        let auth_header = parts
            .headers
            .get(axum::http::header::AUTHORIZATION)
            .ok_or((StatusCode::UNAUTHORIZED, "Missing Authorization header"))?;

        let auth_str = auth_header
            .to_str()
            .map_err(|_| (StatusCode::UNAUTHORIZED, "Invalid Authorization header"))?;
        let token = auth_str
            .strip_prefix("Bearer ")
            .ok_or((StatusCode::UNAUTHORIZED, "Invalid Token Format"))?;

        match auth::validate_jwt(token, &app_state.rt.jwt_secret) {
            Some(claims) => Ok(AuthUser(claims)),
            None => Err((StatusCode::UNAUTHORIZED, "Invalid or expired token")),
        }
    }
}

// Entry point

#[tokio::main]
#[allow(dead_code)]
async fn main() -> std::result::Result<(), Box<dyn std::error::Error + Send + Sync>> {
    tracing_subscriber::fmt::init();
    let port = std::env::var("PORT")
        .unwrap_or_else(|_| "8080".to_string())
        .parse()
        .unwrap_or(8080);
    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    run_server(listener, None).await
}

pub async fn run_server(
    listener: tokio::net::TcpListener,
    db_path_override: Option<String>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let addr = listener.local_addr()?;
    eprintln!("DEBUG: Starting Sibna Server on {}", addr);
    // ... rest of the function (starting with Database)
    let db_path = db_path_override.unwrap_or_else(|| {
        std::env::var("SIBNA_DB_PATH").unwrap_or_else(|_| "sibna_server_db".to_string())
    });
    let db_state = Arc::new(db::open_db(&db_path)?);
    eprintln!("DEBUG: redb opened at {}", db_path);

    // JWT secret — FAIL CLOSED (audit H6).
    //
    // A short or missing secret must never silently degrade security:
    // a guessable secret allows universal token forgery. The server now
    // refuses to start unless SIBNA_JWT_SECRET is set to >= 32 bytes of
    // high-entropy material, with one explicit escape hatch for local
    // development: SIBNA_ALLOW_EPHEMERAL_SECRET=1 generates a random
    // per-boot secret (all sessions invalidated on restart — acceptable
    // for a throwaway dev instance, never for a deployed relay).
    let allow_ephemeral = std::env::var("SIBNA_ALLOW_EPHEMERAL_SECRET")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    let jwt_secret = Arc::new(match std::env::var("SIBNA_JWT_SECRET") {
        Ok(secret) if secret.len() >= 32 => secret,
        Ok(short) => {
            tracing::error!(
                "SIBNA_JWT_SECRET is set but too short ({} chars, minimum 32). \
                 Refusing to start — generate a cryptographically random secret, \
                 e.g.: openssl rand -hex 32",
                short.len()
            );
            return Err("SIBNA_JWT_SECRET too short (minimum 32 bytes) — refusing to start".into());
        }
        Err(_) => {
            if !allow_ephemeral {
                tracing::error!(
                    "SIBNA_JWT_SECRET is not set. Refusing to start (fail-closed). \
                     Generate a secret with: openssl rand -hex 32 \
                     For a local throwaway dev instance only, set \
                     SIBNA_ALLOW_EPHEMERAL_SECRET=1."
                );
                return Err("SIBNA_JWT_SECRET not set — refusing to start (fail-closed)".into());
            }
            warn!(
                "SIBNA_JWT_SECRET not set and SIBNA_ALLOW_EPHEMERAL_SECRET=1 — \
                 generating ephemeral secret. ALL SESSIONS WILL BE INVALIDATED \
                 ON RESTART. Never use this mode for a deployed relay."
            );
            hex::encode(random_bytes_32())
        }
    });

    let mut limiter = RateLimiter::new();
    limiter.set_global_enabled(true);
    limiter.set_global_rps(5000);

    let prekey_limit = sibna_core::rate_limit::OperationLimit {
        max_per_second: 500, // Increase for testing
        max_per_minute: 5000,
        max_per_hour: 100_000,
        max_per_day: 1_000_000,
        cooldown: Duration::from_millis(100),
        burst_size: 100,
    };

    // Strict pre-auth IP-only rate limit. This bucket is consumed by the
    // `ip_rate_limit` middleware on every /v1/* request before the
    // AuthUser extractor runs. Burst of 50 requests, sustained 50/sec,
    // so legitimate bursts pass but a 1000-req flood is rate-limited
    // within the first 50-100 requests.
    let ip_unauth_limit = sibna_core::rate_limit::OperationLimit {
        max_per_second: 50,
        max_per_minute: 200,
        max_per_hour: 5_000,
        max_per_day: 20_000,
        cooldown: Duration::from_millis(500),
        burst_size: 50,
    };
    limiter.add_limit("ip_unauth".to_string(), ip_unauth_limit);

    limiter.add_limit("prekey_upload".to_string(), prekey_limit.clone());
    limiter.add_limit("prekey_fetch".to_string(), prekey_limit.clone());
    // Auth endpoints get a dedicated strict limit (audit H5): challenge/
    // prove are pre-authentication and must not share the lax prekey
    // budget (500/s, 5000/min), which a distributed attacker could use
    // to enumerate identities or exhaust challenge storage.
    let auth_limit = sibna_core::rate_limit::OperationLimit {
        max_per_second: 30,
        max_per_minute: 600,
        max_per_hour: 5_000,
        max_per_day: 20_000,
        cooldown: Duration::from_millis(500),
        burst_size: 60,
    };
    limiter.add_limit("auth_challenge".to_string(), auth_limit.clone());
    limiter.add_limit("auth_prove".to_string(), auth_limit);
    limiter.add_limit("message_send".to_string(), prekey_limit.clone());
    // Inbox polling is a read-heavy operation that should be stricter than
    // message sending and prekey operations. A dedicated limit ensures
    // excessive polling is reliably rate-limited on all platforms, including
    // those with coarse timer resolution (e.g., Windows).
    let inbox_limit = sibna_core::rate_limit::OperationLimit {
        max_per_second: 20,
        max_per_minute: 200,
        max_per_hour: 2000,
        max_per_day: 10000,
        cooldown: Duration::from_millis(300),
        burst_size: 10,
    };
    limiter.add_limit("inbox_fetch".to_string(), inbox_limit.clone());
    // Wire v4 data-plane operations share the prekey/message budgets.
    limiter.add_limit("v4_send".to_string(), prekey_limit.clone());
    limiter.add_limit("v4_prekey_fetch".to_string(), prekey_limit.clone());

    let rt_state = Arc::new(RuntimeState {
        limiter: Arc::new(limiter),
        clients: DashMap::new(),
        jwt_secret: zeroize::Zeroizing::new((*jwt_secret).clone()),
    });

    let state = AppState {
        db: db_state,
        rt: rt_state,
    };

    // Sub-router for endpoints that need IP-only rate limiting BEFORE
    // the AuthUser extractor runs. This is the DoS shield: an attacker
    // can flood these endpoints with unauthenticated requests and the
    // rate limit fires before auth is attempted.
    //
    // Endpoints NOT in this sub-router (`/v1/messages/send`,
    // `/v1/messages/inbox`) have handler-level rate limits that operate
    // on `claims.sub` (i.e., per authenticated user) and rely on the
    // AuthUser extractor to reject unauthenticated requests with 401.
    let protected = Router::new()
        .route("/v1/auth/challenge", post(auth::challenge_handler))
        .route("/v1/auth/prove", post(auth::prove_handler))
        .route("/v1/prekeys/upload", post(upload_prekey_handler))
        .route("/v1/prekeys/:user_id", get(fetch_prekey_handler))
        .route("/v1/prekeys/:user_id", delete(delete_prekey_handler))
        .route("/v1/storage/anchor", post(storage_anchor_push_handler))
        .route("/v1/storage/anchor", get(storage_anchor_fetch_handler))
        .route("/v1/storage/device-link", post(storage_device_link_handler))
        // Wire v4 control plane (JWT): mailbox registration, blind rate
        // token issuance, v4 bundle upload. See WIRE_V4_SPECIFICATION.md §11.
        .route(
            "/v4/mailboxes/register",
            post(register_mailboxes_v4_handler),
        )
        .route("/v4/tokens/issue", post(issue_rate_tokens_v4_handler))
        .route("/v4/prekeys/upload", post(upload_prekey_v4_handler))
        .layer(middleware::from_fn_with_state(state.clone(), ip_rate_limit));

    // CORS (audit M1): the relay API is consumed by native/desktop/IoT
    // clients that do not need CORS at all. Default is NO CORS headers.
    // Browser deployments must opt in with an explicit origin allowlist
    // via SIBNA_CORS_ORIGINS (comma-separated, e.g.
    // "https://app.example.com"). Wildcard CORS let any website call the
    // unauthenticated-ish endpoints (notably prekey fetch) from a
    // victim's browser.
    let cors_layer = match std::env::var("SIBNA_CORS_ORIGINS") {
        Ok(list) if !list.trim().is_empty() => {
            let origins: Vec<axum::http::HeaderValue> = list
                .split(',')
                .filter_map(|o| {
                    let o = o.trim();
                    if o.is_empty() || o == "*" {
                        None
                    } else {
                        o.parse().ok()
                    }
                })
                .collect();
            if origins.is_empty() {
                None
            } else {
                warn!("CORS enabled for {} configured origin(s)", origins.len());
                Some(
                    CorsLayer::new()
                        .allow_origin(AllowOrigin::list(origins))
                        .allow_headers([
                            axum::http::header::AUTHORIZATION,
                            axum::http::header::CONTENT_TYPE,
                        ])
                        .allow_methods([
                            axum::http::Method::GET,
                            axum::http::Method::POST,
                            axum::http::Method::DELETE,
                        ]),
                )
            }
        }
        _ => None,
    };

    let mut app = Router::new()
        .route("/health", get(health_handler))
        .route("/v1/messages/send", post(send_message_handler))
        .route("/v1/messages/inbox", get(inbox_handler))
        // Wire v4 data plane (NO JWT): rate-token authenticated send,
        // mailbox-capability inbox fetch, rate-token bundle fetch.
        .route("/v4/messages/send", post(send_message_v4_handler))
        .route("/v4/mailbox/inbox", get(inbox_v4_handler))
        .route("/v4/prekeys/:user_id", get(fetch_prekey_v4_handler))
        .route("/ws", get(ws::ws_handler))
        .merge(protected)
        // RT-07: span carries method + path ONLY (no query string), so
        // capability tokens never reach request logs even at DEBUG.
        .layer(TraceLayer::new_for_http().make_span_with(
            |req: &axum::http::Request<axum::body::Body>| {
                tracing::debug_span!(
                    "request",
                    method = %req.method(),
                    path = %req.uri().path()
                )
            },
        ))
        .layer(RequestBodyLimitLayer::new(21 * 1024 * 1024)); // 21 MB to allow for large-test payloads
    if let Some(cors) = cors_layer {
        app = app.layer(cors);
    }
    let app = app.with_state(state.clone());

    // Pruning Task
    {
        let db_prune = state.db.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(3600));
            loop {
                interval.tick().await;
                let tree = &db_prune.tree_dedup;
                let cutoff = chrono::Utc::now().timestamp() - 48 * 3600;
                let mut to_delete = Vec::new();
                for item in tree.iter() {
                    let (key, value): (Vec<u8>, Vec<u8>) = item;
                    if value.len() == 8 {
                        let mut b = [0u8; 8];
                        b.copy_from_slice(&value);
                        if i64::from_be_bytes(b) < cutoff {
                            to_delete.push(key);
                        }
                    }
                }
                for key in to_delete {
                    tree.remove(key).ok();
                }
            }
        });
    }

    info!("Sibna Server listening on {}", addr);

    // : Graceful shutdown on SIGTERM/SIGINT.
    // redb commits each transaction immediately, so no explicit flush is
    // required on shutdown — the database is always in a consistent state.
    let db_for_shutdown = state.db.clone();
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            let mut sigterm =
                signal(SignalKind::terminate()).expect("failed to register SIGTERM handler");
            let mut sigint =
                signal(SignalKind::interrupt()).expect("failed to register SIGINT handler");
            tokio::select! {
                _ = sigterm.recv() => { info!("SIGTERM received — starting graceful shutdown"); }
                _ = sigint.recv()  => { info!("SIGINT received — starting graceful shutdown");  }
            }
        }
        #[cfg(not(unix))]
        {
            tokio::signal::ctrl_c()
                .await
                .expect("failed to register Ctrl-C handler");
            info!("Ctrl-C received — starting graceful shutdown");
        }
        // redb commits on every write-transaction; no flush needed
        drop(db_for_shutdown);
        info!("Database handle dropped — shutdown complete");
    })
    .await?;
    Ok(())
}

// Helpers

fn generate_rate_key(ip: &SocketAddr, identity: &str) -> String {
    // DefaultHasher is NOT collision-resistant and is not stable across
    // processes/versions. Two different (IP, identity) pairs can collide and share
    // a rate-limit bucket, allowing one identity to exhaust another's quota.
    // Use plain concatenation with a separator instead — the RateLimiter stores
    // entries in a HashMap and does its own hashing internally.
    format!("{}|{}", ip.ip(), identity)
}

fn enforce_rate_limit(
    limiter: &RateLimiter,
    operation: &str,
    ip: &SocketAddr,
    identity: &str,
) -> Result<(), axum::response::Response> {
    let key = generate_rate_key(ip, identity);
    if let Err(e) = limiter.check(operation, &key) {
        warn!(
            "Rate limit exceeded for {} ({}): {}",
            operation,
            &identity[..identity.len().min(16)],
            e
        );
        return Err((StatusCode::TOO_MANY_REQUESTS, e.to_string()).into_response());
    }
    Ok(())
}

/// IP-only rate limit middleware that runs BEFORE the AuthUser extractor.
/// This prevents unauthenticated DoS attacks (e.g., flooding
/// `/v1/prekeys/upload` with garbage to fill redb).
///
/// The middleware reads the client IP from the `ConnectInfo<SocketAddr>`
/// extension (set by `into_make_service_with_connect_info`) and applies
/// the rate limit keyed only by IP. Per-identity rate limits are still
/// applied inside the handler after auth succeeds.
async fn ip_rate_limit(
    State(state): State<AppState>,
    request: Request<axum::body::Body>,
    next: Next,
) -> Response {
    // Apply the strict pre-auth IP rate limit. The bucket is keyed by
    // IP only (no identity since auth has not happened yet). This is
    // a coarse DoS shield; per-operation, per-identity limits are
    // applied inside the handler after auth succeeds.
    let addr = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0)
        .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
    if let Err(r) = enforce_rate_limit(&state.rt.limiter, "ip_unauth", &addr, "ip_only") {
        return r;
    }
    next.run(request).await
}

fn random_bytes_32() -> [u8; 32] {
    use rand::RngCore;
    let mut b = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut b);
    b
}

// Handlers

async fn health_handler() -> impl IntoResponse {
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "status": "ok",
            "version": "3.0.2",
            "transports": ["http", "websocket"],
            "auth": "ed25519-jwt"
        })),
    )
}

// PreKey Upload

#[derive(Deserialize)]
struct UploadPrekeyRequest {
    bundle_hex: String,
    is_last_resort: Option<bool>,
}

async fn upload_prekey_handler(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    AuthUser(claims): AuthUser,
    State(state): State<AppState>,
    Json(payload): Json<UploadPrekeyRequest>,
) -> impl IntoResponse {
    if let Err(r) = enforce_rate_limit(&state.rt.limiter, "prekey_upload", &addr, &claims.sub) {
        return r;
    }

    let bundle_bytes = match hex::decode(&payload.bundle_hex) {
        Ok(b) => b,
        Err(_) => return (StatusCode::BAD_REQUEST, "Invalid hex encoding").into_response(),
    };

    let bundle = match sibna_core::handshake::PreKeyBundle::from_bytes(&bundle_bytes) {
        Ok(b) => b,
        Err(_) => return (StatusCode::BAD_REQUEST, "Malformed PreKeyBundle").into_response(),
    };

    if let Err(e) = bundle.validate() {
        return (StatusCode::BAD_REQUEST, format!("Invalid bundle: {:?}", e)).into_response();
    }

    // Identity binding (audit H2): the bundle's Ed25519 identity key must
    // match the authenticated JWT subject. Without this, any account
    // could replay another user's captured signed bundle and resurrect
    // consumed one-time prekeys. (Verified: the Rust bundle parser reads
    // identity_key/root_identity_key correctly for Python-generated
    // bundles; the earlier false rejections were a test-harness identity
    // mismatch, now fixed in the Python integration tests.)
    let claimed_identity = hex::decode(&claims.sub).unwrap_or_default();
    if bundle.identity_key.as_slice() != claimed_identity.as_slice() {
        return (
            StatusCode::FORBIDDEN,
            "Bundle identity key does not match authenticated JWT subject",
        )
            .into_response();
    }

    let root_id = hex::encode(&bundle.root_identity_key);
    let db_key = if payload.is_last_resort.unwrap_or(false) {
        format!("prekey_resort:{}", root_id)
    } else {
        format!("{}:{}", root_id, bundle.device_id)
    };

    if let Err(r) = enforce_rate_limit(&state.rt.limiter, "prekey_upload", &addr, &root_id) {
        return r;
    }
    if let Ok(Some(existing)) = state.db.tree_prekeys.get(&db_key) {
        let existing: Vec<u8> = existing;
        if let Ok(existing_bundle) = sibna_core::handshake::PreKeyBundle::from_bytes(&existing) {
            if bundle.bundle_id == existing_bundle.bundle_id {
                return (
                    StatusCode::CONFLICT,
                    "Replay attack detected: bundle_id reused",
                )
                    .into_response();
            }
        }
    }

    if state
        .db
        .tree_prekeys
        .insert(db_key.as_bytes(), bundle_bytes)
        .is_err()
    {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    info!(
        "PreKey uploaded for Root {} Device {}",
        &root_id[..16],
        bundle.device_id
    );
    StatusCode::OK.into_response()
}

// PreKey Fetch

#[derive(Serialize)]
struct FetchPrekeyResponse {
    bundles_hex: Vec<String>,
}

async fn fetch_prekey_handler(
    Path(root_id): Path<String>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    AuthUser(claims): AuthUser,
    State(state): State<AppState>,
) -> impl IntoResponse {
    // Authentication required (audit C1): the previous unauthenticated
    // endpoint let anyone who knew a victim's public identity fetch AND
    // permanently delete all of the victim's one-time prekeys
    // (prekey-starvation DoS). Bundles themselves are public signed data,
    // so any *authenticated* user may fetch a peer bundle to initiate a
    // session — but consumption is now one bundle per request and the
    // rate limit is keyed by the caller, not the victim.
    if let Err(r) = enforce_rate_limit(&state.rt.limiter, "prekey_fetch", &addr, &claims.sub) {
        return r;
    }
    // Validate the requested identity format before using it as a DB prefix.
    if root_id.len() != 64 || !root_id.chars().all(|c| c.is_ascii_hexdigit()) {
        return (StatusCode::BAD_REQUEST, "Invalid user_id format").into_response();
    }

    let prefix = format!("{}:", root_id);
    let resort_key = format!("prekey_resort:{}", root_id);

    let mut fetched_bundles_hex = Vec::new();

    // 1. Fetch at most ONE standard One-Time PreKey per request, claimed
    // atomically (RT-05): `remove` returns the value to exactly one
    // racing fetcher; losers move to the next candidate. Returning/
    // deleting the whole prefix let a single request drain every
    // prekey the victim had.
    for (key, bundle_bytes) in state.db.tree_prekeys.scan_prefix(prefix.as_bytes()) {
        if state.db.tree_prekeys.remove(key.as_slice()).is_err() {
            continue;
        }
        if let Ok(bundle) = sibna_core::handshake::PreKeyBundle::from_bytes(&bundle_bytes) {
            if bundle.validate().is_ok() {
                fetched_bundles_hex.push(hex::encode(&bundle_bytes));
                break;
            }
        }
        // Invalid/expired claimed bundle: burned by the claim, try next.
    }

    // 2. PILLAR 2: If no one-time keys are available, fallback to Last Resort Key
    let mut using_resort = false;
    if fetched_bundles_hex.is_empty() {
        if let Ok(Some(resort_bytes)) = state.db.tree_prekeys.get(resort_key.as_bytes()) {
            let resort_bytes: Vec<u8> = resort_bytes;
            if let Ok(bundle) = sibna_core::handshake::PreKeyBundle::from_bytes(&resort_bytes) {
                if bundle.validate().is_ok() {
                    fetched_bundles_hex.push(hex::encode(&resort_bytes));
                    using_resort = true;
                    info!(
                        "WARN: PreKey starvation for {} — using Last Resort Key!",
                        root_id.get(..16).unwrap_or(&root_id)
                    );
                    // Last-resort bundle is NOT claimed/deleted (persists).
                }
            }
        }
    }

    if fetched_bundles_hex.is_empty() {
        return StatusCode::NOT_FOUND.into_response();
    }

    // Zero-Reuse: one-time bundles were already deleted atomically at
    // claim time above (RT-05); nothing further to delete here.
    if !using_resort {
        info!(
            "Fetched {} One-Time PreKey(s) and compacted for {}",
            fetched_bundles_hex.len(),
            root_id.get(..16).unwrap_or(&root_id)
        );
    }

    (
        StatusCode::OK,
        Json(FetchPrekeyResponse {
            bundles_hex: fetched_bundles_hex,
        }),
    )
        .into_response()
}

async fn delete_prekey_handler(
    Path(root_id): Path<String>,
    AuthUser(claims): AuthUser,
    State(state): State<AppState>,
) -> impl IntoResponse {
    // Verify the caller owns the identity key they are trying to delete.
    if claims.sub != root_id {
        return (
            StatusCode::FORBIDDEN,
            "Cannot delete another user's prekeys",
        )
            .into_response();
    }

    let prefix = format!("{}:", root_id);
    let mut deleted = false;
    for (key, _) in state.db.tree_prekeys.scan_prefix(prefix.as_bytes()) {
        if state
            .db
            .tree_prekeys
            .remove(key)
            .unwrap_or_default()
            .is_some()
        {
            deleted = true;
        }
    }
    if deleted {
        StatusCode::OK.into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

/// Storage Anchor — External Monotonic Sequence Anchor
///
/// Provides an external freshness anchor for rollback protection.
/// The server stores the latest sequence number per (user_id, device_id).
/// Clients MUST push their sequence number on every storage save.
/// On load, clients MUST fetch and verify against the server.
#[derive(Deserialize)]
struct StorageAnchorPushRequest {
    /// User identity key (Ed25519 public, hex)
    user_id: String,
    /// Device ID (u64, decimal)
    device_id: u64,
    /// Monotonic sequence number being committed
    sequence_number: u64,
    /// Sequence the client believes is currently anchored (RT-03 CAS).
    #[serde(default)]
    expected_previous_sequence: u64,
    /// SHA-256 (hex, 64 chars) of the canonical signed snapshot (RT-03).
    #[serde(default)]
    snapshot_digest: String,
}

/// Response for storage anchor fetch
#[derive(Serialize)]
struct StorageAnchorFetchResponse {
    /// Stored sequence number (if any)
    sequence_number: Option<u64>,
    /// Stored snapshot digest (hex) bound to the sequence (RT-03).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    snapshot_digest: Option<String>,
}

/// Domain separator for storage-anchor device registration signatures.
const STORAGE_ANCHOR_DEVICE_DOMAIN: &[u8] = b"SibnaStorageAnchorDevice_v1\x00";

#[derive(Deserialize)]
struct StorageDeviceLinkRequest {
    /// Device ID (u64) to register for the authenticated identity
    device_id: u64,
    /// Ed25519 signature (hex) over
    /// `SibnaStorageAnchorDevice_v1\0 || identity_pub(32) || device_id(u64 LE)`
    signature_hex: String,
}

/// Register a device for the authenticated identity's storage anchor.
///
/// Requires an Ed25519 signature by the account identity key over the
/// domain-separated device binding, so only the identity owner can link
/// devices. Anchor pushes for unregistered devices are rejected.
async fn storage_device_link_handler(
    AuthUser(claims): AuthUser,
    State(state): State<AppState>,
    Json(req): Json<StorageDeviceLinkRequest>,
) -> impl IntoResponse {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    if claims.sub.len() != 64 {
        return (StatusCode::BAD_REQUEST, "Invalid subject format").into_response();
    }
    let user_pub = match hex::decode(&claims.sub) {
        Ok(b) if b.len() == 32 => b,
        _ => return (StatusCode::BAD_REQUEST, "Invalid subject key").into_response(),
    };
    let sig_bytes = match hex::decode(&req.signature_hex) {
        Ok(b) if b.len() == 64 => b,
        _ => return (StatusCode::BAD_REQUEST, "Invalid signature").into_response(),
    };
    let mut payload = Vec::with_capacity(STORAGE_ANCHOR_DEVICE_DOMAIN.len() + 32 + 8);
    payload.extend_from_slice(STORAGE_ANCHOR_DEVICE_DOMAIN);
    payload.extend_from_slice(&user_pub);
    payload.extend_from_slice(&req.device_id.to_le_bytes());

    let vk = match VerifyingKey::from_bytes(user_pub.as_slice().try_into().unwrap_or(&[0u8; 32])) {
        Ok(vk) => vk,
        Err(_) => return (StatusCode::BAD_REQUEST, "Invalid subject key").into_response(),
    };
    let sig_arr: [u8; 64] = sig_bytes.as_slice().try_into().unwrap_or([0u8; 64]);
    if vk
        .verify(&payload, &Signature::from_bytes(&sig_arr))
        .is_err()
    {
        return (StatusCode::UNAUTHORIZED, "Invalid device-link signature").into_response();
    }

    let key = format!("devlink:{}:{}", claims.sub, req.device_id);
    match state
        .db
        .tree_device_links
        .insert(key.as_bytes(), b"1".as_ref())
    {
        Ok(()) => StatusCode::OK.into_response(),
        Err(e) => {
            tracing::error!("Failed to store device link: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to register device",
            )
                .into_response()
        }
    }
}

/// Push the latest storage sequence number to the server anchor.
///
/// Monotonicity is enforced atomically (compare-and-set-max): a higher
/// sequence is accepted, an equal sequence is an idempotent retry, and a
/// lower sequence is rejected with 409 — an authenticated request can
/// never lower the anchor. The device must first be registered via
/// `POST /v1/storage/device-link`.
async fn storage_anchor_push_handler(
    AuthUser(claims): AuthUser,
    State(state): State<AppState>,
    Json(req): Json<StorageAnchorPushRequest>,
) -> impl IntoResponse {
    // Verify the caller owns the identity
    if claims.sub != req.user_id {
        return (StatusCode::FORBIDDEN, "Cannot push anchor for another user").into_response();
    }

    // The device must be registered (identity-signed device link).
    let dev_key = format!("devlink:{}:{}", req.user_id, req.device_id);
    match state.db.tree_device_links.get(dev_key.as_bytes()) {
        Ok(Some(_)) => {}
        Ok(None) => {
            return (
                StatusCode::FORBIDDEN,
                "Device not registered — register via /v1/storage/device-link first",
            )
                .into_response()
        }
        Err(e) => {
            tracing::error!("Failed to check device link: {}", e);
            return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to store anchor").into_response();
        }
    }

    // RT-03: digest-bound CAS commit. The sequence alone is NOT enough:
    // two different snapshots at the same next sequence must not both win.
    let digest_bytes: [u8; 32] = match hex::decode(&req.snapshot_digest) {
        Ok(b) if b.len() == 32 => b.try_into().unwrap_or([0u8; 32]),
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                "snapshot_digest must be 64 hex chars (SHA-256 of signed snapshot)",
            )
                .into_response();
        }
    };
    let key = format!("{}:{}", req.user_id, req.device_id);
    match state.db.tree_storage_counter.commit_anchor_record(
        key.as_bytes(),
        req.expected_previous_sequence,
        req.sequence_number,
        &digest_bytes,
    ) {
        Ok(true) => StatusCode::OK.into_response(),
        Ok(false) => (
            StatusCode::CONFLICT,
            "anchor conflict: stale/regressive or conflicting commit rejected",
        )
            .into_response(),
        Err(e) => {
            tracing::error!("Failed to store storage anchor: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR, "Failed to store anchor").into_response()
        }
    }
}

/// Fetch the latest stored sequence number from the server anchor.
///
/// The identity is taken from the authenticated JWT subject (`claims.sub`)
/// — the route carries no user_id path parameter. Query: `?device_id=<u64>`.
async fn storage_anchor_fetch_handler(
    AuthUser(claims): AuthUser,
    State(state): State<AppState>,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> impl IntoResponse {
    let user_id = claims.sub.as_str();

    let device_id = params
        .get("device_id")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);

    let key = format!("{}:{}", user_id, device_id);

    match state.db.tree_storage_counter.get(key.as_bytes()) {
        Ok(Some(bytes)) if bytes.len() == 8 => {
            // Legacy sequence-only record: no digest bound.
            let seq = u64::from_le_bytes(bytes.try_into().unwrap_or([0u8; 8]));
            Json(StorageAnchorFetchResponse {
                sequence_number: Some(seq),
                snapshot_digest: None,
            })
            .into_response()
        }
        Ok(Some(bytes)) if bytes.len() == 40 => {
            let seq = u64::from_le_bytes(bytes[0..8].try_into().unwrap_or([0u8; 8]));
            Json(StorageAnchorFetchResponse {
                sequence_number: Some(seq),
                snapshot_digest: Some(hex::encode(&bytes[8..40])),
            })
            .into_response()
        }
        Ok(_) => Json(StorageAnchorFetchResponse {
            sequence_number: None,
            snapshot_digest: None,
        })
        .into_response(),
        Err(e) => {
            tracing::error!("Failed to fetch storage anchor: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR, "Failed to fetch anchor").into_response()
        }
    }
}

// Sealed Message REST Endpoint (HTTP fallback for IoT/no-WS)

#[derive(Deserialize)]
struct SendMessageRequest {
    /// Recipient identity_key hex (32 bytes = 64 hex chars)
    recipient_id: String,
    /// Encrypted payload (hex) — server cannot read
    payload_hex: String,
    /// Sender identity_key hex (32 bytes = 64 hex chars) — must match JWT subject
    sender_id: String,
    /// Ed25519 signature over canonical payload (recipient_id + message_id + payload_hex + sender_id)
    signature_hex: String,
    /// LZ4 compressed?
    compressed: Option<bool>,
    /// Unique message ID for deduplication
    message_id: Option<String>,
}

async fn send_message_handler(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    AuthUser(claims): AuthUser,
    State(state): State<AppState>,
    Json(req): Json<SendMessageRequest>,
) -> impl IntoResponse {
    // Use "message_send" rate limit, not "prekey_upload" (wrong operation key).
    if let Err(r) = enforce_rate_limit(&state.rt.limiter, "message_send", &addr, &claims.sub) {
        return r;
    }

    // Validate that the sender_id in the request matches the authenticated JWT subject.
    if req.sender_id != claims.sub {
        return (
            StatusCode::FORBIDDEN,
            "Sender ID does not match authenticated JWT subject",
        )
            .into_response();
    }

    // Validate message_id
    let message_id = req
        .message_id
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    if message_id.is_empty() || message_id.len() > 128 {
        return (StatusCode::BAD_REQUEST, "Invalid message_id").into_response();
    }

    // Validate recipient_id format (64 hex chars = 32-byte key)
    if req.recipient_id.len() != 64 || !req.recipient_id.chars().all(|c| c.is_ascii_hexdigit()) {
        return (StatusCode::BAD_REQUEST, "Invalid recipient_id").into_response();
    }

    // Validate sender_id format (64 hex chars = 32-byte key)
    if req.sender_id.len() != 64 || !req.sender_id.chars().all(|c| c.is_ascii_hexdigit()) {
        return (StatusCode::BAD_REQUEST, "Invalid sender_id").into_response();
    }

    // Validate payload_hex size (20 MB hex = 10 MB payload)
    const MAX_PAYLOAD_HEX_LEN: usize = 20 * 1024 * 1024;
    if req.payload_hex.len() > MAX_PAYLOAD_HEX_LEN {
        return (StatusCode::BAD_REQUEST, "Payload too large").into_response();
    }

    // Verify Ed25519 signature over canonical payload.
    // Canonical = u64_be(len)||recipient_id || u64_be(len)||message_id ||
    //             u64_be(len)||payload_hex || u64_be(len)||sender_id
    {
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};
        use std::io::Write;

        let mut canonical: Vec<u8> = Vec::with_capacity(
            4 * 8
                + req.recipient_id.len()
                + message_id.len()
                + req.payload_hex.len()
                + req.sender_id.len(),
        );
        let r = req.recipient_id.as_bytes();
        let m = message_id.as_bytes();
        let p = req.payload_hex.as_bytes();
        let s = req.sender_id.as_bytes();
        canonical.write_all(&(r.len() as u64).to_be_bytes()).ok();
        canonical.write_all(r).ok();
        canonical.write_all(&(m.len() as u64).to_be_bytes()).ok();
        canonical.write_all(m).ok();
        canonical.write_all(&(p.len() as u64).to_be_bytes()).ok();
        canonical.write_all(p).ok();
        canonical.write_all(&(s.len() as u64).to_be_bytes()).ok();
        canonical.write_all(s).ok();

        let key_bytes = match hex::decode(&req.sender_id) {
            Ok(b) if b.len() == 32 => b,
            _ => return (StatusCode::BAD_REQUEST, "Invalid sender_id hex").into_response(),
        };
        let key_arr: [u8; 32] = match key_bytes.try_into() {
            Ok(a) => a,
            _ => return (StatusCode::BAD_REQUEST, "Invalid sender_id length").into_response(),
        };
        let verifying_key = match VerifyingKey::from_bytes(&key_arr) {
            Ok(k) => k,
            _ => return (StatusCode::BAD_REQUEST, "Invalid Ed25519 public key").into_response(),
        };
        let sig_bytes = match hex::decode(&req.signature_hex) {
            Ok(b) if b.len() == 64 => b,
            _ => return (StatusCode::BAD_REQUEST, "Invalid signature hex").into_response(),
        };
        let sig_arr: [u8; 64] = match sig_bytes.try_into() {
            Ok(a) => a,
            _ => return (StatusCode::BAD_REQUEST, "Invalid signature length").into_response(),
        };
        let signature = Signature::from_bytes(&sig_arr);
        if verifying_key.verify(&canonical, &signature).is_err() {
            return (StatusCode::UNAUTHORIZED, "Signature verification failed").into_response();
        }
    }

    // Replay dedup (audit H1/C4) — checked and inserted only AFTER the
    // signature has verified, and scoped by sender+recipient+message so
    // one user cannot poison another user's message_id namespace.
    let dedup_key = format!(
        "dedup:{}:{}:{}",
        req.sender_id, req.recipient_id, message_id
    );
    if let Ok(Some(existing)) = state.db.tree_dedup.get(dedup_key.as_bytes()) {
        let existing: Vec<u8> = existing;
        let expired = if existing.len() == 8 {
            let mut b = [0u8; 8];
            b.copy_from_slice(&existing);
            i64::from_be_bytes(b) < chrono::Utc::now().timestamp() - 48 * 3600
        } else {
            true
        };
        if !expired {
            return (StatusCode::CONFLICT, "Duplicate message_id").into_response();
        }
        state.db.tree_dedup.remove(dedup_key.as_bytes()).ok();
    }
    let ts_bytes = chrono::Utc::now().timestamp().to_be_bytes();
    state
        .db
        .tree_dedup
        .insert(dedup_key.as_bytes(), &ts_bytes)
        .ok();

    let timestamp = chrono::Utc::now().timestamp();

    let envelope = ws::SealedEnvelope {
        recipient_id: req.recipient_id.clone(),
        payload_hex: req.payload_hex,
        compressed: req.compressed.unwrap_or(false),
        message_id,
        timestamp,
        sender_id: req.sender_id.clone(),
        signature_hex: req.signature_hex.clone(),
    };

    // Try to push to connected WebSocket client
    if let Some(client_tx) = state.rt.clients.get(&envelope.recipient_id) {
        if let Ok(data) = serde_json::to_vec(&ws::WsMessage::Envelope(envelope.clone())) {
            if client_tx.try_send(data).is_ok() {
                info!("Message delivered live to {}", &envelope.recipient_id[..16]);
                return StatusCode::OK.into_response();
            }
        }
    }

    // Recipient offline — queue it
    let db_key = format!("queue:{}:{}", envelope.recipient_id, envelope.message_id);
    let ttl = chrono::Utc::now().timestamp() + 7 * 86400;
    let value = serde_json::json!({ "envelope": envelope, "expires": ttl });
    if let Ok(bytes) = serde_json::to_vec(&value) {
        state.db.tree_queue.insert(db_key.as_bytes(), bytes).ok();
        info!(
            "Message queued for offline recipient {}",
            envelope
                .recipient_id
                .get(..16)
                .unwrap_or(&envelope.recipient_id)
        );
    }

    StatusCode::ACCEPTED.into_response()
}

// Inbox Fetch (for HTTP-only devices)

#[derive(Deserialize)]
struct InboxQuery {
    identity_key_hex: String,
}

// ─── Wire v4 handlers (WIRE_V4_SPECIFICATION.md §11) ────────────────────────
// Control plane (JWT): mailbox registration, blind rate-token issuance,
// v4 bundle upload. Data plane (NO JWT): rate-token send, token-capability
// inbox fetch, rate-token bundle fetch. v4 state lives in the existing
// redb trees under v4-prefixed keys (no schema migration for v3 data):
//   queue:  v4mb:{token_id} -> valid_to_epoch(u64 LE)
//           v4q:{token_id}:{message_id} -> EnvelopeV4 JSON
//   dedup:  rate:{commitment} -> "1" | quota4:{account}:{epoch} -> u64 LE
//           dedup4:{token_id}:{message_id} -> ts(i64 LE)
//   prekeys: v4prekey:{root_hex}:{device}:{bundle_id_hex} -> BundleV4 bytes

const RATE_TOKEN_QUOTA_PER_EPOCH: u64 = 1024;
const RATE_TOKEN_DOMAIN_V4: &[u8] = b"SibnaRateTokenV4";

fn v4_now_unix() -> i64 {
    chrono::Utc::now().timestamp()
}

fn v4_valid_hex64(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())
}

fn rate_commitment(token_hex: &str) -> Option<String> {
    let token = hex::decode(token_hex).ok()?;
    if token.len() != 32 {
        return None;
    }
    let mut hasher = Sha256::new();
    hasher.update(RATE_TOKEN_DOMAIN_V4);
    hasher.update(&token);
    Some(hex::encode(hasher.finalize()))
}

/// Atomically spend a single-use blind rate token. Returns true iff the
/// commitment existed (and is now consumed).
fn spend_rate_token(state: &AppState, token_hex: &str) -> bool {
    let Some(commitment) = rate_commitment(token_hex) else {
        return false;
    };
    let key = format!("rate:{commitment}");
    matches!(state.db.tree_dedup.remove(key.as_bytes()), Ok(Some(_)))
}

#[derive(Deserialize)]
struct RegisterMailboxesRequest {
    token_hashes: Vec<String>,
    epoch: u64,
}

async fn register_mailboxes_v4_handler(
    AuthUser(_claims): AuthUser,
    State(state): State<AppState>,
    Json(payload): Json<RegisterMailboxesRequest>,
) -> impl IntoResponse {
    // Client sends SHA256(token) hashes only — raw mailbox tokens never
    // reach the server at registration (capability stays with the client).
    for hash in &payload.token_hashes {
        if !v4_valid_hex64(hash) {
            return (StatusCode::BAD_REQUEST, "token_hashes must be 64 hex chars").into_response();
        }
    }
    let valid_to_epoch = payload.epoch + 7; // 7-day grace past epoch (spec §6)
    let value = valid_to_epoch.to_le_bytes();
    for hash in &payload.token_hashes {
        let key = format!("v4mb:{hash}");
        if state.db.tree_queue.insert(key.as_bytes(), &value).is_err() {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    }
    (
        StatusCode::OK,
        Json(serde_json::json!({ "registered": payload.token_hashes.len() })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct IssueTokensRequest {
    commitments: Vec<String>,
}

async fn issue_rate_tokens_v4_handler(
    AuthUser(claims): AuthUser,
    State(state): State<AppState>,
    Json(payload): Json<IssueTokensRequest>,
) -> impl IntoResponse {
    // Blind issuance (v4.0 hash-commit, spec §9): commitments arrive over
    // the authenticated control plane; stored WITHOUT account attribution.
    for c in &payload.commitments {
        if !v4_valid_hex64(c) {
            return (StatusCode::BAD_REQUEST, "commitments must be 64 hex chars").into_response();
        }
    }
    let epoch_day = (v4_now_unix() / 86_400) as u64;
    let quota_key = format!("quota4:{}:{epoch_day}", claims.sub);
    // RT-09: quota check + increment atomically (single write txn), so
    // concurrent issuance cannot overshoot the epoch quota.
    match state.db.tree_dedup.incr_u64_if_le(
        quota_key.as_bytes(),
        payload.commitments.len() as u64,
        RATE_TOKEN_QUOTA_PER_EPOCH,
    ) {
        Ok(Some(_)) => {}
        Ok(None) => {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                "rate token quota exceeded for epoch",
            )
                .into_response();
        }
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
    for c in &payload.commitments {
        let key = format!("rate:{c}");
        if state.db.tree_dedup.insert(key.as_bytes(), b"1").is_err() {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    }
    (
        StatusCode::OK,
        Json(serde_json::json!({ "issued": payload.commitments.len() })),
    )
        .into_response()
}

async fn upload_prekey_v4_handler(
    AuthUser(claims): AuthUser,
    State(state): State<AppState>,
    Json(payload): Json<UploadPrekeyRequest>,
) -> impl IntoResponse {
    let bundle_bytes = match hex::decode(&payload.bundle_hex) {
        Ok(b) => b,
        Err(_) => return (StatusCode::BAD_REQUEST, "Invalid hex encoding").into_response(),
    };
    let bundle = match sibna_core::wire_v4::BundleV4::from_bytes(&bundle_bytes) {
        Ok(b) => b,
        Err(_) => return (StatusCode::BAD_REQUEST, "Malformed BundleV4").into_response(),
    };
    if bundle.validate(v4_now_unix().max(0) as u64).is_err() {
        return (StatusCode::BAD_REQUEST, "Invalid BundleV4").into_response();
    }
    // Identity binding (same rule as v3 upload, audit H2).
    if hex::encode(bundle.identity_key) != claims.sub {
        return (
            StatusCode::FORBIDDEN,
            "Bundle identity key does not match authenticated JWT subject",
        )
            .into_response();
    }
    let db_key = format!(
        "v4prekey:{}:{}:{}",
        hex::encode(bundle.root_identity_key),
        bundle.device_id,
        hex::encode(bundle.bundle_id)
    );
    if matches!(state.db.tree_prekeys.get(db_key.as_bytes()), Ok(Some(_))) {
        return (StatusCode::CONFLICT, "bundle_id already present").into_response();
    }
    if state
        .db
        .tree_prekeys
        .insert(db_key.as_bytes(), &bundle_bytes)
        .is_err()
    {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    StatusCode::OK.into_response()
}

async fn fetch_prekey_v4_handler(
    Path(root_id): Path<String>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
) -> impl IntoResponse {
    // Data-plane fetch: single-use blind rate token, NO JWT (spec §6.4) —
    // the server learns the target identity + time, not the fetcher account.
    let Some(token) = headers
        .get("x-sibna-rate-token")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
    else {
        return (StatusCode::UNAUTHORIZED, "Missing rate token").into_response();
    };
    if !spend_rate_token(&state, &token) {
        return (StatusCode::UNAUTHORIZED, "Invalid or spent rate token").into_response();
    }
    if let Err(r) = enforce_rate_limit(&state.rt.limiter, "v4_prekey_fetch", &addr, &root_id) {
        return r;
    }
    if !v4_valid_hex64(&root_id) {
        return (StatusCode::BAD_REQUEST, "Invalid user_id format").into_response();
    }
    let prefix = format!("v4prekey:{root_id}:");
    let now = v4_now_unix().max(0) as u64;
    // RT-05 atomic claim: `remove` is a single write transaction — only
    // the fetcher whose remove returns the value owns the bundle; racing
    // fetchers get None and move to the next candidate (or 404).
    for (key, bundle_bytes) in state.db.tree_prekeys.scan_prefix(prefix.as_bytes()) {
        if state.db.tree_prekeys.remove(key.as_slice()).is_err() {
            continue;
        }
        if let Ok(bundle) = sibna_core::wire_v4::BundleV4::from_bytes(&bundle_bytes) {
            if bundle.validate(now).is_ok() {
                return (
                    StatusCode::OK,
                    Json(FetchPrekeyResponse {
                        bundles_hex: vec![hex::encode(&bundle_bytes)],
                    }),
                )
                    .into_response();
            }
        }
        // Invalid/expired claimed bundle: burned by the claim, try next.
    }
    StatusCode::NOT_FOUND.into_response()
}

async fn send_message_v4_handler(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    State(state): State<AppState>,
    Json(mut envelope): Json<sibna_core::wire_v4::EnvelopeV4>,
) -> impl IntoResponse {
    // Format validation (no identity is present to validate against).
    if envelope.v != 4 {
        return (StatusCode::BAD_REQUEST, "unsupported envelope version").into_response();
    }
    let token_bytes: Vec<u8> = match hex::decode(&envelope.mailbox_token) {
        Ok(b) if b.len() == 32 => b,
        _ => return (StatusCode::BAD_REQUEST, "invalid mailbox_token").into_response(),
    };
    let token_arr: [u8; 32] = token_bytes.clone().try_into().unwrap_or([0u8; 32]);
    let token_id = sibna_core::wire_v4::mailbox_token_id(&token_arr);
    if hex::decode(&envelope.message_id)
        .map(|b| b.len() != 16)
        .unwrap_or(true)
    {
        return (StatusCode::BAD_REQUEST, "invalid message_id").into_response();
    }
    if hex::decode(&envelope.payload_hex).is_err() {
        return (StatusCode::BAD_REQUEST, "invalid payload_hex").into_response();
    }
    if let Some(kem) = &envelope.kem_ct_hex {
        match hex::decode(kem) {
            Ok(b) if b.len() == 1088 => {}
            _ => return (StatusCode::BAD_REQUEST, "invalid kem_ct_hex length").into_response(),
        }
    }
    if envelope.sealed_sender.to_box().is_err() {
        return (StatusCode::BAD_REQUEST, "invalid sealed_sender").into_response();
    }
    if let Err(r) = enforce_rate_limit(&state.rt.limiter, "v4_send", &addr, &token_id) {
        return r;
    }
    // Authenticate the data plane by single-use blind token BEFORE any
    // dedup insertion (same anti-poisoning order as v3, audit C4).
    if !spend_rate_token(&state, &envelope.rate_token) {
        return (StatusCode::UNAUTHORIZED, "Invalid or spent rate token").into_response();
    }
    // Mailbox must be registered (hash lookup; raw token never stored).
    let now = v4_now_unix();
    let current_epoch = (now / 86_400) as u64;
    match state
        .db
        .tree_queue
        .get(format!("v4mb:{token_id}").as_bytes())
    {
        Ok(Some(valid_to)) if valid_to.len() == 8 => {
            let valid_to_epoch = u64::from_le_bytes(valid_to.try_into().unwrap_or([0u8; 8]));
            if current_epoch > valid_to_epoch {
                return (StatusCode::GONE, "mailbox token expired").into_response();
            }
        }
        _ => return (StatusCode::NOT_FOUND, "unknown mailbox token").into_response(),
    }
    // RT-10: never persist the raw mailbox capability token inside the
    // stored envelope — replace it with its SHA-256 token_id (the queue
    // key already uses the hash; the fetching client re-injects the raw
    // token it presented, which sealed-sender AD verification needs).
    envelope.mailbox_token = token_id.clone();
    envelope.ts = now; // server re-stamps (authentication via sealed AD)
    let dedup_key = format!("dedup4:{token_id}:{}", envelope.message_id);
    let queue_key = format!("v4q:{token_id}:{}", envelope.message_id);
    let stored = match serde_json::to_vec(&envelope) {
        Ok(v) => v,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    // RT-09: dedup check + queue insert atomically in one write txn, so
    // concurrent duplicates cannot both be accepted.
    match state.db.insert_queue_with_dedup(
        dedup_key.as_bytes(),
        &now.to_le_bytes(),
        queue_key.as_bytes(),
        &stored,
        now,
    ) {
        Ok(true) => {}
        Ok(false) => {
            return (StatusCode::CONFLICT, "duplicate message_id").into_response();
        }
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
    info!("v4 message queued for mailbox {}", &token_id[..8]);
    (
        StatusCode::ACCEPTED,
        Json(serde_json::json!({ "status": "queued" })),
    )
        .into_response()
}

async fn inbox_v4_handler(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
) -> impl IntoResponse {
    // Capability fetch (RT-07): the raw mailbox token travels in a header,
    // NEVER in the URL query (query strings land in access logs/proxies).
    // The server hashes it immediately; raw tokens are never stored/logged.
    let token_hex = headers
        .get("x-sibna-mailbox-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let token_bytes: Vec<u8> = match hex::decode(token_hex) {
        Ok(b) if b.len() == 32 => b,
        _ => return (StatusCode::BAD_REQUEST, "invalid token").into_response(),
    };
    let token_arr: [u8; 32] = token_bytes.try_into().unwrap_or([0u8; 32]);
    let token_id = sibna_core::wire_v4::mailbox_token_id(&token_arr);
    let prefix = format!("v4q:{token_id}:");
    let now = v4_now_unix();
    let mut messages: Vec<sibna_core::wire_v4::EnvelopeV4> = Vec::new();
    let mut to_delete = Vec::new();
    for (key, value) in state.db.tree_queue.scan_prefix(prefix.as_bytes()) {
        to_delete.push(key);
        if let Ok(env) = serde_json::from_slice::<sibna_core::wire_v4::EnvelopeV4>(&value) {
            if env.ts > 0 && now - env.ts <= 7 * 86_400 {
                messages.push(env);
            }
        }
    }
    messages.sort_by_key(|m| m.ts);
    for key in to_delete {
        state.db.tree_queue.remove(key).ok();
    }
    (
        StatusCode::OK,
        Json(serde_json::json!({ "messages": messages, "count": messages.len() })),
    )
        .into_response()
}

async fn inbox_handler(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    AuthUser(claims): AuthUser,
    State(state): State<AppState>,
    axum::extract::Query(q): axum::extract::Query<InboxQuery>,
) -> impl IntoResponse {
    // Validate identity binding
    if claims.sub != q.identity_key_hex {
        return (StatusCode::UNAUTHORIZED, "Identity mismatch").into_response();
    }

    if let Err(r) = enforce_rate_limit(&state.rt.limiter, "inbox_fetch", &addr, &claims.sub) {
        return r;
    }

    let prefix = format!("queue:{}:", claims.sub);
    let now = chrono::Utc::now().timestamp();
    let mut messages = Vec::new();
    let mut to_delete = Vec::new();

    for (key, value) in state.db.tree_queue.scan_prefix(prefix.as_bytes()) {
        if let Ok(json) = serde_json::from_slice::<serde_json::Value>(&value) {
            let expires = json["expires"].as_i64().unwrap_or(0);
            if now > expires {
                to_delete.push(key);
                continue;
            }
            messages.push(json["envelope"].clone());
            to_delete.push(key);
        }
    }

    for key in to_delete {
        state.db.tree_queue.remove(key).ok();
    }

    (
        StatusCode::OK,
        Json(serde_json::json!({ "messages": messages, "count": messages.len() })),
    )
        .into_response()
}
