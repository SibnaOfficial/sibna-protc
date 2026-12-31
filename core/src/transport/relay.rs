// ════════════════════════════════════════════════════════════════════════════
// FILE: core/src/transport/relay.rs - SECURITY HARDENED
// ════════════════════════════════════════════════════════════════════════════

//! Relay Transport — SOCKS5/Tor Anonymity v3.0.2 - SECURITY HARDENED
//!
//! The `RelayClient` connects to a Sibna Server via HTTP and WebSocket.
//! When a proxy is configured, all HTTP traffic is tunneled through SOCKS5.
//!
//!
//! - FIX #1: No information leakage in InternalErrorDetailed (relay.rs line 32)
//! - FIX #2: No proxy error details exposed (relay.rs line 32)
//! - FIX #3: No HTTP client build error details exposed (relay.rs line 38)
//! - FIX #4: No network error details exposed (relay.rs lines 54, 74, 79)

use crate::error::ProtocolError;
use crate::ProtocolResult;
use reqwest::{Client, Proxy};
use tracing::{debug, info, warn};
use url::Url;

/// Sibna Relay Client with optional SOCKS5 proxy support.
pub struct RelayClient {
    server_url: Url,
    http_client: Client,
    /// Optional JWT bearer token attached to authenticated relay requests
    /// (cover traffic, prekey operations, envelope sends). Behind a lock so
    /// `authenticate()` can refresh it on a shared `Arc<RelayClient>`.
    auth_token: std::sync::RwLock<Option<String>>,
}

impl RelayClient {
    /// Create a new `RelayClient`.
    ///
    /// If `proxy_url_str` is provided (e.g. `"socks5://127.0.0.1:9050"` for Tor),
    /// all HTTP traffic from this client is tunneled through the proxy.
    ///
    /// # Security
    /// - FIX #1, #2: Proxy errors don't leak details
    /// - FIX #3: HTTP client construction errors don't leak details
    pub fn new(server_url_str: &str, proxy_url_str: Option<&str>) -> ProtocolResult<Self> {
        let server_url = Url::parse(server_url_str).map_err(|_| ProtocolError::InvalidMessage)?;

        let mut builder = Client::builder();

        if let Some(proxy_str) = proxy_url_str {
            info!("RelayClient: routing via proxy");
            // FIX #1: Don't expose proxy configuration errors
            let proxy = Proxy::all(proxy_str).map_err(|e| {
                warn!("RELAY_SECURITY: Proxy configuration failed");
                debug!("Proxy error details: {}", e);
                ProtocolError::InternalError // ← NO details exposed
            })?;
            builder = builder.proxy(proxy);
        }

        // FIX #3: Don't expose HTTP client build errors
        let http_client = builder.build().map_err(|e| {
            warn!("RELAY_SECURITY: HTTP client build failed");
            debug!("Client build error: {}", e);
            ProtocolError::InternalError // ← NO details exposed
        })?;

        Ok(Self {
            server_url,
            http_client,
            auth_token: std::sync::RwLock::new(None),
        })
    }

    /// Set the JWT bearer token attached to authenticated relay requests.
    pub fn set_auth_token(&self, token: impl Into<String>) {
        if let Ok(mut guard) = self.auth_token.write() {
            *guard = Some(token.into());
        }
    }

    /// Whether a JWT is currently stored.
    pub fn has_auth_token(&self) -> bool {
        matches!(self.auth_token.read(), Ok(g) if g.is_some())
    }

    fn with_auth(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        match self.auth_token.read() {
            Ok(guard) => match guard.as_ref() {
                Some(token) => req.header("Authorization", format!("Bearer {}", token)),
                None => req,
            },
            Err(_) => req,
        }
    }

    /// Authenticate against the relay via Ed25519 challenge-response and
    /// store the issued JWT for subsequent requests.
    ///
    /// Signs the domain-separated payload
    /// `b"SibnaAuthChallenge_v1\x00" || challenge_bytes` — identical to the
    /// server (`server/src/auth.rs`) and the Python SDK.
    pub async fn authenticate(
        &self,
        identity: &crate::keystore::IdentityKeyPair,
    ) -> ProtocolResult<()> {
        let identity_hex = hex::encode(identity.ed25519_public);
        let challenge_url = self
            .server_url
            .join("/v1/auth/challenge")
            .map_err(|_| ProtocolError::InvalidMessage)?;
        let res = self
            .http_client
            .post(challenge_url)
            .json(&serde_json::json!({"identity_key_hex": identity_hex}))
            .send()
            .await
            .map_err(|_| ProtocolError::InternalError)?;
        if !res.status().is_success() {
            return Err(ProtocolError::HandshakeFailed);
        }
        let chall: serde_json::Value = res
            .json()
            .await
            .map_err(|_| ProtocolError::InternalError)?;
        let challenge_hex = chall["challenge_hex"]
            .as_str()
            .ok_or(ProtocolError::InvalidMessage)?
            .to_string();
        let challenge_bytes =
            hex::decode(&challenge_hex).map_err(|_| ProtocolError::InvalidMessage)?;
        let mut signed_payload = b"SibnaAuthChallenge_v1\x00".to_vec();
        signed_payload.extend_from_slice(&challenge_bytes);
        let signature = identity.sign(&signed_payload)?;
        let prove_url = self
            .server_url
            .join("/v1/auth/prove")
            .map_err(|_| ProtocolError::InvalidMessage)?;
        let res = self
            .http_client
            .post(prove_url)
            .json(&serde_json::json!({
                "identity_key_hex": identity_hex,
                "challenge_hex": challenge_hex,
                "signature_hex": hex::encode(signature),
            }))
            .send()
            .await
            .map_err(|_| ProtocolError::InternalError)?;
        if !res.status().is_success() {
            return Err(ProtocolError::HandshakeFailed);
        }
        let tok: serde_json::Value = res
            .json()
            .await
            .map_err(|_| ProtocolError::InternalError)?;
        let token = tok["token"]
            .as_str()
            .ok_or(ProtocolError::InvalidMessage)?
            .to_string();
        self.set_auth_token(token);
        Ok(())
    }

    /// Authenticate if no JWT is stored yet (idempotent helper for send paths).
    pub async fn ensure_authenticated(
        &self,
        identity: &crate::keystore::IdentityKeyPair,
    ) -> ProtocolResult<()> {
        if self.has_auth_token() {
            return Ok(());
        }
        self.authenticate(identity).await
    }

    /// Upload a prekey bundle to the relay server.
    ///
    /// # Security
    /// - FIX #4: Network errors don't leak details
    pub async fn upload_prekey_bundle(
        &self,
        identity_key_hex: &str,
        bundle_json: &str,
    ) -> ProtocolResult<()> {
        let url = self
            .server_url
            .join(&format!("/v1/prekeys/upload/{}", identity_key_hex))
            .map_err(|_| ProtocolError::InvalidMessage)?;

        let res = self
            .with_auth(self.http_client.post(url).body(bundle_json.to_string()))
            .send()
            .await
            .map_err(|e| {
                warn!("RELAY_SECURITY: Prekey upload failed");
                debug!("Upload error: {}", e);
                ProtocolError::InternalError // ← NO details exposed
            })?;

        if res.status().is_success() {
            info!("Prekey bundle uploaded");
            Ok(())
        } else {
            Err(ProtocolError::HandshakeFailed)
        }
    }

    /// Fetch a prekey bundle from the relay server.
    ///
    /// # Security
    /// - FIX #4: Network errors don't leak details
    pub async fn fetch_prekey_bundle(&self, identity_key_hex: &str) -> ProtocolResult<String> {
        let url = self
            .server_url
            .join(&format!("/v1/prekeys/{}", identity_key_hex))
            .map_err(|_| ProtocolError::InvalidMessage)?;

        let res = self
            .with_auth(self.http_client.get(url))
            .send()
            .await
            .map_err(|e| {
                warn!("RELAY_SECURITY: Prekey fetch failed");
                debug!("Fetch error: {}", e);
                ProtocolError::InternalError // ← NO details exposed
            })?;

        if res.status().is_success() {
            res.text().await.map_err(|e| {
                warn!("RELAY_SECURITY: Response parsing failed");
                debug!("Parse error: {}", e);
                ProtocolError::InternalError // ← NO details exposed
            })
        } else {
            Err(ProtocolError::HandshakeFailed)
        }
    }

    /// Returns the WebSocket URL for the relay endpoint.
    ///
    /// Use with any WebSocket client. The URL is derived from the server URL
    /// (http -> ws, https -> wss) and appended with `/ws`.
    pub fn websocket_url(&self, identity_key_hex: &str) -> ProtocolResult<String> {
        let mut ws_url = self.server_url.clone();
        let scheme = match ws_url.scheme() {
            "https" => "wss",
            _ => "ws",
        };
        ws_url
            .set_scheme(scheme)
            .map_err(|_| ProtocolError::InvalidMessage)?;
        ws_url.set_path(&format!("/ws/{}", identity_key_hex));
        Ok(ws_url.to_string())
    }

    /// Send a signed envelope to the relay server.
    ///
    /// # Security
    /// - FIX #4: Network errors don't leak details
    pub async fn send_envelope(&self, envelope_json: &str) -> ProtocolResult<()> {
        let url = self
            .server_url
            .join("/v1/messages/send")
            .map_err(|_| ProtocolError::InvalidMessage)?;

        let res = self
            .with_auth(
                self.http_client
                    .post(url)
                    .header("Content-Type", "application/json")
                    .body(envelope_json.to_string()),
            )
            .send()
            .await
            .map_err(|e| {
                warn!("RELAY_SECURITY: Envelope send failed");
                debug!("Send error: {}", e);
                ProtocolError::InternalError
            })?;

        if res.status().is_success() {
            debug!("RELAY_ENVELOPE_SENT: {} bytes", envelope_json.len());
            Ok(())
        } else {
            warn!(
                "RELAY_SECURITY: Envelope rejected with status {}",
                res.status()
            );
            Err(ProtocolError::HandshakeFailed)
        }
    }
}
