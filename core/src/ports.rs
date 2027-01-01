//! Ports — injectable trait boundaries for the Rust core (Phase 1 / P-A).
//!
//! These traits are the "hook" surface of the core: identity, session/prekey
//! storage, randomness, time, and byte-frame transport are consumed through
//! them instead of concrete types, so embedders (and the Python facade's
//! design contracts) can substitute files, HSMs, in-memory fakes, or network
//! transports without forking the cryptography.
//!
//! Scope notes (honest P-A limits, verified in the P-A final review):
//! - Traits are synchronous and object-safe. Async/network transports adapt
//!   at the edge (e.g. the Python `sibna.adapters.RelayTransport`); the
//!   protocol/session cryptography itself never performs I/O.
//! - **Wiring status (per trait):** none of these traits is consumed inside
//!   `SecureContext` yet — it still uses its concrete KeyStore/SessionManager
//!   (v3 compatibility, no behavior change). `SecureContext` *implements*
//!   [`IdentityProvider`] (usable by embedders/tests via trait objects);
//!   [`SessionStore`]/[`PreKeyStore`] have real in-memory implementations
//!   exercised by tests but are not injected into `SecureContext`;
//!   [`RandomSource`]/[`Clock`] implementations exist but production paths
//!   still use `SecureRandom`/`SystemTime` directly; [`Transport`] is
//!   implemented by [`LoopbackTransport`] and tested, while the async
//!   `RelayClient` deliberately does not implement the sync trait.
//!   Treat these as extension points with implementations + tests, NOT as
//!   internally wired abstractions. Wiring follows concrete need (HSM
//!   signer, embedded profiles) per PHASE1_ARCHITECTURE §3.2.
//! - [`Transport`] replaces the former `transport::SecureTransport` trait
//!   (kept as a compatibility alias in `transport/mod.rs`). The old trait was
//!   defined but never used anywhere (Phase 0 audit); `LoopbackTransport`
//!   here is its first real implementation, exercised by tests.

use crate::error::{ProtocolError, ProtocolResult};
use std::collections::HashMap;
use std::sync::{mpsc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// Supplies a long-term identity: public keys plus Ed25519 signing.
/// Implementations backed by an HSM/KMS keep secret material non-exportable.
pub trait IdentityProvider: Send + Sync {
    fn ed25519_public(&self) -> [u8; 32];
    fn x25519_public(&self) -> [u8; 32];
    /// Sign `message` with the Ed25519 identity key (domain separation is the
    /// caller's responsibility, as elsewhere in the protocol).
    fn sign(&self, message: &[u8]) -> ProtocolResult<[u8; 64]>;
}

/// Persists opaque serialized session state keyed by peer identifier.
/// The store must treat values as secrets (they contain session keys);
/// production implementations should encrypt at rest.
pub trait SessionStore: Send + Sync {
    fn load_session(&self, peer: &[u8]) -> Option<Vec<u8>>;
    fn save_session(&self, peer: &[u8], state: &[u8]) -> ProtocolResult<()>;
    fn delete_session(&self, peer: &[u8]) -> bool;
}

/// Persists peer prekey bundles (public, signed data — integrity comes from
/// the bundle signatures, not from this store).
pub trait PreKeyStore: Send + Sync {
    fn save_bundle(&self, user: &[u8], bundle: &[u8]) -> ProtocolResult<()>;
    fn load_bundle(&self, user: &[u8]) -> Option<Vec<u8>>;
    fn delete_bundle(&self, user: &[u8]) -> bool;
}

/// Cryptographic randomness source (CSPRNG). Fail-closed implementations
/// must panic/abort rather than emit weak bytes on entropy failure; the
/// system implementation delegates to the OS-backed generator in
/// `crypto::random`, which does not silently fall back.
pub trait RandomSource: Send + Sync {
    fn fill_bytes(&self, buf: &mut [u8]);
}

/// Wall-clock time in Unix seconds (injectable for deterministic tests and
/// for the timestamp validation paths).
pub trait Clock: Send + Sync {
    fn now_unix_secs(&self) -> u64;
}

/// Byte-frame transport: the only I/O contract the protocol layer needs.
/// Transports make no ordering/reliability promises beyond delivering whole
/// frames; reliability semantics live in the session/server layers.
pub trait Transport: Send + Sync {
    fn send_packet(&self, data: &[u8]) -> ProtocolResult<()>;
    fn recv_packet(&self) -> ProtocolResult<Vec<u8>>;
}

// ─── Implementations ────────────────────────────────────────────────────────

impl IdentityProvider for crate::SecureContext {
    fn ed25519_public(&self) -> [u8; 32] {
        self.get_identity_public().unwrap_or([0u8; 32])
    }

    fn x25519_public(&self) -> [u8; 32] {
        match self.get_identity() {
            Ok(id) => id.x25519_public,
            Err(_) => [0u8; 32],
        }
    }

    fn sign(&self, message: &[u8]) -> ProtocolResult<[u8; 64]> {
        use ed25519_dalek::{Signer, SigningKey};
        let identity = self.get_identity()?;
        let seed = identity.ed25519_secret.ok_or(ProtocolError::InvalidState)?;
        let key = SigningKey::from_bytes(&seed);
        Ok(key.sign(message).to_bytes())
    }
}

/// OS-CSPRNG backed randomness.
pub struct SystemRandom;

impl RandomSource for SystemRandom {
    fn fill_bytes(&self, buf: &mut [u8]) {
        crate::crypto::random::random_bytes(buf);
    }
}

/// System wall clock.
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix_secs(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
}

/// Deterministic clock for tests.
pub struct FixedClock(pub u64);

impl Clock for FixedClock {
    fn now_unix_secs(&self) -> u64 {
        self.0
    }
}

/// In-memory byte store implementing both store traits. Suitable for tests
/// and ephemeral embedding; NOT a production persistence mechanism (values
/// are kept in plaintext RAM and lost on drop).
#[derive(Default)]
pub struct InMemoryStores {
    sessions: Mutex<HashMap<Vec<u8>, Vec<u8>>>,
    bundles: Mutex<HashMap<Vec<u8>, Vec<u8>>>,
}

impl InMemoryStores {
    pub fn new() -> Self {
        Self::default()
    }
}

impl SessionStore for InMemoryStores {
    fn load_session(&self, peer: &[u8]) -> Option<Vec<u8>> {
        self.sessions.lock().ok()?.get(peer).cloned()
    }
    fn save_session(&self, peer: &[u8], state: &[u8]) -> ProtocolResult<()> {
        let mut map = self
            .sessions
            .lock()
            .map_err(|_| ProtocolError::InternalError)?;
        map.insert(peer.to_vec(), state.to_vec());
        Ok(())
    }
    fn delete_session(&self, peer: &[u8]) -> bool {
        match self.sessions.lock() {
            Ok(mut map) => map.remove(peer).is_some(),
            Err(_) => false,
        }
    }
}

impl PreKeyStore for InMemoryStores {
    fn save_bundle(&self, user: &[u8], bundle: &[u8]) -> ProtocolResult<()> {
        let mut map = self
            .bundles
            .lock()
            .map_err(|_| ProtocolError::InternalError)?;
        map.insert(user.to_vec(), bundle.to_vec());
        Ok(())
    }
    fn load_bundle(&self, user: &[u8]) -> Option<Vec<u8>> {
        self.bundles.lock().ok()?.get(user).cloned()
    }
    fn delete_bundle(&self, user: &[u8]) -> bool {
        match self.bundles.lock() {
            Ok(mut map) => map.remove(user).is_some(),
            Err(_) => false,
        }
    }
}

/// In-process frame transport pair (test doubles / embedding). Two endpoints
/// created by [`LoopbackTransport::pair`] deliver whole frames to each other
/// in FIFO order; dropping the peer makes `recv_packet` fail closed.
pub struct LoopbackTransport {
    tx: Mutex<mpsc::Sender<Vec<u8>>>,
    rx: Mutex<mpsc::Receiver<Vec<u8>>>,
}

impl LoopbackTransport {
    pub fn pair() -> (Self, Self) {
        let (tx1, rx2) = mpsc::channel();
        let (tx2, rx1) = mpsc::channel();
        (
            Self {
                tx: Mutex::new(tx1),
                rx: Mutex::new(rx1),
            },
            Self {
                tx: Mutex::new(tx2),
                rx: Mutex::new(rx2),
            },
        )
    }
}

impl Transport for LoopbackTransport {
    fn send_packet(&self, data: &[u8]) -> ProtocolResult<()> {
        let tx = self.tx.lock().map_err(|_| ProtocolError::InternalError)?;
        tx.send(data.to_vec())
            .map_err(|_| ProtocolError::InvalidState)
    }

    fn recv_packet(&self) -> ProtocolResult<Vec<u8>> {
        let rx = self.rx.lock().map_err(|_| ProtocolError::InternalError)?;
        rx.recv().map_err(|_| ProtocolError::InvalidState)
    }
}
