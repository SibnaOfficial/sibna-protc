//! Phase 1 / P-A: ports (traits) must be real, object-safe, and exercised
//! through trait objects — not merely declared.

use sibna_core::ports::{
    Clock, FixedClock, IdentityProvider, InMemoryStores, LoopbackTransport, PreKeyStore,
    RandomSource, SessionStore, SystemClock, SystemRandom, Transport,
};
use sibna_core::{Config, SecureContext};
use std::sync::Arc;

#[test]
fn identity_provider_signs_and_verifies_via_trait_object() {
    // No master password: CI's integration job builds without the argon2
    // feature, where password contexts fail closed by design (KeyDerivationFailed).
    let ctx = SecureContext::new(Config::default(), None).unwrap();
    let identity = ctx.generate_identity().unwrap();

    let provider: Arc<dyn IdentityProvider> = Arc::new(ctx);
    assert_eq!(provider.ed25519_public(), identity.ed25519_public);
    assert_eq!(provider.x25519_public(), identity.x25519_public);

    let sig = provider.sign(b"ports-test-message").unwrap();
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&provider.ed25519_public()).unwrap();
    let signature = ed25519_dalek::Signature::from_bytes(&sig);
    use ed25519_dalek::Verifier;
    assert!(vk.verify(b"ports-test-message", &signature).is_ok());
    assert!(vk.verify(b"tampered", &signature).is_err());
}

#[test]
fn in_memory_stores_roundtrip_through_trait_objects() {
    let stores = Arc::new(InMemoryStores::new());
    let sessions: Arc<dyn SessionStore> = stores.clone();
    let bundles: Arc<dyn PreKeyStore> = stores;

    assert!(sessions.load_session(b"peer-a").is_none());
    sessions.save_session(b"peer-a", b"state-bytes").unwrap();
    assert_eq!(sessions.load_session(b"peer-a").unwrap(), b"state-bytes");
    // Overwrite + delete semantics.
    sessions.save_session(b"peer-a", b"state-v2").unwrap();
    assert_eq!(sessions.load_session(b"peer-a").unwrap(), b"state-v2");
    assert!(sessions.delete_session(b"peer-a"));
    assert!(!sessions.delete_session(b"peer-a"));
    assert!(sessions.load_session(b"peer-a").is_none());

    bundles.save_bundle(b"user-b", b"bundle-bytes").unwrap();
    assert_eq!(bundles.load_bundle(b"user-b").unwrap(), b"bundle-bytes");
    assert!(bundles.delete_bundle(b"user-b"));
    assert!(bundles.load_bundle(b"user-b").is_none());
}

#[test]
fn loopback_transport_delivers_frames_both_ways() {
    let (a, b) = LoopbackTransport::pair();
    let a_side: Arc<dyn Transport> = Arc::new(a);
    let b_side: Arc<dyn Transport> = Arc::new(b);

    a_side.send_packet(b"hello-b").unwrap();
    assert_eq!(b_side.recv_packet().unwrap(), b"hello-b");

    b_side.send_packet(b"hello-a").unwrap();
    assert_eq!(a_side.recv_packet().unwrap(), b"hello-a");
}

#[test]
fn loopback_transport_fails_closed_when_peer_dropped() {
    let (a, b) = LoopbackTransport::pair();
    drop(b);
    assert!(matches!(
        a.recv_packet(),
        Err(sibna_core::error::ProtocolError::InvalidState)
    ));
    assert!(a.send_packet(b"x").is_err());
}

#[test]
fn clocks_and_random_source_behave() {
    let fixed: Arc<dyn Clock> = Arc::new(FixedClock(1_700_000_000));
    assert_eq!(fixed.now_unix_secs(), 1_700_000_000);

    let system = SystemClock;
    assert!(system.now_unix_secs() >= 1_700_000_000);

    let rng: Arc<dyn RandomSource> = Arc::new(SystemRandom);
    let mut buf1 = [0u8; 64];
    let mut buf2 = [0u8; 64];
    rng.fill_bytes(&mut buf1);
    rng.fill_bytes(&mut buf2);
    assert_ne!(buf1, [0u8; 64]);
    assert_ne!(buf1, buf2);
}
