//! Storage Anchor Tests - Verify ExternalAnchor is actually used
//!
//! These tests verify that the ExternalAnchor trait is properly integrated
//! into the save_context/load_context flow and that rollback detection works.

#![allow(warnings)]
use sibna_core::crypto::KeyGenerator;
use sibna_core::group::GroupManager;
use sibna_core::keystore::KeyStore;
use sibna_core::storage::{ExternalAnchor, SecureStorage};
use sibna_core::*;
use sibna_core::{Config, SessionManager};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use tempfile::tempdir;

/// Mock anchor that records calls
struct MockAnchor {
    pushed: AtomicU64,
    fetched: AtomicU64,
    anchor_value: RwLock<Option<u64>>,
}

impl MockAnchor {
    fn new() -> Self {
        Self {
            pushed: AtomicU64::new(0),
            fetched: AtomicU64::new(0),
            anchor_value: RwLock::new(None),
        }
    }

    fn get_pushed(&self) -> u64 {
        self.pushed.load(Ordering::SeqCst)
    }

    fn get_fetched(&self) -> u64 {
        self.fetched.load(Ordering::SeqCst)
    }
}

impl ExternalAnchor for MockAnchor {
    fn fetch_anchor(&self, _device_id: u64) -> sibna_core::ProtocolResult<Option<u64>> {
        self.fetched.fetch_add(1, Ordering::SeqCst);
        Ok(*self.anchor_value.read().unwrap())
    }

    fn push_anchor(&self, _device_id: u64, sequence_number: u64) -> sibna_core::ProtocolResult<()> {
        self.pushed.fetch_add(1, Ordering::SeqCst);
        *self.anchor_value.write().unwrap() = Some(sequence_number);
        Ok(())
    }

    fn is_available(&self) -> bool {
        true
    }
}

#[test]
fn test_external_anchor_push_on_save() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("test.db");

    let anchor = MockAnchor::new();
    let encryption_key = sibna_core::crypto::KeyGenerator::generate_key().unwrap();
    let salt = [0x42u8; 32];
    let keystore = KeyStore::new().unwrap();
    let sessions = SessionManager::new(Config::default()).unwrap();
    let groups = GroupManager::new(&encryption_key).unwrap();
    let device_id = [0x11u8; 16];

    // First save with seq=1
    let save_result = SecureStorage::save_context(
        &path,
        &encryption_key,
        &salt,
        &keystore,
        &sessions,
        &groups,
        1,
        device_id,
        Some(&anchor),
    );
    if let Err(e) = &save_result {
        eprintln!("Save error: {:?}", e);
    }
    save_result.unwrap();

    assert_eq!(
        anchor.get_pushed(),
        1,
        "Anchor push should be called on save"
    );
    assert_eq!(
        anchor.get_fetched(),
        0,
        "Anchor fetch should NOT be called on save"
    );
}

#[test]
fn test_external_anchor_fetch_on_load() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("test.db");

    let anchor = MockAnchor::new();
    let encryption_key = sibna_core::crypto::KeyGenerator::generate_key().unwrap();
    let salt = [0x42u8; 32];
    let keystore = KeyStore::new().unwrap();
    let sessions = SessionManager::new(Config::default()).unwrap();
    let groups = GroupManager::new(&encryption_key).unwrap();
    let device_id = [0x11u8; 16];

    // Save first
    let save_result = SecureStorage::save_context(
        &path,
        &encryption_key,
        &salt,
        &keystore,
        &sessions,
        &groups,
        1,
        device_id,
        Some(&anchor),
    );
    if let Err(e) = &save_result {
        eprintln!("Save error: {:?}", e);
    }
    save_result.unwrap();

    // Load - should fetch anchor
    let load_result = SecureStorage::load_context(&path, &encryption_key, Some(&anchor));
    if let Err(e) = &load_result {
        eprintln!("Load error: {:?}", e);
        eprintln!("Path exists: {}", path.exists());
        eprintln!(
            "Manifest exists: {}",
            path.with_extension("manifest").exists()
        );
        eprintln!(
            "Counter exists: {}",
            path.with_extension("counter").exists()
        );
        // Check manifest content
        let manifest_path = path.with_extension("manifest");
        if manifest_path.exists() {
            let bytes = std::fs::read(&manifest_path).unwrap();
            eprintln!("Manifest bytes: {} bytes", bytes.len());
        }
        // Check blob
        if path.exists() {
            let bytes = std::fs::read(&path).unwrap();
            eprintln!("Blob bytes: {} bytes", bytes.len());
            // Check magic
            if bytes.len() >= 8 {
                eprintln!("Magic: {:?}", &bytes[0..8]);
            }
            // Check salt
            if bytes.len() >= 40 {
                eprintln!("Salt: {:?}", &bytes[8..40]);
            }
        }
        // Check counter
        let counter_path = path.with_extension("counter");
        if counter_path.exists() {
            let counter_bytes = std::fs::read(&counter_path).unwrap();
            eprintln!("Counter bytes: {:?}", counter_bytes);
            let counter_val = u64::from_le_bytes(counter_bytes.try_into().unwrap_or([0u8; 8]));
            eprintln!("Counter value: {}", counter_val);
        }
    }
    let (_, _) = load_result.unwrap();

    assert_eq!(
        anchor.get_fetched(),
        1,
        "Anchor fetch should be called on load"
    );
    assert_eq!(anchor.get_pushed(), 1, "Anchor push was called on save");
}

#[test]
fn test_external_anchor_detects_rollback() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("test.db");

    let anchor = MockAnchor::new();
    let encryption_key = sibna_core::crypto::KeyGenerator::generate_key().unwrap();
    let salt = [0x42u8; 32];
    let keystore = KeyStore::new().unwrap();
    let sessions = SessionManager::new(Config::default()).unwrap();
    let groups = GroupManager::new(&encryption_key).unwrap();
    let device_id = [0x11u8; 16];

    // Save with seq=3
    SecureStorage::save_context(
        &path,
        &encryption_key,
        &salt,
        &keystore,
        &sessions,
        &groups,
        3,
        device_id,
        Some(&anchor),
    )
    .unwrap();

    // Anchor now has 3, counter has 3
    // Manually set counter to 5 (simulating external anchor was at 5)
    *anchor.anchor_value.write().unwrap() = Some(5);

    // Now load - payload has seq=3, anchor says 5
    // Should fail because 3 < 5 (rollback detected via external anchor)
    let result = SecureStorage::load_context(&path, &encryption_key, Some(&anchor));
    assert!(
        result.is_err(),
        "Should detect rollback via external anchor (3 < 5)"
    );

    // Also test local counter rollback detection
    // Save with seq=3 again (counter will be 3)
    SecureStorage::save_context(
        &path,
        &encryption_key,
        &salt,
        &keystore,
        &sessions,
        &groups,
        3,
        device_id,
        Some(&anchor),
    )
    .unwrap();

    // Forge a v2 counter claiming seq=5 with a zero MAC (attacker without
    // the encryption key cannot produce a valid counter HMAC).
    let counter_path = path.with_extension("counter");
    let mut forged = Vec::with_capacity(40);
    forged.extend_from_slice(&5u64.to_le_bytes());
    forged.extend_from_slice(&[0u8; 32]);
    std::fs::write(&counter_path, &forged).unwrap();

    // Now load - payload has seq=3; forged counter must be rejected on MAC.
    let result = SecureStorage::load_context(&path, &encryption_key, Some(&anchor));
    assert!(
        result.is_err(),
        "Should detect rollback via local counter (3 < 5)"
    );
}

#[test]
fn test_external_anchor_detects_server_rollback() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("test.db");

    let anchor = MockAnchor::new();
    let encryption_key = sibna_core::crypto::KeyGenerator::generate_key().unwrap();
    let salt = [0x42u8; 32];
    let keystore = KeyStore::new().unwrap();
    let sessions = SessionManager::new(Config::default()).unwrap();
    let groups = GroupManager::new(&encryption_key).unwrap();
    let device_id = [0x11u8; 16];

    // Save with seq=5
    SecureStorage::save_context(
        &path,
        &encryption_key,
        &salt,
        &keystore,
        &sessions,
        &groups,
        5,
        device_id,
        Some(&anchor),
    )
    .unwrap();

    // Now manually set anchor to a higher value (simulating server has newer state)
    *anchor.anchor_value.write().unwrap() = Some(10); // Server says seq=10

    // Load should fail because 5 <= 10
    let result = SecureStorage::load_context(&path, &encryption_key, Some(&anchor));
    assert!(
        result.is_err(),
        "Should detect rollback via external anchor (5 <= 10)"
    );
}

#[test]
fn test_no_anchor_works() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("test.db");

    let encryption_key = sibna_core::crypto::KeyGenerator::generate_key().unwrap();
    let salt = [0x42u8; 32];
    let keystore = KeyStore::new().unwrap();
    let sessions = SessionManager::new(Config::default()).unwrap();
    let groups = GroupManager::new(&encryption_key).unwrap();
    let device_id = [0x11u8; 16];

    // Save with NoAnchor (default)
    let result = SecureStorage::save_context(
        &path,
        &encryption_key,
        &salt,
        &keystore,
        &sessions,
        &groups,
        1,
        device_id,
        None,
    );
    if let Err(e) = &result {
        eprintln!("Save error: {:?}", e);
    }
    result.unwrap();

    // Load with NoAnchor
    let result = SecureStorage::load_context(&path, &encryption_key, None);
    if let Err(e) = &result {
        eprintln!("Load error: {:?}", e);
        eprintln!("Path exists: {}", path.exists());
        eprintln!(
            "Manifest exists: {}",
            path.with_extension("manifest").exists()
        );
        eprintln!(
            "Counter exists: {}",
            path.with_extension("counter").exists()
        );
        // Check manifest content
        let manifest_path = path.with_extension("manifest");
        if manifest_path.exists() {
            let bytes = std::fs::read(&manifest_path).unwrap();
            eprintln!("Manifest bytes: {} bytes", bytes.len());
        }
        // Check blob
        if path.exists() {
            let bytes = std::fs::read(&path).unwrap();
            eprintln!("Blob bytes: {} bytes", bytes.len());
            if bytes.len() >= 8 {
                eprintln!("Magic: {:?}", &bytes[0..8]);
            }
            // Check salt
            if bytes.len() >= 40 {
                eprintln!("Salt: {:?}", &bytes[8..40]);
            }
        }
        // Check counter
        let counter_path = path.with_extension("counter");
        if counter_path.exists() {
            let counter_bytes = std::fs::read(&counter_path).unwrap();
            eprintln!("Counter bytes: {:?}", counter_bytes);
            let counter_val = u64::from_le_bytes(counter_bytes.try_into().unwrap_or([0u8; 8]));
            eprintln!("Counter value: {}", counter_val);
        }
    }
    let (_, _) = result.unwrap();

    // Should work fine without anchor
}

#[test]
fn test_securecontext_save_load_uses_anchor() {
    // This tests that SecureContext::save_to_disk/load_from_disk
    // properly integrate with ExternalAnchor when provided
    use sibna_core::{Config, SecureContext};

    let dir = tempdir().unwrap();
    let path = dir.path().join("context.db");

    let ctx = SecureContext::new(Config::default(), Some(b"SecurePass1")).unwrap();
    ctx.generate_identity().unwrap();

    // Save with anchor
    let anchor = MockAnchor::new();
    let save_result = ctx.save_to_disk_with_anchor(&path, Some(&anchor));
    if let Err(e) = &save_result {
        eprintln!("Save error: {:?}", e);
    }
    save_result.unwrap();

    // Check anchor was called
    assert_eq!(anchor.get_pushed(), 1);

    // Load with anchor
    let load_result =
        SecureContext::load_from_disk_with_anchor(&path, b"SecurePass1", Some(&anchor));
    if let Err(e) = &load_result {
        eprintln!("Load error: {:?}", e);
        eprintln!("Path exists: {}", path.exists());
        eprintln!(
            "Manifest exists: {}",
            path.with_extension("manifest").exists()
        );
        eprintln!(
            "Counter exists: {}",
            path.with_extension("counter").exists()
        );
        if path.exists() {
            let bytes = std::fs::read(&path).unwrap();
            eprintln!("Blob bytes: {} bytes", bytes.len());
            if bytes.len() >= 8 {
                eprintln!("Magic: {:?}", &bytes[0..8]);
            }
            // Check salt
            if bytes.len() >= 40 {
                eprintln!("Salt: {:?}", &bytes[8..40]);
            }
        }
        // Check manifest
        let manifest_path = path.with_extension("manifest");
        if manifest_path.exists() {
            let bytes = std::fs::read(&manifest_path).unwrap();
            eprintln!("Manifest bytes: {} bytes", bytes.len());
        }
        // Check counter
        let counter_path = path.with_extension("counter");
        if counter_path.exists() {
            let counter_bytes = std::fs::read(&counter_path).unwrap();
            eprintln!("Counter bytes: {:?}", counter_bytes);
            let counter_val = u64::from_le_bytes(counter_bytes.try_into().unwrap_or([0u8; 8]));
            eprintln!("Counter value: {}", counter_val);
        }
    }
    let _loaded = load_result.unwrap();

    // Anchor fetch should be called
    assert_eq!(anchor.get_fetched(), 1);
}

/// Anchor that reports itself unavailable: configured-but-unavailable
/// must fail closed on both save and load (previously skipped silently).
struct UnavailableAnchor;

impl ExternalAnchor for UnavailableAnchor {
    fn fetch_anchor(&self, _device_id: u64) -> sibna_core::ProtocolResult<Option<u64>> {
        Ok(None)
    }
    fn push_anchor(
        &self,
        _device_id: u64,
        _sequence_number: u64,
    ) -> sibna_core::ProtocolResult<()> {
        Ok(())
    }
    fn is_available(&self) -> bool {
        false
    }
}

/// Anchor whose fetch/push always fail (fail-closed behaviour checks).
struct FailingAnchor;

impl ExternalAnchor for FailingAnchor {
    fn fetch_anchor(&self, _device_id: u64) -> sibna_core::ProtocolResult<Option<u64>> {
        Err(sibna_core::ProtocolError::StorageError)
    }
    fn push_anchor(
        &self,
        _device_id: u64,
        _sequence_number: u64,
    ) -> sibna_core::ProtocolResult<()> {
        Err(sibna_core::ProtocolError::StorageError)
    }
    fn is_available(&self) -> bool {
        true
    }
}

fn fresh_parts() -> (
    [u8; 32],
    [u8; 32],
    KeyStore,
    SessionManager,
    GroupManager,
    [u8; 16],
) {
    let encryption_key = sibna_core::crypto::KeyGenerator::generate_key().unwrap();
    let salt = [0x42u8; 32];
    let keystore = KeyStore::new().unwrap();
    let sessions = SessionManager::new(Config::default()).unwrap();
    let groups = GroupManager::new(&encryption_key).unwrap();
    let device_id = [0x11u8; 16];
    (*encryption_key, salt, keystore, sessions, groups, device_id)
}

fn save_seq(
    path: &std::path::Path,
    encryption_key: &[u8; 32],
    salt: &[u8; 32],
    keystore: &KeyStore,
    sessions: &SessionManager,
    groups: &GroupManager,
    seq: u64,
    device_id: [u8; 16],
) {
    SecureStorage::save_context(
        path,
        encryption_key,
        salt,
        keystore,
        sessions,
        groups,
        seq,
        device_id,
        None,
    )
    .unwrap();
}

#[test]
fn test_missing_counter_rejected() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("test.db");
    let (k, salt, ks, sm, gm, dev) = fresh_parts();
    save_seq(&path, &k, &salt, &ks, &sm, &gm, 1, dev);

    // Deleting the counter must fail closed (previously accepted).
    std::fs::remove_file(path.with_extension("counter")).unwrap();
    assert!(SecureStorage::load_context(&path, &k, None).is_err());
}

#[test]
fn test_tampered_counter_mac_rejected() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("test.db");
    let (k, salt, ks, sm, gm, dev) = fresh_parts();
    save_seq(&path, &k, &salt, &ks, &sm, &gm, 1, dev);

    // Flip a MAC byte: load must refuse.
    let counter_path = path.with_extension("counter");
    let mut bytes = std::fs::read(&counter_path).unwrap();
    assert_eq!(bytes.len(), 40, "v2 counter is seq(8) || mac(32)");
    bytes[39] ^= 0xFF;
    std::fs::write(&counter_path, &bytes).unwrap();
    assert!(SecureStorage::load_context(&path, &k, None).is_err());
}

#[test]
fn test_unavailable_anchor_fails_closed() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("test.db");
    let (k, salt, ks, sm, gm, dev) = fresh_parts();

    // Save with an explicitly configured but unavailable anchor must fail.
    let result = SecureStorage::save_context(
        &path,
        &k,
        &salt,
        &ks,
        &sm,
        &gm,
        1,
        dev,
        Some(&UnavailableAnchor),
    );
    assert!(result.is_err(), "unavailable anchor must fail the save");

    // Unanchored save works; load with the unavailable anchor must refuse.
    save_seq(&path, &k, &salt, &ks, &sm, &gm, 1, dev);
    assert!(SecureStorage::load_context(&path, &k, Some(&UnavailableAnchor)).is_err());
}

#[test]
fn test_anchor_fetch_failure_rejected() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("test.db");
    let (k, salt, ks, sm, gm, dev) = fresh_parts();
    save_seq(&path, &k, &salt, &ks, &sm, &gm, 1, dev);

    // Fail-closed: an available anchor whose fetch errors refuses the load.
    assert!(SecureStorage::load_context(&path, &k, Some(&FailingAnchor)).is_err());
}

#[test]
fn test_anchor_push_failure_fails_save() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("test.db");
    let (k, salt, ks, sm, gm, dev) = fresh_parts();

    // Fail-safe: a save whose anchor push fails must report failure.
    let result = SecureStorage::save_context(
        &path,
        &k,
        &salt,
        &ks,
        &sm,
        &gm,
        1,
        dev,
        Some(&FailingAnchor),
    );
    assert!(result.is_err());
}

#[test]
fn test_anchor_push_failure_preserves_previous_store() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("test.db");
    let (k, salt, ks, sm, gm, dev) = fresh_parts();

    // Establish a good seq=1 store and snapshot all three files.
    save_seq(&path, &k, &salt, &ks, &sm, &gm, 1, dev);
    let manifest_path = path.with_extension("manifest");
    let counter_path = path.with_extension("counter");
    let blob_before = std::fs::read(&path).unwrap();
    let manifest_before = std::fs::read(&manifest_path).unwrap();
    let counter_before = std::fs::read(&counter_path).unwrap();

    // A save whose anchor push fails must abort WITHOUT touching the
    // previously committed store files.
    let result = SecureStorage::save_context(
        &path,
        &k,
        &salt,
        &ks,
        &sm,
        &gm,
        2,
        dev,
        Some(&FailingAnchor),
    );
    assert!(result.is_err());
    assert_eq!(
        std::fs::read(&path).unwrap(),
        blob_before,
        "blob must be untouched"
    );
    assert_eq!(
        std::fs::read(&manifest_path).unwrap(),
        manifest_before,
        "manifest must be untouched"
    );
    assert_eq!(
        std::fs::read(&counter_path).unwrap(),
        counter_before,
        "counter must be untouched"
    );

    // And the previous store still loads as seq=1.
    let (payload, _) = SecureStorage::load_context(&path, &k, None).unwrap();
    assert_eq!(payload.sequence_number, 1);
}

#[test]
fn test_crash_window_recovery_and_rollback_rejection() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("test.db");
    let (k, salt, ks, sm, gm, dev) = fresh_parts();
    let manifest_path = path.with_extension("manifest");

    // seq=5 state, snapshot its files.
    save_seq(&path, &k, &salt, &ks, &sm, &gm, 5, dev);
    let blob5 = std::fs::read(&path).unwrap();
    let manifest5 = std::fs::read(&manifest_path).unwrap();

    // seq=6 state.
    save_seq(&path, &k, &salt, &ks, &sm, &gm, 6, dev);
    let blob6 = std::fs::read(&path).unwrap();
    assert_ne!(blob5, blob6);

    // Rollback direction: old blob (seq=5) under new manifest (seq=6)
    // must be rejected.
    std::fs::write(&path, &blob5).unwrap();
    assert!(
        SecureStorage::load_context(&path, &k, None).is_err(),
        "old blob under new manifest must be rejected"
    );

    // Crash-window direction: new blob (seq=6) under old manifest (seq=5)
    // simulates a crash after the blob rename but before the manifest
    // rename. The authentic newer blob must be recovered, not bricked.
    std::fs::write(&path, &blob6).unwrap();
    std::fs::write(&manifest_path, &manifest5).unwrap();
    let (payload, _) = SecureStorage::load_context(&path, &k, None)
        .expect("crash-window recovery should accept the newer authentic blob");
    assert_eq!(payload.sequence_number, 6);
}

#[test]
fn test_crash_between_manifest_and_counter_renames_loads() {
    // Crash after the manifest rename but before the counter rename:
    // blob+manifest are the new consistent pair, counter is the old
    // (validly MACed) value. Load must accept (payload is ahead of the
    // counter), and the next save must work normally.
    let dir = tempdir().unwrap();
    let path = dir.path().join("test.db");
    let (k, salt, ks, sm, gm, dev) = fresh_parts();
    let counter_path = path.with_extension("counter");

    save_seq(&path, &k, &salt, &ks, &sm, &gm, 5, dev);
    let counter5 = std::fs::read(&counter_path).unwrap();

    save_seq(&path, &k, &salt, &ks, &sm, &gm, 6, dev);

    // Roll the counter back to the seq=5 file (simulated crash window).
    std::fs::write(&counter_path, &counter5).unwrap();
    let (payload, _) = SecureStorage::load_context(&path, &k, None)
        .expect("new blob+manifest with stale counter must load");
    assert_eq!(payload.sequence_number, 6);

    // Next save proceeds normally and rewrites a current counter.
    save_seq(&path, &k, &salt, &ks, &sm, &gm, 7, dev);
    let (payload, _) = SecureStorage::load_context(&path, &k, None).unwrap();
    assert_eq!(payload.sequence_number, 7);
}
