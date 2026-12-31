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

    // Manually set counter to 5 (simulating counter was rolled forward then payload rolled back)
    let counter_path = path.with_extension("counter");
    std::fs::write(&counter_path, 5u64.to_le_bytes()).unwrap();

    // Now load - payload has seq=3, counter says 5
    // Should fail because 3 < 5 (rollback detected via local counter)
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
