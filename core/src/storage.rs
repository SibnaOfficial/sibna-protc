//! Unified Secure Storage
//!
//! Handles atomic, encrypted, and versioned storage of the entire SecureContext.
//! Includes Salt persistence and Rollback protection with external anchor support.

use crate::error::{ProtocolError, ProtocolResult};
use crate::group::GroupManager;
use crate::keystore::KeyStore;
use crate::SessionManager;
use serde::{Deserialize, Serialize};

/// Trait for external monotonic sequence anchors.
/// Implementations can use server records, hardware counters (TPM), OS keychains, etc.
pub trait ExternalAnchor: Send + Sync {
    /// Fetch the anchored sequence number for a device.
    /// Returns None if no anchor exists yet.
    fn fetch_anchor(&self, device_id: u64) -> ProtocolResult<Option<u64>>;

    /// Push a new sequence number to the anchor.
    fn push_anchor(&self, device_id: u64, sequence_number: u64) -> ProtocolResult<()>;

    /// Check if anchor is available.
    fn is_available(&self) -> bool;
}

/// No-op anchor for when no external anchor is configured.
pub struct NoAnchor;

impl ExternalAnchor for NoAnchor {
    fn fetch_anchor(&self, _device_id: u64) -> ProtocolResult<Option<u64>> {
        Ok(None)
    }

    fn push_anchor(&self, _device_id: u64, _sequence_number: u64) -> ProtocolResult<()> {
        Ok(())
    }

    fn is_available(&self) -> bool {
        false
    }
}

/// Unified storage payload
#[derive(Serialize, Deserialize)]
pub struct StoragePayload {
    /// Protocol version
    pub version: u32,
    /// Global sequence number for rollback protection
    pub sequence_number: u64,
    /// Keystore state
    pub keystore: KeyStore,
    /// Session manager state
    pub sessions: SessionManager,
    /// Group manager state
    pub groups: GroupManager,
    /// Timestamp of last save
    pub last_save: u64,
    /// Device ID — persisted so multi-device sync works across restarts.
    /// Without this, every loaded context would appear as device 0.
    pub device_id: [u8; 16],
}

/// Sidecar file written alongside the encrypted blob.
///
/// `manifest_mac` is HMAC-SHA256(version || sequence_number || blob_hash)
/// keyed by the storage encryption key. This stops an attacker with filesystem
/// write access from rolling back to an older blob+manifest pair without knowing
/// the key. It does not protect against attackers who can also read the key.
#[derive(Serialize, Deserialize)]
pub struct StorageManifest {
    pub version: u32,
    pub sequence_number: u64,
    pub blob_hash: [u8; 32],
    pub manifest_mac: [u8; 32],
}

/// Domain separator for the counter-file HMAC.
const COUNTER_MAC_DOMAIN: &[u8] = b"SibnaStorageCounter_v1";

/// Counter file (v2) format: `sequence_number` (u64 LE) || HMAC-SHA256(
/// key=encryption_key, msg=domain || device_id[16] || sequence_number LE).
/// The MAC binds the counter to the storage key and device, so an attacker
/// with filesystem write access can neither delete-and-rewind nor forge a
/// counter value without the key. A missing or malformed counter is a hard
/// load failure (fail closed).
fn counter_mac(encryption_key: &[u8; 32], device_id: &[u8; 16], seq: u64) -> [u8; 32] {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let mut mac =
        <Hmac<Sha256>>::new_from_slice(encryption_key).expect("HMAC accepts any key length");
    mac.update(COUNTER_MAC_DOMAIN);
    mac.update(device_id);
    mac.update(&seq.to_le_bytes());
    mac.finalize().into_bytes().into()
}

/// Write `bytes` to a sibling temp file (`<path>.tmp`), fsync it, and
/// return the temp path. The caller renames it into place when ready.
fn write_tmp_sibling(path: &std::path::Path, bytes: &[u8]) -> ProtocolResult<std::path::PathBuf> {
    use std::io::Write;
    let tmp_path = std::path::PathBuf::from(format!("{}.tmp", path.display()));
    let mut file = std::fs::File::create(&tmp_path).map_err(|_| ProtocolError::StorageError)?;
    file.write_all(bytes)
        .map_err(|_| ProtocolError::StorageError)?;
    file.sync_all().map_err(|_| ProtocolError::StorageError)?;
    drop(file);
    Ok(tmp_path)
}

/// Unified secure storage handler
pub struct SecureStorage;

impl SecureStorage {
    /// Format identifier for file header
    const MAGIC: &'static [u8; 8] = b"SIBNA001";

    /// Current storage format version
    const CURRENT_VERSION: u32 = 1;

    /// Serialize and encrypt the entire context to bytes.
    ///
    /// File Format:
    /// MAGIC (8) || SALT (32) || ENCRYPTED_PAYLOAD
    ///
    /// If `anchor` is provided and available, the sequence number will be pushed
    /// to the external anchor after successful local save.
    pub fn save_context(
        path: &std::path::Path,
        encryption_key: &[u8; 32],
        salt: &[u8; 32],
        keystore: &KeyStore,
        sessions: &SessionManager,
        groups: &GroupManager,
        sequence_number: u64,
        device_id: [u8; 16],
        anchor: Option<&dyn ExternalAnchor>,
    ) -> ProtocolResult<()> {
        let _lock_file = Self::_acquire_lock(path)?;
        // Fail closed: an explicitly configured anchor that reports itself
        // unavailable must not silently degrade to unanchored saves.
        if let Some(a) = anchor {
            if !a.is_available() {
                return Err(ProtocolError::StorageError);
            }
        }
        use crate::crypto::CryptoHandler;
        use std::io::Write;

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_else(|e| {
                tracing::error!("clock regression in storage: {:?}", e);
                std::time::Duration::from_secs(u64::MAX / 2)
            })
            .as_secs();

        let payload = StoragePayload {
            version: Self::CURRENT_VERSION,
            sequence_number,
            keystore: keystore.clone(),
            sessions: sessions.clone(), // This is shallow clone for the maps
            groups: groups.clone(),
            last_save: now,
            device_id,
        };

        // Serialize payload
        let plaintext = bincode::serde::encode_to_vec(&payload, bincode::config::legacy())
            .map_err(|_| ProtocolError::SerializationError)?;

        // Encrypt payload
        let handler =
            CryptoHandler::new(encryption_key).map_err(|_| ProtocolError::InternalError)?;

        // Use a fixed salt for the encryption key derivation IF NOT PROVIDED.
        // Actually, the Argon2 salt should be passed in or stored in the header.
        // For simplicity, we assume encryption_key is already derived.
        let encrypted = handler
            .encrypt(&plaintext, b"SibnaUnifiedStore_v1")
            .map_err(|_| ProtocolError::StorageError)?;

        // Atomic write
        let tmp_path = path.with_extension("tmp");
        let mut file = std::fs::File::create(&tmp_path).map_err(|_| ProtocolError::StorageError)?;

        file.write_all(Self::MAGIC)
            .map_err(|_| ProtocolError::StorageError)?;
        file.write_all(salt)
            .map_err(|_| ProtocolError::StorageError)?;
        file.write_all(encrypted.as_slice())
            .map_err(|_| ProtocolError::StorageError)?;

        file.sync_all().map_err(|_| ProtocolError::StorageError)?;
        drop(file);

        // 4. Save Manifest with HMAC authentication
        let mut hasher = <sha2::Sha256 as sha2::Digest>::new();
        sha2::Digest::update(&mut hasher, &encrypted);
        let blob_hash: [u8; 32] = sha2::Digest::finalize(hasher).into();

        // Compute HMAC-SHA256 over (version || sequence_number || blob_hash)
        // keyed by the encryption key — prevents manifest replacement attack.
        use hmac::{Hmac, Mac};
        use sha2::Sha256;
        let mut mac_input = Vec::with_capacity(4 + 8 + 32);
        mac_input.extend_from_slice(&payload.version.to_le_bytes());
        mac_input.extend_from_slice(&payload.sequence_number.to_le_bytes());
        mac_input.extend_from_slice(&blob_hash);
        let mut hmac =
            <Hmac<Sha256>>::new_from_slice(encryption_key).expect("HMAC accepts any key length");
        hmac.update(&mac_input);
        let manifest_mac: [u8; 32] = hmac.finalize().into_bytes().into();

        let manifest = StorageManifest {
            version: payload.version,
            sequence_number: payload.sequence_number,
            blob_hash,
            manifest_mac,
        };
        let manifest_bytes = bincode::serde::encode_to_vec(&manifest, bincode::config::legacy())
            .map_err(|_| ProtocolError::SerializationError)?;

        // Stage manifest + counter temp files WITHOUT renaming yet, push
        // the external anchor, and only then commit the three renames.
        // If the anchor push fails (e.g. the server rejects the sequence
        // as a regression), the save aborts with the previous store on
        // disk fully intact — no half-committed state. (Availability was
        // enforced above; a successful push followed by a crash before
        // the renames leaves the anchor ahead, which anchor-aware loads
        // fail closed on — secure, and unanchored loads still work.)
        let manifest_path = path.with_extension("manifest");
        let manifest_tmp = write_tmp_sibling(&manifest_path, &manifest_bytes)?;

        let counter_path = path.with_extension("counter");
        let mut counter_bytes = Vec::with_capacity(8 + 32);
        counter_bytes.extend_from_slice(&payload.sequence_number.to_le_bytes());
        counter_bytes.extend_from_slice(&counter_mac(
            encryption_key,
            &device_id,
            payload.sequence_number,
        ));
        let counter_tmp = write_tmp_sibling(&counter_path, &counter_bytes)?;

        if let Some(anchor) = anchor {
            // Derive u64 device_id from first 8 bytes of [u8;16]
            let device_id_u64 = u64::from_le_bytes(device_id[..8].try_into().unwrap_or([0u8; 8]));
            if let Err(e) = anchor.push_anchor(device_id_u64, payload.sequence_number) {
                let _ = std::fs::remove_file(&tmp_path);
                let _ = std::fs::remove_file(&manifest_tmp);
                let _ = std::fs::remove_file(&counter_tmp);
                return Err(e);
            }
        }

        // Commit order (crash safety): blob, manifest, counter. A crash
        // after the blob rename but before the manifest rename is
        // detected and recovered on load (see load_context).
        std::fs::rename(&tmp_path, path).map_err(|_| ProtocolError::StorageError)?;
        std::fs::rename(&manifest_tmp, &manifest_path).map_err(|_| ProtocolError::StorageError)?;
        std::fs::rename(&counter_tmp, &counter_path).map_err(|_| ProtocolError::StorageError)?;

        // Lock released on return by `LockGuard::drop`.
        Ok(())
    }

    /// Load and decrypt the entire context from bytes.
    ///
    /// If `anchor` is provided and available, the loaded sequence number will be
    /// verified against the external anchor (fail closed on fetch error).
    /// If the local sequence is older than the anchored sequence, the load
    /// is rejected as a rollback attack.
    pub fn load_context(
        path: &std::path::Path,
        encryption_key: &[u8; 32],
        anchor: Option<&dyn ExternalAnchor>,
    ) -> ProtocolResult<(StoragePayload, [u8; 32])> {
        let _lock_file = Self::_acquire_lock(path)?;
        use crate::crypto::CryptoHandler;
        use std::io::Read;

        // 1. Read Manifest if it exists.
        // SECURITY: A missing manifest is treated as an attack indicator.
        // If an attacker with filesystem write access can delete the manifest,
        // they can also roll back the encrypted blob to a previous state —
        // rollback protection depends on the manifest being present.
        let manifest_path = path.with_extension("manifest");
        let manifest: StorageManifest = if manifest_path.exists() {
            let bytes = std::fs::read(&manifest_path).map_err(|_| ProtocolError::StorageError)?;
            bincode::serde::decode_from_slice(&bytes, bincode::config::legacy())
                .map(|(v, _)| v)
                .map_err(|_| ProtocolError::DeserializationError)?
        } else {
            // Manifest missing: refuse to load. Callers who genuinely want to
            // load a legacy (un-protected) file must do so explicitly via
            // `load_context_legacy` (out of scope here). The default path
            // must always be hardened.
            tracing::error!(
                "StorageManifest missing at {:?} — refusing to load. \
                 This may indicate a rollback attack or filesystem corruption. \
                 Do not delete the .manifest file unless you are prepared to \
                 lose rollback protection.",
                manifest_path
            );
            return Err(ProtocolError::StorageError);
        };

        // 2. Read Blob
        let mut file = std::fs::File::open(path).map_err(|_| ProtocolError::StorageError)?;

        let mut magic = [0u8; 8];
        file.read_exact(&mut magic)
            .map_err(|_| ProtocolError::StorageError)?;

        if &magic != Self::MAGIC {
            return Err(ProtocolError::StorageError);
        }

        let mut salt = [0u8; 32];
        file.read_exact(&mut salt)
            .map_err(|_| ProtocolError::StorageError)?;

        let mut encrypted = Vec::new();
        file.read_to_end(&mut encrypted)
            .map_err(|_| ProtocolError::StorageError)?;

        let handler =
            CryptoHandler::new(encryption_key).map_err(|_| ProtocolError::InternalError)?;

        // 3. Verify Manifest HMAC and Hash
        // First: verify the manifest's own HMAC to prevent manifest replacement
        use hmac::{Hmac, Mac};
        use sha2::Sha256;
        use subtle::ConstantTimeEq;
        let mut mac_input = Vec::with_capacity(4 + 8 + 32);
        mac_input.extend_from_slice(&manifest.version.to_le_bytes());
        mac_input.extend_from_slice(&manifest.sequence_number.to_le_bytes());
        mac_input.extend_from_slice(&manifest.blob_hash);
        let mut hmac =
            <Hmac<Sha256>>::new_from_slice(encryption_key).expect("HMAC accepts any key length");
        hmac.update(&mac_input);
        let expected_mac: [u8; 32] = hmac.finalize().into_bytes().into();

        if manifest.manifest_mac.ct_eq(&expected_mac).unwrap_u8() == 0 {
            tracing::error!(
                "StorageManifest HMAC verification failed — possible rollback attack. \
                 Refusing to load."
            );
            return Err(ProtocolError::StorageError);
        }

        // Then: verify blob hash matches manifest
        let mut hasher = <sha2::Sha256 as sha2::Digest>::new();
        sha2::Digest::update(&mut hasher, &encrypted);
        let actual_hash: [u8; 32] = sha2::Digest::finalize(hasher).into();

        // A hash mismatch is not immediately fatal: it also occurs when a
        // crash interrupted save_context after the blob rename but before
        // the manifest rename. That case is resolved below, after decrypt,
        // using the authenticated payload sequence number.
        let blob_hash_mismatch = manifest.blob_hash != actual_hash;

        let plaintext = handler
            .decrypt(&encrypted, b"SibnaUnifiedStore_v1")
            .map_err(|_| ProtocolError::StorageError)?;

        let payload: StoragePayload =
            bincode::serde::decode_from_slice(&plaintext, bincode::config::legacy())
                .map(|(v, _)| v)
                .map_err(|_| ProtocolError::DeserializationError)?;

        // Rollback checks (payload is AEAD-authenticated at this point).
        if payload.sequence_number < manifest.sequence_number {
            return Err(ProtocolError::StorageError); // Rollback detected
        }
        if blob_hash_mismatch {
            // Crash-window recovery: the blob is authentic (AEAD verified
            // above) and NEWER than the manifest, so the manifest is the
            // stale half (crash between blob and manifest renames).
            // Accept and let the next save regenerate a consistent
            // manifest. Any other mismatch (older/equal sequence with a
            // wrong hash) is tampering or rollback — refuse.
            if payload.sequence_number == manifest.sequence_number {
                return Err(ProtocolError::StorageError); // Blob tampered
            }
            tracing::warn!(
                "Storage blob ahead of manifest (seq {} > {}) — recovering \
                 from interrupted save; manifest will be regenerated on next save",
                payload.sequence_number,
                manifest.sequence_number
            );
        }

        // Authenticated monotonic counter (mandatory, fail closed): a
        // missing, malformed, or wrongly-MACed counter refuses the load.
        // This closes delete-the-counter and rewind-the-counter attacks
        // that a plaintext counter allowed.
        let counter_path = path.with_extension("counter");
        let counter_bytes = match std::fs::read(&counter_path) {
            Ok(b) => b,
            Err(e) => {
                tracing::error!(
                    "Storage counter missing/unreadable at {:?} ({}) — refusing to load",
                    counter_path,
                    e
                );
                return Err(ProtocolError::StorageError);
            }
        };
        if counter_bytes.len() != 40 {
            tracing::error!(
                "Storage counter has invalid format ({} bytes, expected 40) — refusing to load",
                counter_bytes.len()
            );
            return Err(ProtocolError::StorageError);
        }
        let counter_seq = u64::from_le_bytes(counter_bytes[..8].try_into().unwrap_or([0u8; 8]));
        let expected_counter_mac = counter_mac(encryption_key, &payload.device_id, counter_seq);
        if counter_bytes[8..40]
            .ct_eq(&expected_counter_mac)
            .unwrap_u8()
            == 0
        {
            tracing::error!("Storage counter HMAC verification failed — possible rollback attack");
            return Err(ProtocolError::StorageError);
        }
        if payload.sequence_number < counter_seq {
            return Err(ProtocolError::StorageError); // Rollback via counter
        }

        // External anchor (fail closed when configured): an unavailable
        // anchor, a fetch error, or a payload older than the anchored
        // sequence all refuse the load. Previously an unavailable anchor
        // silently skipped verification.
        if let Some(anchor) = anchor {
            if !anchor.is_available() {
                return Err(ProtocolError::StorageError);
            }
            {
                let device_id_u64 =
                    u64::from_le_bytes(payload.device_id[..8].try_into().unwrap_or([0u8; 8]));
                if let Some(anchored_seq) = anchor.fetch_anchor(device_id_u64)? {
                    if payload.sequence_number < anchored_seq {
                        tracing::error!(
                            "External anchor rollback detected: local_seq={} < anchored_seq={}",
                            payload.sequence_number,
                            anchored_seq
                        );
                        return Err(ProtocolError::StorageError); // Rollback via external anchor
                    }
                }
            }
        }

        // Safety Jump for all sessions
        // no nonce reuse even after a crash
        for session_item in payload.sessions.iter() {
            session_item
                .value()
                .read()
                .jump_to_reservation()
                .map_err(|_| ProtocolError::InternalError)?;
        }

        // Lock released on return by `LockGuard::drop`.
        Ok((payload, salt))
    }

    /// Internal: Acquire a simple lock file, returning a RAII guard.
    ///
    /// The lock is released on normal return, on error propagation, and on
    /// panic — preventing a panic mid-write from leaving a stale `.lock`
    /// file that blocks all subsequent writes until manually removed.
    fn _acquire_lock(path: &std::path::Path) -> ProtocolResult<LockGuard> {
        let lock_path = path.with_extension("lock");
        let start = std::time::Instant::now();
        while start.elapsed().as_secs() < 30 {
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&lock_path)
            {
                Ok(f) => {
                    return Ok(LockGuard {
                        path: lock_path,
                        _file: f,
                    })
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                Err(_) => return Err(ProtocolError::StorageError),
            }
        }
        Err(ProtocolError::Timeout) // Lock timeout
    }
}

/// RAII lock guard. Drop removes the lock file.
struct LockGuard {
    path: std::path::PathBuf,
    _file: std::fs::File,
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}
