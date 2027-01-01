#![allow(missing_docs)]
//! Metadata Resistance Module
//!
//! Even with a sender-hiding transport, an observer on the wire can:
//!   1. Correlate message SIZE (variable-length reveals content type)
//!   2. Correlate message TIMING (activity patterns reveal social graph)
//!
//! Solutions implemented here:
//!   - Constant-size padding (Hardened format from padding.rs)
//!   - Timing jitter: server delays delivery by a random 0-500ms
//!   - End-to-end signed envelope: protects against server tampering

use rand::Rng;

/// Target block size for padding (1024 bytes)
/// All messages are padded to the nearest multiple of this value
pub use crate::crypto::padding::BLOCK_SIZE_STANDARD as PADDING_BLOCK_SIZE;

/// Maximum random delivery jitter in milliseconds
pub const MAX_JITTER_MS: u64 = 500;

/// Pad a message payload to the nearest multiple of PADDING_BLOCK_SIZE
pub fn pad_payload(payload: &[u8]) -> Result<Vec<u8>, PaddingError> {
    crate::crypto::padding::pad_message(payload, crate::crypto::padding::PaddingMode::Standard)
        .map_err(|_| PaddingError::InvalidPadding)
}

/// Remove padding from a received payload
pub fn unpad_payload(padded: &[u8]) -> Result<Vec<u8>, PaddingError> {
    crate::crypto::padding::unpad_message(padded).map_err(|_| PaddingError::InvalidPadding)
}

#[allow(dead_code)]
fn round_up_to_block(len: usize) -> usize {
    if len == 0 {
        return PADDING_BLOCK_SIZE;
    }
    ((len + PADDING_BLOCK_SIZE - 1) / PADDING_BLOCK_SIZE) * PADDING_BLOCK_SIZE
}

/// Get a random delivery jitter delay
pub fn random_jitter_ms() -> u64 {
    rand::thread_rng().gen_range(0..=MAX_JITTER_MS)
}

/// Padding error
#[derive(Debug, PartialEq)]
pub enum PaddingError {
    TooShort,
    InvalidPadding,
}

/// Signed envelope for end-to-end integrity
///
/// Protects against a compromised server modifying the envelope
/// (changing recipient, injecting messages, altering timestamps).
///
/// The sender signs the relay canonical payload (see `signing_payload`):
/// length-prefixed recipient_id, message_id, payload_hex, sender_id,
/// signed directly with their Ed25519 identity key.
///
/// The recipient MUST verify this signature before decrypting.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SignedEnvelope {
    /// Recipient identity key hex (target)
    pub recipient_id: String,
    /// Encrypted payload hex (Double Ratchet output)
    pub payload_hex: String,
    /// Sender's identity key hex (visible to recipient AND to the relay in
    /// v3; sender hiding from the server is a Wire v4 goal — ADR-005)
    pub sender_id: String,
    /// Unix timestamp
    pub timestamp: i64,
    /// Unique message ID
    pub message_id: String,
    /// Ed25519 signature over the relay canonical payload (see `signing_payload`)
    pub signature_hex: String,
    /// LZ4 compressed?
    pub compressed: bool,
    /// Is this a dummy packet (Cover Traffic)?
    pub is_dummy: bool,
}

impl SignedEnvelope {
    /// Compute the canonical signing payload (audit M11 + cover-traffic fix).
    ///
    /// This MUST byte-match the relay server's canonical form
    /// (`server/src/main.rs::send_message_handler` / `ws.rs::route_message`)
    /// and the Python SDK (`envelope.py::_canonical_payload`):
    ///   u64_be(len(recipient_id)) || recipient_id ||
    ///   u64_be(len(message_id))   || message_id ||
    ///   u64_be(len(payload_hex))  || payload_hex ||
    ///   u64_be(len(sender_id))    || sender_id
    /// signed directly (no pre-hash). `timestamp`, `compressed`, and
    /// `is_dummy` are transport metadata NOT covered by the signature
    /// (the server re-stamps `timestamp`; flipping `compressed` only causes
    /// a receiver-side decrypt/decompress failure).
    pub fn signing_payload(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            32 + self.recipient_id.len()
                + self.message_id.len()
                + self.payload_hex.len()
                + self.sender_id.len(),
        );
        for field in [
            self.recipient_id.as_bytes(),
            self.message_id.as_bytes(),
            self.payload_hex.as_bytes(),
            self.sender_id.as_bytes(),
        ] {
            out.extend_from_slice(&(field.len() as u64).to_be_bytes());
            out.extend_from_slice(field);
        }
        out
    }

    /// Verify the Ed25519 signature
    pub fn verify(&self) -> Result<(), EnvelopeError> {
        let sig_bytes =
            hex::decode(&self.signature_hex).map_err(|_| EnvelopeError::MalformedSignature)?;
        let key_bytes =
            hex::decode(&self.sender_id).map_err(|_| EnvelopeError::MalformedSenderKey)?;

        if key_bytes.len() != 32 || sig_bytes.len() != 64 {
            return Err(EnvelopeError::MalformedSignature);
        }

        let key_array: [u8; 32] = key_bytes
            .try_into()
            .map_err(|_| EnvelopeError::MalformedSenderKey)?;
        let sig_array: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| EnvelopeError::MalformedSignature)?;

        use ed25519_dalek::{Signature, Verifier, VerifyingKey};
        let vk =
            VerifyingKey::from_bytes(&key_array).map_err(|_| EnvelopeError::InvalidSenderKey)?;
        let sig = Signature::from_bytes(&sig_array);
        let payload = self.signing_payload();

        vk.verify(&payload, &sig)
            .map_err(|_| EnvelopeError::SignatureInvalid)
    }

    /// Check if the envelope is expired (more than 5 minutes old).
    /// Uses i128 arithmetic: attacker-controlled `timestamp` values
    /// (e.g. i64::MIN) must not overflow-panic (audit H7).
    pub fn is_expired(&self) -> bool {
        let now = chrono::Utc::now().timestamp() as i128;
        (now - self.timestamp as i128).abs() > 300
    }
}

/// Envelope error
#[derive(Debug)]
pub enum EnvelopeError {
    MalformedSignature,
    MalformedSenderKey,
    InvalidSenderKey,
    SignatureInvalid,
    Expired,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_padding_roundtrip_small() {
        let payload = b"Hello Sibna!";
        let padded = pad_payload(payload).expect("pad small");
        // SIBNA-2026-018 (PATCH 20): on-wire size is no longer
        // deterministic; minimum is one block, max is 1 + 7 = 8 blocks.
        assert!(padded.len() >= PADDING_BLOCK_SIZE);
        assert!(padded.len() <= 8 * PADDING_BLOCK_SIZE);
        assert_eq!(padded.len() % PADDING_BLOCK_SIZE, 0);
        let unpadded = unpad_payload(&padded).unwrap();
        assert_eq!(unpadded, payload);
    }

    #[test]
    fn test_padding_roundtrip_large() {
        let payload = vec![0xABu8; 1025];
        let padded = pad_payload(&payload).expect("pad large");
        // SIBNA-2026-018 (PATCH 20): the on-wire size is no longer
        // *deterministic* — PATCH 20 adds 0..7 extra full blocks of
        // random padding. The minimum is 2*BLOCK_SIZE; the maximum
        // is 2*BLOCK_SIZE + 7*BLOCK_SIZE = 9*BLOCK_SIZE.
        assert!(padded.len() >= 2 * PADDING_BLOCK_SIZE);
        assert!(padded.len() <= (2 + 7) * PADDING_BLOCK_SIZE);
        assert_eq!(padded.len() % PADDING_BLOCK_SIZE, 0);
        let unpadded = unpad_payload(&padded).unwrap();
        assert_eq!(unpadded, payload);
    }

    #[test]
    fn test_padding_size_indistinguishable() {
        // SIBNA-2026-018 (PATCH 20): exact on-wire size is no longer
        // deterministic. Two messages of different sizes each pick
        // independently from 0..7 extra blocks, so their padded
        // sizes may differ. The invariant is: both fit in the same
        // block range [BLOCK_SIZE, 8*BLOCK_SIZE], and both are
        // indistinguishable to an observer who doesn't know the
        // extra-block draw.
        let small = b"Hi";
        let medium = vec![0u8; 800];
        let s = pad_payload(small).expect("a").len();
        let m = pad_payload(&medium).expect("b").len();
        assert!((PADDING_BLOCK_SIZE..=8 * PADDING_BLOCK_SIZE).contains(&s));
        assert!((PADDING_BLOCK_SIZE..=8 * PADDING_BLOCK_SIZE).contains(&m));
        assert_eq!(s % PADDING_BLOCK_SIZE, 0);
        assert_eq!(m % PADDING_BLOCK_SIZE, 0);
    }

    #[test]
    fn test_jitter_range() {
        for _ in 0..100 {
            let j = random_jitter_ms();
            assert!(j <= MAX_JITTER_MS);
        }
    }
}
