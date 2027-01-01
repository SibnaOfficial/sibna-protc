//! Group Messaging (MLS-style) — Sibna Protocol v3.0.2
//! Group Messaging - Sender Keys Implementation
//!
//! Implements the Sender Keys protocol for efficient group encryption.
//! Based on Signal's group messaging design with security enhancements.

use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::HashMap;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::crypto::{constant_time_eq, CryptoHandler, SecureRandom};
use crate::error::{ProtocolError, ProtocolResult};
use x25519_dalek::{PublicKey, StaticSecret};

/// Group ID type
pub type GroupId = [u8; 32];

/// Maximum group size
pub const MAX_GROUP_SIZE: usize = 1000;

/// Maximum message size for group messages
pub const MAX_GROUP_MESSAGE_SIZE: usize = 10 * 1024 * 1024; // 10 MB

/// Sender Key for group messaging (manual Debug — audit H9: derived
/// Debug printed the chain key).
#[derive(Serialize, Deserialize, Clone)]
pub struct SenderKey {
    /// Chain key for message derivation
    #[serde(with = "serde_bytes")]
    pub chain_key: Vec<u8>,
    /// Current message number
    pub message_number: u64,
    /// Expiration timestamp
    pub expiration: Option<u64>,
    /// Key creation timestamp
    pub created_at: u64,
    /// Key ID for rotation
    pub key_id: u32,
}

impl std::fmt::Debug for SenderKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SenderKey")
            .field("chain_key", &"<redacted>")
            .field("message_number", &self.message_number)
            .field("expiration", &self.expiration)
            .field("created_at", &self.created_at)
            .field("key_id", &self.key_id)
            .finish()
    }
}

impl Zeroize for SenderKey {
    fn zeroize(&mut self) {
        self.chain_key.zeroize();
        self.message_number = 0;
    }
}

impl ZeroizeOnDrop for SenderKey {}

impl SenderKey {
    /// Default key expiration (7 days)
    pub const DEFAULT_EXPIRATION_SECS: u64 = 7 * 86400;

    /// Create a new sender key
    pub fn new(key_id: u32) -> ProtocolResult<Self> {
        let mut rng = SecureRandom::new()?;
        let mut chain_key = [0u8; 32];
        rng.fill_bytes(&mut chain_key);

        let created_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| ProtocolError::InternalError)?
            .as_secs();

        Ok(Self {
            chain_key: chain_key.to_vec(),
            message_number: 0,
            expiration: Some(created_at + Self::DEFAULT_EXPIRATION_SECS),
            created_at,
            key_id,
        })
    }

    /// Create a new sender key with custom expiration
    pub fn with_expiration(key_id: u32, expiration_secs: u64) -> ProtocolResult<Self> {
        let mut key = Self::new(key_id)?;
        key.expiration = Some(key.created_at + expiration_secs);
        Ok(key)
    }

    /// Derive next message key
    pub fn next_message_key(&mut self) -> ProtocolResult<[u8; 32]> {
        // Check expiration
        if let Some(expiration) = self.expiration {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| ProtocolError::InternalError)?
                .as_secs();

            if now > expiration {
                return Err(ProtocolError::Expired);
            }
        }

        let hkdf = Hkdf::<Sha256>::new(None, &self.chain_key);

        // Derive message key
        let mut message_key = [0u8; 32];
        hkdf.expand(b"SibnaGroupMessageKey_v3", &mut message_key)
            .map_err(|_| ProtocolError::KeyDerivationFailed)?;

        // Advance chain key
        let mut next_chain = [0u8; 32];
        hkdf.expand(b"SibnaGroupChainKey_v3", &mut next_chain)
            .map_err(|_| ProtocolError::KeyDerivationFailed)?;

        // Securely update chain key
        self.chain_key.zeroize();
        self.chain_key = next_chain.to_vec();
        // : u32 overflows after ~4 billion messages, causing key reuse.
        // Use checked_add and return an error rather than wrapping silently.
        self.message_number = self
            .message_number
            .checked_add(1)
            .ok_or(ProtocolError::MessageNumberOverflow)?;

        Ok(message_key)
    }

    /// Check if key has expired
    pub fn is_expired(&self) -> bool {
        if let Some(expiration) = self.expiration {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_else(|e| {
                    tracing::error!("clock regression: {:?}", e);
                    std::time::Duration::from_secs(u64::MAX / 2)
                })
                .as_secs();

            return now > expiration;
        }
        false
    }

    /// Get key age in seconds
    pub fn age_secs(&self) -> u64 {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_else(|e| {
                tracing::error!("clock regression: {:?}", e);
                std::time::Duration::from_secs(u64::MAX / 2)
            })
            .as_secs();

        now.saturating_sub(self.created_at)
    }

    /// Rotate to a new key
    pub fn rotate(&mut self) -> ProtocolResult<()> {
        let new_key_id = self
            .key_id
            .checked_add(1)
            .ok_or(ProtocolError::MessageNumberOverflow)?;
        let new_key = Self::new(new_key_id)?;
        *self = new_key;
        Ok(())
    }
}

/// Sender Key Distribution Message (wire format v2).
///
/// Wire format (must match the Python SDK exactly):
///   group_id(32) || sender_public_key(32) || key_id(u32 LE) ||
///   timestamp(i64 LE) || enc_key_len(u32 LE) || encrypted_key ||
///   sig_len(u32 LE) || signature(64) ||
///   ephemeral_public_key(32) || recipient_public_key(32) ||
///   sender_message_number(u64 LE)
///
/// Signed bytes (domain-separated):
///   b"SibnaGroupKeyDistribute_v2\x00" ||
///   group_id || sender_public_key || recipient_public_key ||
///   ephemeral_public_key || key_id(u32 LE) ||
///   sender_message_number(u64 LE) || timestamp(i64 LE) ||
///   enc_key_len(u32 LE) || encrypted_key
///
/// Every field that affects acceptance is covered by the signature, and the
/// ephemeral + recipient keys travel inside the signed message instead of a
/// separate unauthenticated channel.
#[derive(Serialize, Deserialize, Clone)]
pub struct SenderKeyMessage {
    /// Group ID
    pub group_id: GroupId,
    /// Sender's public key (Ed25519)
    pub sender_public_key: [u8; 32],
    /// Intended recipient's public key (Ed25519) — bound inside the signature
    pub recipient_public_key: [u8; 32],
    /// Ephemeral X25519 public key used to encrypt the chain key — bound inside
    /// the signature
    pub ephemeral_public_key: [u8; 32],
    /// Encrypted sender key (ChaCha20-Poly1305)
    #[serde(with = "serde_bytes")]
    pub encrypted_key: Vec<u8>,
    /// Ed25519 signature over signable_bytes()
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
    /// Key ID
    pub key_id: u32,
    /// Sender's next message number (installed exactly by the receiver)
    pub sender_message_number: u64,
    /// Timestamp (unix seconds)
    pub timestamp: i64,
}

const SENDER_KEY_DISTRIBUTE_DOMAIN: &[u8] = b"SibnaGroupKeyDistribute_v2\x00";

impl SenderKeyMessage {
    /// Create a new sender key distribution message (unsigned).
    pub fn new(
        group_id: GroupId,
        sender_public_key: [u8; 32],
        recipient_public_key: [u8; 32],
        ephemeral_public_key: [u8; 32],
        encrypted_key: Vec<u8>,
        key_id: u32,
        sender_message_number: u64,
    ) -> Self {
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_else(|e| {
                tracing::error!("clock regression: {:?}", e);
                std::time::Duration::from_secs(u64::MAX / 2)
            })
            .as_secs() as i64;

        Self {
            group_id,
            sender_public_key,
            recipient_public_key,
            ephemeral_public_key,
            encrypted_key,
            signature: Vec::new(),
            key_id,
            sender_message_number,
            timestamp,
        }
    }

    /// Validate structure before signature checks
    pub fn validate(&self) -> ProtocolResult<()> {
        if self.signature.len() != 64 {
            return Err(ProtocolError::InvalidSignature);
        }
        if self.encrypted_key.len() > MAX_GROUP_MESSAGE_SIZE + 1024 {
            return Err(ProtocolError::InvalidMessage);
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| ProtocolError::InternalError)?
            .as_secs() as i64;
        if self.timestamp > now + 300 {
            return Err(ProtocolError::InvalidMessage);
        }
        if now > self.timestamp + 3600 {
            return Err(ProtocolError::Expired);
        }
        Ok(())
    }

    /// Sign with the sender's Ed25519 identity seed
    pub fn sign(&mut self, signing_key_seed: &[u8; 32]) -> ProtocolResult<()> {
        use ed25519_dalek::{Signer, SigningKey};
        let sk = SigningKey::from_bytes(signing_key_seed);
        let sig = sk.sign(self.signable_bytes().as_slice()).to_bytes();
        self.signature = sig.to_vec();
        Ok(())
    }

    /// Verify the Ed25519 signature against the sender's public key
    pub fn verify_signature(&self, sender_public_key: &[u8; 32]) -> bool {
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};
        if self.signature.len() != 64 {
            return false;
        }
        let vk = match VerifyingKey::from_bytes(sender_public_key) {
            Ok(vk) => vk,
            Err(_) => return false,
        };
        let sig = match Signature::from_slice(&self.signature) {
            Ok(sig) => sig,
            Err(_) => return false,
        };
        vk.verify(self.signable_bytes().as_slice(), &sig).is_ok()
    }

    /// Bytes covered by the signature (domain-separated; fixed-size fields,
    /// only ``encrypted_key`` is length-prefixed).
    pub fn signable_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(SENDER_KEY_DISTRIBUTE_DOMAIN);
        buf.extend_from_slice(&self.group_id);
        buf.extend_from_slice(&self.sender_public_key);
        buf.extend_from_slice(&self.recipient_public_key);
        buf.extend_from_slice(&self.ephemeral_public_key);
        buf.extend_from_slice(&self.key_id.to_le_bytes());
        buf.extend_from_slice(&self.sender_message_number.to_le_bytes());
        buf.extend_from_slice(&self.timestamp.to_le_bytes());
        buf.extend_from_slice(&(self.encrypted_key.len() as u32).to_le_bytes());
        buf.extend_from_slice(&self.encrypted_key);
        buf
    }

    /// Serialize to wire format (order must match the Python SDK exactly).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&self.group_id);
        buf.extend_from_slice(&self.sender_public_key);
        buf.extend_from_slice(&self.key_id.to_le_bytes());
        buf.extend_from_slice(&self.timestamp.to_le_bytes());
        buf.extend_from_slice(&(self.encrypted_key.len() as u32).to_le_bytes());
        buf.extend_from_slice(&self.encrypted_key);
        buf.extend_from_slice(&(self.signature.len() as u32).to_le_bytes());
        buf.extend_from_slice(&self.signature);
        buf.extend_from_slice(&self.ephemeral_public_key);
        buf.extend_from_slice(&self.recipient_public_key);
        buf.extend_from_slice(&self.sender_message_number.to_le_bytes());
        buf
    }

    /// Deserialize from wire format with strict bounds checking.
    pub fn from_bytes(data: &[u8]) -> ProtocolResult<Self> {
        // Fixed prefix: 32+32+4+8+4 = 80 bytes before encrypted_key
        if data.len() < 80 {
            return Err(ProtocolError::InvalidMessage);
        }
        let mut offset = 0;
        let read32 = |data: &[u8], offset: &mut usize| -> ProtocolResult<[u8; 32]> {
            if *offset + 32 > data.len() {
                return Err(ProtocolError::InvalidMessage);
            }
            let mut out = [0u8; 32];
            out.copy_from_slice(&data[*offset..*offset + 32]);
            *offset += 32;
            Ok(out)
        };
        let group_id = read32(data, &mut offset)?;
        let sender_public_key = read32(data, &mut offset)?;
        if offset + 4 > data.len() {
            return Err(ProtocolError::InvalidMessage);
        }
        let key_id = u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap());
        offset += 4;
        if offset + 8 > data.len() {
            return Err(ProtocolError::InvalidMessage);
        }
        let timestamp = i64::from_le_bytes(data[offset..offset + 8].try_into().unwrap());
        offset += 8;
        if offset + 4 > data.len() {
            return Err(ProtocolError::InvalidMessage);
        }
        let enc_key_len = u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;
        if offset + enc_key_len > data.len() {
            return Err(ProtocolError::InvalidMessage);
        }
        let encrypted_key = data[offset..offset + enc_key_len].to_vec();
        offset += enc_key_len;
        if offset + 4 > data.len() {
            return Err(ProtocolError::InvalidMessage);
        }
        let sig_len = u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;
        if sig_len != 64 || offset + sig_len > data.len() {
            return Err(ProtocolError::InvalidMessage);
        }
        let signature = data[offset..offset + sig_len].to_vec();
        offset += sig_len;
        let ephemeral_public_key = read32(data, &mut offset)?;
        let recipient_public_key = read32(data, &mut offset)?;
        if offset + 8 > data.len() {
            return Err(ProtocolError::InvalidMessage);
        }
        let sender_message_number =
            u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap());
        offset += 8;
        if offset != data.len() {
            return Err(ProtocolError::InvalidMessage);
        }
        Ok(Self {
            group_id,
            sender_public_key,
            recipient_public_key,
            ephemeral_public_key,
            encrypted_key,
            signature,
            key_id,
            sender_message_number,
            timestamp,
        })
    }
}

/// Group Session state (manual Debug — audit H9: derived Debug printed
/// member chain keys and our Ed25519 signing seed).
#[derive(Serialize, Deserialize, Clone)]
pub struct GroupSession {
    /// Group ID
    pub group_id: GroupId,
    /// Our sender key for this group
    pub our_sender_key: Option<SenderKey>,
    /// Sender keys from other members (public_key -> key)
    pub sender_keys: HashMap<[u8; 32], SenderKey>,
    /// Group members' public keys
    pub members: Vec<[u8; 32]>,
    /// Current epoch (incremented on member change)
    pub epoch: u64,
    /// Group name (optional)
    pub name: Option<String>,
    /// Creation timestamp
    pub created_at: u64,
    /// Last activity timestamp
    pub last_activity: u64,
    /// Maximum group size
    pub max_size: usize,
    /// Our Ed25519 signing key (32-byte seed) for message authentication.
    /// Required to sign outgoing group messages and prevent impersonation.
    pub our_signing_key: Option<[u8; 32]>,
}

impl std::fmt::Debug for GroupSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GroupSession")
            .field("group_id", &hex::encode(self.group_id))
            .field("epoch", &self.epoch)
            .field("members", &self.members.len())
            .field(
                "sender_keys",
                &format!("<redacted x{}>", self.sender_keys.len()),
            )
            .field(
                "our_signing_key",
                &if self.our_signing_key.is_some() {
                    "<redacted>"
                } else {
                    "<none>"
                },
            )
            .finish()
    }
}

impl GroupSession {
    /// Create a new group session
    pub fn new(group_id: GroupId, max_size: usize) -> Self {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_else(|e| {
                tracing::error!("clock regression: {:?}", e);
                std::time::Duration::from_secs(u64::MAX / 2)
            })
            .as_secs();

        Self {
            group_id,
            our_sender_key: None,
            sender_keys: HashMap::new(),
            members: Vec::new(),
            epoch: 0,
            name: None,
            created_at: now,
            last_activity: now,
            max_size: max_size.min(MAX_GROUP_SIZE),
            our_signing_key: None,
        }
    }

    /// Set the Ed25519 signing key (32-byte seed) for outgoing message signing.
    /// Call this immediately after creating a GroupSession.
    pub fn set_signing_key(&mut self, seed: [u8; 32]) {
        self.our_signing_key = Some(seed);
    }

    /// Initialize sender key for this group
    pub fn initialize_sender_key(&mut self) -> ProtocolResult<()> {
        self.our_sender_key = Some(SenderKey::new(1)?);
        self.touch();
        Ok(())
    }

    /// Add a member to the group
    pub fn add_member(&mut self, public_key: [u8; 32]) -> ProtocolResult<()> {
        // Check group size
        if self.members.len() >= self.max_size {
            return Err(ProtocolError::InvalidArgument);
        }

        // Check for duplicate
        if self.members.contains(&public_key) {
            return Err(ProtocolError::InvalidArgument);
        }

        self.members.push(public_key);
        self.epoch += 1;
        self.touch();
        Ok(())
    }

    /// Remove a member from the group
    pub fn remove_member(&mut self, public_key: &[u8; 32]) -> ProtocolResult<()> {
        self.members.retain(|k| !constant_time_eq(k, public_key));
        self.sender_keys.remove(public_key);
        self.epoch += 1;

        // NOTE: the sender key is intentionally NOT rotated here. Rotating
        // without redistributing the new chain key to the remaining
        // members would make all future messages undecryptable for them.
        // The caller MUST call rotate_sender_key() followed by
        // create_key_distribution() for the remaining members immediately
        // after a removal (future-secrecy requirement); until then this
        // session must not be used to encrypt.

        self.touch();
        Ok(())
    }

    /// Rotate our sender key to a fresh chain key (explicit; see `encrypt`).
    pub fn rotate_sender_key(&mut self) -> ProtocolResult<()> {
        let sender_key = self
            .our_sender_key
            .as_mut()
            .ok_or_else(|| ProtocolError::InvalidState)?;
        sender_key.rotate()?;
        self.touch();
        Ok(())
    }

    /// Create signed sender-key distribution messages for `recipients`
    /// (their X25519 public keys), mirroring the Python SDK.
    ///
    /// Must be called after `rotate_sender_key()` (key_id changed) and at
    /// group join, and the returned messages delivered to recipients who
    /// install them via `process_key_distribution`.
    pub fn create_key_distribution(
        &self,
        sender_ed25519_pub: [u8; 32],
        signing_seed: &[u8; 32],
        recipients_x25519: &[[u8; 32]],
    ) -> ProtocolResult<Vec<SenderKeyMessage>> {
        let sender_key = self
            .our_sender_key
            .as_ref()
            .ok_or_else(|| ProtocolError::InvalidState)?;
        let mut out = Vec::with_capacity(recipients_x25519.len());
        for recip in recipients_x25519 {
            let recip_pub = PublicKey::from(*recip);
            crate::crypto::validate_public_key(recip).map_err(|_| ProtocolError::InvalidKey)?;
            let ephemeral = StaticSecret::random_from_rng(&mut rand::thread_rng());
            let ephemeral_pub = PublicKey::from(&ephemeral);
            let shared = ephemeral.diffie_hellman(&recip_pub);
            let mut enc_key = [0u8; 32];
            Hkdf::<Sha256>::new(None, shared.as_bytes())
                .expand(b"SibnaGroupKeyDistribute_v3", &mut enc_key)
                .map_err(|_| ProtocolError::KeyDerivationFailed)?;
            let crypto = CryptoHandler::new(&enc_key)?;
            let encrypted_key = crypto.encrypt(&sender_key.chain_key, &[])?;
            let mut msg = SenderKeyMessage::new(
                self.group_id,
                sender_ed25519_pub,
                *recip,
                *ephemeral_pub.as_bytes(),
                encrypted_key,
                sender_key.key_id,
                sender_key.message_number,
            );
            msg.sign(signing_seed)?;
            out.push(msg);
        }
        Ok(out)
    }

    /// Encrypt a group message. Signing is MANDATORY: a signing key must
    /// have been set via `set_signing_key`, otherwise this fails closed.
    ///
    /// If the sender key has reached its message limit (1000) or expired,
    /// this fails with `ProtocolError::Expired` WITHOUT rotating: the
    /// caller must call `rotate_sender_key()` and distribute the new key
    /// via `create_key_distribution()` first. (Silent rotation here
    /// previously bricked communication: receivers never got the new key.)
    pub fn encrypt(&mut self, plaintext: &[u8]) -> ProtocolResult<GroupMessage> {
        // Validate message size
        if plaintext.len() > MAX_GROUP_MESSAGE_SIZE {
            return Err(ProtocolError::InvalidArgument);
        }

        // Signing is mandatory — unsigned group messages are rejected by
        // receivers, so producing one here would be a silent footgun.
        if self.our_signing_key.is_none() {
            return Err(ProtocolError::InvalidState);
        }

        let sender_key = self
            .our_sender_key
            .as_mut()
            .ok_or_else(|| ProtocolError::InvalidState)?;

        // Fail closed when rotation is required; never rotate silently.
        if sender_key.message_number > 1000 || sender_key.is_expired() {
            return Err(ProtocolError::Expired);
        }

        let message_key = sender_key.next_message_key()?;

        let crypto = CryptoHandler::new(&message_key)?;
        let ciphertext = crypto.encrypt(plaintext, &self.group_id)?;

        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .unwrap_or_else(|e| {
                tracing::error!("clock regression: {:?}", e);
                std::time::Duration::from_secs(u64::MAX / 2)
            })
            .as_secs();

        let mut message = GroupMessage {
            group_id: self.group_id,
            sender_key_id: sender_key.key_id,
            message_number: (sender_key.message_number - 1) as u32,
            ciphertext,
            epoch: self.epoch,
            timestamp,
            sender_signature: Vec::new(), // filled below after signing
        };
        // Sign the message (mandatory; checked above).
        {
            use ed25519_dalek::{Signer, SigningKey};
            let sk_bytes = self
                .our_signing_key
                .as_ref()
                .ok_or(ProtocolError::InvalidState)?;
            let sk = SigningKey::from_bytes(sk_bytes);
            let payload = message.signable_bytes();
            let sig = sk.sign(&payload);
            message.sender_signature = sig.to_bytes().to_vec();
        }

        self.touch();

        Ok(message)
    }

    /// Decrypt a group message
    pub fn decrypt(
        &mut self,
        message: &GroupMessage,
        sender_public_key: &[u8; 32],
    ) -> ProtocolResult<Vec<u8>> {
        // Validate message
        message.validate()?;

        // Check group ID
        if !constant_time_eq(&message.group_id, &self.group_id) {
            return Err(ProtocolError::InvalidMessage);
        }

        // Check epoch
        if message.epoch < self.epoch {
            return Err(ProtocolError::InvalidMessage);
        }

        // Verify sender's Ed25519 signature before deriving any keys.
        // any peer with a valid sender_key_id can forge messages.
        if !message.sender_signature.is_empty() {
            use ed25519_dalek::{Signature, Verifier, VerifyingKey};
            let vk = VerifyingKey::from_bytes(sender_public_key)
                .map_err(|_| ProtocolError::InvalidKey)?;
            let sig_bytes: [u8; 64] = message
                .sender_signature
                .as_slice()
                .try_into()
                .map_err(|_| ProtocolError::InvalidMessage)?;
            let sig = Signature::from_bytes(&sig_bytes);
            let payload = message.signable_bytes();
            vk.verify(&payload, &sig)
                .map_err(|_| ProtocolError::AuthenticationFailed)?;
        } else {
            // Reject unsigned group messages
            return Err(ProtocolError::AuthenticationFailed);
        }

        let stored_key = self
            .sender_keys
            .get(sender_public_key)
            .ok_or_else(|| ProtocolError::KeyNotFound)?
            .clone();

        // Check if key ID matches
        if stored_key.key_id != message.sender_key_id {
            return Err(ProtocolError::InvalidMessage);
        }

        // Transactional decrypt (audit H10): derive on a clone and commit
        // only after AEAD verification succeeds, so a tampered/replayed
        // message cannot burn chain keys and desync the sender.
        let mut work = stored_key;

        if u64::from(message.message_number) < work.message_number {
            // Already-consumed message number (replay). The Rust receiver
            // has no skipped-key cache (Python does); older out-of-order
            // messages are rejected rather than desyncing state.
            return Err(ProtocolError::InvalidMessage);
        }

        // Bound the number of skipped messages to prevent DoS.
        // checked_add: a stored counter near u32::MAX must not
        // overflow-panic (audit H7).
        const MAX_SKIP_GROUP: u64 = 500;
        let limit = work
            .message_number
            .checked_add(MAX_SKIP_GROUP)
            .ok_or(ProtocolError::MaxSkippedMessagesExceeded)?;
        if u64::from(message.message_number) > limit {
            return Err(ProtocolError::MaxSkippedMessagesExceeded);
        }
        // Derive message keys until we reach the target (on the clone)
        while work.message_number < message.message_number.into() {
            work.next_message_key()?;
        }

        let message_key = work.next_message_key()?;
        let crypto = CryptoHandler::new(&message_key)?;

        let plaintext = crypto
            .decrypt(&message.ciphertext, &self.group_id)
            .map_err(ProtocolError::from)?;

        // AEAD succeeded — commit advanced state.
        self.sender_keys.insert(*sender_public_key, work);

        self.touch();

        Ok(plaintext)
    }

    /// Import a sender key from another member
    pub fn import_sender_key(
        &mut self,
        public_key: [u8; 32],
        key: SenderKey,
    ) -> ProtocolResult<()> {
        // Validate key
        if key.is_expired() {
            return Err(ProtocolError::Expired);
        }

        // : Epoch rollback protection.
        //  replay an old SenderKeyDistributionMessage with a lower
        // key_id to force a weaker or reused key. Reject any imported key whose key_id
        // is less than or equal to the currently stored key_id for this sender.
        if let Some(existing) = self.sender_keys.get(&public_key) {
            if key.key_id <= existing.key_id {
                tracing::warn!(
                    "import_sender_key: rejecting key_id={} for sender {:?} — \
                     current key_id={} (possible epoch rollback attack)",
                    key.key_id,
                    &public_key[..4],
                    existing.key_id
                );
                return Err(ProtocolError::InvalidArgument);
            }
        }

        self.sender_keys.insert(public_key, key);
        self.touch();
        Ok(())
    }

    /// Install a sender key from a signed distribution message (wire format v2).
    ///
    /// Mirrors the Python SDK: verifies the signature, group match, recipient
    /// binding, membership (when the member list is populated), key-ID
    /// rollback, and installs the chain at the exact signed
    /// ``sender_message_number``.
    pub fn process_key_distribution(
        &mut self,
        msg: &SenderKeyMessage,
        our_x25519: &StaticSecret,
        their_ephemeral_public_key: &PublicKey,
        expected_sender: Option<&[u8; 32]>,
    ) -> ProtocolResult<()> {
        // Structural + freshness validation (signature length, sizes,
        // timestamp window). Previously skipped, so expired distribution
        // messages were accepted.
        msg.validate()?;
        if !msg.verify_signature(&msg.sender_public_key) {
            return Err(ProtocolError::InvalidSignature);
        }
        if msg.group_id != self.group_id {
            return Err(ProtocolError::InvalidMessage);
        }
        if let Some(expected) = expected_sender {
            if msg.sender_public_key != *expected {
                return Err(ProtocolError::InvalidMessage);
            }
        }
        if !self.members.is_empty() && !self.members.contains(&msg.sender_public_key) {
            return Err(ProtocolError::InvalidMessage);
        }
        // Recipient binding: if the message binds a recipient, it must be us.
        let our_pub = PublicKey::from(our_x25519);
        if msg.recipient_public_key != [0u8; 32] && msg.recipient_public_key != our_pub.to_bytes() {
            return Err(ProtocolError::InvalidMessage);
        }

        // Ephemeral-key binding: the DH must use the SIGNED ephemeral key
        // inside the message. The out-of-band parameter is retained for
        // API compatibility but must agree with the signed field.
        if their_ephemeral_public_key.as_bytes() != &msg.ephemeral_public_key {
            return Err(ProtocolError::InvalidMessage);
        }
        crate::crypto::validate_public_key(&msg.ephemeral_public_key)
            .map_err(|_| ProtocolError::InvalidKey)?;

        // Derive the chain key: X25519(our static, signed ephemeral) -> HKDF ->
        // ChaCha20-Poly1305 decrypt.
        let signed_ephemeral = PublicKey::from(msg.ephemeral_public_key);
        let shared = our_x25519.diffie_hellman(&signed_ephemeral);
        let mut enc_key = [0u8; 32];
        Hkdf::<Sha256>::new(None, shared.as_bytes())
            .expand(b"SibnaGroupKeyDistribute_v3", &mut enc_key)
            .map_err(|_| ProtocolError::KeyDerivationFailed)?;
        let crypto = CryptoHandler::new(&enc_key)?;
        let chain_key = crypto
            .decrypt(&msg.encrypted_key, &[])
            .map_err(ProtocolError::from)?;

        // Key-ID rollback protection.
        if let Some(existing) = self.sender_keys.get(&msg.sender_public_key) {
            if msg.key_id <= existing.key_id {
                return Err(ProtocolError::InvalidArgument);
            }
        }

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| ProtocolError::InternalError)?
            .as_secs();

        self.sender_keys.insert(
            msg.sender_public_key,
            SenderKey {
                chain_key: chain_key.to_vec(),
                message_number: msg.sender_message_number,
                expiration: Some(now + SenderKey::DEFAULT_EXPIRATION_SECS),
                created_at: now,
                key_id: msg.key_id,
            },
        );
        self.touch();
        Ok(())
    }

    /// Update last activity
    fn touch(&mut self) {
        self.last_activity = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_else(|e| {
                tracing::error!("clock regression: {:?}", e);
                std::time::Duration::from_secs(u64::MAX / 2)
            })
            .as_secs();
    }

    /// Get member count
    pub fn member_count(&self) -> usize {
        self.members.len()
    }

    /// Check if a member exists
    pub fn has_member(&self, public_key: &[u8; 32]) -> bool {
        self.members.iter().any(|m| constant_time_eq(m, public_key))
    }

    /// Get session age in seconds
    pub fn age_secs(&self) -> u64 {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_else(|e| {
                tracing::error!("clock regression: {:?}", e);
                std::time::Duration::from_secs(u64::MAX / 2)
            })
            .as_secs();

        now.saturating_sub(self.created_at)
    }
}

impl Zeroize for GroupSession {
    fn zeroize(&mut self) {
        self.group_id.zeroize();
        self.our_sender_key = None;
        self.sender_keys.clear();
        self.members.clear();
        self.epoch = 0;
    }
}

impl ZeroizeOnDrop for GroupSession {}

/// Group Message
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct GroupMessage {
    /// Group ID
    pub group_id: GroupId,
    /// Sender key identifier
    pub sender_key_id: u32,
    /// Message number
    pub message_number: u32,
    /// Encrypted content
    #[serde(with = "serde_bytes")]
    pub ciphertext: Vec<u8>,
    /// Group epoch
    pub epoch: u64,
    /// Timestamp
    pub timestamp: u64,
    /// Ed25519 signature over signable_bytes() by the sender's identity key.
    /// Added to prevent sender impersonation — any group member (or a
    /// compromised server) could forge messages without this signature.
    #[serde(with = "serde_bytes")]
    pub sender_signature: Vec<u8>,
}

impl GroupMessage {
    /// Returns the canonical byte sequence that the sender must sign.
    /// Covers: group_id || sender_key_id || message_number || epoch ||
    ///         timestamp || first 32 bytes of ciphertext hash.
    pub fn signable_bytes(&self) -> Vec<u8> {
        use sha2::Digest;
        let mut hasher = Sha256::new();
        hasher.update(&self.ciphertext);
        let ct_hash: [u8; 32] = hasher.finalize().into();

        let mut buf = Vec::with_capacity(32 + 4 + 4 + 8 + 8 + 32);
        buf.extend_from_slice(&self.group_id);
        buf.extend_from_slice(&self.sender_key_id.to_le_bytes());
        buf.extend_from_slice(&self.message_number.to_le_bytes());
        buf.extend_from_slice(&self.epoch.to_le_bytes());
        buf.extend_from_slice(&self.timestamp.to_le_bytes());
        buf.extend_from_slice(&ct_hash);
        buf
    }

    /// Validate the message
    pub fn validate(&self) -> ProtocolResult<()> {
        // Reject unsigned messages
        if self.sender_signature.is_empty() {
            return Err(ProtocolError::AuthenticationFailed);
        }

        // Check timestamp
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| ProtocolError::InternalError)?
            .as_secs();

        if self.timestamp > now + 300 {
            // 5 minutes in future
            return Err(ProtocolError::InvalidMessage);
        }

        if now > self.timestamp + 86400 {
            // 1 day old
            return Err(ProtocolError::Expired);
        }

        // Check ciphertext size
        if self.ciphertext.len() > MAX_GROUP_MESSAGE_SIZE + 1024 {
            return Err(ProtocolError::InvalidMessage);
        }

        Ok(())
    }

    /// Serialize to the canonical wire format (must match the Python SDK
    /// `GroupMessage.to_bytes` byte-for-byte):
    ///   group_id(32) || sender_key_id(u32 LE) || message_number(u32 LE) ||
    ///   epoch(u64 LE) || timestamp(u64 LE) || ct_len(u32 LE) || ciphertext ||
    ///   sig_len(u32 LE) || signature
    pub fn to_bytes(&self) -> ProtocolResult<Vec<u8>> {
        let mut buf = Vec::with_capacity(
            32 + 4 + 4 + 8 + 8 + 4 + self.ciphertext.len() + 4 + self.sender_signature.len(),
        );
        buf.extend_from_slice(&self.group_id);
        buf.extend_from_slice(&self.sender_key_id.to_le_bytes());
        buf.extend_from_slice(&self.message_number.to_le_bytes());
        buf.extend_from_slice(&self.epoch.to_le_bytes());
        buf.extend_from_slice(&self.timestamp.to_le_bytes());
        buf.extend_from_slice(&(self.ciphertext.len() as u32).to_le_bytes());
        buf.extend_from_slice(&self.ciphertext);
        buf.extend_from_slice(&(self.sender_signature.len() as u32).to_le_bytes());
        buf.extend_from_slice(&self.sender_signature);
        Ok(buf)
    }

    /// Deserialize from the canonical wire format (bounds-checked, exact
    /// consumption — mirrors the Python parser).
    pub fn from_bytes(data: &[u8]) -> ProtocolResult<Self> {
        fn need(data: &[u8], offset: usize, n: usize) -> ProtocolResult<()> {
            if data.len() - offset < n {
                return Err(ProtocolError::InvalidMessage);
            }
            Ok(())
        }
        let mut offset = 0usize;
        need(data, offset, 32)?;
        let mut group_id = [0u8; 32];
        group_id.copy_from_slice(&data[offset..offset + 32]);
        offset += 32;
        need(data, offset, 4)?;
        let sender_key_id = u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap());
        offset += 4;
        need(data, offset, 4)?;
        let message_number = u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap());
        offset += 4;
        need(data, offset, 8)?;
        let epoch = u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap());
        offset += 8;
        need(data, offset, 8)?;
        let timestamp = u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap());
        offset += 8;
        need(data, offset, 4)?;
        let ct_len = u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;
        if ct_len > MAX_GROUP_MESSAGE_SIZE + 1024 {
            return Err(ProtocolError::InvalidMessage);
        }
        need(data, offset, ct_len)?;
        let ciphertext = data[offset..offset + ct_len].to_vec();
        offset += ct_len;
        need(data, offset, 4)?;
        let sig_len = u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;
        if sig_len != 64 {
            return Err(ProtocolError::InvalidMessage);
        }
        need(data, offset, sig_len)?;
        let sender_signature = data[offset..offset + sig_len].to_vec();
        offset += sig_len;
        if offset != data.len() {
            return Err(ProtocolError::InvalidMessage);
        }
        Ok(Self {
            group_id,
            sender_key_id,
            message_number,
            ciphertext,
            epoch,
            timestamp,
            sender_signature,
        })
    }
}

/// Group Manager - Handles multiple groups
#[derive(Clone, Serialize, Deserialize)]
pub struct GroupManager {
    groups: HashMap<GroupId, GroupSession>,
    master_key: [u8; 32],
    max_groups: usize,
}

impl GroupManager {
    /// Maximum number of groups per user
    pub const DEFAULT_MAX_GROUPS: usize = 100;

    /// Create a new group manager
    pub fn new(master_key: &[u8; 32]) -> ProtocolResult<Self> {
        Ok(Self {
            groups: HashMap::new(),
            master_key: *master_key,
            max_groups: Self::DEFAULT_MAX_GROUPS,
        })
    }

    /// Create a new group
    /// Create a new group session
    pub fn create_group(&mut self, group_id: GroupId) -> ProtocolResult<&mut GroupSession> {
        // Check group limit
        if self.groups.len() >= self.max_groups {
            return Err(ProtocolError::InvalidArgument);
        }

        let mut session = GroupSession::new(group_id, MAX_GROUP_SIZE);
        session.initialize_sender_key()?;

        self.groups.insert(group_id, session);
        self.groups
            .get_mut(&group_id)
            .ok_or(crate::error::ProtocolError::InternalError)
    }

    /// Get a group session
    pub fn get_group(&self, group_id: &GroupId) -> Option<&GroupSession> {
        self.groups.get(group_id)
    }

    /// Get a mutable group session
    pub fn get_group_mut(&mut self, group_id: &GroupId) -> Option<&mut GroupSession> {
        self.groups.get_mut(group_id)
    }

    /// Leave a group
    pub fn leave_group(&mut self, group_id: &GroupId) {
        self.groups.remove(group_id);
    }

    /// List all groups
    pub fn list_groups(&self) -> Vec<&GroupId> {
        self.groups.keys().collect()
    }

    /// Get group count
    pub fn group_count(&self) -> usize {
        self.groups.len()
    }

    /// Prune inactive groups
    pub fn prune_inactive(&mut self, max_age_secs: u64) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_else(|e| {
                tracing::error!("clock regression: {:?}", e);
                std::time::Duration::from_secs(u64::MAX / 2)
            })
            .as_secs();

        self.groups
            .retain(|_, g| now - g.last_activity < max_age_secs);
    }
}

impl Zeroize for GroupManager {
    fn zeroize(&mut self) {
        self.master_key.zeroize();
        for (_, group) in &mut self.groups {
            group.zeroize();
        }
        self.groups.clear();
    }
}

impl ZeroizeOnDrop for GroupManager {}

impl Drop for GroupManager {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Custom serialization for bytes
mod serde_bytes {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let bytes: Vec<u8> = serde::Deserialize::deserialize(deserializer)?;
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sender_key_creation() {
        let key = SenderKey::new(1);
        assert!(key.is_ok());
    }

    #[test]
    fn test_sender_key_derivation() {
        let mut key = SenderKey::new(1).unwrap();

        let mk1 = key.next_message_key().unwrap();
        let mk2 = key.next_message_key().unwrap();

        assert_ne!(mk1, mk2);
        assert_eq!(key.message_number, 2);
    }

    #[test]
    fn test_sender_key_expiration() {
        let mut key = SenderKey::with_expiration(1, 1).unwrap(); // 1 second expiration

        // Should work initially
        assert!(key.next_message_key().is_ok());

        // Wait for expiration
        std::thread::sleep(std::time::Duration::from_secs(2));

        // Should fail after expiration
        assert!(key.is_expired());
        assert!(key.next_message_key().is_err());
    }

    #[test]
    fn test_group_session_creation() {
        let group_id = [0u8; 32];
        let mut session = GroupSession::new(group_id, 100);

        assert!(session.initialize_sender_key().is_ok());
        assert!(session.our_sender_key.is_some());
    }

    #[test]
    fn test_group_encryption() {
        let group_id = [0x42u8; 32];
        let mut session = GroupSession::new(group_id, 100);
        session.initialize_sender_key().unwrap();
        session.set_signing_key([0x42u8; 32]);

        let plaintext = b"Hello Group!";
        let message = session.encrypt(plaintext);

        assert!(message.is_ok());
        assert_eq!(message.unwrap().sender_signature.len(), 64);
    }

    #[test]
    fn test_group_encrypt_requires_signing_key() {
        let group_id = [0x42u8; 32];
        let mut session = GroupSession::new(group_id, 100);
        session.initialize_sender_key().unwrap();
        // No signing key configured: encrypt must fail closed.
        assert!(session.encrypt(b"unsigned").is_err());
    }

    #[test]
    fn test_group_rotation_required_not_silent() {
        let group_id = [0x42u8; 32];
        let mut session = GroupSession::new(group_id, 100);
        session.initialize_sender_key().unwrap();
        session.set_signing_key([0x42u8; 32]);

        // Beyond the per-key message bound: encrypt must refuse (not
        // silently rotate, which would strand receivers on the old key).
        session.our_sender_key.as_mut().unwrap().message_number = 1001;
        assert!(session.encrypt(b"too far").is_err());

        // Explicit rotation unblocks encryption under the new key_id.
        session.rotate_sender_key().unwrap();
        let msg = session.encrypt(b"after rotation").unwrap();
        assert_eq!(msg.sender_key_id, 2);
    }

    #[test]
    fn test_group_member_management() {
        let group_id = [0u8; 32];
        let mut session = GroupSession::new(group_id, 100);

        let member1 = [1u8; 32];
        let member2 = [2u8; 32];

        assert!(session.add_member(member1).is_ok());
        assert!(session.add_member(member2).is_ok());
        assert_eq!(session.member_count(), 2);

        assert!(session.remove_member(&member1).is_ok());
        assert_eq!(session.member_count(), 1);
    }

    #[test]
    fn test_group_size_limit() {
        let group_id = [0u8; 32];
        let mut session = GroupSession::new(group_id, 2);

        assert!(session.add_member([1u8; 32]).is_ok());
        assert!(session.add_member([2u8; 32]).is_ok());
        assert!(session.add_member([3u8; 32]).is_err()); // Should fail
    }

    #[test]
    fn test_group_manager() {
        let master_key = [0x42u8; 32];
        let mut manager = GroupManager::new(&master_key).unwrap();

        let group_id = [0u8; 32];
        assert!(manager.create_group(group_id).is_ok());
        assert_eq!(manager.group_count(), 1);

        let group = manager.get_group(&group_id);
        assert!(group.is_some());
    }

    #[test]
    fn test_group_message_roundtrip() {
        let group_id = [0x42u8; 32];
        let message = GroupMessage {
            group_id,
            sender_key_id: 1,
            message_number: 100,
            ciphertext: vec![1, 2, 3, 4, 5],
            epoch: 1,
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            sender_signature: vec![7u8; 64],
        };

        let bytes = message.to_bytes().unwrap();
        let parsed = GroupMessage::from_bytes(&bytes).unwrap();

        assert_eq!(message.ciphertext, parsed.ciphertext);
        assert_eq!(message.sender_key_id, parsed.sender_key_id);
    }
}
