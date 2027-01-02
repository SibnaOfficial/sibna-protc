//! Wire v4 primitives (Phase P-B): bundle v4, sealed sender, mailbox
//! tokens, padding buckets, and the v4 encrypted-header transform.
//!
//! This module implements `WIRE_V4_SPECIFICATION.md` as pure, testable
//! building blocks. The v3 types/paths are untouched: v4 is additive here
//! (new bundle format, new envelope, new header transform) and is only
//! *negotiated* into session use by the v4 session paths. Nothing in this
//! module performs network I/O.

use crate::error::{ProtocolError, ProtocolResult};
use crate::ratchet::RatchetHeader;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::ChaCha20Poly1305;
use ed25519_dalek::{Signature, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

type HmacSha256 = Hmac<Sha256>;

pub const WIRE_VERSION_V4: u8 = 4;
pub const FEATURE_PQ: u8 = 0x01;
pub const FEATURE_ENC_HEADER: u8 = 0x02;
pub const FEATURE_SEALED_SENDER: u8 = 0x04;
pub const FEATURE_PADDING: u8 = 0x08;
pub const FEATURE_COVER: u8 = 0x10;
pub const FEATURE_INNER_SIGNATURE: u8 = 0x20;
/// Features every v4 session MUST negotiate (spec section 2).
pub const REQUIRED_FEATURES_V4: u8 = FEATURE_ENC_HEADER | FEATURE_SEALED_SENDER;

const BUNDLE_MAGIC: &[u8; 4] = b"SIB4";
const SPK_DOMAIN_V4: &[u8] = b"SibnaSignedPreKey_v4";
const DEVICE_DOMAIN_V4: &[u8] = b"SibnaDeviceV4_v1";
const BUNDLE_DOMAIN_V4: &[u8] = b"SibnaBundleV4_v1";
const SEALED_SALT_V4: &[u8] = b"SibnaSealedV4";
const SEALED_INFO_V4: &[u8] = b"SibnaSealedSenderV4";
const MAILBOX_DOMAIN_V4: &[u8] = b"SibnaMailboxV4\x00";

fn err_invalid() -> ProtocolError {
    ProtocolError::InvalidMessage
}

fn verify_ed(pubkey: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> ProtocolResult<()> {
    let vk = VerifyingKey::from_bytes(pubkey).map_err(|_| ProtocolError::InvalidKey)?;
    vk.verify(msg, &Signature::from_bytes(sig))
        .map_err(|_| ProtocolError::InvalidSignature)
}

// --- Bundle v4 ---------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct BundleV4 {
    pub features: u8,
    pub min_wire: u8,
    pub pq_policy: u8, // 0 = optional, 1 = required
    pub identity_key: [u8; 32],
    pub x25519_identity_key: [u8; 32],
    pub signed_prekey: [u8; 32],
    pub spk_signature: [u8; 64],
    pub bundle_id: [u8; 16],
    pub issued_at: u64,
    pub expiration: u64,
    pub device_id: u32,
    pub root_identity_key: [u8; 32],
    pub device_signature: [u8; 64],
    pub onetime_prekey: Option<[u8; 32]>,
    pub pq_public_key: Option<Vec<u8>>,
    pub sealed_sender_pub: [u8; 32],
    pub mailbox_token: [u8; 32],
    pub mailbox_epoch: u64,
    pub bundle_signature: [u8; 64],
}

impl BundleV4 {
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        identity: &SigningKey,
        root: &SigningKey,
        x25519_identity_key: [u8; 32],
        signed_prekey: [u8; 32],
        features: u8,
        pq_policy: u8,
        device_id: u32,
        onetime_prekey: Option<[u8; 32]>,
        pq_public_key: Option<Vec<u8>>,
        sealed_sender_pub: [u8; 32],
        mailbox_token: [u8; 32],
        mailbox_epoch: u64,
        issued_at: u64,
        expiration: u64,
    ) -> Self {
        use ed25519_dalek::Signer;
        let identity_key = identity.verifying_key().to_bytes();
        let root_identity_key = root.verifying_key().to_bytes();

        let mut spk_payload = Vec::with_capacity(SPK_DOMAIN_V4.len() + 32);
        spk_payload.extend_from_slice(SPK_DOMAIN_V4);
        spk_payload.extend_from_slice(&signed_prekey);
        let spk_signature = identity.sign(&spk_payload).to_bytes();

        let mut dev_payload = Vec::with_capacity(DEVICE_DOMAIN_V4.len() + 32 + 4);
        dev_payload.extend_from_slice(DEVICE_DOMAIN_V4);
        dev_payload.extend_from_slice(&identity_key);
        dev_payload.extend_from_slice(&device_id.to_le_bytes());
        let device_signature = root.sign(&dev_payload).to_bytes();

        let mut bundle_id = [0u8; 16];
        use rand_core::{OsRng, RngCore};
        OsRng.fill_bytes(&mut bundle_id);

        let mut bundle = Self {
            features,
            min_wire: WIRE_VERSION_V4,
            pq_policy,
            identity_key,
            x25519_identity_key,
            signed_prekey,
            spk_signature,
            bundle_id,
            issued_at,
            expiration,
            device_id,
            root_identity_key,
            device_signature,
            onetime_prekey,
            pq_public_key,
            sealed_sender_pub,
            mailbox_token,
            mailbox_epoch,
            bundle_signature: [0u8; 64],
        };
        let payload = bundle.signed_payload();
        let mut signed = Vec::with_capacity(BUNDLE_DOMAIN_V4.len() + payload.len());
        signed.extend_from_slice(BUNDLE_DOMAIN_V4);
        signed.extend_from_slice(&payload);
        bundle.bundle_signature = identity.sign(&signed).to_bytes();
        bundle
    }

    /// Canonical body covered by the bundle signature (spec section 3
    /// fields 1..20, starting with the magic). The signature itself signs
    /// `BUNDLE_DOMAIN_V4 || signed_payload()`.
    pub fn signed_payload(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(BUNDLE_MAGIC);
        out.push(WIRE_VERSION_V4);
        out.push(self.features);
        out.push(self.min_wire);
        out.push(self.pq_policy);
        out.extend_from_slice(&self.identity_key);
        out.extend_from_slice(&self.x25519_identity_key);
        out.extend_from_slice(&self.signed_prekey);
        out.extend_from_slice(&self.spk_signature);
        out.extend_from_slice(&self.bundle_id);
        out.extend_from_slice(&self.issued_at.to_le_bytes());
        out.extend_from_slice(&self.expiration.to_le_bytes());
        out.extend_from_slice(&self.device_id.to_le_bytes());
        out.extend_from_slice(&self.root_identity_key);
        out.extend_from_slice(&self.device_signature);
        match &self.onetime_prekey {
            Some(opk) => {
                out.push(1);
                out.extend_from_slice(opk);
            }
            None => out.push(0),
        }
        match &self.pq_public_key {
            Some(pk) => {
                out.push(1);
                out.extend_from_slice(&(pk.len() as u32).to_le_bytes());
                out.extend_from_slice(pk);
            }
            None => out.push(0),
        }
        out.extend_from_slice(&self.sealed_sender_pub);
        out.extend_from_slice(&self.mailbox_token);
        out.extend_from_slice(&self.mailbox_epoch.to_le_bytes());
        out
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.signed_payload();
        out.extend_from_slice(&self.bundle_signature);
        out
    }

    pub fn from_bytes(data: &[u8]) -> ProtocolResult<Self> {
        let mut off = 0usize;
        let take = |data: &[u8], off: &mut usize, n: usize| -> ProtocolResult<Vec<u8>> {
            if data.len() < *off + n {
                return Err(err_invalid());
            }
            let slice = data[*off..*off + n].to_vec();
            *off += n;
            Ok(slice)
        };
        let arr32 = |d: &[u8], o: &mut usize| -> ProtocolResult<[u8; 32]> {
            take(d, o, 32)?.try_into().map_err(|_| err_invalid())
        };
        let arr64 = |d: &[u8], o: &mut usize| -> ProtocolResult<[u8; 64]> {
            take(d, o, 64)?.try_into().map_err(|_| err_invalid())
        };
        let arr16 = |d: &[u8], o: &mut usize| -> ProtocolResult<[u8; 16]> {
            take(d, o, 16)?.try_into().map_err(|_| err_invalid())
        };
        let u64le = |d: &[u8], o: &mut usize| -> ProtocolResult<u64> {
            Ok(u64::from_le_bytes(
                take(d, o, 8)?.try_into().map_err(|_| err_invalid())?,
            ))
        };
        let u32le = |d: &[u8], o: &mut usize| -> ProtocolResult<u32> {
            Ok(u32::from_le_bytes(
                take(d, o, 4)?.try_into().map_err(|_| err_invalid())?,
            ))
        };

        if take(data, &mut off, 4)? != BUNDLE_MAGIC {
            return Err(err_invalid());
        }
        let version = take(data, &mut off, 1)?[0];
        if version != WIRE_VERSION_V4 {
            return Err(err_invalid());
        }
        let features = take(data, &mut off, 1)?[0];
        let min_wire = take(data, &mut off, 1)?[0];
        let pq_policy = take(data, &mut off, 1)?[0];
        let identity_key = arr32(data, &mut off)?;
        let x25519_identity_key = arr32(data, &mut off)?;
        let signed_prekey = arr32(data, &mut off)?;
        let spk_signature = arr64(data, &mut off)?;
        let bundle_id = arr16(data, &mut off)?;
        let issued_at = u64le(data, &mut off)?;
        let expiration = u64le(data, &mut off)?;
        let device_id = u32le(data, &mut off)?;
        let root_identity_key = arr32(data, &mut off)?;
        let device_signature = arr64(data, &mut off)?;
        let onetime_prekey = if take(data, &mut off, 1)?[0] == 1 {
            Some(arr32(data, &mut off)?)
        } else {
            None
        };
        let pq_public_key = if take(data, &mut off, 1)?[0] == 1 {
            let len = u32le(data, &mut off)? as usize;
            Some(take(data, &mut off, len)?)
        } else {
            None
        };
        let sealed_sender_pub = arr32(data, &mut off)?;
        let mailbox_token = arr32(data, &mut off)?;
        let mailbox_epoch = u64le(data, &mut off)?;
        let bundle_signature = arr64(data, &mut off)?;
        if off != data.len() {
            return Err(err_invalid()); // exact consumption
        }
        Ok(Self {
            features,
            min_wire,
            pq_policy,
            identity_key,
            x25519_identity_key,
            signed_prekey,
            spk_signature,
            bundle_id,
            issued_at,
            expiration,
            device_id,
            root_identity_key,
            device_signature,
            onetime_prekey,
            pq_public_key,
            sealed_sender_pub,
            mailbox_token,
            mailbox_epoch,
            bundle_signature,
        })
    }

    /// Full verification BEFORE any DH (spec section 3): expiry, SPK
    /// signature, device signature, whole-bundle signature, consistency.
    pub fn validate(&self, now_unix: u64) -> ProtocolResult<()> {
        if self.expiration < now_unix {
            return Err(ProtocolError::InvalidMessage);
        }
        if self.min_wire > WIRE_VERSION_V4 {
            return Err(ProtocolError::InvalidMessage);
        }
        // PQ presence must mirror the advertised feature bit.
        let pq_bit = self.features & FEATURE_PQ != 0;
        if pq_bit != self.pq_public_key.is_some() {
            return Err(ProtocolError::InvalidMessage);
        }
        if let Some(pk) = &self.pq_public_key {
            if pk.len() != 1184 {
                return Err(ProtocolError::InvalidMessage);
            }
        }
        let mut spk_payload = Vec::with_capacity(SPK_DOMAIN_V4.len() + 32);
        spk_payload.extend_from_slice(SPK_DOMAIN_V4);
        spk_payload.extend_from_slice(&self.signed_prekey);
        verify_ed(&self.identity_key, &spk_payload, &self.spk_signature)?;

        let mut dev_payload = Vec::with_capacity(DEVICE_DOMAIN_V4.len() + 32 + 4);
        dev_payload.extend_from_slice(DEVICE_DOMAIN_V4);
        dev_payload.extend_from_slice(&self.identity_key);
        dev_payload.extend_from_slice(&self.device_id.to_le_bytes());
        verify_ed(
            &self.root_identity_key,
            &dev_payload,
            &self.device_signature,
        )?;

        let mut payload = Vec::with_capacity(BUNDLE_DOMAIN_V4.len());
        payload.extend_from_slice(BUNDLE_DOMAIN_V4);
        payload.extend_from_slice(&self.signed_payload());
        verify_ed(&self.identity_key, &payload, &self.bundle_signature)
    }

    /// Effective PQ requirement for an initiator talking to this bundle:
    /// bundle-required OR local-required. Downgrade prevention (spec sec. 4).
    pub fn pq_required(&self, local_required: bool) -> bool {
        local_required || self.pq_policy == 1
    }
}

// --- Sealed sender -----------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SealedSenderBox {
    pub eph_pub: [u8; 32],
    pub nonce: [u8; 12],
    pub ct: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SealedSenderPlaintext {
    pub sender_ed: [u8; 32],
    pub sender_x25519: [u8; 32],
    pub sender_device: u32,
    pub sender_signing: [u8; 32],
    pub expiry: u64,
}

fn sealed_key(shared: &[u8]) -> ProtocolResult<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(SEALED_SALT_V4), shared);
    let mut key = [0u8; 32];
    hk.expand(SEALED_INFO_V4, &mut key)
        .map_err(|_| ProtocolError::KeyDerivationFailed)?;
    Ok(key)
}

fn sealed_ad(mailbox_token: &[u8; 32], message_id: &[u8; 16], payload: &[u8]) -> Vec<u8> {
    let mut ad = Vec::with_capacity(32 + 16 + 32);
    ad.extend_from_slice(mailbox_token);
    ad.extend_from_slice(message_id);
    ad.extend_from_slice(&Sha256::digest(payload));
    ad
}

/// Domain-separated identity binding signed inside the sealed box (RT-01):
/// `Sign(sender_ed_key, domain || fields || recipient_ed)`. This proves the
/// claimed Ed25519 identity owns the X25519 key in the same box — without
/// it anyone could seal a box claiming another sender (P-AB RT-01).
pub const SEALED_BIND_DOMAIN_V4: &[u8] = b"SibnaSealedBindV4\x00";

fn sealed_bind_bytes(plain: &SealedSenderPlaintext, recipient_ed: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SEALED_BIND_DOMAIN_V4.len() + 108 + 32);
    out.extend_from_slice(SEALED_BIND_DOMAIN_V4);
    out.extend_from_slice(&plain.sender_ed);
    out.extend_from_slice(&plain.sender_x25519);
    out.extend_from_slice(&plain.sender_device.to_le_bytes());
    out.extend_from_slice(&plain.sender_signing);
    out.extend_from_slice(&plain.expiry.to_le_bytes());
    out.extend_from_slice(recipient_ed);
    out
}

pub fn seal_sender(
    recipient_sealed_pub: &[u8; 32],
    mailbox_token: &[u8; 32],
    message_id: &[u8; 16],
    payload: &[u8],
    plain: &SealedSenderPlaintext,
    signer: &SigningKey,
    recipient_ed: &[u8; 32],
) -> ProtocolResult<SealedSenderBox> {
    use ed25519_dalek::Signer;
    use rand_core::{OsRng, RngCore};
    let eph = StaticSecret::random_from_rng(OsRng);
    let eph_pub = PublicKey::from(&eph).to_bytes();
    let shared = eph.diffie_hellman(&PublicKey::from(*recipient_sealed_pub));
    let key = sealed_key(shared.as_bytes())?;
    let cipher = ChaCha20Poly1305::new((&key).into());
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);

    let mut pt = Vec::with_capacity(32 + 32 + 4 + 32 + 8 + 64);
    pt.extend_from_slice(&plain.sender_ed);
    pt.extend_from_slice(&plain.sender_x25519);
    pt.extend_from_slice(&plain.sender_device.to_le_bytes());
    pt.extend_from_slice(&plain.sender_signing);
    pt.extend_from_slice(&plain.expiry.to_le_bytes());
    // RT-01: Ed25519 identity-binding signature (verified on open).
    let bind_msg = sealed_bind_bytes(plain, recipient_ed);
    pt.extend_from_slice(&signer.sign(&bind_msg).to_bytes());

    let ad = sealed_ad(mailbox_token, message_id, payload);
    let ct = cipher
        .encrypt(
            (&nonce).into(),
            chacha20poly1305::aead::Payload { msg: &pt, aad: &ad },
        )
        .map_err(|_| ProtocolError::EncryptionFailed)?;
    Ok(SealedSenderBox { eph_pub, nonce, ct })
}

pub fn open_sender(
    sealed: &SealedSenderBox,
    recipient_sealed_priv: &StaticSecret,
    mailbox_token: &[u8; 32],
    message_id: &[u8; 16],
    payload: &[u8],
    recipient_ed: &[u8; 32],
) -> ProtocolResult<SealedSenderPlaintext> {
    let shared = recipient_sealed_priv.diffie_hellman(&PublicKey::from(sealed.eph_pub));
    let key = sealed_key(shared.as_bytes())?;
    let cipher = ChaCha20Poly1305::new((&key).into());
    let ad = sealed_ad(mailbox_token, message_id, payload);
    let pt = cipher
        .decrypt(
            (&sealed.nonce).into(),
            chacha20poly1305::aead::Payload {
                msg: &sealed.ct,
                aad: &ad,
            },
        )
        .map_err(|_| ProtocolError::DecryptionFailed)?;
    if pt.len() != 32 + 32 + 4 + 32 + 8 + 64 {
        return Err(err_invalid());
    }
    let mut sender_ed = [0u8; 32];
    sender_ed.copy_from_slice(&pt[0..32]);
    let mut sender_x25519 = [0u8; 32];
    sender_x25519.copy_from_slice(&pt[32..64]);
    let sender_device = u32::from_le_bytes(pt[64..68].try_into().map_err(|_| err_invalid())?);
    let mut sender_signing = [0u8; 32];
    sender_signing.copy_from_slice(&pt[68..100]);
    let expiry = u64::from_le_bytes(pt[100..108].try_into().map_err(|_| err_invalid())?);
    let mut bind_sig = [0u8; 64];
    bind_sig.copy_from_slice(&pt[108..172]);
    let plain = SealedSenderPlaintext {
        sender_ed,
        sender_x25519,
        sender_device,
        sender_signing,
        expiry,
    };
    // RT-01: the Ed25519 identity must prove ownership of the claimed
    // X25519 key for THIS recipient (context binding prevents replay of
    // the proof to another recipient/session).
    let bind_msg = sealed_bind_bytes(&plain, recipient_ed);
    verify_ed(&plain.sender_ed, &bind_msg, &bind_sig)?;
    Ok(plain)
}

// --- Mailbox tokens ----------------------------------------------------------

pub fn mailbox_token(secret: &[u8; 32], epoch: u64, idx: u32) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret).expect("hmac accepts any key");
    mac.update(MAILBOX_DOMAIN_V4);
    mac.update(&epoch.to_le_bytes());
    mac.update(&idx.to_le_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&mac.finalize().into_bytes()[..32]);
    out
}

pub fn mailbox_token_id(token: &[u8; 32]) -> String {
    hex::encode(Sha256::digest(token))
}

pub fn current_mailbox_epoch(now_unix: u64) -> u64 {
    now_unix / 86_400
}

// --- Padding buckets (spec section 10) ---------------------------------------

pub const PADDING_BUCKETS: [usize; 8] = [512, 1024, 2048, 4096, 8192, 16384, 32768, 65536];

pub fn bucket_for(len: usize) -> usize {
    for b in PADDING_BUCKETS {
        if len <= b {
            return b;
        }
    }
    // Beyond the largest bucket: grow in 64 KiB steps.
    let step = 65_536;
    len.div_ceil(step) * step
}

/// Append random fill + u32LE(original length) so the total reaches the
/// next bucket size. Input is the already `pad_message`-framed plaintext.
pub fn pad_to_bucket(padded: &[u8]) -> Vec<u8> {
    use rand_core::{OsRng, RngCore};
    let total = bucket_for(padded.len() + 4).max(padded.len() + 4);
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(padded);
    let fill_len = total - padded.len() - 4;
    let mut fill = vec![0u8; fill_len];
    OsRng.fill_bytes(&mut fill);
    out.extend_from_slice(&fill);
    out.extend_from_slice(&(padded.len() as u32).to_le_bytes());
    out
}

pub fn unpad_bucket(data: &[u8]) -> ProtocolResult<Vec<u8>> {
    if data.len() < 4 {
        return Err(err_invalid());
    }
    let orig_len = u32::from_le_bytes(
        data[data.len() - 4..]
            .try_into()
            .map_err(|_| err_invalid())?,
    ) as usize;
    if orig_len > data.len() - 4 {
        return Err(err_invalid());
    }
    Ok(data[..orig_len].to_vec())
}

// --- Header v4 transform (spec section 7) ------------------------------------

/// `header_key = HMAC-SHA256(chain_key, 0x03)` — same seed family as the
/// v3 symmetric ratchet (`0x01` message key, `0x02` next chain key).
pub fn header_key_for_chain(chain_key: &[u8; 32]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(chain_key).expect("hmac accepts any key");
    mac.update(&[0x03u8]);
    let mut out = [0u8; 32];
    out.copy_from_slice(&mac.finalize().into_bytes()[..32]);
    out
}

/// Encrypt the trailing 24 header bytes (msg_num || prev_len || timestamp).
/// Wire: `dh_pub(32) || nonce(12) || ciphertext(24) || tag(16)` = 84 bytes.
pub fn header_v4_encrypt(header: &RatchetHeader, header_key: &[u8; 32]) -> ProtocolResult<Vec<u8>> {
    use rand_core::{OsRng, RngCore};
    let cipher = ChaCha20Poly1305::new(header_key.into());
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let mut rest = Vec::with_capacity(24);
    rest.extend_from_slice(&header.message_number.to_le_bytes());
    rest.extend_from_slice(&header.previous_chain_length.to_le_bytes());
    rest.extend_from_slice(&header.timestamp.to_le_bytes());
    let ct = cipher
        .encrypt((&nonce).into(), rest.as_ref())
        .map_err(|_| ProtocolError::EncryptionFailed)?;
    let mut out = Vec::with_capacity(84);
    out.extend_from_slice(&header.dh_public);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt a v4 header from the first 84 wire bytes.
pub fn header_v4_decrypt(wire: &[u8], header_key: &[u8; 32]) -> ProtocolResult<RatchetHeader> {
    if wire.len() < 84 {
        return Err(err_invalid());
    }
    let cipher = ChaCha20Poly1305::new(header_key.into());
    let pt = cipher
        .decrypt((&wire[32..44]).into(), &wire[44..84])
        .map_err(|_| ProtocolError::DecryptionFailed)?;
    if pt.len() != 24 {
        return Err(err_invalid());
    }
    let mut dh_public = [0u8; 32];
    dh_public.copy_from_slice(&wire[0..32]);
    Ok(RatchetHeader {
        dh_public,
        message_number: u64::from_le_bytes(pt[0..8].try_into().map_err(|_| err_invalid())?),
        previous_chain_length: u64::from_le_bytes(pt[8..16].try_into().map_err(|_| err_invalid())?),
        timestamp: u64::from_le_bytes(pt[16..24].try_into().map_err(|_| err_invalid())?),
    })
}

// --- Envelope v4 (transport framing, spec section 8) -------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SealedSenderJson {
    pub eph_pub: String,
    pub nonce: String,
    pub ct: String,
}

impl From<&SealedSenderBox> for SealedSenderJson {
    fn from(b: &SealedSenderBox) -> Self {
        Self {
            eph_pub: hex::encode(b.eph_pub),
            nonce: hex::encode(b.nonce),
            ct: hex::encode(&b.ct),
        }
    }
}

impl SealedSenderJson {
    pub fn to_box(&self) -> ProtocolResult<SealedSenderBox> {
        let decode32 = |s: &str| -> ProtocolResult<[u8; 32]> {
            hex::decode(s)
                .map_err(|_| err_invalid())?
                .try_into()
                .map_err(|_| err_invalid())
        };
        let nonce: [u8; 12] = hex::decode(&self.nonce)
            .map_err(|_| err_invalid())?
            .try_into()
            .map_err(|_| err_invalid())?;
        Ok(SealedSenderBox {
            eph_pub: decode32(&self.eph_pub)?,
            nonce,
            ct: hex::decode(&self.ct).map_err(|_| err_invalid())?,
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EnvelopeV4 {
    pub v: u8,
    pub mailbox_token: String,
    pub message_id: String,
    pub payload_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kem_ct_hex: Option<String>,
    pub sealed_sender: SealedSenderJson,
    pub rate_token: String,
    /// Negotiated feature mask (spec §2/§8); older senders may omit (0).
    #[serde(default)]
    pub profile: u8,
    #[serde(default)]
    pub ts: i64,
    #[serde(default)]
    pub compressed: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    fn signing_key_from_seed(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn test_bundle(features: u8, pq_policy: u8, pq: Option<Vec<u8>>) -> BundleV4 {
        let identity = signing_key_from_seed(7);
        let root = signing_key_from_seed(9);
        BundleV4::create(
            &identity,
            &root,
            [0x22; 32],
            [0x33; 32],
            features,
            pq_policy,
            0,
            Some([0x44; 32]),
            pq,
            [0x55; 32],
            [0x66; 32],
            19_000,
            1_700_000_000,
            1_700_000_000 + 86_400,
        )
    }

    #[test]
    fn bundle_v4_roundtrip_and_validate() {
        let b = test_bundle(
            FEATURE_PQ | FEATURE_ENC_HEADER | FEATURE_SEALED_SENDER,
            1,
            Some(vec![0xABu8; 1184]),
        );
        let bytes = b.to_bytes();
        let parsed = BundleV4::from_bytes(&bytes).unwrap();
        parsed.validate(1_700_000_100).unwrap();
        assert_eq!(parsed.identity_key, b.identity_key);
        assert_eq!(parsed.mailbox_epoch, 19_000);
        // Exact consumption: trailing garbage rejected.
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(BundleV4::from_bytes(&longer).is_err());
    }

    #[test]
    fn bundle_v4_tampered_features_rejected() {
        let mut b = test_bundle(
            FEATURE_PQ | FEATURE_ENC_HEADER | FEATURE_SEALED_SENDER,
            1,
            Some(vec![1u8; 1184]),
        );
        // Flip pq_policy to optional (downgrade attempt) without re-signing.
        b.pq_policy = 0;
        assert!(b.validate(1_700_000_100).is_err());
        // Flip a byte in the serialized features field.
        let mut raw = test_bundle(
            FEATURE_PQ | FEATURE_ENC_HEADER | FEATURE_SEALED_SENDER,
            1,
            Some(vec![1u8; 1184]),
        )
        .to_bytes();
        raw[5] = 0; // features byte: strip PQ -> signature must fail
        let parsed = BundleV4::from_bytes(&raw).unwrap();
        assert!(parsed.validate(1_700_000_100).is_err());
    }

    #[test]
    fn bundle_v4_pq_feature_must_mirror_key_presence() {
        let b = test_bundle(
            FEATURE_ENC_HEADER | FEATURE_SEALED_SENDER,
            1,
            Some(vec![2u8; 1184]),
        );
        assert!(b.validate(1_700_000_100).is_err());
    }

    #[test]
    fn sealed_sender_roundtrip_and_wrong_recipient_fails() {
        let recipient = StaticSecret::random_from_rng(OsRng);
        let recipient_pub = PublicKey::from(&recipient).to_bytes();
        let other = StaticSecret::random_from_rng(OsRng);
        let token = [0x11u8; 32];
        let msg_id = [0x22u8; 16];
        let payload = b"ratchet-ciphertext-bytes";
        let recipient_ed = [0xABu8; 32];
        let signer = SigningKey::from_bytes(&[0x33u8; 32]);
        let plain = SealedSenderPlaintext {
            sender_ed: signer.verifying_key().to_bytes(),
            sender_x25519: [0x44; 32],
            sender_device: 3,
            sender_signing: [0x55; 32],
            expiry: 1_700_100_000,
        };
        let sealed = seal_sender(
            &recipient_pub,
            &token,
            &msg_id,
            payload,
            &plain,
            &signer,
            &recipient_ed,
        )
        .unwrap();
        let opened =
            open_sender(&sealed, &recipient, &token, &msg_id, payload, &recipient_ed).unwrap();
        assert_eq!(opened, plain);
        // Wrong recipient key and wrong AD both fail closed.
        assert!(open_sender(&sealed, &other, &token, &msg_id, payload, &recipient_ed).is_err());
        assert!(open_sender(
            &sealed,
            &recipient,
            &token,
            &msg_id,
            b"other",
            &recipient_ed
        )
        .is_err());
        // RT-01: a different signer claiming sender_ed must fail verification.
        let eve = SigningKey::from_bytes(&[0xEEu8; 32]);
        let forged = SealedSenderPlaintext {
            sender_x25519: [0x66; 32],
            ..plain.clone()
        };
        let forged_box = seal_sender(
            &recipient_pub,
            &token,
            &msg_id,
            payload,
            &forged,
            &eve,
            &recipient_ed,
        )
        .unwrap();
        assert!(open_sender(
            &forged_box,
            &recipient,
            &token,
            &msg_id,
            payload,
            &recipient_ed
        )
        .is_err());
        // Binding is recipient-scoped: opening for another recipient fails.
        assert!(open_sender(&sealed, &recipient, &token, &msg_id, payload, &[0xCDu8; 32]).is_err());
    }

    #[test]
    fn mailbox_derivation_is_deterministic_and_epoch_scoped() {
        let secret = [0x42u8; 32];
        let t1 = mailbox_token(&secret, 19_000, 0);
        assert_eq!(t1, mailbox_token(&secret, 19_000, 0));
        assert_ne!(t1, mailbox_token(&secret, 19_000, 1));
        assert_ne!(t1, mailbox_token(&secret, 19_001, 0));
        assert_eq!(mailbox_token_id(&t1).len(), 64);
        assert_eq!(current_mailbox_epoch(19_000 * 86_400 + 5), 19_000);
    }

    #[test]
    fn padding_bucket_roundtrip() {
        let padded = vec![0x5Au8; 100];
        let bucketed = pad_to_bucket(&padded);
        assert_eq!(bucketed.len(), 512);
        assert_eq!(unpad_bucket(&bucketed).unwrap(), padded);
        let big = pad_to_bucket(&vec![1u8; 70_000]);
        assert!(big.len() >= 70_004);
        assert_eq!(unpad_bucket(&big).unwrap().len(), 70_000);
    }

    #[test]
    fn header_v4_roundtrip_and_wrong_key_fails() {
        let chain_key = [0x77u8; 32];
        let hk = header_key_for_chain(&chain_key);
        let header = RatchetHeader {
            dh_public: [0x88; 32],
            message_number: 41,
            previous_chain_length: 7,
            timestamp: 1_700_000_000,
        };
        let enc = header_v4_encrypt(&header, &hk).unwrap();
        assert_eq!(enc.len(), 84);
        assert_eq!(&enc[0..32], &header.dh_public); // DH stays plaintext
        let dec = header_v4_decrypt(&enc, &hk).unwrap();
        assert_eq!(dec.dh_public, header.dh_public);
        assert_eq!(dec.message_number, 41);
        assert_eq!(dec.previous_chain_length, 7);
        assert_eq!(dec.timestamp, 1_700_000_000);
        let wrong = header_key_for_chain(&[0x99u8; 32]);
        assert!(header_v4_decrypt(&enc, &wrong).is_err());
    }
}
