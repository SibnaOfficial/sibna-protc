//! P2P Handshake — unified X3DH without a server
//!
//! Two peers exchange PreKey Bundles and X3DH envelopes directly over TCP
//! and establish a Double Ratchet session without any server involvement.
//!
//! ## Wire protocol (4-message handshake)
//!
//! ```text
//! Initiator (Alice)                    Responder (Bob)
//! ─────────────────                    ───────────────
//!  1. → P2pMsg::Hello  (version, ephemeral_pub, device_id)
//!                         ──────────────────────────────►
//!  (← P2pMsg::Bundle)           2. Bob sends encrypted bundle
//!                         ◄──────────────────────────────
//!  3. → P2pMsg::Envelope   (X3DH ciphertext)
//!                         ──────────────────────────────►
//!                                          4. Bob confirms
//!  (← P2pMsg::Ok)          ◄──────────────────────────────
//! ```
//!
//! ## Unification with X3DH (SIBNA-2026-030)
//!
//! This handshake now uses a **single ephemeral key** per side — the same
//! key that participates in X3DH also protects the transport layer.  The
//! transcript hash is constructed identically to `x3dh_initiator_v3` /
//! `x3dh_responder_v3` so that the external `transcript_hash_ext` binding
//! is a no-op (HKDF-Extract with identical inputs), eliminating the
//! previous mismatch where P2P included both ephemeral keys while X3DH
//! included the signed/one-time prekeys.
//!
//! All `P2pMsg` frames are encoded with `bincode` then framed by the
//! length-delimited codec in `transport.rs`.

use futures::{SinkExt, StreamExt};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

use super::{P2pError, P2pResult};
use crate::{
    handshake::{HandshakeRole, PreKeyBundle},
    keystore::IdentityKeyPair,
    p2p::wire::{decode_msg, encode_msg, P2pMsg, PROTOCOL_VERSION},
    ratchet::DoubleRatchetSession,
    Config,
};

/// Configuration for the P2P handshake phase.
#[derive(Clone, Debug)]
pub struct P2pHandshakeConfig {
    /// Seconds before handshake times out
    pub timeout_secs: u64,
    /// Max frame bytes — must match transport
    pub max_frame_bytes: usize,
    /// Expected peer Ed25519 identity (from P2pConfig).
    ///
    /// **Mandatory**: if `None`, the handshake returns `P2pError::Handshake`
    /// and the connection is **not** established. Callers must pre-exchange
    /// peer identities (safety number QR codes, directory) and set this field
    /// before initiating a P2P connection. See SIBNA-2026-020 + PATCH 17.
    pub expected_peer_identity: Option<[u8; 32]>,
}

impl Default for P2pHandshakeConfig {
    fn default() -> Self {
        Self {
            timeout_secs: 30,
            max_frame_bytes: 10 * 1024 * 1024,
            expected_peer_identity: None,
        }
    }
}

// ── Stealth Handshake Structs (Internal) ──────────────────────────────────

#[derive(serde::Serialize, serde::Deserialize)]
struct StealthBundle {
    responder_ed25519_pub: [u8; 32],
    responder_x25519_pub: [u8; 32],
    responder_device_id: [u8; 16],
    bundle_bytes: Vec<u8>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct StealthEnvelope {
    initiator_ed25519_pub: [u8; 32],
    initiator_x25519_pub: [u8; 32],
    initiator_device_id: [u8; 16],
    signed_prekey_used: [u8; 32],
    onetime_prekey_used: Option<[u8; 32]>,
    #[cfg(feature = "pqc")]
    pq_ciphertext: Option<Vec<u8>>,
    /// Ed25519 signature over the envelope contents (excluding this field)
    /// Domain: "SibnaStealthEnvelope_v1"
    #[serde(with = "crate::crypto::serde_helpers::ed25519_sig")]
    pub envelope_signature: Option<[u8; 64]>,
}

use crate::crypto::{CryptoHandler, SimpleKdf};

/// Derive a transient key for protecting the handshake identity exchange.
///
/// Uses the shared secret from the single ephemeral DH — the same key
/// that participates in X3DH.
fn derive_handshake_key(
    our_ephemeral: &StaticSecret,
    peer_ephemeral_pub: &PublicKey,
) -> P2pResult<CryptoHandler> {
    let shared = our_ephemeral.diffie_hellman(peer_ephemeral_pub);
    let key = SimpleKdf::derive_sha256(shared.as_bytes(), b"SibnaHandshake_v4")
        .map_err(|e| P2pError::Crypto(e.to_string()))?;

    CryptoHandler::new(key.as_ref()).map_err(|e| P2pError::Crypto(e.to_string()))
}

/// Build the P2P transcript hash using the same inputs as X3DH's internal
/// transcript construction.
///
/// This ensures that `transcript_hash_ext` (the P2P outer hash) is combined
/// with the X3DH inner transcript via HKDF in a way that is consistent with
/// the pure-X3DH flow.
fn build_transcript(
    initiator_identity: &[u8; 32],
    initiator_ephemeral: &PublicKey,
    responder_identity: &[u8; 32],
    responder_signed_prekey: &[u8; 32],
    responder_onetime_prekey: Option<&[u8; 32]>,
    initiator_device_id: &[u8; 16],
    responder_device_id: &[u8; 16],
) -> blake3::Hash {
    let mut hasher = blake3::Hasher::new();
    // Match x3dh_initiator_v3 / x3dh_responder_v3 internal transcript order:
    // our_identity, our_ephemeral, peer_identity, peer_signed_prekey,
    // peer_onetime_prekey (optional), our_device_id, peer_device_id
    hasher.update(initiator_identity);
    hasher.update(initiator_ephemeral.as_bytes());
    hasher.update(responder_identity);
    hasher.update(responder_signed_prekey);
    if let Some(opk) = responder_onetime_prekey {
        hasher.update(opk);
    }
    hasher.update(initiator_device_id);
    hasher.update(responder_device_id);
    hasher.finalize()
}

/// Build the signing payload for StealthEnvelope.
/// Domain-separated: "SibnaStealthEnvelope_v1" || envelope_contents_without_signature
fn build_stealth_envelope_signing_payload(envelope: &StealthEnvelope) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(b"SibnaStealthEnvelope_v1");
    payload.extend_from_slice(&envelope.initiator_ed25519_pub);
    payload.extend_from_slice(&envelope.initiator_x25519_pub);
    payload.extend_from_slice(&envelope.initiator_device_id);
    payload.extend_from_slice(&envelope.signed_prekey_used);
    if let Some(opk) = &envelope.onetime_prekey_used {
        payload.push(1);
        payload.extend_from_slice(opk);
    } else {
        payload.push(0);
    }
    #[cfg(feature = "pqc")]
    {
        if let Some(pq_ct) = &envelope.pq_ciphertext {
            payload.push(1);
            payload.extend_from_slice(&(pq_ct.len() as u32).to_le_bytes());
            payload.extend_from_slice(pq_ct);
        } else {
            payload.push(0);
        }
    }
    #[cfg(not(feature = "pqc"))]
    {
        // For compatibility, always add a tag (0 = no PQ)
        payload.push(0);
    }
    payload
}

// ── Initiator side ─────────────────────────────────────────────────────────

/// Run the **initiator** (Alice) side of the P2P handshake.
///
/// Returns a ready `DoubleRatchetSession` and the responder's Ed25519 public
/// key bytes (usable as a stable peer identity).
pub async fn initiator_handshake(
    stream: &mut super::transport::FramedStream,
    identity: &IdentityKeyPair,
    protocol_config: Config,
    handshake_cfg: &P2pHandshakeConfig,
    our_device_id: [u8; 16],
) -> P2pResult<(DoubleRatchetSession, [u8; 32])> {
    let timeout = tokio::time::Duration::from_secs(handshake_cfg.timeout_secs);

    tokio::time::timeout(timeout, async {
        // ── 1. Send Hello (Single Ephemeral + DeviceID) ──────────────
        // One ephemeral key for BOTH transport encryption AND X3DH.
        let alice_ephemeral = StaticSecret::random_from_rng(&mut rand::thread_rng());
        let alice_ephemeral_pub = PublicKey::from(&alice_ephemeral);

        stream
            .send(encode_msg(&P2pMsg::Hello {
                version: PROTOCOL_VERSION,
                ephemeral_pub: *alice_ephemeral_pub.as_bytes(),
                initiator_device_id: our_device_id,
            })?)
            .await
            .map_err(|e| {
                P2pError::Io(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    e.to_string(),
                ))
            })?;

        // ── 2. Receive Bundle (Encrypted) ──────────────────────────────
        let frame = stream
            .next()
            .await
            .ok_or(P2pError::Disconnected)?
            .map_err(|e| P2pError::Framing(e.to_string()))?;

        let (bob_ephemeral_pub, encrypted_bundle) = match decode_msg(&frame)? {
            P2pMsg::Bundle {
                ephemeral_pub,
                encrypted_bundle,
            } => {
                let pub_key = PublicKey::from(ephemeral_pub);
                crate::crypto::validate_public_key(pub_key.as_bytes())
                    .map_err(|_| P2pError::Handshake("invalid responder ephemeral key".into()))?;
                (pub_key, encrypted_bundle)
            }
            P2pMsg::Error { reason } => return Err(P2pError::Handshake(reason)),
            other => {
                return Err(P2pError::InvalidMessage(format!(
                    "expected Bundle, got {:?}",
                    other
                )))
            }
        };

        let handler = derive_handshake_key(&alice_ephemeral, &bob_ephemeral_pub)?;

        let bundle_payload = handler
            .decrypt(&encrypted_bundle, b"handshake_bundle")
            .map_err(|_| P2pError::Handshake("failed to decrypt bundle".into()))?;
        let stealth_bundle: StealthBundle =
            bincode::serde::decode_from_slice(&bundle_payload, bincode::config::legacy())
                .map(|(v, _)| v)
                .map_err(|e| P2pError::Handshake(format!("malformed stealth bundle: {}", e)))?;

        let bundle = PreKeyBundle::from_bytes(&stealth_bundle.bundle_bytes)
            .map_err(|e| P2pError::Handshake(format!("malformed internal bundle: {:?}", e)))?;
        bundle
            .validate()
            .map_err(|e| P2pError::Handshake(format!("bundle validation: {:?}", e)))?;

        // Verify responder identity against the expected key.
        match handshake_cfg.expected_peer_identity {
            Some(ref expected) => {
                if stealth_bundle.responder_ed25519_pub != *expected {
                    return Err(P2pError::Handshake(format!(
                        "peer identity mismatch: expected={} got={}",
                        hex::encode(&expected[..4]),
                        hex::encode(&stealth_bundle.responder_ed25519_pub[..4])
                    )));
                }
            }
            None => {
                return Err(P2pError::Handshake(
                    "no expected_peer_identity configured. \
                     P2P connections require an out-of-band identity \
                     verification (safety number exchange) to prevent MITM. \
                     Set P2pConfig::expected_peer_identity to the peer's \
                     known Ed25519 key."
                        .to_string(),
                ));
            }
        }

        // Cross-check stealth identity fields against the signed bundle
        // (audit C2): a transport MITM must not be able to claim the
        // expected Ed25519 identity in stealth metadata while presenting
        // its own bundle, nor substitute its X25519 identity key.
        if stealth_bundle.responder_ed25519_pub != bundle.identity_key {
            return Err(P2pError::Handshake(
                "stealth responder identity does not match signed bundle identity".into(),
            ));
        }
        if stealth_bundle.responder_x25519_pub != bundle.x25519_identity_key {
            return Err(P2pError::Handshake(
                "stealth responder X25519 identity does not match signed bundle".into(),
            ));
        }

        // ── Transcript Binding (X3DH-aligned) ─────────────────────────
        // Use the SAME construction as x3dh_initiator_v3 internal transcript.
        let transcript_hash = build_transcript(
            &identity.ed25519_public,
            &alice_ephemeral_pub,
            &stealth_bundle.responder_ed25519_pub,
            &bundle.signed_prekey,
            bundle.onetime_prekey.as_ref(),
            &our_device_id,
            &stealth_bundle.responder_device_id,
        );

        // ── Run X3DH initiator ─────────────────────────────────────────
        // Use the SAME ephemeral key that was sent in Hello — no separate
        // x3dh_ephemeral.
        let our_identity_x = identity
            .x25519_secret
            .as_ref()
            .ok_or_else(|| P2pError::Crypto("identity X25519 secret not available".into()))?;

        let peer_identity_x = PublicKey::from(stealth_bundle.responder_x25519_pub);
        let peer_spk_pub = PublicKey::from(bundle.signed_prekey);
        let peer_opk_pub = bundle.onetime_prekey.map(PublicKey::from);

        #[cfg(feature = "pqc")]
        let mut x3dh_result = crate::handshake::x3dh::x3dh_initiator_v3(
            our_identity_x,
            &alice_ephemeral,
            &peer_identity_x,
            &peer_spk_pub,
            peer_opk_pub.as_ref(),
            bundle.pq_signed_prekey.as_ref(),
            &our_device_id,
            &stealth_bundle.responder_device_id,
            transcript_hash.as_bytes(),
        )
        .map_err(|e| P2pError::Handshake(format!("x3dh_initiator: {:?}", e)))?;

        #[cfg(not(feature = "pqc"))]
        let x3dh_result = crate::handshake::x3dh::x3dh_initiator_v3(
            our_identity_x,
            &alice_ephemeral,
            &peer_identity_x,
            &peer_spk_pub,
            peer_opk_pub.as_ref(),
            &our_device_id,
            &stealth_bundle.responder_device_id,
            transcript_hash.as_bytes(),
        )
        .map_err(|e| P2pError::Handshake(format!("x3dh_initiator: {:?}", e)))?;

        // ── 3. Send Envelope (Encrypted) ───────────────────────────────
        let mut stealth_envelope = StealthEnvelope {
            initiator_ed25519_pub: identity.ed25519_public,
            initiator_x25519_pub: identity.x25519_public,
            initiator_device_id: our_device_id,
            signed_prekey_used: bundle.signed_prekey,
            onetime_prekey_used: bundle.onetime_prekey,
            #[cfg(feature = "pqc")]
            pq_ciphertext: x3dh_result.pq_ciphertext.take(),
            envelope_signature: None,
        };
        // Sign the envelope contents (excluding signature field)
        let envelope_signing_payload = build_stealth_envelope_signing_payload(&stealth_envelope);
        let signature = identity.sign(&envelope_signing_payload)?;
        stealth_envelope.envelope_signature = Some(signature);

        let envelope_payload =
            bincode::serde::encode_to_vec(&stealth_envelope, bincode::config::legacy())
                .map_err(|e| P2pError::Framing(e.to_string()))?;
        let encrypted_envelope = handler
            .encrypt(&envelope_payload, b"handshake_envelope")
            .map_err(|_| P2pError::Crypto("failed to encrypt envelope".into()))?;

        stream
            .send(encode_msg(&P2pMsg::Envelope { encrypted_envelope })?)
            .await
            .map_err(|e| {
                P2pError::Io(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    e.to_string(),
                ))
            })?;

        // ── 4. Receive Ok (Encrypted) ──────────────────────────────────
        let frame = stream
            .next()
            .await
            .ok_or(P2pError::Disconnected)?
            .map_err(|e| P2pError::Framing(e.to_string()))?;

        let encrypted_ok = match decode_msg(&frame)? {
            P2pMsg::Ok { encrypted_ok } => encrypted_ok,
            P2pMsg::Error { reason } => return Err(P2pError::Handshake(reason)),
            other => {
                return Err(P2pError::InvalidMessage(format!(
                    "expected Ok, got {:?}",
                    other
                )))
            }
        };

        let _ = handler
            .decrypt(&encrypted_ok, b"handshake_ok")
            .map_err(|_| P2pError::Handshake("failed to decrypt ok signal".into()))?;

        // Build Double Ratchet session
        let remote_dh = PublicKey::from(bundle.signed_prekey);
        let mut shared_secret = x3dh_result.shared_secret;

        let role = HandshakeRole::Initiator;

        let session = DoubleRatchetSession::from_shared_secret(
            &shared_secret,
            alice_ephemeral,
            remote_dh,
            protocol_config,
            role,
        )
        .map_err(|e| P2pError::Crypto(format!("ratchet init: {:?}", e)))?;

        shared_secret.zeroize();

        Ok((session, stealth_bundle.responder_ed25519_pub))
    })
    .await
    .map_err(|_| P2pError::Timeout)?
}

// ── Responder side ─────────────────────────────────────────────────────────

/// Run the **responder** (Bob) side of the P2P handshake.
///
/// Returns a ready `DoubleRatchetSession` and the initiator's Ed25519 public
/// key bytes.
pub async fn responder_handshake(
    stream: &mut super::transport::FramedStream,
    identity: &IdentityKeyPair,
    bundle: &PreKeyBundle,
    spk_secret: StaticSecret,
    opk_secret: Option<StaticSecret>,
    #[cfg(feature = "pqc")] pq_sk: Option<Vec<u8>>,
    protocol_config: Config,
    handshake_cfg: &P2pHandshakeConfig,
    our_device_id: [u8; 16],
) -> P2pResult<(DoubleRatchetSession, [u8; 32])> {
    let timeout = tokio::time::Duration::from_secs(handshake_cfg.timeout_secs);

    tokio::time::timeout(timeout, async {
        // ── 1. Receive Hello (Alice's Ephemeral) ───────────────────────
        let frame = stream
            .next()
            .await
            .ok_or(P2pError::Disconnected)?
            .map_err(|e| P2pError::Framing(e.to_string()))?;

        let (alice_ephemeral_pub, initiator_device_id) = match decode_msg(&frame)? {
            P2pMsg::Hello {
                version,
                ephemeral_pub,
                initiator_device_id,
            } => {
                if version != PROTOCOL_VERSION {
                    return Err(P2pError::Handshake("version mismatch".into()));
                }
                let pub_key = PublicKey::from(ephemeral_pub);
                crate::crypto::validate_public_key(pub_key.as_bytes())
                    .map_err(|_| P2pError::Handshake("invalid initiator ephemeral".into()))?;
                (pub_key, initiator_device_id)
            }
            other => {
                return Err(P2pError::InvalidMessage(format!(
                    "expected Hello, got {:?}",
                    other
                )))
            }
        };

        // ── 2. Send Bundle (Encrypted) ─────────────────────────────────
        // Single ephemeral key for BOTH transport and X3DH.
        let bob_ephemeral = StaticSecret::random_from_rng(&mut rand::thread_rng());
        let bob_ephemeral_pub = PublicKey::from(&bob_ephemeral);

        let handler = derive_handshake_key(&bob_ephemeral, &alice_ephemeral_pub)?;

        let stealth_bundle = StealthBundle {
            responder_ed25519_pub: identity.ed25519_public,
            responder_x25519_pub: identity.x25519_public,
            responder_device_id: our_device_id,
            bundle_bytes: bundle.to_bytes(),
        };
        let bundle_payload =
            bincode::serde::encode_to_vec(&stealth_bundle, bincode::config::legacy())
                .map_err(|e| P2pError::Framing(e.to_string()))?;
        let encrypted_bundle = handler
            .encrypt(&bundle_payload, b"handshake_bundle")
            .map_err(|_| P2pError::Crypto("failed to encrypt bundle".into()))?;

        stream
            .send(encode_msg(&P2pMsg::Bundle {
                ephemeral_pub: *bob_ephemeral_pub.as_bytes(),
                encrypted_bundle,
            })?)
            .await
            .map_err(|e| {
                P2pError::Io(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    e.to_string(),
                ))
            })?;

        // ── 3. Receive Envelope (Encrypted) ────────────────────────────
        let frame = stream
            .next()
            .await
            .ok_or(P2pError::Disconnected)?
            .map_err(|e| P2pError::Framing(e.to_string()))?;

        let encrypted_envelope = match decode_msg(&frame)? {
            P2pMsg::Envelope { encrypted_envelope } => encrypted_envelope,
            P2pMsg::Error { reason } => return Err(P2pError::Handshake(reason)),
            other => {
                return Err(P2pError::InvalidMessage(format!(
                    "expected Envelope, got {:?}",
                    other
                )))
            }
        };

        let envelope_payload = handler
            .decrypt(&encrypted_envelope, b"handshake_envelope")
            .map_err(|_| P2pError::Handshake("failed to decrypt envelope".into()))?;
        let stealth_envelope: StealthEnvelope =
            bincode::serde::decode_from_slice(&envelope_payload, bincode::config::legacy())
                .map(|(v, _)| v)
                .map_err(|e| P2pError::Handshake(format!("malformed stealth envelope: {}", e)))?;

        // Enforce expected initiator identity when configured (audit C2:
        // the responder previously never checked it).
        if let Some(ref expected) = handshake_cfg.expected_peer_identity {
            if stealth_envelope.initiator_ed25519_pub != *expected {
                return Err(P2pError::Handshake(
                    "initiator identity mismatch: expected pinned peer".into(),
                ));
            }
        }

        // Verify StealthEnvelope Ed25519 signature (prevents MITM modification of identity fields)
        // The signature is made by the initiator using its private key, so we verify
        // using the initiator's public key from the envelope.
        if let Some(sig) = stealth_envelope.envelope_signature {
            let expected_payload = build_stealth_envelope_signing_payload(&stealth_envelope);
            let sig_bytes: [u8; 64] = sig;
            // Verify using initiator's Ed25519 public key
            let initiator_verify_key =
                ed25519_dalek::VerifyingKey::from_bytes(&stealth_envelope.initiator_ed25519_pub)
                    .map_err(|_| {
                        P2pError::Handshake("Invalid initiator Ed25519 public key".into())
                    })?;
            let signature = ed25519_dalek::Signature::from_bytes(&sig_bytes);
            if initiator_verify_key
                .verify_strict(&expected_payload, &signature)
                .is_err()
            {
                return Err(P2pError::Handshake(
                    "StealthEnvelope signature verification failed".into(),
                ));
            }
        } else {
            return Err(P2pError::Handshake(
                "StealthEnvelope missing signature".into(),
            ));
        }

        // ── Transcript Binding (X3DH-aligned) ─────────────────────────
        // Use the SAME construction as x3dh_responder_v3 internal transcript.
        let transcript_hash = build_transcript(
            &stealth_envelope.initiator_ed25519_pub,
            &alice_ephemeral_pub,
            &identity.ed25519_public,
            &bundle.signed_prekey,
            bundle.onetime_prekey.as_ref(),
            &initiator_device_id,
            &our_device_id,
        );

        // ── Run X3DH responder ─────────────────────────────────────────
        let our_identity_x = identity
            .x25519_secret
            .as_ref()
            .ok_or_else(|| P2pError::Crypto("identity X25519 secret not available".into()))?;

        let initiator_identity_x = PublicKey::from(stealth_envelope.initiator_x25519_pub);

        #[cfg(feature = "pqc")]
        let x3dh_result = crate::handshake::x3dh::x3dh_responder_v3(
            our_identity_x,
            &spk_secret,
            opk_secret.as_ref(),
            &initiator_identity_x,
            &alice_ephemeral_pub,
            pq_sk.as_ref(),
            stealth_envelope.pq_ciphertext.as_ref(),
            &our_device_id,
            &initiator_device_id,
            transcript_hash.as_bytes(),
        )
        .map_err(|e| P2pError::Handshake(format!("x3dh_responder: {:?}", e)))?;

        #[cfg(not(feature = "pqc"))]
        let x3dh_result = crate::handshake::x3dh::x3dh_responder_v3(
            our_identity_x,
            &spk_secret,
            opk_secret.as_ref(),
            &initiator_identity_x,
            &alice_ephemeral_pub,
            &our_device_id,
            &initiator_device_id,
            transcript_hash.as_bytes(),
        )
        .map_err(|e| P2pError::Handshake(format!("x3dh_responder: {:?}", e)))?;

        // ── 4. Send Ok (Encrypted) ─────────────────────────────────────
        let encrypted_ok = handler
            .encrypt(b"OK", b"handshake_ok")
            .map_err(|_| P2pError::Crypto("failed to encrypt ok signal".into()))?;

        stream
            .send(encode_msg(&P2pMsg::Ok { encrypted_ok })?)
            .await
            .map_err(|e| {
                P2pError::Io(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    e.to_string(),
                ))
            })?;

        // Build Double Ratchet session
        let mut shared_secret = x3dh_result.shared_secret;

        let role = HandshakeRole::Responder;

        let session = DoubleRatchetSession::from_shared_secret(
            &shared_secret,
            spk_secret,
            alice_ephemeral_pub,
            protocol_config,
            role,
        )
        .map_err(|e| P2pError::Crypto(format!("ratchet init: {:?}", e)))?;

        shared_secret.zeroize();

        Ok((session, stealth_envelope.initiator_ed25519_pub))
    })
    .await
    .map_err(|_| P2pError::Timeout)?
}
