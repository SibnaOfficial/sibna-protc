"""
Sibna Protocol v3.0.2 — P2P Transport and Handshake.

Implements the peer-to-peer transport and handshake described in
``PROTOCOL_SPECIFICATION.md`` section 6 and the retained Rust core
(``core/src/p2p/``).

The P2P handshake is a 4-message exchange over a length-prefixed TCP stream::

    Initiator                                          Responder
    ─────────────────                                  ───────────────
    1.  → P2pMsg::Hello  (version, ephemeral_pub, device_id)
                                              ───────────────────────────────►
    (← P2pMsg::Bundle)           2. Bob sends AEAD-encrypted StealthBundle
                                              ◄───────────────────────────────
    3.  → P2pMsg::Envelope  (AEAD-encrypted StealthEnvelope)
                                              ───────────────────────────────►
                                              4. Bob confirms
    (← P2pMsg::Ok)           ◄───────────────────────────────

Transport encryption
--------------------
Both sides generate a single ephemeral X25519 key that is used for *both* the
transport encryption and the X3DH handshake.  The transient transport key is::

    shared = X25519(our_ephemeral, peer_ephemeral_pub)
    key    = HKDF-SHA256(salt=b"SibnaHandshake_v4", ikm=shared)

This key protects the StealthBundle and StealthEnvelope payloads with
ChaCha20-Poly1305 (independent random nonces, associated data
``b"handshake_bundle"`` / ``b"handshake_envelope"`` / ``b"handshake_ok"``).

Transcript binding
------------------
The transcript hash is constructed identically to ``x3dh_initiator_v3`` /
``x3dh_responder_v3``::

    T_internal = BLAKE3(initiator_id || initiator_ephemeral ||
                        responder_id || responder_spk || [responder_opk] ||
                        initiator_device_id || responder_device_id)
    T = HKDF-Extract(salt=transcript_hash_ext, ikm=T_internal),
        expand(info="SibnaX3DH_TranscriptBind_v3")

This is then passed as the external transcript binding to the X3DH handshake,
cryptographically coupling the P2P transport ephemeral to the X3DH session.

Peer identity
-------------
``P2pConfig.expected_peer_identity`` holds the peer's Ed25519 identity key.
The handshake rejects any peer whose identity does not match (guarding against
MITM substitution of the prekey bundle).  Leave it ``None`` only for anonymous
discovery; verify safety numbers interactively after connection in that case.

NAT traversal / mDNS discovery
------------------------------
mDNS discovery, STUN and IGD (NAT traversal) are operating-system facilities
that are not available portably in pure Python.  They are therefore *not*
implemented in this SDK.  Set ``enable_mdns = False`` (the default); the
Python SDK connects to a known peer address directly.  This is documented as a
limitation rather than disguised as a complete implementation.
"""

from __future__ import annotations

import asyncio
import os
import struct
from dataclasses import dataclass
from typing import Any, Optional

from . import constants as C
from .crypto import (
    X25519KeyPair,
    Ed25519KeyPair,
    blake3_hash,
    chacha20_poly1305_decrypt,
    chacha20_poly1305_encrypt,
    hkdf,
)
from .errors import CryptoError, ValidationError, ProtocolError, NetworkError, P2pError

# ── Wire Format ──────────────────────────────────────────────────────────────

# Frame format: [4 bytes LE frame length][payload]
# Payload = message_type (u8) + message-specific data
HEADER_LEN = 4
MAX_FRAME_BYTES = 10 * 1024 * 1024

# Message types
MSG_HELLO = 0x00
MSG_BUNDLE = 1
MSG_ENVELOPE = 2
MSG_OK = 3
MSG_ERROR = 255

P2P_PROTOCOL_VERSION = 4  # bumped on any breaking wire-format change

# Associated data for the three AEAD-encrypted handshake payloads, matching
# ``core/src/p2p/handshake.rs``.
HANDSHAKE_BUNDLE_AD = b"handshake_bundle"
HANDSHAKE_ENVELOPE_AD = b"handshake_envelope"
HANDSHAKE_OK_AD = b"handshake_ok"

# Handshake transcript key derivation (matches Rust derive_handshake_key).
HANDSHAKE_KDF_INFO = b"SibnaHandshake_v4"


# ── Wire Format Helpers ─────────────────────────────────────────────────────


def _bc_vec(data: bytes) -> bytes:
    """Encode a bincode legacy Vec<u8>: u64 LE length + bytes.

    Used inside StealthBundle/StealthEnvelope payloads to match the Rust
    bincode (legacy config) serialization of Vec<u8> fields.
    """
    return struct.pack("<Q", len(data)) + data


def _bc_read_vec(data: bytes, offset: int) -> tuple[bytes, int]:
    """Decode a bincode legacy Vec<u8> at `offset`; return (bytes, new_offset)."""
    if offset + 8 > len(data):
        raise ProtocolError("Bincode payload truncated (vec length)")
    (n,) = struct.unpack("<Q", data[offset : offset + 8])
    offset += 8
    if n > MAX_FRAME_BYTES or offset + n > len(data):
        raise ProtocolError("Bincode payload truncated (vec body)")
    return data[offset : offset + n], offset + n


def encode_frame(payload: bytes) -> bytes:
    """Encode a frame: [4 bytes LE length][payload]"""
    if len(payload) > MAX_FRAME_BYTES:
        raise ProtocolError("Frame too large")
    return struct.pack("<I", len(payload)) + payload


def decode_frame(buf: bytes) -> bytes:
    """Decode a length-prefixed frame. Returns the payload."""
    if len(buf) < 4:
        raise ProtocolError("Frame too short")
    length = struct.unpack("<I", buf[:4])[0]
    if length > MAX_FRAME_BYTES:
        raise ProtocolError("Frame too large")
    if len(buf) < 4 + length:
        raise ProtocolError("Frame truncated")
    return buf[4 : 4 + length]


@dataclass
class Hello:
    """Step 1: Initiator → Responder (wire format: type 0x00)."""

    version: int
    ephemeral_pub: bytes  # 32 bytes
    initiator_device_id: bytes  # 16 bytes

    def encode(self) -> bytes:
        # Wire format: [type:u8=0][version:u8][ephemeral_pub:32][device_id:16]
        payload = bytearray()
        payload.append(MSG_HELLO)  # 0x00
        payload.append(P2P_PROTOCOL_VERSION & 0xFF)
        payload.extend(self.ephemeral_pub)
        payload.extend(self.initiator_device_id)
        return encode_frame(bytes(payload))

    @classmethod
    def decode(cls, data: bytes) -> "Hello":
        payload = decode_frame(data)
        if len(payload) < 1 + 32 + 16:
            raise ProtocolError("Hello payload too short")
        if payload[0] != MSG_HELLO:
            raise ProtocolError("Expected Hello message type")
        version = payload[1]
        ephemeral_pub = payload[2:34]
        initiator_device_id = payload[34:50]
        return cls(
            version=version, ephemeral_pub=ephemeral_pub, initiator_device_id=initiator_device_id
        )


@dataclass
class Bundle:
    """Step 2: Responder → Initiator (wire format: type 1)."""

    ephemeral_pub: bytes  # 32 bytes
    encrypted_bundle: bytes

    def encode(self) -> bytes:
        # Wire format: [type:u8=1][ephemeral_pub:32][enc_len:u32 LE][encrypted_bundle]
        payload = bytearray()
        payload.append(1)  # MSG_BUNDLE
        payload.extend(self.ephemeral_pub)
        payload.extend(struct.pack("<I", len(self.encrypted_bundle)))
        payload.extend(self.encrypted_bundle)
        return encode_frame(bytes(payload))

    @classmethod
    def decode(cls, data: bytes) -> "Bundle":
        payload = decode_frame(data)
        if len(payload) < 1 + 32 + 4:
            raise ProtocolError("Bundle payload too short")
        if payload[0] != 1:
            raise ProtocolError("Expected Bundle message type")
        ephemeral_pub = payload[1:33]
        enc_len = struct.unpack("<I", payload[33:37])[0]
        if len(payload) < 37 + enc_len:
            raise ProtocolError("Bundle payload truncated")
        encrypted_bundle = payload[37 : 37 + enc_len]
        return cls(ephemeral_pub=ephemeral_pub, encrypted_bundle=encrypted_bundle)


@dataclass
class Envelope:
    """Step 3: Initiator → Responder (wire format: type 2)."""

    encrypted_envelope: bytes

    def encode(self) -> bytes:
        # Wire format: [type:u8=2][enc_len:u32 LE][encrypted_envelope]
        payload = bytearray()
        payload.append(2)  # MSG_ENVELOPE
        payload.extend(struct.pack("<I", len(self.encrypted_envelope)))
        payload.extend(self.encrypted_envelope)
        return encode_frame(bytes(payload))

    @classmethod
    def decode(cls, data: bytes) -> "Envelope":
        payload = decode_frame(data)
        if len(payload) < 1 + 4:
            raise ProtocolError("Envelope payload too short")
        if payload[0] != 2:
            raise ProtocolError("Expected Envelope message type")
        enc_len = struct.unpack("<I", payload[1:5])[0]
        if len(payload) < 5 + enc_len:
            raise ProtocolError("Envelope payload truncated")
        encrypted_envelope = payload[5 : 5 + enc_len]
        return cls(encrypted_envelope=encrypted_envelope)


@dataclass
class Ok:
    """Step 4: Responder → Initiator (wire format: type 3)."""

    encrypted_ok: bytes

    def encode(self) -> bytes:
        # Wire format: [type:u8=3][enc_len:u32 LE][encrypted_ok]
        payload = bytearray()
        payload.append(3)  # MSG_OK
        payload.extend(struct.pack("<I", len(self.encrypted_ok)))
        payload.extend(self.encrypted_ok)
        return encode_frame(bytes(payload))

    @classmethod
    def decode(cls, data: bytes) -> "Ok":
        payload = decode_frame(data)
        if len(payload) < 1 + 4:
            raise ProtocolError("Ok payload too short")
        if payload[0] != 3:
            raise ProtocolError("Expected Ok message type")
        enc_len = struct.unpack("<I", payload[1:5])[0]
        if len(payload) < 5 + enc_len:
            raise ProtocolError("Ok payload truncated")
        encrypted_ok = payload[5 : 5 + enc_len]
        return cls(encrypted_ok=encrypted_ok)


# ── Config ──────────────────────────────────────────────────────────────────


@dataclass
class P2pConfig:
    """Configuration for a P2P node.

    ``expected_peer_identity`` is the peer's Ed25519 public key (32 bytes).
    When set, the handshake rejects any peer whose identity does not match.
    Leave ``None`` only for anonymous discovery; verify safety numbers
    interactively after connection in that case.
    """

    bind_addr: str = "0.0.0.0:0"
    handshake_timeout_secs: int = 30
    max_message_size: int = 10 * 1024 * 1024
    expected_peer_identity: Optional[bytes] = None  # 32-byte Ed25519 key


# ── Handshake crypto ────────────────────────────────────────────────────────


def derive_handshake_key(our_ephemeral: X25519KeyPair, peer_ephemeral_pub: bytes) -> bytes:
    """Derive the transient transport encryption key.

    Canonical form (matches Rust `SimpleKdf::derive_sha256` exactly):
    shared = X25519(our_ephemeral, peer_ephemeral_pub)
    key    = HKDF-SHA256(salt=b"SibnaHandshake_v4", ikm=shared,
                         info=b"SibnaSimpleKdf_SHA256", len=32)
    """
    shared = our_ephemeral.dh(peer_ephemeral_pub)
    return hkdf(
        shared,
        salt=b"SibnaHandshake_v4",
        info=b"SibnaSimpleKdf_SHA256",
        length=C.KEY_LENGTH,
    )


def build_transcript(
    initiator_identity: bytes,
    initiator_ephemeral: bytes,
    responder_identity: bytes,
    responder_signed_prekey: bytes,
    responder_onetime_prekey: Optional[bytes],
    initiator_device_id: bytes,
    responder_device_id: bytes,
) -> bytes:
    """Build the X3DH-aligned transcript hash.

    Matches ``core/src/p2p/handshake.rs::build_transcript`` exactly so that the
    external transcript binding is consistent with the pure-X3DH flow.
    """
    parts = [
        initiator_identity,
        initiator_ephemeral,
        responder_identity,
        responder_signed_prekey,
    ]
    if responder_onetime_prekey is not None:
        parts.append(responder_onetime_prekey)
    parts.extend([initiator_device_id, responder_device_id])
    return blake3_hash(*parts)


# ── Transport helpers ───────────────────────────────────────────────────────


async def _read_frame(reader: asyncio.StreamReader) -> bytes:
    """Read one length-prefixed frame from the stream."""
    header = await reader.readexactly(HEADER_LEN)
    (length,) = struct.unpack(">I", header)
    if length == 0 or length > MAX_FRAME_BYTES:
        raise NetworkError(f"Invalid frame length: {length}")
    return await reader.readexactly(length)


async def _write_frame(writer: asyncio.StreamWriter, payload: bytes) -> None:
    """Write one length-prefixed frame to the stream."""
    writer.write(struct.pack(">I", len(payload)) + payload)
    await writer.drain()


async def _encrypt_send(
    writer: asyncio.StreamWriter,
    key: bytes,
    ad: bytes,
    plaintext: bytes,
) -> None:
    """Encrypt ``plaintext`` with ChaCha20-Poly1305 and send as one frame.

    ``chacha20_poly1305_encrypt`` already returns ``nonce + ct + tag``, so we
    send that directly.
    """
    nonce = os.urandom(C.NONCE_LENGTH)
    ct_and_tag = chacha20_poly1305_encrypt(key, plaintext, ad, nonce)
    await _write_frame(writer, ct_and_tag)


async def _decrypt_verify(
    reader: asyncio.StreamReader,
    key: bytes,
    ad: bytes,
) -> bytes:
    """Read, decrypt and authenticate one frame. Returns plaintext."""
    raw = await _read_frame(reader)
    return chacha20_poly1305_decrypt(key, raw, ad)


# ── StealthBundle / StealthEnvelope serialization ───────────────────────────

# These mirror ``core/src/p2p/handshake.rs`` structs (bincode-serialized in Rust,
# but here we use an explicit length-prefixed layout for clarity and portability).


def encode_stealth_bundle(
    responder_ed25519_pub: bytes,
    responder_x25519_pub: bytes,
    responder_device_id: bytes,
    responder_signed_prekey: bytes = b"",
    responder_signed_prekey_signature: bytes = b"",
    responder_onetime_prekey: Optional[bytes] = None,
    bundle_signature: bytes = bytes(64),
    root_identity_key: bytes = bytes(32),
    device_signature: bytes = bytes(64),
    bundle_bytes: bytes = b"",
) -> bytes:
    """Bincode-legacy StealthBundle (Rust struct order):
    responder_ed25519_pub[32] || responder_x25519_pub[32] ||
    responder_device_id[16] || bundle_bytes(Vec<u8>).
    The signed_prekey/signature kwargs are accepted for backwards
    compatibility and ignored — the authoritative signed bundle travels
    inside `bundle_bytes` and is verified by the initiator.
    """
    out = bytearray()
    out.extend(responder_ed25519_pub)
    out.extend(responder_x25519_pub)
    out.extend(responder_device_id)
    out.extend(struct.pack("<Q", len(bundle_bytes)))  # u64 LE length
    out.extend(bundle_bytes)
    return bytes(out)


def decode_stealth_bundle(data: bytes) -> dict[str, Any]:
    if len(data) < 32 + 32 + 16 + 8:
        raise ProtocolError("StealthBundle payload too short")
    offset = 0
    responder_ed25519_pub = data[offset : offset + 32]
    offset += 32
    responder_x25519_pub = data[offset : offset + 32]
    offset += 32
    responder_device_id = data[offset : offset + 16]
    offset += 16
    bundle_bytes, offset = _bc_read_vec(data, offset)
    return {
        "responder_ed25519_pub": responder_ed25519_pub,
        "responder_x25519_pub": responder_x25519_pub,
        "responder_device_id": responder_device_id,
        # Derived from the signed bundle by the caller after parsing;
        # placeholders kept for backwards-compatible dict access.
        "responder_signed_prekey": b"",
        "responder_signed_prekey_signature": b"",
        "responder_onetime_prekey": None,
        "bundle_signature": bytes(64),
        "root_identity_key": bytes(32),
        "device_signature": bytes(64),
        "bundle_bytes": bundle_bytes,
    }


def encode_stealth_envelope(
    initiator_ed25519_pub: bytes,
    initiator_x25519_pub: bytes,
    initiator_x25519_identity_pub: bytes = b"",
    initiator_device_id: bytes = bytes(16),
    signed_prekey_used: bytes = b"",
    onetime_prekey_used: Optional[bytes] = None,
    pq_ciphertext: Optional[bytes] = None,
    initiator_ed25519_priv: Optional[bytes] = None,  # for signing
) -> bytes:
    """Bincode-legacy StealthEnvelope (Rust field order):
    initiator_ed25519_pub[32] || initiator_x25519_pub[32] ||
    initiator_device_id[16] || signed_prekey_used[32] ||
    onetime_prekey_used Option || pq_ciphertext Option<Vec> || envelope_signature[64].
    `initiator_x25519_pub` is the initiator's X25519 *identity* public key
    (Rust parity); the legacy kwarg is accepted and ignored.
    """
    # Build envelope without signature first
    envelope_data = bytearray()
    envelope_data.extend(initiator_ed25519_pub)
    envelope_data.extend(initiator_x25519_pub)
    envelope_data.extend(initiator_device_id)
    envelope_data.extend(signed_prekey_used)
    if onetime_prekey_used is not None:
        envelope_data.append(1)
        envelope_data.extend(onetime_prekey_used)
    else:
        envelope_data.append(0)
    if pq_ciphertext is not None:
        envelope_data.append(1)
        envelope_data.extend(_bc_vec(pq_ciphertext))
    else:
        envelope_data.append(0)

    # Sign the envelope contents (domain-separated)
    if initiator_ed25519_priv is not None:
        from .crypto import Ed25519KeyPair

        signing_key = Ed25519KeyPair.from_seed(initiator_ed25519_priv)
        signing_payload = b"SibnaStealthEnvelope_v1" + bytes(envelope_data)
        signature = signing_key.sign(signing_payload)
        envelope_data.extend(signature)
    else:
        # No signature - add 64 zero bytes for backwards compatibility
        envelope_data.extend(bytes(64))

    return bytes(envelope_data)


def decode_stealth_envelope(data: bytes) -> dict[str, Any]:
    if len(data) < 32 + 32 + 16 + 32 + 1 + 1 + 64:
        raise ProtocolError("StealthEnvelope payload too short")
    offset = 0
    initiator_ed25519_pub = data[offset : offset + 32]
    offset += 32
    initiator_x25519_pub = data[offset : offset + 32]
    offset += 32
    initiator_device_id = data[offset : offset + 16]
    offset += 16
    signed_prekey_used = data[offset : offset + 32]
    offset += 32
    opk_tag = data[offset]
    offset += 1
    if opk_tag == 1:
        onetime_prekey_used = data[offset : offset + 32]
        offset += 32
    elif opk_tag == 0:
        onetime_prekey_used = None
    else:
        raise ProtocolError("StealthEnvelope bad option tag (onetime)")
    pq_ciphertext = None
    if offset < len(data) - 64:  # leave 64 bytes for signature
        pq_tag = data[offset]
        offset += 1
        if pq_tag == 1:
            pq_ciphertext, offset = _bc_read_vec(data, offset)
        elif pq_tag != 0:
            raise ProtocolError("StealthEnvelope bad option tag (pq)")
    # Extract signature (last 64 bytes)
    envelope_signature = data[-64:]
    # Verify signature if we have the public key
    # Note: actual verification happens in the handshake logic
    return {
        "initiator_ed25519_pub": initiator_ed25519_pub,
        "initiator_x25519_pub": initiator_x25519_pub,
        "initiator_x25519_identity_pub": initiator_x25519_pub,
        "initiator_device_id": initiator_device_id,
        "signed_prekey_used": signed_prekey_used,
        "onetime_prekey_used": onetime_prekey_used if onetime_prekey_used else None,
        "pq_ciphertext": pq_ciphertext if pq_ciphertext else None,
        "envelope_signature": envelope_signature,
    }


# ── Handshake roles ─────────────────────────────────────────────────────────

from .session import Session  # noqa: E402  (imported at bottom to avoid circular import)
from .x3dh import PreKeyBundle, x3dh_initiator, x3dh_responder  # noqa: E402


async def initiator_handshake(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    identity: Ed25519KeyPair,
    identity_x25519: X25519KeyPair,
    peer_bundle: PreKeyBundle,
    our_device_id: bytes = bytes(16),
    peer_device_id: bytes = bytes(16),
    timeout_secs: int = 30,
    expected_peer_identity: Optional[bytes] = None,
    use_pq: bool = False,
) -> tuple[Session, bytes]:
    """Run the initiator (Alice) side of the P2P handshake.

    Returns ``(session, peer_identity_key)`` where ``session`` is an established
    :class:`~sibna.session.Session` and ``peer_identity_key`` is the responder's
    Ed25519 public key.
    """
    # 1. Generate the single ephemeral key used for both transport and X3DH.
    alice_ephemeral = X25519KeyPair.generate()
    alice_ephemeral_pub = alice_ephemeral.public_key

    # 2. Send Hello.
    hello = Hello(
        version=P2P_PROTOCOL_VERSION,
        ephemeral_pub=alice_ephemeral_pub,
        initiator_device_id=our_device_id,
    )
    await _write_frame(writer, hello.encode())

    # 3. Receive Bundle.
    try:
        frame = await asyncio.wait_for(_read_frame(reader), timeout_secs)
    except asyncio.TimeoutError as exc:
        raise NetworkError("Handshake timed out waiting for Bundle") from exc
    bundle_msg = Bundle.decode(frame)
    bob_ephemeral_pub = bundle_msg.ephemeral_pub
    encrypted_bundle = bundle_msg.encrypted_bundle

    # Validate responder ephemeral key format (length only; DH will fail if invalid).
    if len(bob_ephemeral_pub) != C.X25519_PUBLIC_KEY_LENGTH:
        raise ProtocolError("Invalid responder ephemeral public key length")

    # 4. Derive transport key and decrypt the bundle.
    handler_key = derive_handshake_key(alice_ephemeral, bob_ephemeral_pub)
    bundle_nonce = encrypted_bundle[: C.NONCE_LENGTH]
    bundle_ct_and_tag = encrypted_bundle[C.NONCE_LENGTH :]
    bundle_payload = chacha20_poly1305_decrypt(
        handler_key, bundle_nonce + bundle_ct_and_tag, HANDSHAKE_BUNDLE_AD
    )

    stealth_bundle = decode_stealth_bundle(bundle_payload)

    # 5. Verify responder identity.
    if expected_peer_identity is not None:
        if stealth_bundle["responder_ed25519_pub"] != expected_peer_identity:
            raise ProtocolError("Peer identity mismatch — possible MITM")

    # 5b. Parse the responder's full signed bundle (Rust parity) and
    # cross-check every stealth identity field against it (audit C2).
    if not stealth_bundle.get("bundle_bytes"):
        raise ProtocolError("Stealth bundle missing bundle_bytes — refusing unsigned bundle")
    from .x3dh import prekey_bundle_from_bytes

    peer_bundle_py = prekey_bundle_from_bytes(stealth_bundle["bundle_bytes"])
    if peer_bundle_py.identity_key != stealth_bundle["responder_ed25519_pub"]:
        raise ProtocolError("Stealth identity does not match signed bundle identity")
    if peer_bundle_py.x25519_identity_key != stealth_bundle["responder_x25519_pub"]:
        raise ProtocolError("Stealth X25519 identity does not match signed bundle")

    # 5c. Cross-check against the out-of-band pinned peer bundle, if any.
    if peer_bundle is not None:
        if peer_bundle_py.identity_key != peer_bundle.identity_key:
            raise ProtocolError("Received bundle identity does not match pinned peer bundle")
        if peer_bundle_py.x25519_identity_key != peer_bundle.x25519_identity_key:
            raise ProtocolError("Received bundle X25519 identity does not match pinned peer bundle")
        if peer_bundle_py.signed_prekey != peer_bundle.signed_prekey:
            raise ProtocolError("Received bundle signed prekey does not match pinned peer bundle")
        if peer_bundle_py.onetime_prekey != peer_bundle.onetime_prekey:
            raise ProtocolError("Received bundle one-time prekey does not match pinned peer bundle")

    bob_spk = peer_bundle_py.signed_prekey
    bob_opk = peer_bundle_py.onetime_prekey

    # 6. Transcript binding (matches X3DH internal transcript order).
    transcript_hash = build_transcript(
        identity.public_key,
        alice_ephemeral_pub,
        stealth_bundle["responder_ed25519_pub"],
        bob_spk,
        bob_opk,
        our_device_id,
        stealth_bundle["responder_device_id"],
    )

    # 7. Run X3DH initiator with the P2P transcript bound in.
    result = x3dh_initiator(
        identity_keypair=identity_x25519,
        ephemeral_keypair=alice_ephemeral,
        peer_bundle=peer_bundle_py,
        our_device_id=our_device_id,
        peer_device_id=stealth_bundle["responder_device_id"],
        transcript_hash_ext=transcript_hash,
        use_pq=use_pq,
    )

    # 8. Send Envelope (AEAD-encrypted StealthEnvelope).
    stealth_envelope = encode_stealth_envelope(
        initiator_ed25519_pub=identity.public_key,
        initiator_x25519_pub=identity_x25519.public_key,
        initiator_device_id=our_device_id,
        signed_prekey_used=bob_spk,
        onetime_prekey_used=bob_opk,
        pq_ciphertext=result.pq_ciphertext,
        initiator_ed25519_priv=identity.private_key,
    )
    _env_ct = chacha20_poly1305_encrypt(
        handler_key, stealth_envelope, HANDSHAKE_ENVELOPE_AD, os.urandom(C.NONCE_LENGTH)
    )
    await _write_frame(writer, Envelope(encrypted_envelope=_env_ct).encode())

    # 9. Receive Ok.
    try:
        frame = await asyncio.wait_for(_read_frame(reader), timeout_secs)
    except asyncio.TimeoutError as exc:
        raise NetworkError("Handshake timed out waiting for Ok") from exc
    _ok_msg = Ok.decode(frame)
    envelope_payload = chacha20_poly1305_decrypt(
        handler_key,
        _ok_msg.encrypted_ok[: C.NONCE_LENGTH] + _ok_msg.encrypted_ok[C.NONCE_LENGTH :],
        HANDSHAKE_OK_AD,
    )

    # 10. Build the Double Ratchet session.
    remote_dh = bob_spk  # responder's signed prekey public key
    session = Session.from_shared_secret(
        shared_secret=result.shared_secret,
        local_dh_private=alice_ephemeral.private_key_bytes,
        remote_dh_public=bob_spk,
        role_is_initiator=True,
    )

    return session, stealth_bundle["responder_ed25519_pub"]


async def responder_handshake(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    identity: Ed25519KeyPair,
    identity_x25519: X25519KeyPair,
    signed_prekey: X25519KeyPair,
    onetime_prekey: Optional[X25519KeyPair],
    our_device_id: bytes = bytes(16),
    timeout_secs: int = 30,
    expected_peer_identity: Optional[bytes] = None,
    use_pq: bool = False,
    our_pq_secret_key: Optional[bytes] = None,
    peer_pq_ciphertext: Optional[bytes] = None,
    bundle_signature: Optional[bytes] = None,
    root_identity_key: Optional[bytes] = None,
    device_signature: Optional[bytes] = None,
    bundle_bytes: Optional[bytes] = None,
) -> tuple[Session, bytes]:
    """Run the responder (Bob) side of the P2P handshake.

    Returns ``(session, peer_identity_key)`` where ``session`` is an established
    :class:`~sibna.session.Session` and ``peer_identity_key`` is the initiator's
    Ed25519 public key.
    """
    # 1. Receive Hello.
    try:
        frame = await asyncio.wait_for(_read_frame(reader), timeout_secs)
    except asyncio.TimeoutError as exc:
        raise NetworkError("Handshake timed out waiting for Hello") from exc
    msg = Hello.decode(frame)
    if msg.version != P2P_PROTOCOL_VERSION:
        raise ProtocolError(
            f"P2P protocol version mismatch: got {msg.version}, want {P2P_PROTOCOL_VERSION}"
        )
    alice_ephemeral_pub = msg.ephemeral_pub
    initiator_device_id = msg.initiator_device_id

    # Validate responder ephemeral key format (length only; DH will fail if invalid).
    if len(alice_ephemeral_pub) != C.X25519_PUBLIC_KEY_LENGTH:
        raise ProtocolError("Invalid initiator ephemeral public key length")

    # 2. Generate the single ephemeral key and send Bundle.
    bob_ephemeral = X25519KeyPair.generate()
    bob_ephemeral_pub = bob_ephemeral.public_key
    handler_key = derive_handshake_key(bob_ephemeral, alice_ephemeral_pub)

    # Build the full signed bundle (Rust parity): generate it from our keys
    # unless the caller supplied pre-serialized bundle_bytes.
    if not bundle_bytes:
        from .x3dh import generate_peer_bundle as _gen_bundle
        from .x3dh import prekey_bundle_to_bytes as _b2b

        _bundle = _gen_bundle(
            identity_ed=identity,
            identity_x25519=identity_x25519,
            signed_prekey=signed_prekey,
            onetime_prekey=onetime_prekey,
            device_id_bytes=our_device_id,
            root_identity_key=root_identity_key or identity.public_key,
        )
        bundle_bytes = _b2b(_bundle)
    bundle_payload = encode_stealth_bundle(
        responder_ed25519_pub=identity.public_key,
        responder_x25519_pub=identity_x25519.public_key,
        responder_device_id=our_device_id,
        bundle_bytes=bundle_bytes,
    )
    encrypted_bundle = chacha20_poly1305_encrypt(handler_key, bundle_payload, HANDSHAKE_BUNDLE_AD)
    bundle_msg = Bundle(ephemeral_pub=bob_ephemeral_pub, encrypted_bundle=encrypted_bundle)
    await _write_frame(writer, bundle_msg.encode())

    # 3. Receive Envelope (bincode P2pMsg::Envelope wrapping the AEAD blob).
    _env_frame = await _read_frame(reader)
    _env_msg = Envelope.decode(_env_frame)
    envelope_payload = chacha20_poly1305_decrypt(
        handler_key,
        _env_msg.encrypted_envelope[: C.NONCE_LENGTH]
        + _env_msg.encrypted_envelope[C.NONCE_LENGTH :],
        HANDSHAKE_ENVELOPE_AD,
    )
    stealth_envelope = decode_stealth_envelope(envelope_payload)

    # 3b. Enforce expected initiator identity (audit F-02: the responder
    # previously never checked it, so any MITM could claim any identity).
    if expected_peer_identity is not None:
        if stealth_envelope["initiator_ed25519_pub"] != expected_peer_identity:
            raise ProtocolError("Initiator identity mismatch — possible MITM")

    # 3c. Verify StealthEnvelope Ed25519 signature (prevents MITM modification)
    envelope_sig = stealth_envelope.get("envelope_signature")
    if envelope_sig is None or len(envelope_sig) != 64:
        raise ProtocolError("StealthEnvelope missing or invalid signature")
    # Reconstruct the signing payload (must match encode_stealth_envelope)
    signing_payload = bytearray()
    signing_payload.extend(b"SibnaStealthEnvelope_v1")
    signing_payload.extend(stealth_envelope["initiator_ed25519_pub"])
    signing_payload.extend(stealth_envelope["initiator_x25519_pub"])
    signing_payload.extend(stealth_envelope["initiator_device_id"])
    signing_payload.extend(stealth_envelope["signed_prekey_used"])
    if stealth_envelope["onetime_prekey_used"] is not None:
        signing_payload.append(1)
        signing_payload.extend(stealth_envelope["onetime_prekey_used"])
    else:
        signing_payload.append(0)
    if stealth_envelope.get("pq_ciphertext") is not None:
        signing_payload.append(1)
        signing_payload.extend(_bc_vec(stealth_envelope["pq_ciphertext"]))
    else:
        signing_payload.append(0)
    # Verify signature
    from .crypto import Ed25519KeyPair

    if not Ed25519KeyPair.verify_with_key(
        stealth_envelope["initiator_ed25519_pub"], bytes(signing_payload), envelope_sig
    ):
        raise ProtocolError("StealthEnvelope signature verification failed")

    # 4. Transcript binding (matches X3DH responder transcript order).
    # The 4th component is our SIGNED PREKEY public key.
    transcript_hash = build_transcript(
        stealth_envelope["initiator_ed25519_pub"],
        alice_ephemeral_pub,
        identity.public_key,
        signed_prekey.public_key,
        onetime_prekey.public_key if onetime_prekey else None,
        initiator_device_id,
        our_device_id,
    )

    # 5. Run X3DH responder with the P2P transcript bound in.
    result = x3dh_responder(
        identity_keypair=identity_x25519,
        signed_prekeypair=signed_prekey,
        onetime_prekeypair=onetime_prekey,
        peer_identity=stealth_envelope["initiator_x25519_identity_pub"],
        peer_ephemeral=alice_ephemeral_pub,
        our_device_id=our_device_id,
        peer_device_id=initiator_device_id,
        transcript_hash_ext=transcript_hash,
        our_pq_secret_key=our_pq_secret_key,
        peer_pq_ciphertext=stealth_envelope.get("pq_ciphertext"),
    )

    # 6. Send Ok (bincode P2pMsg::Ok wrapping AEAD-encrypted "OK").
    _ok_ct = chacha20_poly1305_encrypt(
        handler_key, b"OK", HANDSHAKE_OK_AD, os.urandom(C.NONCE_LENGTH)
    )
    await _write_frame(writer, Ok(encrypted_ok=_ok_ct).encode())

    # 7. Build the Double Ratchet session.
    remote_dh = alice_ephemeral_pub  # initiator's ephemeral public key
    session = Session.from_shared_secret(
        shared_secret=result.shared_secret,
        local_dh_private=signed_prekey.private_key_bytes,
        remote_dh_public=alice_ephemeral_pub,
        role_is_initiator=False,
    )

    return session, stealth_envelope["initiator_ed25519_pub"]


__all__ = [
    "P2pConfig",
    "P2pError",
    "NetworkError",
    "ProtocolError",
    "Hello",
    "Bundle",
    "Envelope",
    "Ok",
    "P2P_PROTOCOL_VERSION",
    "derive_handshake_key",
    "build_transcript",
    "encode_stealth_bundle",
    "decode_stealth_bundle",
    "encode_stealth_envelope",
    "decode_stealth_envelope",
    "initiator_handshake",
    "responder_handshake",
]
