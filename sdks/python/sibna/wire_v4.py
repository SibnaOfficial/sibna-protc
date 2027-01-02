"""
Sibna Protocol — Wire v4 primitives (pure Python mirror of the Rust core
`core/src/wire_v4.rs`; see WIRE_V4_SPECIFICATION.md).

BundleV4 codec + verification, sealed-sender seal/open, mailbox token
derivation, blind rate-token commitments, padding buckets, and the v4
X3DH negotiation (profile-bound transcript + PQ downgrade prevention).
The v3 formats in `x3dh.py`/`envelope.py` are untouched.
"""

from __future__ import annotations

import hashlib
import struct
import time
from dataclasses import dataclass, field
from typing import Any, Optional

from . import constants as C
from .crypto import (
    Ed25519KeyPair,
    X25519KeyPair,
    blake3_hash,
    chacha20_poly1305_decrypt,
    chacha20_poly1305_encrypt,
    hkdf,
    hmac_sha256,
    ml_kem_768_decapsulate,
    ml_kem_768_encapsulate,
    random_bytes,
)
from .errors import CryptoError, ValidationError

WIRE_VERSION_V4 = 4
FEATURE_PQ = 0x01
FEATURE_ENC_HEADER = 0x02
FEATURE_SEALED_SENDER = 0x04
FEATURE_PADDING = 0x08
FEATURE_COVER = 0x10
FEATURE_INNER_SIGNATURE = 0x20
REQUIRED_FEATURES_V4 = FEATURE_ENC_HEADER | FEATURE_SEALED_SENDER

_BUNDLE_MAGIC = b"SIB4"
_SPK_DOMAIN_V4 = b"SibnaSignedPreKey_v4"
_DEVICE_DOMAIN_V4 = b"SibnaDeviceV4_v1"
_BUNDLE_DOMAIN_V4 = b"SibnaBundleV4_v1"
_SEALED_SALT_V4 = b"SibnaSealedV4"
_SEALED_INFO_V4 = b"SibnaSealedSenderV4"
_MAILBOX_DOMAIN_V4 = b"SibnaMailboxV4\x00"
_RATE_TOKEN_DOMAIN_V4 = b"SibnaRateTokenV4"
_TRANSCRIPT_BIND_V4 = b"SibnaX3DH_TranscriptBind_v4"
_SHARED_SECRET_V4 = b"SibnaX3DHv4_SharedSecret"

PADDING_BUCKETS = (512, 1024, 2048, 4096, 8192, 16384, 32768, 65536)


def _now() -> int:
    return int(time.time())


# ─── Bundle v4 ──────────────────────────────────────────────────────────────


@dataclass
class BundleV4:
    """Wire v4 prekey bundle (WIRE_V4_SPECIFICATION §3)."""

    features: int
    pq_policy: int
    identity_key: bytes
    x25519_identity_key: bytes
    signed_prekey: bytes
    spk_signature: bytes
    bundle_id: bytes
    issued_at: int
    expiration: int
    device_id: int
    root_identity_key: bytes
    device_signature: bytes
    onetime_prekey: Optional[bytes]
    pq_public_key: Optional[bytes]
    sealed_sender_pub: bytes
    mailbox_token: bytes
    mailbox_epoch: int
    bundle_signature: bytes = bytes(64)
    min_wire: int = WIRE_VERSION_V4

    # -- construction -------------------------------------------------
    @classmethod
    def create(
        cls,
        *,
        identity_ed: Ed25519KeyPair,
        root_ed: Ed25519KeyPair,
        x25519_identity_key: bytes,
        signed_prekey: bytes,
        features: int,
        pq_policy: int,
        device_id: int = 0,
        onetime_prekey: Optional[bytes] = None,
        pq_public_key: Optional[bytes] = None,
        sealed_sender_pub: bytes,
        mailbox_token: bytes,
        mailbox_epoch: int,
        bundle_id: Optional[bytes] = None,
        issued_at: Optional[int] = None,
        expiration: Optional[int] = None,
    ) -> "BundleV4":
        identity_key = identity_ed.public_key
        root_identity_key = root_ed.public_key
        spk_signature = identity_ed.sign(_SPK_DOMAIN_V4 + signed_prekey)
        device_signature = root_ed.sign(
            _DEVICE_DOMAIN_V4 + identity_key + struct.pack("<I", device_id)
        )
        bundle = cls(
            features=features,
            pq_policy=pq_policy,
            identity_key=identity_key,
            x25519_identity_key=x25519_identity_key,
            signed_prekey=signed_prekey,
            spk_signature=spk_signature,
            bundle_id=bundle_id or random_bytes(16),
            issued_at=issued_at if issued_at is not None else _now(),
            expiration=expiration if expiration is not None else _now() + 30 * 86400,
            device_id=device_id & 0xFFFFFFFF,
            root_identity_key=root_identity_key,
            device_signature=device_signature,
            onetime_prekey=onetime_prekey,
            pq_public_key=pq_public_key,
            sealed_sender_pub=sealed_sender_pub,
            mailbox_token=mailbox_token,
            mailbox_epoch=mailbox_epoch,
        )
        bundle.bundle_signature = identity_ed.sign(_BUNDLE_DOMAIN_V4 + bundle.signed_payload())
        return bundle

    # -- codec ----------------------------------------------------------
    def signed_payload(self) -> bytes:
        out = bytearray()
        out.extend(_BUNDLE_MAGIC)
        out.append(WIRE_VERSION_V4)
        out.append(self.features)
        out.append(self.min_wire)
        out.append(self.pq_policy)
        out.extend(self.identity_key)
        out.extend(self.x25519_identity_key)
        out.extend(self.signed_prekey)
        out.extend(self.spk_signature)
        out.extend(self.bundle_id)
        out.extend(struct.pack("<Q", self.issued_at))
        out.extend(struct.pack("<Q", self.expiration))
        out.extend(struct.pack("<I", self.device_id))
        out.extend(self.root_identity_key)
        out.extend(self.device_signature)
        if self.onetime_prekey is not None:
            out.append(1)
            out.extend(self.onetime_prekey)
        else:
            out.append(0)
        if self.pq_public_key is not None:
            out.append(1)
            out.extend(struct.pack("<I", len(self.pq_public_key)))
            out.extend(self.pq_public_key)
        else:
            out.append(0)
        out.extend(self.sealed_sender_pub)
        out.extend(self.mailbox_token)
        out.extend(struct.pack("<Q", self.mailbox_epoch))
        return bytes(out)

    def to_bytes(self) -> bytes:
        return self.signed_payload() + self.bundle_signature

    @classmethod
    def from_bytes(cls, data: bytes) -> "BundleV4":
        off = 0

        def take(n: int) -> bytes:
            nonlocal off
            if len(data) < off + n:
                raise ValidationError("truncated BundleV4")
            chunk = data[off : off + n]
            off += n
            return chunk

        if take(4) != _BUNDLE_MAGIC:
            raise ValidationError("bad BundleV4 magic")
        if take(1)[0] != WIRE_VERSION_V4:
            raise ValidationError("unsupported BundleV4 version")
        features = take(1)[0]
        min_wire = take(1)[0]
        pq_policy = take(1)[0]
        identity_key = take(32)
        x25519_identity_key = take(32)
        signed_prekey = take(32)
        spk_signature = take(64)
        bundle_id = take(16)
        issued_at = struct.unpack("<Q", take(8))[0]
        expiration = struct.unpack("<Q", take(8))[0]
        device_id = struct.unpack("<I", take(4))[0]
        root_identity_key = take(32)
        device_signature = take(64)
        onetime_prekey = take(32) if take(1)[0] == 1 else None
        if take(1)[0] == 1:
            pq_len = struct.unpack("<I", take(4))[0]
            pq_public_key: Optional[bytes] = take(pq_len)
        else:
            pq_public_key = None
        sealed_sender_pub = take(32)
        mailbox_token_raw = take(32)
        mailbox_epoch = struct.unpack("<Q", take(8))[0]
        bundle_signature = take(64)
        if off != len(data):
            raise ValidationError("trailing bytes in BundleV4")
        return cls(
            features=features,
            pq_policy=pq_policy,
            identity_key=identity_key,
            x25519_identity_key=x25519_identity_key,
            signed_prekey=signed_prekey,
            spk_signature=spk_signature,
            bundle_id=bundle_id,
            issued_at=issued_at,
            expiration=expiration,
            device_id=device_id,
            root_identity_key=root_identity_key,
            device_signature=device_signature,
            onetime_prekey=onetime_prekey,
            pq_public_key=pq_public_key,
            sealed_sender_pub=sealed_sender_pub,
            mailbox_token=mailbox_token_raw,
            mailbox_epoch=mailbox_epoch,
            bundle_signature=bundle_signature,
            min_wire=min_wire,
        )

    # -- verification ---------------------------------------------------
    def validate(self, now: Optional[int] = None) -> None:
        now = _now() if now is None else now
        if self.expiration < now:
            raise CryptoError("BundleV4 expired")
        if self.min_wire > WIRE_VERSION_V4:
            raise CryptoError("BundleV4 min_wire exceeds local maximum")
        if bool(self.features & FEATURE_PQ) != (self.pq_public_key is not None):
            raise CryptoError("BundleV4 PQ feature/key presence mismatch")
        if self.pq_public_key is not None and len(self.pq_public_key) != 1184:
            raise CryptoError("BundleV4 PQ key must be ML-KEM-768 (1184 bytes)")
        if not Ed25519KeyPair.verify_with_key(
            self.identity_key, _SPK_DOMAIN_V4 + self.signed_prekey, self.spk_signature
        ):
            raise CryptoError("BundleV4 SPK signature invalid")
        dev_payload = _DEVICE_DOMAIN_V4 + self.identity_key + struct.pack("<I", self.device_id)
        if not Ed25519KeyPair.verify_with_key(
            self.root_identity_key, dev_payload, self.device_signature
        ):
            raise CryptoError("BundleV4 device signature invalid")
        if not Ed25519KeyPair.verify_with_key(
            self.identity_key,
            _BUNDLE_DOMAIN_V4 + self.signed_payload(),
            self.bundle_signature,
        ):
            raise CryptoError("BundleV4 bundle signature invalid")

    def pq_required(self, local_required: bool) -> bool:
        return local_required or self.pq_policy == 1


# ─── Sealed sender ──────────────────────────────────────────────────────────


@dataclass
class SealedSenderPlaintext:
    sender_ed: bytes
    sender_x25519: bytes
    sender_device: int
    sender_signing: bytes
    expiry: int


@dataclass
class SealedSenderBox:
    eph_pub: bytes
    nonce: bytes
    ct: bytes

    def to_json(self) -> dict[str, str]:
        return {
            "eph_pub": self.eph_pub.hex(),
            "nonce": self.nonce.hex(),
            "ct": self.ct.hex(),
        }

    @classmethod
    def from_json(cls, obj: dict[str, Any]) -> "SealedSenderBox":
        try:
            eph_pub = bytes.fromhex(obj["eph_pub"])
            nonce = bytes.fromhex(obj["nonce"])
            ct = bytes.fromhex(obj["ct"])
        except (KeyError, ValueError, TypeError) as exc:
            raise ValidationError("invalid sealed_sender json") from exc
        if len(eph_pub) != 32 or len(nonce) != 12:
            raise ValidationError("invalid sealed_sender field lengths")
        return cls(eph_pub=eph_pub, nonce=nonce, ct=ct)


def _sealed_key(shared: bytes) -> bytes:
    return hkdf(shared, salt=_SEALED_SALT_V4, info=_SEALED_INFO_V4, length=32)


def _sealed_ad(mailbox_token_raw: bytes, message_id: bytes, payload: bytes) -> bytes:
    return mailbox_token_raw + message_id + hashlib.sha256(payload).digest()


SEALED_BIND_DOMAIN_V4 = b"SibnaSealedBindV4\x00"


def _sealed_bind_bytes(plain: SealedSenderPlaintext, recipient_ed: bytes) -> bytes:
    return (
        SEALED_BIND_DOMAIN_V4
        + plain.sender_ed
        + plain.sender_x25519
        + struct.pack("<I", plain.sender_device)
        + plain.sender_signing
        + struct.pack("<Q", plain.expiry)
        + recipient_ed
    )


def seal_sender(
    *,
    recipient_sealed_pub: bytes,
    mailbox_token_raw: bytes,
    message_id: bytes,
    payload: bytes,
    plain: SealedSenderPlaintext,
    signer_ed: Ed25519KeyPair,
    recipient_ed: bytes,
) -> SealedSenderBox:
    eph = X25519KeyPair.generate()
    shared = eph.dh(recipient_sealed_pub)
    key = _sealed_key(shared)
    pt = (
        plain.sender_ed
        + plain.sender_x25519
        + struct.pack("<I", plain.sender_device)
        + plain.sender_signing
        + struct.pack("<Q", plain.expiry)
    )
    # RT-01: Ed25519 identity-binding signature (verified on open). Binds
    # the claimed Ed25519 identity to the X25519 session key for THIS
    # recipient; without it anyone could seal a box claiming another sender.
    pt += signer_ed.sign(_sealed_bind_bytes(plain, recipient_ed))
    ad = _sealed_ad(mailbox_token_raw, message_id, payload)
    blob = chacha20_poly1305_encrypt(key, pt, ad, random_bytes(C.NONCE_LENGTH))
    return SealedSenderBox(eph_pub=eph.public_key, nonce=blob[:12], ct=blob[12:])


def open_sender(
    *,
    box: SealedSenderBox,
    recipient_sealed_priv: X25519KeyPair,
    mailbox_token_raw: bytes,
    message_id: bytes,
    payload: bytes,
    recipient_ed: bytes,
) -> SealedSenderPlaintext:
    shared = recipient_sealed_priv.dh(box.eph_pub)
    key = _sealed_key(shared)
    ad = _sealed_ad(mailbox_token_raw, message_id, payload)
    pt = chacha20_poly1305_decrypt(key, box.nonce + box.ct, ad)
    if len(pt) != 172:
        raise CryptoError("invalid sealed sender plaintext length")
    plain = SealedSenderPlaintext(
        sender_ed=pt[0:32],
        sender_x25519=pt[32:64],
        sender_device=struct.unpack("<I", pt[64:68])[0],
        sender_signing=pt[68:100],
        expiry=struct.unpack("<Q", pt[100:108])[0],
    )
    # RT-01: claimed identity must prove ownership of the claimed X25519
    # key for this recipient (context binding prevents proof replay).
    if not Ed25519KeyPair.verify_with_key(
        plain.sender_ed, _sealed_bind_bytes(plain, recipient_ed), pt[108:172]
    ):
        raise CryptoError("sealed sender identity binding signature invalid")
    return plain


# ─── Mailbox + rate tokens ──────────────────────────────────────────────────


def mailbox_token(secret: bytes, epoch: int, idx: int) -> bytes:
    return hmac_sha256(
        secret,
        _MAILBOX_DOMAIN_V4 + struct.pack("<Q", epoch) + struct.pack("<I", idx),
    )


def mailbox_token_id(token_raw: bytes) -> str:
    return hashlib.sha256(token_raw).hexdigest()


def current_mailbox_epoch(now: Optional[int] = None) -> int:
    return (_now() if now is None else now) // 86_400


def new_rate_token() -> bytes:
    return random_bytes(32)


def rate_commitment(token_raw: bytes) -> str:
    return hashlib.sha256(_RATE_TOKEN_DOMAIN_V4 + token_raw).hexdigest()


# ─── Padding buckets (spec §10) ─────────────────────────────────────────────


def bucket_for(length: int) -> int:
    for b in PADDING_BUCKETS:
        if length <= b:
            return b
    step = 65_536
    return -(-length // step) * step


def pad_to_bucket(padded: bytes) -> bytes:
    total = max(bucket_for(len(padded) + 4), len(padded) + 4)
    fill = random_bytes(total - len(padded) - 4)
    return padded + fill + struct.pack("<I", len(padded))


def unpad_bucket(data: bytes) -> bytes:
    if len(data) < 4:
        raise ValidationError("bucket-padded data too short")
    orig_len = struct.unpack("<I", data[-4:])[0]
    if orig_len > len(data) - 4:
        raise ValidationError("invalid bucket length tail")
    return data[:orig_len]


# ─── X3DH v4 (spec §4) ──────────────────────────────────────────────────────


@dataclass
class V4HandshakeResult:
    shared_secret: bytes
    pq_ciphertext: Optional[bytes]
    profile_byte: int


def v4_associated_data(initiator_ed: bytes, responder_ed: bytes, profile_byte: int) -> bytes:
    return initiator_ed + responder_ed + bytes([profile_byte, WIRE_VERSION_V4])


def _negotiate_profile(bundle: BundleV4, local_features: int) -> int:
    negotiated = bundle.features & local_features
    if negotiated & REQUIRED_FEATURES_V4 != REQUIRED_FEATURES_V4:
        raise CryptoError("v4 required features not mutually supported (downgrade refused)")
    return negotiated


def x3dh_initiator_v4(
    *,
    identity_keypair: X25519KeyPair,
    ephemeral_keypair: X25519KeyPair,
    peer_bundle: BundleV4,
    local_features: int,
    pq_required_local: bool = False,
    our_device_id: bytes = bytes(16),
    peer_device_id: bytes = bytes(16),
    transcript_hash_ext: bytes = bytes(32),
    expected_identity_key: Optional[bytes] = None,
    now: Optional[int] = None,
) -> V4HandshakeResult:
    peer_bundle.validate(now)
    if expected_identity_key is not None and peer_bundle.identity_key != expected_identity_key:
        raise CryptoError("BundleV4 identity mismatch (pinned peer expected)")
    profile = _negotiate_profile(peer_bundle, local_features)
    pq_required = peer_bundle.pq_required(pq_required_local)
    use_pq = pq_required or bool(profile & FEATURE_PQ)

    dh1 = identity_keypair.dh(peer_bundle.signed_prekey)
    dh2 = ephemeral_keypair.dh(peer_bundle.x25519_identity_key)
    dh3 = ephemeral_keypair.dh(peer_bundle.signed_prekey)
    concat = dh1 + dh2 + dh3
    if peer_bundle.onetime_prekey:
        concat += ephemeral_keypair.dh(peer_bundle.onetime_prekey)

    parts = [
        identity_keypair.public_key,
        ephemeral_keypair.public_key,
        peer_bundle.x25519_identity_key,
        peer_bundle.signed_prekey,
    ]
    if peer_bundle.onetime_prekey:
        parts.append(peer_bundle.onetime_prekey)
    parts.extend([our_device_id, peer_device_id, bytes([profile, WIRE_VERSION_V4])])
    transcript_hash = blake3_hash(*parts)
    combined = hkdf(transcript_hash, salt=transcript_hash_ext, info=_TRANSCRIPT_BIND_V4, length=32)

    pq_ct = None
    if use_pq:
        if peer_bundle.pq_public_key is None:
            raise CryptoError("PQ required by policy but peer bundle has no ML-KEM key")
        pq_ct, pq_ss = ml_kem_768_encapsulate(peer_bundle.pq_public_key)
        concat += pq_ss

    shared = hkdf(concat, salt=combined, info=_SHARED_SECRET_V4, length=32)
    return V4HandshakeResult(shared_secret=shared, pq_ciphertext=pq_ct, profile_byte=profile)


def x3dh_responder_v4(
    *,
    identity_keypair: X25519KeyPair,
    signed_prekeypair: X25519KeyPair,
    onetime_prekeypair: Optional[X25519KeyPair],
    peer_identity_x25519: bytes,
    peer_ephemeral: bytes,
    profile_byte: int,
    pq_required: bool,
    our_pq_secret_key: Optional[bytes] = None,
    peer_pq_ciphertext: Optional[bytes] = None,
    our_device_id: bytes = bytes(16),
    peer_device_id: bytes = bytes(16),
    transcript_hash_ext: bytes = bytes(32),
) -> V4HandshakeResult:
    if profile_byte & REQUIRED_FEATURES_V4 != REQUIRED_FEATURES_V4:
        raise CryptoError("v4 required features missing in negotiated profile")
    if pq_required and (our_pq_secret_key is None or peer_pq_ciphertext is None):
        raise CryptoError("PQ required by policy but PQ material missing — refusing downgrade")

    dh1 = signed_prekeypair.dh(peer_identity_x25519)
    dh2 = identity_keypair.dh(peer_ephemeral)
    dh3 = signed_prekeypair.dh(peer_ephemeral)
    concat = dh1 + dh2 + dh3
    if onetime_prekeypair is not None:
        concat += onetime_prekeypair.dh(peer_ephemeral)

    parts = [
        peer_identity_x25519,
        peer_ephemeral,
        identity_keypair.public_key,
        signed_prekeypair.public_key,
    ]
    if onetime_prekeypair is not None:
        parts.append(onetime_prekeypair.public_key)
    parts.extend([peer_device_id, our_device_id, bytes([profile_byte, WIRE_VERSION_V4])])
    transcript_hash = blake3_hash(*parts)
    combined = hkdf(transcript_hash, salt=transcript_hash_ext, info=_TRANSCRIPT_BIND_V4, length=32)

    if our_pq_secret_key is not None and peer_pq_ciphertext is not None:
        concat += ml_kem_768_decapsulate(our_pq_secret_key, peer_pq_ciphertext)

    shared = hkdf(concat, salt=combined, info=_SHARED_SECRET_V4, length=32)
    return V4HandshakeResult(
        shared_secret=shared, pq_ciphertext=peer_pq_ciphertext, profile_byte=profile_byte
    )


__all__ = [
    "WIRE_VERSION_V4",
    "FEATURE_PQ",
    "FEATURE_ENC_HEADER",
    "FEATURE_SEALED_SENDER",
    "FEATURE_PADDING",
    "FEATURE_COVER",
    "FEATURE_INNER_SIGNATURE",
    "REQUIRED_FEATURES_V4",
    "BundleV4",
    "SealedSenderBox",
    "SealedSenderPlaintext",
    "seal_sender",
    "open_sender",
    "mailbox_token",
    "mailbox_token_id",
    "current_mailbox_epoch",
    "new_rate_token",
    "rate_commitment",
    "pad_to_bucket",
    "unpad_bucket",
    "bucket_for",
    "V4HandshakeResult",
    "v4_associated_data",
    "x3dh_initiator_v4",
    "x3dh_responder_v4",
]
