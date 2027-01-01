"""
Sibna Protocol v3.0.2 — Group Messaging (Sender Keys).

Implements the sender-key group design from the Rust core
(`core/src/group/mod.rs`). Each group member has a SenderKey chain; messages are
encrypted with a per-message key derived from the chain and authenticated with
the sender's Ed25519 identity key.

Wire format for a group message:

    group_id(32) || sender_key_id(4 LE) || message_number(4 LE)
    || epoch(8 LE) || timestamp(8 LE) || ct_len(4 LE) || ciphertext
    || sig_len(4 LE) || signature

The ciphertext is ``nonce(12) || ct || tag`` from ChaCha20-Poly1305 with
associated data = group_id. The signature (Ed25519) covers
``signable_bytes() = group_id || sender_key_id || message_number || epoch ||
timestamp || SHA-256(ciphertext)``.

Key distribution (SenderKeyMessage, wire format v2) binds group_id, sender
public key, recipient public key, ephemeral public key, key_id,
sender_message_number, timestamp and the encrypted chain key under an
Ed25519 signature with domain ``SibnaGroupKeyDistribute_v2\\x00`` (see
`SenderKeyMessage.signable_bytes`). Distribution messages carry a freshness
window (not older than 3600 s, not more than 300 s in the future), enforced
on install by both implementations.

Signing is mandatory: `GroupSession.encrypt` requires a signing identity
and fails closed without one (unsigned group messages are rejected by
receivers). Sender-key rotation is explicit: `encrypt` fails closed when
the per-key message bound (1000) is reached or the key has expired — the
caller must call `rotate_sender_key()` and redistribute via
`get_key_distribution_message()`. Neither `encrypt` nor `remove_member`
rotates silently (that previously stranded receivers on the old key).
"""

from __future__ import annotations

import os
import struct
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from . import constants as C
from .crypto import (
    X25519KeyPair,
    Ed25519KeyPair,
    chacha20_poly1305_decrypt,
    chacha20_poly1305_encrypt,
    hkdf,
    sha256,
)
from .errors import CryptoError, ValidationError

MAX_GROUP_SIZE = C.MAX_GROUP_SIZE
MAX_GROUP_MESSAGE_SIZE = C.MAX_GROUP_MESSAGE_SIZE
DEFAULT_KEY_EXPIRATION_SECS = 7 * 86400

GROUP_MESSAGE_KEY_INFO = C.GROUP_MESSAGE_KEY_INFO
GROUP_CHAIN_KEY_INFO = C.GROUP_CHAIN_KEY_INFO
GROUP_KEY_DISTRIBUTE_INFO = C.GROUP_KEY_DISTRIBUTE_INFO


class SenderKey:
    """Sender key for group encryption (matches Rust ``SenderKey``)."""

    def __init__(
        self,
        chain_key: bytes,
        message_number: int = 0,
        key_id: int = 0,
        created_at: Optional[float] = None,
        expiration: Optional[float] = None,
    ):
        if len(chain_key) != C.KEY_LENGTH:
            raise ValidationError("chain_key must be 32 bytes")
        self.chain_key = chain_key
        self.message_number = message_number
        self.key_id = key_id
        self.created_at = created_at or time.time()
        self.expiration = expiration

    @classmethod
    def generate(cls, key_id: int = 0) -> "SenderKey":
        return cls(
            chain_key=os.urandom(C.KEY_LENGTH),
            key_id=key_id,
            expiration=time.time() + DEFAULT_KEY_EXPIRATION_SECS,
        )

    def next_message_key(self) -> bytes:
        """Derive next message key and advance the chain."""
        if self.expiration and time.time() > self.expiration:
            raise CryptoError("Sender key expired")
        message_key = hkdf(
            self.chain_key, salt=None, info=GROUP_MESSAGE_KEY_INFO, length=C.KEY_LENGTH
        )
        next_chain = hkdf(self.chain_key, salt=None, info=GROUP_CHAIN_KEY_INFO, length=C.KEY_LENGTH)
        self.chain_key = next_chain
        self.message_number += 1
        return message_key

    @property
    def is_expired(self) -> bool:
        if self.expiration is None:
            return False
        return time.time() > self.expiration

    def clone(self) -> "SenderKey":
        """Independent copy for transactional decrypt (audit F-04)."""
        return SenderKey(
            chain_key=self.chain_key,
            message_number=self.message_number,
            key_id=self.key_id,
            created_at=self.created_at,
            expiration=self.expiration,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "chain_key": self.chain_key.hex(),
            "message_number": self.message_number,
            "key_id": self.key_id,
            "created_at": self.created_at,
            "expiration": self.expiration,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "SenderKey":
        return cls(
            chain_key=bytes.fromhex(d["chain_key"]),
            message_number=d["message_number"],
            key_id=d["key_id"],
            created_at=d.get("created_at"),
            expiration=d.get("expiration"),
        )


@dataclass
class SenderKeyMessage:
    """Key distribution message for group join.

    Audit F-03: the ephemeral public key and the intended recipient are
    now carried INSIDE the message and covered by the signature — the
    previous format omitted both, forcing the ephemeral key over a
    separate unauthenticated channel and leaving the sender identity
    itself unsigned.
    """

    group_id: bytes
    sender_public_key: bytes  # Ed25519 public key (32 bytes)
    encrypted_key: bytes  # ChaCha20-Poly1305(nonce||ct||tag) of sender chain key
    signature: bytes  # Ed25519 signature
    key_id: int
    timestamp: float = field(default_factory=time.time)
    ephemeral_public_key: bytes = bytes(32)
    recipient_public_key: bytes = bytes(32)
    sender_message_number: int = 0

    def signable_bytes(self) -> bytes:
        # Domain-separated, length-unambiguous binding of every field
        # that matters to acceptance decisions (audit F-03).
        return (
            b"SibnaGroupKeyDistribute_v2\x00"
            + self.group_id
            + self.sender_public_key
            + self.recipient_public_key
            + self.ephemeral_public_key
            + struct.pack("<I", self.key_id)
            + struct.pack("<Q", self.sender_message_number)
            + struct.pack("<q", int(self.timestamp))
            + struct.pack("<I", len(self.encrypted_key))
            + self.encrypted_key
        )

    def sign(self, identity: Ed25519KeyPair) -> bytes:
        self.signature = identity.sign(self.signable_bytes())
        return self.signature

    def verify_signature(self) -> bool:
        if len(self.signature) != C.ED25519_SIGNATURE_LENGTH:
            return False
        return Ed25519KeyPair.verify_with_key(
            self.sender_public_key, self.signable_bytes(), self.signature
        )

    def to_bytes(self) -> bytes:
        return (
            self.group_id
            + self.sender_public_key
            + struct.pack("<I", self.key_id)
            + struct.pack("<q", int(self.timestamp))
            + struct.pack("<I", len(self.encrypted_key))
            + self.encrypted_key
            + struct.pack("<I", len(self.signature))
            + self.signature
            + self.ephemeral_public_key
            + self.recipient_public_key
            + struct.pack("<Q", self.sender_message_number)
        )

    @classmethod
    def from_bytes(cls, data: bytes) -> "SenderKeyMessage":
        # Bounds-checked parsing (audit F-13): never struct.error on
        # truncated attacker input; require exact consumption.
        def need(n: int) -> None:
            if len(data) - offset < n:
                raise ValidationError("SenderKeyMessage truncated")

        offset = 0
        need(32)
        group_id = data[offset : offset + 32]
        offset += 32
        need(32)
        sender_public_key = data[offset : offset + 32]
        offset += 32
        need(4)
        key_id = struct.unpack("<I", data[offset : offset + 4])[0]
        offset += 4
        need(8)
        timestamp = struct.unpack("<q", data[offset : offset + 8])[0]
        offset += 8
        need(4)
        enc_key_len = struct.unpack("<I", data[offset : offset + 4])[0]
        offset += 4
        if enc_key_len > MAX_GROUP_MESSAGE_SIZE + 1024:
            raise ValidationError("SenderKeyMessage encrypted_key too large")
        need(enc_key_len)
        encrypted_key = data[offset : offset + enc_key_len]
        offset += enc_key_len
        need(4)
        sig_len = struct.unpack("<I", data[offset : offset + 4])[0]
        offset += 4
        if sig_len != C.ED25519_SIGNATURE_LENGTH:
            raise ValidationError("SenderKeyMessage signature must be 64 bytes")
        need(sig_len)
        signature = data[offset : offset + sig_len]
        offset += sig_len
        need(32)
        ephemeral_public_key = data[offset : offset + 32]
        offset += 32
        need(32)
        recipient_public_key = data[offset : offset + 32]
        offset += 32
        need(8)
        sender_message_number = struct.unpack("<Q", data[offset : offset + 8])[0]
        offset += 8
        if offset != len(data):
            raise ValidationError("SenderKeyMessage has trailing data")
        return cls(
            group_id=group_id,
            sender_public_key=sender_public_key,
            encrypted_key=encrypted_key,
            signature=signature,
            key_id=key_id,
            timestamp=float(timestamp),
            ephemeral_public_key=ephemeral_public_key,
            recipient_public_key=recipient_public_key,
            sender_message_number=sender_message_number,
        )


class GroupMessage:
    """An encrypted + signed group message."""

    def __init__(
        self,
        group_id: bytes,
        sender_key_id: int,
        message_number: int,
        ciphertext: bytes,
        epoch: int,
        timestamp: int,
        sender_signature: bytes,
    ):
        self.group_id = group_id
        self.sender_key_id = sender_key_id
        self.message_number = message_number
        self.ciphertext = ciphertext
        self.epoch = epoch
        self.timestamp = timestamp
        self.sender_signature = sender_signature

    def signable_bytes(self) -> bytes:
        ct_hash = sha256(self.ciphertext)
        buf = bytearray()
        buf.extend(self.group_id)
        buf.extend(struct.pack("<I", self.sender_key_id))
        buf.extend(struct.pack("<I", self.message_number))
        buf.extend(struct.pack("<Q", self.epoch))
        buf.extend(struct.pack("<Q", self.timestamp))
        buf.extend(ct_hash)
        return bytes(buf)

    def to_bytes(self) -> bytes:
        out = bytearray()
        out.extend(self.group_id)
        out.extend(struct.pack("<I", self.sender_key_id))
        out.extend(struct.pack("<I", self.message_number))
        out.extend(struct.pack("<Q", self.epoch))
        out.extend(struct.pack("<Q", self.timestamp))
        out.extend(struct.pack("<I", len(self.ciphertext)))
        out.extend(self.ciphertext)
        out.extend(struct.pack("<I", len(self.sender_signature)))
        out.extend(self.sender_signature)
        return bytes(out)

    @classmethod
    def from_bytes(cls, data: bytes) -> "GroupMessage":
        # Bounds-checked parsing (audit F-13).
        if len(data) > MAX_GROUP_MESSAGE_SIZE + 4096:
            raise ValidationError("GroupMessage too large")

        def need(n: int) -> None:
            if len(data) - offset < n:
                raise ValidationError("GroupMessage truncated")

        offset = 0
        need(32)
        group_id = data[offset : offset + 32]
        offset += 32
        need(4)
        sender_key_id = struct.unpack("<I", data[offset : offset + 4])[0]
        offset += 4
        need(4)
        message_number = struct.unpack("<I", data[offset : offset + 4])[0]
        offset += 4
        need(8)
        epoch = struct.unpack("<Q", data[offset : offset + 8])[0]
        offset += 8
        need(8)
        timestamp = struct.unpack("<Q", data[offset : offset + 8])[0]
        offset += 8
        need(4)
        ct_len = struct.unpack("<I", data[offset : offset + 4])[0]
        offset += 4
        if ct_len > MAX_GROUP_MESSAGE_SIZE + 1024:
            raise ValidationError("GroupMessage ciphertext too large")
        need(ct_len)
        ciphertext = data[offset : offset + ct_len]
        offset += ct_len
        need(4)
        sig_len = struct.unpack("<I", data[offset : offset + 4])[0]
        offset += 4
        if sig_len != C.ED25519_SIGNATURE_LENGTH:
            raise ValidationError("GroupMessage signature must be 64 bytes")
        need(sig_len)
        signature = data[offset : offset + sig_len]
        offset += sig_len
        if offset != len(data):
            raise ValidationError("GroupMessage has trailing data")
        return cls(
            group_id=group_id,
            sender_key_id=sender_key_id,
            message_number=message_number,
            ciphertext=ciphertext,
            epoch=epoch,
            timestamp=timestamp,
            sender_signature=signature,
        )


class GroupSession:
    """Group encryption session using Sender Keys."""

    def __init__(self, group_id: bytes):
        if len(group_id) != 32:
            raise ValidationError("group_id must be 32 bytes")
        self.group_id = group_id
        self._sender_key: Optional[SenderKey] = None
        self._sender_keys: Dict[bytes, SenderKey] = {}  # public_key -> SenderKey
        # Skipped message keys for out-of-order group delivery, keyed by
        # (sender_pub, key_id, message_number) — audit F-04. Bounded.
        self._skipped_group_keys: Dict[tuple[bytes, int, int], bytes] = {}
        self.members: List[bytes] = []
        self.epoch = 0
        self.created_at = time.time()
        self.last_activity = time.time()

    @classmethod
    def create(cls, group_id: Optional[bytes] = None) -> "GroupSession":
        if group_id is None:
            group_id = os.urandom(32)
        session = cls(group_id)
        session._sender_key = SenderKey.generate(key_id=1)
        return session

    def initialize_sender_key(self, key_id: int = 1) -> None:
        self._sender_key = SenderKey.generate(key_id=key_id)

    def add_member(self, public_key: bytes) -> None:
        if len(public_key) != 32:
            raise ValidationError("public key must be 32 bytes")
        if len(self.members) >= MAX_GROUP_SIZE:
            raise CryptoError("Group size limit reached")
        if public_key in self.members:
            raise CryptoError("Duplicate member")
        self.members.append(public_key)
        self.epoch += 1
        self.last_activity = time.time()

    def remove_member(self, public_key: bytes) -> None:
        self.members = [k for k in self.members if k != public_key]
        self._sender_keys.pop(public_key, None)
        self.epoch += 1
        # NOTE: the sender key is intentionally NOT rotated here. Rotating
        # without redistributing the new chain key would strand remaining
        # members. The caller MUST call rotate_sender_key() followed by
        # get_key_distribution_message() for the remaining members
        # immediately after a removal (future-secrecy requirement).
        self.last_activity = time.time()

    def rotate_sender_key(self) -> None:
        """Rotate our sender key to a fresh chain key (explicit).

        After rotating, distribute the new key via
        `get_key_distribution_message` — receivers cannot decrypt new-key
        messages until they install the distribution message.
        """
        if self._sender_key is None:
            raise CryptoError("No sender key — initialize group first")
        self._sender_key = SenderKey.generate(key_id=self._sender_key.key_id + 1)
        self.last_activity = time.time()

    # ── Sender operations ───────────────────────────────────────────

    def encrypt(
        self, plaintext: bytes, signing_identity: Optional[Ed25519KeyPair] = None
    ) -> GroupMessage:
        """Encrypt and sign a group message.

        Signing is MANDATORY: without `signing_identity` this fails closed
        (receivers reject unsigned messages, so producing one would be a
        silent footgun). If the sender key reached its 1000-message bound
        it also fails closed — call `rotate_sender_key()` and redistribute
        via `get_key_distribution_message()` instead of rotating silently.
        """
        if len(plaintext) > MAX_GROUP_MESSAGE_SIZE:
            raise CryptoError("Group message too large")
        if self._sender_key is None:
            raise CryptoError("No sender key — initialize group first")
        if signing_identity is None:
            raise CryptoError(
                "signing_identity is required — unsigned group messages are not produced"
            )
        if self._sender_key.message_number > 1000:
            raise CryptoError(
                "Sender key rotation required (1000-message limit) — "
                "call rotate_sender_key() and redistribute the key"
            )

        message_key = self._sender_key.next_message_key()
        nonce = os.urandom(C.NONCE_LENGTH)
        ct_and_tag = chacha20_poly1305_encrypt(message_key, plaintext, self.group_id, nonce)
        self._sender_key.message_number  # already advanced
        msg_number = self._sender_key.message_number - 1

        message = GroupMessage(
            group_id=self.group_id,
            sender_key_id=self._sender_key.key_id,
            message_number=msg_number,
            ciphertext=ct_and_tag,
            epoch=self.epoch,
            timestamp=int(time.time()),
            sender_signature=b"",
        )
        message.sender_signature = signing_identity.sign(message.signable_bytes())

        self.last_activity = time.time()
        return message

    def get_key_distribution_message(
        self, identity: Ed25519KeyPair, member_public_keys: List[bytes]
    ) -> List[SenderKeyMessage]:
        if self._sender_key is None:
            raise CryptoError("No sender key")
        messages = []
        for member_pub in member_public_keys:
            ephemeral = X25519KeyPair.generate()
            shared = ephemeral.dh(member_pub)
            enc_key = hkdf(shared, salt=None, info=GROUP_KEY_DISTRIBUTE_INFO, length=C.KEY_LENGTH)
            encrypted = chacha20_poly1305_encrypt(
                enc_key, self._sender_key.chain_key
            )  # nonce||ct||tag
            msg = SenderKeyMessage(
                group_id=self.group_id,
                sender_public_key=identity.public_key,
                encrypted_key=encrypted,
                signature=b"",
                key_id=self._sender_key.key_id,
                ephemeral_public_key=ephemeral.public_key,
                recipient_public_key=member_pub,
                # Bind the sender's NEXT message number (audit F-05) so
                # the receiver installs the chain at the exact index.
                sender_message_number=self._sender_key.message_number,
            )
            msg.sign(identity)
            messages.append(msg)
        return messages

    # ── Receiver operations ─────────────────────────────────────────

    def process_key_distribution(
        self,
        msg: SenderKeyMessage,
        our_x25519: X25519KeyPair,
        ephemeral_public: Optional[bytes] = None,
        expected_sender: Optional[bytes] = None,
    ) -> None:
        """Install a sender key from a distribution message (audit F-03/F-05).

        Enforces: valid signature over the full binding; group match;
        intended-recipient match (when bound); membership when the
        member list is populated; exact sender chain index from the
        signed ``sender_message_number``. The ephemeral public key
        normally arrives inside the signed message; the legacy
        out-of-band parameter is still accepted but, if both are
        present, they must agree.
        """
        if not msg.verify_signature():
            raise CryptoError("Invalid signature on key distribution message")
        # Freshness window (mirrors Rust SenderKeyMessage::validate):
        # reject future-dated (>300 s) and stale (>3600 s) distributions.
        now = int(time.time())
        ts = int(msg.timestamp)
        if ts > now + 300:
            raise CryptoError("Key distribution timestamp too far in the future")
        if now > ts + 3600:
            raise CryptoError("Expired key distribution message")
        if msg.group_id != self.group_id:
            raise CryptoError("Key distribution for a different group")
        if expected_sender is not None and msg.sender_public_key != expected_sender:
            raise CryptoError("Key distribution sender does not match expected sender")
        if self.members and msg.sender_public_key not in self.members:
            raise CryptoError("Key distribution from non-member")
        if msg.recipient_public_key != bytes(32) and (
            msg.recipient_public_key != our_x25519.public_key
        ):
            raise CryptoError("Key distribution intended for a different recipient")

        eph = msg.ephemeral_public_key
        if eph == bytes(32):
            if ephemeral_public is None:
                raise CryptoError("Missing ephemeral public key for key distribution")
            eph = ephemeral_public
        elif ephemeral_public is not None and ephemeral_public != eph:
            raise CryptoError("Ephemeral key mismatch in key distribution")

        shared = our_x25519.dh(eph)
        enc_key = hkdf(shared, salt=None, info=GROUP_KEY_DISTRIBUTE_INFO, length=C.KEY_LENGTH)
        try:
            chain_key = chacha20_poly1305_decrypt(enc_key, msg.encrypted_key)
        except Exception as exc:
            raise CryptoError("Key distribution decryption failed") from exc
        # Epoch rollback protection: reject key_id <= existing.
        existing = self._sender_keys.get(msg.sender_public_key)
        if existing is not None and msg.key_id <= existing.key_id:
            raise CryptoError("Possible epoch rollback attack: key_id not newer")
        self._sender_keys[msg.sender_public_key] = SenderKey(
            chain_key=chain_key,
            message_number=msg.sender_message_number,
            key_id=msg.key_id,
            expiration=time.time() + DEFAULT_KEY_EXPIRATION_SECS,
        )
        # Drop stale skipped keys for the replaced sender key.
        self._skipped_group_keys = {
            k: v
            for k, v in self._skipped_group_keys.items()
            if not (k[0] == msg.sender_public_key and k[1] == msg.key_id)
        }

    # Maximum forward gap accepted in one decrypt (audit F-04): a signed
    # message claiming a far-future number must not burn CPU or destroy
    # the chain. Matches the skipped-key cache bound.
    MAX_GROUP_SKIP = 2000

    def decrypt(self, message: GroupMessage, sender_public_key: bytes) -> bytes:
        """Decrypt a group message — transactional (audit F-04).

        Receiver state is committed ONLY after AEAD verification
        succeeds. A replayed or tampered message therefore cannot burn
        chain keys or desync the sender. Gaps beyond MAX_GROUP_SKIP are
        rejected before any key derivation. Already-consumed message
        numbers are rejected (replay), while genuinely out-of-order
        messages are served from the bounded skipped-key cache.
        """
        if len(message.sender_signature) == 0:
            raise CryptoError("Unsigned group message rejected")
        # Verify sender signature before deriving keys.
        vk_ok = Ed25519KeyPair.verify_with_key(
            sender_public_key, message.signable_bytes(), message.sender_signature
        )
        if not vk_ok:
            raise CryptoError("Invalid group message signature")
        if message.group_id != self.group_id:
            raise CryptoError("Group ID mismatch")
        if message.epoch < self.epoch:
            raise CryptoError("Stale epoch (replay/rollback)")
        if self.members and sender_public_key not in self.members:
            raise CryptoError("Sender is not a group member")
        if len(message.ciphertext) > MAX_GROUP_MESSAGE_SIZE + 1024:
            raise CryptoError("Group ciphertext too large")

        sender_key = self._sender_keys.get(sender_public_key)
        if sender_key is None:
            raise CryptoError("No sender key for this sender")
        if sender_key.key_id != message.sender_key_id:
            raise CryptoError("Key ID mismatch")
        if sender_key.is_expired:
            raise CryptoError("Sender key expired")

        cache_key = (sender_public_key, message.sender_key_id, message.message_number)

        # Work on a clone; commit only on AEAD success.
        work = sender_key.clone()
        new_skipped: Dict[tuple[bytes, int, int], bytes] = {}

        if message.message_number < work.message_number:
            # Out-of-order (or replay): only the skipped cache may serve it.
            mk = self._skipped_group_keys.get(cache_key)
            if mk is None:
                raise CryptoError("Message number already consumed (replay)")
            try:
                plaintext = chacha20_poly1305_decrypt(mk, message.ciphertext, self.group_id)
            except Exception as exc:
                raise CryptoError("Group decryption failed") from exc
            del self._skipped_group_keys[cache_key]
            self.last_activity = time.time()
            return plaintext

        gap = message.message_number - work.message_number
        if gap > self.MAX_GROUP_SKIP:
            raise CryptoError("Message number gap too large")

        # Derive (and tentatively cache) skipped keys up to the target.
        while work.message_number < message.message_number:
            skipped_mk = work.next_message_key()
            num = work.message_number - 1
            new_skipped[(sender_public_key, work.key_id, num)] = skipped_mk

        message_key = work.next_message_key()
        try:
            plaintext = chacha20_poly1305_decrypt(message_key, message.ciphertext, self.group_id)
        except Exception as exc:
            # Clone discarded: receiver chain is NOT advanced (F-04).
            raise CryptoError("Group decryption failed") from exc

        # AEAD succeeded — commit state.
        self._sender_keys[sender_public_key] = work
        self._skipped_group_keys.update(new_skipped)
        while len(self._skipped_group_keys) > self.MAX_GROUP_SKIP:
            oldest = next(iter(self._skipped_group_keys))
            del self._skipped_group_keys[oldest]
        self.last_activity = time.time()
        return plaintext


__all__ = [
    "SenderKey",
    "SenderKeyMessage",
    "GroupMessage",
    "GroupSession",
    "MAX_GROUP_SIZE",
    "MAX_GROUP_MESSAGE_SIZE",
]
