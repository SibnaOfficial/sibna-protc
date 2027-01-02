"""
Sibna Protocol v3.0.2 — Double Ratchet.

Wire-compatible with the Rust core (`core/src/ratchet/`).

Encrypt wire format (plaintext header, v3.0 default — matches Rust
`RatchetMessage::to_bytes`):

    dh_public(32) || message_number(8 LE) || previous_chain_length(8 LE) ||
    timestamp(8 LE) || nonce(12) || ciphertext || tag(16)

That is: RatchetHeader(56 bytes) || Encryptor output
         (nonce(12) || ciphertext || tag(16)).

Encrypted header (v3.1, `enable_header_encryption`):

    nonce(12) || ChaCha20-Poly1305(header)(56) || tag(16) || ciphertext(...)

Associated data: caller AD || header_bytes.

Double Ratchet KDFs match Rust `core/src/crypto/kdf.rs`:

    KDF_RK(root_key, dh_out) = HKDF(salt=root_key, ikm=dh_out,
                                     info="SibnaRatchet_v3", len=64)
        -> [root_key(32)][chain_key(32)]
    KDF_CK(chain_key):
        message_key   = HMAC-SHA256(chain_key, 0x01)
        next_chain_key= HMAC-SHA256(chain_key, 0x02)
    header_key        = HMAC-SHA256(chain_key, 0x03)

Initial session from X3DH shared secret:

    OKM = HKDF(salt="SibnaSession_v3", ikm=shared_secret,
               info="SibnaRootAndChainKey_v3", len=64)
    root_key   = OKM[:32]
    chain_key  = OKM[32:]

Skipped-message-key cache: up to MAX_SKIPPED_MESSAGES (2000) entries,
keyed by (remote_dh_public, message_number), single-use, evicted oldest-first.
"""

from __future__ import annotations

import os
import struct
import time
from dataclasses import dataclass, field
from typing import Dict, Optional, Tuple

from . import constants as C
from .crypto import (
    X25519KeyPair,
    chacha20_poly1305_decrypt,
    chacha20_poly1305_encrypt,
    hkdf,
    hmac_sha256,
    random_bytes,
)
from .errors import CryptoError, ProtocolError, ValidationError

MESSAGE_KEY_SEED = b"\x01"
CHAIN_KEY_SEED = b"\x02"
HEADER_KEY_SEED = b"\x03"
HANDSHAKE_OK_AD = b"OK"
HANDSHAKE_OK_AD = b"OK"

HEADER_SIZE = 56  # dh_public(32) || message_number(8) || prev_len(8) || timestamp(8)
HEADER_V4_SIZE = 84  # dh_public(32) || nonce(12) || enc(24) || tag(16) — Wire v4 §7


@dataclass
class ChainKey:
    """Symmetric ratchet chain key."""

    key: bytes
    index: int = 0
    created_at: float = field(default_factory=time.time)
    max_messages: int = C.MAX_CHAIN_MESSAGES

    def next_message_key(self) -> Optional[Tuple[bytes, "ChainKey"]]:
        """Derive next message key and advance the chain."""
        if self.index >= self.max_messages:
            return None
        message_key = hmac_sha256(self.key, MESSAGE_KEY_SEED)
        next_chain = hmac_sha256(self.key, CHAIN_KEY_SEED)
        return message_key, ChainKey(
            key=next_chain,
            index=self.index + 1,
            created_at=self.created_at,
            max_messages=self.max_messages,
        )

    def derive_header_key(self) -> bytes:
        return hmac_sha256(self.key, HEADER_KEY_SEED)

    def remaining_messages(self) -> int:
        return max(0, self.max_messages - self.index)


class DoubleRatchet:
    """
    Double Ratchet encryption state machine.

    Manages root_key, sending/receiving chains, DH pairs, skipped-message-key
    cache, and replay protection. Wire-compatible with the Rust core.
    """

    def __init__(
        self,
        root_key: bytes,
        sending_chain: Optional[ChainKey] = None,
        receiving_chain: Optional[ChainKey] = None,
        dh_local_private: Optional[bytes] = None,
        dh_local_public: Optional[bytes] = None,
        dh_remote_public: Optional[bytes] = None,
        previous_counter: int = 0,
        max_skip: int = C.MAX_SKIPPED_MESSAGES,
        header_encryption_v4: bool = False,
    ):
        if len(root_key) != C.KEY_LENGTH:
            raise ValidationError("root_key must be 32 bytes")
        self.root_key = root_key
        self.sending_chain = sending_chain
        self.receiving_chain = receiving_chain
        self.dh_local_private = dh_local_private
        self.dh_local_public = dh_local_public
        self.dh_remote_public = dh_remote_public
        self.previous_counter = previous_counter
        self.max_skip = max_skip
        self.header_encryption_v4 = header_encryption_v4
        self.skipped_keys: Dict[Tuple[bytes, int], bytes] = {}
        # Wire v4: header keys for skipped messages (late old-chain arrivals)
        self.skipped_header_keys: Dict[Tuple[bytes, int], bytes] = {}
        self.messages_sent = 0
        self.messages_received = 0
        self.created_at = time.time()
        self.last_activity = time.time()

    @classmethod
    def from_shared_secret(
        cls,
        shared_secret: bytes,
        local_dh_private: bytes,
        remote_dh_public: bytes,
        role_is_initiator: bool,
        header_encryption_v4: bool = False,
    ) -> "DoubleRatchet":
        """Create initial DoubleRatchet state from X3DH shared secret."""
        if len(shared_secret) != C.KEY_LENGTH:
            raise ValidationError("shared_secret must be 32 bytes")
        if len(local_dh_private) != C.KEY_LENGTH:
            raise ValidationError("local_dh_private must be 32 bytes")
        if len(remote_dh_public) != C.KEY_LENGTH:
            raise ValidationError("remote_dh_public must be 32 bytes")

        okm = hkdf(
            shared_secret,
            salt=C.INITIAL_KDF_SALT,
            info=C.INITIAL_KDF_INFO,
            length=64,
        )
        root_key = okm[:32]
        chain_key = okm[32:]

        local_pub = X25519KeyPair.from_private_bytes(local_dh_private).public_key

        if role_is_initiator:
            sending = ChainKey(key=chain_key)
            receiving = None
        else:
            sending = None
            receiving = ChainKey(key=chain_key)

        return cls(
            root_key=root_key,
            sending_chain=sending,
            receiving_chain=receiving,
            dh_local_private=local_dh_private,
            dh_local_public=local_pub,
            dh_remote_public=remote_dh_public,
            header_encryption_v4=header_encryption_v4,
        )

    # ── Root key KDF ──────────────────────────────────────────────────

    def _kdf_rk(self, dh_out: bytes) -> Tuple[bytes, bytes]:
        okm = hkdf(
            dh_out,
            salt=self.root_key,
            info=C.DH_RATCHET_INFO,
            length=64,
        )
        return okm[:32], okm[32:]

    # ── DH Ratchet step ───────────────────────────────────────────────

    def _dh_ratchet_step(self) -> None:
        if self.receiving_chain is not None:
            self.previous_counter = self.receiving_chain.index

        # Audit F-14: a session restored from exported state has no DH
        # private scalar (by design — never exported). Fail with a typed,
        # actionable error instead of a bare AssertionError.
        if self.dh_local_private is None:
            raise CryptoError(
                "Session requires rekey: DH private key not available "
                "(restored sessions must complete a fresh handshake "
                "before the next DH ratchet step)"
            )
        if self.dh_remote_public is None:
            raise CryptoError("No remote DH public key for ratchet step")
        existing_local = X25519KeyPair.from_private_bytes(self.dh_local_private)
        dh_out_recv = existing_local.dh(self.dh_remote_public)
        self.root_key, receiving_chain_key = self._kdf_rk(dh_out_recv)
        self.receiving_chain = ChainKey(key=receiving_chain_key)

        new_local = X25519KeyPair.generate()
        self.dh_local_private = new_local.private_key_bytes
        self.dh_local_public = new_local.public_key
        dh_out_send = new_local.dh(self.dh_remote_public)
        self.root_key, sending_chain_key = self._kdf_rk(dh_out_send)
        self.sending_chain = ChainKey(key=sending_chain_key)

    # ── Skipped keys ──────────────────────────────────────────────────

    def _try_skipped_message_key(self, dh_public: bytes, message_number: int) -> Optional[bytes]:
        key = (dh_public, message_number)
        if key in self.skipped_keys:
            mk = self.skipped_keys.pop(key)
            return mk
        return None

    def _skip_message_keys(self, until: int) -> None:
        if self.receiving_chain is None:
            return
        while self.receiving_chain.index < until:
            result = self.receiving_chain.next_message_key()
            if result is None:
                break
            mk, next_ck = result
            if self.dh_remote_public is None:
                raise CryptoError("No remote DH public key while storing skipped keys")
            self.skipped_keys[(self.dh_remote_public, self.receiving_chain.index)] = mk
            # Wire v4: remember this index's header key too (late arrivals
            # decrypt their header from the skipped cache, spec §7 step 2).
            self.skipped_header_keys[(self.dh_remote_public, self.receiving_chain.index)] = (
                self.receiving_chain.derive_header_key()
            )
            while len(self.skipped_header_keys) > self.max_skip:
                self.skipped_header_keys.pop(next(iter(self.skipped_header_keys)))
            if len(self.skipped_keys) > self.max_skip:
                oldest_key = next(iter(self.skipped_keys))
                del self.skipped_keys[oldest_key]
            self.receiving_chain = next_ck

    # ── Transactional state copy ──────────────────────────────────────

    def _clone_for_decrypt(self) -> "DoubleRatchet":
        """Create an isolated copy of ratchet state for transactional decryption.

        ChainKey objects are immutable once created: ``next_message_key()``
        returns a new instance rather than mutating in place, so sharing
        references between the original and the clone is safe.  The
        ``skipped_keys`` dict is shallow-copied so that a partial consumption
        during a failed decryption attempt does not affect the live state.
        """
        clone = DoubleRatchet(
            root_key=self.root_key,
            sending_chain=self.sending_chain,
            receiving_chain=self.receiving_chain,
            dh_local_private=self.dh_local_private,
            dh_local_public=self.dh_local_public,
            dh_remote_public=self.dh_remote_public,
            previous_counter=self.previous_counter,
            max_skip=self.max_skip,
            header_encryption_v4=self.header_encryption_v4,
        )
        clone.skipped_keys = dict(self.skipped_keys)
        clone.skipped_header_keys = dict(self.skipped_header_keys)
        clone.messages_sent = self.messages_sent
        clone.messages_received = self.messages_received
        clone.created_at = self.created_at
        clone.last_activity = self.last_activity
        return clone

    # ── Encrypt ───────────────────────────────────────────────────────

    def ratchet_encrypt(self, plaintext: bytes, associated_data: bytes = b"") -> bytes:
        """Encrypt using the sending chain.

        Wire format (matches Rust ``RatchetMessage::to_bytes``):

            header(56) || encryptor_frame(...)

        header  = dh_public(32) || message_number(8 LE)
                  || previous_chain_length(8 LE) || timestamp(8 LE)

        encryptor_frame = message_number(8 LE) || timestamp(8 LE)
                          || padding(8 LE) || nonce(12) || ciphertext || tag(16)

        Associated data = caller AD || header.
        """
        if len(associated_data) > C.MAX_AD_LEN:
            raise ValidationError("Associated data too long")

        if self.sending_chain is None:
            if self.dh_remote_public is None:
                raise CryptoError("No remote DH public key")
            new_local = X25519KeyPair.generate()
            self.dh_local_private = new_local.private_key_bytes
            self.dh_local_public = new_local.public_key
            dh_out = new_local.dh(self.dh_remote_public)
            self.root_key, sending_chain_key = self._kdf_rk(dh_out)
            self.sending_chain = ChainKey(key=sending_chain_key)

        msg_num = self.sending_chain.index
        # Wire v4: header key from the chain key BEFORE advancing (spec §7).
        v4_header_key = (
            self.sending_chain.derive_header_key() if self.header_encryption_v4 else None
        )
        result = self.sending_chain.next_message_key()
        if result is None:
            raise CryptoError("Chain exhausted")
        message_key, next_ck = result
        self.sending_chain = next_ck
        self.messages_sent += 1

        if self.dh_local_public is None:
            raise CryptoError("No local DH public key — session not established")
        timestamp = int(time.time())
        header = (
            self.dh_local_public
            + struct.pack("<Q", msg_num)
            + struct.pack("<Q", self.previous_counter)
            + struct.pack("<Q", timestamp)
        )
        if len(header) != HEADER_SIZE:
            raise CryptoError("Header size mismatch")

        nonce = random_bytes(C.NONCE_LENGTH)
        # Encryptor frame header: message_number(8) || timestamp(8) || padding(8).
        # This is part of the AEAD associated data, matching the Rust Encryptor.
        frame_header = (
            struct.pack("<Q", 0)  # encryptor message_number (fresh per message)
            + struct.pack("<Q", timestamp)
            + struct.pack("<Q", 0)  # padding (Rust always writes 0)
        )
        full_ad = associated_data + header + frame_header
        ct_and_tag = chacha20_poly1305_encrypt(
            message_key, plaintext, full_ad, nonce
        )  # nonce(12) || ciphertext || tag(16)

        frame = frame_header + ct_and_tag

        self.last_activity = time.time()
        if self.header_encryption_v4:
            assert v4_header_key is not None
            enc_rest = chacha20_poly1305_encrypt(
                v4_header_key, header[32:56], b"", random_bytes(C.NONCE_LENGTH)
            )  # nonce(12) || ct(24) || tag(16)
            return header[:32] + enc_rest + frame
        return header + frame

    # ── Decrypt ───────────────────────────────────────────────────────

    @staticmethod
    def _try_header_v4(enc_header: bytes, header_key: bytes):
        """Try opening a v4 encrypted header (52B: nonce||ct||tag).
        Returns (msg_num, prev_len, ts) or None on AEAD failure."""
        try:
            pt = chacha20_poly1305_decrypt(header_key, enc_header, b"")
        except Exception:
            return None
        if len(pt) != 24:
            return None
        return (
            struct.unpack("<Q", pt[0:8])[0],
            struct.unpack("<Q", pt[8:16])[0],
            struct.unpack("<Q", pt[16:24])[0],
        )

    def _ratchet_decrypt_v4(self, ciphertext: bytes, associated_data: bytes) -> bytes:
        """Wire v4 decrypt (WIRE_V4_SPECIFICATION §7): dh_pub plaintext,
        remaining header fields encrypted under HMAC(chain_key, 0x03) with
        sequential trial derivation on a transactional clone."""
        if len(ciphertext) > C.MAX_MESSAGE_SIZE + HEADER_V4_SIZE + 52:
            raise CryptoError("Ciphertext too large")
        if len(ciphertext) < HEADER_V4_SIZE + 52:
            raise CryptoError("Ciphertext too short")
        remote_dh_pub = ciphertext[:32]
        enc_header = ciphertext[32:HEADER_V4_SIZE]
        frame = ciphertext[HEADER_V4_SIZE:]

        candidate = self._clone_for_decrypt()
        mk: Optional[bytes] = None
        header_fields = None

        # 1) Late arrival on an old chain: header key from skipped cache.
        for (dh_k, num_k), hk in list(candidate.skipped_header_keys.items()):
            if dh_k != remote_dh_pub:
                continue
            fields = self._try_header_v4(enc_header, hk)
            if fields is not None and fields[0] == num_k:
                got_mk = candidate.skipped_keys.pop((dh_k, num_k), None)
                if got_mk is not None:
                    candidate.skipped_header_keys.pop((dh_k, num_k), None)
                    mk = got_mk
                    header_fields = fields
                    break

        if mk is None:
            # 2) DH rotation first (dh_pub is plaintext by design), storing
            # all remaining old-chain keys since prev_len is inside the
            # encrypted header and cannot be read before the step.
            if remote_dh_pub != candidate.dh_remote_public:
                if candidate.dh_remote_public is not None and candidate.receiving_chain is not None:
                    candidate._skip_message_keys(candidate.receiving_chain.max_messages)
                candidate.dh_remote_public = remote_dh_pub
                candidate._dh_ratchet_step()
            # 3) Trial-walk the receiving chain for the header key.
            if candidate.receiving_chain is None:
                raise CryptoError("No receiving chain")
            cur = candidate.receiving_chain
            walked: list[tuple[int, bytes, bytes]] = []
            found = None
            for _ in range(candidate.max_skip + 1):
                hk = cur.derive_header_key()
                fields = self._try_header_v4(enc_header, hk)
                if fields is not None and fields[0] == cur.index:
                    found = (cur, fields)
                    break
                res = cur.next_message_key()
                if res is None:
                    break
                mk_i, cur_next = res
                walked.append((cur.index, mk_i, hk))
                cur = cur_next
            if found is None:
                raise CryptoError("Decryption failed (v4 header trial exhausted)")
            cur_at, header_fields = found
            # Timing-leak mitigation (P-AB suspicion): pad trial work to a
            # multiple of 64 header-key derivations so decrypt latency does
            # not linear-read message_number at fine grain. Residual leak is
            # coarse (64-message blocks) and documented in the report.
            _steps = len(walked) + 1
            _scratch = cur_at
            for _ in range((-_steps) % 64):
                # Dummy full trial step (header-key derive + ChaCha attempt
                # + chain advance) matching real per-step cost, discarded.
                self._try_header_v4(enc_header, _scratch.derive_header_key())
                _res = _scratch.next_message_key()
                if _res is None:
                    break
                _scratch = _res[1]
            for idx_i, mk_i, hk_i in walked:
                candidate.skipped_keys[(remote_dh_pub, idx_i)] = mk_i
                candidate.skipped_header_keys[(remote_dh_pub, idx_i)] = hk_i
            res = cur_at.next_message_key()
            if res is None:
                raise CryptoError("Receiving chain exhausted")
            mk, next_ck = res
            candidate.receiving_chain = next_ck

        assert header_fields is not None and mk is not None
        msg_num, prev_len, ts = header_fields
        self.validate_message_number(msg_num)
        self._validate_timestamp(ts)

        header_bytes = (
            remote_dh_pub
            + struct.pack("<Q", msg_num)
            + struct.pack("<Q", prev_len)
            + struct.pack("<Q", ts)
        )
        frame_header = frame[:24]
        nonce = frame[24 : 24 + C.NONCE_LENGTH]
        ct_and_tag = frame[24 + C.NONCE_LENGTH :]
        full_ad = associated_data + header_bytes + frame_header
        try:
            plaintext = chacha20_poly1305_decrypt(mk, nonce + ct_and_tag, full_ad)
        except Exception as exc:
            raise CryptoError("Decryption failed") from exc

        candidate.messages_received += 1
        candidate.last_activity = time.time()
        self.root_key = candidate.root_key
        self.sending_chain = candidate.sending_chain
        self.receiving_chain = candidate.receiving_chain
        self.dh_local_private = candidate.dh_local_private
        self.dh_local_public = candidate.dh_local_public
        self.dh_remote_public = candidate.dh_remote_public
        self.previous_counter = candidate.previous_counter
        self.skipped_keys = candidate.skipped_keys
        self.skipped_header_keys = candidate.skipped_header_keys
        self.messages_received = candidate.messages_received
        self.last_activity = candidate.last_activity
        return plaintext

    def ratchet_decrypt(self, ciphertext: bytes, associated_data: bytes = b"") -> bytes:
        if self.header_encryption_v4:
            if len(associated_data) > C.MAX_AD_LEN:
                raise ValidationError("Associated data too long")
            return self._ratchet_decrypt_v4(ciphertext, associated_data)
        if len(associated_data) > C.MAX_AD_LEN:
            raise ValidationError("Associated data too long")
        # Size cap BEFORE any parsing/DH work (audit F-08/F-13): header +
        # frame header + nonce/tag + max plaintext.
        if len(ciphertext) > C.MAX_MESSAGE_SIZE + HEADER_SIZE + 52:
            raise CryptoError("Ciphertext too large")
        # header(56) + frame_min(8+8+8+12+16)
        if len(ciphertext) < HEADER_SIZE + 52:
            raise CryptoError("Ciphertext too short")

        remote_dh_pub = ciphertext[: C.KEY_LENGTH]
        msg_num = struct.unpack("<Q", ciphertext[C.KEY_LENGTH : C.KEY_LENGTH + 8])[0]
        previous_chain_length = struct.unpack(
            "<Q", ciphertext[C.KEY_LENGTH + 8 : C.KEY_LENGTH + 16]
        )[0]
        timestamp = struct.unpack("<Q", ciphertext[C.KEY_LENGTH + 16 : C.KEY_LENGTH + 24])[0]
        frame = ciphertext[HEADER_SIZE:]

        # Bound attacker-controlled counters BEFORE any ratchet work
        # (audit F-08): a forged header must not be able to force
        # unbounded skipped-key derivation.
        self.validate_message_number(msg_num)

        self._validate_timestamp(timestamp)

        # Transactional: perform all state mutations on an isolated clone.
        # Commit to the live state only after ChaCha20-Poly1305 authentication
        # succeeds.  On any failure the clone is discarded and the live state
        # is unchanged.
        candidate = self._clone_for_decrypt()

        mk = candidate._try_skipped_message_key(remote_dh_pub, msg_num)
        if mk is None:
            if remote_dh_pub != candidate.dh_remote_public:
                # Audit F-09: do NOT discard the previous receiving chain.
                # Skip-and-store its remaining keys up to the header's
                # previous_chain_length (Pn) so out-of-order messages from
                # the old chain stay decryptable, and never clear the
                # skipped-key cache. _skip_message_keys is bounded by the
                # chain's max_messages cap.
                if candidate.dh_remote_public is not None and candidate.receiving_chain is not None:
                    candidate._skip_message_keys(previous_chain_length)
                candidate.dh_remote_public = remote_dh_pub
                candidate._dh_ratchet_step()

            if candidate.receiving_chain is not None:
                candidate._skip_message_keys(msg_num)
                result = candidate.receiving_chain.next_message_key()
                if result is None:
                    raise CryptoError("Receiving chain exhausted")
                mk, next_ck = result
                candidate.receiving_chain = next_ck
            else:
                raise CryptoError("No receiving chain")

        header = (
            remote_dh_pub
            + struct.pack("<Q", msg_num)
            + struct.pack("<Q", previous_chain_length)
            + struct.pack("<Q", timestamp)
        )

        # frame: frame_header(24) || nonce(12) || ciphertext || tag(16)
        frame_header = frame[:24]
        nonce = frame[24 : 24 + C.NONCE_LENGTH]
        ct_and_tag = frame[24 + C.NONCE_LENGTH :]

        # full_ad = caller AD || header(56) || frame_header(24)
        full_ad = associated_data + header + frame_header

        try:
            plaintext = chacha20_poly1305_decrypt(
                mk,
                nonce + ct_and_tag,
                full_ad,
            )  # verify authentication; plaintext is the message payload
        except Exception as exc:
            raise CryptoError("Decryption failed") from exc

        # Commit candidate state only after successful authentication.
        candidate.messages_received += 1
        candidate.last_activity = time.time()
        self.root_key = candidate.root_key
        self.sending_chain = candidate.sending_chain
        self.receiving_chain = candidate.receiving_chain
        self.dh_local_private = candidate.dh_local_private
        self.dh_local_public = candidate.dh_local_public
        self.dh_remote_public = candidate.dh_remote_public
        self.previous_counter = candidate.previous_counter
        self.skipped_keys = candidate.skipped_keys
        self.messages_received = candidate.messages_received
        self.last_activity = candidate.last_activity

        return plaintext

    # ── Helpers ───────────────────────────────────────────────────────

    @staticmethod
    def _validate_timestamp(timestamp: int) -> None:
        now = int(time.time())
        # Reject a zero timestamp: it carries no authenticated creation time
        # and must not be accepted as a legitimate message.
        if timestamp == 0:
            raise CryptoError("Rejected timestamp == 0")
        # Reject messages more than 5 minutes in the future (clock skew
        # tolerance only). A message stamped in the future cannot have been
        # authentically created yet.
        if timestamp > now + C.MAX_TIMESTAMP_FUTURE_SECS:
            raise CryptoError("Timestamp in the future")
        # NOTE: deliberately NO past-age rejection here. A legitimately delayed
        # message (offline queue, store-and-forward, reconnect replay) must be
        # decryptable regardless of how old its authenticated creation
        # timestamp is. Expiration is enforced server-side by the queue TTL
        # (7 days), and replay is prevented by per-session message-number
        # tracking, not by wall-clock age. Rejecting by absolute age here
        # would break delayed delivery and punish slow/restricted links.

    def validate_message_number(self, n: int) -> None:
        if n > C.MAX_MESSAGE_NUMBER:
            raise CryptoError("Message number exceeds limit")

    @property
    def current_message_number(self) -> int:
        return self.messages_sent + self.messages_received


__all__ = [
    "ChainKey",
    "DoubleRatchet",
    "HEADER_SIZE",
    "ProtocolError",
]
