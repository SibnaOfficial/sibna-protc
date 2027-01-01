"""
Sibna Protocol v3.0.2 — Session management.

High-level session combining X3DH handshake with Double Ratchet encryption.
Wire-compatible with the Rust core `DoubleRatchetSession`.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass
from typing import Any, Optional

from . import constants as C
from .crypto import X25519KeyPair, Ed25519KeyPair, random_bytes
from .errors import CryptoError, SessionNotFoundError
from .ratchet import ChainKey, DoubleRatchet, HEADER_SIZE
from .x3dh import (
    PreKeyBundle,
    X3DHResult,
    generate_peer_bundle,
    x3dh_initiator,
    x3dh_responder,
)


@dataclass
class SessionConfig:
    """Session configuration."""

    max_skipped_messages: int = C.MAX_SKIPPED_MESSAGES
    max_chain_messages: int = C.MAX_CHAIN_MESSAGES
    # Wire v4 mode: mandatory encrypted headers (spec §7). Default False
    # keeps exact v3 behavior; v4 sessions must set this on BOTH peers
    # (negotiated via BundleV4 features, enforced by the facade).
    wire_v4: bool = False


class Session:
    """
    Encrypted session combining X3DH + Double Ratchet.

    Usage:

        # Initiator
        session = Session()
        session.initiate_as_initiator(identity_x25519, ephemeral, peer_bundle)
        ct = session.encrypt(b"Hello!")

        # Responder
        session = Session()
        session.initiate_as_responder(identity, spk, opk, peer_identity, peer_ephemeral)
        pt = session.decrypt(ct)
    """

    def __init__(self, config: Optional[SessionConfig] = None):
        self.config = config or SessionConfig()
        self._ratchet: Optional[DoubleRatchet] = None
        self._session_id = str(uuid.uuid4())
        self._established_at: Optional[float] = None
        self._peer_id: Optional[bytes] = None
        self._role_is_initiator: Optional[bool] = None

    @property
    def session_id(self) -> str:
        return self._session_id

    @property
    def is_established(self) -> bool:
        return self._ratchet is not None

    @property
    def established_at(self) -> Optional[float]:
        return self._established_at

    @property
    def peer_id(self) -> Optional[bytes]:
        return self._peer_id

    @property
    def messages_sent(self) -> int:
        return self._ratchet.messages_sent if self._ratchet else 0

    @property
    def messages_received(self) -> int:
        return self._ratchet.messages_received if self._ratchet else 0

    # ── Initiator ──────────────────────────────────────────────────────

    def initiate_as_initiator(
        self,
        identity: X25519KeyPair,
        ephemeral: X25519KeyPair,
        peer_bundle: PreKeyBundle,
        our_device_id: bytes = bytes(16),
        peer_device_id: bytes = bytes(16),
        use_pq: bool = False,
        expected_identity_key: Optional[bytes] = None,
        expected_x25519_identity_key: Optional[bytes] = None,
    ) -> bytes:
        """Perform X3DH as initiator and initialize the Double Ratchet.

        Returns the ephemeral public key (to send to the responder).

        ``expected_identity_key`` pins the peer's Ed25519 identity
        (out-of-band verified safety number) — the handshake aborts on
        mismatch instead of silently trusting first use.
        """
        result = x3dh_initiator(
            identity_keypair=identity,
            ephemeral_keypair=ephemeral,
            peer_bundle=peer_bundle,
            our_device_id=our_device_id,
            peer_device_id=peer_device_id,
            use_pq=use_pq,
            expected_identity_key=expected_identity_key,
            expected_x25519_identity_key=expected_x25519_identity_key,
        )

        self._ratchet = DoubleRatchet.from_shared_secret(
            shared_secret=result.shared_secret,
            local_dh_private=ephemeral.private_key_bytes,
            remote_dh_public=peer_bundle.signed_prekey,
            role_is_initiator=True,
            header_encryption_v4=self.config.wire_v4,
        )
        self._established_at = time.time()
        self._peer_id = peer_bundle.identity_key
        self._role_is_initiator = True
        return ephemeral.public_key

    # ── Responder ──────────────────────────────────────────────────────

    def initiate_as_responder(
        self,
        identity: X25519KeyPair,
        signed_prekey: X25519KeyPair,
        onetime_prekey: Optional[X25519KeyPair],
        peer_identity: bytes,
        peer_ephemeral: bytes,
        our_device_id: bytes = bytes(16),
        peer_device_id: bytes = bytes(16),
        our_pq_secret_key: Optional[bytes] = None,
        peer_pq_ciphertext: Optional[bytes] = None,
        require_pq: bool = False,
    ) -> None:
        """Perform X3DH as responder and initialize the Double Ratchet."""
        result = x3dh_responder(
            identity_keypair=identity,
            signed_prekeypair=signed_prekey,
            onetime_prekeypair=onetime_prekey,
            peer_identity=peer_identity,
            peer_ephemeral=peer_ephemeral,
            our_device_id=our_device_id,
            peer_device_id=peer_device_id,
            our_pq_secret_key=our_pq_secret_key,
            peer_pq_ciphertext=peer_pq_ciphertext,
            require_pq=require_pq,
        )

        self._ratchet = DoubleRatchet.from_shared_secret(
            shared_secret=result.shared_secret,
            local_dh_private=signed_prekey.private_key_bytes,
            remote_dh_public=peer_ephemeral,
            role_is_initiator=False,
            header_encryption_v4=self.config.wire_v4,
        )
        self._established_at = time.time()
        self._peer_id = peer_identity
        self._role_is_initiator = False

    # ── Restore from known shared secret (testing) ─────────────────────

    @classmethod
    def from_shared_secret(
        cls,
        shared_secret: bytes,
        local_dh_private: bytes,
        remote_dh_public: bytes,
        role_is_initiator: bool,
        header_encryption_v4: bool = False,
    ) -> "Session":
        s = cls(SessionConfig(wire_v4=header_encryption_v4))
        s._ratchet = DoubleRatchet.from_shared_secret(
            shared_secret=shared_secret,
            local_dh_private=local_dh_private,
            remote_dh_public=remote_dh_public,
            role_is_initiator=role_is_initiator,
            header_encryption_v4=header_encryption_v4,
        )
        s._established_at = time.time()
        return s

    # ── Encrypt / Decrypt ──────────────────────────────────────────────

    def encrypt(self, plaintext: bytes, associated_data: bytes = b"") -> bytes:
        """Encrypt a message."""
        if self._ratchet is None:
            raise CryptoError("Session not established")
        return self._ratchet.ratchet_encrypt(plaintext, associated_data)

    def decrypt(self, ciphertext: bytes, associated_data: bytes = b"") -> bytes:
        """Decrypt a message."""
        if self._ratchet is None:
            raise CryptoError("Session not established")
        return self._ratchet.ratchet_decrypt(ciphertext, associated_data)

    # ── Serialization ──────────────────────────────────────────────────

    def export_state(self, *, include_private_dh: bool = False) -> dict[str, Any]:
        """Export session state for persistence.

        By default the DH private scalar is NOT included (historical
        behavior): a restored session can then only decrypt traffic on
        the already-established chains and fails closed with a typed
        rekey error at the next DH rotation (PROTOCOL_SPECIFICATION §3.5).

        With ``include_private_dh=True`` the current ratchet DH private
        scalar is included so a restored session can continue the Double
        Ratchet correctly (the same persistence model libsignal uses for
        SessionRecord ratchet keys). This is a deliberate, explicit
        opt-in for encrypted stores only: the exported dict is a full
        session-compromise secret either way (root/chain/skipped keys
        are always present) and MUST be persisted only inside encrypted
        storage (``SecureStorage``) or an OS keychain, never plaintext
        (audit F-12). The scalar is never placed on the wire.

        Skipped message keys and the peer identity are included (audit
        F-14): dropping them made out-of-order delivery after a restart
        undecryptable and silently lost the pinned peer.
        """
        if self._ratchet is None:
            return {}
        r = self._ratchet
        state: dict[str, Any] = {
            "session_id": self._session_id,
            "peer_id": self._peer_id.hex() if self._peer_id else None,
            "root_key": r.root_key.hex(),
            "dh_local_public": r.dh_local_public.hex() if r.dh_local_public else None,
            "dh_remote_public": r.dh_remote_public.hex() if r.dh_remote_public else None,
            "sending_chain_key": r.sending_chain.key.hex() if r.sending_chain else None,
            "sending_chain_index": r.sending_chain.index if r.sending_chain else 0,
            "receiving_chain_key": r.receiving_chain.key.hex() if r.receiving_chain else None,
            "receiving_chain_index": r.receiving_chain.index if r.receiving_chain else 0,
            "previous_counter": r.previous_counter,
            "messages_sent": r.messages_sent,
            "messages_received": r.messages_received,
            "role_is_initiator": self._role_is_initiator,
            "skipped_keys": [
                [dh_pub.hex(), int(num), mk.hex()] for (dh_pub, num), mk in r.skipped_keys.items()
            ],
        }
        if include_private_dh and r.dh_local_private is not None:
            state["dh_local_private"] = r.dh_local_private.hex()
        if r.header_encryption_v4:
            state["wire_v4"] = True
        if r.skipped_header_keys:
            state["skipped_header_keys"] = [
                [dh_pub.hex(), int(num), hk.hex()]
                for (dh_pub, num), hk in r.skipped_header_keys.items()
            ]
        return state

    @classmethod
    def import_state(
        cls, state: dict[str, Any], config: Optional[SessionConfig] = None
    ) -> "Session":
        """Restore a session from a previously exported state dict.

        If the state was exported with ``include_private_dh=True`` (encrypted
        stores only, see ``export_state``), the DH private scalar is restored
        and the session continues across DH rotations after a restart.
        Otherwise the scalar stays absent: same-chain traffic still decrypts,
        and the next DH rotation fails closed with a typed rekey error
        (matching the Rust core, where ``dh_local_serde`` serializes ``None``).
        """
        s = cls(config=config)
        try:
            s._ratchet = cls._ratchet_from_dict(state)
            # Negotiated profile in the state is authoritative for v4 mode.
            s.config.wire_v4 = s._ratchet.header_encryption_v4
        except (KeyError, ValueError, TypeError) as exc:
            raise CryptoError("Invalid exported session state") from exc
        s._session_id = state.get("session_id", str(uuid.uuid4()))
        s._established_at = time.time()
        peer_hex = state.get("peer_id")
        s._peer_id = bytes.fromhex(peer_hex) if peer_hex else None
        s._role_is_initiator = state.get("role_is_initiator")
        return s

    @staticmethod
    def _ratchet_from_dict(state: dict[str, Any]) -> DoubleRatchet:
        root_key = bytes.fromhex(state["root_key"])
        if len(root_key) != C.KEY_LENGTH:
            raise CryptoError("Invalid root_key length in session state")

        def _chain(prefix: str):
            key_hex = state.get(f"{prefix}_key")
            if not key_hex:
                return None
            key = bytes.fromhex(key_hex)
            if len(key) != C.KEY_LENGTH:
                raise CryptoError(f"Invalid {prefix} length in session state")
            return ChainKey(
                key=key,
                index=int(state.get(f"{prefix}_index", 0)),
                max_messages=C.MAX_CHAIN_MESSAGES,
            )

        dh_private_hex = state.get("dh_local_private")
        dh_local_private: Optional[bytes] = None
        if dh_private_hex:
            dh_local_private = bytes.fromhex(dh_private_hex)
            if len(dh_local_private) != C.KEY_LENGTH:
                raise CryptoError("Invalid dh_local_private length in session state")

        ratchet = DoubleRatchet(
            root_key=root_key,
            sending_chain=_chain("sending_chain"),
            receiving_chain=_chain("receiving_chain"),
            dh_local_private=dh_local_private,  # only when explicitly exported opt-in
            header_encryption_v4=bool(state.get("wire_v4", False)),
            dh_local_public=(
                bytes.fromhex(state["dh_local_public"]) if state.get("dh_local_public") else None
            ),
            dh_remote_public=(
                bytes.fromhex(state["dh_remote_public"]) if state.get("dh_remote_public") else None
            ),
            previous_counter=int(state.get("previous_counter", 0)),
        )
        ratchet.messages_sent = int(state.get("messages_sent", 0))
        ratchet.messages_received = int(state.get("messages_received", 0))
        # Restore skipped keys (audit F-14) with strict validation.
        for entry in state.get("skipped_keys") or []:
            dh_pub_hex, num, mk_hex = entry
            dh_pub = bytes.fromhex(dh_pub_hex)
            mk = bytes.fromhex(mk_hex)
            if len(dh_pub) != C.KEY_LENGTH or len(mk) != C.KEY_LENGTH:
                raise CryptoError("Invalid skipped key entry in session state")
            ratchet.skipped_keys[(dh_pub, int(num))] = mk
        # Wire v4 skipped header keys (late old-chain arrivals, spec §7).
        for entry in state.get("skipped_header_keys") or []:
            dh_pub_hex, num, hk_hex = entry
            dh_pub = bytes.fromhex(dh_pub_hex)
            hk = bytes.fromhex(hk_hex)
            if len(dh_pub) != C.KEY_LENGTH or len(hk) != C.KEY_LENGTH:
                raise CryptoError("Invalid skipped header key entry in session state")
            ratchet.skipped_header_keys[(dh_pub, int(num))] = hk
        return ratchet

    def __repr__(self) -> str:
        peer_hex = self._peer_id[:16].hex() if self._peer_id else "None"
        return (
            f"Session(id={self._session_id[:8]}..., "
            f"peer={peer_hex}..., "
            f"sent={self.messages_sent}, recv={self.messages_received}, "
            f"established={self.is_established})"
        )


__all__ = [
    "Session",
    "SessionConfig",
    "HEADER_SIZE",
]
