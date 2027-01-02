"""
Sibna Protocol v3.0.2 — Integration protocols (Phase 1 / P-A).

These ``typing.Protocol`` interfaces are the Python-side "ports" of the
protocol (mirroring the Rust `sibna_core::ports` traits): transports,
bundle directories, session stores, and identity providers are consumed
through them so embedders can substitute implementations (relay, MQTT,
in-memory fakes, encrypted stores, HSM-backed signers) without forking
the cryptography or the facade.

Wire-format note: on v3 the frame exchanged with a ``Transport`` is the
UTF-8 JSON encoding of a signed envelope dict (see ``sibna.envelope``).
This is a *transport framing* choice of the v3 SDK layer only; the
cryptographic wire format (ratchet ciphertext) is unchanged. Wire v4
(Phase P-B) will redefine envelopes behind the same protocols.
"""

from __future__ import annotations

from typing import Optional, Protocol, runtime_checkable


@runtime_checkable
class Transport(Protocol):
    """Async byte-frame transport (one signed-envelope JSON frame per call)."""

    async def connect(self) -> None:
        """Open the transport (idempotent)."""
        ...

    async def send_frame(self, frame: bytes) -> None:
        """Send one whole frame to the peer addressed inside it."""
        ...

    async def recv_frame(self) -> bytes:
        """Await the next incoming frame."""
        ...

    async def close(self) -> None:
        """Close the transport and release resources."""
        ...

    # RT-03: Anchor integration (mandatory for persistent stores)
    async def anchor_fetch(self) -> Optional[tuple[int, str]]:
        """Fetch the current anchor record (sequence, snapshot_digest_hex).

        Returns None if no anchor record exists yet.
        Returns (sequence, snapshot_digest_hex) tuple if anchor exists.
        """
        ...

    async def anchor_push(
        self, expected_previous_sequence: int, new_sequence: int, snapshot_digest_hex: str
    ) -> None:
        """Atomically commit a new anchor record.

        Args:
            expected_previous_sequence: The sequence number we expect to be currently stored.
            new_sequence: The new sequence number (must be expected + 1).
            snapshot_digest_hex: SHA-256 hex digest of the signed snapshot being committed.

        Raises:
            RuntimeError: If the anchor commit fails (conflict, not found, etc.)
        """
        ...


@runtime_checkable
class BundleDirectory(Protocol):
    """Prekey-bundle publication/lookup (relay directory or in-memory hub)."""

    async def upload_bundle(self, bundle: bytes) -> None:
        """Publish this device's serialized PreKeyBundle."""
        ...

    async def fetch_bundle(self, user_id_hex: str) -> bytes | None:
        """Fetch a peer's serialized PreKeyBundle, or None if unpublished."""
        ...


@runtime_checkable
class SessionStore(Protocol):
    """Persistence for serialized facade session state.

    Values are opaque JSON bytes produced by ``Session.export_state``.
    They contain session key material: production implementations MUST
    encrypt at rest (e.g. backed by ``SecureStorage``) — the in-memory
    implementation in ``sibna.adapters`` is for tests/ephemeral use only.

    Implementations MUST declare ``is_encrypted`` truthfully: the facade
    persists private scalars (ratchet DH private key, ML-KEM secret)
    ONLY through stores declaring ``is_encrypted = True`` (plus the
    RAM-only in-memory store, which never touches disk). Stores that
    do not declare it receive scalar-free exports and restored sessions
    fail closed at the next DH rotation (PROTOCOL_SPECIFICATION §3.5).
    """

    is_encrypted: bool

    def load(self, peer_id: str) -> bytes | None:
        """Return stored state for ``peer_id`` (identity hex), or None."""
        ...

    def save(self, peer_id: str, state: bytes) -> None:
        """Persist ``state`` for ``peer_id`` (write-through)."""
        ...

    def delete(self, peer_id: str) -> None:
        """Drop stored state for ``peer_id``."""
        ...


@runtime_checkable
class IdentityProvider(Protocol):
    """Long-term Ed25519 identity used for envelope signing (v3)."""

    @property
    def public_key_bytes(self) -> bytes:
        """32-byte Ed25519 public key."""
        ...

    def sign(self, data: bytes) -> bytes:
        """Sign ``data``; domain separation is the caller's responsibility."""
        ...


@runtime_checkable
class Clock(Protocol):
    """Injectable wall clock (Unix seconds) for deterministic tests."""

    def now_unix_secs(self) -> float: ...


__all__ = [
    "Transport",
    "BundleDirectory",
    "SessionStore",
    "IdentityProvider",
    "Clock",
]
