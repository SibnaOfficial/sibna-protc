"""
Sibna Protocol v3.0.2 — Unified developer facade (Phase 1 / P-A).

``Sibna`` integrates what the low-level pieces expose separately today
(identity derivation, prekey publication, X3DH session establishment,
signed envelopes, relay/loopback transport, session persistence) behind
one async API::

    alice = await Sibna.create(seed=b"...", transport=loopback_a)
    await alice.send(bob_hex, b"hello")          # or {"k": "v"}
    msg = await bob.receive(timeout=5)           # ReceivedMessage(peer_id, data)
    await alice.close()

Honest v3 limits of this facade (Wire v4 will lift these — PHASE1 ADR-002):

- Bundles are signed-prekey-only (no one-time prekeys): forward secrecy
  for the *first* message relies on the SPK, weaker than the low-level
  ``Session`` API with OPKs. OPK management stays with the low-level API.
- Post-quantum handshakes are not driven by the facade yet
  (``use_pq=True`` raises ``NotImplementedError``); use ``Session``
  directly for PQ today. No quantum-resistance claim is made here.
- No padding/cover traffic in the facade send path (Phase 0 F3): traffic
  -analysis resistance is NOT provided by this layer in v3.
- Peer pinning is trust-on-first-use: the bundle fetched for ``peer_id``
  must carry that exact Ed25519 identity (enforced), but out-of-band
  safety-number verification (``sibna.SafetyNumber``) remains the
  responsibility of the application before trusting a peer long-term.
- Session state is written through to the configured ``SessionStore``
  after every operation, exported with the ratchet DH private scalar
  (``include_private_dh=True``) so sessions continue across restarts.
  The store contract therefore REQUIRES encryption at rest in
  production; the default in-memory store is for tests/ephemeral use.
"""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from typing import Any, Optional

from .adapters import InMemorySessionStore
from .client import Identity
from .crypto import Ed25519KeyPair, X25519KeyPair, derive_identity_keys, random_bytes
from .envelope import make_signed_envelope, verify_signed_envelope
from .errors import CryptoError, SibnaError, ValidationError
from .protocols import BundleDirectory, SessionStore, Transport
from .session import Session
from .x3dh import (
    PreKeyBundle,
    generate_peer_bundle,
    prekey_bundle_from_bytes,
    prekey_bundle_to_bytes,
)

# Associated data for facade sessions: empty, matching the Rust
# SecureContext default and raw Session defaults (interop-safe).
_FACADE_AD = b""


@dataclass(frozen=True)
class ReceivedMessage:
    """A decrypted inbound message delivered by ``Sibna.receive``."""

    peer_id: str  # sender Ed25519 identity, hex
    data: bytes


def _to_bytes(data: Any) -> bytes:
    if isinstance(data, (bytes, bytearray)):
        return bytes(data)
    if isinstance(data, str):
        return data.encode("utf-8")
    if isinstance(data, (dict, list)):
        return json.dumps(data).encode("utf-8")
    raise ValidationError(f"Unsupported message type: {type(data).__name__}")


def _peer_hex(peer: Any) -> str:
    if isinstance(peer, (bytes, bytearray)):
        raw = bytes(peer)
        if len(raw) != 32:
            raise ValidationError("peer bytes must be a 32-byte Ed25519 public key")
        return raw.hex()
    if isinstance(peer, str):
        normalized = peer.lower()
        if len(normalized) != 64:
            raise ValidationError("peer hex id must be 64 hex characters")
        return normalized
    raise ValidationError(f"Unsupported peer id type: {type(peer).__name__}")


class Sibna:
    """Unified async Sibna client (see module docstring for v3 limits)."""

    def __init__(
        self,
        *,
        ed: Ed25519KeyPair,
        x25519: X25519KeyPair,
        transport: Transport,
        store: Optional[SessionStore] = None,
        directory: Optional[BundleDirectory] = None,
        signed_prekey: Optional[X25519KeyPair] = None,
    ) -> None:
        self._ed = ed
        self._x = x25519
        self._identity = Identity(ed.private_key)
        self._transport = transport
        self._directory: Any = directory if directory is not None else transport
        self._store: SessionStore = store if store is not None else InMemorySessionStore()
        self._spk = signed_prekey if signed_prekey is not None else X25519KeyPair.generate()
        self._sessions: dict[str, Session] = {}
        self._closed = False
        self._own_bundle: Optional[PreKeyBundle] = None

    # ── Construction ────────────────────────────────────────────────

    @classmethod
    async def create(
        cls,
        *,
        seed: Optional[bytes] = None,
        transport: Transport,
        store: Optional[SessionStore] = None,
        directory: Optional[BundleDirectory] = None,
        use_pq: bool = False,
    ) -> "Sibna":
        """Create a client: derive identity, authenticate (if the transport
        supports it), connect, and publish a signed-prekey bundle."""
        if use_pq:
            raise NotImplementedError(
                "Sibna facade PQ handshakes are not implemented in v3 "
                "(planned for Wire v4); use sibna.Session directly for PQ"
            )
        if seed is None:
            seed = random_bytes(32)
        ed, x = derive_identity_keys(seed)
        client = cls(ed=ed, x25519=x, transport=transport, store=store, directory=directory)

        bind = getattr(transport, "bind_identity", None)
        if callable(bind):
            bind(ed.private_key)
        authenticate = getattr(transport, "authenticate", None)
        if callable(authenticate):
            await authenticate()
        await transport.connect()

        bundle = generate_peer_bundle(
            identity_ed=ed,
            identity_x25519=x,
            signed_prekey=client._spk,
            onetime_prekey=None,
            device_id_bytes=bytes(16),
            root_identity_key=ed.public_key,
        )
        client._own_bundle = bundle
        upload = getattr(client._directory, "upload_bundle", None)
        if callable(upload):
            await upload(prekey_bundle_to_bytes(bundle))
        return client

    @property
    def identity_hex(self) -> str:
        """This client's Ed25519 identity (its peer address), hex."""
        return self._ed.public_key.hex()

    async def __aenter__(self) -> "Sibna":
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.close()

    async def close(self) -> None:
        if not self._closed:
            self._closed = True
            await self._transport.close()

    # ── Session management ──────────────────────────────────────────

    def _save_session(self, peer_hex: str, session: Session) -> None:
        state = session.export_state(include_private_dh=True)
        if state:
            self._store.save(peer_hex, json.dumps(state).encode("utf-8"))

    def _load_session(self, peer_hex: str) -> Optional[Session]:
        cached = self._sessions.get(peer_hex)
        if cached is not None:
            return cached
        raw = self._store.load(peer_hex)
        if raw is None:
            return None
        session = Session.import_state(json.loads(raw.decode("utf-8")))
        self._sessions[peer_hex] = session
        return session

    def _drop_session(self, peer_hex: str) -> None:
        self._sessions.pop(peer_hex, None)
        self._store.delete(peer_hex)

    async def _fetch_peer_bundle(self, peer_hex: str) -> PreKeyBundle:
        fetch = getattr(self._directory, "fetch_bundle", None)
        if not callable(fetch):
            raise SibnaError("No bundle directory configured on this Sibna client")
        bundle_bytes = await fetch(peer_hex)
        if bundle_bytes is None:
            raise SibnaError(f"No prekey bundle published for peer {peer_hex[:16]}…")
        bundle = prekey_bundle_from_bytes(bundle_bytes)
        if bundle.identity_key.hex() != peer_hex:
            raise CryptoError("Fetched bundle identity does not match requested peer")
        return bundle

    async def _outbound_session(self, peer_hex: str) -> Session:
        existing = self._load_session(peer_hex)
        if existing is not None:
            return existing
        bundle = await self._fetch_peer_bundle(peer_hex)
        session = Session()
        session.initiate_as_initiator(
            identity=self._x,
            ephemeral=X25519KeyPair.generate(),
            peer_bundle=bundle,
            use_pq=False,
            expected_identity_key=bytes.fromhex(peer_hex),
        )
        self._sessions[peer_hex] = session
        self._save_session(peer_hex, session)
        return session

    async def _responder_session(self, peer_hex: str, first_ciphertext: bytes) -> Session:
        bundle = await self._fetch_peer_bundle(peer_hex)
        if len(first_ciphertext) < 32:
            raise CryptoError("Ciphertext too short to establish responder session")
        # The first message's ratchet header carries the initiator's
        # ephemeral public key as its DH public (see Session wiring).
        ephemeral_public = first_ciphertext[:32]
        session = Session()
        session.initiate_as_responder(
            identity=self._x,
            signed_prekey=self._spk,
            onetime_prekey=None,
            peer_identity=bundle.x25519_identity_key,
            peer_ephemeral=ephemeral_public,
        )
        self._sessions[peer_hex] = session
        return session

    # ── Messaging ───────────────────────────────────────────────────

    async def send(self, peer: Any, data: Any) -> None:
        """Encrypt and send ``data`` (bytes/str/dict/list) to ``peer``."""
        if self._closed:
            raise SibnaError("Sibna client is closed")
        peer_hex = _peer_hex(peer)
        session = await self._outbound_session(peer_hex)
        ciphertext = session.encrypt(_to_bytes(data), associated_data=_FACADE_AD)
        self._save_session(peer_hex, session)
        envelope = make_signed_envelope(self._identity, peer_hex, ciphertext.hex())
        await self._transport.send_frame(json.dumps(envelope).encode("utf-8"))

    async def receive(self, timeout: Optional[float] = None) -> ReceivedMessage:
        """Await the next verified, decrypted inbound message.

        Invalid-signature frames are dropped (never delivered). Raises
        ``TimeoutError`` if nothing arrives within ``timeout`` seconds.
        """
        if self._closed:
            raise SibnaError("Sibna client is closed")
        while True:
            if timeout is None:
                frame = await self._transport.recv_frame()
            else:
                frame = await asyncio.wait_for(self._transport.recv_frame(), timeout)
            try:
                envelope = json.loads(frame.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                continue  # malformed frame: drop, never deliver
            if not isinstance(envelope, dict) or "payload_hex" not in envelope:
                continue  # control frames (acks etc.) are not messages
            if not verify_signed_envelope(envelope):
                continue  # fail closed: unverified envelopes are dropped
            peer_hex = str(envelope["sender_id"]).lower()
            ciphertext = bytes.fromhex(envelope["payload_hex"])

            session = self._load_session(peer_hex)
            if session is None:
                session = await self._responder_session(peer_hex, ciphertext)
            try:
                plaintext = session.decrypt(ciphertext, associated_data=_FACADE_AD)
            except CryptoError as exc:
                if "rekey" in str(exc):
                    # Restored state without the DH scalar (e.g. exported
                    # by the default export_state) cannot continue past a
                    # DH rotation. Invalidate so the next outbound message
                    # starts a fresh handshake instead of failing forever.
                    self._drop_session(peer_hex)
                    raise SibnaError(
                        "Stored session cannot continue (DH rekey required); "
                        "it has been discarded — the next send() will "
                        "re-establish the session"
                    ) from exc
                raise
            self._save_session(peer_hex, session)
            return ReceivedMessage(peer_id=peer_hex, data=plaintext)


__all__ = ["Sibna", "ReceivedMessage"]
