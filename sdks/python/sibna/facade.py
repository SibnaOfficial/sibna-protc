"""
Sibna Protocol v3.0.2 — Unified developer facade (Phase 1, P-A review).

``Sibna`` integrates what the low-level pieces expose separately today
(identity derivation, prekey publication, X3DH session establishment,
signed envelopes, relay/loopback transport, session persistence) behind
one async API::

    alice = await Sibna.create(seed=b"...", transport=loopback_a)
    await alice.send(bob_hex, b"hello")          # or {"k": "v"}
    msg = await bob.receive(timeout=5)           # ReceivedMessage(peer_id, data)
    await alice.close()

Capability support on the existing v3 wire format (verified in the P-A
final review; the ratchet/envelope wire formats are unchanged):

- **OPK**: supported. ``create`` deterministically derives a signed
  prekey and a pool of one-time prekeys from ``seed`` (domain-separated
  SHA-256) and publishes one bundle per pool entry. The responder tries
  pool candidates until the first message decrypts. Caveat: the pool is
  deterministic, so after exhaustion a re-``create`` republishes the same
  OPKs (reuse weakens one-time semantics) — pool replenishment policy is
  a Wire v4 concern; low-level ``Session`` users manage OPKs manually.
- **PQ**: supported facade-to-facade with ``use_pq=True`` on BOTH peers.
  The initiator encapsulates ML-KEM-768 to the bundle's PQ key; the
  1088-byte ciphertext is carried in a facade framing prefix inside the
  first message's payload (``SIBNAFAC1`` magic — framing only, the
  ratchet ciphertext format is untouched). If a peer's bundle has no PQ
  key, or the first message carries no PQ ciphertext while ``use_pq``
  is set, establishment fails closed (downgrade-resistant at this layer).
  PQ is NOT interoperable with non-facade/raw-Session peers. The relay
  can observe payload size (hence that PQ was used) — metadata, not content.
- **Prekey management**: SPK/OPKs are deterministic from ``seed``, so
  restarting ``create`` with the same seed restores the same bundle keys
  (in-flight first messages to the published SPK stay decryptable).
- **Padding/cover traffic**: still NOT in the facade send path (Phase 0
  F3): no traffic-analysis resistance claim in v3.

Peer pinning is trust-on-first-use: the bundle fetched for ``peer_id``
must carry that exact Ed25519 identity (enforced), but out-of-band
safety-number verification (``sibna.SafetyNumber``) remains the
application's responsibility before trusting a peer long-term.

Session persistence & secret gating (Phase 0 §3.5 / P-A review point 3):
session state is written through to the ``SessionStore`` after every
operation. The ratchet DH private scalar (and the ML-KEM secret key) are
persisted ONLY when the store declares ``is_encrypted = True`` (or is
the bundled RAM-only in-memory store, which never touches disk).
Otherwise exports exclude private scalars and restored sessions fail
closed at the next DH rotation, exactly as the low-level API does by
default. Production stores MUST encrypt at rest.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from dataclasses import dataclass
from typing import Any, Optional

from .adapters import InMemorySessionStore
from .client import Identity
from .crypto import (
    Ed25519KeyPair,
    X25519KeyPair,
    derive_identity_keys,
    ml_kem_768_keypair,
    random_bytes,
)
from .envelope import make_signed_envelope, verify_signed_envelope
from .errors import CryptoError, SibnaError, ValidationError
from .protocols import BundleDirectory, SessionStore, Transport
from .session import Session
from .x3dh import (
    PreKeyBundle,
    generate_peer_bundle,
    prekey_bundle_from_bytes,
    prekey_bundle_to_bytes,
    x3dh_initiator,
)

# Associated data for facade sessions: empty, matching the Rust
# SecureContext default and raw Session defaults (interop-safe).
_FACADE_AD = b""

# Facade PQ framing prefix inside the first message payload:
# MAGIC(10) || pq_ct_len(u16 BE) || pq_ct || ratchet_ciphertext
_PQ_MAGIC = b"SIBNAFAC1\x00"

# Reserved SessionStore key holding this client's ML-KEM keypair (JSON hex).
_PQ_STORE_KEY = "self:pq_keypair"

_SPK_DOMAIN = b"SibnaFacadeSPK_v1\x00"
_OPK_DOMAIN = b"SibnaFacadeOPK_v1\x00"

_DEFAULT_OPK_POOL = 10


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


def _derive_keypair(domain: bytes, seed: bytes, index: int = 0) -> X25519KeyPair:
    digest = hashlib.sha256(domain + seed + index.to_bytes(2, "little")).digest()
    return X25519KeyPair.from_seed(digest)


def _wrap_pq(ciphertext: bytes, pq_ciphertext: bytes) -> bytes:
    return _PQ_MAGIC + len(pq_ciphertext).to_bytes(2, "big") + pq_ciphertext + ciphertext


def _unwrap_pq(payload: bytes) -> tuple[Optional[bytes], bytes]:
    if not payload.startswith(_PQ_MAGIC):
        return None, payload
    off = len(_PQ_MAGIC)
    if len(payload) < off + 2:
        raise CryptoError("Truncated facade PQ framing")
    ct_len = int.from_bytes(payload[off : off + 2], "big")
    off += 2
    if len(payload) < off + ct_len:
        raise CryptoError("Truncated facade PQ ciphertext")
    return payload[off : off + ct_len], payload[off + ct_len :]


class Sibna:
    """Unified async Sibna client (see module docstring for the v3 support matrix)."""

    def __init__(
        self,
        *,
        ed: Ed25519KeyPair,
        x25519: X25519KeyPair,
        transport: Transport,
        store: Optional[SessionStore] = None,
        directory: Optional[BundleDirectory] = None,
        signed_prekey: Optional[X25519KeyPair] = None,
        seed: Optional[bytes] = None,
        use_pq: bool = False,
        opk_pool_size: int = _DEFAULT_OPK_POOL,
    ) -> None:
        self._ed = ed
        self._x = x25519
        self._identity = Identity(ed.private_key)
        self._transport = transport
        self._directory: Any = directory if directory is not None else transport
        self._store: SessionStore = store if store is not None else InMemorySessionStore()
        self._seed = seed
        self._use_pq = use_pq
        if signed_prekey is not None:
            self._spk = signed_prekey
        elif seed is not None:
            self._spk = _derive_keypair(_SPK_DOMAIN, seed)
        else:
            self._spk = X25519KeyPair.generate()
        if seed is not None and opk_pool_size > 0:
            self._opks: list[X25519KeyPair] = [
                _derive_keypair(_OPK_DOMAIN, seed, i) for i in range(opk_pool_size)
            ]
        else:
            self._opks = []
        self._pq_secret: Optional[bytes] = None
        self._pq_public: Optional[bytes] = None
        self._pending_pq_ct: dict[str, bytes] = {}
        self._sessions: dict[str, Session] = {}
        self._closed = False
        self._own_bundle: Optional[PreKeyBundle] = None

    # ── Secret-storage gating ───────────────────────────────────────

    def _secrets_allowed(self) -> bool:
        """Private scalars (DH ratchet, ML-KEM secret) may be persisted
        only through stores that declare encryption at rest, or the
        RAM-only in-memory store (never touches disk)."""
        if isinstance(self._store, InMemorySessionStore):
            return True
        return bool(getattr(self._store, "is_encrypted", False))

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
        opk_pool_size: int = _DEFAULT_OPK_POOL,
    ) -> "Sibna":
        """Create a client: derive identity, authenticate (if the transport
        supports it), connect, ensure PQ keys (if requested), and publish
        the signed-prekey bundle set (SPK + OPK pool)."""
        if seed is None:
            seed = random_bytes(32)
        ed, x = derive_identity_keys(seed)
        client = cls(
            ed=ed,
            x25519=x,
            transport=transport,
            store=store,
            directory=directory,
            seed=seed,
            use_pq=use_pq,
            opk_pool_size=opk_pool_size,
        )

        if use_pq:
            if not client._secrets_allowed():
                raise SibnaError(
                    "PQ facade requires an encrypted (or in-memory) session "
                    "store to persist the ML-KEM secret key"
                )
            stored = client._store.load(_PQ_STORE_KEY)
            if stored is not None:
                material = json.loads(stored.decode("utf-8"))
                client._pq_public = bytes.fromhex(material["pq_public"])
                client._pq_secret = bytes.fromhex(material["pq_secret"])
            else:
                pq_public, pq_secret = ml_kem_768_keypair()
                client._pq_public, client._pq_secret = pq_public, pq_secret
                client._store.save(
                    _PQ_STORE_KEY,
                    json.dumps({"pq_public": pq_public.hex(), "pq_secret": pq_secret.hex()}).encode(
                        "utf-8"
                    ),
                )

        bind = getattr(transport, "bind_identity", None)
        if callable(bind):
            bind(ed.private_key)
        authenticate = getattr(transport, "authenticate", None)
        if callable(authenticate):
            await authenticate()
        await transport.connect()

        pq_keypair: Optional[tuple[bytes, bytes]] = None
        if use_pq:
            assert client._pq_public is not None and client._pq_secret is not None
            pq_keypair = (client._pq_public, client._pq_secret)
        upload = getattr(client._directory, "upload_bundle", None)
        published: list[PreKeyBundle] = []
        opk_candidates: list[Optional[X25519KeyPair]] = list(client._opks) or [None]
        for opk in opk_candidates:
            bundle = generate_peer_bundle(
                identity_ed=ed,
                identity_x25519=x,
                signed_prekey=client._spk,
                onetime_prekey=opk,
                device_id_bytes=bytes(16),
                root_identity_key=ed.public_key,
                pq_keypair=pq_keypair,
            )
            published.append(bundle)
            if callable(upload):
                await upload(prekey_bundle_to_bytes(bundle))
        client._own_bundle = published[0] if published else None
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
        state = session.export_state(include_private_dh=self._secrets_allowed())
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
        ephemeral = X25519KeyPair.generate()
        result = x3dh_initiator(
            identity_keypair=self._x,
            ephemeral_keypair=ephemeral,
            peer_bundle=bundle,
            use_pq=self._use_pq,
            expected_identity_key=bytes.fromhex(peer_hex),
        )
        session = Session.from_shared_secret(
            result.shared_secret,
            ephemeral.private_key_bytes,
            bundle.signed_prekey,
            True,
        )
        # from_shared_secret does not set peer fields; the facade knows them.
        session._peer_id = bundle.identity_key  # same-package wiring
        session._role_is_initiator = True
        if result.pq_ciphertext is not None:
            self._pending_pq_ct[peer_hex] = result.pq_ciphertext
        self._sessions[peer_hex] = session
        self._save_session(peer_hex, session)
        return session

    async def _establish_responder(
        self, peer_hex: str, ciphertext: bytes, pq_ciphertext: Optional[bytes]
    ) -> tuple[Session, bytes]:
        """Responder X3DH with OPK-pool trials. Returns (session, plaintext)
        for the first candidate that authenticates the first message."""
        bundle = await self._fetch_peer_bundle(peer_hex)
        if len(ciphertext) < 32:
            raise CryptoError("Ciphertext too short to establish responder session")
        # The first message's ratchet header carries the initiator's
        # ephemeral public key as its DH public (see Session wiring).
        ephemeral_public = ciphertext[:32]
        candidates: list[Optional[X25519KeyPair]] = list(self._opks) + [None]
        last_error: Optional[Exception] = None
        for opk in candidates:
            session = Session()
            try:
                session.initiate_as_responder(
                    identity=self._x,
                    signed_prekey=self._spk,
                    onetime_prekey=opk,
                    peer_identity=bundle.x25519_identity_key,
                    peer_ephemeral=ephemeral_public,
                    our_pq_secret_key=self._pq_secret,
                    peer_pq_ciphertext=pq_ciphertext,
                    require_pq=self._use_pq,
                )
                plaintext = session.decrypt(ciphertext, associated_data=_FACADE_AD)
            except CryptoError as exc:
                last_error = exc
                continue
            self._sessions[peer_hex] = session
            return session, plaintext
        raise SibnaError(
            "Could not establish responder session (no OPK candidate "
            "authenticated the first message; PQ ct present: "
            f"{pq_ciphertext is not None}, require_pq={self._use_pq})"
        ) from last_error

    # ── Messaging ───────────────────────────────────────────────────

    async def send(self, peer: Any, data: Any) -> None:
        """Encrypt and send ``data`` (bytes/str/dict/list) to ``peer``."""
        if self._closed:
            raise SibnaError("Sibna client is closed")
        peer_hex = _peer_hex(peer)
        session = await self._outbound_session(peer_hex)
        ciphertext = session.encrypt(_to_bytes(data), associated_data=_FACADE_AD)
        self._save_session(peer_hex, session)
        pq_ct = self._pending_pq_ct.pop(peer_hex, None)
        wire_payload = _wrap_pq(ciphertext, pq_ct) if pq_ct is not None else ciphertext
        envelope = make_signed_envelope(self._identity, peer_hex, wire_payload.hex())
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
            pq_ciphertext, ciphertext = _unwrap_pq(bytes.fromhex(envelope["payload_hex"]))

            session = self._load_session(peer_hex)
            if session is None:
                session, plaintext = await self._establish_responder(
                    peer_hex, ciphertext, pq_ciphertext
                )
                self._save_session(peer_hex, session)
                return ReceivedMessage(peer_id=peer_hex, data=plaintext)
            try:
                plaintext = session.decrypt(ciphertext, associated_data=_FACADE_AD)
            except CryptoError as exc:
                if "rekey" in str(exc):
                    # Restored state without the DH scalar (unencrypted
                    # store, or scalar-free export) cannot continue past a
                    # DH rotation. Invalidate so the next outbound message
                    # starts a fresh handshake instead of failing forever.
                    self._drop_session(peer_hex)
                    raise SibnaError(
                        "Stored session cannot continue (DH rekey required "
                        "and private scalar was not persisted — unencrypted "
                        "store?); it has been discarded — the next send() "
                        "will re-establish the session"
                    ) from exc
                raise
            self._save_session(peer_hex, session)
            return ReceivedMessage(peer_id=peer_hex, data=plaintext)


__all__ = ["Sibna", "ReceivedMessage"]
