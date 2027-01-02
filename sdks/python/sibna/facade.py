"""
Sibna Protocol — Unified developer facade (Phase 1 / P-A, Wire v4 in P-B).

``Sibna`` integrates identity, prekeys, X3DH sessions, envelopes,
transport, and session persistence behind one async API::

    alice = await Sibna.create(seed=b"...", transport=loopback_a)          # wire v3
    bob = await Sibna.create(seed=b"...", transport=relay_v4_b, wire=4)      # wire v4
    await alice.send(bob_hex, b"hello")          # or {"k": "v"}
    msg = await bob.receive(timeout=5)           # ReceivedMessage(peer_id, data)
    await alice.close()

v3 support matrix (verified in the P-A final review; ratchet/envelope
wire formats unchanged): deterministic SPK + OPK pool from ``seed``
(responder tries pool candidates), PQ facade-to-facade via framing,
scalar-free exports by default. v3 facade limitations: no padding/cover,
OPK reuse after pool exhaustion (see PHASE_A_REVIEW.md §2).

Wire v4 mode (``wire=4``, WIRE_V4_SPECIFICATION.md): mailbox capability
tokens + sealed sender (relay learns neither identity on the data plane),
mandatory encrypted headers, PQ negotiation with downgrade prevention
(``use_pq`` controls the published policy), padding buckets, optional
cover traffic, fragmentation, and receipts. Control-plane registration
(mailbox batches, blind rate-token issuance) is performed at ``create``;
data-plane sends carry no JWT.

Secret-storage gating (both wires): ratchet DH scalars and ML-KEM secrets
are persisted ONLY via stores declaring ``is_encrypted=True`` or the
RAM-only in-memory store (see ``_secrets_allowed``).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import struct
import time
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
from .padding import PaddingMode, pad_message, unpad_message
from .protocols import BundleDirectory, SessionStore, Transport
from .session import Session, SessionConfig
from .wire_v4 import (
    FEATURE_COVER,
    FEATURE_ENC_HEADER,
    FEATURE_PADDING,
    FEATURE_PQ,
    FEATURE_SEALED_SENDER,
    BundleV4,
    SealedSenderPlaintext,
    current_mailbox_epoch,
    mailbox_token,
    mailbox_token_id,
    new_rate_token,
    open_sender,
    pad_to_bucket,
    rate_commitment,
    seal_sender,
    unpad_bucket,
    v4_associated_data,
    x3dh_initiator_v4,
    x3dh_responder_v4,
)
from .x3dh import (
    PreKeyBundle,
    generate_peer_bundle,
    prekey_bundle_from_bytes,
    prekey_bundle_to_bytes,
    x3dh_initiator,
)

_FACADE_AD = b""
_PQ_MAGIC = b"SIBNAFAC1\x00"  # v3 facade PQ framing (inside payload)
_PQ_STORE_KEY = "self:pq_keypair"
_MAILBOX_SECRET_KEY = "self:mailbox_secret"
_RATE_STOCK_KEY = "self:rate_tokens"
_SPK_DOMAIN = b"SibnaFacadeSPK_v1\x00"
_OPK_DOMAIN = b"SibnaFacadeOPK_v1\x00"
_SEALED_DOMAIN = b"SibnaFacadeSealedV4\x00"
_MAILBOX_DOMAIN = b"SibnaFacadeMailboxV4\x00"
_DEFAULT_OPK_POOL = 10

# Wire v4 inner framings (inside the encrypted plaintext, before padding)
_MSG_MAGIC = b"SIBMSG1\x00"
_RECEIPT_MAGIC = b"SIBRECEIPT1\x00"
_FRAG_MAGIC = b"SIBFRAG1\x00"

# Fragmentation bounds (RT-04; WIRE_V4_SPECIFICATION §10)
_MAX_FRAGMENTS_PER_MESSAGE = 1024
_MAX_ASSEMBLED_BYTES = 64 * 1024 * 1024
_MAX_CHUNK_BYTES = 1024 * 1024
_MAX_CONCURRENT_FRAGMENTS_PER_PEER = 8
_MAX_BUFFERED_BYTES_GLOBAL = 64 * 1024 * 1024
_MAX_BUFFERED_BYTES_PER_PEER = 16 * 1024 * 1024
_FRAGMENT_TTL_SECS = 120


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
    """Unified async Sibna client (see module docstring for the support matrix)."""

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
        wire: int = 3,
        padding: bool = True,
        cover: bool = False,
        fragment_threshold: int = 32 * 1024,
    ) -> None:
        if wire not in (3, 4):
            raise ValidationError(f"unsupported wire version for facade: {wire}")
        self._ed = ed
        self._x = x25519
        self._identity = Identity(ed.private_key)
        self._transport = transport
        self._directory: Any = directory if directory is not None else transport
        self._store: SessionStore = store if store is not None else InMemorySessionStore()
        self._seed = seed
        self._use_pq = use_pq
        self._wire = wire
        self._padding = padding
        self._cover = cover
        self._fragment_threshold = fragment_threshold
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
        self._drop_stats: dict[str, int] = {}
        self._drop_times: list[float] = []
        self._sessions: dict[str, Session] = {}
        self._closed = False
        self._own_bundle: Optional[PreKeyBundle] = None
        # wire v4 state
        self._mailbox_secret: Optional[bytes] = None
        self._sealed_priv: Optional[X25519KeyPair] = None
        self._rate_stock: list[str] = []  # raw token hex values (bearer secrets)
        self._peer_info: dict[str, dict[str, Any]] = {}
        self._profiles: dict[str, int] = {}
        self._fragments: dict[tuple[str, bytes], dict[str, Any]] = {}
        self._receipts: list[tuple[str, bytes]] = []
        self._cover_task: Optional[asyncio.Task[Any]] = None
        self._known_peers: set[str] = set()
        self._v4_features: int = 0
        self._consumed_opks: Optional[set[int]] = None
        self._snapshot_seq: int = 0
        self._snapshot_loaded: bool = False
        self._has_snapshot: bool = False
        self._anchor_remote_seq: int = 0
        self._anchor_digest_hex: Optional[str] = None
        self._persist_lock = asyncio.Lock()
        self._receive_lock = asyncio.Lock()
        self._send_locks: dict[str, asyncio.Lock] = {}

    # ── Secret-storage gating ───────────────────────────────────────

    def _secrets_allowed(self) -> bool:
        """Private scalars (DH ratchet, ML-KEM secret, rate-token stockpile)
        may be persisted only through stores declaring encryption at rest,
        or the RAM-only in-memory store (never touches disk)."""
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
        wire: int = 3,
        padding: bool = True,
        cover: bool = False,
        fragment_threshold: int = 32 * 1024,
    ) -> "Sibna":
        """Create a client: derive identity, authenticate (if the transport
        supports it), connect, ensure PQ keys (if requested), register
        mailbox/rate-token state (wire 4), and publish prekey bundles."""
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
            wire=wire,
            padding=padding,
            cover=cover,
            fragment_threshold=fragment_threshold,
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
        # RT-03 startup gate (unified snapshot design): fetch the anchor
        # FIRST. If a snapshot exists and the anchor cannot be fetched,
        # freshness cannot be proven — refuse to operate (fail closed).
        # A genuinely fresh store adopts the anchor high-water mark.
        _anchor_ok = await client._refresh_anchor()
        client._load_snapshot_sync()
        if (
            client._has_snapshot
            and not _anchor_ok
            and callable(getattr(transport, "anchor_fetch", None))
        ):
            raise SibnaError(
                "anchor unreachable with existing state; refusing to load (cannot prove freshness)"
            )
        if not client._has_snapshot:
            # Fresh-install adoption ONLY when the anchor has no record
            # (remote == 0). If the anchor HAS advanced but no snapshot
            # exists locally (store wiped / rolled back past the snapshot
            # era), freshness cannot be proven — refuse to operate rather
            # than adopt-and-republish consumed OPKs / resurrect stale
            # sessions (RT-03 final review). Legit reinstalls must resync
            # out-of-band (e.g. reset the server anchor for the device).
            if client._anchor_remote_seq > 0:
                raise SibnaError(
                    "anchor exists (seq "
                    f"{client._anchor_remote_seq}) but no local snapshot; refusing to adopt "
                    "(possible rollback/wiped store — manual resync required)"
                )
            client._snapshot_seq = client._anchor_remote_seq

        if wire == 4:
            await client._setup_wire4(seed)
        else:
            pq_keypair = None
            if use_pq:
                assert client._pq_public is not None and client._pq_secret is not None
                pq_keypair = (client._pq_public, client._pq_secret)
            upload = getattr(client._directory, "upload_bundle", None)
            published: list[PreKeyBundle] = []
            for opk in client._publishable_opks():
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

        if cover and wire == 4:
            client._cover_task = asyncio.create_task(client._cover_loop())
        return client

    async def _setup_wire4(self, seed: bytes) -> None:
        """Wire v4 control-plane setup: deterministic mailbox secret +
        sealed key, token batch registration, blind rate-token issuance,
        BundleV4 publication."""
        self._mailbox_secret = hashlib.sha256(_MAILBOX_DOMAIN + seed).digest()
        self._sealed_priv = _derive_keypair(_SEALED_DOMAIN, seed)
        epoch = current_mailbox_epoch()
        tokens = [mailbox_token(self._mailbox_secret, epoch, i) for i in range(16)]
        # RT-08: register + poll a 7-epoch window (current and the six
        # previous days, matching the server's 7-day grace) so messages
        # addressed to prior-epoch tokens are not stranded after restart
        # or midnight rollover. Tokens derive deterministically, so past
        # epochs can always be re-registered by the owner.
        window_tokens: list[bytes] = []
        register = getattr(self._transport, "register_mailboxes", None)
        for past in range(6, -1, -1):
            ep = epoch - past
            batch = [mailbox_token(self._mailbox_secret, ep, i) for i in range(16)]
            window_tokens.extend(batch)
            if callable(register):
                await register([mailbox_token_id(t) for t in batch], ep)
        subscribe = getattr(self._transport, "register_mailbox_tokens", None)
        if callable(subscribe):
            await subscribe([t.hex() for t in window_tokens])

        # Rate-token stockpile (bearer secrets; primarily persisted inside
        # the unified snapshot — legacy separate key is a migration fallback).
        if not self._rate_stock and self._secrets_allowed():
            stored = self._store.load(_RATE_STOCK_KEY)
            if stored is not None:
                self._rate_stock = list(json.loads(stored.decode("utf-8")))
        if len(self._rate_stock) < 32:
            fresh = [new_rate_token() for _ in range(32)]
            issue = getattr(self._transport, "issue_rate_tokens", None)
            if callable(issue):
                await issue([rate_commitment(t) for t in fresh])
            self._rate_stock.extend(t.hex() for t in fresh)
            self._save_rate_stock()

        features = FEATURE_ENC_HEADER | FEATURE_SEALED_SENDER
        if self._padding:
            features |= FEATURE_PADDING
        if self._use_pq:
            features |= FEATURE_PQ
        if self._cover:
            features |= FEATURE_COVER
        self._v4_features = features

        upload = getattr(self._directory, "upload_bundle", None)
        for opk in self._publishable_opks():
            bundle = BundleV4.create(
                identity_ed=self._ed,
                root_ed=self._ed,
                x25519_identity_key=self._x.public_key,
                signed_prekey=self._spk.public_key,
                features=features,
                pq_policy=1 if self._use_pq else 0,
                device_id=0,
                onetime_prekey=opk.public_key if opk is not None else None,
                pq_public_key=self._pq_public if self._use_pq else None,
                sealed_sender_pub=self._sealed_priv.public_key,
                mailbox_token=tokens[0],
                mailbox_epoch=epoch,
            )
            if callable(upload):
                await upload(bundle.to_bytes())

    def _save_rate_stock(self) -> None:
        # RT-03/RT-05 final review: the rate stockpile is persisted ONLY
        # inside the anchor-committed snapshot (and only when the store
        # may hold secrets — see _persist). No separate stockpile key is
        # written anymore; a popped-but-unpersisted token may be reused
        # after a crash and will be rejected as spent by the relay
        # (fail-safe direction), then the next stock token is used.
        return None

    async def _next_rate_token(self) -> str:
        if not self._rate_stock:
            fresh = [new_rate_token() for _ in range(32)]
            issue = getattr(self._transport, "issue_rate_tokens", None)
            if callable(issue):
                await issue([rate_commitment(t) for t in fresh])
            self._rate_stock.extend(t.hex() for t in fresh)
        token = self._rate_stock.pop()
        self._save_rate_stock()
        return token

    @property
    def identity_hex(self) -> str:
        """This client's Ed25519 identity (its peer address), hex."""
        return self._ed.public_key.hex()

    async def __aenter__(self) -> "Sibna":
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.close()

    async def close(self) -> None:
        if self._cover_task is not None:
            self._cover_task.cancel()
            self._cover_task = None
        if not self._closed:
            self._closed = True
            await self._transport.close()

    # ── Session management (shared) ─────────────────────────────────

    _SNAPSHOT_KEY = "self:device_snapshot"

    async def _refresh_anchor(self) -> bool:
        """Fetch the transport-side monotonic anchor (RT-03).

        Returns True ONLY when the anchor answered with an integer
        high-water mark. A `None` answer (no record) or any fetch error
        returns False — callers holding existing state MUST fail closed
        on False: absence of an anchor record alongside saved state is
        indistinguishable from a rolled-back anchor and cannot prove
        freshness. (Fresh installs with no snapshot may proceed.)"""
        fetch = getattr(self._transport, "anchor_fetch", None)
        if not callable(fetch):
            return False
        try:
            res = fetch()
            if asyncio.iscoroutine(res):
                res = await res
            if isinstance(res, tuple) and len(res) == 2:
                seq, digest_hex = res
                if isinstance(seq, int) and isinstance(digest_hex, str):
                    self._anchor_remote_seq = max(self._anchor_remote_seq, seq)
                    self._anchor_digest_hex = digest_hex
                    return True
                return False  # None / unexpected payload: NOT a successful fetch
        except Exception:
            return False
        return False  # fetch returned unexpected type

    def _load_snapshot_sync(self) -> None:
        """Load + verify the unified device snapshot (RT-03/RT-05).

        One signed, sequenced blob holds ALL sessions, the OPK consumed
        set, profiles, pending PQ ciphertexts, peer info, and the rate
        stockpile — so a save is atomic (single store key) and rollback
        is detected by comparing its signed seq against the independent
        anchor. Legacy per-peer keys migrate only for the consumed set
        and rate stock (sessions re-establish; documented upgrade path).
        """
        if self._snapshot_loaded:
            return
        self._snapshot_loaded = True
        raw = self._store.load(self._SNAPSHOT_KEY)
        if raw is None:
            self._has_snapshot = False
            legacy_consumed = self._store.load("self:opk_consumed")
            if legacy_consumed is not None:
                self._consumed_opks = set(json.loads(legacy_consumed.decode("utf-8")))
            return
        self._has_snapshot = True
        snap = json.loads(raw.decode("utf-8"))
        sig_hex = snap.pop("sig", None)
        if sig_hex is None:
            raise SibnaError("unsigned device snapshot; refusing load")
        payload = json.dumps(snap, sort_keys=True, separators=(",", ":")).encode("utf-8")
        try:
            sig_ok = Ed25519KeyPair.verify_with_key(
                self._ed.public_key, payload, bytes.fromhex(sig_hex)
            )
        except Exception:
            sig_ok = False
        if not sig_ok:
            raise SibnaError("device snapshot signature invalid (tampered); refusing load")
        seq = int(snap.get("seq", 0))
        # Verify snapshot digest against anchor (RT-03)
        payload = json.dumps(snap, sort_keys=True, separators=(",", ":")).encode("utf-8")
        snapshot_digest = hashlib.sha256(payload).digest()
        snapshot_digest_hex = snapshot_digest.hex()
        if seq < self._anchor_remote_seq:
            raise SibnaError(
                "device snapshot rollback detected: seq "
                f"{seq} < anchor {self._anchor_remote_seq}; refusing stale state"
            )
        # If we have an anchor with a digest, verify it matches the snapshot
        anchor_digest = getattr(self, "_anchor_digest_hex", None)
        if anchor_digest is not None and snapshot_digest_hex != anchor_digest:
            raise SibnaError(
                "device snapshot digest mismatch: snapshot "
                f"{snapshot_digest_hex} != anchor {anchor_digest}; refusing load"
            )
        self._snapshot_seq = seq
        for peer_hex, state in (snap.get("sessions") or {}).items():
            self._sessions[peer_hex] = Session.import_state(state)
        self._consumed_opks = set(snap.get("consumed_opks") or [])
        self._profiles = {k: int(v) for k, v in (snap.get("profiles") or {}).items()}
        self._pending_pq_ct = {
            k: bytes.fromhex(v) for k, v in (snap.get("pending_pq") or {}).items()
        }
        self._peer_info = dict(snap.get("peer_info") or {})
        self._rate_stock = list(snap.get("rate_stock") or [])

    async def _persist(self) -> None:
        """Commit protocol (RT-03 final-review): serialized by a global
        persistence lock, then ANCHOR-FIRST, snapshot-second:
          1. push seq+1 to the independent anchor (awaited/confirmed);
          2. write the signed snapshot locally.
        A crash between the steps leaves anchor > snapshot, so the next
        startup REFUSES the stale snapshot (fail-closed resync) instead
        of accepting rolled-back state — the exact window the previous
        write-first order left open. A push failure raises before any
        local write, so nothing is silently durable-but-unanchored."""
        async with self._persist_lock:
            await self._persist_locked()

    async def _persist_locked(self) -> None:
        seq = self._snapshot_seq + 1
        sessions: dict[str, Any] = {}
        for peer_hex, sess in self._sessions.items():
            st = sess.export_state(include_private_dh=self._secrets_allowed())
            if st:
                sessions[peer_hex] = st
        snap: dict[str, Any] = {
            "seq": seq,
            "sessions": sessions,
            "consumed_opks": sorted(self._load_consumed_opks()),
            "profiles": {k: int(v) for k, v in self._profiles.items()},
            "pending_pq": {k: v.hex() for k, v in self._pending_pq_ct.items()},
            "peer_info": self._peer_info,
            # Raw bearer tokens are persisted ONLY into encrypted-at-rest
            # stores (or RAM-only in-memory); never into plain stores.
            "rate_stock": list(self._rate_stock) if self._secrets_allowed() else [],
        }
        payload = json.dumps(snap, sort_keys=True, separators=(",", ":")).encode("utf-8")
        snap["sig"] = self._identity.sign(payload).hex()
        # Compute snapshot digest for anchor binding (RT-03)
        snapshot_digest = hashlib.sha256(payload).digest()
        snapshot_digest_hex = snapshot_digest.hex()
        # Phase 1: anchor commit (confirmed) BEFORE the local write.
        push = getattr(self._transport, "anchor_push", None)
        if callable(push):
            try:
                res = push(self._snapshot_seq, seq, snapshot_digest_hex)
                if asyncio.iscoroutine(res):
                    await res
            except Exception as exc:
                raise SibnaError(
                    "anchor push failed BEFORE snapshot write; nothing committed"
                ) from exc
        # Phase 2: local snapshot write (single store key, signed).
        self._store.save(self._SNAPSHOT_KEY, json.dumps(snap).encode("utf-8"))
        self._snapshot_seq = seq
        self._has_snapshot = True
        # Update anchor digest after successful commit
        self._anchor_digest_hex = snapshot_digest_hex

    async def _save_session(self, peer_hex: str, session: Session) -> None:
        """Register the session in memory and persist the unified snapshot
        (anchor-confirmed; raises SibnaError if the anchor push fails)."""
        self._sessions[peer_hex] = session
        await self._persist()

    def _load_session(self, peer_hex: str) -> Optional[Session]:
        self._load_snapshot_sync()
        return self._sessions.get(peer_hex)

    async def _drop_session(self, peer_hex: str) -> None:
        self._sessions.pop(peer_hex, None)
        self._profiles.pop(peer_hex, None)
        self._clear_pending_pq(peer_hex)
        await self._persist()

    # ── RT-06 PQ recovery + RT-02 bounded drop accounting ───────────

    def _set_pending_pq(self, peer_hex: str, pq_ct: bytes) -> None:
        """Remember the KEM ciphertext until the peer confirms session
        establishment (first valid inbound message or receipt). Kept in
        memory and persisted inside the next unified snapshot (public
        ciphertext — not secret) so sender restarts keep recovery."""
        self._pending_pq_ct[peer_hex] = pq_ct

    def _clear_pending_pq(self, peer_hex: str) -> None:
        self._pending_pq_ct.pop(peer_hex, None)

    def _restore_pending_pq(self, peer_hex: str) -> Optional[bytes]:
        return self._pending_pq_ct.get(peer_hex)

    def _note_drop(self, reason: str) -> bool:
        """Count a dropped frame. Returns True when the drop rate exceeds
        the flood threshold (>100 drops in the last second) — callers
        should then surface an error instead of looping forever."""
        self._drop_stats[reason] = self._drop_stats.get(reason, 0) + 1
        now = time.time()
        self._drop_times.append(now)
        cutoff = now - 1.0
        self._drop_times = [t for t in self._drop_times if t >= cutoff]
        return len(self._drop_times) > 100

    def pop_drop_stats(self) -> dict[str, int]:
        """Drain bounded drop counters (observability for RT-02)."""
        stats, self._drop_stats = self._drop_stats, {}
        return stats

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

    # ── v3 messaging ────────────────────────────────────────────────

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
        session._peer_id = bundle.identity_key  # same-package wiring
        session._role_is_initiator = True
        if result.pq_ciphertext is not None:
            self._set_pending_pq(peer_hex, result.pq_ciphertext)
        self._sessions[peer_hex] = session
        await self._save_session(peer_hex, session)
        return session

    async def _establish_responder(
        self, peer_hex: str, ciphertext: bytes, pq_ciphertext: Optional[bytes]
    ) -> tuple[Session, bytes]:
        """v3 responder X3DH with OPK-pool trials (first authenticating wins)."""
        bundle = await self._fetch_peer_bundle(peer_hex)
        if len(ciphertext) < 32:
            raise CryptoError("Ciphertext too short to establish responder session")
        ephemeral_public = ciphertext[:32]
        last_error: Optional[Exception] = None
        for opk_idx, opk in self._opk_candidates():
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
            self._mark_opk_consumed(opk_idx)  # RT-05: single-use enforced here
            self._sessions[peer_hex] = session
            return session, plaintext
        raise SibnaError(
            "Could not establish responder session (no OPK candidate "
            "authenticated the first message; PQ ct present: "
            f"{pq_ciphertext is not None}, require_pq={self._use_pq})"
        ) from last_error

    async def _send_v3(self, peer_hex: str, data: Any) -> None:
        session = await self._outbound_session(peer_hex)
        ciphertext = session.encrypt(_to_bytes(data), associated_data=_FACADE_AD)
        await self._save_session(peer_hex, session)
        pq_ct = self._restore_pending_pq(peer_hex)  # RT-06: retained until peer confirms
        wire_payload = _wrap_pq(ciphertext, pq_ct) if pq_ct is not None else ciphertext
        envelope = make_signed_envelope(self._identity, peer_hex, wire_payload.hex())
        await self._transport.send_frame(json.dumps(envelope).encode("utf-8"))

    async def _receive_v3(self, timeout: Optional[float]) -> ReceivedMessage:
        while True:
            if timeout is None:
                frame = await self._transport.recv_frame()
            else:
                frame = await asyncio.wait_for(self._transport.recv_frame(), timeout)
            try:
                envelope = json.loads(frame.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                continue
            if not isinstance(envelope, dict) or "payload_hex" not in envelope:
                continue
            if not verify_signed_envelope(envelope):
                continue
            peer_hex = str(envelope["sender_id"]).lower()
            pq_ct, ciphertext = _unwrap_pq(bytes.fromhex(envelope["payload_hex"]))

            session = self._load_session(peer_hex)
            if session is None:
                try:
                    session, plaintext = await self._establish_responder(
                        peer_hex, ciphertext, pq_ct
                    )
                except SibnaError:
                    if self._note_drop("establish_failed"):
                        raise SibnaError("receive flood: dropping too many invalid frames")
                    continue  # RT-02: drop, don't crash the receive loop
                await self._save_session(peer_hex, session)
                self._clear_pending_pq(peer_hex)  # RT-06: peer confirmed establishment
                return ReceivedMessage(peer_id=peer_hex, data=plaintext)
            try:
                plaintext = session.decrypt(ciphertext, associated_data=_FACADE_AD)
            except CryptoError as exc:
                if "rekey" in str(exc):
                    await self._drop_session(peer_hex)
                    if self._note_drop("rekey_discarded"):
                        raise SibnaError("receive flood: dropping too many invalid frames")
                    continue
                if self._note_drop("decrypt_failed"):
                    raise SibnaError("receive flood: dropping too many invalid frames")
                continue
            await self._save_session(peer_hex, session)
            self._clear_pending_pq(peer_hex)
            return ReceivedMessage(peer_id=peer_hex, data=plaintext)

    # ── Wire v4 messaging ───────────────────────────────────────────

    async def _fetch_bundle_v4(self, peer_hex: str) -> BundleV4:
        """Fetch + validate a peer's BundleV4 (directory fetch; spends a
        rate token first on relay transports)."""
        fetch = getattr(self._directory, "fetch_bundle", None)
        if not callable(fetch):
            raise SibnaError("No bundle directory configured on this Sibna client")
        bundle_bytes = None
        fetch_with_token = getattr(self._directory, "fetch_bundle_with_token", None)
        if callable(fetch_with_token):
            bundle_bytes = await fetch_with_token(peer_hex, await self._next_rate_token())
        if bundle_bytes is None:
            bundle_bytes = await fetch(peer_hex)
        if bundle_bytes is None:
            raise SibnaError(f"No v4 bundle published for peer {peer_hex[:16]}…")
        bundle = BundleV4.from_bytes(bundle_bytes)
        bundle.validate()
        if bundle.identity_key.hex() != peer_hex:
            raise CryptoError("Fetched BundleV4 identity does not match requested peer")
        return bundle

    async def _peer_info_v4(self, peer_hex: str) -> dict[str, Any]:
        cached = self._peer_info.get(peer_hex)
        if cached is not None:
            return cached
        stored = self._store.load(f"peer:{peer_hex}:bundleinfo")
        if stored is not None:
            info: dict[str, Any] = json.loads(stored.decode("utf-8"))
            self._peer_info[peer_hex] = info
            return info
        bundle = await self._fetch_bundle_v4(peer_hex)
        info = {
            "sealed_sender_pub": bundle.sealed_sender_pub.hex(),
            "mailbox_token": bundle.mailbox_token.hex(),
            "mailbox_epoch": bundle.mailbox_epoch,
            "x25519_identity": bundle.x25519_identity_key.hex(),
            "features": bundle.features,
        }
        self._peer_info[peer_hex] = info
        self._store.save(f"peer:{peer_hex}:bundleinfo", json.dumps(info).encode("utf-8"))
        return info

    async def _outbound_session_v4(self, peer_hex: str) -> Session:
        existing = self._load_session(peer_hex)
        if existing is not None:
            return existing
        fetch = getattr(self._directory, "fetch_bundle", None)
        bundle_bytes = None
        fetch_with_token = getattr(self._directory, "fetch_bundle_with_token", None)
        if callable(fetch_with_token):
            bundle_bytes = await fetch_with_token(peer_hex, await self._next_rate_token())
        if bundle_bytes is None and callable(fetch):
            bundle_bytes = await fetch(peer_hex)
        if bundle_bytes is None:
            raise SibnaError(f"No v4 bundle published for peer {peer_hex[:16]}…")
        bundle = BundleV4.from_bytes(bundle_bytes)
        bundle.validate()
        if bundle.identity_key.hex() != peer_hex:
            raise CryptoError("Fetched BundleV4 identity does not match requested peer")
        ephemeral = X25519KeyPair.generate()
        result = x3dh_initiator_v4(
            identity_keypair=self._x,
            ephemeral_keypair=ephemeral,
            peer_bundle=bundle,
            local_features=self._v4_features,
            pq_required_local=self._use_pq,
            expected_identity_key=bytes.fromhex(peer_hex),
        )
        session = Session.from_shared_secret(
            result.shared_secret,
            ephemeral.private_key_bytes,
            bundle.signed_prekey,
            True,
            header_encryption_v4=True,
        )
        session._peer_id = bundle.identity_key
        session._role_is_initiator = True
        self._profiles[peer_hex] = result.profile_byte
        self._known_peers.add(peer_hex)
        # Cache peer info from the just-fetched bundle (no extra fetch):
        # sealed pub + current mailbox token for subsequent sends.
        info = {
            "sealed_sender_pub": bundle.sealed_sender_pub.hex(),
            "mailbox_token": bundle.mailbox_token.hex(),
            "mailbox_epoch": bundle.mailbox_epoch,
            "x25519_identity": bundle.x25519_identity_key.hex(),
            "features": bundle.features,
        }
        self._peer_info[peer_hex] = info
        self._store.save(f"peer:{peer_hex}:bundleinfo", json.dumps(info).encode("utf-8"))
        if result.pq_ciphertext is not None:
            self._set_pending_pq(peer_hex, result.pq_ciphertext)
        self._sessions[peer_hex] = session
        await self._save_session(peer_hex, session)
        return session

    def _ad_v4(self, peer_hex: str, peer_ed: bytes) -> bytes:
        profile = self._profiles[peer_hex]
        mine = self._ed.public_key
        initiator_ed, responder_ed = (
            (mine, peer_ed) if self._sessions[peer_hex]._role_is_initiator else (peer_ed, mine)
        )
        return v4_associated_data(initiator_ed, responder_ed, profile)

    async def _send_inner_v4(self, peer_hex: str, framed_plaintext: bytes) -> None:
        """Encrypt one framed inner plaintext and send as a v4 envelope."""
        session = await self._outbound_session_v4(peer_hex)
        info = await self._peer_info_v4(peer_hex)
        pt = framed_plaintext
        if self._padding:
            pt = pad_to_bucket(pad_message(pt, PaddingMode.Standard))
        ad = self._ad_v4(peer_hex, bytes.fromhex(peer_hex))
        ciphertext = session.encrypt(pt, associated_data=ad)
        await self._save_session(peer_hex, session)

        message_id = random_bytes(16)
        mailbox_token_raw = bytes.fromhex(info["mailbox_token"])
        sealed = seal_sender(
            recipient_sealed_pub=bytes.fromhex(info["sealed_sender_pub"]),
            mailbox_token_raw=mailbox_token_raw,
            message_id=message_id,
            payload=ciphertext,
            plain=SealedSenderPlaintext(
                sender_ed=self._ed.public_key,
                sender_x25519=self._x.public_key,
                sender_device=0,
                sender_signing=self._ed.public_key,
                expiry=int(time.time()) + 7 * 86400,
            ),
            signer_ed=self._ed,
            recipient_ed=bytes.fromhex(peer_hex),
        )
        envelope = {
            "v": 4,
            "mailbox_token": mailbox_token_raw.hex(),
            "message_id": message_id.hex(),
            "payload_hex": ciphertext.hex(),
            "sealed_sender": sealed.to_json(),
            "rate_token": await self._next_rate_token(),
            "profile": self._profiles[peer_hex],
            "ts": 0,
            "compressed": False,
        }
        pq_ct = self._restore_pending_pq(peer_hex)  # RT-06: retained until peer confirms
        if pq_ct is not None:
            envelope["kem_ct_hex"] = pq_ct.hex()
        await self._transport.send_frame(json.dumps(envelope).encode("utf-8"))

    async def _send_v4(self, peer_hex: str, data: Any) -> None:
        raw = _to_bytes(data)
        if len(raw) > _MAX_ASSEMBLED_BYTES:
            raise ValidationError("message exceeds maximum assembled size (64 MiB)")
        if len(raw) > self._fragment_threshold:
            n_chunks = -(-len(raw) // self._fragment_threshold)
            if n_chunks > _MAX_FRAGMENTS_PER_MESSAGE:
                raise ValidationError(
                    "message would exceed maximum fragment count; "
                    "increase fragment_threshold or reduce payload"
                )
            msg_id = random_bytes(16)
            chunk_size = self._fragment_threshold
            chunks = [raw[i : i + chunk_size] for i in range(0, len(raw), chunk_size)]
            for idx, chunk in enumerate(chunks):
                framed = (
                    _FRAG_MAGIC
                    + msg_id
                    + struct.pack("<H", idx)
                    + struct.pack("<H", len(chunks))
                    + chunk
                )
                await self._send_inner_v4(peer_hex, framed)
        else:
            await self._send_inner_v4(peer_hex, _MSG_MAGIC + b"\x00" + raw)

    async def _send_receipt_v4(self, peer_hex: str, message_id: bytes) -> None:
        try:
            await self._send_inner_v4(peer_hex, _RECEIPT_MAGIC + message_id)
        except Exception:
            pass  # receipts are best-effort; never break delivery

    async def send_cover(self, peer: Any) -> None:
        """Send one session-bound cover dummy (wire v4, padded empty)."""
        if self._wire != 4:
            raise SibnaError("cover traffic requires wire=4 facade")
        await self._send_inner_v4(_peer_hex(peer), b"")

    async def _cover_loop(self) -> None:
        import random as _random

        while not self._closed:
            await asyncio.sleep(_random.expovariate(1.0 / 5.0))
            for peer_hex in list(self._known_peers):
                try:
                    await self.send_cover(peer_hex)
                except Exception:
                    pass

    async def _receive_v4(self, timeout: Optional[float]) -> ReceivedMessage:
        while True:
            if timeout is None:
                frame = await self._transport.recv_frame()
            else:
                frame = await asyncio.wait_for(self._transport.recv_frame(), timeout)
            try:
                envelope = json.loads(frame.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                continue
            if not isinstance(envelope, dict) or envelope.get("v") != 4:
                continue
            try:
                mailbox_token_raw = bytes.fromhex(envelope["mailbox_token"])
                message_id = bytes.fromhex(envelope["message_id"])
                ciphertext = bytes.fromhex(envelope["payload_hex"])
                pq_ct = (
                    bytes.fromhex(envelope["kem_ct_hex"]) if envelope.get("kem_ct_hex") else None
                )
                profile = int(envelope.get("profile", 0))
                from .wire_v4 import SealedSenderBox

                box = SealedSenderBox.from_json(envelope["sealed_sender"])
            except (KeyError, ValueError, TypeError, ValidationError):
                continue
            assert self._sealed_priv is not None
            try:
                sealed_plain = open_sender(
                    box=box,
                    recipient_sealed_priv=self._sealed_priv,
                    mailbox_token_raw=mailbox_token_raw,
                    message_id=message_id,
                    payload=ciphertext,
                    recipient_ed=self._ed.public_key,
                )
            except Exception:
                continue  # fail closed: cannot open/verify sealed sender -> drop
            now = int(time.time())
            if sealed_plain.expiry < now or sealed_plain.expiry > now + 7 * 86400 + 300:
                continue  # expired/out-of-window sealed metadata (bounded window)
            peer_hex = sealed_plain.sender_ed.hex()
            self._known_peers.add(peer_hex)

            session = self._load_session(peer_hex)
            if session is None:
                # RT-01 trust anchor (review clarification): the claimed
                # sender identity must match the sender's PUBLISHED BundleV4
                # (signed by sender_ed, binding ed<->x25519 prekeys). The
                # sealed-box signature proves the sender holds sender_ed's
                # key; this cross-check proves the session X25519 key in the
                # box is the one that identity published — a self-asserted
                # keypair alone is never trusted. Unpublished/mismatched
                # senders are dropped fail-closed.
                try:
                    pin_bundle = await self._fetch_bundle_v4(peer_hex)
                except Exception:
                    if self._note_drop("pin_bundle_unavailable"):
                        raise SibnaError("receive flood: dropping too many invalid frames")
                    continue
                if pin_bundle.x25519_identity_key != sealed_plain.sender_x25519:
                    if self._note_drop("pin_x25519_mismatch"):
                        raise SibnaError("receive flood: dropping too many invalid frames")
                    continue
                # Responder establishment with OPK-pool trials.
                if len(ciphertext) < 32:
                    continue
                # v4 header: dh_pub is plaintext (first 32 bytes) AND is the
                # initiator ephemeral only conceptually for X3DH: the first
                # ratchet message header dh is the ephemeral by construction
                # (initiator's initial DH key). Recover it from a v3-style
                # peek is impossible under v4 header encryption, so the
                # ephemeral is taken from the sealed sender's X25519 identity
                # is WRONG — instead the initiator ephemeral is the dh_pub
                # of the first message (plaintext in v4 by design, §7).
                ephemeral_public = ciphertext[:32]
                established: Optional[Session] = None
                plaintext = b""
                last_error: Optional[Exception] = None
                for opk_idx, opk in self._opk_candidates():
                    try:
                        res_r = x3dh_responder_v4(
                            identity_keypair=self._x,
                            signed_prekeypair=self._spk,
                            onetime_prekeypair=opk,
                            peer_identity_x25519=sealed_plain.sender_x25519,
                            peer_ephemeral=ephemeral_public,
                            profile_byte=profile,
                            pq_required=self._use_pq,
                            our_pq_secret_key=self._pq_secret,
                            peer_pq_ciphertext=pq_ct,
                        )
                        trial = Session.from_shared_secret(
                            res_r.shared_secret,
                            self._spk.private_key_bytes,
                            ephemeral_public,
                            False,
                            header_encryption_v4=True,
                        )
                        trial._peer_id = sealed_plain.sender_ed
                        trial._role_is_initiator = False
                        self._profiles[peer_hex] = profile
                        ad = self._ad_v4_for(peer_hex, sealed_plain.sender_ed)
                        pt_try = trial.decrypt(ciphertext, associated_data=ad)
                    except Exception as exc:  # CryptoError from DH/decrypt
                        last_error = exc
                        continue
                    established = trial
                    plaintext = pt_try
                    self._mark_opk_consumed(opk_idx)  # RT-05: single-use enforced
                    break
                if established is None:
                    if self._note_drop("establish_failed"):
                        raise SibnaError("receive flood: dropping too many invalid frames")
                    continue  # RT-02: drop invalid/unestablishable frames
                session = established
                self._sessions[peer_hex] = session
            else:
                self._profiles.setdefault(peer_hex, profile)
                ad = self._ad_v4_for(peer_hex, sealed_plain.sender_ed)
                try:
                    plaintext = session.decrypt(ciphertext, associated_data=ad)
                except CryptoError as exc:
                    if "rekey" in str(exc):
                        await self._drop_session(peer_hex)
                        if self._note_drop("rekey_discarded"):
                            raise SibnaError("receive flood: dropping too many invalid frames")
                        continue
                    if self._note_drop("decrypt_failed"):
                        raise SibnaError("receive flood: dropping too many invalid frames")
                    continue

            await self._save_session(peer_hex, session)
            self._clear_pending_pq(peer_hex)  # RT-06: peer confirmed establishment

            body = plaintext
            if profile & FEATURE_PADDING:
                body = unpad_message(unpad_bucket(body))
            if body == b"":
                continue  # cover dummy: drop silently
            if body.startswith(_RECEIPT_MAGIC):
                self._receipts.append((peer_hex, body[len(_RECEIPT_MAGIC) :]))
                continue
            if body.startswith(_FRAG_MAGIC):
                moff = len(_FRAG_MAGIC)
                if len(body) < moff + 20:
                    if self._note_drop("frag_malformed"):
                        raise SibnaError("receive flood: dropping too many invalid frames")
                    continue
                frag_id = body[moff : moff + 16]
                idx = struct.unpack("<H", body[moff + 16 : moff + 18])[0]
                total = struct.unpack("<H", body[moff + 18 : moff + 20])[0]
                chunk = body[moff + 20 :]
                # RT-04 bounds (all enforced before buffering):
                now_f = time.time()
                expired = [
                    k
                    for k, v in self._fragments.items()
                    if now_f - v["created"] > _FRAGMENT_TTL_SECS
                ]
                for k in expired:
                    del self._fragments[k]
                peer_sets = [v for (p, _), v in self._fragments.items() if p == peer_hex]
                peer_bytes_now = sum(v["bytes"] for v in peer_sets)
                global_bytes_now = sum(v["bytes"] for v in self._fragments.values())
                valid = (
                    1 <= total <= _MAX_FRAGMENTS_PER_MESSAGE
                    and idx < total
                    and len(chunk) <= _MAX_CHUNK_BYTES
                    and peer_bytes_now + len(chunk) <= _MAX_BUFFERED_BYTES_PER_PEER
                    and global_bytes_now + len(chunk) <= _MAX_BUFFERED_BYTES_GLOBAL
                )
                key = (peer_hex, frag_id)
                existing = self._fragments.get(key)
                if existing is not None and existing["total"] != total:
                    valid = False  # contradictory reassembly context
                if (
                    valid
                    and existing is None
                    and len(peer_sets) >= _MAX_CONCURRENT_FRAGMENTS_PER_PEER
                ):
                    valid = False
                if not valid:
                    if self._note_drop("frag_violation"):
                        raise SibnaError("receive flood: dropping too many invalid frames")
                    continue
                if existing is None:
                    existing = {
                        "total": total,
                        "parts": {},
                        "created": time.time(),
                        "bytes": 0,
                    }
                    self._fragments[key] = existing
                if idx in existing["parts"]:
                    if existing["parts"][idx] != chunk:
                        if self._note_drop("frag_conflict"):
                            raise SibnaError("receive flood: dropping too many invalid frames")
                        continue  # conflicting duplicate: keep first, drop new
                    continue  # exact duplicate: ignore
                existing["parts"][idx] = chunk
                existing["bytes"] += len(chunk)
                if len(existing["parts"]) < total:
                    continue
                data = b"".join(existing["parts"][i] for i in range(total))
                del self._fragments[key]
                asyncio.create_task(self._send_receipt_v4(peer_hex, message_id))
                return ReceivedMessage(peer_id=peer_hex, data=data)
            if body.startswith(_MSG_MAGIC):
                payload = body[len(_MSG_MAGIC) + 1 :]
                asyncio.create_task(self._send_receipt_v4(peer_hex, message_id))
                return ReceivedMessage(peer_id=peer_hex, data=payload)
            # Unknown inner framing: deliver raw (forward compatibility
            # within the negotiated profile is the peer's responsibility).
            asyncio.create_task(self._send_receipt_v4(peer_hex, message_id))
            return ReceivedMessage(peer_id=peer_hex, data=body)

    def _ad_v4_for(self, peer_hex: str, peer_ed: bytes) -> bytes:
        profile = self._profiles[peer_hex]
        session = self._sessions.get(peer_hex)
        mine = self._ed.public_key
        if session is not None and session._role_is_initiator:
            return v4_associated_data(mine, peer_ed, profile)
        return v4_associated_data(peer_ed, mine, profile)

    # ── Public messaging ────────────────────────────────────────────

    async def send(self, peer: Any, data: Any) -> None:
        """Encrypt and send ``data`` (bytes/str/dict/list) to ``peer``.

        Concurrent sends to the SAME peer are serialized per-peer (ratchet
        state advancement must be atomic per message); sends to different
        peers proceed independently.
        """
        if self._closed:
            raise SibnaError("Sibna client is closed")
        await self._refresh_anchor()
        peer_hex = _peer_hex(peer)
        self._known_peers.add(peer_hex)
        lock = self._send_locks.setdefault(peer_hex, asyncio.Lock())
        async with lock:
            if self._wire == 4:
                await self._send_v4(peer_hex, data)
            else:
                await self._send_v3(peer_hex, data)

    async def receive(self, timeout: Optional[float] = None) -> ReceivedMessage:
        """Await the next verified, decrypted inbound message.

        Invalid frames are dropped (never delivered). Raises
        ``TimeoutError`` if nothing arrives within ``timeout`` seconds.
        """
        if self._closed:
            raise SibnaError("Sibna client is closed")
        await self._refresh_anchor()  # RT-03: refresh anchor before loading state
        # Serialize receivers: concurrent receive() calls must not race the
        # session-load/decrypt/save sequence (one caller gets each message).
        async with self._receive_lock:
            if self._wire == 4:
                return await self._receive_v4(timeout)
            return await self._receive_v3(timeout)

    # ── OPK consumption tracking (RT-05) ────────────────────────────

    def _load_consumed_opks(self) -> set[int]:
        if self._consumed_opks is None:
            raw = self._store.load("self:opk_consumed")
            self._consumed_opks = set(json.loads(raw.decode("utf-8"))) if raw else set()
        return self._consumed_opks

    def _mark_opk_consumed(self, idx: Optional[int]) -> None:
        """Record consumption IN MEMORY only (RT-05 final review). The
        consumed set becomes durable exclusively inside the anchor-
        committed unified snapshot persisted by the immediately following
        `_persist()` in the same operation (trial-success → mark →
        persist → deliver). There is deliberately NO separate
        `self:opk_consumed` store key: a side channel would bypass the
        snapshot's rollback anchor and could resurrect spent OPKs."""
        if idx is None:
            return
        self._load_consumed_opks().add(idx)

    def _opk_candidates(self) -> list[tuple[Optional[int], Optional[X25519KeyPair]]]:
        """Unconsumed pool entries (index, keypair) plus the SPK-only fallback."""
        consumed = self._load_consumed_opks()
        out: list[tuple[Optional[int], Optional[X25519KeyPair]]] = [
            (i, opk) for i, opk in enumerate(self._opks) if i not in consumed
        ]
        out.append((None, None))
        return out

    def _publishable_opks(self) -> list[Optional[X25519KeyPair]]:
        """Pool keys not yet consumed; SPK-only fallback when exhausted."""
        consumed = self._load_consumed_opks()
        fresh: list[Optional[X25519KeyPair]] = [
            opk for i, opk in enumerate(self._opks) if i not in consumed
        ]
        return fresh or [None]

    def pop_receipts(self) -> list[tuple[str, bytes]]:
        """Drain received v4 delivery receipts [(peer_hex, message_id)]."""
        receipts, self._receipts = self._receipts, []
        return receipts


__all__ = ["Sibna", "ReceivedMessage"]
