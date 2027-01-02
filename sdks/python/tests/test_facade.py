"""
Phase 1 tests: unified Sibna facade over LoopbackTransport,
session-state continuity, secret-storage gating (DH scalar / ML-KEM
secret only via encrypted stores), PQ/OPK support, and protocol
conformance of the new adapters.
"""

from __future__ import annotations

import asyncio
import hashlib
import json

import pytest

from sibna import (
    InMemorySessionStore,
    LoopbackHub,
    LoopbackTransport,
    Session,
    Sibna,
    X25519KeyPair,
    derive_identity_keys,
    generate_peer_bundle,
    protocols,
)
from sibna.crypto import (
    Ed25519KeyPair,
    chacha20_poly1305_decrypt,
    chacha20_poly1305_encrypt,
    random_bytes,
)
from sibna.errors import CryptoError

ALICE_SEED = bytes.fromhex("a1" * 32)
BOB_SEED = bytes.fromhex("b2" * 32)


class _PlainDictStore:
    """Persistent-looking store WITHOUT encryption (must not receive scalars)."""

    is_encrypted = False

    def __init__(self) -> None:
        self.data: dict[str, bytes] = {}

    def load(self, peer_id: str) -> bytes | None:
        return self.data.get(peer_id)

    def save(self, peer_id: str, state: bytes) -> None:
        self.data[peer_id] = bytes(state)

    def delete(self, peer_id: str) -> None:
        self.data.pop(peer_id, None)


class _EncryptingStore:
    """Store that encrypts values at rest (ChaCha20-Poly1305, test key)."""

    is_encrypted = True

    def __init__(self) -> None:
        self._data: dict[str, bytes] = {}
        self._key = hashlib.sha256(b"facade-test-store-key").digest()

    def load(self, peer_id: str) -> bytes | None:
        blob = self._data.get(peer_id)
        return chacha20_poly1305_decrypt(self._key, blob) if blob else None

    def save(self, peer_id: str, state: bytes) -> None:
        self._data[peer_id] = chacha20_poly1305_encrypt(
            self._key, bytes(state), nonce=random_bytes(12)
        )

    def delete(self, peer_id: str) -> None:
        self._data.pop(peer_id, None)

    def raw(self, peer_id: str) -> bytes:
        return self._data[peer_id]


def _loopback(hub: LoopbackHub, seed: bytes) -> LoopbackTransport:
    ed, _ = derive_identity_keys(seed)
    return LoopbackTransport(hub, ed.public_key.hex())


async def _pair(store_factory=None, **facade_kw):
    hub = LoopbackHub()
    make = store_factory or InMemorySessionStore
    alice_store, bob_store = make(), make()
    alice = await Sibna.create(
        seed=ALICE_SEED, transport=_loopback(hub, ALICE_SEED), store=alice_store, **facade_kw
    )
    bob = await Sibna.create(
        seed=BOB_SEED, transport=_loopback(hub, BOB_SEED), store=bob_store, **facade_kw
    )
    return hub, alice, bob, alice_store, bob_store


class TestFacadeMessaging:
    async def test_bytes_roundtrip(self):
        _, alice, bob, _, _ = await _pair()
        try:
            await alice.send(bob.identity_hex, b"hello bob")
            msg = await bob.receive(timeout=5)
            assert msg.peer_id == alice.identity_hex
            assert msg.data == b"hello bob"

            await bob.send(alice.identity_hex, b"hi alice")
            reply = await alice.receive(timeout=5)
            assert reply.peer_id == bob.identity_hex
            assert reply.data == b"hi alice"
        finally:
            await alice.close()
            await bob.close()

    async def test_dict_payload_is_json(self):
        _, alice, bob, _, _ = await _pair()
        try:
            await alice.send(bob.identity_hex, {"status": "online", "n": 3})
            msg = await bob.receive(timeout=5)
            assert msg.data == b'{"status": "online", "n": 3}'
        finally:
            await alice.close()
            await bob.close()

    async def test_receive_timeout(self):
        _, alice, bob, _, _ = await _pair()
        try:
            with pytest.raises((TimeoutError, asyncio.TimeoutError)):
                await bob.receive(timeout=0.2)
        finally:
            await alice.close()
            await bob.close()

    async def test_opk_pool_published(self):
        hub = LoopbackHub()
        bob = await Sibna.create(seed=BOB_SEED, transport=_loopback(hub, BOB_SEED))
        try:
            bundle_bytes = hub.fetch_bundle(bob.identity_hex)
            assert bundle_bytes is not None
            from sibna.x3dh import prekey_bundle_from_bytes

            bundle = prekey_bundle_from_bytes(bundle_bytes)
            assert bundle.onetime_prekey is not None
        finally:
            await bob.close()


class TestFacadePQ:
    async def test_pq_roundtrip_loopback(self):
        _, alice, bob, _, _ = await _pair(use_pq=True)
        try:
            await alice.send(bob.identity_hex, b"pq hello")
            msg = await bob.receive(timeout=5)
            assert msg.data == b"pq hello"
            await bob.send(alice.identity_hex, b"pq reply")
            assert (await alice.receive(timeout=5)).data == b"pq reply"
        finally:
            await alice.close()
            await bob.close()

    async def test_pq_downgrade_rejected(self):
        """use_pq=True initiator against a bundle with no PQ key must fail
        closed at handshake time (no silent classical fallback)."""
        hub = LoopbackHub()
        alice = await Sibna.create(
            seed=ALICE_SEED, transport=_loopback(hub, ALICE_SEED), use_pq=True
        )
        bob = await Sibna.create(seed=BOB_SEED, transport=_loopback(hub, BOB_SEED))
        try:
            with pytest.raises(CryptoError):
                await alice.send(bob.identity_hex, b"must not downgrade")
        finally:
            await alice.close()
            await bob.close()


class TestSessionContinuity:
    async def test_continuity_across_facade_recreation_encrypted_store(self):
        """Sessions persist via the (encrypted) store with the DH scalar:
        after both peers are recreated, messaging continues."""
        hub, alice, bob, alice_store, bob_store = await _pair(store_factory=_EncryptingStore)
        await alice.send(bob.identity_hex, b"m1")
        assert (await bob.receive(timeout=5)).data == b"m1"
        await bob.send(alice.identity_hex, b"m2")
        assert (await alice.receive(timeout=5)).data == b"m2"
        await alice.send(bob.identity_hex, b"m3")
        assert (await bob.receive(timeout=5)).data == b"m3"
        await alice.close()
        await bob.close()

        alice2 = await Sibna.create(
            seed=ALICE_SEED, transport=_loopback(hub, ALICE_SEED), store=alice_store
        )
        bob2 = await Sibna.create(
            seed=BOB_SEED, transport=_loopback(hub, BOB_SEED), store=bob_store
        )
        try:
            await bob2.send(alice2.identity_hex, b"m4-after-restart")
            assert (await alice2.receive(timeout=5)).data == b"m4-after-restart"
            await alice2.send(bob2.identity_hex, b"m5-after-restart")
            assert (await bob2.receive(timeout=5)).data == b"m5-after-restart"

            # The scalar really was persisted (decrypted snapshot sessions):
            snap = json.loads(bob_store.load("self:device_snapshot").decode())
            restored = Session.import_state(snap["sessions"][alice2.identity_hex])
            assert restored._ratchet.dh_local_private is not None
        finally:
            await alice2.close()
            await bob2.close()

    async def test_scalar_never_persisted_to_unencrypted_store(self):
        """Leakage gate: a store that does not declare encryption must
        never receive the DH private scalar (or ML-KEM secret)."""
        _, alice, bob, alice_store, bob_store = await _pair(store_factory=_PlainDictStore)
        try:
            await alice.send(bob.identity_hex, b"m1")
            assert (await bob.receive(timeout=5)).data == b"m1"
            await bob.send(alice.identity_hex, b"m2")
            assert (await alice.receive(timeout=5)).data == b"m2"

            for store, peer in ((alice_store, bob.identity_hex), (bob_store, alice.identity_hex)):
                raw = store.data["self:device_snapshot"]
                assert b"dh_local_private" not in raw
                snap = json.loads(raw.decode())
                assert "dh_local_private" not in snap["sessions"][peer]
        finally:
            await alice.close()
            await bob.close()

    async def test_scalar_not_stored_in_plaintext_to_encrypted_store(self):
        """Even when persistence is allowed, the encrypted store's raw
        bytes must not contain the scalar (or field names) in plaintext."""
        _, alice, bob, _, bob_store = await _pair(store_factory=_EncryptingStore)
        try:
            await alice.send(bob.identity_hex, b"m1")
            assert (await bob.receive(timeout=5)).data == b"m1"
            raw = bob_store.raw("self:device_snapshot")
            assert b"dh_local_private" not in raw
            # ...but the decrypted snapshot sessions DO carry it (continuity gate).
            snap = json.loads(bob_store.load("self:device_snapshot").decode())
            assert "dh_local_private" in snap["sessions"][alice.identity_hex]
        finally:
            await alice.close()
            await bob.close()

    def test_default_export_excludes_dh_scalar_optin_includes_it(self):
        ed_a, x_a = derive_identity_keys(ALICE_SEED)
        ed_b, x_b = derive_identity_keys(BOB_SEED)
        spk = X25519KeyPair.generate()
        bundle = generate_peer_bundle(
            identity_ed=ed_b,
            identity_x25519=x_b,
            signed_prekey=spk,
            onetime_prekey=None,
            device_id_bytes=bytes(16),
            root_identity_key=ed_b.public_key,
        )
        session = Session()
        session.initiate_as_initiator(x_a, X25519KeyPair.generate(), bundle)
        session.encrypt(b"one")

        assert "dh_local_private" not in session.export_state()
        optin = session.export_state(include_private_dh=True)
        assert len(bytes.fromhex(optin["dh_local_private"])) == 32
        restored = Session.import_state(optin)
        assert restored._ratchet.dh_local_private is not None
        assert restored.encrypt(b"two")


class TestProtocolConformance:
    def test_adapters_satisfy_protocols(self):
        hub = LoopbackHub()
        transport = _loopback(hub, ALICE_SEED)
        assert isinstance(transport, protocols.Transport)
        assert isinstance(transport, protocols.BundleDirectory)
        assert isinstance(InMemorySessionStore(), protocols.SessionStore)
        assert InMemorySessionStore.is_encrypted is False

        ed = Ed25519KeyPair()
        assert callable(ed.sign)
        assert len(ed.public_key) == 32
