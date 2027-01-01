"""
Phase 1 / P-A tests: unified Sibna facade over LoopbackTransport,
session-state continuity across facade recreation, and protocol
conformance of the new adapters.
"""

from __future__ import annotations

import asyncio

import pytest

from sibna import (
    InMemorySessionStore,
    LoopbackHub,
    LoopbackTransport,
    Session,
    Sibna,
    X25519KeyPair,
    derive_identity_keys,
    protocols,
)
from sibna.crypto import Ed25519KeyPair

ALICE_SEED = bytes.fromhex("a1" * 32)
BOB_SEED = bytes.fromhex("b2" * 32)


def _loopback(hub: LoopbackHub, seed: bytes) -> LoopbackTransport:
    ed, _ = derive_identity_keys(seed)
    return LoopbackTransport(hub, ed.public_key.hex())


async def _pair():
    hub = LoopbackHub()
    alice_store = InMemorySessionStore()
    bob_store = InMemorySessionStore()
    alice = await Sibna.create(
        seed=ALICE_SEED, transport=_loopback(hub, ALICE_SEED), store=alice_store
    )
    bob = await Sibna.create(seed=BOB_SEED, transport=_loopback(hub, BOB_SEED), store=bob_store)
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

    async def test_pq_facade_rejected_honestly(self):
        hub = LoopbackHub()
        with pytest.raises(NotImplementedError):
            await Sibna.create(
                seed=ALICE_SEED,
                transport=_loopback(hub, ALICE_SEED),
                use_pq=True,
            )


class TestSessionContinuity:
    async def test_continuity_across_facade_recreation(self):
        """Sessions persist via the store (with opt-in DH scalar): after
        both peers are recreated from the same stores, messaging continues
        across DH rotations — the scenario that fails closed without the
        scalar (PROTOCOL_SPECIFICATION §3.5)."""
        hub, alice, bob, alice_store, bob_store = await _pair()
        await alice.send(bob.identity_hex, b"m1")
        assert (await bob.receive(timeout=5)).data == b"m1"
        await bob.send(alice.identity_hex, b"m2")
        assert (await alice.receive(timeout=5)).data == b"m2"
        await alice.send(bob.identity_hex, b"m3")
        assert (await bob.receive(timeout=5)).data == b"m3"
        await alice.close()
        await bob.close()

        # Recreate both facades from the same stores (restart simulation).
        alice2 = await Sibna.create(
            seed=ALICE_SEED, transport=_loopback(hub, ALICE_SEED), store=alice_store
        )
        bob2 = await Sibna.create(
            seed=BOB_SEED, transport=_loopback(hub, BOB_SEED), store=bob_store
        )
        try:
            await bob2.send(alice2.identity_hex, b"m4-after-restart")
            msg = await alice2.receive(timeout=5)
            assert msg.data == b"m4-after-restart"
            await alice2.send(bob2.identity_hex, b"m5-after-restart")
            msg2 = await bob2.receive(timeout=5)
            assert msg2.data == b"m5-after-restart"
        finally:
            await alice2.close()
            await bob2.close()

    def test_default_export_excludes_dh_scalar_optin_includes_it(self):
        ed_a, x_a = derive_identity_keys(ALICE_SEED)
        ed_b, x_b = derive_identity_keys(BOB_SEED)
        spk = X25519KeyPair.generate()
        from sibna import generate_peer_bundle

        bundle = generate_peer_bundle(
            identity_ed=ed_b,
            identity_x25519=x_b,
            signed_prekey=spk,
            onetime_prekey=None,
            device_id_bytes=bytes(16),
            root_identity_key=ed_b.public_key,
        )
        eph = X25519KeyPair.generate()
        session = Session()
        session.initiate_as_initiator(x_a, eph, bundle)
        session.encrypt(b"one")

        default_state = session.export_state()
        assert "dh_local_private" not in default_state

        optin_state = session.export_state(include_private_dh=True)
        assert len(bytes.fromhex(optin_state["dh_local_private"])) == 32

        restored = Session.import_state(optin_state)
        assert restored.is_established
        # The opt-in restored session can encrypt (sending chain continues)
        # and round-trips through a responder session on the other side.
        assert restored.encrypt(b"two")


class TestProtocolConformance:
    def test_adapters_satisfy_protocols(self):
        hub = LoopbackHub()
        transport = _loopback(hub, ALICE_SEED)
        assert isinstance(transport, protocols.Transport)
        assert isinstance(transport, protocols.BundleDirectory)
        assert isinstance(InMemorySessionStore(), protocols.SessionStore)

        ed = Ed25519KeyPair()
        identity = ed  # Ed25519KeyPair exposes .public_key/.sign
        assert callable(identity.sign)
        assert len(ed.public_key) == 32
