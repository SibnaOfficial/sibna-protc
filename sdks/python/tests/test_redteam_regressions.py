"""
P-AB Security Remediation — regression tests for P_AB_RED_TEAM_REPORT.md.

These tests encode the SECURE expected behavior. On the vulnerable HEAD
(4b6ec41) they FAIL (that is the reproduction evidence); each fix commit
in P-AB turns its corresponding test green. Do not weaken assertions to
make them pass — fix the implementation instead.
"""

from __future__ import annotations

import asyncio
import copy
import json
import time

import pytest

from sibna import (
    InMemorySessionStore,
    LoopbackHubV4,
    LoopbackTransportV4,
    Sibna,
    derive_identity_keys,
)
from sibna.errors import SibnaError
from sibna.padding import PaddingMode, pad_message
from sibna.wire_v4 import (
    BundleV4,
    SealedSenderPlaintext,
    pad_to_bucket,
    seal_sender,
    v4_associated_data,
)

ALICE_SEED = bytes.fromhex("a1" * 32)
BOB_SEED = bytes.fromhex("b2" * 32)
EVE_SEED = bytes.fromhex("e5" * 32)


def _lb(hub: LoopbackHubV4, seed: bytes) -> LoopbackTransportV4:
    ed, _ = derive_identity_keys(seed)
    return LoopbackTransportV4(hub, ed.public_key.hex())


async def _pair(**kw):
    hub = LoopbackHubV4()
    a_store, b_store = InMemorySessionStore(), InMemorySessionStore()
    alice = await Sibna.create(
        seed=ALICE_SEED, transport=_lb(hub, ALICE_SEED), wire=4, store=a_store, **kw
    )
    bob = await Sibna.create(
        seed=BOB_SEED, transport=_lb(hub, BOB_SEED), wire=4, store=b_store, **kw
    )
    return hub, alice, bob, a_store, b_store


class TestRT01Impersonation:
    async def test_eve_cannot_impersonate_alice(self):
        hub = LoopbackHubV4()
        alice = await Sibna.create(
            seed=ALICE_SEED, transport=_lb(hub, ALICE_SEED), wire=4, use_pq=False
        )
        bob = await Sibna.create(seed=BOB_SEED, transport=_lb(hub, BOB_SEED), wire=4, use_pq=False)
        eve = await Sibna.create(seed=EVE_SEED, transport=_lb(hub, EVE_SEED), wire=4, use_pq=False)
        try:
            session = await eve._outbound_session_v4(bob.identity_hex)
            info = await eve._peer_info_v4(bob.identity_hex)
            profile = eve._profiles[bob.identity_hex]
            ad_forged = v4_associated_data(
                bytes.fromhex(alice.identity_hex), bytes.fromhex(bob.identity_hex), profile
            )
            from sibna.facade import _MSG_MAGIC

            framed = _MSG_MAGIC + b"\x00" + b"eve says hi, signed alice"
            ct = session.encrypt(
                pad_to_bucket(pad_message(framed, PaddingMode.Standard)), associated_data=ad_forged
            )
            await eve._save_session(bob.identity_hex, session)
            message_id = bytes([0xEE] * 16)
            token_raw = bytes.fromhex(info["mailbox_token"])
            sealed = seal_sender(
                recipient_sealed_pub=bytes.fromhex(info["sealed_sender_pub"]),
                mailbox_token_raw=token_raw,
                message_id=message_id,
                payload=ct,
                plain=SealedSenderPlaintext(
                    sender_ed=bytes.fromhex(alice.identity_hex),  # claimed victim
                    sender_x25519=eve._x.public_key,  # actual session key: eve's
                    sender_device=0,
                    sender_signing=bytes.fromhex(alice.identity_hex),
                    expiry=int(time.time()) + 3600,
                ),
                signer_ed=eve._ed,  # Eve cannot produce Alice's signature
                recipient_ed=bytes.fromhex(bob.identity_hex),
            )
            env = {
                "v": 4,
                "mailbox_token": token_raw.hex(),
                "message_id": message_id.hex(),
                "payload_hex": ct.hex(),
                "sealed_sender": sealed.to_json(),
                "rate_token": "00" * 32,
                "profile": profile,
                "ts": 0,
                "compressed": False,
            }
            await eve._transport.send_frame(json.dumps(env).encode())
            with pytest.raises((TimeoutError, asyncio.TimeoutError)):
                await bob.receive(timeout=2)
        finally:
            await alice.close()
            await bob.close()
            await eve.close()


class TestRT02MalformedFramesDropped:
    async def test_garbage_frame_does_not_crash_receive(self):
        hub, alice, bob, _, _ = await _pair(use_pq=False)
        try:
            await alice.send(bob.identity_hex, b"first")
            assert (await bob.receive(timeout=5)).data == b"first"
            # Inject a tampered frame RE-SEALED by the attacker (sealing is
            # unauthenticated encryption to the recipient's public key, so
            # anyone can produce a valid sealed box — RT-01's lesson), such
            # that only the ratchet decrypt fails.
            await alice.send(bob.identity_hex, b"victim-frame")
            q = bob._transport._queue
            frame = q.get_nowait()
            env = json.loads(frame)
            raw = bytearray(bytes.fromhex(env["payload_hex"]))
            raw[100] ^= 0xFF
            env["payload_hex"] = bytes(raw).hex()
            from sibna.wire_v4 import SealedSenderPlaintext as _SSP

            resealed = seal_sender(
                recipient_sealed_pub=bytes.fromhex(
                    alice._peer_info[bob.identity_hex]["sealed_sender_pub"]
                ),
                mailbox_token_raw=bytes.fromhex(env["mailbox_token"]),
                message_id=bytes.fromhex(env["message_id"]),
                payload=bytes(raw),
                plain=_SSP(
                    sender_ed=bytes.fromhex(alice.identity_hex),
                    sender_x25519=alice._x.public_key,
                    sender_device=0,
                    sender_signing=bytes.fromhex(alice.identity_hex),
                    expiry=int(time.time()) + 3600,
                ),
                signer_ed=alice._ed,
                recipient_ed=bytes.fromhex(bob.identity_hex),
            )
            env["sealed_sender"] = resealed.to_json()
            await q.put(json.dumps(env).encode())
            # Next genuine message must still be delivered (garbage dropped).
            await alice.send(bob.identity_hex, b"second-genuine")
            msg = await bob.receive(timeout=5)
            assert msg.data == b"second-genuine"
        finally:
            await alice.close()
            await bob.close()


class TestRT03Rollback:
    async def test_rollback_replay_detected(self):
        hub, alice, bob, _, b_store = await _pair(use_pq=False)
        q = bob._transport._queue
        try:
            await alice.send(bob.identity_hex, b"m1")
            f1 = q.get_nowait()
            await q.put(f1)
            assert (await bob.receive(timeout=5)).data == b"m1"
            snap = copy.deepcopy(b_store._data)  # backup after m1
            await alice.send(bob.identity_hex, b"m2")
            f2 = q.get_nowait()
            await q.put(f2)
            assert (await bob.receive(timeout=5)).data == b"m2"
            await bob.close()
            # Attacker restores the older backup (snapshot + seq roll back
            # together); the independent anchor still holds the newer seq,
            # so recreating the client must refuse the stale state.
            b_store._data = copy.deepcopy(snap)
            with pytest.raises(SibnaError):
                await Sibna.create(
                    seed=BOB_SEED,
                    transport=_lb(hub, BOB_SEED),
                    wire=4,
                    use_pq=False,
                    store=b_store,
                )
        finally:
            await alice.close()
            try:
                await bob.close()
            except Exception:
                pass


class TestRT04FragmentBounds:
    async def test_fragment_buffers_bounded(self):
        hub, alice, bob, _, _ = await _pair(use_pq=False)
        try:
            import sibna.facade as facade_mod

            for i in range(40):
                framed = (
                    facade_mod._FRAG_MAGIC
                    + bytes([i] * 16)
                    + (0).to_bytes(2, "little")
                    + (65000).to_bytes(2, "little")
                    + b"y" * 4096
                )
                await alice._send_inner_v4(bob.identity_hex, framed)
            with pytest.raises((TimeoutError, asyncio.TimeoutError)):
                await bob.receive(timeout=3)
            assert len(bob._fragments) <= 8, f"unbounded fragment sets: {len(bob._fragments)}"
        finally:
            await alice.close()
            await bob.close()


class TestRT05OpkNotRepublished:
    async def test_consumed_opk_not_republished_after_recreate(self):
        hub, alice, bob, _, b_store = await _pair(use_pq=False)
        try:
            # Peek the first claimable bundle without claiming (RT-05).
            opk_before = BundleV4.from_bytes(hub._bundles[bob.identity_hex][0]).onetime_prekey
            await alice.send(bob.identity_hex, b"consume")
            assert (await bob.receive(timeout=5)).data == b"consume"
            await bob.close()
            # Recreate bob: consumed OPK must not be republished.
            bob2 = await Sibna.create(
                seed=BOB_SEED, transport=_lb(hub, BOB_SEED), wire=4, use_pq=False, store=b_store
            )
            try:
                opk_after = BundleV4.from_bytes(hub._bundles[bob2.identity_hex][0]).onetime_prekey
                assert opk_after != opk_before
            finally:
                await bob2.close()
        finally:
            await alice.close()


class _FlakyAnchorTransport(LoopbackTransportV4):
    """Loopback transport with toggleable anchor failures (RT-03 outage tests)."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fail_fetch = False
        self.fail_push = False

    def anchor_fetch(self):
        if self.fail_fetch:
            raise RuntimeError("anchor fetch outage")
        return super().anchor_fetch()

    def anchor_push(
        self, expected_previous_sequence: int, new_sequence: int, digest_hex: str
    ) -> None:
        if self.fail_push:
            raise RuntimeError("anchor push outage")
        return super().anchor_push(expected_previous_sequence, new_sequence, digest_hex)


class TestRT03AnchorOutages:
    async def test_anchor_fetch_failure_refuses_existing_state(self):
        hub = LoopbackHubV4()
        alice = await Sibna.create(
            seed=ALICE_SEED, transport=_lb(hub, ALICE_SEED), wire=4, use_pq=False
        )
        bob_store = InMemorySessionStore()
        bob = await Sibna.create(
            seed=BOB_SEED,
            transport=_FlakyAnchorTransport(
                hub, bob_identity := derive_identity_keys(BOB_SEED)[0].public_key.hex()
            ),
            wire=4,
            use_pq=False,
            store=bob_store,
        )
        await alice.send(bob.identity_hex, b"m1")
        assert (await bob.receive(timeout=5)).data == b"m1"
        await bob.close()
        # Anchor unreachable at recreate with existing snapshot: fail closed.
        flaky = _FlakyAnchorTransport(hub, bob_identity)
        flaky.fail_fetch = True
        with pytest.raises(SibnaError):
            await Sibna.create(
                seed=BOB_SEED, transport=flaky, wire=4, use_pq=False, store=bob_store
            )
        await alice.close()

    async def test_anchor_push_failure_aborts_save(self):
        hub = LoopbackHubV4()
        alice = await Sibna.create(
            seed=ALICE_SEED, transport=_lb(hub, ALICE_SEED), wire=4, use_pq=False
        )
        bob_store = InMemorySessionStore()
        bob_t = _FlakyAnchorTransport(hub, derive_identity_keys(BOB_SEED)[0].public_key.hex())
        bob = await Sibna.create(
            seed=BOB_SEED, transport=bob_t, wire=4, use_pq=False, store=bob_store
        )
        try:
            await alice.send(bob.identity_hex, b"m1")
            assert (await bob.receive(timeout=5)).data == b"m1"
            # Outage during the next save: send must fail, not silently persist.
            bob_t.fail_push = True
            with pytest.raises(SibnaError):
                await bob.send(alice.identity_hex, b"must-not-be-durable")
            bob_t.fail_push = False
            await bob.send(alice.identity_hex, b"after-recovery")
            assert (await alice.receive(timeout=5)).data == b"after-recovery"
        finally:
            await alice.close()
            await bob.close()


class TestThreePartySnapshotRestore:
    async def test_two_sessions_survive_interleaved_saves_and_restart(self):
        """B4: Bob holds sessions with Alice AND Eve; saves interleaved in
        different orders; after close+restart BOTH sessions restore."""
        hub = LoopbackHubV4()
        a_store, b_store, e_store = (
            InMemorySessionStore(),
            InMemorySessionStore(),
            InMemorySessionStore(),
        )
        alice = await Sibna.create(
            seed=ALICE_SEED, transport=_lb(hub, ALICE_SEED), wire=4, use_pq=False, store=a_store
        )
        eve = await Sibna.create(
            seed=EVE_SEED, transport=_lb(hub, EVE_SEED), wire=4, use_pq=False, store=e_store
        )
        bob = await Sibna.create(
            seed=BOB_SEED, transport=_lb(hub, BOB_SEED), wire=4, use_pq=False, store=b_store
        )
        await alice.send(bob.identity_hex, b"a1")
        assert (await bob.receive(timeout=5)).data == b"a1"
        await eve.send(bob.identity_hex, b"e1")
        assert (await bob.receive(timeout=5)).data == b"e1"
        await bob.send(alice.identity_hex, b"reply-a")
        assert (await alice.receive(timeout=5)).data == b"reply-a"
        await bob.send(eve.identity_hex, b"reply-e")
        assert (await eve.receive(timeout=5)).data == b"reply-e"
        for c in (alice, eve, bob):
            await c.close()
        # Restart all three from the same stores.
        alice2 = await Sibna.create(
            seed=ALICE_SEED, transport=_lb(hub, ALICE_SEED), wire=4, use_pq=False, store=a_store
        )
        eve2 = await Sibna.create(
            seed=EVE_SEED, transport=_lb(hub, EVE_SEED), wire=4, use_pq=False, store=e_store
        )
        bob2 = await Sibna.create(
            seed=BOB_SEED, transport=_lb(hub, BOB_SEED), wire=4, use_pq=False, store=b_store
        )
        try:
            await alice2.send(bob2.identity_hex, b"a2-after-restart")
            assert (await bob2.receive(timeout=5)).data == b"a2-after-restart"
            await eve2.send(bob2.identity_hex, b"e2-after-restart")
            assert (await bob2.receive(timeout=5)).data == b"e2-after-restart"
            await bob2.send(alice2.identity_hex, b"bob-to-alice")
            assert (await alice2.receive(timeout=5)).data == b"bob-to-alice"
            await bob2.send(eve2.identity_hex, b"bob-to-eve")
            assert (await eve2.receive(timeout=5)).data == b"bob-to-eve"
        finally:
            await alice2.close()
            await eve2.close()
            await bob2.close()


class TestRT05CrashAndRollback:
    async def test_crash_after_consumption_no_republication(self):
        hub, alice, bob, _, b_store = await _pair(use_pq=False)
        consumed_opk = BundleV4.from_bytes(hub._bundles[bob.identity_hex][0]).onetime_prekey
        await alice.send(bob.identity_hex, b"consume")
        assert (await bob.receive(timeout=5)).data == b"consume"
        # Simulate crash: abandon bob WITHOUT close; recreate from same store.
        bob2 = await Sibna.create(
            seed=BOB_SEED, transport=_lb(hub, BOB_SEED), wire=4, use_pq=False, store=b_store
        )
        try:
            published = [
                BundleV4.from_bytes(b).onetime_prekey for b in hub._bundles[bob2.identity_hex]
            ]
            assert consumed_opk not in published
            await alice.send(bob2.identity_hex, b"after-crash")
            assert (await bob2.receive(timeout=5)).data == b"after-crash"
        finally:
            await alice.close()
            await bob2.close()
            try:
                await bob.close()
            except Exception:
                pass

    async def test_rollback_to_before_consumption_refused_at_startup(self):
        hub, alice, bob, _, b_store = await _pair(use_pq=False)
        pre_consumption = copy.deepcopy(b_store._data)  # backup before any consume
        await alice.send(bob.identity_hex, b"consume")
        assert (await bob.receive(timeout=5)).data == b"consume"
        await bob.close()
        # Restore pre-consumption backup: anchor has advanced -> refuse.
        b_store._data = copy.deepcopy(pre_consumption)
        with pytest.raises(SibnaError):
            await Sibna.create(
                seed=BOB_SEED, transport=_lb(hub, BOB_SEED), wire=4, use_pq=False, store=b_store
            )
        await alice.close()


class _SaveCrashStore(InMemorySessionStore):
    """Store that simulates a crash exactly at snapshot-write time."""

    def __init__(self) -> None:
        super().__init__()
        self.armed = False

    def save(self, key: str, value: bytes) -> None:
        if self.armed and key == "self:device_snapshot":
            raise RuntimeError("simulated crash during snapshot write")
        super().save(key, value)


class TestRT03AnchorCommitOrdering:
    async def test_crash_after_anchor_push_before_snapshot_write_refused_next_start(self):
        """Crash window: anchor advanced (push landed) but snapshot write
        died. Restoring the pre-crash backup must be REFUSED at startup
        (anchor seq > snapshot seq) — never silently accepted."""
        hub = LoopbackHubV4()
        alice = await Sibna.create(
            seed=ALICE_SEED, transport=_lb(hub, ALICE_SEED), wire=4, use_pq=False
        )
        b_store = _SaveCrashStore()
        bob = await Sibna.create(
            seed=BOB_SEED, transport=_lb(hub, BOB_SEED), wire=4, use_pq=False, store=b_store
        )
        await alice.send(bob.identity_hex, b"m1")
        assert (await bob.receive(timeout=5)).data == b"m1"
        backup = copy.deepcopy(b_store._data)  # consistent state after m1
        b_store.armed = True  # crash on next snapshot write (after anchor push)
        await alice.send(bob.identity_hex, b"m2")
        with pytest.raises(RuntimeError):
            await bob.receive(timeout=5)
        b_store.armed = False
        # Attacker restores the pre-m2 backup; anchor (hub-side) advanced.
        b_store._data = copy.deepcopy(backup)
        with pytest.raises(SibnaError):
            await Sibna.create(
                seed=BOB_SEED, transport=_lb(hub, BOB_SEED), wire=4, use_pq=False, store=b_store
            )
        await alice.close()
        try:
            await bob.close()
        except Exception:
            pass

    async def test_anchor_none_with_existing_snapshot_refused(self):
        """Anchor fetch returning None (no record) with saved state present
        must fail closed (B1), not degrade to local seq."""
        hub, alice, bob, _, b_store = await _pair(use_pq=False)
        await alice.send(bob.identity_hex, b"m1")
        assert (await bob.receive(timeout=5)).data == b"m1"
        await bob.close()

        class _NoneAnchorTransport(LoopbackTransportV4):
            def anchor_fetch(self):  # sync None (record missing)
                return None

        with pytest.raises(SibnaError):
            await Sibna.create(
                seed=BOB_SEED,
                transport=_NoneAnchorTransport(hub, bob.identity_hex),
                wire=4,
                use_pq=False,
                store=b_store,
            )
        await alice.close()


class TestRT05CrashSemantics:
    async def test_crash_after_mark_before_persist_then_recovery(self):
        """Crash injected at _persist (after in-memory OPK mark, before
        any durable commit): nothing was delivered durably, so restart
        re-establishes cleanly from the initiator's next message — and
        the OPK ends consumed exactly once, durably."""
        hub, alice, bob, _, b_store = await _pair(use_pq=False)
        # The OPK Alice will claim (first claimable bundle in the hub).
        claimed_opk = BundleV4.from_bytes(hub._bundles[bob.identity_hex][0]).onetime_prekey
        real_persist = bob._persist

        async def crashing_persist():
            raise RuntimeError("simulated crash before commit")

        try:
            await alice.send(bob.identity_hex, b"m1")
            bob._persist = crashing_persist  # type: ignore[method-assign]
            with pytest.raises(RuntimeError):
                await bob.receive(timeout=5)
        finally:
            bob._persist = real_persist  # type: ignore[method-assign]
        # Abandon bob1 (crash), recreate from same store.
        bob2 = await Sibna.create(
            seed=BOB_SEED, transport=_lb(hub, BOB_SEED), wire=4, use_pq=False, store=b_store
        )
        try:
            await alice.send(bob2.identity_hex, b"m2-after-crash")
            assert (await bob2.receive(timeout=5)).data == b"m2-after-crash"
            await bob2.close()
            before = len(hub._bundles[bob2.identity_hex])
            bob3 = await Sibna.create(
                seed=BOB_SEED, transport=_lb(hub, BOB_SEED), wire=4, use_pq=False, store=b_store
            )
            try:
                # Only bundles published by THIS create may be judged; the
                # hub list retains leftovers from earlier publishes.
                newly_published = [
                    BundleV4.from_bytes(b).onetime_prekey
                    for b in hub._bundles[bob3.identity_hex][before:]
                ]
                assert (
                    claimed_opk not in newly_published
                ), "consumed OPK republished after crash recovery"
            finally:
                await bob3.close()
        finally:
            await alice.close()
            try:
                await bob.close()
            except Exception:
                pass


class TestRateStockPrivacy:
    async def test_no_raw_rate_tokens_in_plain_store(self):
        from tests.test_facade import _PlainDictStore

        hub = LoopbackHubV4()
        alice = await Sibna.create(
            seed=ALICE_SEED, transport=_lb(hub, ALICE_SEED), wire=4, use_pq=False
        )
        b_store = _PlainDictStore()
        bob = await Sibna.create(
            seed=BOB_SEED, transport=_lb(hub, BOB_SEED), wire=4, use_pq=False, store=b_store
        )
        issued = set(bob._rate_stock)  # peek stockpile issued at create
        assert issued, "expected an issued rate stockpile at create"
        try:
            await alice.send(bob.identity_hex, b"m1")
            assert (await bob.receive(timeout=5)).data == b"m1"
            await bob.send(alice.identity_hex, b"m2")
            assert (await alice.receive(timeout=5)).data == b"m2"
            blob = b"\n".join(bytes(v) for v in b_store.data.values())
            for tok in issued:
                assert tok.encode() not in blob, "raw rate token persisted in plain store"
                assert bytes.fromhex(tok) not in blob
        finally:
            await alice.close()
            await bob.close()


class TestSuspicionConcurrency:
    async def test_concurrent_sends_same_peer_all_delivered(self):
        hub, alice, bob, _, _ = await _pair(use_pq=False)
        try:
            await asyncio.gather(
                *[alice.send(bob.identity_hex, f"m{i}".encode()) for i in range(20)]
            )
            got = set()
            for _ in range(20):
                got.add((await bob.receive(timeout=5)).data)
            assert got == {f"m{i}".encode() for i in range(20)}
        finally:
            await alice.close()
            await bob.close()

    async def test_concurrent_receives_no_loss_or_duplication(self):
        hub, alice, bob, _, _ = await _pair(use_pq=False)
        try:

            async def _recv():
                return (await bob.receive(timeout=10)).data

            tasks = [asyncio.create_task(_recv()), asyncio.create_task(_recv())]
            await asyncio.sleep(0.2)
            await alice.send(bob.identity_hex, b"one")
            await alice.send(bob.identity_hex, b"two")
            results = await asyncio.gather(*tasks)
            assert set(results) == {b"one", b"two"}
        finally:
            await alice.close()
            await bob.close()


class TestRT01BundleMismatch:
    async def test_signed_by_claimed_identity_but_wrong_x25519_rejected(self):
        """Even a CORRECT signature by Alice's key is rejected when the
        sealed X25519 key differs from Alice's published BundleV4
        x25519_identity_key (review point RT-01 trust anchor)."""
        hub, alice, bob, _, _ = await _pair(use_pq=False)
        eve = await Sibna.create(seed=EVE_SEED, transport=_lb(hub, EVE_SEED), wire=4, use_pq=False)
        try:
            session = await eve._outbound_session_v4(bob.identity_hex)
            info = await eve._peer_info_v4(bob.identity_hex)
            profile = eve._profiles[bob.identity_hex]
            ad_forged = v4_associated_data(
                bytes.fromhex(alice.identity_hex), bytes.fromhex(bob.identity_hex), profile
            )
            from sibna.facade import _MSG_MAGIC

            framed = _MSG_MAGIC + b"\x00" + b"valid sig, wrong x25519"
            ct = session.encrypt(
                pad_to_bucket(pad_message(framed, PaddingMode.Standard)),
                associated_data=ad_forged,
            )
            await eve._save_session(bob.identity_hex, session)
            message_id = bytes([0xEE] * 16)
            token_raw = bytes.fromhex(info["mailbox_token"])
            sealed = seal_sender(
                recipient_sealed_pub=bytes.fromhex(info["sealed_sender_pub"]),
                mailbox_token_raw=token_raw,
                message_id=message_id,
                payload=ct,
                plain=SealedSenderPlaintext(
                    sender_ed=bytes.fromhex(alice.identity_hex),
                    sender_x25519=eve._x.public_key,  # NOT Alice's published x25519
                    sender_device=0,
                    sender_signing=bytes.fromhex(alice.identity_hex),
                    expiry=int(time.time()) + 3600,
                ),
                signer_ed=alice._ed,  # signature itself is VALID for claimed identity
                recipient_ed=bytes.fromhex(bob.identity_hex),
            )
            env = {
                "v": 4,
                "mailbox_token": token_raw.hex(),
                "message_id": message_id.hex(),
                "payload_hex": ct.hex(),
                "sealed_sender": sealed.to_json(),
                "rate_token": "00" * 32,
                "profile": profile,
                "ts": 0,
                "compressed": False,
            }
            await eve._transport.send_frame(json.dumps(env).encode())
            with pytest.raises((TimeoutError, asyncio.TimeoutError)):
                await bob.receive(timeout=2)
        finally:
            await alice.close()
            await bob.close()
            await eve.close()


class TestRT03SeqTamper:
    async def test_edited_snapshot_seq_detected_by_signature(self):
        hub, alice, bob, _, b_store = await _pair(use_pq=False)
        try:
            await alice.send(bob.identity_hex, b"m1")
            assert (await bob.receive(timeout=5)).data == b"m1"
            await bob.close()
            snap = json.loads(b_store.load("self:device_snapshot").decode())
            snap["seq"] = 999999  # attacker bumps seq to bypass anchor lag check
            b_store.save("self:device_snapshot", json.dumps(snap).encode())
            with pytest.raises(SibnaError):
                await Sibna.create(
                    seed=BOB_SEED,
                    transport=_lb(hub, BOB_SEED),
                    wire=4,
                    use_pq=False,
                    store=b_store,
                )
        finally:
            await alice.close()


class TestRT03AnchorConcurrency:
    """Test that two independent clients cannot both commit different
    snapshots at the same anchor sequence (digest-bound CAS)."""

    async def test_two_clients_same_sequence_different_snapshots_only_one_wins(self):
        """Two independent Sibna instances for the SAME identity, running
        against the same hub, try to push the SAME sequence with different
        snapshots. The digest-bound CAS must accept exactly one and reject
        the other.

        We test the CAS logic directly at the anchor level to avoid the
        Sibna.create() anchor fetch that would advance expected_previous.
        """
        hub = LoopbackHubV4()
        identity_hex = derive_identity_keys(BOB_SEED)[0].public_key.hex()

        # Simulate two clients both trying to commit seq=1 with different digests
        # Client 1 pushes seq=1 with digest1
        transport1 = _lb(hub, BOB_SEED)
        transport1.anchor_push(0, 1, "a" * 64)  # digest1

        # Verify anchor is at seq=1 with digest1
        anchor = hub._anchors.get(identity_hex)
        assert anchor == (1, "a" * 64)

        # Client 2 tries to push seq=1 with DIFFERENT digest2
        transport2 = _lb(hub, BOB_SEED)
        with pytest.raises(RuntimeError, match="anchor conflict"):
            transport2.anchor_push(0, 1, "b" * 64)  # digest2 - should conflict

        # Anchor must still have client1's digest
        anchor = hub._anchors.get(identity_hex)
        assert anchor == (1, "a" * 64), "Anchor must retain first client's digest"

    async def test_direct_anchor_cas_rejects_conflicting_digest_at_same_sequence(self):
        """Direct test of the anchor CAS: pushing (seq=1, digest1) then
        (seq=1, digest2) must reject the second with 'anchor conflict'.
        This is the core RT-03 requirement: digest-bound CAS."""
        hub = LoopbackHubV4()
        identity_hex = derive_identity_keys(BOB_SEED)[0].public_key.hex()

        t1 = _lb(hub, BOB_SEED)
        t2 = _lb(hub, BOB_SEED)

        # First commit: seq=1, digest="1"*64
        t1.anchor_push(0, 1, "1" * 64)
        assert hub._anchors[identity_hex] == (1, "1" * 64)

        # Second commit: same seq=1, different digest="2"*64 - MUST FAIL
        with pytest.raises(RuntimeError, match="anchor conflict"):
            t2.anchor_push(0, 1, "2" * 64)

        # Anchor unchanged
        assert hub._anchors[identity_hex] == (1, "1" * 64)

        # Idempotent retry with SAME digest must succeed (no-op)
        t1.anchor_push(1, 1, "1" * 64)
        assert hub._anchors[identity_hex] == (1, "1" * 64)

        # Next valid commit: seq=2 with any digest
        t2.anchor_push(1, 2, "2" * 64)
        assert hub._anchors[identity_hex] == (2, "2" * 64)


class TestRT03AnchorDigestMismatch:
    """Test that a valid snapshot with wrong digest (vs anchor) is rejected."""

    async def test_snapshot_digest_mismatch_anchor_refused_at_load(self):
        """A correctly signed snapshot that doesn't match the server anchor's
        digest must be rejected at startup."""
        hub, alice, bob, _, b_store = await _pair(use_pq=False)
        try:
            await alice.send(bob.identity_hex, b"m1")
            assert (await bob.receive(timeout=5)).data == b"m1"
            await bob.close()

            # Attacker: modify snapshot content but keep valid signature
            # This simulates a rollback to a DIFFERENT state at the same sequence
            raw = b_store.load("self:device_snapshot")
            snap = json.loads(raw.decode())
            # Change session data (adds a fake session) but keep same seq
            snap["sessions"]["deadbeef"] = {"fake": "data"}
            # Re-sign with the correct key (attacker has the key in this threat model)
            # IMPORTANT: Must pop 'sig' first, like the real signing code does
            sig_hex = snap.pop("sig", None)
            payload = json.dumps(snap, sort_keys=True, separators=(",", ":")).encode("utf-8")
            from sibna import Ed25519KeyPair

            ed, _ = derive_identity_keys(BOB_SEED)
            snap["sig"] = ed.sign(payload).hex()
            b_store.save("self:device_snapshot", json.dumps(snap).encode())

            # Now the snapshot has a DIFFERENT digest than what's in the anchor
            # Load should fail with digest mismatch
            with pytest.raises(SibnaError, match="digest mismatch"):
                await Sibna.create(
                    seed=BOB_SEED,
                    transport=_lb(hub, BOB_SEED),
                    wire=4,
                    use_pq=False,
                    store=b_store,
                )
        finally:
            await alice.close()


class TestRT06PqFirstLossRecovery:
    async def test_pq_recovers_when_first_message_dropped(self):
        hub, alice, bob, _, _ = await _pair(use_pq=True)
        try:
            q = bob._transport._queue
            await alice.send(bob.identity_hex, b"first-lost")
            q.get_nowait()  # attacker/relay drops the kem_ct-carrying frame
            await alice.send(bob.identity_hex, b"second-survives")
            msg = await bob.receive(timeout=5)
            assert msg.data == b"second-survives"
        finally:
            await alice.close()
            await bob.close()

    async def test_pq_recovers_after_two_drops_and_duplicate_is_safe(self):
        """Idempotence: repeated loss of early messages still establishes
        once ANY kem_ct-carrying message arrives; a duplicate redelivery
        of the establishing message is dropped by replay protection
        without corrupting the session (next genuine message flows)."""
        hub, alice, bob, _, _ = await _pair(use_pq=True)
        q = bob._transport._queue
        try:
            await alice.send(bob.identity_hex, b"lost-1")
            q.get_nowait()
            await alice.send(bob.identity_hex, b"lost-2")
            q.get_nowait()
            await alice.send(bob.identity_hex, b"third-establishes")
            frame3 = q.get_nowait()
            await q.put(frame3)
            assert (await bob.receive(timeout=5)).data == b"third-establishes"
            # Duplicate redelivery of the establishing frame: dropped, no
            # duplicate delivery, session unharmed.
            await q.put(frame3)
            await alice.send(bob.identity_hex, b"fourth-genuine")
            msg = await bob.receive(timeout=5)
            assert msg.data == b"fourth-genuine"
        finally:
            await alice.close()
            await bob.close()
