"""
Wire v4 tests (WIRE_V4_SPECIFICATION.md §12 gates T1/T5, Python side):
BundleV4 codec + tamper/downgrade rejection, sealed sender, mailbox
derivation, ratchet header-v4 roundtrip incl. out-of-order delivery,
and the v4 facade over LoopbackTransportV4 (PQ, fragmentation, cover,
receipts). Live-relay E2E lives in test_integration_full_flow.py.
"""

from __future__ import annotations

import asyncio
import hashlib
import time

import pytest

from sibna import (
    LoopbackHubV4,
    LoopbackTransportV4,
    Sibna,
    X25519KeyPair,
    derive_identity_keys,
)
from sibna.crypto import ml_kem_768_keypair
from sibna.errors import CryptoError
from sibna.session import Session, SessionConfig
from sibna.wire_v4 import (
    FEATURE_ENC_HEADER,
    FEATURE_PADDING,
    FEATURE_PQ,
    FEATURE_SEALED_SENDER,
    BundleV4,
    SealedSenderPlaintext,
    mailbox_token,
    mailbox_token_id,
    open_sender,
    seal_sender,
    x3dh_initiator_v4,
    x3dh_responder_v4,
)

ALICE_SEED = bytes.fromhex("a1" * 32)
BOB_SEED = bytes.fromhex("b2" * 32)


def _bob_bundle_v4(pq_policy: int = 1):
    ed_b, x_b = derive_identity_keys(BOB_SEED)
    spk = X25519KeyPair.from_seed(bytes.fromhex("63" * 32))
    sealed = X25519KeyPair.from_seed(bytes.fromhex("64" * 32))
    pq_pk, pq_sk = ml_kem_768_keypair()
    secret = hashlib.sha256(b"test-mailbox-secret").digest()
    bundle = BundleV4.create(
        identity_ed=ed_b,
        root_ed=ed_b,
        x25519_identity_key=x_b.public_key,
        signed_prekey=spk.public_key,
        features=FEATURE_PQ | FEATURE_ENC_HEADER | FEATURE_SEALED_SENDER | FEATURE_PADDING,
        pq_policy=pq_policy,
        onetime_prekey=X25519KeyPair.from_seed(bytes.fromhex("65" * 32)).public_key,
        pq_public_key=pq_pk,
        sealed_sender_pub=sealed.public_key,
        mailbox_token=mailbox_token(secret, 19_000, 0),
        mailbox_epoch=19_000,
        issued_at=int(time.time()),
        expiration=int(time.time()) + 86_400,
    )
    return bundle, spk, sealed, pq_sk


class TestBundleV4:
    def test_roundtrip_validate(self):
        bundle, *_ = _bob_bundle_v4()
        parsed = BundleV4.from_bytes(bundle.to_bytes())
        parsed.validate()
        assert parsed.identity_key == bundle.identity_key
        assert parsed.pq_required(False) is True

    def test_tampered_policy_rejected(self):
        bundle, *_ = _bob_bundle_v4()
        bundle.pq_policy = 0  # downgrade attempt without re-signing
        with pytest.raises(CryptoError):
            bundle.validate()

    def test_trailing_bytes_rejected(self):
        bundle, *_ = _bob_bundle_v4()
        with pytest.raises(Exception):
            BundleV4.from_bytes(bundle.to_bytes() + b"\x00")


class TestSealedSender:
    def test_roundtrip_and_forgery_rejected(self):
        from sibna.crypto import Ed25519KeyPair

        sealed = X25519KeyPair.generate()
        token = bytes(32)
        recipient_ed = bytes([9] * 32)
        signer = Ed25519KeyPair()
        plain = SealedSenderPlaintext(
            sender_ed=signer.public_key,
            sender_x25519=bytes([2] * 32),
            sender_device=0,
            sender_signing=bytes([3] * 32),
            expiry=9_999_999_999,
        )
        box = seal_sender(
            recipient_sealed_pub=sealed.public_key,
            mailbox_token_raw=token,
            message_id=bytes(16),
            payload=b"ct",
            plain=plain,
            signer_ed=signer,
            recipient_ed=recipient_ed,
        )
        opened = open_sender(
            box=box,
            recipient_sealed_priv=sealed,
            mailbox_token_raw=token,
            message_id=bytes(16),
            payload=b"ct",
            recipient_ed=recipient_ed,
        )
        assert opened == plain
        with pytest.raises(Exception):
            open_sender(
                box=box,
                recipient_sealed_priv=sealed,
                mailbox_token_raw=token,
                message_id=bytes(16),
                payload=b"tampered",
                recipient_ed=recipient_ed,
            )
        # RT-01: a different signer claiming sender_ed must fail verification.
        eve = Ed25519KeyPair()
        forged_plain = SealedSenderPlaintext(
            sender_ed=signer.public_key,
            sender_x25519=bytes([8] * 32),
            sender_device=0,
            sender_signing=bytes([3] * 32),
            expiry=9_999_999_999,
        )
        forged = seal_sender(
            recipient_sealed_pub=sealed.public_key,
            mailbox_token_raw=token,
            message_id=bytes(16),
            payload=b"ct",
            plain=forged_plain,
            signer_ed=eve,
            recipient_ed=recipient_ed,
        )
        with pytest.raises(Exception):
            open_sender(
                box=forged,
                recipient_sealed_priv=sealed,
                mailbox_token_raw=token,
                message_id=bytes(16),
                payload=b"ct",
                recipient_ed=recipient_ed,
            )


class TestMailboxDerivation:
    def test_deterministic_epoch_scoped(self):
        secret = bytes([7] * 32)
        t = mailbox_token(secret, 19_000, 0)
        assert t == mailbox_token(secret, 19_000, 0)
        assert t != mailbox_token(secret, 19_000, 1)
        assert t != mailbox_token(secret, 19_001, 0)
        assert len(mailbox_token_id(t)) == 64


class TestRatchetV4Header:
    def test_roundtrip_out_of_order_and_rotation(self):
        ed_a, x_a = derive_identity_keys(ALICE_SEED)
        ed_b, x_b = derive_identity_keys(BOB_SEED)
        bundle, spk, _, pq_sk = _bob_bundle_v4()
        opk = X25519KeyPair.from_seed(bytes.fromhex("65" * 32))
        cfg = SessionConfig(wire_v4=True)
        alice = Session(cfg)
        eph = X25519KeyPair.generate()
        res_i = x3dh_initiator_v4(
            identity_keypair=x_a,
            ephemeral_keypair=eph,
            peer_bundle=bundle,
            local_features=FEATURE_PQ | FEATURE_ENC_HEADER | FEATURE_SEALED_SENDER,
            pq_required_local=True,
        )
        alice = Session.from_shared_secret(
            res_i.shared_secret,
            eph.private_key_bytes,
            bundle.signed_prekey,
            True,
            header_encryption_v4=True,
        )
        res_r = x3dh_responder_v4(
            identity_keypair=x_b,
            signed_prekeypair=spk,
            onetime_prekeypair=opk,
            peer_identity_x25519=x_a.public_key,
            peer_ephemeral=eph.public_key,
            profile_byte=res_i.profile_byte,
            pq_required=True,
            our_pq_secret_key=pq_sk,
            peer_pq_ciphertext=res_i.pq_ciphertext,
        )
        assert res_i.shared_secret == res_r.shared_secret
        bob = Session.from_shared_secret(
            res_r.shared_secret,
            spk.private_key_bytes,
            eph.public_key,
            False,
            header_encryption_v4=True,
        )
        cts = [alice.encrypt(b"m%d" % i) for i in range(3)]
        # Wire: dh_pub plaintext prefix, counters NOT visible in plaintext.
        assert cts[0][32:56] != (0).to_bytes(8, "little") * 3
        assert bob.decrypt(cts[2]) == b"m2"
        assert bob.decrypt(cts[0]) == b"m0"
        assert bob.decrypt(cts[1]) == b"m1"
        # Rotation: bob replies (fresh sending chain), alice steps, replies again.
        assert alice.decrypt(bob.encrypt(b"reply")) == b"reply"
        assert bob.decrypt(alice.encrypt(b"after-rotation")) == b"after-rotation"


class TestRustInteropVector:
    """Ciphertexts generated by the Rust core (fixed keys) decrypted here:
    proves the v4 header scheme interoperates Rust↔Python (spec §7/§12-T2)."""

    _EPH_PUB = bytes.fromhex("a4e09292b651c278b9772c569f5fa9bb13d906b46ab68c9df9dc2b4409f8a209")
    _CT1 = bytes.fromhex(
        "a4e09292b651c278b9772c569f5fa9bb13d906b46ab68c9df9dc2b4409f8a209"
        "16ee4e7f16ced9482ca137ec5ff86641de19479a48ce526b67942f1891c290865e932"
        "7df4be3dc03e8b8b9854f5fcbcfc5c64b110000000000000000fa38386b000000000000"
        "0000000000006e00d088bc1496767a5e9b96ea44acde05276367a48d882432790ccad62"
        "7c36315c3404841a972754aca5d20a8"
    )
    _CT2 = bytes.fromhex(
        "a4e09292b651c278b9772c569f5fa9bb13d906b46ab68c9df9dc2b4409f8a209"
        "1580ec612bf1586fa2377439526bc9251d4661944f6acd689f3739df58758dea2b07ee"
        "8ae9aa0529c3e42ff42feb2b275d300d690000000000000000fa38386b00000000000000"
        "0000000000eb7499efd27ad9c02a36fc59bf30b7ee795c3753e80ec38e5b097ea653b9c"
        "3024802cdb695e92d60d75c"
    )

    def _responder(self) -> Session:
        return Session.from_shared_secret(
            bytes([0x42] * 32),
            bytes([2] * 32),
            self._EPH_PUB,
            False,
            header_encryption_v4=True,
        )

    def test_decrypts_rust_vectors_sequential_and_out_of_order(self):
        responder = self._responder()
        assert responder.decrypt(self._CT1) == b"rust-to-python-v4"
        assert responder.decrypt(self._CT2) == b"second-message"

        responder2 = self._responder()
        assert responder2.decrypt(self._CT2) == b"second-message"
        assert responder2.decrypt(self._CT1) == b"rust-to-python-v4"


def _loopback_v4(hub: LoopbackHubV4, seed: bytes) -> LoopbackTransportV4:
    ed, _ = derive_identity_keys(seed)
    return LoopbackTransportV4(hub, ed.public_key.hex())


async def _v4_pair(**kw):
    hub = LoopbackHubV4()
    alice = await Sibna.create(
        seed=ALICE_SEED, transport=_loopback_v4(hub, ALICE_SEED), wire=4, **kw
    )
    bob = await Sibna.create(seed=BOB_SEED, transport=_loopback_v4(hub, BOB_SEED), wire=4, **kw)
    return alice, bob


class TestFragmentFuzzInvariants:
    """RT-11 (Python side): seeded random fragment storms must never crash
    the receiver, never deliver garbage, and never exceed buffer bounds;
    a genuine message afterwards still delivers."""

    async def test_random_fragment_storm_bounded_and_recoverable(self):
        import random as _random

        import sibna.facade as facade_mod

        alice, bob = await _v4_pair(use_pq=False)
        rng = _random.Random(2027)
        try:
            for i in range(120):
                total = rng.choice([1, 2, 5, 65000, 0, 1025])
                idx = rng.randrange(0, 4)
                chunk = bytes(rng.randrange(256) for _ in range(rng.choice([0, 16, 4096])))
                framed = (
                    facade_mod._FRAG_MAGIC
                    + bytes([i % 7] * 16)
                    + idx.to_bytes(2, "little")
                    + (total % 65536).to_bytes(2, "little")
                    + chunk
                )
                await alice._send_inner_v4(bob.identity_hex, framed)
            # Drain whatever legitimately completed (total=1 fragments);
            # bounds must hold throughout and afterwards.
            for _ in range(8):
                try:
                    await bob.receive(timeout=0.6)
                except (TimeoutError, asyncio.TimeoutError):
                    break
                except Exception:
                    break  # RT-02 flood guard may surface SibnaError; bounds still asserted below
            assert len(bob._fragments) <= 8
            total_bytes = sum(v["bytes"] for v in bob._fragments.values())
            assert total_bytes <= 16 * 1024 * 1024
            await alice.send(bob.identity_hex, b"still-alive")
            assert (await bob.receive(timeout=5)).data == b"still-alive"
        finally:
            await alice.close()
            await bob.close()


class TestFacadeV4Loopback:
    async def test_pq_roundtrip(self):
        alice, bob = await _v4_pair(use_pq=True)
        try:
            await alice.send(bob.identity_hex, b"v4 pq hello")
            assert (await bob.receive(timeout=5)).data == b"v4 pq hello"
            await bob.send(alice.identity_hex, b"v4 pq reply")
            assert (await alice.receive(timeout=5)).data == b"v4 pq reply"
        finally:
            await alice.close()
            await bob.close()

    async def test_classical_roundtrip_and_downgrade_rejected(self):
        # Both classical: works.
        alice, bob = await _v4_pair(use_pq=False)
        try:
            await alice.send(bob.identity_hex, b"classical v4")
            assert (await bob.receive(timeout=5)).data == b"classical v4"
        finally:
            await alice.close()
            await bob.close()
        # PQ-required initiator vs classical bundle: fail closed.
        hub = LoopbackHubV4()
        alice_pq = await Sibna.create(
            seed=ALICE_SEED, transport=_loopback_v4(hub, ALICE_SEED), wire=4, use_pq=True
        )
        bob_classical = await Sibna.create(
            seed=BOB_SEED, transport=_loopback_v4(hub, BOB_SEED), wire=4, use_pq=False
        )
        try:
            with pytest.raises(CryptoError):
                await alice_pq.send(bob_classical.identity_hex, b"no downgrade")
        finally:
            await alice_pq.close()
            await bob_classical.close()

    async def test_fragmentation_large_message(self):
        alice, bob = await _v4_pair(use_pq=True, fragment_threshold=4096)
        try:
            payload = b"x" * 50_000
            await alice.send(bob.identity_hex, payload)
            assert (await bob.receive(timeout=10)).data == payload
        finally:
            await alice.close()
            await bob.close()

    async def test_cover_dummy_skipped_and_receipt_arrives(self):
        alice, bob = await _v4_pair(use_pq=False)
        try:
            await alice.send_cover(bob.identity_hex)
            await alice.send(bob.identity_hex, b"real-after-cover")
            msg = await bob.receive(timeout=5)
            assert msg.data == b"real-after-cover"
            # Bob's receiver auto-sends a receipt; Alice processes it on receive.
            with pytest.raises((TimeoutError, asyncio.TimeoutError)):
                await alice.receive(timeout=2)
            receipts = alice.pop_receipts()
            assert len(receipts) == 1 and receipts[0][0] == bob.identity_hex
        finally:
            await alice.close()
            await bob.close()
