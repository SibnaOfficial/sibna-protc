"""
Rust<->Python group messaging interoperability tests.

Two layers:

1. Committed static vectors (`tests/group_interop_vectors.json` at the repo
   root): distribution + message bytes generated once by each implementation
   with fixed (TEST-ONLY) key material. Both implementations must parse the
   other side's bytes byte-for-byte (roundtrip identity), verify the
   signatures, and decrypt after refreshing the signed timestamps (freshness
   windows correctly reject year-old vectors; the refresh+re-sign step keeps
   the full process/decrypt path exercised).

2. Runtime fixture exchange (marked `interop`, driven by run_interop.sh /
   run_interop.ps1): Python generates fresh fixtures, Rust installs and
   decrypts them and writes its own fixtures back, Python decrypts those.

Regenerate the static vectors with:
    UPDATE_VECTORS=1 python -m pytest tests/test_group_interop.py -k generate_python_vector -m "not interop" -v
    UPDATE_VECTORS=1 cargo test -p sibna-tests --test group_interop_tests generate_rust_vector -- --ignored --nocapture
"""

from __future__ import annotations

import json
import os
import tempfile
import time
from pathlib import Path

import pytest

from sibna import Ed25519KeyPair, GroupSession, SenderKey, SenderKeyMessage
from sibna.crypto import X25519KeyPair
from sibna.group import GroupMessage

REPO_ROOT = Path(__file__).resolve().parents[3]
VECTORS_PATH = REPO_ROOT / "tests" / "group_interop_vectors.json"

# Deterministic TEST-ONLY key material shared with the Rust vectors.
GROUP_ID = bytes([0x11] * 32)
SENDER_ED_SEED = bytes([0x22] * 32)
RECIPIENT_X_SEED = bytes([0x44] * 32)
CHAIN_KEY = bytes([0x55] * 32)
PLAINTEXT = b"group interop vector"


def _load_vectors() -> dict:
    with open(VECTORS_PATH, encoding="utf-8") as f:
        return json.load(f)


def _fresh_sender_session() -> tuple[GroupSession, Ed25519KeyPair]:
    sender = Ed25519KeyPair.from_seed(SENDER_ED_SEED)
    session = GroupSession(GROUP_ID)
    session._sender_key = SenderKey(
        chain_key=CHAIN_KEY,
        message_number=0,
        key_id=1,
        expiration=time.time() + 7 * 86400,
    )
    return session, sender


def _verify_section(section: dict, label: str) -> None:
    dist_bytes = bytes.fromhex(section["distribution_bytes"])
    msg_bytes = bytes.fromhex(section["message_bytes"])
    sender_pub = bytes.fromhex(section["sender_ed25519_pub"])
    plaintext = bytes.fromhex(section["plaintext_hex"])

    sender_ed = Ed25519KeyPair.from_seed(SENDER_ED_SEED)
    assert sender_ed.public_key == sender_pub, f"{label}: sender pub mismatch"

    # --- Distribution: byte-identical parse + signature over original bytes.
    dist = SenderKeyMessage.from_bytes(dist_bytes)
    assert dist.to_bytes() == dist_bytes, f"{label}: distribution roundtrip mismatch"
    assert dist.verify_signature(), f"{label}: distribution signature invalid"

    # --- Message: byte-identical parse + signature over original bytes.
    msg = GroupMessage.from_bytes(msg_bytes)
    assert msg.to_bytes() == msg_bytes, f"{label}: message roundtrip mismatch"
    assert Ed25519KeyPair.verify_with_key(
        sender_pub, msg.signable_bytes(), msg.sender_signature
    ), f"{label}: message signature invalid"

    # Freshness windows reject year-old committed vectors by design, so
    # refresh the signed timestamps (re-signing with the test seed) and
    # then exercise the real install + decrypt path.
    now = int(time.time())
    dist.timestamp = float(now)
    dist.sign(sender_ed)
    msg.timestamp = now
    msg.sender_signature = sender_ed.sign(msg.signable_bytes())

    recipient_x = X25519KeyPair.from_seed(RECIPIENT_X_SEED)
    receiver = GroupSession(GROUP_ID)
    receiver.process_key_distribution(dist, recipient_x, expected_sender=sender_pub)
    assert receiver.decrypt(msg, sender_pub) == plaintext, f"{label}: plaintext mismatch"


def test_python_generated_vector_verifies():
    vectors = _load_vectors()["vectors"]
    _verify_section(vectors["python_generated"], "python_generated")


def test_rust_generated_vector_verifies():
    vectors = _load_vectors()["vectors"]
    _verify_section(vectors["rust_generated"], "rust_generated")


def _generate_section() -> dict:
    session, sender = _fresh_sender_session()
    recipient_x = X25519KeyPair.from_seed(RECIPIENT_X_SEED)
    dists = session.get_key_distribution_message(sender, [recipient_x.public_key])
    msg = session.encrypt(PLAINTEXT, signing_identity=sender)
    return {
        "group_id": GROUP_ID.hex(),
        "sender_ed25519_pub": sender.public_key.hex(),
        "sender_ed25519_seed": SENDER_ED_SEED.hex(),
        "recipient_x25519_pub": recipient_x.public_key.hex(),
        "recipient_x25519_seed": RECIPIENT_X_SEED.hex(),
        "chain_key": CHAIN_KEY.hex(),
        "distribution_bytes": dists[0].to_bytes().hex(),
        "message_bytes": msg.to_bytes().hex(),
        "plaintext_hex": PLAINTEXT.hex(),
    }


def test_generate_python_vector():
    """Regeneration helper: UPDATE_VECTORS=1 pytest -k generate_python_vector"""
    if not os.environ.get("UPDATE_VECTORS"):
        pytest.skip("set UPDATE_VECTORS=1 to regenerate committed vectors")
    data = {"version": "3.0.2", "vectors": {}}
    if VECTORS_PATH.exists():
        with open(VECTORS_PATH, encoding="utf-8") as f:
            data = json.load(f)
    if not isinstance(data.get("vectors"), dict):
        data["vectors"] = {}
    data["vectors"]["python_generated"] = _generate_section()
    data["description"] = "Group interop test vectors (Rust<->Python); TEST-ONLY key material"
    with open(VECTORS_PATH, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, sort_keys=True)
        f.write("\n")


# ── Runtime fixture exchange (driven by run_interop.sh / .ps1) ──────────────


def _fixture_path(name: str) -> Path:
    return Path(tempfile.gettempdir()) / name


@pytest.mark.interop
def test_python_generates_fixtures_for_rust():
    session, sender = _fresh_sender_session()
    recipient_x = X25519KeyPair.from_seed(RECIPIENT_X_SEED)
    dists = session.get_key_distribution_message(sender, [recipient_x.public_key])
    msg = session.encrypt(PLAINTEXT, signing_identity=sender)
    fixture = {
        "distribution_bytes": dists[0].to_bytes().hex(),
        "message_bytes": msg.to_bytes().hex(),
        "sender_pub": sender.public_key.hex(),
        "recipient_x_seed": RECIPIENT_X_SEED.hex(),
        "plaintext_hex": PLAINTEXT.hex(),
    }
    with open(_fixture_path("sibna_py_group.json"), "w") as f:
        json.dump(fixture, f)


@pytest.mark.interop
def test_python_decrypts_rust_group_fixtures():
    with open(_fixture_path("sibna_rust_group.json")) as f:
        fixture = json.load(f)
    dist = SenderKeyMessage.from_bytes(bytes.fromhex(fixture["distribution_bytes"]))
    msg = GroupMessage.from_bytes(bytes.fromhex(fixture["message_bytes"]))
    sender_pub = bytes.fromhex(fixture["sender_pub"])
    recipient_x = X25519KeyPair.from_seed(bytes.fromhex(fixture["recipient_x_seed"]))

    receiver = GroupSession(GROUP_ID)
    receiver.process_key_distribution(dist, recipient_x, expected_sender=sender_pub)
    assert receiver.decrypt(msg, sender_pub) == bytes.fromhex(fixture["plaintext_hex"])
