"""
Sibna Python SDK — encrypted storage conformance tests.

Covers save/load roundtrip, manifest integrity, tamper rejection, and
rollback (sequence-number) protection.
"""

from __future__ import annotations

import os
import tempfile

import pytest

from sibna.errors import StorageError
from sibna.storage import SecureStorage


def _make_storage():
    return SecureStorage(os.urandom(32))


def test_storage_save_load_roundtrip():
    store = _make_storage()
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "store.bin")
        salt = store.save(path, {"sessions": {}, "groups": {}}, sequence_number=1)
        payload, salt2 = store.load(path)
        assert payload["version"] == 1
        assert payload["sequence_number"] == 1
        assert salt2 == salt


def test_storage_manifest_tamper_rejected():
    store = _make_storage()
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "store.bin")
        store.save(path, {"sessions": {}, "groups": {}}, sequence_number=1)
        # Corrupt the manifest MAC.
        with open(path + ".manifest", "r+") as f:
            import json

            m = json.load(f)
            m["manifest_mac"] = "00" * 32
            f.seek(0)
            json.dump(m, f)
            f.truncate()
        with pytest.raises(StorageError):
            store.load(path)


def test_storage_blob_tamper_rejected():
    store = _make_storage()
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "store.bin")
        store.save(path, {"sessions": {}, "groups": {}}, sequence_number=1)
        with open(path, "r+b") as f:
            f.seek(40)
            f.write(b"\xff")
        with pytest.raises(StorageError):
            store.load(path)


def test_storage_missing_counter_rejected():
    store = _make_storage()
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "store.bin")
        store.save(path, {"sessions": {}, "groups": {}}, sequence_number=1)
        # Deleting the (authenticated) counter must fail closed.
        os.remove(path + ".counter")
        with pytest.raises(StorageError):
            store.load(path)


def test_storage_tampered_counter_rejected():
    store = _make_storage()
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "store.bin")
        store.save(path, {"sessions": {}, "groups": {}}, sequence_number=1)
        # Flip a MAC byte in the v2 counter (seq || HMAC).
        with open(path + ".counter", "r+b") as f:
            f.seek(39)
            f.write(b"\xff" if f.read(1) != b"\xff" else b"\x00")
        with pytest.raises(StorageError):
            store.load(path)


def test_storage_crash_window_recovery():
    store = _make_storage()
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "store.bin")
        store.save(path, {"v": 5}, sequence_number=5)
        with open(path, "rb") as f:
            blob5 = f.read()
        with open(path + ".manifest", "rb") as f:
            manifest5 = f.read()
        store.save(path, {"v": 6}, sequence_number=6)
        with open(path, "rb") as f:
            blob6 = f.read()

        # Rollback direction: old blob (seq=5) under new manifest (seq=6).
        with open(path, "wb") as f:
            f.write(blob5)
        with pytest.raises(StorageError):
            store.load(path)

        # Crash-window direction: new blob (seq=6) under old manifest
        # (seq=5) simulates a crash between blob and manifest renames.
        # The authentic newer blob must be recovered, not bricked.
        with open(path, "wb") as f:
            f.write(blob6)
        with open(path + ".manifest", "wb") as f:
            f.write(manifest5)
        payload, _ = store.load(path)
        assert payload["sequence_number"] == 6


def test_storage_crash_between_manifest_and_counter_loads():
    # Crash after the manifest rename but before the counter rename:
    # blob+manifest are the new pair, counter is the old (validly MACed)
    # value. Load must accept, and the next save must work normally.
    store = _make_storage()
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "store.bin")
        store.save(path, {"v": 5}, sequence_number=5)
        with open(path + ".counter", "rb") as f:
            counter5 = f.read()
        store.save(path, {"v": 6}, sequence_number=6)

        with open(path + ".counter", "wb") as f:
            f.write(counter5)
        payload, _ = store.load(path)
        assert payload["sequence_number"] == 6

        store.save(path, {"v": 7}, sequence_number=7)
        payload, _ = store.load(path)
        assert payload["sequence_number"] == 7


class _FakeAnchor:
    """In-memory anchor double: records pushes, serves fetches."""

    def __init__(self, fail_fetch=False, fail_push=False):
        self.stored = {}
        self.pushes = []
        self.fail_fetch = fail_fetch
        self.fail_push = fail_push

    def push_anchor(self, device_id, sequence_number):
        if self.fail_push:
            raise RuntimeError("anchor unavailable")
        self.pushes.append((device_id, sequence_number))
        self.stored[device_id] = sequence_number

    def fetch_anchor(self, device_id):
        if self.fail_fetch:
            raise RuntimeError("anchor unavailable")
        return self.stored.get(device_id)


def test_storage_anchor_roundtrip():
    store = _make_storage()
    anchor = _FakeAnchor()
    dev = bytes([0x07] * 16)
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "store.bin")
        store.save(path, {"sessions": {}}, sequence_number=3, device_id=dev, anchor=anchor)
        assert anchor.pushes == [(int.from_bytes(dev[:8], "little"), 3)]
        payload, _ = store.load(path, anchor=anchor)
        assert payload["sequence_number"] == 3


def test_storage_anchor_fetch_failure_rejected():
    store = _make_storage()
    dev = bytes([0x07] * 16)
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "store.bin")
        store.save(path, {"sessions": {}}, sequence_number=1, device_id=dev)
        with pytest.raises(StorageError):
            store.load(path, anchor=_FakeAnchor(fail_fetch=True))


def test_storage_anchor_push_failure_aborts_save():
    store = _make_storage()
    dev = bytes([0x07] * 16)
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "store.bin")
        with pytest.raises(StorageError):
            store.save(
                path,
                {"sessions": {}},
                sequence_number=1,
                device_id=dev,
                anchor=_FakeAnchor(fail_push=True),
            )


def test_storage_anchor_push_failure_preserves_previous_store():
    store = _make_storage()
    dev = bytes([0x07] * 16)
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "store.bin")
        store.save(path, {"marker": 1}, sequence_number=1, device_id=dev)
        files = [path, path + ".manifest", path + ".counter"]
        snapshot = {p: open(p, "rb").read() for p in files}

        # Anchor push fails (e.g. server-side regression rejection): the
        # save must abort WITHOUT touching the committed local store.
        with pytest.raises(StorageError):
            store.save(
                path,
                {"marker": 2},
                sequence_number=2,
                device_id=dev,
                anchor=_FakeAnchor(fail_push=True),
            )

        for p, data in snapshot.items():
            with open(p, "rb") as f:
                assert f.read() == data, f"{p} must be untouched after failed anchor push"

        payload, _ = store.load(path)
        assert payload["sequence_number"] == 1
        assert payload["marker"] == 1


def test_storage_anchor_rollback_detected():
    store = _make_storage()
    anchor = _FakeAnchor()
    dev = bytes([0x07] * 16)
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "store.bin")
        store.save(path, {"sessions": {}}, sequence_number=1, device_id=dev, anchor=anchor)
        # Server anchor has since advanced to 9 (another device/session):
        # this local payload (seq=1) is a rollback relative to it.
        anchor.stored[int.from_bytes(dev[:8], "little")] = 9
        with pytest.raises(StorageError):
            store.load(path, anchor=anchor)


def test_storage_rollback_rejected():
    store = _make_storage()
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "store.bin")
        store.save(path, {"sessions": {}, "groups": {}}, sequence_number=1)
        # Tamper the manifest to claim a higher sequence number than the blob.
        import json

        with open(path + ".manifest", "r+") as f:
            m = json.load(f)
            m["sequence_number"] = 999
            f.seek(0)
            json.dump(m, f)
            f.truncate()
        with pytest.raises(StorageError):
            store.load(path)
