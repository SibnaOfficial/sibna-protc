"""
Sibna Protocol v3.0.2 — Encrypted storage with rollback protection.

Matches the Rust core (`core/src/storage.rs`, `core/src/crypto/padding.rs` for
the AEAD envelope).

File layout:

    {db_path}           — Argon2id-style encrypted payload (ChaCha20-Poly1305)
                          MAGIC(8) "SIBNA001" || SALT(32) || ENCRYPTED_PAYLOAD
    {db_path}.salt      — 32-byte salt (header: b"SIBNA_SALT_V1")
    {db_path}.manifest  — Rollback protection manifest

Manifest:

    struct StorageManifest {
        version:         u32,
        sequence_number: u64,
        blob_hash:       [u8; 32],   # SHA-256(encrypted blob)
        manifest_mac:    [u8; 32],   # HMAC-SHA256(version||seq||hash, key=enc_key)
    }

On load, the manifest HMAC is verified (constant-time) before the blob hash.
A mismatch indicates a rollback attempt or a pre-HMAC manifest; loading is
refused to avoid silent rollback. Sequence number is checked: payload
sequence_number must be >= manifest sequence_number.

Threat model: protects against an attacker who can write files but cannot
derive the encryption key. Not protected against full memory access.
"""

from __future__ import annotations

import os
import struct
import time
from typing import Any, Dict, Optional, Tuple

from . import constants as C
from .crypto import chacha20_poly1305_decrypt, chacha20_poly1305_encrypt, hmac_sha256, sha256
from .errors import StorageError, ValidationError

STORAGE_MAGIC = C.STORAGE_MAGIC  # b"SIBNA001"
STORAGE_AEAD_CONTEXT = C.STORAGE_AEAD_CONTEXT  # b"SibnaUnifiedStore_v1"
SALT_HEADER = C.SALT_HEADER  # b"SIBNA_SALT_V1"
STORAGE_FORMAT_VERSION = 1


def _derive_storage_key(password: bytes, salt: bytes) -> bytes:
    """Derive a 32-byte storage encryption key from password + salt.

    Audit F-07: the previous implementation was a single HKDF-SHA256 pass
    (~10^9 guesses/s offline) despite claiming Argon2id equivalence — the
    salt was decorative. Password-derived keys now use real Argon2id
    (memory-hard: 64 MiB, 3 iterations, parallelism 4) via argon2-cffi,
    and the function FAILS CLOSED with StorageError if argon2-cffi is
    unavailable instead of silently downgrading to a fast KDF.
    """
    if len(salt) != 32:
        raise ValidationError("salt must be 32 bytes")
    try:
        from argon2.low_level import Type, hash_secret_raw
    except ImportError as exc:  # pragma: no cover - dependency present in installs
        raise StorageError(
            "argon2-cffi is required for password-based storage keys "
            "(refusing to fall back to a fast KDF)"
        ) from exc
    return hash_secret_raw(
        password,
        salt,
        time_cost=3,
        memory_cost=65536,  # 64 MiB
        parallelism=4,
        hash_len=C.KEY_LENGTH,
        type=Type.ID,
    )


def _storage_subkeys(key: bytes) -> tuple[bytes, bytes]:
    """Derive separate AEAD and manifest-MAC subkeys (audit F-17).

    A single key must never serve both encryption and authentication of
    different structures. HKDF domain separation provides independence.
    """
    from .crypto import hkdf as _hkdf

    enc_key = _hkdf(key, salt=None, info=b"SibnaStorageEnc_v2", length=C.KEY_LENGTH)
    mac_key = _hkdf(key, salt=None, info=b"SibnaStorageMac_v2", length=C.KEY_LENGTH)
    return enc_key, mac_key


def hkdf_storage(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    from .crypto import hkdf as _hkdf

    return _hkdf(ikm, salt, info, length)


def _anchor_device_u64(device_id: bytes) -> int:
    return int.from_bytes(device_id[:8], "little")


def _anchor_call(fn, *args):
    import inspect

    result = fn(*args)
    if inspect.isawaitable(result):
        close = getattr(result, "close", None)
        if callable(close):
            close()
        raise StorageError(
            "async anchor clients are not supported by sync SecureStorage; "
            "fetch via the async client and compare explicitly"
        )
    return result


def _anchor_push(anchor, device_id: int, sequence_number: int) -> None:
    fn = getattr(anchor, "push_anchor", None) or getattr(anchor, "push_storage_anchor", None)
    if fn is None or not callable(fn):
        raise ValidationError("anchor must provide push_anchor(device_id, sequence_number)")
    try:
        _anchor_call(fn, device_id, sequence_number)
    except StorageError:
        raise
    except Exception as exc:
        raise StorageError("anchor push failed — save aborted (fail-safe)") from exc


def _anchor_fetch(anchor, device_id: int):
    fn = getattr(anchor, "fetch_anchor", None) or getattr(anchor, "fetch_storage_anchor", None)
    if fn is None or not callable(fn):
        raise ValidationError("anchor must provide fetch_anchor(device_id)")
    try:
        return _anchor_call(fn, device_id)
    except StorageError:
        raise
    except Exception as exc:
        raise StorageError("anchor fetch failed — refusing to load (fail-closed)") from exc


class SecureStorage:
    """Encrypted, rollback-protected storage for protocol state."""

    def __init__(self, encryption_key: bytes):
        if len(encryption_key) != C.KEY_LENGTH:
            raise ValidationError("encryption_key must be 32 bytes")
        self._enc_key = encryption_key

    # ── Save ─────────────────────────────────────────────────────────

    def save(
        self,
        path: str,
        payload: Dict[str, Any],
        salt: Optional[bytes] = None,
        sequence_number: Optional[int] = None,
        device_id: Optional[bytes] = None,
        anchor: Any = None,
    ) -> bytes:
        """Serialize, encrypt, and atomically write the payload.

        Returns the salt used (caller must persist it alongside the file).

        ``sequence_number`` is REQUIRED (audit F-06): it is the only
        rollback signal inside the blob/manifest pair, and defaulting it
        to 0 made the monotonicity check vacuous. Callers must maintain
        a strictly increasing counter per storage file.

        ``anchor`` (optional): an object with
        ``push_anchor(device_id_u64, sequence_number)`` (e.g. a
        `SibnaClient`, whose `push_storage_anchor` is used). When given,
        all three files are staged as temp files first, the sequence is
        pushed to the external anchor, and only then are the renames
        committed — a push failure aborts the save with the previously
        committed store fully intact (fail-safe).
        `device_id` (16 bytes) is then required to key the anchor.
        """
        if sequence_number is None:
            raise ValidationError("sequence_number is required for rollback-protected storage")
        if salt is None:
            salt = os.urandom(32)
        elif len(salt) != 32:
            raise ValidationError("salt must be 32 bytes")

        import json

        payload["version"] = STORAGE_FORMAT_VERSION
        payload["last_save"] = int(time.time())
        payload["sequence_number"] = sequence_number
        if device_id is not None:
            if len(device_id) != 16:
                raise ValidationError("device_id must be 16 bytes")
            payload["device_id"] = device_id.hex()

        plaintext = json.dumps(payload, sort_keys=True).encode()
        enc_key, mac_key = _storage_subkeys(self._enc_key)
        # The salt is authenticated as AEAD associated data (audit F-17):
        # tampering with the stored salt makes decryption fail.
        encrypted = chacha20_poly1305_encrypt(enc_key, plaintext, STORAGE_AEAD_CONTEXT + salt)

        # Stage all three files as temps first (no renames yet): if the
        # anchor push below fails, the previously committed store stays
        # fully intact. MAGIC || SALT || encrypted:
        blob = STORAGE_MAGIC + salt + encrypted
        tmp_path = path + ".tmp"
        with open(tmp_path, "wb") as f:
            f.write(blob)
            f.flush()
            os.fsync(f.fileno())

        # Manifest (MAC key is a dedicated subkey, never the AEAD key)
        blob_hash = sha256(encrypted)
        seq = sequence_number
        mac_input = struct.pack("<I", STORAGE_FORMAT_VERSION) + struct.pack("<Q", seq) + blob_hash
        manifest_mac = hmac_sha256(mac_key, mac_input)
        manifest = {
            "version": STORAGE_FORMAT_VERSION,
            "sequence_number": seq,
            "blob_hash": blob_hash.hex(),
            "manifest_mac": manifest_mac.hex(),
        }
        import json as _json

        manifest_path = path + ".manifest"
        tmp_manifest = manifest_path + ".tmp"
        with open(tmp_manifest, "w") as f:
            _json.dump(manifest, f, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())

        # Anchor the monotonic sequence counter OUTSIDE the blob/manifest pair
        # (audit: old (blob, manifest) snapshots can both verify internally, so
        #  freshness must be anchored where an attacker cannot replay it).
        counter_path = path + ".counter"
        tmp_counter = counter_path + ".tmp"
        # Counter v2: seq(8 LE) || HMAC-SHA256(mac_key,
        #   b"SibnaStorageCounter_v1" || seq LE). The MAC binds the counter
        # to the storage key: an attacker with filesystem write access can
        # neither delete-and-rewind nor forge it (missing/malformed/wrong
        # MAC all refuse the load — fail closed).
        counter_mac = hmac_sha256(mac_key, b"SibnaStorageCounter_v1" + struct.pack("<Q", seq))
        try:
            with open(tmp_counter, "wb") as f:
                f.write(struct.pack("<Q", seq) + counter_mac)
                f.flush()
                os.fsync(f.fileno())
        except OSError as exc:
            raise StorageError("Failed to persist storage sequence anchor") from exc

        # External anchor push BEFORE committing any rename: if it fails,
        # clean up the staged temps and abort with the previous store
        # fully intact (a half-committed save must never happen). A
        # successful push followed by a crash before the renames leaves
        # the anchor ahead of the local files — anchor-aware loads then
        # fail closed, which is the secure direction.
        if anchor is not None:
            if device_id is None:
                raise ValidationError("device_id is required when a storage anchor is configured")
            try:
                _anchor_push(anchor, _anchor_device_u64(device_id), seq)
            except Exception:
                for tmp in (tmp_path, tmp_manifest, tmp_counter):
                    try:
                        os.remove(tmp)
                    except OSError:
                        pass
                raise

        # Commit: blob, manifest, counter (in crash-safe order; the load
        # path recovers a crash between the blob and manifest renames).
        os.replace(tmp_path, path)
        os.replace(tmp_manifest, manifest_path)
        os.replace(tmp_counter, counter_path)
        try:
            dir_fd = os.open(os.path.dirname(os.path.abspath(path)) or ".", os.O_RDONLY)
            os.fsync(dir_fd)
            os.close(dir_fd)
        except OSError:
            pass

        return salt

    # ── Load ─────────────────────────────────────────────────────────

    def load(
        self,
        path: str,
        expected_device_id: Optional[bytes] = None,
        anchor: Any = None,
    ) -> Tuple[Dict[str, Any], bytes]:
        """Load, verify, and decrypt the payload.

        Returns ``(payload_dict, salt)``. Raises StorageError on any
        integrity/rollback failure.

        Residual rollback limitation (documented honestly):
        an attacker who snapshots the ENTIRE (blob, manifest, counter)
        triple can replay an older triple — all verify. Full protection
        requires anchoring the sequence number outside the file triple
        (the server storage anchor via the relay client, an OS keychain,
        or a hardware monotonic counter). What we DO guarantee: mixing
        halves, tampering, deleting/rewinding/forging the (now
        HMAC-authenticated, mandatory) counter, and sequence regressions
        inside a pair are all detected; a crash between the blob and
        manifest renames is recovered instead of bricking the store.
        """
        import json as _json

        manifest_path = path + ".manifest"
        if not os.path.exists(manifest_path):
            raise StorageError(
                "Storage manifest missing — refusing to load (possible rollback attack)"
            )

        try:
            with open(manifest_path, "r") as f:
                manifest = _json.load(f)
            manifest_version = manifest["version"]
            manifest_seq = manifest["sequence_number"]
            manifest_blob_hash = bytes.fromhex(manifest["blob_hash"])
            manifest_mac = bytes.fromhex(manifest["manifest_mac"])
        except (KeyError, ValueError, TypeError) as exc:
            raise StorageError("Storage manifest is malformed") from exc

        enc_key, mac_key = _storage_subkeys(self._enc_key)

        # Verify manifest HMAC (constant-time) before touching the blob.
        mac_input = (
            struct.pack("<I", manifest_version)
            + struct.pack("<Q", manifest_seq)
            + manifest_blob_hash
        )
        expected_mac = hmac_sha256(mac_key, mac_input)
        if not _constant_time_bytes_eq(manifest_mac, expected_mac):
            raise StorageError("Manifest HMAC verification failed — possible rollback attack")

        # Read blob with a hard size cap (audit F-13/F-17).
        max_blob = 64 * 1024 * 1024
        size = os.path.getsize(path) if os.path.exists(path) else -1
        if size < 0:
            raise StorageError("Storage blob missing")
        if size > max_blob:
            raise StorageError("Storage blob too large")
        with open(path, "rb") as f:
            data = f.read(max_blob + 1)
        if len(data) < 8 + 32:
            raise StorageError("Storage blob too short")
        magic = data[:8]
        if magic != STORAGE_MAGIC:
            raise StorageError("Storage magic mismatch")
        salt = data[8:40]
        encrypted = data[40:]

        # Verify blob hash matches manifest. A mismatch is not immediately
        # fatal: it also occurs when a crash interrupted save() after the
        # blob replace but before the manifest replace. Resolved below,
        # after decryption, via the authenticated payload sequence.
        actual_hash = sha256(encrypted)
        blob_hash_mismatch = actual_hash != manifest_blob_hash

        # Decrypt (salt authenticated via AEAD associated data)
        try:
            plaintext = chacha20_poly1305_decrypt(enc_key, encrypted, STORAGE_AEAD_CONTEXT + salt)
            payload = _json.loads(plaintext.decode())
        except Exception as exc:
            raise StorageError("Storage decryption failed") from exc

        # Format version must match exactly (audit F-17)
        if payload.get("version") != STORAGE_FORMAT_VERSION:
            raise StorageError("Storage format version mismatch")

        # Optional device binding: reject cross-device transplants
        if expected_device_id is not None:
            if len(expected_device_id) != 16:
                raise ValidationError("expected_device_id must be 16 bytes")
            if payload.get("device_id") != expected_device_id.hex():
                raise StorageError("Storage device_id mismatch")

        # Rollback protection: sequence_number must not go backwards and
        # must be present (mandatory since audit F-06 fix).
        if "sequence_number" not in payload:
            raise StorageError("Storage payload missing sequence_number")
        if payload["sequence_number"] < manifest_seq:
            raise StorageError("Rollback detected: sequence_number went backwards")

        if blob_hash_mismatch:
            # Crash-window recovery: the blob is authentic (AEAD verified
            # above) and NEWER than the manifest, so the manifest is the
            # stale half. Accept; the next save regenerates a consistent
            # manifest. Equal sequence with a wrong hash is tampering.
            if payload["sequence_number"] == manifest_seq:
                raise StorageError("Blob hash mismatch — blob tampered")

        # Authenticated monotonic counter (mandatory, fail closed): a
        # missing, malformed, or wrongly-MACed counter refuses the load.
        # This closes delete-the-counter and rewind-the-counter attacks
        # that a plaintext counter allowed.
        counter_path = path + ".counter"
        try:
            with open(counter_path, "rb") as f:
                raw = f.read()
        except OSError as exc:
            raise StorageError("Storage counter missing/unreadable — refusing to load") from exc
        if len(raw) != 40:
            raise StorageError("Storage counter has invalid format — refusing to load")
        counter = struct.unpack("<Q", raw[:8])[0]
        expected_counter_mac = hmac_sha256(
            mac_key, b"SibnaStorageCounter_v1" + struct.pack("<Q", counter)
        )
        if not _constant_time_bytes_eq(raw[8:40], expected_counter_mac):
            raise StorageError("Storage counter HMAC verification failed — possible rollback")
        if payload["sequence_number"] < counter:
            raise StorageError(
                "Rollback detected: sequence did not advance beyond anchored counter"
            )

        # External anchor (fail closed when configured): fetch errors
        # refuse the load; a payload behind the anchored sequence is a
        # rollback. The anchor is duck-typed (push_anchor/fetch_anchor or
        # the SibnaClient push_storage_anchor/fetch_storage_anchor names);
        # async clients must be queried by the caller explicitly.
        if anchor is not None:
            dev_bytes: Optional[bytes] = expected_device_id
            if dev_bytes is None and payload.get("device_id"):
                try:
                    dev_bytes = bytes.fromhex(payload["device_id"])
                except (ValueError, TypeError):
                    dev_bytes = None
            if dev_bytes is None or len(dev_bytes) < 8:
                raise StorageError(
                    "cannot determine device_id for anchor verification — refusing to load"
                )
            fetched = _anchor_fetch(anchor, _anchor_device_u64(dev_bytes))
            if fetched is not None and payload["sequence_number"] < fetched:
                raise StorageError("Rollback detected: sequence behind server anchor")

        return payload, salt


def _constant_time_bytes_eq(a: bytes, b: bytes) -> bool:
    import hmac

    return hmac.compare_digest(a, b)


__all__ = [
    "SecureStorage",
    "STORAGE_FORMAT_VERSION",
    "_derive_storage_key",
]
