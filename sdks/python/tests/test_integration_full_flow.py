"""
Sibna Protocol v3.0.2 — Full end-to-end integration tests.

These tests prove real cross-component interoperability between the Python SDK
and the Rust reference implementation, running against a live relay server.

Test scenarios:
1. test_full_flow_http_alice_to_bob
   - Alice registers, authenticates (JWT), uploads prekeys
   - Bob registers, authenticates (JWT), uploads prekeys
   - Alice fetches Bob's prekeys, performs X3DH, encrypts a message
   - Alice sends the sealed envelope via HTTP POST /v1/messages/send
   - Bob fetches his inbox via HTTP GET /v1/messages/inbox
   - Bob verifies the envelope signature and sender_id
   - Bob decrypts the message with his Double Ratchet session

2. test_offline_message_delivery
   - Charlie sends a message to Bob while Bob is not polling inbox
   - Bob fetches his inbox later and finds the stored message
   - Message signature and sender_id are verified

3. test_replay_rejection
   - Alice sends the same message twice (same message_id)
   - Server deduplicates; Bob's inbox contains only one copy

4. test_out_of_order_ratchet_messages
   - Alice sends messages 1, 2, 3 to Bob
   - Bob decrypts message 3 first (out of order)
   - Bob then decrypts messages 1 and 2 from skipped-key cache

5. test_session_persistence_across_restart
   - Alice establishes session, exports state
   - New session object imports state, sends message
   - Bob decrypts successfully

6. test_websocket_python_to_python
   - Alice and Bob both connect via WebSocket with JWT
   - Alice sends a sealed envelope via WebSocket
   - Bob receives it in real-time, verifies signature, decrypts

The server binary must be built first:
    cd /path/to/sibna-protc
    cargo build -p sibna-server --bin sibna-server
    SIBNA_JWT_SECRET=test-secret-0123456789abcdef0123456789 ./target/debug/sibna-server
"""

from __future__ import annotations

import asyncio
import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from sibna import (
    Identity,
    SibnaClient,
    Session,
    X25519KeyPair,
    Ed25519KeyPair,
    PreKeyBundle,
    DoubleRatchet,
    derive_identity_keys,
    generate_peer_bundle,
)
from sibna.x3dh import prekey_bundle_to_bytes, prekey_bundle_from_bytes, x3dh_initiator
from sibna.crypto import ml_kem_768_keypair
from sibna.envelope import make_signed_envelope, verify_signed_envelope
from sibna.errors import AuthError, NetworkError

JWT_SECRET = os.environ.get("SIBNA_JWT_SECRET", "test-secret-0123456789abcdef0123456789")

# Deterministic test identities (NOT for production use)
ALICE_SEED = bytes.fromhex("61" * 32)
BOB_SEED = bytes.fromhex("62" * 32)
CHARLIE_SEED = bytes.fromhex("63" * 32)


def _find_free_port() -> int:
    """Find a free TCP port for the test server."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _get_server_binary_path() -> Path:
    """Get the path to the sibna-server binary, handling platform-specific names."""
    # Platform-specific executable name
    exe_name = "sibna-server.exe" if sys.platform == "win32" else "sibna-server"

    # Determine the repository root (4 levels up from this test file)
    repo_root = Path(__file__).resolve().parents[3]

    # Check CARGO_TARGET_DIR first (if set by CI)
    cargo_target_dir = os.environ.get("CARGO_TARGET_DIR")
    search_bases = []
    if cargo_target_dir:
        search_bases.append(Path(cargo_target_dir))
    # Default: repo_root/target
    search_bases.append(repo_root / "target")
    # Also check current working directory's target (for CI where cwd might differ)
    search_bases.append(Path.cwd() / "target")
    # Also check repo_root directly (in case target is symlinked)
    search_bases.append(repo_root)

    # Deduplicate while preserving order
    seen = set()
    unique_bases = []
    for base in search_bases:
        resolved = base.resolve()
        if resolved not in seen:
            seen.add(resolved)
            unique_bases.append(resolved)

    # Check debug first, then release for each base
    checked = []
    for base in unique_bases:
        debug_path = base / "debug" / exe_name
        release_path = base / "release" / exe_name
        checked.append(str(debug_path))
        checked.append(str(release_path))
        if debug_path.exists():
            return debug_path
        if release_path.exists():
            return release_path

    # Provide clear diagnostic with all checked paths
    raise FileNotFoundError(
        f"sibna-server binary not found. Checked paths:\n  " + "\n  ".join(checked)
    )


def _start_server() -> subprocess.Popen:
    """Start the Rust relay server as a subprocess on a free port.

    Returns the Popen object. Raises if the server fails to start.
    """
    server_bin = _get_server_binary_path()

    port = _find_free_port()
    server_url = f"http://127.0.0.1:{port}"
    env = os.environ.copy()
    env["SIBNA_JWT_SECRET"] = JWT_SECRET
    env["SIBNA_SERVER_URL"] = server_url
    # Server reads PORT from environment and binds to 0.0.0.0:PORT
    env["PORT"] = str(port)
    # Isolated per-instance DB (audit follow-up): without this the server
    # reuses ./sibna_server_db from the cwd, so dedup/prekey state leaks
    # across runs and the replay test's fixed message_id collides with
    # entries from a previous run (HTTP dedup now returns 409).
    import tempfile

    env["SIBNA_DB_PATH"] = os.path.join(tempfile.mkdtemp(prefix="sibna_test_db_"), "server.redb")

    proc = subprocess.Popen(
        [str(server_bin)],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    # Wait for server to be ready (poll /health)
    for _ in range(100):  # 10 seconds max
        if proc.poll() is not None:
            out, err = proc.communicate()
            raise RuntimeError(
                f"Server exited prematurely (code {proc.returncode}).\n"
                f"stdout: {out.decode(errors='replace')}\n"
                f"stderr: {err.decode(errors='replace')}"
            )
        try:
            req = urllib.request.Request(f"{server_url}/health")
            with urllib.request.urlopen(req, timeout=1) as resp:
                if resp.status == 200:
                    _start_server.server_url = server_url
                    return proc
        except Exception:
            time.sleep(0.1)

    # Capture output before killing for better diagnostics
    try:
        proc.terminate()
        out, err = proc.communicate(timeout=2)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, err = proc.communicate()
    raise RuntimeError(
        f"sibna-server did not become ready within 10 seconds.\n"
        f"stdout: {out.decode(errors='replace')}\n"
        f"stderr: {err.decode(errors='replace')}"
    )


def _stop_server(proc: subprocess.Popen) -> None:
    """Gracefully stop the server subprocess."""
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()


def _make_client(server_url: str, seed: bytes) -> SibnaClient:
    """Create and authenticate a client with deterministic identity.

    The auth identity MUST be the HKDF-derived Ed25519 key
    (``derive_identity_keys(seed)[0]``) — the same key used for the
    PreKeyBundle identity — because the server now binds bundle uploads
    to the JWT subject (audit H2). Using the raw seed directly would
    produce a different Ed25519 keypair and uploads would be rejected.
    """
    client = SibnaClient(server=server_url)
    ed_keypair, _ = derive_identity_keys(seed)
    client.generate_identity(private_key_bytes=ed_keypair.private_key)
    client.authenticate()
    return client


def _make_alice(server_url: str) -> SibnaClient:
    """Create and authenticate Alice client with deterministic identity."""
    return _make_client(server_url, ALICE_SEED)


def _make_bob(server_url: str) -> SibnaClient:
    """Create and authenticate Bob client with deterministic identity."""
    return _make_client(server_url, BOB_SEED)


def _make_charlie(server_url: str) -> SibnaClient:
    """Create and authenticate Charlie client with deterministic identity."""
    return _make_client(server_url, CHARLIE_SEED)


def _make_bob_prekey_bundle() -> PreKeyBundle:
    """Create Bob's prekey bundle for X3DH handshake."""
    from sibna.crypto import ml_kem_768_keypair

    bob_ed, bob_x = derive_identity_keys(BOB_SEED)
    bob_spk = X25519KeyPair.from_seed(bytes.fromhex("63" * 32))
    bob_opk = X25519KeyPair.from_seed(bytes.fromhex("64" * 32))
    # Generate a genuine ML-KEM-768 keypair for PQ wire compatibility
    bob_pq_pk, bob_pq_sk = ml_kem_768_keypair()
    return generate_peer_bundle(
        identity_ed=bob_ed,
        identity_x25519=bob_x,
        signed_prekey=bob_spk,
        onetime_prekey=bob_opk,
        device_id_bytes=bytes.fromhex("62" * 16),
        root_identity_key=bob_ed.public_key,
        pq_keypair=(bob_pq_pk, bob_pq_sk),
    )


def _alice_x3dh_with_bob(bob_bundle: PreKeyBundle) -> tuple[Session, bytes, bytes]:
    """Alice performs X3DH as initiator with Bob's prekey bundle.

    Returns (alice_session, alice_ephemeral_public_key_bytes, alice_x_public_key_bytes).
    Uses ALICE_SEED for both Ed25519 (sender_id) and X25519 (DH) keys.
    """
    alice_ed, alice_x = derive_identity_keys(ALICE_SEED)
    alice_ephemeral = X25519KeyPair()
    alice_session = Session()
    ephemeral_pub = alice_session.initiate_as_initiator(
        identity=alice_x,
        ephemeral=alice_ephemeral,
        peer_bundle=bob_bundle,
        our_device_id=bytes.fromhex("61" * 16),
        peer_device_id=bytes.fromhex("62" * 16),
        use_pq=False,
    )
    return alice_session, alice_ephemeral.public_key, alice_x.public_key


def _bob_x3dh_with_alice(
    bob_bundle: PreKeyBundle,
    alice_x_public_key: bytes,
    alice_ephemeral_public_key: bytes,
    bob_spk: X25519KeyPair,
    bob_opk: X25519KeyPair,
    bob_x: X25519KeyPair,
) -> Session:
    """Bob performs X3DH as responder with Alice's ephemeral key.

    peer_identity must be Alice's X25519 public key (not Ed25519).
    """
    bob_session = Session()
    bob_session.initiate_as_responder(
        identity=bob_x,
        signed_prekey=bob_spk,
        onetime_prekey=bob_opk,
        peer_identity=alice_x_public_key,
        peer_ephemeral=alice_ephemeral_public_key,
        our_device_id=bytes.fromhex("62" * 16),
        peer_device_id=bytes.fromhex("61" * 16),
    )
    return bob_session


class TestFullFlowHTTP:
    """Full Alice → Server → Bob flow over HTTP."""

    @classmethod
    def setup_class(cls):
        cls.server_proc = _start_server()
        cls.server_url = getattr(_start_server, "server_url")

    @classmethod
    def teardown_class(cls):
        _stop_server(cls.server_proc)

    def test_full_flow_alice_to_bob(self):
        """Alice sends an encrypted message to Bob via HTTP; Bob decrypts it."""
        alice = _make_alice(self.server_url)
        bob = _make_bob(self.server_url)

        # ── Bob uploads prekeys ──
        bob_ed, bob_x = derive_identity_keys(BOB_SEED)
        bob_spk = X25519KeyPair.from_seed(bytes.fromhex("63" * 32))
        bob_opk = X25519KeyPair.from_seed(bytes.fromhex("64" * 32))
        bob_bundle = _make_bob_prekey_bundle()
        bundle_hex = prekey_bundle_to_bytes(bob_bundle).hex()
        bob.upload_prekey(bundle_hex)

        # ── Alice fetches Bob's prekeys ──
        fetched = alice.fetch_prekeys(bob_ed.public_key.hex())
        assert len(fetched) > 0, "No prekeys fetched for Bob"

        # Parse the fetched bundle back into a Python PreKeyBundle
        fetched_bundle = prekey_bundle_from_bytes(bytes.fromhex(fetched[0]))
        assert fetched_bundle.verify_spk_signature(), "Fetched bundle SPK signature invalid"

        # ── Alice establishes X3DH session with Bob ──
        alice_session, alice_ephemeral_pub, alice_x_pub = _alice_x3dh_with_bob(fetched_bundle)

        # ── Alice encrypts a message ──
        plaintext = b"Hello Bob from Alice via Sibna Protocol v3.0.2!"
        ciphertext = alice_session.encrypt(plaintext, associated_data=b"v3.0.2")

        # ── Alice sends via HTTP ──
        payload_hex = ciphertext.hex()
        status = alice.send_message(
            recipient_id=bob.identity.public_key_hex,
            payload_hex=payload_hex,
            sign=True,
        )
        assert status in (200, 202), f"Unexpected status: {status}"

        # ── Bob fetches inbox ──
        messages = bob.fetch_inbox()
        assert len(messages) >= 1, "Bob's inbox is empty"

        # ── Bob finds and verifies Alice's message ──
        found = False
        for envelope in messages:
            assert verify_signed_envelope(envelope), "Envelope signature invalid"
            assert (
                envelope["sender_id"] == alice.identity.public_key_hex
            ), f"sender_id mismatch: {envelope['sender_id']} != {alice.identity.public_key_hex}"
            if envelope["payload_hex"] == payload_hex:
                found = True
                # Bob decrypts
                bob_session = _bob_x3dh_with_alice(
                    bob_bundle,
                    alice_x_pub,  # peer_identity = Alice's X25519 public key
                    alice_ephemeral_pub,
                    bob_spk,
                    bob_opk,
                    bob_x,
                )
                decrypted = bob_session.decrypt(
                    bytes.fromhex(envelope["payload_hex"]), associated_data=b"v3.0.2"
                )
                assert (
                    decrypted == plaintext
                ), f"Decryption mismatch: {decrypted!r} != {plaintext!r}"
                break
        assert found, "Alice's message not found in Bob's inbox"

    def test_offline_message_delivery(self):
        """Message sent while Bob is offline is stored and retrieved later."""
        alice = _make_alice(self.server_url)
        bob = _make_bob(self.server_url)

        # ── Bob uploads prekeys ──
        bob_ed, bob_x = derive_identity_keys(BOB_SEED)
        bob_spk = X25519KeyPair.from_seed(bytes.fromhex("63" * 32))
        bob_opk = X25519KeyPair.from_seed(bytes.fromhex("64" * 32))
        bob_bundle = _make_bob_prekey_bundle()
        bob.upload_prekey(prekey_bundle_to_bytes(bob_bundle).hex())

        # ── Alice establishes session and sends ──
        alice_session, alice_ephemeral_pub, alice_x_pub = _alice_x3dh_with_bob(bob_bundle)
        plaintext = b"Offline message for Bob"
        ciphertext = alice_session.encrypt(plaintext, associated_data=b"offline")
        payload_hex = ciphertext.hex()

        status = alice.send_message(
            recipient_id=bob.identity.public_key_hex,
            payload_hex=payload_hex,
            sign=True,
        )
        assert status in (200, 202)

        # ── Bob fetches inbox later (simulating offline then online) ──
        messages = bob.fetch_inbox()
        found = False
        for envelope in messages:
            assert verify_signed_envelope(envelope), "Offline message signature invalid"
            if envelope["payload_hex"] == payload_hex:
                found = True
                bob_session = _bob_x3dh_with_alice(
                    bob_bundle,
                    alice_x_pub,
                    alice_ephemeral_pub,
                    bob_spk,
                    bob_opk,
                    bob_x,
                )
                decrypted = bob_session.decrypt(
                    bytes.fromhex(envelope["payload_hex"]), associated_data=b"offline"
                )
                assert decrypted == plaintext
                break
        assert found, "Offline message not found in Bob's inbox"

    def test_replay_rejection(self):
        """Same message_id sent twice is deduplicated by the server."""
        alice = _make_alice(self.server_url)
        bob = _make_bob(self.server_url)

        bob_ed, bob_x = derive_identity_keys(BOB_SEED)
        bob_spk = X25519KeyPair.from_seed(bytes.fromhex("63" * 32))
        bob_opk = X25519KeyPair.from_seed(bytes.fromhex("64" * 32))
        bob_bundle = _make_bob_prekey_bundle()
        bob.upload_prekey(prekey_bundle_to_bytes(bob_bundle).hex())

        alice_session, alice_ephemeral_pub, alice_x_pub = _alice_x3dh_with_bob(bob_bundle)
        plaintext = b"Replay test message"
        ciphertext = alice_session.encrypt(plaintext, associated_data=b"replay")
        payload_hex = ciphertext.hex()

        # Build an envelope with a fixed message_id and send it twice
        from sibna.envelope import make_signed_envelope

        import uuid as _uuid

        replay_message_id = f"replay-test-{_uuid.uuid4().hex[:12]}"
        envelope1 = make_signed_envelope(
            alice.identity,
            recipient_id=bob.identity.public_key_hex,
            payload_hex=payload_hex,
            message_id=replay_message_id,
        )

        # First send via raw HTTP with the pre-built envelope
        import requests

        headers = {
            "Authorization": f"Bearer {alice.jwt_token}",
        }

        r1 = alice._session.post(
            f"{self.server_url}/v1/messages/send",
            json=envelope1,
            headers=headers,
            timeout=alice.timeout,
        )
        assert r1.status_code in (200, 202), f"First send failed: {r1.status_code}"

        # Second send with same message_id
        r2 = alice._session.post(
            f"{self.server_url}/v1/messages/send",
            json=envelope1,
            headers=headers,
            timeout=alice.timeout,
        )

        # Bob's inbox should contain only one copy (server deduplicates)
        messages = bob.fetch_inbox()
        matching = [m for m in messages if m.get("message_id") == replay_message_id]
        assert len(matching) == 1, f"Expected 1 copy of replayed message, got {len(matching)}"

    def test_out_of_order_ratchet_messages(self):
        """Out-of-order Double Ratchet messages are decrypted correctly."""
        alice = _make_alice(self.server_url)
        bob = _make_bob(self.server_url)

        bob_ed, bob_x = derive_identity_keys(BOB_SEED)
        bob_spk = X25519KeyPair.from_seed(bytes.fromhex("63" * 32))
        bob_opk = X25519KeyPair.from_seed(bytes.fromhex("64" * 32))
        bob_bundle = _make_bob_prekey_bundle()
        bob.upload_prekey(prekey_bundle_to_bytes(bob_bundle).hex())

        alice_session, alice_ephemeral_pub, alice_x_pub = _alice_x3dh_with_bob(bob_bundle)

        # Alice sends 3 messages
        messages = [b"Message 1", b"Message 2", b"Message 3"]
        ciphertexts = []
        for m in messages:
            ct = alice_session.encrypt(m, associated_data=b"ooo")
            ciphertexts.append(ct.hex())

        # Bob decrypts out of order: message 3 first, then 1, then 2
        bob_session = _bob_x3dh_with_alice(
            bob_bundle,
            alice_x_pub,
            alice_ephemeral_pub,
            bob_spk,
            bob_opk,
            bob_x,
        )

        # Decrypt message 3 first (should work, skips keys 1 and 2)
        ct3 = bytes.fromhex(ciphertexts[2])
        pt3 = bob_session.decrypt(ct3, associated_data=b"ooo")
        assert pt3 == messages[2], f"Out-of-order decrypt failed: {pt3}"

        # Decrypt message 1 (should come from skipped-key cache)
        ct1 = bytes.fromhex(ciphertexts[0])
        pt1 = bob_session.decrypt(ct1, associated_data=b"ooo")
        assert pt1 == messages[0], f"Out-of-order decrypt failed: {pt1}"

        # Decrypt message 2 (should come from skipped-key cache)
        ct2 = bytes.fromhex(ciphertexts[1])
        pt2 = bob_session.decrypt(ct2, associated_data=b"ooo")
        assert pt2 == messages[1], f"Out-of-order decrypt failed: {pt2}"

    def test_hybrid_pq_x3dh_roundtrip(self):
        """Hybrid X3DH: Alice encapsulates ML-KEM-768, Bob decapsulates; shared secrets match.

        Uses the existing Session API with use_pq=True on the initiator side
        and our_pq_secret_key/peer_pq_ciphertext on the responder side.
        Does NOT claim the message flow is post-quantum — the X3DH DH shared
        secret still dominates; the ML-KEM component is mixed in via HKDF.
        """
        alice_ed, alice_x = derive_identity_keys(ALICE_SEED)
        bob_ed, bob_x = derive_identity_keys(BOB_SEED)
        bob_spk = X25519KeyPair.from_seed(bytes.fromhex("63" * 32))
        bob_opk = X25519KeyPair.from_seed(bytes.fromhex("64" * 32))
        bob_pq_pk, bob_pq_sk = ml_kem_768_keypair()

        bob_bundle = generate_peer_bundle(
            identity_ed=bob_ed,
            identity_x25519=bob_x,
            signed_prekey=bob_spk,
            onetime_prekey=bob_opk,
            device_id_bytes=bytes.fromhex("62" * 16),
            root_identity_key=bob_ed.public_key,
            pq_keypair=(bob_pq_pk, bob_pq_sk),
        )

        # Alice: X3DH initiator with PQ — encapsulates ML-KEM-768 ciphertext
        alice_ephemeral = X25519KeyPair()
        result = x3dh_initiator(
            identity_keypair=alice_x,
            ephemeral_keypair=alice_ephemeral,
            peer_bundle=bob_bundle,
            our_device_id=bytes.fromhex("61" * 16),
            peer_device_id=bytes.fromhex("62" * 16),
            use_pq=True,
        )
        assert result.pq_ciphertext is not None, "PQ ciphertext must be present for hybrid mode"

        alice_session = Session.from_shared_secret(
            shared_secret=result.shared_secret,
            local_dh_private=alice_ephemeral.private_key_bytes,
            remote_dh_public=bob_bundle.signed_prekey,
            role_is_initiator=True,
        )

        # Bob: X3DH responder with PQ decapsulation
        bob_session = Session()
        bob_session.initiate_as_responder(
            identity=bob_x,
            signed_prekey=bob_spk,
            onetime_prekey=bob_opk,
            peer_identity=alice_x.public_key,
            peer_ephemeral=alice_ephemeral.public_key,
            our_device_id=bytes.fromhex("62" * 16),
            peer_device_id=bytes.fromhex("61" * 16),
            our_pq_secret_key=bob_pq_sk,
            peer_pq_ciphertext=result.pq_ciphertext,
        )

        # Verify both sides derive matching shared secrets
        plaintext = b"Hybrid PQ X3DH shared secret matches"
        alice_ct = alice_session.encrypt(plaintext, associated_data=b"pq-hybrid")
        bob_decrypted = bob_session.decrypt(alice_ct, associated_data=b"pq-hybrid")
        assert bob_decrypted == plaintext


class TestWebSocketFlow:
    """WebSocket real-time relay between Python clients."""

    @classmethod
    def setup_class(cls):
        cls.server_proc = _start_server()
        cls.server_url = getattr(_start_server, "server_url")

    @classmethod
    def teardown_class(cls):
        _stop_server(cls.server_proc)

    @pytest.mark.asyncio
    async def test_websocket_python_to_python(self):
        """Python client sends signed envelope via WebSocket; Python client receives and decrypts."""
        from sibna.client import AsyncSibnaClient

        bob_ed, bob_x = derive_identity_keys(BOB_SEED)
        bob_spk = X25519KeyPair.from_seed(bytes.fromhex("63" * 32))
        bob_opk = X25519KeyPair.from_seed(bytes.fromhex("64" * 32))
        bob_bundle = _make_bob_prekey_bundle()
        bob = _make_bob(self.server_url)
        bob.upload_prekey(prekey_bundle_to_bytes(bob_bundle).hex())

        # Alice establishes X3DH session with Bob
        alice_session, alice_ephemeral_pub, alice_x_pub = _alice_x3dh_with_bob(bob_bundle)

        # Alice encrypts a message
        plaintext = b"Hello Bob via WebSocket!"
        ciphertext = alice_session.encrypt(plaintext, associated_data=b"websocket")
        payload_hex = ciphertext.hex()

        # Create async clients with deterministic identities. These must
        # be the same HKDF-derived Ed25519 keys as the sync clients
        # above (``_make_client``), otherwise the WS recipient routing
        # (keyed by JWT subject) will not match ``bob.identity``.
        alice_ws = AsyncSibnaClient(server=self.server_url)
        alice_ws.generate_identity(
            private_key_bytes=derive_identity_keys(ALICE_SEED)[0].private_key
        )
        await alice_ws.authenticate()

        bob_ws = AsyncSibnaClient(server=self.server_url)
        bob_ws.generate_identity(private_key_bytes=derive_identity_keys(BOB_SEED)[0].private_key)
        await bob_ws.authenticate()

        # Bob's receive callback with deterministic synchronization
        bob_received = asyncio.Event()
        bob_envelope = []

        async def bob_on_message(envelope):
            bob_envelope.append(envelope)
            bob_received.set()

        # Connect both clients as tasks (connect() is a long-running receive loop)
        alice_connect_task = asyncio.create_task(alice_ws.connect())
        bob_connect_task = asyncio.create_task(bob_ws.connect(bob_on_message))

        # Wait for both WebSocket connections to be established
        async def _wait_for_ws(client: AsyncSibnaClient, label: str) -> None:
            for _ in range(100):  # 10 seconds max
                if client._ws is not None:
                    return
                await asyncio.sleep(0.1)
            raise TimeoutError(f"{label} WebSocket did not connect within 10 seconds")

        await asyncio.gather(
            _wait_for_ws(alice_ws, "Alice"),
            _wait_for_ws(bob_ws, "Bob"),
        )

        # Small delay to ensure receive loops are actively processing messages
        await asyncio.sleep(0.5)

        try:
            # Alice sends the signed encrypted envelope to Bob's identity
            await alice_ws.send(
                recipient_id=bob.identity.public_key_hex,
                payload_hex=payload_hex,
                sign=True,
            )

            # Wait for Bob's receive callback with timeout
            await asyncio.wait_for(bob_received.wait(), timeout=10)

            assert len(bob_envelope) >= 1, "No envelope received via WebSocket"
            received_env = bob_envelope[0]
            assert verify_signed_envelope(received_env), "WS envelope signature invalid"
            assert (
                received_env["sender_id"] == alice_ws.identity.public_key_hex
            ), "WS sender_id mismatch"

            # Bob decrypts using his X3DH/Double Ratchet session with Alice's X25519 peer identity
            bob_session = Session()
            bob_session.initiate_as_responder(
                identity=bob_x,
                signed_prekey=bob_spk,
                onetime_prekey=bob_opk,
                peer_identity=alice_x_pub,
                peer_ephemeral=alice_ephemeral_pub,
                our_device_id=bytes.fromhex("62" * 16),
                peer_device_id=bytes.fromhex("61" * 16),
            )
            decrypted = bob_session.decrypt(
                bytes.fromhex(received_env["payload_hex"]),
                associated_data=b"websocket",
            )
            assert decrypted == plaintext, f"WS decrypt failed: {decrypted}"
        finally:
            # Cancel listener tasks and close connections to prevent leaks
            alice_connect_task.cancel()
            bob_connect_task.cancel()
            try:
                await alice_ws.close()
            except Exception:
                pass
            try:
                await bob_ws.close()
            except Exception:
                pass


class TestAsyncClientParity:
    """Phase 1 / P-A: AsyncSibnaClient REST parity with SibnaClient.

    Live-server proof that the new async health/upload_prekey/
    fetch_prekeys/fetch_inbox/send_message methods mirror the sync REST
    surface (previously async clients could only authenticate + WS).
    """

    @classmethod
    def setup_class(cls):
        cls.server_proc = _start_server()
        cls.server_url = getattr(_start_server, "server_url")

    @classmethod
    def teardown_class(cls):
        _stop_server(cls.server_proc)

    async def test_async_rest_parity_roundtrip(self):
        from sibna import AsyncSibnaClient

        bob_ed, _ = derive_identity_keys(BOB_SEED)
        alice_ed, _ = derive_identity_keys(ALICE_SEED)

        alice = AsyncSibnaClient(server=self.server_url)
        alice.generate_identity(private_key_bytes=alice_ed.private_key)
        await alice.authenticate()

        health = await alice.health()
        assert health.get("status") == "ok"

        # Bob uploads his own bundle (server binds uploads to the JWT
        # subject, audit H2), Alice fetches it via the async path.
        bob = AsyncSibnaClient(server=self.server_url)
        bob.generate_identity(private_key_bytes=bob_ed.private_key)
        await bob.authenticate()

        bob_bundle = _make_bob_prekey_bundle()
        await bob.upload_prekey(prekey_bundle_to_bytes(bob_bundle).hex())
        fetched = await alice.fetch_prekeys(bob_ed.public_key.hex())
        assert len(fetched) >= 1

        # REST send (async send_message) -> async inbox fetch roundtrip.
        assert await bob.fetch_inbox() == []

        await alice.send_message(
            recipient_id=bob_ed.public_key.hex(),
            payload_hex=("ab" * 32),
        )
        inbox = await bob.fetch_inbox()
        assert len(inbox) == 1
        assert inbox[0]["payload_hex"] == "ab" * 32
        assert inbox[0]["sender_id"] == alice_ed.public_key.hex()


class TestFacadeOverRelay:
    """Phase 1 / P-A: the unified Sibna facade end-to-end over the live
    Rust relay (RelayTransport + WebSocket), Python-to-Python."""

    @classmethod
    def setup_class(cls):
        cls.server_proc = _start_server()
        cls.server_url = getattr(_start_server, "server_url")

    @classmethod
    def teardown_class(cls):
        _stop_server(cls.server_proc)

    async def test_facade_send_receive_over_live_relay(self):
        from sibna import RelayTransport, Sibna

        alice = await Sibna.create(
            seed=ALICE_SEED,
            transport=RelayTransport(server=self.server_url),
        )
        bob = await Sibna.create(
            seed=BOB_SEED,
            transport=RelayTransport(server=self.server_url),
        )
        try:
            await alice.send(bob.identity_hex, b"facade over relay")
            msg = await bob.receive(timeout=10)
            assert msg.peer_id == alice.identity_hex
            assert msg.data == b"facade over relay"

            await bob.send(alice.identity_hex, {"reply": True})
            reply = await alice.receive(timeout=10)
            assert reply.data == b'{"reply": true}'
        finally:
            await alice.close()
            await bob.close()


class TestFacadeV4OverRelay:
    """Wire v4 E2E over the live Rust relay: two Python facades with
    RelayTransportV4 (control-plane JWT only for registration/issuance;
    data plane carries no JWT, sealed sender hides both identities)."""

    @classmethod
    def setup_class(cls):
        cls.server_proc = _start_server()
        cls.server_url = getattr(_start_server, "server_url")

    @classmethod
    def teardown_class(cls):
        _stop_server(cls.server_proc)

    async def test_v4_pq_send_receive_over_live_relay(self):
        from sibna import RelayTransportV4, Sibna

        alice = await Sibna.create(
            seed=ALICE_SEED,
            transport=RelayTransportV4(server=self.server_url),
            wire=4,
            use_pq=True,
        )
        bob = await Sibna.create(
            seed=BOB_SEED,
            transport=RelayTransportV4(server=self.server_url),
            wire=4,
            use_pq=True,
        )
        try:
            await alice.send(bob.identity_hex, b"v4 over live relay")
            msg = await bob.receive(timeout=15)
            assert msg.peer_id == alice.identity_hex
            assert msg.data == b"v4 over live relay"

            await bob.send(alice.identity_hex, {"via": "mailbox"})
            reply = await alice.receive(timeout=15)
            assert reply.data == b'{"via": "mailbox"}'
        finally:
            await alice.close()
            await bob.close()


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=long"])
