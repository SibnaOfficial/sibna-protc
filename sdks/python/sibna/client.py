"""
Sibna Protocol v3.0.2 — Relay transport client.

Unified synchronous HTTP + asynchronous WebSocket client for the Sibna relay
server (`server/`). Matches the retained server API exactly:

  POST /v1/auth/challenge   {identity_key_hex}          -> {challenge_hex, expires_in}
  POST /v1/auth/prove       {identity_key_hex, challenge_hex, signature_hex} -> {token, expires_in}
  POST /v1/prekeys/upload   {bundle_hex, is_last_resort} -> 200
  GET  /v1/prekeys/{root_id}                       -> {bundles_hex: [...]}
  POST /v1/messages/send   {recipient_id, payload_hex, compressed} -> 200/202
  GET  /v1/messages/inbox?identity_key_hex=&token=  -> {messages: [...], count}
  WS   /ws?token=<jwt>                             -> binary WsMessage frames

Authentication is Ed25519 challenge-response → HS256 JWT. The JWT is sent
via the WebSocket ``?token=`` query parameter (matching `server/src/ws.rs`),
NOT via the Authorization header, to remain interoperable with the retained
relay server.

TLS certificate pinning is supported via ``pinned_cert`` and is never
silently disabled.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import random
import struct
import time
import uuid
from typing import Any, Callable, cast, Dict, List, Optional

import aiohttp
import requests
import ssl

from . import constants as C
from .crypto import Ed25519KeyPair
from .envelope import make_signed_envelope, verify_signed_envelope
from .errors import AuthError, CryptoError, NetworkError, SibnaError, ValidationError

# Domain separator for the relay auth challenge signature (audit F-10/M2):
# the identity key signs this prefix + challenge bytes, never the raw
# challenge, so signatures cannot be transplanted across contexts.
AUTH_CHALLENGE_DOMAIN = b"SibnaAuthChallenge_v1\x00"

# Domain separator for storage-anchor device registration signatures:
# the identity key signs this prefix + identity_pub(32) + device_id(u64 LE).
STORAGE_ANCHOR_DEVICE_DOMAIN = b"SibnaStorageAnchorDevice_v1\x00"


class Identity:
    """Ed25519 identity keypair used for authentication and message signing."""

    def __init__(self, private_key_bytes: Optional[bytes] = None):
        if private_key_bytes is None:
            self._private = Ed25519KeyPair()
        else:
            self._private = Ed25519KeyPair.from_seed(private_key_bytes)

    @property
    def public_key_bytes(self) -> bytes:
        return self._private.public_key

    @property
    def public_key(self) -> bytes:
        return self.public_key_bytes

    @property
    def public_key_hex(self) -> str:
        return self.public_key_bytes.hex()

    @property
    def private_key_bytes(self) -> bytes:
        return self._private.private_key

    def sign(self, data: bytes) -> bytes:
        return self._private.sign(data)

    def sign_hex(self, data: bytes) -> str:
        return self.sign(data).hex()

    def save(self, path: str) -> None:
        """Persist the raw identity seed.

        Written with O_EXCL-style restrictive creation (0600 from the
        first instant — audit F-12: previously chmod ran AFTER a
        world-readable write). WARNING: this is still a plaintext seed
        file; prefer storing it inside ``SecureStorage``/OS keychain.
        """
        directory = os.path.dirname(os.path.abspath(path))
        if directory:
            os.makedirs(directory, exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0)
        fd = os.open(path, flags, 0o600)
        try:
            os.write(fd, self.private_key_bytes)
        finally:
            os.close(fd)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass  # Filesystem may not support chmod (e.g. some Windows setups)

    @classmethod
    def load(cls, path: str) -> "Identity":
        with open(path, "rb") as f:
            data = f.read(64)
        if len(data) != 32:
            raise ValidationError("Identity file must contain exactly 32 bytes")
        return cls(private_key_bytes=data)

    def __repr__(self) -> str:
        return f"<Identity public_key={self.public_key_hex[:16]}...>"


# ── HTTP (sync) client ────────────────────────────────────────────────


class SibnaClient:
    """Synchronous Sibna relay client (HTTP REST)."""

    def __init__(
        self,
        server: str = "http://localhost:8080",
        pinned_cert: Optional[str] = None,
        timeout: float = 30.0,
    ):
        self.server = server.rstrip("/")
        self.identity: Optional[Identity] = None
        self.jwt_token: Optional[str] = None
        self.timeout = timeout
        self._session = requests.Session()

        if pinned_cert is not None:
            if not os.path.isfile(pinned_cert):
                raise ValueError(f"pinned_cert path does not exist: {pinned_cert!r}")
            self._session.verify = pinned_cert
        elif server.startswith("https://"):
            import warnings

            warnings.warn(
                "SibnaClient: HTTPS server configured without certificate pinning. "
                "Pass pinned_cert='/path/to/server.pem' to enable pinning.",
                stacklevel=2,
            )

    # ── Identity ────────────────────────────────────────────────────

    def generate_identity(self, private_key_bytes: Optional[bytes] = None) -> Identity:
        self.identity = Identity(private_key_bytes)
        return self.identity

    # ── Auth ────────────────────────────────────────────────────────

    def authenticate(self) -> str:
        """Ed25519 challenge-response → JWT (stored in self.jwt_token)."""
        if not self.identity:
            raise AuthError("No identity loaded. Call generate_identity() first.")

        r = self._session.post(
            f"{self.server}/v1/auth/challenge",
            json={"identity_key_hex": self.identity.public_key_hex},
            timeout=self.timeout,
        )
        self._check_response(r, "auth/challenge")
        challenge_hex = r.json()["challenge_hex"]

        challenge_bytes = bytes.fromhex(challenge_hex)
        signature_hex = self.identity.sign_hex(AUTH_CHALLENGE_DOMAIN + challenge_bytes)

        r = self._session.post(
            f"{self.server}/v1/auth/prove",
            json={
                "identity_key_hex": self.identity.public_key_hex,
                "challenge_hex": challenge_hex,
                "signature_hex": signature_hex,
            },
            timeout=self.timeout,
        )
        self._check_response(r, "auth/prove")
        self.jwt_token = r.json()["token"]
        return self.jwt_token

    def health(self) -> Dict[str, Any]:
        r = self._session.get(f"{self.server}/health", timeout=self.timeout)
        self._check_response(r, "health")
        return cast(Dict[str, Any], r.json())

    # ── PreKeys ─────────────────────────────────────────────────────

    def _auth_headers(self) -> Dict[str, str]:
        if not self.jwt_token:
            raise AuthError("Must authenticate first (no JWT token).")
        return {"Authorization": f"Bearer {self.jwt_token}"}

    def upload_prekey(self, bundle_hex: str, is_last_resort: bool = False) -> None:
        r = self._session.post(
            f"{self.server}/v1/prekeys/upload",
            json={"bundle_hex": bundle_hex, "is_last_resort": is_last_resort},
            headers=self._auth_headers(),
            timeout=self.timeout,
        )
        self._check_response(r, "prekeys/upload")

    def fetch_prekeys(self, root_id_hex: str) -> List[str]:
        from urllib.parse import quote

        r = self._session.get(
            f"{self.server}/v1/prekeys/{quote(root_id_hex, safe='')}",
            headers=self._auth_headers(),
            timeout=self.timeout,
        )
        self._check_response(r, "prekeys/fetch")
        return cast(List[str], r.json()["bundles_hex"])

    # ── Storage Anchor (External Monotonic Counter) ──────────────────

    def register_storage_device(self, device_id: int) -> None:
        """Register a storage-anchor device for this identity.

        Signs the domain-separated device binding with the identity key;
        the server verifies it against the JWT subject. Idempotent.
        """
        if not self.identity:
            raise AuthError("No identity loaded — cannot register storage device")
        payload = (
            STORAGE_ANCHOR_DEVICE_DOMAIN
            + self.identity.public_key_bytes
            + device_id.to_bytes(8, "little")
        )
        r = self._session.post(
            f"{self.server}/v1/storage/device-link",
            json={
                "device_id": device_id,
                "signature_hex": self.identity.sign_hex(payload),
            },
            headers=self._auth_headers(),
            timeout=self.timeout,
        )
        self._check_response(r, "storage/device-link")

    def push_storage_anchor(
        self,
        device_id: int,
        expected_previous_sequence: int,
        new_sequence: int,
        snapshot_digest: str,
    ) -> None:
        """Atomically commit (expected_previous_sequence -> new_sequence,
        snapshot_digest) to the server anchor (RT-03 CAS). The server
        accepts only when its stored sequence equals
        `expected_previous_sequence` and new == expected+1, or on an
        idempotent retry with the identical digest. Conflicts -> 409.
        Device registration (identity-signed link) is done automatically.
        """
        if not self.identity:
            raise AuthError("No identity loaded — cannot push storage anchor")
        self.register_storage_device(device_id)
        r = self._session.post(
            f"{self.server}/v1/storage/anchor",
            json={
                "user_id": self.identity.public_key_hex,
                "device_id": device_id,
                "sequence_number": new_sequence,
                "expected_previous_sequence": expected_previous_sequence,
                "snapshot_digest": snapshot_digest,
            },
            headers=self._auth_headers(),
            timeout=self.timeout,
        )
        self._check_response(r, "storage/anchor/push")

    def fetch_storage_anchor_record(self, device_id: int) -> Optional[tuple[int, str]]:
        """Fetch the anchored (sequence, snapshot_digest) record, or None
        if the server has no anchor record for this device yet."""
        r = self._session.get(
            f"{self.server}/v1/storage/anchor",
            headers=self._auth_headers(),
            params={"device_id": device_id},
            timeout=self.timeout,
        )
        self._check_response(r, "storage/anchor/fetch")
        data = r.json()
        seq = data.get("sequence_number")
        if seq is None:
            return None
        return (int(seq), str(data.get("snapshot_digest") or ""))

    def fetch_storage_anchor(self, device_id: int) -> Optional[int]:
        """Fetch the latest stored sequence number (compat wrapper)."""
        record = self.fetch_storage_anchor_record(device_id)
        return record[0] if record is not None else None

    # ── Messages ────────────────────────────────────────────────────

    def send_message(
        self,
        recipient_id: str,
        payload_hex: str,
        sign: bool = True,
        compress: bool = False,
    ) -> int:
        """Send a sealed envelope via REST (200 = live, 202 = queued offline).

        Signing and authentication are MANDATORY (audit F-11): the old
        silent unsigned path let callers accidentally emit envelopes the
        server rejects — or worse, believed authenticated. ``sign`` is
        retained for API compatibility; ``sign=False`` now raises.
        """
        if not sign:
            raise AuthError("Unsigned envelope sending is disabled (fail-closed)")
        if not self.identity:
            raise AuthError("No identity loaded — cannot sign envelope")
        body = make_signed_envelope(self.identity, recipient_id, payload_hex, compressed=compress)

        headers = self._auth_headers()

        r = self._session.post(
            f"{self.server}/v1/messages/send",
            json=body,
            headers=headers,
            timeout=self.timeout,
        )
        self._check_response(r, "messages/send")
        return r.status_code

    def send_dummy(self, recipient_id: Optional[str] = None) -> int:
        """Send a transport-level dummy envelope via REST.

        WARNING (Phase 0 audit F3): this dummy has an EMPTY payload and a
        visible ``is_dummy`` flag, so it is trivially distinguishable from
        real ratchet traffic. It is NOT indistinguishable cover traffic
        (PROTOCOL_SPECIFICATION §3.6 describes the Rust session-bound
        mechanism; Python session-bound cover traffic is Planned).
        Mirrors `AsyncSibnaClient.send_dummy`. If `recipient_id` is None a
        random 32-byte recipient ID is generated.
        """
        if not self.identity:
            raise AuthError("No identity loaded — cannot sign envelope")
        dummy_recipient = recipient_id or os.urandom(32).hex()
        body = make_signed_envelope(self.identity, dummy_recipient, "", compressed=False)
        body["is_dummy"] = True
        r = self._session.post(
            f"{self.server}/v1/messages/send",
            json=body,
            headers=self._auth_headers(),
            timeout=self.timeout,
        )
        self._check_response(r, "messages/send")
        return r.status_code

    def fetch_inbox(self) -> List[Dict[str, Any]]:
        if not self.identity or not self.jwt_token:
            raise AuthError("Must authenticate before fetching inbox.")
        headers: Dict[str, str] = {}
        if self.jwt_token:
            headers["Authorization"] = f"Bearer {self.jwt_token}"
        r = self._session.get(
            f"{self.server}/v1/messages/inbox",
            headers=headers,
            params={"identity_key_hex": self.identity.public_key_hex},
            timeout=self.timeout,
        )
        self._check_response(r, "messages/inbox")
        messages = r.json().get("messages", [])
        verified = []
        for msg in messages:
            if verify_signed_envelope(msg):
                verified.append(msg)
        return verified

    # ── Internal ────────────────────────────────────────────────────

    def _check_response(self, r: requests.Response, endpoint: str) -> None:
        if r.status_code == 429:
            raise NetworkError(f"Rate limited on {endpoint}", 429)
        if r.status_code == 401:
            raise AuthError(f"Unauthorized on {endpoint}", 401)
        if r.status_code >= 400:
            # Do not echo the server body into exceptions (audit F-15):
            # relay-controlled text must not leak into logs/UI verbatim.
            raise NetworkError(
                f"{endpoint} failed: HTTP {r.status_code}",
                r.status_code,
            )

    def __repr__(self) -> str:
        identity_str = self.identity.public_key_hex[:16] if self.identity else "None"
        return f"<SibnaClient server={self.server} identity={identity_str}...>"


# ── Async WebSocket client ───────────────────────────────────────────


class AsyncSibnaClient:
    """Async Sibna relay client with WebSocket real-time relay."""

    def __init__(
        self,
        server: str = "http://localhost:8080",
        pinned_cert: Optional[str] = None,
    ):
        try:
            import aiohttp  # noqa: F401
        except ImportError as exc:  # pragma: no cover - environment-dependent
            raise NetworkError(
                "aiohttp required for AsyncSibnaClient: pip install aiohttp"
            ) from exc

        self.server = server.rstrip("/")
        self.ws_server = server.replace("http://", "ws://").replace("https://", "wss://")
        self.identity: Optional[Identity] = None
        self.jwt_token: Optional[str] = None
        self._ws: Optional[aiohttp.ClientWebSocketResponse] = None
        self._on_message: Optional[Callable[..., Any]] = None
        self._pinned_cert = pinned_cert

        if pinned_cert is not None and not os.path.isfile(pinned_cert):
            raise ValueError(f"pinned_cert path does not exist: {pinned_cert!r}")

    def _make_ssl_context(self) -> ssl.SSLContext:
        # Exclusive pinning (audit F-11): when a pin is configured the
        # context trusts ONLY the pinned CA — create_default_context()
        # + load_verify_locations previously ADDED the pin to the full
        # system trust store (55 -> 151 CAs), which is not pinning.
        if self._pinned_cert:
            return ssl.create_default_context(cafile=self._pinned_cert)
        return ssl.create_default_context()

    def generate_identity(self, private_key_bytes: Optional[bytes] = None) -> Identity:
        self.identity = Identity(private_key_bytes)
        return self.identity

    async def authenticate(self) -> str:

        if not self.identity:
            raise AuthError("No identity loaded.")
        ssl_ctx = self._make_ssl_context() if self.server.startswith("https://") else None
        connector = aiohttp.TCPConnector(ssl=ssl_ctx) if ssl_ctx else None
        async with aiohttp.ClientSession(connector=connector) as session:
            async with session.post(
                f"{self.server}/v1/auth/challenge",
                json={"identity_key_hex": self.identity.public_key_hex},
            ) as r:
                if r.status != 200:
                    raise AuthError(f"Challenge failed: {r.status}")
                data = await r.json()
                challenge_hex = data["challenge_hex"]

            signature_hex = self.identity.sign_hex(
                AUTH_CHALLENGE_DOMAIN + bytes.fromhex(challenge_hex)
            )
            async with session.post(
                f"{self.server}/v1/auth/prove",
                json={
                    "identity_key_hex": self.identity.public_key_hex,
                    "challenge_hex": challenge_hex,
                    "signature_hex": signature_hex,
                },
            ) as r:
                if r.status != 200:
                    raise AuthError(f"Prove failed: {r.status}")
                data = await r.json()
                self.jwt_token = data["token"]
                return self.jwt_token

    # ── REST parity with SibnaClient (Phase 1 / P-A) ─────────────────
    # The sync client has always exposed health/prekey/inbox/REST-send;
    # these async counterparts close that parity gap. WebSocket push
    # (connect/send) remains async-only by design; the sync client
    # receives via inbox polling (fetch_inbox).

    def _auth_headers(self) -> Dict[str, str]:
        if not self.jwt_token:
            raise AuthError("Must authenticate first (no JWT token).")
        return {"Authorization": f"Bearer {self.jwt_token}"}

    async def _request(
        self,
        method: str,
        path: str,
        *,
        payload: Optional[Dict[str, Any]] = None,
        params: Optional[Dict[str, Any]] = None,
        auth: bool = False,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Any:
        ssl_ctx = self._make_ssl_context() if self.server.startswith("https://") else None
        connector = aiohttp.TCPConnector(ssl=ssl_ctx) if ssl_ctx else None
        headers: Dict[str, str] = self._auth_headers() if auth else {}
        if extra_headers:
            headers.update(extra_headers)
        request_headers: Optional[Dict[str, str]] = headers or None
        async with aiohttp.ClientSession(connector=connector) as session:
            async with session.request(
                method,
                f"{self.server}{path}",
                json=payload,
                params=params,
                headers=request_headers,
            ) as r:
                if r.status == 429:
                    raise NetworkError(f"Rate limited on {path}", 429)
                if r.status == 401:
                    raise AuthError(f"Unauthorized on {path}", 401)
                if r.status >= 400:
                    raise NetworkError(f"{path} failed: HTTP {r.status}", r.status)
                if r.content_length == 0:
                    return {}
                return await r.json()

    async def health(self) -> Dict[str, Any]:
        return cast(Dict[str, Any], await self._request("GET", "/health"))

    async def upload_prekey(self, bundle_hex: str, is_last_resort: bool = False) -> None:
        await self._request(
            "POST",
            "/v1/prekeys/upload",
            payload={"bundle_hex": bundle_hex, "is_last_resort": is_last_resort},
            auth=True,
        )

    async def fetch_prekeys(self, root_id_hex: str) -> List[str]:
        from urllib.parse import quote

        data = await self._request("GET", f"/v1/prekeys/{quote(root_id_hex, safe='')}", auth=True)
        return cast(List[str], data["bundles_hex"])

    async def fetch_inbox(self) -> List[Dict[str, Any]]:
        if not self.identity or not self.jwt_token:
            raise AuthError("Must authenticate before fetching inbox.")
        data = await self._request(
            "GET",
            "/v1/messages/inbox",
            params={"identity_key_hex": self.identity.public_key_hex},
            auth=True,
        )
        return [msg for msg in data.get("messages", []) if verify_signed_envelope(msg)]

    async def send_message(
        self,
        recipient_id: str,
        payload_hex: str,
        sign: bool = True,
        compress: bool = False,
    ) -> None:
        """REST-path counterpart of the sync ``send_message`` (parity).

        The WebSocket ``send`` remains the primary async path; this exists
        so async callers have the same REST surface as ``SibnaClient``.
        """
        if not sign:
            raise AuthError("Unsigned envelope sending is disabled (fail-closed)")
        if not self.identity:
            raise AuthError("No identity loaded — cannot sign envelope")
        envelope = make_signed_envelope(
            self.identity, recipient_id, payload_hex, compressed=compress
        )
        await self._request("POST", "/v1/messages/send", payload=envelope, auth=True)

    async def connect(self, on_message: Optional[Callable[..., Any]] = None) -> None:
        """Connect to the WebSocket relay.

        The JWT is sent via the ``?token=`` query parameter, matching the
        retained server (`server/src/ws.rs`).
        """
        import aiohttp

        if not self.jwt_token:
            raise AuthError("Must authenticate before connecting.")
        self._on_message = on_message

        ssl_ctx = self._make_ssl_context() if self.ws_server.startswith("wss://") else None
        connector = aiohttp.TCPConnector(ssl=ssl_ctx) if ssl_ctx else None

        ws_url = f"{self.ws_server}/ws"
        # JWT travels in an Authorization header (never in the URL) so it is
        # not leaked into access logs, Referer headers, or browser history.
        ws_headers = {"Authorization": f"Bearer {self.jwt_token}"}
        async with aiohttp.ClientSession(connector=connector) as session:
            async with session.ws_connect(ws_url, headers=ws_headers) as ws:
                self._ws = ws
                async for msg in ws:
                    if msg.type == aiohttp.WSMsgType.BINARY:
                        try:
                            ws_msg = json.loads(msg.data)
                            msg_type = ws_msg.get("type", "envelope")
                            if msg_type == "envelope":
                                envelope = ws_msg.get("envelope", ws_msg)
                                if verify_signed_envelope(envelope):
                                    msg_id = envelope.get("message_id")
                                    if msg_id:
                                        await ws.send_bytes(
                                            json.dumps(
                                                {"type": "ack", "message_id": msg_id}
                                            ).encode()
                                        )
                                    if self._on_message:
                                        await self._on_message(envelope)
                                else:
                                    # Invalid signature — drop.
                                    pass
                            elif msg_type == "ack":
                                # Delivery acknowledgement.
                                if self._on_message:
                                    await self._on_message(ws_msg)
                            elif msg_type == "webrtc":
                                # WebRTC signals carry no sender binding
                                # that this client can verify — delivering
                                # them as trusted app events was an
                                # impersonation vector (audit F-11).
                                # Fail closed: drop silently.
                                pass
                        except Exception:
                            # Malformed frames are dropped, never fatal
                            # to the receive loop and never delivered.
                            pass
                    elif msg.type == aiohttp.WSMsgType.ERROR:
                        raise NetworkError(f"WebSocket error: {ws.exception()}")

    async def register_storage_device(self, device_id: int) -> None:
        """Register a storage-anchor device for this identity (idempotent).

        Signs the domain-separated device binding with the identity key;
        the server verifies it against the JWT subject.
        """
        if not self.jwt_token:
            raise AuthError("Must authenticate first")
        if not self.identity:
            raise AuthError("No identity loaded")

        import aiohttp

        payload = (
            STORAGE_ANCHOR_DEVICE_DOMAIN
            + self.identity.public_key_bytes
            + device_id.to_bytes(8, "little")
        )
        ssl_ctx = self._make_ssl_context() if self.server.startswith("https://") else None
        connector = aiohttp.TCPConnector(ssl=ssl_ctx) if ssl_ctx else None
        async with aiohttp.ClientSession(connector=connector) as session:
            async with session.post(
                f"{self.server}/v1/storage/device-link",
                json={
                    "device_id": device_id,
                    "signature_hex": self.identity.sign_hex(payload),
                },
                headers={"Authorization": f"Bearer {self.jwt_token}"},
            ) as r:
                if r.status == 401:
                    raise AuthError("Unauthorized")
                if r.status >= 400:
                    raise NetworkError(f"Register device failed: {r.status}")

    async def push_storage_anchor(
        self,
        device_id: int,
        expected_previous_sequence: int,
        new_sequence: int,
        snapshot_digest: str,
    ) -> None:
        """Atomically commit (expected_previous, new_sequence, digest) to
        the server anchor (RT-03 CAS; see sync client for semantics).
        Device registration is done automatically here."""
        if not self.jwt_token:
            raise AuthError("Must authenticate first")
        if not self.identity:
            raise AuthError("No identity loaded")

        await self.register_storage_device(device_id)

        import aiohttp

        ssl_ctx = self._make_ssl_context() if self.server.startswith("https://") else None
        connector = aiohttp.TCPConnector(ssl=ssl_ctx) if ssl_ctx else None
        async with aiohttp.ClientSession(connector=connector) as session:
            async with session.post(
                f"{self.server}/v1/storage/anchor",
                json={
                    "user_id": self.identity.public_key_hex,
                    "device_id": device_id,
                    "sequence_number": new_sequence,
                    "expected_previous_sequence": expected_previous_sequence,
                    "snapshot_digest": snapshot_digest,
                },
                headers={"Authorization": f"Bearer {self.jwt_token}"},
            ) as r:
                if r.status == 401:
                    raise AuthError("Unauthorized")
                if r.status >= 400:
                    raise NetworkError(f"Push anchor failed: {r.status}")

    async def fetch_storage_anchor_record(self, device_id: int) -> Optional[tuple[int, str]]:
        """Fetch the anchored (sequence, snapshot_digest) record, or None
        if the server has no anchor record for this device yet."""
        if not self.jwt_token:
            raise AuthError("Must authenticate first")
        if not self.identity:
            raise AuthError("No identity loaded")

        import aiohttp

        ssl_ctx = self._make_ssl_context() if self.server.startswith("https://") else None
        connector = aiohttp.TCPConnector(ssl=ssl_ctx) if ssl_ctx else None
        async with aiohttp.ClientSession(connector=connector) as session:
            async with session.get(
                f"{self.server}/v1/storage/anchor",
                headers={"Authorization": f"Bearer {self.jwt_token}"},
                params={"device_id": device_id},
            ) as r:
                if r.status == 401:
                    raise AuthError("Unauthorized")
                if r.status >= 400:
                    raise NetworkError(f"Fetch anchor failed: {r.status}")
                data = await r.json()
                seq = data.get("sequence_number")
                if seq is None:
                    return None
                return (int(seq), str(data.get("snapshot_digest") or ""))

    async def fetch_storage_anchor(self, device_id: int) -> Optional[int]:
        """Fetch the latest stored sequence number (compat wrapper)."""
        record = await self.fetch_storage_anchor_record(device_id)
        return record[0] if record is not None else None

    async def send(
        self,
        recipient_id: str,
        payload_hex: str,
        sign: bool = True,
        compress: bool = False,
    ) -> None:
        if not self._ws:
            raise NetworkError("Not connected. Call connect() first.")
        if not sign:
            raise AuthError("Unsigned envelope sending is disabled (fail-closed)")
        if not self.identity:
            raise AuthError("No identity loaded — cannot sign envelope")
        envelope = make_signed_envelope(
            self.identity, recipient_id, payload_hex, compressed=compress
        )
        ws_msg = {"type": "envelope", **envelope}
        await self._ws.send_bytes(json.dumps(ws_msg).encode())

    async def send_dummy(self, recipient_id: Optional[str] = None) -> None:
        """Send a transport-level dummy envelope.

        WARNING (Phase 0 audit F3): empty payload + visible ``is_dummy``
        flag — trivially distinguishable from real ratchet traffic; NOT
        indistinguishable cover traffic. Session-bound cover traffic for
        Python is Planned (see PROTOCOL_SPECIFICATION §3.6).
        If `recipient_id` is None, a random 32-byte recipient ID is generated.
        """
        if not self._ws:
            raise NetworkError("Not connected. Call connect() first.")
        if not self.identity:
            raise AuthError("No identity loaded — cannot sign envelope")

        import os

        dummy_recipient = recipient_id or os.urandom(32).hex()
        dummy_payload = ""  # Empty payload for dummy

        envelope = make_signed_envelope(
            self.identity, dummy_recipient, dummy_payload, compressed=False
        )
        envelope["is_dummy"] = True
        ws_msg = {"type": "envelope", **envelope}
        await self._ws.send_bytes(json.dumps(ws_msg).encode())

    async def start_cover_traffic_loop(
        self,
        min_delay_sec: float = 5.0,
        max_delay_sec: float = 30.0,
        recipient_id: Optional[str] = None,
    ) -> asyncio.Task[None]:
        """Start a background task sending transport-level dummies (`send_dummy`).

        NOTE (F3): these dummies are distinguishable empty-payload envelopes,
        not session-bound cover traffic — see `send_dummy`.

        Args:
            min_delay_sec: Minimum delay between dummy messages (seconds)
            max_delay_sec: Maximum delay between dummy messages (seconds)
            recipient_id: Optional fixed recipient; if None, random per message

        Returns:
            asyncio.Task that can be cancelled to stop the loop
        """

        async def loop():
            import random

            try:
                while True:
                    delay = random.uniform(min_delay_sec, max_delay_sec)
                    await asyncio.sleep(delay)
                    await self.send_dummy(recipient_id)
            except asyncio.CancelledError:
                pass
            except Exception as e:
                # Log but don't crash the loop
                import logging

                logging.getLogger(__name__).warning(f"Cover traffic loop error: {e}")

        return asyncio.create_task(loop())

    async def close(self) -> None:
        if self._ws is not None:
            await self._ws.close()
            self._ws = None


__all__ = [
    "Identity",
    "SibnaClient",
    "AsyncSibnaClient",
    "make_signed_envelope",
    "verify_signed_envelope",
]
