"""
Sibna Protocol v3.0.2 — Transport/store adapters (Phase 1 / P-A).

Implementations of the ``sibna.protocols`` interfaces:

- ``RelayTransport`` — adapts ``AsyncSibnaClient`` (WebSocket relay +
  REST bundle directory) to the async frame ``Transport`` contract.
- ``LoopbackTransport`` / ``LoopbackHub`` — in-process pair for tests and
  embedding: frames are routed by the envelope ``recipient_id`` inside a
  shared hub, bundles are kept in a hub registry. No network, no server.
- ``InMemorySessionStore`` — RAM-only ``SessionStore`` (tests/ephemeral
  use; production MUST use an encrypting store, see ``protocols``).

These adapters carry bytes only; they never touch plaintext or keys.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from typing import Any, Dict, Optional

from .client import AsyncSibnaClient
from .errors import NetworkError


class InMemorySessionStore:
    """RAM-only SessionStore. NOT persistent and NOT encrypted.

    ``is_encrypted`` is False (values sit in plaintext RAM); the facade
    still permits secret-bearing exports here because RAM-only storage
    never writes secrets to disk (see ``Sibna._secrets_allowed``).
    """

    is_encrypted = False

    def __init__(self) -> None:
        self._data: Dict[str, bytes] = {}

    def load(self, peer_id: str) -> Optional[bytes]:
        return self._data.get(peer_id)

    def save(self, peer_id: str, state: bytes) -> None:
        self._data[peer_id] = bytes(state)

    def delete(self, peer_id: str) -> None:
        self._data.pop(peer_id, None)


class LoopbackHub:
    """Shared routing fabric for a set of ``LoopbackTransport`` endpoints."""

    def __init__(self) -> None:
        self._queues: Dict[str, "asyncio.Queue[bytes]"] = {}
        self._bundles: Dict[str, bytes] = {}
        # RT-03 monotonic anchors live HERE (hub-side), deliberately outside
        # any single facade's SessionStore so store snapshots/rollbacks
        # cannot rewrite them.
        self._anchors: Dict[str, int] = {}

    def queue_for(self, identity_hex: str) -> "asyncio.Queue[bytes]":
        q = self._queues.get(identity_hex)
        if q is None:
            q = asyncio.Queue()
            self._queues[identity_hex] = q
        return q

    def deliver(self, recipient_hex: str, frame: bytes) -> None:
        # Queues are created on demand so a frame sent before the peer
        # connects is buffered, mirroring relay offline queueing.
        self.queue_for(recipient_hex).put_nowait(frame)

    def publish_bundle(self, identity_hex: str, bundle: bytes) -> None:
        self._bundles[identity_hex] = bytes(bundle)

    def fetch_bundle(self, identity_hex: str) -> Optional[bytes]:
        # Claim semantics mirror the relay: fetching consumes (deletes) the
        # stored bundle so a second fetch cannot reuse the same OPK (RT-05).
        return self._bundles.pop(identity_hex, None)


class _LoopbackAnchorMixin:
    """Sync anchor surface shared by loopback transports (RT-03).

    Implements the SAME digest-bound CAS rules as the relay server:
    accept iff stored seq == expected_previous and new == expected+1;
    idempotent iff (seq,digest) exactly matches the stored record;
    otherwise raise RuntimeError (conflict)."""

    _hub: Any
    identity_hex: str

    def anchor_push(self, expected_previous: int, new_sequence: int, digest_hex: str) -> None:
        current = self._hub._anchors.get(self.identity_hex)
        cur_seq, cur_digest = current if current is not None else (0, "")
        if current is not None and new_sequence == cur_seq and digest_hex == cur_digest:
            return  # idempotent retry
        if cur_seq == expected_previous and new_sequence == expected_previous + 1:
            self._hub._anchors[self.identity_hex] = (new_sequence, digest_hex)
            return
        raise RuntimeError(
            f"anchor conflict: stored={current} expected_prev={expected_previous} new={new_sequence}"
        )

    def anchor_fetch(self) -> Optional[tuple[int, str]]:
        result: Optional[tuple[int, str]] = self._hub._anchors.get(self.identity_hex)
        return result


class LoopbackTransport(_LoopbackAnchorMixin):
    """In-process Transport + BundleDirectory endpoint bound to one identity."""

    def __init__(self, hub: LoopbackHub, identity_hex: str) -> None:
        self._hub = hub
        self.identity_hex = identity_hex.lower()
        self._closed = False

    async def connect(self) -> None:
        self._closed = False
        self._hub.queue_for(self.identity_hex)

    async def send_frame(self, frame: bytes) -> None:
        if self._closed:
            raise NetworkError("LoopbackTransport is closed")
        envelope = json.loads(frame.decode("utf-8"))
        recipient = envelope["recipient_id"]
        self._hub.deliver(recipient, frame)

    async def recv_frame(self) -> bytes:
        if self._closed:
            raise NetworkError("LoopbackTransport is closed")
        frame: bytes = await self._hub.queue_for(self.identity_hex).get()
        return frame

    async def close(self) -> None:
        self._closed = True

    # BundleDirectory -------------------------------------------------
    async def upload_bundle(self, bundle: bytes) -> None:
        self._hub.publish_bundle(self.identity_hex, bundle)

    async def fetch_bundle(self, user_id_hex: str) -> Optional[bytes]:
        result: Optional[bytes] = self._hub.fetch_bundle(user_id_hex.lower())
        return result


class RelayTransport:
    """Adapts ``AsyncSibnaClient`` to the frame Transport contract.

    The facade calls ``bind_identity`` + ``authenticate`` (via the hooks
    in ``Sibna.create``) before ``connect``. Incoming verified envelopes
    from the WebSocket receive loop are queued FIFO for ``recv_frame``;
    delivery acks are consumed internally, never surfaced as messages.
    """

    def __init__(self, server: str, pinned_cert: Optional[str] = None) -> None:
        self.client = AsyncSibnaClient(server=server, pinned_cert=pinned_cert)
        self._queue: "asyncio.Queue[Dict[str, Any]]" = asyncio.Queue()
        self._task: Optional[asyncio.Task[Any]] = None

    # -- identity binding (called by Sibna.create when present) -------
    def bind_identity(self, ed25519_private_key: bytes) -> None:
        self.client.generate_identity(private_key_bytes=ed25519_private_key)

    async def authenticate(self) -> str:
        return await self.client.authenticate()

    # -- Transport ------------------------------------------------------
    async def connect(self) -> None:
        if self._task is not None:
            return

        async def _on_message(envelope: Dict[str, Any]) -> None:
            # AsyncSibnaClient already verified the envelope signature
            # and filtered webrtc/dropped frames before invoking us.
            if "payload_hex" in envelope:
                await self._queue.put(envelope)

        self._task = asyncio.create_task(self.client.connect(on_message=_on_message))
        # connect() runs the receive loop forever; wait until the socket
        # is established (or the task dies) before reporting readiness.
        for _ in range(200):
            if self.client._ws is not None:  # same-package adapter
                return
            if self._task.done():
                exc = self._task.exception()
                raise NetworkError(f"Relay WebSocket connect failed: {exc!r}")
            await asyncio.sleep(0.05)
        raise NetworkError("Timed out waiting for relay WebSocket connect")

    async def send_frame(self, frame: bytes) -> None:
        envelope = json.loads(frame.decode("utf-8"))
        await self.client.send(envelope["recipient_id"], envelope["payload_hex"])

    # RT-03 anchor via the server storage-anchor API (device 0).
    async def anchor_push(
        self, expected_previous_sequence: int, new_sequence: int, snapshot_digest_hex: str
    ) -> None:
        if not getattr(self, "_anchor_registered", False):
            await self.client.register_storage_device(0)
            self._anchor_registered = True
        # Direct push (client.push_storage_anchor re-registers every call,
        # doubling protected-route traffic against the IP burst limit);
        # one retry on 429.
        assert self.client.identity is not None
        payload = {
            "user_id": self.client.identity.public_key_hex,
            "device_id": 0,
            "sequence_number": new_sequence,
            "expected_previous_sequence": expected_previous_sequence,
            "snapshot_digest": snapshot_digest_hex,
        }
        # Retry with backoff on 429: the relay's per-IP burst bucket is
        # shared across facades in tests/embeddings; snapshot persists are
        # frequent by design (confirmed-push), so transient saturation
        # must not fail the operation while the window clears.
        delay = 0.6
        for _attempt in range(4):
            try:
                await self.client._request("POST", "/v1/storage/anchor", payload=payload, auth=True)
                return
            except NetworkError as exc:
                if exc.status_code != 429 or _attempt == 3:
                    raise
                await asyncio.sleep(delay)
                delay *= 2

    async def anchor_fetch(self) -> Optional[tuple[int, str]]:
        record = await self.client.fetch_storage_anchor_record(0)
        return record

    async def recv_frame(self) -> bytes:
        envelope = await self._queue.get()
        return json.dumps(envelope).encode("utf-8")

    async def close(self) -> None:
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None
        await self.client.close()

    # BundleDirectory --------------------------------------------------
    async def upload_bundle(self, bundle: bytes) -> None:
        await self.client.upload_prekey(bundle.hex())

    async def fetch_bundle(self, user_id_hex: str) -> Optional[bytes]:
        bundles = await self.client.fetch_prekeys(user_id_hex)
        if not bundles:
            return None
        return bytes.fromhex(bundles[0])


class LoopbackHubV4:
    """Routing fabric for ``LoopbackTransportV4`` (mailbox-token addressed)."""

    def __init__(self) -> None:
        self._queues_by_token: Dict[str, "asyncio.Queue[bytes]"] = {}
        # Multiple bundles per identity (OPK pool), mirroring the relay's
        # per-bundle keys; fetch claims (pops) exactly one (RT-05).
        self._bundles: Dict[str, list[bytes]] = {}
        self._anchors: Dict[str, int] = {}  # RT-03: hub-side monotonic anchors

    def bind_token(self, token_hex: str, queue: "asyncio.Queue[bytes]") -> None:
        self._queues_by_token[token_hex.lower()] = queue

    def deliver(self, token_hex: str, frame: bytes) -> None:
        q = self._queues_by_token.get(token_hex.lower())
        if q is None:
            q = asyncio.Queue()
            self._queues_by_token[token_hex.lower()] = q
        q.put_nowait(frame)

    def publish_bundle(self, identity_hex: str, bundle: bytes) -> None:
        self._bundles.setdefault(identity_hex.lower(), []).append(bytes(bundle))

    def fetch_bundle(self, identity_hex: str) -> Optional[bytes]:
        # Claim semantics (RT-05): pop one bundle so the same OPK bundle
        # cannot be fetched twice from this hub.
        queue = self._bundles.get(identity_hex.lower())
        if not queue:
            return None
        return queue.pop(0)


class LoopbackTransportV4(_LoopbackAnchorMixin):
    """In-process Wire v4 Transport + BundleDirectory (tests/embedding).

    Rate tokens are accepted without verification (loopback trust domain);
    mailbox routing is by the envelope's raw ``mailbox_token`` field.
    """

    def __init__(self, hub: LoopbackHubV4, identity_hex: str) -> None:
        self._hub = hub
        self.identity_hex = identity_hex.lower()
        self._queue: "asyncio.Queue[bytes]" = asyncio.Queue()
        self._closed = False

    async def connect(self) -> None:
        self._closed = False

    async def register_mailbox_tokens(self, token_hexes: list[str]) -> None:
        for token_hex in token_hexes:
            self._hub.bind_token(token_hex, self._queue)

    async def register_mailboxes(self, token_hashes: list[str], epoch: int) -> None:
        return None  # loopback: registration is a no-op (hub-local trust)

    async def issue_rate_tokens(self, commitments: list[str]) -> None:
        return None  # loopback: tokens are not verified

    async def send_frame(self, frame: bytes) -> None:
        if self._closed:
            raise NetworkError("LoopbackTransportV4 is closed")
        envelope = json.loads(frame.decode("utf-8"))
        self._hub.deliver(envelope["mailbox_token"], frame)

    async def recv_frame(self) -> bytes:
        if self._closed:
            raise NetworkError("LoopbackTransportV4 is closed")
        return await self._queue.get()

    async def close(self) -> None:
        self._closed = True

    async def upload_bundle(self, bundle: bytes) -> None:
        self._hub.publish_bundle(self.identity_hex, bundle)

    async def fetch_bundle(self, user_id_hex: str) -> Optional[bytes]:
        result: Optional[bytes] = self._hub.fetch_bundle(user_id_hex)
        return result

    async def fetch_bundle_with_token(
        self, user_id_hex: str, rate_token_hex: str
    ) -> Optional[bytes]:
        result2: Optional[bytes] = self._hub.fetch_bundle(user_id_hex)
        return result2


class RelayTransportV4:
    """Wire v4 relay adapter: JWT only on the control plane (issue/register/
    upload via ``AsyncSibnaClient``); data plane (send/fetch/poll) uses
    blind rate tokens / mailbox capability tokens and NO JWT
    (WIRE_V4_SPECIFICATION.md §11). Receiving is polling-based in v4.0
    (live WS push is a later profile revision)."""

    def __init__(self, server: str, pinned_cert: Optional[str] = None) -> None:
        self.client = AsyncSibnaClient(server=server, pinned_cert=pinned_cert)
        self._tokens: list[str] = []
        self._buffer: list[dict[str, Any]] = []
        self._closed = False

    def bind_identity(self, ed25519_private_key: bytes) -> None:
        self.client.generate_identity(private_key_bytes=ed25519_private_key)

    async def authenticate(self) -> str:
        return await self.client.authenticate()

    async def connect(self) -> None:
        self._closed = False

    async def register_mailboxes(self, token_hashes: list[str], epoch: int) -> None:
        await self.client._request(
            "POST",
            "/v4/mailboxes/register",
            payload={"token_hashes": token_hashes, "epoch": epoch},
            auth=True,
        )

    async def register_mailbox_tokens(self, token_hexes: list[str]) -> None:
        self._tokens = list(token_hexes)

    async def issue_rate_tokens(self, commitments: list[str]) -> None:
        await self.client._request(
            "POST",
            "/v4/tokens/issue",
            payload={"commitments": commitments},
            auth=True,
        )

    async def upload_bundle(self, bundle: bytes) -> None:
        await self.client._request(
            "POST",
            "/v4/prekeys/upload",
            payload={"bundle_hex": bundle.hex()},
            auth=True,
        )

    async def fetch_bundle_with_token(
        self, user_id_hex: str, rate_token_hex: str
    ) -> Optional[bytes]:
        data = await self.client._request(
            "GET",
            f"/v4/prekeys/{user_id_hex}",
            auth=False,
            extra_headers={"x-sibna-rate-token": rate_token_hex},
        )
        bundles = data.get("bundles_hex") or []
        return bytes.fromhex(bundles[0]) if bundles else None

    async def fetch_bundle(self, user_id_hex: str) -> Optional[bytes]:
        # v4 directory fetch always requires a rate token; the facade
        # supplies one via fetch_bundle_with_token. This fallback exists
        # for protocol-shape compatibility and fails closed without one.
        raise NetworkError("v4 bundle fetch requires a blind rate token")

    # RT-03 anchor via the server storage-anchor API (device 0).
    async def anchor_push(
        self, expected_previous_sequence: int, new_sequence: int, snapshot_digest_hex: str
    ) -> None:
        if not getattr(self, "_anchor_registered", False):
            await self.client.register_storage_device(0)
            self._anchor_registered = True
        # Direct push (client.push_storage_anchor re-registers every call,
        # doubling protected-route traffic against the IP burst limit);
        # one retry on 429.
        assert self.client.identity is not None
        payload = {
            "user_id": self.client.identity.public_key_hex,
            "device_id": 0,
            "sequence_number": new_sequence,
            "expected_previous_sequence": expected_previous_sequence,
            "snapshot_digest": snapshot_digest_hex,
        }
        # Retry with backoff on 429: the relay's per-IP burst bucket is
        # shared across facades in tests/embeddings; snapshot persists are
        # frequent by design (confirmed-push), so transient saturation
        # must not fail the operation while the window clears.
        delay = 0.6
        for _attempt in range(4):
            try:
                await self.client._request("POST", "/v1/storage/anchor", payload=payload, auth=True)
                return
            except NetworkError as exc:
                if exc.status_code != 429 or _attempt == 3:
                    raise
                await asyncio.sleep(delay)
                delay *= 2

    async def anchor_fetch(self) -> Optional[tuple[int, str]]:
        record = await self.client.fetch_storage_anchor_record(0)
        return record

    async def send_frame(self, frame: bytes) -> None:
        envelope = json.loads(frame.decode("utf-8"))
        try:
            await self.client._request("POST", "/v4/messages/send", payload=envelope, auth=False)
        except NetworkError as exc:
            if exc.status_code == 409:
                return  # dedup hit: already delivered (idempotent retry)
            raise

    async def recv_frame(self) -> bytes:
        while not self._closed:
            if self._buffer:
                return json.dumps(self._buffer.pop(0)).encode("utf-8")
            for token in self._tokens:
                # RT-07: capability token travels in a header, never the URL.
                data = await self.client._request(
                    "GET",
                    "/v4/mailbox/inbox",
                    auth=False,
                    extra_headers={"x-sibna-mailbox-token": token},
                )
                messages = data.get("messages") or []
                # RT-10: server stores only the token_id hash in the
                # envelope; re-inject the raw token we presented (sealed
                # AD verification at the receiver needs the raw value).
                for env in messages:
                    env["mailbox_token"] = token
                self._buffer.extend(messages)
                if self._buffer:
                    break
            if not self._buffer:
                await asyncio.sleep(0.25)
        raise NetworkError("RelayTransportV4 is closed")

    async def close(self) -> None:
        self._closed = True


__all__ = [
    "InMemorySessionStore",
    "LoopbackHub",
    "LoopbackTransport",
    "RelayTransport",
    "LoopbackHubV4",
    "LoopbackTransportV4",
    "RelayTransportV4",
]
