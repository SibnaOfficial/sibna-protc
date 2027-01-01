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
        return self._bundles.get(identity_hex)


class LoopbackTransport:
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
        return await self._hub.queue_for(self.identity_hex).get()

    async def close(self) -> None:
        self._closed = True

    # BundleDirectory -------------------------------------------------
    async def upload_bundle(self, bundle: bytes) -> None:
        self._hub.publish_bundle(self.identity_hex, bundle)

    async def fetch_bundle(self, user_id_hex: str) -> Optional[bytes]:
        return self._hub.fetch_bundle(user_id_hex.lower())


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


__all__ = [
    "InMemorySessionStore",
    "LoopbackHub",
    "LoopbackTransport",
    "RelayTransport",
]
