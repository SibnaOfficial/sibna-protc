"""
HTTP-level tests for the server storage anchor (real Rust relay server).

Covers the two defects found in review:
1. GET /v1/storage/anchor used to require a `user_id` path parameter that
   the route does not contain — fetch via the Python client must work.
2. Push used to overwrite unconditionally — the server must now enforce
   monotonicity (higher accepted, equal idempotent, lower rejected 409)
   and require a registered device (identity-signed device link).
"""

from __future__ import annotations

import pytest
import requests

from sibna.errors import NetworkError
from test_integration_full_flow import ALICE_SEED, _make_client, _start_server, _stop_server


@pytest.fixture(scope="module")
def server_url():
    proc = _start_server()
    yield _start_server.server_url
    _stop_server(proc)


def test_anchor_fetch_and_monotonic_push(server_url):
    client = _make_client(server_url, ALICE_SEED)
    device_id = 4242

    # Nothing anchored yet.
    assert client.fetch_storage_anchor(device_id) is None

    # Push 1 (auto-registers the device), fetch returns it via GET
    # (claims.sub identity — the route has no user_id path param).
    client.push_storage_anchor(
        device_id, expected_previous_sequence=0, new_sequence=1, snapshot_digest="0" * 64
    )
    assert client.fetch_storage_anchor(device_id) == 1

    # Lower sequence must be rejected and must not lower the anchor.
    with pytest.raises(NetworkError):
        client.push_storage_anchor(device_id, 1, 0, "0" * 64)
    assert client.fetch_storage_anchor(device_id) == 1

    # Equal sequence is an idempotent retry: accepted, value unchanged.
    client.push_storage_anchor(device_id, 1, 1, "0" * 64)
    assert client.fetch_storage_anchor(device_id) == 1

    # Higher sequence advances the anchor.
    client.push_storage_anchor(device_id, 1, 2, "0" * 64)
    assert client.fetch_storage_anchor(device_id) == 2


def test_anchor_push_requires_registered_device(server_url):
    client = _make_client(server_url, ALICE_SEED)
    device_id = 7777
    headers = {"Authorization": f"Bearer {client.jwt_token}"}

    # Raw push for an unregistered device is forbidden.
    r = requests.post(
        f"{server_url}/v1/storage/anchor",
        json={
            "user_id": client.identity.public_key_hex,
            "device_id": device_id,
            "sequence_number": 1,
            "expected_previous_sequence": 0,
            "snapshot_digest": "0" * 64,
        },
        headers=headers,
        timeout=10,
    )
    assert r.status_code == 403

    # After identity-signed registration the same push succeeds.
    client.register_storage_device(device_id)
    r = requests.post(
        f"{server_url}/v1/storage/anchor",
        json={
            "user_id": client.identity.public_key_hex,
            "device_id": device_id,
            "sequence_number": 1,
            "expected_previous_sequence": 0,
            "snapshot_digest": "0" * 64,
        },
        headers=headers,
        timeout=10,
    )
    assert r.status_code == 200
    assert client.fetch_storage_anchor(device_id) == 1
