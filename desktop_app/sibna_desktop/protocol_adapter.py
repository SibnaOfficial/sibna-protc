"""Protocol adapter for the Sibna desktop app.

Wraps the official Python SDK (`sdks/python/sibna`) so the desktop UI
can: create identities, exchange prekey bundles, perform the X3DH
handshake (with out-of-band identity pinning), and exchange
Double-Ratchet encrypted messages.

Test-only deterministic identities are used (documented in
README.md); production code should supply real identities.
"""
from __future__ import annotations

import hashlib
from typing import Optional

from sibna import (
    PreKeyBundle,
    Session,
    X25519KeyPair,
    derive_identity_keys,
    generate_peer_bundle,
)
from sibna.errors import ValidationError


def make_participant(name: str):
    """Create a deterministic (test-only) identity for a participant."""
    seed = hashlib.sha256(name.encode()).digest()
    ed, x = derive_identity_keys(seed)
    root_seed = hashlib.sha256((name + "-root").encode()).digest()
    root_ed, _ = derive_identity_keys(root_seed)
    spk = X25519KeyPair.generate()
    onetime = X25519KeyPair.generate()
    return {
        "name": name,
        "ed": ed,
        "x": x,
        "root_ed": root_ed,
        "spk": spk,
        "onetime": onetime,
    }


def build_bundle(participant: dict) -> PreKeyBundle:
    """Build a signed PreKeyBundle for another participant."""
    return generate_peer_bundle(
        identity_ed=participant["ed"],
        identity_x25519=participant["x"],
        signed_prekey=participant["spk"],
        onetime_prekey=participant["onetime"],
        device_id_bytes=bytes(16),
        root_identity_key=participant["ed"].public_key,
    )


class Participant:
    """A protocol participant with an optional established session."""

    def __init__(self, name: str):
        self.name = name
        self.data = None
        self.session = None
        self.bundle_received = None
        self.other: "Participant | None" = None

    def link(self, other: "Participant"):
        self.other = other
        other.other = self

    def create_identity(self):
        self.data = make_participant(self.name)
        return self.data

    def exchange_bundle(self, peer: "Participant"):
        """Send our bundle to the peer and adopt their bundle."""
        if self.data is None:
            raise ValidationError("Create identity keys first")
        bundle = build_bundle(self.data)
        peer.bundle_received = bundle
        return bundle

    def establish_session(self, peer: "Participant"):
        """Alice (initiator) and Bob (responder) perform X3DH."""
        if self.bundle_received is None or peer.bundle_received is None:
            raise ValidationError("Exchange prekey bundles first")

        a_data = self.data
        b_data = peer.data

        # Initiator side (Alice).
        eph = X25519KeyPair.generate()
        alice = Session()
        eph_pub = alice.initiate_as_initiator(
            identity=a_data["x"],
            ephemeral=eph,
            peer_bundle=self.bundle_received,
            expected_identity_key=b_data["ed"].public_key,
            expected_x25519_identity_key=b_data["x"].public_key,
        )
        self.session = alice

        # Responder side (Bob).
        bob = Session()
        bob.initiate_as_responder(
            identity=b_data["x"],
            signed_prekey=b_data["spk"],
            onetime_prekey=b_data["onetime"],
            peer_identity=a_data["x"].public_key,
            peer_ephemeral=eph_pub,
        )
        peer.session = bob
        return self.session

    def send_message(self, text: str) -> bytes:
        if self.session is None:
            raise ValidationError("Establish a session first")
        return self.session.encrypt(text.encode())

    def decrypt_message(self, ct: bytes) -> str:
        if self.session is None:
            raise ValidationError("Establish a session first")
        return self.session.decrypt(ct).decode()
