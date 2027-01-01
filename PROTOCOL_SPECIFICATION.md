# Sibna Protocol Specification - v3.0.2

---

## 1. Definitions

**MUST** — mandatory for security or interoperability.  
**SHOULD** — recommended, non-mandatory.  
**MAY** — optional.

---

## 2. Key Agreement: X3DH

### 2.1 Key Types

| Type | Algorithm | Lifespan |
|------|-----------|----------|
| Identity Key (IK) | Ed25519 + X25519 (dual-key) | Permanent |
| Signed Prekey (SPK) | X25519, signed by Ed25519 IK | ≤ 30 days |
| One-Time Prekey (OPK) | X25519 | Single use |
| Ephemeral Key (EK) | X25519 | Single handshake |
| Post-Quantum Key | ML-KEM-768 (FIPS 203) | Tied to SPK rotation |

### 2.2 SPK Signature

The initiator MUST verify the SPK signature before any DH computation:

```
spk_signature = Ed25519.Sign(IK_B.private, "SibnaSignedPreKey_v3" || SPK_B.public)
```

Bundles with an invalid SPK signature MUST be rejected.

### 2.3 Handshake Steps

```
Alice (Initiator)                           Bob (Responder)
─────────────────────────────────────────────────────────
1. Fetch prekey bundle; verify, BEFORE any DH computation:
   - SPK signature against IK_B (§2.2);
   - whole-bundle signature over `signing_bytes()` (binds X25519 identity key, one-time prekey, expiry, device binding and PQ key to IK_B);
   - device-binding signature when a root identity key is present;
   - PQ-key signature when PQ material is present;
   - bundle expiry (`expiration` MUST NOT be in the past);
   - optional out-of-band identity pinning: when the caller supplies an expected Ed25519/X25519 identity, a mismatch MUST abort the handshake.
2. Generate random EK_A.
3. [PQC] (ss_kem, ct_kem) = ML-KEM-768.Enc(SPK_B.pq_pk)
4. Compute DH:
     dh1 = DH(IK_A.x25519, SPK_B)
     dh2 = DH(EK_A, IK_B.x25519)
     dh3 = DH(EK_A, SPK_B)
     dh4 = DH(EK_A, OPK_B)  [if present]
5. Transcript hash:
     T_internal = BLAKE3(IK_A || EK_A || IK_B || SPK_B || OPK_B ||
                          device_id_A || device_id_B)
     T = HKDF-SHA256-Extract(salt=transcript_hash_ext, ikm=T_internal)
         with info="SibnaX3DH_TranscriptBind_v3"
6. Derive session key:
     SK = HKDF-SHA256(salt=T, ikm=dh1 || dh2 || dh3 || dh4 || ss_kem)
```

`transcript_hash_ext` is `[0u8; 32]` for relay-mediated connections. For direct P2P it carries the P2P handshake transcript.

### 2.4 Associated Data

```text
AD = IK_A.ed25519_public || IK_B.ed25519_public
```

**Implementation status:** reserved. Neither the Rust core nor the Python SDK currently constructs this AD; session encryption uses caller-supplied AD (default empty). Implementations MUST NOT claim §2.4 binding until both sides enforce it.

---

## 3. Double Ratchet

### 3.1 Symmetric Ratchet

```
message_key[n]  = HMAC-SHA256(chain_key[n], 0x01)
chain_key[n+1]  = HMAC-SHA256(chain_key[n], 0x02)
```

`message_key` is zeroized immediately after use.

### 3.2 DH Ratchet

```
(root_key', chain_key') = HKDF-SHA256(
    salt = root_key,
    ikm  = DH(local_ratchet_key, remote_ratchet_key),
    info = "SibnaRatchet_v3",
    len  = 64,
)
```

### 3.3 Message Header

Default wire layout (all fields little-endian) — **plaintext header**
(both Rust core default mode and Python SDK):

```text
header(56) || frame_header(24) || nonce(12) || ciphertext || tag(16)
header        = dh_public(32) || message_number(8) || previous_chain_length(8) || timestamp(8)
frame_header  = message_number(8) || timestamp(8) || padding(8)   (Encryptor frame)
```

The Rust core additionally supports an encrypted-header mode
(`nonce(12) || encrypted_header(56) || tag(16) || frame...`) when
enabled; the Python SDK does not implement it, so the two are
interoperable only in the default plaintext-header mode. Receivers
MUST NOT fall back from encrypted-header to plaintext parsing when
header encryption was negotiated.

**Validation rules:**

- `dh_public` MUST NOT be all zeros and MUST pass the X25519 low-order/non-canonical denylist (implementations run every peer DH through a contributory-output check; non-contributory/zero outputs are rejected).
- `message_number` MUST be ≤ 1 000 000 000 000, checked BEFORE any ratchet work (bounds pre-authentication derivation cost).
- `timestamp == 0` is rejected; timestamps more than 300 s in the future are rejected. **There is no past-age rejection**: legitimately delayed messages (offline queue up to 7 days, store-and-forward) must decrypt regardless of age. Replay is prevented by per-session sequence tracking + skipped-key consumption, expiration by the relay queue TTL.
- `previous_chain_length` (Pn) MUST be honored: on a DH-ratchet step the receiver skips-and-stores remaining keys of the previous chain up to Pn and MUST NOT discard the skipped-key cache.

### 3.4 Skipped Message Keys

Up to `MAX_SKIPPED_MESSAGES = 2000` out-of-order message keys are cached and are single-use: removed on first use. **No time-based expiry is enforced** by either implementation (keys are bounded by count and consumed single-use); do not rely on an 86400 s expiry.

### 3.5 DH Key Persistence

The X25519 ratchet private scalar is never written to disk. `dh_local_serde` serializes `None` unconditionally. After a load, `dh_local` is `None`:

- Rust: state restoration primes a fresh ratchet on load.
- Python: the next DH-ratchet step on decrypt fails closed with a typed rekey error (it must not silently invent a scalar); encrypt-side fresh-pair generation applies when no sending chain exists. Restored sessions that need a DH step on receive MUST re-handshake. **Facade exception (Phase 1 / P-A):** `Session.export_state(include_private_dh=True)` may include the current DH scalar for stores that encrypt at rest (the libsignal SessionRecord persistence model; the scalar never appears on the wire). The default export remains scalar-free, and scalar-free restored state keeps the fail-closed behavior above. The Rust core is unchanged.

### 3.6 Cover Traffic

Cover traffic provides traffic analysis resistance by sending encrypted dummy packets at exponentially distributed intervals (Poisson process). The mean delay is 5 seconds.

**Implementation status:** Rust core, behind the `p2p` feature. Dummy envelopes now use the exact relay canonical signature (§4.1) and are sent through the authenticated relay client (JWT challenge-response, §5), so the server accepts and queues them identically to real traffic — verified end-to-end by `tests/cover_traffic_tests.rs` (`cover_dummy_envelope_accepted_and_queued`). **Python SDK (corrected, Phase 0 F3):** the Python clients expose only a *transport-level* dummy (`send_dummy`/`start_cover_traffic_loop` in `sdks/python/sibna/client.py`) with an **empty payload** and a visible `is_dummy` flag — it is trivially distinguishable from real ratchet traffic and is **not** cover traffic in the sense of this section. Session-bound cover traffic for Python is **Planned** (Wire v4 / Reliability phase); do not claim traffic-analysis resistance from the Python dummy.

**Properties:**

- Dummy packets are encrypted with the same Double Ratchet as real messages.
- The recipient silently ignores packets that decrypt to empty plaintext.
- Each dummy packet is addressed to a random 32-byte recipient ID to prevent fingerprinting.
- Dummy envelopes use the same authenticated canonical form as real envelopes (§4.1); `is_dummy` is transport metadata not covered by the signature and dropped by the server, so dummies are indistinguishable at the relay.
- Inter-packet delays follow an exponential distribution with configurable mean.

### 3.7 Key Rotation

**Status: partial.** Signed-prekey rotation is implemented only as a
background task in the Rust core (P2P feature); there is no
encrypt-time age check, the relay upload step in that task is a no-op,
and one-time-prekey replenishment (`replenish_onetime_prekeys`) has no
callers. Applications MUST rotate/replenish prekeys explicitly
(upload fresh bundles) and MUST NOT assume automatic rotation.

---

## 4. Envelope Signing (Relay)

### 4.1 Canonical Signed Payload

```
canonical = u64_be(len(recipient_id)) || recipient_id_bytes
         || u64_be(len(message_id))   || message_id_bytes
         || u64_be(len(payload_hex))  || payload_hex_bytes
         || u64_be(len(sender_id))    || sender_id_bytes
```

Length-prefix encoding prevents field-boundary reinterpretation. Concatenation without delimiters (used prior to v3.0.1) is invalid.

Relay enforcement (both HTTP `POST /v1/messages/send` and WebSocket):

- The envelope `sender_id` MUST equal the authenticated JWT subject of the connection/request; envelopes claiming another sender are rejected.
- The Ed25519 signature over the canonical form above MUST verify before routing.
- Replay deduplication is scoped `sender:recipient:message_id`, is checked/inserted **only after** signature verification (an unverified envelope can never poison a victim's message_id), and expires after 48 h.
- `timestamp` and `compressed` are NOT part of the canonical form: the server re-stamps `timestamp` on receipt; flipping `compressed` can only cause a decryption/decompression failure at the receiver, not a forgery.

### 4.2 WebRTC Signals

Same length-prefixed canonical form with fields: `recipient_id`, `payload_hex` (signed with the connection's identity key). The Python SDK client deliberately drops inbound `webrtc` frames (fail-closed) because they carry no sender binding the client can verify.

---

## 5. Server Authentication

1. Client requests a 32-byte random challenge.
2. Server stores ONLY `HMAC-SHA256(jwt_secret, challenge_hex)` plus expiry (60 s) — the plaintext challenge is never persisted.
3. Client signs the **domain-separated** payload with Ed25519:
   `Sign(IK.private, "SibnaAuthChallenge_v1\x00" || challenge_bytes)`.
   Signing the raw challenge is INVALID (cross-protocol signature reuse against the shared identity key).
4. Every prove attempt burns the pending challenge (one attempt per challenge, any outcome). The server verifies the stored HMAC (constant-time) and the Ed25519 signature, then issues a JWT (HS256, 24 h expiry, `exp` required).

`SIBNA_JWT_SECRET` is **fail-closed in all modes**: the server refuses to start unless it is set to ≥ 32 bytes, regardless of `SIBNA_ENV`. The sole exception is explicit local development with `SIBNA_ALLOW_EPHEMERAL_SECRET=1` (random per-boot secret; all sessions invalidated on restart; never for a deployed relay).

### 5.1 Prekey endpoints

- `POST /v1/prekeys/upload` requires a valid JWT. Uploads are rate-limited per caller.
- `GET /v1/prekeys/{user_id}` requires a valid JWT (bundles are public signed data, but unauthenticated fetch-and-consume allowed prekey-starvation DoS). At most **one** one-time bundle is returned and claimed (deleted) per request; the last-resort bundle is returned only when no one-time bundle remains and is never deleted by fetch.
- `DELETE /v1/prekeys/{user_id}` requires the JWT subject to equal `{user_id}`.

---

## 6. P2P Handshake

### 6.1 Peer Identity Verification

Set `P2pConfig::expected_peer_identity` to the peer's Ed25519 public key. **Both sides enforce it (Rust and Python):**

- Initiator: rejects a stealth bundle whose `responder_ed25519_pub` differs from the expected identity, **and** cross-checks stealth `responder_ed25519_pub`/`responder_x25519_pub` against the signed bundle's `identity_key`/`x25519_identity_key` (a transport MITM cannot claim the expected identity in stealth metadata while presenting its own bundle).
- Responder: rejects a stealth envelope whose `initiator_ed25519_pub` differs from the expected identity when one is configured.

The X3DH transcript hash is bound into the handshake on both sides (`transcript_hash_ext` in `x3dh_initiator`/`x3dh_responder`), with the signed-prekey public key as the transcript's fourth component. Applications MUST still pin identities out-of-band (safety numbers). **As of v3.0.2, both Rust and Python use the identical canonical wire format (see §6.4), enabling full Rust↔Python P2P interop.**

Leave this field `None` only for anonymous mDNS discovery. In that case, verify safety numbers interactively after connection.

### 6.2 Handshake Key Derivation

Canonical form (both implementations MUST use exactly this):

```text
shared = X25519(our_ephemeral.private, peer_ephemeral.public)
K      = HKDF-SHA256(salt=b"SibnaHandshake_v4", ikm=shared,
                     info=b"SibnaSimpleKdf_SHA256", len=32)
```

(Rust: `SimpleKdf::derive_sha256(shared, b"SibnaHandshake_v4")`; Python: `derive_handshake_key` with the same salt/info.) `K` encrypts `StealthBundle`, `StealthEnvelope`, and `OkSignal`, each with an independent random nonce. The earlier `SibnaHandshake_v3` text and the Python `salt=None` variant were divergences and are superseded by this section.

### 6.3 Group Messaging (Sender Keys)

Specified here because the implementations ship it: per-sender chains, HKDF-derived message keys, Ed25519-signed messages, epoch + key-id rollback checks.

- **Canonical `GroupMessage` wire format (both implementations, byte-identical):**
  `group_id(32) || sender_key_id(u32 LE) || message_number(u32 LE) || epoch(u64 LE) || timestamp(u64 LE) || ct_len(u32 LE) || ciphertext || sig_len(u32 LE) || signature(64)`.
  Parsers are bounds-checked with exact-consumption semantics and require a 64-byte signature. (Earlier Rust used bincode struct serialization here, which did not match Python; that divergence is fixed — manual format on both sides.)
- **Mandatory signing:** `encrypt` fails closed without a signing key/identity on both implementations; receivers reject unsigned messages. The signature covers `signable_bytes()` (same construction both sides: `group_id || sender_key_id || message_number || epoch || timestamp || SHA-256(ciphertext)`).
- **Python (current):** `SenderKeyMessage` v2 carries and signs (`SibnaGroupKeyDistribute_v2\x00 || group_id || sender_pub || recipient_pub || ephemeral_pub || key_id || sender_message_number || timestamp || len(enc_key)||enc_key`): group match, intended-recipient match, membership (when populated), exact sender chain index, distribution freshness (≤300 s future, ≤3600 s old — mirrors Rust `validate()`), and 7-day key expiry are enforced on install; decrypt is transactional (state commits only after AEAD success), replays rejected, gaps bounded (2000), skipped keys cached single-use.
- **Rust:** distribution wire format v2 identical to Python (ephemeral/recipient/sender-message-number bound in the signature; `process_key_distribution` enforces `validate()` incl. the freshness window, group/recipient/membership/rollback/exact-index, and requires the out-of-band ephemeral parameter to equal the *signed* ephemeral key, which is the key actually used for DH), `MAX_GROUP_SIZE = 1000` (Python: 256), decrypt is transactional since the 2026-12 audit but has no skipped-key cache (older out-of-order messages are rejected).
- **Explicit sender-key rotation (both):** when a sender key reaches 1000 messages or expires, `encrypt` fails closed (`Expired` / rotation-required) instead of rotating silently. The caller must rotate explicitly (`rotate_sender_key`) and redistribute (`create_key_distribution` / `get_key_distribution_message`) — silent rotation previously stranded receivers on the old key. `remove_member` likewise does not rotate implicitly; after a removal the caller must rotate + redistribute before encrypting again.
- **Interoperability is verified:** committed cross-language vectors (`tests/group_interop_vectors.json`, generated by each implementation and verified by the other in `tests/group_interop_tests.rs` and `sdks/python/tests/test_group_interop.py`) plus runtime fixture exchange in the interop runner (`run_interop.sh` / `run_interop.ps1`, steps 5–7). Known residual divergence: Rust still lacks Python's skipped-key cache, so out-of-order delivery that Python accepts may be rejected by a Rust receiver.

### 6.4 Canonical P2P Wire Format (v3.0.2+)

Both Rust and Python implementations use the exact same wire format for P2P handshake messages. This ensures full interoperability between implementations.

#### Frame Format
```
[4 bytes: uint32 LE frame length][N bytes: payload]
```
- Frame length: uint32 LE, payload length only (excludes the 4-byte length prefix)
- Max frame size: 10 MB (10 * 1024 * 1024 bytes)
- Payload contains: message_type (u8) + message-specific payload

#### Message Types
| Type | Value | Direction | Description |
|------|-------|-----------|-------------|
| Hello | 0x00 | Initiator → Responder | Ephemeral key + device ID |
| Bundle | 1 | Responder → Initiator | Encrypted StealthBundle |
| Envelope | 2 | Initiator → Responder | Encrypted StealthEnvelope |
| Ok | 3 | Responder → Initiator | Handshake complete confirmation |
| Error | 255 | Either → Other | Error signal |

#### Message Formats

**Hello (type 0x00)** — Initiator → Responder
```
[1 byte: msg_type=0x00][1 byte: version][32 bytes: ephemeral_pub][16 bytes: device_id]
```
- version: u8 (protocol version, currently 4)
- ephemeral_pub: 32 bytes (X25519 public key, raw bytes)
- initiator_device_id: 16 bytes (device identifier)

**Bundle (type 1)** — Responder → Initiator
```
[1 byte: msg_type=1][32 bytes: ephemeral_pub][4 bytes LE: enc_bundle_len][N bytes: encrypted_bundle]
```

**Envelope (type 2)** — Initiator → Responder
```
[1 byte: msg_type=2][4 bytes LE: enc_env_len][N bytes: encrypted_envelope]
```

**Ok (type 3)** — Responder → Initiator
```
[1 byte: msg_type=3][4 bytes LE: ok_len][N bytes: encrypted_ok]
```

**Error (type 255)** — Either direction
```
[1 byte: msg_type=255][4 bytes LE: reason_len][N bytes: reason_string_utf8]
```

#### Handshake Crypto (matches §6.2)
- Transport key: `HKDF-SHA256(salt=b"SibnaHandshake_v4", ikm=shared, info=b"SibnaSimpleKdf_SHA256", len=32)`
- Bundle AD: `b"handshake_bundle"`
- Envelope AD: `b"handshake_envelope"`
- Ok AD: `b"handshake_ok"`

#### Frame Encoding/Decoding
```rust
fn encode_frame(payload: &[u8]) -> Vec<u8> {
    let len = payload.len() as u32;
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&len.to_le_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn decode_frame(buf: &[u8]) -> Result<&[u8], Error> {
    if buf.len() < 4 { return Err(Error::TooShort); }
    let len = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if len > MAX_FRAME_BYTES { return Err(Error::TooLarge); }
    if buf.len() < 4 + len { return Err(Error::Truncated); }
    Ok(&buf[4..4+len])
}
```

---

## 7. Storage

### 7.1 File Layout

```text
{db_path}           — encrypted payload (ChaCha20-Poly1305)
{db_path}.salt      — Rust only: 32-byte Argon2id salt (header: b"SIBNA_SALT_V1")
{db_path}.manifest  — rollback-protection manifest (Rust: `{db_path}` with extension replaced by `.manifest`; Python: `{db_path}.manifest` appended)
{db_path}.counter   — authenticated monotonic sequence anchor: seq(u64 LE) || HMAC-SHA256(domain || device_id || seq) (40 bytes, Rust) / seq || HMAC(mac_subkey, domain || seq) (Python); written atomically after blob+manifest, mandatory on load
```

- **Rust core:** payload is bincode; the storage key is derived with Argon2id from the master password + persisted salt when a password is configured. Load **refuses** to proceed if the manifest is missing.
- **Python SDK:** payload is JSON; the 32-byte encryption key is caller-supplied (password-derived keys go through `_derive_storage_key`, which uses real Argon2id via `argon2-cffi` — 64 MiB / 3 iterations / parallelism 4 — and fails closed if `argon2-cffi` is unavailable; there is no HKDF fallback). The salt is embedded in the blob header and authenticated via AEAD associated data (`SibnaUnifiedStore_v1 || salt`). AEAD and manifest-MAC use separate HKDF subkeys (`SibnaStorageEnc_v2`, `SibnaStorageMac_v2`) — never the same key. `sequence_number` is REQUIRED on every save; format `version` and optional `device_id` are verified on load; blob size is capped (64 MiB).

### 7.2 Manifest

```text
struct StorageManifest {
    version:         u32,
    sequence_number: u64,
    blob_hash:       [u8; 32],  // SHA-256(encrypted blob)
    manifest_mac:    [u8; 32],  // HMAC-SHA256(v||seq||hash, key=manifest subkey)
}
```

Save order is crash-safe and atomic per file: all three files are staged as fsynced temp files first (blob, manifest, counter), the external anchor is pushed, and only then are the renames committed (blob → manifest → counter). If the anchor push fails, the save aborts with the previously committed store fully intact; a successful push followed by a crash before the renames leaves the anchor ahead, which anchor-aware loads fail closed on (the secure direction). On load, the manifest HMAC is verified (constant-time) first, then the payload is decrypted (AEAD) and its `sequence_number` MUST be ≥ the manifest sequence. The authenticated counter is then verified: missing/malformed/wrong-MAC counter files refuse the load (fail closed — deleting or rewinding the plaintext-era counter no longer works), and a payload older than the counter is rejected as rollback. If an external anchor (server) is configured, its fetch MUST succeed (fail closed on error) and a payload older than the anchored sequence is rejected. A missing manifest is a hard failure in both implementations (refuses to load) — deleting the manifest is NOT a recovery path.

**Crash-window recovery:** the three renames are not a single filesystem transaction, so load handles every inter-rename window explicitly: (a) crash before any rename → previous consistent triple intact; (b) crash after the blob rename but before the manifest rename → authentic newer blob under a stale manifest (hash mismatch, payload sequence ahead) is recovered instead of bricking the store, and the next save regenerates a consistent manifest; (c) crash after the manifest rename but before the counter rename → new blob+manifest pair with a stale (validly MACed) counter loads normally since the payload is ahead of the counter. The symmetric rollback directions (older blob under newer manifest/counter) are rejected. A crash after a successful anchor push but before any rename leaves the anchor ahead of local files: anchor-aware loads fail closed (secure), unanchored loads still read the intact previous store. Auditors should additionally probe these windows across filesystems (notably Windows rename semantics).

**Rollback protection:** the external `.counter` sidecar anchors the sequence number outside the (blob, manifest) pair. For highest assurance, the counter should be anchored to a server record (see §7.3 Server Storage Anchor API) or hardware monotonic counter (TPM). An attacker who snapshots the complete (blob, manifest, counter) triple can still replay locally, but the server anchor provides an additional independent freshness check that cannot be rolled back by filesystem access alone. Mixing halves, tampering, and in-pair sequence regression ARE detected.

**Threat model:** protects against an attacker who can write files but cannot derive the encryption key. Attackers with full memory access (cold boot, etc.) are out of scope.

---

### 7.3 Server Storage Anchor API (v3.0.2+)

The relay server provides an external monotonic sequence anchor to complement local rollback protection.

#### Endpoints

**POST `/v1/storage/device-link`** — Register an anchor device for the identity
- Auth: Required (JWT Bearer token)
- Body: `{"device_id": <u64>, "signature_hex": "<hex>"}`
- Signature: Ed25519 by the account identity key over `SibnaStorageAnchorDevice_v1\x00 || identity_pub(32) || device_id(u64 LE)`; verified against the JWT subject. Idempotent.
- Response: `200 OK` on success, `401` on invalid signature

**POST `/v1/storage/anchor`** — Push latest sequence number
- Auth: Required (JWT Bearer token)
- Body: `{"user_id": "<identity_key_hex>", "device_id": <u64>, "sequence_number": <u64>}`
- The device MUST be registered via `/v1/storage/device-link` (else `403`).
- **Monotonicity is enforced atomically** (compare-and-set-max in one write transaction): a higher sequence is stored (`200`), an equal sequence is an idempotent retry (`200`), a lower sequence is rejected (`409`) and never lowers the anchor.
- Response: `200 OK` on acceptance

**GET `/v1/storage/anchor?device_id=<u64>`** — Fetch latest anchored sequence
- Auth: Required (JWT Bearer token). The identity is taken from the JWT subject — the route has **no** user_id path parameter.
- Query: `device_id` (u64, default 0)
- Response: `200 OK` with `{"sequence_number": <u64>}` or `{"sequence_number": null}` if none

#### Client Integration

**Rust**: Implement `ExternalAnchor` trait. The server anchor client is provided via `RelayClient` (when configured). The `SecureStorage::save_context` and `load_context` accept an optional `anchor: &dyn ExternalAnchor`.

**Python**: 
```python
# Sync
client.push_storage_anchor(device_id=1, sequence_number=42)
seq = client.fetch_storage_anchor(device_id=1)

# Async
await async_client.push_storage_anchor(device_id=1, sequence_number=42)
seq = await async_client.fetch_storage_anchor(device_id=1)
```

#### Threat Model

| Attacker Capability | Local (.counter) | Server Anchor |
|---------------------|------------------|---------------|
| Filesystem read/write | Detected | Detected |
| Counter file rollback | Detected | Detected |
| Full host compromise | Bypassed | Detected (server independent) |
| Server compromise | N/A | Bypassed |

The server anchor provides an independent freshness check that survives full host compromise. For maximum assurance, use both local counter and server anchor.

---

## 8. Validation Limits

| Constant | Value |
|----------|-------|
| `MAX_AD_LEN` | 256 bytes |
| `MAX_MESSAGE_SIZE` | 10 MiB |
| `MAX_SESSION_ID_LEN` | 256 bytes |
| `MAX_PASSWORD_LEN` | 256 bytes |
| `MAX_SKIPPED_MESSAGES` | 2 000 |
| `MAX_MESSAGE_AGE_SECS` | 86 400 (replay-eviction window & queue semantics — NOT a decryption acceptance cutoff; see §3.3) |
| `PROTOCOL_VERSION` (wire) | 10 |
| `MIN_COMPATIBLE_VERSION` | 9 |

---

## 9. Security Assumptions

| Component | Assumption |
|-----------|------------|
| X25519 | CDH over Curve25519 |
| ML-KEM-768 | Module-LWE (FIPS 203) |
| HKDF-SHA256 | PRF security |
| Ed25519 | EUF-CMA |
| ChaCha20-Poly1305 | IND-CCA2 |
| Argon2id | Memory-hard password KDF |

---

## 10. Known Limitations

**Software-only key storage.** Forward secrecy holds at the protocol layer. Key material on disk is protected by Argon2id + ChaCha20-Poly1305, but an attacker with persistent read access to the filesystem before key deletion can recover past material.

**No formal proof.** The protocol has not been verified with ProVerif, Tamarin, or equivalent tools.

**External audit pending.** The protocol has not received a formal external cryptographic audit.

---

## 11. Protocol Invariants

| Invariant | Where enforced |
|-----------|---------------|
| SPK signature verified before DH | `x3dh_initiator` (Python), `bundle.validate()` (Rust) |
| Whole-bundle / device / PQ signatures + expiry verified before DH | `x3dh_initiator` (Python) |
| Every peer DH contributory + non-zero; low-order/non-canonical keys rejected | Rust `checked_dh`, Python `X25519KeyPair.dh` |
| X25519 private scalar never reaches disk / exported state | `dh_local_serde` (Rust), `Session.export_state` (Python) |
| Delayed messages decrypt (no past-age rejection); future stamps >300 s rejected | Python `ratchet._validate_timestamp`, Rust `Encryptor::decrypt_message` |
| Replay: server dedup after signature verification, scoped sender:recipient:message | `server/ws.rs::route_message`, `server/main.rs::send_message_handler` |
| Envelope fields signed with length prefix; sender bound to JWT subject | canonical §4.1; `ws.rs` / `main.rs` |
| Challenge HMAC-only at rest; burned on every prove attempt; domain-separated signature | `server/auth.rs`, Python `client.authenticate` |
| Manifest integrity via HMAC with dedicated subkey; sequence required | Rust `storage::load_context`, Python `SecureStorage.load` |
| P2P peer identity checked both sides + stealth↔bundle cross-check (§6.1) | `p2p::initiator_handshake`/`responder_handshake` (Rust), `p2p.py` (Python) |
| FFI inputs length-capped + null-checked; panics contained at ABI | `ffi::ffi_slice`/`ffi_slice_mut`, `catch_unwind` wrappers |
| Relay JWT via Authorization header (§5) | `server/ws.rs`, Python `client.AsyncSibnaClient`, Rust `transport::RelayClient` |

---

## 12. Privacy Properties

| Property | Level | Notes |
|----------|-------|-------|
| Forward Secrecy | Full | Symmetric + DH ratchet |
| Post-Compromise Security | Full | DH ratchet round-trips |
| Identity Hiding | Partial | Relay sees sender for routing |
| Traffic Anonymity | Optional | SOCKS5/Tor via `P2pConfig::proxy` |
| Message Unlinkability | Partial | Only in Rust encrypted-header mode; default plaintext-header mode exposes sender DH public key + counters to observers (§3.3) |
