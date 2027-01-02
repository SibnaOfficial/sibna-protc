# Sibna Wire v4 Specification — v4.0 (Draft for Review)

> **Status:** Design freeze candidate. No v4 code exists yet; implementation
> follows this document in Rust Core → Relay → Python SDK order, each step
> gated by the tests in §12. Decisions ADR-001…008 (PHASE1_ARCHITECTURE.md)
> are normative inputs. v3 (wire ≤10) is frozen per ADR-007: critical security
> fixes only, ≥12 months of v3 service from the first stable v4 release,
> explicit per-session versioning, **no silent fallback, no format conversion**.

---

## 1) Goals and non-goals

Goals: (G1) relay learns neither sender nor recipient *identity* on the data
plane; (G2) metadata protection beyond content (headers, sizes); (G3) PQ
negotiation with downgrade prevention; (G4) mailbox/routing privacy via
capability tokens; (G5) standards-based blind rate limiting (Privacy Pass
architecture; VOPRF migration path reserved); (G6) reliability primitives
(outbox/idempotency/fragmentation) that work over any transport.

Non-goals (explicit): hiding timing/volume from a global passive observer
without cover traffic enabled; hiding the recipient from the relay at
*registration* time (control-plane residual, §9); bundle-directory privacy
beyond fetcher unlinkability (§6.4); anonymous registration (future).

## 2) Versioning and negotiation

- `WIRE_VERSION_V4 = 11`. Every v4 bundle and envelope carries its version.
- A session is bound at handshake time to exactly one profile
  `(wire_version, feature_mask, pq_policy_effective)` stored in session
  state. Receivers MUST reject messages whose version/profile do not match
  the bound session. Guessing formats from bytes is prohibited.
- Negotiation inputs are inside the *signed* bundle (§3): initiator computes
  `negotiated = bundle.features & LOCAL_REQUIRED` and MUST abort if any
  required feature (enc-header §7, sealed-sender §5) is absent, if
  `min_wire > local_max`, or if PQ is effectively required (§4) but absent.
- The negotiated profile byte is bound into the X3DH transcript (§4), so a
  network/relay downgrade breaks the handshake cryptographically.

Feature mask bits: `0x01 PQ_CAPABLE`, `0x02 ENC_HEADER (required)`,
`0x04 SEALED_SENDER (required)`, `0x08 PADDING_BUCKETS`, `0x10 COVER_CAPABLE`,
`0x20 INNER_SIGNATURE (optional extension, ADR-006)`.

## 3) PreKey Bundle v4 (binary)

All integers little-endian. Exact-consumption parsing; trailing bytes reject.

| # | Field | Size | Notes |
|---|---|---|---|
| 1 | magic `"SIB4"` | 4 | |
| 2 | version | 1 | `4` |
| 3 | features | 1 | bitmask §2 |
| 4 | min_wire | 1 | `4` |
| 5 | pq_policy | 1 | 0=optional, 1=required |
| 6 | identity_key (Ed25519) | 32 | |
| 7 | x25519_identity_key | 32 | |
| 8 | signed_prekey (X25519) | 32 | |
| 9 | spk_signature | 64 | `Sign(IK, "SibnaSignedPreKey_v4" \|\| spk)` |
| 10 | bundle_id | 16 | random |
| 11 | issued_at | 8 | unix |
| 12 | expiration | 8 | unix |
| 13 | device_id | 4 | u32 LE |
| 14 | root_identity_key (Ed25519) | 32 | |
| 15 | device_signature | 64 | `Sign(root, "SibnaDeviceV4_v1" \|\| identity_key \|\| device_id)` |
| 16 | has_opk | 1 | 0/1, then opk 32 if set |
| 17 | has_pq | 1 | 0/1, then ML-KEM-768 pk 1184 if set (bit0 must mirror) |
| 18 | sealed_sender_pub (X25519) | 32 | dedicated sealed-sender key |
| 19 | mailbox_token | 32 | current-epoch token bytes (§6) |
| 20 | mailbox_epoch | 8 | epoch of the token in #19 |
| 21 | bundle_signature | 64 | `Sign(IK, "SibnaBundleV4_v1" \|\| fields(1..20))` |

Verification (before any DH, existing discipline): lengths → expiry →
spk_signature → device_signature → bundle_signature → feature/min_wire policy.
Any tamper with features/pq_policy/min_wire/mailbox fields breaks #21.

## 4) X3DH v4 and PQ negotiation

DH1–DH4 as v3 (identity dual keys, SPK, ephemeral, OPK). Transcript:

```
T_internal = BLAKE3(IK_A.ed || EK_A || IK_B.ed || SPK_B || OPK_B
                    || devA || devB || profile_byte || wire_version_byte)
T = HKDF-Extract(salt=0^32, T_internal)  info="SibnaX3DH_TranscriptBind_v4"
SK = HKDF(salt=T, ikm=dh1||dh2||dh3||dh4[||ss_kem]) info="SibnaX3DHv4_SharedSecret"
```

PQ rules: `pq_required_eff = initiator_policy || bundle.pq_policy==1`.
- Required + no bundle PQ key → initiator aborts (no fallback).
- Negotiated → `ss_kem` mixed in (ordering as v3), KEM ciphertext travels in
  the first envelope (`kem_ct_hex`, §8); responder MUST decapsulate with its
  published secret and MUST abort if required-but-absent.
- Optional + bundle has PQ key + initiator capable → negotiate PQ (hybrid is
  the default when both signal capability; silent classical downgrade
  requires explicit local opt-out recorded in session state).

Associated data (v4, activates spec §2.4): `AD = IK_A.ed || IK_B.ed ||
profile_byte || wire_version_byte`, bound at session creation on both sides;
v4 session encrypt/decrypt MUST use it (caller AD is ignored in v4 mode).

## 5) Sealed Sender (§ADR-005 constraints applied)

Per message, sender generates ephemeral X25519 `(eph_priv, eph_pub)` toward
the recipient's `sealed_sender_pub` from the bundle:

```
shared = X25519(eph_priv, sealed_pub_B)
key    = HKDF(shared, salt="SibnaSealedV4", info="SibnaSealedSenderV4", 32)
pt     = sender_ed(32) || sender_x25519(32) || sender_device(u32LE)
         || sender_signing_pk(32) || expiry_unix(u64LE = now + 7d)
         || bind_sig(64)  [RT-01 fix: Ed25519 signature by sender_ed over
         "SibnaSealedBindV4\0" || pt[0:108] || recipient_ed(32)]
AD     = mailbox_token(32) || message_id(16) || SHA256(payload_bytes)
sealed = {eph_pub, nonce(12), ct = ChaCha20Poly1305(key, pt, AD)}
```

Recipient: derive key with its sealed private key, verify AEAD, **verify
bind_sig with the claimed `sender_ed` over the recipient-bound message**
(no valid signature → drop; this is what prevents impersonation), check
expiry window (≤300 s future, ≤7 d past), then bind `sender_ed` to the
session peer (mismatch → drop). Forward secrecy: ephemeral per message;
sealed private keys rotate with prekeys and old ones are deleted after the
queue grace window — a later leak cannot open old sealed boxes whose
ephemerals were never stored (they are not persisted anywhere).
Sender authentication without inner signatures (ADR-006): the ratchet
session itself is bound to the peer identity at handshake (bundle pinning +
AD §4); the sealed sender identity MUST equal the session peer identity.

## 6) Mailbox tokens and routing privacy

- `mailbox_secret`: 32 random bytes per account-device, persisted only via
  secret-gated stores (ADR-005/P-A review §3 rules apply).
- `token(epoch, idx) = HMAC-SHA256(mailbox_secret,
  "SibnaMailboxV4\x00" || epoch_u64LE || idx_u32LE)` (32 bytes).
  Epoch = UTC days. 16 tokens/epoch pre-registered.
- **Registration (control plane, JWT):** client registers a batch of token
  *hashes* `SHA256(token)` with validity `(epoch_from, epoch_to)`; server
  stores ONLY hashes + window in `mb_tokens`. The account→batch link exists
  at registration time (residual, §9) — the *set* is registered shuffled;
  individual token usage on the data plane carries no account reference.
- **Grace/rotation:** tokens are accepted for their epoch and the following
  7 days (in-flight offline messages). Senders use the bundle's current
  token (§3 field 19/20). Recipients fetch by token capability (possession
  = authority), rotating batches daily; old queue entries expire by TTL.
- **Fetch (data plane):** `GET /v4/mailbox/inbox` presents one token; the
  server returns and deletes that token's queue. Live push: a WS client
  registers its current tokens on the socket; delivery is by token.
- **Bundle fetch unlinkability:** `GET /v4/prekeys/{user_id}` authenticates
  with a single-use blind rate token (§8), NOT a JWT — the server learns
  the target identity + time, but no fetcher account. (JWT fetch remains
  for v3 endpoints only.)

## 7) Header encryption v4 (mandatory)

Wire: `dh_pub(32) || nonce(12) || enc(24)+tag(16) || frame`, where
`enc = ChaCha20Poly1305(HMAC-SHA256(chain_key_n, 0x03),
msg_num||prev_len||ts (24 LE bytes))` and `chain_key_n` is the sending
chain key *before* deriving message key n (same derivation family as the
v3.1 header key, seed `0x03`; `dh_pub` stays plaintext because the ratchet
step needs it — a deliberate, documented deviation from the v3.1 scheme,
which encrypted the full header and consequently could not ratchet on
first contact). AEAD over the frame continues to bind the *plaintext*
header bytes (§4 AD + header), unchanged.

Receiver algorithm (normative):
1. Parse `dh_pub`. If it differs from the cached remote DH, perform the DH
   ratchet step first (existing skip-store semantics for the old chain).
2. Trial-decrypt the header by walking a *clone* of the receiving chain:
   at each index `i`, `hk_i = HMAC(ck_i, 0x03)`; a successful AEAD open
   whose decoded `msg_num == i` pins the position. Advance the clone
   exactly as skipped-key derivation does, storing `(mk_i, hk_i)` for
   skipped indices so late old-chain messages remain openable.
3. Commit the clone only after the frame AEAD verifies (transactional,
   as today). Bounds: trial ≤ 2000 steps (same window as skipped keys).

Known limit (documented): messages arriving on a previous chain after its
skipped-header-keys were evicted by the 2000 window are undecryptable —
identical bound to today's skipped-message-key limit.

## 8) Envelope v4 (JSON transport framing)

```json
{
  "v": 4,
  "mailbox_token": "<64 hex>",           // §6 capability token (raw value)
  "message_id": "<32 hex>",              // 16-byte random, idempotency+dentity dedup key
  "payload_hex": "<hex>",                // ratchet v4 ciphertext (optionally LZ4 pre-compressed, "compressed")
  "kem_ct_hex": "<hex>",                 // OPTIONAL first-message PQ ciphertext (§4)
  "sealed_sender": {"eph_pub":"<64hex>","nonce":"<24hex>","ct":"<hex>"},
  "rate_token": "<64 hex>",              // §9 single-use blind token value
  "profile": 0,                          // negotiated feature mask (§2); responder binds it into transcript/AD
  "ts": 0, "compressed": false
}
```

No `sender_id`, no `recipient_id`, no JWT on the data plane. The relay
stores/forwards this object opaquely except for routing fields
(`mailbox_token`, `message_id`, `rate_token`). Dedup key:
`dedup4:{sha256(mailbox_token)}:{message_id}` (48 h, after rate-token
verification). Queue key: `v4q:{sha256(mailbox_token)}:{message_id}` (7 d TTL).

## 9) Blind rate tokens v4.0 (Privacy Pass architecture, hash-commit issuance)

Issuance (control plane, authenticated): client generates 16 random values
`T_i`, sends commitments `C_i = SHA256("SibnaRateTokenV4" || T_i)`. The
server enforces a per-account epoch quota (default 1024), stores ONLY the
commitments in `rate_tokens` **without account attribution**, and deletes
its quota record linkage after the issuance transaction. Redemption (data
plane): presenter sends `T_i`; server checks `C_i` exists, deletes it
(single-use), and proceeds. The token format reserves a version prefix for
the specified upgrade: **RFC 9497 VOPRF (Privacy Pass) issuance**, which
replaces hash-commit issuance without changing envelope/token shapes.

Residual linkability (stated, not hidden): issuance timing/volume at the
control plane, and data-plane timing/size, remain observable to the relay
operator. v4.0 claims *unlinkability of a presented token to an account in
server state*, not protection against a global passive observer.

## 10) Padding, cover traffic, fragmentation, receipts

- **Padding buckets** (feature bit 3): plaintext framing =
  `pad_message(pt)` (existing format) `|| random_fill || u32LE(padded_len)`,
  total padded length rounded up to the next bucket in
  {512, 1024, 2048, 4096, 8192, 16384, 32768, 65536, then +65536 steps}.
  Receiver slices by the tail length, then unpads. MUST be on when the
  privacy profile is on; receivers enforce when negotiated.
- **Cover traffic** (feature bit 4): session-bound dummy ratchet messages
  (padded empty plaintext) at exponential intervals (mean 5 s, Rust manager
  semantics; Python facade loop equivalent) + rate-token-funded dummy
  envelopes ONLY to already-established mailboxes. Empty-after-unpad
  plaintexts are dropped silently by receivers. The v3 Python transport
  dummy (empty payload, `is_dummy`) is NOT cover traffic (F3) and is not
  used in v4.
- **Fragmentation**: inside the encrypted plaintext, before padding:
  `FRAG1 || msg_id(16) || idx_u16LE || total_u16LE || chunk`. Senders
  fragment above a profile threshold; receivers reassemble with hard caps
  (≤1024 fragments, ≤64 MiB total, per-peer concurrent reassemblies ≤8)
  and deliver only complete messages. Deterministic limits are part of the
  profile; exceeding them fails closed.
- **Receipts**: inner control plaintext `SIBNA-RECEIPT-V4\x00 || message_id`
  sent automatically by receiving SDKs; treated as control traffic by the
  facade (surfaced via a receipts hook, never as application data).
  Receipts are OPTIONAL end-to-end (a peer may disable them in profile).

## 11) Control/Data plane separation & server state (ADR-005)

- **Control plane** (JWT as today): auth challenge/prove, mailbox batch
  registration, rate-token issuance, storage anchor, prekey *upload*
  (identity-bound, audit H2), device linking.
- **Data plane** (no JWT): message send (rate token), mailbox inbox fetch
  (token capability), bundle fetch (rate token), WS push registered by
  mailbox tokens. A JWT presented on the data plane MUST be ignored for
  routing/identity purposes.
- **Server-visible state audit** (what the operator can learn): token
  hashes + epochs (registration), commitment set (rate tokens), per-token
  queue sizes/timings, bundle directory (identity → bundles, fetch times
  + target identities), account quota counters (control). NOT stored:
  sender/recipient identities on data-plane records, plaintext, sealed
  metadata, raw mailbox tokens (hashes only), raw rate tokens (hashes only).
- **Logging rule:** data-plane logs use ≤8-char prefixes of *hashes*;
  identity keys may appear only in control-plane auth logs (existing
  behavior), never joined into data-plane records.

### Endpoints (v4)

| Endpoint | Plane | Auth |
|---|---|---|
| `POST /v4/mailboxes/register` | control | JWT |
| `POST /v4/tokens/issue` | control | JWT |
| `POST /v4/prekeys/upload` (BundleV4; keys `v4prekey:{root}:{device}:{bundle_id}` allow multiple bundles/device) | control | JWT (owner-bound) |
| `GET /v4/prekeys/{user_id}` | data | rate token (`X-Sibna-Rate-Token`) |
| `POST /v4/messages/send` | data | rate token (body) |
| `GET /v4/mailbox/inbox?token=` | data | token capability |
| `WS /v4/ws` + `register_mailbox` frames | data | JWT at connect, then token-scoped |

## 12) Coexistence, migration, testing gates

- Relay serves v3 and v4 concurrently (separate routes/tables) for ≥12
  months from first stable v4 (ADR-007); SDK facade defaults to v3 until
  v4 is frozen, then `wire=4` opt-in, then default after one stable cycle.
- No conversion between formats anywhere; a peer pair sticks to its
  negotiated profile per session (§2). v3 gets critical fixes only.
- **Acceptance tests (implementation gates):** (T1) Rust unit: bundle v4
  sign/verify/tamper, sealed open/close + expiry, mailbox derivation,
  header-v4 trial decrypt incl. rotation and out-of-order within window;
  (T2) cross vectors Rust↔Python (bundle v4, sealed, header v4, padding);
  (T3) live relay E2E Python↔Python v4: message + PQ + fragmentation +
  offline queue; (T4) **server-view test**: after E2E, assert identity
  hexes of sender/recipient appear NOWHERE in data-plane state (DB file
  scan + route logs capture), JWT absent on data-plane requests;
  (T5) downgrade attacks: stripped PQ feature/policy tamper → abort;
  missing kem_ct under required policy → abort; v3-format message to a
  v4 session → reject; (T6) rate-token single-use/replay rejection;
  (T7) full existing suites green (v3 untouched).

## Appendix A — Consistency review vs current code

| Area | Current state (verified) | v4 change |
|---|---|---|
| Rust bundle | `handshake::PreKeyBundle` v3 binary + `signing_bytes`/`validate` | new `BundleV4` module in `wire_v4.rs`; server upload accepts both (parser dispatch on magic) |
| Rust ratchet | plaintext header default; v3.1 full-header enc (opt-in, flawed rotation fallback) | v4 header scheme §7 implemented alongside; v3.1 path untouched |
| Rust metadata | `SignedEnvelope` v3 (sender-visible) | `EnvelopeV4` + sealed helpers in `wire_v4.rs`; v3 types retained |
| Relay | `/v1` REST+WS, sender-bound, recipient routing | `/v4` routes §11; v1 untouched; redb tables `mb_tokens`, `rate_tokens`, `rate_quota`, `v4q:` keys |
| Python ratchet | plaintext header only | v4 header mode in `ratchet.py` (flag-gated, default off = v3) |
| Python x3dh/bundles | v3 bundle + PQ opt-in helpers | `BundleV4` dataclass + (de)serialization mirroring Rust byte layout |
| Python facade | v3 (PQ via framing prefix, SPK/OPK deterministic) | `wire=4` mode: mailbox secret/tokens, blind-token issuance, bundle v4 publish, sealed send, padding/cover/fragmentation/receipts |
| Python transports | Relay (WS) / Loopback | `RelayTransportV4` (data plane) + `LoopbackTransportV4` (tests) |
| Storage | SecureStorage + server anchor (v3) | unchanged; v4 secrets use reserved store keys under the P-A gating rules |

## Appendix B — Explicit deviations from prior art (reviewer notes)

1. Header v4 keeps `dh_pub` plaintext (required for ratchet step) — this is
   weaker than full-header encryption against a passive observer who can
   link chain rotations by DH key, but strictly stronger than v3 default
   (counters/timestamps hidden). Full-header encryption with pre-derived
   next-chain header keys is left for a future profile revision.
2. Blind tokens v4.0 use hash-commit issuance (Privacy Pass *architecture*:
   separated issuance/redemption, single-use, unlinked state), not RFC 9497
   VOPRF cryptography; the upgrade path is reserved in the token format.
   Claims in code/docs MUST say "hash-commit blind issuance (v4.0)".
3. Mailbox registration links a batch to an account at the control plane;
   per-token data-plane unlinkability is the v4.0 goal, not registration
   anonymity.
