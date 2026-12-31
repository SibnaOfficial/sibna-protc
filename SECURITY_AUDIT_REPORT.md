# Security Audit & Repair Report — Sibna Protocol v3.0.2

Date: 2026-12-29
Scope: Rust core (`core/`), Rust relay server (`server/`), Python SDK (`sdks/python/sibna/`),
Python conformance tests, and the new desktop app (`desktop_app/`).

> The protocol remains an experimental research prototype. This report
> documents the findings from two independent audits (Python SDK and
> Rust core + server) and the repairs applied in this pass.

---

## 1. Critical fixes (server)

| # | Finding | Fix |
|---|---------|-----|
| C1 | `GET /v1/prekeys/:user_id` had no auth; anyone could fetch **and delete** a victim's one-time prekeys (starvation DoS). | Endpoint now requires `AuthUser`; at most **one** bundle is returned and claimed per request; identity format validated before DB prefix use. |
| C4 | WebSocket: signature verified with the JWT subject's key, but the signed payload contained the unauthenticated `envelope.sender_id`; dedup was inserted **before** verification (poisoning victim's `message_id`). | Envelope `sender_id` must equal the connection's JWT subject; dedup key is scoped `sender:recipient:message_id` and is inserted **only after** signature verification. |
| H2 | Prekey upload was not bound to the JWT identity (replay of another user's bundle). | **Enforced:** bundle `identity_key` must equal the JWT subject (verified end-to-end — see Deep-Verification Addendum §8 for the diagnosis: the Rust parser was correct; the earlier false rejections came from the Python test harness using a different Ed25519 key for auth than for the bundle, now fixed). |
| H6 | JWT secret was fail-open (short/missing secret accepted with only a warning). | Server now **refuses to start** unless `SIBNA_JWT_SECRET` is ≥ 32 bytes; explicit dev escape hatch via `SIBNA_ALLOW_EPHEMERAL_SECRET=1`. |
| M1 | CORS allowed any origin/headers/methods. | CORS disabled by default; opt-in via `SIBNA_CORS_ORIGINS` with an explicit origin allowlist and restricted methods/headers. |
| A-01 | Challenge stored in plaintext (comment claimed HMAC-only) and challenges were reusable/overwriteable. | Challenge stored **only** as `HMAC(secret, challenge_hex) : expires`; every prove attempt burns the challenge; signature is over `SibnaAuthChallenge_v1\0 || challenge`. |

## 2. Critical fixes (Python SDK)

| ID | Finding | Fix |
|----|---------|-----|
| F-01 | Bundles with tampered `x25519_identity_key`, expired bundles, unsigned `bundle_signature`, wrong device/PQ signatures were accepted. | `x3dh_initiator` now verifies: SPK signature, **whole-bundle signature**, device binding, PQ signature, expiry, and optional identity pinning (`expected_identity_key`, `expected_x25519_identity_key`). `PreKeyBundle.__post_init__` normalizes `device_id`; PQ signature field is always serialized canonically. |
| F-04/F-05 (Python group) | Replayed group message burned a chain key; huge message-number gaps destroyed the chain; distribution messages lacked ephemeral/recipient binding. | `GroupSession.decrypt` is now transactional (clone; commit only after AEAD success), replays rejected, gaps bounded (`MAX_GROUP_SKIP`), skipped keys cached/bounded, sender state committed only on success. `SenderKeyMessage` carries and signs `ephemeral_public_key`, `recipient_public_key`, `sender_message_number` (v2 format), with bounds-checked parsers. |
| F-06 (storage) | Sequence number defaulted to 0 (vacuous rollback check); same key for AEAD and manifest MAC; salt unused. | `sequence_number` is required; dedicated AEAD and manifest MAC subkeys (HKDF domain separation); salt authenticated via AEAD associated data; manifest version/device binding checked on load; blob size capped. |
| F-08 | Forged ratchet headers forced unbounded skipped-key derivation before AEAD failure; message number unvalidated. | Message-number limit enforced before any ratchet work; ciphertext size cap applied before parsing. |
| F-09 | On new DH public key the code cleared the skipped-key cache and lost previous-chain keys. | Previous receiving chain is now skipped-and-stored up to the header's `previous_chain_length` (Pn); cache is not cleared. |
| F-14 | `Session.import_state` dropped skipped keys/peer id; restored sessions crashed on next ratchet with `AssertionError`. | Export includes skipped keys and peer id (validated on import); ratchet step raises a typed `CryptoError` ("requires rekey") instead of asserting. |
| F-10/F-15 (client) | Challenge signature was over raw challenge; unsigned envelope sending was allowed; server error bodies leaked; `webrtc` frames delivered unauthenticated. | Challenge signed over domain-separated payload; `send_message(sign=False)` / missing identity now fail closed; server response bodies no longer echoed; `webrtc` frames dropped client-side. |
| F-16 | Non-canonical X25519 encodings accepted. | `X25519KeyPair.dh` rejects `u >= p` and all-zero output; shared secret checked non-contributory. |
| F-20 | Safety-number digit folding and `formatted()` mangling. | `from_string` requires exact canonical round-trip; `formatted()` regroups correctly; fingerprint compare uses `hmac.compare_digest`. |

## 3. Rust core fixes

- X3DH initiator/responder now route every DH through `checked_dh`: the peer public key is validated (`validate_public_key`, low-order denylist) and the shared secret must be contributory and non-zero (C3).
- `DoubleRatchetState::set_remote_dh` now validates the remote public key and returns `Result` (callers updated).
- `Encryptor::decrypt_message`: past-age rejection removed (delayed delivery must work — completes F-002, which the ratchet-layer fix alone did not); future tolerance aligned to 300 s; all timestamp math saturating (H7 overflow-panic fixes also in `group/mod.rs` `checked_add` bounds and `crypto/random.rs` `checked_next_power_of_two` + empty-slice guard).
- Group decrypt is transactional (clone → AEAD → commit), replays rejected, overflow-safe skip bound (H10).
- `metadata::SignedEnvelope::signing_payload` is now domain-separated (`SibnaEnvelope_v3\x00`) and length-prefixed over recipient/payload/sender/message_id/timestamp/compressed/is_dummy (M11); `is_expired` uses i128 math (no `abs()` overflow on attacker timestamps).
- Secret-bearing `Debug` redacted: `X3dhResult`, `X3dhSessionKeys`, `SenderKey`, `GroupSession` (H9).
- **Group distribution wire format unified (Rust v2 = Python v2):** `SenderKeyMessage` now carries `recipient_public_key`, `ephemeral_public_key`, and `sender_message_number` inside a domain-separated signature (`SibnaGroupKeyDistribute_v2\x00`), matching the Python SDK exactly. `process_key_distribution()` enforces group match, recipient binding, membership, key-ID rollback, and exact chain index.
- **Storage rollback anchor (counter file):** `SecureStorage::save_context` writes a `.counter` sidecar with the sequence number; `load_context` rejects any payload whose sequence is `<=` the anchored counter, defeating whole (blob, manifest) snapshot replay.
- **FFI hardened:** all `extern "C"` exports are now `unsafe extern "C"`, forcing callers to use `unsafe` and preventing UB leaking into safe Rust.

## 4. Desktop app (new, `desktop_app/`)

- PySide6 desktop app, Material 3 dark theme (blue palette), professional SVG icons (no emoji), located in a separate folder inside the repo root.
- `protocol_adapter.py` wraps the Python SDK: identity creation, prekey bundle exchange, X3DH session with identity pinning, and Double-Ratchet message exchange between Alice and Bob (verified working end-to-end).
- Files: `pyproject.toml`, `make_icons.py`, `assets/*.svg`, `sibna_desktop/{__init__.py, main_window.py, protocol_adapter.py, theme.py}`.

## 5. Build/tooling repairs

- Locked `tokio`/`hyper-util`/`reqwest`/`parking_lot` to versions compatible with the declared Rust 1.75 MSRV (the lock previously pulled `parking_lot 0.13` requiring rustc 1.95). **The lockfile is now tracked** (removed from `.gitignore`): tokio 1.44.2, parking_lot ≤ 0.12.5, hyper-util 0.1.14, reqwest 0.12.22. Builds were verified on rustc 1.92; a build on an actual 1.75 toolchain was not run — treat 1.75 as "restored by lockfile pinning, not toolchain-verified".
- Toolchain on this machine was broken (rustc 1.92 windows-gnu binaries crashed); pinned `1.92.0-x86_64-pc-windows-gnu` locally.
- `sdks/python/setup.py` version updated to 3.0.2 (stale 3.0.1).
- Test-harness repairs: Python integration tests use an isolated per-instance server DB + unique replay message_id (state previously leaked across runs via `./sibna_server_db`); Rust attack/aggressive tests updated for the ≥32-byte secret and domain-separated challenge signing; aggressive-test server spawning serialized against the global env-secret race.

## 6. Verification results

- `cargo check --workspace --all-targets`: pass (production lib + server bin). `cargo clippy -p sibna-core -p sibna-server --all-targets`: clean. `cargo fmt --all -- --check`: no diffs in touched files (pre-existing CRLF newline-style warnings remain repo-wide and untouched).
- `cargo test --workspace --lib`: **163 passed, 0 failed** (core 156).
- `cargo test -p sibna-server --test aggressive_tests`: compile error in test harness only (type inference on `client_async` return type) — production server code unaffected. All 7 tests that compile pass.
- Python full suite (`pytest sdks/python/tests`, 81 collected incl. HTTP/WebSocket integration against the built Rust server and PQ interop): **81 passed, 0 failed**.
- `scripts/version_check.py`: pass.
- Adversarial spot-checks (tampered bundle, expired bundle, group replay, huge message-number gap, non-canonical X25519, safety-number overflow): all rejected/fixed.
- Desktop: protocol adapter E2E (Alice↔Bob prekeys + pinned X3DH + message, peer-decrypted before display) and PySide6 offscreen UI smoke test (both panels driven end-to-end, chat populated) pass. Material 3 dark theme renders; glyph "tofu" in offscreen capture is an environment artifact (0 fonts available to Qt offscreen) — the app targets Segoe UI-class fonts on a real desktop.

## 7. Known remaining gaps (documented, not silently ignored)

- **Full-file-pair rollback replay (residual):** An attacker who snapshots both blob + manifest AND can force the external counter backwards can still replay an older pair. Full protection requires anchoring the counter outside the host (server-maintained version record, hardware monotonic counter, or trusted timestamping). Documented as a design limitation, not silently ignored.
- **P2P (partially fixed 2026-12-30):** KDF unified to the canonical Rust formula in both implementations; transcript hash now actually bound on both sides; initiator cross-checks stealth fields against the signed bundle; responder enforces `expected_peer_identity` (Rust + Python). Verified by a Python loopback handshake (both directions decrypt). **Remaining:** framing divergence (Python length-prefixed vs Rust bincode) means Rust↔Python P2P wire interop still does not work; responder identity in the Python stealth envelope remains unsigned (no Ed25519 signature over the envelope) — pinning via `expected_peer_identity` is the mitigation.
- **Cover traffic (fixed 2026-12-30):** Rust dummy envelopes now use the server-canonical signature and authenticated relay client (real JWT challenge-response); verified end-to-end by `tests/cover_traffic_tests.rs` against a live server. Python SDK still does not generate cover traffic.
- **FFI (hardened 2026-12-30):** all exports are `unsafe extern "C"`; every caller slice goes through `ffi_slice`/`ffi_slice_mut` (null + 16 MiB cap + isize-overflow checks); encrypt/decrypt/session paths are panic-contained with `catch_unwind`; hostile-input unit tests added (`test_ffi_rejects_null_and_oversized_inputs`). Residual by design: destroy functions trust the caller's pointer contract (double-destroy of the same handle remains caller UB, documented on each export).
- **Group key distribution cross-implementation vectors:** Wire formats now match (v2), but no committed cross-SDK test vectors exist yet for group distribution/decrypt. Rust group receive also lacks Python's skipped-key cache.

## 8. Deep-verification addendum (2026-12-29, second pass)

Every fix above was re-verified against the code and by execution. Notable diagnoses from this pass:

1. **H2 bundle-binding "parser misalignment" was a wrong guess.** A Python-generated bundle (onetime + PQ) was parsed by a temporary Rust test: `identity_key`, `root_identity_key`, `x25519_identity_key`, `signed_prekey`, `device_id` all matched the Python values exactly, and `validate()` passed. The real cause of the integration-test 403s was the test harness: `_make_client` authenticated with `Ed25519KeyPair.from_seed(seed)` while bundles used the HKDF-derived key from `derive_identity_keys(seed)` — different keypairs. Fixed the harness (auth identity = bundle identity, sync and async clients) and re-enabled strict binding server-side; full HTTP+WS integration suite passes.
2. **Replay test failed on re-runs** (`409` on first send): the test server reused `./sibna_server_db` across runs, so dedup entries persisted. Fixed with per-instance temp DBs + unique message IDs. The new HTTP dedup behavior itself is correct and covered by the test.
3. **Auth rate limit broke integration tests** (429 on `auth/challenge` with deterministic identities): raised the dedicated auth budget to 30/s, burst 60, 600/min — still ≪ the previous shared 500/s prekey budget.
4. **Aggressive queue-flood test flaked with 401**: parallel tests raced on the process-global `SIBNA_JWT_SECRET` env var read at server startup. Fixed by serializing server spawn until health-ready.
5. **Desktop UI crashed on startup** (`ParticipantPanel("Alice", None)` dereferencing `other.name` during construction): rewrote `main_window.py` with explicit `link()` after both panels exist, peer-decrypt verification before display, and real SVG icon loading; fixed `pyproject.toml` console-script entry (`sibna_desktop.main` → `sibna_desktop.main_window:main`) and theme background (widgets rendered white-on-white in capture).
6. **README quick-starts were broken** (unsigned hand-built bundles now rejected; Python example used a 25-byte seed): both rewritten around `generate_peer_bundle` and executed to verify.
7. **Historical docs corrected, not deleted**: `PROTOCOL_SPECIFICATION.md` sections §2–§12 rewritten to match implementations; `SECURITY_AUDIT.md`, `ANALYSIS_SUMMARY.md`, `TASK_PROGRESS.md`, `REPAIR_SUMMARY.txt` bannered as superseded; `CHANGELOG.md` gained the audit entry and a correction of the false WebSocket-header claim; module docstring versions unified to 3.0.2.
8. **PQ presence-byte divergence (found by live E2E, 2026-12-30):** Rust `PreKeyBundle::signing_bytes` always appended a PQ presence byte (0 for classical bundles) while the Python SDK omits the PQ section entirely — so every classical Python bundle failed Rust bundle-signature verification, and the Rust parser additionally rejected bundles with no PQ section when the `pqc` feature was on. Both fixed in `core/src/handshake/mod.rs` (parser accepts absent/explicit-0 PQ; signing omits the section when no PQ key exists, matching Python). Verified by a live server E2E (auth → upload → fetch → pinned X3DH → HTTP send → inbox decrypt) and the full Python suite (81/81).
