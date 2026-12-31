# Changelog — Sibna Protocol

All notable changes to this project will be documented in this file.  
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/) — and this project adheres to [Semantic Versioning](https://semver.org/).

---

## [Unreleased] — Post-3.0.2 Security Audit & Repair (2026-12-29)

Full findings, fixes, and verification evidence: [`SECURITY_AUDIT_REPORT.md`](SECURITY_AUDIT_REPORT.md).
Wire protocol version remains `10`; several relay-auth and Python-SDK behaviors changed (see Breaking).

### Security Fixes — CRITICAL/HIGH

- **Server prekey fetch (C1)** — `GET /v1/prekeys/{user_id}` now requires authentication, validates the identity format, rate-limits by caller, and returns/claims at most one one-time bundle per request (previously unauthenticated fetch-and-delete of all of a victim's prekeys).
- **WebSocket sender spoofing + dedup poisoning (C4)** — envelope `sender_id` must equal the JWT subject; signature verified before dedup insertion; dedup scoped `sender:recipient:message_id` (also applied to HTTP send). Bounded outbound channel (`try_send`) and WS frame/message size limits.
- **Auth challenge (A-01)** — challenges stored only as HMAC, burned on every prove attempt, and signed over `SibnaAuthChallenge_v1\0 ‖ challenge` (raw-challenge signing is rejected).
- **JWT secret fail-closed (H6)** — server refuses to start unless `SIBNA_JWT_SECRET` ≥ 32 bytes in all modes (`SIBNA_ALLOW_EPHEMERAL_SECRET=1` is a loud local-dev escape hatch only). CORS disabled by default (`SIBNA_CORS_ORIGINS` allowlist opt-in). Dedicated stricter auth rate limits.
- **Python X3DH bundle verification (F-01)** — initiator verifies SPK, whole-bundle, device-binding and PQ signatures plus expiry, with optional identity pinning, before any DH. Hand-built unsigned bundles are now rejected (use `generate_peer_bundle`).
- **Python groups (F-03/F-04/F-05)** — distribution v2 binds ephemeral + recipient + sender message number; receiver decrypt is transactional, replay-safe, and gap-bounded.
- **Python storage (F-06/F-07)** — real Argon2id password keys via `argon2-cffi` (fail-closed, new mandatory dependency), separate AEAD/MAC subkeys, salt authenticated via AD, mandatory `sequence_number`.
- **Ratchet (F-08/F-09/F-14)** — message-number/size bounds before ratchet work; previous-chain skipped keys preserved across DH steps; restored sessions export/import skipped keys + peer id and fail with a typed rekey error instead of asserting.
- **Rust core (C3/H7/H9/H10)** — all X3DH/DH-ratchet peer keys validated with contributory-output checks; delayed-message age rejection removed from `Encryptor` (saturating math, 300 s future tolerance); group decrypt transactional with overflow-safe bounds; length-prefixed domain-separated envelope canonical form; secret-bearing `Debug` output redacted; RNG overflow/div-zero panics fixed.
- **Group distribution wire format unified** — Rust `SenderKeyMessage` v2 now carries `recipient_public_key`, `ephemeral_public_key`, `sender_message_number` inside a domain-separated signature (`SibnaGroupKeyDistribute_v2\x00`), matching the Python SDK exactly. `process_key_distribution()` enforces group match, recipient binding, membership, key-ID rollback, and exact chain index.
- **Storage rollback anchor (counter file)** — `SecureStorage::save_context` writes a `.counter` sidecar; `load_context` rejects payloads whose sequence is `<=` the anchored counter, defeating whole (blob, manifest) snapshot replay.
- **FFI hardened** — all `extern "C"` exports are now `unsafe extern "C"`, forcing callers to use `unsafe`.
- **Relay auth via header** — JWT now travels in `Authorization: Bearer` header (server accepts only header; Python client sends header), never in the URL query string.

### Added

- **Desktop application** (`desktop_app/`) — PySide6, Material 3 dark theme (blue palette), professional SVG icons (no emoji), depends entirely on the Python SDK. Sidebar with per-peer status chips, chat area with message bubbles (sent/received), input bar, and per-peer action buttons (Identity → Bundle → Session → Send). End-to-end verified: peer decrypts before display.

### Breaking Changes

- Relay auth: clients MUST sign `SibnaAuthChallenge_v1\0 ‖ challenge` (Python SDK and Rust tests updated).
- Python: unsigned envelope sending (`sign=False`) and unauthenticated prekey upload/fetch now fail closed; `SecureStorage.save` requires `sequence_number`; storage blob format changed (subkeys + salt-as-AD — old blobs are not loadable with new code); group distribution message format v2 (Python-side).
- Server: refuses to start without a ≥32-byte `SIBNA_JWT_SECRET`; prekey fetch consumes one bundle per request.

### Documentation

- `PROTOCOL_SPECIFICATION.md` rewritten sections (§2.3–2.4, §3.3–3.7, §4–5.1, §6–6.3, §7, §8, §11–12) to match implementations, with divergences called out instead of hidden.
- `README.md`, `sdks/python/README.md` (quick-start examples verified runnable), `SECURITY.md`, `THREAT_MODEL.md` corrected; stale process artifacts (`SECURITY_AUDIT.md`, `ANALYSIS_SUMMARY.md`, `TASK_PROGRESS.md`, `REPAIR_SUMMARY.txt`) marked superseded.

## [3.0.2] — 2026-10-17 (Security, Correctness, Interoperability)

Release tag: `v3.0.2`. Wire protocol version remains `10`.

### Security Fixes — HIGH

- **Decompression allocation DoS (core/src/iot.rs)** — `decompress()` only enforced the 20 MiB declared-size limit when `data.len() > 4`, letting a 4-byte attacker-controlled header force an unbounded allocation (decompression bomb). **Fix:** reject inputs shorter than 4 bytes and enforce the declared-size cap for every full 4-byte header before any allocation. Added regression tests for short headers, empty/truncated/malformed input, oversized declared length (at/above/below the 20 MiB boundary), and invalid MQTT compression payloads.

- **Delayed-message rejection by client age check (core/src/ratchet/mod.rs, sdks/python/sibna/ratchet.py)** — both Rust and Python rejected any ratchet message older than 24 h by wall-clock age, breaking legitimate store-and-forward/offline delivery (server queues up to 7 days). **Fix:** removed the past-age rejection; keep `timestamp == 0` and future-timestamp (> now + 300 s) rejection. Expiration is enforced server-side by the queue TTL; replay is prevented by per-session message-number tracking. The previously-failing `test_decrypt_rust_fixture_ciphertexts` now passes.

### Correctness

- **Interop runner temp-path mismatch (run_interop.sh, run_interop.ps1)** — `run_interop.sh` created two separate `mktemp -d` directories that never matched the fixed OS temp paths used by the Python and Rust tests, so the runner always failed its artifact checks. **Fix:** both runners now use the OS temp dir (`${TMPDIR:-/tmp}` / `$env:TEMP`) consistent with the tests, stop on first failure, propagate exit codes, validate artifacts before consuming them, and clean up safely on exit. Genuine Rust↔Python ratchet interop verified in both directions.

- **Rust test `unused_mut` warnings** — removed unneeded `mut` bindings in `core/tests/test_python_interop.rs` so the crate builds cleanly under `RUSTFLAGS=-D warnings`.

- **Stale X3DH ordering note (sdks/python/sibna/x3dh.py)** — corrected a comment that claimed the PQ hybrid shared-secret ordering differed from the specification; spec §2.3, Rust, and Python all concatenate `dh1||dh2||dh3||dh4||ss_kem`.

### Release Engineering

- Bumped package/wire-consistent version to `3.0.2` across `Cargo.toml`, `pyproject.toml`, `sibna/__init__.py`, `sibna/constants.py`, and the server health endpoint. Wire protocol version remains `10`.

## [Unreleased] — v3.1.0 Security & Interop Fixes

### Security Fixes — CRITICAL

- **Python Padding extra_blocks (sdks/python)** — `pad_payload` drew `extra_blocks` from [0,1] instead of [0,7], undermining SIBNA-2026-018 metadata resistance. **Fix:** `extra_blocks = secrets.randbelow(cap + 1)` with cap = min(7, max_blocks_for_budget). Added size distribution + wire format tests.

- **Python WebSocket JWT in query string (sdks/python)** — CORRECTION (2026-12-29): an earlier draft of this entry claimed the token had moved to an `Authorization: Bearer` header. That change was **never implemented**: the client still sends `/ws?token=<jwt>` and the server only accepts the query parameter (see `SECURITY_AUDIT_REPORT.md` residual gaps). Do not assume header auth works.

### Documentation

- `CHANGELOG.md` — this entry
- `README.md` — repository layout and component descriptions updated
- `PROTOCOL_SPECIFICATION.md` — PQ hybrid KDF input ordering corrected to match implementation (`dh1 || dh2 || dh3 || dh4 || ss_kem`); Signed PreKey signature domain prefix (`"SibnaSignedPreKey_v3"`) made consistent across Rust `PreKeyBundle::validate()` and `perform_handshake()`
- `core/src/handshake/mod.rs:55` — stale comment corrected

### Breaking Changes

- None implemented for WebSocket auth in this section (the previously claimed header change did not land — see correction above). The breaking auth change is the domain-separated challenge signature in the Unreleased audit entry above.

---

## [3.0.1] — 2026-06-04 (Security Hardening)

### Fixed

- **Cover traffic delivery**: `send_dummy_to_relay` now actually transmits encrypted dummy packets via the relay server instead of silently discarding them.
- **Relay message delivery**: `send_via_relay` now constructs and sends signed envelopes via `RelayClient` instead of only encrypting without transmission.
- **Tor/SOCKS5 proxy wiring**: `P2pNode::connect` now routes through `connect_with_optional_proxy` using the configured proxy address. `HybridRouter` initializes `RelayClient` with proxy support from `Config::proxy_url`.
- **Documentation inconsistencies**: Updated references across documentation files to reflect the completed migration to redb.

### Changed

- **RelayClient**: Added `send_envelope` method for transmitting signed JSON envelopes to the relay server.
- **HybridRouter**: Added `relay_client` field and `init_relay_from_config` method for relay integration.
- **Dead code removal**: Removed unused `Socks5Config` and `TlsConfig` structs from `transport/mod.rs`.

---

## [3.0.0] — 2026-04-06 (Ultimate Upgrade)

### Security Fixes — CRITICAL

- **Timing Oracle Fix**: Replaced string comparisons with `subtle::ConstantTimeEq` for challenge authentication.
- **Transcript Binding**: Included `device_id_A` and `device_id_B` in the X3DH transcript hash for absolute session binding.
- **KDF Hardening**: Corrected HKDF salt usage (salt=T) and updated ratchet labels to `v3.0.0`.
- **Padding Unification**: Unified all padding implementations to use the hardened "Noise Prefix" format.
- **Documentation Overhaul**: Removed all unverified security claims (Kani, Fuzzing) to ensure technical honesty.

### Major Features

- **Delivery ACKs (Zero Message Loss)**: Server-side queueing algorithm with Store-and-Forward policy.
- **Last Resort PreKey**: Prevents One-Time key starvation for offline nodes.
- **WebRTC Fast-path**: Engineered signaling wrappers for audio/video calls.
- **Hybrid Router**: Seamless fallback between P2P discovery and relay routing.

### Maintenance

- Deleted leaked PowerShell output (`check_out.txt`).
- Standardized project version to `v3.0.1` across all crates and documentation.

---

## [0.9.0] — 2024-03-20

- Post-Quantum integration (ML-KEM-768).
- Finalized foundational P2P mDNS Discovery routing paths.

## [0.8.0] — 2024-01-15

- Implementation of the foundational cryptographic Double Ratchet.
- Implementation of Classic X3DH key negotiation.
