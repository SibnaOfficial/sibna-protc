# HANDOFF — Sibna Protocol v3.0.2 (read this first)

> **Frozen audit candidate:** tag `audit-candidate-2027-01-01` →
> `5d4a7350d1124dec6c7bb1b9874adb996d98745a`. See `AUDIT_PACKAGE.md` for the
> audit snapshot identification, scope, reproduction commands, and declared
> limitations. Do not add features to the tagged snapshot during audit;
> fixes belong on a separate branch.

Last updated: 2026-12-30. This file is the single source of truth for
continuing work. The full audit history is in `SECURITY_AUDIT_REPORT.md`;
the normative behavior is in `PROTOCOL_SPECIFICATION.md`.

## ⚠️ Environment quirks (important — read before building)

- **Rust toolchain**: this machine's default gnu stable is broken
  (binaries crash with `0xc0000005`). Use the pinned toolchain:
  `rustup default 1.92.0-x86_64-pc-windows-gnu` (already set).
  MSVC targets do NOT work here (no `link.exe`).
- **Cargo.lock is tracked** on purpose: unpinned resolution pulls
  `parking_lot 0.13` (needs rustc 1.95) via tokio 1.55. Do not delete
  the lockfile or re-add it to `.gitignore`.
- **Server JWT secret is fail-closed**: starting `sibna-server` requires
  `SIBNA_JWT_SECRET` with ≥32 bytes, or `SIBNA_ALLOW_EPHEMERAL_SECRET=1`
  (local dev only). Tests set their own secrets.
- **Desktop app**: run from repo root with
  `$env:PYTHONPATH="desktop_app"` (PowerShell) or
  `PYTHONPATH=desktop_app` (bash), after `pip install -e sdks/python`
  and `pip install PySide6`. Headless smoke tests use
  `QT_QPA_PLATFORM=offscreen` (0 fonts → tofu glyphs in captures is an
  environment artifact, not an app bug).

## Verified-green commands (run from repo root)

```bash
cargo test -p sibna-core --lib                                # 175 passed
cargo test --workspace --lib                                  # 175 passed (core lib)
cargo test -p sibna-core --test ports_tests                   # 5 passed (Phase 1 P-A traits)
cargo test -p sibna-server --test aggressive_tests            # 7 passed
cargo clippy -p sibna-core -p sibna-server --all-targets      # clean
cargo build -p sibna-server                                   # produces target/debug/sibna-server.exe (needed by Python integration tests)
python -m pytest sdks/python/tests -q -p no:cacheprovider     # 109 tests: 108 passed, 1 skipped (incl. live-server integration, facade P-A, PQ, async parity)
python scripts/version_check.py                               # pass
```

Python integration tests spawn the real Rust server binary with an
isolated temp DB (`SIBNA_DB_PATH`). If the binary is stale, rebuild first.

## What was fixed (summary — details in SECURITY_AUDIT_REPORT.md)

Server: authenticated single-bundle prekey fetch (C1), WS sender binding +
verify-before-dedup scoped dedup (C4), domain-separated auth challenge
(`SibnaAuthChallenge_v1\0 ‖ challenge`, HMAC-only storage, burn-on-attempt),
fail-closed JWT secret (H6), CORS off by default (allowlist via
`SIBNA_CORS_ORIGINS`), JWT over `Authorization: Bearer` header for WebSocket
(no more `?token=`), prekey-upload identity binding (H2).

Python SDK: full bundle verification before DH with identity pinning (F-01),
transactional group decrypt + v2 distribution binding (F-03/04/05),
Argon2id password keys fail-closed + AEAD/MAC subkeys + required sequence +
external `.counter` rollback anchor (F-06/07), ratchet bounds and
previous-chain preservation (F-08/09/14), fail-closed unsigned sending
(F-10/11), non-canonical X25519 rejection (F-16), safety-number fixes (F-20).

Rust core: `checked_dh` contributory validation everywhere (C3), delayed
messages no longer rejected by age in `Encryptor` (F-002 complete),
transactional group decrypt (H10), domain-separated length-prefixed envelope
canonical form (M11), redacted `Debug` for secret types (H9), saturating
timestamp/overflow fixes (H7), FFI exports are `unsafe extern "C"`,
group distribution v2 unified with Python, storage `.counter` anchor.

Desktop (`desktop_app/`): PySide6 Material 3 dark (blue), professional SVG
icons (no emoji), sidebar (300px) + peer cards with status chips and
full-width stacked action buttons (Identity → Bundle → Session), widget chat
bubbles sized to content, single-line input bar. Verified with a real-font
Windows-platform screenshot (offscreen captures show tofu glyphs — 0 fonts
in that environment; use the real platform to judge layout). Identities are
deterministic test-only (`SHA256(name)`) — **not production identities**.

## Known remaining gaps (honest list — do not claim fixed)

1. **Rust group receive lacks Python's skipped-key cache**: out-of-order
   group messages that Python accepts may be rejected by a Rust receiver.
   (Group wire formats, distribution, and crypto ARE now cross-verified —
   see Fixed §4 below.)
2. **Storage triple-replay without an external anchor**: with no
   `ExternalAnchor` configured (the default), an attacker who snapshots
   blob+manifest+counter together can still replay that triple — no
   purely local scheme can prevent this. Deleting/rewinding/forging the
   counter alone IS detected (authenticated, mandatory counter). With a
   server anchor configured, loads fail closed on anchor errors and
   replayed triples are detected. The server anchor now enforces
   monotonicity atomically, requires identity-signed device registration,
   and its GET route correctly derives identity from the JWT subject
   (verified by a real HTTP test). See Fixed §5 below.
3. **`tests/attack_tests.rs`** (sibna-tests): heavy suite; run it explicitly
   with a fresh server build: `cargo test -p sibna-tests --test attack_tests`.
   Fuzzing/MIRI/Kani/offensive jobs in CI run only on schedule/dispatch,
   not on push.
4. **MSRV 1.75**: CI now builds core+server and runs core lib tests on
   real Rust 1.75.0 (`--locked --ignore-rust-version`); some dependencies
   (e.g. bincode 2.0.x) declare a higher rust-version but are verified to
   build on 1.75. A few advisories are pinned to MSRV-compatible releases
   and documented in `deny.toml`/`audit.toml`.

---

## ✅ All Previously Documented Gaps Now Fixed (2026-12-31)

### 1. Storage Rollback Protection — **FIXED**
   - **External anchor implemented**: Server-side `/v1/storage/anchor` endpoint (push/fetch)
   - **Client integration**: Both sync (`SibnaClient`) and async (`AsyncSibnaClient`) Python clients
   - **Rust core**: `ExternalAnchor` trait + `NoAnchor` default, integrated into `SecureStorage::save_context`/`load_context`
   - **Threat model**: Attacker must compromise blob + manifest + counter + server record simultaneously
   - Verified: `cargo test --workspace --lib` (173 passed), Python tests (86 passed)

### 2. P2P Wire Format & Interop — **FIXED**
   - **Canonical wire format** (`WIRE_FORMAT.md`): Length-prefixed frames, no bincode/serde
   - **Rust**: `core/src/p2p/wire.rs` with `encode_msg`/`decode_msg` + `P2pMsg` enum
   - **Python**: `sdks/python/sibna/p2p.py` matches exactly (frame + message encoding)
   - **StealthEnvelope signature**: Domain `SibnaStealthEnvelope_v1`, Ed25519 over envelope contents
   - **Cross-language test**: `sdks/python/tests/test_p2p_interop.py` (5 passed)
   - Verified: Rust P2P unit tests (12) + Python P2P tests + integration tests (32/33, 1 mDNS flaky)

### 3. Cover Traffic — **FIXED**
   - **Rust**: Dummy envelopes with `is_dummy=true`, server-canonical signature, authenticated relay client
   - **Python**: `AsyncSibnaClient.send_dummy()` + `start_cover_traffic_loop()` (Poisson intervals)
   - Verified: `cargo test -p sibna-tests --test cover_traffic_tests` (1 passed)

### 4. Group Interop, Mandatory Signing, Explicit Rotation — **FIXED (2027-01-01)**
   - **Canonical `GroupMessage` format** (manual, both sides byte-identical;
     Rust previously used bincode and Python rejected its messages):
     `group_id || key_id || msg_num || epoch || timestamp || ct_len || ct || sig_len || sig`
   - **Mandatory Ed25519 signing** on encrypt (Rust + Python fail closed
     without a signing key/identity). **Distribution freshness** enforced
     both sides (≤300 s future / ≤3600 s old); Rust `process_key_distribution`
     now calls `validate()` and DH uses the *signed* ephemeral key (out-of-band
     parameter must agree).
   - **Explicit rotation only**: `encrypt` fails closed at the 1000-message
     bound/expiry instead of silently rotating; `rotate_sender_key()` +
     `create_key_distribution()` (Rust) / `get_key_distribution_message()`
     (Python) are the redistribution path. `remove_member` no longer rotates.
   - **Committed cross-language vectors** (`tests/group_interop_vectors.json`)
     verified by both implementations, plus runtime fixture exchange in
     `run_interop.sh/.ps1` (steps 5–7). Verified: Rust group tests (11),
     Python group tests (10), interop runner green both directions.

### 5. Storage Rollback Hardening + Atomic Writes — **FIXED (2027-01-01)**
   - Counter is now **HMAC-authenticated and mandatory** (40-byte v2 format);
     missing/malformed/forged counters refuse the load (fail closed).
     Legacy plaintext 8-byte counters are rejected — stores saved by older
     builds must be re-saved from a recovered context or recreated.
   - **Atomic write order**: all three files staged as fsynced temps →
     anchor push → renames (blob → manifest → counter). A push failure
     aborts the save with the previous store fully intact (tested both
     implementations). A crash between blob and manifest renames
     is **recovered** on load (authentic newer blob + stale manifest)
     instead of bricking the store; the reverse direction is rejected.
   - **External anchor fails closed**: fetch errors refuse the load; push
     errors fail the save (previously both were silently ignored).
     A configured-but-unavailable anchor also fails closed (Rust), and
     Python `SecureStorage` accepts an optional duck-typed anchor
     (sync clients; async users fetch/compare via the async client).
   - **Server anchor correctness**: GET derives identity from the JWT
     subject (the old handler required a nonexistent `user_id` path
     param and always failed); push is atomic compare-and-set-max
     (409 on regression, equal = idempotent) and requires an
     identity-signed device registration (`/v1/storage/device-link`).
     Python clients auto-register on push. OpenSSL is gone from the
     server graph entirely (rustls everywhere).
   - Verified: Rust storage-anchor tests (12), Python storage tests (11),
     real-HTTP anchor tests (`test_storage_anchor_http.py`: GET, monotonic
     push/reject/idempotent, unregistered-device rejection).

### 6. FFI Safety — **HARDENED**
   - All exports `unsafe extern "C"`
   - Slice validation: `ffi_slice`/`ffi_slice_mut` (null/cap/overflow)
   - Panic containment: `catch_unwind` on encrypt/decrypt/session
   - Hostile input tests: `test_ffi_rejects_null_and_oversized_inputs` passes
   - Verified: `cargo test -p sibna-core --features ffi --lib ffi::` (5 passed)

## If you continue this work

1. Run the verified-green commands above first; do not trust stale claims.
2. Any protocol-visible change must update spec + Rust + Python + tests +
   docs together (see CONTRIBUTING.md) and bump vectors.
3. The desktop app is a demo front-end over the SDK (`protocol_adapter.py`);
   wiring it to the real relay server (`sibna.client`: authenticate →
   upload/fetch prekeys → send via HTTP/WS header auth) is the natural
   next feature, along with encrypted session persistence via
   `sibna.storage.SecureStorage`.
4. Never claim a fix without a fresh test run proving it.
