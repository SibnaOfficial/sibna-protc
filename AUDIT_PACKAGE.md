# Audit Package — Sibna Protocol v3.0.2 Frozen Candidate

This package identifies the exact code snapshot submitted for independent
security audit. **The auditor's report MUST cite the full commit SHA below.**
Any code change after this freeze invalidates the mapping between report
and snapshot; fixes discovered during audit belong on a separate branch.

> Note on this file: `AUDIT_PACKAGE.md` itself (and the one-line pointer in
> `HANDOFF.md`) were added in a docs-only commit *after* the frozen tag.
> They change no code. The audited code is the tagged commit below.

## 1. Frozen snapshot

| Item | Value |
|---|---|
| Full SHA | `5d4a7350d1124dec6c7bb1b9874adb996d98745a` |
| Short SHA | `5d4a735` |
| Tag | `audit-candidate-2027-01-01` (annotated tag on the commit above) |
| Branch at freeze | `main` |
| Commit date | 2027-01-01 |
| Commit title | `docs(storage): fix Python save() anchor-order doc; add manifest->counter crash-window tests` |
| Commit URL | https://github.com/SibnaOfficial/sibna-protc/commit/5d4a7350d1124dec6c7bb1b9874adb996d98745a |
| Verify locally | `git rev-parse audit-candidate-2027-01-01^{commit}` must print the full SHA above |

## 2. CI evidence for the frozen snapshot

- Workflow run: https://github.com/SibnaOfficial/sibna-protc/actions/runs/53147809316
  (CI on `5d4a735`): **23 jobs succeeded, 0 failed, 5 skipped**.
- Skipped by design (scheduled/manual only): Fuzzing, Kani Model Checking,
  MIRI UB Detection, Offensive Tests, Outdated Dependencies.
- Per-job logs in that run are the authoritative test evidence; highlights
  verified locally before freeze include: workspace lib tests, P2P (12),
  FFI (5), integration (33), attack suite (1), cover-traffic (1),
  multi-device (3), storage-anchor (14), group-interop vectors (2 + 1
  ignored generator), aggressive server tests (7), proptest (12), Python
  suite (green; see the Python SDK job logs), the Rust↔Python interop
  runner in both directions, and the MSRV job (below).
- Dependency audit: `cargo audit` exit 0 with 2 remaining *unmaintained*
  warnings (chrono, pin-utils — no fixed upgrade exists); `cargo deny check`
  clean. Accepted advisories and their justifications are documented in
  `deny.toml` and `audit.toml` / `.cargo/audit.toml` — please review those
  justifications critically rather than trusting them.

## 3. Documents in scope for the auditor

| Document | Contents |
|---|---|
| `PROTOCOL_SPECIFICATION.md` | Normative protocol: X3DH (§2), Double Ratchet (§3), relay envelope (§4), server auth (§5), P2P handshake + canonical wire format (§6.4), groups (§6.3), storage (§7 incl. server anchor §7.3), limits (§8), invariants (§11) |
| `WIRE_FORMAT.md` | Canonical P2P wire format shared by Rust/Python |
| `SECURITY.md` | Adversarial model, mitigations, non-guarantees |
| `THREAT_MODEL.md` | Threat model detail |
| `SECURITY_AUDIT_REPORT.md` | Prior internal audit + repair history (context, not evidence) |
| `HANDOFF.md` | Build/test commands, environment quirks, known remaining gaps |

Where documentation and code disagree, **the code at the frozen SHA is
ground truth** and the discrepancy itself is a reportable finding.

## 4. Reproduction instructions (verified locally and in CI)

Toolchains: development was done on Rust 1.92 (windows-gnu) locally and
stable in CI; MSRV is **Rust 1.75** (see job below). `Cargo.lock` is tracked
and pins the 1.75-compatible dependency tree — build with `--locked`.
`.cargo/config.toml` sets resolver fallback so future `cargo update`
respects the workspace `rust-version = "1.75"`.

```bash
# Rust core + server
cargo test --workspace --lib
cargo test -p sibna-tests --test integration_tests --test attack_tests \
           --test multi_device_tests --test cover_traffic_tests \
           --test storage_anchor_tests --test group_interop_tests
cargo test -p sibna-server --test aggressive_tests
cargo clippy -p sibna-core --features p2p,pqc,argon2,ffi -- -D warnings
cargo clippy -p sibna-server -- -D warnings
cargo fmt --all -- --check

# MSRV 1.75 (real 1.75.0 toolchain; --ignore-rust-version only bypasses
# declared rust-version metadata of deps such as bincode 2.0.x whose code
# builds on 1.75 — genuine incompatibilities still fail)
cargo +1.75 build --locked --ignore-rust-version -p sibna-core --features p2p,pqc,argon2,ffi
cargo +1.75 build --locked --ignore-rust-version -p sibna-core --no-default-features
cargo +1.75 build --locked --ignore-rust-version -p sibna-server
cargo +1.75 test  --locked --ignore-rust-version -p sibna-core --lib

# Dependency audits
cargo deny check
cargo audit

# Python SDK (server binary must be built first for HTTP/integration tests)
cargo build -p sibna-server --bin sibna-server
cd sdks/python
python -m black --check sibna tests
python -m mypy sibna
python -m pytest tests/ -q        # addopts deselects interop-marked tests

# Cross-language runtime interop (ratchet + group fixtures, both directions)
bash run_interop.sh               # Linux/macOS
powershell -ExecutionPolicy Bypass -File run_interop.ps1   # Windows
```

Server tests require `SIBNA_JWT_SECRET` with ≥ 32 bytes (fail-closed by
design) or `SIBNA_ALLOW_EPHEMERAL_SECRET=1` for local development only.

## 5. Audit scope

**In scope**

- `core/` — Rust core: X3DH (+ hybrid PQXDH/ML-KEM-768), Double Ratchet,
  Encryptor framing, sender-key groups (encrypt/decrypt/distribution),
  P2P transport + handshake (canonical wire format), keystore, storage
  (manifest HMAC, authenticated counter, atomic staged writes, crash
  recovery, external anchor trait), FFI surface (`core/src/ffi/`),
  transport/relay client, safety numbers, validation limits.
- `sdks/python/sibna/` — Python SDK parity implementations of the above,
  including `storage.py`, `group.py`, `p2p.py`, and the relay clients.
- `server/` — relay server: auth (challenge/JWT), prekey store, sealed
  envelope routing + dedup, queue, WebSocket, rate limiting, and the
  storage-anchor endpoints (`/v1/storage/device-link`,
  `/v1/storage/anchor` POST/GET) including monotonic CAS.
- Cross-language compatibility: canonical wire formats (P2P §6.4, group
  messages §6.3, distribution v2), committed vectors
  (`tests/group_interop_vectors.json`, `tests/cross_sdk/`), and the
  runtime fixture exchange.
- Storage crash windows between staged renames, incl. Windows semantics.

**Out of scope**

- `desktop_app/` (demo front-end with deterministic test identities).
- `core/fuzz/`, `core/kani/` harnesses (test scaffolding, not shipped code paths).
- Third-party dependencies audited via their own advisories (see §2).

## 6. Known limitations (declared, not hidden)

1. **Rust group receiver has no skipped-key cache** — out-of-order delivery
   Python accepts may be rejected by Rust (`core/src/group/mod.rs` decrypt).
2. **Local triple replay without an external anchor**: snapshot replay of
   (blob, manifest, counter) together is detectable only when a server
   anchor is configured and consulted; the default `save_to_disk` path
   passes no anchor. With an anchor, push is monotonic (server CAS) and
   loads fail closed.
3. **Save is not one filesystem transaction**: three staged renames can be
   interrupted; every inter-rename window's load semantics are documented
   in `PROTOCOL_SPECIFICATION.md` §7 and tested. Windows rename/fsyc
   semantics in these windows deserve auditor attention.
4. **Accepted advisories** (documented in `deny.toml` / `audit.toml`):
   lz4_flex block-API issue (frame APIs only are used), url `blob:` origin
   overflow (no `Url::origin()` calls in first-party code; fix needs
   edition2024 icu4x), time RFC2822 (never parsed by first-party code;
   fix needs edition2024 time-core), quinn* in lock only as never-enabled
   optional http3 deps, chrono/pin-utils unmaintained (no fix exists).
5. **FFI destroy functions** trust the caller's handle contract
   (double-destroy is caller UB); all slices are validated and panic
   containment wraps encrypt/decrypt/session paths.
6. **Python stealth-envelope identity is Ed25519-signed** (added 2026-12-31);
   P2P still requires out-of-band identity pinning against MITM.
7. No formal verification (no ProVerif/Tamarin/Kani proofs shipped);
   Kani/MIRI/fuzz CI jobs are scheduled-only and were skipped in the
   freeze run.
8. **This snapshot is a research prototype.** It has not received an
   independent audit — that is the purpose of submitting it. Do not
   describe it as production-safe until the auditor's report says so,
   against this exact SHA.
