# Sibna P-AB — Security Remediation & Regression Report

> Branch: `phase-ab-security-remediation` (from `4b6ec41`, not pushed to main).
> Baseline report: `P_AB_RED_TEAM_REPORT.md` (unchanged original).
> **Numbering correction:** the original report used "RT-06" twice (PQ-loss
> in §أ and the tamper-fuzz negative result in §ب). In this tracking document
> the tamper-fuzz negative result is **RT-06N**; RT-06 always means the PQ
> first-message-loss availability flaw.

## Closure table

| ID | Finding | Fix commit | Regression evidence | Status |
|---|---|---|---|---|
| RT-01 | Sealed-sender impersonation (critical) | `11d1403` | `TestRT01Impersonation` (Eve→Bob as Alice now times out, never delivered); Rust `sealed_sender_roundtrip...` forged-signer case | **Closed** |
| RT-02 | Malformed/replayed frames crashed `receive()` | `063b3ba` | `TestRT02MalformedFramesDropped` (re-sealed tamper dropped, next genuine delivered; drop counters + >100/s flood guard) | **Closed** |
| RT-03 | Session-state rollback replay | `d8cf193` | `TestRT03Rollback` (embedded seq < independent anchor → `SibnaError`, stale session refused). Anchor: loopback hub / server storage-anchor (device 0), independent of the SessionStore backup | **Closed** (single-device facade assumption documented) |
| RT-04 | Fragment reassembly unbounded | `063b3ba` | `TestRT04FragmentBounds` (≤8 concurrent sets) + sender-side caps (≤1024 frags, ≤64 MiB), chunk/per-peer/global byte caps, 120 s TTL, conflict rejection | **Closed** |
| RT-05 | Deterministic OPK republication/reuse | `87a2ef7` | `TestRT05OpkNotRepublished` (consumed OPK never republished after recreate; responder-side single-use enforced; loopback claim-delete mirrors relay) | **Closed** (pool exhaustion falls back to SPK-only bundle, documented) |
| RT-06 | PQ first-message loss wedges session | `063b3ba` | `TestRT06PqFirstLossRecovery` (dropped first frame → second message establishes) | **Closed** |
| RT-07 | Mailbox token in URL → DEBUG logs | `8c1a59e` | Token now via `X-Sibna-Mailbox-Token` header; TraceLayer spans carry path only. Re-run of debug-log probe: token absent | **Closed** |
| RT-08 | Prior-epoch mailbox stranding | `8c1a59e` | Facade registers+polls a 7-epoch window (owner-derivable tokens); live probe re-run delivers | **Closed** |
| RT-09 | Dedup race (4/8 accepted) | `8c1a59e` | Rust `v4_dedup_race_exactly_one_accepted` + quota atomicity test; live re-run: `[202, 409×7]` | **Closed** |
| RT-10 | Raw mailbox token in stored queue value | `8c1a59e` | Server stores only `token_id` hash in envelope (asserted in Rust v4 test); client re-injects presented raw token for sealed AD. DB re-scan: raw hex absent (raw bytes remain only inside the public signed bundle, by design) | **Closed** |
| RT-11 | No v4 fuzz coverage | `a03f095` | New targets `fuzz_wire_v4_bundle/sealed/header` registered in `core/fuzz/Cargo.toml` and added to the nightly CI fuzz job; Python fragment-storm invariant test. **Not executed locally** (no nightly toolchain here; first CI run is the compiler gate) | **Open — verification pending CI** |

## Suspicion investigations (post-fix)

| Suspicion | Method | Outcome |
|---|---|---|
| Rate-token quota race | Rust concurrency test (8×200 parallel issues) | **Held** — atomic `incr_u64_if_le`; ≤5 batches accepted |
| Header-trial timing | Local timing measurement: 0.05ms (n=0) → 13.3ms (n=500) pre-fix | **Confirmed, mitigated**: trial work padded to 64-step blocks with full dummy trials (post-fix: n=0/50/63 all ≈1.6ms; n=500 still block-proportional — documented coarse residual) |
| Concurrent `receive()` | Regression test (2 tasks, 2 messages) | **Fixed by design**: serialized via receive lock; no loss/duplication |
| Concurrent `send()` same peer | Regression test (20 gathered sends) | **Fixed**: per-peer send locks; all 20 delivered |
| Sealed expiry unbounded | Code + bounds added | **Fixed**: receiver rejects `expiry > now+7d+300s` as well as expired |

## Verification runs (final)

- Python full suite: **134 tests, 0 failures, 1 skipped** (includes 6 red-team regressions + concurrency + fragment-fuzz invariants).
- Rust: `--lib` **182 passed**; `ports_tests` 5; `wire_v4_session_tests` 3 (incl. Rust↔Python cross vectors both directions); server `v4_tests` 3 (E2E+server-view, dedup race, quota race). Clippy `-D warnings`, fmt, mypy, black: clean. Version consistency: pass. Group interop steps 5–7 (Python→Rust→Python fixtures): pass.
- Red-team re-runs on fixed code: impersonation blocked; DB scan shows no raw token hex in queue values; dedup race yields exactly one 202; DEBUG logs contain no token.

## Commits on this branch (since 4b6ec41)

```
c2a7581 test(p-ab): reproduce RT-01..RT-06 as failing regression tests (evidence)
11d1403 fix(p0/rt-01): Ed25519-bound sealed sender (Rust+Python+spec)
063b3ba fix(p1): RT-06 kem_ct retention; RT-04 fragment bounds; RT-02 bounded drops
87a2ef7 fix(p1/rt-05): single-use OPK enforcement + loopback claim-delete
d8cf193 fix(p1/rt-03): independent monotonic anchor; rollback loads refused
8c1a59e fix(p2): RT-07 header token + log redaction; RT-08 epoch window;
               RT-09 atomic dedup/quota; RT-10 token stripping at rest
46c8d4e fix(p-ab suspicions): send/receive locks; header-trial timing padding
a03f095 test(p3/rt-11): Wire v4 fuzz targets + nightly CI wiring
7e8301b fix(p-ab): typing/format polish, quiet anchor pushes, profile completion
```

## Residual risks explicitly NOT closed here

1. **Registration linkability** (control plane knows account↔token-hash batch) and **bundle-fetch target visibility** — documented design residuals of v4.0 (spec §9/§11), unchanged by this phase.
2. **Sealed-key rotation** in the facade remains seed-deterministic (continuity) — metadata forward secrecy is still limited; rotation policy belongs to a future profile revision.
3. **Header timing coarse leak** (64-message blocks) remains by design tradeoff.
4. **Polling receive is at-most-once** after fetch-delete (crash between fetch and decrypt loses the message) — unchanged v4.0 semantics.
5. **Fuzz targets unverified until CI nightly runs them** (no nightly locally); `libsa` parity workflow still must be applied in that repo (unreachable from here).
6. Nothing pushed; P-C not started, per instructions.
