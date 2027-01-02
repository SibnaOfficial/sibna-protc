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
| RT-03 | Session-state rollback replay | `d8cf193`, `2e2c164` | Unified signed device snapshot + confirmed anchor push (final-review redesign); `TestRT03Rollback` (startup refusal), `TestRT03SeqTamper`, `TestRT03AnchorOutages`, `TestThreePartySnapshotRestore` | **Closed** (see Final-review hardening) |
| RT-04 | Fragment reassembly unbounded | `063b3ba` | `TestRT04FragmentBounds` (≤8 concurrent sets) + sender-side caps (≤1024 frags, ≤64 MiB), chunk/per-peer/global byte caps, 120 s TTL, conflict rejection | **Closed** |
| RT-05 | Deterministic OPK republication/reuse | `87a2ef7`, `2e2c164` | `TestRT05OpkNotRepublished`, `TestRT05CrashAndRollback` (crash-after-consume + rollback-restore refusal), Rust `v4_bundle_claim_atomic_under_concurrency` (exactly one claim winner); consumption inside the RT-03 signed snapshot/anchor regime | **Closed** (pool exhaustion falls back to SPK-only bundle, documented) |
| RT-06 | PQ first-message loss wedges session | `063b3ba` | `TestRT06PqFirstLossRecovery` (dropped first frame → second message establishes) | **Closed** |
| RT-07 | Mailbox token in URL → DEBUG logs | `8c1a59e` | Token now via `X-Sibna-Mailbox-Token` header; TraceLayer spans carry path only. Re-run of debug-log probe: token absent | **Closed** |
| RT-08 | Prior-epoch mailbox stranding | `8c1a59e` | Facade registers+polls a 7-epoch window (owner-derivable tokens); live probe re-run delivers | **Closed** |
| RT-09 | Dedup race (4/8 accepted) | `8c1a59e` | Rust `v4_dedup_race_exactly_one_accepted` + quota atomicity test; live re-run: `[202, 409×7]` | **Closed** |
| RT-10 | Raw mailbox token in stored queue value | `8c1a59e` | Server stores only `token_id` hash in envelope (asserted in Rust v4 test); client re-injects presented raw token for sealed AD. DB re-scan: raw hex absent (raw bytes remain only inside the public signed bundle, by design) | **Closed** |
| RT-11 | No v4 fuzz coverage | `a03f095`, `be55e4e`, `f80e2b6` | **Correction (final review):** the earlier "success" runs used `-runs=0` (compile/init only) and do NOT count as fuzzing. Fixed in `be55e4e`: `-max_total_time=30 -runs=-1` (real mutation) + committed seed corpora (valid+malformed per v4 target). Run **53288532225** on `f80e2b6` executed real mutation fuzzing: crypto_encrypt 456,109 runs/31s, ratchet_decrypt 40,033/31s, handshake_x3dh 9,145,345/31s, padding 6,661/31s, **wire_v4_bundle 235,647/31s (3 seeds), wire_v4_sealed 44,475/31s (3 seeds), wire_v4_header 346/31s (3 seeds)** — no crashes. Python fragment-storm invariant test also covers facade-side reassembly. | **Closed (real mutation evidence above)** |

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

## Final-review clarifications (post-report, same branch)

**RT-01 trust anchor.** The sealed-box signature proves the *claimed*
Ed25519 key signed this box for this recipient — it does not by itself
establish that the claimed key IS "Alice" in any pre-existing global
sense (there is no global identity registry). Trust is anchored two
ways: (1) the receiver cross-checks the claimed identity against the
sender's *published, self-signed BundleV4* (its `x25519_identity_key`
must equal the sealed `sender_x25519`; mismatch → drop, regression
`TestRT01BundleMismatch`), and (2) first-contact trust remains TOFU +
out-of-band safety-number verification at the application layer —
`ReceivedMessage.peer_id` is authenticated-as-claimed-key, and callers
who need a specific human must pin expected identity hexes themselves.
An attacker signing with their OWN key can only ever be attributed to
that key, never to Alice.

**RT-03 anchor integrity.** The embedded sequence is now covered by an
Ed25519 signature over the whole exported state (`facade_sig`), so
editing `facade_seq` in a restored backup is detected at load
(regression `TestRT03SeqTamper`). The anchor backend (loopback hub /
server storage-anchor with CAS-monotonic push) lives outside the
SessionStore backup, so restoring old files cannot rewrite it;
concurrent pushes resolve to the max (server CAS is one write txn).
Residual: if the anchor is unreachable at load time the last-known
high-water mark is used (never decreases in-memory); a fresh empty
store adopts the anchor instead of bricking reinstalls, while an
existing store lagging the anchor is refused at startup.

**RT-05 concurrency/crash.** Responder marks consumption synchronously
immediately after a successful trial decrypt (no await in between), so
a crash after decrypt-but-before-save loses at most the in-flight
message, never double-accepts the OPK. Two concurrent relay claims for
the same bundle resolve atomically (single-winner `remove`, Rust test
`v4_bundle_claim_atomic_under_concurrency`). Backup rollback of the
consumed set is caught by the RT-03 anchor gate at startup/load.

**RT-06 idempotence.** Retries reuse the SAME session (same ephemeral,
same `kem_ct`) until the peer's first valid inbound message; the
responder's decapsulation is stateless and OPK consumption is marked
only on authenticated decrypt, so loss/duplication of early messages
or ACKs cannot create conflicting sessions or burn secrets (regression
covers drop×2 + duplicate redelivery).

## CI evidence (dispatched runs on this branch)

| Run | HEAD | Fuzzing | Overall |
|---|---|---|---|
| 53227866933 | `612b1db` | failure (pre-existing unused import) | failure |
| 53228876688 | `d2db99f` | **success** (first green) | failure (Kani/Miri legacy) |
| 53229679405 | `9d1b434` | success | failure (Kani/Miri) |
| 53230439619 | `1868800` | success | failure (Kani/Miri) |
| 53231796899 | `cd790fa` | success | failure (Kani only; Miri fixed) |
| 53237022339 | `d0e65ed` | success | failure (Kani only) |
| 53238920877 | `f0fc06c` | success | failure (Kani only) |
| 53241803627 | `47c1396` | success | failure (Kani only) |
| 53243373295 | `7f72683` | success | failure (Kani only) |
| 53246097095 | `d4a7881` | success — **but `-runs=0` compile-only (superseded, see RT-11 correction)** | failure (Kani only) |
| 53288532225 | `f80e2b6` | **success — REAL mutation fuzzing** (30s/target table in RT-11 row) | failure (Kani + Python SDK ubuntu anchor-push flake, fixed in `02f387d`) |
| final confirmation dispatch | this report's HEAD | verified after this commit; see run list on the branch | Kani only expected |

Run URLs: `https://github.com/SibnaOfficial/sibna-protc/actions/runs/<id>`.

**Kani status (not P-AB-caused):** the Kani job has failed on scheduled
main runs since Dec 2026 (runs 49129607435, 50598129315, 52081572885,
all failure incl. Kani). Root causes found during this review were
infra-only (CBMC asset renamed upstream; `cargo kani --setup` flag
removed; harness bins never declared; `kani` crate versions
unresolvable from crates.io) plus a genuine upstream incompatibility:
**correction — CI logs prove the verifier that actually ran was
kani-verifier v0.68.0 built from revision
`969f4648980a8e66cd0ca32fd3e714a55ac32cef`** (not a 0.69.0 release):
its library still fails to compile (`KaniModelSimdBitmask` duplicate
diagnostic, then unknown `byte_str` feature) against current
toolchains. Seven dispatched iterations document this progression
(CBMC install fixed, harness bins declared, git-tag lib dep, setup
subcommand, env -u RUSTFLAGS); the remaining failure is upstream
toolchain drift, tracked here as a separate infra item. All other
28 jobs — including **Fuzzing with real mutation runs** — pass.

## Final-review hardening (second pass, same branch)

- **RT-03 redesign (unified snapshot):** per-peer files + global counter
  falsely rejected healthy sessions saved earlier (counter advanced by
  another peer's save). Replaced with ONE signed device snapshot
  (all sessions + consumed OPKs + profiles + pending PQ + rate stock)
  under a single monotonic seq, anchor-confirmed on every persist
  (push awaited; failure raises — no fire-and-forget), fail-closed when
  the anchor is unreachable with existing state, and fresh-install
  adoption only for a genuinely empty store. Regression:
  `TestRT03AnchorOutages` (fetch/push outage), `TestThreePartySnapshotRestore`
  (Alice+Eve interleaved saves survive restart), `TestRT03SeqTamper`.
- **RT-05 hardening:** OPK consumption now lives inside the same signed
  snapshot/anchor regime (rollback to pre-consumption backup is refused
  at startup), crash-after-consume does not republish, and the relay
  claim is atomic single-winner (`v4_bundle_claim_atomic_under_concurrency`,
  v3 handler fixed likewise). Regressions: `TestRT05CrashAndRollback`.
- **RT-06 idempotence evidence:** drop×2 then establish, plus duplicate
  redelivery dropped without corruption (`TestRT06PqFirstLossRecovery`
  extended) — retries reuse one session/one `kem_ct`, responder
  decapsulation is stateless, consumption only on authenticated decrypt.

## Final-review addendum (post-acceptance corrections)

- **RT-03 anchor commit protocol:** `_persist()` is now anchor-FIRST
  (push confirmed → snapshot write) under a global persistence lock, so
  a crash between the steps leaves anchor > snapshot and the next start
  refuses the stale snapshot instead of accepting it; `None`/failed
  anchor fetch with existing state fails closed (no adoption with an
  advanced anchor). Regressions: `TestRT03AnchorCommitOrdering`
  (crash-after-push-before-write refusal, `None`-anchor refusal),
  `TestRT03AnchorOutages` (fetch/push outages), `TestThreePartySnapshotRestore`.
- **RT-05 consumption binding:** `self:opk_consumed` as a separate key
  was removed — consumption lives only inside the anchor-committed
  snapshot (marked in-memory on trial success, durable only via the
  confirmed commit before delivery). Regressions:
  `TestRT05CrashSemantics` (crash pre-commit recovers cleanly with
  single durable use; rollback-to-pre-consumption refused at startup).
- **Rate-stock privacy:** raw bearer tokens are persisted only inside
  the snapshot when the store may hold secrets; plain stores never
  receive them (`TestRateStockPrivacy` scans every stored value).
- **RT-11 status corrected:** earlier "success" runs were `-runs=0`
  compile-only and are superseded by real mutation evidence
  (run 53288532225, per-target counts in the RT-11 row).

## Residual risks explicitly NOT closed here

1. **Registration linkability** (control plane knows account↔token-hash batch) and **bundle-fetch target visibility** — documented design residuals of v4.0 (spec §9/§11), unchanged by this phase.
2. **Sealed-key rotation** in the facade remains seed-deterministic (continuity) — metadata forward secrecy is still limited; rotation policy belongs to a future profile revision.
3. **Header timing coarse leak** (64-message blocks) remains by design tradeoff.
4. **Polling receive is at-most-once** after fetch-delete (crash between fetch and decrypt loses the message) — unchanged v4.0 semantics.
5. **Fuzz targets unverified until CI nightly runs them** (no nightly locally); `libsa` parity workflow still must be applied in that repo (unreachable from here).
6. Nothing pushed; P-C not started, per instructions.
