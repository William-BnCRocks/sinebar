# Changelog

All notable changes to Sinebar are documented in this file.

## [Unreleased]

### Added

* **Replayable verdicts:** The harness verdict JSON embeds the shrunk steps, fault plans, shadow configuration, action schema hash, and a base64 `.sbtr` for the planted and clean failures. `replayVerdictJson`, `ShadowRunner.replaySbtr`, and `replaySbtrBase64` replay them. BFS and shrink JSON embed the same trace object.
* **Trigger IDs:** Optional `Sut.failureTriggerId`, `FailureSignature.trigger_id`, `ShrinkResult.trigger_changed`, and `ShrinkConfig.require_same_trigger`.
* **Fast lane:** `zig build test-fast`, `-Dtest-filter`, `check-rules`, `audit-debug`, and `addFastTest` for consumers. A filter that matches nothing fails.
* **C ABI comparison:** `addCAbiAudit` compares header prototypes and struct layouts with the Zig exports and rejects exports missing from `.symbols`. Returned pointers must match in constness, a name with several differently typed declarations is reported as ambiguous, and only the exact Zig runtime members are exempt.
* **Never-varied fields:** Harness and sensitivity reports list projection fields that held one value across all clean runs. `require_varying_fields` makes them inconclusive.
* **Child stderr:** `SBPP` results keep the last 4 KiB of child stderr. `ChildRunResult`, `CrossBinaryResult`, `DifferentialOracle.CompareResult`, and `SliceCompareResult` gained `writeJson`.
* **Freestanding attestation:** `addAttestedContractAudit` returns a generated module that exists only after the freestanding compiles succeed. `verifyAttestedContract` requires it.
* **Schema mismatch details:** `DecodeDiagnostic` and `ConformanceResult` report the expected and actual action schema hashes.
* **Scenario runner and replay files:** `sinebar.scenario`, `sinebar.replay`, `addScenarioRunner`, and `zig build scenario -- --test <name>`, `--replay <path>`, or `--list`. A replay must reproduce its `sinebar.replay.v1` file byte for byte.
* **Protocol framing example:** `examples/protocol_framing.zig` checks HTTP/1.1, WebSocket, and multipart decoders against separate specifications, with one planted violation per invariant.
* **`replayEnabledTrace`** replays a trace and also requires every action to be enabled in its state. `verify.Options` gained `max_stutter_steps`.
* **32-bit check:** `zig build check-32bit`, included in `audit`, and `default_32bit_freestanding_targets`.

### Changed

* **Verdict schema is now `sinebar.harness_verdict.v2`.** `replayVerdictJson` rejects v1.
* **Failures print by default.** `verifyHarness` writes a report to stderr for `killed` and `inconclusive` verdicts when no writer is configured.
* **Planted startup failures no longer count as kills.** They are `inconclusive` unless `planted_expect_startup_failure` or `planted_expected_kind = .startup_error` is set.
* **Audit matrices gate optimized legs on Debug.** `.prerequisites` hold back every leg, including Debug.
* **C ABI audits are stricter.** Existing audits can fail on mismatched prototypes or unlisted exports. See `.allowed_unlisted_exports`, `.unverified_signatures`, and `.compare_signatures`.
* **Sensitivity audits are labelled `comparator_coverage`,** which is what they measure.
* **`CrashOracle` checks the simple prefixes of every epoch before it spends the reorder budget.** A bug that both kinds of plan can reach is now reported as a prefix.
* **The no-comments audit lists every violation in one run** and accepts an `.allow` list. The default still forbids all comments.

### Fixed

* `auto_shrink` no longer reports a minimal result when an array or scalar search cap left values unsearched. It now searches whole arrays, and `ShrinkResult` gained `search_truncated` and `isMinimal`.
* BFS shrinking replays each candidate once instead of twice.
* `canonicalHash` and `canonicalOrder` now compile for vectors.

## [0.1.1] - 2026-12-08

Feature, diagnostics, security-hardening, and modularity release for **Zig 0.17.1+**.

### Added

* **BFS Symmetry Reduction, Properties & Witness Corpus (`src/bfs.zig`, `src/hash.zig`):**
  * Opt-in `Model.canonicalize(*State)` symmetry reduction, `SymId(tag)` / `canonicalizeSymIds`, and `sortCanonicalPool` for collapsing symmetric state-space permutations while preserving concrete counterexample replayability (#19).
  * First-class `sometimes_*` and `reachable_*` milestone properties on `BfsModelChecker` with shortest concrete witness traces, `PropertyWitness`, `expectAllPropertiesReached`, and canonical property-invariance enforcement (#33, #34).
  * Opt-in `BfsConfig.record_witness_corpus` / `max_witness_buckets` synthesizing `WitnessEntry` corpora across reached properties, `(ActionTag, accepted/rejected)` transitions, terminal states, and `Model.witnessBucket` buckets (#34).
* **Shadow Testing, Corpus Replay & Projection Sensitivity (`src/shadow.zig`):**
  * Zero-allocation `PropertyTracker(Model)`, `CorpusConfig`, `CorpusRunResult`, and `ShadowRunner.runTraceObserving`, plus `ShadowRunner.runCorpus` with per-step OOM sweeping (allocating a step-copy buffer via the caller's allocator when sweeping nonempty witnesses) and `require_all_properties` enforcement (#34).
  * Comptime projection-field perturbation audit (`ShadowRunner.auditSensitivity` / `auditSensitivityWithConfig`) with `AuditProfile.deep` nested-leaf sweeps to detect dead or unobserved projection fields (#31).
  * Model-side `StepFaultReader` and scheduled vs. reached `FaultCoverage` counters in `RunSummary` (#25).
  * Array-descending default `mismatchId`, buffer-backed `checkInvariants`/`mismatchId` scratch buffers, `fuzz_bounds` action hints, and expected vs. projected `mismatch_detail` diffs (#23, #24).
* **Offline Trace Conformance & Bounded SBTR Decoding (`src/conformance.zig`, `src/trace.zig`):**
  * Zero-allocation offline `SBTR` trace conformance runner (`TraceConformanceChecker`, `checkSteps`, `checkSbtrBytes`) validating captured traces against `PureModel` (#27).
  * Checked decoded-memory budget before `SBTR` slice allocation with streaming validation preserved for inputs beyond the materialized budget (#32).
* **Environment, `SBPP` Conformance & Diagnostics (`src/sim_io.zig`, `src/sbpp.zig`, `src/shrink.zig`):**
  * Declarative `SimIo` `HostPolicy` for deterministic insecure-mode fault injection (injecting `0755`/`0644` by default to test `0700`/`0600` enforcement) and loopback-only bind guards (#20).
  * Language-neutral `SBPP` (`sinebar-pipe/1`) golden wire conformance vectors in `vectors/sbpp_v1.json` (#22).
  * Human-readable `format()`, zero-allocation `writeSummary()`, and `writeJson()` diagnostics across `bfs`, `shadow`, `shrink`, `trace`, and `conformance`, plus `action_seed`/`shadow_seed` telemetry and `ShrinkResult` alternate-failure tracking (`alternate_failures_seen`, `first_alternate_signature`) (#21, #28, #29, #30).

### Changed

* **Capability Module Split (`src/sim_io.zig`, `src/fault_stream.zig`, `src/sbpp.zig`):** Extracted `SimIo`/`HostPolicy`, `FaultReader`/`FaultWriter`, and the `SBPP` wire codec/process driver into dedicated modules with per-module `zig build test-<mod>` targets and 100% backwards-compatible public re-exports (#26).

## [0.1.0] - 2026-12-06

Initial public release for **Zig 0.17.1+** with zero external dependencies and lazy, test-only integration.

### Added

* **Deterministic Environment & Fault Injection (`src/env.zig`, `src/poisons.zig`):**
  * `Env`, dual-clock `VirtualClock` (`mono_ns` + signed `wall_ns`), `StepOdometer`, `StepFailingAllocator`, and `checkAllAllocationFailures` re-export.
  * Composable, chainable `StepFaultPlan` builders (`withClockDeltas`, `andClock`, `andMonoDelta`, `andWallDelta`, `andOom`, `andStreamFault`, `andChannelStreamFault`, `andDiskFault`) supporting directional and multi-fault stream plans.
  * `FaultReader`, `FaultWriter`, and `SimIo` (`std.Io` virtual-clock adapter).
  * Deterministic hostile-input poison pools and fuzz-byte decoders (`f32`/`f64`, integers, UTF-8, and byte frames).
* **Canonical Hashing, `SBTR` Traces & Bounded BFS (`src/hash.zig`, `src/trace.zig`, `src/bfs.zig`):**
  * Padding-free, fail-closed `canonicalHash` / `canonicalEql` with `canonicalView()` hook support.
  * Versioned binary `SBTR` trace codec (`encodeTrace`, `decodeTrace`), total infallible `decodeFuzzBytes`, human-readable trace formatting, standalone `.zig` regression test emission, and `TraceStep.init` / `TraceStep.withFault`.
  * `BfsModelChecker` with exact collision-safe state deduplication, `inv_*` / `checkInvariants` / two-state `checkTransition`, terminal state and livelock/stutter detection, `min_depth_reached` coverage floor, and fault-aware `replayTrace`.
* **Two-Tier Shadow Testing & Signature-Locked Shrinking (`src/shadow.zig`, `src/shrink.zig`):**
  * `ShadowRunner` stepping pure models alongside mutable SUTs with paired `initNearLimit`, error/OOM rollback parity, `sut_clock_mutation` enforcement, state-guided `runGuided`, `std.testing.fuzz` bridge (`fuzzTestOne`), independent `ShadowConfig.model_allocator`, and optional `Model.init(allocator)` / `Model.deinit` lifecycle hooks.
  * Fixpoint signature-locked trace and payload shrinker (`shrinkTrace`) preserving `(failure_kind, origin, oom_injected, failed_invariant_id, error_code, expected_error_code, exit_code)` with optional enum/union tag shrinking and `rejected_other_signature` telemetry.
* **Differential Testing & Out-of-Process `SBPP` Driver (`src/diff.zig`):**
  * In-process `DifferentialOracle` with `.bit_exact` and `.ulp` (`ulpDistanceF32` / `ulpDistanceF64`) tolerances.
  * Crash-safe `SBPP` (`sinebar-pipe/1`) cross-binary driver (`SbppDriver` / `SbppChild`) with startup/step watchdogs, `behavioralSignature` / `behavioralClassifier`, and `shrinkCrossBinaryFailureWithClassifier`.
* **Build Matrix & Self-Auditing Tooling (`build.zig`, `tools/audit_tool.zig`, `examples/`):**
  * Caller-owned `addAuditMatrix` across `Debug`, `ReleaseSafe`, and `ReleaseFast` with `.modes`, `.make_imports`, `.configure_module`, `.cross_targets`, and `.profile` (`activeAuditProfile()`).
  * Per-module `zig build test-<mod>`, `zig build audit-map`, `zig build audit-boundaries`, and offline lazy-dependency `examples/consumer_smoke/` verification.
