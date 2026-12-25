# Changelog

All notable changes to Sinebar are documented in this file.

## [0.2.0] - 2026-12-25

Typed effects, a model-checking DSL, automatic shrinking, simulated networks, and replayable verdicts for **Zig 0.17.1+** (#36 to #54).

### Added

* **Typed effects (`src/effects.zig`):** `Clock`, `Net`, `Fs`, and `Rng` service bundles checked at comptime by `validateServiceBundle`, with a bounded in-memory `TestLayer`. `zig build audit-effects` reports direct OS and `std.Io` calls outside the effects boundary (#51).
* **`verify` DSL and automatic shrinking (`src/verify.zig`, `src/auto_shrink.zig`):** `verify.model` declares states, actions, preconditions, and invariants. `verify`, `verifyShadow`, and `verifyWalks` check them, shrink any failure, and export it as SBTR (#52).
* **Scenario runner and replay files (`src/scenario.zig`, `src/replay.zig`):** `addScenarioRunner` and `zig build scenario -- --list`, `--test <name>`, or `--replay <path>`. A replay must reproduce its `sinebar.replay.v1` file byte for byte (#53).
* **Simulated network (`src/sim_net.zig`):** `SimNetwork` with partitions, drops, duplicates, reordering, and delays, plus per-node `VirtualClock` skew and drift through `NodeClockSkew` (#48).
* **Crash checks (`src/crash_oracle.zig`):** `CrashLog` records `SimIo` writes. `CrashOracle` checks recovery from every crash prefix without a completed `fsync`, then from bounded reorderings (#46, #50).
* **Linearizability and path costs:** `LinearizabilityChecker` checks concurrent histories without heap allocation. `BfsConfig.max_cost` and `Model.transitionCost` bound cumulative cost (#49).
* **Harness verdicts (`src/shadow_harness.zig`):** `verifyHarness` and `verifyFuzzHarness` require a planted bug to fail and the clean implementation to pass. `-Dsinebar-report=json` writes one `sinebar.harness_verdict.v2` NDJSON line per verdict, and `replayVerdictJson` replays the embedded trace (#47, #50).
* **Module contracts (`src/contract.zig`):** `verifyContract`, comptime layout assertions, `addContractAudit`, and `addAttestedContractAudit`, which attests freestanding compiles (#36, #37, #38, #50).
* **Build audits:** `addCAbiAudit` compares C headers, struct layouts, and exports with a static library. `addNoCommentsAudit` rejects comments, with an optional `.allow` list (#41, #45, #50).
* **Fast lane:** `zig build test-fast`, `-Dtest-filter`, `check-rules`, `audit-debug`, `check-32bit`, and `addFastTest` for consumers. A filter that matches nothing fails (#50).
* **Shrinking detail:** `ShrinkResult.isMinimal` and `search_truncated` show when a search stopped early. `Sut.failureTriggerId` and `ShrinkConfig.require_same_trigger` separate bugs that share a signature (#50, #53).
* **Diagnostics:** Schema mismatches report both hashes, cross-binary results keep the last 4 KiB of child stderr, and sensitivity reports list fields that never varied (#50).
* **BFS helpers:** `Model.witnessIsRejected` classifies witnesses, and `replayEnabledTrace` also requires every replayed action to be enabled (#40, #53).
* **Examples:** `examples/protocol_framing.zig`, `examples/effects_service.zig`, `examples/verify_dsl.zig`, and `examples/harness_failure_report.zig`.

### Changed

* **`BfsStatus` gained `cost_exceeded` and `positive_cost_cycle`.** Exhaustive switches over it need both cases (#49).
* **`addAuditMatrix` runs optimized native legs only after Debug passes.** `.prerequisites` hold back every leg, including Debug (#50).
* **Sensitivity reports are labelled `comparator_coverage`,** which is what they measure (#50).

### Fixed

* `canonicalHash` and `canonicalOrder` now compile for vectors (#50).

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
