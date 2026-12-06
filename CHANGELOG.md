# Changelog

All notable changes to Sinebar are documented in this file.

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
