# Sinebar

A Zig testing library for deterministic simulation, state exploration, and failure shrinking.

Instead of chasing flaky bugs across wall-clock timers, random seeds, and `ReleaseFast`-only crashes, Sinebar lets you run your code under controlled faults, explore edge cases systematically, shrink failing traces without losing the original bug, and save failures as versioned binary traces and runnable `.zig` regression tests.

## What It Gives You

* **Zero Runtime Overhead:** Add Sinebar as a lazy, test-only dependency and run your test suite across `Debug`, `ReleaseSafe`, and `ReleaseFast` from one build step. Release builds never link it, and offline builds that skip verification never fetch it.
* **Controlled Fault Injection & Crash-Prefix Verification:** Drive monotonic and wall-clock jumps, step-scoped allocation failures, directional partial stream reads/writes (`FaultReader`, `FaultWriter`), deterministic `std.Io` virtual time (`SimIo` with declarative `HostPolicy` and optional `CrashLog` write-log recording), disk errors, exhaustive un-`fsync`ed crash-prefix and reorder checks (`CrashOracle` with direct recovery callbacks and `SBPP` step adapter), freestanding `canonicalHash`-safe simulated networks with partitions, reorder/drop/duplicate/delay, and per-node `VirtualClock` skew (`SimNetwork`, `NodeClockSkew`, `NetAction`), and hostile float, integer, and UTF-8 inputs from a single deterministic environment.
* **Exhaustive State Exploration:** Check single-state (`inv_*` / `checkInvariants`) and two-state (`checkTransition`) invariants across reachable value states with exact collision safety, opt-in symmetry reduction (`Model.canonicalize`, `SymId`, `sortCanonicalPool`), `sometimes_*` / `reachable_*` milestone properties, witness corpus synthesis (`record_witness_corpus`, `Model.witnessIsRejected`), deadlocks/livelocks, and `min_depth_reached` coverage floors.
* **Model-Driven Shadow Testing & Fuzzing:** Step a pure reference model alongside your implementation (`ShadowRunner`) under paired near-limit initialization, verify error-path and OOM rollback parity, certify dual-polarity harnesses with planted-bug liveness proofs and NDJSON verdicts (`verifyHarness`, `verifyFuzzHarness`, `-Dsinebar-report=json`), replay BFS witness corpora (`runCorpus`), audit projection-field sensitivity (`auditSensitivity`), and bridge directly into `std.testing.fuzz` (`fuzzTestOne`). Note: `Sut.init` and `Sut.step` must treat `env.clock` as read-only (`sut_clock_mutation` invariant) and drive clock advances/jumps via `TraceStep.fault_plan`.
* **Replayable Traces, Offline Conformance & Shrinking:** Shrink long failing traces and action payloads to a fixpoint while preserving the original failure signature (`shrinkTrace`, surfacing `alternate_failures_seen`), decode/validate `.sbtr` traces under checked memory budgets (`decodeTraceWithBudget`, `TraceConformanceChecker` / `checkSteps` / `checkSbtrBytes` for passive offline trace conformance), emit runnable `.zig` regression tests, and format diagnostics via `writeSummary` and `writeJson`.
* **Cross-Binary Differential Testing:** Compare outputs in-process (`DifferentialOracle` with bit-exact or ULP bounds) or across external oracle binaries over `SBPP` (`SbppDriver` / `SbppChild`, with language-neutral golden wire conformance vectors in `vectors/sbpp_v1.json`) to catch panics, hangs, and silent mismatches.
* **Declarative Module Contracts & Build Hygiene:** Verify zero-coupling `pub const sinebar_contract = .{ ... };` declarations via `verifyContract` + `addContractAudit` (including `.freestanding` purity compilation), verify static-library C ABI symbol exports, header hygiene, and PIC shared-library linkability via `addCAbiAudit`, enforce zero comments across Zig sources via `addNoCommentsAudit`, and assert wire/bounded layouts at comptime (`assertWireLayout`, `assertCanonicalState`, `assertBoundedType`).

## Quick Start

Status: `v0.1.1+` · Minimum toolchain: **Zig 0.17.1+** · Zero external dependencies.

When working in a local clone of this repository (`.githooks/` applies to clones only and is not needed when consuming Sinebar as a dependency):

```bash
git config core.hooksPath .githooks
chmod +x .githooks/pre-commit .githooks/pre-push
zig build test
zig build audit
```

## Lazy Dependency Integration (Zig 0.17.1+)

Add Sinebar to your `build.zig.zon` with `.lazy = true` pinned to a commit or release tag:

```zig
.dependencies = .{
    .sinebar = .{
        .url = "git+https://github.com/William-BnCRocks/sinebar#<commit-or-tag>",
        .hash = "<zig-package-hash>",
        .lazy = true,
    },
},
```

Populate `.hash` once with `zig fetch --save=sinebar git+https://github.com/William-BnCRocks/sinebar#<commit-or-tag>`, then add `.lazy = true` to the generated `build.zig.zon` entry. With a pinned `.hash` and `.lazy = true`, subsequent cold-cache builds defer downloading Sinebar until the audit step is enabled. Keep any local `zig-pkg/` unpack directory untracked in `.gitignore`.

In Zig `0.17.1`, `b.dependencyLazy("sinebar", .{})` returns `error{LazyDependencyNeeded}!*std.Build.Dependency` (convenient with `try` inside `pub fn build(b: *std.Build) !void`), while `b.lazyDependency("sinebar", .{})` is a convenience wrapper returning `?*std.Build.Dependency` (`null` until Zig fetches the lazy package). Either form keeps normal builds completely offline when the audit option is off:

```zig
pub fn build(b: *std.Build) !void {
    const target = b.standardTargetOptions(.{});
    const enable_audit = b.option(bool, "enable-audit", "Run Sinebar audit matrix") orelse false;

    const audit_step = b.step("audit", "Run verification matrix");
    if (!enable_audit) {
        audit_step.dependOn(&b.addFail("pass -Denable-audit=true to run the lazy Sinebar audit matrix").step);
        return;
    }

    const sinebar_build = b.lazyImport(@This(), "sinebar") orelse return;
    const sinebar_dep = try b.dependencyLazy("sinebar", .{});
    const sinebar_mod = sinebar_dep.module("sinebar");

    sinebar_build.addAuditMatrix(b, audit_step, .{
        .name = "my-audit",
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .modes = &.{ .debug, .safe, .fast },
        .imports = &.{
            .{ .name = "sinebar", .module = sinebar_mod },
        },
        .profile = .smoke,
    });

    sinebar_build.addNoCommentsAudit(b, audit_step, .{
        .name = "my-no-comments",
        .paths = &.{ b.path("src"), b.path("build.zig") },
    });
}
```

Run it with `zig build audit -Denable-audit=true`.

### `addAuditMatrix`, `addContractAudit`, `addCAbiAudit` & `addNoCommentsAudit`

* **Unpinned `.optimize` / `.target` for static `imports`:** Modules passed in `.imports` (and their transitive imports) must leave `.optimize` unset (and `.target` unset when `.cross_targets` is non-empty) so each matrix leg inherits its own optimization mode and target.
* **Dependencies that pin `.optimize` / `.target`:** If an imported dependency pins `.optimize` or `.target` (for example `b.dependency("foo", .{ .target = target, .optimize = optimize })`), pass a `.make_imports` factory callback instead so `addAuditMatrix` builds fresh per-leg imports for each `(target, optimize)` pair.
* **Per-leg customization:** Use `.configure_module` to attach C libraries, system libraries, or `addOptions` per leg while keeping `sinebar` imports inside `.imports` / `.make_imports`.
* **Smoke vs. deep budgets:** `addAuditMatrix` injects the `"sinebar_audit_options"` module with the configured `.profile` (`.smoke` or `.deep`). Inside tests, call `sinebar.activeAuditProfile()` (and `.defaultIterationBudget()`, returning `256` for `.smoke` and `4096` for `.deep`) to scale fuzz or simulation iteration budgets automatically.
* **Contract freestanding purity (`addContractAudit`):** Pass pure modules in `.freestanding_modules` to compile-check their full container graph against `.freestanding` targets, then pass `.freestanding_verified = true` to `sinebar.verifyContract(...)`.
* **Static-lib C ABI & PIC linkability (`addCAbiAudit`):** Pass a static library (`*std.Build.Step.Compile`), its exported `.symbols`, and an optional `.header` to enforce `.pic = true` at configure time, verify every listed symbol is defined in the emitted static archive's symbol table, compile a strict C11 probe (`-std=c11 -Wall -Wextra -Werror`) against the original header (checking header self-containment and missing/misspelled declarations without checking parameter/return prototype compatibility against Zig exports), and link every archive member into a `.dynamic` shared library (with ELF undefined-symbol rejection) to catch missing `comptime` references and non-PIC relocations across host and cross targets.
* **Zero-comments enforcement (`addNoCommentsAudit`):** Pass directories or `.zig` files in `.paths` to fail `audit` if any `.zig` file contains `//`, `///`, or `//!` comments (slashes inside string literals are ignored).

## License

MIT — see [LICENSE](LICENSE).
