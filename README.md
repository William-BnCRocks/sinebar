# Sinebar

A Zig testing library for deterministic simulation, state exploration, and failure shrinking.

Instead of chasing flaky bugs across wall-clock timers, random seeds, and `ReleaseFast`-only crashes, Sinebar lets you run your code under controlled faults, explore edge cases systematically, shrink failing traces without losing the original bug, and save failures as versioned binary traces and runnable `.zig` regression tests.

## What It Gives You

* **Zero Runtime Overhead:** Add Sinebar as a lazy, test-only dependency and run your test suite across `Debug`, `ReleaseSafe`, and `ReleaseFast` from one build step. Release builds never link it, and offline builds that skip verification never fetch it.
* **Controlled Fault Injection & Crash-Prefix Verification:** Drive monotonic and wall-clock jumps, step-scoped allocation failures, directional partial stream reads/writes (`FaultReader`, `FaultWriter`), deterministic `std.Io` virtual time (`SimIo` with declarative `HostPolicy` and optional `CrashLog` write-log recording), disk errors, exhaustive un-`fsync`ed crash-prefix and reorder checks (`CrashOracle` with direct recovery callbacks and `SBPP` step adapter), freestanding `canonicalHash`-safe simulated networks with partitions, reorder/drop/duplicate/delay, and per-node `VirtualClock` skew (`SimNetwork`, `NodeClockSkew`, `NetAction`), and hostile float, integer, and UTF-8 inputs from a single deterministic environment.
* **Exhaustive State Exploration:** Check single-state (`inv_*` / `checkInvariants`) and two-state (`checkTransition`) invariants across reachable value states with exact collision safety, opt-in symmetry reduction (`Model.canonicalize`, `SymId`, `sortCanonicalPool`), `sometimes_*` / `reachable_*` milestone properties, witness corpus synthesis (`record_witness_corpus`, `Model.witnessIsRejected`), deadlocks/livelocks, and `min_depth_reached` coverage floors.
* **Model DSL & Automatic Shrinking:** Declare states, actions, preconditions, and invariants with `sinebar.verify.model`, then check them with `verify` (BFS), `verifyShadow` (against your implementation), or `verifyWalks` (seeded random sequences). Failures shrink automatically and export as SBTR. See `examples/verify_dsl.zig`.
* **Typed Effects:** Pass `Clock`, `Net`, `Fs`, and `Rng` as one comptime service bundle (`validateServiceBundle`) and run the same code on the in-memory `TestLayer`. In a Sinebar checkout, `zig build audit-effects -- <absolute-path>` reports direct OS and `std.Io` calls in the given sources. See `examples/effects_service.zig`.
* **Model-Driven Shadow Testing & Fuzzing:** Step a pure reference model alongside your implementation (`ShadowRunner`) under paired near-limit initialization, verify error-path and OOM rollback parity, certify dual-polarity harnesses with planted-bug liveness proofs and NDJSON verdicts (`verifyHarness`, `verifyFuzzHarness`, `-Dsinebar-report=json`), replay BFS witness corpora (`runCorpus`), audit projection-field sensitivity (`auditSensitivity`), and bridge directly into `std.testing.fuzz` (`fuzzTestOne`). Note: `Sut.init` and `Sut.step` must treat `env.clock` as read-only (`sut_clock_mutation` invariant) and drive clock advances/jumps via `TraceStep.fault_plan`.
* **Replayable Traces, Offline Conformance & Shrinking:** Shrink long failing traces and action payloads to a fixpoint while preserving the original failure signature (`shrinkTrace`, surfacing `alternate_failures_seen`), decode/validate `.sbtr` traces under checked memory budgets (`decodeTraceWithBudget`, `TraceConformanceChecker` / `checkSteps` / `checkSbtrBytes` for passive offline trace conformance), emit runnable `.zig` regression tests, and format diagnostics via `writeSummary` and `writeJson`.
* **Cross-Binary Differential Testing:** Compare outputs in-process (`DifferentialOracle` with bit-exact or ULP bounds) or across external oracle binaries over `SBPP` (`SbppDriver` / `SbppChild`, with language-neutral golden wire conformance vectors in `vectors/sbpp_v1.json`) to catch panics, hangs, and silent mismatches.
* **Declarative Module Contracts & Build Hygiene:** Verify zero-coupling `pub const sinebar_contract = .{ ... };` declarations via `verifyContract` + `addContractAudit` (including `.freestanding` purity compilation), verify static-library C ABI symbol exports, header hygiene, and PIC shared-library linkability via `addCAbiAudit`, enforce zero comments across Zig sources via `addNoCommentsAudit`, and assert wire/bounded layouts at comptime (`assertWireLayout`, `assertCanonicalState`, `assertBoundedType`).

## Quick Start

Status: `v0.2.0` · Minimum toolchain: **Zig 0.17.1+** · Zero external dependencies.

When working in a local clone of this repository (`.githooks/` applies to clones only and is not needed when consuming Sinebar as a dependency):

```bash
git config core.hooksPath .githooks
chmod +x .githooks/pre-commit .githooks/pre-push
zig build test-fast
zig build test
zig build audit
```

`test-fast` compiles Debug only. To run fewer tests, add `-Dtest-filter=<text>` with part of a real test name, for example `zig build test-fast -Dtest-filter=canonicalHash`. A filter that matches no test fails. The option also works with `test-<module>`. `audit` runs the cheap repository checks first (`check-rules`), then the Debug legs, and compiles ReleaseSafe and ReleaseFast only after Debug passes. `check-32bit` compiles the pure modules for x86 freestanding and every unit test for x86 Linux without running them.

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
* **Debug first:** Optimized native legs, including helper binaries built by `.configure_module`, start only after the Debug leg passes. Use `.prerequisites` to run your own cheap checks before every leg, including Debug, and `.debug_gate` to hold optimized legs behind a step shared by several matrices.
* **Fast lane (`addFastTest`):** Builds one Debug test binary from `.root_source_file`. Every entry in `.filters` must match at least one test.
* **Contract freestanding purity (`addAttestedContractAudit`):** Pass pure modules in `.freestanding_modules` to compile-check their full container graph against `.freestanding` targets. The function returns a generated module that exists only after every one of those compiles succeeds. Import it in your tests as `freestanding_attestation` and call `sinebar.verifyAttestedContract(Module, Driver, @import("freestanding_attestation"), allocator, .{})`. A module that was not compiled yields `error.FreestandingNotAttested`. `addContractAudit` runs the same compiles without returning the module. `verifyContract` with a hand-set `.freestanding_verified = true` still works, but the report then has `freestanding_attested = false`. Set `.freestanding_targets = &sinebar_build.default_32bit_freestanding_targets` to check a 32-bit target.
* **Static-lib C ABI & PIC linkability (`addCAbiAudit`):** Pass a static library (`*std.Build.Step.Compile`), its exported `.symbols`, and an optional `.header` to enforce `.pic = true` at configure time, verify every listed symbol is defined in the emitted static archive's symbol table, compile a strict C11 probe (`-std=c11 -Wall -Wextra -Werror`) against the original header (checking header self-containment and missing/misspelled declarations), compare the header's prototypes and struct layouts with the Zig exports, reject exports missing from `.symbols`, and link every archive member into a `.dynamic` shared library (with ELF undefined-symbol rejection) to catch missing `comptime` references and non-PIC relocations across host and cross targets. List intentional extra exports in `.allowed_unlisted_exports`. List functions whose types cannot be compared in `.unverified_signatures`, or turn the comparison off with `.compare_signatures = false`. If two public declarations share an exported name but have different C types, the audit reports the name as ambiguous. The comparison applies preprocessor and include-path flags from `.c_flags` (`-D`, `-U`, `-include`, `-I`, and similar). It cannot apply flags that change type layouts, such as `-fshort-enums`, and fails if you pass one.
* **Zero-comments enforcement (`addNoCommentsAudit`):** Pass directories or `.zig` files in `.paths` to fail `audit` if any `.zig` file contains `//`, `///`, or `//!` comments (slashes inside string literals are ignored). One run lists every violation with its file and line. To permit some comments, set `.allow = .{ .safety = true, .doc_comments = true, .zig_fmt = true }`: `// SAFETY: reason` with the comment lines directly below it, doc comments, and `// zig fmt: off` / `// zig fmt: on`.

## Running one scenario and replaying its file

`sinebar.scenario.shadowScenario` and `bfsScenario` give a model check a name. Collect them in a `pub const scenarios` array and build a runner with `addScenarioRunner`. In this repository the scenarios live in `examples/protocol_framing.zig`:

```bash
zig build scenario -- --list
zig build scenario -- --test http1/content-length/wraps --out /tmp/wraps.json
zig build scenario -- --replay /tmp/wraps.json
```

`--test` takes the exact name and runs only that scenario. It also accepts `--seed` (shadow scenarios only) and `--shrink-budget`. Exit codes: `0` no failure, or the replay matched; `2` bad arguments or an unreadable file; `3` counterexample found; `4` the replay did not match. `zig build` itself reports any nonzero code as a failed step. Run `zig build install-scenario` and call `zig-out/bin/sinebar-scenario` to get the code directly.

The replay file (`sinebar.replay.v1`) is JSON with the scenario name, seed, configuration, failure signature, failing step, and shrunk trace. A replay is `verbatim` only if running the trace again reproduces the file byte for byte. The runner checks this before it saves a file.

`"minimality":"minimal"` means that the shrinker finished: none of the removals or simplifications it tries keeps the failure. A shorter trace of a different shape may still exist. `not_minimal` means that the evaluation budget or a search cap stopped it early. The budget counts evaluations rather than time, so results do not depend on the machine.

## Reading and replaying a failure

`verifyHarness` prints a report to stderr whenever a verdict is `killed` or `inconclusive`, even with no writer configured, unless `emit_report` is false. It contains the seed, the failure signature, the shrunk steps, and the encoded trace.

The JSON verdict (`sinebar.harness_verdict.v2`) carries the same data under `planted_repro` and `clean_repro`, plus the shadow configuration and the action schema hash. Replay it directly:

```zig
var diag: sinebar.DecodeDiagnostic = undefined;
const replay = sinebar.replayVerdictJsonWithDiag(Model, Sut, Action, allocator, json, .clean, .{}, &diag) catch |err| {
    if (err == error.ActionSchemaMismatch) std.debug.print("{f}\n", .{diag});
    return err;
};
try std.testing.expect(replay.reproduced);
```

`diag` is set only when decoding the trace itself fails. On a schema mismatch it holds the expected and actual schema hashes. `checkSbtrBytes` reports both hashes too.

* **Planted bugs must fail in a step.** A planted SUT that fails in `init` is `inconclusive`. Set `planted_expect_startup_failure` if startup is the planted bug.
* **Trigger IDs.** Two different bugs can share one failure signature. Define `pub fn failureTriggerId(self: *const Sut) []const u8` to name the cause. Shrinking then sets `trigger_changed` and warns if the shortest trace has a different trigger, including when the original had none. Set `ShrinkConfig.require_same_trigger` to reject such candidates.
* **Fields that never vary.** The sensitivity audit shows that the comparator notices a changed field. It does not show that your tests exercise that field, so its report is labelled `comparator_coverage` and lists `never_varied_fields`. Set `require_varying_fields` to make such a harness inconclusive.
* **Child processes.** `ChildRunResult` and `CrossBinaryResult` keep the last 4 KiB of the child's stderr and write it in `writeJson`, so a panic message is part of the result. `DifferentialOracle` and `compareSlices` results have `writeJson` too.

## Checking cumulative cost

Pass `.max_cost = limit` to `BfsModelChecker(Model, Action).check` to bound the sum of accepted transition costs. Each edge costs one by default. For weighted models, define `pub fn transitionCost(before: *const State, action: Action, after: *const State) u64`. Either state parameter may also be passed by value. Declarations with other signatures are ignored and the unit cost applies. Costs must be deterministic and invariant under any symmetry reduction. The sidecar records edges separately from visited keys. Disabled by default, it allocates no cost storage unless a limit is set.

An exact limit is allowed. A finite excess returns `.cost_exceeded` with a widened `max_cost_reached`. A reachable positive-cost cycle returns `.positive_cost_cycle` with a null peak, even if a finite prefix already exceeds the limit. Zero-cost cycles are harmless. The analysis covers the explored graph including accepted edges to the budget frontier. Depth controls discovery, not how often an edge can be traversed. A truncated search cannot certify the unexplored portion. Earlier safety and liveness failures take precedence. The relaxation pass uses O(V + E) storage and O(VE) worst-case time.

## Checking concurrent histories

`LinearizabilityChecker(Spec)` takes a value-state sequential specification with `State`, `Input`, `Output`, and `pub fn step(state: *State, input: Input, output: Output) bool`. Apply the operation to the private state copy and return whether the observed output matches. Keep all mutable state in that value.

Supply completed operations in nondecreasing call order. A response strictly before a call forces that order. Equal timestamps may overlap. Each connected group of overlapping intervals may contain up to 64 operations. The checker can backtrack across gaps if a later observation rules out an earlier ordering.

```zig
const Checker = sinebar.LinearizabilityChecker(Spec);
var scratch: [history.len]Checker.Frame = undefined;
const status = Checker.check(initial, &history, &scratch, 100_000);
```

For a fixed-size history array, the example supplies one frame per operation. On `.linearizable`, each frame's `chosen` field gives the original operation index in serial order. Only `.not_linearizable` disproves a valid history. Handle `.invalid_history`, `.partition_too_large`, `.insufficient_scratch`, and `.budget_exhausted` separately. The final argument bounds calls to `Spec.step` during potentially exponential search. The checker uses no heap or recursion.

## License

MIT. See [LICENSE](LICENSE).
