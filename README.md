# Sinebar

A Zig testing library for deterministic simulation, state exploration, and failure shrinking.

Instead of chasing flaky bugs across wall-clock timers, random seeds, and `ReleaseFast`-only crashes, Sinebar lets you run your code under controlled faults, explore edge cases systematically, shrink failing traces without losing the original bug, and save failures as versioned binary traces and runnable `.zig` regression tests.

## What It Gives You

* **Zero Runtime Overhead:** Add Sinebar as a lazy, test-only dependency and run your test suite across `Debug`, `ReleaseSafe`, and `ReleaseFast` from one build step. Release builds never link it, and offline builds that skip verification never fetch it.
* **Controlled Fault Injection:** Drive monotonic and wall-clock jumps, step-scoped allocation failures, partial stream reads, disk errors, and hostile float, integer, and UTF-8 inputs from a single deterministic environment.
* **Exhaustive State Exploration:** Check invariants across reachable value states with exact collision safety, catch deadlocks and spin loops, and stop cleanly when a search budget is reached.
* **Model-Driven Shadow Testing & Fuzzing:** Step a pure reference model alongside your implementation under paired near-limit initialization, verify error-path and OOM rollback parity, and bridge directly into `std.testing.fuzz`.
* **Replayable Traces & Signature-Locked Shrinking:** Shrink long failing traces and action payloads while preserving the original failure signature, save failing runs to versioned binary trace files, and emit runnable `.zig` regression tests.
* **Cross-Binary Differential Testing *(planned)*:** Compare outputs across build modes or external oracle binaries to catch panics, hangs, and silent mismatches.

## Quick Start

Status: Early development (`v0.0.0`) · Minimum toolchain: **Zig 0.17.1+** · Zero external dependencies.

```bash
git config core.hooksPath .githooks
chmod +x .githooks/pre-commit .githooks/pre-push
zig build test
zig build audit
```

Add Sinebar to your project with `zig fetch`, then mark the generated entry `.lazy = true` in `build.zig.zon`:

```bash
zig fetch --save=sinebar git+https://github.com/William-BnCRocks/sinebar#main
```

```zig
.dependencies = .{
    .sinebar = .{
        .url = "git+https://github.com/William-BnCRocks/sinebar#<commit>",
        .hash = "<zig-package-hash>",
        .lazy = true,
    },
},
```

Wire the verification matrix into your own `build.zig` step (omitting `-Denable-audit=true` skips fetching Sinebar):

```zig
if (b.option(bool, "enable-audit", "Run Sinebar audit matrix") orelse false) {
    if (b.lazyImport(@This(), "sinebar")) |sinebar_build| {
        if (b.dependencyLazy("sinebar", .{}) catch null) |dep| {
            const audit = b.step("audit", "Run verification matrix");
            sinebar_build.addAuditMatrix(b, audit, .{
                .root_source_file = b.path("src/root.zig"),
                .target = target,
                .imports = &.{.{ .name = "sinebar", .module = dep.module("sinebar") }},
            });
        }
    }
}
```

Run it with `zig build audit -Denable-audit=true`.

## License

MIT — see [LICENSE](LICENSE).
