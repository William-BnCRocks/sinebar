# Sinebar

Deterministic verification, simulation, shrinking, and differential testing for Zig.

Instead of chasing flaky bugs across wall-clock timers, random seeds, and `ReleaseFast`-only crashes, Sinebar lets you model state machines, inject step-scoped faults, check invariants exhaustively, and shrink failures down to standalone `.zig` regression tests.

## Capabilities & Roadmap

Status: Early development (`v0.0.0`, M0 scaffold) · Minimum toolchain: **Zig 0.17.1+** · Zero external dependencies.

* **Zero Runtime Overhead & Audit Matrix (Available in M0):** Add Sinebar as a lazy, test-only `build.zig.zon` dependency and wire `addAuditMatrix` (`Debug`, `ReleaseSafe`, `ReleaseFast`, optional compile-only `cross_targets`, and `smoke`/`deep` profiles) plus `SBTR`/`SBPP` protocol constants. Release builds never link it, and offline builds that skip verification never fetch it.
* **Deterministic Fault Injection (Planned — M1):** Control monotonic and wall-clock jumps, step-scoped allocation failures, partial stream reads, backpressure, and disk crash points from one `Env` seam alongside hostile `poisons` generators.
* **Exhaustive State Exploration (Planned — M2):** Run breadth-first model checking (`bfs`) with fail-closed canonical hashing (`hash`), versioned `.sbtr` trace encoding (`trace`), exact state equality, terminal state declarations, and livelock budgets.
* **Signature-Locked Shrinking & Replay (Planned — M3):** Step two-tier `PureModel` and `SUT` adapters (`shadow`), shrink long failing traces (`shrink`) without drifting onto unrelated bugs, and emit runnable `.zig` regression tests.
* **Cross-Binary Differential Testing (Planned — M4):** Compare outputs in-process (`diff`) or stream traces over pipes (`SBPP`) to catch `ReleaseFast` panics, hangs, and silent output mismatches against another build or external oracle binary.

## Quick Start

```bash
git config core.hooksPath .githooks
chmod +x .githooks/pre-commit .githooks/pre-push
zig build test
zig build audit
```

Add Sinebar as a lazy, test-only dependency in your project:

```bash
zig fetch --save=sinebar git+https://github.com/William-BnCRocks/sinebar#main
```

Then mark the saved entry `.lazy = true` in your `build.zig.zon`:

```zig
.dependencies = .{
    .sinebar = .{
        .url = "git+https://github.com/William-BnCRocks/sinebar#<commit>",
        .hash = "<zig-package-hash>",
        .lazy = true,
    },
},
```

Wire the verification matrix into your own `build.zig` step (when `-Denable-audit=true` is omitted, Sinebar is never fetched or evaluated):

```zig
const enable_audit = b.option(bool, "enable-audit", "Enable Sinebar audit matrix") orelse false;
if (enable_audit) {
    if (b.lazyImport(@This(), "sinebar")) |sinebar_build| {
        if (b.dependencyLazy("sinebar", .{
            .target = target,
            .optimize = optimize,
        }) catch null) |sinebar_dep| {
            const audit_step = b.step("audit", "Run verification matrix");
            sinebar_build.addAuditMatrix(b, audit_step, .{
                .root_source_file = b.path("src/root.zig"),
                .target = target,
                .imports = &.{
                    .{ .name = "sinebar", .module = sinebar_dep.module("sinebar") },
                },
            });
        }
    }
}
```

Run the gated audit matrix from your downstream project with:

```bash
zig build audit -Denable-audit=true
```

## License

MIT — see [LICENSE](LICENSE).
