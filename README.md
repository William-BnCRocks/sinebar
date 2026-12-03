# Sinebar

Deterministic verification, simulation, shrinking, and differential testing for Zig.

Instead of chasing flaky bugs across wall-clock timers, random seeds, and `ReleaseFast`-only crashes, Sinebar lets you model state machines, inject step-scoped faults, check invariants exhaustively, and shrink failures down to standalone `.zig` regression tests.

## What It Gives You

* **Zero Runtime Overhead:** Add Sinebar as a lazy, test-only `build.zig.zon` dependency. Release builds never link it, and offline builds that skip verification never fetch it.
* **Deterministic Fault Injection:** Control monotonic and wall-clock jumps, step-scoped allocation failures, partial stream reads, backpressure, and disk crash points from one `Env` seam.
* **Exhaustive State Exploration:** Run breadth-first model checking with fail-closed canonical hashing, exact state equality, terminal state declarations, and livelock budgets.
* **Signature-Locked Shrinking & Replay:** Save failing traces in versioned `.sbtr` files, shrink long failures without drifting onto unrelated bugs, and emit runnable `.zig` regression tests.
* **Cross-Binary Differential Testing:** Stream traces over pipes (`SBPP`) to catch `ReleaseFast` panics, hangs, and silent output mismatches against another build or external oracle binary.

## Quick Start

Status: Early development (`v0.0.0`) · Minimum toolchain: **Zig 0.17.1+** · Zero external dependencies.

```bash
zig build test
zig build audit
```

Add Sinebar as a lazy, test-only dependency in your `build.zig.zon`:

```zig
.dependencies = .{
    .sinebar = .{
        .url = "git+https://github.com/William-BnCRocks/sinebar#main",
        .lazy = true,
    },
},
```

Wire the verification matrix into your own `build.zig` step:

```zig
const sinebar_build = @import("sinebar");

const audit_step = b.step("audit", "Run verification matrix");
sinebar_build.addAuditMatrix(b, audit_step, .{
    .root_source_file = b.path("src/root.zig"),
    .target = target,
});
```

## License

MIT — see [LICENSE](LICENSE).
