const std = @import("std");

/// Deterministic execution environment, dual virtual clock, step-scoped fault plans, and failing allocator.
pub const env = @import("env.zig");
/// Deterministic fault-injecting `std.Io.Reader` and `std.Io.Writer` stream adapters.
pub const fault_stream = @import("fault_stream.zig");
/// Deterministic `std.Io` adapter backed by `VirtualClock` and declarative `HostPolicy`.
pub const sim_io = @import("sim_io.zig");
/// Boundary/edge-case value generators for fuzzing and near-limit state seeding.
pub const poisons = @import("poisons.zig");
/// Padding-free canonical hashing and structural equality for state deduplication and digests.
pub const hash = @import("hash.zig");
/// `SBTR` binary trace codec and total fuzz-bytes-to-trace decoder.
pub const trace = @import("trace.zig");
/// Bounded breadth-first state-space model checker and deterministic trace replayer.
pub const bfs = @import("bfs.zig");
/// Signature-locked deterministic trace shrinker.
pub const shrink = @import("shrink.zig");
/// Two-tier model-to-SUT shadow runner with step-scoped fault injection and shrinking.
pub const shadow = @import("shadow.zig");
/// In-process differential oracle (`bit_exact` / ULP) and `SBPP` re-exports.
pub const diff = @import("diff.zig");
/// Crash-safe `SBPP` (`sinebar-pipe/1`) out-of-process wire codec and cross-binary driver.
pub const sbpp = @import("sbpp.zig");
/// Zero-allocation offline `.sbtr` trace conformance checker (PObserve mode).
pub const conformance = @import("conformance.zig");
/// Declarative executable module contracts and comptime wire/bounded layout assertions.
pub const contract = @import("contract.zig");

/// Per-run deterministic test environment owning the virtual clock, RNG, odometer, and failing allocator.
pub const Env = env.Env;
/// Dual-clock deterministic time source (`mono_ns` and signed `wall_ns`).
/// Under `ShadowRunner`, `Sut.init` and `Sut.step` must treat `env.clock` as read-only (`sut_clock_mutation` invariant)
/// and drive clock advances/jumps via `TraceStep.fault_plan`.
pub const VirtualClock = env.VirtualClock;
/// Fixed-width 32-byte `SBTR`-serializable step-scoped fault directive with chainable builders.
pub const StepFaultPlan = env.StepFaultPlan;
/// Per-step cursor evaluating armed stream and disk faults against `StepOdometer`.
pub const StepFaultCursor = env.StepFaultCursor;
/// Per-step fault reader pairing a `StepFaultCursor` with its own `StepOdometer` for pure models.
pub const StepFaultReader = env.StepFaultReader;
/// Step-local counter and reached-index bitmask for alloc, stream, and disk operations.
pub const StepOdometer = env.StepOdometer;
/// Step-scoped OOM fault-injecting allocator wrapper.
pub const StepFailingAllocator = env.StepFailingAllocator;
/// Direction selector (`.any`, `.read`, `.write`) for stream fault injection.
pub const StreamChannel = env.StreamChannel;
/// Stream fault kind (`.none`, `.partial`, `.would_block`, `.peer_eof`, `.rst`).
pub const StreamFaultKind = env.StreamFaultKind;
/// Additional per-step channel-scoped stream fault rule for multi-fault steps.
pub const StreamFaultRule = env.StreamFaultRule;
/// Result of evaluating a single stream operation against `StepFaultCursor`.
pub const StreamOpOutcome = env.StreamOpOutcome;
/// Disk fault kind (`.none`, `.torn_write`, `.fsync_err`, `.dir_fsync_err`, `.crash_now`).
pub const DiskFaultKind = env.DiskFaultKind;
/// Result of evaluating a single disk operation against `StepFaultCursor`.
pub const DiskOpOutcome = env.DiskOpOutcome;
/// Configuration for seeding models near capacity or boundary limits.
pub const NearLimitConfig = env.NearLimitConfig;
/// Deterministic fault-injecting `std.Io.Reader` adapter bound to `Env`.
pub const FaultReader = env.FaultReader;
/// Deterministic fault-injecting `std.Io.Writer` adapter bound to `Env`.
pub const FaultWriter = env.FaultWriter;
/// Declarative host-security policy enforced by `SimIo` (mode fault injection and loopback-only binds).
pub const HostPolicy = env.HostPolicy;
/// Counters and last-violation diagnostics recorded by `SimIo` under a `HostPolicy`.
pub const HostPolicyCounters = env.HostPolicyCounters;
/// Returns `true` iff an IPv4/IPv6 `std.Io.net.IpAddress` is a loopback address.
pub const isLoopbackIp = env.isLoopbackIp;
/// Deterministic `std.Io` adapter backed by `*VirtualClock` and optional `HostPolicy`.
pub const SimIo = env.SimIo;
/// Re-exports `std.testing.checkAllAllocationFailures` for exhaustive allocation-failure testing.
pub const checkAllAllocationFailures = env.checkAllAllocationFailures;

/// Computes a padding-free, deterministic 64-bit hash of a canonical value.
pub const canonicalHash = hash.canonicalHash;
/// Compares two canonical values for structural equality ignoring struct padding.
pub const canonicalEql = hash.canonicalEql;
/// Comptime predicate checking whether `T` is eligible for canonical hashing.
pub const isCanonicalType = hash.isCanonicalType;
/// `std.ArrayHashMap` context using `canonicalHash` and `canonicalEql`.
pub const CanonicalHashContext = hash.CanonicalHashContext;
/// Opt-in nominal symmetric identifier type for `Model.canonicalize` symmetry reduction.
pub const SymId = hash.SymId;
/// Padding-free deterministic total order over canonical values consistent with `canonicalEql`.
pub const canonicalOrder = hash.canonicalOrder;
/// In-place deterministic sort for unordered fixed-slot pools inside `Model.canonicalize`.
pub const sortCanonicalPool = hash.sortCanonicalPool;
/// Comptime predicate reporting whether `canonicalizeSymIds` can traverse every `SymId` inside `T`.
pub const canCanonicalizeSymIds = hash.canCanonicalizeSymIds;
/// Renumbers occurrences of a `SymId` type by first appearance inside `Model.canonicalize`.
pub const canonicalizeSymIds = hash.canonicalizeSymIds;

/// Pairs a step-scoped `StepFaultPlan` with a serializable domain `Action`.
pub const TraceStep = trace.TraceStep;
/// Deterministic 64-bit schema fingerprint for an `Action` type.
pub const actionSchemaHash = trace.actionSchemaHash;
/// Encodes a slice of `TraceStep(Action)` into the `SBTR` binary format.
pub const encodeTrace = trace.encodeTrace;
/// Error set returned by non-budget `SBTR` trace encoders and streaming/fixed-buffer decoders.
pub const TraceError = trace.TraceError;
/// Budget-enforcement error returned when a materialized `SBTR` trace exceeds its byte limit.
pub const DecodeBudgetError = trace.DecodeBudgetError;
/// Error set returned by allocator-backed, budget-checked `SBTR` decoders.
pub const TraceDecodeError = trace.TraceDecodeError;
/// Default decoded-memory budget (64 MiB) enforced by `decodeTrace` and `decodeTraceWithDiag`.
pub const default_max_decoded_bytes = trace.default_max_decoded_bytes;
/// Strictly decodes an `SBTR` binary trace under `default_max_decoded_bytes`, validating magic, version, and schema hash.
pub const decodeTrace = trace.decodeTrace;
/// Structured diagnostic context populated when `SBTR` decoding fails.
pub const DecodeDiagnostic = trace.DecodeDiagnostic;
/// Decodes an `SBTR` binary trace into caller-supplied storage with optional error diagnostics.
pub const decodeTraceIntoWithDiag = trace.decodeTraceIntoWithDiag;
/// Allocator-backed `SBTR` binary trace decoder under `default_max_decoded_bytes` with optional error diagnostics.
pub const decodeTraceWithDiag = trace.decodeTraceWithDiag;
/// Allocator-backed `SBTR` binary trace decoder with an explicit decoded-memory budget and optional diagnostics.
pub const decodeTraceWithBudget = trace.decodeTraceWithBudget;
/// Zero-allocation streaming iterator over records in a binary `SBTR` buffer.
pub const TraceIterator = trace.TraceIterator;
/// Infallibly decodes arbitrary fuzz bytes into a valid slice of `TraceStep(Action)`.
pub const decodeFuzzBytes = trace.decodeFuzzBytes;

/// Bounded breadth-first model checker with explicit state/depth budgets.
pub const BfsModelChecker = bfs.BfsModelChecker;
/// Convenience wrapper around `BfsModelChecker(Model, Model.Action)`.
pub const BfsModelCheckerFor = bfs.BfsModelCheckerFor;
/// Terminal outcome of a `BfsModelChecker` run (`.completed`, `.budget_exhausted`, `.safety_violation`, `.deadlock`, `.livelock`, `.rejected_step`, `.insufficient_coverage`, `.unsatisfied_property`).
pub const BfsStatus = bfs.BfsStatus;
/// Exploration limits for `BfsModelChecker`.
pub const BfsConfig = bfs.BfsConfig;
/// Fixed-capacity per-action transition coverage counters for `BfsResult`.
pub const ActionCoverage = bfs.ActionCoverage;
/// Shortest concrete witness trace and reachability stats for a `sometimes_*` / `reachable_*` property.
pub const PropertyWitness = bfs.PropertyWitness;
/// Category of a BFS-synthesized concrete witness entry (`.property`, `.action_accepted`, `.action_rejected`, `.terminal`, `.bucket`).
pub const WitnessKind = bfs.WitnessKind;
/// Shortest concrete `TraceStep(Action)` witness synthesized by BFS for `ShadowRunner.runCorpus`.
pub const WitnessEntry = bfs.WitnessEntry;
/// Result of a `BfsModelChecker` exploration including any counterexample and property witness traces.
pub const BfsResult = bfs.BfsResult;
/// Replays a `TraceStep` sequence against a pure reference model.
pub const replayTrace = bfs.replayTrace;
/// Convenience wrapper around `replayTrace(Model, Model.Action, ...)`.
pub const replayTraceFor = bfs.replayTraceFor;

/// High-level failure classification used for signature-locked shrinking.
pub const FailureKind = shrink.FailureKind;
/// Failure attribution (`.model`, `.sut`, `.runner`, `.unspecified`).
pub const FailureOrigin = shrink.FailureOrigin;
/// Exact failure fingerprint preserved across trace shrinking passes.
pub const FailureSignature = shrink.FailureSignature;
/// Evaluation budget and pass toggles for `shrinkTrace`.
pub const ShrinkConfig = shrink.ShrinkConfig;
/// Reduced counterexample trace and locked `FailureSignature` returned by shrinking.
pub const ShrinkResult = shrink.ShrinkResult;
/// Signature-locked deterministic trace shrinker.
pub const shrinkTrace = shrink.shrinkTrace;

/// Two-tier model-to-SUT shadow runner with step-scoped fault injection and shrinking.
/// Enforces the `sut_clock_mutation` invariant: `Sut.init` and `Sut.step` must treat `env.clock` as
/// read-only and rely on `TraceStep.fault_plan` for all clock advances and wall jumps.
pub const ShadowRunner = shadow.ShadowRunner;
/// Configuration for `ShadowRunner` runs (seed, initial clocks, near-limit seeding, backing allocator, fuzz bounds, and initial-state checks).
pub const ShadowConfig = shadow.ShadowConfig;
/// Detailed failure report returned when a `ShadowRunner` run fails.
pub const FailureInfo = shadow.FailureInfo;
/// Cumulative scheduled vs. reached fault counts across Model and SUT tiers.
pub const FaultCoverage = shadow.FaultCoverage;
/// Aggregate outcome of a single `ShadowRunner` trace execution.
pub const RunSummary = shadow.RunSummary;
/// Outcome of a seeded/guided `ShadowRunner` fuzzing run.
pub const SeededRunResult = shadow.SeededRunResult;
/// Per-field sensitivity audit outcome (`.detected`, `.undetected`, `.skipped_unperturbable`).
pub const FieldSensitivityStatus = shadow.FieldSensitivityStatus;
/// Per-field result entry inside `SensitivityReport`.
pub const FieldSensitivity = shadow.FieldSensitivity;
/// Configuration for `ShadowRunner.auditSensitivityWithConfig`.
pub const SensitivityConfig = shadow.SensitivityConfig;
/// Zero-allocation projection-field perturbation report returned by `ShadowRunner.auditSensitivity`.
pub const SensitivityReport = shadow.SensitivityReport;
/// Zero-allocation `sometimes_*` / `reachable_*` milestone tracker for `ShadowRunner` campaigns.
pub const PropertyTracker = shadow.PropertyTracker;
/// Configuration for `ShadowRunner.runCorpus` BFS witness corpus replay and OOM sweeping.
pub const CorpusConfig = shadow.CorpusConfig;
/// Outcome of replaying a BFS-synthesized witness corpus through `ShadowRunner.runCorpus`.
pub const CorpusRunResult = shadow.CorpusRunResult;

/// Numeric comparison tolerance (`.bit_exact` or `.ulp`) for `DifferentialOracle`.
pub const Tolerance = diff.Tolerance;
/// In-process reference-vs-candidate differential comparison helper.
pub const DifferentialOracle = diff.DifferentialOracle;
/// Computes the ULP distance between two `f32` values (or `null` for NaN, infinite-vs-finite, or opposite-signed infinities).
pub const ulpDistanceF32 = diff.ulpDistanceF32;
/// Computes the ULP distance between two `f64` values (or `null` for NaN, infinite-vs-finite, or opposite-signed infinities).
pub const ulpDistanceF64 = diff.ulpDistanceF64;
/// Out-of-process `SBPP` worker endpoint executed inside a child binary.
pub const SbppChild = diff.SbppChild;
/// Host-side `SBPP` driver managing child process execution, watchdogs, and differential shrinking.
pub const SbppDriver = diff.SbppDriver;
/// Per-step outcome reported over `SBPP` (`.ok`, `.expected_err`, `.invariant_fail`).
pub const SbppStepOutcome = diff.StepOutcome;
/// Launch command and startup/step watchdog timeouts for an `SBPP` child process.
pub const SbppChildConfig = diff.ChildConfig;
/// Terminal run status of a single `SBPP` child process.
pub const SbppRunStatus = diff.RunStatus;
/// Terminal comparison status of a cross-binary `SBPP` differential run.
pub const SbppDiffStatus = diff.DiffStatus;

/// Terminal outcome of an offline trace-conformance check.
pub const ConformanceStatus = conformance.ConformanceStatus;
/// Configuration for offline `.sbtr` / step-stream conformance checking.
pub const ConformanceConfig = conformance.ConformanceConfig;
/// Diagnostic result returned by offline trace-conformance checks.
pub const ConformanceResult = conformance.ConformanceResult;
/// Incremental, zero-allocation offline trace-conformance observer.
pub const TraceConformanceChecker = conformance.TraceConformanceChecker;
/// Validates an in-memory slice of `TraceStep(Action)` against `Model`.
pub const checkSteps = conformance.checkSteps;
/// Streams a binary `SBTR` buffer record-by-record and validates every transition against `Model`.
pub const checkSbtrBytes = conformance.checkSbtrBytes;

/// Validated representation of a module's `pub const sinebar_contract` declaration.
pub const ContractSpec = contract.ContractSpec;
/// Options controlling `verifyContract` execution.
pub const ContractVerifyOptions = contract.VerifyOptions;
/// Summary returned when all declared contract clauses pass.
pub const ContractReport = contract.ContractReport;
/// Failure modes returned by `verifyContract`.
pub const ContractVerifyError = contract.VerifyError;
/// Parses and validates `Module.sinebar_contract` at comptime (fails closed on unknown clauses).
pub const parseContract = contract.parseContract;
/// Asserts at comptime that `T` has an explicit, fixed-width, padding-free wire layout.
pub const assertWireLayout = contract.assertWireLayout;
/// Asserts at comptime that `T` is eligible for padding-free canonical hashing and equality.
pub const assertCanonicalState = contract.assertCanonicalState;
/// Asserts at comptime that `@sizeOf(T) <= max_bytes` with no raw pointers or slices.
pub const assertBoundedType = contract.assertBoundedType;
/// Executes all clauses declared in `Module.sinebar_contract` against a verification `Driver`.
pub const verifyContract = contract.verifyContract;

/// Library semantic version string.
pub const version = "0.1.1";
/// Magic header bytes for the `SBTR` binary trace format.
pub const sbtr_magic: [4]u8 = "SBTR".*;
/// Current wire format version for `SBTR`.
pub const sbtr_format_version: u16 = 1;
/// Magic header bytes for the `SBPP` out-of-process worker protocol.
pub const sbpp_magic: [4]u8 = "SBPP".*;
/// Current wire protocol version for `SBPP`.
pub const sbpp_protocol_version: u16 = 1;

/// Execution budget profile injected by `addAuditMatrix`.
pub const AuditProfile = enum {
    smoke,
    deep,

    pub fn defaultIterationBudget(self: AuditProfile) usize {
        return switch (self) {
            .smoke => 256,
            .deep => 4096,
        };
    }
};

/// Resolves the active `AuditProfile` injected by `addAuditMatrix` into the
/// `"sinebar_audit_options"` module, defaulting to `.smoke`.
pub fn activeAuditProfile() AuditProfile {
    const opts = @import("sinebar_audit_options");
    return switch (opts.audit_profile) {
        .smoke => .smoke,
        .deep => .deep,
    };
}

test "protocol constants" {
    try std.testing.expectEqualSlices(u8, "SBTR", &sbtr_magic);
    try std.testing.expectEqual(@as(u16, 1), sbtr_format_version);
    try std.testing.expectEqualSlices(u8, "SBPP", &sbpp_magic);
    try std.testing.expectEqual(@as(u16, 1), sbpp_protocol_version);
}

test "audit profile propagation and budgets" {
    const profile = activeAuditProfile();
    try std.testing.expect(profile == .smoke or profile == .deep);
    try std.testing.expectEqual(@as(usize, 256), AuditProfile.smoke.defaultIterationBudget());
    try std.testing.expectEqual(@as(usize, 4096), AuditProfile.deep.defaultIterationBudget());
    try std.testing.expectEqual(
        @as(usize, if (profile == .deep) 4096 else 256),
        profile.defaultIterationBudget(),
    );
}

test {
    std.testing.refAllDecls(@This());
    _ = env;
    _ = fault_stream;
    _ = sim_io;
    _ = poisons;
    _ = hash;
    _ = trace;
    _ = bfs;
    _ = shrink;
    _ = shadow;
    _ = diff;
    _ = sbpp;
    _ = conformance;
    _ = contract;
}
