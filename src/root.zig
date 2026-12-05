const std = @import("std");

pub const env = @import("env.zig");
pub const poisons = @import("poisons.zig");
pub const hash = @import("hash.zig");
pub const trace = @import("trace.zig");
pub const bfs = @import("bfs.zig");
pub const shrink = @import("shrink.zig");
pub const shadow = @import("shadow.zig");
pub const diff = @import("diff.zig");

pub const Env = env.Env;
pub const VirtualClock = env.VirtualClock;
pub const StepFaultPlan = env.StepFaultPlan;
pub const StepFaultCursor = env.StepFaultCursor;
pub const StepOdometer = env.StepOdometer;
pub const StepFailingAllocator = env.StepFailingAllocator;
pub const StreamChannel = env.StreamChannel;
pub const StreamFaultKind = env.StreamFaultKind;
pub const StreamFaultRule = env.StreamFaultRule;
pub const StreamOpOutcome = env.StreamOpOutcome;
pub const DiskFaultKind = env.DiskFaultKind;
pub const DiskOpOutcome = env.DiskOpOutcome;
pub const NearLimitConfig = env.NearLimitConfig;
pub const FaultReader = env.FaultReader;
pub const FaultWriter = env.FaultWriter;
pub const SimIo = env.SimIo;

pub const canonicalHash = hash.canonicalHash;
pub const canonicalEql = hash.canonicalEql;
pub const isCanonicalType = hash.isCanonicalType;
pub const CanonicalHashContext = hash.CanonicalHashContext;

pub const TraceStep = trace.TraceStep;
pub const actionSchemaHash = trace.actionSchemaHash;
pub const encodeTrace = trace.encodeTrace;
pub const decodeTrace = trace.decodeTrace;
pub const decodeFuzzBytes = trace.decodeFuzzBytes;

pub const BfsModelChecker = bfs.BfsModelChecker;
pub const BfsStatus = bfs.BfsStatus;
pub const BfsConfig = bfs.BfsConfig;
pub const BfsResult = bfs.BfsResult;
pub const replayTrace = bfs.replayTrace;

pub const FailureKind = shrink.FailureKind;
pub const FailureOrigin = shrink.FailureOrigin;
pub const FailureSignature = shrink.FailureSignature;
pub const ShrinkConfig = shrink.ShrinkConfig;
pub const ShrinkResult = shrink.ShrinkResult;
pub const shrinkTrace = shrink.shrinkTrace;

pub const ShadowRunner = shadow.ShadowRunner;
pub const ShadowConfig = shadow.ShadowConfig;
pub const FailureInfo = shadow.FailureInfo;
pub const RunSummary = shadow.RunSummary;
pub const SeededRunResult = shadow.SeededRunResult;

pub const Tolerance = diff.Tolerance;
pub const DifferentialOracle = diff.DifferentialOracle;
pub const ulpDistanceF32 = diff.ulpDistanceF32;
pub const ulpDistanceF64 = diff.ulpDistanceF64;
pub const SbppChild = diff.SbppChild;
pub const SbppDriver = diff.SbppDriver;
pub const SbppStepOutcome = diff.StepOutcome;
pub const SbppChildConfig = diff.ChildConfig;
pub const SbppRunStatus = diff.RunStatus;
pub const SbppDiffStatus = diff.DiffStatus;

pub const version = "0.0.0";
pub const sbtr_magic: [4]u8 = "SBTR".*;
pub const sbtr_format_version: u16 = 1;
pub const sbpp_magic: [4]u8 = "SBPP".*;
pub const sbpp_protocol_version: u16 = 1;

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
    _ = poisons;
    _ = hash;
    _ = trace;
    _ = bfs;
    _ = shrink;
    _ = shadow;
    _ = diff;
}
