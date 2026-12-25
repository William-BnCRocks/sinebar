const std = @import("std");

pub const env = @import("env.zig");
pub const fault_stream = @import("fault_stream.zig");
pub const sim_io = @import("sim_io.zig");
pub const crash_oracle = @import("crash_oracle.zig");
pub const sim_net = @import("sim_net.zig");
pub const poisons = @import("poisons.zig");
pub const hash = @import("hash.zig");
pub const trace = @import("trace.zig");
pub const bfs = @import("bfs.zig");
pub const shrink = @import("shrink.zig");
pub const shadow = @import("shadow.zig");
pub const shadow_harness = @import("shadow_harness.zig");
pub const diff = @import("diff.zig");
pub const sbpp = @import("sbpp.zig");
pub const conformance = @import("conformance.zig");
pub const contract = @import("contract.zig");
pub const effects = @import("effects.zig");
pub const auto_shrink = @import("auto_shrink.zig");
pub const verify = @import("verify.zig");
pub const replay = @import("replay.zig");
pub const scenario = @import("scenario.zig");

pub const Env = env.Env;
pub const VirtualClock = env.VirtualClock;
pub const StepFaultPlan = env.StepFaultPlan;
pub const StepFaultCursor = env.StepFaultCursor;
pub const StepFaultReader = env.StepFaultReader;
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
pub const HostPolicy = env.HostPolicy;
pub const HostPolicyCounters = env.HostPolicyCounters;
pub const isLoopbackIp = env.isLoopbackIp;
pub const SimIo = env.SimIo;
pub const CrashOpKind = crash_oracle.CrashOpKind;
pub const CrashOp = crash_oracle.CrashOp;
pub const CrashLog = crash_oracle.CrashLog;
pub const CrashOracleStatus = crash_oracle.CrashOracleStatus;
pub const CrashOracleConfig = crash_oracle.CrashOracleConfig;
pub const RecoveryOutcome = crash_oracle.RecoveryOutcome;
pub const CrashState = crash_oracle.CrashState;
pub const CrashFailure = crash_oracle.CrashFailure;
pub const CrashOracleResult = crash_oracle.CrashOracleResult;
pub const CrashOracle = crash_oracle.CrashOracle;
pub const SbppCrashAction = crash_oracle.SbppCrashAction;
pub const NodeId = sim_net.NodeId;
pub const min_drift_ppm = sim_net.min_drift_ppm;
pub const max_drift_ppm = sim_net.max_drift_ppm;
pub const ScaledDelta = sim_net.ScaledDelta;
pub const NodeClockSkew = sim_net.NodeClockSkew;
pub const NetError = sim_net.NetError;
pub const NetAction = sim_net.NetAction;
pub const isOwnedCanonicalMessage = sim_net.isOwnedCanonicalMessage;
pub const SimNetwork = sim_net.SimNetwork;
pub const checkAllAllocationFailures = env.checkAllAllocationFailures;

pub const canonicalHash = hash.canonicalHash;
pub const canonicalEql = hash.canonicalEql;
pub const isCanonicalType = hash.isCanonicalType;
pub const CanonicalHashContext = hash.CanonicalHashContext;
pub const SymId = hash.SymId;
pub const canonicalOrder = hash.canonicalOrder;
pub const sortCanonicalPool = hash.sortCanonicalPool;
pub const canCanonicalizeSymIds = hash.canCanonicalizeSymIds;
pub const canonicalizeSymIds = hash.canonicalizeSymIds;

pub const TraceStep = trace.TraceStep;
pub const actionSchemaHash = trace.actionSchemaHash;
pub const encodeTrace = trace.encodeTrace;
pub const TraceError = trace.TraceError;
pub const DecodeBudgetError = trace.DecodeBudgetError;
pub const TraceDecodeError = trace.TraceDecodeError;
pub const default_max_decoded_bytes = trace.default_max_decoded_bytes;
pub const decodeTrace = trace.decodeTrace;
pub const DecodeDiagnostic = trace.DecodeDiagnostic;
pub const SchemaMismatch = trace.SchemaMismatch;
pub const schemaMismatch = trace.schemaMismatch;
pub const decodeTraceIntoWithDiag = trace.decodeTraceIntoWithDiag;
pub const decodeTraceWithDiag = trace.decodeTraceWithDiag;
pub const decodeTraceWithBudget = trace.decodeTraceWithBudget;
pub const TraceIterator = trace.TraceIterator;
pub const writeTraceJson = trace.writeTraceJson;
pub const writeTraceBase64 = trace.writeTraceBase64;
pub const decodeTraceBase64 = trace.decodeTraceBase64;
pub const decodeTraceBase64WithDiag = trace.decodeTraceBase64WithDiag;
pub const decodeFuzzBytes = trace.decodeFuzzBytes;

pub const BfsModelChecker = bfs.BfsModelChecker;
pub const BfsModelCheckerFor = bfs.BfsModelCheckerFor;
pub const BfsStatus = bfs.BfsStatus;
pub const BfsConfig = bfs.BfsConfig;
pub const ActionCoverage = bfs.ActionCoverage;
pub const PropertyWitness = bfs.PropertyWitness;
pub const WitnessKind = bfs.WitnessKind;
pub const WitnessEntry = bfs.WitnessEntry;
pub const BfsResult = bfs.BfsResult;
pub const replayTrace = bfs.replayTrace;
pub const replayEnabledTrace = bfs.replayEnabledTrace;
pub const replayTraceFor = bfs.replayTraceFor;

pub const FailureKind = shrink.FailureKind;
pub const FailureOrigin = shrink.FailureOrigin;
pub const FailureSignature = shrink.FailureSignature;
pub const ShrinkConfig = shrink.ShrinkConfig;
pub const ShrinkResult = shrink.ShrinkResult;
pub const shrinkTrace = shrink.shrinkTrace;

pub const ShadowRunner = shadow.ShadowRunner;
pub const ShadowConfig = shadow.ShadowConfig;
pub const FailureInfo = shadow.FailureInfo;
pub const FaultCoverage = shadow.FaultCoverage;
pub const RunSummary = shadow.RunSummary;
pub const SeededRunResult = shadow.SeededRunResult;
pub const FieldSensitivityStatus = shadow.FieldSensitivityStatus;
pub const FieldSensitivity = shadow.FieldSensitivity;
pub const SensitivityConfig = shadow.SensitivityConfig;
pub const SensitivityReport = shadow.SensitivityReport;
pub const FieldVariationTracker = shadow.FieldVariationTracker;
pub const PropertyTracker = shadow.PropertyTracker;
pub const CorpusConfig = shadow.CorpusConfig;
pub const CorpusRunResult = shadow.CorpusRunResult;
pub const ReportFormat = shadow_harness.ReportFormat;
pub const activeReportFormat = shadow_harness.activeReportFormat;
pub const HarnessError = shadow_harness.HarnessError;
pub const HarnessVerdict = shadow_harness.HarnessVerdict;
pub const HarnessInconclusiveReason = shadow_harness.HarnessInconclusiveReason;
pub const HarnessConfig = shadow_harness.HarnessConfig;
pub const HarnessResult = shadow_harness.HarnessResult;
pub const ReproInfo = shadow_harness.ReproInfo;
pub const VerdictSide = shadow_harness.VerdictSide;
pub const VerdictReplay = shadow_harness.VerdictReplay;
pub const replayVerdictJson = shadow_harness.replayVerdictJson;
pub const replayVerdictJsonWithDiag = shadow_harness.replayVerdictJsonWithDiag;
pub const actionHasFuzzBounds = shadow_harness.actionHasFuzzBounds;
pub const verifyHarness = shadow_harness.verifyHarness;
pub const verifyFuzzHarness = shadow_harness.verifyFuzzHarness;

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

pub const ConformanceStatus = conformance.ConformanceStatus;
pub const ConformanceConfig = conformance.ConformanceConfig;
pub const ConformanceResult = conformance.ConformanceResult;
pub const LinearizabilityChecker = conformance.LinearizabilityChecker;
pub const TraceConformanceChecker = conformance.TraceConformanceChecker;
pub const checkSteps = conformance.checkSteps;
pub const checkSbtrBytes = conformance.checkSbtrBytes;

pub const ContractSpec = contract.ContractSpec;
pub const ContractVerifyOptions = contract.VerifyOptions;
pub const ContractReport = contract.ContractReport;
pub const ContractVerifyError = contract.VerifyError;
pub const parseContract = contract.parseContract;
pub const assertWireLayout = contract.assertWireLayout;
pub const assertCanonicalState = contract.assertCanonicalState;
pub const assertBoundedType = contract.assertBoundedType;
pub const verifyContract = contract.verifyContract;
pub const verifyAttestedContract = contract.verifyAttestedContract;

pub const validateServiceBundle = effects.validateServiceBundle;
pub const MemoryClock = effects.MemoryClock;
pub const MemoryNet = effects.MemoryNet;
pub const MemoryFs = effects.MemoryFs;
pub const DeterministicRng = effects.DeterministicRng;
pub const TestLayer = effects.TestLayer;

pub const version = "0.2.0";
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
    const report_fmt = activeReportFormat();
    try std.testing.expect(report_fmt == .text or report_fmt == .json);
}

test {
    std.testing.refAllDecls(@This());
    _ = env;
    _ = fault_stream;
    _ = sim_io;
    _ = crash_oracle;
    _ = sim_net;
    _ = poisons;
    _ = hash;
    _ = trace;
    _ = bfs;
    _ = shrink;
    _ = shadow;
    _ = shadow_harness;
    _ = diff;
    _ = sbpp;
    _ = conformance;
    _ = contract;
    _ = effects;
    _ = @import("effects_tests.zig");
    _ = auto_shrink;
    _ = verify;
    _ = replay;
    _ = scenario;
    _ = @import("verify_tests.zig");
}
