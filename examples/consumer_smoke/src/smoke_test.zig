const std = @import("std");
const sinebar = @import("sinebar");

const SmokeAction = union(enum) {
    add: u8,
    clear,
};

const SmokeState = struct {
    total: u8 = 0,
};

const SmokeModel = struct {
    pub const State = SmokeState;
    pub const Action = SmokeAction;

    pub fn init() State {
        return .{};
    }

    pub fn actions(_: *const State, out: []Action) []const Action {
        if (out.len < 2) return out[0..0];
        out[0] = .{ .add = 1 };
        out[1] = .clear;
        return out[0..2];
    }

    pub fn step(state: *State, action: Action) void {
        switch (action) {
            .add => |v| {
                if (state.total < 4) state.total += v;
            },
            .clear => state.total = 0,
        }
    }

    pub fn checkInvariants(state: *const State) ?[]const u8 {
        if (state.total > 4) return "total_bounds";
        return null;
    }
};

fn makeHeader(magic: [4]u8, version: u16, schema_hash: u64, step_count: u32) [18]u8 {
    var hdr: [18]u8 = undefined;
    @memcpy(hdr[0..4], &magic);
    std.mem.writeInt(u16, hdr[4..6], version, .little);
    std.mem.writeInt(u64, hdr[6..14], schema_hash, .little);
    std.mem.writeInt(u32, hdr[14..18], step_count, .little);
    return hdr;
}

fn runHostileSmokeOnTightStack() !void {
    const alloc = std.testing.allocator;
    const valid_schema = sinebar.actionSchemaHash(SmokeAction);

    try std.testing.expectError(error.TruncatedTrace, sinebar.decodeTrace(SmokeAction, alloc, ""));
    try std.testing.expectError(error.TruncatedTrace, sinebar.decodeTrace(SmokeAction, alloc, "SBTR\x01\x00"));

    const bad_magic = makeHeader("NOPE".*, 1, valid_schema, 0);
    try std.testing.expectError(error.InvalidTraceMagic, sinebar.decodeTrace(SmokeAction, alloc, &bad_magic));

    const bad_version = makeHeader("SBTR".*, 99, valid_schema, 0);
    try std.testing.expectError(error.UnsupportedTraceVersion, sinebar.decodeTrace(SmokeAction, alloc, &bad_version));

    const bad_schema = makeHeader("SBTR".*, 1, valid_schema ^ 1, 0);
    try std.testing.expectError(error.ActionSchemaMismatch, sinebar.decodeTrace(SmokeAction, alloc, &bad_schema));

    const oversized_steps = makeHeader("SBTR".*, 1, valid_schema, 1_000_000);
    try std.testing.expectError(error.TruncatedTrace, sinebar.decodeTrace(SmokeAction, alloc, &oversized_steps));

    var corrupt_rec: [58]u8 = undefined;
    @memcpy(corrupt_rec[0..18], &makeHeader("SBTR".*, 1, valid_schema, 1));
    std.mem.writeInt(u32, corrupt_rec[18..22], 36, .little);
    @memset(corrupt_rec[22..58], 0xAA);
    try std.testing.expectError(error.CorruptTraceRecord, sinebar.decodeTrace(SmokeAction, alloc, &corrupt_rec));

    const NoFailOracle = struct {
        fn eval(_: void, _: []const sinebar.TraceStep(SmokeAction)) ?sinebar.FailureSignature {
            return null;
        }
    };
    const one_step = [_]sinebar.TraceStep(SmokeAction){.{ .action = .{ .add = 1 } }};
    try std.testing.expectError(
        error.ZeroEvalBudget,
        sinebar.shrinkTrace(SmokeAction, alloc, &one_step, null, .{ .max_evals = 0 }, {}, NoFailOracle.eval),
    );
    try std.testing.expectError(
        error.FailureNotReproduced,
        sinebar.shrinkTrace(SmokeAction, alloc, &one_step, null, .{ .max_evals = 8 }, {}, NoFailOracle.eval),
    );

    var env = sinebar.Env.init(.{ .seed = 0xC0FFEE });
    var sfa = sinebar.StepFailingAllocator.init(alloc);
    sfa.attachOdometer(&env.odometer);
    const oom_plan = sinebar.StepFaultPlan.withOom(0);
    env.beginStep(oom_plan);
    sfa.armStep(oom_plan.oomIndex());
    try std.testing.expectError(error.OutOfMemory, sfa.allocator().alloc(u8, 64));

    var bfs_res = try sinebar.BfsModelChecker(SmokeModel, SmokeAction).check(alloc, .{
        .max_states = 1,
        .max_depth = 8,
    });
    defer bfs_res.deinit(alloc);
    try std.testing.expectEqual(sinebar.BfsStatus.budget_exhausted, bfs_res.status);
    try std.testing.expectEqual(sinebar.AuditProfile.smoke, sinebar.activeAuditProfile());
}

test "hostile consumer smoke passes under 1 MiB thread stack" {
    const Worker = struct {
        err: ?anyerror = null,

        fn entry(self: *@This()) void {
            runHostileSmokeOnTightStack() catch |e| {
                self.err = e;
            };
        }
    };

    var worker: Worker = .{};
    const thread = try std.Thread.spawn(.{ .stack_size = 1024 * 1024 }, Worker.entry, .{&worker});
    thread.join();
    if (worker.err) |e| return e;
}

test "consumer smoke verifies zero-coupling sinebar.contract module" {
    const pure_kernel = @import("pure_kernel");
    const Driver = struct {
        pub const Instance = pure_kernel.Counter;
        pub fn init(_: std.mem.Allocator) Instance {
            return pure_kernel.Counter.init();
        }
        pub fn step(self: *Instance, idx: usize) void {
            self.advance(idx);
        }
        pub fn snapshot(self: *const Instance) u64 {
            return self.acc;
        }
    };
    const attestation = @import("freestanding_attestation");
    const report = try sinebar.verifyAttestedContract(pure_kernel, Driver, attestation, std.testing.allocator, .{
        .default_steps = 8,
    });
    try std.testing.expect(report.freestanding_attested);
    try std.testing.expectEqual(@as(usize, 2), attestation.targets.len);

    const Unlisted = struct {
        pub const sinebar_contract = .{ .pure_freestanding = true };
    };
    try std.testing.expectError(
        error.FreestandingNotAttested,
        sinebar.verifyAttestedContract(Unlisted, struct {}, attestation, std.testing.allocator, .{}),
    );
    try std.testing.expect(report.freestanding_checked);
    try std.testing.expect(report.zero_alloc_step_checked);
    try std.testing.expect(report.deterministic_replay_checked);
    try std.testing.expect(report.max_memory_checked);
}

test "consumer smoke exercises activeReportFormat and dual-polarity verifyHarness" {
    const alloc = std.testing.allocator;
    const fmt = sinebar.activeReportFormat();
    try std.testing.expect(fmt == .text or fmt == .json);

    const CleanSut = struct {
        s: SmokeState = .{},
        pub fn init() @This() {
            return .{};
        }
        pub fn step(self: *@This(), a: SmokeAction) void {
            SmokeModel.step(&self.s, a);
        }
        pub fn projectToModel(self: *const @This()) SmokeState {
            return self.s;
        }
    };
    const PlantedSut = struct {
        s: SmokeState = .{},
        pub fn init() @This() {
            return .{};
        }
        pub fn step(self: *@This(), a: SmokeAction) void {
            SmokeModel.step(&self.s, a);
            if (self.s.total == 3) self.s.total = 4;
        }
        pub fn projectToModel(self: *const @This()) SmokeState {
            return self.s;
        }
    };
    const Gen = struct {
        fn next(_: void, prng: *std.Random.SplitMix64, _: usize) sinebar.TraceStep(SmokeAction) {
            const pick = prng.next() % 4;
            return sinebar.TraceStep(SmokeAction).init(if (pick == 0) .clear else .{ .add = 1 });
        }
    };

    var res = try sinebar.verifyHarness(
        SmokeModel,
        CleanSut,
        SmokeModel,
        PlantedSut,
        SmokeAction,
        alloc,
        .{
            .name = "consumer_smoke_counter",
            .planted_seeds = 4,
            .clean_seeds = 4,
            .steps_per_seed = 16,
            .emit_report = false,
        },
        {},
        Gen.next,
    );
    defer res.deinit(alloc);
    try res.expectSurvived();
}
