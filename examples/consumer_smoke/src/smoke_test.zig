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

fn runHostileSmokeOnTightStack() !void {
    const alloc = std.testing.allocator;

    // 1. Hostile decodeTrace inputs must fail cleanly without panicking or leaking.
    const bad_inputs = [_][]const u8{
        "",
        "NOPE",
        "SBTR\x01\x00\x00\x00",
        "SBTR\xff\xff\xff\xff\x00\x00\x00\x00\x00\x00\x00\x00",
    };
    for (bad_inputs) |bytes| {
        if (sinebar.decodeTrace(SmokeAction, alloc, bytes)) |decoded| {
            alloc.free(decoded);
            return error.TestUnexpectedResult;
        } else |_| {}
    }

    // 2. Hostile shrinkTrace inputs (zero budget + non-reproducing trace).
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

    // 3. StepFailingAllocator OOM on 0th allocation fails closed without leaking.
    var env = sinebar.Env.init(.{ .seed = 0xC0FFEE });
    var sfa = sinebar.StepFailingAllocator.init(alloc);
    sfa.attachOdometer(&env.odometer);
    const oom_plan = sinebar.StepFaultPlan.withOom(0);
    env.beginStep(oom_plan);
    sfa.armStep(oom_plan.oomIndex());
    try std.testing.expectError(error.OutOfMemory, sfa.allocator().alloc(u8, 64));

    // 4. BfsModelChecker handles tight max_states budget cleanly without leaking.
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
