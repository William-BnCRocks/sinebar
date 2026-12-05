const builtin = @import("builtin");
const std = @import("std");
const sinebar = @import("sinebar");

comptime {
    if (builtin.is_test) @compileError("non_test_lib.zig must be compiled as a non-test artifact");
    if (@sizeOf(usize) != 4) @compileError("non_test_lib.zig must compile on a 32-bit target");
}

const TinyAction = union(enum) {
    inc: usize,
    shift: isize,
    reset,
};

const TinyState = struct {
    count: usize = 0,
    offset: isize = 0,
};

const TinyModel = struct {
    pub const State = TinyState;
    pub const Action = TinyAction;

    pub fn init() State {
        return .{};
    }

    pub fn actions(_: *const State, out: []Action) []const Action {
        if (out.len < 3) return out[0..0];
        out[0] = .{ .inc = 1 };
        out[1] = .{ .shift = -1 };
        out[2] = .reset;
        return out[0..3];
    }

    pub fn step(state: *State, action: Action) void {
        switch (action) {
            .inc => |d| state.count +%= d,
            .shift => |s| state.offset +%= s,
            .reset => {
                state.count = 0;
                state.offset = 0;
            },
        }
    }

    pub fn checkInvariants(_: *const State) ?[]const u8 {
        return null;
    }
};

fn dummyOracle(_: void, steps: []const sinebar.TraceStep(TinyAction)) ?sinebar.FailureSignature {
    if (steps.len > 0) return .{ .failure_kind = .custom, .error_code = "non_test_check" };
    return null;
}

export fn sinebar_non_test_anchor(seed: u64) u64 {
    var env = sinebar.Env.init(.{ .seed = seed });
    const plan = sinebar.StepFaultPlan.withClock(10, 0);
    env.beginStep(plan);

    var backing_buf: [4096]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&backing_buf);
    var sfa = sinebar.StepFailingAllocator.init(fba.allocator());
    sfa.attachOdometer(&env.odometer);

    // Instantiate core generic functions with machine-sized usize/isize fields
    // so Zig type-checks 32-bit narrowing and hashing paths on non-test builds.
    const step_arr = [_]sinebar.TraceStep(TinyAction){
        .{ .action = .{ .inc = 1 } },
        .{ .action = .{ .shift = -1 } },
    };
    if (sinebar.encodeTrace(TinyAction, sfa.allocator(), &step_arr)) |bytes| {
        defer sfa.allocator().free(bytes);
        if (sinebar.decodeTrace(TinyAction, sfa.allocator(), bytes)) |decoded| {
            sfa.allocator().free(decoded);
        } else |_| {}
    } else |_| {}

    if (sinebar.BfsModelChecker(TinyModel, TinyAction).check(sfa.allocator(), .{
        .max_states = 4,
        .max_depth = 2,
    })) |res| {
        var owned = res;
        owned.deinit(sfa.allocator());
    } else |_| {}

    if (sinebar.shrinkTrace(TinyAction, sfa.allocator(), &step_arr, null, .{ .max_evals = 4 }, {}, dummyOracle)) |res| {
        var owned = res;
        owned.deinit(sfa.allocator());
    } else |_| {}

    const h = sinebar.canonicalHash(TinyState{ .count = 3, .offset = -2 });
    const schema = sinebar.actionSchemaHash(TinyAction);
    const profile_tag: u64 = @backingInt(sinebar.activeAuditProfile());
    return h ^ schema ^ profile_tag ^ @as(u64, @intCast(env.clock.nowMonoNs()));
}
